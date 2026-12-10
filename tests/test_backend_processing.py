"""Central processing using fictitious snapshots/registry and isolated SQLite only."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from test_agent import snapshot
from berga_sentinel.agent.models import CollectedField, CollectionStatus, iter_collected_fields
from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
from berga_sentinel.backend.ingestion import IngestionService
from berga_sentinel.backend.migrations import migrate, require_migrated
from berga_sentinel.backend.models import AgentPrincipal, ProcessingState, StorageUnavailable, UnauthorizedAgent
from berga_sentinel.backend.processing import SnapshotProcessor
from berga_sentinel.backend.processing_models import ProjectionIntegrityError
from berga_sentinel.backend.processing_storage import initialize_processing, TABLES


class ProcessingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='berga-central-fictional-')
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / 'fixture.sqlite3'
        self.repository = AuthenticatedSnapshotRepository(self.database)
        self.repository.initialize()
        migrate(self.repository)
        self.item = snapshot()  # test_agent uses fixed fixtures/injected collectors
        self.principal = self.register(self.item, 'a' * 64)
        self.other_item = snapshot()
        self.other = self.register(self.other_item, 'b' * 64)
        initialize_processing(self.repository)
        self.service = IngestionService(self.repository)
        self.processor = SnapshotProcessor(self.repository)

    def register(self, item, fingerprint):
        # Fictitious preauthenticated registry; no PKI provisioning or stores.
        principal = AgentPrincipal(fingerprint, item.identity.agent_id.value, str(uuid4()), str(uuid4()))
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)',
                       (principal.agent_id, principal.client_id, principal.endpoint_id))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', (fingerprint, principal.agent_id))
        return principal

    def persist(self, item=None, principal=None):
        item, principal = item or self.item, principal or self.principal
        return self.service.ingest(item.to_json(), principal)

    def source(self, item=None):
        item = item or self.item
        with self.repository._connection() as db:
            return dict(db.execute('SELECT * FROM authenticated_snapshots WHERE client_id=? AND agent_id=? AND snapshot_id=?',
                (self.principal.client_id, self.principal.agent_id, item.snapshot_id)).fetchone())

    def counts(self):
        with self.repository._connection() as db:
            return tuple(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
                         for table in ('inventory_snapshots', 'inventory_observations'))

    def test_processes_identity_cpu_ram_and_preserves_every_field(self):
        receipt = self.persist()
        result = self.processor.process(self.principal, self.item.snapshot_id)
        self.assertTrue(result.created)
        self.assertEqual(result.state, ProcessingState.PROCESSED)
        inventory = self.processor.get_inventory(self.principal)
        self.assertEqual(inventory.client_id, self.principal.client_id)
        self.assertEqual(inventory.endpoint_id, self.principal.endpoint_id)
        self.assertEqual(inventory.agent_id, self.principal.agent_id)
        self.assertEqual(inventory.snapshot_id, self.item.snapshot_id)
        self.assertEqual(inventory.digest, receipt.digest)
        actual = {o.field_path: o.field for o in inventory.observations}
        self.assertEqual(actual, dict(iter_collected_fields(self.item)))
        self.assertEqual(actual['identity.hostname'].value, 'TEST-PC')
        self.assertEqual(actual['inventory.cpu'].value, 'Test CPU')
        self.assertEqual(actual['inventory.ram_total_bytes'].value, 8 * 1024**3)
        self.assertEqual(inventory.received_at, receipt.received_at)
        self.assertEqual(inventory.completed_at, self.item.completed_at)
        self.assertEqual(inventory.analysis_state, 'not_analyzed')
        self.assertEqual(self.source()['processed_at'], inventory.projected_at)

    def test_reprocess_and_restart_do_not_duplicate_or_change_timestamps(self):
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        before = self.processor.get_inventory(self.principal)
        counts = self.counts()
        restarted = SnapshotProcessor(AuthenticatedSnapshotRepository(self.database))
        result = restarted.process(self.principal, self.item.snapshot_id)
        self.assertFalse(result.created)
        self.assertEqual(counts, self.counts())
        self.assertEqual(before, restarted.get_inventory(self.principal))
        duplicate = self.persist()
        self.assertFalse(duplicate.created)
        self.assertEqual(duplicate.state, ProcessingState.PROCESSED)

    def test_cross_client_reads_and_processing_are_scoped(self):
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        self.assertIsNone(self.processor.get_inventory(self.other, snapshot_id=self.item.snapshot_id))
        with self.assertRaises(UnauthorizedAgent):
            self.processor.get_inventory(self.other, endpoint_id=self.principal.endpoint_id)
        with self.assertRaises(UnauthorizedAgent):
            self.processor.process(self.other, self.item.snapshot_id)
        self.assertEqual(self.processor.process_pending(self.other), ())

    def test_forged_scope_and_revoked_principal_cannot_query_or_process(self):
        self.persist()
        for forged in (replace(self.principal, client_id=self.other.client_id),
                       replace(self.principal, endpoint_id=self.other.endpoint_id), None):
            with self.assertRaises(UnauthorizedAgent):
                self.processor.get_inventory(forged)
            with self.assertRaises(UnauthorizedAgent):
                self.processor.process(forged, self.item.snapshot_id)
        with self.repository._connection() as db:
            db.execute('UPDATE credentials SET enabled=0 WHERE fingerprint=?', (self.principal.subject,))
        for operation in (lambda: self.processor.get_inventory(self.principal),
                          lambda: self.processor.process(self.principal, self.item.snapshot_id),
                          lambda: self.processor.process_pending(self.principal)):
            with self.assertRaises(UnauthorizedAgent):
                operation()

    def test_same_snapshot_uuid_across_clients_is_not_deduplicated_together(self):
        other = replace(self.other_item, snapshot_id=self.item.snapshot_id)
        self.persist()
        self.persist(other, self.other)
        self.processor.process(self.principal, self.item.snapshot_id)
        self.processor.process(self.other, other.snapshot_id)
        self.assertEqual(self.counts()[0], 2)
        self.assertEqual(self.processor.get_inventory(self.other).agent_id, self.other.agent_id)
        self.assertEqual(self.processor.get_inventory(self.principal).agent_id, self.principal.agent_id)

    def test_collection_failures_and_omissions_remain_partial_not_safe(self):
        failed = CollectedField(None, self.item.inventory.cpu.observed_at, 'Fictitious/CPU',
                                CollectionStatus.COLLECTION_FAILED, 'timeout')
        omitted = CollectedField(None, self.item.inventory.ram_total_bytes.observed_at,
                                 'Local/collection-policy', CollectionStatus.UNKNOWN)
        partial = replace(self.item, inventory=replace(self.item.inventory, cpu=failed, ram_total_bytes=omitted))
        self.persist(partial)
        result = self.processor.process(self.principal, partial.snapshot_id)
        self.assertEqual(result.collection_state, 'partial')
        self.assertEqual(result.analysis_state, 'not_analyzed')
        inventory = self.processor.get_inventory(self.principal)
        actual = {o.field_path: o.field for o in inventory.observations}
        self.assertEqual(actual['inventory.cpu'], failed)
        self.assertEqual(actual['inventory.ram_total_bytes'], omitted)
        evidence = {e.technical_details['original_field']: e for e in inventory.evidence_for_analysis()}
        self.assertEqual(evidence['inventory.cpu'].kind, 'agent.collection_status')
        self.assertEqual(evidence['inventory.cpu'].technical_details['collection_error'], 'timeout')
        self.assertEqual(evidence['inventory.ram_total_bytes'].value, 'unknown')
        self.assertTrue(all(not e.kind.startswith('windows.') for e in evidence.values()))

    def test_no_inventory_before_processing_and_no_unauthenticated_promotion(self):
        self.persist()
        self.assertIsNone(self.processor.get_inventory(self.principal))
        untrusted = replace(self.item, snapshot_id=str(uuid4()))
        self.service.ingest(untrusted.to_json())
        with self.assertRaises(UnauthorizedAgent):
            self.processor.process(self.principal, untrusted.snapshot_id)
        self.assertEqual(self.counts(), (0, 0))

    def test_corrupt_source_marks_failed_without_projection_and_can_recover(self):
        self.persist()
        original = self.source()['content']
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET content=? WHERE client_id=?',
                       (b'FICTITIOUS-CORRUPT', self.principal.client_id))
        result = self.processor.process(self.principal, self.item.snapshot_id)
        self.assertEqual(result.state, ProcessingState.FAILED)
        self.assertEqual(result.error_code, 'snapshot_integrity_failed')
        self.assertEqual(self.counts(), (0, 0))
        self.assertIsNone(self.source()['processed_at'])
        self.assertIsNone(self.processor.get_inventory(self.principal))
        self.assertEqual(self.processor.process_pending(self.principal), ())
        # Simulated administrative recovery only in this synthetic database.
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET content=? WHERE client_id=?',
                       (original, self.principal.client_id))
        self.assertTrue(self.processor.process(self.principal, self.item.snapshot_id).created)
        self.assertIsNone(self.source()['processing_error_code'])

    def test_digest_or_binding_mismatch_never_projects(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET digest=? WHERE client_id=?',
                       ('0' * 64, self.principal.client_id))
        self.assertEqual(self.processor.process(self.principal, self.item.snapshot_id).state, ProcessingState.FAILED)
        self.assertEqual(self.counts(), (0, 0))
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET endpoint_id=? WHERE client_id=?',
                       (self.other.endpoint_id, self.principal.client_id))
        with self.assertRaises(UnauthorizedAgent):
            self.processor.process(self.principal, self.item.snapshot_id)

    def test_partial_database_write_rolls_back_and_restart_recovers(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute("""CREATE TRIGGER fixture_fail BEFORE INSERT ON inventory_observations
                WHEN NEW.field_path='inventory.cpu' BEGIN SELECT RAISE(ABORT,'FICTITIOUS PRIVATE ERROR'); END""")
        with self.assertRaises(StorageUnavailable) as error:
            self.processor.process(self.principal, self.item.snapshot_id)
        self.assertNotIn('PRIVATE', str(error.exception))
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.source()['state'], 'pending')
        self.assertIsNone(self.source()['processed_at'])
        with self.repository._connection() as db:
            db.execute('DROP TRIGGER fixture_fail')
        restarted = SnapshotProcessor(AuthenticatedSnapshotRepository(self.database))
        self.assertEqual(len(restarted.process_pending(self.principal)), 1)
        self.assertEqual(self.counts()[0], 1)

    def test_commit_failure_rolls_back_without_false_completion(self):
        self.persist()
        original_connect = sqlite3.connect
        class FailedCommit(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('FICTITIOUS COMMIT FAILURE')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: original_connect(*a, **k, factory=FailedCommit)):
            with self.assertRaises(StorageUnavailable):
                self.processor.process(self.principal, self.item.snapshot_id)
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.source()['state'], 'pending')
        self.assertTrue(self.processor.process(self.principal, self.item.snapshot_id).created)

    def test_error_after_commit_is_recovered_idempotently(self):
        self.persist()
        original_connect = sqlite3.connect
        class UncertainCommit(sqlite3.Connection):
            def commit(self):
                super().commit()
                raise sqlite3.OperationalError('FICTITIOUS AFTER COMMIT')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: original_connect(*a, **k, factory=UncertainCommit)):
            with self.assertRaises(StorageUnavailable):
                self.processor.process(self.principal, self.item.snapshot_id)
        counts = self.counts()
        self.assertFalse(self.processor.process(self.principal, self.item.snapshot_id).created)
        self.assertEqual(counts, self.counts())

    def test_concurrent_processors_create_one_projection(self):
        self.persist()
        def process(_):
            return SnapshotProcessor(AuthenticatedSnapshotRepository(self.database)).process(self.principal, self.item.snapshot_id)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(process, range(8)))
        self.assertEqual(sum(r.created for r in results), 1)
        self.assertEqual(self.counts(), (1, len(tuple(iter_collected_fields(self.item)))))

    def test_latest_by_collection_time_not_processing_order_and_no_stale_fill(self):
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        newer = snapshot()
        newer = replace(newer, identity=replace(newer.identity, agent_id=replace(newer.identity.agent_id, value=self.principal.agent_id)))
        unknown = replace(newer.inventory.cpu, value=None, status=CollectionStatus.UNKNOWN)
        newer = replace(newer, inventory=replace(newer.inventory, cpu=unknown))
        self.persist(newer)
        self.processor.process(self.principal, newer.snapshot_id)
        self.processor.process(self.principal, self.item.snapshot_id)
        inventory = self.processor.get_inventory(self.principal)
        self.assertEqual(inventory.snapshot_id, newer.snapshot_id)
        self.assertEqual(next(o.field for o in inventory.observations if o.field_path == 'inventory.cpu'), unknown)
        self.assertEqual(self.processor.get_inventory(self.principal, snapshot_id=self.item.snapshot_id).snapshot_id,
                         self.item.snapshot_id)

    def test_bounded_pending_pass_does_not_process_other_tenant(self):
        self.persist()
        second = replace(self.item, snapshot_id=str(uuid4()))
        self.persist(second)
        self.persist(self.other_item, self.other)
        self.assertEqual(len(self.processor.process_pending(self.principal, limit=1)), 1)
        self.assertEqual(len(self.processor.process_pending(self.principal)), 1)
        self.assertEqual(self.processor.process_pending(self.principal), ())
        self.assertIsNone(self.processor.get_inventory(self.other))
        for limit in (True, 0, 1001):
            with self.assertRaises(ValueError):
                self.processor.process_pending(self.principal, limit=limit)

    def test_failed_source_in_batch_does_not_mark_it_complete_or_block_valid_snapshot(self):
        self.persist()
        second = replace(self.item, snapshot_id=str(uuid4()))
        self.persist(second)
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET digest=? WHERE snapshot_id=?',
                       ('0' * 64, self.item.snapshot_id))
        results = self.processor.process_pending(self.principal)
        self.assertEqual({r.state for r in results}, {ProcessingState.FAILED, ProcessingState.PROCESSED})
        self.assertEqual(self.counts()[0], 1)
        self.assertEqual(self.processor.get_inventory(self.principal).snapshot_id, second.snapshot_id)
        self.assertEqual(self.source()['state'], 'failed')
        self.assertIsNone(self.source()['processed_at'])

    def test_authenticated_api_factory_accepts_additive_processing_schema(self):
        from berga_sentinel.backend.api import create_authenticated_app
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        app = create_authenticated_app(self.database, 'c' * 64, {self.principal.subject: 'client-a'})
        self.assertEqual({route.path for route in app.routes}, {'/v1/snapshots', '/v1/network-scans', '/lab/mtls-probe'})

    def test_groups_left_out_by_the_agent_policy_do_not_make_collection_partial(self):
        omitted = CollectedField(None, self.item.inventory.ram_total_bytes.observed_at,
                                 'Local/collection-policy', CollectionStatus.UNKNOWN)
        scoped = replace(self.item, inventory=replace(self.item.inventory, ram_total_bytes=omitted))
        self.persist(scoped)
        self.assertEqual(self.processor.process(self.principal, scoped.snapshot_id).collection_state, 'complete')
        self.assertEqual(self.processor.get_inventory(self.principal).collection_state, 'complete')

    def test_projection_stored_with_the_legacy_quality_rule_stays_readable(self):
        omitted = CollectedField(None, self.item.inventory.ram_total_bytes.observed_at,
                                 'Local/collection-policy', CollectionStatus.UNKNOWN)
        scoped = replace(self.item, inventory=replace(self.item.inventory, ram_total_bytes=omitted))
        self.persist(scoped)
        self.processor.process(self.principal, scoped.snapshot_id)
        with self.repository._connection() as db:
            db.execute("UPDATE inventory_snapshots SET collection_state='partial' WHERE client_id=?",
                       (self.principal.client_id,))
        self.assertEqual(self.processor.get_inventory(self.principal).collection_state, 'partial')
        receipt = self.processor.process(self.principal, scoped.snapshot_id)
        self.assertFalse(receipt.created)
        self.assertEqual(receipt.collection_state, 'partial')

    def test_real_gap_cannot_be_stored_as_complete(self):
        unknown = CollectedField(None, self.item.inventory.ram_total_bytes.observed_at,
                                 'Fictitious/RAM', CollectionStatus.UNKNOWN)
        gap = replace(self.item, inventory=replace(self.item.inventory, ram_total_bytes=unknown))
        self.persist(gap)
        self.assertEqual(self.processor.process(self.principal, gap.snapshot_id).collection_state, 'partial')
        with self.repository._connection() as db:
            db.execute("UPDATE inventory_snapshots SET collection_state='complete' WHERE client_id=?",
                       (self.principal.client_id,))
        with self.assertRaises(ProjectionIntegrityError):
            self.processor.get_inventory(self.principal)

    def test_partial_stored_projection_is_not_returned_as_complete(self):
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        with self.repository._connection() as db:
            db.execute("DELETE FROM inventory_observations WHERE client_id=? AND field_path='inventory.cpu'",
                       (self.principal.client_id,))
        with self.assertRaises(ProjectionIntegrityError):
            self.processor.get_inventory(self.principal)
        with self.assertRaises(ProjectionIntegrityError):
            self.processor.process(self.principal, self.item.snapshot_id)

    def test_adulterated_observation_is_rejected_even_with_same_row_count(self):
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        with self.repository._connection() as db:
            # Boolean true and integer 1 must not compare as equivalent evidence.
            db.execute("UPDATE inventory_observations SET value_json='1' WHERE client_id=? AND field_path='security.uac_enabled'",
                       (self.principal.client_id,))
        with self.assertRaises(ProjectionIntegrityError):
            self.processor.get_inventory(self.principal)

    def test_late_processing_of_older_collection_never_replaces_newer_inventory(self):
        self.persist()
        newer = snapshot()
        newer = replace(newer, identity=replace(newer.identity, agent_id=replace(newer.identity.agent_id, value=self.principal.agent_id)))
        self.persist(newer)
        self.processor.process(self.principal, newer.snapshot_id)
        self.processor.process(self.principal, self.item.snapshot_id)
        self.assertEqual(self.processor.get_inventory(self.principal).snapshot_id, newer.snapshot_id)

    def test_core_evidence_boundary_does_not_invent_cpu_ram_or_posture_findings(self):
        from berga_sentinel.models import AuditResult, Device
        from berga_sentinel.rules import evaluate_rules
        from berga_sentinel.risk import classify_risks
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        projection = self.processor.get_inventory(self.principal)
        device = Device(ip='192.0.2.1', agent_id=projection.agent_id, endpoint_id=projection.endpoint_id,
                        evidence=list(projection.evidence_for_analysis()))
        result = AuditResult(scope='192.0.2.0/24', devices=[device])
        evaluate_rules(result)
        classify_risks(result)
        self.assertEqual(result.findings, [])
        self.assertEqual(device.findings, [])
        self.assertEqual(projection.analysis_state, 'not_analyzed')

    def test_missing_projection_migration_never_happens_implicitly(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute('DROP TABLE inventory_observations')
            db.execute('DROP TABLE inventory_snapshots')
            db.execute('DROP TABLE projection_migrations')
        with self.assertRaises(ProjectionIntegrityError):
            self.processor.process(self.principal, self.item.snapshot_id)
        self.assertEqual(self.source()['state'], 'pending')
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='projection_migrations'").fetchone())

    def test_explicit_migration_is_repeatable_and_preserves_ingestion_schema(self):
        self.persist()
        before = self.source()
        initialize_processing(self.repository)
        require_migrated(self.repository)
        self.assertEqual(before, self.source())
        with self.repository._connection() as db:
            db.execute("UPDATE projection_migrations SET checksum='FICTITIOUS UNKNOWN'")
        with self.assertRaises(ProjectionIntegrityError):
            initialize_processing(self.repository)
        self.assertEqual(before, self.source())

    def test_migration_failure_rolls_back_new_tables_and_processor_never_migrates(self):
        database = Path(self.temporary.name) / 'migration-fixture.sqlite3'
        repository = AuthenticatedSnapshotRepository(database)
        repository.initialize()
        migrate(repository)
        with patch.dict(TABLES, {'fixture_invalid': 'INVALID SQL'}):
            with self.assertRaises(StorageUnavailable):
                initialize_processing(repository)
        with repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='inventory_snapshots'").fetchone())
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='projection_migrations'").fetchone())
            with self.assertRaises(ProjectionIntegrityError):
                from berga_sentinel.backend.processing_storage import require_processing_schema
                require_processing_schema(db)
        initialize_processing(repository)


if __name__ == '__main__':
    unittest.main()
