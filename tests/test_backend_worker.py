"""Bounded internal worker with synthetic snapshots and temporary SQLite only."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_backend_analysis as analysis_fixtures
from berga_sentinel.backend.analysis import CentralRiskAnalyzer
from berga_sentinel.backend.analysis_models import AnalysisState
from berga_sentinel.backend.models import StorageUnavailable, StorageCapacityExceeded, UnauthorizedAgent
from berga_sentinel.backend.worker import SnapshotWorker
from berga_sentinel.backend.worker_models import WorkerPolicy, WorkerIntegrityError, LeaseLost
from berga_sentinel.backend.worker_storage import initialize_worker


class WorkerTests(unittest.TestCase):
    register = analysis_fixtures.AnalysisTests.register
    persist = analysis_fixtures.AnalysisTests.persist
    source = analysis_fixtures.AnalysisTests.source

    def setUp(self):
        analysis_fixtures.AnalysisTests.setUp(self)
        initialize_worker(self.repository)
        self.tick = self.reference.timestamp()
        self.policy = WorkerPolicy(max_attempts=3, base_seconds=10, max_seconds=30, lease_seconds=5)
        self.worker = self.new_worker()

    def new_worker(self, policy=None):
        return SnapshotWorker(self.repository, policy=policy or self.policy,
                              analyzer=CentralRiskAnalyzer(self.repository), clock=lambda: self.tick)

    def task(self, item=None, principal=None):
        item, principal = item or self.item, principal or self.principal
        with self.repository._connection() as db:
            row = db.execute('''SELECT * FROM worker_tasks WHERE client_id=? AND agent_id=? AND snapshot_id=? AND analysis_id=?''',
                (principal.client_id, principal.agent_id, item.snapshot_id, self.analyzer.analysis_id)).fetchone()
            return dict(row) if row else None

    def counts(self):
        with self.repository._connection() as db:
            return tuple(db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]
                         for table in ('inventory_snapshots', 'risk_analyses', 'worker_tasks'))

    def query(self):
        return self.analyzer.get_analysis(self.principal, snapshot_id=self.item.snapshot_id,
                                         reference_time=self.reference)

    def test_pending_snapshot_runs_projection_then_analysis(self):
        self.persist()
        self.assertEqual(self.source()['state'], 'pending')
        metrics = self.worker.run_batch(self.principal)
        self.assertEqual((metrics.discovered, metrics.attempts, metrics.processed), (1, 1, 1))
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(self.source()['state'], 'processed')
        self.assertEqual(self.query().analysis.state, AnalysisState.COMPLETED)
        task = self.task()
        self.assertEqual((task['state'], task['phase'], task['outcome']), ('done', 'analysis', 'completed'))
        self.assertIsNone(task['lease_token'])
        self.assertEqual(metrics.pending, 0)

    def test_reexecution_does_not_duplicate_or_reset_budget(self):
        self.persist()
        self.worker.run_batch(self.principal)
        original = self.query().analysis
        metrics = self.new_worker().run_batch(self.principal)
        self.assertEqual((metrics.attempts, metrics.processed, metrics.discovered), (0, 0, 0))
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(self.task()['attempts'], 1)
        self.assertEqual(self.query().analysis, original)

    def test_findings_survive_reexecution_without_duplication(self):
        analysis_fixtures.AnalysisTests.unsafe(self)
        self.persist()
        self.worker.run_batch(self.principal)
        first = self.query().analysis
        self.assertEqual(len(first.findings), 2)
        self.assertEqual(self.new_worker().run_batch(self.principal).attempts, 0)
        self.assertEqual(self.query().analysis, first)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_unauthenticated_snapshots_never_become_worker_tasks(self):
        self.service.ingest(self.item.to_json())
        result = self.worker.run_batch(self.principal)
        self.assertEqual((result.discovered, result.attempts, result.pending), (0, 0, 0))
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_bounded_batch_discovers_and_claims_at_most_limit(self):
        items = [replace(self.item, snapshot_id=str(uuid4())) for _ in range(4)]
        for item in items:
            self.persist(item)
        first = self.worker.run_batch(self.principal, limit=2)
        second = self.worker.run_batch(self.principal, limit=2)
        third = self.worker.run_batch(self.principal, limit=2)
        self.assertEqual((first.discovered, first.attempts, first.processed), (2, 2, 2))
        self.assertEqual((first.pending, first.unregistered), (2, 2))
        self.assertEqual((second.attempts, second.processed, third.attempts), (2, 2, 0))
        self.assertEqual(self.counts(), (4, 4, 4))

    def test_concurrent_workers_share_one_claim_and_one_result(self):
        self.persist()
        def run(_):
            return self.new_worker().run_batch(self.principal)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(run, range(8)))
        self.assertEqual(sum(m.attempts for m in results), 1)
        self.assertEqual(sum(m.processed for m in results), 1)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_scopes_do_not_discover_process_or_report_other_client(self):
        self.persist()
        self.persist(self.other_item, self.other)
        self.worker.run_batch(self.principal)
        self.assertIsNone(self.task(self.other_item, self.other))
        self.assertEqual(self.worker.status(self.other)['total_attempts'], 0)
        self.assertIsNone(self.analyzer.get_analysis(self.other))
        other = self.new_worker().run_batch(self.other)
        self.assertEqual(other.processed, 1)
        self.assertEqual(self.counts(), (2, 2, 2))
        with self.assertRaises(UnauthorizedAgent):
            self.worker.run_batch(replace(self.principal, client_id=self.other.client_id))

    def test_projection_transaction_failure_rolls_back_then_recovers_after_backoff(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute("""CREATE TRIGGER fixture_failure BEFORE INSERT ON inventory_observations
                WHEN NEW.field_path='inventory.cpu' BEGIN SELECT RAISE(ABORT,'FICTITIOUS PRIVATE FAILURE'); END""")
        failed = self.worker.run_batch(self.principal)
        self.assertEqual((failed.transient_failures, failed.processed), (1, 0))
        self.assertEqual(self.counts(), (0, 0, 1))
        self.assertEqual(self.source()['state'], 'pending')
        self.assertEqual(self.task()['state'], 'retry_wait')
        self.assertEqual(self.worker.run_batch(self.principal).attempts, 0)
        with self.repository._connection() as db:
            db.execute('DROP TRIGGER fixture_failure')
        self.tick += 10
        self.assertEqual(self.new_worker().run_batch(self.principal).processed, 1)
        self.assertEqual(self.task()['attempts'], 2)

    def test_analysis_failure_preserves_projection_and_retries_only_analysis(self):
        self.persist()
        with patch('berga_sentinel.backend.analysis.classify_risks', side_effect=RuntimeError('PRIVATE FIXTURE ERROR')):
            failed = self.worker.run_batch(self.principal)
        self.assertEqual(failed.transient_failures, 1)
        projection = self.processor.get_inventory(self.principal)
        self.assertEqual(self.query().analysis.state, AnalysisState.FAILED)
        self.assertEqual((self.task()['phase'], self.task()['state']), ('analysis', 'retry_wait'))
        self.tick += 10
        recovered = self.worker.run_batch(self.principal)
        self.assertEqual(recovered.processed, 1)
        self.assertEqual(self.processor.get_inventory(self.principal), projection)
        self.assertEqual(self.query().analysis.state, AnalysisState.COMPLETED)
        self.assertEqual(self.query().analysis.attempts, 2)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_analysis_storage_failure_retains_projection_without_completed_task(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute("""CREATE TRIGGER fixture_failure BEFORE INSERT ON risk_analyses
                BEGIN SELECT RAISE(ABORT,'FICTITIOUS WRITE FAILURE'); END""")
        self.assertEqual(self.worker.run_batch(self.principal).transient_failures, 1)
        self.assertEqual(self.counts(), (1, 0, 1))
        self.assertEqual(self.task()['phase'], 'analysis')
        self.assertIsNone(self.query())
        with self.repository._connection() as db:
            db.execute('DROP TRIGGER fixture_failure')
        self.tick += 10
        self.assertEqual(self.worker.run_batch(self.principal).processed, 1)

    def test_interruption_after_projection_is_recovered_without_duplicate_projection(self):
        self.persist()
        with patch.object(self.worker.analyzer, 'analyze', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.worker.run_batch(self.principal)
        projection = self.processor.get_inventory(self.principal)
        self.assertEqual(self.counts(), (1, 0, 1))
        self.assertEqual(self.task()['state'], 'analyzing')
        self.assertEqual(self.new_worker().run_batch(self.principal).attempts, 0)
        self.tick += 10
        recovered = self.new_worker().run_batch(self.principal)
        self.assertEqual((recovered.recovered_leases, recovered.processed), (1, 1))
        self.assertEqual(self.processor.get_inventory(self.principal), projection)

    def test_interruption_after_analysis_commit_preserves_result_and_recovers(self):
        self.persist()
        with patch.object(self.worker, '_settle', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.worker.run_batch(self.principal)
        result = self.query().analysis
        self.assertEqual(self.task()['state'], 'analyzing')
        self.tick += 10
        recovered = self.new_worker().run_batch(self.principal)
        self.assertEqual((recovered.processed, recovered.recovered_leases), (1, 1))
        self.assertEqual(self.query().analysis, result)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_expired_lease_is_fenced_from_successor(self):
        self.persist()
        self.worker.discover(self.principal)
        old = self.worker._claim(self.principal, [])
        self.tick += 10
        successor = self.new_worker()
        new = successor._claim(self.principal, [])
        self.assertNotEqual(old['token'], new['token'])
        self.assertTrue(new['recovered'])
        with self.assertRaises(LeaseLost):
            self.worker._checkpoint(self.principal, old)
        with self.assertRaises(LeaseLost):
            self.worker._settle(self.principal, old, outcome='completed')
        self.assertEqual(self.task()['lease_token'], new['token'])

    def test_lease_expiring_during_stage_does_not_mark_task_done(self):
        self.persist()
        original = self.worker.processor.process
        def slow(*args, **kwargs):
            result = original(*args, **kwargs)
            self.tick += 10
            return result
        with patch.object(self.worker.processor, 'process', side_effect=slow):
            lost = self.worker.run_batch(self.principal)
        self.assertEqual((lost.lease_losses, lost.processed), (1, 0))
        self.assertIsNone(self.query())
        self.assertEqual(self.counts(), (1, 0, 1))
        self.assertEqual(self.new_worker().run_batch(self.principal).processed, 1)

    def test_backoff_exponential_budget_and_no_rearm(self):
        self.persist()
        with patch('berga_sentinel.backend.analysis.classify_risks', side_effect=RuntimeError('FICTITIOUS FAILURE')):
            first = self.worker.run_batch(self.principal)
            self.assertEqual(first.next_delay_seconds, 10)
            for _ in range(5):
                self.assertEqual(self.worker.run_batch(self.principal).attempts, 0)
            self.tick += 10
            second = self.worker.run_batch(self.principal)
            self.assertEqual(second.next_delay_seconds, 20)
            self.tick += 20
            third = self.worker.run_batch(self.principal)
        self.assertEqual(third.exhausted_total, 1)
        self.assertEqual(self.task()['attempts'], 3)
        self.tick += 1000
        self.assertEqual(self.new_worker().run_batch(self.principal).attempts, 0)
        self.assertEqual(self.query().analysis.state, AnalysisState.FAILED)

    def test_last_uncertain_attempt_exhausts_on_lease_recovery(self):
        self.persist()
        worker = self.new_worker(WorkerPolicy(max_attempts=1, base_seconds=10, max_seconds=30, lease_seconds=5))
        with patch.object(worker.processor, 'process', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                worker.run_batch(self.principal)
        self.tick += 10
        result = worker.run_batch(self.principal)
        self.assertEqual((result.attempts, result.exhausted_total), (0, 1))
        self.assertEqual(self.source()['state'], 'pending')

    def test_invalid_snapshot_is_permanent_and_never_analyzed(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET content=? WHERE snapshot_id=?',
                       (b'FICTITIOUS CORRUPTION', self.item.snapshot_id))
        result = self.worker.run_batch(self.principal)
        self.assertEqual((result.permanent_failures, result.blocked_total, result.processed), (1, 1, 0))
        self.assertEqual(self.task()['error_code'], 'snapshot_invalid')
        self.assertEqual(self.source()['state'], 'failed')
        self.assertEqual(self.counts(), (0, 0, 1))
        self.assertEqual(self.worker.run_batch(self.principal).attempts, 0)

    def test_corrupted_existing_projection_is_blocked_without_overwrite(self):
        self.persist()
        self.processor.process(self.principal, self.item.snapshot_id)
        with self.repository._connection() as db:
            db.execute("UPDATE inventory_observations SET value_json='0' WHERE field_path='inventory.cpu'")
        self.assertEqual(self.worker.run_batch(self.principal).permanent_failures, 1)
        self.assertEqual(self.task()['error_code'], 'projection_integrity')
        self.assertEqual(self.counts(), (1, 0, 1))

    def test_partial_and_non_analyzable_data_are_not_processing_failures(self):
        self.persist(self.other_item, self.other)  # fixture has only two firewall profiles
        partial = self.worker.run_batch(self.other)
        self.assertEqual((partial.processed, partial.partial, partial.transient_failures), (1, 1, 0))
        self.persist()
        self.tick += 2 * 86400
        stale = self.worker.run_batch(self.principal)
        self.assertEqual((stale.processed, stale.not_analyzable, stale.permanent_failures), (1, 1, 0))
        self.assertEqual(self.task()['outcome'], 'not_analyzable')

    def test_metrics_contain_only_aggregate_numbers_not_identifiers_or_inventory(self):
        self.persist()
        metrics = asdict(self.worker.run_batch(self.principal))
        self.assertTrue(all(type(v) in (int, float, bool) or v is None for v in metrics.values()))
        serialized = json.dumps(metrics)
        for secret in (self.principal.client_id, self.principal.endpoint_id, self.principal.agent_id,
                       self.item.snapshot_id, self.principal.subject, 'TEST-PC', 'Test CPU', str(self.database)):
            self.assertNotIn(secret, serialized)
        self.assertGreaterEqual(metrics['duration_seconds'], 0)

    def test_claim_commit_failure_reserves_no_budget_and_can_retry(self):
        self.persist()
        self.worker.discover(self.principal)
        connect = sqlite3.connect
        class Failure(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('FICTITIOUS CLAIM COMMIT')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                self.worker._claim(self.principal, [])
        self.assertEqual((self.task()['state'], self.task()['attempts']), ('ready', 0))
        self.assertEqual(self.worker.run_batch(self.principal).processed, 1)

    def test_uncertain_claim_commit_is_retained_for_lease_recovery(self):
        self.persist()
        self.worker.discover(self.principal)
        connect = sqlite3.connect
        class Failure(sqlite3.Connection):
            def commit(self):
                super().commit()
                raise sqlite3.OperationalError('FICTITIOUS AFTER COMMIT')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                self.worker._claim(self.principal, [])
        self.assertEqual((self.task()['state'], self.task()['attempts']), ('projecting', 1))
        self.tick += 10
        self.assertEqual(self.new_worker().run_batch(self.principal).recovered_leases, 1)

    def test_finish_transaction_failure_retains_analysis_and_can_resume(self):
        self.persist()
        original = self.worker._settle
        with patch.object(self.worker, '_settle', side_effect=StorageUnavailable('Storage unavailable')):
            result = self.worker.run_batch(self.principal)
        self.assertEqual((result.infrastructure_failures, result.processed), (1, 0))
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(self.task()['state'], 'analyzing')
        self.tick += 10
        self.assertEqual(self.worker.run_batch(self.principal).processed, 1)

    def test_storage_failure_marks_metrics_unavailable_not_zero_pending(self):
        with patch.object(self.repository, '_connection', side_effect=StorageUnavailable('Storage unavailable')):
            metrics = self.worker.run_batch(self.principal)
        self.assertFalse(metrics.metrics_available)
        self.assertIsNone(metrics.pending)
        self.assertIsNone(metrics.total_attempts)
        self.assertEqual(metrics.infrastructure_failures, 1)

    def test_policy_change_cannot_reset_attempts_or_backoff(self):
        self.persist()
        self.worker.discover(self.principal)
        changed = self.new_worker(WorkerPolicy(max_attempts=10))
        with self.assertRaises(WorkerIntegrityError):
            changed.run_batch(self.principal)
        self.assertEqual(self.task()['attempts'], 0)

    def test_revocation_aborts_without_crossing_scope(self):
        self.persist()
        self.worker.discover(self.principal)
        with self.repository._connection() as db:
            db.execute('UPDATE credentials SET enabled=0 WHERE fingerprint=?', (self.principal.subject,))
        with self.assertRaises(UnauthorizedAgent):
            self.worker.run_batch(self.principal)
        self.assertEqual(self.task()['attempts'], 0)

    def test_clock_rollback_delays_retry_and_never_spins(self):
        self.persist()
        with patch.object(self.worker.processor, 'process', side_effect=StorageCapacityExceeded('Storage capacity exceeded')):
            self.worker.run_batch(self.principal)
        self.tick -= 100
        result = self.worker.run_batch(self.principal)
        self.assertEqual(result.attempts, 0)
        self.assertEqual(result.next_delay_seconds, 110)

    def test_migration_is_explicit_repeatable_and_commit_failure_rolls_back(self):
        initialize_worker(self.repository)
        self.persist()
        source = self.source()
        with self.repository._connection() as db:
            db.execute('DROP TABLE worker_tasks')
            db.execute('DROP TABLE worker_migrations')
        with self.assertRaises(WorkerIntegrityError):
            self.worker.run_batch(self.principal)
        connect = sqlite3.connect
        class Failure(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('FICTITIOUS MIGRATION COMMIT')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                initialize_worker(self.repository)
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='worker_tasks'").fetchone())
        self.assertEqual(source, self.source())
        initialize_worker(self.repository)
        self.assertEqual(self.worker.run_batch(self.principal).processed, 1)

    def test_invalid_limits_and_policy_are_rejected_before_task_creation(self):
        for limit in (True, 0, 129):
            with self.assertRaises(ValueError):
                self.worker.run_batch(self.principal, limit=limit)
        for kwargs in ({'max_attempts': 0}, {'base_seconds': float('nan')}, {'lease_seconds': 0}, {'max_attempts': True}):
            with self.assertRaises(ValueError):
                WorkerPolicy(**kwargs)
        worker = SnapshotWorker(self.repository, clock=lambda: float('nan'))
        with self.assertRaises(ValueError):
            worker.run_batch(self.principal)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_each_task_is_attempted_once_per_batch_even_with_advancing_clock(self):
        self.persist()
        def fail(*args, **kwargs):
            self.tick += 100
            raise RuntimeError('FICTITIOUS TRANSIENT ERROR')
        with patch.object(self.worker.processor, 'process', side_effect=fail):
            result = self.worker.run_batch(self.principal, limit=128)
        # The stage lost its lease; this pass cannot reclaim itself and spin.
        self.assertEqual((result.attempts, result.lease_losses), (1, 1))
        self.assertEqual(self.task()['attempts'], 1)

    def test_corrupt_task_metadata_fails_closed_without_running_stages(self):
        self.persist()
        self.worker.discover(self.principal)
        with self.repository._connection() as db:
            db.execute("UPDATE worker_tasks SET lease_until=100 WHERE state='ready'")
        with patch.object(self.worker.processor, 'process') as process:
            with self.assertRaises(WorkerIntegrityError):
                self.worker.run_batch(self.principal)
            process.assert_not_called()

    def test_backoff_is_capped(self):
        self.assertEqual([self.policy.delay(n) for n in range(1, 6)], [10, 20, 30, 30, 30])


if __name__ == '__main__':
    unittest.main()
