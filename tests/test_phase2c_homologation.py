"""Migration/rollback preparation: isolated queues, injected faults, no networking."""
from contextlib import closing
from dataclasses import replace
import hashlib
import importlib.util
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import test_phase2c_queue as queue_tests
from test_phase2c_queue import fixture, context, transport
from berga_sentinel.agent.queue import SnapshotQueue, SCHEMA, QueueIntegrityError, QueueStorageError
from berga_sentinel.agent.retry import RetryPolicy, retry_due


class V1QueueContract(SnapshotQueue):
    """Frozen pre-backoff schema gate; does not duplicate the spool implementation."""
    def _validate_database(self):
        self._ready()
        tables = dict(self.connection.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL"))
        if tables != SCHEMA:
            raise QueueIntegrityError('queue_schema_incompatible')
        if self.connection.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise QueueIntegrityError('queue_database_corrupt')
        if self.connection.execute('SELECT version,context FROM queue_metadata').fetchall() != [(1, self._context_json())]:
            raise QueueIntegrityError('queue_context_incompatible')


class FaultConnection:
    def __init__(self, connection, prefix, *, after=False):
        self.connection, self.prefix, self.after = connection, prefix, after
    def __getattr__(self, name):
        return getattr(self.connection, name)
    def execute(self, sql, *args):
        if sql.startswith(self.prefix):
            if self.after:
                self.connection.execute(sql, *args)
            raise sqlite3.OperationalError('Fictional migration interruption')
        return self.connection.execute(sql, *args)


class HomologationTests(unittest.TestCase):
    open = queue_tests.QueueTests.open

    def setUp(self):
        queue_tests.QueueTests.setUp(self)
        for target in ('berga_sentinel.agent.runtime.collect_snapshot',
                       'berga_sentinel.agent.collectors.windows.WindowsCollector.collect',
                       'berga_sentinel.agent.transport.https.request',
                       'berga_sentinel.agent.transport.winhttp.request'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.policy = RetryPolicy(max_attempts=2, base_seconds=10, jitter=0)
        self.tick = 1000

    def replay(self, queue, sender=None, gate=lambda: None):
        return retry_due(queue, sender or transport(), self.policy, authorized=True,
                         before_send=gate, clock=lambda: self.tick)

    def records(self, queue):
        return queue.connection.execute('SELECT * FROM entries ORDER BY snapshot_id').fetchall()

    def seed(self, queue):
        items = [replace(fixture(), snapshot_id=str(uuid4())) for _ in range(3)]
        for item in items:
            queue.enqueue(queue.reserve(), item)
        queue.deliver_once(items[1].snapshot_id, transport())
        queue.connection.execute("UPDATE entries SET state='blocked',error='payload_integrity_failed' WHERE snapshot_id=?",
                                 (items[2].snapshot_id,))
        return items

    def migrate_without_post(self, queue):
        # Current activation API migrates before attempting replay. Pause at the
        # second gate to prove migration preserves every preexisting entry field.
        gate = Mock(side_effect=[None, ValueError('Fictional pause before send')])
        requester = Mock()
        with self.assertRaises(ValueError):
            self.replay(queue, transport(requester), gate)
        requester.assert_not_called()

    def test_v1_to_v2_preserves_all_entry_fields_and_existing_reservations(self):
        with self.open() as queue:
            self.seed(queue)
            reservation = queue.reserve()
            original = self.records(queue)
            self.migrate_without_post(queue)
            self.assertEqual(self.records(queue), original)
            self.assertEqual(queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 2)
            self.assertEqual(queue.connection.execute('SELECT id FROM reservations').fetchall(), [(reservation,)])
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM retry_schedule').fetchone()[0], 0)
        with self.open() as queue:
            self.assertEqual(self.records(queue), original)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1, 'blocked': 1, 'pending': 1})

    def test_interrupted_migration_before_commit_restores_v1_and_retries_cleanly(self):
        with self.open() as queue:
            self.seed(queue)
            original = self.records(queue)
            connection = queue.connection
            queue.connection = FaultConnection(connection, 'UPDATE queue_metadata')
            try:
                with self.assertRaises(QueueStorageError):
                    self.replay(queue)
            finally:
                queue.connection = connection
            self.assertEqual(self.records(queue), original)
            self.assertEqual(connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 1)
            self.assertEqual(dict(connection.execute('SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL')), SCHEMA)
        with self.open() as queue:
            self.migrate_without_post(queue)
            self.assertEqual(self.records(queue), original)

    def test_commit_uncertainty_requires_reopen_and_preserves_complete_v2(self):
        requester = Mock()
        with self.open() as queue:
            self.seed(queue)
            original = self.records(queue)
            connection = queue.connection
            queue.connection = FaultConnection(connection, 'COMMIT', after=True)
            try:
                with self.assertRaises(QueueStorageError):
                    self.replay(queue, transport(requester))
                with self.assertRaisesRegex(QueueStorageError, 'queue_session_invalidated'):
                    queue.inspect()
            finally:
                queue.connection = connection
        requester.assert_not_called()
        with self.open() as queue:
            self.assertEqual(self.records(queue), original)
            self.assertEqual(queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 2)
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM retry_schedule').fetchone()[0], 0)

    def test_old_schema_gate_accepts_v1_then_refuses_v2_without_mutation(self):
        with self.open() as queue:
            self.seed(queue)
        with V1QueueContract(self.path, context()) as queue:
            original = self.records(queue)
        with self.open() as queue:
            self.migrate_without_post(queue)
        database = self.path / 'queue.sqlite3'
        digest = hashlib.sha256(database.read_bytes()).hexdigest()
        with self.assertRaisesRegex(QueueIntegrityError, 'queue_schema_incompatible'):
            with V1QueueContract(self.path, context()):
                self.fail('Legacy reader must reject v2 before recovery')
        self.assertEqual(hashlib.sha256(database.read_bytes()).hexdigest(), digest)
        with self.open() as queue:
            self.assertEqual(self.records(queue), original)

    def test_preserved_legacy_source_refuses_v2_before_recovery(self):
        legacy = Path(__file__).resolve().parent / 'fixtures/legacy_queue_v1.py'
        self.assertTrue(legacy.is_file(), 'Required hash-pinned historical v1 fixture missing')
        self.assertEqual(hashlib.sha256(legacy.read_bytes()).hexdigest(),
                         'd1bf5eef36a4d04838c2b58108be602c770f2f7d6d7800c449050c3d47e605f8')
        spec = importlib.util.spec_from_file_location('berga_sentinel.agent._homologation_legacy_queue', legacy)
        module = importlib.util.module_from_spec(spec)
        # Source was inspected, hash-pinned and has no startup/import-time I/O.
        spec.loader.exec_module(module)
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
        binding = module.QueueContext(**vars(context()))
        with module.SnapshotQueue(self.path, binding):
            pass
        with self.open() as queue:
            self.migrate_without_post(queue)
        database = self.path / 'queue.sqlite3'
        digest = hashlib.sha256(database.read_bytes()).hexdigest()
        with self.assertRaisesRegex(module.QueueIntegrityError, 'queue_schema_incompatible'):
            with module.SnapshotQueue(self.path, binding):
                self.fail('Archived v1 code must not open v2')
        self.assertEqual(hashlib.sha256(database.read_bytes()).hexdigest(), digest)
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_verified_preupgrade_backup_restores_v1_only_to_new_isolated_directory(self):
        backup = self.root / 'preupgrade.sqlite3'
        with self.open() as queue:
            self.seed(queue)
            original = self.records(queue)
            with closing(sqlite3.connect(backup)) as destination:
                queue.connection.backup(destination)
            self.migrate_without_post(queue)
        backup_hash = hashlib.sha256(backup.read_bytes()).hexdigest()
        # Provision an independent private destination; never overwrite the v2 queue.
        restored = self.root / 'restored-v1'
        with SnapshotQueue(restored, context()) as queue:
            with closing(sqlite3.connect(backup)) as source:
                source.backup(queue.connection)
        with V1QueueContract(restored, context()) as queue:
            self.assertEqual(self.records(queue), original)
            self.assertEqual(queue.connection.execute('PRAGMA quick_check').fetchall(), [('ok',)])
        self.assertEqual(hashlib.sha256(backup.read_bytes()).hexdigest(), backup_hash)
        with self.open() as queue:
            self.assertEqual(queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 2)
            self.assertEqual(self.records(queue), original)

    def test_backup_cannot_replace_postupgrade_pending_or_retry_budget(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            before = self.records(queue)
            self.replay(queue, transport(lambda *args, **kwargs: (503, b'{}')))
            new = replace(fixture(), snapshot_id=str(uuid4()))
            queue.enqueue(queue.reserve(), new)
            after = self.records(queue)
            self.assertNotEqual(before, after)
            self.assertEqual(len(after), 2)
            self.assertEqual(queue.connection.execute('SELECT attempts FROM retry_schedule').fetchall(), [(1,)])
        with self.open() as queue:
            self.assertEqual(self.records(queue), after)
            self.assertEqual(self.replay(queue)['attempted'], 0)

    def test_interruption_at_final_attempt_never_rearms_after_restart(self):
        policy = RetryPolicy(max_attempts=1, base_seconds=10, jitter=0)
        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt()
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            original = queue.connection.execute('SELECT snapshot_id,payload,digest FROM entries').fetchone()
            with self.assertRaises(KeyboardInterrupt):
                retry_due(queue, transport(interrupted), policy, authorized=True,
                          before_send=lambda: None, clock=lambda: self.tick)
        requester = Mock()
        self.tick += 10000
        with self.open() as queue:
            result = retry_due(queue, transport(requester), policy, authorized=True,
                               before_send=lambda: None, clock=lambda: self.tick)
            self.assertEqual(result['attempted'], 0)
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.connection.execute('SELECT snapshot_id,payload,digest FROM entries').fetchone(), original)
            self.assertEqual(queue.connection.execute('SELECT attempts FROM retry_schedule').fetchone()[0], 1)
        requester.assert_not_called()
