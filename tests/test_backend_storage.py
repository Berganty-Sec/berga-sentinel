"""Transactional persistence tests with isolated temporary SQLite databases."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from test_agent import snapshot
from berga_sentinel.backend.ingestion import prepare_snapshot
from berga_sentinel.backend.models import SnapshotConflict, StorageCapacityExceeded, StorageUnavailable
from berga_sentinel.backend.storage import SQLiteSnapshotRepository, StorageLimits


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'fictitious.sqlite3'
        self.repository = SQLiteSnapshotRepository(self.path)
        self.repository.initialize()
        self.item = prepare_snapshot(snapshot().to_json())

    def test_restart_retains_payload_timestamps_and_pending_state(self):
        receipt = self.repository.save(self.item)
        restarted = SQLiteSnapshotRepository(self.path)
        restarted.initialize()
        row = restarted.get(self.item.agent_id, self.item.snapshot_id)
        self.assertEqual(row['content'], self.item.content)
        self.assertEqual(row['digest'], self.item.digest)
        self.assertEqual(row['received_at'], receipt.received_at)
        self.assertEqual(row['started_at'], self.item.started_at)
        self.assertEqual(row['completed_at'], self.item.completed_at)
        self.assertEqual(row['state'], 'pending')
        self.assertEqual(row['authenticated'], 0)
        self.assertIsNone(row['processed_at'])
        self.assertIsNone(row['processing_error_code'])
        self.assertFalse(restarted.save(self.item).created)

    def test_concurrent_duplicates_across_repository_instances(self):
        def send(_):
            return SQLiteSnapshotRepository(self.path).save(self.item)
        with ThreadPoolExecutor(max_workers=8) as pool:
            receipts = list(pool.map(send, range(20)))
        self.assertEqual(sum(r.created for r in receipts), 1)
        self.assertEqual(len({r.received_at for r in receipts}), 1)

    def test_conflict_does_not_modify_original(self):
        self.repository.save(self.item)
        raw = json.loads(self.item.content)
        raw['identity']['hostname']['value'] = 'FICTIONAL-OTHER'
        with self.assertRaises(SnapshotConflict):
            self.repository.save(prepare_snapshot(json.dumps(raw).encode()))
        self.assertEqual(self.repository.get(self.item.agent_id, self.item.snapshot_id)['content'], self.item.content)

    def test_same_snapshot_id_for_different_agents_is_separate(self):
        raw = json.loads(self.item.content)
        raw['identity']['agent_id']['value'] = str(uuid4())
        other = prepare_snapshot(json.dumps(raw).encode())
        self.assertTrue(self.repository.save(self.item).created)
        self.assertTrue(self.repository.save(other).created)

    def test_concurrent_conflicts_have_one_winner_and_no_overwrite(self):
        raw = json.loads(self.item.content)
        raw['identity']['hostname']['value'] = 'FICTIONAL-CONFLICT'
        other = prepare_snapshot(json.dumps(raw).encode())
        def send(item):
            try:
                return self.repository.save(item).created
            except SnapshotConflict:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(send, [self.item, other] * 8))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(None), 8)
        row = self.repository.get(self.item.agent_id, self.item.snapshot_id)
        self.assertIn(row['content'], (self.item.content, other.content))

    def test_record_capacity_is_atomic_under_concurrency(self):
        limits = StorageLimits(max_records=1)
        items = [prepare_snapshot(snapshot().to_json()) for _ in range(8)]
        def send(item):
            try:
                return SQLiteSnapshotRepository(self.path, limits).save(item).created
            except StorageCapacityExceeded:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(send, items)), 1)

    def test_payload_capacity_and_duplicate_at_capacity(self):
        repository = SQLiteSnapshotRepository(self.path, StorageLimits(max_payload_bytes=len(self.item.content)))
        self.assertTrue(repository.save(self.item).created)
        self.assertFalse(repository.save(self.item).created)
        with self.assertRaises(StorageCapacityExceeded):
            repository.save(prepare_snapshot(snapshot().to_json()))

    def test_physical_database_limit_and_rollback(self):
        repository = SQLiteSnapshotRepository(self.path, StorageLimits(max_database_bytes=65536))
        # Valid fixture with a bounded but large software inventory.
        raw = json.loads(self.item.content)
        template = raw['software'][0]
        rows = []
        for i in range(100):
            row = json.loads(json.dumps(template))
            row['name']['value'] = f'Fictional product {i}'
            row['version']['value'] = 'x' * 2000
            rows.append(row)
        raw['software'] = rows
        raw['software_status']['value'] = len(rows)
        large = prepare_snapshot(json.dumps(raw).encode())
        with self.assertRaises(StorageUnavailable):
            repository.save(large)
        self.assertIsNone(repository.get(large.agent_id, large.snapshot_id))
        self.assertTrue(repository.save(self.item).created)
        self.assertLessEqual(self.path.stat().st_size, 65536)

    def test_existing_database_above_physical_budget_is_rejected(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('CREATE TABLE padding (content BLOB)')
            db.execute('INSERT INTO padding VALUES (?)', (b'x' * 100000,))
            db.commit()
        with self.assertRaises(StorageCapacityExceeded):
            SQLiteSnapshotRepository(self.path, StorageLimits(max_database_bytes=65536)).initialize()

    def test_locked_database_has_bounded_sanitized_failure(self):
        repository = SQLiteSnapshotRepository(self.path, StorageLimits(busy_timeout_seconds=0.02))
        with closing(sqlite3.connect(self.path)) as lock:
            lock.execute('BEGIN IMMEDIATE')
            with self.assertRaisesRegex(StorageUnavailable, '^Storage unavailable$'):
                repository.save(self.item)
            lock.rollback()
        self.assertIsNone(repository.get(self.item.agent_id, self.item.snapshot_id))

    def test_commit_failure_rolls_back_and_never_acknowledges(self):
        class FailingCommit(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('fictional sensitive database detail')
        connect = sqlite3.connect
        def failing_connect(*args, **kwargs):
            return connect(*args, **kwargs, factory=FailingCommit)
        with patch('berga_sentinel.backend.storage.sqlite3.connect', side_effect=failing_connect):
            with self.assertRaisesRegex(StorageUnavailable, '^Storage unavailable$'):
                self.repository.save(self.item)
        self.assertIsNone(self.repository.get(self.item.agent_id, self.item.snapshot_id))
        self.assertTrue(self.repository.save(self.item).created)

    def test_failed_insert_rolls_back_and_same_snapshot_can_be_retried(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON snapshots "
                       "BEGIN SELECT RAISE(ABORT, 'fictional insert failure'); END")
            db.commit()
        with self.assertRaisesRegex(StorageUnavailable, '^Storage unavailable$'):
            self.repository.save(self.item)
        self.assertIsNone(self.repository.get(self.item.agent_id, self.item.snapshot_id))
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DROP TRIGGER fail_insert')
            db.commit()
        receipt = self.repository.save(self.item)
        self.assertTrue(receipt.created)
        self.assertEqual(self.repository.get(self.item.agent_id, self.item.snapshot_id)['content'],
                         self.item.content)
        duplicate = self.repository.save(self.item)
        self.assertFalse(duplicate.created)
        self.assertEqual(duplicate.received_at, receipt.received_at)

    def test_missing_parent_and_corrupt_database_are_sanitized(self):
        with self.assertRaises(StorageUnavailable):
            SQLiteSnapshotRepository(self.path / 'missing.sqlite3').initialize()
        corrupt = self.path.parent / 'corrupt.sqlite3'
        corrupt.write_bytes(b'fictitious invalid database')
        with self.assertRaises(StorageUnavailable):
            SQLiteSnapshotRepository(corrupt).initialize()

    def test_queries_are_parameterized(self):
        self.repository.save(self.item)
        self.assertIsNone(self.repository.get("' OR 1=1 --", self.item.snapshot_id))
        self.assertIsNotNone(self.repository.get(self.item.agent_id, self.item.snapshot_id))

    def test_invalid_limits(self):
        for options in ({'max_records': True}, {'max_payload_bytes': 0},
                        {'max_database_bytes': 100}, {'busy_timeout_seconds': float('nan')}):
            with self.assertRaises(ValueError):
                StorageLimits(**options)
