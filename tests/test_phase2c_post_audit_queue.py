"""Adversarial policy and SQLite failures. No laboratory data or native transport."""
from dataclasses import replace
import sqlite3
import traceback
import unittest
from unittest.mock import Mock
from uuid import uuid4

import test_phase2c_queue as queue_fixtures
from test_phase2c_queue import context, fixture, transport
from berga_sentinel.agent.queue import (SnapshotQueue, QueueLimits, QueueLimitError,
    QueueStorageError, QueueIntegrityError)
from berga_sentinel.agent.queue_security import QueueBusy

SQLITE_CORRUPT = getattr(sqlite3, 'SQLITE_CORRUPT', 11)


class PolicyRegressionTests(unittest.TestCase):
    setUp = queue_fixtures.QueueTests.setUp
    open = queue_fixtures.QueueTests.open

    def seed(self, acknowledged=False):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            if acknowledged:
                queue.deliver_once(reference, transport())
        return reference

    def test_lower_snapshot_limit_does_not_block_and_restoring_allows_same_snapshot(self):
        reference = self.seed()
        with self.open(max_snapshot_bytes=1024) as queue:
            with self.assertRaises(QueueLimitError):
                queue.claim(reference, context())
            report = queue.inspect(verify_payloads=True)
            self.assertEqual(report['states'], {'pending': 1})
            self.assertTrue(report['verification_complete'])
            self.assertEqual(report['payloads_blocked'], 0)
            self.assertIsNone(queue.connection.execute('SELECT error FROM entries').fetchone()[0])
        with self.open() as queue:
            self.assertEqual(queue.claim(reference, context()), fixture())

    def test_lower_transport_limit_refuses_send_without_state_change(self):
        reference = self.seed()
        request = Mock(side_effect=AssertionError('Must not send'))
        with self.open() as queue:
            with self.assertRaises(QueueLimitError):
                queue.deliver_once(reference, transport(request, max_bytes=1024))
            request.assert_not_called()
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_lower_queue_limit_refuses_send_without_request_or_block(self):
        reference = self.seed()
        request = Mock(side_effect=AssertionError('Must not send'))
        with self.open(max_snapshot_bytes=1024) as queue:
            with self.assertRaises(QueueLimitError):
                queue.deliver_once(reference, transport(request))
            request.assert_not_called()
            self.assertEqual(queue.inspect(verify_payloads=True)['states'], {'pending': 1})

    def test_acknowledged_integrity_and_explicit_purge_ignore_lower_policy_limit(self):
        self.seed(acknowledged=True)
        with self.open(max_snapshot_bytes=1024) as queue:
            self.assertTrue(queue.inspect(verify_payloads=True)['verification_complete'])
            self.assertEqual(queue.purge_acknowledged(authorized=True), 1)

    def test_smaller_total_capacity_does_not_corrupt_existing_snapshot(self):
        reference = self.seed()
        with self.open(max_snapshot_bytes=1024, max_payload_bytes=1024) as queue:
            self.assertGreater(queue.inspect(verify_payloads=True)['payload_bytes'], 1024)
            self.assertEqual(queue._validated(reference)[0], fixture())
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_corrupt_digest_still_blocked_despite_lower_policy_limit(self):
        reference = self.seed()
        with self.open(max_snapshot_bytes=1024) as queue:
            queue.connection.execute('UPDATE entries SET digest=?', ('0'*64,))
            with self.assertRaises(QueueIntegrityError):
                queue.claim(reference, context())
            self.assertEqual(queue.inspect()['states'], {'blocked': 1})


class FailingConnection:
    """Errors include a synthetic private marker, which must never escape."""
    def __init__(self, inner, condition, *, fetch=False, code=None, after=False):
        self.inner, self.condition = inner, condition
        self.fetch, self.code, self.after = fetch, code, after

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def error(self):
        exc = sqlite3.OperationalError('PRIVATE-FICTITIOUS-PAYLOAD/PATH')
        if self.code is not None:
            exc.sqlite_errorcode = self.code
        raise exc

    def execute(self, sql, *args):
        if not self.condition(sql):
            return self.inner.execute(sql, *args)
        if self.after:
            self.inner.execute(sql, *args)
        if self.fetch:
            owner = self
            class Cursor:
                def fetchone(self):
                    owner.error()
                def fetchall(self):
                    owner.error()
                def __iter__(self):
                    owner.error()
            return Cursor()
        self.error()


class SQLiteBoundaryTests(unittest.TestCase):
    setUp = queue_fixtures.QueueTests.setUp
    open = queue_fixtures.QueueTests.open

    def read_failure(self, operation, condition, *, fetch=False, code=None):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            original = queue.connection
            queue.connection = FailingConnection(original, condition, fetch=fetch, code=code)
            try:
                with self.assertRaises(QueueIntegrityError if code == SQLITE_CORRUPT else QueueStorageError) as failure:
                    operation(queue, reference)
                self.assertNotIn('PRIVATE', str(failure.exception))
                rendered = ''.join(traceback.format_exception(failure.exception))
                self.assertNotIn('PRIVATE-FICTITIOUS', rendered)
            finally:
                queue.connection = original
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_payload_read_failure_is_typed_and_sanitized(self):
        self.read_failure(lambda q,r:q.claim(r, context()), lambda sql:sql.startswith('SELECT payload,digest,state,enqueued'))

    def test_inspection_cursor_fetch_failure_is_typed_and_sanitized(self):
        self.read_failure(lambda q,r:q.inspect(), lambda sql:sql.startswith('SELECT state,count'), fetch=True)

    def test_purge_cursor_fetch_failure_preserves_all_pending(self):
        self.read_failure(lambda q,r:q.purge_acknowledged(authorized=True),
                          lambda sql:sql.startswith("SELECT snapshot_id FROM entries WHERE state='acknowledged'"), fetch=True)

    def test_schema_cursor_iteration_failure_is_typed_and_sanitized(self):
        self.read_failure(lambda q,r:q._validate_database(), lambda sql:'sqlite_master' in sql, fetch=True)

    def test_corrupt_database_read_is_classified_as_integrity_error(self):
        self.read_failure(lambda q,r:q.claim(r, context()), lambda sql:sql.startswith('SELECT payload,digest,state,enqueued'),
                          code=SQLITE_CORRUPT)

    def test_begin_failure_is_typed_and_does_not_mutate_pending(self):
        self.read_failure(lambda q,r:q.reserve(), lambda sql:sql == 'BEGIN IMMEDIATE')

    def test_sqlite_write_failure_rolls_back_and_preserves_session_when_certain(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            original = queue.connection
            queue.connection = FailingConnection(original, lambda sql:sql.startswith('INSERT INTO reservations'))
            with self.assertRaises(QueueStorageError):
                queue.reserve()
            self.assertFalse(original.in_transaction)
            queue.connection = original
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            queue.release(queue.reserve())

    def test_failed_rollback_invalidates_session_and_keeps_exclusive_lock(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            queue.connection = FailingConnection(queue.connection,
                lambda sql:sql.startswith('INSERT INTO reservations') or sql == 'ROLLBACK')
            with self.assertRaisesRegex(QueueStorageError, '^queue_session_invalidated$'):
                queue.reserve()
            for operation in (queue.inspect, queue.reserve, lambda:queue.release(str(uuid4())),
                              lambda:queue.purge_acknowledged(authorized=True)):
                with self.subTest(operation=operation), self.assertRaisesRegex(QueueStorageError, 'invalidated'):
                    operation()
            with self.assertRaises(QueueBusy):
                with self.open(lock_timeout=0):
                    pass
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)

    def test_failed_rollback_after_non_sqlite_error_is_still_typed(self):
        with self.open() as queue:
            queue.connection = FailingConnection(queue.connection, lambda sql:sql == 'ROLLBACK')
            with self.assertRaisesRegex(QueueStorageError, '^queue_session_invalidated$'):
                with queue._transaction():
                    raise ValueError('PRIVATE-FICTITIOUS')
            with self.assertRaises(QueueStorageError):
                queue.inspect()

    def test_error_after_successful_commit_invalidates_without_losing_committed_entry(self):
        item = fixture()
        with self.open() as queue:
            reservation = queue.reserve()
            queue.connection = FailingConnection(queue.connection, lambda sql:sql == 'COMMIT', after=True)
            with self.assertRaises(QueueStorageError):
                queue.enqueue(reservation, item)
            with self.assertRaisesRegex(QueueStorageError, 'invalidated'):
                queue.inspect()
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.claim(item.snapshot_id, context()), item)

    def test_close_failure_is_typed_and_keeps_lock_until_confirmed_cleanup(self):
        queue = self.open().__enter__()
        original = queue.connection
        class CloseFailure:
            def close(self):
                raise sqlite3.OperationalError('PRIVATE-FICTITIOUS')
        queue.connection = CloseFailure()
        with self.assertRaisesRegex(QueueStorageError, '^queue_database_unavailable$'):
            queue.__exit__(None, None, None)
        self.assertIsNotNone(queue.connection)
        self.assertIsNotNone(queue.lock)
        with self.assertRaisesRegex(QueueStorageError, 'invalidated'):
            queue.inspect()
        with self.assertRaises(QueueBusy):
            with self.open(lock_timeout=0):
                pass
        queue.connection = original
        queue.__exit__(None, None, None)  # explicit cleanup, not retry of delivery
        self.assertIsNone(queue.connection)
        self.assertIsNone(queue.lock)
        with self.open(lock_timeout=0):
            pass
