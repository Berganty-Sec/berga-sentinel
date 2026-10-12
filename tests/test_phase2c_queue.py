"""Synthetic SQLite/OS-lock regressions; no endpoint, inventory or lab credentials."""
from contextlib import ExitStack
from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from test_phase2c_contract import fixture, receipt, AGENT, ENDPOINT, OTHER, URL
from berga_sentinel.agent.queue import (SnapshotQueue, QueueContext, QueueLimits, QueueFull,
    QueueError, QueueIntegrityError, QueueStorageError, snapshot_digest)
from berga_sentinel.agent.queue_security import QueueBusy, QueueSecurityError
from berga_sentinel.agent.transport.https import WinHttpSnapshotTransport, DeliveryError

CLIENT = '55555555-5555-4555-8555-555555555555'


def context():
    return QueueContext(CLIENT, AGENT, ENDPOINT, URL)


def transport(requester=None, **overrides):
    def ack(url, thumbprint, *, body, **kwargs):
        from berga_sentinel.agent.models import AgentSnapshot
        snapshot = AgentSnapshot.from_json(body)
        value = receipt(snapshot)
        value.update(snapshot_id=snapshot.snapshot_id, digest=snapshot_digest(snapshot))
        return 201, json.dumps(value).encode()
    args = {'endpoint_id': ENDPOINT, 'expected_client_id': CLIENT, 'requester': requester or ack}
    args.update(overrides)
    return WinHttpSnapshotTransport(URL, 'a' * 40, **args)


def process_worker(directory, action, sender, timeout=1.0):
    """Only private synthetic files; spawned process never invokes native collectors."""
    with ExitStack() as guards:
        for target in ('socket.create_connection', 'socket.socket.connect', 'socket.socket.connect_ex',
                       'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen'):
            guards.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        try:
            with SnapshotQueue(Path(directory), context(), QueueLimits(max_items=1, lock_timeout=timeout)) as queue:
                if action == 'hold':
                    queue.enqueue(queue.reserve(), fixture())
                    queue.claim(fixture().snapshot_id, context())
                    sender.send('holding')
                    time.sleep(30)
                elif action == 'reserve-crash':
                    queue.reserve()
                    sender.send('reserved')
                    time.sleep(30)
                elif action == 'insert':
                    queue.enqueue(queue.reserve(), fixture())
                    sender.send('inserted')
                elif action == 'hot-journal':
                    queue.enqueue(queue.reserve(), fixture())
                    queue.connection.execute('BEGIN IMMEDIATE')
                    queue.connection.execute('DELETE FROM entries')
                    queue.security.verify_all(queue.directory)
                    sender.send('uncommitted')
                    time.sleep(30)
        except (QueueBusy, QueueFull) as exc:
            sender.send(type(exc).__name__)
        except BaseException:
            sender.send('worker-error')
            raise
        finally:
            sender.close()


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect', 'socket.socket.connect_ex',
                       'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='berga-queue-fictional-')))
        self.path = self.root / 'queue'

    def open(self, **limits):
        return SnapshotQueue(self.path, context(), QueueLimits(**limits))

    def test_pending_survives_reopen_with_identical_content(self):
        item = fixture()
        with self.open() as queue:
            queue.enqueue(queue.reserve(), item)
            content = queue.connection.execute('SELECT payload FROM entries').fetchone()[0]
        with self.open() as queue:
            self.assertEqual(queue.claim(item.snapshot_id, context()).to_json(), content)

    def test_confirmed_survives_reopen(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            queue.deliver_once(reference, transport())
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})

    def test_equivalent_duplicate_does_not_grow_queue(self):
        with self.open() as queue:
            item = fixture()
            queue.enqueue(queue.reserve(), item)
            queue.enqueue(queue.reserve(), item)
            self.assertEqual(queue.inspect()['items'], 1)

    def test_conflicting_duplicate_preserves_original(self):
        with self.open() as queue:
            item = fixture()
            queue.enqueue(queue.reserve(), item)
            modified = replace(item, identity=replace(item.identity,
                agent_id=replace(item.identity.agent_id, source='Local/fictional-conflict')))
            with self.assertRaises(QueueIntegrityError):
                queue.enqueue(queue.reserve(), modified)
            self.assertEqual(queue.claim(item.snapshot_id, context()), item)

    def test_item_limit_counts_acknowledged_and_reservations(self):
        with self.open(max_items=1) as queue:
            reserved = queue.reserve()
            with self.assertRaises(QueueFull):
                queue.reserve()
            reference = queue.enqueue(reserved, fixture())
            queue.deliver_once(reference, transport())
            with self.assertRaises(QueueFull):
                queue.reserve()
            self.assertEqual(queue.inspect()['items'], 1)

    def test_byte_budget_reserves_full_snapshot_before_collection(self):
        maximum = len(fixture().to_json())
        with self.open(max_payload_bytes=maximum, max_snapshot_bytes=maximum) as queue:
            reference = queue.reserve()
            with self.assertRaises(QueueFull):
                queue.reserve()
            queue.enqueue(reference, fixture())
            with self.assertRaises(QueueFull):
                queue.reserve()

    def test_snapshot_limit_failure_preserves_reservation(self):
        with self.open(max_snapshot_bytes=1024) as queue:
            reservation = queue.reserve()
            with self.assertRaises(ValueError):
                queue.enqueue(reservation, fixture())
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 1)
            self.assertEqual(queue.inspect()['items'], 0)

    def test_release_only_its_own_reservation(self):
        with self.open() as queue:
            first, second = queue.reserve(), queue.reserve()
            queue.release(first)
            self.assertEqual(queue.connection.execute('SELECT id FROM reservations').fetchall(), [(second,)])

    def test_forged_reservation_rejected(self):
        with self.open() as queue:
            with self.assertRaises(QueueIntegrityError):
                queue.enqueue(str(uuid4()), fixture())
            self.assertEqual(queue.inspect()['items'], 0)

    def test_limits_checked_again_in_enqueue_transaction(self):
        with self.open(max_items=1) as queue:
            reservation = queue.reserve()
            queue.connection.execute('INSERT INTO reservations VALUES(?,?)', (str(uuid4()), 1))
            with self.assertRaises(QueueFull):
                queue.enqueue(reservation, fixture())
            self.assertEqual(queue.inspect()['items'], 0)

    def test_session_required_and_object_not_reusable(self):
        queue = self.open()
        with self.assertRaises(QueueError):
            queue.reserve()
        with queue:
            queue.reserve()
            with self.assertRaises(QueueError):
                queue.recover()
        with self.assertRaises(QueueError):
            queue.__enter__()

    def test_failed_transaction_rolls_back_without_deletion(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            with self.assertRaises(OSError):
                with queue._transaction():
                    queue.connection.execute('DELETE FROM entries')
                    raise OSError('Synthetic disk failure')
            self.assertEqual(queue.inspect()['items'], 1)

    def test_commit_disk_failure_preserves_pending(self):
        class FailingCommit:
            def __init__(self, inner):
                self.inner = inner
            def __getattr__(self, name):
                return getattr(self.inner, name)
            def execute(self, sql, *args):
                if sql == 'COMMIT':
                    raise sqlite3.OperationalError('Synthetic full disk')
                return self.inner.execute(sql, *args)
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            original = queue.connection
            queue.connection = FailingCommit(original)
            with self.assertRaises(QueueStorageError):
                queue.reserve()
            queue.connection = original
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_acl_failure_after_write_rolls_back(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            original = queue.security.verify_all
            calls = []
            def failure(directory):
                calls.append(1)
                if len(calls) == 2:
                    raise QueueSecurityError('queue_acl_unavailable')
                return original(directory)
            with patch.object(queue.security, 'verify_all', side_effect=failure):
                with self.assertRaises(QueueSecurityError):
                    queue.reserve()
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)
            self.assertEqual(queue.inspect()['items'], 1)

    def test_context_mismatch_every_binding_and_destination(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
        for changes in ({'client_id': OTHER}, {'agent_id': OTHER}, {'endpoint_id': OTHER},
                        {'url': 'https://other.example.test/v1/snapshots'}):
            with self.subTest(changes=changes), self.assertRaises(QueueIntegrityError):
                with SnapshotQueue(self.path, replace(context(), **changes)):
                    pass
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_identity_mismatch_before_insertion(self):
        item = fixture()
        wrong = replace(item, identity=replace(item.identity, agent_id=replace(item.identity.agent_id, value=OTHER)))
        with self.open() as queue:
            with self.assertRaises(QueueIntegrityError):
                queue.enqueue(queue.reserve(), wrong)
            self.assertEqual(queue.inspect()['items'], 0)

    def test_transport_wrong_client_endpoint_or_url_never_called(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            for args in ({'expected_client_id': OTHER}, {'endpoint_id': OTHER}, {'expected_client_id': None}):
                t = transport(**args)
                with patch.object(t, 'send', side_effect=AssertionError('Must not send')):
                    with self.assertRaises(QueueIntegrityError):
                        queue.deliver_once(reference, t)
            t.url = 'https://other.example.test/v1/snapshots'
            with self.assertRaises(QueueIntegrityError):
                queue.deliver_once(reference, t)
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_claim_wrong_context_does_not_change_pending(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            with self.assertRaises(QueueIntegrityError):
                queue.claim(reference, replace(context(), client_id=OTHER))
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_unsafe_and_malformed_configuration(self):
        for url in ('http://example.test/v1/snapshots', URL + '?private=value', URL + '#private'):
            with self.assertRaises(ValueError):
                replace(context(), url=url)
        for args in ({'lock_timeout': float('nan')}, {'lock_timeout': -1}, {'lock_timeout': 61},
                     {'max_items': True}, {'max_items': 0}, {'max_payload_bytes': 1},
                     {'max_snapshot_bytes': 4 * 1024 * 1024 + 1}):
            with self.assertRaises(ValueError):
                QueueLimits(**args)

    def test_url_normalization_is_exact(self):
        self.assertEqual(replace(context(), url='https://SENTINEL.LAB.TEST:443/v1/snapshots'), context())

    def test_modified_payload_or_digest_blocked_without_deletion(self):
        for column, value in (('digest', '0' * 64), ('payload', b'{"fictional":"corruption"}')):
            with self.subTest(column=column):
                path = self.root / column
                with SnapshotQueue(path, context()) as queue:
                    reference = queue.enqueue(queue.reserve(), fixture())
                    queue.connection.execute(f'UPDATE entries SET {column}=?', (value,))
                    with self.assertRaises(QueueIntegrityError):
                        queue.claim(reference, context())
                    self.assertEqual(queue.inspect()['states'], {'blocked': 1})
                    self.assertEqual(queue.connection.execute(f'SELECT {column} FROM entries').fetchone()[0], value)

    def test_byte_tampering_even_equivalent_json_is_detected(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            queue.connection.execute('UPDATE entries SET payload=?', (fixture().to_json() + b' ',))
            with self.assertRaises(QueueIntegrityError):
                queue.claim(reference, context())

    def test_unknown_snapshot_schema_preserved(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            raw = json.loads(fixture().to_json())
            raw['schema_version'] = '99.0'
            altered = json.dumps(raw).encode()
            queue.connection.execute('UPDATE entries SET payload=?', (altered,))
            with self.assertRaises(QueueIntegrityError):
                queue.claim(reference, context())
            self.assertEqual(queue.connection.execute('SELECT payload FROM entries').fetchone()[0], altered)

    def test_corrupt_record_uuid_is_blocked_and_counted(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            queue.connection.execute('UPDATE entries SET snapshot_id=?', ('fictional-invalid-uuid',))
            result = queue.inspect(verify_payloads=True)
            self.assertEqual(result['payloads_blocked'], 1)
            self.assertEqual(result['states'], {'blocked': 1})

    def test_corrupt_acknowledgment_timestamp_is_blocked(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            queue.deliver_once(reference, transport())
            queue.connection.execute('UPDATE entries SET acknowledged_at=?', ('fictional-invalid-time',))
            with self.assertRaises(QueueIntegrityError):
                queue.purge_acknowledged(authorized=True)
            self.assertEqual(queue.inspect()['items'], 1)

    def test_whole_database_integrity_failure_requires_intervention(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            class CorruptCheck:
                def execute(self, sql, *args):
                    if sql == 'PRAGMA quick_check':
                        class Result:
                            def fetchall(self):
                                return [('synthetic structural corruption',)]
                        return Result()
                    return original.execute(sql, *args)
                def __getattr__(self, name):
                    return getattr(original, name)
            original = queue.connection
            queue.connection = CorruptCheck()
            with self.assertRaises(QueueIntegrityError):
                queue._validate_database()
            queue.connection = original
            self.assertEqual(queue.inspect()['items'], 1)

    def test_partial_check_does_not_claim_entire_queue_integrity(self):
        with self.open() as queue:
            first = queue.enqueue(queue.reserve(), fixture())
            second = queue.enqueue(queue.reserve(), replace(fixture(), snapshot_id=str(uuid4())))
            queue.connection.execute('UPDATE entries SET digest=? WHERE snapshot_id=?', ('0' * 64, second))
            queue.claim(first, context())
            self.assertFalse(queue.inspect()['verification_complete'])
            result = queue.inspect(verify_payloads=True)
            self.assertEqual((result['payloads_verified'], result['payloads_blocked']), (1, 1))
            self.assertFalse(result['verification_complete'])
            self.assertNotIn('snapshot_id', json.dumps(result))

    def test_full_verification_reports_only_validated_records(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            result = queue.inspect(verify_payloads=True)
            self.assertTrue(result['verification_complete'])
            self.assertEqual(result['payloads_verified'], 1)
            self.assertGreater(result['physical_bytes'], result['payload_bytes'])

    def test_database_header_corruption_not_recreated(self):
        with self.open():
            pass
        database = self.path / 'queue.sqlite3'
        with database.open('r+b') as stream:
            stream.write(b'FICTITIOUS-CORRUPTION')
        original = database.read_bytes()
        with self.assertRaises(QueueIntegrityError):
            with self.open():
                pass
        self.assertEqual(database.read_bytes(), original)

    def test_unknown_database_schema_no_migration(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            queue.connection.execute('CREATE TABLE fictional_extra (item TEXT)')
        with self.assertRaises(QueueIntegrityError):
            with self.open():
                pass

    def test_metadata_version_mismatch_preserves_entries(self):
        with self.open() as queue:
            queue.enqueue(queue.reserve(), fixture())
            queue.connection.execute('UPDATE queue_metadata SET version=99')
        with self.assertRaises(QueueIntegrityError):
            with self.open():
                pass
        connection = sqlite3.connect(self.path / 'queue.sqlite3')
        try:
            self.assertEqual(connection.execute('SELECT count(*) FROM entries').fetchone()[0], 1)
        finally:
            connection.close()

    def test_wal_queue_rejected_without_touching_wal(self):
        with self.open():
            pass
        database = self.path / 'queue.sqlite3'
        with database.open('r+b') as stream:
            stream.seek(18)
            stream.write(b'\x02\x02')
        before = database.read_bytes()
        with self.assertRaises(QueueIntegrityError):
            with self.open():
                pass
        self.assertEqual(database.read_bytes(), before)

    def test_failed_confirmation_commit_keeps_same_snapshot_recoverable(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            def ack_then_failure(*args, **kwargs):
                response = transport().requester(*args, **kwargs)
                # Mimic abrupt termination after remote commit, before local confirmation.
                raise RuntimeError('Synthetic interruption after server persistence')
            with self.assertRaises(RuntimeError):
                queue.deliver_once(reference, transport(ack_then_failure))
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.claim(reference, context()), fixture())

    def test_valid_ack_then_confirmation_disk_failure_recovers_pending(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            original = queue.connection
            class FailConfirmationCommit:
                count = 0
                def __getattr__(self, name):
                    return getattr(original, name)
                def execute(self, sql, *args):
                    if sql == 'COMMIT':
                        self.count += 1
                        if self.count == 2:  # claim commit succeeds, confirmation commit fails
                            raise sqlite3.OperationalError('Synthetic confirmation I/O failure')
                    return original.execute(sql, *args)
            queue.connection = FailConfirmationCommit()
            with self.assertRaises(QueueStorageError):
                queue.deliver_once(reference, transport())
            queue.connection = original
            self.assertEqual(queue.inspect()['states'], {'in_flight': 1})
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.claim(reference, context()), fixture())

    def test_invalid_ack_and_timeout_preserve_pending_no_second_send(self):
        from unittest.mock import Mock
        for result in ((201, b'{}'), OSError('Synthetic timeout')):
            with self.subTest(result=type(result).__name__):
                path = self.root / str(uuid4())
                requester = Mock(side_effect=result) if isinstance(result, Exception) else Mock(return_value=result)
                with SnapshotQueue(path, context()) as queue:
                    reference = queue.enqueue(queue.reserve(), fixture())
                    with self.assertRaises(DeliveryError):
                        queue.deliver_once(reference, transport(requester))
                    self.assertEqual(requester.call_count, 1)
                    self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_acknowledged_cannot_be_sent_again(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            queue.deliver_once(reference, transport())
            with self.assertRaises(QueueIntegrityError):
                queue.deliver_once(reference, transport())

    def test_each_adulterated_ack_binding_preserves_pending(self):
        changes = ({'agent_id': OTHER}, {'endpoint_id': OTHER}, {'snapshot_id': OTHER},
                   {'digest': '0' * 64}, {'authenticated': False})
        for modification in changes:
            with self.subTest(field=next(iter(modification))):
                path = self.root / str(uuid4())
                def adulterated(*args, **kwargs):
                    status, body = transport().requester(*args, **kwargs)
                    value = json.loads(body)
                    value.update(modification)
                    return status, json.dumps(value).encode()
                with SnapshotQueue(path, context()) as queue:
                    reference = queue.enqueue(queue.reserve(), fixture())
                    with self.assertRaises(DeliveryError):
                        queue.deliver_once(reference, transport(adulterated))
                    self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_corruption_during_send_is_not_locally_acknowledged(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            def corrupt_after_server_ack(*args, **kwargs):
                result = transport().requester(*args, **kwargs)
                queue.connection.execute('UPDATE entries SET digest=?', ('0' * 64,))
                return result
            with self.assertRaises(QueueIntegrityError):
                queue.deliver_once(reference, transport(corrupt_after_server_ack))
            self.assertEqual(queue.inspect()['states'], {'blocked': 1})

    def test_explicit_purge_only_confirmed(self):
        with self.open() as queue:
            first = queue.enqueue(queue.reserve(), fixture())
            queue.enqueue(queue.reserve(), replace(fixture(), snapshot_id=str(uuid4())))
            queue.deliver_once(first, transport())
            with self.assertRaises(ValueError):
                queue.purge_acknowledged()
            self.assertEqual(queue.purge_acknowledged(authorized=True), 1)
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_failed_purge_commit_preserves_pending_and_acknowledged(self):
        with self.open() as queue:
            first = queue.enqueue(queue.reserve(), fixture())
            queue.enqueue(queue.reserve(), replace(fixture(), snapshot_id=str(uuid4())))
            queue.deliver_once(first, transport())
            original = queue.security.verify_all
            calls = []
            def fail_after_delete(directory):
                calls.append(1)
                # _ready, _validated, transaction._ready, precommit
                if len(calls) == 4:
                    raise QueueSecurityError('queue_acl_unavailable')
                original(directory)
            with patch.object(queue.security, 'verify_all', side_effect=fail_after_delete):
                with self.assertRaises(QueueSecurityError):
                    queue.purge_acknowledged(authorized=True)
            self.assertEqual(queue.inspect()['states'], {'pending': 1, 'acknowledged': 1})

    def test_corrupt_acknowledged_not_purged(self):
        with self.open() as queue:
            first = queue.enqueue(queue.reserve(), fixture())
            queue.deliver_once(first, transport())
            queue.connection.execute('UPDATE entries SET digest=?', ('0' * 64,))
            with self.assertRaises(QueueIntegrityError):
                queue.purge_acknowledged(authorized=True)
            self.assertEqual(queue.inspect()['states'], {'blocked': 1})

    def test_no_credential_columns_and_only_sanitized_error(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            with self.assertRaises(DeliveryError):
                queue.deliver_once(reference, transport(lambda *a, **k: (403, b'PRIVATE-REMOTE-ERROR')))
            columns = [r[1] for r in queue.connection.execute('PRAGMA table_info(entries)')]
            self.assertNotIn('thumbprint', columns)
            self.assertNotIn('certificate', columns)
            self.assertEqual(queue.connection.execute('SELECT error FROM entries').fetchone(), ('delivery_unconfirmed',))


class QueueProcessTests(unittest.TestCase):
    # Reuse fixtures without inheriting and duplicating unit test cases.
    setUp = QueueTests.setUp
    open = QueueTests.open


def _start(self, action, timeout=1.0):
    mp = multiprocessing.get_context('spawn')
    receiver, sender = mp.Pipe(duplex=False)
    process = mp.Process(target=process_worker, args=(str(self.path), action, sender, timeout))
    process.start()
    sender.close()
    def cleanup():
        if process.is_alive():
            process.terminate()
        process.join(5)
        process.close()
        receiver.close()
    self.addCleanup(cleanup)
    return process, receiver


def _message(self, receiver):
    self.assertTrue(receiver.poll(15), 'Synthetic worker timed out')
    return receiver.recv()


def test_active_process_lock_times_out_without_releasing_flight(self):
    process, receiver = _start(self, 'hold')
    self.assertEqual(_message(self, receiver), 'holding')
    started = time.monotonic()
    with self.assertRaises(QueueBusy):
        with self.open(lock_timeout=0.15):
            pass
    self.assertGreaterEqual(time.monotonic() - started, 0.14)
    self.assertTrue(process.is_alive())
    process.terminate()
    process.join(5)
    with self.open() as queue:
        self.assertEqual(queue.inspect()['states'], {'pending': 1})
        self.assertEqual(queue.claim(fixture().snapshot_id, context()), fixture())


def test_abandoned_reservation_released_only_after_process_death(self):
    process, receiver = _start(self, 'reserve-crash')
    self.assertEqual(_message(self, receiver), 'reserved')
    with self.assertRaises(QueueBusy):
        with self.open(lock_timeout=0):
            pass
    process.terminate()
    process.join(5)
    with self.open(max_items=1) as queue:
        self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)
        queue.enqueue(queue.reserve(), fixture())


def test_concurrent_processes_cannot_overbook_capacity(self):
    first, first_receiver = _start(self, 'insert', timeout=5)
    second, second_receiver = _start(self, 'insert', timeout=5)
    results = sorted([_message(self, first_receiver), _message(self, second_receiver)])
    self.assertEqual(results, ['QueueFull', 'inserted'])
    first.join(5)
    second.join(5)
    self.assertEqual((first.exitcode, second.exitcode), (0, 0))
    with self.open(max_items=1) as queue:
        self.assertEqual(queue.inspect()['items'], 1)


def test_hot_journal_rollback_after_terminated_process_preserves_pending(self):
    process, receiver = _start(self, 'hot-journal')
    self.assertEqual(_message(self, receiver), 'uncommitted')
    self.assertTrue((self.path / 'queue.sqlite3-journal').exists())
    process.terminate()
    process.join(5)
    with self.open() as queue:
        self.assertEqual(queue.inspect()['states'], {'pending': 1})
        self.assertEqual(queue.claim(fixture().snapshot_id, context()), fixture())


for test in (test_active_process_lock_times_out_without_releasing_flight,
             test_abandoned_reservation_released_only_after_process_death,
             test_concurrent_processes_cannot_overbook_capacity,
             test_hot_journal_rollback_after_terminated_process_preserves_pending):
    setattr(QueueProcessTests, test.__name__, test)


if __name__ == '__main__':
    unittest.main()
