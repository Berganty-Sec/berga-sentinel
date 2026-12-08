"""DPAPI at-rest protection of queued payloads. Synthetic snapshots and temp queues only.

Queue logic is exercised everywhere with an authenticated stand-in protector;
the real DPAPI tests run on Windows (CI windows-latest) and skip elsewhere.
"""
from contextlib import ExitStack
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_phase2c_queue as queue_fixtures
from test_phase2c_contract import fixture
from berga_sentinel.agent.queue import SnapshotQueue, QueueIntegrityError, QueueLimits, QueueStorageError
from berga_sentinel.agent.queue_security import (MAGIC, DpapiProtector, PayloadProtectionError,
                                                 is_protected, payload_entropy)
from berga_sentinel.agent.runner import RunnerSettings

context, transport = queue_fixtures.context, queue_fixtures.transport


class StandInProtector:
    """Authenticated XOR stream; same contract as DPAPI (bound to entropy, tamper-evident)."""
    name = 'stand-in'

    def __init__(self, key=b'fictitious-account-key'):
        self.key, self.calls = key, []

    def _stream(self, entropy, size):
        out, counter = b'', 0
        while len(out) < size:
            out += hashlib.sha256(self.key + entropy + counter.to_bytes(8, 'big')).digest()
            counter += 1
        return out[:size]

    def protect(self, data, entropy):
        self.calls.append('protect')
        body = bytes(a ^ b for a, b in zip(data, self._stream(entropy, len(data))))
        return MAGIC + hmac.new(self.key, entropy + body, 'sha256').digest() + body

    def unprotect(self, payload, entropy):
        self.calls.append('unprotect')
        payload = bytes(payload)
        if not is_protected(payload):
            raise PayloadProtectionError('payload_protection_input')
        tag, body = payload[len(MAGIC):len(MAGIC) + 32], payload[len(MAGIC) + 32:]
        if not hmac.compare_digest(tag, hmac.new(self.key, entropy + body, 'sha256').digest()):
            raise PayloadProtectionError('payload_protection_failed')
        return bytes(a ^ b for a, b in zip(body, self._stream(entropy, len(body))))


class Broken(StandInProtector):
    def protect(self, data, entropy):
        raise PayloadProtectionError('payload_protection_failed')


class QueueProtectionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect', 'socket.socket.connect_ex',
                       'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='berga-queue-protect-')))
        self.path = self.root / 'queue'
        self.protector = StandInProtector()

    def open(self, protector='default'):
        protector = self.protector if protector == 'default' else protector
        return SnapshotQueue(self.path, context(), QueueLimits(), payload_protector=protector)

    def stored(self, queue):
        return queue.connection.execute('SELECT payload FROM entries').fetchone()[0]

    def test_payload_is_stored_protected_and_claimed_as_original(self):
        item = fixture()
        with self.open() as queue:
            queue.enqueue(queue.reserve(), item)
            blob = self.stored(queue)
        self.assertTrue(blob.startswith(MAGIC))
        plaintext = item.to_json()
        self.assertNotIn(plaintext[:64], blob)
        self.assertNotIn(item.snapshot_id.encode(), blob)
        self.assertNotIn(b'"schema_version"', blob)
        with self.open() as queue:
            self.assertEqual(queue.claim(item.snapshot_id, context()).to_json(), plaintext)
            self.assertEqual(queue.inspect(verify_payloads=True)['payloads_verified'], 1)

    def test_delivery_sends_plaintext_and_acknowledges(self):
        sent = []
        def requester(url, thumbprint, *, body, **kwargs):
            sent.append(body)
            return transport().requester(url, thumbprint, body=body, **kwargs)
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            queue.deliver_once(reference, transport(requester))
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})
        self.assertEqual(sent, [fixture().to_json()])

    def test_tampered_blob_is_blocked_not_sent(self):
        with self.open() as queue:
            reference = queue.enqueue(queue.reserve(), fixture())
            blob = bytearray(self.stored(queue))
            blob[-1] ^= 1
            queue.connection.execute('UPDATE entries SET payload=?', (bytes(blob),))
            with self.assertRaises(QueueIntegrityError):
                queue.claim(reference, context())
            self.assertEqual(queue.inspect()['states'], {'blocked': 1})

    def test_blob_is_bound_to_its_snapshot_and_queue_context(self):
        snapshot_id = fixture().snapshot_id
        blob = self.protector.protect(b'{}', payload_entropy(context(), snapshot_id))
        with self.assertRaises(PayloadProtectionError):
            self.protector.unprotect(blob, payload_entropy(context(), '00000000-0000-4000-8000-000000000000'))
        other = queue_fixtures.QueueContext(queue_fixtures.CLIENT, queue_fixtures.AGENT, queue_fixtures.ENDPOINT,
                                            'https://other.example.test/v1/snapshots')
        with self.assertRaises(PayloadProtectionError):
            self.protector.unprotect(blob, payload_entropy(other, snapshot_id))

    def test_same_snapshot_enqueued_twice_is_idempotent(self):
        item = fixture()
        with self.open() as queue:
            queue.enqueue(queue.reserve(), item)
            queue.enqueue(queue.reserve(), item)
            self.assertEqual(queue.inspect()['items'], 1)

    def test_plaintext_entries_from_before_protection_stay_readable(self):
        legacy = fixture()
        with self.open(protector=None) as queue:
            queue.enqueue(queue.reserve(), legacy)
            self.assertEqual(self.stored(queue), legacy.to_json())
        with self.open() as queue:
            self.assertEqual(queue.claim(legacy.snapshot_id, context()).to_json(), legacy.to_json())

    def test_protection_failure_stores_nothing(self):
        with self.open(protector=Broken()) as queue:
            reservation = queue.reserve()
            with self.assertRaises(QueueStorageError):
                queue.enqueue(reservation, fixture())
            self.assertEqual(queue.inspect()['items'], 0)

    def test_protector_that_does_not_round_trip_is_rejected(self):
        class Lossy(StandInProtector):
            def unprotect(self, payload, entropy):
                return b'something else'
        with self.open(protector=Lossy()) as queue:
            with self.assertRaises(QueueStorageError):
                queue.enqueue(queue.reserve(), fixture())
            self.assertEqual(queue.inspect()['items'], 0)

    def test_invalid_protector_object_is_rejected(self):
        with self.assertRaises(ValueError):
            SnapshotQueue(self.path, context(), payload_protector=object())

    @unittest.skipIf(os.name == 'nt', 'POSIX behaviour')
    def test_queue_directory_created_concurrently_is_accepted_after_verification(self):
        # Two processes opening a fresh queue: both see it missing, one mkdir loses the race.
        from berga_sentinel.agent.queue_security import QueueSecurity, QueueSecurityError
        self.path.mkdir(mode=0o700)
        with patch.object(Path, 'exists', return_value=False):
            self.assertEqual(QueueSecurity().prepare(self.path), self.path)
        unsafe = self.root / 'unsafe'
        unsafe.mkdir(mode=0o755)
        os.chmod(unsafe, 0o755)
        with patch.object(Path, 'exists', return_value=False), self.assertRaises(QueueSecurityError):
            QueueSecurity().prepare(unsafe)  # a pre-created directory still has to be private

    @unittest.skipIf(os.name == 'nt', 'POSIX behaviour')
    def test_dpapi_is_unavailable_off_windows(self):
        with self.assertRaises(PayloadProtectionError):
            DpapiProtector().protect(b'x', b'y')


class RunnerProtectionTests(unittest.TestCase):
    from test_phase2c_queued_delivery import QueuedDeliveryTests
    setUp = QueuedDeliveryTests.setUp
    del QueuedDeliveryTests

    def test_runner_defaults_to_protection_only_on_windows(self):
        self.assertIs(RunnerSettings(self.config, self.path, self.root / 'control').protect_queue, os.name == 'nt')

    @unittest.skipIf(os.name == 'nt', 'POSIX behaviour')
    def test_protection_cannot_be_requested_without_dpapi(self):
        with self.assertRaisesRegex(ValueError, 'DPAPI'):
            RunnerSettings(self.config, self.path, self.root / 'control', protect_queue=True)

    def test_protection_flag_must_be_boolean(self):
        with self.assertRaises(ValueError):
            RunnerSettings(self.config, self.path, self.root / 'control', protect_queue='yes')

    def test_runner_cycle_stores_protected_and_delivers(self):
        from berga_sentinel.agent.runner import AgentRunner
        runner = AgentRunner(RunnerSettings(self.config, self.path, self.root / 'control', 60, 1,
                                            protect_queue=os.name == 'nt'), clock=lambda: 0)
        runner.protector = StandInProtector()
        sent = []
        def requester(url, thumbprint, *, body, **kwargs):
            sent.append(body)
            return transport().requester(url, thumbprint, body=body, **kwargs)
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()):
            result = runner.cycle(requester=requester)
        self.assertEqual((result['collected'], result['acknowledged']), (1, 1))
        self.assertEqual(sent, [fixture().to_json()])
        self.assertEqual(result['purged'], 1)  # acknowledged entries leave the spool
        self.assertEqual(runner.protector.calls[:2], ['protect', 'unprotect'])  # write + round-trip check
        self.assertIn('unprotect', runner.protector.calls[2:])  # read back for delivery

    def test_undelivered_runner_entry_stays_protected(self):
        from berga_sentinel.agent.runner import AgentRunner
        runner = AgentRunner(RunnerSettings(self.config, self.path, self.root / 'control', 60, 1,
                                            protect_queue=os.name == 'nt'), clock=lambda: 0)
        runner.protector = StandInProtector()
        def unavailable(url, thumbprint, *, body, **kwargs):
            return 503, b'{}'
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()):
            result = runner.cycle(requester=unavailable)
        self.assertEqual((result['collected'], result['acknowledged'], result['pending']), (1, 0, 1))
        with SnapshotQueue(self.path, context(), payload_protector=runner.protector) as queue:
            self.assertTrue(is_protected(queue.connection.execute('SELECT payload FROM entries').fetchone()[0]))


@unittest.skipUnless(os.name == 'nt', 'Real DPAPI requires Windows')
class RealDpapiTests(unittest.TestCase):
    def setUp(self):
        self.protector = DpapiProtector()
        self.entropy = payload_entropy(context(), fixture().snapshot_id)

    def test_round_trip_hides_plaintext(self):
        data = fixture().to_json()
        blob = self.protector.protect(data, self.entropy)
        self.assertTrue(blob.startswith(MAGIC))
        self.assertNotIn(data[:64], blob)
        self.assertEqual(self.protector.unprotect(blob, self.entropy), data)
        self.assertNotEqual(self.protector.protect(data, self.entropy), blob)

    def test_wrong_entropy_and_tampering_fail(self):
        blob = self.protector.protect(b'fictitious payload', self.entropy)
        with self.assertRaises(PayloadProtectionError):
            self.protector.unprotect(blob, self.entropy + b'x')
        tampered = bytearray(blob)
        tampered[len(MAGIC) + 60] ^= 1
        with self.assertRaises(PayloadProtectionError):
            self.protector.unprotect(bytes(tampered), self.entropy)

    def test_queue_written_with_dpapi_is_read_back_by_a_default_reader(self):
        with tempfile.TemporaryDirectory(prefix='berga-queue-dpapi-') as root:
            path = Path(root) / 'queue'
            item = fixture()
            with SnapshotQueue(path, context(), payload_protector=self.protector) as queue:
                queue.enqueue(queue.reserve(), item)
                self.assertTrue(is_protected(queue.connection.execute('SELECT payload FROM entries').fetchone()[0]))
            # retry.run_retry and doctor open the queue without a protector.
            with SnapshotQueue(path, context()) as queue:
                self.assertEqual(queue.claim(item.snapshot_id, context()).to_json(), item.to_json())
            # snapshot_id, digest, state and timestamps stay readable queue metadata;
            # the inventory content itself must not appear anywhere in the file.
            raw = (path / 'queue.sqlite3').read_bytes()
            self.assertNotIn(item.to_json()[:64], raw)
            self.assertNotIn(b'"schema_version"', raw)


if __name__ == '__main__':
    unittest.main()
