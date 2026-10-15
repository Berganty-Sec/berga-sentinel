"""Explicit queued orchestration, only synthetic collectors and injected ACKs."""
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from dataclasses import replace
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from test_phase2c_queue import context, fixture, transport, CLIENT, AGENT, ENDPOINT, URL
from test_agent import FIXTURES
from berga_sentinel.agent.collectors.windows import WindowsCollector
from berga_sentinel.agent.__main__ import main
from berga_sentinel.agent.delivery import DeliveryConfig
from berga_sentinel.agent.policy import CollectionPolicy
from berga_sentinel.agent.queue import SnapshotQueue, QueueLimits, QueueFull, QueueIntegrityError
from berga_sentinel.agent.queue_security import QueueBusy, QueueSecurityError
from berga_sentinel.agent.queued_delivery import collect_and_queue
from berga_sentinel.agent.transport.https import DeliveryError


class QueuedDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect', 'socket.socket.connect_ex',
                       'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.stack.enter_context(patch('berga_sentinel.agent.queued_delivery.platform.system', return_value='Windows'))
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='berga-queued-delivery-fictional-')))
        self.identity = self.root / 'fictional-identity.txt'
        self.identity.write_text(AGENT, encoding='ascii')
        self.path = self.root / 'queue'
        self.config = DeliveryConfig(self.identity, AGENT, CLIENT, ENDPOINT, URL, 'a' * 40,
            CollectionPolicy(frozenset({'identity', 'cpu'})), 'FICTIONAL-APPROVAL', 'FICTIONAL-OPERATOR',
            'Synthetic tests only', '2099-01-01T00:00:00+00:00')

    def run_queue(self, config=None, **kwargs):
        return collect_and_queue(config or self.config, self.path,
            authorized_collection=kwargs.pop('authorized_collection', True),
            authorized_storage=kwargs.pop('authorized_storage', True), **kwargs)

    def test_collect_only_persists_without_transmission(self):
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()) as collect:
            reference = self.run_queue(requester=Mock(side_effect=AssertionError('Must not send')))
        self.assertEqual(collect.call_count, 1)
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.claim(reference, context()), fixture())

    def test_reservation_exists_before_collection(self):
        from berga_sentinel.agent.queue import SnapshotQueue as Queue
        original = Queue.enqueue
        seen = []
        def check(queue, reservation, snapshot):
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 1)
            seen.append(True)
            return original(queue, reservation, snapshot)
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()), \
             patch.object(Queue, 'enqueue', check):
            self.run_queue()
        self.assertEqual(seen, [True])

    def test_full_queue_never_calls_collector_or_requester(self):
        with SnapshotQueue(self.path, context(), QueueLimits(max_items=1)) as queue:
            queue.enqueue(queue.reserve(), fixture())
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=AssertionError('No collection')):
            with self.assertRaises(QueueFull):
                self.run_queue(limits=QueueLimits(max_items=1), send_once=True, authorized_transmission=True,
                               requester=Mock(side_effect=AssertionError('No send')))

    def test_lock_timeout_never_calls_collector(self):
        with SnapshotQueue(self.path, context()):
            with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=AssertionError('No collection')):
                with self.assertRaises(QueueBusy):
                    self.run_queue(limits=QueueLimits(lock_timeout=0.05))

    def test_permission_failure_never_calls_collector(self):
        with patch('berga_sentinel.agent.queue.QueueSecurity.prepare', side_effect=QueueSecurityError('queue_acl_unavailable')), \
             patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=AssertionError('No collection')):
            with self.assertRaises(QueueSecurityError):
                self.run_queue()

    def test_authorizations_separate_before_any_directory_creation(self):
        cases = ({'authorized_collection': False}, {'authorized_storage': False}, {'send_once': True})
        for args in cases:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.run_queue(**args)
        self.assertFalse(self.path.exists())

    def test_missing_identity_never_created(self):
        self.identity.unlink()
        with self.assertRaises(OSError):
            self.run_queue()
        self.assertFalse(self.identity.exists())
        self.assertFalse(self.path.exists())

    def test_identity_divergence_before_collection(self):
        self.identity.write_text('44444444-4444-4444-8444-444444444444', encoding='ascii')
        with self.assertRaises(QueueIntegrityError):
            self.run_queue()
        self.assertFalse(self.path.exists())

    def test_foreign_queue_before_collection(self):
        with SnapshotQueue(self.path, replace(context(), client_id='44444444-4444-4444-8444-444444444444')):
            pass
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=AssertionError('No collection')):
            with self.assertRaises(QueueIntegrityError):
                self.run_queue()

    def test_expired_authorization_before_collection(self):
        with self.assertRaises(ValueError):
            self.run_queue(replace(self.config, authorization_until='2001-01-01T00:00:00+00:00'))
        self.assertFalse(self.path.exists())

    def test_collection_failure_releases_reservation_no_send(self):
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=ValueError('Synthetic invalid result')):
            with self.assertRaises(ValueError):
                self.run_queue(send_once=True, authorized_transmission=True,
                               requester=Mock(side_effect=AssertionError('No send')))
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['items'], 0)
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)

    def test_minimization_runtime_uses_only_authorized_synthetic_queries(self):
        calls = []
        def runner(name, config):
            calls.append(name)
            query = self.config.policy.query(name)
            return {key: FIXTURES[name][key] for key in query.fields}
        collectors = {name: WindowsCollector(name, runner, lambda: 'Windows', minimized_identity=name == 'identity')
                      for name in self.config.policy.groups}
        reference = self.run_queue(collectors=collectors)
        self.assertEqual(set(calls), {'identity', 'cpu'})
        with SnapshotQueue(self.path, context()) as queue:
            item = queue.claim(reference, context())
            self.assertIsNone(item.identity.hostname.value)
            self.assertIsNone(item.identity.uptime_seconds.value)

    def test_send_once_persisted_before_request_valid_ack(self):
        requests = []
        def request(*args, **kwargs):
            self.assertTrue((self.path / 'queue.sqlite3').exists())
            # Public queue cannot be concurrently recovered while this send is active.
            with self.assertRaises(QueueBusy):
                with SnapshotQueue(self.path, context(), QueueLimits(lock_timeout=0)):
                    pass
            requests.append(1)
            return transport().requester(*args, **kwargs)
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()) as collect:
            self.run_queue(send_once=True, authorized_transmission=True, requester=request)
        self.assertEqual((collect.call_count, len(requests)), (1, 1))
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})

    def test_bad_ack_preserves_same_snapshot(self):
        requester = Mock(return_value=(201, b'{}'))
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()) as collect:
            with self.assertRaises(DeliveryError):
                self.run_queue(send_once=True, authorized_transmission=True, requester=requester)
        self.assertEqual((collect.call_count, requester.call_count), (1, 1))
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.claim(fixture().snapshot_id, context()), fixture())

    def test_identity_changed_during_collection_keeps_pending_no_send(self):
        def collect(*args, **kwargs):
            self.identity.write_text('44444444-4444-4444-8444-444444444444', encoding='ascii')
            return fixture()
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=collect):
            with self.assertRaises(QueueIntegrityError):
                self.run_queue(send_once=True, authorized_transmission=True,
                               requester=Mock(side_effect=AssertionError('No send')))
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_identity_changed_storage_only_is_rejected_but_payload_preserved(self):
        def collect(*args, **kwargs):
            self.identity.write_text('44444444-4444-4444-8444-444444444444', encoding='ascii')
            return fixture()
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=collect):
            with self.assertRaises(QueueIntegrityError):
                self.run_queue()
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_export_keeps_same_snapshot_after_confirmed_send(self):
        config = replace(self.config, output=self.root / 'fictional-export.json')
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()):
            self.run_queue(config, send_once=True, authorized_transmission=True, requester=transport().requester)
        self.assertEqual(config.output.read_bytes(), fixture().to_json())

    def test_export_failure_keeps_pending_and_prevents_send(self):
        config = replace(self.config, output=self.root / 'fictional-export.json')
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()), \
             patch('berga_sentinel.agent.queued_delivery.LocalFileTransport.send', side_effect=OSError('Synthetic disk failure')):
            with self.assertRaises(OSError):
                self.run_queue(config, send_once=True, authorized_transmission=True,
                               requester=Mock(side_effect=AssertionError('No send')))
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_export_inside_queue_rejected_before_collection(self):
        with SnapshotQueue(self.path, context()):
            pass
        config = replace(self.config, output=self.path / 'queue.sqlite3-journal')
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=AssertionError('No collection')):
            with self.assertRaises(ValueError):
                self.run_queue(config)
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect()['items'], 0)

    def test_cli_explicit_route_and_sanitized_success(self):
        argv = ['collect-queue', '--authorized-collection', '--authorized-storage', '--identity-file', str(self.identity),
            '--queue-dir', str(self.path), '--agent-id', AGENT, '--client-id', CLIENT, '--endpoint-id', ENDPOINT,
            '--url', URL, '--thumbprint', 'a' * 40, '--group', 'identity', '--authorization-reference', 'FICTIONAL',
            '--authorization-responsible', 'FICTIONAL', '--purpose', 'Synthetic', '--authorization-until', '2099-01-01T00:00:00+00:00']
        output = io.StringIO()
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()), redirect_stdout(output):
            self.assertEqual(main(argv), 0)
        self.assertIn('no transmission requested', output.getvalue())
        self.assertNotIn(AGENT, output.getvalue())
        self.assertNotIn('inventory', output.getvalue())

    def test_cli_failure_sanitized_and_does_not_claim_integrity(self):
        argv = ['collect-queue', '--authorized-collection', '--authorized-storage', '--identity-file', str(self.identity),
            '--queue-dir', str(self.path), '--agent-id', AGENT, '--client-id', CLIENT, '--endpoint-id', ENDPOINT,
            '--url', URL, '--thumbprint', 'a' * 40, '--group', 'identity', '--authorization-reference', 'FICTIONAL',
            '--authorization-responsible', 'FICTIONAL', '--purpose', 'Synthetic', '--authorization-until', '2099-01-01T00:00:00+00:00']
        output = io.StringIO()
        with patch('berga_sentinel.agent.queued_delivery.collect_and_queue', side_effect=QueueIntegrityError('PRIVATE-FICTITIOUS-DIAGNOSTIC')), \
             redirect_stderr(output), self.assertRaises(SystemExit) as result:
            main(argv)
        self.assertEqual(result.exception.code, 1)
        self.assertIn('Queue integrity not confirmed', output.getvalue())
        self.assertNotIn('PRIVATE-FICTITIOUS', output.getvalue())

    def test_collect_send_dispatch_preserved(self):
        with patch('berga_sentinel.agent.__main__.explicit_delivery_main', return_value=0) as legacy:
            self.assertEqual(main(['collect-send', '--fictional']), 0)
        legacy.assert_called_once_with(['--fictional'])


if __name__ == '__main__':
    unittest.main()
