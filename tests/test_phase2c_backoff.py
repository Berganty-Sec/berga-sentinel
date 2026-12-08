"""Deterministic automatic replay tests: no real time waits or network."""
from dataclasses import replace
import io
import sqlite3
import unittest
from unittest.mock import Mock, patch

import test_phase2c_queue as queue_tests
from test_phase2c_queue import fixture, context, transport, OTHER
from berga_sentinel.agent.queue import QueueIntegrityError, QueueStorageError
from berga_sentinel.agent.retry import RetryPolicy, retry_due, run_retry


class BackoffTests(unittest.TestCase):
    open = queue_tests.QueueTests.open

    def setUp(self):
        queue_tests.QueueTests.setUp(self)
        self.stack.enter_context(patch('platform.system', return_value='Windows'))
        for target in ('berga_sentinel.agent.runtime.collect_snapshot',
                       'berga_sentinel.agent.collectors.windows.WindowsCollector.collect',
                       'berga_sentinel.agent.transport.https.request',
                       'berga_sentinel.agent.transport.winhttp.request'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.tick = 1000.0
        self.policy = RetryPolicy(max_attempts=3, base_seconds=10, max_seconds=20, jitter=0.25)
        self.gate = Mock()

    def clock(self):
        return self.tick

    def due(self, queue, sender, **kwargs):
        return retry_due(queue, sender, kwargs.pop('policy', self.policy), authorized=True,
                         before_send=kwargs.pop('before_send', self.gate), clock=self.clock,
                         random_sample=kwargs.pop('random_sample', lambda: 0), **kwargs)

    def enqueue(self, queue):
        queue.enqueue(queue.reserve(), fixture())

    def schedule(self, queue):
        return queue.connection.execute('SELECT attempts,next_at,stopped FROM retry_schedule').fetchone()

    def test_transient_failure_backoff_and_success(self):
        successful = transport().requester
        requester = Mock(side_effect=[OSError('offline'), (503, b'{}'),
                                     successful('', '', body=fixture().to_json())])
        sender = transport(requester)
        with self.open() as queue:
            self.enqueue(queue)
            self.assertEqual(self.due(queue, sender)['attempted'], 1)
            self.assertEqual(self.schedule(queue), (1, 1010, 0))
            self.assertEqual(self.due(queue, sender)['attempted'], 0)
            self.tick = 1010
            self.due(queue, sender)
            self.assertEqual(self.schedule(queue), (2, 1030, 0))
            self.tick = 1030
            self.assertEqual(self.due(queue, sender)['acknowledged'], 1)
            self.tick += 100
            self.assertEqual(self.due(queue, sender)['attempted'], 0)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})
        self.assertEqual(requester.call_count, 3)
        self.assertEqual(len({call.kwargs['body'] for call in requester.call_args_list}), 1)

    def test_restart_preserves_exhaustion_payload_and_digest(self):
        requester = Mock(return_value=(503, b'{}'))
        with self.open() as queue:
            self.enqueue(queue)
            original = queue.connection.execute('SELECT snapshot_id,payload,digest FROM entries').fetchone()
            self.due(queue, transport(requester))
        for tick in (1010, 1030):
            self.tick = tick
            with self.open() as queue:
                self.due(queue, transport(requester))
        self.tick = 99999
        with self.open() as queue:
            self.assertEqual(self.due(queue, transport(requester))['attempted'], 0)
            self.assertEqual(self.schedule(queue)[::2], (3, 1))
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.connection.execute('SELECT snapshot_id,payload,digest FROM entries').fetchone(), original)
        self.assertEqual(requester.call_count, 3)

    def _exhaust_then_recover(self, queue, failure):
        """The first entry exhausts its budget while the backend is down; a second
        entry, collected later, is then acknowledged once the backend is back."""
        acknowledge = transport().requester
        state = {'down': True}
        def requester(url, thumbprint, *, body, **kwargs):
            if state['down']:
                return failure
            return acknowledge(url, thumbprint, body=body, **kwargs)
        self.enqueue(queue)
        first = queue.connection.execute('SELECT snapshot_id FROM entries').fetchone()[0]
        for _ in range(10):
            self.due(queue, transport(requester))
            self.tick += 100
        exhausted = self.schedule(queue)
        queue.enqueue(queue.reserve(), replace(fixture(), snapshot_id=OTHER))
        state['down'] = False
        return first, exhausted, transport(requester)

    def budget(self, queue, reference):
        return queue.connection.execute(
            'SELECT attempts,next_at,stopped FROM retry_schedule WHERE snapshot_id=?', (reference,)).fetchone()

    def test_backend_recovery_rearms_entries_exhausted_during_outage(self):
        with self.open() as queue:
            first, exhausted, sender = self._exhaust_then_recover(queue, (503, b'{}'))
            self.assertEqual(exhausted[::2], (3, 1))  # stopped after the 3-attempt budget
            # Backend back: the fresh entry is acknowledged, which re-arms the exhausted one.
            self.assertEqual(self.due(queue, sender)['acknowledged'], 1)
            self.assertEqual(self.budget(queue, first), (0, 0, 0))
            self.tick += 100
            self.assertEqual(self.due(queue, sender)['acknowledged'], 1)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 2})

    def test_entry_exhausted_by_crashes_is_rearmed_after_success(self):
        with self.open() as queue:
            self.enqueue(queue)
            first = queue.connection.execute('SELECT snapshot_id FROM entries').fetchone()[0]
        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt()
        for _ in range(3):  # each crash mid-send consumes one attempt; restart recovers
            with self.open() as queue, self.assertRaises(KeyboardInterrupt):
                self.due(queue, transport(interrupted))
            self.tick += 100
        with self.open() as queue:
            self.assertEqual(self.budget(queue, first)[::2], (3, 0))
            self.assertEqual(self.due(queue, transport())['attempted'], 0)  # exhausted: no resend loop
            queue.enqueue(queue.reserve(), replace(fixture(), snapshot_id=OTHER))
            self.assertEqual(self.due(queue, transport())['acknowledged'], 1)
            self.assertEqual(self.budget(queue, first), (0, 0, 0))

    def test_permanent_rejection_is_not_rearmed_by_later_success(self):
        with self.open() as queue:
            first, exhausted, sender = self._exhaust_then_recover(queue, (403, b'{}'))
            self.assertEqual(exhausted[::2], (1, 1))  # rejected on the first attempt
            self.assertEqual(self.due(queue, sender)['acknowledged'], 1)
            self.tick += 100
            self.assertEqual(self.due(queue, sender)['attempted'], 0)
            self.assertEqual(self.budget(queue, first)[::2], (1, 1))
            self.assertEqual(queue.inspect()['states'], {'pending': 1, 'acknowledged': 1})
    def test_crash_reserves_attempt_and_cooldown_before_post(self):
        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt()
        with self.open() as queue:
            self.enqueue(queue)
            with self.assertRaises(KeyboardInterrupt):
                self.due(queue, transport(interrupted))
        requester = Mock(side_effect=transport().requester)
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(self.schedule(queue), (1, 1010, 0))
            self.assertEqual(self.due(queue, transport(requester))['attempted'], 0)
            requester.assert_not_called()
            self.tick = 1010
            self.assertEqual(self.due(queue, transport(requester))['acknowledged'], 1)
            self.assertEqual(self.schedule(queue)[0], 2)

    def test_jitter_is_persisted_and_cap_is_bounded(self):
        with self.open() as queue:
            self.enqueue(queue)
            self.due(queue, transport(lambda *args, **kwargs: (503, b'{}')), random_sample=lambda: 1)
            self.assertEqual(self.schedule(queue), (1, 1007.5, 0))
        self.assertEqual(self.policy.delay(100, 0), 20)
        self.assertEqual(self.policy.delay(100, 1), 15)

    def test_backend_cooldown_prevents_other_pending_items_from_bypassing_failure(self):
        requester = Mock(return_value=(503, b'{}'))
        with self.open() as queue:
            self.enqueue(queue)
            queue.enqueue(queue.reserve(), replace(fixture(), snapshot_id=OTHER))
            self.due(queue, transport(requester), max_items=2)
            self.assertEqual(self.due(queue, transport(requester), max_items=2)['attempted'], 0)
            self.assertEqual(queue.inspect()['states'], {'pending': 2})
        requester.assert_called_once()

    def test_invalid_ack_and_permanent_http_stop_without_confirmation(self):
        for name, response in (('bad-ack', (201, b'{}')), ('forbidden', (403, b'{}'))):
            self.path = self.root / name
            requester = Mock(return_value=response)
            with self.open() as queue:
                self.enqueue(queue)
                self.due(queue, transport(requester))
                self.tick += 100
                self.due(queue, transport(requester))
                self.assertEqual(self.schedule(queue)[::2], (1, 1))
                self.assertEqual(queue.inspect()['states'], {'pending': 1})
                self.assertIsNone(queue.connection.execute('SELECT acknowledged_at FROM entries').fetchone()[0])
            requester.assert_called_once()

    def test_authorization_failure_does_not_consume_attempt(self):
        with self.open() as queue:
            self.enqueue(queue)
            gate = Mock(side_effect=[None, ValueError('expired')])
            requester = Mock()
            with self.assertRaises(ValueError):
                self.due(queue, transport(requester), before_send=gate)
            self.assertIsNone(self.schedule(queue))
            requester.assert_not_called()

    def test_policy_change_cannot_reset_attempts(self):
        with self.open() as queue:
            self.enqueue(queue)
            self.due(queue, transport(lambda *args, **kwargs: (503, b'{}')))
        with self.open() as queue:
            with self.assertRaises(QueueIntegrityError):
                self.due(queue, transport(), policy=replace(self.policy, max_attempts=4))
            self.assertEqual(self.schedule(queue)[0], 1)

    def test_foreground_worker_releases_lock_during_wait_and_retries_automatically(self):
        with self.open() as queue:
            self.enqueue(queue)
        requester = Mock(side_effect=[(503, b'{}'), transport().requester('', '', body=fixture().to_json())])
        def sleep(seconds):
            with self.open() as queue:
                self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.tick += seconds
        result = run_retry(self.path, context(), transport(requester), self.policy,
            authorized=True, before_send=self.gate, max_cycles=3, poll_seconds=10,
            clock=self.clock, sleeper=sleep, random_sample=lambda: 0)
        self.assertEqual(result, {'attempted': 2, 'acknowledged': 1})

    def test_worker_cycle_bound_and_clock_rollback_never_spin_or_send_early(self):
        with self.open() as queue:
            self.enqueue(queue)
        requester = Mock(return_value=(503, b'{}'))
        sleep = Mock()
        result = run_retry(self.path, context(), transport(requester), self.policy,
            authorized=True, before_send=self.gate, max_cycles=2, poll_seconds=10,
            clock=self.clock, sleeper=sleep, random_sample=lambda: 0)
        self.assertEqual(result['attempted'], 1)
        sleep.assert_called_once_with(10)
        self.tick = 900
        with self.open() as queue:
            self.assertEqual(self.due(queue, transport(requester))['attempted'], 0)
        requester.assert_called_once()

    def test_explicit_opt_in_migration_and_purge_preserve_existing_entries(self):
        with self.open() as queue:
            self.enqueue(queue)
            original = queue.connection.execute('SELECT payload,digest FROM entries').fetchone()
            self.assertEqual(queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 1)
            self.due(queue, transport())
            self.assertEqual(queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 2)
            self.assertEqual(queue.connection.execute('SELECT payload,digest FROM entries').fetchone(), original)
        with self.open() as queue:
            self.assertEqual(queue.purge_acknowledged(authorized=True), 1)
            self.assertIsNone(self.schedule(queue))

    def test_invalid_policy_and_authorization_do_not_enable_retry(self):
        for options in ({'max_attempts': True}, {'max_attempts': 0}, {'base_seconds': 0},
                        {'jitter': 1}, {'max_seconds': float('inf')}, {'min_interval_seconds': 0}):
            with self.assertRaises(ValueError):
                RetryPolicy(**options)
        with self.open() as queue:
            with self.assertRaises(ValueError):
                retry_due(queue, transport(), self.policy)
            self.assertEqual(queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 1)

    def test_migration_and_attempt_storage_failure_never_post(self):
        class FailingConnection:
            def __init__(self, connection, prefix):
                self.connection, self.prefix = connection, prefix
            def __getattr__(self, name):
                return getattr(self.connection, name)
            def execute(self, sql, *args):
                if sql.startswith(self.prefix):
                    raise sqlite3.OperationalError('Fictional write failure')
                return self.connection.execute(sql, *args)

        requester = Mock()
        with self.open() as queue:
            self.enqueue(queue)
            connection = queue.connection
            queue.connection = FailingConnection(connection, 'CREATE TABLE retry_control')
            try:
                with self.assertRaises(QueueStorageError):
                    self.due(queue, transport(requester))
            finally:
                queue.connection = connection
            self.assertEqual(connection.execute('SELECT version FROM queue_metadata').fetchone()[0], 1)
            self.assertIsNone(connection.execute("SELECT name FROM sqlite_master WHERE name='retry_schedule'").fetchone())
            queue.connection = FailingConnection(connection, 'INSERT INTO retry_schedule')
            try:
                with self.assertRaises(QueueStorageError):
                    self.due(queue, transport(requester))
            finally:
                queue.connection = connection
            self.assertIsNone(self.schedule(queue))
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            requester.assert_not_called()

    def cli_args(self):
        from test_phase2c_queue import CLIENT, AGENT, ENDPOINT, URL
        identity = self.root / 'identity.txt'
        identity.write_text(AGENT, encoding='ascii')
        return ['retry-queue', '--queue-dir', str(self.path), '--identity-file', str(identity),
                '--agent-id', AGENT, '--client-id', CLIENT, '--endpoint-id', ENDPOINT,
                '--url', URL, '--thumbprint', 'a' * 40, '--authorization-reference', 'FICTIONAL',
                '--authorization-responsible', 'FICTIONAL', '--purpose', 'Offline regression',
                '--authorization-until', '2099-01-01T00:00:00+00:00']

    def test_cli_requires_declarations_before_opening_queue(self):
        from berga_sentinel.agent.__main__ import main
        with patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit) as exc:
            main(self.cli_args())
        self.assertEqual(exc.exception.code, 2)
        self.assertFalse(self.path.exists())

    def test_cli_routes_configuration_and_rechecks_existing_identity(self):
        from berga_sentinel.agent.__main__ import main
        with self.open() as queue:
            self.enqueue(queue)
        def run(*args, **kwargs):
            kwargs['before_send']()
            self.assertEqual(args[3].max_attempts, 3)
            self.assertEqual(kwargs['max_cycles'], 2)
            (self.root / 'identity.txt').write_text(OTHER, encoding='ascii')
            with self.assertRaises(QueueIntegrityError):
                kwargs['before_send']()
            return {'attempted': 0, 'acknowledged': 0}
        with patch('berga_sentinel.agent.retry.run_retry', side_effect=run) as worker, \
             patch('sys.stdout', new=io.StringIO()) as output:
            self.assertEqual(main(self.cli_args() + ['--authorized-storage', '--authorized-transmission',
                '--max-attempts', '3', '--max-cycles', '2']), 0)
        worker.assert_called_once()
        self.assertIn('0 validated ACKs', output.getvalue())
