"""Abrupt termination of a running agent: repeated hard kills at random moments.

A spawned process runs real AgentRunner cycles (real SQLite spool, real OS
locks, DPAPI on Windows) against a fictitious in-process backend that records
what it received. The parent kills it with SIGKILL / TerminateProcess at random
points, again and again, then restarts the runner and checks that nothing was
corrupted, lost or left stuck.

This proves recovery from process death (crash, kill, service stop timeout).
It does NOT prove recovery from power loss: the OS page cache survives a killed
process but not a power cut. SQLite runs with synchronous=FULL and a DELETE
journal, which is power-safe on hardware that honours flushes; that last step
needs a physical power-cut test.
"""
from contextlib import ExitStack
from dataclasses import replace
import multiprocessing
import os
from pathlib import Path
import random
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from test_phase2c_contract import fixture, AGENT, ENDPOINT, URL
from test_phase2c_queue import CLIENT, context, transport
from berga_sentinel.agent.delivery import DeliveryConfig
from berga_sentinel.agent.policy import CollectionPolicy
from berga_sentinel.agent.queue import SnapshotQueue
from berga_sentinel.agent.runner import AgentRunner, RunnerSettings

ROUNDS = 12
GUARDS = ('socket.create_connection', 'socket.socket.connect', 'socket.socket.connect_ex',
          'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen')


def _runner(root, interval=60):
    config = DeliveryConfig(root / 'identity.txt', AGENT, CLIENT, ENDPOINT, URL, 'a' * 40,
        CollectionPolicy(frozenset({'identity', 'cpu'})), 'FICTIONAL-APPROVAL', 'FICTIONAL-OPERATOR',
        'Synthetic tests only', '2099-01-01T00:00:00+00:00')
    settings = RunnerSettings(config, root / 'queue', root / 'control', interval, 1, protect_queue=os.name == 'nt')
    # 100 clock units per second: a 60-unit collection interval elapses every 0.6 s.
    return AgentRunner(settings, clock=lambda: time.time() * 100)


def _guarded(stack, server_log):
    for target in GUARDS:
        stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
    stack.enter_context(patch('berga_sentinel.agent.queued_delivery.platform.system', return_value='Windows'))
    stack.enter_context(patch('berga_sentinel.agent.queued_delivery.collect_snapshot',
                              side_effect=lambda *a, **k: replace(fixture(), snapshot_id=str(uuid4()))))
    acknowledge = transport().requester

    def backend(url, thumbprint, *, body, **kwargs):
        status, response = acknowledge(url, thumbprint, body=body, **kwargs)
        from berga_sentinel.agent.models import AgentSnapshot
        with open(server_log, 'a', encoding='ascii') as log:  # backend commit precedes the ACK
            log.write(AgentSnapshot.from_json(body).snapshot_id + '\n')
            log.flush()
            os.fsync(log.fileno())
        return status, response
    return backend


def runner_worker(root, server_log, sender):
    with ExitStack() as stack:
        backend = _guarded(stack, server_log)
        runner = _runner(Path(root))
        sender.send('ready')
        while True:
            sender.send(runner.cycle(requester=backend))


class CrashResilienceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='berga-crash-fictional-'))
        self.addCleanup(self._cleanup)
        (self.root / 'identity.txt').write_text(AGENT, encoding='ascii')
        self.server_log = self.root.parent / (self.root.name + '-backend.log')
        self.server_log.touch()

    def _cleanup(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)
        self.server_log.unlink(missing_ok=True)

    def _round(self, rng, after_cycle=False):
        mp = multiprocessing.get_context('spawn')
        receiver, sender = mp.Pipe(duplex=False)
        process = mp.Process(target=runner_worker, args=(str(self.root), str(self.server_log), sender))
        process.start()
        sender.close()
        try:
            self.assertTrue(receiver.poll(60), 'worker did not start')
            self.assertEqual(receiver.recv(), 'ready')
            cycles = []
            if after_cycle:
                # On slow disks (an HDD fsync costs ~100 ms) the first cycle can outlast
                # the whole random window, so some rounds wait for one completed cycle
                # before the random delay. Kills still land at arbitrary points.
                self.assertTrue(receiver.poll(60), 'worker completed no cycle')
                cycles.append(receiver.recv())
            time.sleep(rng.uniform(0.05, 1.5))
            process.kill()  # SIGKILL on POSIX, TerminateProcess on Windows: no cleanup runs
            process.join(15)
            while True:
                try:  # Windows reports the killed writer as a broken pipe, even from poll()
                    if not receiver.poll(0):
                        break
                    message = receiver.recv()
                except (EOFError, OSError):
                    break
                if isinstance(message, dict):
                    cycles.append(message)
            return cycles
        finally:
            if process.is_alive():
                process.kill()
                process.join(5)
            process.close()
            receiver.close()

    def test_repeated_hard_kills_lose_and_corrupt_nothing(self):
        rng = random.Random(int(os.environ.get('BERGA_CRASH_SEED', '20261208')))
        completed = []
        for number in range(ROUNDS):
            cycles = self._round(rng, after_cycle=number % 3 == 0)
            completed.extend(cycles)
            for cycle in cycles:
                self.assertIsNone(cycle['collection_error'], cycle)
        self.assertGreater(len(completed), 0, 'no cycle completed between kills; widen the window')

        # Restart, as the service would after the crash, and drain the spool.
        with ExitStack() as stack:
            backend = _guarded(stack, self.server_log)
            runner = _runner(self.root, interval=86400)  # collect once more, then only deliver
            for _ in range(40):
                result = runner.cycle(requester=backend)
                self.assertIsNone(result['collection_error'], result)
                if result['pending'] == 0:
                    break
                time.sleep(0.7)
            self.assertEqual(result['pending'], 0, result)
            self.assertEqual(result['blocked'], 0, result)
            with SnapshotQueue(self.root / 'queue', context()) as queue:
                self.assertEqual(queue.connection.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                report = queue.inspect(verify_payloads=True)
                self.assertEqual(report['payloads_blocked'], 0, report)
                self.assertNotIn('blocked', report['states'])
                self.assertEqual(report['items'], 0, report)  # nothing stuck in_flight or unacknowledged
                self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)

        received = self.server_log.read_text(encoding='ascii').split()
        collected = sum(c['collected'] for c in completed)
        # Every collection a cycle reported as stored reached the backend at least once.
        # Duplicates are allowed: a kill between the backend's commit and the local ACK
        # makes the agent resend, and the backend deduplicates by snapshot id.
        self.assertGreaterEqual(len(set(received)), collected)
        print(f'\n[crash-resilience] rounds={ROUNDS} completed_cycles={len(completed)} '
              f'collected_before_kills={collected} backend_unique={len(set(received))} '
              f'resent_duplicates={len(received) - len(set(received))}')


if __name__ == '__main__':
    unittest.main()
