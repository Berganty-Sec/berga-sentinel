"""Real SQLite/worker processes, synthetic data, and bounded foreground execution."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sqlite3
import threading
import time
import unittest
from contextlib import closing, redirect_stdout

import test_backend_analysis as fixtures
from berga_sentinel.backend.analysis import CentralRiskAnalyzer
from berga_sentinel.backend.models import StorageUnavailable
from berga_sentinel.backend.runner import (RunnerConfig, WorkerRunner, RunnerAlreadyActive,
    exclusive_runner, runner_status, main, _cycle, _error_code)
from berga_sentinel.backend.runner_storage import initialize_runner, require_runner_schema
from berga_sentinel.backend.storage import StorageLimits
from berga_sentinel.backend.worker import SnapshotWorker
from berga_sentinel.backend.worker_models import WorkerPolicy, WorkerIntegrityError
from berga_sentinel.backend.worker_storage import initialize_worker


class RunnerTests(unittest.TestCase):
    register = fixtures.AnalysisTests.register
    persist = fixtures.AnalysisTests.persist
    source = fixtures.AnalysisTests.source

    def setUp(self):
        fixtures.AnalysisTests.setUp(self)
        initialize_worker(self.repository)
        initialize_runner(self.repository)
        self.config = RunnerConfig(interval_seconds=0.1, cycle_timeout_seconds=10,
            shutdown_seconds=3, max_backoff_seconds=1, heartbeat_seconds=0.2)

    def runner(self, **kwargs):
        return WorkerRunner(self.database, config=kwargs.pop('config', self.config), **kwargs)

    def counts(self):
        with self.repository._connection() as db:
            return tuple(db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                for table in ('inventory_snapshots', 'risk_analyses', 'worker_tasks'))

    def test_automatic_cycle_and_restart_are_idempotent(self):
        self.persist()
        results = []
        self.assertEqual(self.runner().run(cycles=1, on_cycle=results.append), 1)
        self.assertTrue(results[0]['ok'], results)
        self.assertEqual(results[0]['metrics']['processed'], 1)
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(self.runner().run(cycles=1), 1)
        self.assertEqual(self.counts(), (1, 1, 1))
        status = runner_status(self.database)
        self.assertEqual(status['cycles'], 2)
        self.assertEqual(status['state'], 'stopped')
        self.assertFalse(status['active'])
        self.assertEqual(status['last_metrics']['attempts'], 0)

    def test_new_snapshot_is_detected_on_next_interval(self):
        results = []
        def arrived(result):
            results.append(result)
            if len(results) == 1:
                self.persist()
        self.runner().run(cycles=2, on_cycle=arrived)
        self.assertEqual([r['metrics']['processed'] for r in results], [0, 1])
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_two_schedulers_cannot_hold_same_database(self):
        with exclusive_runner(self.database):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(self.runner().run, cycles=1)
                with self.assertRaises(RunnerAlreadyActive):
                    future.result(timeout=10)
        self.runner().run(cycles=1)

    def test_lock_file_is_preserved_not_truncated_or_deleted(self):
        path = Path(str(self.database.resolve()) + '.worker-runner.lock')
        path.write_bytes(b'FICTITIOUS EXISTING LOCK MARKER')
        with exclusive_runner(self.database):
            # Windows byte-range locks prohibit reading the locked byte itself.
            self.assertTrue(path.exists())
        self.assertEqual(path.read_bytes(), b'FICTITIOUS EXISTING LOCK MARKER')

    def test_child_timeout_is_bounded_and_restart_can_process(self):
        self.persist()
        short = replace(self.config, cycle_timeout_seconds=0.1, heartbeat_seconds=0.1)
        results = []
        started = time.monotonic()
        self.runner(config=short).run(cycles=1, on_cycle=results.append)
        self.assertLess(time.monotonic() - started, 8)
        self.assertEqual(results[0].get('error'), 'cycle_timeout')
        self.assertEqual(runner_status(self.database)['failures'], 1)
        self.runner().run(cycles=1)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_interrupted_claim_and_expired_lease_are_recovered(self):
        self.persist()
        policy = WorkerPolicy(lease_seconds=1, base_seconds=1, max_seconds=2)
        before = time.time() - 5
        worker = SnapshotWorker(self.repository, policy=policy, clock=lambda: before)
        worker.discover(self.principal)
        claim = worker._claim(self.principal, [])
        worker._checkpoint(self.principal, claim)
        results = []
        self.runner(policy=policy).run(cycles=1, on_cycle=results.append)
        self.assertEqual(results[0]['metrics']['recovered_leases'], 1)
        self.assertEqual(self.counts(), (1, 1, 1))
        with self.repository._connection() as db:
            row = db.execute('SELECT attempts,state FROM worker_tasks').fetchone()
            self.assertEqual(tuple(row), (2, 'done'))

    def test_future_lease_is_not_stolen(self):
        self.persist()
        worker = SnapshotWorker(self.repository)
        worker.discover(self.principal)
        worker._claim(self.principal, [])
        self.runner().run(cycles=1)
        self.assertEqual(self.counts(), (0, 0, 1))
        self.assertEqual(runner_status(self.database)['queue_by_state'], {'projecting': 1})

    def test_stop_during_child_is_graceful_and_joined(self):
        self.persist()
        stop = threading.Event()
        config = replace(self.config, shutdown_seconds=8, cycle_timeout_seconds=15)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.runner(config=config).run, stop_event=stop)
            try:
                deadline = time.monotonic() + 10
                started = False
                while time.monotonic() < deadline:
                    with closing(sqlite3.connect(self.database)) as db:
                        started = db.execute('SELECT cycle_started_at FROM worker_runner').fetchone()[0] is not None
                    if started:
                        break
                    time.sleep(0.01)
                self.assertTrue(started, 'No supervised cycle started')
            finally:
                stop.set()
            future.result(timeout=20)
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(runner_status(self.database)['state'], 'stopped')

    def test_stop_between_cycles_does_not_start_another_child(self):
        stop = threading.Event()
        results = []
        def stopped(result):
            results.append(result)
            stop.set()
        self.runner().run(stop_event=stop, on_cycle=stopped)
        self.assertEqual(len(results), 1)

    def test_shutdown_requested_before_start_runs_no_work(self):
        self.persist()
        stop = threading.Event()
        stop.set()
        self.assertEqual(self.runner().run(stop_event=stop), 0)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_storage_outage_recovers_with_bounded_backoff(self):
        blocker = sqlite3.connect(self.database, isolation_level=None)
        results = []
        def released(result):
            results.append(result)
            if len(results) == 1:
                blocker.execute('BEGIN IMMEDIATE')
            elif len(results) == 2:
                blocker.rollback()
                self.persist()
        try:
            # Exercise the real runtime policy: supervisor metadata has its own
            # 0.1s bound, while worker transactions retain their 5s busy timeout.
            self.runner().run(cycles=3, on_cycle=released)
        finally:
            blocker.close()
        self.assertEqual(results[1]['error'], 'storage_unavailable')
        self.assertTrue(results[2]['ok'])
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(runner_status(self.database)['failures'], 1)
        self.assertEqual(runner_status(self.database)['cycles'], 3)

    def test_scope_selection_is_bounded_fair_and_client_isolated(self):
        self.persist()
        self.persist(self.other_item, self.other)
        config = asdict(replace(self.config, scope_limit=1, batch_limit=1))
        first = _cycle(str(self.database), asdict(StorageLimits()), asdict(WorkerPolicy()), config, ('', ''))
        self.assertEqual(first['metrics']['scopes'], 1)
        self.assertEqual(self.counts(), (1, 1, 1))
        second = _cycle(str(self.database), asdict(StorageLimits()), asdict(WorkerPolicy()), config, first['cursor'])
        self.assertEqual(second['metrics']['processed'], 1)
        self.assertEqual(self.counts(), (2, 2, 2))
        with self.repository._connection() as db:
            for row in db.execute('SELECT client_id,agent_id,endpoint_id FROM inventory_snapshots'):
                self.assertIn(tuple(row), [(p.client_id, p.agent_id, p.endpoint_id) for p in (self.principal, self.other)])

    def test_disabled_credential_never_schedules_scope(self):
        self.persist()
        with self.repository._connection() as db:
            db.execute('UPDATE credentials SET enabled=0')
        self.runner().run(cycles=1)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(runner_status(self.database)['unregistered'], 1)

    def test_unknown_policy_fails_closed_without_resetting_tasks(self):
        self.persist()
        worker = SnapshotWorker(self.repository, policy=WorkerPolicy(max_attempts=2))
        worker.discover(self.principal)
        self.runner().run(cycles=2)
        status = runner_status(self.database)
        self.assertEqual(status['state'], 'failed')
        self.assertEqual(status['last_error'], 'integrity_error')
        self.assertEqual(status['cycles'], 1)
        self.assertEqual(self.counts(), (0, 0, 1))

    def test_health_separates_collection_receive_projection_analysis(self):
        self.persist()
        self.runner().run(cycles=1)
        status = runner_status(self.database)
        for name in ('last_collection_at', 'last_received_at', 'last_projected_at', 'last_analyzed_at'):
            self.assertIsNotNone(status[name])
        text = json.dumps(status)
        for secret in (self.principal.client_id, self.principal.agent_id, self.principal.subject,
                       self.item.identity.hostname.value, str(self.database)):
            self.assertNotIn(secret, text)

    def test_crash_status_requires_lock_and_heartbeat_not_just_db_flag(self):
        with self.repository._connection() as db:
            db.execute("UPDATE worker_runner SET state='running',heartbeat_at=?", (datetime.now(timezone.utc).isoformat(),))
        status = runner_status(self.database)
        self.assertEqual(status['state'], 'interrupted')
        self.assertFalse(status['responsive'])
        with exclusive_runner(self.database):
            status = runner_status(self.database)
            self.assertTrue(status['active'])
            self.assertTrue(status['responsive'])

    def test_runtime_requires_explicit_migration_and_never_creates_database(self):
        missing = self.database.parent / 'absent.sqlite3'
        with self.assertRaises(FileNotFoundError):
            WorkerRunner(missing)
        self.assertFalse(missing.exists())
        with self.repository._connection() as db:
            db.execute('DROP TABLE runner_migrations')
        with self.assertRaises(WorkerIntegrityError):
            self.runner()
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='runner_migrations'").fetchone())

    def test_additive_migration_repeatable_and_conflicts_rollback(self):
        initialize_runner(self.repository)
        with self.repository._connection() as db:
            require_runner_schema(db)
            db.execute('DROP TABLE runner_migrations')
        with self.assertRaises(StorageUnavailable):
            initialize_runner(self.repository)
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='runner_migrations'").fetchone())
            self.assertEqual(db.execute('SELECT state FROM worker_runner').fetchone()[0], 'idle')

    def test_configuration_bounds_backoff_and_cli_preview(self):
        for options in ({'interval_seconds': 0}, {'cycle_timeout_seconds': float('nan')},
                        {'scope_limit': 33}, {'scope_limit': 32, 'batch_limit': 128},
                        {'batch_limit': True}, {'shutdown_seconds': -1}):
            with self.assertRaises(ValueError):
                RunnerConfig(**options)
        self.assertEqual(self.config.delay(1), 0.2)
        self.assertEqual(self.config.delay(100), 1)
        absent = self.database.parent / 'not-created.sqlite3'
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(['--database', str(absent), 'prepare']), 0)
        self.assertFalse(absent.exists())
        self.assertIn('Preview only', output.getvalue())

    def test_explicit_cli_preparation_and_status(self):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(['--database', str(self.database), 'prepare', '--apply']), 0)
            self.assertEqual(main(['--database', str(self.database), 'status']), 0)
        self.assertNotIn(str(self.database), output.getvalue())
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(['--database', str(self.database.parent / 'missing'), 'run']), 1)
        self.assertNotIn('missing', output.getvalue())

    def test_real_foreground_cli_is_bounded_and_restores_signal_handlers(self):
        import signal
        self.persist()
        handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
        with redirect_stdout(io.StringIO()) as output:
            result = main(['--database', str(self.database), 'run', '--cycles', '1'])
        self.assertEqual(result, 0)
        event = json.loads(output.getvalue())
        self.assertEqual(event['event'], 'worker_cycle')
        self.assertEqual(event['metrics']['processed'], 1)
        self.assertGreaterEqual(event['metrics']['duration_seconds'], 0)
        self.assertNotIn(self.principal.client_id, output.getvalue())
        self.assertEqual(handlers, {s: signal.getsignal(s) for s in handlers})
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_schema_errors_are_fatal_and_database_alias_is_rejected(self):
        from berga_sentinel.backend.analysis_models import AnalysisIntegrityError
        from berga_sentinel.backend.processing_models import ProjectionIntegrityError
        import os
        self.assertEqual(_error_code(AnalysisIntegrityError('FICTITIOUS PRIVATE')), 'integrity_error')
        self.assertEqual(_error_code(ProjectionIntegrityError('FICTITIOUS PRIVATE')), 'integrity_error')
        alias = self.database.parent / 'alias.sqlite3'
        os.link(self.database, alias)
        with self.assertRaises(ValueError):
            self.runner()
        with self.assertRaises(ValueError):
            with exclusive_runner(alias):
                self.fail('Database alias accepted')
