"""Foreground supervisor: one bounded spawn child, OS lock, persistent status.

No implicit migration, collection, networking, daemon, or operator impersonation.
The child resolves active registry bindings locally and the worker reauthorizes
every transaction. A killed cycle leaves committed results and task leases intact.
"""
import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import json
import math
import multiprocessing
import os
from pathlib import Path
import signal
import stat
import threading
import time
from uuid import uuid4

from ..agent.models import strict_json
from .analysis import CentralRiskAnalyzer
from .analysis_models import AnalysisIntegrityError
from .analysis_storage import require_analysis_schema
from .dashboard_storage import DashboardRepository
from .migrations import require_migrated
from .models import StorageUnavailable, StorageCapacityExceeded, UnauthorizedAgent
from .processing_storage import require_processing_schema
from .processing_models import ProjectionIntegrityError
from .registry import resolve_principal
from .runner_storage import initialize_runner, require_runner_schema
from .storage import SQLiteSnapshotRepository, StorageLimits
from .worker import SnapshotWorker
from .worker_models import WorkerPolicy, WorkerIntegrityError
from .worker_storage import require_worker_schema


class RunnerAlreadyActive(Exception):
    pass


@dataclass(frozen=True)
class RunnerConfig:
    interval_seconds: float = 5.0
    cycle_timeout_seconds: float = 30.0
    shutdown_seconds: float = 10.0
    max_backoff_seconds: float = 300.0
    heartbeat_seconds: float = 1.0
    scope_limit: int = 4
    batch_limit: int = 16

    def __post_init__(self):
        for name in ('interval_seconds', 'cycle_timeout_seconds', 'shutdown_seconds',
                     'max_backoff_seconds', 'heartbeat_seconds'):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0.1 <= value <= 3600:
                raise ValueError('Invalid runner timing')
            object.__setattr__(self, name, float(value))
        if not self.heartbeat_seconds <= self.cycle_timeout_seconds:
            raise ValueError('Heartbeat must fit cycle timeout')
        if self.max_backoff_seconds < self.interval_seconds:
            raise ValueError('Backoff must cover interval')
        for name, maximum in (('scope_limit', 32), ('batch_limit', 128)):
            if type(getattr(self, name)) is not int or not 1 <= getattr(self, name) <= maximum:
                raise ValueError('Invalid runner batch bound')
        if self.scope_limit * self.batch_limit > 128:
            raise ValueError('At most 128 claims per cycle')

    def delay(self, failures):
        return min(self.max_backoff_seconds, self.interval_seconds * 2 ** min(max(0, failures), 20))


@contextmanager
def exclusive_runner(database):
    """Same canonical database path -> same persistent, never-truncated lock file.

    OS locks release on process death. All launchers must use this module; direct
    workers remain safe through transactional task claims. No file is deleted.
    """
    canonical = Path(database).resolve(strict=True)
    if canonical.stat().st_nlink != 1:
        raise ValueError('Database hardlinks are unsupported')
    path = Path(str(canonical) + '.worker-runner.lock')
    if path.is_symlink():
        raise ValueError('Unsafe runner lock path')
    flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    locked = False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink != 1:
            raise ValueError('Unsafe runner lock file')
        if os.name == 'nt':
            import msvcrt
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise RunnerAlreadyActive('Runner already active') from None
        else:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RunnerAlreadyActive('Runner already active') from None
        locked = True
        yield
    finally:
        if locked:
            if os.name == 'nt':
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _error_code(error):
    if isinstance(error, (StorageUnavailable, StorageCapacityExceeded)):
        return 'storage_unavailable'
    if isinstance(error, UnauthorizedAgent):
        return 'scope_revoked'
    if isinstance(error, (WorkerIntegrityError, ProjectionIntegrityError, AnalysisIntegrityError)):
        return 'integrity_error'
    if isinstance(error, ValueError):
        return 'configuration_error'
    return 'internal_error'


def _cycle(database, limits, policy, config, cursor):
    """Actual worker and Core; returns only counters + private scheduling cursor."""
    repository = SQLiteSnapshotRepository(Path(database), StorageLimits(**limits))
    worker = SnapshotWorker(repository, policy=WorkerPolicy(**policy))
    with repository._connection() as db:
        db.execute('BEGIN')
        require_worker_schema(db)
        # One credential per installation, selected from the active registry,
        # never from snapshot content or unverified ingress headers.
        query = '''SELECT a.client_id,a.agent_id,min(c.fingerprint) AS fingerprint
            FROM agents a JOIN credentials c ON a.agent_id=c.agent_id
            WHERE a.enabled=1 AND c.enabled=1 AND
            (a.client_id>? OR (a.client_id=? AND a.agent_id>?))
            GROUP BY a.client_id,a.agent_id ORDER BY a.client_id,a.agent_id LIMIT ?'''
        rows = db.execute(query, (cursor[0], cursor[0], cursor[1], config['scope_limit'])).fetchall()
        if not rows and cursor != ('', ''):
            rows = db.execute(query, ('', '', '', config['scope_limit'])).fetchall()
        principals = [resolve_principal(db, r['fingerprint']) for r in rows]
    counters = {name: 0 for name in ('scopes', 'discovered', 'attempts', 'processed', 'partial',
        'not_analyzable', 'transient_failures', 'permanent_failures', 'lease_losses',
        'recovered_leases', 'infrastructure_failures')}
    counters['duration_seconds'] = 0.0
    for principal in principals:
        metrics = worker.run_batch(principal, limit=config['batch_limit'])
        counters['scopes'] += 1
        for name in counters.keys() - {'scopes'}:
            counters[name] += getattr(metrics, name)
    last = (rows[-1]['client_id'], rows[-1]['agent_id']) if rows else ('', '')
    return {'metrics': counters, 'cursor': last}


def _child_cycle(connection, database, limits, policy, config, cursor):
    try:
        connection.send({'ok': True, **_cycle(database, limits, policy, config, cursor)})
    except Exception as error:
        connection.send({'ok': False, 'error': _error_code(error)})
    finally:
        connection.close()


def _utc():
    return datetime.now(timezone.utc).isoformat()


class WorkerRunner:
    def __init__(self, database, *, config=None, policy=None, limits=None):
        self.database = Path(database).resolve(strict=True)
        if not self.database.is_file() or self.database.stat().st_nlink != 1:
            raise ValueError('Existing SQLite database required')
        self.config = config or RunnerConfig()
        self.policy = policy or WorkerPolicy()
        self.limits = limits or StorageLimits()
        if not isinstance(self.config, RunnerConfig) or not isinstance(self.policy, WorkerPolicy) or not isinstance(self.limits, StorageLimits):
            raise ValueError('Explicit validated runner configuration required')
        # Supervisor metadata never blocks the watchdog for the worker's full
        # busy timeout. Worker transactions keep their own configured bound.
        self.repository = SQLiteSnapshotRepository(self.database,
            replace(self.limits, busy_timeout_seconds=min(self.limits.busy_timeout_seconds, 0.1)))
        # All readiness checks read-only: missing schema cannot be created here.
        readonly = DashboardRepository(self.database, self.limits)
        require_migrated(readonly)
        with readonly._connection() as db:
            require_processing_schema(db)
            require_analysis_schema(db)
            require_worker_schema(db)
            require_runner_schema(db)
        self.generation = None

    def _update(self, **values):
        allowed = {'generation', 'state', 'started_at', 'heartbeat_at', 'cycle_started_at',
                   'cycle_finished_at', 'last_error', 'last_metrics', 'cursor_client', 'cursor_agent'}
        if not values.keys() <= allowed:
            raise ValueError('Unknown runner metadata')
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_runner_schema(db)
            if self.generation is not None and db.execute('SELECT generation FROM worker_runner').fetchone()[0] != self.generation:
                raise WorkerIntegrityError('Runner generation changed')
            db.execute('UPDATE worker_runner SET ' + ','.join(name + '=?' for name in values) + ' WHERE singleton=1', tuple(values.values()))
            db.commit()

    def _finish(self, result, missed=0):
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_runner_schema(db)
            failed = not result['ok'] or bool(result.get('metrics', {}).get('infrastructure_failures'))
            changed = db.execute('''UPDATE worker_runner SET cycles=cycles+?,failures=failures+?,
                consecutive_failures=CASE WHEN ? THEN consecutive_failures+1 ELSE 0 END,
                cycle_finished_at=?,heartbeat_at=?,last_error=?,last_metrics=?,state='waiting',
                cursor_client=?,cursor_agent=? WHERE singleton=1 AND generation=?''',
                (1 + missed, int(failed) + missed, int(failed), _utc(), _utc(),
                 result.get('error') or ('storage_unavailable' if failed else None),
                 json.dumps(result.get('metrics'), sort_keys=True),
                 *(result.get('cursor', self._cursor)), self.generation))
            if changed.rowcount != 1:
                raise WorkerIntegrityError('Runner generation changed')
            db.commit()
            return db.execute('SELECT consecutive_failures FROM worker_runner').fetchone()[0]

    def _supervise(self, stop):
        ctx = multiprocessing.get_context('spawn')
        receiving, sending = ctx.Pipe(duplex=False)
        process = ctx.Process(target=_child_cycle, args=(sending, str(self.database), asdict(self.limits),
                            asdict(self.policy), asdict(self.config), self._cursor), daemon=False)
        deadline = time.monotonic() + self.config.cycle_timeout_seconds
        stopping_at = None
        next_heartbeat = time.monotonic() + self.config.heartbeat_seconds
        result = None
        try:
            process.start()
            sending.close()
            while process.is_alive():
                tick = time.monotonic()
                if stop.is_set() and stopping_at is None:
                    stopping_at = tick + self.config.shutdown_seconds
                if stopping_at is not None and tick >= stopping_at:
                    result = {'ok': False, 'error': 'cycle_interrupted'}
                    break
                if tick >= deadline:
                    result = {'ok': False, 'error': 'cycle_timeout'}
                    break
                if tick >= next_heartbeat:
                    try:
                        self._update(heartbeat_at=_utc())
                    except (StorageUnavailable, StorageCapacityExceeded):
                        # Child write transactions take precedence; a missed
                        # heartbeat must not abort an otherwise healthy batch.
                        pass
                    next_heartbeat = tick + self.config.heartbeat_seconds
                # Drain IPC before join; avoids pipe-buffer deadlock.
                if result is None and receiving.poll(0.05):
                    try:
                        result = receiving.recv()
                    except EOFError:
                        result = {'ok': False, 'error': 'child_failed'}
                process.join(0.05)
            if result is None and receiving.poll():
                try:
                    result = receiving.recv()
                except EOFError:
                    pass
            if result is None or (not process.is_alive() and process.exitcode != 0):
                result = {'ok': False, 'error': 'child_failed'}
            return result
        finally:
            if process.pid is not None:
                if process.is_alive():
                    process.terminate()
                process.join(2)
                if process.is_alive():
                    process.kill()
                    process.join(2)
                if process.is_alive():
                    raise WorkerIntegrityError('Child could not be stopped')
                process.close()
            receiving.close()
            sending.close()

    def run(self, *, stop_event=None, cycles=None, on_cycle=None):
        """Foreground; optional bounded cycles for local verification. No threads."""
        if cycles is not None and (type(cycles) is not int or not 1 <= cycles <= 10000):
            raise ValueError('Invalid cycle count')
        stop = stop_event if stop_event is not None else threading.Event()
        completed = 0
        failures = 0
        missed = 0
        with exclusive_runner(self.database):
            self._update(generation=str(uuid4()), state='running', started_at=_utc(), heartbeat_at=_utc())
            with self.repository._connection() as db:
                row = db.execute('SELECT * FROM worker_runner').fetchone()
                self.generation = row['generation']
                self._cursor = row['cursor_client'], row['cursor_agent']
            state = 'stopped'
            try:
                while not stop.is_set() and (cycles is None or completed < cycles):
                    try:
                        self._update(state='running', cycle_started_at=_utc(), heartbeat_at=_utc())
                        result = self._supervise(stop)
                        failures = self._finish(result, missed)
                        missed = 0
                        self._cursor = result.get('cursor', self._cursor)
                    except (StorageUnavailable, StorageCapacityExceeded):
                        result = {'ok': False, 'error': 'storage_unavailable'}
                        # A storage outage must not erase durable task leases or
                        # force a busy retry. Retain the previous durable cursor.
                        failures = min(20, failures + 1)
                        missed += 1
                    completed += 1
                    if on_cycle is not None:
                        on_cycle(result)
                    if result.get('error') in {'integrity_error', 'configuration_error'}:
                        state = 'failed'
                        break
                    if stop.is_set() or (cycles is not None and completed >= cycles):
                        break
                    until = time.monotonic() + self.config.delay(failures)
                    while not stop.is_set() and time.monotonic() < until:
                        stop.wait(min(self.config.heartbeat_seconds, max(0, until - time.monotonic())))
                        try:
                            self._update(heartbeat_at=_utc())
                        except (StorageUnavailable, StorageCapacityExceeded):
                            pass  # stale status is deliberately not responsive
                return completed
            except BaseException:
                state = 'failed'
                raise
            finally:
                try:
                    self._update(state=state, heartbeat_at=_utc())
                except (StorageUnavailable, StorageCapacityExceeded):
                    pass  # OS lock probe identifies an interrupted runner
                finally:
                    self.generation = None

    def status(self):
        """Trusted local admin status; no public endpoint or operational identities."""
        return runner_status(self.database, heartbeat_seconds=self.config.heartbeat_seconds)


def runner_status(database, *, heartbeat_seconds=1):
    repo = DashboardRepository(Path(database))
    with repo._connection() as db:
        db.execute('BEGIN')
        require_runner_schema(db)
        row = db.execute('SELECT * FROM worker_runner').fetchone()
        state = row['state']
        age = None if row['heartbeat_at'] is None else max(0, time.time() - datetime.fromisoformat(row['heartbeat_at']).timestamp())
        # Heartbeats alone are not proof of liveness: probe the OS lock.
        active = False
        if Path(str(Path(database).resolve()) + '.worker-runner.lock').exists():
            try:
                with exclusive_runner(database):
                    pass
            except RunnerAlreadyActive:
                active = True
        if not active and state in {'running', 'waiting'}:
            state = 'interrupted'
        version = CentralRiskAnalyzer(repo).analysis_id
        queue = dict(db.execute('''SELECT state,count(*) FROM worker_tasks
            WHERE analysis_id=? GROUP BY state''', (version,)).fetchall())
        clocks = {
            'last_collection_at': db.execute('SELECT max(completed_at) FROM authenticated_snapshots WHERE authenticated=1').fetchone()[0],
            'last_received_at': db.execute('SELECT max(received_at) FROM authenticated_snapshots WHERE authenticated=1').fetchone()[0],
            'last_projected_at': db.execute('SELECT max(projected_at) FROM inventory_snapshots').fetchone()[0],
            'last_analyzed_at': db.execute('SELECT max(analyzed_at) FROM risk_analyses').fetchone()[0],
        }
        unregistered = db.execute('''SELECT count(*) FROM authenticated_snapshots s WHERE authenticated=1
            AND NOT EXISTS (SELECT 1 FROM worker_tasks t WHERE t.client_id=s.client_id AND t.agent_id=s.agent_id
                AND t.snapshot_id=s.snapshot_id AND t.analysis_id=?)''', (version,)).fetchone()[0]
        return {'schema_version': 'runner.v1', 'analysis_version': version, 'state': state, 'active': active,
            'responsive': active and age is not None and age <= max(5, heartbeat_seconds * 3),
            'heartbeat_age_seconds': age, 'started_at': row['started_at'],
            'last_cycle_started_at': row['cycle_started_at'], 'last_cycle_finished_at': row['cycle_finished_at'],
            'cycles': row['cycles'], 'failures': row['failures'], 'consecutive_failures': row['consecutive_failures'],
            'last_error': row['last_error'], 'last_metrics': strict_json(row['last_metrics']) if row['last_metrics'] else None,
            'queue_by_state': queue, 'unregistered': unregistered, **clocks}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local foreground worker supervisor; no network or deployment')
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('operation', choices=('run', 'status', 'prepare'))
    parser.add_argument('--apply', action='store_true', help='Explicit additive runner migration only')
    parser.add_argument('--cycles', type=int)
    for name, value in asdict(RunnerConfig()).items():
        parser.add_argument('--' + name.replace('_', '-'), type=type(value), default=value)
    for name, value in asdict(WorkerPolicy()).items():
        parser.add_argument('--task-' + name.replace('_', '-'), type=type(value), default=value)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'prepare':
            if not args.apply:
                print('Preview only: additive runner metadata migration; no database opened.')
                return 0
            database = args.database.resolve(strict=True)
            with exclusive_runner(database):
                initialize_runner(SQLiteSnapshotRepository(database))
            print('Runner metadata prepared.')
            return 0
        if args.apply:
            raise ValueError('Apply only accepted for prepare')
        config = RunnerConfig(**{name: getattr(args, name) for name in asdict(RunnerConfig())})
        if args.operation == 'status':
            print(json.dumps(runner_status(args.database, heartbeat_seconds=config.heartbeat_seconds), sort_keys=True))
            return 0
        policy = WorkerPolicy(**{name: getattr(args, 'task_' + name) for name in asdict(WorkerPolicy())})
        runner = WorkerRunner(args.database, config=config, policy=policy)
        stop = threading.Event()
        previous = {}
        def shutdown(signum, frame):
            stop.set()
        try:
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous[signum] = signal.signal(signum, shutdown)
            runner.run(stop_event=stop, cycles=args.cycles,
                on_cycle=lambda result: print(json.dumps({'event': 'worker_cycle',
                    'ok': result['ok'], 'error': result.get('error'), 'metrics': result.get('metrics')}, sort_keys=True), flush=True))
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
        return 1 if runner.status()['state'] == 'failed' else 0
    except Exception:
        print(json.dumps({'event': 'runner_error', 'error': 'unavailable_or_invalid_configuration'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
