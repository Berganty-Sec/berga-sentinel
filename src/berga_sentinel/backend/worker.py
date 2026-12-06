"""Explicit bounded projection -> analysis worker, with durable budget and leases.

No daemon, network, sleep/retry loop, public route or automatic migration. Call
run_batch(principal) from a trusted internal scheduler. Stages keep their own
transactions/idempotence; task checkpoints are fenced with a unique lease token.
An expired worker may finish an idempotent stage, but cannot acknowledge a task
owned by its successor. Results persist even if checkpoint/finalization fails.
"""
from datetime import datetime, timezone
import math
import time
from uuid import uuid4

from ..agent.models import canonical_uuid
from .analysis import CentralRiskAnalyzer
from .analysis_models import AnalysisIntegrityError, AnalysisState
from .analysis_storage import require_analysis_schema
from .models import ProcessingState, StorageCapacityExceeded, StorageUnavailable
from .processing import SnapshotProcessor, _authorize
from .processing_models import ProjectionIntegrityError
from .processing_storage import require_processing_schema
from .worker_models import LeaseLost, WorkerIntegrityError, WorkerMetrics, WorkerPolicy
from .worker_storage import require_worker_schema


ERROR_CODES = {None, 'snapshot_invalid', 'projection_integrity', 'analysis_integrity',
               'engine_failed', 'storage_unavailable', 'capacity_unavailable',
               'processing_exception', 'invalid_configuration', 'attempt_limit'}
ACTIVE = {'projecting', 'analyzing'}


class SnapshotWorker:
    def __init__(self, repository, *, policy=None, analyzer=None, clock=time.time):
        self.repository = repository
        self.policy = policy or WorkerPolicy()
        self.analyzer = analyzer or CentralRiskAnalyzer(repository)
        if not isinstance(self.policy, WorkerPolicy) or not isinstance(self.analyzer, CentralRiskAnalyzer) or not callable(clock):
            raise ValueError('Explicit worker policy/analyzer/clock required')
        if self.analyzer.repository.path.resolve() != repository.path.resolve():
            raise ValueError('Worker and analyzer must share storage')
        self.processor = SnapshotProcessor(repository)
        self.clock = clock

    def _tick(self):
        tick = self.clock()
        if type(tick) not in (int, float) or not math.isfinite(tick) or not 0 <= tick <= 253402000000:
            raise ValueError('Invalid worker clock')
        return float(tick)

    def _scope(self, principal):
        return principal.client_id, principal.agent_id, principal.endpoint_id, self.analyzer.analysis_id

    def _ready(self, db, principal):
        _authorize(db, principal)
        require_processing_schema(db)
        require_analysis_schema(db)
        require_worker_schema(db)
        rows = db.execute('''SELECT * FROM worker_tasks
            WHERE client_id=? AND agent_id=? AND endpoint_id=? AND analysis_id=?''', self._scope(principal))
        for row in rows:
            if row['policy'] != self.policy.serialized():
                raise WorkerIntegrityError('Worker policy differs; explicit administration required')
            if (type(row['attempts']) is not int or not 0 <= row['attempts'] <= self.policy.max_attempts
                    or any(type(row[name]) not in (float, int) or not math.isfinite(row[name]) or row[name] < 0
                           for name in ('next_at', 'lease_until'))
                    or row['error_code'] not in ERROR_CODES
                    or (row['state'] in ACTIVE) != (row['lease_token'] is not None and row['lease_until'] > 0)
                    or (row['state'] not in ACTIVE and (row['lease_token'] is not None or row['lease_until'] != 0))
                    or (row['state'] == 'ready' and row['attempts'] != 0)
                    or (row['state'] != 'ready' and row['attempts'] == 0)
                    or (row['state'] == 'projecting' and row['phase'] != 'projection')
                    or (row['state'] in {'analyzing', 'done'} and row['phase'] != 'analysis')
                    or (row['state'] in {'done', 'blocked', 'exhausted'} and row['next_at'] != 0)
                    or (row['state'] == 'done') != (row['outcome'] is not None)):
                raise WorkerIntegrityError('Invalid worker task metadata')
            if row['lease_token'] is not None:
                try:
                    canonical_uuid(row['lease_token'])
                except ValueError:
                    raise WorkerIntegrityError('Invalid worker lease token') from None

    def discover(self, principal, *, limit=32):
        """Register at most limit authenticated sources for this scope/version."""
        self._limit(limit)
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            self._ready(db, principal)
            rows = db.execute('''SELECT s.snapshot_id FROM authenticated_snapshots s
                WHERE s.client_id=? AND s.agent_id=? AND s.endpoint_id=? AND s.authenticated=1
                AND NOT EXISTS (SELECT 1 FROM worker_tasks t WHERE t.client_id=s.client_id
                    AND t.agent_id=s.agent_id AND t.snapshot_id=s.snapshot_id AND t.analysis_id=?)
                ORDER BY s.received_at,s.snapshot_id LIMIT ?''', (*self._scope(principal), limit)).fetchall()
            for row in rows:
                db.execute('''INSERT INTO worker_tasks VALUES (?,?,?,?,?,?,'ready','projection',0,0,NULL,0,NULL,NULL)''',
                    (principal.client_id, principal.agent_id, row[0], self.analyzer.analysis_id,
                     principal.endpoint_id, self.policy.serialized()))
            db.commit()
            return len(rows)

    @staticmethod
    def _limit(limit):
        if type(limit) is not int or not 1 <= limit <= 128:
            raise ValueError('Worker batch limit must be between 1 and 128')

    def _claim(self, principal, excluded):
        tick = self._tick()
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            self._ready(db, principal)
            scope = self._scope(principal)
            db.execute('''UPDATE worker_tasks SET state='exhausted',lease_token=NULL,lease_until=0,
                error_code='attempt_limit',next_at=0 WHERE client_id=? AND agent_id=? AND endpoint_id=? AND analysis_id=?
                AND state IN ('projecting','analyzing','retry_wait','ready') AND attempts>=?
                AND lease_until<=?''', (*scope, self.policy.max_attempts, tick))
            query = '''SELECT * FROM worker_tasks WHERE client_id=? AND agent_id=? AND endpoint_id=? AND analysis_id=?
                AND state IN ('ready','retry_wait','projecting','analyzing') AND attempts<?
                AND next_at<=? AND lease_until<=?'''
            args = [*scope, self.policy.max_attempts, tick, tick]
            if excluded:
                query += ' AND snapshot_id NOT IN (' + ','.join('?' for _ in excluded) + ')'
                args.extend(excluded)
            query += ' ORDER BY next_at,snapshot_id LIMIT 1'
            row = db.execute(query, args).fetchone()
            if row is None:
                db.commit()
                return None
            token, attempt = str(uuid4()), row['attempts'] + 1
            state = 'projecting' if row['phase'] == 'projection' else 'analyzing'
            db.execute('''UPDATE worker_tasks SET state=?,attempts=?,next_at=?,lease_token=?,lease_until=?,error_code=NULL
                WHERE client_id=? AND agent_id=? AND snapshot_id=? AND analysis_id=?''',
                (state, attempt, tick + self.policy.delay(attempt), token, tick + self.policy.lease_seconds,
                 principal.client_id, principal.agent_id, row['snapshot_id'], self.analyzer.analysis_id))
            db.commit()  # uncertain crashes consume budget before stage execution
            return {'snapshot_id': row['snapshot_id'], 'token': token, 'phase': row['phase'],
                    'attempt': attempt, 'recovered': row['state'] in ACTIVE}

    def _checkpoint(self, principal, claim, *, phase=None):
        tick = self._tick()
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            self._ready(db, principal)
            phase = phase or claim['phase']
            changed = db.execute('''UPDATE worker_tasks SET phase=?,state=?,lease_until=?
                WHERE client_id=? AND agent_id=? AND snapshot_id=? AND analysis_id=?
                AND lease_token=? AND lease_until>? AND state IN ('projecting','analyzing')''',
                (phase, 'projecting' if phase == 'projection' else 'analyzing', tick + self.policy.lease_seconds,
                 principal.client_id, principal.agent_id, claim['snapshot_id'], self.analyzer.analysis_id, claim['token'], tick))
            if changed.rowcount != 1:
                raise LeaseLost('Worker lease no longer owned')
            db.commit()
            claim['phase'] = phase

    def _settle(self, principal, claim, *, outcome=None, error=None, transient=False):
        tick = self._tick()
        state = ('done' if outcome else 'retry_wait' if transient and claim['attempt'] < self.policy.max_attempts
                 else 'exhausted' if transient else 'blocked')
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            self._ready(db, principal)
            changed = db.execute('''UPDATE worker_tasks SET state=?,outcome=?,error_code=?,lease_token=NULL,lease_until=0,
                next_at=CASE WHEN ?='retry_wait' THEN max(next_at,?) ELSE 0 END
                WHERE client_id=? AND agent_id=? AND snapshot_id=? AND analysis_id=? AND lease_token=?
                AND lease_until>? AND state IN ('projecting','analyzing')''',
                (state, outcome, error, state, tick + self.policy.delay(claim['attempt']),
                 principal.client_id, principal.agent_id, claim['snapshot_id'], self.analyzer.analysis_id, claim['token'], tick))
            if changed.rowcount != 1:
                raise LeaseLost('Worker lease no longer owned')
            db.commit()

    def status(self, principal):
        """Sanitized persistent aggregate metrics for this authorized scope/version."""
        tick = self._tick()
        with self.repository._connection() as db:
            db.execute('BEGIN')
            self._ready(db, principal)
            rows = db.execute('''SELECT state,attempts,next_at,lease_until FROM worker_tasks
                WHERE client_id=? AND agent_id=? AND endpoint_id=? AND analysis_id=?''', self._scope(principal)).fetchall()
            unregistered = db.execute('''SELECT count(*) FROM authenticated_snapshots s
                WHERE s.client_id=? AND s.agent_id=? AND s.endpoint_id=? AND s.authenticated=1
                AND NOT EXISTS (SELECT 1 FROM worker_tasks t WHERE t.client_id=s.client_id
                    AND t.agent_id=s.agent_id AND t.snapshot_id=s.snapshot_id AND t.analysis_id=?)''',
                self._scope(principal)).fetchone()[0]
        pending = [r for r in rows if r['state'] in {'ready', 'retry_wait', *ACTIVE}]
        due_times = [max(r['next_at'], r['lease_until']) for r in pending]
        return {'pending': len(pending) + unregistered, 'unregistered': unregistered,
                'delayed': sum(t > tick for t in due_times),
                'active_leases': sum(r['state'] in ACTIVE and r['lease_until'] > tick for r in rows),
                'completed_total': sum(r['state'] == 'done' for r in rows),
                'blocked_total': sum(r['state'] == 'blocked' for r in rows),
                'exhausted_total': sum(r['state'] == 'exhausted' for r in rows),
                'total_attempts': sum(r['attempts'] for r in rows),
                'next_delay_seconds': max(0.0, min(due_times) - tick) if due_times and not unregistered else 0.0}

    def run_batch(self, principal, *, limit=32):
        """One pass, at most limit claims; never sleep, collect or retry in a loop.

        Resume interrupted projection/analysis using existing idempotent services.
        Failed analyses can be explicitly retried here under the task's budget.
        Source/projection/result corruption is permanent; unavailable storage and
        engine failures get bounded backoff. Revocation aborts the entire call.
        """
        self._limit(limit)
        started = time.monotonic()
        counts = {name: 0 for name in ('discovered', 'attempts', 'processed', 'partial', 'not_analyzable',
                  'transient_failures', 'permanent_failures', 'lease_losses', 'recovered_leases', 'infrastructure_failures')}
        seen = []
        try:
            counts['discovered'] = self.discover(principal, limit=limit)
            for _ in range(limit):
                claim = self._claim(principal, seen)
                if claim is None:
                    break
                seen.append(claim['snapshot_id'])
                counts['attempts'] += 1
                counts['recovered_leases'] += int(claim['recovered'])
                outcome, error, transient = None, None, False
                try:
                    self._checkpoint(principal, claim)
                    if claim['phase'] == 'projection':
                        projection = self.processor.process(principal, claim['snapshot_id'])
                        if projection.state == ProcessingState.FAILED:
                            error = 'snapshot_invalid'
                        else:
                            self._checkpoint(principal, claim, phase='analysis')
                    if error is None:
                        receipt = self.analyzer.analyze(principal, claim['snapshot_id'], retry_failed=True,
                            reference_time=datetime.fromtimestamp(self._tick(), timezone.utc))
                        if receipt.analysis.state == AnalysisState.FAILED:
                            error, transient = 'engine_failed', True
                        else:
                            outcome = receipt.analysis.state.value
                except LeaseLost:
                    counts['lease_losses'] += 1
                    continue
                except StorageUnavailable:
                    error, transient = 'storage_unavailable', True
                except StorageCapacityExceeded:
                    error, transient = 'capacity_unavailable', True
                except ProjectionIntegrityError:
                    error = 'projection_integrity'
                except AnalysisIntegrityError:
                    error = 'analysis_integrity'
                except ValueError:
                    error = 'invalid_configuration'
                except Exception as exc:
                    # Authentication/schema failures are not ordinary job retries.
                    from .models import UnauthorizedAgent
                    if isinstance(exc, (UnauthorizedAgent, WorkerIntegrityError)):
                        raise
                    error, transient = 'processing_exception', True
                try:
                    self._settle(principal, claim, outcome=outcome, error=error, transient=transient)
                except LeaseLost:
                    counts['lease_losses'] += 1
                    continue
                if outcome:
                    counts['processed'] += 1
                    counts['partial'] += int(outcome == 'partial')
                    counts['not_analyzable'] += int(outcome == 'not_analyzable')
                else:
                    counts['transient_failures' if transient else 'permanent_failures'] += 1
        except (StorageUnavailable, StorageCapacityExceeded):
            # Claim/checkpoint/settlement uncertainty remains durable for lease recovery.
            counts['infrastructure_failures'] += 1
        try:
            status = self.status(principal)
            available = True
        except (StorageUnavailable, StorageCapacityExceeded):
            status = {name: None for name in ('pending', 'unregistered', 'delayed', 'active_leases', 'completed_total',
                      'blocked_total', 'exhausted_total', 'total_attempts', 'next_delay_seconds')}
            available = False
        return WorkerMetrics(**counts, duration_seconds=max(0.0, time.monotonic() - started),
                             **status, metrics_available=available)
