"""Bounded automatic replay; durable attempt reservation before every POST."""
from dataclasses import asdict, dataclass
import json
import math
import random
import time

from .queue import SnapshotQueue, QueueContext, QueueIntegrityError, QueueLimitError, _database_errors
from .transport.https import WinHttpSnapshotTransport, DeliveryError


RETRY_SCHEMA = {
    'retry_schedule': 'CREATE TABLE retry_schedule (snapshot_id TEXT PRIMARY KEY NOT NULL, attempts INTEGER NOT NULL CHECK(attempts>=0), next_at REAL NOT NULL, stopped INTEGER NOT NULL CHECK(stopped IN (0,1)))',
    'retry_control': 'CREATE TABLE retry_control (id INTEGER PRIMARY KEY CHECK(id=1), policy TEXT NOT NULL, next_at REAL NOT NULL)',
}


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_seconds: float = 30
    max_seconds: float = 3600
    jitter: float = 0.25
    min_interval_seconds: float = 1

    def __post_init__(self):
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 100:
            raise ValueError('Invalid retry attempt limit')
        for name in ('base_seconds', 'max_seconds', 'jitter', 'min_interval_seconds'):
            value = getattr(self, name)
            if type(value) not in (float, int) or not math.isfinite(value):
                raise ValueError('Invalid retry policy')
            object.__setattr__(self, name, float(value))
        if not (1 <= self.min_interval_seconds <= self.base_seconds <= self.max_seconds <= 604800
                and 0 <= self.jitter <= 0.5):
            raise ValueError('Invalid retry delay bounds')

    def delay(self, attempt, sample):
        if type(sample) not in (int, float) or not math.isfinite(sample) or not 0 <= sample <= 1:
            raise ValueError('Invalid jitter sample')
        ceiling = min(self.max_seconds, self.base_seconds * 2 ** (attempt - 1))
        return max(self.min_interval_seconds, ceiling * (1 - self.jitter * sample))

    def serialized(self):
        return json.dumps(asdict(self), sort_keys=True, separators=(',', ':'))


def _tick_time(clock):
    value = clock()
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 253402300799:
        raise ValueError('Invalid retry clock')
    return value


@_database_errors
def retry_due(queue, transport, policy, *, authorized=False, before_send=None,
              max_items=1, clock=time.time, random_sample=random.random):
    """One bounded pass. Explicit opt-in migrates v1 to v2 without rewriting entries.

    Shared cooldown prevents other items bypassing backend unavailability. Policy
    is pinned on first use; restarting or changing configuration cannot reset it.
    Only a validated ACK re-arms entries that exhausted their attempt budget.
    """
    if authorized is not True or not callable(before_send) or not isinstance(policy, RetryPolicy):
        raise ValueError('Explicit retry authorization, gate and policy required')
    if type(max_items) is not int or not 1 <= max_items <= queue.limits.max_items:
        raise ValueError('Invalid retry batch size')
    if (not isinstance(transport, WinHttpSnapshotTransport)
            or transport.expected_client_id != queue.context.client_id
            or QueueContext(queue.context.client_id, queue.context.agent_id,
                            transport.endpoint_id, transport.url) != queue.context):
        raise QueueIntegrityError('queue_transport_context')
    before_send()
    queue._ready()
    with queue._transaction():
        version = queue.connection.execute('SELECT version FROM queue_metadata').fetchone()[0]
        if version == 1:
            for sql in RETRY_SCHEMA.values():
                queue.connection.execute(sql)
            queue.connection.execute('INSERT INTO retry_control VALUES (1,?,0)', (policy.serialized(),))
            queue.connection.execute('UPDATE queue_metadata SET version=2')
        control = queue.connection.execute('SELECT policy,next_at FROM retry_control WHERE id=1').fetchone()
        if control is None or control[0] != policy.serialized():
            raise QueueIntegrityError('queue_retry_policy_incompatible')
    result = {'attempted': 0, 'acknowledged': 0}
    for _ in range(max_items):
        tick = _tick_time(clock)
        cooldown = queue.connection.execute('SELECT next_at FROM retry_control WHERE id=1').fetchone()[0]
        if not isinstance(cooldown, (float, int)) or not math.isfinite(cooldown) or cooldown < 0:
            raise QueueIntegrityError('queue_retry_metadata_invalid')
        if tick < cooldown:
            break
        row = queue.connection.execute('''SELECT e.snapshot_id,coalesce(r.attempts,0),coalesce(r.next_at,0)
            FROM entries e LEFT JOIN retry_schedule r USING(snapshot_id)
            WHERE e.state='pending' AND coalesce(r.stopped,0)=0 AND coalesce(r.attempts,0)<?
            AND coalesce(r.next_at,0)<=? ORDER BY e.enqueued_at,e.rowid LIMIT 1''',
            (policy.max_attempts, tick)).fetchone()
        if row is None:
            break
        reference, attempts, next_at = row
        if type(attempts) is not int or attempts < 0 or not math.isfinite(next_at) or next_at < 0:
            raise QueueIntegrityError('queue_retry_metadata_invalid')
        snapshot, _ = queue._validated(reference)
        if len(snapshot.to_json()) > min(queue.limits.max_snapshot_bytes, transport.max_bytes):
            raise QueueLimitError('queue_snapshot_exceeds_retry_limit')
        before_send()  # expired authority never consumes an attempt
        attempt = attempts + 1
        delay = policy.delay(attempt, random_sample())
        deadline = tick + delay
        # Reserve budget and a cooldown durably before I/O. A crash consumes the
        # uncertain attempt and cannot create an immediate restart/send loop.
        with queue._transaction():
            queue.connection.execute('INSERT INTO retry_schedule VALUES (?,?,?,0) '
                'ON CONFLICT(snapshot_id) DO UPDATE SET attempts=excluded.attempts,next_at=excluded.next_at',
                (reference, attempt, deadline))
            queue.connection.execute('UPDATE retry_control SET next_at=? WHERE id=1', (deadline,))
        result['attempted'] += 1
        try:
            queue.deliver_once(reference, transport)
        except DeliveryError as exc:
            with queue._transaction():
                queue.connection.execute('UPDATE retry_schedule SET stopped=? WHERE snapshot_id=?',
                                         (int(not exc.retryable or attempt >= policy.max_attempts), reference))
                queue.connection.execute('UPDATE retry_control SET next_at=? WHERE id=1',
                                         (_tick_time(clock) + delay,))
            break  # never continue a failing batch or resend within this pass
        with queue._transaction():
            queue.connection.execute('UPDATE retry_control SET next_at=? WHERE id=1',
                                     (_tick_time(clock) + policy.min_interval_seconds,))
            # A validated ACK proves the backend is reachable again. Entries that
            # spent their whole budget during the outage (retryable failures or
            # crashes mid-send) get one fresh bounded budget; otherwise a long
            # outage would strand every snapshot collected during it. Permanent
            # rejections stop before exhausting the budget and stay stopped.
            queue.connection.execute('''UPDATE retry_schedule SET attempts=0,next_at=0,stopped=0
                WHERE attempts>=? AND snapshot_id IN (SELECT snapshot_id FROM entries WHERE state='pending')''',
                (policy.max_attempts,))
        result['acknowledged'] += 1
    return result


def retry_main(argv):
    """Explicit Windows foreground retry; configuration never requests collection."""
    import argparse
    from pathlib import Path
    import platform
    from .delivery import DeliveryConfig
    from .local_storage import load_existing_identity
    from .policy import CollectionPolicy
    from .queue import QueueContext, QueueLimits, QueueError
    from .queue_security import QueueBusy, QueueSecurityError, _local_path

    parser = argparse.ArgumentParser(description='Bounded automatic mTLS replay of existing pending snapshots')
    parser.add_argument('--authorized-transmission', action='store_true')
    parser.add_argument('--authorized-storage', action='store_true', help='Permit additive durable retry metadata')
    parser.add_argument('--queue-dir', type=Path, required=True)
    parser.add_argument('--identity-file', type=Path, required=True)
    for name in ('agent-id', 'client-id', 'endpoint-id', 'url', 'thumbprint',
                 'authorization-reference', 'authorization-responsible', 'purpose', 'authorization-until'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--max-attempts', type=int, default=5)
    parser.add_argument('--base-seconds', type=float, default=30)
    parser.add_argument('--max-seconds', type=float, default=3600)
    parser.add_argument('--jitter', type=float, default=0.25)
    parser.add_argument('--min-interval-seconds', type=float, default=1)
    parser.add_argument('--max-cycles', type=int, default=120)
    parser.add_argument('--poll-seconds', type=float, default=30)
    args = parser.parse_args(argv)
    if not args.authorized_transmission or not args.authorized_storage:
        parser.error('Explicit transmission and retry storage declarations required')
    try:
        if platform.system() != 'Windows':
            raise ValueError('Windows retry configuration required')
        # Reuse the existing local declaration validator; no collect/send function
        # is called and no collection groups are exposed by this command.
        config = DeliveryConfig(args.identity_file, args.agent_id, args.client_id, args.endpoint_id,
            args.url, args.thumbprint, CollectionPolicy(frozenset({'identity'})), args.authorization_reference,
            args.authorization_responsible, args.purpose, args.authorization_until)
        policy = RetryPolicy(args.max_attempts, args.base_seconds, args.max_seconds,
                             args.jitter, args.min_interval_seconds)
        def gate():
            config.check_authorization_time()
            directory = _local_path(args.queue_dir)
            if not directory.is_dir() or not (directory / 'queue.sqlite3').is_file():
                raise ValueError('Existing queue required')
            if load_existing_identity(_local_path(config.identity_file)) != config.agent_id:
                raise QueueIntegrityError('queue_installation_identity')
        gate()
        context = QueueContext(config.client_id, config.agent_id, config.endpoint_id, config.url)
        sender = WinHttpSnapshotTransport(config.url, config.thumbprint,
            endpoint_id=config.endpoint_id, expected_client_id=config.client_id)
        result = run_retry(args.queue_dir, context, sender, policy, authorized=True,
            before_send=gate, limits=QueueLimits(), max_cycles=args.max_cycles, poll_seconds=args.poll_seconds)
    except (QueueError, QueueBusy, QueueSecurityError, ValueError, OSError, UnicodeError):
        parser.exit(1, 'Automatic retry aborted; inspect authorization, identity, policy and queue. Evidence preserved.\n')
    except KeyboardInterrupt:
        parser.exit(1, 'Automatic retry interrupted; uncertain attempts remain reserved for recovery.\n')
    print(f"Retry run finished: {result['attempted']} attempts, {result['acknowledged']} validated ACKs. Unconfirmed entries retained.")
    return 0


@_database_errors
def _remaining(queue, policy):
    return queue.connection.execute('''SELECT count(*) FROM entries e
        LEFT JOIN retry_schedule r USING(snapshot_id) WHERE e.state='pending'
        AND coalesce(r.stopped,0)=0 AND coalesce(r.attempts,0)<?''', (policy.max_attempts,)).fetchone()[0]


def run_retry(directory, context, transport, policy=None, *, authorized=False, before_send=None,
              limits=None, max_cycles=120, poll_seconds=30, clock=time.time,
              sleeper=time.sleep, random_sample=random.random):
    """Foreground bounded worker. No collection, daemon or lock held during sleep."""
    if authorized is not True or not callable(before_send):
        raise ValueError('Explicit automatic transmission authorization required')
    if type(max_cycles) is not int or not 1 <= max_cycles <= 10000:
        raise ValueError('Invalid retry cycle limit')
    if type(poll_seconds) not in (float, int) or not math.isfinite(poll_seconds) or not 1 <= poll_seconds <= 60:
        raise ValueError('Invalid polling interval')
    policy = policy or RetryPolicy()
    result = {'attempted': 0, 'acknowledged': 0}
    for cycle in range(max_cycles):
        before_send()
        with SnapshotQueue(directory, context, limits) as queue:
            progress = retry_due(queue, transport, policy, authorized=True, before_send=before_send,
                                 clock=clock, random_sample=random_sample)
            for key in result:
                result[key] += progress[key]
            remaining = _remaining(queue, policy)
        if not remaining:
            break
        if cycle + 1 < max_cycles:
            sleeper(poll_seconds)
    return result
