"""Bounded private SQLite spool; automatic replay is orchestrated by agent.retry."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
from functools import wraps
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from .models import AgentSnapshot, canonical_uuid, encode, now, byte_limit, timestamp, MAX_SNAPSHOT_BYTES
from .queue_security import (QueueSecurity, ExclusiveQueueLock, DpapiProtector, PayloadProtectionError,
                             is_protected, payload_entropy)
from .transport.winhttp import validate_target


class QueueError(Exception):
    pass


class QueueFull(QueueError):
    """Recoverable: explicit purge/capacity review required, never drop pending."""


class QueueIntegrityError(QueueError):
    """Intervention required; do not repair/recreate or send questionable content."""


class QueueStorageError(QueueError):
    """Storage unavailable. Preserve evidence and diagnose before another execution."""


class QueueLimitError(QueueError):
    """Recoverable policy mismatch; the stored payload is not corrupt."""


@dataclass(frozen=True)
class QueueContext:
    client_id: str
    agent_id: str
    endpoint_id: str
    url: str

    def __post_init__(self):
        for value in (self.client_id, self.agent_id, self.endpoint_id):
            canonical_uuid(value)
        host, _ = validate_target(self.url, '0' * 40, 'POST')
        object.__setattr__(self, 'url', f'https://{host.lower()}/v1/snapshots')


@dataclass(frozen=True)
class QueueLimits:
    max_items: int = 32
    max_payload_bytes: int = 64 * 1024 * 1024
    max_snapshot_bytes: int = 4 * 1024 * 1024
    lock_timeout: float = 5.0

    def __post_init__(self):
        byte_limit(self.max_snapshot_bytes)
        if (type(self.max_items) is not int or not 1 <= self.max_items <= 10000
                or type(self.max_payload_bytes) is not int
                or not self.max_snapshot_bytes <= self.max_payload_bytes <= 1024 * 1024 * 1024):
            raise ValueError('Invalid queue limits')
        # Reuse the lock's finite, bounded timeout validator without opening anything.
        ExclusiveQueueLock(None, None, self.lock_timeout)


SCHEMA = {
    'queue_metadata': 'CREATE TABLE queue_metadata (version INTEGER NOT NULL, context TEXT NOT NULL)',
    'reservations': 'CREATE TABLE reservations (id TEXT PRIMARY KEY NOT NULL, budget INTEGER NOT NULL CHECK(budget>0))',
    'entries': "CREATE TABLE entries (snapshot_id TEXT PRIMARY KEY NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','in_flight','acknowledged','blocked')), enqueued_at TEXT NOT NULL, acknowledged_at TEXT, error TEXT)",
}

# Python 3.10 lacks these sqlite3 module constants. SQLite's numeric result
# codes are stable, so retain typed corruption handling across supported runtimes.
_SQLITE_CORRUPT = getattr(sqlite3, 'SQLITE_CORRUPT', 11)
_SQLITE_NOTADB = getattr(sqlite3, 'SQLITE_NOTADB', 26)


def snapshot_digest(snapshot):
    canonical = json.dumps(encode(snapshot), sort_keys=True, separators=(',', ':'),
                           ensure_ascii=False, allow_nan=False).encode('utf-8')
    return hashlib.sha256(canonical).hexdigest()


def _storage_failure(exc):
    code = getattr(exc, 'sqlite_errorcode', 0) & 0xFF
    if code in (_SQLITE_CORRUPT, _SQLITE_NOTADB):
        return QueueIntegrityError('queue_database_corrupt')
    return QueueStorageError('queue_database_unavailable')


def _database_errors(method):
    """Map execute, fetch and cursor-iteration failures at every SQL boundary."""
    @wraps(method)
    def guarded(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except sqlite3.Error as exc:
            raise _storage_failure(exc) from None
    return guarded


class SnapshotQueue:
    """Use only inside a with block; the OS lock spans all operations therein.

    Dedicated directory; no migration on open, automatic repair or WAL support.
    Only validated payloads can leave through claim/deliver_once.
    """
    def __init__(self, directory: Path, context: QueueContext, limits=None, *, storage_authorization=None,
                 payload_protector=None):
        if not isinstance(context, QueueContext):
            raise ValueError('Explicit queue context required')
        self.directory, self.context = Path(directory), context
        self.limits = limits or QueueLimits()
        if not isinstance(self.limits, QueueLimits):
            raise ValueError('Invalid queue limits')
        self.security = QueueSecurity()
        if storage_authorization is not None and not callable(storage_authorization):
            raise ValueError('Invalid storage authorization validator')
        self._storage_authorization = storage_authorization
        # New payloads are written protected only when a protector is given.
        # Protected payloads are always readable: on Windows DPAPI is opened lazily.
        if payload_protector is not None and not (callable(getattr(payload_protector, 'protect', None))
                                                   and callable(getattr(payload_protector, 'unprotect', None))):
            raise ValueError('Invalid payload protector')
        self._protector = payload_protector
        self._reader = None
        self.connection = None
        self.lock = None
        self._used = False
        self._recovered = False
        self._invalidated = False

    def __enter__(self):
        if self._used:
            raise QueueError('queue_session_already_used')
        self._used = True
        self.directory = self.security.prepare(self.directory)
        self.lock = ExclusiveQueueLock(self.directory, self.security, self.limits.lock_timeout)
        self.lock.__enter__()
        try:
            allowed = {'queue.lock', 'queue.sqlite3', 'queue.sqlite3-journal'}
            if any(path.name not in allowed for path in self.directory.iterdir()):
                raise QueueIntegrityError('queue_files_unknown')
            database = self.directory / 'queue.sqlite3'
            fresh = not database.exists()
            if fresh:
                if (self.directory / 'queue.sqlite3-journal').exists():
                    raise QueueIntegrityError('queue_orphan_journal')
                descriptor = os.open(database, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                os.close(descriptor)
            else:
                self.security.verify(database)
                with database.open('rb') as stream:
                    header = stream.read(100)
                if len(header) != 100 or header[:16] != b'SQLite format 3\0' or header[18:20] != b'\x01\x01':
                    raise QueueIntegrityError('queue_header_incompatible')
            self.security.verify_all(self.directory)
            self.connection = sqlite3.connect(str(database), timeout=0, isolation_level=None)
            self.connection.execute('PRAGMA trusted_schema=OFF')
            self.connection.execute('PRAGMA temp_store=MEMORY')
            self.connection.execute('PRAGMA synchronous=FULL')
            if self.connection.execute('PRAGMA journal_mode').fetchone()[0] != 'delete':
                raise QueueIntegrityError('queue_journal_incompatible')
            if fresh:
                with self._transaction():
                    for sql in SCHEMA.values():
                        self.connection.execute(sql)
                    self.connection.execute('INSERT INTO queue_metadata VALUES(?,?)', (1, self._context_json()))
            self._validate_database()
            self.recover()
            return self
        except BaseException as exc:
            self.__exit__(None, None, None)
            if isinstance(exc, sqlite3.Error):
                raise _storage_failure(exc) from None
            raise

    def __exit__(self, *args):
        try:
            if self.connection is not None:
                self.connection.close()
        except sqlite3.Error as exc:
            self._invalidated = True
            # Close may have failed before releasing SQLite handles. Keep the
            # connection and OS lock until explicit successful cleanup; never
            # allow recovery by another process against a possibly live handle.
            raise _storage_failure(exc) from None
        else:
            self.connection = None
            if self.lock is not None:
                self.lock.__exit__(*args)
                self.lock = None

    def _context_json(self):
        return json.dumps(asdict(self.context), sort_keys=True, separators=(',', ':'))

    @_database_errors
    def _validate_database(self):
        self._ready()
        tables = dict(self.connection.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL"))
        from .retry import RETRY_SCHEMA
        version = 2 if tables == {**SCHEMA, **RETRY_SCHEMA} else 1
        if tables != SCHEMA and tables != {**SCHEMA, **RETRY_SCHEMA}:
            raise QueueIntegrityError('queue_schema_incompatible')
        if self.connection.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise QueueIntegrityError('queue_database_corrupt')
        if self.connection.execute('SELECT version,context FROM queue_metadata').fetchall() != [(version, self._context_json())]:
            raise QueueIntegrityError('queue_context_incompatible')

    def _ready(self):
        if self._invalidated:
            raise QueueStorageError('queue_session_invalidated')
        if self.connection is None:
            raise QueueError('queue_session_required')
        self.security.verify_all(self.directory)

    @contextmanager
    def _transaction(self, *, before_commit=None):
        self._ready()
        committing = False
        try:
            self.connection.execute('BEGIN IMMEDIATE')
            yield
            # Includes any journal SQLite created during this transaction.
            self.security.verify_all(self.directory)
            if before_commit is not None:
                before_commit()
            committing = True
            self.connection.execute('COMMIT')
        except BaseException as exc:
            try:
                if self.connection.in_transaction:
                    self.connection.execute('ROLLBACK')
                elif committing:
                    # COMMIT may have succeeded before the caller saw an error.
                    # Preserve the database/lock; do not continue this session.
                    self._invalidated = True
            except sqlite3.Error:
                self._invalidated = True
                raise QueueStorageError('queue_session_invalidated') from None
            if isinstance(exc, sqlite3.Error):
                raise _storage_failure(exc) from None
            raise

    @_database_errors
    def recover(self):
        """Exclusive lock proves previous cooperating operations are no longer active.

        Recover states only; this is NOT a claim that payloads have been verified.
        """
        if self._recovered:
            raise QueueError('queue_recovery_requires_new_session')
        with self._transaction():
            reservations = self.connection.execute('SELECT count(*) FROM reservations').fetchone()[0]
            flights = self.connection.execute("SELECT count(*) FROM entries WHERE state='in_flight'").fetchone()[0]
            self.connection.execute('DELETE FROM reservations')
            self.connection.execute("UPDATE entries SET state='pending',error='delivery_unconfirmed' WHERE state='in_flight'")
        self._recovered = True
        return {'released_reservations': reservations, 'recovered_flights': flights, 'payloads_verified': 0}

    @_database_errors
    def reserve(self):
        with self._transaction():
            items, size = self.connection.execute('SELECT count(*),coalesce(sum(length(payload)),0) FROM entries').fetchone()
            reserved, budget = self.connection.execute('SELECT count(*),coalesce(sum(budget),0) FROM reservations').fetchone()
            if items + reserved >= self.limits.max_items or size + budget + self.limits.max_snapshot_bytes > self.limits.max_payload_bytes:
                raise QueueFull('queue_capacity_exhausted')
            reference = str(uuid4())
            self.connection.execute('INSERT INTO reservations VALUES(?,?)', (reference, self.limits.max_snapshot_bytes))
        return reference

    @_database_errors
    def release(self, reservation):
        canonical_uuid(reservation)
        with self._transaction():
            self.connection.execute('DELETE FROM reservations WHERE id=?', (reservation,))

    @_database_errors
    def enqueue(self, reservation, snapshot):
        canonical_uuid(reservation)
        if not isinstance(snapshot, AgentSnapshot) or snapshot.identity.agent_id.value != self.context.agent_id:
            raise QueueIntegrityError('queue_snapshot_identity')
        payload = snapshot.to_json(self.limits.max_snapshot_bytes)
        digest = snapshot_digest(snapshot)
        stored = self._protect(payload, snapshot.snapshot_id)
        with self._transaction(before_commit=self._storage_authorization):
            budget = self.connection.execute('SELECT budget FROM reservations WHERE id=?', (reservation,)).fetchone()
            if budget is None or len(payload) > budget[0]:
                raise QueueIntegrityError('queue_reservation_invalid')
            previous = self.connection.execute('SELECT payload,digest,state FROM entries WHERE snapshot_id=?', (snapshot.snapshot_id,)).fetchone()
            if previous is not None:
                try:
                    previous_payload = self._plaintext(previous[0], snapshot.snapshot_id)
                except PayloadProtectionError:
                    previous_payload = None
                if (previous_payload, previous[1]) != (payload, digest) or previous[2] == 'blocked':
                    raise QueueIntegrityError('queue_snapshot_conflict')
            else:
                items, size = self.connection.execute('SELECT count(*),coalesce(sum(length(payload)),0) FROM entries').fetchone()
                reserved, total = self.connection.execute('SELECT count(*),coalesce(sum(budget),0) FROM reservations').fetchone()
                if items + reserved > self.limits.max_items or size + total - budget[0] + len(stored) > self.limits.max_payload_bytes:
                    raise QueueFull('queue_capacity_exhausted')
                self.connection.execute('INSERT INTO entries VALUES(?,?,?,?,?,?,?)',
                    (snapshot.snapshot_id, stored, digest, 'pending', now(), None, None))
            self.connection.execute('DELETE FROM reservations WHERE id=?', (reservation,))
        return snapshot.snapshot_id

    @_database_errors
    def _validated(self, reference):
        self._ready()
        row = self.connection.execute('SELECT payload,digest,state,enqueued_at,acknowledged_at,error FROM entries WHERE snapshot_id=?', (reference,)).fetchone()
        if row is None:
            raise QueueIntegrityError('queue_reference_missing')
        try:
            canonical_uuid(reference)
            payload = self._plaintext(row[0], reference)
            snapshot = AgentSnapshot.from_json(payload, MAX_SNAPSHOT_BYTES)
            timestamp(row[3])
            if (snapshot.snapshot_id != reference or snapshot.identity.agent_id.value != self.context.agent_id
                    or snapshot_digest(snapshot) != row[1] or snapshot.to_json(MAX_SNAPSHOT_BYTES) != payload
                    or row[2] not in {'pending', 'in_flight', 'acknowledged'}
                    or row[5] not in {None, 'delivery_unconfirmed'}
                    or (row[2] == 'acknowledged') != (row[4] is not None)):
                raise ValueError('invalid')
            if row[4] is not None:
                timestamp(row[4])
        except (ValueError, TypeError, UnicodeError, PayloadProtectionError):
            # A protected blob that fails DPAPI (tampered, or written by another account) is blocked too.
            with self._transaction():
                self.connection.execute("UPDATE entries SET state='blocked',error='payload_integrity_failed' WHERE snapshot_id=?", (reference,))
            raise QueueIntegrityError('queue_payload_integrity_failed') from None
        return snapshot, row[2]

    def _protect(self, payload, snapshot_id):
        if self._protector is None:
            return payload
        try:
            stored = self._protector.protect(payload, payload_entropy(self.context, snapshot_id))
        except PayloadProtectionError:
            raise QueueStorageError('queue_payload_protection_unavailable') from None
        if not is_protected(stored) or self._protector.unprotect(stored, payload_entropy(self.context, snapshot_id)) != payload:
            raise QueueStorageError('queue_payload_protection_unavailable')
        return stored

    def _plaintext(self, stored, snapshot_id):
        if not is_protected(stored):
            return stored  # queues written before protection, or with it disabled
        reader = self._protector or self._reader
        if reader is None:
            reader = self._reader = DpapiProtector()
        return reader.unprotect(stored, payload_entropy(self.context, snapshot_id))

    @_database_errors
    def claim(self, reference, context):
        if context != self.context:
            raise QueueIntegrityError('queue_context_incompatible')
        snapshot, state = self._validated(reference)
        if state != 'pending':
            raise QueueIntegrityError('queue_state_invalid')
        if len(snapshot.to_json(MAX_SNAPSHOT_BYTES)) > self.limits.max_snapshot_bytes:
            raise QueueLimitError('queue_snapshot_exceeds_current_limit')
        with self._transaction():
            self.connection.execute("UPDATE entries SET state='in_flight',error=NULL WHERE snapshot_id=? AND state='pending'", (reference,))
        return snapshot

    @_database_errors
    def deliver_once(self, reference, transport):
        # Require the existing authenticated transport and its exact configured binding.
        from .transport.https import WinHttpSnapshotTransport, DeliveryError
        if (not isinstance(transport, WinHttpSnapshotTransport)
                or QueueContext(self.context.client_id, self.context.agent_id, transport.endpoint_id, transport.url) != self.context
                or transport.expected_client_id != self.context.client_id):
            raise QueueIntegrityError('queue_transport_context')
        snapshot, _ = self._validated(reference)
        if len(snapshot.to_json(MAX_SNAPSHOT_BYTES)) > transport.max_bytes:
            raise QueueLimitError('queue_snapshot_exceeds_transport_limit')
        snapshot = self.claim(reference, self.context)
        try:
            transport.send(snapshot)  # returns only after ACK validation; never retry
        except DeliveryError:
            with self._transaction():
                self.connection.execute("UPDATE entries SET state='pending',error='delivery_unconfirmed' WHERE snapshot_id=?", (reference,))
            raise
        self._validated(reference)
        with self._transaction():
            changed = self.connection.execute("UPDATE entries SET state='acknowledged',acknowledged_at=?,error=NULL WHERE snapshot_id=? AND state='in_flight'", (now(), reference))
            if changed.rowcount != 1:
                raise QueueIntegrityError('queue_state_invalid')

    @_database_errors
    def retry_pending(self, transport, *, authorized=False, before_send=None, max_items=1):
        """One explicit bounded pass over existing pending payloads, without collection.

        A trusted caller must revalidate external transmission authorization and
        installation identity in before_send. Stop on the first error; subsequent
        calls remain explicit. No scheduling, discard, or immediate failure loop.
        """
        if authorized is not True or not callable(before_send):
            raise ValueError('Explicit transmission declaration and authorization gate required')
        if type(max_items) is not int or not 1 <= max_items <= self.limits.max_items:
            raise ValueError('Retry batch must fit configured queue item limit')
        self._ready()
        references = self.connection.execute(
            "SELECT snapshot_id FROM entries WHERE state='pending' ORDER BY enqueued_at,rowid LIMIT ?",
            (max_items,)).fetchall()
        confirmed = 0
        for (reference,) in references:
            before_send()  # failures leave this payload pending, before claim or POST
            self.deliver_once(reference, transport)
            confirmed += 1
        return confirmed  # sanitized count; each success already committed independently

    @_database_errors
    def inspect(self, *, verify_payloads=False):
        self._ready()
        states = dict(self.connection.execute('SELECT state,count(*) FROM entries GROUP BY state'))
        total = sum(states.values())
        verified = corrupt = 0
        if verify_payloads:
            for (reference,) in self.connection.execute('SELECT snapshot_id FROM entries').fetchall():
                try:
                    self._validated(reference)
                    verified += 1
                except QueueIntegrityError:
                    corrupt += 1
            states = dict(self.connection.execute('SELECT state,count(*) FROM entries GROUP BY state'))
        size = self.connection.execute('SELECT coalesce(sum(length(payload)),0) FROM entries').fetchone()[0]
        return {'states': states, 'items': total, 'payload_bytes': size,
                'payloads_verified': verified, 'payloads_blocked': corrupt,
                'verification_complete': verify_payloads and verified == total,
                'physical_bytes': sum(p.stat().st_size for p in self.directory.iterdir())}

    @_database_errors
    def purge_acknowledged(self, *, authorized=False):
        if authorized is not True:
            raise ValueError('Explicit acknowledged purge required')
        self._ready()
        references = self.connection.execute("SELECT snapshot_id FROM entries WHERE state='acknowledged'").fetchall()
        for (reference,) in references:
            self._validated(reference)  # refuse purge of corrupted records, preserve evidence
        with self._transaction():
            if self.connection.execute("SELECT 1 FROM sqlite_master WHERE name='retry_schedule'").fetchone():
                self.connection.execute("DELETE FROM retry_schedule WHERE snapshot_id IN (SELECT snapshot_id FROM entries WHERE state='acknowledged')")
            self.connection.execute("DELETE FROM entries WHERE state='acknowledged'")
        return len(references)  # logical deletion only; no VACUUM/secure erasure promise
