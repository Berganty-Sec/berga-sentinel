"""Authenticated writes use the existing SQLite connection/limits infrastructure."""
from datetime import datetime, timezone

from .models import AuthenticatedReceipt, ProcessingState, SnapshotConflict, StorageCapacityExceeded, UnauthorizedAgent
from .registry import resolve_principal
from .storage import SQLiteSnapshotRepository


class AuthenticatedSnapshotRepository(SQLiteSnapshotRepository):
    def save_authenticated(self, snapshot, principal):
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            # Recheck under the write lock so concurrent administrative disable wins safely.
            if resolve_principal(db, principal.subject) != principal or snapshot.agent_id != principal.agent_id:
                raise UnauthorizedAgent('Client not authorized')
            key = (principal.client_id, principal.agent_id, snapshot.snapshot_id)
            existing = db.execute('SELECT * FROM authenticated_snapshots WHERE client_id=? AND agent_id=? AND snapshot_id=?', key).fetchone()
            if existing:
                if existing['digest'] != snapshot.digest or existing['content'] != snapshot.content:
                    raise SnapshotConflict('Snapshot conflict')
                received_at, state = existing['received_at'], ProcessingState(existing['state'])
            else:
                count, size = db.execute('''SELECT COUNT(*), COALESCE(SUM(payload_bytes),0) FROM
                    (SELECT payload_bytes FROM snapshots UNION ALL SELECT payload_bytes FROM authenticated_snapshots)''').fetchone()
                if count >= self.limits.max_records or size + len(snapshot.content) > self.limits.max_payload_bytes:
                    raise StorageCapacityExceeded('Storage capacity exceeded')
                received_at, state = datetime.now(timezone.utc).isoformat(), ProcessingState.PENDING
                db.execute('''INSERT INTO authenticated_snapshots
                    (client_id,agent_id,snapshot_id,endpoint_id,credential,content,digest,payload_bytes,
                     started_at,completed_at,received_at,state,authenticated)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)''',
                    (*key, principal.endpoint_id, principal.subject, snapshot.content, snapshot.digest,
                     len(snapshot.content), snapshot.started_at, snapshot.completed_at, received_at, state.value))
            db.commit()
            return AuthenticatedReceipt(existing is None, received_at, state, True, principal.agent_id,
                                        snapshot.snapshot_id, snapshot.digest, principal.endpoint_id)


# Network discovery from the desktop auditor (network_scan.v1). Separate additive
# schema with its own version, created only by an explicit administrative step.
import hashlib as _hashlib

from .migrations import require_migrated
from .models import StorageUnavailable

NETWORK_TABLES = {
    'network_scans': '''CREATE TABLE network_scans (
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, scan_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL, credential TEXT NOT NULL REFERENCES credentials(fingerprint),
        content BLOB NOT NULL, digest TEXT NOT NULL, payload_bytes INTEGER NOT NULL CHECK(payload_bytes>0),
        scope TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT NOT NULL,
        received_at TEXT NOT NULL, device_count INTEGER NOT NULL CHECK(device_count>=0),
        PRIMARY KEY(client_id,agent_id,scan_id),
        FOREIGN KEY(client_id,agent_id) REFERENCES agents(client_id,agent_id))''',
}
NETWORK_CHECKSUM = _hashlib.sha256('\n'.join(NETWORK_TABLES.values()).encode()).hexdigest()
# Newest scans kept per client; older ones are deleted on insert (bounded storage).
MAX_NETWORK_SCANS_PER_CLIENT = 100


class NetworkSchemaMissing(StorageUnavailable):
    """The administrator has not created the network discovery schema."""


def network_schema_present(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='network_migrations'").fetchone() is not None


def require_network_schema(db):
    if not network_schema_present(db):
        raise NetworkSchemaMissing('Explicit network schema initialization required')
    if [tuple(row) for row in db.execute('SELECT version,checksum FROM network_migrations')] != [(1, NETWORK_CHECKSUM)]:
        raise ValueError('Unknown network schema')
    for name, expected in NETWORK_TABLES.items():
        row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        if row is None or row[0] != expected:
            raise ValueError('Unknown network schema')


def initialize_network(repository):
    """Local explicit admin operation (install/update). Idempotent; never repairs."""
    require_migrated(repository)
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        if not network_schema_present(db):
            db.execute('CREATE TABLE network_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            for sql in NETWORK_TABLES.values():
                db.execute(sql)
            db.execute('CREATE INDEX network_scans_latest ON network_scans(client_id,completed_at,scan_id)')
            db.execute('INSERT INTO network_migrations VALUES (?,?)', (1, NETWORK_CHECKSUM))
        require_network_schema(db)
        db.commit()


def save_network_scan(repository, scan, content, principal):
    """Store one validated canonical scan for an authenticated, enabled installation."""
    digest = _hashlib.sha256(content).hexdigest()
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        require_network_schema(db)
        if resolve_principal(db, principal.subject) != principal or scan['agent_id'] != principal.agent_id:
            raise UnauthorizedAgent('Client not authorized')
        key = (principal.client_id, principal.agent_id, scan['scan_id'])
        existing = db.execute('SELECT digest,content,received_at FROM network_scans WHERE client_id=? AND agent_id=? AND scan_id=?',
                              key).fetchone()
        if existing:
            if existing['digest'] != digest or existing['content'] != content:
                raise SnapshotConflict('Network scan conflict')
            received_at = existing['received_at']
        else:
            count, size = db.execute('SELECT COUNT(*),COALESCE(SUM(payload_bytes),0) FROM network_scans').fetchone()
            if count >= repository.limits.max_records or size + len(content) > repository.limits.max_payload_bytes:
                raise StorageCapacityExceeded('Storage capacity exceeded')
            received_at = datetime.now(timezone.utc).isoformat()
            db.execute('''INSERT INTO network_scans (client_id,agent_id,scan_id,endpoint_id,credential,content,digest,
                payload_bytes,scope,started_at,completed_at,received_at,device_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (*key, principal.endpoint_id, principal.subject, content, digest, len(content), scan['scope'],
                 scan['started_at'], scan['completed_at'], received_at, len(scan['devices'])))
            db.execute('''DELETE FROM network_scans WHERE client_id=? AND rowid NOT IN (SELECT rowid FROM network_scans
                WHERE client_id=? ORDER BY received_at DESC,scan_id DESC LIMIT ?)''',
                (principal.client_id, principal.client_id, MAX_NETWORK_SCANS_PER_CLIENT))
        db.commit()
        return {'created': existing is None, 'received_at': received_at, 'authenticated': True,
                'agent_id': principal.agent_id, 'endpoint_id': principal.endpoint_id, 'scan_id': scan['scan_id'],
                'digest': digest, 'device_count': len(scan['devices'])}
