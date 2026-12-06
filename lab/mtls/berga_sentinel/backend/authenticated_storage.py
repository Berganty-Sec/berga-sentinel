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
