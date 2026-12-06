"""Bounded SQLite repository; one connection and atomic transaction per operation."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import math
import sqlite3

from .models import (IngestionReceipt, PreparedSnapshot, ProcessingState, SnapshotConflict,
                     StorageCapacityExceeded, StorageUnavailable)


@dataclass(frozen=True)
class StorageLimits:
    max_records: int = 10000
    max_payload_bytes: int = 256 * 1024 * 1024
    max_database_bytes: int = 512 * 1024 * 1024
    busy_timeout_seconds: float = 5

    def __post_init__(self):
        for name in ('max_records', 'max_payload_bytes', 'max_database_bytes'):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise ValueError('Storage limits must be positive integers')
        if self.max_database_bytes < 65536:
            raise ValueError('Database budget must be at least 64 KiB')
        value = self.busy_timeout_seconds
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 60:
            raise ValueError('Invalid busy timeout')


class SQLiteSnapshotRepository:
    def __init__(self, path: Path, limits: StorageLimits | None = None):
        self.path = Path(path)
        self.limits = limits or StorageLimits()

    @contextmanager
    def _connection(self):
        connection = None
        try:
            connection = sqlite3.connect(self.path, timeout=self.limits.busy_timeout_seconds,
                                         isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute('PRAGMA foreign_keys=ON')
            connection.execute('PRAGMA synchronous=FULL')
            page_size = connection.execute('PRAGMA page_size').fetchone()[0]
            # Validated integer only; SQLite does not parameterize PRAGMA values.
            pages = self.limits.max_database_bytes // page_size
            if connection.execute('PRAGMA page_count').fetchone()[0] > pages:
                raise StorageCapacityExceeded('Storage capacity exceeded')
            connection.execute(f'PRAGMA max_page_count={pages}')
            yield connection
        except sqlite3.Error:
            raise StorageUnavailable('Storage unavailable') from None
        finally:
            if connection is not None:
                connection.close()  # also rolls back an unfinished transaction

    def initialize(self):
        """Explicit setup, never an import-time side effect."""
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('''CREATE TABLE IF NOT EXISTS snapshots (
                agent_id TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                content BLOB NOT NULL,
                digest TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL CHECK(payload_bytes >= 0),
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending', 'processed', 'failed')),
                authenticated INTEGER NOT NULL DEFAULT 0 CHECK(authenticated = 0),
                processed_at TEXT,
                processing_error_code TEXT,
                PRIMARY KEY(agent_id, snapshot_id)
            )''')
            db.commit()

    def save(self, snapshot: PreparedSnapshot) -> IngestionReceipt:
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT * FROM snapshots WHERE agent_id=? AND snapshot_id=?',
                                  (snapshot.agent_id, snapshot.snapshot_id)).fetchone()
            if existing is not None:
                if existing['digest'] != snapshot.digest or existing['content'] != snapshot.content:
                    raise SnapshotConflict('Snapshot conflict')
                db.commit()
                return IngestionReceipt(False, existing['received_at'], ProcessingState(existing['state']))
            count, size = db.execute('SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM snapshots').fetchone()
            if count >= self.limits.max_records or size + len(snapshot.content) > self.limits.max_payload_bytes:
                raise StorageCapacityExceeded('Storage capacity exceeded')
            received_at = datetime.now(timezone.utc).isoformat()
            db.execute('''INSERT INTO snapshots
                (agent_id,snapshot_id,content,digest,payload_bytes,started_at,completed_at,received_at,state)
                VALUES (?,?,?,?,?,?,?,?,?)''',
                (snapshot.agent_id, snapshot.snapshot_id, snapshot.content, snapshot.digest,
                 len(snapshot.content), snapshot.started_at, snapshot.completed_at, received_at,
                 ProcessingState.PENDING.value))
            db.commit()  # receipt exists only after successful durable commit
            return IngestionReceipt(True, received_at, ProcessingState.PENDING)

    def get(self, agent_id: str, snapshot_id: str):
        """Internal future processing boundary; not exposed as an unauthenticated API."""
        with self._connection() as db:
            row = db.execute('SELECT * FROM snapshots WHERE agent_id=? AND snapshot_id=?',
                             (agent_id, snapshot_id)).fetchone()
            return dict(row) if row is not None else None
