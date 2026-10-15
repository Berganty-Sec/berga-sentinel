"""Explicit additive task migration; no worker/service starts during imports."""
import hashlib

from .analysis_storage import require_analysis_schema
from .processing_storage import require_processing_schema
from .worker_models import WorkerIntegrityError


SQL = '''CREATE TABLE worker_tasks (
    client_id TEXT NOT NULL, agent_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
    analysis_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, policy TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('ready','projecting','analyzing','retry_wait','done','blocked','exhausted')),
    phase TEXT NOT NULL CHECK(phase IN ('projection','analysis')),
    attempts INTEGER NOT NULL CHECK(attempts>=0), next_at REAL NOT NULL CHECK(next_at>=0),
    lease_token TEXT, lease_until REAL NOT NULL CHECK(lease_until>=0),
    error_code TEXT,
    outcome TEXT CHECK(outcome IN ('completed','partial','not_analyzable')),
    PRIMARY KEY(client_id,agent_id,snapshot_id,analysis_id),
    FOREIGN KEY(client_id,agent_id,snapshot_id)
        REFERENCES authenticated_snapshots(client_id,agent_id,snapshot_id))'''
CHECKSUM = hashlib.sha256(SQL.encode()).hexdigest()


def require_worker_schema(db):
    marker = db.execute("SELECT name FROM sqlite_master WHERE name='worker_migrations'").fetchone()
    if marker is None:
        raise WorkerIntegrityError('Explicit worker migration required')
    rows = [tuple(row) for row in db.execute('SELECT version,checksum FROM worker_migrations')]
    table = db.execute("SELECT sql FROM sqlite_master WHERE name='worker_tasks' AND type='table'").fetchone()
    if rows != [(1, CHECKSUM)] or table is None or table[0] != SQL:
        raise WorkerIntegrityError('Unknown worker schema')


def initialize_worker(repository):
    """Local explicit admin operation; use only after projection/analysis migrations."""
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        require_processing_schema(db)
        require_analysis_schema(db)
        if db.execute("SELECT name FROM sqlite_master WHERE name='worker_migrations'").fetchone() is None:
            db.execute('CREATE TABLE worker_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            db.execute(SQL)
            db.execute('INSERT INTO worker_migrations VALUES (?,?)', (1, CHECKSUM))
        require_worker_schema(db)
        db.commit()
