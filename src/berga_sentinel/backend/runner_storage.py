"""Explicit scheduler metadata migration in the existing authoritative SQLite."""
import hashlib

from .analysis_storage import require_analysis_schema
from .processing_storage import require_processing_schema
from .worker_storage import require_worker_schema
from .worker_models import WorkerIntegrityError


SQL = '''CREATE TABLE worker_runner (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation TEXT,
    state TEXT NOT NULL CHECK(state IN ('idle','running','waiting','stopped','failed')),
    started_at TEXT, heartbeat_at TEXT, cycle_started_at TEXT, cycle_finished_at TEXT,
    cycles INTEGER NOT NULL DEFAULT 0 CHECK(cycles>=0),
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures>=0),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK(consecutive_failures>=0),
    last_error TEXT CHECK(last_error IN ('cycle_timeout','cycle_interrupted','child_failed',
        'storage_unavailable','scope_revoked','integrity_error','configuration_error','internal_error')),
    last_metrics TEXT, cursor_client TEXT NOT NULL DEFAULT '', cursor_agent TEXT NOT NULL DEFAULT '')'''
CHECKSUM = hashlib.sha256(SQL.encode()).hexdigest()


def require_runner_schema(db):
    if db.execute("SELECT name FROM sqlite_master WHERE name='runner_migrations'").fetchone() is None:
        raise WorkerIntegrityError('Explicit runner migration required')
    if [tuple(r) for r in db.execute('SELECT version,checksum FROM runner_migrations')] != [(1, CHECKSUM)]:
        raise WorkerIntegrityError('Unknown runner schema')
    row = db.execute("SELECT sql FROM sqlite_master WHERE name='worker_runner' AND type='table'").fetchone()
    if row is None or row[0] != SQL:
        raise WorkerIntegrityError('Unknown runner schema')
    if db.execute('SELECT count(*) FROM worker_runner').fetchone()[0] != 1:
        raise WorkerIntegrityError('Invalid runner metadata')


def initialize_runner(repository):
    """Explicit administration only; startup and imports never migrate."""
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        require_processing_schema(db)
        require_analysis_schema(db)
        require_worker_schema(db)
        if db.execute("SELECT name FROM sqlite_master WHERE name='runner_migrations'").fetchone() is None:
            db.execute('CREATE TABLE runner_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            db.execute(SQL)
            db.execute("INSERT INTO worker_runner(singleton,state) VALUES (1,'idle')")
            db.execute('INSERT INTO runner_migrations VALUES (?,?)', (1, CHECKSUM))
        require_runner_schema(db)
        db.commit()
