"""Explicit additive analysis migration; no changes to ingestion/projection tables."""
import hashlib

from .analysis_models import AnalysisIntegrityError
from .processing_storage import require_processing_schema


SQL = '''CREATE TABLE risk_analyses (
    client_id TEXT NOT NULL, agent_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
    analysis_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, source_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('completed','partial','not_analyzable','failed')),
    reference_at TEXT NOT NULL, analyzed_at TEXT NOT NULL,
    result BLOB NOT NULL, result_digest TEXT NOT NULL,
    PRIMARY KEY(client_id,agent_id,snapshot_id,analysis_id),
    FOREIGN KEY(client_id,agent_id,snapshot_id)
        REFERENCES inventory_snapshots(client_id,agent_id,snapshot_id))'''
CHECKSUM = hashlib.sha256(SQL.encode()).hexdigest()


def require_analysis_schema(db):
    marker = db.execute("SELECT name FROM sqlite_master WHERE name='risk_analysis_migrations'").fetchone()
    if marker is None:
        raise AnalysisIntegrityError('Explicit analysis migration required')
    rows = [tuple(row) for row in db.execute('SELECT version,checksum FROM risk_analysis_migrations')]
    table = db.execute("SELECT sql FROM sqlite_master WHERE name='risk_analyses' AND type='table'").fetchone()
    if rows != [(1, CHECKSUM)] or table is None or table[0] != SQL:
        raise AnalysisIntegrityError('Unknown analysis schema')


def initialize_analysis(repository):
    """Explicit administrative operation; runtime never migrates automatically."""
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        require_processing_schema(db)
        if db.execute("SELECT name FROM sqlite_master WHERE name='risk_analysis_migrations'").fetchone() is None:
            db.execute('CREATE TABLE risk_analysis_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            db.execute(SQL)
            db.execute('INSERT INTO risk_analysis_migrations VALUES (?,?)', (1, CHECKSUM))
        require_analysis_schema(db)
        db.commit()
