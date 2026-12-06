"""Explicit additive projection schema, independent of historical ingestion migration."""
import hashlib

from .migrations import require_migrated
from .processing_models import ProjectionIntegrityError


TABLES = {
    'inventory_snapshots': '''CREATE TABLE inventory_snapshots (
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL, digest TEXT NOT NULL, schema_version TEXT NOT NULL,
        agent_version TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT NOT NULL,
        completed_order TEXT NOT NULL, received_at TEXT NOT NULL, projected_at TEXT NOT NULL,
        collection_state TEXT NOT NULL CHECK(collection_state IN ('complete','partial')),
        observation_count INTEGER NOT NULL CHECK(observation_count>0),
        PRIMARY KEY(client_id,agent_id,snapshot_id),
        FOREIGN KEY(client_id,agent_id,snapshot_id)
            REFERENCES authenticated_snapshots(client_id,agent_id,snapshot_id))''',
    'inventory_observations': '''CREATE TABLE inventory_observations (
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
        field_path TEXT NOT NULL, value_json TEXT NOT NULL, source TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('ok','unknown','not_available','collection_failed','not_applicable')),
        error_code TEXT,
        PRIMARY KEY(client_id,agent_id,snapshot_id,field_path),
        FOREIGN KEY(client_id,agent_id,snapshot_id)
            REFERENCES inventory_snapshots(client_id,agent_id,snapshot_id))''',
}
CHECKSUM = hashlib.sha256('\n'.join(TABLES.values()).encode()).hexdigest()


def require_processing_schema(db):
    metadata = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='projection_migrations'").fetchone()
    if metadata is None:
        raise ProjectionIntegrityError('Explicit projection migration required')
    if [tuple(row) for row in db.execute('SELECT version,checksum FROM projection_migrations')] != [(1, CHECKSUM)]:
        raise ProjectionIntegrityError('Unknown projection schema')
    for name, expected in TABLES.items():
        row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        if row is None or row[0] != expected:
            raise ProjectionIntegrityError('Unknown projection schema')


def initialize_processing(repository):
    """Local explicit admin operation. Never called by ingestion/startup/import."""
    require_migrated(repository)
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        exists = db.execute("SELECT name FROM sqlite_master WHERE name='projection_migrations'").fetchone()
        if exists is None:
            # Unknown preexisting tables cause rollback; never repair/overwrite.
            db.execute('CREATE TABLE projection_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            for sql in TABLES.values():
                db.execute(sql)
            db.execute('INSERT INTO projection_migrations VALUES (?,?)', (1, CHECKSUM))
        require_processing_schema(db)
        db.commit()
