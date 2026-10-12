"""Additive migration: legacy snapshot table is never rebuilt or promoted."""
import hashlib
import re

STATEMENTS = (
    '''CREATE TABLE agents (
        agent_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, endpoint_id TEXT NOT NULL UNIQUE,
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), UNIQUE(client_id,agent_id))''',
    '''CREATE TABLE credentials (
        fingerprint TEXT PRIMARY KEY CHECK(length(fingerprint)=64),
        agent_id TEXT NOT NULL REFERENCES agents(agent_id),
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))''',
    '''CREATE TABLE authenticated_snapshots (
        client_id TEXT NOT NULL, agent_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
        endpoint_id TEXT NOT NULL, credential TEXT NOT NULL REFERENCES credentials(fingerprint),
        content BLOB NOT NULL, digest TEXT NOT NULL, payload_bytes INTEGER NOT NULL,
        started_at TEXT NOT NULL, completed_at TEXT NOT NULL, received_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','processed','failed')),
        authenticated INTEGER NOT NULL CHECK(authenticated=1),
        processed_at TEXT, processing_error_code TEXT,
        PRIMARY KEY(client_id,agent_id,snapshot_id),
        FOREIGN KEY(client_id,agent_id) REFERENCES agents(client_id,agent_id))''',
)
CHECKSUM = hashlib.sha256('\n'.join(STATEMENTS).encode()).hexdigest()


def migrate(repository):
    """Explicit admin operation, including rollback on DDL/commit failure."""
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        expected = {'agent_id', 'snapshot_id', 'content', 'digest', 'payload_bytes', 'started_at',
                    'completed_at', 'received_at', 'state', 'authenticated', 'processed_at', 'processing_error_code'}
        columns = db.execute('PRAGMA table_info(snapshots)').fetchall()
        sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='snapshots'").fetchone()
        if ({r['name'] for r in columns} != expected or
                [(r['name'], r['pk']) for r in columns if r['pk']] != [('agent_id', 1), ('snapshot_id', 2)]
                or sql is None or 'check(authenticated=0)' not in re.sub(r'\s+', '', sql[0]).lower()):
            raise ValueError('Unknown legacy database schema')
        db.execute('CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        versions = db.execute('SELECT version,checksum FROM schema_migrations ORDER BY version').fetchall()
        if versions:
            if len(versions) != 1 or versions[0]['version'] != 1 or versions[0]['checksum'] != CHECKSUM:
                raise ValueError('Unknown migration version/checksum')
        else:
            for statement in STATEMENTS:
                db.execute(statement)
            db.execute('INSERT INTO schema_migrations VALUES (?,?)', (1, CHECKSUM))
        db.commit()


def require_migrated(repository):
    with repository._connection() as db:
        rows = db.execute('SELECT version,checksum FROM schema_migrations').fetchall()
        if len(rows) != 1 or rows[0]['version'] != 1 or rows[0]['checksum'] != CHECKSUM:
            raise ValueError('Explicit migration required')
        db.execute('SELECT agent_id,client_id,endpoint_id,enabled FROM agents LIMIT 0')
        db.execute('SELECT fingerprint,agent_id,enabled FROM credentials LIMIT 0')
        db.execute('SELECT client_id,agent_id,snapshot_id,credential,content,digest,authenticated FROM authenticated_snapshots LIMIT 0')
