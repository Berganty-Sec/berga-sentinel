"""Explicit operator identity/permission registry; no login or token issuance."""
import hashlib
from dataclasses import dataclass

from ..agent.models import canonical_uuid
from .migrations import require_migrated


PERMISSIONS = frozenset({'endpoints:read', 'inventory:read', 'analyses:read', 'worker:read'})
TABLES = {
    'operators': '''CREATE TABLE operators (
        operator_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL,
        enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), UNIQUE(issuer,subject))''',
    'operator_permissions': '''CREATE TABLE operator_permissions (
        operator_id TEXT NOT NULL REFERENCES operators(operator_id), client_id TEXT NOT NULL,
        permission TEXT NOT NULL CHECK(permission IN ('endpoints:read','inventory:read','analyses:read','worker:read')),
        PRIMARY KEY(operator_id,client_id,permission))''',
}
CHECKSUM = hashlib.sha256('\n'.join(TABLES.values()).encode()).hexdigest()


class UnauthorizedOperator(Exception):
    pass


class DashboardNotAvailable(Exception):
    """Uniform denial for missing permission, tenant and resource."""


class OperatorSchemaError(Exception):
    pass


@dataclass(frozen=True)
class OperatorContext:
    operator_id: str
    issuer: str
    subject: str


def require_operator_schema(db):
    if db.execute("SELECT name FROM sqlite_master WHERE name='operator_migrations'").fetchone() is None:
        raise OperatorSchemaError('Explicit operator migration required')
    if [tuple(r) for r in db.execute('SELECT version,checksum FROM operator_migrations')] != [(1, CHECKSUM)]:
        raise OperatorSchemaError('Unknown operator schema')
    for name, sql in TABLES.items():
        row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        if row is None or row[0] != sql:
            raise OperatorSchemaError('Unknown operator schema')


def initialize_operators(repository):
    require_migrated(repository)
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute("SELECT name FROM sqlite_master WHERE name='operator_migrations'").fetchone() is None:
            db.execute('CREATE TABLE operator_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            for sql in TABLES.values():
                db.execute(sql)
            db.execute('INSERT INTO operator_migrations VALUES (?,?)', (1, CHECKSUM))
        require_operator_schema(db)
        db.commit()


def resolve_operator(db, issuer, subject):
    require_operator_schema(db)
    row = db.execute('SELECT operator_id FROM operators WHERE issuer=? AND subject=? AND enabled=1',
                     (issuer, subject)).fetchone()
    if row is None:
        raise UnauthorizedOperator('Operator not authenticated')
    return OperatorContext(row[0], issuer, subject)


def authorize_operator(db, context, client_id, permission):
    if not isinstance(context, OperatorContext):
        raise UnauthorizedOperator('Operator context required')
    if resolve_operator(db, context.issuer, context.subject) != context:
        raise UnauthorizedOperator('Operator not authenticated')
    if permission not in PERMISSIONS:
        raise DashboardNotAvailable('Resource not available')
    try:
        canonical_uuid(client_id)
    except ValueError:
        raise DashboardNotAvailable('Resource not available') from None
    if db.execute('''SELECT 1 FROM operator_permissions
        WHERE operator_id=? AND client_id=? AND permission=?''',
        (context.operator_id, client_id, permission)).fetchone() is None:
        raise DashboardNotAvailable('Resource not available')


class OperatorRegistry:
    """Trusted local administration only. Existing agent credentials are untouched."""
    def __init__(self, repository):
        self.repository = repository

    def register(self, operator_id, issuer, subject):
        from .operator_auth import validate_identity
        canonical_uuid(operator_id)
        validate_identity(issuer, subject)
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_operator_schema(db)
            row = db.execute('SELECT * FROM operators WHERE operator_id=?', (operator_id,)).fetchone()
            if row is None:
                db.execute('INSERT INTO operators VALUES (?,?,?,1)', (operator_id, issuer, subject))
            elif (row['issuer'], row['subject'], row['enabled']) != (issuer, subject, 1):
                raise ValueError('Existing operator differs or is disabled')
            db.commit()

    def grant(self, operator_id, client_id, permissions, *, new_client=False):
        """new_client: the client has no agent yet (first operator of a new server); typos still need a UUID."""
        canonical_uuid(operator_id)
        canonical_uuid(client_id)
        if not isinstance(permissions, frozenset) or not permissions or not permissions <= PERMISSIONS:
            raise ValueError('Explicit read permissions required')
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_operator_schema(db)
            if (db.execute('SELECT 1 FROM operators WHERE operator_id=? AND enabled=1', (operator_id,)).fetchone() is None
                    or not new_client and db.execute('SELECT 1 FROM agents WHERE client_id=?', (client_id,)).fetchone() is None):
                raise ValueError('Operator/client not available')
            db.executemany('INSERT OR IGNORE INTO operator_permissions VALUES (?,?,?)',
                           [(operator_id, client_id, permission) for permission in sorted(permissions)])
            db.commit()

    def disable(self, operator_id):
        canonical_uuid(operator_id)
        with self.repository._connection() as db:
            require_operator_schema(db)
            db.execute('UPDATE operators SET enabled=0 WHERE operator_id=?', (operator_id,))

    def revoke(self, operator_id, client_id, permission):
        canonical_uuid(operator_id)
        canonical_uuid(client_id)
        if permission not in PERMISSIONS:
            raise ValueError('Unknown permission')
        with self.repository._connection() as db:
            require_operator_schema(db)
            db.execute('DELETE FROM operator_permissions WHERE operator_id=? AND client_id=? AND permission=?',
                       (operator_id, client_id, permission))
