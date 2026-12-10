"""Encrypted, bounded server-side OIDC flows/sessions; no permission replica."""
import base64
import hashlib
import json
import os
import re
import secrets
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ..agent.models import strict_json
from .dashboard_storage import DashboardRepository
from .operator_storage import require_operator_schema
from .storage import SQLiteSnapshotRepository


TABLES = {
    'gateway_flows': '''CREATE TABLE gateway_flows (
        state_hash TEXT PRIMARY KEY, browser_hash TEXT NOT NULL,
        expires REAL NOT NULL, body BLOB NOT NULL)''',
    'gateway_sessions': '''CREATE TABLE gateway_sessions (
        session_hash TEXT PRIMARY KEY, expires REAL NOT NULL, body BLOB NOT NULL)''',
}
CHECKSUM = hashlib.sha256('\n'.join(TABLES.values()).encode()).hexdigest()


def require_gateway_schema(db):
    require_operator_schema(db)
    if db.execute("SELECT name FROM sqlite_master WHERE name='gateway_migrations'").fetchone() is None:
        raise ValueError('Explicit gateway migration required')
    if [tuple(r) for r in db.execute('SELECT version,checksum FROM gateway_migrations')] != [(1, CHECKSUM)]:
        raise ValueError('Unknown gateway schema')
    for name, sql in TABLES.items():
        row = db.execute("SELECT sql FROM sqlite_master WHERE name=? AND type='table'", (name,)).fetchone()
        if row is None or row[0] != sql:
            raise ValueError('Unknown gateway schema')


def initialize_gateway(repository):
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        require_operator_schema(db)
        if db.execute("SELECT name FROM sqlite_master WHERE name='gateway_migrations'").fetchone() is None:
            db.execute('CREATE TABLE gateway_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
            for sql in TABLES.values():
                db.execute(sql)
            db.execute('INSERT INTO gateway_migrations VALUES (?,?)', (1, CHECKSUM))
        require_gateway_schema(db)
        db.commit()


def opaque():
    return secrets.token_urlsafe(32)


def token_hash(token):
    if not isinstance(token, str) or not re.fullmatch('[A-Za-z0-9_-]{43}', token):
        return None
    return hashlib.sha256(token.encode()).hexdigest()


class GatewayState:
    def __init__(self, config, *, clock=time.time):
        self.config, self.clock = config, clock
        self.repository = SQLiteSnapshotRepository(config.database)
        self.cipher = AESGCM(config.session_key)
        with DashboardRepository(config.database)._connection() as db:
            require_gateway_schema(db)

    def _encrypt(self, value, domain):
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(nonce, json.dumps(value, sort_keys=True, separators=(',', ':')).encode(),
            domain.encode() + b':' + self.config.context)

    def _decrypt(self, value, domain):
        try:
            if not isinstance(value, bytes) or not 28 <= len(value) <= 4096:
                return None
            return strict_json(self.cipher.decrypt(value[:12], value[12:], domain.encode() + b':' + self.config.context))
        except Exception:
            return None

    def begin(self, old_session=None):
        now = self.clock()
        flow = {'state': opaque(), 'browser': opaque(), 'verifier': opaque(), 'nonce': opaque(),
                'old_session_hash': token_hash(old_session), 'expires': now + self.config.flow_seconds}
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_gateway_schema(db)
            db.execute('DELETE FROM gateway_flows WHERE expires<=?', (now,))
            if db.execute('SELECT count(*) FROM gateway_flows').fetchone()[0] >= 1000:
                raise ValueError('Gateway flow capacity unavailable')
            db.execute('INSERT INTO gateway_flows VALUES (?,?,?,?)',
                (token_hash(flow['state']), token_hash(flow['browser']), flow['expires'], self._encrypt(flow, 'flow')))
            db.commit()
        return flow

    def consume(self, state, browser):
        state_hash, browser_hash = token_hash(state), token_hash(browser)
        if state_hash is None or browser_hash is None:
            return None
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_gateway_schema(db)
            row = db.execute('SELECT * FROM gateway_flows WHERE state_hash=? AND browser_hash=? AND expires>?',
                (state_hash, browser_hash, self.clock())).fetchone()
            if row is None:
                return None
            db.execute('DELETE FROM gateway_flows WHERE state_hash=?', (state_hash,))
            db.commit()  # consume before code exchange; concurrent/replayed callback loses
        flow = self._decrypt(row['body'], 'flow')
        if (not isinstance(flow, dict) or set(flow) != {'state', 'browser', 'verifier', 'nonce', 'old_session_hash', 'expires'}
                or flow['state'] != state or flow['browser'] != browser or flow['expires'] != row['expires']
                or token_hash(flow['nonce']) is None or token_hash(flow['verifier']) is None):
            return None
        return flow

    def create(self, identity, flow):
        # The ID token only proves this login; the dashboard session then lives while
        # a tab keeps using it (idle_seconds), never past session_seconds.
        now = self.clock()
        if identity.expires_at <= now:
            raise ValueError('Expired identity')
        session_id = opaque()
        deadline = now + self.config.session_seconds
        session = {'issuer': identity.issuer, 'subject': identity.subject, 'csrf': opaque(),
                   'expires': min(now + self.config.idle_seconds, deadline), 'deadline': deadline, 'claimed': False}
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_gateway_schema(db)
            db.execute('DELETE FROM gateway_sessions WHERE expires<=?', (now,))
            if db.execute('SELECT count(*) FROM gateway_sessions').fetchone()[0] >= 5000:
                raise ValueError('Gateway session capacity unavailable')
            if flow['old_session_hash'] is not None:
                db.execute('DELETE FROM gateway_sessions WHERE session_hash=?', (flow['old_session_hash'],))
            db.execute('INSERT INTO gateway_sessions VALUES (?,?,?)',
                (token_hash(session_id), session['expires'], self._encrypt(session, 'session')))
            db.commit()
        return session_id, session

    def _read(self, db, digest, now):
        row = db.execute('SELECT * FROM gateway_sessions WHERE session_hash=? AND expires>?', (digest, now)).fetchone()
        if row is None:
            return None, None
        value = self._decrypt(row['body'], 'session')
        if (not isinstance(value, dict) or set(value) != {'issuer', 'subject', 'csrf', 'expires', 'deadline', 'claimed'}
                or value['expires'] != row['expires'] or value['issuer'] != self.config.issuer
                or type(value['deadline']) not in (int, float) or not value['expires'] <= value['deadline']
                or type(value['claimed']) is not bool
                or not isinstance(value['subject'], str) or token_hash(value['csrf']) is None):
            return None, None
        return row, value

    def get(self, session_id, *, claim=False):
        """Return the live session and slide its idle deadline (never past the absolute one).

        With claim=True the result carries new_login: true exactly once, for the first
        dashboard page after the login callback; later pages and tabs get false.
        """
        digest = token_hash(session_id)
        if digest is None:
            return None
        now = self.clock()
        with DashboardRepository(self.config.database)._connection() as db:
            require_gateway_schema(db)
            _, value = self._read(db, digest, now)
        if value is None:
            return None
        expires = min(now + self.config.idle_seconds, value['deadline'])
        if expires - value['expires'] < 30 and not (claim and not value['claimed']):
            return dict(value, new_login=False) if claim else value
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            require_gateway_schema(db)
            row, value = self._read(db, digest, now)
            if value is None:
                return None
            new_login = claim and not value['claimed']
            value = dict(value, expires=max(value['expires'], expires), claimed=value['claimed'] or claim)
            db.execute('UPDATE gateway_sessions SET expires=?, body=? WHERE session_hash=?',
                (value['expires'], self._encrypt(value, 'session'), digest))
            db.commit()
        return dict(value, new_login=new_login) if claim else value

    def invalidate(self, session_id):
        with self.repository._connection() as db:
            require_gateway_schema(db)
            db.execute('DELETE FROM gateway_sessions WHERE session_hash=?', (token_hash(session_id),))
