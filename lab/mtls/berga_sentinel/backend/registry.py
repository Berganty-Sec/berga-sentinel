"""Local administrative authorization; no HTTP enrollment or automatic activation."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

from ..agent.models import canonical_uuid
from .models import AgentPrincipal, UnauthorizedAgent, StorageUnavailable, StorageCapacityExceeded
from .storage import SQLiteSnapshotRepository
from .migrations import migrate, require_migrated


def certificate_fingerprint(content: bytes):
    if len(content) > 16384:
        raise ValueError('Certificate too large')
    cert = x509.load_pem_x509_certificate(content)
    tick = datetime.now(timezone.utc)
    if (not cert.not_valid_before_utc <= tick <= cert.not_valid_after_utc
            or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or ExtendedKeyUsageOID.CLIENT_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value):
        raise ValueError('Invalid client certificate')
    return cert.fingerprint(hashes.SHA256()).hex()


def resolve_principal(db, fingerprint):
    row = db.execute('''SELECT a.* FROM agents a JOIN credentials c ON c.agent_id=a.agent_id
        WHERE c.fingerprint=? AND c.enabled=1 AND a.enabled=1''', (fingerprint,)).fetchone()
    if row is None:
        raise UnauthorizedAgent('Client not authorized')
    return AgentPrincipal(fingerprint, row['agent_id'], row['client_id'], row['endpoint_id'])


class AgentRegistry:
    def __init__(self, repository):
        self.repository = repository

    def register(self, certificate: bytes, client_id: str, endpoint_id: str, agent_id: str):
        fingerprint = certificate_fingerprint(certificate)
        for value in (client_id, endpoint_id, agent_id):
            canonical_uuid(value)
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT * FROM agents WHERE agent_id=?', (agent_id,)).fetchone()
            if existing is not None:
                if (existing['client_id'], existing['endpoint_id'], existing['enabled']) != (client_id, endpoint_id, 1):
                    raise ValueError('Existing agent binding differs or is disabled')
            else:
                db.execute('INSERT INTO agents VALUES (?,?,?,1)', (agent_id, client_id, endpoint_id))
            credential = db.execute('SELECT * FROM credentials WHERE fingerprint=?', (fingerprint,)).fetchone()
            if credential is not None:
                if credential['agent_id'] != agent_id or not credential['enabled']:
                    raise ValueError('Existing credential differs or is disabled')
            else:
                db.execute('INSERT INTO credentials VALUES (?,?,1)', (fingerprint, agent_id))
            db.commit()
        return fingerprint

    def resolve(self, fingerprint):
        with self.repository._connection() as db:
            return resolve_principal(db, fingerprint)

    def disable(self, *, agent_id=None, fingerprint=None):
        if (agent_id is None) == (fingerprint is None):
            raise ValueError('Select exactly one agent or certificate')
        if agent_id is not None:
            canonical_uuid(agent_id)
        elif not re.fullmatch('[0-9a-f]{64}', fingerprint):
            raise ValueError('SHA-256 fingerprint required')
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            if agent_id is not None:
                cursor = db.execute('UPDATE agents SET enabled=0 WHERE agent_id=?', (agent_id,))
            else:
                cursor = db.execute('UPDATE credentials SET enabled=0 WHERE fingerprint=?', (fingerprint,))
            if cursor.rowcount != 1:
                raise ValueError('Unknown agent/certificate')
            db.commit()


def main():
    parser = argparse.ArgumentParser(description='Local admin; no network, key export or enrollment')
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--apply', action='store_true')
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('migrate')
    register = commands.add_parser('register')
    register.add_argument('--certificate', type=Path, required=True)
    for name in ('client-id', 'endpoint-id', 'agent-id'):
        register.add_argument('--' + name, required=True)
    disable = commands.add_parser('disable')
    choice = disable.add_mutually_exclusive_group(required=True)
    choice.add_argument('--agent-id')
    choice.add_argument('--fingerprint')
    args = parser.parse_args()
    if not args.apply:
        print('Preview only; no database changes. Review command, add --apply and confirm.')
        return
    if input('Type APPLY REGISTRY to change the local database: ') != 'APPLY REGISTRY':
        parser.exit(1, 'Cancelled.\n')
    repository = SQLiteSnapshotRepository(args.database)
    try:
        if args.operation == 'migrate':
            repository.initialize()
            migrate(repository)
        else:
            require_migrated(repository)
            registry = AgentRegistry(repository)
            if args.operation == 'register':
                registry.register(args.certificate.read_bytes(), args.client_id, args.endpoint_id, args.agent_id)
            else:
                registry.disable(agent_id=args.agent_id, fingerprint=args.fingerprint)
    except (ValueError, OSError, StorageUnavailable, StorageCapacityExceeded, x509.ExtensionNotFound):
        parser.exit(1, 'Administrative operation failed; no sensitive details logged.\n')
    print('Administrative operation completed.')


if __name__ == '__main__':
    main()
