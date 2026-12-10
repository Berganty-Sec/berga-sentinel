"""Local administrative authorization; no HTTP enrollment or automatic activation.

Fleet enrollment is a local batch operation: the operator signs many agent
CSRs with an offline CA and registers them in one transaction. The CA key is
read only for that command and never reaches a network service. Renewal uses
the same batch path for agents that are already registered: the new
certificate is added beside the current one, which the operator disables once
the endpoint uses the new certificate.
"""
import argparse
from datetime import datetime, timedelta, timezone
import getpass
import json
import os
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..agent.models import canonical_uuid
from .models import AgentPrincipal, UnauthorizedAgent, StorageUnavailable, StorageCapacityExceeded
from .storage import SQLiteSnapshotRepository
from .migrations import migrate, require_migrated
from ..mtls_lab.pki import CSR_MAX_BYTES, normalize_csr

MAX_BATCH = 500
MAX_CERTIFICATE_DAYS = 397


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


def _client_public_key(csr_content):
    csr = x509.load_der_x509_csr(normalize_csr(csr_content))
    key = csr.public_key()
    if (not csr.is_signature_valid or not isinstance(key, rsa.RSAPublicKey)
            or not 2048 <= key.key_size <= 4096 or key.public_numbers().e != 65537):
        raise ValueError('Invalid RSA CSR')
    return key


def _check_ca(ca, ca_key, not_after):
    try:
        constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise ValueError('CA certificate required') from None
    if (not constraints.ca or not isinstance(ca_key, rsa.RSAPrivateKey)
            or ca_key.public_key().public_numbers() != ca.public_key().public_numbers()):
        raise ValueError('CA certificate and key do not match')
    if ca.not_valid_after_utc < not_after:
        raise ValueError('CA expires before the client certificates')


def _issue(ca, ca_key, public_key, agent_id, tick, days):
    return (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'berga-agent-' + agent_id)]))
        .issuer_name(ca.subject).public_key(public_key).serial_number(x509.random_serial_number())
        .not_valid_before(tick - timedelta(minutes=5)).not_valid_after(tick + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256()))


def _registration_conflict(db, row, renew):
    """None when the row may be applied; otherwise the reason it may not."""
    if renew:
        agent = db.execute('SELECT * FROM agents WHERE agent_id=?', (row['agent_id'],)).fetchone()
        if agent is None or (agent['client_id'], agent['endpoint_id'], agent['enabled']) != (
                row['client_id'], row['endpoint_id'], 1):
            return 'Renewal needs an enabled agent with the same client and endpoint'
        return None
    if db.execute('SELECT 1 FROM agents WHERE agent_id=? OR (client_id=? AND endpoint_id=?)',
                  (row['agent_id'], row['client_id'], row['endpoint_id'])).fetchone():
        return 'Agent or endpoint already registered; enroll only new agents'
    return None


def plan_batch(repository, requests, *, renew=False):
    """Validate a whole batch without signing or writing. Returns the normalized rows."""
    if not isinstance(requests, list) or not 1 <= len(requests) <= MAX_BATCH:
        raise ValueError(f'Batch must hold 1..{MAX_BATCH} requests')
    rows, seen_agents, seen_endpoints = [], set(), set()
    for item in requests:
        if not isinstance(item, dict) or set(item) != {'client_id', 'endpoint_id', 'agent_id', 'csr'}:
            raise ValueError('Each request needs exactly client_id, endpoint_id, agent_id and csr')
        ids = [canonical_uuid(item[k]) for k in ('client_id', 'endpoint_id', 'agent_id')]
        if ids != [item['client_id'], item['endpoint_id'], item['agent_id']]:
            raise ValueError('Canonical lowercase UUIDs required')
        if item['agent_id'] in seen_agents or (item['client_id'], item['endpoint_id']) in seen_endpoints:
            raise ValueError('Agent or endpoint repeated in batch')
        seen_agents.add(item['agent_id'])
        seen_endpoints.add((item['client_id'], item['endpoint_id']))
        if not isinstance(item['csr'], bytes) or len(item['csr']) > CSR_MAX_BYTES:
            raise ValueError('CSR missing or too large')
        rows.append({**item, 'public_key': _client_public_key(item['csr'])})
    with repository._connection() as db:
        for row in rows:
            conflict = _registration_conflict(db, row, renew)
            if conflict:
                raise ValueError(conflict)
    return rows


def enroll_batch(repository, requests, ca_certificate: bytes, ca_key, *, days=365, clock=None, renew=False):
    """Sign every CSR and register every agent atomically: all or nothing.

    With renew=True every agent must already be registered and enabled with the
    same binding; only the new credential is added and the old one stays valid.
    """
    if type(days) is not int or not 1 <= days <= MAX_CERTIFICATE_DAYS:
        raise ValueError(f'Certificate validity must be 1..{MAX_CERTIFICATE_DAYS} days')
    tick = (clock or (lambda: datetime.now(timezone.utc)))()
    ca = x509.load_pem_x509_certificate(ca_certificate)
    _check_ca(ca, ca_key, tick + timedelta(days=days))
    rows = plan_batch(repository, requests, renew=renew)
    issued = []
    for row in rows:
        certificate = _issue(ca, ca_key, row['public_key'], row['agent_id'], tick, days)
        pem = certificate.public_bytes(serialization.Encoding.PEM)
        issued.append({'client_id': row['client_id'], 'endpoint_id': row['endpoint_id'],
                       'agent_id': row['agent_id'], 'certificate': pem,
                       'fingerprint': certificate.fingerprint(hashes.SHA256()).hex(),
                       'thumbprint': certificate.fingerprint(hashes.SHA1()).hex(),
                       'not_after': certificate.not_valid_after_utc.isoformat()})
    with repository._connection() as db:
        db.execute('BEGIN IMMEDIATE')
        for entry in issued:
            if _registration_conflict(db, entry, renew):
                raise ValueError('Registry changed concurrently; batch not applied')
            if not renew:
                db.execute('INSERT INTO agents VALUES (?,?,?,1)', (entry['agent_id'], entry['client_id'], entry['endpoint_id']))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', (entry['fingerprint'], entry['agent_id']))
        db.commit()
    return issued


def list_registry(repository):
    """Read-only view of agents and their credentials for the operator."""
    with repository._connection() as db:
        agents = db.execute('SELECT * FROM agents ORDER BY client_id, endpoint_id').fetchall()
        result = []
        for agent in agents:
            credentials = db.execute('SELECT fingerprint, enabled FROM credentials WHERE agent_id=? ORDER BY fingerprint',
                                     (agent['agent_id'],)).fetchall()
            result.append({'agent_id': agent['agent_id'], 'client_id': agent['client_id'],
                           'endpoint_id': agent['endpoint_id'], 'enabled': bool(agent['enabled']),
                           'credentials': [{'fingerprint': c['fingerprint'], 'enabled': bool(c['enabled'])}
                                           for c in credentials]})
    return result


def _load_manifest(path):
    path = Path(path)
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, list):
        raise ValueError('Manifest must be a JSON list')
    requests = []
    for item in data:
        if not isinstance(item, dict) or set(item) != {'client_id', 'endpoint_id', 'agent_id', 'csr_file'}:
            raise ValueError('Manifest entries need client_id, endpoint_id, agent_id and csr_file')
        csr = Path(item['csr_file'])
        csr = csr if csr.is_absolute() else path.parent / csr
        requests.append({'client_id': item['client_id'], 'endpoint_id': item['endpoint_id'],
                         'agent_id': item['agent_id'], 'csr': csr.read_bytes()})
    return requests


def load_signed_dir(directory):
    """Public certificates from a sign-agents output folder, checked against its enrollment.json."""
    directory = Path(directory)
    summary = json.loads((directory / 'enrollment.json').read_text(encoding='utf-8'))
    if not isinstance(summary, list) or not 1 <= len(summary) <= MAX_BATCH:
        raise ValueError('enrollment.json must list the signed agents')
    entries = []
    for item in summary:
        if not isinstance(item, dict) or not {'agent_id', 'client_id', 'endpoint_id', 'fingerprint'} <= set(item):
            raise ValueError('Incomplete enrollment entry')
        for key in ('agent_id', 'client_id', 'endpoint_id'):
            canonical_uuid(item[key])
        certificate = (directory / (canonical_uuid(item['agent_id']) + '.pem')).read_bytes()
        if certificate_fingerprint(certificate) != item['fingerprint']:
            raise ValueError('Certificate does not match enrollment.json')
        entries.append({'certificate': certificate, 'client_id': item['client_id'],
                        'endpoint_id': item['endpoint_id'], 'agent_id': item['agent_id']})
    return entries


def _write_private(path, content):
    with Path(path).open('xb') as stream:  # never overwrite an issued certificate or summary
        if os.name == 'posix':
            os.chmod(path, 0o600)
        stream.write(content)


def main():
    parser = argparse.ArgumentParser(description='Local admin; no network, key export or enrollment')
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--apply', action='store_true')
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('migrate')
    commands.add_parser('list', help='Show agents and credentials; read-only')
    register = commands.add_parser('register')
    register.add_argument('--certificate', type=Path, required=True)
    for name in ('client-id', 'endpoint-id', 'agent-id'):
        register.add_argument('--' + name, required=True)
    signed = commands.add_parser('register-signed', help='Register every certificate of a sign-agents output folder')
    signed.add_argument('--signed-dir', type=Path, required=True)
    disable = commands.add_parser('disable')
    choice = disable.add_mutually_exclusive_group(required=True)
    choice.add_argument('--agent-id')
    choice.add_argument('--fingerprint')
    batch = commands.add_parser('enroll-batch', help='Sign agent CSRs with the offline CA and register them atomically')
    batch.add_argument('--manifest', type=Path, required=True)
    batch.add_argument('--ca-certificate', type=Path, required=True)
    batch.add_argument('--ca-key', type=Path, required=True)
    batch.add_argument('--output', type=Path, required=True, help='New directory for issued certificates')
    batch.add_argument('--days', type=int, default=365)
    batch.add_argument('--renew', action='store_true',
                       help='Issue new certificates for agents that are already registered')
    args = parser.parse_args()
    if args.operation == 'list':
        try:
            repository = SQLiteSnapshotRepository(args.database)
            require_migrated(repository)
            print(json.dumps({'schema_version': 'registry-list.v1', 'agents': list_registry(repository)}, indent=2))
        except (OSError, StorageUnavailable):
            parser.exit(1, 'Registry unavailable; no sensitive details logged.\n')
        return
    renew = args.operation == 'enroll-batch' and args.renew
    if args.operation == 'enroll-batch' and not args.apply:
        try:
            require_migrated(SQLiteSnapshotRepository(args.database))
            rows = plan_batch(SQLiteSnapshotRepository(args.database), _load_manifest(args.manifest), renew=renew)
        except (ValueError, OSError, StorageUnavailable):
            parser.exit(1, 'Batch rejected: fix the manifest or CSRs; nothing was signed or registered.\n')
        print(json.dumps({'status': 'preview', 'agents': len(rows), 'renew': renew, 'changes_applied': False}))
        return
    if args.operation == 'register-signed' and not args.apply:
        try:
            entries = load_signed_dir(args.signed_dir)
        except (ValueError, TypeError, OSError, x509.ExtensionNotFound):
            parser.exit(1, 'Signed folder rejected: nothing was registered.\n')
        print(json.dumps({'status': 'preview', 'agents': len(entries), 'changes_applied': False}))
        return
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
            elif args.operation == 'register-signed':
                entries = load_signed_dir(args.signed_dir)
                for entry in entries:  # idempotent: an agent already registered the same way is kept
                    registry.register(entry['certificate'], entry['client_id'], entry['endpoint_id'], entry['agent_id'])
                print(json.dumps({'status': 'applied', 'agents': len(entries)}))
            elif args.operation == 'enroll-batch':
                requests = _load_manifest(args.manifest)
                password = getpass.getpass('CA key passphrase (not logged): ').encode() or None
                ca_key = serialization.load_pem_private_key(args.ca_key.read_bytes(), password)
                plan_batch(repository, requests, renew=renew)  # fail before creating anything
                args.output.mkdir(mode=0o700)
                issued = enroll_batch(repository, requests, args.ca_certificate.read_bytes(), ca_key,
                                      days=args.days, renew=renew)
                for entry in issued:
                    _write_private(args.output / (entry['agent_id'] + '.pem'), entry['certificate'])
                summary = [{k: v for k, v in entry.items() if k != 'certificate'} for entry in issued]
                _write_private(args.output / 'enrollment.json', json.dumps(summary, indent=2).encode())
                print(json.dumps({'status': 'applied', 'agents': len(issued), 'renew': renew}))
            else:
                registry.disable(agent_id=args.agent_id, fingerprint=args.fingerprint)
    except (ValueError, TypeError, OSError, StorageUnavailable, StorageCapacityExceeded, x509.ExtensionNotFound):
        parser.exit(1, 'Administrative operation failed; no sensitive details logged.\n')
    print('Administrative operation completed.')


if __name__ == '__main__':
    main()
