"""Offline production CA for the agent mTLS channel.

Run this only on an offline machine, writing to encrypted removable media. The
root key never goes to the repository, the server or any online machine:

- ``new-root`` creates the root (RSA 4096, key encrypted with a passphrase).
- ``sign-server`` signs a CSR generated on the server, so the server key never
  leaves it. Only the DNS name given here goes into the certificate.
- ``sign-agents`` signs the agents' CSRs from the fleet manifest without
  touching the backend database; the server registers the public certificates
  afterwards with ``registry register`` (or ``registry register-signed`` for a
  whole output folder). With ``--requests-dir`` it signs the requests that the
  Windows agent package left in a folder (``<agent_id>.json`` + ``.csr``) and
  moves them to ``processados`` so the next batch does not sign them again.

Agent and server certificates are issued directly by the root, because the
NGINX template verifies clients with ``ssl_verify_depth 1``. This CA is
separate from the code signing CA (docs/CODE_SIGNING.md).
"""
import argparse
from datetime import datetime, timedelta, timezone
import getpass
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from berga_sentinel.agent.models import canonical_uuid
from berga_sentinel.backend.registry import MAX_BATCH, _check_ca, _client_public_key, _issue, _load_manifest
from berga_sentinel.mtls_lab.pki import dns_name

ROOT_KEY_BITS = 4096
MIN_PASSPHRASE = 16
MAX_LEAF_DAYS = 397
DEFAULT_ROOT_NAME = 'Berga Sentinel Agent mTLS Root CA'


def _write_new(path, content):
    with Path(path).open('xb') as stream:  # never overwrite CA material
        if os.name == 'posix':
            os.chmod(path, 0o600)
        stream.write(content)


def _fingerprint(certificate):
    return certificate.fingerprint(hashes.SHA256()).hex()


def _leaf_days(days):
    if not 1 <= days <= MAX_LEAF_DAYS:
        raise ValueError(f'Certificate validity must be 1-{MAX_LEAF_DAYS} days')
    return days


def _permitted_dns(root):
    """DNS suffixes the root is constrained to, or None for an unconstrained root."""
    try:
        constraints = root.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return None
    return [n.value for n in constraints.permitted_subtrees or () if isinstance(n, x509.DNSName)]


def _within(name, suffixes):
    return any(name == s or name.endswith('.' + s) for s in suffixes)


def new_root(directory, password: bytes, *, name=DEFAULT_ROOT_NAME, years=10, clock=None, permitted_dns=None):
    """permitted_dns: optional DNS suffixes. The root is then name-constrained, so a
    stolen root key cannot mint certificates for other sites on machines that
    install the root (agents' and operators' trust stores)."""
    if permitted_dns is not None:
        permitted_dns = list(permitted_dns)
        if not 1 <= len(permitted_dns) <= 8 or len(set(permitted_dns)) != len(permitted_dns):
            raise ValueError('One to eight distinct permitted DNS suffixes required')
        for suffix in permitted_dns:
            dns_name(suffix)
    if len(password) < MIN_PASSPHRASE:
        raise ValueError(f'Root passphrase must contain at least {MIN_PASSPHRASE} bytes')
    if not 5 <= years <= 20:
        raise ValueError('Root validity must be 5-20 years')
    if not name or len(name) > 64:
        raise ValueError('Invalid root name')
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    tick = (clock or (lambda: datetime.now(timezone.utc)))()
    key = rsa.generate_private_key(public_exponent=65537, key_size=ROOT_KEY_BITS)
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Berga Sentinel'),
                         x509.NameAttribute(NameOID.COMMON_NAME, name)])
    root = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(tick - timedelta(minutes=5))
            .not_valid_after(tick + timedelta(days=365 * years))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if permitted_dns:
        root = root.add_extension(x509.NameConstraints(
            permitted_subtrees=[x509.DNSName(s) for s in permitted_dns], excluded_subtrees=None), critical=True)
    root = root.sign(key, hashes.SHA256())
    _write_new(directory / 'ca.key.pem', key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
    _write_new(directory / 'ca.pem', root.public_bytes(serialization.Encoding.PEM))
    authority = {'schema_version': 'mtls-authority.v1', 'subject': root.subject.rfc4514_string(),
                 'sha256_fingerprint': _fingerprint(root), 'key': f'RSA {ROOT_KEY_BITS}',
                 'not_before': root.not_valid_before_utc.isoformat(),
                 'not_after': root.not_valid_after_utc.isoformat(),
                 'permitted_dns': permitted_dns or None}
    _write_new(directory / 'authority.json', json.dumps(authority, indent=2).encode())
    return authority


def load_root(directory, password: bytes):
    directory = Path(directory)
    root = x509.load_pem_x509_certificate((directory / 'ca.pem').read_bytes())
    key = serialization.load_pem_private_key((directory / 'ca.key.pem').read_bytes(), password)
    return root, key


def sign_server(root, key, csr_content: bytes, server_name, *, days=MAX_LEAF_DAYS, clock=None):
    names = [server_name] if isinstance(server_name, str) else list(server_name)
    if not 1 <= len(names) <= 8 or len(set(names)) != len(names):
        raise ValueError('One to eight distinct server names required')
    for name in names:
        dns_name(name)
    permitted = _permitted_dns(root)
    if permitted is not None and not all(_within(n, permitted) for n in names):
        raise ValueError('Server name outside the root name constraints')
    tick = (clock or (lambda: datetime.now(timezone.utc)))()
    _check_ca(root, key, tick + timedelta(days=_leaf_days(days)))
    public_key = _client_public_key(csr_content)  # same RSA 2048-4096 rules as the agents
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(root.subject).public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(tick - timedelta(minutes=5)).not_valid_after(tick + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))


def sign_agents(root, key, requests, *, days=365, clock=None):
    """Sign every CSR or none: all are validated before the first signature."""
    tick = (clock or (lambda: datetime.now(timezone.utc)))()
    _check_ca(root, key, tick + timedelta(days=_leaf_days(days)))
    seen = set()
    planned = []
    for request in requests:
        if request['agent_id'] in seen:
            raise ValueError('Duplicate agent_id in manifest')
        seen.add(request['agent_id'])
        planned.append((request, _client_public_key(request['csr'])))
    issued = []
    for request, public_key in planned:
        certificate = _issue(root, key, public_key, request['agent_id'], tick, days)
        issued.append({'agent_id': request['agent_id'], 'client_id': request['client_id'],
                       'endpoint_id': request['endpoint_id'],
                       'thumbprint': certificate.fingerprint(hashes.SHA1()).hex(),
                       'fingerprint': _fingerprint(certificate),
                       'not_after': certificate.not_valid_after_utc.isoformat(),
                       'certificate': certificate.public_bytes(serialization.Encoding.PEM)})
    return issued


REQUEST_KEYS = {'client_id', 'endpoint_id', 'agent_id', 'csr_file'}


def load_requests_dir(directory):
    """Pending requests written by the Windows agent package: <agent_id>.json beside <agent_id>.csr.

    Returns (requests, files): the requests for sign_agents and the files to move once signed.
    """
    directory = Path(directory)
    requests, files = [], []
    for path in sorted(directory.glob('*.json')):
        item = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(item, dict) or not REQUEST_KEYS <= set(item) or set(item) - REQUEST_KEYS - {'hostname'}:
            raise ValueError('Request needs client_id, endpoint_id, agent_id and csr_file')
        for key in ('client_id', 'endpoint_id', 'agent_id'):
            if not isinstance(item[key], str) or canonical_uuid(item[key]) != item[key]:
                raise ValueError('Request identifiers must be canonical UUIDs')
        if path.stem != item['agent_id'] or item['csr_file'] != item['agent_id'] + '.csr':
            raise ValueError('Request files must be named after the agent')
        if 'hostname' in item and (not isinstance(item['hostname'], str) or len(item['hostname']) > 255):
            raise ValueError('Invalid hostname')
        csr = directory / item['csr_file']
        requests.append({k: item[k] for k in ('client_id', 'endpoint_id', 'agent_id')} | {'csr': csr.read_bytes()})
        files += [path, csr]
    if not requests:
        raise ValueError('No pending requests')
    if len(requests) > MAX_BATCH:
        raise ValueError('Too many requests for one batch')
    return requests, files


def _new_passphrase():
    first = getpass.getpass('New root passphrase (not logged): ').encode()
    if getpass.getpass('Repeat the root passphrase: ').encode() != first:
        raise ValueError('Passphrases differ')
    return first


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline production CA for agent mTLS; run on an offline machine')
    commands = parser.add_subparsers(dest='command', required=True)
    root = commands.add_parser('new-root', help='Create the root in a new directory on encrypted media')
    root.add_argument('--output', type=Path, required=True)
    root.add_argument('--name', default=DEFAULT_ROOT_NAME)
    root.add_argument('--years', type=int, default=10)
    root.add_argument('--permit-dns', action='append', metavar='SUFFIX',
                      help='Constrain the root to this DNS suffix (repeat; recommended, e.g. sentinel.example.com)')
    server = commands.add_parser('sign-server', help='Sign a CSR generated on the server')
    server.add_argument('--ca-dir', type=Path, required=True)
    server.add_argument('--csr', type=Path, required=True)
    server.add_argument('--server-name', required=True, action='append', help='Repeat for each DNS name')
    server.add_argument('--output', type=Path, required=True)
    server.add_argument('--days', type=int, default=MAX_LEAF_DAYS)
    agents = commands.add_parser('sign-agents', help='Sign agent CSRs from the fleet manifest')
    agents.add_argument('--ca-dir', type=Path, required=True)
    source = agents.add_mutually_exclusive_group(required=True)
    source.add_argument('--manifest', type=Path)
    source.add_argument('--requests-dir', type=Path,
                        help='Folder with the requests left by the agent package (<agent_id>.json + .csr)')
    agents.add_argument('--output', type=Path, required=True, help='New directory for public certificates')
    agents.add_argument('--days', type=int, default=365)
    args = parser.parse_args(argv)
    try:
        if args.command == 'new-root':
            authority = new_root(args.output, _new_passphrase(), name=args.name, years=args.years,
                                 permitted_dns=args.permit_dns)
            print(json.dumps(authority, indent=2))
            print('Root created. Copy the whole directory to the backup media; only ca.pem leaves it.')
            return
        password = getpass.getpass('Root passphrase (not logged): ').encode()
        ca, key = load_root(args.ca_dir, password)
        if args.command == 'sign-server':
            certificate = sign_server(ca, key, args.csr.read_bytes(), args.server_name, days=args.days)
            _write_new(args.output, certificate.public_bytes(serialization.Encoding.PEM))
            print(json.dumps({'server_names': args.server_name, 'sha256_fingerprint': _fingerprint(certificate),
                              'not_after': certificate.not_valid_after_utc.isoformat()}, indent=2))
            return
        if args.manifest is not None:
            requests, files = _load_manifest(args.manifest), []
        else:
            requests, files = load_requests_dir(args.requests_dir)
        issued = sign_agents(ca, key, requests, days=args.days)
        args.output.parent.mkdir(parents=True, exist_ok=True)  # e.g. assinados\lote-N on first use
        args.output.mkdir(mode=0o700)
        for entry in issued:
            _write_new(args.output / (entry['agent_id'] + '.pem'), entry['certificate'])
        summary = [{k: v for k, v in entry.items() if k != 'certificate'} for entry in issued]
        _write_new(args.output / 'enrollment.json', json.dumps(summary, indent=2).encode())
        _write_new(args.output / 'ca.pem', ca.public_bytes(serialization.Encoding.PEM))
        if files:
            done = args.requests_dir / 'processados'
            done.mkdir(exist_ok=True)
            for path in files:
                path.replace(done / path.name)
        print(json.dumps({'status': 'signed', 'agents': len(issued)}))
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound):
        parser.exit(1, 'CA operation failed; nothing was overwritten. Check inputs and passphrase.\n')


if __name__ == '__main__':
    main()
