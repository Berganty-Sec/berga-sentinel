"""Disposable lab PKI. Private artifacts belong only in ignored directories."""
import argparse
import base64
import binascii
from datetime import datetime, timedelta, timezone
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CLIENTS = ('client-a', 'client-b')
CSR_MAX_BYTES = 16384
_CSR_ARMOR = re.compile(
    r'-----BEGIN (NEW )?CERTIFICATE REQUEST-----(.*?)-----END (?(1)NEW )CERTIFICATE REQUEST-----', re.S)


def normalize_csr(content: bytes) -> bytes:
    """Return the DER bytes of exactly one PKCS#10 request.

    Windows tooling (certreq, CX509Enrollment, PowerShell redirection) emits
    UTF-8/UTF-16 BOMs, CRLF, blank lines inside the armor and the legacy
    "NEW CERTIFICATE REQUEST" label. Only that framing is tolerated; the
    base64 body itself must decode strictly. Raw DER is accepted as is.
    """
    if not isinstance(content, bytes) or not content or len(content) > CSR_MAX_BYTES:
        raise ValueError('CSR missing or too large')
    if content[:1] == b'\x30':
        return content
    if content[:2] in (b'\xff\xfe', b'\xfe\xff'):
        text = content.decode('utf-16')
    else:
        text = content.decode('utf-8-sig')
    blocks = _CSR_ARMOR.findall(text)
    if len(blocks) != 1:
        raise ValueError('Exactly one PEM certificate request required')
    body = ''.join(blocks[0][1].split())
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError('Invalid CSR encoding') from error
    if not der or der[:1] != b'\x30':
        raise ValueError('Invalid CSR encoding')
    return der


def dns_name(value):
    if not re.fullmatch(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', value):
        raise ValueError('Invalid lab DNS name')
    if any(not label or len(label) > 63 or label.startswith('-') or label.endswith('-') for label in value.split('.')):
        raise ValueError('Invalid lab DNS name')
    return value


def private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in ipaddress.ip_network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Only RFC1918 IPv4 addresses are permitted')
    return address


def _write(path, content):
    with Path(path).open('xb') as stream:
        os.chmod(path, 0o600)
        stream.write(content)


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def issue_certificate(ca, ca_key, public_key, common_name, *, server=False, sans=(), days=7):
    tick = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(_name(common_name)).issuer_name(ca.subject)
        .public_key(public_key).serial_number(x509.random_serial_number())
        .not_valid_before(tick - timedelta(minutes=5)).not_valid_after(tick + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if sans:
        certificate = certificate.add_extension(x509.SubjectAlternativeName(list(sans)), critical=False)
    return certificate.sign(ca_key, hashes.SHA256())


def generate_lab(directory: Path, server_name='sentinel.lab.test', password: bytes = b'', server_ip=None):
    dns_name(server_name)
    if len(password) < 12:
        raise ValueError('Lab CA passphrase must contain at least 12 bytes')
    address = private_ipv4(server_ip) if server_ip else None
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    tick = datetime.now(timezone.utc)
    ca_key = _key()
    ca = (x509.CertificateBuilder().subject_name(_name('Berga Disposable Lab CA'))
        .issuer_name(_name('Berga Disposable Lab CA')).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(tick - timedelta(minutes=5))
        .not_valid_after(tick + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256()))
    _write(directory / 'ca.key.pem', ca_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
    _write(directory / 'ca.pem', ca.public_bytes(serialization.Encoding.PEM))
    server_key = _key()
    sans = [x509.DNSName(server_name)] + ([x509.IPAddress(address)] if address else [])
    server = issue_certificate(ca, ca_key, server_key.public_key(), server_name, server=True, sans=sans)
    for label, certificate, key in [('server', server, server_key)] + [
            (alias, issue_certificate(ca, ca_key, key.public_key(), f'berga-lab-{alias}'), key)
            for alias, key in ((alias, _key()) for alias in CLIENTS)]:
        _write(directory / f'{label}.pem', certificate.public_bytes(serialization.Encoding.PEM))
        # These exportable keys are ONLY for in-memory TLS / curl lab tests, never Windows provisioning.
        _write(directory / f'{label}.key.pem', key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    _write(directory / 'allowed-clients.json', json.dumps({
        x509.load_pem_x509_certificate((directory / f'{alias}.pem').read_bytes()).fingerprint(hashes.SHA256()).hex(): alias
        for alias in CLIENTS}, indent=2).encode())
    return ca, ca_key


def sign_windows_request(directory: Path, csr_path: Path, alias: str, password: bytes, output: Path):
    if alias not in CLIENTS:
        raise ValueError('Only fictitious client-a/client-b aliases permitted')
    content = Path(csr_path).read_bytes()
    if len(content) > CSR_MAX_BYTES:
        raise ValueError('CSR too large')
    csr = x509.load_der_x509_csr(normalize_csr(content))
    public_key = csr.public_key()
    if (not csr.is_signature_valid or not isinstance(public_key, rsa.RSAPublicKey)
            or not 2048 <= public_key.key_size <= 4096 or public_key.public_numbers().e != 65537):
        raise ValueError('Invalid RSA CSR')
    ca = x509.load_pem_x509_certificate((directory / 'ca.pem').read_bytes())
    ca_key = serialization.load_pem_private_key((directory / 'ca.key.pem').read_bytes(), password)
    if (not isinstance(ca_key, rsa.RSAPrivateKey)
            or ca_key.public_key().public_numbers() != ca.public_key().public_numbers()
            or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or ca.not_valid_after_utc <= datetime.now(timezone.utc) + timedelta(days=7)):
        raise ValueError('Invalid or expiring lab CA')
    certificate = issue_certificate(ca, ca_key, public_key, f'berga-lab-{alias}')
    # CSR subject/extensions are deliberately ignored; local operator chooses a fictitious identity.
    _write(output, certificate.public_bytes(serialization.Encoding.PEM))
    return certificate.fingerprint(hashes.SHA256()).hex()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Disposable PKI; do not use for production')
    commands = parser.add_subparsers(dest='command', required=True)
    generate = commands.add_parser('generate')
    generate.add_argument('--output', type=Path, required=True)
    generate.add_argument('--server-name', default='sentinel.lab.test')
    generate.add_argument('--server-ip')
    sign = commands.add_parser('sign-csr')
    sign.add_argument('--pki', type=Path, required=True)
    sign.add_argument('--csr', type=Path, required=True)
    sign.add_argument('--client', choices=CLIENTS, required=True)
    sign.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    password = getpass.getpass('Temporary CA passphrase (not logged): ').encode()
    try:
        if args.command == 'generate':
            generate_lab(args.output, args.server_name, password, args.server_ip)
            print('Disposable PKI generated. Protect files; do not commit them.')
        else:
            fingerprint = sign_windows_request(args.pki, args.csr, args.client, password, args.output)
            print(f'Add this public SHA-256 fingerprint to the lab allowlist as {args.client}: {fingerprint}')
    except (OSError, ValueError):
        parser.exit(1, 'Lab PKI operation failed; check inputs and protected output directory.\n')


if __name__ == '__main__':
    main()
