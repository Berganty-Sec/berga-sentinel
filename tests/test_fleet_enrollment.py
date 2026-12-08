"""Batch fleet enrollment with an offline CA. Fictitious keys, CSRs and temp SQLite only."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.models import UnauthorizedAgent
from berga_sentinel.backend.registry import AgentRegistry, enroll_batch, plan_batch, main as registry_main
from berga_sentinel.backend.storage import SQLiteSnapshotRepository
from berga_sentinel.mtls_lab.pki import issue_certificate

PASSWORD = b'FICTITIOUS-FLEET-CA-PASSWORD'


def make_ca(directory, name='Fictitious Fleet CA', days=730):
    """Long-lived offline CA for tests (the lab PKI CA is deliberately short-lived)."""
    directory.mkdir(mode=0o700)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    tick = datetime.now(timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(tick - timedelta(minutes=5))
          .not_valid_after(tick + timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
              data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
              encipher_only=False, decipher_only=False), critical=True)
          .sign(key, hashes.SHA256()))
    (directory / 'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (directory / 'ca.key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(PASSWORD)))
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server = issue_certificate(ca, key, server_key.public_key(), 'sentinel.lab.test', server=True,
                               sans=[x509.DNSName('sentinel.lab.test')])
    (directory / 'server.pem').write_bytes(server.public_bytes(serialization.Encoding.PEM))
    (directory / 'server.key.pem').write_bytes(server_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca, key


def csr_for(key, *, windows_framing=False):
    pem = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'requested-name-is-ignored')]))
           .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    if windows_framing:  # what the historical Windows helper produced
        pem = pem.replace(b'\n-----END', b'\n\n-----END').replace(b'\n', b'\r\n')
    return pem


class FleetEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='berga-fleet-fictional-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repository = SQLiteSnapshotRepository(self.root / 'backend.sqlite3')
        self.repository.initialize()
        migrate(self.repository)
        self.ca, self.ca_key = make_ca(self.root / 'pki')
        self.ca_pem = (self.root / 'pki' / 'ca.pem').read_bytes()
        self.client_id = str(uuid4())
        self.keys = []

    def request(self, **overrides):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.keys.append(key)
        item = {'client_id': self.client_id, 'endpoint_id': str(uuid4()), 'agent_id': str(uuid4()), 'csr': csr_for(key)}
        item.update(overrides)
        return item

    def count(self, table):
        with self.repository._connection() as db:
            return db.execute('SELECT count(*) FROM ' + table).fetchone()[0]

    def test_batch_signs_registers_and_authenticates_every_agent(self):
        requests = [self.request() for _ in range(5)]
        requests[2]['csr'] = csr_for(self.keys[2], windows_framing=True)
        issued = enroll_batch(self.repository, requests, self.ca_pem, self.ca_key, days=90)
        self.assertEqual(len(issued), 5)
        registry = AgentRegistry(self.repository)
        for request, key, entry in zip(requests, self.keys, issued):
            certificate = x509.load_pem_x509_certificate(entry['certificate'])
            self.assertEqual(certificate.public_key().public_numbers(), key.public_key().public_numbers())
            self.assertEqual(certificate.issuer, self.ca.subject)
            self.ca.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes,
                                        __import__('cryptography.hazmat.primitives.asymmetric.padding',
                                                   fromlist=['PKCS1v15']).PKCS1v15(),
                                        certificate.signature_hash_algorithm)
            self.assertFalse(certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
            self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH,
                          certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            self.assertEqual(certificate.subject.rfc4514_string(), 'CN=berga-agent-' + request['agent_id'])
            self.assertEqual(entry['thumbprint'], certificate.fingerprint(hashes.SHA1()).hex())
            principal = registry.resolve(entry['fingerprint'])
            self.assertEqual((principal.agent_id, principal.client_id, principal.endpoint_id),
                             (request['agent_id'], request['client_id'], request['endpoint_id']))
            self.assertLessEqual(certificate.not_valid_after_utc - certificate.not_valid_before_utc,
                                 timedelta(days=90, minutes=5))

    def test_issued_certificate_completes_a_real_mtls_handshake(self):
        from test_mtls_lab import handshake
        [entry] = enroll_batch(self.repository, [self.request()], self.ca_pem, self.ca_key)
        cert_file, key_file = self.root / 'agent.pem', self.root / 'agent.key'
        cert_file.write_bytes(entry['certificate'])
        key_file.write_bytes(self.keys[0].private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(self.root / 'pki' / 'server.pem', self.root / 'pki' / 'server.key.pem')
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(self.root / 'pki' / 'ca.pem')
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(self.root / 'pki' / 'ca.pem')
        client.load_cert_chain(cert_file, key_file)
        _, server_side = handshake(server, client)
        presented = x509.load_der_x509_certificate(server_side.getpeercert(binary_form=True))
        self.assertEqual(presented.fingerprint(hashes.SHA256()).hex(), entry['fingerprint'])

    def test_one_bad_request_rejects_the_whole_batch(self):
        bad_cases = {
            'invalid CSR': {'csr': b'not a csr'},
            'EC key': {'csr': csr_for(ec.generate_private_key(ec.SECP256R1()))},
            'uppercase uuid': {'agent_id': str(uuid4()).upper()},
            'extra field': {'note': 'x'},
        }
        for label, override in bad_cases.items():
            with self.subTest(label):
                requests = [self.request(), self.request(**override)]
                with self.assertRaises(ValueError):
                    enroll_batch(self.repository, requests, self.ca_pem, self.ca_key)
                self.assertEqual((self.count('agents'), self.count('credentials')), (0, 0))

    def test_duplicates_and_existing_agents_are_refused(self):
        first = self.request()
        with self.assertRaises(ValueError):
            plan_batch(self.repository, [first, dict(first)])
        enroll_batch(self.repository, [first], self.ca_pem, self.ca_key)
        again = self.request(agent_id=first['agent_id'])
        same_endpoint = self.request(endpoint_id=first['endpoint_id'])
        for request in (again, same_endpoint):
            with self.assertRaises(ValueError):
                enroll_batch(self.repository, [request], self.ca_pem, self.ca_key)
        self.assertEqual(self.count('agents'), 1)

    def test_ca_and_validity_checks(self):
        other_ca, other_key = make_ca(self.root / 'other')
        with self.assertRaises(ValueError):  # key of a different CA
            enroll_batch(self.repository, [self.request()], self.ca_pem, other_key)
        leaf = (self.root / 'pki' / 'server.pem').read_bytes()
        server_key = serialization.load_pem_private_key((self.root / 'pki' / 'server.key.pem').read_bytes(), None)
        with self.assertRaises(ValueError):  # not a CA
            enroll_batch(self.repository, [self.request()], leaf, server_key)
        for days in (0, 398, 30.0):
            with self.assertRaises(ValueError):
                enroll_batch(self.repository, [self.request()], self.ca_pem, self.ca_key, days=days)
        late = lambda: datetime.now(timezone.utc) + timedelta(days=400)
        with self.assertRaisesRegex(ValueError, 'CA expires'):
            enroll_batch(self.repository, [self.request()], self.ca_pem, self.ca_key, clock=late)
        self.assertEqual(self.count('agents'), 0)

    def test_disable_revokes_an_enrolled_agent(self):
        [entry] = enroll_batch(self.repository, [self.request()], self.ca_pem, self.ca_key)
        registry = AgentRegistry(self.repository)
        registry.disable(fingerprint=entry['fingerprint'])
        with self.assertRaises(UnauthorizedAgent):
            registry.resolve(entry['fingerprint'])

    def test_batch_size_is_bounded(self):
        with self.assertRaises(ValueError):
            plan_batch(self.repository, [])

    def cli(self, *arguments, answers=(), password=PASSWORD.decode()):
        argv = ['registry', '--database', str(self.root / 'backend.sqlite3'), *arguments]
        with patch.object(sys, 'argv', argv), patch('builtins.input', side_effect=list(answers)), \
                patch('getpass.getpass', return_value=password), patch('builtins.print') as printed:
            try:
                registry_main()
                code = 0
            except SystemExit as exit_:
                code = exit_.code
        return code, [call.args[0] for call in printed.call_args_list if call.args]

    def write_manifest(self, count):
        entries = []
        for index in range(count):
            request = self.request()
            name = f'agent-{index}.csr'
            (self.root / name).write_bytes(request['csr'])
            entries.append({k: request[k] for k in ('client_id', 'endpoint_id', 'agent_id')} | {'csr_file': name})
        manifest = self.root / 'manifest.json'
        manifest.write_text(json.dumps(entries), encoding='utf-8')
        return manifest, entries

    def test_cli_previews_then_applies_and_writes_certificates(self):
        manifest, entries = self.write_manifest(3)
        base = ['enroll-batch', '--manifest', str(manifest), '--ca-certificate', str(self.root / 'pki' / 'ca.pem'),
                '--ca-key', str(self.root / 'pki' / 'ca.key.pem'), '--output', str(self.root / 'issued')]
        code, output = self.cli(*base)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output[-1]), {'status': 'preview', 'agents': 3, 'renew': False, 'changes_applied': False})
        self.assertEqual(self.count('agents'), 0)
        self.assertFalse((self.root / 'issued').exists())
        code, output = self.cli('--apply', *base, answers=['APPLY REGISTRY'])
        self.assertEqual(code, 0, output)
        self.assertEqual(self.count('agents'), 3)
        summary = json.loads((self.root / 'issued' / 'enrollment.json').read_text())
        self.assertEqual([s['agent_id'] for s in summary], [e['agent_id'] for e in entries])
        for entry in entries:
            self.assertTrue((self.root / 'issued' / (entry['agent_id'] + '.pem')).is_file())
        if os.name == 'posix':
            self.assertEqual((self.root / 'issued').stat().st_mode & 0o777, 0o700)
        code, _ = self.cli('--apply', *base, answers=['APPLY REGISTRY'])  # output dir exists: refused
        self.assertEqual(code, 1)
        self.assertEqual(self.count('agents'), 3)

    def test_cli_wrong_passphrase_changes_nothing(self):
        manifest, _ = self.write_manifest(1)
        code, _ = self.cli('--apply', 'enroll-batch', '--manifest', str(manifest),
                           '--ca-certificate', str(self.root / 'pki' / 'ca.pem'),
                           '--ca-key', str(self.root / 'pki' / 'ca.key.pem'), '--output', str(self.root / 'out'),
                           answers=['APPLY REGISTRY'], password='wrong')
        self.assertEqual(code, 1)
        self.assertEqual(self.count('agents'), 0)

    def test_renewal_adds_a_new_credential_and_keeps_the_old_one_until_disabled(self):
        first = self.request()
        [old] = enroll_batch(self.repository, [first], self.ca_pem, self.ca_key, days=30)
        new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        renewal = dict(first, csr=csr_for(new_key))
        with self.assertRaises(ValueError):  # renewal needs --renew; a plain enrollment refuses it
            enroll_batch(self.repository, [renewal], self.ca_pem, self.ca_key)
        [new] = enroll_batch(self.repository, [renewal], self.ca_pem, self.ca_key, days=365, renew=True)
        self.assertNotEqual(new['fingerprint'], old['fingerprint'])
        certificate = x509.load_pem_x509_certificate(new['certificate'])
        self.assertEqual(certificate.public_key().public_numbers(), new_key.public_key().public_numbers())
        registry = AgentRegistry(self.repository)
        for entry in (old, new):  # both work during the switch-over
            self.assertEqual(registry.resolve(entry['fingerprint']).agent_id, first['agent_id'])
        self.assertEqual((self.count('agents'), self.count('credentials')), (1, 2))
        registry.disable(fingerprint=old['fingerprint'])
        with self.assertRaises(UnauthorizedAgent):
            registry.resolve(old['fingerprint'])
        self.assertEqual(registry.resolve(new['fingerprint']).endpoint_id, first['endpoint_id'])

    def test_renewal_refuses_unknown_disabled_or_rebound_agents_atomically(self):
        first, second = self.request(), self.request()
        enroll_batch(self.repository, [first, second], self.ca_pem, self.ca_key)
        AgentRegistry(self.repository).disable(agent_id=second['agent_id'])
        cases = {
            'unknown agent': self.request(),
            'disabled agent': self.request(agent_id=second['agent_id'], endpoint_id=second['endpoint_id']),
            'other endpoint': self.request(agent_id=first['agent_id']),
            'other client': self.request(agent_id=first['agent_id'], endpoint_id=first['endpoint_id'],
                                         client_id=str(uuid4())),
        }
        for label, bad in cases.items():
            with self.subTest(label):
                good = self.request(agent_id=first['agent_id'], endpoint_id=first['endpoint_id'])
                with self.assertRaises(ValueError):
                    enroll_batch(self.repository, [good, bad], self.ca_pem, self.ca_key, renew=True)
                self.assertEqual((self.count('agents'), self.count('credentials')), (2, 2))

    def test_cli_lists_and_renews(self):
        manifest, entries = self.write_manifest(2)
        base = ['--ca-certificate', str(self.root / 'pki' / 'ca.pem'), '--ca-key', str(self.root / 'pki' / 'ca.key.pem')]
        code, _ = self.cli('--apply', 'enroll-batch', '--manifest', str(manifest), *base,
                           '--output', str(self.root / 'issued'), answers=['APPLY REGISTRY'])
        self.assertEqual(code, 0)
        for index in range(2):  # new keys for the same agents
            (self.root / f'agent-{index}.csr').write_bytes(
                csr_for(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
        renew = ['enroll-batch', '--renew', '--manifest', str(manifest), *base, '--output', str(self.root / 'renewed')]
        code, output = self.cli(*renew)
        self.assertEqual((code, json.loads(output[-1])['renew']), (0, True))
        self.assertEqual(self.count('credentials'), 2)
        code, output = self.cli('--apply', *renew, answers=['APPLY REGISTRY'])
        self.assertEqual(code, 0, output)
        self.assertEqual((self.count('agents'), self.count('credentials')), (2, 4))
        code, output = self.cli('list')
        self.assertEqual(code, 0)
        listed = json.loads(output[-1])
        self.assertEqual(listed['schema_version'], 'registry-list.v1')
        by_agent = {a['agent_id']: a for a in listed['agents']}
        self.assertEqual(set(by_agent), {e['agent_id'] for e in entries})
        for agent in by_agent.values():
            self.assertTrue(agent['enabled'])
            self.assertEqual(len(agent['credentials']), 2)
        self.assertNotIn('certificate', output[-1])



if __name__ == '__main__':
    unittest.main()
