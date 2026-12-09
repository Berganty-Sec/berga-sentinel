"""Offline production mTLS CA. Fictitious names, keys and temp directories only."""
from datetime import timedelta
import json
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
from cryptography.x509.oid import ExtendedKeyUsageOID

from berga_sentinel.backend import production_ca
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.registry import AgentRegistry
from berga_sentinel.backend.storage import SQLiteSnapshotRepository

sys.path.insert(0, str(Path(__file__).parent))
from test_fleet_enrollment import csr_for  # noqa: E402
from test_mtls_lab import handshake  # noqa: E402

PASSWORD = b'FICTITIOUS-PRODUCTION-ROOT-PASS'
SERVER = 'sentinel.example.test'


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


class ProductionCATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='berga-prodca-fictional-')
        cls.base = Path(cls.temporary.name)
        cls.authority = production_ca.new_root(cls.base / 'root', PASSWORD)  # RSA 4096 is slow: once
        cls.root, cls.root_key = production_ca.load_root(cls.base / 'root', PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.base))

    def test_root_is_long_lived_offline_ca_with_encrypted_key(self):
        self.assertEqual(sorted(p.name for p in (self.base / 'root').iterdir()),
                         ['authority.json', 'ca.key.pem', 'ca.pem'])
        self.assertEqual(self.root_key.key_size, 4096)
        constraints = self.root.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertTrue(constraints.ca)
        self.assertEqual(constraints.path_length, 0)
        self.assertGreater(self.root.not_valid_after_utc - self.root.not_valid_before_utc, timedelta(days=3640))
        key_pem = (self.base / 'root' / 'ca.key.pem').read_bytes()
        self.assertIn(b'ENCRYPTED PRIVATE KEY', key_pem)
        with self.assertRaises(TypeError):
            serialization.load_pem_private_key(key_pem, None)
        with self.assertRaises(ValueError):
            production_ca.load_root(self.base / 'root', b'WRONG-PASSPHRASE-FICTITIOUS')
        recorded = json.loads((self.base / 'root' / 'authority.json').read_text())
        self.assertEqual(recorded['sha256_fingerprint'], self.root.fingerprint(hashes.SHA256()).hex())
        self.assertNotIn('PRIVATE', (self.base / 'root' / 'authority.json').read_text())

    def test_root_refuses_weak_passphrase_and_existing_directory(self):
        with self.assertRaises(ValueError):
            production_ca.new_root(self.work / 'weak', b'short-pass')
        self.assertFalse((self.work / 'weak').exists())
        with self.assertRaises(FileExistsError):
            production_ca.new_root(self.base / 'root', PASSWORD)
        with self.assertRaises(ValueError):
            production_ca.new_root(self.work / 'years', PASSWORD, years=50)

    def test_server_certificate_uses_only_the_given_name(self):
        server_key = _key()
        certificate = production_ca.sign_server(self.root, self.root_key, csr_for(server_key), SERVER)
        self.assertEqual(certificate.public_key().public_numbers(), server_key.public_key().public_numbers())
        self.assertEqual(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                         .value.get_values_for_type(x509.DNSName), [SERVER])
        self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH,
                      certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        self.assertFalse(certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertNotIn('requested-name-is-ignored', certificate.subject.rfc4514_string())

    def test_server_certificate_can_cover_several_names(self):
        names = [SERVER, 'painel.example.test', 'id.example.test']
        certificate = production_ca.sign_server(self.root, self.root_key, csr_for(_key()), names)
        self.assertEqual(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                         .value.get_values_for_type(x509.DNSName), names)
        with self.assertRaises(ValueError):
            production_ca.sign_server(self.root, self.root_key, csr_for(_key()), [SERVER, SERVER])

    def test_server_signing_rejects_bad_input(self):
        ec_key = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(ValueError):
            production_ca.sign_server(self.root, self.root_key, csr_for(ec_key), SERVER)
        with self.assertRaises(ValueError):
            production_ca.sign_server(self.root, self.root_key, csr_for(_key()), 'Not A Host!')
        with self.assertRaises(ValueError):
            production_ca.sign_server(self.root, self.root_key, csr_for(_key()), SERVER, days=800)
        with self.assertRaises(ValueError):  # leaf must not outlive the root
            other = _key()
            production_ca.sign_server(self.root, other, csr_for(_key()), SERVER)

    def request(self, key):
        return {'client_id': str(uuid4()), 'endpoint_id': str(uuid4()), 'agent_id': str(uuid4()),
                'csr': csr_for(key, windows_framing=True)}

    def test_agents_are_signed_all_or_nothing(self):
        keys = [_key() for _ in range(3)]
        requests = [self.request(k) for k in keys]
        issued = production_ca.sign_agents(self.root, self.root_key, requests, days=365)
        for request, key, entry in zip(requests, keys, issued):
            certificate = x509.load_pem_x509_certificate(entry['certificate'])
            self.assertEqual(certificate.subject.rfc4514_string(), 'CN=berga-agent-' + request['agent_id'])
            self.assertEqual(certificate.issuer, self.root.subject)
            self.assertEqual(entry['fingerprint'], certificate.fingerprint(hashes.SHA256()).hex())
            self.assertEqual(entry['thumbprint'], certificate.fingerprint(hashes.SHA1()).hex())
        bad = [self.request(_key()), dict(self.request(_key()), csr=b'not a csr')]
        with self.assertRaises(ValueError):
            production_ca.sign_agents(self.root, self.root_key, bad)
        duplicate = self.request(_key())
        with self.assertRaises(ValueError):
            production_ca.sign_agents(self.root, self.root_key, [duplicate, dict(duplicate)])

    def test_server_and_agent_complete_a_real_mtls_handshake_and_register(self):
        server_key, agent_key = _key(), _key()
        server_cert = production_ca.sign_server(self.root, self.root_key, csr_for(server_key), SERVER)
        request = self.request(agent_key)
        [entry] = production_ca.sign_agents(self.root, self.root_key, [request])
        files = {name: self.work / name for name in ('ca.pem', 's.pem', 's.key', 'a.pem', 'a.key')}
        files['ca.pem'].write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        files['s.pem'].write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
        files['s.key'].write_bytes(_pem_key(server_key))
        files['a.pem'].write_bytes(entry['certificate'])
        files['a.key'].write_bytes(_pem_key(agent_key))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(files['s.pem'], files['s.key'])
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(files['ca.pem'])
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(files['ca.pem'])
        client.load_cert_chain(files['a.pem'], files['a.key'])
        _, server_side = handshake(server, client, hostname=SERVER)
        presented = x509.load_der_x509_certificate(server_side.getpeercert(binary_form=True))
        self.assertEqual(presented.fingerprint(hashes.SHA256()).hex(), entry['fingerprint'])
        # The server registers the public certificate signed offline.
        repository = SQLiteSnapshotRepository(self.work / 'backend.sqlite3')
        repository.initialize()
        migrate(repository)
        registry = AgentRegistry(repository)
        registry.register(entry['certificate'], request['client_id'], request['endpoint_id'], request['agent_id'])
        self.assertEqual(registry.resolve(entry['fingerprint']).agent_id, request['agent_id'])
        # A different hostname is refused by the agent side.
        with self.assertRaises(ssl.SSLError):
            handshake(server, client, hostname='other.example.test')

    def test_cli_signs_server_and_agents_without_overwriting(self):
        root_dir = self.base / 'root'
        (self.work / 'server.csr').write_bytes(csr_for(_key()))
        out = self.work / 'server.pem'
        with patch('getpass.getpass', return_value=PASSWORD.decode()):
            production_ca.main(['sign-server', '--ca-dir', str(root_dir), '--csr', str(self.work / 'server.csr'),
                                '--server-name', SERVER, '--output', str(out)])
            self.assertTrue(out.exists())
            with self.assertRaises(SystemExit):
                production_ca.main(['sign-server', '--ca-dir', str(root_dir), '--csr',
                                    str(self.work / 'server.csr'), '--server-name', SERVER, '--output', str(out)])
        request = self.request(_key())
        (self.work / 'a.csr').write_bytes(request.pop('csr'))
        (self.work / 'manifest.json').write_text(json.dumps([dict(request, csr_file='a.csr')]))
        with patch('getpass.getpass', return_value=PASSWORD.decode()):
            production_ca.main(['sign-agents', '--ca-dir', str(root_dir), '--manifest',
                                str(self.work / 'manifest.json'), '--output', str(self.work / 'issued')])
        summary = json.loads((self.work / 'issued' / 'enrollment.json').read_text())
        self.assertEqual(summary[0]['agent_id'], request['agent_id'])
        self.assertTrue((self.work / 'issued' / (request['agent_id'] + '.pem')).exists())
        with patch('getpass.getpass', return_value='WRONG-PASSPHRASE-FICTITIOUS'):
            with self.assertRaises(SystemExit):
                production_ca.main(['sign-agents', '--ca-dir', str(root_dir), '--manifest',
                                    str(self.work / 'manifest.json'), '--output', str(self.work / 'issued2')])
        self.assertFalse((self.work / 'issued2').exists())


if __name__ == '__main__':
    unittest.main()
