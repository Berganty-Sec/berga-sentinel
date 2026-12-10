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
        self.assertIsNone(recorded['permitted_dns'])  # unconstrained unless --permit-dns is given
        with self.assertRaises(x509.ExtensionNotFound):
            self.root.extensions.get_extension_for_class(x509.NameConstraints)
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


    def write_request(self, folder, request, **extra):
        name = request['agent_id']
        (folder / (name + '.csr')).write_bytes(request['csr'])
        entry = {k: request[k] for k in ('client_id', 'endpoint_id', 'agent_id')} | {'csr_file': name + '.csr'}
        (folder / (name + '.json')).write_text(json.dumps(entry | extra), encoding='utf-8')

    def test_requests_dir_from_the_agent_package_is_signed_moved_and_registered(self):
        from berga_sentinel.backend import registry as registry_module
        root_dir = self.base / 'root'
        inbox = self.work / 'pedidos'
        inbox.mkdir()
        requests = [self.request(_key()) for _ in range(2)]
        for request in requests:
            self.write_request(inbox, request, hostname='PC-FICTICIO')
        with patch('getpass.getpass', return_value=PASSWORD.decode()):
            production_ca.main(['sign-agents', '--ca-dir', str(root_dir), '--requests-dir', str(inbox),
                                '--output', str(self.work / 'assinados')])
        out = self.work / 'assinados'
        self.assertEqual(sorted(p.name for p in out.iterdir()),
                         sorted(['ca.pem', 'enrollment.json'] + [r['agent_id'] + '.pem' for r in requests]))
        self.assertEqual((out / 'ca.pem').read_bytes(), self.root.public_bytes(serialization.Encoding.PEM))
        self.assertEqual(list(inbox.glob('*.json')), [])  # moved, so the next batch does not sign them again
        self.assertEqual(len(list((inbox / 'processados').iterdir())), 4)
        with patch('getpass.getpass', return_value=PASSWORD.decode()), self.assertRaises(SystemExit):
            production_ca.main(['sign-agents', '--ca-dir', str(root_dir), '--requests-dir', str(inbox),
                                '--output', str(self.work / 'vazio')])  # nothing pending
        repository = SQLiteSnapshotRepository(self.work / 'backend.sqlite3')
        repository.initialize()
        migrate(repository)
        argv = ['registry', '--database', str(repository.path), 'register-signed', '--signed-dir', str(out)]
        with patch.object(sys, 'argv', argv), patch('builtins.print') as printed:
            registry_module.main()
        self.assertIn('"preview"', printed.call_args_list[0].args[0])
        self.assertEqual(registry_module.list_registry(repository), [])
        for _ in range(2):  # a second run changes nothing
            with patch.object(sys, 'argv', argv[:3] + ['--apply'] + argv[3:]), \
                    patch('builtins.input', return_value='APPLY REGISTRY'), patch('builtins.print'):
                registry_module.main()
        listed = {a['agent_id']: a for a in registry_module.list_registry(repository)}
        self.assertEqual(set(listed), {r['agent_id'] for r in requests})
        for request in requests:
            self.assertEqual(listed[request['agent_id']]['client_id'], request['client_id'])
            self.assertEqual(len(listed[request['agent_id']]['credentials']), 1)

    def test_requests_dir_refuses_malformed_requests(self):
        cases = [
            lambda d, r: self.write_request(d, r, extra='x'),
            lambda d, r: self.write_request(d, dict(r, agent_id=r['agent_id'].upper())),
            lambda d, r: (self.write_request(d, r), (d / (r['agent_id'] + '.json')).rename(d / 'outro.json')),
            lambda d, r: self.write_request(d, dict(r, client_id='nao-e-uuid')),
        ]
        for index, case in enumerate(cases):
            folder = self.work / f'caso-{index}'
            folder.mkdir()
            case(folder, self.request(_key()))
            with self.assertRaises(ValueError):
                production_ca.load_requests_dir(folder)

    def test_register_signed_refuses_a_swapped_certificate(self):
        from berga_sentinel.backend import registry as registry_module
        issued = production_ca.sign_agents(self.root, self.root_key, [self.request(_key()), self.request(_key())])
        folder = self.work / 'trocado'
        folder.mkdir()
        (folder / (issued[0]['agent_id'] + '.pem')).write_bytes(issued[1]['certificate'])
        (folder / 'enrollment.json').write_text(json.dumps([{k: v for k, v in issued[0].items() if k != 'certificate'}]))
        with self.assertRaises(ValueError):
            registry_module.load_signed_dir(folder)


class NameConstrainedRootTests(unittest.TestCase):
    """Optional NameConstraints: a stolen root key cannot impersonate other sites."""
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='berga-prodca-nc-fictional-')
        cls.base = Path(cls.temporary.name)
        cls.authority = production_ca.new_root(cls.base / 'root', PASSWORD, permitted_dns=['example.test'])
        cls.root, cls.root_key = production_ca.load_root(cls.base / 'root', PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_root_carries_critical_dns_constraint(self):
        extension = self.root.extensions.get_extension_for_class(x509.NameConstraints)
        self.assertTrue(extension.critical)
        self.assertEqual(extension.value.permitted_subtrees, [x509.DNSName('example.test')])
        self.assertIsNone(extension.value.excluded_subtrees)
        self.assertEqual(self.authority['permitted_dns'], ['example.test'])

    def test_root_refuses_invalid_constraints(self):
        for bad in ([], ['Example.test'], ['a..test'], ['x.test', 'x.test'], ['-bad.test']):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                production_ca.new_root(self.base / ('bad-' + str(uuid4())), PASSWORD, permitted_dns=bad)

    def test_sign_server_refuses_names_outside_the_constraint(self):
        for name in ('example.com', 'notexample.test', 'example.test.evil.com'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                production_ca.sign_server(self.root, self.root_key, csr_for(_key()), ['sentinel.example.test', name])

    def _files(self, work, server_cert, server_key, agent_entry, agent_key):
        files = {name: work / name for name in ('ca.pem', 's.pem', 's.key', 'a.pem', 'a.key')}
        files['ca.pem'].write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        files['s.pem'].write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
        files['s.key'].write_bytes(_pem_key(server_key))
        files['a.pem'].write_bytes(agent_entry['certificate'])
        files['a.key'].write_bytes(_pem_key(agent_key))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(files['s.pem'], files['s.key'])
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(files['ca.pem'])
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(files['ca.pem'])
        client.load_cert_chain(files['a.pem'], files['a.key'])
        return server, client

    def test_constrained_root_still_completes_agent_mtls(self):
        # Agent certificates carry only CN=berga-agent-<uuid> (no dot, no SAN), which
        # OpenSSL does not treat as a DNS name, so mTLS keeps working under the constraint.
        server_key, agent_key = _key(), _key()
        server_cert = production_ca.sign_server(self.root, self.root_key, csr_for(server_key),
                                                ['agentes.sentinel.example.test', 'painel.sentinel.example.test'])
        request = {'client_id': str(uuid4()), 'endpoint_id': str(uuid4()), 'agent_id': str(uuid4()),
                   'csr': csr_for(agent_key, windows_framing=True)}
        [entry] = production_ca.sign_agents(self.root, self.root_key, [request])
        with tempfile.TemporaryDirectory(dir=self.base) as work:
            server, client = self._files(Path(work), server_cert, server_key, entry, agent_key)
            _, server_side = handshake(server, client, hostname='painel.sentinel.example.test')
            presented = x509.load_der_x509_certificate(server_side.getpeercert(binary_form=True))
            self.assertEqual(presented.fingerprint(hashes.SHA256()).hex(), entry['fingerprint'])

    def test_certificate_forged_outside_the_constraint_is_rejected_by_tls(self):
        # Simulates a thief holding the root key and bypassing sign_server's check.
        server_key, agent_key = _key(), _key()
        tick = production_ca.datetime.now(production_ca.timezone.utc)
        forged = (x509.CertificateBuilder()
                  .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'bank.example.com')]))
                  .issuer_name(self.root.subject).public_key(server_key.public_key())
                  .serial_number(x509.random_serial_number())
                  .not_valid_before(tick - timedelta(minutes=5)).not_valid_after(tick + timedelta(days=30))
                  .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                  .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                  .add_extension(x509.SubjectAlternativeName([x509.DNSName('bank.example.com')]), critical=False)
                  .sign(self.root_key, hashes.SHA256()))
        request = {'client_id': str(uuid4()), 'endpoint_id': str(uuid4()), 'agent_id': str(uuid4()),
                   'csr': csr_for(agent_key, windows_framing=True)}
        [entry] = production_ca.sign_agents(self.root, self.root_key, [request])
        with tempfile.TemporaryDirectory(dir=self.base) as work:
            server, client = self._files(Path(work), forged, server_key, entry, agent_key)
            with self.assertRaises(ssl.SSLError) as caught:
                handshake(server, client, hostname='bank.example.com')
            self.assertIn('permitted subtree violation', str(caught.exception))

    def test_cli_new_root_accepts_permit_dns(self):
        target = self.base / ('cli-' + str(uuid4()))
        with patch.object(production_ca, '_new_passphrase', return_value=PASSWORD), \
                patch('builtins.print'):
            production_ca.main(['new-root', '--output', str(target), '--permit-dns', 'example.test'])
        root = x509.load_pem_x509_certificate((target / 'ca.pem').read_bytes())
        self.assertEqual(production_ca._permitted_dns(root), ['example.test'])


if __name__ == '__main__':
    unittest.main()
