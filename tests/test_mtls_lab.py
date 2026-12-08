"""Disposable certificate tests; TLS handshakes in memory, never real network probes."""
from datetime import datetime, timedelta, timezone
import base64
import codecs
import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from urllib.parse import quote
from unittest.mock import patch

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from berga_sentinel.mtls_lab.api import create_lab_app
from berga_sentinel.mtls_lab.deployment import render_nginx
from berga_sentinel.mtls_lab.pki import generate_lab, issue_certificate, normalize_csr, sign_windows_request
from berga_sentinel.mtls_lab.windows_probe import ProbeError, probe, validate_target

PASSWORD = b'FICTITIOUS-LAB-PASSWORD-ONLY'


def handshake(server_context, client_context, hostname='sentinel.lab.test'):
    server_in, server_out, client_in, client_out = [ssl.MemoryBIO() for _ in range(4)]
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    client = client_context.wrap_bio(client_in, client_out, server_hostname=hostname)
    done = [False, False]
    for _ in range(30):
        for index, peer in enumerate((client, server)):
            if not done[index]:
                try:
                    peer.do_handshake()
                    done[index] = True
                except ssl.SSLWantReadError:
                    pass
        if client_out.pending:
            server_in.write(client_out.read())
        if server_out.pending:
            client_in.write(server_out.read())
        if all(done):
            return client, server
    raise AssertionError('Handshake did not finish')


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'pki'
        self.ca, self.key = generate_lab(self.path, password=PASSWORD)

    def contexts(self, client='client-a', trust=True):
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.minimum_version = ssl.TLSVersion.TLSv1_2
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_cert_chain(self.path / 'server.pem', self.path / 'server.key.pem')
        server.load_verify_locations(self.path / 'ca.pem')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.keylog_filename = None
        if trust:
            context.load_verify_locations(self.path / 'ca.pem')
        if client:
            context.load_cert_chain(self.path / f'{client}.pem', self.path / f'{client}.key.pem')
        return server, context

    def test_two_valid_individual_certificates(self):
        fingerprints = set()
        for alias in ('client-a', 'client-b'):
            client, server = handshake(*self.contexts(alias))
            self.assertIn(client.version(), ('TLSv1.2', 'TLSv1.3'))
            certificate = x509.load_der_x509_certificate(server.getpeercert(binary_form=True))
            fingerprints.add(certificate.fingerprint(hashes.SHA256()))
        self.assertEqual(len(fingerprints), 2)

    def test_missing_client_certificate_rejected(self):
        with self.assertRaises(ssl.SSLError):
            handshake(*self.contexts(None))

    def test_wrong_hostname_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(*self.contexts(), hostname='wrong.lab.test')

    def test_untrusted_server_ca_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(*self.contexts(trust=False))

    def test_client_from_another_ca_rejected(self):
        rogue = self.path.parent / 'rogue'
        generate_lab(rogue, password=PASSWORD)
        server, client = self.contexts()
        client.load_cert_chain(rogue / 'client-a.pem', rogue / 'client-a.key.pem')
        with self.assertRaises(ssl.SSLError):
            handshake(server, client)

    def test_wrong_eku_client_rejected(self):
        with self.assertRaises(ssl.SSLError):
            handshake(*self.contexts('server'))

    def test_expired_client_rejected(self):
        certificate = x509.load_pem_x509_certificate((self.path / 'client-a.pem').read_bytes())
        tick = datetime.now(timezone.utc)
        expired = (x509.CertificateBuilder().subject_name(certificate.subject).issuer_name(self.ca.subject)
            .public_key(certificate.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(tick - timedelta(days=3)).not_valid_after(tick - timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .sign(self.key, hashes.SHA256()))
        (self.path / 'client-a.pem').write_bytes(expired.public_bytes(serialization.Encoding.PEM))
        with self.assertRaises(ssl.SSLError):
            handshake(*self.contexts())

    def test_csr_signing_preserves_public_key_and_ignores_requested_identity(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = x509.CertificateSigningRequestBuilder().subject_name(self.ca.subject).sign(key, hashes.SHA256())
        request = self.path / 'fictitious.csr'
        request.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
        output = self.path / 'windows-client.pem'
        fingerprint = sign_windows_request(self.path, request, 'client-a', PASSWORD, output)
        issued = x509.load_pem_x509_certificate(output.read_bytes())
        self.assertEqual(issued.public_key().public_numbers(), key.public_key().public_numbers())
        self.assertFalse(issued.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(fingerprint, issued.fingerprint(hashes.SHA256()).hex())
        self.assertNotEqual(issued.subject, self.ca.subject)

    def windows_variants(self, csr):
        """Framings produced by Windows CSR tooling for the same request."""
        der = csr.public_bytes(serialization.Encoding.DER)
        lines = base64.encodebytes(der).decode().replace('\n', '\r\n')
        helper = ('-----BEGIN CERTIFICATE REQUEST-----\r\n' + lines
                  + '\r\n-----END CERTIFICATE REQUEST-----\r\n')
        certreq = ('-----BEGIN NEW CERTIFICATE REQUEST-----\r\n' + lines
                   + '-----END NEW CERTIFICATE REQUEST-----\r\n')
        return {
            'historical helper (blank line before END)': helper.encode('ascii'),
            'utf-8 BOM': helper.encode('utf-8-sig'),
            'utf-16 LE (PowerShell 5 redirection)': helper.encode('utf-16'),
            'utf-16 BE': codecs.BOM_UTF16_BE + helper.encode('utf-16-be'),
            'certreq NEW label': certreq.encode('ascii'),
            'leading text and LF only': ('Request:\n' + helper.replace('\r\n', '\n')).encode(),
            'DER': der,
        }

    def test_windows_csr_framings_are_normalized_and_signed(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = x509.CertificateSigningRequestBuilder().subject_name(self.ca.subject).sign(key, hashes.SHA256())
        der = csr.public_bytes(serialization.Encoding.DER)
        for index, (label, content) in enumerate(self.windows_variants(csr).items()):
            with self.subTest(label):
                self.assertEqual(normalize_csr(content), der)
                request = self.path / f'variant-{index}.csr'
                request.write_bytes(content)
                output = self.path / f'variant-{index}.pem'
                sign_windows_request(self.path, request, 'client-a', PASSWORD, output)
                issued = x509.load_pem_x509_certificate(output.read_bytes())
                self.assertEqual(issued.public_key().public_numbers(), key.public_key().public_numbers())

    def test_malformed_csr_framings_are_rejected(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = x509.CertificateSigningRequestBuilder().subject_name(self.ca.subject).sign(
            key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
        body = pem.split(b'\n')[1]
        cases = {
            'empty': b'',
            'too large': b'0' * 16385,
            'no armor': body,
            'two requests': pem + pem,
            'mismatched END label': pem.replace(b'END CERTIFICATE REQUEST', b'END NEW CERTIFICATE REQUEST'),
            'mismatched BEGIN label': pem.replace(b'BEGIN CERTIFICATE REQUEST', b'BEGIN NEW CERTIFICATE REQUEST'),
            'invalid base64': pem.replace(body, body[:-4] + b'!!!!'),
            'certificate armor': (self.path / 'ca.pem').read_bytes(),
            'not utf-8': b'\xff' + pem,
        }
        for label, content in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                normalize_csr(content)

    def test_windows_helper_trims_base64_before_armoring(self):
        script = (Path(__file__).resolve().parents[1] / 'lab/mtls/Create-ClientRequest.ps1').read_text()
        trim = script.index('$base64 = $base64.Trim()')
        self.assertLess(trim, script.index('$pem = "-----BEGIN CERTIFICATE REQUEST-----'))

    def test_generation_refuses_existing_directory_and_public_ip(self):
        with self.assertRaises(FileExistsError):
            generate_lab(self.path, password=PASSWORD)
        with self.assertRaises(ValueError):
            generate_lab(self.path.parent / 'bad', password=PASSWORD, server_ip='8.8.8.8')


class ProbeApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'pki'
        self.ca, self.key = generate_lab(self.path, password=PASSWORD)
        self.allowed = json.loads((self.path / 'allowed-clients.json').read_text())
        self.app = create_lab_app(self.allowed)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='https://lab.test')
        self.addAsyncCleanup(self.client.aclose)

    def headers(self, alias):
        return {'x-berga-lab-verify': 'SUCCESS',
                'x-berga-lab-cert': quote((self.path / f'{alias}.pem').read_text(), safe='')}

    async def test_fictitious_a_and_b_have_separate_authorization(self):
        for alias in ('client-a', 'client-b'):
            response = await self.client.get('/lab/mtls-probe', headers=self.headers(alias))
            self.assertEqual(response.json(), {'status': 'mtls_lab_ok', 'client': alias})

    async def test_missing_invalid_or_oversized_certificate_rejected(self):
        for headers in ({}, {'x-berga-lab-verify': 'FAILED'},
                        {'x-berga-lab-verify': 'SUCCESS', 'x-berga-lab-cert': 'malformed'},
                        {'x-berga-lab-verify': 'SUCCESS', 'x-berga-lab-cert': 'x' * 16385}):
            response = await self.client.get('/lab/mtls-probe', headers=headers)
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json(), {'detail': 'Client not authorized'})

    async def test_valid_ca_signed_but_not_allowlisted_is_rejected(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        unregistered = issue_certificate(self.ca, self.key, key.public_key(), 'fictitious-unauthorized')
        headers = {'x-berga-lab-verify': 'SUCCESS', 'x-berga-lab-cert': quote(
            unregistered.public_bytes(serialization.Encoding.PEM).decode(), safe='')}
        self.assertEqual((await self.client.get('/lab/mtls-probe', headers=headers)).status_code, 403)

    async def test_no_ingestion_or_desktop_routes(self):
        for route in ('/v1/snapshots', '/docs', '/openapi.json'):
            self.assertEqual((await self.client.post(route)).status_code, 404)
        self.assertEqual((await self.client.post('/lab/mtls-probe')).status_code, 405)


class DeploymentTests(unittest.TestCase):
    def native_probe(self, export_policy=0, fail_send=False):
        options, closed, freed = [], [], []
        body = b'{"status":"mtls_lab_ok","client":"client-a"}'
        reads = [body, b'']
        def acquire(cert, flags, reserved, key, spec, caller_free):
            key._obj.value = 99
            spec._obj.value = 0xFFFFFFFF
            caller_free._obj.value = True
            return True
        def property_read(key, name, output, size, actual, flags):
            output._obj.value = export_policy
            actual._obj.value = size
            return 0
        def set_option(handle, number, data, size):
            options.append((handle, number, size))
            return True
        def query(handle, flags, name, status, size, index):
            status._obj.value = 200
            return True
        def read(handle, buffer, size, count):
            value = reads.pop(0)
            buffer.value = value
            count._obj.value = len(value)
            return True
        functions = {
            'CertOpenStore': lambda *args: 1,
            'CertFindCertificateInStore': lambda *args: 2,
            'CertCloseStore': lambda *args: freed.append('store') or True,
            'CertFreeCertificateContext': lambda *args: freed.append('certificate') or True,
            'CryptAcquireCertificatePrivateKey': acquire,
            'NCryptGetProperty': property_read,
            'NCryptFreeObject': lambda *args: freed.append('key') or 0,
            'WinHttpOpen': lambda *args: 3,
            'WinHttpConnect': lambda *args: 4,
            'WinHttpOpenRequest': lambda *args: 5,
            'WinHttpSetOption': set_option,
            'WinHttpSetTimeouts': lambda *args: True,
            'WinHttpSendRequest': lambda *args: not fail_send,
            'WinHttpReceiveResponse': lambda *args: True,
            'WinHttpQueryHeaders': query,
            'WinHttpReadData': read,
            'WinHttpCloseHandle': lambda handle: closed.append(handle) or True,
        }
        with patch('berga_sentinel.mtls_lab.windows_probe.platform.system', return_value='Windows'), \
             patch('berga_sentinel.mtls_lab.windows_probe.ctypes.WinDLL', create=True), \
             patch('berga_sentinel.mtls_lab.windows_probe.ctypes.get_last_error', return_value=12175, create=True), \
             patch('berga_sentinel.mtls_lab.windows_probe._bind', side_effect=lambda dll, name, args, result: functions[name]):
            try:
                result = probe('https://sentinel.lab.test/lab/mtls-probe', 'a' * 40)
            except ProbeError:
                result = None
        return result, options, closed, freed

    def test_native_wrapper_sets_certificate_and_closes_all_handles(self):
        result, options, closed, freed = self.native_probe()
        self.assertEqual(result, {'status': 'mtls_lab_ok', 'client': 'client-a'})
        self.assertEqual([number for _, number, _ in options], [84, 63, 47])
        self.assertEqual(closed, [5, 4, 3])
        self.assertEqual(freed, ['key', 'certificate', 'store'])

    def test_native_wrapper_refuses_exportable_key_before_network(self):
        result, options, closed, freed = self.native_probe(export_policy=1)
        self.assertIsNone(result)
        self.assertEqual(options, [])
        self.assertEqual(closed, [])
        self.assertEqual(freed, ['key', 'certificate', 'store'])

    def test_native_tls_failure_has_no_fallback_and_frees_handles(self):
        result, options, closed, freed = self.native_probe(fail_send=True)
        self.assertIsNone(result)
        self.assertEqual([number for _, number, _ in options], [84, 63, 47])
        self.assertEqual(closed, [5, 4, 3])
        self.assertEqual(freed, ['key', 'certificate', 'store'])

    def test_rendered_nginx_has_mtls_unix_socket_and_private_bind(self):
        root = Path(__file__).resolve().parents[1]
        template = (root / 'lab/mtls/nginx.conf.template').read_text()
        rendered = render_nginx(template, '192.168.56.10', '192.168.56.0/24', 'sentinel.lab.test')
        for directive in ('ssl_verify_client on;', 'listen 192.168.56.10:443',
                          'proxy_pass_request_headers off;', '$ssl_client_escaped_cert',
                          '/run/berga-mtls-lab/api.sock', 'deny all;'):
            self.assertIn(directive, rendered)
        self.assertNotIn('__SERVER', rendered)
        self.assertNotIn('0.0.0.0', rendered)
        self.assertNotIn('backend.api', (root / 'lab/mtls/berga-mtls-lab.service').read_text())

    def test_renderer_rejects_public_address_and_config_injection(self):
        for address, subnet, name in (('8.8.8.8', '8.8.8.0/24', 'sentinel.lab.test'),
                                     ('192.168.56.10', '192.168.57.0/24', 'sentinel.lab.test'),
                                     ('192.168.56.10', '192.168.56.0/24', 'x; return 200;')):
            with self.assertRaises(ValueError):
                render_nginx('template', address, subnet, name)

    def test_windows_probe_rejects_unsafe_targets_before_native_or_network_calls(self):
        for url in ('http://sentinel.lab.test/lab/mtls-probe',
                    'https://sentinel.lab.test/v1/snapshots',
                    'https://user:pass@sentinel.lab.test/lab/mtls-probe',
                    'https://sentinel.lab.test:8443/lab/mtls-probe'):
            with self.assertRaises(ValueError):
                validate_target(url, 'a' * 40)

    def test_non_windows_probe_fails_closed(self):
        with patch('berga_sentinel.mtls_lab.windows_probe.platform.system', return_value='Linux'):
            with self.assertRaises(ProbeError):
                probe('https://sentinel.lab.test/lab/mtls-probe', 'a' * 40)
