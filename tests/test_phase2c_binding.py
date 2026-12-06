"""Expectation gate, legacy compatibility and optional in-process ASGI coverage."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from test_phase2c_contract import AGENT, ENDPOINT, OTHER, URL, fixture, receipt
from berga_sentinel.backend.models import AgentPrincipal, UnauthorizedAgent, validate_expected_binding
from berga_sentinel.agent.transport.https import WinHttpSnapshotTransport
from berga_sentinel.agent.transport.winhttp import expectation_headers

CLIENT = '55555555-5555-4555-8555-555555555555'
EXTRAS = all(importlib.util.find_spec(name) is not None for name in ('fastapi', 'httpx', 'cryptography'))


class BindingGateTests(unittest.TestCase):
    def setUp(self):
        self.principal = AgentPrincipal('FICTIONAL', AGENT, CLIENT, ENDPOINT)

    def test_legacy_without_expectations_remains_accepted(self):
        self.assertIsNone(validate_expected_binding([], [], self.principal))
        self.assertEqual(expectation_headers('GET'), '')

    def test_matching_pair_constrains_authenticated_principal(self):
        self.assertIsNone(validate_expected_binding([CLIENT], [ENDPOINT], self.principal))

    def test_mismatch_partial_duplicate_empty_combined_and_invalid_are_rejected(self):
        for clients, endpoints in (([OTHER], [ENDPOINT]), ([CLIENT], [OTHER]),
                ([CLIENT], []), ([], [ENDPOINT]), ([CLIENT, CLIENT], [ENDPOINT]),
                ([CLIENT], [ENDPOINT, ENDPOINT]), ([''], ['']), (['invalid'], [ENDPOINT]),
                ([CLIENT + ', ' + CLIENT], [ENDPOINT]), ([CLIENT], [ENDPOINT + ', ' + ENDPOINT]),
                ([CLIENT + '\r\nX-Berga-Proxy-Token: fake'], [ENDPOINT])):
            with self.subTest(clients=clients, endpoints=endpoints), self.assertRaises(UnauthorizedAgent):
                validate_expected_binding(clients, endpoints, self.principal)

    def test_expectations_never_create_identity(self):
        with self.assertRaises(UnauthorizedAgent):
            validate_expected_binding([CLIENT], [ENDPOINT], None)

    def test_native_expectation_headers_are_paired_canonical_and_post_only(self):
        value = expectation_headers('POST', CLIENT, ENDPOINT)
        self.assertEqual(value, f'X-Berga-Expected-Client: {CLIENT}\r\nX-Berga-Expected-Endpoint: {ENDPOINT}\r\n')
        for method, client, endpoint in (('GET', CLIENT, ENDPOINT), ('POST', CLIENT, None),
                                       ('POST', None, ENDPOINT), ('POST', 'invalid', ENDPOINT)):
            with self.subTest(method=method, client=client), self.assertRaises(ValueError):
                expectation_headers(method, client, endpoint)

    def test_legacy_transport_does_not_add_expectation_arguments(self):
        item = fixture()
        requester = Mock(return_value=(201, json.dumps(receipt(item)).encode()))
        WinHttpSnapshotTransport(URL, 'a' * 40, endpoint_id=ENDPOINT, requester=requester).send(item)
        requester.assert_called_once_with(URL, 'a' * 40, method='POST', body=item.to_json())

    def test_new_transport_supplies_pair_without_changing_ack(self):
        item = fixture()
        requester = Mock(return_value=(201, json.dumps(receipt(item)).encode()))
        WinHttpSnapshotTransport(URL, 'a' * 40, endpoint_id=ENDPOINT,
                                 expected_client_id=CLIENT, requester=requester).send(item)
        self.assertEqual(requester.call_args.kwargs['expected_client_id'], CLIENT)
        self.assertEqual(requester.call_args.kwargs['expected_endpoint_id'], ENDPOINT)

    def test_gateway_forwards_expectations_only_in_post_and_keeps_identity_internal(self):
        text = (ROOT / 'lab/mtls/nginx-phase2b.conf.template').read_text()
        probe, post = text.split('location = /v1/snapshots', 1)
        self.assertNotIn('X-Berga-Expected-', probe)
        self.assertIn('X-Berga-Expected-Client $http_x_berga_expected_client', post)
        self.assertIn('X-Berga-Expected-Endpoint $http_x_berga_expected_endpoint', post)
        self.assertEqual(text.count('proxy_pass_request_headers off;'), 2)
        self.assertIn('X-Berga-Lab-Verify $ssl_client_verify', post)
        self.assertIn('X-Berga-Lab-Cert $ssl_client_escaped_cert', post)
        self.assertNotIn('$http_x_berga_proxy_token', text)

    def test_probe_2a_preserves_original_get_response_and_arguments(self):
        from berga_sentinel.mtls_lab import windows_probe
        response = {'status': 'mtls_lab_ok', 'client': 'client-a'}
        url = 'https://sentinel.lab.test/lab/mtls-probe'
        with patch.object(windows_probe._native, 'request', return_value=(200, json.dumps(response).encode())) as native:
            self.assertEqual(windows_probe.probe(url, 'a' * 40), response)
        native.assert_called_once_with(url, 'a' * 40, _binder=windows_probe._bind)


@unittest.skipUnless(EXTRAS, 'Not executed: FastAPI/HTTPX/cryptography extras unavailable')
class AuthenticatedBindingApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import httpx
        from berga_sentinel.backend.api import create_authenticated_app
        from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
        from berga_sentinel.backend.registry import AgentRegistry
        from berga_sentinel.backend.migrations import migrate
        from berga_sentinel.mtls_lab.pki import generate_lab
        self.temp = tempfile.TemporaryDirectory(prefix='berga-2c2-asgi-')
        self.addCleanup(self.temp.cleanup)
        path = Path(self.temp.name)
        generate_lab(path / 'pki', password=b'FICTITIOUS-ONLY-PASSWORD')
        self.item = fixture()
        self.repo = AuthenticatedSnapshotRepository(path / 'fictitious.sqlite3')
        self.repo.initialize()
        migrate(self.repo)
        AgentRegistry(self.repo).register((path / 'pki/client-a.pem').read_bytes(), CLIENT, ENDPOINT, AGENT)
        self.headers = {'content-type': 'application/json', 'x-berga-proxy-token': 'a' * 64,
                        'x-berga-lab-verify': 'SUCCESS', 'x-berga-lab-cert': quote(
                            (path / 'pki/client-a.pem').read_text(), safe='')}
        app = create_authenticated_app(self.repo.path, 'a' * 64,
                                      json.loads((path / 'pki/allowed-clients.json').read_text()))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=None), base_url='http://fictional')
        self.addAsyncCleanup(self.client.aclose)

    def count(self):
        with self.repo._connection() as db:
            return db.execute('SELECT COUNT(*) FROM authenticated_snapshots').fetchone()[0]

    async def test_mismatch_partial_duplicates_and_invalid_never_reach_storage(self):
        pairs = [('x-berga-expected-client', CLIENT), ('x-berga-expected-endpoint', ENDPOINT)]
        variants = [[('x-berga-expected-client', OTHER), pairs[1]], [pairs[0]],
                    [pairs[1]], pairs + [pairs[0]], pairs + [pairs[1]],
                    [('x-berga-expected-client', ''), pairs[1]]]
        for expectation in variants:
            with self.subTest(expectation=expectation):
                response = await self.client.post('/v1/snapshots', content=self.item.to_json(),
                    headers=list(self.headers.items()) + expectation)
                self.assertEqual(response.status_code, 403)
                self.assertEqual(self.count(), 0)

    async def test_gate_rejects_before_ingestion_or_reading_payload(self):
        from berga_sentinel.backend.ingestion import IngestionService
        # Observe actual ASGI body receipt, not construction of a lazy stream by middleware.
        transport = self.client._transport
        original_app = transport.app
        body_messages = []
        async def observed_app(scope, receive, send):
            async def observed_receive():
                message = await receive()
                if message['type'] == 'http.request':
                    body_messages.append(message)
                return message
            await original_app(scope, observed_receive, send)
        with patch.object(IngestionService, 'ingest', side_effect=AssertionError('No ingestion')) as ingest, \
             patch.object(transport, 'app', observed_app):
            response = await self.client.post('/v1/snapshots', content=b'invalid json',
                headers={**self.headers, 'x-berga-expected-client': OTHER,
                         'x-berga-expected-endpoint': ENDPOINT})
        ingest.assert_not_called()
        self.assertEqual(body_messages, [])
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.count(), 0)
        # Positive control: the spy must see the same application's valid body consumption.
        with patch.object(transport, 'app', observed_app):
            accepted = await self.client.post('/v1/snapshots', content=self.item.to_json(),
                headers={**self.headers, 'x-berga-expected-client': CLIENT,
                         'x-berga-expected-endpoint': ENDPOINT})
        self.assertEqual(accepted.status_code, 201)
        self.assertTrue(body_messages)
        self.assertEqual(self.count(), 1)

    async def test_pair_then_legacy_duplicate_and_probe_remain_compatible(self):
        response = await self.client.post('/v1/snapshots', content=self.item.to_json(), headers={
            **self.headers, 'x-berga-expected-client': CLIENT, 'x-berga-expected-endpoint': ENDPOINT})
        self.assertEqual(response.status_code, 201)
        self.assertEqual((await self.client.post('/v1/snapshots', content=self.item.to_json(),
                                                headers=self.headers)).status_code, 200)
        self.assertEqual(self.count(), 1)
        probe = await self.client.get('/lab/mtls-probe', headers=self.headers)
        self.assertEqual(probe.json(), {'status': 'mtls_lab_ok', 'client': 'client-a'})

    async def test_test_only_unauthenticated_factory_cannot_persist_expectations(self):
        import httpx
        from berga_sentinel.backend.api import create_app
        database = Path(self.temp.name) / 'offline-fictitious.sqlite3'
        app = create_app(database, local_test_only=True)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://fictional') as client:
            response = await client.post('/v1/snapshots', content=self.item.to_json(), headers={
                'content-type': 'application/json', 'x-berga-expected-client': CLIENT,
                'x-berga-expected-endpoint': ENDPOINT})
        self.assertEqual(response.status_code, 403)
        from berga_sentinel.backend.storage import SQLiteSnapshotRepository
        self.assertIsNone(SQLiteSnapshotRepository(database).get(AGENT, self.item.snapshot_id))


if __name__ == '__main__':
    unittest.main()
