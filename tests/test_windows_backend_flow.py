"""Full application flow in memory; simulated proxy assertions are NOT real mTLS."""
import asyncio
from contextlib import ExitStack
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from identity_file_io_guard import identity_dll_gate
from test_agent import FIXTURES
from test_phase2c_contract import AGENT, ENDPOINT, OTHER, URL
from berga_sentinel.agent.collectors.windows import WindowsCollector
from berga_sentinel.agent.delivery import DeliveryConfig, collect_and_send
from berga_sentinel.agent.models import CollectionStatus
from berga_sentinel.agent.policy import CollectionPolicy
from berga_sentinel.agent.transport.https import DeliveryError, WinHttpSnapshotTransport

CLIENT = '55555555-5555-4555-8555-555555555555'
EXTRAS = all(importlib.util.find_spec(n) for n in ('fastapi', 'httpx', 'cryptography'))


@unittest.skipUnless(EXTRAS, 'FastAPI/HTTPX/cryptography required for in-memory flow')
class WindowsBackendFlowTests(unittest.TestCase):
    def setUp(self):
        import httpx
        from berga_sentinel.backend.api import create_authenticated_app
        from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
        from berga_sentinel.backend.migrations import migrate
        from berga_sentinel.backend.registry import AgentRegistry
        from berga_sentinel.mtls_lab.pki import generate_lab

        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='fictional-flow-')))
        generate_lab(self.root / 'pki', password=b'FICTIONAL-TEST-ONLY')
        self.repository = AuthenticatedSnapshotRepository(self.root / 'backend.sqlite3')
        self.repository.initialize()
        migrate(self.repository)
        self.registry = AgentRegistry(self.repository)
        certificate = (self.root / 'pki/client-a.pem').read_bytes()
        self.fingerprint = self.registry.register(certificate, CLIENT, ENDPOINT, AGENT)
        self.headers = {'content-type': 'application/json', 'x-berga-proxy-token': 'a' * 64,
                        'x-berga-lab-verify': 'SUCCESS',
                        'x-berga-lab-cert': quote(certificate.decode('ascii'), safe='')}
        app = create_authenticated_app(self.repository.path, 'a' * 64,
            json.loads((self.root / 'pki/allowed-clients.json').read_text()))
        self.asgi = httpx.ASGITransport(app=app, client=None)
        self.loop = asyncio.new_event_loop()  # Windows internal socketpair precedes guards.
        self.addCleanup(self.loop.close)
        for target in ('socket.create_connection', 'socket.socket.connect',
                       'socket.socket.connect_ex', 'socket.socket.sendto', 'socket.getaddrinfo',
                       'subprocess.Popen'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.stack.enter_context(patch('ctypes.WinDLL', side_effect=identity_dll_gate(self.root / 'identity.txt'), create=True))
        self.stack.enter_context(patch('berga_sentinel.agent.delivery.platform.system', return_value='Windows'))
        identity = self.root / 'identity.txt'
        identity.write_text(AGENT, encoding='ascii')
        self.config = DeliveryConfig(identity, AGENT, CLIENT, ENDPOINT, URL, 'a' * 40,
            CollectionPolicy(frozenset({'identity', 'cpu', 'ram'})), 'FICTIONAL-APPROVAL',
            'FICTIONAL-OPERATOR', 'Offline regression', '2099-01-01T00:00:00+00:00')
        self.collected, self.posts = [], []

    def collectors(self):
        def synthetic(name, config):
            self.collected.append(name)
            return {key: FIXTURES[name][key] for key in self.config.policy.query(name).fields}
        def synthetic_list(name, config):
            self.collected.append(name)
            return FIXTURES[name]
        policy = self.config.policy
        return {name: WindowsCollector(name, synthetic_list if policy.query(name).list_type else synthetic,
                lambda: 'Windows', minimized_identity=name == 'identity' and policy.minimized_identity)
                for name in policy.collectors}

    def request(self, url, thumbprint, *, method, body, expected_client_id, expected_endpoint_id):
        import httpx
        self.assertEqual((url, thumbprint, method), (URL, 'a' * 40, 'POST'))
        async def post():
            async with httpx.AsyncClient(transport=self.asgi, base_url='http://fictional') as client:
                return await client.post('/v1/snapshots', content=body, headers={**self.headers,
                    'x-berga-expected-client': expected_client_id,
                    'x-berga-expected-endpoint': expected_endpoint_id})
        response = self.loop.run_until_complete(post())
        self.posts.append((body, response.status_code, response.content))
        return response.status_code, response.content

    def deliver(self, *, config=None, requester=None, authorized=True):
        return collect_and_send(config or self.config, authorized_collection=authorized,
            authorized_transmission=authorized, collectors=self.collectors(),
            requester=requester or self.request)

    def rows(self):
        with self.repository._connection() as db:
            return [dict(row) for row in db.execute('SELECT * FROM authenticated_snapshots')]

    def sender(self, requester=None):
        return WinHttpSnapshotTransport(URL, 'a' * 40, endpoint_id=ENDPOINT,
            expected_client_id=CLIENT, requester=requester or self.request)

    def test_authorized_collection_api_commit_ack_and_reopen(self):
        from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
        from berga_sentinel.backend.ingestion import prepare_snapshot
        item = self.deliver()
        self.assertEqual(set(self.collected), {'identity', 'cpu', 'ram'})
        self.assertEqual(len(self.collected), 3)
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(self.posts[0][1], 201)
        self.assertIsNone(item.identity.hostname.value)
        self.assertEqual(item.identity.hostname.status, CollectionStatus.UNKNOWN)
        self.assertEqual(item.software, ())
        self.assertEqual(item.inventory.interfaces, ())
        self.assertEqual(item.inventory.disks, ())
        row, = self.rows()
        prepared = prepare_snapshot(item.to_json())
        self.assertEqual(row['content'], prepared.content)
        self.assertEqual(row['digest'], prepared.digest)
        self.assertEqual((row['agent_id'], row['client_id'], row['endpoint_id']), (AGENT, CLIENT, ENDPOINT))
        self.assertEqual((row['authenticated'], row['state']), (1, 'pending'))
        self.repository = AuthenticatedSnapshotRepository(self.repository.path)
        self.assertEqual(self.rows(), [row])
        self.assertEqual(self.config.identity_file.read_text(), AGENT)

    def test_full_profile_reaches_dashboard_inventory_without_null_values(self):
        """Agent groups -> authenticated ingestion -> projection -> dashboard inventory API."""
        from datetime import datetime
        from uuid import uuid4
        from berga_sentinel.agent.policy import ALLOWED_GROUPS
        from berga_sentinel.backend.dashboard_queries import DashboardReader
        from berga_sentinel.backend.dashboard_storage import DashboardRepository
        from berga_sentinel.backend.models import AgentPrincipal
        from berga_sentinel.backend.operator_storage import (OperatorRegistry, PERMISSIONS,
            initialize_operators, resolve_operator)
        from berga_sentinel.backend.processing import SnapshotProcessor
        from berga_sentinel.backend.processing_storage import initialize_processing
        self.config = replace(self.config, policy=CollectionPolicy(ALLOWED_GROUPS))
        item = self.deliver()
        self.assertEqual(self.posts[0][1], 201)
        initialize_processing(self.repository)
        SnapshotProcessor(self.repository).process(
            AgentPrincipal(self.fingerprint, AGENT, CLIENT, ENDPOINT), item.snapshot_id)
        initialize_operators(self.repository)
        operator = str(uuid4())
        OperatorRegistry(self.repository).register(operator, 'https://idp.example.test', 'fixture-operator')
        OperatorRegistry(self.repository).grant(operator, CLIENT, PERMISSIONS)
        with self.repository._connection() as db:
            context = resolve_operator(db, 'https://idp.example.test', 'fixture-operator')
        reader = DashboardReader(DashboardRepository(self.repository.path), cursor_secret=b'\x22' * 32)
        page = reader.inventory(context, CLIENT, ENDPOINT, limit=50,
                                reference_time=datetime.fromisoformat(item.completed_at))
        fields = {row['field']: row for row in page['items']}
        for path in ('identity.hostname', 'identity.uptime_seconds', 'identity.windows_edition',
                     'identity.architecture', 'inventory.cpu', 'inventory.ram_total_bytes',
                     'inventory.disks_status', 'inventory.disks[0].free_bytes',
                     'inventory.interfaces_status', 'inventory.interfaces[0].description'):
            self.assertEqual(fields[path]['status'], 'ok', path)
            self.assertIsNotNone(fields[path]['value'], path)
        self.assertEqual(fields['identity.hostname']['value'], FIXTURES['identity']['hostname'])
        self.assertEqual(fields['inventory.disks_status']['value'], 1)
        self.assertEqual([row['field'] for row in page['items'] if row['value'] is None], [])
        # Software is outside every policy; a scope choice is not a partial collection.
        self.assertEqual(page['metadata']['collection_state'], 'complete')

    def test_same_payload_replay_is_idempotent_without_recollection(self):
        item = self.deliver()
        original = self.rows()
        self.sender().send(item)
        self.assertEqual([post[1] for post in self.posts], [201, 200])
        self.assertEqual(self.posts[0][0], self.posts[1][0])
        self.assertEqual(self.rows(), original)
        self.assertEqual(len(self.collected), 3)

    def test_revoked_credential_cannot_persist(self):
        self.registry.disable(agent_id=AGENT)
        with self.assertRaises(DeliveryError):
            self.deliver()
        self.assertEqual(self.posts[0][1], 403)
        self.assertEqual(self.rows(), [])

    def test_wrong_customer_binding_cannot_persist(self):
        with self.assertRaises(DeliveryError):
            self.deliver(config=replace(self.config, client_id=OTHER))
        self.assertEqual(self.posts[0][1], 403)
        self.assertEqual(self.rows(), [])

    def test_tcp_caller_cannot_impersonate_proxy(self):
        self.asgi.client = ('127.0.0.1', 12345)  # ASGI scope only, no socket.
        with self.assertRaises(DeliveryError):
            self.deliver()
        self.assertEqual(self.posts[0][1], 403)
        self.assertEqual(self.rows(), [])

    def test_missing_authorization_prevents_collection_and_post(self):
        with self.assertRaises(ValueError):
            self.deliver(authorized=False)
        self.assertEqual((self.collected, self.posts, self.rows()), ([], [], []))

    def test_timeout_after_commit_is_unconfirmed_and_replay_uses_same_snapshot(self):
        from berga_sentinel.agent.models import AgentSnapshot
        def lose_ack(*args, **kwargs):
            self.request(*args, **kwargs)
            raise TimeoutError('FICTIONAL-PRIVATE-DETAIL')
        with self.assertRaises(DeliveryError) as error:
            self.deliver(requester=lose_ack)
        self.assertNotIn('PRIVATE', str(error.exception))
        self.assertTrue(error.exception.retryable)
        self.assertEqual(len(self.posts), 1)
        original = self.rows()
        self.sender().send(AgentSnapshot.from_json(self.posts[0][0]))
        self.assertEqual(self.posts[1][1], 200)
        self.assertEqual(self.rows(), original)
        self.assertEqual(len(self.collected), 3)

    def test_ack_tampering_never_confirms_committed_payload(self):
        def wrong_ack(*args, **kwargs):
            status, content = self.request(*args, **kwargs)
            receipt = json.loads(content)
            receipt['endpoint_id'] = OTHER
            return status, json.dumps(receipt).encode()
        with self.assertRaises(DeliveryError):
            self.deliver(requester=wrong_ack)
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(len(self.rows()), 1)

    def test_invalid_schema_is_rejected_by_backend_without_write(self):
        def invalid_body(*args, **kwargs):
            raw = json.loads(kwargs['body'])
            raw['schema_version'] = '99.0'
            return self.request(*args, **{**kwargs, 'body': json.dumps(raw).encode()})
        with self.assertRaises(DeliveryError):
            self.deliver(requester=invalid_body)
        self.assertEqual(self.posts[0][1], 422)
        self.assertEqual(self.rows(), [])


if __name__ == '__main__':
    unittest.main()
