"""Network auditor scans reach the server (network_scan.v1); fictitious data, temp SQLite, in-process ASGI."""
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote
from uuid import uuid4

import httpx

import test_backend_dashboard as dashboard_fixtures
from berga_sentinel.agent import runner as agent_runner
from berga_sentinel.agent.delivery import DeliveryConfig, network_scan_url, send_network_scan
from berga_sentinel.agent.models import (MAX_NETWORK_SCAN_BYTES, canonical_network_scan, network_scan_from_audit,
                                         validate_network_scan)
from berga_sentinel.agent.policy import CollectionPolicy
from berga_sentinel.agent.transport.https import DeliveryError
from berga_sentinel.agent.transport.winhttp import validate_target
from berga_sentinel.backend import admin, authenticated_storage
from berga_sentinel.backend.api import _application, create_app, create_authenticated_app
from berga_sentinel.backend.authenticated_storage import (AuthenticatedSnapshotRepository, initialize_network,
                                                          require_network_schema)
from berga_sentinel.backend.gateway_api import ROUTE
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.models import AgentPrincipal, UnauthorizedAgent
from berga_sentinel.config import load_config
from berga_sentinel.models import AuditResult, Device
from berga_sentinel.pipeline import upload_scan


def audit(**changes):
    """An AuditResult as the desktop auditor writes it to auditoria-completa.json (fictitious)."""
    devices = [
        Device(ip='192.168.0.1', hostname='roteador.lan', mac_address='AA-BB-CC-00-00-01', mac_vendor='Fabricante X',
               device_type='Equipamento de rede provável', discovered_by=['ARP', 'TCP'], open_ports=[443, 80],
               role='Gateway', operating_system='Possível equipamento de rede/Unix'),
        Device(ip='192.168.0.10', hostname='Não identificado', mac_address='aa:bb:cc:00:00:0a',
               mac_vendor='MAC inválido ou não identificado', discovered_by=['LOCAL HOST'], is_local=True,
               role='LOCAL HOST', device_type='Não classificado'),
        Device(ip='192.168.0.23', mac_address='aabbcc000017', mac_vendor='Celulares Y', discovered_by=['ARP cache'],
               is_active=False, operating_system='Não identificado'),
    ]
    result = AuditResult(scope='192.168.0.0/24', audit_id='0123456789ab', started_at='2026-12-09T20:00:00+00:00',
                         completed_at='2026-12-09T20:01:30+00:00', devices=devices, addresses_scanned=254,
                         local_ipv4='192.168.0.10', gateway='192.168.0.1')
    data = json.loads(json.dumps(asdict(result)))
    data.update(changes)
    return data


AGENT = '11111111-1111-4111-8111-111111111111'


class ContractTests(unittest.TestCase):
    def test_audit_maps_to_minimal_canonical_scan(self):
        scan, content = network_scan_from_audit(audit(), AGENT, 'network_scan.v1')
        self.assertEqual(scan['scope'], '192.168.0.0/24')
        self.assertEqual([d['ip'] for d in scan['devices']], ['192.168.0.1', '192.168.0.10', '192.168.0.23'])
        router, auditor, phone = scan['devices']
        self.assertEqual(router, {'ip': '192.168.0.1', 'mac': 'aa:bb:cc:00:00:01', 'vendor': 'Fabricante X',
                                  'hostname': 'roteador.lan', 'os_hint': 'Possível equipamento de rede/Unix',
                                  'device_type': 'Equipamento de rede provável', 'open_ports': [80, 443],
                                  'discovered_by': ['ARP', 'TCP'], 'role': 'gateway', 'active': True})
        # Placeholder texts of the auditor are not sent as values.
        self.assertEqual((auditor['hostname'], auditor['vendor'], auditor['device_type'], auditor['role']),
                         (None, None, None, 'auditor'))
        self.assertEqual((phone['mac'], phone['os_hint'], phone['active'], phone['discovered_by']),
                         ('aa:bb:cc:00:00:17', None, False, ['ARP cache']))
        self.assertEqual(json.loads(content), scan)
        # Same audit, same installation: same scan id, so a resend is idempotent.
        self.assertEqual(network_scan_from_audit(audit(), AGENT)[0]['scan_id'], scan['scan_id'])
        self.assertEqual(network_scan_from_audit(audit(), AGENT, 'network_scan.v1')[0]['scan_id'], scan['scan_id'])
        self.assertNotEqual(network_scan_from_audit(audit(audit_id='ba9876543210'), AGENT)[0]['scan_id'], scan['scan_id'])

    def test_gateway_or_local_address_outside_scope_is_dropped(self):
        scan, _ = network_scan_from_audit(audit(gateway='10.0.0.1'), AGENT)
        self.assertIsNone(scan['gateway'])
        self.assertEqual(scan['devices'][0]['role'], 'host')

    def test_invalid_audits_are_refused(self):
        for changes in ({'scope': '8.8.8.0/24'}, {'scope': '10.0.0.0/8'}, {'scope': '192.168.0.1/24'},
                        {'completed_at': ''}, {'audit_id': '../x'}, {'devices': None}):
            with self.subTest(changes=changes), self.assertRaises((ValueError, TypeError)):
                network_scan_from_audit(audit(**changes), AGENT)
        outside = audit()
        outside['devices'][2]['ip'] = '192.168.1.5'
        with self.assertRaises(ValueError):
            network_scan_from_audit(outside, AGENT)

    def test_strict_validation_of_untrusted_scans(self):
        scan, _ = network_scan_from_audit(audit(), AGENT)

        def broken(path, value):
            raw = json.loads(json.dumps(scan))
            target = raw
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return raw
        cases = [(('schema_version',), 'network_scan.v3'), (('scan_id',), 'x'), (('addresses_scanned',), 300),
                 (('cancelled',), 'no'), (('started_at',), '2026-12-09T21:00:00+00:00'),
                 (('devices', 0, 'mac'), 'AA:BB:CC:00:00:01'), (('devices', 0, 'open_ports'), [443, 80]),
                 (('devices', 0, 'open_ports'), [0]), (('devices', 0, 'discovered_by'), ['SNMP']),
                 (('devices', 0, 'hostname'), 'a\nb'), (('devices', 0, 'hostname'), 'x' * 256),
                 (('devices', 0, 'hostname'), ''), (('devices', 0, 'role'), 'host'),
                 (('devices', 1, 'ip'), '192.168.0.1'), (('devices', 0, 'active'), 1)]
        for path, value in cases:
            with self.subTest(path=path, value=value), self.assertRaises((ValueError, TypeError)):
                validate_network_scan(broken(path, value))
        extra = json.loads(json.dumps(scan))
        extra['devices'][0]['banner'] = 'x'
        with self.assertRaises(ValueError):
            validate_network_scan(extra)
        extra = json.loads(json.dumps(scan))
        extra['credentials'] = 'x'
        with self.assertRaises(ValueError):
            validate_network_scan(extra)

    def test_size_budget(self):
        raw = network_scan_from_audit(audit(), AGENT)[0]
        raw = {**raw, 'scope': '10.1.0.0/16', 'gateway': None, 'local_ipv4': None, 'addresses_scanned': 0,
               'devices': [{'ip': f'10.1.{i // 250}.{i % 250 + 1}', 'mac': None, 'vendor': 'v' * 255, 'hostname': 'h' * 255,
                            'os_hint': 'o' * 255, 'device_type': 't' * 255, 'open_ports': list(range(1, 65)),
                            'discovered_by': ['ARP'], 'role': 'host', 'active': True} for i in range(1200)]}
        with self.assertRaises(ValueError):
            canonical_network_scan(raw)
        self.assertGreater(len(json.dumps(raw)), MAX_NETWORK_SCAN_BYTES)


class FakeProxy:
    def __init__(self, principal):
        self.principal = principal

    def verify_channel(self, request):
        if request.headers.get('x-test-proxy') != 'yes':
            raise UnauthorizedAgent('Trusted proxy required')

    def authenticate(self, request):
        self.verify_channel(request)
        return self.principal


class IngestionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory(prefix='berga-network-fictional-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repository = AuthenticatedSnapshotRepository(self.root / 'fixture.sqlite3')
        self.repository.initialize()
        migrate(self.repository)
        self.principal = AgentPrincipal('a' * 64, AGENT, str(uuid4()), str(uuid4()))
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (AGENT, self.principal.client_id, self.principal.endpoint_id))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', ('a' * 64, AGENT))
        initialize_network(self.repository)
        initialize_network(self.repository)  # idempotent, as on every server update
        self.client = self.make_client(self.principal)
        self.headers = {'content-type': 'application/json', 'x-test-proxy': 'yes',
                        'x-berga-expected-client': self.principal.client_id,
                        'x-berga-expected-endpoint': self.principal.endpoint_id}
        self.scan, self.content = network_scan_from_audit(audit(), AGENT)

    def make_client(self, principal):
        app = _application(self.repository, 4 * 1024 * 1024, FakeProxy(principal))
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=None), base_url='https://fixture')
        self.addAsyncCleanup(client.aclose)
        return client

    async def post(self, content, headers=None, client=None):
        return await (client or self.client).post('/v1/network-scans', content=content,
                                                  headers=self.headers if headers is None else headers)

    def rows(self):
        with self.repository._connection() as db:
            return [dict(r) for r in db.execute('SELECT * FROM network_scans ORDER BY received_at')]

    async def test_authenticated_scan_is_stored_once_with_receipt(self):
        first = await self.post(self.content)
        self.assertEqual(first.status_code, 201, first.text)
        receipt = first.json()
        self.assertEqual(receipt['digest'], hashlib.sha256(self.content).hexdigest())
        self.assertEqual((receipt['device_count'], receipt['endpoint_id'], receipt['authenticated']),
                         (3, self.principal.endpoint_id, True))
        # Different JSON formatting, same canonical content: idempotent.
        again = await self.post(json.dumps(json.loads(self.content), indent=2).encode())
        self.assertEqual(again.status_code, 200)
        self.assertFalse(again.json()['created'])
        row, = self.rows()
        self.assertEqual((row['client_id'], row['endpoint_id'], row['credential'], row['device_count'], row['content']),
                         (self.principal.client_id, self.principal.endpoint_id, 'a' * 64, 3, self.content))

    async def test_conflict_invalid_and_oversized_bodies(self):
        self.assertEqual((await self.post(self.content)).status_code, 201)
        changed = dict(self.scan, addresses_scanned=200)
        self.assertEqual((await self.post(json.dumps(changed).encode())).status_code, 409)
        for body in (b'{', b'[]', json.dumps(dict(self.scan, scope='8.8.8.0/24')).encode(),
                     json.dumps(dict(self.scan, extra=1)).encode(), b'{"a":1,"a":2}', 'é'.encode('latin-1')):
            self.assertEqual((await self.post(body)).status_code, 422, body)
        self.assertEqual((await self.post(b' ' * (MAX_NETWORK_SCAN_BYTES + 1))).status_code, 413)
        self.assertEqual((await self.post(self.content, {**self.headers, 'content-type': 'text/plain'})).status_code, 415)
        self.assertEqual(len(self.rows()), 1)

    async def test_identity_is_enforced(self):
        no_proxy = {k: v for k, v in self.headers.items() if k != 'x-test-proxy'}
        self.assertEqual((await self.post(self.content, no_proxy)).status_code, 403)
        wrong = {**self.headers, 'x-berga-expected-endpoint': str(uuid4())}
        self.assertEqual((await self.post(self.content, wrong)).status_code, 403)
        other_agent, _ = network_scan_from_audit(audit(), '22222222-2222-4222-8222-222222222222')
        self.assertEqual((await self.post(json.dumps(other_agent).encode())).status_code, 403)
        with self.repository._connection() as db:
            db.execute('UPDATE agents SET enabled=0')
        self.assertEqual((await self.post(self.content)).status_code, 403)
        self.assertEqual(self.rows(), [])

    async def test_missing_schema_is_unavailable_not_created(self):
        repository = AuthenticatedSnapshotRepository(self.root / 'old.sqlite3')
        repository.initialize()
        migrate(repository)
        with repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (AGENT, self.principal.client_id, self.principal.endpoint_id))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', ('a' * 64, AGENT))
        app = _application(repository, 4 * 1024 * 1024, FakeProxy(self.principal))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=None), base_url='https://f') as client:
            self.assertEqual((await self.post(self.content, client=client)).status_code, 503)
        with repository._connection() as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='network_scans'").fetchone())

    async def test_unauthenticated_test_factory_has_no_network_route(self):
        app = create_app(self.root / 'local.sqlite3', local_test_only=True)
        self.assertNotIn('/v1/network-scans', {route.path for route in app.routes})

    async def test_real_proxy_assertion_through_operational_factory(self):
        from berga_sentinel.backend.registry import AgentRegistry
        from berga_sentinel.mtls_lab.pki import generate_lab
        generate_lab(self.root / 'pki', password=b'FICTITIOUS-LAB-ONLY')
        repository = AuthenticatedSnapshotRepository(self.root / 'real.sqlite3')
        repository.initialize()
        migrate(repository)
        client_id, endpoint_id = str(uuid4()), str(uuid4())
        AgentRegistry(repository).register((self.root / 'pki/client-a.pem').read_bytes(), client_id, endpoint_id, AGENT)
        initialize_network(repository)
        app = create_authenticated_app(repository.path, 'a' * 64)
        headers = {'content-type': 'application/json', 'x-berga-proxy-token': 'a' * 64, 'x-berga-lab-verify': 'SUCCESS',
                   'x-berga-lab-cert': quote((self.root / 'pki/client-a.pem').read_text(), safe=''),
                   'x-berga-expected-client': client_id, 'x-berga-expected-endpoint': endpoint_id}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=None), base_url='https://f') as client:
            response = await client.post('/v1/network-scans', content=self.content, headers=headers)
            self.assertEqual(response.status_code, 201, response.text)
            self.assertEqual(response.json()['endpoint_id'], endpoint_id)
            bad = await client.post('/v1/network-scans', content=self.content, headers={**headers, 'x-berga-lab-verify': 'FAILED:x'})
            self.assertEqual(bad.status_code, 403)

    async def test_storage_keeps_only_the_newest_scans_per_client(self):
        with patch.object(authenticated_storage, 'MAX_NETWORK_SCANS_PER_CLIENT', 2):
            ids = []
            for n in range(4):
                scan, content = network_scan_from_audit(audit(audit_id='%012x' % (n + 1)), AGENT)
                ids.append(scan['scan_id'])
                self.assertEqual((await self.post(content)).status_code, 201)
        self.assertEqual({r['scan_id'] for r in self.rows()}, set(ids[2:]))

    async def test_schema_tampering_is_detected(self):
        with self.repository._connection() as db:
            db.execute('UPDATE network_migrations SET checksum=?', ('0' * 64,))
            with self.assertRaises(ValueError):
                require_network_schema(db)
        self.assertEqual((await self.post(self.content)).status_code, 503)

    async def test_purge_and_erasure_cover_network_scans(self):
        for n in range(3):
            _, content = network_scan_from_audit(audit(audit_id='%012x' % (n + 1)), AGENT)
            self.assertEqual((await self.post(content)).status_code, 201)
        old = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
        with self.repository._connection() as db:
            first, second, _ = [r[0] for r in db.execute('SELECT scan_id FROM network_scans ORDER BY rowid')]
            db.execute('UPDATE network_scans SET received_at=? WHERE scan_id IN (?,?)', (old, first, second))
        dry = admin.purge_expired(self.repository, 90)
        self.assertEqual((dry['network_scans'], len(self.rows())), (2, 3))
        done = admin.purge_expired(self.repository, 90, apply=True)
        self.assertEqual(done['deleted_rows']['network_scans'], 2)
        self.assertEqual(len(self.rows()), 1)
        # The newest scan of a client is kept even when old.
        with self.repository._connection() as db:
            db.execute('UPDATE network_scans SET received_at=?', (old,))
        self.assertEqual(admin.purge_expired(self.repository, 90, apply=True)['network_scans'], 0)
        with self.repository._connection() as db:
            db.execute('UPDATE agents SET enabled=0')
        report = admin.erase_endpoints(self.repository, self.principal.client_id, apply=True,
                                       audit_log=self.root / 'erasure.log')
        self.assertEqual(report['rows']['network_scans'], 1)
        self.assertEqual(self.rows(), [])


class DashboardNetworkTests(unittest.IsolatedAsyncioTestCase):
    register = dashboard_fixtures.DashboardTests.register
    persist = dashboard_fixtures.DashboardTests.persist
    source = dashboard_fixtures.DashboardTests.source
    seed = dashboard_fixtures.DashboardTests.seed
    make_app = dashboard_fixtures.DashboardTests.make_app

    async def asyncSetUp(self):
        await dashboard_fixtures.DashboardTests.asyncSetUp(self)
        self.url = '/dashboard/v1/clients/' + self.principal.client_id + '/network'

    def store(self, **changes):
        initialize_network(self.repository)
        scan, content = network_scan_from_audit(audit(**changes), self.principal.agent_id)
        authenticated_storage.save_network_scan(self.repository, scan, content, self.principal)
        return scan

    async def test_without_schema_or_scan_the_view_is_not_available(self):
        self.assertEqual((await self.client.get(self.url, headers=self.headers)).status_code, 404)
        initialize_network(self.repository)
        self.assertEqual((await self.client.get(self.url, headers=self.headers)).status_code, 404)

    async def test_latest_scan_devices_are_listed_and_paginated(self):
        self.store()
        latest = self.store(audit_id='bbbbbbbbbbbb', completed_at='2026-12-09T20:05:00+00:00')
        response = await self.client.get(self.url, headers=self.headers, params={'limit': 2})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        meta = body['metadata']
        self.assertEqual((meta['scan_id'], meta['device_count'], meta['active_count'], meta['scope'], meta['gateway'],
                          meta['endpoint_id'], meta['scans_stored']),
                         (latest['scan_id'], 3, 2, '192.168.0.0/24', '192.168.0.1', self.principal.endpoint_id, 2))
        self.assertEqual([d['ip'] for d in body['items']], ['192.168.0.1', '192.168.0.10'])
        self.assertEqual(body['items'][0], {**latest['devices'][0], 'presence': 'online',
                                            'last_seen_at': latest['completed_at'],
                                            'first_seen_at': '2026-12-09T20:01:30+00:00', 'findings': [],
                                            'known_ips': ['192.168.0.1'], 'known_hostnames': ['roteador.lan']})
        following = await self.client.get(self.url, headers=self.headers, params={'cursor': body['page']['next_cursor']})
        self.assertEqual([d['ip'] for d in following.json()['items']], ['192.168.0.23'])
        self.assertIsNone(following.json()['page']['next_cursor'])
        self.assertEqual(following.json()['metadata']['scan_id'], latest['scan_id'])

    async def test_other_clients_and_permissions_are_isolated(self):
        self.store()
        bob = {**self.headers, 'X-Berga-Operator-Subject': 'fixture-bob'}
        self.assertEqual((await self.client.get(self.url, headers=bob)).status_code, 404)
        other = '/dashboard/v1/clients/' + self.other.client_id + '/network'
        self.assertEqual((await self.client.get(other, headers=bob)).status_code, 404)
        self.operators.revoke(self.operator_id, self.principal.client_id, 'inventory:read')
        self.assertEqual((await self.client.get(self.url, headers=self.headers)).status_code, 404)
        self.assertEqual((await self.client.get(self.url, headers={})).status_code, 401)

    async def test_tampered_content_is_not_served(self):
        self.store()
        with self.repository._connection() as db:
            db.execute("UPDATE network_scans SET content=replace(content,'roteador','r0teador')")
        response = await self.client.get(self.url, headers=self.headers)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('r0teador', response.text)

    async def test_presence_across_scans(self):
        first = audit(audit_id='aaaaaaaaaaa1', started_at='2026-12-09T18:00:00+00:00', completed_at='2026-12-09T19:00:00+00:00')
        first['devices'].append(json.loads(json.dumps(asdict(Device(
            ip='192.168.0.114', mac_address='da:a1:19:00:00:72', discovered_by=['ARP'], hostname='android.lan')))))
        self.store(**first)
        second = audit(audit_id='aaaaaaaaaaa2', started_at='2026-12-09T18:00:00+00:00', completed_at='2026-12-09T20:00:00+00:00')
        second['devices'][0]['is_active'] = False  # router: only in the ARP cache now
        second['devices'][0]['discovered_by'] = ['ARP cache']
        self.store(**second)
        other_scope = audit(audit_id='aaaaaaaaaaa3', started_at='2026-12-09T18:00:00+00:00', completed_at='2026-12-09T19:30:00+00:00', scope='192.168.5.0/24',
                            gateway=None, local_ipv4=None)
        for device, ip in zip(other_scope['devices'], ('192.168.5.1', '192.168.5.10', '192.168.5.23')):
            device['ip'] = ip
        self.store(**other_scope)
        body = (await self.client.get(self.url, headers=self.headers)).json()
        by_ip = {d['ip']: d for d in body['items']}
        self.assertEqual(set(by_ip), {'192.168.0.1', '192.168.0.10', '192.168.0.23', '192.168.0.114'})
        self.assertEqual((by_ip['192.168.0.114']['presence'], by_ip['192.168.0.114']['last_seen_at'],
                          by_ip['192.168.0.114']['active']), ('offline', '2026-12-09T19:00:00+00:00', False))
        self.assertEqual((by_ip['192.168.0.1']['presence'], by_ip['192.168.0.1']['last_seen_at']),
                         ('no_response', '2026-12-09T19:00:00+00:00'))
        self.assertEqual((by_ip['192.168.0.10']['presence'], by_ip['192.168.0.10']['last_seen_at']),
                         ('online', '2026-12-09T20:00:00+00:00'))
        self.assertEqual((by_ip['192.168.0.23']['presence'], by_ip['192.168.0.23']['last_seen_at']),
                         ('no_response', None))  # never answered: no last-seen
        meta = body['metadata']
        self.assertEqual((meta['presence_counts'], meta['history']['source'], meta['listed_count']),
                         ({'online': 1, 'no_response': 2, 'offline': 1}, 'assets', 4))
        self.assertEqual(by_ip['192.168.0.114']['first_seen_at'], '2026-12-09T19:00:00+00:00')
        # A device that changed IP is matched by MAC, not listed twice.
        third = audit(audit_id='aaaaaaaaaaa4', started_at='2026-12-09T18:00:00+00:00', completed_at='2026-12-09T21:00:00+00:00')
        third['devices'].append(json.loads(json.dumps(asdict(Device(
            ip='192.168.0.115', mac_address='da:a1:19:00:00:72', discovered_by=['ARP'])))))
        self.store(**third)
        items = (await self.client.get(self.url, headers=self.headers, params={'limit': 2})).json()
        seen = []
        while True:
            seen.extend(items['items'])
            if not items['page']['next_cursor']:
                break
            items = (await self.client.get(self.url, headers=self.headers,
                                           params={'limit': 2, 'cursor': items['page']['next_cursor']})).json()
        macs = [d['mac'] for d in seen if d['mac'] == 'da:a1:19:00:00:72']
        self.assertEqual(len(macs), 1)
        self.assertEqual({d['ip']: d['presence'] for d in seen}['192.168.0.115'], 'online')

    def test_gateway_forwards_only_the_read_route(self):
        client_id = str(uuid4())
        self.assertIsNotNone(ROUTE.fullmatch(f'/dashboard/v1/clients/{client_id}/network'))
        self.assertIsNone(ROUTE.fullmatch(f'/dashboard/v1/clients/{client_id}/network/x'))


class ClientTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='berga-network-client-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'agent-id.txt').write_text(AGENT, encoding='ascii')
        self.config = DeliveryConfig(self.root / 'agent-id.txt', AGENT, '22222222-2222-4222-8222-222222222222',
                                     '33333333-3333-4333-8333-333333333333', 'https://Agentes.Example.Test/v1/snapshots',
                                     'a' * 40, CollectionPolicy(frozenset({'identity'})), 'FICTITIOUS', 'FICTITIOUS',
                                     'Fixture', '2099-01-01T00:00:00+00:00')

    def receipt(self, scan, content, **changes):
        return {'created': True, 'received_at': '2026-12-09T20:02:00+00:00', 'authenticated': True, 'agent_id': AGENT,
                'endpoint_id': self.config.endpoint_id, 'scan_id': scan['scan_id'],
                'digest': hashlib.sha256(content).hexdigest(), 'device_count': len(scan['devices']), **changes}

    def test_targets_are_fixed_routes(self):
        self.assertEqual(network_scan_url(self.config.url), 'https://agentes.example.test/v1/network-scans')
        validate_target('https://h.example.test/v1/network-scans', 'a' * 40, 'POST', '/v1/network-scans')
        for args in (('https://h.example.test/v1/network-scans', 'a' * 40, 'POST'),
                     ('https://h.example.test/v1/snapshots', 'a' * 40, 'POST', '/v1/network-scans'),
                     ('https://h.example.test/v1/other', 'a' * 40, 'POST', '/v1/other'),
                     ('https://h.example.test/v1/network-scans', 'a' * 40, 'GET', '/v1/network-scans')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                validate_target(*args)

    def test_send_validates_the_receipt(self):
        scan, content = network_scan_from_audit(audit(), AGENT)
        calls = []

        def requester(url, thumbprint, **kwargs):
            calls.append((url, thumbprint, kwargs))
            return 201, json.dumps(self.receipt(scan, content)).encode()
        receipt = send_network_scan(self.config, audit(), requester=requester)
        self.assertEqual(receipt['device_count'], 3)
        (url, thumbprint, kwargs), = calls
        self.assertEqual((url, thumbprint, kwargs['route'], kwargs['body'], kwargs['expected_endpoint_id']),
                         ('https://agentes.example.test/v1/network-scans', 'a' * 40, '/v1/network-scans', content,
                          self.config.endpoint_id))
        for bad in ({'digest': '0' * 64}, {'device_count': 1}, {'created': False}, {'endpoint_id': str(uuid4())}):
            with self.subTest(bad=bad), self.assertRaises(DeliveryError):
                send_network_scan(self.config, audit(),
                                  requester=lambda *a, **k: (201, json.dumps(self.receipt(scan, content, **bad)).encode()))
        with self.assertRaises(DeliveryError) as rejected:
            send_network_scan(self.config, audit(), requester=lambda *a, **k: (503, b''))
        self.assertTrue(rejected.exception.retryable)

    def test_send_refuses_cancelled_expired_or_foreign_identity(self):
        never = lambda *a, **k: self.fail('must not send')
        with self.assertRaises(ValueError):
            send_network_scan(self.config, audit(cancelled=True), requester=never)
        with self.assertRaises(ValueError):
            send_network_scan(replace(self.config, authorization_until='2020-01-01T00:00:00+00:00'), audit(), requester=never)
        (self.root / 'agent-id.txt').write_text('22222222-2222-4222-8222-222222222222', encoding='ascii')
        with self.assertRaises(ValueError):
            send_network_scan(self.config, audit(), requester=never)

    def test_runner_cli_reports_without_collecting(self):
        settings = agent_runner.RunnerSettings(self.config, self.root / 'spool', self.root / 'control', protect_queue=False)
        audit_file = self.root / 'auditoria-completa.json'
        audit_file.write_text(json.dumps(audit()), encoding='utf-8')
        scan, content = network_scan_from_audit(audit(), AGENT)
        output = io.StringIO()
        with patch.object(agent_runner, 'load_settings', return_value=settings), \
                patch('berga_sentinel.agent.transport.winhttp.request',
                      return_value=(201, json.dumps(self.receipt(scan, content)).encode())), \
                patch.object(agent_runner, 'AgentRunner', side_effect=AssertionError('no collection')), redirect_stdout(output):
            code = agent_runner.main(['--config', str(self.root / 'agent.json'), '--send-network-scan', str(audit_file)])
        self.assertEqual(code, 0, output.getvalue())
        self.assertEqual(json.loads(output.getvalue())['event'], 'network_scan_sent')
        output = io.StringIO()
        from berga_sentinel.agent.transport.winhttp import ProbeError
        with patch.object(agent_runner, 'load_settings', return_value=settings), \
                patch('berga_sentinel.agent.transport.winhttp.request', side_effect=ProbeError('unreachable')), \
                redirect_stdout(output):
            code = agent_runner.main(['--config', str(self.root / 'agent.json'), '--send-network-scan', str(audit_file)])
        self.assertEqual(code, 1)  # transport unavailable: retryable, nothing sent
        self.assertEqual(json.loads(output.getvalue()), {'event': 'network_scan_not_sent', 'retryable': True,
                                                         'error': 'Network scan delivery unavailable'})
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()), patch('sys.stderr', io.StringIO()):
            agent_runner.main(['--config', 'x', '--send-network-scan', 'y', '--cycles', '1'])

    def test_desktop_upload_message(self):
        class Done:
            def __init__(self, code, out):
                self.returncode, self.stdout = code, out
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            return Done(0, 'noise\n' + json.dumps({'event': 'network_scan_sent', 'created': True, 'device_count': 3}))
        self.assertEqual(upload_scan(Path('a.json'), 'C:/agent.json', runner=run), 'Envio ao servidor: 3 dispositivos enviados.')
        self.assertEqual(calls[0][-4:], ['--config', 'C:/agent.json', '--send-network-scan', 'a.json'])
        self.assertEqual(calls[0][2:5], ['-m', 'berga_sentinel.agent.runner', '--config'])
        failed = upload_scan(Path('a.json'), 'C:/agent.json',
                             runner=lambda *a, **k: Done(1, json.dumps({'event': 'network_scan_not_sent', 'error': 'x'})))
        self.assertIn('falhou (x)', failed)

        def boom(*a, **k):
            raise OSError('no python')
        self.assertIn('falhou', upload_scan(Path('a.json'), 'C:/agent.json', runner=boom))

    def test_headless_periodic_scan_keeps_only_the_last_result(self):
        from types import SimpleNamespace
        from berga_sentinel.pipeline import scan_and_send_main
        config = self.root / 'berga-sentinel.toml'
        config.write_text('[server]\nagent_config = "%s"\nsend_after_scan = true\n' % (self.root / 'agent.json').as_posix(),
                          encoding='utf-8')
        result = AuditResult(scope='192.168.0.0/24', devices=[Device(ip='192.168.0.1', discovered_by=['ARP'])],
                             completed_at='2026-12-09T20:01:30+00:00')
        profile = SimpleNamespace(scope='192.168.0.0/24')
        uploads = []
        logged = []
        logs = logged.append

        def upload(path, agent_config):
            uploads.append((json.loads(Path(path).read_text(encoding='utf-8'))['scope'], agent_config))
            return 'Envio ao servidor: 1 dispositivos enviados.'
        output = io.StringIO()
        with redirect_stdout(output):
            code = scan_and_send_main(['--config', str(config), '--output', str(self.root / 'out')],
                                      detect=lambda: profile, audit=lambda *a: result, upload=upload, logs=logs)
        self.assertEqual(code, 0)
        self.assertEqual(logged, [self.root / 'out'])
        self.assertEqual(json.loads(output.getvalue())['event'], 'network_scan_sent')
        self.assertEqual(uploads, [('192.168.0.0/24', (self.root / 'agent.json').as_posix())])
        self.assertEqual(sorted(p.name for p in (self.root / 'out').iterdir()), ['ultima-varredura.json'])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(scan_and_send_main(['--config', str(config), '--output', str(self.root / 'out')],
                detect=lambda: profile, audit=lambda *a: result, logs=logs,
                upload=lambda *a: 'Envio ao servidor falhou (x). Os relatórios locais foram gerados normalmente.'), 1)
            cancelled = AuditResult(scope='192.168.0.0/24', cancelled=True)
            self.assertEqual(scan_and_send_main(['--config', str(config), '--output', str(self.root / 'out')],
                detect=lambda: profile, audit=lambda *a: cancelled, logs=logs,
                upload=lambda *a: self.fail('no upload')), 1)
            config.write_text('[scan]\nmax_hosts = 256\n', encoding='utf-8')
            self.assertEqual(scan_and_send_main(['--config', str(config), '--output', str(self.root / 'out')],
                detect=lambda: self.fail('no scan'), logs=logs, upload=lambda *a: self.fail('no upload')), 1)

    def test_headless_scan_retries_slow_interface_detection(self):
        from types import SimpleNamespace
        from berga_sentinel.pipeline import scan_and_send_main
        config = self.root / 'berga-sentinel.toml'
        config.write_text('[server]\nagent_config = "%s"\n' % (self.root / 'agent.json').as_posix(), encoding='utf-8')
        result = AuditResult(scope='192.168.0.0/24', devices=[Device(ip='192.168.0.1', discovered_by=['ARP'])],
                             completed_at='2026-12-09T20:01:30+00:00')
        calls = []

        def detect():
            calls.append(1)
            if len(calls) < 3:
                raise OSError('Comando demorou mais de 25 s: powershell.exe')
            return SimpleNamespace(scope='192.168.0.0/24')
        with redirect_stdout(io.StringIO()):
            self.assertEqual(scan_and_send_main(['--config', str(config), '--output', str(self.root / 'out')],
                detect=detect, audit=lambda *a: result, logs=lambda path: None,
                upload=lambda *a: 'Envio ao servidor: 1 dispositivos enviados.'), 0)
        self.assertEqual(len(calls), 3)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(scan_and_send_main(['--config', str(config), '--output', str(self.root / 'out')],
                detect=lambda: (_ for _ in ()).throw(OSError('sem rede')), logs=lambda path: None,
                upload=lambda *a: self.fail('no upload')), 1)
        self.assertEqual(json.loads(output.getvalue())['event'], 'network_scan_failed')

    def test_interface_command_timeout_becomes_os_error(self):
        import subprocess
        from berga_sentinel import network_interface
        with patch('berga_sentinel.network_interface.subprocess.run',
                   side_effect=subprocess.TimeoutExpired(['powershell.exe'], 25)), \
             self.assertRaisesRegex(OSError, 'demorou mais de 25 s'):
            network_interface._run(['powershell.exe'], timeout=25)
        self.assertGreaterEqual(network_interface.WINDOWS_DETECT_TIMEOUT, 20)

    def test_server_section_in_auditor_configuration(self):
        path = self.root / 'berga-sentinel.toml'
        path.write_text('[server]\nagent_config = "%s"\nsend_after_scan = true\n' % (self.root / 'agent.json').as_posix(),
                        encoding='utf-8')
        config = load_config(path)
        self.assertTrue(config.server.send_after_scan)
        for text in ('[server]\nsend_after_scan = true\n', '[server]\nsend_after_scan = "yes"\n',
                     '[server]\nurl = "https://x"\n'):
            path.write_text(text, encoding='utf-8')
            with self.subTest(text=text), self.assertRaises(ValueError):
                load_config(path)
        self.assertFalse(load_config(None).server.send_after_scan)


if __name__ == '__main__':
    unittest.main()
