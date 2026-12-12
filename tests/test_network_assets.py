"""Network asset history and change events (network schema 2); fictitious data, temp SQLite."""
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import test_backend_dashboard as dashboard_fixtures
from berga_sentinel.agent.models import network_scan_from_audit
from berga_sentinel.backend import admin, authenticated_storage
from berga_sentinel.backend.authenticated_storage import (AuthenticatedSnapshotRepository, initialize_network,
                                                          network_assets_present, require_network_schema,
                                                          save_network_scan)
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.models import AgentPrincipal
from berga_sentinel.models import AuditResult, Device

AGENT = '22222222-2222-4222-8222-222222222222'
START = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
ROUTER = dict(ip='192.168.0.1', mac='aa:bb:cc:00:00:01', hostname='roteador.lan', ports=[80, 443], role='Gateway')
PC = dict(ip='192.168.0.10', mac='aa:bb:cc:00:00:0a', hostname='RECEPCAO-01', ports=[135, 445])
PHONE = dict(ip='192.168.0.40', mac='da:a1:19:00:00:28', hostname='Android_7K2PQ', ports=[])


def audit(minutes, *devices, scope='192.168.0.0/24'):
    """An auditor result `minutes` after START; each device dict may override active/methods/ports."""
    items = []
    for spec in devices:
        active = spec.get('active', True)
        methods = spec.get('methods', ['ARP', 'TCP'] if spec.get('ports') else ['ARP'])
        items.append(Device(ip=spec['ip'], hostname=spec.get('hostname') or 'Não identificado',
                            mac_address=spec.get('mac') or 'Não identificado', mac_vendor='Fabricante X',
                            discovered_by=methods if active else ['ARP cache'], is_active=active,
                            open_ports=list(spec.get('ports', [])), role=spec.get('role', 'Host'),
                            device_type='Teste'))
    at = START + timedelta(minutes=minutes)
    result = AuditResult(scope=scope, audit_id='%012x' % (minutes + 1), started_at=(at - timedelta(minutes=2)).isoformat(),
                         completed_at=at.isoformat(), devices=items, addresses_scanned=254,
                         local_ipv4='192.168.0.10' if scope == '192.168.0.0/24' else None,
                         gateway='192.168.0.1' if scope == '192.168.0.0/24' else None)
    return json.loads(json.dumps(asdict(result)))


class AssetHistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='berga-assets-fictional-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repository = AuthenticatedSnapshotRepository(self.root / 'fixture.sqlite3')
        self.repository.initialize()
        migrate(self.repository)
        self.principal = AgentPrincipal('b' * 64, AGENT, str(uuid4()), str(uuid4()))
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (AGENT, self.principal.client_id, self.principal.endpoint_id))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', ('b' * 64, AGENT))
        initialize_network(self.repository)

    def send(self, data):
        scan, content = network_scan_from_audit(data, AGENT)
        return save_network_scan(self.repository, scan, content, self.principal)

    def events(self):
        with self.repository._connection() as db:
            return [(r['kind'], r['ip'], json.loads(r['detail']))
                    for r in db.execute('SELECT * FROM network_events ORDER BY event_id')]

    def assets(self):
        with self.repository._connection() as db:
            return {r['asset_key']: dict(r) for r in db.execute('SELECT * FROM network_assets')}

    def test_schema_two_is_created_with_the_scans_schema_and_is_idempotent(self):
        initialize_network(self.repository)
        with self.repository._connection() as db:
            self.assertTrue(network_assets_present(db))
            require_network_schema(db)
            self.assertEqual([r[0] for r in db.execute('SELECT version FROM network_migrations ORDER BY version')], [1, 2])

    def test_first_scan_is_a_baseline_then_changes_become_events(self):
        self.send(audit(0, ROUTER, PC, dict(PHONE, active=False)))
        self.assertEqual(self.events(), [])  # every device would be "new": the first scan is the baseline
        assets = self.assets()
        self.assertEqual((assets[PC['mac']]['state'], assets[PHONE['mac']]['state'], assets[PHONE['mac']]['last_seen_at']),
                         ('online', 'unconfirmed', None))
        # 15 min later: the phone answers for the first time, a camera appears, the router opens SSH,
        # the PC was renamed.
        camera = dict(ip='192.168.0.50', mac='aa:bb:cc:00:00:32', ports=[554])
        self.send(audit(15, dict(ROUTER, ports=[22, 80, 443]), dict(PC, hostname='FINANCEIRO-01'), PHONE, camera))
        self.assertEqual(self.events(), [
            ('port_opened', '192.168.0.1', {'port': 22}),
            ('hostname_changed', '192.168.0.10', {'before': 'RECEPCAO-01', 'after': 'FINANCEIRO-01'}),
            ('new_device', '192.168.0.50', {'mac': 'aa:bb:cc:00:00:32', 'hostname': None, 'vendor': 'Fabricante X',
                                            'device_type': 'Teste', 'ports': [554]}),
        ])  # the phone was already listed (ARP cache) in the baseline, so it is not "new"
        self.assertEqual(json.loads(self.assets()[PC['mac']]['hostnames']), ['FINANCEIRO-01', 'RECEPCAO-01'])

    def test_offline_back_online_ip_change_and_port_closed(self):
        self.send(audit(0, ROUTER, PC, PHONE))
        self.send(audit(60, ROUTER, PC))  # phone silent 1 h: still online (asleep is normal)
        self.assertEqual(self.events(), [])
        self.send(audit(150, dict(ROUTER, ports=[443]), PC))  # 2.5 h: offline, once; router closed 80
        self.send(audit(165, dict(ROUTER, ports=[443]), PC))
        self.assertEqual(self.events(), [('port_closed', '192.168.0.1', {'port': 80}),
                                         ('went_offline', '192.168.0.40', {'last_seen_at': START.isoformat()})])
        self.assertEqual(self.assets()[PHONE['mac']]['state'], 'offline')
        self.send(audit(240, dict(ROUTER, ports=[443]), PC, dict(PHONE, ip='192.168.0.41')))
        self.assertEqual(self.events()[2:], [
            ('back_online', '192.168.0.41', {'offline_since': START.isoformat()}),
            ('ip_changed', '192.168.0.41', {'before': '192.168.0.40', 'after': '192.168.0.41'})])
        phone = self.assets()[PHONE['mac']]
        self.assertEqual((phone['state'], phone['last_ip'], json.loads(phone['ips']), phone['seen_count'],
                          phone['first_seen_at']),
                         ('online', '192.168.0.41', ['192.168.0.41', '192.168.0.40'], 2, START.isoformat()))

    def test_host_that_did_not_answer_tcp_keeps_its_ports(self):
        self.send(audit(0, ROUTER, PC))
        self.send(audit(15, dict(ROUTER, ports=[], methods=['ARP', 'ICMP']), PC))  # TCP timed out this time
        self.assertEqual(self.events(), [])
        self.assertEqual(json.loads(self.assets()[ROUTER['mac']]['ports']), [80, 443])

    def test_resent_and_late_scans_add_no_events(self):
        self.send(audit(0, ROUTER, PC))
        self.send(audit(30, ROUTER, PC, PHONE))
        self.send(audit(30, ROUTER, PC, PHONE))  # same scan again (agent resend): stored once
        late = audit(15, ROUTER, dict(PC, ports=[3389]), PHONE)  # older scan arriving after an outage
        self.send(late)
        self.assertEqual([kind for kind, _, _ in self.events()], ['new_device'])
        phone = self.assets()[PHONE['mac']]
        self.assertEqual((phone['first_seen_at'], phone['last_seen_at']),
                         ((START + timedelta(minutes=15)).isoformat(), (START + timedelta(minutes=30)).isoformat()))
        self.assertEqual(json.loads(self.assets()[PC['mac']]['ports']), [135, 445])

    def test_networks_are_tracked_separately(self):
        self.send(audit(0, ROUTER))
        other = audit(10, dict(ip='10.0.0.5', mac=ROUTER['mac']), scope='10.0.0.0/24')
        self.send(other)
        self.send(audit(20, ROUTER, PC))
        with self.repository._connection() as db:
            scopes = sorted((r['scope'], r['asset_key']) for r in db.execute('SELECT * FROM network_assets'))
        self.assertEqual(scopes, [('10.0.0.0/24', ROUTER['mac']), ('192.168.0.0/24', ROUTER['mac']),
                                  ('192.168.0.0/24', PC['mac'])])
        self.assertEqual([(k, ip) for k, ip, _ in self.events()], [('new_device', '192.168.0.10')])

    def test_devices_without_mac_are_tracked_by_ip(self):
        self.send(audit(0, dict(ip='192.168.0.7', mac=None, ports=[80])))
        self.send(audit(15, dict(ip='192.168.0.7', mac=None, ports=[80, 8080])))
        self.assertIn('ip:192.168.0.7', self.assets())
        self.assertEqual(self.events(), [('port_opened', '192.168.0.7', {'port': 8080})])

    def test_event_volume_is_bounded(self):
        self.send(audit(0, ROUTER))
        crowd = [dict(ip=f'192.168.0.{100 + n}', mac=f'aa:bb:cc:00:01:{n:02x}') for n in range(10)]
        with patch.object(authenticated_storage, 'MAX_NETWORK_EVENTS_PER_SCAN', 4):
            self.send(audit(15, ROUTER, *crowd))
        self.assertEqual(len(self.events()), 4)
        self.assertEqual(len(self.assets()), 11)  # assets are all kept; only events are capped
        with patch.object(authenticated_storage, 'MAX_NETWORK_EVENTS_PER_CLIENT', 3):
            self.send(audit(30, dict(ROUTER, ports=[22])))
        self.assertEqual(len(self.events()), 3)

    def test_existing_scans_are_replayed_when_schema_two_is_created(self):
        with self.repository._connection() as db:  # a server still on network schema 1
            db.execute('DROP TABLE network_events')
            db.execute('DROP TABLE network_assets')
            db.execute('DELETE FROM network_migrations WHERE version=2')
            self.assertFalse(network_assets_present(db))
            require_network_schema(db)
        self.send(audit(30, ROUTER, PC, PHONE))  # stored before the update, out of order
        self.send(audit(0, ROUTER, PC))
        with self.repository._connection() as db:
            self.assertFalse(network_assets_present(db))
        initialize_network(self.repository)  # the update runs this
        self.assertEqual([(k, ip) for k, ip, _ in self.events()], [('new_device', '192.168.0.40')])
        self.assertEqual(self.assets()[ROUTER['mac']]['first_seen_at'], START.isoformat())

    def test_tampered_schema_two_is_refused(self):
        with self.repository._connection() as db:
            db.execute('UPDATE network_migrations SET checksum=? WHERE version=2', ('0' * 64,))
            with self.assertRaises(ValueError):
                require_network_schema(db)

    def test_purge_and_erasure_cover_assets_and_events(self):
        self.send(audit(0, ROUTER, PC))
        self.send(audit(15, ROUTER, PC, PHONE))
        old = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
        with self.repository._connection() as db:
            db.execute('UPDATE network_events SET occurred_at=?', (old,))
            db.execute('UPDATE network_assets SET last_seen_at=? WHERE asset_key=?', (old, PHONE['mac']))
        dry = admin.purge_expired(self.repository, 90)
        self.assertEqual((dry['network_events'], dry['network_assets']), (1, 1))
        done = admin.purge_expired(self.repository, 90, apply=True)
        self.assertEqual((done['deleted_rows']['network_events'], done['deleted_rows']['network_assets']), (1, 1))
        self.assertEqual((len(self.events()), set(self.assets())), (0, {ROUTER['mac'], PC['mac']}))
        with self.repository._connection() as db:
            db.execute('UPDATE agents SET enabled=0')
        report = admin.erase_endpoints(self.repository, self.principal.client_id, apply=True,
                                       audit_log=self.root / 'erasure.log')
        self.assertEqual(report['rows']['network_assets'], 2)
        self.assertEqual(self.assets(), {})


class DashboardAssetTests(unittest.IsolatedAsyncioTestCase):
    register = dashboard_fixtures.DashboardTests.register
    persist = dashboard_fixtures.DashboardTests.persist
    source = dashboard_fixtures.DashboardTests.source
    seed = dashboard_fixtures.DashboardTests.seed
    make_app = dashboard_fixtures.DashboardTests.make_app

    async def asyncSetUp(self):
        await dashboard_fixtures.DashboardTests.asyncSetUp(self)
        self.url = '/dashboard/v1/clients/' + self.principal.client_id + '/network'
        initialize_network(self.repository)

    def store(self, data):
        scan, content = network_scan_from_audit(data, self.principal.agent_id)
        save_network_scan(self.repository, scan, content, self.principal)

    async def page(self):
        response = await self.client.get(self.url, headers=self.headers, params={'limit': 50})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def test_offline_beyond_the_kept_scans_and_first_seen(self):
        self.store(audit(0, ROUTER, PC, PHONE))
        with patch.object(authenticated_storage, 'MAX_NETWORK_SCANS_PER_CLIENT', 2):
            for n in range(1, 6):  # the phone's last answer is no longer among the kept scans
                self.store(audit(60 * n, ROUTER, PC))
        body = await self.page()
        by_ip = {d['ip']: d for d in body['items']}
        self.assertEqual((by_ip[PHONE['ip']]['presence'], by_ip[PHONE['ip']]['last_seen_at'],
                          by_ip[PHONE['ip']]['first_seen_at'], by_ip[PHONE['ip']]['hostname']),
                         ('offline', START.isoformat(), START.isoformat(), 'Android_7K2PQ'))
        self.assertEqual(by_ip[PC['ip']]['first_seen_at'], START.isoformat())
        meta = body['metadata']
        self.assertEqual((meta['history']['source'], meta['history']['assets_known'], meta['scans_stored']),
                         ('assets', 3, 2))
        self.assertEqual([(e['kind'], e['ip'], e['detail']) for e in meta['events']],
                         [('went_offline', PHONE['ip'], {'last_seen_at': START.isoformat()})])

    async def test_offline_older_than_the_window_is_not_listed(self):
        self.store(audit(0, ROUTER, PC, PHONE))
        self.store(audit(60 * 24 * 31, ROUTER, PC))
        self.assertNotIn(PHONE['ip'], {d['ip'] for d in (await self.page())['items']})

    async def test_server_without_schema_two_keeps_the_scan_based_view(self):
        with self.repository._connection() as db:
            db.execute('DROP TABLE network_events')
            db.execute('DROP TABLE network_assets')
            db.execute('DELETE FROM network_migrations WHERE version=2')
        self.store(audit(0, ROUTER, PC, PHONE))
        self.store(audit(60, ROUTER, PC))
        body = await self.page()
        self.assertEqual((body['metadata']['history']['source'], body['metadata']['events']), ('scans', []))
        self.assertEqual({d['ip']: d['presence'] for d in body['items']}[PHONE['ip']], 'offline')
        self.assertNotIn('first_seen_at', body['items'][0])

    async def test_events_belong_to_the_client_and_permission(self):
        self.store(audit(0, ROUTER))
        self.store(audit(15, ROUTER, PC))
        bob = {**self.headers, 'X-Berga-Operator-Subject': 'fixture-bob'}
        self.assertEqual((await self.client.get(self.url, headers=bob)).status_code, 404)
        self.operators.revoke(self.operator_id, self.principal.client_id, 'inventory:read')
        self.assertEqual((await self.client.get(self.url, headers=self.headers)).status_code, 404)


if __name__ == '__main__':
    unittest.main()
