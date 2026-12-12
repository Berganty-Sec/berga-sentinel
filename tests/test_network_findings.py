"""Network findings and alerts from the latest scan (step 3); fictitious data only."""
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import test_backend_maintenance as maintenance
import test_network_scans as scan_fixtures
from berga_sentinel.agent.models import network_scan_from_audit
from berga_sentinel.backend import admin
from berga_sentinel.backend.authenticated_storage import (NETWORK_RULES, NETWORK_SEVERITY_ORDER, initialize_network,
                                                          network_findings, save_network_scan)

COMPLETED = '2026-12-09T20:01:30+00:00'


def device(ip, ports=(), services=(), active=True, **extra):
    return {'ip': ip, 'mac': extra.pop('mac', None), 'vendor': extra.pop('vendor', None),
            'hostname': extra.pop('hostname', None), 'os_hint': None, 'device_type': extra.pop('device_type', None),
            'open_ports': sorted(ports), 'discovered_by': ['ARP'], 'role': extra.pop('role', 'host'), 'active': active,
            'os_confidence': None, 'type_confidence': None, 'basis': [],
            'services': [{'port': p, 'name': None, 'product': product, 'detail': detail, 'flags': sorted(flags)}
                         for p, product, detail, flags in services]}


def scan(*devices):
    return {'completed_at': COMPLETED, 'devices': list(devices)}


def rules_of(found, ip=None):
    return sorted((f['rule_id'], f['port']) for f in found if ip is None or f['ip'] == ip)


class RuleTests(unittest.TestCase):
    def test_every_rule_is_well_formed(self):
        for rule_id, (severity, basis, title, recommendation) in NETWORK_RULES.items():
            with self.subTest(rule_id):
                self.assertTrue(rule_id.startswith('net.'))
                self.assertIn(severity, NETWORK_SEVERITY_ORDER)
                self.assertIn(basis, ('observado', 'a investigar', 'mudança'))
                self.assertTrue(title and recommendation)
                self.assertNotIn('malicioso', (title + recommendation).replace('não quer dizer malicioso', ''))
        # An open port alone is never a confirmed problem, nor an alerting severity by default.
        for rule_id, (severity, basis, *_rest) in NETWORK_RULES.items():
            if basis == 'a investigar':
                self.assertNotIn(severity, ('Crítica', 'Alta'), rule_id)

    def test_observed_flags_become_findings_with_their_port(self):
        nas = device('192.168.0.5', [21, 23, 443, 445, 3389], services=[
            (21, 'vsFTPd 3.0.5', '', ['ftp_no_tls']), (23, None, '', ['telnet']),
            (443, 'lighttpd', 'Certificado de nas.example; venceu em 2021-01-01',
             ['cert_expired', 'cert_self_signed', 'tls', 'tls_legacy']),
            (445, None, 'Aceita SMBv1', ['smb1']), (3389, None, 'Aceitou conexão com TLS sem exigir NLA',
                                                      ['rdp_nla_not_required'])])
        found = network_findings(scan(nas))
        self.assertEqual(rules_of(found), [('net.cert_expired', 443), ('net.cert_self_signed', 443),
                                           ('net.ftp_no_tls', 21), ('net.rdp_no_nla', 3389), ('net.smb1', 445),
                                           ('net.telnet', 23), ('net.tls_legacy', 443)])
        by_rule = {f['rule_id']: f for f in found}
        self.assertEqual({by_rule[r]['severity'] for r in ('net.telnet', 'net.ftp_no_tls', 'net.smb1', 'net.rdp_no_nla')},
                         {'Alta'})
        self.assertEqual(by_rule['net.rdp_no_nla']['evidence'], 'Aceitou conexão com TLS sem exigir NLA')
        self.assertTrue(all(f['basis'] == 'observado' for f in found))
        # Sorted by severity first.
        self.assertEqual([f['severity'] for f in found],
                         sorted((f['severity'] for f in found), key=NETWORK_SEVERITY_ORDER.index))

    def test_open_ports_alone_are_to_investigate_and_v1_devices_still_get_them(self):
        server = device('192.168.0.20', [23, 1883, 3306, 3389, 5900, 6379, 8291, 37777],
                        services=[(3306, 'MySQL 8.0.36', '', [])])
        found = network_findings(scan(server))
        self.assertEqual(rules_of(found), [('net.camera', 37777), ('net.database', 3306), ('net.database', 6379),
                                           ('net.mqtt_cleartext', 1883), ('net.remote_admin', 3389),
                                           ('net.remote_admin', 5900), ('net.remote_admin', 8291),
                                           ('net.telnet_port', 23)])
        self.assertTrue(all(f['basis'] == 'a investigar' for f in found))
        mysql = next(f for f in found if f['port'] == 3306)
        self.assertIn('MySQL 8.0.36', mysql['evidence'])
        legacy = dict(device('192.168.0.21', [3306]))
        del legacy['services'], legacy['basis'], legacy['os_confidence'], legacy['type_confidence']
        self.assertEqual(rules_of(network_findings(scan(legacy))), [('net.database', 3306)])
        # RDP that proved NLA is only a low, observed note.
        nla = device('192.168.0.22', [3389], services=[(3389, None, '', ['rdp_nla_required'])])
        self.assertEqual([(f['rule_id'], f['severity']) for f in network_findings(scan(nla))],
                         [('net.rdp_open', 'Baixa')])

    def test_devices_not_answering_and_harmless_ports_give_nothing(self):
        found = network_findings(scan(device('192.168.0.30', [3306, 23], active=False),
                                      device('192.168.0.31', [80, 443, 631, 9100]),
                                      device('192.168.0.32')))
        self.assertEqual(found, [])

    def test_recent_changes(self):
        reference = datetime.fromisoformat(COMPLETED)
        db = device('192.168.0.40', [3306], mac='aa:bb:cc:00:00:28')
        stranger = device('192.168.0.41', [], mac='aa:bb:cc:00:00:29', vendor='Fabricante Z')
        named = device('192.168.0.42', [], mac='aa:bb:cc:00:00:2a', hostname='impressora.lan')
        gone = device('192.168.0.43', [], mac='aa:bb:cc:00:00:2b', active=False)

        def event(kind, asset, days_ago, **detail):
            return {'kind': kind, 'occurred_at': (reference - timedelta(days=days_ago)).isoformat(), 'ip': None,
                    'asset': asset, 'detail': detail}
        events = [event('port_opened', 'aa:bb:cc:00:00:28', 1, port=3306),
                  event('port_opened', 'aa:bb:cc:00:00:28', 2, port=3306),  # same change once
                  event('port_opened', 'aa:bb:cc:00:00:28', 1, port=80),
                  event('port_opened', 'aa:bb:cc:00:00:28', 1, port=5432),  # closed again since
                  event('new_device', 'aa:bb:cc:00:00:29', 3),
                  event('new_device', 'aa:bb:cc:00:00:2a', 3),
                  event('new_device', 'aa:bb:cc:00:00:2b', 3),
                  event('port_opened', 'aa:bb:cc:00:00:28', 9, port=3306)]
        found = network_findings(scan(db, stranger, named, gone), events)
        self.assertEqual([(f['rule_id'], f['ip'], f['port']) for f in found if f['basis'] == 'mudança'],
                         [('net.new_admin_port', '192.168.0.40', 3306),
                          ('net.new_unknown_device', '192.168.0.41', None)])
        unknown = next(f for f in found if f['rule_id'] == 'net.new_unknown_device')
        self.assertEqual(unknown['severity'], 'Informativa')
        self.assertIn('Fabricante Z', unknown['evidence'])
        # Outside the window (0 days) the changes no longer count.
        self.assertEqual(network_findings(scan(db), events, recent_days=0), network_findings(scan(db)))


def flagged_audit():
    data = scan_fixtures.audit()
    data['devices'][0].update(open_ports=[23, 80, 443],
                              service_details=[{'port': 23, 'name': 'Telnet', 'product': '', 'detail': '', 'flags': ['telnet']},
                                               {'port': 443, 'name': 'HTTPS', 'product': '', 'detail': '',
                                                'flags': ['cert_self_signed', 'tls']}])
    return data


class DashboardAndAlertTests(maintenance.MaintenanceFixture):
    config = maintenance.AlertTests.config

    async def asyncSetUp(self):
        await maintenance.MaintenanceFixture.asyncSetUp(self)
        temporary = tempfile.TemporaryDirectory(prefix='berga-net-alerts-fictional-')
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name).resolve()
        os.chmod(self.temp, 0o700)
        initialize_network(self.repository)
        save_network_scan(self.repository, *network_scan_from_audit(flagged_audit(), self.principal.agent_id),
                          self.principal)

    async def test_dashboard_lists_findings_per_device_and_in_metadata(self):
        response = await self.client.get('/dashboard/v1/clients/' + self.principal.client_id + '/network',
                                         headers=self.headers, params={'limit': 50})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        meta = body['metadata']
        self.assertEqual([(f['rule_id'], f['ip'], f['port'], f['basis']) for f in meta['findings']],
                         [('net.telnet', '192.168.0.1', 23, 'observado'),
                          ('net.cert_self_signed', '192.168.0.1', 443, 'observado')])
        self.assertEqual(meta['finding_counts'], {'Crítica': 0, 'Alta': 1, 'Média': 0, 'Baixa': 0, 'Informativa': 1})
        router = next(item for item in body['items'] if item['ip'] == '192.168.0.1')
        self.assertEqual(router['findings'], [{'rule_id': 'net.telnet', 'severity': 'Alta', 'port': 23},
                                              {'rule_id': 'net.cert_self_signed', 'severity': 'Informativa',
                                               'port': 443}])

    async def test_alerts_carry_network_findings_at_alerting_severity(self):
        alerts = [a for a in admin.collect_alerts(self.repository, self.config(), now=self.reference)
                  if a['kind'] == 'network_finding']
        self.assertEqual([(a['rule_id'], a['ip'], a['port'], a['severity']) for a in alerts],
                         [('net.telnet', '192.168.0.1', 23, 'Alta')])
        self.assertEqual(alerts[0]['key'], f"network:{self.principal.client_id}:aa:bb:cc:00:00:01:net.telnet:23")
        body = admin._email_body(alerts)
        self.assertIn('Rede, Alta: Telnet sem criptografia ativo em 192.168.0.1 porta 23', body)
        self.assertIn('O que fazer: Desative o Telnet', body)
        wider = [a for a in admin.collect_alerts(self.repository, self.config(alert_severities=('Alta', 'Informativa')),
                                                 now=self.reference) if a['kind'] == 'network_finding']
        self.assertEqual(len(wider), 2)
        self.assertEqual([a for a in admin.collect_alerts(self.repository, self.config(alert_severities=('Crítica',)),
                                                          now=self.reference) if a['kind'] == 'network_finding'], [])
        # The webhook payload never carries device inventory beyond the finding itself.
        self.assertNotIn('services', json.dumps(alerts))


if __name__ == '__main__':
    unittest.main(verbosity=2)
