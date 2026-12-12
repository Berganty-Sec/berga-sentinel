"""Richer device identification (network_scan.v2): banners, TLS certificate, RDP NLA, OS score.

Fictitious data only; every socket is an in-memory double (the harness forbids connects).
"""
import base64
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import test_backend_dashboard as dashboard_fixtures
import test_network_scans as scan_fixtures
from test_collectors_offline import FakeSocket
from berga_sentinel.agent import models as agent_models
from berga_sentinel.agent.delivery import send_network_scan
from berga_sentinel.agent.models import (NETWORK_SCAN_SCHEMA, NETWORK_SCAN_SCHEMA_V2, canonical_network_scan,
                                         network_scan_from_audit, validate_network_scan)
from berga_sentinel.backend.authenticated_storage import initialize_network, save_network_scan
from berga_sentinel.config import DEFAULT_CONFIG
from berga_sentinel.fingerprints import classify_device, identification_basis, infer_operating_system
from berga_sentinel.models import Device, Evidence
from berga_sentinel import service_fingerprint
from berga_sentinel.service_catalog import COMMON_PORTS
from berga_sentinel.service_fingerprint import (RDP_NEGOTIATION_REQUEST, SERVICE_FLAGS, _http_head, _probe_one,
                                                _probe_rdp, _read_banner, certificate_summary, page_title,
                                                service_summaries)

AGENT = scan_fixtures.AGENT
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
# Fictitious certificates made for these tests: one self-signed (printer.example, valid
# until 2036), one issued by "CA Exemplo" to nas.example that expired on 2021-01-01.
SELF_SIGNED = base64.b64decode(
    'MIIBwjCCAWmgAwIBAgIUf3rpDMJHuNmln+JTVZNmXX2NsTAwCgYIKoZIzj0EAwIwNzEbMBkGA1UECgwSSW1wcmVzc29yYSBFeGVtcGxvMRgw'
    'FgYDVQQDDA9wcmludGVyLmV4YW1wbGUwHhcNMjYxMjEyMTg0ODE0WhcNMzYxMjA5MTg0ODE0WjA3MRswGQYDVQQKDBJJbXByZXNzb3JhIEV4'
    'ZW1wbG8xGDAWBgNVBAMMD3ByaW50ZXIuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPsiH3hOyhGq5Sk1StJsrMt722agFPqz'
    'Z7wONRsmHQqjExkcOFhk8S+3/k6/1Lw7OsAt/sYXIR1bIcfaKCggFA2jUzBRMB0GA1UdDgQWBBSaV6dV+m1cBKAK+7P0ChYUWXCzojAfBgNV'
    'HSMEGDAWgBSaV6dV+m1cBKAK+7P0ChYUWXCzojAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIHT4PoXMBrYk6DL7o9j/D0la'
    'Ns+ETO9iopOYJ1KmU58WAiBic0hNA9bc1PsrCuDJmL3EyCc+ri2SlCX8ecf89a5lWw==')
EXPIRED = base64.b64decode(
    'MIIBMTCB2KADAgECAgEHMAoGCCqGSM49BAMCMC8xEzARBgNVBAoMCkNBIEV4ZW1wbG8xGDAWBgNVBAMMD0NBIEV4ZW1wbG8gUmFpejAeFw0y'
    'MDAxMDEwMDAwMDBaFw0yMTAxMDEwMDAwMDBaMBYxFDASBgNVBAMMC25hcy5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE96It'
    'I0h14H/0cn5Ytx4t6iRwECRCqYvhgnIzhCDAT3tnlFUilQ6bzgd0si+EJzx7fT8OchDrQtYNqRS6HIB40zAKBggqhkjOPQQDAgNIADBFAiEA'
    'njXKPy6FsuAVPqq1rn6/Qz/3jnjortHs1sdLd1cxGgECIA/BkqEbo5cS5+eaIlFCXDi0I1k27W/3mr+ZeZNQgP1u')


def evidence(kind, value, port=None, **details):
    item = Evidence(kind, value, 'teste', technical_details=dict(details))
    if port is not None:
        item.technical_details['port'] = port
    return item


def rdp_reply(kind, value):
    """TPKT + X.224 connection confirm + RDP negotiation response or failure."""
    return bytes.fromhex('03000013' '0ed00000123400') + bytes([kind, 0, 8, 0]) + value.to_bytes(4, 'little')


class ProbeTests(unittest.TestCase):
    def probe(self, function, responses, *args):
        sock = FakeSocket(responses)
        with patch('berga_sentinel.service_fingerprint.socket.create_connection', return_value=sock) as connect:
            result = function(Device('192.168.0.50'), *args)
        return result, sock, connect

    def test_catalog_has_the_new_ports_and_every_probed_port_is_listed(self):
        for port in (8291, 37777, 34567, 1883, 8883, 27017, 6379, 8554, 7547, 1521):
            self.assertIn(port, COMMON_PORTS)
        self.assertTrue(service_fingerprint.PROBED_PORTS <= set(COMMON_PORTS))
        self.assertEqual(set(DEFAULT_CONFIG.scan.ports), set(COMMON_PORTS))
        # The server accepts exactly the flags the auditor can produce.
        self.assertEqual(set(SERVICE_FLAGS), agent_models.SERVICE_FLAGS)

    def test_rdp_negotiation_reads_whether_nla_is_required(self):
        cases = [(rdp_reply(3, 5), 'rdp.nla_required'), (rdp_reply(2, 1), 'rdp.nla_not_required'),
                 (rdp_reply(3, 2), 'rdp.nla_not_required'), (bytes.fromhex('0300000b06d00000123400'),
                                                             'rdp.nla_not_required')]
        for reply, kind in cases:
            with self.subTest(kind=kind, reply=reply.hex()):
                result, sock, connect = self.probe(_probe_rdp, [reply])
                self.assertEqual([item.kind for item in result], [kind])
                self.assertEqual(result[0].technical_details['port'], 3389)
                # Only the X.224 connection request a client sends first; no login follows.
                self.assertEqual(sock.sent, [RDP_NEGOTIATION_REQUEST])
                self.assertEqual(connect.call_args[0][0], ('192.168.0.50', 3389))
        self.assertEqual(len(RDP_NEGOTIATION_REQUEST), 19)
        for reply in (b'', b'HTTP/1.1 400', rdp_reply(3, 1)):
            with self.subTest(reply=reply):
                self.assertEqual(self.probe(_probe_rdp, [reply])[0], [])

    def test_mysql_and_vnc_greetings_become_products_without_sending_anything(self):
        mysql = b'\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00\x08\x00\x00\x00'
        mariadb = b'\x4a\x00\x00\x00\x0a5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\x00rest'
        refused = b'\x45\x00\x00\x00\xffj\x04Host is not allowed'
        for port, data, product in ((3306, mysql, 'MySQL 8.0.36-0ubuntu0.22.04.1'),
                                    (3306, mariadb, 'MariaDB 10.6.12'),
                                    (3306, refused, 'MySQL/MariaDB (recusou conexões deste computador)'),
                                    (5900, b'RFB 003.008\n', 'VNC (protocolo RFB 3.8)')):
            with self.subTest(product=product):
                result, sock, _ = self.probe(_read_banner, [data], port)
                self.assertEqual([(item.kind, item.value) for item in result], [('service.product', product)])
                self.assertEqual(sock.sent, [])

    def test_http_probe_keeps_status_identifying_headers_and_page_title(self):
        page = (b'HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nSet-Cookie: secret=1\r\n'
                b'WWW-Authenticate: Basic realm="NVR"\r\n\r\n<html><head><title> NVR &amp; C\xc3\xa2meras </title>')
        result, sock, _ = self.probe(_http_head, [page], 8080, False)
        kinds = {item.kind: item.value for item in result}
        self.assertEqual(kinds['http.title'], 'NVR & Câmeras')
        self.assertEqual(kinds['http.header.server'], 'lighttpd/1.4.59')
        self.assertIn('http.header.www-authenticate', kinds)
        self.assertNotIn('secret=1', json.dumps([item.value for item in result]))
        self.assertTrue(all(item.technical_details['port'] == 8080 for item in result))
        self.assertEqual(len(sock.sent), 1)
        self.assertEqual(page_title(b'<p>no title</p>'), '')
        self.assertEqual(len(page_title(b'<title>' + b'x' * 500 + b'</title>')), 120)

    def test_certificate_summary_reads_holder_issuer_and_validity(self):
        own = certificate_summary(SELF_SIGNED, NOW)
        self.assertEqual((own['subject'], own['self_signed'], own['expired']), ('printer.example', True, False))
        self.assertEqual(own['text'], 'Certificado de printer.example; autoassinado; vence em 2036-12-09')
        old = certificate_summary(EXPIRED, NOW)
        self.assertEqual((old['subject'], old['self_signed'], old['expired']), ('nas.example', False, True))
        self.assertEqual(old['text'], 'Certificado de nas.example; emitido por CA Exemplo; venceu em 2021-01-01')
        for broken in (b'', b'\x30\x82\xff\xff', SELF_SIGNED[:100], b'\x30\x03\x02\x01\x01'):
            with self.subTest(broken=broken[:8]):
                self.assertEqual(certificate_summary(broken, NOW), {})

    def test_dispatch_covers_new_probes_and_leaves_silent_ports_alone(self):
        for port, target in ((3389, '_probe_rdp'), (3306, '_read_banner'), (5900, '_read_banner'),
                             (7547, '_http_head'), (5001, '_http_head')):
            with self.subTest(port=port), patch.object(service_fingerprint, target, return_value=[]) as probe, \
                    patch.object(service_fingerprint, '_probe_legacy_tls', return_value=None):
                _probe_one(Device('192.168.0.50'), port)
                probe.assert_called_once()
        # Databases and brokers that only answer to commands are never sent anything.
        for port in (6379, 27017, 1883, 8291, 37777):
            with self.subTest(port=port), \
                    patch('berga_sentinel.service_fingerprint.socket.create_connection') as connect:
                self.assertEqual(_probe_one(Device('192.168.0.50'), port), [])
                connect.assert_not_called()


class SummaryAndScoreTests(unittest.TestCase):
    def test_service_summaries_combine_evidence_per_open_port_with_closed_flags(self):
        device = Device('192.168.0.20', open_ports=[22, 443, 445, 3389, 23, 21, 6379], evidence=[
            evidence('service.banner', 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6', 22),
            evidence('tls.negotiated', 'TLSv1.2 / ECDHE-RSA-AES128-GCM-SHA256', 443),
            evidence('tls.legacy_version', 'TLSv1', 443),
            evidence('tls.certificate', 'Certificado de nas.example; autoassinado', 443, self_signed=True, expired=True),
            evidence('http.title', 'Painel do NAS', 443),
            evidence('smb.smb1_supported', 'aceitou', 445),
            evidence('rdp.nla_not_required', 'Aceitou conexão com TLS sem exigir NLA', 3389),
            evidence('service.telnet_protocol', 'negociação', 23),
            evidence('ftp.features', '211-Features\n PASV\n211 End', 21),
            evidence('service.banner', '220 (vsFTPd 3.0.5)', 21),
            evidence('tls.negotiated', 'TLSv1.3 / x', 8443),  # port not open: ignored
        ])
        summary = {item['port']: item for item in service_summaries(device)}
        self.assertEqual(sorted(summary), [21, 22, 23, 443, 445, 3389, 6379])
        self.assertEqual(summary[22]['product'], 'OpenSSH 8.9p1 (Ubuntu)')
        self.assertEqual(summary[21]['product'], '(vsFTPd 3.0.5)')
        self.assertEqual(summary[21]['flags'], ['ftp_no_tls'])
        self.assertEqual(summary[443]['flags'], ['cert_expired', 'cert_self_signed', 'tls', 'tls_legacy'])
        self.assertIn('Página: Painel do NAS', summary[443]['detail'])
        self.assertEqual((summary[445]['flags'], summary[3389]['flags'], summary[23]['flags']),
                         (['smb1'], ['rdp_nla_not_required'], ['telnet']))
        self.assertEqual(summary[6379], {'port': 6379, 'name': 'Redis', 'product': '', 'detail': '', 'flags': []})
        for item in summary.values():
            self.assertLessEqual(set(item['flags']), set(SERVICE_FLAGS))

    def test_operating_system_score_needs_converging_evidence(self):
        windows = Device('192.168.0.10', hostname='DESKTOP-AB12CD3', open_ports=[135, 445],
                         evidence=[evidence('rdp.nla_required', 'exige NLA', 3389)])
        system, confidence, reasons = infer_operating_system(windows)
        self.assertEqual(system, 'Windows')
        self.assertGreaterEqual(confidence, 0.8)
        self.assertTrue(any('DESKTOP-AB12CD3' in reason for reason in reasons))
        ubuntu = Device('192.168.0.30', open_ports=[22], evidence=[
            evidence('service.banner', 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5', 22),
            evidence('os.ttl_hint', 'TTL observado=64; pista=Provável Linux/Unix')])
        self.assertEqual(infer_operating_system(ubuntu)[0], 'Linux (Ubuntu)')
        mikrotik = Device('192.168.0.1', open_ports=[8291, 22], evidence=[evidence('service.banner', 'SSH-2.0-ROSSSH', 22)])
        self.assertEqual(infer_operating_system(mikrotik)[0], 'RouterOS (MikroTik)')
        iphone = Device('192.168.0.44', hostname='iPhone-de-Ana', mac_address='7a:11:22:00:00:02')
        self.assertEqual(infer_operating_system(iphone)[0], 'iOS')
        # Weak or conflicting evidence: nothing is invented.
        only_ttl = Device('192.168.0.60', evidence=[evidence('os.ttl_hint', 'TTL observado=128; pista=Provável Windows')])
        self.assertEqual(infer_operating_system(only_ttl), ('', 0.0, []))
        conflicting = Device('192.168.0.61', hostname='iPhone-de-Ana', open_ports=[135, 445],
                             evidence=[evidence('rdp.nla_required', 'exige NLA', 3389)])
        self.assertEqual(infer_operating_system(conflicting), ('', 0.0, []))
        self.assertEqual(infer_operating_system(Device('192.168.0.62')), ('', 0.0, []))

    def test_identification_basis_lists_observed_facts_only(self):
        device = Device('192.168.0.20', hostname='HP LaserJet Pro M404', mac_vendor='Hewlett Packard',
                        open_ports=[80, 631, 9100], evidence=[
                            evidence('announce.upnp.manufacturer', 'HP'),
                            evidence('announce.upnp.modelname', 'LaserJet Pro M404'),
                            evidence('mdns.name', 'HP LaserJet Pro M404'),
                            evidence('announce.mdns.service', '_ipp._tcp'),
                            evidence('http.title', 'HP LaserJet Pro M404', 80)])
        device.service_details = service_summaries(device)
        basis = identification_basis(device)
        self.assertEqual(basis[0], 'Anuncia fabricante/modelo: HP LaserJet Pro M404')
        self.assertIn('Nome mDNS: HP LaserJet Pro M404', basis)
        self.assertIn('Serviços anunciados: _ipp._tcp', basis)
        self.assertIn('Portas abertas: 80, 631, 9100', basis)
        self.assertIn('Fabricante da placa de rede: Hewlett Packard', basis)
        self.assertLessEqual(len(basis), 8)
        hidden = Device('192.168.0.70', mac_address='da:a1:19:00:00:28',
                        mac_vendor='MAC local/aleatório; fabricante não pode ser inferido por OUI')
        self.assertEqual(identification_basis(hidden), ['MAC privado (aleatório), típico de celular ou notebook moderno'])

    def test_collect_network_evidence_fills_identification_fields(self):
        from berga_sentinel.evidence import collect_network_evidence
        from berga_sentinel.inventory import build_inventory
        from berga_sentinel.models import ScanObservation, ScanSnapshot
        observation = ScanObservation('192.168.0.10', True, mac_address='04:7c:16:11:22:33',
                                      discovery_methods=['ARP', 'TCP'], open_ports=[135, 445, 3389],
                                      hostname='DESKTOP-AB12CD3', hostname_source='NetBIOS')
        snapshot = ScanSnapshot('192.168.0.0/24', NOW.isoformat(), addresses_scanned=254, observations=[observation],
                                local_ipv4='192.168.0.5', gateway='192.168.0.1', interface_name='Ethernet',
                                prefix_length=24)
        result = build_inventory(snapshot, audit_id='a1b2c3d4e5f6')

        def fingerprints(devices, *_args):
            devices[0].evidence.append(evidence('rdp.nla_required', 'exige NLA', 3389))
        with patch('berga_sentinel.evidence.collect_service_fingerprints', side_effect=fingerprints):
            collect_network_evidence(result, snapshot)
        device = result.devices[0]
        self.assertEqual((device.operating_system, device.device_type), ('Windows', 'Windows provável'))
        self.assertGreaterEqual(device.operating_system_confidence, 0.8)
        self.assertEqual([s['port'] for s in device.service_details], [135, 445, 3389])
        self.assertEqual(device.service_details[2]['flags'], ['rdp_nla_required'])
        self.assertIn('Nome NetBIOS: DESKTOP-AB12CD3', device.identification_basis)
        self.assertIn('operating_system', device.attribute_provenance)


def v2_audit():
    data = scan_fixtures.audit()
    router = data['devices'][0]
    router.update(operating_system_confidence=0.82, device_type_confidence=0.95,
                  identification_basis=['Portas abertas: 80, 443', 'Portas abertas: 80, 443', '', 'Fabricante: X\x85'],
                  service_details=[{'port': 443, 'name': 'HTTPS', 'product': 'lighttpd', 'detail': 'TLSv1.2',
                                    'flags': ['tls', 'cert_self_signed', 'unknown_flag']},
                                   {'port': 80, 'name': 'HTTP', 'product': '', 'detail': 'Página: Roteador',
                                    'flags': []},
                                   {'port': 8080, 'name': 'HTTP-alt', 'product': 'x', 'detail': '', 'flags': []},
                                   'not a dict'])
    data['devices'][2]['operating_system_confidence'] = 0.35  # no os_hint: dropped
    return data


class ContractV2Tests(unittest.TestCase):
    def test_v2_adds_identification_and_keeps_the_scan_id(self):
        scan, content = network_scan_from_audit(v2_audit(), AGENT)
        self.assertEqual(scan['schema_version'], NETWORK_SCAN_SCHEMA_V2)
        router, auditor, phone = scan['devices']
        self.assertEqual((router['os_confidence'], router['type_confidence']), (82, 95))
        self.assertEqual(router['basis'], ['Portas abertas: 80, 443', 'Fabricante: X'])
        self.assertEqual(router['services'], [
            {'port': 80, 'name': 'HTTP', 'product': None, 'detail': 'Página: Roteador', 'flags': []},
            {'port': 443, 'name': 'HTTPS', 'product': 'lighttpd', 'detail': 'TLSv1.2',
             'flags': ['cert_self_signed', 'tls']}])
        self.assertEqual((phone['os_confidence'], phone['basis'], phone['services']), (None, [], []))
        self.assertIsNone(auditor['type_confidence'])  # no device type, no confidence
        self.assertEqual(json.loads(content), scan)
        v1, _ = network_scan_from_audit(v2_audit(), AGENT, NETWORK_SCAN_SCHEMA)
        self.assertEqual(v1['scan_id'], scan['scan_id'])
        self.assertNotIn('services', v1['devices'][0])
        with self.assertRaises(ValueError):
            network_scan_from_audit(v2_audit(), AGENT, 'network_scan.v9')

    def test_v2_validation_is_strict(self):
        scan, _ = network_scan_from_audit(v2_audit(), AGENT)

        def broken(change):
            raw = json.loads(json.dumps(scan))
            change(raw['devices'][0])
            return raw
        cases = {
            'confidence over 100': lambda d: d.update(os_confidence=101),
            'confidence bool': lambda d: d.update(type_confidence=True),
            'confidence float': lambda d: d.update(os_confidence=82.5),
            'confidence without system': lambda d: d.update(os_hint=None),
            'unknown flag': lambda d: d['services'][0].update(flags=['exploit']),
            'unsorted flags': lambda d: d['services'][1].update(flags=['tls', 'cert_self_signed']),
            'service on closed port': lambda d: d['services'][0].update(port=22),
            'services out of order': lambda d: d.update(services=list(reversed(d['services']))),
            'extra service key': lambda d: d['services'][0].update(banner='raw'),
            'too many basis facts': lambda d: d.update(basis=[f'fato {n}' for n in range(9)]),
            'repeated basis': lambda d: d.update(basis=['a', 'a']),
            'control character': lambda d: d['services'][0].update(detail='a\x07b'),
            'missing v2 key': lambda d: d.pop('basis'),
            'raw banner key': lambda d: d.update(banner='SSH-2.0'),
        }
        for name, change in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                validate_network_scan(broken(change))
        # A v1 scan never carries the v2 keys, and a v2 scan always does.
        v1 = json.loads(json.dumps(scan))
        v1['schema_version'] = NETWORK_SCAN_SCHEMA
        with self.assertRaises(ValueError):
            validate_network_scan(v1)
        canonical_network_scan(scan)


class DeliveryFallbackTests(unittest.TestCase):
    setUp = scan_fixtures.ClientTests.setUp
    receipt = scan_fixtures.ClientTests.receipt

    def test_server_without_v2_gets_the_same_scan_as_v1_once(self):
        bodies = []
        v1, v1_content = network_scan_from_audit(v2_audit(), AGENT, NETWORK_SCAN_SCHEMA)

        def requester(url, thumbprint, **kwargs):
            bodies.append(json.loads(kwargs['body']))
            if len(bodies) == 1:
                return 422, b'{"detail":"Invalid network scan"}'
            return 201, json.dumps(self.receipt(v1, v1_content)).encode()
        receipt = send_network_scan(self.config, v2_audit(), requester=requester)
        self.assertEqual([b['schema_version'] for b in bodies], [NETWORK_SCAN_SCHEMA_V2, NETWORK_SCAN_SCHEMA])
        self.assertEqual(bodies[0]['scan_id'], bodies[1]['scan_id'])
        self.assertEqual(receipt['scan_id'], v1['scan_id'])
        # A second refusal is final (no loop).
        with self.assertRaises(Exception):
            send_network_scan(self.config, v2_audit(), requester=lambda *a, **k: (422, b''))

    def test_updated_server_takes_v2_in_one_request(self):
        scan, content = network_scan_from_audit(v2_audit(), AGENT)
        calls = []

        def requester(url, thumbprint, **kwargs):
            calls.append(kwargs['body'])
            return 201, json.dumps(self.receipt(scan, content)).encode()
        send_network_scan(self.config, v2_audit(), requester=requester)
        self.assertEqual(calls, [content])


class DashboardV2Tests(unittest.IsolatedAsyncioTestCase):
    register = dashboard_fixtures.DashboardTests.register
    persist = dashboard_fixtures.DashboardTests.persist
    source = dashboard_fixtures.DashboardTests.source
    seed = dashboard_fixtures.DashboardTests.seed
    make_app = dashboard_fixtures.DashboardTests.make_app

    async def asyncSetUp(self):
        await dashboard_fixtures.DashboardTests.asyncSetUp(self)
        self.url = '/dashboard/v1/clients/' + self.principal.client_id + '/network'
        initialize_network(self.repository)

    async def test_v2_details_reach_the_network_tab_and_v1_devices_get_empty_defaults(self):
        old = scan_fixtures.audit(audit_id='aaaaaaaaaaaa', completed_at='2026-12-09T19:00:00+00:00',
                                  started_at='2026-12-09T18:59:00+00:00')
        old['devices'].append({**old['devices'][2], 'ip': '192.168.0.40', 'mac_address': 'aa:bb:cc:00:00:28',
                               'is_active': True, 'discovered_by': ['ARP']})
        save_network_scan(self.repository, *network_scan_from_audit(old, self.principal.agent_id, NETWORK_SCAN_SCHEMA),
                          self.principal)
        save_network_scan(self.repository, *network_scan_from_audit(v2_audit(), self.principal.agent_id), self.principal)
        response = await self.client.get(self.url, headers=self.headers, params={'limit': 50})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body['metadata']['scan_schema'], NETWORK_SCAN_SCHEMA_V2)
        by_ip = {item['ip']: item for item in body['items']}
        router = by_ip['192.168.0.1']
        self.assertEqual((router['os_confidence'], router['type_confidence']), (82, 95))
        self.assertEqual([s['port'] for s in router['services']], [80, 443])
        offline = by_ip['192.168.0.40']
        self.assertEqual((offline['presence'], offline['services'], offline['basis'], offline['os_confidence']),
                         ('offline', [], [], None))


if __name__ == '__main__':
    unittest.main(verbosity=2)
