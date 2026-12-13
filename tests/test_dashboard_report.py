"""Per-client PDF report: authorization, content, parity with the dashboard cards, limits."""
import base64
from datetime import timedelta, timezone
import json
import os
from pathlib import Path
import re
import unittest
import zlib

import copy
from datetime import datetime
from uuid import uuid4

import test_agent as agent_fixtures
import test_backend_dashboard as dashboard_fixtures
import test_network_scans as network_fixtures
from berga_sentinel.agent.models import network_scan_from_audit, timestamp
from berga_sentinel.backend import authenticated_storage
from berga_sentinel.backend.authenticated_storage import initialize_network
from berga_sentinel.backend.models import AgentPrincipal
from berga_sentinel.backend import dashboard_report as report
from berga_sentinel.backend.dashboard_queries import InvalidDashboardRequest
from berga_sentinel.backend.operator_storage import PERMISSIONS


ROOT = Path(__file__).resolve().parents[1]
PARITY = json.loads((ROOT / 'tests/fixtures/security_controls_parity.json').read_text(encoding='utf-8'))


def pdf_text(content):
    """Visible text of a reportlab PDF: inflate every content stream and join its string operands."""
    texts = []
    for match in re.finditer(rb'>>\s*stream\r?\n(.*?)endstream', content, re.S):
        try:
            raw = zlib.decompress(base64.a85decode(match.group(1).strip(), adobe=True))
        except ValueError:
            continue
        for literal in re.findall(rb'\((.*?)(?<!\\)\)\s*Tj', raw, re.S):
            text = literal.replace(rb'\(', b'(').replace(rb'\)', b')').replace(rb'\\', b'\\')
            texts.append(re.sub(rb'\\(\d{3})', lambda m: bytes([int(m.group(1), 8)]), text).decode('cp1252'))
    return ' '.join(texts)


class ParityTests(unittest.TestCase):
    """Same tone, status and details as securityControls() in frontend/core.js (core.test.mjs reads the same file)."""

    def test_every_fixture_case_matches_the_dashboard_cards(self):
        self.assertGreaterEqual(len(PARITY['cases']), 10)
        for case in PARITY['cases']:
            with self.subTest(case=case['name']):
                result = report.security_controls(case['analysis'], timezone.utc)
                self.assertEqual([{k: c[k] for k in ('id', 'tone', 'status', 'details')} for c in result['controls']],
                                 case['expected']['controls'])
                self.assertEqual([result[k] for k in ('ok', 'alert', 'unknown')],
                                 [case['expected'][k] for k in ('ok', 'alert', 'unknown')])

    def test_tone_and_status_do_not_depend_on_the_viewer_offset_for_midday_fixtures(self):
        for minutes in (-180, 120):
            tz = timezone(timedelta(minutes=minutes))
            for case in PARITY['cases']:
                with self.subTest(case=case['name'], offset=minutes):
                    result = report.security_controls(case['analysis'], tz)
                    self.assertEqual([(c['tone'], c['status']) for c in result['controls']],
                                     [(c['tone'], c['status']) for c in case['expected']['controls']])

    def test_profile_and_formatting_follow_the_dashboard(self):
        self.assertEqual(report.bytes_text(1536), '1,5 KB')
        self.assertEqual(report.bytes_text(17179869184), '16 GB')
        self.assertEqual(report.bytes_text(1023.4 * 1024 ** 3), '1.023,4 GB')
        self.assertEqual(report.duration_text(90061), '1 d 1 h')
        self.assertEqual(report.adapter_type('Ethernet 2', 'VirtualBox Host-Only Ethernet Adapter'), 'Virtual')
        self.assertEqual(report.adapter_type('Wi-Fi', 'Intel(R) Wi-Fi 6 AX201'), 'Wi-Fi')
        at = '2026-12-10T12:00:00+00:00'
        items = [{'field': 'identity.hostname', 'value': 'PC-01', 'status': 'ok', 'source': 's', 'observed_at': at},
                 {'field': 'inventory.disks[0].name', 'value': 'C:', 'status': 'ok', 'source': 's', 'observed_at': at},
                 {'field': 'inventory.disks[0].total_bytes', 'value': 1000, 'status': 'ok', 'source': 's', 'observed_at': at},
                 {'field': 'inventory.disks[0].free_bytes', 'value': 50, 'status': 'ok', 'source': 's', 'observed_at': at},
                 {'field': 'inventory.cpu', 'value': None, 'status': 'collection_failed', 'collection_error': 'timeout',
                  'source': 's', 'observed_at': at}]
        profile = report.inventory_profile(items)
        self.assertEqual(profile['hostname'], 'PC-01')
        self.assertEqual(profile['disks'][0]['percent'], 95)
        self.assertTrue(profile['disks'][0]['low'])
        self.assertEqual(profile['gaps'], [{'field': 'inventory.cpu', 'label': 'Processador',
                                            'value': 'Falha na coleta · tempo esgotado'}])

    def test_rule_evidence_reads_in_portuguese(self):
        self.assertEqual(report.evidence_text('off'), 'desligado')
        self.assertEqual(report.evidence_text('pending'), 'pendente')
        self.assertEqual(report.evidence_text(False), 'não')
        self.assertEqual(report.evidence_text('Get-Thing: 3 itens'), 'Get-Thing: 3 itens')
        rules = (ROOT / 'src/berga_sentinel/rules.py').read_text(encoding='utf-8')
        states = set(re.findall(r'^\s{8}"([a-z_]+)": \(', rules[rules.index('HARDENING_RULES'):], re.M))
        self.assertTrue(states, 'hardening rule states not found')
        self.assertEqual(states - set(report.EVIDENCE_WORDS), set())

    def test_options_are_strict(self):
        self.assertEqual(report.report_options(' Acme  Ltda ', '-180'), ('Acme  Ltda', timezone(timedelta(minutes=-180))))
        self.assertEqual(report.report_options(None, None), (None, timezone.utc))
        self.assertEqual(report.report_options('', None)[0], None)
        for company, offset in (('x' * 81, None), ('a\nb', None), ('a\u202eb', None), (None, '900'),
                                (None, '+60'), (None, '1.5'), (None, '')):
            with self.subTest(company=company, offset=offset), self.assertRaises(InvalidDashboardRequest):
                report.report_options(company, offset)
        when = report.parse_instant('2026-12-10T12:00:00Z', timezone.utc)
        self.assertEqual(report.report_filename('Padaria São João Ltda.', 'a' * 36, when),
                         'relatorio-seguranca-padaria-sao-joao-ltda-20261210.pdf')
        self.assertEqual(report.report_filename(None, '0123abcd' + 'a' * 28, when),
                         'relatorio-seguranca-cliente-0123abcd-20261210.pdf')
        self.assertEqual(report.report_filename('???', '0123abcd' + 'a' * 28, when),
                         'relatorio-seguranca-cliente-0123abcd-20261210.pdf')


class InternalReadTests(unittest.IsolatedAsyncioTestCase):
    """The gateway's UDS reader accepts a PDF only on the report route, with a checked file name."""

    async def read(self, handler, *, report=True, max_bytes=8192):
        import httpx
        from types import SimpleNamespace
        from unittest.mock import patch
        from berga_sentinel.backend import gateway_api
        internal = object.__new__(gateway_api.InternalDashboard)
        internal.config = SimpleNamespace(api_socket=None, gateway_secret='d' * 64, request_timeout_seconds=5,
                                          max_response_bytes=max_bytes)
        internal.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        self.addAsyncCleanup(internal.client.aclose)
        session = {'issuer': 'https://idp.example.test', 'subject': 'fixture'}
        with patch.object(gateway_api, 'protected_socket'):
            if report:
                return await internal.read('/dashboard/v1/clients/x/report', [], session, report=True)
            return await internal.read('/dashboard/v1/clients/x/endpoints', [], session)

    async def test_pdf_passes_only_with_expected_headers_and_body(self):
        import httpx
        name = 'attachment; filename="relatorio-seguranca-acme-20261210.pdf"'
        seen = {}

        def pdf(request, body=b'%PDF-1.4 fixture', disposition=name, media='application/pdf'):
            seen['timeout'] = request.extensions['timeout']
            seen['accept'] = request.headers['accept']
            return httpx.Response(200, content=body, headers={'content-type': media, 'content-disposition': disposition})
        response = await self.read(pdf)
        self.assertEqual((response.status_code, response.media_type, response.headers['content-disposition']),
                         (200, 'application/pdf', name))
        self.assertEqual(seen['timeout']['read'], 25)
        self.assertEqual(seen['accept'], 'application/pdf, application/json')
        large = b'%PDF-' + b'0' * 20000  # above the JSON budget, below the report budget
        self.assertEqual(len((await self.read(lambda r: pdf(r, body=large))).body), len(large))
        for broken in (lambda r: pdf(r, disposition='attachment; filename="../../x.pdf"'),
                       lambda r: pdf(r, disposition='inline'),
                       lambda r: pdf(r, body=b'<html>not a pdf'),
                       lambda r: pdf(r, media='text/html')):
            with self.assertRaises(ValueError):
                await self.read(broken)
        with self.assertRaises(ValueError):
            await self.read(pdf, report=False)
        error = await self.read(lambda r: httpx.Response(404, json={'error': {'code': 'not_available'}}))
        self.assertEqual((error.status_code, error.media_type), (404, 'application/json'))


class ReportRouteTests(unittest.IsolatedAsyncioTestCase):
    """Runs on the dashboard fixture (one endpoint with Defender and UAC disabled, two findings)."""
    base = dashboard_fixtures.DashboardTests
    register, persist, source, seed = base.register, base.persist, base.source, base.seed
    asyncSetUp, make_app, path, get, collect_pages = (base.asyncSetUp, base.make_app, base.path, base.get,
                                                       base.collect_pages)

    def report_path(self, principal=None):
        return '/dashboard/v1/clients/' + (principal or self.principal).client_id + '/report'

    async def fetch(self, *, params=None, headers=None, principal=None):
        return await self.client.get(self.report_path(principal), params=params,
                                     headers=self.headers if headers is None else headers)

    async def test_report_is_a_pdf_with_controls_findings_and_inventory(self):
        response = await self.fetch(params={'company': 'Padaria São João', 'utc_offset': '-180'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers['content-type'], 'application/pdf')
        self.assertRegex(response.headers['content-disposition'],
                         r'^attachment; filename="relatorio-seguranca-padaria-sao-joao-\d{8}\.pdf"$')
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertTrue(response.content.startswith(b'%PDF-'))
        if os.environ.get('BERGA_REPORT_SAMPLE'):
            Path(os.environ['BERGA_REPORT_SAMPLE']).write_bytes(response.content)
        text = pdf_text(response.content)
        for expected in ('Padaria São João', 'RELATÓRIO DE SEGURANÇA', 'Resumo executivo', 'Controles por computador',
                         'Microsoft Defender', 'Antivírus desativado', 'Controle de Conta de Usuário (UAC)',
                         'Desativado', 'Firewall do Windows', 'Ativado em todos os perfis', 'Público: ativado · entrada bloqueada',
                         'Windows Defender ativo e atualizado', '3 contas ativas, 1 administradora',
                         'Achados das regras de análise',
                         'Dispositivos na rede', 'Metodologia e limitações', 'Página 1 de'):
            self.assertIn(expected, text)
        self.assertIn('1 registrado ', text)
        self.assertNotIn('1 registrados', text)
        flat = ' '.join(text.split())
        self.assertRegex(flat, r'\b1 computador\b')  # cover KPI in the singular
        self.assertNotRegex(flat, r'\b1 (computadores|verificações|pontos|achados das|dispositivos)\b')
        analysis = (await self.get('analyses/current')).json()['items'][0]
        self.assertEqual(len(analysis['findings']), 2)
        for finding in analysis['findings']:
            self.assertIn(finding['title'][:40], text)
        hostname = next(o['value'] for o in await self.collect_pages('inventory', limit=50)
                        if o['field'] == 'identity.hostname' and o['status'] == 'ok')
        self.assertIn(hostname, text)
        # The cover counts the same alerts as the dashboard cards.
        cards = report.security_controls(analysis, timezone(timedelta(minutes=-180)))
        self.assertGreaterEqual(cards['alert'], 2)
        self.assertIn(str(cards['alert']), text)

    async def test_report_requires_authentication_and_every_read_permission(self):
        self.assertEqual((await self.fetch(headers={})).status_code, 401)
        cross = await self.fetch(principal=self.other)
        self.assertEqual((cross.status_code, cross.json()), (404, {'schema_version': 'dashboard.v1',
                                                                  'error': {'code': 'not_available'}}))
        self.operators.revoke(self.operator_id, self.principal.client_id, 'worker:read')
        self.assertEqual((await self.fetch()).status_code, 200)
        for permission in ('endpoints:read', 'inventory:read', 'analyses:read'):
            self.operators.revoke(self.operator_id, self.principal.client_id, permission)
            self.assertEqual((await self.fetch()).status_code, 404, permission)
            self.operators.grant(self.operator_id, self.principal.client_id, frozenset({permission}))
        self.assertEqual(PERMISSIONS - {'worker:read'}, set(report.REPORT_PERMISSIONS))

    async def test_report_parameters_are_bounded(self):
        for params in ({'limit': '5'}, {'company': 'x' * 81}, {'utc_offset': '9999'}, {'company': 'a\x00b'}):
            response = await self.fetch(params=params)
            self.assertEqual((response.status_code, response.json()['error']['code']), (400, 'invalid_request'), params)
        response = await self.client.get(self.report_path() + '?company=a&company=b', headers=self.headers)
        self.assertEqual(response.status_code, 400)

    async def test_report_does_not_expose_secrets_or_raw_diagnostics(self):
        content = (await self.fetch()).content
        text = pdf_text(content)
        for private in (dashboard_fixtures.GATEWAY_KEY, dashboard_fixtures.CURSOR_KEY.hex(), self.principal.subject,
                        dashboard_fixtures.ISSUER, 'fixture-alice', 'lease_token', 'value_json', 'credential'):
            self.assertNotIn(private, text)
            self.assertNotIn(private.encode(), content)

    async def test_report_without_network_scan_or_analysis_says_so(self):
        text = pdf_text((await self.fetch()).content)
        self.assertIn('Nenhuma varredura de rede foi recebida', text)
        # A client whose endpoint never sent a processed snapshot still gets a valid, explicit report.
        self.operators.grant(self.operator_id, self.other.client_id, PERMISSIONS)
        other = await self.fetch(principal=self.other)
        self.assertEqual(other.status_code, 200)
        self.assertIn('Sem análise atual', pdf_text(other.content))

    def add_computer(self, hostname, **fixtures):
        """A second Windows endpoint of the same client, with its own processed and analysed snapshot."""
        data = copy.deepcopy(agent_fixtures.FIXTURES)
        data['identity']['hostname'] = hostname
        for name, value in fixtures.items():
            data[name] = {**data[name], **value} if isinstance(value, dict) else value
        item = agent_fixtures.snapshot(lambda name, config: copy.deepcopy(data[name]))
        principal = AgentPrincipal(uuid4().hex * 2, item.identity.agent_id.value, self.principal.client_id, str(uuid4()))
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (principal.agent_id, principal.client_id, principal.endpoint_id))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', (principal.subject, principal.agent_id))
            db.commit()
        self.seed(item, principal)
        self.reference = timestamp(item.completed_at) + timedelta(seconds=1)
        self.analyzer.analyze(principal, item.snapshot_id, reference_time=self.reference)
        return principal

    def store_scan(self, **changes):
        initialize_network(self.repository)
        scan, content = network_scan_from_audit(network_fixtures.audit(**changes), self.principal.agent_id)
        authenticated_storage.save_network_scan(self.repository, scan, content, self.principal)

    async def test_report_covers_every_computer_and_the_network_with_presence(self):
        self.add_computer('NOTEBOOK-VENDAS', bitlocker={'bitlocker_system_drive': 1},
                          firewall=[dict(name='Public', enabled=True), dict(name='Private', enabled=True)],
                          defender={'defender_realtime_enabled': True}, smb1={'smb1_enabled': True})
        self.add_computer('RECEPCAO-01', guest_account={'guest_account_enabled': True, 'admin_account_enabled': False})
        older = network_fixtures.audit()
        older['devices'].append({**older['devices'][2], 'ip': '192.168.0.40', 'mac_address': 'aa:bb:cc:00:00:28',
                                 'hostname': 'impressora.lan', 'is_active': True, 'open_ports': [9100]})
        self.store_scan(**{k: older[k] for k in ('devices',)})
        self.store_scan(audit_id='bbbbbbbbbbbb', completed_at='2026-12-09T20:05:00+00:00')
        response = await self.fetch(params={'company': 'Escritório Modelo', 'utc_offset': '-180'})
        self.assertEqual(response.status_code, 200, response.text)
        if os.environ.get('BERGA_REPORT_SAMPLE_FLEET'):
            Path(os.environ['BERGA_REPORT_SAMPLE_FLEET']).write_bytes(response.content)
        text = pdf_text(response.content)
        for expected in ('TEST-PC', 'NOTEBOOK-VENDAS', 'RECEPCAO-01', 'Foram avaliados 3 computadores', '3 registrados',
                         '192.168.0.0/24', '192.168.0.1', 'roteador.lan', '192.168.0.40', 'impressora.lan', '9100',
                         'Offline', 'Online', 'Sem resposta', 'Conta Convidado ativada', 'Ativado', 'SMBv1'):
            self.assertIn(expected, text)
        # Computers are listed by name, and each one's alerts reach the executive summary.
        self.assertLess(text.index('NOTEBOOK-VENDAS'), text.index('RECEPCAO-01'))
        self.assertRegex(' '.join(text.split()), r'\b3 computadores\b')
        self.assertIn('1 de 3: RECEPCAO-01', text)
        self.assertIn('1 de 3: NOTEBOOK-VENDAS', text)

    async def test_report_lists_network_findings_with_their_basis(self):
        self.add_computer('RECEPCAO-01')
        flagged = network_fixtures.audit()
        flagged['devices'][0].update(
            open_ports=[23, 80, 443, 3306],
            service_details=[{'port': 23, 'name': 'Telnet', 'product': '', 'detail': '', 'flags': ['telnet']}])
        self.store_scan(devices=flagged['devices'])
        text = ' '.join(pdf_text((await self.fetch()).content).split())
        for expected in ('Achados da rede', 'Telnet sem criptografia ativo', 'Banco de dados acessível pela rede',
                         'porta 23', 'Observado', 'A investigar', 'Achados da rede por severidade: Alta: 1, Média: 1'):
            self.assertIn(expected, text)

    async def test_report_through_the_gateway_route_rules(self):
        from berga_sentinel.backend.gateway_api import ROUTE, REPORT_FILENAME
        client_id = self.principal.client_id
        self.assertIsNotNone(ROUTE.fullmatch(f'/dashboard/v1/clients/{client_id}/report'))
        self.assertIsNone(ROUTE.fullmatch(f'/dashboard/v1/clients/{client_id}/report/x'))
        disposition = (await self.fetch()).headers['content-disposition']
        self.assertIsNotNone(REPORT_FILENAME.fullmatch(disposition))
        self.assertIsNone(REPORT_FILENAME.fullmatch('attachment; filename="../x.pdf"'))

    async def test_report_store_is_unchanged(self):
        def dump():
            with self.repository._connection() as db:
                return [tuple(r) for t in ('agents', 'risk_analyses', 'inventory_snapshots', 'operator_permissions')
                        for r in db.execute(f'SELECT * FROM {t} ORDER BY 1')]
        before = dump()
        self.assertEqual((await self.fetch()).status_code, 200)
        self.assertEqual(dump(), before)


if __name__ == '__main__':
    unittest.main()
