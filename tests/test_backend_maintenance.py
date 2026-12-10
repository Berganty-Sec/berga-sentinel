"""Retention purge and alerts (e-mail, webhook). Fictitious data, temp SQLite, local TLS servers only."""
import base64
from dataclasses import replace
from datetime import timedelta
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler
import io
import ipaddress
import json
import os
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import test_backend_dashboard as dashboard_fixtures
import test_backend_analysis as analysis_fixtures
from berga_sentinel.agent.models import timestamp
from berga_sentinel.backend import admin
from berga_sentinel.backend.dashboard_queries import ContactPolicy
from berga_sentinel.backend.models import AgentPrincipal
from berga_sentinel.mtls_lab.pki import generate_lab, issue_certificate

TABLES = ('authenticated_snapshots', 'inventory_snapshots', 'inventory_observations', 'risk_analyses', 'worker_tasks')


def make_tls_material(directory):
    """Throwaway CA and a server certificate for 127.0.0.1."""
    ca, ca_key = generate_lab(directory / 'pki', password=b'FICTITIOUS-ALERT-CA')
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    certificate = issue_certificate(ca, ca_key, key.public_key(), 'localhost', server=True,
                                    sans=[x509.IPAddress(ipaddress.ip_address('127.0.0.1'))])
    (directory / 'local.pem').write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (directory / 'local.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / 'local.pem', directory / 'local.key')
    return directory / 'pki' / 'ca.pem', context


class _PairSocket(socket.socket):
    """A socketpair end that accepts the TCP options http.client sets on real connections."""
    def setsockopt(self, level, option, value, *args):
        if level == socket.IPPROTO_TCP:
            return None
        return super().setsockopt(level, option, value, *args)


class FakeNetwork:
    """In-memory sockets: the offline harness forbids every real connection, even loopback.

    socket.create_connection is what http.client and smtplib dial; each call gets one
    end of a socketpair and the fixture server handles the other end in a thread.
    """
    def __init__(self):
        self.routes, self.next_port = {}, 40000

    def add(self, serve):
        self.next_port += 1
        self.routes[self.next_port] = serve
        return self.next_port

    def create_connection(self, address, timeout=None, source_address=None, **kwargs):
        client, server = socket.socketpair()
        serve = self.routes[address[1]]

        def run():
            try:
                serve(server)
            except (OSError, ssl.SSLError):
                pass  # e.g. the client refused our certificate
            finally:
                server.close()
        threading.Thread(target=run, daemon=True).start()
        client = _PairSocket(fileno=client.detach())
        client.settimeout(timeout)
        return client


class _NoServer:
    """Enough of a socketserver.BaseServer for one handler run."""
    def __init__(self):
        self.server_address = ('127.0.0.1', 0)


class WebhookServer:
    def __init__(self, network, context, status=204):
        received = self.received = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                received.append((self.path, dict(self.headers), body))
                self.send_response(status)
                self.end_headers()

            def log_message(self, *args):
                pass

        def serve(sock):
            secure = context.wrap_socket(sock, server_side=True)
            Handler(secure, ('127.0.0.1', 0), _NoServer())
            secure.close()
        self.url = f'https://127.0.0.1:{network.add(serve)}/hooks/sentinel?team=sec'


class SmtpServer:
    """Just enough SMTP to accept one STARTTLS + AUTH PLAIN session per connection."""
    def __init__(self, network, context, *, offer_starttls=True):
        messages = self.messages = []
        logins = self.logins = []

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                connection, tls = self.connection, False
                reader = connection.makefile('rb')

                def send(line):
                    connection.sendall(line.encode() + b'\r\n')
                send('220 fixture ESMTP')
                while True:
                    line = reader.readline().decode().rstrip('\r\n')
                    verb = line.split(' ', 1)[0].upper()
                    if verb == 'EHLO':
                        features = (['STARTTLS'] if offer_starttls and not tls else []) + (['AUTH PLAIN'] if tls else [])
                        lines = ['fixture'] + features
                        for index, feature in enumerate(lines):
                            send(('250 ' if index == len(lines) - 1 else '250-') + feature)
                    elif verb == 'STARTTLS':
                        send('220 go ahead')
                        connection = context.wrap_socket(connection, server_side=True)
                        reader, tls = connection.makefile('rb'), True
                    elif verb == 'AUTH':
                        logins.append(base64.b64decode(line.split(' ')[2]).split(b'\0')[1:])
                        send('235 ok')
                    elif verb in ('MAIL', 'RCPT'):
                        send('250 ok')
                    elif verb == 'DATA':
                        send('354 end with .')
                        data = []
                        while (row := reader.readline()) not in (b'.\r\n', b''):
                            data.append(row)
                        messages.append((tls, b''.join(data).decode()))
                        send('250 queued')
                    elif verb == 'QUIT' or not line:
                        send('221 bye')
                        return
                    else:
                        send('500 unknown')

        self.port = network.add(lambda sock: Handler(sock, ('127.0.0.1', 0), _NoServer()))


class MaintenanceFixture(unittest.IsolatedAsyncioTestCase):
    register = dashboard_fixtures.DashboardTests.register
    persist = dashboard_fixtures.DashboardTests.persist
    source = dashboard_fixtures.DashboardTests.source
    seed = dashboard_fixtures.DashboardTests.seed
    asyncSetUp = dashboard_fixtures.DashboardTests.asyncSetUp
    make_app = dashboard_fixtures.DashboardTests.make_app
    path = dashboard_fixtures.DashboardTests.path
    get = dashboard_fixtures.DashboardTests.get

    def counts(self, snapshot_id=None):
        with self.repository._connection() as db:
            where = ' WHERE snapshot_id=?' if snapshot_id else ''
            return {t: db.execute(f'SELECT count(*) FROM {t}' + where, (snapshot_id,) if snapshot_id else ()).fetchone()[0]
                    for t in TABLES}

    def received(self, snapshot_id, days_ago):
        with self.repository._connection() as db:
            for table in ('authenticated_snapshots', 'inventory_snapshots'):  # the projection mirrors the receipt
                db.execute(f'UPDATE {table} SET received_at=? WHERE snapshot_id=?',
                           ((self.reference - timedelta(days=days_ago)).isoformat(), snapshot_id))

    def add_snapshot(self, days_ago):
        item = replace(self.item, snapshot_id=str(uuid4()))
        self.seed(item)
        self.analyzer.analyze(self.principal, item.snapshot_id, reference_time=self.reference)
        self.received(item.snapshot_id, days_ago)
        return item.snapshot_id


class RetentionTests(MaintenanceFixture):
    async def test_old_snapshots_go_with_their_projection_and_analyses_and_the_newest_stays(self):
        self.received(self.item.snapshot_id, 200)
        older, old, recent = self.add_snapshot(120), self.add_snapshot(91), self.add_snapshot(2)
        self.assertEqual(self.counts(older)['risk_analyses'], 1)
        preview = admin.purge_expired(self.repository, 90, now=self.reference)
        self.assertEqual((preview['snapshots'], preview['changes_applied']), (3, False))
        self.assertEqual(self.counts()['authenticated_snapshots'], 4)
        result = admin.purge_expired(self.repository, 90, now=self.reference, apply=True)
        self.assertEqual(result['snapshots'], 3)
        self.assertEqual(result['deleted_rows']['authenticated_snapshots'], 3)
        self.assertEqual(result['deleted_rows']['risk_analyses'], 3)
        for gone in (self.item.snapshot_id, older, old):
            self.assertEqual(set(self.counts(gone).values()), {0})
        self.assertEqual(self.counts(recent)['risk_analyses'], 1)
        with self.repository._connection() as db:
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
        response = await self.get('analyses/current')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['items'][0]['snapshot_id'], recent)

    async def test_newest_snapshot_is_kept_even_when_expired(self):
        self.received(self.item.snapshot_id, 400)
        result = admin.purge_expired(self.repository, 90, now=self.reference, apply=True)
        self.assertEqual(result['snapshots'], 0)
        self.assertEqual(self.counts()['authenticated_snapshots'], 1)

    async def test_unprocessed_snapshots_are_not_purged(self):
        pending = self.add_snapshot(150)
        self.add_snapshot(1)
        with self.repository._connection() as db:
            db.execute("UPDATE authenticated_snapshots SET state='pending' WHERE snapshot_id=?", (pending,))
        self.received(self.item.snapshot_id, 1)
        self.assertEqual(admin.purge_expired(self.repository, 90, now=self.reference, apply=True)['snapshots'], 0)
        self.assertEqual(self.counts(pending)['authenticated_snapshots'], 1)

    async def test_configurable_retention_and_bounds(self):
        mid = self.add_snapshot(100)
        self.add_snapshot(1)
        self.received(self.item.snapshot_id, 200)
        self.assertEqual(admin.purge_expired(self.repository, 365, now=self.reference, apply=True)['snapshots'], 0)
        self.assertEqual(admin.purge_expired(self.repository, 180, now=self.reference, apply=True)['snapshots'], 1)
        self.assertEqual(self.counts(mid)['authenticated_snapshots'], 1)
        for invalid in (0, 6, 3651, 90.0, '90'):
            with self.assertRaises(ValueError):
                admin.purge_expired(self.repository, invalid, now=self.reference)

    async def test_batches_are_bounded(self):
        for days in (300, 200, 100):
            self.add_snapshot(days)
        self.received(self.item.snapshot_id, 1)
        first = admin.purge_expired(self.repository, 90, now=self.reference, apply=True, limit=2)
        self.assertEqual((first['snapshots'], first['more_pending']), (2, True))
        second = admin.purge_expired(self.repository, 90, now=self.reference, apply=True, limit=2)
        self.assertEqual((second['snapshots'], second['more_pending']), (1, False))



class ErasureTests(MaintenanceFixture):
    async def asyncSetUp(self):
        await MaintenanceFixture.asyncSetUp(self)
        temporary = tempfile.TemporaryDirectory(prefix='berga-erase-fictional-')
        self.addCleanup(temporary.cleanup)
        self.audit = Path(temporary.name).resolve() / 'admin-audit.jsonl'
        self.seed(self.other_item, self.other)

    def disable(self, principal=None):
        with self.repository._connection() as db:
            db.execute('UPDATE agents SET enabled=0 WHERE agent_id=?', ((principal or self.principal).agent_id,))

    def rows(self, principal):
        with self.repository._connection() as db:
            found = {t: db.execute(f'SELECT count(*) FROM {t} WHERE agent_id=?', (principal.agent_id,)).fetchone()[0]
                     for t in (*TABLES, 'credentials', 'agents')}
            found['snapshots'] = db.execute('SELECT count(*) FROM snapshots WHERE agent_id=?', (principal.agent_id,)).fetchone()[0]
        return found

    def erase(self, endpoint_id=None, **kwargs):
        return admin.erase_endpoints(self.repository, self.principal.client_id,
                                     self.principal.endpoint_id if endpoint_id is None else endpoint_id,
                                     audit_log=self.audit, now=self.reference, **kwargs)

    async def test_everything_of_the_endpoint_goes_including_the_newest_snapshot(self):
        newest = self.add_snapshot(1)
        self.disable()
        original = self.repository._connection

        @contextmanager
        def insecure_default():  # some SQLite builds (Debian's) default to secure_delete=ON, others do not
            with original() as db:
                db.execute('PRAGMA secure_delete=OFF')
                yield db
        self.repository._connection = insecure_default
        before = self.rows(self.principal)
        self.assertEqual((before['authenticated_snapshots'], before['risk_analyses'], before['agents']), (2, 2, 1))
        other = self.rows(self.other)
        preview = self.erase()
        self.assertEqual((preview['changes_applied'], preview['rows']['authenticated_snapshots']), (False, 2))
        self.assertEqual(self.rows(self.principal), before)
        self.assertFalse(self.audit.exists())
        result = self.erase(apply=True)
        self.assertEqual((result['changes_applied'], result['audit_logged'], result['compacted'], result['endpoint_ids']),
                         (True, True, True, [self.principal.endpoint_id]))
        self.assertEqual(result['rows'], preview['rows'])
        self.assertEqual(set(self.rows(self.principal).values()), {0})
        self.assertEqual(self.rows(self.other), other)
        with self.repository._connection() as db:
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
        content = self.database.read_bytes() + (Path(str(self.database) + '-wal').read_bytes()
                                                if Path(str(self.database) + '-wal').exists() else b'')
        for identifier in (newest, self.item.snapshot_id, self.principal.agent_id, self.principal.endpoint_id):
            self.assertFalse(identifier.encode() in content, identifier)  # no leftovers in free or index pages
        lines = [json.loads(line) for line in self.audit.read_text(encoding='utf-8').splitlines()]
        self.assertEqual([line['phase'] for line in lines], ['started', 'completed'])
        self.assertEqual(lines[1]['endpoint_ids'], [self.principal.endpoint_id])
        self.assertEqual(lines[1]['rows']['authenticated_snapshots'], 2)
        self.assertNotIn('content', json.dumps(lines))
        self.principal = self.register(self.item, 'c' * 64)  # the endpoint can be enrolled again later
        self.seed()

    async def test_refusals_change_nothing(self):
        before = self.rows(self.principal)
        with self.assertRaises(admin.ErasureRefused) as refused:
            self.erase(apply=True)
        self.assertEqual(refused.exception.code, 'endpoint_enabled')
        with self.assertRaises(admin.ErasureRefused) as refused:
            self.erase(str(uuid4()), apply=True)
        self.assertEqual(refused.exception.code, 'unknown_endpoint')
        with self.assertRaises(admin.ErasureRefused) as refused:  # endpoint of another client
            self.erase(self.other.endpoint_id, apply=True)
        self.assertEqual(refused.exception.code, 'unknown_endpoint')
        self.disable()
        with self.repository._connection() as db:
            db.execute("INSERT INTO worker_tasks VALUES (?,?,?,'fixture',?,'fixture','analyzing','analysis',1,0,'lease',9e9,NULL,NULL)",
                       (self.principal.client_id, self.principal.agent_id, self.item.snapshot_id, self.principal.endpoint_id))
        before['worker_tasks'] += 1
        with self.assertRaises(admin.ErasureRefused) as refused:
            self.erase(apply=True)
        self.assertEqual(refused.exception.code, 'worker_busy')
        with self.assertRaises(ValueError):
            admin.erase_endpoints(self.repository, self.principal.client_id, self.principal.endpoint_id, apply=True)
        for invalid in ('not-a-uuid', '00000000-0000-0000-0000-000000000000'):
            with self.assertRaises(ValueError):
                self.erase(invalid)
        self.assertEqual(self.rows(self.principal), before)
        self.assertFalse(self.audit.exists())

    async def test_audit_failure_stops_the_erasure(self):
        self.disable()
        before = self.rows(self.principal)
        with self.assertRaises(ValueError):
            admin.erase_endpoints(self.repository, self.principal.client_id, self.principal.endpoint_id, apply=True,
                                  audit_log=self.audit.parent / 'missing-dir' / 'audit.jsonl')
        self.assertEqual(self.rows(self.principal), before)

    async def test_whole_client_needs_every_endpoint_disabled(self):
        principal = self.principal
        extra = AgentPrincipal('d' * 64, str(uuid4()), principal.client_id, str(uuid4()))
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (extra.agent_id, extra.client_id, extra.endpoint_id))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', ('d' * 64, extra.agent_id))
        self.disable()
        with self.assertRaises(admin.ErasureRefused):
            admin.erase_endpoints(self.repository, principal.client_id, apply=True, audit_log=self.audit)
        self.disable(extra)
        result = admin.erase_endpoints(self.repository, principal.client_id, apply=True, audit_log=self.audit)
        self.assertEqual(sorted(result['endpoint_ids']), sorted([principal.endpoint_id, extra.endpoint_id]))
        self.assertEqual((result['rows']['agents'], result['rows']['credentials']), (2, 2))
        self.assertEqual(set(self.rows(principal).values()), {0})
        self.assertEqual(self.rows(self.other)['authenticated_snapshots'], 1)

    @unittest.skipUnless(os.name == 'posix', 'Ubuntu backend: audit log needs POSIX permissions')
    async def test_cli_needs_confirmation_and_writes_a_private_audit_log(self):
        os.chmod(self.database, 0o600)
        self.disable()

        def cli(*arguments):
            output = io.StringIO()
            with redirect_stdout(output):
                code = admin.main(['--database', str(self.database), 'erase-endpoint',
                                   '--client-id', self.principal.client_id, *arguments])
            return code, json.loads(output.getvalue().strip().splitlines()[-1])
        endpoint = ('--endpoint-id', self.principal.endpoint_id)
        code, preview = cli(*endpoint)
        self.assertEqual((code, preview['status'], preview['erase']['rows']['authenticated_snapshots']), (0, 'preview', 1))
        for confirm in ((), ('--confirm', self.principal.client_id)):
            code, refused = cli(*endpoint, '--apply', *confirm)
            self.assertEqual((code, refused['error']), (1, 'confirmation_mismatch'))
        self.assertEqual(self.rows(self.principal)['authenticated_snapshots'], 1)
        code, applied = cli(*endpoint, '--apply', '--confirm', self.principal.endpoint_id)
        self.assertEqual((code, applied['status'], applied['erase']['audit_logged']), (0, 'applied', True))
        audit = self.database.resolve().with_name('admin-audit.jsonl')
        self.assertEqual(audit.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(audit.read_text(encoding='utf-8').splitlines()), 2)
        code, gone = cli(*endpoint)
        self.assertEqual((code, gone['error']), (1, 'unknown_endpoint'))
        output = io.StringIO()
        with redirect_stdout(output):
            code = admin.main(['--database', str(self.database), 'compact'])
        self.assertEqual((code, json.loads(output.getvalue())['operation']), (0, 'compact'))
        os.chmod(audit, 0o644)
        self.disable(self.other)
        with redirect_stdout(io.StringIO()):
            code = admin.main(['--database', str(self.database), 'erase-endpoint', '--client-id', self.other.client_id,
                               '--all-endpoints', '--apply', '--confirm', self.other.client_id])
        self.assertEqual(code, 1)  # a readable audit log is refused, nothing erased
        self.assertEqual(self.rows(self.other)['authenticated_snapshots'], 1)
        link = audit.with_name('link.jsonl')
        link.symlink_to(audit)
        self.assertRaises(ValueError, admin.append_audit, link, {'x': 1})


@unittest.skipUnless(os.name == 'posix', 'Ubuntu backend: secrets and state files need POSIX permissions')
class AlertTests(MaintenanceFixture):
    def config(self, **overrides):
        config = {'retention_days': 90, 'contact_policy': ContactPolicy(), 'alert_contact_states': ('silent',),
                  'alert_severities': ('Crítica', 'Alta'), 'state_file': Path(self.temp) / 'state.json',
                  'email': {'x': 1}, 'webhook': {'x': 1}}
        config.update(overrides)
        return config

    async def asyncSetUp(self):
        await MaintenanceFixture.asyncSetUp(self)
        temporary = tempfile.TemporaryDirectory(prefix='berga-alerts-fictional-')
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name).resolve()
        os.chmod(self.temp, 0o700)
        self.network = FakeNetwork()
        self.enterContext(patch('socket.create_connection', self.network.create_connection))

    async def test_conditions_cover_high_findings_and_silent_endpoints_only(self):
        self.received(self.item.snapshot_id, 0)
        alerts = admin.collect_alerts(self.repository, self.config(), now=self.reference)
        self.assertEqual({a['kind'] for a in alerts}, {'finding'})
        self.assertEqual({a['rule_id'] for a in alerts},
                         {'posture.windows_defender_antivirus_enabled', 'posture.windows_uac_enable_lua'})
        self.assertEqual({a['client_id'] for a in alerts}, {self.principal.client_id})
        self.assertEqual(admin.collect_alerts(self.repository, self.config(alert_severities=('Crítica',)), now=self.reference), [])
        self.received(self.item.snapshot_id, 2)
        silent = [a for a in admin.collect_alerts(self.repository, self.config(), now=self.reference) if a['kind'] != 'finding']
        self.assertEqual([(a['kind'], a['endpoint_id']) for a in silent], [('endpoint_silent', self.principal.endpoint_id)])
        allowed = {'key', 'kind', 'client_id', 'endpoint_id', 'rule_id', 'title', 'severity', 'recommendation',
                   'snapshot_id', 'analyzed_at', 'last_contact_at'}
        for alert in alerts + silent:  # identifiers and rule metadata only, never inventory or evidence
            self.assertLessEqual(set(alert), allowed)

    async def test_hardening_findings_alert_with_recommendation(self):
        # BitLocker off and SMBv1 on are "Alta"; RDP with NLA is "Média" and only alerts when selected.
        later = (timestamp(self.item.completed_at) + timedelta(milliseconds=500)).isoformat()
        item = analysis_fixtures.secure_hardening(replace(self.item, snapshot_id=str(uuid4()), completed_at=later),
            bitlocker_system_drive=2, smb1_enabled=True, remote_desktop_enabled=True)
        self.seed(item)
        self.analyzer.analyze(self.principal, item.snapshot_id, reference_time=self.reference)
        self.received(item.snapshot_id, 0)
        alerts = {a['rule_id']: a for a in admin.collect_alerts(self.repository, self.config(), now=self.reference)}
        self.assertEqual(set(alerts), {'posture.windows_defender_antivirus_enabled', 'posture.windows_uac_enable_lua',
                                       'posture.windows_bitlocker_system_drive', 'posture.windows_smb1_enabled'})
        bitlocker = alerts['posture.windows_bitlocker_system_drive']
        self.assertEqual((bitlocker['severity'], bitlocker['title']), ('Alta', 'BitLocker desligado no disco do sistema'))
        self.assertIn('Ative o BitLocker', bitlocker['recommendation'])
        body = admin._email_body(list(alerts.values()))
        self.assertIn('Achado Alta: BitLocker desligado no disco do sistema', body)
        self.assertIn('  O que fazer: Ative o BitLocker', body)
        wider = admin.collect_alerts(self.repository, self.config(alert_severities=('Alta', 'Média')), now=self.reference)
        self.assertIn('posture.windows_remote_desktop_exposure', {a['rule_id'] for a in wider})

    async def test_each_condition_is_sent_once_per_channel_and_failures_retry(self):
        sent = {'email': [], 'webhook': []}
        broken = {'webhook': True}

        def sender(channel):
            def send(alerts):
                if channel == 'webhook' and broken['webhook']:
                    raise OSError('fixture outage')
                sent[channel].append(sorted(a['key'] for a in alerts))
            return send
        senders = {c: sender(c) for c in sent}
        self.received(self.item.snapshot_id, 0)
        report = admin.run_alerts(self.repository, self.config(), now=self.reference, apply=True, senders=senders)
        self.assertEqual(report['channels']['email']['status'], 'sent')
        self.assertEqual(report['channels']['webhook']['status'], 'failed')
        self.assertEqual(len(sent['email'][0]), 2)
        self.assertEqual((Path(self.temp) / 'state.json').stat().st_mode & 0o777, 0o600)
        broken['webhook'] = False
        report = admin.run_alerts(self.repository, self.config(), now=self.reference, apply=True, senders=senders)
        self.assertEqual((report['channels']['email']['status'], report['channels']['webhook']['status']),
                         ('nothing_to_send', 'sent'))
        self.assertEqual((len(sent['email']), len(sent['webhook'][0])), (1, 2))
        # Preview never sends nor changes state.
        before = (Path(self.temp) / 'state.json').read_bytes()
        admin.run_alerts(self.repository, self.config(), now=self.reference, apply=False, senders=senders)
        self.assertEqual((Path(self.temp) / 'state.json').read_bytes(), before)
        # Fixed findings clear; when they come back they alert again.
        with self.repository._connection() as db:
            db.execute('DELETE FROM risk_analyses')
        admin.run_alerts(self.repository, self.config(), now=self.reference, apply=True, senders=senders)
        self.analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference)
        admin.run_alerts(self.repository, self.config(), now=self.reference, apply=True, senders=senders)
        self.assertEqual(len(sent['email']), 2)

    async def test_webhook_posts_signed_json_over_verified_tls(self):
        ca_file, context = make_tls_material(self.temp)
        server = WebhookServer(self.network, context)
        secret = self.temp / 'webhook.secret'
        secret.write_text('fixture-webhook-secret\n')
        os.chmod(secret, 0o600)
        settings = {'url': server.url, 'secret_file': secret, 'timeout_seconds': 5.0, 'ca_file': ca_file}
        alerts = admin.collect_alerts(self.repository, self.config(), now=self.reference)
        admin.send_webhook(settings, alerts, now=self.reference)
        [(path, headers, body)] = server.received
        self.assertEqual(path, '/hooks/sentinel?team=sec')
        expected = 'sha256=' + hmac.new(b'fixture-webhook-secret', body, hashlib.sha256).hexdigest()
        self.assertEqual(headers['X-Sentinel-Signature'], expected)
        payload = json.loads(body)
        self.assertEqual(payload['schema_version'], 'sentinel-alerts.v1')
        self.assertEqual(len(payload['alerts']), 2)
        self.assertNotIn('key', payload['alerts'][0])
        with self.assertRaises(ssl.SSLError):  # an untrusted server certificate is refused
            admin.send_webhook({**settings, 'ca_file': None}, alerts, now=self.reference)
        refusing = WebhookServer(self.network, context, status=500)
        with self.assertRaises(ValueError):
            admin.send_webhook({**settings, 'url': refusing.url}, alerts, now=self.reference)

    async def test_email_requires_starttls_and_authenticates(self):
        ca_file, context = make_tls_material(self.temp)
        server = SmtpServer(self.network, context)
        password = self.temp / 'smtp.password'
        password.write_text('fixture-smtp-password')
        os.chmod(password, 0o600)
        settings = {'host': '127.0.0.1', 'port': server.port, 'security': 'starttls', 'username': 'alerts@example.test',
                    'password_file': password, 'sender': 'alerts@example.test', 'recipients': ['soc@example.test'],
                    'timeout_seconds': 5.0, 'ca_file': ca_file}
        alerts = admin.collect_alerts(self.repository, self.config(), now=self.reference)
        admin.send_email(settings, alerts)
        [(tls, message)] = server.messages
        self.assertTrue(tls)
        self.assertEqual(server.logins, [[b'alerts@example.test', b'fixture-smtp-password']])
        self.assertIn('Subject: [Sentinel] 2 novo(s) alerta(s)', message)
        self.assertIn('To: soc@example.test', message)
        plain = SmtpServer(self.network, context, offer_starttls=False)
        with self.assertRaises(ValueError):  # never falls back to plaintext
            admin.send_email({**settings, 'port': plain.port}, alerts)
        self.assertEqual(plain.messages, [])


@unittest.skipUnless(os.name == 'posix', 'Ubuntu backend: secrets and state files need POSIX permissions')
class ConfigAndCliTests(MaintenanceFixture):
    async def asyncSetUp(self):
        await MaintenanceFixture.asyncSetUp(self)
        temporary = tempfile.TemporaryDirectory(prefix='berga-maint-fictional-')
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name).resolve()
        os.chmod(self.temp, 0o700)
        self.network = FakeNetwork()
        self.enterContext(patch('socket.create_connection', self.network.create_connection))

    def write_config(self, data):
        path = self.temp / 'maintenance.json'
        path.write_text(json.dumps(data), encoding='utf-8')
        return path

    async def test_configuration_is_strict(self):
        base = {'state_file': str(self.temp / 'state.json'), 'webhook': {'url': 'https://hooks.example.test/x'}}
        self.assertEqual(admin.load_maintenance_config(self.write_config(base))['retention_days'], 90)
        bad = [
            {**base, 'unknown': 1},
            {**base, 'retention_days': 3},
            {**base, 'webhook': {'url': 'http://hooks.example.test/x'}},
            {**base, 'webhook': {'url': 'https://user:pw@hooks.example.test/x'}},
            {'webhook': {'url': 'https://hooks.example.test/x'}},  # no state file
            {**base, 'state_file': 'relative.json'},
            {**base, 'email': {'host': 'smtp', 'sender': 'a@b.test', 'recipients': ['c@d.test'], 'security': 'none'}},
            {**base, 'email': {'host': 'smtp', 'sender': 'a@b.test', 'recipients': ['c@d.test\r\nBcc: x@y.test']}},
            {**base, 'email': {'host': 'smtp', 'sender': 'a@b.test', 'recipients': ['c@d.test'], 'username': 'u'}},
            {**base, 'alert_severities': ['Urgente']},
            {**base, 'alert_contact_states': ['on_schedule']},
        ]
        for data in bad:
            with self.subTest(data=data), self.assertRaises((ValueError, TypeError)):
                admin.load_maintenance_config(self.write_config(data))

    async def test_shipped_example_configuration_is_valid(self):
        config = admin.load_maintenance_config(Path(__file__).resolve().parents[1] / 'deploy' / 'maintenance.json.example')
        self.assertEqual((config['retention_days'], config['email']['security']), (90, 'starttls'))

    async def test_cli_maintenance_purges_and_sends_to_the_webhook(self):
        os.chmod(self.database, 0o600)
        old = replace(self.item, snapshot_id=str(uuid4()))
        self.seed(old)
        self.received(old.snapshot_id, 400)
        ca_file, context = make_tls_material(self.temp)
        server = WebhookServer(self.network, context)
        config = self.write_config({'retention_days': 120, 'state_file': str(self.temp / 'state.json'),
                                    'alert_contact_states': [], 'webhook': {'url': server.url, 'ca_file': str(ca_file)}})

        def cli(*arguments):
            output = io.StringIO()
            with redirect_stdout(output):
                code = admin.main(['--database', str(self.database), *arguments])
            return code, json.loads(output.getvalue().strip().splitlines()[-1])
        code, preview = cli('maintenance', '--config', str(config))
        self.assertEqual((code, preview['purge']['snapshots'], preview['alerts']['channels']['webhook']['status']),
                         (0, 1, 'preview'))
        self.assertEqual(server.received, [])
        code, applied = cli('maintenance', '--config', str(config), '--apply')
        self.assertEqual(code, 0, applied)
        self.assertEqual(applied['purge']['snapshots'], 1)
        self.assertEqual(applied['alerts']['channels']['webhook']['status'], 'sent')
        self.assertEqual(len(server.received), 1)
        code, again = cli('maintenance', '--config', str(config), '--apply')
        self.assertEqual((code, again['alerts']['channels']['webhook']['status']), (0, 'nothing_to_send'))
        code, purged = cli('purge', '--retention-days', '30')
        self.assertEqual((code, purged['purge']['snapshots']), (0, 0))


if __name__ == '__main__':
    unittest.main()
