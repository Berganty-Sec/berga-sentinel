"""Fictitious identities, temporary databases and offline transports only."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from urllib.parse import quote
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from test_agent import snapshot
from berga_sentinel.backend.storage import SQLiteSnapshotRepository
from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
from berga_sentinel.backend.ingestion import IngestionService
from berga_sentinel.backend.migrations import migrate, require_migrated, STATEMENTS
from berga_sentinel.backend.registry import AgentRegistry
from berga_sentinel.backend.models import IdentityMismatch, UnauthorizedAgent, StorageUnavailable
from berga_sentinel.mtls_lab.pki import generate_lab
import httpx
from berga_sentinel.backend.api import create_authenticated_app
from berga_sentinel.agent.transport.https import WinHttpSnapshotTransport, DeliveryError
from berga_sentinel.mtls_lab.send_fixture import fictitious_snapshot

PASSWORD = b'FICTITIOUS-ONLY-PASSWORD'


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.database = self.path / 'fixture.sqlite3'
        self.repository = AuthenticatedSnapshotRepository(self.database)
        self.repository.initialize()
        generate_lab(self.path / 'pki', password=PASSWORD)
        self.item = snapshot()
        self.client_id, self.endpoint_id = str(uuid4()), str(uuid4())

    def register(self):
        migrate(self.repository)
        self.registry = AgentRegistry(self.repository)
        self.fingerprint = self.registry.register((self.path / 'pki/client-a.pem').read_bytes(),
            self.client_id, self.endpoint_id, self.item.identity.agent_id.value)
        return self.registry.resolve(self.fingerprint)

    def test_migration_preserves_all_legacy_columns_and_is_repeatable(self):
        IngestionService(self.repository).ingest(self.item.to_json())
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE snapshots SET state='failed', processed_at='fictitious-time', processing_error_code='fictitious-code'")
            db.commit()
            before = db.execute('SELECT * FROM snapshots').fetchall()
        migrate(self.repository)
        migrate(self.repository)
        require_migrated(self.repository)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(before, db.execute('SELECT * FROM snapshots').fetchall())
            self.assertEqual(db.execute('SELECT COUNT(*) FROM authenticated_snapshots').fetchone()[0], 0)

    def test_migration_ddl_failure_rolls_back_everything(self):
        IngestionService(self.repository).ingest(self.item.to_json())
        before = self.repository.get(self.item.identity.agent_id.value, self.item.snapshot_id)
        with patch('berga_sentinel.backend.migrations.STATEMENTS', STATEMENTS + ('INVALID SQL',)):
            with self.assertRaises(StorageUnavailable):
                migrate(self.repository)
        self.assertEqual(before, self.repository.get(self.item.identity.agent_id.value, self.item.snapshot_id))
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE name='agents'").fetchall(), [])
            self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE name='schema_migrations'").fetchall(), [])
        migrate(self.repository)

    def test_migration_commit_failure_preserves_legacy_and_schema(self):
        IngestionService(self.repository).ingest(self.item.to_json())
        before = self.repository.get(self.item.identity.agent_id.value, self.item.snapshot_id)
        class Broken(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('fictitious private detail')
        connect = sqlite3.connect
        with patch('berga_sentinel.backend.storage.sqlite3.connect', side_effect=lambda *a, **kw: connect(*a, **kw, factory=Broken)):
            with self.assertRaises(StorageUnavailable):
                migrate(self.repository)
        self.assertEqual(before, self.repository.get(self.item.identity.agent_id.value, self.item.snapshot_id))
        migrate(self.repository)

    def test_unknown_migration_checksum_is_rejected(self):
        migrate(self.repository)
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE schema_migrations SET checksum='wrong'")
            db.commit()
        with self.assertRaises(ValueError):
            migrate(self.repository)

    def test_verified_backup_restore_preserves_all_legacy_rows(self):
        first, second = self.item, snapshot()
        for item in (first, second):
            IngestionService(self.repository).ingest(item.to_json())
        backup_path = self.path / 'backup.sqlite3'
        with closing(sqlite3.connect(self.database)) as source, closing(sqlite3.connect(backup_path)) as backup:
            original = source.execute('SELECT * FROM snapshots ORDER BY agent_id,snapshot_id').fetchall()
            source.backup(backup)
        principal = self.register()
        IngestionService(self.repository).ingest(self.item.to_json(), principal)
        # Restore into a separate file: original migrated DB is retained, no silent loss.
        restored_path = self.path / 'restored.sqlite3'
        with closing(sqlite3.connect(backup_path)) as backup, closing(sqlite3.connect(restored_path)) as restored:
            backup.backup(restored)
            self.assertEqual(original, restored.execute('SELECT * FROM snapshots ORDER BY agent_id,snapshot_id').fetchall())
            self.assertEqual(restored.execute("SELECT name FROM sqlite_master WHERE name='authenticated_snapshots'").fetchall(), [])

    def test_authenticated_commit_failure_never_acknowledges_or_mutates_legacy(self):
        IngestionService(self.repository).ingest(self.item.to_json())
        principal = self.register()
        before = self.repository.get(self.item.identity.agent_id.value, self.item.snapshot_id)
        class Broken(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('fictitious commit detail')
        connect = sqlite3.connect
        with patch('berga_sentinel.backend.storage.sqlite3.connect', side_effect=lambda *a, **kw: connect(*a, **kw, factory=Broken)):
            with self.assertRaises(StorageUnavailable):
                IngestionService(self.repository).ingest(self.item.to_json(), principal)
        self.assertEqual(before, self.repository.get(principal.agent_id, self.item.snapshot_id))
        self.assertTrue(IngestionService(self.repository).ingest(self.item.to_json(), principal).created)

    def test_authenticated_duplicate_and_restart(self):
        principal = self.register()
        first = IngestionService(self.repository).ingest(self.item.to_json(), principal)
        restarted = AuthenticatedSnapshotRepository(self.database)
        second = IngestionService(restarted).ingest(self.item.to_json(), principal)
        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertTrue(second.authenticated)
        self.assertEqual(first.received_at, second.received_at)

    def test_agent_cannot_send_for_other_installation(self):
        principal = self.register()
        with self.assertRaises(IdentityMismatch):
            IngestionService(self.repository).ingest(snapshot().to_json(), principal)

    def test_disable_credential_or_agent_blocks_already_resolved_principal(self):
        principal = self.register()
        self.registry.disable(fingerprint=self.fingerprint)
        with self.assertRaises(UnauthorizedAgent):
            IngestionService(self.repository).ingest(self.item.to_json(), principal)
        with self.assertRaises(ValueError):
            self.registry.register((self.path / 'pki/client-a.pem').read_bytes(), self.client_id,
                                   self.endpoint_id, self.item.identity.agent_id.value)
        other = snapshot()
        other_fingerprint = self.registry.register((self.path / 'pki/client-b.pem').read_bytes(), str(uuid4()), str(uuid4()), other.identity.agent_id.value)
        other_principal = self.registry.resolve(other_fingerprint)
        self.registry.disable(agent_id=other.identity.agent_id.value)
        with self.assertRaises(UnauthorizedAgent):
            IngestionService(self.repository).ingest(other.to_json(), other_principal)

    def test_same_snapshot_id_is_isolated_between_clients(self):
        principal = self.register()
        raw = json.loads(self.item.to_json())
        raw['identity']['agent_id']['value'] = str(uuid4())
        fingerprint = self.registry.register((self.path / 'pki/client-b.pem').read_bytes(),
            str(uuid4()), str(uuid4()), raw['identity']['agent_id']['value'])
        other = self.registry.resolve(fingerprint)
        self.assertTrue(IngestionService(self.repository).ingest(self.item.to_json(), principal).created)
        self.assertTrue(IngestionService(self.repository).ingest(json.dumps(raw).encode(), other).created)

    def test_legacy_uuid_collision_does_not_promote_legacy_trust(self):
        IngestionService(self.repository).ingest(self.item.to_json())
        principal = self.register()
        self.assertTrue(IngestionService(self.repository).ingest(self.item.to_json(), principal).created)
        self.assertEqual(self.repository.get(principal.agent_id, self.item.snapshot_id)['authenticated'], 0)


class AuthenticatedApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        generate_lab(self.path / 'pki', password=PASSWORD)
        self.database = self.path / 'fixture.sqlite3'
        repo = AuthenticatedSnapshotRepository(self.database)
        repo.initialize()
        migrate(repo)
        self.registry = AgentRegistry(repo)
        self.item = snapshot()
        self.fingerprint = self.registry.register((self.path / 'pki/client-a.pem').read_bytes(), str(uuid4()), str(uuid4()), self.item.identity.agent_id.value)
        self.secret = 'a' * 64  # exclusively fictitious proxy credential
        self.app = create_authenticated_app(self.database, self.secret,
            json.loads((self.path / 'pki/allowed-clients.json').read_text()))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=None), base_url='http://test')
        self.addAsyncCleanup(self.client.aclose)

    def headers(self, alias='client-a'):
        return {'content-type': 'application/json', 'x-berga-proxy-token': self.secret,
                'x-berga-lab-verify': 'SUCCESS', 'x-berga-lab-cert': quote(
                    (self.path / f'pki/{alias}.pem').read_text(), safe='')}

    async def post(self, content=None, headers=None):
        return await self.client.post('/v1/snapshots', content=self.item.to_json() if content is None else content,
                                      headers=self.headers() if headers is None else headers)

    async def test_creation_duplicate_conflict_and_probe_preserved(self):
        first = await self.post()
        self.assertEqual(first.status_code, 201)
        self.assertTrue(first.json()['authenticated'])
        self.assertEqual(first.json()['agent_id'], self.item.identity.agent_id.value)
        self.assertEqual((await self.post()).status_code, 200)
        raw = json.loads(self.item.to_json())
        raw['identity']['hostname']['value'] = 'FICTIONAL-CONFLICT'
        self.assertEqual((await self.post(json.dumps(raw).encode())).status_code, 409)
        probe = await self.client.get('/lab/mtls-probe', headers=self.headers())
        self.assertEqual(probe.json(), {'status': 'mtls_lab_ok', 'client': 'client-a'})

    async def test_forged_external_headers_even_correct_token_cannot_use_tcp(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='http://test') as external:
            response = await external.post('/v1/snapshots', content=self.item.to_json(), headers=self.headers())
        self.assertEqual(response.status_code, 403)
        self.assertEqual((await self.post(headers={'x-berga-lab-verify': 'SUCCESS'})).status_code, 403)

    async def test_unknown_cert_disabled_cert_and_forged_agent_rejected(self):
        self.assertEqual((await self.post(headers=self.headers('client-b'))).status_code, 403)
        self.assertEqual((await self.post(snapshot().to_json())).status_code, 403)
        self.registry.disable(fingerprint=self.fingerprint)
        self.assertEqual((await self.post()).status_code, 403)

    async def test_duplicate_identity_headers_and_invalid_certificate_rejected(self):
        headers = list(self.headers().items()) + [('x-berga-lab-verify', 'SUCCESS')]
        self.assertEqual((await self.post(headers=headers)).status_code, 403)
        headers = self.headers()
        headers['x-berga-lab-cert'] = 'INVALID CERTIFICATE'
        self.assertEqual((await self.post(headers=headers)).status_code, 403)

    async def test_invalid_payload_oversize_and_database_failure(self):
        self.assertEqual((await self.post(b'{')).status_code, 422)
        self.assertEqual((await self.post(b'x' * (4 * 1024 * 1024 + 1))).status_code, 413)
        with patch('berga_sentinel.backend.storage.sqlite3.connect', side_effect=sqlite3.OperationalError('fictitious private detail')):
            response = await self.post()
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('private', response.text)

    async def test_wrong_certificate_usage_is_rejected(self):
        headers = self.headers('server')
        self.assertEqual((await self.post(headers=headers)).status_code, 403)

    async def test_wrong_proxy_secret_and_disabled_agent_are_rejected(self):
        headers = self.headers()
        headers['x-berga-proxy-token'] = 'b' * 64
        self.assertEqual((await self.post(headers=headers)).status_code, 403)
        self.registry.disable(agent_id=self.item.identity.agent_id.value)
        self.assertEqual((await self.post()).status_code, 403)

    async def test_expired_certificate_rejected_by_backend_without_clock_change(self):
        from datetime import datetime, timedelta, timezone
        with patch('berga_sentinel.backend.registry.datetime') as clock:
            clock.now.return_value = datetime.now(timezone.utc) + timedelta(days=10)
            self.assertEqual((await self.post()).status_code, 403)

    async def test_concurrent_duplicates_have_one_creation(self):
        import asyncio
        responses = await asyncio.gather(*(self.post() for _ in range(10)))
        self.assertEqual(sum(r.status_code == 201 for r in responses), 1)
        self.assertEqual(sum(r.status_code == 200 for r in responses), 9)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.item = fictitious_snapshot(str(uuid4()))
        self.endpoint = str(uuid4())

    def receipt(self, status=201):
        from berga_sentinel.backend.ingestion import prepare_snapshot
        prepared = prepare_snapshot(self.item.to_json())
        return {'created': status == 201, 'received_at': self.item.completed_at, 'state': 'pending',
                'authenticated': True, 'agent_id': prepared.agent_id, 'snapshot_id': prepared.snapshot_id,
                'digest': prepared.digest, 'endpoint_id': self.endpoint}

    def transport(self, requester):
        return WinHttpSnapshotTransport('https://sentinel.lab.test/v1/snapshots', 'a' * 40,
                                        endpoint_id=self.endpoint, requester=requester)

    def test_valid_created_and_duplicate_ack_without_real_collection(self):
        from unittest.mock import Mock
        with patch('berga_sentinel.agent.runtime.collect_snapshot', side_effect=AssertionError('No collection')):
            for status in (200, 201):
                requester = Mock(return_value=(status, json.dumps(self.receipt(status)).encode()))
                self.assertIsNone(self.transport(requester).send(self.item))
                self.assertEqual(requester.call_args.kwargs['method'], 'POST')
                self.assertEqual(requester.call_args.kwargs['body'], self.item.to_json())

    def test_forged_or_malformed_ack_never_confirms_delivery(self):
        for field, value in (('agent_id', str(uuid4())), ('snapshot_id', str(uuid4())),
                             ('endpoint_id', str(uuid4())), ('digest', 'wrong'), ('authenticated', False),
                             ('created', False), ('received_at', 'invalid')):
            receipt = self.receipt()
            receipt[field] = value
            with self.subTest(field=field), self.assertRaises(DeliveryError):
                self.transport(lambda *a, **kw: (201, json.dumps(receipt).encode())).send(self.item)
        for content in (b'{', b'[]', b'x' * 4097):
            with self.assertRaises(DeliveryError):
                self.transport(lambda *a, **kw: (201, content)).send(self.item)

    def test_tls_or_http_failure_has_no_retry_or_fallback(self):
        from unittest.mock import Mock
        from berga_sentinel.agent.transport.winhttp import ProbeError
        for requester in (Mock(side_effect=ProbeError('fictional TLS failure')), Mock(return_value=(403, b'{}'))):
            with self.assertRaises(DeliveryError):
                self.transport(requester).send(self.item)
            self.assertEqual(requester.call_count, 1)

    def test_native_post_supplies_json_buffer_without_tls_override(self):
        import ctypes
        import test_mtls_lab
        from berga_sentinel.agent.transport import winhttp
        from berga_sentinel.mtls_lab import windows_probe
        captured = {}
        def send_post(*unused):
            original = windows_probe._bind
            def binder(dll, name, args, result):
                function = original(dll, name, args, result)
                if name == 'WinHttpSendRequest':
                    def send(*values):
                        captured['headers'] = values[1]
                        captured['body'] = ctypes.string_at(values[3], values[4])
                        return function(*values)
                    return send
                return function
            return winhttp.request('https://sentinel.lab.test/v1/snapshots', 'a' * 40,
                                   method='POST', body=b'{"fictional":true}', _binder=binder)
        with patch('test_mtls_lab.probe', side_effect=send_post):
            result, options, closed, freed = test_mtls_lab.DeploymentTests().native_probe()
        self.assertEqual(result[0], 200)
        self.assertEqual(captured['body'], b'{"fictional":true}')
        self.assertIn('application/json', captured['headers'])
        self.assertEqual([number for _, number, _ in options], [84, 63, 47])
        self.assertEqual(closed, [5, 4, 3])


class DeploymentAndAdminTests(unittest.TestCase):
    def test_admin_preview_never_creates_database_or_requests_confirmation(self):
        from berga_sentinel.backend.registry import main
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / 'absent.sqlite3'
            with patch.object(sys, 'argv', ['admin', '--database', str(database), 'migrate']), \
                 patch('builtins.input', side_effect=AssertionError('Preview must not prompt')), \
                 contextlib.redirect_stdout(io.StringIO()):
                main()
            self.assertFalse(database.exists())

    def test_bundle_2b_is_explicit_and_has_no_private_configuration(self):
        import test_virtualbox_lab
        root = Path(__file__).resolve().parents[1]
        import zipfile
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / 'fictitious-2b.zip'
            exporter = test_virtualbox_lab.exporter
            exporter.export_lab(root, archive, phase2b=True)
            with zipfile.ZipFile(archive) as bundle:
                names = set(bundle.namelist())
                self.assertIn('src/berga_sentinel/backend/authentication.py', names)
                self.assertIn('src/berga_sentinel/agent/transport/winhttp.py', names)
                self.assertNotIn('proxy-secret', names)
                self.assertNotIn('allowed-clients.json', names)
                self.assertFalse(any(name.endswith(('.pem', '.key', '.sqlite3')) for name in names))

    def test_2b_template_preserves_probe_and_proxy_identity_is_not_external(self):
        root = Path(__file__).resolve().parents[1]
        template = (root / 'lab/mtls/nginx-phase2b.conf.template').read_text()
        self.assertIn('location = /lab/mtls-probe', template)
        self.assertIn('location = /v1/snapshots', template)
        self.assertEqual(template.count('proxy_pass_request_headers off;'), 2)
        self.assertEqual(template.count('include /etc/berga-mtls-lab/proxy-identity.conf;'), 2)
        self.assertIn('ssl_verify_client on;', template)
        self.assertIn('client_max_body_size 4m;', template)
        # Only client expectations may use this prefix; authentication remains proxy-owned.
        import re
        self.assertEqual(set(re.findall(r'\$http_x_berga[A-Za-z0-9_]*', template)),
                         {'$http_x_berga_expected_client', '$http_x_berga_expected_endpoint'})
        self.assertIn('proxy_set_header X-Berga-Lab-Verify $ssl_client_verify;', template)
        self.assertIn('proxy_set_header X-Berga-Lab-Cert $ssl_client_escaped_cert;', template)
        self.assertNotIn('127.0.0.1:8000', template)
