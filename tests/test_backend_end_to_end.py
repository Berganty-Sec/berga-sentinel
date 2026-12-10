"""No mocks in the main flow: PKI assertions, ASGI, SQLite, spawned worker, Core.

ASGITransport simulates the protected UDS/proxy boundary, not a TLS handshake.
All credentials/certificates are generated only inside the temporary laboratory.
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import quote
from uuid import uuid4

import httpx
from test_agent import snapshot
from berga_sentinel.agent.models import AgentSnapshot, CollectionStatus, CollectedField, FirewallProfile
from berga_sentinel.backend.api import create_authenticated_app
from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
from berga_sentinel.backend.analysis_storage import initialize_analysis
from berga_sentinel.backend.dashboard_api import create_dashboard_app
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.operator_storage import OperatorRegistry, PERMISSIONS, initialize_operators
from berga_sentinel.backend.processing_storage import initialize_processing
from berga_sentinel.backend.registry import AgentRegistry
from berga_sentinel.backend.runner import RunnerConfig, WorkerRunner, runner_status
from berga_sentinel.backend.runner_storage import initialize_runner
from berga_sentinel.backend.worker_storage import initialize_worker
from berga_sentinel.mtls_lab.pki import generate_lab


class EndToEndTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='berga-e2e-FICTITIOUS-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.database = self.path / 'fixture.sqlite3'
        generate_lab(self.path / 'pki', password=b'FICTITIOUS-LAB-ONLY')
        self.repository = AuthenticatedSnapshotRepository(self.database)
        self.repository.initialize()
        migrate(self.repository)
        initialize_processing(self.repository)
        initialize_analysis(self.repository)
        initialize_worker(self.repository)
        initialize_operators(self.repository)
        initialize_runner(self.repository)
        self.registry = AgentRegistry(self.repository)
        self.items = [self.posture(), self.posture()]
        self.principals = []
        for alias, item in zip(('client-a', 'client-b'), self.items):
            fingerprint = self.registry.register((self.path / 'pki' / (alias + '.pem')).read_bytes(),
                str(uuid4()), str(uuid4()), item.identity.agent_id.value)
            self.principals.append(self.registry.resolve(fingerprint))
        operators = OperatorRegistry(self.repository)
        operator_id = str(uuid4())
        operators.register(operator_id, 'https://idp.example.test', 'FICTITIOUS-OPERATOR')
        operators.grant(operator_id, self.principals[0].client_id, PERMISSIONS)
        ingress = create_authenticated_app(self.database, 'a' * 64,
            json.loads((self.path / 'pki/allowed-clients.json').read_text()))
        dashboard = create_dashboard_app(self.database, gateway_secret='d' * 64,
            issuer='https://idp.example.test', cursor_secret=b'\x11' * 32)
        self.ingress = httpx.AsyncClient(transport=httpx.ASGITransport(app=ingress, client=None), base_url='https://fixture')
        self.dashboard = httpx.AsyncClient(transport=httpx.ASGITransport(app=dashboard, client=None), base_url='https://fixture')
        self.addAsyncCleanup(self.ingress.aclose)
        self.addAsyncCleanup(self.dashboard.aclose)
        self.operator_headers = {'X-Berga-Operator-Proxy-Token': 'd' * 64, 'X-Berga-Operator-Verified': 'SUCCESS',
            'X-Berga-Operator-Issuer': 'https://idp.example.test', 'X-Berga-Operator-Subject': 'FICTITIOUS-OPERATOR'}
        self.config = RunnerConfig(interval_seconds=0.1, cycle_timeout_seconds=15,
            shutdown_seconds=5, heartbeat_seconds=0.2, max_backoff_seconds=1)

    @staticmethod
    def posture():
        item = snapshot()
        field = item.security.firewall_status
        profiles = tuple(FirewallProfile(CollectedField(n, field.observed_at, field.source, CollectionStatus.OK),
            CollectedField(True, field.observed_at, field.source, CollectionStatus.OK)) for n in ('Domain', 'Private', 'Public'))
        return replace(item, security=replace(item.security, firewall_profiles=profiles,
            firewall_status=replace(field, value=3), defender_enabled=replace(item.security.defender_enabled, value=False)))

    async def ingest(self, item, alias='client-a', headers=None):
        headers = headers if headers is not None else {'content-type': 'application/json', 'x-berga-proxy-token': 'a' * 64,
            'x-berga-lab-verify': 'SUCCESS', 'x-berga-lab-cert': quote((self.path / 'pki' / (alias + '.pem')).read_text(), safe='')}
        return await self.ingress.post('/v1/snapshots', content=item.to_json() if hasattr(item, 'to_json') else item, headers=headers)

    async def read(self, resource, principal=None, headers=None):
        principal = principal or self.principals[0]
        root = '/dashboard/v1/clients/' + principal.client_id
        path = root + ('/worker' if resource == 'worker' else '/endpoints/' + principal.endpoint_id + '/' + resource)
        return await self.dashboard.get(path, headers=self.operator_headers if headers is None else headers)

    async def run_service(self, cycles=1):
        return await asyncio.to_thread(WorkerRunner(self.database, config=self.config).run, cycles=cycles)

    async def test_live_scheduler_ingestion_inventory_analysis_and_authenticated_queries(self):
        first_cycle, resume = threading.Event(), threading.Event()
        stop = threading.Event()
        results = []
        def observed(result):
            results.append(result)
            if len(results) == 1:
                first_cycle.set()
                if not resume.wait(10):
                    stop.set()
            else:
                stop.set()
        # Controlled test executor, joined before fixture cleanup; service itself
        # starts no threads. The first poll happens before snapshot arrival.
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(WorkerRunner(self.database, config=self.config).run,
                                 stop_event=stop, on_cycle=observed)
            try:
                self.assertTrue(await asyncio.to_thread(first_cycle.wait, 10))
                self.assertEqual((await self.ingest(self.items[0], headers={})).status_code, 403)
                receipt = await self.ingest(self.items[0])
                self.assertEqual(receipt.status_code, 201, receipt.text)
                duplicate = await self.ingest(self.items[0])
                self.assertEqual(duplicate.status_code, 200)
                self.assertEqual(receipt.json()['received_at'], duplicate.json()['received_at'])
                self.assertEqual((await self.ingest(self.items[1], 'client-b')).status_code, 201)
            finally:
                resume.set()
            self.assertEqual(await asyncio.to_thread(future.result, 20), 2)
        self.assertEqual([r['metrics']['processed'] for r in results], [0, 2])
        inventory = await self.read('inventory')
        self.assertEqual(inventory.status_code, 200, inventory.text)
        values = {v['field']: v for v in inventory.json()['items']}
        self.assertEqual(values['inventory.cpu']['value'], 'Test CPU')
        self.assertEqual(values['inventory.ram_total_bytes']['value'], 8 * 1024**3)
        metadata = inventory.json()['metadata']
        self.assertEqual(metadata['received_at'], receipt.json()['received_at'])
        for key in ('started_at', 'completed_at', 'received_at', 'projected_at'):
            self.assertIn(key, metadata)
        analysis = await self.read('analyses')
        self.assertEqual(analysis.status_code, 200, analysis.text)
        result = analysis.json()['items'][0]
        self.assertEqual(result['state'], 'completed')
        self.assertEqual(result['currentness'], 'current')
        # Shared agent fixture: Defender off, BitLocker off, RDP on, updates last installed in 2001,
        # Public profile accepting inbound connections and the only active antivirus out of date.
        self.assertEqual({f['rule_id']: f['severity'] for f in result['findings']}, {
            'posture.windows_defender_antivirus_enabled': 'Alta', 'posture.windows_bitlocker_system_drive': 'Alta',
            'posture.windows_remote_desktop_exposure': 'Média', 'posture.windows_updates_status': 'Alta',
            'posture.windows_firewall_inbound_default': 'Alta', 'posture.windows_antivirus_status': 'Média'})
        self.assertTrue(result['rules_version'])
        self.assertIn('projected_at', result)
        self.assertIn('analyzed_at', result)
        self.assertEqual((await self.read('analyses', self.principals[1])).status_code, 404)
        self.assertEqual((await self.read('analyses', headers={})).status_code, 401)
        self.assertEqual((await self.read('worker')).json()['metrics']['completed_total'], 1)
        # Real restart uses the same persisted tasks; no duplicate projection/result.
        await self.run_service()
        with self.repository._connection() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM inventory_snapshots').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT count(*) FROM risk_analyses').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT sum(attempts) FROM worker_tasks').fetchone()[0], 2)
        self.assertEqual(runner_status(self.database)['state'], 'stopped')

    async def test_incomplete_old_and_adulterated_snapshots_never_become_safe(self):
        partial = replace(self.items[0], snapshot_id=str(uuid4()), security=replace(self.items[0].security,
            defender_enabled=replace(self.items[0].security.defender_enabled, value=None,
                status=CollectionStatus.COLLECTION_FAILED, error='timeout')))
        self.assertEqual((await self.ingest(partial)).status_code, 201)
        raw = json.loads(self.items[0].to_json())
        old_at = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
        def age(value):
            if isinstance(value, dict):
                for key in value:
                    if key in {'observed_at', 'started_at', 'completed_at'}:
                        value[key] = old_at
                    else:
                        age(value[key])
            elif isinstance(value, list):
                for item in value:
                    age(item)
        age(raw)
        raw['snapshot_id'] = str(uuid4())
        old = AgentSnapshot.from_json(json.dumps(raw).encode())
        self.assertEqual((await self.ingest(old)).status_code, 201)
        invalid = replace(self.items[0], snapshot_id=str(uuid4()))
        self.assertEqual((await self.ingest(invalid)).status_code, 201)
        # Tamper only the synthetic fixture DB after authenticated persistence.
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET content=? WHERE snapshot_id=?',
                (b'FICTITIOUS ADULTERATION', invalid.snapshot_id))
        self.assertEqual((await self.ingest(b'{invalid JSON')).status_code, 422)
        await self.run_service()
        response = await self.read('analyses')
        self.assertEqual(response.status_code, 200, response.text)
        by_snapshot = {r['snapshot_id']: r for r in response.json()['items']}
        self.assertEqual(by_snapshot[partial.snapshot_id]['state'], 'partial')
        self.assertEqual(by_snapshot[old.snapshot_id]['state'], 'not_analyzable')
        self.assertEqual(by_snapshot[old.snapshot_id]['freshness'], 'stale')
        self.assertNotIn(invalid.snapshot_id, by_snapshot)
        self.assertTrue(all(r['effective_state'] != 'completed' for r in by_snapshot.values()))
        with self.repository._connection() as db:
            state = db.execute('SELECT state,error_code FROM worker_tasks WHERE snapshot_id=?', (invalid.snapshot_id,)).fetchone()
            self.assertEqual(tuple(state), ('blocked', 'snapshot_invalid'))
        self.assertEqual((await self.read('inventory')).json()['metadata']['is_latest_received_snapshot'], False)
        await self.run_service()
        self.assertEqual((await self.read('worker')).json()['metrics']['blocked_total'], 1)
