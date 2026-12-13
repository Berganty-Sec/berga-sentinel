"""Dashboard API uses fictitious gateway assertions, in-process ASGI and temp SQLite."""
from dataclasses import replace
from datetime import timedelta
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx
import test_backend_analysis as analysis_fixtures
import test_backend_processing as processing_fixtures
from berga_sentinel.agent.models import CollectionStatus, HARDENING_FIELDS, OPTIONAL_FIELDS
from berga_sentinel.backend import analysis
from berga_sentinel.backend.analysis import CentralRiskAnalyzer
from berga_sentinel.backend.dashboard_api import create_dashboard_app
from berga_sentinel.backend.dashboard_queries import DashboardReader
from berga_sentinel.backend.dashboard_storage import DashboardRepository
from berga_sentinel.backend.models import StorageUnavailable
from berga_sentinel.backend.operator_storage import (OperatorRegistry, OperatorContext, PERMISSIONS,
    initialize_operators, resolve_operator, UnauthorizedOperator)
from berga_sentinel.backend.worker import SnapshotWorker
from berga_sentinel.backend.worker_storage import initialize_worker
from berga_sentinel.config import RuleConfig


ISSUER = 'https://idp.example.test'
GATEWAY_KEY = 'd' * 64
CURSOR_KEY = b'\x11' * 32


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    register = analysis_fixtures.AnalysisTests.register
    persist = analysis_fixtures.AnalysisTests.persist
    source = analysis_fixtures.AnalysisTests.source
    seed = analysis_fixtures.AnalysisTests.seed

    async def asyncSetUp(self):
        analysis_fixtures.AnalysisTests.setUp(self)
        initialize_worker(self.repository)
        initialize_operators(self.repository)
        self.operators = OperatorRegistry(self.repository)
        self.operator_id, self.other_operator_id = str(uuid4()), str(uuid4())
        self.operators.register(self.operator_id, ISSUER, 'fixture-alice')
        self.operators.register(self.other_operator_id, ISSUER, 'fixture-bob')
        self.operators.grant(self.operator_id, self.principal.client_id, PERMISSIONS)
        self.operators.grant(self.other_operator_id, self.other.client_id, PERMISSIONS)
        analysis_fixtures.AnalysisTests.unsafe(self)
        self.seed()
        self.analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference)
        self.app = self.make_app()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=None),
                                       base_url='https://dashboard.fixture')
        self.addAsyncCleanup(self.client.aclose)
        self.headers = {'X-Berga-Operator-Proxy-Token': GATEWAY_KEY, 'X-Berga-Operator-Verified': 'SUCCESS',
                        'X-Berga-Operator-Issuer': ISSUER, 'X-Berga-Operator-Subject': 'fixture-alice'}

    def make_app(self, **kwargs):
        return create_dashboard_app(self.database, gateway_secret=GATEWAY_KEY, issuer=ISSUER,
                                    cursor_secret=CURSOR_KEY, clock=lambda: self.reference, **kwargs)

    def path(self, route, *, principal=None, endpoint_id=None):
        principal = principal or self.principal
        root = '/dashboard/v1/clients/' + principal.client_id
        return root + ('/endpoints' if route == 'endpoints' else '/worker' if route == 'worker'
                       else '/endpoints/' + (endpoint_id or principal.endpoint_id) + '/' + route)

    async def get(self, route, *, principal=None, endpoint_id=None, headers=None, params=None):
        return await self.client.get(self.path(route, principal=principal, endpoint_id=endpoint_id),
                                     headers=self.headers if headers is None else headers, params=params)

    async def collect_pages(self, route, *, limit=2):
        items, cursor = [], None
        for _ in range(100):
            params = {'limit': limit}
            if cursor:
                params['cursor'] = cursor
            response = await self.get(route, params=params)
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            items.extend(payload['items'])
            cursor = payload['page']['next_cursor']
            if cursor is None:
                return items
        self.fail('Pagination did not terminate')

    async def test_all_routes_require_authentication_even_unknown_paths(self):
        for route in ('endpoints', 'inventory', 'analyses', 'analyses/current', 'worker'):
            response = await self.get(route, headers={})
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.json(), {'schema_version': 'dashboard.v1', 'error': {'code': 'authentication_required'}})
        for route in ('/docs', '/openapi.json', '/health', '/unknown'):
            self.assertEqual((await self.client.get(route)).status_code, 401)

    async def test_correct_assertion_over_tcp_is_rejected(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='https://fixture') as client:
            response = await client.get(self.path('endpoints'), headers=self.headers)
        self.assertEqual(response.status_code, 401)

    async def test_agent_credentials_and_headers_never_authenticate_operator(self):
        for headers in ({'X-Berga-Lab-Verify': 'SUCCESS', 'X-Berga-Lab-Cert': 'FICTITIOUS CERT'},
                        {**self.headers, 'X-Berga-Lab-Verify': 'SUCCESS'},
                        {**self.headers, 'Authorization': 'Bearer FICTITIOUS AGENT TOKEN'},
                        {**self.headers, 'X-Berga-Operator-Proxy-Token': self.principal.subject}):
            self.assertEqual((await self.get('endpoints', headers=headers)).status_code, 401)
        with self.assertRaises(ValueError):
            create_dashboard_app(self.database, gateway_secret=self.principal.subject, issuer=ISSUER, cursor_secret=CURSOR_KEY)

    async def test_bad_duplicate_unverified_or_unknown_operator_assertions_fail(self):
        for field, value in (('X-Berga-Operator-Proxy-Token', '0' * 64), ('X-Berga-Operator-Verified', 'FAILURE'),
                             ('X-Berga-Operator-Issuer', 'https://other.example.test'),
                             ('X-Berga-Operator-Subject', 'fixture-unknown')):
            self.assertEqual((await self.get('endpoints', headers={**self.headers, field: value})).status_code, 401)
        headers = list(self.headers.items()) + [('X-Berga-Operator-Subject', 'fixture-alice')]
        self.assertEqual((await self.get('endpoints', headers=headers)).status_code, 401)

    async def test_operator_isolated_from_other_and_nonexistent_clients(self):
        expected = {'schema_version': 'dashboard.v1', 'error': {'code': 'not_available'}}
        for route in ('endpoints', 'inventory', 'analyses', 'analyses/current', 'worker'):
            cross = await self.get(route, principal=self.other)
            absent = await self.client.get(self.path(route).replace(self.principal.client_id, str(uuid4())), headers=self.headers)
            self.assertEqual((cross.status_code, absent.status_code), (404, 404))
            self.assertEqual(cross.json(), expected)
            self.assertEqual(absent.json(), expected)

    async def test_endpoint_cross_access_and_unknown_identifier_use_same_denial(self):
        for route in ('inventory', 'analyses'):
            cross = await self.get(route, endpoint_id=self.other.endpoint_id)
            absent = await self.get(route, endpoint_id=str(uuid4()))
            invalid = await self.get(route, endpoint_id='invalid-id')
            self.assertEqual([r.status_code for r in (cross, absent, invalid)], [404, 404, 404])
            self.assertEqual(cross.json(), absent.json())
            self.assertEqual(absent.json(), invalid.json())

    async def test_minimal_permissions_are_independent_per_route(self):
        for permission in PERMISSIONS - {'endpoints:read'}:
            self.operators.revoke(self.operator_id, self.principal.client_id, permission)
        self.assertEqual((await self.get('endpoints')).status_code, 200)
        for route in ('inventory', 'analyses', 'worker'):
            self.assertEqual((await self.get(route)).status_code, 404)

    async def test_revocation_and_disabled_operator_take_effect_next_request(self):
        self.assertEqual((await self.get('inventory')).status_code, 200)
        self.operators.revoke(self.operator_id, self.principal.client_id, 'inventory:read')
        self.assertEqual((await self.get('inventory')).status_code, 404)
        self.operators.disable(self.operator_id)
        self.assertEqual((await self.get('endpoints')).status_code, 401)

    async def test_valid_operator_can_have_explicit_permissions_for_multiple_clients(self):
        self.operators.grant(self.operator_id, self.other.client_id, frozenset({'endpoints:read'}))
        response = await self.get('endpoints', principal=self.other)
        self.assertEqual(response.status_code, 200)
        self.assertEqual([v['endpoint_id'] for v in response.json()['items']], [self.other.endpoint_id])
        self.assertEqual((await self.get('analyses', principal=self.other)).status_code, 404)

    async def test_endpoint_pagination_is_deterministic_and_has_no_duplicates(self):
        for _ in range(4):
            item = processing_fixtures.snapshot()
            agent, endpoint = item.identity.agent_id.value, str(uuid4())
            with self.repository._connection() as db:
                db.execute('INSERT INTO agents VALUES (?,?,?,1)', (agent, self.principal.client_id, endpoint))
        items = await self.collect_pages('endpoints', limit=2)
        ids = [item['endpoint_id'] for item in items]
        self.assertEqual(len(ids), 5)
        self.assertEqual(ids, sorted(set(ids)))
        self.assertTrue(all(item['client_id'] == self.principal.client_id for item in items))

    async def test_inventory_pagination_returns_typed_observations_and_provenance(self):
        items = await self.collect_pages('inventory', limit=3)
        paths = [item['field'] for item in items]
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue(all(path.startswith(('identity.', 'inventory.')) for path in paths))
        cpu = next(item for item in items if item['field'] == 'inventory.cpu')
        self.assertEqual(cpu['value'], 'Test CPU')
        self.assertEqual(cpu['status'], 'ok')
        self.assertTrue(cpu['source'])
        self.assertTrue(cpu['observed_at'])
        self.assertEqual(cpu['freshness'], 'fresh')
        self.assertNotIn('security.defender_enabled', paths)
        self.assertNotIn('identity.agent_id', paths)

    async def test_inventory_cursor_freezes_snapshot_between_pages(self):
        first = (await self.get('inventory', params={'limit': 1})).json()
        original = first['metadata']['snapshot_id']
        newer = processing_fixtures.snapshot()
        newer = replace(newer, identity=replace(newer.identity,
            agent_id=replace(newer.identity.agent_id, value=self.principal.agent_id)))
        self.seed(newer)
        next_page = await self.get('inventory', params={'limit': 1, 'cursor': first['page']['next_cursor']})
        self.assertEqual(next_page.status_code, 200)
        self.assertEqual(next_page.json()['metadata']['snapshot_id'], original)
        self.assertFalse(next_page.json()['metadata']['is_latest_received_snapshot'])

    async def test_analyses_paginated_with_findings_versions_and_freshness(self):
        changed = CentralRiskAnalyzer(self.repository, rule_config=RuleConfig(severity_thresholds=(99,98,97,96)))
        changed.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference)
        items = await self.collect_pages('analyses', limit=1)
        self.assertEqual(len(items), 2)
        keys = [(r['snapshot_id'], r['analysis_id']) for r in items]
        self.assertEqual(keys, sorted(set(keys)))
        for item in items:
            self.assertTrue(item['rules_version'])
            self.assertTrue(item['engine_version'])
            self.assertEqual(item['freshness'], 'fresh')
            self.assertEqual(item['state'], 'completed')
            self.assertEqual(len(item['findings']), 2)
            self.assertTrue(item['evaluations'][0]['observations'][0]['source'])
            self.assertTrue(item['findings'][0]['justification'])
        historical = next(item for item in items if not item['is_current_rule_version'])
        self.assertEqual(historical['effective_state'], 'not_analyzable')
        self.assertEqual(historical['currentness'], 'historical_version')

    async def test_old_results_keep_history_but_are_not_current_safe_state(self):
        self.reference += timedelta(days=2)
        response = await self.get('analyses')
        self.assertEqual(response.status_code, 200)
        result = response.json()['items'][0]
        self.assertEqual(result['state'], 'completed')
        self.assertEqual(result['freshness'], 'stale')
        self.assertEqual(result['effective_state'], 'not_analyzable')
        self.assertEqual(len(result['findings']), 2)
        inventory = (await self.get('inventory')).json()
        self.assertEqual(inventory['metadata']['freshness'], 'stale')

    async def test_new_pending_snapshot_supersedes_old_analysis_without_hiding_history(self):
        newer = replace(self.item, snapshot_id=str(uuid4()))
        self.persist(newer)
        result = (await self.get('analyses')).json()['items'][0]
        self.assertEqual(result['currentness'], 'superseded')
        self.assertEqual(result['effective_state'], 'not_analyzable')
        inventory = (await self.get('inventory')).json()['metadata']
        self.assertEqual(inventory['latest_ingestion_state'], 'pending')
        self.assertFalse(inventory['is_latest_received_snapshot'])

    async def test_partial_and_missing_data_remain_explicit_in_read_contract(self):
        unknown = replace(self.item.security.defender_enabled, value=None, status=CollectionStatus.UNKNOWN)
        item = replace(self.item, snapshot_id=str(uuid4()), security=replace(self.item.security, defender_enabled=unknown))
        self.seed(item)
        self.analyzer.analyze(self.principal, item.snapshot_id, reference_time=self.reference)
        response = await self.get('analyses')
        self.assertEqual(response.status_code, 200)
        result = next(r for r in response.json()['items'] if r['snapshot_id'] == item.snapshot_id)
        self.assertEqual((result['state'], result['collection_state']), ('partial', 'partial'))
        evaluation = next(e for e in result['evaluations'] if 'defender' in e['rule_id'])
        self.assertEqual(evaluation['state'], 'missing')
        self.assertEqual(evaluation['observations'][0]['status'], 'unknown')
        self.assertIsNone(evaluation['observations'][0]['value'])

    async def test_analysis_lists_every_collected_security_control(self):
        result = (await self.get('analyses')).json()['items'][0]
        controls = result['security_observations']
        paths = [o['field'] for o in controls]
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue(all(path.startswith('security.') for path in paths))
        expected = {f'security.{name}': getattr(self.item.security, name) for name in (
            'firewall_status', 'defender_enabled', 'defender_realtime_enabled', 'defender_signature_version',
            'uac_enabled', 'updates_service_state', 'updates_last_install')}
        expected['security.firewall_profiles[0].enabled'] = self.item.security.firewall_profiles[0].enabled
        for path, field in expected.items():
            observation = next(o for o in controls if o['field'] == path)
            self.assertEqual((observation['value'], observation['status'], observation['source']),
                             (field.value, field.status.value, field.source))
        # Inventory still excludes security fields; they are read only with analysis permission.
        inventory = [i['field'] for i in await self.collect_pages('inventory', limit=50)]
        self.assertFalse(any(path.startswith('security.') for path in inventory))

    async def test_hardening_controls_reach_dashboard_and_legacy_snapshots_still_work(self):
        from berga_sentinel.agent.models import COVERAGE_FIELDS, HARDENING_FIELDS, OPTIONAL_FIELDS
        current = (await self.get('analyses')).json()['items'][0]
        paths = {o['field'] for o in current['security_observations']}
        self.assertTrue({f'security.{name}' for name in HARDENING_FIELDS} <= paths)
        # Schema 1.2 coverage controls, list rows included, reach the Security tab too.
        self.assertTrue({f'security.{name}' for name in COVERAGE_FIELDS if name != 'antivirus_products'} <= paths)
        self.assertTrue({'security.antivirus_products[0].name', 'security.antivirus_products[0].enabled',
                         'security.antivirus_products[0].up_to_date'} <= paths)
        legacy = replace(self.item, snapshot_id=str(uuid4()), schema_version='1.0', agent_version='0.1.0',
                         security=replace(self.item.security, **{name: None for name in OPTIONAL_FIELDS}))
        self.seed(legacy)
        self.analyzer.analyze(self.principal, legacy.snapshot_id, reference_time=self.reference)
        result = next(r for r in (await self.get('analyses')).json()['items'] if r['snapshot_id'] == legacy.snapshot_id)
        # An old agent does not collect the hardening controls: partial, never presumed safe.
        self.assertEqual(result['state'], 'partial')
        hardening = [e for e in result['evaluations'] if e['evidence_kind'] not in analysis.LEGACY_SCOPE]
        self.assertEqual(len(hardening), 11)
        self.assertEqual({e['state'] for e in hardening}, {'missing'})
        self.assertFalse(any(name in o['field'] for e in hardening for o in e['observations'] for name in HARDENING_FIELDS))
        legacy_paths = {o['field'] for o in result['security_observations']}
        self.assertIn('security.uac_enabled', legacy_paths)
        self.assertFalse(any(name in path for path in legacy_paths for name in OPTIONAL_FIELDS))

    async def test_worker_metrics_are_aggregate_and_isolated(self):
        worker = SnapshotWorker(self.repository, clock=lambda: self.reference.timestamp())
        worker.run_batch(self.principal)
        self.persist(self.other_item, self.other)
        response = await self.get('worker')
        self.assertEqual(response.status_code, 200)
        metrics = response.json()['metrics']
        self.assertEqual((metrics['completed_total'], metrics['total_attempts'], metrics['pending']), (1, 1, 0))
        bob = {**self.headers, 'X-Berga-Operator-Subject': 'fixture-bob'}
        other = (await self.get('worker', principal=self.other, headers=bob)).json()['metrics']
        self.assertEqual((other['pending'], other['unregistered'], other['total_attempts']), (1, 1, 0))
        self.assertTrue(all(type(value) in (int, float) for value in metrics.values()))

    async def test_response_does_not_expose_raw_snapshots_credentials_or_private_diagnostics(self):
        for route in ('endpoints', 'inventory', 'analyses', 'analyses/current', 'worker'):
            response = await self.get(route)
            self.assertEqual(response.status_code, 200)
            body = response.text
            for private in (GATEWAY_KEY, CURSOR_KEY.hex(), self.principal.subject, ISSUER, 'fixture-alice',
                            'result_digest', 'lease_token', 'value_json', 'credential', 'technical_details', 'content'):
                self.assertNotIn(private, body)

    async def test_cursors_reject_tampering_cross_resource_client_and_operator(self):
        first = (await self.get('inventory', params={'limit': 1})).json()
        cursor = first['page']['next_cursor']
        self.assertIsNotNone(cursor)
        for route, value in (('inventory', cursor[:-1] + ('A' if cursor[-1] != 'A' else 'B')), ('endpoints', cursor)):
            self.assertEqual((await self.get(route, params={'cursor': value})).status_code, 400)
        self.operators.grant(self.other_operator_id, self.principal.client_id, PERMISSIONS)
        bob = {**self.headers, 'X-Berga-Operator-Subject': 'fixture-bob'}
        self.assertEqual((await self.get('inventory', headers=bob, params={'cursor': cursor})).status_code, 400)
        self.operators.grant(self.operator_id, self.other.client_id, PERMISSIONS)
        self.seed(self.other_item, self.other)
        self.assertEqual((await self.get('inventory', principal=self.other, params={'cursor': cursor})).status_code, 400)

    async def test_cursor_expiration_is_enforced(self):
        first = (await self.get('inventory', params={'limit': 1})).json()
        self.reference += timedelta(seconds=301)
        self.assertEqual((await self.get('inventory', params={'cursor': first['page']['next_cursor']})).status_code, 400)

    async def test_bad_query_parameters_are_bounded_and_sanitized(self):
        for params in ({'limit': 0}, {'limit': 51}, {'limit': '-1'}, {'limit': 'nan'},
                       {'cursor': 'x' * 2049}, {'unknown': 'FICTITIOUS PRIVATE VALUE'},
                       [('limit', '1'), ('limit', '2')]):
            response = await self.get('inventory', params=params)
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json()['error']['code'], 'invalid_request')
            self.assertNotIn('PRIVATE', response.text)

    async def test_errors_do_not_expose_storage_paths_sql_or_identifiers(self):
        with patch.object(DashboardReader, 'inventory', side_effect=RuntimeError('PRIVATE PATH SQL TOKEN')):
            response = await self.get('inventory')
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'schema_version': 'dashboard.v1', 'error': {'code': 'data_unavailable'}})

    async def test_corrupted_inventory_and_analysis_fail_closed(self):
        with self.repository._connection() as db:
            db.execute('UPDATE risk_analyses SET result=?', (b'FICTITIOUS CORRUPTION',))
        self.assertEqual((await self.get('analyses')).status_code, 503)
        with self.repository._connection() as db:
            db.execute("DELETE FROM inventory_observations WHERE field_path='inventory.cpu'")
        self.assertEqual((await self.get('inventory')).status_code, 503)

    async def test_read_runtime_cannot_write_and_missing_database_is_not_created(self):
        read_only = DashboardRepository(self.database)
        with read_only._connection() as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("UPDATE operators SET enabled=0")
        absent = self.database.with_name('fictitious-absent.sqlite3')
        with self.assertRaises(StorageUnavailable):
            create_dashboard_app(absent, gateway_secret=GATEWAY_KEY, issuer=ISSUER, cursor_secret=CURSOR_KEY)
        self.assertFalse(absent.exists())

    async def test_no_write_or_public_metadata_routes_exist(self):
        paths = {route.path for route in self.app.routes}
        self.assertEqual(paths, {
            '/dashboard/v1/clients',
            '/dashboard/v1/clients/{client_id}/endpoints',
            '/dashboard/v1/clients/{client_id}/endpoints/{endpoint_id}/inventory',
            '/dashboard/v1/clients/{client_id}/endpoints/{endpoint_id}/analyses',
            '/dashboard/v1/clients/{client_id}/endpoints/{endpoint_id}/analyses/current',
            '/dashboard/v1/clients/{client_id}/worker',
            '/dashboard/v1/clients/{client_id}/network',
            '/dashboard/v1/clients/{client_id}/report',
            '/dashboard/v1/clients/{client_id}/posture',
        })
        self.assertNotIn('/v1/snapshots', paths)
        for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            response = await self.client.request(method, self.path('endpoints'), headers=self.headers)
            self.assertEqual(response.status_code, 405)
        for path in ('/docs', '/openapi.json', '/health', '/unknown'):
            self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 404)

    async def test_security_headers_and_version_are_stable(self):
        response = await self.get('endpoints')
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
        self.assertNotIn('access-control-allow-origin', response.headers)
        self.assertEqual(response.json()['schema_version'], 'dashboard.v1')

    async def test_response_budget_pages_whole_records_without_truncating_values(self):
        raw = json.loads(processing_fixtures.snapshot().to_json())
        raw['identity']['agent_id']['value'] = self.principal.agent_id
        for name in ('hostname', 'windows_edition', 'windows_version', 'windows_build', 'architecture'):
            raw['identity'][name]['value'] = 'FICTITIOUS' + 'X' * 1800
        raw['snapshot_id'] = str(uuid4())
        from berga_sentinel.agent.models import AgentSnapshot
        item = AgentSnapshot.from_json(json.dumps(raw).encode())
        self.seed(item)
        app = self.make_app(max_response_bytes=8192)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=None), base_url='https://fixture') as client:
            response = await client.get(self.path('inventory'), headers=self.headers, params={'limit': 50})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertLessEqual(len(response.content), 8192)
            self.assertIsNotNone(response.json()['page']['next_cursor'])
            self.assertLess(response.json()['page']['returned'], 50)
            for value in response.json()['items']:
                if isinstance(value['value'], str) and value['value'].startswith('FICTITIOUSX'):
                    self.assertEqual(value['value'], 'FICTITIOUS' + 'X' * 1800)

    async def test_disabled_agent_credential_does_not_become_operator_authentication(self):
        with self.repository._connection() as db:
            db.execute('UPDATE credentials SET enabled=0 WHERE fingerprint=?', (self.principal.subject,))
        self.assertEqual((await self.get('inventory')).status_code, 200)
        self.assertEqual((await self.get('analyses')).status_code, 200)

    async def test_worker_integrity_errors_are_not_reported_as_healthy_metrics(self):
        worker = SnapshotWorker(self.repository, clock=lambda: self.reference.timestamp())
        worker.discover(self.principal)
        with self.repository._connection() as db:
            db.execute("UPDATE worker_tasks SET lease_until=100 WHERE state='ready'")
        response = await self.get('worker')
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('metrics', response.json())

    async def test_store_remains_unchanged_after_successful_read_requests(self):
        def records():
            with self.repository._connection() as db:
                return {table: [tuple(r) for r in db.execute('SELECT * FROM ' + table + ' ORDER BY 1,2')]
                        for table in ('operators', 'operator_permissions', 'authenticated_snapshots',
                                      'inventory_snapshots', 'inventory_observations', 'risk_analyses', 'worker_tasks')}
        before = records()
        for route in ('endpoints', 'inventory', 'analyses', 'analyses/current', 'worker'):
            self.assertEqual((await self.get(route)).status_code, 200)
        self.assertEqual(records(), before)

    async def test_permission_revocation_blocks_a_previously_valid_cursor(self):
        first = (await self.get('inventory', params={'limit': 1})).json()
        self.operators.revoke(self.operator_id, self.principal.client_id, 'inventory:read')
        response = await self.get('inventory', params={'cursor': first['page']['next_cursor']})
        self.assertEqual(response.status_code, 404)

    async def test_failed_and_non_analyzable_results_are_explicit_not_safe(self):
        unknown = lambda field: replace(field, value=None, status=CollectionStatus.UNKNOWN)
        item = replace(self.item, snapshot_id=str(uuid4()), security=replace(self.item.security,
            defender_enabled=unknown(self.item.security.defender_enabled),
            uac_enabled=unknown(self.item.security.uac_enabled),
            firewall_status=unknown(self.item.security.firewall_status), firewall_profiles=(),
            **{name: None for name in OPTIONAL_FIELDS}), schema_version='1.0', agent_version='0.1.0')
        self.seed(item)
        self.analyzer.analyze(self.principal, item.snapshot_id, reference_time=self.reference)
        failed = replace(self.item, snapshot_id=str(uuid4()))
        self.seed(failed)
        with patch('berga_sentinel.backend.analysis.classify_risks', side_effect=RuntimeError('PRIVATE FIXTURE ERROR')):
            self.analyzer.analyze(self.principal, failed.snapshot_id, reference_time=self.reference)
        response = await self.get('analyses')
        self.assertEqual(response.status_code, 200)
        rows = {v['snapshot_id']: v for v in response.json()['items']}
        self.assertEqual(rows[item.snapshot_id]['state'], 'not_analyzable')
        self.assertEqual(rows[failed.snapshot_id]['state'], 'failed')
        self.assertEqual(rows[failed.snapshot_id]['findings'], [])
        self.assertEqual(rows[failed.snapshot_id]['error_code'], 'analysis_engine_failed')
        self.assertNotIn('PRIVATE', response.text)

    async def test_operator_migration_commit_failure_rolls_back_without_partial_registry(self):
        with self.repository._connection() as db:
            db.execute('DROP TABLE operator_permissions')
            db.execute('DROP TABLE operators')
            db.execute('DROP TABLE operator_migrations')
        connect = sqlite3.connect
        class Failure(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('FICTITIOUS ADMIN COMMIT FAILURE')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                initialize_operators(self.repository)
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='operators'").fetchone())
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='operator_migrations'").fetchone())
        initialize_operators(self.repository)

    async def test_invalid_gateway_configuration_cannot_create_public_fallback(self):
        for options in ({'gateway_secret': 'invalid', 'issuer': ISSUER, 'cursor_secret': CURSOR_KEY},
                        {'gateway_secret': GATEWAY_KEY, 'issuer': 'http://idp.example.test', 'cursor_secret': CURSOR_KEY},
                        {'gateway_secret': GATEWAY_KEY, 'issuer': ISSUER, 'cursor_secret': b'short'},
                        {'gateway_secret': GATEWAY_KEY, 'issuer': ISSUER, 'cursor_secret': bytes.fromhex(GATEWAY_KEY)}):
            with self.assertRaises(ValueError):
                create_dashboard_app(self.database, **options)

    async def test_operator_admin_rejects_implicit_roles_and_agent_context(self):
        with self.assertRaises(ValueError):
            self.operators.grant(self.operator_id, self.principal.client_id, frozenset({'admin'}))
        reader = DashboardReader(DashboardRepository(self.database), cursor_secret=CURSOR_KEY)
        with self.assertRaises(UnauthorizedOperator):
            reader.endpoints(self.principal, self.principal.client_id, reference_time=self.reference)
        context = OperatorContext(self.operator_id, ISSUER, 'fixture-bob')
        with self.assertRaises(UnauthorizedOperator):
            reader.endpoints(context, self.principal.client_id, reference_time=self.reference)

    async def test_operator_migration_is_explicit_repeatable_and_does_not_touch_agent_registry(self):
        with self.repository._connection() as db:
            before = [tuple(row) for row in db.execute('SELECT * FROM credentials')]
        initialize_operators(self.repository)
        with self.repository._connection() as db:
            self.assertEqual(before, [tuple(row) for row in db.execute('SELECT * FROM credentials')])
            db.execute('DROP TABLE operator_permissions')
            db.execute('DROP TABLE operators')
            db.execute('DROP TABLE operator_migrations')
        with self.assertRaises(Exception):
            self.make_app()
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='operators'").fetchone())


    async def test_current_result_beyond_fifty_history_keys_is_selected_and_isolated(self):
        from uuid import UUID
        for i in range(1, 52):
            item = replace(self.item, snapshot_id=str(UUID(int=i)))
            self.seed(item)
            self.analyzer.analyze(self.principal, item.snapshot_id, reference_time=self.reference)
        latest = replace(self.item, snapshot_id=str(UUID(int=(1 << 128)-1)))
        self.seed(latest)
        self.analyzer.analyze(self.principal, latest.snapshot_id, reference_time=self.reference)
        history = (await self.get('analyses', params={'limit': 50})).json()
        self.assertNotIn(latest.snapshot_id, [v['snapshot_id'] for v in history['items']])
        result = await self.get('analyses/current')
        self.assertEqual(result.status_code, 200)
        self.assertEqual([v['snapshot_id'] for v in result.json()['items']], [latest.snapshot_id])
        self.assertTrue(result.json()['items'][0]['findings'])
        self.assertIsNone(result.json()['page']['next_cursor'])
        self.assertEqual((await self.get('analyses/current', principal=self.other)).status_code, 404)
        self.assertEqual((await self.get('analyses/current', headers={})).status_code, 401)
        self.assertEqual((await self.get('analyses/current', params={'cursor': 'bad'})).status_code, 400)
        self.operators.revoke(self.operator_id, self.principal.client_id, 'analyses:read')
        self.assertEqual((await self.get('analyses/current')).status_code, 404)

    async def test_new_unprocessed_receipt_never_falls_back_to_old_success(self):
        item = replace(self.item, snapshot_id=str(uuid4()))
        self.persist(item)
        response = await self.get('analyses/current')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['items'], [])

    async def test_current_query_keeps_stale_and_partial_states(self):
        self.reference += timedelta(days=2)
        row = (await self.get('analyses/current')).json()['items'][0]
        self.assertEqual(row['freshness'], 'stale')
        self.assertEqual(row['effective_state'], 'not_analyzable')

    async def test_expired_signed_cursor_is_distinct_from_tampering(self):
        first = (await self.get('inventory', params={'limit': 1})).json()
        cursor = first['page']['next_cursor']
        self.reference += timedelta(seconds=301)
        response = await self.get('inventory', params={'cursor': cursor})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['error']['code'], 'pagination_expired')
        bad = await self.get('inventory', params={'cursor': cursor+'x'})
        self.assertEqual(bad.json()['error']['code'], 'invalid_request')
        self.assertEqual((await self.get('inventory')).status_code, 200)


if __name__ == '__main__':
    unittest.main()
