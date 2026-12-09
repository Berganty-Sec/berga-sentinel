"""Authenticated web contracts over real ASGI components; UDS proof is separate."""
import unittest
from uuid import uuid4
from pathlib import Path
import test_backend_gateway as fixtures
from berga_sentinel.backend.operator_storage import PERMISSIONS


class DashboardWebTests(unittest.IsolatedAsyncioTestCase):
    register = fixtures.GatewayTests.register
    persist = fixtures.GatewayTests.persist
    source = fixtures.GatewayTests.source
    seed = fixtures.GatewayTests.seed
    flow = fixtures.GatewayTests.flow
    login = fixtures.GatewayTests.login
    path = fixtures.GatewayTests.path
    asyncSetUp = fixtures.GatewayTests.asyncSetUp

    async def test_entry_redirect_and_all_assets_require_real_session(self):
        response = await self.browser.get('/')
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers['location'], '/auth/login')
        for path in ('/ui/session', '/assets/app.js', '/assets/core.js', '/assets/style.css', '/dashboard/v1/clients'):
            self.assertEqual((await self.browser.get(path)).status_code, 401)
        await self.login()
        response = await self.browser.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn('/assets/app.js', response.text)
        for name in ('app.js', 'core.js', 'style.css'):
            response = await self.browser.get('/assets/' + name)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertEqual((await self.browser.get('/assets/gateway.json')).status_code, 404)

    async def test_session_minimal_csrf_and_csp_no_oauth_tokens(self):
        await self.login()
        response = await self.browser.get('/ui/session')
        self.assertEqual(set(response.json()), {'schema_version','operator_id','expires_at','idle_seconds','new_login','csrf','poll_seconds'})
        self.assertEqual(response.json()['operator_id'], self.opid)
        self.assertNotIn(self.lab.last_token, response.text)
        self.assertNotIn(self.config.gateway_secret, response.text)
        policy = response.headers['content-security-policy']
        self.assertIn("script-src 'self'", policy)
        self.assertNotIn('unsafe-inline', policy)
        self.assertNotIn('unsafe-eval', policy)
        result = await self.browser.post('/auth/logout', data={'csrf': response.json()['csrf']}, headers={'Origin': self.config.public_origin})
        self.assertEqual(result.status_code, 303)
        self.assertEqual((await self.browser.get('/ui/session')).status_code, 401)

    async def test_clients_use_live_registry_and_never_enumerate_other_client(self):
        await self.login()
        response = await self.browser.get('/dashboard/v1/clients')
        self.assertEqual(response.json()['items'], [{'client_id':self.principal.client_id,'permissions':sorted(PERMISSIONS)}])
        self.assertNotIn(self.other.client_id, response.text)
        self.assertEqual(response.json()['metadata']['total_authorized_endpoints'], 1)
        for permission in PERMISSIONS:
            self.registry.revoke(self.opid, self.principal.client_id, permission)
        empty = (await self.browser.get('/dashboard/v1/clients')).json()
        self.assertEqual(empty['items'], [])
        self.assertEqual(empty['metadata']['total_authorized_endpoints'], 0)
        self.assertEqual((await self.browser.get(self.path('endpoints'))).status_code, 404)

    async def test_clients_signed_pagination_bound_to_operator(self):
        await self.login()
        self.registry.grant(self.opid, self.other.client_id, frozenset({'worker:read'}))
        page = (await self.browser.get('/dashboard/v1/clients?limit=1')).json()
        cursor = page['page']['next_cursor']
        self.assertIsNotNone(cursor)
        second = (await self.browser.get('/dashboard/v1/clients', params={'limit':1,'cursor':cursor})).json()
        self.assertNotEqual(page['items'][0]['client_id'],second['items'][0]['client_id'])
        self.assertIsNone(second['page']['next_cursor'])
        self.assertEqual((await self.browser.get('/dashboard/v1/clients', params={'cursor':cursor+'x'})).status_code,400)
        self.lab.subject='fixture-second-operator'
        other_op=str(uuid4())
        self.registry.register(other_op,self.lab.issuer,self.lab.subject)
        self.registry.grant(other_op,self.principal.client_id,PERMISSIONS)
        await self.login()
        self.assertEqual((await self.browser.get('/dashboard/v1/clients',params={'cursor':cursor})).status_code,400)

    async def test_expired_and_disabled_session_cannot_access_assets_or_clients(self):
        await self.login()
        self.registry.disable(self.opid)
        for path in ('/assets/app.js','/ui/session','/dashboard/v1/clients'):
            self.assertEqual((await self.browser.get(path)).status_code,401)

    async def test_cross_origin_and_unknown_query_denied(self):
        await self.login()
        for path in ('/assets/app.js','/ui/session','/dashboard/v1/clients'):
            self.assertEqual((await self.browser.get(path,headers={'Sec-Fetch-Site':'cross-site'})).status_code,403)
        self.assertEqual((await self.browser.get('/ui/session?client_id=arbitrary')).status_code,403)
        self.assertEqual((await self.browser.get('/dashboard/v1/clients?client_id=arbitrary')).status_code,400)

    async def test_total_endpoint_count_and_real_core_integrity(self):
        await self.login()
        endpoints=(await self.browser.get(self.path('endpoints'))).json()
        self.assertEqual(endpoints['metadata']['total'],1)
        analysis=(await self.browser.get(self.path())).json()['items'][0]
        self.assertEqual(len(analysis['findings']),2)
        self.assertEqual(analysis['rules_version'],self.analyzer.rules_version)
        self.assertNotIn('risk_score',endpoints)

    def test_production_assets_match_reviewed_source_and_avoid_html_injection(self):
        root=Path(__file__).resolve().parents[1]
        for name in ('index.html','app.js','core.js','style.css'):
            self.assertEqual((root/'frontend'/name).read_bytes(),__import__('importlib.resources',fromlist=['files']).files('berga_sentinel.backend').joinpath('web',name).read_bytes())
        source=(root/'frontend/app.js').read_text(encoding='utf-8')
        for forbidden in ('innerHTML','localStorage','eval('):
            self.assertNotIn(forbidden,source)
        # sessionStorage only holds the non-secret per-tab marker; no token, CSRF or data.
        self.assertEqual(source.count('sessionStorage'),2)
        self.assertIn('tabPeer(typeof BroadcastChannel===\'function\'?new BroadcastChannel(\'berga-sentinel-tab\'):null,sessionStorage)',source)
        self.assertIn('claimTab(sessionStorage,session,peer.ask)',source)
        core=(root/'frontend/core.js').read_text(encoding='utf-8')
        self.assertNotIn('localStorage',core)
        self.assertEqual(core.count('setItem('),1)
        self.assertIn("storage.setItem(TAB_MARKER,'1')",core)

    async def test_current_analysis_uses_real_gateway_identity_and_live_permissions(self):
        path = self.path() + '/current'
        self.assertEqual((await self.browser.get(path)).status_code, 401)
        await self.login()
        response = await self.browser.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()['items']), 1)
        self.assertEqual(response.json()['items'][0]['analysis_id'], self.analyzer.analysis_id)
        self.assertEqual((await self.browser.get(path+'?limit=1')).status_code, 400)
        self.registry.revoke(self.opid, self.principal.client_id, 'analyses:read')
        self.assertEqual((await self.browser.get(path)).status_code, 404)


if __name__ == '__main__':
    unittest.main()
