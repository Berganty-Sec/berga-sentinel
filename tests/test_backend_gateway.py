"""Offline protocol/ACL tests with a compatible lab OIDC provider and real Core.

ASGI boundaries here do not constitute real UDS/TLS evidence. The separate Linux
laboratory script exercises actual sockets without adding skips to this suite.
"""
import asyncio
from dataclasses import replace
import hashlib
from html import unescape
import io
import json
import re
import unittest
from uuid import uuid4
from contextlib import redirect_stdout

import httpx
import test_backend_analysis as fixtures
from oidc_lab import OIDCLab
from berga_sentinel.backend.dashboard_api import create_dashboard_app
from berga_sentinel.backend.gateway_api import create_gateway_app, SESSION_COOKIE, FLOW_COOKIE
from berga_sentinel.backend.gateway_config import GatewayConfig
from berga_sentinel.backend.gateway_oidc import OIDCClient, OIDCRejected, OIDCIdentity
from berga_sentinel.backend.gateway_runtime import main
from berga_sentinel.backend.gateway_storage import initialize_gateway, GatewayState, token_hash
from berga_sentinel.backend.operator_storage import OperatorRegistry, initialize_operators, PERMISSIONS
from berga_sentinel.backend.worker_storage import initialize_worker


def hidden_fields(html):
    return {name: unescape(value) for name, value in re.findall(r'name="([^"]+)" value="([^"]*)"', html)}


class ASGIInternal:
    """Real dashboard app, test transport only; deliberately not UDS evidence."""
    def __init__(self, app, key):
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=None), base_url='https://internal')
        self.key = key
        self.last_headers = None

    async def read(self, path, query, session, *, report=False, slow=False):
        self.last_slow = slow
        from fastapi.responses import Response
        headers = {'X-Berga-Operator-Proxy-Token': self.key, 'X-Berga-Operator-Verified': 'SUCCESS',
            'X-Berga-Operator-Issuer': session['issuer'], 'X-Berga-Operator-Subject': session['subject']}
        self.last_headers = headers
        response = await self.client.get(path, params=query, headers=headers)
        if report and response.headers['content-type'] == 'application/pdf':
            return Response(response.content, media_type='application/pdf',
                            headers={'Content-Disposition': response.headers['content-disposition']})
        return Response(response.content, status_code=response.status_code, media_type='application/json')

    async def close(self):
        await self.client.aclose()


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    register = fixtures.AnalysisTests.register
    persist = fixtures.AnalysisTests.persist
    source = fixtures.AnalysisTests.source
    seed = fixtures.AnalysisTests.seed

    async def asyncSetUp(self):
        fixtures.AnalysisTests.setUp(self)
        initialize_worker(self.repository)
        initialize_operators(self.repository)
        initialize_gateway(self.repository)
        self.tick = self.reference.timestamp()
        self.lab = OIDCLab(clock=lambda: self.tick)
        self.registry = OperatorRegistry(self.repository)
        self.opid = str(uuid4())
        self.registry.register(self.opid, self.lab.issuer, self.lab.subject)
        self.registry.grant(self.opid, self.principal.client_id, PERMISSIONS)
        self.config = GatewayConfig(issuer=self.lab.issuer, client_id=self.lab.client_id,
            client_secret=self.lab.client_secret, redirect_uri=self.lab.redirect_uri,
            database=self.database.resolve(), api_socket=self.database.parent / 'dashboard.sock',
            gateway_secret='d' * 64, session_key=b'\x27' * 32, environment='laboratory',
            jwks_cache_seconds=30, jwks_refresh_seconds=1)
        self.oidc_http = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.lab.app), base_url=self.lab.issuer)
        self.addAsyncCleanup(self.oidc_http.aclose)
        self.oidc = OIDCClient(self.config, client=self.oidc_http, clock=lambda: self.tick)
        self.api = create_dashboard_app(self.database, gateway_secret=self.config.gateway_secret,
            issuer=self.config.issuer, cursor_secret=b'\x11' * 32, clock=lambda: self.reference)
        self.internal = ASGIInternal(self.api, self.config.gateway_secret)
        self.addAsyncCleanup(self.internal.close)
        self.app = create_gateway_app(self.config, oidc=self.oidc, internal=self.internal, clock=lambda: self.tick)
        self.browser = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='https://gateway.example.test')
        self.addAsyncCleanup(self.browser.aclose)
        self.state = GatewayState(self.config, clock=lambda: self.tick)
        fixtures.AnalysisTests.unsafe(self)
        self.seed()
        self.analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference)

    def path(self, resource='analyses', principal=None):
        p = principal or self.principal
        root = '/dashboard/v1/clients/' + p.client_id
        return root + ('/endpoints' if resource == 'endpoints' else '/worker' if resource == 'worker'
                       else '/endpoints/' + p.endpoint_id + '/' + resource)

    async def flow(self, browser=None):
        browser = browser or self.browser
        start = await browser.get('/auth/login')
        self.assertEqual(start.status_code, 303, start.text)
        authorization = await self.oidc_http.get(start.headers['location'])
        self.assertEqual(authorization.status_code, 200, authorization.text)
        return hidden_fields(authorization.text)

    async def login(self):
        fields = await self.flow()
        response = await self.browser.post('/auth/callback', data=fields)
        self.assertEqual(response.status_code, 303, response.text)
        return response

    async def test_real_oidc_pkce_signature_and_acl_flow(self):
        response = await self.login()
        result = await self.browser.get(self.path())
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(len(result.json()['items'][0]['findings']), 2)
        self.assertEqual(result.json()['items'][0]['rules_version'], self.analyzer.rules_version)
        self.assertIsNotNone(self.lab.last_verifier)
        # Each dashboard login asks the provider for credentials/2FA again.
        self.assertEqual(self.lab.last_authorization['prompt'], 'login')
        self.assertEqual(self.lab.last_authorization['max_age'], str(self.config.flow_seconds))
        self.assertEqual(self.lab.token_reads, 1)
        self.assertEqual((await self.browser.get(self.path(principal=self.other))).status_code, 404)
        self.assertNotIn(self.lab.last_token, response.text + str(response.headers))

    async def test_every_read_requires_cookie_not_external_headers(self):
        for resource in ('endpoints', 'inventory', 'analyses', 'worker'):
            response = await self.browser.get(self.path(resource), headers={
                'X-Berga-Operator-Proxy-Token': self.config.gateway_secret,
                'X-Berga-Operator-Verified': 'SUCCESS', 'X-Berga-Operator-Issuer': self.lab.issuer,
                'X-Berga-Operator-Subject': self.lab.subject, 'Authorization': 'Bearer LAB-INVALID'})
            self.assertEqual(response.status_code, 401)

    async def test_browser_identity_is_overwritten_and_agent_headers_not_forwarded(self):
        await self.login()
        response = await self.browser.get(self.path(), headers={'X-Berga-Operator-Subject': 'fixture-attacker',
            'X-Berga-Operator-Proxy-Token': 'evil', 'X-Berga-Lab-Cert': 'PRIVATE-FICTITIOUS',
            'Authorization': 'Bearer PRIVATE-FICTITIOUS'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.internal.last_headers['X-Berga-Operator-Subject'], self.lab.subject)
        self.assertNotIn('Authorization', self.internal.last_headers)

    async def test_state_browser_binding_replay_and_single_use(self):
        fields = await self.flow()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='https://gateway.example.test') as other:
            self.assertEqual((await other.post('/auth/callback', data=fields)).status_code, 401)
        response = await self.browser.post('/auth/callback', data=fields)
        self.assertEqual(response.status_code, 303)
        self.assertEqual((await self.browser.post('/auth/callback', data=fields)).status_code, 401)
        self.assertEqual(self.lab.token_reads, 1)

    async def test_wrong_state_and_expired_flow_are_denied(self):
        fields = await self.flow()
        wrong = {**fields, 'state': 'x' * 43}
        self.assertEqual((await self.browser.post('/auth/callback', data=wrong)).status_code, 401)
        fields = await self.flow()
        self.tick += self.config.flow_seconds + 1
        expired = await self.browser.post('/auth/callback', data=fields)
        self.assertEqual(expired.status_code, 401)
        # A person sees a plain page with a fresh start, not a JSON error.
        self.assertTrue(expired.headers['content-type'].startswith('text/html'))
        self.assertIn('href="/auth/login"', expired.text)
        self.assertIn('expirou', expired.text)
        self.assertNotIn('<script', expired.text)
        self.assertIn("script-src 'self'", expired.headers['content-security-policy'])
        self.assertEqual(self.lab.token_reads, 0)

    async def test_concurrent_flow_consumption_has_one_winner(self):
        fields = await self.flow()
        browser_token = self.browser.cookies.get(FLOW_COOKIE)
        results = await asyncio.gather(*[asyncio.to_thread(self.state.consume, fields['state'], browser_token) for _ in range(4)])
        self.assertEqual(sum(r is not None for r in results), 1)

    async def test_nonce_issuer_audience_authorized_party_and_times(self):
        invalid = ({'nonce': 'wrong'}, {'iss': 'https://wrong.example.test'}, {'aud': 'wrong'},
            {'aud': [self.config.client_id, 'another']}, {'azp': 'wrong'}, {'exp': self.tick - 1},
            {'iat': self.tick + 60}, {'auth_time': self.tick - 1000}, {'nbf': self.tick + 60},
            {'exp': True}, {'at_hash': 'wrong'}, {'sub': 'BAD SUBJECT'})
        for override in invalid:
            with self.subTest(fields=list(override)):
                self.lab.overrides = override
                fields = await self.flow()
                self.assertEqual((await self.browser.post('/auth/callback', data=fields)).status_code, 401)
        self.lab.overrides = {}
        await self.login()

    async def test_alg_none_header_urls_and_bad_signature_are_denied(self):
        for header in ({'alg': 'none'}, {'alg': 'HS256'}, {'jku': 'https://evil.example.test/jwks'}, {'crit': ['b64']}, {'kid': '../evil'}):
            self.lab.header_overrides = header
            fields = await self.flow()
            self.assertEqual((await self.browser.post('/auth/callback', data=fields)).status_code, 401)
        self.lab.header_overrides = {}
        fields = await self.flow()
        await self.browser.post('/auth/callback', data=fields)
        token = self.lab.last_token
        header, body, signature = token.split('.')
        bad = header + '.' + body + '.' + ('A' if signature[0] != 'A' else 'B') + signature[1:]
        with self.assertRaises(OIDCRejected):
            await self.oidc.validate(bad, nonce='x', code='x')

    async def test_jwks_cache_rotation_refresh_throttle_and_outage(self):
        await self.login()
        self.assertEqual(self.lab.jwks_reads, 1)
        await self.login()
        self.assertEqual(self.lab.jwks_reads, 1)
        self.lab.rotate(remove_old=True)
        self.tick += 2
        await self.login()
        self.assertEqual(self.lab.jwks_reads, 2)
        self.lab.unavailable = True
        self.tick += 31
        with self.assertRaises(Exception):
            await self.oidc._key(self.lab.kid)
        self.lab.unavailable = False
        self.tick += 2
        await self.login()
        self.assertEqual(self.lab.jwks_reads, 4)

    async def test_jwks_unknown_kid_cannot_refresh_in_a_loop(self):
        await self.login()
        self.tick += 2
        with self.assertRaises(OIDCRejected):
            await self.oidc._key('unknown-1')
        reads = self.lab.jwks_reads
        for i in range(5):
            with self.assertRaises(OIDCRejected):
                await self.oidc._key('unknown-' + str(i + 2))
        self.assertEqual(self.lab.jwks_reads, reads)

    async def test_discovery_mismatch_and_cross_origin_endpoint_fail_closed(self):
        for override in ({'issuer': 'https://other.example.test'}, {'jwks_uri': 'https://evil.example.test/jwks'},
                         {'token_endpoint': 'http://idp.example.test/token'}, {'response_modes_supported': ['query']}):
            self.lab.discovery_overrides = override
            self.oidc.metadata_until = 0
            self.assertEqual((await self.browser.get('/auth/login')).status_code, 503)

    async def test_discovery_arrays_and_jwks_material_are_validated(self):
        self.lab.discovery_overrides = {'code_challenge_methods_supported': 'S256'}
        self.assertEqual((await self.browser.get('/auth/login')).status_code, 503)
        self.lab.discovery_overrides = {}
        self.lab.jwks_override = {'keys': [{'kty': 'RSA', 'kid': self.lab.kid, 'n': 'AQAB', 'e': 'AQAB'}]}
        fields = await self.flow()
        self.assertEqual((await self.browser.post('/auth/callback', data=fields)).status_code, 401)
        self.tick += 2
        self.lab.jwks_override = {'keys': []}
        fields = await self.flow()
        self.assertEqual((await self.browser.post('/auth/callback', data=fields)).status_code, 401)

    async def test_provider_code_is_one_use_and_pkce_mismatch_is_denied(self):
        fields = await self.flow()
        browser_token = self.browser.cookies.get(FLOW_COOKIE)
        flow = self.state.consume(fields['state'], browser_token)
        with self.assertRaises(Exception):
            await self.oidc.exchange(fields['code'], {**flow, 'verifier': 'x' * 43})
        with self.assertRaises(Exception):
            await self.oidc.exchange(fields['code'], flow)

    async def test_oversized_and_malformed_jwt_and_callback_are_denied(self):
        for token in ('a' * 20000, 'not.a.token', 'a.b.c.d', 'a.b.='):
            with self.assertRaises(OIDCRejected):
                await self.oidc.validate(token, nonce='x', code='x')
        response = await self.browser.post('/auth/callback', content='x=' + 'y' * 5000,
            headers={'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn('y' * 32, response.text)

    async def test_idp_unavailable_does_not_create_session_or_leak_diagnostics(self):
        fields = await self.flow()
        self.lab.unavailable = True
        response = await self.browser.post('/auth/callback', data=fields)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('LAB-UNAVAILABLE', response.text)
        self.assertEqual((await self.browser.get(self.path())).status_code, 401)

    async def test_existing_session_survives_idp_outage_until_idle_expiry(self):
        await self.login()
        self.lab.unavailable = True
        self.assertEqual((await self.browser.get(self.path())).status_code, 200)
        self.tick += self.config.idle_seconds + 1
        self.assertEqual((await self.browser.get(self.path())).status_code, 401)

    async def test_open_tab_keeps_session_past_id_token_until_absolute_bound(self):
        await self.login()
        token = self.browser.cookies.get(SESSION_COOKIE)
        deadline = self.state.get(token)['deadline']
        self.assertEqual(deadline, self.tick + self.config.session_seconds)
        start = self.tick
        # A polling tab outlives the 300 s ID token and slides only the idle bound.
        while self.tick + 60 < start + self.config.session_seconds:
            self.tick += 60
            self.assertEqual((await self.browser.get(self.path())).status_code, 200)
            session = self.state.get(token)
            self.assertEqual(session['deadline'], deadline)
            self.assertLessEqual(session['expires'], deadline)
        self.tick = deadline
        self.assertEqual((await self.browser.get(self.path())).status_code, 401)
        self.assertIsNone(self.state.get(token))

    async def test_closed_tabs_end_session_after_idle_bound(self):
        await self.login()
        token = self.browser.cookies.get(SESSION_COOKIE)
        self.tick += self.config.idle_seconds - 1
        self.assertEqual((await self.browser.get(self.path())).status_code, 200)
        self.tick += self.config.idle_seconds - 1
        self.assertEqual((await self.browser.get(self.path())).status_code, 200)
        self.tick += self.config.idle_seconds
        self.assertEqual((await self.browser.get(self.path())).status_code, 401)
        self.assertIsNone(self.state.get(token))

    async def test_new_login_is_reported_once_and_cookie_dies_with_browser(self):
        response = await self.login()
        session_cookie = next(c for c in response.headers.get_list('set-cookie') if c.startswith(SESSION_COOKIE))
        self.assertNotIn('max-age', session_cookie.lower())
        self.assertNotIn('expires', session_cookie.lower())
        first = (await self.browser.get('/ui/session')).json()
        self.assertIs(first['new_login'], True)
        self.assertEqual(first['idle_seconds'], self.config.idle_seconds)
        self.assertEqual(first['expires_at'], self.tick + self.config.session_seconds)
        for _ in range(2):
            self.assertIs((await self.browser.get('/ui/session')).json()['new_login'], False)
        # A rejected request does not consume the one-time flag of a fresh login.
        await self.login()
        self.assertEqual((await self.browser.get('/ui/session', headers={'Sec-Fetch-Site': 'cross-site'})).status_code, 403)
        self.assertIs((await self.browser.get('/ui/session')).json()['new_login'], True)

    async def test_stale_provider_authentication_cannot_start_session(self):
        self.lab.overrides = {'auth_time': self.tick - self.config.flow_seconds - 31}
        fields = await self.flow()
        self.assertEqual((await self.browser.post('/auth/callback', data=fields)).status_code, 401)
        self.lab.overrides = {'auth_time': self.tick - self.config.flow_seconds}
        await self.login()

    async def test_cookies_have_secure_flags_and_no_javascript_oidc_tokens(self):
        start = await self.browser.get('/auth/login')
        flow_cookie = start.headers['set-cookie'].lower()
        self.assertIn('secure', flow_cookie)
        self.assertIn('httponly', flow_cookie)
        self.assertIn('samesite=none', flow_cookie)
        response = await self.login()
        cookie_headers = response.headers.get_list('set-cookie')
        session_cookie = next(c for c in cookie_headers if c.startswith(SESSION_COOKIE))
        self.assertIn('SameSite=lax', session_cookie)
        self.assertIn('HttpOnly', session_cookie)
        self.assertIn('Secure', session_cookie)
        self.assertNotIn('Domain=', session_cookie)
        self.assertEqual(response.headers['referrer-policy'], 'no-referrer')
        self.assertNotIn(self.lab.last_token, (await self.browser.get('/auth/logout')).text)

    async def test_logout_requires_csrf_and_origin_and_invalidates_server_session(self):
        await self.login()
        session_cookie = self.browser.cookies.get(SESSION_COOKIE)
        page = await self.browser.get('/auth/logout')
        csrf = hidden_fields(page.text)['csrf']
        self.assertEqual((await self.browser.post('/auth/logout', data={'csrf': csrf})).status_code, 403)
        self.assertEqual((await self.browser.post('/auth/logout', data={'csrf': 'wrong'}, headers={'Origin': 'https://gateway.example.test'})).status_code, 403)
        self.assertEqual((await self.browser.post('/auth/logout', data={'csrf': csrf}, headers={'Origin': 'https://evil.example.test'})).status_code, 403)
        self.assertEqual((await self.browser.post('/auth/logout', data={'csrf': csrf}, headers={'Origin': 'https://gateway.example.test'})).status_code, 303)
        self.assertIsNone(self.state.get(session_cookie))
        self.assertEqual((await self.browser.get(self.path())).status_code, 401)

    async def test_reauthentication_rotates_and_invalidates_previous_cookie(self):
        await self.login()
        old = self.browser.cookies.get(SESSION_COOKIE)
        await self.login()
        self.assertNotEqual(self.browser.cookies.get(SESSION_COOKIE), old)
        self.assertIsNone(self.state.get(old))

    async def test_revocation_and_disabled_operator_take_effect_next_read(self):
        await self.login()
        self.registry.revoke(self.opid, self.principal.client_id, 'analyses:read')
        self.assertEqual((await self.browser.get(self.path())).status_code, 404)
        self.registry.disable(self.opid)
        self.assertEqual((await self.browser.get(self.path('inventory'))).status_code, 401)

    async def test_registered_operator_without_permissions_cannot_query(self):
        self.lab.subject = 'fixture-no-permissions'
        self.registry.register(str(uuid4()), self.lab.issuer, self.lab.subject)
        await self.login()
        self.assertEqual((await self.browser.get(self.path())).status_code, 404)
        self.assertEqual((await self.browser.get(self.path(principal=self.other))).status_code, 404)

    async def test_unregistered_subject_cannot_create_cookie(self):
        self.lab.subject = 'fixture-unregistered'
        fields = await self.flow()
        response = await self.browser.post('/auth/callback', data=fields)
        self.assertEqual(response.status_code, 401)
        self.assertNotIn(SESSION_COOKIE + '=', response.headers.get('set-cookie', ''))

    async def test_routes_methods_origins_and_pagination_remain_restricted(self):
        await self.login()
        self.assertEqual((await self.browser.post(self.path())).status_code, 405)
        self.assertEqual((await self.browser.get('/docs')).status_code, 404)
        self.assertEqual((await self.browser.get(self.path(), headers={'Sec-Fetch-Site': 'cross-site'})).status_code, 403)
        self.assertEqual((await self.browser.get(self.path(), params={'limit': 1})).json()['page']['limit'], 1)
        self.assertEqual((await self.browser.get(self.path(), params={'limit': 51})).status_code, 400)
        self.assertEqual((await self.browser.get(self.path(), params={'access_token': 'LAB-SECRET'})).status_code, 400)
        self.assertEqual((await self.browser.get(self.path(), headers={'Host': 'evil.example.test'})).status_code, 400)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='http://gateway.example.test') as insecure:
            self.assertEqual((await insecure.get('/auth/login')).status_code, 400)

    async def test_pdf_report_is_downloaded_with_its_own_parameters_only(self):
        report = '/dashboard/v1/clients/' + self.principal.client_id + '/report'
        self.assertEqual((await self.browser.get(report)).status_code, 401)
        await self.login()
        response = await self.browser.get(report, params={'company': 'Cliente Exemplo', 'utc_offset': '-180'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers['content-type'], 'application/pdf')
        self.assertTrue(response.content.startswith(b'%PDF-'))
        self.assertRegex(response.headers['content-disposition'], r'filename="relatorio-seguranca-cliente-exemplo-\d{8}\.pdf"')
        self.assertEqual(response.headers['cache-control'], 'no-store')
        for params in ({'limit': 1}, {'cursor': 'x'}, {'access_token': 'LAB-SECRET'}):
            self.assertEqual((await self.browser.get(report, params=params)).status_code, 400)
        # Pagination routes still refuse the report parameters.
        self.assertEqual((await self.browser.get(self.path(), params={'company': 'x'})).status_code, 400)
        self.assertEqual((await self.browser.get(report, headers={'Sec-Fetch-Site': 'cross-site'})).status_code, 403)
        other = '/dashboard/v1/clients/' + self.other.client_id + '/report'
        self.assertEqual((await self.browser.get(other)).status_code, 404)

    async def test_posture_trend_takes_only_its_own_parameters_and_the_longer_budget(self):
        trend = '/dashboard/v1/clients/' + self.principal.client_id + '/posture'
        self.assertEqual((await self.browser.get(trend)).status_code, 401)
        await self.login()
        response = await self.browser.get(trend, params={'days': '30', 'utc_offset': '-180'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(response.json()['items']), 30)
        self.assertTrue(self.internal.last_slow)
        for params in ({'limit': 1}, {'cursor': 'x'}, {'company': 'x'}, {'days': '9'}):
            self.assertEqual((await self.browser.get(trend, params=params)).status_code, 400, params)
        self.assertEqual((await self.browser.get(self.path(), params={'days': '7'})).status_code, 400)
        await self.browser.get(self.path())
        self.assertFalse(self.internal.last_slow)
        other = '/dashboard/v1/clients/' + self.other.client_id + '/posture'
        self.assertEqual((await self.browser.get(other)).status_code, 404)

    async def test_query_callback_duplicate_fields_and_cookie_shadowing_denied(self):
        fields = await self.flow()
        self.assertEqual((await self.browser.get('/auth/callback', params=fields)).status_code, 401)
        body = 'state=' + fields['state'] + '&state=duplicate&code=' + fields['code']
        self.assertEqual((await self.browser.post('/auth/callback', content=body, headers={'Content-Type': 'application/x-www-form-urlencoded'})).status_code, 401)
        await self.login()
        token = self.browser.cookies.get(SESSION_COOKIE)
        self.assertEqual((await self.browser.get(self.path(), headers={'Cookie': SESSION_COOKIE + '=' + token + '; ' + SESSION_COOKIE + '=shadow'})).status_code, 401)

    async def test_session_and_flow_are_encrypted_and_key_rotation_fails_closed(self):
        fields = await self.flow()
        with self.repository._connection() as db:
            encrypted = db.execute('SELECT body FROM gateway_flows').fetchone()[0]
            self.assertNotIn(fields['state'].encode(), encrypted)
        await self.browser.post('/auth/callback', data=fields)
        token = self.browser.cookies.get(SESSION_COOKIE)
        with self.repository._connection() as db:
            body = db.execute('SELECT body FROM gateway_sessions').fetchone()[0]
            self.assertNotIn(self.lab.subject.encode(), body)
            self.assertNotIn(self.lab.last_token.encode(), body)
        rotated = GatewayState(replace(self.config, session_key=b'\x33' * 32), clock=lambda: self.tick)
        self.assertIsNone(rotated.get(token))
        self.assertIsNotNone(GatewayState(self.config, clock=lambda: self.tick).get(token))

    async def test_session_tampering_and_future_request_do_not_extend_expiry(self):
        await self.login()
        token = self.browser.cookies.get(SESSION_COOKIE)
        old = self.state.get(token)
        self.tick += 10
        await self.browser.get(self.path())
        self.assertEqual(self.state.get(token)['expires'], old['expires'])
        self.tick += 100
        await self.browser.get(self.path())
        self.assertEqual(self.state.get(token)['expires'], self.tick + self.config.idle_seconds)
        self.assertEqual(self.state.get(token)['deadline'], old['deadline'])
        with self.repository._connection() as db:
            db.execute('UPDATE gateway_sessions SET expires=? WHERE session_hash=?', (old['deadline'] + 999, token_hash(token)))
        self.assertIsNone(self.state.get(token))
        with self.repository._connection() as db:
            db.execute('UPDATE gateway_sessions SET body=? WHERE session_hash=?', (b'FICTITIOUS tampering', token_hash(token)))
        self.assertEqual((await self.browser.get(self.path())).status_code, 401)

    async def test_internal_api_tcp_identity_headers_are_rejected(self):
        await self.login()
        await self.browser.get(self.path())
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.api), base_url='https://internal') as client:
            self.assertEqual((await client.get(self.path(), headers=self.internal.last_headers)).status_code, 401)

    async def test_configuration_and_runtime_do_not_have_insecure_fallback(self):
        for options in ({'issuer': 'http://idp.example.test'}, {'redirect_uri': 'https://gateway.example.test/other'},
                        {'session_key': b'short'}, {'client_secret': 'short'}, {'session_seconds': 0},
                        {'session_seconds': 86401}, {'idle_seconds': 119}, {'idle_seconds': 3601},
                        {'session_seconds': 600, 'idle_seconds': 900},
                        {'session_key': bytes.fromhex(self.config.gateway_secret)}):
            with self.assertRaises(ValueError):
                replace(self.config, **options)
        with self.assertRaises(ValueError):
            create_gateway_app(replace(self.config, environment='production'), oidc=self.oidc, internal=self.internal)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(['--config', '/not-read/private.json', 'prepare']), 0)

    async def test_explicit_migration_repeatable_and_conflict_rolls_back(self):
        initialize_gateway(self.repository)
        with self.repository._connection() as db:
            db.execute('DROP TABLE gateway_migrations')
        with self.assertRaises(Exception):
            initialize_gateway(self.repository)
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='gateway_migrations'").fetchone())
