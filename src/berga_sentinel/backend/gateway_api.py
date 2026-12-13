"""HTTPS operator web gateway; only server-created assertions reach internal API."""
from contextlib import asynccontextmanager
import hmac
from html import escape
import re
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from ..agent.models import canonical_uuid
from .dashboard_storage import DashboardRepository
from .gateway_config import protected_socket, protected_directory, private_file, origin
from .gateway_oidc import OIDCClient, OIDCRejected, OIDCUnavailable
from .gateway_storage import GatewayState
from .operator_storage import resolve_operator, UnauthorizedOperator


SESSION_COOKIE = '__Host-berga_session'
FLOW_COOKIE = '__Host-berga_oidc'
SCHEMA = 'gateway.v1'
ROUTE = re.compile(r'/dashboard/v1/clients/([0-9a-f-]{36})/(endpoints|worker|network|report|posture|endpoints/([0-9a-f-]{36})/(inventory|analyses(?:/current)?))')
# The PDF report is the only non-JSON response; it gets its own size and time budget.
# The posture trend reads one analysis per computer and day, so it shares the report's time budget.
REPORT_MAX_BYTES = 16 * 1024 * 1024
REPORT_TIMEOUT_SECONDS = 25
REPORT_FILENAME = re.compile(r'attachment; filename="relatorio-seguranca-[a-z0-9-]{1,48}-\d{8}\.pdf"')


def cookie(request, name):
    # Reject cookie shadowing instead of silently selecting a duplicate.
    headers = request.headers.getlist('cookie')
    parts = [p.strip().split('=', 1) for value in headers for p in value.split(';') if '=' in p]
    values = [v for k, v in parts if k == name]
    return values[0] if len(values) == 1 else None


def same_origin(value, expected):
    try:
        return origin(value) == expected
    except (ValueError, TypeError):
        return False


class InternalDashboard:
    def __init__(self, config):
        protected_socket(config.api_socket)
        self.config = config
        self.client = httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(config.api_socket)),
            timeout=config.request_timeout_seconds, follow_redirects=False, trust_env=False)

    async def close(self):
        await self.client.aclose()

    async def read(self, path, query, session, *, report=False, slow=False):
        protected_socket(self.config.api_socket)
        headers = {'X-Berga-Operator-Proxy-Token': self.config.gateway_secret,
                   'X-Berga-Operator-Verified': 'SUCCESS', 'X-Berga-Operator-Issuer': session['issuer'],
                   'X-Berga-Operator-Subject': session['subject'],
                   'Accept': 'application/pdf, application/json' if report else 'application/json',
                   'Accept-Encoding': 'identity'}
        limit = REPORT_MAX_BYTES if report else self.config.max_response_bytes
        timeout = max(self.config.request_timeout_seconds, REPORT_TIMEOUT_SECONDS) if report or slow else self.config.request_timeout_seconds
        # No browser header, cookie, Authorization or arbitrary URL is forwarded.
        async with self.client.stream('GET', 'http://internal' + path, params=query, headers=headers,
                                      timeout=timeout) as response:
            media_type = response.headers.get('content-type', '').split(';')[0]
            pdf = report and response.status_code == 200 and media_type == 'application/pdf'
            disposition = response.headers.get('content-disposition', '')
            if (response.status_code not in {200, 400, 401, 404, 405, 503}
                    or (media_type != 'application/json' and not pdf)
                    or (pdf and not REPORT_FILENAME.fullmatch(disposition))
                    or response.headers.get('content-encoding', 'identity') != 'identity'):
                raise ValueError('Internal dashboard unavailable')
            body = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=8192):
                body.extend(chunk)
                if len(body) > limit:
                    raise ValueError('Internal response exceeds bound')
            if pdf:
                if not body.startswith(b'%PDF-'):
                    raise ValueError('Internal report is not a PDF')
                return Response(bytes(body), status_code=200, media_type='application/pdf',
                                headers={'Content-Disposition': disposition})
            return Response(bytes(body), status_code=response.status_code, media_type='application/json')


def create_gateway_app(config, *, oidc=None, internal=None, clock=time.time):
    """Explicit dependency boundaries for laboratory; authentication is identical.

    Production default InternalDashboard always uses verified UDS. A laboratory
    ASGI adapter is allowed only for protocol tests, never operational UDS proof.
    """
    if (oidc is not None or internal is not None) and config.environment != 'laboratory':
        raise ValueError('Operational gateway requires real transports')
    if oidc is not None and not isinstance(oidc, OIDCClient):
        raise ValueError('Cryptographic OIDC client required in every environment')
    if config.environment == 'production':
        protected_directory(config.database.parent)
        private_file(config.database, read=False)
    state = GatewayState(config, clock=clock)
    oidc = oidc or OIDCClient(config, clock=clock)
    internal = internal or InternalDashboard(config)
    readonly = DashboardRepository(config.database)

    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            await oidc.close()
            await internal.close()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    def error(code, status):
        return JSONResponse({'schema_version': SCHEMA, 'error': {'code': code}}, status_code=status)

    def login_failed(status):
        # A person lands here after an expired, replayed or refused login: plain page, fresh start.
        return HTMLResponse('<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Login não concluído</title></head>'
            '<body><h1>O login não foi concluído</h1>'
            + ('<p>O servidor de login não respondeu. Tente de novo em instantes.</p>' if status == 503 else
               '<p>O tempo para entrar expirou ou esta página foi aberta de novo. Por segurança, cada login '
               'vale uma única vez e por poucos minutos.</p>')
            + '<p><a href="/auth/login">Entrar de novo</a></p></body></html>', status_code=status)

    def clear(response, name):
        response.delete_cookie(name, path='/', secure=True, httponly=True, samesite='none' if name == FLOW_COOKIE else 'lax')

    def operator(session):
        with readonly._connection() as db:
            return resolve_operator(db, session['issuer'], session['subject'])

    async def authenticate(request, *, claim=False):
        session_id = cookie(request, SESSION_COOKIE)
        session = await run_in_threadpool(lambda: state.get(session_id, claim=claim))
        if session is None:
            raise UnauthorizedOperator('Authentication required')
        try:
            await run_in_threadpool(operator, session)
        except UnauthorizedOperator:
            await run_in_threadpool(state.invalidate, session_id)
            raise
        return session

    async def form(request, *, allowed):
        if request.headers.get('content-type', '').split(';')[0] != 'application/x-www-form-urlencoded' or request.query_params:
            raise OIDCRejected('Form required')
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 4096:
                raise OIDCRejected('Form exceeds bound')
        try:
            values = parse_qs(body.decode('ascii'), keep_blank_values=True, strict_parsing=True, max_num_fields=8)
        except (ValueError, UnicodeError):
            raise OIDCRejected('Invalid form') from None
        if not values.keys() <= allowed or any(len(v) != 1 for v in values.values()):
            raise OIDCRejected('Invalid form')
        return {k: v[0] for k, v in values.items()}

    @app.middleware('http')
    async def security(request, call_next):
        try:
            host = request.headers.getlist('host')
            if request.scope['scheme'] != 'https' or len(host) != 1 or not same_origin('https://' + host[0], config.public_origin):
                response = error('secure_origin_required', 400)
            else:
                response = await call_next(request)
        except (OIDCRejected, UnauthorizedOperator):
            response = error('authentication_required', 401)
            clear(response, SESSION_COOKIE)
        except Exception:
            response = error('temporarily_unavailable', 503)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'"
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        if config.environment == 'production':
            response.headers['Strict-Transport-Security'] = 'max-age=86400'
        return response

    @app.get('/')
    async def entry(request: Request):
        try:
            await authenticate(request)
        except UnauthorizedOperator:
            return RedirectResponse('/auth/login', status_code=303)
        return HTMLResponse((Path(__file__).parent / 'web' / 'index.html').read_text(encoding='utf-8'))

    def browser_origin(request):
        origins = request.headers.getlist('origin')
        return (request.headers.get('sec-fetch-site') not in {'cross-site', 'same-site'}
                and (not origins or len(origins) == 1 and same_origin(origins[0], config.public_origin)))

    @app.get('/ui/session')
    async def ui_session(request: Request):
        if request.query_params or not browser_origin(request):
            await authenticate(request)
            return error('invalid_request', 403)
        session = await authenticate(request, claim=True)
        context = await run_in_threadpool(operator, session)
        # new_login lets the page tell its own fresh login apart from a reopened tab.
        return JSONResponse({'schema_version': 'gateway-ui.v1', 'operator_id': context.operator_id,
                             'expires_at': session['deadline'], 'idle_seconds': config.idle_seconds,
                             'new_login': session['new_login'], 'csrf': session['csrf'], 'poll_seconds': 10})

    @app.get('/assets/{name}')
    async def asset(request: Request, name: str):
        await authenticate(request)
        if request.query_params or not browser_origin(request):
            return error('invalid_request', 403)
        types = {'app.js': 'text/javascript', 'core.js': 'text/javascript', 'style.css': 'text/css'}
        if name not in types:
            return error('not_available', 404)
        return Response((Path(__file__).parent / 'web' / name).read_bytes(), media_type=types[name])

    @app.get('/auth/login')
    async def login(request: Request):
        if request.query_params:
            return error('invalid_request', 400)
        flow = await run_in_threadpool(state.begin, cookie(request, SESSION_COOKIE))
        try:
            target = await oidc.authorization_url(flow)
        except OIDCUnavailable:
            return error('identity_provider_unavailable', 503)
        response = RedirectResponse(target, status_code=303)
        response.set_cookie(FLOW_COOKIE, flow['browser'], secure=True, httponly=True, samesite='none',
                            path='/', max_age=config.flow_seconds)
        return response

    @app.post('/auth/callback')
    async def callback(request: Request):
        values = await form(request, allowed={'state', 'code', 'iss', 'error', 'error_description', 'session_state'})
        flow = await run_in_threadpool(state.consume, values.get('state'), cookie(request, FLOW_COOKIE))
        if flow is None or 'error' in values or 'code' not in values or ('iss' in values and values['iss'] != config.issuer):
            response = login_failed(401)
        else:
            try:
                identity = await oidc.exchange(values['code'], flow)
                await run_in_threadpool(operator, {'issuer': identity.issuer, 'subject': identity.subject})
                session_id, session = await run_in_threadpool(state.create, identity, flow)
                response = RedirectResponse('/', status_code=303)
                # Browser-session cookie (no Max-Age): the server enforces idle and absolute limits.
                response.set_cookie(SESSION_COOKIE, session_id, secure=True, httponly=True, samesite='lax', path='/')
            except (OIDCRejected, UnauthorizedOperator):
                response = login_failed(401)
            except OIDCUnavailable:
                response = login_failed(503)
        clear(response, FLOW_COOKIE)
        return response

    @app.get('/auth/logout')
    async def logout_form(request: Request):
        session = await authenticate(request)
        return HTMLResponse('<!doctype html><html lang="pt"><title>Sair</title><form method="post" action="/auth/logout">'
            '<input type="hidden" name="csrf" value="' + escape(session['csrf'], quote=True) + '">'
            '<button type="submit">Encerrar sessão local</button></form></html>')

    @app.post('/auth/logout')
    async def logout(request: Request):
        session = await authenticate(request)
        values = await form(request, allowed={'csrf'})
        origins = request.headers.getlist('origin')
        if (len(origins) != 1 or not same_origin(origins[0], config.public_origin)
                or not isinstance(values.get('csrf'), str) or not hmac.compare_digest(values['csrf'], session['csrf'])):
            return error('csrf_rejected', 403)
        await run_in_threadpool(state.invalidate, cookie(request, SESSION_COOKIE))
        response = RedirectResponse('/', status_code=303)
        clear(response, SESSION_COOKIE)
        return response

    @app.api_route('/{path:path}', methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
    async def dashboard(request: Request, path: str):
        session = await authenticate(request)
        if request.method != 'GET':
            return error('method_not_allowed', 405)
        match = ROUTE.fullmatch('/' + path)
        if match is None and path != 'dashboard/v1/clients':
            return error('not_available', 404)
        try:
            if match:
                canonical_uuid(match[1])
            if match and match[3]:
                canonical_uuid(match[3])
        except ValueError:
            return error('not_available', 404)
        if request.headers.get('sec-fetch-site') in {'cross-site', 'same-site'}:
            return error('cross_origin_rejected', 403)
        origins = request.headers.getlist('origin')
        if origins and (len(origins) != 1 or not same_origin(origins[0], config.public_origin)):
            return error('cross_origin_rejected', 403)
        report = bool(match and match[2] == 'report')
        trend = bool(match and match[2] == 'posture')
        allowed = {'company', 'utc_offset'} if report else {'days', 'utc_offset'} if trend else {'limit', 'cursor'}
        if len(request.scope.get('query_string', b'')) > 4096 or set(request.query_params) - allowed:
            return error('invalid_request', 400)
        try:
            if report:
                return await internal.read('/' + path, request.query_params.multi_items(), session, report=True)
            if trend:
                return await internal.read('/' + path, request.query_params.multi_items(), session, slow=True)
            return await internal.read('/' + path, request.query_params.multi_items(), session)
        except Exception:
            return error('dashboard_unavailable', 503)

    return app
