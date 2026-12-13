"""Separate read-only dashboard app behind an authenticated operator gateway.

No login/password/JWT issuance, no agent authentication reuse, no public health
or schema route. Gateway IdP authentication and HTTPS deployment are external
prerequisites, not installed/configured by this factory.
"""
from datetime import datetime, timezone
import json
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from .analysis_storage import require_analysis_schema
from .dashboard_queries import (DashboardReader, DashboardResponseLimit, InvalidDashboardRequest, ExpiredDashboardCursor,
                                SCHEMA_VERSION)
from .dashboard_posture import posture, posture_options
from .dashboard_report import build_report, report_options
from .dashboard_storage import DashboardRepository
from .operator_auth import OperatorProxyAuthentication
from .operator_storage import DashboardNotAvailable, UnauthorizedOperator, require_operator_schema
from .processing_storage import require_processing_schema
from .worker_storage import require_worker_schema


def create_dashboard_app(database_path: Path, *, gateway_secret: str, issuer: str,
                         cursor_secret: bytes, max_response_bytes=256 * 1024,
                         clock=lambda: datetime.now(timezone.utc), contact_policy=None):
    """Explicit factory. All schemas must already exist; no migration or service."""
    if not callable(clock):
        raise ValueError('Explicit dashboard clock required')
    repository = DashboardRepository(database_path)
    auth = OperatorProxyAuthentication(repository, gateway_secret=gateway_secret, issuer=issuer)
    if cursor_secret == bytes.fromhex(gateway_secret):
        raise ValueError('Gateway and pagination keys must be distinct')
    reader = DashboardReader(repository, cursor_secret=cursor_secret, max_response_bytes=max_response_bytes,
                             contact_policy=contact_policy)
    with repository._connection() as db:
        require_operator_schema(db)
        require_processing_schema(db)
        require_analysis_schema(db)
        require_worker_schema(db)
        if db.execute('SELECT 1 FROM credentials WHERE fingerprint=?', (gateway_secret,)).fetchone() is not None:
            raise ValueError('Operator gateway key must not reuse an agent credential identifier')
    app = FastAPI(title='Berga Sentinel operator read API', docs_url=None, redoc_url=None, openapi_url=None)

    def error(code, status):
        return JSONResponse({'schema_version': SCHEMA_VERSION, 'error': {'code': code}}, status_code=status,
                            headers={'Cache-Control': 'no-store', 'Pragma': 'no-cache', 'X-Content-Type-Options': 'nosniff'})

    @app.middleware('http')
    async def operator_channel(request, call_next):
        try:
            request.state.operator = await run_in_threadpool(auth.authenticate, request)
        except UnauthorizedOperator:
            return error('authentication_required', 401)
        except Exception:
            return error('data_unavailable', 503)
        if request.method != 'GET':
            return error('method_not_allowed', 405)
        response = await call_next(request)
        if response.status_code == 404:
            return error('not_available', 404)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Pragma'] = 'no-cache'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    def pagination(request):
        parameters = request.query_params
        if set(parameters) - {'limit', 'cursor'} or any(len(parameters.getlist(name)) != 1 for name in parameters):
            raise InvalidDashboardRequest('Invalid pagination parameters')
        value = parameters.get('limit', '20')
        if not value.isascii() or not value.isdecimal() or len(value) > 2 or not 1 <= int(value) <= 50:
            raise InvalidDashboardRequest('Invalid page limit')
        return {'limit': int(value), 'cursor': parameters.get('cursor')}

    async def read(request, operation, *args, paginated=True):
        try:
            options = pagination(request) if paginated else {}
            if not paginated and request.query_params:
                raise InvalidDashboardRequest('Unexpected query parameters')
            result = await run_in_threadpool(operation, request.state.operator, *args,
                                            reference_time=clock(), **options)
            if len(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode()) > max_response_bytes:
                raise DashboardResponseLimit('Response exceeds budget')
            return JSONResponse(result)
        except DashboardNotAvailable:
            return error('not_available', 404)
        except UnauthorizedOperator:
            return error('authentication_required', 401)
        except ExpiredDashboardCursor:
            return error('pagination_expired', 400)
        except InvalidDashboardRequest:
            return error('invalid_request', 400)
        except Exception:
            # No source payload, credentials, path, SQL, certificate or exception is reflected.
            return error('data_unavailable', 503)

    @app.get('/dashboard/v1/clients')
    async def clients(request: Request):
        return await read(request, reader.clients)

    @app.get('/dashboard/v1/clients/{client_id}/endpoints')
    async def endpoints(request: Request, client_id: str):
        return await read(request, reader.endpoints, client_id)

    @app.get('/dashboard/v1/clients/{client_id}/endpoints/{endpoint_id}/inventory')
    async def inventory(request: Request, client_id: str, endpoint_id: str):
        return await read(request, reader.inventory, client_id, endpoint_id)

    @app.get('/dashboard/v1/clients/{client_id}/endpoints/{endpoint_id}/analyses/current')
    async def current_analysis(request: Request, client_id: str, endpoint_id: str):
        return await read(request, reader.current_analysis, client_id, endpoint_id, paginated=False)

    @app.get('/dashboard/v1/clients/{client_id}/endpoints/{endpoint_id}/analyses')
    async def analyses(request: Request, client_id: str, endpoint_id: str):
        return await read(request, reader.analyses, client_id, endpoint_id)

    @app.get('/dashboard/v1/clients/{client_id}/network')
    async def network(request: Request, client_id: str):
        return await read(request, reader.network, client_id)

    @app.get('/dashboard/v1/clients/{client_id}/report')
    async def report(request: Request, client_id: str):
        """Per-client PDF report; same operator authorization as the JSON routes it reads."""
        try:
            parameters = request.query_params
            if set(parameters) - {'company', 'utc_offset'} or any(len(parameters.getlist(n)) != 1 for n in parameters):
                raise InvalidDashboardRequest('Invalid report parameters')
            company, tz = report_options(parameters.get('company'), parameters.get('utc_offset'))
            content, filename = await run_in_threadpool(build_report, reader, request.state.operator, client_id,
                                                        reference=clock(), company=company, tz=tz)
        except DashboardNotAvailable:
            return error('not_available', 404)
        except UnauthorizedOperator:
            return error('authentication_required', 401)
        except InvalidDashboardRequest:
            return error('invalid_request', 400)
        except Exception:
            return error('data_unavailable', 503)
        return Response(content, media_type='application/pdf',
                        headers={'Content-Disposition': f'attachment; filename="{filename}"'})

    @app.get('/dashboard/v1/clients/{client_id}/posture')
    async def posture_trend(request: Request, client_id: str):
        """Daily compliance score of the client's computers (?days=7|30, ?utc_offset=minutes)."""
        try:
            parameters = request.query_params
            if set(parameters) - {'days', 'utc_offset'} or any(len(parameters.getlist(n)) != 1 for n in parameters):
                raise InvalidDashboardRequest('Invalid posture parameters')
            days, tz = posture_options(parameters.get('days'), parameters.get('utc_offset'))
            result = await run_in_threadpool(posture, reader, request.state.operator, client_id,
                                             days=days, tz=tz, reference_time=clock())
            if len(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode()) > max_response_bytes:
                raise DashboardResponseLimit('Response exceeds budget')
            return JSONResponse(result)
        except DashboardNotAvailable:
            return error('not_available', 404)
        except UnauthorizedOperator:
            return error('authentication_required', 401)
        except InvalidDashboardRequest:
            return error('invalid_request', 400)
        except Exception:
            return error('data_unavailable', 503)

    @app.get('/dashboard/v1/clients/{client_id}/worker')
    async def worker(request: Request, client_id: str):
        return await read(request, reader.worker, client_id, paginated=False)

    return app
