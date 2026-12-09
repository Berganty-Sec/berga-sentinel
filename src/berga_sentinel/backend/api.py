"""Explicit offline/authenticated factories; no app, server or startup on import."""
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from ..agent.models import MAX_SNAPSHOT_BYTES, byte_limit
from .ingestion import IngestionService
from .models import InvalidSnapshot, SnapshotConflict, StorageCapacityExceeded, StorageUnavailable
from .storage import SQLiteSnapshotRepository, StorageLimits
from .models import UnauthorizedAgent, IdentityMismatch, validate_expected_binding


def create_app(database_path: Path, *, local_test_only: bool = False,
               max_snapshot_bytes: int = MAX_SNAPSHOT_BYTES,
               storage_limits: StorageLimits | None = None) -> FastAPI:
    """Explicit opt-in, no authentication: must not be deployed or served over a network."""
    if local_test_only is not True:
        raise ValueError('Explicit local test opt-in required; authentication and TLS are absent')
    byte_limit(max_snapshot_bytes)
    repository = SQLiteSnapshotRepository(database_path, storage_limits)
    repository.initialize()
    return _application(repository, max_snapshot_bytes)


def _application(repository, max_snapshot_bytes, proxy=None):
    service = IngestionService(repository, max_snapshot_bytes)
    app = FastAPI(title='Berga Sentinel offline ingestion', docs_url=None,
                  redoc_url=None, openapi_url=None)
    if proxy is not None:
        @app.middleware('http')
        async def trusted_channel(request, call_next):
            try:
                proxy.verify_channel(request)
            except UnauthorizedAgent:
                return JSONResponse({'detail': 'Trusted proxy required'}, status_code=403)
            return await call_next(request)

    @app.post('/v1/snapshots')
    async def ingest(request: Request):
        principal = None
        if proxy is not None:
            try:
                principal = await run_in_threadpool(proxy.authenticate, request)
                validate_expected_binding(request.headers.getlist('x-berga-expected-client'),
                                          request.headers.getlist('x-berga-expected-endpoint'), principal)
            except UnauthorizedAgent:
                raise HTTPException(403, 'Client not authorized') from None
            except StorageUnavailable:
                raise HTTPException(503, 'Storage unavailable') from None
            except StorageCapacityExceeded:
                raise HTTPException(507, 'Storage capacity exceeded') from None
        elif request.headers.getlist('x-berga-expected-client') or request.headers.getlist('x-berga-expected-endpoint'):
            # Expectations must never cause writes through the unauthenticated test factory.
            raise HTTPException(403, 'Client not authorized')
        if request.headers.get('content-encoding', 'identity').lower() != 'identity':
            raise HTTPException(415, 'Unsupported content encoding')
        if request.headers.get('content-type', '').split(';', 1)[0].strip().lower() != 'application/json':
            raise HTTPException(415, 'Expected application/json')
        declared_length = request.headers.get('content-length')
        if declared_length is not None:
            if not declared_length.isascii() or not declared_length.isdecimal():
                raise HTTPException(400, 'Invalid content length')
            if len(declared_length) > 10 or int(declared_length) > max_snapshot_bytes:
                raise HTTPException(413, 'Payload too large')
        content = bytearray()
        async for chunk in request.stream():
            if len(content) + len(chunk) > max_snapshot_bytes:
                raise HTTPException(413, 'Payload too large')
            content.extend(chunk)
        try:
            receipt = await run_in_threadpool(service.ingest, bytes(content), principal)
        except (IdentityMismatch, UnauthorizedAgent):
            raise HTTPException(403, 'Client not authorized') from None
        except InvalidSnapshot:
            raise HTTPException(422, 'Invalid snapshot') from None
        except SnapshotConflict:
            raise HTTPException(409, 'Snapshot conflict') from None
        except StorageCapacityExceeded:
            raise HTTPException(507, 'Storage capacity exceeded') from None
        except StorageUnavailable:
            raise HTTPException(503, 'Storage unavailable') from None
        return JSONResponse(asdict(receipt), status_code=201 if receipt.created else 200)

    if proxy is not None:
        # Network discovery from the desktop auditor; authenticated mTLS only, never
        # through the unauthenticated local test factory.
        from ..agent.models import MAX_NETWORK_SCAN_BYTES
        from .ingestion import ingest_network_scan

        @app.post('/v1/network-scans')
        async def ingest_network(request: Request):
            try:
                principal = await run_in_threadpool(proxy.authenticate, request)
                validate_expected_binding(request.headers.getlist('x-berga-expected-client'),
                                          request.headers.getlist('x-berga-expected-endpoint'), principal)
            except UnauthorizedAgent:
                raise HTTPException(403, 'Client not authorized') from None
            except StorageUnavailable:
                raise HTTPException(503, 'Storage unavailable') from None
            if request.headers.get('content-encoding', 'identity').lower() != 'identity':
                raise HTTPException(415, 'Unsupported content encoding')
            if request.headers.get('content-type', '').split(';', 1)[0].strip().lower() != 'application/json':
                raise HTTPException(415, 'Expected application/json')
            declared_length = request.headers.get('content-length')
            if declared_length is not None:
                if not declared_length.isascii() or not declared_length.isdecimal():
                    raise HTTPException(400, 'Invalid content length')
                if len(declared_length) > 10 or int(declared_length) > MAX_NETWORK_SCAN_BYTES:
                    raise HTTPException(413, 'Payload too large')
            content = bytearray()
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_NETWORK_SCAN_BYTES:
                    raise HTTPException(413, 'Payload too large')
                content.extend(chunk)
            try:
                receipt = await run_in_threadpool(ingest_network_scan, repository, bytes(content), principal)
            except (IdentityMismatch, UnauthorizedAgent):
                raise HTTPException(403, 'Client not authorized') from None
            except InvalidSnapshot:
                raise HTTPException(422, 'Invalid network scan') from None
            except SnapshotConflict:
                raise HTTPException(409, 'Network scan conflict') from None
            except StorageCapacityExceeded:
                raise HTTPException(507, 'Storage capacity exceeded') from None
            except (StorageUnavailable, ValueError):
                raise HTTPException(503, 'Storage unavailable') from None
            return JSONResponse(receipt, status_code=201 if receipt['created'] else 200)

    return app


def create_authenticated_app(database_path, proxy_secret, probe_allowlist=None, *, max_snapshot_bytes=MAX_SNAPSHOT_BYTES,
                             storage_limits=None):
    from .authenticated_storage import AuthenticatedSnapshotRepository
    from .authentication import TrustedProxy
    from .registry import AgentRegistry
    from .migrations import require_migrated
    from ..mtls_lab.api import create_lab_app
    byte_limit(max_snapshot_bytes)
    repository = AuthenticatedSnapshotRepository(database_path, storage_limits)
    require_migrated(repository)  # Never migrate/start an offline API as a deployment side effect.
    proxy = TrustedProxy(proxy_secret, AgentRegistry(repository))
    app = _application(repository, max_snapshot_bytes, proxy)
    # Same process, same UDS, unchanged 2A probe implementation and response.
    if probe_allowlist is not None:
        app.router.routes.extend(create_lab_app(probe_allowlist).router.routes)
    return app


def authenticated_factory():
    import json
    import os
    import stat
    secret_path = Path(os.environ['BERGA_PROXY_SECRET_FILE'])
    info = secret_path.stat()
    parent_info = secret_path.parent.stat()
    if (os.name != 'posix' or secret_path.is_symlink() or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o027
            or parent_info.st_uid != 0 or stat.S_IMODE(parent_info.st_mode) & 0o022):
        raise ValueError('Proxy secret must be root-owned, not group-writable or accessible to others')
    if info.st_size > 128:
        raise ValueError('Invalid secret size')
    allowlist_path = Path(os.environ['BERGA_MTLS_LAB_ALLOWLIST'])
    if allowlist_path.stat().st_size > 16384:
        raise ValueError('Invalid allowlist size')
    return create_authenticated_app(Path(os.environ['BERGA_DATABASE_PATH']), secret_path.read_text().strip(),
                                    json.loads(allowlist_path.read_text()))
