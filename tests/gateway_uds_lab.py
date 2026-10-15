"""Explicit Linux-only HTTPS/OIDC -> protected UDS -> dashboard -> SQLite proof.

No installed service, external address, existing certificate/database or mocks.
All four listeners are temporary (three loopback TCP and one private UDS).
The extra TCP dashboard listener exists ONLY to prove that the API rejects TCP.
"""
import asyncio
import argparse
from contextlib import ExitStack
from dataclasses import replace
from html import unescape
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import sys
import time
from unittest.mock import patch
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'tests'))
import httpx
import uvicorn
import test_backend_analysis as fixtures
from oidc_lab import OIDCLab
from berga_sentinel.backend.dashboard_api import create_dashboard_app
from berga_sentinel.backend.gateway_api import create_gateway_app, SESSION_COOKIE, FLOW_COOKIE
from berga_sentinel.backend.gateway_config import GatewayConfig, load_config, protected_socket
from berga_sentinel.backend.gateway_oidc import OIDCClient
from berga_sentinel.backend.gateway_runtime import bind_private_uds, tls_files, exclusive_uds_runtime, recover_stale_socket
from berga_sentinel.backend.gateway_storage import initialize_gateway, GatewayState
from berga_sentinel.backend.operator_storage import OperatorRegistry, initialize_operators, PERMISSIONS
from berga_sentinel.backend.worker_storage import initialize_worker
from berga_sentinel.backend.worker import SnapshotWorker
from berga_sentinel.mtls_lab.pki import generate_lab


def fields(html):
    return {k: unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', html)}


def loopback_listener(port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(('127.0.0.1', port))
    sock.listen(32)
    return sock


async def start(app, sock, *, certificate=None, key=None):
    config = uvicorn.Config(app, proxy_headers=False, access_log=False, log_level='error',
        ssl_certfile=str(certificate) if certificate else None,
        ssl_keyfile=str(key) if key else None, timeout_graceful_shutdown=2, ws='none')
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    for _ in range(100):
        if server.started:
            return server, task
        if task.done():
            await task
            raise AssertionError('Lab server failed to start')
        await asyncio.sleep(0.05)
    server.should_exit = True
    await asyncio.wait_for(task, 5)
    raise AssertionError('Lab server startup timeout')


async def proof(*, browser_seconds=0, gateway_port=0, idp_port=0):
    if os.name != 'posix' or not hasattr(socket, 'AF_UNIX'):
        raise RuntimeError('Real UDS requires Linux/POSIX; this is not a skipped or simulated proof')
    fixture = fixtures.AnalysisTests()
    fixture.setUp()
    servers, listeners = [], []
    tick = [time.time()]
    completed_checks = 0
    def check(condition, label):
        nonlocal completed_checks
        if not condition:
            raise AssertionError(label)
        completed_checks += 1
    try:
        if browser_seconds:
            # Stable ordering for reproducible screenshots; temporary registry only.
            endpoint = str(UUID(int=1))
            with fixture.repository._connection() as db:
                db.execute('UPDATE agents SET endpoint_id=? WHERE agent_id=?', (endpoint, fixture.principal.agent_id))
            fixture.principal = replace(fixture.principal, endpoint_id=endpoint)
        initialize_worker(fixture.repository)
        initialize_operators(fixture.repository)
        initialize_gateway(fixture.repository)
        fixtures.AnalysisTests.unsafe(fixture)
        if browser_seconds:
            fixture.item = replace(fixture.item, snapshot_id=str(UUID(int=(1 << 128)-1)))
            for index in range(1, 52):
                older = replace(fixture.item, snapshot_id=str(UUID(int=index)))
                fixture.persist(older)
                SnapshotWorker(fixture.repository).run_batch(fixture.principal)
        fixture.persist()
        SnapshotWorker(fixture.repository).run_batch(fixture.principal)
        os.chmod(fixture.database, 0o600)
        directory = fixture.database.parent
        generate_lab(directory / 'pki', server_name='localhost', password=b'FICTITIOUS-LAB-CA-ONLY')
        cert, key = directory / 'pki/server.pem', directory / 'pki/server.key.pem'
        tls_context = ssl.create_default_context(cafile=str(directory / 'pki/ca.pem'))
        idp_sock, gateway_sock, tcp_sock = loopback_listener(idp_port), loopback_listener(gateway_port), loopback_listener()
        listeners.extend((idp_sock, gateway_sock, tcp_sock))
        ports = {s.getsockname()[1] for s in listeners}
        issuer = 'https://localhost:' + str(idp_sock.getsockname()[1])
        public = 'https://localhost:' + str(gateway_sock.getsockname()[1])
        lab = OIDCLab(issuer, clock=time.time)
        lab.redirect_uri = public + '/auth/callback'
        config = GatewayConfig(issuer=issuer, client_id=lab.client_id, client_secret=lab.client_secret,
            redirect_uri=lab.redirect_uri, database=fixture.database.resolve(), api_socket=directory / 'api.sock',
            gateway_secret='d' * 64, session_key=b'\x27' * 32, environment='production',
            jwks_cache_seconds=30, jwks_refresh_seconds=1, oidc_ca_file=directory / 'pki/ca.pem')
        registry = OperatorRegistry(fixture.repository)
        operator_id = str(uuid4())
        registry.register(operator_id, issuer, lab.subject)
        registry.grant(operator_id, fixture.principal.client_id, PERMISSIONS)
        # Exercise the real private-file loader without changing any existing config.
        raw = {'issuer': issuer, 'client_id': lab.client_id, 'redirect_uri': lab.redirect_uri,
            'database': str(fixture.database), 'api_socket': str(config.api_socket), 'environment': 'production',
            'oidc_ca_file': str(config.oidc_ca_file), 'tls_certificate_file': str(cert), 'tls_key_file': str(key),
            'jwks_cache_seconds': 30, 'jwks_refresh_seconds': 1}
        for name, value in (('client_secret', lab.client_secret), ('gateway_secret', config.gateway_secret),
                            ('session_key', config.session_key.hex()), ('cursor_key', (b'\x11' * 32).hex())):
            path = directory / (name + '.private')
            with path.open('xb') as f:
                os.chmod(path, 0o600)
                f.write(value.encode())
            raw[name + '_file'] = str(path)
        cfg_file = directory / 'gateway.json'
        with cfg_file.open('x') as f:
            os.chmod(cfg_file, 0o600)
            json.dump(raw, f)
        loaded, details = load_config(cfg_file)
        check(loaded == config, 'Private configuration roundtrip')
        tls_files(details)
        os.chmod(cfg_file, 0o644)
        try:
            load_config(cfg_file)
            raise AssertionError('Public configuration permissions accepted')
        except ValueError:
            completed_checks += 1
        finally:
            os.chmod(cfg_file, 0o600)
        stale=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        stale.bind(str(config.api_socket));os.chmod(config.api_socket,0o600);stale.close()
        with exclusive_uds_runtime(config.api_socket):
            check(recover_stale_socket(config.api_socket),'Owned refused UDS recovered')
            check(not recover_stale_socket(config.api_socket),'Absent UDS recovery is idempotent')
        uds_sock = bind_private_uds(config.api_socket)
        with exclusive_uds_runtime(config.api_socket):
            try:
                recover_stale_socket(config.api_socket)
                raise AssertionError('Active UDS removed')
            except ValueError:
                check(config.api_socket.exists(),'Active UDS retained')
        listeners.append(uds_sock)
        protected_socket(config.api_socket)
        api = create_dashboard_app(fixture.database, gateway_secret=config.gateway_secret, issuer=issuer,
            cursor_secret=b'\x11' * 32)
        # Block non-laboratory network destinations while exercising real TLS/UDS.
        connect, resolve = socket.socket.connect, socket.getaddrinfo
        def only_local(sock, address):
            if sock.family == socket.AF_UNIX and address == str(config.api_socket):
                return connect(sock, address)
            if isinstance(address, tuple) and len(address) >= 2 and ipaddress.ip_address(address[0]).is_loopback and address[1] in ports:
                return connect(sock, address)
            raise AssertionError('External connection forbidden in laboratory')
        def only_loopback_dns(host, port, *args, **kwargs):
            if host not in ('localhost', b'localhost', '127.0.0.1', b'127.0.0.1', '::1', b'::1') or int(port) not in ports:
                raise AssertionError('External DNS forbidden in laboratory')
            return resolve(host, port, *args, **kwargs)
        with ExitStack() as guards:
            guards.enter_context(patch('socket.socket.connect', only_local))
            guards.enter_context(patch('socket.getaddrinfo', only_loopback_dns))
            servers.append(await start(lab.app, idp_sock, certificate=cert, key=key))
            servers.append(await start(api, uds_sock))
            servers.append(await start(api, tcp_sock))
            # Production factory: default HTTPS OIDC transport + actual UDS.
            gateway = create_gateway_app(config)
            servers.append(await start(gateway, gateway_sock, certificate=cert, key=key))
            async with httpx.AsyncClient(verify=tls_context, trust_env=False, follow_redirects=False) as browser:
                async def login():
                    start_response = await browser.get(public + '/auth/login')
                    check(start_response.status_code == 303, 'HTTPS login start')
                    authorization = await browser.get(start_response.headers['location'])
                    check(authorization.status_code == 200, 'OIDC lab authorization')
                    values = fields(authorization.text)
                    callback = await browser.post(public + '/auth/callback', data=values)
                    check(callback.status_code == 303, 'Cryptographic OIDC callback')
                    return values
                p = fixture.principal
                root = '/dashboard/v1/clients/' + p.client_id
                path = root + '/endpoints/' + p.endpoint_id + '/analyses'
                check((await browser.get(public + path)).status_code == 401, 'Anonymous query denied')
                values = await login()
                response = await browser.get(public + path, params={'limit': 1}, headers={'X-Berga-Operator-Subject': 'arbitrary-browser-identity'})
                check(response.status_code == 200, 'Actual gateway -> UDS -> API -> SQLite')
                check(len(response.json()['items'][0]['findings']) == 2, 'Real Core findings retained')
                check(response.json()['page']['limit'] == 1, 'Pagination retained')
                current = await browser.get(public + path + '/current')
                check(current.json()['items'][0]['currentness'] == 'current', 'Freshness retained through current selection')
                check((await browser.get(public + '/')).status_code == 200, 'Authenticated dashboard HTML')
                check((await browser.get(public + '/assets/app.js')).status_code == 200, 'Production JavaScript over HTTPS')
                check((await browser.get(public + '/ui/session')).json()['schema_version'] == 'gateway-ui.v1', 'Session contract')
                clients = (await browser.get(public + '/dashboard/v1/clients')).json()
                check(clients['items'][0]['client_id'] == p.client_id, 'Authorized clients over real UDS')
                check((await browser.get(public + root + '/endpoints')).json()['metadata']['total'] == 1, 'Scoped endpoint total')
                if browser_seconds:
                    # Additional synthetic records only in the explicitly requested browser lab.
                    from berga_sentinel.agent.models import AgentSnapshot, CollectionStatus
                    from datetime import datetime, timezone, timedelta
                    empty_ids = []
                    for index in range(9):
                        raw_snapshot = json.loads(fixture.item.to_json())
                        raw_snapshot['snapshot_id'] = str(uuid4())
                        raw_snapshot['identity']['agent_id']['value'] = str(uuid4())
                        raw_snapshot['identity']['hostname']['value'] = 'LAB-' + str(index)
                        if index == 0:
                            raw_snapshot['security']['defender_enabled'].update(value=None, status=CollectionStatus.COLLECTION_FAILED.value, error='timeout')
                        if index == 1:
                            old = (datetime.now(timezone.utc)-timedelta(days=3)).isoformat()
                            def age(value):
                                if isinstance(value, dict):
                                    for k, v in value.items():
                                        if k in {'observed_at','started_at','completed_at'}:
                                            value[k] = old
                                        else:
                                            age(v)
                                elif isinstance(value, list):
                                    for v in value:
                                        age(v)
                            age(raw_snapshot)
                        item = AgentSnapshot.from_json(json.dumps(raw_snapshot).encode())
                        registered = fixture.register(item, str(index + 1) * 64)
                        endpoint = str(UUID(int=index + 2))
                        with fixture.repository._connection() as db:
                            db.execute('UPDATE agents SET client_id=?,endpoint_id=? WHERE agent_id=?', (p.client_id, endpoint, registered.agent_id))
                        registered = replace(registered, client_id=p.client_id, endpoint_id=endpoint)
                        empty_ids.append(registered.endpoint_id)
                        if index < 2:
                            fixture.persist(item, registered)
                            SnapshotWorker(fixture.repository).run_batch(registered)
                    fixture.persist(fixture.other_item, fixture.other)
                    SnapshotWorker(fixture.repository).run_batch(fixture.other)
                    registry.grant(operator_id, fixture.other.client_id, PERMISSIONS)
                    print(json.dumps({'browser_lab_ready': True, 'gateway': public, 'idp': issuer,
                        'primary_client': p.client_id, 'secondary_client': fixture.other.client_id,
                        'endpoint': p.endpoint_id, 'seconds': browser_seconds}), flush=True)
                    # Bounded foreground lifetime; all listeners/PKI/SQLite remain temporary.
                    await asyncio.sleep(browser_seconds)
                    for permission in PERMISSIONS:
                        registry.revoke(operator_id, fixture.other.client_id, permission)
                    # The HTTP proof's original session can expire during the visual window.
                    await login()
                check((await browser.get(public + '/dashboard/v1/clients/' + fixture.other.client_id + '/endpoints')).status_code == 404, 'Cross-client ACL denial')
                # Real TCP listener even with the genuine private assertion cannot pass.
                assertion = {'X-Berga-Operator-Proxy-Token': config.gateway_secret, 'X-Berga-Operator-Verified': 'SUCCESS',
                    'X-Berga-Operator-Issuer': issuer, 'X-Berga-Operator-Subject': lab.subject}
                check((await browser.get('http://127.0.0.1:' + str(tcp_sock.getsockname()[1]) + path, headers=assertion)).status_code == 401, 'Actual TCP API denial')
                replay = await browser.post(public + '/auth/callback', data=values)
                check(replay.status_code == 401, 'Callback replay denied')
                old_cookie = browser.cookies.get(SESSION_COOKIE)
                await login()
                check(browser.cookies.get(SESSION_COOKIE) != old_cookie, 'Session rotation')
                before_rotation = lab.jwks_reads
                lab.rotate(remove_old=True)
                # Wait bounded refresh cooldown; do not bypass production clocks.
                await asyncio.sleep(1.1)
                await login()
                check(lab.jwks_reads == before_rotation + 1, 'Real JWKS rotation/refresh')
                current = await browser.get(public + path + '/current')
                check(current.status_code == 200 and len(current.json()['items']) == 1, 'Current analysis over real HTTPS/UDS')
                check(current.json()['items'][0]['analysis_id'] == fixture.analyzer.analysis_id, 'Current contract identity')
                registry.revoke(operator_id, p.client_id, 'analyses:read')
                check((await browser.get(public + path)).status_code == 404, 'Live permission revocation')
                check((await browser.get(public + path + '/current')).status_code == 404, 'Current analysis revocation')
                registry.grant(operator_id, p.client_id, frozenset({'analyses:read'}))
                lab.subject = 'fixture-no-permissions'
                registry.register(str(uuid4()), issuer, lab.subject)
                await login()
                check((await browser.get(public + path)).status_code == 404, 'Operator without permission denied')
                lab.subject = 'fixture-alice'
                await login()
                form = await browser.get(public + '/auth/logout')
                csrf = fields(form.text)['csrf']
                check((await browser.post(public + '/auth/logout', data={'csrf': 'wrong'}, headers={'Origin': public})).status_code == 403, 'Real CSRF denial')
                check((await browser.post(public + '/auth/logout', data={'csrf': csrf}, headers={'Origin': public})).status_code == 303, 'Local logout')
                check((await browser.get(public + path)).status_code == 401, 'Logout invalidates session')
                await login()
                current_cookie = browser.cookies.get(SESSION_COOKIE)
                session_state = GatewayState(config)
                # Expire only this lab session, preserving valid AEAD contents.
                session_state.invalidate(current_cookie)
                check((await browser.get(public + path)).status_code == 401, 'Server-side session invalidation')
                os.chmod(config.api_socket, 0o666)
                try:
                    protected_socket(config.api_socket)
                    raise AssertionError('Unsafe UDS permissions accepted')
                except ValueError:
                    completed_checks += 1
                finally:
                    os.chmod(config.api_socket, 0o600)
                # TLS verification must reject the lab CA when not explicitly trusted.
                try:
                    async with httpx.AsyncClient(trust_env=False) as untrusted:
                        await untrusted.get(public + '/auth/login')
                    raise AssertionError('Untrusted TLS certificate accepted')
                except httpx.ConnectError:
                    completed_checks += 1
        return {'schema_version': 'gateway-lab.v1', 'operating_system': platform.system(),
            'python': platform.python_version(), 'checks_passed': completed_checks,
            'real_uds': True, 'real_https': True, 'oidc_provider': 'synthetic_compatible_laboratory',
            'external_idp_homologation': False, 'external_connections': False}
    finally:
        for server, task in reversed(servers):
            server.should_exit = True
            try:
                await asyncio.wait_for(task, 5)
            except asyncio.TimeoutError:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        for sock in listeners:
            sock.close()
        fixture.doCleanups()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser-seconds', type=int, default=0)
    parser.add_argument('--gateway-port', type=int, default=0)
    parser.add_argument('--idp-port', type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.browser_seconds <= 600 or any(not 0 <= p <= 65535 for p in (args.gateway_port,args.idp_port)):
        parser.error('Invalid bounded laboratory configuration')
    print(json.dumps(asyncio.run(proof(browser_seconds=args.browser_seconds,
        gateway_port=args.gateway_port,idp_port=args.idp_port)), sort_keys=True))
