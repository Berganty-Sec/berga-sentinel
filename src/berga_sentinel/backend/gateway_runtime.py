"""Explicit HTTPS gateway or owner-only internal API UDS, foreground only."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .dashboard_api import create_dashboard_app
from .gateway_api import create_gateway_app
from .gateway_config import load_config, private_file, protected_directory, protected_socket
from .gateway_storage import initialize_gateway
from .storage import SQLiteSnapshotRepository


def bind_private_uds(path):
    path = Path(path)
    protected_directory(path.parent)
    if not hasattr(socket, 'AF_UNIX') or len(os.fsencode(path)) > 100 or path.exists() or path.is_symlink():
        raise ValueError('Existing or unsupported socket path; explicit administration required')
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(path))
        os.chmod(path, 0o600)  # newly created socket only
        sock.listen(64)
        protected_socket(path)
        return sock
    except BaseException:
        sock.close()
        # Preserve even failed socket nodes for explicit administration.
        raise


def tls_files(raw):
    cert_path, key_path = Path(raw['tls_certificate_file']), Path(raw['tls_key_file'])
    certificate = x509.load_pem_x509_certificate(private_file(cert_path, secret=False))
    key = serialization.load_pem_private_key(private_file(key_path), password=None)
    now = datetime.now(timezone.utc)
    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise ValueError('Invalid TLS certificate lifetime')
    if certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError('TLS key/certificate mismatch')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_path, key_path)
    return cert_path, key_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('operation', choices=('gateway', 'internal-api', 'prepare'))
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--port', type=int, default=8443)
    args = parser.parse_args(argv)
    if args.operation == 'prepare' and not args.apply:
        print('Preview only: additive gateway session/flow schema; no files read or changed.')
        return 0
    try:
        if os.name != 'posix' or not hasattr(socket, 'AF_UNIX'):
            raise ValueError('Operational runtime requires verified POSIX UDS')
        config, raw = load_config(args.config)
        if args.operation == 'prepare':
            initialize_gateway(SQLiteSnapshotRepository(config.database))
            print('Gateway session metadata prepared.')
            return 0
        if args.apply or not 1024 <= args.port <= 65535:
            raise ValueError('Invalid runtime configuration')
        import uvicorn  # existing backend-mtls dependency, no installation here
        if args.operation == 'internal-api':
            cursor_key = bytes.fromhex(private_file(raw['cursor_key_file']).decode('ascii').strip())
            if cursor_key == config.session_key:
                raise ValueError('Session and pagination keys must be distinct')
            app = create_dashboard_app(config.database, gateway_secret=config.gateway_secret,
                issuer=config.issuer, cursor_secret=cursor_key)
            sock = bind_private_uds(config.api_socket)
            node = config.api_socket.stat()
            try:
                server = uvicorn.Server(uvicorn.Config(app, proxy_headers=False, access_log=False,
                    log_level='warning', timeout_graceful_shutdown=10))
                import asyncio
                asyncio.run(server.serve(sockets=[sock]))
            finally:
                sock.close()
                current = config.api_socket.lstat()
                if (current.st_dev, current.st_ino) == (node.st_dev, node.st_ino):
                    config.api_socket.unlink()  # this invocation's socket only
        else:
            cert, key = tls_files(raw)
            app = create_gateway_app(config)
            uvicorn.run(app, host='127.0.0.1', port=args.port, proxy_headers=False, access_log=False,
                log_level='warning', ssl_certfile=str(cert), ssl_keyfile=str(key),
                ssl_version=ssl.PROTOCOL_TLS_SERVER, timeout_graceful_shutdown=10)
        return 0
    except Exception:
        print(json.dumps({'event': 'gateway_error', 'error': 'unavailable_or_invalid_configuration'}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
