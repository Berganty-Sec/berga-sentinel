"""Probe only. Trust headers ONLY over the protected NGINX Unix socket boundary."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi import FastAPI, HTTPException, Request


def create_lab_app(allowlist: dict[str, str]) -> FastAPI:
    if not allowlist or any(not re.fullmatch('[0-9a-f]{64}', key) or alias not in {'client-a', 'client-b'}
                           for key, alias in allowlist.items()):
        raise ValueError('Invalid fictitious certificate allowlist')
    allowed = dict(allowlist)
    app = FastAPI(title='Isolated mTLS probe', docs_url=None, redoc_url=None, openapi_url=None)

    @app.get('/lab/mtls-probe')
    def probe(request: Request):
        if request.headers.get('x-berga-lab-verify') != 'SUCCESS':
            raise HTTPException(403, 'Client not authorized')
        encoded = request.headers.get('x-berga-lab-cert', '')
        if len(encoded) > 16384:
            raise HTTPException(403, 'Client not authorized')
        try:
            certificate = x509.load_pem_x509_certificate(unquote(encoded).encode('ascii'))
            tick = datetime.now(timezone.utc)
            if not certificate.not_valid_before_utc <= tick <= certificate.not_valid_after_utc:
                raise ValueError('Invalid validity')
            if certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError('CA certificate is not a client')
            eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
                raise ValueError('Invalid EKU')
            alias = allowed[certificate.fingerprint(hashes.SHA256()).hex()]
        except (ValueError, KeyError, UnicodeError, x509.ExtensionNotFound):
            raise HTTPException(403, 'Client not authorized') from None
        return {'status': 'mtls_lab_ok', 'client': alias}

    return app


def factory():
    """Explicit Uvicorn --factory target; never imports backend ingestion."""
    path = Path(os.environ['BERGA_MTLS_LAB_ALLOWLIST'])
    if path.stat().st_size > 16384:
        raise ValueError('Allowlist too large')
    raw = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(raw, dict):
        raise ValueError('Allowlist must be an object')
    return create_lab_app(raw)
