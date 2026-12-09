"""Laboratory OIDC provider only: signed tokens, one-use codes and real S256 checks.

This is not an external IdP homologation or an operator login implementation.
The subject is fixed by the test fixture, never selected by production headers.
"""
import base64
from html import escape
import hashlib
import hmac
import json
import secrets
import time
from urllib.parse import parse_qs, unquote_plus

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from berga_sentinel.backend.gateway_oidc import b64


class OIDCLab:
    def __init__(self, issuer='https://idp.example.test', *, clock=time.time):
        self.issuer, self.clock = issuer, clock
        self.client_id = 'berga-dashboard'
        self.client_secret = 'FICTITIOUS-OIDC-client-secret-0123456789'
        self.subject = 'fixture-alice'
        self.redirect_uri = 'https://gateway.example.test/auth/callback'
        self.codes = {}
        self.keys = {}
        self.overrides = {}
        self.header_overrides = {}
        self.unavailable = False
        self.discovery_overrides = {}
        self.jwks_reads = 0
        self.jwks_override = None
        self.token_reads = 0
        self.last_verifier = None
        self.last_token = None
        self.rotate()
        self.app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        self.app.add_api_route('/.well-known/openid-configuration', self.discovery, methods=['GET'])
        self.app.add_api_route('/authorize', self.authorize, methods=['GET'])
        self.app.add_api_route('/token', self.token, methods=['POST'])
        self.app.add_api_route('/jwks', self.jwks, methods=['GET'])

    def rotate(self, remove_old=False):
        if remove_old:
            self.keys.clear()
        self.kid = 'lab-' + secrets.token_hex(4)
        self.keys[self.kid] = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    async def discovery(self):
        if self.unavailable:
            return JSONResponse({'error': 'LAB-UNAVAILABLE'}, status_code=503)
        return {**{'issuer': self.issuer, 'authorization_endpoint': self.issuer + '/authorize',
            'token_endpoint': self.issuer + '/token', 'jwks_uri': self.issuer + '/jwks',
            'response_types_supported': ['code'], 'response_modes_supported': ['form_post'],
            'subject_types_supported': ['public'],
            'code_challenge_methods_supported': ['S256'], 'id_token_signing_alg_values_supported': ['RS256'],
            'token_endpoint_auth_methods_supported': ['client_secret_basic']}, **self.discovery_overrides}

    async def jwks(self):
        self.jwks_reads += 1
        if self.jwks_override is not None:
            return self.jwks_override
        if self.unavailable:
            return JSONResponse({'error': 'LAB-UNAVAILABLE'}, status_code=503)
        entries = []
        for kid, key in self.keys.items():
            numbers = key.public_key().public_numbers()
            entries.append({'kty': 'RSA', 'kid': kid, 'alg': 'RS256', 'use': 'sig',
                'n': b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, 'big')),
                'e': b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, 'big'))})
        return {'keys': entries}

    async def authorize(self, request: Request):
        p = request.query_params
        self.last_authorization = dict(p)
        if (self.unavailable or p.get('client_id') != self.client_id or p.get('redirect_uri') != self.redirect_uri
                or p.get('response_type') != 'code' or p.get('response_mode') != 'form_post'
                or p.get('scope') != 'openid' or p.get('code_challenge_method') != 'S256'
                or not p.get('nonce') or not p.get('state')):
            return JSONResponse({'error': 'invalid_request'}, status_code=400)
        code = secrets.token_urlsafe(32)
        self.codes[code] = {'nonce': p['nonce'], 'challenge': p['code_challenge'],
                            'expires': self.clock() + 60, 'redirect': p['redirect_uri']}
        fields = {'state': p['state'], 'code': code, 'iss': self.issuer}
        html = '<!doctype html><form method="post" action="' + escape(self.redirect_uri, quote=True) + '">'
        for name, value in fields.items():
            html += '<input type="hidden" name="' + name + '" value="' + escape(value, quote=True) + '">'
        return HTMLResponse(html + '<button type="submit">Continue laboratory authentication</button></form>')

    def sign(self, claims, headers=None):
        header = b64(json.dumps({'alg': 'RS256', 'typ': 'JWT', 'kid': self.kid,
            **self.header_overrides, **(headers or {})}, separators=(',', ':')).encode())
        body = b64(json.dumps(claims, separators=(',', ':')).encode())
        signed = (header + '.' + body).encode()
        signature = self.keys[self.kid].sign(signed, padding.PKCS1v15(), hashes.SHA256())
        return signed.decode() + '.' + b64(signature)

    async def token(self, request: Request):
        self.token_reads += 1
        if self.unavailable:
            return JSONResponse({'error': 'LAB-UNAVAILABLE'}, status_code=503)
        try:
            scheme, raw = request.headers['authorization'].split(' ', 1)
            client_id, secret = base64.b64decode(raw).decode().split(':', 1)
            if scheme != 'Basic' or unquote_plus(client_id) != self.client_id or not hmac.compare_digest(unquote_plus(secret), self.client_secret):
                raise ValueError('Wrong client')
            values = parse_qs((await request.body()).decode(), strict_parsing=True)
            p = {k: v[0] for k, v in values.items() if len(v) == 1}
            entry = self.codes.pop(p['code'])
            if (p['grant_type'] != 'authorization_code' or p['redirect_uri'] != entry['redirect']
                    or entry['expires'] <= self.clock()
                    or not hmac.compare_digest(b64(hashlib.sha256(p['code_verifier'].encode()).digest()), entry['challenge'])):
                raise ValueError('Invalid authorization code')
            self.last_verifier = p['code_verifier']
            now = int(self.clock())
            access_token = 'LAB-' + secrets.token_urlsafe(32)
            claims = {'iss': self.issuer, 'sub': self.subject, 'aud': self.client_id,
                'exp': now + 300, 'iat': now, 'auth_time': now, 'nonce': entry['nonce'],
                'at_hash': b64(hashlib.sha256(access_token.encode()).digest()[:16]), **self.overrides}
            self.last_token = self.sign(claims)
            return {'token_type': 'Bearer', 'access_token': access_token, 'id_token': self.last_token, 'expires_in': 300}
        except Exception:
            return JSONResponse({'error': 'invalid_grant'}, status_code=400)
