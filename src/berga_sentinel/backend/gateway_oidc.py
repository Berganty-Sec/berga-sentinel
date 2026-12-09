"""Bounded OIDC code/S256/form_post client. RS256 only, no bearer/browser bypass."""
import asyncio
import base64
from dataclasses import dataclass
import hashlib
import hmac
import math
import re
import ssl
import time
from urllib.parse import quote_plus, urlencode

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ..agent.models import strict_json
from .gateway_config import https_url, origin, private_file
from .operator_auth import validate_identity


class OIDCRejected(Exception):
    pass


class OIDCUnavailable(Exception):
    pass


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def unb64(value, maximum=16384):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or not re.fullmatch('[A-Za-z0-9_-]+', value):
        raise OIDCRejected('Invalid token encoding')
    try:
        raw = base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
        if b64(raw) != value:
            raise ValueError('Noncanonical token')
        return raw
    except ValueError:
        raise OIDCRejected('Invalid token encoding') from None


@dataclass(frozen=True)
class OIDCIdentity:
    issuer: str
    subject: str
    expires_at: float


class OIDCClient:
    def __init__(self, config, *, client=None, clock=time.time):
        self.config, self.clock = config, clock
        verify = True
        if config.oidc_ca_file is not None:
            private_file(config.oidc_ca_file, secret=False)
            verify = ssl.create_default_context(cafile=str(config.oidc_ca_file))
        self.client = client or httpx.AsyncClient(timeout=config.request_timeout_seconds,
            follow_redirects=False, trust_env=False, verify=verify,
            limits=httpx.Limits(max_connections=8, max_keepalive_connections=4))
        self._owns_client = client is None
        self.metadata = None
        self.metadata_until = 0
        self.keys = {}
        self.keys_until = 0
        self.refresh_after = 0
        self.lock = asyncio.Lock()

    async def close(self):
        if self._owns_client:
            await self.client.aclose()

    async def _json(self, method, url, **kwargs):
        try:
            https_url(url)
            if origin(url) != origin(self.config.issuer):
                raise ValueError('OIDC endpoint origin not pinned')
            async with self.client.stream(method, url, headers={'Accept': 'application/json', 'Accept-Encoding': 'identity'}, **kwargs) as response:
                if (response.status_code != 200 or response.headers.get('content-type', '').split(';')[0] not in {'application/json', 'application/jwk-set+json'}
                        or response.headers.get('content-encoding', 'identity') != 'identity'):
                    raise OIDCUnavailable('Identity provider unavailable')
                content = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=8192):
                    content.extend(chunk)
                    if len(content) > 128 * 1024:
                        raise OIDCUnavailable('Identity response exceeds bound')
                result = strict_json(bytes(content))
                if not isinstance(result, dict):
                    raise ValueError('Invalid identity response')
                return result
        except OIDCUnavailable:
            raise
        except Exception:
            raise OIDCUnavailable('Identity provider unavailable') from None

    async def discover(self):
        async with self.lock:
            now = self.clock()
            if self.metadata is not None and now < self.metadata_until:
                return self.metadata
            self.metadata_until = 0
            data = await self._json('GET', self.config.issuer + '/.well-known/openid-configuration')
            try:
                for name in ('response_types_supported', 'response_modes_supported', 'code_challenge_methods_supported',
                             'id_token_signing_alg_values_supported', 'token_endpoint_auth_methods_supported', 'subject_types_supported'):
                    if not isinstance(data[name], list) or not data[name] or any(not isinstance(v, str) for v in data[name]):
                        raise ValueError('Invalid discovery contract')
                if (data['issuer'] != self.config.issuer or 'code' not in data['response_types_supported']
                        or 'form_post' not in data['response_modes_supported']
                        or 'S256' not in data['code_challenge_methods_supported']
                        or 'RS256' not in data['id_token_signing_alg_values_supported']
                        or 'client_secret_basic' not in data['token_endpoint_auth_methods_supported']
                        or not set(data['subject_types_supported']) & {'public', 'pairwise'}):
                    raise ValueError('Unsupported OIDC profile')
                for name in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
                    if origin(data[name]) != origin(self.config.issuer):
                        raise ValueError('Unpinned OIDC endpoint')
                    https_url(data[name])
            except (KeyError, TypeError, ValueError):
                raise OIDCUnavailable('Unsupported identity provider configuration') from None
            self.metadata, self.metadata_until = data, now + 300
            return data

    async def authorization_url(self, flow):
        metadata = await self.discover()
        return metadata['authorization_endpoint'] + '?' + urlencode({
            'response_type': 'code', 'response_mode': 'form_post', 'scope': 'openid',
            'client_id': self.config.client_id, 'redirect_uri': self.config.redirect_uri,
            'state': flow['state'], 'nonce': flow['nonce'], 'code_challenge_method': 'S256',
            'code_challenge': b64(hashlib.sha256(flow['verifier'].encode()).digest()),
            # Every new dashboard login asks for credentials and second factor again,
            # even while the identity provider still has its own SSO session.
            'prompt': 'login', 'max_age': str(self.config.flow_seconds)})

    async def _key(self, kid):
        metadata = await self.discover()
        async with self.lock:
            now = self.clock()
            if now < self.keys_until and kid in self.keys:
                return self.keys[kid]
            if now < self.refresh_after:
                raise OIDCRejected('Signing key unavailable')
            self.refresh_after = now + self.config.jwks_refresh_seconds
            data = await self._json('GET', metadata['jwks_uri'])
            try:
                if not isinstance(data.get('keys'), list) or not 1 <= len(data['keys']) <= 16:
                    raise ValueError('Invalid JWKS')
                keys = {}
                for entry in data['keys']:
                    # Do not interpret URLs/certificates/private key material from JWK.
                    if (entry.get('kty') != 'RSA' or entry.get('alg', 'RS256') != 'RS256'
                            or entry.get('use', 'sig') != 'sig' or entry.get('key_ops', ['verify']) != ['verify']
                            or any(n in entry for n in ('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'))):
                        continue
                    name = entry['kid']
                    if not isinstance(name, str) or not re.fullmatch('[A-Za-z0-9._-]{1,128}', name) or name in keys:
                        raise ValueError('Ambiguous JWKS')
                    n_raw, e_raw = unb64(entry['n'], 700), unb64(entry['e'], 16)
                    n, e = int.from_bytes(n_raw, 'big'), int.from_bytes(e_raw, 'big')
                    if not 2048 <= n.bit_length() <= 4096 or n_raw[0] == 0 or not 3 <= e <= 65537 or e % 2 == 0:
                        raise ValueError('Unsafe RSA key')
                    keys[name] = rsa.RSAPublicNumbers(e, n).public_key()
                if not keys:
                    raise ValueError('No supported signing keys')
            except (ValueError, KeyError, TypeError, OIDCRejected):
                self.keys, self.keys_until = {}, 0
                raise OIDCRejected('Signing keys unavailable') from None
            self.keys, self.keys_until = keys, now + self.config.jwks_cache_seconds
            if kid not in keys:
                raise OIDCRejected('Signing key unavailable')
            return keys[kid]

    async def validate(self, token, *, nonce, code, access_token=None):
        try:
            if not isinstance(token, str) or len(token) > 16384:
                raise ValueError('Invalid ID token')
            header_part, body_part, signature = token.split('.')
            header = strict_json(unb64(header_part))
            claims = strict_json(unb64(body_part))
            if (not isinstance(header, dict) or not header.keys() <= {'alg', 'kid', 'typ'}
                    or header.get('alg') != 'RS256' or header.get('typ', 'JWT') != 'JWT'
                    or not isinstance(claims, dict) or not re.fullmatch('[A-Za-z0-9._-]{1,128}', header.get('kid', ''))):
                raise ValueError('Unsupported ID token')
            key = await self._key(header['kid'])
            key.verify(unb64(signature), (header_part + '.' + body_part).encode('ascii'), padding.PKCS1v15(), hashes.SHA256())
            now = self.clock()
            validate_identity(claims['iss'], claims['sub'])
            if claims['iss'] != self.config.issuer:
                raise ValueError('Wrong issuer')
            audiences = claims['aud'] if isinstance(claims['aud'], list) else [claims['aud']]
            if (not audiences or any(not isinstance(a, str) for a in audiences) or len(set(audiences)) != len(audiences)
                    or self.config.client_id not in audiences
                    or (len(audiences) > 1 and claims.get('azp') != self.config.client_id)
                    or ('azp' in claims and claims['azp'] != self.config.client_id)):
                raise ValueError('Wrong audience')
            for name in ('exp', 'iat', 'auth_time'):
                if type(claims[name]) not in (int, float) or not math.isfinite(claims[name]):
                    raise ValueError('Invalid token time')
            if (not now < claims['exp'] <= claims['iat'] + 3600 or claims['iat'] > now + 30
                    or claims['iat'] < now - 3600 or claims['auth_time'] > now + 30
                    or claims['auth_time'] < now - self.config.flow_seconds - 30):
                raise ValueError('Expired or stale authentication')
            if 'nbf' in claims and (type(claims['nbf']) not in (int, float) or not math.isfinite(claims['nbf']) or claims['nbf'] > now):
                raise ValueError('Token not yet valid')
            if not isinstance(claims['nonce'], str) or not hmac.compare_digest(claims['nonce'], nonce):
                raise ValueError('Wrong nonce')
            for name, value in (('at_hash', access_token), ('c_hash', code)):
                if name in claims:
                    if not isinstance(value, str) or not isinstance(claims[name], str):
                        raise ValueError('Missing token hash input')
                    expected = b64(hashlib.sha256(value.encode('ascii')).digest()[:16])
                    if not hmac.compare_digest(claims[name], expected):
                        raise ValueError('Wrong token hash')
            return OIDCIdentity(claims['iss'], claims['sub'], float(claims['exp']))
        except OIDCUnavailable:
            raise
        except Exception:
            raise OIDCRejected('Identity token rejected') from None

    async def exchange(self, code, flow):
        if not isinstance(code, str) or not re.fullmatch('[A-Za-z0-9._~-]{1,1024}', code):
            raise OIDCRejected('Authorization code rejected')
        metadata = await self.discover()
        data = await self._json('POST', metadata['token_endpoint'],
            data={'grant_type': 'authorization_code', 'code': code, 'redirect_uri': self.config.redirect_uri,
                  'code_verifier': flow['verifier']},
            auth=httpx.BasicAuth(quote_plus(self.config.client_id), quote_plus(self.config.client_secret)))
        if not isinstance(data.get('token_type'), str) or data['token_type'].lower() != 'bearer' or not isinstance(data.get('id_token'), str):
            raise OIDCRejected('Identity response rejected')
        return await self.validate(data['id_token'], nonce=flow['nonce'], code=code, access_token=data.get('access_token'))
