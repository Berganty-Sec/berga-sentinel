"""Explicit HTTPS/OIDC configuration. No discovery/connection at import time."""
from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from ..agent.models import strict_json


def https_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 512 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError('Invalid HTTPS URL')
    parsed = urlsplit(value)
    port = parsed.port
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or '%' in parsed.netloc or '\\' in value
            or (port is not None and not 1 <= port <= 65535) or '/..' in parsed.path):
        raise ValueError('Explicit HTTPS URL required')
    return value


def origin(value):
    parts = urlsplit(https_url(value))
    host = parts.hostname.lower()
    return f'https://[{host}]:{parts.port or 443}' if ':' in host else f'https://{host}:{parts.port or 443}'


@dataclass(frozen=True)
class GatewayConfig:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    database: Path
    api_socket: Path
    gateway_secret: str
    session_key: bytes
    environment: str = 'production'
    # Absolute upper bound of one dashboard login. The dashboard itself asks for a
    # new login as soon as the operator opens it again after closing every tab.
    session_seconds: int = 43200
    # Server-side backstop: an open tab polls the gateway, so a session that sees
    # no request for this long belongs to closed tabs and is ended.
    idle_seconds: int = 600
    flow_seconds: int = 300
    jwks_cache_seconds: int = 300
    jwks_refresh_seconds: int = 15
    request_timeout_seconds: float = 5
    max_response_bytes: int = 256 * 1024
    oidc_ca_file: Path | None = None
    # Agent collection interval (runner interval_seconds); drives overdue/silent contact flags.
    agent_interval_seconds: int = 900

    def __post_init__(self):
        https_url(self.issuer)
        https_url(self.redirect_uri)
        if self.issuer.endswith('/') or len(self.issuer) > 256 or urlsplit(self.redirect_uri).path != '/auth/callback':
            raise ValueError('Explicit issuer and fixed callback required')
        if not isinstance(self.client_id, str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', self.client_id):
            raise ValueError('Invalid OIDC client ID')
        if not isinstance(self.client_secret, str) or not 32 <= len(self.client_secret) <= 256 or any(ord(c) < 33 or ord(c) > 126 for c in self.client_secret):
            raise ValueError('Private OIDC client secret required')
        if not isinstance(self.gateway_secret, str) or not re.fullmatch('[0-9a-f]{64}', self.gateway_secret):
            raise ValueError('Private API assertion key required')
        if not isinstance(self.session_key, bytes) or len(self.session_key) != 32:
            raise ValueError('Private session encryption key required')
        if self.session_key == bytes.fromhex(self.gateway_secret) or self.client_secret == self.gateway_secret:
            raise ValueError('Credentials must be distinct')
        if self.environment not in {'production', 'laboratory'}:
            raise ValueError('Explicit environment required')
        for name, lower, upper in (('session_seconds', 300, 86400), ('idle_seconds', 120, 3600),
                                   ('flow_seconds', 30, 300),
                                   ('jwks_cache_seconds', 30, 3600), ('jwks_refresh_seconds', 1, 300),
                                   ('max_response_bytes', 8192, 1024 * 1024),
                                   ('agent_interval_seconds', 60, 86400)):
            if type(getattr(self, name)) is not int or not lower <= getattr(self, name) <= upper:
                raise ValueError('Invalid gateway bound')
        if self.idle_seconds > self.session_seconds:
            raise ValueError('Idle bound exceeds session bound')
        if self.jwks_refresh_seconds > self.jwks_cache_seconds:
            raise ValueError('Invalid JWKS refresh policy')
        if type(self.request_timeout_seconds) not in (int, float) or not math.isfinite(self.request_timeout_seconds) or not 0.1 <= self.request_timeout_seconds <= 30:
            raise ValueError('Invalid gateway timeout')
        for name in ('database', 'api_socket'):
            path = Path(getattr(self, name))
            if not path.is_absolute():
                raise ValueError('Absolute local paths required')
            object.__setattr__(self, name, path)
        if self.oidc_ca_file is not None:
            path = Path(self.oidc_ca_file)
            if not path.is_absolute():
                raise ValueError('Absolute OIDC CA path required')
            object.__setattr__(self, 'oidc_ca_file', path)

    @property
    def public_origin(self):
        return origin(self.redirect_uri)

    @property
    def context(self):
        return (self.issuer + '|' + self.client_id + '|' + self.redirect_uri).encode()


def private_file(path, *, secret=True, read=True):
    path = Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Unsafe configuration path')
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (read and info.st_size > 65536):
        raise ValueError('Unsafe configuration file')
    if os.name != 'posix':
        raise ValueError('Operational file permissions require POSIX verification')
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & (0o077 if secret else 0o022):
        raise ValueError('Unsafe configuration permissions')
    return path.read_bytes() if read else None


def protected_directory(path):
    path = Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Unsafe private directory')
    info = path.stat()
    if (os.name != 'posix' or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError('Owner-only directory required')


def protected_socket(path):
    protected_directory(Path(path).parent)
    info = Path(path).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError('Owner-only API UDS required')


def load_config(path):
    raw = strict_json(private_file(path))
    allowed = {'issuer', 'client_id', 'redirect_uri', 'database', 'api_socket',
               'client_secret_file', 'gateway_secret_file', 'session_key_file', 'environment',
               'session_seconds', 'idle_seconds', 'flow_seconds', 'jwks_cache_seconds', 'jwks_refresh_seconds',
               'request_timeout_seconds', 'max_response_bytes', 'tls_certificate_file', 'tls_key_file', 'cursor_key_file', 'oidc_ca_file',
               'agent_interval_seconds'}
    if not isinstance(raw, dict) or not raw.keys() <= allowed:
        raise ValueError('Unknown gateway configuration')
    config_values = {k: v for k, v in raw.items() if not k.endswith('_file')}
    if raw.get('oidc_ca_file') is not None:
        private_file(raw['oidc_ca_file'], secret=False)
        config_values['oidc_ca_file'] = raw['oidc_ca_file']
    config_values['client_secret'] = private_file(raw['client_secret_file']).decode('ascii').strip()
    config_values['gateway_secret'] = private_file(raw['gateway_secret_file']).decode('ascii').strip()
    config_values['session_key'] = bytes.fromhex(private_file(raw['session_key_file']).decode('ascii').strip())
    config = GatewayConfig(**config_values)
    protected_directory(config.database.parent)
    private_file(config.database, read=False)
    protected_directory(config.api_socket.parent)
    return config, raw
