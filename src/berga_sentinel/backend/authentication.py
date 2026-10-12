"""Proxy-only trust boundary: protected UDS AND private proxy assertion required."""
import hmac
import re
from urllib.parse import unquote

from cryptography import x509
from .registry import certificate_fingerprint
from .models import UnauthorizedAgent


class TrustedProxy:
    def __init__(self, secret: str, registry):
        if not re.fullmatch('[0-9a-f]{64}', secret):
            raise ValueError('A private 256-bit proxy secret is required')
        self.secret = secret
        self.registry = registry

    def verify_channel(self, request):
        # Uvicorn reports no IP peer for Unix sockets. TCP peers are always refused.
        if request.scope.get('client') is not None:
            raise UnauthorizedAgent('Trusted proxy required')
        supplied = request.headers.getlist('x-berga-proxy-token')
        if len(supplied) != 1 or len(supplied[0]) != 64 or not hmac.compare_digest(supplied[0].encode(), self.secret.encode()):
            raise UnauthorizedAgent('Trusted proxy required')

    def authenticate(self, request):
        self.verify_channel(request)
        verification = request.headers.getlist('x-berga-lab-verify')
        certificates = request.headers.getlist('x-berga-lab-cert')
        if verification != ['SUCCESS'] or len(certificates) != 1 or len(certificates[0]) > 16384:
            raise UnauthorizedAgent('Client not authorized')
        try:
            fingerprint = certificate_fingerprint(unquote(certificates[0]).encode('ascii'))
        except (ValueError, UnicodeError, x509.ExtensionNotFound):
            raise UnauthorizedAgent('Client not authorized') from None
        return self.registry.resolve(fingerprint)
