"""Operator gateway boundary: protected UDS + dedicated secret + verified IdP identity.

The gateway MUST authenticate with its IdP, overwrite these headers and strip
original Authorization/agent assertions. No client JWT/session is interpreted
here. Never expose this application on TCP. This is a
separate trust channel from agent mTLS, not a browser login implementation.
"""
import hmac
import re
from urllib.parse import urlsplit

from .operator_storage import UnauthorizedOperator, resolve_operator


def validate_identity(issuer, subject):
    if not isinstance(issuer, str) or not 1 <= len(issuer) <= 256:
        raise ValueError('Invalid operator issuer')
    parsed = urlsplit(issuer)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or any(ord(c) < 33 or ord(c) > 126 for c in issuer)):
        raise ValueError('Explicit HTTPS identity provider required')
    if not isinstance(subject, str) or not 1 <= len(subject) <= 128 or any(ord(c) < 33 or ord(c) > 126 for c in subject):
        raise ValueError('Invalid operator subject')


class OperatorProxyAuthentication:
    def __init__(self, repository, *, gateway_secret, issuer):
        if not isinstance(gateway_secret, str) or not re.fullmatch('[0-9a-f]{64}', gateway_secret):
            raise ValueError('Dedicated private 256-bit operator gateway secret required')
        validate_identity(issuer, 'configuration-check')
        self.repository, self.gateway_secret, self.issuer = repository, gateway_secret, issuer

    def authenticate(self, request):
        if request.scope.get('client') is not None:
            raise UnauthorizedOperator('Trusted operator gateway required')
        # Agent assertions and browser bearer tokens are never operator credentials.
        if any(request.headers.getlist(name) for name in
               ('x-berga-lab-cert', 'x-berga-lab-verify', 'x-berga-proxy-token', 'authorization')):
            raise UnauthorizedOperator('Operator channel required')
        token = request.headers.getlist('x-berga-operator-proxy-token')
        verified = request.headers.getlist('x-berga-operator-verified')
        issuers = request.headers.getlist('x-berga-operator-issuer')
        subjects = request.headers.getlist('x-berga-operator-subject')
        try:
            if (len(token) != 1 or len(token[0]) != 64
                    or not hmac.compare_digest(token[0].encode('ascii'), self.gateway_secret.encode('ascii'))
                    or verified != ['SUCCESS'] or issuers != [self.issuer] or len(subjects) != 1):
                raise UnauthorizedOperator('Operator not authenticated')
            validate_identity(issuers[0], subjects[0])
        except (ValueError, UnicodeError):
            raise UnauthorizedOperator('Operator not authenticated') from None
        with self.repository._connection() as db:
            db.execute('BEGIN')
            return resolve_operator(db, issuers[0], subjects[0])
