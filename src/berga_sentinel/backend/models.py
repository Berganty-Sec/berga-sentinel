"""Backend metadata, independent of the endpoint snapshot contract."""
from dataclasses import dataclass
from enum import Enum
from typing import Protocol


class ProcessingState(str, Enum):
    PENDING = 'pending'
    PROCESSED = 'processed'
    FAILED = 'failed'


@dataclass(frozen=True)
class AgentPrincipal:
    """Trusted authentication adapter supplies this; never constructed from payload UUID."""
    subject: str
    agent_id: str
    client_id: str | None = None
    endpoint_id: str | None = None


@dataclass(frozen=True)
class PreparedSnapshot:
    agent_id: str
    snapshot_id: str
    content: bytes
    digest: str
    started_at: str
    completed_at: str


@dataclass(frozen=True)
class IngestionReceipt:
    created: bool
    received_at: str
    state: ProcessingState
    authenticated: bool = False


class SnapshotRepository(Protocol):
    def save(self, snapshot: PreparedSnapshot) -> IngestionReceipt: ...


class SnapshotConflict(Exception):
    """The declared identity pair already exists with different content."""


class StorageUnavailable(Exception):
    """Sanitized storage failure."""


class StorageCapacityExceeded(Exception):
    """Configured storage budget exhausted."""


class InvalidSnapshot(Exception):
    """Untrusted payload violates the existing agent contract."""


class IdentityMismatch(Exception):
    """Authenticated principal does not own the declared agent."""


class UnauthorizedAgent(Exception):
    """Unknown, disabled or mismatched credential/installation."""


def validate_expected_binding(client_headers, endpoint_headers, principal):
    """Untrusted expectations constrain an authenticated identity; never create it.

    Kept independent of ASGI/PKI so this gate can also be tested offline without extras.
    """
    from ..agent.models import canonical_uuid
    if not client_headers and not endpoint_headers:
        return  # exact legacy behavior
    if len(client_headers) != 1 or len(endpoint_headers) != 1 or principal is None:
        raise UnauthorizedAgent('Client not authorized')
    try:
        client_id = canonical_uuid(client_headers[0])
        endpoint_id = canonical_uuid(endpoint_headers[0])
    except (ValueError, TypeError):
        raise UnauthorizedAgent('Client not authorized') from None
    if client_id != principal.client_id or endpoint_id != principal.endpoint_id:
        raise UnauthorizedAgent('Client not authorized')


@dataclass(frozen=True)
class AuthenticatedReceipt:
    created: bool
    received_at: str
    state: ProcessingState
    authenticated: bool
    agent_id: str
    snapshot_id: str
    digest: str
    endpoint_id: str
