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
