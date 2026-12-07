"""Validate and canonicalize; no scanner, rules or Core processing here."""
import hashlib
import json

from ..agent.models import AgentSnapshot, MAX_SNAPSHOT_BYTES, byte_limit, encode
from .models import (AgentPrincipal, IdentityMismatch, InvalidSnapshot, PreparedSnapshot,
                     SnapshotRepository, UnauthorizedAgent)


def prepare_snapshot(content: bytes, max_bytes: int = MAX_SNAPSHOT_BYTES) -> PreparedSnapshot:
    try:
        snapshot = AgentSnapshot.from_json(content, max_bytes)
        canonical = json.dumps(encode(snapshot), sort_keys=True, separators=(',', ':'),
                               ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise InvalidSnapshot('Invalid snapshot') from None
    return PreparedSnapshot(snapshot.identity.agent_id.value, snapshot.snapshot_id, canonical,
                            hashlib.sha256(canonical).hexdigest(), snapshot.started_at, snapshot.completed_at)


class IngestionService:
    def __init__(self, repository: SnapshotRepository, max_bytes: int = MAX_SNAPSHOT_BYTES):
        self.repository = repository
        self.max_bytes = byte_limit(max_bytes)

    def ingest(self, content: bytes, principal: AgentPrincipal | None = None):
        snapshot = prepare_snapshot(content, self.max_bytes)
        if principal is not None:
            if principal.agent_id != snapshot.agent_id:
                raise IdentityMismatch('Agent mismatch')
            if principal.client_id is None or principal.endpoint_id is None:
                raise UnauthorizedAgent('Incomplete authenticated binding')
            return self.repository.save_authenticated(snapshot, principal)
        return self.repository.save(snapshot)
