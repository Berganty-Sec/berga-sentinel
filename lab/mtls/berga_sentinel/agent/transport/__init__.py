"""Outbound-only transport boundary. No inbound commands or implemented HTTP client."""
from pathlib import Path
from typing import Protocol
from ..local_storage import publish_exclusive

from ..models import AgentSnapshot, MAX_SNAPSHOT_BYTES


class SnapshotTransport(Protocol):
    def send(self, snapshot: AgentSnapshot) -> None:
        """Deliver one validated snapshot. Must never execute a server response."""
        ...


class LocalFileTransport:
    """Exclusive local export; refuses overwrites and incomplete files on write failure."""
    def __init__(self, path: Path, max_bytes: int = MAX_SNAPSHOT_BYTES):
        self.path = Path(path)
        self.max_bytes = max_bytes

    def send(self, snapshot: AgentSnapshot) -> None:
        content = snapshot.to_json(self.max_bytes)
        publish_exclusive(self.path, content)
