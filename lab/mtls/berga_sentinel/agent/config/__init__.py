"""Trusted local limits. No server commands or credentials."""
from dataclasses import dataclass
import math


@dataclass(frozen=True)
class AgentConfig:
    timeout_seconds: float = 15
    update_timeout_seconds: float = 30
    max_output_bytes: int = 1024 * 1024
    max_snapshot_bytes: int = 4 * 1024 * 1024

    def __post_init__(self):
        for name in ('timeout_seconds', 'update_timeout_seconds'):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 60:
                raise ValueError('Timeout must be finite and between 0 and 60 seconds')
        for name in ('max_output_bytes', 'max_snapshot_bytes'):
            value = getattr(self, name)
            if type(value) is not int or not 1024 <= value <= 4 * 1024 * 1024:
                raise ValueError('Invalid byte limit')
