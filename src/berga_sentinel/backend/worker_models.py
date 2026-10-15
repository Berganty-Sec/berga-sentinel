"""Bounded worker policy and aggregate metrics; no operational identifiers."""
from dataclasses import asdict, dataclass
import json
import math


class WorkerIntegrityError(Exception):
    """Unknown schema/policy or corrupt task metadata; no automatic repair."""


class LeaseLost(Exception):
    """A stale worker cannot checkpoint or finish another owner's task."""


@dataclass(frozen=True)
class WorkerPolicy:
    max_attempts: int = 5
    base_seconds: float = 30
    max_seconds: float = 3600
    lease_seconds: float = 60

    def __post_init__(self):
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 100:
            raise ValueError('Invalid worker attempt limit')
        for name in ('base_seconds', 'max_seconds', 'lease_seconds'):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError('Invalid worker timing')
            object.__setattr__(self, name, float(value))
        if not (1 <= self.base_seconds <= self.max_seconds <= 604800 and 1 <= self.lease_seconds <= 3600):
            raise ValueError('Invalid worker timing bounds')

    def delay(self, attempt):
        return min(self.max_seconds, self.base_seconds * 2 ** (attempt - 1))

    def serialized(self):
        return json.dumps(asdict(self), sort_keys=True, separators=(',', ':'))


@dataclass(frozen=True)
class WorkerMetrics:
    discovered: int
    attempts: int
    processed: int
    partial: int
    not_analyzable: int
    transient_failures: int
    permanent_failures: int
    lease_losses: int
    recovered_leases: int
    infrastructure_failures: int
    duration_seconds: float
    pending: int | None
    unregistered: int | None
    delayed: int | None
    active_leases: int | None
    completed_total: int | None
    blocked_total: int | None
    exhausted_total: int | None
    total_attempts: int | None
    next_delay_seconds: float | None
    metrics_available: bool
