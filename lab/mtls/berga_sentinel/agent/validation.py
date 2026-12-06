"""Import boundary policy; decoding archives does not silently discard old records."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math

from .models import AgentSnapshot, MAX_SNAPSHOT_BYTES, timestamp


@dataclass(frozen=True)
class SnapshotValidationPolicy:
    max_age_seconds: float = 86400
    future_tolerance_seconds: float = 300
    max_bytes: int = MAX_SNAPSHOT_BYTES

    def __post_init__(self):
        from .models import byte_limit
        byte_limit(self.max_bytes)
        for value in (self.max_age_seconds, self.future_tolerance_seconds):
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 31_536_000:
                raise ValueError('Invalid time policy')


def validate_for_import(content: bytes, policy=None, reference_time=None) -> AgentSnapshot:
    policy = policy or SnapshotValidationPolicy()
    reference_time = reference_time or datetime.now(timezone.utc)
    if not isinstance(reference_time, datetime) or reference_time.utcoffset() is None:
        raise ValueError('Timezone-aware reference time required')
    snapshot = AgentSnapshot.from_json(content, policy.max_bytes)
    start, end = timestamp(snapshot.started_at), timestamp(snapshot.completed_at)
    if reference_time - start > timedelta(seconds=policy.max_age_seconds):
        raise ValueError('Snapshot too old')
    if end - reference_time > timedelta(seconds=policy.future_tolerance_seconds):
        raise ValueError('Snapshot from future')
    return snapshot
