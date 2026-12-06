"""Version 1 contract: each collected scalar has its own provenance and status."""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
from uuid import UUID

SCHEMA_VERSION = '1.0'
AGENT_VERSION = '0.1.0'
MAX_ITEMS = 4096
MAX_SOFTWARE = 4096
MAX_SERVICES = 128
MAX_TEXT = 2048
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
ERROR_CODES = frozenset({'timeout', 'source_unavailable', 'permission_denied',
                         'output_limit', 'windows_api_failed', 'output_read_failed',
                         'unexpected_output', 'collector_failed', 'snapshot_limit'})
SERVICE_STATES = frozenset({'Running', 'Stopped', 'Paused', 'Start Pending', 'Stop Pending',
                           'Continue Pending', 'Pause Pending', 'Unknown'})
STARTUP_TYPES = frozenset({'Auto', 'Manual', 'Disabled', 'Boot', 'System', 'Unknown'})
UPDATE_STATES = frozenset({'Running', 'Stopped', 'Paused', 'StartPending', 'StopPending',
                          'ContinuePending', 'PausePending'})


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError('Invalid timestamp')
    # COM/.NET round-trip UTC dates use Z; Python 3.10 fromisoformat only accepts +00:00.
    parsed = datetime.fromisoformat(value[:-1] + '+00:00' if value.endswith('Z') else value)
    if parsed.utcoffset() is None:
        raise ValueError('Timestamp requires timezone')
    return parsed


def canonical_uuid(value):
    if not isinstance(value, str) or len(value) != 36 or str(UUID(value)) != value or UUID(value).int == 0:
        raise ValueError('Canonical nonzero UUID required')
    return value


def byte_limit(value):
    if type(value) is not int or not 1 <= value <= MAX_SNAPSHOT_BYTES:
        raise ValueError('Invalid byte limit')
    return value


class CollectionStatus(str, Enum):
    OK = 'ok'
    UNKNOWN = 'unknown'
    NOT_AVAILABLE = 'not_available'
    COLLECTION_FAILED = 'collection_failed'
    NOT_APPLICABLE = 'not_applicable'


@dataclass(frozen=True)
class CollectedField:
    value: str | int | bool | None
    observed_at: str
    source: str
    status: CollectionStatus
    error: str | None = None

    def __post_init__(self):
        timestamp(self.observed_at)
        if not isinstance(self.status, CollectionStatus):
            raise ValueError('Invalid status')
        if not isinstance(self.source, str) or not 1 <= len(self.source) <= 128:
            raise ValueError('Invalid source')
        if any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in self.source):
            raise ValueError('Invalid source')
        if self.error is not None and (not isinstance(self.error, str) or self.error not in ERROR_CODES):
            raise ValueError('Invalid error')
        if self.status == CollectionStatus.OK:
            if type(self.value) not in (str, int, bool) or self.error is not None:
                raise ValueError('OK requires a scalar value and no error')
            if isinstance(self.value, str) and (not self.value.strip() or len(self.value) > MAX_TEXT
                    or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in self.value)):
                raise ValueError('Invalid text')
        elif self.value is not None:
            raise ValueError('Uncollected fields cannot have values')
        if self.status == CollectionStatus.COLLECTION_FAILED and self.error is None:
            raise ValueError('Failure requires an error code')


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: CollectedField
    hostname: CollectedField
    windows_edition: CollectedField
    windows_version: CollectedField
    windows_build: CollectedField
    architecture: CollectedField
    uptime_seconds: CollectedField


@dataclass(frozen=True)
class DiskState:
    name: CollectedField
    total_bytes: CollectedField
    free_bytes: CollectedField
    used_bytes: CollectedField


@dataclass(frozen=True)
class NetworkInterface:
    name: CollectedField
    description: CollectedField
    enabled: CollectedField


@dataclass(frozen=True)
class EndpointInventory:
    cpu: CollectedField
    ram_total_bytes: CollectedField
    disks_status: CollectedField
    disks: tuple[DiskState, ...]
    interfaces_status: CollectedField
    interfaces: tuple[NetworkInterface, ...]


@dataclass(frozen=True)
class FirewallProfile:
    name: CollectedField
    enabled: CollectedField


@dataclass(frozen=True)
class SecurityPosture:
    firewall_status: CollectedField
    firewall_profiles: tuple[FirewallProfile, ...]
    active_profiles_status: CollectedField
    active_profiles: tuple[CollectedField, ...]
    defender_enabled: CollectedField
    defender_realtime_enabled: CollectedField
    defender_signature_version: CollectedField
    uac_enabled: CollectedField
    updates_service_state: CollectedField
    updates_last_install: CollectedField


@dataclass(frozen=True)
class InstalledSoftware:
    name: CollectedField
    version: CollectedField


@dataclass(frozen=True)
class ServiceState:
    name: CollectedField
    state: CollectedField
    startup_type: CollectedField


@dataclass(frozen=True)
class AgentSnapshot:
    schema_version: str
    agent_version: str
    snapshot_id: str
    started_at: str
    completed_at: str
    identity: AgentIdentity
    inventory: EndpointInventory
    security: SecurityPosture
    software_status: CollectedField
    software: tuple[InstalledSoftware, ...]
    services_status: CollectedField
    services: tuple[ServiceState, ...]

    def to_json(self, max_bytes: int = MAX_SNAPSHOT_BYTES) -> bytes:
        byte_limit(max_bytes)
        payload = encode(self)
        validate_snapshot(payload)
        content = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        if len(content) > min(max_bytes, MAX_SNAPSHOT_BYTES):
            raise ValueError('Snapshot exceeds size limit')
        return content

    @classmethod
    def from_json(cls, content: bytes, max_bytes: int = MAX_SNAPSHOT_BYTES):
        byte_limit(max_bytes)
        if not isinstance(content, bytes) or len(content) > min(max_bytes, MAX_SNAPSHOT_BYTES):
            raise ValueError('Invalid snapshot size/type')
        try:
            raw = strict_json(content)
            validate_snapshot(raw)
            return decode(cls, raw)
        except (TypeError, KeyError, RecursionError, UnicodeError) as exc:
            raise ValueError('Malformed snapshot') from exc


def strict_json(content):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate key')
            result[key] = value
        return result
    def invalid_constant(_value):
        raise ValueError('Non-finite JSON number')
    return json.loads(content, object_pairs_hook=pairs, parse_constant=invalid_constant)


# Explicit scalar types at both collection and decoding boundaries.
TYPES = {
    'agent_id': str, 'hostname': str, 'windows_edition': str, 'windows_version': str,
    'windows_build': str, 'architecture': str, 'uptime_seconds': int,
    'name': str, 'description': str, 'enabled': bool, 'cpu': str,
    'ram_total_bytes': int, 'total_bytes': int, 'free_bytes': int, 'used_bytes': int,
    'disks_status': int, 'interfaces_status': int, 'firewall_status': int,
    'active_profiles_status': int, 'defender_enabled': bool,
    'defender_realtime_enabled': bool, 'defender_signature_version': str,
    'uac_enabled': bool, 'updates_service_state': str, 'updates_last_install': str,
    'version': str, 'state': str, 'startup_type': str, 'software_status': int,
    'services_status': int,
}

GROUPS = {
    AgentSnapshot: {'identity': AgentIdentity, 'inventory': EndpointInventory, 'security': SecurityPosture},
}
LISTS = {
    AgentSnapshot: {'software': InstalledSoftware, 'services': ServiceState},
    EndpointInventory: {'disks': DiskState, 'interfaces': NetworkInterface},
    SecurityPosture: {'firewall_profiles': FirewallProfile, 'active_profiles': CollectedField},
}


def encode(value):
    if is_dataclass(value):
        return {f.name: encode(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, tuple):
        return [encode(item) for item in value]
    if isinstance(value, Enum):
        return value.value
    return value


def iter_collected_fields(value, path=''):
    """Shared traversal for diagnostics and Core provenance, without exporting values."""
    if isinstance(value, CollectedField):
        yield path, value
    elif is_dataclass(value):
        for f in fields(value):
            yield from iter_collected_fields(getattr(value, f.name), f'{path}.{f.name}' if path else f.name)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from iter_collected_fields(item, f'{path}.{key}' if path else key)
    elif isinstance(value, tuple):
        for index, item in enumerate(value):
            yield from iter_collected_fields(item, f'{path}[{index}]')


def decode(cls, raw):
    if not isinstance(raw, dict) or set(raw) != {f.name for f in fields(cls)}:
        raise ValueError('Unknown/missing fields')
    if cls is CollectedField:
        return cls(**{**raw, 'status': CollectionStatus(raw['status'])})
    values = {}
    for key, value in raw.items():
        if key in GROUPS.get(cls, {}):
            value = decode(GROUPS[cls][key], value)
        elif key in LISTS.get(cls, {}):
            limit = MAX_SERVICES if key == 'services' else MAX_SOFTWARE if key == 'software' else MAX_ITEMS
            if not isinstance(value, list) or len(value) > limit:
                raise ValueError('Invalid collection size')
            value = tuple(decode(LISTS[cls][key], item) for item in value)
            if key == 'active_profiles':
                for item in value:
                    check_value(item, str)
        elif key in TYPES:
            value = decode(CollectedField, value)
            check_value(value, TYPES[key])
        values[key] = value
    return cls(**values)


def check_value(item, expected):
    if item.status == CollectionStatus.OK:
        if type(item.value) is not expected:
            raise ValueError('Unexpected field type')
        if expected is int and not 0 <= item.value <= 2**63 - 1:
            raise ValueError('Numeric field out of range')


def validate_snapshot(raw):
    result = decode(AgentSnapshot, raw)
    if result.schema_version != SCHEMA_VERSION or result.agent_version != AGENT_VERSION:
        raise ValueError('Unsupported schema/agent version')
    canonical_uuid(result.snapshot_id)
    start = timestamp(result.started_at)
    end = timestamp(result.completed_at)
    if end < start:
        raise ValueError('Invalid snapshot interval')
    if result.identity.agent_id.status != CollectionStatus.OK:
        raise ValueError('Agent ID required')
    canonical_uuid(result.identity.agent_id.value)
    if result.security.updates_last_install.status == CollectionStatus.OK:
        timestamp(result.security.updates_last_install.value)
    for count, items in ((result.software_status, result.software),
                         (result.services_status, result.services),
                         (result.inventory.disks_status, result.inventory.disks),
                         (result.inventory.interfaces_status, result.inventory.interfaces),
                         (result.security.firewall_status, result.security.firewall_profiles),
                         (result.security.active_profiles_status, result.security.active_profiles)):
        if (count.status == CollectionStatus.OK and count.value != len(items)) or (
                count.status != CollectionStatus.OK and items):
            raise ValueError('Collection count/status mismatch')
    # Every observation belongs to this single collection, not a fabricated older/newer run.
    def visit(node):
        if isinstance(node, CollectedField):
            if not start <= timestamp(node.observed_at) <= end:
                raise ValueError('Observation outside snapshot interval')
        elif is_dataclass(node):
            for f in fields(node):
                visit(getattr(node, f.name))
        elif isinstance(node, tuple):
            for item in node:
                visit(item)
    visit(result)
    def unique(items, key, include_source=False):
        seen = set()
        exact = set()
        for item in items:
            serialized = json.dumps(encode(item), sort_keys=True)
            if serialized in exact:
                raise ValueError('Duplicate collection row')
            exact.add(serialized)
            values = tuple(getattr(item, name) for name in key)
            if all(v.status == CollectionStatus.OK for v in values):
                identity = tuple((str(v.value).casefold(), v.source) if include_source else str(v.value).casefold()
                                 for v in values)
                if identity in seen:
                    raise ValueError('Duplicate collection item')
                seen.add(identity)
    unique(result.software, ('name', 'version'), include_source=True)
    unique(result.services, ('name',))
    unique(result.inventory.disks, ('name',))
    unique(result.inventory.interfaces, ('name', 'description'))
    unique(result.security.firewall_profiles, ('name',))
    active = [v.value for v in result.security.active_profiles if v.status == CollectionStatus.OK]
    if len(active) != len(set(active)):
        raise ValueError('Duplicate active profile')
    for disk in result.inventory.disks:
        sizes = (disk.total_bytes, disk.free_bytes, disk.used_bytes)
        if all(v.status == CollectionStatus.OK for v in sizes) and (
                disk.free_bytes.value + disk.used_bytes.value != disk.total_bytes.value):
            raise ValueError('Inconsistent disk sizes')
    for profile in result.security.firewall_profiles:
        if profile.name.status == CollectionStatus.OK and profile.name.value not in {'Domain', 'Private', 'Public'}:
            raise ValueError('Unexpected firewall profile')
    if any(v not in {'DomainAuthenticated', 'Private', 'Public'} for v in active):
        raise ValueError('Unexpected active profile')
    for service in result.services:
        if service.state.status == CollectionStatus.OK and service.state.value not in SERVICE_STATES:
            raise ValueError('Unexpected service state')
        if service.startup_type.status == CollectionStatus.OK and service.startup_type.value not in STARTUP_TYPES:
            raise ValueError('Unexpected startup type')
    if result.security.updates_service_state.status == CollectionStatus.OK and result.security.updates_service_state.value not in UPDATE_STATES:
        raise ValueError('Unexpected update service state')
    return result
