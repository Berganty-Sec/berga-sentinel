"""Version 1 contract: each collected scalar has its own provenance and status."""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
from uuid import UUID

SCHEMA_VERSION = '1.2'
AGENT_VERSION = '0.3.0'
# Snapshots of previous contracts stay valid (agent queues, stored history): they
# simply lack the fields added later (hardening in 1.1, coverage in 1.2).
LEGACY_VERSIONS = (('1.0', '0.1.0'), ('1.1', '0.2.0'))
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
# Shell property System.Volume.BitLockerProtection of the system drive, readable
# without administrator rights: 0 not encryptable, 1 on, 2 off, 3 encrypting,
# 4 decrypting, 5 suspended, 6 on and locked.
BITLOCKER_STATES = frozenset(range(7))
# ConsentPromptBehaviorAdmin: 0 elevates without asking ... 5 default (consent for non-Windows binaries).
UAC_PROMPT_LEVELS = frozenset(range(6))
SERVICE_START_TYPES = frozenset({'Automatic', 'AutomaticDelayedStart', 'Manual', 'Disabled', 'Boot', 'System'})
UPDATE_STATES = frozenset({'Running', 'Stopped', 'Paused', 'StartPending', 'StopPending',
                          'ContinuePending', 'PausePending'})
# Get-NetFirewallProfile DefaultInboundAction; NotConfigured falls back to Windows' default (Block).
FIREWALL_ACTIONS = frozenset({'Block', 'Allow', 'NotConfigured'})
MAX_ANTIVIRUS = 32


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
class AntivirusProduct:
    """An antivirus registered in Windows Security Center (Defender included)."""
    name: CollectedField
    enabled: CollectedField
    up_to_date: CollectedField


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
    # Schema 1.1. None only when decoding a schema 1.0 snapshot; never encoded then.
    defender_signature_updated: CollectedField | None = None
    defender_tamper_protected: CollectedField | None = None
    bitlocker_system_drive: CollectedField | None = None
    secure_boot_enabled: CollectedField | None = None
    remote_desktop_enabled: CollectedField | None = None
    remote_desktop_nla: CollectedField | None = None
    reboot_pending: CollectedField | None = None
    guest_account_enabled: CollectedField | None = None
    smb1_enabled: CollectedField | None = None
    updates_pending_count: CollectedField | None = None
    updates_last_search: CollectedField | None = None
    defender_running_mode: CollectedField | None = None
    uac_admin_prompt: CollectedField | None = None
    uac_secure_desktop: CollectedField | None = None
    updates_service_start: CollectedField | None = None
    updates_paused_until: CollectedField | None = None
    admin_account_enabled: CollectedField | None = None
    # Schema 1.2. None only when decoding a 1.0/1.1 snapshot; never encoded then.
    firewall_domain_inbound: CollectedField | None = None
    firewall_private_inbound: CollectedField | None = None
    firewall_public_inbound: CollectedField | None = None
    local_users_enabled: CollectedField | None = None
    local_admins_enabled: CollectedField | None = None
    antivirus_status: CollectedField | None = None
    antivirus_products: tuple[AntivirusProduct, ...] | None = None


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
    'defender_signature_updated': str, 'defender_tamper_protected': bool,
    'bitlocker_system_drive': int, 'secure_boot_enabled': bool,
    'remote_desktop_enabled': bool, 'remote_desktop_nla': bool,
    'reboot_pending': bool, 'guest_account_enabled': bool, 'smb1_enabled': bool,
    'updates_pending_count': int, 'updates_last_search': str,
    'defender_running_mode': str, 'uac_admin_prompt': int, 'uac_secure_desktop': bool,
    'updates_service_start': str, 'updates_paused_until': str, 'admin_account_enabled': bool,
    'firewall_domain_inbound': str, 'firewall_private_inbound': str, 'firewall_public_inbound': str,
    'local_users_enabled': int, 'local_admins_enabled': int, 'antivirus_status': int, 'up_to_date': bool,
    'version': str, 'state': str, 'startup_type': str, 'software_status': int,
    'services_status': int,
}

GROUPS = {
    AgentSnapshot: {'identity': AgentIdentity, 'inventory': EndpointInventory, 'security': SecurityPosture},
}
LISTS = {
    AgentSnapshot: {'software': InstalledSoftware, 'services': ServiceState},
    EndpointInventory: {'disks': DiskState, 'interfaces': NetworkInterface},
    SecurityPosture: {'firewall_profiles': FirewallProfile, 'active_profiles': CollectedField,
                      'antivirus_products': AntivirusProduct},
}


HARDENING_FIELDS = ('defender_signature_updated', 'defender_tamper_protected', 'bitlocker_system_drive',
                    'secure_boot_enabled', 'remote_desktop_enabled', 'remote_desktop_nla',
                    'reboot_pending', 'guest_account_enabled', 'smb1_enabled',
                    'updates_pending_count', 'updates_last_search', 'defender_running_mode',
                    'uac_admin_prompt', 'uac_secure_desktop', 'updates_service_start', 'updates_paused_until',
                    'admin_account_enabled')
COVERAGE_FIELDS = ('firewall_domain_inbound', 'firewall_private_inbound', 'firewall_public_inbound',
                   'local_users_enabled', 'local_admins_enabled', 'antivirus_status', 'antivirus_products')
OPTIONAL_FIELDS = HARDENING_FIELDS + COVERAGE_FIELDS
# Fields each accepted (schema, agent) version carries beyond the 1.0 core.
VERSION_FIELDS = {(SCHEMA_VERSION, AGENT_VERSION): OPTIONAL_FIELDS, ('1.1', '0.2.0'): HARDENING_FIELDS,
                  ('1.0', '0.1.0'): ()}


def encode(value):
    if is_dataclass(value):
        # An older snapshot re-encodes byte-for-byte: fields of later schemas stay absent.
        return {f.name: encode(getattr(value, f.name)) for f in fields(value)
                if not (isinstance(value, SecurityPosture) and f.name in OPTIONAL_FIELDS
                        and getattr(value, f.name) is None)}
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
    names = {f.name for f in fields(cls)}
    if not isinstance(raw, dict) or (set(raw) != names and not (
            cls is SecurityPosture and set(raw) in (names - set(COVERAGE_FIELDS), names - set(OPTIONAL_FIELDS)))):
        raise ValueError('Unknown/missing fields')
    if cls is CollectedField:
        return cls(**{**raw, 'status': CollectionStatus(raw['status'])})
    values = {}
    for key, value in raw.items():
        if key in GROUPS.get(cls, {}):
            value = decode(GROUPS[cls][key], value)
        elif key in LISTS.get(cls, {}):
            limit = (MAX_SERVICES if key == 'services' else MAX_SOFTWARE if key == 'software'
                     else MAX_ANTIVIRUS if key == 'antivirus_products' else MAX_ITEMS)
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
    version = (result.schema_version, result.agent_version)
    present = VERSION_FIELDS.get(version)
    if present is None or any((getattr(result.security, name) is None) == (name in present)
                              for name in OPTIONAL_FIELDS):
        raise ValueError('Unsupported schema/agent version')
    canonical_uuid(result.snapshot_id)
    start = timestamp(result.started_at)
    end = timestamp(result.completed_at)
    if end < start:
        raise ValueError('Invalid snapshot interval')
    if result.identity.agent_id.status != CollectionStatus.OK:
        raise ValueError('Agent ID required')
    canonical_uuid(result.identity.agent_id.value)
    for item in (result.security.updates_last_install, result.security.defender_signature_updated,
                 result.security.updates_last_search, result.security.updates_paused_until):
        if item is not None and item.status == CollectionStatus.OK:
            timestamp(item.value)
    drive = result.security.bitlocker_system_drive
    for item, allowed in ((drive, BITLOCKER_STATES), (result.security.uac_admin_prompt, UAC_PROMPT_LEVELS),
                          (result.security.updates_service_start, SERVICE_START_TYPES)):
        if item is not None and item.status == CollectionStatus.OK and item.value not in allowed:
            raise ValueError('Unexpected enumerated security value')
    for item in (result.security.firewall_domain_inbound, result.security.firewall_private_inbound,
                 result.security.firewall_public_inbound):
        if item is not None and item.status == CollectionStatus.OK and item.value not in FIREWALL_ACTIONS:
            raise ValueError('Unexpected firewall default action')
    users, admins = result.security.local_users_enabled, result.security.local_admins_enabled
    if (users is not None and users.status == admins.status == CollectionStatus.OK
            and admins.value > users.value):
        raise ValueError('More enabled local administrators than enabled local accounts')
    for count, items in ((result.software_status, result.software),
                         (result.services_status, result.services),
                         (result.inventory.disks_status, result.inventory.disks),
                         (result.inventory.interfaces_status, result.inventory.interfaces),
                         (result.security.firewall_status, result.security.firewall_profiles),
                         (result.security.active_profiles_status, result.security.active_profiles),
                         *(((result.security.antivirus_status, result.security.antivirus_products),)
                           if result.security.antivirus_status is not None else ())):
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
    # Security Center can list one product twice in different states (stale registration).
    unique(result.security.antivirus_products or (), ('name', 'enabled', 'up_to_date'))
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


# ---------------------------------------------------------------------------
# Network discovery contract (network_scan.v1). The desktop network auditor
# sends the devices it found in an authorized private IPv4 scope, over the same
# mTLS identity as the agent installed on the auditor's computer. Read-only
# observations only: no credentials, banners, payloads or remote configuration.
NETWORK_SCAN_SCHEMA = 'network_scan.v1'
# v2 only adds per-device identification: confidence of the inferred system and
# type, the observed facts behind them and a per-port service summary (product,
# short detail and closed flags), never raw banners, page bodies or credentials.
NETWORK_SCAN_SCHEMA_V2 = 'network_scan.v2'
NETWORK_SCAN_SCHEMAS = (NETWORK_SCAN_SCHEMA, NETWORK_SCAN_SCHEMA_V2)
MAX_DEVICE_BASIS = 8
SERVICE_FLAGS = frozenset({'tls', 'tls_legacy', 'cert_self_signed', 'cert_expired', 'smb1', 'rdp_nla_required',
                           'rdp_nla_not_required', 'telnet', 'ftp_no_tls'})
NETWORK_SERVICE_KEYS = frozenset({'port', 'name', 'product', 'detail', 'flags'})
NETWORK_DEVICE_KEYS_V2_EXTRA = frozenset({'os_confidence', 'type_confidence', 'basis', 'services'})
MAX_NETWORK_SCAN_BYTES = 1024 * 1024
MAX_NETWORK_DEVICES = 4096
MAX_DEVICE_PORTS = 64
MAX_DEVICE_TEXT = 255
DISCOVERY_METHODS = frozenset({'ARP', 'ARP cache', 'ICMP', 'TCP', 'LOCAL HOST'})
DEVICE_ROLES = frozenset({'gateway', 'auditor', 'host'})
NETWORK_SCAN_KEYS = frozenset({'schema_version', 'scan_id', 'agent_id', 'scope', 'started_at', 'completed_at',
                               'addresses_scanned', 'cancelled', 'local_ipv4', 'gateway', 'devices'})
NETWORK_DEVICE_KEYS = frozenset({'ip', 'mac', 'vendor', 'hostname', 'os_hint', 'device_type', 'open_ports',
                                 'discovered_by', 'role', 'active'})
_UNKNOWN_TEXT = ('não identificado', 'nao identificado', 'não classificado', 'não disponível',
                 'mac inválido', 'unknown')


def _scan_text(value, *, optional=True):
    if value is None and optional:
        return None
    if (not isinstance(value, str) or not value or len(value) > MAX_DEVICE_TEXT or value != value.strip()
            or any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 or c in '  ' for c in value)):
        raise ValueError('Invalid network scan text')
    return value


def _scan_ipv4(value, network=None, *, optional=False):
    import ipaddress
    if value is None and optional:
        return None
    if not isinstance(value, str) or len(value) > 15:
        raise ValueError('Invalid IPv4 address')
    address = ipaddress.IPv4Address(value)
    if str(address) != value or (network is not None and address not in network):
        raise ValueError('IPv4 address outside the scanned scope')
    return value


def network_scope(value):
    """Private RFC 1918 CIDR, canonical, at most 65536 addresses."""
    import ipaddress
    if not isinstance(value, str) or len(value) > 18:
        raise ValueError('Invalid network scope')
    network = ipaddress.IPv4Network(value, strict=True)
    private = (ipaddress.IPv4Network('10.0.0.0/8'), ipaddress.IPv4Network('172.16.0.0/12'),
               ipaddress.IPv4Network('192.168.0.0/16'))
    if str(network) != value or network.prefixlen < 16 or not any(network.subnet_of(p) for p in private):
        raise ValueError('Only private RFC 1918 scopes of /16 or smaller are accepted')
    return network


def validate_network_scan(raw):
    """Strict structural validation; returns the canonical form (devices sorted by IP)."""
    import ipaddress
    import re
    if not isinstance(raw, dict) or set(raw) != NETWORK_SCAN_KEYS or raw['schema_version'] not in NETWORK_SCAN_SCHEMAS:
        raise ValueError('Invalid network scan contract')
    v2 = raw['schema_version'] == NETWORK_SCAN_SCHEMA_V2
    device_keys = NETWORK_DEVICE_KEYS | NETWORK_DEVICE_KEYS_V2_EXTRA if v2 else NETWORK_DEVICE_KEYS
    canonical_uuid(raw['scan_id'])
    canonical_uuid(raw['agent_id'])
    network = network_scope(raw['scope'])
    started, completed = timestamp(raw['started_at']), timestamp(raw['completed_at'])
    if completed < started:
        raise ValueError('Scan completed before it started')
    if type(raw['addresses_scanned']) is not int or not 0 <= raw['addresses_scanned'] <= network.num_addresses:
        raise ValueError('Invalid scanned address count')
    if type(raw['cancelled']) is not bool:
        raise ValueError('Invalid cancelled flag')
    local_ipv4 = _scan_ipv4(raw['local_ipv4'], network, optional=True)
    gateway = _scan_ipv4(raw['gateway'], network, optional=True)
    devices = raw['devices']
    if not isinstance(devices, list) or len(devices) > MAX_NETWORK_DEVICES:
        raise ValueError('Invalid device list')
    result, seen = [], set()
    for device in devices:
        if not isinstance(device, dict) or set(device) != device_keys:
            raise ValueError('Invalid device contract')
        ip = _scan_ipv4(device['ip'], network)
        if ip in seen:
            raise ValueError('Duplicate device')
        seen.add(ip)
        mac = device['mac']
        if mac is not None and (not isinstance(mac, str) or not re.fullmatch('[0-9a-f]{2}(:[0-9a-f]{2}){5}', mac)):
            raise ValueError('Invalid MAC address')
        ports = device['open_ports']
        if (not isinstance(ports, list) or len(ports) > MAX_DEVICE_PORTS
                or any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or ports != sorted(set(ports))):
            raise ValueError('Invalid port list')
        methods = device['discovered_by']
        if (not isinstance(methods, list) or len(methods) > len(DISCOVERY_METHODS)
                or len(set(methods)) != len(methods) or any(m not in DISCOVERY_METHODS for m in methods)):
            raise ValueError('Invalid discovery methods')
        if device['role'] not in DEVICE_ROLES or type(device['active']) is not bool:
            raise ValueError('Invalid device role or state')
        if (device['role'] == 'gateway') != (ip == gateway) or (device['role'] == 'auditor') != (ip == local_ipv4):
            raise ValueError('Device role disagrees with scan metadata')
        item = {'ip': ip, 'mac': mac, 'vendor': _scan_text(device['vendor']),
                'hostname': _scan_text(device['hostname']), 'os_hint': _scan_text(device['os_hint']),
                'device_type': _scan_text(device['device_type']), 'open_ports': list(ports),
                'discovered_by': sorted(methods), 'role': device['role'], 'active': device['active']}
        if v2:
            item.update(_validate_identification(device, ports))
        result.append(item)
    result.sort(key=lambda d: ipaddress.IPv4Address(d['ip']))
    return {**{k: raw[k] for k in NETWORK_SCAN_KEYS - {'devices'}}, 'devices': result}


def _validate_identification(device, ports):
    """network_scan.v2 additions; confidences are whole percentages or null."""
    out = {}
    for key in ('os_confidence', 'type_confidence'):
        value = device[key]
        if value is not None and (type(value) is not int or not 0 <= value <= 100):
            raise ValueError('Invalid confidence')
        out[key] = value
    if device['os_hint'] is None and device['os_confidence'] is not None:
        raise ValueError('Confidence without operating system')
    if device['device_type'] is None and device['type_confidence'] is not None:
        raise ValueError('Confidence without device type')
    basis = device['basis']
    if not isinstance(basis, list) or len(basis) > MAX_DEVICE_BASIS or len(set(basis)) != len(basis):
        raise ValueError('Invalid identification basis')
    out['basis'] = [_scan_text(text, optional=False) for text in basis]
    services = device['services']
    if not isinstance(services, list) or len(services) > MAX_DEVICE_PORTS:
        raise ValueError('Invalid service list')
    previous = 0
    checked = []
    for service in services:
        if not isinstance(service, dict) or set(service) != NETWORK_SERVICE_KEYS:
            raise ValueError('Invalid service contract')
        port, flags = service['port'], service['flags']
        if type(port) is not int or port not in ports or port <= previous:
            raise ValueError('Service port must be an open port, in ascending order')
        previous = port
        if (not isinstance(flags, list) or flags != sorted(set(flags))
                or any(not isinstance(flag, str) or flag not in SERVICE_FLAGS for flag in flags)):
            raise ValueError('Invalid service flags')
        checked.append({'port': port, 'name': _scan_text(service['name']), 'product': _scan_text(service['product']),
                        'detail': _scan_text(service['detail']), 'flags': list(flags)})
    out['services'] = checked
    return out


def canonical_network_scan(raw):
    scan = validate_network_scan(raw)
    content = json.dumps(scan, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                         allow_nan=False).encode('utf-8')
    if len(content) > MAX_NETWORK_SCAN_BYTES:
        raise ValueError('Network scan too large')
    return scan, content


def network_scan_from_audit(audit, agent_id, schema=NETWORK_SCAN_SCHEMA_V2):
    """Map the auditor's auditoria-completa.json (AuditResult.to_dict()) to network_scan.v2 (or v1).

    v1 is kept for servers not yet updated: the same audit maps to the same scan id
    in both versions, and v2 only adds identification fields to each device.

    The scan id is derived from the installation and the local audit id, so sending
    the same audit twice is idempotent on the server.
    """
    import ipaddress
    import re
    from uuid import NAMESPACE_URL, uuid5
    canonical_uuid(agent_id)
    if not isinstance(audit, dict) or not isinstance(audit.get('devices'), list):
        raise ValueError('Audit result required')
    audit_id = audit.get('audit_id')
    if not isinstance(audit_id, str) or not re.fullmatch('[0-9a-f]{12,32}', audit_id):
        raise ValueError('Invalid audit id')
    if not audit.get('completed_at'):
        raise ValueError('Only completed audits can be sent')

    if schema not in NETWORK_SCAN_SCHEMAS:
        raise ValueError('Unknown network scan schema')

    def text(value):
        if not isinstance(value, str):
            return None
        value = ''.join(c for c in value if not (ord(c) < 32 or 0x7f <= ord(c) < 0xa0) or c in '\t\n\r')
        value = ' '.join(value.split())[:MAX_DEVICE_TEXT].strip()
        return None if not value or value.lower().startswith(_UNKNOWN_TEXT) else value

    def percent(value, present):
        if not present or isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 1:
            return None
        return round(value * 100)

    def identification(device, ports, os_hint, device_type):
        basis = []
        for fact in device.get('identification_basis') or []:
            fact = text(fact)
            if fact and fact not in basis and len(basis) < MAX_DEVICE_BASIS:
                basis.append(fact)
        services, used = [], set()
        for service in device.get('service_details') or []:
            port = service.get('port') if isinstance(service, dict) else None
            if type(port) is not int or port not in ports or port in used:
                continue
            used.add(port)
            flags = sorted({f for f in service.get('flags') or [] if isinstance(f, str) and f in SERVICE_FLAGS})
            services.append({'port': port, 'name': text(service.get('name')), 'product': text(service.get('product')),
                             'detail': text(service.get('detail')), 'flags': flags})
        services.sort(key=lambda item: item['port'])
        return {'os_confidence': percent(device.get('operating_system_confidence'), os_hint),
                'type_confidence': percent(device.get('device_type_confidence'), device_type),
                'basis': basis, 'services': services}

    def mac(value):
        if not isinstance(value, str):
            return None
        compact = re.sub('[^0-9a-f]', '', value.lower())
        if len(compact) != 12 or compact in ('000000000000', 'ffffffffffff'):
            return None
        return ':'.join(compact[i:i + 2] for i in range(0, 12, 2))

    network = network_scope(audit.get('scope'))

    def in_scope(value):
        try:
            return value if _scan_ipv4(value, network) else None
        except (ValueError, TypeError):
            return None
    gateway = in_scope(audit.get('gateway'))
    local_ipv4 = in_scope(audit.get('local_ipv4'))
    devices = []
    for device in audit['devices']:
        ip = device.get('ip')
        methods = [m for m in device.get('discovered_by') or [] if m in DISCOVERY_METHODS]
        ports = sorted({p for p in device.get('open_ports') or [] if type(p) is int and 1 <= p <= 65535})
        item = {
            'ip': ip, 'mac': mac(device.get('mac_address')), 'vendor': text(device.get('mac_vendor')),
            'hostname': text(device.get('hostname')), 'os_hint': text(device.get('operating_system')),
            'device_type': text(device.get('device_type')), 'open_ports': ports[:MAX_DEVICE_PORTS],
            'discovered_by': sorted(dict.fromkeys(methods)),
            'role': 'gateway' if ip == gateway else 'auditor' if ip == local_ipv4 else 'host',
            'active': bool(device.get('is_active'))}
        if schema == NETWORK_SCAN_SCHEMA_V2:
            item.update(identification(device, set(item['open_ports']), item['os_hint'], item['device_type']))
        devices.append(item)
    return canonical_network_scan({
        'schema_version': schema,
        'scan_id': str(uuid5(NAMESPACE_URL, 'berga-sentinel:network-scan:' + agent_id + ':' + audit_id)),
        'agent_id': agent_id, 'scope': audit.get('scope'), 'started_at': audit.get('started_at'),
        'completed_at': audit.get('completed_at'), 'addresses_scanned': audit.get('addresses_scanned'),
        'cancelled': bool(audit.get('cancelled')), 'local_ipv4': local_ipv4, 'gateway': gateway,
        'devices': devices})
