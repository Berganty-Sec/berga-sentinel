"""Explicit local Core import: validation → association → evidence; no collectors/rules here."""
from dataclasses import dataclass
from datetime import timezone
import json
from uuid import uuid4

from .agent.models import CollectionStatus as Status, canonical_uuid, iter_collected_fields, timestamp
from .agent.validation import validate_for_import
from .models import AuditResult, Device, Evidence


@dataclass(frozen=True)
class EndpointBinding:
    """Operator-approved mapping; a UUID is not proof of Agent authenticity."""
    agent_id: str
    endpoint_id: str

    def __post_init__(self):
        canonical_uuid(self.agent_id)
        canonical_uuid(self.endpoint_id)

    @classmethod
    def create(cls, agent_id):
        return cls(agent_id, str(uuid4()))


def associate_endpoint(result: AuditResult, device: Device, binding: EndpointBinding) -> None:
    """Bind an existing scanner device explicitly. Never create, guess or merge devices."""
    if sum(item is device for item in result.devices) != 1:
        raise ValueError('Target must be exactly one device in this audit')
    if (device.endpoint_id and device.endpoint_id != binding.endpoint_id) or (
            device.agent_id and device.agent_id != binding.agent_id):
        raise ValueError('Conflicting endpoint association')
    for item in result.devices:
        if item is not device and (item.endpoint_id == binding.endpoint_id or item.agent_id == binding.agent_id):
            raise ValueError('Endpoint already associated with another device')
    device.endpoint_id, device.agent_id = binding.endpoint_id, binding.agent_id


def agent_snapshot_to_evidence(content: bytes, binding: EndpointBinding, *,
                               verified_local_source=False, policy=None, reference_time=None) -> list[Evidence]:
    """Only an explicitly verified local source can emit existing Windows rule kinds.

    This flag records the importing operator's trust decision, not authentication.
    Unknown/unverified values remain descriptive evidence with no built-in risk rule.
    """
    if type(verified_local_source) is not bool:
        raise ValueError('Explicit boolean trust decision required')
    snapshot = validate_for_import(content, policy, reference_time)
    if snapshot.identity.agent_id.value != binding.agent_id:
        raise ValueError('Snapshot does not match approved agent')
    evidence = []
    def make(kind, value, path, item):
        return Evidence(kind=kind, value=value, source=f'Agent/{item.source}',
                        observed_at=item.observed_at, confidence=0.95 if verified_local_source else 0.5,
                        technical_details={'agent_id': binding.agent_id, 'endpoint': binding.endpoint_id,
                                           'snapshot_id': snapshot.snapshot_id, 'collector': item.source,
                                           'original_field': path, 'collection_status': item.status.value,
                                           'schema_version': snapshot.schema_version,
                                           'verified_local_source': verified_local_source})
    rule_kinds = {'security.defender_enabled': 'windows.defender.antivirus_enabled',
                  'security.uac_enabled': 'windows.uac.enable_lua'}
    for path, item in iter_collected_fields(snapshot):
        if item.status != Status.OK:
            evidence.append(make('agent.collection_status',
                                 item.status.value + (f': {item.error}' if item.error else ''), path, item))
        else:
            value = json.dumps(item.value, ensure_ascii=False) if type(item.value) is bool else str(item.value)
            kind = rule_kinds.get(path, 'agent.observation') if verified_local_source else 'agent.observation'
            evidence.append(make(kind, value, path, item))
    # Only a complete, known set of Windows profiles may be summarized for the existing rule.
    profiles = snapshot.security.firewall_profiles
    if verified_local_source and snapshot.security.firewall_status.status == Status.OK and {
            p.name.value for p in profiles if p.name.status == Status.OK} == {'Domain', 'Private', 'Public'} and all(
            p.name.status == Status.OK and p.enabled.status == Status.OK for p in profiles):
        disabled = sum(p.enabled.value is False for p in profiles)
        observation = snapshot.security.firewall_status
        item = make('windows.firewall.disabled_profiles', str(disabled), 'security.firewall_profiles', observation)
        item.technical_details['original_fields'] = ','.join(f'security.firewall_profiles[{i}].enabled' for i in range(len(profiles)))
        # Preserve the timestamp of every contributing field, including non-synchronous import fixtures.
        item.technical_details['contributing_observations'] = json.dumps([
            {'field': f'security.firewall_profiles[{i}].enabled', 'observed_at': p.enabled.observed_at,
             'collector': p.enabled.source, 'status': p.enabled.status.value} for i, p in enumerate(profiles)])
        evidence.append(item)
    if verified_local_source:
        evidence.extend(make(kind, value, 'security.' + names[0], getattr(snapshot.security, names[0]))
                        for kind, names, value in _hardening_conditions(snapshot.security))
    return evidence


# Required fields per derived control (the first one dates the evidence); the
# backend analyzer lists the same paths. Optional fields only refine the condition.
HARDENING_SOURCES = {
    'windows.bitlocker.system_drive': ('bitlocker_system_drive',),
    'windows.secure_boot.enabled': ('secure_boot_enabled',),
    'windows.remote_desktop.exposure': ('remote_desktop_enabled',),
    'windows.smb1.enabled': ('smb1_enabled',),
    'windows.accounts.builtin': ('guest_account_enabled', 'admin_account_enabled'),
    'windows.uac.admin_prompt': ('uac_admin_prompt', 'uac_enabled'),
    'windows.defender.protection': ('defender_running_mode', 'defender_enabled'),
    'windows.updates.status': ('updates_service_start', 'updates_pending_count', 'reboot_pending'),
    # Schema 1.2 coverage controls; an agent 0.2.0 leaves them 'missing'.
    'windows.firewall.inbound_default': ('firewall_domain_inbound', 'firewall_private_inbound', 'firewall_public_inbound'),
    'windows.accounts.local_admins': ('local_admins_enabled', 'local_users_enabled'),
    'windows.antivirus.status': ('antivirus_status',),
}
UPDATE_STALE_DAYS = 35
SIGNATURE_STALE_DAYS = 7
_BITLOCKER = {0: 'not_supported', 1: 'protected', 2: 'off', 3: 'encrypting', 4: 'decrypting',
              5: 'suspended', 6: 'protected'}
_PASSIVE_MODES = {'Passive Mode', 'SxS Passive Mode', 'EDR Block Mode', 'Not running'}


def _days_before(item, observed):
    """Whole UTC calendar days from a collected timestamp to the collection itself."""
    utc = lambda value: timestamp(value).astimezone(timezone.utc).date()
    return (utc(observed.observed_at) - utc(item.value)).days


def _third_party_covered(security, ok):
    """An antivirus other than Defender is registered active and every such product is up to date."""
    others = [p for p in security.antivirus_products or () if ok(p.enabled) and p.enabled.value is True
              and ok(p.name) and 'defender' not in p.name.value.casefold()]
    return bool(others) and all(ok(p.up_to_date) and p.up_to_date.value is True for p in others)


def _hardening_conditions(security):
    """One condition keyword per hardening control whose required fields are all ok.

    Absent (schema 1.0) or failed required fields produce nothing: the analyzer
    then reports the control as missing/incomplete instead of presuming safety.
    """
    ok = lambda item: item is not None and item.status == Status.OK
    for kind, names in HARDENING_SOURCES.items():
        items = [getattr(security, name) for name in names]
        if not all(ok(item) for item in items):
            continue
        v = [item.value for item in items]
        value = None
        if kind == 'windows.bitlocker.system_drive':
            value = _BITLOCKER.get(v[0])
        elif kind == 'windows.secure_boot.enabled':
            value = 'enabled' if v[0] else 'disabled'
        elif kind == 'windows.remote_desktop.exposure':
            nla = security.remote_desktop_nla
            value = ('disabled' if not v[0] else 'enabled_without_nla' if ok(nla) and nla.value is False
                     else 'enabled')
        elif kind == 'windows.smb1.enabled':
            value = 'enabled' if v[0] else 'disabled'
        elif kind == 'windows.accounts.builtin':
            value = {(True, True): 'guest_and_admin', (True, False): 'guest',
                     (False, True): 'admin', (False, False): 'disabled'}[(v[0], v[1])]
        elif kind == 'windows.uac.admin_prompt':
            value = 'uac_disabled' if not v[1] else 'silent' if v[0] == 0 else 'prompts'
        elif kind == 'windows.defender.protection':
            realtime, signatures = security.defender_realtime_enabled, security.defender_signature_updated
            tamper = security.defender_tamper_protected
            if not v[1]:
                value = 'antivirus_disabled'  # the existing antivirus rule reports it
            elif v[0] in _PASSIVE_MODES:
                # Another antivirus registered as active and up to date is the expected reason.
                value = 'replaced' if _third_party_covered(security, ok) else 'passive'
            elif v[0] == 'Normal' and ok(realtime):
                value = ('realtime_off' if realtime.value is False else
                         'signatures_stale' if ok(signatures) and _days_before(signatures, signatures) > SIGNATURE_STALE_DAYS else
                         'tamper_off' if ok(tamper) and tamper.value is False else 'healthy')
        elif kind == 'windows.updates.status':
            last, paused = security.updates_last_install, security.updates_paused_until
            value = ('service_disabled' if v[0] == 'Disabled' else
                     'stale' if ok(last) and _days_before(last, last) > UPDATE_STALE_DAYS else
                     'paused' if ok(paused) and timestamp(paused.value) > timestamp(paused.observed_at) else
                     'pending' if v[1] > 0 or v[2] else 'current')
        elif kind == 'windows.firewall.inbound_default':
            value = 'allow' if 'Allow' in v else 'block'
        elif kind == 'windows.accounts.local_admins':
            value = 'multiple' if v[0] > 1 else 'single'
        elif kind == 'windows.antivirus.status':
            active = [p for p in security.antivirus_products or () if ok(p.enabled) and p.enabled.value is True]
            value = ('none' if not active else
                     'outdated' if any(ok(p.up_to_date) and p.up_to_date.value is False for p in active) else 'active')
        if value is not None:
            yield kind, names, value


def import_agent_snapshot(result: AuditResult, device: Device, content: bytes,
                          binding: EndpointBinding, **options) -> list[Evidence]:
    """Attach observations to one approved device before the caller runs Rules/Risk.

    Re-import of one snapshot to the same endpoint is rejected, not appended twice.
    """
    observations = agent_snapshot_to_evidence(content, binding, **options)
    snapshot_id = observations[0].technical_details['snapshot_id']
    if any(e.technical_details.get('agent_id') == binding.agent_id and
           e.technical_details.get('snapshot_id') == snapshot_id for d in result.devices for e in d.evidence):
        raise ValueError('Snapshot already imported')
    associate_endpoint(result, device, binding)
    for observation in observations:
        observation.host_ip = device.ip
    device.evidence.extend(observations)
    return observations
