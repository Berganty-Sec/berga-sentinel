"""Single-shot orchestration. No background service, scheduler or network activity."""
from uuid import uuid4
from time import monotonic
from dataclasses import replace

from .collectors import WindowsCollector
from .collectors.queries import QUERIES
from .config import AgentConfig
from .logging import collection_status
from .models import AgentIdentity, AgentSnapshot, CollectedField, CollectionStatus as Status
from .models import EndpointInventory, SecurityPosture, SCHEMA_VERSION, AGENT_VERSION, now
from .models import canonical_uuid, iter_collected_fields, check_value, decode, encode, TYPES, MAX_ANTIVIRUS, MAX_ITEMS, MAX_SERVICES


def collect_snapshot(agent_id: str, config: AgentConfig | None = None, collectors=None,
                     diagnostics: dict | None = None, *, policy=None) -> AgentSnapshot:
    """The caller supplies a locally persisted random UUID, never a hardware identifier."""
    canonical_uuid(agent_id)
    config = config or AgentConfig()
    from .policy import CollectionPolicy
    if policy is not None and not isinstance(policy, CollectionPolicy):
        raise ValueError('Invalid collection policy')
    selected = policy.collectors if policy is not None else set(QUERIES)
    collectors = collectors if collectors is not None else {
        name: WindowsCollector(name, minimized_identity=(policy is not None and name == 'identity'
                                                      and policy.minimized_identity))
        for name in QUERIES if name in selected}
    if set(collectors) != set(selected):
        raise ValueError('All known collectors must be provided')
    if policy is not None and any(getattr(collector, 'query', None) != policy.query(name)
                                  for name, collector in collectors.items()):
        raise ValueError('Collector does not match authorized query')
    started = now()
    collected = {}
    for name in QUERIES:
        if name not in selected:
            collected[name] = policy.omitted(name, started)
            if diagnostics is not None:
                diagnostics[name] = {'status': 'unknown', 'available': False,
                                     'duration_seconds': 0, 'errors': [], 'omitted_by_policy': True}
            continue
        tick = monotonic()
        try:
            data = collectors[name].collect(config)
            query = policy.query(name) if policy is not None else QUERIES[name]
            expected = {'status', 'items'} if query.list_type else set(query.fields)
            if not isinstance(data, dict) or set(data) != expected:
                raise ValueError('Invalid collector result')
            if query.list_type:
                if not isinstance(data['status'], CollectedField) or not isinstance(data['items'], tuple):
                    raise ValueError('Invalid collector list')
                item_type = CollectedField if query.list_type is str else query.list_type
                if any(not isinstance(item, item_type) for item in data['items']):
                    raise ValueError('Invalid collector row')
                count = decode(CollectedField, encode(data['status']))
                check_value(count, int)
                limit = MAX_SERVICES if name == 'services' else MAX_ANTIVIRUS if name == 'antivirus' else MAX_ITEMS
                if len(data['items']) > limit or (count.status == Status.OK and count.value != len(data['items'])) or (
                        count.status != Status.OK and data['items']):
                    raise ValueError('Invalid collector count')
                for item in data['items']:
                    decoded = decode(item_type, encode(item))
                    if query.list_type is str:
                        check_value(decoded, str)
            elif any(not isinstance(item, CollectedField) for item in data.values()):
                raise ValueError('Invalid collector fields')
            else:
                for key, item in data.items():
                    check_value(decode(CollectedField, encode(item)), TYPES[key])
            if policy is not None and name == 'identity':
                data = {**policy.omitted(name, started), **data}
            collected[name] = data
        except Exception:
            if policy is not None:
                # Unexpected injected/collector contracts must not reach delivery.
                raise ValueError('Invalid authorized collector result') from None
            # A programming/API failure in one collector must not abort other queries.
            collection_status(name, 'collection_failed')
            collected[name] = WindowsCollector(name).unavailable(Status.COLLECTION_FAILED, 'collector_failed')
        if diagnostics is not None:
            statuses = [item for _, item in iter_collected_fields(collected[name])]
            counts = {status.value: sum(item.status == status for item in statuses) for status in Status}
            state = ('ok' if counts['ok'] == len(statuses) else 'partial' if counts['ok']
                     else 'collection_failed' if counts['collection_failed'] else
                     'not_available' if counts['not_available'] else 'not_applicable' if counts['not_applicable'] else 'unknown')
            diagnostics[name] = {'status': state, 'available': bool(counts['ok']),
                                 'duration_seconds': round(monotonic() - tick, 6),
                                 'field_status_counts': counts,
                                 'errors': sorted({item.error for item in statuses if item.error})}
            if name == 'software':
                diagnostics[name]['sources'] = getattr(collectors[name], 'source_diagnostics', None)
                by_field = {}
                for path, item in iter_collected_fields(collected[name]):
                    if path.startswith('items['):
                        field_name = path.rsplit('.', 1)[-1]
                        by_field.setdefault(field_name, {s.value: 0 for s in Status})[item.status.value] += 1
                diagnostics[name]['field_status_by_property'] = by_field
    def scalar(name, key):
        return collected[name][key]
    def status(name):
        return collected[name]['status']
    def items(name):
        return collected[name]['items']
    snapshot = AgentSnapshot(
        schema_version=SCHEMA_VERSION, agent_version=AGENT_VERSION, snapshot_id=str(uuid4()),
        started_at=started, completed_at=now(),
        identity=AgentIdentity(CollectedField(agent_id, started, 'Local/configured UUID', Status.OK), **collected['identity']),
        inventory=EndpointInventory(scalar('cpu', 'cpu'), scalar('ram', 'ram_total_bytes'),
                                    status('disks'), items('disks'), status('interfaces'), items('interfaces')),
        security=SecurityPosture(status('firewall'), items('firewall'), status('active_profiles'),
                                 items('active_profiles'), **collected['defender'], **collected['uac'],
                                 **collected['updates_service'], **collected['updates_last'],
                                 **collected['bitlocker'], **collected['secure_boot'], **collected['remote_desktop'],
                                 **collected['reboot_pending'], **collected['guest_account'], **collected['smb1'],
                                 **collected['updates_pending'], **collected['firewall_inbound'],
                                 **collected['local_accounts'], antivirus_status=status('antivirus'),
                                 antivirus_products=items('antivirus')),
        software_status=status('software'), software=items('software'),
        services_status=status('services'), services=items('services'))
    # Several individually bounded collectors can still exceed the aggregate limit.
    # Drop entire optional lists with an explicit failure; never silently truncate coverage.
    for group_name, count_name, items_name in (
            (None, 'software_status', 'software'), ('inventory', 'interfaces_status', 'interfaces'),
            ('inventory', 'disks_status', 'disks'), (None, 'services_status', 'services')):
        try:
            snapshot.to_json(config.max_snapshot_bytes)
            return snapshot
        except ValueError as exc:
            if str(exc) != 'Snapshot exceeds size limit':
                raise
        group = getattr(snapshot, group_name) if group_name else snapshot
        count = getattr(group, count_name)
        group = replace(group, **{items_name: (), count_name: CollectedField(
            None, count.observed_at, count.source, Status.COLLECTION_FAILED, 'snapshot_limit')})
        snapshot = replace(snapshot, **{group_name: group}) if group_name else group
        if diagnostics is not None:
            diagnostics[items_name].update(status='collection_failed', available=False, errors=['snapshot_limit'],
                field_status_counts={s.value: int(s == Status.COLLECTION_FAILED) for s in Status})
    snapshot.to_json(config.max_snapshot_bytes)
    return snapshot
