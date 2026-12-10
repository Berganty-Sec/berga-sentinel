"""Explicit collection scope, not proof of customer consent."""
from dataclasses import dataclass

from .collectors.queries import QUERIES, MINIMIZED_IDENTITY_QUERY
from .models import CollectedField, CollectionStatus

BASIC_GROUPS = frozenset({'identity', 'cpu', 'ram', 'firewall', 'active_profiles',
                         'defender', 'uac', 'updates_service', 'updates_last', 'services',
                         # Schema 1.1 hardening controls (configuration state only).
                         'bitlocker', 'secure_boot', 'remote_desktop', 'reboot_pending',
                         'guest_account', 'smb1', 'updates_pending',
                         # Schema 1.2: default inbound action, local account counts, Security Center antivirus.
                         'firewall_inbound', 'local_accounts', 'antivirus'})
# Opt-in inventory shown on the dashboard. 'hostname' is not a query of its own:
# it switches the identity query from the minimized one to the full one
# (hostname and uptime), so it is only meaningful together with 'identity'.
EXTENDED_GROUPS = frozenset({'hostname', 'disks', 'interfaces'})
ALLOWED_GROUPS = BASIC_GROUPS | EXTENDED_GROUPS


@dataclass(frozen=True)
class CollectionPolicy:
    groups: frozenset[str]

    def __post_init__(self):
        if not isinstance(self.groups, frozenset) or not self.groups or not self.groups <= ALLOWED_GROUPS:
            raise ValueError('Explicit known collection groups required')
        if 'hostname' in self.groups and 'identity' not in self.groups:
            raise ValueError('The hostname group requires the identity group')

    @property
    def collectors(self):
        """Query names that run; every group except the identity modifier."""
        return self.groups - {'hostname'}

    @property
    def minimized_identity(self):
        return 'hostname' not in self.groups

    def query(self, name):
        if name not in self.collectors:
            raise ValueError('Collector not authorized')
        if name == 'identity' and self.minimized_identity:
            return MINIMIZED_IDENTITY_QUERY
        return QUERIES[name]

    def omitted(self, name, observed_at):
        item = CollectedField(None, observed_at, 'Local/collection-policy', CollectionStatus.UNKNOWN)
        query = QUERIES[name]
        return {'status': item, 'items': ()} if query.list_type else {key: item for key in query.fields}
