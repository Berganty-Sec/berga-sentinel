"""Explicit collection scope, not proof of customer consent."""
from dataclasses import dataclass

from .collectors.queries import QUERIES, MINIMIZED_IDENTITY_QUERY
from .models import CollectedField, CollectionStatus

BASIC_GROUPS = frozenset({'identity', 'cpu', 'ram', 'firewall', 'active_profiles',
                         'defender', 'uac', 'updates_service', 'updates_last', 'services'})


@dataclass(frozen=True)
class CollectionPolicy:
    groups: frozenset[str]

    def __post_init__(self):
        if not isinstance(self.groups, frozenset) or not self.groups or not self.groups <= BASIC_GROUPS:
            raise ValueError('Explicit known basic collection groups required')

    def query(self, name):
        if name not in self.groups:
            raise ValueError('Collector not authorized')
        return MINIMIZED_IDENTITY_QUERY if name == 'identity' else QUERIES[name]

    def omitted(self, name, observed_at):
        item = CollectedField(None, observed_at, 'Local/collection-policy', CollectionStatus.UNKNOWN)
        query = QUERIES[name]
        return {'status': item, 'items': ()} if query.list_type else {key: item for key in query.fields}
