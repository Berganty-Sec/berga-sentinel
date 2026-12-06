"""Tenant-scoped projections; projection completion is not a risk assessment."""
from dataclasses import dataclass
import json

from ..agent.models import CollectedField, CollectionStatus
from ..models import Evidence
from .models import ProcessingState


class ProjectionIntegrityError(Exception):
    """Stored projection/source cannot be trusted; no partial result is returned."""


@dataclass(frozen=True)
class InventoryObservation:
    field_path: str
    field: CollectedField


@dataclass(frozen=True)
class EndpointInventoryProjection:
    client_id: str
    endpoint_id: str
    agent_id: str
    snapshot_id: str
    digest: str
    schema_version: str
    agent_version: str
    started_at: str
    completed_at: str
    received_at: str
    projected_at: str
    collection_state: str
    observations: tuple[InventoryObservation, ...]
    analysis_state: str = 'not_analyzed'

    def evidence_for_analysis(self) -> tuple[Evidence, ...]:
        """Descriptive Core boundary: authentication never enables posture rules.

        A future analysis service must explicitly decide rule applicability and
        freshness. No CPU/RAM rules, safe defaults or completed analysis here.
        """
        evidence = []
        for observation in self.observations:
            item = observation.field
            ok = item.status == CollectionStatus.OK
            value = (json.dumps(item.value, ensure_ascii=False) if type(item.value) is bool
                     else str(item.value)) if ok else item.status.value
            evidence.append(Evidence(
                kind='agent.observation' if ok else 'agent.collection_status',
                value=value, source=f'Agent/{item.source}', observed_at=item.observed_at,
                confidence=0.5, technical_details={
                    'client_id': self.client_id, 'endpoint': self.endpoint_id,
                    'agent_id': self.agent_id, 'snapshot_id': self.snapshot_id,
                    'digest': self.digest, 'schema_version': self.schema_version,
                    'collector': item.source, 'original_field': observation.field_path,
                    'collection_status': item.status.value, 'collection_error': item.error or '',
                    'authenticated': True, 'verified_local_source': False,
                    'analysis_state': self.analysis_state,
                }))
        return tuple(evidence)


@dataclass(frozen=True)
class ProcessingReceipt:
    client_id: str
    endpoint_id: str
    agent_id: str
    snapshot_id: str
    state: ProcessingState
    created: bool
    observation_count: int
    collection_state: str | None
    error_code: str | None = None
    analysis_state: str = 'not_analyzed'
