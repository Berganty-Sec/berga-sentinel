"""Versioned posture results: completed evaluation never means a safe endpoint."""
from dataclasses import dataclass
from enum import Enum

from ..models import Evidence, Finding
from .processing_models import InventoryObservation


class AnalysisState(str, Enum):
    COMPLETED = 'completed'
    PARTIAL = 'partial'
    NOT_ANALYZABLE = 'not_analyzable'
    FAILED = 'failed'


class AnalysisIntegrityError(Exception):
    """Result/schema differs from its source or recorded contract."""


@dataclass(frozen=True)
class PostureEvaluation:
    rule_id: str
    evidence_kind: str
    state: str
    observation_paths: tuple[str, ...]
    evidence: tuple[Evidence, ...]


@dataclass(frozen=True)
class RiskAnalysis:
    client_id: str
    endpoint_id: str
    agent_id: str
    snapshot_id: str
    source_digest: str
    analysis_id: str
    rules_version: str
    engine_version: str
    configuration: dict
    reference_at: str
    analyzed_at: str
    state: AnalysisState
    error_code: str | None
    attempts: int
    observations: tuple[InventoryObservation, ...]
    evaluations: tuple[PostureEvaluation, ...]
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class AnalysisReceipt:
    analysis: RiskAnalysis
    created: bool


@dataclass(frozen=True)
class AnalysisView:
    analysis: RiskAnalysis
    freshness: str
    effective_state: AnalysisState
