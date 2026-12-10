"""Authenticated central posture analysis using the existing Core adapter/engines.

Immutable successful results are keyed by snapshot + engine/rules/config version.
Historical results are never silently refreshed or advertised as current safety.
"""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from .. import rules
from ..agent.models import (CollectedField, CollectionStatus, canonical_uuid,
                            strict_json, timestamp)
from ..agent.validation import SnapshotValidationPolicy
from ..agent_evidence import HARDENING_SOURCES, EndpointBinding, agent_snapshot_to_evidence
from ..config import RuleConfig, SentinelConfig
from ..models import AuditResult, Evidence, Finding
from ..risk import classify_risks
from ..rule_engine import RuleRegistry
from ..rules import evaluate_rules
from .analysis_models import (AnalysisIntegrityError, AnalysisReceipt, AnalysisState,
                             AnalysisView, PostureEvaluation, RiskAnalysis)
from .analysis_storage import require_analysis_schema
from .models import UnauthorizedAgent
from .processing import SnapshotProcessor, _authorize
from .processing_models import InventoryObservation
from .processing_storage import require_processing_schema


ENGINE_VERSION = 'central-windows-posture-v1'
MAX_RESULT_BYTES = 16 * 1024 * 1024
CONTROL_PATHS = {
    'windows.defender.antivirus_enabled': ('security.defender_enabled',),
    'windows.uac.enable_lua': ('security.uac_enabled',),
    'windows.firewall.disabled_profiles': ('security.firewall_status',),
    # Hardening controls (agent schema 1.1); an older agent leaves them 'missing'.
    **{kind: tuple('security.' + name for name in names) for kind, names in HARDENING_SOURCES.items()},
}
# Results stored before the hardening rules keep their recorded, smaller scope.
LEGACY_SCOPE = ('windows.defender.antivirus_enabled', 'windows.firewall.disabled_profiles', 'windows.uac.enable_lua')
EVALUATION_STATES = {'finding', 'no_finding', 'missing', 'incomplete', 'stale',
                     'future', 'disabled', 'incompatible', 'processing_failed'}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _reference(value):
    value = value or datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError('Timezone-aware analysis time required')
    return value.astimezone(timezone.utc)


def _rule_id(kind):
    return 'posture.' + kind.replace('.', '_')


@dataclass(frozen=True)
class AnalysisPolicy:
    max_age_seconds: float = 86400
    future_tolerance_seconds: float = 300

    def __post_init__(self):
        SnapshotValidationPolicy(self.max_age_seconds, self.future_tolerance_seconds)


def _freshness(observed_at, reference, policy):
    age = (reference - timestamp(observed_at)).total_seconds()
    return 'stale' if age > policy.max_age_seconds else 'future' if age < -policy.future_tolerance_seconds else 'fresh'


class CentralRiskAnalyzer:
    """Internal principal is revalidated against the registry on every operation.

    Supports the three posture contracts available in the Agent/Core adapter.
    Update-service dates/counts and CPU/RAM do not acquire fabricated rules.
    """
    def __init__(self, repository, *, policy=None, rule_config=None):
        self.repository = repository
        self.policy = policy or AnalysisPolicy()
        self.rule_config = rule_config or RuleConfig()
        if not isinstance(self.policy, AnalysisPolicy) or not isinstance(self.rule_config, RuleConfig):
            raise ValueError('Explicit analysis policy/configuration required')
        self.rule_config = RuleConfig(severity_thresholds=tuple(self.rule_config.severity_thresholds),
                                      enabled_rule_ids=tuple(self.rule_config.enabled_rule_ids))
        supported = {_rule_id(kind) for kind in CONTROL_PATHS}
        if set(self.rule_config.enabled_rule_ids) - supported:
            raise ValueError('Unsupported central posture rule')
        self.registry = RuleRegistry()
        for kind in CONTROL_PATHS:
            # Reuse Core's evaluator factory; never mutate the global registry.
            self.registry.register(_rule_id(kind), kind, rules._hardening_state(kind)
                                   if kind in rules.HARDENING_RULES else rules._windows_state(kind))
        root = Path(__file__).resolve().parents[1]
        rule_sources = {name: _digest((root / name).read_bytes()) for name in
                        ('rules.py', 'risk.py', 'rule_engine.py', 'agent_evidence.py')}
        self.rules_version = _digest(_json({'sources': rule_sources, 'definitions': rules.WINDOWS_RULES,
            'hardening': {'conditions': rules.HARDENING_RULES, 'safe': rules.HARDENING_SAFE_VALUES}}))
        self.engine_version = ENGINE_VERSION + ':' + _digest(_json({
            name: _digest(Path(__file__).with_name(name).read_bytes())
            for name in ('analysis.py', 'analysis_models.py')}))
        self.configuration = {'policy': asdict(self.policy), 'rules': {
            'severity_thresholds': list(self.rule_config.severity_thresholds),
            'enabled_rule_ids': sorted(self.rule_config.enabled_rule_ids)},
            'scope': sorted(CONTROL_PATHS), 'asset_context': 'unspecified',
            'trust': 'authenticated_agent_report_not_independent_verification'}
        self.analysis_id = _digest(_json({'rules': self.rules_version,
            'engine': self.engine_version, 'configuration': self.configuration}))

    def _projection(self, db, principal, snapshot_id):
        row = db.execute('''SELECT * FROM inventory_snapshots
            WHERE client_id=? AND agent_id=? AND endpoint_id=? AND snapshot_id=?''',
            (principal.client_id, principal.agent_id, principal.endpoint_id, snapshot_id)).fetchone()
        if row is None:
            raise UnauthorizedAgent('Processed snapshot not available in authorized scope')
        return SnapshotProcessor._read_projection(db, principal, row)

    def analyze(self, principal, snapshot_id, *, reference_time=None, retry_failed=False):
        canonical_uuid(snapshot_id)
        reference = _reference(reference_time)
        if type(retry_failed) is not bool:
            raise ValueError('Explicit retry flag required')
        contract_id = _digest(_json({'rules': self.rules_version, 'engine': self.engine_version,
                                    'configuration': self.configuration}))
        if (contract_id != self.analysis_id or asdict(self.policy) != self.configuration['policy']
                or list(self.rule_config.severity_thresholds) != self.configuration['rules']['severity_thresholds']
                or sorted(self.rule_config.enabled_rule_ids) != self.configuration['rules']['enabled_rule_ids']):
            raise AnalysisIntegrityError('Analysis configuration changed; construct a versioned analyzer')
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            _authorize(db, principal)
            require_processing_schema(db)
            require_analysis_schema(db)
            projection = self._projection(db, principal, snapshot_id)
            key = (principal.client_id, principal.agent_id, snapshot_id, self.analysis_id)
            previous = db.execute('''SELECT * FROM risk_analyses
                WHERE client_id=? AND agent_id=? AND snapshot_id=? AND analysis_id=?''', key).fetchone()
            old = self._decode(previous, projection) if previous is not None else None
            if old is not None and (old.state != AnalysisState.FAILED or not retry_failed):
                db.commit()
                return AnalysisReceipt(old, False)
            content = db.execute('''SELECT content FROM authenticated_snapshots
                WHERE client_id=? AND agent_id=? AND snapshot_id=?''', key[:3]).fetchone()[0]
            attempts = old.attempts + 1 if old else 1
            try:
                evaluations, findings = self._evaluate(projection, content, reference)
                assessed = sum(e.state in {'finding', 'no_finding'} for e in evaluations)
                state = (AnalysisState.COMPLETED if assessed == len(evaluations) else
                         AnalysisState.PARTIAL if assessed else AnalysisState.NOT_ANALYZABLE)
                error = None
            except Exception:
                # Engine failure is explicit, sanitized and never leaves partial findings.
                evaluations = tuple(PostureEvaluation(_rule_id(kind), kind, 'processing_failed', (), ())
                                    for kind in CONTROL_PATHS)
                findings, state, error = (), AnalysisState.FAILED, 'analysis_engine_failed'
            result = RiskAnalysis(principal.client_id, principal.endpoint_id, principal.agent_id,
                snapshot_id, projection.digest, self.analysis_id, self.rules_version, self.engine_version,
                json.loads(_json(self.configuration)), reference.isoformat(), datetime.now(timezone.utc).isoformat(),
                state, error, attempts, projection.observations, evaluations, findings)
            payload = _json(asdict(result))
            if len(payload) > MAX_RESULT_BYTES:
                raise AnalysisIntegrityError('Analysis exceeds result budget')
            db.execute('''INSERT INTO risk_analyses VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(client_id,agent_id,snapshot_id,analysis_id) DO UPDATE SET
                state=excluded.state,reference_at=excluded.reference_at,analyzed_at=excluded.analyzed_at,
                result=excluded.result,result_digest=excluded.result_digest''',
                (*key, principal.endpoint_id, projection.digest, state.value,
                 result.reference_at, result.analyzed_at, payload, _digest(payload)))
            db.commit()
            return AnalysisReceipt(result, old is None)

    def _evaluate(self, projection, content, reference):
        observations = {o.field_path: o.field for o in projection.observations}
        global_freshness = _freshness(projection.started_at, reference, self.policy)
        if _freshness(projection.completed_at, reference, self.policy) == 'future':
            global_freshness = 'future'
        platform_fields = [observations.get('identity.' + name) for name in
                           ('windows_edition', 'windows_version', 'windows_build', 'architecture')]
        compatible = all(field and field.status == CollectionStatus.OK for field in platform_fields)
        converted = []
        if compatible and global_freshness == 'fresh':
            converted = agent_snapshot_to_evidence(content,
                EndpointBinding(projection.agent_id, projection.endpoint_id), verified_local_source=True,
                policy=SnapshotValidationPolicy(self.policy.max_age_seconds, self.policy.future_tolerance_seconds),
                reference_time=reference)
        by_kind = {e.kind: e for e in converted if e.kind in CONTROL_PATHS}
        evaluations, findings = [], []
        for kind, base_paths in CONTROL_PATHS.items():
            paths = base_paths
            if kind == 'windows.firewall.disabled_profiles':
                paths += tuple(o.field_path for o in projection.observations
                               if o.field_path.startswith('security.firewall_profiles['))
            # A schema 1.0 snapshot has no hardening fields: record only paths it has.
            present = tuple(path for path in paths if path in observations)
            fields = [observations[path] for path in present]
            selected = not self.rule_config.enabled_rule_ids or _rule_id(kind) in self.rule_config.enabled_rule_ids
            state = ('disabled' if not selected else 'incompatible' if not compatible else
                     global_freshness if global_freshness != 'fresh' else
                     'missing' if present != paths or any(f.status != CollectionStatus.OK for f in fields) else
                     'incomplete' if kind not in by_kind else 'no_finding')
            evidence = ()
            if state == 'no_finding':
                statuses = {_freshness(f.observed_at, reference, self.policy) for f in fields}
                if statuses != {'fresh'}:
                    state = 'future' if 'future' in statuses else 'stale'
                else:
                    item = by_kind[kind]
                    item.technical_details.update(client_id=projection.client_id, digest=projection.digest,
                        authenticated=True, verified_local_source=False, central_posture_eligible=True)
                    item.technical_details['collection_error'] = ''
                    # No guessed scanner IP/device role/exposure; reuse the Core scope graph.
                    audit = AuditResult(scope='endpoint:' + projection.endpoint_id, evidence=[item])
                    config = SentinelConfig(rules=self.rule_config)
                    evaluate_rules(audit, config, registry=self.registry)
                    classify_risks(audit, config)
                    evidence = (item,)
                    if audit.findings:
                        state = 'finding'
                    findings.extend(audit.findings)
            evaluations.append(PostureEvaluation(_rule_id(kind), kind, state, present, evidence))
        return tuple(evaluations), tuple(findings)

    def get_analysis(self, principal, *, snapshot_id=None, analysis_id=None, endpoint_id=None, reference_time=None):
        reference = _reference(reference_time)
        version = analysis_id or self.analysis_id
        if not isinstance(version, str) or len(version) != 64 or any(c not in '0123456789abcdef' for c in version):
            raise ValueError('Invalid analysis version')
        if snapshot_id is not None:
            canonical_uuid(snapshot_id)
        with self.repository._connection() as db:
            db.execute('BEGIN')
            _authorize(db, principal)
            if endpoint_id is not None and endpoint_id != principal.endpoint_id:
                raise UnauthorizedAgent('Endpoint not available in authorized scope')
            require_processing_schema(db)
            require_analysis_schema(db)
            if snapshot_id is None:
                latest = db.execute('''SELECT snapshot_id FROM inventory_snapshots
                    WHERE client_id=? AND agent_id=? AND endpoint_id=?
                    ORDER BY completed_order DESC,snapshot_id DESC LIMIT 1''',
                    (principal.client_id, principal.agent_id, principal.endpoint_id)).fetchone()
                if latest is None:
                    return None
                snapshot_id = latest[0]
            query = '''SELECT a.* FROM risk_analyses a JOIN inventory_snapshots p
                ON p.client_id=a.client_id AND p.agent_id=a.agent_id AND p.snapshot_id=a.snapshot_id
                WHERE a.client_id=? AND a.agent_id=? AND a.endpoint_id=? AND a.analysis_id=?'''
            args = [principal.client_id, principal.agent_id, principal.endpoint_id, version]
            if snapshot_id is not None:
                query += ' AND a.snapshot_id=?'
                args.append(snapshot_id)
            query += ' ORDER BY p.completed_order DESC,a.snapshot_id DESC LIMIT 1'
            row = db.execute(query, args).fetchone()
            if row is None:
                return None
            projection = self._projection(db, principal, row['snapshot_id'])
            result = self._decode(row, projection)
            policy = AnalysisPolicy(**result.configuration['policy'])
            freshness = _freshness(projection.started_at, reference, policy)
            if _freshness(projection.completed_at, reference, policy) == 'future':
                freshness = 'future'
            effective = result.state if freshness == 'fresh' or result.state == AnalysisState.FAILED else AnalysisState.NOT_ANALYZABLE
            return AnalysisView(result, freshness, effective)

    @staticmethod
    def _decode(row, projection):
        try:
            payload = row['result']
            if not isinstance(payload, bytes) or len(payload) > MAX_RESULT_BYTES or _digest(payload) != row['result_digest']:
                raise ValueError('Invalid result digest')
            raw = strict_json(payload)
            if set(raw) != set(RiskAnalysis.__dataclass_fields__):
                raise ValueError('Invalid result fields')
            expected_id = _digest(_json({'rules': raw['rules_version'], 'engine': raw['engine_version'],
                                        'configuration': raw['configuration']}))
            if (expected_id != row['analysis_id'] or raw['analysis_id'] != row['analysis_id']
                    or raw['client_id'] != projection.client_id or raw['agent_id'] != projection.agent_id
                    or raw['endpoint_id'] != projection.endpoint_id or row['endpoint_id'] != projection.endpoint_id
                    or raw['snapshot_id'] != projection.snapshot_id or raw['source_digest'] != projection.digest
                    or row['source_digest'] != projection.digest or raw['state'] != row['state']
                    or raw['reference_at'] != row['reference_at'] or raw['analyzed_at'] != row['analyzed_at']
                    or type(raw['attempts']) is not int or raw['attempts'] < 1):
                raise ValueError('Invalid result binding')
            timestamp(raw['reference_at'])
            timestamp(raw['analyzed_at'])
            observations = tuple(InventoryObservation(o['field_path'], CollectedField(**{
                **o['field'], 'status': CollectionStatus(o['field']['status'])})) for o in raw['observations'])
            if _json([asdict(o) for o in observations]) != _json([asdict(o) for o in projection.observations]):
                raise ValueError('Invalid provenance')
            evaluations = tuple(PostureEvaluation(e['rule_id'], e['evidence_kind'], e['state'],
                tuple(e['observation_paths']), tuple(Evidence(**v) for v in e['evidence'])) for e in raw['evaluations'])
            findings = tuple(Finding(**v) for v in raw['findings'])
            scope = raw['configuration']['scope']
            if (not isinstance(scope, list) or scope != sorted(set(scope)) or not set(LEGACY_SCOPE) <= set(scope)
                    or not set(scope) <= set(CONTROL_PATHS)):
                raise ValueError('Invalid analysis scope')
            if ({e.evidence_kind for e in evaluations} != set(scope) or len(evaluations) != len(scope)
                    or any(e.state not in EVALUATION_STATES or e.rule_id != _rule_id(e.evidence_kind) for e in evaluations)):
                raise ValueError('Invalid evaluations')
            assessed = sum(e.state in {'finding', 'no_finding'} for e in evaluations)
            state = AnalysisState(raw['state'])
            if state == AnalysisState.FAILED:
                if findings or raw['error_code'] != 'analysis_engine_failed' or any(e.state != 'processing_failed' for e in evaluations):
                    raise ValueError('Invalid failed result')
            else:
                expected = AnalysisState.COMPLETED if assessed == len(evaluations) else AnalysisState.PARTIAL if assessed else AnalysisState.NOT_ANALYZABLE
                if state != expected or raw['error_code'] is not None:
                    raise ValueError('Invalid completion state')
            finding_ids = {f.rule_id for f in findings}
            if len(findings) != len(finding_ids) or finding_ids != {e.rule_id for e in evaluations if e.state == 'finding'}:
                raise ValueError('Invalid finding evaluations')
            policy = AnalysisPolicy(**raw['configuration']['policy'])
            recorded_rules = raw['configuration']['rules']
            if set(recorded_rules) != {'severity_thresholds', 'enabled_rule_ids'}:
                raise ValueError('Invalid recorded rule configuration')
            config = RuleConfig(severity_thresholds=tuple(recorded_rules['severity_thresholds']),
                                enabled_rule_ids=tuple(recorded_rules['enabled_rule_ids']))
            if set(config.enabled_rule_ids) - {_rule_id(kind) for kind in scope}:
                raise ValueError('Invalid rule configuration')
            field_map = {o.field_path: o.field for o in observations}
            for evaluation in evaluations:
                expected_paths = CONTROL_PATHS[evaluation.evidence_kind]
                if evaluation.evidence_kind == 'windows.firewall.disabled_profiles':
                    expected_paths += tuple(o.field_path for o in observations
                                            if o.field_path.startswith('security.firewall_profiles['))
                complete = all(path in field_map for path in expected_paths)
                expected_paths = tuple(path for path in expected_paths if path in field_map)
                if state == AnalysisState.FAILED:
                    if evaluation.observation_paths or evaluation.evidence:
                        raise ValueError('Invalid failed evidence')
                    continue
                if evaluation.observation_paths != expected_paths:
                    raise ValueError('Invalid evaluation provenance')
                assessed_control = evaluation.state in {'finding', 'no_finding'}
                if assessed_control and not complete:
                    raise ValueError('Evaluated control without its observations')
                if len(evaluation.evidence) != int(assessed_control):
                    raise ValueError('Invalid evaluated evidence')
                if assessed_control and (any(field_map[path].status != CollectionStatus.OK or
                        _freshness(field_map[path].observed_at, timestamp(raw['reference_at']), policy) != 'fresh'
                        for path in expected_paths) or (config.enabled_rule_ids and evaluation.rule_id not in config.enabled_rule_ids)):
                    raise ValueError('Ineligible evaluated evidence')
                for evidence in evaluation.evidence:
                    field = field_map[expected_paths[0]]
                    detail = evidence.technical_details
                    if (evidence.kind != evaluation.evidence_kind or evidence.observed_at != field.observed_at
                            or evidence.source != 'Agent/' + field.source or evidence.confidence != 0.95
                            or detail.get('client_id') != projection.client_id
                            or detail.get('endpoint') != projection.endpoint_id
                            or detail.get('agent_id') != projection.agent_id
                            or detail.get('snapshot_id') != projection.snapshot_id
                            or detail.get('digest') != projection.digest
                            or detail.get('collection_status') != 'ok'
                            or detail.get('authenticated') is not True
                            or detail.get('central_posture_eligible') is not True):
                        raise ValueError('Invalid evidence identity/status')
            for finding in findings:
                evaluation = next(e for e in evaluations if e.rule_id == finding.rule_id)
                if (not evaluation.evidence or finding.evidence != evaluation.evidence[0].value
                        or finding.severity not in {'Crítica', 'Alta', 'Média', 'Baixa', 'Informativa'}
                        or type(finding.risk_score) is not int or not 0 <= finding.risk_score <= 100):
                    raise ValueError('Invalid structured finding')
            return RiskAnalysis(**{**raw, 'state': state, 'observations': observations,
                                  'evaluations': evaluations, 'findings': findings})
        except (ValueError, TypeError, KeyError, StopIteration, RecursionError, UnicodeError):
            raise AnalysisIntegrityError('Stored analysis integrity failed') from None
