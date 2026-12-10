"""Versioned central risk analysis; only synthetic fixtures and temporary SQLite."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import timedelta
import hashlib
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_backend_processing as processing_fixtures
from berga_sentinel.agent.models import AntivirusProduct, CollectedField, CollectionStatus, FirewallProfile, OPTIONAL_FIELDS, timestamp
from berga_sentinel.agent_evidence import EndpointBinding, agent_snapshot_to_evidence
from berga_sentinel.backend.analysis import CentralRiskAnalyzer, AnalysisPolicy
from berga_sentinel.backend.analysis_models import AnalysisState, AnalysisIntegrityError
from berga_sentinel.backend.analysis_storage import initialize_analysis
from berga_sentinel.backend.models import StorageUnavailable, UnauthorizedAgent
from berga_sentinel.config import RuleConfig, SentinelConfig
from berga_sentinel.models import AuditResult
from berga_sentinel.rules import evaluate_rules, WINDOWS_RULES
from berga_sentinel.risk import classify_risks


def secure_hardening(item, **values):
    """Fixture endpoint with every hardening control in its safe state (overridable)."""
    security = item.security
    at = security.updates_last_install.observed_at
    safe = dict(bitlocker_system_drive=1, remote_desktop_enabled=False, updates_pending_count=0,
                updates_last_install=at, defender_realtime_enabled=True,
                defender_signature_updated=security.defender_signature_updated.observed_at,
                firewall_public_inbound='Block', antivirus_products=(('Windows Defender', True, True),))
    safe.update(values)
    changes = {}
    products = safe.pop('antivirus_products')
    if products is not None:
        # (name, enabled, up_to_date) rows; the list count follows.
        template = security.antivirus_products[0]
        changes['antivirus_products'] = tuple(AntivirusProduct(*(replace(getattr(template, key), value=value,
            status=CollectionStatus.OK, error=None) for key, value in zip(('name', 'enabled', 'up_to_date'), row)))
            for row in products)
        changes['antivirus_status'] = replace(security.antivirus_status, value=len(products))
    for name, value in safe.items():
        field = getattr(security, name)
        changes[name] = (replace(field, value=None, status=CollectionStatus.NOT_AVAILABLE) if value is None
                         else replace(field, value=value, status=CollectionStatus.OK, error=None))
    return replace(item, security=replace(security, **changes))


class AnalysisTests(unittest.TestCase):
    register = processing_fixtures.ProcessingTests.register
    persist = processing_fixtures.ProcessingTests.persist
    source = processing_fixtures.ProcessingTests.source

    def setUp(self):
        processing_fixtures.ProcessingTests.setUp(self)
        at = self.item.security.firewall_status.observed_at
        source = self.item.security.firewall_status.source
        profiles = tuple(FirewallProfile(CollectedField(name, at, source, CollectionStatus.OK),
            CollectedField(True, at, source, CollectionStatus.OK)) for name in ('Domain', 'Private', 'Public'))
        self.item = replace(self.item, security=replace(self.item.security, firewall_profiles=profiles,
            firewall_status=replace(self.item.security.firewall_status, value=3)))
        self.item = secure_hardening(self.item)
        self.reference = timestamp(self.item.completed_at) + timedelta(seconds=1)
        initialize_analysis(self.repository)
        self.analyzer = CentralRiskAnalyzer(self.repository)

    def seed(self, item=None, principal=None):
        item, principal = item or self.item, principal or self.principal
        self.persist(item, principal)
        self.processor.process(principal, item.snapshot_id)

    def analyze(self, **kwargs):
        return self.analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference, **kwargs)

    def query(self, **kwargs):
        return self.analyzer.get_analysis(self.principal, snapshot_id=self.item.snapshot_id,
                                         reference_time=self.reference, **kwargs)

    def count(self):
        with self.repository._connection() as db:
            return db.execute('SELECT count(*) FROM risk_analyses').fetchone()[0]

    def unsafe(self):
        self.item = replace(self.item, security=replace(self.item.security,
            defender_enabled=replace(self.item.security.defender_enabled, value=False),
            uac_enabled=replace(self.item.security.uac_enabled, value=False)))

    def test_valid_evidence_generates_core_consistent_structured_findings(self):
        self.unsafe()
        self.seed()
        receipt = self.analyze()
        result = receipt.analysis
        self.assertTrue(receipt.created)
        self.assertEqual(result.state, AnalysisState.COMPLETED)
        self.assertEqual(len(result.findings), 2)
        original = agent_snapshot_to_evidence(self.item.to_json(), EndpointBinding(self.principal.agent_id,
            self.principal.endpoint_id), verified_local_source=True, reference_time=self.reference)
        core = AuditResult(scope='fixture', evidence=original)
        evaluate_rules(core)
        classify_risks(core)
        self.assertEqual([asdict(f) for f in result.findings], [asdict(f) for f in core.findings])
        for finding in result.findings:
            self.assertTrue(finding.rule_id.startswith('posture.'))
            self.assertTrue(finding.justification)
            self.assertTrue(finding.risk_justification)
            self.assertIsInstance(finding.risk_score, int)
        stored = self.query().analysis
        self.assertEqual(stored, result)
        self.assertEqual(stored.client_id, self.principal.client_id)
        self.assertEqual(stored.endpoint_id, self.principal.endpoint_id)
        self.assertEqual(stored.observations, self.processor.get_inventory(self.principal).observations)
        for evaluation in stored.evaluations:
            for evidence in evaluation.evidence:
                self.assertEqual(evidence.technical_details['client_id'], self.principal.client_id)
                self.assertEqual(evidence.technical_details['snapshot_id'], self.item.snapshot_id)
                self.assertTrue(evidence.technical_details['authenticated'])

    def test_valid_no_finding_is_explicit_evaluation_not_global_safety(self):
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.COMPLETED)
        self.assertEqual(result.findings, ())
        self.assertEqual({e.state for e in result.evaluations}, {'no_finding'})
        self.assertEqual(len(result.evaluations), 14)
        self.assertTrue(any(o.field_path == 'inventory.cpu' for o in result.observations))
        self.assertTrue(all('cpu' not in e.rule_id and 'ram' not in e.rule_id for e in result.evaluations))

    def test_missing_and_failed_fields_yield_partial_without_safe_defaults(self):
        error = replace(self.item.security.defender_enabled, value=None,
                        status=CollectionStatus.COLLECTION_FAILED, error='timeout')
        self.item = replace(self.item, security=replace(self.item.security, defender_enabled=error))
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.PARTIAL)
        self.assertEqual(next(e.state for e in result.evaluations if 'defender' in e.rule_id), 'missing')
        self.assertEqual(next(o.field for o in result.observations if o.field_path == 'security.defender_enabled'), error)
        self.assertEqual(result.findings, ())

    def test_no_posture_data_is_not_analyzable_even_with_cpu_ram(self):
        unknown = lambda field: replace(field, value=None, status=CollectionStatus.UNKNOWN)
        self.item = replace(self.item, security=replace(self.item.security,
            defender_enabled=unknown(self.item.security.defender_enabled),
            uac_enabled=unknown(self.item.security.uac_enabled),
            firewall_status=unknown(self.item.security.firewall_status), firewall_profiles=(),
            **{name: None for name in OPTIONAL_FIELDS}))
        self.item = replace(self.item, schema_version='1.0', agent_version='0.1.0')
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.NOT_ANALYZABLE)
        self.assertEqual({e.state for e in result.evaluations}, {'missing'})
        self.assertEqual(result.findings, ())

    def hardening_findings(self, item):
        """Core rules on the agent evidence, exactly what the central analyzer reuses."""
        evidence = agent_snapshot_to_evidence(item.to_json(), EndpointBinding(self.principal.agent_id,
            self.principal.endpoint_id), verified_local_source=True, reference_time=self.reference)
        core = AuditResult(scope='fixture', evidence=evidence)
        evaluate_rules(core)
        classify_risks(core)
        return {f.rule_id: f for f in core.findings}

    def test_hardening_conditions_become_findings_with_severity_and_recommendation(self):
        observed = timestamp(self.item.security.updates_last_install.observed_at)
        days = lambda n: (observed - timedelta(days=n)).isoformat()
        signature_seen = timestamp(self.item.security.defender_signature_updated.observed_at)
        cases = [
            (dict(bitlocker_system_drive=2), 'bitlocker_system_drive', 'BitLocker desligado no disco do sistema', 'Alta'),
            (dict(bitlocker_system_drive=5), 'bitlocker_system_drive', 'BitLocker suspenso no disco do sistema', 'Alta'),
            (dict(bitlocker_system_drive=4), 'bitlocker_system_drive', 'BitLocker sendo removido do disco do sistema', 'Alta'),
            (dict(bitlocker_system_drive=0), None, None, None),
            (dict(bitlocker_system_drive=3), None, None, None),
            (dict(bitlocker_system_drive=6), None, None, None),
            (dict(secure_boot_enabled=False), 'secure_boot_enabled', 'Inicialização segura (Secure Boot) desativada', 'Média'),
            (dict(remote_desktop_enabled=True, remote_desktop_nla=True), 'remote_desktop_exposure', 'Área de Trabalho Remota ligada', 'Média'),
            (dict(remote_desktop_enabled=True, remote_desktop_nla=None), 'remote_desktop_exposure', 'Área de Trabalho Remota ligada', 'Média'),
            (dict(remote_desktop_enabled=True, remote_desktop_nla=False), 'remote_desktop_exposure',
             'Área de Trabalho Remota ligada sem autenticação prévia (NLA)', 'Alta'),
            (dict(remote_desktop_enabled=False, remote_desktop_nla=False), None, None, None),
            (dict(smb1_enabled=True), 'smb1_enabled', 'Compartilhamento antigo (SMBv1) ativado', 'Alta'),
            (dict(guest_account_enabled=True), 'accounts_builtin', 'Conta Convidado ativada', 'Alta'),
            (dict(admin_account_enabled=True), 'accounts_builtin', 'Administrador interno ativado', 'Média'),
            (dict(guest_account_enabled=True, admin_account_enabled=True), 'accounts_builtin',
             'Contas internas Convidado e Administrador ativadas', 'Alta'),
            (dict(uac_admin_prompt=0), 'uac_admin_prompt', 'UAC eleva permissões de administrador sem perguntar', 'Média'),
            (dict(defender_realtime_enabled=False), 'defender_protection', 'Proteção em tempo real do Defender desligada', 'Alta'),
            (dict(defender_signature_updated=(signature_seen - timedelta(days=8)).isoformat()), 'defender_protection',
             'Assinaturas do Defender desatualizadas', 'Média'),
            (dict(defender_signature_updated=(signature_seen - timedelta(days=7)).isoformat()), None, None, None),
            (dict(defender_tamper_protected=False), 'defender_protection', 'Proteção contra adulteração do Defender desligada', 'Média'),
            (dict(defender_running_mode='Passive Mode', defender_realtime_enabled=False), 'defender_protection',
             'Defender em modo passivo (outro antivírus no controle)', 'Informativa'),
            (dict(updates_service_start='Disabled'), 'updates_status', 'Serviço Windows Update desativado', 'Alta'),
            (dict(updates_last_install=days(36)), 'updates_status', 'Atualizações do Windows paradas há mais de 35 dias', 'Alta'),
            (dict(updates_last_install=days(35)), None, None, None),
            (dict(updates_last_install=None), None, None, None),
            (dict(updates_paused_until=(observed + timedelta(days=3)).isoformat()), 'updates_status',
             'Atualizações do Windows pausadas', 'Média'),
            (dict(updates_pending_count=4), 'updates_status', 'Atualizações do Windows aguardando instalação ou reinício', 'Baixa'),
            (dict(reboot_pending=True), 'updates_status', 'Atualizações do Windows aguardando instalação ou reinício', 'Baixa'),
            (dict(updates_service_start='Disabled', updates_pending_count=4, updates_last_install=days(90)),
             'updates_status', 'Serviço Windows Update desativado', 'Alta'),
            # Schema 1.2 coverage controls.
            (dict(firewall_public_inbound='Allow'), 'firewall_inbound_default', 'Firewall aceita conexões de entrada sem regra', 'Alta'),
            (dict(firewall_domain_inbound='NotConfigured'), None, None, None),
            (dict(local_admins_enabled=2), 'accounts_local_admins', 'Mais de uma conta administradora local ativa', 'Média'),
            (dict(local_admins_enabled=0, local_users_enabled=1), None, None, None),
            (dict(antivirus_products=()), 'antivirus_status', 'Nenhum antivírus ativo', 'Alta'),
            (dict(antivirus_products=(('Windows Defender', False, True),)), 'antivirus_status', 'Nenhum antivírus ativo', 'Alta'),
            (dict(antivirus_products=(('Windows Defender', True, False),)), 'antivirus_status',
             'Antivírus com assinaturas desatualizadas', 'Média'),
            (dict(antivirus_products=(('Windows Defender', False, True), ('Fictional AV', True, False))), 'antivirus_status',
             'Antivírus com assinaturas desatualizadas', 'Média'),
            # Defender passive because another up-to-date antivirus is in control: expected, no finding.
            (dict(defender_running_mode='Passive Mode', defender_realtime_enabled=False,
                  antivirus_products=(('Windows Defender', False, True), ('Fictional AV', True, True))), None, None, None),
        ]
        self.assertEqual(self.hardening_findings(self.item), {})
        for overrides, control, title, severity in cases:
            with self.subTest(**{k: str(v) for k, v in overrides.items()}):
                findings = self.hardening_findings(secure_hardening(self.item, **overrides))
                if control is None:
                    self.assertEqual(findings, {})
                    continue
                expected = 'posture.windows_' + ({'bitlocker_system_drive': 'bitlocker_system_drive',
                    'secure_boot_enabled': 'secure_boot_enabled', 'smb1_enabled': 'smb1_enabled'}.get(control, control))
                self.assertEqual(list(findings), [expected])
                finding = findings[expected]
                self.assertEqual((finding.title, finding.severity), (title, severity))
                self.assertEqual(finding.category, 'Postura Windows')
                self.assertTrue(finding.recommendation and finding.justification and finding.risk_justification)

    def test_owner_like_endpoint_is_analyzed_and_alertable(self):
        # BitLocker off, a restart pending and 4 updates waiting (the lab PC on 2026-12-10).
        self.item = secure_hardening(self.item, bitlocker_system_drive=2, reboot_pending=True, updates_pending_count=4)
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.COMPLETED)
        self.assertEqual({f.rule_id: f.severity for f in result.findings}, {
            'posture.windows_bitlocker_system_drive': 'Alta', 'posture.windows_updates_status': 'Baixa'})
        states = {e.evidence_kind: e.state for e in result.evaluations}
        self.assertEqual(len(states), 14)
        self.assertEqual(sum(s == 'finding' for s in states.values()), 2)
        self.assertEqual(self.query().analysis, result)  # stored result passes the integrity checks

    def test_agent_0_2_0_snapshot_is_partial_with_coverage_missing(self):
        # Schema 1.1 has no coverage fields: those 3 controls are missing, never presumed safe.
        from berga_sentinel.agent.models import COVERAGE_FIELDS
        self.item = replace(self.item, schema_version='1.1', agent_version='0.2.0',
                            security=replace(self.item.security, **{name: None for name in COVERAGE_FIELDS}))
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.PARTIAL)
        states = {e.evidence_kind: e.state for e in result.evaluations}
        self.assertEqual({k for k, s in states.items() if s == 'missing'},
                         {'windows.firewall.inbound_default', 'windows.accounts.local_admins', 'windows.antivirus.status'})
        self.assertEqual(result.findings, ())

    def test_failed_hardening_field_is_missing_not_safe(self):
        failed = replace(self.item.security.smb1_enabled, value=None, status=CollectionStatus.COLLECTION_FAILED, error='timeout')
        self.item = secure_hardening(replace(self.item, security=replace(self.item.security, smb1_enabled=failed)),
                                     bitlocker_system_drive=2)
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.PARTIAL)
        self.assertEqual(next(e.state for e in result.evaluations if e.evidence_kind == 'windows.smb1.enabled'), 'missing')
        self.assertEqual([f.rule_id for f in result.findings], ['posture.windows_bitlocker_system_drive'])
        self.assertEqual(self.query().analysis, result)

    def test_results_stored_before_hardening_rules_still_decode(self):
        from berga_sentinel.backend import analysis as module
        self.seed()
        legacy = {kind: module.CONTROL_PATHS[kind] for kind in module.LEGACY_SCOPE}
        with patch.dict(module.CONTROL_PATHS, legacy, clear=True):
            old_analyzer = CentralRiskAnalyzer(self.repository)
            old = old_analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference).analysis
        self.assertEqual(len(old.evaluations), 3)
        self.assertNotEqual(old.analysis_id, self.analyzer.analysis_id)
        view = self.analyzer.get_analysis(self.principal, snapshot_id=self.item.snapshot_id,
                                          analysis_id=old.analysis_id, reference_time=self.reference)
        self.assertEqual(view.analysis, old)
        # A forged scope (dropping a control of the original contract) is still refused.
        with self.repository._connection() as db:
            row = db.execute('SELECT * FROM risk_analyses WHERE analysis_id=?', (old.analysis_id,)).fetchone()
            projection = self.analyzer._projection(db, self.principal, self.item.snapshot_id)
        raw = json.loads(row['result'])
        raw['configuration']['scope'] = raw['configuration']['scope'][1:]
        raw['evaluations'] = raw['evaluations'][1:]
        payload = json.dumps(raw, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
        forged = {**dict(row), 'result': payload, 'result_digest': hashlib.sha256(payload).hexdigest()}
        with self.assertRaises(AnalysisIntegrityError):
            CentralRiskAnalyzer._decode(forged, projection)

    def test_firewall_requires_all_three_complete_profiles(self):
        self.item = replace(self.item, security=replace(self.item.security,
            firewall_profiles=self.item.security.firewall_profiles[:2],
            firewall_status=replace(self.item.security.firewall_status, value=2)))
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.PARTIAL)
        firewall = next(e for e in result.evaluations if 'firewall' in e.rule_id)
        self.assertEqual(firewall.state, 'incomplete')
        self.assertEqual(firewall.evidence, ())

    def test_complete_disabled_firewall_generates_existing_rule(self):
        profiles = list(self.item.security.firewall_profiles)
        profiles[0] = replace(profiles[0], enabled=replace(profiles[0].enabled, value=False))
        self.item = replace(self.item, security=replace(self.item.security, firewall_profiles=tuple(profiles)))
        self.seed()
        result = self.analyze().analysis
        self.assertEqual([f.rule_id for f in result.findings], ['posture.windows_firewall_disabled_profiles'])
        evidence = next(e.evidence[0] for e in result.evaluations if 'firewall' in e.rule_id)
        self.assertIn('contributing_observations', evidence.technical_details)

    def test_stale_snapshot_does_not_generate_current_findings(self):
        self.unsafe()
        self.seed()
        result = self.analyzer.analyze(self.principal, self.item.snapshot_id,
            reference_time=self.reference + timedelta(days=2)).analysis
        self.assertEqual(result.state, AnalysisState.NOT_ANALYZABLE)
        self.assertEqual({e.state for e in result.evaluations}, {'stale'})
        self.assertEqual(result.findings, ())

    def test_historical_completed_result_expires_at_query_time(self):
        self.unsafe()
        self.seed()
        result = self.analyze().analysis
        view = self.analyzer.get_analysis(self.principal, reference_time=self.reference + timedelta(days=2))
        self.assertEqual(view.analysis, result)
        self.assertEqual(view.analysis.state, AnalysisState.COMPLETED)
        self.assertEqual(view.freshness, 'stale')
        self.assertEqual(view.effective_state, AnalysisState.NOT_ANALYZABLE)
        self.assertEqual(len(view.analysis.findings), 2)  # retained historical, explicitly not current

    def test_future_data_is_signaled_and_not_evaluated(self):
        self.seed()
        result = self.analyzer.analyze(self.principal, self.item.snapshot_id,
            reference_time=timestamp(self.item.started_at) - timedelta(hours=1)).analysis
        self.assertEqual(result.state, AnalysisState.NOT_ANALYZABLE)
        self.assertEqual({e.state for e in result.evaluations}, {'future'})
        self.assertEqual(result.findings, ())

    def test_unknown_platform_identity_prevents_posture_conclusions(self):
        self.item = replace(self.item, identity=replace(self.item.identity,
            windows_build=replace(self.item.identity.windows_build, value=None, status=CollectionStatus.UNKNOWN)))
        self.seed()
        result = self.analyze().analysis
        self.assertEqual(result.state, AnalysisState.NOT_ANALYZABLE)
        self.assertEqual({e.state for e in result.evaluations}, {'incompatible'})

    def test_idempotent_restart_preserves_version_reference_and_findings(self):
        self.unsafe()
        self.seed()
        first = self.analyze()
        restarted = CentralRiskAnalyzer(self.repository)
        second = restarted.analyze(self.principal, self.item.snapshot_id,
                                   reference_time=self.reference + timedelta(days=1))
        self.assertFalse(second.created)
        self.assertEqual(first.analysis, second.analysis)
        self.assertEqual(self.count(), 1)

    def test_concurrency_persists_one_analysis(self):
        self.seed()
        def work(_):
            return CentralRiskAnalyzer(self.repository).analyze(self.principal, self.item.snapshot_id,
                                                                reference_time=self.reference)
        with ThreadPoolExecutor(max_workers=4) as pool:
            receipts = list(pool.map(work, range(8)))
        self.assertEqual(sum(r.created for r in receipts), 1)
        self.assertEqual(self.count(), 1)

    def test_cross_client_scope_and_forged_context_are_rejected(self):
        self.seed()
        self.analyze()
        self.assertIsNone(self.analyzer.get_analysis(self.other, snapshot_id=self.item.snapshot_id))
        with self.assertRaises(UnauthorizedAgent):
            self.analyzer.get_analysis(self.other, endpoint_id=self.principal.endpoint_id)
        with self.assertRaises(UnauthorizedAgent):
            self.analyzer.analyze(self.other, self.item.snapshot_id, reference_time=self.reference)
        forged = replace(self.principal, client_id=self.other.client_id)
        with self.assertRaises(UnauthorizedAgent):
            self.analyzer.get_analysis(forged)

    def test_revocation_blocks_existing_result_queries_and_reanalysis(self):
        self.seed()
        self.analyze()
        with self.repository._connection() as db:
            db.execute('UPDATE credentials SET enabled=0 WHERE fingerprint=?', (self.principal.subject,))
        with self.assertRaises(UnauthorizedAgent):
            self.query()
        with self.assertRaises(UnauthorizedAgent):
            self.analyze()

    def test_configuration_versions_coexist_and_can_be_queried(self):
        self.unsafe()
        self.seed()
        first = self.analyze().analysis
        changed = CentralRiskAnalyzer(self.repository, rule_config=RuleConfig(severity_thresholds=(99,98,97,96)))
        second = changed.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference).analysis
        self.assertNotEqual(first.analysis_id, second.analysis_id)
        self.assertEqual(first.rules_version, second.rules_version)
        self.assertNotEqual(first.findings[0].severity, second.findings[0].severity)
        self.assertEqual(changed.get_analysis(self.principal, analysis_id=first.analysis_id,
            reference_time=self.reference).analysis, first)
        self.assertEqual(self.count(), 2)

    def test_rule_definition_version_changes_when_core_definition_changes(self):
        self.unsafe()
        self.seed()
        first = self.analyze().analysis
        old = WINDOWS_RULES['windows.uac.enable_lua']
        with patch.dict(WINDOWS_RULES, {'windows.uac.enable_lua': (old[0], 99, old[2], old[3])}):
            changed = CentralRiskAnalyzer(self.repository)
            second = changed.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference).analysis
        self.assertNotEqual(first.rules_version, second.rules_version)
        self.assertNotEqual(first.analysis_id, second.analysis_id)
        self.assertEqual(self.count(), 2)

    def test_engine_version_and_freshness_policy_have_distinct_identity(self):
        with patch('berga_sentinel.backend.analysis.ENGINE_VERSION', 'fixture-next-engine'):
            changed = CentralRiskAnalyzer(self.repository)
        shorter = CentralRiskAnalyzer(self.repository, policy=AnalysisPolicy(max_age_seconds=60))
        self.assertNotEqual(changed.analysis_id, self.analyzer.analysis_id)
        self.assertNotEqual(shorter.analysis_id, self.analyzer.analysis_id)

    def test_disabled_controls_are_not_reported_as_evaluated(self):
        self.seed()
        analyzer = CentralRiskAnalyzer(self.repository, rule_config=RuleConfig(
            enabled_rule_ids=('posture.windows_uac_enable_lua',)))
        result = analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference).analysis
        self.assertEqual(result.state, AnalysisState.PARTIAL)
        self.assertEqual(sum(e.state == 'disabled' for e in result.evaluations), len(result.evaluations) - 1)

    def test_engine_failure_discards_partial_findings_and_requires_explicit_recovery(self):
        self.unsafe()
        self.seed()
        with patch('berga_sentinel.backend.analysis.classify_risks', side_effect=RuntimeError('PRIVATE FIXTURE ERROR')):
            failed = self.analyze().analysis
        self.assertEqual(failed.state, AnalysisState.FAILED)
        self.assertEqual(failed.findings, ())
        self.assertEqual(failed.error_code, 'analysis_engine_failed')
        self.assertNotIn('PRIVATE', str(asdict(failed)))
        self.assertEqual(self.analyze().analysis, failed)
        recovered = self.analyze(retry_failed=True)
        self.assertFalse(recovered.created)
        self.assertEqual(recovered.analysis.state, AnalysisState.COMPLETED)
        self.assertEqual(recovered.analysis.attempts, 2)
        self.assertEqual(self.count(), 1)

    def test_storage_failure_rolls_back_without_false_completion(self):
        self.seed()
        with self.repository._connection() as db:
            db.execute("""CREATE TRIGGER fixture_analysis_failure BEFORE INSERT ON risk_analyses
                BEGIN SELECT RAISE(ABORT,'FICTITIOUS WRITE FAILURE'); END""")
        with self.assertRaises(StorageUnavailable):
            self.analyze()
        self.assertEqual(self.count(), 0)
        self.assertIsNone(self.query())
        self.assertEqual(self.source()['state'], 'processed')
        with self.repository._connection() as db:
            db.execute('DROP TRIGGER fixture_analysis_failure')
        self.assertTrue(self.analyze().created)

    def test_commit_failure_and_uncertain_commit_recover_without_duplicates(self):
        self.seed()
        connect = sqlite3.connect
        class Failure(sqlite3.Connection):
            committed = False
            def commit(self):
                if self.committed:
                    super().commit()
                raise sqlite3.OperationalError('FICTITIOUS COMMIT FAILURE')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                self.analyze()
        self.assertEqual(self.count(), 0)
        Failure.committed = True
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                self.analyze()
        self.assertEqual(self.count(), 1)
        self.assertFalse(self.analyze().created)

    def test_result_digest_and_partial_payload_corruption_are_rejected(self):
        self.seed()
        self.analyze()
        with self.repository._connection() as db:
            db.execute('UPDATE risk_analyses SET result=?', (b'FICTITIOUS CORRUPTION',))
        with self.assertRaises(AnalysisIntegrityError):
            self.query()
        with self.assertRaises(AnalysisIntegrityError):
            self.analyze()

    def test_binding_tamper_rejected_even_if_payload_digest_recomputed(self):
        self.seed()
        self.analyze()
        with self.repository._connection() as db:
            payload = json.loads(db.execute('SELECT result FROM risk_analyses').fetchone()[0])
            payload['client_id'] = self.other.client_id
            encoded = json.dumps(payload).encode()
            db.execute('UPDATE risk_analyses SET result=?,result_digest=?', (encoded, hashlib.sha256(encoded).hexdigest()))
        with self.assertRaises(AnalysisIntegrityError):
            self.query()

    def test_evidence_identity_and_duplicate_findings_cannot_be_forged(self):
        self.unsafe()
        self.seed()
        self.analyze()
        with self.repository._connection() as db:
            original = json.loads(db.execute('SELECT result FROM risk_analyses').fetchone()[0])
        for change in ('identity', 'duplicate', 'coverage'):
            payload = json.loads(json.dumps(original))
            if change == 'identity':
                payload['evaluations'][0]['evidence'][0]['technical_details']['client_id'] = self.other.client_id
            elif change == 'duplicate':
                payload['findings'].append(payload['findings'][0])
            else:
                payload['evaluations'][0]['observation_paths'] = ['inventory.cpu']
            encoded = json.dumps(payload).encode()
            with self.repository._connection() as db:
                db.execute('UPDATE risk_analyses SET result=?,result_digest=?',
                           (encoded, hashlib.sha256(encoded).hexdigest()))
            with self.subTest(change=change), self.assertRaises(AnalysisIntegrityError):
                self.query()

    def test_new_unanalyzed_snapshot_does_not_fall_back_to_old_analysis(self):
        self.seed()
        first = self.analyze().analysis
        newer = processing_fixtures.snapshot()
        newer = replace(newer, identity=replace(newer.identity,
            agent_id=replace(newer.identity.agent_id, value=self.principal.agent_id)))
        self.seed(newer)
        self.assertIsNone(self.analyzer.get_analysis(self.principal, reference_time=self.reference))
        self.assertEqual(self.query().analysis, first)

    def test_identical_snapshot_uuid_is_isolated_between_clients(self):
        self.seed()
        self.analyze()
        other = replace(self.other_item, snapshot_id=self.item.snapshot_id)
        self.seed(other, self.other)
        receipt = self.analyzer.analyze(self.other, other.snapshot_id,
            reference_time=timestamp(other.completed_at) + timedelta(seconds=1))
        self.assertTrue(receipt.created)
        self.assertEqual(receipt.analysis.client_id, self.other.client_id)
        self.assertEqual(self.count(), 2)

    def test_migration_commit_failure_rolls_back_and_can_retry(self):
        with self.repository._connection() as db:
            db.execute('DROP TABLE risk_analyses')
            db.execute('DROP TABLE risk_analysis_migrations')
        connect = sqlite3.connect
        class Failure(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError('FICTITIOUS MIGRATION COMMIT')
        with patch('sqlite3.connect', side_effect=lambda *a, **k: connect(*a, **k, factory=Failure)):
            with self.assertRaises(StorageUnavailable):
                initialize_analysis(self.repository)
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='risk_analyses'").fetchone())
        initialize_analysis(self.repository)

    def test_corrupt_projection_prevents_analysis_and_query(self):
        self.seed()
        self.analyze()
        with self.repository._connection() as db:
            db.execute("DELETE FROM inventory_observations WHERE field_path='inventory.cpu'")
        from berga_sentinel.backend.processing_models import ProjectionIntegrityError
        with self.assertRaises(ProjectionIntegrityError):
            self.query()
        with self.assertRaises(ProjectionIntegrityError):
            self.analyze()

    def test_explicit_migration_preserves_prior_schema_and_is_required(self):
        self.seed()
        before = self.source()
        initialize_analysis(self.repository)
        self.assertEqual(self.source(), before)
        with self.repository._connection() as db:
            db.execute('DROP TABLE risk_analyses')
            db.execute('DROP TABLE risk_analysis_migrations')
        with self.assertRaises(AnalysisIntegrityError):
            self.analyze()
        with self.repository._connection() as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='risk_analyses'").fetchone())
        initialize_analysis(self.repository)
        self.assertTrue(self.analyze().created)

    def test_invalid_policy_config_and_unprocessed_snapshot_fail_closed(self):
        for value in (-1, float('nan'), True):
            with self.assertRaises(ValueError):
                AnalysisPolicy(max_age_seconds=value)
        with self.assertRaises(ValueError):
            CentralRiskAnalyzer(self.repository, rule_config=RuleConfig(enabled_rule_ids=('fixture.unknown',)))
        self.persist()
        with self.assertRaises(UnauthorizedAgent):
            self.analyze()
        with self.assertRaises(ValueError):
            self.analyzer.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference.replace(tzinfo=None))


if __name__ == '__main__':
    unittest.main()
