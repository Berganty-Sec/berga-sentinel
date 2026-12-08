"""Regression tests for review, doctor and the explicit Core import boundary."""
import copy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from test_agent import FIXTURES, collectors, snapshot
from berga_sentinel.agent.__main__ import main
from berga_sentinel.agent.collectors.windows import build_command, WindowsCollector
from berga_sentinel.agent.config import AgentConfig
from berga_sentinel.agent.doctor import doctor, privileges
from berga_sentinel.agent.local_storage import load_or_create_identity, publish_exclusive
from berga_sentinel.agent.models import AgentSnapshot, CollectionStatus as Status, MAX_SERVICES
from berga_sentinel.agent.runtime import collect_snapshot
from berga_sentinel.agent.validation import SnapshotValidationPolicy, validate_for_import
from berga_sentinel.agent_evidence import EndpointBinding, associate_endpoint, agent_snapshot_to_evidence, import_agent_snapshot
from berga_sentinel.history import AuditHistory, audit_from_dict
from berga_sentinel.models import AuditResult, Device
from berga_sentinel.reporting import write_html, write_audit_json
from berga_sentinel.risk import classify_risks
from berga_sentinel.rules import evaluate_rules


def full_snapshot():
    fixtures = copy.deepcopy(FIXTURES)
    fixtures['firewall'].append({'name': 'Domain', 'enabled': True})
    return snapshot(lambda n, c: fixtures[n])


def content_with(change):
    raw = json.loads(snapshot().to_json())
    change(raw)
    return json.dumps(raw).encode()


def shifted_snapshot(delta):
    raw = json.loads(snapshot().to_json())
    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {'started_at', 'completed_at', 'observed_at'}:
                    value[key] = (datetime.fromisoformat(item) + delta).isoformat()
                else:
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    walk(raw)
    return json.dumps(raw).encode()


class ReviewValidationTests(unittest.TestCase):
    def test_fresh_snapshot_validated_and_incompatible_rejected(self):
        item = snapshot()
        self.assertEqual(validate_for_import(item.to_json()), item)
        with self.assertRaises(ValueError):
            validate_for_import(content_with(lambda p: p.update(schema_version='2.0')))

    def test_old_and_future_snapshots_rejected(self):
        for delta in (-timedelta(days=2), timedelta(days=1)):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                validate_for_import(shifted_snapshot(delta))
        old = shifted_snapshot(-timedelta(days=2))
        self.assertIsInstance(AgentSnapshot.from_json(old), AgentSnapshot)  # Archive decoding remains possible.
        self.assertIsInstance(validate_for_import(old, SnapshotValidationPolicy(max_age_seconds=3 * 86400)), AgentSnapshot)

    def test_invalid_field_timestamps_and_ids_rejected(self):
        changes = [lambda p: p['identity']['hostname'].update(observed_at='2000-01-01T00:00:00+00:00'),
                   lambda p: p['identity']['hostname'].update(observed_at='2026-01-01T00:00:00'),
                   lambda p: p['identity']['agent_id'].update(value=str(uuid4()).upper()),
                   lambda p: p['identity']['agent_id'].update(value='00000000-0000-0000-0000-000000000000'),
                   lambda p: p['identity']['hostname'].update(status='corrupted'),
                   lambda p: p['identity']['hostname'].update(value=''),
                   lambda p: p['identity']['hostname'].update(value='secret\nline'),
                   lambda p: p['identity']['hostname'].update(value='x' * 2049),
                   lambda p: p['identity']['hostname'].update(value='\ud800')]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_for_import(content_with(change))

    def test_duplicate_items_rejected_in_every_list(self):
        for parent, name, count in ((None, 'software', 'software_status'), (None, 'services', 'services_status'),
                                    ('inventory', 'disks', 'disks_status'), ('inventory', 'interfaces', 'interfaces_status'),
                                    ('security', 'firewall_profiles', 'firewall_status'), ('security', 'active_profiles', 'active_profiles_status')):
            def duplicate(p):
                section = p[parent] if parent else p
                section[name].append(copy.deepcopy(section[name][0]))
                section[count]['value'] += 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_for_import(content_with(duplicate))

    def test_large_lists_and_inconsistent_disks_rejected(self):
        def software(p):
            p['software'] *= 4097
            p['software_status']['value'] = len(p['software'])
        def services(p):
            p['services'] *= MAX_SERVICES + 1
            p['services_status']['value'] = len(p['services'])
        for change in (software, services, lambda p: p['inventory']['disks'][0]['free_bytes'].update(value=101),
                       lambda p: p['services'][0]['state'].update(value='bad'),
                       lambda p: p['services'][0]['startup_type'].update(value='bad'),
                       lambda p: p['security']['firewall_profiles'][0]['name'].update(value='bad')):
            with self.assertRaises(ValueError):
                validate_for_import(content_with(change))

    def test_invalid_json_keys_constants_and_limits_rejected(self):
        for data in (b'{"a":1,"a":2}', b'NaN', b'Infinity', b'[]', b'null', b'\xff'):
            with self.assertRaises(ValueError):
                validate_for_import(data)
        for size in (True, 0, -1, float('nan')):
            with self.assertRaises(ValueError):
                AgentSnapshot.from_json(b'{}', size)
        with self.assertRaises(ValueError):
            SnapshotValidationPolicy(max_age_seconds=float('inf'))


class ReviewCollectorAndStorageTests(unittest.TestCase):
    def test_null_firewall_is_unavailable_and_command_does_not_coerce_null(self):
        data = collectors(lambda n, c: [{'name': 'Public', 'enabled': None}])['firewall'].collect(AgentConfig())
        self.assertEqual(data['items'][0].enabled.status, Status.NOT_AVAILABLE)
        script = build_command('firewall', AgentConfig())[-1]
        self.assertIn('$null -eq $_.Enabled', script)
        self.assertNotIn('enabled=[bool]', script)

    def test_empty_text_is_unavailable_unicode_preserved_and_disk_error_isolated(self):
        data = collectors(lambda n, c: [{'name': 'Aplicação Á', 'version': ''}])['software'].collect(AgentConfig())
        self.assertEqual(data['items'][0].name.value, 'Aplicação Á')
        self.assertEqual(data['items'][0].version.status, Status.NOT_AVAILABLE)
        result = snapshot(lambda n, c: [{'name': 'C:', 'total_bytes': 100, 'free_bytes': 110, 'used_bytes': 0}]
                          if n == 'disks' else FIXTURES[n])
        self.assertEqual(result.inventory.disks[0].total_bytes.status, Status.COLLECTION_FAILED)
        self.assertEqual(result.inventory.cpu.status, Status.OK)

    def test_duplicate_registry_rows_and_active_categories_coalesced_locally(self):
        result = snapshot(lambda n, c: FIXTURES[n] * 2 if n in {'software', 'active_profiles'} else FIXTURES[n])
        self.assertEqual(result.software_status.value, 1)
        self.assertEqual(result.security.active_profiles_status.value, 1)

    def test_malformed_collector_result_is_isolated(self):
        units = collectors()
        units['defender'].collect = Mock(return_value={})
        result = collect_snapshot(str(uuid4()), collectors=units)
        self.assertEqual(result.security.defender_enabled.error, 'collector_failed')
        self.assertEqual(result.security.firewall_status.status, Status.OK)

    def test_conflicting_local_list_rows_fail_only_that_collector(self):
        result = snapshot(lambda n, c: [{'name': 'Public', 'enabled': True}, {'name': 'Public', 'enabled': False}]
                          if n == 'firewall' else FIXTURES[n])
        self.assertEqual(result.security.firewall_status.status, Status.COLLECTION_FAILED)
        self.assertEqual(result.security.defender_enabled.status, Status.OK)

    def test_logs_contain_only_collector_and_status(self):
        with self.assertLogs('berga_sentinel.agent', level='INFO') as records:
            WindowsCollector('defender', Mock(side_effect=PermissionError('secret-token-personal-path')),
                             lambda: 'Windows').collect(AgentConfig())
        self.assertTrue(any('collector=defender status=collection_failed' in line for line in records.output))
        self.assertNotIn('secret-token-personal-path', '\n'.join(records.output))

    def test_aggregate_limit_drops_whole_optional_list_with_explicit_status(self):
        fixtures = copy.deepcopy(FIXTURES)
        fixtures['software'] = [{'name': f'App-{i}', 'version': 'x' * 1500} for i in range(20)]
        config = AgentConfig(max_snapshot_bytes=20000)
        result = collect_snapshot(str(uuid4()), config, collectors(lambda n, c: fixtures[n]))
        self.assertEqual(result.software_status.status, Status.COLLECTION_FAILED)
        self.assertEqual(result.software_status.error, 'snapshot_limit')
        self.assertEqual(result.software, ())
        self.assertLessEqual(len(result.to_json()), config.max_snapshot_bytes)
        self.assertEqual(result.security.defender_enabled.status, Status.OK)

    def test_identity_concurrent_creation_reuses_one_id(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'identity'
            with ThreadPoolExecutor(max_workers=8) as pool:
                ids = list(pool.map(lambda _: load_or_create_identity(path), range(16)))
            self.assertEqual(len(set(ids)), 1)
            self.assertEqual(len(path.read_bytes()), 36)
            self.assertEqual(list(Path(directory).iterdir()), [path])

    def test_identity_read_retries_windows_sharing_violation_during_publication(self):
        # On Windows a concurrent rename can briefly hold the new identity open.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'identity'
            expected = load_or_create_identity(path)
            original_open, failures = Path.open, iter([PermissionError(13, 'sharing'), None])

            def contended_open(target, *args, **kwargs):
                error = next(failures, None)
                if error is not None:
                    raise error
                return original_open(target, *args, **kwargs)

            with patch('berga_sentinel.agent.local_storage._SHARING_VIOLATIONS', True), \
                 patch('berga_sentinel.agent.local_storage.time.sleep') as sleep, \
                 patch.object(Path, 'open', contended_open):
                self.assertEqual(load_or_create_identity(path), expected)
            sleep.assert_called_once()

    def test_identity_read_does_not_retry_persistent_or_posix_permission_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'identity'
            load_or_create_identity(path)
            for windows, attempts in ((True, 20), (False, 1)):
                denied = Mock(side_effect=PermissionError(13, 'denied'))
                with patch('berga_sentinel.agent.local_storage._SHARING_VIOLATIONS', windows), \
                     patch('berga_sentinel.agent.local_storage.time.sleep'), \
                     patch.object(Path, 'open', denied), self.assertRaises(PermissionError):
                    load_or_create_identity(path)
                self.assertEqual(denied.call_count, attempts)

    def test_publication_failure_leaves_no_partial_target(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'identity'
            with patch('berga_sentinel.agent.local_storage.os.fsync', side_effect=OSError('secret')):
                with self.assertRaises(OSError):
                    publish_exclusive(path, b'content')
            self.assertEqual(list(Path(directory).iterdir()), [])
            publish_exclusive(path, b'original')
            with self.assertRaises(FileExistsError):
                publish_exclusive(path, b'new')
            self.assertEqual(path.read_bytes(), b'original')

    def test_corrupted_identity_never_silently_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'identity'
            for data in (b'', b'bad', str(uuid4()).encode() + b'\n', b'\xff' * 36):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    load_or_create_identity(path)
                self.assertEqual(path.read_bytes(), data)


class DoctorTests(unittest.TestCase):
    def test_doctor_has_timings_versions_size_and_no_inventory_values(self):
        report = doctor(collectors=collectors(), privilege_probe=lambda: 'standard_user', token_probe=lambda: 'default')
        self.assertEqual(report['status'], 'completed')
        self.assertEqual(report['windows_build'], '99999')
        self.assertEqual(report['privileges'], 'standard_user')
        self.assertGreater(report['snapshot_bytes'], 0)
        self.assertGreaterEqual(report['duration_seconds'], 0)
        for entry in report['collectors'].values():
            self.assertEqual(entry['status'], 'ok')
            self.assertGreaterEqual(entry['duration_seconds'], 0)
        text = json.dumps(report)
        for private in ('TEST-PC', 'Test App', 'Test CPU', 'Test NIC'):
            self.assertNotIn(private, text)

    def test_doctor_partial_unavailable_failure_and_non_windows(self):
        def runner(name, config):
            if name == 'defender':
                return {'defender_enabled': True}
            if name == 'uac':
                raise PermissionError('private-path-and-secret')
            if name == 'updates_last':
                raise FileNotFoundError('private-path-and-secret')
            return FIXTURES[name]
        units = collectors(runner)
        units['cpu'] = WindowsCollector('cpu', Mock(), lambda: 'Linux')
        report = doctor(collectors=units, privilege_probe=lambda: 'unknown', token_probe=lambda: 'unknown')
        self.assertEqual(report['collectors']['defender']['status'], 'partial')
        self.assertEqual(report['collectors']['uac']['errors'], ['permission_denied'])
        self.assertEqual(report['collectors']['updates_last']['status'], 'not_available')
        self.assertEqual(report['collectors']['cpu']['status'], 'not_applicable')
        self.assertNotIn('private-path-and-secret', json.dumps(report))

    def test_cli_doctor_creates_no_identity_or_output(self):
        report = doctor(collectors=collectors(), privilege_probe=lambda: 'standard_user', token_probe=lambda: 'default')
        with patch('berga_sentinel.agent.doctor.doctor', return_value=report), \
             patch('berga_sentinel.agent.__main__.load_or_create_identity') as identity, \
             patch('sys.stdout', new=io.StringIO()) as output:
            self.assertEqual(main(['doctor']), 0)
            self.assertEqual(json.loads(output.getvalue()), report)
        identity.assert_not_called()

    def test_privilege_probe_non_windows(self):
        with patch('berga_sentinel.agent.doctor.platform.system', return_value='Linux'):
            self.assertEqual(privileges(), 'not_applicable')


class CoreAdapterTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = full_snapshot()
        self.binding = EndpointBinding.create(self.snapshot.identity.agent_id.value)
        self.result = AuditResult('198.51.100.0/24', devices=[Device('198.51.100.25', hostname='PC-A')])
        self.device = self.result.devices[0]

    def test_evidence_provenance_and_existing_rules_risk_reports_history(self):
        evidence = import_agent_snapshot(self.result, self.device, self.snapshot.to_json(), self.binding, verified_local_source=True)
        firewall = next(e for e in evidence if e.kind == 'windows.firewall.disabled_profiles')
        self.assertEqual(firewall.value, '1')
        for item in evidence:
            self.assertEqual(item.technical_details['agent_id'], self.binding.agent_id)
            self.assertEqual(item.technical_details['endpoint'], self.binding.endpoint_id)
            self.assertEqual(item.technical_details['schema_version'], '1.0')
            self.assertTrue(item.technical_details['original_field'])
            self.assertTrue(item.technical_details['collector'])
            self.assertEqual(item.host_ip, self.device.ip)
        original = next(e for e in evidence if e.technical_details['original_field'] == 'security.defender_enabled')
        self.assertEqual(original.observed_at, self.snapshot.security.defender_enabled.observed_at)
        evaluate_rules(self.result)
        classify_risks(self.result)
        self.assertEqual(len(self.device.findings), 1)  # Only observed disabled Public firewall.
        self.assertGreater(self.device.findings[0].risk_score, 0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            write_html(self.result, path / 'report.html', 'developer')
            write_audit_json(self.result, path / 'audit.json')
            history = AuditHistory(path / 'history')
            history.save(self.result)
            restored = history.load(self.result.audit_id)
            self.assertEqual(restored.devices[0].endpoint_id, self.binding.endpoint_id)
            self.assertEqual(restored.devices[0].evidence[0].technical_details, evidence[0].technical_details)

    def test_all_failure_statuses_do_not_create_findings(self):
        for status in (Status.COLLECTION_FAILED, Status.NOT_AVAILABLE, Status.NOT_APPLICABLE, Status.UNKNOWN):
            data = json.loads(self.snapshot.to_json())
            for field in ('defender_enabled', 'uac_enabled'):
                data['security'][field].update(value=None, status=status.value,
                    error='timeout' if status == Status.COLLECTION_FAILED else None)
            for profile in data['security']['firewall_profiles']:
                profile['enabled'].update(value=None, status=status.value,
                    error='timeout' if status == Status.COLLECTION_FAILED else None)
            result = AuditResult('198.51.100.0/24', devices=[Device('198.51.100.25')])
            evidence = import_agent_snapshot(result, result.devices[0], json.dumps(data).encode(), self.binding, verified_local_source=True)
            self.assertTrue(any(e.kind == 'agent.collection_status' for e in evidence))
            self.assertFalse(any(e.kind.startswith('windows.') for e in evidence))
            evaluate_rules(result)
            self.assertEqual(result.devices[0].findings, [])

    def test_unverified_data_never_feeds_security_rules(self):
        import_agent_snapshot(self.result, self.device, self.snapshot.to_json(), self.binding)
        evaluate_rules(self.result)
        self.assertEqual(self.device.findings, [])
        self.assertTrue(all(e.confidence == 0.5 for e in self.device.evidence))

    def test_partial_firewall_profiles_not_summarized(self):
        partial = snapshot()
        binding = EndpointBinding.create(partial.identity.agent_id.value)
        evidence = agent_snapshot_to_evidence(partial.to_json(), binding, verified_local_source=True)
        self.assertFalse(any(e.kind == 'windows.firewall.disabled_profiles' for e in evidence))

    def test_wrong_agent_invalid_data_old_snapshot_and_reimport_rejected_atomically(self):
        for content, binding in ((self.snapshot.to_json(), EndpointBinding.create(str(uuid4()))),
                                 (b'{}', self.binding), (shifted_snapshot(-timedelta(days=2)), self.binding)):
            with self.assertRaises(ValueError):
                import_agent_snapshot(self.result, self.device, content, binding)
            self.assertEqual(self.device.evidence, [])
            self.assertEqual(self.device.endpoint_id, '')
        import_agent_snapshot(self.result, self.device, self.snapshot.to_json(), self.binding)
        count = len(self.device.evidence)
        with self.assertRaises(ValueError):
            import_agent_snapshot(self.result, self.device, self.snapshot.to_json(), self.binding)
        self.assertEqual(len(self.device.evidence), count)

    def test_binding_survives_changed_ip_and_hostname_and_history_roundtrip(self):
        associate_endpoint(self.result, self.device, self.binding)
        old = audit_from_dict(self.result.to_dict()).devices[0]
        next_result = AuditResult('198.51.100.0/24', devices=[Device('198.51.100.26', hostname='PC-RENAMED')])
        associate_endpoint(next_result, next_result.devices[0], EndpointBinding(old.agent_id, old.endpoint_id))
        self.assertEqual(next_result.devices[0].endpoint_id, self.device.endpoint_id)
        self.assertNotEqual(next_result.devices[0].ip, self.device.ip)
        self.assertNotEqual(next_result.devices[0].hostname, self.device.hostname)

    def test_similar_endpoints_never_automatically_merged_or_duplicated(self):
        other = Device('198.51.100.26', hostname='PC-A')
        self.result.devices.append(other)
        associate_endpoint(self.result, self.device, self.binding)
        self.assertEqual(other.endpoint_id, '')
        with self.assertRaises(ValueError):
            associate_endpoint(self.result, other, self.binding)
        separate = EndpointBinding.create(str(uuid4()))
        associate_endpoint(self.result, other, separate)
        self.assertNotEqual(other.endpoint_id, self.device.endpoint_id)
        self.assertEqual(len(self.result.devices), 2)
        with self.assertRaises(ValueError):
            associate_endpoint(self.result, Device(self.device.ip), self.binding)

    def test_conflicting_binding_cannot_replace_approved_identity(self):
        associate_endpoint(self.result, self.device, self.binding)
        with self.assertRaises(ValueError):
            associate_endpoint(self.result, self.device, EndpointBinding.create(str(uuid4())))
        self.assertEqual(self.device.agent_id, self.binding.agent_id)


if __name__ == '__main__':
    unittest.main()
