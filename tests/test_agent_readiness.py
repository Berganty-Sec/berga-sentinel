"""Offline regression coverage for source attribution and privacy of field validation."""
import copy
import ctypes
from datetime import datetime, timedelta
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from test_agent import FIXTURES, collectors
from berga_sentinel.agent.__main__ import main
from berga_sentinel.agent.collectors.software_diagnostics import COUNTERS, validate_sources
from berga_sentinel.agent.collectors.windows import WindowsCollector, build_command
from berga_sentinel.agent.config import AgentConfig
from berga_sentinel.agent.doctor import doctor
from berga_sentinel.agent.local_storage import load_or_create_identity
from berga_sentinel.agent.models import AgentSnapshot, CollectionStatus as Status
from berga_sentinel.agent.models import timestamp
from berga_sentinel.agent.privileges import token_elevation_type
from berga_sentinel.agent.runtime import collect_snapshot


def summary(view, selected=1, missing=0):
    result = {key: 0 for key in COUNTERS}
    result.update(source_id='hklm_uninstall_64' if view == 'Registry64' else 'hklm_uninstall_32',
                  registry_view=view, status='ok', error=None, limit_reached=False,
                  keys_seen=selected, selected_entries=selected, version_present=selected - missing,
                  version_missing=missing)
    return result


def envelope():
    return {'items': [{'name': 'Private App A', 'version': None, 'registry_view': 'Registry64'},
                      {'name': 'Private App B', 'version': 'secret-version', 'registry_view': 'Registry32'}],
            'sources': [summary('Registry64', missing=1), summary('Registry32')]}


class SoftwareReadinessTests(unittest.TestCase):
    def test_partial_is_attributed_to_missing_version_in_one_collected_source(self):
        data = envelope()
        units = collectors(lambda name, config: data if name == 'software' else FIXTURES[name])
        report = doctor(collectors=units, privilege_probe=lambda: 'standard_user', token_probe=lambda: 'default')
        info = report['collectors']['software']
        self.assertEqual(info['status'], 'partial')
        self.assertEqual(info['field_status_by_property']['name']['ok'], 2)
        self.assertEqual(info['field_status_by_property']['version']['not_available'], 1)
        self.assertEqual(info['sources'][0]['version_missing'], 1)
        self.assertEqual(info['sources'][1]['status'], 'ok')
        text = json.dumps(report)
        for value in ('Private App A', 'Private App B', 'secret-version'):
            self.assertNotIn(value, text)

    def test_explicit_view_provenance_and_identical_products_in_different_views(self):
        data = envelope()
        for item in data['items']:
            item.update(name='Same product', version='1.0')
        data['sources'][0] = summary('Registry64')
        snapshot = collect_snapshot(str(uuid4()), collectors=collectors(lambda n, c: data if n == 'software' else FIXTURES[n]))
        self.assertEqual(snapshot.software_status.value, 2)
        self.assertTrue(snapshot.software[0].name.source.endswith('/Registry64'))
        self.assertTrue(snapshot.software[1].name.source.endswith('/Registry32'))
        self.assertEqual(AgentSnapshot.from_json(snapshot.to_json()), snapshot)

    def test_unreadable_source_is_not_declared_complete_and_other_collectors_continue(self):
        data = envelope()
        data['sources'][0].update(status='collection_failed', error='permission_denied')
        units = collectors(lambda n, c: data if n == 'software' else FIXTURES[n])
        result = collect_snapshot(str(uuid4()), collectors=units)
        self.assertEqual(result.software_status.status, Status.COLLECTION_FAILED)
        self.assertEqual(result.software_status.error, 'permission_denied')
        self.assertEqual(result.software, ())
        self.assertEqual(result.inventory.cpu.status, Status.OK)
        self.assertEqual(units['software'].source_diagnostics[1]['status'], 'ok')

    def test_32bit_os_and_absent_root_are_explicit(self):
        data = envelope()
        data['items'] = []
        data['sources'] = [summary('Registry64', selected=0), summary('Registry32', selected=0)]
        data['sources'][0]['status'] = 'not_applicable'
        data['sources'][1]['status'] = 'not_available'
        unit = WindowsCollector('software', lambda n, c: data, lambda: 'Windows')
        self.assertEqual(unit.collect(AgentConfig())['status'].value, 0)
        self.assertEqual([s['status'] for s in unit.source_diagnostics], ['not_applicable', 'not_available'])

    def test_invalid_diagnostics_are_rejected_and_never_leak_strings(self):
        changes = [lambda s: s[0].update(error='secret-path'),
                   lambda s: s[0].update(extra='secret-path'),
                   lambda s: s[0].update(selected_entries=True),
                   lambda s: s[0].update(selected_entries=5000),
                   lambda s: s[0].update(version_missing=0),
                   lambda s: s[1].update(source_id='hklm_uninstall_64'),
                   lambda s: s[0].update(unreadable_entries=1)]
        for change in changes:
            data = envelope()
            change(data['sources'])
            unit = WindowsCollector('software', lambda n, c: data, lambda: 'Windows')
            result = unit.collect(AgentConfig())
            self.assertEqual(result['status'].status, Status.COLLECTION_FAILED)
            self.assertIsNone(unit.source_diagnostics)

    def test_view_counts_and_row_view_are_not_guessed(self):
        for change in (lambda d: d['items'].pop(),
                       lambda d: d['items'][0].update(registry_view='Unknown'),
                       lambda d: d['items'][0].update(registry_view='Registry32'),
                       lambda d: d['items'][0].update(secret='private')):
            data = envelope()
            change(data)
            result = WindowsCollector('software', lambda n, c: data, lambda: 'Windows').collect(AgentConfig())
            self.assertEqual(result['status'].status, Status.COLLECTION_FAILED)

    def test_query_is_read_only_explicit_views_and_no_formatted_localized_output(self):
        script = build_command('software', AgentConfig())[-1]
        self.assertIn('OpenBaseKey', script)
        self.assertIn('Registry64', script)
        self.assertIn('Registry32', script)
        self.assertIn("OpenSubKey('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',$false)", script)
        for forbidden in ('WOW6432Node', 'HKCU', 'Format-Table', 'SetValue', 'CreateSubKey', 'Win32_Product'):
            self.assertNotIn(forbidden, script)

    def test_update_date_is_utc_invariant_not_converted_from_local_zone(self):
        script = build_command('updates_last', AgentConfig())[-1]
        self.assertIn('SpecifyKind($d,[DateTimeKind]::Utc)', script)
        self.assertIn('InvariantCulture', script)
        self.assertNotIn('$d.ToUniversalTime()', script)

    def test_firewall_uses_effective_policy_store_instead_of_persistent_defaults(self):
        script = build_command('firewall', AgentConfig())[-1]
        self.assertIn('Get-NetFirewallProfile -PolicyStore ActiveStore', script)

    def test_utc_z_is_accepted_by_python_310_compatible_parser(self):
        native_parser = datetime.fromisoformat
        def python310_parser(value):
            if value.endswith('Z'):
                raise ValueError('Python 3.10 rejects direct Z suffix')
            return native_parser(value)
        with patch('berga_sentinel.agent.models.datetime') as clock:
            clock.fromisoformat.side_effect = python310_parser
            result = timestamp('2026-10-06T12:00:00Z')
        self.assertEqual(result.utcoffset(), timedelta(0))


class ManualDiagnosticTests(unittest.TestCase):
    def test_doctor_export_only_sanitized_artifact_without_identity(self):
        report = doctor(collectors=collectors(), privilege_probe=lambda: 'standard_user', token_probe=lambda: 'default')
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'doctor.json'
            with patch('berga_sentinel.agent.doctor.doctor', return_value=report), \
                 patch('berga_sentinel.agent.__main__.load_or_create_identity') as identity, \
                 patch('sys.stdout', new=io.StringIO()):
                self.assertEqual(main(['doctor', '--output', str(output)]), 0)
                self.assertEqual(json.loads(output.read_text(encoding='utf-8')), report)
                self.assertEqual(list(Path(directory).iterdir()), [output])
                with patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
                    main(['doctor', '--output', str(output)])
                identity.assert_not_called()

    def test_doctor_export_denied_path_error_is_sanitized(self):
        with patch('berga_sentinel.agent.doctor.doctor', return_value={'status': 'completed', 'collectors': {}}), \
             patch('berga_sentinel.agent.__main__.publish_exclusive', side_effect=PermissionError('personal secret path')), \
             patch('sys.stderr', new=io.StringIO()) as errors, self.assertRaises(SystemExit):
            main(['doctor', '--output', 'ignored.json'])
        self.assertNotIn('personal secret path', errors.getvalue())

    def test_token_probe_does_not_read_account_data_and_closes_handle(self):
        for value, expected in ((1, 'default'), (2, 'full'), (3, 'limited'), (999, 'unknown')):
            kernel, advapi = Mock(), Mock()
            def open_token(process, rights, pointer):
                pointer._obj.value = 123
                return True
            def token_info(handle, info_class, pointer, size, length):
                self.assertEqual(info_class, 18)
                pointer._obj.value = value
                return True
            advapi.OpenProcessToken.side_effect = open_token
            advapi.GetTokenInformation.side_effect = token_info
            with patch('berga_sentinel.agent.privileges.platform.system', return_value='Windows'), \
                 patch('berga_sentinel.agent.privileges.ctypes.WinDLL', side_effect=[kernel, advapi], create=True):
                self.assertEqual(token_elevation_type(), expected)
            kernel.CloseHandle.assert_called_once()

    def test_token_probe_failure_is_unknown_and_nonwindows_inapplicable(self):
        with patch('berga_sentinel.agent.privileges.platform.system', return_value='Linux'):
            self.assertEqual(token_elevation_type(), 'not_applicable')
        with patch('berga_sentinel.agent.privileges.platform.system', return_value='Windows'), \
             patch('berga_sentinel.agent.privileges.ctypes.WinDLL', side_effect=OSError('private'), create=True):
            self.assertEqual(token_elevation_type(), 'unknown')

    def test_identity_persists_across_new_invocations_and_changes_only_if_file_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'identity.txt'
            original = load_or_create_identity(path)
            # Simulate new runtime/updated package using the same external state file.
            self.assertEqual(load_or_create_identity(path), original)
            clone = Path(directory) / 'cloned-identity.txt'
            clone.write_bytes(path.read_bytes())
            self.assertEqual(load_or_create_identity(clone), original)  # Explicitly expose clone risk.
            path.unlink()
            self.assertNotEqual(load_or_create_identity(path), original)

    def test_localized_descriptive_os_text_is_not_used_for_decisions(self):
        fixtures = copy.deepcopy(FIXTURES)
        fixtures['identity'].update(windows_edition='Édition Professionnelle', architecture='architecture fictive')
        result = collect_snapshot(str(uuid4()), collectors=collectors(lambda n, c: fixtures[n]))
        self.assertEqual(result.identity.architecture.status, Status.OK)
        self.assertEqual(result.security.uac_enabled.value, True)


if __name__ == '__main__':
    unittest.main()
