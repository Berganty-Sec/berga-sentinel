"""Offline Agent contract, collection, isolation and transport tests."""
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from berga_sentinel.agent.__main__ import main
from berga_sentinel.agent.collectors.queries import QUERIES
from berga_sentinel.agent.collectors.windows import CollectionError, WindowsCollector, build_command, run_query
from berga_sentinel.agent.config import AgentConfig
from berga_sentinel.agent.models import AgentSnapshot, CollectedField, CollectionStatus as Status, now
from berga_sentinel.agent.runtime import collect_snapshot
from berga_sentinel.agent.transport import LocalFileTransport


# Entirely fictitious fixtures, never derived from endpoint collection.
FIXTURES = {
    'identity': dict(hostname='TEST-PC', windows_edition='Fictional Windows Test Edition', windows_version='99.0',
                     windows_build='99999', architecture='fixture-architecture', uptime_seconds=100),
    'cpu': {'cpu': 'Test CPU'}, 'ram': {'ram_total_bytes': 8 * 1024**3},
    'disks': [dict(name='C:', total_bytes=100, free_bytes=40, used_bytes=60)],
    'interfaces': [dict(name='Ethernet', description='Test NIC', enabled=True)],
    'firewall': [dict(name='Public', enabled=False), dict(name='Private', enabled=True)],
    'active_profiles': ['Public'],
    'defender': dict(defender_enabled=True, defender_realtime_enabled=False, defender_signature_version='1.2',
                     defender_signature_updated='2001-01-01T00:00:00+00:00', defender_tamper_protected=True,
                     defender_running_mode='Normal'),
    'bitlocker': dict(bitlocker_system_drive=2), 'secure_boot': dict(secure_boot_enabled=True),
    'remote_desktop': dict(remote_desktop_enabled=True, remote_desktop_nla=True),
    'reboot_pending': dict(reboot_pending=False), 'guest_account': dict(guest_account_enabled=False, admin_account_enabled=False),
    'smb1': dict(smb1_enabled=False),
    'firewall_inbound': dict(firewall_domain_inbound='Block', firewall_private_inbound='NotConfigured',
                             firewall_public_inbound='Allow'),
    'local_accounts': dict(local_users_enabled=3, local_admins_enabled=1),
    'antivirus': [dict(name='Fictional AV', enabled=True, up_to_date=False),
                  dict(name='Windows Defender', enabled=False, up_to_date=True)],
    'updates_pending': dict(updates_pending_count=2, updates_last_search='2001-01-02T00:00:00+00:00',
                            updates_paused_until='2001-01-03T00:00:00+00:00'),
    'uac': dict(uac_enabled=True, uac_admin_prompt=5, uac_secure_desktop=True),
    'updates_service': dict(updates_service_state='Running', updates_service_start='Manual'),
    'updates_last': dict(updates_last_install='2001-01-01T00:00:00+00:00'),
    'software': [dict(name='Test App', version='1.0')],
    'services': [dict(name='WinDefend', state='Running', startup_type='Auto')],
}


def collectors(runner=None):
    runner = runner or (lambda name, config: copy.deepcopy(FIXTURES[name]))
    return {name: WindowsCollector(name, runner, lambda: 'Windows') for name in QUERIES}


def snapshot(runner=None):
    return collect_snapshot(str(uuid4()), collectors=collectors(runner))


class CollectorTests(unittest.TestCase):
    def test_all_collectors_success_and_provenance(self):
        result = snapshot()
        self.assertEqual(result.identity.hostname.value, 'TEST-PC')
        self.assertEqual(result.inventory.ram_total_bytes.value, 8 * 1024**3)
        self.assertEqual(result.inventory.disks[0].used_bytes.value, 60)
        self.assertEqual(result.security.firewall_profiles[0].enabled.value, False)
        self.assertEqual(result.security.active_profiles[0].value, 'Public')
        self.assertEqual(result.security.defender_realtime_enabled.value, False)
        self.assertEqual(result.security.uac_enabled.value, True)
        self.assertEqual(result.security.updates_service_state.value, 'Running')
        self.assertEqual(result.software[0].version.value, '1.0')
        self.assertEqual(result.services[0].startup_type.value, 'Auto')
        for name, collector in collectors().items():
            with self.subTest(name=name):
                data = collector.collect(AgentConfig())
                for item in (data['status'],) if 'items' in data else data.values():
                    self.assertEqual(item.status, Status.OK)
                    self.assertTrue(item.observed_at)
                    self.assertEqual(item.source, QUERIES[name].source)

    def test_missing_field_is_unavailable_without_discarding_other_fields(self):
        data = collectors(lambda n, c: {'defender_enabled': True})['defender'].collect(AgentConfig())
        self.assertEqual(data['defender_enabled'].status, Status.OK)
        self.assertEqual(data['defender_realtime_enabled'].status, Status.NOT_AVAILABLE)

    def test_wrong_scalar_is_failed_not_false_and_other_fields_survive(self):
        data = collectors(lambda n, c: {**FIXTURES['defender'], 'defender_enabled': 'false'})['defender'].collect(AgentConfig())
        self.assertEqual(data['defender_enabled'].status, Status.COLLECTION_FAILED)
        self.assertIsNone(data['defender_enabled'].value)
        self.assertEqual(data['defender_realtime_enabled'].status, Status.OK)

    def test_missing_software_version_has_per_field_status(self):
        data = collectors(lambda n, c: [{'name': 'App'}])['software'].collect(AgentConfig())
        self.assertEqual(data['items'][0].version.status, Status.NOT_AVAILABLE)

    def test_invalid_update_timestamp_is_isolated(self):
        result = snapshot(lambda n, c: {'updates_last_install': 'invalid'} if n == 'updates_last' else FIXTURES[n])
        self.assertEqual(result.security.updates_last_install.status, Status.COLLECTION_FAILED)
        self.assertEqual(result.security.updates_service_state.status, Status.OK)

    def test_empty_list_is_success(self):
        data = collectors(lambda n, c: [])['software'].collect(AgentConfig())
        self.assertEqual(data['status'].value, 0)
        self.assertEqual(data['status'].status, Status.OK)

    def test_bad_list_field_preserves_other_fields_and_rows(self):
        data = collectors(lambda n, c: [{'name': 'App', 'version': 42}])['software'].collect(AgentConfig())
        self.assertEqual(data['items'][0].name.status, Status.OK)
        self.assertEqual(data['items'][0].version.status, Status.COLLECTION_FAILED)

    def test_all_collectors_handle_failures(self):
        cases = [(PermissionError('private'), Status.COLLECTION_FAILED, 'permission_denied'),
                 (FileNotFoundError('private'), Status.NOT_AVAILABLE, 'source_unavailable'),
                 (OSError('private'), Status.COLLECTION_FAILED, 'windows_api_failed'),
                 (subprocess.TimeoutExpired('private', 1), Status.COLLECTION_FAILED, 'timeout'),
                 (CollectionError('source_unavailable', Status.NOT_AVAILABLE), Status.NOT_AVAILABLE, 'source_unavailable')]
        for name in QUERIES:
            for error, expected, code in cases:
                with self.subTest(name=name, code=code):
                    data = WindowsCollector(name, Mock(side_effect=error), lambda: 'Windows').collect(AgentConfig())
                    item = data['status'] if 'items' in data else next(iter(data.values()))
                    self.assertEqual(item.status, expected)
                    self.assertEqual(item.error, code)
                    self.assertIsNone(item.value)

    def test_unexpected_shape_and_oversized_lists(self):
        for name in QUERIES:
            for raw in ('unexpected', 42, {'unexpected': True}):
                with self.subTest(name=name, raw=raw):
                    data = collectors(lambda n, c: raw)[name].collect(AgentConfig())
                    item = data['status'] if 'items' in data else next(iter(data.values()))
                    self.assertEqual(item.status, Status.COLLECTION_FAILED)
        data = collectors(lambda n, c: [FIXTURES['software'][0]] * 4097)['software'].collect(AgentConfig())
        self.assertEqual(data['status'].error, 'unexpected_output')

    def test_non_windows_never_runs_queries(self):
        runner = Mock()
        for name in QUERIES:
            data = WindowsCollector(name, runner, lambda: 'Linux').collect(AgentConfig())
            item = data['status'] if 'items' in data else next(iter(data.values()))
            self.assertEqual(item.status, Status.NOT_APPLICABLE)
        runner.assert_not_called()

    def test_individual_crash_does_not_abort_snapshot(self):
        units = collectors()
        units['defender'].collect = Mock(side_effect=RuntimeError('sensitive detail'))
        result = collect_snapshot(str(uuid4()), collectors=units)
        self.assertEqual(result.security.defender_enabled.status, Status.COLLECTION_FAILED)
        self.assertEqual(result.security.firewall_status.status, Status.OK)
        self.assertEqual(result.security.updates_service_state.status, Status.OK)
        self.assertEqual(result.inventory.cpu.status, Status.OK)
        self.assertNotIn('sensitive detail', result.to_json().decode())


class HardeningContractTests(unittest.TestCase):
    """Schema 1.1 adds hardening controls; schema 1.0 snapshots stay valid unchanged."""
    def legacy_raw(self):
        from berga_sentinel.agent.models import OPTIONAL_FIELDS
        raw = json.loads(snapshot().to_json())
        for name in OPTIONAL_FIELDS:
            del raw['security'][name]
        raw.update(schema_version='1.0', agent_version='0.1.0')
        return raw

    def test_new_snapshot_carries_every_hardening_control(self):
        result = snapshot()
        self.assertEqual((result.schema_version, result.agent_version), ('1.2', '0.3.0'))
        security = result.security
        self.assertEqual(security.bitlocker_system_drive.value, 2)
        self.assertIs(security.secure_boot_enabled.value, True)
        self.assertIs(security.remote_desktop_enabled.value, True)
        self.assertIs(security.remote_desktop_nla.value, True)
        self.assertIs(security.reboot_pending.value, False)
        self.assertIs(security.guest_account_enabled.value, False)
        self.assertIs(security.admin_account_enabled.value, False)
        self.assertIs(security.smb1_enabled.value, False)
        self.assertEqual(security.updates_pending_count.value, 2)
        self.assertEqual(security.updates_last_search.value, '2001-01-02T00:00:00+00:00')
        self.assertEqual((security.defender_running_mode.value, security.uac_admin_prompt.value, security.uac_secure_desktop.value),
                         ('Normal', 5, True))
        self.assertEqual((security.updates_service_start.value, security.updates_paused_until.value),
                         ('Manual', '2001-01-03T00:00:00+00:00'))
        self.assertIs(security.defender_tamper_protected.value, True)
        self.assertEqual(security.defender_signature_updated.value, '2001-01-01T00:00:00+00:00')
        self.assertEqual(AgentSnapshot.from_json(result.to_json()), result)

    def test_legacy_snapshot_is_accepted_and_reencodes_without_new_fields(self):
        from berga_sentinel.agent.models import HARDENING_FIELDS, encode, iter_collected_fields
        from berga_sentinel.backend.ingestion import prepare_snapshot
        raw = self.legacy_raw()
        content = json.dumps(raw).encode()
        result = AgentSnapshot.from_json(content)
        self.assertTrue(all(getattr(result.security, name) is None for name in HARDENING_FIELDS))
        self.assertEqual(encode(result), raw)
        prepared = prepare_snapshot(content)
        self.assertEqual(json.loads(prepared.content), raw)
        paths = [path for path, _ in iter_collected_fields(result)]
        self.assertFalse(any(name in path for path in paths for name in HARDENING_FIELDS))

    def test_versions_and_field_sets_cannot_be_mixed(self):
        from berga_sentinel.agent.models import HARDENING_FIELDS
        legacy = self.legacy_raw()
        current = json.loads(snapshot().to_json())
        cases = {
            'legacy version with 1.1 fields': {**current, 'schema_version': '1.0', 'agent_version': '0.1.0'},
            '1.1 version without new fields': {**legacy, 'schema_version': '1.1', 'agent_version': '0.2.0'},
            '1.1 version with 1.2 fields': {**current, 'schema_version': '1.1', 'agent_version': '0.2.0'},
            'unknown version': {**current, 'schema_version': '1.3'},
            'mismatched agent': {**legacy, 'agent_version': '0.2.0'},
        }
        partial = copy.deepcopy(current)
        del partial['security'][HARDENING_FIELDS[0]]
        cases['1.1 with one field missing'] = partial
        for name, raw in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_schema_1_1_snapshot_is_accepted_without_coverage_fields(self):
        from berga_sentinel.agent.models import COVERAGE_FIELDS, encode
        raw = json.loads(snapshot().to_json())
        for name in COVERAGE_FIELDS:
            del raw['security'][name]
        raw.update(schema_version='1.1', agent_version='0.2.0')
        result = AgentSnapshot.from_json(json.dumps(raw).encode())
        self.assertTrue(all(getattr(result.security, name) is None for name in COVERAGE_FIELDS))
        self.assertIsNotNone(result.security.admin_account_enabled)
        self.assertEqual(encode(result), raw)
        for name in COVERAGE_FIELDS:
            partial = copy.deepcopy(raw)
            partial['security'][name] = json.loads(snapshot().to_json())['security'][name]
            with self.subTest(name), self.assertRaises(ValueError):
                AgentSnapshot.from_json(json.dumps(partial).encode())

    def test_invalid_hardening_values_are_failed_not_guessed(self):
        made = collectors(lambda n, c: {'bitlocker_system_drive': 9})['bitlocker'].collect(AgentConfig())
        self.assertEqual(made['bitlocker_system_drive'].status, Status.COLLECTION_FAILED)
        made = collectors(lambda n, c: {**FIXTURES['defender'], 'defender_signature_updated': 'yesterday'})['defender'].collect(AgentConfig())
        self.assertEqual(made['defender_signature_updated'].status, Status.COLLECTION_FAILED)
        self.assertEqual(made['defender_enabled'].status, Status.OK)
        made = collectors(lambda n, c: {'updates_pending_count': -1, 'updates_last_search': 'never'})['updates_pending'].collect(AgentConfig())
        self.assertEqual((made['updates_pending_count'].status, made['updates_last_search'].status),
                         (Status.COLLECTION_FAILED, Status.COLLECTION_FAILED))
        made = collectors(lambda n, c: {'uac_enabled': True, 'uac_admin_prompt': 7})['uac'].collect(AgentConfig())
        self.assertEqual((made['uac_enabled'].status, made['uac_admin_prompt'].status), (Status.OK, Status.COLLECTION_FAILED))
        made = collectors(lambda n, c: {'updates_service_state': 'Running', 'updates_service_start': 'Sometimes'})['updates_service'].collect(AgentConfig())
        self.assertEqual(made['updates_service_start'].status, Status.COLLECTION_FAILED)
        made = collectors(lambda n, c: {'secure_boot_enabled': 1})['secure_boot'].collect(AgentConfig())
        self.assertEqual(made['secure_boot_enabled'].status, Status.COLLECTION_FAILED)
        raw = json.loads(snapshot().to_json())
        raw['security']['bitlocker_system_drive']['value'] = 9
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_queries_read_without_admin_sources_and_fixed_text(self):
        for name, source in (('bitlocker', 'Shell/System.Volume.BitLockerProtection'), ('secure_boot', 'Registry/SecureBoot/State'),
                             ('remote_desktop', 'Registry/TerminalServer'), ('reboot_pending', 'Registry/RebootRequired'),
                             ('guest_account', 'CIM/Win32_UserAccount/RID-500-501'), ('smb1', 'Registry/Services/mrxsmb10'),
                             ('updates_pending', 'WindowsUpdate/Searcher/offline')):
            self.assertEqual(QUERIES[name].source, source)
            command = build_command(name, AgentConfig())
            self.assertNotIn('Set-', command[-1])
            self.assertNotIn('Remove-', command[-1])


class ModelTests(unittest.TestCase):
    def test_roundtrip_and_unique_snapshot_id(self):
        result = snapshot()
        self.assertEqual(AgentSnapshot.from_json(result.to_json()), result)
        again = collect_snapshot(result.identity.agent_id.value, collectors=collectors())
        self.assertEqual(again.identity.agent_id.value, result.identity.agent_id.value)
        self.assertNotEqual(again.snapshot_id, result.snapshot_id)

    def test_distinct_non_success_states(self):
        for status in (Status.UNKNOWN, Status.NOT_AVAILABLE, Status.COLLECTION_FAILED, Status.NOT_APPLICABLE):
            item = CollectedField(None, now(), 'test', status, 'timeout' if status == Status.COLLECTION_FAILED else None)
            self.assertEqual(item.status, status)
            with self.assertRaises(ValueError):
                CollectedField(False, now(), 'test', status)

    def test_bad_values_timestamps_status_and_error(self):
        cases = [(None, now(), 'test', Status.OK, None),
                 (True, '2026-10-01', 'test', Status.OK, None),
                 (True, now(), '', Status.OK, None),
                 (True, now(), 'test', 'ok', None),
                 (None, now(), 'test', Status.COLLECTION_FAILED, None),
                 ('x' * 2049, now(), 'test', Status.OK, None)]
        for args in cases:
            with self.assertRaises(ValueError):
                CollectedField(*args)

    def test_untrusted_contract_rejected(self):
        original = json.loads(snapshot().to_json())
        changes = [lambda p: p.update(schema_version='2.0'),
                   lambda p: p.update(agent_version='999'),
                   lambda p: p.update(snapshot_id='../test'),
                   lambda p: p.update(snapshot_id=123),
                   lambda p: p.update(unrecognized='secret'),
                   lambda p: p['identity']['hostname'].update(value=False),
                   lambda p: p['identity']['uptime_seconds'].update(value=-1),
                   lambda p: p['identity']['agent_id'].update(value='bad'),
                   lambda p: p['security']['firewall_status'].update(value=100),
                   lambda p: p['software'][0].update(unknown='value'),
                   lambda p: p['identity']['hostname'].update(observed_at='yesterday'),
                   lambda p: p['security']['updates_last_install'].update(value='invalid'),
                   lambda p: p.update(completed_at='2000-01-01T00:00:00+00:00')]
        for change in changes:
            data = copy.deepcopy(original)
            change(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                AgentSnapshot.from_json(json.dumps(data).encode())
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(b'{"schema_version":"1.0","schema_version":"1.0"}')

    def test_size_and_config_limits(self):
        with self.assertRaises(ValueError):
            snapshot().to_json(1024)
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(b' ' * 1025, 1024)
        for options in ({'timeout_seconds': float('nan')}, {'timeout_seconds': True},
                        {'max_output_bytes': 0}, {'update_timeout_seconds': 61}):
            with self.assertRaises(ValueError):
                AgentConfig(**options)


class RunnerTests(unittest.TestCase):
    def run_fake(self, raw=b'{}', returncode=0, config=None, wait_error=None):
        process = Mock()
        process.stdout = io.BytesIO(raw)
        process.stderr = io.BytesIO()
        process.returncode = returncode
        process.wait.side_effect = [wait_error, None] if wait_error else None
        process.__enter__ = Mock(return_value=process)
        process.__exit__ = Mock(return_value=False)
        with patch('berga_sentinel.agent.collectors.windows.subprocess.Popen', return_value=process) as popen:
            value = run_query('defender', config or AgentConfig())
            return value, popen.call_args, process

    def test_fixed_query_and_no_shell(self):
        value, call, process = self.run_fake(b'{"defender_enabled":true}')
        self.assertEqual(value, {'defender_enabled': True})
        self.assertFalse(call.kwargs['shell'])
        self.assertTrue(call.args[0][0].replace('/', '\\').lower().endswith('windowspowershell\\v1.0\\powershell.exe'))
        self.assertIn('-NonInteractive', call.args[0])
        process.wait.assert_called_once_with(timeout=15)
        with self.assertRaises(KeyError):
            run_query('arbitrary command', AgentConfig())

    def test_exit_codes_bad_json_and_output_limit(self):
        for rc, expected in ((20, 'source_unavailable'), (21, 'permission_denied'),
                             (22, 'output_limit'), (23, 'windows_api_failed')):
            with self.assertRaises(CollectionError) as error:
                self.run_fake(returncode=rc)
            self.assertEqual(error.exception.code, expected)
        for raw in (b'not JSON', b'\xff', b'x' * 8192):
            with self.assertRaises(CollectionError):
                self.run_fake(raw, config=AgentConfig(max_output_bytes=1024))

    def test_timeout_kills_process(self):
        process = Mock(stdout=io.BytesIO(), stderr=io.BytesIO(), returncode=0)
        process.wait.side_effect = [subprocess.TimeoutExpired('powershell', 15), None]
        process.__enter__ = Mock(return_value=process)
        process.__exit__ = Mock(return_value=False)
        with patch('berga_sentinel.agent.collectors.windows.subprocess.Popen', return_value=process), self.assertRaises(CollectionError) as error:
            run_query('defender', AgentConfig())
        self.assertEqual(error.exception.code, 'timeout')
        process.kill.assert_called_once()

    def test_queries_use_no_online_update_search_or_product_msi(self):
        scripts = ' '.join(q.expression for q in QUERIES.values())
        self.assertNotIn('Win32_Product', scripts)
        # The only update search allowed is Windows' local cache (Online=$false): never a new online scan.
        self.assertEqual(scripts.count('CreateUpdateSearcher'), 1)
        self.assertEqual(scripts.count('.Search('), 1)
        pending = QUERIES['updates_pending'].expression
        self.assertLess(pending.index('$se.Online=$false'), pending.index('$se.Search('))
        self.assertNotIn('Online=$true', scripts)
        self.assertNotIn('Download', scripts)
        self.assertNotIn('Install', scripts.replace('LastInstallationSuccessDate', '').replace('IsInstalled=0', ''))
        self.assertNotIn('HKCU', scripts)
        self.assertNotIn('Invoke-Expression', scripts)

    def test_list_queries_preserve_empty_and_singleton_arrays(self):
        for name, query in QUERIES.items():
            script = build_command(name, AgentConfig())[-1]
            self.assertIn('try {$result=@(& {' if query.list_type and not query.envelope else 'try {$result=& {', script)


class LocalTransportAndCliTests(unittest.TestCase):
    def test_local_export_roundtrip_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            result = snapshot()
            transport = LocalFileTransport(path)
            transport.send(result)
            self.assertEqual(AgentSnapshot.from_json(path.read_bytes()), result)
            with self.assertRaises(FileExistsError):
                transport.send(result)

    def test_cli_requires_authorization_before_collection(self):
        with patch('berga_sentinel.agent.__main__.collect_snapshot') as collect, patch('sys.stderr', new=io.StringIO()):
            with self.assertRaises(SystemExit):
                main(['--identity-file', 'unused', '--output', 'unused'])
        collect.assert_not_called()

    def test_cli_persists_id_and_rejects_corrupted_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            identity = Path(directory) / 'id'
            seen = []
            def collect(agent_id, config):
                seen.append(agent_id)
                return collect_snapshot(agent_id, collectors=collectors())
            with patch('berga_sentinel.agent.__main__.collect_snapshot', side_effect=collect):
                for index in range(2):
                    main(['--authorized', '--identity-file', str(identity), '--output', str(Path(directory) / f'{index}.json')])
                self.assertEqual(seen[0], seen[1])
                identity.write_text('invalid')
                with patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
                    main(['--authorized', '--identity-file', str(identity), '--output', str(Path(directory) / 'bad.json')])
                self.assertEqual(len(seen), 2)


if __name__ == '__main__':
    unittest.main()


class CoverageControlTests(unittest.TestCase):
    """Schema 1.2: default inbound firewall action, local account counts, Security Center antivirus."""
    def test_new_snapshot_carries_coverage_controls(self):
        security = snapshot().security
        self.assertEqual((security.firewall_domain_inbound.value, security.firewall_private_inbound.value,
                          security.firewall_public_inbound.value), ('Block', 'NotConfigured', 'Allow'))
        self.assertEqual((security.local_users_enabled.value, security.local_admins_enabled.value), (3, 1))
        self.assertEqual(security.antivirus_status.value, 2)
        self.assertEqual([(p.name.value, p.enabled.value, p.up_to_date.value) for p in security.antivirus_products],
                         [('Fictional AV', True, False), ('Windows Defender', False, True)])

    def test_unexpected_firewall_action_fails_only_that_profile(self):
        made = collectors(lambda n, c: {'firewall_domain_inbound': 'Block', 'firewall_private_inbound': 'Maybe',
                                        'firewall_public_inbound': 1})['firewall_inbound'].collect(AgentConfig())
        self.assertEqual([made[k].status for k in ('firewall_domain_inbound', 'firewall_private_inbound', 'firewall_public_inbound')],
                         [Status.OK, Status.COLLECTION_FAILED, Status.COLLECTION_FAILED])
        raw = json.loads(snapshot().to_json())
        raw['security']['firewall_public_inbound']['value'] = 'Open'
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_account_counts_are_integers_and_consistent(self):
        made = collectors(lambda n, c: {'local_users_enabled': -1, 'local_admins_enabled': '1'})['local_accounts'].collect(AgentConfig())
        self.assertEqual((made['local_users_enabled'].status, made['local_admins_enabled'].status),
                         (Status.COLLECTION_FAILED, Status.COLLECTION_FAILED))
        raw = json.loads(snapshot().to_json())
        raw['security']['local_admins_enabled']['value'] = 4
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_antivirus_list_bounds_duplicates_and_counts(self):
        row = FIXTURES['antivirus'][0]
        made = collectors(lambda n, c: [row, dict(row)])['antivirus'].collect(AgentConfig())
        self.assertEqual(made['status'].value, 1)
        made = collectors(lambda n, c: [{'name': f'AV {i}', 'enabled': True, 'up_to_date': True} for i in range(33)])['antivirus'].collect(AgentConfig())
        self.assertEqual((made['status'].status, made['status'].error), (Status.COLLECTION_FAILED, 'unexpected_output'))
        made = collectors(lambda n, c: [])['antivirus'].collect(AgentConfig())
        self.assertEqual((made['status'].status, made['status'].value), (Status.OK, 0))
        made = collectors(lambda n, c: [{'name': 'AV', 'enabled': 'yes', 'up_to_date': None}])['antivirus'].collect(AgentConfig())
        self.assertEqual((made['items'][0].enabled.status, made['items'][0].up_to_date.status),
                         (Status.COLLECTION_FAILED, Status.NOT_AVAILABLE))
        raw = json.loads(snapshot().to_json())
        raw['security']['antivirus_status']['value'] = 5
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())
        raw = json.loads(snapshot().to_json())
        raw['security']['antivirus_products'].append(raw['security']['antivirus_products'][0])
        raw['security']['antivirus_status']['value'] = 3
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_server_without_security_center_is_not_reported_as_no_antivirus(self):
        made = WindowsCollector('antivirus', Mock(side_effect=CollectionError('source_unavailable', Status.NOT_AVAILABLE)),
                                lambda: 'Windows').collect(AgentConfig())
        self.assertEqual((made['status'].status, made['items']), (Status.NOT_AVAILABLE, ()))
        expression = QUERIES['antivirus'].expression
        self.assertIn("ItemNotFoundException", expression)
        self.assertIn("Name='SecurityCenter2'", expression)

    def test_coverage_queries_are_read_only_and_never_export_account_names(self):
        for name, source in (('firewall_inbound', 'Get-NetFirewallProfile/ActiveStore/DefaultInboundAction'),
                             ('local_accounts', 'CIM/Win32_UserAccount+WinNT/S-1-5-32-544'),
                             ('antivirus', 'CIM/SecurityCenter2/AntiVirusProduct')):
            self.assertEqual(QUERIES[name].source, source)
            command = build_command(name, AgentConfig())[-1]
            for verb in ('Set-', 'Remove-', 'New-Local', 'Add-', 'Enable-', 'Disable-', 'Invoke-WebRequest'):
                self.assertNotIn(verb, command)
        local = QUERIES['local_accounts'].expression
        self.assertNotIn('.Name', local)
        self.assertIn("@{local_users_enabled=$on.Count; local_admins_enabled=", local)
        self.assertEqual(QUERIES['local_accounts'].fields, ('local_users_enabled', 'local_admins_enabled'))

    def test_policy_can_omit_coverage_groups(self):
        from berga_sentinel.agent.policy import BASIC_GROUPS, CollectionPolicy
        self.assertTrue({'firewall_inbound', 'local_accounts', 'antivirus'} <= BASIC_GROUPS)
        policy = CollectionPolicy(frozenset(BASIC_GROUPS - {'firewall_inbound', 'local_accounts', 'antivirus'}))
        units = {name: WindowsCollector(name, lambda n, c: copy.deepcopy(FIXTURES[n]), lambda: 'Windows',
                                        minimized_identity=name == 'identity')
                 for name in policy.collectors}
        result = collect_snapshot(str(uuid4()), collectors=units, policy=policy)
        security = result.security
        self.assertEqual({security.firewall_public_inbound.status, security.local_users_enabled.status,
                          security.antivirus_status.status}, {Status.UNKNOWN})
        self.assertEqual(security.antivirus_products, ())
        AgentSnapshot.from_json(result.to_json())

    def test_msi_and_example_configs_enable_every_collection_group(self):
        import re
        from berga_sentinel.agent.policy import ALLOWED_GROUPS
        root = Path(__file__).resolve().parents[1]
        script = (root / 'packaging/msi/BergaSentinel.ps1').read_text(encoding='utf-8')
        block = re.search(r"\$Groups = @\((.*?)\)", script, re.S).group(1)
        self.assertEqual(set(re.findall(r"'(\w+)'", block)), set(ALLOWED_GROUPS))
        example = json.loads((root / 'deploy/agent.json.example').read_text(encoding='utf-8'))
        self.assertEqual(set(example['groups']), set(ALLOWED_GROUPS))
