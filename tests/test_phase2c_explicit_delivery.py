"""Explicit delivery with synthetic collectors and injected HTTP; no lab data."""
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from test_agent import FIXTURES
from test_phase2c_contract import AGENT, ENDPOINT, OTHER, URL
from berga_sentinel.agent.__main__ import main
from berga_sentinel.agent.collectors.windows import WindowsCollector, build_command
from berga_sentinel.agent.collectors.queries import MINIMIZED_IDENTITY_QUERY
from berga_sentinel.agent.config import AgentConfig
from berga_sentinel.agent.delivery import DeliveryConfig, collect_and_send
from berga_sentinel.agent.local_storage import load_existing_identity
from berga_sentinel.agent.models import CollectionStatus as Status, encode, AgentSnapshot
from berga_sentinel.agent.policy import CollectionPolicy, BASIC_GROUPS, ALLOWED_GROUPS
from berga_sentinel.agent.runtime import collect_snapshot
from berga_sentinel.agent.transport.https import DeliveryError
from berga_sentinel.agent.transport.winhttp import ProbeError

CLIENT = '55555555-5555-4555-8555-555555555555'


class ExplicitDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect',
                       'socket.socket.connect_ex', 'socket.socket.sendto', 'socket.getaddrinfo',
                       'subprocess.Popen', 'berga_sentinel.agent.transport.winhttp.request',
                       'berga_sentinel.agent.transport.https.request'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.stack.enter_context(patch('berga_sentinel.agent.delivery.platform.system', return_value='Windows'))
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='berga-2c2-fixture-')))
        self.identity = self.directory / 'fictional-id.txt'
        self.identity.write_text(AGENT, encoding='ascii')
        self.config = DeliveryConfig(self.identity, AGENT, CLIENT, ENDPOINT, URL, 'a' * 40,
            CollectionPolicy(frozenset({'identity', 'cpu'})), 'FICTIONAL-APPROVAL',
            'FICTIONAL-OPERATOR', 'Synthetic testing only', '2099-01-01T00:00:00+00:00')
        self.calls = []

    def collectors(self, policy=None, runner=None):
        policy = policy or self.config.policy
        def synthetic(name, config):
            self.calls.append(name)
            query = policy.query(name)
            values = FIXTURES[name]
            return {key: values[key] for key in query.fields} if query.fields else values
        return {name: WindowsCollector(name, runner or synthetic, lambda: 'Windows',
                minimized_identity=name == 'identity' and policy.minimized_identity) for name in policy.collectors}

    def requester(self, url, thumbprint, *, method, body, **expectations):
        item = AgentSnapshot.from_json(body)
        canonical = json.dumps(encode(item), sort_keys=True, separators=(',', ':'),
                               ensure_ascii=False, allow_nan=False).encode()
        self.assertEqual(expectations, {'expected_client_id': CLIENT, 'expected_endpoint_id': ENDPOINT})
        return 201, json.dumps({'created': True, 'received_at': item.completed_at, 'state': 'pending',
            'authenticated': True, 'agent_id': AGENT, 'snapshot_id': item.snapshot_id,
            'digest': hashlib.sha256(canonical).hexdigest(), 'endpoint_id': ENDPOINT}).encode()

    def deliver(self, config=None, requester=None, collectors=None, **authorization):
        return collect_and_send(config or self.config,
            authorized_collection=authorization.get('collection', True),
            authorized_transmission=authorization.get('transmission', True),
            collectors=self.collectors() if collectors is None else collectors,
            requester=requester or self.requester)

    def test_one_collection_one_send_with_only_authorized_groups(self):
        requester = Mock(side_effect=self.requester)
        result = self.deliver(requester=requester)
        self.assertEqual(set(self.calls), {'identity', 'cpu'})
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(requester.call_count, 1)
        self.assertIsNone(result.identity.hostname.value)
        self.assertEqual(result.identity.hostname.status, Status.UNKNOWN)
        self.assertIsNone(result.identity.uptime_seconds.value)
        self.assertEqual(result.software, ())
        self.assertEqual(result.inventory.interfaces, ())
        self.assertEqual(result.inventory.disks, ())
        self.assertEqual(self.identity.read_text(), AGENT)

    def test_denied_collectors_are_not_even_constructed(self):
        constructed = []
        def create(name, **kwargs):
            constructed.append(name)
            return self.collectors()[name]
        with patch('berga_sentinel.agent.runtime.WindowsCollector', side_effect=create):
            collect_snapshot(AGENT, policy=self.config.policy)
        self.assertEqual(set(constructed), {'identity', 'cpu'})
        self.assertEqual(len(constructed), 2)

    def test_full_basic_profile_leaves_extensions_uncollected(self):
        policy = CollectionPolicy(BASIC_GROUPS)
        item = collect_snapshot(AGENT, collectors=self.collectors(policy), policy=policy)
        self.assertEqual(set(self.calls), BASIC_GROUPS)
        self.assertEqual(item.identity.hostname.status, Status.UNKNOWN)
        self.assertEqual(item.inventory.disks_status.status, Status.UNKNOWN)
        self.assertEqual(item.software_status.status, Status.UNKNOWN)
        self.assertEqual(item.services_status.status, Status.OK)

    def test_policy_rejects_unknown_empty_mutable_and_unsupported_groups(self):
        for groups in (frozenset(), frozenset({'hostname'}), frozenset({'hostname', 'cpu'}),
                       frozenset({'software'}), frozenset({'agent_id'}), {'cpu'}):
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                CollectionPolicy(groups)

    def test_extended_groups_collect_hostname_uptime_disks_and_interfaces(self):
        policy = CollectionPolicy(ALLOWED_GROUPS)
        item = collect_snapshot(AGENT, collectors=self.collectors(policy), policy=policy)
        self.assertEqual(set(self.calls), ALLOWED_GROUPS - {'hostname'})
        self.assertEqual(item.identity.hostname.status, Status.OK)
        self.assertEqual(item.identity.hostname.value, FIXTURES['identity']['hostname'])
        self.assertEqual(item.identity.uptime_seconds.status, Status.OK)
        self.assertEqual(item.inventory.disks_status.status, Status.OK)
        self.assertEqual(item.inventory.disks_status.value, len(FIXTURES['disks']))
        self.assertEqual(item.inventory.interfaces_status.status, Status.OK)
        self.assertEqual(item.inventory.interfaces_status.value, len(FIXTURES['interfaces']))
        # Software stays outside every policy: it is not shown on the dashboard.
        self.assertEqual(item.software_status.status, Status.UNKNOWN)
        AgentSnapshot.from_json(item.to_json())

    def test_hostname_group_selects_full_identity_query_only_when_requested(self):
        from berga_sentinel.agent.collectors.queries import QUERIES
        self.assertIs(CollectionPolicy(frozenset({'identity'})).query('identity'), MINIMIZED_IDENTITY_QUERY)
        self.assertIs(CollectionPolicy(frozenset({'identity', 'hostname'})).query('identity'), QUERIES['identity'])
        with self.assertRaises(ValueError):
            CollectionPolicy(frozenset({'identity', 'hostname'})).query('hostname')
        constructed = {}
        def create(name, **kwargs):
            constructed[name] = kwargs
            return self.collectors(policy)[name]
        policy = CollectionPolicy(frozenset({'identity', 'hostname', 'disks'}))
        with patch('berga_sentinel.agent.runtime.WindowsCollector', side_effect=create):
            collect_snapshot(AGENT, policy=policy)
        self.assertEqual(constructed, {'identity': {'minimized_identity': False}, 'disks': {'minimized_identity': False}})

    def test_cli_accepts_extended_groups_and_rejects_hostname_alone(self):
        groups = ['--group', 'identity', '--group', 'hostname', '--group', 'disks', '--group', 'interfaces']
        argv = self.cli_args()
        index = argv.index('--group')
        argv[index:index + 2] = groups
        with patch('berga_sentinel.agent.delivery.collect_and_send') as run, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(main(argv), 0)
        self.assertEqual(run.call_args.args[0].policy.groups, frozenset({'identity', 'hostname', 'disks', 'interfaces'}))
        argv = self.cli_args()
        argv[index:index + 2] = ['--group', 'hostname']
        with patch('berga_sentinel.agent.delivery.collect_and_send') as run, \
                patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit) as result:
            main(argv)
        self.assertEqual(result.exception.code, 1)
        run.assert_not_called()

    def test_no_authorization_means_no_collection_or_send(self):
        for collection, transmission in ((False, True), (True, False), (False, False)):
            sender = Mock()
            with self.subTest(collection=collection, transmission=transmission), self.assertRaises(ValueError):
                self.deliver(requester=sender, collection=collection, transmission=transmission)
            sender.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_expired_declaration_is_rejected_before_collection(self):
        config = replace(self.config, authorization_until='2001-01-01T00:00:00+00:00')
        with self.assertRaises(ValueError):
            self.deliver(config=config)
        self.assertEqual(self.calls, [])

    def test_expiry_during_collection_aborts_transmission(self):
        sender = Mock()
        with patch.object(DeliveryConfig, 'check_authorization_time', side_effect=[None, ValueError('Expired')]):
            with self.assertRaises(ValueError):
                self.deliver(requester=sender)
        sender.assert_not_called()
        self.assertEqual(len(self.calls), 2)

    def test_missing_corrupt_or_different_identity_never_replaced(self):
        for content in (None, 'invalid', OTHER):
            path = self.directory / ('missing' if content is None else 'existing')
            if content is not None:
                path.write_text(content)
            with self.subTest(content=content), self.assertRaises((ValueError, OSError)):
                self.deliver(config=replace(self.config, identity_file=path))
            if content is None:
                self.assertFalse(path.exists())
            else:
                self.assertEqual(path.read_text(), content)
        self.assertEqual(self.calls, [])

    def test_read_existing_identity_does_not_create(self):
        path = self.directory / 'not-created'
        with self.assertRaises(FileNotFoundError):
            load_existing_identity(path)
        self.assertFalse(path.exists())

    def test_nonwindows_aborts_before_collection(self):
        with patch('berga_sentinel.agent.delivery.platform.system', return_value='Linux'):
            with self.assertRaises(ValueError):
                self.deliver()
        self.assertEqual(self.calls, [])

    def test_restricted_identity_command_does_not_obtain_hostname_or_uptime(self):
        script = build_command('identity', AgentConfig(), minimized_identity=True)[-1]
        for value in ('MachineName', 'hostname', 'uptime', 'LastBootUpTime'):
            self.assertNotIn(value, script)
        self.assertIn('-Property Caption,Version,BuildNumber,OSArchitecture', script)
        self.assertIn('MachineName', build_command('identity', AgentConfig())[-1])

    def test_legacy_identity_collector_is_rejected_for_minimized_policy(self):
        units = self.collectors()
        units['identity'] = WindowsCollector('identity', Mock(), lambda: 'Windows')
        with self.assertRaises(ValueError):
            self.deliver(collectors=units)
        self.assertEqual(self.calls, [])

    def test_extra_injected_field_is_rejected_before_snapshot_or_send(self):
        units = self.collectors()
        units['identity'].collect = Mock(return_value={'hostname': 'FICTIONAL-DENIED'})
        sender = Mock()
        with self.assertRaises(ValueError):
            self.deliver(requester=sender, collectors=units)
        sender.assert_not_called()

    def test_permission_timeout_and_source_failure_are_explicit_partial_data(self):
        for error in (PermissionError('FICTIONAL'), subprocess.TimeoutExpired('FICTIONAL', 1),
                      FileNotFoundError('FICTIONAL'), OSError('FICTIONAL')):
            def failing(name, config):
                if name == 'cpu':
                    raise error
                return {key: FIXTURES[name][key] for key in MINIMIZED_IDENTITY_QUERY.fields}
            units = self.collectors(runner=failing)
            item = self.deliver(collectors=units)
            expected = Status.NOT_AVAILABLE if isinstance(error, FileNotFoundError) else Status.COLLECTION_FAILED
            self.assertEqual(item.inventory.cpu.status, expected)
            self.assertIsNone(item.inventory.cpu.value)

    def test_tls_timeout_rejected_http_and_bad_ack_never_retry(self):
        for failure in (ProbeError('FICTIONAL TLS'), OSError('FICTIONAL TIMEOUT'),
                        (403, b'{}'), (201, b'{}')):
            sender = Mock(side_effect=failure) if isinstance(failure, Exception) else Mock(return_value=failure)
            with self.subTest(failure=type(failure).__name__), self.assertRaises(DeliveryError):
                self.deliver(requester=sender)
            self.assertEqual(sender.call_count, 1)
        self.assertEqual(len(self.calls), 8)  # four separately authorized executions, never retries

    def test_excessively_nested_ack_is_unconfirmed_without_second_attempt(self):
        sender = Mock(return_value=(201, b'[' * 1500 + b']' * 1500))
        with self.assertRaises(DeliveryError):
            self.deliver(requester=sender)
        self.assertEqual(sender.call_count, 1)
        self.assertEqual(len(self.calls), 2)

    def test_export_is_same_snapshot_and_preserved_after_unconfirmed_send(self):
        output = self.directory / 'fictional.json'
        sender = Mock(side_effect=OSError('FICTIONAL timeout'))
        with self.assertRaises(DeliveryError):
            self.deliver(config=replace(self.config, output=output), requester=sender)
        self.assertEqual(output.read_bytes(), sender.call_args.kwargs['body'])
        original = output.read_bytes()
        self.calls.clear()
        with self.assertRaises(ValueError):
            self.deliver(config=replace(self.config, output=output))
        self.assertEqual(self.calls, [])
        self.assertEqual(output.read_bytes(), original)

    def test_export_failure_prevents_post(self):
        sender = Mock()
        with patch('berga_sentinel.agent.delivery.LocalFileTransport.send', side_effect=OSError('FICTIONAL')):
            with self.assertRaises(OSError):
                self.deliver(config=replace(self.config, output=self.directory / 'fictional.json'), requester=sender)
        sender.assert_not_called()

    def test_invalid_snapshot_result_never_reaches_transport(self):
        from test_phase2c_contract import fixture
        item = fixture()
        for result in (object(), replace(item, schema_version='99.0'),
                       replace(item, snapshot_id='invalid')):
            sender = Mock()
            with patch('berga_sentinel.agent.delivery.collect_snapshot', return_value=result) as collect, \
                 self.assertRaises(ValueError):
                self.deliver(requester=sender)
            self.assertEqual(collect.call_count, 1)
            sender.assert_not_called()

    def test_different_collected_agent_is_rejected(self):
        from berga_sentinel.mtls_lab.send_fixture import fictitious_snapshot
        sender = Mock()
        with patch('berga_sentinel.agent.delivery.collect_snapshot', return_value=fictitious_snapshot(OTHER)), \
             self.assertRaises(ValueError):
            self.deliver(requester=sender)
        sender.assert_not_called()

    def test_identity_change_during_collection_prevents_send_without_replacement(self):
        units = self.collectors()
        original = units['cpu'].collect
        def changed(config):
            self.identity.write_text(OTHER)
            return original(config)
        units['cpu'].collect = changed
        sender = Mock()
        with self.assertRaises(ValueError):
            self.deliver(collectors=units, requester=sender)
        sender.assert_not_called()
        self.assertEqual(self.identity.read_text(), OTHER)

    def test_unexpected_collector_exception_is_sanitized_and_never_sent(self):
        units = self.collectors()
        units['cpu'].collect = Mock(side_effect=RuntimeError('PRIVATE-UNEXPECTED'))
        sender = Mock()
        with self.assertRaises(ValueError) as error:
            self.deliver(collectors=units, requester=sender)
        self.assertNotIn('PRIVATE', str(error.exception))
        sender.assert_not_called()

    def test_unauthorized_collector_mapping_is_rejected_without_calling_any(self):
        units = self.collectors()
        denied = WindowsCollector('software', Mock(side_effect=AssertionError('Denied')), lambda: 'Windows')
        units['software'] = denied
        with self.assertRaises(ValueError):
            self.deliver(collectors=units)
        denied.runner.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_invalid_config_aborts_without_collection(self):
        for values in ({'agent_id': 'invalid'}, {'client_id': 'invalid'}, {'endpoint_id': 'invalid'},
                       {'url': 'http://sentinel.lab.test/v1/snapshots'},
                       {'authorization_reference': ''}, {'authorization_responsible': ''},
                       {'purpose': ''}, {'authorization_until': 'invalid'}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                replace(self.config, **values)
        self.assertEqual(self.calls, [])

    def cli_args(self):
        return ['collect-send', '--authorized-collection', '--authorized-transmission',
                '--identity-file', str(self.identity), '--agent-id', AGENT, '--client-id', CLIENT,
                '--endpoint-id', ENDPOINT, '--url', URL, '--thumbprint', 'a' * 40,
                '--group', 'cpu', '--authorization-reference', 'FICTIONAL',
                '--authorization-responsible', 'FICTIONAL', '--purpose', 'FICTIONAL',
                '--authorization-until', '2099-01-01T00:00:00+00:00']

    def test_cli_requires_both_declarations_before_orchestration(self):
        for flag in ('--authorized-collection', '--authorized-transmission'):
            argv = self.cli_args()
            argv.remove(flag)
            with patch('berga_sentinel.agent.delivery.collect_and_send') as run, \
                 patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
                main(argv)
            run.assert_not_called()

    def test_cli_confirms_only_success_and_sanitizes_failures(self):
        with patch('berga_sentinel.agent.delivery.collect_and_send') as run, \
             patch('sys.stdout', new=io.StringIO()) as output:
            self.assertEqual(main(self.cli_args()), 0)
        self.assertEqual(run.call_count, 1)
        self.assertIn('validated authenticated ACK', output.getvalue())
        with patch('berga_sentinel.agent.delivery.collect_and_send', side_effect=DeliveryError('PRIVATE')), \
             patch('sys.stderr', new=io.StringIO()) as error, self.assertRaises(SystemExit) as exit_result:
            main(self.cli_args())
        self.assertEqual(exit_result.exception.code, 1)
        self.assertIn('Delivery not confirmed', error.getvalue())
        self.assertNotIn('PRIVATE', error.getvalue())

    def test_cli_rejects_duplicate_groups(self):
        with patch('berga_sentinel.agent.delivery.collect_and_send') as run, \
             patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
            main(self.cli_args() + ['--group', 'cpu'])
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
