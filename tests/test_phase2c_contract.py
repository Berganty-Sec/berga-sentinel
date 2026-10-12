"""2C.1 regressions: fictitious snapshots and injected delivery, never endpoints."""
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from berga_sentinel.agent.models import (
    AgentSnapshot, CollectedField, CollectionStatus, encode,
)
from berga_sentinel.agent.transport import LocalFileTransport
from berga_sentinel.agent.transport.https import DeliveryError, WinHttpSnapshotTransport
from berga_sentinel.agent.transport.winhttp import ProbeError
from berga_sentinel.mtls_lab.send_fixture import fictitious_snapshot

AGENT = '11111111-1111-4111-8111-111111111111'
ENDPOINT = '22222222-2222-4222-8222-222222222222'
SNAPSHOT = '33333333-3333-4333-8333-333333333333'
OTHER = '44444444-4444-4444-8444-444444444444'
TICK = '2001-01-01T00:00:00+00:00'
URL = 'https://sentinel.lab.test/v1/snapshots'


def fixture():
    # No runtime or collector: only the existing synthetic factory, normalized
    # to explicitly fictional identifiers and a fixed observation interval.
    item = fictitious_snapshot(AGENT)
    raw = encode(item)
    raw.update(snapshot_id=SNAPSHOT, started_at=TICK, completed_at=TICK)

    def normalize(node):
        if isinstance(node, dict):
            if 'observed_at' in node:
                node['observed_at'] = TICK
            for value in node.values():
                normalize(value)
        elif isinstance(node, list):
            for value in node:
                normalize(value)

    normalize(raw)
    return AgentSnapshot.from_json(json.dumps(raw).encode())


def receipt(item, status=201):
    canonical = json.dumps(encode(item), sort_keys=True, separators=(',', ':'),
                           ensure_ascii=False, allow_nan=False).encode('utf-8')
    return {'created': status == 201, 'received_at': TICK, 'state': 'pending',
            'authenticated': True, 'agent_id': AGENT, 'snapshot_id': SNAPSHOT,
            'digest': hashlib.sha256(canonical).hexdigest(), 'endpoint_id': ENDPOINT}


class OfflineContractTests(unittest.TestCase):
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        for target in ('socket.create_connection', 'socket.socket.connect',
                       'socket.socket.connect_ex', 'socket.socket.sendto',
                       'socket.getaddrinfo', 'subprocess.Popen',
                       'berga_sentinel.agent.runtime.collect_snapshot',
                       'berga_sentinel.agent.collectors.windows.WindowsCollector.collect',
                       'berga_sentinel.agent.transport.winhttp.request',
                       'berga_sentinel.agent.transport.https.request'):
            self.guards.enter_context(patch(target, side_effect=AssertionError(
                'Real collection, subprocess or network forbidden in 2C.1')))
        self.item = fixture()

    def transport(self, requester):
        return WinHttpSnapshotTransport(URL, 'a' * 40, endpoint_id=ENDPOINT,
                                        requester=requester)

    def test_snapshot_round_trip_and_no_client_or_endpoint_authority_in_payload(self):
        raw = encode(self.item)
        self.assertEqual(AgentSnapshot.from_json(self.item.to_json()), self.item)
        self.assertNotIn('client_id', raw)
        self.assertNotIn('endpoint_id', raw)
        self.assertEqual(self.item.identity.agent_id.value, AGENT)

    def test_unknown_identity_authority_and_missing_fields_are_rejected(self):
        for key in ('client_id', 'endpoint_id'):
            raw = encode(self.item)
            raw[key] = OTHER
            with self.subTest(key=key), self.assertRaises(ValueError):
                AgentSnapshot.from_json(json.dumps(raw).encode())
        raw = encode(self.item)
        del raw['identity']['agent_id']
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_versions_and_noncanonical_identity_are_rejected(self):
        for key in ('schema_version', 'agent_version'):
            raw = encode(self.item)
            raw[key] = '99.0'
            with self.subTest(key=key), self.assertRaises(ValueError):
                AgentSnapshot.from_json(json.dumps(raw).encode())
        raw = encode(self.item)
        raw['identity']['agent_id']['value'] = '00000000-0000-0000-0000-000000000000'
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_duplicate_json_key_is_rejected(self):
        content = self.item.to_json()
        duplicated = b'{"schema_version":"1.0",' + content.lstrip()[1:]
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(duplicated)

    def test_policy_omission_is_representable_without_new_schema_or_error_code(self):
        omitted = CollectedField(None, TICK, 'Local/collection-policy', CollectionStatus.UNKNOWN)
        minimized = replace(self.item,
                            identity=replace(self.item.identity, hostname=omitted),
                            software_status=omitted, software=())
        result = AgentSnapshot.from_json(minimized.to_json())
        self.assertIsNone(result.identity.hostname.value)
        self.assertEqual(result.identity.hostname.status, CollectionStatus.UNKNOWN)
        self.assertEqual(result.software, ())
        self.assertIsNone(result.software_status.value)

    def test_uncollected_value_and_inconsistent_list_are_rejected(self):
        raw = encode(self.item)
        raw['identity']['hostname']['value'] = 'FICTIONAL-HOST'
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())
        raw = encode(self.item)
        raw['software_status'].update(value=1, status='ok')
        with self.assertRaises(ValueError):
            AgentSnapshot.from_json(json.dumps(raw).encode())

    def test_snapshot_limit_rejects_before_delivery(self):
        requester = Mock()
        transport = WinHttpSnapshotTransport(URL, 'a' * 40, endpoint_id=ENDPOINT,
                                            max_bytes=1, requester=requester)
        with self.assertRaises(ValueError):
            transport.send(self.item)
        requester.assert_not_called()

    def test_created_and_duplicate_ack_confirm_without_collecting(self):
        for status in (200, 201):
            requester = Mock(return_value=(status, json.dumps(receipt(self.item, status)).encode()))
            with self.subTest(status=status):
                self.assertIsNone(self.transport(requester).send(self.item))
                requester.assert_called_once_with(URL, 'a' * 40, method='POST',
                                                  body=self.item.to_json())

    def test_ack_binds_every_identifier_digest_and_authenticated_state(self):
        for field, value in (('agent_id', OTHER), ('endpoint_id', OTHER),
                             ('snapshot_id', OTHER), ('digest', '0' * 64),
                             ('authenticated', False), ('created', False),
                             ('state', 'unknown'), ('received_at', 'invalid')):
            ack = receipt(self.item)
            ack[field] = value
            with self.subTest(field=field), self.assertRaises(DeliveryError):
                self.transport(Mock(return_value=(201, json.dumps(ack).encode()))).send(self.item)

    def test_ack_exact_shape_duplicate_keys_and_size_are_enforced(self):
        ack = receipt(self.item)
        missing = dict(ack)
        del missing['endpoint_id']
        extra = {**ack, 'server_command': 'FICTIONAL-COMMAND'}
        duplicated = b'{"authenticated":true,' + json.dumps(ack).encode()[1:]
        for response in (json.dumps(missing).encode(), json.dumps(extra).encode(),
                         duplicated, b'[]', b'x' * 4097):
            with self.subTest(response_size=len(response)), self.assertRaises(DeliveryError):
                self.transport(Mock(return_value=(201, response))).send(self.item)

    def test_rejected_http_has_no_retry_and_never_confirms(self):
        for status in (400, 403, 409, 413, 415, 422, 429, 503, 507):
            requester = Mock(return_value=(status, b'{}'))
            with self.subTest(status=status), self.assertRaises(DeliveryError):
                self.transport(requester).send(self.item)
            self.assertEqual(requester.call_count, 1)

    def test_tls_failure_has_no_fallback_or_retry(self):
        requester = Mock(side_effect=ProbeError('Fictitious TLS failure'))
        with self.assertRaises(DeliveryError):
            self.transport(requester).send(self.item)
        self.assertEqual(requester.call_count, 1)

    def test_unsafe_destination_or_endpoint_rejected_before_request(self):
        requester = Mock()
        for url in ('http://sentinel.lab.test/v1/snapshots',
                    'https://user:pass@sentinel.lab.test/v1/snapshots',
                    'https://sentinel.lab.test:8443/v1/snapshots',
                    URL + '?client_id=fictional', URL + '#fragment',
                    'https://sentinel.lab.test/lab/mtls-probe'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                WinHttpSnapshotTransport(url, 'a' * 40, endpoint_id=ENDPOINT, requester=requester)
        with self.assertRaises(ValueError):
            WinHttpSnapshotTransport(URL, 'a' * 40, endpoint_id='invalid', requester=requester)
        requester.assert_not_called()

    def test_lost_ack_can_resend_identical_snapshot_without_recollection(self):
        requester = Mock(side_effect=[OSError('Fictitious timeout'),
                         (200, json.dumps(receipt(self.item, 200)).encode())])
        transport = self.transport(requester)
        with self.assertRaises(DeliveryError):
            transport.send(self.item)
        self.assertIsNone(transport.send(self.item))
        self.assertEqual(requester.call_args_list[0], requester.call_args_list[1])

    def test_local_export_remains_exclusive_and_independent_of_https(self):
        with tempfile.TemporaryDirectory(prefix='berga-2c-contract-') as temporary:
            path = Path(temporary) / 'fictitious.json'
            transport = LocalFileTransport(path)
            transport.send(self.item)
            original = path.read_bytes()
            self.assertEqual(AgentSnapshot.from_json(original), self.item)
            with self.assertRaises(FileExistsError):
                transport.send(self.item)
            self.assertEqual(path.read_bytes(), original)

    def test_exporter_selects_canonical_probe_and_shared_transport_not_lab_copy(self):
        spec = importlib.util.spec_from_file_location('phase2c_exporter', ROOT / 'lab/mtls/export-lab.py')
        exporter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(exporter)
        self.assertIn('src/berga_sentinel/mtls_lab/windows_probe.py', exporter.FILES)
        self.assertIn('src/berga_sentinel/agent/transport/winhttp.py', exporter.FILES)
        self.assertIn('src/berga_sentinel/agent/transport/https.py', exporter.PHASE2B_FILES)
        self.assertNotIn('lab/mtls/mtls_lab/windows_probe.py', exporter.FILES + exporter.PHASE2B_FILES)
        # No archive is generated and neither divergent source is rewritten.


if __name__ == '__main__':
    unittest.main()
