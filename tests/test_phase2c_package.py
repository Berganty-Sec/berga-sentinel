"""2C.3 candidate and lab-only ACK loss validation; no native transmissions."""
import ast
from contextlib import ExitStack
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


exporter = load('phase2c3_candidate_exporter', ROOT / 'lab/mtls/export-phase2c3.py')
injector = load('phase2c3_lab_ack_injector', ROOT / 'lab/mtls/ack-loss-lab.py')


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect', 'socket.socket.sendto',
                       'socket.getaddrinfo', 'subprocess.Popen'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))

    def package(self, name='candidate.zip'):
        path = self.root / name
        result = exporter.export(ROOT, path)
        self.assertEqual(result['phase'], '2C.3')
        return path

    def rewrite(self, path, changes=None, extra=None, omit=()):
        output = self.root / ('changed-' + str(len(list(self.root.glob('changed-*')))) + '.zip')
        with zipfile.ZipFile(path) as archive:
            contents = {n: archive.read(n) for n in archive.namelist() if n not in omit}
        contents.update(changes or {})
        contents.update(extra or {})
        with zipfile.ZipFile(output, 'x') as archive:
            for name, content in contents.items():
                archive.writestr(name, content)
        return output

    def test_allowlist_covers_canonical_modules_and_retry_cli_metadata(self):
        actual = {p.relative_to(ROOT).as_posix() for p in (ROOT / 'src/berga_sentinel').rglob('*.py')}
        included = {n for n in exporter.FILES if n.startswith('src/') and n.endswith('.py')}
        self.assertEqual(actual, included)
        self.assertEqual(len(exporter.FILES), len(set(exporter.FILES)))
        path = self.package()
        with zipfile.ZipFile(path) as archive:
            self.assertIn(b"argv[0] == 'retry-queue'", archive.read('src/berga_sentinel/agent/__main__.py'))
            self.assertEqual(json.loads(archive.read('RELEASE_INFO.json')), exporter.INFO)
            self.assertEqual(exporter.INFO['local_queue_schema_after_retry_activation'], 2)
            self.assertFalse(exporter.INFO['automatic_deployment'])

    def test_previous_sprint7_allowlist_remains_verifiable(self):
        original=self.package()
        with zipfile.ZipFile(original) as archive:
            contents={name:archive.read(name) for name in exporter.SPRINT7_FILES}
        contents['RELEASE_INFO.json']=json.dumps(exporter.SPRINT7_INFO,sort_keys=True,indent=2).encode()
        manifest={name:hashlib.sha256(data).hexdigest() for name,data in contents.items()}
        contents['SOURCE_MANIFEST.json']=json.dumps(manifest,sort_keys=True,indent=2).encode()
        path=self.root/'previous-sprint7.zip'
        with zipfile.ZipFile(path,'x') as archive:
            for name,data in contents.items():archive.writestr(name,data)
        self.assertEqual(exporter.verify(path)['candidate_revision'],4)

    def test_internal_import_closure_and_python310_syntax(self):
        names = [n for n in exporter.FILES if n.startswith('src/') and n.endswith('.py')]
        modules = {n[4:-3].replace('/', '.') for n in names}
        modules |= {n[:-9] for n in list(modules) if n.endswith('.__init__')}
        for name in names:
            module = name[4:-3].replace('/', '.')
            package = module[:-9] if module.endswith('.__init__') else module.rsplit('.', 1)[0]
            tree = ast.parse((ROOT / name).read_text(encoding='utf-8-sig'), feature_version=(3, 10))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    target = importlib.util.resolve_name('.' * node.level + (node.module or ''), package) if node.level else node.module
                    if target and target.startswith('berga_sentinel'):
                        self.assertIn(target, modules, (name, target))
        self.assertNotIn('lab/mtls/ack-loss-lab.py', names)

    def test_prior_candidate_contract_remains_readable_without_rewriting(self):
        entries = {name: (ROOT / name).read_bytes() for name in exporter.HISTORICAL_FILES}
        entries['RELEASE_INFO.json'] = json.dumps(exporter.HISTORICAL_INFO, sort_keys=True).encode()
        entries['SOURCE_MANIFEST.json'] = json.dumps({n: hashlib.sha256(v).hexdigest()
            for n, v in entries.items()}, sort_keys=True).encode()
        path = self.root / 'FICTITIOUS-revision-1.zip'
        with zipfile.ZipFile(path, 'x') as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        before = path.read_bytes()
        result = exporter.verify(path, expected_sha256=hashlib.sha256(before).hexdigest())
        self.assertEqual(result['candidate_revision'], 1)
        self.assertEqual(path.read_bytes(), before)
        entries = {name: (ROOT / name).read_bytes() for name in exporter.SPRINT5_FILES}
        entries['RELEASE_INFO.json'] = json.dumps(exporter.SPRINT5_INFO, sort_keys=True).encode()
        entries['SOURCE_MANIFEST.json'] = json.dumps({n: hashlib.sha256(v).hexdigest()
            for n, v in entries.items()}, sort_keys=True).encode()
        prior = self.root / 'FICTITIOUS-revision-2.zip'
        with zipfile.ZipFile(prior, 'x') as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        before = prior.read_bytes()
        self.assertEqual(exporter.verify(prior, expected_sha256=hashlib.sha256(before).hexdigest())['candidate_revision'], 2)
        self.assertEqual(prior.read_bytes(), before)
        entries = {name: (ROOT / name).read_bytes() for name in exporter.SPRINT6_FILES}
        entries['RELEASE_INFO.json'] = json.dumps(exporter.SPRINT6_INFO, sort_keys=True).encode()
        entries['SOURCE_MANIFEST.json'] = json.dumps({n: hashlib.sha256(v).hexdigest()
            for n, v in entries.items()}, sort_keys=True).encode()
        prior = self.root / 'FICTITIOUS-revision-3.zip'
        with zipfile.ZipFile(prior, 'x') as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        before = prior.read_bytes()
        self.assertEqual(exporter.verify(prior, expected_sha256=hashlib.sha256(before).hexdigest())['candidate_revision'], 3)
        self.assertEqual(prior.read_bytes(), before)
        new = self.package('revision-4.zip')
        self.assertEqual(exporter.verify(new)['candidate_revision'], 5)
        self.assertTrue(exporter.INFO['backend_schema_change'])

    def test_operational_candidate_contains_runtime_and_reproduction_fixtures(self):
        path = self.package()
        with zipfile.ZipFile(path) as archive:
            for name in ('src/berga_sentinel/backend/runner.py', 'src/berga_sentinel/backend/runner_storage.py',
                         'tests/test_backend_end_to_end.py', 'tests/test_backend_runner.py',
                         'tests/test_backend_analysis.py', 'tests/test_backend_processing.py',
                         'tests/run_offline.py', 'docs/WORKER_RUNNER.md'):
                self.assertIn(name, archive.namelist())
            self.assertEqual(exporter.INFO['candidate_revision'], 5)
            self.assertFalse(exporter.INFO['automatic_deployment'])

    def test_current_export_missing_relative_submodule_fails_before_publication(self):
        original = exporter.legacy.require_import_closure
        def validate(entries):
            modified = dict(entries)
            modified['src/berga_sentinel/__init__.py'] = b'from . import c0_absent_submodule\n'
            return original(modified)
        destination = self.root / 'must-not-exist.zip'
        with patch.object(exporter.legacy, 'require_import_closure', side_effect=validate):
            with self.assertRaisesRegex(ValueError, 'absent'):
                exporter.export(ROOT, destination)
        self.assertFalse(destination.exists())

    def test_current_verify_rejects_manifest_consistent_missing_submodule(self):
        valid = self.package()
        with zipfile.ZipFile(valid) as archive:
            entries = {n: archive.read(n) for n in archive.namelist()}
        entries['src/berga_sentinel/__init__.py'] = b'from . import c0_absent_submodule\n'
        entries['SOURCE_MANIFEST.json'] = json.dumps({n: hashlib.sha256(v).hexdigest()
            for n, v in entries.items() if n != 'SOURCE_MANIFEST.json'}, sort_keys=True).encode()
        broken = self.root / 'broken-closure.zip'
        with zipfile.ZipFile(broken, 'x') as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        with self.assertRaisesRegex(ValueError, 'absent'):
            exporter.verify(broken)

    def test_manifest_and_external_digest_cover_packaged_bytes(self):
        path = self.package()
        digest = exporter.sha256(path)
        report = exporter.verify(path, expected_sha256=digest)
        with zipfile.ZipFile(path) as archive:
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
            self.assertEqual(set(archive.namelist()), set(manifest) | {'SOURCE_MANIFEST.json'})
            self.assertEqual(report['manifest_sha256'], hashlib.sha256(archive.read('SOURCE_MANIFEST.json')).hexdigest())
            for name, expected in manifest.items():
                self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), expected)
        self.assertEqual(report['archive_sha256'], digest)

    def test_reproducible_export_and_exclusive_publication(self):
        first, second = self.package(), self.package('second.zip')
        self.assertEqual(first.read_bytes(), second.read_bytes())
        before = first.read_bytes()
        with self.assertRaises(FileExistsError):
            exporter.export(ROOT, first)
        self.assertEqual(first.read_bytes(), before)

    def test_missing_source_does_not_publish_candidate(self):
        output = self.root / 'absent.zip'
        with self.assertRaises((FileNotFoundError, ValueError)):
            exporter.export(self.root, output)
        self.assertFalse(output.exists())

    def test_private_decoys_are_not_read_or_included(self):
        forbidden = ('agent-snapshot.json', 'sentinel-agent-id.txt', 'private.pem', 'client.pfx',
                     'queue.sqlite3', 'device.log', '.env', 'lab/mtls/proxy-secret',
                     'local-artifacts/private.json')
        source = self.root / 'source'
        decoy = b'FICTITIOUS-PRIVATE-' + self.root.name.encode('ascii')
        for name in exporter.FILES:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        for name in forbidden:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(decoy)
        read = Path.read_bytes
        def guard(path):
            self.assertNotIn(path, {source / n for n in forbidden})
            return read(path)
        with patch.object(Path, 'read_bytes', guard):
            output = self.root / 'clean.zip'
            exporter.export(source, output)
        with zipfile.ZipFile(output) as archive:
            self.assertFalse(set(forbidden) & set(archive.namelist()))
            self.assertFalse(any(decoy in archive.read(n) for n in archive.namelist()))

    def test_modified_bytes_and_missing_retry_are_rejected(self):
        path = self.package()
        for changed in (self.rewrite(path, changes={'src/berga_sentinel/agent/retry.py': b'changed'}),
                        self.rewrite(path, omit=('src/berga_sentinel/agent/retry.py',)),
                        self.rewrite(path, extra={'private.pem': b'private decoy'})):
            with self.assertRaises(ValueError):
                exporter.verify(changed)

    def test_joint_manifest_tamper_is_rejected_by_trusted_digest(self):
        path = self.package()
        with zipfile.ZipFile(path) as archive:
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
            modified = archive.read('README.md') + b'\nmodified\n'
        manifest['README.md'] = hashlib.sha256(modified).hexdigest()
        changed = self.rewrite(path, changes={'README.md': modified, 'SOURCE_MANIFEST.json': json.dumps(manifest).encode()})
        with self.assertRaisesRegex(ValueError, 'Archive SHA-256 mismatch'):
            exporter.verify(changed, expected_sha256=exporter.sha256(path))

    def test_duplicate_manifest_keys_are_rejected(self):
        path = self.package()
        with zipfile.ZipFile(path) as archive:
            body = archive.read('SOURCE_MANIFEST.json')
        changed = self.rewrite(path, changes={'SOURCE_MANIFEST.json': b'{"README.md":"' + b'0' * 64 + b'",' + body.lstrip()[1:]})
        with self.assertRaisesRegex(ValueError, 'Duplicate JSON key'):
            exporter.verify(changed)


import test_selective_integration as integration_fixtures
from test_phase2c_queue import AGENT, CLIENT, ENDPOINT, URL, context, transport
from berga_sentinel.agent.queue import SnapshotQueue
from berga_sentinel.agent.retry import RetryPolicy, retry_due
from berga_sentinel.agent.transport.https import DeliveryError
from berga_sentinel.mtls_lab.send_fixture import fictitious_snapshot
from dataclasses import asdict


class AckInjectorTests(unittest.TestCase):
    setUp = integration_fixtures.SelectiveIntegrationTests.setUp
    rows = integration_fixtures.SelectiveIntegrationTests.rows

    def dropper(self, item, requester, **kwargs):
        return injector.SingleAckLossRequester(URL, 'a' * 40, AGENT, CLIENT, ENDPOINT,
            item.snapshot_id, self.root / 'ack-loss.marker', authorized_lab_run=True, requester=requester, **kwargs)

    def backend_request(self, *args, body, **kwargs):
        receipt = self.service.ingest(body, self.principal)
        return (201 if receipt.created else 200), json.dumps(asdict(receipt)).encode()

    def test_valid_ack_discard_once_and_restart_confirm_duplicate_idempotently(self):
        item = fictitious_snapshot(AGENT)
        requester = Mock(side_effect=self.backend_request)
        policy = RetryPolicy(max_attempts=3, base_seconds=10, max_seconds=20, jitter=0)
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.enqueue(queue.reserve(), item)
            first = retry_due(queue, transport(self.dropper(item, requester)), policy,
                authorized=True, before_send=lambda: None, clock=lambda: 1000)
            self.assertEqual(first, {'attempted': 1, 'acknowledged': 0})
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
        original = self.rows()
        self.assertEqual(len(original), 1)
        self.assertTrue((self.root / 'ack-loss.marker').is_file())
        # New injector instance reuses the marker: does not discard a second ACK.
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            result = retry_due(queue, transport(self.dropper(item, requester)), policy,
                authorized=True, before_send=lambda: None, clock=lambda: 1010)
            self.assertEqual(result, {'attempted': 1, 'acknowledged': 1})
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})
        self.assertEqual(self.rows(), original)
        self.assertEqual(requester.call_count, 2)
        self.assertEqual(requester.call_args_list[0], requester.call_args_list[1])

    def test_nonfixture_payload_is_rejected_before_request(self):
        from dataclasses import replace
        from berga_sentinel.agent.models import CollectionStatus
        item = fictitious_snapshot(AGENT)
        hostname = replace(item.identity.hostname, value='FICTIONAL-NONEMPTY', status=CollectionStatus.OK)
        item = replace(item, identity=replace(item.identity, hostname=hostname))
        requester = Mock()
        with self.assertRaises(DeliveryError):
            transport(self.dropper(item, requester)).send(item)
        requester.assert_not_called()
        self.assertFalse((self.root / 'ack-loss.marker').exists())

    def test_lab_declaration_and_hostname_are_required(self):
        item = fictitious_snapshot(AGENT)
        for url, authorized in ((URL, False), ('https://example.com/v1/snapshots', True)):
            with self.assertRaises(ValueError):
                injector.SingleAckLossRequester(url, 'a' * 40, AGENT, CLIENT, ENDPOINT,
                    item.snapshot_id, self.root / 'marker', authorized_lab_run=authorized, requester=Mock())

    def test_invalid_ack_never_creates_marker_or_claims_success(self):
        item = fictitious_snapshot(AGENT)
        requester = Mock(return_value=(201, b'{}'))
        with self.assertRaises(DeliveryError) as exc:
            transport(self.dropper(item, requester)).send(item)
        self.assertFalse(exc.exception.retryable)
        self.assertFalse((self.root / 'ack-loss.marker').exists())

    def test_inconsistent_marker_is_not_overwritten_and_prevents_post(self):
        item = fictitious_snapshot(AGENT)
        marker = self.root / 'ack-loss.marker'
        marker.write_bytes(b'UNRELATED-EVIDENCE')
        requester = Mock()
        with self.assertRaises(DeliveryError):
            transport(self.dropper(item, requester)).send(item)
        self.assertEqual(marker.read_bytes(), b'UNRELATED-EVIDENCE')
        requester.assert_not_called()

    def test_wrong_expected_binding_never_posts(self):
        item = fictitious_snapshot(AGENT)
        requester = Mock()
        dropper = self.dropper(item, requester)
        with self.assertRaises(ValueError):
            dropper(URL, 'a' * 40, method='POST', body=item.to_json(),
                    expected_client_id=CLIENT, expected_endpoint_id=None)
        requester.assert_not_called()

    def test_marker_write_failure_does_not_confirm_the_queue(self):
        item = fictitious_snapshot(AGENT)
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.enqueue(queue.reserve(), item)
            with patch.object(injector, 'publish_exclusive', side_effect=OSError('fictional disk failure')):
                with self.assertRaises(DeliveryError):
                    queue.deliver_once(item.snapshot_id, transport(self.dropper(item, self.backend_request)))
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
        self.assertEqual(len(self.rows()), 1)

    def test_cli_cannot_run_without_explicit_lab_flags(self):
        with patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit) as exc:
            injector.main(['--queue-dir', str(self.root / 'queue'), '--identity-file', str(self.root / 'id'),
                '--marker', str(self.root / 'marker'), '--agent-id', AGENT, '--client-id', CLIENT,
                '--endpoint-id', ENDPOINT, '--snapshot-id', fictitious_snapshot(AGENT).snapshot_id,
                '--url', URL, '--thumbprint', 'a' * 40, '--authorization-reference', 'FICTIONAL',
                '--authorization-responsible', 'FICTIONAL', '--purpose', 'Lab',
                '--authorization-until', '2099-01-01T00:00:00+00:00'])
        self.assertEqual(exc.exception.code, 2)
        self.assertFalse((self.root / 'queue').exists())
