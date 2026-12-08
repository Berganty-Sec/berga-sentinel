"""Release allowlist/integrity regressions; source only and fictitious private decoys."""
import ast
from contextlib import ExitStack, contextmanager, redirect_stdout, redirect_stderr
import hashlib
import importlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('phase2c2_exporter', ROOT / 'lab/mtls/export-lab.py')
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)


class Phase2C2ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect', 'socket.socket.connect_ex',
                       'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen', 'ctypes.WinDLL'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden'), create=target == 'ctypes.WinDLL'))
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='berga-release-fictional-')))

    def bundle(self, root=ROOT, name='release.zip'):
        if root == ROOT:
            root = self.legacy_source()
        output = self.directory / name
        count = exporter.export_lab(root, output, phase2c2=True)
        self.assertEqual(count, len(exporter.PHASE2C2_FILES) + 1)
        return output

    def legacy_source(self):
        """Explicit synthetic compatibility fixture, never an historical release.

        Copy selected current source, remove the newer retry CLI branch and use
        an explicit strict v1 queue validator in this temporary fixture.
        The canonical CLI/queue and historical packages stay intact.
        """
        root = self.directory / 'legacy-compatible-fixture'
        if root.exists():
            return root
        for name in exporter.PHASE2C2_FILES:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        path = root / 'src/berga_sentinel/agent/__main__.py'
        tree = ast.parse(path.read_text(encoding='utf-8-sig'))
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        removed = [n for n in main.body if isinstance(n, ast.If) and any(
            isinstance(t, ast.Constant) and t.value == 'retry-queue' for t in ast.walk(n.test))]
        self.assertEqual(len(removed), 1)
        main.body = [n for n in main.body if n not in removed]
        path.write_text(ast.unparse(tree) + '\n', encoding='utf-8')
        path = root / 'src/berga_sentinel/agent/queue.py'
        tree = ast.parse(path.read_text(encoding='utf-8-sig'))
        queue = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'SnapshotQueue')
        validator = next(n for n in queue.body if isinstance(n, ast.FunctionDef) and n.name == '_validate_database')
        validator.body = ast.parse('''def validate(self):
    self._ready()
    tables = dict(self.connection.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL"))
    if tables != SCHEMA:
        raise QueueIntegrityError('queue_schema_incompatible')
    if self.connection.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
        raise QueueIntegrityError('queue_database_corrupt')
    if self.connection.execute('SELECT version,context FROM queue_metadata').fetchall() != [(1, self._context_json())]:
        raise QueueIntegrityError('queue_context_incompatible')
''').body[0].body
        path.write_text(ast.unparse(tree) + '\n', encoding='utf-8')
        return root

    def fictional_source(self):
        root = self.directory / 'source'
        for name in exporter.PHASE2C2_FILES:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'# FICTITIOUS\r\n# SOURCE\r\n')
        return root

    def rewrite(self, original, changes=None, omit=(), extra=None):
        output = self.directory / ('modified-' + str(len(list(self.directory.glob('modified-*')))) + '.zip')
        with zipfile.ZipFile(original) as archive:
            values = {name: archive.read(name) for name in archive.namelist() if name not in omit}
        values.update(changes or {})
        values.update(extra or {})
        with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in values.items():
                archive.writestr(name, content)
        return output

    def test_manifest_matches_every_actual_packaged_byte(self):
        output = self.bundle()
        digest = hashlib.sha256(output.read_bytes()).hexdigest()
        result = exporter.verify_phase2c2(output, expected_sha256=digest)
        self.assertEqual(result['archive_sha256'], digest)
        self.assertEqual(result['ubuntu_validation'], 'pending')
        with zipfile.ZipFile(output) as archive:
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
            self.assertEqual(set(archive.namelist()), set(manifest) | {'SOURCE_MANIFEST.json'})
            self.assertEqual(set(manifest), set(exporter.PHASE2C2_FILES) | {'RELEASE_INFO.json'})
            for name, value in manifest.items():
                self.assertEqual(value, hashlib.sha256(archive.read(name)).hexdigest())

    def test_frozen_legacy_contract_rejects_incompatible_current_source(self):
        modules = {path.relative_to(ROOT).as_posix() for path in (ROOT / 'src/berga_sentinel').rglob('*.py')}
        included = {name for name in exporter.PHASE2C2_FILES if name.startswith('src/') and name.endswith('.py')}
        self.assertNotEqual(included, modules)
        self.assertEqual(hashlib.sha256('\n'.join(exporter.PHASE2C2_FILES).encode()).hexdigest(),
                         '5b0715c081fe9085e1a172987468a58e477b5c8d44e479be9469f45766d039a7')
        output = self.directory / 'incompatible.zip'
        with self.assertRaisesRegex(ValueError, 'imports exceed'):
            exporter.export_lab(ROOT, output, phase2c2=True)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.directory.glob('.berga-release-*')), [])
        self.assertEqual(len(exporter.PHASE2C2_FILES), len(set(exporter.PHASE2C2_FILES)))

    def test_declared_internal_imports_have_packaged_modules(self):
        root = self.legacy_source()
        files = [name for name in exporter.PHASE2C2_FILES if name.startswith('src/') and name.endswith('.py')]
        modules = {name[4:-3].replace('/', '.') for name in files}
        modules |= {name[:-9] for name in list(modules) if name.endswith('.__init__')}
        for name in files:
            module = name[4:-3].replace('/', '.')
            package = module[:-9] if module.endswith('.__init__') else module.rsplit('.', 1)[0]
            for node in ast.walk(ast.parse((root / name).read_text(encoding='utf-8-sig'))):
                targets = []
                if isinstance(node, ast.ImportFrom):
                    target = importlib.util.resolve_name('.' * node.level + (node.module or ''), package) if node.level else node.module
                    if target:
                        targets = [target]
                elif isinstance(node, ast.Import):
                    targets = [alias.name for alias in node.names]
                for target in targets:
                    if target.startswith('berga_sentinel'):
                        self.assertIn(target, modules, (name, target))

    def test_private_decoys_are_never_read_or_archived(self):
        root = self.fictional_source()
        decoys = ['server.pem', 'server.key', 'client.pfx', 'lab.sqlite3', 'lab.sqlite3-wal',
                  'agent-id.txt', 'agent-snapshot.json', 'private.log', '.env', 'berga-sentinel.toml',
                  'lab/mtls/proxy-secret', 'lab/mtls/allowed-clients.json',
                  'docs/agent-doctor-local.json', 'docs/software-source-audit-original.json',
                  '.venv/secret.py', 'local-artifacts/private.json',
                  'lab/mtls/mtls_lab/windows_probe.py', 'src/berga_sentinel/data/private-snapshot.json']
        for name in decoys:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'FICTITIOUS-PRIVATE-DECOY')
        forbidden = {root / name for name in decoys}
        original_read = Path.read_bytes
        def guarded_read(path):
            self.assertNotIn(path, forbidden)
            return original_read(path)
        with patch.object(Path, 'read_bytes', guarded_read):
            output = self.bundle(root)
        with zipfile.ZipFile(output) as archive:
            for name in decoys:
                self.assertNotIn(name, archive.namelist())
            self.assertFalse(any(b'FICTITIOUS-PRIVATE-DECOY' in archive.read(name) for name in archive.namelist()))

    def test_lf_normalization_is_covered_by_manifest(self):
        output = self.bundle(self.fictional_source())
        with zipfile.ZipFile(output) as archive:
            for name in exporter.PHASE2C2_FILES:
                expected = b'# FICTITIOUS\n# SOURCE\n' if Path(name).suffix in {'.sh', '.service', '.conf', '.template'} else b'# FICTITIOUS\r\n# SOURCE\r\n'
                self.assertEqual(archive.read(name), expected)
        exporter.verify_phase2c2(output)

    def test_missing_source_does_not_publish_or_remove_existing_files(self):
        output = self.directory / 'absent.zip'
        with self.assertRaises(FileNotFoundError):
            exporter.export_lab(self.directory, output, phase2c2=True)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.directory.glob('.berga-release-*')), [])

    def test_existing_release_is_never_overwritten(self):
        output = self.directory / 'original.zip'
        output.write_bytes(b'ORIGINAL')
        with self.assertRaises(FileExistsError):
            exporter.export_lab(self.legacy_source(), output, phase2c2=True)
        self.assertEqual(output.read_bytes(), b'ORIGINAL')
        self.assertEqual(list(self.directory.glob('.berga-release-*')), [])

    def test_failed_archive_validation_does_not_publish_partial_release(self):
        output = self.directory / 'unpublished.zip'
        with patch.object(exporter, 'verify_phase2c2', side_effect=ValueError('Fictitious verification failure')) as validator:
            with self.assertRaises(ValueError):
                exporter.export_lab(self.legacy_source(), output, phase2c2=True)
        validator.assert_called_once()
        self.assertFalse(output.exists())
        self.assertEqual(list(self.directory.glob('.berga-release-*')), [])

    def test_symlink_source_rejected_before_reading(self):
        with patch.object(Path, 'is_symlink', return_value=True), \
             patch.object(Path, 'read_bytes', side_effect=AssertionError('Must not read linked data')) as read:
            with self.assertRaises(ValueError):
                exporter.export_lab(ROOT, self.directory / 'unsafe.zip', phase2c2=True)
        read.assert_not_called()

    def test_tampered_content_rejected(self):
        altered = self.rewrite(self.bundle(), changes={'src/berga_sentinel/agent/delivery.py': b'FICTITIOUS-TAMPER'})
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(altered)

    def test_missing_extra_and_unsafe_paths_rejected(self):
        original = self.bundle()
        for name in ('private.key.pem', '../escape', '/absolute', 'C:/escape', 'src/berga_sentinel/extra.py'):
            altered = self.rewrite(original, extra={name: b'FICTITIOUS'})
            with self.subTest(name=name), self.assertRaises(ValueError):
                exporter.verify_phase2c2(altered)
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(self.rewrite(original, omit=('README.md',)))

    def test_duplicate_archive_member_rejected(self):
        output = self.bundle()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(output, 'a') as archive:
                archive.writestr('README.md', b'FICTITIOUS-DUPLICATE')
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(output)

    def test_duplicate_manifest_keys_rejected(self):
        output = self.bundle()
        with zipfile.ZipFile(output) as archive:
            manifest = archive.read('SOURCE_MANIFEST.json')
        content = b'{"README.md":"' + b'0' * 64 + b'",' + manifest.lstrip()[1:]
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(self.rewrite(output, changes={'SOURCE_MANIFEST.json': content}))

    def test_external_digest_catches_joint_file_and_manifest_tamper(self):
        original = self.bundle()
        digest = hashlib.sha256(original.read_bytes()).hexdigest()
        with zipfile.ZipFile(original) as archive:
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
        changed = b'FICTITIOUS-TAMPER'
        manifest['README.md'] = hashlib.sha256(changed).hexdigest()
        altered = self.rewrite(original, changes={'README.md': changed, 'SOURCE_MANIFEST.json': json.dumps(manifest).encode()})
        # Internal consistency alone cannot authenticate origin.
        exporter.verify_phase2c2(altered)
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(altered, expected_sha256=digest)

    def test_invalid_digest_and_release_metadata_rejected(self):
        output = self.bundle()
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(output, expected_sha256='invalid')
        with zipfile.ZipFile(output) as archive:
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
        info = {**exporter.RELEASE_INFO, 'ubuntu_validation': 'approved'}
        content = json.dumps(info).encode()
        manifest['RELEASE_INFO.json'] = hashlib.sha256(content).hexdigest()
        altered = self.rewrite(output, changes={'RELEASE_INFO.json': content, 'SOURCE_MANIFEST.json': json.dumps(manifest).encode()})
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(altered)

    def test_verification_is_read_only(self):
        output = self.bundle()
        before = output.read_bytes(), output.stat().st_mtime_ns
        exporter.verify_phase2c2(output)
        self.assertEqual((output.read_bytes(), output.stat().st_mtime_ns), before)

    def test_archive_symlink_member_is_rejected(self):
        original = self.bundle()
        output = self.directory / 'linked.zip'
        with zipfile.ZipFile(original) as source, zipfile.ZipFile(output, 'x') as target:
            for name in source.namelist():
                if name == 'README.md':
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = 0o120777 << 16
                    target.writestr(info, source.read(name))
                else:
                    target.writestr(name, source.read(name))
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(output)

    def test_release_and_manifest_budgets_are_enforced(self):
        original = self.bundle()
        with patch.object(exporter, 'MAX_RELEASE_BYTES', 16):
            with self.assertRaises(ValueError):
                exporter.verify_phase2c2(original)
            with self.assertRaises(ValueError):
                exporter.export_lab(ROOT, self.directory / 'oversized.zip', phase2c2=True)
        with patch.object(exporter, 'MAX_MANIFEST_BYTES', 16), self.assertRaises(ValueError):
            exporter.verify_phase2c2(original)
        self.assertFalse((self.directory / 'oversized.zip').exists())

    def test_api_mode_conflict_does_not_publish(self):
        output = self.directory / 'conflicting.zip'
        with self.assertRaises(ValueError):
            exporter.export_lab(ROOT, output, phase2b=True, phase2c2=True)
        self.assertFalse(output.exists())

    def test_legacy_2a_and_2b_selections_remain_exact(self):
        for phase2b in (False, True):
            output = self.directory / ('2b.zip' if phase2b else '2a.zip')
            selected = exporter.FILES + (exporter.PHASE2B_FILES if phase2b else ())
            self.assertEqual(exporter.export_lab(ROOT, output, phase2b=phase2b), len(selected))
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(set(archive.namelist()), set(selected) | {'SOURCE_MANIFEST.json'})
                self.assertNotIn('RELEASE_INFO.json', archive.namelist())
                self.assertNotIn('src/berga_sentinel/agent/delivery.py', archive.namelist())

    def test_cli_modes_mutually_exclusive_and_verify_does_not_export(self):
        with patch.object(sys, 'argv', ['export', '--output', str(self.directory / 'unused'), '--phase2b', '--phase2c2']), \
             redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            exporter.main()
        output = self.bundle()
        with patch.object(sys, 'argv', ['export', '--output', str(output), '--phase2c2', '--verify']), \
             patch.object(exporter, 'export_lab', side_effect=AssertionError('No write')), redirect_stdout(io.StringIO()) as printed:
            exporter.main()
        self.assertEqual(json.loads(printed.getvalue())['ubuntu_validation'], 'pending')

    def test_supported_runtime_and_dependency_security_floors(self):
        metadata = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        self.assertEqual(metadata['project']['requires-python'], '>=3.11')
        self.assertEqual(metadata['project']['dependencies'], ['reportlab>=4.0', 'Pillow>=13.0.0'])
        optional = metadata['project']['optional-dependencies']
        for name in ('backend-mtls', 'mtls-lab', 'mtls-lab-test'):
            self.assertIn('cryptography>=50.0.2,<51', optional[name])
            self.assertNotIn('cryptography>=43,<46', optional[name])
        self.assertEqual(optional['backend-mtls'], ['fastapi>=0.115,<1', 'cryptography>=50.0.2,<51', 'uvicorn>=0.30,<1'])
        self.assertEqual(optional['mtls-lab'], optional['backend-mtls'])
        self.assertEqual(optional['mtls-lab-test'], ['fastapi>=0.115,<1', 'cryptography>=50.0.2,<51', 'httpx>=0.28,<1'])
        self.assertEqual(optional['backend'], ['fastapi>=0.115,<1'])
        self.assertEqual(optional['backend-test'], ['fastapi>=0.115,<1', 'httpx>=0.28,<1'])
        self.assertEqual(optional['dev'], ['coverage>=7.6', 'pip-audit>=2.10.1', 'filelock>=4.3.3'])

    def test_extracted_entrypoint_imports_without_collection_or_server(self):
        output = self.bundle()
        directory = self.directory / 'extracted'
        with zipfile.ZipFile(output) as archive:
            archive.extractall(directory)  # self-produced, verified allowlist only, in fresh temporary root
        original = {name: value for name, value in sys.modules.items() if name == 'berga_sentinel' or name.startswith('berga_sentinel.')}
        for name in original:
            sys.modules.pop(name)
        sys.path.insert(0, str(directory / 'src'))
        try:
            for name in ('berga_sentinel.agent.__main__', 'berga_sentinel.backend.api',
                         'berga_sentinel.agent.transport.https', 'berga_sentinel.mtls_lab.windows_probe'):
                module = importlib.import_module(name)
                self.assertTrue(Path(module.__file__).is_relative_to(directory))
        finally:
            sys.path.pop(0)
            for name in list(sys.modules):
                if name == 'berga_sentinel' or name.startswith('berga_sentinel.'):
                    sys.modules.pop(name)
            sys.modules.update(original)


if __name__ == '__main__':
    unittest.main()
