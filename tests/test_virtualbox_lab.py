"""Source-transfer and deployment planning tests, without VM or system operations."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
spec = importlib.util.spec_from_file_location('lab_export', ROOT / 'lab/mtls/export-lab.py')
exporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exporter)

from berga_sentinel.mtls_lab import deployment


class TransferTests(unittest.TestCase):
    def test_export_contains_only_allowlisted_source_and_matching_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'fictitious-code.zip'
            self.assertEqual(exporter.export_lab(ROOT, output), len(exporter.FILES))
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(set(archive.namelist()), set(exporter.FILES) | {'SOURCE_MANIFEST.json'})
                manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
                for name, digest in manifest.items():
                    self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), digest)
                    self.assertNotIn('backend/', name)
                    self.assertNotIn('collectors/', name)
                    self.assertNotIn('runtime.py', name)
                    self.assertNotIn('..', name)
                    self.assertNotIn(Path(name).suffix, {'.pem', '.key', '.pfx', '.csr', '.sqlite3', '.log'})

    def test_export_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'existing.zip'
            output.write_bytes(b'original')
            with self.assertRaises(FileExistsError):
                exporter.export_lab(ROOT, output)
            self.assertEqual(output.read_bytes(), b'original')

    def test_windows_line_endings_are_normalized(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            for name in exporter.FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'FICTITIOUS\r\nSOURCE\r\n')
            (root / 'private.key.pem').write_bytes(b'FICTITIOUS-EXCLUDED')
            output = Path(temporary) / 'source.zip'
            exporter.export_lab(root, output)
            with zipfile.ZipFile(output) as archive:
                self.assertNotIn('private.key.pem', archive.namelist())
                for name in exporter.FILES:
                    if Path(name).suffix in {'.sh', '.service', '.template'}:
                        self.assertEqual(archive.read(name), b'FICTITIOUS\nSOURCE\n')

    def test_missing_source_does_not_publish_partial_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'partial.zip'
            with self.assertRaises(FileNotFoundError):
                exporter.export_lab(Path(temporary), output)
            self.assertFalse(output.exists())


class RepeatableConfigTests(unittest.TestCase):
    def test_renderer_identical_repeat_is_noop_and_divergence_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'nginx.conf'
            args = ['render', '--template', str(ROOT / 'lab/mtls/nginx.conf.template'),
                    '--output', str(output), '--server-ip', '192.168.56.10',
                    '--lan-cidr', '192.168.56.0/24']
            with patch.object(sys, 'argv', args):
                deployment.main()
            original, stat = output.read_bytes(), output.stat()
            with patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
                deployment.main()
            self.assertEqual(output.stat().st_mtime_ns, stat.st_mtime_ns)
            self.assertEqual(output.read_bytes(), original)
            changed = [arg.replace('192.168.56.10', '192.168.56.11') for arg in args]
            with patch.object(sys, 'argv', changed), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                deployment.main()
            self.assertEqual(output.read_bytes(), original)

    def test_shell_mutations_follow_explicit_console_confirmation(self):
        scripts = {
            'prepare-firewall.sh': ('APPLY FIREWALL', 'ufw default deny incoming'),
            'install-ubuntu.sh': ('INSTALL LAB', 'useradd --system'),
            'prepare-ubuntu.sh': ('PREPARE UBUNTU', 'apt-get update'),
        }
        for name, (confirmation, mutation) in scripts.items():
            content = (ROOT / 'lab/mtls' / name).read_text()
            with self.subTest(script=name):
                self.assertIn('--apply', content)
                self.assertIn('</dev/tty', content)
                self.assertLess(content.index('read -r -p'), content.index(mutation))
                self.assertLess(content.index('== ' + "'" + confirmation + "'"), content.index(mutation))
                self.assertNotIn('ufw reset', content)
                self.assertNotIn('systemctl start', content)
                self.assertNotIn('systemctl restart', content)
                self.assertNotIn('systemctl enable', content)

    def test_repeated_install_and_firewall_detect_drift_without_overwrite(self):
        installer = (ROOT / 'lab/mtls/install-ubuntu.sh').read_text()
        firewall = (ROOT / 'lab/mtls/prepare-firewall.sh').read_text()
        self.assertIn('cmp -s', installer)
        self.assertIn('[[ -e "${targets[$index]}" ]] && continue', installer)
        self.assertIn('firewall-state.sha256', firewall)
        self.assertIn('No changes.', firewall)
        self.assertIn('no automatic reset or repair', firewall)

    def test_probe_service_cannot_listen_on_tcp_or_start_ingestion(self):
        unit = (ROOT / 'lab/mtls/berga-mtls-lab.service').read_text()
        self.assertIn('RestrictAddressFamilies=AF_UNIX', unit)
        self.assertIn('--uds /run/berga-mtls-lab/api.sock', unit)
        self.assertNotIn('backend.api', unit)
        self.assertNotIn('--host', unit)
