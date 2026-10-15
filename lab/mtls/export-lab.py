"""Export only reviewed source files, never PKI, SQLite, logs or local artifacts."""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zipfile


FILES = (
    'pyproject.toml', 'README.md', '.gitattributes',
    'docs/MTLS_LAB.md', 'docs/VIRTUALBOX_LAB.md',
    'src/berga_sentinel/__init__.py',
    'src/berga_sentinel/mtls_lab/__init__.py',
    'src/berga_sentinel/mtls_lab/api.py',
    'src/berga_sentinel/mtls_lab/pki.py',
    'src/berga_sentinel/mtls_lab/deployment.py',
    'src/berga_sentinel/mtls_lab/windows_probe.py',
    'src/berga_sentinel/agent/__init__.py',
    'src/berga_sentinel/agent/models/__init__.py',
    'src/berga_sentinel/agent/local_storage.py',
    'src/berga_sentinel/agent/transport/__init__.py',
    'src/berga_sentinel/agent/transport/winhttp.py',
    'lab/mtls/nginx.conf.template', 'lab/mtls/berga-mtls-lab.service',
    'lab/mtls/prepare-firewall.sh', 'lab/mtls/install-ubuntu.sh',
    'lab/mtls/prepare-ubuntu.sh', 'lab/mtls/Create-ClientRequest.ps1',
    'lab/mtls/Install-ClientCertificate.ps1', 'lab/mtls/export-lab.py',
)

PHASE2B_FILES = (
    'src/berga_sentinel/backend/__init__.py', 'src/berga_sentinel/backend/api.py',
    'src/berga_sentinel/backend/models.py', 'src/berga_sentinel/backend/storage.py',
    'src/berga_sentinel/backend/ingestion.py', 'src/berga_sentinel/backend/migrations.py',
    'src/berga_sentinel/backend/registry.py', 'src/berga_sentinel/backend/authentication.py',
    'src/berga_sentinel/backend/authenticated_storage.py',
    'src/berga_sentinel/agent/transport/https.py', 'src/berga_sentinel/mtls_lab/send_fixture.py',
    'lab/mtls/nginx-phase2b.conf.template', 'lab/mtls/phase2b.service.conf',
    'docs/PHASE_2B.md',
)

# Reviewed explicit source allowlist: no directory walk or local configuration.
# Legacy FILES/PHASE2B_FILES and their export behavior are intentionally unchanged.
PHASE2C2_FILES = (
    '.gitattributes', 'README.md', 'pyproject.toml',
    'docs/AGENT_WINDOWS_READINESS.md', 'docs/BACKEND_INGESTION.md',
    'docs/DEVELOPMENT_JOURNEY.md', 'docs/MTLS_LAB.md', 'docs/PHASE_2B.md',
    'docs/PHASE_2C_1.md', 'docs/PHASE_2C_2.md', 'docs/PHASE_2C_2_RELEASE.md', 'docs/PHASE_2C_3.md',
    'docs/SENTINEL_AGENT.md', 'docs/SENTINEL_AGENT_REVIEW.md', 'docs/VIRTUALBOX_LAB.md',
    'lab/mtls/export-lab.py', 'lab/mtls/berga-mtls-lab.service',
    'lab/mtls/nginx-phase2b.conf.template', 'lab/mtls/phase2b.service.conf',
    'src/berga_sentinel/__init__.py', 'src/berga_sentinel/__main__.py',
    'src/berga_sentinel/agent/__init__.py', 'src/berga_sentinel/agent/__main__.py',
    'src/berga_sentinel/agent/collectors/__init__.py',
    'src/berga_sentinel/agent/collectors/queries.py',
    'src/berga_sentinel/agent/collectors/software_diagnostics.py',
    'src/berga_sentinel/agent/collectors/software_query.py',
    'src/berga_sentinel/agent/collectors/windows.py',
    'src/berga_sentinel/agent/config/__init__.py',
    'src/berga_sentinel/agent/delivery.py', 'src/berga_sentinel/agent/doctor.py',
    'src/berga_sentinel/agent/local_storage.py',
    'src/berga_sentinel/agent/logging/__init__.py',
    'src/berga_sentinel/agent/models/__init__.py',
    'src/berga_sentinel/agent/policy.py', 'src/berga_sentinel/agent/privileges.py',
    'src/berga_sentinel/agent/queue.py', 'src/berga_sentinel/agent/queue_security.py',
    'src/berga_sentinel/agent/queued_delivery.py',
    'src/berga_sentinel/agent/runtime.py',
    'src/berga_sentinel/agent/transport/__init__.py',
    'src/berga_sentinel/agent/transport/https.py',
    'src/berga_sentinel/agent/transport/winhttp.py',
    'src/berga_sentinel/agent/validation.py', 'src/berga_sentinel/agent_evidence.py',
    'src/berga_sentinel/app.py', 'src/berga_sentinel/backend/__init__.py',
    'src/berga_sentinel/backend/api.py', 'src/berga_sentinel/backend/authenticated_storage.py',
    'src/berga_sentinel/backend/authentication.py', 'src/berga_sentinel/backend/ingestion.py',
    'src/berga_sentinel/backend/migrations.py', 'src/berga_sentinel/backend/models.py',
    'src/berga_sentinel/backend/registry.py', 'src/berga_sentinel/backend/storage.py',
    'src/berga_sentinel/checks.py', 'src/berga_sentinel/client_log.py',
    'src/berga_sentinel/comparison.py', 'src/berga_sentinel/config.py',
    'src/berga_sentinel/data/README.md', 'src/berga_sentinel/data/oui.csv',
    'src/berga_sentinel/evidence.py', 'src/berga_sentinel/fingerprints.py',
    'src/berga_sentinel/history.py', 'src/berga_sentinel/inventory.py',
    'src/berga_sentinel/logging_config.py', 'src/berga_sentinel/models.py',
    'src/berga_sentinel/mtls_lab/__init__.py', 'src/berga_sentinel/mtls_lab/api.py',
    'src/berga_sentinel/mtls_lab/deployment.py', 'src/berga_sentinel/mtls_lab/pki.py',
    'src/berga_sentinel/mtls_lab/send_fixture.py',
    'src/berga_sentinel/mtls_lab/windows_probe.py',
    'src/berga_sentinel/neighbors.py', 'src/berga_sentinel/network_interface.py',
    'src/berga_sentinel/oui.py', 'src/berga_sentinel/output_layout.py',
    'src/berga_sentinel/pipeline.py', 'src/berga_sentinel/presentation.py',
    'src/berga_sentinel/reporting.py', 'src/berga_sentinel/risk.py',
    'src/berga_sentinel/rule_engine.py', 'src/berga_sentinel/rules.py',
    'src/berga_sentinel/scanner.py', 'src/berga_sentinel/service_catalog.py',
    'src/berga_sentinel/service_fingerprint.py', 'src/berga_sentinel/ui.py',
)
MAX_RELEASE_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
RELEASE_INFO = {
    'phase': '2C.2', 'purpose': 'local_review_only', 'canonical_source': 'src/',
    'cryptography_evaluated': '50.0.2', 'evaluation_platform': 'Windows CPython 3.14.7 x64',
    'ubuntu_validation': 'pending', 'automatic_deployment': False,
    'extensions': ['2C.3'], 'local_queue_schema': 1,
    'features': ['explicit_collect_send', 'persistent_snapshot_queue', 'explicit_collect_queue'],
    'queue_contract': 'docs/PHASE_2C_3.md',
}


def _export_phase2c2(root: Path, output: Path):
    root, output = Path(root).resolve(), Path(output)
    if output.exists():
        raise FileExistsError('Historical release must remain untouched')
    entries = {}
    for relative in PHASE2C2_FILES:
        parts = Path(relative).parts
        if any(root.joinpath(*parts[:i]).is_symlink() for i in range(1, len(parts) + 1)):
            raise ValueError('Unsafe source path')
        path = root / relative
        if not path.resolve().is_relative_to(root):
            raise ValueError('Unsafe source path')
        if path.stat().st_size > MAX_RELEASE_BYTES:
            raise ValueError('Source exceeds release budget')
        content = path.read_bytes()
        if path.suffix in {'.sh', '.service', '.template', '.conf'}:
            content = content.replace(b'\r\n', b'\n')
        entries[relative] = content
    # The legacy allowlist is frozen. Refuse contemporary source that needs
    # newer modules rather than publishing an incomplete 2C.2 archive.
    require_import_closure(entries)
    entries['RELEASE_INFO.json'] = json.dumps(RELEASE_INFO, sort_keys=True, indent=2).encode('utf-8')
    if sum(map(len, entries.values())) > MAX_RELEASE_BYTES:
        raise ValueError('Release exceeds budget')
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in entries.items()}
    entries['SOURCE_MANIFEST.json'] = json.dumps(manifest, sort_keys=True, indent=2).encode('utf-8')
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.berga-release-', delete=False) as stream:
            temporary = Path(stream.name)
        with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        verify_phase2c2(temporary)
        with temporary.open('r+b') as stream:
            os.fsync(stream.fileno())
        if os.name == 'nt':
            os.rename(temporary, output)  # refuses existing targets on Windows
        else:
            os.link(temporary, output)  # atomic exclusive publication on POSIX
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return len(manifest)


def require_import_closure(entries):
    """Fail closed for static internal imports, including from-package aliases.

    Requires regular packages; implicit namespaces and unresolved wildcard exports
    are outside this archive contract. Dynamic imports require separate review.
    """
    files = {name[4:-3].replace('/', '.'): content for name, content in entries.items()
             if name.startswith('src/') and name.endswith('.py')}
    modules = {}; symbols = {}
    for name, content in files.items():
        module = name[:-9] if name.endswith('.__init__') else name
        try:
            tree = ast.parse(content.decode('utf-8-sig'), feature_version=(3, 10))
        except (SyntaxError, UnicodeError):
            raise ValueError('Source is incompatible with the versioned contract') from None
        modules[module] = (tree, name.endswith('.__init__'))
        declared = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                declared.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    declared.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))
            elif isinstance(node, ast.Import):
                declared.update(a.asname or a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                package = module if name.endswith('.__init__') else module.rsplit('.', 1)[0]
                try:
                    target = importlib.util.resolve_name('.' * node.level + (node.module or ''), package) if node.level else node.module
                except (ImportError, ValueError):
                    raise ValueError('Invalid relative import in versioned source') from None
                # An import from this same package does not prove the alias exists.
                if target != module:
                    declared.update(a.asname or a.name for a in node.names if a.name != '*')
        symbols[module] = declared
    def require(target):
        if target not in modules:
            raise ValueError('Source imports exceed the versioned allowlist; Internal module absent from versioned allowlist: ' + target)
        parts = target.split('.')
        for i in range(1, len(parts)):
            parent = '.'.join(parts[:i])
            if parent not in modules or not modules[parent][1]:
                raise ValueError('Source imports exceed the versioned allowlist; Internal package absent from versioned allowlist: ' + parent)
    for module, (tree, is_package) in modules.items():
        require(module)
        package = module if is_package else module.rsplit('.', 1)[0]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == 'berga_sentinel' or alias.name.startswith('berga_sentinel.'):
                        require(alias.name)
            elif isinstance(node, ast.ImportFrom):
                try:
                    target = importlib.util.resolve_name('.' * node.level + (node.module or ''), package) if node.level else node.module
                except (ImportError, ValueError):
                    raise ValueError('Invalid relative import in versioned source') from None
                if target and (target == 'berga_sentinel' or target.startswith('berga_sentinel.')):
                    require(target)
                    for alias in node.names:
                        if alias.name == '*':
                            raise ValueError('Wildcard internal imports require explicit reviewed exports')
                        child = target + '.' + alias.name
                        if child in modules:
                            require(child)
                        elif alias.name not in symbols[target]:
                            raise ValueError('Source imports exceed the versioned allowlist; Internal submodule or symbol absent from versioned allowlist: ' + child)


def _strict_mapping(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('Duplicate JSON key')
        result[name] = value
    return result


def verify_phase2c2(path: Path, *, expected_sha256=None):
    """Read-only verification; an external trusted archive hash authenticates this copy."""
    if expected_sha256 is not None and not re.fullmatch('[0-9a-fA-F]{64}', expected_sha256):
        raise ValueError('Invalid expected SHA-256')
    with Path(path).open('rb') as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    archive_digest = digest.hexdigest()
    if expected_sha256 is not None and archive_digest != expected_sha256.lower():
        raise ValueError('Archive SHA-256 mismatch')
    expected_names = set(PHASE2C2_FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)) or set(names) != expected_names:
            raise ValueError('Archive files differ from reviewed allowlist')
        if any(info.is_dir() or stat.S_ISLNK(info.external_attr >> 16) or info.flag_bits & 1 for info in infos):
            raise ValueError('Unsafe archive member')
        if sum(info.file_size for info in infos) > MAX_RELEASE_BYTES + MAX_MANIFEST_BYTES:
            raise ValueError('Archive exceeds budget')
        if archive.getinfo('SOURCE_MANIFEST.json').file_size > MAX_MANIFEST_BYTES:
            raise ValueError('Manifest exceeds budget')
        content = archive.read('SOURCE_MANIFEST.json')
        manifest = json.loads(content, object_pairs_hook=_strict_mapping)
        if not isinstance(manifest, dict) or set(manifest) != expected_names - {'SOURCE_MANIFEST.json'}:
            raise ValueError('Manifest files differ from reviewed allowlist')
        for name, expected in manifest.items():
            if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
                raise ValueError('Invalid manifest digest')
            if hashlib.sha256(archive.read(name)).hexdigest() != expected:
                raise ValueError('Content SHA-256 mismatch: ' + name)
        info = json.loads(archive.read('RELEASE_INFO.json'), object_pairs_hook=_strict_mapping)
        if info != RELEASE_INFO:
            raise ValueError('Release metadata mismatch')
    return {'phase': '2C.2', 'files': len(manifest), 'archive_sha256': archive_digest,
            'manifest_sha256': hashlib.sha256(content).hexdigest(), 'ubuntu_validation': 'pending'}


def export_lab(root: Path, output: Path, *, phase2b=False, phase2c2=False):
    if phase2b and phase2c2:
        raise ValueError('Select one export mode')
    if phase2c2:
        return _export_phase2c2(root, output)
    root, output = Path(root).resolve(), Path(output)
    entries = {}
    for relative in FILES + (PHASE2B_FILES if phase2b else ()):
        path = root / relative
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError('Unsafe source path')
        content = path.read_bytes()
        # Windows checkout must not break Bash/systemd/NGINX on Linux.
        if path.suffix in {'.sh', '.service', '.template', '.conf'}:
            content = content.replace(b'\r\n', b'\n')
        entries[relative] = content
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in entries.items()}
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for relative, content in entries.items():
            archive.writestr(relative, content)
        archive.writestr('SOURCE_MANIFEST.json', json.dumps(manifest, sort_keys=True, indent=2))
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--phase2b', action='store_true', help='Explicit reviewed authenticated-ingestion source bundle')
    modes.add_argument('--phase2c2', action='store_true', help='Complete reviewed 2C.2 source release, not an installer')
    parser.add_argument('--verify', action='store_true', help='Read-only verification of a --phase2c2 archive')
    parser.add_argument('--expected-sha256', help='Trusted archive digest, only with --verify')
    args = parser.parse_args()
    if args.verify:
        if not args.phase2c2:
            parser.error('--verify requires --phase2c2')
        print(json.dumps(verify_phase2c2(args.output, expected_sha256=args.expected_sha256), sort_keys=True))
        return
    if args.expected_sha256 is not None:
        parser.error('--expected-sha256 requires --verify')
    root = Path(__file__).resolve().parents[2]
    print(f'Exported {export_lab(root, args.output, phase2b=args.phase2b, phase2c2=args.phase2c2)} source files; no certificates, private configuration or databases.')


if __name__ == '__main__':
    main()
