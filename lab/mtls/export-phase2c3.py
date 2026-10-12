"""New 2C.3 source-only candidate; legacy export modes/artifacts remain untouched."""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('_berga_legacy_export', Path(__file__).with_name('export-lab.py'))
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)

FILES = legacy.PHASE2C2_FILES + (
    'src/berga_sentinel/agent/retry.py',
    'lab/mtls/export-phase2c3.py', 'lab/mtls/validate-phase2c3.py', 'lab/mtls/ack-loss-lab.py',
    'docs/PHASE_2C_3_RETRY.md', 'docs/PHASE_2C_3_BACKOFF.md',
    'docs/PHASE_2C_3_HOMOLOGATION.md', 'docs/PHASE_2C_3_PACKAGE.md',
    'tests/test_agent.py', 'tests/test_agent_review.py', 'tests/test_phase2c_queue.py',
    'tests/test_phase2c_contract.py', 'tests/test_phase2c_retry.py', 'tests/test_phase2c_backoff.py',
    'tests/test_selective_integration.py', 'tests/test_backend_storage.py', 'tests/test_backend_ingestion.py',
    'tests/test_phase2c_homologation.py', 'tests/test_phase2c_package.py',
)
INFO = {
    'phase': '2C.3', 'purpose': 'local_homologation_candidate', 'canonical_source': 'src/',
    'automatic_deployment': False, 'network_homologation': 'pending', 'ubuntu_validation': 'pending',
    'requires_python': '>=3.10', 'syntax_checked_minimum': '3.10',
    'queue_schemas_read': [1, 2], 'local_queue_schema_after_retry_activation': 2,
    'queue_downgrade': 'unsupported', 'backend_schema_change': False,
    'features': ['persistent_snapshot_queue', 'retry-queue', 'bounded_exponential_backoff',
                 'persistent_attempt_budget', 'authenticated_ack_validation'],
    'lab_ack_injector': 'lab/mtls/ack-loss-lab.py', 'lab_injector_activation': 'explicit_fictitious_only',
    'dependencies': 'pyproject.toml', 'installation': 'manual_after_authorization',
    'queue_contract': 'docs/PHASE_2C_3_BACKOFF.md',
}
MAX_BYTES = 32 * 1024 * 1024


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def verify(path, *, expected_sha256=None):
    if expected_sha256 is not None and not re.fullmatch('[0-9a-fA-F]{64}', expected_sha256):
        raise ValueError('Invalid trusted SHA-256')
    digest = sha256(path)
    if expected_sha256 is not None and digest != expected_sha256.lower():
        raise ValueError('Archive SHA-256 mismatch')
    names = set(FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) != len(names) or {m.filename for m in members} != names:
            raise ValueError('Archive differs from reviewed allowlist')
        if any(m.is_dir() or stat.S_ISLNK(m.external_attr >> 16) or m.flag_bits & 1 for m in members):
            raise ValueError('Unsafe ZIP member')
        if sum(m.file_size for m in members) > MAX_BYTES or archive.getinfo('SOURCE_MANIFEST.json').file_size > 65536:
            raise ValueError('Archive exceeds budget')
        manifest_bytes = archive.read('SOURCE_MANIFEST.json')
        manifest = json.loads(manifest_bytes, object_pairs_hook=legacy._strict_mapping)
        if not isinstance(manifest, dict) or set(manifest) != names - {'SOURCE_MANIFEST.json'}:
            raise ValueError('Manifest differs from allowlist')
        for name, expected in manifest.items():
            if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
                raise ValueError('Invalid file digest')
            content = archive.read(name)
            if hashlib.sha256(content).hexdigest() != expected:
                raise ValueError('Content SHA-256 mismatch')
            if name.endswith('.py'):
                ast.parse(content.decode('utf-8-sig'), filename=name, feature_version=(3, 10))
        info = json.loads(archive.read('RELEASE_INFO.json'), object_pairs_hook=legacy._strict_mapping)
        if info != INFO:
            raise ValueError('Release metadata mismatch')
    return {'phase': '2C.3', 'files': len(manifest), 'archive_sha256': digest,
            'manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(), 'network_homologation': 'pending'}


def export(root, output):
    root, output = Path(root).resolve(), Path(output)
    if output.exists():
        raise FileExistsError('Existing candidate must remain untouched')
    entries = {}
    for name in FILES:
        path = root / name
        if any(root.joinpath(*Path(name).parts[:i]).is_symlink() for i in range(1, len(Path(name).parts) + 1)):
            raise ValueError('Unsafe source path')
        if not path.resolve().is_relative_to(root) or not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError('Unsafe source file')
        if path.stat().st_size > MAX_BYTES:
            raise ValueError('Source exceeds budget')
        content = path.read_bytes()
        if path.suffix in {'.sh', '.service', '.template', '.conf'}:
            content = content.replace(b'\r\n', b'\n')
        entries[name] = content
    entries['RELEASE_INFO.json'] = json.dumps(INFO, sort_keys=True, indent=2).encode('utf-8')
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in entries.items()}
    entries['SOURCE_MANIFEST.json'] = json.dumps(manifest, sort_keys=True, indent=2).encode('utf-8')
    if sum(map(len, entries.values())) > MAX_BYTES:
        raise ValueError('Candidate exceeds budget')
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.berga-2c3-', delete=False) as stream:
            temporary = Path(stream.name)
        with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                member = zipfile.ZipInfo(name, date_time=(2026, 10, 10, 0, 0, 0))
                member.compress_type = zipfile.ZIP_DEFLATED
                member.external_attr = 0o100644 << 16
                archive.writestr(member, content)
        verify(temporary)
        with temporary.open('r+b') as stream:
            os.fsync(stream.fileno())
        if os.name == 'nt':
            os.rename(temporary, output)
        else:
            os.link(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return verify(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--expected-sha256')
    args = parser.parse_args()
    if args.expected_sha256 and not args.verify:
        parser.error('--expected-sha256 requires --verify')
    result = verify(args.output, expected_sha256=args.expected_sha256) if args.verify else export(ROOT, args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
