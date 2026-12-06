"""Explicit offline E2E from a newly exported source-only candidate in a temp root."""
import argparse
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dependency-path', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location('operational_export', root / 'lab/mtls/export-phase2c3.py')
    exporter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(exporter)
    temporary_root = root / '.test-tmp'
    temporary_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='berga-worker-reproduction-', dir=temporary_root) as directory:
        work = Path(directory)
        archive_path = work / 'FICTITIOUS-source-candidate.zip'
        result = exporter.export(root, archive_path)
        exporter.verify(archive_path, expected_sha256=result['archive_sha256'])
        extracted = work / 'checkout'
        with zipfile.ZipFile(archive_path) as archive:
            archive.extractall(extracted)  # self-produced, verified fixed allowlist
        command = [sys.executable, '-B', str(extracted / 'tests/run_offline.py'),
                   '--pattern', 'test_backend_end_to_end.py']
        if args.dependency_path:
            command += ['--dependency-path', str(args.dependency_path.resolve(strict=True))]
        # No shell, no deployment or installed dependency changes. The child
        # runner blocks external connections/collection and uses synthetic PKI.
        completed = subprocess.run(command, cwd=extracted, timeout=120, check=False)
        return completed.returncode


if __name__ == '__main__':
    raise SystemExit(main())
