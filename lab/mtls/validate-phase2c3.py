"""Verify and test a sealed candidate in temporary staging, without installation."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', required=True, type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--temp-root', required=True, type=Path, help='Existing writable scratch parent')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('candidate_verifier', Path(__file__).with_name('export-phase2c3.py'))
    exporter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(exporter)
    integrity = exporter.verify(args.archive, expected_sha256=args.sha256)
    with tempfile.TemporaryDirectory(dir=args.temp_root, prefix='berga-2c3-validated-') as directory:
        staging = Path(directory) / 'source'
        scratch = Path(directory) / 'scratch'
        staging.mkdir()
        scratch.mkdir()
        # Only the exact allowlist, duplicate/symlink/size checks and trusted hash
        # above permit extraction. No source from the existing working tree is used.
        with zipfile.ZipFile(args.archive) as archive:
            archive.extractall(staging)
        sys.path.insert(0, str(staging / 'src'))
        tempfile.tempdir = str(scratch)
        loader = unittest.defaultTestLoader
        suite = unittest.TestSuite()
        def flatten(node):
            if isinstance(node, unittest.TestSuite):
                for child in node:
                    yield from flatten(child)
            else:
                yield node
        for pattern in ('test_phase2c_package.py', 'test_phase2c_homologation.py',
                        'test_phase2c_backoff.py', 'test_phase2c_retry.py', 'test_selective_integration.py'):
            for case in flatten(loader.discover(str(staging / 'tests'), pattern=pattern)):
                # Reference source is intentionally not shipped as an ignored
                # worktree. Its separate checkout-only test is not part of this gate.
                if not case.id().endswith('.test_preserved_legacy_source_refuses_v2_before_recovery'):
                    suite.addTest(case)
        result = unittest.TextTestRunner(verbosity=1).run(suite)
        summary = {**integrity, 'python': sys.version.split()[0], 'platform': sys.platform,
                   'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
                   'skips': len(result.skipped), 'installation_performed': False,
                   'excluded_gate': 'preserved_legacy_source_checkout_only'}
        print(json.dumps(summary, sort_keys=True))
        return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == '__main__':
    raise SystemExit(main())
