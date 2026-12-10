"""Offline installed-wheel gate with no src/ tree and explicit import-origin proof.

Use the already resolved environment for public dependencies. Install only the
local project wheel into a fresh isolated target, never into the active runtime.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wheel-dir', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = args.out.resolve()
    if not output.is_relative_to(root.parent.resolve()):
        parser.error('Output must remain in the isolated checkout area')
    wheels = list(args.wheel_dir.glob('berga_sentinel-*.whl'))
    if len(wheels) != 1:
        parser.error('Exactly one project wheel required')
    output.mkdir(parents=True, exist_ok=False)
    target, harness = output / 'installed', output / 'harness'
    harness.mkdir()
    for name in ('tests', 'frontend', 'lab', 'packaging', 'deploy'):
        shutil.copytree(root / name, harness / name, ignore=shutil.ignore_patterns('__pycache__'))
    env = os.environ.copy()
    env.update(PYTHONPATH=str(target), PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1')
    subprocess.run([sys.executable, '-B', '-m', 'pip', '--disable-pip-version-check', 'install',
                    '--no-index', '--no-deps', '--target', str(target), str(wheels[0].resolve())], check=True, env=env)
    proof = """from pathlib import Path
import json
import berga_sentinel
from berga_sentinel.backend import dashboard_api, gateway_api, analysis
from importlib.resources import files
root=Path(berga_sentinel.__file__).resolve().parent
assert root.parent==Path(TARGET).resolve(), 'Source shadowing'
assert all(Path(m.__file__).resolve().is_relative_to(root) for m in (dashboard_api,gateway_api,analysis))
assert all(files('berga_sentinel.backend').joinpath('web',n).is_file() for n in ('app.js','core.js','style.css','index.html'))
a=analysis.CentralRiskAnalyzer(None)
print(json.dumps({'import_root':str(root),'analysis_id':a.analysis_id,'assets':True}))
""".replace('TARGET', repr(str(target)))
    result = subprocess.run([sys.executable, '-B', '-c', proof], cwd=harness, env=env, check=True, capture_output=True, text=True)
    (output / 'import-proof.json').write_text(result.stdout, encoding='utf-8')
    for pattern in ('test_backend*.py', 'test_historical_identifiers.py', 'test_agent_runner.py', 'test_gateway_recovery.py', 'test_distribution_manager.py'):
        path = output / (pattern.replace('*','all') + '.log')
        with path.open('w', encoding='utf-8') as log:
            status = subprocess.run([sys.executable, '-B', 'tests/run_offline.py', '--pattern', pattern],
                                    cwd=harness, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        if status:
            # Show the failing tests in the CI log; the log file is not uploaded.
            lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
            start = next((i for i, line in enumerate(lines) if line.startswith(('FAIL:', 'ERROR:'))), max(0, len(lines) - 80))
            print('\n'.join(lines[start:start + 400]))
            raise SystemExit(f'Installed-wheel gate failed: {pattern}')
    print('Installed-wheel gates passed with no source tree')


if __name__ == '__main__':
    main()
