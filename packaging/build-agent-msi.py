"""Build the Windows agent MSI (agent + network auditor + scheduled task) on Windows.

Needs a 64-bit CPython (same minor version as the agent is tested with, 3.12 by
default) to embed, and WiX Toolset 5 (`dotnet tool install --global wix --version 5.0.2`,
MS-RL licence, no fee). With the four --codesign-* options the PowerShell script
inside the package and the MSI itself are Authenticode-signed with the private
Sentinel signing CA (packaging/CodeSigning.ps1, docs/CODE_SIGNING.md).

    python packaging/build-agent-msi.py --out dist-msi --python-base C:\\Python312
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

VERSION = '0.2.0rc1'
MSI_VERSION = '0.2.0'  # MSI ProductVersion is numeric only
ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def distributions():
    spec = importlib.util.spec_from_file_location('build_distributions', ROOT / 'packaging/build-distributions.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stage_runtime(python_base, runtime):
    """Embedded CPython without pip, tests, IDLE or Tk; the ._pth file keeps it isolated."""
    dlls = [p.name for p in python_base.glob('python3*.dll') if p.name != 'python3.dll']
    if len(dlls) != 1:
        raise ValueError('python-base must be one 64-bit CPython installation')
    runtime.mkdir(parents=True)
    for name in ('python.exe', dlls[0], 'python3.dll', 'vcruntime140.dll', 'vcruntime140_1.dll', 'LICENSE.txt'):
        shutil.copyfile(python_base / name, runtime / name)
    shutil.copytree(python_base / 'DLLs', runtime / 'DLLs', ignore=shutil.ignore_patterns('__pycache__', '_tkinter*', 'tcl*', 'tk*'))
    excluded = {'site-packages', '__pycache__', 'test', 'tests', 'idlelib', 'tkinter', 'turtledemo', 'ensurepip', 'lib2to3'}
    for f in (python_base / 'Lib').rglob('*'):
        rel = f.relative_to(python_base / 'Lib')
        if f.is_file() and not excluded.intersection(rel.parts):
            dest = runtime / 'Lib' / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(f, dest)
    (runtime / (Path(dlls[0]).stem + '._pth')).write_text('Lib\nDLLs\n../app\n', encoding='ascii')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--python-base', type=Path, required=True)
    p.add_argument('--wix', default='wix', help='wix.exe of WiX Toolset 5')
    build = distributions()
    for k in build.SIGN_KEYS:
        p.add_argument('--' + k.replace('_', '-'))
    p.add_argument('--timestamp-url')
    args = p.parse_args()
    signing = build.signing_options(args)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', SOURCE_DATE_EPOCH='1791849600')
    subprocess.run([sys.executable, '-B', str(ROOT / 'ci/build-wheel.py'), '--out', str(out / 'wheels')], env=env, check=True)
    wheel = next((out / 'wheels').glob('*.whl'))
    payload = out / 'payload'
    stage_runtime(args.python_base.resolve(), payload / 'runtime')
    with zipfile.ZipFile(wheel) as z:
        z.extractall(payload / 'app')
    shutil.copyfile(ROOT / 'packaging/msi/BergaSentinel.ps1', payload / 'BergaSentinel.ps1')
    if signing:
        build.codesign(ROOT, [payload / 'BergaSentinel.ps1'], signing)
    msi = out / ('BergaSentinel-Agent-' + VERSION + '-x64.msi')
    subprocess.run([args.wix, 'build', '-arch', 'x64', '-d', 'Version=' + MSI_VERSION, '-d', 'Payload=' + str(payload),
                    '-o', str(msi), str(ROOT / 'packaging/msi/BergaSentinel.wxs')], check=True)
    files = [msi]
    if signing:
        build.codesign(ROOT, [msi], signing)
        for k, name in (('codesign_root_cer', 'BergaSentinel-CodeSigning-Root.cer'),
                        ('codesign_publisher_cer', 'BergaSentinel-CodeSigning-Publisher.cer')):
            shutil.copyfile(signing[k], out / name)
            files.append(out / name)
    (out / 'SHA256SUMS.txt').write_text(''.join(sha(f) + '  ' + f.name + '\n' for f in files), encoding='ascii')
    print(json.dumps({'msi': str(msi), 'sha256': sha(msi), 'signed': bool(signing),
                      'payload_files': sum(1 for f in payload.rglob('*') if f.is_file())}))


if __name__ == '__main__':
    main()
