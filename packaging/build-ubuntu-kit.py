"""Build only the Ubuntu server package (same layout as build-distributions.py), on any OS.

The Windows installer needs the .NET compiler; a server update does not. Linux
wheels come from --wheelhouse or are downloaded from the locked origins in
requirements/linux-py312.artifacts.json, and every file must match its SHA-256.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tarfile, urllib.request
from pathlib import Path


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--wheelhouse', type=Path, help='Folder with the locked Linux wheels (default: download them)')
    args = p.parse_args()
    root = Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    version = '0.2.0rc1'
    env = os.environ.copy()
    env.update(PYTHONDONTWRITEBYTECODE='1', SOURCE_DATE_EPOCH='1791849600')
    subprocess.run([sys.executable, '-B', str(root / 'ci/build-wheel.py'), '--out', str(out / 'wheels')], env=env, check=True)
    wheel = next((out / 'wheels').glob('*.whl'))
    linux = out / 'ubuntu-payload'
    linux.mkdir()
    shutil.copyfile(wheel, linux / wheel.name)
    for name in ('install.py', 'launch.py', 'configure-server-services.py'):
        shutil.copyfile(root / 'packaging' / name, linux / name)
    (linux / 'requirements').mkdir()
    shutil.copyfile(root / 'requirements/linux-py312.lock.txt', linux / 'requirements/linux-py312.lock.txt')
    (linux / 'wheelhouse').mkdir()
    for record in json.loads((root / 'requirements/linux-py312.artifacts.json').read_text(encoding='utf-8')):
        name, expected = record['filename'], record['sha256']
        if 'aarch64' in name:
            continue  # the Ubuntu payload is amd64
        target = linux / 'wheelhouse' / name
        source = args.wheelhouse / name if args.wheelhouse else None
        if source is not None and source.is_file():
            shutil.copyfile(source, target)
        else:
            if not record['origin'].startswith('https://files.pythonhosted.org/'):
                raise ValueError('Unexpected wheel origin: ' + name)
            with urllib.request.urlopen(record['origin'], timeout=60) as response:
                target.write_bytes(response.read())
        if sha(target) != expected:
            raise ValueError('Locked Linux wheel hash mismatch: ' + name)
    (linux / 'install.sh').write_text('#!/bin/sh\nset -eu\nbase=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
                                      'exec /usr/bin/python3 "$base/install.py" "$@"\n', encoding='utf-8', newline='\n')
    shutil.copytree(root / 'deploy', linux / 'deploy')
    for f in (linux / 'deploy').iterdir():  # shell, NGINX and systemd files run on Linux: LF only
        if f.name.endswith(('.sh', '.template', '.service.example', '.timer.example')):
            f.write_bytes(f.read_bytes().replace(b'\r\n', b'\n'))
    shutil.copyfile(root / 'docs/INSTALLATION_OPERATIONS.md', linux / 'INSTALLATION.md')
    data = {'format': 1, 'product': 'berga-sentinel', 'version': version, 'role': 'ubuntu-server',
            'provenance': {'runtime': 'Ubuntu amd64 Python 3.12 existing; venv required',
                           'dependencies': 'offline SHA-256 locked wheels'},
            'files': {f.relative_to(linux).as_posix(): sha(f) for f in sorted(linux.rglob('*')) if f.is_file()}}
    (linux / 'manifest.json').write_text(json.dumps(data, indent=2), encoding='utf-8')
    tgz = out / ('BergaSentinel-Ubuntu-' + version + '-amd64.tar.gz')

    def executable(info):
        if info.name.endswith('.sh'):
            info.mode = 0o755
        return info
    with tarfile.open(tgz, 'x:gz') as tar:
        tar.add(linux, arcname='berga-sentinel', filter=executable)
    (out / 'SHA256SUMS.txt').write_text(sha(tgz) + '  ' + tgz.name + '\n', encoding='ascii', newline='\n')
    print(json.dumps({'ubuntu': str(tgz), 'sha256': sha(tgz)}))


if __name__ == '__main__':
    main()
