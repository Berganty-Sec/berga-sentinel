"""Build actual offline lab distributions from verified local inputs only."""
import argparse,hashlib,json,os
from pathlib import Path
import shutil,subprocess,sys,tarfile,zipfile

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
SIGN_KEYS=('codesign_pfx','codesign_password_file','codesign_root_cer','codesign_publisher_cer')
def signing_options(args):
    """All four signing inputs or none; a partial set is an operator error, never a silent unsigned build."""
    given=[k for k in SIGN_KEYS if getattr(args,k,None)]
    if not given:
        if getattr(args,'timestamp_url',None):raise ValueError('Timestamp URL needs code signing inputs')
        return None
    if len(given)!=len(SIGN_KEYS):raise ValueError('Code signing needs --'+' --'.join(k.replace('_','-') for k in SIGN_KEYS))
    opts={k:Path(getattr(args,k)).resolve(strict=True) for k in SIGN_KEYS}
    opts['timestamp_url']=getattr(args,'timestamp_url',None)
    return opts
def ps_env():
    """Windows PowerShell 5.1 must not inherit PowerShell 7 module paths (its Security module fails to load)."""
    return {k:v for k,v in os.environ.items() if k.upper()!='PSMODULEPATH'}
def powershell():
    return str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe')
def codesign(root,files,opts):
    """Authenticode-sign each file with the private Sentinel signing CA, then verify it against the pinned root."""
    script=str(root/'packaging/CodeSigning.ps1');base=[powershell(),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script]
    for f in files:
        command=base+['-Action','Sign','-SigningPfx',str(opts['codesign_pfx']),'-SigningPasswordFile',str(opts['codesign_password_file']),
                      '-RootCer',str(opts['codesign_root_cer']),'-Path',str(f)]
        if opts.get('timestamp_url'):command+=['-TimestampUrl',opts['timestamp_url']]
        subprocess.run(command,check=True,stdout=subprocess.DEVNULL,env=ps_env())
    for f in files:
        subprocess.run(base+['-Action','Verify','-RootCer',str(opts['codesign_root_cer']),'-Path',str(f)],check=True,stdout=subprocess.DEVNULL,env=ps_env())
def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--python-base',type=Path,required=True);p.add_argument('--linux-wheelhouse',type=Path,required=True)
    for k in SIGN_KEYS:p.add_argument('--'+k.replace('_','-'))
    p.add_argument('--timestamp-url')
    args=p.parse_args();signing=signing_options(args);root=Path(__file__).resolve().parents[1];out=args.out.resolve();out.mkdir(parents=True,exist_ok=False)
    version='0.2.0rc1';env=os.environ.copy();env.update(PYTHONDONTWRITEBYTECODE='1',SOURCE_DATE_EPOCH='1791849600')
    subprocess.run([sys.executable,'-B',str(root/'ci/build-wheel.py'),'--out',str(out/'wheels')],env=env,check=True)
    wheel=next((out/'wheels').glob('*.whl'))
    windows=out/'windows-payload';windows.mkdir();runtime=windows/'runtime';runtime.mkdir()
    for name in ('python.exe','python312.dll','python3.dll','vcruntime140.dll','vcruntime140_1.dll','LICENSE.txt'):
        shutil.copyfile(args.python_base/name,runtime/name)
    shutil.copytree(args.python_base/'DLLs',runtime/'DLLs',ignore=shutil.ignore_patterns('__pycache__'))
    excluded={'site-packages','__pycache__','test','tests','idlelib','tkinter','ensurepip'}
    for f in (args.python_base/'Lib').rglob('*'):
        rel=f.relative_to(args.python_base/'Lib')
        if f.is_file() and not excluded.intersection(rel.parts):
            dest=runtime/'Lib'/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,dest)
    (runtime/'python312._pth').write_text('Lib\nDLLs\n../app\nimport site\n',encoding='ascii')
    with zipfile.ZipFile(wheel) as z:z.extractall(windows/'app')
    for name in ('install.py','Register-AgentService.ps1','ServiceTransaction.ps1','NativeBackend.ps1','PreflightPolicy.ps1'):shutil.copyfile(root/'packaging'/name,windows/name)
    shutil.copyfile(root/'deploy/agent.json.example',windows/'agent.json.example')
    csc=Path(r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe')
    subprocess.run([str(csc),'/nologo','/target:exe','/platform:x64','/reference:System.ServiceProcess.dll',
        '/reference:System.Web.Extensions.dll','/out:'+str(windows/'SentinelAgentService.exe'),
        str(root/'packaging/AgentService.cs')],check=True)
    subprocess.run([str(csc),'/nologo','/target:library','/platform:x64','/out:'+str(windows/'NativeService.dll'),str(root/'packaging/NativeService.cs')],check=True)
    if signing:codesign(root,[windows/'SentinelAgentService.exe',windows/'NativeService.dll',*sorted(windows.glob('*.ps1'))],signing)
    shutil.copyfile(root/'docs/INSTALLATION_OPERATIONS.md',windows/'INSTALLATION.md')
    manifest(windows,version,'windows-agent',{'runtime':'existing CPython 3.12.14; LICENSE bundled','redistribution_rights':'NOT_VERIFIED; private lab candidate only'})
    archive=out/'windows-payload.zip'
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for f in sorted(windows.rglob('*')):
            if f.is_file():z.write(f,f.relative_to(windows).as_posix())
    source=(root/'packaging/WindowsSetup.cs').read_text(encoding='utf-8').replace('@@HASH@@',sha(archive))
    (out/'WindowsSetup.generated.cs').write_text(source,encoding='utf-8')
    exe=out/('BergaSentinel-Agent-'+version+'-x64.exe')
    subprocess.run([str(csc),'/nologo','/target:exe','/platform:x64','/reference:System.Windows.Forms.dll',
        '/reference:System.IO.Compression.dll','/reference:System.IO.Compression.FileSystem.dll',
        '/resource:'+str(archive)+',payload.zip','/out:'+str(exe),str(out/'WindowsSetup.generated.cs')],check=True)
    if signing:codesign(root,[exe],signing)
    linux=out/'ubuntu-payload';linux.mkdir();shutil.copyfile(wheel,linux/wheel.name)
    shutil.copyfile(root/'packaging/install.py',linux/'install.py')
    shutil.copyfile(root/'packaging/launch.py',linux/'launch.py')
    shutil.copyfile(root/'packaging/configure-server-services.py',linux/'configure-server-services.py')
    (linux/'requirements').mkdir();shutil.copyfile(root/'requirements/linux-py312.lock.txt',linux/'requirements/linux-py312.lock.txt')
    (linux/'wheelhouse').mkdir()
    artifacts=json.loads((root/'requirements/linux-py312.artifacts.json').read_text(encoding='utf-8'))
    records=artifacts if isinstance(artifacts,list) else artifacts.get('artifacts',artifacts.get('packages',[]))
    if not records:raise ValueError('Unknown artifact index')
    for record in records:  # the Ubuntu payload is amd64; aarch64 hashes serve servers installed from PyPI
        name=record.get('filename',record.get('wheel'));expected=record['sha256']
        if 'aarch64' in name:continue
        f=args.linux_wheelhouse/name
        if not f.is_file() or sha(f)!=expected:raise ValueError('Verified Linux wheel missing: '+str(name))
        shutil.copyfile(f,linux/'wheelhouse'/name)
    (linux/'install.sh').write_text('#!/bin/sh\nset -eu\nbase=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nexec /usr/bin/python3 "$base/install.py" "$@"\n',encoding='utf-8')
    (linux/'install.sh').chmod(0o755)
    if (root/'deploy').is_dir():shutil.copytree(root/'deploy',linux/'deploy')
    shutil.copyfile(root/'docs/INSTALLATION_OPERATIONS.md',linux/'INSTALLATION.md')
    manifest(linux,version,'ubuntu-server',{'runtime':'Ubuntu amd64 Python 3.12 existing; venv required','dependencies':'offline SHA-256 locked wheels'})
    tgz=out/('BergaSentinel-Ubuntu-'+version+'-amd64.tar.gz')
    with tarfile.open(tgz,'x:gz') as tar:tar.add(linux,arcname='berga-sentinel')
    files=[exe,tgz,wheel]
    if signing:
        for k,name in (('codesign_root_cer','BergaSentinel-CodeSigning-Root.cer'),('codesign_publisher_cer','BergaSentinel-CodeSigning-Publisher.cer')):
            shutil.copyfile(signing[k],out/name);files.append(out/name)
        verifier=out/'CodeSigning.ps1';shutil.copyfile(root/'packaging/CodeSigning.ps1',verifier);codesign(root,[verifier],signing);files.append(verifier)
    (out/'SHA256SUMS.txt').write_text(''.join(sha(f)+'  '+f.relative_to(out).as_posix()+'\n' for f in files),encoding='ascii')
    (out/'DISTRIBUTION.json').write_text(json.dumps({'version':version,'status':'BUILT_NOT_OPERATIONALLY_HOMOLOGATED',
        'files':{f.relative_to(out).as_posix():sha(f) for f in files},'windows_installer':'managed .NET Framework executable, '+('Authenticode-signed by the private Sentinel signing CA (not publicly trusted)' if signing else 'unsigned'),
        'embedded_python':True,'compiled_dashboard':True,'services_installed_by_build':False},indent=2),encoding='utf-8')
    print(json.dumps({'distribution':str(out),'exe':sha(exe),'ubuntu':sha(tgz)}))
def manifest(root,version,role,provenance):
    data={'format':1,'product':'berga-sentinel','version':version,'role':role,'provenance':provenance,
          'files':{f.relative_to(root).as_posix():sha(f) for f in sorted(root.rglob('*')) if f.is_file()}}
    (root/'manifest.json').write_text(json.dumps(data,indent=2),encoding='utf-8')
if __name__=='__main__':main()

