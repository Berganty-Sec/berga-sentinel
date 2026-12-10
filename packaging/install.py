"""Managed release installation. State/identity/config are never release payloads."""
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path,PurePosixPath
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4

PRODUCT='berga-sentinel'
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def atomic(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.install-',delete=False) as f:
        p=Path(f.name);f.write(json.dumps(data,sort_keys=True,indent=2).encode());f.flush();os.fsync(f.fileno())
    try:p.replace(path)
    finally:p.unlink(missing_ok=True)
def safe(path):
    path=Path(path).absolute()
    if any(c in str(path) for c in ('\n','\r','\x00','"')):raise ValueError('Unsafe path spelling')
    if len(path.parts)<3 or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('Unsafe installation path')
    if os.name=='nt':
        # Refuse network drives and reparse/hardlink redirection before file I/O.
        from berga_sentinel.agent.queue_security import _local_path
        path=_local_path(path)
    return path
def read(path):
    path=safe(path)
    if path.stat().st_size>2*1024*1024:raise ValueError('Manifest/config exceeds bound')
    def mapping(pairs):
        out={}
        for k,v in pairs:
            if k in out:raise ValueError('Duplicate JSON key')
            out[k]=v
        return out
    return json.loads(path.read_text(encoding='utf-8-sig'),object_pairs_hook=mapping)
def verify_payload(payload):
    manifest=read(payload/'manifest.json')
    if (manifest.get('product')!=PRODUCT or type(manifest.get('format')) is not int or manifest['format']!=1
        or manifest.get('role') not in ('windows-agent','ubuntu-server')
        or not isinstance(manifest.get('version'),str)
        or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,2}(?:(?:a|b|rc)[0-9]+)?',manifest['version'])
        or not isinstance(manifest.get('files'),dict) or not manifest['files']):raise ValueError('Unknown product manifest')
    for name,sha in manifest['files'].items():
        p=PurePosixPath(name)
        if not isinstance(sha,str) or not re.fullmatch('[0-9a-f]{64}',sha):raise ValueError('Unknown artifact hash')
        if p.as_posix()!=name or p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name:raise ValueError('Unsafe member')
        f=payload/name
        if any(part.is_symlink() for part in (f,*f.parents)) or not f.resolve().is_relative_to(payload.resolve()) or not f.is_file() or digest(f)!=sha:raise ValueError('Payload integrity failed')
    return manifest
def private_directory(path):
    if os.name=='nt':
        from berga_sentinel.agent.queue_security import QueueSecurity
        QueueSecurity().prepare(path)
    else:path.mkdir(mode=0o700,exist_ok=True)
def private_file(path):
    if os.name!='nt':os.chmod(path,0o600)
def initialize_server(root,release):
    python=release/'venv/bin/python'
    code="""from pathlib import Path
from berga_sentinel.backend.storage import SQLiteSnapshotRepository
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.processing_storage import initialize_processing
from berga_sentinel.backend.analysis_storage import initialize_analysis
from berga_sentinel.backend.worker_storage import initialize_worker
from berga_sentinel.backend.runner_storage import initialize_runner
from berga_sentinel.backend.operator_storage import initialize_operators
from berga_sentinel.backend.gateway_storage import initialize_gateway
r=SQLiteSnapshotRepository(Path(DB))
r.initialize();migrate(r);initialize_processing(r);initialize_analysis(r)
initialize_worker(r);initialize_runner(r);initialize_operators(r);initialize_gateway(r)
from berga_sentinel.backend.authenticated_storage import initialize_network
initialize_network(r)
"""
    db=root/'state/backend.sqlite3'
    if not db.exists():
        subprocess.run([str(python),'-B','-c',code.replace('DB',repr(str(db)))],check=True)
        private_file(db)
    else:
        validate="from pathlib import Path;from berga_sentinel.backend.storage import SQLiteSnapshotRepository;from berga_sentinel.backend.migrations import require_migrated;from berga_sentinel.backend.processing_storage import require_processing_schema;from berga_sentinel.backend.analysis_storage import require_analysis_schema;from berga_sentinel.backend.worker_storage import require_worker_schema;from berga_sentinel.backend.runner_storage import require_runner_schema;from berga_sentinel.backend.gateway_storage import require_gateway_schema;r=SQLiteSnapshotRepository(Path(DB));require_migrated(r);db=r._connection();c=db.__enter__();require_processing_schema(c);require_analysis_schema(c);require_worker_schema(c);require_runner_schema(c);require_gateway_schema(c);db.__exit__(None,None,None);from berga_sentinel.backend.authenticated_storage import initialize_network;initialize_network(r)"
        subprocess.run([str(python),'-B','-c',validate.replace('DB',repr(str(db)))],check=True)
def prepare_server_units(root,release):
    import pwd
    user=pwd.getpwuid(os.getuid()).pw_name
    launcher=root/'launch.py'
    source=release/'launch.py'
    if launcher.exists() and launcher.read_bytes()!=source.read_bytes():
        previous=read(root/'current.json')['release'] if (root/'current.json').exists() else None
        if not previous or launcher.read_bytes()!=(root/'releases'/previous/'launch.py').read_bytes():
            raise ValueError('Existing launcher changed; preserve operator work')
    shutil.copyfile(source,launcher)
    private_directory(root/'run');private_directory(root/'units')
    escaped=str(root/'launch.py').replace('%','%%').replace('"','\"')
    for name,role in (('worker','worker'),('internal-api','internal-api'),('gateway','gateway'),('ingestion','ingestion')):
        text='[Unit]\nDescription=Berga Sentinel '+name+'\nAfter=local-fs.target\n\n[Service]\nType=simple\nUser='+user+'\n'
        text+='ExecStart=/usr/bin/python3 "'+escaped+'" '+role+'\nRestart=on-failure\nRestartSec=15\nTimeoutStopSec=75\nKillMode=control-group\nUMask=0077\nNoNewPrivileges=true\n'
        text+='ProtectSystem=strict\nReadWritePaths="'+str(root).replace('%','%%')+'"\n\n[Install]\nWantedBy=multi-user.target\n'
        path=root/'units'/('berga-sentinel-'+name+'.service')
        # Generated units are drafts only, never copied into /etc or enabled.
        if path.exists() and path.read_text()!=text:
            raise ValueError('Existing service draft differs; review required')
        if not path.exists():path.write_text(text,encoding='utf-8')

def require_registration_review(root):
    # Native SCM state cannot be inferred from a filesystem installer. Never
    # deactivate/switch a registered release behind the transactional registrar.
    journal=safe(Path(str(root)+'.registration-admin'))
    if journal.exists() and any(journal.iterdir()):
        raise ValueError('Native registration journal requires administrative service review')

def prepare_agent_controls(root):
    from berga_sentinel.agent.queue_security import QueueSecurity,ExclusiveQueueLock
    for name in ('spool','control','control.runtime'):
        directory=QueueSecurity().prepare(root/'state'/name)
        with ExclusiveQueueLock(directory,QueueSecurity(),timeout=0):
            pass # Precreate and validate required locks; no queue/data collection.

def install(payload,target,config=None):
    manifest=verify_payload(payload);root=safe(target)
    if (manifest['role']=='windows-agent')!=(os.name=='nt'):
        raise ValueError('Package platform differs')
    if root.exists() and not (root/'installation.json').exists():
        raise ValueError('Existing unmanaged directory preserved')
    require_registration_review(root)
    fresh=not root.exists()
    if fresh:
        private_directory(root)
        atomic(root/'installation.json',{'product':PRODUCT,'instance':str(uuid4()),'role':manifest['role']})
        private_directory(root/'state');private_directory(root/'releases')
        if manifest['role']=='windows-agent':
            identity=root/'state/agent-id.txt'
            identity.write_text(str(uuid4()),encoding='ascii');private_file(identity)
    if os.name=='posix' and (root.stat().st_uid!=os.getuid() or stat.S_IMODE(root.stat().st_mode)&0o077):raise ValueError('Private owner-only installation required')
    marker=read(root/'installation.json')
    if marker.get('product')!=PRODUCT or marker.get('role')!=manifest['role']:raise ValueError('Installation role differs')
    if manifest['role']=='windows-agent':
        # Even inactive installs own an immutable identity. Missing/corrupt IDs
        # require administrative recovery, never success or silent recreation.
        identity_path=safe(root/'state/agent-id.txt')
        if not identity_path.is_file():raise ValueError('Existing installation identity missing; recovery required')
        identity_bytes=identity_path.read_bytes()
        if len(identity_bytes)!=36 or not re.fullmatch(rb'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',identity_bytes):
            raise ValueError('Existing installation identity invalid; recovery required')
    safe(root/'state');safe(root/'releases')
    version=manifest['version'];identity=hashlib.sha256((payload/'manifest.json').read_bytes()).hexdigest()
    name=version+'-'+identity[:12]
    release=root/'releases'/name
    if not release.exists():
        stage=root/'releases'/('.new-'+str(uuid4()));stage.mkdir()
        for rel in manifest['files']:
            src=payload/rel;dest=stage/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dest)
        shutil.copyfile(payload/'manifest.json',stage/'manifest.json')
        if manifest['role']=='ubuntu-server':
            if sys.version_info[:2]!=(3,12) or os.name!='posix':raise ValueError('Ubuntu Python 3.12 required')
            subprocess.run([sys.executable,'-m','venv',str(stage/'venv')],check=True)
            py=stage/'venv/bin/python'
            env=os.environ.copy();env.update(PYTHONDONTWRITEBYTECODE='1',PIP_DISABLE_PIP_VERSION_CHECK='1')
            subprocess.run([str(py),'-B','-m','pip','install','--no-index','--only-binary=:all:','--require-hashes',
                '--find-links',str(stage/'wheelhouse'),'-r',str(stage/'requirements/linux-py312.lock.txt')],env=env,check=True)
            wheel=next(stage.glob('berga_sentinel-*.whl'))
            subprocess.run([str(py),'-B','-m','pip','install','--no-index','--no-deps',str(wheel)],env=env,check=True)
        else:
            py=stage/'runtime/python.exe'
        # Preflight does not collect or transmit. Probe imports/resources only.
        subprocess.run([str(py),'-B','-c',"import berga_sentinel.agent.runner;import importlib.resources as r;assert r.files('berga_sentinel.backend').joinpath('web/app.js').is_file()"],
            cwd=stage,check=True)
        stage.rename(release) # immutable release, never overwrite existing version
        # venv launchers embed stage paths. Use bin/python directly; scripts are not launch targets.
    else:
        verify_payload(release)
    config_path=root/'state/agent.json' if manifest['role']=='windows-agent' else root/'state/gateway.json'
    if config is not None and not config_path.exists():
        data=read(safe(config))
        if manifest['role']=='windows-agent':
            identity_path=root/'state/agent-id.txt'
            if not identity_path.exists():
                raise ValueError('Existing installation identity missing; recovery required')
            agent=identity_path.read_text(encoding='ascii')
            if 'agent_id' in data and data['agent_id']!=agent:raise ValueError('New installation identity must be enrolled separately')
            data.update(agent_id=agent,identity_file=str(identity_path),queue_dir=str(root/'state/spool'),control_dir=str(root/'state/control'))
        if manifest['role']=='windows-agent':
            with tempfile.NamedTemporaryFile(dir=root/'state',suffix='.json',delete=False) as stream:
                check_path=Path(stream.name);stream.write(json.dumps(data).encode())
            try:
                from berga_sentinel.agent.runner import load_settings
                load_settings(check_path) # syntax/policy check only; no collection/transmission
            finally:check_path.unlink(missing_ok=True)
        atomic(config_path,data);private_file(config_path)
    elif config is not None:
        # Update cannot silently replace an existing operator-approved configuration.
        print('Existing configuration preserved; configuration renewal is a separate operation.')
    if manifest['role']=='windows-agent' and config_path.exists():
        identity_path=root/'state/agent-id.txt'
        if not identity_path.exists() or read(config_path).get('agent_id')!=identity_path.read_text(encoding='ascii'):
            raise ValueError('Existing installation binding differs; no recreation')
    if manifest['role']=='windows-agent':prepare_agent_controls(root)
    if manifest['role']=='ubuntu-server':
        initialize_server(root,release);prepare_server_units(root,release)
    current=read(root/'current.json') if (root/'current.json').exists() else {}
    previous=current.get('release')
    atomic(root/'current.json',{'product':PRODUCT,'release':name,'previous':current.get('previous') if previous==name else previous})
    private_file(root/'current.json')
    return {'status':'installed','version':version,'configured':config_path.exists(),'services_started':False}
def rollback(root):
    root=safe(root);require_registration_review(root);current=read(root/'current.json');previous=current.get('previous')
    if not previous or Path(previous).name!=previous:raise ValueError('No valid prior release')
    verify_payload(root/'releases'/previous)
    atomic(root/'current.json',{'product':PRODUCT,'release':previous,'previous':current['release']})
    return {'status':'rolled_back','state_preserved':True}
def uninstall(root):
    root=safe(root);require_registration_review(root);marker=read(root/'installation.json')
    if (root/'services-applied.json').exists():raise ValueError('Remove registered services explicitly before uninstall')
    if marker.get('product')!=PRODUCT:raise ValueError('Unmanaged installation')
    stops=[root/'state/service.stop'] # Historical hosts remain stoppable after rollback.
    if marker.get('role')=='windows-agent':
        prepare_agent_controls(root)
        stops.insert(0,root/'state/control/service.stop')
    for path in stops:
        stop=safe(path)
        if not stop.exists():
            with stop.open('x',encoding='ascii') as file:file.write('stop')
            private_file(stop)
    # Preserve all state, identity, config, databases and immutable releases.
    # Deactivate launcher pointer; archived releases remain available for recovery.
    if (root/'current.json').exists():
        archive=root/('uninstalled-'+str(uuid4())+'.json');(root/'current.json').rename(archive)
    return {'status':'deactivated','state_preserved':True,'release_archives_preserved':True}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('operation',choices=('install','update','rollback','uninstall','status'))
    p.add_argument('--target',type=Path,required=True);p.add_argument('--config',type=Path)
    args=p.parse_args()
    try:
        root=safe(args.target)
        if args.operation in ('install','update'):
            if args.operation=='update' and not (root/'installation.json').exists():raise ValueError('Existing installation required')
            result=install(Path(__file__).parent,root,args.config)
        elif args.operation=='rollback':result=rollback(root)
        elif args.operation=='uninstall':result=uninstall(root)
        else:result={'installed':(root/'current.json').is_file(),'state_preserved':(root/'state').is_dir()}
        print(json.dumps(result));return 0
    except Exception:
        print(json.dumps({'status':'failed','error':'precondition_or_integrity_failed'}));return 1
if __name__=='__main__':raise SystemExit(main())

