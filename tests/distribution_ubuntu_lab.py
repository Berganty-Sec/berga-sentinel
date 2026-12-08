"""Synthetic installed-distribution proof; no systemd or real device collection."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
SEED=r'''
import asyncio,json,sqlite3,sys
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4
import httpx,berga_sentinel
from test_backend_end_to_end import EndToEndTests
from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
from berga_sentinel.backend.registry import AgentRegistry
from berga_sentinel.backend.operator_storage import OperatorRegistry,PERMISSIONS
from berga_sentinel.backend.api import create_authenticated_app
from berga_sentinel.backend.dashboard_api import create_dashboard_app
from berga_sentinel.backend.runner import WorkerRunner,RunnerConfig
from berga_sentinel.mtls_lab.pki import generate_lab
root=Path(sys.argv[1]);lab=Path(sys.argv[2]);pki=lab/'pki';generate_lab(pki,password=b'FICTITIOUS-LAB-ONLY')
repo=AuthenticatedSnapshotRepository(root/'state/backend.sqlite3');registry=AgentRegistry(repo)
items=[EndToEndTests.posture(),EndToEndTests.posture()];principals=[]
for alias,item in zip(('client-a','client-b'),items):
 cert=(pki/(alias+'.pem')).read_bytes();fingerprint=registry.register(cert,str(uuid4()),str(uuid4()),item.identity.agent_id.value);principals.append(registry.resolve(fingerprint))
operators=OperatorRegistry(repo);operator=str(uuid4());operators.register(operator,'https://idp.example.test','FICTITIOUS-INSTALL-LAB');operators.grant(operator,principals[0].client_id,PERMISSIONS)
async def seed():
 app=create_authenticated_app(repo.path,'a'*64,json.loads((pki/'allowed-clients.json').read_text()))
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=None),base_url='https://fixture') as client:
  assert (await client.post('/v1/snapshots',content=items[0].to_json(),headers={})).status_code==403
  for alias,item in zip(('client-a','client-b'),items):
   h={'content-type':'application/json','x-berga-proxy-token':'a'*64,'x-berga-lab-verify':'SUCCESS','x-berga-lab-cert':quote((pki/(alias+'.pem')).read_text(),safe='')}
   receipt=await client.post('/v1/snapshots',content=item.to_json(),headers=h);assert receipt.status_code==201,receipt.text
   assert (await client.post('/v1/snapshots',content=item.to_json(),headers=h)).status_code==200
asyncio.run(seed())
runner=WorkerRunner(repo.path,config=RunnerConfig(interval_seconds=.1,cycle_timeout_seconds=15,shutdown_seconds=5,heartbeat_seconds=.2,max_backoff_seconds=1))
assert runner.run(cycles=1)==1
async def query():
 app=create_dashboard_app(repo.path,gateway_secret='d'*64,issuer='https://idp.example.test',cursor_secret=b'1'*32)
 headers={'X-Berga-Operator-Proxy-Token':'d'*64,'X-Berga-Operator-Verified':'SUCCESS','X-Berga-Operator-Issuer':'https://idp.example.test','X-Berga-Operator-Subject':'FICTITIOUS-INSTALL-LAB'}
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=None),base_url='https://fixture') as client:
  p=principals[0];base='/dashboard/v1/clients/'+p.client_id+'/endpoints/'+p.endpoint_id
  assert (await client.get(base+'/inventory',headers=headers)).status_code==200
  a=await client.get(base+'/analyses/current',headers=headers);assert a.status_code==200 and len(a.json()['items'])==1
  assert a.json()['items'][0]['state']=='completed'
  other='/dashboard/v1/clients/'+principals[1].client_id+'/endpoints';assert (await client.get(other,headers=headers)).status_code==404
asyncio.run(query())
print(json.dumps({'flow':'protected-ASGI-ingestion->SQLite->spawned-worker->inventory->analysis->authorized-query','synthetic':True,'network':False,'origin':berga_sentinel.__file__,'analyses':2,'services_installed':False}))
'''
UDS=r"""
import asyncio,json,os,secrets,sqlite3,subprocess,sys,time
from pathlib import Path
from urllib.parse import quote
import httpx
root=Path(sys.argv[1]);lab=Path(sys.argv[2]);socket=root/'run/ingestion-lab.sock'
secret=secrets.token_hex(32);key=lab/'lab-proxy.secret';key.write_text(secret);os.chmod(key,0o600)
config=lab/'ingestion-lab.json';config.write_text(json.dumps({'database':str(root/'state/backend.sqlite3'),'api_socket':str(socket),'proxy_secret_file':str(key)}));os.chmod(config,0o600)
subprocess.run([sys.executable,'-B','-m','berga_sentinel.backend.ingestion_runtime','--config',str(config),'--check-config'],check=True)
process=subprocess.Popen([sys.executable,'-B','-m','berga_sentinel.backend.ingestion_runtime','--config',str(config),'--recover-stale-socket'])
try:
 for i in range(100):
  if socket.exists():break
  if process.poll() is not None:raise AssertionError('Ingestion runtime stopped')
  time.sleep(.05)
 assert socket.exists() and (socket.stat().st_mode & 0o777)==0o600
 async def probe():
  headers={'content-type':'application/json','x-berga-proxy-token':secret,'x-berga-lab-verify':'SUCCESS','x-berga-lab-cert':quote((Path(sys.argv[3])/'pki/client-a.pem').read_text(),safe='')}
  async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(socket)),base_url='http://localhost') as client:
   # A residual filesystem socket is not proof the new listener is ready.
   async with asyncio.timeout(10):
    for attempt in range(100):
     assert process.poll() is None,'Runtime exited during startup'
     try:
      response=await client.post('/v1/snapshots',content=b'{}',headers={})
      assert response.status_code==403
      break
     except httpx.ConnectError:await asyncio.sleep(.05)
    else:raise AssertionError('Runtime readiness deadline exceeded')
   assert (await client.post('/v1/snapshots',content=b'{}',headers=headers)).status_code==422
   assert (await client.get('/lab/mtls-probe',headers=headers)).status_code==404
 asyncio.run(probe())
finally:
 process.terminate();process.wait(timeout=15)
assert process.returncode in (0,-15) and not socket.exists()
print(json.dumps({'checks':6,'real_uds':True,'private_socket':True,'graceful_shutdown':True,'synthetic':True}))
"""

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--lab',required=True,action='store_true');p.add_argument('--previous',required=True,type=Path);p.add_argument('--candidate',required=True,type=Path);p.add_argument('--target',required=True,type=Path);p.add_argument('--out',required=True,type=Path);p.add_argument('--resume',action='store_true');p.add_argument('--prior-lab',type=Path)
 args=p.parse_args();target=args.target.resolve();out=args.out.resolve();out.mkdir(mode=0o700,exist_ok=False);assert not target.exists() or args.resume
 for payload in (args.previous,args.candidate):assert (payload/'manifest.json').is_file()
 def run(name,*cmd,env=None):
  result=subprocess.run([str(c) for c in cmd],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  (out/(name+'.log')).write_text(result.stdout,encoding='utf-8');assert result.returncode==0,(name,result.stdout[-1800:]);return result.stdout
 python='/usr/bin/python3'
 if not args.resume:run('install',python,args.previous/'install.py','install','--target',target)
 else:
  assert args.prior_lab and json.loads((target/'installation.json').read_text())['role']=='ubuntu-server'
 current=lambda:json.loads((target/'current.json').read_text())
 first=current()['release']
 candidate_manifest=json.loads((args.candidate/'manifest.json').read_text())
 candidate_name=candidate_manifest['version']+'-'+sha(args.candidate/'manifest.json')[:12]
 if args.resume and first==candidate_name:first=current()['previous']
 oldpy=target/'releases'/first/'venv/bin/python'
 env=os.environ.copy();env.update(PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=str(Path(__file__).parent))
 if args.resume:seed=(args.prior_lab/'installed_seed.log').read_text();assert str(target/'releases') in seed
 else:
  seed=run('installed_seed',oldpy,'-B','-c',SEED,target,out,env=env);assert str(target/'releases'/first) in seed
 database=target/'state/backend.sqlite3';before=sha(database)
 run('update',python,args.candidate/'install.py','update','--target',target)
 after=current();assert after['release']!=first and after['previous']==first;assert sha(database)==before
 run('status',python,target/'launch.py','status')
 run('real_ingestion_uds',target/'releases'/after['release']/'venv/bin/python','-B','-c',UDS,target,out,args.prior_lab or out)
 run('preview_systemd',python,target/'releases'/after['release']/'configure-server-services.py','--root',target)
 run('idempotent_update',python,args.candidate/'install.py','update','--target',target);assert current()==after and sha(database)==before
 run('rollback',python,args.candidate/'install.py','rollback','--target',target);assert current()['release']==first and sha(database)==before
 run('rollback_status',python,target/'launch.py','status')
 run('return_to_candidate',python,args.candidate/'install.py','update','--target',target);assert sha(database)==before
 run('uninstall',python,args.candidate/'install.py','uninstall','--target',target);assert not (target/'current.json').exists() and sha(database)==before
 run('reinstall',python,args.candidate/'install.py','install','--target',target);assert current()['release']==after['release'] and sha(database)==before
 report={'schema_version':'distribution-ubuntu-lab.v1','database_sha256_before_after':before,'historical_records_preserved':True,'services_installed':False,'real_ingestion_uds_checks':6,'logs':len(list(out.glob('*.log'))),'installed_synthetic_flow':json.loads(seed.strip().splitlines()[-1])}
 (out/'RESULT.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report))
if __name__=='__main__':main()
