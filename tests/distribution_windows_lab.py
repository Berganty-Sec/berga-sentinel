"""Explicit synthetic Windows installer lab. Never starts agent collection or SCM."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--lab',action='store_true',required=True)
 p.add_argument('--exe',type=Path,required=True);p.add_argument('--target',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
 args=p.parse_args();root=Path(__file__).resolve().parents[1];target=args.target.resolve(strict=True);out=args.out.resolve();out.mkdir(exist_ok=False)
 assert target.is_relative_to(root.parent.resolve()),'Isolated existing target required'
 marker=json.loads((target/'installation.json').read_text());assert marker['product']=='berga-sentinel' and marker['role']=='windows-agent'
 assert not target.is_symlink();identity=target/'state/agent-id.txt';config=target/'state/agent.json'
 before={f.name:sha(f) for f in (identity,config)};initial=json.loads((target/'current.json').read_text())['release'];checks=[]
 def preserved():assert {f.name:sha(f) for f in (identity,config)}==before
 def command(name,*arguments,expected=0):
  result=subprocess.run([str(args.exe.resolve()),*arguments,'--target',str(target)],capture_output=True,text=True)
  (out/(name+'.log')).write_text(result.stdout+'\n'+result.stderr,encoding='utf-8');assert result.returncode==expected,(name,result.returncode);checks.append(name)
 command('update','update');preserved();current=json.loads((target/'current.json').read_text());assert current['release']!=initial and current['previous']==initial
 release=target/'releases'/current['release']
 result=subprocess.run([str(release/'SentinelAgentService.exe'),'--root',str(target),'--check'],capture_output=True,text=True);assert result.returncode==0;checks.append('service_host_config_check_only')
 proof=subprocess.check_output([str(release/'runtime/python.exe'),'-I','-B','-c','import berga_sentinel,json;from importlib.resources import files;assert files("berga_sentinel.backend").joinpath("web/app.js").is_file();print(json.dumps({"version":berga_sentinel.__version__,"origin":berga_sentinel.__file__}))'],text=True)
 (out/'import-proof.json').write_text(proof,encoding='utf-8')
 command('idempotent_update','update');assert json.loads((target/'current.json').read_text())==current;preserved()
 backup=identity.with_suffix('.lab-missing')
 assert not backup.exists();identity.rename(backup)
 try:command('missing_identity_fails_closed','update',expected=1);assert not identity.exists();assert json.loads((target/'current.json').read_text())==current
 finally:backup.rename(identity)
 preserved();command('rollback','rollback');assert json.loads((target/'current.json').read_text())['release']==initial;preserved()
 command('return_to_candidate','update');preserved()
 command('uninstall_deactivation','uninstall');assert not (target/'current.json').exists();assert (target/'state/service.stop').exists();preserved()
 command('reinstall_preserves_identity','install');preserved();assert json.loads((target/'current.json').read_text())['release']==current['release']
 # Cold recovery config check, not host/device collection.
 result=subprocess.run([str(release/'SentinelAgentService.exe'),'--root',str(target),'--check'],capture_output=True,text=True);assert result.returncode==0
 report={'schema_version':'distribution-windows-lab.v1','checks':checks,'state_sha256':before,'identity_preserved':True,'configuration_preserved':True,'services_registered':False,'collection_executed':False,'exe_sha256':sha(args.exe)}
 (out/'RESULT.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report))
if __name__=='__main__':main()
