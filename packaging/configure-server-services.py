"""Preview/apply explicit systemd definitions; no dependency/network installation."""
import argparse,hashlib,json,os
from pathlib import Path
import subprocess,shutil
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True,type=Path)
 p.add_argument('--apply',action='store_true');p.add_argument('--enable',action='store_true')
 args=p.parse_args()
 try:
  root=args.root.resolve(strict=True)
  marker=json.loads((root/'installation.json').read_text())
  if os.name!='posix' or marker.get('role')!='ubuntu-server':raise ValueError('Ubuntu installation required')
  definitions=sorted((root/'units').glob('berga-sentinel-*.service'))
  if len(definitions)!=4:raise ValueError('Four reviewed service definitions required')
  targets=[]
  for source in definitions:
   target=Path('/etc/systemd/system')/source.name
   if target.is_symlink() or target.exists() and target.read_bytes()!=source.read_bytes():
    raise ValueError('Existing service definition differs; preserved for review')
   targets.append((source,target))
  if not args.apply:
   print(json.dumps({'status':'preview','services':len(targets),'permanent_changes':False}));return 0
  if os.geteuid()!=0:raise ValueError('Explicit root administration required')
  if not (root/'state/gateway.json').is_file() or not (root/'state/ingestion.json').is_file():raise ValueError('Reviewed runtime configuration required')
  for source,target in targets:
   if not target.exists():shutil.copyfile(source,target);os.chmod(target,0o644)
  subprocess.run(['systemctl','daemon-reload'],check=True)
  if args.enable:
   subprocess.run(['systemctl','enable',*[t.name for _,t in targets]],check=True)
  (root/'services-applied.json').write_text(json.dumps({'definitions':[str(t) for _,t in targets],'enabled':args.enable}))
  print(json.dumps({'status':'definitions_installed','services_started':False}));return 0
 except Exception:
  print(json.dumps({'status':'failed','error':'precondition_or_existing_configuration_conflict'}));return 1
if __name__=='__main__':raise SystemExit(main())

