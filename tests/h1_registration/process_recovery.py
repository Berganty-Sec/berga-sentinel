"""Abrupt synthetic helper termination only. No SCM/ACL/CNG native calls."""
import argparse,json,subprocess,uuid
from pathlib import Path

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--area',type=Path,required=True);parser.add_argument('--powershell',type=Path,required=True)
    args=parser.parse_args();area=args.area.resolve();(area/'evidence').mkdir(parents=True,exist_ok=True)
    folder=area/'tests/runtime'/('process-'+uuid.uuid4().hex);folder.mkdir(parents=True,exist_ok=False)
    base=[str(args.powershell),'-NoProfile','-NonInteractive','-File',str(Path(__file__).with_name('crash-worker.ps1')),'-Area',str(area),'-Folder',str(folder)]
    def run(mode):return subprocess.run(base+['-Mode',mode],capture_output=True,text=True,timeout=20,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    first=run('Crash');assert first.returncode!=0 and (folder/'tx.json').is_file() and (folder/'fake-state.json').is_file()
    second=run('Recover');assert second.returncode==0,second.stderr
    result=json.loads(second.stdout);assert result['Status']=='rolled_back' and result['Restored']
    third=run('Recover');assert third.returncode==0,third.stderr
    report={'Passed':2,'Failed':0,'CrashExit':first.returncode,'Recovery':result,'IdempotentRecovery':json.loads(third.stdout),'Scope':'Synthetic SCM/ACL/CNG, actual local journal and process recovery only'}
    output=area/'evidence/process-recovery.json'
    if output.exists():raise ValueError('evidence_exists_use_new_area')
    output.write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report))
if __name__=='__main__':main()
