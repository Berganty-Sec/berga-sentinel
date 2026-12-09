"""Stable systemd launcher; selects the immutable release from the private pointer."""
import json,os
from pathlib import Path
import sys
root=Path(__file__).resolve().parent
current=json.loads((root/'current.json').read_text())
name=current['release']
if Path(name).name!=name or '..' in name:raise SystemExit('Invalid release pointer')
release=root/'releases'/name
commands={
 'worker':['-m','berga_sentinel.backend.runner','--database',str(root/'state/backend.sqlite3'),'run'],
 'internal-api':['-m','berga_sentinel.backend.gateway_runtime','--config',str(root/'state/gateway.json'),'internal-api','--recover-stale-socket'],
 'ingestion':['-m','berga_sentinel.backend.ingestion_runtime','--config',str(root/'state/ingestion.json'),'--recover-stale-socket'],
 'gateway':['-m','berga_sentinel.backend.gateway_runtime','--config',str(root/'state/gateway.json'),'gateway'],
 'status':['-m','berga_sentinel.backend.runner','--database',str(root/'state/backend.sqlite3'),'status'],
 'maintenance':['-m','berga_sentinel.backend.admin','--database',str(root/'state/backend.sqlite3'),'maintenance','--config',str(root/'state/maintenance.json'),'--apply'],
 'backup':None
}
# Administration through the current release: the rest of the line goes to the module, after --database.
tools={'admin':'berga_sentinel.backend.admin','registry':'berga_sentinel.backend.registry'}
if len(sys.argv)>=3 and sys.argv[1] in tools:
    arguments=['-m',tools[sys.argv[1]],'--database',str(root/'state/backend.sqlite3'),*sys.argv[2:]]
elif len(sys.argv)==2 and sys.argv[1] in commands:
    arguments=commands[sys.argv[1]]
    if sys.argv[1]=='backup':  # new private file per run; never overwrites, never leaves the installation
        import time
        backups=root/'backups'
        backups.mkdir(mode=0o700,exist_ok=True)
        arguments=['-m','berga_sentinel.backend.admin','--database',str(root/'state/backend.sqlite3'),'backup',
                   '--output',str(backups/time.strftime('backend-%Y%m%dT%H%M%SZ.sqlite3',time.gmtime()))]
else:raise SystemExit('Explicit role required')
py=release/'venv/bin/python'
os.execv(py,[str(py),'-B',*arguments])

