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
 'status':['-m','berga_sentinel.backend.runner','--database',str(root/'state/backend.sqlite3'),'status']
}
if len(sys.argv)!=2 or sys.argv[1] not in commands:raise SystemExit('Explicit role required')
py=release/'venv/bin/python'
os.execv(py,[str(py),'-B',*commands[sys.argv[1]]])

