"""Explicit authenticated ingestion over owner-only UDS; no TCP/offline fallback."""
import argparse,asyncio,json,re,os
from pathlib import Path
from .api import create_authenticated_app
from .gateway_config import private_file,protected_directory
from .gateway_runtime import exclusive_uds_runtime,recover_stale_socket,bind_private_uds,controlled_server
from ..agent.models import strict_json

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True)
    p.add_argument('--recover-stale-socket',action='store_true');p.add_argument('--check-config',action='store_true')
    args=p.parse_args(argv)
    try:
        raw=strict_json(private_file(args.config))
        if not isinstance(raw,dict) or set(raw)!={'database','api_socket','proxy_secret_file'}:raise ValueError('Explicit ingestion configuration required')
        database=Path(raw['database']);path=Path(raw['api_socket'])
        private_file(database,read=False);protected_directory(path.parent)
        secret=private_file(raw['proxy_secret_file']).decode('ascii').strip()
        if not re.fullmatch('[0-9a-f]{64}',secret):raise ValueError('Dedicated proxy secret required')
        app=create_authenticated_app(database,secret)
        if args.check_config:
            print(json.dumps({'status':'configuration_valid','network_started':False}));return 0
        import uvicorn
        with exclusive_uds_runtime(path):
            if args.recover_stale_socket:recover_stale_socket(path)
            sock=bind_private_uds(path);node=path.lstat()
            try:
                server=controlled_server(uvicorn.Config(app,proxy_headers=False,access_log=False,log_level='warning',timeout_graceful_shutdown=10))
                asyncio.run(server.serve(sockets=[sock]))
            finally:
                sock.close()
                current=path.lstat() if path.exists() else None
                if current and (current.st_dev,current.st_ino)==(node.st_dev,node.st_ino):path.unlink()
        return 0
    except Exception:
        print(json.dumps({'event':'ingestion_error','error':'invalid_or_unavailable'}));return 1
if __name__=='__main__':raise SystemExit(main())

