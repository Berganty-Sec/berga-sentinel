"""Trusted local registry administration; no remote enrollment or public route."""
import argparse,json
from pathlib import Path
from uuid import uuid4
from .storage import SQLiteSnapshotRepository
from .operator_storage import OperatorRegistry,PERMISSIONS
from .gateway_config import private_file
from .analysis import CentralRiskAnalyzer

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--database',type=Path,required=True)
    sub=p.add_subparsers(dest='operation',required=True);sub.add_parser('status')
    reg=sub.add_parser('register-operator');reg.add_argument('--operator-id',required=True)
    reg.add_argument('--issuer',required=True);reg.add_argument('--subject',required=True);reg.add_argument('--apply',action='store_true')
    grant=sub.add_parser('grant-read');grant.add_argument('--operator-id',required=True);grant.add_argument('--client-id',required=True)
    grant.add_argument('--permissions',nargs='+',choices=sorted(PERMISSIONS),required=True);grant.add_argument('--apply',action='store_true')
    args=p.parse_args(argv)
    try:
        private_file(args.database,read=False)
        repository=SQLiteSnapshotRepository(args.database)
        if args.operation=='status':
            with repository._connection() as db:
                data={key:db.execute(query).fetchone()[0] for key,query in {
                    'active_agents':'SELECT count(*) FROM agents WHERE enabled=1',
                    'active_operators':'SELECT count(*) FROM operators WHERE enabled=1',
                    'authenticated_snapshots':'SELECT count(*) FROM authenticated_snapshots'}.items()}
            print(json.dumps({'schema_version':'admin-status.v1',**data,'analysis_id':CentralRiskAnalyzer(repository).analysis_id}));return 0
        if not args.apply:
            print(json.dumps({'status':'preview','changes_applied':False}));return 0
        registry=OperatorRegistry(repository)
        if args.operation=='register-operator':registry.register(args.operator_id,args.issuer,args.subject)
        else:registry.grant(args.operator_id,args.client_id,frozenset(args.permissions))
        print(json.dumps({'status':'applied','operation':args.operation}));return 0
    except Exception:
        print(json.dumps({'status':'failed','error':'invalid_or_unavailable'}));return 1
if __name__=='__main__':raise SystemExit(main())

