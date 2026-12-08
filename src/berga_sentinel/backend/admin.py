"""Trusted local registry administration; no remote enrollment or public route."""
import argparse,hashlib,json,os,sqlite3
from pathlib import Path
from uuid import uuid4
from .storage import SQLiteSnapshotRepository
from .operator_storage import OperatorRegistry,PERMISSIONS
from .gateway_config import private_file
from .analysis import CentralRiskAnalyzer

def _new_private_database(path):
    """Create an empty 0600 file that never replaces an existing one."""
    path=Path(path)
    if not path.is_absolute() or not path.parent.is_dir() or any(p.is_symlink() for p in (path.parent,*path.parent.parents)):
        raise ValueError('Absolute path inside an existing directory required')
    os.close(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600))
    return path

def _read_only(path):
    return sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)

def verify_database(path):
    """Integrity, foreign keys and row counts of a backend database; read-only."""
    db=_read_only(path)
    try:
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('Database integrity check failed')
        tables=sorted(n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"))
        if 'schema_migrations' not in tables or 'agents' not in tables:
            raise ValueError('Not a migrated Sentinel backend database')
        counts={t:db.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
        migrations=db.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]
    finally:db.close()
    digest=hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return {'sha256':digest,'schema_version':migrations,'tables':counts}

def copy_database(source,target):
    """Consistent online copy with the SQLite backup API into a new private file."""
    target=_new_private_database(target)
    try:
        src=_read_only(source)
        try:
            destination=sqlite3.connect(target)
            try:src.backup(destination)
            finally:destination.close()
        finally:src.close()
        return verify_database(target)
    except Exception:
        target.unlink(missing_ok=True);raise

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--database',type=Path,required=True)
    sub=p.add_subparsers(dest='operation',required=True);sub.add_parser('status')
    reg=sub.add_parser('register-operator');reg.add_argument('--operator-id',required=True)
    reg.add_argument('--issuer',required=True);reg.add_argument('--subject',required=True);reg.add_argument('--apply',action='store_true')
    grant=sub.add_parser('grant-read');grant.add_argument('--operator-id',required=True);grant.add_argument('--client-id',required=True)
    grant.add_argument('--permissions',nargs='+',choices=sorted(PERMISSIONS),required=True);grant.add_argument('--apply',action='store_true')
    revoke=sub.add_parser('revoke-read');revoke.add_argument('--operator-id',required=True);revoke.add_argument('--client-id',required=True)
    revoke.add_argument('--permissions',nargs='+',choices=sorted(PERMISSIONS),required=True);revoke.add_argument('--apply',action='store_true')
    off=sub.add_parser('disable-operator');off.add_argument('--operator-id',required=True);off.add_argument('--apply',action='store_true')
    sub.add_parser('list-operators')
    backup=sub.add_parser('backup');backup.add_argument('--output',type=Path,required=True)
    sub.add_parser('verify')
    restore=sub.add_parser('restore');restore.add_argument('--from',dest='source',type=Path,required=True);restore.add_argument('--apply',action='store_true')
    args=p.parse_args(argv)
    try:
        if args.operation=='restore':
            report=verify_database(args.source)  # never create the destination from a bad backup
            if not args.apply:
                print(json.dumps({'status':'preview','changes_applied':False,'backup':report}));return 0
            print(json.dumps({'status':'applied','operation':'restore','database':copy_database(args.source,args.database)}));return 0
        private_file(args.database,read=False)
        repository=SQLiteSnapshotRepository(args.database)
        if args.operation=='status':
            with repository._connection() as db:
                data={key:db.execute(query).fetchone()[0] for key,query in {
                    'active_agents':'SELECT count(*) FROM agents WHERE enabled=1',
                    'active_operators':'SELECT count(*) FROM operators WHERE enabled=1',
                    'authenticated_snapshots':'SELECT count(*) FROM authenticated_snapshots'}.items()}
            print(json.dumps({'schema_version':'admin-status.v1',**data,'analysis_id':CentralRiskAnalyzer(repository).analysis_id}));return 0
        if args.operation=='verify':
            print(json.dumps({'status':'ok','database':verify_database(args.database)}));return 0
        if args.operation=='backup':
            print(json.dumps({'status':'applied','operation':'backup','backup':copy_database(args.database,args.output)}));return 0
        if args.operation=='list-operators':
            with repository._connection() as db:
                operators=[{'operator_id':row['operator_id'],'issuer':row['issuer'],'enabled':bool(row['enabled']),
                    'grants':[{'client_id':g['client_id'],'permission':g['permission']} for g in db.execute(
                        'SELECT client_id,permission FROM operator_permissions WHERE operator_id=? ORDER BY client_id,permission',(row['operator_id'],))]}
                    for row in db.execute('SELECT operator_id,issuer,enabled FROM operators ORDER BY operator_id').fetchall()]
            print(json.dumps({'schema_version':'admin-operators.v1','operators':operators}));return 0
        if not args.apply:
            print(json.dumps({'status':'preview','changes_applied':False}));return 0
        registry=OperatorRegistry(repository)
        if args.operation=='register-operator':registry.register(args.operator_id,args.issuer,args.subject)
        elif args.operation=='disable-operator':registry.disable(args.operator_id)
        elif args.operation=='revoke-read':
            for permission in sorted(set(args.permissions)):registry.revoke(args.operator_id,args.client_id,permission)
        else:registry.grant(args.operator_id,args.client_id,frozenset(args.permissions))
        print(json.dumps({'status':'applied','operation':args.operation}));return 0
    except Exception:
        print(json.dumps({'status':'failed','error':'invalid_or_unavailable'}));return 1
if __name__=='__main__':raise SystemExit(main())

