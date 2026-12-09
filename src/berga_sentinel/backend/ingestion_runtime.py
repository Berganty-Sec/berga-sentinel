"""Explicit authenticated ingestion over owner-only UDS; no TCP/offline fallback."""
import argparse,asyncio,json,re,os
from contextlib import contextmanager
from pathlib import Path
from .api import create_authenticated_app
from .gateway_config import private_file,protected_directory
from .gateway_runtime import exclusive_uds_runtime,recover_stale_socket,bind_private_uds,controlled_server
from ..agent.models import strict_json

# NGINX (www-data) must reach the ingestion socket. With "socket_group" the
# directory is root-prepared 2750 (setgid, owner = service user, group = the
# proxy's group), so the socket is created with that group and gets 0660.
# Nobody else can traverse the directory; nothing else changes.
def proxy_group(name):
    import grp
    if not isinstance(name,str) or not re.fullmatch('[a-z_][a-z0-9_-]{0,31}',name):raise ValueError('Invalid socket group')
    gid=grp.getgrnam(name).gr_gid
    if gid==0:raise ValueError('Root group refused')
    return gid

def group_directory(path,gid):
    import stat
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('Unsafe socket directory')
    info=path.stat()
    if (os.name!='posix' or not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_gid!=gid
            or stat.S_IMODE(info.st_mode)&0o027 or not info.st_mode&stat.S_ISGID):
        raise ValueError('Owner-only setgid directory shared only with the proxy group required')

def group_socket(path,gid):
    import stat
    group_directory(Path(path).parent,gid)
    info=Path(path).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid() or info.st_gid!=gid or stat.S_IMODE(info.st_mode)&0o117:
        raise ValueError('Ingestion UDS must be owner and proxy group only')

@contextmanager
def group_uds_runtime(path,gid):
    import fcntl
    path=Path(path);group_directory(path.parent,gid)
    lock=path.with_name(path.name+'.runtime.lock')
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        os.fchmod(fd,0o600)
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('Ingestion runtime already active') from None
        yield
    finally:os.close(fd)

def bind_group_uds(path,gid):
    import socket
    path=Path(path);group_directory(path.parent,gid)
    if len(os.fsencode(path))>100 or path.exists() or path.is_symlink():raise ValueError('Existing or unsupported socket path; explicit administration required')
    sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        sock.bind(str(path));os.chmod(path,0o660);sock.listen(64);group_socket(path,gid);return sock
    except BaseException:
        sock.close();raise

def recover_group_socket(path,gid):
    import errno,socket
    path=Path(path);group_directory(path.parent,gid)
    if not path.exists() and not path.is_symlink():return False
    group_socket(path,gid);before=path.lstat()
    probe=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        probe.settimeout(0.2)
        try:probe.connect(str(path))
        except OSError as error:
            if error.errno!=errno.ECONNREFUSED:raise ValueError('Socket liveness is uncertain') from None
        else:raise ValueError('Socket is active; recovery refused')
    finally:probe.close()
    current=path.lstat()
    if (current.st_dev,current.st_ino)!=(before.st_dev,before.st_ino):raise ValueError('Socket changed during recovery')
    group_socket(path,gid);path.unlink();return True

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True)
    p.add_argument('--recover-stale-socket',action='store_true');p.add_argument('--check-config',action='store_true')
    args=p.parse_args(argv)
    try:
        raw=strict_json(private_file(args.config))
        if not isinstance(raw,dict) or not {'database','api_socket','proxy_secret_file'}<=set(raw)<={'database','api_socket','proxy_secret_file','socket_group'}:raise ValueError('Explicit ingestion configuration required')
        database=Path(raw['database']);path=Path(raw['api_socket']);group=raw.get('socket_group')
        private_file(database,read=False)
        if group is None:protected_directory(path.parent)
        else:group=proxy_group(group);group_directory(path.parent,group)
        secret=private_file(raw['proxy_secret_file']).decode('ascii').strip()
        if not re.fullmatch('[0-9a-f]{64}',secret):raise ValueError('Dedicated proxy secret required')
        app=create_authenticated_app(database,secret)
        if args.check_config:
            print(json.dumps({'status':'configuration_valid','network_started':False}));return 0
        import uvicorn
        runtime=exclusive_uds_runtime(path) if group is None else group_uds_runtime(path,group)
        with runtime:
            if args.recover_stale_socket:(recover_stale_socket(path) if group is None else recover_group_socket(path,group))
            sock=bind_private_uds(path) if group is None else bind_group_uds(path,group);node=path.lstat()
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

