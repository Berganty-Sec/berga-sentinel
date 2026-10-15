"""Run synthetic regressions with network/collection guards and workspace temp files."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pattern', default='test*.py')
    parser.add_argument('--failfast', action='store_true', help='Diagnostic only; defaults to full failure reporting')
    parser.add_argument('--dependency-path', type=Path)
    parser.add_argument('--temporary-root', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)  # Relative-path fixtures must share the isolated checkout's drive.
    sys.path.insert(0, str(root / 'src'))
    if args.dependency_path:
        sys.path.insert(0, str(args.dependency_path.resolve()))
    for name in ('BERGA_SENTINEL_LIVE_CIDR', 'BERGA_SENTINEL_EXPECTED_HOSTS',
                 'BERGA_SENTINEL_AUTHORIZED'):
        os.environ.pop(name, None)
    temporary_root = (args.temporary_root or (root / '.test-tmp' / 'offline-main')).resolve()
    if not temporary_root.is_relative_to(root.parent):
        parser.error('Temporary root must remain inside the isolated preparation area')
    temporary_root.mkdir(parents=True, exist_ok=True)
    os.environ['TMP'] = os.environ['TEMP'] = str(temporary_root)
    tempfile.tempdir = str(temporary_root)
    original_pair, original_connect = socket.socketpair, socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_accept = socket.socket.accept
    local = threading.local()

    def guarded_connect(sock, address):
        # Windows asyncio needs the stdlib's internal loopback socket pair.
        # This exception is confined to the thread constructing that pair.
        if getattr(local, 'pair', False):
            return original_connect(sock, address)
        raise AssertionError('Network connection forbidden in offline tests')

    def internal_pair(*args, **kwargs):
        previous = getattr(local, 'pair', False)
        local.pair = True
        try:
            return original_pair(*args, **kwargs)
        finally:
            local.pair = previous

    def guarded_connect_ex(sock, address):
        if getattr(local, 'pair', False):
            return original_connect_ex(sock, address)
        raise AssertionError('Network connection forbidden in offline tests')

    def bounded_accept(sock):
        if getattr(local, 'pair', False):
            sock.settimeout(5)  # Fail clearly when a sandbox blocks even internal loopback.
        return original_accept(sock)

    with ExitStack() as stack:
        for target in ('socket.create_connection',
                       'socket.socket.sendto', 'socket.getaddrinfo', 'subprocess.Popen'):
            stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        stack.enter_context(patch('socket.socket.connect', guarded_connect))
        stack.enter_context(patch('socket.socket.connect_ex', guarded_connect_ex))
        stack.enter_context(patch('socket.socket.accept', bounded_accept))
        stack.enter_context(patch('socket.socketpair', internal_pair))
        suite = unittest.defaultTestLoader.discover(str(root / 'tests'), pattern=args.pattern)
        result = unittest.TextTestRunner(verbosity=2, failfast=args.failfast).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
