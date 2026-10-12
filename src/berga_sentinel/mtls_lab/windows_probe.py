"""Backward-compatible 2A probe using the shared WinHTTP implementation."""
import argparse
import ctypes
import json
import platform
from ..agent.transport import winhttp as _native

ProbeError = _native.ProbeError
_bind = _native._bind
validate_target = _native.validate_target


def probe(url: str, thumbprint: str):
    status, content = _native.request(url, thumbprint, _binder=_bind)
    if status != 200:
        raise ProbeError(f'Lab probe rejected HTTP={status}')
    response = json.loads(content)
    if (not isinstance(response, dict) or response.get('status') != 'mtls_lab_ok'
            or response.get('client') not in {'client-a', 'client-b'}):
        raise ProbeError('Invalid probe response')
    return response

def main():
    parser = argparse.ArgumentParser(description='Explicit fictitious mTLS probe; no snapshots or scans')
    parser.add_argument('--authorized-lab-run', action='store_true')
    parser.add_argument('--url', required=True)
    parser.add_argument('--thumbprint', required=True)
    args = parser.parse_args()
    if not args.authorized_lab_run:
        parser.error('Explicit authorized lab run required')
    try:
        print(json.dumps(probe(args.url, args.thumbprint)))
    except (ProbeError, ValueError, OSError):
        parser.exit(1, 'mTLS probe failed; check certificate, CNG key, trust, DNS, firewall and lab authorization.\n')


if __name__ == '__main__':
    main()
