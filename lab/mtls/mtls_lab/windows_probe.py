"""Explicit Windows-only WinHTTP/Schannel probe using a non-exportable CNG key.

No network or certificate-store access on import. No PEM key fallback.
"""
import argparse
import ctypes
from ctypes import wintypes as W
import json
import platform
import re
from urllib.parse import urlsplit

from .pki import dns_name


class ProbeError(Exception):
    pass


def validate_target(url, thumbprint):
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.path != '/lab/mtls-probe' or parsed.query or parsed.fragment
            or parsed.port not in (None, 443)):
        raise ValueError('Only HTTPS port 443 and /lab/mtls-probe are allowed')
    dns_name(parsed.hostname)
    if not re.fullmatch('[0-9a-fA-F]{40}', thumbprint):
        raise ValueError('Exact certificate thumbprint required')
    return parsed.hostname, bytes.fromhex(thumbprint)


class Blob(ctypes.Structure):
    _fields_ = [('length', W.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]


class CertificateContext(ctypes.Structure):
    _fields_ = [('encoding', W.DWORD), ('encoded', ctypes.c_void_p), ('length', W.DWORD),
                ('info', ctypes.c_void_p), ('store', ctypes.c_void_p)]


def _bind(library, name, args, result):
    function = getattr(library, name)
    function.argtypes = args
    function.restype = result
    return function


def probe(url: str, thumbprint: str):
    host, fingerprint = validate_target(url, thumbprint)
    if platform.system() != 'Windows':
        raise ProbeError('Windows required')
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    ncrypt = ctypes.WinDLL('ncrypt', use_last_error=True)
    http = ctypes.WinDLL('winhttp', use_last_error=True)
    P = ctypes.c_void_p
    open_store = _bind(crypt, 'CertOpenStore', [P, W.DWORD, P, W.DWORD, P], P)
    find = _bind(crypt, 'CertFindCertificateInStore', [P, W.DWORD, W.DWORD, W.DWORD, P, P], P)
    close_store = _bind(crypt, 'CertCloseStore', [P, W.DWORD], W.BOOL)
    free_cert = _bind(crypt, 'CertFreeCertificateContext', [P], W.BOOL)
    acquire = _bind(crypt, 'CryptAcquireCertificatePrivateKey',
        [P, W.DWORD, P, ctypes.POINTER(P), ctypes.POINTER(W.DWORD), ctypes.POINTER(W.BOOL)], W.BOOL)
    get_property = _bind(ncrypt, 'NCryptGetProperty',
        [P, W.LPCWSTR, P, W.DWORD, ctypes.POINTER(W.DWORD), W.DWORD], W.LONG)
    free_key = _bind(ncrypt, 'NCryptFreeObject', [P], W.LONG)
    open_http = _bind(http, 'WinHttpOpen', [W.LPCWSTR, W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD], P)
    connect = _bind(http, 'WinHttpConnect', [P, W.LPCWSTR, W.WORD, W.DWORD], P)
    open_request = _bind(http, 'WinHttpOpenRequest',
        [P, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, P, W.DWORD], P)
    option = _bind(http, 'WinHttpSetOption', [P, W.DWORD, P, W.DWORD], W.BOOL)
    timeouts = _bind(http, 'WinHttpSetTimeouts', [P, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int], W.BOOL)
    send = _bind(http, 'WinHttpSendRequest', [P, W.LPCWSTR, W.DWORD, P, W.DWORD, W.DWORD, ctypes.c_size_t], W.BOOL)
    receive = _bind(http, 'WinHttpReceiveResponse', [P, P], W.BOOL)
    query = _bind(http, 'WinHttpQueryHeaders', [P, W.DWORD, W.LPCWSTR, P, ctypes.POINTER(W.DWORD), P], W.BOOL)
    read = _bind(http, 'WinHttpReadData', [P, P, W.DWORD, ctypes.POINTER(W.DWORD)], W.BOOL)
    close_http = _bind(http, 'WinHttpCloseHandle', [P], W.BOOL)
    store = cert = None
    handles = []
    key = P()
    caller_free = W.BOOL()

    def require(value):
        if not value:
            raise ProbeError(f'Windows API failure code={ctypes.get_last_error()}')
        return value

    try:
        store_name = ctypes.create_unicode_buffer('MY')
        # Existing CurrentUser store, read-only. SHA-1 is a Windows lookup identifier only.
        store = require(open_store(P(10), 0, None, 0x00010000 | 0x00008000 | 0x00004000, store_name))
        data = (ctypes.c_ubyte * len(fingerprint)).from_buffer_copy(fingerprint)
        blob = Blob(len(fingerprint), data)
        cert = require(find(store, 0x00010001, 0, 0x00010000, ctypes.byref(blob), None))
        spec = W.DWORD()
        require(acquire(cert, 0x00040000 | 0x00000040, None, ctypes.byref(key),
                        ctypes.byref(spec), ctypes.byref(caller_free)))  # only CNG, silent
        if spec.value != 0xFFFFFFFF:
            raise ProbeError('CNG key required')
        export_policy = W.DWORD()
        actual = W.DWORD()
        result = get_property(key, 'Export Policy', ctypes.byref(export_policy),
                              ctypes.sizeof(export_policy), ctypes.byref(actual), 0)
        if result != 0 or actual.value != ctypes.sizeof(export_policy) or export_policy.value != 0:
            raise ProbeError('Non-exportable CNG key required')
        session = require(open_http('Berga-mTLS-Lab/1', 1, None, None, 0))  # NO_PROXY
        handles.append(session)
        require(timeouts(session, 5000, 5000, 5000, 5000))
        tls12 = W.DWORD(0x00000800)
        require(option(session, 84, ctypes.byref(tls12), ctypes.sizeof(tls12)))
        connection = require(connect(session, host, 443, 0))
        handles.append(connection)
        request = require(open_request(connection, 'GET', '/lab/mtls-probe', None, None, None, 0x00800000))
        handles.append(request)
        disable = W.DWORD(7)  # cookies, redirects and automatic HTTP authentication
        require(option(request, 63, ctypes.byref(disable), ctypes.sizeof(disable)))
        require(option(request, 47, cert, ctypes.sizeof(CertificateContext)))
        # No SECURITY_FLAGS override: Schannel validates hostname, chain and validity.
        require(send(request, None, 0, None, 0, 0, 0))
        require(receive(request, None))
        status = W.DWORD()
        size = W.DWORD(ctypes.sizeof(status))
        require(query(request, 19 | 0x20000000, None, ctypes.byref(status), ctypes.byref(size), None))
        if status.value != 200:
            raise ProbeError(f'Lab probe rejected HTTP={status.value}')
        output = bytearray()
        buffer = ctypes.create_string_buffer(1024)
        count = W.DWORD()
        while True:
            require(read(request, buffer, len(buffer), ctypes.byref(count)))
            if not count.value:
                break
            if len(output) + count.value > 4096:
                raise ProbeError('Response limit exceeded')
            output.extend(buffer.raw[:count.value])
        response = json.loads(output)
        if (not isinstance(response, dict) or response.get('status') != 'mtls_lab_ok'
                or response.get('client') not in {'client-a', 'client-b'}):
            raise ProbeError('Invalid probe response')
        return response
    finally:
        for handle in reversed(handles):
            close_http(handle)
        if key.value and caller_free.value:
            free_key(key)
        if cert:
            free_cert(cert)
        if store:
            close_store(store, 0)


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
