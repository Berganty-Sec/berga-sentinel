"""Publish complete local files without overwriting an existing identity/snapshot."""
import errno
import os
import time
from pathlib import Path
import tempfile
from uuid import uuid4

from .models import canonical_uuid


def publish_exclusive(path: Path, content: bytes) -> None:
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.sentinel-agent-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # Windows rename refuses existing targets; POSIX rename would overwrite, so use link.
        if os.name == 'nt':
            os.rename(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _open_windows_identity_file(path: Path):
    """Open read-only with native error codes; own the handle through the stream."""
    import ctypes
    from ctypes import wintypes
    import msvcrt

    class FileInformation(ctypes.Structure):
        _fields_ = [('attributes', wintypes.DWORD),
                    ('creation', wintypes.FILETIME), ('access', wintypes.FILETIME),
                    ('write', wintypes.FILETIME), ('volume', wintypes.DWORD),
                    ('size_high', wintypes.DWORD), ('size_low', wintypes.DWORD),
                    ('links', wintypes.DWORD), ('index_high', wintypes.DWORD),
                    ('index_low', wintypes.DWORD)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInformation)]
    kernel.GetFileInformationByHandle.restype = wintypes.BOOL
    # GENERIC_READ, FILE_SHARE_READ|WRITE, OPEN_EXISTING, OPEN_REPARSE_POINT.
    # Do not request write access, creation, replacement or share-delete.
    handle = kernel.CreateFileW(str(path), 0x80000000, 3, None, 3, 0x00200080, None)
    if handle == ctypes.c_void_p(-1).value:
        code = ctypes.get_last_error()
        error = ctypes.WinError(code)
        error._identity_open_conflict = code in (32, 33)
        raise error
    try:
        info = FileInformation()
        if not kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if info.attributes & 0x400:
            raise ValueError('Identity cannot be a reparse point')
        if info.attributes & 0x10:
            raise IsADirectoryError(errno.EISDIR, 'Identity must be a regular file')
        descriptor = msvcrt.open_osfhandle(int(handle), os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise
    # open_osfhandle transferred ownership. Never close the native handle twice.
    try:
        return os.fdopen(descriptor, 'rb')
    except BaseException:
        os.close(descriptor)
        raise


def _open_identity_file(path: Path):
    return _open_windows_identity_file(path) if os.name == 'nt' else path.open('rb')


def _read_identity_bytes(path: Path) -> bytes:
    """Retry only confirmed native Windows open-sharing conflicts, not read/close."""
    for attempt in range(8):
        try:
            stream = _open_identity_file(path)
        except PermissionError as exc:
            sharing = (getattr(exc, '_identity_open_conflict', False) is True
                       and getattr(exc, 'winerror', None) in (32, 33))
            if os.name != 'nt' or not sharing or attempt == 7:
                raise
            time.sleep(0.01)
            continue
        # Read, validation by caller, and close errors never trigger another open.
        with stream:
            return stream.read(37)


def load_existing_identity(path: Path) -> str:
    """Read only: never create, replace, or recover an installation identity."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Identity cannot be a symlink')
    content = _read_identity_bytes(path)
    if len(content) != 36:
        raise ValueError('Invalid identity file length')
    return canonical_uuid(content.decode('ascii'))


def load_or_create_identity(path: Path) -> str:
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Identity cannot be a symlink')
    if not path.exists():
        try:
            publish_exclusive(path, str(uuid4()).encode('ascii'))
        except FileExistsError:
            pass  # A concurrent first run published a complete identity.
    content = _read_identity_bytes(path)
    if len(content) != 36:
        raise ValueError('Invalid identity file length')
    return canonical_uuid(content.decode('ascii'))
