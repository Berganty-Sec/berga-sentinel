"""Private local queue directory and OS-owned exclusive lock. No key material."""
import ctypes
from ctypes import wintypes
import math
import os
from pathlib import Path
import ntpath
import re
import stat
import time


class QueueSecurityError(Exception):
    """Permissions/path could not be established or verified; intervention needed."""


class QueueBusy(Exception):
    """Recoverable lock timeout. Never steal an active process's lock."""


def local_path_syntax(path):
    """Lexical validation only: never stat/resolve an untrusted Windows path."""
    text = os.fspath(path)
    if os.name == 'nt':
        text = text.replace('/', '\\')
        drive, tail = ntpath.splitdrive(text)
        if (text.startswith(('\\\\', '\\??\\'))
                or (drive and not re.fullmatch('[a-zA-Z]:', drive))
                or (drive and not tail.startswith('\\'))
                or ':' in tail):
            raise QueueSecurityError('queue_path_unsafe')
        for part in tail.split('\\'):
            if part in ('', '.', '..'):
                continue
            if (part.endswith((' ', '.')) or any(c in part for c in '<>"|?*')
                    or any(ord(c) < 32 for c in part)
                    or re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',
                                    part.split('.')[0].rstrip(' '))):
                raise QueueSecurityError('queue_path_unsafe')
    absolute = os.path.abspath(text)
    if os.name == 'nt' and not re.fullmatch('[a-zA-Z]:', ntpath.splitdrive(absolute)[0]):
        raise QueueSecurityError('queue_path_unsafe')
    return Path(absolute)


def local_path_volume(path):
    """Path syntax and local drive classification, with no file lookup."""
    path = local_path_syntax(path)
    # Classify the drive BEFORE any filesystem lookup; mapped SMB drives fail
    # here without stat/resolve/open or volume-information queries on their path.
    if os.name == 'nt':
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        if kernel.GetDriveTypeW(path.anchor) != 3:
            raise QueueSecurityError('queue_volume_unsupported')
    return path


def _local_path(path):
    path = local_path_volume(path)
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400
                or (component == path and stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
            raise QueueSecurityError('queue_path_unsafe')
    return path


class _WindowsAcl:
    """Only ordinary allow ACEs for executor, SYSTEM and Administrators accepted.

    A deliberately conservative DACL check, not a general effective-access engine:
    reject denies, broad groups, object/callback ACEs and unrecognized policies.
    """
    FULL = 0x1F01FF

    def __init__(self):
        self.adv = ctypes.WinDLL('advapi32', use_last_error=True)
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        P = ctypes.c_void_p
        self.adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        self.adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, P, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        self.adv.ConvertSidToStringSidW.argtypes = [P, ctypes.POINTER(wintypes.LPWSTR)]
        self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(P), P]
        self.adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
            ctypes.POINTER(P), P, ctypes.POINTER(P), P, ctypes.POINTER(P)]
        self.adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
        self.adv.GetSecurityDescriptorControl.argtypes = [P, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD)]
        self.adv.GetAclInformation.argtypes = [P, P, wintypes.DWORD, ctypes.c_int]
        self.adv.GetAce.argtypes = [P, wintypes.DWORD, ctypes.POINTER(P)]
        self.kernel.GetCurrentProcess.restype = wintypes.HANDLE
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel.LocalFree.argtypes = [P]
        self.kernel.LocalFree.restype = P
        self.kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, P]
        self.kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
        self.kernel.GetVolumeInformationW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR,
            wintypes.DWORD, P, P, P, wintypes.LPWSTR, wintypes.DWORD]
        token = wintypes.HANDLE()
        size = wintypes.DWORD()
        if not self.adv.OpenProcessToken(self.kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
            raise QueueSecurityError('queue_acl_unavailable')
        try:
            self.adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            buffer = ctypes.create_string_buffer(size.value)
            if not self.adv.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
                raise QueueSecurityError('queue_acl_unavailable')
            self.sid = self._sid(ctypes.cast(buffer, ctypes.POINTER(P))[0])
        finally:
            self.kernel.CloseHandle(token)
        self.allowed = {self.sid, 'S-1-5-18', 'S-1-5-32-544'}

    def _sid(self, pointer):
        value = wintypes.LPWSTR()
        if not self.adv.ConvertSidToStringSidW(pointer, ctypes.byref(value)):
            raise QueueSecurityError('queue_acl_unavailable')
        try:
            return value.value
        finally:
            self.kernel.LocalFree(ctypes.cast(value, ctypes.c_void_p))

    def local_volume(self, path):
        filesystem = ctypes.create_unicode_buffer(64)
        if (self.kernel.GetDriveTypeW(path.anchor) != 3 or not self.kernel.GetVolumeInformationW(
                path.anchor, None, 0, None, None, None, filesystem, 64)
                or filesystem.value not in {'NTFS', 'ReFS'}):
            raise QueueSecurityError('queue_volume_unsupported')

    def create(self, path):
        class Attributes(ctypes.Structure):
            _fields_ = [('length', wintypes.DWORD), ('descriptor', ctypes.c_void_p), ('inherit', wintypes.BOOL)]
        descriptor = ctypes.c_void_p()
        sddl = f'D:P(A;OICI;FA;;;{self.sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        if not self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
            raise QueueSecurityError('queue_acl_unavailable')
        try:
            attributes = Attributes(ctypes.sizeof(Attributes), descriptor, False)
            if not self.kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
                if ctypes.get_last_error() != 183:
                    raise QueueSecurityError('queue_directory_create_failed')
        finally:
            self.kernel.LocalFree(descriptor)

    def verify(self, path, directory=False):
        owner, acl, descriptor = (ctypes.c_void_p() for _ in range(3))
        if self.adv.GetNamedSecurityInfoW(str(path), 1, 5, ctypes.byref(owner), None,
                ctypes.byref(acl), None, ctypes.byref(descriptor)):
            raise QueueSecurityError('queue_acl_unavailable')
        try:
            control, revision = wintypes.WORD(), wintypes.DWORD()
            if (not owner or not acl or self._sid(owner) not in self.allowed
                    or not self.adv.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision))
                    or (directory and not control.value & 0x1000)):
                raise QueueSecurityError('queue_acl_unsafe')
            class AclSize(ctypes.Structure):
                _fields_ = [('count', wintypes.DWORD), ('used', wintypes.DWORD), ('free', wintypes.DWORD)]
            size = AclSize()
            if not self.adv.GetAclInformation(acl, ctypes.byref(size), ctypes.sizeof(size), 2):
                raise QueueSecurityError('queue_acl_unavailable')
            executor = 0
            inherited_executor = False
            for index in range(size.count):
                ace = ctypes.c_void_p()
                if not self.adv.GetAce(acl, index, ctypes.byref(ace)):
                    raise QueueSecurityError('queue_acl_unavailable')
                header = ctypes.string_at(ace, 8)
                if header[0] != 0 or header[1] & 8:  # reject non-allow and inherit-only
                    raise QueueSecurityError('queue_acl_unsafe')
                sid = self._sid(ctypes.c_void_p(ace.value + 8))
                if sid not in self.allowed:
                    raise QueueSecurityError('queue_acl_unsafe')
                mask = int.from_bytes(header[4:8], 'little')
                if sid == self.sid:
                    executor |= mask
                    inherited_executor |= (header[1] & 3) == 3 and mask & self.FULL == self.FULL
            if executor & self.FULL != self.FULL or (directory and not inherited_executor):
                raise QueueSecurityError('queue_acl_unsafe')
        finally:
            self.kernel.LocalFree(descriptor)


class QueueSecurity:
    def __init__(self):
        self.windows = _WindowsAcl() if os.name == 'nt' else None

    def prepare(self, directory):
        directory = _local_path(directory)
        if not directory.parent.is_dir():
            raise QueueSecurityError('queue_parent_missing')
        if self.windows:
            self.windows.local_volume(directory)
            if not directory.exists():
                self.windows.create(directory)
        elif not directory.exists():
            try:
                directory.mkdir(mode=0o700)
            except FileExistsError:
                pass  # Another process won the race; verify() below still decides.
        self.verify(directory, directory=True)
        return directory

    def verify(self, path, directory=False):
        path = _local_path(path)
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise QueueSecurityError('queue_path_unsafe')
        if not directory and info.st_nlink != 1:
            raise QueueSecurityError('queue_path_unsafe')
        if self.windows:
            self.windows.verify(path, directory)
        elif info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise QueueSecurityError('queue_permissions_unsafe')

    def verify_all(self, directory):
        self.verify(directory, directory=True)
        for child in directory.iterdir():
            self.verify(child)


class ExclusiveQueueLock:
    """OS byte-range lock, held for the entire collection/delivery operation."""
    def __init__(self, directory, security, timeout=5.0):
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 60:
            raise ValueError('Invalid queue lock timeout')
        self.directory, self.security, self.timeout = directory, security, timeout
        self.stream = None

    def __enter__(self):
        # Auxiliaries can be created/deleted by the current lock owner. Verify
        # them only after acquiring the lock, avoiding a journal enumeration race.
        self.security.verify(self.directory, directory=True)
        path = self.directory / 'queue.lock'
        if path.exists():
            self.security.verify(path)
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        self.stream = os.fdopen(descriptor, 'r+b', buffering=0)
        try:
            self.security.verify(path)
            deadline = time.monotonic() + self.timeout
            while True:
                try:
                    self.stream.seek(0)
                    if os.name == 'nt':
                        import msvcrt
                        msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    import errno
                    if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                        raise
                    if time.monotonic() >= deadline:
                        raise QueueBusy('queue_lock_timeout') from None
                    time.sleep(min(0.025, max(0, deadline - time.monotonic())))
            self.security.verify_all(self.directory)
            return self
        except BaseException:
            self.stream.close()
            self.stream = None
            raise

    def __exit__(self, *args):
        # Closing the handle releases the OS lock, including after process death.
        self.stream.close()
        self.stream = None
