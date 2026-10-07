"""Token elevation metadata only; no account name, SID, groups or credentials."""
import ctypes
from ctypes import wintypes
import platform


def token_elevation_type():
    if platform.system().lower() != 'windows':
        return 'not_applicable'
    token = wintypes.HANDLE()
    kernel = None
    try:
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        advapi = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi.OpenProcessToken.restype = wintypes.BOOL
        advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        advapi.GetTokenInformation.restype = wintypes.BOOL
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            return 'unknown'
        value, length = wintypes.DWORD(), wintypes.DWORD()
        if not advapi.GetTokenInformation(token, 18, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(length)):
            return 'unknown'
        return {1: 'default', 2: 'full', 3: 'limited'}.get(value.value, 'unknown')
    except (AttributeError, OSError):
        return 'unknown'
    finally:
        if kernel is not None and token.value:
            kernel.CloseHandle(token)
