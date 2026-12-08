"""Real ACLs only on synthetic temporary files; no machine configuration changes."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from berga_sentinel.agent.queue_security import QueueSecurity, QueueSecurityError, ExclusiveQueueLock, QueueBusy


class QueueSecurityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='berga-queue-acl-fictional-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.security = QueueSecurity()
        self.path = self.security.prepare(self.root / 'private')

    def set_acl(self, path, extra=''):
        """Change ONLY a fixture's DACL with native APIs, not icacls/subprocesses."""
        native = self.security.windows
        descriptor = ctypes.c_void_p()
        text = f'D:P(A;OICI;FA;;;{native.sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){extra}'
        self.assertTrue(native.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, ctypes.byref(descriptor), None))
        try:
            setter = native.adv.SetFileSecurityW
            setter.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
            self.assertTrue(setter(str(path), 0x80000004, descriptor))
        finally:
            native.kernel.LocalFree(descriptor)

    def file(self, name='synthetic.tmp'):
        path = self.path / name
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(b'FICTIONAL')
        return path

    def test_directory_and_inherited_temporary_file_verified(self):
        self.security.verify(self.path, directory=True)
        self.security.verify(self.file())
        self.security.verify_all(self.path)

    def test_missing_parent_rejected_without_creation(self):
        with self.assertRaises(QueueSecurityError):
            self.security.prepare(self.root / 'absent' / 'queue')
        self.assertFalse((self.root / 'absent').exists())

    @unittest.skipIf(os.name == 'nt', 'POSIX directory creation path')
    def test_directory_created_concurrently_is_accepted_after_verification(self):
        # Another process may create the queue between exists() and mkdir().
        target = self.root / 'raced'
        original_mkdir = Path.mkdir

        def racing_mkdir(path, *args, **kwargs):
            original_mkdir(path, 0o700)
            return original_mkdir(path, *args, **kwargs)

        with patch.object(Path, 'mkdir', racing_mkdir):
            self.assertEqual(self.security.prepare(target), target)

    @unittest.skipIf(os.name == 'nt', 'POSIX directory creation path')
    def test_directory_created_concurrently_with_unsafe_mode_is_rejected(self):
        target = self.root / 'raced-unsafe'
        original_mkdir = Path.mkdir

        def racing_mkdir(path, *args, **kwargs):
            original_mkdir(path, 0o700)
            os.chmod(path, 0o777)
            return original_mkdir(path, *args, **kwargs)

        with patch.object(Path, 'mkdir', racing_mkdir), self.assertRaises(QueueSecurityError):
            self.security.prepare(target)

    def test_hardlinked_file_rejected(self):
        file = self.file()
        os.link(file, self.path / 'second')
        with self.assertRaises(QueueSecurityError):
            self.security.verify(file)

    def test_nested_directory_rejected_as_auxiliary_file(self):
        self.security.prepare(self.path / 'nested')
        with self.assertRaises(QueueSecurityError):
            self.security.verify_all(self.path)

    def test_reparse_point_component_rejected_before_access(self):
        original = Path.lstat
        def tagged(path, *args, **kwargs):
            value = original(path, *args, **kwargs)
            if path == self.path:
                class Reparse:
                    st_mode = value.st_mode
                    st_file_attributes = 0x400
                return Reparse()
            return value
        with patch.object(Path, 'lstat', tagged), self.assertRaises(QueueSecurityError):
            self.security.verify(self.path, directory=True)

    def test_lock_timeout_leaves_active_handle_held(self):
        with ExclusiveQueueLock(self.path, self.security, timeout=0):
            for _ in range(2):
                with self.assertRaises(QueueBusy):
                    with ExclusiveQueueLock(self.path, self.security, timeout=0):
                        pass
        with ExclusiveQueueLock(self.path, self.security, timeout=0):
            pass

    def test_auxiliaries_are_checked_only_after_lock_acquisition(self):
        calls = []
        original = self.security.verify_all
        with patch.object(self.security, 'verify_all', side_effect=lambda path: (calls.append(True), original(path))[1]):
            with ExclusiveQueueLock(self.path, self.security, timeout=0):
                self.assertEqual(calls, [True])

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_deny_ace_rejected_even_for_trusted_account(self):
        self.set_acl(self.path, '(D;OICI;FR;;;SY)')
        with self.assertRaises(QueueSecurityError):
            self.security.verify(self.path, directory=True)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_effective_executor_permission_missing_is_rejected(self):
        file = self.file()
        with patch.object(self.security.windows, 'sid', 'S-1-5-21-999999-888888-777777-6666'):
            with self.assertRaises(QueueSecurityError):
                self.security.verify(file)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_unprotected_existing_directory_not_silently_fixed(self):
        ordinary = self.root / 'ordinary'
        ordinary.mkdir()
        with self.assertRaises(QueueSecurityError):
            self.security.prepare(ordinary)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_broad_read_permission_on_directory_rejected(self):
        self.set_acl(self.path, '(A;OICI;FR;;;WD)')
        with self.assertRaises(QueueSecurityError):
            self.security.verify(self.path, directory=True)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_broad_read_permission_on_database_rejected(self):
        file = self.file('queue.sqlite3')
        self.set_acl(file, '(A;;FR;;;WD)')
        with self.assertRaises(QueueSecurityError):
            self.security.verify(file)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_broad_read_permission_on_journal_rejected(self):
        file = self.file('queue.sqlite3-journal')
        self.set_acl(file, '(A;;FR;;;WD)')
        with self.assertRaises(QueueSecurityError):
            self.security.verify_all(self.path)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_broad_permission_on_temporary_file_rejected(self):
        file = self.file()
        self.set_acl(file, '(A;;FR;;;WD)')
        with self.assertRaises(QueueSecurityError):
            self.security.verify_all(self.path)

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_acl_read_failure_is_closed(self):
        with patch.object(self.security.windows.adv, 'GetNamedSecurityInfoW', return_value=5):
            with self.assertRaises(QueueSecurityError):
                self.security.verify(self.file())

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_unsupported_filesystem_or_network_drive_rejected(self):
        with patch.object(self.security.windows.kernel, 'GetDriveTypeW', return_value=4):
            with self.assertRaises(QueueSecurityError):
                self.security.prepare(self.root / 'network')

    @unittest.skipUnless(os.name == 'nt', 'Windows native ACL test')
    def test_unc_path_rejected_before_native_access(self):
        with self.assertRaises(QueueSecurityError):
            self.security.prepare(Path(r'\\fictional-host\share\queue'))


if __name__ == '__main__':
    unittest.main()
