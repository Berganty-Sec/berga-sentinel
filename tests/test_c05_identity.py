"""Candidate identity retry contracts; native Windows proof is a separate lab."""
from pathlib import Path
import errno,hashlib,tempfile,unittest
from unittest.mock import patch
from berga_sentinel.agent import local_storage as store
class CandidateIdentityTests(unittest.TestCase):
 def setUp(self):
  self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup);self.path=Path(self.directory.name)/'identity'
 def test_missing_read_only_never_creates_identity(self):
  self.assertRaises(FileNotFoundError,store.load_existing_identity,self.path);self.assertFalse(self.path.exists())
 def test_existing_identity_never_republished(self):
  value=store.load_or_create_identity(self.path);raw=self.path.read_bytes()
  with patch.object(store,'publish_exclusive',side_effect=AssertionError('No overwrite')):
   self.assertEqual(store.load_or_create_identity(self.path),value);self.assertEqual(store.load_existing_identity(self.path),value)
  self.assertEqual(self.path.read_bytes(),raw)
 def test_corrupt_file_fails_without_recovery_or_overwrite(self):
  for raw in (b'',b'x'*35,b'x'*36,b'x'*37):
   self.path.write_bytes(raw)
   with patch.object(store,'publish_exclusive',side_effect=AssertionError('No regeneration')):
    self.assertRaises(ValueError,store.load_or_create_identity,self.path)
   self.assertEqual(self.path.read_bytes(),raw)
 def test_explicit_windows_access_denied_is_not_retried(self):
  exc=PermissionError(errno.EACCES,'synthetic test denial');exc.winerror=5
  with patch.object(store,'_open_identity_file',side_effect=exc) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,self.path)
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
 def test_missing_file_is_not_retried(self):
  with patch.object(store,'_open_identity_file',side_effect=FileNotFoundError()) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(FileNotFoundError,store._read_identity_bytes,self.path)
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
 def test_posix_denial_is_not_retried(self):
  with patch.object(store,'_open_identity_file',side_effect=PermissionError(errno.EACCES,'denied')) as opened,patch.object(store.os,'name','posix'),patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,self.path)
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
 def test_ambiguous_crt_denial_is_not_retried_on_windows(self):
  with patch.object(store,'_open_identity_file',side_effect=PermissionError(errno.EACCES,'denied')) as opened,patch.object(store.os,'name','nt'),patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,self.path)
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
 def test_publication_still_refuses_existing_target(self):
  value=store.load_or_create_identity(self.path);raw=self.path.read_bytes()
  self.assertRaises(FileExistsError,store.publish_exclusive,self.path,b'bad')
  self.assertEqual(self.path.read_bytes(),raw)
 def test_invalid_parent_is_not_created(self):
  target=self.path/'nested';self.assertRaises(FileNotFoundError,store.load_or_create_identity,target);self.assertFalse(self.path.exists())
