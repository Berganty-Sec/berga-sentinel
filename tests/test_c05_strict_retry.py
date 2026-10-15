from types import SimpleNamespace
import errno,io,unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from berga_sentinel.agent import local_storage as store
class StrictRetryBoundaryTests(unittest.TestCase):
 def exception(self,code,marked=False):
  e=PermissionError(errno.EACCES,'synthetic contract test');e.winerror=code
  if marked:e._identity_open_conflict=True
  return e
 def test_unmarked_sharing_error_is_not_retried(self):
  with patch.object(store,'_open_identity_file',side_effect=self.exception(32)) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,Path('synthetic'))
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
 def test_confirmed_open_conflict_is_bounded(self):
  with patch.object(store,'os',SimpleNamespace(name='nt')),patch.object(store,'_open_identity_file',side_effect=self.exception(32,True)) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,Path('synthetic'))
  self.assertEqual(opened.call_count,8);self.assertEqual(sleep.call_count,7)
 def test_confirmed_open_recovers_without_republishing(self):
  stream=io.BytesIO(b'12345678-1234-4234-8234-123456789abc')
  with patch.object(store,'os',SimpleNamespace(name='nt')),patch.object(store,'_open_identity_file',side_effect=[self.exception(32,True),stream]) as opened,patch.object(store.time,'sleep'),patch.object(store,'publish_exclusive',side_effect=AssertionError('No publish')):
   self.assertEqual(store._read_identity_bytes(Path('synthetic')),b'12345678-1234-4234-8234-123456789abc')
  self.assertEqual(opened.call_count,2);self.assertTrue(stream.closed)
 def test_read_permission_error_never_reopens(self):
  stream=MagicMock();stream.__enter__.return_value=stream;stream.read.side_effect=self.exception(32,True)
  with patch.object(store,'_open_identity_file',return_value=stream) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,Path('synthetic'))
  self.assertEqual(opened.call_count,1);sleep.assert_not_called();self.assertEqual(stream.__exit__.call_count,1)
 def test_close_permission_error_never_reopens(self):
  stream=MagicMock();stream.__enter__.return_value=stream;stream.read.return_value=b'ok';stream.__exit__.side_effect=self.exception(32,True)
  with patch.object(store,'_open_identity_file',return_value=stream) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,Path('synthetic'))
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
 def test_marked_access_denied_is_never_retried(self):
  with patch.object(store,'_open_identity_file',side_effect=self.exception(5,True)) as opened,patch.object(store.time,'sleep') as sleep:
   self.assertRaises(PermissionError,store._read_identity_bytes,Path('synthetic'))
  self.assertEqual(opened.call_count,1);sleep.assert_not_called()
