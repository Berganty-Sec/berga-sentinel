"""Private runtime recovery contracts; real UDS recovery is exercised in Linux lab."""
import errno
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch,MagicMock
from berga_sentinel.backend.gateway_runtime import recover_stale_socket,exclusive_uds_runtime

class RecoveryTests(unittest.TestCase):
 def test_unsupported_os_fails_closed(self):
  if os.name=='nt':
   with tempfile.TemporaryDirectory() as d:self.assertRaises(ValueError,exclusive_uds_runtime(Path(d)/'api').__enter__)
  else:
   with patch('berga_sentinel.backend.gateway_runtime.os.name','nt'):
    self.assertRaises(ValueError,exclusive_uds_runtime(Path('/tmp/fictional')).__enter__)
 def test_active_and_uncertain_socket_never_unlinked(self):
  info=MagicMock(st_dev=1,st_ino=2)
  for failure in (None,TimeoutError(),OSError(errno.EAGAIN,'synthetic')):
   probe=MagicMock();probe.connect.side_effect=failure
   with patch('berga_sentinel.backend.gateway_runtime.socket.AF_UNIX',0,create=True),patch('berga_sentinel.backend.gateway_runtime.protected_directory'),patch('berga_sentinel.backend.gateway_runtime.protected_socket'),patch.object(Path,'exists',return_value=True),patch.object(Path,'lstat',return_value=info),patch.object(Path,'unlink') as unlink,patch('berga_sentinel.backend.gateway_runtime.socket.socket',return_value=probe):
    self.assertRaises(ValueError,recover_stale_socket,Path('synthetic'))
    unlink.assert_not_called();probe.close.assert_called_once()
 def test_changed_inode_never_removed(self):
  probe=MagicMock();probe.connect.side_effect=OSError(errno.ECONNREFUSED,'synthetic')
  with patch('berga_sentinel.backend.gateway_runtime.socket.AF_UNIX',0,create=True),patch('berga_sentinel.backend.gateway_runtime.protected_directory'),patch('berga_sentinel.backend.gateway_runtime.protected_socket'),patch.object(Path,'exists',return_value=True),patch.object(Path,'lstat',side_effect=[MagicMock(st_dev=1,st_ino=1),MagicMock(st_dev=1,st_ino=2)]),patch.object(Path,'unlink') as unlink,patch('berga_sentinel.backend.gateway_runtime.socket.socket',return_value=probe):
   self.assertRaises(ValueError,recover_stale_socket,Path('synthetic'));unlink.assert_not_called()
 def test_only_confirmed_refusal_can_remove_owned_node(self):
  info=MagicMock(st_dev=1,st_ino=1);probe=MagicMock();probe.connect.side_effect=OSError(errno.ECONNREFUSED,'synthetic')
  with patch('berga_sentinel.backend.gateway_runtime.socket.AF_UNIX',0,create=True),patch('berga_sentinel.backend.gateway_runtime.protected_directory'),patch('berga_sentinel.backend.gateway_runtime.protected_socket'),patch.object(Path,'exists',return_value=True),patch.object(Path,'lstat',return_value=info),patch.object(Path,'unlink') as unlink,patch('berga_sentinel.backend.gateway_runtime.socket.socket',return_value=probe):
   self.assertTrue(recover_stale_socket(Path('synthetic')));unlink.assert_called_once()


class ShutdownTests(unittest.TestCase):
 def test_shutdown_requests_exit_and_restores_handlers_even_on_failure(self):
  from types import SimpleNamespace
  from berga_sentinel.backend.gateway_runtime import orderly_shutdown
  import signal
  server=SimpleNamespace(should_exit=False,force_exit=False);calls=[]
  def registration(signum,handler):calls.append((signum,handler));return 'previous'
  with patch('berga_sentinel.backend.gateway_runtime.signal.signal',side_effect=registration):
   with self.assertRaises(RuntimeError):
    with orderly_shutdown(server):
     handler=calls[1][1];handler(signal.SIGTERM,None)
     self.assertTrue(server.should_exit);self.assertFalse(server.force_exit)
     handler(signal.SIGTERM,None);self.assertTrue(server.force_exit)
     raise RuntimeError('synthetic')
  self.assertEqual([handler for _,handler in calls[2:]],['previous','previous'])
