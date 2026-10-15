import unittest
from pathlib import Path
from unittest.mock import Mock
from identity_file_io_guard import IdentityFileKernelGate
class FileIOGateTests(unittest.TestCase):
 def setUp(self):self.kernel=Mock();self.path=Path('synthetic-identity').absolute();self.gate=IdentityFileKernelGate(self.kernel,self.path)
 def test_hardware_API_remains_blocked(self):
  self.assertRaises(AssertionError,getattr,self.gate,'GlobalMemoryStatusEx');self.assertRaises(AssertionError,getattr,self.gate,'GetComputerNameW')
 def test_external_path_is_blocked_before_native_call(self):
  self.assertRaises(AssertionError,self.gate.CreateFileW,str(self.path.parent/'outside'),0x80000000,3,None,3,0x00200080,None);self.kernel.CreateFileW.assert_not_called()
 def test_write_and_create_flags_are_blocked(self):
  self.assertRaises(AssertionError,self.gate.CreateFileW,str(self.path),0xc0000000,3,None,3,0x00200080,None)
  self.assertRaises(AssertionError,self.gate.CreateFileW,str(self.path),0x80000000,3,None,2,0x00200080,None);self.kernel.CreateFileW.assert_not_called()
 def test_foreign_handle_is_blocked(self):
  self.assertRaises(AssertionError,self.gate.GetFileInformationByHandle,999,None);self.kernel.GetFileInformationByHandle.assert_not_called()
