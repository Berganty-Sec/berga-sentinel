"""Gate for test identity-file I/O, never a production shim or collector mock."""
import ctypes,os
class NativeFunction:
 def __init__(self,actual,validate):self.actual,self.validate=actual,validate
 @property
 def argtypes(self):return self.actual.argtypes
 @argtypes.setter
 def argtypes(self,value):self.actual.argtypes=value
 @property
 def restype(self):return self.actual.restype
 @restype.setter
 def restype(self,value):self.actual.restype=value
 def __call__(self,*args):self.validate(args);return self.actual(*args)
class IdentityFileKernelGate:
 def __init__(self,kernel,path):
  self.path=os.path.normcase(os.path.abspath(os.fspath(path)));self.handles=set()
  actual=kernel.CreateFileW
  def validate_create(args):
   if len(args)!=7 or os.path.normcase(os.path.abspath(os.fspath(args[0])))!=self.path or args[1:6]!=(0x80000000,3,None,3,0x00200080) or args[6] is not None:
    raise AssertionError('Only synthetic identity read is permitted')
  class Create(NativeFunction):
   def __call__(inner,*args):
    result=super().__call__(*args)
    if result not in (None,ctypes.c_void_p(-1).value):self.handles.add(int(result))
    return result
  def owned(args):
   if not args or int(args[0]) not in self.handles:raise AssertionError('Only owned identity handle permitted')
  self.CreateFileW=Create(actual,validate_create)
  self.GetFileInformationByHandle=NativeFunction(kernel.GetFileInformationByHandle,owned)
  self.CloseHandle=NativeFunction(kernel.CloseHandle,owned)
 def __getattr__(self,name):raise AssertionError('Real collector/native operation forbidden: '+name)
def identity_dll_gate(path):
 if os.name!='nt':
  def forbidden(*args,**kwargs):raise AssertionError('Real native collection forbidden')
  return forbidden
 kernel=ctypes.WinDLL('kernel32',use_last_error=True);gate=IdentityFileKernelGate(kernel,path)
 def load(name,*args,**kwargs):
  if name!='kernel32' or args or kwargs!={'use_last_error':True}:raise AssertionError('Real native collection forbidden')
  return gate
 return load
