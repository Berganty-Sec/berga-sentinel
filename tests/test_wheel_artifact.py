import importlib.util,tempfile,unittest,zipfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('artifact_guard',Path(__file__).resolve().parents[1]/'ci/verify-wheel-artifact.py');guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)
class ArtifactTests(unittest.TestCase):
 def wheel(self,root,filename='example-1.0-py2.py3-none-any.whl',name='example',version='1.0',tags=('py2-none-any','py3-none-any'),unsafe=False):
  path=Path(root)/filename
  with zipfile.ZipFile(path,'w') as z:
   z.writestr('example-1.0.dist-info/METADATA',f'Name: {name}\nVersion: {version}\n')
   z.writestr('example-1.0.dist-info/WHEEL','Wheel-Version: 1.0\n'+''.join('Tag: '+t+'\n' for t in tags))
   if unsafe:z.writestr('../outside','bad')
  return path
 def test_compressed_dual_python_tags_are_preserved(self):
  with tempfile.TemporaryDirectory() as root:self.assertEqual(len(guard.validate(self.wheel(root))),64)
 def test_first_tag_only_alias_is_rejected(self):
  with tempfile.TemporaryDirectory() as root:self.assertRaises(ValueError,guard.validate,self.wheel(root,filename='example-1.0-py2-none-any.whl'))
 def test_invented_tag_is_rejected(self):
  with tempfile.TemporaryDirectory() as root:self.assertRaises(ValueError,guard.validate,self.wheel(root,tags=('py2-none-any',)))
 def test_different_distribution_name_is_rejected(self):
  with tempfile.TemporaryDirectory() as root:self.assertRaises(ValueError,guard.validate,self.wheel(root,name='other'))
 def test_traversal_member_is_rejected(self):
  with tempfile.TemporaryDirectory() as root:self.assertRaises(ValueError,guard.validate,self.wheel(root,unsafe=True))

 def test_vendor_metadata_is_not_root_distribution_metadata(self):
  with tempfile.TemporaryDirectory() as root:
   path=self.wheel(root)
   with zipfile.ZipFile(path,'a') as z:
    z.writestr('example/_vendor/other-1.0.dist-info/METADATA','Name: other\nVersion: 1.0\n')
    z.writestr('example/_vendor/other-1.0.dist-info/WHEEL','Tag: py3-none-any\n')
   self.assertEqual(len(guard.validate(path)),64)
