import hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
export=load('legacy_test',R/'lab/mtls/export-lab.py')
lockguard=load('lock_guard',R/'ci/require-approved-lock.py')
class Imports(unittest.TestCase):
 def entries(self,code,extra=None):
  return {'src/berga_sentinel/__init__.py':b'', 'src/berga_sentinel/a.py':code.encode(),**(extra or {})}
 def test_relative_missing(self):
  with self.assertRaisesRegex(ValueError,'absent'):export.require_import_closure(self.entries('from . import missing'))
 def test_initializer_cannot_self_declare_missing_module(self):
  with self.assertRaises(ValueError):export.require_import_closure({'src/berga_sentinel/__init__.py':b'from . import missing'})
 def test_initializer_absolute_self_import(self):
  with self.assertRaises(ValueError):export.require_import_closure({'src/berga_sentinel/__init__.py':b'from berga_sentinel import missing'})
 def test_relative_existing(self):export.require_import_closure(self.entries('from . import b',{'src/berga_sentinel/b.py':b''}))
 def test_relative_parent(self):export.require_import_closure(self.entries('from .pkg import nested',{'src/berga_sentinel/pkg/__init__.py':b'', 'src/berga_sentinel/pkg/nested.py':b''}))
 def test_absolute_missing(self):
  with self.assertRaises(ValueError):export.require_import_closure(self.entries('import berga_sentinel.missing'))
 def test_missing_package(self):
  with self.assertRaisesRegex(ValueError,'package absent'):export.require_import_closure(self.entries('import berga_sentinel.pkg.b',{'src/berga_sentinel/pkg/b.py':b''}))
 def test_symbol(self):export.require_import_closure(self.entries('from .b import Foo',{'src/berga_sentinel/b.py':b'class Foo: pass'}))
 def test_missing_symbol(self):
  with self.assertRaises(ValueError):export.require_import_closure(self.entries('from .b import Foo',{'src/berga_sentinel/b.py':b''}))
 def test_reexport(self):export.require_import_closure(self.entries('from . import Foo',{'src/berga_sentinel/__init__.py':b'from .b import Foo','src/berga_sentinel/b.py':b'class Foo: pass'}))
 def test_bad_reexport(self):
  with self.assertRaises(ValueError):export.require_import_closure(self.entries('from . import Foo',{'src/berga_sentinel/__init__.py':b'from .missing import Foo'}))
 def test_wildcard(self):
  with self.assertRaises(ValueError):export.require_import_closure(self.entries('from . import *'))
 def test_parent_escape(self):
  with self.assertRaises(ValueError):export.require_import_closure(self.entries('from ... import missing'))
 def test_syntax(self):
  with self.assertRaises(ValueError):export.require_import_closure(self.entries('invalid ('))
class Locks(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name);(self.root/'requirements').mkdir()
  self.path=self.root/'requirements/windows-py314.lock.txt';self.att=self.root/'requirements/windows-py314.attestation.json'
  # A calculated marker digest for format testing, never a distribution hash.
  self.line='synthetic==0.0.0 --hash=sha256:'+hashlib.sha256(b'synthetic marker, not wheel').hexdigest()+'\n'
 def fixture(self,line=None,**changes):
  self.path.write_text(self.line if line is None else line)
  self.data={'approved':True,'validated_clean_checkout':True,'profile':'windows-py314','lock_sha256':hashlib.sha256(self.path.read_bytes()).hexdigest()};self.data.update(changes);self.att.write_text(json.dumps(self.data))
 def run_guard(self,profile='windows-py314',system='Windows',version='3.14'):return lockguard.validate(self.root,profile,system,version)
 def test_valid(self):self.fixture();self.assertEqual(self.run_guard(),1)
 def test_tamper_lock(self):
  self.fixture();self.path.write_text(self.line+'#changed');self.assertRaises(ValueError,self.run_guard)
 def test_tamper_digest(self):self.fixture(lock_sha256='wrong');self.assertRaises(ValueError,self.run_guard)
 def test_unapproved(self):self.fixture(approved=False);self.assertRaises(ValueError,self.run_guard)
 def test_bool_not_string(self):self.fixture(approved='true');self.assertRaises(ValueError,self.run_guard)
 def test_not_validated(self):self.fixture(validated_clean_checkout=False);self.assertRaises(ValueError,self.run_guard)
 def test_wrong_platform(self):self.fixture();self.assertRaises(ValueError,self.run_guard,system='Linux')
 def test_wrong_python(self):self.fixture();self.assertRaises(ValueError,self.run_guard,version='3.12')
 def test_path_traversal(self):self.fixture();self.assertRaises(ValueError,self.run_guard,profile='../private')
 def test_unhashed(self):self.fixture('foo==1\n');self.assertRaises(ValueError,self.run_guard)
 def test_range(self):self.fixture('foo>=1 --hash=sha256:'+'1'*64);self.assertRaises(ValueError,self.run_guard)
 def test_url(self):self.fixture('https://example.invalid/pkg.whl');self.assertRaises(ValueError,self.run_guard)
 def test_duplicate(self):self.fixture(self.line+self.line);self.assertRaises(ValueError,self.run_guard)
 def test_empty(self):self.fixture('');self.assertRaises(ValueError,self.run_guard)
 def test_duplicate_attestation_key(self):
  self.fixture();self.att.write_text('{"approved":false,"approved":true}');self.assertRaises(ValueError,self.run_guard)
 def test_missing_attestation(self):self.fixture();self.att.unlink();self.assertRaises(FileNotFoundError,self.run_guard)
 def test_malformed_attestation(self):self.fixture();self.att.write_text('{');self.assertRaises(ValueError,self.run_guard)
if __name__=='__main__':unittest.main()
