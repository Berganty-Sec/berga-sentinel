from pathlib import Path
import hashlib,zipfile,email,itertools,sys
from packaging.utils import parse_wheel_filename,canonicalize_name

def validate(path):
 path=Path(path);name,version,build,tags=parse_wheel_filename(path.name)
 with zipfile.ZipFile(path) as archive:
  names=archive.namelist()
  if len(names)!=len(set(names)) or any(n.startswith('/') or '..' in n.split('/') for n in names):raise ValueError('Unsafe wheel members')
  metadata=[n for n in names if n.count('/')==1 and n.endswith('.dist-info/METADATA')];wheel=[n for n in names if n.count('/')==1 and n.endswith('.dist-info/WHEEL')]
  if len(metadata)!=1 or len(wheel)!=1:raise ValueError('Unique wheel metadata required')
  m=email.message_from_bytes(archive.read(metadata[0]));w=email.message_from_bytes(archive.read(wheel[0]))
  if canonicalize_name(m['Name'])!=name or m['Version']!=str(version):raise ValueError('Filename/distribution mismatch')
  declared=set()
  for value in w.get_all('Tag',[]):
   parts=value.split('-')
   if len(parts)!=3:raise ValueError('Invalid wheel tag')
   declared.update('-'.join(p) for p in itertools.product(*(part.split('.') for part in parts)))
  if declared!={str(t) for t in tags}:raise ValueError('Filename loses or invents declared wheel tags')
 return hashlib.sha256(path.read_bytes()).hexdigest()

if __name__=='__main__':
 for arg in sys.argv[1:]:validate(arg)
 print('Wheel filename/metadata/tags verified')
