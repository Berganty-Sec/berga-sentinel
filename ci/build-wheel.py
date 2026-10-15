"""Build the reviewed wheel without pip's deep Windows ephemeral cache paths."""
from pathlib import Path
import argparse,os,shutil,subprocess,sys,tempfile

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out',type=Path,required=True);args=parser.parse_args()
 root=Path(__file__).resolve().parents[1];output=args.out.resolve();output.mkdir(parents=True,exist_ok=True)
 env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1'
 if 'SOURCE_DATE_EPOCH' not in env:
  env['SOURCE_DATE_EPOCH']=subprocess.check_output(['git','-C',str(root),'log','-1','--format=%ct'],text=True).strip()
 with tempfile.TemporaryDirectory(prefix='b-',dir=output.parent) as folder:
  stage=Path(folder).resolve();assert stage.is_relative_to(output.parent.resolve())
  shutil.copytree(root/'src',stage/'src',ignore=shutil.ignore_patterns('*.egg-info','__pycache__'))
  for name in ('pyproject.toml','README.md','LICENSE'):
   if (root/name).is_file():shutil.copyfile(root/name,stage/name)
  code='import setuptools.build_meta as b;b.build_wheel('+repr(str(output))+",config_settings={'--build-option':['--bdist-dir=.w']})"
  subprocess.run([sys.executable,'-B','-c',code],cwd=stage,env=env,check=True)
if __name__=='__main__':main()
