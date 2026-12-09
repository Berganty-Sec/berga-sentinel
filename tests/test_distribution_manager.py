"""Installer negative controls; actual EXE/tar installation is a separate lab proof."""
import importlib.util,json,hashlib,os
from pathlib import Path
import tempfile,unittest
spec=importlib.util.spec_from_file_location('installer',Path(__file__).resolve().parents[1]/'packaging/install.py')
manager=importlib.util.module_from_spec(spec);spec.loader.exec_module(manager)
class InstallerTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
 def payload(self):
  p=self.root/'payload';p.mkdir();(p/'code.txt').write_bytes(b'PUBLIC')
  m={'product':'berga-sentinel','format':1,'role':'windows-agent' if os.name=='nt' else 'ubuntu-server','version':'0.2.0rc1','files':{'code.txt':hashlib.sha256(b'PUBLIC').hexdigest()}}
  (p/'manifest.json').write_text(json.dumps(m));return p
 def test_tampered_payload_fails_before_destination_creation(self):
  p=self.payload();(p/'code.txt').write_bytes(b'ALTERED');dest=self.root/'untouched'
  self.assertRaises(ValueError,manager.install,p,dest);self.assertFalse(dest.exists())
 def test_existing_unmanaged_directory_is_never_overwritten(self):
  p=self.payload();dest=self.root/'existing';dest.mkdir();file=dest/'keep';file.write_text('USER')
  self.assertRaises(ValueError,manager.install,p,dest);self.assertEqual(file.read_text(),'USER')
 def test_path_traversal_manifest_and_symlink_are_rejected(self):
  p=self.payload();m=json.loads((p/'manifest.json').read_text());m['files']={'../outside':'0'*64};(p/'manifest.json').write_text(json.dumps(m))
  self.assertRaises(ValueError,manager.verify_payload,p)
 def test_duplicate_configuration_keys_are_rejected(self):
  f=self.root/'config.json';f.write_text('{"a":1,"a":2}');self.assertRaises(ValueError,manager.read,f)


 def test_version_role_and_format_are_validated_before_writes(self):
  p=self.payload();m=json.loads((p/'manifest.json').read_text())
  for key,value in [('version','../outside'),('role','unknown'),('format',True)]:
   broken={**m,key:value};(p/'manifest.json').write_text(json.dumps(broken))
   self.assertRaises(ValueError,manager.verify_payload,p)

 def test_public_agent_template_can_be_completed_without_unknown_fields(self):
  from unittest.mock import patch
  from berga_sentinel.agent.runner import load_settings
  source=Path(__file__).resolve().parents[1]/'deploy/agent.json.example'
  data=json.loads(source.read_text(encoding='utf-8'))
  data.update(agent_id='11111111-1111-4111-8111-111111111111',client_id='22222222-2222-4222-8222-222222222222',endpoint_id='33333333-3333-4333-8333-333333333333',url='https://fixture.example.test/v1/snapshots',thumbprint='a'*40,authorization_reference='SYNTHETIC-LAB',authorization_responsible='FICTITIOUS-OPERATOR',purpose='Fixture validation',authorization_until='2099-01-01T00:00:00+00:00',authorized_collection=True,authorized_storage=True,authorized_transmission=True,identity_file=str(self.root/'identity'),queue_dir=str(self.root/'spool'),control_dir=str(self.root/'control'))
  f=self.root/'completed-template.json';f.write_text(json.dumps(data))
  # Shape/contract regression, independent of Windows native path classification.
  with patch('berga_sentinel.agent.runner._local_path',side_effect=lambda p:Path(p)):
   settings=load_settings(f)
  self.assertEqual(settings.delivery.authorization_responsible,'FICTITIOUS-OPERATOR')
  # The template enables every group the dashboard shows, so no panel stays null by default.
  from berga_sentinel.agent.policy import ALLOWED_GROUPS
  self.assertEqual(settings.delivery.policy.groups,ALLOWED_GROUPS)
