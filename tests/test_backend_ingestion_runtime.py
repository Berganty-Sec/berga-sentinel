"""Operational ingestion must not require or expose the synthetic lab probe."""
import json,tempfile,unittest
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4
import httpx
from test_agent import snapshot
from berga_sentinel.backend.api import create_authenticated_app
from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.registry import AgentRegistry
from berga_sentinel.mtls_lab.pki import generate_lab
class OperationalIngestionTests(unittest.IsolatedAsyncioTestCase):
 async def asyncSetUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.path=Path(self.temp.name)
  generate_lab(self.path/'pki',password=b'FICTITIOUS-LAB-ONLY');self.item=snapshot()
  self.repo=AuthenticatedSnapshotRepository(self.path/'fixture.sqlite3');self.repo.initialize();migrate(self.repo)
  registry=AgentRegistry(self.repo);registry.register((self.path/'pki/client-a.pem').read_bytes(),str(uuid4()),str(uuid4()),self.item.identity.agent_id.value)
  self.headers={'content-type':'application/json','x-berga-proxy-token':'a'*64,'x-berga-lab-verify':'SUCCESS','x-berga-lab-cert':quote((self.path/'pki/client-a.pem').read_text(),safe='')}
  self.app=create_authenticated_app(self.repo.path,'a'*64)
  self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app,client=None),base_url='https://fixture');self.addAsyncCleanup(self.client.aclose)
 async def test_operational_factory_without_probe_ingests_authenticated_snapshot(self):
  first=await self.client.post('/v1/snapshots',content=self.item.to_json(),headers=self.headers);self.assertEqual(first.status_code,201)
  again=await self.client.post('/v1/snapshots',content=self.item.to_json(),headers=self.headers);self.assertEqual(again.status_code,200)
 async def test_operational_factory_still_denies_missing_and_bad_proxy(self):
  for h in ({},{**self.headers,'x-berga-proxy-token':'b'*64}):
   self.assertEqual((await self.client.post('/v1/snapshots',content=self.item.to_json(),headers=h)).status_code,403)
 async def test_operational_factory_rejects_direct_tcp(self):
  async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),base_url='https://fixture') as client:
   self.assertEqual((await client.post('/v1/snapshots',content=self.item.to_json(),headers=self.headers)).status_code,403)
 async def test_lab_probe_absent_unless_explicitly_requested(self):
  self.assertEqual((await self.client.get('/lab/mtls-probe',headers=self.headers)).status_code,404)
  self.assertRaises(ValueError,create_authenticated_app,self.repo.path,'a'*64,{})
  allowlist=json.loads((self.path/'pki/allowed-clients.json').read_text())
  app=create_authenticated_app(self.repo.path,'a'*64,allowlist)
  async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=None),base_url='https://fixture') as client:
   self.assertEqual((await client.get('/lab/mtls-probe',headers=self.headers)).status_code,200)
import errno,os,stat
from unittest.mock import patch
from berga_sentinel.backend import ingestion_runtime as runtime
@unittest.skipUnless(os.name=='posix','POSIX sockets and setgid directories')
class GroupSocketTests(unittest.TestCase):
 def setUp(self):
  # AF_UNIX paths are capped at ~100 bytes and nested CI harnesses are deep, so
  # this POSIX-only test uses a short private directory under /tmp.
  self.temp=tempfile.TemporaryDirectory(prefix='bs-',dir='/tmp');self.addCleanup(self.temp.cleanup)
  self.run_dir=Path(self.temp.name)/'r';self.run_dir.mkdir();os.chmod(self.run_dir,0o2750);self.gid=os.getgid()
  self.path=self.run_dir/'i.sock'
 def test_socket_is_owner_and_proxy_group_only(self):
  with runtime.group_uds_runtime(self.path,self.gid):
   sock=runtime.bind_group_uds(self.path,self.gid)
   try:
    info=self.path.lstat()
    self.assertEqual((stat.S_IMODE(info.st_mode),info.st_gid),(0o660,self.gid))
    # The offline harness forbids every connect, so liveness probes are simulated.
    with patch('socket.socket.connect',return_value=None):
     self.assertRaises(ValueError,runtime.recover_group_socket,self.path,self.gid)  # active socket kept
    with patch('socket.socket.connect',side_effect=OSError(errno.EACCES,'denied')):
     self.assertRaises(ValueError,runtime.recover_group_socket,self.path,self.gid)  # uncertain liveness kept
    self.assertTrue(self.path.exists())
   finally:sock.close()
   with patch('socket.socket.connect',side_effect=ConnectionRefusedError(errno.ECONNREFUSED,'refused')):
    self.assertTrue(runtime.recover_group_socket(self.path,self.gid))  # stale socket removed
   self.assertFalse(self.path.exists())
   self.assertFalse(runtime.recover_group_socket(self.path,self.gid))  # absent socket is idempotent
 def test_directory_must_be_setgid_and_closed_to_others(self):
  for mode in (0o750,0o2770,0o2755,0o2700|0o007):
   os.chmod(self.run_dir,mode)
   self.assertRaises(ValueError,runtime.group_directory,self.run_dir,self.gid)
  os.chmod(self.run_dir,0o2750)
  runtime.group_directory(self.run_dir,self.gid)
  self.assertRaises(ValueError,runtime.group_directory,self.run_dir,self.gid+1)
 def test_group_name_is_validated(self):
  for bad in ('root','../x','Www-Data',7):
   self.assertRaises((ValueError,KeyError),runtime.proxy_group,bad)
