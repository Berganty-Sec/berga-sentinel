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
