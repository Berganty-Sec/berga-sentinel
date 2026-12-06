"""ASGI requests stay in-process: no sockets, servers or real endpoint data."""
import asyncio
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from test_agent import snapshot
from berga_sentinel.backend.api import create_app
from berga_sentinel.backend.storage import StorageLimits


class ApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'fictitious.sqlite3'
        self.app = create_app(self.path, local_test_only=True)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='http://test')
        self.addAsyncCleanup(self.client.aclose)
        self.content = snapshot().to_json()

    async def post(self, content, **kwargs):
        return await self.client.post('/v1/snapshots', content=content,
                                      headers={'content-type': 'application/json'}, **kwargs)

    async def test_create_duplicate_conflict_and_restart(self):
        first = await self.post(self.content)
        self.assertEqual(first.status_code, 201)
        self.assertFalse(first.json()['authenticated'])
        self.assertEqual(first.json()['state'], 'pending')
        alternate = json.dumps(json.loads(self.content), indent=2, sort_keys=True).encode()
        duplicate = await self.post(alternate)
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(first.json()['received_at'], duplicate.json()['received_at'])
        raw = json.loads(self.content)
        raw['identity']['hostname']['value'] = 'FICTITIOUS-CHANGED'
        self.assertEqual((await self.post(json.dumps(raw).encode())).status_code, 409)
        restarted = create_app(self.path, local_test_only=True)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=restarted), base_url='http://test') as client:
            response = await client.post('/v1/snapshots', content=self.content, headers={'content-type': 'application/json'})
        self.assertEqual(response.status_code, 200)

    async def test_simultaneous_requests_have_one_creation(self):
        responses = await asyncio.gather(*(self.post(self.content) for _ in range(16)))
        self.assertEqual(sum(r.status_code == 201 for r in responses), 1)
        self.assertEqual(sum(r.status_code == 200 for r in responses), 15)

    async def test_simultaneous_conflicting_requests(self):
        raw = json.loads(self.content)
        raw['identity']['hostname']['value'] = 'FICTITIOUS-CONFLICT'
        other = json.dumps(raw).encode()
        responses = await asyncio.gather(*(self.post(content) for content in [self.content, other] * 4))
        statuses = [r.status_code for r in responses]
        self.assertEqual(statuses.count(201), 1)
        self.assertEqual(statuses.count(200), 3)
        self.assertEqual(statuses.count(409), 4)

    async def test_invalid_json_and_contract_are_sanitized(self):
        for content in (b'{"private":"FICTIONAL-SECRET"', b'null', b'NaN', b'\xff',
                        b'{"x":1,"x":2}', b'{}'):
            response = await self.post(content)
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json(), {'detail': 'Invalid snapshot'})

    async def test_excessive_declared_and_streamed_payload(self):
        app = create_app(self.path, local_test_only=True, max_snapshot_bytes=1024)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            response = await client.post('/v1/snapshots', content=b'x' * 1025, headers={'content-type': 'application/json'})
            self.assertEqual(response.status_code, 413)
            async def chunks():
                yield b'x' * 700
                yield b'x' * 700
            response = await client.post('/v1/snapshots', content=chunks(), headers={'content-type': 'application/json'})
            self.assertEqual(response.status_code, 413)

    async def test_headers_are_validated(self):
        for headers, status in (({'content-type': 'text/plain'}, 415),
                                ({'content-type': 'application/json', 'content-encoding': 'gzip'}, 415),
                                ({'content-type': 'application/json', 'content-length': '-1'}, 400)):
            response = await self.client.post('/v1/snapshots', content=self.content, headers=headers)
            self.assertEqual(response.status_code, status)

    async def test_database_failure_does_not_leak_details(self):
        with patch('berga_sentinel.backend.storage.sqlite3.connect',
                   side_effect=sqlite3.OperationalError('FICTIONAL-SECRET private database path')):
            response = await self.post(self.content)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'detail': 'Storage unavailable'})

    async def test_capacity_returns_507_without_losing_existing(self):
        app = create_app(self.path, local_test_only=True, storage_limits=StorageLimits(max_records=1))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            async def send(content):
                return await client.post('/v1/snapshots', content=content, headers={'content-type': 'application/json'})
            self.assertEqual((await send(self.content)).status_code, 201)
            self.assertEqual((await send(snapshot().to_json())).status_code, 507)
            self.assertEqual((await send(self.content)).status_code, 200)

    async def test_no_core_or_scan_is_called(self):
        with patch('berga_sentinel.scanner.scan_network', side_effect=AssertionError('No scan')) as scan, \
             patch('berga_sentinel.pipeline.run_audit', side_effect=AssertionError('No pipeline')) as pipeline, \
             patch('berga_sentinel.agent_evidence.import_agent_snapshot', side_effect=AssertionError('No Core')) as core:
            self.assertEqual((await self.post(self.content)).status_code, 201)
        scan.assert_not_called()
        pipeline.assert_not_called()
        core.assert_not_called()

    async def test_factory_requires_explicit_test_mode_and_docs_are_disabled(self):
        with self.assertRaises(ValueError):
            create_app(self.path)
        for route in ('/docs', '/redoc', '/openapi.json'):
            self.assertEqual((await self.client.get(route)).status_code, 404)
