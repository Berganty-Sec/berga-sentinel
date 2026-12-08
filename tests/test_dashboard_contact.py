"""Last-contact monitoring on the endpoint list; fictitious fixtures and temp SQLite only."""
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

import test_backend_dashboard as dashboard_fixtures
from berga_sentinel.backend.dashboard_api import create_dashboard_app
from berga_sentinel.backend.dashboard_queries import CONTACT_STATES, ContactPolicy, contact_state
from berga_sentinel.backend.gateway_config import GatewayConfig


class ContactStateTests(unittest.TestCase):
    def setUp(self):
        self.policy = ContactPolicy(expected_interval_seconds=900)
        self.now = dashboard_fixtures.analysis_fixtures.timestamp('2026-12-08T12:00:00+00:00')

    def at(self, seconds_ago):
        return (self.now - timedelta(seconds=seconds_ago)).isoformat()

    def test_thresholds_follow_the_agent_interval(self):
        cases = [(None, 'never_received'), (0, 'on_schedule'), (1800, 'on_schedule'), (1801, 'overdue'),
                 (86400, 'overdue'), (86401, 'silent'), (-300, 'on_schedule'), (-301, 'future')]
        for seconds_ago, expected in cases:
            with self.subTest(seconds_ago=seconds_ago):
                value = None if seconds_ago is None else self.at(seconds_ago)
                self.assertEqual(contact_state(value, self.now, self.policy), expected)

    def test_longer_interval_moves_the_overdue_threshold(self):
        hourly = ContactPolicy(expected_interval_seconds=3600)
        self.assertEqual(contact_state(self.at(7000), self.now, hourly), 'on_schedule')
        self.assertEqual(contact_state(self.at(7201), self.now, hourly), 'overdue')

    def test_invalid_policies_are_rejected(self):
        for kwargs in ({'expected_interval_seconds': 59}, {'expected_interval_seconds': 900.0},
                       {'expected_interval_seconds': True}, {'overdue_after_intervals': 1},
                       {'expected_interval_seconds': 86400, 'silent_after_seconds': 86400},
                       {'future_tolerance_seconds': -1}):
            with self.subTest(kwargs), self.assertRaises(ValueError):
                ContactPolicy(**kwargs)

    def test_gateway_config_bounds_the_agent_interval(self):
        base = {'issuer': 'https://idp.example.test', 'client_id': 'fixture', 'client_secret': 'c' * 32,
                'redirect_uri': 'https://dash.example.test/auth/callback',
                'database': Path(tempfile.gettempdir()).resolve() / 'fixture.sqlite3',
                'api_socket': Path(tempfile.gettempdir()).resolve() / 'fixture.sock', 'gateway_secret': 'd' * 64, 'session_key': b'\x01' * 32}
        self.assertEqual(GatewayConfig(**base).agent_interval_seconds, 900)
        self.assertEqual(GatewayConfig(**base, agent_interval_seconds=3600).agent_interval_seconds, 3600)
        for value in (59, 86401, '900', 900.0):
            with self.subTest(value), self.assertRaises(ValueError):
                GatewayConfig(**base, agent_interval_seconds=value)


class EndpointContactTests(unittest.IsolatedAsyncioTestCase):
    register = dashboard_fixtures.DashboardTests.register
    persist = dashboard_fixtures.DashboardTests.persist
    source = dashboard_fixtures.DashboardTests.source
    seed = dashboard_fixtures.DashboardTests.seed
    asyncSetUp = dashboard_fixtures.DashboardTests.asyncSetUp
    make_app = dashboard_fixtures.DashboardTests.make_app
    path = dashboard_fixtures.DashboardTests.path
    get = dashboard_fixtures.DashboardTests.get
    collect_pages = dashboard_fixtures.DashboardTests.collect_pages

    def set_received(self, principal, received_at):
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET received_at=? WHERE client_id=? AND agent_id=?',
                       (received_at, principal.client_id, principal.agent_id))
            db.commit()

    def add_endpoint(self, *, enabled=1):
        endpoint_id = str(uuid4())
        with self.repository._connection() as db:
            db.execute('INSERT INTO agents VALUES (?,?,?,?)', (str(uuid4()), self.principal.client_id, endpoint_id, enabled))
            db.commit()
        return endpoint_id

    async def endpoints(self):
        response = await self.get('endpoints')
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def test_endpoint_reports_latest_authenticated_receipt(self):
        received = (self.reference - timedelta(minutes=5)).isoformat()
        self.set_received(self.principal, received)
        payload = await self.endpoints()
        [item] = payload['items']
        self.assertEqual(item['last_contact_at'], received)
        self.assertEqual(item['contact_state'], 'on_schedule')
        self.assertEqual(payload['metadata']['contact_policy'], {
            'basis': 'authenticated_snapshot_received', 'expected_interval_seconds': 900,
            'overdue_after_intervals': 2, 'silent_after_seconds': 86400, 'future_tolerance_seconds': 300})

    async def test_newest_of_several_snapshots_wins(self):
        later = dashboard_fixtures.replace(self.item, snapshot_id=str(uuid4()))
        self.seed(later)
        old, new = (self.reference - timedelta(hours=30)).isoformat(), (self.reference - timedelta(hours=1)).isoformat()
        with self.repository._connection() as db:
            db.execute('UPDATE authenticated_snapshots SET received_at=? WHERE snapshot_id=?', (old, self.item.snapshot_id))
            db.execute('UPDATE authenticated_snapshots SET received_at=? WHERE snapshot_id=?', (new, later.snapshot_id))
            db.commit()
        [item] = (await self.endpoints())['items']
        self.assertEqual((item['last_contact_at'], item['contact_state']), (new, 'overdue'))

    async def test_quiet_endpoints_become_overdue_then_silent(self):
        for delta, expected in ((timedelta(minutes=31), 'overdue'), (timedelta(days=2), 'silent'),
                                (timedelta(minutes=-10), 'future')):
            with self.subTest(expected):
                self.set_received(self.principal, (self.reference - delta).isoformat())
                [item] = (await self.endpoints())['items']
                self.assertEqual(item['contact_state'], expected)

    async def test_other_clients_receipts_do_not_count(self):
        quiet = self.add_endpoint()
        self.seed(self.other_item, self.other)
        self.set_received(self.other, self.reference.isoformat())
        items = {i['endpoint_id']: i for i in (await self.endpoints())['items']}
        self.assertNotIn(self.other.endpoint_id, items)
        self.assertEqual((items[quiet]['last_contact_at'], items[quiet]['contact_state']), (None, 'never_received'))

    async def test_summary_covers_every_enabled_endpoint_not_only_the_page(self):
        self.set_received(self.principal, (self.reference - timedelta(minutes=1)).isoformat())
        for _ in range(3):
            self.add_endpoint()
        self.add_endpoint(enabled=0)
        response = await self.get('endpoints', params={'limit': 1})
        metadata = response.json()['metadata']
        self.assertEqual(metadata['total'], 5)
        self.assertEqual(metadata['contact_summary'], {'enabled_endpoints': 4, 'on_schedule': 1, 'overdue': 0,
                                                       'silent': 0, 'never_received': 3, 'future': 0})
        self.assertEqual(set(metadata['contact_summary']) - {'enabled_endpoints'}, set(CONTACT_STATES))
        items = await self.collect_pages('endpoints', limit=2)
        self.assertEqual(len(items), 5)
        self.assertTrue(all(i['contact_state'] in CONTACT_STATES for i in items))

    async def test_configured_interval_changes_the_verdict(self):
        self.set_received(self.principal, (self.reference - timedelta(minutes=45)).isoformat())
        self.assertEqual((await self.endpoints())['items'][0]['contact_state'], 'overdue')
        self.app = self.make_app(contact_policy=ContactPolicy(expected_interval_seconds=3600))
        self.client._transport = dashboard_fixtures.httpx.ASGITransport(app=self.app, client=None)
        self.assertEqual((await self.endpoints())['items'][0]['contact_state'], 'on_schedule')

    async def test_invalid_contact_policy_cannot_build_the_app(self):
        with self.assertRaises(ValueError):
            create_dashboard_app(self.database, gateway_secret=dashboard_fixtures.GATEWAY_KEY,
                                 issuer=dashboard_fixtures.ISSUER, cursor_secret=dashboard_fixtures.CURSOR_KEY,
                                 contact_policy={'expected_interval_seconds': 900})

    async def test_reading_contact_state_does_not_write(self):
        with self.repository._connection() as db:
            before = [tuple(r) for r in db.execute('SELECT * FROM authenticated_snapshots ORDER BY 1,2,3')]
        await self.endpoints()
        with self.repository._connection() as db:
            self.assertEqual(before, [tuple(r) for r in db.execute('SELECT * FROM authenticated_snapshots ORDER BY 1,2,3')])
