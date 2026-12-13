"""Daily compliance trend (posture route): day states, carried days, changes, limits and authorization."""
from datetime import date, datetime, timedelta, timezone
import json
import re
import unittest
from uuid import uuid4

import test_backend_dashboard as dashboard_fixtures
from berga_sentinel.agent.models import timestamp
from berga_sentinel.backend.dashboard_posture import posture, posture_options, MAX_POSTURE_ENDPOINTS
from berga_sentinel.backend.dashboard_queries import DashboardReader, InvalidDashboardRequest


INSTANT = re.compile(r'"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?\+00:00)"')


class PostureTests(unittest.IsolatedAsyncioTestCase):
    """The dashboard fixture's endpoint has Microsoft Defender and UAC disabled (today)."""
    base = dashboard_fixtures.DashboardTests
    register, persist, source, seed = base.register, base.persist, base.source, base.seed
    asyncSetUp, make_app, get = base.asyncSetUp, base.make_app, base.get

    def posture_path(self, principal=None):
        return '/dashboard/v1/clients/' + (principal or self.principal).client_id + '/posture'

    async def fetch(self, params=None, principal=None, headers=None):
        return await self.client.get(self.posture_path(principal), params=params,
                                     headers=self.headers if headers is None else headers)

    def collected(self, days_ago, **security):
        """Stores and analyses a copy of the fixture collected `days_ago` days earlier."""
        data = json.loads(self.item.to_json())
        data['snapshot_id'] = str(uuid4())
        for field, value in security.items():
            data['security'][field]['value'] = value
        shift = timedelta(days=days_ago)
        text = INSTANT.sub(lambda m: '"' + (timestamp(m[1]) - shift).isoformat() + '"', json.dumps(data))
        self.service.ingest(text.encode(), self.principal)
        self.processor.process(self.principal, data['snapshot_id'])
        self.analyzer.analyze(self.principal, data['snapshot_id'],
                              reference_time=timestamp(data['completed_at']) - shift + timedelta(seconds=1))
        return data['snapshot_id']

    def today(self):
        return self.reference.astimezone(timezone.utc).date()

    async def test_days_carry_the_last_collection_and_count_only_evaluated_checks(self):
        self.collected(3, uac_enabled=True)
        self.collected(1)
        response = await self.fetch()
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body['schema_version'], 'dashboard.v1')
        series, meta = body['items'], body['metadata']
        self.assertEqual([d['date'] for d in series], [(self.today() - timedelta(days=6 - i)).isoformat() for i in range(7)])
        self.assertEqual([d['computers'] for d in series], [0, 0, 0, 1, 1, 1, 1])
        self.assertEqual([d['reported'] for d in series], [0, 0, 0, 1, 0, 1, 1])
        self.assertIsNone(series[0]['score'])
        three_days, today = series[3], series[6]
        self.assertEqual(today['alert'], three_days['alert'] + 1)  # UAC turned off two days later
        self.assertEqual(series[4], {**three_days, 'date': series[4]['date'], 'reported': 0})
        for day in series[3:]:
            self.assertEqual(day['ok'] + day['alert'] + day['unknown'], 11)
            self.assertEqual(day['score'], round(day['ok'] * 100 / (day['ok'] + day['alert'])))
        self.assertGreater(three_days['score'], today['score'])
        since = {o['control_id']: o for o in meta['open_since']}
        self.assertEqual(since['defender']['since'], series[3]['date'])
        self.assertEqual(since['uac']['since'], series[5]['date'])
        self.assertFalse(since['uac']['before_window'])
        self.assertEqual(meta['events'], [{'date': series[5]['date'], 'endpoint_id': self.principal.endpoint_id,
                                           'control_id': 'uac', 'change': 'alert'}])
        self.assertEqual((meta['days'], meta['computers'], meta['truncated']), (7, 1, False))

    async def test_a_fix_is_an_event_and_a_control_failing_since_the_first_day_is_marked(self):
        self.collected(6, smb1_enabled=True)
        self.collected(2)
        meta = (await self.fetch()).json()['metadata']
        changes = {(e['control_id'], e['change']) for e in meta['events']}
        self.assertEqual(changes, {('smb1', 'ok')})
        self.assertTrue(next(o for o in meta['open_since'] if o['control_id'] == 'defender')['before_window'])
        self.assertNotIn('smb1', {o['control_id'] for o in meta['open_since']})

    async def test_thirty_days_and_the_viewer_offset_shift_the_calendar(self):
        self.collected(20)
        body = (await self.fetch({'days': '30', 'utc_offset': '-180'})).json()
        self.assertEqual(len(body['items']), 30)
        local_today = self.reference.astimezone(timezone(timedelta(hours=-3))).date()
        self.assertEqual(body['items'][-1]['date'], local_today.isoformat())
        self.assertEqual(body['metadata']['utc_offset_minutes'], -180)
        self.assertEqual(sum(1 for d in body['items'] if d['reported']), 2)

    async def test_collections_older_than_the_window_are_ignored(self):
        self.collected(10, uac_enabled=True)
        series = (await self.fetch()).json()['items']
        self.assertEqual([d['computers'] for d in series], [0] * 6 + [1])

    async def test_parameters_are_strict(self):
        for params in ({'days': '8'}, {'days': '07'}, {'utc_offset': '999'}, {'limit': '5'}, {'days': '7', 'x': '1'}):
            response = await self.fetch(params)
            self.assertEqual((response.status_code, response.json()['error']['code']), (400, 'invalid_request'), params)
        response = await self.client.get(self.posture_path() + '?days=7&days=30', headers=self.headers)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(posture_options(None, None)[0], 7)
        with self.assertRaises(InvalidDashboardRequest):
            posture_options('-7', None)

    async def test_authentication_and_permissions(self):
        self.assertEqual((await self.fetch(headers={})).status_code, 401)
        cross = await self.fetch(principal=self.other)
        self.assertEqual((cross.status_code, cross.json()['error']['code']), (404, 'not_available'))
        for permission in ('endpoints:read', 'analyses:read'):
            self.operators.revoke(self.operator_id, self.principal.client_id, permission)
            self.assertEqual((await self.fetch()).status_code, 404, permission)
            self.operators.grant(self.operator_id, self.principal.client_id, frozenset({permission}))
        self.operators.revoke(self.operator_id, self.principal.client_id, 'inventory:read')
        self.assertEqual((await self.fetch()).status_code, 200)

    async def test_disabled_endpoints_are_left_out_and_the_store_is_unchanged(self):
        def dump():
            with self.repository._connection() as db:
                return [tuple(r) for t in ('agents', 'risk_analyses', 'inventory_snapshots')
                        for r in db.execute(f'SELECT * FROM {t} ORDER BY 1')]
        before = dump()
        self.assertEqual((await self.fetch()).json()['metadata']['computers'], 1)
        self.assertEqual(dump(), before)
        with self.repository._connection() as db:
            db.execute('UPDATE agents SET enabled=0 WHERE endpoint_id=?', (self.principal.endpoint_id,))
            db.commit()
        body = (await self.fetch()).json()
        self.assertEqual((body['metadata']['computers'], body['items'][-1]['computers']), (0, 0))

    async def test_route_is_allowed_through_the_gateway_rules(self):
        from berga_sentinel.backend.gateway_api import ROUTE
        client_id = self.principal.client_id
        self.assertEqual(ROUTE.fullmatch(f'/dashboard/v1/clients/{client_id}/posture')[2], 'posture')
        self.assertIsNone(ROUTE.fullmatch(f'/dashboard/v1/clients/{client_id}/posture/x'))

    def test_reader_bounds(self):
        self.assertGreaterEqual(MAX_POSTURE_ENDPOINTS, 20)
        reader = DashboardReader(self.repository, cursor_secret=dashboard_fixtures.CURSOR_KEY)
        with self.assertRaises(InvalidDashboardRequest):
            posture(reader, None, self.principal.client_id, days=14)


if __name__ == '__main__':
    unittest.main()
