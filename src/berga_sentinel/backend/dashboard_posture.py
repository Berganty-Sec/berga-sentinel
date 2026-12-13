"""Daily compliance trend of one client, read from the analyses the server already keeps.

No new table and no background job: snapshots and their analyses stay for the retention
period (90 days by default), so the trend is computed on request.

For each computer and each local calendar day of the window, the state of the day is
the last analysed snapshot collected up to the end of that day (a computer that did not
report on a day keeps its previous state, as consoles such as Microsoft Defender show
the last known state). Only snapshots collected inside the window count: before its
first collection in the window a computer is simply absent from the day.

Each snapshot is read with the same rules as the dashboard cards
(dashboard_report.security_controls, kept in parity with frontend/core.js). The score
of a day is approved checks / evaluated checks; checks that could not be verified are
reported apart and never count as failures.
"""
from datetime import datetime, time, timedelta, timezone
import re

from ..agent.models import timestamp
from .analysis import _reference
from .analysis_storage import require_analysis_schema
from .dashboard_queries import SCHEMA_VERSION, EndpointScope, InvalidDashboardRequest
from .dashboard_report import security_controls
from .operator_storage import authorize_operator
from .processing_storage import require_processing_schema


POSTURE_DAYS = (7, 30)
MAX_POSTURE_ENDPOINTS = 50
MAX_POSTURE_EVENTS = 40
POSTURE_PERMISSIONS = ('endpoints:read', 'analyses:read')


def posture_options(days, utc_offset):
    """Validates ?days= (7 or 30) and ?utc_offset= (minutes east of UTC, -840..840)."""
    count = 7
    if days is not None:
        if days not in {str(d) for d in POSTURE_DAYS}:
            raise InvalidDashboardRequest('Invalid posture window')
        count = int(days)
    offset = 0
    if utc_offset is not None:
        if not re.fullmatch(r'-?\d{1,3}', utc_offset) or not -840 <= int(utc_offset) <= 840:
            raise InvalidDashboardRequest('Invalid UTC offset')
        offset = int(utc_offset)
    return count, timezone(timedelta(minutes=offset))


def _score(ok, alert):
    evaluated = ok + alert
    return round(ok * 100 / evaluated) if evaluated else None


def posture(reader, context, client_id, *, days=7, tz=timezone.utc, reference_time=None):
    """Per-day score series, when each failing control started, and control changes."""
    if days not in POSTURE_DAYS or not isinstance(tz, timezone):
        raise InvalidDashboardRequest('Invalid posture window')
    reference = _reference(reference_time)
    today = reference.astimezone(tz).date()
    dates = [today - timedelta(days=days - 1 - i) for i in range(days)]
    window_start = datetime.combine(dates[0], time(), tz).astimezone(timezone.utc)
    with reader.repository._connection() as db:
        db.execute('BEGIN')
        for permission in POSTURE_PERMISSIONS:
            authorize_operator(db, context, client_id, permission)
        require_processing_schema(db)
        require_analysis_schema(db)
        agents = db.execute('''SELECT endpoint_id,agent_id FROM agents WHERE client_id=? AND enabled=1
            ORDER BY endpoint_id LIMIT ?''', (client_id, MAX_POSTURE_ENDPOINTS + 1)).fetchall()
        truncated = len(agents) > MAX_POSTURE_ENDPOINTS
        computers = []
        for agent in agents[:MAX_POSTURE_ENDPOINTS]:
            scope = EndpointScope(client_id, agent['agent_id'], agent['endpoint_id'])
            computers.append((scope, _daily_states(reader, db, scope, dates, tz, window_start, reference)))

    series = []
    for index, day in enumerate(dates):
        states = [daily[index] for _, daily in computers if daily[index] is not None]
        ok = sum(s['ok'] for s in states)
        alert = sum(s['alert'] for s in states)
        unknown = sum(s['unknown'] for s in states)
        series.append({'date': day.isoformat(), 'computers': len(states), 'reported': sum(s['reported'] for s in states),
                       'ok': ok, 'alert': alert, 'unknown': unknown, 'score': _score(ok, alert)})

    open_since, events = [], []
    for scope, daily in computers:
        last = daily[-1]
        if last is not None:
            for control in last['alert_controls']:
                start = len(daily) - 1
                while start > 0 and daily[start - 1] is not None and control in daily[start - 1]['alert_controls']:
                    start -= 1
                open_since.append({'endpoint_id': scope.endpoint_id, 'control_id': control,
                                   'since': dates[start].isoformat(), 'before_window': start == 0})
        for index in range(1, len(daily)):
            before, after = daily[index - 1], daily[index]
            if before is None or after is None or not after['reported']:
                continue
            for control, tone in after['tones'].items():
                previous = before['tones'].get(control)
                if {previous, tone} == {'ok', 'alert'}:
                    events.append({'date': dates[index].isoformat(), 'endpoint_id': scope.endpoint_id,
                                   'control_id': control, 'change': 'alert' if tone == 'alert' else 'ok'})
    events.sort(key=lambda e: (e['date'], e['change'] == 'alert', e['endpoint_id'], e['control_id']), reverse=True)
    return {'schema_version': SCHEMA_VERSION, 'as_of': reference.isoformat(),
            'items': series,
            'page': {'limit': days, 'returned': len(series), 'next_cursor': None},
            'metadata': {'days': days, 'utc_offset_minutes': int(tz.utcoffset(None).total_seconds() // 60),
                         'computers': len(computers), 'truncated': truncated,
                         'max_computers': MAX_POSTURE_ENDPOINTS,
                         'basis': 'last_analysed_collection_up_to_each_local_day',
                         'score': 'approved_checks_over_evaluated_checks',
                         'open_since': open_since, 'events': events[:MAX_POSTURE_EVENTS],
                         'events_truncated': len(events) > MAX_POSTURE_EVENTS}}


def _daily_states(reader, db, scope, dates, tz, window_start, reference):
    """One entry per day (None before the first collection in the window)."""
    # Receipt always follows collection, so receipts before the window cannot hold a
    # collection inside it. Keys only; each chosen analysis BLOB is decoded once.
    rows = db.execute('''SELECT r.snapshot_id,r.analysis_id,r.analyzed_at,s.completed_at FROM risk_analyses r
        JOIN inventory_snapshots s ON s.client_id=r.client_id AND s.agent_id=r.agent_id AND s.snapshot_id=r.snapshot_id
        WHERE r.client_id=? AND r.agent_id=? AND r.endpoint_id=? AND s.received_at>=?''',
        (scope.client_id, scope.agent_id, scope.endpoint_id, window_start.isoformat())).fetchall()
    active = reader.analyzer.analysis_id
    best = {}
    for row in rows:
        try:
            collected = timestamp(row['completed_at'])
        except ValueError:
            continue
        if collected < window_start or collected > reference:
            continue
        day = collected.astimezone(tz).date()
        rank = (collected, row['analysis_id'] == active, row['analyzed_at'], row['snapshot_id'])
        if day not in best or rank > best[day][0]:
            best[day] = (rank, row['snapshot_id'], row['analysis_id'])
    if not best:
        return [None] * len(dates)
    latest_projection = reader._projection(db, scope)
    latest_source = db.execute('''SELECT snapshot_id FROM authenticated_snapshots
        WHERE client_id=? AND agent_id=? AND endpoint_id=? AND authenticated=1
        ORDER BY received_at DESC,snapshot_id DESC LIMIT 1''',
        (scope.client_id, scope.agent_id, scope.endpoint_id)).fetchone()
    daily, state = [], None
    for day in dates:
        reported = day in best
        if reported:
            _, snapshot_id, analysis_id = best[day]
            row = db.execute('''SELECT * FROM risk_analyses WHERE client_id=? AND agent_id=? AND snapshot_id=?
                AND analysis_id=? AND endpoint_id=?''',
                (scope.client_id, scope.agent_id, snapshot_id, analysis_id, scope.endpoint_id)).fetchone()
            value = reader._analysis_value(db, scope.client_id, scope, row, latest_projection, latest_source, reference)
            cards = security_controls(value, tz)
            tones = {c['id']: c['tone'] for c in cards['controls']}
            state = {'ok': cards['ok'], 'alert': cards['alert'], 'unknown': cards['unknown'], 'tones': tones,
                     'alert_controls': [c for c, tone in tones.items() if tone == 'alert']}
        daily.append(None if state is None else {**state, 'reported': reported})
    return daily
