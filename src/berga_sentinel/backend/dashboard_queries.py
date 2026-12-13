"""Operator-authorized read projections; agent credentials are never impersonated."""
import base64
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import math

from ..agent.models import canonical_uuid, encode, strict_json, timestamp
from .analysis import AnalysisPolicy, CentralRiskAnalyzer, _freshness, _reference
from .analysis_models import AnalysisState
from .analysis_storage import require_analysis_schema
from .operator_storage import authorize_operator, DashboardNotAvailable, resolve_operator
from .processing import SnapshotProcessor
from .processing_storage import require_processing_schema
from .worker import ACTIVE, ERROR_CODES
from .worker_models import WorkerPolicy, WorkerIntegrityError
from .worker_storage import require_worker_schema


SCHEMA_VERSION = 'dashboard.v1'
CONTACT_STATES = ('on_schedule', 'overdue', 'silent', 'never_received', 'future')


@dataclass(frozen=True)
class ContactPolicy:
    """How long an endpoint may stay quiet before the dashboard flags it.

    Contact means the backend accepted an authenticated snapshot from the
    endpoint's agent. It is not a ping: a powered-on machine whose agent
    cannot reach the backend is reported exactly like one that is switched off.
    """
    expected_interval_seconds: int = 900
    overdue_after_intervals: int = 2
    silent_after_seconds: int = 86400
    future_tolerance_seconds: int = 300

    def __post_init__(self):
        for name, lower, upper in (('expected_interval_seconds', 60, 86400), ('overdue_after_intervals', 2, 10),
                                   ('silent_after_seconds', 120, 30 * 86400), ('future_tolerance_seconds', 0, 3600)):
            if type(getattr(self, name)) is not int or not lower <= getattr(self, name) <= upper:
                raise ValueError('Invalid contact policy')
        if self.silent_after_seconds <= self.overdue_seconds:
            raise ValueError('Silent threshold must exceed the overdue threshold')

    @property
    def overdue_seconds(self):
        return self.expected_interval_seconds * self.overdue_after_intervals


def contact_state(last_received_at, reference, policy):
    if last_received_at is None:
        return 'never_received'
    age = (reference - timestamp(last_received_at)).total_seconds()
    if age < -policy.future_tolerance_seconds:
        return 'future'
    if age <= policy.overdue_seconds:
        return 'on_schedule'
    return 'overdue' if age <= policy.silent_after_seconds else 'silent'


class InvalidDashboardRequest(Exception):
    pass


class ExpiredDashboardCursor(InvalidDashboardRequest):
    pass


class DashboardResponseLimit(Exception):
    pass


@dataclass(frozen=True)
class EndpointScope:
    """Data association after operator authorization, not an agent principal."""
    client_id: str
    agent_id: str
    endpoint_id: str


class CursorCodec:
    def __init__(self, secret):
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError('Dedicated private cursor signing key required')
        self.secret = secret

    @staticmethod
    def scope(context, resource, client_id, endpoint_id):
        return hashlib.sha256('|'.join((context.operator_id, resource, client_id, endpoint_id or '')).encode()).hexdigest()

    def encode(self, scope, last, snapshot, reference):
        raw = json.dumps({'v': 1, 'scope': scope, 'last': last, 'snapshot': snapshot,
                          'expires': reference.timestamp() + 300}, sort_keys=True, separators=(',', ':')).encode()
        body = base64.urlsafe_b64encode(raw).rstrip(b'=')
        tag = base64.urlsafe_b64encode(hmac.digest(self.secret, body, 'sha256')).rstrip(b'=')
        return (body + b'.' + tag).decode('ascii')

    def decode(self, cursor, scope, reference):
        try:
            if not isinstance(cursor, str) or len(cursor) > 2048:
                raise ValueError('Invalid cursor')
            body, tag = cursor.encode('ascii').split(b'.')
            expected = base64.urlsafe_b64encode(hmac.digest(self.secret, body, 'sha256')).rstrip(b'=')
            if not hmac.compare_digest(tag, expected):
                raise ValueError('Invalid cursor signature')
            raw = strict_json(base64.b64decode(body + b'=' * (-len(body) % 4), altchars=b'-_', validate=True))
            if (set(raw) != {'v', 'scope', 'last', 'snapshot', 'expires'} or type(raw['v']) is not int
                    or raw['v'] != 1 or raw['scope'] != scope
                    or type(raw['expires']) not in (int, float) or not math.isfinite(raw['expires'])
                    or not isinstance(raw['last'], list)):
                raise ValueError('Invalid cursor contract')
            if raw['expires'] <= reference.timestamp():
                raise ExpiredDashboardCursor('Pagination expired')
            return raw
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
            raise InvalidDashboardRequest('Invalid pagination cursor') from None


class DashboardReader:
    def __init__(self, repository, *, cursor_secret, max_response_bytes=256 * 1024, contact_policy=None):
        if type(max_response_bytes) is not int or not 8192 <= max_response_bytes <= 1024 * 1024:
            raise ValueError('Invalid dashboard response budget')
        self.contact_policy = ContactPolicy() if contact_policy is None else contact_policy
        if not isinstance(self.contact_policy, ContactPolicy):
            raise ValueError('Explicit contact policy required')
        self.repository = repository
        self.cursors = CursorCodec(cursor_secret)
        self.max_response_bytes = max_response_bytes
        self.analyzer = CentralRiskAnalyzer(repository)

    @staticmethod
    def _endpoint(db, client_id, endpoint_id):
        try:
            canonical_uuid(endpoint_id)
        except ValueError:
            raise DashboardNotAvailable('Resource not available') from None
        row = db.execute('SELECT * FROM agents WHERE client_id=? AND endpoint_id=?', (client_id, endpoint_id)).fetchone()
        if row is None:
            raise DashboardNotAvailable('Resource not available')
        return EndpointScope(client_id, row['agent_id'], endpoint_id)

    @staticmethod
    def _projection(db, scope, snapshot_id=None):
        query = 'SELECT * FROM inventory_snapshots WHERE client_id=? AND agent_id=? AND endpoint_id=?'
        args = [scope.client_id, scope.agent_id, scope.endpoint_id]
        if snapshot_id is not None:
            query += ' AND snapshot_id=?'
            args.append(snapshot_id)
        query += ' ORDER BY completed_order DESC,snapshot_id DESC LIMIT 1'
        row = db.execute(query, args).fetchone()
        return None if row is None else SnapshotProcessor._read_projection(db, scope, row)

    def _cursor(self, context, resource, client_id, endpoint_id, cursor, reference):
        scope = self.cursors.scope(context, resource, client_id, endpoint_id)
        return scope, self.cursors.decode(cursor, scope, reference) if cursor is not None else None

    def _page(self, entries, scope, snapshot, limit, reference, *, metadata=None):
        # Entries include private ordering keys, stripped from returned JSON.
        selected = entries[:limit]
        more = len(entries) > limit
        while True:
            next_cursor = self.cursors.encode(scope, selected[-1][0], snapshot, reference) if more and selected else None
            result = {'schema_version': SCHEMA_VERSION, 'as_of': reference.isoformat(),
                      'items': [entry[1] for entry in selected],
                      'page': {'limit': limit, 'returned': len(selected), 'next_cursor': next_cursor},
                      'metadata': metadata or {}}
            size = len(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode())
            if size <= self.max_response_bytes:
                return result
            if len(selected) <= 1:
                raise DashboardResponseLimit('Dashboard response exceeds budget')
            selected.pop()
            more = True

    @staticmethod
    def _limit(limit):
        if type(limit) is not int or not 1 <= limit <= 50:
            raise InvalidDashboardRequest('Page limit must be between 1 and 50')

    def endpoints(self, context, client_id, *, limit=20, cursor=None, reference_time=None):
        self._limit(limit)
        reference = _reference(reference_time)
        with self.repository._connection() as db:
            db.execute('BEGIN')
            authorize_operator(db, context, client_id, 'endpoints:read')
            scope, decoded = self._cursor(context, 'endpoints', client_id, None, cursor, reference)
            after = ''
            if decoded:
                if len(decoded['last']) != 1 or decoded['snapshot'] is not None:
                    raise InvalidDashboardRequest('Invalid endpoint cursor')
                try:
                    after = canonical_uuid(decoded['last'][0])
                except ValueError:
                    raise InvalidDashboardRequest('Invalid endpoint cursor') from None
            rows = db.execute('''SELECT endpoint_id,agent_id,enabled FROM agents
                WHERE client_id=? AND endpoint_id>? ORDER BY endpoint_id LIMIT ?''', (client_id, after, limit + 1)).fetchall()
            for row in rows:
                canonical_uuid(row['endpoint_id'])
                canonical_uuid(row['agent_id'])
            last_contact = self._last_contact(db, client_id)
            policy = self.contact_policy
            entries = []
            for r in rows:
                received = last_contact.get(r['endpoint_id'])
                entries.append(([r['endpoint_id']], {'client_id': client_id, 'endpoint_id': r['endpoint_id'],
                       'agent_id': r['agent_id'], 'enabled': bool(r['enabled']), 'last_contact_at': received,
                       'contact_state': contact_state(received, reference, policy)}))
            summary = dict.fromkeys(CONTACT_STATES, 0)
            enabled = db.execute('SELECT endpoint_id FROM agents WHERE client_id=? AND enabled=1', (client_id,)).fetchall()
            for row in enabled:
                summary[contact_state(last_contact.get(row['endpoint_id']), reference, policy)] += 1
            total = db.execute('SELECT count(*) FROM agents WHERE client_id=?', (client_id,)).fetchone()[0]
            return self._page(entries, scope, None, limit, reference, metadata={
                'order': 'endpoint_id:asc', 'total': total,
                'contact_summary': {'enabled_endpoints': len(enabled), **summary},
                'contact_policy': {'basis': 'authenticated_snapshot_received', **asdict(policy)}})

    @staticmethod
    def _last_contact(db, client_id):
        """Latest authenticated receipt per endpoint, from the agent registry binding only.

        received_at is always written by the backend as UTC isoformat(), so the
        text MAX is the chronological maximum; timestamp() still validates it.
        """
        rows = db.execute('''SELECT a.endpoint_id, MAX(s.received_at) AS received_at FROM agents a
            JOIN authenticated_snapshots s ON s.client_id=a.client_id AND s.agent_id=a.agent_id
                AND s.endpoint_id=a.endpoint_id AND s.authenticated=1
            WHERE a.client_id=? GROUP BY a.endpoint_id''', (client_id,)).fetchall()
        latest = {}
        for row in rows:
            if timestamp(row['received_at']).utcoffset().total_seconds() != 0:
                raise ValueError('Backend receipt time must be UTC')
            latest[row['endpoint_id']] = row['received_at']
        return latest

    def clients(self, context, *, limit=20, cursor=None, reference_time=None):
        """Only grants in the existing registry; no second permission source."""
        self._limit(limit)
        reference = _reference(reference_time)
        with self.repository._connection() as db:
            db.execute('BEGIN')
            if resolve_operator(db, context.issuer, context.subject) != context:
                from .operator_storage import UnauthorizedOperator
                raise UnauthorizedOperator('Authentication required')
            scope, decoded = self._cursor(context, 'clients', '', None, cursor, reference)
            after = ''
            if decoded:
                if len(decoded['last']) != 1 or decoded['snapshot'] is not None:
                    raise InvalidDashboardRequest('Invalid client cursor')
                try:
                    after = canonical_uuid(decoded['last'][0])
                except ValueError:
                    raise InvalidDashboardRequest('Invalid client cursor') from None
            rows = db.execute('''SELECT DISTINCT client_id FROM operator_permissions
                WHERE operator_id=? AND client_id>? ORDER BY client_id LIMIT ?''',
                (context.operator_id, after, limit + 1)).fetchall()
            entries = []
            for row in rows:
                client_id = canonical_uuid(row['client_id'])
                permissions = [p[0] for p in db.execute('''SELECT permission FROM operator_permissions
                    WHERE operator_id=? AND client_id=? ORDER BY permission''', (context.operator_id, client_id))]
                entries.append(([client_id], {'client_id': client_id, 'permissions': permissions}))
            total = db.execute('''SELECT count(*) FROM agents a WHERE EXISTS
                (SELECT 1 FROM operator_permissions p WHERE p.operator_id=?
                 AND p.client_id=a.client_id AND p.permission='endpoints:read')''', (context.operator_id,)).fetchone()[0]
            return self._page(entries, scope, None, limit, reference,
                              metadata={'order': 'client_id:asc', 'total_authorized_endpoints': total})

    def inventory(self, context, client_id, endpoint_id, *, limit=20, cursor=None, reference_time=None):
        self._limit(limit)
        reference = _reference(reference_time)
        with self.repository._connection() as db:
            db.execute('BEGIN')
            authorize_operator(db, context, client_id, 'inventory:read')
            endpoint = self._endpoint(db, client_id, endpoint_id)
            require_processing_schema(db)
            scope, decoded = self._cursor(context, 'inventory', client_id, endpoint_id, cursor, reference)
            after, snapshot = '', None
            if decoded:
                if len(decoded['last']) != 1 or not isinstance(decoded['last'][0], str) or len(decoded['last'][0]) > 256:
                    raise InvalidDashboardRequest('Invalid inventory cursor')
                try:
                    snapshot = canonical_uuid(decoded['snapshot'])
                except ValueError:
                    raise InvalidDashboardRequest('Invalid inventory cursor') from None
                after = decoded['last'][0]
            projection = self._projection(db, endpoint, snapshot)
            if projection is None:
                raise DashboardNotAvailable('Resource not available')
            policy = AnalysisPolicy()
            entries = []
            for observation in projection.observations:
                path = observation.field_path
                # Publish typed inventory projection, not security/software/raw snapshot.
                if path <= after or path == 'identity.agent_id' or not path.startswith(('identity.', 'inventory.')):
                    continue
                item = observation.field
                entries.append(([path], {'field': path, 'value': item.value, 'status': item.status.value,
                    'collection_error': item.error, 'source': item.source, 'observed_at': item.observed_at,
                    'freshness': _freshness(item.observed_at, reference, policy)}))
                if len(entries) >= limit + 1:
                    break
            latest = db.execute('''SELECT state,snapshot_id FROM authenticated_snapshots
                WHERE client_id=? AND agent_id=? AND endpoint_id=? AND authenticated=1
                ORDER BY received_at DESC,snapshot_id DESC LIMIT 1''',
                (client_id, endpoint.agent_id, endpoint_id)).fetchone()
            metadata = {'client_id': client_id, 'endpoint_id': endpoint_id, 'agent_id': endpoint.agent_id,
                'snapshot_id': projection.snapshot_id, 'started_at': projection.started_at,
                'completed_at': projection.completed_at, 'received_at': projection.received_at,
                'projected_at': projection.projected_at,
                'collection_state': projection.collection_state,
                'freshness': _freshness(projection.started_at, reference, policy),
                'latest_ingestion_state': latest['state'] if latest else 'not_received',
                'is_latest_received_snapshot': bool(latest and latest['snapshot_id'] == projection.snapshot_id),
                'freshness_policy': asdict(policy), 'order': 'field:asc'}
            if _freshness(projection.completed_at, reference, policy) == 'future':
                metadata['freshness'] = 'future'
            return self._page(entries, scope, projection.snapshot_id, limit, reference, metadata=metadata)

    def current_analysis(self, context, client_id, endpoint_id, *, reference_time=None):
        """One active-contract result for the latest processed AND received source.

        Empty items means unavailable, never a safe conclusion. Reuse the same
        authorization, integrity, freshness, sanitization and response budget.
        """
        return self.analyses(context, client_id, endpoint_id, limit=1,
                             reference_time=reference_time, _current=True)

    def _analysis_value(self, db, client_id, endpoint, row, latest_projection, latest_source, reference):
        """One stored analysis as the dashboard reads it (shared by the history page and the posture trend)."""
        endpoint_id = endpoint.endpoint_id
        projection = self._projection(db, endpoint, row['snapshot_id'])
        if projection is None:
            raise DashboardNotAvailable('Resource not available')
        result = CentralRiskAnalyzer._decode(row, projection)
        policy = AnalysisPolicy(**result.configuration['policy'])
        freshness = _freshness(projection.started_at, reference, policy)
        if _freshness(projection.completed_at, reference, policy) == 'future':
            freshness = 'future'
        latest_processed = bool(latest_projection and latest_projection.snapshot_id == result.snapshot_id)
        latest_received = bool(latest_source and latest_source[0] == result.snapshot_id)
        active_version = result.analysis_id == self.analyzer.analysis_id
        currentness = (freshness if freshness != 'fresh' else 'superseded' if not latest_processed or not latest_received
                       else 'historical_version' if not active_version else 'current')
        effective = result.state if currentness == 'current' or result.state == AnalysisState.FAILED else AnalysisState.NOT_ANALYZABLE
        field_map = {o.field_path: o.field for o in result.observations}
        evaluations = []
        for evaluation in result.evaluations:
            evaluations.append({'rule_id': evaluation.rule_id, 'state': evaluation.state,
                'evidence_kind': evaluation.evidence_kind,
                'observations': [{'field': path, **encode(field_map[path])} for path in evaluation.observation_paths],
                'evidence': [{'kind': e.kind, 'value': e.value, 'source': e.source,
                             'observed_at': e.observed_at, 'confidence': e.confidence} for e in evaluation.evidence]})
        # Every collected Windows security control of this snapshot, rule-backed or
        # descriptive only (realtime protection, signatures, Windows Update), so the
        # dashboard can show each control's own state instead of only findings.
        security_observations = [{'field': path, **encode(field_map[path])}
                                 for path in sorted(field_map) if path.startswith('security.')]
        findings = [{'rule_id': f.rule_id, 'evaluation_state': 'finding', 'title': f.title,
            'severity': f.severity, 'risk_score': f.risk_score, 'confidence': f.confidence,
            'evidence': f.evidence, 'recommendation': f.recommendation, 'category': f.category,
            'justification': f.justification, 'risk_justification': f.risk_justification} for f in result.findings]
        value = {'client_id': client_id, 'endpoint_id': endpoint_id, 'agent_id': endpoint.agent_id,
            'snapshot_id': result.snapshot_id, 'analysis_id': result.analysis_id,
            'state': result.state.value, 'effective_state': effective.value, 'freshness': freshness,
            'currentness': currentness, 'is_latest_processed_snapshot': latest_processed,
            'is_latest_received_snapshot': latest_received, 'is_current_rule_version': active_version,
            'rules_version': result.rules_version, 'engine_version': result.engine_version,
            'configuration': result.configuration, 'reference_at': result.reference_at,
            'analyzed_at': result.analyzed_at, 'started_at': projection.started_at,
            'completed_at': projection.completed_at, 'received_at': projection.received_at,
            'projected_at': projection.projected_at, 'collection_state': projection.collection_state,
            'error_code': result.error_code, 'findings': findings, 'evaluations': evaluations,
            'security_observations': security_observations,
            'scope': 'supported_windows_posture_controls'}
        return value

    def analyses(self, context, client_id, endpoint_id, *, limit=20, cursor=None, reference_time=None, _current=False):
        self._limit(limit)
        reference = _reference(reference_time)
        with self.repository._connection() as db:
            db.execute('BEGIN')
            authorize_operator(db, context, client_id, 'analyses:read')
            endpoint = self._endpoint(db, client_id, endpoint_id)
            require_processing_schema(db)
            require_analysis_schema(db)
            latest_projection = self._projection(db, endpoint)
            latest_source = db.execute('''SELECT snapshot_id FROM authenticated_snapshots
                WHERE client_id=? AND agent_id=? AND endpoint_id=? AND authenticated=1
                ORDER BY received_at DESC,snapshot_id DESC LIMIT 1''',
                (client_id, endpoint.agent_id, endpoint_id)).fetchone()
            scope, decoded = self._cursor(context, 'analyses', client_id, endpoint_id, cursor, reference)
            # Fetch bounded keys first; never load a page of raw analysis BLOBs at once.
            query = 'SELECT client_id,agent_id,snapshot_id,analysis_id FROM risk_analyses WHERE client_id=? AND agent_id=? AND endpoint_id=?'
            args = [client_id, endpoint.agent_id, endpoint_id]
            if _current:
                # Bind exactly; no history scan or fallback to an older success.
                query += ' AND snapshot_id=? AND analysis_id=?'
                snapshot = (latest_projection.snapshot_id if latest_projection and latest_source
                            and latest_projection.snapshot_id == latest_source[0] else '')
                args.extend((snapshot, self.analyzer.analysis_id))
            if decoded:
                try:
                    if len(decoded['last']) != 2 or decoded['snapshot'] is not None:
                        raise ValueError('Invalid analysis cursor')
                    previous, version = decoded['last']
                    canonical_uuid(previous)
                    if not isinstance(version, str) or len(version) != 64 or any(c not in '0123456789abcdef' for c in version):
                        raise ValueError('Invalid analysis version')
                except ValueError:
                    raise InvalidDashboardRequest('Invalid analysis cursor') from None
                query += ' AND (snapshot_id>? OR (snapshot_id=? AND analysis_id>?))'
                args.extend((previous, previous, version))
            query += ' ORDER BY snapshot_id,analysis_id LIMIT ?'
            args.append(limit + 1)
            rows = db.execute(query, args).fetchall()
            entries = []
            for key in rows:
                row = db.execute('''SELECT * FROM risk_analyses WHERE client_id=? AND agent_id=?
                    AND snapshot_id=? AND analysis_id=? AND endpoint_id=?''',
                    (client_id, endpoint.agent_id, key['snapshot_id'], key['analysis_id'], endpoint_id)).fetchone()
                if row is None:
                    raise DashboardNotAvailable('Resource not available')
                value = self._analysis_value(db, client_id, endpoint, row, latest_projection, latest_source, reference)
                entries.append(([value['snapshot_id'], value['analysis_id']], value))
            return self._page(entries, scope, None, limit, reference,
                              metadata={'order': 'snapshot_id:asc,analysis_id:asc', 'history': not _current, 'selection': 'current' if _current else 'history'})

    def worker(self, context, client_id, *, reference_time=None):
        reference = _reference(reference_time)
        tick = reference.timestamp()
        with self.repository._connection() as db:
            db.execute('BEGIN')
            authorize_operator(db, context, client_id, 'worker:read')
            require_worker_schema(db)
            rows = db.execute('SELECT * FROM worker_tasks WHERE client_id=? AND analysis_id=?',
                              (client_id, self.analyzer.analysis_id)).fetchall()
            unregistered = db.execute('''SELECT count(*) FROM authenticated_snapshots s
                WHERE s.client_id=? AND s.authenticated=1 AND NOT EXISTS (SELECT 1 FROM worker_tasks t
                    WHERE t.client_id=s.client_id AND t.agent_id=s.agent_id AND t.snapshot_id=s.snapshot_id AND t.analysis_id=?)''',
                (client_id, self.analyzer.analysis_id)).fetchone()[0]
            for row in rows:
                try:
                    policy = WorkerPolicy(**strict_json(row['policy']))
                    if (row['policy'] != policy.serialized() or not 0 <= row['attempts'] <= policy.max_attempts
                            or type(row['attempts']) is not int
                            or any(not math.isfinite(row[n]) or row[n] < 0 for n in ('next_at', 'lease_until'))
                            or row['error_code'] not in ERROR_CODES
                            or (row['state'] in ACTIVE) != (row['lease_token'] is not None and row['lease_until'] > 0)
                            or (row['state'] not in ACTIVE and (row['lease_token'] is not None or row['lease_until'] != 0))
                            or (row['state'] == 'ready' and row['attempts'] != 0)
                            or (row['state'] != 'ready' and row['attempts'] == 0)
                            or (row['state'] == 'projecting' and row['phase'] != 'projection')
                            or (row['state'] in {'analyzing', 'done'} and row['phase'] != 'analysis')
                            or (row['state'] in {'done', 'blocked', 'exhausted'} and row['next_at'] != 0)
                            or (row['state'] == 'done') != (row['outcome'] is not None)):
                        raise ValueError('Invalid worker aggregate source')
                    if row['lease_token'] is not None:
                        canonical_uuid(row['lease_token'])
                    if db.execute('''SELECT 1 FROM authenticated_snapshots WHERE client_id=? AND agent_id=?
                        AND snapshot_id=? AND endpoint_id=? AND authenticated=1''',
                        (client_id, row['agent_id'], row['snapshot_id'], row['endpoint_id'])).fetchone() is None:
                        raise ValueError('Invalid worker binding')
                except (ValueError, TypeError, KeyError):
                    raise WorkerIntegrityError('Invalid worker aggregate source') from None
            pending = [r for r in rows if r['state'] in {'ready', 'retry_wait', *ACTIVE}]
            due = [max(r['next_at'], r['lease_until']) for r in pending]
            metrics = {'pending': len(pending) + unregistered, 'unregistered': unregistered,
                'delayed': sum(t > tick for t in due), 'active_leases': sum(r['state'] in ACTIVE and r['lease_until'] > tick for r in rows),
                'completed_total': sum(r['state'] == 'done' for r in rows),
                'partial_total': sum(r['outcome'] == 'partial' for r in rows),
                'not_analyzable_total': sum(r['outcome'] == 'not_analyzable' for r in rows),
                'blocked_total': sum(r['state'] == 'blocked' for r in rows),
                'exhausted_total': sum(r['state'] == 'exhausted' for r in rows),
                'total_attempts': sum(r['attempts'] for r in rows),
                'next_delay_seconds': max(0.0, min(due) - tick) if due and not unregistered else 0.0}
            return {'schema_version': SCHEMA_VERSION, 'as_of': reference.isoformat(),
                    'analysis_version': self.analyzer.analysis_id, 'metrics': metrics}

    # Presence across scans: devices seen answering earlier scans of the same scope
    # within this window, but absent or silent in the latest one, are listed as offline.
    NETWORK_HISTORY_DAYS = 30
    NETWORK_HISTORY_SCANS = 50  # only without the asset history (network schema 1)
    NETWORK_RECENT_EVENTS = 30
    NETWORK_FINDINGS_LISTED = 200

    def network(self, context, client_id, *, limit=20, cursor=None, reference_time=None):
        """Devices of the client's latest network auditor scan (network_scan.v1 or v2), with presence.

        presence: online (answered the latest scan), no_response (in the latest scan only
        through the ARP cache) or offline (answered an earlier scan of the same scope in
        the last NETWORK_HISTORY_DAYS days, absent now). last_seen_at is the completion
        time of the newest scan in which the device answered. Devices are matched across
        scans by MAC, or by IP when no MAC was observed; never associated with an endpoint.
        Requires the same inventory permission as endpoint inventory.
        """
        import ipaddress
        import re
        from datetime import timedelta
        from ..agent.models import validate_network_scan
        from .authenticated_storage import (network_assets_present, network_findings, network_schema_present,
                                            recent_network_events, require_network_schema)
        self._limit(limit)
        reference = _reference(reference_time)

        def load(row):
            if hashlib.sha256(row['content']).hexdigest() != row['digest']:
                raise ValueError('Network scan integrity failure')
            scan = validate_network_scan(strict_json(row['content'].decode('utf-8')))
            if (scan['scan_id'] != row['scan_id'] or scan['agent_id'] != row['agent_id']
                    or len(scan['devices']) != row['device_count'] or scan['scope'] != row['scope']):
                raise ValueError('Network scan integrity failure')
            return scan

        def identity(device):
            return device['mac'] or 'ip:' + device['ip']

        joined = ('SELECT n.* FROM network_scans n JOIN agents a ON a.client_id=n.client_id '
                  'AND a.agent_id=n.agent_id AND a.endpoint_id=n.endpoint_id WHERE n.client_id=?')
        with self.repository._connection() as db:
            db.execute('BEGIN')
            authorize_operator(db, context, client_id, 'inventory:read')
            if not network_schema_present(db):
                raise DashboardNotAvailable('Resource not available')
            require_network_schema(db)
            scope, decoded = self._cursor(context, 'network', client_id, None, cursor, reference)
            after, scan_id = '', None
            if decoded:
                if (len(decoded['last']) != 1 or not isinstance(decoded['last'][0], str)
                        or not re.fullmatch(r'\d{10}\|(ip:[0-9.]{7,15}|[0-9a-f]{2}(:[0-9a-f]{2}){5})',
                                            decoded['last'][0])):
                    raise InvalidDashboardRequest('Invalid network cursor')
                try:
                    scan_id = canonical_uuid(decoded['snapshot'])
                except ValueError:
                    raise InvalidDashboardRequest('Invalid network cursor') from None
                after = decoded['last'][0]
            query, args = joined, [client_id]
            if scan_id is not None:
                query += ' AND n.scan_id=?'
                args.append(scan_id)
            row = db.execute(query + ' ORDER BY n.completed_at DESC,n.received_at DESC,n.scan_id DESC LIMIT 1',
                             args).fetchone()
            if row is None:
                raise DashboardNotAvailable('Resource not available')
            scan = load(row)
            since = (timestamp(scan['completed_at']) - timedelta(days=self.NETWORK_HISTORY_DAYS)).isoformat()
            events = []
            if network_assets_present(db):
                # Asset history (schema 2): first/last seen and offline come from every scan
                # ever received, not only from the scans still kept.
                assets = {a['asset_key']: a for a in db.execute(
                    'SELECT * FROM network_assets WHERE client_id=? AND agent_id=? AND scope=?',
                    (client_id, row['agent_id'], scan['scope']))}
                listed = []
                for device in scan['devices']:
                    asset = assets.get(identity(device))
                    seen = scan['completed_at'] if device['active'] else (asset['last_seen_at'] if asset else None)
                    listed.append({**device, 'presence': 'online' if device['active'] else 'no_response',
                                   'last_seen_at': seen, 'first_seen_at': asset['first_seen_at'] if asset else None,
                                   'known_ips': json.loads(asset['ips']) if asset else [],
                                   'known_hostnames': json.loads(asset['hostnames']) if asset else []})
                current = {identity(d) for d in scan['devices']}
                current_ips = {d['ip'] for d in scan['devices']}
                for key, asset in assets.items():
                    if (key in current or asset['last_seen_at'] is None
                            or timestamp(asset['last_seen_at']) < timestamp(since)
                            or (not asset['mac'] and asset['last_ip'] in current_ips)):
                        continue
                    listed.append({'ip': asset['last_ip'], 'mac': asset['mac'], 'vendor': asset['vendor'],
                                   'hostname': asset['hostname'], 'os_hint': asset['os_hint'],
                                   'device_type': asset['device_type'], 'open_ports': json.loads(asset['ports']),
                                   'discovered_by': [], 'role': 'host', 'active': False, 'presence': 'offline',
                                   'last_seen_at': asset['last_seen_at'], 'first_seen_at': asset['first_seen_at'],
                                   'known_ips': json.loads(asset['ips']), 'known_hostnames': json.loads(asset['hostnames'])})
                history_meta = {'days': self.NETWORK_HISTORY_DAYS, 'source': 'assets', 'assets_known': len(assets)}
                recent = db.execute('SELECT * FROM network_events WHERE client_id=? AND agent_id=? AND scope=? '
                                    'ORDER BY event_id DESC LIMIT ?',
                                    (client_id, row['agent_id'], scan['scope'], self.NETWORK_RECENT_EVENTS))
                for event in recent:
                    events.append({'kind': event['kind'], 'occurred_at': event['occurred_at'], 'ip': event['ip'],
                                   'asset': event['asset_key'], 'detail': json.loads(event['detail'])})
            else:
                history = db.execute(joined + ' AND n.scope=? AND n.scan_id!=? AND n.completed_at<=? '
                                     'AND n.completed_at>=? ORDER BY n.completed_at DESC,n.scan_id DESC LIMIT ?',
                                     (client_id, scan['scope'], scan['scan_id'], scan['completed_at'], since,
                                      self.NETWORK_HISTORY_SCANS)).fetchall()
                last_seen, earlier = {}, {}
                for old_row in history:  # newest first
                    old = load(old_row)
                    for device in old['devices']:
                        if device['active']:
                            key = identity(device)
                            last_seen.setdefault(key, old['completed_at'])
                            earlier.setdefault(key, device)
                current = {identity(d) for d in scan['devices']}
                current_ips = {d['ip'] for d in scan['devices']}
                listed = []
                for device in scan['devices']:
                    seen = scan['completed_at'] if device['active'] else last_seen.get(identity(device))
                    listed.append({**device, 'presence': 'online' if device['active'] else 'no_response',
                                   'last_seen_at': seen})
                for key, device in earlier.items():
                    if key in current or (not device['mac'] and device['ip'] in current_ips):
                        continue
                    listed.append({**device, 'active': False, 'presence': 'offline', 'last_seen_at': last_seen[key]})
                history_meta = {'days': self.NETWORK_HISTORY_DAYS, 'source': 'scans', 'scans_compared': len(history)}
            findings = network_findings(scan, recent_network_events(db, client_id, row['agent_id'], scan['scope']))
            per_device = {}
            for finding in findings:
                per_device.setdefault((finding['ip'], finding['asset']), []).append(
                    {'rule_id': finding['rule_id'], 'severity': finding['severity'], 'port': finding['port']})
            # network_scan.v1 devices (and offline assets) carry no identification detail.
            listed = [{'os_confidence': None, 'type_confidence': None, 'basis': [], 'services': [], 'known_ips': [],
                       'known_hostnames': [], **d,
                       'findings': per_device.get((d['ip'], identity(d)), []) if d['active'] else []}
                      for d in listed]
            keyed = sorted((('%010d' % int(ipaddress.IPv4Address(d['ip']))) + '|' + identity(d), d) for d in listed)
            entries = []
            for key, device in keyed:
                if key <= after:
                    continue
                entries.append(([key], device))
                if len(entries) >= limit + 1:
                    break
            policy = AnalysisPolicy()
            counts = {state: sum(d['presence'] == state for d in listed)
                      for state in ('online', 'no_response', 'offline')}
            metadata = {'client_id': client_id, 'scan_id': scan['scan_id'], 'agent_id': row['agent_id'],
                        'endpoint_id': row['endpoint_id'], 'scope': scan['scope'],
                        'scan_schema': scan['schema_version'],
                        'started_at': scan['started_at'], 'completed_at': scan['completed_at'],
                        'received_at': row['received_at'], 'addresses_scanned': scan['addresses_scanned'],
                        'gateway': scan['gateway'], 'local_ipv4': scan['local_ipv4'],
                        'device_count': len(scan['devices']),
                        'active_count': sum(d['active'] for d in scan['devices']),
                        'presence_counts': counts, 'listed_count': len(listed),
                        'history': history_meta, 'events': events,
                        'findings': findings[:self.NETWORK_FINDINGS_LISTED],
                        'finding_counts': {sev: sum(f['severity'] == sev for f in findings)
                                           for sev in ('Crítica', 'Alta', 'Média', 'Baixa', 'Informativa')},
                        'freshness': _freshness(scan['completed_at'], reference, policy),
                        'scans_stored': db.execute('SELECT count(*) FROM network_scans WHERE client_id=?',
                                                   (client_id,)).fetchone()[0],
                        'order': 'ip:asc'}
            return self._page(entries, scope, scan['scan_id'], limit, reference, metadata=metadata)
