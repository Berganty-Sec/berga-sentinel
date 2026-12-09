"""Explicit central snapshot processor and internal authenticated inventory query.

No API routes, background worker, collection, rules or migration on construction.
Source, observations and processing marker commit in one transaction. SQLite's
write lock serializes cooperating processors, including duplicate invocations.
"""
from datetime import timezone
import json

from ..agent.models import (AgentSnapshot, CollectedField, CollectionStatus,
                            canonical_uuid, encode, iter_collected_fields, now, timestamp)
from .ingestion import prepare_snapshot
from .models import AgentPrincipal, InvalidSnapshot, ProcessingState, UnauthorizedAgent
from .processing_models import (EndpointInventoryProjection, InventoryObservation,
                                ProcessingReceipt, ProjectionIntegrityError)
from .processing_storage import require_processing_schema
from .registry import resolve_principal


POLICY_SOURCE = 'Local/collection-policy'


def _collection_states(observations):
    """(current, legacy) quality of a projection.

    A group the agent configuration did not request is a scope choice, not a
    collection gap: it is UNKNOWN, valueless and sourced from the local policy.
    Every other non-OK field still makes the snapshot partial. Projections
    stored before this rule used the legacy all-OK rule and stay readable.
    """
    legacy = 'complete' if all(o.field.status == CollectionStatus.OK for o in observations) else 'partial'
    current = 'complete' if all(o.field.status == CollectionStatus.OK or (
        o.field.status == CollectionStatus.UNKNOWN and o.field.source == POLICY_SOURCE
        and o.field.value is None and o.field.error is None) for o in observations) else 'partial'
    return current, legacy


def _authorize(db, principal):
    if not isinstance(principal, AgentPrincipal) or principal.client_id is None or principal.endpoint_id is None:
        raise UnauthorizedAgent('Client not authorized')
    if resolve_principal(db, principal.subject) != principal:
        raise UnauthorizedAgent('Client not authorized')


def _key(principal, snapshot_id):
    if not isinstance(principal, AgentPrincipal):
        raise UnauthorizedAgent('Client not authorized')
    canonical_uuid(snapshot_id)
    return principal.client_id, principal.agent_id, snapshot_id


class SnapshotProcessor:
    """Internal trusted caller supplies a principal, revalidated on every operation.

    Current scope is one registered agent/endpoint. No unscoped tenant reads or
    operator dashboard authorization is inferred from caller-supplied UUIDs.
    """
    def __init__(self, repository):
        self.repository = repository

    def process(self, principal, snapshot_id):
        key = _key(principal, snapshot_id)
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            _authorize(db, principal)
            require_processing_schema(db)
            source = db.execute('''SELECT * FROM authenticated_snapshots
                WHERE client_id=? AND agent_id=? AND snapshot_id=? AND endpoint_id=? AND authenticated=1''',
                (*key, principal.endpoint_id)).fetchone()
            if source is None:
                raise UnauthorizedAgent('Snapshot not available in authorized scope')
            existing = db.execute('''SELECT * FROM inventory_snapshots
                WHERE client_id=? AND agent_id=? AND snapshot_id=?''', key).fetchone()
            try:
                prepared = prepare_snapshot(source['content'])
                if (prepared.agent_id != principal.agent_id or prepared.snapshot_id != snapshot_id
                        or prepared.digest != source['digest'] or prepared.content != source['content']
                        or prepared.started_at != source['started_at']
                        or prepared.completed_at != source['completed_at']
                        or len(prepared.content) != source['payload_bytes']):
                    raise InvalidSnapshot('Invalid stored snapshot')
                timestamp(source['received_at'])
                snapshot = AgentSnapshot.from_json(prepared.content)
            except (InvalidSnapshot, ValueError, TypeError, UnicodeError):
                if existing is not None:
                    # Do not overwrite a previously projected immutable snapshot.
                    raise ProjectionIntegrityError('Stored snapshot integrity failed') from None
                db.execute('''UPDATE authenticated_snapshots SET state='failed',processed_at=NULL,
                    processing_error_code='snapshot_integrity_failed'
                    WHERE client_id=? AND agent_id=? AND snapshot_id=?''', key)
                db.commit()
                return ProcessingReceipt(principal.client_id, principal.endpoint_id, principal.agent_id,
                    snapshot_id, ProcessingState.FAILED, False, 0, None, 'snapshot_integrity_failed')
            observations = tuple(sorted((InventoryObservation(path, item)
                for path, item in iter_collected_fields(snapshot)), key=lambda item: item.field_path))
            collection_state = _collection_states(observations)[0]
            if existing is not None:
                projection = self._read_projection(db, principal, existing)
                if (projection.digest != prepared.digest or projection.observations != observations
                        or source['state'] != 'processed' or source['processed_at'] != projection.projected_at
                        or source['processing_error_code'] is not None):
                    raise ProjectionIntegrityError('Stored projection integrity failed')
                db.commit()
                return ProcessingReceipt(principal.client_id, principal.endpoint_id, principal.agent_id,
                    snapshot_id, ProcessingState.PROCESSED, False, len(observations), projection.collection_state)
            projected_at = now()
            db.execute('''INSERT INTO inventory_snapshots VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (*key, principal.endpoint_id, prepared.digest, snapshot.schema_version, snapshot.agent_version,
                 snapshot.started_at, snapshot.completed_at,
                 timestamp(snapshot.completed_at).astimezone(timezone.utc).isoformat(timespec='microseconds'),
                 source['received_at'], projected_at, collection_state, len(observations)))
            db.executemany('''INSERT INTO inventory_observations VALUES (?,?,?,?,?,?,?,?,?)''',
                [(*key, o.field_path, json.dumps(o.field.value, ensure_ascii=False, allow_nan=False),
                  o.field.source, o.field.observed_at, o.field.status.value, o.field.error) for o in observations])
            db.execute('''UPDATE authenticated_snapshots SET state='processed',processed_at=?,processing_error_code=NULL
                WHERE client_id=? AND agent_id=? AND snapshot_id=?''', (projected_at, *key))
            db.commit()
            return ProcessingReceipt(principal.client_id, principal.endpoint_id, principal.agent_id,
                snapshot_id, ProcessingState.PROCESSED, True, len(observations), collection_state)

    def process_pending(self, principal, *, limit=32):
        """Bounded tenant/endpoint pass. Invalid sources fail; storage failure stops.

        Failed sources require explicit process() after diagnosis; no automatic
        poison-message loop. A restart resumes pending snapshots transactionally.
        """
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError('Invalid processing batch limit')
        with self.repository._connection() as db:
            db.execute('BEGIN')
            _authorize(db, principal)
            require_processing_schema(db)
            rows = db.execute('''SELECT snapshot_id FROM authenticated_snapshots
                WHERE client_id=? AND agent_id=? AND endpoint_id=? AND authenticated=1 AND state='pending'
                ORDER BY received_at,snapshot_id LIMIT ?''',
                (principal.client_id, principal.agent_id, principal.endpoint_id, limit)).fetchall()
        return tuple(self.process(principal, row[0]) for row in rows)

    def get_inventory(self, principal, *, endpoint_id=None, snapshot_id=None):
        """Latest successful collection by collection time, or exact snapshot.

        Returns original statuses even when a newer snapshot omits/fails fields;
        never carry old OK values forward. Not an HTTP or unauthenticated API.
        """
        if snapshot_id is not None:
            canonical_uuid(snapshot_id)
        with self.repository._connection() as db:
            db.execute('BEGIN')  # one consistent read across metadata/observations
            _authorize(db, principal)
            if endpoint_id is not None and endpoint_id != principal.endpoint_id:
                raise UnauthorizedAgent('Endpoint not available in authorized scope')
            require_processing_schema(db)
            query = '''SELECT p.* FROM inventory_snapshots p JOIN authenticated_snapshots s
                ON s.client_id=p.client_id AND s.agent_id=p.agent_id AND s.snapshot_id=p.snapshot_id
                WHERE p.client_id=? AND p.agent_id=? AND p.endpoint_id=? AND s.endpoint_id=p.endpoint_id
                AND s.authenticated=1 AND s.state='processed' AND s.digest=p.digest'''
            args = [principal.client_id, principal.agent_id, principal.endpoint_id]
            if snapshot_id is not None:
                query += ' AND p.snapshot_id=?'
                args.append(snapshot_id)
            query += ' ORDER BY p.completed_order DESC,p.snapshot_id DESC LIMIT 1'
            row = db.execute(query, args).fetchone()
            return None if row is None else self._read_projection(db, principal, row)

    @staticmethod
    def _read_projection(db, principal, row):
        if row['endpoint_id'] != principal.endpoint_id:
            raise ProjectionIntegrityError('Stored projection binding failed')
        rows = db.execute('''SELECT * FROM inventory_observations
            WHERE client_id=? AND agent_id=? AND snapshot_id=? ORDER BY field_path''',
            (principal.client_id, principal.agent_id, row['snapshot_id'])).fetchall()
        try:
            observations = tuple(InventoryObservation(item['field_path'], CollectedField(
                json.loads(item['value_json']), item['observed_at'], item['source'],
                CollectionStatus(item['status']), item['error_code'])) for item in rows)
            if len(observations) != row['observation_count']:
                raise ValueError('Partial projection')
            source = db.execute('''SELECT * FROM authenticated_snapshots
                WHERE client_id=? AND agent_id=? AND snapshot_id=? AND endpoint_id=? AND authenticated=1''',
                (principal.client_id, principal.agent_id, row['snapshot_id'], principal.endpoint_id)).fetchone()
            if source is None or source['state'] != 'processed':
                raise ValueError('Missing processed source')
            prepared = prepare_snapshot(source['content'])
            original = AgentSnapshot.from_json(prepared.content)
            expected = tuple(sorted((InventoryObservation(path, field)
                for path, field in iter_collected_fields(original)), key=lambda item: item.field_path))
            # JSON comparison preserves scalar types (Python considers True == 1).
            serialize = lambda values: json.dumps([(o.field_path, encode(o.field)) for o in values],
                                                  sort_keys=True, ensure_ascii=False)
            if (prepared.agent_id != principal.agent_id or prepared.snapshot_id != row['snapshot_id']
                    or prepared.content != source['content'] or prepared.digest != source['digest']
                    or prepared.digest != row['digest'] or len(prepared.content) != source['payload_bytes']
                    or original.schema_version != row['schema_version'] or original.agent_version != row['agent_version']
                    or original.started_at != row['started_at'] or original.completed_at != row['completed_at']
                    or source['started_at'] != row['started_at'] or source['completed_at'] != row['completed_at']
                    or source['received_at'] != row['received_at'] or source['processed_at'] != row['projected_at']
                    or source['processing_error_code'] is not None or serialize(observations) != serialize(expected)
                    or timestamp(original.completed_at).astimezone(timezone.utc).isoformat(timespec='microseconds') != row['completed_order']):
                raise ValueError('Projection differs from authenticated source')
            timestamp(row['received_at'])
            timestamp(row['projected_at'])
            if row['collection_state'] not in _collection_states(observations):
                raise ValueError('Invalid collection quality')
        except (InvalidSnapshot, ValueError, TypeError, UnicodeError):
            raise ProjectionIntegrityError('Stored projection integrity failed') from None
        return EndpointInventoryProjection(
            principal.client_id, row['endpoint_id'], row['agent_id'], row['snapshot_id'], row['digest'],
            row['schema_version'], row['agent_version'], row['started_at'], row['completed_at'],
            row['received_at'], row['projected_at'], row['collection_state'], observations)
