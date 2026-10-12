"""Selective nightly regressions: synthetic payloads, temporary SQLite, injected I/O."""
from contextlib import ExitStack
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from test_phase2c_queue import context, fixture, transport, CLIENT, AGENT, ENDPOINT
from berga_sentinel.agent.models import AgentSnapshot, encode
from berga_sentinel.agent.queue import SnapshotQueue, snapshot_digest
from berga_sentinel.agent.transport.https import DeliveryError
from berga_sentinel.backend.authenticated_storage import AuthenticatedSnapshotRepository
from berga_sentinel.backend.ingestion import IngestionService, prepare_snapshot
from berga_sentinel.backend.migrations import migrate
from berga_sentinel.backend.models import AgentPrincipal, StorageUnavailable


class SelectiveIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('socket.create_connection', 'socket.socket.connect',
                       'socket.socket.connect_ex', 'socket.socket.sendto', 'socket.getaddrinfo',
                       'subprocess.Popen', 'berga_sentinel.agent.runtime.collect_snapshot',
                       'berga_sentinel.agent.collectors.windows.WindowsCollector.collect',
                       'berga_sentinel.agent.transport.https.request',
                       'berga_sentinel.agent.transport.winhttp.request'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.repository = AuthenticatedSnapshotRepository(self.root / 'backend.sqlite3')
        self.repository.initialize()
        migrate(self.repository)
        # Synthetic trusted binding; no certificate generation or enrollment.
        self.principal = AgentPrincipal('a' * 64, AGENT, CLIENT, ENDPOINT)
        with self.repository._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO agents VALUES (?,?,?,1)', (AGENT, CLIENT, ENDPOINT))
            db.execute('INSERT INTO credentials VALUES (?,?,1)', (self.principal.subject, AGENT))
            db.commit()
        self.service = IngestionService(self.repository)

    def rows(self):
        with self.repository._connection() as db:
            return [dict(row) for row in db.execute('SELECT * FROM authenticated_snapshots')]

    def test_authenticated_insert_failure_rolls_back_and_retry_preserves_legacy(self):
        content = fixture().to_json()
        legacy = self.repository.save(prepare_snapshot(content))
        original = self.repository.get(AGENT, fixture().snapshot_id)
        with self.repository._connection() as db:
            db.execute("CREATE TRIGGER fail_authenticated_insert BEFORE INSERT ON authenticated_snapshots "
                       "BEGIN SELECT RAISE(ABORT, 'fictional insert failure'); END")
        with self.assertRaisesRegex(StorageUnavailable, '^Storage unavailable$'):
            self.service.ingest(content, self.principal)
        self.assertEqual(self.rows(), [])
        with self.repository._connection() as db:
            db.execute('DROP TRIGGER fail_authenticated_insert')
        receipt = self.service.ingest(content, self.principal)
        self.assertTrue(receipt.created)
        self.assertTrue(receipt.authenticated)
        duplicate = self.service.ingest(content, self.principal)
        self.assertFalse(duplicate.created)
        self.assertEqual(duplicate.received_at, receipt.received_at)
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(self.repository.get(AGENT, fixture().snapshot_id), original)
        self.assertEqual(original['received_at'], legacy.received_at)

    def test_incompatible_offline_ack_never_confirms_queue(self):
        item = fixture()
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.enqueue(queue.reserve(), item)
            original = queue.connection.execute('SELECT payload,digest FROM entries').fetchone()
            for code, status in (('stored', 201), ('already_stored', 200)):
                ack = {'status': 'accepted', 'code': code,
                       'snapshot_id': item.snapshot_id, 'agent_id': AGENT}
                with self.subTest(code=code):
                    with self.assertRaises(DeliveryError):
                        queue.deliver_once(item.snapshot_id, transport(
                            lambda *args, **kwargs: (status, json.dumps(ack).encode())))
                    self.assertEqual(queue.inspect()['states'], {'pending': 1})
                    row = queue.connection.execute(
                        'SELECT payload,digest,acknowledged_at,error FROM entries').fetchone()
                    self.assertEqual(row[:2], original)
                    self.assertIsNone(row[2])
                    self.assertEqual(row[3], 'delivery_unconfirmed')

    def test_lost_ack_after_authenticated_commit_resends_idempotently(self):
        item = fixture()
        bodies, receipts = [], []

        def request(*args, body, **kwargs):
            bodies.append(body)
            receipt = self.service.ingest(body, self.principal)
            receipts.append(receipt)
            if len(receipts) == 1:
                raise OSError('Fictional ACK lost after commit')
            return (201 if receipt.created else 200), json.dumps(asdict(receipt)).encode()

        sender = transport(request)
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.enqueue(queue.reserve(), item)
            with self.assertRaises(DeliveryError):
                queue.deliver_once(item.snapshot_id, sender)
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(len(bodies), 1)
        stored = self.rows()
        self.assertEqual(len(stored), 1)
        # Reopen both persistence boundaries before the explicit resend.
        self.service = IngestionService(AuthenticatedSnapshotRepository(self.repository.path))
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.deliver_once(item.snapshot_id, sender)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})
        self.assertEqual(bodies, [item.to_json(), item.to_json()])
        self.assertEqual([r.created for r in receipts], [True, False])
        self.assertEqual(receipts[0].received_at, receipts[1].received_at)
        self.assertEqual(self.rows(), stored)

    def test_unicode_canonicalization_digest_matches_transport_queue_and_backend(self):
        raw = encode(fixture())
        raw['identity']['hostname'].update(value='FICTÍCIO-漢字-😀-e\u0301', status='ok')
        item = AgentSnapshot.from_json(json.dumps(raw, ensure_ascii=False).encode('utf-8'))
        escaped = json.dumps(raw, ensure_ascii=True, indent=2).encode('utf-8')
        utf8 = json.dumps(raw, ensure_ascii=False, sort_keys=True).encode('utf-8')
        prepared = prepare_snapshot(escaped)
        self.assertEqual(prepared, prepare_snapshot(utf8))
        self.assertIn('漢字-😀-e\u0301'.encode('utf-8'), prepared.content)
        self.assertEqual(prepared.digest, hashlib.sha256(prepared.content).hexdigest())
        self.assertEqual(snapshot_digest(item), prepared.digest)
        receipts = []

        def request(*args, body, **kwargs):
            receipt = self.service.ingest(body, self.principal)
            receipts.append(receipt)
            return (201 if receipt.created else 200), json.dumps(asdict(receipt)).encode()

        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.enqueue(queue.reserve(), item)
            queue.deliver_once(item.snapshot_id, transport(request))
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})
        duplicate = self.service.ingest(escaped, self.principal)
        self.assertFalse(duplicate.created)
        self.assertEqual(duplicate.digest, receipts[0].digest)
        row, = self.rows()
        self.assertEqual(row['content'], prepared.content)
        self.assertEqual(row['digest'], prepared.digest)

    def test_automatic_backoff_after_lost_ack_keeps_authenticated_idempotency(self):
        from berga_sentinel.agent.retry import RetryPolicy, retry_due
        tick = [1000]
        bodies, receipts = [], []
        def request(*args, body, **kwargs):
            bodies.append(body)
            receipt = self.service.ingest(body, self.principal)
            receipts.append(receipt)
            if len(bodies) == 1:
                raise OSError('Fictional response lost after durable commit')
            return 200, json.dumps(asdict(receipt)).encode()
        policy = RetryPolicy(base_seconds=10, jitter=0)
        def replay(queue):
            return retry_due(queue, transport(request), policy, authorized=True,
                             before_send=lambda: None, clock=lambda: tick[0])
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            queue.enqueue(queue.reserve(), fixture())
            self.assertEqual(replay(queue), {'attempted': 1, 'acknowledged': 0})
            self.assertEqual(replay(queue)['attempted'], 0)
        original = self.rows()
        tick[0] = 1010
        with SnapshotQueue(self.root / 'queue', context()) as queue:
            self.assertEqual(replay(queue), {'attempted': 1, 'acknowledged': 1})
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1})
        self.assertEqual(bodies[0], bodies[1])
        self.assertEqual([r.created for r in receipts], [True, False])
        self.assertEqual(self.rows(), original)
