"""Fictitious snapshots only; collectors use the existing injected offline fixtures."""
import json
import sys
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from test_agent import snapshot
from test_agent_review import shifted_snapshot
from berga_sentinel.backend.ingestion import IngestionService, prepare_snapshot
from berga_sentinel.backend.models import (AgentPrincipal, IdentityMismatch, InvalidSnapshot,
                                           UnauthorizedAgent)


class IngestionTests(unittest.TestCase):
    def test_canonical_content_ignores_whitespace_and_key_order(self):
        content = snapshot().to_json()
        alternate = json.dumps(json.loads(content), sort_keys=True, indent=4).encode()
        self.assertEqual(prepare_snapshot(content), prepare_snapshot(alternate))

    def test_content_change_changes_digest(self):
        raw = json.loads(snapshot().to_json())
        original = prepare_snapshot(json.dumps(raw).encode())
        raw['identity']['hostname']['value'] = 'FICTIONAL-CHANGED'
        changed = prepare_snapshot(json.dumps(raw).encode())
        self.assertEqual(original.snapshot_id, changed.snapshot_id)
        self.assertNotEqual(original.digest, changed.digest)

    def test_invalid_contract_never_reaches_repository(self):
        repository = Mock()
        service = IngestionService(repository)
        raw = json.loads(snapshot().to_json())
        raw['inventory']['disks'][0]['free_bytes']['value'] = 999
        for content in (b'{', b'null', b'[]', b'NaN', b'\xff', b'{"x":1,"x":2}',
                        json.dumps(raw).encode()):
            with self.subTest(content_type=type(content)), self.assertRaises(InvalidSnapshot):
                service.ingest(content)
        repository.save.assert_not_called()

    def test_old_snapshots_are_valid_history_not_current_state(self):
        self.assertTrue(prepare_snapshot(shifted_snapshot(-timedelta(days=10))).digest)

    def test_snapshot_byte_limit(self):
        with self.assertRaises(InvalidSnapshot):
            prepare_snapshot(snapshot().to_json(), max_bytes=100)

    def test_authenticated_principal_cannot_be_impersonated(self):
        repository = Mock()
        with self.assertRaises(IdentityMismatch):
            IngestionService(repository).ingest(snapshot().to_json(), AgentPrincipal('test-subject', 'other'))
        repository.save.assert_not_called()

    def test_incomplete_authenticated_binding_is_rejected(self):
        item = snapshot()
        repository = Mock()
        partial_bindings = ((None, None),
                            ('00000000-0000-4000-8000-000000000001', None),
                            (None, '00000000-0000-4000-8000-000000000002'))
        for client_id, endpoint_id in partial_bindings:
            with self.subTest(client_id=client_id, endpoint_id=endpoint_id), self.assertRaises(UnauthorizedAgent):
                IngestionService(repository).ingest(item.to_json(), AgentPrincipal(
                    'test-subject', item.identity.agent_id.value, client_id, endpoint_id))
        repository.save_authenticated.assert_not_called()
        repository.save.assert_not_called()

    def test_complete_authenticated_binding_uses_authenticated_repository(self):
        item = snapshot()
        client_id, endpoint_id = '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002'
        repository = Mock()
        receipt = object()
        repository.save_authenticated.return_value = receipt
        result = IngestionService(repository).ingest(item.to_json(), AgentPrincipal(
            'test-subject', item.identity.agent_id.value, client_id, endpoint_id))
        self.assertIs(result, receipt)
        repository.save_authenticated.assert_called_once()
        repository.save.assert_not_called()
