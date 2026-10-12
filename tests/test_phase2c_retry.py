"""Explicit queue replay with synthetic ACKs; no collector or real networking."""
from dataclasses import replace
import json
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import test_phase2c_queue as queue_tests
from test_phase2c_queue import transport, context
from test_phase2c_contract import fixture, receipt, OTHER
from berga_sentinel.agent.queue import QueueIntegrityError, snapshot_digest
from berga_sentinel.agent.models import AgentSnapshot
from berga_sentinel.agent.transport.https import DeliveryError
from berga_sentinel.agent.transport.winhttp import ProbeError


class RetryTests(unittest.TestCase):
    open = queue_tests.QueueTests.open

    def setUp(self):
        queue_tests.QueueTests.setUp(self)
        for target in ('berga_sentinel.agent.runtime.collect_snapshot',
                       'berga_sentinel.agent.collectors.windows.WindowsCollector.collect',
                       'berga_sentinel.agent.transport.winhttp.request'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('Real I/O forbidden')))

    def enqueue(self, queue, count=1):
        items = [replace(fixture(), snapshot_id=str(uuid4())) for _ in range(count)]
        for item in items:
            queue.enqueue(queue.reserve(), item)
        return items

    def test_explicit_gates_and_limit_before_request(self):
        requester = Mock()
        gate = Mock()
        with self.open() as queue:
            self.enqueue(queue)
            for arguments in ({}, {'authorized': True}, {'authorized': 1, 'before_send': gate},
                              {'authorized': True, 'before_send': gate, 'max_items': True},
                              {'authorized': True, 'before_send': gate, 'max_items': 0},
                              {'authorized': True, 'before_send': gate, 'max_items': 33}):
                with self.assertRaises(ValueError):
                    queue.retry_pending(transport(requester), **arguments)
            requester.assert_not_called()
            gate.assert_not_called()
            self.assertEqual(queue.inspect()['states'], {'pending': 1})

    def test_batch_limit_and_confirmed_entries_are_not_replayed(self):
        gate = Mock()
        with self.open() as queue:
            self.enqueue(queue, 3)
            self.assertEqual(queue.retry_pending(transport(), authorized=True, before_send=gate, max_items=2), 2)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 2, 'pending': 1})
            self.assertEqual(queue.retry_pending(transport(), authorized=True, before_send=gate, max_items=2), 1)
            self.assertEqual(queue.retry_pending(transport(), authorized=True, before_send=gate), 0)
            self.assertEqual(gate.call_count, 3)

    def test_authorization_expires_between_items(self):
        gate = Mock(side_effect=[None, ValueError('expired')])
        with self.open() as queue:
            self.enqueue(queue, 3)
            with self.assertRaises(ValueError):
                queue.retry_pending(transport(), authorized=True, before_send=gate, max_items=3)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1, 'pending': 2})

    def test_lost_ack_reopen_reuses_exact_payload_and_accepts_duplicate_ack(self):
        bodies = []

        def lost_ack(url, thumbprint, *, body, **kwargs):
            bodies.append(body)
            raise ProbeError('fictional lost response')

        def duplicate_ack(url, thumbprint, *, body, **kwargs):
            bodies.append(body)
            item = AgentSnapshot.from_json(body)
            value = receipt(item, status=200)
            value.update(snapshot_id=item.snapshot_id, digest=snapshot_digest(item))
            return 200, json.dumps(value).encode()

        with self.open() as queue:
            self.enqueue(queue, 2)
            with self.assertRaises(DeliveryError):
                queue.retry_pending(transport(lost_ack), authorized=True, before_send=lambda: None, max_items=2)
            self.assertEqual(queue.inspect()['states'], {'pending': 2})
        with self.open() as queue:
            self.assertEqual(queue.retry_pending(transport(duplicate_ack), authorized=True, before_send=lambda: None), 1)
            self.assertEqual(queue.inspect()['states'], {'acknowledged': 1, 'pending': 1})
        self.assertEqual(len(bodies), 2)
        self.assertEqual(bodies[0], bodies[1])

    def test_rejected_http_and_invalid_ack_stop_batch_without_confirmation(self):
        for status, mutation in ((503, {}), (401, {}), (201, {'digest': '0' * 64}),
                                 (201, {'endpoint_id': OTHER}), (201, {'authenticated': False})):
            with self.subTest(status=status, mutation=mutation):
                def response(url, thumbprint, *, body, **kwargs):
                    item = AgentSnapshot.from_json(body)
                    value = receipt(item)
                    value.update(snapshot_id=item.snapshot_id, digest=snapshot_digest(item))
                    value.update(mutation)
                    return status, json.dumps(value).encode()
                requester = Mock(side_effect=response)
                with self.open() as queue:
                    if not queue.inspect()['items']:
                        self.enqueue(queue, 2)
                    with self.assertRaises(DeliveryError):
                        queue.retry_pending(transport(requester), authorized=True, before_send=lambda: None, max_items=2)
                    self.assertEqual(queue.inspect()['states'], {'pending': 2})
                    requester.assert_called_once()

    def test_wrong_binding_and_corrupt_payload_never_post(self):
        requester = Mock()
        with self.open() as queue:
            items = self.enqueue(queue, 2)
            with self.assertRaises(QueueIntegrityError):
                queue.retry_pending(transport(requester, expected_client_id=OTHER), authorized=True, before_send=lambda: None)
            queue.connection.execute('UPDATE entries SET digest=? WHERE snapshot_id=?', ('0' * 64, items[0].snapshot_id))
            with self.assertRaises(QueueIntegrityError):
                queue.retry_pending(transport(requester), authorized=True, before_send=lambda: None, max_items=2)
            self.assertEqual(queue.inspect()['states'], {'blocked': 1, 'pending': 1})
            requester.assert_not_called()
            self.assertEqual(queue.retry_pending(transport(), authorized=True, before_send=lambda: None, max_items=2), 1)

    def test_recovered_in_flight_is_replayed_only_on_explicit_call(self):
        with self.open() as queue:
            item = self.enqueue(queue)[0]
            queue.claim(item.snapshot_id, context())
        with self.open() as queue:
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.retry_pending(transport(), authorized=True, before_send=lambda: None), 1)


if __name__ == '__main__':
    unittest.main()
