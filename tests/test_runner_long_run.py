"""Continuous operation: the runner must keep collecting beyond the queue item limit."""
from dataclasses import replace
import unittest
from unittest.mock import patch
from uuid import uuid4

from test_phase2c_queued_delivery import QueuedDeliveryTests
from test_phase2c_queue import fixture, transport, context
from berga_sentinel.agent.queue import QueueLimits, SnapshotQueue
from berga_sentinel.agent.runner import AgentRunner, RunnerSettings


class RunnerLongRunTests(unittest.TestCase):
    setUp = QueuedDeliveryTests.setUp

    def test_acknowledged_entries_do_not_exhaust_the_queue(self):
        tick = [0]
        runner = AgentRunner(RunnerSettings(self.config, self.path, self.root / 'control', 60, 1, protect_queue=False),
                             limits=QueueLimits(max_items=4), clock=lambda: tick[0])
        results = []
        for cycle in range(12):  # three times the item limit
            tick[0] = cycle * 60
            snapshot = replace(fixture(), snapshot_id=str(uuid4()))
            with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=snapshot):
                results.append(runner.cycle(requester=transport().requester))
        self.assertEqual([r['collection_error'] for r in results], [None] * 12)
        self.assertEqual(sum(r['acknowledged'] for r in results), 12)
        with SnapshotQueue(self.path, context(), QueueLimits(max_items=4)) as queue:
            states = queue.inspect()['states']
        self.assertNotIn('pending', states)
        self.assertLessEqual(states.get('acknowledged', 0), 4)
