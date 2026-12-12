"""Synthetic collectors and ACKs; real local schedule/queue, no collection/network."""
from dataclasses import replace
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from test_phase2c_queued_delivery import QueuedDeliveryTests
from test_phase2c_queue import fixture,transport,context,AGENT
from berga_sentinel.agent.runner import AgentRunner,RunnerSettings
from berga_sentinel.agent.queue import SnapshotQueue
from berga_sentinel.agent.queue_security import QueueSecurity,ExclusiveQueueLock,QueueBusy

class AgentRunnerTests(unittest.TestCase):
    setUp=QueuedDeliveryTests.setUp
    def runner(self,tick=0):
        return AgentRunner(RunnerSettings(self.config,self.path,self.root/'control',60,1),clock=lambda:tick)
    def cycle(self,runner=None,requester=None):
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot',return_value=fixture()) as collect:
            result=(runner or self.runner()).cycle(requester=requester or transport().requester)
        return result,collect.call_count
    def test_collect_queue_ack_and_restart_preserve_schedule_and_identity(self):
        raw=self.identity.read_bytes()
        first,calls=self.cycle();self.assertEqual(calls,1);self.assertEqual(first['acknowledged'],1)
        second,calls=self.cycle();self.assertEqual(calls,0);self.assertEqual(second['attempted'],0)
        self.assertEqual(self.identity.read_bytes(),raw)
    def test_unavailable_delivery_recovers_without_recollecting(self):
        first,_=self.cycle(requester=lambda *a,**k:(503,b'{}'))
        self.assertEqual(first['pending'],1);self.assertEqual(first['acknowledged'],0)
        same,calls=self.cycle();self.assertEqual(calls,0);self.assertEqual(same['attempted'],0)
        later,calls=self.cycle(self.runner(31));self.assertEqual(calls,0);self.assertEqual(later['acknowledged'],1)
    def test_backlog_after_an_outage_is_sent_in_one_cycle(self):
        # A 15-minute task runs one cycle: one new collection plus every due snapshot,
        # otherwise a queue filled during an outage would never shrink.
        down=lambda *a,**k:(503,b'{}')
        ids=iter(f'33333333-3333-4333-8333-33333333333{n}' for n in range(4))
        def run(tick,requester):
            with patch('berga_sentinel.agent.queued_delivery.collect_snapshot',
                       side_effect=lambda *a,**k:replace(fixture(),snapshot_id=next(ids))):
                now=[tick];runner=AgentRunner(RunnerSettings(self.config,self.path,self.root/'control',60,1),
                    clock=lambda:now[0],sleep=lambda seconds:now.__setitem__(0,now[0]+seconds))
                return runner.cycle(requester=requester)
        for tick in (0,100,200):
            result=run(tick,down);self.assertEqual(result['collected'],1)
        self.assertEqual(result['pending'],3)
        result=run(100000,transport().requester)
        self.assertEqual((result['collected'],result['acknowledged'],result['pending']),(1,4,0))
    def test_one_shot_exit_code_reports_undelivered_or_failed_collection(self):
        from berga_sentinel.agent import runner as module
        for metrics,code in (({'collection_error':None,'pending':0},0),({'collection_error':None,'pending':2},3),
                             ({'collection_error':'queue_unavailable','pending':0},3)):
            with self.subTest(metrics=metrics):
                self.assertEqual(module.cycle_exit_code(metrics),code)
    def test_missing_identity_never_reenrolls_or_collects(self):
        self.identity.unlink()
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot',side_effect=AssertionError('No collection')):
            self.assertRaises(FileNotFoundError,self.runner().cycle)
        self.assertFalse(self.identity.exists());self.assertFalse(self.path.exists())
    def test_mismatched_identity_is_fail_closed(self):
        self.identity.write_text('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
        self.assertRaises(ValueError,self.runner().cycle)
    def test_corrupt_scheduler_never_changes_identity_or_collects(self):
        self.cycle();p=self.root/'control/schedule.json';p.write_text('{}')
        raw=self.identity.read_bytes();self.assertRaises(ValueError,self.runner().cycle)
        self.assertEqual(raw,self.identity.read_bytes())
    def test_collection_failure_is_explicit_and_interval_remains_reserved(self):
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot',side_effect=RuntimeError('PRIVATE')):
            first=self.runner().cycle(requester=transport().requester)
        self.assertEqual(first['collection_error'],'collection_failed');self.assertEqual(first['collected'],0)
        later,calls=self.cycle();self.assertEqual(calls,0);self.assertNotIn('PRIVATE',json.dumps(first))
    def test_concurrent_control_lock_and_graceful_stop(self):
        directory=QueueSecurity().prepare(self.root/'control')
        with ExclusiveQueueLock(directory,QueueSecurity()):
            self.assertRaises(QueueBusy,self.runner().cycle)
        stop=threading.Event();stop.set();self.assertEqual(self.runner().run(stop=stop),0)
        self.assertRaises(ValueError,self.runner().run,cycles=0)
    def test_expired_authority_and_nested_paths_fail_before_collection(self):
        config=replace(self.config,authorization_until='2000-01-01T00:00:00+00:00')
        runner=AgentRunner(RunnerSettings(config,self.path,self.root/'control'))
        self.assertRaises(ValueError,runner.cycle)
        self.assertRaises(ValueError,RunnerSettings,self.config,self.path,self.path/'control')

