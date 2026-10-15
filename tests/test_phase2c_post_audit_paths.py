"""Windows path and expired-authorization regressions with fictitious fixtures."""
from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import test_phase2c_queued_delivery as queued_fixtures
from test_phase2c_queue import context, fixture
from berga_sentinel.agent.delivery import DeliveryConfig
from berga_sentinel.agent.queue import SnapshotQueue
from berga_sentinel.agent.queue_security import QueueSecurityError, local_path_syntax, _local_path


@unittest.skipUnless(os.name == 'nt', 'Windows paths/drive classification')
class PostAuditPathTests(unittest.TestCase):
    setUp = queued_fixtures.QueuedDeliveryTests.setUp
    run_queue = queued_fixtures.QueuedDeliveryTests.run_queue

    def assert_no_file_access(self, config):
        with patch.object(Path, 'lstat', side_effect=AssertionError('No filesystem lookup')), \
             patch.object(Path, 'resolve', side_effect=AssertionError('No path resolution')), \
             patch('berga_sentinel.agent.queued_delivery.load_existing_identity') as identity, \
             patch('berga_sentinel.agent.queued_delivery.collect_snapshot') as collect:
            with self.assertRaises(QueueSecurityError):
                self.run_queue(config)
            identity.assert_not_called()
            collect.assert_not_called()

    def test_unc_identity_rejected_before_filesystem_access(self):
        self.assert_no_file_access(replace(self.config, identity_file=Path(r'\\fictional\share\identity')))

    def test_unc_export_rejected_before_identity_or_filesystem_access(self):
        self.assert_no_file_access(replace(self.config, output=Path(r'\\fictional\share\export.json')))

    def test_device_namespaces_rejected_for_identity_and_export(self):
        for text in (r'\\?\C:\identity', r'\\.\C:\identity', r'\??\C:\identity',
                     r'\\?\UNC\fictional\share\identity', '//fictional/share/identity'):
            for field in ('identity_file', 'output'):
                with self.subTest(text=text, field=field):
                    self.assert_no_file_access(replace(self.config, **{field: Path(text)}))

    def test_reserved_devices_ads_and_ambiguous_names_rejected(self):
        for text in (r'C:\NUL', r'C:\con.txt', r'C:\COM1', r'C:\COM¹.txt', r'C:\LPT2',
                     r'C:\CONIN$', r'C:\file:stream', r'C:relative', r'C:\name. ', r'C:\bad?name'):
            with self.subTest(text=text):
                self.assert_no_file_access(replace(self.config, identity_file=Path(text)))

    def test_mapped_network_identity_rejected_before_lookup(self):
        self.check_mapped_path('identity_file')

    def test_mapped_network_export_rejected_before_lookup(self):
        self.check_mapped_path('output')

    def check_mapped_path(self, field):
        drive_type = Mock(side_effect=lambda root: 4 if root.upper() == 'Z:\\' else 3)
        kernel = SimpleNamespace(GetDriveTypeW=drive_type)
        with patch('berga_sentinel.agent.queue_security.ctypes.WinDLL', return_value=kernel):
            self.assert_no_file_access(replace(self.config, **{field: Path(r'Z:\synthetic.json')}))
        self.assertIn(('Z:\\',), [call.args for call in drive_type.call_args_list])

    def test_drive_classification_unavailable_fails_closed(self):
        with patch('berga_sentinel.agent.queue_security.ctypes.WinDLL',
                   return_value=SimpleNamespace(GetDriveTypeW=Mock(return_value=0))):
            self.assert_no_file_access(self.config)

    def test_redirected_identity_rejected_before_read(self):
        self.check_redirect('identity_file', self.identity)

    def test_redirected_export_ancestor_rejected_before_read(self):
        self.check_redirect('output', self.root)

    def check_redirect(self, field, redirect):
        config = replace(self.config, output=self.root/'fictional-export.json') if field == 'output' else self.config
        original = Path.lstat
        def tagged(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0x400) if path == redirect else info
        with patch.object(Path, 'lstat', tagged), \
             patch('berga_sentinel.agent.queued_delivery.load_existing_identity') as read, \
             patch('berga_sentinel.agent.queued_delivery.collect_snapshot') as collect:
            with self.assertRaises(QueueSecurityError):
                self.run_queue(config)
            read.assert_not_called()
            collect.assert_not_called()

    def test_hardlinked_identity_rejected_before_read(self):
        os.link(self.identity, self.root/'fictional-link')
        with patch('berga_sentinel.agent.queued_delivery.load_existing_identity') as read:
            with self.assertRaises(QueueSecurityError):
                self.run_queue()
            read.assert_not_called()

    def test_legitimate_relative_local_paths_and_export_preserved(self):
        relative = Path(os.path.relpath(self.identity))
        self.assertEqual(_local_path(relative), self.identity)
        self.assertEqual(local_path_syntax(relative), self.identity)
        config = replace(self.config, identity_file=relative, output=self.root/'synthetic-export.json')
        with patch('berga_sentinel.agent.queued_delivery.collect_snapshot', return_value=fixture()):
            self.run_queue(config)
        self.assertEqual(config.output.read_bytes(), fixture().to_json())


class PostAuditAuthorizationTests(unittest.TestCase):
    setUp = queued_fixtures.QueuedDeliveryTests.setUp
    run_queue = queued_fixtures.QueuedDeliveryTests.run_queue

    def test_expiration_during_collection_never_persists_and_preserves_old_pending(self):
        old = fixture()
        with SnapshotQueue(self.path, context()) as queue:
            queue.enqueue(queue.reserve(), old)
        config = replace(self.config, authorization_until='2030-01-01T00:00:01+00:00')
        clock = Mock()
        clock.now.return_value = datetime(2030, 1, 1, tzinfo=timezone.utc)
        def collect(*args, **kwargs):
            clock.now.return_value = datetime(2030, 1, 1, 0, 0, 2, tzinfo=timezone.utc)
            return replace(fixture(), snapshot_id=str(uuid4()))
        requester = Mock(side_effect=AssertionError('No send'))
        with patch('berga_sentinel.agent.delivery.datetime', clock), \
             patch('berga_sentinel.agent.queued_delivery.collect_snapshot', side_effect=collect) as call:
            with self.assertRaisesRegex(ValueError, 'expired'):
                self.run_queue(config, send_once=True, authorized_transmission=True, requester=requester)
        self.assertEqual(call.call_count, 1)
        requester.assert_not_called()
        with SnapshotQueue(self.path, context()) as queue:
            self.assertEqual(queue.inspect(verify_payloads=True)['states'], {'pending': 1})
            self.assertEqual(queue.claim(old.snapshot_id, context()), old)
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)

    def test_expiration_at_commit_rolls_back_new_entry_without_removing_old(self):
        validator = Mock()
        with SnapshotQueue(self.path, context(), storage_authorization=validator) as queue:
            old = fixture()
            queue.enqueue(queue.reserve(), old)
            validator.side_effect = ValueError('Local authorization declaration expired')
            reservation = queue.reserve()
            with self.assertRaisesRegex(ValueError, 'expired'):
                queue.enqueue(reservation, replace(fixture(), snapshot_id=str(uuid4())))
            self.assertEqual(queue.inspect()['states'], {'pending': 1})
            self.assertEqual(queue.connection.execute('SELECT count(*) FROM reservations').fetchone()[0], 1)
            self.assertEqual(queue.claim(old.snapshot_id, context()), old)

    def test_commit_validator_runs_after_write_and_before_commit(self):
        seen = []
        with SnapshotQueue(self.path, context(), storage_authorization=lambda: seen.append(True)) as queue:
            def check():
                self.assertTrue(queue.connection.in_transaction)
                self.assertEqual(queue.connection.execute('SELECT count(*) FROM entries').fetchone()[0], 1)
                seen.append(True)
            queue._storage_authorization = check
            queue.enqueue(queue.reserve(), fixture())
        self.assertEqual(seen, [True])
