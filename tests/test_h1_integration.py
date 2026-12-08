"""Synthetic local controls only; never executes registrar/SCM/CNG/installer EXE."""
import importlib.util,json,tempfile,unittest,hashlib,os
from pathlib import Path
from unittest.mock import patch
import test_agent_runner as fixture
from berga_sentinel.agent.queue_security import QueueSecurity

spec=importlib.util.spec_from_file_location('h1installer',Path(__file__).resolve().parents[1]/'packaging/install.py')
manager=importlib.util.module_from_spec(spec);spec.loader.exec_module(manager)

class StopContractTests(unittest.TestCase):
    setUp=fixture.AgentRunnerTests.setUp
    runner=fixture.AgentRunnerTests.runner
    def test_control_stop_prevents_collection(self):
        control=QueueSecurity().prepare(self.root/'control');(control/'service.stop').write_text('stop')
        runner=self.runner()
        with patch.object(runner,'cycle',side_effect=AssertionError('must not collect')):
            self.assertEqual(runner.run(cycles=1),0)
    def test_historical_stop_remains_fail_closed(self):
        (self.root/'service.stop').write_text('legacy stop')
        runner=self.runner()
        with patch.object(runner,'cycle',side_effect=AssertionError('must not collect')):
            self.assertEqual(runner.run(cycles=1),0)
    def test_explicit_stop_path_still_honored(self):
        stop=self.root/'explicit.stop';stop.write_text('stop');runner=self.runner()
        with patch.object(runner,'cycle',side_effect=AssertionError('must not collect')):
            self.assertEqual(runner.run(cycles=1,stop_file=stop),0)

class InstallerServiceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.parent=Path(self.temp.name);self.root=self.parent/'agent'
        QueueSecurity().prepare(self.root);QueueSecurity().prepare(self.root/'state')
        (self.root/'installation.json').write_text(json.dumps({'product':'berga-sentinel','role':'windows-agent'}))
        self.identity=self.root/'state/agent-id.txt';self.identity.write_text('11111111-1111-4111-8111-111111111111')
    def test_precreated_controls_and_locks_preserve_identity(self):
        before=self.identity.read_bytes();manager.prepare_agent_controls(self.root)
        for name in ('spool','control','control.runtime'):
            directory=self.root/'state'/name
            QueueSecurity().verify(directory,directory=True);QueueSecurity().verify(directory/'queue.lock')
        manager.prepare_agent_controls(self.root)
        self.assertEqual(self.identity.read_bytes(),before)
    def test_uninstall_writes_both_stops_preserving_identity(self):
        before=self.identity.read_bytes();manager.uninstall(self.root)
        self.assertTrue((self.root/'state/control/service.stop').is_file())
        self.assertTrue((self.root/'state/service.stop').is_file())
        self.assertEqual(self.identity.read_bytes(),before)
    def test_registration_journal_blocks_uninstall_and_rollback_before_changes(self):
        parent=Path(str(self.root)+'.registration-admin');parent.mkdir()
        (parent/'tx.json').write_text('{"Phase":"committed"}')
        current=self.root/'current.json';current.write_text('{"release":"old"}')
        for call in (manager.uninstall,manager.rollback):
            with self.assertRaisesRegex(ValueError,'administrative service review'):call(self.root)
            self.assertEqual(current.read_text(),'{"release":"old"}')
        self.assertFalse((self.root/'state/service.stop').exists())
    def test_acl_failure_is_not_swallowed(self):
        with patch.object(QueueSecurity,'prepare',side_effect=PermissionError('synthetic ACL denied')):
            self.assertRaises(PermissionError,manager.prepare_agent_controls,self.root)
    def test_existing_stop_is_not_overwritten(self):
        manager.prepare_agent_controls(self.root);marker=self.root/'state/control/service.stop';marker.write_bytes(b'PREEXISTING')
        if os.name!='nt':marker.chmod(0o600)  # private control dir rejects group/other bits on POSIX
        manager.uninstall(self.root);self.assertEqual(marker.read_bytes(),b'PREEXISTING')
    def payload(self,content):
        folder=self.parent/('payload-'+content);folder.mkdir();(folder/'public.txt').write_bytes(content.encode())
        role='windows-agent'
        manifest={'product':'berga-sentinel','format':1,'role':role,'version':'0.2.0rc1','files':{'public.txt':hashlib.sha256(content.encode()).hexdigest()}}
        (folder/'manifest.json').write_text(json.dumps(manifest));return folder
    def test_synthetic_windows_lifecycle_or_platform_rejection(self):
        target=self.parent/'fresh';first=self.payload('first');second=self.payload('second')
        # Synthetic lifecycle: executable/dependency probes stubbed, never EXE/SCM.
        with patch.object(manager.subprocess,'run') as probe,patch.object(manager,'initialize_server'),patch.object(manager,'prepare_server_units'):
            if os.name!='nt':
                with self.assertRaisesRegex(ValueError,'Package platform differs'):manager.install(first,target)
                self.assertFalse(target.exists());return
            manager.install(first,target);identity=target/'state/agent-id.txt';before=identity.read_bytes()
            old=json.loads((target/'current.json').read_text())['release']
            manager.install(second,target);new=json.loads((target/'current.json').read_text())['release']
            self.assertNotEqual(old,new);self.assertEqual(identity.read_bytes(),before)
            manager.rollback(target);self.assertEqual(json.loads((target/'current.json').read_text())['release'],old)
            self.assertEqual(identity.read_bytes(),before);self.assertTrue(probe.called)
    def test_missing_unconfigured_identity_fails_before_release_write(self):
        if os.name!='nt':return self.assertRaises(ValueError,manager.install,self.payload('missing'),self.root)
        self.identity.unlink();payload=self.payload('missing')
        with self.assertRaisesRegex(ValueError,'identity missing'):manager.install(payload,self.root)
        self.assertFalse(self.identity.exists());self.assertFalse((self.root/'current.json').exists())
    def test_invalid_identity_bytes_are_preserved_on_failure(self):
        self.identity.write_bytes(b'INVALID-IDENTITY');payload=self.payload('invalid')
        self.assertRaises(ValueError,manager.install,payload,self.root)
        self.assertEqual(self.identity.read_bytes(),b'INVALID-IDENTITY')
