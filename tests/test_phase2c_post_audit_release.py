"""Future export feature identification and Phase 2C.3 contract integrity."""
import hashlib
import json
import unittest
import zipfile
import test_phase2c_release as release_fixtures

exporter = release_fixtures.exporter


class ExtendedReleaseTests(unittest.TestCase):
    setUp = release_fixtures.Phase2C2ReleaseTests.setUp
    bundle = release_fixtures.Phase2C2ReleaseTests.bundle
    rewrite = release_fixtures.Phase2C2ReleaseTests.rewrite
    legacy_source = release_fixtures.Phase2C2ReleaseTests.legacy_source

    def test_future_bundle_declares_queue_extension_and_contract(self):
        output = self.bundle()
        with zipfile.ZipFile(output) as archive:
            info = json.loads(archive.read('RELEASE_INFO.json'))
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
            self.assertEqual(info['phase'], '2C.2')
            self.assertEqual(info['extensions'], ['2C.3'])
            self.assertEqual(info['local_queue_schema'], 1)
            self.assertIn('persistent_snapshot_queue', info['features'])
            self.assertIn('explicit_collect_queue', info['features'])
            self.assertEqual(info['queue_contract'], 'docs/PHASE_2C_3.md')
            for name in ('docs/PHASE_2C_3.md', 'RELEASE_INFO.json'):
                self.assertEqual(manifest[name], hashlib.sha256(archive.read(name)).hexdigest())
            for name in ('queue.py', 'queue_security.py', 'queued_delivery.py'):
                self.assertIn('src/berga_sentinel/agent/'+name, manifest)
        exporter.verify_phase2c2(output)

    def test_missing_or_adulterated_queue_contract_fails_verification(self):
        output = self.bundle()
        for modified in (self.rewrite(output, omit=('docs/PHASE_2C_3.md',)),
                         self.rewrite(output, changes={'docs/PHASE_2C_3.md': b'FICTITIOUS ALTERATION'})):
            with self.assertRaises(ValueError):
                exporter.verify_phase2c2(modified)

    def test_feature_identification_cannot_be_removed_even_with_updated_manifest(self):
        output = self.bundle()
        with zipfile.ZipFile(output) as archive:
            info = json.loads(archive.read('RELEASE_INFO.json'))
            manifest = json.loads(archive.read('SOURCE_MANIFEST.json'))
        info.pop('extensions')
        content = json.dumps(info).encode()
        manifest['RELEASE_INFO.json'] = hashlib.sha256(content).hexdigest()
        modified = self.rewrite(output, changes={'RELEASE_INFO.json':content,
                                                'SOURCE_MANIFEST.json':json.dumps(manifest).encode()})
        with self.assertRaises(ValueError):
            exporter.verify_phase2c2(modified)
