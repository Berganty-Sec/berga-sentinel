"""Historical bytes and identities; synthetic SQLite, no canonical normalization."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import test_backend_analysis as fixtures
from berga_sentinel.agent import local_storage
from berga_sentinel.backend import analysis
from berga_sentinel.backend.dashboard_queries import DashboardReader
from berga_sentinel.backend.dashboard_storage import DashboardRepository
from berga_sentinel.backend.operator_storage import OperatorRegistry, PERMISSIONS, initialize_operators
from berga_sentinel.backend.worker import SnapshotWorker
from berga_sentinel.backend.worker_storage import initialize_worker
from uuid import uuid4

class HistoricalVersionsTests(unittest.TestCase):
    register = fixtures.AnalysisTests.register
    persist = fixtures.AnalysisTests.persist
    source = fixtures.AnalysisTests.source
    seed = fixtures.AnalysisTests.seed

    def setUp(self):
        fixtures.AnalysisTests.setUp(self)

    def test_frozen_sources_and_contract_identifiers(self):
        pin = json.loads((Path(__file__).parent / 'fixtures/historical_analysis_versions.json').read_text())
        root = Path(analysis.__file__).resolve().parents[2]
        for path, expected in pin['source_sha256'].items():
            self.assertEqual(hashlib.sha256((root / path.removeprefix('src/')).read_bytes()).hexdigest(), expected, path)
        for name in ('rules_version', 'engine_version', 'analysis_id'):
            self.assertEqual(getattr(self.analyzer, name), pin[name])

    def test_lf_contract_coexists_without_rewriting_history_or_identity(self):
        actual = Path.read_bytes
        names = {'rules.py', 'risk.py', 'rule_engine.py', 'agent_evidence.py'}
        def simulated_lf(path):
            value = actual(path)
            return value.replace(b'\r\n', b'\n') if path.name in names else value
        with patch.object(Path, 'read_bytes', simulated_lf):
            previous = analysis.CentralRiskAnalyzer(self.repository)
        self.assertNotEqual(previous.analysis_id, self.analyzer.analysis_id)
        self.seed()
        old = previous.analyze(self.principal, self.item.snapshot_id, reference_time=self.reference).analysis
        with self.repository._connection() as db:
            before = db.execute('SELECT result FROM risk_analyses WHERE analysis_id=?', (old.analysis_id,)).fetchone()[0]
        initialize_worker(self.repository)
        worker = SnapshotWorker(self.repository, analyzer=self.analyzer, clock=lambda: self.reference.timestamp())
        self.assertEqual(worker.run_batch(self.principal).processed, 1)
        self.assertEqual(worker.run_batch(self.principal).attempts, 0)
        view = previous.get_analysis(self.principal, snapshot_id=self.item.snapshot_id, analysis_id=old.analysis_id, reference_time=self.reference)
        self.assertEqual(view.analysis, old)
        with self.repository._connection() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM risk_analyses').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT result FROM risk_analyses WHERE analysis_id=?', (old.analysis_id,)).fetchone()[0], before)
        initialize_operators(self.repository)
        registry = OperatorRegistry(self.repository)
        operator_id = str(uuid4()); registry.register(operator_id, 'https://idp.example.test', 'historical-fixture')
        registry.grant(operator_id, self.principal.client_id, PERMISSIONS)
        from berga_sentinel.backend.operator_storage import resolve_operator
        with self.repository._connection() as db:
            context = resolve_operator(db, 'https://idp.example.test', 'historical-fixture')
        reader = DashboardReader(DashboardRepository(self.database), cursor_secret=b'x'*32)
        rows = reader.analyses(context, self.principal.client_id, self.principal.endpoint_id, reference_time=self.reference)['items']
        self.assertEqual({row['currentness'] for row in rows}, {'current', 'historical_version'})

    def test_historical_uuid_file_is_never_recreated_or_rebound(self):
        path = Path(self.temporary.name) / 'old-identity'
        raw = b'12345678-1234-1234-9234-123456789abc'
        path.write_bytes(raw)
        with patch.object(local_storage, 'publish_exclusive', side_effect=AssertionError('No regeneration')):
            self.assertEqual(local_storage.load_existing_identity(path), raw.decode())
            self.assertEqual(local_storage.load_or_create_identity(path), raw.decode())
        self.assertEqual(path.read_bytes(), raw)
