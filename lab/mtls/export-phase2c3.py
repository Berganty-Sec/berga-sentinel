"""New 2C.3 source-only candidate; legacy export modes/artifacts remain untouched."""
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('_berga_legacy_export', Path(__file__).with_name('export-lab.py'))
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)

BASE_FILES = (
    '.gitattributes',
    'README.md',
    'pyproject.toml',
    'docs/AGENT_WINDOWS_READINESS.md',
    'docs/BACKEND_INGESTION.md',
    'docs/DEVELOPMENT_JOURNEY.md',
    'docs/MTLS_LAB.md',
    'docs/PHASE_2B.md',
    'docs/PHASE_2C_1.md',
    'docs/PHASE_2C_2.md',
    'docs/PHASE_2C_2_RELEASE.md',
    'docs/PHASE_2C_3.md',
    'docs/SENTINEL_AGENT.md',
    'docs/SENTINEL_AGENT_REVIEW.md',
    'docs/VIRTUALBOX_LAB.md',
    'lab/mtls/export-lab.py',
    'lab/mtls/berga-mtls-lab.service',
    'lab/mtls/nginx-phase2b.conf.template',
    'lab/mtls/phase2b.service.conf',
    'src/berga_sentinel/__init__.py',
    'src/berga_sentinel/__main__.py',
    'src/berga_sentinel/agent/__init__.py',
    'src/berga_sentinel/agent/__main__.py',
    'src/berga_sentinel/agent/collectors/__init__.py',
    'src/berga_sentinel/agent/collectors/queries.py',
    'src/berga_sentinel/agent/collectors/software_diagnostics.py',
    'src/berga_sentinel/agent/collectors/software_query.py',
    'src/berga_sentinel/agent/collectors/windows.py',
    'src/berga_sentinel/agent/config/__init__.py',
    'src/berga_sentinel/agent/delivery.py',
    'src/berga_sentinel/agent/doctor.py',
    'src/berga_sentinel/agent/local_storage.py',
    'src/berga_sentinel/agent/logging/__init__.py',
    'src/berga_sentinel/agent/models/__init__.py',
    'src/berga_sentinel/agent/policy.py',
    'src/berga_sentinel/agent/privileges.py',
    'src/berga_sentinel/agent/queue.py',
    'src/berga_sentinel/agent/queue_security.py',
    'src/berga_sentinel/agent/queued_delivery.py',
    'src/berga_sentinel/agent/runtime.py',
    'src/berga_sentinel/agent/transport/__init__.py',
    'src/berga_sentinel/agent/transport/https.py',
    'src/berga_sentinel/agent/transport/winhttp.py',
    'src/berga_sentinel/agent/validation.py',
    'src/berga_sentinel/agent_evidence.py',
    'src/berga_sentinel/app.py',
    'src/berga_sentinel/backend/__init__.py',
    'src/berga_sentinel/backend/api.py',
    'src/berga_sentinel/backend/authenticated_storage.py',
    'src/berga_sentinel/backend/authentication.py',
    'src/berga_sentinel/backend/ingestion.py',
    'src/berga_sentinel/backend/migrations.py',
    'src/berga_sentinel/backend/models.py',
    'src/berga_sentinel/backend/production_ca.py',
    'src/berga_sentinel/backend/registry.py',
    'src/berga_sentinel/backend/storage.py',
    'src/berga_sentinel/checks.py',
    'src/berga_sentinel/client_log.py',
    'src/berga_sentinel/comparison.py',
    'src/berga_sentinel/config.py',
    'src/berga_sentinel/data/README.md',
    'src/berga_sentinel/data/oui.csv',
    'src/berga_sentinel/evidence.py',
    'src/berga_sentinel/fingerprints.py',
    'src/berga_sentinel/history.py',
    'src/berga_sentinel/inventory.py',
    'src/berga_sentinel/logging_config.py',
    'src/berga_sentinel/models.py',
    'src/berga_sentinel/mtls_lab/__init__.py',
    'src/berga_sentinel/mtls_lab/api.py',
    'src/berga_sentinel/mtls_lab/deployment.py',
    'src/berga_sentinel/mtls_lab/pki.py',
    'src/berga_sentinel/mtls_lab/send_fixture.py',
    'src/berga_sentinel/mtls_lab/windows_probe.py',
    'src/berga_sentinel/neighbors.py',
    'src/berga_sentinel/network_interface.py',
    'src/berga_sentinel/oui.py',
    'src/berga_sentinel/output_layout.py',
    'src/berga_sentinel/pipeline.py',
    'src/berga_sentinel/presentation.py',
    'src/berga_sentinel/reporting.py',
    'src/berga_sentinel/risk.py',
    'src/berga_sentinel/rule_engine.py',
    'src/berga_sentinel/rules.py',
    'src/berga_sentinel/scanner.py',
    'src/berga_sentinel/service_catalog.py',
    'src/berga_sentinel/service_fingerprint.py',
    'src/berga_sentinel/ui.py',
)

HISTORICAL_FILES = BASE_FILES + (
    'src/berga_sentinel/agent/retry.py',
    'lab/mtls/export-phase2c3.py', 'lab/mtls/validate-phase2c3.py', 'lab/mtls/ack-loss-lab.py',
    'docs/PHASE_2C_3_RETRY.md', 'docs/PHASE_2C_3_BACKOFF.md',
    'docs/PHASE_2C_3_HOMOLOGATION.md', 'docs/PHASE_2C_3_PACKAGE.md',
    'tests/test_agent.py', 'tests/test_agent_review.py', 'tests/test_phase2c_queue.py',
    'tests/test_phase2c_contract.py', 'tests/test_phase2c_retry.py', 'tests/test_phase2c_backoff.py',
    'tests/test_selective_integration.py', 'tests/test_backend_storage.py', 'tests/test_backend_ingestion.py',
    'tests/test_phase2c_homologation.py', 'tests/test_phase2c_package.py',
)
SPRINT5_FILES = HISTORICAL_FILES + (
    'src/berga_sentinel/backend/processing.py',
    'src/berga_sentinel/backend/processing_models.py',
    'src/berga_sentinel/backend/processing_storage.py',
    'src/berga_sentinel/backend/analysis.py',
    'src/berga_sentinel/backend/analysis_models.py',
    'src/berga_sentinel/backend/analysis_storage.py',
    'src/berga_sentinel/backend/worker.py',
    'src/berga_sentinel/backend/worker_models.py',
    'src/berga_sentinel/backend/worker_storage.py',
    'src/berga_sentinel/backend/operator_auth.py',
    'src/berga_sentinel/backend/operator_storage.py',
    'src/berga_sentinel/backend/dashboard_api.py',
    'src/berga_sentinel/backend/dashboard_queries.py',
    'src/berga_sentinel/backend/dashboard_posture.py',
    'src/berga_sentinel/backend/dashboard_report.py',
    'src/berga_sentinel/backend/dashboard_storage.py',
    'src/berga_sentinel/backend/runner.py',
    'src/berga_sentinel/backend/runner_storage.py',
    'tests/run_offline.py', 'tests/reproduce_worker_flow.py', 'tests/test_backend_processing.py',
    'tests/test_backend_analysis.py', 'tests/test_backend_worker.py',
    'tests/test_backend_dashboard.py', 'tests/test_backend_runner.py',
    'tests/test_backend_end_to_end.py',
    'docs/WORKER_RUNNER.md', 'deploy/worker-runner.service.example',
)
HISTORICAL_INFO = {
    'phase': '2C.3', 'purpose': 'local_homologation_candidate', 'canonical_source': 'src/',
    'automatic_deployment': False, 'network_homologation': 'pending', 'ubuntu_validation': 'pending',
    'requires_python': '>=3.10', 'syntax_checked_minimum': '3.10',
    'queue_schemas_read': [1, 2], 'local_queue_schema_after_retry_activation': 2,
    'queue_downgrade': 'unsupported', 'backend_schema_change': False,
    'features': ['persistent_snapshot_queue', 'retry-queue', 'bounded_exponential_backoff',
                 'persistent_attempt_budget', 'authenticated_ack_validation'],
    'lab_ack_injector': 'lab/mtls/ack-loss-lab.py', 'lab_injector_activation': 'explicit_fictitious_only',
    'dependencies': 'pyproject.toml', 'installation': 'manual_after_authorization',
    'queue_contract': 'docs/PHASE_2C_3_BACKOFF.md',
}
MAX_BYTES = 32 * 1024 * 1024
SPRINT5_INFO = {**HISTORICAL_INFO, 'candidate_revision': 2,
    'purpose': 'local_operational_candidate', 'backend_schema_change': True,
    'operator_authentication': 'verified_gateway_over_protected_uds_not_homologated',
    'features': HISTORICAL_INFO['features'] + ['central_inventory_projection',
        'versioned_posture_analysis', 'leased_snapshot_worker', 'dashboard.v1', 'foreground_worker_supervisor'],
    'operational_contract': 'docs/WORKER_RUNNER.md'}
SPRINT6_FILES = SPRINT5_FILES + (
    'src/berga_sentinel/backend/gateway_config.py',
    'src/berga_sentinel/backend/gateway_oidc.py',
    'src/berga_sentinel/backend/gateway_storage.py',
    'src/berga_sentinel/backend/gateway_api.py',
    'src/berga_sentinel/backend/gateway_runtime.py',
    'tests/oidc_lab.py', 'tests/test_backend_gateway.py', 'tests/gateway_uds_lab.py',
    'docs/OIDC_GATEWAY.md', 'deploy/gateway.json.example',
)
SPRINT6_INFO = {**SPRINT5_INFO, 'candidate_revision': 3,
    'operator_authentication': 'oidc_code_pkce_form_post_rs256_external_idp_not_homologated',
    'features': SPRINT5_INFO['features'] + ['oidc_operator_gateway', 'encrypted_server_sessions'],
    'gateway_contract': 'docs/OIDC_GATEWAY.md'}
SPRINT7_FILES = SPRINT6_FILES + (
    'frontend/package.json', 'frontend/build.mjs', 'frontend/core.test.mjs',
    'frontend/index.html', 'frontend/app.js', 'frontend/core.js', 'frontend/style.css',
    'src/berga_sentinel/backend/web/index.html', 'src/berga_sentinel/backend/web/app.js',
    'src/berga_sentinel/backend/web/core.js', 'src/berga_sentinel/backend/web/style.css',
    'tests/test_backend_dashboard_web.py', 'tests/dashboard_browser_lab.mjs',
    'docs/DASHBOARD_WEB.md',
)
SPRINT7_INFO = {**SPRINT6_INFO, 'candidate_revision': 4,
    'features': SPRINT6_INFO['features'] + ['authenticated_web_dashboard'],
    'dashboard_contract': 'docs/DASHBOARD_WEB.md'}
FILES = SPRINT7_FILES + (
    'src/berga_sentinel/agent/runner.py',
    'src/berga_sentinel/backend/admin.py',
    'src/berga_sentinel/backend/ingestion_runtime.py',
    'tests/test_agent_runner.py', 'tests/test_gateway_recovery.py',
    'tests/test_backend_ingestion_runtime.py',
)
INFO = {**SPRINT7_INFO, 'candidate_revision': 5,
    'features': SPRINT7_INFO['features'] + ['foreground_agent_scheduler', 'explicit_uds_recovery'],
    'operational_homologation': False}



def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def verify(path, *, expected_sha256=None):
    if expected_sha256 is not None and not re.fullmatch('[0-9a-fA-F]{64}', expected_sha256):
        raise ValueError('Invalid trusted SHA-256')
    digest = sha256(path)
    if expected_sha256 is not None and digest != expected_sha256.lower():
        raise ValueError('Archive SHA-256 mismatch')
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        actual_names = {m.filename for m in members}
        if actual_names == set(FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}:
            names, expected_info = actual_names, INFO
        elif actual_names == set(SPRINT7_FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}:
            names, expected_info = actual_names, SPRINT7_INFO
        elif actual_names == set(SPRINT6_FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}:
            names, expected_info = actual_names, SPRINT6_INFO
        elif actual_names == set(SPRINT5_FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}:
            names, expected_info = actual_names, SPRINT5_INFO
        elif actual_names == set(HISTORICAL_FILES) | {'RELEASE_INFO.json', 'SOURCE_MANIFEST.json'}:
            names, expected_info = actual_names, HISTORICAL_INFO
        else:
            raise ValueError('Archive differs from reviewed versioned allowlists')
        if len(members) != len(names) or {m.filename for m in members} != names:
            raise ValueError('Archive differs from reviewed allowlist')
        if any(m.is_dir() or stat.S_ISLNK(m.external_attr >> 16) or m.flag_bits & 1 for m in members):
            raise ValueError('Unsafe ZIP member')
        if sum(m.file_size for m in members) > MAX_BYTES or archive.getinfo('SOURCE_MANIFEST.json').file_size > 65536:
            raise ValueError('Archive exceeds budget')
        manifest_bytes = archive.read('SOURCE_MANIFEST.json')
        manifest = json.loads(manifest_bytes, object_pairs_hook=legacy._strict_mapping)
        if not isinstance(manifest, dict) or set(manifest) != names - {'SOURCE_MANIFEST.json'}:
            raise ValueError('Manifest differs from allowlist')
        for name, expected in manifest.items():
            if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
                raise ValueError('Invalid file digest')
            content = archive.read(name)
            if hashlib.sha256(content).hexdigest() != expected:
                raise ValueError('Content SHA-256 mismatch')
            if name.endswith('.py'):
                ast.parse(content.decode('utf-8-sig'), filename=name, feature_version=(3, 10))
        if expected_info == INFO:
            legacy.require_import_closure({name: archive.read(name) for name in manifest})
        info = json.loads(archive.read('RELEASE_INFO.json'), object_pairs_hook=legacy._strict_mapping)
        if info != expected_info:
            raise ValueError('Release metadata mismatch')
    return {'phase': '2C.3', 'candidate_revision': expected_info.get('candidate_revision', 1),
            'files': len(manifest), 'archive_sha256': digest,
            'manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(), 'network_homologation': 'pending'}


def export(root, output):
    root, output = Path(root).resolve(), Path(output)
    if output.exists():
        raise FileExistsError('Existing candidate must remain untouched')
    entries = {}
    for name in FILES:
        path = root / name
        if any(root.joinpath(*Path(name).parts[:i]).is_symlink() for i in range(1, len(Path(name).parts) + 1)):
            raise ValueError('Unsafe source path')
        if not path.resolve().is_relative_to(root) or not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError('Unsafe source file')
        if path.stat().st_size > MAX_BYTES:
            raise ValueError('Source exceeds budget')
        content = path.read_bytes()
        if path.suffix in {'.sh', '.service', '.template', '.conf'}:
            content = content.replace(b'\r\n', b'\n')
        entries[name] = content
    legacy.require_import_closure(entries)
    entries['RELEASE_INFO.json'] = json.dumps(INFO, sort_keys=True, indent=2).encode('utf-8')
    manifest = {name: hashlib.sha256(content).hexdigest() for name, content in entries.items()}
    entries['SOURCE_MANIFEST.json'] = json.dumps(manifest, sort_keys=True, indent=2).encode('utf-8')
    if sum(map(len, entries.values())) > MAX_BYTES:
        raise ValueError('Candidate exceeds budget')
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.berga-2c3-', delete=False) as stream:
            temporary = Path(stream.name)
        with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                member = zipfile.ZipInfo(name, date_time=(2026, 10, 10, 0, 0, 0))
                member.compress_type = zipfile.ZIP_DEFLATED
                member.external_attr = 0o100644 << 16
                archive.writestr(member, content)
        verify(temporary)
        with temporary.open('r+b') as stream:
            os.fsync(stream.fileno())
        if os.name == 'nt':
            os.rename(temporary, output)
        else:
            os.link(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return verify(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--expected-sha256')
    args = parser.parse_args()
    if args.expected_sha256 and not args.verify:
        parser.error('--expected-sha256 requires --verify')
    result = verify(args.output, expected_sha256=args.expected_sha256) if args.verify else export(ROOT, args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
