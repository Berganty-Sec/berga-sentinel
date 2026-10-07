"""Read-only local diagnostic; never displays endpoint hostname/inventory or persists ID."""
import ctypes
from dataclasses import asdict
import platform
from time import monotonic
from uuid import uuid4

from .config import AgentConfig
from .models import AGENT_VERSION, SCHEMA_VERSION, CollectionStatus as Status
from .runtime import collect_snapshot
from .privileges import token_elevation_type


def privileges():
    if platform.system().lower() != 'windows':
        return 'not_applicable'
    try:
        return 'administrator' if ctypes.windll.shell32.IsUserAnAdmin() else 'standard_user'
    except (AttributeError, OSError):
        return 'unknown'


def doctor(config=None, collectors=None, privilege_probe=privileges, token_probe=token_elevation_type):
    config = config or AgentConfig()
    started = monotonic()
    diagnostics = {}
    report = {'agent_version': AGENT_VERSION, 'schema_version': SCHEMA_VERSION,
              'privileges': privilege_probe(), 'privilege_scope': 'effective_token_only',
              'token_elevation_type': token_probe(),
              'limits': asdict(config), 'collectors': diagnostics}
    try:
        snapshot = collect_snapshot(str(uuid4()), config, collectors, diagnostics)
        def safe(item):
            return item.value if item.status == Status.OK else item.status.value
        report.update(windows_version=safe(snapshot.identity.windows_version),
                      windows_build=safe(snapshot.identity.windows_build),
                      windows_edition=safe(snapshot.identity.windows_edition),
                      windows_architecture=safe(snapshot.identity.architecture),
                      snapshot_bytes=len(snapshot.to_json(config.max_snapshot_bytes)), status='completed')
    except (ValueError, OSError):
        report.update(status='collection_failed', error='snapshot_validation_failed', snapshot_bytes=None)
    report['duration_seconds'] = round(monotonic() - started, 6)
    return report
