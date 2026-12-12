"""One explicitly authorized collection and POST; no enrollment or retry."""
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import platform

from .config import AgentConfig
from .local_storage import load_existing_identity
from .models import canonical_uuid, timestamp, AgentSnapshot
from .policy import CollectionPolicy
from .runtime import collect_snapshot
from .transport import LocalFileTransport
from .transport.https import WinHttpSnapshotTransport
from .transport.winhttp import validate_target


@dataclass(frozen=True)
class DeliveryConfig:
    identity_file: Path
    agent_id: str
    client_id: str
    endpoint_id: str
    url: str
    thumbprint: str
    policy: CollectionPolicy
    authorization_reference: str
    authorization_responsible: str
    purpose: str
    authorization_until: str
    output: Path | None = None

    def __post_init__(self):
        if not isinstance(self.identity_file, Path) or (self.output is not None and not isinstance(self.output, Path)):
            raise ValueError('Explicit local paths required')
        for value in (self.agent_id, self.client_id, self.endpoint_id):
            canonical_uuid(value)
        validate_target(self.url, self.thumbprint, 'POST')
        if not isinstance(self.policy, CollectionPolicy):
            raise ValueError('Explicit collection policy required')
        for value in (self.authorization_reference, self.authorization_responsible, self.purpose):
            if (not isinstance(value, str) or not value.strip() or len(value) > 128
                    or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
                raise ValueError('Local authorization declaration required')
        timestamp(self.authorization_until)

    def check_authorization_time(self):
        if timestamp(self.authorization_until) <= datetime.now(timezone.utc):
            raise ValueError('Local authorization declaration expired')


def collect_and_send(config: DeliveryConfig, *, authorized_collection=False,
                     authorized_transmission=False, collectors=None, requester=None):
    """Declarations record operator responsibility, not verifiable customer consent.

    The caller must obtain authorization outside this editable local configuration.
    Injection is for trusted offline tests, never server-supplied instructions.
    """
    if authorized_collection is not True or authorized_transmission is not True:
        raise ValueError('Separate collection and transmission declarations required')
    if not isinstance(config, DeliveryConfig):
        raise ValueError('Invalid delivery configuration')
    config.check_authorization_time()
    if platform.system() != 'Windows':
        raise ValueError('Explicit delivery requires Windows')
    if load_existing_identity(config.identity_file) != config.agent_id:
        raise ValueError('Installation identity does not match configured binding')
    if config.output is not None and (config.output.exists() or not config.output.parent.is_dir()):
        raise ValueError('Export requires an existing directory and a new filename')
    limits = AgentConfig()
    transport_args = {'endpoint_id': config.endpoint_id, 'expected_client_id': config.client_id,
                      'max_bytes': limits.max_snapshot_bytes}
    if requester is not None:
        transport_args['requester'] = requester
    transport = WinHttpSnapshotTransport(config.url, config.thumbprint, **transport_args)
    snapshot = collect_snapshot(config.agent_id, limits, collectors=collectors, policy=config.policy)
    # Validate injected results before exporting/transmitting; no additional collection.
    if not isinstance(snapshot, AgentSnapshot) or snapshot.identity.agent_id.value != config.agent_id:
        raise ValueError('Invalid collected installation identity')
    snapshot.to_json(limits.max_snapshot_bytes)
    config.check_authorization_time()
    if config.output is not None:
        LocalFileTransport(config.output, limits.max_snapshot_bytes).send(snapshot)
    config.check_authorization_time()
    if load_existing_identity(config.identity_file) != config.agent_id:
        raise ValueError('Installation identity changed during collection')
    transport.send(snapshot)
    return snapshot  # caller must not log/dump inventory; success means validated ACK only


def network_scan_url(snapshot_url):
    """Same host as the configured snapshot route; only the fixed scan route."""
    host, _ = validate_target(snapshot_url, '0' * 40, 'POST')
    return f'https://{host.lower()}/v1/network-scans'


def send_network_scan(config: DeliveryConfig, audit, *, requester=None):
    """POST one completed auditor scan over the agent's mTLS identity; no retry loop.

    Returns the server receipt. The local authorization declaration and the
    existing installation identity gate the transmission, as for snapshots.
    """
    import hashlib
    from .models import canonical_network_scan, network_scan_from_audit, strict_json
    from .local_storage import load_existing_identity
    from .transport.https import DeliveryError
    from .transport.winhttp import ProbeError, request
    if not isinstance(config, DeliveryConfig):
        raise ValueError('Explicit delivery configuration required')
    config.check_authorization_time()
    if load_existing_identity(config.identity_file) != config.agent_id:
        raise ValueError('Existing installation binding differs')
    if isinstance(audit, dict) and audit.get('cancelled'):
        raise ValueError('Cancelled scans are not sent')
    from .models import NETWORK_SCAN_SCHEMA
    scan, content = network_scan_from_audit(audit, config.agent_id)
    url = network_scan_url(config.url)
    send = requester or request
    try:
        status, response = send(url, config.thumbprint, method='POST', body=content, route='/v1/network-scans',
                                expected_client_id=config.client_id, expected_endpoint_id=config.endpoint_id)
        if status == 422:
            # Server not yet updated to network_scan.v2: send the same scan (same id) as v1 once.
            scan, content = network_scan_from_audit(audit, config.agent_id, NETWORK_SCAN_SCHEMA)
            status, response = send(url, config.thumbprint, method='POST', body=content, route='/v1/network-scans',
                                    expected_client_id=config.client_id, expected_endpoint_id=config.endpoint_id)
        digest = hashlib.sha256(content).hexdigest()
        if status not in (200, 201):
            raise DeliveryError(f'Network scan rejected (HTTP {status})',
                                retryable=status in {408, 425, 429, 500, 502, 503, 504})
        if not isinstance(response, bytes) or len(response) > 4096:
            raise ValueError('Invalid receipt')
        receipt = strict_json(response)
        expected = {'created', 'received_at', 'authenticated', 'agent_id', 'endpoint_id', 'scan_id', 'digest',
                    'device_count'}
        if (not isinstance(receipt, dict) or set(receipt) != expected or receipt['created'] != (status == 201)
                or receipt['authenticated'] is not True or receipt['agent_id'] != config.agent_id
                or receipt['endpoint_id'] != config.endpoint_id or receipt['scan_id'] != scan['scan_id']
                or receipt['digest'] != digest or receipt['device_count'] != len(scan['devices'])):
            raise ValueError('Invalid receipt')
        timestamp(receipt['received_at'])
    except (ProbeError, OSError):
        raise DeliveryError('Network scan delivery unavailable', retryable=True) from None
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise DeliveryError('Network scan delivery failed or receipt invalid') from None
    return receipt

