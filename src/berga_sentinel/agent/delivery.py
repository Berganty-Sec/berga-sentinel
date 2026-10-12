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
