"""Opt-in client-side loss of one validated ACK; fictitious lab snapshots only."""
import argparse
import hashlib
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from berga_sentinel.agent.models import AgentSnapshot, canonical_uuid, iter_collected_fields
from berga_sentinel.agent.local_storage import publish_exclusive, load_existing_identity
from berga_sentinel.agent.queue import QueueContext, QueueIntegrityError
from berga_sentinel.agent.queue_security import _local_path
from berga_sentinel.agent.transport.https import WinHttpSnapshotTransport
from berga_sentinel.agent.transport.winhttp import request, validate_target
from berga_sentinel.agent.retry import RetryPolicy, run_retry


class SingleAckLossRequester:
    def __init__(self, url, thumbprint, agent_id, client_id, endpoint_id, snapshot_id,
                 marker, *, authorized_lab_run=False, requester=request):
        if authorized_lab_run is not True:
            raise ValueError('Explicit lab-only authorization required')
        host, _ = validate_target(url, thumbprint, 'POST')
        if host.lower() != 'sentinel.lab.test':
            raise ValueError('Only the reviewed sentinel.lab.test lab hostname is allowed')
        for value in (agent_id, client_id, endpoint_id, snapshot_id):
            canonical_uuid(value)
        self.url, self.thumbprint = url, thumbprint
        self.agent_id, self.client_id = agent_id, client_id
        self.endpoint_id, self.snapshot_id = endpoint_id, snapshot_id
        self.marker, self.requester = Path(marker), requester
        self._body = None

    def __call__(self, url, thumbprint, *, method, body, expected_client_id=None, expected_endpoint_id=None):
        if ((url, thumbprint, method, expected_client_id, expected_endpoint_id) !=
                (self.url, self.thumbprint, 'POST', self.client_id, self.endpoint_id)):
            raise ValueError('Lab binding differs')
        item = AgentSnapshot.from_json(body)
        if item.snapshot_id != self.snapshot_id or item.identity.agent_id.value != self.agent_id:
            raise ValueError('Lab fixture identity differs')
        if any(field.source not in {'Fictitious fixture', 'Fictitious configured installation'}
               or (path != 'identity.agent_id' and field.value is not None)
               for path, field in iter_collected_fields(item)):
            raise ValueError('Only empty fictitious fixture data permitted')
        if self._body is not None and self._body != body:
            raise ValueError('Lab retry payload changed')
        self._body = body
        marker = _local_path(self.marker)
        if not marker.parent.is_dir():
            raise ValueError('Existing private evidence directory required')
        signature = b'BERGA-LAB-ACK-LOSS-V1:' + hashlib.sha256(body).hexdigest().encode('ascii') + b'\n'
        already_discarded = marker.exists()
        if already_discarded and (marker.stat().st_nlink != 1 or marker.stat().st_size != len(signature)
                                  or marker.read_bytes() != signature):
            raise ValueError('Lab marker inconsistent')
        response = self.requester(url, thumbprint, method=method, body=body,
            expected_client_id=expected_client_id, expected_endpoint_id=expected_endpoint_id)
        # Same production validator, no second POST, downgrade or ACK fabrication.
        validator = WinHttpSnapshotTransport(url, thumbprint, endpoint_id=self.endpoint_id,
            expected_client_id=self.client_id, requester=lambda *args, **kwargs: response)
        validator.send(item)
        if not already_discarded and response[0] == 201:
            publish_exclusive(marker, signature)  # fail closed if marker cannot persist
            raise OSError('Lab-only validated ACK deliberately discarded once')
        return response


def main(argv=None):
    from berga_sentinel.agent.delivery import DeliveryConfig
    from berga_sentinel.agent.policy import CollectionPolicy
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('authorized-lab-run', 'authorized-storage', 'authorized-transmission'):
        parser.add_argument('--' + flag, action='store_true')
    for name in ('queue-dir', 'identity-file', 'marker'):
        parser.add_argument('--' + name, required=True, type=Path)
    for name in ('agent-id', 'client-id', 'endpoint-id', 'snapshot-id', 'url', 'thumbprint',
                 'authorization-reference', 'authorization-responsible', 'purpose', 'authorization-until'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    if not (args.authorized_lab_run and args.authorized_storage and args.authorized_transmission):
        parser.error('Separate lab, storage and transmission declarations required')
    try:
        if platform.system() != 'Windows':
            raise ValueError('Windows lab execution required')
        config = DeliveryConfig(args.identity_file, args.agent_id, args.client_id, args.endpoint_id,
            args.url, args.thumbprint, CollectionPolicy(frozenset({'identity'})),
            args.authorization_reference, args.authorization_responsible, args.purpose, args.authorization_until)
        def gate():
            config.check_authorization_time()
            directory, marker = _local_path(args.queue_dir), _local_path(args.marker)
            if not directory.is_dir() or not (directory / 'queue.sqlite3').is_file():
                raise ValueError('Existing lab queue required')
            if directory == marker or directory in marker.parents:
                raise ValueError('Evidence marker must stay outside the queue')
            if load_existing_identity(_local_path(config.identity_file)) != config.agent_id:
                raise QueueIntegrityError('queue_installation_identity')
        gate()
        injector = SingleAckLossRequester(config.url, config.thumbprint, config.agent_id,
            config.client_id, config.endpoint_id, args.snapshot_id, args.marker, authorized_lab_run=True)
        sender = WinHttpSnapshotTransport(config.url, config.thumbprint, endpoint_id=config.endpoint_id,
            expected_client_id=config.client_id, requester=injector)
        # Fixed bounded experiment; no operator-provided unbounded loop.
        result = run_retry(args.queue_dir, QueueContext(config.client_id, config.agent_id,
            config.endpoint_id, config.url), sender, RetryPolicy(max_attempts=3, base_seconds=10,
            max_seconds=20, jitter=0.25), authorized=True, before_send=gate, max_cycles=120, poll_seconds=1)
        print('Lab run ended: ' + str(result['acknowledged']) + ' validated ACKs; evidence marker preserved.')
        return 0 if result['acknowledged'] == 1 else 1
    except KeyboardInterrupt:
        parser.exit(1, 'Lab run interrupted; preserve queue and marker.\n')
    except Exception:
        parser.exit(1, 'Lab run aborted; preserve evidence and inspect the lab configuration.\n')


if __name__ == '__main__':
    raise SystemExit(main())
