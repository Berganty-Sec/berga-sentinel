"""Explicit fictitious snapshot generation/export/send. Never invokes a collector."""
import argparse
from pathlib import Path
from uuid import uuid4

from ..agent.models import (AgentIdentity, AgentSnapshot, CollectedField, CollectionStatus,
    EndpointInventory, SecurityPosture, SCHEMA_VERSION, AGENT_VERSION, OPTIONAL_FIELDS, now, iter_collected_fields)
from ..agent.local_storage import publish_exclusive
from ..agent.transport.https import WinHttpSnapshotTransport, DeliveryError


def fictitious_snapshot(agent_id):
    tick = now()
    missing = CollectedField(None, tick, 'Fictitious fixture', CollectionStatus.NOT_APPLICABLE)
    identity = AgentIdentity(CollectedField(agent_id, tick, 'Fictitious configured installation', CollectionStatus.OK),
                             *(missing for _ in range(6)))
    inventory = EndpointInventory(missing, missing, missing, (), missing, ())
    security = SecurityPosture(missing, (), missing, (), *(missing for _ in range(6)),
                               **{name: () if name == 'antivirus_products' else missing for name in OPTIONAL_FIELDS})
    result = AgentSnapshot(SCHEMA_VERSION, AGENT_VERSION, str(uuid4()), tick, tick, identity,
                           inventory, security, missing, (), missing, ())
    result.to_json()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    generate = commands.add_parser('generate')
    generate.add_argument('--agent-id', required=True)
    generate.add_argument('--output', type=Path, required=True)
    send = commands.add_parser('send')
    send.add_argument('--fixture', type=Path, required=True)
    send.add_argument('--url', required=True)
    send.add_argument('--thumbprint', required=True)
    send.add_argument('--endpoint-id', required=True)
    send.add_argument('--authorized-lab-run', action='store_true')
    args = parser.parse_args()
    try:
        if args.operation == 'generate':
            publish_exclusive(args.output, fictitious_snapshot(args.agent_id).to_json())
            print('Fictitious snapshot exported; no collection or network activity.')
        else:
            if not args.authorized_lab_run:
                parser.error('Explicit authorized lab run required')
            with args.fixture.open('rb') as stream:
                content = stream.read(4 * 1024 * 1024 + 1)
            snapshot = AgentSnapshot.from_json(content)
            if any(item.source not in {'Fictitious fixture', 'Fictitious configured installation'} or
                   (path != 'identity.agent_id' and item.value is not None)
                   for path, item in iter_collected_fields(snapshot)):
                raise ValueError('Only fictitious fixture sources permitted')
            WinHttpSnapshotTransport(args.url, args.thumbprint, endpoint_id=args.endpoint_id).send(snapshot)
            print('Authenticated fictitious snapshot ACK confirmed.')
    except (ValueError, OSError, DeliveryError):
        parser.exit(1, 'Fixture operation failed; no private details logged.\n')


if __name__ == '__main__':
    main()
