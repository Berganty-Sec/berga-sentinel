"""Explicitly invoked local collection; existing desktop entry point is unchanged."""
import argparse
from pathlib import Path
import json
import sys

from .config import AgentConfig
from .runtime import collect_snapshot
from .transport import LocalFileTransport
from .local_storage import load_or_create_identity
from .local_storage import publish_exclusive


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == 'collect-send':
        return explicit_delivery_main(argv[1:])
    if argv and argv[0] == 'collect-queue':
        from .queued_delivery import queue_main
        return queue_main(argv[1:])
    if argv and argv[0] == 'retry-queue':
        from .retry import retry_main
        return retry_main(argv[1:])
    if argv and argv[0] == 'doctor':
        from .doctor import doctor
        diagnostic_parser = argparse.ArgumentParser(description='Read-only local Agent diagnostic; optional sanitized JSON export')
        diagnostic_parser.add_argument('--output', type=Path, help='New sanitized diagnostics JSON (no inventory/identity)')
        diagnostic_args = diagnostic_parser.parse_args(argv[1:])
        report = doctor()
        if diagnostic_args.output:
            try:
                publish_exclusive(diagnostic_args.output, json.dumps(report, ensure_ascii=True, indent=2).encode('utf-8'))
            except OSError:
                diagnostic_parser.exit(2, 'Cannot publish diagnostics; use an existing directory and a new filename.\n')
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return 0 if report['status'] == 'completed' and all(
            item['status'] == 'ok' for item in report['collectors'].values()) else 1
    parser = argparse.ArgumentParser(description='Berga Sentinel Agent: local read-only Windows snapshot')
    parser.add_argument('--authorized', action='store_true', help='Confirm authorization for this endpoint')
    parser.add_argument('--identity-file', required=True, type=Path, help='Local non-secret random UUID file')
    parser.add_argument('--output', required=True, type=Path, help='New snapshot JSON file (no overwrite)')
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error('Explicit endpoint authorization is required (--authorized)')
    try:
        agent_id = load_or_create_identity(args.identity_file)
        config = AgentConfig()
        LocalFileTransport(args.output, config.max_snapshot_bytes).send(collect_snapshot(agent_id, config))
    except (OSError, ValueError) as exc:
        parser.exit(1, f'Agent failed: {type(exc).__name__}. Check local paths and identity.\n')
    return 0


def explicit_delivery_main(argv):
    from .delivery import DeliveryConfig, collect_and_send
    from .policy import ALLOWED_GROUPS, CollectionPolicy
    from .transport.https import DeliveryError
    parser = argparse.ArgumentParser(description='One explicitly authorized minimized collection and mTLS POST')
    parser.add_argument('--authorized-collection', action='store_true')
    parser.add_argument('--authorized-transmission', action='store_true')
    parser.add_argument('--identity-file', type=Path, required=True)
    for name in ('agent-id', 'client-id', 'endpoint-id', 'url', 'thumbprint',
                 'authorization-reference', 'authorization-responsible', 'purpose', 'authorization-until'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--group', action='append', choices=sorted(ALLOWED_GROUPS), required=True)
    parser.add_argument('--output', type=Path, help='Optional new exclusive local export; not a queue')
    args = parser.parse_args(argv)
    if not args.authorized_collection or not args.authorized_transmission:
        parser.error('Separate collection and transmission authorization declarations required')
    if len(args.group) != len(set(args.group)):
        parser.error('Duplicate collection groups')
    try:
        config = DeliveryConfig(args.identity_file, args.agent_id, args.client_id, args.endpoint_id,
                                args.url, args.thumbprint, CollectionPolicy(frozenset(args.group)),
                                args.authorization_reference, args.authorization_responsible,
                                args.purpose, args.authorization_until, args.output)
        collect_and_send(config, authorized_collection=True, authorized_transmission=True)
    except DeliveryError:
        parser.exit(1, 'Delivery not confirmed; no automatic resend or new snapshot.\n')
    except (ValueError, OSError, UnicodeError):
        parser.exit(1, 'Explicit collection/delivery aborted; check local authorization, identity and configuration.\n')
    print('Snapshot persistence confirmed by validated authenticated ACK; collection may be partial.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
