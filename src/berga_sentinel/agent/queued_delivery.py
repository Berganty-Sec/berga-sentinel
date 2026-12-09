"""Explicit minimized collection into a private queue; optional single ACKed POST."""
from pathlib import Path
import platform

from .config import AgentConfig
from .delivery import DeliveryConfig
from .local_storage import load_existing_identity
from .queue import SnapshotQueue, QueueContext, QueueLimits, QueueIntegrityError
from .queue_security import local_path_syntax, local_path_volume, _local_path
from .runtime import collect_snapshot
from .transport import LocalFileTransport
from .transport.https import WinHttpSnapshotTransport


def collect_and_queue(config: DeliveryConfig, directory: Path, *, authorized_collection=False,
                      authorized_storage=False, send_once=False, authorized_transmission=False,
                      limits=None, collectors=None, requester=None, payload_protector=None):
    """Local flags record operator declarations, never prove customer consent.

    Storage authorization is distinct from collection and transmission; obtain
    external approval for purpose, groups, destination, retention and expiry.
    """
    if (authorized_collection is not True or authorized_storage is not True
            or type(send_once) is not bool or (send_once and authorized_transmission is not True)):
        raise ValueError('Explicit collection/storage/transmission declarations required')
    if not isinstance(config, DeliveryConfig) or platform.system() != 'Windows':
        raise ValueError('Explicit Windows queue configuration required')
    config.check_authorization_time()
    # Check ALL path spellings before touching any configured path. Then reject
    # remote drives and existing redirects before identity reads/export checks.
    identity = local_path_syntax(config.identity_file)
    directory = local_path_syntax(directory)
    output = local_path_syntax(config.output) if config.output is not None else None
    for path in (identity, directory, output):
        if path is not None:
            local_path_volume(path)
    identity = _local_path(identity)
    directory = _local_path(directory)
    if output is not None:
        output = _local_path(output)
    if load_existing_identity(identity) != config.agent_id:
        raise QueueIntegrityError('queue_installation_identity')
    if output is not None and (output.exists() or not output.parent.is_dir()):
        raise ValueError('Exclusive local export requires a new path')
    # Export is independent; never make its filename a SQLite journal/lock or an
    # unexpected file that would poison subsequent opening of the private spool.
    if output is not None and (directory == output or directory in output.parents):
        raise ValueError('Local export must be outside the dedicated queue directory')
    limits = limits or QueueLimits()
    context = QueueContext(config.client_id, config.agent_id, config.endpoint_id, config.url)
    with SnapshotQueue(directory, context, limits, storage_authorization=config.check_authorization_time,
                       payload_protector=payload_protector) as queue:
        reservation = queue.reserve()  # no collector instantiated before durable reservation
        try:
            config.check_authorization_time()
            if load_existing_identity(_local_path(identity)) != config.agent_id:
                raise QueueIntegrityError('queue_installation_identity')
            snapshot = collect_snapshot(config.agent_id, AgentConfig(max_snapshot_bytes=limits.max_snapshot_bytes),
                                        collectors=collectors, policy=config.policy)
            # Collection may outlast the external authorization. Do not persist
            # this new payload if approval expired; older entries stay untouched.
            config.check_authorization_time()
            reference = queue.enqueue(reservation, snapshot)
        except BaseException:
            # Payload commit uncertainty is never resolved by another collection.
            # A failed release leaves a reservation for next exclusive recovery.
            try:
                queue.release(reservation)
            except Exception:
                pass
            raise
        config.check_authorization_time()
        if load_existing_identity(_local_path(identity)) != config.agent_id:
            raise QueueIntegrityError('queue_installation_identity')
        if output is not None:
            LocalFileTransport(_local_path(output), limits.max_snapshot_bytes).send(snapshot)
        if send_once:
            config.check_authorization_time()
            if load_existing_identity(_local_path(identity)) != config.agent_id:
                raise QueueIntegrityError('queue_installation_identity')
            arguments = {'endpoint_id': config.endpoint_id, 'expected_client_id': config.client_id,
                         'max_bytes': limits.max_snapshot_bytes}
            if requester is not None:
                arguments['requester'] = requester
            transport = WinHttpSnapshotTransport(config.url, config.thumbprint, **arguments)
            queue.deliver_once(reference, transport)
        return reference  # CLI must not print inventory, IDs or authorization references


def queue_main(argv):
    import argparse
    from .policy import CollectionPolicy, ALLOWED_GROUPS
    from .queue import QueueError
    from .queue_security import QueueBusy, QueueSecurityError
    from .transport.https import DeliveryError
    parser = argparse.ArgumentParser(description='Explicit minimized collection into a private persistent queue')
    for flag in ('authorized-collection', 'authorized-storage', 'authorized-transmission', 'send-once'):
        parser.add_argument('--' + flag, action='store_true')
    parser.add_argument('--queue-dir', type=Path, required=True)
    parser.add_argument('--identity-file', type=Path, required=True)
    for name in ('agent-id', 'client-id', 'endpoint-id', 'url', 'thumbprint',
                 'authorization-reference', 'authorization-responsible', 'purpose', 'authorization-until'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--group', action='append', choices=sorted(ALLOWED_GROUPS), required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--max-items', type=int, default=32)
    parser.add_argument('--max-payload-bytes', type=int, default=64 * 1024 * 1024)
    parser.add_argument('--max-snapshot-bytes', type=int, default=4 * 1024 * 1024)
    parser.add_argument('--lock-timeout', type=float, default=5.0)
    args = parser.parse_args(argv)
    if not args.authorized_collection or not args.authorized_storage or (args.send_once and not args.authorized_transmission):
        parser.error('Explicit collection/storage declarations and transmission declaration for --send-once required')
    if len(args.group) != len(set(args.group)):
        parser.error('Duplicate collection groups')
    try:
        limits = QueueLimits(args.max_items, args.max_payload_bytes, args.max_snapshot_bytes, args.lock_timeout)
        config = DeliveryConfig(args.identity_file, args.agent_id, args.client_id, args.endpoint_id,
            args.url, args.thumbprint, CollectionPolicy(frozenset(args.group)), args.authorization_reference,
            args.authorization_responsible, args.purpose, args.authorization_until, args.output)
        collect_and_queue(config, args.queue_dir, authorized_collection=True, authorized_storage=True,
            send_once=args.send_once, authorized_transmission=args.authorized_transmission, limits=limits)
    except QueueBusy:
        parser.exit(1, 'Queue busy: acquisition timed out; no collection or transmission.\n')
    except DeliveryError:
        parser.exit(1, 'Delivery not confirmed; snapshot remains queued; no automatic resend.\n')
    except (QueueError, QueueSecurityError, ValueError, OSError, UnicodeError):
        parser.exit(1, 'Queue operation aborted; inspect permissions, capacity, identity and storage. Queue integrity not confirmed.\n')
    print('Snapshot queued; ' + ('delivery confirmed by validated ACK.' if args.send_once else 'no transmission requested.'))
    return 0
