"""Single explicit outbound delivery. No collection, retry loop or server commands."""
import hashlib
import json

from ..models import MAX_SNAPSHOT_BYTES, byte_limit, encode, strict_json, timestamp, canonical_uuid
from .winhttp import request, validate_target, ProbeError


class DeliveryError(Exception):
    pass


class WinHttpSnapshotTransport:
    def __init__(self, url, thumbprint, *, endpoint_id, max_bytes=MAX_SNAPSHOT_BYTES, requester=request):
        validate_target(url, thumbprint, 'POST')
        self.endpoint_id = canonical_uuid(endpoint_id)
        self.url, self.thumbprint = url, thumbprint
        self.max_bytes = byte_limit(max_bytes)
        self.requester = requester

    def send(self, snapshot):
        content = snapshot.to_json(self.max_bytes)
        canonical = json.dumps(encode(snapshot), sort_keys=True, separators=(',', ':'),
                               ensure_ascii=False, allow_nan=False).encode('utf-8')
        digest = hashlib.sha256(canonical).hexdigest()
        try:
            status, response = self.requester(self.url, self.thumbprint, method='POST', body=content)
            if status not in (200, 201) or not isinstance(response, bytes) or len(response) > 4096:
                raise ValueError('Delivery rejected')
            receipt = strict_json(response)
            expected = {'created', 'received_at', 'state', 'authenticated', 'agent_id', 'snapshot_id', 'digest', 'endpoint_id'}
            if (not isinstance(receipt, dict) or set(receipt) != expected
                    or type(receipt['created']) is not bool or receipt['created'] != (status == 201)
                    or receipt['authenticated'] is not True or receipt['state'] not in {'pending', 'processed', 'failed'}
                    or receipt['agent_id'] != snapshot.identity.agent_id.value
                    or receipt['snapshot_id'] != snapshot.snapshot_id or receipt['digest'] != digest
                    or receipt['endpoint_id'] != self.endpoint_id):
                raise ValueError('Invalid ACK')
            timestamp(receipt['received_at'])
            canonical_uuid(receipt['endpoint_id'])
        except (ValueError, TypeError, UnicodeError, ProbeError, OSError):
            raise DeliveryError('Snapshot delivery failed or ACK invalid') from None
        return None  # preserves SnapshotTransport.send contract
