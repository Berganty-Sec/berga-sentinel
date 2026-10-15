# Historical identifiers — C0.7

The six raw source inputs in tests/fixtures/historical_analysis_versions.json are
frozen compatibility inputs, not files to normalize. The fixture is a measured
C0.6 baseline. EOL is part of rules_version/engine_version and analysis_id.
Changing code, EOL or policy creates a new analysis contract. Keep old rows and
IDs; do not alias, rewrite or silently promote historical results. A deliberate
future contract transition must explicitly update the fixture, retain the old
contract record and test coexistence, reads and bounded worker reprocessing.

The agent UUID is separate. Preserve its file, path, configured client/endpoint
and queue context on update. Existing valid UUIDs, including older UUID formats
accepted by canonical_uuid, remain unchanged. Authenticated delivery uses
load_existing_identity and fails closed if missing or inconsistent. Never call
load_or_create_identity to recover an enrolled installation. Recovery requires
explicit local administration; copying one identity to another installation is
not enrollment. Certificates and backend bindings must not be remapped silently.

Retry v2 remains limited to confirmed Win32 32/33 during open. The original C0.4
cause is NOT PROVEN. Atomic publication is not a power-loss durability guarantee.
