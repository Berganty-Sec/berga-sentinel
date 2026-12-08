# Berga Sentinel development journey

**Development record | Phases 1, 2A, and 2B**

This document incorporates the portfolio material provided by the operator. It
describes the architecture verified in the local code and the laboratory results
reported in that material. Network tests were not repeated during this review, and
the referenced screenshots were not provided. These results do not constitute
security certification, production readiness, or evidence of automated collection
of real endpoint data.

## 1. Problem and objective

The project aims to support inventory and endpoint security diagnostics on
authorized computers, organizing local observations and eventually centralizing
them on a management server.

The architectural challenge is to transport diagnostic data from Windows to Linux
without accepting anonymous clients, binding the authenticated identity to an
authorized backend registration. TLS protects transport; the registry determines
who may submit data for each agent and device.

## 2. Technical timeline

```mermaid
flowchart TD
    A["Python foundation<br/>Inventory, evidence, rules, risk, and reporting"] --> B["Local agent<br/>AgentSnapshot contract"]
    B --> C["Phase 1<br/>FastAPI and SQLite: offline synthetic ingestion"]
    C --> D["Phase 2A<br/>Ubuntu, NGINX, and HTTPS/mTLS"]
    D --> E["Phase 2B<br/>Registry and authenticated ingestion"]
    E -.-> F["Proposed Phase 2C<br/>Authorized collection, transport, and resilience"]
```

### Foundation and local agent

The desktop application separates discovery, inventory, evidence, rules, risk
classification, and reporting. The local agent provides Windows collectors, a
snapshot contract, and file transport. Failures and unavailable data are explicit
field states; they do not automatically imply an insecure configuration.

These components do not constitute a production agent automatically integrated
with the server. See the [agent architecture](SENTINEL_AGENT.md),
[technical review](SENTINEL_AGENT_REVIEW.md), and
[Windows compatibility limitations](AGENT_WINDOWS_READINESS.md).

### Phase 1 — Offline central backend

FastAPI and SQLite provide ingestion of synthetic snapshots, contract validation,
transactional persistence, and idempotency. An equivalent payload for the same
agent and snapshot is a duplicate; different content is a conflict. This phase was
designed for local testing, without authentication or TLS in the offline factory.

### Phase 2A — mTLS communication

The laboratory uses Windows 11 and Ubuntu Server virtual machines. NGINX
terminates HTTPS and requires an individual client certificate issued by the
temporary certificate authority (CA). WinHTTP/Schannel uses a non-exportable CNG
private key on Windows; the probe endpoint is `GET /lab/mtls-probe`.

**Operator-reported result:** an `mtls_lab_ok` response with the expected synthetic
client alias. This response supports the reported communication test; it does not
demonstrate inventory delivery or continuous security monitoring.

### Phase 2B — Authenticated ingestion

The local implementation adds client, endpoint, agent, and certificate
registration; authorization by SHA-256 certificate fingerprint; binding and size
validation; an additive SQLite migration; authenticated ingestion; and client-side
ACK verification.

The SHA-1 thumbprint is used only to locate the certificate on Windows. Authorized
identity derives from the verified certificate and registry, not from a hostname,
IP address, or independently declared UUID. The internal trust boundary depends on
a protected Unix socket, a private proxy assertion, and operational permissions;
it does not protect against root access or compromised trusted components.

**Implemented flow, reported as validated with a synthetic fixture:**

```mermaid
sequenceDiagram
    participant W as Windows 11
    participant N as NGINX
    participant B as FastAPI
    participant S as SQLite
    W->>N: TLS handshake with client certificate
    N->>N: Verify certificate chain and validity
    W->>N: POST /v1/snapshots with fixture over HTTPS
    N->>B: Verified certificate and payload over protected Unix socket
    B->>S: Look up active registration by SHA-256 fingerprint
    S-->>B: Client, endpoint, and agent binding
    B->>B: Validate binding, schema, size, and identifiers
    B->>S: Persist snapshot in a transaction
    S-->>B: Commit completed
    B-->>N: Authenticated ACK
    N-->>W: ACK over HTTPS
    W->>W: Verify identifiers, digest, and result
```

| Verification | Result and evidence source |
| --- | --- |
| Probe after Phase 2B activation | `mtls_lab_ok`, reported in the operator's material |
| Fixture delivery from Windows | `Authenticated fictitious snapshot ACK confirmed.`, reported by the operator |
| Persistence on Ubuntu | 1 record in `authenticated_snapshots`, according to the reported query |
| Legacy table in that test | Zero records in `snapshots`, as reported; this is not a system requirement |
| Offline suite for the Phase 2B implementation | Previously recorded run of 213 tests: 212 passed and 1 skipped |

**Publication scope:** Phase 2B laboratory results refer to a local implementation that is not included in the published source code.

The 213-test result belongs to the expanded local development environment,
including the unpublished backend and laboratory components. The earlier agent
foundation validation comprised 127 tests: 126 passed and 1 skipped, as recorded
in the [agent technical review](SENTINEL_AGENT_REVIEW.md). These counts describe
different development stages and should not be treated as equivalent test suites.

The real database was not queried, and this suite was not rerun during portfolio
integration. The skipped test is the live network scan integration test. Offline
tests use synthetic data, in-memory TLS, and mocked native APIs; they do not replace
validation of the deployed configuration or production security testing.

The ACK confirms persistence, not rule processing. The migration preserves the
legacy table without promoting its records to authenticated data. Manually
resubmitting the same snapshot is idempotent; an offline queue and automatic
retries are not yet implemented.

## 3. Security decisions and limitations

- mTLS with an individual certificate and TLS validation preserved on Windows.
- The registry binds the client, endpoint, agent, and SHA-256 certificate fingerprint.
- NGINX replaces external headers; the backend requires the authorized internal channel.
- Administrative deactivation blocks further ingestion; it is not PKI revocation.
- PKI artifacts, keys, secrets, and operational data remain outside public documentation.
- Fixtures are generated explicitly, without collecting real computer data.
- Host-only networking carries laboratory traffic; a separate NAT adapter supports dependency installation.

The local network is not inherently trusted. Before production use, credential
lifecycle management, observability, retention, operational backups, recovery,
adversarial review, and protection against component compromise remain outstanding.
These results do not demonstrate isolation against full virtual machine cloning.

## 4. Evidence gallery — future additions

Screenshots were not included in the portfolio package. These are editorial
placeholders, without recreated images or fabricated evidence:

- **Infrastructure:** Windows and Ubuntu VMs, without personal names or private configuration.
- **mTLS:** a synthetic `mtls_lab_ok` response, without certificates or operational details.
- **Delivery:** the fixture ACK confirmation, without real identifiers.
- **Persistence:** record counts, without snapshot contents or database files.

Before publishing screenshots, remove private IP addresses and hostnames, UUIDs,
fingerprints, tokens, usernames, personal paths, client data, and unnecessary
configuration details. Never publish private keys, PFX files, secrets, real
databases, or operational logs.

## 5. Phase 2C.1: baseline and integration contract

Phase 2C.1 was authorized on 2026-10-09 for documentation and separate offline
contract tests. Its [baseline and integration contract](PHASE_2C_1.md) distinguish
existing local code, historical test results, operator-reported laboratory
validation, and functionality that remains unverified or unimplemented.

The [Phase 2B baseline](PHASE_2B.md) now records the same operator-reported POST/ACK
and persistence described above; it no longer marks that report as pending.
No real endpoint, certificate store, or laboratory database was accessed for 2C.1.
The historical 213-test run is not a result of this delivery.

The canonical Python source is `src/`; the lab exporter selects it explicitly.
The older independent `lab/mtls/mtls_lab/windows_probe.py` copy was preserved
at the time (it was removed from the repository on 2026-12-08, together with
the stale `lab/mtls/berga_sentinel/` copy), while the canonical probe delegates
to the shared WinHTTP transport. This does
not establish which package is currently installed in either VM.

Queue, retry, retention, per-client quotas, and the minimized collection profile
remain proposals requiring separate operational approval. No collection/send
integration, service, scheduler, database migration, or new network behavior is
introduced by 2C.1.

### Proposed subsequent Phase 2C implementation

Objective: explicitly integrate local collectors with authenticated transport,
only on authorized endpoints and within approved scopes, with delivery resilience
and data minimization.

Suggested acceptance criteria:

- Collect real data only with explicit authorization; ingestion must never trigger a scan.
- Verify the agent/endpoint binding against the registry before accepting data.
- Reuse the implemented ACK validation and extend error handling.
- Design bounded queuing and retries, with idempotency and a transparent discard policy.
- Extend regression coverage, authorization failure cases, and recovery/restore tests.

Completing this phase does not automatically establish readiness for commercial
deployment, continuous security monitoring, or comprehensive vulnerability detection.

### Phase 2C.3 — initial explicit persistent queue (historical record)

The local checkout adds a private SQLite queue with transactional capacity
reservations before minimized collection, stable snapshot identity, exclusive OS
locks with acquisition timeout, Windows ACL verification and interrupted-operation
recovery. The opt-in collect-queue command can perform one explicitly authorized
send after persistence; it preserves collect-send, exports and the existing mTLS
transport. There is no retry, scheduler, service or commercial authorization.

The [2C.3 contract](PHASE_2C_3.md) separates synthetic offline test evidence from
operational validation and documents the absence of encryption at rest. Its test
results are recorded separately from the historical 247-test 2C.2 release.
The exporter allowlist gains only the three queue modules; the earlier ZIP,
manifest, checksums and report remain untouched. No new release or Ubuntu changes
are performed by this development phase.

## 6. Presenting the project in interviews

> I develop Berga Sentinel, a Python prototype for inventory and endpoint security
> diagnostics. I designed local components and a Windows–Ubuntu architecture using
> FastAPI, SQLite, NGINX, and mTLS. In the laboratory, I recorded authenticated
> delivery of a synthetic fixture, its ACK, and its persistence. The proposed next
> phase integrates authorized collection and delivery resilience while preserving
> security boundaries.

This presentation summarizes the operator's report and should be supported by
available sanitized evidence, without extending claims beyond the test scope.

[Back to README](../README.md)

**Berga CyberSec | Berga Sentinel**


## Phase 2C.3 — technical homologation accepted, 2026-10-12

The responsible operator accepted technical homologation for the sealed 2C.3
candidate and the tested Windows 11/Python 3.14.7 → Ubuntu 24.04.5/Python 3.12.3
matrix. This supersedes earlier operational-pending statements for that scope.
The 51 sealed gates passed on each selected platform; overlapping runs are not
distinct test counts. Real mTLS, authenticated ACK, reconnection, worker restart,
bounded retry/exhaustion, shared cooldown and idempotency passed with empty fixtures.
Backup/restore and old-reader rejection preserved the queues. ACK loss was the
reviewed client-side discard after validation. Physical reboot/power loss,
server-side post-commit TCP injection, other runtimes and commercial operation
remain outside the approval. The historical 2C.2 export inconsistency remains recorded.

See [the closure record](PHASE_2C_3_CLOSEOUT.md) and its sanitized evidence indexes.
The candidate came from uncommitted working-tree sources; its base commit alone
must not be identified as the homologated implementation. Exact artifact hashes
and the source inventory establish the tested identity without rewriting the ZIP.
