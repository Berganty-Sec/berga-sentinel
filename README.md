> **Current release candidate: 0.2.0rc1 (December 2026).** Agent, backend and
> dashboard are integrated on `main` and covered by CI on Windows and Ubuntu.
> It is not yet approved for commercial deployment: a supervised pilot still
> needs the items in [what is still pending](#what-is-still-pending-before-sale).
> Changes are listed in the [changelog](CHANGELOG.md). Operation and
> installation are in [docs/INSTALLATION_OPERATIONS.md](docs/INSTALLATION_OPERATIONS.md).
> The Phase 2C.3 sections further down are historical milestone records.

---

# Berga Sentinel

Berga Sentinel is a Python desktop tool for **authorized network inventory and security assessment**, developed by Berga CyberSec. It discovers observable assets, collects service and local Windows configuration evidence, applies contextual risk rules, and creates reports for technical review and client presentation.

> Use the tool only on networks and systems for which you have explicit authorization. The current version is read-only: it does not exploit vulnerabilities or apply changes.

## Technical portfolio and project evolution

The project also forms part of **Berga CyberSec's** technical portfolio: an evolution
from local inventory and endpoint security diagnostics to authenticated communication
between Windows and Ubuntu. The current state is a **laboratory prototype**, not
ready for client deployment or continuous security monitoring in production.

**Phase 2C.3 technical homologation was accepted on October 12, 2026** for the sealed laboratory candidate and tested Windows 11 / Ubuntu 24.04.5 matrix. The evidence covers authenticated HTTPS/mTLS delivery, persistent local queuing, bounded retries, reconnect, worker restart, cooldown, exhausted-attempt behavior, ACK handling, and backend idempotency. These were controlled tests using synthetic fixtures, **not a production deployment or proof of continuous monitoring of customer endpoints**.

```mermaid
flowchart LR
    W["Windows: laboratory client"] -->|"HTTPS with mTLS"| N["NGINX"]
    N -->|"Verified identity over a protected Unix socket"| B["FastAPI"]
    B -->|"Validation and commit"| S[("SQLite")]
    B -->|"ACK"| N
    N -->|"HTTPS response"| W
```

| Milestone | Scope and evidence |
| --- | --- |
| Foundation and local agent | Inventory, evidence, rules, risk assessment, reporting, and snapshot contract implemented |
| Phase 1 | Offline ingestion of synthetic data, transactional persistence, and idempotency |
| Phase 2A | HTTPS/mTLS probe validated in the laboratory, as reported by the operator |
| Phase 2B | Authenticated fixture delivery, ACK, and persistence reported by the operator; recorded result of 212 offline tests passed and 1 skipped |
| Phase 2C.1 | Baseline reconciliation and integration contract; separate offline contract tests, with no operational collection/send integration |
| Phase 2C.2 | Local explicit minimized collection/send implementation; offline fixtures/mocks, with server integration and real deployment validation still pending |
| Phase 2C.3 | Explicit persistent Windows queue, bounded retry/backoff and recovery; 51/51 sealed gates passed on Ubuntu and Windows in the tested matrix; technical homologation accepted October 12, 2026 |

ACK validation, an opt-in persistent local queue, and a separately authorized foreground retry worker are implemented. **There is no installed background scheduler or continuous monitoring service.** Laboratory certificates must not be reused in production. The historical Phase 2C.1 and 2C.2 documents describe their respective earlier milestones, not the complete current implementation.

See the [Phase 2C.1 baseline, contract, proposed limits, and acceptance criteria](docs/PHASE_2C_1.md).

The [Phase 2C.2 explicit collection and delivery](docs/PHASE_2C_2.md) adds
`python -m berga_sentinel.agent collect-send` with separate operator declarations
for collection and transmission, existing identity, explicitly selected basic
groups, one POST, and the existing authenticated ACK validation. Local declarations
are not proof of customer consent. The 2C.2 command itself does not introduce queuing or retry; those capabilities are
provided separately by Phase 2C.3. Production operational certification is not claimed. Existing local export and the Phase 2A probe remain available.

See the [development journey, design decisions, and evidence limitations](docs/DEVELOPMENT_JOURNEY.md).
The existing operational instructions remain in the sections below.

## Current status at a glance

| Area | Status (0.2.0rc1) |
| --- | --- |
| Authorized network discovery, inventory, risk heuristics, and reports | Implemented locally |
| Read-only Windows endpoint collector and versioned snapshots | Implemented |
| Periodic agent runner and Windows service host | Implemented; service registration on a real SCM account still needs operational sign-off |
| Persistent agent queue, bounded retry, purge of acknowledged entries | Implemented; queue entries encrypted with DPAPI on Windows |
| Recovery after power loss and process kill | Passed on a real Windows PC (HDD and SSD): one real power cut and repeated hard kills; a longer power-cut run is planned |
| Resend after a long backend outage | Implemented and tested end to end on real Windows |
| Fleet enrollment and certificate renewal | Batch enrollment and renewal with an offline CA (`registry enroll-batch [--renew]`) |
| Backend ingestion, worker, analyses, OIDC gateway and dashboard | Implemented; tested with a synthetic IdP, not yet with a customer IdP |
| Backend backup, verification and restore | `admin backup`, `admin verify`, `admin restore` |
| Data retention and alerts | 90-day purge by default, configurable; e-mail and webhook alerts for silent endpoints and high findings (`admin maintenance`) |
| Windows installer and Ubuntu offline package | Built and tested in the lab; can be signed with the Sentinel's own signing CA, trusted only where the client's IT installs it (no public code-signing certificate yet, see `docs/CODE_SIGNING.md`) |
| Commercial terms, licence, signing, external IdP, pilot | Licence, data processing agreement, privacy notice and legitimate-interest test in `docs/legal/` (v1.0, reviewed against Brazilian law without a lawyer); the rest **pending owner decisions** (see below) |

## What is still pending before sale

These items depend on decisions, accounts or hardware that the code cannot
provide:

- Fill in the bracketed fields of the legal texts in [docs/legal/](docs/legal/README.md)
  (Portuguese, v1.0, reviewed without a lawyer: see its residual risks); support
  model and pricing.
- A public code-signing certificate for the Windows installer, for clients whose IT does not install the Sentinel signing root (pilots can use the private CA in `docs/CODE_SIGNING.md`).
- A production offline CA and its key custody procedure.
- Homologation with a real customer identity provider and a real Ubuntu server
  (TLS certificate, NGINX, systemd) and Windows service account.
- A supervised pilot with a customer and an independent security review.

Third-party licences shipped with the packages are listed in
[docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

## Features

- Host discovery using ICMP, cataloged TCP ports, and the local neighbor table.
- Asset inventory with IP address, available hostname, observed ports and services, and MAC address/vendor when available.
- Probabilistic classification of computers, mobile devices, printers, and network equipment.
- Unauthenticated protocol checks that provide context about exposed services.
- Local checks for firewall, Microsoft Defender, available updates, and UAC on the auditor's Windows computer.
- Findings with evidence, remediation recommendations, and heuristic prioritization based on confidence and context.
- Technical, operational, and client-friendly HTML/PDF reports, plus CSV inventories and complete JSON data.
- Technical logs and a readable audit summary.
- Optional upload of each completed scan to the Sentinel server over the local agent's mTLS identity, shown in the dashboard's "Rede" tab (`[server]` in `berga-sentinel.toml`; see `docs/INSTALLATION_OPERATIONS.md`).
- Bounded host/TCP/ICMP/DNS/ARP/fingerprint concurrency, configurable timeouts, and cooperative cancellation.
- Collection timestamps and per-field provenance in the inventory, plus a local audit history and comparison report.

## Requirements

- Windows 10/11 for the desktop interface and Windows posture checks.
- Python 3.11 or later.
- `reportlab` is installed as a package dependency for PDF export.

## Installation and usage

In PowerShell, from the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
Copy-Item .\berga-sentinel.toml.example .\berga-sentinel.toml
python -m berga_sentinel
```

In the interface, enter the authorized IPv4 CIDR and confirm authorization before starting. Each audit is currently limited to 256 addresses.

The optional `berga-sentinel.toml` is read from the current working directory and is ignored by Git. Without it, validated built-in defaults apply. The example file lists timeouts, host and worker limits, TCP ports, risk thresholds, report formats/profiles, and log level. Unknown configuration keys are rejected.

## Audit output

Each run creates a dedicated directory under `output/<audit-id>/`. All files for that run are kept together:

| File | Contents |
| --- | --- |
| `relatorio-tecnico.html` / `.pdf` | Detailed evidence, diagnostics, and recommendations for technical review |
| `relatorio-operacional.html` / `.pdf` | Inventory, findings, and recommendations for follow-up |
| `relatorio-cliente.html` / `.pdf` | Plain-language summary without raw scanner observations |
| `inventario-detalhado.csv` | Technical inventory |
| `inventario-cliente.csv` | Simplified inventory |
| `auditoria-completa.json` | Complete run data, including raw technical observations; confidential internal artifact |
| `auditoria-<id>-tecnico.log` | Technical execution log |
| `auditoria-<id>-cliente.log` | Readable audit summary |
| `comparacao-anterior.html` | New, resolved, and persistent findings plus inventory changes, when a previous snapshot exists |

Audit files may contain client network addresses and system details. Store and share them according to the confidentiality and retention terms agreed with the client. For client presentation, share only `relatorio-cliente.html` or `relatorio-cliente.pdf` and, if needed, `inventario-cliente.csv`. The complete JSON and technical logs are internal audit artifacts.

Audit snapshots are kept together in `output/history/` (up to 500 records). The technical inventory export includes collection time and per-field provenance. Client reports omit raw scanner notes and technical evidence details.

## Architecture

The workflow is modular: **Scanner → Inventory → Evidence → Rules → Risk → Reporting**.

- `scanner`, `neighbors`, and `service_catalog`: discovery probes and the port catalog.
- `inventory`, `oui`, and `fingerprints`: inventory, local OUI lookup, and probabilistic asset classification.
- `evidence` and `service_fingerprint`: evidence normalization and contextual service checks.
- `checks`: read-only Windows checks on the local auditor computer.
- `rules` and `risk`: evidence interpretation and contextual prioritization.
- `reporting`, `client_log`, and `output_layout`: reports and per-audit artifacts.
- `pipeline` and `ui`: workflow orchestration and desktop interface.
- `config`: validated centralized settings; `rule_engine` and `rules`: independent evidence rule registry; `presentation`: shared client-safe wording; `history` and `comparison`: snapshots and audit comparisons.

Collectors should produce evidence; independent rules interpret that evidence. The application should not perform automatic remediation.

## Local Sentinel Agent MVP

An independent read-only Windows collector is available with a versioned snapshot
contract and an outbound transport interface. It exports local JSON; an explicit
validated Core adapter supports operator-approved endpoint associations.
This paragraph describes the original agent foundation. Later local phases add
authenticated transport, idempotency and bounded retries; see the Phase 2C.3
acceptance record below for the validated candidate and scope.

```powershell
python -m berga_sentinel.agent --authorized --identity-file .\sentinel-agent-id.txt --output .\agent-snapshot.json
```

Use a protected existing directory and a new output filename. The random identity
file is reused between runs. Collection failures are recorded per field and do
not become security findings. This command does not start the scanner or desktop UI.
See [Agent architecture, contract, coverage and limitations](docs/SENTINEL_AGENT.md).

Run `python -m berga_sentinel.agent doctor` for read-only local diagnostics with
collector status/timings and sanitized errors, without displaying inventory values
or creating a persistent identity/full inventory snapshot. See the [technical review and local validation](docs/SENTINEL_AGENT_REVIEW.md).

For manual validation on another authorized endpoint, use
`python -m berga_sentinel.agent doctor --output .\sentinel-diagnostics.json`.
This exclusively exports a sanitized diagnostic, without inventory values or a
persistent identity. See the [Windows compatibility matrix and deployment readiness](docs/AGENT_WINDOWS_READINESS.md).

## Offline central backend foundation

Phase 2B adds explicit authenticated ingestion behind the trusted NGINX Unix-socket
boundary and CNG/WinHTTP delivery. See [controlled deployment and rollback](docs/PHASE_2B.md).
No service, collection, certificate change or network test starts automatically.

The optional FastAPI/SQLite backend is separate from the desktop and Agent.
It validates snapshots with the existing contract, persists them transactionally,
and detects duplicates and conflicting content. Tests use fictitious snapshots
and in-process ASGI requests; no server starts and no scan is triggered.

Install `.[backend-test]` to run `python -m unittest discover -s tests -p "test_backend*.py" -v`.
The **standalone offline ingestion foundation** described here has no TLS boundary by itself and must not be exposed directly. The separate laboratory deployment uses NGINX with mTLS, a protected Unix-domain socket, authenticated identity binding and an ACK contract. These boundaries must not be conflated. See [backend architecture and limitations](docs/BACKEND_INGESTION.md) and [Phase 2C.3 closeout](docs/PHASE_2C_3_CLOSEOUT.md).

## Windows checks

For the separate Ubuntu NGINX + Windows CNG/WinHTTP proof of concept, see
[VirtualBox host-only setup on a Windows PC](docs/VIRTUALBOX_LAB.md) and
[Phase 2A mTLS lab setup and acceptance tests](docs/MTLS_LAB.md). It exposes only
an isolated fictitious probe when started manually; it never starts snapshot
ingestion or scans. Generated certificate/key artifacts must remain outside Git.

Firewall, Microsoft Defender, Windows Update, and UAC are checked only on the Windows computer running Sentinel. The current version does not request credentials or query remote Windows configuration. Use an authorized endpoint-management or local collection process for client computers, and validate imported results with the responsible technical contact. An available update is not automatically a vulnerability, and third-party antivirus software may explain a reported Defender state.

## Scope and limitations

- IPv4 only, with an explicit CIDR and a maximum of 256 addresses per audit.
- Only TCP ports in the current catalog are checked; there is no UDP scan, exploitation, brute force, or login attempt against network services.
- Silent devices, filtered ICMP, firewalls, uncataloged ports, and randomized MAC addresses may limit discovery. The local neighbor table may also contain stale entries.
- Vendor, device type, and operating system are inferences, not guaranteed identifications. The bundled OUI database is partial and queried locally.
- The update count comes from the Windows Update Agent and does not establish severity, age, applicability, or CVE presence.
- An open port demonstrates observed exposure, not an automatic vulnerability. For example, TCP/445 produces an SMBv1 finding only when protocol negotiation confirms support for the legacy protocol.
- Scores and severities are Berga Sentinel heuristics; they are not CVSS ratings and do not replace professional validation.
- Windows configuration checks do not cover remote computers in this version.

## Development and live integration test

Run the offline unit and mocked integration suite from the repository root:

```powershell
python -m unittest discover -s tests -v
```

These tests do not require or access a real network. To audit the installed dependency tree, install the development tools and run `pip-audit`:

```powershell
python -m pip install -e ".[dev]"
pip-audit
```

The integration test performs a real network scan and **must only be run on an explicitly authorized scope**. Set the authorized CIDR and a list of IP addresses that you have confirmed are active. The test checks coverage of the range and probe catalog, compares known active targets with the inventory, and generates reports from the collected data. No target is hard-coded in the repository.

```powershell
$env:BERGA_SENTINEL_AUTHORIZED = "YES"
$env:BERGA_SENTINEL_LIVE_CIDR = "192.0.2.0/24"
$env:BERGA_SENTINEL_EXPECTED_HOSTS = "192.0.2.10,192.0.2.25"
python -m unittest discover -s tests -v
Remove-Item Env:BERGA_SENTINEL_AUTHORIZED
Remove-Item Env:BERGA_SENTINEL_LIVE_CIDR
Remove-Item Env:BERGA_SENTINEL_EXPECTED_HOSTS
```

Without all three environment variables, the live test is skipped and sends no packets. Comparing against known addresses helps identify false negatives, but devices that block all configured probes may remain invisible. The addresses above use the documentation-only range `192.0.2.0/24`; replace them with values from the explicitly authorized client scope before running the test.

## Agent persistent queue — Phase 2C.3

The opt-in `collect-queue` command reserves capacity before minimized collection
and persists snapshots in a private local SQLite queue. Optional `--send-once`
requires separate transmission authorization and confirms delivery only after
the existing authenticated ACK validation. Default `collect-send`, local exports
and the Phase 2A probe retain their behavior. Separately authorized retry-queue
adds bounded backoff and persistent attempt budgets in a foreground worker;
there is no installed scheduler or background service.

The queue verifies Windows ACLs and serializes processes with a bounded lock
timeout; it does not encrypt data at rest or automatically discard pending items.
See [the queue contract, authorization and limitations](docs/PHASE_2C_3.md).
Technical Windows–Ubuntu homologation was accepted on 2026-10-12 for the sealed
2C.3 candidate and tested matrix. The implementation was consolidated and published
in commit [`a2e545f`](https://github.com/Berganty-Sec/berga-sentinel/commit/a2e545f3d9f0175d72dda668beddaf100ca43297).
Commercial deployment remains outside that approval. See [the acceptance and closure record](docs/PHASE_2C_3_CLOSEOUT.md).
Future source exports may include this extension; the historical Phase 2C.2
review release remains unchanged.
