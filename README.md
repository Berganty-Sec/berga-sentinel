> **Current release candidate: 0.2.0rc1 (December 2026).** The network auditor,
> the Windows endpoint agent, the Ubuntu server and the web dashboard are
> integrated on `main` and covered by CI on Windows and Ubuntu. The product is
> ready for **supervised pilots in which the client hosts the server**, not yet
> for broad sale: see [what is still pending](#what-is-still-pending-before-sale).
> Changes are listed in the [changelog](CHANGELOG.md).

# Berga Sentinel

Berga Sentinel is a **read-only security audit and inventory platform** for
small and medium networks, developed by Berga CyberSec. It has three parts:

- **Network auditor** (Windows desktop app): discovers devices on an authorized
  IPv4 range, checks exposed services, applies contextual risk rules and writes
  technical, operational and client-friendly reports. It can send each finished
  scan to the server.
- **Endpoint agent** (Windows service): periodically collects read-only
  inventory and security posture of the computer it runs on (Windows version,
  hardware, disks, network adapters, firewall, Defender, updates, UAC) and sends
  it to the server over mutual TLS, with an encrypted local queue that survives
  outages and power loss.
- **Server and dashboard** (Ubuntu): NGINX with mTLS in front of a FastAPI
  backend on Unix sockets, a worker that analyses snapshots, an OIDC gateway
  (Keycloak in the reference setup, with second factor) and a web dashboard.

> Use the tool only on networks and systems for which you have explicit
> authorization. Sentinel does not exploit vulnerabilities, try logins or change
> the systems it audits.

```mermaid
flowchart LR
    A["Windows agent<br/>(service, DPAPI queue)"] -->|"HTTPS + mTLS<br/>/v1/snapshots"| N["NGINX"]
    S["Network auditor<br/>(desktop / scheduled scan)"] -->|"HTTPS + mTLS<br/>/v1/network-scans"| N
    N -->|"verified identity<br/>over Unix socket"| B["FastAPI ingestion"]
    B --> D[("SQLite")]
    W["Worker and analyses"] --> D
    G["OIDC gateway<br/>+ dashboard"] --> D
    U["Operator browser"] -->|"HTTPS + login<br/>(Keycloak, 2FA)"| N
    N --> G
```

## Current status

| Area | Status (0.2.0rc1) |
| --- | --- |
| Network discovery, inventory, risk heuristics and reports | Implemented. Device names also come from NetBIOS and mDNS when reverse DNS has none |
| Network scan on the server | Optional upload of each finished scan; **Rede** tab with Online / No response / Offline and "last seen" per device (by MAC, last 30 days); headless `scan-and-send` for scheduled scans |
| Windows endpoint agent | Read-only collectors with opt-in groups (identity, hostname, CPU, RAM, disks, network adapters, security posture), periodic runner and Windows service host |
| Agent queue and delivery | Persistent queue encrypted with DPAPI, bounded retry, resend after long backend outages, purge of acknowledged entries |
| Recovery after power loss and process kill | Passed on a real Windows PC (HDD and SSD): one real power cut and repeated hard kills |
| Agent identity and certificates | Production offline CA for mTLS (`backend.production_ca`, optional NameConstraints), batch enrollment and renewal (`registry enroll-batch [--renew]`) |
| Server | Ingestion, worker, analyses, OIDC gateway and dashboard; production NGINX template; step-by-step installation guide in Portuguese; tested end to end on a real Ubuntu server with Keycloak and real agent mTLS |
| Dashboard | Endpoint profile grouped in cards (Windows, Hardware, Storage, Network), one item per disk and adapter, findings explained as "what was found / why it matters / recommendation", last contact and silent-agent warning. Login lasts while a dashboard tab is open |
| Operations | Online backup, verification and restore; 90-day retention by default (configurable); e-mail and signed-webhook alerts; `admin erase-endpoint` to delete all data of a disabled computer |
| Security | Self-assessment done in December 2026 (not an independent pentest); its findings were fixed. See the [changelog](CHANGELOG.md#segurança) |
| Packaging | Windows installer and Ubuntu offline package; signable with Sentinel's own code-signing CA, trusted only where the client's IT installs it (see [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)) |
| Legal texts | Licence (EULA), data processing agreement, privacy notice and legitimate-interest test in Portuguese, [docs/legal/](docs/legal/README.md), v1.1, reviewed against Brazilian law **without a lawyer** |

## What is still pending before sale

These items depend on decisions, accounts or hardware that the code cannot
provide:

- Fill in the bracketed fields of the legal texts in [docs/legal/](docs/legal/README.md)
  and accept their residual risks; define support model and pricing.
- A public code-signing certificate for clients whose IT does not install the
  Sentinel signing root (pilots can use the private CA).
- Homologation with a customer's own identity provider and a Windows service
  account on a customer domain.
- A supervised pilot with a customer and an independent security review
  (external pentest).

## Documentation

| Topic | Document |
| --- | --- |
| Server installation (step by step, Portuguese) | [docs/GUIA_INSTALACAO_SERVIDOR.md](docs/GUIA_INSTALACAO_SERVIDOR.md) |
| Installation, update, collection groups and operation | [docs/INSTALLATION_OPERATIONS.md](docs/INSTALLATION_OPERATIONS.md) |
| Production mTLS CA and key custody | [docs/MTLS_PRODUCTION_CA.md](docs/MTLS_PRODUCTION_CA.md) |
| Code signing with Sentinel's own CA | [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) |
| Agent architecture, contract and limits | [docs/SENTINEL_AGENT.md](docs/SENTINEL_AGENT.md), [docs/AGENT_WINDOWS_READINESS.md](docs/AGENT_WINDOWS_READINESS.md), [docs/WORKER_RUNNER.md](docs/WORKER_RUNNER.md) |
| Backend, gateway and dashboard | [docs/BACKEND_INGESTION.md](docs/BACKEND_INGESTION.md), [docs/OIDC_GATEWAY.md](docs/OIDC_GATEWAY.md), [docs/DASHBOARD_WEB.md](docs/DASHBOARD_WEB.md) |
| Pilot readiness | [docs/PILOT_READINESS.md](docs/PILOT_READINESS.md) |
| Legal texts (Portuguese) | [docs/legal/README.md](docs/legal/README.md) |
| Third-party licences | [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) |
| Project history and design decisions | [docs/DEVELOPMENT_JOURNEY.md](docs/DEVELOPMENT_JOURNEY.md) and the [history](#project-history) below |

## Network auditor

### Features

- Host discovery using ICMP, cataloged TCP ports and the local neighbor table,
  with several ARP rounds and extra pings for devices only seen in the cache
  (phones in power saving).
- Asset inventory with IP address, hostname (reverse DNS, NetBIOS or mDNS),
  observed ports and services, and MAC address/vendor when available.
- Probabilistic classification of computers, mobile devices, printers and
  network equipment; randomized MAC addresses are flagged as a probable phone
  or tablet.
- Unauthenticated protocol checks that give context about exposed services.
- Local checks for firewall, Microsoft Defender, available updates and UAC on
  the auditor's own Windows computer.
- Findings with evidence, remediation recommendations and heuristic
  prioritization based on confidence and context.
- Technical, operational and client-friendly HTML/PDF reports, CSV inventories
  and complete JSON data, plus a local history and comparison with the previous
  audit.
- Optional upload of each finished scan to the server, using the mTLS identity
  of the agent on the same computer (`[server]` in `berga-sentinel.toml`).
- Bounded concurrency, configurable timeouts and cooperative cancellation.

### Requirements and usage

Windows 10/11 and Python 3.11 or later. In PowerShell, from the project
directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
Copy-Item .\berga-sentinel.toml.example .\berga-sentinel.toml
python -m berga_sentinel
```

In the interface, enter the authorized IPv4 CIDR and confirm authorization
before starting. Each audit is limited to 256 addresses.

For scheduled scans without the interface, which also send the result to the
server when `[server]` is configured:

```powershell
python -m berga_sentinel scan-and-send --config C:\...\berga-sentinel.toml --output C:\...\scheduled-scans
```

The optional `berga-sentinel.toml` is read from the current working directory
(or `--config`) and is ignored by Git. Without it, validated built-in defaults
apply. The example file lists timeouts, host and worker limits, TCP ports, risk
thresholds, report formats/profiles, server upload and log level. Unknown keys
are rejected.

### Audit output

Each run creates a directory under `output/<audit-id>/`:

| File | Contents |
| --- | --- |
| `relatorio-tecnico.html` / `.pdf` | Detailed evidence, diagnostics and recommendations for technical review |
| `relatorio-operacional.html` / `.pdf` | Inventory, findings and recommendations for follow-up |
| `relatorio-cliente.html` / `.pdf` | Plain-language summary without raw scanner observations |
| `inventario-detalhado.csv` | Technical inventory |
| `inventario-cliente.csv` | Simplified inventory |
| `auditoria-completa.json` | Complete run data, including raw technical observations; confidential internal artifact |
| `auditoria-<id>-tecnico.log` | Technical execution log |
| `auditoria-<id>-cliente.log` | Readable audit summary |
| `comparacao-anterior.html` | New, resolved and persistent findings plus inventory changes, when a previous snapshot exists |

Audit files may contain client network addresses and system details. Store and
share them according to the confidentiality and retention terms agreed with the
client. For client presentation, share only `relatorio-cliente.*` and, if
needed, `inventario-cliente.csv`. Snapshots are kept in `output/history/` (up to
500 records).

### Architecture

The workflow is modular: **Scanner → Inventory → Evidence → Rules → Risk →
Reporting**.

- `scanner`, `neighbors` and `service_catalog`: discovery probes and the port catalog.
- `inventory`, `oui` and `fingerprints`: inventory, local OUI lookup and probabilistic classification.
- `evidence` and `service_fingerprint`: evidence normalization and contextual service checks.
- `checks`: read-only Windows checks on the local auditor computer.
- `rules`, `rule_engine` and `risk`: evidence interpretation and contextual prioritization.
- `reporting`, `client_log`, `output_layout` and `presentation`: reports and per-audit artifacts.
- `pipeline` and `ui`: workflow orchestration and desktop interface.
- `config`, `history` and `comparison`: validated settings, snapshots and audit comparisons.

Collectors produce evidence; independent rules interpret it. The application
never performs automatic remediation.

## Endpoint agent and server

The agent is installed with the Windows installer
(`BergaSentinel-Agent-<version>-x64.exe install|update|rollback|status|uninstall`)
and an approved `agent.json` (model in
[deploy/agent.json.example](deploy/agent.json.example)). Each collection group
is opt-in and explicitly authorized; a group left out shows as "not collected"
in the dashboard. Keys and passwords never go in the configuration: the agent
key is a non-exportable CNG key and only its CSR leaves the machine.

The server is installed from the Ubuntu offline package with
`packaging/install.py` (versioned releases with rollback). Follow
[docs/GUIA_INSTALACAO_SERVIDOR.md](docs/GUIA_INSTALACAO_SERVIDOR.md): packages
and users, Keycloak, server certificate signed by the offline CA, NGINX
(`deploy/nginx-sentinel.conf.template`), systemd services, first operator, agent
enrollment, backup and maintenance timers, update and rollback, erasing a
computer's data, and hardening.

Useful administration commands on the server:

| Command | Purpose |
| --- | --- |
| `python -m berga_sentinel.backend.production_ca new-root / sign-server / sign-agents` | Offline CA (run on an offline machine) |
| `registry enroll-batch [--renew]`, `registry list` | Enroll or renew the fleet; list agents and credentials |
| `admin backup / verify / restore` | Online backup and restore of the database |
| `admin maintenance`, `admin purge` | Retention and alerts |
| `admin erase-endpoint` | Delete every record of a disabled endpoint, the newest snapshot included |
| `admin list-operators / revoke-read / disable-operator` | Dashboard operators |

## Scope and limitations

- IPv4 only, with an explicit CIDR and at most 256 addresses per audit.
- Only TCP ports in the catalog are checked; no UDP scan, exploitation, brute
  force or login attempts against network services.
- Silent devices, filtered ICMP, firewalls, uncataloged ports and randomized MAC
  addresses may limit discovery; the neighbor table may hold stale entries.
- Vendor, device type and operating system are inferences, not guaranteed
  identifications. The bundled OUI database is partial and queried locally.
- The update count comes from the Windows Update Agent and does not establish
  severity, applicability or CVE presence.
- An open port shows observed exposure, not an automatic vulnerability.
- Scores and severities are Sentinel heuristics, not CVSS ratings, and do not
  replace professional validation.
- Windows configuration of other computers is only collected where the agent is
  installed; the auditor itself never asks for credentials or queries remote
  Windows settings.

## Development and tests

Run the offline suite from the repository root (no real network is used):

```powershell
python -B tests/run_offline.py
```

Dashboard front end:

```powershell
node --test frontend/core.test.mjs
node frontend/build.mjs
```

CI (`.github/workflows/quality.yml`) runs the suite on Windows (Python 3.11 to
3.14) and on Ubuntu (Python 3.12, with real Unix sockets), builds and checks the
wheel, and enforces hash-locked dependencies. To audit installed dependencies:
`python -m pip install -e ".[dev]"` then `pip-audit`.

The live integration test performs a real network scan and **must only be run
on an explicitly authorized scope**:

```powershell
$env:BERGA_SENTINEL_AUTHORIZED = "YES"
$env:BERGA_SENTINEL_LIVE_CIDR = "192.0.2.0/24"
$env:BERGA_SENTINEL_EXPECTED_HOSTS = "192.0.2.10,192.0.2.25"
python -m unittest discover -s tests -v
Remove-Item Env:BERGA_SENTINEL_AUTHORIZED
Remove-Item Env:BERGA_SENTINEL_LIVE_CIDR
Remove-Item Env:BERGA_SENTINEL_EXPECTED_HOSTS
```

Without all three variables, the live test is skipped and sends no packets. The
addresses above use the documentation-only range `192.0.2.0/24`.

## Project history

Sentinel started as a local network auditor and grew, in phases, into an agent
and server platform. The phase documents are historical records tied to earlier
candidates, not a description of the current code.

| Milestone | Scope |
| --- | --- |
| Foundation | Local auditor: inventory, evidence, rules, risk, reports; agent snapshot contract |
| Phase 1 | Offline ingestion of synthetic data, transactional persistence and idempotency |
| Phase 2A | HTTPS/mTLS probe in the lab ([MTLS_LAB](docs/MTLS_LAB.md), [VIRTUALBOX_LAB](docs/VIRTUALBOX_LAB.md)) |
| Phase 2B | Authenticated delivery, ACK and persistence ([PHASE_2B](docs/PHASE_2B.md)) |
| Phase 2C.1–2C.2 | Integration contract and explicit collect-and-send ([PHASE_2C_1](docs/PHASE_2C_1.md), [PHASE_2C_2](docs/PHASE_2C_2.md)) |
| Phase 2C.3 | Persistent queue, bounded retry and recovery; 51/51 lab gates on Windows 11 and Ubuntu 24.04.5, accepted 2026-10-12 ([closeout](docs/PHASE_2C_3_CLOSEOUT.md)) |
| H1-B / 0.2.0rc1 | Periodic runner, Windows service, worker, OIDC gateway, dashboard, installers ([H1_B_CANDIDATE](docs/H1_B_CANDIDATE.md)) |
| December 2026 | Fleet enrollment, DPAPI queue, power-loss tests, retention and alerts, code signing, production CA, legal texts, erase-endpoint, security self-assessment, network scans on the dashboard, dashboard redesign ([changelog](CHANGELOG.md)) |
