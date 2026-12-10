<div align="center">

# Berga Sentinel

**Read-only security visibility for Windows endpoints and small business networks.**

Inventory, security posture and network discovery in one self-hosted dashboard,
delivered over mutual TLS and built for Brazilian data-protection law (LGPD).

![Version](https://img.shields.io/badge/version-0.2.0rc1-0f766e)
![Agent](https://img.shields.io/badge/agent-Windows%2010%20%7C%2011-1f6feb)
![Server](https://img.shields.io/badge/server-Ubuntu%2024.04-e95420)
![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)
![License](https://img.shields.io/badge/license-proprietary-555)

</div>

![Berga Sentinel dashboard: device profile](docs/images/dashboard-devices.png)

## Overview

Berga Sentinel gives IT teams and service providers a continuous, evidence-based
view of the computers and devices they are responsible for, without remote
access, credentials or changes on the audited systems.

| Component | Runs on | What it does |
| --- | --- | --- |
| **Endpoint agent** | Windows 10/11, as a service | Collects inventory and security posture every cycle and sends it to the server. Survives outages and power loss with an encrypted local queue. |
| **Network auditor** | Windows (desktop app or scheduled task) | Discovers every device on an authorized network, identifies services and produces client-ready reports. Sends each scan to the server. |
| **Server and dashboard** | Ubuntu 24.04, hosted by the client | Receives data over mTLS, analyses it and presents it in a web dashboard with single sign-on and two-factor login. |

Sentinel is **read-only by design**: it never exploits vulnerabilities, tries
logins, changes settings or applies remediation. It is intended only for
networks and systems the operator is authorized to assess.

## Features

### Endpoint inventory and posture
- Windows edition, version, build and uptime; processor and memory; every disk
  with usage and a low-space warning; every network adapter with type and state.
- Security posture: Windows Firewall profiles, Microsoft Defender, pending
  updates and UAC.
- Collection groups are opt-in per deployment, so the client decides exactly
  what is collected.

### Security findings
- Rules turn collected evidence into findings with severity, explained as
  **what was found, why it matters and what to do**, with the evidence behind
  each one.
- Heuristic prioritization by confidence and context; partial or stale data is
  never presented as proof of security.

### Network discovery
- ICMP, cataloged TCP ports and ARP discovery of an authorized IPv4 range, with
  extra probing for devices that sleep (phones in power saving).
- Device names from reverse DNS, NetBIOS and mDNS; vendor from MAC address;
  probable device type (computer, phone, printer, network equipment).
- **Online / No response / Offline** status and "last seen" for every device,
  tracked across the last 30 days of scans.
- Technical, operational and client-facing reports in HTML and PDF, CSV
  inventories and a comparison with the previous audit.

### Dashboard
- Overview, Devices, Network, Security and History views per client.
- Last-contact tracking with warnings for late and silent agents.
- Session lasts while a dashboard tab is open; closing every tab requires a new
  login with second factor.

![Berga Sentinel dashboard: security findings](docs/images/dashboard-security.png)

### Operations
- Online backup, integrity verification and restore of the server database.
- Automatic retention (90 days by default, configurable from 7 to 3650).
- Alerts by e-mail (TLS only) and HMAC-signed HTTPS webhook for silent agents
  and Critical or High findings.
- Fleet enrollment and certificate renewal in batch.
- Complete erasure of a decommissioned computer's data on request.
- Versioned installs with one-command update and rollback on Windows and Ubuntu.

## Architecture

```mermaid
flowchart LR
    A["Windows agent<br/>(service, encrypted queue)"] -->|"HTTPS + mTLS"| N["NGINX"]
    S["Network auditor"] -->|"HTTPS + mTLS"| N
    U["Operator browser"] -->|"HTTPS + SSO + 2FA"| N
    N -->|"verified identity<br/>over Unix socket"| B["Ingestion API"]
    N --> G["OIDC gateway<br/>and dashboard"]
    B --> D[("SQLite")]
    W["Worker and analyses"] --> D
    G --> D
    K["Keycloak<br/>(or the client's IdP)"] -.-> G
```

The server is installed **on the client's own infrastructure**: monitoring data
stays with the client, and Berga CyberSec does not operate customer servers.

## Security model

| Layer | Protection |
| --- | --- |
| Agent identity | Mutual TLS with a per-agent certificate. The private key is a non-exportable Windows CNG key; only a CSR leaves the machine. |
| Certificate authority | Offline root CA kept on encrypted removable media, optionally restricted with NameConstraints. Separate from the code-signing CA. |
| Transport | NGINX terminates mTLS and forwards the verified identity to the API over a protected Unix socket; the API is never exposed to the network. |
| Data validation | Strict, versioned schemas; network scans accepted only for private ranges, without banners or credentials. Idempotent ingestion with acknowledgement. |
| Data at rest on endpoints | Agent queue encrypted with DPAPI and protected by Windows ACLs. |
| Operator access | OpenID Connect single sign-on with second factor, per-client read authorization, idle and absolute session limits. |
| Software integrity | Installers and scripts signed with Sentinel's own code-signing CA; hash-locked dependencies and published SHA-256 checksums. |
| Server hardening | Key-only SSH, identity-provider admin realm not reachable from outside, documented in the installation guide. |

A security self-assessment was carried out in December 2026 and its findings
were fixed. It is not a substitute for an independent penetration test.

## Validated

- Offline test suite of more than 900 tests, run in CI on Windows (Python 3.11
  to 3.14) and Ubuntu (Python 3.12, with real Unix sockets) on every change,
  plus wheel build and dependency-lock verification.
- End to end on a real Ubuntu server with Keycloak, NGINX mTLS and the
  production CA: agent delivery, dashboard login and network scans.
- On real Windows hardware (HDD and SSD): a real power cut and repeated forced
  kills with no data loss, and automatic resend after a backend outage.

## Getting started

| Step | Guide |
| --- | --- |
| 1. Create the offline CA | [docs/MTLS_PRODUCTION_CA.md](docs/MTLS_PRODUCTION_CA.md) |
| 2. Install the server with one command (Keycloak, NGINX, services, first operator) | [docs/GUIA_INSTALACAO_SERVIDOR.md](docs/GUIA_INSTALACAO_SERVIDOR.md) |
| 3. Install the agents (signed .msi, Intune/GPO) | [docs/GUIA_INSTALACAO_AGENTE.md](docs/GUIA_INSTALACAO_AGENTE.md) |
| 4. Trust the code-signing root on client machines | [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) |
| 5. Schedule network scans | [docs/INSTALLATION_OPERATIONS.md](docs/INSTALLATION_OPERATIONS.md) |

Agent installer:

```powershell
BergaSentinel-Agent-0.2.0rc1-x64.exe install --target C:\BergaSentinel --config agent.json
BergaSentinel-Agent-0.2.0rc1-x64.exe status  --target C:\BergaSentinel
BergaSentinel-Agent-0.2.0rc1-x64.exe update  --target C:\BergaSentinel
```

The configuration model is [deploy/agent.json.example](deploy/agent.json.example).
It holds no keys or passwords.

Network auditor, from source (Windows, Python 3.11+):

```powershell
python -m pip install -e .
Copy-Item .\berga-sentinel.toml.example .\berga-sentinel.toml
python -m berga_sentinel                       # desktop app
python -m berga_sentinel scan-and-send --config .\berga-sentinel.toml --output .\scans   # scheduled, headless
```

<details>
<summary>Server administration commands</summary>

| Command | Purpose |
| --- | --- |
| `python -m berga_sentinel.backend.production_ca new-root \| sign-server \| sign-agents` | Offline CA operations |
| `registry enroll-batch [--renew]`, `registry list` | Enroll or renew the fleet; list agents |
| `admin backup \| verify \| restore` | Database backup and restore |
| `admin maintenance`, `admin purge` | Retention and alerts |
| `admin erase-endpoint` | Delete every record of a decommissioned computer |
| `admin list-operators \| revoke-read \| disable-operator` | Dashboard operators |

</details>

<details>
<summary>Network audit output</summary>

Each run creates `output/<audit-id>/` with:

| File | Contents |
| --- | --- |
| `relatorio-cliente.html` / `.pdf` | Plain-language summary for the client |
| `relatorio-operacional.html` / `.pdf` | Inventory, findings and recommendations for follow-up |
| `relatorio-tecnico.html` / `.pdf` | Detailed evidence and diagnostics |
| `inventario-cliente.csv`, `inventario-detalhado.csv` | Simplified and technical inventory |
| `auditoria-completa.json` | Complete run data (confidential, internal) |
| `comparacao-anterior.html` | New, resolved and persistent findings since the previous audit |

Share only the client report and client inventory with the client; the JSON and
technical logs are internal artifacts.

</details>

## Privacy and legal

Sentinel is designed around the LGPD: the client is the data controller,
collection is limited to what is configured, data stays on the client's server,
retention is automatic and a computer's data can be fully erased.
Ready-to-adapt documents in Portuguese are in [docs/legal/](docs/legal/README.md):
licence agreement (EULA), data processing agreement, employee privacy notice and
legitimate-interest assessment.

## Scope and limitations

- Network discovery covers IPv4 ranges of up to 256 addresses and cataloged TCP
  ports; there is no UDP scan, exploitation or credential testing.
- Device type, vendor and operating system of network devices are inferences.
  Silent or firewalled devices may not be found.
- Windows configuration is collected only where the agent is installed.
- Severities are Sentinel heuristics, not CVSS scores, and do not replace
  professional validation.

## Release status

Version **0.2.0rc1** is ready for **supervised pilots** with client-hosted
servers. Before general availability: a publicly trusted code-signing
certificate, integration with a customer's own identity provider, an independent
penetration test and completion of the legal templates for each customer.
Changes are listed in the [changelog](CHANGELOG.md).

## Documentation

| Topic | Document |
| --- | --- |
| Server installation (Portuguese) | [GUIA_INSTALACAO_SERVIDOR](docs/GUIA_INSTALACAO_SERVIDOR.md) |
| Installation, collection groups and operation | [INSTALLATION_OPERATIONS](docs/INSTALLATION_OPERATIONS.md) |
| Production CA and key custody | [MTLS_PRODUCTION_CA](docs/MTLS_PRODUCTION_CA.md) |
| Code signing | [CODE_SIGNING](docs/CODE_SIGNING.md) |
| Agent | [SENTINEL_AGENT](docs/SENTINEL_AGENT.md), [AGENT_WINDOWS_READINESS](docs/AGENT_WINDOWS_READINESS.md), [WORKER_RUNNER](docs/WORKER_RUNNER.md) |
| Backend, gateway and dashboard | [BACKEND_INGESTION](docs/BACKEND_INGESTION.md), [OIDC_GATEWAY](docs/OIDC_GATEWAY.md), [DASHBOARD_WEB](docs/DASHBOARD_WEB.md) |
| Pilot readiness | [PILOT_READINESS](docs/PILOT_READINESS.md) |
| Third-party licences | [THIRD_PARTY_NOTICES](docs/THIRD_PARTY_NOTICES.md) |
| Design decisions and project history | [DEVELOPMENT_JOURNEY](docs/DEVELOPMENT_JOURNEY.md) |

## Development

```powershell
python -B tests/run_offline.py        # offline suite, no network access
node --test frontend/core.test.mjs    # dashboard logic
node frontend/build.mjs               # build the dashboard into the backend
```

The live network test runs only when `BERGA_SENTINEL_AUTHORIZED=YES`,
`BERGA_SENTINEL_LIVE_CIDR` and `BERGA_SENTINEL_EXPECTED_HOSTS` are all set, and
must only target an explicitly authorized range.

---

© 2026 Berga CyberSec. Proprietary software, licensed under the terms in
[docs/legal/LICENCA_DE_USO.md](docs/legal/LICENCA_DE_USO.md).
