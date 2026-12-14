<div align="center">

# Berga Sentinel

**Read-only security visibility for Windows fleets and small-business networks.**

Endpoint inventory, Windows security posture, network discovery and client-ready
reports in one self-hosted platform, delivered over mutual TLS and designed for
Brazil's data-protection law (LGPD).

![Version](https://img.shields.io/badge/version-0.2.0rc1-0f766e)
![Agent](https://img.shields.io/badge/agent-Windows%2010%20%7C%2011-1f6feb)
![Server](https://img.shields.io/badge/server-Ubuntu%2024.04-e95420)
![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)
![CI](https://img.shields.io/badge/CI-Windows%20%2B%20Ubuntu-2ea043)
![License](https://img.shields.io/badge/license-proprietary-555)

[Product tour](#product-tour) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Security](#security-model) · [Deployment](#deployment) · [Documentation](#documentation)

</div>

![Berga Sentinel: overview with top recommendations](docs/images/dashboard-overview.png)

## Why Sentinel

Small and mid-sized organizations rarely know, at any given moment, which of
their computers have the disk unencrypted, the antivirus off or updates weeks
behind, or which devices are plugged into their network. Sentinel answers those
questions continuously, with evidence, and without remote access, credentials or
changes on the audited systems.

- **Read-only by design.** No exploitation, login attempts, configuration
  changes or remediation. Only systems the operator is authorized to assess.
- **Evidence, not guesses.** Every finding shows what was observed, why it
  matters and what to do. Missing or stale data is shown as *not verified*,
  never as safe.
- **The client keeps the data.** The server runs on the client's own
  infrastructure; Berga CyberSec does not operate customer servers.
- **Built to keep running.** Survives power loss and server outages without
  losing what was already collected, and starts by itself with Windows and
  with the server.

## Product tour

| | |
| --- | --- |
| ![Devices: inventory with detail drawer](docs/images/dashboard-devices.png) | ![Security: findings with recommendations](docs/images/dashboard-security.png) |
| **Devices.** Fleet inventory with the issues of each computer; the detail panel shows Windows, hardware, every disk and every network adapter. | **Security.** Findings ordered by severity, each with the evidence behind it and a step-by-step recommendation. |

![Network: devices identified on the local network](docs/images/dashboard-network.png)

**Network.** Every device on the authorized network with manufacturer, probable
type and online status, including computers that hide behind a firewall,
printers and Wi-Fi access points.

![PDF security report: cover and executive summary](docs/images/report-pdf.png)

**Client report.** One click produces a PDF report in Portuguese for the
selected client: key figures, executive summary, a control-by-computer matrix,
details per computer and the devices found on the network.

## Capabilities

### Windows security posture (11 controls)

| Control | What Sentinel checks |
| --- | --- |
| Windows Firewall | Every profile enabled and the effective default inbound action |
| Microsoft Defender | Real-time protection, signature age, tamper protection, passive mode |
| Antivirus | Products registered in Windows Security Center, enabled and up to date |
| Windows Update | Last installation, pending updates, pending reboot, paused or disabled service |
| BitLocker | Encryption of the system drive |
| User Account Control | Enabled and prompt level for administrators |
| Secure Boot | Enabled on UEFI systems |
| Remote Desktop | Enabled, and whether Network Level Authentication is required |
| SMBv1 | Legacy file-sharing protocol disabled |
| Built-in accounts | Guest and built-in Administrator disabled |
| Local accounts | Number of enabled local users and administrators (counts only, no names) |

Each control feeds **findings with severity** (Critical, High, Medium, Low,
Informational) and a recommendation, which drive the dashboard priorities, the
PDF report and the alerts.

### Endpoint inventory
Windows edition, version, build and uptime; processor and memory; every disk
with usage and a low-space warning; every network adapter with type and state.
Collection groups are opt-in per deployment, so the client decides exactly what
is collected.

### Network discovery
- ICMP, cataloged TCP ports and ARP across an authorized IPv4 range, with extra
  probing for devices that sleep, such as phones in power-saving mode.
- Device names from reverse DNS, NetBIOS and mDNS; manufacturer from the full
  IEEE MAC registry; device type (computer, phone, printer, router) from passive
  listening to the announcements devices make on the network.
- **Online / No response / Offline** status and *last seen* for every device,
  across the last 30 days of scans.

### Operations
- Alerts by e-mail (TLS only) and HMAC-signed HTTPS webhook for silent agents
  and Critical or High findings.
- Online backup, integrity check and restore; automatic retention (90 days by
  default, configurable from 7 to 3650).
- Fleet enrollment and automatic certificate renewal in batch.
- Complete erasure of a decommissioned computer's data on request.
- Versioned installs with one-command update and rollback.

## Architecture

```mermaid
flowchart LR
    A["Windows agent<br/>(scheduled task, encrypted queue)"] -->|"HTTPS + mTLS"| N["NGINX"]
    S["Network auditor"] -->|"HTTPS + mTLS"| N
    U["Operator browser"] -->|"HTTPS + SSO + 2FA"| N
    N -->|"verified identity<br/>over Unix socket"| B["Ingestion API"]
    N --> G["OIDC gateway<br/>and dashboard"]
    B --> D[("SQLite")]
    W["Worker and analyses"] --> D
    G --> D
    K["Keycloak<br/>(or the client's IdP)"] -.-> G
```

| Component | Runs on | Role |
| --- | --- | --- |
| **Endpoint agent** | Windows 10/11, signed `.msi`, scheduled task as SYSTEM | Collects inventory and posture every 15 minutes and sends it to the server. Keeps an encrypted local queue while the server is unreachable and sends the backlog when it returns. |
| **Network auditor** | Windows, desktop app or scheduled task | Discovers the devices on an authorized network and sends each scan to the server. Also produces standalone HTML/PDF reports. |
| **Server and dashboard** | Ubuntu 24.04, installed with one command | Receives data over mTLS, analyses it and serves the dashboard with single sign-on and two-factor login. |

## Security model

| Layer | Protection |
| --- | --- |
| Agent identity | Mutual TLS with a per-agent certificate. The private key is a non-exportable Windows CNG key; only a CSR leaves the machine. Certificates renew automatically 30 days before expiry. |
| Certificate authority | Offline root CA on encrypted removable media, separate from the code-signing CA. |
| Transport | NGINX terminates mTLS and forwards the verified identity to the API over a protected Unix socket; the API is never exposed to the network. |
| Data validation | Strict, versioned schemas; network scans accepted only for private ranges, without banners or credentials; idempotent ingestion with acknowledgement. |
| Data at rest on endpoints | Agent queue encrypted with DPAPI and protected by Windows ACLs. |
| Operator access | OpenID Connect single sign-on with a second factor, per-client read permissions, idle and absolute session limits. |
| Software integrity | Installers and scripts signed by Sentinel's code-signing CA; hash-locked dependencies and published SHA-256 checksums. |
| Server hardening | Key-only SSH; the identity provider's admin console is not reachable from outside. |

A security self-assessment was carried out in December 2026 and its findings
were fixed. It does not replace an independent penetration test.

## Resilience

| Event | What happens |
| --- | --- |
| Power loss on a computer | The agent task starts with Windows, before anyone logs on, and catches up on missed runs. Data already collected is preserved (tested with real power cuts on HDD and SSD). |
| Power loss on the server | Every server service and timer is enabled at boot and comes back on its own. |
| Server unreachable | Agents keep collecting into the encrypted queue (up to 32 collections, about 8 hours) and send the whole backlog, one per second, as soon as the server answers. |
| Certificate about to expire | The agent creates a new key and request 30 days before expiry and keeps sending with the current certificate until the new one is installed. |

## Quality

Every change runs **8 CI jobs** on Windows and Ubuntu:

- An offline suite of more than **1,000 tests** on Python 3.11 to 3.14, plus
  Linux tests with real Unix sockets, dashboard logic tests, wheel build and
  dependency-lock verification.
- **Agent installer lab** on a clean Windows runner: builds and signs the real
  `.msi`, installs it silently, enrolls the agent, delivers over mTLS to the
  real ingestion service, renews the certificate end to end, checks start-up
  with Windows and uninstalls.
- **Server installer lab** on a clean Ubuntu 24.04 runner: runs the one-command
  installer with real Keycloak, NGINX and systemd, enrolls an agent, logs in
  with password change and TOTP, simulates a reboot and checks that everything
  comes back.

The full stack also runs in a real lab (Ubuntu server VM with the production CA
and a Windows 11 endpoint).

## Hardware requirements

| Role | Minimum | Recommended |
| --- | --- | --- |
| **Server** (dedicated machine or VM) | Ubuntu Server 24.04 LTS amd64, 2 vCPU, 4 GB RAM, 20 GB disk | 4 vCPU, 8 GB RAM, 40 to 60 GB SSD (estimated to serve around 50 computers) |
| **Agent** | Windows 10, 11 or Windows Server, 64-bit (x64) | Any machine that already runs well |
| **Network scan** | One agent per network with `VARREDURA=1` | A computer that stays on all day |

- The server should stay on around the clock, with a fixed IP, internal DNS
  names and, ideally, a UPS. Keycloak (login) is the largest memory user; the
  lab VM uses a little over 3 GB of RAM in total.
- Disk grows with the number of computers and the retention period (90 days by
  default) plus local backups; leave room above the minimum.
- Each agent collection takes about 20 seconds every 15 minutes and barely
  registers in CPU use. The agent ships its own isolated Python, so nothing else
  needs to be installed on the endpoints.
- The 50-computer figure is an estimate from the lab, not a load test.

## Deployment

| Step | Guide |
| --- | --- |
| 1. Create the offline CA | [MTLS_PRODUCTION_CA](docs/MTLS_PRODUCTION_CA.md) |
| 2. Install the server | [GUIA_INSTALACAO_SERVIDOR](docs/GUIA_INSTALACAO_SERVIDOR.md) |
| 3. Deploy the agents (command line, Intune or GPO) | [GUIA_INSTALACAO_AGENTE](docs/GUIA_INSTALACAO_AGENTE.md) |
| 4. Trust the code-signing root on client machines | [CODE_SIGNING](docs/CODE_SIGNING.md) |
| 5. Schedule network scans | [INSTALLATION_OPERATIONS](docs/INSTALLATION_OPERATIONS.md) |

**Server** (Ubuntu Server 24.04). The installer asks only for the domain and the
administrator's e-mail, stops once to have the server certificate signed by the
offline CA, and prints the ready-made agent command at the end:

```bash
sha256sum -c SHA256SUMS.txt
tar -xzf BergaSentinel-Ubuntu-*-amd64.tar.gz
sudo bash berga-sentinel/deploy/instalar-servidor.sh
sudo bash berga-sentinel/deploy/instalar-servidor.sh --certificado server.pem --ca ca.pem
```

**Agent** (administrator prompt, or the same properties in Intune/GPO):

```powershell
msiexec /i BergaSentinel-Agent-0.2.0rc1-x64.msi /qn SERVIDOR=agentes.empresa.local `
  CLIENTE=<client-uuid> CA_SHA256=<ca-sha256> PASTA=\\files\sentinel `
  RESPONSAVEL="Authorizing person" VALIDADE=2027-12-31
```

<details>
<summary>Server administration commands</summary>

| Command | Purpose |
| --- | --- |
| `python -m berga_sentinel.backend.production_ca new-root \| sign-server \| sign-agents` | Offline CA operations |
| `registry register-signed`, `registry enroll-batch [--renew]`, `registry list` | Enroll or renew the fleet; list agents |
| `admin backup \| verify \| restore` | Database backup and restore |
| `admin maintenance`, `admin purge` | Retention and alerts |
| `admin erase-endpoint` | Delete every record of a decommissioned computer |
| `admin list-operators \| grant-read \| revoke-read \| disable-operator` | Dashboard operators |

</details>

## Privacy and legal

Sentinel is designed around the LGPD: the client is the data controller,
collection is limited to what is configured and authorized (with the name of
the person responsible and an expiry date in every submission), data stays on
the client's server, retention is automatic and a computer's data can be fully
erased. Documents in Portuguese ready to adapt are in
[docs/legal/](docs/legal/README.md): licence agreement (EULA), data processing
agreement, employee privacy notice and legitimate-interest assessment.

## Scope and limitations

- Network discovery covers IPv4 ranges of up to 256 addresses and cataloged TCP
  ports; there is no UDP scanning, exploitation or credential testing.
- Device type, manufacturer and operating system of network devices are
  inferences, shown with their level of confidence.
- Windows configuration is collected only where the agent is installed.
- Severities are Sentinel heuristics, not CVSS scores, and do not replace
  professional validation.

## Release status

Version **0.2.0rc1** is ready for **supervised pilots** with client-hosted
servers. Before general availability: a publicly trusted code-signing
certificate, integration with each customer's own identity provider, an
independent penetration test and legal review of the templates for each
customer. Changes are listed in the [changelog](CHANGELOG.md).

## Documentation

| Topic | Document |
| --- | --- |
| Server and agent installation (Portuguese) | [GUIA_INSTALACAO_SERVIDOR](docs/GUIA_INSTALACAO_SERVIDOR.md), [GUIA_INSTALACAO_AGENTE](docs/GUIA_INSTALACAO_AGENTE.md) |
| Installation, collection groups and operation | [INSTALLATION_OPERATIONS](docs/INSTALLATION_OPERATIONS.md) |
| Production CA and key custody | [MTLS_PRODUCTION_CA](docs/MTLS_PRODUCTION_CA.md) |
| Code signing | [CODE_SIGNING](docs/CODE_SIGNING.md) |
| Agent | [SENTINEL_AGENT](docs/SENTINEL_AGENT.md), [AGENT_WINDOWS_READINESS](docs/AGENT_WINDOWS_READINESS.md), [WORKER_RUNNER](docs/WORKER_RUNNER.md) |
| Backend, gateway and dashboard | [BACKEND_INGESTION](docs/BACKEND_INGESTION.md), [OIDC_GATEWAY](docs/OIDC_GATEWAY.md), [DASHBOARD_WEB](docs/DASHBOARD_WEB.md) |
| Pilot readiness | [PILOT_READINESS](docs/PILOT_READINESS.md) |
| Third-party licences | [THIRD_PARTY_NOTICES](docs/THIRD_PARTY_NOTICES.md) |
| Design decisions and project history | [DEVELOPMENT_JOURNEY](docs/DEVELOPMENT_JOURNEY.md) |
| Full index, including phase contracts, audits and checkpoints | [docs/README](docs/README.md) |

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

<div align="center">

© 2026 Berga CyberSec · Proprietary software — see [LICENSE](LICENSE) and the terms in
[docs/legal/LICENCA_DE_USO.md](docs/legal/LICENCA_DE_USO.md).

</div>
