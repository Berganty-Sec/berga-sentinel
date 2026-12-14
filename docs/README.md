# Documentation index

Start with the guides. The project history section keeps the phase contracts,
audits and checkpoints exactly where they were written, because the evidence
manifests and export scripts reference them by path and hash.

## Guides — install and operate

| Document | Topic |
| --- | --- |
| [GUIA_INSTALACAO_SERVIDOR](GUIA_INSTALACAO_SERVIDOR.md) | Guia de instalação do servidor Berga Sentinel |
| [GUIA_INSTALACAO_AGENTE](GUIA_INSTALACAO_AGENTE.md) | Guia de instalação do agente Windows (.msi) |
| [INSTALLATION_OPERATIONS](INSTALLATION_OPERATIONS.md) | Instalação, atualização e operação — laboratório autorizado |
| [MTLS_PRODUCTION_CA](MTLS_PRODUCTION_CA.md) | CA de produção do mTLS dos agentes |
| [CODE_SIGNING](CODE_SIGNING.md) | Assinatura de código com CA própria do Sentinel |
| [PILOT_READINESS](PILOT_READINESS.md) | Prontidão para piloto e demonstração |

## Architecture and components

| Document | Topic |
| --- | --- |
| [SENTINEL_AGENT](SENTINEL_AGENT.md) | Berga Sentinel Agent — MVP local |
| [AGENT_WINDOWS_READINESS](AGENT_WINDOWS_READINESS.md) | Sentinel Agent — prontidão para múltiplos endpoints Windows |
| [WORKER_RUNNER](WORKER_RUNNER.md) | Worker foreground — runner.v1 |
| [BACKEND_INGESTION](BACKEND_INGESTION.md) | Backend central — Fase 1 offline |
| [OIDC_GATEWAY](OIDC_GATEWAY.md) | Gateway de operadores — gateway.v1 |
| [DASHBOARD_WEB](DASHBOARD_WEB.md) | Dashboard web — laboratório e execução |

## Labs and runbooks

| Document | Topic |
| --- | --- |
| [VIRTUALBOX_LAB](VIRTUALBOX_LAB.md) | Berga Sentinel — laboratório VirtualBox em um host Windows |
| [MTLS_LAB](MTLS_LAB.md) | Fase 2A — laboratório HTTPS/mTLS Ubuntu + Windows |
| [WINDOWS_UBUNTU_REAL_RUNBOOK](WINDOWS_UBUNTU_REAL_RUNBOOK.md) | Ensaio Windows → Ubuntu: uma coleta, um POST, um registro |

## Legal and licences

| Document | Topic |
| --- | --- |
| [legal/](legal/README.md) | Documentos legais do Berga Sentinel |
| [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md) | Componentes de terceiros |

## Project history

Internal records of how the project was built and validated. Useful to audit a
decision; not needed to install or use Sentinel. Narrative overview:
[DEVELOPMENT_JOURNEY](DEVELOPMENT_JOURNEY.md).

| Document | Record |
| --- | --- |
| [PHASE_2B](PHASE_2B.md) | Fase 2B — ingestão autenticada Windows → Ubuntu |
| [PHASE_2C_1](PHASE_2C_1.md) | Fase 2C.1 — baseline e contrato de integração |
| [PHASE_2C_2](PHASE_2C_2.md) | Fase 2C.2 — coleta e envio explícitos |
| [PHASE_2C_2_RELEASE](PHASE_2C_2_RELEASE.md) | Release local de revisão — Fase 2C.2 |
| [PHASE_2C_3](PHASE_2C_3.md) | Fase 2C.3 — fila persistente explícita do agente Windows |
| [PHASE_2C_3_RETRY](PHASE_2C_3_RETRY.md) | Fase 2C.3 — reenvio explícito de pendências |
| [PHASE_2C_3_BACKOFF](PHASE_2C_3_BACKOFF.md) | Fase 2C.3 — retry automático controlado |
| [PHASE_2C_3_PACKAGE](PHASE_2C_3_PACKAGE.md) | Pacote local de homologação 2C.3 |
| [PHASE_2C_3_HOMOLOGATION](PHASE_2C_3_HOMOLOGATION.md) | Preparação de homologação da Fase 2C.3 |
| [PHASE_2C_3_AUDIT_2026_10_12](PHASE_2C_3_AUDIT_2026_10_12.md) | Homologação 2C.3 — auditoria de 12/10/2026 |
| [PHASE_2C_3_BASELINE_PLAN](PHASE_2C_3_BASELINE_PLAN.md) | Berga Sentinel 2C.3 — plano da baseline reproduzível |
| [PHASE_2C_3_CLOSEOUT](PHASE_2C_3_CLOSEOUT.md) | Fase 2C.3 — registro de homologação e proposta de encerramento |
| [WINDOWS_UBUNTU_INTEGRATION_AUDIT](WINDOWS_UBUNTU_INTEGRATION_AUDIT.md) | Integração Windows → Ubuntu — auditoria de 11/10/2026 |
| [SENTINEL_AGENT_REVIEW](SENTINEL_AGENT_REVIEW.md) | Revisão técnica do Sentinel Agent e integração local |
| [C06_BASELINE_STATUS](C06_BASELINE_STATUS.md) | C0.6 baseline candidate |
| [HISTORICAL_IDENTIFIERS](HISTORICAL_IDENTIFIERS.md) | Historical identifiers — C0.7 |
| [H1_B_CANDIDATE](H1_B_CANDIDATE.md) | Berga Sentinel — candidata de laboratório 0.2.0rc1 |
| [H1_B11_CHECKPOINT](H1_B11_CHECKPOINT.md) | H1-B candidate checkpoint |
| [H1_B12_OFFLINE_PREPARATION](H1_B12_OFFLINE_PREPARATION.md) | H1-B.1.2 offline preparation |
| [FINALIZATION_PROGRESS](FINALIZATION_PROGRESS.md) | Programa de finalização — Berga Sentinel |

Sanitized evidence for phase 2C.3 is in [evidence/phase2c3/](evidence/phase2c3/).
