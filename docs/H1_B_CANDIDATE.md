# Berga Sentinel — candidata de laboratório 0.2.0rc1

Plataforma Berga CyberSec para inventário de endpoints e análise central de
postura Windows. Esta candidata reúne agente, ingestão autenticada, projeções,
motor Core, worker, gateway OIDC e dashboard. **Pronta para revisão técnica;
homologação operacional e comercial ainda pendentes.**

## Fluxo e garantias

Agente Windows → HTTPS/mTLS por proxy autorizado → ingestão em UDS → SQLite →
worker → inventário/análises versionadas → API dashboard.v1 em UDS →
gateway HTTPS/OIDC → navegador.

Identidade do agente, cliente e endpoint são vinculadas explicitamente ao
certificado. Operadores usam OIDC e permissões próprias por cliente. Falhas,
dados ausentes, antigos ou parciais não significam segurança. CPU/RAM são
descritivos; análises centrais suportam Defender, UAC e firewall, com regras Core.

O agente possui fila persistente, validação de ACK, deduplicação, retry limitado
e runner periódico em foreground. Atualizações preservam identidade, configuração
e fila. Retry v2 trata somente conflitos Win32 32/33 confirmados na abertura;
a causa original C0.4 permanece NÃO COMPROVADA.

## Distribuições

A área de entrega contém EXE Windows com Python embutido, pacote Ubuntu com
wheel e dependências offline hash-locked, manifests, SHA256SUMS e instruções.
Nenhum Node/Vite/npm é necessário no ambiente instalado: assets compilados estão
na wheel. Artefatos são candidatos privados, sem assinatura ou publicação.

- Windows amd64: instalador .NET Framework e runtime Python 3.12 embutido.
- Ubuntu amd64: Python 3.12 e módulo venv já existentes; instalação offline
  automática em ambiente privado, sem apt ou pacotes globais.
- Windows Python 3.12/3.14 e Ubuntu 3.12 são ambientes de laboratório utilizados.
  A compatibilidade Windows 3.10/3.11/3.13 e CI remoto continua pendente.

Veja [instalação, atualização, desinstalação e recuperação](INSTALLATION_OPERATIONS.md).
O serviço Windows exige certificado não exportável no CurrentUser da conta que
executa o serviço; não há migração de chaves automática. Serviços não são
instalados/iniciados pelo build nem pelos ensaios locais.

## Dashboard

Navegação superior comum, visão geral por escopo, dispositivos pesquisáveis e
paginados, priorização de achados e timeline de análises. Totais do cliente e da
página são distintos. Filtros são locais à página; timeline não inventa tendências.
Sessão, seleção de cliente e polling são autenticados; foco e interação são
preservados. Disponibilidade online não é inferida sem heartbeat.

## Desenvolvimento e validação offline

Usar clone e venv isolados, com perfil requirements/windows-py312.lock.txt,
windows-py314.lock.txt ou linux-py312.lock.txt. Instalar por --require-hashes;
para offline, --no-index --find-links aponta aos artefatos aprovados existentes.
Os locks e proveniência foram preparados nas C0 anteriores; não baixar
substitutos sem rever hashes e compatibilidade.

    python -B tests/run_offline.py
    node frontend/build.mjs
    node --test frontend/core.test.mjs
    python -B ci/build-wheel.py --out .test-tmp/wheels
    python -B ci/test-installed-wheel.py --wheel-dir .test-tmp/wheels --out .test-tmp/installed-new

No Linux autorizado, tests/gateway_uds_lab.py usa HTTPS/UDS reais, SQLite e IdP
sintéticos. Não equivale a homologação de IdP externo ou coleta de endpoint real.
O scanner/Core de desktop permanece disponível apenas para redes explicitamente
autorizadas; nenhuma instalação deve ativar scans automaticamente.

## Limites e continuidade

Histórico de versões não é reescrito. Os seis inputs que determinam IDs são
preservados em bytes; qualquer transição futura exige teste de coexistência.
Ver [política de identificadores](HISTORICAL_IDENTIFIERS.md),
[progresso persistente](FINALIZATION_PROGRESS.md) e
[checklist de piloto](PILOT_READINESS.md).

Pendentes: endpoint Windows explicitamente autorizado para coleta real, SCM e
systemd operacionais, IdP externo, certificados/NGINX autorizados, dispositivos
móveis físicos, assinatura, direitos de redistribuição e CI remoto.
A versão de distribuição 0.2.0rc1 é distinta do contrato wire agent_version 0.1.0,
preservado para compatibilidade com snapshots históricos.

Documentos Phase 2C e DEVELOPMENT_JOURNEY são registros históricos, não uma
declaração de que as capacidades atuais já foram homologadas comercialmente.
