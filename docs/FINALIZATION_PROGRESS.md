# Programa de finalização — Berga Sentinel
Atualizado em 2026-10-13. Branch exclusiva: codex/product-finalization.
Base confirmada: C0.7 ac68bfe; main a2e545f, preservada com 304 hashes,
5 modificações rastreadas, 185 não rastreados e 3 worktrees.
Área de evidências: finalization-20261013, irmã do clone.
Não houve publicação, integração na main ou alteração operacional.

| Fase | Estado | Próxima ação / critério |
|---|---|---|
| 0 Preparação | CONCLUÍDA | Clone isolado, baseline e progresso persistente criados |
| 1 Consolidação | CONCLUÍDA NO LAB | C0.7 consolidada; fontes históricas e main intactas; wheel instalada validada |
| 2 Agente | PARCIAL / BLOQUEADA HOMOLOGAÇÃO | Runner implementado; 30 testes offline passaram; serviço/endpoint real pendentes |
| 3 Backend/gateway | CONCLUÍDA NO LAB | 52 HTTPS/UDS + 6 lifecycle UDS reais; implantação/IdP externo pendentes |
| 4 Dashboard | CONCLUÍDA NO LAB | Build, 16 JS e 73 verificações Edge HTTPS/UDS; três dimensões e páginas técnicas |
| 5 Instalação/CI | PARCIAL | EXE/tar finais construídos e instalação/update/rollback testados; SCM/systemd/assinatura pendentes |
| 6 Homologação | LAB CONCLUÍDO / REAL BLOQUEADA | Wheel 268 por runtime, instalação limpa e navegador; nenhum endpoint real autorizado |
| 7 Comercial | PREPARADA / ACEITE PENDENTE | README, instalação/onboarding, demonstração e checklist; não é homologação comercial |

## Bloqueios externos conhecidos
- Nenhum endpoint Windows foi explicitamente indicado nesta rodada para coleta
  real. O computador do usuário não será presumido autorizado para coleta.
- IdP externo, certificados reais e implantação permanente exigem configuração
  e autorização específica; provas com IdP sintético não os homologam.
- GitHub Actions remoto não será executado via push.
- Causa original C0.4 NÃO COMPROVADA; retry v2 é mitigação estrita Win32 32/33.

## Continuidade
Próxima ação exata: revisar a candidata; nomear endpoint Windows/conta CNG e IdP externo para plano de homologação autorizado.
Registrar cada marco, commit e execução aqui; nunca inferir aprovação de testes
não executados. Evidências antigas C0.7 são referência, não homologação comercial.

## Marco de implementação
- Runner de agente usa identidade existente, reserva de intervalo persistente,
  fila/retry atuais, lock de processo e stop file; nenhum coletor foi executado.
- UDS: recuperação exige ação explícita, socket privado, recusa confirmada e
  mesmo inode, sob lock de runtime. Prova Windows é unitária; real apenas Linux.
- 0.2.0rc1 é versão de distribuição privada; wire agent_version 0.1.0 e seis
  fontes históricas permanecem iguais. Três gates históricos passaram.
- EXE inicial construído em dist-initial; instalação Windows em diretório novo
  e service host --check passaram com fixture HTTPS:443. Primeira fixture
  tinha porta 9443 rejeitada corretamente; transporte não foi enfraquecido.
- Serviço Windows depende de certificado no CurrentUser da conta executora.
  Registro/systemd ainda NÃO executados, nem direitos de redistribuição/signatura.
- Próxima ação exata: validar a nova interface pelo Edge/UDS, construir dist final,
  testar instalação Ubuntu e atualização/rollback preservando estado.

## Marco: interface integrada e regressões reais
- Edge: 73 verificações, zero page_errors, HTTPS/UDS reais na VM com IdP sintético.
- Capturas desktop 1440x1000, notebook 1100x800, mobile 390x844 e páginas técnicas.
- Duplicação do seletor de cliente corrigida após falha de navegador; repetição passou.
- Full source: Windows 763 testes, 1 falha de allowlist e 1 skip preexistente;
  Linux 763, 2 falhas (allowlist + cópia de assets durante execução), 22 skips
  preexistentes por plataforma/rede. Logs originais preservados.
- Exportador rev5 inclui novos módulos e lê rev4 sem reescrever; 22 gates corrigidos
  passaram Windows/Linux. Cópia Linux consistente passou 9 gates dashboard web.
- Wheel dist-ready: 224 backend, 30 runner, 6 instalador, 5 shutdown/recovery e
  3 históricos ainda precisam confirmar na última revisão de lifecycle. Não
  confundir validação do artefato anterior com a próxima wheel reconstruída.
- EXE dist-final: update, identidade ausente, idempotência, rollback e deactivation
  passaram; UUID/config idênticos. EXE dist-ready bloqueado WinError 4551 com
  eventos Code Integrity 3077/3033; política não alterada, sem alegar aprovação.
- Defeito operacional descoberto: ingestão exigia allowlist fictícia vazia. Probe
  agora é opcional, mTLS/proxy continuam obrigatórios; 4 regressões passaram.
- SIGTERM Uvicorn 0.54 reenviava sinal antes de unlink; residual confirmado.
  Runtime controla sinal e restaura handlers, 5 testes unitários passaram.
- Próxima ação exata: reconstruir pacote final com lifecycle corrigido, executar
  Ubuntu instalação/update/rollback e HTTPS/UDS da wheel instalada; selar evidências.

## Marco: validação de artefato instalado
- Wheel final lifecycle: 224 backend + 30 runner + 6 installer + 5 recovery/shutdown
  + 3 históricos = 268 execuções aprovadas por runtime Windows 3.12/3.14 e Ubuntu
  3.12.3; harness sem src e prova de origem dos imports.
- Ubuntu: instalação offline com 25 wheels; fluxo sintético gera duas análises;
  checksum do banco igual antes/depois de update/idempotência/rollback/reinstall.
- Runtime UDS instalado: 6 controles reais, inclusive SIGTERM e remoção do socket.
  Readiness do harness foi corrigida: existência de socket residual não significa
  listener pronto. Espera HTTP real limitada, sem mocks; falhas anteriores retidas.
- EXE lifecycle a189ad12: status e ciclo de update/rollback/missing-identity
  passaram. Um build anterior teve WinError 4551; não houve mudança da política.
  Assinatura/confiança de distribuição seguem pendentes, sem causa inferida.
- Edge contra wheel instalada: 73 controles e capturas de três dimensões passaram,
  identidade OIDC sintética; não é homologação externa.
- Próxima ação: selar evidências, confirmar instalação limpa final e preservação,
  commits de runtime/packaging/gates/docs; restaurar VM ao estado inicial desligado.

## Fechamento do escopo viável
- Branch codex/product-finalization. Commits: 93afd88, 16399a6, ca62a8b,
  8c580f1, 8efaed2, 66d42d0, dc5ab60 e commit final desta documentação.
- Distribuição aprovada apenas no laboratório: ../dist-lifecycle. EXE e tar
  foram realmente construídos; Windows e Ubuntu instalaram em alvos novos.
- EXE final a189ad12fedb8cb38cc9e0810981c2db116639ac9ee687a393fabb276a3ab4ab:
  configuração --check, update, missing identity, idempotência, rollback,
  desativação e reinstalação passaram, UUID/config preservados. Nenhuma coleta.
- Tar c0718536700c0848ab810cd10f74b342d880aa273238893a2d41ba461b4421f0:
  25 dependências offline por hashes, SQLite novo, upgrade sem DDL em banco
  existente, duas análises sintéticas e hash do banco preservado.
- Wheel a3d26c4f04ecb3d4da7732a59a964e8aeef85e6e1a55dd64a85af66e11c4ec9f:
  268 execuções por runtime Windows 3.12/3.14 e Ubuntu 3.12.3, sem src.
- Assets/code da wheel comparados byte a byte à fonte. Pip check passou nos três
  runtimes. Build frontend zero dependências externas, 16 Node tests aprovados.
- Edge instalado: 73 verificações, zero page_errors; três dimensões. Lab gateway:
  52 controles HTTPS/UDS; runtime ingestão: 6 controles, SIGTERM/socket recovery.
- Main: 304 hashes, status e três worktrees iguais à baseline. Artefatos C0.6
  9196 e C0.7 1564 intactos; seis fontes de IDs intactas. EOL -text mantido.
- Revisão automática rejeitou exportação recursiva de logs remotos por possível
  conteúdo sensível não inspecionado. Logs permanecem na VM; resultados mínimos
  sanitizados já verificados constam das evidências locais. Não houve contorno.
- Falhas e builds intermediários foram retidos, inclusive Code Integrity 4551.
  O último EXE executou sem mudar política; signing/confiança seguem pendentes.
- Parecer: PRONTO PARA REVISÃO, não pronto para piloto/produção.
- Próximo gate: designar endpoint real autorizado, conta/SCM/CNG, proxy/UDS e IdP
  externo; revisar direitos de distribuição e assinatura; CI remoto/mobile físico.
- A causa original C0.4 continua NÃO COMPROVADA. Não integrar main/push/deploy.
