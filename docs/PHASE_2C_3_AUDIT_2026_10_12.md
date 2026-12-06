# Homologação 2C.3 — auditoria de 12/10/2026

Estado: **aceite offline confirmado parcialmente; homologação operacional pendente**.
Ambiente principal permanece Windows. Não houve instalação, coleta real, POST
de inventário/fixture, alteração de serviços/certificados/firewall/banco operacional,
commit, push, merge ou sincronização de worktrees. Escritas desta execução limitam-se
a este relatório e artefatos/temporários sintéticos de teste.

## Repositório e worktrees

Branch principal `main`, HEAD `c35f31276d588a5f2ca12e3e4706ad9288f05829`.
Nove arquivos rastreados já estavam modificados e havia documentação, módulos,
testes e laboratório não rastreados. O status ao final mantém as mesmas entradas
anteriores; nenhum arquivo funcional foi editado nesta auditoria. A comparação de
status não constitui comparação byte a byte de todos os arquivos.

Três worktrees registradas no mesmo commit:

- `.`: principal, trabalho local existente.
- `./local-artifacts/phase2c3-nightly-worktree`:
  detached, também com alterações; status lido, sem sincronização.
- `../berga-sentinel-worktrees/nightly-20261010-01`:
  detached; leitura do status bloqueada por permissões do sandbox. Conteúdo não
  inspecionado e checkout não alterado.

Não foram encontrados AGENTS.md no checkout e ancestrais consultados.
Documentação revisada: PHASE_2C_3.md, PHASE_2C_3_RETRY.md (por referências),
PHASE_2C_3_BACKOFF.md, PHASE_2C_3_HOMOLOGATION.md,
PHASE_2C_3_PACKAGE.md, WINDOWS_UBUNTU_INTEGRATION_AUDIT.md e
WINDOWS_UBUNTU_REAL_RUNBOOK.md. O contrato inicial da fila v1 não representa
sozinho a etapa atual: retry/backoff acrescentam migração aditiva v1→v2.

## Testes executados

Python Windows 3.14.7 x64; SQLite 3.50.4. Venv moderna existente:
cryptography 50.0.2, FastAPI 0.142.4, HTTPX 0.28.1. Uvicorn e ReportLab não
estão instalados nessa venv; o Python principal já possui ReportLab 5.0.1.
Nenhuma dependência foi instalada ou reparada.

| Execução | Resultado | Evidência |
| --- | --- | --- |
| Suíte ampla com venv moderna e tests/run_offline.py | 473 testes: 469 aprovados, 2 falhas, 1 erro, 1 ignorado; 181,305 s | `.test-tmp/homologation-20261012-modern.log` |
| Core/PDF com Python principal existente, mesmo runner offline | 26/26 aprovados; 0,783 s | `.test-tmp/homologation-20261012-core.log` |
| Candidato selado 2C.3, validate-phase2c3.py | 51/51 aprovados; zero erros/falhas/skips; 66,664 s | `.test-tmp/homologation-20261012-package-validated.log` |

As 26 reexecuções e os gates do ZIP sobrepõem testes da suíte ampla: não somar
esses números como testes distintos. Após a confirmação do PDF no ambiente que
possui ReportLab, 470 casos distintos têm evidência positiva entre os ambientes;
isso não transforma a execução ampla original em uma execução inteiramente verde.

Os testes aprovados abrangem ACLs em arquivos fictícios, persistência e bloqueio
entre processos sintéticos, recuperação/hot journal, integridade, limites,
migração v1→v2, leitor antigo, restore isolado, retry/backoff/budget persistidos,
ACK e idempotência, binding e integração Windows/backend em memória.
São provas sintéticas, sem Schannel/mTLS remoto ou Ubuntu real.

Falhas: os dois testes de `test_phase2c_release` detectam que a allowlist histórica
2C.2 em `export-lab.py` omite `agent/retry.py`, importado pela CLI atual.
O exportador 2C.3 inclui o módulo e seus gates passaram. A inconsistência histórica
foi preservada e não deve ser ocultada nem resolvida sobrescrevendo a release antiga.

Erro: `test_csv_json_pdf_and_audit_directory_exports` encontrou
`ModuleNotFoundError: No module named 'reportlab'` na venv moderna. O teste e os
demais 25 casos do Core passaram no Python principal com dependência já disponível.
Ignorado: teste de rede real, sem habilitar suas variáveis de autorização.

A primeira suíte no sandbox, com dependências existentes em `.test-tmp/backend-deps`
(cryptography 45.0.7), repetiu erros ASGI por restrições de socketpair; foi
interrompida e não é evidência conclusiva. Log preservado em
`.test-tmp/homologation-20261012-offline.log`. A primeira validação do pacote
também foi interrompida no sandbox; seu log é
`.test-tmp/homologation-20261012-package.log`. As execuções conclusivas foram
realizadas fora do sandbox, autorizadas pelo revisor automático. O runner amplo
manteve bloqueios de rede externa e subprocessos operacionais. Os gates do
validador selado usam fixtures/transportes sintéticos. Os processos encerrados
foram identificados pelos comandos exatos destas tentativas, não por todos os
processos Python do usuário.

Candidato histórico preservado:
`local-artifacts/releases/phase2c3/berga-sentinel-phase2c3-20261010-homologation-v1.zip`.
SHA-256: `737890fba17dc723e19f10358bd6ceb9b817ac4c82f53d73793b005eaff4cf9a`.
Manifesto SHA-256: `78b2893fd95a61b74fe72fa6304369ff3fef8fcd1a259a2a57c3ee5d49999f18`.
107 arquivos; exclusão deliberada somente do teste de fonte antiga específico do
checkout no gate selado, conforme contrato do validador. A comparação da fonte
antiga foi executada na suíte ampla. Não houve nova release ou extração sobre fonte ativa.

## SSH e bloqueio remoto

Usuário/destino foram confirmados pelo responsável e omitidos nesta versão pública.
Não existe config SSH de usuário ou config global nos caminhos padrão consultados.
O known_hosts contém esse endereço; somente o campo de host foi examinado,
sem imprimir material de chave. Nenhuma chave privada, senha ou histórico de
terminal foi procurado/lido/exibido.

Foi tentado OpenSSH com BatchMode=yes, StrictHostKeyChecking=yes,
UpdateHostKeys=no, PasswordAuthentication=no, KbdInteractiveAuthentication=no,
ConnectTimeout=8 e ConnectionAttempts=1. A tentativa no sandbox foi bloqueada
antes de conectar. A tentativa autorizada fora dele alcançou o servidor e não
apresentou erro de host key, mas terminou em:
`Permission denied (publickey,password)`.

Isso comprova que o acesso não interativo disponível não autenticou; não prova
ausência de qualquer chave configurada em outro ambiente. Nenhuma host key nova
foi aceita e nenhum comando remoto chegou a executar. Ubuntu, versões, serviços,
certificados, rede isolada, permissões, schema e binding permanecem desconhecidos.

Etapa manual no PowerShell separado:

```powershell
ssh -o StrictHostKeyChecking=yes -o UpdateHostKeys=no USUARIO_APROVADO@HOST_APROVADO
```

Digitar senha somente no terminal, sem compartilhar no chat. Se houver host key
desconhecida/divergente, interromper e comparar o fingerprint pelo console da VM;
não remover known_hosts nem desabilitar a checagem. Uma sessão manual autenticada
não concede automaticamente acesso ao agente. Configurar autenticação nova exige
procedimento e aprovação separados; não foi feito nesta execução.

## Plano para retomar, com acesso já autorizado

1. Somente leitura: identificar Ubuntu/kernel/arquitetura/Python/SQLite/disco;
   ler metadados de versões das dependências da venv existente com Python -B;
   verificar states/drop-ins de berga-mtls-lab e NGINX, listeners TCP/UDS e
   proprietário/modo dos caminhos operacionais. Não imprimir Environment,
   arquivos de segredo, nginx -T, logs completos ou inventário.
2. Confirmar fonte implantada por hash e fábrica autenticada/UDS, resolução
   Host-only, SAN/validade/cadeia dos certificados públicos e metadados CNG locais.
   Privilégios insuficientes são bloqueio, sem solicitar senha sudo ao agente.
3. Somente após revisão da instalação: verificar schema/checksums e binding em
   SQLite mode=ro, usando SQL parametrizado e somente metadados; não selecionar
   payload/content/credential. Não migrar, cadastrar ou modificar banco.
4. Apresentar diferenças encontradas e mudanças concretas para aprovação antes
   de qualquer instalação, deploy, serviço, PKI, firewall ou banco operacional.
5. Aprovar separadamente janela, responsável, credenciais/binding fictícios,
   filas novas privadas e cenários que fazem POST e inserem registros de fixture
   no backend. O fato de serem fixtures não autoriza modificar banco existente.
   Não coletar dados reais para homologar o retry.

## Critérios ainda pendentes para encerramento

- Runtime/dependências efetivos e candidato no Ubuntu; Python 3.10 real e demais
  plataformas da matriz, quando exigidas. Teste de gramática não substitui runtime.
- mTLS real positivo/negativo, WinHTTP/Schannel/CNG, CA/SAN, certificado/binding
  válido e inválido, backend restrito a UDS e zero inserções nos negativos.
- HTTP 201/ACK exato e duplicata HTTP 200, mesma chave UUID/conteúdo/digest/
  received_at e exatamente uma linha autenticada.
- Backoff observado sem POST antes do maior prazo persistido, cooldown entre
  pendências e intervalo mínimo; reconexão dentro de três tentativas.
- Restart durante espera, contador/cooldown preservados; esgotamento sem rearme.
- Descarte local de ACK validado pelo helper e replay idempotente real; esse
  helper não comprova falha TCP física após commit no servidor.
- Backup/restore operacional isolado e preservação integral de filas v2; reboot/
  perda de energia real, se exigidos no escopo final, continuam sem comprovação.
- Resolver ou aceitar formalmente a limitação do exportador histórico 2C.2;
  definir ambientes de teste completos, sem tratar ausência de dependência como aprovação.

Conclusão: **não encerrar oficialmente a Fase 2C.3**. Há evidência offline sólida,
mas SSH não autenticou e nenhum critério operacional Ubuntu foi verificado nesta
execução. Nenhuma instalação ou mudança remota pode ser proposta com precisão
antes dessa inspeção; não é necessário migrar o ambiente principal para Linux.
