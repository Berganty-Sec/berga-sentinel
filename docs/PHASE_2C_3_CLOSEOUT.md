# Fase 2C.3 — registro de homologação e proposta de encerramento

O responsável aceitou a homologação técnica em **12/10/2026**, exclusivamente
para o candidato selado e a matriz executada. O encerramento formal/publicação
depende de aprovação do plano de fechamento e registro no Git.

## Identidade homologada

- Projeto: `berga-sentinel`, versão declarada **0.1.0**. A fase 2C.3 e o sufixo
  `homologation-v1` são identificadores do candidato, não versão semântica nova.
- Commit-base: `c35f31276d588a5f2ca12e3e4706ad9288f05829`.
- **Não existia commit contendo integralmente a implementação homologada**:
  o pacote foi produzido com alterações locais. O commit-base sozinho não
  corresponde às fontes aprovadas. Um commit de consolidação posterior terá
  identificação própria e não deve ser apresentado como teste retroativo do HEAD.
- Pacote: `berga-sentinel-phase2c3-20261010-homologation-v1.zip`.
- SHA-256 ZIP: `737890fba17dc723e19f10358bd6ceb9b817ac4c82f53d73793b005eaff4cf9a`.
- SHA-256 manifesto interno original:
  `78b2893fd95a61b74fe72fa6304369ff3fef8fcd1a259a2a57c3ee5d49999f18`.
- Manifesto com 107 entradas; 106 arquivos de origem e metadata gerada.
  Os 106 arquivos correspondem ao checkout usado na proposta de fechamento,
  considerando a normalização Linux prevista pelo exportador.

O ZIP original não deve ser regravado para atualizar o status. Seu RELEASE_INFO
conserva o estado de preparação da data de empacotamento; o aceite posterior é
registrado separadamente. O Git pode normalizar finais de linha; os hashes do
manifesto identificam os bytes do artefato original, não uma exportação futura.

## Matriz e resultados

| Plataforma | Runtime | Resultado |
| --- | --- | --- |
| Windows 11 x64 | Python 3.14.7, SQLite 3.50.4, WinHTTP/Schannel/CNG | 51 gates selados aprovados e cenários reais autorizados |
| Ubuntu 24.04.5 LTS x86_64 | Python 3.12.3, SQLite 3.45.1 | 51 gates selados aprovados, backend real somente por UDS |

Gates sobrepostos/reexecuções não são somados como testes distintos. Backend
validado com cryptography 50.0.2, FastAPI 0.142.4, HTTPX 0.28.1, Uvicorn 0.54.0
e ReportLab 5.0.1; pip check aprovado na venv nova.

Foram aprovados nove cenários de fila: saudável/migração, reconexão, restart
durante cooldown, duas pendências com cooldown compartilhado, esgotamento sem
rearme, perda local de ACK/idempotência, binding incorreto, credencial sem cadastro
e ACK adulterado no cliente. O negativo TLS adicional recebeu HTTP 400. Os
negativos de binding/cadastro receberam 403 sem inserção. ACK inválido não
confirmou a fila; três tentativas esgotadas permaneceram stopped e reiniciar
depois da reconexão produziu zero envios.

Backup imutável, restore lógico isolado, quick_check e rejeição de v2 pelo leitor
antigo também foram comprovados. A correlação remota conferiu UUID/digest/data,
autenticação, conteúdo armazenado e unicidade, somente com fixtures novas.
Todos os critérios objetivos obrigatórios do roteiro foram atendidos nesse escopo.

## Limitações e ocorrências preservadas

- Reinicialização testada foi a do worker, sem reboot físico da VM/Windows ou
  perda de energia. Esses cenários continuam não realizados.
- Perda de ACK foi descarte no cliente após validar a resposta; não houve
  injeção TCP física após commit no servidor.
- Python 3.10 real e outras versões/plataformas/volumes não foram validados.
  Verificação de gramática 3.10 não comprova runtime.
- Não há aceite comercial, enrollment/retention/backups de produção ou
  processamento central automático pelo Core.
- O exportador histórico 2C.2 omite retry.py e mantém duas falhas na suíte ampla.
  O candidato 2C.3 não possui essa omissão; releases históricas não foram corrigidas.
- A preparação de CSR exigiu normalização do PEM público; o helper histórico
  Windows permanece inalterado e a limitação deve constar do backlog.
- O primeiro ensaio de restart foi inconclusivo por erro de observação no
  harness. Foi preservado e não conta como aprovação; a repetição em fila nova
  considerou corretamente o maior prazo entre snapshot e cooldown global.
- SQLite local não é cifrado; digest/mTLS não comprovam integridade do executor
  ou veracidade de inventário. Os ensaios não coletaram dados reais.

## Evidência e conservação

- [Resumo sanitizado](evidence/phase2c3/homologation-summary.json): resultados,
  limites e hashes que atestam evidências privadas, sem material operacional.
- [Inventário de hashes da fonte original](evidence/phase2c3/source-manifest.json).
- [Metadata original do pacote](evidence/phase2c3/release-info-original.json):
  conserva o estado histórico de criação, não o status atual de homologação.

As evidências integrais, os bancos fictícios, os certificados, os containers CNG,
os scripts de administração temporária e os logs permanecem em armazenamento
local protegido, fora deste commit. Não publicar tokens, chaves, bancos ou
artefatos de laboratório. O resumo conserva hashes para vincular a documentação
às evidências originais sem distribuí-las.

## Encerramento e rollback

Nenhum recurso foi removido como parte deste registro. A configuração anterior
do NGINX tem backup e o rollback foi preparado separadamente, não executado.
Qualquer limpeza deverá ter aprovação própria, verificar os recursos exatos,
preservar evidências e interromper se detectar mudanças posteriores.

O commit de fechamento proposto consolida as fontes exatas do candidato que
estavam ausentes do Git, mais este registro e atualizações documentais. Mantém
versão 0.1.0 e ZIP original intactos. Não inclui mudanças locais fora da allowlist
aprovada, sincronização de worktrees, alterações funcionais novas ou deploy.
