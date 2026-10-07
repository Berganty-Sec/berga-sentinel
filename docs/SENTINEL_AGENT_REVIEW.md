# Revisão técnica do Sentinel Agent e integração local

## Problemas encontrados e correções

| Problema concreto | Correção com regressão |
| --- | --- |
| `[bool]$_.Enabled` podia converter Firewall null em `false`. | Preservar null; aceitar apenas enum True/False. Null é indisponível, nunca evidência de controle desativado. |
| Software com versão vazia aparecia como sucesso. | Vazio/branco é `not_available` na coleta; `ok` vazio recebido externamente é rejeitado. Unicode válido preservado; controles/surrogates inválidos rejeitados. |
| Registro/conexões podiam repetir observações. | Coalescer somente registros locais exatamente iguais e categorias iguais. Duplicatas externas são rejeitadas. |
| Campos semanticamente inconsistentes passavam pelo decoder. | Enums de perfil/serviço, free+used=total, UUID canônico não nulo, timestamps no intervalo e erro sanitizado da allowlist. |
| Não havia política de frescor. | Importação rejeita snapshot iniciado há mais de 24 h ou concluído mais de 5 min no futuro; limites configuráveis e relógio injetável. Decoder de arquivo histórico continua disponível. |
| Software/serviços compartilhavam limite genérico. | 4096 softwares, 128 serviços, 4096 itens nas demais listas, 2048 caracteres/valor e 4 MiB/snapshot. |
| Executor JSON aceitava chaves repetidas/NaN/Infinity. | Decoder rigoroso compartilhado; UTF-8/BOM aceito e bytes inválidos sanitizados como erro. |
| Retorno estruturalmente quebrado do collector abortava composição. | Conferir formato/tipos; erro isolado `collector_failed`. |
| Soma de collectors limitados podia exceder tamanho do snapshot. | Retirar listas opcionais inteiras, em ordem software/interfaces/discos/serviços, com `snapshot_limit`. Nunca truncar e declarar cobertura completa. |
| Identidade/output eram publicados antes de terminar a escrita. | Temporário+fsync, publicação exclusiva completa e limpeza após falha. Concorrência reutiliza um ID completo; corrupção nunca regenera silenciosamente. |
| Espera após kill sem timeout. | Espera de encerramento limitada a 2 s. Buffers/queries continuam limitados. |
| Sem diagnóstico de permissões/availability reais. | Modo doctor sem valores de inventário, com versões, status, tempos e erros sanitizados. |

Não foi substituído PowerShell por preferência estética. As 13 consultas usam
CIM, cmdlets de segurança, registro e COM, com JSON/enum em vez de tabelas/textos
humanos localizados. Todos os scripts passaram no parser do PowerShell. Não há
busca online de updates, Win32_Product, elevação ou comandos de servidor.
A dependência de Windows PowerShell/CIM/NetSecurity/Defender continua explícita.

Nenhuma coleta nova de documentos, credenciais, contas, navegador, IP/MAC ou serial
foi introduzida. Logs contêm somente collector/status; testes comprovam que segredo
simulado em exceção não aparece. Erros aceitos no contrato são códigos da allowlist.

## Doctor e validação real

```powershell
python -m berga_sentinel.agent doctor
```

Executa as consultas locais read-only uma vez, sem persistir identidade/snapshot,
instalar serviço ou acessar o Core. UUID efêmero não aparece na saída. Não exibe
hostname, CPU, software ou interfaces. `privileges` indica a elevação efetiva do
token atual, sem enumerar grupos/contas nem garantir permissão em cada API.

Cada collector informa `ok`, `partial`, `collection_failed`, `not_available`,
`not_applicable` ou `unknown`; contagens por estado, availability observada,
duração monotônica e erros sanitizados. Há duração total, build/versões,
limites e tamanho em bytes. CLI retorna 0 somente se todos são `ok`, e 1 para
parcialidade/falha/inaplicabilidade. `status=completed` significa snapshot
composto/validado, não cobertura integral.

Resultados reais de diagnóstico e informações do endpoint não são versionados.
A execução em máquina real é parte do procedimento manual descrito na matriz;
nenhuma combinação Windows/privilégios é certificada por fixtures automatizadas.

## AgentSnapshot → Evidence

`agent/validation.py` fornece `SnapshotValidationPolicy`/`validate_for_import`.
Contrato estrutural/semântico é verificado por `AgentSnapshot.from_json`, e a
fronteira adiciona frescor. Bytes têm limite antes do parsing; quem lê um arquivo
deve limitar a leitura a `max_bytes + 1` antes de chamar o adaptador.

`agent_evidence.py` reside no Core, sem importar collectors/regras/risco. Evidence
preserva agent_id, endpoint_id, snapshot_id, versão, campo original, collector/source,
status e timestamp. O agregado Firewall também registra fontes/horários contribuintes.

- Sucesso produz `agent.observation` descritivo por padrão, confiança 0,5.
- Estados sem sucesso produzem `agent.collection_status`; nunca `windows.*.error`
  ou `false` inventado. Nenhuma regra de vulnerabilidade é acionada por esses estados.
- Somente `verified_local_source=True`, decisão explícita do operador, permite
  confiança 0,95 e tipos consumidos pelas regras existentes de Defender/UAC.
  Firewall exige três perfis conhecidos e todos os estados observados.
- Essa decisão **não implementa autenticação**. UUID/conteúdo não provam origem.
- Tempo real, assinatura, inventário e metadados de updates são descritivos;
  nenhuma regra nova/contagem de pendências foi inferida.
- Reimportação do mesmo snapshot na mesma auditoria é rejeitada antes de mutação.

Uso programático antes de Rules/Risk:

```python
from pathlib import Path
from berga_sentinel.agent.validation import SnapshotValidationPolicy
from berga_sentinel.agent_evidence import EndpointBinding, import_agent_snapshot
from berga_sentinel.rules import evaluate_rules
from berga_sentinel.risk import classify_risks

# result/device são do scanner; IDs e origem são confirmados pelo operador.
binding = EndpointBinding(approved_agent_id, approved_endpoint_id)
policy = SnapshotValidationPolicy()
with Path(snapshot_path).open('rb') as stream:
    content = stream.read(policy.max_bytes + 1)
import_agent_snapshot(result, device, content, binding,
                      policy=policy, verified_local_source=True)
evaluate_rules(result)
classify_risks(result)
# reporting/history continuam recebendo AuditResult.
```

Não há importação automática na UI/pipeline. Essa inclusão depende de um fluxo
de aprovação da origem e associação; o arquivo local não recebe confiança implícita.

## Associação e compatibilidade

`EndpointBinding` é um vínculo aprovado agent_id → endpoint_id permanente.
`associate_endpoint` exige exatamente um Device existente na auditoria e rejeita
conflitos ou vínculo do mesmo agente/endpoint com dois Devices. Não cria ativos.
IP/hostname/semelhança nunca são usados como prova de identidade.

`Device.agent_id` e `Device.endpoint_id` opcionais persistem pelo histórico atual;
snapshots antigos recebem valores vazios. Ao mudar IP ou hostname, o operador
reutiliza o binding no Device confirmado da auditoria seguinte. Os testes cobrem
mudança de ambos, persistência, conflito e computadores com o mesmo nome.

O comparador atual ainda usa IP. Comparação por identidade permanente e UI de
aprovação de bindings são próximos passos; não foram declaradas implementadas.

## Arquivos desta revisão

Criados: `agent/doctor.py`, `agent/validation.py`, `agent/local_storage.py`,
`agent_evidence.py`, `tests/test_agent_review.py`, este documento.

Modificados: `agent/models/__init__.py`, `agent/collectors/queries.py`,
`agent/collectors/windows.py`, `agent/runtime.py`, `agent/__main__.py`,
`agent/transport/__init__.py`, `models.py`, `README.md` e `docs/SENTINEL_AGENT.md`.
`.gitignore` também ignora os nomes de identidade/inventário local usados no exemplo,
evitando versionamento acidental dos arquivos gerados no diretório raiz.
Testes antigos não foram alterados. Artefatos locais de identidade, inventário e diagnóstico devem permanecer fora do Git.

## Riscos e limitações restantes

- UUID e confiança local não impedem spoofing. Enrollment/TLS/revogação e replay
  persistente continuam ausentes. Frescor/reimportação local não são replay protection completa.
- ACLs/diretório confiável são responsabilidade do operador. Publicação exclusiva
  requer filesystem compatível; não instala DACL, criptografia ou lock distribuído.
- Consultas sequenciais usam 15/30 s e até 2 s adicionais para encerrar processo.
  Não há deadline total/scheduler. Providers bloqueados podem consumir timeouts;
  política/permissão pode impedir kill. Dependência de PowerShell permanece.
- Software HKLM não cobre Store/MSIX, por usuário ou portátil. Versão ausente é
  parcialidade, não vulnerabilidade. Defender falso pode refletir outro antivírus.
- CIM/COM/cmdlets variam com edição/política/serviços. JSON/enum reduzem dependência
  de idioma; a matriz Windows 10/11/idiomas/permissões ainda precisa de validação.
- Um endpoint comprometido pode mentir; confiança da importação não é atestação.

Próximo passo: doctor em VMs autorizadas Windows 10/11 com tokens padrão/elevado,
idiomas diferentes, Defender ausente/antivírus de terceiros, Firewall parcial,
Update desabilitado e providers com timeout. Registrar diagnósticos sanitizados
e corrigir diferenças com regressões. Depois, UI de aprovação e comparação por
endpoint_id; transporte remoto somente após definir autenticação/enrollment/replay.

## Resultado final dos testes

`python -m unittest discover -s tests -v`: **127 testes executados, 126 passaram,
1 ignorado, zero falhas/erros**. São 59 testes existentes (incluindo o teste de
rede real ignorado), 24 testes do MVP, 28 da revisão e 16 de prontidão Windows.
As três variáveis de autorização/CIDR/hosts do teste real ficaram vazias.

Novos casos cobrem contrato/frescor/UUID/timestamps/limites/duplicatas/enums,
discos incoerentes, null e vazio, Unicode, isolamento de retorno inválido/listas
conflitantes, limite agregado, publicação/concorrência de identidade, logs
sanitizados, doctor, Evidence/procedência, todos os estados sem sucesso sem
findings, fonte não verificada, Rules/Risk/Reporting/History, associação explícita,
mudança de IP/hostname, endpoints semelhantes e rejeição de reimportação/conflito.

A suíte automatizada usa mocks e dados fictícios. O teste de rede real exige
as variáveis de autorização e permanece desabilitado na validação offline.
Resultados e dados da máquina de desenvolvimento não são incluídos no repositório.
Consulte [prontidão e matriz Windows](AGENT_WINDOWS_READINESS.md).
