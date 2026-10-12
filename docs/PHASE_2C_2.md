# Fase 2C.2 — coleta e envio explícitos

Implementação local em 2026-10-09. Não homologada operacionalmente. Esta entrega
integra uma coleta autorizada ao transporte 2B existente, sem fila, retry,
agendamento, serviço, enrollment, migração ou alteração de banco real.
Base: [contrato e evidências da 2C.1](PHASE_2C_1.md).

## Autorização: origem, responsável e limites

A origem da permissão é externa ao software: autorização do responsável pelo
cliente e pelo endpoint para finalidade, campos, destino e prazo determinados.
O operador deve obter e conferir essa permissão antes da execução e manter sua
evidência em repositório administrativo protegido, fora do código e dos logs.
Responsável do cliente aprova o escopo; operador declara que o verificou;
administrador do servidor mantém cadastro e credenciais; administrador Windows
prepara ACL de identidade e, se usada, exportação. Nenhuma dessas ações é automática.

`--authorization-reference` é uma referência administrativa, não documento de
consentimento. `--authorization-responsible`, `--purpose` e
`--authorization-until` são declarações locais editáveis. O código confere formato
e prazo, não autentica quem aprovou, não consulta o cliente, não valida assinatura
e não produz auditoria administrativa permanente. Flags não comprovam consentimento
nem substituem o processo externo. mTLS autentica posse da chave cadastrada,
não consentimento, integridade do Windows ou veracidade do inventário.

Coleta e transmissão exigem flags distintas. Enviar dados a um destino diferente
daquele autorizado não se torna legítimo por passar na validação sintática da URL.
O DNS/destino deve ser previamente aprovado. Não incluir segredos ou dados pessoais
desnecessários nas referências ou na linha de comando, que pode ficar no histórico.

## Comando e configuração

O caminho anterior de exportação e `doctor` é preservado. O novo subcomando é
`python -m berga_sentinel.agent collect-send`. Exige Windows e identidade existente.
Não inicia nada ao importar módulos. Não executá-lo para testar a máquina de
desenvolvimento ou endpoints reais sem aprovação específica.

Exemplo de sintaxe com placeholders, NÃO executado e NÃO pronto para copiar:

```text
python -m berga_sentinel.agent collect-send
  --authorized-collection --authorized-transmission
  --identity-file CAMINHO_IDENTIDADE_EXISTENTE
  --agent-id UUID_AGENTE --client-id UUID_CLIENTE --endpoint-id UUID_ENDPOINT
  --url https://DNS_APROVADO/v1/snapshots --thumbprint SHA1_CERTIFICADO_LOCAL
  --group identity --group cpu --group ram
  --authorization-reference REFERENCIA_APROVADA
  --authorization-responsible RESPONSAVEL_DECLARADO
  --purpose FINALIDADE_APROVADA --authorization-until DATA_ISO_COM_TIMEZONE
  [--output CAMINHO_NOVO_EXPORTACAO]
```

As linhas acima representam um único comando; valores compostos exigem aspas
apropriadas no shell. Os placeholders precisam ser substituídos localmente por
valores válidos, sem publicar identificação ou configuração real no repositório.
Não há arquivo de configuração persistente novo nem perfil habilitado por padrão.
Todos os grupos precisam ser selecionados explicitamente; duplicados são recusados.

## Minimização antes da coleta

Grupos permitidos nesta entrega:

| Grupo CLI | Campos consultados |
| --- | --- |
| identity | Edição, versão, build e arquitetura do Windows; não hostname/uptime |
| cpu / ram | CPU descritiva / bytes de RAM |
| firewall | Nome fixo e estado de cada perfil efetivo |
| active_profiles | Categorias fixas de conexão; sem nomes de redes |
| defender | Antivírus/realtime habilitados e versão de assinatura |
| uac | Estado EnableLUA |
| updates_service / updates_last | Estado wuauserv / última instalação bem-sucedida |
| services | Allowlist existente: WinDefend, WdNisSvc, mpssvc, wuauserv, BITS, EventLog, SecurityHealthService |

Cada grupo é uma unidade de autorização, sem seleção arbitrária de subcampos.
Hostname, uptime, discos, interfaces e software não podem ser habilitados no novo
comando. O comportamento legado de exportação local não foi convertido para esse
perfil e continua sujeito à autorização própria do seu escopo anterior.

`CollectionPolicy` é imutável e validada antes da consulta. Runtime com política
instancia somente coletores selecionados; não chama os demais. A identidade usa
uma consulta fixa com `-Property Caption,Version,BuildNumber,OSArchitecture`,
sem ler MachineName/LastBootUpTime. Não há interpolação de script recebido do
usuário/servidor. O objeto interno do provider CIM não é uma atestação de minimização
do sistema operacional: a garantia aqui é sobre consultas/propriedades solicitadas
e dados lidos/construídos pelo agente.

Omissões usam `value=null,status=unknown,error=null,source=Local/collection-policy`;
listas omitidas são vazias com contador desconhecido. Isso não significa ausência
de risco. Erros conhecidos de coletores permanecem sanitizados, podendo produzir
snapshot parcial; contrato inesperado interrompe o novo fluxo antes do envio.
Limites e ajuste explícito de listas por tamanho do runtime existente permanecem.

## Identidade, envio e ACK

1. Validar flags, prazo, grupos, UUIDs, destino e thumbprint antes da coleta.
2. Ler UUID existente sem criar/substituir; comparar com `--agent-id`.
3. Coletar uma vez via `collect_snapshot(...,policy=...)`; validar schema 1.0.
4. Revalidar prazo; exportar opcionalmente o mesmo snapshot com `LocalFileTransport`.
   Nome existente ou falha de publicação interrompe envio; não sobrescrever arquivo.
5. Revalidar prazo e reler identidade antes do POST para detectar alteração durante
   coleta/exportação. ACL continua responsabilidade administrativa; não há atestação
   nem eliminação de todas as corridas de troca de arquivo por administrador.
6. Executar uma única chamada `WinHttpSnapshotTransport.send(snapshot)`, preservando
   Schannel/CNG, validação TLS e ACK 2B. Sem novo protocolo ou implementação mTLS.

`agent_id` precisa coincidir com o cadastro do certificado; o servidor verifica isso
e reconsulta autorização na transação. UUID de snapshot é criado uma vez na coleta.
O comando não cria identidade, não corrige cadastro e não inicia reenvio.

ACK 200/201 é validado em todos os vínculos, digest, status, timestamp e tamanho.
`send()->None` permanece compatível. Sucesso significa persistência autenticada
confirmada, podendo ter coleta parcial; não significa processamento por regras.
Timeout, HTTP rejeitado, TLS ou ACK inválido retornam exit code 1 e mensagem
`Delivery not confirmed`, sem repetir envio/coleta ou fabricar outro snapshot.
Uma entrega não confirmada pode já ter commitado no servidor.

Exportação opcional não é fila e não é apagada após sucesso/falha. Sem exportação,
o snapshot é apenas memória: uma falha pode impedir recuperação manual do mesmo
conteúdo. Nova execução coleta um snapshot novo, não é retry idempotente.
Não há comando de reenvio de inventário real nesta entrega. Arquivo exportado deve
ficar em diretório privado/ignorado, com política externa de retenção aprovada.

## Expectativas de vínculo: extensão compatível

Novo comando envia sempre o par:

- `X-Berga-Expected-Client`: UUID do cliente esperado.
- `X-Berga-Expected-Endpoint`: UUID do endpoint esperado.

Valores são expectativas NÃO confiáveis do cliente, jamais identidade autenticada.
NGINX encaminha apenas esse par explicitamente no POST. Headers externos arbitrários
continuam desligados; token, certificado e SUCCESS continuam definidos internamente
pelo proxy. Probe GET mantém suas opções e resposta anteriores.

Backend autentica primeiro e compara o par com `AgentPrincipal` antes de ler/validar
o payload ou chamar ingestão. Divergência, par incompleto, UUID inválido, vazio ou
duplicado retorna 403, sem persistência. A função independente
`backend.models.validate_expected_binding` concentra o gate e permite testes sem
extras. ASGI verifica multiplicidade com `getlist`; valores agregados com vírgula
também falham na validação canônica. O comportamento real de agregação/encaminhamento
de duplicatas pelo NGINX precisa ser validado no laboratório.

Ausência total preserva clientes legados 2B. API offline de testes recusa o par,
pois não tem identidade autenticada; seu comportamento anterior sem o par permanece.
Não há nova tabela, migração, novo campo de snapshot ou alteração no ACK.

IMPORTANTE: requer backend atualizado E template NGINX atualizado. Gateway antigo
pode remover expectativas; backend antigo pode ignorá-las. Preservar clientes
legados implica que ausência do par continua aceita, e o ACK atual não informa se
o gate foi aplicado. Portanto o novo agente sozinho não comprova atualização do
servidor. Verificação administrativa de versões e teste negativo de vínculo errado
são pré-requisitos para coleta/transmissão real. Não afirmar proteção do novo gate
em instalação não verificada; exigir o par universalmente quebraria compatibilidade
e fica fora desta entrega.

Não há consulta de cadastro antes do POST: dados trafegam até o servidor mesmo
quando o gate rejeita. Isolamento pressupõe servidor confiável; não protege contra
root/backend/NGINX comprometidos. Revogação PKI, quotas e limites por cliente não
foram implementados. Políticas 2C.1 de fila/retry/retenção continuam apenas propostas.

## Testes offline e critérios de aceite

Novos arquivos separados: `test_phase2c_explicit_delivery.py` e
`test_phase2c_binding.py`. Não se alteram os testes anteriores para obter sucesso.
Fixtures são fictícias, coletores têm runners injetados, HTTPS tem requester mockado.
Runner bloqueia sockets/DNS, Popen e WinDLL reais; testes nativos existentes usam
mocks próprios. Temporários ficam em diretório isolado autorizado, sem laboratório.
Python é executado com `-B`, sem instalação de dependências ou escrita de bytecode.

Cobertura: declarações e prazo; identidade existente/divergente/trocada; grupos
negados sem construção/execução; consulta restrita; coleta parcial; contratos
inesperados; TLS/timeout/HTTP/ACK; exportação sem sobrescrita e falha sem POST;
par de expectativas, duplicatas/valores inválidos, legado e probe GET mockado.

### Resultados finais desta entrega (2026-10-09)

| Suite | Aprovados | Não executados |
| --- | --- | --- |
| test_phase2c_explicit_delivery | 27 | 0 |
| test_phase2c_binding | 9 | 4 |
| test_phase2c_contract (2C.1) | 16 | 0 |
| test_agent | 24 | 0 |
| test_agent_review | 28 | 0 |
| test_agent_readiness | 16 | 0 |
| Total selecionado | **120** | **4** |

Zero falhas/erros na execução final, exit code 0. São 36 testes novos aprovados,
16 regressões 2C.1 e 68 regressões anteriores do agente. Os quatro casos ASGI novos
foram descobertos e ignorados por ausência de extras, não contados como executados
ou aprovados. Cobrem rejeição sem persistência, gate antes da ingestão,
compatibilidade legado/probe e rejeição na fábrica offline não autenticada.

FastAPI, HTTPX, cryptography e Uvicorn continuam ausentes na `.venv`, confirmado
por `find_spec`; nenhuma instalação ocorreu. Suítes completas backend/2B/mTLS não
foram executadas. O gate independente, formação de headers, template e probe de
alto nível com requester mockado foram testados; isso não comprova ASGI, handshake
Schannel, NGINX real ou socket Unix implantado. Sintaxe Python do backend foi
verificada sem importar extras nem criar banco. O aviso pré-existente do launcher
sobre localização Python não impediu execução; outras versões não foram validadas.

Execução final usou Python da `.venv` com `-B` e um runner em memória que carregou
explicitamente as seis suites da tabela, com temporários na raiz de visualizações
autorizada da sessão. Não se rodou discovery geral nem teste de rede real.
Para reprodução, usar diretório temporário gravável isolado e manter bloqueios
de `socket.create_connection`, `socket.socket.connect/connect_ex/sendto`,
`socket.getaddrinfo`, `subprocess.Popen` e `ctypes.WinDLL`. Testes existentes usam
mocks próprios em seus escopos; não executar queries/certificados reais para induzir
falhas. A execução histórica de 213 testes da 2B não foi renovada.

Comparação SHA-256 dos 576 arquivos registrados antes da edição identificou
somente 12 modificações planejadas e cinco arquivos novos, sem arquivo removido.
Os 564 arquivos restantes, incluindo testes existentes, cópias antigas do
laboratório, exportador, documentação 2B, .gitignore e pyproject.toml, permaneceram
iguais. A alteração adicional em `backend/models.py` isola o gate de expectativas
para teste independente de extras; não modifica modelos/tabelas de persistência.
Configuração ativa e dados reais não foram acessados, copiados ou alterados.

Critérios de implementação offline:

- [x] Coleta/envio explícitos, autorização distinta e identidade somente leitura.
- [x] Política aplicada antes da consulta, grupos omitidos não executados.
- [x] Reutilização do runtime e transporte sem duplicar mTLS.
- [x] Gate de expectativas implementado antes da ingestão, sem migração.
- [x] Legado/exportação/probe preservados nos testes disponíveis.
- [x] Sem fila/retry/serviço ou alteração de configuração ativa.
- [ ] Integração ASGI do gate executada com extras: pendente por dependências.
- [ ] Homologação Windows/NGINX/Ubuntu/SQLite: não realizada.

## Procedimento futuro de validação — proposto, NÃO executado

1. Obter autorização específica para atualização e testes; revisar escopo, operador,
   duração, destino e evidência de consentimento. Não reutilizar PKI de laboratório
   em produção. Preservar código/configuração 2A/2B e backup consistente autorizado
   do banco; nenhuma migração é necessária nesta fase.
2. Resolver execução dos testes ASGI em ambiente previamente aprovado com extras
   disponíveis. Sem isso, manter gate de servidor como pendência de homologação.
3. Preparar pacote revisado a partir de `src/`, incluindo policy/delivery/runtime
   e dependências internas. Exportador atual não foi ampliado e não empacota o
   fluxo 2C.2 completo. Comparar manifesto/hashes e não copiar árvore divergente.
4. Em janela aprovada, atualizar backend/template do mesmo serviço existente;
   validar configuração NGINX antes do reload/restart. Não modificar certificados,
   confiança, firewall ou banco para contornar erros. Verificar socket Unix e
   ausência de listener TCP do backend, permissões e bind Host-only.
5. Revalidar probe 2A e envio legado de fixture fictícia. Em harness autorizado
   separado, enviar fixture fictícia com o par esperado; conferir 201, ACK e uma
   linha. Reenviar manualmente os mesmos bytes para conferir 200 e contagem igual.
6. Com fixtures A/B, testar cliente/endpoint errado, par parcial, vazio e duplicado,
   tanto no gateway real quanto na API de testes: 403 e nenhuma linha adicional.
   Confirmar bloqueio de headers internos forjados e TCP. Este passo demonstra que
   gateway/backend realmente aplicam a extensão antes de habilitar dados reais.
7. Somente após critérios anteriores, executar collect-send uma vez no Windows
   aprovado, com grupos mínimos e identidade/certificado previamente cadastrados.
   Conferir omissões, ACK e contagem/estado no console Ubuntu sem exportar dados.
8. Em execução separada e autorizada, simular indisponibilidade/TLS/ACK perdido com
   fixtures: entrega não confirmada, sem segundo POST ou coleta extra. Não forçar
   falhas adulterando certificados reais; não reenviar snapshot real automaticamente.
9. Registrar resultados sanitizados e limitações por versão Windows/Python/NGINX;
   revisão de aceite e rollback autorizado preservam banco e histórico. Contagem e
   ACK não demonstram atestação, regras, quotas ou preparo para produção.
