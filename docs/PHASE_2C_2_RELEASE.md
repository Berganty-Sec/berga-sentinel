# Release local de revisão — Fase 2C.2

Esta release contém fonte canônica e templates para revisão. NÃO é instalador,
não foi publicada e não está homologada no Ubuntu. Nada inicia serviço, coleta,
provisionamento ou envio ao exportar/verificar o arquivo.

## Dependências e evidência

`cryptography>=50.0.2,<51` substitui a faixa anterior nos extras backend-mtls,
mtls-lab e mtls-lab-test. As demais dependências do projeto foram preservadas.
cryptography **50.0.2** passou em 210 regressões Windows/Python **3.14.7 x64** e
14 casos A/B adicionais ASGI na avaliação anterior, com as demais versões mantidas
iguais à baseline. Essa contagem é evidência histórica da avaliação de dependência,
não resultado automático de toda exportação. O relatório desta preparação registra
separadamente os novos testes do exportador e as regressões executadas agora.

A faixa <51 não homologa automaticamente versões futuras. Para instalação,
fixar a release inicialmente em 50.0.2 e validar transitivas por plataforma.
FastAPI 0.142.4, HTTPX 0.28.1 e transitivas foram avaliados offline; Uvicorn e
dependências de instalação completa não foram homologados por esses testes.
ReportLab>=4.0 é dependência base; TOMLI é condicional a Python <3.11.
Backend-mtls inclui FastAPI, cryptography e Uvicorn; SQLite é biblioteca padrão.

Compatibilidade Ubuntu/Python efetivos permanece **pendente**. Não copiar venv
Windows para Ubuntu nem reutilizar hashes de wheels Windows como lock Linux.
Nenhum certificado, chave, segredo de proxy ou dado real faz parte da release.

## Exportação e conteúdo

```text
python lab/mtls/export-lab.py --phase2c2 --output CAMINHO_NOVO.zip
```

Os modos anteriores continuam: padrão exporta 2A; --phase2b exporta 2B. Os modos
são mutuamente exclusivos. O modo 2C.2 usa allowlist explícita, sem varrer diretórios
de laboratório/artefatos. Fonte é lida do checkout atual em src/, incluindo mudanças
locais autorizadas; não se usa git archive HEAD nem se presume estado do GitHub.

Na release histórica de revisão, foram incluídos 63 módulos Python: backend completo, transportes, runtime, policy/delivery,
CLI collect-send, coletores, configuração, modelos e os módulos auxiliares/Core
necessários para preservar também o entrypoint desktop da metadata. Inclui OUI
estático e sua documentação, docs revisados, metadata e templates de NGINX/systemd.
OUI é referência pública de fabricantes, não inventário coletado de endpoints.

Não inclui inventário/diagnóstico real, configurações locais, certs/chaves/CSR/PFX,
bancos/journals, token/allowlist reais, identidades, logs, venvs, caches ou a cópia
divergente lab/mtls/mtls_lab. Os testes ficam no repositório de desenvolvimento,
não no runtime. Scripts de provisionamento 2A não fazem parte do novo pacote.

O destino precisa ser novo; falha de leitura/verificação não publica ZIP parcial.
Templates/unidades são normalizados para LF; Python/docs preservam seus bytes.
Arquivo completo é validado antes de publicação exclusiva do ZIP local.

### Checkout estendido pela Fase 2C.3

A allowlist `--phase2c2` do checkout atualizado também inclui os três módulos
canônicos `agent/queue.py`, `queue_security.py` e `queued_delivery.py`, necessários
ao import da nova CLI explícita. Futuras exportações desse checkout podem conter
a extensão 2C.3; isso não altera o conteúdo nem a homologação da release histórica
2C.2 de 2026-10-09 (63 módulos). O modo e os controles de segurança são preservados.
Nenhuma nova release é gerada nesta fase; os ZIPs temporários dos testes são
fixtures de empacotamento, removidas após os testes, sem publicação.
O verificador deste checkout exige a allowlist atual; para verificar a allowlist
do ZIP histórico, usar o verificador correspondente àquela release e os hashes
externos confiáveis. Não flexibilizar a verificação atual para aceitar módulos
ausentes. A correção pós-auditoria autorizada acrescenta também o contrato
`docs/PHASE_2C_3.md` e identifica a extensão no `RELEASE_INFO.json` de futuras
exportações: `phase: "2C.2"` preserva o modo/base, `extensions: ["2C.3"]` indica
a extensão, `local_queue_schema: 1`, `features` enumera collect-send, fila persistente
e collect-queue, e `queue_contract` aponta para o contrato incluído. O manifesto
protege os bytes desse contrato e da metadata. O checkout atual inclui 66 módulos
Python; a release histórica mantém seus 63 módulos e metadata original intactos.

## Manifesto e integridade

SOURCE_MANIFEST.json é gerado **dos bytes efetivamente gravados no ZIP**, incluindo
RELEASE_INFO.json. Cada arquivo tem SHA-256; o manifesto não contém hash de si
mesmo. O digest do manifesto e do ZIP são fornecidos pelo verificador e podem ser
registrados em sidecars externos. RELEASE_INFO informa origem src/, avaliação
Windows e Ubuntu pendente, sem afirmar homologação operacional da release.

```text
python lab/mtls/export-lab.py --phase2c2 --verify --output PACOTE.zip
python lab/mtls/export-lab.py --phase2c2 --verify --output PACOTE.zip --expected-sha256 DIGEST_CONFIAVEL
```

Verificação somente leitura: allowlist exata, arquivos duplicados/extra/ausentes,
symlinks, limites de tamanho, JSON com chaves duplicadas, hashes e metadata.
Ela não extrai nem inicia nada. Hash recebido junto do pacote não autentica origem
se ambos forem adulterados; obter o digest por canal administrativo confiável.
Qualquer alteração posterior exige novo pacote/manifesto/digest, sem sobrescrever
a release anteriormente revisada.

## Instalação Ubuntu proposta — somente após autorização

1. Verificar distro, arquitetura, glibc, Python/SQLite, NGINX/Uvicorn atuais,
   release/venv efetivas, unidade/drop-ins, usuário, UDS, bindings e permissões.
   Conferir schema/checksum 2B, método de backup e espaço disponível. Não presumir
   esses valores a partir dos documentos locais.
2. Autorizar janela e suspender envios. Preservar release/venv/configuração atuais,
   PKI, token e allowlist no host. Fazer backup SQLite consistente e validar restore
   em destino separado; não copiar banco aberto sem considerar WAL/journal.
3. Verificar SHA externo e manifesto antes de extrair para staging novo root-owned.
   Extrair somente membros esperados, sem traversal/symlink; verificar os bytes
   extraídos novamente. Não extrair por cima de serviço ativo.
4. Criar **venv Linux nova** com o Python aprovado. Resolver/download de wheels e
   gerar constraints/lock Linux previamente aprovados, incluindo Uvicorn e base.
   Se não houver wheel e for necessário compilador/pacote de sistema, interromper
   para autorização; não instalar ferramentas automaticamente.
5. Instalação proposta no staging: `python -m pip install --only-binary=:all: -c CONSTRAINTS_LINUX.txt ".[backend-mtls]"`.
   Esse comando NÃO foi executado no Ubuntu e depende de
   aprovação, tooling de build e wheel availability previamente conferidos.
   Executar pip check, import/smoke checks e testes com banco fictício nesse ambiente.
   Não abrir banco operacional como parte de smoke tests.
6. Preservar configuração ativa e revisar somente as expectativas do POST no
   template. O include de token, variáveis SSL internas, stripping de headers,
   bind Host-only, certificados/CA, probe e UDS precisam permanecer protegidos.
   A unidade base é referência: não substituir drop-ins/configuração efetiva cegamente.
7. Validar NGINX e unidade/permissões; atualizar gateway e backend do MESMO serviço
   em janela coordenada com envios suspensos, usando release/venv nova. Sem migração,
   troca de certificados, alteração de firewall ou servidor paralelo por esta release.
8. Revalidar probe/POST legado, depois fixtures A/B com expectativas corretas,
   divergentes, par parcial/duplicado, conflito e reenvio dos mesmos bytes. Conferir
   ACK, contagens e ausência de escrita indevida no console sem publicar conteúdo.
9. Só concluir aceite após provar que NGINX encaminha expectativas e backend as
   aplica. Versões antigas podem ignorar/remover o par; ACK atual não anuncia o gate.

Não rodar collect-send para ensaiar a infraestrutura: ele coleta dados reais.
O sender fictício existente testa caminho legado; validação de expectativas via
CNG exige harness separado aprovado, sem exportação de chave. Nenhuma instalação
Ubuntu, consulta de banco real ou teste integrado de rede ocorreu nesta preparação.

## Rollback e prontidão

Suspender envios, preservar banco atual consistente e parar somente o backend
autorizado. Restaurar release/venv, NGINX e unidade/drop-ins anteriores; validar e
reiniciar o mesmo serviço. Manter PKI, token, allowlist, firewall e SQLite atual.
Como schema é igual ao 2B, não restaurar backup antigo automaticamente ou remover
tabelas: isso pode perder registros novos. Restore de banco requer diagnóstico e
aprovação próprios. Bloquear novo envio operacional se rollback remover o gate.

- [x] Dependência candidata avaliada no Windows, metadata autorizada atualizada.
- [x] Allowlist completa e mecanismos de integridade preparados.
- [ ] Runtime/instalação Ubuntu e Uvicorn testados.
- [ ] Configuração efetiva, permissões/UDS e versões Ubuntu conferidos.
- [ ] Backup/restore e rollback operacional ensaiados.
- [ ] Negativos A/B através do NGINX/mTLS real aprovados.
- [ ] Implantação e eventual coleta real autorizadas separadamente.
