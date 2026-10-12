> Atualização de status — 12/10/2026: homologação técnica aceita pelo
> responsável para o candidato selado e a matriz executada. Os registros anteriores
> de preparação/resultados permanecem históricos; a aprovação não abrange
> implantação comercial nem cenários não realizados. Ver
> [registro de encerramento e identidade do candidato](PHASE_2C_3_CLOSEOUT.md).

# Pacote local de homologação 2C.3

Candidato de fonte revisável, não instalador, release publicada ou autorização de
rede. Fonte e trabalho local são preservados; o ZIP usa destino novo e publicação
exclusiva. Nenhum comando deste documento foi usado para instalar/implantar.

## Conteúdo e integridade

O exportador novo `lab/mtls/export-phase2c3.py` reutiliza a allowlist explícita 2C.2
e acrescenta retry.py, documentos 2C.3, helper de laboratório e testes necessários.
O exportador antigo e as releases históricas permanecem intactos. Só fonte canônica
`src/` é incluída, sem cópias lab/mtls/berga_sentinel ou worktrees.
Inclui templates revisáveis de NGINX/UDS, não configuração efetiva de servidor.

Não lê nem inclui identidades locais, snapshots, SQLite, logs, PKI/PFX/PEM,
chaves, proxy-secret, configurações privadas, caches, venv ou artefatos locais.
Os testes contêm exclusivamente fixtures fictícias definidas em código. Imports
não iniciam coleta ou rede. O injetor é script separado, não importado pela CLI
normal do agente e não integrado ao backend.

RELEASE_INFO.json declara fase 2C.3, schemas lidos 1/2, ativação em schema 2,
sem downgrade, sem mudança de schema do backend, Python >=3.10 e homologação
Windows→Ubuntu pendente. SOURCE_MANIFEST.json contém SHA-256 dos bytes de cada
arquivo, incluindo metadata. O hash do próprio manifesto e do ZIP ficam no relatório
externo. Scripts/templates Linux têm LF e o manifesto cobre os bytes normalizados.
ZIP é determinístico para uma mesma fonte e não sobrescreve destino existente.

```powershell
# Preparação local (não instala nem transmite):
python -B lab/mtls/export-phase2c3.py --output <novo-candidato.zip>
# Verificação somente leitura com hash recebido por canal confiável:
python -B lab/mtls/export-phase2c3.py --verify --output <candidato.zip> --expected-sha256 <SHA256>
# Testar os bytes do ZIP em staging temporário, sem instalação:
python -B lab/mtls/validate-phase2c3.py --archive <candidato.zip> --sha256 <SHA256> --temp-root <diretorio-temporario-existente>
```

Hash de manifesto interno detecta corrupção; só o hash externo confiável impede
troca conjunta de arquivo e manifesto. SHA-256 não é assinatura digital ou avaliação
de vulnerabilidades. Revisar o manifesto e a origem confiável antes de extrair.

## Dependências e compatibilidade

| Uso | Dependências / verificação |
| --- | --- |
| Agente/retry no Windows | Caminho de execução usa biblioteca padrão, SQLite, ctypes/WinHTTP/Schannel/CNG; não exige FastAPI ou cryptography para enviar |
| Instalação formal do projeto | pyproject inclui reportlab>=4.0 e tomli>=2.0 no Python<3.11; setuptools>=68 no build; instalar apenas em etapa futura autorizada |
| Backend Ubuntu/mTLS | Extra backend-mtls: fastapi>=0.115,<1; cryptography>=50.0.2,<51; uvicorn>=0.30,<1 |
| Testes com backend em memória | cryptography para repositório autenticado; httpx/FastAPI para testes ASGI, se selecionados; reportlab para fixtures históricas |
| Exportação/verificação | Biblioteca padrão; código é analisado com gramática Python 3.10 |

Sintaxe 3.10 não comprova execução em todas as versões. Validar runtime/arquitetura
efetivos, biblioteca SQLite e ACLs no Windows alvo. Não transferir ambiente Windows
ao Ubuntu. Versões instaladas verificadas offline e resultados desta preparação
ficam no relatório externo, sem venv, wheels ou dependências vendorizadas no pacote.
Não há lock completo por plataforma nem instalação de dependências nesta entrega.
Compatibilidade Ubuntu, Schannel/CNG real, certificado e UDS continuam pendentes.

O validador selado seleciona gates de pacote/injetor, migração portátil, backoff,
retry e idempotência. Exclui somente a comparação com a fonte antiga preservada
em worktree local, que não deve ser distribuída; essa comparação foi testada no
checkout. Não ignora falhas de dependência e exige zero skips nos gates selecionados.
O staging é temporário, e o runner importa somente os módulos do candidato para
esses testes. Usar o runtime existente com as dependências de teste disponíveis.

## Instalação futura, após autorização

1. Confirmar origem, hash externo e manifesto; revisar RELEASE_INFO. Preservar
   pacote/ambiente/configurações antigos. Extrair em diretório novo, nunca sobre
   main, fonte ativa, fila ou release histórica. O verificador não extrai arquivos.
2. Separar staging Windows do staging Ubuntu. Primeiro executar testes offline no
   runtime alvo existente. Para execução por fonte no Windows, definir PYTHONPATH
   para `<staging>/src` na sessão dedicada; `python -B -m berga_sentinel.agent
   retry-queue --help` não instala, coleta ou transmite. Não usar o entrypoint desktop.
3. Instalação formal, se necessária, requer plano separado de dependências/locks,
   permissão e ambiente isolado; este pacote não executa pip, systemd ou PowerShell
   de instalação. Templates de serviço são materiais de revisão, não passos automáticos.
4. Suspender escritores antes de backup da fila e testar restore isolado. Preservar
   autorização, identidade existente, ACLs e chave CNG. Primeira ativação autorizada
   de retry-queue migra v1→v2 e pode enviar imediatamente; não usá-la como migration-only.
5. Só após o checklist abaixo e aprovação da janela realizar o roteiro real em
   [PHASE_2C_3_HOMOLOGATION.md](PHASE_2C_3_HOMOLOGATION.md), com fixtures vazias
   fictícias e queue nova. Nenhuma coleta é necessária para homologar o mecanismo.

## Reversão

Encerrar worker e preservar v2 original, marker e evidências. Preferir correção
com leitor v2. Leitor antigo rejeita v2; não retirar tabelas nem mudar version para 1.
Backup pré-upgrade não contém tentativas/pendências posteriores. Voltar a v1 exige
restore em diretório novo e prova de ausência de mudanças/envios desde o backup;
na dúvida, bloquear envio e reconciliar administrativamente. Não restaurar banco
antigo do backend para acompanhar downgrade do agente. Procedimento e ensaio em
PHASE_2C_3_HOMOLOGATION.md. Não há rearme automático nem downgrade de schema.

## Revisão do injetor de perda de ACK

`lab/mtls/ack-loss-lab.py` é opt-in e aceita somente sentinel.lab.test, POST
autenticado com binding exato e um snapshot alvo fictício sem valores de dispositivos.
Requer --authorized-lab-run, --authorized-storage e --authorized-transmission.
Recebe o ACK real por WinHTTP/mTLS e o valida pelo WinHttpSnapshotTransport existente;
após HTTP 201 válido, publica exclusivamente um marker e levanta OSError uma vez.
O retry preserva UUID/payload; a duplicata HTTP 200 é validada normalmente.

Marker contém apenas a assinatura de experimento e digest do payload fictício;
fica em diretório privado externo à fila. Reabrir o helper com o mesmo marker não
descarta outro ACK. Marker inconsistente aborta antes de POST; não sobrescreve
evidência. Falha ao gravar marker não confirma a fila. Não apagar marker para repetir
um cenário: criar nova fila/fixture e marker, preservando os anteriores.

O descarte ocorre **no cliente depois de receber/validar o ACK**: simula perda da
confirmação para a fila e comprova o caminho idempotente após commit pelo contrato,
mas não é falha TCP injetada no servidor nem prova independente de fsync/power-loss.
Sem alterações de proxy/firewall, exportação de chave, bypass TLS, coleta ou logs
de payload. DNS e isolamento Host-only precisam de verificação externa antes do uso.

Uso futuro: passar os mesmos parâmetros de declaração/binding de retry-queue e
--queue-dir, --identity-file, --snapshot-id do fixture, --marker externo.
Política fixa do experimento: 3 tentativas, base 10s, teto 20s, jitter 0.25,
polling 1s e máximo 120 ciclos. Deve coincidir com a política fixada da fila.
Retorno 0 exige um ACK confirmado; ausência de confirmação resulta em 1.
Nunca executar este script em produção nem colocá-lo em serviço/agendamento.

## Checklist para autorizar homologação real

- [ ] Hash externo/manifesto conferidos; candidato extraído em staging novo.
- [ ] Runtime Windows x64/Python e imports offline aprovados no usuário dono da chave.
- [ ] Runtime Ubuntu/Python, extras backend-mtls e locks/transitivas aprovados.
- [ ] Rede Host-only e resolução sentinel.lab.test/SAN para VM correta, sem exposição externa.
- [ ] CA/servidor confiáveis; certificado cliente CurrentUser MY, clientAuth, chave CNG
      não exportável, validade e fingerprint/binding corretos; negativos TLS preparados.
- [ ] NGINX mTLS/443 → UDS privado → backend autenticado; token privado e ACLs corretos;
      schema/checksum 2B e cadastro habilitado, sem imprimir segredos.
- [ ] Fila nova/identidade/fixture fictícios, backup/restore privado ensaiado e disco disponível.
- [ ] Evidências locais e marker fora da fila; injetor revisado e nenhuma ativação normal.
- [ ] Cenários saudável, desconexão/reconexão, restart, esgotamento, ACK descartado/duplicata
      e credencial inválida aprovados, com critérios e tolerância de tempo registrados.
- [ ] Janela/responsável/abort/rollback autorizados explicitamente; sem instalação ou
      alteração de firewall implícita; fila v2 e dados pós-upgrade preservados.
