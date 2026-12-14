# Guia de instalação do agente Windows (.msi)

Este guia é para a equipe de TI do cliente. O pacote `BergaSentinel-Agent-<versão>-x64.msi`
instala, em cada computador Windows 10/11 ou Windows Server 64 bits:

- o agente do Sentinel (coleta somente leitura e envio por mTLS ao servidor);
- o auditor de rede (opcional, liga com `VARREDURA=1`);
- um Python próprio e isolado em `C:\Program Files\Berga Sentinel` (não usa nem
  altera nenhum Python do computador);
- a tarefa agendada **Berga Sentinel**, que roda como SYSTEM a cada 15 minutos
  e 3 minutos depois de cada boot.

Requisitos: qualquer Windows 10, 11 ou Server 64 bits (x64) que já funcione
bem. Cada coleta leva uns 20 segundos a cada 15 minutos e quase não aparece no
uso de CPU. Para a varredura de rede basta um computador por rede, de
preferência um que fique ligado o dia todo.

Na primeira execução o agente cria a própria chave (CNG, não exportável, nunca
sai do computador) e deixa o pedido de certificado numa pasta de cadastro. A
equipe que guarda a CA assina os pedidos em lote; nas execuções seguintes cada
computador instala o próprio certificado e começa a enviar. Ninguém precisa ir
até as máquinas.

## Antes de começar

Do servidor (o assistente `instalar-servidor.sh` mostra tudo isso no final):

- o nome dos agentes, por exemplo `agentes.empresa.local` (com DNS apontando
  para o servidor);
- o UUID do cliente (`/etc/berga-sentinel/cliente-id.txt`);
- o SHA-256 da CA do Sentinel (64 caracteres), que o agente usa para conferir a
  `ca.pem` antes de confiar nela.

Uma **pasta de cadastro** compartilhada, por exemplo `\\arquivos\sentinel`:

| Pasta | Quem escreve | Quem lê |
|---|---|---|
| `\\arquivos\sentinel\pedidos` | os computadores (conta de computador, `Computadores do domínio`) | quem assina |
| `\\arquivos\sentinel\assinados` | quem assina | os computadores |
| `\\arquivos\sentinel\ca.pem` | o TI, uma vez | os computadores |

Os arquivos dessa pasta são públicos (pedidos e certificados, sem chave
privada), mas só o TI deve poder mudar `assinados` e `ca.pem`. O agente confere
o SHA-256 da CA e a cadeia de cada certificado antes de instalar. Sem
compartilhamento (computadores fora do domínio), use uma pasta local
(`PASTA=C:\caminho`) ou a entrega manual descrita no fim.

## 1. Instalar

### Linha de comando (um computador ou teste)

Num prompt de administrador:

    msiexec /i BergaSentinel-Agent-0.2.0rc1-x64.msi /qn SERVIDOR=agentes.empresa.local ^
      CLIENTE=UUID-DO-CLIENTE CA_SHA256=SHA256-DA-CA PASTA=\\arquivos\sentinel ^
      RESPONSAVEL="Nome do responsável" VALIDADE=2027-12-31

| Propriedade | Obrigatória | O que é |
|---|---|---|
| `SERVIDOR` | sim | nome dos agentes no servidor (sempre na porta 443) |
| `CLIENTE` | sim | UUID do cliente, em minúsculas |
| `CA_SHA256` | sim | SHA-256 da `ca.pem` do Sentinel |
| `RESPONSAVEL` | sim | quem autorizou a coleta (vai em cada envio) |
| `VALIDADE` | sim | até quando a coleta está autorizada (AAAA-MM-DD); depois dela o agente para de coletar |
| `PASTA` | não | pasta de cadastro (`\\servidor\pasta` ou `C:\...`), sem `\` no final |
| `FINALIDADE`, `REFERENCIA` | não | texto da autorização (há um padrão) |
| `VARREDURA` | não | `1` liga o auditor de rede neste computador (use em um ou dois por rede) |

Uma propriedade inválida cancela a instalação inteira (código 1603) e nada fica
instalado. O registro detalhado sai com `/l*v instalacao.log`.

### Intune

Em **Apps > Windows > Adicionar > Aplicativo de linha de negócios**, envie o
.msi e preencha em **Argumentos da linha de comando** as propriedades acima
(`SERVIDOR=... CLIENTE=... ...`). Atribua como **Obrigatório** ao grupo de
dispositivos.

### GPO (Instalação de software)

A instalação por GPO não aceita propriedades na linha de comando. Faça assim:

1. Copie o .msi para um compartilhamento que os computadores leiam e crie a GPO
   em **Configuração do computador > Políticas > Configurações de software >
   Instalação de software > Novo pacote** (Atribuído).
2. Distribua a configuração como arquivo, na mesma GPO: **Configuração do
   computador > Preferências > Configurações do Windows > Arquivos**, copiando
   `organizacao.json` para `C:\ProgramData\BergaSentinel\organizacao.json`:

        {
          "servidor": "agentes.empresa.local",
          "cliente": "UUID-DO-CLIENTE",
          "ca_sha256": "SHA256-DA-CA",
          "pasta": "\\\\arquivos\\sentinel",
          "responsavel": "Nome do responsável",
          "validade": "2027-12-31",
          "finalidade": "Auditoria de segurança dos computadores da organização",
          "referencia": "Contrato 2026-01",
          "varredura": false
        }

A tarefa lê esse arquivo a cada execução; enquanto ele não existir, ela só
registra "aguardando organizacao.json" e não coleta nada.

## 2. Assinar os pedidos (em lote)

Depois que os computadores rodaram uma vez (até 15 minutos), a pasta `pedidos`
tem um `<agent_id>.json` e um `<agent_id>.csr` por computador. Na máquina
offline da CA (veja `docs/MTLS_PRODUCTION_CA.md`), com acesso à pasta ou a uma
cópia dela:

    python -m berga_sentinel.backend.production_ca sign-agents --ca-dir E:\sentinel-mtls-ca `
      --requests-dir \\arquivos\sentinel\pedidos --output \\arquivos\sentinel\assinados\lote-2026-12-10 --days 365

Todos os pedidos são conferidos antes da primeira assinatura: um pedido
inválido cancela o lote inteiro. Os pedidos assinados vão para
`pedidos\processados`, então o próximo lote só pega os novos. A pasta do lote
recebe um certificado público por computador, `enrollment.json` e `ca.pem`.

## 3. Registrar no servidor

Leve a pasta do lote para o servidor (só arquivos públicos) e registre:

    sudo install -d -o berga -g berga -m 0700 /var/lib/berga/lote
    sudo cp lote-2026-12-10/* /var/lib/berga/lote/ && sudo chown berga:berga /var/lib/berga/lote/*
    sudo -u berga /usr/bin/python3 /var/lib/berga/sentinel/launch.py registry register-signed --signed-dir /var/lib/berga/lote
    printf 'APPLY REGISTRY\n' | sudo -u berga /usr/bin/python3 /var/lib/berga/sentinel/launch.py registry --apply \
      register-signed --signed-dir /var/lib/berga/lote

O primeiro comando só mostra quantos agentes entram. Rodar de novo o mesmo lote
não muda nada. Na próxima execução da tarefa cada computador instala o seu
certificado e passa a aparecer no painel.

## 4. Conferir num computador

    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Berga Sentinel\BergaSentinel.ps1" -Acao Estado
    Get-Content C:\ProgramData\BergaSentinel\logs\tarefa.log -Tail 20

O estado mostra se a configuração existe, o `agent_id`, se há pedido pendente,
o thumbprint do certificado e a tarefa (usuário `SYSTEM`). Para rodar na hora,
sem esperar os 15 minutos: `Start-ScheduledTask -TaskName "Berga Sentinel"`.

## Renovação do certificado

Os certificados valem até 397 dias. A partir de 30 dias antes do vencimento a
tarefa gera sozinha uma chave nova e um pedido novo na pasta `pedidos` (o log
mostra `renovacao em andamento`); enquanto isso o agente continua enviando com
o certificado atual. Assine e registre esse lote como nos passos 2 e 3, numa
pasta de lote nova (por exemplo `assinados\lote-2`): o servidor passa a
aceitar os dois certificados e o agente troca para o novo sozinho na execução
seguinte. Confira com `registry list` que o agente tem duas credenciais e,
depois que o painel mostrar coletas novas, desative a antiga com
`registry --apply disable --fingerprint SHA256_ANTIGO` (o SHA-256 antigo está
no `enrollment.json` do lote anterior).

Esse fluxo é testado a cada mudança no laboratório do .msi no CI
(`tests/agent_msi_windows_lab.py`), com o .msi real, a tarefa como SYSTEM e
envio por mTLS.

## Entrega manual (sem pasta de cadastro)

Sem `PASTA`, o pedido fica em `C:\ProgramData\BergaSentinel\pedido\`. Copie o
`.json` e o `.csr` para a pasta de pedidos da CA, assine, registre, e coloque o
`<agent_id>.pem` e a `ca.pem` em `C:\ProgramData\BergaSentinel\entrada\`.

## Assinatura do pacote

O .msi e o script do agente são assinados pela CA de assinatura de código
privada do Sentinel (`docs/CODE_SIGNING.md`). O Windows só reconhece essa
assinatura onde o TI instalou, por GPO ou Intune, os certificados
`BergaSentinel-CodeSigning-Root.cer` (Autoridades de Certificação Raiz
Confiáveis) e `BergaSentinel-CodeSigning-Publisher.cer` (Fornecedores
Confiáveis), entregues junto com o pacote. Para conferir um arquivo:

    powershell -ExecutionPolicy Bypass -File CodeSigning.ps1 -Action Verify -RootCer BergaSentinel-CodeSigning-Root.cer -Path BergaSentinel-Agent-0.2.0rc1-x64.msi

## Desinstalar

    msiexec /x BergaSentinel-Agent-0.2.0rc1-x64.msi /qn

Sai a tarefa e `C:\Program Files\Berga Sentinel`. Ficam a identidade, o
certificado e a fila em `C:\ProgramData\BergaSentinel`, para uma reinstalação
continuar como o mesmo computador. Para apagar tudo, desative o agente no
servidor (guia do servidor, seção 13) e apague essa pasta.

## O que mudou em relação à instalação manual

O agente instalado pelo .msi é o mesmo agente, com a mesma coleta, fila
cifrada e envio. O .msi automatiza o que antes era manual: Python, tarefa
agendada, chave e pedido de certificado, instalação da CA e do certificado e o
`agent.json`. A instalação manual (`docs/INSTALLATION_OPERATIONS.md`) continua
valendo.

## Como foi comprovado

O laboratório `tests/agent_msi_windows_lab.py` roda no CI num Windows limpo:
gera o .msi assinado, confere a assinatura, recusa uma propriedade inválida sem
deixar nada, instala em silêncio, roda a tarefa real como SYSTEM, assina os
pedidos com `--requests-dir`, registra com `register-signed`, e comprova o envio
de um snapshot por mTLS (chave CNG do SYSTEM) para o serviço de ingestão real,
que grava o snapshot. Por fim desinstala e confere o que sai e o que fica.
