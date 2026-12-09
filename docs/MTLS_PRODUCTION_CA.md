# CA de produção do mTLS dos agentes

A PKI de `lab/mtls` (`mtls_lab.pki`) é descartável: nasce no próprio servidor e
vale 30 dias. Para produção, use `berga_sentinel.backend.production_ca`. Ela é
separada da CA de assinatura de código (docs/CODE_SIGNING.md): perder uma não
compromete a outra.

## Regras

- A chave raiz (`ca.key.pem`) só existe em mídia offline cifrada. Nunca vai para o
  repositório, o chat, o servidor, a nuvem ou uma máquina ligada à rede.
- Só `ca.pem` (público) sai da mídia: vai para o NGINX (`ssl_client_certificate`)
  e para os agentes.
- O servidor gera a própria chave e entrega só o CSR. Os agentes geram chave CNG
  não exportável e entregam só o CSR.
- Raiz RSA 4096, 10 anos, `pathlen 0`. Servidor e agentes são assinados direto pela
  raiz, porque o NGINX verifica com `ssl_verify_depth 1`. Certificados finais valem
  no máximo 397 dias.

## Material

- Dois pendrives cifrados com BitLocker To Go (senhas diferentes da senha da raiz):
  o principal e a cópia, guardados em lugares diferentes.
- Uma máquina com Wi-Fi e cabo desligados durante a operação, com Python e o pacote
  `berga-sentinel[backend-mtls]` instalados antes de desconectar.
- A senha da raiz (16 caracteres ou mais) num cofre de senhas ou em papel no cofre,
  nunca num arquivo do pendrive.

## 1. Criar a raiz (uma vez)

Com a rede desligada e o pendrive principal em `E:`:

    python -m berga_sentinel.backend.production_ca new-root --output E:\sentinel-mtls-ca

Recomendado: limite a raiz ao seu domínio com `--permit-dns` (repita para cada
sufixo), por exemplo `--permit-dns sentinel.cliente.com.br`. A raiz ganha uma
extensão NameConstraints crítica: mesmo com a chave roubada, ela não consegue
emitir um certificado aceito para outro site nas máquinas que confiam nela, e o
`sign-server` recusa nomes fora do sufixo. Os certificados dos agentes
(`CN=berga-agent-<uuid>`, sem SAN) continuam funcionando. Provado com OpenSSL
(o mesmo do NGINX) em `tests/test_production_ca.py`; a validação do Schannel do
Windows com a raiz restrita ainda não foi homologada. Uma raiz já criada não
ganha a restrição: seria preciso criar outra e trocar servidor e agentes.

A senha é pedida duas vezes e não aparece na tela. A pasta não pode existir. Saem
`ca.pem`, `ca.key.pem` (cifrada) e `authority.json` (fingerprint SHA-256 e
validade). Copie a pasta inteira para o segundo pendrive e confira o fingerprint de
`authority.json` nas duas cópias. Anote o fingerprint fora da mídia: é com ele que
se confere o `ca.pem` instalado no servidor.

## 2. Certificado do servidor

No servidor (a chave fica nele, 0600, dono root):

    sudo openssl req -new -newkey rsa:3072 -nodes \
      -keyout /etc/berga-sentinel/tls/server.key.pem \
      -out /root/server.csr -subj "/CN=sentinel.SEU-DOMINIO"

Leve só `server.csr` para a máquina offline e assine:

    python -m berga_sentinel.backend.production_ca sign-server --ca-dir E:\sentinel-mtls-ca `
      --csr server.csr --server-name sentinel.SEU-DOMINIO --output server.pem

O nome do CSR é ignorado: o certificado só leva o `--server-name`. Leve de volta
`server.pem` e `ca.pem`.

## 3. Certificados dos agentes

Cada endpoint gera chave e CSR com `lab/mtls/Create-ClientRequest.ps1`. O manifesto
é o mesmo do `enroll-batch` (docs/INSTALLATION_OPERATIONS.md). Na máquina offline:

    python -m berga_sentinel.backend.production_ca sign-agents --ca-dir E:\sentinel-mtls-ca `
      --manifest manifest.json --output assinados --days 365

Ou assina todos, ou nenhum. A pasta `assinados` recebe `<agent_id>.pem` e
`enrollment.json` (thumbprint e fingerprint, sem nada secreto). Esta etapa não
precisa do banco do servidor. No servidor, registre cada certificado público:

    python -m berga_sentinel.backend.registry --database BANCO --apply register \
      --certificate assinados/<agent_id>.pem --client-id ... --endpoint-id ... --agent-id ...

O `enroll-batch` continua valendo para quem mantém banco e CA na mesma máquina
administrativa, mas com CA offline o caminho é `sign-agents` + `register`.

## Revogação e perda

- Endpoint comprometido: `registry --apply disable`; o backend recusa na hora.
- Pendrive principal perdido: use a cópia; a chave continua cifrada pela senha.
- Senha da raiz ou as duas cópias comprometidas: crie uma raiz nova, troque o
  `ca.pem` do NGINX e dos agentes e reemita tudo.
