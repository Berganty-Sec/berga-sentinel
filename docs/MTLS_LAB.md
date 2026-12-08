# Fase 2A — laboratório HTTPS/mTLS Ubuntu + Windows

Para executar as duas máquinas no PC Windows com Host-only e NAT separado, use
[o guia VirtualBox](VIRTUALBOX_LAB.md). Scripts agora têm prévia por padrão,
`--apply` e confirmação textual no console antes de mudanças.

## Escopo e confiança

PoC separada do backend de ingestão. O único endpoint é `GET /lab/mtls-probe`,
com resposta fictícia `{"status":"mtls_lab_ok","client":"client-a"}` (ou client-b).
Não há SQLite, snapshots, coleta, scanners, enrollment definitivo, heartbeat,
fila, comandos remotos ou integração com Core neste laboratório.

Arquitetura: Windows WinHTTP/Schannel → HTTPS/mTLS → NGINX → socket Unix protegido
→ FastAPI de prova. O processo Python aceita somente AF_UNIX via systemd; a API
da Fase 1 não é importada nem iniciada. Não substituir a fábrica por `backend.api`.

NGINX valida cadeia e validade do certificado de cliente contra a CA temporária.
O probe autoriza o SHA-256 exato do certificado contra uma lista de dois aliases
fictícios e verifica validade/EKU. Um certificado assinado pela CA mas não cadastrado
é rejeitado. O endpoint NÃO verifica sozinho a negociação TLS: confia nos headers
que NGINX substitui, recebidos somente pelo socket Unix. Quem controla o socket ou
o usuário/grupo privilegiado do gateway controla essa fronteira. Não servi-lo por TCP.

O cliente Windows usa thumbprint SHA-1 apenas como identificador de lookup exato
no store; a assinatura dos certificados e a autorização do backend usam SHA-256.
Não são utilizados hostname real, nome de usuário, SID, hardware ou inventário.

## Dependências

- Ubuntu Server 24.04 LTS: Python 3.12, python3-venv, UFW, NGINX, OpenSSL.
- Extras `mtls-lab`: FastAPI, cryptography >=43,<46 e Uvicorn.
- Extras `mtls-lab-test`: FastAPI, cryptography e HTTPX para ASGI em memória.
- VM Windows 11: Python 3.10+ de arquitetura compatível, Windows PowerShell 5.1,
  CertEnroll COM, certreq, Crypt32, NCrypt, WinHTTP/Schannel já presentes no Windows.
- Sem pywin32, PFX, chave PEM importada ou instalação de CA permanente.

As chaves RSA têm 2048 bits e certificados de folhas duram sete dias; a CA dura 30.
A CA é criptografada com senha digitada interativamente. Chaves PEM de servidor e
clientes fictícios de teste são exportáveis e protegidas por diretório/permissões;
**não são o método de provisionamento Windows**. A VM gera outra chave CNG local
não exportável, envia CSR e recebe somente certificado público.

## Preparação da rede

Usar notebook dedicado e VM em rede local isolada/autorizada (bridge ou equivalente
com conectividade direta). Não configurar NAT/port-forward no roteador ou hipervisor,
não usar IP público, VPN pública ou túnel reverso. NGINX só escuta no IPv4 RFC1918
selecionado. Não existe listener IPv6 nesta configuração; UFW deve continuar cobrindo
IPv6 com entrada negada. Revise serviços e regras já existentes.

Reserve o nome **fictício** `sentinel.lab.test` e associe-o ao IP privado do notebook
no DNS do laboratório ou no hosts da VM. Os IPs abaixo são EXEMPLOS, não dados lidos
da máquina. Substitua antes de executar:

```bash
LAB_INTERFACE=enp1s0
LAB_SERVER_IP=192.168.56.10
LAB_LAN_CIDR=192.168.56.0/24
LAB_ADMIN_CIDR=192.168.56.1/32
```

`LAB_ADMIN_CIDR` identifica somente a origem autorizada de SSH. Faça configuração
de firewall preferencialmente no console físico para evitar perda de acesso.

## Ubuntu: instalação MANUAL

Nenhum comando abaixo foi executado no notebook. Revise scripts antes de executá-los.
Transfira apenas código e templates revisados; não copie `.git`, `.test-tmp`, venvs,
logs, bancos, snapshots ou chaves do computador principal. Não é necessário push.
Coloque a cópia do código em `/opt/berga-mtls-lab`, propriedade de root, sem escrita
para `berga-lab`/`www-data`. Use LF nos scripts; há regras em `.gitattributes`.

1. Instale os pré-requisitos que não abrem o serviço HTTPS:

```bash
sudo apt update
sudo apt install python3 python3-venv ufw openssl
```

2. Aplique firewall ANTES de instalar/iniciar NGINX. O script recusa regras UFW
preexistentes e nunca faz reset. Se houver regras, revise-as manualmente em vez
de contornar a recusa. Garanta que não exista allow amplo para 443/80/8000.

```bash
sudo bash /opt/berga-mtls-lab/lab/mtls/prepare-firewall.sh \
  "$LAB_INTERFACE" "$LAB_LAN_CIDR" "$LAB_ADMIN_CIDR" --apply
sudo ufw status verbose
sudo apt install nginx
sudo systemctl stop nginx
```

A instalação do pacote pode iniciar NGINX com o site padrão em 80; o firewall já
deve bloquear essa porta de toda a rede. Não há regra de abertura de 80. Em notebook
dedicado, remova apenas o link do site padrão, após confirmar seu destino:

```bash
readlink /etc/nginx/sites-enabled/default
# Somente se o destino for /etc/nginx/sites-available/default:
sudo unlink /etc/nginx/sites-enabled/default
```

3. Crie o ambiente do serviço. Não instale dependências como usuário de serviço:

```bash
sudo python3 -m venv /opt/berga-mtls-lab/.venv
sudo /opt/berga-mtls-lab/.venv/bin/python -m pip install '/opt/berga-mtls-lab[mtls-lab]'
```

4. Gere certificados NO notebook, fora do código. Use uma senha temporária de pelo
menos 12 caracteres; não a coloque no comando. O diretório não pode existir:

```bash
sudo /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.mtls_lab.pki generate \
  --output /root/berga-mtls-pki --server-name sentinel.lab.test
```

Não usar `--server-ip`: o teste negativo por hostname precisa de certificado válido
somente para o nome DNS. A ferramenta aceita SAN de IP privado opcional, mas ele
mudaria a expectativa desse teste. A senha de CA não é necessária para iniciar NGINX.

5. Renderize a configuração a partir dos parâmetros privados revisados:

```bash
sudo /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.mtls_lab.deployment \
  --template /opt/berga-mtls-lab/lab/mtls/nginx.conf.template \
  --output /root/berga-mtls-nginx.conf \
  --server-ip "$LAB_SERVER_IP" --lan-cidr "$LAB_LAN_CIDR" \
  --server-name sentinel.lab.test
sudo cat /root/berga-mtls-nginx.conf
sudo bash /opt/berga-mtls-lab/lab/mtls/install-ubuntu.sh \
  /opt/berga-mtls-lab /root/berga-mtls-pki /root/berga-mtls-nginx.conf --apply
```

O instalador apenas cria o usuário isolado e copia arquivos. Não copia a chave da CA
ou chaves de clientes para NGINX; não habilita/inicia serviços. Recusa sobrescrever
arquivos divergentes; repetição idêntica não altera arquivos nem serviços. `nginx -t`
valida o conjunto real, incluindo eventuais outros sites.

6. Revise configuração completa e inicie explicitamente apenas o laboratório:

```bash
sudo nginx -t
sudo systemctl start berga-mtls-lab
sudo systemctl start nginx
sudo systemctl status berga-mtls-lab --no-pager
sudo ss -ltnp
sudo ss -lxnp
sudo ufw status verbose
```

Critério: serviço FastAPI só no Unix socket; nenhum 8000/8080 público; HTTPS só no
IP privado escolhido. `ss` inspeciona listeners locais, não faz scan. Não divulgar
essas saídas em repositórios, pois podem conter informação operacional real.
Não executar `systemctl enable` até aprovar todos os testes; não foi automatizado.

## VM Windows: chave local CNG e certificado

1. Use uma VM descartável e conta padrão dedicada. Sincronize o relógio com uma
fonte aprovada. Prepare Python e copie apenas código/scripts do laboratório.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install '.[mtls-lab-test]'
```

2. Transfira somente `ca.pem` por canal administrativo seguro. Compare seu SHA-256
por um canal independente, antes de confiar nela:

```bash
# Notebook, comparação local, não versionar saída:
sudo sha256sum /root/berga-mtls-pki/ca.pem
```

```powershell
Get-FileHash -Algorithm SHA256 .\lab-artifacts\ca.pem
Import-Certificate -FilePath .\lab-artifacts\ca.pem -CertStoreLocation Cert:\CurrentUser\Root
```

Isso altera confiança de TLS para o usuário da VM. Não importar no computador
principal nem em máquina de produção. Não transferir `ca.key.pem` para Windows.

3. Configure `sentinel.lab.test` no hosts da VM (edição administrativa pontual) ou
DNS autorizado. Exemplo fictício: `192.168.56.10 sentinel.lab.test`. A coleta e o
probe não exigem elevação. Não desabilitar validação TLS para contornar DNS.

4. Crie duas chaves/CSRs, manualmente, no MESMO usuário que fará o probe:

```powershell
New-Item -ItemType Directory -Force .\lab-artifacts | Out-Null
.\lab\mtls\Create-ClientRequest.ps1 -Client client-a -Output .\lab-artifacts\client-a.csr
.\lab\mtls\Create-ClientRequest.ps1 -Client client-b -Output .\lab-artifacts\client-b.csr
```

O script usa CertEnroll, RSA/SHA-256, Microsoft Software Key Storage Provider,
CurrentUser e `ExportPolicy=0`. Não usa `Export-PfxCertificate`. Respeite a política
de execução PowerShell da VM; não use bypass de política corporativa.

5. Transfira SOMENTE os CSRs para o operador do notebook e assine cada um:

```bash
sudo /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.mtls_lab.pki sign-csr \
  --pki /root/berga-mtls-pki --csr /root/client-a.csr \
  --client client-a --output /root/client-a-issued.pem
sudo /opt/berga-mtls-lab/.venv/bin/python -m berga_sentinel.mtls_lab.pki sign-csr \
  --pki /root/berga-mtls-pki --csr /root/client-b.csr \
  --client client-b --output /root/client-b-issued.pem
```

A ferramenta confirma assinatura do CSR e ignora assunto/extensões solicitados,
atribuindo somente alias fictício, `CA=False` e `clientAuth`. Não demonstra
não-exportabilidade da chave remota; essa propriedade é verificada na VM.

`sign-csr` aceita o CSR como o Windows o produz: BOM UTF-8, UTF-16 (redirecionamento
do PowerShell 5), CRLF, linha em branco antes do `END`, rótulo `NEW CERTIFICATE
REQUEST` do `certreq` ou DER puro. Só a moldura é tolerada: exatamente um bloco,
base64 estrito e assinatura válida continuam obrigatórios. Não é mais preciso
normalizar o PEM à mão antes de assinar.

6. Na configuração `/etc/berga-mtls-lab/allowed-clients.json`, substitua os dois
fingerprints SHA-256 PEM originais pelos fingerprints impressos dos certificados
emitidos para as chaves CNG. Preserve JSON com fingerprint minúsculo de 64 caracteres
como chave e alias `client-a`/`client-b` como valor. Não coloque essa configuração
real no código. Use `sudoedit`, depois reinicie SOMENTE o serviço de prova:

```bash
sudoedit /etc/berga-mtls-lab/allowed-clients.json
sudo systemctl restart berga-mtls-lab
```

7. Transfira os certificados públicos emitidos de volta e aceite as respostas:

```powershell
.\lab\mtls\Install-ClientCertificate.ps1 -Client client-a -Certificate .\lab-artifacts\client-a-issued.pem
.\lab\mtls\Install-ClientCertificate.ps1 -Client client-b -Certificate .\lab-artifacts\client-b-issued.pem
$LabCertA = Get-ChildItem Cert:\CurrentUser\My | Where-Object Subject -eq 'CN=berga-lab-client-a'
$LabCertB = Get-ChildItem Cert:\CurrentUser\My | Where-Object Subject -eq 'CN=berga-lab-client-b'
if (@($LabCertA).Count -ne 1 -or @($LabCertB).Count -ne 1) { throw 'Ambiguous lab certificates; inspect manually.' }
```

`certreq -user -accept` vincula resposta à solicitação pendente e chave existente.
O script verifica `HasPrivateKey`, `RSACng` e política de exportação igual a zero.
Thumbprints ficam apenas no ambiente local; não publicar saídas do store.

## Teste real explícito — notebook e VM

Executar somente após instalar/configurar e autorizar o laboratório. Nenhum comando
abaixo coleta inventário ou chama ingestão. Não usar curl `-k` ou `--insecure`.

```powershell
.\.venv\Scripts\python.exe -m berga_sentinel.mtls_lab.windows_probe --authorized-lab-run `
  --url https://sentinel.lab.test/lab/mtls-probe --thumbprint $LabCertA.Thumbprint
.\.venv\Scripts\python.exe -m berga_sentinel.mtls_lab.windows_probe --authorized-lab-run `
  --url https://sentinel.lab.test/lab/mtls-probe --thumbprint $LabCertB.Thumbprint
```

Esperado: `mtls_lab_ok` com alias correspondente. WinHTTP seleciona certificado
exato, exige chave CNG não exportável, usa TLS 1.2 explícito para compatibilidade,
NO_PROXY, timeouts e resposta limitada. Redirecionamento, cookies e autenticação
HTTP automática ficam desabilitados. Nenhum flag ignora erros de certificado.
Schannel valida nome, cadeia e validade usando confiança provisionada no usuário.

| Caso | Procedimento | Aprovação |
| --- | --- | --- |
| Sem certificado | `curl.exe --cacert .\lab-artifacts\ca.pem https://sentinel.lab.test/lab/mtls-probe` sem --cert | Falha TLS ou rejeição HTTP, nunca 200 |
| Alias A e B | Dois probes WinHTTP acima | 200 e alias correto |
| Certificado válido não autorizado | Retire temporariamente fingerprint B da allowlist e reinicie probe | B falha com 403; A continua; restaure depois |
| CA errada de cliente | Certificados da segunda PKI fictícia em teste automatizado; para VM, emitir/importar certificado de outra CA sem autorizá-la no NGINX | Falha TLS/rejeição, nunca 200 |
| Hostname errado | curl com `--resolve wrong.lab.test:443:IP_PRIVADO` e URL wrong.lab.test, usando --cacert correta | Verificação TLS falha antes do probe |
| CA do servidor não confiável | Usuário/VM descartável sem a raiz do lab ou --cacert com outra CA | Falha de confiança, nunca fallback |
| Caminho de ingestão | Cliente de laboratório válido solicita /v1/snapshots | 404; nenhum snapshot persistido |
| Origem fora da LAN autorizada | Tentativa explícita a partir de outra rede de laboratório autorizada | Firewall bloqueia; não ampliar regras para fazê-la funcionar |

Para certificado errado/expirado, os testes em memória já cobrem negociação. Testes
entre máquinas devem respeitar relógios reais; não alterar a data do host para
forçar expiração. Não interpretar todo erro como prova de mTLS: confirme primeiro
o caso positivo e depois mude exatamente uma condição.

## Aprovação, resultados e limitações

Validação automatizada no ambiente de desenvolvimento: **178 testes executados,
177 aprovados, 1 ignorado, zero erros/falhas**. São 20 testes novos desta fase.
O ignorado é o teste de rede real já existente; variáveis de autorização ficaram
ausentes e guardas bloquearam conexões externas/subprocessos reais. Python 3.14,
cryptography 45.0.7, FastAPI 0.142.4 e HTTPX 0.28.1 foram utilizados.
Os dois scripts PowerShell passaram no parser sem execução. A negociação WinHTTP,
criação real de chave CNG, scripts Bash e configuração efetiva NGINX/UFW/systemd
não foram executados neste ambiente; permanecem pendentes no notebook/VM.
Python 3.10/3.12 e Windows 10 também exigem validação adicional da matriz.

Aprovação exige dois sucessos WinHTTP com chave CNG, negativos TLS/allowlist, NGINX
validado no Ubuntu, bind privado, UFW restrito e ausência de listeners da ingestão.
Testes ASGI verificam autorização e isolamento; `ssl.MemoryBIO` verifica TLS real
em memória. Nenhum deles substitui validação WinHTTP/Schannel e NGINX nas máquinas.

CA temporária, emissão manual e allowlist estática não são enrollment definitivo.
Sem CRL/OCSP, renovação ou revogação PKI implementada; retirar da allowlist é
bloqueio de autorização do probe, não revogação de certificado. Não há atestação
TPM, proteção contra administrador comprometido ou detecção confiável de clones.
CNG não exportável reduz exportação por API, mas não impede abuso da chave por
processo autorizado nem restauração/clonagem completa de VM. Logs críticos NGINX
ainda podem conter metadados de rede: manter acesso restrito e não versioná-los.

## Encerramento do laboratório

No Ubuntu, parar explicitamente `berga-mtls-lab` e NGINX quando terminar; remover
somente as regras UFW específicas do laboratório após revisão. Não resetar firewall.
Eliminar chaves de teste/CA e backups pelo procedimento local aprovado.
Na VM, remover somente os certificados e raiz temporária identificados exatamente
por thumbprint, nunca toda a store. Remover também contêineres CNG de laboratório
por nome exato após verificar ausência de uso; remover o certificado sozinho pode
deixar chave órfã. Reverter o hosts e destruir a VM descartável é alternativa segura.
Não manter a raiz temporária confiável após o encerramento.

## Referências das APIs utilizadas

- [WinHTTP: certificados de cliente, opções e limites](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags).
- [CertEnroll: política de exportação](https://learn.microsoft.com/en-us/windows/win32/api/certenroll/ne-certenroll-x509privatekeyexportflags).
- [certreq: aceitar resposta e vincular chave](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1).
- [NGINX: verificação mTLS e certificado encaminhado](https://nginx.org/en/docs/http/ngx_http_ssl_module.html).
