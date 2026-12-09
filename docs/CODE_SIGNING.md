# Assinatura de código com CA própria do Sentinel

Este guia mostra como assinar o instalador e os binários do Sentinel sem comprar
um certificado comercial, usando uma CA de assinatura própria. Serve para pilotos
e para clientes cujo TI gerencia as máquinas (GPO ou Intune).

**Limite:** esta CA não é reconhecida publicamente. Ela só vale nas máquinas onde
o administrador do cliente instala o certificado raiz de propósito. Numa máquina
sem gestão, o Windows trata o instalador como de editor desconhecido, e o
SmartScreen pode avisar sobre arquivos baixados pelo navegador. Para venda ampla
ainda é preciso um certificado comercial (OV ou EV) ou um serviço de assinatura
pública. Nada aqui desliga ou contorna SmartScreen, Defender, Smart App Control
ou a política de execução do PowerShell.

## O que existe

- `packaging/CodeSigning.ps1`: cria a CA, assina, verifica, confere o
  `SHA256SUMS.txt` e instala ou remove a confiança numa máquina.
- `packaging/build-distributions.py`: com as quatro opções `--codesign-*`, assina
  `SentinelAgentService.exe`, `NativeService.dll`, os scripts `.ps1` do pacote e
  o instalador EXE, e verifica cada um contra a raiz fixada. Sem nenhuma delas, o
  build continua sem assinatura. Com só parte delas, o build para.
- `tests/codesign_windows_lab.py`: roda no CI Windows e prova o fluxo completo.

## 1. Criar a CA de assinatura (uma vez, máquina offline)

A CA de assinatura é separada da CA do mTLS. Use uma máquina Windows desligada
da rede, de preferência dedicada a isso. Crie dois arquivos de senha com pelo
menos 16 caracteres, um para a raiz e outro para o certificado de assinatura.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\CodeSigning.ps1 `
  -Action NewAuthority -OutDir E:\sentinel-codesign `
  -RootPasswordFile E:\root.pw -SigningPasswordFile E:\sign.pw
```

O comando gera:

| Arquivo | Para quem | Guarda |
|---|---|---|
| `sentinel-codesign-root.cer` | Clientes | Público |
| `sentinel-codesign-publisher.cer` | Clientes | Público |
| `sentinel-codesign.pfx` | Quem gera o build | Secreto, com senha |
| `sentinel-codesign-root.OFFLINE.pfx` | Ninguém no dia a dia | Secreto, offline, cofre |
| `authority.json` | Registro | Thumbprints e validade |

A raiz leva a EKU de assinatura de código (1.3.6.1.5.5.7.3.3). Instalada em
Autoridades Raiz Confiáveis, ela só vale para assinatura: o Windows recusa um
certificado TLS emitido por ela (`NotValidForUsage`), o que o laboratório de CI
`tests/codesign_windows_lab.py` confere. Raízes criadas antes dessa mudança não
têm a EKU; para ganhar a restrição, crie uma autoridade nova.

As chaves não ficam no repositório de certificados do Windows: só existem dentro
dos `.pfx` protegidos por senha. A raiz vale 10 anos e o certificado de
assinatura vale 3 (`-SigningYears` muda isso). Guarde o `.OFFLINE.pfx` e a senha
da raiz fora da máquina de build, por exemplo num pendrive cifrado num cofre.

## 2. Assinar o build

```powershell
python packaging\build-distributions.py --out dist --python-base <CPython 3.12> `
  --linux-wheelhouse <wheels> `
  --codesign-pfx E:\sentinel-codesign.pfx --codesign-password-file E:\sign.pw `
  --codesign-root-cer E:\sentinel-codesign-root.cer `
  --codesign-publisher-cer E:\sentinel-codesign-publisher.cer `
  --timestamp-url http://timestamp.digicert.com
```

O carimbo de tempo (`--timestamp-url`) é opcional, mas recomendado: sem ele, a
assinatura deixa de valer quando o certificado de assinatura vence. O build
copia os dois `.cer` públicos para a pasta de saída e os inclui no
`SHA256SUMS.txt`. O `DISTRIBUTION.json` informa que o EXE foi assinado pela CA
privada do Sentinel.

Para assinar arquivos avulsos:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\CodeSigning.ps1 `
  -Action Sign -SigningPfx E:\sentinel-codesign.pfx -SigningPasswordFile E:\sign.pw `
  -RootCer E:\sentinel-codesign-root.cer -Path .\arquivo.exe
```

## 3. Publicar o hash de cada release

Publique o conteúdo do `SHA256SUMS.txt` num canal diferente do download, por
exemplo nas notas do release no GitHub ou no e-mail ao cliente. Publique também
os thumbprints de `authority.json`. Assim o cliente confere o arquivo mesmo
antes de confiar na CA.

## 4. O que o TI do cliente faz

### Conferir o download

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File CodeSigning.ps1 -Action VerifySums -Sums .\SHA256SUMS.txt
Get-FileHash .\BergaSentinel-Agent-0.2.0rc1-x64.exe -Algorithm SHA256
```

Antes de instalar, o TI compara o thumbprint do `sentinel-codesign-root.cer`
com o valor publicado pela Berga CyberSec:

```powershell
(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 .\sentinel-codesign-root.cer).Thumbprint
```

### Confiar na CA em toda a frota (GPO)

No Gerenciamento de Política de Grupo, edite um GPO ligado às máquinas que vão
receber o agente:

1. Configuração do Computador > Políticas > Configurações do Windows >
   Configurações de Segurança > Políticas de Chave Pública.
2. Em **Autoridades de Certificação Raiz Confiáveis**, importe
   `sentinel-codesign-root.cer`.
3. Em **Editores Confiáveis**, importe `sentinel-codesign-publisher.cer`.

O passo 3 só é necessário onde a política do PowerShell é `AllSigned` ou onde
há regras de controle de aplicativos por editor.

### Confiar na CA em toda a frota (Intune)

1. Dispositivos > Configuração > Criar > Windows 10 e posterior > Modelos >
   **Certificado confiável**. Envie `sentinel-codesign-root.cer` com destino
   "Repositório de certificados do computador - Raiz".
2. Para Editores Confiáveis, use um perfil personalizado com o CSP
   `RootCATrustedCertificates` no caminho
   `./Device/Vendor/MSFT/RootCATrustedCertificates/TrustedPublisher/<thumbprint>/EncodedCertificate`,
   com o `.cer` do editor em Base64.

### Uma máquina só

Como administrador:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File CodeSigning.ps1 -Action Trust `
  -RootCer .\sentinel-codesign-root.cer -PublisherCer .\sentinel-codesign-publisher.cer
```

`-Action Untrust` com os mesmos arquivos remove a confiança.

### Conferir a assinatura

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File CodeSigning.ps1 -Action Verify -RequireTrusted `
  -RootCer .\sentinel-codesign-root.cer -Path .\BergaSentinel-Agent-0.2.0rc1-x64.exe
Get-AuthenticodeSignature .\BergaSentinel-Agent-0.2.0rc1-x64.exe
```

Depois que a raiz está instalada, `Get-AuthenticodeSignature` mostra `Valid` e
`signtool verify /pa` aceita o arquivo. Um arquivo alterado mostra
`HashMismatch` e é recusado. Sem `-RequireTrusted`, o `Verify` confere a
assinatura contra a raiz fixada mesmo numa máquina que ainda não confia nela.

## 5. Renovar e revogar

- Antes de o certificado de assinatura vencer, gere outro a partir da raiz
  offline e distribua o novo `.cer` de editor. Os builds com carimbo de tempo
  continuam válidos.
- Se o `.pfx` de assinatura vazar, pare de usá-lo, avise os clientes para
  remover o `.cer` de editor e coloque o thumbprint dele em **Certificados Não
  Confiáveis** pelo mesmo GPO. Esta CA não publica CRL.
- Se a raiz vazar, todos os clientes removem a raiz e você cria uma CA nova.

## O que o CI prova

`tests/codesign_windows_lab.py` roda nos quatro jobs Windows do CI. Ele cria
duas CAs descartáveis, assina um EXE, uma DLL e um script e confere:

- arquivo sem assinatura é recusado;
- EXE e script alterados depois de assinados dão `HashMismatch`;
- arquivo assinado por outra CA é recusado, e o `Sign` recusa um `.pfx` de outra raiz;
- `SHA256SUMS.txt` aceita os arquivos certos e recusa um alterado;
- sem a raiz instalada a assinatura não é `Valid`; com a raiz instalada é
  `Valid` no PowerShell e no `signtool verify /pa`;
- com `AllSigned`, só o script assinado roda;
- a confiança é removida no fim e nenhuma chave fica no repositório.

## Alternativas pagas para venda ampla

- Certificado OV ou EV de uma CA comercial, em token ou HSM.
- Microsoft Artifact Signing (antigo Trusted Signing): em dezembro de 2026, o
  certificado de confiança pública só é oferecido a empresas de alguns países
  (EUA, Canadá, União Europeia, Reino Unido e outros) e a pessoas físicas dos
  EUA e do Canadá. O Brasil não está na lista.
