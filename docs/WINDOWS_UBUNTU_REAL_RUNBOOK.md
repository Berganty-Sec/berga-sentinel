# Ensaio Windows → Ubuntu: uma coleta, um POST, um registro

Preparado em 11/10/2026. **Nenhum comando de rede, coleta, serviço ou servidor
abaixo foi executado.** O Git e suas alterações anteriores foram preservados.
Os blocos de rede e início de serviço só devem ser executados após autorização.

Conferidos os `--help` reais do agente/probe e a sintaxe PowerShell/Python.
As duas consultas foram executadas com SQLite fictício: vínculo/correlação
aceitos e digest divergente rejeitado. Isso não verifica o servidor real.

## 0. Pré-requisitos: não prosseguir sem confirmação

- Ubuntu já provisionado em `/opt/berga-mtls-lab`, com venv, NGINX e drop-in
  `/etc/systemd/system/berga-mtls-lab.service.d/phase2b.conf`. O serviço base
  `lab/mtls/berga-mtls-lab.service` inicia **somente o probe**, não a ingestão.
- SQLite existente `/var/lib/berga-sentinel/lab.sqlite3`, migração 1 e cadastro
  ativo cliente/agente/endpoint/certificado. Não migrar nem cadastrar neste ensaio.
- Certificado Windows já instalado no **mesmo usuário** em CurrentUser/My, com
  chave RSA CNG não exportável; identidade existente com exatamente 36 bytes UUID.
- DNS/IP aprovados, confiança de CA no Windows, certificado servidor válido e
  NGINX atualizado de `lab/mtls/nginx-phase2b.conf.template`, incluindo o par
  `X-Berga-Expected-Client/Endpoint`. API deve usar `authenticated_factory` por UDS.
- Diretório Windows já privado e gravável para exportar o mesmo snapshot; não
  imprimir seu conteúdo. Consentimento externo para identity/cpu/ram, envio,
  exportação, destino, finalidade e prazo. Flags não substituem consentimento.

**Ainda não verificados:** instalação/versões/configuração Ubuntu, certificados,
cadastro real e destino atual. Os documentos divergem entre IPs `.10/.20` e
`.101/.102`; não assumir nenhum deles. Confirmar DNS/IP com o administrador.
Dependências Ubuntu devem corresponder ao ambiente aprovado (`backend-mtls` no
pyproject); a auditoria offline usou cryptography 45.0.7, fora do pin 50.0.2.
O pacote antigo 2C.2 omite retry.py; conferir a instalação canônica atual, não esse
pacote. Ausência/divergência de qualquer recurso exige preparação separada,
autorizada; não instalar, alterar firewall, emitir certificados ou fazer deploy.

## 1. Windows PowerShell: identidade e certificado, sem rede/coleta

```powershell
Set-Location (Read-Host 'Caminho local do checkout de berga-sentinel')
$ErrorActionPreference = 'Stop'
$Python = (Get-Command python).Source
$env:PYTHONPATH = Join-Path (Get-Location) 'src' # apenas este processo
$ServerDns = Read-Host 'DNS aprovado do Ubuntu (sem https://)'
$ServerIp = Read-Host 'IP aprovado do Ubuntu'
$IdentityFile = Read-Host 'Caminho absoluto da identidade EXISTENTE'
$ClientId = Read-Host 'UUID cliente cadastrado'
$EndpointId = Read-Host 'UUID endpoint cadastrado'
$Thumbprint = (Read-Host 'SHA-1 exato do certificado CurrentUser/My').Replace(' ', '')
$PrivateDirectory = Read-Host 'Diretorio EXISTENTE privado para exportacao'
if (!(Test-Path -LiteralPath $PrivateDirectory -PathType Container)) { throw 'Diretorio ausente' }
$AgentId = & $Python -B -c 'import sys; from pathlib import Path; from berga_sentinel.agent.local_storage import load_existing_identity; print(load_existing_identity(Path(sys.argv[1])))' $IdentityFile
if ($LASTEXITCODE -ne 0) { throw 'Identidade invalida; nao recriar' }
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if (!$cert.HasPrivateKey -or $cert.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $cert.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) { throw 'Certificado/chave/validade invalido' }
if ($cert.EnhancedKeyUsageList.ObjectId -notcontains '1.3.6.1.5.5.7.3.2') { throw 'clientAuth ausente' }
$bc = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
if ($bc.Count -ne 1 -or $bc[0].CertificateAuthority) { throw 'BasicConstraints deve ser CA=False' }
$key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
try {
  if ($key -isnot [System.Security.Cryptography.RSACng] -or [int]$key.Key.ExportPolicy -ne 0) { throw 'Chave deve ser CNG nao exportavel' }
} finally { if ($null -ne $key) { $key.Dispose() } }
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $Fingerprint = ([BitConverter]::ToString($sha.ComputeHash($cert.RawData))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
# Metadados administrativos apenas; conferir no console privado Ubuntu.
[pscustomobject]@{ AgentId=$AgentId; ClientId=$ClientId; EndpointId=$EndpointId; CertificateSHA256=$Fingerprint }
```

Não gerar UUID novo para uma instalação cadastrada. `collect-send` apenas lê a
identidade. SHA-1 seleciona certificado no Windows; **SHA-256** vincula o cadastro.
As checagens locais não substituem validação de cadeia e posse da chave no handshake.

## 2. Ubuntu: verificar instalação e vínculo sem revelar segredos

```bash
cd /opt/berga-mtls-lab
PY=/opt/berga-mtls-lab/.venv/bin/python
DB=/var/lib/berga-sentinel/lab.sqlite3
test -x "$PY" && sudo -u berga-lab test -r "$DB" || exit 1
systemctl show berga-mtls-lab.service -p ActiveState -p SubState -p DropInPaths
systemctl show berga-mtls-lab.service -p ExecStart --value | grep -Fq 'berga_sentinel.backend.api:authenticated_factory' || exit 1
sudo nginx -t
sudo ss -ltnp
sudo ss -lxnp | grep -F '/run/berga-mtls-lab/api.sock'
sudo stat -c '%U:%G %a %n' /etc/berga-mtls-lab/proxy-secret /etc/berga-mtls-lab /var/lib/berga-sentinel /run/berga-mtls-lab/api.sock
"$PY" -B -c 'import importlib.metadata as m; print({n:m.version(n) for n in ("fastapi","cryptography","uvicorn")})'
read -r -p 'DNS aprovado: ' SERVER_DNS
sudo openssl verify -CAfile /etc/berga-mtls-lab/ca.pem -purpose sslserver -verify_hostname "$SERVER_DNS" /etc/berga-mtls-lab/server.pem
read -r -p 'AgentId do Windows: ' AGENT
read -r -p 'ClientId: ' CLIENT
read -r -p 'EndpointId: ' ENDPOINT
read -r -p 'CertificateSHA256 do Windows: ' FP
sudo -u berga-lab "$PY" -B - "$DB" "$AGENT" "$CLIENT" "$ENDPOINT" "$FP" <<'PY'
import json, sqlite3, sys
from contextlib import closing
from pathlib import Path
from berga_sentinel.backend.migrations import CHECKSUM
db, agent, client, endpoint, fp = sys.argv[1:]
with closing(sqlite3.connect(Path(db).resolve().as_uri() + '?mode=ro', uri=True, timeout=5)) as c:
    assert c.execute('SELECT version,checksum FROM schema_migrations').fetchall() == [(1, CHECKSUM)], 'Migracao divergente'
    rows = c.execute('SELECT a.agent_id,a.client_id,a.endpoint_id,a.enabled,c.enabled FROM agents a JOIN credentials c ON a.agent_id=c.agent_id WHERE c.fingerprint=?', (fp,)).fetchall()
    assert rows == [(agent, client, endpoint, 1, 1)], 'Certificado/vinculo inativo ou divergente'
    count = c.execute('SELECT COUNT(*) FROM authenticated_snapshots WHERE client_id=? AND agent_id=?', (client, agent)).fetchone()[0]
allowed = json.loads(Path('/etc/berga-mtls-lab/allowed-clients.json').read_text())
assert allowed.get(fp) in {'client-a', 'client-b'}, 'Certificado ausente no probe'
print('Vinculo e migracao OK; registros anteriores deste agente:', count)
PY
```

Exigir socket UDS protegido, nenhum listener TCP da API (inclusive 8000/8080),
443 somente no endereço autorizado. Segredo deve ser root:berga-backend 0640,
diretório de configuração root-owned e sem escrita de grupo/outros. O backend
precisa de escrita no diretório do banco/journals. Não usar `cat` dos arquivos de
segredo, `nginx -T` ou logs completos. O token do include NGINX deve ser o mesmo do
arquivo do backend; se essa configuração não foi revisada, suspender o ensaio.

**Início real, somente se autorizado e serviço já configurado/inativo:**

```bash
sudo systemctl start berga-mtls-lab.service
systemctl is-active berga-mtls-lab.service
```

O drop-in encontrado usa exatamente:
`/opt/berga-mtls-lab/.venv/bin/python -m uvicorn berga_sentinel.backend.api:authenticated_factory --factory --uds /run/berga-mtls-lab/api.sock --no-access-log --log-level critical`.
Preferir o serviço existente; não iniciar processo paralelo nem servir por TCP.
Não executar restart/reload/provisionamento neste roteiro.

## 3. Windows: conectividade e autenticação, após autorização de rede

```powershell
$resolved = @(Resolve-DnsName -Name $ServerDns -Type A | Where-Object Type -eq 'A' | Select-Object -ExpandProperty IPAddress)
if ($resolved.Count -ne 1 -or $resolved[0] -ne $ServerIp) { throw 'DNS diferente do destino aprovado' }
if (!(Test-NetConnection -ComputerName $ServerDns -Port 443 -InformationLevel Quiet)) { throw '443 indisponivel' }
& $Python -B -m berga_sentinel.mtls_lab.windows_probe --authorized-lab-run --url "https://$ServerDns/lab/mtls-probe" --thumbprint $Thumbprint
if ($LASTEXITCODE -ne 0) { throw 'mTLS nao confirmado; parar' }
```

Exigir `mtls_lab_ok` e alias esperado. Esse GET não coleta inventário. Não comprova
ingestão nem aplicação do gate de expectativas. Antes de dados reais, o operador
deve confirmar fonte backend/template implantados e evidência de teste negativo
com fixture/vínculo errado: HTTP 403 e zero inserções. Se essa evidência faltar,
o teste fictício é uma etapa separada que requer autorização; não usar inventário
real como controle negativo.

## 4. Windows: única coleta e transmissão, SOMENTE após aprovação

```powershell
$Reference = Read-Host 'Referencia da autorizacao verificada'
$Responsible = Read-Host 'Responsavel declarado'
$Purpose = Read-Host 'Finalidade aprovada'
$Until = Read-Host 'Prazo ISO 8601 com timezone (nao vencido)'
$SnapshotFile = Join-Path $PrivateDirectory ('agent-snapshot-' + [guid]::NewGuid().ToString() + '.json')
& $Python -B -m berga_sentinel.agent collect-send `
  --authorized-collection --authorized-transmission `
  --identity-file $IdentityFile --agent-id $AgentId --client-id $ClientId --endpoint-id $EndpointId `
  --url "https://$ServerDns/v1/snapshots" --thumbprint $Thumbprint `
  --group identity --group cpu --group ram `
  --authorization-reference $Reference --authorization-responsible $Responsible `
  --purpose $Purpose --authorization-until $Until --output $SnapshotFile
$SendExit = $LASTEXITCODE
Write-Output "Exit code do envio: $SendExit"
if (Test-Path -LiteralPath $SnapshotFile) {
  & $Python -B -c 'import sys,json,hashlib; from pathlib import Path; from berga_sentinel.agent.models import AgentSnapshot,encode; s=AgentSnapshot.from_json(Path(sys.argv[1]).read_bytes()); b=json.dumps(encode(s),sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8"); print(json.dumps({"snapshot_id":s.snapshot_id,"digest":hashlib.sha256(b).hexdigest()}))' $SnapshotFile
}
```

O arquivo é novo/exclusivo, exportado **antes** do POST. Sua existência não prova
envio. Não executar novamente em caso de erro: isso criaria outro snapshot.
Anotar somente snapshot_id/digest/exit code e horário, em registro administrativo
privado. Não imprimir/copiar o inventário para chat ou logs. Nenhum retry automático
é iniciado por esse comando; não usar `collect-queue`/`retry-queue` neste ensaio.

## 5. Ubuntu: identificar exatamente o registro e encerrar

Na mesma sessão Ubuntu, mantendo DB/PY/AGENT/CLIENT/ENDPOINT:

```bash
read -r -p 'snapshot_id exibido no Windows: ' SNAPSHOT
read -r -p 'digest exibido no Windows: ' DIGEST
sudo -u berga-lab "$PY" -B - "$DB" "$CLIENT" "$AGENT" "$ENDPOINT" "$SNAPSHOT" "$DIGEST" <<'PY'
import json, sqlite3, sys
from contextlib import closing
from pathlib import Path
db, client, agent, endpoint, snapshot, digest = sys.argv[1:]
with closing(sqlite3.connect(Path(db).resolve().as_uri() + '?mode=ro', uri=True, timeout=5)) as c:
    c.row_factory = sqlite3.Row
    rows = c.execute('SELECT snapshot_id,endpoint_id,digest,authenticated,state,received_at FROM authenticated_snapshots WHERE client_id=? AND agent_id=? AND snapshot_id=?', (client, agent, snapshot)).fetchall()
    assert len(rows) == 1, 'Registro ausente; nao repetir envio automaticamente'
    row = dict(rows[0])
    assert row['endpoint_id'] == endpoint and row['digest'] == digest and row['authenticated'] == 1, 'Correlacao divergente'
    assert row['state'] == 'pending', 'Estado inesperado para o backend atual'
    print(json.dumps(row))
PY
```

SQL parametrizado e banco somente leitura; não seleciona content ou credential.
Não usar COUNT global/última linha como prova. **Sucesso:** uma execução/POST,
Windows exit 0 e mensagem `Snapshot persistence confirmed by validated authenticated
ACK; collection may be partial.`, mais exatamente uma linha com a chave composta,
endpoint/digest iguais, authenticated=1, pending e received_at. Transporte confere
HTTP 200/201, os oito campos do ACK e todos os vínculos; a CLI não imprime o ACK
bruto. Coleta pode ser parcial; persistência não comprova processamento pelo Core.

**Recuperação:** interromper e preservar snapshot/configuração/banco; não apagar
linhas, trocar certificados, desligar TLS ou corrigir firewall para contornar erro.
Se DNS/443/probe falhar, não coletar. Se arquivo não existir, a coleta/exportação
não chegou ao POST no fluxo atual. Se arquivo existir e envio falhar, consultar a
chave acima: registro correto presente significa commit com ACK não confirmado;
ausente significa entrega não confirmada, não prova que o POST nunca chegou.
Erro de SQLite/403/ACK exige diagnóstico privado do administrador e nova aprovação.
Reenvio eventual deve reutilizar exatamente o snapshot preservado pelo transporte
existente, após rever autorização; `send_fixture send` recusa inventário real e não
serve para recuperação. Não reexecutar collect-send como se fosse retry.
