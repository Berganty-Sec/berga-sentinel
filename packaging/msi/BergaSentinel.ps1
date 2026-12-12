# Berga Sentinel - agente Windows instalado pelo BergaSentinel-Agent.msi.
# Roda como SYSTEM pela tarefa agendada "Berga Sentinel" (a cada 15 minutos e no boot).
#
#   -Acao Instalar   chamado pelo .msi: cria a pasta de dados, grava organizacao.json
#                    (se o .msi recebeu SERVIDOR/CLIENTE/...) e registra a tarefa.
#   -Acao Remover    chamado pelo .msi ao desinstalar: remove a tarefa (os dados ficam).
#   -Acao Executar   o que a tarefa roda: cadastro do certificado, coleta e envio,
#                    e a varredura da rede quando ligada.
#   -Acao Estado     mostra o estado em JSON (para o TI e para os testes).
#
# Dados em %ProgramData%\BergaSentinel (so SYSTEM e Administradores):
#   organizacao.json  servidor, cliente, CA, pasta de cadastro e autorizacao
#   agente\           identidade, agent.json, fila cifrada (DPAPI)
#   pedido\           pedido de certificado deste computador (<agent_id>.csr/.json)
#   entrada\          entrega manual: <agent_id>.pem assinado e ca.pem
#   varredura\        configuracao e ultimo resultado do auditor de rede
#   logs\tarefa.log   registro de cada execucao
# A chave privada do certificado e CNG, nao exportavel, no repositorio do SYSTEM.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateSet('Instalar','Remover','Executar','Estado')][string]$Acao,
 [string]$Servidor='',
 [string]$Cliente='',
 [string]$CaSha256='',
 [string]$Pasta='',
 [string]$Responsavel='',
 [string]$Validade='',
 [string]$Finalidade='',
 [string]$Referencia='',
 [string]$Varredura='',
 [string]$DataDir=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$App = $PSScriptRoot
if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData 'BergaSentinel' }
$Org = Join-Path $DataDir 'organizacao.json'
$AgentDir = Join-Path $DataDir 'agente'
$RequestDir = Join-Path $DataDir 'pedido'
$InboxDir = Join-Path $DataDir 'entrada'
$ScanDir = Join-Path $DataDir 'varredura'
$LogDir = Join-Path $DataDir 'logs'
$Log = Join-Path $LogDir 'tarefa.log'
$TaskName = 'Berga Sentinel'
$Python = Join-Path $App 'runtime\python.exe'
$Groups = @('identity','hostname','cpu','ram','disks','interfaces','firewall','active_profiles','defender','uac',
 'updates_service','updates_last','services','bitlocker','secure_boot','remote_desktop','reboot_pending',
 'guest_account','smb1','updates_pending','firewall_inbound','local_accounts','antivirus')
$UuidPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

function Write-Log([string]$Text) {
 if (-not (Test-Path -LiteralPath $LogDir)) { return }
 if ((Test-Path -LiteralPath $Log) -and (Get-Item -LiteralPath $Log).Length -gt 1MB) {
  Move-Item -LiteralPath $Log -Destination ($Log + '.1') -Force
 }
 Add-Content -LiteralPath $Log -Value ('{0}  {1}' -f (Get-Date -Format s), $Text) -Encoding UTF8
}

function New-PrivateDirectory([string]$Path) {
 # Only SYSTEM and Administrators; nothing inherited from ProgramData (where Users can read).
 if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }
 $acl = New-Object Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true, $false)
 foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
  $id = New-Object Security.Principal.SecurityIdentifier $sid
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
 }
 $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
 Set-Acl -LiteralPath $Path -AclObject $acl
}

function Write-Utf8([string]$Path, [string]$Text) {
 [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

function Read-Organization {
 if (-not (Test-Path -LiteralPath $Org)) { return $null }
 $o = Get-Content -LiteralPath $Org -Raw -Encoding UTF8 | ConvertFrom-Json
 foreach ($k in 'servidor','cliente','ca_sha256','responsavel','validade') {
  if (-not ($o.PSObject.Properties.Name -contains $k) -or -not $o.$k) { throw "organizacao.json sem '$k'" }
 }
 Test-Organization $o.servidor $o.cliente $o.ca_sha256 $o.validade
 return $o
}

function Test-Organization([string]$Server, [string]$Client, [string]$Sha, [string]$Until) {
 if ($Server -notmatch '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$') { throw 'SERVIDOR invalido: so o nome, porta 443 (exemplo: agentes.empresa.local)' }
 if ($Client -notmatch $UuidPattern) { throw 'CLIENTE deve ser o UUID do cliente (minusculo)' }
 if ($Sha -notmatch '^[0-9a-f]{64}$') { throw 'CA_SHA256 deve ter 64 caracteres hexadecimais minusculos' }
 $day = [datetime]::MinValue
 if (-not [datetime]::TryParseExact($Until, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$day)) {
  throw 'VALIDADE deve ser uma data AAAA-MM-DD'
 }
}

function Get-Sha256Hex([byte[]]$Bytes) {
 $h = [Security.Cryptography.SHA256]::Create()
 try { return (($h.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $h.Dispose() }
}

function Get-Identity([string]$Name) {
 $path = Join-Path $AgentDir $Name
 if (-not (Test-Path -LiteralPath $path)) {
  [IO.File]::WriteAllText($path, [guid]::NewGuid().ToString(), [Text.Encoding]::ASCII)
 }
 $value = [IO.File]::ReadAllText($path).Trim()
 if ($value -notmatch $UuidPattern) { throw "$Name invalido" }
 return $value
}

function Register-Task {
 $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') `
  -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Acao Executar' -f (Join-Path $App 'BergaSentinel.ps1'))
 $every = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 15)
 $boot = New-ScheduledTaskTrigger -AtStartup
 $boot.Delay = 'PT3M'
 $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
 $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
  -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
 Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($every, $boot) -Principal $principal `
  -Settings $settings -Description 'Berga Sentinel: coleta de seguranca (somente leitura) e envio ao servidor da organizacao.' -Force | Out-Null
}

function Install-Agent {
 New-PrivateDirectory $DataDir
 foreach ($d in $AgentDir, $RequestDir, $InboxDir, $ScanDir, $LogDir) { New-PrivateDirectory $d }
 $given = @($Servidor, $Cliente, $CaSha256, $Responsavel, $Validade) | Where-Object { $_ }
 if ($given) {
  $Servidor = $Servidor.Trim().ToLowerInvariant(); $Cliente = $Cliente.Trim().ToLowerInvariant()
  $CaSha256 = ($CaSha256.Trim().ToLowerInvariant() -replace '[: ]', '')
  if (@($given).Count -ne 5) { throw 'Informe SERVIDOR, CLIENTE, CA_SHA256, RESPONSAVEL e VALIDADE juntos' }
  Test-Organization $Servidor $Cliente $CaSha256 $Validade
  if ($Pasta -and $Pasta -notmatch '^(\\\\[^\\]+\\[^\\]+|[A-Za-z]:\\)') { throw 'PASTA deve ser um compartilhamento \\servidor\pasta ou uma pasta local C:\...' }
  $o = [ordered]@{
   servidor = $Servidor; cliente = $Cliente; ca_sha256 = $CaSha256; pasta = $Pasta.TrimEnd('\')
   responsavel = $Responsavel; validade = $Validade
   finalidade = $(if ($Finalidade) { $Finalidade } else { 'Auditoria de seguranca dos computadores da organizacao' })
   referencia = $(if ($Referencia) { $Referencia } else { 'Instalacao do pacote em ' + (Get-Date -Format 'yyyy-MM-dd') })
   varredura = ($Varredura -in '1','sim','true')
  }
  Write-Utf8 $Org ($o | ConvertTo-Json)
 }
 Register-Task
 Write-Log ('instalado; configuracao: ' + $(if (Test-Path -LiteralPath $Org) { 'presente' } else { 'aguardando organizacao.json' }))
}

function New-CertificateRequest([string]$AgentId, $O, [string]$EndpointId) {
 $key = New-Object -ComObject X509Enrollment.CX509PrivateKey
 $key.ProviderName = 'Microsoft Software Key Storage Provider'
 $key.MachineContext = $false
 $key.Length = 2048
 $key.KeySpec = 0
 $key.ExportPolicy = 0   # XCN_NCRYPT_ALLOW_EXPORT_NONE
 $key.KeyUsage = 2       # XCN_NCRYPT_ALLOW_SIGNING_FLAG
 $key.Create()
 $request = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
 $request.InitializeFromPrivateKey(1, $key, '')   # ContextUser (SYSTEM)
 $name = New-Object -ComObject X509Enrollment.CX500DistinguishedName
 $name.Encode("CN=berga-agent-$AgentId", 0)
 $request.Subject = $name
 $hash = New-Object -ComObject X509Enrollment.CObjectId
 $hash.InitializeFromAlgorithmName(1, 0, 0, 'SHA256')
 $request.HashAlgorithm = $hash
 $enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
 $enrollment.InitializeFromRequest($request)
 $base64 = $enrollment.CreateRequest(1).Trim()
 Write-Utf8 (Join-Path $RequestDir "$AgentId.csr") "-----BEGIN CERTIFICATE REQUEST-----`r`n$base64`r`n-----END CERTIFICATE REQUEST-----`r`n"
 $entry = [ordered]@{ client_id = $O.cliente; endpoint_id = $EndpointId; agent_id = $AgentId; csr_file = "$AgentId.csr"; hostname = $env:COMPUTERNAME }
 Write-Utf8 (Join-Path $RequestDir "$AgentId.json") ($entry | ConvertTo-Json)
 Write-Log 'pedido de certificado criado'
}

function Publish-Request([string]$AgentId, $O) {
 if (-not $O.pasta) { return }
 $csr = Join-Path $RequestDir "$AgentId.csr"
 $queue = Join-Path $O.pasta 'pedidos'
 $mine = [IO.File]::ReadAllText($csr)
 foreach ($existing in (Join-Path $queue "$AgentId.csr"), (Join-Path $queue "processados\$AgentId.csr")) {
  if ((Test-Path -LiteralPath $existing) -and [IO.File]::ReadAllText($existing) -eq $mine) { return }
 }
 if (-not (Test-Path -LiteralPath $queue)) { New-Item -ItemType Directory -Path $queue | Out-Null }
 Copy-Item -LiteralPath $csr -Destination $queue -Force
 Copy-Item -LiteralPath (Join-Path $RequestDir "$AgentId.json") -Destination $queue -Force
 Write-Log "pedido enviado para $queue"
}

function Find-Files([string]$Name, $O) {
 $found = @()
 $direct = Join-Path $InboxDir $Name
 if (Test-Path -LiteralPath $direct) { $found += Get-Item -LiteralPath $direct }
 if ($O.pasta) {
  if ($Name -eq 'ca.pem' -and (Test-Path -LiteralPath (Join-Path $O.pasta $Name))) { $found += Get-Item -LiteralPath (Join-Path $O.pasta $Name) }
  $signed = Join-Path $O.pasta 'assinados'
  if (Test-Path -LiteralPath $signed) { $found += @(Get-ChildItem -LiteralPath $signed -Recurse -Filter $Name -File -ErrorAction SilentlyContinue) }
 }
 return $found
}

function Install-Authority($O) {
 $store = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
 $store.Open('ReadWrite')
 try {
  foreach ($c in $store.Certificates) { if ((Get-Sha256Hex $c.RawData) -eq $O.ca_sha256) { return $true } }
  foreach ($file in (Find-Files 'ca.pem' $O)) {
   $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $file.FullName
   if ((Get-Sha256Hex $ca.RawData) -eq $O.ca_sha256) {
    $store.Add($ca)
    Write-Log 'CA do Sentinel instalada nas raizes confiaveis do computador'
    return $true
   }
  }
 } finally { $store.Close() }
 return $false
}

function Get-InstalledCertificate([string]$Thumbprint) {
 if (-not $Thumbprint) { return $null }
 $c = Get-Item -LiteralPath ("Cert:\CurrentUser\My\" + $Thumbprint) -ErrorAction SilentlyContinue
 if ($c -and $c.HasPrivateKey) { return $c }
 return $null
}

function Install-SignedCertificate([string]$AgentId, $O, [string]$Current) {
 $best = $null
 foreach ($file in (Find-Files "$AgentId.pem" $O)) {
  $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $file.FullName
  if ($c.Thumbprint -eq $Current -or $c.Subject -ne "CN=berga-agent-$AgentId" -or $c.NotAfter -le (Get-Date)) { continue }
  $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = 'NoCheck'
  if (-not $chain.Build($c)) { continue }
  $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
  if ((Get-Sha256Hex $root.RawData) -ne $O.ca_sha256) { continue }
  if (-not $best -or $c.NotAfter -gt $best[0].NotAfter) { $best = @($c, $file.FullName) }
 }
 if (-not $best) { return $null }
 $enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
 $enrollment.Initialize(1)   # ContextUser (SYSTEM)
 try {
  $enrollment.InstallResponse(0, [IO.File]::ReadAllText($best[1]), 0, '')   # needs the pending request of this computer
 } catch {
  Write-Log ('certificado encontrado nao corresponde ao pedido deste computador: ' + $best[1])
  return $null
 }
 $installed = Get-InstalledCertificate $best[0].Thumbprint
 if (-not $installed) { throw 'Certificado instalado sem chave privada' }
 Write-Utf8 (Join-Path $AgentDir 'thumbprint.txt') $installed.Thumbprint
 # The request is answered: drop it so the renewal 30 days before expiry makes a new key
 # (a leftover copy would be found already processed and the renewal would never be sent).
 foreach ($ext in '.csr', '.json') { Remove-Item -LiteralPath (Join-Path $RequestDir "$AgentId$ext") -ErrorAction SilentlyContinue }
 Write-Log ('certificado instalado ' + $installed.Thumbprint + ' valido ate ' + $installed.NotAfter.ToString('yyyy-MM-dd'))
 return $installed
}

function Write-AgentConfig($O, [string]$AgentId, [string]$EndpointId, [string]$Thumbprint) {
 $groups = $Groups
 if ($O.PSObject.Properties.Name -contains 'grupos' -and $O.grupos) { $groups = @($O.grupos) }
 $config = [ordered]@{
  agent_id = $AgentId; client_id = $O.cliente; endpoint_id = $EndpointId
  url = "https://$($O.servidor)/v1/snapshots"; thumbprint = $Thumbprint; groups = $groups
  identity_file = (Join-Path $AgentDir 'agent-id.txt'); queue_dir = (Join-Path $AgentDir 'spool'); control_dir = (Join-Path $AgentDir 'control')
  authorization_reference = $O.referencia; authorization_responsible = $O.responsavel
  purpose = $O.finalidade; authorization_until = ($O.validade + 'T23:59:59+00:00')
  authorized_collection = $true; authorized_storage = $true; authorized_transmission = $true
  interval_seconds = 840; poll_seconds = 5
 }
 $path = Join-Path $AgentDir 'agent.json'
 Write-Utf8 $path ($config | ConvertTo-Json)
 return $path
}

function Invoke-Python([string[]]$Arguments, [string]$Label) {
 $ErrorActionPreference = 'Continue'   # Windows PowerShell 5.1 turns native stderr into terminating errors under Stop
 $output = & $Python -B @Arguments 2>&1
 $code = $LASTEXITCODE
 foreach ($line in @($output)) { if ("$line".Trim()) { Write-Log ("$Label " + "$line".Trim()) } }
 Write-Log "$Label codigo=$code"
 return $code
}

function Invoke-Agent {
 foreach ($d in $DataDir, $AgentDir, $RequestDir, $InboxDir, $ScanDir, $LogDir) { if (-not (Test-Path -LiteralPath $d)) { New-PrivateDirectory $d } }
 $O = Read-Organization
 if (-not $O) { Write-Log 'aguardando organizacao.json (propriedades do .msi ou arquivo distribuido pelo TI)'; return 0 }
 if ([datetime]::ParseExact($O.validade, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -lt (Get-Date).Date) {
  Write-Log 'autorizacao vencida (validade em organizacao.json): nada coletado'; return 0
 }
 $agentId = Get-Identity 'agent-id.txt'
 $endpointId = Get-Identity 'endpoint-id.txt'
 if (-not (Install-Authority $O)) { Write-Log 'aguardando ca.pem com o SHA-256 configurado (pasta de cadastro ou entrada\)' }
 $thumbFile = Join-Path $AgentDir 'thumbprint.txt'
 $thumb = if (Test-Path -LiteralPath $thumbFile) { [IO.File]::ReadAllText($thumbFile).Trim() } else { '' }
 $cert = Get-InstalledCertificate $thumb
 $renew = (-not $cert) -or $cert.NotAfter -lt (Get-Date).AddDays(30)
 if ($renew) {
  if ($cert) { Write-Log ('certificado vence em ' + $cert.NotAfter.ToString('yyyy-MM-dd') + ': renovacao em andamento') }
  $csr = Join-Path $RequestDir "$agentId.csr"
  if ((Test-Path -LiteralPath $csr) -and $cert -and (Get-Item -LiteralPath $csr).LastWriteTime -lt $cert.NotBefore) { Remove-Item -LiteralPath $csr }
  if (-not (Test-Path -LiteralPath $csr)) { New-CertificateRequest $agentId $O $endpointId }
  Publish-Request $agentId $O
  $new = Install-SignedCertificate $agentId $O $thumb
  if ($new) { $cert = $new }
 }
 if (-not $cert) { Write-Log "aguardando o certificado assinado ($agentId.pem)"; return 0 }
 $config = Write-AgentConfig $O $agentId $endpointId $cert.Thumbprint
 $code = Invoke-Python @('-m', 'berga_sentinel.agent.runner', '--config', $config, '--cycles', '1') 'agente'
 if ($O.PSObject.Properties.Name -contains 'varredura' -and $O.varredura) {
  $toml = Join-Path $ScanDir 'berga-sentinel.toml'
  Write-Utf8 $toml ("[server]`r`nagent_config = '" + $config + "'`r`nsend_after_scan = true`r`n")
  [void](Invoke-Python @('-m', 'berga_sentinel', 'scan-and-send', '--config', $toml, '--output', (Join-Path $ScanDir 'resultados')) 'varredura')
 }
 return $code
}

function Get-State {
 $thumbFile = Join-Path $AgentDir 'thumbprint.txt'
 $thumb = if (Test-Path -LiteralPath $thumbFile) { [IO.File]::ReadAllText($thumbFile).Trim() } else { '' }
 $idFile = Join-Path $AgentDir 'agent-id.txt'
 $agentId = if (Test-Path -LiteralPath $idFile) { [IO.File]::ReadAllText($idFile).Trim() } else { '' }
 $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
 [ordered]@{
  configurado = (Test-Path -LiteralPath $Org); agent_id = $agentId
  pedido = $(if ($agentId) { Test-Path -LiteralPath (Join-Path $RequestDir "$agentId.csr") } else { $false })
  thumbprint = $thumb; certificado = [bool](Get-InstalledCertificate $thumb)
  tarefa = $(if ($task) { "$($task.State)" } else { 'ausente' }); usuario_tarefa = $(if ($task) { $task.Principal.UserId } else { '' })
 } | ConvertTo-Json
}

try {
 switch ($Acao) {
  'Instalar' { Install-Agent; exit 0 }
  'Remover' { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue; exit 0 }
  'Executar' { exit (Invoke-Agent) }
  'Estado' { Get-State; exit 0 }
 }
} catch {
 Write-Log ('ERRO: ' + $_.Exception.Message)
 [Console]::Error.WriteLine('Berga Sentinel: ' + $_.Exception.Message)
 exit 1
}
