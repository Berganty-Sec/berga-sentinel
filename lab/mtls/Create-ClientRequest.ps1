# Run manually in the Windows VM, as the dedicated lab user. No elevation required.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('client-a','client-b')][string]$Client,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Output) { throw 'Output already exists; refusing overwrite.' }
$key = New-Object -ComObject X509Enrollment.CX509PrivateKey
$key.ProviderName = 'Microsoft Software Key Storage Provider'
$key.MachineContext = $false
$key.Length = 2048
$key.KeySpec = 0
$key.ExportPolicy = 0 # XCN_NCRYPT_ALLOW_EXPORT_NONE
$key.KeyUsage = 2 # XCN_NCRYPT_ALLOW_SIGNING_FLAG
$key.Create()
$request = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
$request.InitializeFromPrivateKey(1, $key, '') # ContextUser
$name = New-Object -ComObject X509Enrollment.CX500DistinguishedName
$name.Encode("CN=berga-lab-$Client", 0)
$request.Subject = $name
$hash = New-Object -ComObject X509Enrollment.CObjectId
$hash.InitializeFromAlgorithmName(1, 0, 0, 'SHA256')
$request.HashAlgorithm = $hash
$enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
$enrollment.InitializeFromRequest($request)
$base64 = $enrollment.CreateRequest(1)
# CreateRequest(1) already ends each 64-char line with CRLF; trim it so the armor has no blank line.
$base64 = $base64.Trim()
$pem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$base64`r`n-----END CERTIFICATE REQUEST-----`r`n"
$stream = [IO.File]::Open($Output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $bytes = [Text.Encoding]::ASCII.GetBytes($pem)
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }
Write-Output 'Fictitious CSR created; private key remains non-exportable in CurrentUser CNG.'
