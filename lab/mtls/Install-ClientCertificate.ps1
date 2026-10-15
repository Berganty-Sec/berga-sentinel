[CmdletBinding()]
param([Parameter(Mandatory)][string]$Certificate,
      [Parameter(Mandatory)][ValidateSet('client-a','client-b')][string]$Client)
$ErrorActionPreference = 'Stop'
$leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path -LiteralPath $Certificate).Path)
if ($leaf.Subject -ne "CN=berga-lab-$Client") { throw 'Unexpected fictitious client subject.' }
if ($leaf.NotAfter -le (Get-Date)) { throw 'Certificate expired.' }
# certreq associates the issued certificate with the pending request and existing CNG key.
& "$env:SystemRoot\System32\certreq.exe" -user -accept (Resolve-Path -LiteralPath $Certificate).Path
if ($LASTEXITCODE -ne 0) { throw 'Certificate acceptance failed.' }
$installed = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($leaf.Thumbprint)"
if (!$installed.HasPrivateKey) { throw 'Matching private key unavailable.' }
$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
try {
    if ($rsa -isnot [Security.Cryptography.RSACng] -or $rsa.Key.ExportPolicy -ne 0) {
        throw 'Non-exportable CNG key required.'
    }
} finally { if ($null -ne $rsa) { $rsa.Dispose() } }
Write-Output "Installed fictitious $Client. Use its CurrentUser certificate thumbprint for the probe."
