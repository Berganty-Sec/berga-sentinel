# Berga Sentinel code signing with a private signing CA (not publicly trusted).
# Separate from the mTLS CA. Never changes execution policy or any Windows security setting.
# Trust exists only where an administrator installs the root certificate on purpose
# (GPO/Intune: Trusted Root Certification Authorities + Trusted Publishers).
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateSet('NewAuthority','Sign','Verify','VerifySums','Trust','Untrust')][string]$Action,
 [string]$OutDir,
 [string]$Organization='Berga CyberSec',
 [string]$RootPasswordFile,
 [string]$SigningPasswordFile,
 [string]$SigningPfx,
 [string]$RootCer,
 [string]$PublisherCer,
 [string[]]$Path,
 [string]$TimestampUrl,
 [switch]$RequireTrusted,
 [string]$Sums,
 [ValidateRange(1,10)][int]$SigningYears=3
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$CodeSigningEku='1.3.6.1.5.5.7.3.3'

function Read-Secret([string]$File) {
 if(!$File -or !(Test-Path -LiteralPath $File -PathType Leaf)){throw 'Password file required'}
 $text=([IO.File]::ReadAllText((Resolve-Path -LiteralPath $File).ProviderPath)).Trim()
 if($text.Length -lt 16){throw 'Password must have at least 16 characters'}
 return (ConvertTo-SecureString -String $text -AsPlainText -Force)
}
function Read-Root([string]$File) {
 if(!$File -or !(Test-Path -LiteralPath $File -PathType Leaf)){throw 'Root certificate (.cer) required'}
 $root=New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path -LiteralPath $File).ProviderPath)
 if($root.HasPrivateKey){throw 'Distribute only the public root certificate'}
 if($root.Subject -ne $root.Issuer){throw 'Root certificate must be self-issued'}
 $basic=$root.Extensions|Where-Object{$_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]}
 if(!$basic -or !$basic.CertificateAuthority){throw 'Root certificate is not a CA'}
 return $root
}
function Read-Publisher([string]$File,$Root) {
 if(!$File -or !(Test-Path -LiteralPath $File -PathType Leaf)){throw 'Publisher certificate (.cer) required'}
 $cert=New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path -LiteralPath $File).ProviderPath)
 if($cert.HasPrivateKey){throw 'Distribute only the public publisher certificate'}
 if(!(Test-PinnedChain $cert $Root)){throw 'Publisher certificate is not issued by the pinned root'}
 return $cert
}
function Test-PinnedChain($Signer,$Root) {
 $chain=New-Object Security.Cryptography.X509Certificates.X509Chain
 try {
  $chain.ChainPolicy.RevocationMode='NoCheck'
  $chain.ChainPolicy.VerificationFlags='AllowUnknownCertificateAuthority'
  [void]$chain.ChainPolicy.ExtraStore.Add($Root)
  [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid $CodeSigningEku))
  if(!$chain.Build($Signer)){return $false}
  $last=$chain.ChainElements[$chain.ChainElements.Count-1].Certificate
  return ($chain.ChainElements.Count -ge 2 -and $last.Thumbprint -eq $Root.Thumbprint -and $last.RawData.Length -eq $Root.RawData.Length)
 } finally {$chain.Reset()}
}
function Get-Verdict([string]$File,$Root,[bool]$Trusted) {
 $sig=Get-AuthenticodeSignature -LiteralPath $File
 $status=[string]$sig.Status
 $ok=$false;$reason=$status
 if($sig.SignerCertificate -eq $null){$reason='NotSigned'}
 elseif(!(Test-PinnedChain $sig.SignerCertificate $Root)){$reason='SignerNotFromPinnedRoot'}
 elseif($Trusted){$ok=($status -eq 'Valid')}
 else {
  # Untrusted root yields UnknownError; a changed file yields HashMismatch, which is never accepted.
  $ok=($status -eq 'Valid' -or $status -eq 'UnknownError')
 }
 [pscustomobject]@{file=(Split-Path -Leaf $File);status=$status;ok=$ok;reason=$reason;
  signer=$(if($sig.SignerCertificate){$sig.SignerCertificate.Thumbprint}else{$null});
  timestamped=($sig.TimeStamperCertificate -ne $null)}
}

switch($Action) {
 'NewAuthority' {
  if(!$OutDir){throw 'OutDir required'}
  if($Organization -notmatch '^[A-Za-z0-9 ._-]{2,64}$'){throw 'Invalid organization name'}
  if(Test-Path -LiteralPath $OutDir){throw 'OutDir must not exist'}
  $rootSecret=Read-Secret $RootPasswordFile;$signSecret=Read-Secret $SigningPasswordFile
  $null=New-Item -ItemType Directory -Path $OutDir
  $root=$null;$leaf=$null
  try {
   # EKU on the root limits it to code signing: installed in Trusted Root, it still cannot vouch for TLS sites.
   $root=New-SelfSignedCertificate -Type Custom -Subject "CN=$Organization Sentinel Code Signing Root, O=$Organization" `
    -KeyAlgorithm RSA -KeyLength 4096 -HashAlgorithm SHA256 -KeyUsage CertSign,CRLSign,DigitalSignature `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(10) -CertStoreLocation 'Cert:\CurrentUser\My' `
    -TextExtension @('2.5.29.19={critical}{text}ca=1&pathlength=0',"2.5.29.37={text}$CodeSigningEku")
   $leaf=New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$Organization Sentinel, O=$Organization" -Signer $root `
    -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy Exportable `
    -NotAfter (Get-Date).AddYears($SigningYears) -CertStoreLocation 'Cert:\CurrentUser\My' `
    -TextExtension @('2.5.29.19={critical}{text}ca=0')
   $null=Export-Certificate -Cert $root -FilePath (Join-Path $OutDir 'sentinel-codesign-root.cer') -Type CERT
   $null=Export-PfxCertificate -Cert $root -FilePath (Join-Path $OutDir 'sentinel-codesign-root.OFFLINE.pfx') -Password $rootSecret
   $null=Export-Certificate -Cert $leaf -FilePath (Join-Path $OutDir 'sentinel-codesign-publisher.cer') -Type CERT
   $null=Export-PfxCertificate -Cert $leaf -FilePath (Join-Path $OutDir 'sentinel-codesign.pfx') -Password $signSecret -ChainOption EndEntityCertOnly
   $info=[ordered]@{schema='sentinel-codesign-authority.v1';root_thumbprint=$root.Thumbprint;signing_thumbprint=$leaf.Thumbprint;
    root_not_after=$root.NotAfter.ToUniversalTime().ToString('o');signing_not_after=$leaf.NotAfter.ToUniversalTime().ToString('o');
    publicly_trusted=$false}
   ($info|ConvertTo-Json)|Set-Content -LiteralPath (Join-Path $OutDir 'authority.json') -Encoding ASCII
   $info|ConvertTo-Json
  } finally {
   # Keys live only in the password-protected PFX files; the store keeps nothing.
   foreach($c in @($leaf,$root)){if($c){Remove-Item -LiteralPath ('Cert:\CurrentUser\My\'+$c.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue}}
  }
 }
 'Sign' {
  if(!$SigningPfx -or !$Path){throw 'SigningPfx and Path required'}
  $root=Read-Root $RootCer;$secret=Read-Secret $SigningPasswordFile
  $flags=[Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
  $cert=New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path -LiteralPath $SigningPfx).ProviderPath,$secret,$flags)
  try {
   if(!$cert.HasPrivateKey){throw 'Signing PFX has no private key'}
   if(!(Test-PinnedChain $cert $root)){throw 'Signing certificate is not issued by the pinned root'}
   if($cert.NotAfter -le (Get-Date)){throw 'Signing certificate expired'}
   $results=foreach($f in $Path) {
    $full=(Resolve-Path -LiteralPath $f).ProviderPath
    $arguments=@{LiteralPath=$full;Certificate=$cert;HashAlgorithm='SHA256';IncludeChain='Signer'}
    if($TimestampUrl){
     if($TimestampUrl -notmatch '^https?://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/-]*)?$'){throw 'Invalid timestamp URL'}
     $arguments.TimestampServer=$TimestampUrl
    }
    $s=Set-AuthenticodeSignature @arguments
    if($s.SignerCertificate -eq $null -or $s.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw "Signing failed: $full"}
    $v=Get-Verdict $full $root $false
    if(!$v.ok){throw "Signature check failed after signing: $full ($($v.reason))"}
    $v
   }
   @($results)|ConvertTo-Json
  } finally {$cert.Reset()}
 }
 'Verify' {
  if(!$Path){throw 'Path required'}
  $root=Read-Root $RootCer
  $results=@(foreach($f in $Path){Get-Verdict (Resolve-Path -LiteralPath $f).ProviderPath $root ([bool]$RequireTrusted)})
  $results|ConvertTo-Json
  if(@($results|Where-Object{!$_.ok}).Count){exit 3}
 }
 'VerifySums' {
  if(!$Sums){throw 'Sums required'}
  $base=Split-Path -Parent (Resolve-Path -LiteralPath $Sums).ProviderPath;$bad=0;$seen=0
  foreach($line in [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $Sums).ProviderPath)) {
   if(!$line){continue}
   if($line -notmatch '^([0-9a-f]{64})  ([A-Za-z0-9._/-]+)$'){throw 'Malformed SHA256SUMS line'}
   $expected=$Matches[1];$name=$Matches[2]
   if($name -match '(^|/)\.\.(/|$)' -or $name.StartsWith('/')){throw 'Unsafe SHA256SUMS path'}
   $file=Join-Path $base ($name -replace '/','\');$seen++
   $actual=if(Test-Path -LiteralPath $file -PathType Leaf){(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()}else{'missing'}
   $ok=($actual -eq $expected);if(!$ok){$bad++}
   [pscustomobject]@{file=$name;ok=$ok}|ConvertTo-Json -Compress
  }
  if(!$seen){throw 'Empty SHA256SUMS'}
  if($bad){exit 3}
 }
 'Trust' {
  # One machine, by an administrator. For fleets use GPO or Intune instead.
  # Root goes to Trusted Root CAs; the signing certificate goes to Trusted Publishers.
  $root=Read-Root $RootCer;$publisher=Read-Publisher $PublisherCer $root
  $null=Import-Certificate -FilePath (Resolve-Path -LiteralPath $RootCer).ProviderPath -CertStoreLocation 'Cert:\LocalMachine\Root'
  $null=Import-Certificate -FilePath (Resolve-Path -LiteralPath $PublisherCer).ProviderPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher'
  [pscustomobject]@{root=$root.Thumbprint;publisher=$publisher.Thumbprint}|ConvertTo-Json -Compress
 }
 'Untrust' {
  $root=Read-Root $RootCer;$publisher=Read-Publisher $PublisherCer $root
  Remove-Item -LiteralPath ('Cert:\LocalMachine\TrustedPublisher\'+$publisher.Thumbprint) -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath ('Cert:\LocalMachine\Root\'+$root.Thumbprint) -ErrorAction SilentlyContinue
  [pscustomobject]@{root=$root.Thumbprint;publisher=$publisher.Thumbprint;removed=$true}|ConvertTo-Json -Compress
 }
}
