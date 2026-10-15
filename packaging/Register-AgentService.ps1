[CmdletBinding()]
param([Parameter(Mandatory)][string]$Root,[Parameter(Mandatory)][string]$Journal,
 [ValidateSet('Register','Recover')][string]$Operation='Register',
 [string]$Account,[string]$Thumbprint,[string]$ApprovedServiceHostSha256,[switch]$Apply,[switch]$ApprovedH1Environment)
$ErrorActionPreference='Stop'
if(!$Apply){Write-Output 'Preview only. No SCM, credential, certificate or ACL access.';exit 0}
if(!$ApprovedH1Environment){throw 'H1-B approval required before native operations'}
. (Join-Path $PSScriptRoot 'ServiceTransaction.ps1')
. (Join-Path $PSScriptRoot 'NativeBackend.ps1')
$Root=Assert-H1LocalPath $Root
$credential=$null
try {
 $backend=New-H1NativeBackend -Account $Account -Thumbprint $Thumbprint -ApprovedServiceHostSha256 $ApprovedServiceHostSha256
 if($Operation -eq 'Recover') {Invoke-H1Recovery -Backend $backend -Root $Root -Journal $Journal | ConvertTo-Json;exit 0}
 $credential=Get-Credential -UserName $Account -Message 'Approved H1 dedicated service account; credentials remain in memory'
 if(!$credential){throw 'credential_cancelled'}
 Invoke-H1Registration -Backend $backend -Root $Root -Journal $Journal -Credential $credential | ConvertTo-Json
} catch {Write-Error 'Registration unavailable; inspect sanitized journal and recovery status. No secret diagnostics emitted.';exit 1}
finally {if($credential){$credential.Password.Dispose();$credential=$null}}
