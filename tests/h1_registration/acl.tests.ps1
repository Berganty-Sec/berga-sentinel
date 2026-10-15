param([Parameter(Mandatory)][string]$Area)
$ErrorActionPreference='Stop'
. (Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\packaging'))) 'NativeBackend.ps1')
$passed=0
function Assert($ok){if(!$ok){throw 'assertion'}}
function Fail([scriptblock]$body){$caught=$false;try{& $body}catch{$caught=$true};Assert $caught}
$sid='S-1-5-21-111-222-333-1009' # Synthetic SID: never resolved to an account.
foreach($dir in @($true,$false)) {
 foreach($rights in @('Read','ReadAndExecute','FullControl')) {
  $rule=@{Directory=$dir;Sid=$sid;Rights=$rights}
  $acl=New-H1DesiredAcl $rule
  Assert-H1DesiredAcl $acl $rule
  Assert ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544')
  $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));Assert ($rules.Count -eq 3)
  $executor=@($rules|Where-Object {$_.IdentityReference.Value -eq $sid})[0]
  Assert (([int]$executor.FileSystemRights -band 0x100000) -ne 0) # Synchronize added by FileSystemAccessRule.
  if($rights -eq 'FullControl'){Assert (([int]$executor.FileSystemRights -band 0x1f01ff) -eq 0x1f01ff)}
  $passed++
 }
}
$rule=@{Directory=$true;Sid=$sid;Rights='FullControl'}
$acl=New-H1DesiredAcl $rule
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]::Read,[Security.AccessControl.AccessControlType]::Allow))
Fail {Assert-H1DesiredAcl $acl $rule};$passed++
$acl=New-H1DesiredAcl $rule;$acl.SetAccessRuleProtection($false,$true)
Fail {Assert-H1DesiredAcl $acl $rule};$passed++
$acl=New-H1DesiredAcl $rule;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new($sid))
Fail {Assert-H1DesiredAcl $acl $rule};$passed++
$acl=New-H1DesiredAcl @{Directory=$true;Sid=$sid;Rights='Read'}
Fail {Assert-H1DesiredAcl $acl $rule};$passed++
$acl=New-H1DesiredAcl @{Directory=$false;Sid=$sid;Rights='FullControl'}
Fail {Assert-H1DesiredAcl $acl $rule};$passed++
@{Passed=$passed;Failed=0;Scope='Real .NET ACL objects IN MEMORY only; no filesystem ACL read/write or account resolution'}|ConvertTo-Json
