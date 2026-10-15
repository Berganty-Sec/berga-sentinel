# No side effects on import. Native operations are supplied by a separate adapter.
Set-StrictMode -Version Latest
function Invoke-H1Backend($Backend,[string]$Name,[object[]]$Arguments=@()) {
 if(!$Backend.ContainsKey($Name) -or $Backend[$Name] -isnot [scriptblock]){throw 'invalid_adapter'}
 & $Backend[$Name] @Arguments
}
function Assert-H1PublicSnapshot($Value) {
 # Journals have no credentials, keys, certificates, raw config or evidence.
 if($Value -is [Security.SecureString] -or $Value -is [Management.Automation.PSCredential]){throw 'secret_in_journal'}
 if($Value -is [Collections.IDictionary]) {
  foreach($k in $Value.Keys) {
   if($k -match '(?i)password|credential|token|secret|privatekey|rawconfig'){throw 'secret_in_journal'}
   Assert-H1PublicSnapshot $Value[$k]
  }
 } elseif($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) {
  foreach($v in $Value){Assert-H1PublicSnapshot $v}
 } elseif($null -ne $Value -and $Value -isnot [string] -and $Value -isnot [bool] -and $Value -isnot [int] -and $Value -isnot [long]){throw 'invalid_journal_type'}
}
function Get-H1Digest([byte[]]$Bytes) {
 $sha=[Security.Cryptography.SHA256]::Create()
 try {return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
}
function Write-H1Journal([string]$Path,[hashtable]$Record) {
 Assert-H1PublicSnapshot $Record
 $text=ConvertTo-Json -InputObject $Record -Depth 24 -Compress
 $bytes=[Text.Encoding]::UTF8.GetBytes($text)
 if($bytes.Length -gt 1048576){throw 'journal_too_large'}
 $wrapper=@{Format='h1.transaction.v1';Digest=(Get-H1Digest $bytes);Payload=$text}
 $encoded=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $wrapper -Compress))
 $temporary=$Path+'.new-'+[guid]::NewGuid().ToString('N')
 try {
  $file=[IO.FileStream]::new($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try {$file.Write($encoded,0,$encoded.Length);$file.Flush($true)} finally {$file.Dispose()}
  if([IO.File]::Exists($Path)){[IO.File]::Replace($temporary,$Path,[NullString]::Value)}else{[IO.File]::Move($temporary,$Path)}
 } finally {if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
}
function ConvertTo-H1Map($Object) {
 if($null -eq $Object){return $null}
 if($Object -is [Collections.IDictionary]) {return $Object}
 if($Object -is [pscustomobject]) {$map=@{};foreach($x in $Object.PSObject.Properties){$map[$x.Name]=ConvertTo-H1Map $x.Value};return $map}
 if($Object -is [array]) {return ,@($Object|ForEach-Object {ConvertTo-H1Map $_})}
 return $Object
}
function Read-H1Journal([string]$Path) {
 if((Get-Item -LiteralPath $Path).Length -gt 2097152){throw 'journal_too_large'}
 $wrapper=Get-Content -LiteralPath $Path -Raw -Encoding UTF8|ConvertFrom-Json
 if($wrapper.Format -cne 'h1.transaction.v1' -or $wrapper.Digest -cne (Get-H1Digest ([Text.Encoding]::UTF8.GetBytes($wrapper.Payload)))){throw 'journal_integrity'}
 $record=ConvertTo-H1Map ($wrapper.Payload|ConvertFrom-Json)
 Assert-H1PublicSnapshot $record
 if($record.Phase -notin @('prepared','acl','service','committed','rolling_back','rolled_back','recovery_required')){throw 'journal_phase'}
 return $record
}
function Restore-H1Transaction($Backend,[string]$Journal,[hashtable]$Record) {
 # Validate binding BEFORE changing anything. Never overwrite a foreign service.
 Invoke-H1Backend $Backend 'ValidateRecovery' @($Record) | Out-Null
 $Record.Phase='rolling_back';Write-H1Journal $Journal $Record
 $failed=$false
 try {Invoke-H1Backend $Backend 'RestoreService' @($Record.Snapshot) | Out-Null} catch {$failed=$true}
 # Even if SCM restore fails, continue independent ACL restoration in reverse order.
 for($i=$Record.Snapshot.Acls.Count-1;$i -ge 0;$i--) {
  try {Invoke-H1Backend $Backend 'RestoreAcl' @($Record.Snapshot.Acls[$i]) | Out-Null} catch {$failed=$true}
 }
 try {Invoke-H1Backend $Backend 'VerifyRestored' @($Record.Snapshot) | Out-Null} catch {$failed=$true}
 if($failed){$Record.Phase='recovery_required';Write-H1Journal $Journal $Record;throw 'recovery_required'}
 $Record.Phase='rolled_back';Write-H1Journal $Journal $Record
}
function Invoke-H1Registration {
 param([hashtable]$Backend,[string]$Root,[string]$Journal,[Management.Automation.PSCredential]$Credential)
 $lock=$null
 try {
  # Adapter verifies protected journal parent and exclusive installation lock.
  $lock=Invoke-H1Backend $Backend 'AcquireLock' @($Root,$Journal)
  Invoke-H1Backend $Backend 'AssertNoPending' @($Root,$Journal) | Out-Null
  if([IO.File]::Exists($Journal)) {
   $prior=Read-H1Journal $Journal
   if($prior.Root -cne $Root){throw 'journal_binding'}
   if($prior.Phase -notin @('committed','rolled_back')){throw 'pending_recovery'}
   # Each journal is immutable history after completion: choose a NEW name.
   throw 'journal_already_used'
  }
  $plan=Invoke-H1Backend $Backend 'Preflight' @($Root,$Credential)
  $snapshot=Invoke-H1Backend $Backend 'Capture' @($plan)
  Assert-H1PublicSnapshot $snapshot
  $record=@{Schema='h1.registration.v1';Transaction=[guid]::NewGuid().ToString();Root=$Root;Phase='prepared';Snapshot=$snapshot}
  Write-H1Journal $Journal $record
  try {
   foreach($acl in $plan.Acls) {Invoke-H1Backend $Backend 'ApplyAcl' @($acl) | Out-Null}
   Invoke-H1Backend $Backend 'VerifyAcl' @($plan) | Out-Null
   $record.Phase='acl';Write-H1Journal $Journal $record
   # Existing account/password are immutable; new service uses credential only in memory.
   Invoke-H1Backend $Backend 'ApplyService' @($plan,$Credential) | Out-Null
   $record.Phase='service';Write-H1Journal $Journal $record
   Invoke-H1Backend $Backend 'VerifyFinal' @($plan,$snapshot) | Out-Null
   $record.Phase='committed';Write-H1Journal $Journal $record
   return @{Status='registered_stopped';Transaction=$record.Transaction}
  } catch {
   try {Restore-H1Transaction $Backend $Journal $record} catch {
    # Never replace an unknown/pending state with a success result.
    throw 'registration_failed_recovery_required'
   }
   throw 'registration_failed_rolled_back'
  }
 } finally {if($null -ne $lock){$lock.Dispose()}}
}
function Invoke-H1Recovery {
 param([hashtable]$Backend,[string]$Root,[string]$Journal)
 $lock=$null
 try {
  $lock=Invoke-H1Backend $Backend 'AcquireLock' @($Root,$Journal)
  $record=Read-H1Journal $Journal
  if($record.Root -cne $Root){throw 'journal_binding'}
  if($record.Phase -in @('committed','rolled_back')){return @{Status=$record.Phase}}
  Restore-H1Transaction $Backend $Journal $record
  return @{Status='rolled_back'}
 } finally {if($null -ne $lock){$lock.Dispose()}}
}
