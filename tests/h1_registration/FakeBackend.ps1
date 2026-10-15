param([Parameter(Mandatory)][string]$Area)
$ErrorActionPreference='Stop'
. (Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\packaging'))) 'ServiceTransaction.ps1')
$script:results=@()
$runtime=Join-Path $Area 'tests\runtime'
[IO.Directory]::CreateDirectory($runtime)|Out-Null
function Assert($Value){if(!$Value){throw 'assertion_failed'}}
function Throws([scriptblock]$Action,[string]$Expected) {
 $seen=$false;try {& $Action|Out-Null} catch {$seen=$true;if($Expected -and $_.Exception.Message -notlike ('*'+$Expected+'*')){throw 'unexpected_failure_type'}}
 if(!$seen){throw 'missing_expected_failure'}
}
function Case([string]$Name,[scriptblock]$Action) {
 & $Action
 $script:results+=@{Name=$Name;Result='PASS'}
}
function Step($State,[string]$Name,[string]$Phase) {
 $State.Calls.Add($Name+':'+$Phase)|Out-Null
 if($State.Fail -eq ($Name+':'+$Phase)){$State.Fail='';throw 'synthetic_failure_no_secrets'}
}
function Fixture([bool]$Existing=$false) {
 $folder=Join-Path $runtime ([guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($folder)|Out-Null
 $state=@{Folder=$folder;Root='C:\H1';Identity=('a'*64);Acls=@{root='old-root';identity='old-identity';queue='old-queue'};Service=@{Exists=$Existing;Binary='old';Account='H1\svc';Start=2;Stopped=$true};Fail='';Calls=[Collections.Generic.List[string]]::new()}
 $state.InitialAcls=$state.Acls.Clone();$state.InitialService=$state.Service.Clone()
 $backend=@{}
 $backend.AcquireLock={param($root,$journal)
  Step $state 'Lock' 'before'
  return [IO.FileStream]::new((Join-Path $state.Folder 'installation.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
 }.GetNewClosure()
 $backend.AssertNoPending={param($root,$journal)
  foreach($file in Get-ChildItem -LiteralPath $state.Folder -Filter '*.json' -File) {
   if($file.FullName -eq $journal){continue}
   $other=Read-H1Journal $file.FullName
   if($other.Root -cne $root){throw 'foreign_journal'}
   if($other.Phase -notin @('committed','rolled_back')){throw 'pending_recovery'}
  }
 }.GetNewClosure()
 $backend.Preflight={param($root,$credential)
  Step $state 'Preflight' 'before'
  if($root -cne $state.Root){throw 'binding'}
  if($credential -and $credential.UserName -cne 'H1\svc'){throw 'credential_account_mismatch'}
  return @{Root=$root;Identity=$state.Identity;Acls=@('root','identity','queue');Binary='new';Account='H1\svc'}
 }.GetNewClosure()
 $backend.Capture={param($plan)
  Step $state 'Capture' 'before'
  $saved=@();foreach($k in @('root','identity','queue')){$saved+=@{Path=$k;Sddl=$state.Acls[$k]}}
  return @{Root=$state.Root;Identity=$state.Identity;Acls=$saved;Service=$state.Service.Clone()}
 }.GetNewClosure()
 $backend.ApplyAcl={param($key)
  Step $state ('ApplyAcl-'+$key) 'before';$state.Acls[$key]='new-'+$key;Step $state ('ApplyAcl-'+$key) 'after'
 }.GetNewClosure()
 $backend.VerifyAcl={param($plan)Step $state 'VerifyAcl' 'before';foreach($k in $plan.Acls){if($state.Acls[$k] -cne ('new-'+$k)){throw 'acl_mismatch'}}}.GetNewClosure()
 $backend.ApplyService={param($plan,$credential)
  Step $state 'ApplyService' 'before';$state.Service=@{Exists=$true;Binary='new';Account='H1\svc';Start=3;Stopped=$true};Step $state 'ApplyService' 'after'
 }.GetNewClosure()
 $backend.VerifyFinal={param($plan,$snapshot)
  Step $state 'VerifyFinal' 'before'
  if($state.Identity -cne $snapshot.Identity -or !$state.Service.Stopped -or $state.Service.Binary -cne 'new'){throw 'final_mismatch'}
 }.GetNewClosure()
 $backend.ValidateRecovery={param($record)
  Step $state 'ValidateRecovery' 'before'
  if($record.Root -cne $state.Root -or $record.Snapshot.Identity -cne $state.Identity){throw 'recovery_binding'}
  if($state.Service.Account -cne 'H1\svc'){throw 'foreign_service'}
 }.GetNewClosure()
 $backend.RestoreService={param($snapshot)Step $state 'RestoreService' 'before';$state.Service=$snapshot.Service.Clone()}.GetNewClosure()
 $backend.RestoreAcl={param($saved)Step $state ('RestoreAcl-'+$saved.Path) 'before';$state.Acls[$saved.Path]=$saved.Sddl}.GetNewClosure()
 $backend.VerifyRestored={param($snapshot)
  Step $state 'VerifyRestored' 'before'
  foreach($saved in $snapshot.Acls){if($state.Acls[$saved.Path] -cne $saved.Sddl){throw 'acl_restore_mismatch'}}
  if($state.Service.Binary -cne $snapshot.Service.Binary -or $state.Service.Exists -ne $snapshot.Service.Exists){throw 'service_restore_mismatch'}
 }.GetNewClosure()
 return @{Backend=$backend;State=$state;Journal=(Join-Path $folder 'tx.json')}
}
function Register($f,$credential=$null) {Invoke-H1Registration -Backend $f.Backend -Root $f.State.Root -Journal $f.Journal -Credential $credential}
function Recover($f) {Invoke-H1Recovery -Backend $f.Backend -Root $f.State.Root -Journal $f.Journal}
function Restored($f) {
 foreach($k in $f.State.InitialAcls.Keys){Assert ($f.State.Acls[$k] -ceq $f.State.InitialAcls[$k])}
 Assert ($f.State.Service.Binary -ceq $f.State.InitialService.Binary)
 Assert ($f.State.Service.Exists -eq $f.State.InitialService.Exists)
 Assert ($f.State.Identity -ceq ('a'*64))
}
