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
Case 'New installation commits stopped service; identity unchanged' {
 $f=Fixture;$out=Register $f;Assert ($out.Status -eq 'registered_stopped');Assert ($f.State.Service.Stopped);Assert ((Read-H1Journal $f.Journal).Phase -eq 'committed');Assert ($f.State.Identity -eq ('a'*64))
}
Case 'Existing installation updates binary only; recovery committed is no-op' {
 $f=Fixture $true;Register $f|Out-Null;Assert ($f.State.Service.Account -eq 'H1\svc');Assert ((Recover $f).Status -eq 'committed')
}
foreach($failure in @('Preflight:before','Capture:before')) {
 Case "Fail before mutation: $failure" {$f=Fixture;$f.State.Fail=$failure;Throws {Register $f} '';Restored $f;Assert (![IO.File]::Exists($f.Journal))}
}
foreach($failure in @('ApplyAcl-root:before','ApplyAcl-root:after','ApplyAcl-identity:after','ApplyAcl-queue:after','VerifyAcl:before','ApplyService:before','ApplyService:after','VerifyFinal:before')) {
 foreach($exists in @($false,$true)) {
  Case "Partial failure rollback $failure existing=$exists" {
   $f=Fixture $exists;$f.State.Fail=$failure;Throws {Register $f} 'registration_failed_rolled_back';Restored $f;Assert ((Read-H1Journal $f.Journal).Phase -eq 'rolled_back')
  }
 }
}
Case 'ACL rollback reverse order' {
 $f=Fixture;$f.State.Fail='ApplyService:after';Throws {Register $f} ''
 $calls=@($f.State.Calls|Where-Object {$_ -like 'RestoreAcl-*'})
 Assert (($calls -join ',') -eq 'RestoreAcl-queue:before,RestoreAcl-identity:before,RestoreAcl-root:before')
}
Case 'Rollback failure remains pending; explicit retry recovers' {
 $f=Fixture
 $f.Backend.VerifyFinal={param($plan,$snapshot)throw 'synthetic_final_failure'}
 $f.State.Fail='RestoreAcl-identity:before'
 Throws {Register $f} 'recovery_required';Assert ((Read-H1Journal $f.Journal).Phase -eq 'recovery_required')
 Assert ((Recover $f).Status -eq 'rolled_back');Restored $f
}
Case 'SCM rollback failure does not suppress independent ACL restores' {
 $f=Fixture;$f.Backend.VerifyFinal={param($plan,$snapshot)throw 'synthetic_final_failure'};$f.State.Fail='RestoreService:before'
 Throws {Register $f} 'recovery_required'
 Assert ($f.State.Acls.root -eq 'old-root' -and $f.State.Acls.identity -eq 'old-identity')
 Recover $f|Out-Null;Restored $f
}
Case 'Exclusive lock rejects concurrent registration without mutations' {
 $f=Fixture;$lock=& $f.Backend.AcquireLock $f.State.Root $f.Journal
 try {Throws {Register $f} '';Restored $f;Assert (![IO.File]::Exists($f.Journal))}finally{$lock.Dispose()}
 Register $f|Out-Null
}
Case 'Credential mismatch rejects before any mutation' {
 $f=Fixture;$secret=ConvertTo-SecureString 'synthetic-test-only' -AsPlainText -Force
 try {$cred=[Management.Automation.PSCredential]::new('H1\other',$secret);Throws {Register $f $cred} 'credential_account_mismatch';Restored $f}finally{$secret.Dispose()}
}
Case 'Synthetic credential is never serialized or emitted' {
 $f=Fixture;$secret=ConvertTo-SecureString 'synthetic-test-only' -AsPlainText -Force
 try {$cred=[Management.Automation.PSCredential]::new('H1\svc',$secret);$out=Register $f $cred;$json=Get-Content -LiteralPath $f.Journal -Raw
  Assert ($json -notmatch 'synthetic-test-only|SecureString|PSCredential|password');Assert (($out|ConvertTo-Json) -notmatch 'synthetic-test-only')
 }finally{$secret.Dispose()}
}
Case 'Journal refuses secret-shaped values' {
 $f=Fixture
 Throws {Write-H1Journal $f.Journal @{Password='not-real'}} 'secret_in_journal'
 $secret=ConvertTo-SecureString 'synthetic' -AsPlainText -Force
 try {Throws {Write-H1Journal $f.Journal @{Value=$secret}} 'secret_in_journal'}finally{$secret.Dispose()}
 Assert (![IO.File]::Exists($f.Journal))
}
Case 'Used journal never overwritten by reexecution' {
 $f=Fixture;Register $f|Out-Null;$before=[IO.File]::ReadAllText($f.Journal)
 Throws {Register $f} 'journal_already_used';Assert ([IO.File]::ReadAllText($f.Journal) -ceq $before)
}
Case 'Crash after SCM mutation recovers from on-disk prepared snapshot' {
 $f=Fixture;$plan=& $f.Backend.Preflight $f.State.Root $null;$snapshot=& $f.Backend.Capture $plan
 $record=@{Schema='h1.registration.v1';Transaction='synthetic';Root=$f.State.Root;Phase='prepared';Snapshot=$snapshot}
 Write-H1Journal $f.Journal $record
 foreach($acl in $plan.Acls){& $f.Backend.ApplyAcl $acl}
 & $f.Backend.ApplyService $plan $null
 # A new controller reads only durable snapshot; prior controller record is discarded.
 $record=$null;$plan=$null
 Assert ((Recover $f).Status -eq 'rolled_back');Restored $f
 Assert ((Recover $f).Status -eq 'rolled_back')
}
Case 'Pending recovery blocks a new registration' {
 $f=Fixture;$plan=& $f.Backend.Preflight $f.State.Root $null;$snapshot=& $f.Backend.Capture $plan
 Write-H1Journal $f.Journal @{Schema='h1.registration.v1';Transaction='synthetic';Root=$f.State.Root;Phase='acl';Snapshot=$snapshot}
 Throws {Register $f} 'pending_recovery';Restored $f
}
Case 'Tampered journal fails integrity before recovery operations' {
 $f=Fixture;Register $f|Out-Null;$text=[IO.File]::ReadAllText($f.Journal);[IO.File]::WriteAllText($f.Journal,$text.Replace('committed','corrupted'))
 $before=$f.State.Calls.Count;Throws {Recover $f} 'journal_integrity'
 Assert (@($f.State.Calls|Select-Object -Skip $before|Where-Object {$_ -like 'Restore*'}).Count -eq 0)
}
Case 'Journal binding and identity change block recovery' {
 $f=Fixture;$plan=& $f.Backend.Preflight $f.State.Root $null;$snapshot=& $f.Backend.Capture $plan
 Write-H1Journal $f.Journal @{Schema='h1.registration.v1';Transaction='synthetic';Root=$f.State.Root;Phase='service';Snapshot=$snapshot}
 $f.State.Identity='different';Throws {Recover $f} 'recovery_binding'
 Assert (@($f.State.Calls|Where-Object {$_ -like 'Restore*'}).Count -eq 0)
}
Case 'Foreign service not overwritten during recovery' {
 $f=Fixture;$plan=& $f.Backend.Preflight $f.State.Root $null;$snapshot=& $f.Backend.Capture $plan
 Write-H1Journal $f.Journal @{Schema='h1.registration.v1';Transaction='synthetic';Root=$f.State.Root;Phase='service';Snapshot=$snapshot}
 $f.State.Service.Account='FOREIGN\user';Throws {Recover $f} 'foreign_service'
 Assert ($f.State.Service.Account -eq 'FOREIGN\user')
}
Case 'Unwritable journal stage causes no mutation' {
 $f=Fixture;$f.Journal=Join-Path $f.State.Folder 'absent\tx.json';Throws {Register $f} '';Restored $f
}
Case 'Candidate scripts parse without invoking native adapter or entrypoint' {
 $packaging=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\packaging'))
 foreach($name in @('ServiceTransaction.ps1','NativeBackend.ps1','Register-AgentService.ps1')) {
  $tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile((Join-Path $packaging $name),[ref]$tokens,[ref]$errors)|Out-Null
  Assert ($errors.Count -eq 0)
 }
 $entry=Get-Content -LiteralPath (Join-Path $packaging 'Register-AgentService.ps1') -Raw
 Assert ($entry.IndexOf('if(!$Apply)') -lt $entry.IndexOf('Get-Credential'))
 Assert ($entry -notmatch 'Start-Service|Stop-Service|ExecutionPolicy|ConvertFrom-SecureString|GetNetworkCredential|sc\.exe')
 $native=Get-Content -LiteralPath (Join-Path $packaging 'NativeService.cs') -Raw
 Assert ($native -match 'ZeroFreeGlobalAllocUnicode')
 Assert ($native -notmatch 'SecureStringToBSTR|PtrToStringUni\(p\)|Console\.Write')
}

Case 'New journal name cannot bypass pending recovery' {
 $f=Fixture;$plan=& $f.Backend.Preflight $f.State.Root $null;$snapshot=& $f.Backend.Capture $plan
 Write-H1Journal $f.Journal @{Schema='h1.registration.v1';Transaction='synthetic';Root=$f.State.Root;Phase='acl';Snapshot=$snapshot}
 $f.Journal=Join-Path $f.State.Folder 'different.json'
 Throws {Register $f} 'pending_recovery';Restored $f;Assert (![IO.File]::Exists($f.Journal))
}
Case 'New journal allows idempotent update after previous commit' {
 $f=Fixture;Register $f|Out-Null;$old=[IO.File]::ReadAllText($f.Journal)
 $f.Journal=Join-Path $f.State.Folder 'next.json';Register $f|Out-Null
 Assert ((Read-H1Journal $f.Journal).Phase -eq 'committed')
 Assert ([IO.File]::ReadAllText((Join-Path $f.State.Folder 'tx.json')) -ceq $old)
}

@{Runtime=$PSVersionTable.PSVersion.ToString();Passed=$script:results.Count;Failed=0;Scope='Real local journals/locks; synthetic SCM/ACL/CNG/credentials; native adapter never executed';Cases=$script:results}|ConvertTo-Json -Depth 5
