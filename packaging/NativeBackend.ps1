# Candidate native adapter. Functions on import only. Never used by offline tests.
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'PreflightPolicy.ps1')
function Assert-H1LocalPath([string]$Path,[switch]$AllowMissing) {
 if($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2) -match '[:<>"|?*\x00-\x1f]' -or
    $Path -match '(^|\\)\.\.?($|\\)' -or $Path -match '[ .](\\|$)' -or
    $Path -match '(?i)(^|\\)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|\\|$)'){throw 'unsafe_local_path'}
 $full=[IO.Path]::GetFullPath($Path).TrimEnd('\')
 $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
 if($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ne 'NTFS'){throw 'local_ntfs_required'}
 $part=$full
 while($part) {
  if(Test-Path -LiteralPath $part) {
   $item=Get-Item -LiteralPath $part -Force
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'reparse_rejected'}
  } elseif($part -eq $full -and !$AllowMissing){throw 'required_path_missing'}
  $part=[IO.Path]::GetDirectoryName($part)
 }
 return $full
}
function Get-H1Sid([string]$Name) {return ([Security.Principal.NTAccount]::new($Name)).Translate([Security.Principal.SecurityIdentifier]).Value}
function Get-H1IdentityDigest([string]$Root) {
 $id=Join-Path $Root 'state\agent-id.txt'
 Assert-H1LocalPath $id | Out-Null
 $bytes=[IO.File]::ReadAllBytes($id)
 if($bytes.Length -ne 36 -or [Text.Encoding]::ASCII.GetString($bytes) -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'){throw 'identity_invalid'}
 return Get-H1Digest $bytes
}
function Assert-H1JournalParent([string]$Root,[string]$Journal) {
 $rootFull=Assert-H1LocalPath $Root
 $j=Assert-H1LocalPath $Journal -AllowMissing
 if($j.StartsWith($rootFull+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'journal_must_be_outside_agent_root'}
 $parent=Split-Path -Parent $j
 $expectedParent=$rootFull+'.registration-admin'
 if($parent -ine $expectedParent){throw 'fixed_journal_parent_required'}
 Assert-H1LocalPath $parent | Out-Null
 $acl=Get-Acl -LiteralPath $parent
 $owner=Get-H1Sid $acl.Owner
 if($owner -notin @('S-1-5-18','S-1-5-32-544') -or !$acl.AreAccessRulesProtected){throw 'journal_parent_not_private'}
 foreach($ace in $acl.Access) {
  $sid=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
  if($sid -notin @('S-1-5-18','S-1-5-32-544') -or $ace.AccessControlType -ne 'Allow'){throw 'journal_acl_unsafe'}
 }
 foreach($f in @($j,$j+'.lock')) {
  if(Test-Path -LiteralPath $f) {
   if([Berga.H1.FileGuard]::LinkCount($f) -ne 1){throw 'journal_link_unsafe'}
   $a=Get-Acl -LiteralPath $f
   foreach($ace in $a.Access) {if($ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'journal_acl_unsafe'}}
  }
 }
}
function Get-H1ServiceSnapshot {
 $info=[Berga.H1.NativeService]::Inspect('BergaSentinelAgent')
 if(!$info.Exists){return @{Exists=$false;Binary='';Account='';Start=3;Stopped=$true}}
 return @{Exists=$true;Binary=$info.Binary;Account=$info.Account;Start=$info.Start;Stopped=$info.Stopped}
}
function Assert-H1ServiceBinding($Service,[string]$Root,[string]$Sid) {
 if(!$Service.Exists){return}
 if(!$Service.Stopped -or (Get-H1Sid $Service.Account) -cne $Sid){throw 'service_binding_or_running'}
 # Exact grammar, not substring ownership; binaries must stay in approved release path.
 $match=[regex]::Match($Service.Binary,'^"([^"\r\n]+)" --root "([^"\r\n]+)"$')
 if(!$match.Success -or $match.Groups[2].Value -cne $Root){throw 'foreign_service'}
 $binary=$match.Groups[1].Value
 Assert-H1LocalPath $binary | Out-Null
 if($binary -notmatch ('^'+[regex]::Escape($Root)+'\\releases\\[A-Za-z0-9._-]+\\SentinelAgentService\.exe$')){throw 'foreign_service'}
}
function New-H1DesiredAcl([hashtable]$rule) {
  $acl=if($rule.Directory){[Security.AccessControl.DirectorySecurity]::new()}else{[Security.AccessControl.FileSecurity]::new()}
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
  foreach($sid in @('S-1-5-18','S-1-5-32-544',$rule.Sid)) {
   $rights=if($sid -eq $rule.Sid){$rule.Rights}else{'FullControl'}
   $inherit=if($rule.Directory){[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{[Security.AccessControl.InheritanceFlags]::None}
   $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]$rights,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
  }
  return $acl
}
function Assert-H1DesiredAcl($acl,[hashtable]$rule) {
   if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544'){throw 'acl_verification_failed'}
   $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rules.Count -ne 3){throw 'acl_verification_failed'}
   foreach($ace in $rules) {
    $sid=$ace.IdentityReference.Value
    $rights=if($sid -eq $rule.Sid){[Security.AccessControl.FileSystemRights]$rule.Rights}else{[Security.AccessControl.FileSystemRights]::FullControl}
    $rights=$rights -bor [Security.AccessControl.FileSystemRights]::Synchronize
    if($rule.Directory -and $ace.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'){throw 'acl_verification_failed'}
    if(!$rule.Directory -and $ace.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None){throw 'acl_verification_failed'}
    if($sid -notin @($rule.Sid,'S-1-5-18','S-1-5-32-544') -or $ace.AccessControlType -ne 'Allow' -or $ace.FileSystemRights -ne $rights){throw 'acl_verification_failed'}
   }
}

function New-H1NativeBackend([string]$Account,[string]$Thumbprint,[string]$ApprovedServiceHostSha256) {
 if($env:OS -ne 'Windows_NT'){throw 'windows_required'}
 if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1' -or [IntPtr]::Size -ne 8){throw 'native_requires_windows_powershell51_x64'}
 $framework=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
 if($framework -lt 393295){throw 'native_requires_net46_or_newer'}
 if($Account -notmatch ('^'+[regex]::Escape($env:COMPUTERNAME)+'\\[A-Za-z0-9_-]+$')){throw 'dedicated_local_account_required'}
 if(!(Get-Command Get-LocalUser -ErrorAction SilentlyContinue)){throw 'local_account_tools_missing'}
 # Build is separately supplied; source is not dynamically compiled during registration.
 Add-Type -Path (Join-Path $PSScriptRoot 'NativeService.dll')
 if($ApprovedServiceHostSha256 -notmatch '^[a-f0-9]{64}$'){throw 'approved_service_host_hash_required'}
 $state=@{Account=$Account;Thumbprint=$Thumbprint;HostHash=$ApprovedServiceHostSha256;Plan=$null}
 $backend=@{}
 $backend.AcquireLock={param($root,$journal)
  $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
  if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'administrator_executor_required'}
  Assert-H1JournalParent $root $journal
  # Lock by installation, not by journal filename. Owner-only shared parent, fixed root hash.
  $lockName=(Get-H1Digest ([Text.Encoding]::UTF8.GetBytes($root.ToUpperInvariant())))+'.installation.lock'
  $registration=Join-Path (Split-Path -Parent $journal) $lockName
  if(Test-Path -LiteralPath $registration){Assert-H1LocalPath $registration | Out-Null;if([Berga.H1.FileGuard]::LinkCount($registration) -ne 1){throw 'registration_lock_unsafe'}}
  $runtime=@();foreach($rel in @('state\control.runtime\queue.lock','state\control\queue.lock','state\spool\queue.lock')){$path=Join-Path $root $rel;Assert-H1LocalPath $path | Out-Null;$runtime+=$path}
  return [Berga.H1.LockSet]::new($registration,[string[]]$runtime)
 }.GetNewClosure()
 $backend.AssertNoPending={param($root,$journal)
  foreach($file in Get-ChildItem -LiteralPath (Split-Path -Parent $journal) -Filter '*.json' -File) {
   if($file.FullName -ieq $journal){continue}
   Assert-H1LocalPath $file.FullName | Out-Null
   if([Berga.H1.FileGuard]::LinkCount($file.FullName) -ne 1){throw 'journal_link_unsafe'}
   $other=Read-H1Journal $file.FullName
   if($other.Root -ine $root -or $other.Schema -cne 'h1.registration.v1'){throw 'foreign_journal'}
   if($other.Phase -notin @('committed','rolled_back')){throw 'pending_recovery'}
  }
 }.GetNewClosure()
 $backend.Preflight={param($root,$credential)
  $root=Assert-H1LocalPath $root
  if(!$credential -or $credential.UserName -cne $state.Account){throw 'credential_account_mismatch'}
  $user=Get-LocalUser -Name ($state.Account.Split('\')[1])
  if(!$user.Enabled){throw 'account_disabled'}
  $proof=[Berga.H1.NativeService]::Prove($state.Account,$credential.Password,$state.Thumbprint)
  if($proof.Sid -cne $user.SID.Value -or !$proof.NonAdministrator -or !$proof.CngPossession){throw 'account_proof_failed'}
  Assert-H1Account @{Name=$state.Account;Sid=$proof.Sid;Local=$true;Enabled=[bool]$user.Enabled;Administrator=(!$proof.NonAdministrator);ServiceLogon=$true}
  Assert-H1CngFacts @{ContextSid=$proof.Sid;Store='CurrentUser\My';Thumbprint=$state.Thumbprint;Cng=$true;SilentAcquisition=$true;Accessible=$true;ExportPolicy=0;ClientAuth=$true;NotBefore=$proof.NotBefore;NotAfter=$proof.NotAfter;Possession=[bool]$proof.CngPossession} $proof.Sid ([datetime]::UtcNow)
  $marker=Get-Content -LiteralPath (Join-Path $root 'installation.json') -Raw | ConvertFrom-Json
  if($marker.product -cne 'berga-sentinel' -or $marker.role -cne 'windows-agent'){throw 'installation_marker'}
  $release=(Get-Content -LiteralPath (Join-Path $root 'current.json') -Raw | ConvertFrom-Json).release
  if($release -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' -or $release.Contains('..')){throw 'release_invalid'}
  $binary='"'+$root+'\releases\'+$release+'\SentinelAgentService.exe" --root "'+$root+'"'
  $hostPath=Join-Path $root ('releases\'+$release+'\SentinelAgentService.exe')
  if((Get-FileHash -LiteralPath $hostPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $state.HostHash){throw 'approved_stop_file_host_required'}
  $config=Get-Content -LiteralPath (Join-Path $root 'state\agent.json') -Raw | ConvertFrom-Json
  foreach($pair in @(@('identity_file','state\agent-id.txt'),@('queue_dir','state\spool'),@('control_dir','state\control'))) {
   if($config.($pair[0]) -cne (Join-Path $root $pair[1])){throw 'config_path_mismatch'}
  }
  $identity=Get-H1IdentityDigest $root
  if($config.agent_id -cne [IO.File]::ReadAllText((Join-Path $root 'state\agent-id.txt'))){throw 'identity_config_mismatch'}
  if($config.thumbprint -ine $state.Thumbprint){throw 'certificate_config_mismatch'}
  $svc=Get-H1ServiceSnapshot;Assert-H1ServiceBinding $svc $root $proof.Sid
  $acls=@()
  # Everything is existing; native registrar never creates state or identity.
  $paths=@(Get-Item -LiteralPath $root -Force)+@(Get-ChildItem -LiteralPath $root -Recurse -Force)
  foreach($item in $paths) {
   $path=Assert-H1LocalPath $item.FullName
   if(!$item.PSIsContainer -and [Berga.H1.FileGuard]::LinkCount($path) -ne 1){throw 'hardlink_rejected'}
   $rel=$path.Substring($root.Length).TrimStart('\')
   $mutable=$rel -match '^state\\(spool|control|control\.runtime)(\\|$)'
   $rights=if($mutable){'FullControl'}elseif($item.PSIsContainer -or $rel -match '^releases\\'){'ReadAndExecute'}else{'Read'}
   $acls+=@{Path=$path;Directory=[bool]$item.PSIsContainer;Rights=$rights;Sid=$proof.Sid;Stamp=[Berga.H1.FileGuard]::Stamp($path)}
  }
  foreach($rel in @('state\spool','state\control','state\control.runtime')){if(!(Test-Path -LiteralPath (Join-Path $root $rel) -PathType Container)){throw 'precreated_private_directories_required'}}
  $state.Plan=@{Root=$root;Sid=$proof.Sid;Account=$state.Account;Binary=$binary;Acls=$acls;Identity=$identity;HostPath=$hostPath;HostHash=$state.HostHash;ConfigHash=(Get-FileHash -LiteralPath (Join-Path $root 'state\agent.json') -Algorithm SHA256).Hash}
  return $state.Plan
 }.GetNewClosure()
 $backend.Capture={param($plan)
  $saved=@();foreach($rule in $plan.Acls) {$saved+=@{Path=$rule.Path;Directory=$rule.Directory;Stamp=$rule.Stamp;Sddl=(Get-Acl -LiteralPath $rule.Path).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)}}
  $snapshot=@{Root=$plan.Root;Sid=$plan.Sid;Binary=$plan.Binary;Identity=$plan.Identity;HostPath=$plan.HostPath;HostHash=$plan.HostHash;ConfigHash=$plan.ConfigHash;Service=(Get-H1ServiceSnapshot);Acls=$saved}
  $state.Snapshot=$snapshot
  return $snapshot
 }.GetNewClosure()
 $backend.ApplyAcl={param($rule)
  Assert-H1LocalPath $rule.Path | Out-Null
  if([Berga.H1.FileGuard]::Stamp($rule.Path) -cne $rule.Stamp){throw 'path_changed'}
  $acl=New-H1DesiredAcl $rule
  [Berga.H1.FileGuard]::SetPinnedAcl($rule.Path,$rule.Stamp,$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner))
 }.GetNewClosure()
 $backend.VerifyAcl={param($plan)
  foreach($rule in $plan.Acls) {
   $acl=Get-Acl -LiteralPath $rule.Path
   Assert-H1DesiredAcl $acl $rule
  }
 }.GetNewClosure()
 $backend.ApplyService={param($plan,$credential)
  $svc=Get-H1ServiceSnapshot;Assert-H1ServiceBinding $svc $plan.Root $plan.Sid
  $old=$state.Snapshot.Service
  if($svc.Exists -ne $old.Exists -or ($svc.Exists -and ($svc.Binary -cne $old.Binary -or $svc.Start -ne $old.Start -or $svc.Account -cne $old.Account))){throw 'service_changed_since_snapshot'}
  if($svc.Exists){[Berga.H1.NativeService]::Configure('BergaSentinelAgent',$plan.Binary,3)}else{[Berga.H1.NativeService]::Create('BergaSentinelAgent',$plan.Binary,$plan.Account,$credential.Password)}
 }.GetNewClosure()
 $backend.VerifyFinal={param($plan,$snapshot)
  $svc=Get-H1ServiceSnapshot;Assert-H1ServiceBinding $svc $plan.Root $plan.Sid
  if((Get-FileHash -LiteralPath $plan.HostPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $plan.HostHash -or (Get-FileHash -LiteralPath (Join-Path $plan.Root 'state\agent.json') -Algorithm SHA256).Hash -cne $snapshot.ConfigHash){throw 'configuration_changed'}
  if(!$svc.Exists -or $svc.Binary -cne $plan.Binary -or $svc.Start -ne 3 -or (Get-H1IdentityDigest $plan.Root) -cne $snapshot.Identity){throw 'final_verification_failed'}
 }.GetNewClosure()
 $backend.ValidateRecovery={param($record)
  if($record.Schema -cne 'h1.registration.v1' -or $record.Root -cne $record.Snapshot.Root){throw 'journal_schema_binding'}
  Assert-H1LocalPath $record.Root | Out-Null
  if((Get-H1IdentityDigest $record.Root) -cne $record.Snapshot.Identity){throw 'identity_changed_recovery_refused'}
  Assert-H1ServiceBinding (Get-H1ServiceSnapshot) $record.Root $record.Snapshot.Sid
  foreach($a in $record.Snapshot.Acls) {
   Assert-H1LocalPath $a.Path | Out-Null
   if([Berga.H1.FileGuard]::Stamp($a.Path) -cne $a.Stamp){throw 'recovery_path_changed'}
   if($a.Path -cne $record.Root -and !$a.Path.StartsWith($record.Root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'journal_path_escape'}
  }
 }.GetNewClosure()
 $backend.RestoreService={param($snapshot)
  $svc=Get-H1ServiceSnapshot;Assert-H1ServiceBinding $svc $snapshot.Root $snapshot.Sid
  if($svc.Exists) {
   $old=$snapshot.Service
   $isOld=$old.Exists -and $svc.Binary -ceq $old.Binary -and $svc.Start -eq $old.Start -and $svc.Account -ceq $old.Account
   $isNew=$svc.Binary -ceq $snapshot.Binary -and $svc.Start -eq 3
   if(!$isOld -and !$isNew){throw 'service_changed_recovery_refused'}
  }
  if($snapshot.Service.Exists){if(!$svc.Exists){throw 'existing_service_missing'};[Berga.H1.NativeService]::Configure('BergaSentinelAgent',$snapshot.Service.Binary,$snapshot.Service.Start)}
  elseif($svc.Exists){if($svc.Binary -cne $snapshot.Binary){throw 'created_service_changed'};[Berga.H1.NativeService]::RemoveCreated('BergaSentinelAgent')}
 }.GetNewClosure()
 $backend.RestoreAcl={param($saved)
  Assert-H1LocalPath $saved.Path | Out-Null
  if([Berga.H1.FileGuard]::Stamp($saved.Path) -cne $saved.Stamp){throw 'recovery_path_changed'}
  $acl=if($saved.Directory){[Security.AccessControl.DirectorySecurity]::new()}else{[Security.AccessControl.FileSecurity]::new()}
  $acl.SetSecurityDescriptorSddlForm($saved.Sddl)
  [Berga.H1.FileGuard]::SetPinnedAcl($saved.Path,$saved.Stamp,$saved.Sddl)
 }.GetNewClosure()
 $backend.VerifyRestored={param($snapshot)
  $svc=Get-H1ServiceSnapshot
  if($svc.Exists -ne $snapshot.Service.Exists){throw 'rollback_service_mismatch'}
  if($svc.Exists -and ($svc.Binary -cne $snapshot.Service.Binary -or $svc.Start -ne $snapshot.Service.Start -or $svc.Account -cne $snapshot.Service.Account -or !$svc.Stopped)){throw 'rollback_service_mismatch'}
  if((Get-H1IdentityDigest $snapshot.Root) -cne $snapshot.Identity){throw 'identity_changed'}
  foreach($saved in $snapshot.Acls) {
   $sddl=(Get-Acl -LiteralPath $saved.Path).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group)
   if($sddl -cne $saved.Sddl){throw 'rollback_acl_mismatch'}
  }
 }.GetNewClosure()
 return $backend
}
