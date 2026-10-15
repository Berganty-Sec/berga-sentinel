param([Parameter(Mandatory)][string]$Area,[Parameter(Mandatory)][string]$Folder,[ValidateSet('Crash','Recover')][string]$Mode)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'FakeBackend.ps1') -Area $Area
$f=Fixture
$f.State.Folder=$Folder
$f.Journal=Join-Path $Folder 'tx.json'
$stateFile=Join-Path $Folder 'fake-state.json'
if($Mode -eq 'Crash') {
 $plan=& $f.Backend.Preflight $f.State.Root $null
 $snapshot=& $f.Backend.Capture $plan
 Write-H1Journal $f.Journal @{Schema='h1.registration.v1';Transaction='process-crash-synthetic';Root=$f.State.Root;Phase='prepared';Snapshot=$snapshot}
 foreach($acl in $plan.Acls){& $f.Backend.ApplyAcl $acl}
 & $f.Backend.ApplyService $plan $null
 [IO.File]::WriteAllText($stateFile,(@{Acls=$f.State.Acls;Service=$f.State.Service;Identity=$f.State.Identity}|ConvertTo-Json -Depth 10))
 # Abrupt termination of THIS test process only; no environment/service involved.
 [Diagnostics.Process]::GetCurrentProcess().Kill()
} else {
 $saved=ConvertTo-H1Map (Get-Content -LiteralPath $stateFile -Raw|ConvertFrom-Json)
 $f.State.Acls=$saved.Acls;$f.State.Service=$saved.Service;$f.State.Identity=$saved.Identity
 $result=Recover $f
 Restored $f
 [IO.File]::WriteAllText($stateFile,(@{Acls=$f.State.Acls;Service=$f.State.Service;Identity=$f.State.Identity}|ConvertTo-Json -Depth 10))
 @{Status=$result.Status;Restored=$true;Pid=$PID;Synthetic=$true}|ConvertTo-Json -Compress
}
