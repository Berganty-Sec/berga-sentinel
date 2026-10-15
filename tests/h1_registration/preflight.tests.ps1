param([Parameter(Mandatory)][string]$Area)
$ErrorActionPreference='Stop'
. (Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\packaging'))) 'PreflightPolicy.ps1')
$passed=0
function Fail([scriptblock]$body){$f=$false;try{& $body}catch{$f=$true};if(!$f){throw 'expected_failure'}}
$sid='S-1-5-21-111-222-333-1009'
$cert=@{ContextSid=$sid;Store='CurrentUser\My';Thumbprint=('a'*40);Cng=$true;SilentAcquisition=$true;Accessible=$true;ExportPolicy=0;ClientAuth=$true;NotBefore=[datetime]'2026-10-13Z';NotAfter=[datetime]'2026-10-16Z';Possession=$true}
$now=[datetime]'2026-10-14Z'
Assert-H1CngFacts $cert $sid $now;$passed++
foreach($key in @('Cng','SilentAcquisition','Accessible','ClientAuth','Possession')){$bad=$cert.Clone();$bad[$key]=$false;Fail {Assert-H1CngFacts $bad $sid $now};$passed++}
foreach($kv in @(@('ContextSid','S-1-5-18'),@('Store','LocalMachine\My'),@('ExportPolicy',1),@('Thumbprint','bad'),@('NotAfter',$now),@('NotBefore',$now.AddDays(1)))){$bad=$cert.Clone();$bad[$kv[0]]=$kv[1];Fail {Assert-H1CngFacts $bad $sid $now};$passed++}
$account=@{Name='H1\svc';Sid=$sid;Local=$true;Enabled=$true;Administrator=$false;ServiceLogon=$true}
Assert-H1Account $account;$passed++
foreach($kv in @(@('Enabled',$false),@('Local',$false),@('ServiceLogon',$false),@('Administrator',$true),@('Sid','S-1-5-18'))) {$bad=$account.Clone();$bad[$kv[0]]=$kv[1];Fail {Assert-H1Account $bad};$passed++}
@{Passed=$passed;Failed=0;Scope='H1-A preserved policy specification, synthetic CNG/account facts. NOT execution of native CNG APIs.'}|ConvertTo-Json
