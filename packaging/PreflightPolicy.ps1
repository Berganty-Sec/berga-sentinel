# Pure policy: no accounts, files, certificates or services are accessed.
Set-StrictMode -Version Latest
function Assert-H1Account {
 param([hashtable]$Account)
 foreach($k in @('Name','Sid','Local','Enabled','Administrator','ServiceLogon')) {
  if(!$Account.ContainsKey($k)){throw "Missing account fact: $k"}
 }
 if($Account.Name -notmatch '^[A-Za-z0-9_-]+\\[A-Za-z0-9_-]+$' -or
    $Account.Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or
    $Account.Sid -match '-(500|501)$'){throw 'Dedicated local account required'}
 foreach($k in @('Local','Enabled','ServiceLogon')) {
  if($Account[$k] -isnot [bool] -or !$Account[$k]){throw "Account requirement failed: $k"}
 }
 if($Account.Administrator -isnot [bool] -or $Account.Administrator){throw 'Administrator account rejected'}
}
function Assert-H1CngFacts {
 param([hashtable]$Certificate,[string]$AccountSid,[datetime]$Now)
 # These supplied facts are TEST/PLAN inputs, NEVER proof of possession.
 foreach($k in @('ContextSid','Store','Thumbprint','Cng','SilentAcquisition','Accessible','ExportPolicy','ClientAuth','NotBefore','NotAfter','Possession')) {
  if(!$Certificate.ContainsKey($k)){throw "Missing certificate fact: $k"}
 }
 if($Certificate.ContextSid -cne $AccountSid -or $Certificate.Store -cne 'CurrentUser\My') {throw 'Wrong certificate context'}
 if($Certificate.Thumbprint -notmatch '^[a-fA-F0-9]{40}$'){throw 'Invalid certificate lookup identifier'}
 foreach($k in @('Cng','SilentAcquisition','Accessible','ClientAuth','Possession')) {
  if($Certificate[$k] -isnot [bool] -or !$Certificate[$k]){throw "Certificate requirement failed: $k"}
 }
 if($Certificate.ExportPolicy -isnot [int] -or $Certificate.ExportPolicy -ne 0){throw 'Non-exportable CNG key required'}
 if($Certificate.NotBefore -isnot [datetime] -or $Certificate.NotAfter -isnot [datetime] -or
    $Certificate.NotBefore -gt $Now -or $Certificate.NotAfter -le $Now){throw 'Certificate lifetime rejected'}
}
