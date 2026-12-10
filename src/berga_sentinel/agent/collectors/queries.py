"""Fixed local queries. No user/server interpolation, Win32_Product or online scan."""
from dataclasses import dataclass
from ..models import DiskState, NetworkInterface, FirewallProfile, InstalledSoftware, ServiceState
from .software_query import SOFTWARE_QUERY


@dataclass(frozen=True)
class Query:
    expression: str
    source: str
    fields: tuple[str, ...] = ()
    list_type: type | None = None
    timeout_group: str = 'normal'
    envelope: bool = False


# A separate fixed query prevents obtaining hostname/uptime even temporarily.
MINIMIZED_IDENTITY_QUERY = Query(
    "$o=Get-CimInstance Win32_OperatingSystem -Property Caption,Version,BuildNumber,OSArchitecture; "
    "[pscustomobject]@{windows_edition=$o.Caption; windows_version=$o.Version; "
    "windows_build=$o.BuildNumber; architecture=$o.OSArchitecture}",
    'CIM/Win32_OperatingSystem',
    ('windows_edition', 'windows_version', 'windows_build', 'architecture'))


QUERIES = {
    'identity': Query("$o=Get-CimInstance Win32_OperatingSystem; [pscustomobject]@{hostname=[Environment]::MachineName; windows_edition=$o.Caption; windows_version=$o.Version; windows_build=$o.BuildNumber; architecture=$o.OSArchitecture; uptime_seconds=[long]((Get-Date).ToUniversalTime()-$o.LastBootUpTime.ToUniversalTime()).TotalSeconds}", 'CIM/Win32_OperatingSystem', ('hostname', 'windows_edition', 'windows_version', 'windows_build', 'architecture', 'uptime_seconds')),
    'cpu': Query("@{cpu=((Get-CimInstance Win32_Processor | Select-Object -First 64 -ExpandProperty Name) -join '; ')}", 'CIM/Win32_Processor', ('cpu',)),
    'ram': Query("@{ram_total_bytes=(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory}", 'CIM/Win32_ComputerSystem', ('ram_total_bytes',)),
    'disks': Query("@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object -First 4097 | ForEach-Object { [pscustomobject]@{name=$_.DeviceID; total_bytes=$_.Size; free_bytes=$_.FreeSpace; used_bytes=$(if($null -ne $_.Size -and $null -ne $_.FreeSpace){$_.Size-$_.FreeSpace}else{$null})} })", 'CIM/Win32_LogicalDisk', list_type=DiskState),
    'interfaces': Query("@(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Select-Object -First 4097 | ForEach-Object { [pscustomobject]@{name=$_.NetConnectionID; description=$_.Name; enabled=$_.NetEnabled} })", 'CIM/Win32_NetworkAdapter', list_type=NetworkInterface),
    'firewall': Query("@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [pscustomobject]@{name=[string]$_.Name; enabled=$(if($null -eq $_.Enabled){$null}elseif($_.Enabled.ToString() -eq 'True'){$true}elseif($_.Enabled.ToString() -eq 'False'){$false}else{$null})} })", 'Get-NetFirewallProfile/ActiveStore', list_type=FirewallProfile),
    'active_profiles': Query("@(Get-NetConnectionProfile | Select-Object -First 4097 | ForEach-Object {[string]$_.NetworkCategory} | Sort-Object -Unique)", 'Get-NetConnectionProfile', list_type=str),
    'defender': Query("$d=Get-MpComputerStatus; $u=$d.AntivirusSignatureLastUpdated; @{defender_enabled=$d.AntivirusEnabled; defender_realtime_enabled=$d.RealTimeProtectionEnabled; defender_signature_version=$d.AntivirusSignatureVersion; defender_signature_updated=$(if($u -and $u.Year -gt 1900){$u.ToUniversalTime().ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{$null}); defender_tamper_protected=$d.IsTamperProtected; defender_running_mode=$(if($null -eq $d.AMRunningMode){$null}else{[string]$d.AMRunningMode})}", 'Get-MpComputerStatus', ('defender_enabled', 'defender_realtime_enabled', 'defender_signature_version', 'defender_signature_updated', 'defender_tamper_protected', 'defender_running_mode')),
    'uac': Query("$p=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; @{uac_enabled=$(if($null -eq $p.EnableLUA){$null}elseif($p.EnableLUA -eq 0){$false}elseif($p.EnableLUA -eq 1){$true}else{throw 'unexpected UAC value'}); uac_admin_prompt=$(if($null -eq $p.ConsentPromptBehaviorAdmin){$null}else{[int]$p.ConsentPromptBehaviorAdmin}); uac_secure_desktop=$(if($null -eq $p.PromptOnSecureDesktop){$null}else{$p.PromptOnSecureDesktop -ne 0})}", 'Registry/EnableLUA', ('uac_enabled', 'uac_admin_prompt', 'uac_secure_desktop')),
    'updates_service': Query("$w=Get-Service wuauserv; @{updates_service_state=$w.Status.ToString(); updates_service_start=$w.StartType.ToString()}", 'Get-Service/wuauserv', ('updates_service_state', 'updates_service_start'), timeout_group='updates'),
    'updates_last': Query("$s=New-Object -ComObject Microsoft.Update.AutoUpdate; $d=$s.Results.LastInstallationSuccessDate; @{updates_last_install=$(if($d -and $d.Year -gt 1900){[DateTime]::SpecifyKind($d,[DateTimeKind]::Utc).ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{$null})}", 'WindowsUpdate/AutoUpdate.Results', ('updates_last_install',), timeout_group='updates'),
    # Schema 1.1 hardening controls: registry, CIM and Shell sources readable without administrator rights.
    'bitlocker': Query("$v=(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive+'\\').Self.ExtendedProperty('System.Volume.BitLockerProtection'); @{bitlocker_system_drive=$(if($null -eq $v){$null}else{[int]$v})}", 'Shell/System.Volume.BitLockerProtection', ('bitlocker_system_drive',)),
    'secure_boot': Query("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State'; $v=$(if(Test-Path $k){(Get-ItemProperty $k).UEFISecureBootEnabled}else{$null}); @{secure_boot_enabled=$(if($null -eq $v){$null}elseif($v -eq 1){$true}elseif($v -eq 0){$false}else{throw 'unexpected Secure Boot value'})}", 'Registry/SecureBoot/State', ('secure_boot_enabled',)),
    'remote_desktop': Query("$t=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'; $w=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -ErrorAction SilentlyContinue; $p=Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -ErrorAction SilentlyContinue; $deny=$(if($null -ne $p -and $null -ne $p.fDenyTSConnections){$p.fDenyTSConnections}else{$t.fDenyTSConnections}); $nla=$(if($null -ne $p -and $null -ne $p.UserAuthentication){$p.UserAuthentication}elseif($null -ne $w){$w.UserAuthentication}else{$null}); @{remote_desktop_enabled=$(if($null -eq $deny){$null}else{$deny -eq 0}); remote_desktop_nla=$(if($null -eq $nla){$null}else{$nla -eq 1})}", 'Registry/TerminalServer', ('remote_desktop_enabled', 'remote_desktop_nla')),
    'reboot_pending': Query("@{reboot_pending=[bool]((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'))}", 'Registry/RebootRequired', ('reboot_pending',)),
    'guest_account': Query("$u=@(Get-CimInstance Win32_UserAccount -Filter \"LocalAccount=True AND (SID LIKE 'S-1-5-21-%-501' OR SID LIKE 'S-1-5-21-%-500')\"); $g=@($u | Where-Object {$_.SID -like '*-501'}); $a=@($u | Where-Object {$_.SID -like '*-500'}); @{guest_account_enabled=$(if($g.Count -ne 1){$null}else{-not $g[0].Disabled}); admin_account_enabled=$(if($a.Count -ne 1){$null}else{-not $a[0].Disabled})}", 'CIM/Win32_UserAccount/RID-500-501', ('guest_account_enabled', 'admin_account_enabled')),
    'smb1': Query("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10'; $s=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -ErrorAction SilentlyContinue; @{smb1_enabled=[bool]((Test-Path $k) -and (Get-ItemProperty $k).Start -ne 4) -or ($null -ne $s -and $s.SMB1 -eq 1)}", 'Registry/Services/mrxsmb10', ('smb1_enabled',)),
    # Offline search: only the result of Windows' own last scan, never a new online scan.
    'updates_pending': Query("$a=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate; $se=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $se.Online=$false; $r=$se.Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\"); $u=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings' -ErrorAction SilentlyContinue; $t=[DateTime]::MinValue; $paused=$(if($null -ne $u -and $u.PauseUpdatesExpiryTime -and [DateTime]::TryParse([string]$u.PauseUpdatesExpiryTime,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal',[ref]$t)){$t.ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{$null}); @{updates_pending_count=[int]$r.Updates.Count; updates_paused_until=$paused; updates_last_search=$(if($a -and $a.Year -gt 1900){[DateTime]::SpecifyKind($a,[DateTimeKind]::Utc).ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{$null})}", 'WindowsUpdate/Searcher/offline', ('updates_pending_count', 'updates_last_search', 'updates_paused_until'), timeout_group='updates'),
    'software': Query(SOFTWARE_QUERY, 'Registry/HKLM/Uninstall', list_type=InstalledSoftware, envelope=True),
    'services': Query("@(Get-CimInstance Win32_Service -Filter \"Name='WinDefend' OR Name='WdNisSvc' OR Name='mpssvc' OR Name='wuauserv' OR Name='BITS' OR Name='EventLog' OR Name='SecurityHealthService'\" | ForEach-Object {[pscustomobject]@{name=$_.Name; state=$_.State; startup_type=$_.StartMode}})", 'CIM/Win32_Service/allowlist', list_type=ServiceState),
}
