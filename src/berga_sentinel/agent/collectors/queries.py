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
    'defender': Query("$d=Get-MpComputerStatus; @{defender_enabled=$d.AntivirusEnabled; defender_realtime_enabled=$d.RealTimeProtectionEnabled; defender_signature_version=$d.AntivirusSignatureVersion}", 'Get-MpComputerStatus', ('defender_enabled', 'defender_realtime_enabled', 'defender_signature_version')),
    'uac': Query("$p=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'; @{uac_enabled=$(if($null -eq $p.EnableLUA){$null}elseif($p.EnableLUA -eq 0){$false}elseif($p.EnableLUA -eq 1){$true}else{throw 'unexpected UAC value'})}", 'Registry/EnableLUA', ('uac_enabled',)),
    'updates_service': Query("@{updates_service_state=(Get-Service wuauserv).Status.ToString()}", 'Get-Service/wuauserv', ('updates_service_state',), timeout_group='updates'),
    'updates_last': Query("$s=New-Object -ComObject Microsoft.Update.AutoUpdate; $d=$s.Results.LastInstallationSuccessDate; @{updates_last_install=$(if($d -and $d.Year -gt 1900){[DateTime]::SpecifyKind($d,[DateTimeKind]::Utc).ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{$null})}", 'WindowsUpdate/AutoUpdate.Results', ('updates_last_install',), timeout_group='updates'),
    'software': Query(SOFTWARE_QUERY, 'Registry/HKLM/Uninstall', list_type=InstalledSoftware, envelope=True),
    'services': Query("@(Get-CimInstance Win32_Service -Filter \"Name='WinDefend' OR Name='WdNisSvc' OR Name='mpssvc' OR Name='wuauserv' OR Name='BITS' OR Name='EventLog' OR Name='SecurityHealthService'\" | ForEach-Object {[pscustomobject]@{name=$_.Name; state=$_.State; startup_type=$_.StartMode}})", 'CIM/Win32_Service/allowlist', list_type=ServiceState),
}
