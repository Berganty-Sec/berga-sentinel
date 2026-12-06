"""Read-only software enumeration in explicit registry views with anonymous counters."""

SOFTWARE_QUERY = r"""
function Get-AgentRegistryErrorCode($record) {
    $exception=$record.Exception;
    while($null -ne $exception) {
        if($exception -is [UnauthorizedAccessException] -or
           $exception -is [System.Security.SecurityException]) {return 'permission_denied'};
        $exception=$exception.InnerException;
    };
    return 'windows_api_failed';
};
$items=[System.Collections.Generic.List[object]]::new();
$sources=[System.Collections.Generic.List[object]]::new();
foreach($view in @('Registry64','Registry32')) {
    $summary=[ordered]@{source_id=$(if($view -eq 'Registry64'){'hklm_uninstall_64'}else{'hklm_uninstall_32'});
        registry_view=$view; status='ok'; error=$null; keys_seen=0; selected_entries=0; filtered_entries=0;
        version_present=0; version_missing=0; version_null=0; version_blank=0; version_invalid_type=0;
        unreadable_entries=0; limit_reached=$false};
    $base=$null; $root=$null;
    try {
        if($view -eq 'Registry64' -and ![Environment]::Is64BitOperatingSystem){$summary.status='not_applicable'}
        else {
            $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,
                [Microsoft.Win32.RegistryView]::$view);
            $root=$base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',$false);
            if($null -eq $root){$summary.status='not_available'}
            else {
                foreach($keyName in $root.GetSubKeyNames()) {
                    if($summary.keys_seen -ge 4097 -or $items.Count -ge 4097){$summary.limit_reached=$true;break};
                    $summary.keys_seen++; $entry=$null;
                    try {
                        $entry=$root.OpenSubKey($keyName,$false);
                        if($null -eq $entry){$summary.unreadable_entries++;continue};
                        $options=[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames;
                        $name=$entry.GetValue('DisplayName',$null,$options);
                        if(!$name){$summary.filtered_entries++;continue};
                        $summary.selected_entries++;
                        $version=$entry.GetValue('DisplayVersion',$null,$options);
                        if($entry.GetValueNames() -notcontains 'DisplayVersion'){$summary.version_missing++}
                        elseif($null -eq $version){$summary.version_null++}
                        elseif($version -isnot [string]){$summary.version_invalid_type++}
                        elseif([string]::IsNullOrWhiteSpace($version)){$summary.version_blank++}
                        else {$summary.version_present++};
                        $items.Add([pscustomobject]@{name=$name;version=$version;registry_view=$view});
                    } catch {
                        $summary.unreadable_entries++;
                        $summary.error=Get-AgentRegistryErrorCode $_;
                    } finally {if($null -ne $entry){$entry.Dispose()}}
                };
                if($summary.limit_reached){$summary.status='collection_failed';$summary.error='output_limit'}
                elseif($summary.unreadable_entries){$summary.status='collection_failed';if(!$summary.error){$summary.error='source_unavailable'}};
            }
        }
    } catch {
        $summary.status='collection_failed';
        $summary.error=Get-AgentRegistryErrorCode $_;
    } finally {if($null -ne $root){$root.Dispose()};if($null -ne $base){$base.Dispose()}};
    $sources.Add([pscustomobject]$summary);
};
[pscustomobject]@{items=@($items.ToArray());sources=@($sources.ToArray())}
"""
