#Requires -Version 5.1
<#
    caj-si-updater -- THE POST-ROLL STEP OF THE SETTINGS WRITE RULE (DATA-SI3-B004; the statements: engine\pro-settings\
    SI-SettingWriteDeny.ps1).

    OWNER 2026-12-23 ("no more blocking that makes things harder to use; keep audit and alerts"): the direct write right on
    cfg.Setting is NEVER taken away. Every product writer goes through cfg.SettingSet; a direct change of a control switch --
    whoever makes it -- is written to the audit trail by the trigger cfg.TR_Setting_ControlAudit, and the alert follows. This
    step (the POST-ROLL run only) applies NO DENY: it records once, in cfg.InstallState 'SettingWriteDeny', that the block is
    not applied (state notApplied) -- idempotent: a record already saying so is left as it is. A record another build left
    (applied / lifted / liftedForRollback) is never changed here: the way back (Install-SIGrantProcedure.ps1
    -LiftSettingWriteDeny, and the rollback lift below) still lifts a DENY that exists. Never throws; returns @{ State
    (notApplied | kept | skipped | failed); Lines }.
#>

function Invoke-SIUpdaterSettingDenyStep {
    param([AllowEmptyString()][string]$SIRoot, $Store, [hashtable]$Env = @{}, [string]$SubscriptionId = '', [string]$ResourceGroup = '',
          # accepted for the callers (the web app's version, the grant procedure, this code's version); no DENY is applied
          [scriptblock]$WebVersion, [scriptblock]$GrantApply, [AllowEmptyString()][string]$Release = '')
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param($t) $lines.Add($t); try { Write-UpdLog ('settings write: ' + $t) } catch { Write-Host ('settings write: ' + $t) } }
    $out = { param($s) [pscustomobject]@{ State = $s; Lines = $lines.ToArray() } }
    $why = 'not applied (owner 2026-12-23: no blocking, audit only)'
    try {
        if (-not $Store -or -not $Store.Invoke) { & $say 'no database -- nothing to do'; return (& $out 'skipped') }
        if (-not (Get-Command -Name New-SISettingWriteDenyRecord -ErrorAction SilentlyContinue)) {
            $lib = if ($SIRoot) { [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-SettingWriteDeny.ps1') } else { '' }
            if ($lib -and (Test-Path -LiteralPath $lib)) { . $lib } else { & $say 'this image carries no SI-SettingWriteDeny.ps1 -- nothing changed'; return (& $out 'skipped') }
        }
        if (-not $Release -and $SIRoot) { try { $Release = ([IO.File]::ReadAllText([IO.Path]::Combine($SIRoot, 'VERSION'))).Trim() } catch { $Release = '' } }
        $rec = "$(@(& $Store.Invoke (Get-SISettingWriteDenyRecordSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } else { $_.Value } })"
        $recObj = $null; if ($rec.Trim()) { try { $recObj = $rec | ConvertFrom-Json } catch { $recObj = $null } }
        $state = if ($recObj -and $recObj.PSObject.Properties['state']) { [string]$recObj.state } else { '' }
        if ($state -eq 'notApplied') { & $say ('{0} -- recorded already' -f $why); return (& $out 'notApplied') }
        if ($state) { & $say ('the record says {0} (release {1}) -- left as it is: this step applies no block and changes no right; a block that exists is lifted only by Install-SIGrantProcedure.ps1 -LiftSettingWriteDeny or the rollback lift' -f $state, [string]$recObj.version); return (& $out 'kept') }
        $by = 'caj-si-updater'
        $value = New-SISettingWriteDenyRecord -State notApplied -Version $(if ($Release) { $Release } else { 'unknown' }) -By $by -Reason ('{0}: every product writer uses cfg.SettingSet; cfg.TR_Setting_ControlAudit audits every control-switch change, direct writes included' -f $why)
        $null = & $Store.Invoke (Get-SISettingWriteDenyRecordSql) ([ordered]@{ Value = $value; By = $by }) 'nonquery'
        & $say ('{0} -- recorded' -f $why)
        & $out 'notApplied'
    } catch { try { & $say ('could not be recorded ({0}) -- nothing else changed; the next post-roll run tries again' -f $_.Exception.Message) } catch { }; & $out 'failed' }
}

function Invoke-SIUpdaterSettingDenyLiftForRollback {
    <#
        THE ROLLBACK STEP (Invardia ruling 2026-12-23, DATA-SI3-B004): there is no rollback tool outside the install -- a rollback
        runs in the install's OWN updater (a pull, a signed rollback manifest, a failed proof). Before the updater hands the jobs
        to an OLDER release (-TargetVersion) than the one that recorded the settings write block (cfg.InstallState
        'SettingWriteDeny'; that older web app writes cfg.Setting directly), it lifts the block -- ONLY a block THIS release
        recorded (the same statements as Install-SIGrantProcedure.ps1 -LiftSettingWriteDeny: Get-SISettingWriteDenyLiftSql, which
        refuses another release's record), audited (settings.write-deny.lifted) and read back. It must SUCCEED before the swap:
        a failed lift returns Ok = $false with one clear line, and the caller rolls nothing. A block another release recorded is
        never touched (said). Not older (a forward update, the same release), no record, or a record already lifted: nothing to do.
        -Release: this code's VERSION (default: -SIRoot\VERSION). Returns @{ Ok; Lifted; Line }. Never throws.
    #>
    param($Store, [string]$SIRoot = '', [AllowEmptyString()][string]$TargetVersion = '', [AllowEmptyString()][string]$Release = '', [scriptblock]$Log)
    $say = { param($t) if ($Log) { try { & $Log ('settings write (rollback): ' + $t) } catch { } } }
    $res = { param($ok, $lifted, $line) if ($line) { & $say $line }; [pscustomobject]@{ Ok = [bool]$ok; Lifted = [bool]$lifted; Line = [string]$line } }
    $stop = { param($why) & $res $false $false ('the rollback to {0} is STOPPED -- nothing was swapped: the settings write block on cfg.Setting could not be lifted ({1}). Lift it with setup\Install-SIGrantProcedure.ps1 -LiftSettingWriteDeny (an admin, through the Invardia Support app), then the rollback runs again.' -f $TargetVersion, $why) }
    try {
        # FIRST: is this a rollback at all? A forward update or the same release needs no lift -- decided before anything is
        # loaded, so a forward update is never refused for a library it does not need (the 3.1.112 gate). The same parse as
        # ConvertFrom-SIVersionText (the release's first three parts).
        $ver = { param($t) $m = [regex]::Match("$t", '(\d+)\.(\d+)\.(\d+)'); if ($m.Success) { [version]('{0}.{1}.{2}' -f $m.Groups[1].Value, $m.Groups[2].Value, $m.Groups[3].Value) } else { $null } }
        $target = & $ver $TargetVersion
        if (-not $target) { return (& $res $true $false '') }
        if (-not $Release -and $SIRoot) { try { $Release = ([IO.File]::ReadAllText([IO.Path]::Combine($SIRoot, 'VERSION'))).Trim() } catch { $Release = '' } }
        $mine = & $ver $Release
        if ($mine -and $target -ge $mine) { return (& $res $true $false '') }   # a forward update or the same release: the target knows the block
        if (-not (Get-Command -Name Get-SISettingWriteDenyLiftSql -ErrorAction SilentlyContinue)) {
            $lib = if ($SIRoot) { [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-SettingWriteDeny.ps1') } else { '' }
            if ($lib -and (Test-Path -LiteralPath $lib)) { . $lib } else { return (& $stop 'this image carries no SI-SettingWriteDeny.ps1') }
        }
        # no database at all: no block can be recorded (every install with a block has its database); said, the swap goes on
        if (-not $Store -or -not $Store.Invoke) { return (& $res $true $false 'no database is named -- no settings write block to lift') }
        $recText = [string](@(& $Store.Invoke (Get-SISettingWriteDenyRecordSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } else { $_.Value } })
        # (an empty read is $null, not '': "$recText" -- the normal case, a database with no record, must never throw here)
        if (-not "$recText".Trim()) { return (& $res $true $false '') }
        $rec = $null; try { $rec = $recText | ConvertFrom-Json } catch { $rec = $null }
        if (-not $rec -or -not $rec.PSObject.Properties['state']) { return (& $res $true $false '') }   # no record of a block (the lift SQL itself refuses anything else)
        if ([string]$rec.state -ne 'applied') { return (& $res $true $false '') }
        $recVer = ConvertFrom-SIVersionText ([string]$rec.version)
        if (-not $recVer -or $target -ge $recVer) { return (& $res $true $false '') }
        if (-not $mine -or $recVer -ne $mine) { return (& $res $true $false ('the block was recorded by release {0}, not by this one ({1}) -- it is not touched' -f [string]$rec.version, $Release)) }
        $principals = @(@($rec.principals) | Where-Object { "$_".Trim() } | ForEach-Object { [string]$_ })
        $by = 'caj-si-updater (rollback to {0})' -f $TargetVersion
        $why = 'rollback to {0}: its web app writes cfg.Setting directly, so the block release {1} recorded is lifted first' -f $TargetVersion, $Release
        $restore = @(@($rec.directGrant) | Where-Object { "$_".Trim() } | ForEach-Object { [string]$_ })
        $null = & $Store.Invoke (Get-SISettingWriteDenyLiftSql -Release $Release -Principals $principals -RestoreGrants $restore -By $by -Reason $why -State liftedForRollback) @{} 'reader'
        # read back: the record says lifted, and no DENY of the record's principals (and the roles) is left
        $after = [string](@(& $Store.Invoke (Get-SISettingWriteDenyRecordSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } else { $_.Value } })
        $afterObj = $null; try { $afterObj = $after | ConvertFrom-Json } catch { $afterObj = $null }
        $rows = @(& $Store.Invoke (Get-SISettingWriteDenyStateSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $c = $script:SISettingWriteDeny
        $left = @(@(@($c.Roles) + @($c.MarkerRoles) + $principals | Select-Object -Unique) | Where-Object { $p = $_; @($rows | Where-Object { ([string]$(if ($_ -is [System.Collections.IDictionary]) { $_['Principal'] } else { $_.Principal })) -ieq $p }).Count })
        if (-not $afterObj -or [string]$afterObj.state -ne 'liftedForRollback' -or $left.Count) { return (& $stop ('it did not read back as lifted{0}' -f $(if ($left.Count) { ': still denied to ' + ($left -join ', ') } else { '' }))) }
        try {
            if (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) {
                $null = Write-SIAuditEvent -Store $Store -Action 'settings.write-deny.lifted' -Actor $by -ActorSource 'job' -NoAttribution -Target 'cfg.Setting' -Reason $why -After ([ordered]@{ release = $Release; target = $TargetVersion; principals = $principals })
            }
        } catch { }
        & $res $true $true ('lifted (this release''s own record, read back) before the jobs go back to {0}' -f $TargetVersion)
    } catch { & $stop $_.Exception.Message }
}
