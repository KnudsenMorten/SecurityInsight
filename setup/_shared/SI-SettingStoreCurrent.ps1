#Requires -Version 5.1
<#
    SecurityInsight -- IS THIS INSTALL'S DATABASE NEW ENOUGH FOR THE SETUP SCRIPT A PERSON RUNS (3.1.121).

    Loaded by setup\Set-SIProSetting.ps1 and setup\Upgrade-SIToPro.ps1, which a person runs with that person's own rights.
    It is a file of setup, not of the engine: the engine's jobs never ask this, so their database identity needs no right for it.
    Defines one function, runs nothing. PowerShell 5.1 + 7. No modules.
#>

function Assert-SISettingStoreCurrent {
    <#
        3.1.121: a person runs a setup script of THIS release on an install whose database is of an earlier one: the settings are
        written through cfg.SettingSet, which came with 3.1.112. Asked BEFORE anything is changed; it throws one plain line with the
        version the install runs. Older = the recorded schema version (cfg.InstallState 'SchemaVersion') is before 3.1.112 and the
        procedure is not there; a version that is not known, or a database that does not answer here, stops nothing (the write
        itself says what is wrong).
    #>
    param([Parameter(Mandatory)]$Store)
    $row = $null
    try {
        $row = @(& $Store.Invoke "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL AND OBJECT_ID(N'cfg.SettingSet') IS NULL SELECT (SELECT [Version] FROM cfg.InstallState WHERE Name = N'SchemaVersion') AS SchemaRelease, (SELECT Value FROM cfg.InstallState WHERE Name = N'EngineFingerprint') AS EngineFingerprint;" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ }) | Select-Object -First 1
    } catch { return }
    if (-not $row) { return }
    $get = { param($k) if ($row -is [System.Collections.IDictionary]) { $row[$k] } elseif ($row.PSObject.Properties[$k]) { $row.$k } }
    $schema = $null
    if (-not [version]::TryParse(("$(& $get 'SchemaRelease')".Trim()), [ref]$schema) -or $schema -ge [version]'3.1.112') { return }
    $runs = ''; try { $runs = [string](ConvertFrom-Json -InputObject ([string](& $get 'EngineFingerprint'))).version } catch { $runs = '' }
    $v = $null; if (-not [version]::TryParse("$runs".Trim(), [ref]$v)) { $runs = [string]$schema }
    throw ('This install runs {0}. Update it first, then run this again. Nothing was changed.' -f $runs.Trim())
}
