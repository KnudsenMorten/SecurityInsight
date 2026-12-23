#Requires -Version 7.0
<#
    DATA-SI3-019 -- THE SETTINGS IMPORT NEVER OVERWRITES A NEWER DATABASE VALUE.

    setup\Import-SIProSettings.ps1 used to write every planned row into cfg.Setting (Set-SIProSetting -Action Set), so a value
    changed in the web app since the last import was overwritten by the older value from the custom file on the next install
    re-run. Now the import compares with cfg.Setting first: the last WRITER decides (UpdatedBy), not the time -- the guided
    install rewrites the file's configuration block right before every import, so the file always looks newer.
      no row -> write | same value -> nothing (no change-log row) | last written by an import -> write |
      anyone else (the web app, the updater, setup) -> KEPT, listed with both values (informational, exit code unchanged)
    The tagging write switches the v2.2 import check forces off (V1-PARITY-1) are always written.
#>

BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettings.ps1')
    $script:Imp = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Import-SIProSettings.ps1'))
    $script:Cat = @(
        [pscustomobject]@{ name = 'SI_EnableAI';            type = 'bool'; engines = @();           edition = 'community'; secret = $false }
        [pscustomobject]@{ name = 'SI_AssetLimit_Endpoint'; type = 'int';  engines = @('endpoint'); edition = 'community'; secret = $false; min = 0 }
        [pscustomobject]@{ name = 'SI_Sinks_Endpoint';      type = 'list'; engines = @('endpoint'); edition = 'community'; secret = $false }
        [pscustomobject]@{ name = 'SI_StorageAccount';      type = 'text'; engines = @();           edition = 'community'; secret = $false }
    )
    function script:PlanRow($n, $s, $v, $line = 7, $kv = $null) {
        if ($kv) { [pscustomobject]@{ Name = $n; Scope = $s; Value = $null; KeyVaultSecretName = $kv; Line = $line; Source = 'config\SecurityInsight.custom.ps1' } }
        else { [pscustomobject]@{ Name = $n; Scope = $s; Value = $v; Line = $line; Source = 'config\SecurityInsight.custom.ps1' } }
    }
    function script:DbRow($n, $s, $json, $by, $kv = $null) {
        [pscustomobject]@{ Name = $n; Scope = $s; ValueJson = $json; KeyVaultSecretName = $kv; UpdatedAt = [datetime]'2026-12-20T14:02:00'; UpdatedBy = $by }
    }
}

Describe 'DATA-SI3-019: the guard (Get-SIProImportSettingGuard, pure)' {
    It 'no row in the database -> written' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'sta')) -Existing @()
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0; @($g.Same).Count | Should -Be 0
    }
    It 'the database already holds the same value (spacing, a list, a Key Vault name in another case) -> nothing written' {
        $g = Get-SIProImportSettingGuard -Rows @(
                (PlanRow 'SI_StorageAccount' 'solution' 'sta'),
                (PlanRow 'SI_Sinks_Endpoint' 'engine:endpoint' @('a', 'b')),
                (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 25),
                (PlanRow 'OpenAI_apiKey' 'solution' $null 9 'SI-OpenAI-Key')) -Existing @(
                (DbRow 'SI_StorageAccount' 'solution' '"sta"' 'anna@contoso.com'),
                (DbRow 'SI_Sinks_Endpoint' 'engine:endpoint' "[`n  `"a`",`n  `"b`"`n]" 'anna@contoso.com'),
                (DbRow 'si_assetlimit_endpoint' 'ENGINE:endpoint' ' 25 ' 'anna@contoso.com'),
                (DbRow 'OpenAI_apiKey' 'solution' $null 'anna@contoso.com' 'si-openai-key'))
        @($g.Same).Count | Should -Be 4; @($g.Write).Count | Should -Be 0; @($g.Kept).Count | Should -Be 0
    }
    It 'a different value last written by an import -> written (the file is still its source)' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'new')) -Existing @((DbRow 'SI_StorageAccount' 'solution' '"old"' 'installer@contoso.com (import)'))
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0
    }
    It 'a different value last written by <By> -> KEPT, with both values, the file and line, the writer and time' -ForEach @(
        @{ By = 'anna@contoso.com' }, @{ By = 'guided install' }, @{ By = 'caj-si-updater' }, @{ By = 'SecurityInsight update' }
    ) {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old' 41)) -Existing @((DbRow 'SI_StorageAccount' 'solution' '"web"' $By))
        @($g.Write).Count | Should -Be 0
        @($g.Kept).Count | Should -Be 1
        $k = $g.Kept[0]
        $k.SqlValue | Should -Be '"web"'; $k.FileValue | Should -Be '"old"'; $k.UpdatedBy | Should -Be $By
        $k.FileSource | Should -Be 'config\SecurityInsight.custom.ps1, line 41'
        $k.UpdatedAt | Should -Be '2026-12-20 14:02 UTC'
        $k.Text | Should -Match 'the database value stays'
    }
    It 'scopes are separate: a person''s engine:<x> row does not keep the solution row' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_AssetLimit_Endpoint' 'solution' 10), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 10)) `
            -Existing @((DbRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' '50' 'anna@contoso.com'))
        @($g.Write | ForEach-Object Scope) | Should -Be @('solution')
        @($g.Kept | ForEach-Object Scope) | Should -Be @('engine:endpoint')
    }
    It 'a forced V1-parity row (the tagging write switch forced off) is written even over a person''s ON' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_Pro_AssetTagging_Apply' 'solution' $false $null)) `
            -Existing @((DbRow 'SI_Pro_AssetTagging_Apply' 'solution' 'true' 'anna@contoso.com')) -Forced @([pscustomobject]@{ Name = 'SI_Pro_AssetTagging_Apply'; Scope = 'solution' })
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0
    }
    It 'a kept row becomes a note (informational, exit code 0) and leaves the imported rows' {
        $plan = [pscustomobject]@{ Rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old'), (PlanRow 'SI_EnableAI' 'solution' $true)); Skipped = @(); Overrides = @() }
        $g = Get-SIProImportSettingGuard -Rows @($plan.Rows) -Existing @((DbRow 'SI_StorageAccount' 'solution' '"web"' 'anna@contoso.com'))
        $null = Add-SIProImportKeptInfo -Plan $plan -Kept @($g.Kept)
        @($plan.Rows | ForEach-Object Name) | Should -Be @('SI_EnableAI')
        $rv = Get-SIProImportReview -Settings $plan
        $rv.ExitCode | Should -Be 0
        @($rv.Informational).Count | Should -Be 1
        $rv.Informational[0].Text | Should -Match 'SI_StorageAccount.*anna@contoso\.com.*the database value stays'
    }
}

Describe 'DATA-SI3-019: the importer writes settings only through the guard' {
    It 'no bare Set-SIProSetting loop over the plan; the guard''s writer with the forced rows; kept rows to the report' {
        # the importer itself never calls the setting writer: every setting write goes through the guard's writer
        $script:Imp | Should -Not -Match 'Set-SIProSetting\s+-Store'
        $script:Imp | Should -Match ([regex]::Escape('Invoke-SIProImportSettingWrites -Store $store -Catalog $catalog -Rows @($plan.Rows) -Forced @($v1Parity.Forced) -By $by'))
        $script:Imp | Should -Match ([regex]::Escape('Add-SIProImportKeptInfo -Plan $plan -Kept @($settingGuard.Kept)'))
        # the plan (no -Apply) says what -Apply will keep
        $script:Imp | Should -Match ([regex]::Escape('Get-SIProImportSettingGuard -Rows @($plan.Rows) -Existing @(Read-SIProImportSettingRows -Store $store) -Forced @($v1Parity.Forced) -Resets @(Read-SIProImportSettingResets -Store $store)'))
    }
}

Describe 'DATA-SI3-019 (review): a web-app "Reset to default" is a change too -- no row is not "never set"' {
    BeforeAll { function script:ResetRow($n, $s, $by) { [pscustomobject]@{ Name = $n; Scope = $s; Action = 'Reset'; ChangedBy = $by; ChangedAt = [datetime]'2026-12-21T09:30:00' } } }
    It 'reset by a person in the web app: KEPT (the default stays), reported with the file value and who reset it' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old' 12)) -Existing @() -Resets @((ResetRow 'SI_StorageAccount' 'solution' 'anna@contoso.com'))
        @($g.Write).Count | Should -Be 0
        @($g.Kept).Count | Should -Be 1
        $g.Kept[0].SqlValue | Should -Be 'the default (reset)'
        $g.Kept[0].UpdatedBy | Should -Be 'anna@contoso.com'
        $g.Kept[0].Text | Should -Match 'reset to the default by anna@contoso\.com at 2026-12-21 09:30 UTC.*line 12.*"old" -- the default stays'
    }
    It 'reset by an import, no reset at all, another scope reset, or a forced V1-parity row: written' {
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old')) -Resets @((ResetRow 'SI_StorageAccount' 'solution' 'x@contoso.com (import)'))).Write.Count | Should -Be 1
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old')) -Resets @()).Write.Count | Should -Be 1
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_AssetLimit_Endpoint' 'solution' 5)) -Resets @((ResetRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 'anna@contoso.com'))).Write.Count | Should -Be 1
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_Pro_AssetTagging_Apply' 'solution' $false)) -Resets @((ResetRow 'SI_Pro_AssetTagging_Apply' 'solution' 'anna@contoso.com')) `
            -Forced @([pscustomobject]@{ Name = 'SI_Pro_AssetTagging_Apply'; Scope = 'solution' })).Write.Count | Should -Be 1
    }
}

Describe 'DATA-SI3-019 real SQL: a web-app change survives the import; a re-run writes nothing' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = 'si_t_import019_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "CREATE DATABASE [$($script:Db)]"; [void]$cmd.ExecuteNonQuery() } finally { $c.Dispose() }
        $dbCs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($script:Db);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $connect = { New-Object System.Data.SqlClient.SqlConnection $dbCs }.GetNewClosure()
        $script:Store = New-SIProSettingsStore -Server 'local' -Database $script:Db -Connect $connect
        # the two tables the settings writer uses, exactly as the shipped schema file creates them
        $sql = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        $head = $sql.Substring(0, $sql.IndexOf('-- Pro-1b: structured settings'))
        foreach ($b in ($head -split '(?:\r?\n){2,}')) { if ($b -match '(?m)^\s*(IF|CREATE)') { $null = & $script:Store.Invoke $b @{} 'nonquery' } }
        function script:Count-Log { [int](@(& $script:Store.Invoke 'SELECT COUNT(*) AS N FROM cfg.ChangeLog' @{} 'reader' | ForEach-Object { $_ })[0].N) }
        function script:Get-Row($n, $s) { @(& $script:Store.Invoke 'SELECT ValueJson, UpdatedBy FROM cfg.Setting WHERE Name = @N AND Scope = @S' ([ordered]@{ N = $n; S = $s }) 'reader' | ForEach-Object { $_ }) | Select-Object -First 1 }
    }
    AfterAll {
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)];"; [void]$cmd.ExecuteNonQuery() } catch { } finally { $c.Dispose() }
    }
    It 'a value set in the web app stays; an imported one is updated from the file; a new one is inserted' {
        Set-SIProSetting -Store $script:Store -Catalog $script:Cat -Name 'SI_StorageAccount' -Scope 'solution' -Action Set -Value 'web-value' -ChangedBy 'anna@contoso.com' -Reason 'Settings page'
        Set-SIProSetting -Store $script:Store -Catalog $script:Cat -Name 'SI_AssetLimit_Endpoint' -Scope 'engine:endpoint' -Action Set -Value 10 -ChangedBy 'installer@contoso.com (import)' -Reason 'imported'
        $before = Count-Log
        $rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old-file-value'), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 20), (PlanRow 'SI_EnableAI' 'solution' $false))
        $g = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        (Get-Row 'SI_StorageAccount' 'solution').ValueJson | Should -Be '"web-value"'
        (Get-Row 'SI_StorageAccount' 'solution').UpdatedBy | Should -Be 'anna@contoso.com'
        (Get-Row 'SI_AssetLimit_Endpoint' 'engine:endpoint').ValueJson | Should -Be '20'
        (Get-Row 'SI_EnableAI' 'solution').ValueJson | Should -Be 'false'
        @($g.Kept | ForEach-Object Name) | Should -Be @('SI_StorageAccount')
        $g.Kept[0].SqlValue | Should -Be '"web-value"'
        (Count-Log) - $before | Should -Be 2 -Because 'only the two written rows get a change-log row'
    }
    It 'the same import again writes nothing and adds no change-log row' {
        $before = Count-Log
        $rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old-file-value'), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 20), (PlanRow 'SI_EnableAI' 'solution' $false))
        $g = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        @($g.Write).Count | Should -Be 0; @($g.Same).Count | Should -Be 2; @($g.Kept).Count | Should -Be 1
        (Count-Log) | Should -Be $before
        (Get-Row 'SI_StorageAccount' 'solution').ValueJson | Should -Be '"web-value"'
    }
    It 'REVIEW: an import-written row, then a web "Reset to default" (the row is deleted), then a re-import keeps the default' {
        (Get-Row 'SI_EnableAI' 'solution').UpdatedBy | Should -Be 'installer@contoso.com (import)' -Because 'the first case imported it'
        # the web app's reset: the row deleted, a 'Reset' change-log row by the person (SettingsStore.cs, the same as this writer)
        Set-SIProSetting -Store $script:Store -Catalog $script:Cat -Name 'SI_EnableAI' -Scope 'solution' -Action Reset -ChangedBy 'anna@contoso.com' -Reason 'Settings page: reset to default'
        Get-Row 'SI_EnableAI' 'solution' | Should -BeNullOrEmpty
        $before = Count-Log
        $rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old-file-value'), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 20), (PlanRow 'SI_EnableAI' 'solution' $false))
        $g = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        Get-Row 'SI_EnableAI' 'solution' | Should -BeNullOrEmpty -Because 'the default stays: the reset is the newer change'
        @($g.Kept | ForEach-Object Name | Sort-Object) | Should -Be @('SI_EnableAI', 'SI_StorageAccount')
        ($g.Kept | Where-Object Name -eq 'SI_EnableAI').SqlValue | Should -Be 'the default (reset)'
        (Count-Log) | Should -Be $before -Because 'nothing was written'
        # and again: still nothing
        $null = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        Get-Row 'SI_EnableAI' 'solution' | Should -BeNullOrEmpty
        (Count-Log) | Should -Be $before
    }
}
