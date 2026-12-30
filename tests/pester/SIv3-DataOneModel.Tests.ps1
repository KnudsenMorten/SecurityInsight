#Requires -Version 7.0
<#
    THE ONE SWITCH (SCALE-3, owner 2026-11-28: "can we turn it off in the code so we have a backup") --
    engine\pro-data\_shared\SI-DataOneModel.ps1, Read-SIDataOneModelMode. SI_Data_OneModel: on by default (the one model only),
    off = the old full path as the backup; the job's value wins over the solution setting; the reader never throws; the
    catalog carries the setting; the data sync loads the file.
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataOneModel.ps1')
    function script:New-FakeDb {
        param([hashtable]$Answers = @{})
        $calls = New-Object System.Collections.Generic.List[object]
        $invoke = {
            param($sql, $p, $mode)
            $calls.Add([pscustomobject]@{ Sql = [string]$sql; Mode = $mode; P = $p })
            foreach ($k in $Answers.Keys) { if ([string]$sql -match $k) { $a = $Answers[$k]; if ($a -is [scriptblock]) { return (& $a $p) }; return $a } }
            if ($mode -eq 'reader') { return @() }
            return 0
        }.GetNewClosure()
        [pscustomobject]@{ Calls = $calls; Invoke = $invoke }
    }
}

Describe 'SI_Data_OneModel: on by default, off only when said' -Tag 'none' {
    It 'reads <V> as <Want>' -ForEach @(
        @{ V = $null; Want = 'on' }, @{ V = ''; Want = 'on' }, @{ V = 'on'; Want = 'on' }, @{ V = '"on"'; Want = 'on' }, @{ V = 'typo'; Want = 'on' },
        @{ V = 'off'; Want = 'off' }, @{ V = '"off"'; Want = 'off' }, @{ V = ' OFF '; Want = 'off' }, @{ V = 'false'; Want = 'off' }, @{ V = '0'; Want = 'off' }
    ) {
        ConvertTo-SIDataOneModelMode $V | Should -Be $Want
    }
    It 'the job''s value wins, and reads nothing from the database' {
        $db = New-FakeDb -Answers @{ 'cfg\.Setting' = { , @(@{ ValueJson = '"on"' }) } }
        $r = Read-SIDataOneModelMode -Invoke $db.Invoke -Value 'off'
        $r.Mode | Should -Be 'off'; $r.On | Should -BeFalse; $r.Source | Should -Be 'job'
        $db.Calls.Count | Should -Be 0
    }
    It 'the solution setting when the job has none; not set = the default, on' {
        $db = New-FakeDb -Answers @{ 'cfg\.Setting' = { , @(@{ ValueJson = '"off"' }) } }
        $r = Read-SIDataOneModelMode -Invoke $db.Invoke -Value $null
        $r.Mode | Should -Be 'off'; $r.Source | Should -Be 'setting'
        $db.Calls[0].P['N'] | Should -Be 'SI_Data_OneModel'
        $db.Calls[0].Sql | Should -Match "Scope = N'solution'"
        $db2 = New-FakeDb -Answers @{ 'cfg\.Setting' = { , @() } }
        $r2 = Read-SIDataOneModelMode -Invoke $db2.Invoke -Value $null
        $r2.Mode | Should -Be 'on'; $r2.On | Should -BeTrue; $r2.Source | Should -Be 'the default'
    }
    It 'never throws: a database that cannot be read = on, and it says so' {
        $r = Read-SIDataOneModelMode -Invoke { throw 'down' } -Value $null
        $r.Mode | Should -Be 'on'; $r.Source | Should -Match 'not readable'
        (Read-SIDataOneModelMode -Value $null).Mode | Should -Be 'on'
    }
    It 'the log text names the path' {
        Get-SIDataOneModelText ([pscustomobject]@{ Mode = 'off'; Source = 'setting' }) | Should -Match 'as in the release before'
        Get-SIDataOneModelText ([pscustomobject]@{ Mode = 'on'; Source = 'the default' }) | Should -Match '^one model: on'
    }
    It 'the catalog carries the setting with on as its default and the two values' {
        $cat = Get-Content -Raw (Join-Path $script:Root 'config\settings.catalog.locked.json') | ConvertFrom-Json
        $e = @($cat.settings | Where-Object { $_.name -eq 'SI_Data_OneModel' })
        $e.Count | Should -Be 1
        @($e[0].values) | Should -Be @('on', 'off')
        [string]$e[0].defaultText | Should -Match '^On'
    }
    It 'WIRING: the data sync loads the file' {
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\Invoke-SIDataSync.ps1')) | Should -Match ([regex]::Escape('_shared\SI-DataOneModel.ps1'))
    }
}
