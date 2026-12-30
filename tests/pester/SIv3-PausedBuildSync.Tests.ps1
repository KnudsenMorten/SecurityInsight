#Requires -Version 7.0
<#
    3.1.59 -- two faults seen on 3.1.58 in production (2026-11-29/30):
    (1) the data sync failed at installs where a resumable index build of sidata.Finding was PAUSED (an update pauses it by
        design; the index build job resumes it later): SQL refused the additive exemption-column statement (10637, "one or more
        indexes are currently in resumable index rebuild state"). The sync now answers that refusal with one INFO line and goes
        on; any other error still fails the sync.
    (2) every Risk Analysis Detailed report of one run ended "could not collect it from its worker (Argument types do not
        match)": the hand-over merge bound a by-ref TryGetValue on the typed KqlTypes dictionary to a key that was not a plain
        string. The merge now uses ContainsKey with a [string] key.
#>
BeforeAll {
    $script:Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $script:Sync = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1'))
    $script:Scale = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\risk-analysis\_shared\RA-ScaleOut.ps1'))
}
Describe 'a paused index build of the finding table never fails the data sync (3.1.59)' -Tag 'none' {
    It 'the exemption columns are added inside a try whose catch takes the resumable-build refusal as INFO and rethrows the rest' {
        $line = @($script:Sync -split "`r?`n" | Where-Object { $_ -match 'Get-SIDataExemptionColumnsSql' -and $_ -match "'scalar'" })
        $line.Count | Should -Be 1
        $line[0] | Should -Match 'try \{ \[void\]\(& \$Invoke \(Get-SIDataExemptionColumnsSql\) @\{\} ''scalar''\) \} catch \{'
        $line[0] | Should -Match "resumable index\|10637"
        $line[0] | Should -Match '& \$info '
        $line[0] | Should -Match '\} else \{ throw \}'
    }
    It 'the lifecycle columns take the same INFO branch for the refusal and keep their WARN for any other error' {
        $line = @($script:Sync -split "`r?`n" | Where-Object { $_ -match 'Get-SIDataCiLifecycleColumnsSql' -and $_ -match "'scalar'" })
        $line.Count | Should -Be 1
        $line[0] | Should -Match "resumable index\|10637"
        $line[0] | Should -Match '& \$info '
        $line[0] | Should -Match '\} else \{ & \$warn '
    }
    It 'the catch decides on the message: the refusal text matches, an unrelated error does not' {
        "Cannot perform this operation on 'object' with ID 114099447 as one or more indexes are currently in resumable index rebuild state." | Should -Match '(?i)resumable index|10637'
        'Invalid column name ExemptionId.' | Should -Not -Match '(?i)resumable index|10637'
    }
}
Describe 'the data sync DRIVEN through its seam with a 10637 refusal goes on (3.1.59 tracked)' {
    BeforeAll {
        . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
        . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataKql.ps1')
        . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
        . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1')
        $script:Refusal = "Exception calling `"ExecuteScalar`": `"Cannot perform this operation on 'object' with ID 114099447 as one or more indexes are currently in resumable index rebuild state. Please refer to sys.index_resumable_operations for more details.`""
        # a fake database: the schema check answers 1, the exemption and lifecycle column statements throw -Throw, and the
        # first statement after the lifecycle columns stops the run (a sentinel: the test proves the sync REACHED it)
        function script:New-RefusingDb([string]$Throw) {
            $exSql = Get-SIDataExemptionColumnsSql; $lcSql = Get-SIDataCiLifecycleColumnsSql
            $s = [pscustomobject]@{ Calls = (New-Object System.Collections.Generic.List[string]); AfterLifecycle = $false; Reached = 0 }
            $inv = {
                param([string]$sql, $p, [string]$mode)
                $s.Calls.Add($sql)
                if ($s.AfterLifecycle) { $s.Reached++; throw 'SEAM-STOP: the sync went on past the schema columns' }
                if ($sql -eq $exSql) { throw $Throw }
                if ($sql -eq $lcSql) { $s.AfterLifecycle = $true; throw $Throw }
                if ($mode -eq 'scalar') { return 1 }
                if ($mode -eq 'reader') { return , @() }
                0
            }.GetNewClosure()
            [pscustomobject]@{ State = $s; Invoke = $inv }
        }
        $script:Settings = [pscustomobject]@{ Server = 's'; Database = 'd'; RetentionDays = 90; LookbackDays = 3; KeepCollections = 2; Problems = @() }
        $script:NoLa = { param([string]$kql) }
    }
    It 'a PAUSED build (10637) at both column statements: two INFO lines, no warning about them, and the sync goes on to its next statement' {
        $db = New-RefusingDb $script:Refusal
        $log = New-Object System.Collections.Generic.List[object]
        $lg = { param($l, $m) $log.Add([pscustomobject]@{ L = $l; M = $m }) }.GetNewClosure()
        $err = $null
        try { $null = Invoke-SIDataSyncCore -Query $script:NoLa -Invoke $db.Invoke -EditionMajor '3' -Settings $script:Settings -Log $lg } catch { $err = $_ }
        $db.State.Reached | Should -BeGreaterThan 0 -Because 'the sync must reach the statements after the schema columns'
        if ($err) { "$($err.Exception.Message)" | Should -Match 'SEAM-STOP' -Because 'no other error may stop it' }
        @($log | Where-Object { $_.L -eq 'INFO' -and $_.M -match '^exemptions  : the exemption columns could not be checked while an index build' }).Count | Should -Be 1
        @($log | Where-Object { $_.L -eq 'INFO' -and $_.M -match '^lifecycle   : the lifecycle columns could not be checked while an index build' }).Count | Should -Be 1
        @($log | Where-Object { $_.L -eq 'WARN' -and $_.M -match 'lifecycle|exemption' }).Count | Should -Be 0
        ($log.M -join "`n") | Should -Not -Match '10637|#\d' -Because 'a customer line names no internal number'
        $db.State.Calls.IndexOf((Get-SIDataAssetDailyTablesSql)) | Should -BeGreaterThan $db.State.Calls.IndexOf((Get-SIDataExemptionColumnsSql)) -Because 'the step after the exemption columns ran'
    }
    It 'any OTHER error of the exemption columns still fails the sync (never taken for a paused build)' {
        $db = New-RefusingDb 'Invalid column name ExemptionId.'
        { Invoke-SIDataSyncCore -Query $script:NoLa -Invoke $db.Invoke -EditionMajor '3' -Settings $script:Settings -Log { param($l, $m) } } | Should -Throw '*Invalid column name ExemptionId*'
        $db.State.Reached | Should -Be 0
    }
}

Describe 'the hand-over merge never binds a by-ref call on the typed KqlTypes dictionary (3.1.59)' {
    It 'uses ContainsKey with a [string] key, no TryGetValue on KqlTypes' {
        $script:Scale | Should -Not -Match "\['KqlTypes'\]\.TryGetValue"
        $script:Scale | Should -Match "\['KqlTypes'\]\.ContainsKey\(\`$ks\)"
    }
    It 'the merge logic gives the same answers: a new key is taken, the same type kept, a different one is mixed' {
        $d = New-Object 'System.Collections.Generic.Dictionary[string,string]'
        $merge = { param($kt) foreach ($k in @($kt.Keys)) { $ks = [string]$k; if ($d.ContainsKey($ks)) { if ([string]$d[$ks] -ne [string]$kt[$k]) { $d[$ks] = 'mixed' } } else { $d[$ks] = [string]$kt[$k] } } }
        & $merge @{ A = 'string'; B = 'long' }
        & $merge (('{"A":"string","B":"datetime"}' | ConvertFrom-Json -AsHashtable))
        $d['A'] | Should -Be 'string'
        $d['B'] | Should -Be 'mixed'
    }
}
