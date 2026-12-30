#Requires -Version 7.0
<#
    A RUN'S FINDINGS ARE SHOWN BEFORE ITS REMEDIATION TASKS ARE BUILT (SI_Data_ShowFindingsFirst, on by default;
    engine\_shared\data-sql\SI-DataFindingsFirst.ps1). What must hold, both ways:
      1  THE SETTING       on by default; off / false / 0 / no = off; a setting that cannot be read = the order of before.
      2  WHICH RUN         only a running run of the whole pipeline, not started from a step (real SQL).
      3  THE RULE          -FindingsReady: the running data sync stands for its success, every other rule the same; without the
                           switch the rule is the one of before.
      4  THE RUNNER        publishes once on the mark; waits for an earlier step; a refusal is answered in the mark; another
                           run's mark, no mark and a data sync that does not run ask nothing.
      5  THE DATA SYNC     waits for the answer, never longer than its time; says how it ended.
      6  A RESTART         in the same run keeps the findings per CI built and shown and does no finished part again; another run,
                           another collection or an open replace builds them again.
      7  BEFORE A REPLACE  the pages leave the stored set first when the copy never caught up.
      8  THE PROOF         the checksum: kept once, same, differs (a WARN), never throws.
      9  WIRING            the two places of one block, the order in the core, the runner's poll and run end.
    Real SQL on the runner. NO EMOJI IN THIS FILE.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:SettingBefore = $global:SI_Data_ShowFindingsFirst; $global:SI_Data_ShowFindingsFirst = $null
    . (Join-Path $script:Root 'engine\_shared\SI-JobFlow.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataPublishedRun.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataFindingsFirst.ps1')
    $script:Map = Get-SIJobFlowMap
    $script:Core = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1')
    $script:Entry = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\pro-data\Invoke-SIDataSync.ps1')
    $script:Flow = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\flow\Invoke-SIJobFlowRun.ps1')
    $script:Jobs = @('ptc', 'identity', 'risk-analysis-detailed', 'asset-vulnerabilities', 'asset-datasync', 'close-loop-mail', 'verification')

    # a run whose data sync RUNS (what the runner holds while the findings are ready)
    function script:New-Run([hashtable]$States = @{}, [string]$Id = 'run-A', [string]$Scope = 'pipeline', [string]$FromStep = '') {
        $def = @{ 'asset-datasync' = 'Running'; 'close-loop-mail' = 'Waiting'; verification = 'Waiting' }
        $i = 0
        [pscustomobject]@{ FlowRunId = $Id; State = 'Running'; Scope = $Scope; FromStep = $FromStep; StartedUtc = [datetime]::UtcNow.AddHours(-3); EndedUtc = $null
                           Steps = @(foreach ($j in $script:Jobs) { $i++; [pscustomobject]@{ Order = $i; Job = ('caj-si-' + $j); State = $(if ($States.ContainsKey($j)) { $States[$j] } elseif ($def.ContainsKey($j)) { $def[$j] } else { 'Success' }) } }) }
    }
    # a database in memory: the marks, the run shown, the stored findings per CI, the one InstallState row, the checksum
    function script:New-Db {
        $d = @{ Marks = @{}; Shown = ''; Newest = '7'; Stored = 1; State = ''; Checksum = '10/1/10/2'; Behind = '0'; Fail = $false; Calls = (New-Object System.Collections.ArrayList) }
        $d.Invoke = {
            param([string]$sql, $p, [string]$mode)
            [void]$d.Calls.Add($sql)
            if ($d.Fail) { throw 'the database does not answer (test)' }
            if ($sql -match 'UPDATE sidata\.ViewState SET Value') { $d.Marks[[string]$p['Name']] = [string]$p['Value']; return 1 }
            if ($sql -match 'DELETE FROM sidata\.ViewState') { $d.Marks.Remove([string]$p['Name']); return 1 }
            if ($sql -match 'SELECT TOP \(1\) Value FROM sidata\.ViewState') { return [string]$d.Marks[[string]$p['Name']] }
            if ($sql -match 'UPDATE cfg\.InstallState SET Value') { $d.State = [string]$p['Value']; return 1 }
            if ($sql -match 'FROM cfg\.InstallState') { return $d.State }
            if ($sql -match 'AS Stored') { return , @(@{ CollectionId = $d.Newest; Stored = $d.Stored }) }
            if ($sql -match 'CHECKSUM_AGG') { return $d.Checksum }
            if ($sql -match 'CopiedAt < PublishedAt') { return $d.Behind }
            if ($p -and $p.ContainsKey('FlowRunId')) { return , @(@{ Shows = [int]($d.Shown -eq [string]$p['FlowRunId']) }) }
            return $null
        }.GetNewClosure()
        $d
    }
    function script:New-LocalInvoke([string]$Db) {
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Close() }
        }.GetNewClosure()
    }
    $script:Built = [pscustomobject]@{ Findings = 1234; Status = 'ok'; RunComplete = $true; CollectionTime = '2026-12-28T03:00:00.000'; FrozenReports = @('Report A', 'Report B') }
}

AfterAll { $global:SI_Data_ShowFindingsFirst = $script:SettingBefore }

Describe '1 the setting' -Tag 'database' {
    It 'on by default; only off / false / 0 / no switch it off' {
        foreach ($v in $null, '', 'on', '"on"', 'true', [System.DBNull]::Value) { ConvertTo-SIDataFindingsFirstMode $v | Should -Be 'on' }
        foreach ($v in 'off', '"off"', ' OFF ', 'false', $false, 0, 'no') { ConvertTo-SIDataFindingsFirstMode $v | Should -Be 'off' }
    }
    It 'the stored setting decides; the job''s own value wins over it' {
        $off = { param($s, $p, $m) , @(@{ ValueJson = '"off"' }) }
        (Read-SIDataFindingsFirstMode -Invoke $off -Value $null).On | Should -BeFalse
        (Read-SIDataFindingsFirstMode -Invoke $off -Value 'on').On | Should -BeTrue
        (Read-SIDataFindingsFirstMode -Invoke { param($s, $p, $m) , @() } -Value $null).On | Should -BeTrue
    }
    It 'NEGATIVE: a setting that cannot be read = the order of before, for that run' {
        $r = Read-SIDataFindingsFirstMode -Invoke { throw 'no answer (test)' } -Value $null
        $r.On | Should -BeFalse
        $r.Source | Should -Match 'could not be read'
    }
    It 'the setting is in the catalog, on / off, with its words' {
        $cat = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'config\settings.catalog.locked.json') | ConvertFrom-Json
        $e = @($cat.settings | Where-Object { $_.name -eq 'SI_Data_ShowFindingsFirst' })
        $e.Count | Should -Be 1
        @($e[0].values) | Should -Be @('on', 'off')
        $e[0].whenToChange | Should -Match 'no update is needed'
    }
}

Describe '3 the rule: the running data sync stands for its success, the rest is the same' {
    It 'eligible while the data sync runs -- only with -FindingsReady' {
        (Get-SIDataPublishEarlyEligibility -State (New-Run) -Map $script:Map -FindingsReady).Eligible | Should -BeTrue
        $e = Get-SIDataPublishEarlyEligibility -State (New-Run) -Map $script:Map
        $e.Eligible | Should -BeFalse -Because 'without the switch the rule is the one of before'
        $e.Later | Should -BeTrue
    }
    It 'an earlier step still running = later; a failed one, a run from a step, one stage or a data sync that failed = never' {
        $e = Get-SIDataPublishEarlyEligibility -State (New-Run @{ 'asset-vulnerabilities' = 'Running' }) -Map $script:Map -FindingsReady
        $e.Eligible | Should -BeFalse; $e.Later | Should -BeTrue
        foreach ($r in (New-Run @{ identity = 'Failed' }), (New-Run -FromStep 'asset-datasync'), (New-Run -Scope 'stage'), (New-Run @{ 'asset-datasync' = 'Failed' })) {
            $e = Get-SIDataPublishEarlyEligibility -State $r -Map $script:Map -FindingsReady
            $e.Eligible | Should -BeFalse; $e.Later | Should -BeFalse
        }
    }
}

Describe '4 the runner publishes on the mark' {
    BeforeEach {
        $script:Db = New-Db; $script:Asked = New-Object System.Collections.ArrayList; $script:Done = @{}
        $script:Yes = { param($s) [void]$script:Asked.Add($s.FlowRunId); $script:Db.Shown = $s.FlowRunId; [pscustomobject]@{ Published = $true } }
        $script:No = { param($s) [void]$script:Asked.Add($s.FlowRunId); [pscustomobject]@{ Published = $false } }
        function script:Ask($State, $Publish) { Invoke-SIDataFindingsReadyPublish -Invoke $script:Db.Invoke -State $State -Map $script:Map -Done $script:Done -Publish $Publish }
    }
    It 'the mark of this run: published once, then nothing more is asked' {
        $script:Db.Marks['findings-ready'] = 'run-A|7'
        Ask (New-Run) $script:Yes | Should -Be 'shown'
        $n = $script:Db.Calls.Count
        Ask (New-Run) $script:Yes | Should -Be 'none'
        $script:Asked.Count | Should -Be 1
        $script:Db.Calls.Count | Should -Be $n
    }
    It 'NEGATIVE: no mark, another run''s mark, a data sync that does not run: nothing is published' {
        Ask (New-Run) $script:Yes | Should -Be 'none'
        $script:Db.Marks['findings-ready'] = 'run-B|7'
        Ask (New-Run) $script:Yes | Should -Be 'none'
        $script:Db.Marks['findings-ready'] = 'run-A|7'
        $n = $script:Db.Calls.Count
        Ask (New-Run @{ 'asset-datasync' = 'Success' }) $script:Yes | Should -Be 'none'
        $script:Db.Calls.Count | Should -Be $n -Because 'a poll without a running data sync reads nothing'
        $script:Asked.Count | Should -Be 0
    }
    It 'an earlier step still runs: asked again at the next poll' {
        $script:Db.Marks['findings-ready'] = 'run-A|7'
        Ask (New-Run @{ 'asset-vulnerabilities' = 'Running' }) $script:Yes | Should -Be 'wait'
        $script:Db.Marks['findings-ready'] | Should -Be 'run-A|7'
        Ask (New-Run) $script:Yes | Should -Be 'shown'
    }
    It 'refused: answered in the mark, and a data sync started again is answered without a second publish' {
        $script:Db.Marks['findings-ready'] = 'run-A|7'
        Ask (New-Run) $script:No | Should -Be 'refused'
        $script:Db.Marks['findings-ready'] | Should -Be 'refused|run-A'
        $script:Db.Marks['findings-ready'] = 'run-A|7'
        Ask (New-Run) $script:Yes | Should -Be 'refused'
        $script:Asked.Count | Should -Be 1
    }
    It 'a runner that was replaced in between finds the run shown and says so; a database that does not answer never throws' {
        $script:Db.Marks['findings-ready'] = 'run-A|7'; $script:Db.Shown = 'run-A'
        Ask (New-Run) $script:No | Should -Be 'shown'
        $script:Asked.Count | Should -Be 0
        $script:Done = @{}; $script:Db.Fail = $true
        Ask (New-Run) $script:Yes | Should -Be 'none'
    }
}

Describe '5 the data sync waits for the answer, with an end' {
    BeforeEach { $script:Db = New-Db; $script:T = @{ S = 0 } }
    It 'shown while it waits' {
        $db = $script:Db; $t = $script:T
        $r = Wait-SIDataFindingsShown -Invoke $db.Invoke -Run 'run-A' -CollectionId '7' -Clock { $t.S } -Sleep { param($s) $t.S += $s; if ($t.S -ge 30) { $db.Shown = 'run-A' } }
        $r.Shown | Should -BeTrue; $r.Outcome | Should -Be 'shown'
        $db.Marks['findings-ready'] | Should -Be 'run-A|7'
    }
    It 'refused: it goes on at once and takes the mark away' {
        $db = $script:Db; $t = $script:T
        $r = Wait-SIDataFindingsShown -Invoke $db.Invoke -Run 'run-A' -CollectionId '7' -Clock { $t.S } -Sleep { param($s) $t.S += $s; $db.Marks['findings-ready'] = 'refused|run-A' }
        $r.Shown | Should -BeFalse; $r.Outcome | Should -Be 'refused'
        $db.Marks.ContainsKey('findings-ready') | Should -BeFalse
    }
    It 'NEGATIVE: nobody answers: it ends at its time, the progress is written while it waits' {
        $db = $script:Db; $t = $script:T; $beats = @{ N = 0 }
        $r = Wait-SIDataFindingsShown -Invoke $db.Invoke -Run 'run-A' -CollectionId '7' -WaitSeconds 60 -Clock { $t.S } -Sleep { param($s) $t.S += $s } -Beat { $beats.N++ }
        $r.Shown | Should -BeFalse; $r.Outcome | Should -Be 'no-answer'
        $t.S | Should -Be 60
        $beats.N | Should -Be 6
        $db.Marks.ContainsKey('findings-ready') | Should -BeFalse
    }
    It 'a run already shown (a data sync started again) waits for nothing' {
        $script:Db.Shown = 'run-A'
        (Wait-SIDataFindingsShown -Invoke $script:Db.Invoke -Run 'run-A' -CollectionId '7' -Sleep { throw 'it must not wait' }).Shown | Should -BeTrue
    }
    It 'a database that does not take the mark: said, no wait' {
        $script:Db.Fail = $true
        (Wait-SIDataFindingsShown -Invoke $script:Db.Invoke -Run 'run-A' -CollectionId '7' -Sleep { throw 'it must not wait' }).Outcome | Should -Be 'no-mark'
    }
}

Describe '6 a data sync started again in the same run' {
    BeforeEach { $script:Db = New-Db; $null = Save-SIDataFindingsBuilt -SettingsInvoke $script:Db.Invoke -Run 'run-A' -CollectionId '7' -DataModel $script:Built }
    It 'the same run and collection: kept, with what the later parts need of it' {
        $r = Read-SIDataFindingsBuilt -Invoke $script:Db.Invoke -SettingsInvoke $script:Db.Invoke -Run 'run-A'
        $r.Kept | Should -BeTrue
        $r.Findings | Should -Be 1234
        $r.CollectionId | Should -Be '7'
        $r.CollectionTime | Should -BeExactly '2026-12-28T03:00:00.000'
        $r.RunComplete | Should -BeTrue
        @($r.FrozenReports) | Should -Be @('Report A', 'Report B')
    }
    It 'NEGATIVE: another run, a newer collection, a set that is not whole, no answer: built again' {
        Read-SIDataFindingsBuilt -Invoke $script:Db.Invoke -SettingsInvoke $script:Db.Invoke -Run 'run-B' | Should -BeNullOrEmpty
        $script:Db.Newest = '8'
        Read-SIDataFindingsBuilt -Invoke $script:Db.Invoke -SettingsInvoke $script:Db.Invoke -Run 'run-A' | Should -BeNullOrEmpty
        $script:Db.Newest = '7'; $script:Db.Stored = 0
        Read-SIDataFindingsBuilt -Invoke $script:Db.Invoke -SettingsInvoke $script:Db.Invoke -Run 'run-A' | Should -BeNullOrEmpty
        $script:Db.Stored = 1; $script:Db.Fail = $true
        Read-SIDataFindingsBuilt -Invoke $script:Db.Invoke -SettingsInvoke $script:Db.Invoke -Run 'run-A' | Should -BeNullOrEmpty
    }
    It 'a part marked done is done for this run and this collection only; the old order reads and writes no mark' {
        $first = @{ Run = 'run-A'; CollectionId = '7' }
        Test-SIDataSyncPartDone -Invoke $script:Db.Invoke -First $first -Part 'column choices' | Should -BeFalse
        Set-SIDataSyncPartDone -Invoke $script:Db.Invoke -First $first -Part 'column choices'
        Test-SIDataSyncPartDone -Invoke $script:Db.Invoke -First $first -Part 'column choices' | Should -BeTrue
        Test-SIDataSyncPartDone -Invoke $script:Db.Invoke -First $first -Part 'collection retention' | Should -BeFalse
        Test-SIDataSyncPartDone -Invoke $script:Db.Invoke -First @{ Run = 'run-B'; CollectionId = '7' } -Part 'column choices' | Should -BeFalse
        Test-SIDataSyncPartDone -Invoke $script:Db.Invoke -First @{ Run = 'run-A'; CollectionId = '8' } -Part 'column choices' | Should -BeFalse
        $n = $script:Db.Calls.Count
        Set-SIDataSyncPartDone -Invoke $script:Db.Invoke -First $null -Part 'column choices'
        Test-SIDataSyncPartDone -Invoke $script:Db.Invoke -First $null -Part 'column choices' | Should -BeFalse
        $script:Db.Calls.Count | Should -Be $n
    }
}

Describe '7 before the findings per CI are replaced' {
    BeforeEach { $script:Db = New-Db; $script:Slept = @{ S = 0 } }
    It 'the copy caught up long ago: the mark goes, no wait' {
        $script:Db.Marks['cifinding-shown'] = '7'
        Clear-SIDataFindingsShownBeforeReplace -Invoke $script:Db.Invoke -Sleep { param($s) $script:Slept.S += $s }
        $script:Db.Marks.ContainsKey('cifinding-shown') | Should -BeFalse
        $script:Slept.S | Should -Be 0
    }
    It 'the pages still read the stored set: the mark goes first, then the web app''s memory of it is waited out' {
        $script:Db.Marks['cifinding-shown'] = '7'; $script:Db.Behind = '1'; $db = $script:Db; $slept = $script:Slept
        Clear-SIDataFindingsShownBeforeReplace -Invoke $db.Invoke -Sleep { param($s) $db.Marks.ContainsKey('cifinding-shown') | Should -BeFalse; $slept.S += $s }
        $slept.S | Should -Be (Get-SIDataFindingsFirstWebSeconds)
        # longer than the web app believes an answer
        $cs = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'pro-management\src\SI.Management.Web\DataAccess\PublishedCopyExecutor.cs')
        $cs | Should -Match 'Ttl = TimeSpan\.FromSeconds\(30\)'
        Get-SIDataFindingsFirstWebSeconds | Should -BeGreaterThan 30
    }
    It 'no mark (the setting was off): one read, nothing written, no wait' {
        Clear-SIDataFindingsShownBeforeReplace -Invoke $script:Db.Invoke -Sleep { throw 'it must not wait' }
        $script:Db.Calls.Count | Should -Be 1
    }
}

Describe '8 the proof: a log line, never a failure' {
    BeforeEach { $script:Db = New-Db; $script:Said = New-Object System.Collections.ArrayList; $script:Say = { param($l, $m) [void]$script:Said.Add("$l $m") } }
    It 'kept when shown -- once, also after a restart -- and the same at the end' {
        Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'shown' -Log $script:Say | Should -Be 'kept'
        $script:Db.Checksum = '11/1/11/2'
        Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'shown' -Log $script:Say | Should -Be 'kept'
        $script:Db.Marks['findings-checksum'] | Should -Be '10/1/10/2' -Because 'the first one is what was shown'
        $script:Db.Checksum = '10/1/10/2'
        Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'end' -Log $script:Say | Should -Be 'same'
        @($script:Said | Where-Object { $_ -like 'WARN*' }).Count | Should -Be 0
    }
    It 'NEGATIVE: changed after it was shown = one WARN, no error' {
        $null = Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'shown' -Log $script:Say
        $script:Db.Checksum = '9/1/10/2'
        Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'end' -Log $script:Say | Should -Be 'differs'
        @($script:Said | Where-Object { $_ -like 'WARN*' }).Count | Should -Be 1
    }
    It 'a run not shown early compares nothing and reads no finding; a database that does not answer never throws' {
        Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'end' -Log $script:Say | Should -Be ''
        @($script:Db.Calls | Where-Object { $_ -match 'CHECKSUM_AGG' }).Count | Should -Be 0
        $script:Db.Fail = $true
        { Write-SIDataShownChecksum -Invoke $script:Db.Invoke -Run 'run-A' -When 'shown' -Log $script:Say } | Should -Not -Throw
    }
}

Describe '9 wiring' {
    It 'the core: findings per CI, their summary, SHOWN, then the tasks; each later part asks its own mark' {
        $at = foreach ($x in 'Read-SIDataFindingsBuilt -Invoke', "`$result['CiFindingSummary'] = Invoke-SIDataCiFindingSummary", '& $FindingsFirst.OnReady $result $phase', "`$result['RemediationTasks'] = Invoke-SIDataRemediationTasks") { $i = $script:Core.IndexOf($x); $i | Should -BeGreaterThan 0 -Because $x; $i }
        @($at) | Should -Be @($at | Sort-Object)
        foreach ($p in 'column choices', 'close-loop statistics', 'collection retention') {
            $script:Core | Should -Match ([regex]::Escape("& `$ffDone '$p'"))
            $script:Core | Should -Match ([regex]::Escape("& `$ffMark '$p'"))
        }
        # OFF = nothing of it runs: every use is behind $FindingsFirst
        $script:Core | Should -Match 'if \(\$FindingsFirst -and -not \$DryRun\) \{ \$ffKept = Read-SIDataFindingsBuilt'
        $script:Core | Should -Match 'if \(\$FindingsFirst -and -not \$DryRun -and \$viewsReady -eq 1\)'
    }
    It 'the job: the Summary rows and the executive views are one block each, run at one of two places' {
        foreach ($b in @(@('$siLoadSummary', '$siFf.Summary'), @('$siCarryExecView', '$siFf.ExecView'))) {
            $script:Entry | Should -Match ([regex]::Escape(". $($b[0]); $($b[1]) = `$true"))
            $old = $script:Entry.IndexOf("if (-not $($b[1])) { . $($b[0]) }")
            $old | Should -BeGreaterThan $script:Entry.IndexOf('$res = Invoke-SIDataSyncCore -Query')
        }
        # shown, then the web app's memory waited out, then the copy
        $i = $script:Entry.IndexOf('Wait-SIDataFindingsShown -Invoke'); $j = $script:Entry.IndexOf('Start-Sleep -Seconds (Get-SIDataFindingsFirstWebSeconds)'); $k = $script:Entry.IndexOf('$siFfCopy = Invoke-SIPublishedCopyRunEnd')
        $i | Should -BeGreaterThan 0; $j | Should -BeGreaterThan $i; $k | Should -BeGreaterThan $j
        # the mark the web app reads is written before the publish that makes it count
        $script:Entry.IndexOf("-Name 'cifinding-shown' -Value") | Should -BeLessThan $i
    }
    It 'the runner: asked at each poll before the lock beat, the copies left to the data sync; the checksum after the run-end copies' {
        $script:Flow | Should -Match 'Heartbeat = \{ param\(\$s\) try \{ & \$siShowReady \$s \} catch \{ \}'
        $script:Flow | Should -Match 'Invoke-SIDataPublishRun [^\r\n]*-Early -FindingsReady [^\r\n]*-SkipCopyCatchUp'
        $script:Flow.IndexOf("Write-SIDataShownChecksum -Invoke `$publishSql") | Should -BeGreaterThan $script:Flow.IndexOf("the CI and asset pages were not updated at the run''s end")
    }
}

Describe '2 + 6 + 8 on a real SQL Server' -Skip:(-not $script:LocalSql) {
    BeforeAll {
        $script:Name = 'siffirst_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:Master = New-LocalInvoke 'master'
        [void](& $script:Master "CREATE DATABASE [$($script:Name)]" @{} 'nonquery')
        $script:Inv = New-LocalInvoke $script:Name
        foreach ($b in [regex]::Split((Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-pro-settings.sql')), '(?m)^\s*$')) { if (([regex]::Replace($b, '(?m)^\s*--.*$', '')).Trim()) { [void](& $script:Inv $b @{} 'nonquery') } }
        [void](& $script:Inv (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-data-schema.sql')) @{} 'nonquery')
        function script:Add-Run([string]$Id, [string]$State, $FromStep, [string]$Execution) {
            [void](& $script:Inv "INSERT cfg.FlowRun (FlowRunId, Day, Trg, FromStep, State, StartedUtc) VALUES (@Id, N'2026-12-28', N'schedule', @From, @State, SYSUTCDATETIME()); INSERT cfg.FlowStepRun (FlowRunId, StepOrder, GroupNo, Job, State, Execution) VALUES (@Id, 1, 1, N'caj-si-asset-datasync', N'Running', @Ex);" @{ Id = $Id; State = $State; From = $FromStep; Ex = $Execution } 'nonquery')
        }
    }
    AfterAll {
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        if ($script:Name) { [void](& $script:Master "ALTER DATABASE [$($script:Name)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Name)]" @{} 'nonquery') }
    }
    It 'only a running whole run that was not started from a step is found, by its own execution' {
        Add-Run 'r-whole' 'Running' $null 'ex-1'; Add-Run 'r-step' 'Running' 'asset-datasync' 'ex-2'; Add-Run 'r-ended' 'Failed' $null 'ex-3'
        Get-SIDataFindingsFirstRun -Invoke $script:Inv -Execution 'ex-1' | Should -Be 'r-whole'
        Get-SIDataFindingsFirstRun -Invoke $script:Inv -Execution 'ex-2' | Should -Be ''
        Get-SIDataFindingsFirstRun -Invoke $script:Inv -Execution 'ex-3' | Should -Be ''
        Get-SIDataFindingsFirstRun -Invoke $script:Inv -Execution 'ex-other' | Should -Be ''
        Get-SIDataFindingsFirstRun -Invoke $script:Inv -Execution '' | Should -Be ''
    }
    It 'the stored findings per CI are whole for the newest collection only; an open replace is never whole' {
        [void](& $script:Inv "INSERT sidata.Collection (CollectionTime, Kind, Status, [Rows], LoadedAt) VALUES ('2026-12-28T03:00:00', N'Detailed', N'Complete', 2, SYSUTCDATETIME()); INSERT sidata.CiFinding (CiId, FindingKey, CollectionTime) VALUES (N'ci-1', N'a', '2026-12-28T03:00:00'), (N'ci-1', N'b', '2026-12-28T03:00:00');" @{} 'nonquery')
        $cid = [string](& $script:Inv 'SELECT MAX(CollectionId) FROM sidata.Collection' @{} 'scalar')
        Get-SIDataFindingsStored -Invoke $script:Inv | Should -Be $cid
        Save-SIDataFindingsBuilt -SettingsInvoke $script:Inv -Run 'r-whole' -CollectionId $cid -DataModel $script:Built | Should -BeTrue
        (Read-SIDataFindingsBuilt -Invoke $script:Inv -SettingsInvoke $script:Inv -Run 'r-whole').Findings | Should -Be 1234
        Set-SIDataFindingsFirstMark -Invoke $script:Inv -Name 'cifinding-swap' -Value 'open|x' | Should -BeTrue
        Get-SIDataFindingsStored -Invoke $script:Inv | Should -Be ''
        Clear-SIDataFindingsFirstMark -Invoke $script:Inv -Name 'cifinding-swap' | Should -BeTrue
        [void](& $script:Inv "INSERT sidata.CiFinding (CiId, FindingKey, CollectionTime) VALUES (N'ci-2', N'a', '2026-12-27T03:00:00')" @{} 'nonquery')
        Get-SIDataFindingsStored -Invoke $script:Inv | Should -Be '' -Because 'a set of two collections is not whole'
        [void](& $script:Inv "DELETE FROM sidata.CiFinding WHERE CiId = N'ci-2'; INSERT sidata.Collection (CollectionTime, Kind, Status, [Rows], LoadedAt) VALUES ('2026-12-29T03:00:00', N'Detailed', N'Complete', 2, SYSUTCDATETIME())" @{} 'nonquery')
        Read-SIDataFindingsBuilt -Invoke $script:Inv -SettingsInvoke $script:Inv -Run 'r-whole' | Should -BeNullOrEmpty -Because 'a newer collection is complete'
    }
    It 'the checksum moves with a finding per CI that changes, and only then' {
        [void](& $script:Inv "INSERT sidata.PublishedRun (Name, DetailedCollectionId, FlowRunId, Source) SELECT N'current', MIN(CollectionId), N'r-whole', N'run' FROM sidata.Collection" @{} 'nonquery')
        Write-SIDataShownChecksum -Invoke $script:Inv -Run 'r-whole' -When 'shown' | Should -Be 'kept'
        Write-SIDataShownChecksum -Invoke $script:Inv -Run 'r-whole' -When 'end' | Should -Be 'same'
        [void](& $script:Inv "DELETE FROM sidata.CiFinding WHERE FindingKey = N'b'" @{} 'nonquery')
        Write-SIDataShownChecksum -Invoke $script:Inv -Run 'r-whole' -When 'end' | Should -Be 'differs'
    }
}
