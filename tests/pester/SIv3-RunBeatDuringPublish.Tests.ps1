#Requires -Version 5.1
<#
    #1741 (live 2026-12-19, three installs): THE RUN'S OWN RECORD IS BEATEN WHILE THE RUNNER REFRESHES THE COPIES. The early
    publish (#1650) refreshes the copies the pages show inside the runner's step hook; that beat only the install's lock, the
    poll loop (which beats cfg.FlowRun.HeartbeatUtc) waited for it, and KilledRunMinutes (30) later the heartbeat said the
    live run was killed -- Invardia showed "run failed" while the copies were still being written hours later.

    What must hold (engine\_shared\SI-Pipeline.ps1 New-SIPipelineLockBeat -RunStore / -RunState; engine\flow\Invoke-SIJobFlowRun.ps1):
      1  REAL SQL   a copy refresh that runs past KilledRunMinutes with the run's beat: the run's record is beaten at the lock's
                    moments, and Get-SIHeartbeatPipeline over the heartbeat's own read says 'running'. The CONTROL -- the beat of
                    before (the lock only) -- leaves the run 'failed' (killed): the fault as it was live.
      2  REAL SQL   a runner that really died beats nothing: the run is still 'failed' (killed) after KilledRunMinutes; a
                    refresh that dies stops beating the run at its last progress; a run that has ENDED is never beaten again.
      3  NEVER THROWS  a run store that fails: the lock is still beaten and its answer kept; said once.
      4  WIRING     the step hook's two beats (the early publish, the statistics after the asset build) carry the run store.
    NO EMOJI IN THIS FILE.
#>

BeforeDiscovery {
    if (-not $env:SI_TEST_LOCALSQL) {
        $sqlHelper = Join-Path $PSScriptRoot '_SITestSql.ps1'
        if (Test-Path -LiteralPath $sqlHelper) { . $sqlHelper; $null = Initialize-SITestSqlEnv }
    }
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL) -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type])
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-JobFlow.ps1'))
    if (-not (Get-Command -Name New-SIPipelineDocControl -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-Pipeline.ps1')) }
    # DATA-SI3-B004/B007: the file-backed stores are test doubles now (the runner ships SQL only)
    . (Join-Path $PSScriptRoot '_SIFlowFileStores.ps1')
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'data-sql', 'SI-DataPublishedRun.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-HeartbeatJob.ps1'))
    $script:Km = [int]$script:SIHeartbeatFields.KilledRunMinutes
    function script:New-TempDir { $d = Join-Path ([IO.Path]::GetTempPath()) ('sirunbeat-{0}' -f ([guid]::NewGuid().ToString('N').Substring(0, 10))); New-Item -ItemType Directory -Path $d -Force | Out-Null; $d }
    # the install's lock (offline doc store), held by the runner
    function script:New-Lock { $c = New-SIPipelineDocControl -Docs (New-SIPipelineFileDocs -Folder (New-TempDir)); $null = $c.AcquireLock('runner-1', 'the pipeline', 15); $c }
    # a fake data database for the copies: every copy has -Ranges ranges; -DieAfter: the range statement fails from that range on
    function script:New-CopyDb([int]$Ranges = 3, [int]$DieAfter = 0) {
        $st = @{ Done = 0; Seen = @{} }
        $inv = { param([string]$sql, $p, [string]$mode)
            if ($sql -match 'PublishedCopyRefreshRange') {
                $st.Done++
                if ($DieAfter -gt 0 -and $st.Done -gt $DieAfter) { throw 'the copy died (connection lost)' }
                $t = [string]$p['Table']; if (-not $st.Seen.ContainsKey($t)) { $st.Seen[$t] = 0 }; $st.Seen[$t]++
                $last = $st.Seen[$t] -ge $Ranges
                return , @(@{ Rows = 10; Next = $(if ($last) { $null } else { [string]$st.Seen[$t] }); Done = $(if ($last) { 1 } else { 0 }) })
            }
            if ($mode -eq 'scalar') { return 0 }
            , @() }.GetNewClosure()
        [pscustomobject]@{ Invoke = $inv; State = $st }
    }
    # the run record as the runner holds it (one step: the data sync, ended Success; the daily mail waits)
    function script:New-RunState([string]$Id, [string]$State = 'Running', [datetime]$BeatUtc) {
        $start = [datetime]::UtcNow.AddHours(-3)
        [pscustomobject]@{ FlowRunId = $Id; Day = $start.ToString('yyyy-MM-dd'); Trigger = 'schedule'; FromStep = ''; State = $State; StartedUtc = $start
                           EndedUtc = $(if ($State -in @('Running', 'Starting')) { $null } else { [datetime]::UtcNow.AddMinutes(-$script:Km - 10) })
                           HeartbeatUtc = $BeatUtc; StopReason = ''; SlotUtc = $null; LastSlotUtc = $null; Note = ''; Scope = 'pipeline'
                           Steps = @([pscustomobject]@{ Order = 1; Group = 1; Job = 'asset-datasync'; Stage = ''; State = 'Success'; Execution = 'e1'; StartedUtc = $start; EndedUtc = $start.AddHours(2); ErrorClass = ''; Error = ''; Attempts = 1; RetryReason = '' }
                                     [pscustomobject]@{ Order = 2; Group = 2; Job = 'close-loop-mail'; Stage = ''; State = 'Waiting'; Execution = ''; StartedUtc = $null; EndedUtc = $null; ErrorClass = ''; Error = ''; Attempts = 0; RetryReason = '' }) }
    }
}

Describe '3 NEVER THROWS: a run store that fails' -Tag 'database' {
    It 'the lock is still beaten and its answer kept; the failure is said once; no run store = the beat of before' {
        $lines = New-Object System.Collections.Generic.List[string]
        $ctl = New-Lock
        $bad = New-Object psobject; $bad | Add-Member -MemberType ScriptMethod -Name Save -Value { param($s) throw 'settings database down' }
        $run = New-RunState -Id 'run-x' -BeatUtc ([datetime]::UtcNow)
        $beat = New-SIPipelineLockBeat -Control $ctl -Holder 'runner-1' -FlowRunId 'run-x' -What 'publishing' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -RunStore $bad -RunState $run
        (& $beat) | Should -BeTrue
        (& $beat) | Should -BeTrue
        @($lines | Where-Object { $_ -match 'the run''s own record could not be beaten \(.*settings database down.*\) -- the work goes on' }).Count | Should -Be 1
        $plain = New-SIPipelineLockBeat -Control $ctl -Holder 'runner-1' -FlowRunId 'run-x' -What 'publishing'
        (& $plain) | Should -BeTrue
        (& (New-SIPipelineLockBeat -Control $ctl -Holder 'someone-else' -FlowRunId 'run-x' -RunStore $bad -RunState $run)) | Should -BeFalse -Because 'the lock''s answer is the lock''s, as before'
    }
}

Describe 'REAL SQL: the run''s record while the copies are refreshed' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Server = $env:SI_TEST_LOCALSQL
        $script:Db = 'si_runbeat_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:Cs = "Server={0};Database={1};$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=true;Pooling=false"
        function script:Exec([string]$Database, [string]$Sql, $P, [string]$Mode = 'nonquery') {
            $cn = New-Object System.Data.SqlClient.SqlConnection ($script:Cs -f $script:Server, $Database)
            $cn.Open()
            try {
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 120
                if ($P) { foreach ($k in $P.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
                if ($Mode -eq 'reader') {
                    $t = New-Object System.Data.DataTable; $t.Load($cmd.ExecuteReader())
                    return , @($t.Rows | ForEach-Object { $row = $_; $h = @{}; foreach ($c in $t.Columns) { $h[$c.ColumnName] = $(if ($row[$c] -is [DBNull]) { $null } else { $row[$c] }) }; [pscustomobject]$h })
                }
                if ($Mode -eq 'scalar') { return $cmd.ExecuteScalar() }
                [void]$cmd.ExecuteNonQuery()
            } finally { $cn.Dispose() }
        }
        Exec 'master' ("CREATE DATABASE [{0}]" -f $script:Db)
        $ddl = [System.IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'sql', 'si-pro-settings.sql'))
        foreach ($b in ($ddl -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) { Exec $script:Db $b }
        # the run store over the settings database -- the store the runner and its poll loop use (a closure of its own: it
        # calls no function of this file)
        $cs = $script:Cs -f $script:Server, $script:Db
        $script:StoreInvoke = {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection $cs
            $cn.Open()
            try {
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $sql; $cmd.CommandTimeout = 120
                if ($p) { foreach ($k in @($p.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'reader') {
                    $rd = $cmd.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                    while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add($h) }
                    $rd.Close(); return , $rows.ToArray()
                }
                [void]$cmd.ExecuteNonQuery()
            } finally { $cn.Dispose() }
        }.GetNewClosure()
        $script:Store = New-SIJobFlowSqlStore -Invoke $script:StoreInvoke
        # what the heartbeat says about the pipeline: its own read, its own rule
        function script:Get-PipelineState {
            $rows = Exec $script:Db (Get-SIHeartbeatFieldsCfgSql) $null 'reader'
            (Get-SIHeartbeatPipeline -Rows @($rows) -NowUtc ([datetime]::UtcNow)).state
        }
        function script:Get-Beat([string]$Id) { $v = Exec $script:Db 'SELECT HeartbeatUtc FROM cfg.FlowRun WHERE FlowRunId = @F' @{ F = $Id } 'scalar'; if ($null -eq $v -or $v -is [DBNull]) { $null } else { [datetime]::SpecifyKind([datetime]$v, 'Utc') } }
        function script:Reset { Exec $script:Db 'DELETE FROM cfg.FlowStepRun; DELETE FROM cfg.FlowRun;' }
    }
    AfterAll {
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        try { Exec 'master' ("ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}];" -f $script:Db) } catch { }
    }

    It '1 a refresh past KilledRunMinutes WITH the run''s beat: the record is beaten and the heartbeat says running' {
        Reset
        # the poll loop's last beat: when the step hook began the early publish, longer ago than KilledRunMinutes
        $run = New-RunState -Id 'run-1741' -BeatUtc ([datetime]::UtcNow.AddMinutes(-$script:Km - 10))
        $script:Store.Save($run)
        Get-PipelineState | Should -BeExactly 'failed' -Because 'the start: no beat for longer than KilledRunMinutes reads as killed'
        $beat = New-SIPipelineLockBeat -Control (New-Lock) -Holder 'runner-1' -FlowRunId 'run-1741' -What 'run run-1741: showing its data' -RunStore $script:Store -RunState $run
        $before = [datetime]::UtcNow.AddSeconds(-2)
        $r = Invoke-SIPublishedCopyRefresh -Invoke (New-CopyDb -Ranges 3).Invoke -Beat $beat -BeatSeconds 0
        $r.Ok | Should -BeTrue
        (Get-Beat 'run-1741') | Should -BeGreaterThan $before -Because 'the run''s own record was beaten with the lock'
        Get-PipelineState | Should -BeExactly 'running'
        [string](Exec $script:Db "SELECT State FROM cfg.FlowRun WHERE FlowRunId = N'run-1741'" $null 'scalar') | Should -BeExactly 'Running'
        Write-Host ('RUNBEAT real SQL: refresh with the run''s beat -> heartbeat state {0}, run beat {1:o}' -f (Get-PipelineState), (Get-Beat 'run-1741'))
    }
    It '1 CONTROL: the beat of before (the lock only) leaves the live run reported killed (the fault of 2026-12-19)' {
        Reset
        $run = New-RunState -Id 'run-old' -BeatUtc ([datetime]::UtcNow.AddMinutes(-$script:Km - 10))
        $script:Store.Save($run)
        $beat = New-SIPipelineLockBeat -Control (New-Lock) -Holder 'runner-1' -FlowRunId 'run-old' -What 'publishing'
        (Invoke-SIPublishedCopyRefresh -Invoke (New-CopyDb -Ranges 3).Invoke -Beat $beat -BeatSeconds 0).Ok | Should -BeTrue
        Get-PipelineState | Should -BeExactly 'failed'
    }
    It '2 a runner that really died: still killed after KilledRunMinutes; a refresh that dies stops beating; an ended run is never beaten' {
        Reset
        # died: nothing beats
        $dead = New-RunState -Id 'run-dead' -BeatUtc ([datetime]::UtcNow.AddMinutes(-$script:Km - 1))
        $script:Store.Save($dead)
        Get-PipelineState | Should -BeExactly 'failed'
        # a refresh that dies: the run is beaten while it made progress, never after it died
        Reset
        $run = New-RunState -Id 'run-dies' -BeatUtc ([datetime]::UtcNow.AddMinutes(-$script:Km - 10))
        $script:Store.Save($run)
        $n = @{ Saves = 0 }
        $real = $script:Store
        $counting = New-Object psobject
        $counting | Add-Member -MemberType ScriptMethod -Name Save -Value { param($s) $n.Saves++; $real.Save($s) }.GetNewClosure()
        $beat = New-SIPipelineLockBeat -Control (New-Lock) -Holder 'runner-1' -FlowRunId 'run-dies' -RunStore $counting -RunState $run
        { Invoke-SIPublishedCopyRefresh -Invoke (New-CopyDb -Ranges 3 -DieAfter 4).Invoke -Beat $beat -BeatSeconds 0 } | Should -Throw '*the copy died*'
        $n.Saves | Should -Be 5 -Because 'one beat at the start and one after each of the 4 ranges that were written -- none after it died'
        $last = Get-Beat 'run-dies'
        Start-Sleep -Seconds 2
        (Get-Beat 'run-dies') | Should -Be $last -Because 'nothing beats a dead refresh'
        # an ended run: the beat never touches it (no new HeartbeatUtc, the state kept)
        Reset
        $old = [datetime]::UtcNow.AddMinutes(-$script:Km - 10)
        $ended = New-RunState -Id 'run-ended' -State 'Succeeded' -BeatUtc $old
        $script:Store.Save($ended)
        $was = Get-Beat 'run-ended'
        $null = & (New-SIPipelineLockBeat -Control (New-Lock) -Holder 'runner-1' -FlowRunId 'run-ended' -RunStore $script:Store -RunState $ended)
        (Get-Beat 'run-ended') | Should -Be $was
        [string](Exec $script:Db "SELECT State FROM cfg.FlowRun WHERE FlowRunId = N'run-ended'" $null 'scalar') | Should -BeExactly 'Succeeded'
    }
}

Describe '4 WIRING: the step hook''s beats carry the run store' {
    It 'the early publish and the statistics after the asset build beat the run; the run block hands the run store over' {
        $f = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', 'flow', 'Invoke-SIJobFlowRun.ps1'))
        $f | Should -Match ([regex]::Escape('$siStepStats.RunStore = $runStore'))
        $f | Should -Match ([regex]::Escape("-What ('run {0}: showing its data (its data sync has finished)' -f `$epRun) -Log `$say -RunStore `$siStepStats.RunStore -RunState `$State }"))
        $f | Should -Match ([regex]::Escape("-What ('run {0}: the database''s statistics after the asset build' -f `$State.FlowRunId) -Log `$say -RunStore `$siStepStats.RunStore -RunState `$State }"))
        # the store the poll loop beats with is the same object
        $f | Should -Match ([regex]::Escape('Store = $runStore; OnStep = $onStep'))
    }
}
