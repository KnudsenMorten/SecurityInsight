#Requires -Version 5.1
<#
    3.1.121 -- the rebuild of sidata.Finding's clustered index onto the collection partitions cannot pause (about 2 h 35 min on
    the largest install). An update or a run that starts meanwhile never fails because of it and never waits for hours:
      * the index build job stops the rebuild when an update waits or a run waits in the queue, waits until the database has undone
        it, says how long that took, and only then gives the install's lock up;
      * the session that rebuilds holds a lock of its own in the database until its statement has really ended: the update's run gate
        takes the install's lock at once but starts nothing beside it, and the pipeline runner never takes the install's lock over
        while it lives, however old the heartbeat is;
      * three stopped windows in a row keep the move away for a day; the install works on the table as it is.
    Everything here runs on a real SQL Server (SI_TEST_LOCALSQL) -- one database, the tests in order.
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL }

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    foreach ($f in 'engine\_shared\SI-KqlError.ps1', 'engine\_shared\SI-SchemaGate.ps1', 'engine\_shared\data-sql\SI-DataModel.ps1', 'engine\_shared\data-sql\SI-DataSql.ps1',
                   'engine\_shared\SI-JobFlow.ps1', 'engine\_shared\SI-CronNext.ps1', 'engine\_shared\SI-IndexBuild.ps1', 'engine\index-build\SI-IndexBuildJob.ps1', 'engine\pro-settings\SI-ProPartitionMove.ps1',
                   'container\updater\_shared\SI-UpdaterRunGate.ps1', 'engine\_shared\SI-InvardiaUpdate.ps1') { . (Join-Path $script:Root $f) }
    $script:Cs = ''
    function script:New-OgInvoke([string]$Cs) {
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($Cs); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Close() }
        }.GetNewClosure()
    }
    . (Join-Path $script:Root 'engine\pro-settings\SI-ProSchema.ps1')
    function script:OgV([string]$Sql) { & $script:OgStore.Invoke $Sql @{} 'scalar' }
    function script:OgQ([string]$Sql) { [void](& $script:OgStore.Invoke $Sql @{} 'nonquery') }
    $script:LiveSql = "SELECT CASE WHEN APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session') = 0 THEN 1 ELSE 0 END"
    $script:OnSchemeSql = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.data_space_id = i.data_space_id WHERE s.name = N'PS_SICollection' AND i.object_id = OBJECT_ID(N'sidata.Finding')"
    $script:SumSql = 'SELECT CONCAT(CHECKSUM_AGG(CHECKSUM(FindingId, AssetKey, AssetName, RiskScore)), N''|'', SUM(CONVERT(bigint, RiskScore))) FROM sidata.Finding'
    # a statement that has changed every row twice and has not ended: seconds to undo
    $script:LongSql = "SET XACT_ABORT ON; BEGIN TRAN; UPDATE sidata.Finding SET RiskScore = RiskScore + 1; UPDATE sidata.Finding SET RiskScore = RiskScore + 1; WAITFOR DELAY '00:08:00'; COMMIT;"
    $script:SidSql = "SELECT TOP (1) l.request_session_id FROM sys.dm_tran_locks AS l WHERE l.resource_type = N'APPLICATION' AND l.request_status = N'GRANT' AND l.resource_database_id = DB_ID() AND l.resource_description LIKE N'%SecurityInsight%'"
    $script:InWaitSql = "SELECT COUNT(*) FROM sys.dm_exec_requests WHERE database_id = DB_ID() AND wait_type = N'WAITFOR'"
    # waits until the lock of the rebuild is free, then a schema change of the table must go AT ONCE: '' = so it was, else why not
    $script:FreeAndUsable = {
        $w = [Diagnostics.Stopwatch]::StartNew()
        while ([int](OgV $script:LiveSql) -eq 1) { if ($w.Elapsed.TotalSeconds -gt 240) { return 'still held after 240 s' }; Start-Sleep -Milliseconds 20 }
        try { OgQ 'SET XACT_ABORT ON; SET LOCK_TIMEOUT 0; BEGIN TRAN; ALTER TABLE sidata.Finding ADD OgProbe int NULL; ROLLBACK;'; '' } catch { 'the lock was free while the table was still locked: ' + $_.Exception.Message }
    }
    $script:ReadyToMove = { OgQ "DELETE FROM cfg.PipelineQueue; UPDATE cfg.PipelineLock SET Holder = NULL, What = NULL, FlowRunId = NULL, HeartbeatUtc = NULL;" }
    # one start of the index build job for the collection partitions, as its container does it: the real run gate, lock and move.
    # -Seen: what is done ONCE while the rebuild runs (its session's own lock is held); its answer = why an update waits ('' = none)
    function script:Invoke-OgJob([scriptblock]$Seen, [string]$Holder = 'caj-si-index-build:t1', [hashtable]$More = @{}) {
        $script:OgSeen = $Seen; $script:OgDone = $false; $script:OgWhy = ''
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIIndexBuildPartitionRun -Store $script:OgStore -Holder $Holder -Request ([pscustomobject]@{ Minutes = 90; Keep = 3; Partitions = $true }) -Log { param($m) $lines.Add([string]$m) }.GetNewClosure() -Seams ($More + @{
            AskSeconds = 1; OtherRunning = { '' }
            UpdateFirst = { if ($script:OgSeen -and -not $script:OgDone -and [int](OgV $script:LiveSql) -eq 1) { $script:OgDone = $true; $script:OgWhy = [string](& $script:OgSeen) }; $script:OgWhy } })
        [pscustomobject]@{ Outcome = $r.Outcome; Log = ($lines -join "`n"); Seen = $script:OgDone }
    }
    if ($env:SI_TEST_LOCALSQL) {
        $script:DbName = 'siogo_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $base = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Database="
        $script:Master = New-OgInvoke ($base + 'master')
        [void](& $script:Master "CREATE DATABASE [$($script:DbName)]; ALTER DATABASE [$($script:DbName)] SET RECOVERY SIMPLE; ALTER DATABASE [$($script:DbName)] SET READ_COMMITTED_SNAPSHOT ON" @{} 'nonquery')   # (as every Azure SQL database has it: a reader takes no row or table lock)
        $script:Cs = $base + $script:DbName
        $cs0 = $script:Cs
        $script:OgStore = [pscustomobject]@{ Invoke = (New-OgInvoke $script:Cs); Open = { $c = New-Object System.Data.SqlClient.SqlConnection($cs0); $c.Open(); $c }.GetNewClosure() }
        # the tables as an install made before the partitions has them
        OgQ ([IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-data-schema.sql')).Replace(') ON PS_SICollection (CollectionId);', ');'))
        foreach ($b in ([IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql')) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) { OgQ $b }
        OgQ "ALTER DATABASE SCOPED CONFIGURATION SET MAXDOP = 1;"   # (one thread: the rebuild takes seconds, never less than one question)
        # (every index of the real table on this many rows fills the test server's disk with log: three stay -- the key, one plain, one
        #  filtered, which is what makes the key a rebuild that cannot pause)
        OgQ "DECLARE @s nvarchar(max) = N''; SELECT @s += N'DROP INDEX ' + QUOTENAME(name) + N' ON sidata.Finding;' FROM sys.indexes WHERE object_id = OBJECT_ID(N'sidata.Finding') AND type = 2 AND name NOT IN (N'IX_Finding_Asset', N'IX_Finding_RaSeq'); EXEC (@s);"
        [int](OgV "SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(N'sidata.Finding') AND type IN (1, 2)") | Should -Be 3
        $cid = [int](@(& $script:OgStore.Invoke (Get-SIDataNewCollectionSql) @{ CollectionTime = '2026-10-01T08:00:00'; Kind = 'Detailed'; RunId = ''; SolutionVersion = '3.0.test' } 'scalar') | Select-Object -Last 1)
        $script:Cid = $cid
        OgQ @"
SET NOCOUNT ON;
DECLARE @b int = 0;
WHILE @b < 6 BEGIN
    INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity, Tier, RiskScore)
    SELECT $cid, CONCAT(N'a', n.i), CONCAT(N'srv-', n.i, REPLICATE(N'x', 150)), N'R', N'High', 1, n.i % 1000
    FROM (SELECT TOP (100000) @b * 100000 + ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b) AS n;
    SET @b += 1; CHECKPOINT;
END;
UPDATE sidata.Collection SET Status = N'Complete', [Rows] = 600000 WHERE CollectionId = $cid;
INSERT cfg.FlowRun (FlowRunId, FlowId, Day, Trg, State, StartedUtc, EndedUtc, HeartbeatUtc) VALUES (N'r-old', N'daily', N'2026-10-24', N'schedule', N'Succeeded', DATEADD(hour, -9, SYSUTCDATETIME()), DATEADD(hour, -5, SYSUTCDATETIME()), DATEADD(hour, -5, SYSUTCDATETIME()));
INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'gave-up', N'gave up after 12 windows');
IF NOT EXISTS (SELECT 1 FROM cfg.PipelineLock) INSERT cfg.PipelineLock (LockId) VALUES (N'install');
"@
        $script:Ctl = New-SIPipelineSqlControl -Invoke $script:OgStore.Invoke
    }
}

AfterAll {
    if ($script:DbName) {
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        try { [void](& $script:Master "ALTER DATABASE [$($script:DbName)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:DbName)]" @{} 'nonquery') } catch { }
    }
}

Describe '3.1.121: a rebuild that cannot pause is stopped for an update or a run -- on a real SQL Server' -Tag 'database' {
    It 'AN UPDATE THAT COMES DURING THE REBUILD: it gets the install''s lock at once, starts only when the rebuild has ended, and every row is as it was; the table is read and written meanwhile' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $rows = [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding')
        $sum = [string](OgV 'SELECT CONCAT(CHECKSUM_AGG(CHECKSUM(FindingId, AssetKey, AssetName, RiskScore)), N''|'', SUM(CONVERT(bigint, RiskScore)))  FROM sidata.Finding')
        # the update in a process thread of its own: the real run gate, looking every second
        $ps = [powershell]::Create()
        [void]$ps.AddScript({ param($Gate, $Inv) . $Gate; (Get-SIUpdaterRunGateRule).BuildEndPoll = 1; $global:OgInv = [scriptblock]::Create($Inv) }).AddArgument((Join-Path $script:Root 'container\updater\_shared\SI-UpdaterRunGate.ps1')).AddArgument($script:OgStore.Invoke.ToString().Replace('($Cs)', "('$($script:Cs)')"))
        [void]$ps.Invoke(); $ps.Commands.Clear()
        [void]$ps.AddScript({ param($Live)
            $g = Invoke-SIUpdaterRunGate -Store ([pscustomobject]@{ Invoke = $global:OgInv }) -Holder 'caj-si-updater:u1' -BusyRetries 0
            [pscustomobject]@{ Go = $g.Go; Reason = $g.Reason; LiveAfter = [int](& $global:OgInv $Live @{} 'scalar') } }).AddArgument($script:LiveSql)
        $script:Upd = @{ Ps = $ps; Async = $null; HolderWhileLive = ''; Read = -1; Wrote = 0 }
        try {
            $j = Invoke-OgJob -Seen {
                # while it runs: the table answers and takes a row
                $script:Upd.Read = [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE RiskScore = 7')
                OgQ "INSERT sidata.Finding (CollectionId, AssetKey) VALUES ($($script:Cid), N'during')"; $script:Upd.Wrote = [int](OgV "SELECT COUNT(*) FROM sidata.Finding WHERE AssetKey = N'during'")
                OgQ "DELETE FROM sidata.Finding WHERE AssetKey = N'during'"
                $script:Upd.Async = $script:Upd.Ps.BeginInvoke()
                $sw = [Diagnostics.Stopwatch]::StartNew()
                while ($sw.Elapsed.TotalSeconds -lt 15) { $h = [string](OgV "SELECT ISNULL(Holder, N'') FROM cfg.PipelineLock WHERE LockId = N'install'"); if ($h -like 'caj-si-updater:*') { if ([int](OgV $script:LiveSql) -eq 1) { $script:Upd.HolderWhileLive = $h }; break }; Start-Sleep -Milliseconds 50 }
                'an update waits'
            }
            $j.Seen | Should -BeTrue -Because ('the rebuild runs in a session that can be asked for: ' + $j.Log)
            $script:Upd.Read | Should -BeGreaterThan 0; $script:Upd.Wrote | Should -Be 1
            $script:Upd.HolderWhileLive | Should -Be 'caj-si-updater:u1' -Because 'the update takes the lock while the rebuild still runs'
            $g = @($ps.EndInvoke($script:Upd.Async))[0]
        } finally { $ps.Dispose() }
        $g.Go | Should -BeTrue -Because $g.Reason
        $g.LiveAfter | Should -Be 0 -Because 'the update goes only when the rebuild has ended and is undone'
        $j.Outcome | Should -Be 'paused' -Because $j.Log
        $j.Log | Should -Match 'in place: the rebuild of PK_Finding was stopped after [0-9.]+ min \(an update waits\); the database undid it in [0-9]+ s; every row is as it was -- the next window long enough for it starts it again \(1 of 3 tries in a row\)'
        [string](OgV "SELECT Holder FROM cfg.PipelineLock WHERE LockId = N'install'") | Should -Be 'caj-si-updater:u1' -Because 'the job never takes the lock back'
        [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding') | Should -Be $rows
        [string](OgV 'SELECT CONCAT(CHECKSUM_AGG(CHECKSUM(FindingId, AssetKey, AssetName, RiskScore)), N''|'', SUM(CONVERT(bigint, RiskScore)))  FROM sidata.Finding') | Should -Be $sum
        [int](OgV $script:OnSchemeSql) | Should -Be 0 -Because 'a stopped rebuild leaves the index where it was'
        [int](OgV "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'(inplace-rate)'") | Should -Be 0 -Because 'a rebuild that was stopped for somebody says nothing about its pace'
        # 3.1.129: the wait for its last lock never lowers the kept pace, and a pace older than a week is not used
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-settings\SI-ProPartitionMove.ps1')) | Should -Match ([regex]::Escape('if ($low -and -not $lastErr -and -not $cut -and $rate -and $kbMin -gt 0) { $kbMin = [Math]::Max($kbMin, [double]$rate * 1024.0) }'))
        OgQ "INSERT sidata.PartitionMove (TableName, State, ScopeRows, UpdatedAt) VALUES (N'(t-rate)', N'measured', 1000, DATEADD(day, -8, SYSUTCDATETIME()))"
        [string](OgV (Get-SIPartitionInPlaceRateReadSql).Replace('@Row', "N'(t-rate)'")) | Should -BeExactly ''
        OgQ "UPDATE sidata.PartitionMove SET UpdatedAt = SYSUTCDATETIME() WHERE TableName = N'(t-rate)'"
        [string](OgV (Get-SIPartitionInPlaceRateReadSql).Replace('@Row', "N'(t-rate)'")) | Should -Be '1000'
        OgQ "DELETE FROM sidata.PartitionMove WHERE TableName = N'(t-rate)'"
        OgQ "INSERT sidata.Finding (CollectionId, AssetKey) VALUES ($($script:Cid), N'after')"; OgQ "DELETE FROM sidata.Finding WHERE AssetKey = N'after'"
    }
    It 'A FULL RUN never takes the lock over while the rebuild lives, not even with an old heartbeat; the run that waits in the queue stops the rebuild and starts after it' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $script:Try = @{}
        $j = Invoke-OgJob -Seen {
            $script:Try.Fresh = $script:Ctl.AcquireLock('caj-si-flow:w1', 'pipeline runner', 15)
            OgQ "UPDATE cfg.PipelineLock SET HeartbeatUtc = DATEADD(minute, -40, SYSUTCDATETIME()) WHERE LockId = N'install'"
            $script:Try.Old = $script:Ctl.AcquireLock('caj-si-flow:w1', 'pipeline runner', 15)
            # HOWEVER LONG it takes: hours and days without a sign of life, none at all, and a lock nobody holds
            $script:Try.Long = @(foreach ($hb in 'DATEADD(hour, -3, SYSUTCDATETIME())', 'DATEADD(day, -3, SYSUTCDATETIME())', 'NULL') {
                OgQ "UPDATE cfg.PipelineLock SET HeartbeatUtc = $hb WHERE LockId = N'install'"; [bool]$script:Ctl.AcquireLock('caj-si-flow:w1', 'pipeline runner', 15).Acquired })
            $script:Try.Live = [int](OgV $script:LiveSql)
            OgQ "INSERT cfg.PipelineQueue (PipelineId, Scope, Target, Trg, RequestedBy) VALUES (N'daily', N'pipeline', N'', N'manual', N'a person')"
            ''
        }
        $j.Seen | Should -BeTrue -Because $j.Log
        $script:Try.Live | Should -Be 1
        $script:Try.Fresh.Acquired | Should -BeFalse
        $script:Try.Old.Acquired | Should -BeFalse -Because 'a rebuild that lives is never taken for one left behind'
        $script:Try.Long | Should -Be @($false, $false, $false) -Because 'however old the heartbeat is'
        $script:Try.Old.What | Should -Be 'the database still runs or undoes the rebuild of a large table''s index'
        $j.Log | Should -Match 'the rebuild of PK_Finding was stopped after [0-9.]+ min \(a run waits in the queue\); the database undid it in [0-9]+ s; .*\(2 of 3 tries in a row\)'
        $after = $script:Ctl.AcquireLock('caj-si-flow:w1', 'pipeline runner', 15)
        $after.Acquired | Should -BeTrue -Because 'the rebuild has ended: the run starts'
        $script:Ctl.ReleaseLock('caj-si-flow:w1')
        # a run waits already: the rebuild is not even started, and that is not counted
        $k = Invoke-OgJob
        $k.Log | Should -Match 'PK_Finding is not started \(a run waits in the queue\) -- a later window goes on'
        [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be 2
    }
    It 'NEVER FOR EVER: the third stopped window in a row keeps the move away for a day and says so; the table stays as it is' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $j = Invoke-OgJob -Seen { 'an update waits' }
        $j.Log | Should -Match 'was stopped after [0-9.]+ min \(an update waits\).* -- stopped or failed in 3 windows in a row, so it is not tried again for a day, and then only in a window long enough for it'
        [int](OgV "SELECT DATEDIFF(minute, SYSUTCDATETIME(), SwappedAt) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -BeGreaterThan 1400
        $k = Invoke-OgJob -Seen { 'the rebuild was started again' }
        $k.Seen | Should -BeFalse -Because 'not started again'
        $k.Log | Should -Match 'the move in place waits 14[0-9]{2} more min after its rebuild was stopped or failed in 3 windows in a row \(in place: the rebuild of PK_Finding was stopped'
        [int](OgV $script:OnSchemeSql) | Should -Be 0
    }
    It 'THE DATABASE''S LOG RUNS FULL DURING THE REBUILD: the table is as it was, the lock is free, the reason is in the log and in the move''s record; not started for it again within the hour, after three in a row for a day' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $rows = [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding'); $sum = [string](OgV $script:SumSql)
        $logName = [string](OgV 'SELECT TOP (1) name FROM sys.database_files WHERE type = 1')
        # a small log that cannot grow, and a rebuild that writes every row to it
        foreach ($i in 1..3) { OgQ "CHECKPOINT; DBCC SHRINKFILE (N'$logName', 16) WITH NO_INFOMSGS;" }
        $mb = [int](OgV 'SELECT CONVERT(int, size / 128) FROM sys.database_files WHERE type = 1')
        $mb | Should -BeLessThan 160 -Because 'the log is smaller than the table'
        OgQ "ALTER DATABASE CURRENT SET RECOVERY FULL; ALTER DATABASE [$($script:DbName)] MODIFY FILE (NAME = N'$logName', FILEGROWTH = 8 MB);"
        # (on its own: together, the server compares the new limit with the file's OLD growth step, 64 MB, and refuses)
        OgQ "ALTER DATABASE [$($script:DbName)] MODIFY FILE (NAME = N'$logName', MAXSIZE = $($mb + 16) MB);"
        # an older collection that is retired: the job has other work than the rebuild
        $old = [int](OgV "SET NOCOUNT ON; INSERT sidata.Collection (CollectionTime, Kind, Status, [Rows]) VALUES ('2026-09-01T08:00:00', N'Detailed', N'Complete', 1); SELECT CONVERT(int, SCOPE_IDENTITY());")
        try {
            # THE LOG IS LOOKED AT BEFORE: too little room = not started, and not counted as a failure
            OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL, Note = NULL, ScopeRows = 1 WHERE TableName = N'(inplace-state)';"
            $j = Invoke-OgJob -Seen { 'it was started' }
            $j.Seen | Should -BeFalse -Because $j.Log
            $j.Log | Should -Match 'in place: PK_Finding is not started: the database''s log has too little free room \(about [\d,]+ MB needed, [\d,]+ MB free\) -- nothing changed\. SecurityInsight looks again in an idle window, at the latest in the first one after \d{4}-\d\d-\d\d \d\d:\d\d UTC\. The administrator can give the database''s log more room'
            [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be 1
            # it fills while the rebuild runs (its room is not readable, so the rebuild is started as before)
            Mock Get-SIPartitionLogRoomSql { 'SELECT 1 / 0 AS LogUsedBytes' }
            foreach ($try in @{ Before = 0; Wait = 60; Fails = 1 }, @{ Before = 2; Wait = 1440; Fails = 3 }, @{ Before = 3; Wait = 1440; Fails = 3 }) {
                OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL, Note = NULL, ScopeRows = $($try.Before) WHERE TableName = N'(inplace-state)'; UPDATE cfg.PipelineLock SET Holder = NULL;"
                $j = Invoke-OgJob
                $j.Log | Should -Match 'the free room in the database''s log could not be read -- PK_Finding is started as before'
                $j.Log | Should -Match 'in place: PK_Finding was not moved this window \(the database''s log is full\) -- nothing changed\. SecurityInsight tries again by itself in the first idle window after \d{4}-\d\d-\d\d \d\d:\d\d UTC\. The administrator can give'
                $j.Log | Should -Match 'the server''s own error for PK_Finding: .*(transaction log|9002)'
                # the table takes rows again at once, from another connection
                OgQ "INSERT sidata.Finding (CollectionId, AssetKey) VALUES ($($script:Cid), N'at-once')"; OgQ "DELETE FROM sidata.Finding WHERE AssetKey = N'at-once'"
                [int](OgV $script:LiveSql) | Should -Be 0 -Because 'the rebuild''s own lock is given back'
                & $script:FreeAndUsable | Should -BeExactly ''
                [int](OgV $script:OnSchemeSql) | Should -Be 0
                [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding') | Should -Be $rows; [string](OgV $script:SumSql) | Should -Be $sum
                [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be $try.Fails
                $wait = [int](OgV "SELECT ISNULL(DATEDIFF(minute, SYSUTCDATETIME(), SwappedAt), 0) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'")
                $wait | Should -BeGreaterThan ($try.Wait - 6); $wait | Should -BeLessOrEqual $try.Wait
                [string](OgV "SELECT Note FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Match '^failed: in place: PK_Finding was not moved'
                foreach ($n in 'Finding', '(inplace-state)') { [string](OgV "SELECT Note FROM sidata.PartitionMove WHERE TableName = N'$n'") | Should -Not -Match ('9002|transaction log|' + $script:DbName) -Because 'the server''s own words stay in the job''s log' }
                OgQ 'CHECKPOINT;'
                # STARTED FOR SOMETHING ELSE (the retired collection), the pause not over: only the rebuild waits
                OgQ "INSERT sidata.Finding (CollectionId, AssetKey) VALUES ($old, N'old'); UPDATE sidata.Collection SET RetiredAt = DATEADD(minute, -5, SYSUTCDATETIME()), RetiredWhy = N'superseded' WHERE CollectionId = $old; UPDATE cfg.PipelineLock SET Holder = NULL;"
                $k = Invoke-OgJob -Seen { 'the rebuild was started again' }
                $k.Seen | Should -BeFalse -Because ('the pause holds, whatever started the job: ' + $k.Log)
                $k.Log | Should -Match "the move in place waits \d+ more min after its rebuild failed \(in place: PK_Finding was not moved this window"
                $k.Log | Should -Match "collection $old is left to the paced removal" -Because 'the removal of old collections goes on'
                [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be $try.Fails -Because 'a skipped window is no failure'
                OgQ "DELETE FROM sidata.Finding WHERE CollectionId = $old; UPDATE sidata.Collection SET RetiredAt = NULL, RetiredWhy = NULL WHERE CollectionId = $old;"
            }
        } finally {
            OgQ "DELETE FROM sidata.Finding WHERE CollectionId = $old; DELETE FROM sidata.Collection WHERE CollectionId = $old;"
            OgQ "ALTER DATABASE [$($script:DbName)] MODIFY FILE (NAME = N'$logName', MAXSIZE = UNLIMITED);"
            OgQ "ALTER DATABASE [$($script:DbName)] MODIFY FILE (NAME = N'$logName', FILEGROWTH = 64 MB); ALTER DATABASE CURRENT SET RECOVERY SIMPLE; CHECKPOINT;"
        }
    }
    It 'THE QUEUE CANNOT BE READ: not "no run waits" -- the rebuild stops itself after the time it is given and the pause holds; not readable before the start = not started, not counted' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL, Note = NULL, ScopeRows = 0 WHERE TableName = N'(inplace-state)'"
        $j = Invoke-OgJob -Seen { '' } -More @{ UnreadSeconds = 1; RunWaits = { if ([int](OgV $script:LiveSql) -eq 1) { throw 'the queue was not read' }; '' } }
        $j.Seen | Should -BeTrue -Because $j.Log
        $j.Log | Should -Match 'whether a run waits could not be read \(.*the queue was not read.*\) -- asked again'
        $j.Log | Should -Match 'the rebuild of PK_Finding was stopped after [0-9.]+ min \(whether a run waits could not be read\); the database undid it in [0-9]+ s; every row is as it was\. SecurityInsight tries again by itself in the first idle window after'
        [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be 1
        $k = Invoke-OgJob -Seen { 'started again' }
        $k.Seen | Should -BeFalse; $k.Log | Should -Match 'the move in place waits \d+ more min after its rebuild failed'
        OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL, Note = NULL WHERE TableName = N'(inplace-state)'"
        $k = Invoke-OgJob -Seen { 'started' } -More @{ RunWaits = { throw 'the queue was not read' } }
        $k.Seen | Should -BeFalse; $k.Log | Should -Match 'PK_Finding is not started \(whether a run waits could not be read\)'
        [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be 1
        [int](OgV $script:OnSchemeSql) | Should -Be 0
    }
    It 'JOBS ON THEIR OWN SCHEDULES (no queue): a collection that starts beside the rebuild stops it' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL, Note = NULL, ScopeRows = 0 WHERE TableName = N'(inplace-state)'; UPDATE sidata.Collection SET StartedLoadAt = DATEADD(hour, -9, SYSUTCDATETIME()), LoadedAt = DATEADD(hour, -8, SYSUTCDATETIME()); DELETE FROM cfg.JobFlow WHERE FlowId = N'daily'; INSERT cfg.JobFlow (FlowId, Mode, DefinitionJson) VALUES (N'daily', N'schedules', N'{}');"
        try {
            $j = Invoke-OgJob -Seen { OgQ "INSERT sidata.Collection (CollectionTime, Kind) VALUES ('2026-10-24T08:00:00', N'Summary')"; '' }
            $j.Seen | Should -BeTrue -Because $j.Log
            $j.Log | Should -Match 'the rebuild of PK_Finding was stopped after [0-9.]+ min \(a collection has started\); the database undid it'
            [int](OgV $script:OnSchemeSql) | Should -Be 0
        } finally { OgQ "DELETE FROM sidata.Collection WHERE Kind = N'Summary'; DELETE FROM cfg.JobFlow WHERE FlowId = N'daily';" }
    }
    It 'AN UPDATE THAT GOES ON WITHOUT KNOWING (neither the lock nor the record readable, 4th run in a row) IN THE MIDDLE OF THE MOVE: its change of the table waits for the database, no row is lost, and the move can still finish (the next test finishes it)' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL, Note = NULL, ScopeRows = 0 WHERE TableName = N'(inplace-state)'; ALTER TABLE sidata.Finding DROP COLUMN AffectedSoftware;"
        $rows = [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding'); $sum = [string](OgV $script:SumSql)
        $ps = [powershell]::Create()
        [void]$ps.AddScript({ param($Gate, $Client, $Inv, $Schema, $Cs) . $Gate; . $Client; . $Schema; $global:OgCs = $Cs; $global:OgInv = [scriptblock]::Create($Inv); $global:OgKv = '{"source":"invardia","buildUnreadRuns":3}' }).AddArgument((Join-Path $script:Root 'container\updater\_shared\SI-UpdaterRunGate.ps1')).AddArgument((Join-Path $script:Root 'engine\_shared\SI-InvardiaUpdate.ps1')).AddArgument($script:OgStore.Invoke.ToString().Replace('($Cs)', "('$($script:Cs)')")).AddArgument((Join-Path $script:Root 'engine\pro-settings\SI-ProSchema.ps1')).AddArgument($script:Cs)
        [void]$ps.Invoke(); $ps.Commands.Clear()
        [void]$ps.AddScript({ param($Live)
            $st = [pscustomobject]@{ Invoke = { param($s, $p, $m) if ($s -match 'APPLOCK_TEST|\(inplace\)') { throw 'the permission was denied' }; & $global:OgInv $s $p $m } }
            $g = Invoke-SIUpdaterRunGate -Store $st -Holder 'caj-si-updater:u4' -BusyRetries 0 -Sleep { } -BuildUnreadVault @{ Read = { $global:OgKv }; Write = { param($n, $v) $global:OgKv = $v } }
            $liveAtStart = [int](& $global:OgInv $Live @{} 'scalar'); $why = ''
            # the release's own change of the table (sql\si-data-schema.sql), at once and beside the move, the way the updater runs a schema file
            if ($g.Go) {
                $cn = New-Object System.Data.SqlClient.SqlConnection($global:OgCs); $cn.Open()
                try { Invoke-SIProSchemaFileRun -Connection $cn -Batches @('ALTER TABLE sidata.Finding ADD AffectedSoftware NVARCHAR(2000) NULL;') -PauseSeconds 1 } catch { $why = $_.Exception.Message } finally { $cn.Dispose() }
            }
            [pscustomobject]@{ Go = $g.Go; Reason = $g.Reason; LiveAtStart = $liveAtStart; Error = $why; Kv = $global:OgKv } }).AddArgument($script:LiveSql)
        $script:Go4 = @{ Ps = $ps; Async = $null; Blocked = 0 }
        try {
            $j = Invoke-OgJob -Seen {
                $script:Go4.Async = $script:Go4.Ps.BeginInvoke(); $sw = [Diagnostics.Stopwatch]::StartNew()
                while ($sw.Elapsed.TotalSeconds -lt 30 -and -not $script:Go4.Blocked) { $script:Go4.Blocked = [int](OgV "SELECT COUNT(*) FROM sys.dm_exec_requests WHERE database_id = DB_ID() AND wait_type LIKE N'LCK_M_SCH_M%'"); if (-not $script:Go4.Blocked) { Start-Sleep -Milliseconds 20 } }
                'an update waits' }
            $j.Seen | Should -BeTrue -Because $j.Log
            $g = @($ps.EndInvoke($script:Go4.Async))[0]
        } finally { $ps.Dispose() }
        $g.Go | Should -BeTrue -Because $g.Reason
        $g.Reason | Should -Match 'the update goes on: 4 runs in a row could not read it'
        ($g.Kv | ConvertFrom-Json).buildUnreadRuns | Should -Be 4
        $g.LiveAtStart | Should -Be 1 -Because 'it started in the middle of the move'
        $script:Go4.Blocked | Should -BeGreaterThan 0 -Because 'the database itself makes the change wait'
        $g.Error | Should -BeExactly '' -Because 'the change of the table goes through when the rebuild has ended'
        [int](OgV "SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'AffectedSoftware'") | Should -Be 1
        [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding') | Should -Be $rows; [string](OgV $script:SumSql) | Should -Be $sum
        & $script:FreeAndUsable | Should -BeExactly ''
        $j.Outcome | Should -Be 'paused' -Because $j.Log; [int](OgV $script:OnSchemeSql) | Should -Be 0
        OgQ "INSERT sidata.Finding (CollectionId, AssetKey) VALUES ($($script:Cid), N'after4')"; OgQ "DELETE FROM sidata.Finding WHERE AssetKey = N'after4'"
    }
    It '3.1.122 A SCHEMA CHANGE NEVER WAITS WITHOUT AN END: the table stays in use = it gives up after its tries, in plain words, nothing changed; between two tries the readers go on; the table free = it goes through' -Skip:(-not $script:LocalSql) {
        $run = { param($Cn, $Sleep) Invoke-SIProSchemaFileRun -Connection $Cn -Batches @("SET XACT_ABORT ON; IF OBJECT_ID(N'dbo.OgFirst') IS NULL CREATE TABLE dbo.OgFirst (x int);", 'ALTER TABLE sidata.Finding ADD OgLimit int NULL;') -LockSeconds 1 -PauseSeconds 1 -Tries 3 -Sleep $Sleep }
        $has = "SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'OgLimit'"
        $hold = & $script:OgStore.Open; $cn = & $script:OgStore.Open; $script:Reads = 0
        try {
            $c = $hold.CreateCommand(); $c.CommandText = 'BEGIN TRAN; SELECT TOP (1) FindingId FROM sidata.Finding WITH (TABLOCK, HOLDLOCK);'; [void]$c.ExecuteScalar()
            $sw = [Diagnostics.Stopwatch]::StartNew(); $err = ''
            try { & $run $cn { param($s) if ([long](OgV 'SET LOCK_TIMEOUT 1000; SELECT TOP (1) FindingId FROM sidata.Finding;') -gt 0) { $script:Reads++ } } } catch { $err = $_.Exception.Message }
            $err | Should -Match '^a table it changes is in use by another statement of the database: tried 3 time\(s\) in 1 min, 1 s each; nothing of it was changed, and the next update tries again$'
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 30; $script:Reads | Should -Be 2
            [int](OgV $has) | Should -Be 0; [string](OgV "SELECT ISNULL(OBJECT_ID(N'dbo.OgFirst'), 0)") | Should -Be '0' -Because 'the whole file is one transaction'
            $c.CommandText = 'COMMIT;'; [void]$c.ExecuteNonQuery()
            & $run $cn { }
            [int](OgV $has) | Should -Be 1
            # any other error is not tried again
            $script:Again = 0; { Invoke-SIProSchemaFileRun -Connection $cn -Batches @('ALTER TABLE sidata.NoSuchTable ADD x int;') -Sleep { $script:Again++ } } | Should -Throw '*NoSuchTable*'; $script:Again | Should -Be 0
        } finally { $hold.Dispose(); $cn.Dispose() }
        OgQ 'ALTER TABLE sidata.Finding DROP COLUMN OgLimit; DROP TABLE dbo.OgFirst;'
        (Get-Command -Name New-SIProSchemaRunner).Definition | Should -Match '& \$fileRun -Connection \$cn -Batches \$Batches -Timeout \$timeout'
    }
    It 'A LATER WINDOW FINISHES IT: every index on the partitions, every row the same, the count starts again' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        OgQ "UPDATE sidata.PartitionMove SET SwappedAt = NULL WHERE TableName = N'(inplace-state)'"   # the day is over
        $rows = [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding')
        $script:Beats = 0
        $j = Invoke-OgJob -Seen { $script:Beats++; '' }
        $j.Seen | Should -BeTrue -Because $j.Log
        $j.Log | Should -Match 'moved onto the collection partitions in place'
        [int](OgV "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id") | Should -Be 0
        [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding') | Should -Be $rows
        [int](OgV "SELECT CONVERT(int, ScopeRows) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'") | Should -Be 0
        [int](OgV $script:LiveSql) | Should -Be 0
    }
    It 'THE UPDATE HAS A LIMIT: a rebuild that does not end within 10 min defers the update in plain words, the lock given back and nothing changed; one that ends is waited for' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $script:HoldCn = Enter-SIIndexBuildAppLock -Open $script:OgStore.Open -Resource 'SecurityInsight.PartitionBuild'
        $script:HoldCn | Should -Not -BeNullOrEmpty
        $script:Slept = 0
        $g = Invoke-SIUpdaterRunGate -Store $script:OgStore -Holder 'caj-si-updater:u2' -BusyRetries 0 -Sleep { param($s) $script:Slept += $s }
        $g.Go | Should -BeFalse; $g.Verdict | Should -Be 'Wait'; $g.Kind | Should -Be 'run'; $g.LockTaken | Should -BeFalse
        $script:Slept | Should -Be 600
        $g.Reason | Should -Be 'update waits: the database still runs or undoes the rebuild of a large table''s index after 10 min -- nothing was changed; the update is installed when that has ended'
        "$(OgV "SELECT Holder FROM cfg.PipelineLock WHERE LockId = N'install'")" | Should -Be '' -Because 'a deferred update holds nothing'
        # it ends while the update waits
        $script:Slept = 0
        $g2 = Invoke-SIUpdaterRunGate -Store $script:OgStore -Holder 'caj-si-updater:u2' -BusyRetries 0 -Sleep { param($s) $script:Slept += $s; if ($script:Slept -ge 20 -and $script:HoldCn) { Exit-SIIndexBuildAppLock -Connection $script:HoldCn -Resource 'SecurityInsight.PartitionBuild'; $script:HoldCn = $null } }
        $g2.Go | Should -BeTrue
        $g2.Reason | Should -Match '^waited 20 s until the rebuild of a large table''s index had ended; no pipeline run is going'
        $null = Exit-SIUpdaterRunGate -Store $script:OgStore -Holder 'caj-si-updater:u2'
    }
    It 'THE UPDATE IS NEVER KEPT AWAY BY A READ ERROR: asked again, then the move''s own record decides -- a rebuild noted as started = wait and defer; none noted, a paused or an old one = the update goes on and says so; nothing readable = three runs wait, the fourth goes on' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $inner = $script:OgStore.Invoke; $script:Bad = @{ Lock = 99; Note = $false }; $script:UpdSaid = New-Object System.Collections.Generic.List[string]
        function global:Write-UpdLog { param([string]$m) $script:UpdSaid.Add($m) }
        $st = [pscustomobject]@{ Invoke = {
            param($s, $p, $m)
            if ($s -match 'APPLOCK_TEST' -and $script:Bad.Lock -gt 0) { $script:Bad.Lock--; throw 'the lock was not read' }
            if ($s -match "\(inplace\)" -and $script:Bad.Note) { throw 'the record was not read' }
            & $script:OgStore.Invoke $s $p $m } }
        $gate = { $script:Slept = 0; $script:UpdSaid.Clear(); $r = Invoke-SIUpdaterRunGate -Store $st -Holder 'caj-si-updater:u3' -BusyRetries 0 -Sleep { param($s) $script:Slept += $s } -BuildUnreadVault $vault; $script:Held3 = [string](OgV "SELECT ISNULL(Holder, N'') FROM cfg.PipelineLock WHERE LockId = N'install'"); $null = Exit-SIUpdaterRunGate -Store $script:OgStore -Holder 'caj-si-updater:u3'; $r }
        $script:Kv = ''; $script:KvBad = ''
        $vault = @{ Read = { param($n) if ($script:KvBad -eq 'read') { throw 'the vault was not read' }; $script:Kv }; Write = { param($n, $v) if ($script:KvBad -eq 'write') { throw 'the vault was not written' }; $script:Kv = $v } }
        $script:Reported = New-Object System.Collections.Generic.List[string]
        function global:Add-SIUpdaterFailureIf { param($Step, $Text, $Code) $script:Reported.Add("$Code $Text") }
        # the last count made older by -Age minutes: only one an hour counts
        $run = { param($Before, $Age = 61) if ($script:Kv -match 'buildUnreadUtc') { $o = $script:Kv | ConvertFrom-Json; $o.buildUnreadUtc = [datetime]::UtcNow.AddMinutes(-$Age).ToString('yyyy-MM-ddTHH:mm:ssZ'); $script:Kv = $o | ConvertTo-Json -Depth 6 }; $global:SI_UpdaterBuildUnread = $Before; $script:Bad.Lock = 99; $script:Bad.Note = $true; & $gate }
        $noted = { param($N, $Hours) OgQ "DELETE FROM sidata.PartitionMove WHERE TableName = N'(inplace)'; INSERT sidata.PartitionMove (TableName, State, Note, UpdatedAt) VALUES (N'(inplace)', N'building', $N, DATEADD(hour, -$Hours, SYSUTCDATETIME()));" }
        try {
            OgQ "DELETE FROM sidata.PartitionMove WHERE TableName = N'(inplace)'"
            $g = & $gate
            $g.Go | Should -BeTrue -Because $g.Reason; $script:Slept | Should -Be 20
            $g.Reason | Should -Match 'could not be read \(.*the lock was not read.*\); no such rebuild is recorded as started -- the update goes on'
            ($script:UpdSaid -join "`n") | Should -Match 'no such rebuild is recorded as started -- the update goes on'
            # one noted now: it waits its 10 minutes and is deferred
            & $noted "N'PK_Finding'" 1; $script:Bad.Lock = 99
            $g = & $gate
            $g.Verdict | Should -Be 'Wait'; $script:Slept | Should -Be 600; $g.Reason | Should -Match 'nothing was changed; the update is installed when that has ended'
            # a note without an index (ended), or one a dead job left long ago: no wait
            & $noted 'NULL' 1; $script:Bad.Lock = 99; (& $gate).Go | Should -BeTrue
            & $noted "N'PK_Finding'" 30; $script:Bad.Lock = 99; (& $gate).Go | Should -BeTrue
            # neither readable
            & $noted "N'PK_Finding'" 1
            foreach ($i in 1..3) {   # (every run is a process of its own: $null = nothing counted in it yet)
                $g = & $run $null
                $g.Go | Should -BeFalse; $g.Verdict | Should -Be 'Unreadable'; $g.Kind | Should -Be 'store'; $script:Held3 | Should -BeExactly '' -Because 'a run that waits holds nothing'
                $g.Reason | Should -Match "the move's own record could not be read either .* -- nothing was changed; run $i of 3 in a row that could not read it \(counted at most once an hour\)"
                ($script:Kv | ConvertFrom-Json).buildUnreadRuns | Should -Be $i
            }
            # three more runs within the hour (wake-ups, a database that fails over): none is counted, all wait
            foreach ($age in 5, 20, 59) { $g = & $run $null $age; $g.Go | Should -BeFalse -Because "$age min after the last"; $g.Reason | Should -Match 'run 3 of 3'; ($script:Kv | ConvertFrom-Json).buildUnreadRuns | Should -Be 3 }
            # asked again within the same run: not counted twice
            (& $run 3).Go | Should -BeFalse; ($script:Kv | ConvertFrom-Json).buildUnreadRuns | Should -Be 3
            $script:Reported.Count | Should -Be 0
            $g = & $run $null
            $g.Go | Should -BeTrue; $g.Reason | Should -Match 'the update goes on: 4 runs in a row could not read it'
            $script:Reported.Count | Should -Be 1; $script:Reported[0] | Should -Match '^si-upd-0834 .*could not be read in 4 runs in a row'
            # the count not readable or not writable, or a state that is no JSON: it waits and says so, and writes nothing over it
            foreach ($b in 'read', 'write') { $script:KvBad = $b; $g = & $run $null; $g.Go | Should -BeFalse; $g.Reason | Should -Match 'could not be read from the Key Vault \(the vault was not' }
            $script:KvBad = ''; $script:Kv = 'no json'; (& $run $null).Go | Should -BeFalse; $script:Kv | Should -BeExactly 'no json'
            # the first run that can read it: back to 0, and the next unreadable one is the first again
            $script:Kv = '{"buildUnreadRuns":3}'; $global:SI_UpdaterBuildUnread = $null; $script:Bad.Lock = 0; $script:Bad.Note = $false
            (& $gate).Go | Should -BeTrue; $global:SI_UpdaterBuildUnread | Should -Be 0
            (& $run 0).Reason | Should -Match 'run 1 of 3'
            # two failed reads and then an answer: the answer counts
            $script:Bad.Note = $false; $script:Bad.Lock = 2
            $g = & $gate
            $g.Go | Should -BeTrue; $script:Slept | Should -Be 20; $g.Reason | Should -Not -Match 'goes on'
        } finally { $global:SI_UpdaterBuildUnread = $null; Remove-Item -Path Function:\Write-UpdLog, Function:\Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue; OgQ "DELETE FROM sidata.PartitionMove WHERE TableName = N'(inplace)'" }
    }
    It 'THE JOB DIES IN THE MIDDLE (<Name>): the lock of the rebuild stays held until the database has undone it, and is then free; every row is as it was' -Skip:(-not $script:LocalSql) -ForEach @(
        @{ Name = 'the rebuild itself'; Sql = 'ALTER INDEX PK_Finding ON sidata.Finding REBUILD WITH (ONLINE = ON, MAXDOP = 1);'; Long = $false }
        @{ Name = 'a statement with much to undo'; Sql = 'LONG'; Long = $true }) {
        & $script:ReadyToMove
        OgQ "UPDATE cfg.PipelineLock SET Holder = N'caj-si-index-build:dead', HeartbeatUtc = DATEADD(minute, -40, SYSUTCDATETIME()) WHERE LockId = N'install'"
        $rows = [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding'); $sum = [string](OgV $script:SumSql)
        $file = Join-Path ([IO.Path]::GetTempPath()) ('si-onego-' + [guid]::NewGuid().ToString('N') + '.ps1')
        [IO.File]::WriteAllText($file, @"
foreach (`$f in 'SI-KqlError.ps1', 'SI-JobFlow.ps1', 'SI-IndexBuild.ps1') { . ([IO.Path]::Combine(`$env:OG_ROOT, 'engine', '_shared', `$f)) }
. ([IO.Path]::Combine(`$env:OG_ROOT, 'engine', 'pro-settings', 'SI-ProPartitionMove.ps1'))
`$r = Invoke-SIPartitionOneGoStatement -OneGo @{ BeatSeconds = 1; Open = { `$c = New-Object System.Data.SqlClient.SqlConnection(`$env:OG_CS); `$c.Open(); `$c } } -Sql `$env:OG_SQL -StopNow { '' }
"ended: `$(`$r | ConvertTo-Json -Compress)"
"@)
        $si = New-Object Diagnostics.ProcessStartInfo ((Get-Process -Id $PID).Path); $si.Arguments = '-NoProfile -NonInteractive -File "' + $file + '"'; $si.UseShellExecute = $false; $si.RedirectStandardOutput = $true
        $si.EnvironmentVariables['OG_ROOT'] = $script:Root; $si.EnvironmentVariables['OG_CS'] = $script:Cs; $si.EnvironmentVariables['OG_SQL'] = $(if ($Long) { $script:LongSql } else { $Sql })
        $job = [Diagnostics.Process]::Start($si)
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew(); $in = $false
            while (-not $in -and $sw.Elapsed.TotalSeconds -lt 180 -and -not $job.HasExited) { $in = [int](OgV $(if ($Long) { $script:InWaitSql } else { $script:LiveSql })) -ge 1; if (-not $in) { Start-Sleep -Milliseconds 50 } }
            $in | Should -BeTrue -Because ('the build runs in the other process: ' + $(if ($job.HasExited) { $job.StandardOutput.ReadToEnd() }))
            if (-not $Long) { Start-Sleep -Milliseconds 700 }
            $job.HasExited | Should -BeFalse -Because 'it is cut in the middle, not at its end'
            $job.Kill(); $job.WaitForExit()
        } finally { if (-not $job.HasExited) { $job.Kill() }; $job.Dispose(); [IO.File]::Delete($file) }
        $sw.Restart()
        if ($Long) {
            # a run that comes now does not take the dead job's lock over, however old its heartbeat is
            $l = $script:Ctl.AcquireLock('caj-si-flow:w2', 'pipeline runner', 15)
            $l.Acquired | Should -BeFalse -Because 'the database still undoes what the dead job did'
            OgQ "UPDATE cfg.PipelineLock SET Holder = NULL, HeartbeatUtc = DATEADD(day, -3, SYSUTCDATETIME()) WHERE LockId = N'install'"
            if ([int](OgV $script:LiveSql) -eq 1) { $l = $script:Ctl.AcquireLock('caj-si-flow:w2', 'pipeline runner', 15); if ([int](OgV $script:LiveSql) -eq 1) { $l.Acquired | Should -BeFalse -Because 'also when nobody holds the install''s lock' } }
        }
        & $script:FreeAndUsable | Should -BeExactly '' -Because 'free only when the undo has ended: a schema change then goes at once'
        if ($Long) { $sw.Elapsed.TotalSeconds | Should -BeGreaterThan 0.3 }
        [long](OgV 'SELECT COUNT_BIG(*) FROM sidata.Finding') | Should -Be $rows; [string](OgV $script:SumSql) | Should -Be $sum
        $script:Ctl.AcquireLock('caj-si-flow:w2', 'pipeline runner', 15).Acquired | Should -BeTrue; $script:Ctl.ReleaseLock('caj-si-flow:w2')
    }
    It '3.1.129 OTHERS WAIT FOR THE TABLE: the statement makes way by itself, the table answers again and every row is as it was; one that holds up nobody runs to its end' -Skip:(-not $script:LocalSql) {
        & $script:ReadyToMove
        $sum = [string](OgV $script:SumSql); $cs1 = $script:Cs; $seen = @{ Yes = 0; No = 0 }; $probe = Get-SIPartitionOthersProbeSql
        $answers = {
            $n = New-Object System.Data.SqlClient.SqlConnection($cs1); $n.Open()
            try { $c = $n.CreateCommand(); $c.CommandTimeout = 1; $c.CommandText = $probe; $null = $c.ExecuteScalar(); $seen.Yes++; $true } catch { $seen.No++; throw } finally { $n.Dispose() }
        }.GetNewClosure()
        # it holds the table as a rebuild with a waiting refresh behind it did: no new query of the table gets a plan
        $w = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-SIPartitionOneGoStatement -StopNow { '' } -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; OthersWaitSeconds = 4; Answers = $answers } `
            -Sql "SET XACT_ABORT ON; BEGIN TRAN; ALTER TABLE sidata.Finding ADD OgHeld int NULL; WAITFOR DELAY '00:03:00'; COMMIT;"
        $r.Error | Should -BeExactly ''
        $r.Stopped | Should -Be $script:SIPartitionInPlace.OthersWaitText; $r.Ended | Should -BeTrue
        $seen.No | Should -BeGreaterThan 1 -Because 'the table itself was asked'
        $w.Elapsed.TotalSeconds | Should -BeGreaterThan 3.9 -Because 'one slow answer is not enough'; $w.Elapsed.TotalSeconds | Should -BeLessThan 90
        [int](OgV "SELECT CASE WHEN COL_LENGTH(N'sidata.Finding', N'OgHeld') IS NULL THEN 0 ELSE 1 END") | Should -Be 0 -Because 'undone'
        & $script:FreeAndUsable | Should -BeExactly ''
        [string](OgV $script:SumSql) | Should -Be $sum
        # nobody waits: longer than the limit, and it is left alone
        $seen.Yes = 0; $seen.No = 0
        $r = Invoke-SIPartitionOneGoStatement -StopNow { '' } -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; OthersWaitSeconds = 4; Answers = $answers } -Sql "WAITFOR DELAY '00:00:09';"
        $r.Stopped | Should -BeExactly ''; $r.Error | Should -BeExactly ''
        $seen.Yes | Should -BeGreaterThan 3; $seen.No | Should -Be 0
        # a question that could not be asked at all (no connection) says nothing about the table
        $r = Invoke-SIPartitionOneGoStatement -StopNow { '' } -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; OthersWaitSeconds = 2; Answers = { throw 'Connection Timeout Expired. The timeout period elapsed while attempting to consume the pre-login handshake.' } } -Sql "WAITFOR DELAY '00:00:07';"
        $r.Stopped | Should -BeExactly ''
    }
    It '3.1.130 A REAL WAITER BEHIND THE REBUILD, <Name>: the rebuild makes way, the waiter gets the table; without the waiter the same statement runs to its end' -Skip:(-not $script:LocalSql) -ForEach @(
        @{ Name = 'one that holds up the writers only (the whole table)'; Plain = $true; Ask = "SET LOCK_TIMEOUT 90000; BEGIN TRAN; SELECT TOP (0) FindingId FROM sidata.Finding WITH (TABLOCKX, HOLDLOCK); ROLLBACK;" }
        @{ Name = 'one that holds up everybody (a schema lock)'; Plain = $false; Ask = "SET XACT_ABORT ON; SET LOCK_TIMEOUT 90000; BEGIN TRAN; ALTER TABLE sidata.Finding SET (LOCK_ESCALATION = TABLE); ROLLBACK;" }) {
        & $script:ReadyToMove
        $sum = [string](OgV $script:SumSql); $cs1 = $script:Cs; $seen = @{ Yes = 0; No = 0 }; $probe = Get-SIPartitionOthersProbeSql
        $answers = {
            $n = New-Object System.Data.SqlClient.SqlConnection($cs1); $n.Open()
            try { $c = $n.CreateCommand(); $c.CommandTimeout = 1; $c.CommandText = $probe; $null = $c.ExecuteScalar(); $seen.Yes++; $true } catch { $seen.No++; throw } finally { $n.Dispose() }
        }.GetNewClosure()
        # what an online rebuild holds while it works: the table as somebody who reads rows of it (IS), for as long as it runs
        $holds = "SET XACT_ABORT ON; BEGIN TRAN; DECLARE @n int = (SELECT COUNT(*) FROM (SELECT TOP (1) FindingId FROM sidata.Finding WITH (HOLDLOCK, ROWLOCK) ORDER BY CollectionId, FindingId) AS x); WAITFOR DELAY '{0}'; COMMIT;"
        # nobody waits: longer than the limit, left alone, and the question is answered every time. A WRITE still open when it wants to start (a
        # batch of our own clean-up) ends first; and the clean-up sees the rebuild, by the lock its session holds
        $o = New-Object System.Data.SqlClient.SqlConnection($cs1 + ';Pooling=false'); $o.Open()
        try {
            $c = $o.CreateCommand(); $c.CommandTimeout = 60; $c.CommandText = 'BEGIN TRAN; SELECT TOP (1) FindingId FROM sidata.Finding WITH (UPDLOCK, ROWLOCK) ORDER BY CollectionId DESC, FindingId DESC;'; $c.ExecuteScalar() | Should -Not -BeNullOrEmpty
            $c.CommandText = "WAITFOR DELAY '00:00:12'; ROLLBACK;"; $open = $c.ExecuteNonQueryAsync(); $sees = @{ Rebuild = 0; WriteOpen = 0 }
            $look = { if ([int](OgV (Get-SIDataHousekeepingRebuildSql)) -eq 1) { $sees.Rebuild++ }; if (-not $open.IsCompleted) { $sees.WriteOpen++ }; '' }
            $r = Invoke-SIPartitionOneGoStatement -StopNow $look -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; OthersWaitSeconds = 4; Answers = $answers } -Sql ($holds -f '00:00:09')
            $r.Error | Should -BeExactly ''; $r.Stopped | Should -BeExactly '' -Because 'nobody waits: the write ended before the statement began'
            $open.IsCompleted | Should -BeTrue; $seen.Yes | Should -BeGreaterThan 3; $seen.No | Should -BeGreaterThan 2 -Because 'it waited longer than the limit of the guard for the open write'
            $sees.WriteOpen | Should -BeGreaterThan 2; $sees.Rebuild | Should -BeGreaterThan 5 -Because 'the clean-up is told, before the statement begins and while it runs'
            [int](OgV (Get-SIDataHousekeepingRebuildSql)) | Should -Be 0 -Because 'over: the clean-up goes on'
            # an update that wants to go while it still waits for the write: it does not start at all
            $c.CommandText = 'BEGIN TRAN; SELECT TOP (1) FindingId FROM sidata.Finding WITH (UPDLOCK, ROWLOCK) ORDER BY CollectionId DESC, FindingId DESC;'; $null = $c.ExecuteScalar()
            $r = Invoke-SIPartitionOneGoStatement -StopNow { 'an update waits' } -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; OthersWaitSeconds = 4; Answers = $answers } -Sql "THROW 50001, N'it began', 1;"
            $r.Stopped | Should -BeExactly 'an update waits'; $r.Error | Should -BeExactly ''; $r.Ended | Should -BeTrue
            $c.CommandText = 'ROLLBACK;'; $null = $c.ExecuteNonQuery()
        } finally { $o.Dispose() }
        # somebody waits: asked from another session as soon as the statement holds the table
        $seen.Yes = 0; $seen.No = 0
        $w = New-Object System.Data.SqlClient.SqlConnection($cs1 + ';Pooling=false'); $w.Open()
        $wait = @{ Cmd = $w.CreateCommand(); Task = $null }; $wait.Cmd.CommandTimeout = 120; $wait.Cmd.CommandText = $Ask
        $from = [datetime]::UtcNow; $before = @{ Answered = 0 }; $beforeSql = $probe.Replace(' WITH (TABLOCK, READCOMMITTEDLOCK)', ''); $beforeSql | Should -Not -Be $probe
        $asks = {
            if ($null -eq $wait.Task -and ([datetime]::UtcNow - $from).TotalSeconds -gt 2) {
                $wait.Task = $wait.Cmd.ExecuteNonQueryAsync(); Start-Sleep -Milliseconds 500
                # the question as 3.1.129 asked it, while somebody waits
                $n = New-Object System.Data.SqlClient.SqlConnection($cs1); $n.Open()
                try { $c = $n.CreateCommand(); $c.CommandTimeout = 2; $c.CommandText = $beforeSql; $null = $c.ExecuteScalar(); if (-not $wait.Task.IsCompleted) { $before.Answered++ } } catch { } finally { $n.Dispose() }
            }; '' }.GetNewClosure()
        try {
            $r = Invoke-SIPartitionOneGoStatement -StopNow $asks -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; OthersWaitSeconds = 4; Answers = $answers } -Sql ($holds -f '00:01:20')
            $wait.Task | Should -Not -BeNullOrEmpty -Because 'somebody really waited'
            $r.Error | Should -BeExactly ''; $r.Stopped | Should -Be $script:SIPartitionInPlace.OthersWaitText; $r.Ended | Should -BeTrue
            $seen.No | Should -BeGreaterThan 1
            if ($Plain) { $before.Answered | Should -Be 1 -Because 'a plain read does not notice this waiter: that is why the whole table is asked for' }
            ([datetime]::UtcNow - $from).TotalSeconds | Should -BeLessThan 60 -Because 'long before the statement ends by itself'
            $wait.Task.Wait(30000) | Should -BeTrue -Because 'the waiter gets the table'
            $wait.Task.IsFaulted | Should -BeFalse
        } finally { $w.Dispose() }
        & $script:FreeAndUsable | Should -BeExactly ''
        [string](OgV $script:SumSql) | Should -Be $sum
    }
    It 'NO SESSION GOES BACK INTO THE POOL WITH THE LOCK: <Name>' -Skip:(-not $script:LocalSql) -ForEach @(
        @{ Name = 'the connection is cut under the statement'; Cut = $true }
        @{ Name = 'the job gives up waiting for the undo (the statement is still pending on the connection)'; Cut = $false }) {
        & $script:ReadyToMove
        $sum = [string](OgV $script:SumSql); $script:Cut = $Cut; $script:CutDone = $false
        $r = Invoke-SIPartitionOneGoStatement -OneGo @{ Open = $script:OgStore.Open; BeatSeconds = 1; DrainSeconds = 1 } -Sql $script:LongSql -StopNow {
            if ([int](OgV $script:InWaitSql) -lt 1) { return '' }
            if (-not $script:Cut) { return 'a run waits' }
            if (-not $script:CutDone) { $script:CutDone = $true; OgQ ('KILL ' + [int](OgV $script:SidSql)) }
            '' }
        if ($Cut) { $script:CutDone | Should -BeTrue; $r.Error | Should -Not -BeNullOrEmpty; $r.Stopped | Should -BeExactly '' }
        else { $r.Stopped | Should -Be 'a run waits'; $r.Ended | Should -BeFalse -Because 'the undo takes longer than the one second it was given' }
        # every session the pool hands out now, twelve at once: none holds the lock
        $cns = @(1..12 | ForEach-Object { & $script:OgStore.Open })
        try {
            foreach ($c in $cns) { $q = $c.CreateCommand(); $q.CommandText = "SELECT APPLOCK_MODE(N'public', N'SecurityInsight.PartitionBuild', N'Session')"; [string]$q.ExecuteScalar() | Should -Be 'NoLock' }
        } finally { foreach ($c in $cns) { $c.Dispose() } }
        & $script:FreeAndUsable | Should -BeExactly ''
        [string](OgV $script:SumSql) | Should -Be $sum
        # and the next build takes it at once
        $h = Enter-SIIndexBuildAppLock -Open $script:OgStore.Open -Resource $script:SIPartitionBuildAppLock; $h | Should -Not -BeNullOrEmpty
        Exit-SIIndexBuildAppLock -Connection $h -Resource $script:SIPartitionBuildAppLock; [int](OgV $script:LiveSql) | Should -Be 0
    }
}

Describe '3.1.121: what a window that failed or waits says' {
    It 'a full log and a full database: one plain sentence, when it is tried again, what the administrator can do -- <Name>' -ForEach @(
        @{ Name = '9002'; Kind = 'log'; Text = 'The transaction log for database ''sqldb-x'' is full due to ''ACTIVE_TRANSACTION'' and the holdup lsn is (1:2:3).' }
        @{ Name = '40552'; Kind = 'log'; Text = 'The session has been terminated because of excessive transaction log space usage. Try modifying fewer rows in a single transaction.' }
        @{ Name = '1105'; Kind = 'space'; Text = 'Could not allocate space for object ''sidata.Finding''.''PK_Finding'' in database ''sqldb-x'' because the ''PRIMARY'' filegroup is full.' }
        @{ Name = '40544'; Kind = 'space'; Text = 'The database ''sqldb-x'' has reached its size quota. Partition or delete data, drop indexes, or consult the documentation for possible resolutions.' }
        @{ Name = 'something else'; Kind = ''; Text = 'A severe error occurred on the current command.' }) {
        Get-SIPartitionFullKind -ErrorText $Text | Should -BeExactly $Kind
        $t = Get-SIPartitionInPlaceAfterText -Minutes 60 -Full $Kind -NowUtc ([datetime]::SpecifyKind([datetime]'2026-12-24T23:30:00', 'Utc'))
        $t | Should -Match '^SecurityInsight tries again by itself in the first idle window after 2026-12-25 00:30 UTC'
        if ($Kind) { $t | Should -Match ('The administrator can ' + $(if ($Kind -eq 'log') { 'give the database''s log more room' } else { 'raise the database''s maximum size' })) } else { $t | Should -Not -Match 'administrator' }
        $t | Should -Not -Match 'sqldb-x|service tier|vCore|DTU'
    }
    It 'the log''s room: enough, too little, no limit, not readable' {
        $r = Test-SIPartitionInPlaceLogRoom -Space @{ LogMaxBytes = 2000MB; LogUsedBytes = 500MB } -NeedMb 1000; $r.Known | Should -BeTrue; $r.Fits | Should -BeTrue; $r.NeedMb | Should -Be 1250; $r.FreeMb | Should -Be 1500
        $r = Test-SIPartitionInPlaceLogRoom -Space @{ LogMaxBytes = 2000MB; LogUsedBytes = 800MB } -NeedMb 1000; $r.Known | Should -BeTrue; $r.Fits | Should -BeFalse
        (Test-SIPartitionInPlaceLogRoom -Space @{ LogMaxBytes = $null; LogUsedBytes = 5MB } -NeedMb 1e6).Fits | Should -BeTrue
        foreach ($s in $null, @{ LogMaxBytes = 5MB; LogUsedBytes = $null }) { $r = Test-SIPartitionInPlaceLogRoom -Space $s -NeedMb 1000; $r.Known | Should -BeFalse; $r.Fits | Should -BeTrue }
    }
    It 'no window long enough: the hours it waits for, and that older collections are removed as before' {
        Get-SIPartitionInPlaceWaitText -NeedMinutes 724 | Should -BeExactly 'waits for about 13 free hour(s) in a row; older collections are removed as before until then'
        Get-SIPartitionInPlaceWaitText -NeedMinutes 10 | Should -Match '^waits for about 1 free hour'
    }
    It 'whether a run waits, not read: one failed read is asked again, an answer ends the count, and only a minute of failed reads is an answer of its own' {
        $script:QBad = $true
        $c = [pscustomobject]@{ Store = [pscustomobject]@{ Invoke = { param($s, $p, $m) if ($script:QBad) { throw 'not read' }; if ($m -eq 'scalar') { 0 } else { [pscustomobject]@{ Readable = 1; Running = 1; Schedules = 0 } } } }; Seams = @{}; Log = { }; AskEvery = 1; UnreadSince = $null }
        Get-SIIndexBuildRunWaits -Context $c | Should -BeExactly ''
        $c.UnreadSince | Should -Not -BeNullOrEmpty
        $c.UnreadSince = [datetime]::UtcNow.AddSeconds(-50); Get-SIIndexBuildRunWaits -Context $c | Should -BeExactly ''
        $c.UnreadSince = [datetime]::UtcNow.AddSeconds(-61); Get-SIIndexBuildRunWaits -Context $c | Should -BeExactly 'whether a run waits could not be read'
        $script:QBad = $false; Get-SIIndexBuildRunWaits -Context $c | Should -BeExactly '' -Because 'an install with the queue: its running collection is the run the lock is for'
        $c.UnreadSince | Should -BeNullOrEmpty
    }
}

Describe '3.1.130: a rebuild that cannot pause starts where it fits between two starts of the updater' {
    BeforeAll {
        # the table as a fake store: the key cannot pause (a filtered index beside it) and is the one index still to move.
        # GapSince = what the record of the wait answers (minutes; $null = not known)
        $script:GapStore = {
            param([string]$sql, $p, [string]$mode)
            if ($p -and $p['Gap']) { $script:GapAsked.Add([string]$p['Wait']); return $script:GapSince }
            if ($sql -match 'FROM cfg\.FlowRun') { return , @(@{ Readable = 1; Running = 0; LastEndUtc = $null; NowUtc = [datetime]::UtcNow; Schedules = 0 }) }
            if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = 0; TableRows = 0; MaxBytes = $null; UsedBytes = 0 }) }
            if ($sql -match "UNION ALL SELECT N'mark'") {
                return , @(@{ K = 'index'; I = 'PK_Finding'; Id = 1; OnScheme = $script:GapMoved; Mb = 30.0 }, @{ K = 'index'; I = 'IX_Part'; Id = 2; OnScheme = 1; Mb = 1.0 }, @{ K = 'mark'; Mk = '' }, @{ K = 'edition'; Id = 5 })
            }
        }
        $mk = { param($n, $type, $filter) [pscustomobject]@{ Name = $n; Type = $type; Unique = ($type -eq 1); Pk = ($type -eq 1); Filter = $filter
                 KeyCols = [System.Collections.Generic.List[object]]@([pscustomobject]@{ Col = 'CollectionId'; Desc = $false }); Includes = [System.Collections.Generic.List[string]]::new() } }
        $script:GapIx = @((& $mk 'PK_Finding' 1 ''), (& $mk 'IX_Part' 2 '([CollectionId]>(0))'))
        # a timer with one start a day, -In minutes from now
        $script:GapTimer = { param([int]$In) $t = [datetime]::UtcNow.AddMinutes($In); '{0} {1} * * *' -f $t.Minute, $t.Hour }
        $script:GapRun = {
            param([string]$Cron, $Since)
            $script:GapCron = $Cron; $script:GapSince = $Since; $script:GapMoved = 0; $script:GapSent = 0; $script:GapAsked = New-Object System.Collections.Generic.List[string]
            Invoke-SIPartitionMoveInPlace -Invoke $script:GapStore -Names ([pscustomobject]@{ Table = 'Finding'; Live = 'sidata.Finding' }) -Indexes $script:GapIx -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60)) -OneGo @{ Open = { }; UpdaterCron = { $script:GapCron } }
        }
    }
    It 'the decision (pure): <Name>' -ForEach @(
        @{ Name = '08:40, fits until 17:30'; At = '08:40'; Cron = '30 7,8,17,18 * * *'; Need = 530; Start = $true; Next = '2026-12-28 18:30' }
        @{ Name = '08:40, one minute too long: after the last start of the evening'; At = '08:40'; Cron = '30 7,8,17,18 * * *'; Need = 531; Start = $false; Next = '2026-12-28 18:30' }
        @{ Name = '17:35, 55 min left and 40 needed'; At = '17:35'; Cron = '30 7,8,17,18 * * *'; Need = 40; Start = $true; Next = '2026-12-28 18:30' }
        @{ Name = '17:35, 55 min left and 60 needed'; At = '17:35'; Cron = '30 7,8,17,18 * * *'; Need = 60; Start = $false; Next = '2026-12-28 18:30' }
        @{ Name = '18:40, the long night'; At = '18:40'; Cron = '30 7,8,17,18 * * *'; Need = 700; Start = $true; Next = '2026-12-29 18:30' }
        @{ Name = 'longer than every time between two starts'; At = '17:35'; Cron = '30 7,8,17,18 * * *'; Need = 781; Start = $true; Next = '' }
        @{ Name = 'a start every 15 minutes, 40 needed'; At = '08:40'; Cron = '*/15 * * * *'; Need = 40; Start = $true; Next = '' }
        @{ Name = 'a start every minute'; At = '08:40'; Cron = '* * * * *'; Need = 10; Start = $true; Next = '' }
        @{ Name = 'no timer'; At = '17:35'; Cron = ''; Need = 60; Start = $true; Next = '' }
        @{ Name = 'a timer that cannot be read'; At = '17:35'; Cron = 'not a cron'; Need = 60; Start = $true; Next = '' }
        @{ Name = 'no estimate'; At = '17:35'; Cron = '30 7,8,17,18 * * *'; Need = 0; Start = $true; Next = '' }) {
        $now = [datetime]::SpecifyKind([datetime]('2026-12-28T' + $At + ':00'), 'Utc')
        $g = Get-SIPartitionInPlaceGapDecision -Cron $Cron -NeedMinutes $Need -NowUtc $now
        $g.Start | Should -Be $Start
        $(if ($g.NextUtc) { $g.NextUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) } else { '' }) | Should -BeExactly $Next
        if ($g.NextUtc) { $g.Minutes | Should -Be ([int]($g.NextUtc - $now).TotalMinutes) } else { $g.Minutes | Should -Be 0 }
    }
    It 'the updater starts in 5 min: the rebuild waits until then and says so in one sentence; nothing is sent' {
        Mock Invoke-SIPartitionOneGoStatement { $script:GapSent++; $script:GapMoved = 1; [pscustomobject]@{ Error = ''; Stopped = ''; Ended = $true; UndoSeconds = 0.0; Elsewhere = $false } }
        $r = & $script:GapRun (& $script:GapTimer 5) 0
        $r.Event | Should -Be 'gate' -Because $r.Detail; $r.Outcome | Should -Be 'waiting'; $script:GapSent | Should -Be 0
        $r.NextMinutes | Should -BeGreaterThan 0; $r.NextMinutes | Should -BeLessThan 7
        $r.Detail | Should -Match '^the rebuild needs about 10 min in one go and waits until \d{4}-\d\d-\d\d \d\d:\d\d UTC, so that the next check for updates does not interrupt it$'
    }
    It 'NEVER KEPT AWAY WITHOUT AN END: <Name> = it starts as before' -ForEach @(
        @{ Name = 'it has waited a day'; In = 5; Since = 1440 }
        @{ Name = 'since when it waits is not known'; In = 5; Since = $null }
        @{ Name = 'it fits before the next start'; In = 180; Since = 0 }
        @{ Name = 'the timer is not known'; In = -1; Since = 0 }) {
        Mock Invoke-SIPartitionOneGoStatement { $script:GapSent++; $script:GapMoved = 1; [pscustomobject]@{ Error = ''; Stopped = ''; Ended = $true; UndoSeconds = 0.0; Elsewhere = $false } }
        $r = & $script:GapRun $(if ($In -lt 0) { '' } else { & $script:GapTimer $In }) $Since
        $r.Event | Should -Be 'moved' -Because $r.Detail; $script:GapSent | Should -Be 1
        $script:GapAsked[$script:GapAsked.Count - 1] | Should -BeExactly '0' -Because 'the next wait counts from its own start'
    }
    It 'since when it waits, on a real SQL Server: kept from the first time, taken away at the start' -Skip:(-not $script:LocalSql) {
        $q = { param($w) & $script:OgStore.Invoke (Get-SIPartitionInPlaceGapSql) @{ Gap = '(gap-test)'; Wait = $w } 'scalar' }
        [int](& $q '1') | Should -Be 0
        OgQ "UPDATE sidata.PartitionMove SET CheckedAt = DATEADD(minute, -90, CheckedAt) WHERE TableName = N'(gap-test)'"
        [int](& $q '1') | Should -BeGreaterThan 89
        (& $q '0') -is [DBNull] | Should -BeTrue
        [int](& $q '1') | Should -Be 0
        OgQ "DELETE FROM sidata.PartitionMove WHERE TableName = N'(gap-test)'"
    }
    It 'after the third stop: until the next time long enough, at least an hour, at most a day; a day when none is known; the first two stops as before' {
        foreach ($c in @(55, 60), @(400, 400), @(5000, 1440), @(0, 1440)) { (Get-SIPartitionInPlaceNextState -Event 'cancelled' -Fails 2 -HoldMinutes $c[0]).NextMinutes | Should -Be $c[1] -Because "$($c[0]) min" }
        (Get-SIPartitionInPlaceNextState -Event 'cancelled' -Fails 1 -HoldMinutes 400).NextMinutes | Should -Be 0
        (Get-SIPartitionInPlaceNextState -Event 'error' -Fails 2 -HoldMinutes 400).NextMinutes | Should -Be 1440 -Because 'a failure is no stop for somebody'
    }
    It 'it is wired in: the job reads the timer from the updater job it looks at anyway and hands it to the move; the wait after three stops asks the same function' {
        $entry = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\index-build\Invoke-SIIndexBuildJob.ps1'))
        $entry | Should -Match 'SI-CronNext\.ps1'
        $entry | Should -Match ([regex]::Escape('$siUpdaterTimer.Cron = [string](Get-SIIndexBuildJobProp $j @(''properties'', ''configuration'', ''scheduleTriggerConfig'', ''cronExpression''))'))
        $entry | Should -Match ([regex]::Escape('UpdaterCron  = { [string]$siUpdaterTimer.Cron }'))
        (Get-Command Invoke-SIIndexBuildPartitionRun).Definition | Should -Match ([regex]::Escape('$siPtCron = [string](& $siPtCtx.Seams[''UpdaterCron''])'))
        $t = (Get-Command Invoke-SIProPartitionMoveTableInPlace).Definition
        $t | Should -Match 'Get-SIPartitionInPlaceGapDecision'; $t | Should -Match '-HoldMinutes \$hold'
        (Get-Command Complete-SIPartitionInPlaceWindow).Definition | Should -Match '-HoldMinutes \$HoldMinutes'
        [int]$script:SIPartitionInPlace.GapWaitMinutes | Should -Be 1440
    }
}

Describe '3.1.131: how long a rebuild that cannot pause takes depends on the size of the database' {
    BeforeAll {
        # the table as a fake store: -Size = the database's service objective, -RateKb = the kept pace, -Mb = the key's size
        $script:SzStore = {
            param([string]$sql, $p, [string]$mode)
            if ($sql -match 'ServiceObjective') { return $script:SzSize }
            if ($p -and $p['Gap']) { return [int]$script:SzGap }
            if ($p -and $p['Row'] -eq '(inplace-rate)' -and $mode -eq 'scalar') { $script:SzRateSql = $sql; return $script:SzRate }
            if ($p -and $p['Row'] -eq '(inplace-rate)') { $script:SzSaved.Add($p); return }
            if ($sql -match 'FROM cfg\.FlowRun') { return , @(@{ Readable = 1; Running = 0; LastEndUtc = $null; NowUtc = [datetime]::UtcNow; Schedules = 0 }) }
            if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = 0; TableRows = 0; MaxBytes = $null; UsedBytes = 0 }) }
            if ($sql -match "UNION ALL SELECT N'mark'") {
                return , @(@{ K = 'index'; I = 'PK_Finding'; Id = 1; OnScheme = $script:SzMoved; Mb = $script:SzMb }, @{ K = 'index'; I = 'IX_Part'; Id = 2; OnScheme = 1; Mb = 1.0 }, @{ K = 'mark'; Mk = '' }, @{ K = 'edition'; Id = 5 })
            }
        }
        $mk = { param($n, $type, $filter) [pscustomobject]@{ Name = $n; Type = $type; Unique = ($type -eq 1); Pk = ($type -eq 1); Filter = $filter
                 KeyCols = [System.Collections.Generic.List[object]]@([pscustomobject]@{ Col = 'CollectionId'; Desc = $false }); Includes = [System.Collections.Generic.List[string]]::new() } }
        $script:SzIx = @((& $mk 'PK_Finding' 1 ''), (& $mk 'IX_Part' 2 '([CollectionId]>(0))'))
        $script:SzRun = {
            param([string]$Size, $RateKb, [double]$Mb, [string]$Cron, [int]$WindowMinutes)
            $script:SzSize = $Size; $script:SzRate = $RateKb; $script:SzMb = $Mb; $script:SzMoved = 0; $script:SzSent = 0; $script:SzCron = $Cron; $script:SzSaved = New-Object System.Collections.Generic.List[object]
            Invoke-SIPartitionMoveInPlace -Invoke $script:SzStore -Names ([pscustomobject]@{ Table = 'Finding'; Live = 'sidata.Finding' }) -Indexes $script:SzIx -DeadlineUtc ([datetime]::UtcNow.AddMinutes($WindowMinutes)) -OneGo @{ Open = { }; UpdaterCron = { $script:SzCron } }
        }
    }
    It 'the first guess (pure): <Size> = <Rate> MB a minute, measured = <Measured>' -ForEach @(
        @{ Size = 'S2'; Rate = 32; Measured = $true }
        @{ Size = 'P2'; Rate = 363; Measured = $true }
        @{ Size = 'S0'; Rate = 6; Measured = $false }
        @{ Size = 'S3'; Rate = 64; Measured = $false }
        @{ Size = 'S6'; Rate = 256; Measured = $false }
        @{ Size = 'S12'; Rate = 363; Measured = $false }
        @{ Size = 'P1'; Rate = 181; Measured = $false }
        @{ Size = 'P11'; Rate = 363; Measured = $false }
        @{ Size = 'GP_Gen5_4'; Rate = 128; Measured = $false }
        @{ Size = 'GP_S_Gen5_4'; Rate = 64; Measured = $false }
        @{ Size = 'ElasticPool'; Rate = 32; Measured = $false }
        @{ Size = ''; Rate = 32; Measured = $false }) {
        $f = Get-SIPartitionInPlaceFirstRate -Size $Size
        [int][Math]::Floor($f.Rate) | Should -Be $Rate; $f.Measured | Should -Be $Measured
    }
    It 'the minutes: 33,000 MB on S2 take most of a day, on P2 about two hours; a size that was not measured gets twice the time; a measured pace wins over the size' {
        Get-SIPartitionInPlaceOneGoMinutes -Mb 33000 -Size 'S2' | Should -Be 1290
        Get-SIPartitionInPlaceOneGoMinutes -Mb 33000 -Size 'P2' | Should -Be 114
        Get-SIPartitionInPlaceOneGoMinutes -Mb 32000 -Size 'S3' | Should -Be 1000
        Get-SIPartitionInPlaceOneGoMinutes -Mb 33000 -Size 'S2' -MbPerMinute 330 | Should -Be 125
    }
    It 'the size of the table counts its long texts too: the pages of every kind are added up' {
        (Get-SIPartitionInPlaceStateSql) | Should -Match ([regex]::Escape('SUM(a.used_pages)')); (Get-SIPartitionInPlaceStateSql) | Should -Not -Match 'type_desc|in_row'
    }
    It 'the longest time between two starts of the updater: <Name>' -ForEach @(
        @{ Name = 'four a day'; Cron = '30 7,8,17,18 * * *'; Want = 780 }
        @{ Name = 'one a day'; Cron = '0 3 * * *'; Want = 1440 }
        @{ Name = 'every 15 minutes'; Cron = '*/15 * * * *'; Want = 15 }
        @{ Name = 'every 15 minutes on working days: the long weekend, more than 200 starts away'; Cron = '*/15 6-18 * * 1-5'; Want = 3555 }
        @{ Name = 'no timer'; Cron = ''; Want = $null }
        @{ Name = 'a timer that cannot be read'; Cron = 'not a cron'; Want = $null }) {
        Get-SIPartitionInPlaceLongestGap -Cron $Cron -NowUtc ([datetime]::SpecifyKind([datetime]'2026-12-28T08:40:00', 'Utc')) | Should -Be $Want
    }
    It 'NO WINDOW WILL EVER BE LONG ENOUGH: said in one plain sentence, nothing is sent, and it looks again in a day -- <Name>' -ForEach @(
        @{ Name = 'a size that was measured'; Size = 'S2'; RateKb = $null; Hint = ' \(the pace measured on a database of this size\)' }
        @{ Name = 'a pace that was measured here'; Size = 'S3'; RateKb = 32768; Hint = '' }) {
        Mock Invoke-SIPartitionOneGoStatement { $script:SzSent++ }
        $r = & $script:SzRun $Size $RateKb 33000 '30 7,8,17,18 * * *' 2000
        $script:SzSent | Should -Be 0; $r.Event | Should -Be 'gate' -Because $r.Detail; $r.Outcome | Should -Be 'waiting'; $r.NextMinutes | Should -Be 1440
        $r.Detail | Should -Match ('^the rebuild of PK_Finding \(33,000 MB\) needs about 1\d{3} min in one go' + $Hint + ', and the longest time between two checks for updates is 780 min: no window will ever be long enough for it on this database \(' + $Size + '\)\. Older collections are removed as before$')
    }
    It 'only the quarter more does not fit: a size that was measured is tried once at its exact time; a pace measured here keeps it away' {
        Mock Invoke-SIPartitionOneGoStatement { $script:SzSent++; $script:SzMoved = 1; [pscustomobject]@{ Error = ''; Stopped = ''; Ended = $true; UndoSeconds = 0.0; Elsewhere = $false } }
        Get-SIPartitionInPlaceOneGoMinutes -Mb 1800 -Size 'S2' | Should -Be 71; Get-SIPartitionInPlaceOneGoMinutes -Mb 1800 -Size 'S2' -NoMargin | Should -Be 57
        # one start an hour; it waited its day for a time without one already, so it starts now whatever the minute is
        $script:SzGap = 100000
        try {
            $r = & $script:SzRun 'S2' $null 1800 '0 * * * *' 2000
            $script:SzSent | Should -Be 1 -Because $r.Detail; ($r.Progress -join "`n") + $r.Detail | Should -Not -Match 'no window will ever'
            # the same pace, measured at this installation: kept away, and it looks again in a day
            $k = & $script:SzRun 'S2' 32768 1800 '0 * * * *' 2000
            $script:SzSent | Should -Be 0; $k.Event | Should -Be 'gate'; $k.NextMinutes | Should -Be 1440; $k.Detail | Should -Match 'no window will ever be long enough'
        } finally { $script:SzGap = 0 }
        # a pace measured here is not read any more after seven days
        (Get-SIPartitionInPlaceRateReadSql -Size 'S2') | Should -Match ([regex]::Escape('UpdatedAt > DATEADD(day, -7, SYSUTCDATETIME())'))
    }
    It 'a guess for a size nobody measured keeps nothing away: it is said, and it starts as before' {
        Mock Invoke-SIPartitionOneGoStatement { $script:SzSent++; $script:SzMoved = 1; [pscustomobject]@{ Error = ''; Stopped = ''; Ended = $true; UndoSeconds = 0.0; Elsewhere = $false } }
        $r = & $script:SzRun 'S3' $null 33000 '30 7,8,17,18 * * *' 2000
        $script:SzSent | Should -Be 1 -Because $r.Detail; ($r.Progress -join "`n") | Should -Match 'no window will ever be long enough'
        # counter-proof: the same table on P2 fits, and nothing of the kind is said
        $p = & $script:SzRun 'P2' $null 33000 '30 7,8,17,18 * * *' 2000
        ($p.Progress -join "`n") + $p.Detail | Should -Not -Match 'no window will ever'
    }
    It 'what a build says about the pace: <Name>' -ForEach @(
        @{ Name = 'finished'; Min = 100; Done = $true; Timed = $false; Cut = $false; Want = 32 * 1024 }
        @{ Name = 'stopped by its time limit'; Min = 100; Done = $false; Timed = $true; Cut = $false; Want = 16 * 1024 }
        @{ Name = 'stopped for a run after longer than it should have needed'; Min = 200; Done = $false; Timed = $false; Cut = $true; Want = 8 * 1024 }
        @{ Name = 'stopped for a run before that: nothing'; Min = 60; Done = $false; Timed = $false; Cut = $true; Want = 0 }
        @{ Name = 'stopped within five minutes: nothing'; Min = 4; Done = $false; Timed = $true; Cut = $false; Want = 0 }
        @{ Name = 'failed for another reason: nothing'; Min = 100; Done = $false; Timed = $false; Cut = $false; Want = 0 }) {
        [int](Get-SIPartitionInPlaceBuildPace -Mb 3200 -Minutes $Min -Done $Done -TimedOut $Timed -Cut $Cut -AssumedRate 32) | Should -Be $Want
    }
    It 'a pace counts only for the size it was measured on; one that names no size counts as before (on a real SQL Server)' -Tag 'database' -Skip:(-not $script:LocalSql) {
        $read = { param($s) [string](OgV (Get-SIPartitionInPlaceRateReadSql -Size $s).Replace('@Row', "N'(sz-rate)'")) }
        $save = { param($n) $null = & $script:OgStore.Invoke (Get-SIPartitionInPlaceRateSaveSql) @{ Row = '(sz-rate)'; Kb = '1000'; N = $n } 'nonquery' }
        try {
            & $save (Get-SIPartitionInPlaceRateNote -Size 'S2' -Index 'PK_Finding' -Mb 33000 -Minutes 1020 -Stopped $false)
            (& $read 'S2') | Should -Be '1000'; (& $read 'P2') | Should -BeExactly ''; (& $read 'S20') | Should -BeExactly ''; (& $read '') | Should -BeExactly ''
            & $save 'PK_Finding: 33,000 MB in 1,020.0 min'
            (& $read 'S2') | Should -Be '1000'
        } finally { OgQ "DELETE FROM sidata.PartitionMove WHERE TableName = N'(sz-rate)'" }
        [string](OgV (Get-SIPartitionInPlaceSizeSql)) | Should -BeExactly '' -Because 'a SQL Server of one''s own has no such size'
    }
}

Describe '3.1.121: the limits and the one name of the lock' {
    It '3.1.129 the guard is wired in: the job asks the table with a time limit of its own, far shorter than what stops the rebuild; the question finds nothing and needs no right to see others' {
        $def = (Get-Command Invoke-SIIndexBuildPartitionRun).Definition
        $def | Should -Match ([regex]::Escape('Answers = { $null = & $siPtCtx.Store.Invoke (Get-SIPartitionOthersProbeSql) @{} ''scalar'' ([int]$script:SIPartitionInPlace.ProbeSeconds); $true }'))
        [int]$script:SIPartitionInPlace.OthersWaitSeconds | Should -Be 60
        [int]$script:SIPartitionInPlace.ProbeSeconds | Should -BeGreaterThan 0; [int]$script:SIPartitionInPlace.ProbeSeconds | Should -BeLessThan 15
        $p = Get-SIPartitionOthersProbeSql
        $p | Should -Match 'FROM sidata\.Finding WITH \(TABLOCK, READCOMMITTEDLOCK\) WHERE CollectionId = -1'; $p | Should -Match 'OPTION \(RECOMPILE\)'; $p | Should -Not -Match 'sys\.dm_'
    }
    It 'every wait ends before the install''s lock would look left behind; the update''s own short step can never start such a rebuild' {
        $stale = 60 * [int](Get-SIUpdaterRunGateRule).LockStaleMinutes
        [int]$script:SIPartitionInPlace.UndoSeconds | Should -BeGreaterThan 0; [int]$script:SIPartitionInPlace.UndoSeconds | Should -BeLessThan $stale
        [int](Get-SIUpdaterRunGateRule).BuildEndSeconds | Should -BeGreaterThan 0; [int](Get-SIUpdaterRunGateRule).BuildEndSeconds | Should -BeLessThan $stale
        . (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
        foreach ($m in $script:SIUpdaterPartitionMinutes.Values) { [int]$m | Should -BeLessThan ([int]$script:SIPartitionInPlace.MinOneGoMinutes) }
    }
    It 'the job, the run gate and the pipeline runner ask for the same lock' {
        $script:SIPartitionBuildAppLock | Should -Be 'SecurityInsight.PartitionBuild'
        foreach ($t in (Get-SIPipelineSqlText 'Acquire'), (Get-Command Wait-SIUpdaterPartitionBuildEnd).Definition) { $t | Should -Match "APPLOCK_TEST\(N'public', N'SecurityInsight\.PartitionBuild', N'Exclusive', N'Session'\)" }
    }
}
