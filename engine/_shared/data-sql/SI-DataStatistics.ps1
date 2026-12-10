#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE DATABASE'S STATISTICS KEPT FRESH BY THE PIPELINE (2026-11-05; owner: "Fix code + refresh now";
    priority: data quality and stability first, speed second).

    WHY. Every pipeline run rewrites the product's tables, and nothing refreshed their statistics: the database updated a
    stale one SYNCHRONOUSLY on the first page read after a run (20+ s of reading for one statistic at the storage limit),
    a page that hit its time limit cancelled that update with it, and the planner planned on statistics weeks old -- the
    pages took one to two minutes.

    WHAT. The pipeline runner (engine\flow\Invoke-SIJobFlowRun.ps1) calls Invoke-SIDataStatisticsRefresh
      * ONCE when a run has ENDED, ONLY AFTER its publish (Invardia, framework owner, 2026-11-05: a refresh before the
        publish took 640 s live at an S2 database and held the pages back -- they move to a run only at the publish). By
        then every step that writes has finished and the published copies (sidata.<Table>Pub) were just refreshed from
        their sources, so the one refresh covers both; it steps aside when an update waits for the run (#1129);
      * -AsyncOnly on every wake-up: the database setting that a page never waits for a statistic -- set where the
        procedure runs as an identity that may change the database (made by setup's admin); already on = one read; where
        it may not (made by the updater) it is left as it is and said nowhere.
    The database's own procedure sidata.StatisticsRefresh (sql\si-data-schema.sql) does the work, ONE TABLE PER CALL, so the
    runner's lock is beaten between tables (-Beat) and the log says the time. A statistic is refreshed only when its changes
    passed the database's own threshold for a stale statistic; with the database's default sampling, never a full scan.
    It changes no row.

    NEVER FAILS THE RUN. Every failure -- the procedure not there yet (a database one schema version behind), a refused
    caller, a statistic that cannot be updated, a lost connection -- is one plain WARNING line and the run goes on: a stale
    statistic makes a page slower, never wrong. PS 5.1 safe; pure except -Invoke (the data database seam: sql, params, mode).
#>

Set-StrictMode -Off

function Get-SIDataStatisticsRefreshSql {
    <# One call of sidata.StatisticsRefresh -- parameters After ('' = the first table), AsyncOnly ('1' / '0'). One row: Ready
       (the procedure is there), TableName (NULL = no table left), Refreshed, Failed, Error, Async. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.StatisticsRefresh') IS NULL BEGIN SELECT CONVERT(bit, 0) AS Ready; RETURN; END
DECLARE @af nvarchar(300) = NULLIF(@After, N''), @ao bit = ISNULL(TRY_CONVERT(bit, @AsyncOnly), 0),
        @t nvarchar(300), @r int, @f int, @e nvarchar(2000), @a bit, @d int = 0;
-- (2026-12-04) @Deferred: the turn-offs a reader's lock held back (a procedure from before it has none)
IF EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'sidata.StatisticsRefresh') AND name = N'@Deferred')
    EXEC sidata.StatisticsRefresh @After = @af, @AsyncOnly = @ao, @Table = @t OUTPUT, @Refreshed = @r OUTPUT, @Failed = @f OUTPUT, @Error = @e OUTPUT, @Async = @a OUTPUT, @Deferred = @d OUTPUT;
ELSE
    EXEC sidata.StatisticsRefresh @After = @af, @AsyncOnly = @ao, @Table = @t OUTPUT, @Refreshed = @r OUTPUT, @Failed = @f OUTPUT, @Error = @e OUTPUT, @Async = @a OUTPUT;
SELECT CONVERT(bit, 1) AS Ready, @t AS TableName, @r AS Refreshed, @f AS Failed, @e AS Error, @a AS Async, ISNULL(@d, 0) AS Deferred;
'@
}

function Invoke-SIDataStatisticsCall {
    <#
        (review of 3.1.88, B1) ONE call of the refresh procedure (-Sql, -Params), its answer rows returned. One call refreshes
        EVERY stale statistic of one table -- 50-60 s each at an S2 database, minutes for a wide table -- and the lock that says
        the caller is alive (the run's install lock, the wake-up's 'housekeeping' row) is judged dead 15 minutes after its last
        beat. With -Beat and a seam that carries its connection (SIConnectionInfo, New-SIDataSqlInvoke), the call runs on its
        own connection in a background runspace and -Beat is called every -BeatSeconds WHILE it runs. Without either: the call
        of before (& $Invoke). Throws what the call throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [hashtable]$Params = @{}, [scriptblock]$Beat, [double]$BeatSeconds = 30)
    $ci = if ($Invoke.PSObject.Properties['SIConnectionInfo']) { $Invoke.SIConnectionInfo } else { $null }
    if (-not $Beat -or -not $ci -or -not "$($ci.ConnectionString)".Trim()) {
        return @(& $Invoke $Sql $Params 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    }
    $work = {
        param([string]$Cs, [string]$Token, [string]$Text, [hashtable]$P)
        $cn = New-Object System.Data.SqlClient.SqlConnection($Cs)
        if ($Token) { $cn.AccessToken = $Token }
        try {
            $cn.Open()
            $c = $cn.CreateCommand(); $c.CommandText = $Text; $c.CommandTimeout = 0
            foreach ($k in @($P.Keys)) { $v = $P[$k]; if ($null -eq $v) { $v = [System.DBNull]::Value }; [void]$c.Parameters.AddWithValue('@' + $k, $v) }
            $rd = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            try { do { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add($h) } } while ($rd.NextResult()) }
            finally { $rd.Close() }
            $rows.ToArray()
        } finally { $cn.Dispose() }
    }
    $ps = [powershell]::Create()
    try {
        $null = $ps.AddScript($work.ToString()).AddArgument([string]$ci.ConnectionString).AddArgument([string]$ci.AccessToken).AddArgument($Sql).AddArgument([hashtable]$Params)
        $h = $ps.BeginInvoke()
        $since = [Diagnostics.Stopwatch]::StartNew()
        while (-not $h.AsyncWaitHandle.WaitOne(500)) {
            if ($since.Elapsed.TotalSeconds -ge $BeatSeconds) { try { $null = & $Beat } catch { }; $since.Restart() }
        }
        $out = @($ps.EndInvoke($h))
        if ($ps.HadErrors -and $ps.Streams.Error.Count -gt 0) { throw $ps.Streams.Error[0].Exception }
        @($out | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    } finally { $ps.Dispose() }
}

# =====================================================================================================================
#  #1372 THE TABLES THE DATA SYNC REWROTE, REFRESHED AT ITS END (owner 2026-11-25: "Refresh stats in the run"). Measured at
#  internal (3.1.47, Azure SQL S2, 12:13-12:20Z): right after the data sync rewrote its big tables, the first page reads
#  found their statistics stale and the database refreshed them itself (AUTO_UPDATE_STATISTICS_ASYNC: SummaryGroup 59 s,
#  SummaryGroupCounted 52 s, Finding 51 s, IssueContext 40 s, CiFindingSummary 28 s, ...) -- disk reads at 88-100 %, and the
#  first click on a Remediations page took ~20 s. The refresh after the run (above) comes only after the publish, a later
#  wake-up. So the data sync refreshes, as its LAST step before the views' mark moves the pages to the new rows:
#    * exactly the tables it rewrote -- read from the database's own change counter: every sidata table with a statistic past
#      the database's own threshold (the same rule as sidata.StatisticsRefreshTable), ONE catalog read, largest change first;
#    * each with the database's default sampling (sized by the database for the table: never a full scan) through the same
#      gated procedure, ONE table per call (@Only, procedure v2);
#    * inside a time budget MEASURED from this run: a tenth of the data sync's own time so far, at least a minute (an S2
#      install with a short sync and a 500k-device install with a long one get the same share) -- no new table after it; what
#      is left is refreshed by the refresh after the run, as before. Nothing is ever skipped for good.
#  One timing line. NEVER fails the data sync (a step fails alone): every problem is one WARN line.
# =====================================================================================================================

function Get-SIDataStatisticsRewrittenSql {
    <# ONE read of the catalog (no table data): the sidata tables with a statistic past the database's own stale threshold --
       TableName (quoted), Stats (how many), Changes (the largest change counter), Rows. Largest change first. A statistic of a
       hypothetical index is left out; one never computed counts once its table holds more than 500 rows. #>
@'
SET NOCOUNT ON;
SET LOCK_TIMEOUT 5000;
SELECT QUOTENAME(SCHEMA_NAME(t.schema_id)) + N'.' + QUOTENAME(t.name) AS TableName, COUNT(*) AS Stats,
       MAX(ISNULL(sp.modification_counter, 0)) AS Changes, MAX(ISNULL(sp.rows, tr.N)) AS [Rows]
FROM sys.stats AS s
JOIN sys.tables AS t ON t.object_id = s.object_id AND t.is_ms_shipped = 0 AND t.schema_id = SCHEMA_ID(N'sidata')
LEFT JOIN sys.indexes AS i ON i.object_id = s.object_id AND i.index_id = s.stats_id AND s.auto_created = 0 AND s.user_created = 0
OUTER APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) AS sp
OUTER APPLY (SELECT SUM(p.rows) AS N FROM sys.partitions AS p WHERE p.object_id = s.object_id AND p.index_id IN (0, 1)) AS tr
WHERE ISNULL(i.is_hypothetical, 0) = 0
  -- 3.1.86 (the same rule as the procedure, columnstore-skip): the statistic of a columnstore index (type 5 / 6) cannot be
  -- updated -- it never makes its table count as rewritten (it failed every pass: NCCI_Finding_Load)
  AND ISNULL(i.type, 0) NOT IN (5, 6)
  -- the same rule as the procedure (2026-12-03): an auto-created statistic on a column wider than 900 bytes or of max length
  -- is never refreshed, so it never makes its table count as rewritten
  AND (s.auto_created = 0 OR NOT EXISTS (SELECT 1 FROM sys.stats_columns AS sc
                                         JOIN sys.columns AS c ON c.object_id = sc.object_id AND c.column_id = sc.column_id
                                         WHERE sc.object_id = s.object_id AND sc.stats_id = s.stats_id
                                           AND NOT (c.max_length BETWEEN 1 AND 900)))
  AND (   (sp.last_updated IS NULL AND s.has_filter = 0 AND ISNULL(tr.N, 0) > 500)
       OR (sp.last_updated IS NOT NULL AND ISNULL(sp.modification_counter, 0) >
              CASE WHEN ISNULL(sp.rows, 0) <= 500 THEN 500.0
                   WHEN 500.0 + 0.2 * sp.rows < SQRT(1000.0 * sp.rows) THEN 500.0 + 0.2 * sp.rows
                   ELSE SQRT(1000.0 * sp.rows) END))
GROUP BY t.schema_id, t.name
ORDER BY MAX(ISNULL(sp.modification_counter, 0)) DESC, TableName;
'@
}

function Get-SIDataStatisticsRefreshOneSql {
    <# One call of sidata.StatisticsRefresh for ONE table (@Only). Ready = 0: the procedure is not there, or not v2 yet (no
       @Only parameter) -- nothing done (the refresh after the run covers it). Same row as Get-SIDataStatisticsRefreshSql. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.StatisticsRefresh') IS NULL
   OR NOT EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'sidata.StatisticsRefresh') AND name = N'@Only')
BEGIN SELECT CONVERT(bit, 0) AS Ready; RETURN; END
DECLARE @t nvarchar(300), @r int, @f int, @e nvarchar(2000), @a bit, @d int = 0;
IF EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'sidata.StatisticsRefresh') AND name = N'@Deferred')
    EXEC sidata.StatisticsRefresh @After = NULL, @AsyncOnly = 0, @Table = @t OUTPUT, @Refreshed = @r OUTPUT, @Failed = @f OUTPUT, @Error = @e OUTPUT, @Async = @a OUTPUT, @Only = @Only, @Deferred = @d OUTPUT;
ELSE
    EXEC sidata.StatisticsRefresh @After = NULL, @AsyncOnly = 0, @Table = @t OUTPUT, @Refreshed = @r OUTPUT, @Failed = @f OUTPUT, @Error = @e OUTPUT, @Async = @a OUTPUT, @Only = @Only;
SELECT CONVERT(bit, 1) AS Ready, @t AS TableName, @r AS Refreshed, @f AS Failed, @e AS Error, @a AS Async, ISNULL(@d, 0) AS Deferred;
'@
}

function Get-SIDataStatisticsRewrittenBudget {
    <# PURE. The time budget of the refresh at the data sync's end: -Share of the data sync's own seconds so far (default a
       tenth), at least -FloorSeconds (60). A measurement of this run, never a cap on the work: what the budget does not
       reach is refreshed by the refresh after the run. #>
    param([double]$SyncSeconds = 0, [double]$Share = 0.1, [double]$FloorSeconds = 60)
    [Math]::Round([Math]::Max($FloorSeconds, [Math]::Max(0.0, $SyncSeconds) * $Share), 1)
}

function Invoke-SIDataStatisticsRefreshRewritten {
    <#
        #1372 the statistics of the tables this data sync rewrote, refreshed at its end (see above). NEVER throws. -Invoke:
        the data database seam (sql, params, mode 'rows'); -SyncSeconds: the data sync's own time so far (the budget's
        measure); -BudgetSeconds: the budget given (0 = worked out, Get-SIDataStatisticsRewrittenBudget); -Clock: seconds
        (the tests' clock). Returns @{ Ready; Tables; Names; Refreshed; Failed; FailedError; Left; LeftNames; Budget; Seconds;
        Error; Lines }.
    #>
    # -RecordInvoke (3.1.85): the SETTINGS database seam -- a failure this refresh warns of is recorded there (Save-SIDataStatisticsFailure)
    # #1640 (3.1.88): the pipeline runner calls it too, right after the asset build ended -- -Beat (the run's lock, after every
    # table), -By (who records), -Scope 'step' (the record's scope) and -Writer (the words: 'this data sync' = the lines of before)
    param([scriptblock]$Invoke, [double]$SyncSeconds = 0, [double]$BudgetSeconds = 0, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Clock, [scriptblock]$RecordInvoke,
          [scriptblock]$Beat, [string]$By = 'caj-si-asset-datasync', [ValidateSet('datasync', 'step', 'collect')][string]$Scope = 'datasync', [string]$Writer = 'this data sync',
          # (review of 3.1.88, B1) the lock beaten every -BeatSeconds WHILE one table's call runs too (Invoke-SIDataStatisticsCall)
          [double]$BeatSeconds = 30,
          # (review of 3.1.88, B2) the refresh of a wake-up DURING a run (-Scope 'collect'): -ExcludePrefix -- tables left out (the
          # asset build rewrites '[sidata].[Ci' soon after Collect: refreshing them now is wasted); -Continue { } -- asked before
          # every table ('' = go on, any text = pause there); -MarkPassDone -- nothing stale left and nothing left out = the full
          # pass is done (no longer owed)
          [string[]]$ExcludePrefix = @(), [scriptblock]$Continue, [switch]$MarkPassDone, [scriptblock]$UtcNow = { [datetime]::UtcNow })
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $writerThe = $Writer -replace '^this ', 'the '
    $budget = if ($BudgetSeconds -gt 0) { $BudgetSeconds } else { Get-SIDataStatisticsRewrittenBudget -SyncSeconds $SyncSeconds }
    $res = [pscustomobject]@{ Ready = $false; Tables = 0; Names = @(); Refreshed = 0; Failed = 0; Deferred = 0; FailedError = ''; Left = 0; LeftNames = @(); Budget = $budget; Seconds = 0.0; Error = ''; Lines = @()
                              Excluded = 0; Paused = $false; PausedWhy = '' }
    if (-not $Invoke) { return $res }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if (-not $Clock) { $Clock = { $sw.Elapsed.TotalSeconds }.GetNewClosure() }
    $t0 = [double](& $Clock)
    $val = { param($r, $n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
    $bit = { param($x) ($x -eq $true) -or ([string]$x -in @('1', 'True', 'true')) }
    $lines = New-Object System.Collections.Generic.List[object]
    try {
        $todo = @(@(& $Invoke (Get-SIDataStatisticsRewrittenSql) @{} 'rows') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { [string](& $val $_ 'TableName') } | Where-Object { $_ })
        # (B2) the tables left out (largest change first stays the order: the catalog read sorts it)
        if (@($ExcludePrefix).Count) {
            $kept = @($todo | Where-Object { $tn = [string]$_; -not @(@($ExcludePrefix) | Where-Object { $_ -and $tn.StartsWith([string]$_, [StringComparison]::OrdinalIgnoreCase) }).Count })
            $res.Excluded = $todo.Count - $kept.Count; $todo = $kept
        }
        $res.Ready = $true
        for ($i = 0; $i -lt $todo.Count; $i++) {
            # no new table once the budget is spent: the rest waits for the refresh after the run
            if (([double](& $Clock) - $t0) -ge $budget) { $res.LeftNames = @($todo[$i..($todo.Count - 1)]); break }
            # (B2) paused between two tables: the run moved on, an update waits (a check that fails = pause)
            if ($Continue) {
                $why = ''; try { $why = [string](& $Continue) } catch { $why = ('whether to go on could not be read: {0}' -f $_.Exception.Message) }
                if ("$why".Trim()) { $res.Paused = $true; $res.PausedWhy = "$why".Trim(); $res.LeftNames = @($todo[$i..($todo.Count - 1)]); break }
            }
            $rows = @(Invoke-SIDataStatisticsCall -Invoke $Invoke -Sql (Get-SIDataStatisticsRefreshOneSql) -Params @{ Only = $todo[$i] } -Beat $Beat -BeatSeconds $BeatSeconds)
            $r = if ($rows.Count) { $rows[0] } else { $null }
            if (-not (& $bit (& $val $r 'Ready'))) { $res.Ready = $false; $res.LeftNames = @($todo[$i..($todo.Count - 1)]); $res.Error = 'the database''s refresh procedure is not updated yet'; break }
            $res.Tables++; $res.Names += $todo[$i]
            $res.Refreshed += [int](& $val $r 'Refreshed')
            $res.Deferred += [int](& $val $r 'Deferred')
            $f = [int](& $val $r 'Failed')
            if ($f -gt 0) { $res.Failed += $f; if (-not $res.FailedError) { $res.FailedError = [string](& $val $r 'Error') } }
            if ($Beat) { try { $null = & $Beat } catch { } }
        }
    } catch {
        $res.Error = [string]$_.Exception.Message
    }
    $res.Left = @($res.LeftNames).Count
    $sw.Stop()
    $res.Seconds = [Math]::Round([Math]::Max(0.0, [double](& $Clock) - $t0), 1)
    $add = { param($l, $t) $lines.Add([pscustomobject]@{ Level = $l; Text = $t }) }
    if ($res.Error -and $res.Tables -eq 0 -and $res.Left -eq 0) {
        & $add 'WARN' ('the statistics of the tables {0} rewrote were not refreshed ({1}) -- the refresh after the run does it; the data is not affected' -f $Writer, $res.Error)
    } elseif ($res.Tables -gt 0 -or $res.Left -gt 0) {
        # nothing stale and nothing wrong: nothing said (the step's own timing line says its time)
        if ($Scope -eq 'collect') {
            # (B2) a wake-up during a run: what is left waits for the next one
            $leftText = if ($res.Left -gt 0) { [string]::Format($inv, '; {0} table(s) left to the next wake-up ({1})', $res.Left, $(if ($res.Error) { $res.Error } elseif ($res.Paused) { $res.PausedWhy } else { [string]::Format($inv, 'the {0:0} s budget of this wake-up was spent', $budget) })) } else { '' }
            & $add 'INFO' ([string]::Format($inv, 'the database''s statistics while the run collects: {0} statistic(s) of {1} table(s) refreshed in {2:0.0} s (budget {3:0} s){4}', $res.Refreshed, $res.Tables, $res.Seconds, $budget, $leftText))
        } else {
        $leftText = if ($res.Left -gt 0) { [string]::Format($inv, '; {0} table(s) left to the refresh after the run ({1})', $res.Left, $(if ($res.Error) { $res.Error } else { [string]::Format($inv, 'the {0:0} s budget, a tenth of {1}, was spent', $budget, $writerThe) })) } else { '' }
        & $add 'INFO' ([string]::Format($inv, 'statistics   : {0} statistic(s) of {1} table(s) {5} rewrote refreshed in {2:0.0} s (budget {3:0} s){4}', $res.Refreshed, $res.Tables, $res.Seconds, $budget, $leftText, $Writer))
        }
        if ($res.Failed -gt 0) { & $add 'WARN' ('{0} statistic(s) could not be refreshed ({1}) -- the refresh after the run tries again; the data is not affected' -f $res.Failed, $res.FailedError) }
        if ($res.Deferred -gt 0) { & $add 'INFO' (Get-SIDataStatisticsDeferredText -Deferred $res.Deferred) }
        if ($res.Error -and $res.Left -eq 0) { & $add 'WARN' ('the statistics refresh stopped part-way ({0}) -- the refresh after the run goes on; the data is not affected' -f $res.Error) }
    }
    $res.Lines = $lines.ToArray()
    foreach ($l in $res.Lines) { try { & $Log $l.Level $l.Text } catch { } }
    # 3.1.85: a failure it warns of is recorded (the heartbeat's Database.statsRefreshFailed); never fails the data sync
    if ($RecordInvoke) { $null = Save-SIDataStatisticsFailure -Invoke $RecordInvoke -Result $res -By $By }
    # 3.1.86 (SQL-STATS): a refresh that left NOTHING undone is recorded as a refresh (cfg.InstallState 'StatisticsRefresh' -> the
    # heartbeat's Database.statsRefreshedUtc moves); before, only the full pass after the run recorded, and that pass never came
    # after a cancelled run or a wake-up that started the updater
    if ($RecordInvoke) { $null = Save-SIDataStatisticsRefreshRecord -Invoke $RecordInvoke -Result $res -By $By -Scope $Scope }
    # (B2) nothing stale left in the data tables and nothing left out: the full pass is done (no longer owed)
    if ($MarkPassDone -and $RecordInvoke -and (Test-SIDataStatisticsRewrittenDone $res) -and [int]$res.Excluded -eq 0 -and -not $res.Paused) {
        $now = & $UtcNow
        $null = Save-SIDataStatisticsPassState -Invoke $RecordInvoke -After '' -StartedUtc $now -DoneUtc $now
    }
    $res
}

function Test-SIDataStatisticsRewrittenDone {
    <# PURE. 3.1.86 did the data sync's refresh (Invoke-SIDataStatisticsRefreshRewritten) leave NOTHING undone: the procedure was
       there, every stale table was refreshed inside the budget (none left), no statistic failed and nothing went wrong? Nothing
       stale at all counts as done (the statistics are fresh). #>
    param($Result)
    if (-not $Result -or -not $Result.Ready) { return $false }
    [bool](([int]$Result.Left -eq 0) -and ([int]$Result.Failed -eq 0) -and -not "$($Result.Error)".Trim())
}

function Get-SIDataStatisticsRecordSql {
    <# #1210 (Invardia SQL-STATS-PROOF): the ONE statement that records a finished refresh pass in the settings database --
       cfg.InstallState 'StatisticsRefresh' (UpdatedAt = when it ended; the heartbeat sends it as Database.statsRefreshedUtc),
       @Value = a short JSON of the pass (<= 400). A database without the table yet: nothing. #>
@'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'StatisticsRefresh')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'StatisticsRefresh';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'StatisticsRefresh', @Value, NULL, @By);
END
'@
}

function Test-SIDataStatisticsPassDone {
    <# PURE. #1210 is -Result a refresh pass that went through every table (not only the setting, not stopped part-way)? Only
       such a pass is recorded as the refresh after the writes; one statistic that failed does not undo the rest. #>
    param($Result)
    # #1640: a pass the caller paused between two tables (-Continue) did not go through every table either
    [bool]($Result -and $Result.Ready -and -not $Result.AsyncOnly -and -not $Result.Stopped -and -not ($Result.PSObject.Properties['Paused'] -and $Result.Paused))
}

function Save-SIDataStatisticsRefreshRecord {
    <# #1210 records a finished pass (Test-SIDataStatisticsPassDone) through -Invoke (the SETTINGS database seam: sql, params,
       mode 'nonquery'). NEVER throws: $true = recorded, $false = not a finished pass / no seam / the write failed.
       3.1.86 -Scope 'datasync': the data sync's refresh of the tables it rewrote, recorded only when it left nothing undone
       (Test-SIDataStatisticsRewrittenDone); the value then says "scope":"datasync" (the full pass: "scope":"full"). #>
    # #1640 -Scope 'step': the pipeline runner's refresh of the tables a step rewrote (the asset build), the same rule as 'datasync'
    param([scriptblock]$Invoke, $Result, [string]$By = 'caj-si-flow', [ValidateSet('full', 'datasync', 'step', 'collect')][string]$Scope = 'full')
    $done = if ($Scope -in @('datasync', 'step', 'collect')) { Test-SIDataStatisticsRewrittenDone $Result } else { Test-SIDataStatisticsPassDone $Result }
    if (-not $Invoke -or -not $done) { return $false }
    try {
        $v = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{{"tables":{0},"refreshed":{1},"failed":{2},"seconds":{3:0},"scope":"{4}"}}', [int]$Result.Tables, [int]$Result.Refreshed, [int]$Result.Failed, [double]$Result.Seconds, $Scope)
        $null = & $Invoke (Get-SIDataStatisticsRecordSql) ([ordered]@{ Value = $v; By = $By }) 'nonquery'
        $true
    } catch { $false }
}

# ---- 3.1.86 THE FULL PASS RUNS WHEN IT IS OWED, AND RESUMES WHERE IT STOPPED (framework SQL-STATS; proven on 3.1.85 at a large
# install: the full pass after the run ran only when THAT wake-up ran a run -- a cancelled run never got it, and a wake-up that
# started the updater skipped it for good -- so statsRefreshedUtc stood still for days). Two rows of the settings database,
# written by the engine's identity (INSERT / UPDATE on cfg.InstallState, as 'StatisticsRefresh'); no new right, no new job:
#   'StatisticsRefreshOwed' -- Value = when the newest data sync STARTED writing (ISO UTC), written by the data sync before its
#                              first write (a cancelled run's data sync too: what it wrote is stale all the same);
#   'StatisticsRefreshPass' -- the full pass's own place: {"after":"<the last table done, '' = none>","started":"<ISO>",
#                              "done":"<ISO of the last pass that went through every table, or null>","said":0|1}.
# OWED = a data sync started after the last full pass that went through every table (Test-SIDataStatisticsPassOwed). The wake-up
# then runs the pass whether or not it ran a run (Get-SIPipelineUpkeepDecision -Owed). A pass cut off part-way (the wake-up's
# execution ended, a lost connection) goes on from the table after "after" on the next wake-up -- unless a newer data sync
# started since it began (then from the first table: what it did is stale again) -- and the cut-off is recorded as a failed
# refresh (Database.statsRefreshFailed), once.
$script:SIDataStatsOwedState = 'StatisticsRefreshOwed'
$script:SIDataStatsPassState = 'StatisticsRefreshPass'

function Get-SIDataStatisticsStateWriteSql {
    <# PURE. Replace ONE cfg.InstallState row -Name (@Value, @By) -- the way 'StatisticsRefresh' is written. No table: nothing. #>
    param([Parameter(Mandatory)][ValidateSet('StatisticsRefreshOwed', 'StatisticsRefreshPass')][string]$Name)
@"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$Name')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$Name';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$Name', @Value, NULL, LEFT(@By, 256));
END
"@
}

function Get-SIDataStatisticsPassReadSql {
    <# PURE. The two rows (Name, Value); none on a database without the table. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Name, Value FROM cfg.InstallState WHERE Name IN (N'$($script:SIDataStatsOwedState)', N'$($script:SIDataStatsPassState)');"
}

function ConvertFrom-SIDataStatisticsTime {
    <# PURE. An ISO time -> [datetime] UTC, or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or -not "$Value".Trim()) { return $null }
    if ($Value -is [datetime]) { return ([datetime]$Value).ToUniversalTime() }
    $t = [datetime]::MinValue
    if ([datetime]::TryParse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$t)) { return $t }
    $null
}

function Format-SIDataStatisticsTime { param([datetime]$Value) $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }

function ConvertFrom-SIDataStatisticsPassRows {
    <# PURE. The rows of Get-SIDataStatisticsPassReadSql -> @{ OwedUtc; After; StartedUtc; DoneUtc; Said } (each $null / '' / $false
       when not recorded or not readable). #>
    param([object[]]$Rows)
    $st = [pscustomobject]@{ OwedUtc = $null; After = ''; StartedUtc = $null; DoneUtc = $null; Said = $false }
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $n = if ($r -is [System.Collections.IDictionary]) { [string]$r['Name'] } else { [string]$r.Name }
        $v = if ($r -is [System.Collections.IDictionary]) { $r['Value'] } else { $r.Value }
        if ($v -is [DBNull]) { $v = $null }
        if ($n -eq $script:SIDataStatsOwedState) { $st.OwedUtc = ConvertFrom-SIDataStatisticsTime $v }
        elseif ($n -eq $script:SIDataStatsPassState -and "$v".Trim()) {
            $j = $null; try { $j = ConvertFrom-Json ([string]$v) } catch { $j = $null }
            if ($j) {
                if ($j.PSObject.Properties['after'] -and $null -ne $j.after) { $st.After = [string]$j.after }
                if ($j.PSObject.Properties['started']) { $st.StartedUtc = ConvertFrom-SIDataStatisticsTime $j.started }
                if ($j.PSObject.Properties['done']) { $st.DoneUtc = ConvertFrom-SIDataStatisticsTime $j.done }
                if ($j.PSObject.Properties['said']) { $st.Said = ([string]$j.said -in @('1', 'True', 'true')) }
            }
        }
    }
    $st
}

function Read-SIDataStatisticsPassState {
    <# 3.1.86 the two rows through -Invoke (the SETTINGS database seam: sql, params, 'reader'). NEVER throws: $null = not read. #>
    param([scriptblock]$Invoke)
    if (-not $Invoke) { return $null }
    try { ConvertFrom-SIDataStatisticsPassRows -Rows @(& $Invoke (Get-SIDataStatisticsPassReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) } catch { $null }
}

function Test-SIDataStatisticsPassOwed {
    <# PURE. 3.1.86 is the full pass OWED: a data sync started (-State.OwedUtc) and no full pass went through every table after it
       (DoneUtc older, or none)? No data sync recorded yet (an install before 3.1.86) = not owed: the pass after the run, as before. #>
    param($State)
    if (-not $State -or $null -eq $State.OwedUtc) { return $false }
    [bool]($null -eq $State.DoneUtc -or $State.DoneUtc -lt $State.OwedUtc)
}

function Get-SIDataStatisticsPassResume {
    <# PURE. 3.1.86 where the next full pass begins: the table after -State.After when the last pass stopped part-way (a place, and
       no pass went through every table since it started) AND no data sync started since it began; else '' (the first table). #>
    param($State)
    if (-not $State -or -not "$($State.After)".Trim() -or $null -eq $State.StartedUtc) { return '' }
    if ($null -ne $State.DoneUtc -and $State.DoneUtc -ge $State.StartedUtc) { return '' }
    if ($null -ne $State.OwedUtc -and $State.OwedUtc -gt $State.StartedUtc) { return '' }
    [string]$State.After
}

function ConvertTo-SIDataStatisticsPassValue {
    <# PURE. The 'StatisticsRefreshPass' value (<= 400: the table name is cut at 300, the procedure's own limit). #>
    param([AllowEmptyString()][string]$After = '', $StartedUtc, $DoneUtc, [bool]$Said = $false)
    $q = { param($s) if ($null -eq $s) { 'null' } else { '"' + ([string]$s).Replace('\', '\\').Replace('"', '\"') + '"' } }
    $a = if ($After.Length -gt 300) { $After.Substring(0, 300) } else { $After }
    '{"after":' + (& $q $a) + ',"started":' + (& $q $(if ($null -ne $StartedUtc) { Format-SIDataStatisticsTime $StartedUtc })) + ',"done":' + (& $q $(if ($null -ne $DoneUtc) { Format-SIDataStatisticsTime $DoneUtc })) + ',"said":' + $(if ($Said) { 1 } else { 0 }) + '}'
}

function Save-SIDataStatisticsPassState {
    <# 3.1.86 writes 'StatisticsRefreshPass' through -Invoke (the SETTINGS seam). NEVER throws: $true = written. #>
    param([scriptblock]$Invoke, [AllowEmptyString()][string]$After = '', $StartedUtc, $DoneUtc, [bool]$Said = $false, [string]$By = 'caj-si-flow')
    if (-not $Invoke) { return $false }
    try { $null = & $Invoke (Get-SIDataStatisticsStateWriteSql -Name $script:SIDataStatsPassState) ([ordered]@{ Value = (ConvertTo-SIDataStatisticsPassValue -After $After -StartedUtc $StartedUtc -DoneUtc $DoneUtc -Said $Said); By = $By }) 'nonquery'; $true } catch { $false }
}

function Save-SIDataStatisticsOwed {
    <# 3.1.86 the data sync, before its first write: the full pass is owed from -NowUtc on ('StatisticsRefreshOwed'). NEVER throws. #>
    param([scriptblock]$Invoke, [datetime]$NowUtc = [datetime]::UtcNow, [string]$By = 'caj-si-asset-datasync')
    if (-not $Invoke) { return $false }
    try { $null = & $Invoke (Get-SIDataStatisticsStateWriteSql -Name $script:SIDataStatsOwedState) ([ordered]@{ Value = (Format-SIDataStatisticsTime $NowUtc); By = $By }) 'nonquery'; $true } catch { $false }
}

# ---- 3.1.85 A FAILED REFRESH IS RECORDED (Invardia's stability control reads it from the heartbeat, Database.statsRefreshFailed) --
# A large install, 2026-12-05..07: the data sync's refresh of sidata.Finding failed for 2 days ("... in resumable index rebuild
# state") and only its own log said so. Every refresh that warns of a failure -- a statistic that could not be refreshed, or a
# pass that stopped on an error -- now also records WHEN in the settings database: cfg.InstallState 'StatisticsRefreshFailed' =
# {"at":[<ISO UTC>, ... the last 24 hours, at most 48],"last":<ISO UTC>}. The engine's identity writes it (it has INSERT / UPDATE
# on cfg.InstallState, the same as 'StatisticsRefresh'); no new right. NEVER fails the refresh or the run.
$script:SIDataStatsFailState = 'StatisticsRefreshFailed'
$script:SIDataStatsFailKeep = 48

function Test-SIDataStatisticsFailed {
    <# PURE. Did -Result (Invoke-SIDataStatisticsRefresh / -RefreshRewritten) FAIL in a way its lines warn of: a statistic not
       refreshed, or the pass stopped on an error? Only the setting check (-AsyncOnly) never counts. #>
    param($Result)
    if (-not $Result) { return $false }
    if ($Result.PSObject.Properties['AsyncOnly'] -and $Result.AsyncOnly) { return $false }
    [bool](([int]$Result.Failed -gt 0) -or "$($Result.Error)".Trim())
}

function Get-SIDataStatisticsFailNext {
    <# PURE. The record after one more failure at -NowUtc: -Old (the stored value, '' / not JSON = none) with the times of the
       last 24 hours kept (at most SIDataStatsFailKeep, the newest), the new one added, "last" = it. #>
    param([AllowEmptyString()][string]$Old = '', [Parameter(Mandatory)][datetime]$NowUtc)
    $inv = [Globalization.CultureInfo]::InvariantCulture; $sty = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    $now = $NowUtc.ToUniversalTime(); $from = $now.AddHours(-24)
    $kept = New-Object System.Collections.Generic.List[datetime]
    $j = $null; if ("$Old".Trim()) { try { $j = ConvertFrom-Json $Old } catch { $j = $null } }
    if ($j -and $j.PSObject.Properties['at']) {
        foreach ($a in @($j.at)) {
            $t = [datetime]::MinValue
            if ($a -is [datetime]) { $t = ([datetime]$a).ToUniversalTime() } elseif (-not [datetime]::TryParse([string]$a, $inv, $sty, [ref]$t)) { continue }
            if ($t -ge $from -and $t -le $now) { $kept.Add($t) }
        }
    }
    $kept.Add($now)
    $keep = [Math]::Max(1, [int]$script:SIDataStatsFailKeep)
    $times = @($kept | Sort-Object -Descending | Select-Object -First $keep | Sort-Object)
    $q = { param($d) '"' + $d.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) + '"' }
    '{"at":[' + (@($times | ForEach-Object { & $q $_ }) -join ',') + '],"last":' + (& $q $now) + '}'
}

function Get-SIDataStatisticsFailReadSql {
    <# PURE. The stored record (Value); none on a database without the table. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'$($script:SIDataStatsFailState)';"
}

function Get-SIDataStatisticsFailWriteSql {
    <# PURE. Replace the record (@Value, @By) -- one row, the way 'StatisticsRefresh' is written. No table yet: nothing. #>
    $n = $script:SIDataStatsFailState
@"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$n')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$n';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', @Value, NULL, LEFT(@By, 256));
END
"@
}

function Save-SIDataStatisticsFailure {
    <# 3.1.85 records ONE failed refresh (Test-SIDataStatisticsFailed) through -Invoke (the SETTINGS database seam: sql, params,
       mode). NEVER throws: $true = recorded, $false = nothing failed / no seam / the write failed. #>
    param([scriptblock]$Invoke, $Result, [datetime]$NowUtc = [datetime]::UtcNow, [string]$By = 'caj-si-flow')
    if (-not $Invoke -or -not (Test-SIDataStatisticsFailed $Result)) { return $false }
    try {
        $old = ''
        try {
            $rows = @(& $Invoke (Get-SIDataStatisticsFailReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($rows.Count) { $r = $rows[0]; $v = if ($r -is [System.Collections.IDictionary]) { $r['Value'] } elseif ($r.PSObject.Properties['Value']) { $r.Value } else { $null }; if ($null -ne $v -and -not ($v -is [DBNull])) { $old = [string]$v } }
        } catch { $old = '' }
        $null = & $Invoke (Get-SIDataStatisticsFailWriteSql) ([ordered]@{ Value = (Get-SIDataStatisticsFailNext -Old $old -NowUtc $NowUtc); By = $By }) 'nonquery'
        $true
    } catch { $false }
}

function Get-SIDataStatisticsDeferredText {
    <# PURE. (2026-12-04, datasync speed batch A round 2) The one INFO line for the turn-offs of the automatic update of a wide
       statistic that a reader's lock held back this time (sidata.StatisticsRefreshTable @Deferred, LOCK_TIMEOUT 0): not a
       failure, tried again by the next refresh. #>
    param([int]$Deferred)
    ('statistics   : {0} automatic update(s) of a wide column''s statistic were not turned off this time -- another session held the table; the next refresh tries again (the data is not affected)' -f $Deferred)
}

function Get-SIDataStatisticsRefreshText {
    <# PURE. The plain line(s) a refresh says. -Result: Invoke-SIDataStatisticsRefresh's answer; -When: the words for when it
       ran ('at the end of the run, after the pages moved to it'). Rows @{ Level; Text }; none when nothing was stale and nothing went wrong.
       The database setting is never said: only an identity that may change the database sets it (setup's admin) -- an
       install updated by the updater keeps it as it is, and the refresh after every run keeps the statistics fresh there. #>
    param([Parameter(Mandatory)]$Result, [string]$When = '')
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $at = if ($When) { ' ' + $When } else { '' }
    $lines = New-Object System.Collections.Generic.List[object]
    $add = { param($l, $t) $lines.Add([pscustomobject]@{ Level = $l; Text = $t }) }
    if (-not $Result.Ready) {
        if ($Result.PSObject.Properties['Paused'] -and $Result.Paused) { & $add 'INFO' ([string]::Format($inv, 'the database''s statistics{0}: paused before the first table ({1}) -- the next chance goes on; the data is not affected', $at, $Result.PausedWhy)) }
        if ($Result.Error) { & $add 'WARN' ('the database''s statistics were not refreshed{0} ({1}) -- the pages may be slower until the next run; the data is not affected' -f $at, $Result.Error) }
        return $lines.ToArray()
    }
    if ($Result.Tables -gt 0) { & $add 'INFO' ([string]::Format($inv, 'the database''s statistics refreshed{0}: {1} statistic(s) of {2} table(s) in {3:0} s', $at, $Result.Refreshed, $Result.Tables, $Result.Seconds)) }
    if ($Result.Failed -gt 0) { & $add 'WARN' ('{0} statistic(s) could not be refreshed{1} ({2}) -- the pages may be slower on that table until the next run; the data is not affected' -f $Result.Failed, $at, $Result.FailedError) }
    if ($Result.PSObject.Properties['Deferred'] -and [int]$Result.Deferred -gt 0) { & $add 'INFO' (Get-SIDataStatisticsDeferredText -Deferred ([int]$Result.Deferred)) }
    if ($Result.Stopped) { & $add 'WARN' ('the database''s statistics were refreshed only in part{0} ({1}) -- the next run goes on; the data is not affected' -f $at, $Result.Error) }
    # #1640: paused between two tables on purpose (the run moved on, or an update waits) -- not a failure
    if ($Result.PSObject.Properties['Paused'] -and $Result.Paused) { & $add 'INFO' ([string]::Format($inv, 'the database''s statistics{0}: paused after {1} table(s) ({2}) -- the next chance goes on from there; the data is not affected', $at, $Result.Tables, $Result.PausedWhy)) }
    $lines.ToArray()
}

function Invoke-SIDataStatisticsRefresh {
    <#
        The stale statistics of the data database refreshed, table after table (or -AsyncOnly: only the setting). NEVER
        throws. -Invoke: the data database seam (sql, params, mode 'rows'); $null = no database, nothing done. -Beat: called
        between tables (the runner's lock). -When: the words the log line ends its time with.
        Returns @{ Ready; AsyncOnly; Tables; Refreshed; Failed; FailedError; Async; AsyncOff; AsyncError; Error; Stopped; Seconds;
        Lines }. AsyncOff = the database setting is (still) off after the call: kept for the caller, never said (only setup's
        admin may change the database; an install the updater keeps relies on the refresh after every run).
    #>
    param([scriptblock]$Invoke, [switch]$AsyncOnly, [string]$When = '', [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Beat, [double]$ProgressSeconds = 60, [double]$BeatSeconds = 30,
          # #1210: the SETTINGS database seam (sql, params, 'nonquery') -- a pass through every table is recorded there
          # (cfg.InstallState 'StatisticsRefresh', Save-SIDataStatisticsRefreshRecord); $null = not recorded
          [scriptblock]$RecordInvoke,
          # 3.1.86: -Resume -- the pass keeps its place in the settings database (through -RecordInvoke) after every table and
          # goes on from it when the last pass was cut off (Get-SIDataStatisticsPassResume); -UtcNow: the clock (tests)
          [switch]$Resume, [scriptblock]$UtcNow = { [datetime]::UtcNow },
          # #1640 (3.1.88): -Continue { } asked BEFORE every table: '' / $null = go on; any other text = pause now, between two
          # tables, for that reason (the place is kept, nothing is recorded as failed, the pass is not done). A -Continue that
          # throws = pause (never a refresh beside what it could not check).
          [scriptblock]$Continue)
    $res = [pscustomobject]@{ Ready = $false; AsyncOnly = [bool]$AsyncOnly; Tables = 0; Names = @(); Refreshed = 0; Failed = 0; Deferred = 0; FailedError = ''; Async = $null; AsyncOff = $false; AsyncError = ''; Error = ''; Stopped = $false; Seconds = 0.0; Lines = @(); ResumedAfter = ''; Paused = $false; PausedWhy = '' }
    if (-not $Invoke) { return $res }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $after = ''
    $first = $true
    $saidAt = 0.0
    # 3.1.86 the pass's place: read once; a pass cut off part-way goes on after its last table (and the cut-off is recorded as a
    # failed refresh, once); a pass that begins from the first table records its start
    $keep = [bool]($Resume -and $RecordInvoke -and -not $AsyncOnly)
    $pass = $null; $started = $null
    if ($keep) {
        $pass = Read-SIDataStatisticsPassState -Invoke $RecordInvoke
        if ($pass) {
            $after = Get-SIDataStatisticsPassResume -State $pass
            if ($after) {
                $res.ResumedAfter = $after; $started = $pass.StartedUtc
                try { & $Log 'INFO' ('the database''s statistics{0}: the last refresh stopped part-way -- it goes on after {1}' -f $(if ($When) { ' ' + $When } else { '' }), $after) } catch { }
                if (-not $pass.Said) { $null = Save-SIDataStatisticsFailure -Invoke $RecordInvoke -Result ([pscustomobject]@{ Failed = 0; Error = ('the last statistics refresh stopped part-way after {0}' -f $after) }) -NowUtc (& $UtcNow) }
            }
        }
        if ($null -eq $started) { $started = & $UtcNow }
        $prevDone = if ($pass) { $pass.DoneUtc } else { $null }
        # the place is written before the first table (said 0: a pass cut off from here is said by the next one)
        $null = Save-SIDataStatisticsPassState -Invoke $RecordInvoke -After $after -StartedUtc $started -DoneUtc $prevDone
    }
    try {
        while ($true) {
            if ($Continue -and -not $AsyncOnly) {
                $why = ''
                try { $why = [string](& $Continue) } catch { $why = ('whether to go on could not be read: {0}' -f $_.Exception.Message) }
                if ("$why".Trim()) { $res.Paused = $true; $res.PausedWhy = "$why".Trim(); break }
            }
            $rows = @(Invoke-SIDataStatisticsCall -Invoke $Invoke -Sql (Get-SIDataStatisticsRefreshSql) -Params @{ After = $after; AsyncOnly = $(if ($AsyncOnly) { '1' } else { '0' }) } -Beat $Beat -BeatSeconds $BeatSeconds)
            if (-not $rows.Count) { throw 'the database answered no result' }
            $r = $rows[0]
            $val = { param($n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
            $bit = { param($x) ($x -eq $true) -or ([string]$x -in @('1', 'True', 'true')) }
            if (-not (& $bit (& $val 'Ready'))) { break }    # a database one schema version behind: nothing to call yet, nothing said
            $res.Ready = $true
            $err = [string](& $val 'Error')
            if ($first) {
                $first = $false
                $res.Async = & $bit (& $val 'Async')
                if (-not $res.Async) { $res.AsyncOff = $true; $res.AsyncError = 'the setting did not change' }
            }
            if ($AsyncOnly) { break }
            $t = [string](& $val 'TableName')
            if (-not $t) { break }
            $res.Tables++
            $res.Names += $t
            $res.Refreshed += [int](& $val 'Refreshed')
            $res.Deferred = [Math]::Max([int]$res.Deferred, [int](& $val 'Deferred'))   # every call of the pass sees the same wide statistics: the largest, never the sum
            $f = [int](& $val 'Failed')
            if ($f -gt 0) { $res.Failed += $f; if (-not $res.FailedError) { $res.FailedError = $err } }
            $after = $t
            # 3.1.86 the place after every table: a pass cut off now goes on from the next table
            if ($keep) { $null = Save-SIDataStatisticsPassState -Invoke $RecordInvoke -After $t -StartedUtc $started -DoneUtc $prevDone }
            if ($Beat) { try { $null = & $Beat } catch { } }
            # #1129 (live 2026-11-05: 10.5 minutes of refresh at the end of a run without one line): at most one line a minute
            # while it goes on, so the log shows where the runner is
            if (($sw.Elapsed.TotalSeconds - $saidAt) -ge $ProgressSeconds) {
                $saidAt = $sw.Elapsed.TotalSeconds
                try { & $Log 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the database''s statistics{0}: {1} table(s) refreshed so far (the newest {2}), {3:0} s', $(if ($When) { ' ' + $When } else { '' }), $res.Tables, $t, $sw.Elapsed.TotalSeconds)) } catch { }
            }
        }
    } catch {
        $res.Stopped = $true
        $res.Error = [string]$_.Exception.Message
    }
    $sw.Stop()
    $res.Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    if ($res.Stopped -and -not $res.Ready) {
        $res.Lines = @(Get-SIDataStatisticsRefreshText -Result ([pscustomobject]@{ Ready = $false; Error = $res.Error }) -When $When)
    } else {
        $res.Lines = @(Get-SIDataStatisticsRefreshText -Result $res -When $When)
    }
    # the wake-up's setting check says nothing of its own (every 5 minutes): the refresh at the end of a run says what is wrong
    if ($AsyncOnly) { $res.Lines = @() }
    foreach ($l in @($res.Lines | Where-Object { $null -ne $_ })) { try { & $Log $l.Level $l.Text } catch { } }
    # #1210: a pass through every table is recorded (the heartbeat's Database.statsRefreshedUtc); never fails the run
    if ($RecordInvoke) { $null = Save-SIDataStatisticsRefreshRecord -Invoke $RecordInvoke -Result $res }
    # 3.1.85: a refresh that warns of a failure is recorded too (the heartbeat's Database.statsRefreshFailed)
    if ($RecordInvoke) { $null = Save-SIDataStatisticsFailure -Invoke $RecordInvoke -Result $res }
    # 3.1.86 the pass's place: through every table = done now (no longer owed); stopped on an error = the place kept (the next pass
    # goes on from it) with said 1 (the failure was recorded just above -- the next pass does not record it again)
    if ($keep -and $res.Ready) {
        if (Test-SIDataStatisticsPassDone $res) { $null = Save-SIDataStatisticsPassState -Invoke $RecordInvoke -After '' -StartedUtc $started -DoneUtc (& $UtcNow) }
        elseif ($res.Stopped) { $null = Save-SIDataStatisticsPassState -Invoke $RecordInvoke -After $after -StartedUtc $started -DoneUtc $prevDone -Said $true }
    }
    # #1640 paused on purpose (between two tables): the place kept, said 1 -- a pause is not a cut-off, the next pass goes on from
    # it and records no failure for it
    if ($keep -and $res.Paused) { $null = Save-SIDataStatisticsPassState -Invoke $RecordInvoke -After $after -StartedUtc $started -DoneUtc $prevDone -Said $true }
    $res
}

# =====================================================================================================================
#  #1640 (3.1.88, framework SQL-STATS) THE FULL PASS DOES NOT WAIT FOR A RUN TO END. Live 2026-12-09 at a large install: no run
#  reached its end for three weeks (stopped for updates and support, cancelled, out of memory), and the largest tables'
#  statistics stood at 11-28/29 -- the full pass after the run (and, from 3.1.86, when it is OWED) runs only on a wake-up that
#  holds no run, and an install that always runs has almost none. So a wake-up DURING a run (the housekeeping one) runs the same
#  resumable pass while the run is still COLLECTING -- its steps then read the Microsoft sources, and the steps that rewrite the
#  data database in bulk (the asset build, Risk Analysis, the data sync) have not started -- when the pass is owed, or the last
#  pass through every table is older than a day. Before EVERY table it asks again (-Continue): the run moved on from Collect, or
#  an update waits = it pauses there, between two tables, and the next chance goes on from that table. Changes no row.
# =====================================================================================================================
$script:SIDataStatsInRunMaxAgeHours = 24

function Test-SIDataStatisticsRunInCollect {
    <# PURE. Is -Run (the last run record: State, Scope, FromStep, Steps @{ Job; State }) a run of the whole pipeline that is
       GOING and still in its Collect stage: every step that has left 'Waiting' (started, ended, held or skipped) is one of
       -CollectJobs (keys or job names)? Ended, no run, a run of one stage / one step / from a step, or any other step that
       left 'Waiting' = $false. A step switched off (Disabled) never counts. #>
    param($Run, [string[]]$CollectJobs = @())
    if (-not $Run -or [string]$Run.State -ne 'Running') { return $false }
    if ($Run.PSObject.Properties['EndedUtc'] -and $null -ne $Run.EndedUtc -and "$($Run.EndedUtc)".Trim()) { return $false }
    $scope = if ($Run.PSObject.Properties['Scope'] -and "$($Run.Scope)".Trim()) { [string]$Run.Scope } else { 'pipeline' }
    if ($scope -ne 'pipeline') { return $false }
    if ($Run.PSObject.Properties['FromStep'] -and "$($Run.FromStep)".Trim()) { return $false }
    $key = { param($n) $k = ([string]$n).Trim().ToLowerInvariant(); if ($k.StartsWith('caj-si-')) { $k = $k.Substring(7) }; $k }
    $collect = @(@($CollectJobs) | Where-Object { $_ } | ForEach-Object { & $key $_ })
    if (-not $collect.Count) { return $false }
    foreach ($s in @($Run.Steps | Where-Object { $_ })) {
        if ([string]$s.State -in @('', 'Waiting', 'Pending', 'Disabled')) { continue }
        if ($collect -notcontains (& $key $s.Job)) { return $false }
    }
    $true
}

function Get-SIDataStatisticsInRunStop {
    <# PURE. Why the pass during a run must not go on now ('' = it may): an update waits, or the run is no longer collecting. #>
    param([bool]$InCollect, [bool]$UpdateWaits)
    if ($UpdateWaits) { return 'an update of SecurityInsight waits' }
    if (-not $InCollect) { return 'the run has moved on from collecting' }
    ''
}

function Get-SIDataStatisticsInRunDecision {
    <# PURE. Does a wake-up during a run start the full pass now? -Pass: Read-SIDataStatisticsPassState ($null = not read: no).
       Only while the run collects and no update waits (Get-SIDataStatisticsInRunStop), and only when the pass is OWED
       (Test-SIDataStatisticsPassOwed) or the last pass through every table is older than -MaxAgeHours (none recorded = older).
       Returns @{ Do; Why } -- Why says why it runs, or why not. #>
    param($Pass, [bool]$InCollect, [bool]$UpdateWaits, [datetime]$NowUtc = [datetime]::UtcNow, [double]$MaxAgeHours = $script:SIDataStatsInRunMaxAgeHours)
    $stop = Get-SIDataStatisticsInRunStop -InCollect $InCollect -UpdateWaits $UpdateWaits
    if ($stop) { return [pscustomobject]@{ Do = $false; Why = $stop } }
    if (-not $Pass) { return [pscustomobject]@{ Do = $false; Why = 'the state of the last refresh could not be read' } }
    if (Test-SIDataStatisticsPassOwed $Pass) { return [pscustomobject]@{ Do = $true; Why = 'data was rewritten since the last refresh' } }
    $now = $NowUtc.ToUniversalTime()
    if ($null -eq $Pass.DoneUtc -or ($now - ([datetime]$Pass.DoneUtc).ToUniversalTime()).TotalHours -ge $MaxAgeHours) { return [pscustomobject]@{ Do = $true; Why = 'the last refresh is more than a day old' } }
    [pscustomobject]@{ Do = $false; Why = 'the statistics were refreshed within the last day' }
}
