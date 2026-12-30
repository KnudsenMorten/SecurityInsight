#Requires -Version 5.1
<#
    caj-si-updater -- THE RUN GATE (owner 2026-10-23: "Should the rolls skip installs that are mid-run (large installs pick up
    the new build at their next run)?" -> "yes to both"). REPLACES the rule of 2026-10-12 ("an SI run in progress does not
    hold the update"): live 2026-10-24 an install's nightly update was installed at 16:34Z under a running pipeline run and
    the run's later steps started on the new build -- one run on two builds.

    THE RULE: the updater never changes the install while a pipeline run is going.
      * Before anything that changes the install (the database step, the code roll, the size step, the template publish)
        the updater reads the install's state store, in ONE transaction:
          - the newest pipeline run (cfg.FlowRun, as the runner reads it) is not ended (Succeeded / Failed / Stopped /
            Cancelled are ended -- no time limit, no age cap), or a step of it, or of a run that has ended, is Starting /
            Running (cfg.FlowStepRun)                                          -> WAIT ("update waits: run <id> is running")
          - otherwise it takes the install's ONE lock (cfg.PipelineLock 'install', the lock every pipeline run takes), so
            no run can start while it installs                                   -> GO (the lock is held to the end of the
            update run, beaten at every stage and released at its end)
          - the lock is held by a runner that is not running a run (a wake-up of caj-si-flow, seconds): tried again
            for a short while, then WAIT
      * The state store cannot be read                                          -> UNREADABLE: nothing is installed
        (said plainly; the pipeline runner starts the updater again at its next wake-up -- never a guess)
      * A brand-new install: no cfg.FlowRun table yet (the schema not applied yet), or no database at all (ARM: the
        database does not exist -- no run can exist without it)                  -> GO (FRESH)
      * WAIT / UNREADABLE are handed to the pipeline runner by a tag on the updater job (si-update-waits; a merge of one
        tag, no new job revision): caj-si-flow starts no NEW run while it is set (kind 'run'), and starts the updater
        once the run has ended -- so the install lands between two runs, and the queued run starts on the new build.
    It never cancels a run, never changes a grant or a security setting. REST / .NET only, no PowerShell module.
#>

# ($script: is read in the script that CALLS a function, not in this file: a job started from another script finds the function
# there already, so this file is not loaded again and its variables are empty. The state is therefore made where it is missing.)
function Get-SIUpdaterRunGateRule {
    <# The lock's and the wait's limits, tags and words. #>
    if ($null -eq $script:SIUpdaterRunGate) {
        $script:SIUpdaterRunGate = @{
    # the same as SI-Pipeline.ps1 LockStaleMinutes: a lock whose heartbeat is older is a runner that stopped
    LockStaleMinutes = 15
    # a lock held by a wake-up of the runner that runs nothing: asked again this often, this many times, then WAIT
    BusyRetries      = 6
    BusyRetrySeconds = 20
    Tag              = 'si-update-waits'
    RunFinished      = @('Succeeded', 'Failed', 'Stopped', 'Cancelled')
    SqlApi           = '2021-11-01'
    # #1111: the lock of the index build job is taken by an update at once (the update never waits for an index build)
    TakeFrom         = 'caj-si-index-build:%'
    # 3.1.121: ... and then waits this long, holding the lock, until a rebuild of that job that cannot pause has really ended and is
    # undone (its session's own lock: SI-IndexBuild.ps1 SIPartitionBuildAppLock). Less than LockStaleMinutes.
    BuildEndSeconds  = 600
    BuildEndPoll     = 10
    # 3.1.121: neither that lock nor the move's record readable: this many runs in a row wait, the next one goes on
    # (counted at most once in BuildUnreadMinutes: wake-ups minutes apart, or a database that fails over, are one)
    BuildUnreadRuns  = 3
    BuildUnreadMinutes = 60
    # #1112: while the schema files' transactions run, the lock's What starts with this text -- the web app reads it (one row,
    # NOLOCK, a short timeout: SI.Management.Web UpdateWindow) and answers "SecurityInsight is being updated" meanwhile. The
    # web app's own copy of the text must stay equal (SIv3-WebDuringUpdate.Tests.ps1 checks both).
    WindowWhat       = 'an update of SecurityInsight: database schema'
}
    }
    $script:SIUpdaterRunGate
}
$null = Get-SIUpdaterRunGateRule

function Get-SIUpdaterRunGateSql {
    <#
        PURE. The gate's T-SQL: ONE transaction -- the lock row first (UPDLOCK, so a runner cannot take it between the read
        and the claim), then the newest run and its open steps, then the claim. Returns one row: Verdict (Fresh | Wait |
        Busy | Go), RunId, RunState, RunStartedUtc, StepJob, StepState, LockHolder, LockWhat, LockHeartbeatUtc.
        #1111: @TakeFrom (a LIKE pattern, NULL = none): a lock whose holder matches it is TAKEN, never waited for -- the
        updater takes the lock of the index build job (caj-si-index-build:%) at once; that job sees it at its next check,
        pauses its build and ends. The update never waits for an index build.
        3.1.66 (release review B, M5): a LIVE idle pass of the data sync (Get-SIUpdaterIdlePassSql) is waited for like a run --
        and asked to stop at its next unit (cfg.InstallState 'DataSyncIdleStop'), so no schema change runs beside its
        statements; IdlePass = 1 says it.
    #>
    $idle = Get-SIUpdaterIdlePassSql
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.FlowRun') IS NULL
BEGIN
    SELECT N'Fresh' AS Verdict, CAST(NULL AS nvarchar(64)) AS RunId, CAST(NULL AS nvarchar(16)) AS RunState, CAST(NULL AS datetime2) AS RunStartedUtc,
           CAST(NULL AS nvarchar(64)) AS StepJob, CAST(NULL AS nvarchar(16)) AS StepState, CAST(NULL AS nvarchar(128)) AS LockHolder,
           CAST(NULL AS nvarchar(200)) AS LockWhat, CAST(NULL AS datetime2) AS LockHeartbeatUtc, CAST(0 AS bit) AS IdlePass;
    RETURN;
END
$idle
DECLARE @hasLock bit = CASE WHEN OBJECT_ID(N'cfg.PipelineLock') IS NULL THEN 0 ELSE 1 END;
-- (T-SQL names are not case-sensitive: these never share a name with the parameters @Holder / @What2 / @StaleMinutes)
DECLARE @lockHolder nvarchar(128), @lockWhat nvarchar(200), @lockHb datetime2(0);
DECLARE @runId nvarchar(64), @runState nvarchar(16), @runStarted datetime2(0), @stepJob nvarchar(64), @stepState nvarchar(16);
DECLARE @verdict nvarchar(8);
BEGIN TRAN;
IF @hasLock = 1
BEGIN
    IF NOT EXISTS (SELECT 1 FROM cfg.PipelineLock WITH (UPDLOCK, HOLDLOCK) WHERE LockId = N'install') INSERT cfg.PipelineLock (LockId) VALUES (N'install');
    SELECT @lockHolder = Holder, @lockWhat = What, @lockHb = HeartbeatUtc FROM cfg.PipelineLock WITH (UPDLOCK, HOLDLOCK) WHERE LockId = N'install';
END
-- no lock hint on the run records: a NEW run needs the lock row this transaction holds, and a run that is going is seen as it is
SELECT TOP (1) @runId = FlowRunId, @runState = State, @runStarted = StartedUtc FROM cfg.FlowRun WHERE FlowId = N'daily' ORDER BY StartedUtc DESC;
SELECT TOP (1) @stepJob = s.Job, @stepState = s.State
  FROM cfg.FlowStepRun s JOIN cfg.FlowRun r ON r.FlowRunId = s.FlowRunId
 WHERE s.State IN (N'Starting', N'Running')
   AND (s.FlowRunId = @runId OR r.State IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled'))
 ORDER BY CASE WHEN s.FlowRunId = @runId THEN 0 ELSE 1 END, s.StepOrder;
IF @runId IS NOT NULL AND ISNULL(@runState, N'') NOT IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled') SET @verdict = N'Wait'
ELSE IF @stepJob IS NOT NULL SET @verdict = N'Wait'
ELSE IF @idlePass = 1 SET @verdict = N'Wait'
ELSE IF @hasLock = 0 SET @verdict = N'Go'
ELSE
BEGIN
    UPDATE cfg.PipelineLock
       SET Holder = @Holder, What = @What2, FlowRunId = NULL,
           AcquiredUtc = CASE WHEN Holder = @Holder THEN AcquiredUtc ELSE SYSUTCDATETIME() END, HeartbeatUtc = SYSUTCDATETIME()
     WHERE LockId = N'install' AND (Holder IS NULL OR Holder = @Holder OR HeartbeatUtc IS NULL OR HeartbeatUtc < DATEADD(minute, -@StaleMinutes, SYSUTCDATETIME())
                                    OR (@TakeFrom IS NOT NULL AND Holder LIKE @TakeFrom));
    SET @verdict = CASE WHEN @@ROWCOUNT = 1 THEN N'Go' ELSE N'Busy' END;
END
-- 3.1.66 (release review B, M5): the live idle pass waited for is asked to stop at its next unit -- once per pass (a request
-- made since it started keeps its time)
IF @verdict = N'Wait' AND @idlePass = 1
BEGIN
    UPDATE cfg.InstallState SET Value = N'an update goes first', UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@Holder, 256)
     WHERE Name = N'DataSyncIdleStop' AND UpdatedAt < @idleLast;
    IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'DataSyncIdleStop')
        INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'DataSyncIdleStop', N'an update goes first', LEFT(@Holder, 256));
END
COMMIT;
SELECT @verdict AS Verdict, @runId AS RunId, @runState AS RunState, @runStarted AS RunStartedUtc, @stepJob AS StepJob, @stepState AS StepState,
       @lockHolder AS LockHolder, @lockWhat AS LockWhat, @lockHb AS LockHeartbeatUtc, @idlePass AS IdlePass;
"@
}

function Get-SIUpdaterIdlePassSql {
    <#
        PURE. 3.1.66 (release review B, M5): T-SQL that sets @idlePass (bit) = a LIVE idle pass of the data sync -- its state
        (cfg.InstallState 'DataSyncIdle', engine\pro-data\_shared\SI-DataSyncIdle.ps1) says it started, has not said its end,
        and is inside its window + 60 minutes (a pass that ended without saying so holds nothing longer) -- and @idleLast (its
        start). The run gate and its peek read it.
    #>
    @'
DECLARE @idlePass bit = 0, @idleLast datetime2(0);
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    DECLARE @idleState nvarchar(max) = (SELECT TOP (1) Value FROM cfg.InstallState WHERE Name = N'DataSyncIdle');
    IF ISJSON(@idleState) = 1
    BEGIN
        DECLARE @idleEnd datetime2(0) = TRY_CONVERT(datetime2(0), REPLACE(JSON_VALUE(@idleState, '$.end'), N'Z', N''), 126),
                @idleUntil datetime2(0) = TRY_CONVERT(datetime2(0), REPLACE(JSON_VALUE(@idleState, '$.until'), N'Z', N''), 126);
        SET @idleLast = TRY_CONVERT(datetime2(0), REPLACE(JSON_VALUE(@idleState, '$.last'), N'Z', N''), 126);
        IF @idleLast IS NOT NULL AND (@idleEnd IS NULL OR @idleEnd < @idleLast)
           AND SYSUTCDATETIME() < DATEADD(minute, 60, ISNULL(@idleUntil, DATEADD(minute, 30, @idleLast))) SET @idlePass = 1;
    END
END
'@
}

function Test-SIUpdaterRunGateIdleOnly {
    <# PURE. 3.1.66 (review A delta): is this WAIT (a gate row) ONLY for an idle pass of the data sync -- no run going, no open
       step, IdlePass = 1? #>
    param($Row)
    $v = { param($n) if ($Row -and $Row.ContainsKey($n) -and $null -ne $Row[$n] -and -not ($Row[$n] -is [DBNull])) { $Row[$n] } else { $null } }
    $idle = & $v 'IdlePass'
    if ($null -eq $idle -or -not [bool]$idle) { return $false }
    if (& $v 'StepJob') { return $false }
    $run = & $v 'RunId'; $state = & $v 'RunState'
    -not ($run -and "$state" -notin (Get-SIUpdaterRunGateRule).RunFinished)
}

function Test-SIUpdaterIdlePassRunning {
    <# PURE. 3.1.66 (review A delta): of the data sync job's executions (ARM shape), does one run now (Running / Processing) that
       was started as its IDLE pass (SI_DATASYNC_MODE = idle in its template, engine\pro-data\_shared\SI-DataSyncIdle.ps1)? #>
    param([object[]]$Executions = @())
    foreach ($e in @($Executions | Where-Object { $_ })) {
        $p = $e.properties
        if (-not $p -or "$($p.status)" -notin @('Running', 'Processing') -or -not $p.PSObject.Properties['template'] -or $null -eq $p.template) { continue }
        foreach ($c in @($p.template.containers)) {
            if ($null -eq $c -or -not $c.PSObject.Properties['env']) { continue }
            foreach ($x in @($c.env)) { if ($x -and [string]$x.name -eq 'SI_DATASYNC_MODE' -and ("$($x.value)".Trim().ToLowerInvariant()) -eq 'idle') { return $true } }
        }
    }
    $false
}

function Get-SIUpdaterIdleGoneSql {
    <# PURE. 3.1.66 (review A delta): the idle pass whose record says it runs but that Azure does not list (Invoke-SIUpdaterRunGate
       -IdlePassAlive) is recorded as ended -- end now, outcome 'gone' -- only while its record still names that pass (its end
       not said) and never within 5 minutes of its start (a pass just started may not be listed yet). Answers the rows written. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT 0; RETURN; END
UPDATE cfg.InstallState
   SET Value = JSON_MODIFY(JSON_MODIFY(Value, '$.end', CONVERT(nvarchar(19), SYSUTCDATETIME(), 126) + N'Z'), '$.outcome', N'gone'),
       UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@Holder, 256)
 WHERE Name = N'DataSyncIdle' AND ISJSON(Value) = 1
   AND TRY_CONVERT(datetime2(0), REPLACE(JSON_VALUE(Value, '$.last'), N'Z', N''), 126) < DATEADD(minute, -5, SYSUTCDATETIME())
   AND (JSON_VALUE(Value, '$.end') IS NULL
        OR TRY_CONVERT(datetime2(0), REPLACE(JSON_VALUE(Value, '$.end'), N'Z', N''), 126) < TRY_CONVERT(datetime2(0), REPLACE(JSON_VALUE(Value, '$.last'), N'Z', N''), 126));
SELECT @@ROWCOUNT;
'@
}

function Get-SIUpdaterRunGatePeekSql {
    <#
        PURE. #1493 THE PEEK: the gate's question WITHOUT its claim -- the newest pipeline run and its open steps, read only (no
        lock row made or taken, no transaction, no lock hint). Asked BEFORE the update downloads its release: a run that is
        going defers the update at once, so nothing that could fail (the download, the check of the package) runs while it
        waits. Returns one row: Verdict (Fresh | Wait | Busy | Go), RunId, RunState, RunStartedUtc, StepJob, StepState, LockHolder,
        LockWhat, LockHeartbeatUtc, IdlePass. Go here only means "ask the real gate" (Get-SIUpdaterRunGateSql decides, and takes the install's lock).
        The install's lock is READ too (never taken): a run that has ended but whose runner still works -- it writes the copies the
        CI and asset pages read, which can take hours -- holds the install with a fresh heartbeat = Busy. The real gate's rule: a heartbeat
        older than @StaleMinutes, none, this update's own holder (@Holder) or the index build job (@TakeFrom) holds nothing back.
        3.1.66 (release review B, M5): a live idle pass of the data sync that was already asked to stop is waited for here too
        (it ends at its next unit); one not asked yet = Go -- the real gate asks it (the peek writes nothing).
    #>
    $idle = Get-SIUpdaterIdlePassSql
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowRun') IS NULL
BEGIN
    SELECT N'Fresh' AS Verdict, CAST(NULL AS nvarchar(64)) AS RunId, CAST(NULL AS nvarchar(16)) AS RunState, CAST(NULL AS datetime2) AS RunStartedUtc,
           CAST(NULL AS nvarchar(64)) AS StepJob, CAST(NULL AS nvarchar(16)) AS StepState, CAST(NULL AS nvarchar(128)) AS LockHolder,
           CAST(NULL AS nvarchar(200)) AS LockWhat, CAST(NULL AS datetime2) AS LockHeartbeatUtc, CAST(0 AS bit) AS IdlePass;
    RETURN;
END
$idle
DECLARE @idleAsked bit = CASE WHEN @idlePass = 1 AND EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'DataSyncIdleStop' AND UpdatedAt >= @idleLast) THEN 1 ELSE 0 END;
DECLARE @runId nvarchar(64), @runState nvarchar(16), @runStarted datetime2(0), @stepJob nvarchar(64), @stepState nvarchar(16);
SELECT TOP (1) @runId = FlowRunId, @runState = State, @runStarted = StartedUtc FROM cfg.FlowRun WHERE FlowId = N'daily' ORDER BY StartedUtc DESC;
SELECT TOP (1) @stepJob = s.Job, @stepState = s.State
  FROM cfg.FlowStepRun s JOIN cfg.FlowRun r ON r.FlowRunId = s.FlowRunId
 WHERE s.State IN (N'Starting', N'Running')
   AND (s.FlowRunId = @runId OR r.State IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled'))
 ORDER BY CASE WHEN s.FlowRunId = @runId THEN 0 ELSE 1 END, s.StepOrder;
DECLARE @lockHolder nvarchar(128), @lockWhat nvarchar(200), @lockHb datetime2(0);
IF OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL
    SELECT @lockHolder = Holder, @lockWhat = What, @lockHb = HeartbeatUtc FROM cfg.PipelineLock
     WHERE LockId = N'install' AND Holder IS NOT NULL AND Holder <> @Holder AND HeartbeatUtc >= DATEADD(minute, -@StaleMinutes, SYSUTCDATETIME())
       AND (@TakeFrom IS NULL OR Holder NOT LIKE @TakeFrom);
SELECT CASE WHEN @runId IS NOT NULL AND ISNULL(@runState, N'') NOT IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled') THEN N'Wait'
            WHEN @stepJob IS NOT NULL THEN N'Wait' WHEN @idleAsked = 1 THEN N'Wait' WHEN @lockHolder IS NOT NULL THEN N'Busy' ELSE N'Go' END AS Verdict,
       @runId AS RunId, @runState AS RunState, @runStarted AS RunStartedUtc, @stepJob AS StepJob, @stepState AS StepState,
       @lockHolder AS LockHolder, @lockWhat AS LockWhat, @lockHb AS LockHeartbeatUtc, @idleAsked AS IdlePass;
"@
}

function Invoke-SIUpdaterRunGatePeek {
    <#
        #1493: THE PEEK (Get-SIUpdaterRunGatePeekSql) -- is a pipeline run going? Read only: it never takes or touches the
        install's lock (the real gate, Invoke-SIUpdaterRunGate, still decides before the database step and the roll).
        Returns the gate's shape @{ Go; Verdict = Go | Fresh | Wait | Unreadable; Kind; Reason; RunId; LockTaken ($false);
        Holder }. No store = Go (the real gate decides). The store cannot be read = Unreadable (the update waits, as the
        real gate would), unless -DatabaseMissing says the database is not made yet (Fresh). Never throws.
        No run is going but a live runner holds the install (Busy): asked again for a short while (a wake-up holds it for
        seconds; -BusyRetries / -Sleep, as the real gate), then Wait -- with no RunId, since the run itself has ended.
    #>
    param($Store, [string]$Holder = '', [scriptblock]$DatabaseMissing, [int]$BusyRetries = (Get-SIUpdaterRunGateRule).BusyRetries,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $res = { param($v, $kind, $why, $row) [pscustomobject]@{ Go = ($v -in @('Go', 'Fresh')); Verdict = $v; Kind = $kind; Reason = $why
                                                            RunId = $(if ($row -and $row.ContainsKey('RunId') -and -not ($row['RunId'] -is [DBNull]) -and $null -ne $row['RunId']) { [string]$row['RunId'] } else { '' })
                                                            LockTaken = $false; Holder = $Holder } }
    if (-not $Store -or -not $Store.Invoke) { return (& $res 'Go' '' 'no state store to look at -- the run gate decides' $null) }
    $row = $null
    try {
        for ($i = 0; $i -le [Math]::Max(0, $BusyRetries); $i++) {
            if ($i) { & $Sleep ([int](Get-SIUpdaterRunGateRule).BusyRetrySeconds) }
            $rows = @(& $Store.Invoke (Get-SIUpdaterRunGatePeekSql) ([ordered]@{ Holder = $Holder; StaleMinutes = [int](Get-SIUpdaterRunGateRule).LockStaleMinutes; TakeFrom = [string](Get-SIUpdaterRunGateRule).TakeFrom }) 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
            $row = $rows[0]
            if (-not $row) { throw 'the state store answered no row' }
            if ([string]$row['Verdict'] -ne 'Busy') { break }
        }
    } catch {
        $msg = $_.Exception.Message
        if ($DatabaseMissing) {
            $missing = $false; try { $missing = [bool](& $DatabaseMissing) } catch { $missing = $false }
            if ($missing) { return (& $res 'Fresh' '' 'a new install: its database is not made yet, so no pipeline run can be going' $null) }
        }
        return (& $res 'Unreadable' 'store' ("update waits: the state store could not be read ({0}) -- nothing is downloaded or installed now; it is tried again at the pipeline runner's next wake-up" -f $msg) $null)
    }
    switch ([string]$row['Verdict']) {
        'Fresh' { return (& $res 'Fresh' '' 'a new install: no pipeline run has been recorded yet' $row) }
        'Wait'  { return (& $res 'Wait' 'run' (ConvertTo-SIUpdaterRunGateText -Row $row) $row) }
        'Busy'  { return (& $res 'Wait' 'run' (ConvertTo-SIUpdaterRunGateText -Row $row) $null) }
        default { return (& $res 'Go' '' 'no pipeline run is going -- the run gate decides before anything is changed' $row) }
    }
}

function Invoke-SIUpdaterBeatingSleep {
    <#
        #1493 (c): a wait INSIDE an update that holds the install's lock -- slept in parts of at most -ChunkSeconds (60), the
        lock beaten (-Force) before each part and at the end. A silent wait longer than the lock's 15 minutes (the database
        setup job: up to 25 minutes per run, plus its waits) let the pipeline runner take the lock as stale and start a run
        UNDER the update. A lock this update does not hold is never touched (Invoke-SIUpdaterLockBeat). Never throws.
    #>
    param([int]$Seconds = 0, [string]$What = 'an update step', [int]$ChunkSeconds = 60)
    $chunk = [Math]::Max(1, $ChunkSeconds)
    $left = [Math]::Max(0, $Seconds)
    do {
        try { $null = Invoke-SIUpdaterLockBeat -What $What -Force } catch { }
        $n = [Math]::Min($chunk, $left)
        if ($n -gt 0) { Start-Sleep -Seconds $n }
        $left -= $n
    } while ($left -gt 0)
    try { $null = Invoke-SIUpdaterLockBeat -What $What -Force } catch { }
}

function Get-SIUpdaterRunGateHolder {
    <# The name this update run holds the install's lock under: caj-si-updater:<its execution> (unique per run). #>
    param([hashtable]$Env = @{})
    $x = if ($Env.ContainsKey('CONTAINER_APP_JOB_EXECUTION_NAME')) { "$($Env['CONTAINER_APP_JOB_EXECUTION_NAME'])" } else { "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))" }
    if (-not "$x".Trim()) { $x = [guid]::NewGuid().ToString('n').Substring(0, 12) }
    ('caj-si-updater:{0}' -f "$x".Trim())
}

function ConvertTo-SIUpdaterRunGateText {
    <# PURE. The one plain line of a WAIT. #>
    param($Row)
    $v = { param($n) if ($Row -and $Row.ContainsKey($n) -and $null -ne $Row[$n] -and -not ($Row[$n] -is [DBNull])) { $Row[$n] } else { $null } }
    $run = & $v 'RunId'; $state = & $v 'RunState'; $started = & $v 'RunStartedUtc'; $job = & $v 'StepJob'; $stepState = & $v 'StepState'
    $since = if ($started) { (' since {0:yyyy-MM-dd HH:mm}Z' -f ([datetime]$started)) } else { '' }
    if ($run -and "$state" -notin (Get-SIUpdaterRunGateRule).RunFinished) {
        return ('update waits: run {0} is running{1}{2} -- the update is installed when it has ended, before the next run starts' -f $run, $since, $(if ($job) { (', step {0}' -f $job) } else { '' }))
    }
    if ($job) { return ('update waits: step {0} is still {1} -- the update is installed when it has ended, before the next run starts' -f $job, "$stepState".ToLowerInvariant()) }
    # 3.1.66 (release review B, M5): a live idle pass of the data sync (asked to stop at its next unit)
    $idle = & $v 'IdlePass'
    if ($null -ne $idle -and [bool]$idle) { return 'update waits: the data sync works on earlier collections in idle time and was asked to stop at its next step -- the update is installed when it has ended, before the next run starts' }
    $h = & $v 'LockHolder'; $w = & $v 'LockWhat'
    ('update waits: the pipeline runner holds the install ({0}{1}) -- the update is installed before the next run starts' -f $h, $(if ($w) { ", $w" } else { '' }))
}

function Test-SIUpdaterDatabaseMissing {
    <#
        Is the Pro database not there at all (a brand-new install before its database is made)? ARM: the SQL server whose
        fullyQualifiedDomainName is -Server, then its database -Database -> 404 = missing ($true). Anything that cannot be
        read is NOT missing ($false): only a database Azure says does not exist counts. -Arm { param($Method, $Path) }: the
        test seam (default Invoke-SIUpdaterArm).
        SI #1268 (no standing Reader at the subscription): the server is looked for in the install's resource group
        -ResourceGroup FIRST (the updater's Contributor there covers it); the subscription-wide list only when it is not
        found there (a server in another resource group) -- a refusal of that list reads as 'not missing'.
    #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][string]$SubscriptionId, [scriptblock]$Arm,
          [string]$ResourceGroup = '')
    if (-not $Arm) {
        $Arm = { param($Method, $Path, [switch]$List, [switch]$AllowNotFound)
                 if ($List) { Invoke-SIUpdaterArm -Path $Path -ApiVersion (Get-SIUpdaterRunGateRule).SqlApi -List } else { Invoke-SIUpdaterArm -Path $Path -ApiVersion (Get-SIUpdaterRunGateRule).SqlApi -AllowNotFound } }
    }
    try {
        $match = { param($list) @($list | Where-Object { $_ -and ([string]$_.properties.fullyQualifiedDomainName -ieq $Server -or [string]$_.name -ieq (($Server -split '\.')[0])) })[0] }
        $hit = $null
        if ("$ResourceGroup".Trim()) {
            try { $hit = & $match @(& $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers' -f $SubscriptionId, "$ResourceGroup".Trim()) -List) } catch { $hit = $null }
        }
        if (-not $hit) { $hit = & $match @(& $Arm 'GET' ('/subscriptions/{0}/providers/Microsoft.Sql/servers' -f $SubscriptionId) -List) }
        if (-not $hit) { return $false }
        $db = & $Arm 'GET' ('{0}/databases/{1}' -f [string]$hit.id, $Database) -AllowNotFound
        return ($null -eq $db)
    } catch { return $false }
}

function Get-SIUpdaterStartingRun {
    <#
        PURE. #1150 (an install, 2026-11-07: a scheduled run's runner started 18:00:55, an "update now" a minute later found
        no run recorded yet, took the lock and rolled the jobs under the starting run -- it was cancelled): the executions of
        the pipeline runner (ARM shape) that run now and started within -Minutes -- a run that may be starting and is not in
        the run record yet. An execution started with SI_FLOW_CANCEL=1 is the caller's own cancel of a run (cancelled on
        purpose) and never counts. Returns "name (started HH:mm:ssZ)" strings.
    #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc, [int]$Minutes = 10)
    $styles = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($Executions | Where-Object { $_ })) {
        $p = $e.properties
        if (-not $p -or "$($p.status)" -notin @('Running', 'Processing') -or "$($p.endTime)".Trim()) { continue }
        $d = [datetime]::MinValue
        if (-not [datetime]::TryParse("$($p.startTime)", [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { continue }
        if (($NowUtc.ToUniversalTime() - $d).TotalMinutes -gt $Minutes) { continue }
        $cancel = $false
        try { foreach ($c in @($p.template.containers)) { foreach ($v in @($c.env)) { if ($v -and "$($v.name)" -eq 'SI_FLOW_CANCEL' -and "$($v.value)" -match '^(?i)(1|true|yes)$') { $cancel = $true } } } } catch { }
        if ($cancel) { continue }
        $out.Add(('{0} (started {1:HH:mm:ss}Z)' -f [string]$e.name, $d))
    }
    $out.ToArray()   # (unrolled: the callers wrap it in @(); none = nothing)
}

function Get-SIUpdaterPartitionBuildNotedSql {
    <# PURE. 1 = the move onto the collection partitions noted an index it rebuilds now (the note is made right before the rebuild
       and cleared when it ended; a paused, resumable one is no build that runs; a note older than 24 hours was left by a job that
       is gone). '(inplace-state)' does not say it: it is written when a window has ended. #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NULL BEGIN SELECT 0; RETURN; END
SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.PartitionMove AS m WHERE m.TableName = N'(inplace)' AND m.Note IS NOT NULL AND m.UpdatedAt > DATEADD(hour, -24, SYSUTCDATETIME())
       AND NOT EXISTS (SELECT 1 FROM sys.index_resumable_operations AS o WHERE o.name = m.Note AND o.state_desc = N'PAUSED')) THEN 1 ELSE 0 END;
"@
}

function Wait-SIUpdaterPartitionBuildEnd {
    <#
        3.1.121: the index build job's rebuild of a large table in one go cannot pause; the job stops it when an update waits, and the
        database then undoes it. Nothing of the update starts beside it (a schema change on that table would wait for it without
        an end): asked every BuildEndPoll seconds, at most BuildEndSeconds. Returns @{ Live ($true = it still lives); Seconds; Note }.
        Not readable 3 times in a row = the move's own record decides (sidata.PartitionMove '(inplace)': the index is noted right
        before its rebuild starts and taken away when it ended): one noted in the last 24 hours that is no paused build = wait as
        above; none = the update goes on and says so (Note, and the log); not readable either = Unreadable $true: the gate counts
        such runs (Step-SIUpdaterBuildUnread). Never throws.
    #>
    param([Parameter(Mandatory)]$Store, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $rule = Get-SIUpdaterRunGateRule
    $poll = [int]$rule.BuildEndPoll; $n = 0; $bad = 0; $why = ''
    $say = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog ('run gate: ' + $m) } }
    while ($true) {
        $live = $true; $a = 0
        try { $v = & $Store.Invoke "SELECT APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session');" @{} 'scalar'; $live = ([int]::TryParse("$v", [ref]$a) -and $a -eq 0); $bad = 0 }
        catch { $bad++; $why = ("$($_.Exception.Message)" -split "`n")[0]; & $say ('whether a rebuild of a large table''s index still runs could not be read ({0}) -- asked again' -f $why) }
        if ($bad -ge 3) {
            $noted = 0; $unread = $false; $note = 'no such rebuild is recorded as started'
            try { $noted = [int](& $Store.Invoke (Get-SIUpdaterPartitionBuildNotedSql) @{} 'scalar') } catch { $noted = 0; $unread = $true; $note = 'the move''s own record could not be read either ({0})' -f ("$($_.Exception.Message)" -split "`n")[0] }
            if ($noted -ne 1) {
                $note = 'whether a rebuild of a large table''s index still runs could not be read ({0}); {1}{2}' -f $why, $note, $(if ($unread) { '' } else { ' -- the update goes on' })
                & $say $note
                return [pscustomobject]@{ Live = $false; Seconds = $n * $poll; Note = $note; Unreadable = $unread }
            }
        }
        if (-not $live -or ($n * $poll) -ge [int]$rule.BuildEndSeconds) { return [pscustomobject]@{ Live = $live; Seconds = $n * $poll; Note = ''; Unreadable = $false } }
        if ($n -eq 0 -and -not $bad) { & $say 'a rebuild of a large table''s index is being stopped for this update -- waiting until the database has undone it' }
        $n++; & $Sleep $poll
    }
}

function Step-SIUpdaterBuildUnread {
    <#
        3.1.121: neither the lock of a large table's rebuild nor the move's record could be read. The runs in a row that found it so are
        counted where the database is not needed: the updater's own state in the Key Vault (SI-Update-State, buildUnreadRuns). One run
        counts once, however often it asks, and a run less than BuildUnreadMinutes after the last one counted is not counted (Counted $false;
        it waits like that one). Runs 1 to 3 wait, run 4 goes on (BuildUnreadRuns): a right that is missing never keeps
        updates away for good. -Readable: it was read -- back to 0 ($global:SI_UpdaterBuildUnread; the update client saves it).
        The state not readable or not writable = the count is not known = wait (Error says so). -NowUtc: tests.
        -Vault @{ Read = { param($Name) }; Write = { param($Name, $Value) } } (default: the updater's Key Vault). Returns @{ Runs; Counted; Error }.
    #>
    param([switch]$Readable, [hashtable]$Vault, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($Readable) { $global:SI_UpdaterBuildUnread = 0; $global:SI_UpdaterBuildUnreadUtc = $null; return [pscustomobject]@{ Runs = 0; Counted = $false; Error = '' } }
    if ([int]$global:SI_UpdaterBuildUnread -gt 0) { return [pscustomobject]@{ Runs = [int]$global:SI_UpdaterBuildUnread; Counted = $false; Error = '' } }
    try {
        if (-not $Vault) {
            $kv = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_KEY_VAULT'))".Trim()
            if (-not $kv) { throw 'the updater job names no Key Vault' }
            if (-not (Get-Command -Name New-SIInvardiaUpdateSeams -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Find-SIUpdaterInvardiaRoot), 'engine', '_shared', 'SI-InvardiaUpdate.ps1')) }
            $vs = New-SIInvardiaUpdateSeams -VaultName $kv -Mode Rest
            $Vault = @{ Read = $vs.ReadSecret; Write = $vs.WriteSecret }
        }
        if (-not (Get-Command -Name ConvertFrom-SIInvardiaUpdateState -ErrorAction SilentlyContinue)) {   # (asked before the update client is loaded)
            . ([IO.Path]::Combine((Find-SIUpdaterInvardiaRoot), 'engine', '_shared', 'SI-InvardiaUpdate.ps1'))
        }
        $text = [string](& $Vault.Read 'SI-Update-State')
        if ($text.Trim()) { $null = ConvertFrom-Json -InputObject $text -ErrorAction Stop }   # (one that is no JSON is never written over)
        $st = ConvertFrom-SIInvardiaUpdateState -Json $text
        $had = if ($null -ne $global:SI_UpdaterBuildUnread) { 0 } else { [int]$st.buildUnreadRuns }
        $at = if ($had -gt 0 -and $st.buildUnreadUtc) { ([datetime]$st.buildUnreadUtc).ToUniversalTime() } else { $null }
        $age = if ($at) { ($NowUtc.ToUniversalTime() - $at).TotalMinutes } else { -1 }   # (a time in the future = counted now)
        $counted = -not ($age -ge 0 -and $age -lt [int](Get-SIUpdaterRunGateRule).BuildUnreadMinutes)
        $runs = $had
        if ($counted) {
            $runs = [Math]::Min(99, 1 + $had); $at = $NowUtc.ToUniversalTime()
            $st.buildUnreadRuns = $runs; $st.buildUnreadUtc = $at
            $null = & $Vault.Write 'SI-Update-State' (ConvertTo-SIInvardiaUpdateStateJson -State $st)
        }
        $global:SI_UpdaterBuildUnreadUtc = $at; $global:SI_UpdaterBuildUnread = $runs
        [pscustomobject]@{ Runs = $runs; Counted = $counted; Error = '' }
    } catch { [pscustomobject]@{ Runs = 0; Counted = $false; Error = ("$($_.Exception.Message)" -split "`n")[0] } }
}

function Invoke-SIUpdaterRunGate {
    <#
        THE GATE. Returns @{ Go; Verdict = Go | Fresh | Wait | Unreadable; Kind ('' | run | store); Reason; RunId; LockTaken;
        Holder }. -Store: the Pro database ($null = none configured: then the SI jobs' executions decide, -BusyJobs).
        -Sleep: the test seam for the short wait on a runner's wake-up. Never throws.
    #>
    param($Store, [Parameter(Mandatory)][string]$Holder, [string]$What = 'an update of SecurityInsight', [string]$SubscriptionId = '',
          [scriptblock]$BusyJobs, [scriptblock]$DatabaseMissing, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$BusyRetries = (Get-SIUpdaterRunGateRule).BusyRetries,
          # #1111: the holders whose lock is TAKEN, never waited for (default: the index build job -- the update goes first);
          # '' = none (the index build job itself)
          [AllowEmptyString()][string]$TakeFrom = (Get-SIUpdaterRunGateRule).TakeFrom,
          # #1150: { } -> the pipeline runner's executions that started minutes ago and still run (Get-SIUpdaterStartingRun);
          # given for an "update now" start: such a run may be starting and not be recorded yet -- asked again for a short
          # while (a wake-up that runs nothing ends in seconds), then WAIT. $null = not asked (every other start).
          [scriptblock]$StartingRun,
          # 3.1.66 (review A delta): { } -> does an idle pass of the data sync run now (Azure's list of the data sync job's
          # executions, Test-SIUpdaterIdlePassRunning): $true / $false. A WAIT only for an idle pass whose record says it runs
          # is confirmed with it: none runs (a stop, a kill -- the pass could not say its end) = its end is recorded ('gone') and
          # the gate asks once more; not read (it throws) = WAIT. $null = not asked.
          [scriptblock]$IdlePassAlive,
          # 3.1.121: the Key Vault seam of the count of unreadable runs (tests; Step-SIUpdaterBuildUnread)
          [hashtable]$BuildUnreadVault)
    $res = { param($v, $kind, $why, $row, [bool]$lock) [pscustomobject]@{ Go = ($v -in @('Go', 'Fresh')); Verdict = $v; Kind = $kind; Reason = $why
                                                                       RunId = $(if ($row -and $row.ContainsKey('RunId') -and -not ($row['RunId'] -is [DBNull])) { [string]$row['RunId'] } else { '' })
                                                                       LockTaken = $lock; Holder = $Holder } }
    if ($StartingRun) {
        $seen = @()
        for ($i = 0; $i -le $BusyRetries; $i++) {
            $seen = @(); try { $seen = @(& $StartingRun | Where-Object { $_ }) } catch { $seen = @() }
            if (-not $seen.Count) { break }
            if ($i -lt $BusyRetries) { & $Sleep ([int](Get-SIUpdaterRunGateRule).BusyRetrySeconds) }
        }
        if ($seen.Count) {
            return (& $res 'Wait' 'run' ('update waits: a pipeline run is starting (the pipeline runner {0} started minutes ago and still runs) -- the update is installed when it has ended, before the next run starts' -f ($seen -join ', ')) $null $false)
        }
    }
    if (-not $Store) {
        # no state store configured: the SI jobs' executions decide (an install without a Pro database)
        $busy = @(); $err = ''
        if ($BusyJobs) { try { $busy = @(& $BusyJobs | Where-Object { $_ }) } catch { $err = $_.Exception.Message } }
        if ($err) { return (& $res 'Unreadable' 'store' ("update waits: whether an SI job runs could not be read ({0}) -- nothing is installed now; it is tried again" -f $err) $null $false) }
        if ($busy.Count) { return (& $res 'Wait' 'run' ("update waits: {0} is running -- the update is installed when it has ended" -f ($busy -join ', ')) $null $false) }
        return (& $res 'Go' '' 'no SI job runs (this install has no state store; its jobs were read)' $null $false)
    }
    $sql = Get-SIUpdaterRunGateSql
    $attempt = 0
    $idleAsked = $false; $goneNote = ''
    while ($true) {
        $attempt++
        $row = $null
        try {
            $rows = @(& $Store.Invoke $sql ([ordered]@{ Holder = $Holder; What2 = $What; StaleMinutes = [int](Get-SIUpdaterRunGateRule).LockStaleMinutes; TakeFrom = $(if ("$TakeFrom".Trim()) { "$TakeFrom".Trim() } else { $null }) }) 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
            $row = $rows[0]
            if (-not $row) { throw 'the state store answered no row' }
        } catch {
            $msg = $_.Exception.Message
            if ($DatabaseMissing) {
                $missing = $false; try { $missing = [bool](& $DatabaseMissing) } catch { $missing = $false }
                if ($missing) { return (& $res 'Fresh' '' 'a new install: its database is not made yet, so no pipeline run can be going' $null $false) }
            }
            return (& $res 'Unreadable' 'store' ("update waits: the state store could not be read ({0}) -- nothing is installed now; it is tried again at the pipeline runner's next wake-up" -f $msg) $null $false)
        }
        $verdict = [string]$row['Verdict']
        switch ($verdict) {
            'Fresh' { return (& $res 'Fresh' '' 'a new install: no pipeline run has been recorded yet (the state store has no run table yet)' $row $false) }
            'Go'    {
                # 3.1.121: the lock is held now; a rebuild that cannot pause is waited for until it has ended (not by the index build
                # job itself: it holds that build's own lock)
                if ("$Holder" -notlike 'caj-si-index-build:*') {
                    $be = Wait-SIUpdaterPartitionBuildEnd -Store $Store -Sleep $Sleep
                    if ($be.Live) {
                        $null = Exit-SIUpdaterRunGate -Store $Store -Holder $Holder
                        return (& $res 'Wait' 'run' ('update waits: the database still runs or undoes the rebuild of a large table''s index after {0} min -- nothing was changed; the update is installed when that has ended' -f [int][Math]::Round($be.Seconds / 60.0)) $null $false)
                    }
                    if ($be.Unreadable) {
                        $max = [int](Get-SIUpdaterRunGateRule).BuildUnreadRuns
                        $u = Step-SIUpdaterBuildUnread -Vault $BuildUnreadVault
                        if ($u.Error -or $u.Runs -le $max) {
                            $null = Exit-SIUpdaterRunGate -Store $Store -Holder $Holder
                            $how = if ($u.Error) { 'and how many runs found it so could not be read from the Key Vault ({0}): it waits until one of them can be read' -f $u.Error }
                                   else { 'run {0} of {1} in a row that could not read it (counted at most once an hour); it is tried again by itself, and the run after the last of them goes on' -f $u.Runs, $max }
                            return (& $res 'Unreadable' 'store' ('update waits: {0} -- nothing was changed; {1}' -f $be.Note, $how) $null $false)
                        }
                        $be.Note += ' -- the update goes on: {0} runs in a row could not read it' -f $u.Runs
                        if (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue) {
                            Add-SIUpdaterFailureIf 'settings' ('whether a rebuild of a large table''s index still runs could not be read in {0} runs in a row (the lock and the move''s own record): the update went on. Support finds out why' -f $u.Runs) 'si-upd-0834'
                        }
                    } else { $null = Step-SIUpdaterBuildUnread -Readable }
                    if ($be.Note) { $goneNote += $be.Note + '; ' }
                    elseif ($be.Seconds -gt 0) { $goneNote += ('waited {0} s until the rebuild of a large table''s index had ended; ' -f $be.Seconds) }
                }
                return (& $res 'Go' '' ($goneNote + ('no pipeline run is going -- the install''s lock is held by this update ({0})' -f $Holder)) $row $true)
            }
            'Wait'  {
                # review A delta: a WAIT only for an idle pass whose record says it runs -- confirmed from Azure once: none runs =
                # its end is recorded ('gone') and the gate asks again; not read = WAIT
                if (-not $idleAsked -and $IdlePassAlive -and (Test-SIUpdaterRunGateIdleOnly -Row $row)) {
                    $idleAsked = $true
                    $alive = $null; try { $alive = & $IdlePassAlive } catch { $alive = $null }
                    if ($null -ne $alive -and -not [bool]$alive) {
                        $gone = 0; try { $gone = [int](& $Store.Invoke (Get-SIUpdaterIdleGoneSql) ([ordered]@{ Holder = $Holder }) 'scalar') } catch { $gone = 0 }
                        if ($gone -gt 0) { $goneNote = 'the data sync''s idle pass its record said runs is not running (stopped or killed) -- recorded as ended; '; continue }
                    }
                }
                return (& $res 'Wait' 'run' (ConvertTo-SIUpdaterRunGateText -Row $row) $row $false)
            }
            default {
                # Busy: a runner holds the lock and runs nothing (a wake-up, seconds) -- asked again for a short while
                if ($attempt -le $BusyRetries) { & $Sleep ([int](Get-SIUpdaterRunGateRule).BusyRetrySeconds); continue }
                # (no RunId: the last run has ended, its runner still holds the install)
                return (& $res 'Wait' 'run' (ConvertTo-SIUpdaterRunGateText -Row $row) $null $false)
            }
        }
    }
}

function Update-SIUpdaterRunGateBeat {
    <# The lock's heartbeat, while this update holds it (a runner takes over a lock 15 minutes old). Never throws. #>
    param($Store, [string]$Holder, [string]$What = 'an update of SecurityInsight')
    if (-not $Store -or -not $Holder) { return $false }
    try { $null = & $Store.Invoke "IF OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL UPDATE cfg.PipelineLock SET HeartbeatUtc = SYSUTCDATETIME(), What = @What WHERE LockId = N'install' AND Holder = @Holder;" ([ordered]@{ Holder = $Holder; What = $What }) 'nonquery'; $true } catch { $false }
}

function Exit-SIUpdaterRunGate {
    <# The lock is released at the end of the update run (only when this run holds it). Never throws. #>
    param($Store, [string]$Holder)
    if (-not $Store -or -not $Holder) { return $false }
    try { $null = & $Store.Invoke "IF OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL UPDATE cfg.PipelineLock SET Holder = NULL, What = NULL, FlowRunId = NULL, HeartbeatUtc = NULL WHERE LockId = N'install' AND Holder = @Holder;" ([ordered]@{ Holder = $Holder }) 'nonquery'; $true } catch { $false }
}

# ---- the hand-over to the pipeline runner: the tag si-update-waits on the updater job ---------------------------------
function ConvertTo-SIUpdateWaitsTag {
    <# PURE. The tag value: <sinceUtc>|<setUtc>|<kind>|<reason> (at most 256 characters; '|' never in the reason). #>
    param([Parameter(Mandatory)][datetime]$SinceUtc, [Parameter(Mandatory)][datetime]$SetUtc, [Parameter(Mandatory)][ValidateSet('run', 'store')][string]$Kind, [string]$Reason = '')
    $f = 'yyyy-MM-ddTHH:mm:ssZ'
    $head = '{0}|{1}|{2}|' -f $SinceUtc.ToUniversalTime().ToString($f, [Globalization.CultureInfo]::InvariantCulture), $SetUtc.ToUniversalTime().ToString($f, [Globalization.CultureInfo]::InvariantCulture), $Kind
    $why = ("$Reason" -replace '\|', '/' -replace '[\r\n]+', ' ').Trim()
    $room = 256 - $head.Length
    if ($why.Length -gt $room) { $why = $why.Substring(0, [Math]::Max(0, $room - 3)) + '...' }
    $head + $why
}

function ConvertFrom-SIUpdateWaitsTag {
    <# PURE. The tag value -> @{ SinceUtc; SetUtc; Kind; Reason }, or $null (empty / not this shape). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return $null }
    $p = "$Value".Split('|', 4)
    if ($p.Count -lt 3 -or $p[2] -notin @('run', 'store')) { return $null }
    $t = { param($s) $d = [datetime]::MinValue; if ([datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $d } else { $null } }
    $since = & $t $p[0]; $set = & $t $p[1]
    if (-not $since -or -not $set) { return $null }
    [pscustomobject]@{ SinceUtc = $since; SetUtc = $set; Kind = $p[2]; Reason = $(if ($p.Count -ge 4) { $p[3] } else { '' }) }
}

function Read-SIUpdaterWaitsTag {
    <# The tag on the updater job now ('' = none). Throws when the job cannot be read. #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$JobName)
    $j = Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $JobName)) -AllowNotFound
    if (-not $j) { return [pscustomobject]@{ Value = ''; JobId = '' } }
    $v = ''; if ($j.tags -and $j.tags.PSObject.Properties[(Get-SIUpdaterRunGateRule).Tag]) { $v = [string]$j.tags.((Get-SIUpdaterRunGateRule).Tag) }
    [pscustomobject]@{ Value = $v; JobId = [string]$j.id }
}

function Write-SIUpdaterWaitsTag {
    <# The tag set ('' = cleared) -- a merge of this one tag, no new job revision. Never throws. #>
    param([Parameter(Mandatory)][string]$JobId, [AllowEmptyString()][string]$Value, [string]$SubscriptionId = '')
    if (-not $JobId) { return $false }
    try { Update-SIUpdaterTags -ResourceId $JobId -Tags @{ (Get-SIUpdaterRunGateRule).Tag = "$Value" }; $true }
    catch { Write-UpdLog ("WARNING: the update's wait could not be handed to the pipeline runner (tag {0}): {1}" -f (Get-SIUpdaterRunGateRule).Tag, $_.Exception.Message); $false }
}

# ---- the second update (the update steps a release brings run on the update AFTER the one that installs it) ------------
function Start-SIUpdaterSecondPass {
    <#
        After an update that installed a release AND moved the updater onto that release's image: the updater's own job is
        started once more (SI_UPDATER_MODE = second-pass), so the release's own update steps run at once -- while the
        pipeline still starts nothing (an updater execution is running) -- instead of at the next nightly update, which on a
        busy install would find a run going. -Arm { param($Method, $Path, $Body) }: the test seam. Returns the line. Never throws.
        #1262 -Mode: 'post-roll' (what an update of this code starts: only the post-roll steps, in the release's own code --
        no image roll, no further run; Invoke-SIUpdaterPostRollRun) or 'second-pass' (the whole update once more, what the
        updater before 3.1.25 started; still honoured). A post-roll run itself never calls this.
    #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$JobName, [scriptblock]$Arm,
          [ValidateSet('post-roll', 'second-pass')][string]$Mode = 'post-roll')
    $what = if ($Mode -eq 'post-roll') { 'post-roll run' } else { 'second update' }
    $does = if ($Mode -eq 'post-roll') { 'this release''s post-roll steps in its own code' } else { 'this release''s update steps' }
    try {
        if (-not (Get-Command -Name New-SIUpdateNowStartTemplate -ErrorAction SilentlyContinue)) { return ('{0}: not started (this image has no start template) -- the next update runs {1}' -f $what, $does) }
        $path = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $JobName)
        $job = if ($Arm) { & $Arm 'GET' $path $null } else { Invoke-SIUpdaterArm -Path $path }
        $body = New-SIUpdateNowStartTemplate -Job $job -Mode $Mode
        $r = if ($Arm) { & $Arm 'POST' ($path + '/start') $body } else { Invoke-SIUpdaterArm -Method POST -Path ($path + '/start') -Body $body }
        ('{0}: started ({1}) -- it runs {2} once this run has ended' -f $what, $(if ($r -and $r.PSObject.Properties['name']) { [string]$r.name } else { 'an execution' }), $does)
    } catch { ('{0}: could not be started ({1}) -- the next update runs {2}' -f $what, $_.Exception.Message, $does) }
}

function Wait-SIUpdaterPreviousEnded {
    <#
        The second update waits for the update that started it to end (its execution is still finishing). No time limit of
        its own: the job's run limit ends it. -Executions { } -> the updater job's executions (ARM shape); -Self: this
        execution's name. Returns the line.
    #>
    param([Parameter(Mandatory)][scriptblock]$Executions, [string]$Self = '', [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$PollSeconds = 15)
    $n = 0
    while ($true) {
        $others = @()
        try { $others = @(& $Executions | Where-Object { $_ -and [string]$_.name -ne $Self }) } catch { return ('second update: the update before it could not be read ({0}) -- going on' -f $_.Exception.Message) }
        $running = if (Get-Command -Name Test-SIUpdateNowUpdaterRunning -ErrorAction SilentlyContinue) { Test-SIUpdateNowUpdaterRunning -Executions $others -NowUtc ([datetime]::UtcNow) }
                   else { @($others | Where-Object { "$($_.properties.status)" -in @('Running', 'Processing') } | ForEach-Object { [string]$_.name })[0] }
        if (-not $running) { return $(if ($n) { 'second update: the update before it has ended' } else { 'second update: no other update runs' }) }
        $n++
        & $Sleep $PollSeconds
    }
}

# ---- #911: two hourly updates never overlap ------------------------------------------------------------------------------
# Live 2026-10-27 (a large install): the 17:30Z execution started while the 16:30Z one still ran; its web-app roll got HTTP
# 409 ContainerAppOperationInProgress and the post-roll check said "the engine jobs run X, but the web app was NOT updated"
# (a customer ticket). An update execution now STEPS ASIDE at once when an EARLIER execution of its own job still runs.
function Select-SIUpdaterEarlierRunning {
    <#
        PURE. The EARLIER execution of the updater job that is still running, or $null. -Executions: the job's executions (ARM
        shape: name, properties.status / startTime / endTime); -Self: this execution's name. Running / Processing with no
        endTime, started within the job's run limit (an older Running one is a leftover -- Test-SIUpdateNowUpdaterRunning's
        rule), and started BEFORE this execution (same second: the lower name is the earlier -- of two at once, exactly one
        goes on). Without -Self (a hand run) every other running execution is earlier. @{ Name; StartedUtc }.
    #>
    param([object[]]$Executions = @(), [string]$Self = '', [Parameter(Mandatory)][datetime]$NowUtc, [int]$RunLimitSeconds = 0)
    $limit = if ($RunLimitSeconds -gt 0) { $RunLimitSeconds + 900 } else { 6 * 3600 }
    $start = { param($e) $p = if ($e.PSObject.Properties['properties']) { $e.properties } else { $e }
               try { if ($p.PSObject.Properties['startTime'] -and "$($p.startTime)".Trim()) { return [datetime]::Parse([string]$p.startTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } } catch { }
               $null }
    $mine = $null
    if ("$Self".Trim()) { $me = @($Executions | Where-Object { $_ -and [string]$_.name -eq $Self })[0]; if ($me) { $mine = & $start $me } }
    $best = $null
    foreach ($e in @($Executions)) {
        if ($null -eq $e -or ("$Self".Trim() -and [string]$e.name -eq $Self)) { continue }
        $p = if ($e.PSObject.Properties['properties']) { $e.properties } else { $e }
        if ([string]$p.status -notin @('Running', 'Processing')) { continue }
        if ($p.PSObject.Properties['endTime'] -and "$($p.endTime)".Trim()) { continue }
        $s = & $start $e
        if ($s -and ($NowUtc.ToUniversalTime() - $s).TotalSeconds -gt $limit) { continue }
        if ($mine -and $s) {
            if ($s -gt $mine) { continue }
            if ($s -eq $mine -and [string]::CompareOrdinal([string]$e.name, [string]$Self) -gt 0) { continue }
        }
        if (-not $best -or ($s -and $best.StartedUtc -and $s -lt $best.StartedUtc)) { $best = [pscustomobject]@{ Name = [string]$e.name; StartedUtc = $s } }
    }
    $best
}

function Select-SIUpdaterEarlierLiveness {
    <#
        PURE. NO FRESH BEAT = DEAD (engine/_shared/SI-ExecutionLiveness.ps1) for the step-aside: of the EARLIER running
        executions of the updater job (the same "earlier" as Select-SIUpdaterEarlierRunning: started before this one; the same
        second: the lower name), which are DEAD (no beat on the install lock or the update's own lock for 15 minutes; never a
        beat and started more than 30 minutes ago) and which LIVE one this update steps aside for (the earliest; a live one
        past the run limit -- 6 h without -RunLimitSeconds -- is a leftover, as before). -LocksKnown $false: the old rule
        (Select-SIUpdaterEarlierRunning; nothing is dead). Returns @{ Earlier = @{ Name; StartedUtc } or $null; Dead = @() }.
    #>
    param([object[]]$Executions = @(), [string]$Self = '', [Parameter(Mandatory)][datetime]$NowUtc, [int]$RunLimitSeconds = 0,
          [object[]]$Locks = @(), [bool]$LocksKnown = $false, [System.Collections.IDictionary]$Stopped)
    if (-not $LocksKnown -or -not (Get-Command -Name Select-SIExecutionLiveness -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Earlier = (Select-SIUpdaterEarlierRunning -Executions $Executions -Self $Self -NowUtc $NowUtc -RunLimitSeconds $RunLimitSeconds); Dead = @() }
    }
    $limit = if ($RunLimitSeconds -gt 0) { $RunLimitSeconds + 900 } else { 6 * 3600 }
    $mine = $null
    if ("$Self".Trim()) { $me = @($Executions | Where-Object { $_ -and [string]$_.name -eq $Self })[0]; if ($me) { $mine = Get-SIExecutionStartUtc $me } }
    $earlier = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Executions | Where-Object { $_ })) {
        if ("$Self".Trim() -and [string]$e.name -eq $Self) { continue }
        $s = Get-SIExecutionStartUtc $e
        if ($mine -and $s) {
            if ($s -gt $mine) { continue }
            if ($s -eq $mine -and [string]::CompareOrdinal([string]$e.name, [string]$Self) -gt 0) { continue }
        }
        $earlier.Add($e)
    }
    $sel = Select-SIExecutionLiveness -Executions $earlier.ToArray() -Self $Self -Kind updater -Locks $Locks -LocksKnown $true -NowUtc $NowUtc -Stopped $Stopped
    $best = $null
    foreach ($lv in @($sel.Live)) {
        if ($lv.StartedUtc -and ($NowUtc.ToUniversalTime() - $lv.StartedUtc).TotalSeconds -gt $limit) { continue }
        if (-not $best -or ($lv.StartedUtc -and $best.StartedUtc -and $lv.StartedUtc -lt $best.StartedUtc)) { $best = [pscustomobject]@{ Name = $lv.Name; StartedUtc = $lv.StartedUtc } }
    }
    [pscustomobject]@{ Earlier = $best; Dead = @($sel.Dead) }
}

function Get-SIUpdaterEarlierLiveness {
    <#
        The step-aside under the rule: reads the lock rows (-Store: the Pro database; -Locks / -LocksKnown: the test seam),
        STOPS every dead earlier execution (-Stop { param($Name) }, said with Write-UpdLog, raised to Invardia as the alert
        si.execution.stopped-dead -- -Alert { param($Event) } is the test seam) and answers the execution this update steps
        aside for: a live earlier one, or a dead one that could not be stopped (unless it started more than 6 hours ago --
        never two updates side by side). $null = go on. Lock rows that cannot be read: the old rule.
    #>
    param([object[]]$Executions = @(), [string]$Self = '', [Parameter(Mandatory)][datetime]$NowUtc, [int]$RunLimitSeconds = 0, $Store,
          [object[]]$Locks, $LocksKnown, [Parameter(Mandatory)][scriptblock]$Stop, [scriptblock]$Alert, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-UpdLog $(if ($l -eq 'WARN') { 'WARNING: ' + $m } else { $m }) } }
    $known = $false; $rows = @()
    if ($null -ne $LocksKnown) { $known = [bool]$LocksKnown; $rows = @($Locks) }
    elseif ($Store -and $Store.Invoke -and (Get-Command -Name Read-SIExecutionLocks -ErrorAction SilentlyContinue)) {
        try { $lr = Read-SIExecutionLocks -Store (New-SIExecutionLockStore -Invoke $Store.Invoke); $known = [bool]$lr.Known; $rows = @($lr.Rows) }
        catch { & $Log 'INFO' ('whether an earlier update still works could not be read ({0}) -- a running one is waited for as before' -f $_.Exception.Message) }
    }
    if ($null -eq $global:SI_ExecutionStopped) { $global:SI_ExecutionStopped = @{} }
    $sel = Select-SIUpdaterEarlierLiveness -Executions $Executions -Self $Self -NowUtc $NowUtc -RunLimitSeconds $RunLimitSeconds -Locks $rows -LocksKnown $known -Stopped $global:SI_ExecutionStopped
    if (-not @($sel.Dead).Count) { return $sel.Earlier }
    if (-not $Alert) { $Alert = { param($ev) $null = Send-SIExecutionStoppedAlert -Event $ev } }
    $st = Invoke-SIExecutionDeadStop -Dead @($sel.Dead) -Stop $Stop -Log $Log -Alert $Alert -OthersLive ([bool]$sel.Earlier) -Stopped $global:SI_ExecutionStopped -NowUtc $NowUtc
    if ($sel.Earlier) { return $sel.Earlier }
    $b = @($st.Blocking)[0]
    if ($b) { return [pscustomobject]@{ Name = $b.Name; StartedUtc = $b.StartedUtc } }
    $null
}

function Get-SIUpdaterStepAsideText {
    <# PURE. #911: the one line of an update that steps aside for an earlier one. #>
    param([Parameter(Mandatory)]$Earlier)
    ('update steps aside: the earlier update {0}{1} is still running -- this one changes nothing and ends (the next hourly update goes on as usual)' -f $Earlier.Name, $(if ($Earlier.StartedUtc) { (' (started {0:yyyy-MM-dd HH:mm}Z)' -f ([datetime]$Earlier.StartedUtc)) } else { '' }))
}

# ---- #911 (d): the update beats the install's lock at every step -----------------------------------------------------------
# Live 2026-10-27: the later update held cfg.PipelineLock 'install' with a heartbeat never beaten after 17:33Z while a step ran
# silently for an hour. The gate registers the lock it took; every step of the update -- the updater's own and the release's
# setup\Invoke-SIContainerUpdate.ps1 (its Step function) -- beats it through Invoke-SIUpdaterLockBeat.
function Register-SIUpdaterLockBeat {
    <# The lock this update holds, for Invoke-SIUpdaterLockBeat. -Beat { param($Holder, $What) } is the test seam (default
       Update-SIUpdaterRunGateBeat on -Store). #>
    param($Store, [Parameter(Mandatory)][string]$Holder, [scriptblock]$Beat, [switch]$Real)
    $global:SI_UpdaterLockBeat = [pscustomobject]@{ Store = $Store; Holder = $Holder; Beat = $Beat; Real = [bool]$Real; LastUtc = [datetime]::MinValue; Beats = 0 }
}

function Unregister-SIUpdaterLockBeat { $global:SI_UpdaterLockBeat = $null; $global:SI_UpdaterDbWindow = $false }

function Register-SIUpdaterExecutionBeat {
    <#
        NO FRESH BEAT = DEAD (d): the update's OWN sign of life -- the 'updater' row of the lock table (Holder
        caj-si-updater:<execution>), taken at once (free, stale 15 minutes, or its own) and then beaten by
        Invoke-SIUpdaterLockBeat (every log line, at most once a minute). -Beat { param($Holder, $What) } is the test seam.
        Never throws; $true when taken.
    #>
    # -Busy (#1406 review): the OTHER executions of the updater job Azure still runs -- a row one of them holds is never taken
    # over (a QUIET update keeps its sign of life), even when its beat is 15 minutes old
    param($Store, [Parameter(Mandatory)][string]$Holder, [scriptblock]$Beat, [string[]]$Busy = @())
    if (-not $Beat -and -not (Get-Command -Name Enter-SIExecutionLock -ErrorAction SilentlyContinue)) { return $false }
    $lockStore = if ($Beat) { $null } elseif ($Store -and $Store.Invoke) { New-SIExecutionLockStore -Invoke $Store.Invoke } else { $null }
    if (-not $Beat -and -not $lockStore) { return $false }
    # Server / Database: where the row lives -- the release's update script beats it from a runspace of its own while one of
    # its database statements runs (setup\_shared\SI-UpdateSqlBeat.ps1), on a connection of its own
    $global:SI_UpdaterExecBeat = [pscustomobject]@{ Store = $lockStore; Holder = $Holder; Beat = $Beat; LastUtc = [datetime]::MinValue; Beats = 0
                                                    Server = $(if ($Store -and $Store.PSObject.Properties['Server']) { [string]$Store.Server } else { '' })
                                                    Database = $(if ($Store -and $Store.PSObject.Properties['Database']) { [string]$Store.Database } else { '' })
                                                    Busy = @($Busy | Where-Object { "$_".Trim() }) }
    $ok = $false
    try { $ok = if ($Beat) { [bool](& $Beat $Holder 'start') } elseif (-not (Test-SIUpdaterRowFreeOfRunning -Store $lockStore -Lock 'updater' -Holder $Holder)) { $false } else { [bool](Enter-SIExecutionLock -Store $lockStore -Lock 'updater' -Holder $Holder -What 'an update of SecurityInsight: start') } } catch { $ok = $false }
    if ($ok) { $global:SI_UpdaterExecBeat.LastUtc = [datetime]::UtcNow; $global:SI_UpdaterExecBeat.Beats = 1 }
    $ok
}

function Test-SIUpdaterRowFreeOfRunning {
    <#
        #1406 (review): $false when the lock row -Lock is held by ANOTHER execution that Azure still runs (the registration's
        Busy names, read before the update registered). No list, or the rows cannot be read: $true (the lock rule only).
        Never throws.
    #>
    param($Store, [string]$Lock, [string]$Holder)
    $x = $global:SI_UpdaterExecBeat
    $busy = @(); if ($x -and $x.PSObject.Properties['Busy']) { $busy = @($x.Busy | Where-Object { "$_".Trim() }) }
    if (-not $Store -or -not $busy.Count -or -not (Get-Command -Name Read-SIExecutionLocks -ErrorAction SilentlyContinue)) { return $true }
    try {
        $row = @((Read-SIExecutionLocks -Store $Store).Rows | Where-Object { $_.LockName -eq $Lock })[0]
        if (-not $row -or -not "$($row.Holder)".Trim() -or [string]$row.Holder -eq $Holder) { return $true }
        foreach ($n in $busy) { if (Test-SIExecutionHolder -Holder ([string]$row.Holder) -Name ([string]$n)) { return $false } }
        $true
    } catch { $true }
}

function Get-SIUpdaterBusyExecutions {
    <# PURE. #1406 (review): the names of the updater job's executions Azure still runs, except -Self (ARM shape in). #>
    param([object[]]$Executions = @(), [string]$Self = '')
    @($Executions | Where-Object { $_ -and [string]$_.name -ne $Self -and (Test-SIExecutionRunning $_) } | ForEach-Object { [string]$_.name })
}

function Unregister-SIUpdaterExecutionBeat {
    <# The update's own sign of life released at the end of the run (only when this run holds it). Never throws.
       #1357: FIRST the end mark of this run (Set-SIExecutionLockEnded, row 'updater-ended'), THEN the row let go -- so there is
       no moment where a still-running (stopping) execution names no row and reads "never reported that it was working". #>
    # #1406: the release script's run beat (setup\_shared\SI-UpdateSqlBeat.ps1) ends first -- nothing beats after the end mark
    # (its functions may be gone with the release script's scope: the record carries its own stop event)
    # (review: the wait is 45 s -- a beat in the middle of its own statements ends first; a beat that is still later never
    # writes after the end mark: its statement checks the mark, setup\_shared\SI-UpdateSqlBeat.ps1)
    $rb = $global:SI_UpdateRunBeat; $global:SI_UpdateRunBeat = $null
    if ($rb -and $rb.PSObject.Properties['Stop'] -and $rb.Stop) { try { [void]$rb.Stop.Set(); [void]$rb.Async.AsyncWaitHandle.WaitOne(45000) } catch { } }
    if ($rb -and $rb.PSObject.Properties['RunRow'] -and $rb.RunRow -and $rb.RunRow.Store) { try { Exit-SIExecutionLock -Store $rb.RunRow.Store -Lock 'updater-run' -Holder ([string]$rb.RunRow.Holder) } catch { } }
    $x = $global:SI_UpdaterExecBeat
    $global:SI_UpdaterExecBeat = $null
    if ($x -and $x.Store -and $x.Holder) {
        if (Get-Command -Name Set-SIExecutionLockEnded -ErrorAction SilentlyContinue) { try { $null = Set-SIExecutionLockEnded -Store $x.Store -Holder $x.Holder } catch { } }
        try { Exit-SIExecutionLock -Store $x.Store -Lock 'updater' -Holder $x.Holder } catch { }
    }
}

function Get-SIUpdaterLockWhat {
    <# PURE. The lock's What for a beat of the step -What (at most 200 characters). #1112: inside the database window
       ($global:SI_UpdaterDbWindow, Set-SIUpdaterDatabaseWindow) it starts with the window's text, whatever the step says --
       so a log line's beat during the schema files never ends the web app's notice early. #>
    param([string]$What = 'an update step')
    $w = if ($global:SI_UpdaterDbWindow) {
        $m = [string](Get-SIUpdaterRunGateRule).WindowWhat
        # UPDATE-NOTICE-1: the release being installed, right after the window's text -- "(to 3.1.74)" -- so the web app's
        # notice can say a feature update or (four parts) a security update of the base images. No version known: as before.
        $tv = "$global:SI_UpdaterDbWindowVersion".Trim()
        if ($tv -match '^[0-9]{1,9}(\.[0-9]{1,9}){2,3}$') { $m = '{0} (to {1})' -f $m, $tv }
        if ("$What".Trim() -and "$What".Trim() -ne 'database schema') { '{0} -- {1}' -f $m, "$What".Trim() } else { $m }
    } else { 'an update of SecurityInsight: {0}' -f $What }
    if ($w.Length -gt 200) { $w = $w.Substring(0, 200) }
    $w
}

function Set-SIUpdaterDatabaseWindow {
    <#
        #1112: the database window opened ($true) / closed ($false) -- called by the schema apply around the files'
        transactions (Invoke-SIProSchemaApply -Window). The install's lock is beaten at once (-Force) with the window's text,
        or, closed, with the step's own; the web app sees it at its next read (seconds). Never throws; $true when beaten.
    #>
    param([Parameter(Mandatory)][bool]$On, [string]$Step = 'database', [string]$Version = '')
    $global:SI_UpdaterDbWindow = $On
    # UPDATE-NOTICE-1: the release's version is carried in the lock's text only while the window is open
    $global:SI_UpdaterDbWindowVersion = if ($On) { "$Version".Trim() } else { '' }
    $what = if ($On) { 'database schema' } else { $Step }
    try { [bool](Invoke-SIUpdaterLockBeat -What $what -Force) } catch { $false }
}

function Invoke-SIUpdaterLockBeat {
    <#
        #911 (d): the install's lock beaten for the step -What, when this update holds it (Register-SIUpdaterLockBeat). At most
        once per -MinSeconds (60) unless -Force; a lock this update does not hold is never touched. Never throws; $true when
        it was beaten.
    #>
    param([string]$What = 'an update step', [int]$MinSeconds = 60, [switch]$Force, $NowUtc)
    $now = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    # the mark that keeps the shared image update away is alive as long as this update is (its time is written again)
    if ($global:SI_UpdaterImageWrites -is [hashtable] -and (Get-Command -Name Update-SIUpdaterImageMark -ErrorAction SilentlyContinue)) { $null = Update-SIUpdaterImageMark }
    # NO FRESH BEAT = DEAD: the update's own sign of life (its 'updater' lock row) is beaten too -- from its first moment,
    # also before (and without) the install lock
    $x = $global:SI_UpdaterExecBeat
    if ($x -and $x.Holder -and ($Force -or ($now - $x.LastUtc).TotalSeconds -ge $MinSeconds)) {
        $xok = $false
        try { $xok = if ($x.Beat) { [bool](& $x.Beat $x.Holder $What) } else { [bool](Update-SIExecutionLockBeat -Store $x.Store -Lock 'updater' -Holder $x.Holder -What (Get-SIUpdaterLockWhat -What $What)) } } catch { $xok = $false }
        if ($xok) { $x.LastUtc = $now; $x.Beats++ }
        # lost it (another update took a stale row): take it again when it is free
        elseif (-not $x.Beat -and $x.Store) { try { if ((Test-SIUpdaterRowFreeOfRunning -Store $x.Store -Lock 'updater' -Holder $x.Holder) -and (Enter-SIExecutionLock -Store $x.Store -Lock 'updater' -Holder $x.Holder -What (Get-SIUpdaterLockWhat -What $What))) { $x.LastUtc = $now; $x.Beats++ } } catch { } }
    }
    $b = $global:SI_UpdaterLockBeat
    if (-not $b -or -not $b.Holder) { return $false }
    if (-not $Force -and ($now - $b.LastUtc).TotalSeconds -lt $MinSeconds) { return $false }
    $ok = $false
    try {
        $w = Get-SIUpdaterLockWhat -What $What
        if ($b.Beat) { $null = & $b.Beat $b.Holder $w; $ok = $true }
        elseif ($b.Real -and $b.Store) { $ok = [bool](Update-SIUpdaterRunGateBeat -Store $b.Store -Holder $b.Holder -What $w) }
    } catch { $ok = $false }
    if ($ok) { $b.LastUtc = $now; $b.Beats++ }
    $ok
}
