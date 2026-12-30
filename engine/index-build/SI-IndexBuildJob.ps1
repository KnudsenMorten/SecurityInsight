#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE INDEX BUILD JOB caj-si-index-build (REQUIREMENTS #1111, owner 2026-11-05: "how to fix the index
    build vs updater. why not split this into 2 jobs, seems like bad design" / "we cannot have env that doesnt upd suddently").

    LIVE 2026-11-05 (a ring 2 install): after the operator stopped a run to update, the pipeline runner's idle wake-up started
    caj-si-updater in its index-build mode every 5 minutes; the stop tool saw "the updater runs already", waited for that
    execution and installed nothing. Each of those runs said "... built now in an idle window (about 1 h 22 min)" and then
    "the install's lock is released" within seconds, with no outcome line. Since then:
      * the index build is THIS job; the updater only updates (it has no index-build mode). Anything that asks "is the
        updater running" sees only updates;
      * THE UPDATE ALWAYS GOES FIRST. Before every step and at every check while it builds (CheckSeconds) the job asks
        whether an update waits (the updater's wait mark si-update-waits) or runs (an execution of the updater job) -- and
        whether it still holds the install's lock (the updater takes a lock held by this job at once, it never waits for
        it). Any of these: a RESUMABLE build is PAUSED (ALTER INDEX ... PAUSE; the row 'paused', resumed in a later idle
        window), a filtered one -- it cannot pause -- is cancelled and waits again; the lock is freed; the job ends;
      * RESUMABLE: an index without a filter is built ONLINE + RESUMABLE with MAX_DURATION = the window's minutes (it pauses
        at the window's end) and a paused one is RESUMED; a filtered index is built only when its estimate fits the window
        (or once after 7 days of waiting), as before;
      * EVERY RUN ENDS WITH ONE OUTCOME LINE, whatever ends it -- INDEX-BUILD outcome=<built|paused|waiting|not-now|nothing|
        failed|stopped> ... -- and a build that ended without an outcome (the execution stopped) sets its row back, so the
        runner's next idle window starts it again and the line says where it stopped. The old updater mode had an outer
        try/finally with no catch around the build: whatever ended it after the start line left through the finally
        ("lock released") only, with no outcome and no row change.

    The job runs SI's own image (container\Start-SIInContainer.ps1, SI_ROLE = index-build -> Invoke-SIIndexBuildJob.ps1) as
    the UPDATER's managed identity -- the identity and database rights the index builds have always had (db_ddladmin for
    CREATE / ALTER INDEX, the rows of cfg.IndexBuild and the install's lock); no new grant. The updater keeps the job present
    on every Pro run (Invoke-SIIndexBuildJobEnsure, read back): new installs and existing ones get it the same way.
    Seams for every outside call; PS 5.1 and 7; no module.
#>

if (-not (Get-Command -Name Get-SIIndexBuildContract -ErrorAction SilentlyContinue)) {
    . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-IndexBuild.ps1'))
}

function Get-SIIndexBuildJobNames {
    <# PURE. The job's fixed names (a function: a caller that dot-sources this file inside a function sees it). #>
    [ordered]@{
        Job       = 'caj-si-index-build'
        Container = 'index-build'
        Role      = 'index-build'
        TagName   = 'si-component'
        TagValue  = 'index-build'
        SpecTag   = 'si-index-build-spec'
        AppApi    = '2025-07-01'
        RunLimit  = 604800      # #1618 JOB-RUN-LIMIT: 7 days (was 24 h) -- the job's run limit: a forced one-time build of a large filtered index runs for hours
    }
}

function Get-SIIndexBuildJobProp {
    <# PURE. A nested property (PSCustomObject or dictionary); $null when any step is missing. #>
    param($Object, [string[]]$Names)
    $o = $Object
    foreach ($n in $Names) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o = $o[$n] } else { return $null }; continue }
        $p = $o.PSObject.Properties[$n]
        if (-not $p) { return $null }
        $o = $p.Value
    }
    $o
}

# =====================================================================================================================
#  THE JOB'S SIDE
# =====================================================================================================================
function Read-SIIndexBuildJobInput {
    <#
        PURE. The job's inputs (its environment; -Env first, then the process). The job carries the install's: SI_INDEXBUILD_SERVER,
        _DATABASE, _MI_CLIENT_ID (the updater's identity), _SUBSCRIPTION_ID, _RESOURCE_GROUP, _UPDATER_JOB. One start carries the
        runner's choice: SI_INDEXBUILD_TABLE / _INDEX (the row), _MINUTES (the window; 0 = no run scheduled), _FORCE (1 = the
        one-time build after 7 days). Returns @{ Ok; Reason; ... ; Request = @{ Table; Index; Minutes; Force } }.
    #>
    param([hashtable]$Env = @{})
    $e = { param($k) if ($Env.ContainsKey($k)) { [string]$Env[$k] } else { [string][Environment]::GetEnvironmentVariable($k) } }
    $no = { param($r) [pscustomobject]@{ Ok = $false; Reason = $r } }
    $server = (& $e 'SI_INDEXBUILD_SERVER').Trim()
    if ($server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{1,253}$') { return (& $no 'SI_INDEXBUILD_SERVER is not a server name') }
    $db = (& $e 'SI_INDEXBUILD_DATABASE').Trim()
    if ($db -notmatch '^[A-Za-z0-9_.-]{1,128}$') { return (& $no 'SI_INDEXBUILD_DATABASE is not a database name') }
    $mi = (& $e 'SI_INDEXBUILD_MI_CLIENT_ID').Trim(); $g = [guid]::Empty
    if ($mi -and -not [guid]::TryParse($mi, [ref]$g)) { return (& $no 'SI_INDEXBUILD_MI_CLIENT_ID is not a client id') }
    $min = 0; [void][int]::TryParse((& $e 'SI_INDEXBUILD_MINUTES').Trim(), [ref]$min)
    $tab = (& $e 'SI_INDEXBUILD_TABLE').Trim(); $ix = (& $e 'SI_INDEXBUILD_INDEX').Trim()
    if (($tab -or $ix) -and -not (Test-SIIndexBuildName -Table $tab -Index $ix)) { $tab = ''; $ix = '' }
    $exec = (& $e 'CONTAINER_APP_JOB_EXECUTION_NAME').Trim()
    $keepN = 0; if (-not [int]::TryParse((& $e 'SI_INDEXBUILD_KEEP').Trim(), [ref]$keepN) -or $keepN -lt 2) { $keepN = 2 }
    # 3.1.83: a start that only CLEARS orphaned paused builds (the data sync's ask): the tables ('schema.table' / 'schema.*', ';'
    # between; anything else is dropped -- default every sidata table) and who asked (said in the lines and on the audit trail)
    $clearTables = @((& $e 'SI_INDEXBUILD_CLEARTABLES').Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z_]\w{0,127}\.(\*|[A-Za-z_]\w{0,127})$' })
    if (-not $clearTables.Count) { $clearTables = @('sidata.*') }
    $clearFor = (& $e 'SI_INDEXBUILD_CLEARFOR').Trim(); if ($clearFor -notmatch '^[A-Za-z0-9 ''._-]{1,60}$') { $clearFor = 'the data sync' }
    [pscustomobject]@{ Ok = $true; Reason = ''; Server = $server; Database = $db; MiClientId = $mi
                       SubscriptionId = (& $e 'SI_INDEXBUILD_SUBSCRIPTION_ID').Trim(); ResourceGroup = (& $e 'SI_INDEXBUILD_RESOURCE_GROUP').Trim()
                       UpdaterJob = $(if ((& $e 'SI_INDEXBUILD_UPDATER_JOB').Trim()) { (& $e 'SI_INDEXBUILD_UPDATER_JOB').Trim() } else { 'caj-si-updater' })
                       Execution = $exec
                       Request = [pscustomobject]@{ Table = $tab; Index = $ix; Minutes = [Math]::Max(0, $min); Force = ((& $e 'SI_INDEXBUILD_FORCE').Trim() -match '^(?i)(1|true|yes|on)$')
                                                    # #1317: the runner's start for the collection partitions (SI_Data_RetireByPartition on) and the keep count
                                                    Partitions = ((& $e 'SI_INDEXBUILD_PARTITIONS').Trim() -match '^(?i)(1|true|yes|on)$')
                                                    # review item 6: a build in the GAP before a run is capped at its minutes, even a forced one
                                                    Cap = ((& $e 'SI_INDEXBUILD_CAP').Trim() -match '^(?i)(1|true|yes|on)$')
                                                    Keep = $keepN
                                                    # #1316 x #1317: the runner's SI_Data_RetireByPartition (not set = ON, the default)
                                                    PartitionSwitch = (Test-SIIndexBuildPartitionSwitch -Value $(if ((& $e 'SI_INDEXBUILD_PARTITIONSWITCH').Trim()) { (& $e 'SI_INDEXBUILD_PARTITIONSWITCH').Trim() } else { $null }))
                                                    # 3.1.83: clear the orphaned paused builds only (SI_INDEXBUILD_CLEAR=1) -- nothing is built
                                                    Clear = ((& $e 'SI_INDEXBUILD_CLEAR').Trim() -match '^(?i)(1|true|yes|on)$'); ClearTables = $clearTables; ClearFor = $clearFor } }
}

# =====================================================================================================================
#  3.1.83 A STOP NEVER LEAVES THE JOB'S BUILD ORPHANED (engine\_shared\SI-IndexBuild.ps1 "A RESUMABLE BUILD LEFT ORPHANED")
# =====================================================================================================================
function Register-SIIndexBuildStopSignal {
    <#
        THE RUNNER'S FACT (2026-12-01, tests\pester\SIv3-PausedRebuildFacts.Tests.ps1): PowerShell on Linux runs NO finally block
        when its process gets SIGTERM -- what a Container Apps execution stop sends -- so the job's way out never ran, its session
        simply ended, SQL Server left the build PAUSED and its row stayed 'building'. Now SIGTERM is taken by a handler that keeps
        the process and raises a flag (the platform still ends it after its grace period); the job sees the flag within a second
        while a build runs (Invoke-SIIndexBuildCommand -StopNow), before a build starts and at every partition range, and leaves
        through its own way: a resumable build PAUSED and RECORDED paused (the next idle window resumes it), anything else set back
        to waiting, the lease and the install's lock released, one outcome line. Returns $true when registered. Never throws (not
        registered = the old behaviour; the data sync's check then finds the row 'building' and has the build aborted).
    #>
    try {
        if (-not ('SecurityInsight.IndexBuild.StopSignal' -as [type])) {
            Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
namespace SecurityInsight.IndexBuild {
    public static class StopSignal {
        public static volatile bool Requested;
        static System.Runtime.InteropServices.PosixSignalRegistration term;
        public static bool Register() {
            if (term == null) {
                term = System.Runtime.InteropServices.PosixSignalRegistration.Create(System.Runtime.InteropServices.PosixSignal.SIGTERM,
                    ctx => { ctx.Cancel = true; Requested = true; });
            }
            return true;
        }
    }
}
'@
        }
        [bool](('SecurityInsight.IndexBuild.StopSignal' -as [type])::Register())
    } catch { $false }
}

function Test-SIIndexBuildClearExecution {
    <# PURE. Review round 2: was -Execution (an ARM execution of the index build job) started ONLY TO CLEAR (its container's
       SI_INDEXBUILD_CLEAR is 1 / true / yes / on)? Two clear runs never block each other through the executions list -- the
       index build's application lock keeps them apart (the second one finds it held: not now). Not readable = $false (it then
       counts as a build, as before). #>
    param($Execution)
    try {
        $p = if ($Execution -and $Execution.PSObject.Properties['properties']) { $Execution.properties } else { $Execution }
        if (-not $p -or -not $p.PSObject.Properties['template'] -or -not $p.template) { return $false }
        foreach ($c in @($p.template.containers)) {
            if (-not $c -or -not $c.PSObject.Properties['env']) { continue }
            foreach ($v in @($c.env)) { if ($v -and [string]$v.name -eq 'SI_INDEXBUILD_CLEAR' -and "$($v.value)".Trim() -match '^(?i)(1|true|yes|on)$') { return $true } }
        }
        $false
    } catch { $false }
}

function Get-SIIndexBuildStopReason {
    <# '' or why the job's execution is being stopped (Register-SIIndexBuildStopSignal's flag). Never throws. #>
    try { $t = 'SecurityInsight.IndexBuild.StopSignal' -as [type]; if ($t -and $t::Requested) { return 'the index build job''s execution was stopped' } } catch { }
    ''
}

function Get-SIResumableAbortSql {
    <# PURE. ONE orphaned build aborted -- only while it is still PAUSED (@T 'schema.table', @I the index; every name quoted
       inside) -- and its partition step count ('(paused-build):<index>') cleared once it is gone. Answers Aborted (1 = this
       statement aborted it), Gone (1 = no resumable operation of it is left), Error (the abort's own message). The ABORT waits
       at most 30 s for its lock (review round 1: a statement time limit of none would wait for ever): error 1222 is its Error,
       the clear run's outcome is then 'failed' and the next ask tries again. #>
    @'
SET NOCOUNT ON;
SET LOCK_TIMEOUT 30000;
DECLARE @a int = 0, @g int = 0, @e nvarchar(2000) = NULL, @s nvarchar(1000);
IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL AND EXISTS (SELECT 1 FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(@T) AND name = @I AND state_desc = N'PAUSED')
BEGIN
    SET @s = N'ALTER INDEX ' + QUOTENAME(@I) + N' ON ' + QUOTENAME(PARSENAME(@T, 2)) + N'.' + QUOTENAME(PARSENAME(@T, 1)) + N' ABORT;';
    BEGIN TRY EXEC (@s); SET @a = 1; END TRY BEGIN CATCH SET @e = CONCAT(N'error ', ERROR_NUMBER(), N': ', ERROR_MESSAGE()); END CATCH
END
SET LOCK_TIMEOUT -1;
IF OBJECT_ID(N'sys.index_resumable_operations') IS NULL OR NOT EXISTS (SELECT 1 FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(@T) AND name = @I) SET @g = 1;
IF @a = 1 AND @g = 1 AND OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL DELETE FROM sidata.PartitionMove WHERE TableName = LEFT(N'(paused-build):' + @I, 128);
SELECT @a AS Aborted, @g AS Gone, @e AS Error;
'@
}

function Get-SIResumableRowResetSql {
    <# PURE. The aborted build's cfg.IndexBuild row back to waiting (only a row the job owned: paused / building), with why --
       the next idle window builds it again. Answers N (rows set back). #>
    "SET NOCOUNT ON; DECLARE @n int = 0; IF OBJECT_ID(N'cfg.IndexBuild') IS NOT NULL BEGIN UPDATE cfg.IndexBuild SET State = N'waiting', Why = LEFT(@Why, 1000), LastEndUtc = SYSUTCDATETIME(), UpdatedUtc = SYSUTCDATETIME(), UpdatedBy = @By WHERE TableName = @T AND IndexName = @I AND State IN (N'paused', N'building'); SET @n = @@ROWCOUNT; END; SELECT @n AS N;"
}

function Get-SIIndexBuildClearMarkSql {
    <# PURE. The clear run's answer for whoever asked it (the data sync reads it): cfg.InstallState 'SI_IndexBuild.Clear' =
       {"at": UTC, "o": outcome, "n": aborted, "w": why} (at most 400 characters). @O, @N, @W. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; DECLARE @v nvarchar(400) = (SELECT CONVERT(nvarchar(33), SYSUTCDATETIME(), 126) AS [at], LEFT(@O, 20) AS o, TRY_CONVERT(int, @N) AS n, LEFT(@W, 180) AS w FOR JSON PATH, WITHOUT_ARRAY_WRAPPER); UPDATE cfg.InstallState SET Value = @v, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-index-build' WHERE Name = N'SI_IndexBuild.Clear'; IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SI_IndexBuild.Clear', @v, NULL, N'caj-si-index-build');"
}

function Write-SIResumableAbortAudit {
    <# ONE audit row for one abort (or a failed one): action indexbuild.paused.abort, the index, its table, its percent, how
       long it was paused, its row's state and the reason (Write-SIAuditEvent, engine\pro-settings\SI-Audit.ps1). $true when
       written; never throws (the caller says a failed write in a WARN line). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Op, [string]$For = 'the data sync', [string]$Outcome = 'ok', [string]$ErrorText = '')
    try {
        if (-not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { return $false }
        $actor = if (Get-Command -Name Get-SIAuditActor -ErrorAction SilentlyContinue) { Get-SIAuditActor -Job 'index build' } else { 'index build' }
        [bool](Write-SIAuditEvent -Invoke $Invoke -Action 'indexbuild.paused.abort' -Actor $actor -ActorSource 'job' -Target ('{0}/{1}' -f $Op.Table, $Op.Index) `
            -Reason ([string]$Op.Reason) -Outcome $Outcome -OutcomeText $ErrorText -Log { param($l, $m) } `
            -After ([ordered]@{ index = [string]$Op.Index; table = [string]$Op.Table; percent = [double]$Op.Percent; pausedMinutes = $Op.AgeMinutes; rowState = [string]$Op.RowState; reason = [string]$Op.Reason; for = $For }))
    } catch { $false }
}

function Invoke-SIResumableOrphanClear {
    <#
        THE ABORT of the orphaned paused builds (SI-IndexBuild.ps1 Get-SIResumableOrphanPlan), as an identity that may (the
        updater's: the index build job). -Tables, -LiveOwner ('' / a reason / $null) as the plan's; -For (who runs once they are
        gone, said in the line and on the audit trail). Each one: aborted only while it is still PAUSED, its row set back to
        waiting, ONE WARN line naming it, and ONE audit row (index, its age, the reason) -- a failed abort too (outcome error).
        Seams: -Ops (Read-SIResumableOps' answer), -ReadRows { } (cfg.IndexBuild; default Read-SIIndexBuildRows), -Audit { param($Op, $Outcome, $Error) } -> $true.
        Returns @{ Known; Aborted (ops); Kept; Failed (@{ Op; Why }); Lines (@{ Level; Text }) }. NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string[]]$Tables = @('sidata.*'), [AllowNull()]$LiveOwner = '', [string]$For = 'the data sync',
          [string]$By = 'caj-si-index-build', $Ops, [scriptblock]$ReadRows, [scriptblock]$Audit)
    $res = [pscustomobject]@{ Known = $false; Aborted = @(); Kept = @(); Failed = @(); Lines = @() }
    $lines = New-Object System.Collections.Generic.List[object]; $ab = New-Object System.Collections.Generic.List[object]; $fl = New-Object System.Collections.Generic.List[object]
    $add = { param($l, $t) $lines.Add([pscustomobject]@{ Level = $l; Text = $t }) }
    try {
        $read = if ($null -ne $Ops) { $Ops } else { Read-SIResumableOps -Invoke $Invoke }
        if (-not $read.Known) { & $add 'WARN' ('whether an index build is left paused could not be read ({0}) -- nothing aborted' -f $read.Why); $res.Lines = $lines.ToArray(); return $res }
        $rws = if ($ReadRows) { & $ReadRows } else { Read-SIIndexBuildRows -Invoke $Invoke }
        $res.Known = $true
        $plan = Get-SIResumableOrphanPlan -Ops $read.Ops -Rows $rws -Tables $Tables -LiveOwner $LiveOwner
        $res.Kept = @($plan.Keep)
        # (3.1.85: the per-build abort is Invoke-SIIndexBuildOrphanAbort -- the index build job's own start aborts its orphans
        # through the same statement, row reset and audit row)
        $one = Invoke-SIIndexBuildOrphanAbort -Invoke $Invoke -Orphans @($plan.Abort) -For $For -By $By -Audit $Audit
        foreach ($x in @($one.Aborted)) { $ab.Add($x) }; foreach ($x in @($one.Failed)) { $fl.Add($x) }; foreach ($x in @($one.Lines)) { $lines.Add($x) }
    } catch { & $add 'WARN' ('the paused index builds could not be cleared ({0})' -f $_.Exception.Message) }
    $res.Aborted = $ab.ToArray(); $res.Failed = $fl.ToArray(); $res.Lines = $lines.ToArray()
    $res
}

function Invoke-SIIndexBuildOrphanAbort {
    <#
        THE ABORT of given paused builds (-Orphans: @{ Table; Index; Percent; AgeMinutes; RowState; Reason }) -- the clear run's
        (Invoke-SIResumableOrphanClear) and, 3.1.85, the index build job's own start (a paused build that SecurityInsight does
        not ship, Get-SIIndexBuildPausedFirst). Each: aborted only while it is still PAUSED (Get-SIResumableAbortSql), its row
        set back to waiting, ONE WARN line naming it, and ONE audit row -- a failed abort too (outcome error). -Audit seam as
        Invoke-SIResumableOrphanClear's. Returns @{ Aborted; Failed (@{ Op; Why }); Lines (@{ Level; Text }) }. NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [object[]]$Orphans = @(), [string]$For = 'the data sync', [string]$By = 'caj-si-index-build', [scriptblock]$Audit)
    $lines = New-Object System.Collections.Generic.List[object]; $ab = New-Object System.Collections.Generic.List[object]; $fl = New-Object System.Collections.Generic.List[object]
    $add = { param($l, $t) $lines.Add([pscustomobject]@{ Level = $l; Text = $t }) }
    # (named apart from -Audit: PowerShell names ignore case, so $audit would REPLACE the parameter and call itself)
    $auditOne = {
        param($o, $outcome, $err)
        $ok = $false
        try { $ok = if ($Audit) { [bool](& $Audit $o $outcome $err) } else { Write-SIResumableAbortAudit -Invoke $Invoke -Op $o -For $For -Outcome $outcome -ErrorText $err } } catch { $ok = $false }
        if (-not $ok) { & $add 'WARN' ('the abort of {0} on {1} could not be written to the audit trail -- this line is its record' -f $o.Index, $o.Table) }
    }
    foreach ($o in @($Orphans | Where-Object { $_ })) {
        $err = ''
        try {
            $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIResumableAbortSql) ([ordered]@{ T = [string]$o.Table; I = [string]$o.Index }) 'reader'))[0]
            $gone = [int](Get-SIIndexRowValue $r 'Gone') -eq 1
            $e = Get-SIIndexRowValue $r 'Error'; $err = if ($null -eq $e -or $e -is [DBNull]) { '' } else { [string]$e }
            if (-not $gone -and -not $err) { $err = 'it is still there' }
        } catch { $err = Format-SIIndexBuildError -Exception $_.Exception }
        if ($err) {
            $fl.Add([pscustomobject]@{ Op = $o; Why = $err })
            & $add 'WARN' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} was left paused ({2:0.##} %) and could not be aborted ({3}) -- the next ask tries again', $o.Index, $o.Table, [double]$o.Percent, $err))
            & $auditOne $o 'error' $err
            continue
        }
        $line = Format-SIResumableAbortLine -Op $o -For $For
        try { $null = & $Invoke (Get-SIResumableRowResetSql) ([ordered]@{ T = [string]$o.Table; I = [string]$o.Index; Why = $line; By = $By }) 'reader' } catch { }
        $ab.Add($o); & $add 'WARN' $line
        & $auditOne $o 'ok' ''
    }
    [pscustomobject]@{ Aborted = $ab.ToArray(); Failed = $fl.ToArray(); Lines = $lines.ToArray() }
}

function Invoke-SIIndexBuildClearRun {
    <#
        3.1.83 ONE run of the job that only CLEARS (SI_INDEXBUILD_CLEAR=1: the data sync found a build that looks orphaned).
        Nothing is built and the install's lock is NOT taken (a pipeline run may hold it -- this is what it waits for). Not now
        when another execution of this job runs (it owns its builds) or the UPDATER runs (its index step resumes paused builds),
        or when that cannot be read. Otherwise the rule is read again here (Invoke-SIResumableOrphanClear) and every ORPHANED
        build on -Request.ClearTables is aborted, each said in one WARN line and written to the audit trail, and the answer
        written for the data sync (cfg.InstallState 'SI_IndexBuild.Clear'). One outcome line:
            INDEX-BUILD outcome=<cleared|nothing|not-now|failed|stopped> index=<the aborted ones | none>
        -Seams: OtherRunning { }, UpdaterRunning { } ('' = none, text = it runs, $null = not known), Ops { }, Rows { },
        Audit { param($Op, $Outcome, $Error) }, Answer { param($Outcome, $N, $Why) }. Returns @{ ExitCode; Outcome; Line; Index }.
    #>
    param([Parameter(Mandatory)]$Store, $Request, [hashtable]$Seams = @{}, [scriptblock]$Log = { param($m) Write-Host $m })
    $siClCtx = [pscustomobject]@{ Outcome = ''; Line = ''; Names = 'none'; N = 0; Cn = $null }
    $say = { param([string]$m) try { $null = & $Log ('index build: ' + $m) } catch { } }
    $seam = { param([string]$n) if ($Seams.ContainsKey($n) -and $Seams[$n]) { $Seams[$n] } else { $null } }
    $end = { param([string]$o, [string]$l) $siClCtx.Outcome = $o; $siClCtx.Line = $l; & $say $l }
    $tables = @(if ($Request -and $Request.PSObject.Properties['ClearTables'] -and @($Request.ClearTables).Count) { @($Request.ClearTables) } else { @('sidata.*') })
    # (review round 2, defence in depth: only tables inside the rule's own -- (Get-SIResumableOrphanContract).Tables; a 'schema.*'
    # entry only when that schema is one of the rule's; nothing left = nothing is aborted)
    $allowed = @((Get-SIResumableOrphanContract).Tables)
    $tables = @($tables | Where-Object {
        $e = "$_".Trim()
        if ($e.EndsWith('.*')) { @($allowed | Where-Object { "$_".Trim() -ieq $e }).Count -gt 0 } else { Test-SIResumableTableIn -Table $e -Tables $allowed }
    })
    $for = if ($Request -and $Request.PSObject.Properties['ClearFor'] -and "$($Request.ClearFor)".Trim()) { "$($Request.ClearFor)".Trim() } else { 'the data sync' }
    try { $null = & {
        # (round 1 review: the STRICT reads -- ClearOtherRunning when the entry gives it: an execution in any state but an end counts)
        $other = $null; try { $o = & $seam 'ClearOtherRunning'; if (-not $o) { $o = & $seam 'OtherRunning' }; $other = if ($o) { $x = & $o; if ($null -eq $x) { $null } else { [string]$x } } else { $null } } catch { $other = $null }
        if ($null -eq $other) { & $end 'not-now' 'not now -- whether another index build runs could not be read; nothing is aborted on a guess'; return }
        if ("$other".Trim()) { & $end 'not-now' ('not now -- another index build runs ({0}); it owns its builds, nothing is aborted' -f $other); return }
        $upd = $null; try { $u = & $seam 'UpdaterRunning'; $upd = if ($u) { & $u } else { $null } } catch { $upd = $null }
        if ($null -eq $upd) { & $end 'not-now' 'not now -- whether the updater runs could not be read; nothing is aborted on a guess'; return }
        if ("$upd".Trim()) { & $end 'not-now' ('not now -- the updater runs ({0}); its index step owns the paused builds, nothing is aborted under it' -f $upd); return }
        # the install's lock held by the index build job with a fresh heartbeat: a build runs (ARM may not list it yet)
        $il = $null; try { $ils = & $seam 'InstallLock'; $il = if ($ils) { & $ils } else { Read-SIIndexBuildLockOwner -Invoke $Store.Invoke } } catch { $il = $null }
        if ($null -eq $il) { & $end 'not-now' 'not now -- the install''s lock could not be read; nothing is aborted on a guess'; return }
        if ("$il".Trim()) { & $end 'not-now' ('not now -- {0}; it owns its builds, nothing is aborted' -f $il); return }
        # the index build's application lock, taken with no wait and held through the aborts: a build that starts now waits for it
        $al = & $seam 'AppLock'
        $got = $false
        if ($al) { $got = [bool](& $al 0) } elseif ($Store.PSObject.Properties['Open'] -and $Store.Open) { $siClCtx.Cn = Enter-SIIndexBuildAppLock -Open $Store.Open -WaitMs 0; $got = [bool]$siClCtx.Cn }
        if (-not $got) { & $end 'not-now' 'not now -- an index build holds the index build''s lock; nothing is aborted under it'; return }
        $os = & $seam 'Ops'; $opsIn = $null; if ($os) { $opsIn = & $os }
        $c = Invoke-SIResumableOrphanClear -Invoke $Store.Invoke -Tables $tables -LiveOwner '' -For $for -Ops $opsIn -ReadRows (& $seam 'Rows') -Audit (& $seam 'Audit')
        foreach ($l in @($c.Lines)) { & $say ('{0}{1}' -f $(if ($l.Level -eq 'WARN') { 'WARNING: ' } else { '' }), $l.Text) }
        $siClCtx.N = @($c.Aborted).Count
        if (@($c.Aborted).Count) { $siClCtx.Names = (@($c.Aborted | ForEach-Object { '{0}/{1}' -f $_.Table, $_.Index }) -join ',') }
        if (-not $c.Known) { & $end 'failed' 'WARNING: the paused index builds could not be read -- nothing aborted'; return }
        if (@($c.Failed).Count) { & $end 'failed' ('WARNING: {0} paused index build(s) could not be aborted ({1})' -f @($c.Failed).Count, [string]$c.Failed[0].Why); return }
        if (@($c.Aborted).Count) { & $end 'cleared' ('{0} orphaned index build(s) aborted so {1} can run; the next idle window builds them again' -f @($c.Aborted).Count, $for); return }
        & $end 'nothing' 'no orphaned index build is left paused -- nothing aborted (a build paused between two windows is kept)'
    } } catch { $null = & $end 'failed' ('WARNING: the paused index builds could not be cleared ({0})' -f $_.Exception.Message) }
    finally {
        # (review round 2: released by sp_releaseapplock before the connection closes -- Exit-SIIndexBuildAppLock)
        if ($siClCtx.Cn) { Exit-SIIndexBuildAppLock -Connection $siClCtx.Cn; $siClCtx.Cn = $null }
        if (-not $siClCtx.Outcome) { $siClCtx.Outcome = 'stopped'; $siClCtx.Line = 'WARNING: the clear ended without an outcome (the job was stopped)'; & $say $siClCtx.Line }
        try { $an = & $seam 'Answer'; if ($an) { $null = & $an $siClCtx.Outcome $siClCtx.N $siClCtx.Line } else { $null = & $Store.Invoke (Get-SIIndexBuildClearMarkSql) ([ordered]@{ O = $siClCtx.Outcome; N = [string]$siClCtx.N; W = $siClCtx.Line }) 'nonquery' } } catch { }
        try { $null = & $Log ('INDEX-BUILD outcome={0} index={1}' -f $siClCtx.Outcome, $siClCtx.Names) } catch { }
    }
    [pscustomobject]@{ ExitCode = $(if ($siClCtx.Outcome -in @('failed', 'stopped')) { 1 } else { 0 }); Outcome = $siClCtx.Outcome; Line = $siClCtx.Line; Index = $siClCtx.Names }
}

function Get-SIIndexBuildJobHolder {
    <# PURE. The name the job holds the install's lock under: caj-si-index-build:<its execution> (unique per run). #>
    param([string]$Execution = '')
    $x = "$Execution".Trim(); if (-not $x) { $x = [guid]::NewGuid().ToString('n').Substring(0, 12) }
    'caj-si-index-build:{0}' -f $x
}

# said when the look at the updater job is refused or fails: which permission, and that nothing stored is touched
$script:SIIndexBuildUnreadText = 'whether an update waits or runs could not be read ({0}); the updater identity needs Contributor on the resource group for it, and what is stored stays as it is'

function Get-SIIndexBuildUpdateFirst {
    <#
        PURE. Does an update go first? -Job: the updater job as ARM returns it (its tag si-update-waits = the wait mark the
        updater leaves when it waits; the same tag the pipeline runner reads), -Executions: the updater job's executions.
        Returns '' (no update) or the reason in plain words.
    #>
    param($Job, [object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    $tag = (Get-SIIndexBuildContract).WaitTag
    $v = [string](Get-SIIndexBuildJobProp $Job @('tags', $tag))
    if ("$v".Trim()) {
        $why = @("$v".Split('|'))
        return ('an update waits to install (the updater''s wait mark{0})' -f $(if ($why.Count -ge 4 -and "$($why[3])".Trim()) { ': ' + "$($why[3])".Trim() } else { '' }))
    }
    $run = ''
    if (Get-Command -Name Test-SIUpdateNowUpdaterRunning -ErrorAction SilentlyContinue) { $run = Test-SIUpdateNowUpdaterRunning -Executions @($Executions) -NowUtc $NowUtc }
    else { $run = @($Executions | Where-Object { $_ -and [string](Get-SIIndexBuildJobProp $_ @('properties', 'status')) -in @('Running', 'Processing') -and -not [string](Get-SIIndexBuildJobProp $_ @('properties', 'endTime')) } | ForEach-Object { [string]$_.name })[0] }
    if ("$run".Trim()) { return ('the updater runs ({0})' -f $run) }
    ''
}

function Get-SIIndexBuildOtherRunning {
    <# PURE. Another running execution of the index build job (not -Self), or ''. #>
    param([object[]]$Executions = @(), [string]$Self = '', [Parameter(Mandatory)][datetime]$NowUtc)
    $others = @($Executions | Where-Object { $_ -and [string]$_.name -ne $Self })
    if (Get-Command -Name Test-SIUpdateNowUpdaterRunning -ErrorAction SilentlyContinue) { return [string](Test-SIUpdateNowUpdaterRunning -Executions $others -NowUtc $NowUtc -RunLimitSeconds (Get-SIIndexBuildJobNames).RunLimit) }
    [string](@($others | Where-Object { [string](Get-SIIndexBuildJobProp $_ @('properties', 'status')) -in @('Running', 'Processing') -and -not [string](Get-SIIndexBuildJobProp $_ @('properties', 'endTime')) } | ForEach-Object { [string]$_.name })[0])
}

function Get-SIIndexBuildLockBeatSql {
    <# PURE. The install's lock beaten while this job holds it; answers N = 1 when it still does (0 = the updater took it). #>
    "SET NOCOUNT ON; DECLARE @n int = 0; IF OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL BEGIN UPDATE cfg.PipelineLock SET HeartbeatUtc = SYSUTCDATETIME(), What = @What WHERE LockId = N'install' AND Holder = @Holder; SET @n = @@ROWCOUNT; END ELSE SET @n = 1; SELECT @n AS N;"
}

function Select-SIIndexBuildJobRow {
    <# PURE. The row this start builds: the one the runner named (-Table / -Index) when it still waits, is paused or was left
       'building'; else the one that has waited longest. $null = nothing to build. #>
    param([object[]]$Rows = @(), [string]$Table = '', [string]$Index = '')
    $ok = @($Rows | Where-Object { $_ -and $_.State -in @('waiting', 'paused', 'building') -and "$($_.Statement)".Trim() })
    if ($Table -and $Index) { $hit = @($ok | Where-Object { [string]$_.Table -ieq $Table -and [string]$_.Name -ieq $Index })[0]; if ($hit) { return $hit } }
    # (3.1.85: a row recorded paused first -- a paused build is finished before any new one starts)
    @($ok | Sort-Object @{ Expression = { if ([string]$_.State -eq 'paused') { 0 } else { 1 } } }, @{ Expression = { if ($_.SinceUtc) { ([datetime]$_.SinceUtc).ToUniversalTime() } else { [datetime]::MaxValue } } })[0]
}

function Invoke-SIIndexBuildJob {
    <#
        ONE run of the index build job. -Store @{ Invoke (sql, params, mode); Open { } -> an open SqlConnection (the build's own) },
        -Holder (Get-SIIndexBuildJobHolder), -Request (Read-SIIndexBuildJobInput's), -Log { param($Line) }.
        -Seams (tests; each has a default over -Store and SI-IndexBuild.ps1 / the updater's run gate):
          Rows { }                                 -> cfg.IndexBuild rows (Read-SIIndexBuildRows)
          Save { param($Table, $Index, $State, $Why, [bool]$Forced) } -> $true when written (Save-SIIndexBuildRow)
          UpdateFirst { }                          -> '' or why an update goes first (REQUIRED in a real run; none = not now)
          OtherRunning { }                         -> '' or another running execution of this job
          Gate { param($Holder) }                  -> @{ Go; Reason; LockTaken } (the updater's run gate, no waiting)
          Beat { param($Holder, $What) }           -> $true while this job still holds the install's lock
          ExitGate { param($Holder) }              -> the lock released (only when this job holds it)
          Exists { param($Table, $Index) }         -> $true / $false / $null (unreadable)
          ResumableOp { param($Table, $Index) }    -> @{ State; Percent } or $null
          Build { param($Sql, $Interrupt, $OnInterrupt) } -> seconds; throws the SQL error, or the interrupt
          Pause { param($Sql) }                    -> ALTER INDEX ... PAUSE on a second connection
          Rate { param($Table, $Seconds) }         -> the measured rate recorded
          ColumnstoreSetting { }                   -> @{ Known; On } (#1316: Read-SIColumnstoreSetting)
          RemoveRow { param($Table, $Index) }      -> a columnstore row removed while the setting is off
          Lease { param($Mode, $Holder) }          -> #1485 the mover lease for an index of the history's members: Enter
                                                      (taken / beaten: $true) or Exit (SI-ProPartitionMove.ps1)
        Returns @{ ExitCode (0; 1 = failed / stopped); Outcome; Line; Index }. Every path logs exactly one outcome and the
        closing line INDEX-BUILD outcome=... -- also when the run is STOPPED from outside (the finally).
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Holder, $Request, [hashtable]$Seams = @{}, [scriptblock]$Log = { param($m) Write-Host $m },
          [datetime]$NowUtc = [datetime]::UtcNow)
    # 3.1.83: a start that only clears the orphaned paused builds (the data sync's ask, SI_INDEXBUILD_CLEAR) -- nothing is built
    if ($Request -and $Request.PSObject.Properties['Clear'] -and [bool]$Request.Clear) {
        return (Invoke-SIIndexBuildClearRun -Store $Store -Request $Request -Seams $Seams -Log $Log)
    }
    # #1317: a start for the collection partitions (the runner's SI_INDEXBUILD_PARTITIONS) is its own run -- no index is built
    if ($Request -and $Request.PSObject.Properties['Partitions'] -and [bool]$Request.Partitions) {
        return (Invoke-SIIndexBuildPartitionRun -Store $Store -Holder $Holder -Request $Request -Seams $Seams -Log $Log -NowUtc $NowUtc)
    }
    # ONE context, read by the plain scriptblocks below through PowerShell's dynamic scope (never GetNewClosure: a closure
    # does not see the functions dot-sourced into the caller); a distinct name, so no callee's variable hides it
    $siIxJobCtx = [pscustomobject]@{ Store = $Store; Holder = $Holder; Seams = $Seams; C = (Get-SIIndexBuildContract); Log = $Log
                                     Outcome = ''; Line = ''; Step = 'start'; Row = $null; LockTaken = $false; Started = $false; Resumable = $false; Forced = $false; Aligned = $false
                                     Member = $false; LeaseHolder = ''; LeaseTaken = $false; MarkSet = $false; KeepMark = $false; StopWhy = ''; AppLockCn = $null; Aborts = @() }
    # 3.1.83 THE STOP FLAG (Register-SIIndexBuildStopSignal: the execution is being stopped -- SIGTERM): '' or why; remembered once
    # seen, so the way out knows the build ended for a stop (a resumable one is then recorded paused). Seam 'Stopped'.
    # Review round 1: once a build has started, the stop RECORDS its row first -- 'paused' for a resumable build, 'waiting' for one
    # that cannot pause -- BEFORE the pause and the drain: the platform ends the process after its grace period (about 30 s), and
    # a row left 'building' is what the data sync's check reads as an orphan.
    $stopNow = {
        if ($siIxJobCtx.StopWhy) { return $siIxJobCtx.StopWhy }
        $w = ''
        try { $st = & $seam 'Stopped'; $w = if ($st) { [string](& $st) } else { Get-SIIndexBuildStopReason } } catch { $w = '' }
        if ("$w".Trim()) {
            $siIxJobCtx.StopWhy = "$w".Trim()
            if ($siIxJobCtx.Started) {
                $null = & $save $(if ($siIxJobCtx.Resumable) { 'paused' } else { 'waiting' }) ('stopped from outside ({0}) -- recorded before its pause; it resumes in the next idle window' -f $siIxJobCtx.StopWhy)
            }
        }
        $siIxJobCtx.StopWhy
    }
    # #1485 x #1497 (coordinator 2026-11-28): an index of the finding history's members is built ONLINE in one go -- never left
    # paused across windows (a paused resumable operation blocks the members' partition DDL and the schema apply, 10637, and
    # #1497 aborts every one it finds). While it builds, this job holds the MOVER LEASE (SI-ProPartitionMove.ps1
    # Enter-SIPartitionLease, holder 'index-build:<index>'): the window's and the update's partition step skip their step
    # while it is held, and the update's schema apply waits for it (bounded). It starts only when its estimate fits the
    # time it has, and it is never cancelled once started.
    $lease = {
        param([string]$Mode)
        $ls = & $seam 'Lease'
        try {
            if ($ls) { return [bool](& $ls $Mode $siIxJobCtx.LeaseHolder) }
            if ($Mode -eq 'Exit') { if (Get-Command -Name Exit-SIPartitionLease -ErrorAction SilentlyContinue) { Exit-SIPartitionLease -Invoke $siIxJobCtx.Store.Invoke -Holder $siIxJobCtx.LeaseHolder }; return $true }
            if (Get-Command -Name Enter-SIPartitionLease -ErrorAction SilentlyContinue) { return [bool](Enter-SIPartitionLease -Invoke $siIxJobCtx.Store.Invoke -Holder $siIxJobCtx.LeaseHolder) }
            return $false
        } catch { return $false }
    }
    if (-not $Request) { $Request = [pscustomobject]@{ Table = ''; Index = ''; Minutes = 0; Force = $false } }
    $say = { param([string]$m) try { $null = & $siIxJobCtx.Log ('index build: ' + $m) } catch { } }
    $seam = { param([string]$n) if ($siIxJobCtx.Seams.ContainsKey($n) -and $siIxJobCtx.Seams[$n]) { $siIxJobCtx.Seams[$n] } else { $null } }
    $save = {
        param([string]$State, [string]$Why, [bool]$Forced = $false)
        $r = $siIxJobCtx.Row; if (-not $r) { return $false }
        try {
            $s = & $seam 'Save'
            if ($s) { [bool](& $s $r.Table $r.Name $State $Why $Forced) }
            else { [bool](Save-SIIndexBuildRow -Invoke $siIxJobCtx.Store.Invoke -Table $r.Table -Index $r.Name -State $State -Why $Why -Forced:$Forced -By $siIxJobCtx.C.Job) }
        } catch { $false }
    }
    $end = { param([string]$Outcome, [string]$Line) $siIxJobCtx.Outcome = $Outcome; $siIxJobCtx.Line = $Line; & $say $Line }
    $updateFirst = {
        $u = & $seam 'UpdateFirst'
        if (-not $u) { return 'whether an update waits is not known to this run' }
        [string](& $u)
    }
    $exists = { param($t, $i) $x = & $seam 'Exists'; if ($x) { & $x $t $i } else { Test-SIIndexExists -Invoke $siIxJobCtx.Store.Invoke -Table $t -Index $i } }
    $op = { param($t, $i) $x = & $seam 'ResumableOp'; if ($x) { & $x $t $i } else { Read-SIIndexResumableOp -Invoke $siIxJobCtx.Store.Invoke -Table $t -Index $i } }
    $code = { param($o) if ($o -in @('failed', 'stopped')) { 1 } else { 0 } }
    # the steps run in ONE inner block: each 'return' there ends the steps, never the function -- the finally and the result
    # below are always reached (a bare return inside the try would have returned nothing)
    try { $null = & {
        # ---- 1. which index ----
        $siIxJobCtx.Step = 'read the waiting indexes'
        $rows = @()
        try { $rs = & $seam 'Rows'; $rows = @(if ($rs) { & $rs } else { Read-SIIndexBuildRows -Invoke $Store.Invoke }) }
        catch { & $end 'not-now' ('the waiting indexes could not be read ({0}) -- nothing built; the next idle window tries again' -f $_.Exception.Message); return }
        $row = Select-SIIndexBuildJobRow -Rows $rows -Table ([string]$Request.Table) -Index ([string]$Request.Index)
        if (-not $row) { & $end 'nothing' 'no index waits -- nothing to build'; return }
        $siIxJobCtx.Row = $row
        # #1485 a member index retired by measurement (SI-IndexBuild.ps1 $script:SIHistoryIndexRetired) is never built: its waiting
        # row is removed (the updater's step drops the index where an earlier build made it)
        if ([string]$row.Table -ieq 'sidata.FindingStateMember' -and @($script:SIHistoryIndexRetired) -contains [string]$row.Name) {
            $rm = & $seam 'RemoveRow'
            try { if ($rm) { $null = & $rm $row.Table $row.Name } else { $null = & $Store.Invoke (Get-SIColumnstoreRemoveRowSql) ([ordered]@{ T = [string]$row.Table; I = [string]$row.Name }) 'nonquery' } } catch { }
            & $end 'nothing' ('{0} on {1} is no longer an index of the finding history (its write cost was not worth it) -- its waiting row is removed, nothing built' -f $row.Name, $row.Table); return
        }
        # ---- 1a. 3.1.83 a build left PAUSED on the same table blocks a new one there (SQL Server refuses another index build
        # beside it, 10637): this window RESUMES that one first when a row records it -- so a build paused between windows always
        # finishes before another index of its table starts (never on the finding history's members: their own steps own them) ----
        # 3.1.85 (a large install, 2026-12-06: the one start chose a NEW index of sidata.Finding beside the update's build paused
        # there at 100 %; SQL Server refused it, 10637, and the data sync's statistics refresh of the table failed for 2 days):
        # EVERY build left paused goes first, not only one with a row on the picked table -- Get-SIIndexBuildPausedFirst (SI-
        # IndexBuild.ps1): a paused build that is shipped is resumed first (highest percent first), a new index is never started
        # beside a paused or running one, an ORPHAN (not shipped) is aborted below once the install's lock is held, and when it
        # cannot be read nothing new starts. Seams: ResumableOps { } -> Read-SIResumableOps, Shipped { } -> Get-SIIndexShippedList.
        $siIxJobCtx.Step = 'look for a build left paused'
        $rso = & $seam 'ResumableOps'
        $allOps = $null; try { $allOps = if ($rso) { & $rso } else { Read-SIResumableOps -Invoke $Store.Invoke } } catch { $allOps = $null }
        $shs = & $seam 'Shipped'
        $shipped = $null; try { $shipped = if ($shs) { & $shs } else { Get-SIIndexShippedList } } catch { $shipped = $null }
        $pf = Get-SIIndexBuildPausedFirst -Row $row -Ops @(if ($allOps) { $allOps.Ops }) -OpsKnown ([bool]($allOps -and $allOps.Known)) -Rows $rows -Shipped $shipped
        $siIxJobCtx.Aborts = @($pf.Aborts)
        if ($pf.Action -eq 'wait') { & $end 'not-now' ('not now -- {0}; the next idle window looks again' -f $pf.Why); return }
        # 3.1.115 review A-B1: the build on the table is the partition move's own -- the index waits for the move (its row stays
        # waiting; the runner gives the idle windows to the partition step while the move is underway), never a 'not now' loop
        if ($pf.Action -eq 'partitions') { & $end 'waiting' $pf.Why; return }
        if ($pf.Action -eq 'resume') {
            & $say $pf.Why
            $row = $pf.Row; $siIxJobCtx.Row = $row
            # a paused build with no row of its own (the shipped list's): its row is written now WITH its statement, so a
            # window that pauses it again resumes it next time
            if ($row.PSObject.Properties['Made'] -and $row.Made) {
                $s0 = & $seam 'Save'
                try { if ($s0) { $null = & $s0 $row.Table $row.Name 'paused' 'found paused with no row of its own -- finished first' $false } else { $null = Save-SIIndexBuildRow -Invoke $Store.Invoke -Table $row.Table -Index $row.Name -State 'paused' -Statement ([string]$row.Statement) -Why 'found paused with no row of its own -- finished first' -By $siIxJobCtx.C.Job } } catch { }
            }
        }
        # ---- 1b. #1316 a COLUMNSTORE index is built only while its setting (SI_Data_ColumnstoreIndexes) is on, and only one
        # of SI's own list -- off = its waiting row is removed and nothing is built (the updater drops a built one) ----
        if (Test-SIIndexBuildColumnstore -Statement ([string]$row.Statement)) {
            $siIxJobCtx.Step = 'read the columnstore setting'
            if (-not (Test-SIColumnstoreIndexName -Table ([string]$row.Table) -Index ([string]$row.Name))) {
                $null = & $save 'failed' 'a columnstore index that is not one of SecurityInsight''s own -- never built'
                & $end 'failed' ('WARNING: {0} on {1} is a columnstore index that is not one of SecurityInsight''s own -- nothing built' -f $row.Name, $row.Table); return
            }
            $cs = & $seam 'ColumnstoreSetting'
            $set = if ($cs) { & $cs } else { Read-SIColumnstoreSetting -Invoke $Store.Invoke }
            if (-not $set -or -not $set.Known) { & $end 'not-now' ('{0} on {1}: the columnstore setting could not be read -- nothing built; the next idle window looks again' -f $row.Name, $row.Table); return }
            if (-not $set.On) {
                $rm = & $seam 'RemoveRow'
                try { if ($rm) { $null = & $rm $row.Table $row.Name } else { $null = & $Store.Invoke (Get-SIColumnstoreRemoveRowSql) ([ordered]@{ T = [string]$row.Table; I = [string]$row.Name }) 'nonquery' } } catch { }
                & $end 'nothing' ('{0} on {1}: the columnstore setting is off -- its waiting row is removed, nothing built' -f $row.Name, $row.Table); return
            }
            # #1316 x #1317 (SI-IndexBuild.ps1 "COLUMNSTORE x PARTITIONS"): while the table's move onto the collection
            # partitions is pending the index waits; once the table is on them it is built ALIGNED
            $siIxJobCtx.Step = 'read the collection partitions'
            $pss = & $seam 'PartitionState'
            $pst = if ($pss) { & $pss } else { Read-SIColumnstorePartitionState -Invoke $Store.Invoke -Table ([string]$row.Table) }
            $psw = if ($Request.PSObject.Properties['PartitionSwitch'] -and $null -ne $Request.PartitionSwitch) { [bool]$Request.PartitionSwitch } else { Get-SIColumnstorePartitionSwitch }
            $hold = Get-SIColumnstorePartitionHold -Index $row -SwitchOn $psw -State $pst
            if ($hold.Hold) {
                if ([string]$row.State -ne 'waiting') { $null = & $save 'waiting' $hold.Why }
                & $end 'waiting' ('{0} on {1} {2}' -f $row.Name, $row.Table, $hold.Why); return
            }
            $siIxJobCtx.Aligned = [bool]$hold.Aligned
        }
        # ---- 2. THE UPDATE GOES FIRST: before anything is taken ----
        $siIxJobCtx.Step = 'look for an update'
        $u = ''
        try { $u = & $updateFirst } catch { $u = ($script:SIIndexBuildUnreadText -f $_.Exception.Message) }
        if ("$u".Trim()) { & $end 'not-now' ('not now -- {0}; the update goes first, {1} waits for the next idle window' -f $u, $row.Name); return }
        $siIxJobCtx.Step = 'look for another index build'
        $other = ''; try { $o = & $seam 'OtherRunning'; if ($o) { $other = [string](& $o) } } catch { $other = '' }
        if ("$other".Trim()) { & $end 'not-now' ('not now -- another index build runs ({0})' -f $other); return }
        # ---- 3. the install's lock (a pipeline run waits for the build; the updater takes it from the job at once) ----
        $siIxJobCtx.Step = 'take the install''s lock'
        $gs = & $seam 'Gate'
        $g = if ($gs) { & $gs $Holder } else { Invoke-SIUpdaterRunGate -Store $Store -Holder $Holder -What ('the index build of SecurityInsight: {0}' -f $row.Name) -BusyRetries 0 -TakeFrom '' }
        if (-not $g -or -not $g.Go) { & $end 'not-now' ('not now -- {0}; the pipeline runner starts it again at its next idle wake-up' -f $(if ($g) { $g.Reason } else { 'the install''s lock could not be asked for' })); return }
        $siIxJobCtx.LockTaken = [bool]$g.LockTaken
        $u = ''; try { $u = & $updateFirst } catch { $u = ($script:SIIndexBuildUnreadText -f $_.Exception.Message) }
        if ("$u".Trim()) { & $end 'not-now' ('not now -- {0}; the update goes first, {1} waits for the next idle window' -f $u, $row.Name); return }
        # ---- 3a. 3.1.85 the ORPHANED paused builds (Get-SIIndexBuildPausedFirst: not an index SecurityInsight ships) are ABORTED
        # first -- the clear run's own statement, row reset and audit row (Invoke-SIResumableOrphanClear), one WARN line each.
        # One that cannot be aborted: nothing new is started beside it ----
        if (@($siIxJobCtx.Aborts).Count) {
            $siIxJobCtx.Step = 'abort the orphaned paused builds'
            $abx = & $seam 'AbortOrphans'
            $c = if ($abx) { & $abx $siIxJobCtx.Aborts } else { Invoke-SIIndexBuildOrphanAbort -Invoke $Store.Invoke -Orphans $siIxJobCtx.Aborts -For 'the index build job' -Audit (& $seam 'Audit') }
            foreach ($l in @($c.Lines)) { & $say ('{0}{1}' -f $(if ($l.Level -eq 'WARN') { 'WARNING: ' } else { '' }), $l.Text) }
            if (@($c.Failed).Count) { & $end 'failed' ('WARNING: {0} orphaned paused index build(s) could not be aborted ({1}) -- nothing new is started beside them; the next idle window tries again' -f @($c.Failed).Count, [string]$c.Failed[0].Why); return }
        }
        # ---- 4. what is there now ----
        $siIxJobCtx.Step = 'read the index'
        if ((& $exists $row.Table $row.Name) -eq $true) {
            $null = & $save 'built' 'found built'
            & $end 'built' ('{0} on {1} is there already -- nothing to build' -f $row.Name, $row.Table); return
        }
        $now0 = & $op $row.Table $row.Name
        if ($now0 -and [string]$now0.State -eq 'RUNNING') { & $end 'not-now' ('{0} on {1} is being built elsewhere ({2}%) -- nothing started' -f $row.Name, $row.Table, $now0.Percent); return }
        $minutes = if ([int]$Request.Minutes -gt 0) { [int]$Request.Minutes } else { 1440 }
        $run = Get-SIIndexBuildRunSql -Row $row -ResumableState $(if ($now0) { [string]$now0.State } else { '' }) -Minutes $minutes -OnPartitionScheme:([bool]$siIxJobCtx.Aligned)
        if (-not $run.Sql) {
            $null = & $save 'failed' 'its stored statement is not a CREATE INDEX this job builds -- the next update records it again'
            & $end 'failed' ('WARNING: {0} on {1}: its stored statement is not a CREATE INDEX this job builds -- nothing built' -f $row.Name, $row.Table); return
        }
        $siIxJobCtx.Resumable = [bool]$run.Resumable
        $since = if ($row.SinceUtc) { ([datetime]$row.SinceUtc).ToUniversalTime() } else { $NowUtc.ToUniversalTime() }
        $force = [bool]$Request.Force -or ((-not $row.ForcedUtc) -and (($NowUtc.ToUniversalTime() - $since).TotalDays -ge $siIxJobCtx.C.WaitDays))
        # a capped build (the gap before a run) never uses up the one-time forced build: stopped at its limit, it stays a
        # candidate for an idle window, where it may take as long as it needs
        $capped = [bool]($Request.PSObject.Properties['Cap'] -and $Request.Cap -and [int]$Request.Minutes -gt 0)
        if (-not $run.Resumable -and -not $capped) { $siIxJobCtx.Forced = $force }
        $est = if ($row.EstMinutes) { 'about ' + (Format-SIIndexDuration ([int]$row.EstMinutes)) } else { 'its time is not known' }
        if (-not $run.Resumable -and -not $force -and [int]$Request.Minutes -gt 0 -and $row.EstMinutes -and [int]$row.EstMinutes -gt [int]$Request.Minutes -and [string]$row.Table -ne 'sidata.FindingStateMember') {
            & $end 'not-now' ('{0} on {1}: {2}, more than the {3} before the next run -- it waits for a longer window' -f $row.Name, $row.Table, $est, (Format-SIIndexDuration ([int]$Request.Minutes))); return
        }
        # #1485 x #1497 an index of the history's members: started only with a KNOWN estimate, and only under the mover lease.
        # Review rounds 3 and 4 (coordinator 2026-11-29): EVERY member build is RESUMABLE -- a slice of the whole window (the time
        # before the next run, or a day when none is due), paused at its end and resumed in the next until done; an update PAUSES
        # it (with the updater's own rights), never cancels it
        $siIxJobCtx.Member = ([string]$row.Table -eq 'sidata.FindingStateMember')
        $estMin = 0
        if ($siIxJobCtx.Member) {
            # the estimate: the row's (the update's, from the table's pages at the measured rate), else worked out now -- the
            # table's pages at this database's measured rate, or at a conservative default rate when none is measured yet
            $estMin = if ($row.EstMinutes) { [int]$row.EstMinutes } else { 0 }
            if ($estMin -le 0) {
                try {
                    $es = & $seam 'Estimate'
                    if ($es) { $estMin = [int](& $es $row) }
                    else {
                        $pg = Get-SIIndexTablePages -Invoke $Store.Invoke -Table $row.Table
                        $rt = Get-SIIndexMemberRate -Samples @(Read-SIIndexBuildRate -Invoke $Store.Invoke)
                        if ($pg) { $estMin = [int](Get-SIIndexBuildEstimate -Pages $pg.Pages -Rate $rt).Minutes }
                    }
                } catch { $estMin = 0 }
                if ($estMin -gt 0) { $est = 'about ' + (Format-SIIndexDuration $estMin) }
            }
            $plan = Get-SIIndexMemberBuildPlan -EstMinutes $estMin -RequestMinutes ([int]$Request.Minutes)
            # its MARKED build, paused at the end of an earlier window or by an update, is resumed (its estimate known or not);
            # any other resumable operation left paused on the members is aborted below, as before
            $rm = & $seam 'ReadMark'
            $mark = $null; try { $mark = if ($rm) { & $rm } else { Read-SIIndexMemberMark -Invoke $Store.Invoke } } catch { $mark = $null }
            $ours = [bool]($now0 -and [string]$now0.State -eq 'PAUSED' -and $mark -and $mark.Index -eq [string]$row.Name -and $mark.Resumable)
            # round 4 (review A/B): THE STALL RULE -- a marked build whose percent has not moved across MemberStallWindows windows is
            # aborted (every row as it was) and started again from the start, with one WARNING; a build that moves is never aborted
            $stallAt = [int]$siIxJobCtx.C.MemberStallWindows; if ($stallAt -lt 1) { $stallAt = 3 }
            if ($ours -and [int]$mark.Stalled -ge $stallAt) {
                $sa = & $seam 'AbortOne'
                try {
                    if ($sa) { $null = & $sa $row.Name }
                    else {
                        $abSql = 'SET NOCOUNT ON; ALTER INDEX {0} ON [sidata].[FindingStateMember] ABORT;' -f (Get-SIIndexQuotedName ([string]$row.Name))
                        if (Get-Command -Name Get-SIHistoryMemberCleanupWaitSql -ErrorAction SilentlyContinue) { $abSql += "`n" + (Get-SIHistoryMemberCleanupWaitSql -MaxSeconds 120) }
                        $null = & $Store.Invoke $abSql @{} 'nonquery'
                    }
                    & $say ('WARNING: {0} on {1}: its build has not moved past {2:0.#} % in {3} windows -- it is aborted (every row as it was) and started again from the start' -f $row.Name, $row.Table, [double]$now0.Percent, [int]$mark.Stalled)
                    $ours = $false; $now0 = $null
                } catch { & $say ('WARNING: {0} on {1}: its stalled build could not be aborted ({2}) -- it is resumed; the next window tries again' -f $row.Name, $row.Table, $_.Exception.Message) }
            }
            if (-not $plan.Go -and -not $ours) {
                & $end 'not-now' ('{0} on {1}: {2} -- an index of the finding history''s members starts only with a known estimate; it waits for the next window' -f $row.Name, $row.Table, $plan.Why); return
            }
            $minutes = [int]$plan.Cap
            if ($ours) { $est = 'resumed at {0:0.#} % (paused in an earlier window)' -f [double]$now0.Percent }
            elseif ($plan.Resumable) { $est = 'about {0}, more than the {1} one window builds -- {1} a window, paused at its end and resumed in the next until done' -f (Format-SIIndexDuration $estMin), (Format-SIIndexDuration $minutes) }
            $siIxJobCtx.Step = 'take the mover lease'
            $siIxJobCtx.LeaseHolder = 'index-build:' + [string]$row.Name
            if (-not (& $lease 'Enter')) {
                & $end 'not-now' ('not now -- {0} on {1} waits: a partition step or the update works on the finding history''s members now; the next idle window builds it' -f $row.Name, $row.Table); return
            }
            $siIxJobCtx.LeaseTaken = $true
            # a resumable operation left PAUSED on the members that is NOT this job's marked build (an earlier release's, a
            # stopped compression) is aborted first (every row as it was); this index is then built from the start
            if ($now0 -and [string]$now0.State -eq 'PAUSED' -and -not $ours) {
                $ab = & $seam 'AbortMember'
                try { if ($ab) { $null = & $ab } elseif (Get-Command -Name Stop-SIHistoryMemberPausedRebuild -ErrorAction SilentlyContinue) { foreach ($l in @(Stop-SIHistoryMemberPausedRebuild -Invoke $Store.Invoke)) { & $say $l } } } catch { }
            }
            # round 4 (review A, runner experiment 2026-11-29): beside a paused or running build SQL refuses every SPLIT on the
            # collection partitions (10637) -- so BEFORE a NEW build starts, the boundaries ahead are cut for the windows it is
            # estimated to take (16 ids a window, as the partition step keeps), and the collections made meanwhile land alone
            if (-not $ours) {
                $ah = & $seam 'Ahead'
                $wins = [int][Math]::Ceiling([double][Math]::Max(1, $estMin) / [double][Math]::Max(1, $minutes))
                $per = 16; if (Get-Variable -Name SIPartitionAhead -Scope Script -ErrorAction SilentlyContinue) { $per = [int]$script:SIPartitionAhead }
                $aheadN = $per * ($wins + 1)
                try {
                    if ($ah) { $null = & $ah $aheadN }
                    elseif (Get-Command -Name Get-SIPartitionAheadSql -ErrorAction SilentlyContinue) {
                        $ar = @(ConvertTo-SIPartitionMoveRows (& $Store.Invoke (Get-SIPartitionAheadSql) @{ Ahead = [string]$aheadN } 'reader'))[0]
                        & $say ('{0} on {1}: the collection partitions are cut {2} ids ahead before it starts (no boundary can be cut while it builds): {3}' -f $row.Name, $row.Table, $aheadN, [string](Get-SIPartitionMoveValue $ar 'Outcome'))
                    }
                } catch { & $say ('WARNING: {0}: the collection partitions could not be cut ahead before it starts ({1}) -- collections made while it builds may share a partition' -f $row.Name, $_.Exception.Message) }
            }
            $run = Get-SIIndexBuildRunSql -Row $row -ResumableState $(if ($ours) { 'PAUSED' } else { '' }) -Minutes $minutes -OnPartitionScheme:([bool]$siIxJobCtx.Aligned)
            $siIxJobCtx.Resumable = [bool]$run.Resumable
            # the lease renewed right before the build: not held = not started
            if (-not (& $lease 'Enter')) {
                $siIxJobCtx.LeaseTaken = $false
                & $end 'not-now' ('WARNING: {0} on {1}: the mover lease could not be renewed before the build -- nothing started; the next idle window builds it' -f $row.Name, $row.Table); return
            }
            # the mark the update reads (this build, resumable, its percent) and where it asks it to pause
            $mk = & $seam 'Mark'
            # (a NEW build -- not its marked one resumed -- starts its counts from nought)
            try { if ($mk) { $null = & $mk 'Start' $row.Name $estMin ([int]$siIxJobCtx.Resumable) ([int](-not $ours)) } else { $null = & $Store.Invoke (Get-SIIndexMemberMarkSql -Mode Start) ([ordered]@{ I = [string]$row.Name; E = [string]$estMin; R = [string][int]$siIxJobCtx.Resumable; N = [string][int](-not $ours) }) 'nonquery' } } catch { }
            $siIxJobCtx.MarkSet = $true
        }
        # ---- 5. the build ----
        # 3.1.83: the execution is being stopped -- nothing is started (the row is as it was)
        $sx0 = & $stopNow
        if ("$sx0".Trim()) { & $end 'stopped' ('WARNING: {0} on {1}: not started -- {2}; the next idle window builds it' -f $row.Name, $row.Table, $sx0); return }
        # 3.1.83 (review round 1): the index build's application lock, held until this run ends, BEFORE it resumes or builds -- the
        # clear run never aborts beside it (Enter-SIIndexBuildAppLock; seam 'AppLock' { param($WaitMs) } -> $true when held)
        $siIxJobCtx.Step = 'take the index build''s lock'
        $al = & $seam 'AppLock'
        $held = if ($al) { [bool](& $al 60000) } elseif ($Store.PSObject.Properties['Open'] -and $Store.Open) { $siIxJobCtx.AppLockCn = Enter-SIIndexBuildAppLock -Open $Store.Open -WaitMs 60000; [bool]$siIxJobCtx.AppLockCn } else { $true }
        if (-not $held) { & $end 'not-now' ('not now -- the paused index builds are being cleared now; {0} waits for the next idle window' -f $row.Name); return }
        $siIxJobCtx.Step = 'build'
        $null = & $save 'building' $(if ($siIxJobCtx.Forced) { 'built after 7 days of waiting (once)' } elseif ($run.Resumable) { 'built in an idle window (resumable)' } else { 'built in an idle window' }) $siIxJobCtx.Forced
        $siIxJobCtx.Started = $true
        & $say ('{0} on {1} -- {2} now in an idle window ({3}{4}){5}' -f $row.Name, $row.Table, $run.How, $est, $(if ($run.Resumable) { ', up to ' + (Format-SIIndexDuration $minutes) + ' this window' } else { '' }),
                 $(if ($siIxJobCtx.Forced) { '; it has waited 7 days without an idle window long enough, so it is built now, once -- the next pipeline run waits for it' } else { '' }))
        $sayEvery = [pscustomobject]@{ Last = [datetime]::UtcNow }
        $interrupt = {
            param($Minutes)
            $why = ''
            # 3.1.83: the execution is being stopped -- first, before anything else is asked
            $sx = & $stopNow; if ("$sx".Trim()) { return $sx }
            # #1485 an index of the history's members (resumable) PAUSES -- for a lease renewal that fails (review 2026-11-29: the
            # build is then no longer treated as holding it -- nothing may run beside an unleased build), for the update's ask,
            # and for the checks every resumable build has (below: the gap's limit, an update that waits, the install's lock);
            # its percent goes into its mark
            if ($siIxJobCtx.Member) {
                if (-not (& $lease 'Enter')) {
                    $siIxJobCtx.LeaseTaken = $false
                    & $say ('WARNING: {0}: the mover lease could not be renewed ({1} min in) -- the build no longer holds it, so it is paused; the next idle window resumes it' -f $siIxJobCtx.Row.Name, $Minutes)
                    return 'the mover lease could not be renewed'
                }
                $cx = & $seam 'Cancelled'
                $askd = $false; try { $askd = if ($cx) { [bool](& $cx $siIxJobCtx.Row.Name) } else { Test-SIIndexMemberCancel -Invoke $siIxJobCtx.Store.Invoke -Index $siIxJobCtx.Row.Name } } catch { $askd = $false }
                if ($askd) { return 'the update asked it to pause' }
                if (([datetime]::UtcNow - $sayEvery.Last).TotalMinutes -ge $siIxJobCtx.C.SayEveryMinutes) {
                    $o = $null; try { $o = & $op $siIxJobCtx.Row.Table $siIxJobCtx.Row.Name } catch { }
                    if ($o) { $pr = & $seam 'Mark'; try { if ($pr) { $null = & $pr 'Progress' $siIxJobCtx.Row.Name $o.Percent 1 } else { $null = & $siIxJobCtx.Store.Invoke (Get-SIIndexMemberMarkSql -Mode Progress) ([ordered]@{ I = [string]$siIxJobCtx.Row.Name; P = [string]$o.Percent }) 'nonquery' } } catch { } }
                }
            }
            # review item 6: a build in the gap before a run stops at its limit (a resumable one pauses, any other is cancelled)
            if ($capped -and [double]$Minutes -ge [double]$Request.Minutes) { return ('the gap''s limit of {0} before the run is reached' -f (Format-SIIndexDuration ([int]$Request.Minutes))) }
            try { $why = [string](& $updateFirst) } catch { $why = '' }
            if (-not "$why".Trim()) {
                $b = & $seam 'Beat'
                $held = $true
                try { $held = if ($b) { [bool](& $b $siIxJobCtx.Holder ('building index {0} ({1} min)' -f $siIxJobCtx.Row.Name, $Minutes)) } elseif ($siIxJobCtx.LockTaken) { [bool](@(Get-SIIndexReaderRows (& $siIxJobCtx.Store.Invoke (Get-SIIndexBuildLockBeatSql) ([ordered]@{ Holder = $siIxJobCtx.Holder; What = ('the index build of SecurityInsight: {0} ({1} min)' -f $siIxJobCtx.Row.Name, $Minutes) }) 'reader'))[0].N -gt 0) } else { $true } } catch { $held = $true }
                if (-not $held -and $siIxJobCtx.LockTaken) { $why = 'the updater took the install''s lock' }
            }
            if (([datetime]::UtcNow - $sayEvery.Last).TotalMinutes -ge $siIxJobCtx.C.SayEveryMinutes) { $sayEvery.Last = [datetime]::UtcNow; & $say ('{0} still building ({1} min so far)' -f $siIxJobCtx.Row.Name, $Minutes) }
            $why
        }
        $onInterrupt = {
            param($Command, $Reason)
            if ($siIxJobCtx.Resumable) {
                $p = Get-SIIndexBuildPauseSql -Table $siIxJobCtx.Row.Table -Index $siIxJobCtx.Row.Name
                $ps = & $seam 'Pause'
                if ($ps) { $null = & $ps $p } else { $null = & $siIxJobCtx.Store.Invoke $p @{} 'nonquery' }
            } elseif ($Command) { $Command.Cancel() }
        }
        $secs = 0.0; $err = $null; $stopWhy = ''
        try {
            $bs = & $seam 'Build'
            if ($bs) { $secs = [double](& $bs $run.Sql $interrupt $onInterrupt) }
            else {
                $cn = & $Store.Open
                try { $secs = [double](Invoke-SIIndexBuildCommand -Connection $cn -Sql $run.Sql -BeatSeconds $siIxJobCtx.C.CheckSeconds -Interrupt $interrupt -OnInterrupt $onInterrupt -StopNow $stopNow) } finally { try { $cn.Dispose() } catch { } }
            }
        } catch {
            # 3.1.85: the SQL error in full, on one line, with its number (Format-SIIndexBuildError) -- the 12-06 line came out empty
            if ($_.Exception.Data -and $_.Exception.Data.Contains('SIInterrupted')) { $stopWhy = [string]$_.Exception.Data['SIInterrupted'] } else { $err = Format-SIIndexBuildError -Exception $_.Exception }
        }
        # ---- 6. what it came to: read back from the database, never assumed ----
        $siIxJobCtx.Step = 'read back'
        if ((& $exists $row.Table $row.Name) -eq $true) {
            $took = Format-SIIndexDuration ([int][Math]::Ceiling([Math]::Max(1.0, $secs) / 60.0))
            $null = & $save 'built' ('built in {0}' -f $took)
            if (-not $stopWhy -and -not $err -and -not ($now0 -and [string]$now0.State -eq 'PAUSED')) {
                try { $rt = & $seam 'Rate'; if ($rt) { $null = & $rt $row.Table $secs } else { $pg = Get-SIIndexTablePages -Invoke $Store.Invoke -Table $row.Table; if ($pg) { $null = Add-SIIndexBuildRateSample -Invoke $Store.Invoke -Pages $pg.Pages -Seconds $secs -By $siIxJobCtx.C.Job } } } catch { }
            }
            & $end 'built' ('{0} on {1} built in {2} (estimated {3})' -f $row.Name, $row.Table, $took, $est); return
        }
        $after = & $op $row.Table $row.Name
        if ($after -and [string]$after.State -eq 'PAUSED' -and $siIxJobCtx.StopWhy) {
            # 3.1.83 THE EXECUTION WAS STOPPED (SIGTERM): the interrupt paused the build -- it is RECORDED paused (never left
            # 'building'), so the next idle window resumes it where it stopped; a member build keeps its mark (its percent in it)
            $why = 'paused at {0}% -- stopped from outside ({1}); it resumes in the next idle window' -f $after.Percent, $siIxJobCtx.StopWhy
            $null = & $save 'paused' $why
            if ($siIxJobCtx.Member) { $siIxJobCtx.KeepMark = $true; $pr = & $seam 'Mark'; try { if ($pr) { $null = & $pr 'Progress' $row.Name $after.Percent 1 } else { $null = & $Store.Invoke (Get-SIIndexMemberMarkSql -Mode Progress) ([ordered]@{ I = [string]$row.Name; P = [string]$after.Percent }) 'nonquery' } } catch { } }
            & $end 'stopped' ('WARNING: {0} on {1}: {2}' -f $row.Name, $row.Table, $why); return
        }
        if ($after -and [string]$after.State -eq 'PAUSED') {
            # #1321 review (reviewers A + B): A STALLED BUILD on sidata.Finding is judged only HERE -- this window RESUMED it
            # (it was paused before) and ran to the window's end (no update stopped it): its percent not moved = one more window
            # without progress, moved = the count starts again; after SIIndexStall.Windows it is aborted (every row as it was)
            # and built again from the start in the next idle window (SI-IndexBuild.ps1 Get-SIIndexStallSql)
            $stall = 0
            if ($now0 -and [string]$now0.State -eq 'PAUSED' -and -not $stopWhy -and [string]$row.Table -eq [string]$script:SIIndexStall.Table) {
                $moved = [double]$after.Percent -gt [double]$now0.Percent
                try {
                    $sx = & $seam 'Stall'
                    $stall = if ($sx) { [int](& $sx $row.Name $moved) } else { [int](& $Store.Invoke (Get-SIIndexStallSql -Mode Count) @{ I = [string]$row.Name; Moved = $(if ($moved) { '1' } else { '0' }) } 'scalar') }
                } catch { $stall = 0 }
            }
            if ($stall -ge [int]$script:SIIndexStall.Windows) {
                $aborted = $false
                try {
                    $ax = & $seam 'Abort'
                    if ($ax) { $null = & $ax $row.Table $row.Name } else { $null = & $Store.Invoke (Get-SIIndexStallSql -Mode Abort -Table $row.Table -Index $row.Name) @{} 'nonquery' }
                    $aborted = $true
                } catch { & $say ('WARNING: {0} on {1}: its stalled build could not be stopped ({2}) -- it is resumed again in the next idle window' -f $row.Name, $row.Table, $_.Exception.Message) }
                if ($aborted) {
                    $why = 'it did not move in the last {0} windows it was resumed in ({1}%) -- stopped and built again from the start in the next idle window; every row is as it was' -f $stall, $after.Percent
                    $null = & $save 'waiting' $why
                    & $end 'restarted' ('WARNING: {0} on {1}: {2}' -f $row.Name, $row.Table, $why); return
                }
            }
            $why = if ($stopWhy) { 'paused at {0}% -- {1}; the update went first' -f $after.Percent, $stopWhy } else { 'paused at {0}% at the end of its window' -f $after.Percent }
            $null = & $save 'paused' $why
            # review S1: a member build paused between its windows keeps its mark (its percent in it): #1497's aborts and the
            # schema's guard leave exactly it alone, the next window resumes it
            if ($siIxJobCtx.Member) { $siIxJobCtx.KeepMark = $true; $pr = & $seam 'Mark'; try { if ($pr) { $null = & $pr 'Window' $row.Name $after.Percent 1 } else { $null = & $Store.Invoke (Get-SIIndexMemberMarkSql -Mode Window) ([ordered]@{ I = [string]$row.Name; P = [string]$after.Percent }) 'nonquery' } } catch { } }
            & $end 'paused' ('{0} on {1}: {2} -- it resumes in the next idle window' -f $row.Name, $row.Table, $why); return
        }
        if ($stopWhy -and $siIxJobCtx.Resumable -and $after -and [string]$after.State -eq 'RUNNING') {
            # 3.1.83 review round 2: THE STOP OUTLASTED THE DRAIN -- the pause was asked, but SQL Server had not paused the build
            # within the 20 s a stop allows; it is paused as this execution's session ends (a resumable build is never lost with its
            # session). The row stays 'paused' -- never 'waiting' and never "cannot pause" -- so the next idle window resumes it; a
            # member build keeps its mark
            $why = if ($siIxJobCtx.StopWhy) { 'paused at {0}% or later -- stopped from outside ({1}); the pause was asked and had not taken effect within the 20 s a stop allows, so it pauses as the job ends; it resumes in the next idle window' -f $after.Percent, $siIxJobCtx.StopWhy }
                   else { 'paused at {0}% or later -- {1}; the pause was asked and had not taken effect while the job waited, so it pauses as the job ends; it resumes in the next idle window' -f $after.Percent, $stopWhy }
            $null = & $save 'paused' $why
            if ($siIxJobCtx.Member) { $siIxJobCtx.KeepMark = $true; $pr = & $seam 'Mark'; try { if ($pr) { $null = & $pr 'Progress' $row.Name $after.Percent 1 } else { $null = & $Store.Invoke (Get-SIIndexMemberMarkSql -Mode Progress) ([ordered]@{ I = [string]$row.Name; P = [string]$after.Percent }) 'nonquery' } } catch { } }
            & $end $(if ($siIxJobCtx.StopWhy) { 'stopped' } else { 'paused' }) ('WARNING: {0} on {1}: {2}' -f $row.Name, $row.Table, $why); return
        }
        if ($stopWhy -and $siIxJobCtx.Member) {
            $why = 'cancelled -- {0}; an index of the finding history''s members is never left half built, so every row is as it was -- it is built again in the next idle window' -f $stopWhy
            $null = & $save 'waiting' $why
            & $end $(if ($siIxJobCtx.StopWhy) { 'stopped' } else { 'waiting' }) ('{0} on {1}: {2}' -f $row.Name, $row.Table, $why); return
        }
        if ($stopWhy) {
            # (review round 2: a stop from outside is said as one -- never "for an update")
            # (a resumable build that left nothing paused -- the index is not there and no build of it is left: nothing was kept)
            $why = if ($siIxJobCtx.Resumable) { '{0} ({1}): no part of its build was left to resume -- it is built again in the next idle window' -f $(if ($siIxJobCtx.StopWhy) { 'stopped from outside' } else { 'stopped for an update' }), $stopWhy }
                   else { '{0} ({1}): {2} cannot pause, so it was cancelled -- it is built again in the next idle window' -f $(if ($siIxJobCtx.StopWhy) { 'stopped from outside' } else { 'stopped for an update' }), $stopWhy, $(if (Test-SIIndexBuildColumnstore -Statement ([string]$row.Statement)) { 'a columnstore index' } else { 'a filtered index' }) }
            $null = & $save 'waiting' $why
            & $end $(if ($siIxJobCtx.StopWhy) { 'stopped' } else { 'waiting' }) ('{0} on {1}: {2}' -f $row.Name, $row.Table, $why); return
        }
        $why = 'the build in an idle window failed ({0}) -- it waits for the next window; the release works without it' -f $(if ($err) { $err } else { 'the statement ended, the index is not there' })
        $null = & $save 'waiting' $why
        & $end 'failed' ('WARNING: {0} on {1}: {2}' -f $row.Name, $row.Table, $why)
    } } catch {
        $msg = Format-SIIndexBuildError -Exception $_.Exception
        if ($siIxJobCtx.Started) { $null = & $save 'waiting' ('the build stopped at "{0}" ({1}) -- it waits for the next window' -f $siIxJobCtx.Step, $msg) }
        $null = & $end 'failed' ('WARNING: the index build failed at "{0}" ({1})' -f $siIxJobCtx.Step, $msg)
    } finally {
        if (-not $siIxJobCtx.Outcome) {
            # the run was ended from outside (its execution stopped) -- no catch saw it: the row is set back, said once
            $state = 'waiting'
            if ($siIxJobCtx.Started) {
                $o2 = $null; try { $o2 = & $op $siIxJobCtx.Row.Table $siIxJobCtx.Row.Name } catch { }
                if ($o2 -and [string]$o2.State -eq 'PAUSED') { $state = 'paused'; if ($siIxJobCtx.Member -and $siIxJobCtx.Resumable) { $siIxJobCtx.KeepMark = $true } }
                $null = & $save $state ('the index build job was stopped at "{0}" without an outcome -- it is built again in the next idle window' -f $siIxJobCtx.Step)
            }
            $siIxJobCtx.Outcome = 'stopped'
            $siIxJobCtx.Line = ('WARNING: the run ended at "{0}" without an outcome (the job was stopped){1}' -f $siIxJobCtx.Step, $(if ($siIxJobCtx.Started) { ' -- the index row is set back to ' + $state + ', the next idle window builds it again' } else { '' }))
            $null = & $say $siIxJobCtx.Line
        }
        if ($siIxJobCtx.MarkSet -and -not $siIxJobCtx.KeepMark) {
            $mk = & $seam 'Mark'
            try { if ($mk) { $null = & $mk 'Clear' $siIxJobCtx.Row.Name 0 } else { $null = & $siIxJobCtx.Store.Invoke (Get-SIIndexMemberMarkSql -Mode Clear) ([ordered]@{ I = [string]$siIxJobCtx.Row.Name }) 'nonquery' } } catch { }
        }
        if ($siIxJobCtx.LeaseTaken) {
            $null = & $lease 'Exit'
            $null = & $say 'the mover lease is released'
        }
        # (review round 2: released by sp_releaseapplock before the connection closes -- Exit-SIIndexBuildAppLock)
        if ($siIxJobCtx.AppLockCn) { Exit-SIIndexBuildAppLock -Connection $siIxJobCtx.AppLockCn; $siIxJobCtx.AppLockCn = $null }
        if ($siIxJobCtx.LockTaken) {
            try { $x = & $seam 'ExitGate'; if ($x) { $null = & $x $Holder } else { $null = Exit-SIUpdaterRunGate -Store $Store -Holder $Holder } } catch { }
            $null = & $say 'the install''s lock is released'
        }
        $ixName = if ($siIxJobCtx.Row) { '{0}/{1}' -f $siIxJobCtx.Row.Table, $siIxJobCtx.Row.Name } else { 'none' }
        try { $null = & $siIxJobCtx.Log ('INDEX-BUILD outcome={0} index={1}' -f $siIxJobCtx.Outcome, $ixName) } catch { }
    }
    [pscustomobject]@{ ExitCode = (& $code $siIxJobCtx.Outcome); Outcome = $siIxJobCtx.Outcome; Line = $siIxJobCtx.Line
                       Index = $(if ($siIxJobCtx.Row) { $siIxJobCtx.Row.Name } else { '' }) }
}

function Get-SIIndexBuildQueuedRunSql {
    <# PURE. 3.1.121: how many runs wait in the pipeline's queue (0 without the table). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.PipelineQueue') IS NULL SELECT 0; ELSE SELECT COUNT(*) FROM cfg.PipelineQueue WHERE PipelineId = N'daily' AND State = N'Queued';"
}

function Get-SIIndexBuildRunWaits {
    <#
        3.1.121: why a rebuild that cannot pause makes way for a run ('' = none waits): a run in the pipeline's queue or -- on an
        install whose jobs run on their own schedules, which has no queue -- a collection that has started (the rule its start is
        decided by: Get-SIPartitionInPlaceRunWindowSql). NOT READ IS NOT "NONE WAITS": while the rebuild runs it is asked again, and
        after UnreadSeconds of failed reads in a row the answer is UnreadText -- the rebuild stops itself; before its start (-Start)
        three tries. -Context: the run's (Store, Seams, Log, AskEvery, UnreadSince). Never throws.
    #>
    param([Parameter(Mandatory)]$Context, [bool]$Start)
    $P = $script:SIPartitionInPlace
    $limit = if ($Context.Seams['UnreadSeconds']) { [int]$Context.Seams['UnreadSeconds'] } else { [int]$P.UnreadSeconds }
    for ($try = 1; ; $try++) {
        try {
            $why = ''
            if ($Context.Seams['RunWaits']) { $why = [string](& $Context.Seams['RunWaits']) }
            elseif ([int](& $Context.Store.Invoke (Get-SIIndexBuildQueuedRunSql) @{} 'scalar') -gt 0) { $why = 'a run waits in the queue' }
            else {
                $rw = ConvertTo-SIPartitionMoveRows (& $Context.Store.Invoke (Get-SIPartitionInPlaceRunWindowSql) @{ Stale = [string]$P.StaleMinutes; LoadHours = [string]$P.LoadHours } 'reader') | Select-Object -First 1
                if ($null -eq $rw) { throw 'the run record gave no answer' }
                if ([int](Get-SIPartitionMoveValue $rw 'Schedules') -eq 1 -and [int](Get-SIPartitionMoveValue $rw 'Running') -gt 0) { $why = 'a collection has started' }
            }
            $Context.UnreadSince = $null
            return $why
        } catch {
            if ($null -eq $Context.UnreadSince) {
                $Context.UnreadSince = [datetime]::UtcNow
                try { $null = & $Context.Log ('index build: {0} ({1}) -- asked again' -f $P.UnreadText, $_.Exception.Message) } catch { }
            }
        }
        if (-not $Start) { return $(if (([datetime]::UtcNow - $Context.UnreadSince).TotalSeconds -ge $limit) { $P.UnreadText } else { '' }) }
        if ($try -ge 3) { $Context.UnreadSince = $null; return $P.UnreadText }
        Start-Sleep -Seconds ([Math]::Min(5, [int]$Context.AskEvery))
    }
}

function Invoke-SIIndexBuildPartitionRun {
    <#
        #1317 ONE run of the job for THE COLLECTION PARTITIONS (engine\pro-settings\SI-ProPartitionMove.ps1
        Invoke-SIPartitionHousekeeping): started by the pipeline runner's idle wake-up only while SI_Data_RetireByPartition is
        on (SI_INDEXBUILD_PARTITIONS=1, the window's minutes, the keep count). The same rules as an index build: THE UPDATE
        GOES FIRST (asked before anything and every CheckSeconds while it works -- an update waiting or running, or the
        install's lock taken by the updater, stops it at the next range), the install's lock held while it works (a pipeline
        run waits; the window ends LeadMinutes before the next run), one outcome line whatever ends it:
            INDEX-BUILD outcome=<built|paused|nothing|not-now|failed|stopped> index=collection-partitions
        built = everything that waited is done; paused = it goes on in the next idle window; nothing = nothing waited.
        -Seams as Invoke-SIIndexBuildJob's (UpdateFirst, OtherRunning, Gate, Beat, ExitGate) plus
          UpdaterCron { } -> the updater job's timer (5 fields, UTC; '' = not known);
          Partitions { param($DeadlineUtc, $ShouldStop, $Keep) } -> Invoke-SIPartitionHousekeeping's result (tests); AskSeconds (int)
        Returns @{ ExitCode; Outcome; Line; Index }.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Holder, $Request, [hashtable]$Seams = @{}, [scriptblock]$Log = { param($m) Write-Host $m },
          [datetime]$NowUtc = [datetime]::UtcNow)
    $siPtCtx = [pscustomobject]@{ Store = $Store; Holder = $Holder; Seams = $Seams; C = (Get-SIIndexBuildContract); Log = $Log
                                  Outcome = ''; Line = ''; Step = 'start'; LockTaken = $false; LastAsk = [datetime]::MinValue; LastWhy = ''; AskEvery = 15; UnreadSince = $null }
    # how often the update / the lock is read while it works: CheckSeconds (a test seam AskSeconds may shorten it)
    $siPtCtx.AskEvery = [Math]::Max(1, $(if ($Seams.ContainsKey('AskSeconds') -and $Seams['AskSeconds']) { [int]$Seams['AskSeconds'] } else { [int]$siPtCtx.C.CheckSeconds }))
    $say = { param([string]$m) try { $null = & $siPtCtx.Log ('index build: ' + $m) } catch { } }
    $seam = { param([string]$n) if ($siPtCtx.Seams.ContainsKey($n) -and $siPtCtx.Seams[$n]) { $siPtCtx.Seams[$n] } else { $null } }
    $end = { param([string]$Outcome, [string]$Line) $siPtCtx.Outcome = $Outcome; $siPtCtx.Line = $Line; & $say $Line }
    $updateFirst = { $u = & $seam 'UpdateFirst'; if (-not $u) { return 'whether an update waits is not known to this run' }; [string](& $u) }
    try { $null = & {
        $siPtCtx.Step = 'look for an update'
        $u = ''; try { $u = & $updateFirst } catch { $u = ('whether an update waits could not be read ({0})' -f $_.Exception.Message) }
        if ("$u".Trim()) { & $end 'not-now' ('not now -- {0}; the update goes first, the collection partitions wait for the next idle window' -f $u); return }
        $siPtCtx.Step = 'look for another index build'
        $other = ''; try { $o = & $seam 'OtherRunning'; if ($o) { $other = [string](& $o) } } catch { $other = '' }
        if ("$other".Trim()) { & $end 'not-now' ('not now -- another index build runs ({0})' -f $other); return }
        $siPtCtx.Step = 'take the install''s lock'
        $gs = & $seam 'Gate'
        $g = if ($gs) { & $gs $Holder } else { Invoke-SIUpdaterRunGate -Store $Store -Holder $Holder -What 'the collection partitions of SecurityInsight' -BusyRetries 0 -TakeFrom '' }
        if (-not $g -or -not $g.Go) { & $end 'not-now' ('not now -- {0}; the pipeline runner starts it again at its next idle wake-up' -f $(if ($g) { $g.Reason } else { 'the install''s lock could not be asked for' })); return }
        $siPtCtx.LockTaken = [bool]$g.LockTaken
        $minutes = if ([int]$Request.Minutes -gt 0) { [int]$Request.Minutes } else { 60 }
        $deadline = $NowUtc.ToUniversalTime().AddMinutes($minutes)
        # asked before every range; the update / the lock read at most every CheckSeconds (the answer kept in between)
        $shouldStop = {
            # 3.1.83: the execution is being stopped (SIGTERM) -- at once, at the next range, never after the ask's interval
            $sx = ''; try { $st = & $seam 'Stopped'; $sx = if ($st) { [string](& $st) } else { Get-SIIndexBuildStopReason } } catch { $sx = '' }
            if ("$sx".Trim()) { $siPtCtx.LastWhy = "$sx".Trim(); return $siPtCtx.LastWhy }
            if (([datetime]::UtcNow - $siPtCtx.LastAsk).TotalSeconds -lt $siPtCtx.AskEvery) { return $siPtCtx.LastWhy }
            $siPtCtx.LastAsk = [datetime]::UtcNow
            $why = ''
            try { $why = [string](& $updateFirst) } catch { $why = '' }
            if (-not "$why".Trim() -and $siPtCtx.LockTaken) {
                $b = & $seam 'Beat'; $held = $true
                try { $held = if ($b) { [bool](& $b $siPtCtx.Holder 'the collection partitions') } else { [bool](@(Get-SIIndexReaderRows (& $siPtCtx.Store.Invoke (Get-SIIndexBuildLockBeatSql) ([ordered]@{ Holder = $siPtCtx.Holder; What = 'the collection partitions of SecurityInsight' }) 'reader'))[0].N -gt 0) } } catch { $held = $true }
                if (-not $held) { $why = 'the updater took the install''s lock' }
            }
            $siPtCtx.LastWhy = "$why".Trim()
            $siPtCtx.LastWhy
        }
        $siPtCtx.Step = 'collection partitions'
        & $say ('the collection partitions -- in an idle window, up to {0}' -f (Format-SIIndexDuration $minutes))
        $ps = & $seam 'Partitions'
        # 3.1.121: a rebuild that cannot pause runs on its own connection and is stopped for an update (the stop question) and for a
        # run that waits in the queue: neither ever waits for it
        $siPtOneGo = $null
        if ($Store.PSObject.Properties['Open'] -and $Store.Open) {
            $siPtOneGo = @{ Open = $Store.Open; BeatSeconds = [Math]::Min(15, $siPtCtx.AskEvery); RunWaits = { param([bool]$Start) Get-SIIndexBuildRunWaits -Context $siPtCtx -Start $Start }
                            # 3.1.130 (#1912): the updater's own timer ('' = not known): a rebuild starts only where it fits between two of its starts
                            UpdaterCron = { $siPtCron = ''; try { if ($siPtCtx.Seams['UpdaterCron']) { $siPtCron = [string](& $siPtCtx.Seams['UpdaterCron']) } } catch { $siPtCron = '' }; $siPtCron }
                            # 3.1.129: the table still answers others (a time limit of its own: a question that waits is the answer)
                            Answers = { $null = & $siPtCtx.Store.Invoke (Get-SIPartitionOthersProbeSql) @{} 'scalar' ([int]$script:SIPartitionInPlace.ProbeSeconds); $true } }
        }
        # (3.1.121: names of its own only -- the step has a $say too, and a handed-over { & $say } called itself there: no line came out)
        $siPtLog = { param($m) $null = & $siPtCtx.Log ('index build: ' + $m) }
        $r = if ($ps) { & $ps $deadline $shouldStop ([int]$Request.Keep) }
             else { Invoke-SIPartitionHousekeeping -Invoke $Store.Invoke -DeadlineUtc $deadline -ShouldStop $shouldStop -Keep ([int]$Request.Keep) -Log $siPtLog -Holder $Holder -Compress $true -OneGo $siPtOneGo }
        $removed = @($r.Removed).Count; $left = @($r.Left).Count
        $sum = '{0} retired collection(s) left by their partition, {1} left to the paced removal' -f $removed, $left
        switch ([string]$r.Status) {
            'done'     { & $end 'built' ('the collection partitions: everything that waited is done -- ' + $sum) }
            'progress' { & $end 'paused' ('the collection partitions: the next idle window goes on -- ' + $sum) }
            'nothing'  { & $end 'nothing' 'the collection partitions: nothing waits' }
            default    { & $end 'failed' ('WARNING: the collection partitions: a part did not finish -- ' + $sum + '; the paced removal goes on as before') }
        }
    } } catch {
        $null = & $end 'failed' ('WARNING: the collection partitions failed at "{0}" ({1}) -- the paced removal goes on as before' -f $siPtCtx.Step, $_.Exception.Message)
    } finally {
        if (-not $siPtCtx.Outcome) {
            $siPtCtx.Outcome = 'stopped'
            $siPtCtx.Line = ('WARNING: the run ended at "{0}" without an outcome (the job was stopped) -- the next idle window goes on' -f $siPtCtx.Step)
            $null = & $say $siPtCtx.Line
        }
        if ($siPtCtx.LockTaken) {
            try { $x = & $seam 'ExitGate'; if ($x) { $null = & $x $Holder } else { $null = Exit-SIUpdaterRunGate -Store $Store -Holder $Holder } } catch { }
            $null = & $say 'the install''s lock is released'
        }
        try { $null = & $siPtCtx.Log ('INDEX-BUILD outcome={0} index=collection-partitions' -f $siPtCtx.Outcome) } catch { }
    }
    [pscustomobject]@{ ExitCode = $(if ($siPtCtx.Outcome -in @('failed', 'stopped')) { 1 } else { 0 }); Outcome = $siPtCtx.Outcome; Line = $siPtCtx.Line; Index = 'collection-partitions' }
}

# =====================================================================================================================
#  THE UPDATER'S SIDE: the job kept present (new and existing installs alike), read back
# =====================================================================================================================
function Get-SIIndexBuildJobIdentity {
    <#
        PURE. The updater's own managed identity, from its job (ARM shape): the attached user-assigned identity whose client id
        the updater signs in with (SI_UPDATER_CLIENT_ID), else the only one attached. An updater that signs in by certificate
        has none to give. Returns @{ Ok; Id; ClientId; Problem }.
    #>
    param($UpdaterJob)
    $no = { param($p) [pscustomobject]@{ Ok = $false; Id = ''; ClientId = ''; Problem = $p } }
    if (-not $UpdaterJob) { return (& $no 'the updater job could not be read') }
    $env = @(Get-SIIndexBuildJobProp (@(Get-SIIndexBuildJobProp $UpdaterJob @('properties', 'template', 'containers'))[0]) @('env'))
    $val = { param($n) $hit = @($env | Where-Object { $_ -and [string](Get-SIIndexBuildJobProp $_ @('name')) -eq $n })[0]; if ($hit) { ([string](Get-SIIndexBuildJobProp $hit @('value'))).Trim() } else { '' } }
    $cid = & $val 'SI_UPDATER_CLIENT_ID'
    $ua = Get-SIIndexBuildJobProp $UpdaterJob @('identity', 'userAssignedIdentities')
    $keys = if (-not $ua) { @() } elseif ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }
    if (-not $keys.Count) { return (& $no ('the updater has no managed identity (it signs in {0}) -- the index build job runs as the updater''s managed identity' -f $(if ((& $val 'SI_UPDATER_AUTH') -match '(?i)cert|spn') { 'by certificate' } else { 'without one' }))) }
    $cidOf = { param($k) [string](Get-SIIndexBuildJobProp $ua @([string]$k, 'clientId')) }
    if ($cid) { foreach ($k in $keys) { if ((& $cidOf $k) -ieq $cid) { return [pscustomobject]@{ Ok = $true; Id = [string]$k; ClientId = (& $cidOf $k); Problem = '' } } } }
    if ($keys.Count -eq 1 -and (& $cidOf $keys[0])) { return [pscustomobject]@{ Ok = $true; Id = [string]$keys[0]; ClientId = (& $cidOf $keys[0]); Problem = '' } }
    & $no 'the updater''s managed identity could not be told apart from the other identities on its job'
}

function Get-SIIndexBuildJobBody {
    <# PURE. caj-si-index-build: manual trigger, one replica, no retry, the engine image with its DEFAULT entry point
       (container\Start-SIInContainer.ps1 -> SI_ROLE = index-build), the UPDATER's identity (+ the engine jobs' pull identity,
       for the image only), the floor size, tagged with its spec fingerprint; no secret. #>
    param([Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$EnvironmentId, [Parameter(Mandatory)][string]$Image,
          [Parameter(Mandatory)][string]$RegistryServer, [Parameter(Mandatory)][string]$PullIdentityId, [Parameter(Mandatory)][string]$IdentityId,
          [Parameter(Mandatory)][string]$IdentityClientId, [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater')
    $n = Get-SIIndexBuildJobNames
    $ua = [ordered]@{}; $ua[$IdentityId] = [ordered]@{}
    if ($PullIdentityId.ToLowerInvariant() -ne $IdentityId.ToLowerInvariant()) { $ua[$PullIdentityId] = [ordered]@{} }
    $env = @(
        [ordered]@{ name = 'SI_ROLE'; value = $n.Role }
        [ordered]@{ name = 'SI_ENGINE'; value = $n.Role }
        [ordered]@{ name = 'SI_INDEXBUILD_SERVER'; value = $Server }
        [ordered]@{ name = 'SI_INDEXBUILD_DATABASE'; value = $Database }
        [ordered]@{ name = 'SI_INDEXBUILD_MI_CLIENT_ID'; value = $IdentityClientId }
        [ordered]@{ name = 'SI_INDEXBUILD_SUBSCRIPTION_ID'; value = $SubscriptionId }
        [ordered]@{ name = 'SI_INDEXBUILD_RESOURCE_GROUP'; value = $ResourceGroup }
        [ordered]@{ name = 'SI_INDEXBUILD_UPDATER_JOB'; value = $UpdaterJob }
    )
    $tags = [ordered]@{ product = 'securityinsight' }; $tags[$n.TagName] = $n.TagValue
    $body = [ordered]@{
        location = $Location; tags = $tags
        identity = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $ua }
        properties = [ordered]@{
            environmentId = $EnvironmentId
            configuration = [ordered]@{
                triggerType = 'Manual'; replicaTimeout = $n.RunLimit; replicaRetryLimit = 0
                manualTriggerConfig = [ordered]@{ parallelism = 1; replicaCompletionCount = 1 }
                registries = @([ordered]@{ server = $RegistryServer; identity = $PullIdentityId })
            }
            template = [ordered]@{ containers = @([ordered]@{ name = $n.Container; image = $Image; resources = [ordered]@{ cpu = 0.5; memory = '1Gi' }; env = $env }) }
        }
    }
    $tags[$n.SpecTag] = Get-SIIndexBuildJobFingerprint -Body $body
    $body
}

function Get-SIIndexBuildJobFingerprint {
    <# PURE. What the job must be, as one short hash: its identities, its environment, its trigger and size -- NOT its image
       (every roll moves the image of every job that runs SI's image, this one too). #>
    param([Parameter(Mandatory)]$Body)
    $ids = @(Get-SIIndexBuildJobProp $Body @('identity', 'userAssignedIdentities')) | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { @($_.Keys) } elseif ($_) { @($_.PSObject.Properties | ForEach-Object { $_.Name }) } }
    $c0 = @(Get-SIIndexBuildJobProp $Body @('properties', 'template', 'containers'))[0]
    $env = @(Get-SIIndexBuildJobProp $c0 @('env') | Where-Object { $_ } | ForEach-Object { '{0}={1}' -f [string](Get-SIIndexBuildJobProp $_ @('name')), [string](Get-SIIndexBuildJobProp $_ @('value')) } | Sort-Object)
    $cfg = Get-SIIndexBuildJobProp $Body @('properties', 'configuration')
    $txt = 'ids:{0}|env:{1}|trigger:{2}|limit:{3}|cpu:{4}|mem:{5}' -f ((@($ids | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object)) -join ','), ($env -join ';'),
           [string](Get-SIIndexBuildJobProp $cfg @('triggerType')), [string](Get-SIIndexBuildJobProp $cfg @('replicaTimeout')),
           [string](Get-SIIndexBuildJobProp $c0 @('resources', 'cpu')), [string](Get-SIIndexBuildJobProp $c0 @('resources', 'memory'))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($txt)) | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Test-SIIndexBuildJobReadBack {
    <# PURE. Is the job as ARM returns it the one -Body describes? @{ Ok; Problem }. #>
    param($Job, [Parameter(Mandatory)]$Body)
    $n = Get-SIIndexBuildJobNames
    if (-not $Job) { return [pscustomobject]@{ Ok = $false; Problem = 'it is not there' } }
    $ps = [string](Get-SIIndexBuildJobProp $Job @('properties', 'provisioningState'))
    if ($ps -and $ps -ne 'Succeeded') { return [pscustomobject]@{ Ok = $false; Problem = ('Azure shows {0}' -f $ps) } }
    $want = [string](Get-SIIndexBuildJobProp $Body @('tags', $n.SpecTag))
    if ([string](Get-SIIndexBuildJobProp $Job @('tags', $n.SpecTag)) -ne $want) { return [pscustomobject]@{ Ok = $false; Problem = 'its settings are not the ones written' } }
    $env = @(Get-SIIndexBuildJobProp (@(Get-SIIndexBuildJobProp $Job @('properties', 'template', 'containers'))[0]) @('env'))
    if (-not @($env | Where-Object { $_ -and [string](Get-SIIndexBuildJobProp $_ @('name')) -eq 'SI_ROLE' -and [string](Get-SIIndexBuildJobProp $_ @('value')) -eq $n.Role }).Count) { return [pscustomobject]@{ Ok = $false; Problem = 'it does not carry SI_ROLE = index-build' } }
    $ua = Get-SIIndexBuildJobProp $Job @('identity', 'userAssignedIdentities')
    $keys = if (-not $ua) { @() } elseif ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }
    $mine = @((Get-SIIndexBuildJobProp $Body @('identity', 'userAssignedIdentities')).Keys)[0]
    if (-not @($keys | Where-Object { ([string]$_) -ieq [string]$mine }).Count) { return [pscustomobject]@{ Ok = $false; Problem = 'it does not run as the updater''s identity' } }
    [pscustomobject]@{ Ok = $true; Problem = '' }
}

function Invoke-SIIndexBuildJobEnsure {
    <#
        THE UPDATER KEEPS caj-si-index-build PRESENT, on every Pro run (existing installs reach the new-install state through
        the update): the engine jobs' image, environment and pull identity (Get-SIDbInitTemplateJob), the updater's own
        identity (Get-SIIndexBuildJobIdentity), the Pro database. A job that already is what it must be is left alone (its
        spec fingerprint; the image is the roll's); otherwise ONE PUT, then READ BACK until Azure has made it. Never throws;
        nothing here holds an update. -Arm { param($Method, $Path, $Body) } (GET: $null = not found), -Lists { param($Kind) }
        ('jobs'), -Sleep. Returns @{ Ok; Action = kept | made | updated | not-ready | failed; Reason }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Lists, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [string]$Server, [string]$Database, [string]$UpdaterJob = 'caj-si-updater',
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Polls = 30,
          # #1864: SETUP moves this job to the engine jobs' image too (the roll does it in an update); a run going on is not stopped
          [switch]$EngineImage)
    $n = Get-SIIndexBuildJobNames
    $imgOf = { param($j) [string](Get-SIIndexBuildJobProp (@(Get-SIIndexBuildJobProp $j @('properties', 'template', 'containers'))[0]) @('image')) }
    $res = { param($ok, $a, $why) [pscustomobject]@{ Ok = $ok; Action = $a; Reason = $why } }
    try {
        if (-not "$Server".Trim() -or -not "$Database".Trim()) { return (& $res $true 'not-ready' 'the index build job: this install has no Pro database -- nothing to build') }
        if (-not (Get-Command -Name Get-SIDbInitTemplateJob -ErrorAction SilentlyContinue)) { return (& $res $true 'not-ready' 'the index build job: this release does not carry the job template reader -- checked again at the next update') }
        $jobs = @(& $Lists 'jobs' | Where-Object { $_ })
        $tpl = Get-SIDbInitTemplateJob -Jobs $jobs
        if (-not $tpl.Ok) { return (& $res $true 'not-ready' ('the index build job: {0} -- checked again at the next update' -f $tpl.Problem)) }
        $upd = @($jobs | Where-Object { [string](Get-SIIndexBuildJobProp $_ @('name')) -ieq $UpdaterJob })[0]
        $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
        if (-not $upd) { $upd = & $Arm 'GET' ('{0}/{1}?api-version={2}' -f $base, $UpdaterJob, $n.AppApi) $null }
        $mi = Get-SIIndexBuildJobIdentity -UpdaterJob $upd
        if (-not $mi.Ok) { return (& $res $true 'not-ready' ('the index build job: {0} -- the indexes that wait are built by the next update instead' -f $mi.Problem)) }
        $body = Get-SIIndexBuildJobBody -Location $tpl.Location -EnvironmentId $tpl.EnvironmentId -Image $tpl.Image -RegistryServer $tpl.RegistryServer -PullIdentityId $tpl.PullIdentityId `
                    -IdentityId $mi.Id -IdentityClientId $mi.ClientId -Server $Server -Database $Database -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $UpdaterJob
        $path = '{0}/{1}?api-version={2}' -f $base, $n.Job, $n.AppApi
        $cur = & $Arm 'GET' $path $null
        $moveImage = [bool]($EngineImage -and $cur -and (& $imgOf $cur) -cne [string]$tpl.Image)
        if ($cur -and -not $moveImage -and (Test-SIIndexBuildJobReadBack -Job $cur -Body $body).Ok) { return (& $res $true 'kept' ('the index build job {0} is there as it must be (read back)' -f $n.Job)) }
        # an existing job keeps the image the roll gave it (the fingerprint leaves the image out)
        if ($cur -and -not $moveImage) { $img = [string](Get-SIIndexBuildJobProp (@(Get-SIIndexBuildJobProp $cur @('properties', 'template', 'containers'))[0]) @('image')); if ($img -match '/si-orchestrator[:@]') { $body.properties.template.containers[0].image = $img } }
        # the marks of that image stay with it (the version it was built from, its digest)
        if (Get-Command -Name Set-SIBodyImageMarks -ErrorAction SilentlyContinue) {
            $from = if ($cur -and -not $moveImage) { $cur } else { @($jobs | Where-Object { [string](Get-SIIndexBuildJobProp $_ @('name')) -eq $tpl.Name })[0] }
            Set-SIBodyImageMarks -Body $body -CodeVersion (Get-SIResourceTag -Resource $from -Name (Get-SIImageMarkNames).Code)
        }
        $null = & $Arm 'PUT' $path $body
        $rb = $null; $job = $null
        for ($i = 0; $i -lt [Math]::Max(1, $Polls); $i++) {
            $job = & $Arm 'GET' $path $null
            $rb = Test-SIIndexBuildJobReadBack -Job $job -Body $body
            if ($rb.Ok -and $moveImage -and (& $imgOf $job) -cne [string]$tpl.Image) { $rb = [pscustomobject]@{ Ok = $false; Problem = 'it still names the older image' } }
            $ps = [string](Get-SIIndexBuildJobProp $job @('properties', 'provisioningState'))
            if ($rb.Ok -or $ps -in 'Failed', 'Canceled') { break }
            & $Sleep 10
        }
        if (-not $rb.Ok) { return (& $res $false 'failed' ('WARNING: the index build job {0} did not read back right ({1}) -- the next update tries again; the indexes that wait keep waiting' -f $n.Job, $rb.Problem)) }
        & $res $true $(if ($cur) { 'updated' } else { 'made' }) ('the index build job {0} was {1} and read back (it runs as the updater''s identity {2})' -f $n.Job, $(if ($cur) { 'brought up to date' } else { 'made' }), $mi.ClientId)
    } catch {
        & $res $false 'failed' ('WARNING: the index build job could not be kept present ({0}) -- the next update tries again' -f $_.Exception.Message)
    }
}
