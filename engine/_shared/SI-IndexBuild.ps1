#Requires -Version 5.1
<#
    SecurityInsight Pro -- INDEXES THAT DO NOT FIT AN UPDATE (#1050, owner 2026-11-01).

    Live 2026-11-01 (a ring 2 install, 3.0.9 -> 3.0.10): the update said "up to 10 min" for its indexes on large tables and
    then built a FILTERED index on the findings table (17.2 million rows) for more than two hours. A filtered index cannot be
    built resumably, so it cannot pause at the update's time; the install and the queued pipeline run waited behind it.

    THE RULE (no cap on size -- an estimate from this database's own measured rate):
      * the pages to read = the table's in-row pages (sys.partitions + sys.allocation_units: a build reads every page of
        the table whatever its filter); the rate = pages per second this database has built before (cfg.InstallState
        'IndexBuildRate', the median of the newest measured builds), else what a resumable build here has done so far,
        else a timed sample read of the table (TABLESAMPLE) taken as half the build rate (a build reads, sorts and writes);
      * estimate = pages / rate x a margin (the spread of the measured builds; 1.5 until three are measured);
      * an update builds a non-resumable index only when its estimate fits the update's minutes; otherwise the index WAITS
        (cfg.IndexBuild, one row per index, with the statement and why) and the release runs without it;
      * a waiting index is built when the install is idle long enough: the pipeline runner's wake-up starts THE INDEX BUILD
        JOB caj-si-index-build (#1111, owner 2026-11-05: "why not split this into 2 jobs" / "we cannot have env that doesnt
        upd suddently") when no run, step, data sync, data out or update is going and the estimate ends before the next
        scheduled run; the job takes the install's lock (a pipeline run waits for it) and beats it while the index builds;
      * THE UPDATE ALWAYS GOES FIRST (#1111): the job never starts while an update waits (the updater's wait mark) or runs;
        while it builds it checks both every CheckSeconds -- and whether it still holds the install's lock, which the
        updater may take from it at once. Either = a resumable build is PAUSED (ALTER INDEX ... PAUSE; the row 'paused',
        resumed in a later idle window), a filtered one (it cannot pause) is cancelled and waits again; the lock is freed
        and the job ends. The updater never waits for an index build and no longer has an index-build mode;
      * NO INDEX WAITS FOR EVER (owner 2026-11-01): one that has waited 7 days without an idle window long enough is
        built at the next idle moment, once, said in plain words -- the next run waits for it.
    Every build that ran long enough to measure records its rate, so the next estimate is this database's own.
    PowerShell 5.1 and 7. No PowerShell modules.
#>

$script:SIIndexBuild = @{
    Table           = 'cfg.IndexBuild'
    RateRow         = 'IndexBuildRate'
    RateKeep        = 7          # the newest measured builds the median is taken over (older ones age out; not a size limit)
    ReadFactor      = 2.0        # a sample READ rate / this = the build rate, until this database has measured a build
    MarginFew       = 1.5        # the estimate's margin while fewer than three builds are measured
    MarginLeast     = 1.2        # the least margin once they are (the measured spread decides above it)
    SamplePages     = 20000      # the timed sample read reads about this many pages (a few seconds on any tier)
    MeasureSeconds  = 60         # a build shorter than this is not recorded as a rate (too short to measure)
    BeatSeconds     = 30         # the install's lock is beaten this often while an index builds
    SayEveryMinutes = 5          # one line while it builds, this often
    WaitDays        = 7          # an index that has waited this long is built at the next idle moment (once)
    LeadMinutes     = 15         # a window build must end this long before the next run starts
    ResumeMinutes   = 10         # a resumable build (new or paused) starts when the window has at least this many minutes
    CheckSeconds    = 15         # while it builds, the job looks this often for an update (and beats the install's lock)
    # #1485 review (coordinator 2026-11-29): an index of the finding history's members starts only with a KNOWN estimate (with
    # no rate measured on this database yet: the table's pages at MemberDefaultPps, a conservative build rate in pages a second,
    # with the few-builds margin). Every one is built RESUMABLE: a slice of the WHOLE window each time (round 4: the time before
    # the next run, or MemberIdleSliceMinutes when no run is due -- so a long build finishes in as few windows as possible),
    # paused at its end and resumed in the next until done; an update pauses it. A build whose percent has not moved across
    # MemberStallWindows windows is aborted and started again (one WARNING). While one is paused the partition step skips
    # what SQL refuses beside it; after MemberSkipWarnRuns such steps in a row it says so with a WARNING every run.
    MemberIdleSliceMinutes = 1440
    MemberDefaultPps       = 500
    MemberSkipWarnRuns     = 7
    MemberStallWindows     = 3
    # #1316 follow-up (coordinator 2026-11-23): an install whose runs go back to back has no idle window. An index that has
    # waited GapAfterHours is built in the GAP before a scheduled run starts (also the gap after an update): the run starts
    # late, at most GapLateMinutes (a resumable build pauses there; a non-resumable one starts only when its estimate fits --
    # or the once-after-WaitDays build), at most once per GapEveryHours per index, never again within GapRetryMinutes of an
    # index build job start (a start that did not take the lock never holds run after run).
    GapAfterHours   = 24
    GapLateMinutes   = 180
    GapEveryHours   = 24
    GapRetryMinutes = 60
    Job             = 'caj-si-index-build'   # #1111: the index build job (its own job; the updater only updates)
    Role            = 'index-build'          # its SI_ROLE (container\Start-SIInContainer.ps1 hands it to its entry)
    WaitTag         = 'si-update-waits'      # the updater's wait mark on its own job (the same tag the runner reads)
}

function Get-SIIndexBuildContract { $script:SIIndexBuild }

# =====================================================================================================================
#  The size of a table -- catalog views only (the updater's db_ddladmin sees them; no VIEW DATABASE STATE needed)
# =====================================================================================================================
function Get-SIIndexTablePagesSql {
    @'
SET NOCOUNT ON;
SELECT CONVERT(bigint, ISNULL(SUM(a.used_pages), 0)) AS Pages,
       CONVERT(bigint, ISNULL(SUM(CASE WHEN a.type = 1 THEN p.rows ELSE 0 END), 0)) AS RowCnt
  FROM sys.partitions AS p
  JOIN sys.allocation_units AS a ON a.container_id = p.hobt_id AND a.type IN (1, 3)
 WHERE p.object_id = OBJECT_ID(@T) AND p.index_id IN (0, 1);
'@
}

function Get-SIIndexRowValue {
    <# PURE. One column of a row from any reader seam (hashtable, dictionary, object, DataRow). #>
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    if ($Row -is [System.Collections.IDictionary]) { return $Row[$Name] }
    if ($Row -is [System.Data.DataRow]) { return $Row[$Name] }
    $p = $Row.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    $null
}

function Get-SIIndexReaderRows {
    <# The rows of a reader call, flattened (a seam may answer one array of rows, or the rows one by one). #>
    param($Answer)
    @($Answer | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and -not ($_ -is [DBNull]) })
}

function Get-SIIndexTablePages {
    <# @{ Pages; Rows } of -Table ('schema.table'), or $null when it cannot be read. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Table)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIIndexTablePagesSql) ([ordered]@{ T = $Table }) 'reader'))
        if (-not $r.Count) { return $null }
        $p = Get-SIIndexRowValue $r[0] 'Pages'; $n = Get-SIIndexRowValue $r[0] 'RowCnt'
        if ($null -eq $p -or $p -is [DBNull]) { return $null }
        $pages = [long]0; if (-not [long]::TryParse("$p", [ref]$pages)) { return $null }
        $rows = [long]0; [void][long]::TryParse("$n", [ref]$rows)
        [pscustomobject]@{ Pages = $pages; Rows = $rows }
    } catch { $null }
}

# =====================================================================================================================
#  The rate -- this database's own
# =====================================================================================================================
function ConvertFrom-SIIndexRateValue {
    <# PURE. cfg.InstallState 'IndexBuildRate' value -> the samples @( @{ Pps; Pages; Seconds } ), newest first. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return @() }
    try {
        $o = $Value | ConvertFrom-Json -ErrorAction Stop
        @(@($o.s) | Where-Object { $null -ne $_ } | ForEach-Object {
            $a = @($_)
            if ($a.Count -ge 3 -and [double]$a[0] -gt 0) { [pscustomobject]@{ Pps = [double]$a[0]; Pages = [long]$a[1]; Seconds = [long]$a[2] } }
        })
    } catch { @() }
}

function ConvertTo-SIIndexRateValue {
    <# PURE. The samples (newest first) -> the stored value: {"s":[[pps,pages,seconds],...]} -- the newest RateKeep, within
       the 400 characters cfg.InstallState holds (the oldest dropped first). #>
    param([object[]]$Samples = @())
    $keep = @($Samples | Where-Object { $null -ne $_ } | Select-Object -First $script:SIIndexBuild.RateKeep)
    for ($n = $keep.Count; $n -ge 0; $n--) {
        $arr = @($keep | Select-Object -First $n | ForEach-Object { , @([Math]::Round([double]$_.Pps, 1), [long]$_.Pages, [long]$_.Seconds) })
        $v = ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ s = @($arr) })
        if ($v.Length -le 400) { return $v }
    }
    '{"s":[]}'
}

function Read-SIIndexBuildRate {
    <# The measured samples of this database (newest first); none when the row or the table is not there. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = @N;" ([ordered]@{ N = $script:SIIndexBuild.RateRow }) 'reader'))
        if (-not $r.Count) { return @() }
        $v = Get-SIIndexRowValue $r[0] 'Value'
        @(ConvertFrom-SIIndexRateValue -Value $(if ($null -eq $v -or $v -is [DBNull]) { '' } else { [string]$v }))
    } catch { @() }
}

function Add-SIIndexBuildRateSample {
    <# One measured build (pages read, seconds) added to this database's rate. A build shorter than MeasureSeconds is not a
       measurement. Returns $true when recorded. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [long]$Pages, [double]$Seconds, [string]$By = 'caj-si-updater')
    if ($Pages -le 0 -or $Seconds -lt $script:SIIndexBuild.MeasureSeconds) { return $false }
    try {
        $now = @(Read-SIIndexBuildRate -Invoke $Invoke)
        $s = @([pscustomobject]@{ Pps = ($Pages / $Seconds); Pages = $Pages; Seconds = [long][Math]::Round($Seconds) }) + $now
        $sql = @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = @N)
        UPDATE cfg.InstallState SET Value = @V, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = @N;
    ELSE INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (@N, @V, NULL, @By);
END
'@
        $null = & $Invoke $sql ([ordered]@{ N = $script:SIIndexBuild.RateRow; V = (ConvertTo-SIIndexRateValue -Samples $s); By = $By }) 'nonquery'
        $true
    } catch { $false }
}

# =====================================================================================================================
#  #1485 review (coordinator 2026-11-29): an index of the finding history's members -- a known, capped estimate, and the
#  mark the update reads (when the build should end) and writes (cancel it)
# =====================================================================================================================
function Get-SIIndexMemberRate {
    <# PURE. The rate a member index's estimate uses: this database's measured builds, else a conservative default (never
       unknown). #>
    param([object[]]$Samples = @())
    $r = Get-SIIndexBuildRate -Samples $Samples
    if ($r.Known) { return $r }
    [pscustomobject]@{ Known = $true; PagesPerSecond = [double]$script:SIIndexBuild.MemberDefaultPps; Margin = [double]$script:SIIndexBuild.MarginFew
                       Source = 'a conservative default rate (no build measured on this database yet)' }
}

function Get-SIIndexMemberBuildPlan {
    <# PURE. Whether and how a member index build starts: a KNOWN estimate (> 0 minutes) is required. Every one is built
       RESUMABLE (review rounds 3 and 4, coordinator 2026-11-29): a slice of the WHOLE window each time -- the run's
       -RequestMinutes, or MemberIdleSliceMinutes when no run is due (0) -- paused at its end and resumed in the next until done.
       @{ Go; Cap (the slice); Resumable (more than one window is likely); Why }. #>
    param([int]$EstMinutes, [int]$RequestMinutes = 0)
    # (round 4: the whole window -- the time before the next run, or the idle slice when no run is due)
    $cap = if ($RequestMinutes -gt 0) { $RequestMinutes } else { [int]$script:SIIndexBuild.MemberIdleSliceMinutes }
    $why = if ($EstMinutes -le 0) { 'its time is not known' } else { '' }
    [pscustomobject]@{ Go = (-not $why); Cap = $cap; Resumable = ($EstMinutes -gt $cap); Why = $why }
}

# ---- the member build's MARK: cfg.InstallState 'SI_IndexBuild.Member' = {"i": index, "s": the run's start (UTC), "e": the
# estimate (minutes), "r": 1 = resumable, "p": percent done, "c": 1 = the update asks it to stop}. Written by the job while a
# member index builds; a resumable one keeps it between its windows until it is built. The update reads it (when the build
# should end, whether to pause it) and writes "c". #1497's aborts and the schema's guard leave exactly the marked resumable
# build alone. The update's copy: SI-UpdaterDatabase.ps1 Get-SIUpdaterMemberMarkSql (the same SQL; a test holds them together).
$script:SIIndexMemberMarkRow = 'SI_IndexBuild.Member'
function Get-SIIndexMemberMarkSql {
    <# PURE. -Mode Start (@I, @E minutes, @R 0/1; a resumable index's percent kept), Progress (@I, @P), Clear (@I: only its own),
       Cancel (@I), Read (I, StartUtc, EstMinutes, Resumable, Percent, Cancel; no row = none). #>
    param([Parameter(Mandatory)][ValidateSet('Start', 'Progress', 'Window', 'Clear', 'Read', 'Cancel')][string]$Mode)
    $head = "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; "
    $mine = "Name = N'SI_IndexBuild.Member' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.i') = @I"
    switch ($Mode) {
        'Start' {
            $head + @"
DECLARE @old nvarchar(max) = (SELECT Value FROM cfg.InstallState WHERE Name = N'SI_IndexBuild.Member');
-- (a NEW build -- @N = 1 -- starts every count from nought; a resumed one keeps its percent, its skips and its stall count)
DECLARE @same bit = CASE WHEN ISJSON(@old) = 1 AND JSON_VALUE(@old, '$.i') = @I AND ISNULL(TRY_CONVERT(int, @N), 1) = 0 THEN 1 ELSE 0 END;
DECLARE @p decimal(5, 1) = CASE WHEN @same = 1 THEN ISNULL(TRY_CONVERT(decimal(5, 1), JSON_VALUE(@old, '$.p')), 0) ELSE 0 END;
DECLARE @k int = CASE WHEN @same = 1 THEN ISNULL(TRY_CONVERT(int, JSON_VALUE(@old, '$.k')), 0) ELSE 0 END;
DECLARE @st int = CASE WHEN @same = 1 THEN ISNULL(TRY_CONVERT(int, JSON_VALUE(@old, '$.st')), 0) ELSE 0 END;
DECLARE @wp decimal(5, 1) = CASE WHEN @same = 1 THEN TRY_CONVERT(decimal(5, 1), JSON_VALUE(@old, '$.wp')) ELSE NULL END;
DECLARE @v nvarchar(400) = (SELECT CONVERT(nvarchar(128), @I) AS i, CONVERT(nvarchar(33), SYSUTCDATETIME(), 126) AS s, TRY_CONVERT(int, @E) AS e,
                                   CASE WHEN TRY_CONVERT(int, @R) = 1 THEN 1 ELSE 0 END AS r, @p AS p, 0 AS c, @k AS k, @st AS st, @wp AS wp FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
IF @old IS NOT NULL UPDATE cfg.InstallState SET Value = @v, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-index-build' WHERE Name = N'SI_IndexBuild.Member';
ELSE INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SI_IndexBuild.Member', @v, NULL, N'caj-si-index-build');
"@
        }
        'Progress' { $head + "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.p', TRY_CONVERT(decimal(5, 1), @P)), UpdatedAt = SYSUTCDATETIME() WHERE $mine;" }
        # (at the END of a window: its percent, and how many windows in a row it has not moved -- the stall rule)
        'Window'   { $head + "UPDATE cfg.InstallState SET Value = JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(Value, '$.st', CASE WHEN TRY_CONVERT(decimal(5, 1), @P) <= ISNULL(TRY_CONVERT(decimal(5, 1), JSON_VALUE(Value, '$.wp')), -1) + 0.05 THEN ISNULL(TRY_CONVERT(int, JSON_VALUE(Value, '$.st')), 0) + 1 ELSE 0 END), '$.wp', TRY_CONVERT(decimal(5, 1), @P)), '$.p', TRY_CONVERT(decimal(5, 1), @P)), UpdatedAt = SYSUTCDATETIME() WHERE $mine;" }
        'Clear'    { $head + "DELETE FROM cfg.InstallState WHERE $mine;" }
        'Cancel'   { $head + "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.c', 1), UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE $mine;" }
        'Read'     { Get-SIIndexMemberMarkReadSql }
    }
}

function Get-SIIndexMemberMarkedSkipSql {
    <# PURE. The statement that takes the MARKED resumable member build (its mark's index, resumable) out of a table variable of
       resumable operations about to be aborted -- the one #1497's aborts (SI-ProPartitionMove.ps1 Get-SIHistoryMemberAbortSql,
       SI-UpdaterDatabase.ps1 Invoke-SIUpdaterMemberRebuildAbort) and the schema's guard (sql\si-data-schema.sql) leave alone.
       Each carries this text for its own table variable and column (a test holds them together). #>
    param([string]$Table = '@a', [string]$Column = 'N')
    "IF OBJECT_ID(N'cfg.InstallState', N'U') IS NOT NULL DELETE siA FROM $Table AS siA WHERE EXISTS (SELECT 1 FROM cfg.InstallState AS siMk WHERE siMk.Name = N'SI_IndexBuild.Member' AND ISJSON(siMk.Value) = 1 AND JSON_VALUE(siMk.Value, '$.i') = siA.$Column AND JSON_VALUE(siMk.Value, '$.r') = '1');"
}

function Get-SIIndexMemberMarkReadSql {
    <# PURE. The member build's mark, READ only (I, StartUtc, EstMinutes, Resumable, Percent, Cancel, Stalled, Skips; no row = none)
       -- the one statement of the mark the ENGINE runs (the data sync's serve step: the WARNING with the percent; SELECT, granted).
       Its writes (Get-SIIndexMemberMarkSql) run only as the updater's identity. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; SELECT JSON_VALUE(Value, '$.i') AS I, TRY_CONVERT(datetime2(3), JSON_VALUE(Value, '$.s')) AS StartUtc, TRY_CONVERT(int, JSON_VALUE(Value, '$.e')) AS EstMinutes, TRY_CONVERT(int, JSON_VALUE(Value, '$.r')) AS Resumable, TRY_CONVERT(decimal(5, 1), JSON_VALUE(Value, '$.p')) AS [Percent], TRY_CONVERT(int, JSON_VALUE(Value, '$.c')) AS Cancel, TRY_CONVERT(int, JSON_VALUE(Value, '$.st')) AS Stalled, TRY_CONVERT(int, JSON_VALUE(Value, '$.k')) AS Skips FROM cfg.InstallState WHERE Name = N'SI_IndexBuild.Member' AND ISJSON(Value) = 1;"
}

function Read-SIIndexMemberMark {
    <# The mark (Get-SIIndexMemberMarkReadSql) as an object, or $null. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIIndexMemberMarkReadSql) @{} 'reader'))
        if (-not $r.Count) { return $null }
        $v = { param($n) $x = Get-SIIndexRowValue $r[0] $n; if ($x -is [DBNull]) { $null } else { $x } }
        [pscustomobject]@{ Index = [string](& $v 'I'); StartUtc = (& $v 'StartUtc'); EstMinutes = [int](& $v 'EstMinutes'); Resumable = ([int](& $v 'Resumable') -eq 1)
                           Percent = [double](& $v 'Percent'); Cancel = ([int](& $v 'Cancel') -eq 1); Stalled = [int](& $v 'Stalled'); Skips = [int](& $v 'Skips') }
    } catch { $null }
}

function Test-SIIndexMemberCancel {
    <# Whether the update asked the member build of -Index to stop (its mark's "c"). Never throws ($false). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Index)
    $m = Read-SIIndexMemberMark -Invoke $Invoke
    [bool]($m -and $m.Index -eq $Index -and $m.Cancel)
}


function Get-SIIndexResumableRateSql {
    @'
SET NOCOUNT ON;
DECLARE @b TABLE (P bigint NOT NULL, Pct float NOT NULL, M float NOT NULL);
IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL
  INSERT @b (P, Pct, M) EXEC (N'SELECT CONVERT(bigint, ISNULL(page_count, 0)), CONVERT(float, ISNULL(percent_complete, 0)), CONVERT(float, ISNULL(total_execution_time, 0)) FROM sys.index_resumable_operations');
SELECT P, Pct, M FROM @b;
'@
}

function Get-SIIndexResumableRate {
    <# Pages per second a resumable build on this database has done so far (its pages x its percent / its minutes), the
       highest-volume one; $null when there is none to read. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $best = $null; $bestPages = 0.0
        foreach ($r in @(Get-SIIndexReaderRows (& $Invoke (Get-SIIndexResumableRateSql) @{} 'reader'))) {
            $p = [double](Get-SIIndexRowValue $r 'P'); $pct = [double](Get-SIIndexRowValue $r 'Pct'); $m = [double](Get-SIIndexRowValue $r 'M')
            $done = $p * $pct / 100.0
            if ($done -gt 0 -and $m -gt 0 -and $done -gt $bestPages) { $bestPages = $done; $best = $done / ($m * 60.0) }
        }
        $best
    } catch { $null }
}

function Get-SIIndexSamplePercent {
    <# PURE. The TABLESAMPLE percent that reads about SamplePages of -Pages (the whole table when it is smaller). #>
    param([long]$Pages)
    if ($Pages -le $script:SIIndexBuild.SamplePages) { return 100.0 }
    [Math]::Max(0.001, [Math]::Round(100.0 * $script:SIIndexBuild.SamplePages / $Pages, 4))
}

function Measure-SIIndexReadRate {
    <# A timed sample read of -Table (TABLESAMPLE SYSTEM -- random pages, as a build reads them from storage): pages per
       second READ, or $null. -Clock (tests): { } -> seconds elapsed since the previous call. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Table, [long]$Pages, [scriptblock]$Clock)
    try {
        if ($Pages -le 0 -or $Table -notmatch '^\w+\.\w+$') { return $null }
        $pct = Get-SIIndexSamplePercent -Pages $Pages
        $sch, $tab = $Table -split '\.', 2
        $sql = 'SET NOCOUNT ON; SELECT COUNT_BIG(*) AS N FROM {0}.{1} TABLESAMPLE SYSTEM ({2} PERCENT) WITH (NOLOCK);' -f (Get-SIIndexQuotedName $sch), (Get-SIIndexQuotedName $tab), $pct.ToString('0.####', [Globalization.CultureInfo]::InvariantCulture)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $null = & $Invoke $sql @{} 'reader'
        $sw.Stop()
        $sec = if ($Clock) { [double](& $Clock) } else { $sw.Elapsed.TotalSeconds }
        $read = $Pages * $pct / 100.0
        if ($sec -le 0) { $sec = 0.001 }
        $read / $sec
    } catch { $null }
}

function Get-SIIndexBuildRate {
    <#
        PURE. The build rate to estimate with: -Samples (this database's measured builds, newest first) > -ResumableRate (a
        resumable build here, pages per second) > -ReadRate (a timed sample read, pages per second, / ReadFactor). Returns
        @{ Known; PagesPerSecond; Margin; Source }.
    #>
    param([object[]]$Samples = @(), $ResumableRate, $ReadRate)
    $S = $script:SIIndexBuild
    # (not $s: PowerShell names are case-insensitive, $S is the contract)
    $smp = @($Samples | Where-Object { $null -ne $_ -and [double]$_.Pps -gt 0 })
    if ($smp.Count) {
        $sorted = @($smp | ForEach-Object { [double]$_.Pps } | Sort-Object)
        $mid = [int][Math]::Floor($sorted.Count / 2)
        $median = if ($sorted.Count % 2) { $sorted[$mid] } else { ($sorted[$mid - 1] + $sorted[$mid]) / 2.0 }
        $margin = if ($smp.Count -lt 3) { [double]$S.MarginFew } else { [Math]::Max([double]$S.MarginLeast, $median / $sorted[0]) }
        return [pscustomobject]@{ Known = $true; PagesPerSecond = $median; Margin = [Math]::Round([double]$margin, 2); Source = ('measured on this database ({0} build(s))' -f $smp.Count) }
    }
    if ($null -ne $ResumableRate -and [double]$ResumableRate -gt 0) {
        return [pscustomobject]@{ Known = $true; PagesPerSecond = [double]$ResumableRate; Margin = $S.MarginFew; Source = 'a resumable build on this database' }
    }
    if ($null -ne $ReadRate -and [double]$ReadRate -gt 0) {
        return [pscustomobject]@{ Known = $true; PagesPerSecond = ([double]$ReadRate / $S.ReadFactor); Margin = $S.MarginFew; Source = 'a timed sample read of the table' }
    }
    [pscustomobject]@{ Known = $false; PagesPerSecond = 0.0; Margin = $S.MarginFew; Source = 'no rate could be measured' }
}

function Get-SIIndexBuildEstimate {
    <# PURE. -Pages at -Rate (Get-SIIndexBuildRate) -> @{ Known; Minutes (whole, at least 1); Pages; PagesPerSecond; Source }. #>
    param([long]$Pages, [Parameter(Mandatory)]$Rate)
    if (-not $Rate.Known -or $Pages -lt 0) { return [pscustomobject]@{ Known = $false; Minutes = 0; Pages = $Pages; PagesPerSecond = 0.0; Source = [string]$Rate.Source } }
    $min = $Pages / [double]$Rate.PagesPerSecond / 60.0 * [double]$Rate.Margin
    [pscustomobject]@{ Known = $true; Minutes = [int][Math]::Max(1, [Math]::Ceiling($min)); Pages = $Pages; PagesPerSecond = [double]$Rate.PagesPerSecond; Source = [string]$Rate.Source }
}

function New-SIIndexBuildEstimator {
    <#
        The estimator one schema apply uses: { param($Index) } -> Get-SIIndexBuildEstimate's answer. The rate is read ONCE
        (the stored samples, else a resumable build), a table's pages and sample read once per table. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $cache = @{ Samples = $null; Resumable = $null; Read = @{}; Pages = @{} }
    $inv = $Invoke
    # the functions, captured: a closure's own scope does not see functions dot-sourced into a function (the updater loads
    # this file inside its database step) -- a captured function runs where it was defined
    $fPages = ${function:Get-SIIndexTablePages}; $fSamples = ${function:Read-SIIndexBuildRate}; $fResumable = ${function:Get-SIIndexResumableRate}
    $fRead = ${function:Measure-SIIndexReadRate}; $fRate = ${function:Get-SIIndexBuildRate}; $fEst = ${function:Get-SIIndexBuildEstimate}
    {
        param($Index)
        try {
            $t = [string]$Index.Table
            if (-not $cache.Pages.ContainsKey($t)) { $cache.Pages[$t] = & $fPages -Invoke $inv -Table $t }
            $pg = $cache.Pages[$t]
            if (-not $pg) { return [pscustomobject]@{ Known = $false; Minutes = 0; Pages = 0; PagesPerSecond = 0.0; Source = 'the size of the table could not be read' } }
            if ($null -eq $cache.Samples) { $cache.Samples = @(& $fSamples -Invoke $inv); $cache.Resumable = & $fResumable -Invoke $inv }
            $read = $null
            if (-not @($cache.Samples).Count -and -not $cache.Resumable) {
                if (-not $cache.Read.ContainsKey($t)) { $cache.Read[$t] = & $fRead -Invoke $inv -Table $t -Pages $pg.Pages }
                $read = $cache.Read[$t]
            }
            & $fEst -Pages $pg.Pages -Rate (& $fRate -Samples @($cache.Samples) -ResumableRate $cache.Resumable -ReadRate $read)
        } catch { [pscustomobject]@{ Known = $false; Minutes = 0; Pages = 0; PagesPerSecond = 0.0; Source = ('the estimate failed: {0}' -f $_.Exception.Message) } }
    }.GetNewClosure()
}

# =====================================================================================================================
#  The words -- PURE
# =====================================================================================================================
function Format-SIIndexDuration {
    <# PURE. Minutes as '45 min' / '2 h 10 min'. #>
    param([int]$Minutes)
    if ($Minutes -lt 60) { return ('{0} min' -f [Math]::Max(1, $Minutes)) }
    $h = [int][Math]::Floor($Minutes / 60); $m = $Minutes - 60 * $h
    if ($m) { '{0} h {1} min' -f $h, $m } else { '{0} h' -f $h }
}

function Format-SIIndexPages {
    <# PURE. 11500000 -> '11.5 M', 85000 -> '85,000'. #>
    param([long]$Pages)
    if ($Pages -ge 1000000) { return ('{0} M' -f ([Math]::Round($Pages / 1000000.0, 1)).ToString('0.#', [Globalization.CultureInfo]::InvariantCulture)) }
    $Pages.ToString('N0', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-SIIndexWaitText {
    <# PURE. Why an index is not built in this update -- ONE plain line (the update's log, the index's row, the status). #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)]$Estimate, [int]$BudgetMinutes)
    $why = if ($Estimate.Known) {
        'a filtered index cannot pause, and at this database''s measured rate its {0} pages take about {1}, more than the {2} this update has' -f (Format-SIIndexPages $Estimate.Pages), (Format-SIIndexDuration $Estimate.Minutes), (Format-SIIndexDuration $BudgetMinutes)
    } else {
        'a filtered index cannot pause, and how long it takes is not known here ({0})' -f $Estimate.Source
    }
    'index {0} on {1}: not built in this update -- {2}. It is built when the install is idle long enough before the next run; the release works without it.' -f $Name, $Table, $why
}

# =====================================================================================================================
#  The waiting indexes -- cfg.IndexBuild (one row per index)
# =====================================================================================================================
function Get-SIIndexBuildSaveSql {
    <# ONE upsert of an index's row. SinceUtc is the FIRST time it waited -- kept across updates and failed window builds
       (the 7 days count from it), new only when a built index waits again; ForcedUtc (the one-time build after 7 days) is
       kept the same way. No table = nothing (an older schema). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.IndexBuild') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.IndexBuild WITH (UPDLOCK, HOLDLOCK) WHERE TableName = @T AND IndexName = @I)
        UPDATE cfg.IndexBuild
           SET Statement = ISNULL(@Stmt, Statement), State = @State, Pages = ISNULL(@Pages, Pages), EstMinutes = ISNULL(@Est, EstMinutes),
               RateSource = ISNULL(@Src, RateSource), Why = @Why,
               SinceUtc = CASE WHEN @State = N'waiting' AND State = N'built' THEN SYSUTCDATETIME() ELSE SinceUtc END,
               LastStartUtc = CASE WHEN @State = N'building' THEN SYSUTCDATETIME() ELSE LastStartUtc END,
               LastEndUtc = CASE WHEN @State IN (N'built', N'failed', N'paused') OR (@State = N'waiting' AND State = N'building') THEN SYSUTCDATETIME() ELSE LastEndUtc END,
               ForcedUtc = CASE WHEN @Forced = 1 THEN SYSUTCDATETIME() WHEN @State = N'waiting' AND State = N'built' THEN NULL ELSE ForcedUtc END,
               UpdatedUtc = SYSUTCDATETIME(), UpdatedBy = @By
         WHERE TableName = @T AND IndexName = @I;
    ELSE
        INSERT cfg.IndexBuild (TableName, IndexName, Statement, State, Pages, EstMinutes, RateSource, Why, SinceUtc, LastStartUtc, ForcedUtc, UpdatedUtc, UpdatedBy)
        VALUES (@T, @I, ISNULL(@Stmt, N''), @State, @Pages, @Est, @Src, @Why, SYSUTCDATETIME(),
                CASE WHEN @State = N'building' THEN SYSUTCDATETIME() END, CASE WHEN @Forced = 1 THEN SYSUTCDATETIME() END, SYSUTCDATETIME(), @By);
    COMMIT;
END
'@
}

function Save-SIIndexBuildRow {
    <# Records one index's state (waiting | building | paused | built | failed). 'paused': a resumable build paused (an
       update went first, or its window ended) -- resumed in a later idle window. Never throws; $true when written. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Index,
          [Parameter(Mandatory)][ValidateSet('waiting', 'building', 'paused', 'built', 'failed')][string]$State, [string]$Statement, $Pages, $EstMinutes,
          [string]$Source, [string]$Why = '', [switch]$Forced, [string]$By = 'caj-si-updater')
    $nz = { param($v) if ($null -eq $v -or "$v" -eq '') { [DBNull]::Value } else { $v } }
    $w = "$Why"; if ($w.Length -gt 1000) { $w = $w.Substring(0, 1000) }
    $src = "$Source"; if ($src.Length -gt 200) { $src = $src.Substring(0, 200) }
    try {
        $null = & $Invoke (Get-SIIndexBuildSaveSql) ([ordered]@{ T = $Table; I = $Index; Stmt = (& $nz $Statement); State = $State; Pages = (& $nz $Pages); Est = (& $nz $EstMinutes)
                                                      Src = (& $nz $src); Why = $w; Forced = [int][bool]$Forced; By = $By }) 'nonquery'
        $true
    } catch { $false }
}

function Read-SIIndexBuildRows {
    <# Every row of cfg.IndexBuild (none when the table is not there). Throws on a read error -- the caller decides. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $sql = "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.IndexBuild') IS NOT NULL SELECT TableName, IndexName, Statement, State, Pages, EstMinutes, RateSource, Why, SinceUtc, LastStartUtc, LastEndUtc, ForcedUtc FROM cfg.IndexBuild;"
    @(Get-SIIndexReaderRows (& $Invoke $sql @{} 'reader') | ForEach-Object {
        $r = $_
        $d = { param($n) $v = Get-SIIndexRowValue $r $n; if ($null -eq $v -or $v -is [DBNull]) { $null } else { ([datetime]$v) } }
        $i = { param($n) $v = Get-SIIndexRowValue $r $n; if ($null -eq $v -or $v -is [DBNull]) { $null } else { [long]$v } }
        [pscustomobject]@{ Table = [string](Get-SIIndexRowValue $r 'TableName'); Name = [string](Get-SIIndexRowValue $r 'IndexName'); Statement = [string](Get-SIIndexRowValue $r 'Statement')
                           State = [string](Get-SIIndexRowValue $r 'State'); Pages = (& $i 'Pages'); EstMinutes = (& $i 'EstMinutes'); Source = [string](Get-SIIndexRowValue $r 'RateSource')
                           Why = [string](Get-SIIndexRowValue $r 'Why'); SinceUtc = (& $d 'SinceUtc'); LastStartUtc = (& $d 'LastStartUtc'); LastEndUtc = (& $d 'LastEndUtc'); ForcedUtc = (& $d 'ForcedUtc') }
    })
}

function Get-SIIndexBuildStatusLines {
    <# PURE. What the status says about the indexes that wait or build (none = no line). #>
    param([object[]]$Rows = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    @($Rows | Where-Object { $_ -and $_.State -in @('waiting', 'building', 'paused', 'failed') } | Sort-Object SinceUtc | ForEach-Object {
        $r = $_   # (inside switch, $_ is the switch's own value)
        $est = if ($r.EstMinutes) { 'about {0}' -f (Format-SIIndexDuration ([int]$r.EstMinutes)) } else { 'time not known' }
        switch ([string]$r.State) {
            'building' { 'index {0} on {1}: being built now ({2}, started {3:yyyy-MM-dd HH:mm}Z)' -f $r.Name, $r.Table, $est, $r.LastStartUtc }
            'paused'   { 'index {0} on {1}: paused ({2}) -- it resumes in the next idle window; the release works without it' -f $r.Name, $r.Table, $(if ("$($r.Why)".Trim()) { $r.Why } else { 'an update went first' }) }
            'failed'   { 'index {0} on {1}: the build failed ({2}) -- the next update tries again' -f $r.Name, $r.Table, $r.Why }
            default    { 'index {0} on {1}: waits for an idle window of {2} (waiting since {3:yyyy-MM-dd HH:mm}Z); the release works without it' -f $r.Name, $r.Table, $est, $r.SinceUtc }
        }
    })
}

# =====================================================================================================================
#  The window -- PURE
# =====================================================================================================================
function Test-SIIndexBuildFiltered {
    <# PURE. Is -Statement (a stored CREATE INDEX) a FILTERED index -- a WHERE after its column list? A filtered index cannot
       be built resumably (SQL Server refuses RESUMABLE for it), so it cannot pause. The same rule as SI-ProSchema.ps1's
       Test-SIProSchemaIndexFiltered, on the statement text alone. #>
    param([AllowNull()][AllowEmptyString()][string]$Statement)
    [bool]("$Statement" -match '(?is)^\s*CREATE\b.*?\bON\b.*?\)\s*(INCLUDE\s*\([^)]*\)\s*)?WHERE\b')
}

function Test-SIIndexBuildColumnstore {
    <# PURE. #1316 Is -Statement a CREATE [NONCLUSTERED] COLUMNSTORE INDEX? SQL Server builds a columnstore index online but
       never resumably, so -- like a filtered one -- it cannot pause: it starts only when its estimate fits the window. #>
    param([AllowNull()][AllowEmptyString()][string]$Statement)
    [bool]("$Statement" -match '(?is)^\s*CREATE\s+(?:NONCLUSTERED\s+)?COLUMNSTORE\s+INDEX\b')
}

function Test-SIIndexBuildJobStartedRecently {
    <# PURE. Did an execution of the index build job START within GapRetryMinutes (ARM executions: properties.startTime)? A
       start that cannot be read counts as recent -- a scheduled run is then never held on a guess. #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc, [int]$Minutes = $script:SIIndexBuild.GapRetryMinutes)
    $now = $NowUtc.ToUniversalTime()
    foreach ($e in @($Executions)) {
        if (-not $e) { continue }
        $p = $e.PSObject.Properties['properties']; if (-not $p -or -not $p.Value) { return $true }
        $st = $p.Value.PSObject.Properties['startTime']
        if (-not $st -or -not "$($st.Value)".Trim()) { return $true }
        $t = [datetime]::MinValue
        if ($st.Value -is [datetime]) { $t = ([datetime]$st.Value).ToUniversalTime() }
        elseif (-not [datetime]::TryParse("$($st.Value)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$t)) { return $true }
        if (($now - $t).TotalMinutes -lt $Minutes) { return $true }
    }
    $false
}

function Read-SIIndexBuildGapHold {
    <# Review item 6: when this install's last scheduled run was held for an index (cfg.InstallState 'IndexGapHold', ISO UTC
       text), or $null. Unreadable = now (a run is never held on a guess). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $v = [string](& $Invoke "SET NOCOUNT ON; SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN NULL ELSE (SELECT TOP (1) Value FROM cfg.InstallState WHERE Name = N'IndexGapHold') END;" @{} 'scalar')
        if (-not "$v".Trim()) { return $null }
        $t = [datetime]::MinValue
        if ([datetime]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$t)) { return $t }
        $NowUtc.ToUniversalTime()
    } catch { $NowUtc.ToUniversalTime() }
}

function Save-SIIndexBuildGapHold {
    <# Records that this install's scheduled run is held for an index now (cfg.InstallState 'IndexGapHold'). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $null = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-flow' WHERE Name = N'IndexGapHold'; IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'IndexGapHold', @Value, N'caj-si-flow');" @{ Value = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } 'nonquery'
        $true
    } catch { $false }
}

function Get-SIIndexBuildWindowDecision {
    <#
        PURE. Does this wake-up start the index build job (caj-si-index-build) for a waiting or paused index? -Rows
        (cfg.IndexBuild), -NowUtc, -NextRunUtc (the next scheduled pipeline run; $null = none scheduled), -Busy
        (Get-SIDataHousekeepingBusy: Busy, Why), -UpdaterRunning (an updater execution runs; '' = none), -UpdateWaits (the
        updater's wait mark is set: an update waits to install; '' = none), -IndexJobRunning (an execution of the index build
        job runs; '' = none), -RunDue (a run starts / runs / resumes at this wake-up).
        THE UPDATE GOES FIRST: never while an update waits or runs.
        A resumable index (a paused build, or a statement without a filter) starts when the window has at least ResumeMinutes:
        it builds for the window's minutes (MAX_DURATION) and pauses at its end. A filtered one starts only when its estimate
        fits the window -- or, after WaitDays of waiting, ONCE whatever the window (the next run waits for it).
        A row still 'building' while no index build job runs is a build that ended without an outcome (a person stopped it, or
        its container went): it is a candidate again GapEveryHours after its last start, never minutes later in the same night
        -- by itself at most once a night (#1910). Until then the other indexes of its table wait with it (its build may
        still be paused in the database, and SQL Server then refuses another one there); those of other tables go on.
        THE GAP BEFORE A RUN (#1316 follow-up, for installs whose runs go back to back): -StartDue = a SCHEDULED run would
        start at this wake-up (no run runs or resumes, no Run now asked; also the first run after an update). An index that
        has waited GapAfterHours, was not started in the last GapEveryHours (its LastStartUtc) and whose job did not start in
        the last GapRetryMinutes (-IndexJobStartedRecently) is built FIRST and the run starts late (HoldsRun = $true: this
        wake-up starts no run; the job takes the install's lock, the run waits for it, never cancelled): a resumable one for
        GapLateMinutes (it pauses there), a non-resumable one (filtered, columnstore) only when its estimate fits GapLateMinutes,
        or ONCE after WaitDays whatever its estimate. Never while an update waits or runs, never during a data sync / data out
        / an open step (-Busy).
        Returns @{ Start; Force; Index (the row); Why; Minutes (the window, 0 = no run scheduled); Resumable; HoldsRun }. One
        index per window: the one that has waited longest.
    #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][datetime]$NowUtc, $NextRunUtc, $Busy, [AllowEmptyString()][string]$UpdaterRunning = '',
          [AllowEmptyString()][string]$UpdateWaits = '', [AllowEmptyString()][string]$IndexJobRunning = '', [bool]$RunDue = $false,
          [bool]$StartDue = $false, [bool]$IndexJobStartedRecently = $false, $LastGapHoldUtc = $null)
    $S = $script:SIIndexBuild
    $no = { param($why, $row) [pscustomobject]@{ Start = $false; Force = $false; Index = $row; Why = $why; Minutes = 0; Resumable = $false; HoldsRun = $false } }
    $now = $NowUtc.ToUniversalTime()
    $jobRuns = [bool]"$IndexJobRunning".Trim()
    $states = @('waiting', 'paused'); if (-not $jobRuns) { $states += 'building' }
    # 2026-12-04 (reviewers A and B): on a tie of the wait (SinceUtc is kept to the second -- rows recorded in one updater step
    # tie), a published copy's index (sidata.<Table>Pub) goes before any other: built after its source, the next schema
    # apply's copy pass would build it inline and offline
    # 3.1.85 (a large install, 2026-12-06: a NEW index of sidata.Finding was picked beside a build paused there, and SQL Server
    # refused it): a row recorded PAUSED goes before every other -- a paused build is finished before any new one starts
    # (Get-SIIndexBuildPausedFirst, the job's own rule)
    $rest = @($Rows | Where-Object { $_ -and -not $jobRuns -and [string]$_.State -eq 'building' -and $_.LastStartUtc -and ($now - ([datetime]$_.LastStartUtc).ToUniversalTime()).TotalHours -lt $S.GapEveryHours })
    $restTables = @($rest | ForEach-Object { [string]$_.Table })
    $cand = @($Rows | Where-Object { $_ -and $_.State -in $states -and "$($_.Statement)".Trim() -and $restTables -notcontains [string]$_.Table } |
              Sort-Object @{ Expression = { if ([string]$_.State -eq 'paused') { 0 } else { 1 } } },
                          @{ Expression = { if ($_.SinceUtc) { ([datetime]$_.SinceUtc).ToUniversalTime() } else { [datetime]::MaxValue } } },
                          @{ Expression = { if ("$($_.Table)" -match '^sidata\.\w+Pub$') { 0 } else { 1 } } })
    if (-not $cand.Count -and $rest.Count) { return (& $no ('its last build was started {0:yyyy-MM-dd HH:mm}Z and stopped before it was done -- it starts again by itself at most once in {1} h' -f ([datetime]$rest[0].LastStartUtc).ToUniversalTime(), $S.GapEveryHours) $rest[0]) }
    if (-not $cand.Count) { return (& $no '' $null) }
    $row = $cand[0]
    if ($RunDue) { return (& $no 'a pipeline run starts or runs now' $row) }
    if ("$UpdateWaits".Trim()) { return (& $no ('an update waits ({0}) -- the update goes first' -f $UpdateWaits) $row) }
    if ("$UpdaterRunning".Trim()) { return (& $no ('the updater runs ({0}) -- the update goes first' -f $UpdaterRunning) $row) }
    if ($jobRuns) { return (& $no ('the index build job runs ({0})' -f $IndexJobRunning) $row) }
    if ($Busy -and $Busy.Busy) { return (& $no ('{0}' -f $Busy.Why) $row) }
    $since = if ($row.SinceUtc) { ([datetime]$row.SinceUtc).ToUniversalTime() } else { $now }
    $waitedDays = ($now - $since).TotalDays
    $est = if ($row.EstMinutes) { [int]$row.EstMinutes } else { 0 }
    $next = if ($NextRunUtc) { ([datetime]$NextRunUtc).ToUniversalTime() } else { $null }
    $room = if ($next) { ($next - $now).TotalMinutes - $S.LeadMinutes } else { [double]::MaxValue }
    $win = if ($next) { [int][Math]::Max(0, [Math]::Floor($room)) } else { 0 }
    $after = if ($row.State -eq 'building') { ' (its last build ended without an outcome)' } else { '' }
    # #1316: a columnstore index cannot be built resumably either -- it is taken like a filtered one (its estimate must fit)
    $resumable = ($row.State -eq 'paused') -or -not ((Test-SIIndexBuildFiltered -Statement $row.Statement) -or (Test-SIIndexBuildColumnstore -Statement $row.Statement))
    if ($StartDue) {
        # THE GAP BEFORE A SCHEDULED RUN (see above): the index goes first, the run starts late -- bounded and at most once a day
        $lastStart = if ($row.LastStartUtc) { ([datetime]$row.LastStartUtc).ToUniversalTime() } else { $null }
        # STABILITY (review item 6): at most ONE late run a day for the INSTALL (not per index) -- -LastGapHoldUtc: when this
        # install's last run was held for an index (cfg.InstallState 'IndexGapHold')
        if ($null -ne $LastGapHoldUtc -and ($now - ([datetime]$LastGapHoldUtc).ToUniversalTime()).TotalHours -lt $S.GapEveryHours) { return (& $no ('a scheduled run starts now; a run of this install was already held for an index at {0:yyyy-MM-dd HH:mm}Z -- at most one late run a day' -f ([datetime]$LastGapHoldUtc).ToUniversalTime()) $row) }
        if (($now - $since).TotalHours -lt $S.GapAfterHours) { return (& $no ('a scheduled run starts now; the index has waited less than {0} h -- it waits for an idle window' -f $S.GapAfterHours) $row) }
        if ($lastStart -and ($now - $lastStart).TotalHours -lt $S.GapEveryHours) { return (& $no ('a scheduled run starts now; the index was last started {0:yyyy-MM-dd HH:mm}Z -- at most one late run a day for it' -f $lastStart) $row) }
        if ($IndexJobStartedRecently) { return (& $no ('a scheduled run starts now; the index build job started less than {0} min ago -- the run is not held again' -f $S.GapRetryMinutes) $row) }
        $gm = [int]$S.GapLateMinutes
        $late = 'the next run starts late, after it (at most {0})' -f (Format-SIIndexDuration $gm)
        if ($resumable) {
            $how = if ($row.State -eq 'paused') { 'resumed' } else { 'built resumably' }
            return [pscustomobject]@{ Start = $true; Force = $false; Index = $row; Resumable = $true; HoldsRun = $true; Minutes = $gm; Cap = $true
                                      Why = ('{0} in the gap before the scheduled run -- the runs go back to back, no idle window came in {1} h; {2}; it pauses there{3}' -f $how, [int][Math]::Floor(($now - $since).TotalHours), $late, $after) }
        }
        if ($est -gt 0 -and $est -le $gm) {
            return [pscustomobject]@{ Start = $true; Force = $false; Index = $row; Resumable = $false; HoldsRun = $true; Minutes = $gm; Cap = $true
                                      Why = ('about {0}, built in the gap before the scheduled run -- the runs go back to back, no idle window came in {1} h; the next run starts late, after it{2}' -f (Format-SIIndexDuration $est), [int][Math]::Floor(($now - $since).TotalHours), $after) }
        }
        if ($waitedDays -ge $S.WaitDays -and -not $row.ForcedUtc) {
            return [pscustomobject]@{ Start = $true; Force = $true; Index = $row; Resumable = $false; HoldsRun = $true; Minutes = $gm; Cap = $true
                                      Why = ('it has waited {0} days without an idle window long enough ({1}); it is built now, once, in the gap before the scheduled run -- the next run starts late, after it, at most {2} (a build not done by then is stopped and tried again in an idle window, where it may take as long as it needs)' -f [int][Math]::Floor($waitedDays), $(if ($est) { 'about ' + (Format-SIIndexDuration $est) } else { 'its time is not known' }), (Format-SIIndexDuration $gm)) }
        }
        return (& $no ('a scheduled run starts now; the index needs {0}, more than the {1} a run may start late -- it waits (built once after {2} days)' -f $(if ($est) { 'about ' + (Format-SIIndexDuration $est) } else { 'a time that is not known' }), (Format-SIIndexDuration $gm), $S.WaitDays) $row)
    }
    if ($resumable) {
        if ($room -ge $S.ResumeMinutes) {
            $how = if ($row.State -eq 'paused') { 'resumed' } else { 'built resumably' }
            $why = if ($next) { '{0} for up to {1} (it pauses at the end of the window; the next run starts {2:yyyy-MM-dd HH:mm}Z){3}' -f $how, (Format-SIIndexDuration $win), $next, $after }
                   else { '{0}, and no run is scheduled{1}' -f $how, $after }
            return [pscustomobject]@{ Start = $true; Force = $false; Index = $row; Why = $why; Minutes = $win; Resumable = $true; HoldsRun = $false }
        }
        return (& $no ('the window before the next run is shorter than {0} min' -f $S.ResumeMinutes) $row)
    }
    if ($est -gt 0 -and $est -le $room) {
        $why = if ($next) { 'about {0}, and the next run starts {1:yyyy-MM-dd HH:mm}Z{2}' -f (Format-SIIndexDuration $est), $next, $after } else { 'about {0}, and no run is scheduled{1}' -f (Format-SIIndexDuration $est), $after }
        return [pscustomobject]@{ Start = $true; Force = $false; Index = $row; Why = $why; Minutes = $win; Resumable = $false; HoldsRun = $false }
    }
    if ($waitedDays -ge $S.WaitDays -and -not $row.ForcedUtc) {
        $why = 'it has waited {0} days without an idle window long enough ({1}); it is built now, once, and the next run waits for it' -f [int][Math]::Floor($waitedDays), $(if ($est) { 'about ' + (Format-SIIndexDuration $est) } else { 'its time is not known' })
        return [pscustomobject]@{ Start = $true; Force = $true; Index = $row; Why = $why; Minutes = $win; Resumable = $false; HoldsRun = $false }
    }
    $left = if ($next) { 'the next run starts in {0}' -f (Format-SIIndexDuration ([int][Math]::Max(0, ($next - $now).TotalMinutes))) } else { 'no run is scheduled' }
    & $no ('it needs {0}; {1}' -f $(if ($est) { 'about ' + (Format-SIIndexDuration $est) } else { 'a time that is not known' }), $left) $row
}

# =====================================================================================================================
#  #1317 THE COLLECTION PARTITIONS in the same idle window (SI_Data_RetireByPartition, ON by default -- owner 2026-11-23;
#  off = today's paced removal only). The pipeline runner's
#  wake-up reads -- with the engine's own read rights, data only -- whether partition work waits, and starts the index
#  build job for it (SI_INDEXBUILD_PARTITIONS=1) by the same window rule as a resumable index. Set off = nothing here runs.
# =====================================================================================================================
function Test-SIIndexBuildPartitionSwitch {
    <# PURE. SI_Data_RetireByPartition: ON by default -- not set or empty = on; off only for $false / 0 / 'false' / 'off' /
       'no'. The same rule as engine\pro-settings\SI-ProPartitionMove.ps1 Test-SIPartitionSwitchOn (that file runs as the
       updater's identity and is not loaded by the runner). #>
    param($Value)
    if ($null -eq $Value) { return $true }
    if ($Value -is [bool]) { return $Value }
    -not (("$Value".Trim().ToLowerInvariant()) -in @('0', 'false', 'off', 'no', '$false'))
}

function Get-SIPartitionWorkSql {
    <#
        Does partition work wait? ONE value, 1 or 0 (data only; the runner's identity reads it): a large table whose move is
        not recorded done (and not blocked), fewer than @Low empty boundaries left above the newest collection id, or a
        retired Detailed collection still holding finding rows that the job has not already left to the paced removal
        (sidata.PartitionMove '(removal)'). A database without the tables = 0.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NULL OR COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @lw int = TRY_CONVERT(int, @Low); IF @lw IS NULL OR @lw < 1 SET @lw = 4;
DECLARE @skip nvarchar(1000) = ISNULL((SELECT TOP (1) Note FROM sidata.PartitionMove WHERE TableName = N'(removal)'), N'');
-- 3.1.115 review 2 A-S1: only Finding's move in place is left and it can do nothing before the recorded time (a run ended a
-- moment ago, no room, a window too short, a rebuild that was aborted): the move is no work until then. The boundaries and the
-- retired collections stay reasons of their own -- the boundaries not while its own build is paused (SQL Server refuses a new
-- boundary beside it)
DECLARE @wait int = CASE WHEN (SELECT TOP (1) SwappedAt FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)') > SYSUTCDATETIME()
         AND EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = N'Finding' AND State IN (N'gave-up', N'waiting-space', N'rebuilding'))
         AND (SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName IN (N'Recommendation', N'IssueContext') AND State = N'done') = 2 THEN 1 ELSE 0 END;
DECLARE @own int = CASE WHEN @wait = 1 AND EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = N'(inplace)' AND NULLIF(Note, N'') IS NOT NULL) THEN 1 ELSE 0 END;
SELECT CASE
    WHEN @wait = 0 AND (SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName IN (N'Finding', N'Recommendation', N'IssueContext') AND State = N'done') < 3
         AND NOT EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName IN (N'Finding', N'Recommendation', N'IssueContext') AND State IN (N'blocked', N'gave-up', N'check-differs', N'waiting-space')
                         -- #1777 Finding's copy giving up is not the end: the next window moves it in place -- nor is no room
                         AND NOT (TableName = N'Finding' AND State IN (N'gave-up', N'waiting-space'))
                         -- a difference found after a change-over is checked again once a day
                         AND NOT (State = N'check-differs' AND UpdatedAt <= DATEADD(hour, -20, SYSUTCDATETIME()))) THEN 1
    WHEN @own = 0 AND ISNULL((SELECT TOP (1) ScopeRows FROM sidata.PartitionMove WHERE TableName = N'(boundaries)'), 0) < ISNULL((SELECT MAX(CollectionId) FROM sidata.Collection), 0) + @lw THEN 1
    WHEN EXISTS (SELECT 1 FROM sidata.Collection AS m WHERE m.Kind = N'Detailed' AND m.RetiredAt IS NOT NULL
                 AND CHARINDEX(CONCAT(N',', m.CollectionId, N','), @skip) = 0
                 AND EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = m.CollectionId)) THEN 1
    ELSE 0 END;
'@
}

function Get-SIPartitionWorkRow {
    <# PURE. The partition work as one waiting, resumable row for Get-SIIndexBuildWindowDecision (the same window rule as a
       resumable index: at least ResumeMinutes before the next run; never during a run, an updater run or the job). #>
    param([Parameter(Mandatory)][datetime]$NowUtc)
    [pscustomobject]@{ Table = 'sidata.Finding'; Name = 'collection-partitions'; State = 'waiting'; Statement = 'the collection partitions'
                       SinceUtc = $NowUtc.ToUniversalTime(); EstMinutes = 0; ForcedUtc = $null; Why = '' }
}

# =====================================================================================================================
#  #1111 THE INDEX BUILD JOB's statements -- PURE
# =====================================================================================================================
function Test-SIIndexBuildName {
    <# PURE. -Table 'schema.table' and -Index a plain name (what Get-SIProSchemaIndexStatements ever records): $true when both
       are safe to put into a statement. #>
    param([string]$Table, [string]$Index)
    ("$Table" -match '^[A-Za-z_]\w{0,127}\.[A-Za-z_]\w{0,127}$') -and ("$Index" -match '^[A-Za-z_]\w{0,127}$')
}

function Get-SIIndexQuotedName {
    <# PURE. One identifier bracket-quoted: 'a]b' -> '[a]]b]' (every name this file puts into a statement, constants too). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Name)
    '[' + $Name.Replace(']', ']]') + ']'
}

function Get-SIIndexSqlText {
    <# PURE. A value inside an N'...' literal: "'" -> "''". #>
    param([AllowEmptyString()][string]$Text)
    "$Text".Replace("'", "''")
}

function Get-SIIndexBuildQuotedTable {
    <# PURE. 'sidata.Finding' -> '[sidata].[Finding]' (callers check Test-SIIndexBuildName first; ']' escaped all the same). #>
    param([Parameter(Mandatory)][string]$Table)
    $p = $Table -split '\.', 2
    '{0}.{1}' -f (Get-SIIndexQuotedName $p[0]), (Get-SIIndexQuotedName $p[1])
}

function Get-SIIndexBuildRunSql {
    <#
        PURE. What the index build job runs for one row: -ResumableState = the index's resumable operation now ('PAUSED',
        'RUNNING' or ''), -Minutes = the window (MAX_DURATION; at least 1).
          PAUSED                      -> ALTER INDEX [i] ON [s].[t] RESUME WITH (MAX_DURATION = n MINUTES)
          a filtered index            -> its CREATE ... WITH (ONLINE = ON)   (it cannot pause: no RESUMABLE, no MAX_DURATION)
          any other                   -> its CREATE ... WITH (ONLINE = ON, RESUMABLE = ON, MAX_DURATION = n MINUTES)
        The stored statement's own trailing WITH (...) is replaced. Returns @{ Sql; Resumable; How }; Sql '' when the names
        are not safe or the statement is not a CREATE INDEX of this index.
    #>
    # -OnPartitionScheme (#1316 x #1317): a columnstore index of the list on a table that is on PS_SICollection is created
    # ALIGNED -- ... WITH (ONLINE = ON) ON PS_SICollection ([CollectionId]) -- so TRUNCATE ... WITH (PARTITIONS) keeps working
    param([Parameter(Mandatory)]$Row, [AllowEmptyString()][string]$ResumableState = '', [int]$Minutes = 60, [switch]$OnPartitionScheme)
    $m = [Math]::Max(1, $Minutes)
    $none = [pscustomobject]@{ Sql = ''; Resumable = $false; How = '' }
    if (-not (Test-SIIndexBuildName -Table ([string]$Row.Table) -Index ([string]$Row.Name))) { return $none }
    $qt = Get-SIIndexBuildQuotedTable -Table ([string]$Row.Table)
    if ($ResumableState -eq 'PAUSED') {
        return [pscustomobject]@{ Sql = ('ALTER INDEX {0} ON {1} RESUME WITH (MAX_DURATION = {2} MINUTES)' -f (Get-SIIndexQuotedName ([string]$Row.Name)), $qt, $m); Resumable = $true; How = 'resumed (resumable: it pauses at the end of its window)' }
    }
    $base = ([string]$Row.Statement).Trim().TrimEnd(';').TrimEnd()
    $base = ($base -replace '(?is)\s+WITH\s*\([^()]*\)\s*$', '').TrimEnd()
    $head = '(?is)^CREATE\s+(?:UNIQUE\s+)?(?:NONCLUSTERED\s+)?(?:COLUMNSTORE\s+)?INDEX\s+\[?' + [regex]::Escape([string]$Row.Name) + '\]?\s+ON\s+'
    if ($base -notmatch $head -or $base -match ';') { return $none }
    # #1485 x #1497 (coordinator 2026-11-28): an index of the finding history's members is built ONLINE in one go -- never
    # resumable, so never left paused across windows (a paused operation blocks the members' partition DDL and the schema
    # apply, error 10637, and #1497 aborts every resumable one it finds); the job holds the mover lease while it builds
    # (#1485 review round 3: an index of sidata.FindingStateMember takes the resumable form below like any other)
    if (Test-SIIndexBuildFiltered -Statement $base) { return [pscustomobject]@{ Sql = ('{0} WITH (ONLINE = ON)' -f $base); Resumable = $false; How = 'built online (a filtered index cannot pause)' } }
    # #1316: a nonclustered COLUMNSTORE index (only SI's own, SI_Data_ColumnstoreIndexes) -- online, never resumable
    if (Test-SIIndexBuildColumnstore -Statement $base) {
        if ($OnPartitionScheme -and (Test-SIColumnstoreIndexName -Table ([string]$Row.Table) -Index ([string]$Row.Name)) -and $base -notmatch '(?is)\)\s*ON\s+\[?\w+\]?\s*\(') {
            $S = $script:SIColumnstore
            return [pscustomobject]@{ Sql = ('{0} WITH (ONLINE = ON) ON {1} ({2})' -f $base, (Get-SIIndexQuotedName $S.Scheme), (Get-SIIndexQuotedName $S.SchemeColumn)); Resumable = $false; How = ('built online, aligned on the collection partitions ({0}; a columnstore index cannot pause)' -f $S.Scheme) }
        }
        return [pscustomobject]@{ Sql = ('{0} WITH (ONLINE = ON)' -f $base); Resumable = $false; How = 'built online (a columnstore index cannot pause)' }
    }
    [pscustomobject]@{ Sql = ('{0} WITH (ONLINE = ON, RESUMABLE = ON, MAX_DURATION = {1} MINUTES)' -f $base, $m); Resumable = $true; How = 'built online, resumable (it pauses at the end of its window)' }
}

function Get-SIIndexBuildPauseSql {
    <# PURE. The pause of a running resumable build (sent on a second connection while the build runs). '' = unsafe names. #>
    param([Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Index)
    if (-not (Test-SIIndexBuildName -Table $Table -Index $Index)) { return '' }
    'ALTER INDEX {0} ON {1} PAUSE' -f (Get-SIIndexQuotedName $Index), (Get-SIIndexBuildQuotedTable -Table $Table)
}

function Get-SIIndexResumableOpSql {
    <# PURE. The one index's resumable operation (state, percent), where the view exists (one result set). #>
    @'
SET NOCOUNT ON;
DECLARE @b TABLE (S nvarchar(60) NOT NULL, P float NOT NULL);
IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL
  INSERT @b (S, P) EXEC sp_executesql N'SELECT CONVERT(nvarchar(60), state_desc), CONVERT(float, ISNULL(percent_complete, 0)) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(@T) AND name = @I', N'@T nvarchar(300), @I nvarchar(128)', @T = @T, @I = @I;
SELECT S, P FROM @b;
'@
}

function Read-SIIndexResumableOp {
    <# The index's resumable operation: @{ State = PAUSED | RUNNING; Percent } or $null (none, or it cannot be read). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Index)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIIndexResumableOpSql) ([ordered]@{ T = $Table; I = $Index }) 'reader'))
        if (-not $r.Count) { return $null }
        $s = [string](Get-SIIndexRowValue $r[0] 'S'); if (-not $s.Trim()) { return $null }
        [pscustomobject]@{ State = $s.Trim().ToUpperInvariant(); Percent = [int][Math]::Floor([double](Get-SIIndexRowValue $r[0] 'P')) }
    } catch { $null }
}

function Test-SIIndexExists {
    <# Is the index there now? $true / $false; $null when it cannot be read. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Index)
    try {
        $n = @(Get-SIIndexReaderRows (& $Invoke "SET NOCOUNT ON; SELECT COUNT(*) AS N FROM sys.indexes WHERE name = @I AND object_id = OBJECT_ID(@T);" ([ordered]@{ I = $Index; T = $Table }) 'reader'))
        if (-not $n.Count) { return $false }
        [int](Get-SIIndexRowValue $n[0] 'N') -gt 0
    } catch { $null }
}

# =====================================================================================================================
#  3.1.83 A RESUMABLE BUILD LEFT ORPHANED (a large install, 2026-12-01: a forced stop of the index build job ended the session
#  of its resumable build of IX_Finding_RaAsset on sidata.Finding; SQL Server PAUSED it, its row stayed 'building', nothing
#  resumed it, and SQL Server refused the data sync's large writes on the table -- the purge's DELETE TOP (@Batch), 10637 --
#  so every later data sync failed). The design keeps PAUSING between windows (a build longer than one idle window is paused
#  at the window's end and resumed in the next -- unchanged). Only an ORPHAN is aborted, and only by the index build job (the
#  updater's identity; the engine's identity has no DDL right and gets none), always on the audit trail:
#    * ORPHAN = PAUSED on a sidata table, no index build job execution and no updater execution runs and the install's lock is
#      not held by the index build job (one that runs owns its builds; not known = nothing aborted on a guess), and EITHER its
#      cfg.IndexBuild row says 'building' (the job that built it ended without recording a pause -- the job records every pause
#      'paused', a stop too, BEFORE it pauses) OR it has NO row / a row in another state and has been paused longer than the
#      job's WaitDays (7 days) OR (round 2 review) its row says 'paused', it has been paused longer than twice WaitDays (14
#      days) AND the job's own pick would no longer take it (its row carries no statement to resume -- Test-SIIndexBuildPickTakes:
#      nothing would ever resume it, so the data sync's deletes beside it would wait for ever);
#    * KEPT always: a RUNNING build, a build a live job / update owns, a build whose row says 'paused' that the job's pick
#      still takes, up to four times WaitDays (28 days; past that ceiling it is an orphan whatever the pick says) (the window logic owns it -- on a large install windows come every one or two days or less
#      often; the data sync's deletes beside it go on at the lock bound for a bounded time, Invoke-SIDataBatchedDelete), and
#      every build on sidata.FindingStateMember (the finding history's members: their marked build is built a window at a time
#      and their own clean-up owns the rest);
#    * the job itself, when its execution is STOPPED (SIGTERM -- PowerShell runs no finally on it), pauses its build and
#      RECORDS it paused (Register-SIIndexBuildStopSignal, engine\index-build\SI-IndexBuildJob.ps1): the next window resumes it.
#  The engine side: engine\pro-data\_shared\SI-DataPausedBuild.ps1. The job side: Invoke-SIIndexBuildClearRun.
# =====================================================================================================================
# (round 1 review: the age bound is the job's WaitDays -- never one window and a margin: large installs see a window every 24-48 h)
$script:SIResumableOrphan = @{ AgeMinutes = ([int]$script:SIIndexBuild.WaitDays * 1440); Tables = @('sidata.*'); KeepTables = @('sidata.FindingStateMember')
                                # (round 2 review) a row 'paused' the job's pick no longer takes: an orphan after twice WaitDays
                                PausedRowAgeMinutes = (2 * [int]$script:SIIndexBuild.WaitDays * 1440)
                                # (scoped review) the CEILING: a row 'paused' past four times WaitDays is an orphan whether or not
                                # the pick would take it -- no window resumed it in 28 days, so none is resuming it
                                PausedRowCeilingMinutes = (4 * [int]$script:SIIndexBuild.WaitDays * 1440) }

function Get-SIResumableOrphanContract { $script:SIResumableOrphan }

function Test-SIIndexBuildPickTakes {
    <# PURE. Round 2 review: would the index build job's own pick (Get-SIIndexBuildWindowDecision: a row waiting / paused /
       building WITH a statement) still take -Row -- so a window resumes it? A row without a statement is never picked: its
       paused build would never be resumed by anyone. #>
    param($Row)
    [bool]($Row -and [string]$Row.State -in @('waiting', 'paused', 'building') -and $Row.PSObject.Properties['Statement'] -and "$($Row.Statement)".Trim())
}

function Get-SIResumableOpsSql {
    <# PURE. Every resumable index operation of a user table, ONE result set (through a table variable: the view is read only
       where it exists; every name in the database's collation). T = 'schema.table', I = the index, S = PAUSED / RUNNING,
       P = percent done, AgeMin = minutes since its last pause (the view's last_pause_time against the server's own clock --
       the same clock; NULL = never paused). Catalog only: an identity sees the operations of the tables it may read. #>
    @'
SET NOCOUNT ON;
DECLARE @b TABLE (T nvarchar(300) NOT NULL, I nvarchar(300) NOT NULL, S nvarchar(60) NOT NULL, P float NOT NULL, A int NULL, O bit NOT NULL DEFAULT 0);
IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL
  INSERT @b (T, I, S, P, A) EXEC (N'SELECT OBJECT_SCHEMA_NAME(r.object_id) COLLATE DATABASE_DEFAULT + N''.'' + OBJECT_NAME(r.object_id) COLLATE DATABASE_DEFAULT, r.name COLLATE DATABASE_DEFAULT, r.state_desc COLLATE DATABASE_DEFAULT, CONVERT(float, ISNULL(r.percent_complete, 0)), CASE WHEN r.last_pause_time IS NULL THEN NULL ELSE DATEDIFF(MINUTE, r.last_pause_time, SYSDATETIME()) END FROM sys.index_resumable_operations AS r WHERE OBJECT_SCHEMA_NAME(r.object_id) IS NOT NULL');
-- #1777 the partition move in place's OWN build (sidata.PartitionMove '(inplace)') is the partition step's work: it reads as
-- RUNNING here, so nobody else resumes it or aborts it as an orphan (only a PAUSED build is ever one), and no new index of the
-- table starts beside it (the job's paused-first rule waits for a running build of its table)
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND HAS_PERMS_BY_NAME(N'sidata.PartitionMove', N'OBJECT', N'SELECT') = 1
  UPDATE b SET S = N'RUNNING', O = 1 FROM @b AS b WHERE b.T = N'sidata.Finding' AND EXISTS (SELECT 1 FROM sidata.PartitionMove AS m WHERE m.TableName = N'(inplace)' AND m.Note = b.I)
    -- one-statement-ok: @b holds the open index builds, a few rows
    -- 3.1.115 review 2: only as long as the move goes on (started or got further in the last 7 days); after that it reads as what it
    -- is -- PAUSED, still its own (Own) -- and the index build job aborts it before it builds another index of the table
    AND EXISTS (SELECT 1 FROM sidata.PartitionMove AS g WHERE (g.TableName = N'(inplace)' AND g.UpdatedAt > DATEADD(day, -7, SYSUTCDATETIME())) OR (g.TableName = N'(inplace-state)' AND g.CheckedAt > DATEADD(day, -7, SYSUTCDATETIME())));
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND HAS_PERMS_BY_NAME(N'sidata.PartitionMove', N'OBJECT', N'SELECT') = 1
  UPDATE b SET O = 1 FROM @b AS b WHERE b.T = N'sidata.Finding' AND EXISTS (SELECT 1 FROM sidata.PartitionMove AS m WHERE m.TableName = N'(inplace)' AND m.Note = b.I) /* one-statement-ok: as above */;
-- 3.1.115 review A-B1: Own = 1 names the move's own build, so the index build job leaves the window to the partition step
SELECT T, I, S, P, A AS AgeMin, O AS Own FROM @b;
'@
}

function Read-SIResumableOps {
    <# The resumable index operations (Get-SIResumableOpsSql): @{ Known; Ops (@{ Table; Index; State; Percent; AgeMinutes });
       Why }. Never throws -- unreadable = Known $false, and nothing is done on a guess. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $ops = @(Get-SIIndexReaderRows (& $Invoke (Get-SIResumableOpsSql) @{} 'reader') | ForEach-Object {
            $r = $_
            $t = [string](Get-SIIndexRowValue $r 'T'); $i = [string](Get-SIIndexRowValue $r 'I')
            if (-not $t.Trim() -or -not $i.Trim()) { return }
            $a = Get-SIIndexRowValue $r 'AgeMin'; $ow = Get-SIIndexRowValue $r 'Own'
            [pscustomobject]@{ Table = $t.Trim(); Index = $i.Trim(); State = ([string](Get-SIIndexRowValue $r 'S')).Trim().ToUpperInvariant()
                               Percent = [Math]::Round([double](Get-SIIndexRowValue $r 'P'), 2); AgeMinutes = $(if ($null -eq $a -or $a -is [DBNull]) { $null } else { [int]$a })
                               Own = [bool]($null -ne $ow -and $ow -isnot [DBNull] -and "$ow" -in @('1', 'True', 'true')) }
        })
        [pscustomobject]@{ Known = $true; Ops = $ops; Why = '' }
    } catch { [pscustomobject]@{ Known = $false; Ops = @(); Why = [string]$_.Exception.Message } }
}

function Test-SIResumableTableIn {
    <# PURE. Is -Table ('schema.table') one of -Tables -- each 'schema.table' or 'schema.*' (case does not matter)? #>
    param([string]$Table, [string[]]$Tables = @())
    $t = "$Table".Trim().ToLowerInvariant()
    foreach ($x in @($Tables | Where-Object { $_ })) {
        $p = "$x".Trim().ToLowerInvariant()
        if ($p.EndsWith('.*')) { if ($t.StartsWith($p.Substring(0, $p.Length - 1))) { return $true } }
        elseif ($t -eq $p) { return $true }
    }
    $false
}

function Get-SIResumableOrphanPlan {
    <#
        PURE. Of -Ops (Read-SIResumableOps), the ORPHANED paused builds (the rule above) and why each other one is kept.
        -Rows: cfg.IndexBuild (Read-SIIndexBuildRows: Table, Name, State). -LiveOwner: '' = no index build job and no updater
        execution runs; any text = one runs; $null = not known. -OrphanMinutes: the age past which a build with NO row (or a
        row neither 'building' nor 'paused') is an orphan -- the job's WaitDays. A row 'paused' is never aborted on age while
        the job's pick still takes it (Test-SIIndexBuildPickTakes); one it no longer takes is an orphan past -PausedRowMinutes
        (twice WaitDays). Returns @{ Abort (@{ Table; Index; Percent; AgeMinutes; RowState; Reason }); Keep (@{ Op; Why }) }.
    #>
    # (-LiveOwner untyped: a [string] parameter would turn $null -- "not known" -- into '' -- "none runs")
    param([object[]]$Ops = @(), [object[]]$Rows = @(), [string[]]$Tables = $script:SIResumableOrphan.Tables, [string[]]$KeepTables = $script:SIResumableOrphan.KeepTables,
          [AllowNull()]$LiveOwner = '', [int]$OrphanMinutes = $script:SIResumableOrphan.AgeMinutes, [int]$PausedRowMinutes = $script:SIResumableOrphan.PausedRowAgeMinutes, [int]$PausedRowCeilingMinutes = $script:SIResumableOrphan.PausedRowCeilingMinutes)
    $abort = New-Object System.Collections.Generic.List[object]; $keep = New-Object System.Collections.Generic.List[object]
    $k = { param($o, $w) $keep.Add([pscustomobject]@{ Op = $o; Why = $w }) }
    foreach ($o in @($Ops | Where-Object { $_ -and $_.Table -and $_.Index })) {
        if (-not (Test-SIResumableTableIn -Table $o.Table -Tables $Tables)) { & $k $o 'its table is not one the data sync writes'; continue }
        if (Test-SIResumableTableIn -Table $o.Table -Tables $KeepTables) { & $k $o 'a build of the finding history''s members -- built a window at a time and cleaned up by its own steps, always kept'; continue }
        if ([string]$o.State -ne 'PAUSED') { & $k $o 'it is being built now'; continue }
        if ($null -eq $LiveOwner) { & $k $o 'whether an index build or an update runs now could not be read -- nothing is aborted on a guess'; continue }
        if ("$LiveOwner".Trim()) { & $k $o ('{0} -- it owns the build; nothing is aborted under it' -f "$LiveOwner".Trim()); continue }
        $row = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq [string]$o.Table -and [string]$_.Name -ieq [string]$o.Index })[0]
        $rs = if ($row) { [string]$row.State } else { '' }
        $age = $o.AgeMinutes
        # (round 2 review) a row 'paused' that nothing would ever resume -- the job's pick no longer takes it -- paused longer
        # than twice WaitDays: an orphan (else the data sync's deletes beside it would wait for ever)
        if ($rs -eq 'paused' -and $null -ne $age -and [int]$age -gt $PausedRowMinutes -and -not (Test-SIIndexBuildPickTakes -Row $row)) {
            $abort.Add([pscustomobject]@{ Table = [string]$o.Table; Index = [string]$o.Index; Percent = [double]$o.Percent; AgeMinutes = $age; RowState = $rs
                                          Reason = ('its row records it paused, but the index build job would never resume it (the row has no statement to build) and it has been paused for {0} -- longer than {1}' -f (Format-SIIndexDuration ([int]$age)), (Format-SIIndexDuration ([int]$PausedRowMinutes))) })
            continue
        }
        # (scoped review) THE CEILING: paused longer than four times WaitDays (28 days) -- an orphan even when the pick would still
        # take it (no window resumed it in all that time); aborted on the audit trail like any orphan
        if ($rs -eq 'paused' -and $null -ne $age -and [int]$age -gt $PausedRowCeilingMinutes) {
            $abort.Add([pscustomobject]@{ Table = [string]$o.Table; Index = [string]$o.Index; Percent = [double]$o.Percent; AgeMinutes = $age; RowState = $rs
                                          Reason = ('its row records it paused, but no idle window has resumed it for {0} -- longer than {1}, the most a build may stay paused' -f (Format-SIIndexDuration ([int]$age)), (Format-SIIndexDuration ([int]$PausedRowCeilingMinutes))) })
            continue
        }
        if ($rs -eq 'paused') { & $k $o $(if ($null -eq $age) { 'recorded paused between two windows -- the next idle window resumes it' } else { 'recorded paused between two windows ({0} ago) -- the next idle window resumes it' -f (Format-SIIndexDuration ([int]$age)) }); continue }
        $why = ''
        if ($rs -eq 'building') { $why = 'its build was recorded as running, but no index build runs -- the job that built it ended without recording a pause' }
        elseif ($null -ne $age -and [int]$age -gt $OrphanMinutes) {
            $why = 'it has been paused for {0} and no index build records it as paused -- longer than {1}, when a waiting index is built at the next idle moment' -f (Format-SIIndexDuration ([int]$age)), (Format-SIIndexDuration ([int]$OrphanMinutes))
        }
        if (-not $why) { & $k $o $(if ($null -eq $age) { 'paused (how long is not known) -- kept on no guess' } else { 'paused {0} ago -- not yet past {1}' -f (Format-SIIndexDuration ([int]$age)), (Format-SIIndexDuration ([int]$OrphanMinutes)) }); continue }
        $abort.Add([pscustomobject]@{ Table = [string]$o.Table; Index = [string]$o.Index; Percent = [double]$o.Percent; AgeMinutes = $age; RowState = $rs; Reason = $why })
    }
    [pscustomobject]@{ Abort = $abort.ToArray(); Keep = $keep.ToArray() }
}

function Format-SIResumableAbortLine {
    <# PURE. The one plain line of an orphaned build that was aborted (-Op from Get-SIResumableOrphanPlan's Abort), for -For. #>
    param([Parameter(Mandatory)]$Op, [string]$For = 'the data sync')
    $age = if ($null -eq $Op.AgeMinutes) { 'for a time not known' } else { 'for ' + (Format-SIIndexDuration ([int]$Op.AgeMinutes)) }
    [string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} was left paused ({2:0.##} % done, {3}) -- it was aborted so {4} can run, because {5}; every row and the table are as they were, and the next idle window builds the index again',
                     [string]$Op.Index, [string]$Op.Table, [double]$Op.Percent, $age, $For, [string]$Op.Reason)
}

function Test-SIIndexBuildExecutionLive {
    <#
        PURE. Round 1 review: the STRICT question before anything is aborted -- the name of an execution that may still run, or ''.
        Every status that is not an end (Succeeded, Failed, Stopped, Canceled / Cancelled) and has no endTime counts as running --
        Running, Processing, and also Unknown, Degraded or a status not known here -- unless it started longer than the run limit
        (+15 min) ago (a leftover). Reads that fail are the caller's: none is ever read as "none runs".
    #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc, [int]$RunLimitSeconds = 86400)
    $limit = [Math]::Max(1, $RunLimitSeconds) + 900
    foreach ($e in $Executions) {
        if ($null -eq $e) { continue }
        $p = if ($e.PSObject.Properties['properties']) { $e.properties } else { $e }
        $st = [string]$p.status
        if ($st -in @('Succeeded', 'Failed', 'Stopped', 'Canceled', 'Cancelled')) { continue }
        if ($p.PSObject.Properties['endTime'] -and "$($p.endTime)".Trim()) { continue }
        $start = $null; try { if ($p.PSObject.Properties['startTime'] -and "$($p.startTime)".Trim()) { $start = [datetime]::Parse([string]$p.startTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } } catch { $start = $null }
        if ($start -and ($NowUtc.ToUniversalTime() - $start).TotalSeconds -gt $limit) { continue }
        return $(if ($e.PSObject.Properties['name'] -and $e.name) { [string]$e.name } else { 'an execution' })
    }
    ''
}

function Get-SIIndexBuildLockOwnerSql {
    <# PURE. The install's lock while the INDEX BUILD JOB holds it with a fresh heartbeat (H = its holder; none = no row). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.PipelineLock') IS NULL RETURN; SELECT TOP (1) Holder AS H FROM cfg.PipelineLock WHERE LockId = N'install' AND Holder LIKE N'caj-si-index-build:%' AND HeartbeatUtc >= DATEADD(MINUTE, -@M, SYSUTCDATETIME());"
}

function Read-SIIndexBuildLockOwner {
    <# Round 1 review: the install's lock held by the index build job with a heartbeat within -FreshMinutes (it beats every
       CheckSeconds while it builds) = a live owner: 'the index build job holds the install''s lock (<holder>)'; '' = not
       held by it; $null = not readable (nothing is aborted then). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [int]$FreshMinutes = 10)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIIndexBuildLockOwnerSql) ([ordered]@{ M = [Math]::Max(1, $FreshMinutes) }) 'reader'))
        if (-not $r.Count) { return '' }
        $h = [string](Get-SIIndexRowValue $r[0] 'H')
        if ($h.Trim()) { 'the index build job holds the install''s lock ({0})' -f $h.Trim() } else { '' }
    } catch { $null }
}

# Round 1 review: ONE named application lock between a build and the clear run -- the build job holds it (its own connection) from
# before it resumes or builds until it ends; the clear run takes it with no wait and does nothing when it is held. A build that
# starts between the clear run's check and its ABORT therefore can not be aborted under it.
$script:SIIndexBuildAppLock = 'SecurityInsight.IndexBuild'
# 3.1.121: the second name -- held by the session that rebuilds an index of a large table in ONE GO (it cannot pause). SQL Server
# keeps it until that session's statement has ended and is undone, also when the job is gone: the update's run gate and the
# pipeline runner's lock ask for it and never start beside such a build (the same text in SI-Pipeline.ps1 and SI-UpdaterRunGate.ps1)
$script:SIPartitionBuildAppLock = 'SecurityInsight.PartitionBuild'
function Get-SIIndexBuildAppLockSql {
    <# PURE. sp_getapplock on the session (released when the connection closes). @T = wait (ms). Answers R (>= 0 = held). #>
    param([string]$Resource = $script:SIIndexBuildAppLock)
    "SET NOCOUNT ON; DECLARE @r int; EXEC @r = sp_getapplock @Resource = N'$Resource', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = @T, @DbPrincipal = N'public'; SELECT @r AS R;"
}

function Enter-SIIndexBuildAppLock {
    <# Opens -Open's connection and takes the lock (waiting at most -WaitMs). Returns the open connection (keep it open to keep the
       lock; Exit-SIIndexBuildAppLock releases it and closes the connection), or $null when it is held elsewhere or cannot be
       taken. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Open, [int]$WaitMs = 0, [string]$Resource = $script:SIIndexBuildAppLock)
    $cn = $null
    try {
        $cn = & $Open
        $cmd = $cn.CreateCommand(); $cmd.CommandText = (Get-SIIndexBuildAppLockSql -Resource $Resource); $cmd.CommandTimeout = [Math]::Max(30, [int][Math]::Ceiling($WaitMs / 1000) + 30)
        [void]$cmd.Parameters.AddWithValue('@T', [Math]::Max(0, $WaitMs))
        $r = $cmd.ExecuteScalar()
        if ($null -ne $r -and -not ($r -is [DBNull]) -and [int]$r -ge 0) { return $cn }
    } catch { }
    if ($cn) { try { $cn.Dispose() } catch { } }
    $null
}

function Get-SIIndexBuildAppUnlockSql {
    <# PURE. Round 2 review: sp_releaseapplock of the session's lock (Enter-SIIndexBuildAppLock) -- released at once, not left to
       the connection's close (a pooled connection keeps its session, and with it the lock, until it is reused or dropped). #>
    param([string]$Resource = $script:SIIndexBuildAppLock)
    "SET NOCOUNT ON; IF APPLOCK_MODE(N'public', N'$Resource', N'Session') <> N'NoLock' EXEC sp_releaseapplock @Resource = N'$Resource', @LockOwner = N'Session', @DbPrincipal = N'public';"
}

function Exit-SIIndexBuildAppLock {
    <# Releases the lock held on -Connection (Get-SIIndexBuildAppUnlockSql), then disposes it; a release that fails clears the
       connection's pool first, so the session (and the lock) ends with it. Never throws. #>
    param($Connection, [string]$Resource = $script:SIIndexBuildAppLock)
    if (-not $Connection) { return }
    $released = $false
    try { $cmd = $Connection.CreateCommand(); $cmd.CommandText = (Get-SIIndexBuildAppUnlockSql -Resource $Resource); $cmd.CommandTimeout = 30; $null = $cmd.ExecuteNonQuery(); $released = $true } catch { }   # limit-ok: the release of the session's own lock -- a failed one ends the session below
    # (scoped review) a release that failed: the connection's POOL is cleared, so its session -- and the lock with it -- ends on the
    # close instead of staying in the pool (the connection's own type's static ClearPool: System.Data or Microsoft.Data SqlClient)
    if (-not $released) {
        try { $ty = $Connection.GetType(); $cp = $ty.GetMethod('ClearPool', [Reflection.BindingFlags]'Public, Static', $null, [type[]]@($ty), $null); if ($cp) { $null = $cp.Invoke($null, @($Connection)) } } catch { }
    }
    try { $Connection.Dispose() } catch { }
}

# =====================================================================================================================
#  One build -- its own connection, the lock beaten while it runs
# =====================================================================================================================
function Invoke-SIIndexBuildCommand {
    <#
        Runs ONE index statement on the open -Connection, outside any transaction, with no statement time limit (a build runs
        to its end or to its own MAX_DURATION), and calls -Beat { param($Minutes) } every BeatSeconds while it runs -- the
        install's lock and the progress line (a long build never leaves the lock looking abandoned). Throws the statement's
        own error. Returns the seconds it took.
        #1111: -Interrupt { param($Minutes) } -> '' or a reason, asked at every beat (the index build job: an update waits or
        runs, or the install's lock was taken). A reason = -OnInterrupt { param($Command, $Reason) } (a resumable build:
        ALTER INDEX ... PAUSE on a second connection; a filtered one: the command cancelled), then the statement is waited for
        (up to -DrainSeconds) and an OperationCanceledException is thrown whose Data['SIInterrupted'] is the reason.
        3.1.83: -StopNow { } -> '' or a reason, asked about once a SECOND while the statement runs (a flag only: the job's
        execution was stopped, SIGTERM) -- the same interrupt at once, never after a whole beat; the exception then also
        carries Data['SIStopped'] = $true. Without -StopNow every wake-up is a beat, as before.
    #>
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)][string]$Sql, [scriptblock]$Beat, [double]$BeatSeconds = $script:SIIndexBuild.BeatSeconds,
          [scriptblock]$Interrupt, [scriptblock]$OnInterrupt, [int]$DrainSeconds = 300, [scriptblock]$StopNow)
    $cmd = $Connection.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $useStop = [bool]$StopNow
    $beatEvery = [Math]::Max(0.1, $BeatSeconds)   # (seconds; a test may look more often than once a second)
    $slice = if ($useStop) { [Math]::Min($beatEvery, 1.0) } else { $beatEvery }
    $beatDue = $beatEvery
    $task = $cmd.ExecuteNonQueryAsync()
    try {
        while (-not $task.Wait([int]($slice * 1000))) {
            $why = ''; $stopped = $false
            if ($useStop) { try { $why = [string](& $StopNow) } catch { $why = '' }; $stopped = [bool]"$why".Trim() }
            if (-not $stopped -and (-not $useStop -or $sw.Elapsed.TotalSeconds -ge $beatDue - 0.05)) {
                if ($useStop) { $beatDue = $sw.Elapsed.TotalSeconds + $beatEvery }
                if ($Beat) { try { $null = & $Beat ([int][Math]::Floor($sw.Elapsed.TotalMinutes)) } catch { } }
                if ($Interrupt) { try { $why = [string](& $Interrupt ([int][Math]::Floor($sw.Elapsed.TotalMinutes))) } catch { $why = '' } }
            }
            if ("$why".Trim()) {
                if ($OnInterrupt) { try { $null = & $OnInterrupt $cmd $why } catch { } } else { try { $cmd.Cancel() } catch { } }
                # (a stop: the drain at most 20 s -- the platform ends the process after its grace period; the row is recorded first)
                $drain = if ($stopped) { [Math]::Min([Math]::Max(1, $DrainSeconds), 20) } else { [Math]::Max(1, $DrainSeconds) }
                $askedAt = $sw.Elapsed.TotalSeconds
                try { $null = $task.Wait($drain * 1000) } catch { }
                $x = New-Object System.OperationCanceledException ('the index build was interrupted: {0}' -f $why)
                $x.Data['SIInterrupted'] = "$why"
                # 3.1.121: has the statement really ended (what it had done undone), and how long did that take
                $x.Data['SIEnded'] = [bool]$task.IsCompleted; $x.Data['SIUndoSeconds'] = [double]($sw.Elapsed.TotalSeconds - $askedAt)
                if ($stopped) { $x.Data['SIStopped'] = $true }
                throw $x
            }
        }
    } catch [System.OperationCanceledException] {
        if ($_.Exception.Data.Contains('SIInterrupted')) { throw $_.Exception }
        $e = $_.Exception
        while (($e -is [System.Management.Automation.MethodInvocationException] -or $e -is [System.AggregateException]) -and $e.InnerException) { $e = $e.InnerException }
        throw $e
    } catch {
        # PowerShell hands the task's failure as a MethodInvocationException around an AggregateException: the SQL error inside
        $e = $_.Exception
        while (($e -is [System.Management.Automation.MethodInvocationException] -or $e -is [System.AggregateException]) -and $e.InnerException) { $e = $e.InnerException }
        throw $e
    }
    $sw.Stop()
    $sw.Elapsed.TotalSeconds
}

# =====================================================================================================================
#  #1316 COLUMNSTORE ON THE READ-HEAVY TABLES (SCALE-2, REQUIREMENTS #1314 / #1316) -- behind ONE setting, ON by default
# =====================================================================================================================
#  The data sync's summary groups, key figures and changes phases SCAN and AGGREGATE a whole collection of sidata.Finding
#  (GROUP BY asset / issue / report, SUM / MIN / MAX / COUNT DISTINCT) and the key figures scan sidata.CiFindingState (opened /
#  fixed / time to fix). A large install's database sat at its limit 40 % of a 97 h run, bound by PHYSICAL READS. A
#  NONCLUSTERED COLUMNSTORE index on the columns those statements read lets SQL Server read compressed column segments in
#  batch mode instead of every row's pages. It is an INDEX: no statement is changed and no result can change (prio 1); SQL
#  Server picks it only where it is cheaper. Rollback = the setting off: the next update drops the index.
#  THE SETTING SI_Data_ColumnstoreIndexes, solution setting, default ON (owner 2026-11-23: new features ship on). Not set =
#  on; false / off = the rollback below.
#  WHO: the UPDATER on every run (Invoke-SIColumnstoreIndexStep, from Invoke-SIUpdaterIndexBuildJob) records a missing index
#  as 'waiting' in cfg.IndexBuild with its statement and its estimate; the INDEX BUILD JOB caj-si-index-build builds it in an
#  idle window (ONLINE; a columnstore index cannot pause, so it is taken like a filtered one). The updater never builds one
#  itself; nothing else creates them. Off: the updater removes a waiting row and drops a built index of THIS list only; the
#  job refuses a waiting row of this list while the setting is off. Azure SQL Database: only from Standard S3 (and every
#  Premium / vCore size) -- a smaller size records nothing and says why.
#  RISK (#1314 (6e)): a later schema change that ALTERs or DROPs a column inside one of these indexes is refused by SQL Server
#  while the index is there -- the columns are SI's stable key columns; such a change drops the index first.
$script:SIColumnstore = @{
    Setting = 'SI_Data_ColumnstoreIndexes'
    Indexes = @(
        # every column the three phases' statements read from a collection's findings (no MAX column: a nonclustered
        # columnstore index takes none)
        # Partitioned: the table is one of #1317's (PS_SICollection) -- its index waits while the table's move is pending and is
        # then built ALIGNED on the scheme (see "COLUMNSTORE x PARTITIONS" below)
        [pscustomobject]@{ Table = 'sidata.Finding'; Name = 'NCCI_Finding_Load'; Partitioned = $true
                           Columns = @('CollectionId', 'FindingId', 'AssetKey', 'AssetName', 'ReportName', 'SecurityDomain', 'ConfigurationId', 'Cve', 'Title', 'Severity',
                                       'Tier', 'RiskScore', 'RiskRating', 'ExemptionId', 'HasExploit', 'DepartmentId', 'Category', 'Subcategory', 'CiLifecycle', 'EosStatus',
                                       'FixDueDate', 'SourceFirstDetected') }
        # the finding lifecycle the key figures count (opened / fixed in N days, the mean time to fix)
        # (not partitioned: CiFindingState is one row per finding on a CI, never per collection -- never held, never aligned)
        [pscustomobject]@{ Table = 'sidata.CiFindingState'; Name = 'NCCI_CiFindingState_Load'; Partitioned = $false
                           Columns = @('OwnerKey', 'FindingKey', 'CiId', 'State', 'FirstDetected', 'ClosedAt', 'CloseReason', 'Severity') }
    )
    # Azure SQL Database service objectives without columnstore (Basic, S0-S2); every other size and every other engine has it
    NoColumnstore = @('Basic', 'S0', 'S1', 'S2', 'System', 'System0', 'System1', 'System2')
    DropLockMs = 10000
    # #1317's partition scheme and its column (an index of a Partitioned table is built ON it once the table is there)
    Scheme = 'PS_SICollection'; SchemeColumn = 'CollectionId'
}

function Get-SIColumnstoreContract { $script:SIColumnstore }

function Test-SIColumnstoreSettingOn {
    <# PURE. The setting's stored value (cfg.Setting ValueJson, or a plain value) -> on? false / "off" / 0 / no = OFF; anything
       else -- empty, not set, true, a typo -- is ON (the default, owner 2026-11-23). #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $true }
    if ($Value -is [bool]) { return $Value }
    $v = ("$Value".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant()
    -not ($v -in @('false', 'off', '0', 'no'))
}

function Read-SIColumnstoreSetting {
    <# The install's setting (cfg.Setting, solution scope): @{ Known; On }. Known = $false when it cannot be read -- then
       NOTHING is queued, removed or dropped on a guess. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = @N AND Scope = N'solution';" ([ordered]@{ N = $script:SIColumnstore.Setting }) 'reader'))
        $v = if ($r.Count) { Get-SIIndexRowValue $r[0] 'ValueJson' } else { $null }
        [pscustomobject]@{ Known = $true; On = (Test-SIColumnstoreSettingOn -Value $v) }
    } catch { [pscustomobject]@{ Known = $false; On = $false } }
}

function Test-SIColumnstoreIndexName {
    <# PURE. Is -Table / -Index one of THIS list's columnstore indexes (the only ones the updater may remove or drop)? #>
    param([string]$Table, [string]$Index)
    [bool](@($script:SIColumnstore.Indexes | Where-Object { $_.Table -ieq $Table -and $_.Name -ieq $Index }).Count)
}

function Get-SIColumnstoreStatement {
    <# PURE. The CREATE statement of one index of the list (no WITH: the index build job adds ONLINE = ON). #>
    param([Parameter(Mandatory)]$Index)
    'CREATE NONCLUSTERED COLUMNSTORE INDEX {0} ON {1} ({2})' -f (Get-SIIndexQuotedName ([string]$Index.Name)), (Get-SIIndexBuildQuotedTable -Table ([string]$Index.Table)),
        (@($Index.Columns | ForEach-Object { Get-SIIndexQuotedName ([string]$_) }) -join ', ')
}

function Test-SIColumnstoreSupported {
    <# PURE. Does this database take a columnstore index? -EngineEdition (SERVERPROPERTY: 5 = Azure SQL Database, 8 = Managed
       Instance, 2/3/4 = SQL Server Standard / Enterprise / Express), -Objective (DATABASEPROPERTYEX ServiceObjective, Azure SQL
       Database only). @{ Ok; Why }. #>
    param([AllowEmptyString()][string]$EngineEdition, [AllowEmptyString()][string]$Objective)
    $e = "$EngineEdition".Trim(); $o = "$Objective".Trim()
    if ($e -eq '5') {
        if (-not $o) { return [pscustomobject]@{ Ok = $false; Why = 'the database''s size could not be read' } }
        if (@($script:SIColumnstore.NoColumnstore) -contains $o) { return [pscustomobject]@{ Ok = $false; Why = ('the database''s size {0} does not support columnstore indexes (Standard S3 or above does)' -f $o) } }
        return [pscustomobject]@{ Ok = $true; Why = ('size {0}' -f $o) }
    }
    if ($e -in @('2', '3', '4', '8')) { return [pscustomobject]@{ Ok = $true; Why = ('engine edition {0}' -f $e) } }
    [pscustomobject]@{ Ok = $false; Why = ('the engine edition ({0}) is not known to support columnstore indexes' -f $(if ($e) { $e } else { 'not read' })) }
}

function Get-SIColumnstoreStateSql {
    <# ONE read: the engine edition and size (K 'db'), and per index of the list whether it is there (K 'ix', A = 'table|name',
       N = 1 / 0) and whether every one of its columns is there yet (K 'cols', N = the columns missing). Catalog only. #>
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add("SELECT N'db' AS K, CONVERT(nvarchar(300), SERVERPROPERTY('EngineEdition')) AS A, CONVERT(nvarchar(300), DATABASEPROPERTYEX(DB_NAME(), 'ServiceObjective')) AS B, CONVERT(int, 0) AS N")
    foreach ($ix in @($script:SIColumnstore.Indexes)) {
        $key = '{0}|{1}' -f $ix.Table, $ix.Name
        $qtab = Get-SIIndexSqlText (Get-SIIndexBuildQuotedTable -Table ([string]$ix.Table))
        $parts.Add(("SELECT N'ix', N'{0}', N'', CASE WHEN EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{1}' AND object_id = OBJECT_ID(N'{2}')) THEN 1 ELSE 0 END" -f (Get-SIIndexSqlText $key), (Get-SIIndexSqlText ([string]$ix.Name)), $qtab))
        $miss = @($ix.Columns | ForEach-Object { "CASE WHEN COL_LENGTH(N'{0}', N'{1}') IS NULL THEN 1 ELSE 0 END" -f $qtab, (Get-SIIndexSqlText ([string]$_)) }) -join ' + '
        $parts.Add(("SELECT N'cols', N'{0}', N'', {1}" -f (Get-SIIndexSqlText $key), $miss))
    }
    "SET NOCOUNT ON;`n" + ($parts -join "`nUNION ALL`n") + ';'
}

function Read-SIColumnstoreState {
    <# @{ Supported (@{ Ok; Why }); Exists (hashtable 'table|name' -> bool); Missing ('table|name' -> columns missing) }, or
       $null when it cannot be read. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $st = [pscustomobject]@{ Supported = $null; Exists = @{}; Missing = @{} }
        $ed = ''; $ob = ''
        foreach ($r in @(Get-SIIndexReaderRows (& $Invoke (Get-SIColumnstoreStateSql) @{} 'reader'))) {
            $k = [string](Get-SIIndexRowValue $r 'K'); $a = [string](Get-SIIndexRowValue $r 'A'); $n = Get-SIIndexRowValue $r 'N'
            switch ($k) {
                'db'   { $ed = $a; $b = Get-SIIndexRowValue $r 'B'; $ob = if ($null -eq $b -or $b -is [DBNull]) { '' } else { [string]$b } }
                'ix'   { $st.Exists[$a.ToLowerInvariant()] = ([int]$n -gt 0) }
                'cols' { $st.Missing[$a.ToLowerInvariant()] = [int]$n }
            }
        }
        $st.Supported = Test-SIColumnstoreSupported -EngineEdition $ed -Objective $ob
        $st
    } catch { $null }
}

function Get-SIColumnstorePlan {
    <#
        PURE. What the updater does for each index of the list. -Setting @{ Known; On }; -State (Read-SIColumnstoreState);
        -Rows (cfg.IndexBuild). Returns one @{ Index; Action; Why } per index:
          queue       setting on, supported, not there, its columns there, no row waiting / paused / building -> 'waiting'
          remove-row  setting off (or the size does not take it): its waiting / failed / built row goes (never one that builds
                      or is paused -- the job owns that; the next update looks again)
          drop        setting off and the index is there -> DROP INDEX (the rollback)
          none        nothing to do (said why)
        The setting not readable (Known $false) or the state not readable = 'none' for every index: nothing on a guess.
    #>
    param([Parameter(Mandatory)]$Setting, $State, [object[]]$Rows = @())
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($ix in @($script:SIColumnstore.Indexes)) {
        $key = ('{0}|{1}' -f $ix.Table, $ix.Name).ToLowerInvariant()
        $row = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq $ix.Table -and [string]$_.Name -ieq $ix.Name })[0]
        $one = { param($a, $w) $out.Add([pscustomobject]@{ Index = $ix; Action = $a; Why = $w }) }
        if (-not $Setting.Known) { & $one 'none' 'the setting could not be read -- nothing changed'; continue }
        if ($null -eq $State) { & $one 'none' 'the database could not be read -- nothing changed'; continue }
        $there = [bool]$State.Exists[$key]
        $rowState = if ($row) { [string]$row.State } else { '' }
        $owned = $rowState -in @('building', 'paused')
        if (-not $Setting.On -or -not $State.Supported.Ok) {
            $why = if (-not $Setting.On) { 'the setting is off' } else { $State.Supported.Why }
            if ($there -and -not $Setting.On) { & $one 'drop' ('{0}: the index is dropped (the rollback)' -f $why); continue }
            if ($row -and -not $owned) { & $one 'remove-row' ('{0}: its waiting row is removed' -f $why); continue }
            & $one 'none' $(if ($owned) { '{0}: it is being built -- the next update looks again' -f $why } else { $why }); continue
        }
        if ($there) { & $one 'none' 'there'; continue }
        if ([int]$State.Missing[$key] -gt 0) { & $one 'none' ('{0} of its columns are not there yet -- the next update records it' -f [int]$State.Missing[$key]); continue }
        if ($rowState -in @('waiting', 'paused', 'building')) { & $one 'none' ('it {0} for the index build job' -f $(if ($rowState -eq 'waiting') { 'waits' } else { 'is ' + $rowState })); continue }
        & $one 'queue' 'the setting is on -- recorded for the index build job (an idle window)'
    }
    $out.ToArray()
}

function Get-SIColumnstoreRemoveRowSql {
    <# One cfg.IndexBuild row of the list removed (never one that is building or paused). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.IndexBuild') IS NOT NULL DELETE FROM cfg.IndexBuild WHERE TableName = @T AND IndexName = @I AND State NOT IN (N'building', N'paused');"
}

function Get-SIColumnstoreDropSql {
    <# PURE. The rollback of one index of the list; '' for any other name. A lock that does not come within DropLockMs = not now. #>
    param([Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Index)
    if (-not (Test-SIColumnstoreIndexName -Table $Table -Index $Index) -or -not (Test-SIIndexBuildName -Table $Table -Index $Index)) { return '' }
    $qt = Get-SIIndexBuildQuotedTable -Table $Table
    "SET LOCK_TIMEOUT {0}; IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'{1}' AND object_id = OBJECT_ID(N'{2}') AND type = 6) DROP INDEX {3} ON {4};" -f [int]$script:SIColumnstore.DropLockMs, (Get-SIIndexSqlText $Index), (Get-SIIndexSqlText $qt), (Get-SIIndexQuotedName $Index), $qt
}

# =====================================================================================================================
#  #1316 x #1317 COLUMNSTORE x PARTITIONS -- ONE rule (2026-11-23, both features ON by default)
# =====================================================================================================================
#  sidata.Finding carries NCCI_Finding_Load (#1316) AND is moved onto PS_SICollection (#1317, SI_Data_RetireByPartition).
#  TRUNCATE ... WITH (PARTITIONS) needs every index of the table ALIGNED on the scheme, and the move copies only row-store
#  indexes. So:
#    1. ORDER: while sidata.Finding's move is PENDING (the switch on, the move's state table there, the table not on the
#       scheme yet, its move not 'blocked') the index waits -- the runner does not start the job for it, the job does not
#       build it, the update says it in one line. Once the table is on the scheme (or the switch is off, or the move is
#       blocked for another reason) it is built as usual -- ALIGNED (ON PS_SICollection ([CollectionId])) when the table is on
#       the scheme.
#    2. AN INDEX BUILT BEFORE (on the old table): the move drops it right before its copy starts (it is only an index: no
#       result changes; the row-store indexes stay) and sets its row back to 'waiting'; rule 1 then builds it aligned on the
#       new table after the swap. Never blocked, never a run held.
#  On the scheme = the catalog says so (the clustered index on PS_SICollection), or -- for a reader that may not see the
#  scheme in the catalog -- sidata.PartitionMove says the table was swapped / checked / done.
#    3. BESIDE THE MOVE IN PLACE (3.1.115 review 2, ONE rule for every index of sidata.Finding: Get-SIPartitionInPlaceHeldSql):
#       an index waits only while that move has STARTED and GOES ON -- its own build exists, or an index is on the scheme, with
#       progress in the last 7 days. Not started (a run gate, no room, a window too short) or stopped going on = nothing waits
#       for it: the normal window, the gap before a run and the 7-day rule apply as on any install.
function Get-SIPartitionInPlaceHeldSql {
    <# PURE. The T-SQL that sets @ih (declared here): 1 = the move in place of sidata.Finding has started and goes on (rule 3).
       Data and catalog of a table this identity reads; a record it cannot read = 0 (the callers say what that means). #>
    @'
DECLARE @ih int = 0;
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND HAS_PERMS_BY_NAME(N'sidata.PartitionMove', N'OBJECT', N'SELECT') = 1
    EXEC sp_executesql N'DECLARE @d datetime2(0) = DATEADD(day, -7, SYSUTCDATETIME()), @s nvarchar(32) = NULL, @p datetime2(0) = NULL, @mk nvarchar(1000) = NULL, @mu datetime2(0) = NULL;
SELECT @s = State, @p = CheckedAt FROM sidata.PartitionMove WHERE TableName = N''(inplace-state)'';
SELECT @mk = NULLIF(Note, N''''), @mu = UpdatedAt FROM sidata.PartitionMove WHERE TableName = N''(inplace)'';
IF @s = N''started'' AND @p > @d SET @h = 1;
IF @h = 0 AND @mk IS NOT NULL AND (@mu > @d OR @p > @d) AND OBJECT_ID(N''sys.index_resumable_operations'') IS NOT NULL
    AND EXISTS (SELECT 1 FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N''sidata.Finding'') AND name = @mk) SET @h = 1;', N'@h int OUTPUT', @h = @ih OUTPUT;
'@
}
function Get-SIColumnstorePartitionSql {
    <# ONE row about a #1317 table (@T = 'Finding'): Live, OnScheme (catalog), Scheme (seen), MoveTable, MoveState, InPlaceHeld
       (rule 3: its move in place has started and goes on). Catalog + sidata.PartitionMove only; readable by the engine's
       identity (data only) and the updater's. #>
    (Get-SIPartitionInPlaceHeldSql) + @'

SET NOCOUNT ON;
DECLARE @f int = OBJECT_ID(N'sidata.' + @T, N'U');
DECLARE @ps int = (SELECT data_space_id FROM sys.data_spaces WHERE name = N'PS_SICollection' AND type = 'PS');
DECLARE @mt int = CASE WHEN OBJECT_ID(N'sidata.PartitionMove', N'U') IS NULL THEN 0 ELSE 1 END;
DECLARE @mv nvarchar(32) = NULL;
IF @mt = 1 EXEC sp_executesql N'SELECT TOP (1) @s = State FROM sidata.PartitionMove WHERE TableName = @n', N'@s nvarchar(32) OUTPUT, @n nvarchar(128)', @s = @mv OUTPUT, @n = @T;
SELECT CASE WHEN @f IS NULL THEN 0 ELSE 1 END AS Live,
       CASE WHEN @f IS NOT NULL AND @ps IS NOT NULL AND EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = @f AND index_id IN (0, 1) AND data_space_id = @ps) THEN 1 ELSE 0 END AS OnScheme,
       CASE WHEN @ps IS NULL THEN 0 ELSE 1 END AS Scheme, @mt AS MoveTable, @mv AS MoveState, CASE WHEN @T = N'Finding' THEN @ih ELSE 0 END AS InPlaceHeld;
'@
}

function Read-SIColumnstorePartitionState {
    <# The partition state of one table of the list (-Table 'sidata.Finding'): @{ Live; OnScheme; Scheme; MoveTable;
       MoveState; InPlaceHeld }, or $null when it cannot be read. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Table = 'sidata.Finding')
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIColumnstorePartitionSql) ([ordered]@{ T = ($Table -replace '^sidata\.', '') }) 'reader'))
        if (-not $r.Count) { return $null }
        $ms = Get-SIIndexRowValue $r[0] 'MoveState'; $ih = Get-SIIndexRowValue $r[0] 'InPlaceHeld'
        [pscustomobject]@{ Live = ([int](Get-SIIndexRowValue $r[0] 'Live') -eq 1); OnScheme = ([int](Get-SIIndexRowValue $r[0] 'OnScheme') -eq 1)
                           Scheme = ([int](Get-SIIndexRowValue $r[0] 'Scheme') -eq 1); MoveTable = ([int](Get-SIIndexRowValue $r[0] 'MoveTable') -eq 1)
                           MoveState = $(if ($null -eq $ms -or $ms -is [DBNull]) { '' } else { ([string]$ms).Trim().ToLowerInvariant() })
                           InPlaceHeld = [bool]($null -ne $ih -and $ih -isnot [DBNull] -and [int]$ih -eq 1) }
    } catch { $null }
}

function Get-SIColumnstorePartitionHold {
    <#
        PURE. Rule 1 above for ONE index of the list (-Index: an entry of Get-SIColumnstoreContract).Indexes, or a row with
        Table / Name). -SwitchOn: SI_Data_RetireByPartition. -State: Read-SIColumnstorePartitionState ($null = not read).
        Returns @{ Hold; Aligned; Why }: Hold = the index waits now; Aligned = build it ON the scheme (the catalog shows the
        table on it). An index of a table that is not partitioned is never held (CiFindingState).
    #>
    param([Parameter(Mandatory)]$Index, [bool]$SwitchOn = $true, $State)
    $ok = { param($a, $w) [pscustomobject]@{ Hold = $false; Aligned = [bool]$a; Why = $w } }
    $entry = @($script:SIColumnstore.Indexes | Where-Object { $_.Table -ieq [string]$Index.Table -and $_.Name -ieq [string]$Index.Name })[0]
    if (-not $entry -or -not $entry.Partitioned) { return (& $ok $false 'the table is not partitioned') }
    if ($null -eq $State) {
        return [pscustomobject]@{ Hold = $true; Aligned = $false; Why = ('whether {0} is on the collection partitions could not be read -- it waits; the next wake-up looks again' -f $entry.Table) }
    }
    # 3.1.115 review A-B1: the move IN PLACE ('rebuilding') puts the clustered key on the scheme FIRST and the other indexes after
    # it -- the table is on the partitions only once its state says so; until then the index keeps waiting (never built beside
    # the move's own build, never winning the idle window from the partition step) -- review 2 B1: only while that move has
    # started and GOES ON (InPlaceHeld, rule 3 above); one that did not start, or stopped going on, holds nothing
    $held = $State.PSObject.Properties['InPlaceHeld'] -and [bool]$State.InPlaceHeld
    $moved = ($State.OnScheme -and $State.MoveState -ne 'rebuilding' -and -not $held) -or ($State.MoveState -in @('swapped', 'checked', 'done'))
    if ($moved) { return (& $ok $State.OnScheme ('{0} is on the collection partitions -- built aligned on them' -f $entry.Table)) }
    if (-not $SwitchOn) { return (& $ok $false 'SI_Data_RetireByPartition is off -- built on the table as it is') }
    if (-not $State.MoveTable) { return (& $ok $false 'the database does not carry the collection partitions yet -- built on the table as it is (the move takes it along later)') }
    if (-not $held -and $State.MoveState -eq 'rebuilding') { return (& $ok $State.OnScheme ('the move of {0} onto the collection partitions has not gone on for a week -- built on the table as it is now' -f $entry.Table)) }
    if (-not $held -and $State.MoveState -in 'blocked', 'gave-up', 'waiting-space') { return (& $ok $false ('the move of {0} onto the collection partitions is blocked for another reason -- built on the table as it is' -f $entry.Table)) }
    [pscustomobject]@{ Hold = $true; Aligned = $false
                       Why = ('waits until {0} is on the collection partitions (SI_Data_RetireByPartition: the move goes first) -- it is then built aligned on them' -f $entry.Table) }
}

function Select-SIColumnstoreRowsNotHeld {
    <#
        THE RUNNER's side of rule 1: -Rows (cfg.IndexBuild) without the rows of an index that waits for its table's move, so
        the idle wake-up never starts the job for it (and picks the next index instead). Reads the partition state ONCE, only
        when such a row waits. -State: a seam (tests). Returns @{ Rows; Held (the held rows, each with its Why) }. Never throws:
        a state that cannot be read holds the index (nothing on a guess).
    #>
    param([object[]]$Rows = @(), [scriptblock]$Invoke, [bool]$SwitchOn = $true, $State = 'read')
    $keep = New-Object System.Collections.Generic.List[object]; $held = New-Object System.Collections.Generic.List[object]
    $read = $false; $st = $null
    foreach ($r in @($Rows)) {
        if (-not $r) { continue }
        $e = @($script:SIColumnstore.Indexes | Where-Object { $_.Partitioned -and $_.Table -ieq [string]$r.Table -and $_.Name -ieq [string]$r.Name })[0]
        if (-not $e -or [string]$r.State -notin @('waiting', 'paused', 'building')) { $keep.Add($r); continue }
        if (-not $read) { $read = $true; $st = if ($State -is [string] -and $State -eq 'read') { if ($Invoke) { Read-SIColumnstorePartitionState -Invoke $Invoke -Table $e.Table } else { $null } } else { $State } }
        $h = Get-SIColumnstorePartitionHold -Index $e -SwitchOn $SwitchOn -State $st
        if ($h.Hold) { $held.Add([pscustomobject]@{ Row = $r; Why = $h.Why }) } else { $keep.Add($r) }
    }
    [pscustomobject]@{ Rows = $keep.ToArray(); Held = $held.ToArray() }
}

function Get-SIPartitionInPlaceUnderwaySql {
    <# ONE value (3.1.115 review A-B1; review 2 B1): 1 = the partition move IN PLACE of sidata.Finding has started and goes on
       (rule 3 above, Get-SIPartitionInPlaceHeldSql); 0 = not -- also when it only waits to start, or did not go on for 7 days;
       -1 = this identity cannot read the record. Data only (the engine's read right), never a write. #>
    (Get-SIPartitionInPlaceHeldSql) + @'

SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NULL BEGIN SELECT 0; RETURN; END
IF HAS_PERMS_BY_NAME(N'sidata.PartitionMove', N'OBJECT', N'SELECT') <> 1 BEGIN SELECT -1; RETURN; END
SELECT @ih;
'@
}

function Select-SIIndexRowsBesideMove {
    <#
        3.1.115 review A-B1 -- THE RUNNER's side: while the partition move IN PLACE of sidata.Finding is underway, the waiting
        rows of sidata.Finding are set aside (built after the move, aligned on the partitions), so the idle wake-up starts the
        partition run -- which resumes the move's own paused build -- instead of an index job that could only answer "not now".
        A row recorded 'paused' is KEPT: that is another build on the table, and the move waits for it to finish first.
        -Underway: a seam (tests) -- $true / $false / $null (not readable). Not readable = the Finding rows are set aside
        (nothing on a guess; the partition step reads the state itself). -SwitchOn: SI_Data_RetireByPartition -- off = nothing is
        set aside (no partition step runs then). Returns @{ Rows; Held (each @{ Row; Why }) }.
    #>
    param([object[]]$Rows = @(), [scriptblock]$Invoke, $Underway = 'read', [bool]$SwitchOn = $true)
    $keep = New-Object System.Collections.Generic.List[object]; $held = New-Object System.Collections.Generic.List[object]
    $fin = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq 'sidata.Finding' -and [string]$_.State -ne 'paused' })
    if (-not $fin.Count -or -not $SwitchOn) { return [pscustomobject]@{ Rows = @($Rows | Where-Object { $_ }); Held = @() } }
    $u = $Underway
    if ($u -is [string] -and $u -eq 'read') {
        $u = $null
        if ($Invoke) { try { $v = [int](& $Invoke (Get-SIPartitionInPlaceUnderwaySql) @{} 'scalar'); $u = if ($v -lt 0) { $null } else { $v -eq 1 } } catch { $u = $null } }
    }
    $why = if ($null -eq $u) { 'whether the collection partitions'' move in place of sidata.Finding is underway could not be read -- it waits; the partition step goes first' }
           else { 'the collection partitions'' move in place of sidata.Finding is underway -- the partition step goes first; it is built aligned after it' }
    foreach ($r in @($Rows)) {
        if (-not $r) { continue }
        if (($null -eq $u -or $u) -and [string]$r.Table -ieq 'sidata.Finding' -and [string]$r.State -ne 'paused') { $held.Add([pscustomobject]@{ Row = $r; Why = $why }) } else { $keep.Add($r) }
    }
    [pscustomobject]@{ Rows = $keep.ToArray(); Held = $held.ToArray() }
}

function Get-SIColumnstorePartitionSwitch {
    <# SI_Data_RetireByPartition where the caller has no value of its own: $global: (the setting), else the job's
       SI_INDEXBUILD_PARTITIONSWITCH (the runner's per-execution value); not set = ON (Test-SIIndexBuildPartitionSwitch's rule). #>
    $g = $null; try { $g = Get-Variable -Name 'SI_Data_RetireByPartition' -Scope Global -ValueOnly -ErrorAction Stop } catch { $g = $null }

    if ($null -eq $g -or ($g -isnot [bool] -and "$g".Trim() -eq '')) { $g = [Environment]::GetEnvironmentVariable('SI_INDEXBUILD_PARTITIONSWITCH') }
    if ($null -eq $g -or ($g -isnot [bool] -and "$g".Trim() -eq '')) { return $true }
    Test-SIIndexBuildPartitionSwitch -Value $g
}

# =====================================================================================================================
#  #1332 THE FINDING HISTORY'S PAGE INDEXES (the readers on the history; docs\DESIGN.md "Finding history model")
# =====================================================================================================================
#  The readers read a collection served from the history off the member's page keys (sidata.FindingStateMember: CollectionId +
#  the copies of AssetKey, Severity, Tier, the scores, ExemptionId, Cve, ConfigurationId) exactly as they read sidata.Finding off
#  its (CollectionId, ...) indexes: the same seeks, the same sorts. They are built ONLY by the index build job in an idle window
#  (the updater records them 'waiting'; it never builds one) and a collection is SERVED from its history only once every one of
#  them is there (SI-DataHistoryServe.ps1: until then the stored rows serve and the run says why). Additive: an index only
#  makes a read faster; dropping one = the stored rows serve again.
function Get-SIHistoryIndexDefinitions {
    <# PURE. The history's page indexes -- built ONLY by the index build job (the updater's identity), never by the engine. #>
    @(
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_RiskPage';      Statement = 'CREATE INDEX IX_FindingStateMember_RiskPage ON sidata.FindingStateMember (CollectionId, RiskScore DESC) INCLUDE (ExemptionId, StateId)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_CvssPage';      Statement = 'CREATE INDEX IX_FindingStateMember_CvssPage ON sidata.FindingStateMember (CollectionId, Cvss DESC) INCLUDE (ExemptionId, StateId)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_WeightedPage';  Statement = 'CREATE INDEX IX_FindingStateMember_WeightedPage ON sidata.FindingStateMember (CollectionId, RiskScoreWeighted DESC) INCLUDE (ExemptionId, StateId)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_AssetSidePage'; Statement = 'CREATE INDEX IX_FindingStateMember_AssetSidePage ON sidata.FindingStateMember (CollectionId, RiskAssetSide DESC) INCLUDE (ExemptionId, StateId)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_VulnSidePage';  Statement = 'CREATE INDEX IX_FindingStateMember_VulnSidePage ON sidata.FindingStateMember (CollectionId, RiskVulnSide DESC) INCLUDE (ExemptionId, StateId)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_Asset';         Statement = 'CREATE INDEX IX_FindingStateMember_Asset ON sidata.FindingStateMember (CollectionId, AssetKey) INCLUDE (StateId, AssetName, Title, Severity, Tier, RiskScore, Cve, ConfigurationId, ExemptionId, CiLifecycle, ReportName)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_Cve';           Statement = 'CREATE INDEX IX_FindingStateMember_Cve ON sidata.FindingStateMember (CollectionId, Cve) INCLUDE (StateId, AssetKey, Severity, Tier, RiskScore)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_Config';        Statement = 'CREATE INDEX IX_FindingStateMember_Config ON sidata.FindingStateMember (CollectionId, ConfigurationId) INCLUDE (StateId, AssetKey, Severity, Tier, RiskScore)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_Counts';        Statement = 'CREATE INDEX IX_FindingStateMember_Counts ON sidata.FindingStateMember (CollectionId, Severity, Tier) INCLUDE (ExemptionId, RiskScore, AssetKey)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_Importance';    Statement = 'CREATE INDEX IX_FindingStateMember_Importance ON sidata.FindingStateMember (CollectionId, ImportanceRank) INCLUDE (StateId, Tier, Severity, ExemptionId)' }
    # #1485 (coordinator 2026-11-28, decision (b): the history step runs every run, a full-list read of an OLDER collection is
    # rare): only the four small member twins of sidata.Finding's indexes that a findings-list statement needs to read at most
    # what the stored rows read (+ the served check's 4 pages) -- measured at 3 x 100,000, the history step about +9 %. The six
    # measured and retired are in $script:SIHistoryIndexRetired (dropped where an earlier build made them).
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_CiLifecycle';   Statement = 'CREATE INDEX IX_FindingStateMember_CiLifecycle ON sidata.FindingStateMember (CollectionId, CiLifecycle) INCLUDE (AssetKey, Severity, Tier)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_RiskKeys';      Statement = 'CREATE INDEX IX_FindingStateMember_RiskKeys ON sidata.FindingStateMember (CollectionId, RiskScore DESC) INCLUDE (ExemptionId)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_DepartmentName'; Statement = 'CREATE INDEX IX_FindingStateMember_DepartmentName ON sidata.FindingStateMember (CollectionId, DepartmentName)' }
    [pscustomobject]@{ Table = 'sidata.FindingStateMember'; Name = 'IX_FindingStateMember_AssetKeys';     Statement = 'CREATE INDEX IX_FindingStateMember_AssetKeys ON sidata.FindingStateMember (CollectionId, AssetKey)' }
)
}
$script:SIHistoryIndexes = Get-SIHistoryIndexDefinitions
# #1485 (coordinator 2026-11-28, decision (b)) member indexes an earlier build of this row defined and measured as not worth their
# write cost: never built again; the updater's step removes their waiting rows and drops them where they were made
$script:SIHistoryIndexRetired = @('IX_FindingStateMember_Rows', 'IX_FindingStateMember_Category', 'IX_FindingStateMember_ImportanceRows',
                                  'IX_FindingStateMember_AssetCounts', 'IX_FindingStateMember_TierCounts', 'IX_FindingStateMember_Drilldown')

function Get-SIHistoryIndexRetireSql {
    <# PURE. One retired member index (-Index, of $script:SIHistoryIndexRetired; '' for any other): its waiting cfg.IndexBuild row
       removed, and the index dropped when it is there -- never while an index build holds the mover lease (an online build in
       one go is never disturbed; the next update drops it). Review A S1 (2026-11-29): a resumable build of that name (paused
       between windows -- it has no index row yet) is aborted too, under the same guard, and its mark cleared. Answers Dropped,
       Aborted (1 / 0). #>
    param([Parameter(Mandatory)][string]$Index)
    if ($script:SIHistoryIndexRetired -notcontains $Index -or $Index -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}$') { return '' }
    @"
SET NOCOUNT ON;
DECLARE @d int = 0;
IF OBJECT_ID(N'cfg.IndexBuild') IS NOT NULL DELETE FROM cfg.IndexBuild WHERE TableName = N'sidata.FindingStateMember' AND IndexName = N'$Index' AND State NOT IN (N'building');
IF EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND name = N'$Index')
   AND NOT (OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = N'(mover)' AND State = N'held' AND Note LIKE N'index-build:%' AND UpdatedAt >= DATEADD(second, -180, SYSUTCDATETIME())))
BEGIN
    SET LOCK_TIMEOUT 30000;
    DROP INDEX [$Index] ON [sidata].[FindingStateMember];
    SET @d = 1;
END
DECLARE @a int = 0;
IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL AND EXISTS (SELECT 1 FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND name = N'$Index')
   AND NOT (OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = N'(mover)' AND State = N'held' AND Note LIKE N'index-build:%' AND UpdatedAt >= DATEADD(second, -180, SYSUTCDATETIME())))
BEGIN
    BEGIN TRY ALTER INDEX [$Index] ON [sidata].[FindingStateMember] ABORT; SET @a = 1; END TRY BEGIN CATCH END CATCH;
END
IF OBJECT_ID(N'cfg.InstallState', N'U') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND name = N'$Index')
    DELETE FROM cfg.InstallState WHERE Name = N'SI_IndexBuild.Member' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '`$.i') = N'$Index';
SELECT @d AS Dropped, @a AS Aborted;
"@
}

function Get-SIIndexMemberOrphanSql {
    <# PURE. Review A S1 (2026-11-29): the member build's MARK whose index has no waiting / paused / building row any more (the
       list changed, a row was removed): its resumable build aborted (every row as it was) and the mark cleared -- never while
       an index build holds the mover lease (then the next update looks again). @I the mark's index. Answers Aborted, Cleared. #>
    @'
SET NOCOUNT ON;
DECLARE @a int = 0, @c int = 0;
IF NOT (OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = N'(mover)' AND State = N'held' AND Note LIKE N'index-build:%' AND UpdatedAt >= DATEADD(second, -180, SYSUTCDATETIME())))
BEGIN
    IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL AND EXISTS (SELECT 1 FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND name = @I)
    BEGIN
        DECLARE @s nvarchar(400) = N'ALTER INDEX ' + QUOTENAME(@I) + N' ON [sidata].[FindingStateMember] ABORT;';
        BEGIN TRY EXEC (@s); SET @a = 1; END TRY BEGIN CATCH END CATCH;
    END
    IF OBJECT_ID(N'cfg.InstallState', N'U') IS NOT NULL DELETE FROM cfg.InstallState WHERE Name = N'SI_IndexBuild.Member' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.i') = @I;
    SET @c = @@ROWCOUNT;
END
SELECT @a AS Aborted, @c AS Cleared;
'@
}

function Get-SIHistoryIndexContract { $script:SIHistoryIndexes }

function Get-SIHistoryIndexStateSql {
    <# Per index of the list: is it there (X), are its columns there (C = how many are missing), the member table there. #>
    $rows = foreach ($ix in $script:SIHistoryIndexes) {
        $cols = @([regex]::Matches(($ix.Statement -replace '^.*?\((.*)$', '$1'), '[A-Za-z_][A-Za-z0-9_]*') | ForEach-Object { $_.Value } | Where-Object { $_ -notin 'DESC', 'ASC', 'INCLUDE' } | Select-Object -Unique)
        $miss = (@($cols | ForEach-Object { "CASE WHEN COL_LENGTH(N'$($ix.Table)', N'$_') IS NULL THEN 1 ELSE 0 END" })) -join ' + '
        "SELECT N'$($ix.Name)' AS Name, CASE WHEN EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'$($ix.Name)' AND object_id = OBJECT_ID(N'$($ix.Table)')) THEN 1 ELSE 0 END AS X, $miss AS C"
    }
    "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.FindingStateMember') IS NULL SELECT CAST(NULL AS nvarchar(128)) AS Name, 0 AS X, 0 AS C WHERE 1 = 0; ELSE " + ($rows -join ' UNION ALL ') + ';'
}

function Read-SIHistoryIndexState {
    <# @{ Known; There = [names]; Missing = [names]; ColumnsMissing = [names] } of the list. Known $false = not readable. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIHistoryIndexStateSql) @{} 'reader'))
        $there = @($r | Where-Object { [int](Get-SIIndexRowValue $_ 'X') -eq 1 } | ForEach-Object { [string](Get-SIIndexRowValue $_ 'Name') })
        $cm = @($r | Where-Object { [int](Get-SIIndexRowValue $_ 'X') -ne 1 -and [int](Get-SIIndexRowValue $_ 'C') -gt 0 } | ForEach-Object { [string](Get-SIIndexRowValue $_ 'Name') })
        $miss = @($script:SIHistoryIndexes | Where-Object { $there -notcontains $_.Name } | ForEach-Object { $_.Name })
        [pscustomobject]@{ Known = ($r.Count -gt 0); There = $there; Missing = $miss; ColumnsMissing = $cm }
    } catch { [pscustomobject]@{ Known = $false; There = @(); Missing = @($script:SIHistoryIndexes | ForEach-Object { $_.Name }); ColumnsMissing = @() } }
}

function Invoke-SIHistoryIndexStep {
    <#
        #1332 THE UPDATER'S STEP (every run, beside the columnstore step): each page index of the finding history that is not
        there, whose columns are there, and has no row waiting / paused / building is recorded 'waiting' in cfg.IndexBuild with
        its statement and estimate; the index build job builds it in an idle window. NEVER builds one itself, never throws,
        never holds the update. Seams: -State (Read-SIHistoryIndexState), -Rows (cfg.IndexBuild), -Estimate. Returns @{ Queued; Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log = { param($m) }, $State, [object[]]$Rows, [scriptblock]$Estimate, [string]$By = 'caj-si-updater')
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $lines.Add($m); try { $null = & $Log $m } catch { } }
    $queued = New-Object System.Collections.Generic.List[string]
    try {
        if ($null -eq $State) { $State = Read-SIHistoryIndexState -Invoke $Invoke }
        if (-not $State.Known) { return [pscustomobject]@{ Queued = @(); Lines = $lines.ToArray() } }
        if ($null -eq $Rows) { try { $Rows = @(Read-SIIndexBuildRows -Invoke $Invoke) } catch { $Rows = $null } }
        if ($null -eq $Rows) { & $say 'finding history indexes: the waiting indexes could not be read -- nothing changed; the next update looks again'; return [pscustomobject]@{ Queued = @(); Lines = $lines.ToArray() } }
        # #1485 the retired member indexes: their rows removed, and dropped where an earlier build made them (one line each)
        foreach ($rn in @($script:SIHistoryIndexRetired)) {
            $hasRow = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq 'sidata.FindingStateMember' -and [string]$_.Name -ieq $rn }).Count -gt 0
            $isThere = $false; try { $isThere = (Test-SIIndexExists -Invoke $Invoke -Table 'sidata.FindingStateMember' -Index $rn) -eq $true } catch { $isThere = $false }
            $hasMark = $false; try { $mk0 = Read-SIIndexMemberMark -Invoke $Invoke; $hasMark = [bool]($mk0 -and $mk0.Index -ieq $rn) } catch { }
            if (-not $hasRow -and -not $isThere -and -not $hasMark) { continue }
            try {
                $d = @(Get-SIIndexReaderRows (& $Invoke (Get-SIHistoryIndexRetireSql -Index $rn) @{} 'reader'))
                $dropped = $d.Count -and [int](Get-SIIndexRowValue $d[0] 'Dropped') -eq 1
                & $say ('finding history indexes: {0} is no longer one of them (its write cost was not worth it){1}' -f $rn, $(if ($dropped) { ' -- dropped' } elseif ($isThere) { ' -- an index build runs now; it is dropped by the next update' } else { ' -- its waiting row removed' }))
            } catch { & $say ('WARNING: finding history indexes: {0} could not be retired ({1}) -- the next update tries again' -f $rn, $_.Exception.Message) }
        }
        $Rows = @($Rows | Where-Object { -not ($_ -and [string]$_.Table -ieq 'sidata.FindingStateMember' -and @($script:SIHistoryIndexRetired) -contains [string]$_.Name) })
        # review A S1: a member build's MARK whose index has no waiting / paused / building row: its build aborted, the mark cleared
        try {
            $om = Read-SIIndexMemberMark -Invoke $Invoke
            if ($om -and $om.Index -and -not @($Rows | Where-Object { $_ -and [string]$_.Table -ieq 'sidata.FindingStateMember' -and [string]$_.Name -ieq $om.Index -and [string]$_.State -in @('waiting', 'paused', 'building') }).Count) {
                $o = @(Get-SIIndexReaderRows (& $Invoke (Get-SIIndexMemberOrphanSql) ([ordered]@{ I = [string]$om.Index }) 'reader'))
                if ($o.Count -and [int](Get-SIIndexRowValue $o[0] 'Cleared') -gt 0) { & $say ('finding history indexes: the index build of {0} has no row for the index build job any more -- its build {1}, its mark cleared' -f $om.Index, $(if ([int](Get-SIIndexRowValue $o[0] 'Aborted') -eq 1) { 'aborted (every row as it was)' } else { 'was not there' })) }
            }
        } catch { & $say ('WARNING: finding history indexes: a mark left by an index build could not be checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
        foreach ($ix in $script:SIHistoryIndexes) {
            if (@($State.There) -contains $ix.Name -or @($State.ColumnsMissing) -contains $ix.Name) { continue }
            $row = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq $ix.Table -and [string]$_.Name -ieq $ix.Name })[0]
            if ($row -and [string]$row.State -in @('waiting', 'paused', 'building')) { continue }
            if (-not $Estimate) { $Estimate = New-SIIndexBuildEstimator -Invoke $Invoke }
            $est = $null; try { $est = & $Estimate ([pscustomobject]@{ Table = $ix.Table; Name = $ix.Name }) } catch { $est = $null }
            $ok = Save-SIIndexBuildRow -Invoke $Invoke -Table $ix.Table -Index $ix.Name -State 'waiting' -Statement $ix.Statement `
                    -Pages $(if ($est -and $est.Pages) { [long]$est.Pages } else { $null }) -EstMinutes $(if ($est -and $est.Known) { [int]$est.Minutes } else { $null }) `
                    -Source $(if ($est) { [string]$est.Source } else { '' }) -Why 'a page index of the finding history: built by the index build job in an idle window; until every one is there the stored rows serve the pages' -By $By
            if ($ok) { $queued.Add($ix.Name); & $say ('finding history indexes: {0} recorded for the index build job' -f $ix.Name) }
            else { & $say ('WARNING: finding history indexes: {0} could not be recorded -- the next update tries again' -f $ix.Name) }
        }
        # #1385 READ BACK, one line every run (the 3.1.50 gap stayed invisible because a run that recorded nothing said nothing):
        # how many of the list are there, and how many wait / build for the index build job -- read from cfg.IndexBuild again
        $all = @($script:SIHistoryIndexes); $there = @($all | Where-Object { @($State.There) -contains $_.Name }).Count
        $back = $null; try { $back = @(Read-SIIndexBuildRows -Invoke $Invoke) } catch { $back = $null }
        if ($null -eq $back) { & $say ('finding history indexes: {0} of {1} there; the waiting indexes could not be read back -- the next update looks again' -f $there, $all.Count) }
        else {
            $wait = @($all | Where-Object { $n = $_.Name; @($State.There) -notcontains $n -and @($back | Where-Object { $_ -and [string]$_.Name -ieq $n -and [string]$_.State -in @('waiting', 'paused', 'building') }).Count })
            $lost = @($queued | Where-Object { $n = $_; -not @($wait | Where-Object { $_.Name -ieq $n }).Count })
            $cm = @($State.ColumnsMissing).Count
            & $say ('finding history indexes: {0} of {1} there, {2} waiting for the index build job (read back){3}{4}' -f $there, $all.Count, $wait.Count,
                     $(if ($cm) { ('; {0} wait(s) for their columns' -f $cm) } else { '' }),
                     $(if ($lost.Count) { ('; WARNING: {0} recorded but not read back ({1}) -- the next update records it again' -f $lost.Count, ($lost -join ', ')) } else { '' }))
        }
    } catch { & $say ('WARNING: finding history indexes: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
    [pscustomobject]@{ Queued = $queued.ToArray(); Lines = $lines.ToArray() }
}

function Invoke-SIColumnstoreIndexStep {
    <#
        #1316 THE UPDATER'S STEP (every run, from Invoke-SIUpdaterIndexBuildJob): reads the setting and the database once,
        then per index of the list does what Get-SIColumnstorePlan says -- 'queue' records the row 'waiting' with its
        statement and its estimate (this database's rate, New-SIIndexBuildEstimator); the index build job builds it.
        Seams: -Setting @{ Known; On }, -State, -Rows, -Estimate { param($Index) }. Returns @{ Plan; Lines }. NEVER throws,
        never fails or holds the update; it never builds an index itself.
    #>
    # -PartitionSwitch (SI_Data_RetireByPartition; $null = Get-SIColumnstorePartitionSwitch) and -PartitionState (seam):
    # #1316 x #1317 -- an index of a partitioned table is still recorded, and its line says it waits for the table's move
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log = { param($m) }, $Setting, $State, [object[]]$Rows, [scriptblock]$Estimate,
          [string]$By = 'caj-si-updater', $PartitionSwitch = $null, $PartitionState = 'read')
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $lines.Add($m); try { $null = & $Log $m } catch { } }
    $plan = @()
    $holdOf = {
        param($ix)
        if (-not $ix.Partitioned) { return $null }
        $sw = if ($null -ne $PartitionSwitch) { Test-SIIndexBuildPartitionSwitch -Value $PartitionSwitch } else { Get-SIColumnstorePartitionSwitch }
        $st = if ($PartitionState -is [string] -and $PartitionState -eq 'read') { Read-SIColumnstorePartitionState -Invoke $Invoke -Table $ix.Table } else { $PartitionState }
        $h = Get-SIColumnstorePartitionHold -Index $ix -SwitchOn $sw -State $st
        if ($h.Hold) { $h } else { $null }
    }
    try {
        if ($null -eq $Setting) { $Setting = Read-SIColumnstoreSetting -Invoke $Invoke }
        # one catalog read (also while off: a row or an index left from an earlier "on" is undone)
        if (-not $Setting.Known) { & $say 'columnstore indexes: the setting could not be read -- nothing changed; the next update looks again'; return [pscustomobject]@{ Plan = @(); Lines = $lines.ToArray() } }
        if ($null -eq $State) { $State = Read-SIColumnstoreState -Invoke $Invoke }
        if ($null -eq $Rows) { try { $Rows = @(Read-SIIndexBuildRows -Invoke $Invoke) } catch { $Rows = $null } }
        if ($null -eq $Rows) { & $say 'columnstore indexes: the waiting indexes could not be read -- nothing changed; the next update looks again'; return [pscustomobject]@{ Plan = @(); Lines = $lines.ToArray() } }
        $plan = @(Get-SIColumnstorePlan -Setting $Setting -State $State -Rows @($Rows))
        if (-not $Estimate -and @($plan | Where-Object { $_.Action -eq 'queue' }).Count) { $Estimate = New-SIIndexBuildEstimator -Invoke $Invoke }
        foreach ($p in $plan) {
            $ix = $p.Index
            switch ($p.Action) {
                'queue' {
                    $est = $null; if ($Estimate) { try { $est = & $Estimate ([pscustomobject]@{ Table = $ix.Table; Name = $ix.Name }) } catch { $est = $null } }
                    $ok = Save-SIIndexBuildRow -Invoke $Invoke -Table $ix.Table -Index $ix.Name -State 'waiting' -Statement (Get-SIColumnstoreStatement -Index $ix) `
                            -Pages $(if ($est -and $est.Pages) { [long]$est.Pages } else { $null }) -EstMinutes $(if ($est -and $est.Known) { [int]$est.Minutes } else { $null }) `
                            -Source $(if ($est) { [string]$est.Source } else { '' }) -Why 'columnstore index (SI_Data_ColumnstoreIndexes on): built by the index build job in an idle window' -By $By
                    $hold = if ($ok) { & $holdOf $ix } else { $null }
                    & $say $(if ($ok) { 'columnstore indexes: {0} on {1} recorded for the index build job ({2}){3}' -f $ix.Name, $ix.Table, $(if ($est -and $est.Known) { 'about ' + (Format-SIIndexDuration ([int]$est.Minutes)) } else { 'its time is not known yet' }), $(if ($hold) { '; it ' + $hold.Why } else { '' }) }
                             else { 'WARNING: columnstore indexes: {0} on {1} could not be recorded -- the next update tries again' -f $ix.Name, $ix.Table })
                }
                'remove-row' {
                    try { $null = & $Invoke (Get-SIColumnstoreRemoveRowSql) ([ordered]@{ T = $ix.Table; I = $ix.Name }) 'nonquery'; & $say ('columnstore indexes: {0} on {1} -- {2}' -f $ix.Name, $ix.Table, $p.Why) }
                    catch { & $say ('WARNING: columnstore indexes: the row of {0} could not be removed ({1}) -- the next update tries again' -f $ix.Name, $_.Exception.Message) }
                }
                'drop' {
                    $sql = Get-SIColumnstoreDropSql -Table $ix.Table -Index $ix.Name
                    if (-not $sql) { continue }
                    try {
                        $null = & $Invoke $sql @{} 'nonquery'
                        $null = & $Invoke (Get-SIColumnstoreRemoveRowSql) ([ordered]@{ T = $ix.Table; I = $ix.Name }) 'nonquery'
                        & $say ('columnstore indexes: {0} on {1} -- {2}' -f $ix.Name, $ix.Table, $p.Why)
                    } catch { & $say ('WARNING: columnstore indexes: {0} on {1} could not be dropped now ({2}) -- the next update tries again; results are the same with or without it' -f $ix.Name, $ix.Table, $_.Exception.Message) }
                }
                default {
                    if ($Setting.On) {
                        $hold = if ($p.Why -match '^it waits for the index build job') { & $holdOf $ix } else { $null }
                        & $say ('columnstore indexes: {0} on {1} -- {2}' -f $ix.Name, $ix.Table, $(if ($hold) { 'it ' + $hold.Why } else { $p.Why }))
                    }
                }
            }
        }
    } catch { & $say ('WARNING: columnstore indexes: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
    [pscustomobject]@{ Plan = @($plan); Lines = $lines.ToArray() }
}

# =====================================================================================================================
#  #1321 (S2) THE FINDINGS' ORDER INDEX WITH THE FINDING'S KEY
# =====================================================================================================================
#  The run's rows are read in their final order (the pager, RA-SqlStream.ps1 Get-RAStreamPageSql; the Top lists,
#  RA-TopListsSql.ps1): the score, then -- once THIS index is there -- the finding's own key (RaDedup), then the write order,
#  so rows of equal score come in the same order whichever slice or worker wrote them, and a cut at a count (the Top 50, a
#  workbook extract) is the same run after run. It is built ONLY by the index build job in an idle window (the updater
#  records it 'waiting'; it never builds one); until it is there every reader keeps the order before it (no slow sort). The
#  index it replaces (IX_Finding_RaOrder: the score, then the write order) is dropped only once this one is there.
#  NOT FILTERED (review S1): a filtered index cannot pause, so on the largest sidata.Finding it might never fit one window;
#  unfiltered it is built like the table's other indexes -- ONLINE, RESUMABLE, MAX_DURATION = the window, paused at the
#  window's end and resumed in the next (Get-SIIndexBuildRunSql), paused by an update. Its readers ask RaSeq IS NOT NULL
#  themselves; the filter only left out the rows no report wrote.
function Get-SIRaOrderIndexDefinition {
    <# PURE. The findings' order index with the finding's key -- built ONLY by the index build job (the updater's identity). #>
    [pscustomobject]@{
        Table     = 'sidata.Finding'
        Name      = 'IX_Finding_RaOrderKey'
        Old       = 'IX_Finding_RaOrder'
        Statement = 'CREATE INDEX IX_Finding_RaOrderKey ON sidata.Finding (CollectionId, RaSort DESC, RaDedup, RaSeq) INCLUDE (RaReport, RaInView)'
    }
}
$script:SIRaOrderIndex = Get-SIRaOrderIndexDefinition


# #1321 review (reviewers A + B, 2026-11-29): A STALLED BUILD ON sidata.Finding. Only the index build job judges it, in its own
# resume path: a window in which it RESUMED a paused build of the table and ran it to its window's end (not stopped for an
# update) counts when its percent did not move, and resets the count when it did; a window spent on another index, or with
# no time, never counts. After Windows such windows the build is aborted (every row as it was) and built again from the
# start. The count is the "w" of the build's sidata.PartitionMove row '(paused-build):<index>', beside the partition step's
# skips ("k", SI-ProPartitionMove.ps1 Invoke-SIPartitionPausedBuildCheck).
$script:SIIndexStall = @{ Table = 'sidata.Finding'; Windows = 3 }
function Get-SIIndexStallSql {
    <# PURE. -Mode Count (@I, @Moved '1' / '0'): the build's windows without progress, after this one -- answers W.
       -Mode Abort -Table -Index: that build's paused resumable operation aborted, its row removed ('' for a bad name). #>
    param([Parameter(Mandatory)][ValidateSet('Count', 'Abort')][string]$Mode, [string]$Table = '', [string]$Index = '')
    if ($Mode -eq 'Abort') {
        if (-not (Test-SIIndexBuildName -Table $Table -Index $Index)) { return '' }
        return ("SET NOCOUNT ON; IF EXISTS (SELECT 1 FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'{0}') AND name = N'{1}' AND state_desc = N'PAUSED') ALTER INDEX {2} ON {3} ABORT; IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL DELETE FROM sidata.PartitionMove WHERE TableName = LEFT(N'(paused-build):{1}', 128);" -f (Get-SIIndexSqlText $Table), (Get-SIIndexSqlText $Index), (Get-SIIndexQuotedName $Index), (Get-SIIndexBuildQuotedTable $Table))
    }
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NULL BEGIN SELECT 0 AS W; RETURN; END
DECLARE @tn nvarchar(128) = LEFT(N'(paused-build):' + @I, 128);
IF NOT EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = @tn) INSERT sidata.PartitionMove (TableName, State, Note) VALUES (@tn, N'waiting', N'{"k":0,"w":0}');
UPDATE sidata.PartitionMove
   SET Note = JSON_MODIFY(CASE WHEN ISJSON(Note) = 1 THEN Note ELSE N'{"k":0,"w":0}' END, '$.w',
                          CASE WHEN @Moved = N'1' THEN 0 ELSE ISNULL(TRY_CONVERT(int, JSON_VALUE(Note, '$.w')), 0) + 1 END),
       UpdatedAt = SYSUTCDATETIME()
 WHERE TableName = @tn;
SELECT ISNULL(TRY_CONVERT(int, JSON_VALUE(Note, '$.w')), 0) AS W FROM sidata.PartitionMove WHERE TableName = @tn;
'@
}

function Get-SIRaOrderIndexStateSql {
    <# N = the new index is there, O = the old one is there, C = the columns it needs are there. #>
    $ix = $script:SIRaOrderIndex
    "SET NOCOUNT ON; SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'$($ix.Name)' AND object_id = OBJECT_ID(N'$($ix.Table)')) THEN 1 ELSE 0 END AS N, " +
    "CASE WHEN EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'$($ix.Old)' AND object_id = OBJECT_ID(N'$($ix.Table)')) THEN 1 ELSE 0 END AS O, " +
    "CASE WHEN COL_LENGTH(N'$($ix.Table)', N'RaDedup') IS NOT NULL AND COL_LENGTH(N'$($ix.Table)', N'RaSort') IS NOT NULL AND COL_LENGTH(N'$($ix.Table)', N'RaSeq') IS NOT NULL THEN 1 ELSE 0 END AS C;"
}

function Read-SIRaOrderIndexState {
    <# @{ Known; New; Old; Columns }. Known $false = not readable. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIRaOrderIndexStateSql) @{} 'reader'))[0]
        if ($null -eq $r) { return [pscustomobject]@{ Known = $false; New = $false; Old = $false; Columns = $false } }
        [pscustomobject]@{ Known = $true; New = ([int](Get-SIIndexRowValue $r 'N') -eq 1); Old = ([int](Get-SIIndexRowValue $r 'O') -eq 1); Columns = ([int](Get-SIIndexRowValue $r 'C') -eq 1) }
    } catch { [pscustomobject]@{ Known = $false; New = $false; Old = $false; Columns = $false } }
}

function Get-SIRaOrderIndexDropSql {
    <# The old order index dropped -- run only when the new one is there (Invoke-SIRaOrderIndexStep checks it in the same statement). #>
    $ix = $script:SIRaOrderIndex
    "IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'$($ix.Name)' AND object_id = OBJECT_ID(N'$($ix.Table)')) AND EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'$($ix.Old)' AND object_id = OBJECT_ID(N'$($ix.Table)')) DROP INDEX $($ix.Old) ON $($ix.Table);"
}

function Invoke-SIRaOrderIndexStep {
    <#
        #1321 (S2) THE UPDATER'S STEP (every run, beside the history and columnstore steps): the findings' order index with the
        finding's key, when it is not there, its columns are there and no row waits / pauses / builds for it, is recorded
        'waiting' in cfg.IndexBuild with its statement and estimate -- the index build job builds it in an idle window. Once
        it is there, the index it replaces is dropped (a metadata step; the readers already read through the new one). NEVER
        builds an index itself, never throws, never holds the update. Seams: -State, -Rows, -Estimate. Returns @{ Queued; Dropped; Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log = { param($m) }, $State, [object[]]$Rows, [scriptblock]$Estimate, [string]$By = 'caj-si-updater')
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $lines.Add($m); try { $null = & $Log $m } catch { } }
    $queued = $false; $dropped = $false
    $ix = $script:SIRaOrderIndex
    try {
        if ($null -eq $State) { $State = Read-SIRaOrderIndexState -Invoke $Invoke }
        if (-not $State.Known) { & $say 'findings order index: not readable -- nothing changed; the next update looks again'; return [pscustomobject]@{ Queued = $false; Dropped = $false; Lines = $lines.ToArray() } }
        if ($State.New) {
            if ($State.Old) {
                try { $null = & $Invoke (Get-SIRaOrderIndexDropSql) @{} 'nonquery'; $dropped = $true; & $say ('findings order index: {0} is there -- {1}, the index it replaces, removed' -f $ix.Name, $ix.Old) }
                catch { & $say ('WARNING: findings order index: {0} could not be removed now ({1}) -- the next update tries again; the readers use {2}' -f $ix.Old, $_.Exception.Message, $ix.Name) }
            } else { & $say ('findings order index: {0} is there' -f $ix.Name) }
            return [pscustomobject]@{ Queued = $false; Dropped = $dropped; Lines = $lines.ToArray() }
        }
        if (-not $State.Columns) { & $say ('findings order index: {0} waits for its columns' -f $ix.Name); return [pscustomobject]@{ Queued = $false; Dropped = $false; Lines = $lines.ToArray() } }
        if ($null -eq $Rows) { try { $Rows = @(Read-SIIndexBuildRows -Invoke $Invoke) } catch { $Rows = $null } }
        if ($null -eq $Rows) { & $say 'findings order index: the waiting indexes could not be read -- nothing changed; the next update looks again'; return [pscustomobject]@{ Queued = $false; Dropped = $false; Lines = $lines.ToArray() } }
        $row = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq $ix.Table -and [string]$_.Name -ieq $ix.Name })[0]
        if ($row -and [string]$row.State -in @('waiting', 'paused', 'building')) {
            & $say ('findings order index: {0} {1} for the index build job -- until it is there rows of equal score are read in the order they were written' -f $ix.Name, [string]$row.State)
            return [pscustomobject]@{ Queued = $false; Dropped = $false; Lines = $lines.ToArray() }
        }
        if (-not $Estimate) { $Estimate = New-SIIndexBuildEstimator -Invoke $Invoke }
        $est = $null; try { $est = & $Estimate ([pscustomobject]@{ Table = $ix.Table; Name = $ix.Name }) } catch { $est = $null }
        $ok = Save-SIIndexBuildRow -Invoke $Invoke -Table $ix.Table -Index $ix.Name -State 'waiting' -Statement $ix.Statement `
                -Pages $(if ($est -and $est.Pages) { [long]$est.Pages } else { $null }) -EstMinutes $(if ($est -and $est.Known) { [int]$est.Minutes } else { $null }) `
                -Source $(if ($est) { [string]$est.Source } else { '' }) -Why 'the findings'' order with the finding''s key: built by the index build job in an idle window; until it is there rows of equal score are read in the order they were written' -By $By
        if ($ok) { $queued = $true; & $say ('findings order index: {0} recorded for the index build job' -f $ix.Name) }
        else { & $say ('WARNING: findings order index: {0} could not be recorded -- the next update tries again' -f $ix.Name) }
    } catch { & $say ('WARNING: findings order index: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
    [pscustomobject]@{ Queued = $queued; Dropped = $dropped; Lines = $lines.ToArray() }
}

# =====================================================================================================================
#  2026-12-03 THE READ INDEXES BUILT BY THE INDEX BUILD JOB (Query Store at the internal install, the database bound by disk
#  reads; reviewers 2026-12-04: no index of a large table is built inline and offline in an update)
# =====================================================================================================================
#  An index a read needs on a table that is large at the large installs, built ONLY by the index build job in an idle window
#  -- ONLINE, RESUMABLE, MAX_DURATION = the window, paused at its end and by an update -- never inside an update (the updater
#  records it 'waiting'; Invoke-SIReadIndexStep). Until it is there the read answers the same rows, only slower. Additive.
#    IX_CiFindingState_Closed  the lifecycle's closes of one collection and how many were a change of key (SI-DataCiLifecycle.ps1)
#    IX_CiRecord_ScopeOut      the out-of-scope CIs' candidates (SI-DataCi.ps1 / SI-VulnDesired.ps1): the stored scope and the
#                              two hashes that say whether it is trusted
#    IX_Ci_Name                Risk Analysis' CI context of one bucket (RA-SqlStream.ps1 Get-RAStreamCiSql): a seek per name
#    IX_Ci_LifecycleTier       the tier board / Get started tiles under the lifecycle filter (CiViews.TierCountsByLifecycle)
#  THE PUBLISHED COPY FIRST: the schema apply's copy pass (sidata.PublishedCopyEnsure) gives a copy (sidata.<Table>Pub) every
#  index its source has -- inline and offline. So the copy's index is recorded and built first, and the source's is recorded
#  only once the copy has it (Invoke-SIReadIndexStep); the window decision also takes a copy first when two rows tie
#  (Get-SIIndexBuildWindowDecision).
function Get-SIReadIndexDefinitions {
    <# PURE. The read indexes -- built ONLY by the index build job (the updater's identity), never by the engine. Each
       published copy is listed before its source. #>
    $defs = @(
        @{ T = 'CiFindingState'; N = 'IX_CiFindingState_Closed'; K = '(State, ClosedAt) INCLUDE (CloseReason)' }
        @{ T = 'CiRecord';       N = 'IX_CiRecord_ScopeOut';     K = '(ScopeOut, CiId) INCLUDE (ScopeOutHash, ContentHash)' }
        @{ T = 'Ci';             N = 'IX_Ci_Name';               K = '(Name) INCLUDE (Lifecycle)' }
        @{ T = 'Ci';             N = 'IX_Ci_LifecycleTier';      K = '(Lifecycle, Tier) INCLUDE (Class, TierSetBy)' }
        # #1637: the support read's CVE lookup (sisupportread.vuln_bycve / _export: one FindingKey across every CI) -- without
        # it each lookup scans the whole published copy (its key is OwnerKey, FindingKey). ON THE PUBLISHED COPY ONLY (the views
        # read nothing else; the copy keeps its own indexes through every refresh), narrow: the key + the CI it joins on
        @{ T = 'CiFindingState'; N = 'IX_CiFindingState_FindingKey'; K = '(FindingKey) INCLUDE (CiId)'; PubOnly = $true }
    )
    @(foreach ($d in $defs) {
        foreach ($t in ($d.T + 'Pub'), $d.T) {
            if ($d.PubOnly -and $t -eq $d.T) { continue }
            [pscustomobject]@{ Table = 'sidata.' + $t; Name = $d.N; Statement = ('CREATE INDEX {0} ON sidata.{1} {2}' -f $d.N, $t, $d.K); Source = 'sidata.' + $d.T }
        }
    })
}
$script:SIReadIndexes = Get-SIReadIndexDefinitions

function Get-SIReadIndexStateSql {
    <# Per index of the list: its table there (O), the index there (X), how many of its columns are missing (C). One result set. #>
    $rows = foreach ($ix in $script:SIReadIndexes) {
        $cols = @([regex]::Matches(($ix.Statement -replace '^.*? ON \S+ \((.*)$', '$1'), '[A-Za-z_][A-Za-z0-9_]*') | ForEach-Object { $_.Value } | Where-Object { $_ -notin 'DESC', 'ASC', 'INCLUDE' } | Select-Object -Unique)
        $miss = (@($cols | ForEach-Object { "CASE WHEN COL_LENGTH(N'$($ix.Table)', N'$_') IS NULL THEN 1 ELSE 0 END" })) -join ' + '
        "SELECT N'$($ix.Table)' AS T, N'$($ix.Name)' AS Name, CASE WHEN OBJECT_ID(N'$($ix.Table)', N'U') IS NULL THEN 0 ELSE 1 END AS O, " +
        "CASE WHEN EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'$($ix.Name)' AND object_id = OBJECT_ID(N'$($ix.Table)')) THEN 1 ELSE 0 END AS X, $miss AS C"
    }
    'SET NOCOUNT ON; ' + ($rows -join ' UNION ALL ') + ';'
}

function Read-SIReadIndexState {
    <# @{ Known; There; NoTable; ColumnsMissing } of the list -- each 'table|name' in lower case. Known $false = not readable. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIReadIndexStateSql) @{} 'reader'))
        $key = { param($x) ('{0}|{1}' -f [string](Get-SIIndexRowValue $x 'T'), [string](Get-SIIndexRowValue $x 'Name')).ToLowerInvariant() }
        [pscustomobject]@{ Known = ($r.Count -gt 0)
                           There = @($r | Where-Object { [int](Get-SIIndexRowValue $_ 'X') -eq 1 } | ForEach-Object { & $key $_ })
                           NoTable = @($r | Where-Object { [int](Get-SIIndexRowValue $_ 'O') -ne 1 } | ForEach-Object { & $key $_ })
                           ColumnsMissing = @($r | Where-Object { [int](Get-SIIndexRowValue $_ 'O') -eq 1 -and [int](Get-SIIndexRowValue $_ 'X') -ne 1 -and [int](Get-SIIndexRowValue $_ 'C') -gt 0 } | ForEach-Object { & $key $_ }) }
    } catch { [pscustomobject]@{ Known = $false; There = @(); NoTable = @(); ColumnsMissing = @() } }
}

function Invoke-SIReadIndexStep {
    <#
        2026-12-03 THE UPDATER'S STEP (every run, beside the history and order-index steps): each read index of the list that is
        not there, whose table and columns are there and that has no row waiting / paused / building is recorded 'waiting' in
        cfg.IndexBuild with its statement and estimate -- the index build job builds it in an idle window. A SOURCE table's
        index is recorded only once its published copy has the index (or has no copy): the next schema apply's copy pass would
        otherwise build the copy's index inline and offline. NEVER builds one itself, never throws, never holds the update.
        Seams: -State (Read-SIReadIndexState), -Rows (cfg.IndexBuild), -Estimate. Returns @{ Queued; Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log = { param($m) }, $State, [object[]]$Rows, [scriptblock]$Estimate, [string]$By = 'caj-si-updater')
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $lines.Add($m); try { $null = & $Log $m } catch { } }
    $queued = New-Object System.Collections.Generic.List[string]
    try {
        if ($null -eq $State) { $State = Read-SIReadIndexState -Invoke $Invoke }
        if (-not $State.Known) { & $say 'read indexes: not readable -- nothing changed; the next update looks again'; return [pscustomobject]@{ Queued = @(); Lines = $lines.ToArray() } }
        if ($null -eq $Rows) { try { $Rows = @(Read-SIIndexBuildRows -Invoke $Invoke) } catch { $Rows = $null } }
        if ($null -eq $Rows) { & $say 'read indexes: the waiting indexes could not be read -- nothing changed; the next update looks again'; return [pscustomobject]@{ Queued = @(); Lines = $lines.ToArray() } }
        $kOf = { param($t, $n) ('{0}|{1}' -f $t, $n).ToLowerInvariant() }
        $cm = @(); if ($State.PSObject.Properties['ColumnsMissing']) { $cm = @($State.ColumnsMissing) }
        $waitCopy = 0
        foreach ($ix in $script:SIReadIndexes) {
            $k = & $kOf $ix.Table $ix.Name
            if (@($State.There) -contains $k -or @($State.NoTable) -contains $k -or $cm -contains $k) { continue }
            # the source waits for its copy: the copy is there (its table) and has not got the index yet
            if ($ix.Table -ieq $ix.Source) {
                $ck = & $kOf ($ix.Source + 'Pub') $ix.Name
                if (@($State.NoTable) -notcontains $ck -and @($State.There) -notcontains $ck) { $waitCopy++; continue }
            }
            $row = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq $ix.Table -and [string]$_.Name -ieq $ix.Name })[0]
            if ($row -and [string]$row.State -in @('waiting', 'paused', 'building')) { continue }
            if (-not $Estimate) { $Estimate = New-SIIndexBuildEstimator -Invoke $Invoke }
            $est = $null; try { $est = & $Estimate ([pscustomobject]@{ Table = $ix.Table; Name = $ix.Name }) } catch { $est = $null }
            $ok = Save-SIIndexBuildRow -Invoke $Invoke -Table $ix.Table -Index $ix.Name -State 'waiting' -Statement $ix.Statement `
                    -Pages $(if ($est -and $est.Pages) { [long]$est.Pages } else { $null }) -EstMinutes $(if ($est -and $est.Known) { [int]$est.Minutes } else { $null }) `
                    -Source $(if ($est) { [string]$est.Source } else { '' }) -Why 'a read index: built by the index build job in an idle window; until it is there the read answers the same rows, only slower' -By $By
            if ($ok) { $queued.Add(('{0} on {1}' -f $ix.Name, $ix.Table)); & $say ('read indexes: {0} on {1} recorded for the index build job' -f $ix.Name, $ix.Table) }
            else { & $say ('WARNING: read indexes: {0} on {1} could not be recorded -- the next update tries again' -f $ix.Name, $ix.Table) }
        }
        $there = @($script:SIReadIndexes | Where-Object { @($State.There) -contains (& $kOf $_.Table $_.Name) }).Count
        & $say ('read indexes: {0} of {1} there, {2} recorded now for the index build job{3}' -f $there, @($script:SIReadIndexes).Count, $queued.Count,
                 $(if ($waitCopy) { ('; {0} wait(s) for its published copy''s index first' -f $waitCopy) } else { '' }))
    } catch { & $say ('WARNING: read indexes: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
    [pscustomobject]@{ Queued = $queued.ToArray(); Lines = $lines.ToArray() }
}

# =====================================================================================================================
#  3.1.85 A PAUSED BUILD IS FINISHED FIRST (a large install, 2026-12-05..07: the update built IX_Finding_RaAsset on
#  sidata.Finding online + resumable inside each update window and left it PAUSED -- at 100 % since 12-07 15:41; the index
#  build job's one start since (12-06 00:16Z) chose a NEW index of the same table, IX_Finding_RaOrderKey, whose CREATE SQL
#  Server refused at once (10637: no other index operation on a table while a resumable one there is paused), and the line
#  that said why came out empty. Meanwhile the data sync's statistics refresh of the table failed with the same refusal.)
#  THE RULE, for the index build job AND the update's large-index step:
#    * a resumable build left PAUSED is FINISHED (ALTER INDEX ... RESUME -- at >= 99 % only the short final phase is left)
#      BEFORE any new index is started -- the highest percent first;
#    * a NEW index is never started on a table that has a paused or running build of another index;
#    * a paused build of an index SecurityInsight no longer ships (not in cfg.IndexBuild with a statement, not in the code's
#      lists, not in the schema files) is an ORPHAN: it is ABORTED -- the same statement, row reset and audit row as the
#      clear run (SI_INDEXBUILD_CLEAR) -- and said in one line;
#    * the SQL error of a failed build is logged in full, on ONE line, with its number (Format-SIIndexBuildError).
#  The finding history's members (KeepTables) keep their own steps.
# =====================================================================================================================
function Get-SIIndexSchemaStatements {
    <# PURE. Every CREATE [UNIQUE] [NONCLUSTERED] [COLUMNSTORE] INDEX <name> ON <schema>.<table> (...) in -Text (a schema
       file): @{ Table; Name; Statement } -- the statement only when it is plain (ends before a quote or ';', balanced
       brackets, no WITH, no GO), else ''. Comments are not left out: a name found anywhere counts as shipped (an index is
       never aborted on a guess). #>
    param([AllowEmptyString()][string]$Text = '')
    $rx = '(?is)CREATE\s+(?:UNIQUE\s+)?(?:NONCLUSTERED\s+)?(?:COLUMNSTORE\s+)?INDEX\s+\[?(\w+)\]?\s+ON\s+\[?(\w+)\]?\.\[?(\w+)\]?\s*\([^;'']*'
    @(foreach ($m in [regex]::Matches("$Text", $rx)) {
        $st = $m.Value.Trim()
        $open = ($st.ToCharArray() | Where-Object { $_ -eq '(' }).Count; $close = ($st.ToCharArray() | Where-Object { $_ -eq ')' }).Count
        if ($open -ne $close -or $st -match '(?im)^\s*GO\s*$' -or $st -match '(?i)\bWITH\s*\(' -or $st -notmatch '\)\s*$') { $st = '' }
        [pscustomobject]@{ Table = ('{0}.{1}' -f $m.Groups[2].Value, $m.Groups[3].Value); Name = $m.Groups[1].Value; Statement = ($st -replace '\s+', ' ') }
    })
}

function Get-SIIndexShippedList {
    <# The indexes SecurityInsight ships: the code's lists (the order index, the read indexes, the columnstore indexes, the
       history's members) and every index the schema files create (-SchemaText: the files' texts; default the solution's
       sql\*.sql). @{ Known (the files could be read); Keys (hashtable 'schema.table|name' lower case -> statement or '') }.
       Never throws -- a file not read = Known $false, and nothing is then aborted. #>
    param([string[]]$SchemaText)
    $keys = @{}
    $add = { param($t, $n, $s) $k = ('{0}|{1}' -f $t, $n).ToLowerInvariant(); if (-not $keys.ContainsKey($k) -or (-not $keys[$k] -and $s)) { $keys[$k] = [string]$s } }
    $known = $true
    try {
        if ($script:SIRaOrderIndex) { & $add $script:SIRaOrderIndex.Table $script:SIRaOrderIndex.Name $script:SIRaOrderIndex.Statement }
        foreach ($x in @($script:SIReadIndexes)) { if ($x) { & $add $x.Table $x.Name $x.Statement } }
        foreach ($x in @($script:SIHistoryIndexes)) { if ($x) { & $add $x.Table $x.Name $x.Statement } }
        foreach ($x in @($script:SIColumnstore.Indexes)) { if ($x) { & $add $x.Table $x.Name (Get-SIColumnstoreStatement -Index $x) } }
        if ($null -eq $SchemaText) {
            $dir = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'sql')
            $files = @(foreach ($f in 'si-vulnerability-target.sql', 'si-data-schema.sql', 'si-cmdbsync-schema.sql', 'si-pro-settings.sql') { [IO.Path]::Combine($dir, $f) })
            $SchemaText = @(foreach ($f in $files) { if (Test-Path -LiteralPath $f) { [IO.File]::ReadAllText($f) } else { $known = $false } })
        }
        foreach ($t in @($SchemaText)) { foreach ($s in @(Get-SIIndexSchemaStatements -Text $t)) { & $add $s.Table $s.Name $s.Statement } }
        if (-not @($SchemaText).Count) { $known = $false }
    } catch { $known = $false }
    [pscustomobject]@{ Known = $known; Keys = $keys }
}

function Get-SIIndexBuildPausedFirst {
    <#
        PURE. THE ORDER RULE (above) for one start of the index build job: -Row = the row it picked, -Ops = Read-SIResumableOps'
        Ops (-OpsKnown $false = not readable), -Rows = cfg.IndexBuild, -Shipped = Get-SIIndexShippedList's answer ($null or
        Known $false = not known: nothing is aborted). Returns @{ Action; Row; Aborts; Why }:
          build  -- nothing paused stands in the way: build -Row (its OWN paused build is resumed by the build itself)
          resume -- a paused build is finished first: Row = its row (cfg.IndexBuild's, or one made from the shipped list)
          wait   -- not now: one is RUNNING on -Row's table, or one is paused that is neither shipped nor known to be an orphan
          partitions -- 3.1.115 review A-B1: the build on -Row's table is the partition move's OWN (an op with Own, marked
                    '(inplace)'): only the partition step finishes it, so this window is not the index's (the runner sets such
                    rows aside while the move in place is underway -- Select-SIIndexRowsBesideMove; this is the job's own guard)
        (-OpsKnown $false = build as asked: SQL Server refuses a new index beside a paused one, and the job logs why)
        Aborts = the ORPHANS (@{ Table; Index; Percent; AgeMinutes; RowState; Reason }), aborted before anything else runs.
    #>
    param($Row, [object[]]$Ops = @(), [bool]$OpsKnown = $true, [object[]]$Rows = @(), $Shipped, [string[]]$KeepTables = $script:SIResumableOrphan.KeepTables)
    $out = { param($a, $r, $ab, $w) [pscustomobject]@{ Action = $a; Row = $r; Aborts = @($ab); Why = $w } }
    if (-not $Row) { return (& $out 'build' $Row @() '') }
    if (Test-SIResumableTableIn -Table ([string]$Row.Table) -Tables $KeepTables) { return (& $out 'build' $Row @() 'an index of the finding history''s members -- its own steps own its builds') }
    # not readable (the view, or a database that has none): the build goes on as asked -- SQL Server itself refuses a new index
    # beside a paused one (10637), and that refusal is logged in full (Format-SIIndexBuildError); nothing is ever aborted then
    if (-not $OpsKnown) { return (& $out 'build' $Row @() ('whether an index build is left paused could not be read -- {0} is built as asked' -f $Row.Name)) }
    $others = @($Ops | Where-Object { $_ -and $_.Table -and $_.Index -and -not (Test-SIResumableTableIn -Table ([string]$_.Table) -Tables $KeepTables) -and
                                     -not ([string]$_.Table -ieq [string]$Row.Table -and [string]$_.Index -ieq [string]$Row.Name) })
    $run = @($others | Where-Object { [string]$_.State -eq 'RUNNING' -and [string]$_.Table -ieq [string]$Row.Table })[0]
    if ($run -and $run.PSObject.Properties['Own'] -and [bool]$run.Own) {
        return (& $out 'partitions' $Row @() ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} on {1} is the collection partitions'' own rebuild ({2:0.##} %) -- the partition step finishes it first; {3} waits until the move in place is done', $run.Index, $run.Table, [double]$run.Percent, $Row.Name)))
    }
    if ($run) { return (& $out 'wait' $Row @() ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} on {1} is being built now ({2:0.##} %) -- {3} is never started beside it', $run.Index, $run.Table, [double]$run.Percent, $Row.Name))) }
    $shipKnown = [bool]($Shipped -and $Shipped.Known)
    $resume = $null; $aborts = New-Object System.Collections.Generic.List[object]; $unknown = $null
    $paused = @($others | Where-Object { [string]$_.State -eq 'PAUSED' } | Sort-Object @{ Expression = { [double]$_.Percent }; Descending = $true }, @{ Expression = { if ($null -eq $_.AgeMinutes) { 0 } else { [int]$_.AgeMinutes } }; Descending = $true })
    foreach ($p in $paused) {
        # 3.1.115 review 2: the partition move's OWN build that did not go on for a week (while it does it reads RUNNING, above):
        # aborted, whatever the shipped list says -- never resumed here (only the partition step can finish it), never waited for
        if ($p.PSObject.Properties['Own'] -and [bool]$p.Own) {
            $aborts.Add([pscustomobject]@{ Table = [string]$p.Table; Index = [string]$p.Index; Percent = [double]$p.Percent; AgeMinutes = $p.AgeMinutes; RowState = ''
                                           Reason = 'it is the collection partitions'' own rebuild and no window got it further for 7 days -- the other indexes of the table go first; the move starts it again later' })
            continue
        }
        $r = @($Rows | Where-Object { $_ -and [string]$_.Table -ieq [string]$p.Table -and [string]$_.Name -ieq [string]$p.Index })[0]
        $k = ('{0}|{1}' -f $p.Table, $p.Index).ToLowerInvariant()
        $ship = if ($Shipped -and $Shipped.Keys -and $Shipped.Keys.ContainsKey($k)) { [string]$Shipped.Keys[$k] } else { $null }
        if ($r -and (Test-SIIndexBuildPickTakes -Row $r)) { if (-not $resume) { $resume = [pscustomobject]@{ Op = $p; Row = $r } }; continue }
        if ($null -ne $ship) {
            if (-not $resume) {
                $st = if ($r -and "$($r.Statement)".Trim()) { [string]$r.Statement } else { $ship }
                $resume = [pscustomobject]@{ Op = $p; Row = [pscustomobject]@{ Table = [string]$p.Table; Name = [string]$p.Index; Statement = $st; State = 'paused'; SinceUtc = $(if ($r) { $r.SinceUtc } else { $null })
                                                                         EstMinutes = $(if ($r) { $r.EstMinutes } else { $null }); ForcedUtc = $(if ($r) { $r.ForcedUtc } else { $null }); Made = $true } }
            }
            continue
        }
        if ($shipKnown) {
            $aborts.Add([pscustomobject]@{ Table = [string]$p.Table; Index = [string]$p.Index; Percent = [double]$p.Percent; AgeMinutes = $p.AgeMinutes; RowState = $(if ($r) { [string]$r.State } else { '' })
                                           Reason = 'it is not an index SecurityInsight ships (no waiting row, not in the code''s lists or the schema files), so nothing would ever finish it' })
            continue
        }
        if (-not $unknown) { $unknown = $p }
    }
    # -Row's OWN build is paused: resuming it IS finishing a paused build -- it goes first (the orphans are still aborted)
    $own = @($Ops | Where-Object { $_ -and [string]$_.State -eq 'PAUSED' -and [string]$_.Table -ieq [string]$Row.Table -and [string]$_.Index -ieq [string]$Row.Name })[0]
    if ($own) { return (& $out 'build' $Row $aborts.ToArray() '') }
    if ($resume) {
        return (& $out 'resume' $resume.Row $aborts.ToArray() ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} on {1} is left paused ({2:0.##} %) -- it is resumed first: {3}', $resume.Op.Index, $resume.Op.Table, [double]$resume.Op.Percent,
                                                                $(if ([string]$resume.Op.Table -ieq [string]$Row.Table) { '{0} cannot be built beside it' -f $Row.Name } else { 'no new index ({0}) starts while a build is left paused' -f $Row.Name }))))
    }
    if ($unknown) { return (& $out 'wait' $Row $aborts.ToArray() ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} on {1} is left paused ({2:0.##} %) and whether SecurityInsight ships it could not be read -- nothing is aborted on a guess and {3} is not started', $unknown.Index, $unknown.Table, [double]$unknown.Percent, $Row.Name))) }
    & $out 'build' $Row $aborts.ToArray() ''
}

function Format-SIIndexBuildError {
    <# PURE. The SQL error of a failed build, in full and on ONE line: every error SQL Server sent ('error <number>: <text>'),
       found through PowerShell's and the task's wrappers; line breaks become spaces (a log line is one line -- a break
       split it and left an empty line behind). Never empty: no text = the exception's type. 10637 says what it means. #>
    param($Exception)
    $e = $Exception
    if ($e -is [System.Management.Automation.ErrorRecord]) { $e = $e.Exception }
    $deep = $e
    while ($deep -and ($deep -is [System.Management.Automation.MethodInvocationException] -or $deep -is [System.AggregateException] -or $deep -is [System.Management.Automation.RuntimeException]) -and $deep.InnerException) { $deep = $deep.InnerException }
    $parts = New-Object System.Collections.Generic.List[string]; $nums = New-Object System.Collections.Generic.List[int]
    try {
        if ($deep -and $deep.PSObject.Properties['Errors'] -and $deep.Errors) {
            foreach ($x in @($deep.Errors)) {
                if (-not $x) { continue }
                $n = $null; try { $n = [int]$x.Number } catch { }
                $t = ("$($x.Message)" -replace '\s+', ' ').Trim()
                if ($null -ne $n) { $nums.Add($n) }
                if ($t -or $null -ne $n) { $parts.Add($(if ($null -ne $n) { 'error {0}: {1}' -f $n, $t } else { $t })) }
            }
        }
    } catch { }
    if (-not $parts.Count) {
        $n = $null; try { if ($deep -and $deep.PSObject.Properties['Number'] -and [int]$deep.Number -ne 0) { $n = [int]$deep.Number } } catch { }
        if ($null -ne $n) { $nums.Add($n) }
        $t = if ($deep) { ("$($deep.Message)" -replace '\s+', ' ').Trim() } else { '' }
        if (-not $t -and $e) { $t = ("$($e.Message)" -replace '\s+', ' ').Trim() }
        if ($t -or $null -ne $n) { $parts.Add($(if ($null -ne $n) { 'error {0}: {1}' -f $n, $t } else { $t })) }
    }
    $s = ($parts -join ' | ').Trim()
    if (-not $s) { $s = 'no error text ({0})' -f $(if ($deep) { $deep.GetType().FullName } elseif ($null -ne $Exception) { $Exception.GetType().FullName } else { 'no exception' }) }
    if ($nums -contains 10637 -or $s -match '(?i)resumable index rebuild state') { $s += ' -- SQL Server refuses another index operation on a table while a resumable index build there is paused' }
    $s
}