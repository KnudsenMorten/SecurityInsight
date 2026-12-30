#Requires -Version 5.1
<#
    SecurityInsight -- 3.1.66 S0-6 / S0-7 (consensus plan 2026-12-01; owner "stability is core") THE DATA SYNC'S IDLE MODE: the
    work the daily run no longer does.

    THE RUN builds the NEWEST collection only (SI-DataBuildRule.ps1, Set-SIDataBuildScope 'newest'): its views' data,
    departments, counted twins, per-collection summaries, What changed (the newest pair), pivots, prepared context, fold, Summary
    groupings, remediations, key figures and finding history. What it leaves to this file:
      * BACKFILLS (real work, never checks): the risk score's parts of earlier collections, the report names of earlier loads,
        the distinct assets of days loaded before that table existed, the lifecycle stamp of the published collection, the
        findings per CI's added columns, the history's added page keys and the older collections' history;
      * OLDER COLLECTIONS' READ MODELS: a collection a merge, a fold rule change or a release left pending -- every build step of
        the run, for that collection (an asset merge's rebuild of an older collection included).
    THE IDLE MODE (Invoke-SIDataSyncIdle): the data sync job itself, started with SI_DATASYNC_MODE = idle by the pipeline
    runner's idle wake-up (engine\flow\Invoke-SIJobFlowRun.ps1) -- the data sync's own identity, settings, data model,
    responsibility policy and equivalence (engine\pro-data\Invoke-SIDataSync.ps1 loads them, then hands over here). It does the
    backfills, then every collection with work ONE AT A TIME, OLDEST FIRST (build scope 'one': each build step's own "pending"
    query picks only that collection), then the findings per CI's columns and the finding history (its oldest-first loop,
    -OutsideRun). RESUMABLE: every unit is a step's own pending work -- a stop between units loses nothing, the next window goes
    on where this one stopped. BOUNDED: -DeadlineUtc and -ShouldStop are asked before every unit (a run that starts, an update
    that goes first); a unit that started finishes. Each unit's time is a phase row 'backfill: <what>' of the data sync job.
    THE WORK SIGNAL (Get-SIDataIdleWorkSql, one value; the runner reads it with the engine's read rights): older collections or
    backfills pending. The runner starts the idle mode in an idle window by the index build's window rule; when no idle window
    came in 24 h (runs back to back) a BOUNDED SLICE runs in the gap after a run was published, before the next run starts late
    (S0-6b; at most once a day). While an idle pass works the runner starts no NEW run (its StartHold, from the pass's state).
    MARKS the pages read (sidata.ViewState; S0-7b / S0-7c): 'merge-pending:<collection>' -- an older collection a merge changed
    that is not rebuilt yet ("Updating" on its pages and exports); 'changes-span:<collection>' -- the
    newest pair was compared with a collection before it that waits for its rebuild ('pending:<before>'), and once that one is
    rebuilt and the pair compared again ('rebuilt:<before>:<time>'). A read model not built yet for a collection is "being
    prepared" on its page, as before (S0-6c) -- never empty, never wrong numbers.
    Never throws. No PowerShell module. PS 5.1 + 7.
#>

$script:SIDataIdle = [ordered]@{
    Mode          = 'idle'                 # SI_DATASYNC_MODE of the data sync job's idle start
    SliceMinutes  = 30                     # S0-6b: a bounded slice in the gap after a run when no idle window came in 24 h
    CheckSeconds  = 20                     # the stop question reads the database at most this often
    HoldMarginMinutes = 10                 # a pass that never said its end holds new runs at most this long past its window
    StateName     = 'DataSyncIdle'         # cfg.InstallState: {"wait","last","until","end","outcome","slice"} (UTC ISO times)
    # release review B: a pass is asked to stop at its next unit (cfg.InstallState 'DataSyncIdleStop', Value = why, UpdatedAt =
    # when) by the runner when a NEW run would start, and by the updater's run gate (container\updater\_shared\SI-UpdaterRunGate.ps1)
    StopName      = 'DataSyncIdleStop'
    StopGraceMinutes = 30                  # a pass asked to stop that still runs this long after: its execution is stopped (resumable)
    # review A delta: a pass whose record says it runs but whose execution is not running (stopped, killed) is recorded as ended
    # ('gone') -- never within this long of its start (a pass just started may not be listed as running yet)
    GoneGraceMinutes = 5
    # review B NEW-2: in a SLICE a unit whose last measured time does not fit what the slice has left is not started (it waits
    # for an idle window) -- except these, which take the pass's time left themselves and go on where they stopped
    ResumableUnits = @('risk score parts', 'view context', 'finding history')
    # review B LOW-7: a unit left by this many slices in a row (no idle window ran it) runs in the next slice anyway -- the
    # slice then takes that unit's measured time (said in one line); never left for good on an install without idle windows
    StarveSlices  = 3
    MergePrefix   = 'merge-pending:'
    SpanPrefix    = 'changes-span:'
    HistoryFlag   = 'idle:history'
    # 3.1.68 part 2 (RUN-WEIGHT-1): a run in the newest-only mode asks for the earlier collections' clean-up and backfills it no
    # longer does (the retention past its days, the task rows and finding hashes of earlier collections, the removed collections'
    # linked findings, the Summary rows' and departments' backfills); the idle pass clears it once every such unit ran
    CleanupFlag   = 'idle:cleanup'
}
function Get-SIDataIdleContract { $script:SIDataIdle }

function Test-SIDataNewestOnlyOff {
    <# PURE. THE FALLBACK (consensus plan ALL-b, for one release): the data sync job's own value $global:SI_Data_NewestOnly = off
       (false / 0 / no) -- the run builds every collection and does every backfill itself, exactly as before 3.1.66, and the idle
       mode has nothing to do. Not set = on. A job value only (support sets it on the job), no solution setting.
       (3.1.68 part 2, review B5: even with the fallback no run walks the finding states -- states no collection holds are then
       removed only by the outside-run path (Invoke-SIDataHistory -OutsideRun: the index build job's window, the update's
       history step), since the idle mode does nothing then.) #>
    param($Value = (Get-Variable -Name 'SI_Data_NewestOnly' -Scope Global -ValueOnly -ErrorAction SilentlyContinue))
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return (-not $Value) }
    (("$Value".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant()) -in @('0', 'false', 'off', 'no', '$false')
}

function Get-SIDataIdleRowValue {
    <# PURE. One column of a reader row (dictionary or object); DBNull = $null. #>
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { $v = $Row[$Name] } }
    elseif ($Row.PSObject.Properties[$Name]) { $v = $Row.$Name }
    if ($v -is [System.DBNull]) { return $null }
    $v
}

function Format-SIDataIdleTime {
    <# PURE. A UTC time as the state's ISO text. #>
    param([datetime]$Time)
    $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertFrom-SIDataIdleTime {
    <# PURE. The state's ISO text as a UTC time; $null when empty or not a time. #>
    param($Text)
    if ($null -eq $Text -or -not "$Text".Trim()) { return $null }
    $t = [datetime]::MinValue
    if ([datetime]::TryParse("$Text", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$t)) { return $t }
    $null
}

# =====================================================================================================================
#  THE WORK SIGNAL -- what the idle mode would do (the runner's identity reads it: data only, one value)
# =====================================================================================================================
function Get-SIDataIdlePendingPredicateSql {
    <#
        PURE. T-SQL that sets @p (nvarchar(max)) to "collection c still has build work the idle mode does" -- only the parts this
        database carries, each one a part the idle mode's own steps resolve: the derive (DerivedAt empty: a merge, a repair or
        a fold cleared it), a merge's rebuild (sidata.MergeScope rows), the risk score's parts (RiskPartsAt), the prepared context
        (ContextAt empty or older than the derive), the counted twins (ExemptedDerivedAt), the per-collection read models the
        derive feeds (their state row missing or older than the derive), What changed (its state older than either side's derive).
    #>
    $states = @('CveSummaryState', 'AssetRiskSummaryState', 'DomainCategoryState', 'ReportPreviewState', 'Tier0AssetState', 'FindingPivotState')
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("DECLARE @p nvarchar(max) = N'c.DerivedAt IS NULL';")
    $lines.Add("IF OBJECT_ID(N'sidata.MergeScope') IS NOT NULL SET @p += N' OR EXISTS (SELECT 1 FROM sidata.MergeScope AS ms WHERE ms.CollectionId = c.CollectionId)';")
    $lines.Add("IF COL_LENGTH('sidata.Finding', 'RiskAssetDerived') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskWeightBy') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RiskPartsAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RiskPartsUpto') IS NOT NULL SET @p += N' OR c.RiskPartsAt IS NULL';")
    $lines.Add("IF COL_LENGTH('sidata.Collection', 'ContextAt') IS NOT NULL SET @p += N' OR c.ContextAt IS NULL OR c.ContextAt < c.DerivedAt';")
    $lines.Add("IF COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'ExemptedDerivedAt') IS NOT NULL AND OBJECT_ID(N'sidata.FindingDailyCounted') IS NOT NULL AND OBJECT_ID(N'sidata.FindingFacetCounted') IS NOT NULL AND OBJECT_ID(N'sidata.DepartmentFacetCounted') IS NOT NULL AND OBJECT_ID(N'sidata.ServiceRiskCounted') IS NOT NULL AND OBJECT_ID(N'sidata.ServiceAssetCounted') IS NOT NULL SET @p += N' OR c.ExemptedDerivedAt IS NULL OR c.ExemptedDerivedAt < c.DerivedAt';")
    foreach ($t in $states) {
        $lines.Add("IF OBJECT_ID(N'sidata.$t') IS NOT NULL SET @p += N' OR NOT EXISTS (SELECT 1 FROM sidata.$t AS s WHERE s.CollectionId = c.CollectionId AND s.BuiltAt >= c.DerivedAt)';")
    }
    $lines.Add("IF OBJECT_ID(N'sidata.ChangeState') IS NOT NULL SET @p += N' OR EXISTS (SELECT 1 FROM sidata.ChangeState AS s JOIN sidata.Collection AS sp ON sp.CollectionId = s.PrevCollectionId WHERE s.CollectionId = c.CollectionId AND (s.BuiltAt < c.DerivedAt OR sp.DerivedAt IS NULL OR s.BuiltAt < sp.DerivedAt))';")
    $lines -join "`r`n"
}

function Get-SIDataIdleWorkSql {
    <#
        PURE. DOES IDLE WORK WAIT? ONE value, 1 or 0 (data only). 1 when any of: a SHOWN, trusted, kept Detailed collection has
        build work (Get-SIDataIdlePendingPredicateSql) -- the newest one too (a step the run could not finish); merge scope rows
        of any collection; a page mark that waits ('merge-pending:', 'changes-span:' pending); the history's older collections
        left by a run ('idle:history'); a findings-per-CI column whose backfill is not done ('cicol:<column>'). A database without
        the tables = 0.
    #>
    $pred = Get-SIDataIdlePendingPredicateSql
    @"
SET NOCOUNT ON;
-- #1564 (3.1.82) a connector's run asked for the rest of its change log retention (cfg.InstallState, the settings database)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'ConnectorChangeRetention' AND Value = N'pending') BEGIN SELECT 1; RETURN; END
IF OBJECT_ID(N'sidata.Collection') IS NULL OR COL_LENGTH('sidata.Collection', 'DerivedAt') IS NULL OR COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NULL BEGIN SELECT 0; RETURN; END
IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name LIKE N'merge-pending:%' OR (Name LIKE N'changes-span:%' AND Value LIKE N'pending:%') OR Name = N'idle:history' OR Name = N'idle:cleanup' OR Name LIKE N'daily-pending:%' OR Name = N'history:orphans')
BEGIN SELECT 1; RETURN; END
IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL AND OBJECT_ID(N'sidata.CiFinding') IS NOT NULL
   AND EXISTS (SELECT 1 FROM (VALUES (N'Component'), (N'SubCi'), (N'PatchCycle')) AS k (C)
               WHERE COL_LENGTH('sidata.CiFinding', k.C) IS NOT NULL
                 AND ISNULL((SELECT TOP (1) v.Value FROM sidata.ViewState AS v WHERE v.Name = N'cicol:' + k.C), N'') <> N'done')
BEGIN SELECT 1; RETURN; END
$pred
DECLARE @live nvarchar(400) = CASE WHEN COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN N' AND c.RetiredAt IS NULL' ELSE N'' END
    + CASE WHEN OBJECT_ID(N'sidata.CollectionTrust') IS NOT NULL THEN N' AND NOT EXISTS (SELECT 1 FROM sidata.CollectionTrust AS bt WHERE bt.CollectionTime = c.CollectionTime AND bt.Grain = c.Kind AND bt.Trusted = 0)' ELSE N'' END;
DECLARE @sql nvarchar(max) = N'SELECT @w = CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.Kind = N''Detailed'' AND c.Status = N''Complete'' AND c.ViewsReadyAt IS NOT NULL' + @live + N' AND (' + @p + N')) THEN 1 ELSE 0 END';
DECLARE @w int = 0;
EXEC sp_executesql @sql, N'@w int OUTPUT', @w = @w OUTPUT;
SELECT @w;
"@
}

function Get-SIDataIdleWorkRow {
    <# PURE. The idle work as ONE waiting, resumable row for the index build's window rule (Get-SIIndexBuildWindowDecision): its
       SinceUtc = since when it waits WITHOUT an idle pass (the later of the first time the runner saw it waiting and the last idle
       pass) -- the gap rule's "no idle window came in 24 h"; LastStartUtc = the last idle pass (at most one late run a day). #>
    param([Parameter(Mandatory)][datetime]$NowUtc, $State)
    $now = $NowUtc.ToUniversalTime()
    $wait = $null; $last = $null
    if ($State) { $wait = ConvertFrom-SIDataIdleTime $State.wait; $last = ConvertFrom-SIDataIdleTime $State.last }
    # the later of the two that are set; neither = it starts waiting now
    $since = $now
    if ($null -ne $wait -and $null -ne $last) { $since = $(if ($wait -gt $last) { $wait } else { $last }) }
    elseif ($null -ne $wait) { $since = $wait } elseif ($null -ne $last) { $since = $last }
    [pscustomobject]@{ Table = 'sidata.Collection'; Name = 'data-sync-idle'; State = 'waiting'; Statement = 'the data sync''s idle work (older collections and backfills)'
                       SinceUtc = $since; EstMinutes = 0; ForcedUtc = $null; Why = ''; LastStartUtc = $last }
}

function Get-SIDataIdleDecision {
    <#
        PURE. Does this wake-up start the data sync's idle mode? The index build's window rule over the idle work's row
        (Get-SIIndexBuildWindowDecision -- the same rules: never while a run, an update, the index build job, a data sync or a
        data out runs; an idle window of at least ResumeMinutes, ending LeadMinutes before the next run), with S0-6b: a
        SCHEDULED run's start (-StartDue) takes the gap only once the work has waited 24 h without an idle pass, at most once a
        day -- and then a BOUNDED slice (SliceMinutes) and the run starts late (HoldsRun). -State: Read-SIDataIdleState's.
        Returns the window rule's answer (Minutes clamped for a slice).
    #>
    param([Parameter(Mandatory)][datetime]$NowUtc, $State, $NextRunUtc, $Busy, [AllowEmptyString()][string]$UpdaterRunning = '',
          [AllowEmptyString()][string]$UpdateWaits = '', [AllowEmptyString()][string]$IndexJobRunning = '', [bool]$RunDue = $false,
          [bool]$StartDue = $false, $LastGapHoldUtc = $null,
          # the install's lock held by another (Get-SIDataIdleLockSql: a runner that publishes a run, the updater, the index build
          # job) -- never then: a run's publish happens under the lock, so the slice never starts before it
          [AllowEmptyString()][string]$LockHeld = '',
          # 3.1.70 (live 2026-12-02: a full run waited in the queue while every wake-up started a NEW idle pass): a run request
          # that waits in the pipeline's queue (Get-SIDataIdleRunWaits: what waits, '' = nothing) -- the run starts first, no
          # idle pass starts at this wake-up. The scheduled run's own request is left to -StartDue (the gap rule) by the caller.
          [AllowEmptyString()][string]$RunWaits = '')
    $row = Get-SIDataIdleWorkRow -NowUtc $NowUtc -State $State
    if ("$RunWaits".Trim()) { return [pscustomobject]@{ Start = $false; Force = $false; Index = $row; Why = ('a run waits in the queue ({0}) -- it starts first; the earlier collections and backfills wait for an idle window' -f $RunWaits); Minutes = 0; Resumable = $true; HoldsRun = $false; RunWaits = $true } }
    if ("$LockHeld".Trim()) { return [pscustomobject]@{ Start = $false; Force = $false; Index = $row; Why = ('the install''s lock is held ({0})' -f $LockHeld); Minutes = 0; Resumable = $true; HoldsRun = $false } }
    $recent = $false
    if ($row.LastStartUtc) { $recent = (($NowUtc.ToUniversalTime() - ([datetime]$row.LastStartUtc)).TotalMinutes -lt 60) }
    $d = Get-SIIndexBuildWindowDecision -Rows @($row) -NowUtc $NowUtc -NextRunUtc $NextRunUtc -Busy $Busy -UpdaterRunning $UpdaterRunning -UpdateWaits $UpdateWaits `
            -IndexJobRunning $IndexJobRunning -RunDue $RunDue -StartDue $StartDue -IndexJobStartedRecently $recent -LastGapHoldUtc $LastGapHoldUtc
    if ($d.Start -and $d.HoldsRun) { $d.Minutes = [int]$script:SIDataIdle.SliceMinutes }
    $d
}

function Get-SIDataIdleRunWaits {
    <#
        PURE. 3.1.70: which run request waits in the pipeline's queue (-Queue: the control's List(), rows with State / Scope /
        Target / Trigger) -- '' = none. A request of the schedule itself (trigger schedule / catch-up) counts only when no
        scheduled start is due now (-StartDue $false): a due scheduled run keeps the once-a-day gap rule (-StartDue).
    #>
    param([object[]]$Queue = @(), [bool]$StartDue = $false)
    $w = @($Queue | Where-Object { $_ -and [string]$_.State -eq 'Queued' -and -not ($StartDue -and [string]$_.Trigger -in @('schedule', 'catch-up')) })
    if (-not $w.Count) { return '' }
    $r = $w[0]
    $what = switch ([string]$r.Scope) { 'step' { 'the step {0}' -f $r.Target } 'stage' { 'the stage {0}' -f $r.Target } 'from-step' { 'a run from the step {0}' -f $r.Target } default { 'a full run' } }
    '{0}{1}{2}' -f $what, $(if ([string]$r.RequestedBy) { ', asked by ' + [string]$r.RequestedBy } else { '' }), $(if ($w.Count -gt 1) { ('; {0} request(s) wait' -f $w.Count) } else { '' })
}

function Get-SIDataIdleLockSql {
    <# PURE. Who holds the install's lock now (a fresh beat): one text, '' = nobody (the settings database). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.PipelineLock') IS NULL SELECT CAST(N'' AS nvarchar(400)); ELSE SELECT ISNULL((SELECT TOP (1) CONCAT(Holder, CASE WHEN What IS NULL THEN N'' ELSE CONCAT(N': ', What) END) FROM cfg.PipelineLock WHERE LockId = N'install' AND Holder IS NOT NULL AND HeartbeatUtc >= DATEADD(minute, -15, SYSUTCDATETIME())), N'');"
}

function Get-SIDataIdleStartEnv {
    <# PURE. The environment of the data sync job's idle start (New-SIJobStartTemplate -Env). #>
    param([int]$Minutes, [switch]$Slice)
    [ordered]@{ SI_DATASYNC_MODE = [string]$script:SIDataIdle.Mode; SI_DATASYNC_IDLE_MINUTES = [string][Math]::Max(1, $Minutes); SI_DATASYNC_IDLE_SLICE = $(if ($Slice) { '1' } else { '0' }) }
}

function Read-SIDataIdleRequest {
    <# PURE. This data sync's idle request from its environment (-Env, else the process's): @{ Idle; Minutes; Slice }. #>
    param([hashtable]$Env)
    $e = { param($n) if ($Env) { if ($Env.ContainsKey($n)) { return [string]$Env[$n] } else { return '' } }; [string][Environment]::GetEnvironmentVariable($n) }
    $mode = (& $e 'SI_DATASYNC_MODE').Trim().ToLowerInvariant()
    $min = 0; [void][int]::TryParse((& $e 'SI_DATASYNC_IDLE_MINUTES').Trim(), [ref]$min)
    if ($min -le 0) { $min = 60 }
    [pscustomobject]@{ Idle = ($mode -eq [string]$script:SIDataIdle.Mode); Minutes = $min; Slice = ((& $e 'SI_DATASYNC_IDLE_SLICE').Trim() -eq '1') }
}

# =====================================================================================================================
#  THE PASS'S STATE (cfg.InstallState 'DataSyncIdle'): when work started to wait, when a pass last started, until when it may
#  run, when it ended and how -- the runner's gap rule and its hold of NEW runs read it
# =====================================================================================================================
function Read-SIDataIdleState {
    <# The state, as an object with wait / last / until / end / outcome / slice ($null fields when not set); $null when there is
       no state (or no table). Throws on a read error -- the caller decides. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $v = & $Invoke ("SET NOCOUNT ON; SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN NULL ELSE (SELECT TOP (1) Value FROM cfg.InstallState WHERE Name = N'{0}') END;" -f $script:SIDataIdle.StateName) @{} 'scalar'
    if ($null -eq $v -or $v -is [System.DBNull] -or -not "$v".Trim()) { return $null }
    try { $o = ConvertFrom-Json -InputObject ([string]$v) } catch { return $null }
    # review B NEW-2: times (each unit's last measured seconds) and unit (the unit a slice is in -- left set by a pass that was
    # stopped inside it) are kept too: a merge (Save-SIDataIdleState) writes back what it read
    # review B LOW-7: rates (each unit's seconds per finding of the collection it built), skips (slices in a row that left it),
    # unitAt (when the slice started its unit) -- kept the same way
    # review B FINAL-1: unitForced (the unit in hand was run past the slice's end), progress (the time a forced run that was
    # stopped used, per unit)
    $out = [ordered]@{ wait = $null; last = $null; until = $null; end = $null; outcome = $null; slice = $null; times = $null; unit = $null; unitAt = $null; unitRows = $null; unitForced = $null; rates = $null; skips = $null; progress = $null }
    foreach ($k in @($out.Keys)) { if ($o.PSObject.Properties[$k]) { $out[$k] = $o.$k } }
    [pscustomobject]$out
}

function Get-SIDataIdleUnitNames {
    <# PURE. Every unit an idle pass runs, by its base name (the phase rows 'backfill: <name>[ (collection N)]'). #>
    @('lifecycle restamp', 'report names', 'report names: days', 'merge rebuilds', 'asset days',
      'views (derive)', 'risk score parts', 'departments', 'exempted (counted twins)', 'views ready', 'cve summary', 'asset risk summary',
      'domain category', 'report preview', 'changes', 'tier 0', 'pivots', 'view context', 'linked findings',
      'summary groups', 'remediations', 'key figures', 'summary groups (lifecycle)', 'findings per CI columns',
      # 3.1.68 part 2 (RUN-WEIGHT-1): the earlier collections' backfills and clean-up the run no longer does
      'retention', 'summary retention', 'merge days', 'asset metadata retention',
      'summary risk parts', 'department backfills', 'old hashes', 'summary groups hashes', 'task retention', 'linked findings sweep',
      # #1564 (3.1.82) the connector change log rows past their retention a connector's run left
      'connector change log retention',
      'history states', 'finding history', 'marks')
}

function Get-SIDataIdleUnitBase {
    <# PURE. A unit's name without its collection ('summary groups (collection 12)' -> 'summary groups'): what its time is kept by. #>
    param([string]$What)
    ($What -replace '\s+\(collection \d+\)$', '').Trim()
}

function ConvertTo-SIDataIdleNumberMap {
    <# PURE. A map of the state (a JSON object) as a hashtable name -> double (what is not a number is left out). #>
    param($Map)
    $t = @{}
    if (-not $Map) { return $t }
    $pairs = if ($Map -is [System.Collections.IDictionary]) { @($Map.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Key; Value = $_.Value } }) } else { @($Map.PSObject.Properties) }
    foreach ($p in $pairs) { $v = 0.0; if ([double]::TryParse([string]$p.Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$v)) { $t[[string]$p.Name] = $v } }
    $t
}

function Get-SIDataIdleUnitStats {
    <#
        PURE. Review B NEW-2 / LOW-7: what the fit rule reads, from the pass's state (-State: Read-SIDataIdleState): Times (each
        unit's last measured seconds), Rates (its seconds per finding of the collection it built), Skips (the slices in a row that
        left it). A unit a slice was stopped inside ('unit' still set) needs at least twice what it ran before it was stopped
        (from 'unitAt' to the pass's end, else its 'until'), and at least a slice -- SIZED BY ITS COLLECTION (review A round 2):
        when the findings of the collection it was building are known ('unitRows'), that need becomes its seconds per finding
        (Rates, never lowered), so only a collection as large keeps it out of a slice and a smaller one still fits; else its
        time (Times). The mark is cleared like any other: a unit that runs to its end is measured again (its real time and
        rate), and one that slices left StarveSlices times runs anyway -- never left for good.
        Review B FINAL-1: a FORCED run that was stopped (it ran past the slice's end and still did not finish) never doubles
        the estimate: the time it used is recorded as its progress (Progress), its rate and time stay as measured, and its count
        of slices that left it is 0 -- the next forced run, after StarveSlices more slices, gets the same extension (one unit's
        own measured time every StarveSlices slices, never growing).
    #>
    param($State, [datetime]$NowUtc = [datetime]::UtcNow)
    $s = [pscustomobject]@{ Times = @{}; Rates = @{}; Skips = @{}; Progress = @{} }
    if (-not $State) { return $s }
    $s.Times = ConvertTo-SIDataIdleNumberMap $State.times
    $s.Rates = ConvertTo-SIDataIdleNumberMap $State.rates
    $s.Skips = ConvertTo-SIDataIdleNumberMap $State.skips
    $s.Progress = ConvertTo-SIDataIdleNumberMap $State.progress
    if ([string]$State.unit) {
        $u = [string]$State.unit
        $at = ConvertFrom-SIDataIdleTime $State.unitAt
        $stopped = ConvertFrom-SIDataIdleTime $State.end; if ($null -eq $stopped) { $stopped = ConvertFrom-SIDataIdleTime $State.until }; if ($null -eq $stopped) { $stopped = $NowUtc.ToUniversalTime() }
        $ran = 0.0; if ($null -ne $at -and $stopped -gt $at) { $ran = ($stopped - $at).TotalSeconds }
        if (([string]$State.unitForced).Trim() -in @('1', 'True', 'true')) {
            $s.Progress[$u] = [Math]::Round($ran, 1); $s.Skips[$u] = 0.0
            return $s
        }
        $need = [Math]::Max([double]([int]$script:SIDataIdle.SliceMinutes * 60), 2 * $ran)
        $rows = 0.0; [void][double]::TryParse([string]$State.unitRows, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$rows)
        if ($rows -gt 0) {
            $rate = $need / $rows
            if (-not $s.Rates.ContainsKey($u) -or [double]$s.Rates[$u] -lt $rate) { $s.Rates[$u] = $rate }
        } else {
            # the collection's size not known: its time, and no rate from a build that finished
            if (-not $s.Times.ContainsKey($u) -or [double]$s.Times[$u] -lt $need) { $s.Times[$u] = $need }
            if ($s.Rates.ContainsKey($u)) { $s.Rates.Remove($u) }
        }
    }
    $s
}

function Get-SIDataIdleUnitTimes {
    <# PURE. Review B NEW-2: the units' last measured seconds (Get-SIDataIdleUnitStats' Times). #>
    param($State)
    (Get-SIDataIdleUnitStats -State $State).Times
}

function Get-SIDataIdleUnitFit {
    <#
        PURE. Review B NEW-2 / LOW-7: may a SLICE start this unit (-What) now? Its estimate is its last measured seconds per finding
        (-Stats Rates) times the findings of the collection it would build (-Findings), else its last measured seconds (Times).
        Answers @{ Run; Forced; EstSeconds }:
          * not a slice, no deadline, a unit that takes the time left itself (ResumableUnits), never measured, or its estimate
            fits what the slice has left (-DeadlineUtc) = Run;
          * it does not fit, and slices left it StarveSlices times in a row (no idle window ran it) = Run, Forced: the slice
            then takes its measured time (the caller moves the slice's end and says so in one line);
          * else not (it waits for an idle window).
    #>
    param([string]$What, $Stats, [long]$Findings = 0, $DeadlineUtc, [switch]$Slice, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [pscustomobject]@{ Run = $true; Forced = $false; EstSeconds = $null }
    if (-not $Slice -or $null -eq $DeadlineUtc -or -not $Stats) { return $out }
    $base = Get-SIDataIdleUnitBase $What
    if (@($script:SIDataIdle.ResumableUnits) -contains $base) { return $out }
    $est = $null
    if ($Findings -gt 0 -and $Stats.Rates -and $Stats.Rates.ContainsKey($base)) { $est = [double]$Stats.Rates[$base] * $Findings }
    elseif ($Stats.Times -and $Stats.Times.ContainsKey($base)) { $est = [double]$Stats.Times[$base] }
    if ($null -eq $est) { return $out }
    $out.EstSeconds = [Math]::Round($est, 1)
    if ((([datetime]$DeadlineUtc).ToUniversalTime() - $NowUtc.ToUniversalTime()).TotalSeconds -ge $est) { return $out }
    $skips = 0; if ($Stats.Skips -and $Stats.Skips.ContainsKey($base)) { $skips = [int]$Stats.Skips[$base] }
    if ($skips -ge [int]$script:SIDataIdle.StarveSlices) { $out.Forced = $true; return $out }
    $out.Run = $false
    $out
}

function Update-SIDataIdleUnitStats {
    <# PURE. Review B LOW-7: the stats after a pass (-Result: Invoke-SIDataSyncIdle's): each unit it ran -- its time and rate
       measured now, its count of slices that left it back to 0 (FINAL-1: also each unit it FORCED), its progress of an earlier
       stopped forced run cleared; each unit a slice left -- one more. Returns new Times / Rates / Skips / Progress. #>
    param($Stats, $Result)
    $n = [pscustomobject]@{ Times = @{}; Rates = @{}; Skips = @{}; Progress = @{} }
    if ($Stats) { foreach ($k in 'Times', 'Rates', 'Skips', 'Progress') { if ($Stats.PSObject.Properties[$k] -and $Stats.$k) { foreach ($e in $Stats.$k.GetEnumerator()) { $n.$k[[string]$e.Key] = [double]$e.Value } } } }
    if ($Result) {
        if ($Result.PSObject.Properties['Forced'] -and $Result.Forced) { foreach ($b in @($Result.Forced)) { $n.Skips[[string]$b] = 0.0 } }
        if ($Result.Times) { foreach ($e in $Result.Times.GetEnumerator()) { $n.Times[[string]$e.Key] = [double]$e.Value; $n.Skips[[string]$e.Key] = 0.0; if ($n.Progress.ContainsKey([string]$e.Key)) { $n.Progress.Remove([string]$e.Key) } } }
        if ($Result.PSObject.Properties['Rates'] -and $Result.Rates) { foreach ($e in $Result.Rates.GetEnumerator()) { $n.Rates[[string]$e.Key] = [double]$e.Value } }
        if ($Result.Skipped) { foreach ($b in @($Result.Skipped)) { $c = 0.0; if ($n.Skips.ContainsKey([string]$b)) { $c = [double]$n.Skips[[string]$b] }; $n.Skips[[string]$b] = $c + 1 } }
    }
    $n
}

function Test-SIDataIdleUnitFits {
    <# PURE. Review B NEW-2: may a SLICE start this unit (-What) now? Not when its last measured time (-UnitSeconds, by its base
       name) is longer than the slice has left (-DeadlineUtc): the slice's end would stop it and the next day would start it over
       -- it waits for an idle window. Never measured, a unit that takes the time left itself (ResumableUnits), or not a slice =
       yes. #>
    param([string]$What, [hashtable]$UnitSeconds, $DeadlineUtc, [switch]$Slice, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $UnitSeconds) { return $true }
    (Get-SIDataIdleUnitFit -What $What -Stats ([pscustomobject]@{ Times = $UnitSeconds; Rates = @{}; Skips = @{} }) -DeadlineUtc $DeadlineUtc -Slice:$Slice -NowUtc $NowUtc).Run
}

function Save-SIDataIdleState {
    <# Merges -Set (name -> value; $null removes) into the state, in one statement. Never throws ($false when not written). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][System.Collections.IDictionary]$Set, [string]$By = 'data sync')
    try {
        $cur = $null; try { $cur = Read-SIDataIdleState -Invoke $Invoke } catch { $cur = $null }
        $m = [ordered]@{}
        if ($cur) { foreach ($p in $cur.PSObject.Properties) { if ($null -ne $p.Value) { $m[$p.Name] = $p.Value } } }
        foreach ($k in @($Set.Keys)) { if ($null -eq $Set[$k]) { if ($m.Contains($k)) { $m.Remove($k) } } else { $m[$k] = $Set[$k] } }
        $json = ConvertTo-Json -InputObject $m -Compress
        $null = & $Invoke ("SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'{0}'; IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'{0}', @Value, LEFT(@By, 256));" -f $script:SIDataIdle.StateName) @{ Value = $json; By = $By } 'nonquery'
        $true
    } catch { $false }
}

function Save-SIDataIdleWaitSince {
    <# The runner, every wake-up it reads the work signal: work waits -> 'wait' set to now when it is not set; nothing waits ->
       'wait' cleared. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [bool]$Work, $State, [datetime]$NowUtc = [datetime]::UtcNow)
    $has = $State -and $State.wait
    if ($Work -and -not $has) { return (Save-SIDataIdleState -Invoke $Invoke -Set ([ordered]@{ wait = (Format-SIDataIdleTime $NowUtc) }) -By 'caj-si-flow') }
    if (-not $Work -and $has) { return (Save-SIDataIdleState -Invoke $Invoke -Set ([ordered]@{ wait = $null }) -By 'caj-si-flow') }
    $true
}

function Test-SIDataIdleRanSinceRun {
    <# A FULL idle pass (it ended 'done' or 'progress' -- never stopped) ended after the newest pipeline run ended: what still
       waits is work it cannot do now, and the runner does not start it again until a run has ended since. Unreadable = $false. #>
    param($State, [Parameter(Mandatory)][scriptblock]$Invoke)
    if (-not $State -or [string]$State.outcome -notin @('done', 'progress')) { return $false }
    $end = ConvertFrom-SIDataIdleTime $State.end; if ($null -eq $end) { return $false }
    try {
        $r = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.FlowRun') IS NULL SELECT CAST(NULL AS datetime2(0)); ELSE SELECT MAX(EndedUtc) FROM cfg.FlowRun;" @{} 'scalar'
        if ($null -eq $r -or $r -is [System.DBNull]) { return $true }
        return ($end -gt ([datetime]$r))
    } catch { return $false }
}

function Get-SIDataIdleHoldText {
    <#
        PURE. Does an idle pass hold NEW runs now? Yes while a pass started ('last') and has not said its end ('end' before it or
        none) -- release review B: as long as its execution is ALIVE (-Alive $true, the runner's read of the data sync job's
        executions: an idle pass runs), whatever the time, so a run never starts beside it (and its data sync step never meets
        it); -Alive $false (read: no idle pass runs) = no hold; not read ($null) = while its window ('until') plus
        HoldMarginMinutes has not passed. The plain words the run's hold says; '' = no hold.
    #>
    param($State, [datetime]$NowUtc = [datetime]::UtcNow, $Alive = $null)
    if (-not $State) { return '' }
    $last = ConvertFrom-SIDataIdleTime $State.last; if ($null -eq $last) { return '' }
    $end = ConvertFrom-SIDataIdleTime $State.end
    if ($null -ne $end -and $end -ge $last) { return '' }
    if ($null -ne $Alive -and -not [bool]$Alive) { return '' }
    $until = ConvertFrom-SIDataIdleTime $State.until; if ($null -eq $until) { $until = $last.AddMinutes([int]$script:SIDataIdle.SliceMinutes) }
    $now = $NowUtc.ToUniversalTime()
    if ($null -eq $Alive -and $now -gt $until.AddMinutes([int]$script:SIDataIdle.HoldMarginMinutes)) { return '' }
    'the data sync works on earlier collections and backfills in idle time (since {0:yyyy-MM-dd HH:mm}Z, at the latest until {1:HH:mm}Z) -- a new run starts when it has ended' -f $last, $until
}

function Get-SIDataIdleStopRequestSql {
    <# PURE. Release review B: asks the idle pass that started at @Since (ISO) to stop at its next unit (cfg.InstallState
       'DataSyncIdleStop' = @Why) -- once per pass: a request already made since it started keeps its time (the runner's grace
       counts from it). Answers when it was asked (datetime2), NULL without the table. #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT CAST(NULL AS datetime2(0)); RETURN; END
-- (not @since: a parameter @Since is the same name to SQL)
DECLARE @passAt datetime2(0) = TRY_CONVERT(datetime2(0), REPLACE(NULLIF(@Since, N''), N'Z', N''), 126);
DECLARE @at datetime2(0) = (SELECT TOP (1) UpdatedAt FROM cfg.InstallState WHERE Name = N'$($script:SIDataIdle.StopName)');
IF @at IS NULL OR @passAt IS NULL OR @at < @passAt
BEGIN
    UPDATE cfg.InstallState SET Value = @Why, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$($script:SIDataIdle.StopName)';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$($script:SIDataIdle.StopName)', @Why, LEFT(@By, 256));
    SET @at = (SELECT TOP (1) UpdatedAt FROM cfg.InstallState WHERE Name = N'$($script:SIDataIdle.StopName)');
END
SELECT @at;
"@
}

function Request-SIDataIdleStop {
    <# Release review B: the pass of -State is asked to stop at its next unit (Get-SIDataIdleStopRequestSql). Returns when it was
       asked (UTC), $null when not written. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $State, [string]$Why = 'a run is due', [string]$By = 'caj-si-flow')
    try {
        $since = if ($State -and $State.last) { [string]$State.last } else { '' }
        $v = & $Invoke (Get-SIDataIdleStopRequestSql) @{ Since = $since; Why = $Why; By = $By } 'scalar'
        if ($null -eq $v -or $v -is [System.DBNull]) { return $null }
        [datetime]::SpecifyKind([datetime]$v, [DateTimeKind]::Utc)
    } catch { $null }
}

function Get-SIDataIdleRunHold {
    <#
        PURE. Release review B: what the runner does about an idle pass at a wake-up where a NEW run may start. -State
        (Read-SIDataIdleState), -Alive ($true: an idle pass's execution runs; $false: none runs; $null: not read), -RunWould (a
        scheduled run is due now, a run was asked for or waits in the queue). Returns @{ Text (the hold of NEW runs, '' = none);
        AskStop (the pass is asked to stop at its next unit, Request-SIDataIdleStop); StopAtOnce (review B NEW-2: a SLICE past its
        own end that still runs -- its execution is stopped now, no grace: the run it delays starts when the slice's time is
        used, as the runner said) }. Nothing would start = nothing held, nothing asked. A slice (S0-6b) holds its due run on
        purpose until its own end ('until'); a pass of an idle window is asked at once.
    #>
    param($State, $Alive = $null, [bool]$RunWould = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [pscustomobject]@{ Text = ''; AskStop = $false; StopAtOnce = $false }
    $text = Get-SIDataIdleHoldText -State $State -NowUtc $NowUtc -Alive $Alive
    if (-not $text -or -not $RunWould) { return $out }
    $out.Text = $text
    $until = ConvertFrom-SIDataIdleTime $State.until
    $isSlice = ([string]$State.slice).Trim() -in @('1', 'True', 'true')
    if (-not $isSlice -or $null -eq $until -or $NowUtc.ToUniversalTime() -ge $until) { $out.AskStop = $true }
    if ($isSlice -and $null -ne $until -and $NowUtc.ToUniversalTime() -ge $until -and $null -ne $Alive -and [bool]$Alive) { $out.StopAtOnce = $true }
    $out
}

function Test-SIDataIdleGone {
    <# PURE. Review A delta: does the record (-State) say a pass runs (started, its end not said) while its execution is read as NOT
       running (-Alive $false: Azure's list of the data sync job's executions holds no idle pass)? Then it ended without saying
       so (the runner's or the pipeline's stop, a kill) and the runner records its end ('gone') -- never when not read ($null),
       and never within GoneGraceMinutes of its start (not listed yet). #>
    param($State, $Alive, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $State -or $null -eq $Alive -or [bool]$Alive) { return $false }
    $last = ConvertFrom-SIDataIdleTime $State.last; if ($null -eq $last) { return $false }
    $end = ConvertFrom-SIDataIdleTime $State.end
    if ($null -ne $end -and $end -ge $last) { return $false }
    (($NowUtc.ToUniversalTime() - $last).TotalMinutes -ge [int]$script:SIDataIdle.GoneGraceMinutes)
}

function Test-SIDataIdleStopOverdue {
    <# PURE. Release review B: a pass asked to stop (-AskedUtc) that is still ALIVE StopGraceMinutes later -- the runner stops its
       execution (nothing waits for it for ever; its work is resumable: the next idle window goes on where it stopped). #>
    param($AskedUtc, $Alive, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $AskedUtc -or $null -eq $Alive -or -not [bool]$Alive) { return $false }
    (($NowUtc.ToUniversalTime() - ([datetime]$AskedUtc).ToUniversalTime()).TotalMinutes -ge [int]$script:SIDataIdle.StopGraceMinutes)
}

# =====================================================================================================================
#  THE MARKS (sidata.ViewState) -- S0-7b / S0-7c
# =====================================================================================================================
function Get-SIDataOlderUnbuiltSql {
    <# The OLDER shown collections (a newer trusted complete one of their kind exists; shown; not retired) that wait for a rebuild:
       their derive is pending or they hold merge scope rows. One column, CollectionId. #>
    $live = Get-SIDataLiveFilter -Alias 'c'
    $older = Get-SIDataNewerTrustedSql -Alias 'c'
    @"
SET NOCOUNT ON;
DECLARE @ms TABLE (CollectionId int PRIMARY KEY);
IF OBJECT_ID(N'sidata.MergeScope') IS NOT NULL INSERT @ms (CollectionId) EXEC sp_executesql N'SELECT DISTINCT CollectionId FROM sidata.MergeScope';
SELECT c.CollectionId FROM sidata.Collection AS c
WHERE c.Status = N'Complete' AND c.ViewsReadyAt IS NOT NULL$live AND $older
  AND (c.DerivedAt IS NULL OR EXISTS (SELECT 1 FROM @ms AS m WHERE m.CollectionId = c.CollectionId))
ORDER BY c.CollectionId;
"@
}

function Get-SIDataOlderUnbuiltIds {
    <# The ids of Get-SIDataOlderUnbuiltSql (before the run's merges). Never throws: $null when it cannot be read (no mark then). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try { , [long[]]@(@(& $Invoke (Get-SIDataOlderUnbuiltSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { [long](Get-SIDataIdleRowValue $_ 'CollectionId') }) }
    catch { $null }
}

function Get-SIDataMergeRebuildMarkSql {
    <# Marks every older shown collection a merge changed whose rebuild waits for the idle mode: it holds merge scope rows (the
       one model), or its derive is pending and was not before this run's merges (@Before: ',id,id,'). A mark keeps the time
       it was first written. Answers the collections marked now (new or kept). #>
    $live = Get-SIDataLiveFilter -Alias 'c'
    $older = Get-SIDataNewerTrustedSql -Alias 'c'
    $p = $script:SIDataIdle.MergePrefix
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.ViewState') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @ms TABLE (CollectionId int PRIMARY KEY);
IF OBJECT_ID(N'sidata.MergeScope') IS NOT NULL INSERT @ms (CollectionId) EXEC sp_executesql N'SELECT DISTINCT CollectionId FROM sidata.MergeScope';
DECLARE @t TABLE (CollectionId int PRIMARY KEY);
INSERT @t (CollectionId)
SELECT c.CollectionId FROM sidata.Collection AS c
WHERE c.Status = N'Complete' AND c.ViewsReadyAt IS NOT NULL$live AND $older
  AND (EXISTS (SELECT 1 FROM @ms AS m WHERE m.CollectionId = c.CollectionId)
       OR (c.DerivedAt IS NULL AND CHARINDEX(CONCAT(N',', c.CollectionId, N','), ISNULL(@Before, N'')) = 0));
INSERT sidata.ViewState (Name, Value)
SELECT CONCAT(N'$p', t.CollectionId), CONVERT(nvarchar(30), SYSUTCDATETIME(), 126) FROM @t AS t
WHERE NOT EXISTS (SELECT 1 FROM sidata.ViewState AS v WHERE v.Name = CONCAT(N'$p', t.CollectionId));
SELECT COUNT(*) FROM @t;
"@
}

function Set-SIDataMergeRebuildMarks {
    <# The run, after its merges (SI-DataSync.ps1 step 4e): the marks of Get-SIDataMergeRebuildMarkSql. -Before: the older
       collections already waiting before the merges (Get-SIDataOlderUnbuiltIds). Never throws. Returns the count marked. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [long[]]$Before = @(), [scriptblock]$Log)
    try {
        $b = ',' + ((@($Before) | ForEach-Object { [string]$_ }) -join ',') + ','
        $n = [int](& $Invoke (Get-SIDataMergeRebuildMarkSql) @{ Before = $b } 'scalar')
        if ($n -gt 0 -and $Log) { & $Log 'INFO' ("assets      : {0} earlier collection(s) a merge changed are rebuilt in idle time -- until then their pages say ""Updating""" -f $n) }
        $n
    } catch {
        if ($Log) { & $Log 'WARN' ("assets      : the earlier collections a merge changed could not be marked ({0}) -- they are rebuilt in idle time all the same" -f $_.Exception.Message) }
        0
    }
}

function Get-SIDataMergeRebuildClearSql {
    <# The marks whose collection is gone, retired, or rebuilt after its merge (@Done: ',id,id,' = the collections whose chain the
       idle pass ran to the end and that are derived again with no merge scope rows left, Get-SIDataMergeRebuiltSql). Answers the
       marks removed. #>
    $p = $script:SIDataIdle.MergePrefix
    $retired = $(if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { (Get-SIDataLiveFilter -Alias 'c') } else { '' })
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.ViewState') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @n int = 0;
DELETE v FROM sidata.ViewState AS v
WHERE v.Name LIKE N'$p%'
  AND (NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = TRY_CONVERT(int, SUBSTRING(v.Name, $($p.Length + 1), 20)) AND c.Status = N'Complete'$retired)
       OR CHARINDEX(N',' + SUBSTRING(v.Name, $($p.Length + 1), 20) + N',', ISNULL(@Done, N'')) > 0);
SET @n = @@ROWCOUNT;
SELECT @n;
"@
}

function Get-SIDataMergeRebuiltSql {
    <# PURE. Is collection @C rebuilt after its merge -- derived again and no merge scope rows left? One value, 1 or 0. #>
    @'
SET NOCOUNT ON;
DECLARE @ms int = 0;
IF OBJECT_ID(N'sidata.MergeScope') IS NOT NULL EXEC sp_executesql N'SELECT @m = COUNT(*) FROM sidata.MergeScope WHERE CollectionId = @c', N'@c int, @m int OUTPUT', @c = @C, @m = @ms OUTPUT;
SELECT CASE WHEN @ms = 0 AND EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = @C AND DerivedAt IS NOT NULL) THEN 1 ELSE 0 END;
'@
}

function Get-SIDataChangesSpanSql {
    <#
        S0-7c. The pair of collection B (@B; $null = the newest trusted complete Detailed collection, within the build scope) and
        the collection before it that its stored comparison names (A): the mark 'changes-span:<B>' is 'pending:<A>' while A
        waits for its rebuild when the pair is written (its derive pending or newer than the pair, merge scope rows, or folded
        under other rules than B); once A is rebuilt and the pair written after it, a 'pending' mark becomes 'rebuilt:<A>:<time>'.
        A pair with another collection than the mark names: the mark goes (the page then says nothing). Answers the mark's value
        after (empty = none). (A's report names are not asked: their repair (#296) is for loads before the data sync read them --
        A is the previous run's load, which always carries them; asking would read every finding of A each run.)
    #>
    param([switch]$Newest)
    $p = $script:SIDataIdle.SpanPrefix
    $pick = if ($Newest) {
        $live = Get-SIDataLiveFilter -Alias 'c'; $build = Get-SIDataBuildFilter -Alias 'c'
        "SET @cb = (SELECT TOP (1) c.CollectionId FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.Status = N'Complete'$live$build ORDER BY c.CollectionTime DESC);"
    } else { 'SET @cb = CONVERT(int, @B);' }
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.ViewState') IS NULL OR OBJECT_ID(N'sidata.ChangeState') IS NULL BEGIN SELECT CAST(N'' AS nvarchar(64)); RETURN; END
DECLARE @cb int;   -- (not @b: a parameter @B is the same name to SQL)
$pick
IF @cb IS NULL BEGIN SELECT CAST(N'' AS nvarchar(64)); RETURN; END
DECLARE @name nvarchar(64) = CONCAT(N'$p', @cb);
DECLARE @a int, @built datetime2(3);
SELECT @a = s.PrevCollectionId, @built = s.BuiltAt FROM sidata.ChangeState AS s WHERE s.CollectionId = @cb;
DECLARE @cur nvarchar(64) = (SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = @name);
IF @a IS NULL
BEGIN
    DELETE FROM sidata.ViewState WHERE Name = @name;
    SELECT CAST(N'' AS nvarchar(64)); RETURN;
END
DECLARE @ms bit = 0;
IF OBJECT_ID(N'sidata.MergeScope') IS NOT NULL EXEC sp_executesql N'SELECT @m = CASE WHEN EXISTS (SELECT 1 FROM sidata.MergeScope WHERE CollectionId = @c) THEN 1 ELSE 0 END', N'@c int, @m bit OUTPUT', @c = @a, @m = @ms OUTPUT;
DECLARE @fb nvarchar(64) = (SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = CONCAT(N'fold:', @cb));
DECLARE @fa nvarchar(64) = (SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = CONCAT(N'fold:', @a));
DECLARE @stale bit = CASE
    WHEN @ms = 1 THEN 1
    WHEN EXISTS (SELECT 1 FROM sidata.Collection AS pa WHERE pa.CollectionId = @a AND (pa.DerivedAt IS NULL OR pa.DerivedAt > @built)) THEN 1
    -- (2026-12-04) the RULES part of the fold marks only (their first 48; Get-SIDataFoldRulesHash): an update that changes only the
    -- fold's own version keeps the pair as compared
    WHEN @fb IS NOT NULL AND LEFT(ISNULL(@fa, N''), 48) <> LEFT(@fb, 48) THEN 1
    ELSE 0 END;
DECLARE @want nvarchar(64) = NULL;
IF @stale = 1 SET @want = CONCAT(N'pending:', @a);
ELSE IF @cur LIKE N'pending:%' AND @cur = CONCAT(N'pending:', @a) SET @want = LEFT(CONCAT(N'rebuilt:', @a, N':', CONVERT(nvarchar(19), SYSUTCDATETIME(), 126)), 64);
ELSE IF @cur LIKE CONCAT(N'rebuilt:', @a, N':%') SET @want = @cur;
IF @want IS NULL DELETE FROM sidata.ViewState WHERE Name = @name;
ELSE IF @cur IS NULL INSERT sidata.ViewState (Name, Value) VALUES (@name, @want);
ELSE IF @cur <> @want UPDATE sidata.ViewState SET Value = @want, UpdatedAt = SYSUTCDATETIME() WHERE Name = @name;
SELECT ISNULL(@want, N'');
"@
}

function Set-SIDataChangesSpanMarks {
    <# S0-7c, the run: the newest pair's mark (Get-SIDataChangesSpanSql -Newest). Never throws. Returns the mark ('' = none). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    try {
        $v = [string](& $Invoke (Get-SIDataChangesSpanSql -Newest) @{} 'scalar')
        if ($v -like 'pending:*' -and $Log) { & $Log 'INFO' 'changes     : the collection before the newest one waits for its rebuild (in idle time) -- What changed says so until the pair is compared again' }
        $v
    } catch {
        if ($Log) { & $Log 'WARN' ("changes     : whether the collection before the newest one waits for its rebuild could not be read ({0}) -- What changed is shown as compared" -f $_.Exception.Message) }
        ''
    }
}

function Update-SIDataChangesSpanMarks {
    <# S0-7c, the idle mode: every 'changes-span:' mark looked at again (Get-SIDataChangesSpanSql per collection); a mark of a
       collection that is gone is removed. Never throws. Returns the marks still pending. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    $pending = 0
    try {
        $p = $script:SIDataIdle.SpanPrefix
        $null = & $Invoke ("SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL DELETE v FROM sidata.ViewState AS v WHERE v.Name LIKE N'{0}%' AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = TRY_CONVERT(int, SUBSTRING(v.Name, {1}, 20)) AND c.Status = N'Complete'{2});" -f $p, ($p.Length + 1), (Get-SIDataLiveFilter -Alias 'c')) @{} 'nonquery'
        $ids = @(@(& $Invoke ("SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL SELECT TRY_CONVERT(int, SUBSTRING(Name, {0}, 20)) AS CollectionId FROM sidata.ViewState WHERE Name LIKE N'{1}%';" -f ($p.Length + 1), $p) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { Get-SIDataIdleRowValue $_ 'CollectionId' } | Where-Object { $null -ne $_ })
        foreach ($b in $ids) {
            $v = [string](& $Invoke (Get-SIDataChangesSpanSql) @{ B = [string][long]$b } 'scalar')
            if ($v -like 'pending:*') { $pending++ }
        }
    } catch { if ($Log) { & $Log 'WARN' ("changes     : the What changed marks could not be looked at again ({0}) -- the next idle pass does it" -f $_.Exception.Message) } }
    $pending
}

function Set-SIDataIdleFlag {
    <# A flag the work signal reads (sidata.ViewState <name> = '1'), or removed (-Clear). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Name, [switch]$Clear)
    try {
        if ($Clear) { $null = & $Invoke 'SET NOCOUNT ON; IF OBJECT_ID(N''sidata.ViewState'') IS NOT NULL DELETE FROM sidata.ViewState WHERE Name = @Name;' @{ Name = $Name } 'nonquery' }
        else { $null = & $Invoke 'SET NOCOUNT ON; IF OBJECT_ID(N''sidata.ViewState'') IS NULL RETURN; IF NOT EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = @Name) INSERT sidata.ViewState (Name, Value) VALUES (@Name, N''1'');' @{ Name = $Name } 'nonquery' }
        $true
    } catch { $false }
}

function Set-SIDataIdleViewVersion {
    <# The views' data mark moved after an idle pass changed what older collections show (the web app's kept pages move) --
       'data' only: "a data sync is running" ('sync') is never touched from here. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $null = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL RETURN; UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = N'data'; IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (N'data', @Value);" @{ Value = [guid]::NewGuid().ToString('N') } 'nonquery'
        $true
    } catch { $false }
}

# =====================================================================================================================
#  THE PASS
# =====================================================================================================================
function Get-SIDataIdleCollectionsSql {
    <# The collections an idle pass visits, OLDEST FIRST: complete, not retired, that a build step may build (the build rule,
       scope 'all'). #>
    $live = Get-SIDataLiveFilter -Alias 'c'
    # (the pass asks while its scope is 'all': the build rule's own parts only)
    $build = ''; if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $build = Get-SIDataBuildFilter -Alias 'c' }
    "SET NOCOUNT ON; SELECT c.CollectionId, c.CollectionTime, c.Kind FROM sidata.Collection AS c WHERE c.Status = N'Complete'$live$build ORDER BY c.CollectionTime ASC, c.CollectionId ASC;"
}

function Invoke-SIDataIdleConnectorRetention {
    <#
        #1564 (3.1.82) the idle pass's share of the connector change log retention: the rows past their retention a connector's
        run left, removed in the SETTINGS database (-SettingsInvoke; not given = -Invoke, a single-database install) batch after
        batch (Invoke-SIConnectorChangeRetention), the load pacing between batches (Invoke-SISqlPacing -Housekeeping, as the
        history's idle retire), the stop question before each; once none is left the run's request is answered ('done'). Its
        answer is the retention's (Removed, Finished, ...); $null when the retention is not in this install. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$SettingsInvoke, [scriptblock]$StopNow, [scriptblock]$Log, $DeadlineUtc = $null)
    if (-not (Get-Command -Name Invoke-SIConnectorChangeRetention -ErrorAction SilentlyContinue)) {
        $crf = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-ConnectorRetention.ps1')
        if (Test-Path -LiteralPath $crf) { . $crf }
    }
    if (-not (Get-Command -Name Invoke-SIConnectorChangeRetention -ErrorAction SilentlyContinue)) { return $null }
    $ci = $(if ($SettingsInvoke) { $SettingsInvoke } else { $Invoke })
    $dl = $(if ($null -ne $DeadlineUtc) { ([datetime]$DeadlineUtc).ToUniversalTime() } else { [datetime]::MaxValue })
    # (the closure cannot see a dot-sourced function: the function is captured first and called through the variable)
    $paceFn = ${function:Invoke-SISqlPacing}
    $pace = $(if ($paceFn) { { param($ms) $null = & $paceFn -Invoke $ci -LastBatchMs ([long]$ms) -Housekeeping -DeadlineUtc $dl }.GetNewClosure() } else { $null })
    $cr = Invoke-SIConnectorChangeRetention -Store ([pscustomobject]@{ Invoke = $ci }) -Log $Log -StopNow $StopNow -Pace $pace
    if ($cr.Finished) {
        try { $null = & $ci (Get-SIConnectorRetentionIdleDoneSql) @{} 'nonquery' }
        catch { if ($Log) { $null = & $Log 'WARN' ('connector   : the item change log retention is done, but its request could not be marked done ({0}) -- the next idle pass looks again' -f $_.Exception.Message) } }
    }
    $cr
}
function Invoke-SIDataSyncIdle {
    <#
    .SYNOPSIS  THE DATA SYNC'S IDLE PASS (see the file's header). Never throws.
    .NOTES     -Invoke: the data database; -SettingsInvoke: the settings database (the phase rows); -Settings: Resolve-SIDataSettings'
               (the keep count); -Responsibility: the departments' policy; -DeadlineUtc / -ShouldStop: asked before every unit
               ('' = go on); -Phase { param($Name, $Seconds, $Rows) }: each unit's time ('backfill: <what>'); -Log { param($l, $m) }.
               Returns @{ Status (done | progress | stopped | failed | no-schema); Stopped (why); Collections (visited); Built
               (collections with a step that wrote); Units; ReportNames (for the audit trail); History; Changed (anything written
               that a page reads); Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$SettingsInvoke, $Settings, $Responsibility, $DeadlineUtc = $null,
          [scriptblock]$ShouldStop, [scriptblock]$Phase, [scriptblock]$Log,
          # review B NEW-2: a SLICE (S0-6b): a unit whose last measured time (-UnitSeconds, Get-SIDataIdleUnitTimes) does not fit what
          # is left is not started -- it waits for an idle window (Test-SIDataIdleUnitFits); the unit it is in is recorded in its state
          [switch]$Slice, [hashtable]$UnitSeconds = @{},
          # review B LOW-7: Get-SIDataIdleUnitStats' Times / Rates / Skips (given: -UnitSeconds is not read)
          $UnitStats = $null)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $info = { param($m) & $Log 'INFO' $m }.GetNewClosure()
    $warn = { param($m) & $Log 'WARN' $m }.GetNewClosure()
    if (-not $UnitStats) { $UnitStats = [pscustomobject]@{ Times = $UnitSeconds; Rates = @{}; Skips = @{} } }
    # Times: each unit's measured seconds in this pass (by its base name, the longest); Rates: its seconds per finding of the
    # collection it built (the highest); Skipped: the units a slice left for an idle window; Forced: the ones a slice ran anyway
    $res = [ordered]@{ Status = 'done'; Stopped = ''; Collections = 0; Built = @(); Units = 0; ReportNames = $null; History = $null; Changed = $false; Lines = @(); Times = @{}; Rates = @{}
                       Skipped = (New-Object System.Collections.Generic.List[string]); Forced = (New-Object System.Collections.Generic.List[string]) }
    $deadline = if ($null -ne $DeadlineUtc) { ([datetime]$DeadlineUtc).ToUniversalTime() } else { $null }
    # the pass's end as it stands (review B LOW-7: a slice that runs a unit it left StarveSlices times moves it)
    $siIdleClock = [pscustomobject]@{ Deadline = $deadline }
    $siIdleRows = @{}   # collection -> its findings (sidata.Collection.Rows), read once
    $siIdleStop = [pscustomobject]@{ Why = '' }
    $stop = {
        if ($siIdleStop.Why) { return $siIdleStop.Why }
        if ($null -ne $siIdleClock.Deadline -and [datetime]::UtcNow -ge $siIdleClock.Deadline) { $siIdleStop.Why = 'the window''s time is used'; return $siIdleStop.Why }
        if ($ShouldStop) { $w = ''; try { $w = [string](& $ShouldStop) } catch { $w = ('whether to stop could not be read ({0})' -f $_.Exception.Message) }; if ($w) { $siIdleStop.Why = $w; return $w } }
        ''
    }
    $clock = [Diagnostics.Stopwatch]::new()
    $siIdleDefer = [pscustomobject]@{ On = $false }   # the collection in hand left a unit to an idle window (review B NEW-2)
    $unit = {
        # one unit: asked to stop first; its time a phase row 'backfill: <what>'; a failure said, never the pass's end
        param([string]$What, [scriptblock]$Work)
        if (& $stop) { return $null }
        $uBase = Get-SIDataIdleUnitBase $What
        # a collection whose chain left a unit to an idle window leaves the rest of its chain there too (never built out of order)
        if ($siIdleDefer.On) { return $null }
        # the findings of the collection the unit builds (its time scales with them -- review B LOW-7)
        $uFind = 0L
        if ($What -match '\(collection (\d+)\)$') {
            $uCid = [long]$Matches[1]
            if (-not $siIdleRows.ContainsKey($uCid)) {
                $n = 0L; try { $v = & $Invoke 'SET NOCOUNT ON; SELECT CAST(ISNULL(c.[Rows], 0) AS bigint) FROM sidata.Collection AS c WHERE c.CollectionId = CONVERT(int, @C);' @{ C = [string]$uCid } 'scalar'; if ($null -ne $v -and -not ($v -is [System.DBNull])) { $n = [long]$v } } catch { $n = 0L }
                $siIdleRows[$uCid] = $n
            }
            $uFind = [long]$siIdleRows[$uCid]
        }
        # review B NEW-2 / LOW-7: a slice never starts a unit its end would stop -- it waits for an idle window (said once per
        # unit); one that slices left StarveSlices times runs anyway, the slice then takes its measured time (said in one line)
        $fit = Get-SIDataIdleUnitFit -What $What -Stats $UnitStats -Findings $uFind -DeadlineUtc $siIdleClock.Deadline -Slice:$Slice
        # review B FINAL-1: at most ONE unit a slice runs past its end -- the run it delays waits one unit's own measured time at
        # most; another starved unit waits for the next slice (its count goes on)
        if ($fit.Forced -and $res['Forced'].Count) { $fit = [pscustomobject]@{ Run = $false; Forced = $false; EstSeconds = $fit.EstSeconds } }
        if (-not $fit.Run) {
            if (-not $res['Skipped'].Contains($uBase)) {
                $res['Skipped'].Add($uBase)
                # review A round 2: a WARNING (what it leaves stays "Updating" until it runs)
                & $warn ("idle        : {0} needs about {1:N0} min (from its last measured time) -- more than this slice has left; it waits for an idle window (left by {2} slice(s) in a row; after {3} a slice runs it anyway)" -f $uBase, ([double]$fit.EstSeconds / 60), ([int]$UnitStats.Skips[$uBase] + 1), [int]$script:SIDataIdle.StarveSlices)
            }
            if ($What -ne $uBase) { $siIdleDefer.On = $true }
            return $null
        }
        $uForced = [bool]$fit.Forced
        $sliceEnd = $siIdleClock.Deadline   # the slice's own end (review A final: it comes back after a forced unit)
        if ($uForced) {
            # its measured time for THIS collection -- once per StarveSlices slices: its count of slices that left it starts
            # again NOW (run to its end or stopped), kept in the state at once (review B FINAL-1)
            $newEnd = [datetime]::UtcNow.AddSeconds([double]$fit.EstSeconds)
            $leftBy = [int]$UnitStats.Skips[$uBase]
            $UnitStats.Skips[$uBase] = 0.0
            $set = [ordered]@{ skips = $UnitStats.Skips }
            if ($null -eq $siIdleClock.Deadline -or $newEnd -gt $siIdleClock.Deadline) { $siIdleClock.Deadline = $newEnd; $set['until'] = (Format-SIDataIdleTime $newEnd) }
            if ($SettingsInvoke) { $null = Save-SIDataIdleState -Invoke $SettingsInvoke -Set $set }
            if (-not $res['Forced'].Contains($uBase)) { $res['Forced'].Add($uBase) }
            $prog = ''; if ($UnitStats.PSObject.Properties['Progress'] -and $UnitStats.Progress -and $UnitStats.Progress.ContainsKey($uBase)) { $prog = (' -- its last forced run was stopped after {0:N0} min' -f ([double]$UnitStats.Progress[$uBase] / 60)) }
            & $warn ("idle        : {0} was left by {1} slices in a row and no idle window came -- this slice runs it anyway and takes its measured time, about {2:N0} min (until {3:HH:mm}Z){4}; then the slice ends at its own end (nothing else runs in that time); the next time after {5} more slices" -f $What, $leftBy, ([double]$fit.EstSeconds / 60), $siIdleClock.Deadline, $prog, [int]$script:SIDataIdle.StarveSlices)
        }
        if ($Slice -and $SettingsInvoke) { $null = Save-SIDataIdleState -Invoke $SettingsInvoke -Set ([ordered]@{ unit = $uBase; unitAt = (Format-SIDataIdleTime ([datetime]::UtcNow)); unitRows = $uFind; unitForced = $(if ($uForced) { 1 } else { 0 }) }) }
        $clock.Restart(); $out = $null; $rows = -1L
        try { $out = & $Work; if ($out -and $out.PSObject.Properties['Rows']) { $rows = [long]$out.Rows } }
        catch { & $warn ("idle        : {0} did not complete ({1}) -- the next idle pass goes on" -f $What, $_.Exception.Message) }
        finally {
            # review A final: the forced unit has ended -- the slice's end, and the end the runner and the updater read, go back
            # to the slice's own end: nothing else runs in the time it was given
            if ($uForced -and $siIdleClock.Deadline -ne $sliceEnd) {
                $siIdleClock.Deadline = $sliceEnd
                if ($SettingsInvoke -and $null -ne $sliceEnd) { $null = Save-SIDataIdleState -Invoke $SettingsInvoke -Set ([ordered]@{ until = (Format-SIDataIdleTime $sliceEnd) }) }
            }
        }
        $res['Units'] = [int]$res['Units'] + 1
        $uSec = $clock.Elapsed.TotalSeconds
        if (-not $res['Times'].ContainsKey($uBase) -or [double]$res['Times'][$uBase] -lt $uSec) { $res['Times'][$uBase] = [Math]::Round($uSec, 1) }
        if ($uFind -gt 0) { $uRate = $uSec / $uFind; if (-not $res['Rates'].ContainsKey($uBase) -or [double]$res['Rates'][$uBase] -lt $uRate) { $res['Rates'][$uBase] = $uRate } }
        if ($Phase) { try { $null = & $Phase ('backfill: ' + $What) $uSec $rows } catch { } }
        $out
    }
    $scopeBefore = $null
    try {
        if ([int](& $Invoke (Get-SIDataSchemaCheckSql) @{} 'scalar') -ne 1) { $res.Status = 'no-schema'; & $info 'idle        : the database does not have the data tables -- nothing to do'; return [pscustomobject]$res }
        # the build rule's parts (as the run reads them), then the scope: ALL (each collection below sets ONE)
        try { Set-SIDataRetiredReady -Ready ([string](& $Invoke (Get-SIDataRetiredReadySql) @{} 'scalar') -eq '1') } catch { Set-SIDataRetiredReady -Ready $false }
        if (Get-Command -Name Set-SIDataBuildReady -ErrorAction SilentlyContinue) { try { Set-SIDataBuildReady -Answer (& $Invoke (Get-SIDataBuildReadySql) @{} 'scalar') } catch { Set-SIDataBuildReady -Answer 0 } }
        $scopeBefore = Get-SIDataBuildScope
        Set-SIDataBuildScope -Scope 'all'
        $keep = 3; if ($script:SIDataKeepCollectionsDefault -ge 2) { $keep = [int]$script:SIDataKeepCollectionsDefault }
        if ($Settings -and $Settings.PSObject.Properties['KeepCollections'] -and [int]$Settings.KeepCollections -ge 2) { $keep = [int]$Settings.KeepCollections }
        $oneModel = [pscustomobject]@{ On = $false }
        if (Get-Command -Name Resolve-SIDataMergeOneModel -ErrorAction SilentlyContinue) { $oneModel = Resolve-SIDataMergeOneModel -Invoke $Invoke }
        # #1480 the collections this pass builds record the build inputs they were built with (switch on only), as the run's do
        $buildSince = $null; $buildInputs = $null
        if ($oneModel.On -and (Get-Command -Name Get-SIDataBuildInputsPrint -ErrorAction SilentlyContinue)) {
            try {
                $buildSince = [string](& $Invoke 'SELECT CONVERT(nvarchar(40), SYSUTCDATETIME(), 126);' @{} 'scalar')
                $biTags = $null; $biPolicy = ''
                if ($Responsibility) {
                    [string[]]$biTags = @(); if (@($Responsibility.Sources) -contains 'tags') { [string[]]$biTags = @($Responsibility.TagNames | ForEach-Object { [string]$_ }) }
                    $biPolicy = ConvertTo-Json -Compress -InputObject ([ordered]@{ Sources = @($Responsibility.Sources | ForEach-Object { [string]$_ }); TagNames = @($Responsibility.TagNames | ForEach-Object { [string]$_ }); DefaultDepartment = [string]$Responsibility.DefaultDepartment })
                }
                $buildInputs = Get-SIDataBuildInputsPrint -Invoke $Invoke -Parts -TagNames $biTags -Policy $biPolicy
            } catch { $buildSince = $null; $buildInputs = $null }
        }

        # ---- the backfills that clear marks first (the collections' steps below build what they cleared) ----
        $repairDays = New-Object System.Collections.Generic.List[string]
        $null = & $unit 'lifecycle restamp' { $r = Invoke-SIDataCiLifecycleRestamp -Invoke $Invoke -Log $Log; if ($r -and [int]$r.Collections -gt 0) { $res.Changed = $true }; $r }
        $rn = & $unit 'report names' {
            if (-not (Get-Command -Name Invoke-SIDataReportNameBackfill -ErrorAction SilentlyContinue)) { return $null }
            $rb = [long]0
            $r = Invoke-SIDataReportNameBackfill -Invoke $Invoke -BatchSize ([ref]$rb) -Log $Log
            foreach ($d in @($r.Days)) { if ($d -and -not $repairDays.Contains([string]$d)) { $repairDays.Add([string]$d) } }
            $r
        }
        if ($rn) { $res.ReportNames = $rn; if ([long]$rn.Findings -gt 0) { $res.Changed = $true } }
        if ($repairDays.Count) { $null = & $unit 'report names: days' { foreach ($d in $repairDays) { [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Day ([string]$d) -Log $Log) }; [pscustomobject]@{ Rows = [long]$repairDays.Count } } }
        $null = & $unit 'merge rebuilds' {
            if (-not (Get-Command -Name Invoke-SIDataScopedRederivePending -ErrorAction SilentlyContinue)) { return $null }
            if ($oneModel.On -and (Get-Command -Name Set-SIDataScopedResponsibilitySettings -ErrorAction SilentlyContinue)) { Set-SIDataScopedResponsibilitySettings -Settings $Responsibility }
            $r = @(Invoke-SIDataScopedRederivePending -Invoke $Invoke -Log $Log -Full:(-not $oneModel.On) -Current $buildInputs)
            if ($r.Count) { $res.Changed = $true }
            [pscustomobject]@{ Rows = [long]$r.Count; Results = $r }
        }
        $null = & $unit 'asset days' {
            $pendAd = @(@(& $Invoke (Get-SIDataAssetDailyPendingSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
            foreach ($p in $pendAd) {
                if (& $stop) { break }
                if ([bool]$p['Counted']) { [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Counted -Day ([string]$p['Day']) -Log $Log) } else { [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Day ([string]$p['Day']) -Log $Log) }
            }
            if ($pendAd.Count) { $res.Changed = $true; & $info ("assets      : {0} day(s) got their distinct asset counts" -f $pendAd.Count) }
            [pscustomobject]@{ Rows = [long]$pendAd.Count }
        }

        # ---- every collection with build work, ONE AT A TIME, OLDEST FIRST ----
        $viewsReady = [int](& $Invoke (Get-SIDataViewsSchemaCheckSql) @{} 'scalar')
        $servicesReady = $false; $fixReady = $false; $exReady = 0; $deptReady = $false
        if ($viewsReady -eq 1) {
            $servicesReady = ([int](& $Invoke (Get-SIDataServicesSchemaCheckSql) @{} 'scalar')) -eq 1
            if ($servicesReady) { $null = Use-SIDataCmdbServiceSource -Invoke $Invoke }
            if (Get-Command -Name Get-SIDataFixSchemaCheckSql -ErrorAction SilentlyContinue) { $fixReady = ([int](& $Invoke (Get-SIDataFixSchemaCheckSql) @{} 'scalar')) -eq 1 }
            $exReady = [int](& $Invoke (Get-SIDataExemptedSchemaCheckSql) @{} 'scalar')
            if (Get-Command -Name Get-SIDataResponsibilitySchemaCheckSql -ErrorAction SilentlyContinue) { $deptReady = ([int](& $Invoke (Get-SIDataResponsibilitySchemaCheckSql) @{} 'scalar')) -eq 1 }
        }
        # the view context as the run builds it (#1319 the changed-set mode, read once; never its old-hash clean-up -- the run's)
        $csMode = 'off'
        if (Get-Command -Name Read-SIDataChangedSetMode -ErrorAction SilentlyContinue) {
            if (Get-Command -Name Reset-SIDataChangedSetRunState -ErrorAction SilentlyContinue) { Reset-SIDataChangedSetRunState }
            try { $cs = Read-SIDataChangedSetMode -Invoke $Invoke; if ($cs) { $csMode = [string]$cs.Mode } } catch { $csMode = 'off' }
        }
        $cols = @(@(& $Invoke (Get-SIDataIdleCollectionsSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $built = New-Object System.Collections.Generic.List[long]; $clean = New-Object System.Collections.Generic.List[long]
        $deriveBatch = [long]0
        # the run's build chain for the collection in scope (SI-DataSync.ps1 4b .. 4d (5)): each step builds it only when it is
        # pending for that step -- a unit that finds nothing costs its pending query
        $chain = {
            param([long]$Cid)
            $wrote = $false
            $one = { param($What, $Work) $r = & $unit ('{0} (collection {1})' -f $What, $Cid) $Work; $r }
            if ($viewsReady -eq 1) {
                $d = & $one 'views (derive)' {
                    $pend = @(@(& $Invoke (Get-SIDataUnderivedSql -Services:$servicesReady) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
                    $n = 0L
                    foreach ($p in $pend) { $x = Invoke-SIDataDeriveCollection -Invoke $Invoke -CollectionId ([int]$p['CollectionId']) -BatchSize ([ref]$deriveBatch) -Services:$servicesReady -Fix:$fixReady -Log $Log; $n += [long]$x.Findings }
                    [pscustomobject]@{ Rows = $n; Count = $pend.Count }
                }
                if ($d -and [int]$d.Count -gt 0) { $wrote = $true }
            }
            # the parts within the window's time left (resumable at every range: RiskPartsUpto)
            $r = & $one 'risk score parts' {
                $bud = 86400; if ($null -ne $siIdleClock.Deadline) { $bud = [int][Math]::Max(60, ($siIdleClock.Deadline - [datetime]::UtcNow).TotalSeconds) }
                $x = Invoke-SIDataRiskPartsBackfill -Invoke $Invoke -BudgetSeconds $bud -Log $Log; [pscustomobject]@{ Rows = [long]$x.Rows; Count = [int]$x.Collections }
            }
            if ($r -and [int]$r.Count -gt 0) { $wrote = $true }
            if ($Responsibility -and -not @($Responsibility.Problems).Count -and (Get-Command -Name Invoke-SIDataResponsibility -ErrorAction SilentlyContinue)) {
                $dp = & $one 'departments' { $x = Invoke-SIDataResponsibility -Invoke $Invoke -Settings $Responsibility -Log $Log; [pscustomobject]@{ Rows = [long]@($x.Resolved).Count; Count = [int]@($x.Resolved).Count } }
                if ($dp -and [int]$dp.Count -gt 0) { $wrote = $true }
            }
            if ($viewsReady -eq 1 -and $exReady -eq 1) {
                $ex = & $one 'exempted (counted twins)' {
                    $pend = @(@(& $Invoke (Get-SIDataUnexemptedSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
                    foreach ($p in $pend) {
                        $null = Invoke-SIDataExemptedVariants -Invoke $Invoke -Services:$servicesReady -Departments:$deptReady -Log $Log -Collection ([pscustomobject]@{
                            CollectionId = $p['CollectionId']; CollectionTime = $p['CollectionTime']; Derived = $p['Derived']; Resolved = $p['Resolved']; ServicesDerived = $p['ServicesDerived'] })
                    }
                    [pscustomobject]@{ Rows = [long]$pend.Count; Count = $pend.Count }
                }
                if ($ex -and [int]$ex.Count -gt 0) { $wrote = $true }
            }
            if (Get-Command -Name Set-SIDataViewsReady -ErrorAction SilentlyContinue) { $null = & $one 'views ready' { Set-SIDataViewsReady -Invoke $Invoke -Views:($viewsReady -eq 1) -Log $Log } }
            if ($viewsReady -eq 1) {
                foreach ($st in @(@('cve summary', 'Invoke-SIDataCveSummary'), @('asset risk summary', 'Invoke-SIDataAssetRiskSummary'), @('domain category', 'Invoke-SIDataDomainCategory'),
                                  @('report preview', 'Invoke-SIDataReportPreview'), @('changes', 'Invoke-SIDataChanges'), @('tier 0', 'Invoke-SIDataTier0'), @('pivots', 'Invoke-SIDataFindingPivots'))) {
                    $fn = $st[1]
                    if (-not (Get-Command -Name $fn -ErrorAction SilentlyContinue)) { continue }
                    $s = & $one $st[0] { $x = & $fn -Invoke $Invoke -Log $Log; $n = 0; if ($x -and $x.PSObject.Properties['Collections']) { $n = [int]$x.Collections }; [pscustomobject]@{ Rows = [long]$n; Count = $n } }
                    if ($s -and [int]$s.Count -gt 0) { $wrote = $true }
                }
                if (Get-Command -Name Invoke-SIDataViewContext -ErrorAction SilentlyContinue) {
                    $vc = & $one 'view context' {
                        # review B NEW-2: the pass's time left as its budget (it goes on where it stopped: its fill keeps a resume
                        # mark after every wave)
                        $vcBud = 1200; if ($null -ne $siIdleClock.Deadline) { $vcBud = [int][Math]::Max(60, ($siIdleClock.Deadline - [datetime]::UtcNow).TotalSeconds) }
                        # 2026-12-04 (datasync speed batch A, item 1): always the full fill, as in the run (SI-DataSync.ps1)
                        $x = Invoke-SIDataViewContext -Invoke $Invoke -Log $Log -BudgetSeconds $vcBud
                        $n = 0; if ($x -and $x.PSObject.Properties['Collections']) { $n = [int]$x.Collections }
                        [pscustomobject]@{ Rows = [long]$(if ($x -and $x.PSObject.Properties['Findings']) { $x.Findings } else { 0 }); Count = $n }
                    }
                    if ($vc -and [int]$vc.Count -gt 0) { $wrote = $true }
                }
            }
            [pscustomobject]@{ Wrote = $wrote }
        }
        $tail = {
            param([long]$Cid)
            $wrote = $false
            $one = { param($What, $Work) $r = & $unit ('{0} (collection {1})' -f $What, $Cid) $Work; $r }
            if ($viewsReady -eq 1) {
                foreach ($st in @(@('summary groups', 'Invoke-SIDataSummaryGroups', $true), @('remediations', 'Invoke-SIDataRemediations', $false), @('key figures', 'Invoke-SIDataKeyFigures', $true))) {
                    $fn = $st[1]; $withKeep = [bool]$st[2]
                    if (-not (Get-Command -Name $fn -ErrorAction SilentlyContinue)) { continue }
                    $s = & $one $st[0] {
                        $x = if ($withKeep) { & $fn -Invoke $Invoke -Log $Log -Keep $keep } else { & $fn -Invoke $Invoke -Log $Log }
                        $n = 0; if ($x -and $x.PSObject.Properties['Collections']) { $n = [int]$x.Collections }
                        [pscustomobject]@{ Rows = [long]$n; Count = $n }
                    }
                    if ($s -and [int]$s.Count -gt 0) { $wrote = $true }
                }
                if (Get-Command -Name Invoke-SIDataSummaryGroupsLifecycle -ErrorAction SilentlyContinue) { $null = & $one 'summary groups (lifecycle)' { Invoke-SIDataSummaryGroupsLifecycle -Invoke $Invoke -Log $Log } }
            }
            [pscustomobject]@{ Wrote = $wrote }
        }
        foreach ($c in $cols) {
            if (& $stop) { break }
            $cid = [long](Get-SIDataIdleRowValue $c 'CollectionId')
            $res['Collections'] = [int]$res['Collections'] + 1
            Set-SIDataBuildScope -Scope 'one' -CollectionId $cid
            $siIdleDefer.On = $false
            try {
                $w1 = & $chain $cid
                $wrote = [bool]($w1 -and $w1.Wrote)
                # the fold of this collection (its rules' mark), and -- when it moved rows -- its views, summaries and What changed
                # built once more on the rows that are published (as the run does after its fold)
                if (-not (& $stop) -and $viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataFindingFoldPending -ErrorAction SilentlyContinue)) {
                    $fold = & $unit ('linked findings (collection {0})' -f $cid) { Invoke-SIDataFindingFoldPending -Invoke $Invoke -Log $Log }
                    $again = @(); if ($fold -and (Get-Command -Name Get-SIDataFoldRebuildIds -ErrorAction SilentlyContinue)) { $again = @(Get-SIDataFoldRebuildIds -FoldResult $fold) }
                    if ($again.Count -and (Get-Command -Name Clear-SIDataFoldDeriveMarks -ErrorAction SilentlyContinue)) {
                        Clear-SIDataFoldDeriveMarks -Invoke $Invoke -CollectionIds $again
                        $null = & $chain $cid
                        $wrote = $true
                    } elseif ($fold -and @($fold.Collections).Count) { $wrote = $true }
                }
                $w2 = & $tail $cid
                if ($w2 -and $w2.Wrote) { $wrote = $true }
                if ($wrote) { $built.Add($cid); $res.Changed = $true }
                # the merge's rebuild of this collection is done once its chain ran to the end: derived again, no scope rows left
                # (never for a collection whose chain left a unit to an idle window)
                if (-not (& $stop) -and -not $siIdleDefer.On) {
                    $ok = 0
                    try { $ok = [int](& $Invoke (Get-SIDataMergeRebuiltSql) @{ C = [int]$cid } 'scalar') } catch { $ok = 0 }
                    if ($ok -eq 1) { $clean.Add($cid) }
                }
            } finally { Set-SIDataBuildScope -Scope 'all'; $siIdleDefer.On = $false }
        }
        $res.Built = $built.ToArray()
        if ($built.Count) { & $info ("idle        : {0} collection(s) built in idle time: {1}" -f $built.Count, ($built -join ', ')) }

        # ---- the backfills that read the collections' final rows ----
        $null = & $unit 'findings per CI columns' {
            if (-not (Get-Command -Name Invoke-SIDataCiColumnBackfill -ErrorAction SilentlyContinue)) { return $null }
            $x = Invoke-SIDataCiColumnBackfill -Invoke $Invoke -Log $Log
            $n = 0L; foreach ($k in @($x.Keys)) { $n += [long]$x[$k] }
            if ($n -gt 0) { $res.Changed = $true }
            [pscustomobject]@{ Rows = $n }
        }
        # ---- 3.1.68 part 2 (RUN-WEIGHT-1, owner "remove all the code that touches old collections"): what the run no longer does to
        # EARLIER collections -- their backfills and their clean-up -- each its own unit (resumable: each finds its own work again)
        $siIdleStopNow = { [string](& $stop) }.GetNewClosure()
        # review B LOW 3: the retention FIRST -- the sweeps after it then clean what it removed in the same pass
        $siIdleRet = & $unit 'retention' {
            # (the run's own call: its settings' retention days and look-back; the stop question between collections and batches)
            if (-not ($Settings -and $Settings.PSObject.Properties['RetentionDays'] -and $Settings.PSObject.Properties['LookbackDays']) -or -not (Get-Command -Name Invoke-SIDataRetention -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Rows = 0L; Done = $true } }
            $x = Invoke-SIDataRetention -Invoke $Invoke -RetentionDays ([int]$Settings.RetentionDays) -LookbackDays ([int]$Settings.LookbackDays) -StopNow $siIdleStopNow
            if ([int]$x.Collections -gt 0) { $res.Changed = $true; & $info ("retention   : {0} collection(s) past {1} day(s) removed in idle time ({2:N0} finding row(s))" -f $x.Collections, $Settings.RetentionDays, $x.Findings) }
            # 3.1.83: SQL Server refused a delete beside an index build paused between two idle windows -- the rows stay
            if ($x.PSObject.Properties['Paused'] -and $x.Paused) { & $info ("retention   : the removal stopped beside {0} -- the rows past retention stay and the next pass goes on with them" -f $x.Paused) }
            foreach ($pk in @(@(if ($x.PSObject.Properties['PausedKinds']) { $x.PausedKinds }) | Where-Object { $_ })) { & $info ('retention   : ' + (Get-SIDataPausedKindLine -Kind $pk)) }
            foreach ($nr in @(@(if ($x.PSObject.Properties['NotRemoved']) { $x.NotRemoved }) | Where-Object { $_ })) { & $warn ([string]::Format([Globalization.CultureInfo]::InvariantCulture, "retention   : collection {0} of {1:yyyy-MM-dd HH:mm} UTC could not be removed ({2}) -- it stays, the others are removed; the next pass tries it again", $nr.CollectionId, $nr.CollectionTime, $nr.Why)) }
            # (scoped review) a load that waits beside a paused index build is never removed as a stale load -- named once it is older than the look-back
            foreach ($dk in @(@(if ($x.PSObject.Properties['DeferredKept']) { $x.DeferredKept }) | Where-Object { $_ })) { & $warn ([string]::Format([Globalization.CultureInfo]::InvariantCulture, "retention   : the collection of {0:yyyy-MM-dd HH:mm} UTC has waited since {1} for a removal beside a paused index build -- older than the look-back, it is KEPT until it is loaded or removed by hand", $dk.CollectionTime, $dk.Since)) }
            [pscustomobject]@{ Rows = [long]$x.Findings; Done = (-not (& $stop)) }
        }
        $null = & $unit 'summary retention' {
            # review A HIGH 1: the Risk Analysis Summary rows past retention (and of loads that died) -- keyed, batched, stoppable
            if (-not (Get-Command -Name Invoke-SIDataSummaryPurge -ErrorAction SilentlyContinue)) {
                $sf = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'data-sql', 'SI-DataSummary.ps1')
                if (Test-Path -LiteralPath $sf) { try { . $sf } catch { } }
            }
            if (-not (Get-Command -Name Invoke-SIDataSummaryPurge -ErrorAction SilentlyContinue) -or -not ($Settings -and $Settings.PSObject.Properties['RetentionDays'])) { return $null }
            if ([int](& $Invoke "SELECT CASE WHEN OBJECT_ID('sidata.SummaryRow') IS NOT NULL AND OBJECT_ID('sidata.SummaryAsset') IS NOT NULL AND OBJECT_ID('sidata.SummaryLoad') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -ne 1) { return $null }
            $lb = 3; if ($Settings.PSObject.Properties['LookbackDays'] -and [int]$Settings.LookbackDays -ge 1) { $lb = [int]$Settings.LookbackDays }
            $n = [long](Invoke-SIDataSummaryPurge -Invoke $Invoke -RetentionDays ([int]$Settings.RetentionDays) -LookbackDays $lb -StopNow $siIdleStopNow)
            if ($n -gt 0) { & $info ("summary     : {0:N0} Summary row(s) past retention removed in idle time" -f $n) }
            [pscustomobject]@{ Rows = $n }
        }
        $null = & $unit 'merge days' {
            # review A MED 4: the days of OLDER collections an asset merge touched in a run, counted again here (the run counted the newest)
            $days = @(@(& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL SELECT TOP (0) CAST(N'' AS nvarchar(64)) AS N; ELSE SELECT Name AS N FROM sidata.ViewState WHERE Name LIKE N'daily-pending:%' ORDER BY Name;" @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [string]$_['N'] })
            $n = 0L
            foreach ($dn in $days) {
                if (& $stop) { break }
                $d = $dn.Substring(('daily-pending:').Length)
                [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Day $d -Log $Log)
                $null = Set-SIDataIdleFlag -Invoke $Invoke -Name $dn -Clear
                $n++
            }
            if ($n -gt 0) { $res.Changed = $true }
            [pscustomobject]@{ Rows = $n }
        }
        $null = & $unit 'asset metadata retention' {
            # review A MED 3: the full asset metadata past its days (a read of every asset's stored bag) -- never in a run
            # (the data sync's settings, as the run's own step read them; none = the caller gave none: nothing)
            if (-not $Settings -or -not (Get-Command -Name Invoke-SIDataAssetPropertiesPrune -ErrorAction SilentlyContinue)) { return $null }
            $apDays = 3; if ($Settings -and $Settings.PSObject.Properties['AssetPropertiesRetentionDays'] -and [int]$Settings.AssetPropertiesRetentionDays -ge 1) { $apDays = [int]$Settings.AssetPropertiesRetentionDays }
            $x = Invoke-SIDataAssetPropertiesPrune -Invoke $Invoke -RetentionDays $apDays
            # 3.1.83 review round 2: SQL Server refused a removal beside an index build paused between two idle windows -- the rows stay
            if ($x.PSObject.Properties['Paused'] -and $x.Paused) { & $info ("asset data  : the removal stopped beside {0} -- the metadata past retention stays and the next pass goes on with it" -f $x.Paused) }
            [pscustomobject]@{ Rows = [long]$x.MetadataRows }
        }
        $null = & $unit 'summary risk parts' {
            if (-not (Get-Command -Name Invoke-SIDataSummaryRiskParts -ErrorAction SilentlyContinue)) { return $null }
            $bud = 86400; if ($null -ne $siIdleClock.Deadline) { $bud = [int][Math]::Max(60, ($siIdleClock.Deadline - [datetime]::UtcNow).TotalSeconds) }
            $x = Invoke-SIDataSummaryRiskParts -Invoke $Invoke -Log $Log -BudgetSeconds $bud -StopNow $siIdleStopNow
            if ([long]$x.Rows -gt 0) { $res.Changed = $true }
            [pscustomobject]@{ Rows = [long]$x.Rows }
        }
        $null = & $unit 'department backfills' {
            if (-not (Get-Command -Name Invoke-SIDataDepartmentFacetRepair -ErrorAction SilentlyContinue)) { return $null }
            $n = 0L
            $withName = $false; try { $withName = ([int](& $Invoke (Get-SIDataDepartmentNameCheckSql) @{} 'scalar')) -eq 1 } catch { $withName = $false }
            if ($withName) { $n += [long](Invoke-SIDataDepartmentNameBackfill -Invoke $Invoke -Log $Log) }
            $n += [long](Invoke-SIDataDepartmentFacetRepair -Invoke $Invoke -Log $Log)
            if ($n -gt 0) { $res.Changed = $true }
            [pscustomobject]@{ Rows = $n }
        }
        $null = & $unit 'old hashes' {
            # 2026-12-04 (speed batch A item 1): no run makes or reads the finding hashes and working pairs any more -- all of
            # them go, whatever SI_Data_ChangedSet says, in bounded batches under the idle mode's stop rule
            if (-not (Get-Command -Name Clear-SIDataChangedSetLeftovers -ErrorAction SilentlyContinue)) { return $null }
            [pscustomobject]@{ Rows = [long](Clear-SIDataChangedSetLeftovers -Invoke $Invoke -Log $Log -StopNow $siIdleStopNow) }
        }
        $null = & $unit 'summary groups hashes' {
            if (-not (Get-Command -Name Invoke-SIDataSummaryGroupsHashPrune -ErrorAction SilentlyContinue)) { return $null }
            [pscustomobject]@{ Rows = [long](Invoke-SIDataSummaryGroupsHashPrune -Invoke $Invoke -StopNow $siIdleStopNow -Log $Log) }
        }
        $null = & $unit 'task retention' {
            if (-not (Get-Command -Name Invoke-SIRemediationTaskRetentionIdle -ErrorAction SilentlyContinue)) { return $null }
            [pscustomobject]@{ Rows = [long](Invoke-SIRemediationTaskRetentionIdle -Invoke $Invoke -StopNow $siIdleStopNow -Log $Log) }
        }
        $null = & $unit 'linked findings sweep' {
            if (-not (Get-Command -Name Invoke-SIDataFoldSweep -ErrorAction SilentlyContinue)) { return $null }
            [pscustomobject]@{ Rows = [long](Invoke-SIDataFoldSweep -Invoke $Invoke -Log $Log -StopNow $siIdleStopNow) }
        }
        # #1564 (3.1.82) the connector change log rows past their retention that a connector's run left (it removes only as many
        # as it wrote): in the SETTINGS database (review round 2), batch after batch, paced, until none is left or the pass is
        # asked to stop; the run's request (cfg.InstallState 'ConnectorChangeRetention') is answered once none is left
        $null = & $unit 'connector change log retention' {
            $cr = Invoke-SIDataIdleConnectorRetention -Invoke $Invoke -SettingsInvoke $SettingsInvoke -StopNow $siIdleStopNow -Log $Log -DeadlineUtc $siIdleClock.Deadline
            if ($null -eq $cr) { return $null }
            if ([long]$cr.Removed -gt 0) { & $info ("connector   : {0:N0} item change row(s) past their retention removed in idle time{1}" -f [long]$cr.Removed, $(if ($cr.Finished) { '' } else { ' -- more follow in the next idle pass' })) }
            [pscustomobject]@{ Rows = [long]$cr.Removed }
        }
        # the run's request for this clean-up is done once every unit of it ran (a stop leaves the flag: the next pass goes on)
        if (-not (& $stop) -and $siIdleRet -and [bool]$siIdleRet.Done -and -not $res['Skipped'].Count) { $null = Set-SIDataIdleFlag -Invoke $Invoke -Name ([string]$script:SIDataIdle.CleanupFlag) -Clear }
        # review A LOW 7: the walk of the finding states no collection holds (flagged, or once in 24 h) -- its own unit BEFORE the
        # history's migration, so a migration that never finishes in its window can never starve it (bounded by the stop question)
        if (-not (& $stop) -and (Get-Command -Name Invoke-SIDataHistoryOrphanWalkIdle -ErrorAction SilentlyContinue) -and (Get-Command -Name Read-SIDataHistoryMode -ErrorAction SilentlyContinue)) {
            $null = & $unit 'history states' {
                $hm = Read-SIDataHistoryMode -Invoke $Invoke
                if ([string]$hm.Mode -eq 'off') { return $null }
                $w = Invoke-SIDataHistoryOrphanWalkIdle -Invoke $Invoke -StopNow $siIdleStopNow -Log $Log
                [pscustomobject]@{ Rows = [long]$w.States }
            }
        }
        if (-not (& $stop) -and (Get-Command -Name Read-SIDataHistoryMode -ErrorAction SilentlyContinue) -and (Get-Command -Name Invoke-SIDataHistory -ErrorAction SilentlyContinue)) {
            $h = & $unit 'finding history' {
                $hm = Read-SIDataHistoryMode -Invoke $Invoke
                if ([string]$hm.Mode -eq 'off') {
                    # 3.1.69 THE HISTORY OFF (the default): the history an earlier release kept leaves here, in idle time only --
                    # every collection's, in the paced, stoppable batches of the idle retire (served ones stop being served first);
                    # 'progress' keeps the work signal while any is left, the next idle pass goes on
                    if (-not (Get-Command -Name Invoke-SIDataHistoryIdleRetire -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Status = 'off'; Rows = 0L; Written = 0 } }
                    $ir = Invoke-SIDataHistoryIdleRetire -Invoke $Invoke -StopNow $siIdleStopNow -Log $Log -DeadlineUtc $siIdleClock.Deadline -All
                    return [pscustomobject]@{ Status = $(if ([int]$ir.Left -gt 0 -or $ir.Stopped) { 'progress' } else { 'off' }); Rows = [long]$ir.Members; Written = 0; Retired = [int]$ir.Collections; RetireLeft = [int]$ir.Left }
                }
                $one = $null; if (Get-Command -Name Resolve-SIDataHistoryOneModel -ErrorAction SilentlyContinue) { $one = Resolve-SIDataHistoryOneModel -Invoke $Invoke }
                $x = Invoke-SIDataHistory -Invoke $Invoke -Mode ([string]$hm.Mode) -Log $Log -OutsideRun -DeadlineUtc $siIdleClock.Deadline -ShouldStop $ShouldStop -OneModel $one
                $x | Add-Member -NotePropertyName Rows -NotePropertyValue ([long]$x.Written) -Force
                $x
            }
            $res.History = $h
            if ($h -and [string]$h.Status -in @('ok', 'off', 'no-schema')) { $null = Set-SIDataIdleFlag -Invoke $Invoke -Name ([string]$script:SIDataIdle.HistoryFlag) -Clear }
            if ($h -and [long]$h.Written -gt 0) { $res.Changed = $true }
        }

        # ---- the marks: the rebuilt collections' merge marks go; the What changed marks are looked at again ----
        $null = & $unit 'marks' {
            $done = ',' + (($clean | ForEach-Object { [string]$_ }) -join ',') + ','
            $n = [int](& $Invoke (Get-SIDataMergeRebuildClearSql) @{ Done = $done } 'scalar')
            $sp = Update-SIDataChangesSpanMarks -Invoke $Invoke -Log $Log
            if ($n -gt 0) { & $info ("idle        : {0} earlier collection(s) are rebuilt after their merge -- their pages no longer say it is pending" -f $n) }
            [pscustomobject]@{ Rows = [long]$n; Pending = $sp }
        }
        # #1480 the collections this pass built record their build inputs (one model on), as the run's do at its end
        if ($buildSince -and $buildInputs -and (Get-Command -Name Set-SIDataCollectionBuildInputs -ErrorAction SilentlyContinue)) { $null = Set-SIDataCollectionBuildInputs -Invoke $Invoke -Since $buildSince -Current $buildInputs -Log $Log }
        if ($res.Changed) { $null = Set-SIDataIdleViewVersion -Invoke $Invoke }
        $why = & $stop
        if ($why) { $res.Status = 'stopped'; $res.Stopped = $why; & $info ("idle        : stopped -- {0}; the next idle pass goes on where this one stopped" -f $why) }
        else {
            $left = 0; try { $left = [int](& $Invoke (Get-SIDataIdleWorkSql) @{} 'scalar') } catch { $left = 1 }
            # (3.1.82 #1564) a split install: the connector change log's request lives in the SETTINGS database -- asked there too
            if ($left -ne 1 -and $SettingsInvoke) { try { $left = [int](& $SettingsInvoke (Get-SIDataIdleWorkSql) @{} 'scalar') } catch { $left = 1 } }
            $res.Status = $(if ($left -eq 1) { 'progress' } else { 'done' })
            & $info ("idle        : {0}" -f $(if ($left -eq 1) { 'work is still waiting -- the next idle pass goes on' } else { 'nothing waits any more' }))
        }
    } catch {
        $res.Status = 'failed'; $res.Stopped = $_.Exception.Message
        & $warn ("idle        : the idle pass stopped ({0}) -- the next idle pass goes on where it stopped; what the pages show is not affected" -f $_.Exception.Message)
    } finally {
        if ($null -ne $scopeBefore) { Set-SIDataBuildScope -Scope 'all' }
    }
    [pscustomobject]$res
}

function New-SIDataIdleStop {
    <#
        The idle pass's stop question (-ShouldStop): asked before every unit, the database read at most every CheckSeconds --
        a pipeline run that runs or started (cfg.FlowRun), the install's lock taken by an update or a run (cfg.PipelineLock), and
        -- an idle window, never a slice -- a run asked for by a person (cfg.PipelineQueue, manual); release review B: a request
        to stop made since the pass started (-Since, ISO; cfg.InstallState 'DataSyncIdleStop' -- the runner when a new run would
        start, the updater's run gate). Answers the reason, '' = go on. A read that fails = go on (the window's end bounds it).
    #>
    param([Parameter(Mandatory)][scriptblock]$SettingsInvoke, [switch]$Slice, [string]$Since = '')
    $ctx = [pscustomobject]@{ At = [datetime]::MinValue; Why = ''; Invoke = $SettingsInvoke; Slice = [bool]$Slice; Since = $Since; Every = [int]$script:SIDataIdle.CheckSeconds; Sql = (Get-SIDataIdleStopSql) }
    {
        if ($ctx.Why) { return $ctx.Why }
        if (([datetime]::UtcNow - $ctx.At).TotalSeconds -lt $ctx.Every) { return '' }
        $ctx.At = [datetime]::UtcNow
        $w = ''
        try { $w = [string](& $ctx.Invoke $ctx.Sql @{ Slice = $(if ($ctx.Slice) { '1' } else { '0' }); Since = [string]$ctx.Since } 'scalar') } catch { $w = '' }
        if ($w) { $ctx.Why = $w }
        $w
    }.GetNewClosure()
}

function Get-SIDataIdleStopSql {
    <# PURE. The stop question's statement (the settings database): one text, '' = go on. #>
    @'
SET NOCOUNT ON;
DECLARE @w nvarchar(400) = N'';
IF OBJECT_ID(N'cfg.FlowRun') IS NOT NULL AND EXISTS (SELECT 1 FROM cfg.FlowRun WHERE State IN (N'Running', N'Starting', N'Queued'))
    SET @w = N'a pipeline run runs';
IF @w = N'' AND OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL
    SELECT TOP (1) @w = CASE WHEN Holder LIKE N'caj-si-updater:%' THEN N'an update goes first' WHEN FlowRunId IS NOT NULL THEN N'a pipeline run holds the install' ELSE N'' END
    FROM cfg.PipelineLock WHERE LockId = N'install' AND Holder IS NOT NULL AND HeartbeatUtc >= DATEADD(minute, -15, SYSUTCDATETIME());
-- 3.1.70: ANY run request that waits (a person's, the update's, a scheduled start queued while the install was busy) -- the
-- request is never touched here; it stays queued and the next wake-up starts its run
IF @w = N'' AND CONVERT(nvarchar(1), @Slice) <> N'1' AND OBJECT_ID(N'cfg.PipelineQueue') IS NOT NULL AND EXISTS (SELECT 1 FROM cfg.PipelineQueue WHERE State = N'Queued')
    SET @w = N'a run was asked for';
-- release review B: asked to stop since this pass started (the runner: a new run would start; the updater's run gate)
IF @w = N'' AND OBJECT_ID(N'cfg.InstallState') IS NOT NULL AND TRY_CONVERT(datetime2(0), REPLACE(NULLIF(CONVERT(nvarchar(40), @Since), N''), N'Z', N''), 126) IS NOT NULL
    SELECT TOP (1) @w = LEFT(ISNULL(NULLIF(Value, N''), N'asked to stop'), 400) FROM cfg.InstallState
    WHERE Name = N'DataSyncIdleStop' AND UpdatedAt >= TRY_CONVERT(datetime2(0), REPLACE(CONVERT(nvarchar(40), @Since), N'Z', N''), 126);
SELECT @w;
'@
}

function Invoke-SIDataSyncIdleEntry {
    <#
        The data sync job's idle mode, from its entry (engine\pro-data\Invoke-SIDataSync.ps1, after its environment is loaded):
        the pass's state written (started, until), the pass bounded by -Minutes, its phases written as the data sync job's,
        the repairs it made on the audit trail, the state's end written whatever happens. Returns the exit code (0, or 1 when
        the pass failed).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][scriptblock]$SettingsInvoke, $Settings, $Responsibility,
          [int]$Minutes = 60, [switch]$Slice, [scriptblock]$Log, [scriptblock]$Audit)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    # the fallback set (SI_Data_NewestOnly = off): the run builds everything itself -- nothing to do in idle time
    if (Test-SIDataNewestOnlyOff) { & $Log 'INFO' 'idle        : SI_Data_NewestOnly is off -- the run builds every collection and backfill itself; nothing to do in idle time'; return 0 }
    $start = [datetime]::UtcNow
    $deadline = $start.AddMinutes([Math]::Max(1, $Minutes))
    & $Log 'INFO' ("idle        : the data sync works on earlier collections and backfills -- {0}, until {1:HH:mm}Z at the latest" -f $(if ($Slice) { 'a bounded slice after a run (no idle window came in 24 h)' } else { 'an idle window' }), $deadline)
    # release review B: the pass's start on the DATABASE's clock -- a request to stop (cfg.InstallState 'DataSyncIdleStop') counts
    # from it (the stop question and the runner compare the same clock)
    $since = Format-SIDataIdleTime $start
    try { $dbNow = [string](& $SettingsInvoke 'SET NOCOUNT ON; SELECT CONVERT(nvarchar(19), SYSUTCDATETIME(), 126);' @{} 'scalar'); if ($null -ne (ConvertFrom-SIDataIdleTime $dbNow)) { $since = $dbNow.Trim() + 'Z' } } catch { }
    # review B NEW-2 / LOW-7: the units' last measured times and rates and the slices that left them (a unit an earlier slice was
    # stopped inside never fits a slice by its old measure)
    $stats = [pscustomobject]@{ Times = @{}; Rates = @{}; Skips = @{}; Progress = @{} }
    try { $stats = Get-SIDataIdleUnitStats -State (Read-SIDataIdleState -Invoke $SettingsInvoke) } catch { }
    $times = $stats.Times
    $null = Save-SIDataIdleState -Invoke $SettingsInvoke -Set ([ordered]@{ last = $since; until = (Format-SIDataIdleTime $deadline); end = $null; outcome = $null; slice = $(if ($Slice) { 1 } else { 0 }); unit = $null; unitAt = $null; unitRows = $null; unitForced = $null; times = $stats.Times; rates = $stats.Rates; skips = $stats.Skips; progress = $stats.Progress })
    $phaseWrite = Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue
    $phase = { param([string]$Name, [double]$Seconds, [long]$Rows) & $Log 'INFO' ("timing      : {0} -- {1:N1} s{2}" -f $Name, $Seconds, $(if ($Rows -ge 0) { (', {0:N0} row(s)' -f $Rows) } else { '' })); if ($phaseWrite) { $null = & $phaseWrite -Invoke $SettingsInvoke -Job 'asset-datasync' -Phase $Name -Seconds $Seconds -Rows $Rows } }.GetNewClosure()
    $r = $null
    try {
        $r = Invoke-SIDataSyncIdle -Invoke $Invoke -SettingsInvoke $SettingsInvoke -Settings $Settings -Responsibility $Responsibility -DeadlineUtc $deadline -ShouldStop (New-SIDataIdleStop -SettingsInvoke $SettingsInvoke -Slice:$Slice -Since $since) -Phase $phase -Log $Log -Slice:$Slice -UnitSeconds $times -UnitStats $stats
        if ($Audit -and $r.ReportNames -and [long]$r.ReportNames.Findings -gt 0) { try { & $Audit 'report-names' $r.ReportNames } catch { & $Log 'WARN' ("audit     : the report names' repair was not recorded ({0})" -f $_.Exception.Message) } }
    } finally {
        $out = $(if ($r) { [string]$r.Status } else { 'failed' })
        # the units' times and rates: this pass's measurements over the ones before; the slices that left a unit counted (a unit
        # that ran starts again from 0); the unit mark cleared
        $stats = Update-SIDataIdleUnitStats -Stats $stats -Result $r
        $times = $stats.Times
        $null = Save-SIDataIdleState -Invoke $SettingsInvoke -Set ([ordered]@{ end = (Format-SIDataIdleTime ([datetime]::UtcNow)); outcome = $out; unit = $null; unitAt = $null; unitRows = $null; unitForced = $null; times = $stats.Times; rates = $stats.Rates; skips = $stats.Skips; progress = $stats.Progress })
    }
    $(if ($r -and [string]$r.Status -eq 'failed') { 1 } else { 0 })
}
