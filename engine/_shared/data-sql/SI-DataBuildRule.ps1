#Requires -Version 5.1
<#
    SecurityInsight Pro -- #1226 THE BUILD RULE (SCALE-3 A, owner 2026-11-12: "a failed / stopped / partial collection is never
    built"): which collections a build step may build. ONE definition, loaded by the data sync (through SI-DataSql.ps1) and by
    the update's own key-figures step (setup\Invoke-SIContainerUpdate.ps1, 9i) -- so both build exactly the same collections.
    No module, no other file needed. PS 5.1 safe.
#>

# which of the rule's parts the database can carry (Set-SIDataBuildReady, once per process); none = every complete collection
# is built, as before
$script:SIDataBuildTrustReady = $false
$script:SIDataBuildViewsReady = $false
$script:SIDataBuildRetiredReady = $false

function Get-SIDataBuildReadySql {
    <# What the build rule can read, as ONE number (a seam that answers one value per statement is enough): 1 = the verdict
       table sidata.CollectionTrust, 2 = the mark sidata.Collection.ViewsReadyAt, 4 = the retention mark
       sidata.Collection.RetiredAt -- added up. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.CollectionTrust') IS NOT NULL THEN 1 ELSE 0 END + CASE WHEN COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NOT NULL THEN 2 ELSE 0 END + CASE WHEN COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN 4 ELSE 0 END"
}

function Set-SIDataBuildReady {
    <# The build rule's parts in force for this process (Get-SIDataBuildFilter). -Answer: Get-SIDataBuildReadySql's number
       (anything else = the rule off). #>
    param($Answer)
    $n = 0; if ($null -ne $Answer -and $Answer -isnot [System.DBNull]) { [void][int]::TryParse(([string]$Answer).Trim(), [ref]$n) }
    if ($n -lt 0 -or $n -gt 7) { $n = 0 }
    $script:SIDataBuildTrustReady = [bool]($n -band 1)
    $script:SIDataBuildViewsReady = [bool]($n -band 2)
    $script:SIDataBuildRetiredReady = [bool]($n -band 4)
}

function Get-SIDataBuildFilter {
    <#
        #1226 ONLY A TRUSTED, CURRENT COLLECTION IS BUILT (SCALE-3 A): the text every build step's "which collections are
        pending" query appends (the views' data, the departments, the counted twins, the context, the summaries, the
        aggregates, the remediations, the key figures -- in the data sync and in the update) -- never the readers of what is
        shown or sent. A collection is NOT built
          (1) when its own verdict (sidata.CollectionTrust, written by Risk Analysis with it) says it is not trusted -- a run
              that did not finish its steps or was built on partial source data; it is pruned by the retention;
          (2) when it was never built (no view showed it: ViewsReadyAt empty) and a NEWER trusted complete collection of its
              kind exists (not retired) -- the collection of a stopped run beside the newer one (the "two collections in one
              run" of 2026-11-12, 34,261 s of views at a large install); no page could ever show it.
        A database without the verdict table / the mark: that part is off (every complete collection is built, as before).
        3.1.66 THE BUILD SCOPE (Set-SIDataBuildScope): 'newest' (the run) adds "and no newer trusted complete collection of its
        kind" -- the run builds the newest collection only; 'one' adds "and it is collection N" (the data sync's idle mode, one
        collection at a time); 'all' (the default) adds nothing.
        -Alias: the outer alias of sidata.Collection ('' = the table itself, unaliased).
    #>
    param([string]$Alias = '')
    $o = if ($Alias) { $Alias.TrimEnd('.') } else { 'sidata.Collection' }
    $out = ''
    $untrusted = { param($a) "EXISTS (SELECT 1 FROM sidata.CollectionTrust AS bt WHERE bt.CollectionTime = $a.CollectionTime AND bt.Grain = $a.Kind AND bt.Trusted = 0)" }
    if ($script:SIDataBuildTrustReady) { $out += ' AND NOT ' + (& $untrusted $o) }
    $newerTrusted = Get-SIDataNewerTrustedSql -Alias $o
    if ($script:SIDataBuildViewsReady) {
        $out += " AND NOT ($o.ViewsReadyAt IS NULL AND $newerTrusted)"
    }
    $out + (Get-SIDataBuildScopeFilter -Alias $o -NewerTrusted $newerTrusted)
}

# ---------------------------------------------------------------------------------------------------------------------
#  3.1.66 S0-7 (consensus plan, owner 2026-12-01 "stability is core") THE RUN BUILDS THE NEWEST COLLECTION ONLY. Every build
#  step's "which collections are pending" query appends Get-SIDataBuildFilter -- so the data sync sets the scope 'newest' at its
#  start: the views' data, the departments, the counted twins, the per-collection summaries, What changed (the newest pair),
#  the pivots, the prepared context, the fold, the Summary groupings, the remediations and the key figures are built for the
#  newest trusted complete collection only. An OLDER collection that is pending (an asset merge cleared its marks, a release
#  added a read model, a backfill) keeps its published state and is built by the data sync's IDLE MODE (SI-DataSyncIdle.ps1),
#  one collection at a time, oldest first: scope 'one'. Every other caller (the update's key figures, the tests) keeps 'all'.
#  Per process, as the rule's parts above.
# ---------------------------------------------------------------------------------------------------------------------
$script:SIDataBuildScope = 'all'
$script:SIDataBuildScopeId = 0

function Get-SIDataNewerTrustedSql {
    <# "A NEWER trusted complete collection of its kind exists (not retired)" for alias -Alias (sidata.Collection or its outer
       alias) -- the rule's parts the database carries (Set-SIDataBuildReady). An OLDER collection is one for which it holds. #>
    param([Parameter(Mandatory)][string]$Alias)
    $o = $Alias.TrimEnd('.')
    $t = "EXISTS (SELECT 1 FROM sidata.Collection AS bn WHERE bn.Kind = $o.Kind AND bn.Status = N'Complete' AND bn.CollectionTime > $o.CollectionTime"
    if ($script:SIDataBuildRetiredReady) { $t += ' AND bn.RetiredAt IS NULL' }
    if ($script:SIDataBuildTrustReady) { $t += ' AND NOT EXISTS (SELECT 1 FROM sidata.CollectionTrust AS bt WHERE bt.CollectionTime = bn.CollectionTime AND bt.Grain = bn.Kind AND bt.Trusted = 0)' }
    $t + ')'
}

function Set-SIDataBuildScope {
    <# The build scope for this process: 'all' (as before), 'newest' (the run), 'one' with -CollectionId (the idle mode). #>
    param([ValidateSet('all', 'newest', 'one')][string]$Scope = 'all', [long]$CollectionId = 0)
    if ($Scope -eq 'one' -and $CollectionId -le 0) { throw 'the build scope ''one'' needs -CollectionId' }
    $script:SIDataBuildScope = $Scope
    $script:SIDataBuildScopeId = $(if ($Scope -eq 'one') { $CollectionId } else { 0 })
}

function Get-SIDataBuildScope {
    <# The build scope in force: 'all' | 'newest' | 'one'. #>
    $script:SIDataBuildScope
}

function Get-SIDataBuildScopeFilter {
    <# PURE (but for the scope in force). The text the scope adds for alias -Alias: '' for 'all'; for 'newest' "and no newer
       trusted complete collection of its kind" (-NewerTrusted: Get-SIDataBuildFilter's own subquery); for 'one' the collection id. #>
    param([Parameter(Mandatory)][string]$Alias, [Parameter(Mandatory)][string]$NewerTrusted)
    switch ($script:SIDataBuildScope) {
        'newest' { return " AND NOT $NewerTrusted" }
        'one'    { return (' AND {0}.CollectionId = {1}' -f $Alias, [long]$script:SIDataBuildScopeId) }
        default  { return '' }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  #1488 A STOPPED RUN'S COLLECTION IS NEVER BUILT (owner 2026-11-12: "a failed / stopped / partial collection is never
#  built"; a stopped run is NOT trusted -- this overrides the finish of a stopped run's collection of 2026-10-16, #725).
#  Risk Analysis writes a collection's verdict when IT ends, so a run cancelled, stopped or failed AFTER that (during the
#  data sync, or between the verdict and the collection's mark) left a collection recorded trusted. The data sync judges
#  every collection that was never shown (ViewsReadyAt empty) by the pipeline's own record of the run its Risk Analysis
#  step ran in (cfg.FlowRun / cfg.FlowStepRun, the settings database): a run that ENDED Cancelled or Stopped (a deliberate
#  stop), or Failed with its Risk Analysis step not ended Success, and that no later run continues (a re-run, stage run or
#  step run started to finish it, running or succeeded) makes the collection NOT trusted (sidata.CollectionTrust Trusted = 0
#  with the reason) -- the build rule above then leaves it out of every build step, data out never sends it and the
#  retention removes it. A collection that is shown is never judged again; the run that is running is never judged.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataStoppedRunCandidatesSql {
    <# READS ONLY (the data database). The Detailed collections never shown (ViewsReadyAt empty), not retired, not already
       recorded untrusted -- their CollectionTime, oldest first. No rows on a database without the verdict table or the mark. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionTrust') IS NULL OR COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NULL
BEGIN SELECT TOP (0) CAST(NULL AS datetime2(3)) AS CollectionTime; RETURN; END
DECLARE @sql nvarchar(max) = N'SELECT c.CollectionTime FROM sidata.Collection AS c WHERE c.Kind = N''Detailed'' AND c.ViewsReadyAt IS NULL'
    + CASE WHEN COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN N' AND c.RetiredAt IS NULL' ELSE N'' END
    + N' AND NOT EXISTS (SELECT 1 FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = c.CollectionTime AND t.Grain = N''Detailed'' AND t.Trusted = 0) ORDER BY c.CollectionTime;';
EXEC sp_executesql @sql;
'@
}

function Get-SIDataStoppedRunSql {
    <#
        READS ONLY (the settings database). -@Times: a JSON array of CollectionTimes ('yyyy-MM-ddTHH:mm:ss.fff', UTC). For each,
        the pipeline run its Risk Analysis Detailed step ran in (the step that started at most a minute after the time and had
        not ended more than a minute before it, in a RUN that was alive at the time -- never an older run's step left open; a
        step this run did not run -- 'before-rerun' -- is never the one; either job name) -- answered ONLY when that run ENDED
        Cancelled or Stopped (a deliberate stop), or ended Failed AND its Risk Analysis step itself did not end Success (a run
        that failed later -- a source dropout, the data sync -- keeps a good collection), and no later run of the same pipeline
        CONTINUES it: a run started to finish it (a re-run from a later step, a stage run, a step run -- no Risk Analysis
        Detailed step of its own, or one 'before-rerun') that holds the data sync, is running or succeeded (a continuing run
        that was itself stopped or failed does not count: the last link of the chain decides), with no Risk Analysis run in
        any run since. Job names are matched by their ending. A database without the pipeline's tables answers no rows. A
        lock wait ends after 15 s (the caller then says so).
    #>
    @'
SET NOCOUNT ON; SET LOCK_TIMEOUT 15000;
IF OBJECT_ID(N'cfg.FlowRun') IS NULL OR OBJECT_ID(N'cfg.FlowStepRun') IS NULL
BEGIN SELECT TOP (0) CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS nvarchar(16)) AS State, CAST(NULL AS datetime2(0)) AS EndedUtc, CAST(NULL AS nvarchar(64)) AS FlowRunId, CAST(NULL AS nvarchar(16)) AS StepState; RETURN; END
SELECT x.T AS CollectionTime, r.State, r.EndedUtc, r.FlowRunId, s.StepState
FROM (SELECT DISTINCT CONVERT(datetime2(3), [value], 126) AS T FROM OPENJSON(@Times)) AS x
CROSS APPLY (SELECT TOP (1) s.FlowRunId, s.State AS StepState FROM cfg.FlowStepRun AS s JOIN cfg.FlowRun AS rr ON rr.FlowRunId = s.FlowRunId
             WHERE s.Job LIKE N'%risk-analysis-detailed'
               AND s.StartedUtc IS NOT NULL AND ISNULL(s.ErrorClass, N'') <> N'before-rerun'
               AND s.StartedUtc <= DATEADD(second, 60, x.T) AND (s.EndedUtc IS NULL OR s.EndedUtc >= DATEADD(second, -60, x.T))
               -- the RUN was alive when the collection was made (never an older run's step left open)
               AND rr.StartedUtc <= DATEADD(second, 60, x.T) AND (rr.EndedUtc IS NULL OR rr.EndedUtc >= DATEADD(second, -60, x.T))
             ORDER BY s.StartedUtc DESC) AS s
JOIN cfg.FlowRun AS r ON r.FlowRunId = s.FlowRunId
-- a deliberate stop (Cancelled / Stopped) always; a FAILED run only when its Risk Analysis step itself did not end Success
-- (a run that failed later -- a source dropout, the data sync -- keeps a good collection)
WHERE (r.State IN (N'Cancelled', N'Stopped') OR (r.State = N'Failed' AND ISNULL(s.StepState, N'') <> N'Success'))
  -- a later run that CONTINUES this one keeps it: a run started to finish it -- a re-run from a later step, a stage run, a
  -- step run (it runs no Risk Analysis Detailed step of its own: none, or 'before-rerun') -- that holds the data sync, is
  -- running or succeeded (a continuing run that itself was stopped or failed does not keep it: the last link decides), and
  -- with no Risk Analysis run in any run since this one. Job names matched by their ending (an install's 'caj-si-' prefix).
  AND NOT EXISTS (
      SELECT 1 FROM cfg.FlowRun AS r2
      WHERE r2.FlowId = r.FlowId AND r2.StartedUtc > r.StartedUtc AND r2.State IN (N'Running', N'Succeeded')
        AND EXISTS (SELECT 1 FROM cfg.FlowStepRun AS d2 WHERE d2.FlowRunId = r2.FlowRunId AND d2.Job LIKE N'%asset-datasync'
                      AND ISNULL(d2.ErrorClass, N'') <> N'before-rerun' AND d2.State NOT IN (N'Disabled', N'Skipped'))
        AND NOT EXISTS (SELECT 1 FROM cfg.FlowStepRun AS a2 WHERE a2.FlowRunId = r2.FlowRunId AND a2.Job LIKE N'%risk-analysis-detailed'
                          AND ISNULL(a2.ErrorClass, N'') <> N'before-rerun')
        AND NOT EXISTS (SELECT 1 FROM cfg.FlowRun AS r3 JOIN cfg.FlowStepRun AS s3 ON s3.FlowRunId = r3.FlowRunId
                        WHERE r3.FlowId = r.FlowId AND r3.StartedUtc > r.StartedUtc AND r3.StartedUtc < r2.StartedUtc
                          AND s3.Job LIKE N'%risk-analysis-detailed'
                          AND s3.StartedUtc IS NOT NULL AND ISNULL(s3.ErrorClass, N'') <> N'before-rerun'))
ORDER BY x.T;
'@
}

function Get-SIDataStoppedRunTrustWriteSql {
    <# The data database: collection @CollectionTime (Detailed) recorded NOT trusted with @Why -- only while it is still never
       shown (ViewsReadyAt empty). Answers 1 when recorded, 0 when not (shown meanwhile, or no verdict table). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionTrust') IS NULL OR COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @t datetime2(3) = CONVERT(datetime2(3), @CollectionTime, 126);
DECLARE @open int = 0;
EXEC sp_executesql N'SELECT @o = COUNT(*) FROM sidata.Collection WHERE Kind = N''Detailed'' AND CollectionTime = @t AND ViewsReadyAt IS NULL', N'@t datetime2(3), @o int OUTPUT', @t = @t, @o = @open OUTPUT;
IF @open = 0 BEGIN SELECT 0; RETURN; END
UPDATE sidata.CollectionTrust SET Trusted = 0, Why = NULLIF(LEFT(@Why, 2000), N''), WrittenUtc = SYSUTCDATETIME() WHERE CollectionTime = @t AND Grain = N'Detailed';
IF @@ROWCOUNT = 0 INSERT sidata.CollectionTrust (CollectionTime, Grain, Trusted, Why) VALUES (@t, N'Detailed', 0, NULLIF(LEFT(@Why, 2000), N''));
SELECT 1;
'@
}

function Format-SIDataStoppedRunWhy {
    <# PURE. The reason stored with the verdict and said in the log, in plain words. #>
    param([string]$State, $EndedUtc)
    $at = ''
    if ($null -ne $EndedUtc -and $EndedUtc -isnot [System.DBNull]) { try { $at = ' at ' + ([datetime]$EndedUtc).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } catch { $at = '' } }
    switch ($State) {
        'Cancelled' { return ('its run was cancelled{0} before it finished every step' -f $at) }
        'Stopped'   { return ('its run was stopped{0} before it finished every step' -f $at) }
        default     { return ('its run failed{0} and its Risk Analysis step did not finish' -f $at) }
    }
}

function Set-SIDataStoppedRunTrust {
    <#
        #1488 (see above): the data sync, before anything is loaded or built. -Invoke: the data database; -SettingsInvoke: the
        settings database (cfg.FlowRun / FlowStepRun; the same seam when they are one). Each collection judged gets ONE WARN
        line. -DryRun: said, nothing written. NEVER THROWS: a read or write that fails is one WARN line and nothing more is
        recorded -- ReadOk is then $false, and the data sync does NOT finish a stopped run's collection this run (never
        blind). Returns @{ ReadOk; Recorded = @(@{ CollectionTime; State; Why }) }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$SettingsInvoke, [switch]$DryRun, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    if (-not $SettingsInvoke) { $SettingsInvoke = $Invoke }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $res = [pscustomobject]@{ ReadOk = $true; Recorded = @() }
    $rec = New-Object System.Collections.Generic.List[object]
    try {
        $raw = & $Invoke (Get-SIDataStoppedRunCandidatesSql) @{} 'reader'
        $times = @(@($raw) | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['CollectionTime'] -and $_['CollectionTime'] -isnot [System.DBNull] } |
                   ForEach-Object { ([datetime]$_['CollectionTime']).ToString('yyyy-MM-ddTHH:mm:ss.fff', $inv) })
        if ($times.Count -eq 0) { return $res }
        $json = ConvertTo-Json -InputObject @($times) -Compress
        $sRaw = & $SettingsInvoke (Get-SIDataStoppedRunSql) @{ Times = $json } 'reader'
        $hits = @(@($sRaw) | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['CollectionTime'] -and $_['CollectionTime'] -isnot [System.DBNull] })
        foreach ($h in $hits) {
            $ct = [datetime]$h['CollectionTime']
            $why = Format-SIDataStoppedRunWhy -State ([string]$h['State']) -EndedUtc $h['EndedUtc']
            if ($DryRun) {
                & $Log 'INFO' ("collections : the collection of {0} UTC would not be built -- {1}; nothing is written (dry run)" -f $ct.ToString('yyyy-MM-dd HH:mm:ss', $inv), $why)
                continue
            }
            $done = [string](& $Invoke (Get-SIDataStoppedRunTrustWriteSql) @{ CollectionTime = $ct.ToString('yyyy-MM-ddTHH:mm:ss.fff', $inv); Why = $why } 'scalar')
            if ($done -ne '1') { continue }
            & $Log 'WARN' ("collections : the collection of {0} UTC is not built, shown or sent -- {1}; the retention removes it" -f $ct.ToString('yyyy-MM-dd HH:mm:ss', $inv), $why)
            $rec.Add([pscustomobject]@{ CollectionTime = $ct; State = [string]$h['State']; Why = $why })
        }
    } catch {
        $res.ReadOk = $false
        & $Log 'WARN' ("collections : whether a collection's run was stopped before it finished could not be read ({0}) -- this run builds by the collections' own verdicts only and finishes no stopped run's collection; the next run checks again" -f $_.Exception.Message)
    }
    $res.Recorded = $rec.ToArray()
    $res
}
