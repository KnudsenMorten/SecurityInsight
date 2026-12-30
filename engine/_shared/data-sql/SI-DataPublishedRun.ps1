#Requires -Version 5.1
<#
    SecurityInsight Pro -- ONE TRUSTED RUN (owner 2026-10-19: "it is a big problem that we have a mix of old and new data,
    so trust is broken to the solution. we need the views to use last know good run, where we can trust it apart all" /
    "and not show some parts from recent run and some from last known good run").

    Every view of the web app reads ONE run per install: the PUBLISHED run (sidata.PublishedRun 'current',
    sql/si-data-schema.sql "ONE TRUSTED RUN"). The pointer moves ONLY here, and only when the run is trusted:
      * 3.1.88 (#1650, owner 2026-12-09, his choice "a": "Publish as soon as the data sync step succeeds, if every earlier
        step of that run succeeded -- pages show the new data hours earlier; the mail and verification no longer hold it
        back; if the run fails later, that failure is still recorded"): AS SOON AS THE DATA SYNC STEP SUCCEEDS in a run of
        the WHOLE pipeline whose every earlier step succeeded or is switched off (Get-SIDataPublishEarlyEligibility, PURE),
        the runner publishes it (Invoke-SIDataPublishRun -Early) -- the same database checks; the daily mail and the
        verification service no longer hold it back. The run's END then does not publish it again; a run that fails, is
        stopped or is cancelled after it keeps the pointer and its 'refused' row says why (the banner).
      * at the END of a run (Get-SIDataPublishEligibility, PURE): a run of the WHOLE pipeline (not one stage or one step)
        that ended Succeeded, in which every step that was not switched off succeeded -- the data sync and the verification
        service included. A re-run from a step counts as the whole run it finishes when every step it skipped succeeded in
        the run before it (owner 2026-10-23); its collection is then looked for from that run's start. A run that failed, was
        stopped, was cancelled, or went on after a failed step never publishes at its end: the previous trusted run (or the
        one this run published when its data sync succeeded) stays what every view shows.
      * the data (the database's own procedure sidata.PublishedRunSet, one transaction): the run's own Risk Analysis
        collection is complete and not empty, its view data and day totals are written, it is not partial, the run wrote
        the executive view of every Risk Analysis grain it ran, its summary is loaded whole, and it built the merged
        assets. What is not met is answered in plain words and kept as the 'refused' row.
    PARTIAL (a report of the run fell back to an earlier result -- sidata.CollectionPartial / CollectionReportCarry):
    SI_Pro_PublishPartialRun, OFF by default (the owner: no mixing) -- such a run does not publish.
    #1746 OWNER DECISION 2026-12-19 (verbatim: "when we excempt reports then run must be trusted"): a run whose ONLY
    shortfall is named Risk Analysis reports that are not complete (out of memory, slices that could not be read, a report
    that failed -- also one with NO earlier complete result) IS the trusted run: the database decides it
    (sidata.CollectionHeldOnly) and publishes it, not partial, the reports named in the note; such a report shows its last
    complete result, or no rows ("no result yet"), and closes nothing. This replaced, for that case only, #901 / #1323 (only a
    deliberate hold published) and the 23 Nov rule (a report with no earlier complete result kept the run unpublished).
    SI_Pro_PublishPartialRun is unchanged and still decides every OTHER partial cause.
    On an install whose jobs run on their own schedules (no pipeline runs), each wake-up of the pipeline runner publishes
    the newest complete collection newer than the published one (Source 'schedules').
    Never throws and never fails the run: a publish that cannot be made is said, and the views keep the trusted run.
    PS 5.1 safe.
#>

Set-StrictMode -Off

function Test-SIPublishPartialRun {
    <# PURE. The setting SI_Pro_PublishPartialRun: OFF unless it is set to true / 1 / yes / on (then a run in which a report
       fell back to an earlier result is published, marked partial). #>
    param($Value = $global:SI_Pro_PublishPartialRun)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return [bool]$Value }
    ([string]$Value).Trim().Trim('$') -match '^(?i)(true|1|yes|on)$'
}

function Test-SIDataPublishWholeRun {
    <# PURE. A run of the whole pipeline (not one stage, one step or a re-run from a step). #>
    param([Parameter(Mandatory)]$State)
    $scope = if ($State.PSObject.Properties['Scope'] -and $State.Scope) { [string]$State.Scope } else { 'pipeline' }
    ($scope -eq 'pipeline') -and -not ($State.PSObject.Properties['FromStep'] -and [string]$State.FromStep)
}

function Get-SIDataPublishContinuedSteps {
    <#
        PURE. A re-run from a step FINISHES the run before it (owner 2026-10-23: a re-run whose earlier run had every step
        before it succeed is one whole run -- live: the data sync re-run at the largest install succeeded, the web app stayed
        on a collection three days old). -State: the re-run's record; -Previous: the run record that was the last one when the
        re-run was asked for (the run it continues). The steps the re-run skipped ('before-rerun') are taken from that run;
        each must have succeeded there (or be switched off). Only one level: a re-run of a re-run is not continued.
        Returns @{ Ok; Why; Steps (the whole run's steps); StartedUtc (the earlier run's start); ContinuesRunId }.
    #>
    param([Parameter(Mandatory)]$State, $Previous)
    $no = { param($why) [pscustomobject]@{ Ok = $false; Why = ('a re-run from a step is not a whole run ({0})' -f $why); Steps = @(); StartedUtc = $null; ContinuesRunId = '' } }
    if (-not $Previous -or -not [string]$Previous.FlowRunId) { return (& $no 'the run it continues is not known') }
    if ([string]$Previous.FlowRunId -eq [string]$State.FlowRunId) { return (& $no 'the run it continues is not known') }
    $pScope = if ($Previous.PSObject.Properties['Scope'] -and $Previous.Scope) { [string]$Previous.Scope } else { 'pipeline' }
    if ($pScope -ne 'pipeline' -or ($Previous.PSObject.Properties['FromStep'] -and [string]$Previous.FromStep)) { return (& $no 'the run before it was not a run of the whole pipeline') }
    if (-not $Previous.StartedUtc -or -not $Previous.EndedUtc) { return (& $no 'the run before it did not end') }
    if ($State.StartedUtc -and ([datetime]$Previous.StartedUtc).ToUniversalTime() -ge ([datetime]$State.StartedUtc).ToUniversalTime()) { return (& $no 'the run before it started after it') }
    $prevSteps = @{}
    foreach ($p in @($Previous.Steps | Where-Object { $_ })) { $prevSteps[(Get-SIJobFlowKey ([string]$p.Job))] = $p }
    $steps = New-Object System.Collections.ArrayList
    foreach ($s in @($State.Steps | Where-Object { $_ })) {
        if ([string]$s.ErrorClass -ne 'before-rerun') { [void]$steps.Add($s); continue }
        $k = Get-SIJobFlowKey ([string]$s.Job)
        $p = $prevSteps[$k]
        if (-not $p) { return (& $no ('step {0} is not in the run before it' -f $k)) }
        if ([string]$p.State -notin @('Success', 'Disabled')) { return (& $no ('step {0} did not succeed in the run before it ({1})' -f $k, ([string]$p.State).ToLowerInvariant())) }
        [void]$steps.Add($p)
    }
    [pscustomobject]@{ Ok = $true; Why = ''; Steps = @($steps); StartedUtc = $Previous.StartedUtc; ContinuesRunId = [string]$Previous.FlowRunId }
}

function Get-SIDataPublishEligibility {
    <#
        PURE. May this ended pipeline run publish? -State: the run record Invoke-SIJobFlow answered. -Map: Get-SIJobFlowMap.
        -Previous: the last run record when this run was asked for (a re-run from a step continues it).
        Returns @{ Eligible; Why; Grains ('Detailed,Summary' -- the Risk Analysis grains whose step ran); NeedCiBuild;
        StartedUtc (a re-run that continues a run: that run's start -- the window of the run's own collection; else $null);
        ContinuesRunId }.
        Eligible only for a run of the whole pipeline -- or a re-run from a step that finishes the run before it
        (Get-SIDataPublishContinuedSteps) -- that ended Succeeded, with every step Success or switched off (Disabled), and with
        the data sync and the verification service among the steps that succeeded.
    #>
    param([Parameter(Mandatory)]$State, $Map, $Previous)
    $no = { param($why) [pscustomobject]@{ Eligible = $false; Why = $why; Grains = ''; NeedCiBuild = $false; StartedUtc = $null; ContinuesRunId = '' } }
    $scope = if ($State.PSObject.Properties['Scope'] -and $State.Scope) { [string]$State.Scope } else { 'pipeline' }
    # #1738: the runner writes a re-run from a step with Scope 'from-step' (New-SIJobFlowRunState) -- it is judged by the rule of
    # a continued run below (Get-SIDataPublishContinuedSteps), never refused for its scope (refused here, no re-run was ever shown)
    $rerun = $scope -eq 'from-step' -and $State.PSObject.Properties['FromStep'] -and [string]$State.FromStep
    if ($scope -ne 'pipeline' -and -not $rerun) { return (& $no ('a run of one {0} is not a whole run' -f $(if ($scope -eq 'from-step') { 'part of the pipeline' } else { $scope }))) }
    if ([string]$State.State -ne 'Succeeded') {
        # the job that failed is named: people read this sentence as the reason why they see an older run
        $why = @($State.Steps | Where-Object { $_ -and [string]$_.State -in @('Failed', 'TimedOut', 'Interrupted') } | ForEach-Object { Get-SIJobFlowKey ([string]$_.Job) } | Select-Object -Unique)
        return (& $no ('the run ended {0}{1}' -f ([string]$State.State).ToLowerInvariant(), $(if ($why.Count) { ': {0} did not succeed' -f ($why -join ', ') } else { '' })))
    }
    $steps = @($State.Steps | Where-Object { $_ })
    $from = $null; $contId = ''
    if ($State.PSObject.Properties['FromStep'] -and [string]$State.FromStep) {
        $cont = Get-SIDataPublishContinuedSteps -State $State -Previous $Previous
        if (-not $cont.Ok) { return (& $no $cont.Why) }
        $steps = @($cont.Steps); $from = $cont.StartedUtc; $contId = $cont.ContinuesRunId
    }
    $bad = @($steps | Where-Object { [string]$_.State -notin @('Success', 'Disabled') })
    if ($bad.Count) { return (& $no ('step {0} did not succeed ({1})' -f (Get-SIJobFlowKey ([string]$bad[0].Job)), ([string]$bad[0].State).ToLowerInvariant())) }
    $ok = @($steps | Where-Object { [string]$_.State -eq 'Success' } | ForEach-Object { Get-SIJobFlowKey ([string]$_.Job) })
    foreach ($must in 'risk-analysis-detailed', 'asset-datasync', 'verification') {
        if ($ok -notcontains $must) { return (& $no ('step {0} did not run in this run' -f $must)) }
    }
    $grains = @('Detailed')
    if ($ok -contains 'risk-analysis') { $grains += 'Summary' }
    $ci = $false
    # the build of the merged assets: the map's 'assetBuild' step, when it ran in this run (no map = not asked)
    if ($Map -and $Map.Jobs) { foreach ($k in $ok) { if ($Map.Jobs.Contains($k) -and [bool]$Map.Jobs[$k].AssetBuild) { $ci = $true } } }
    [pscustomobject]@{ Eligible = $true; Why = ''; Grains = ($grains -join ','); NeedCiBuild = $ci; StartedUtc = $from; ContinuesRunId = $contId }
}

function Get-SIDataPublishEarlyEligibility {
    <#
        PURE. 3.1.88 (#1650, owner 2026-12-09 "a"): may this run publish NOW, while it is still going -- its data sync step has
        succeeded? -State: the run record as the runner holds it (Steps in their order, each State). -Map: Get-SIJobFlowMap.
        Eligible only for a run of the WHOLE pipeline (Scope pipeline, not a re-run from a step) in which:
          * the data sync step (asset-datasync) has ended Success, and Risk Analysis Detailed (risk-analysis-detailed) too;
          * EVERY step placed before the data sync (by Order) has ended Success or is switched off (Disabled) -- one still
            running is not yet (asked again when it ends), one that failed, was held, skipped or interrupted never.
        Steps after the data sync (the daily mail, the verification service) are not asked. Returns the same shape as
        Get-SIDataPublishEligibility: @{ Eligible; Why; Grains; NeedCiBuild; StartedUtc ($null); ContinuesRunId (''); Later }
        -- Later = $true when it may become eligible later in this run (an earlier step still runs, the data sync not ended).
        -FindingsReady (SI_Data_ShowFindingsFirst): the data sync step still RUNS and has said its findings are stored
        (SI-DataFindingsFirst.ps1) -- that stands for its success; every other rule is the same.
    #>
    param([Parameter(Mandatory)]$State, $Map, [switch]$FindingsReady)
    $no = { param($why, $later) [pscustomobject]@{ Eligible = $false; Why = $why; Grains = ''; NeedCiBuild = $false; StartedUtc = $null; ContinuesRunId = ''; Later = [bool]$later } }
    $scope = if ($State.PSObject.Properties['Scope'] -and $State.Scope) { [string]$State.Scope } else { 'pipeline' }
    if ($scope -ne 'pipeline') { return (& $no 'not a run of the whole pipeline' $false) }
    if ($State.PSObject.Properties['FromStep'] -and [string]$State.FromStep) { return (& $no 'a re-run from a step publishes at its end only' $false) }
    # (review of 3.1.88) FAIL CLOSED: without the job map the asset build of this run cannot be named, so its check would be
    # left out -- not yet (asked again at the next step's end; the run's end publishes as before)
    if (-not $Map -or -not $Map.Jobs) { return (& $no 'the job map could not be read' $true) }
    $steps = @($State.Steps | Where-Object { $_ } | Sort-Object { [int]$_.Order })
    $ds = @($steps | Where-Object { (Get-SIJobFlowKey ([string]$_.Job)) -eq 'asset-datasync' } | Select-Object -First 1)
    if (-not $ds.Count) { return (& $no 'the run has no data sync step' $false) }
    $dsReady = $FindingsReady -and [string]$ds[0].State -eq 'Running'
    if (-not $dsReady -and [string]$ds[0].State -ne 'Success') { return (& $no 'the data sync step has not succeeded' ([string]$ds[0].State -in @('', 'Waiting', 'Pending', 'Starting', 'Running'))) }
    $dsOrder = [int]$ds[0].Order
    $before = @($steps | Where-Object { [int]$_.Order -lt $dsOrder })
    $open = @($before | Where-Object { [string]$_.State -in @('', 'Waiting', 'Pending', 'Starting', 'Running') })
    if ($open.Count) { return (& $no ('step {0} before the data sync has not ended' -f (Get-SIJobFlowKey ([string]$open[0].Job))) $true) }
    $bad = @($before | Where-Object { [string]$_.State -notin @('Success', 'Disabled') })
    if ($bad.Count) { return (& $no ('step {0} did not succeed ({1})' -f (Get-SIJobFlowKey ([string]$bad[0].Job)), ([string]$bad[0].State).ToLowerInvariant()) $false) }
    $ok = @(@($before) + @($ds) | Where-Object { [string]$_.State -eq 'Success' } | ForEach-Object { Get-SIJobFlowKey ([string]$_.Job) })
    if ($ok -notcontains 'risk-analysis-detailed') { return (& $no 'step risk-analysis-detailed did not run in this run' $false) }
    $grains = @('Detailed')
    if ($ok -contains 'risk-analysis') { $grains += 'Summary' }
    $ci = $false
    if ($Map -and $Map.Jobs) { foreach ($k in $ok) { if ($Map.Jobs.Contains($k) -and [bool]$Map.Jobs[$k].AssetBuild) { $ci = $true } } }
    [pscustomobject]@{ Eligible = $true; Why = ''; Grains = ($grains -join ','); NeedCiBuild = $ci; StartedUtc = $null; ContinuesRunId = ''; Later = $false }
}

function Get-SIDataPublishShowsRunSql {
    <# PURE. 3.1.88 (#1650): does the shown run ('current') name -FlowRunId (and which collection)? One row: Shows (0/1). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.PublishedRun') IS NULL BEGIN SELECT CONVERT(bit, 0) AS Shows; RETURN; END SELECT CONVERT(bit, CASE WHEN EXISTS (SELECT 1 FROM sidata.PublishedRun WHERE Name = N'current' AND FlowRunId = @FlowRunId AND DetailedCollectionId IS NOT NULL) THEN 1 ELSE 0 END) AS Shows;"
}

function Test-SIDataPublishShowsRun {
    <# 3.1.88 (#1650): does the shown run already come from run -FlowRunId (published when its data sync succeeded)? NEVER
       throws: a read that fails = $false (the end of the run then publishes as before -- the database decides again). #>
    param([scriptblock]$Invoke, [string]$FlowRunId)
    if (-not $Invoke -or -not "$FlowRunId".Trim()) { return $false }
    try {
        $rows = @(& $Invoke (Get-SIDataPublishShowsRunSql) @{ FlowRunId = [string]$FlowRunId } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $false }
        $v = if ($rows[0] -is [System.Collections.IDictionary]) { $rows[0]['Shows'] } else { $rows[0].Shows }
        [bool](($v -eq $true) -or ([string]$v -in @('1', 'True', 'true')))
    } catch { $false }
}

function Test-SIDataPublishEndAlreadyShown {
    <# 3.1.88 (#1650): at a run's END -- is it a trusted run (Get-SIDataPublishEligibility) that the web app ALREADY shows
       (Test-SIDataPublishShowsRun: published when its data sync succeeded)? Then the end does not publish it again. A run that
       did not end trusted is never "already shown" here: its end keeps its reason (the 'refused' row) as before. NEVER throws. #>
    param([scriptblock]$Invoke, $State, $Map, $Previous)
    if (-not $Invoke -or -not $State) { return $false }
    try {
        $el = Get-SIDataPublishEligibility -State $State -Map $Map -Previous $Previous
        if (-not $el.Eligible) { return $false }
        [bool](Test-SIDataPublishShowsRun -Invoke $Invoke -FlowRunId ([string]$State.FlowRunId))
    } catch { $false }
}

function Get-SIDataPublishSql {
    <#
        The ONE batch: the database's publisher decides (sidata.PublishedRunSet, created by the schema apply). One code path for
        every publisher: the run, the schedules, the update and a hand publish all go through the procedure.
        #881 THE COPIES ARE NOT REFRESHED IN THIS BATCH any more (live 2026-10-22, the largest tenant: the refresh of every copy
        as one statement per table inside the publishing transaction ran 20+ minutes at the log-rate governor and held the
        pipeline's start). The publisher runs here inside INSERT ... EXEC, so it leaves the copies stale (CopiedAt older than
        the publish); Invoke-SIDataPublishRun then catches them up range by range, the ranges at once, with a progress line
        (Invoke-SIPublishedCopyCatchUp -> Invoke-SIPublishedCopyRefresh), and CopiedAt moves only when every range is done.
        Answers the publisher's row (or one row saying it is not there yet: the update adds it), plus CopiesCaughtUp /
        CopiesNote (always 0 / NULL now: kept for the readers of earlier releases).
    #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID(N'sidata.PublishedRunSet') IS NULL
BEGIN
    SELECT CONVERT(bit, 0) AS Published, N'the database does not have the publisher yet -- the update adds it; the views keep what they show' AS Reason,
           CAST(NULL AS int) AS CollectionId, CAST(NULL AS datetime2(3)) AS CollectionTime, CONVERT(bit, 0) AS [Partial],
           CONVERT(bit, 0) AS CopiesCaughtUp, CAST(NULL AS nvarchar(400)) AS CopiesNote;
    RETURN;
END
-- 2026-10-29 NEVER WHILE THE FINDINGS PER CI ARE BEING REPLACED (engine\pro-data\_shared\SI-DataCi.ps1: the replace runs a range
-- at a time and keeps sidata.ViewState 'cifinding-swap' open until the stored set is the staged one) -- the views keep what they show
DECLARE @swap nvarchar(64) = CASE WHEN OBJECT_ID(N'sidata.ViewState') IS NULL THEN NULL ELSE (SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = N'cifinding-swap' AND Value LIKE N'open%') END;
IF @swap IS NOT NULL AND ISNULL(@RefuseWhy, N'') = N''
BEGIN
    SELECT CONVERT(bit, 0) AS Published,
           CONVERT(nvarchar(400), CONCAT(N'the findings per CI of ', LTRIM(STUFF(@swap, 1, 4, N'')), N' are being replaced by the data sync (or it stopped part-way) -- the pages keep showing the published run; a run publishes once the replace is whole')) AS Reason,
           CAST(NULL AS int) AS CollectionId, CAST(NULL AS datetime2(3)) AS CollectionTime, CONVERT(bit, 0) AS [Partial],
           CONVERT(bit, 0) AS CopiesCaughtUp, CAST(NULL AS nvarchar(400)) AS CopiesNote;
    RETURN;
END
-- every value arrives as text ('' = none): typed here, once
DECLARE @rs datetime2(3) = TRY_CONVERT(datetime2(3), NULLIF(@RunStartedUtc, N''), 126),
        @re datetime2(3) = TRY_CONVERT(datetime2(3), NULLIF(@RunEndedUtc, N''), 126),
        @ci bit = CASE WHEN @NeedCiBuild = N'1' THEN 1 ELSE 0 END,
        @ap bit = CASE WHEN @AllowPartial = N'1' THEN 1 ELSE 0 END,
        @keep int = ISNULL(TRY_CONVERT(int, @SnapshotKeepDays), 90),
        @fr nvarchar(64) = NULLIF(@FlowRunId, N''), @sv nvarchar(64) = NULLIF(@SolutionVersion, N'');
DECLARE @res TABLE (Published bit, Reason nvarchar(400), CollectionId int, CollectionTime datetime2(3), [Partial] bit);
-- the decision and the pointer: one call, one transaction (the copies follow, range by range: Invoke-SIDataPublishRun)
INSERT @res EXEC sidata.PublishedRunSet @Source = @Source, @FlowRunId = @fr, @RunStartedUtc = @rs, @RunEndedUtc = @re,
     @SolutionVersion = @sv, @Grains = @Grains, @NeedCiBuild = @ci, @AllowPartial = @ap, @SnapshotKeepDays = @keep,
     @RefuseWhy = @RefuseWhy;
-- #1332 the published run's finding source: its readers read the collection's HISTORY only when its every compare of the run
-- was the same (sidata.FindingHistoryServes), else its STORED rows -- a difference never publishes unverified rows
IF EXISTS (SELECT 1 FROM @res WHERE Published = 1) AND COL_LENGTH(N'sidata.PublishedRun', N'FindingSource') IS NOT NULL AND OBJECT_ID(N'sidata.FindingHistoryServes') IS NOT NULL
    EXEC (N'UPDATE p SET FindingSource = CASE WHEN EXISTS (SELECT 1 FROM sidata.FindingHistoryServes(p.DetailedCollectionId) AS s) THEN N''history'' ELSE N''stored'' END FROM sidata.PublishedRun AS p WHERE p.Name = N''current'' AND p.DetailedCollectionId IS NOT NULL;');
-- (#1485, review 2026-11-28) with the one model ON the pointer is not asked by any reader (the published collection is of the
-- working set: its own rows) -- it is written as above for the backup (OFF), never overwritten
SELECT Published, Reason, CollectionId, CollectionTime, [Partial], CONVERT(bit, 0) AS CopiesCaughtUp, CAST(NULL AS nvarchar(400)) AS CopiesNote FROM @res;
'@
}

$script:SIPublishedCopyTables = @('Ci', 'CiLink', 'CiFinding', 'CiService', 'CiRecord', 'CiFindingState', 'CiRelation', 'Asset', 'AssetIdentifier', 'AssetTag')

function Get-SIPublishedCopyRangeSql {
    <# #881 One key range of one copy (sidata.PublishedCopyRefreshRange): parameters Table, HasFrom, From, Size, HasTo, To.
       One row: Rows (NULL = the copy or its source is not there), Next (the range's upper bound as text), Done.
       -ByMark (2026-12-28): also parameter Mode (1 = a record is read only where its mark says it was written; 2 = and every
       record compared too) and column Repaired (Mode 2: rows whose mark said equal and whose record was not). #>
    param([switch]$ByMark)
    if ($ByMark) {
        return @'
SET NOCOUNT ON;
DECLARE @n nvarchar(max), @d bit, @r bigint, @x bigint;
EXEC sidata.PublishedCopyRefreshRange @Table = @Table, @HasFrom = @HasFrom, @From = @From, @Size = @Size, @HasTo = @HasTo, @To = @To,
     @Next = @n OUTPUT, @Done = @d OUTPUT, @Rows = @r OUTPUT, @Mode = @Mode, @Repaired = @x OUTPUT;
SELECT @r AS [Rows], @n AS [Next], CONVERT(int, @d) AS Done, @x AS Repaired;
'@
    }
    @'
SET NOCOUNT ON;
DECLARE @n nvarchar(max), @d bit, @r bigint;
EXEC sidata.PublishedCopyRefreshRange @Table = @Table, @HasFrom = @HasFrom, @From = @From, @Size = @Size, @HasTo = @HasTo, @To = @To,
     @Next = @n OUTPUT, @Done = @d OUTPUT, @Rows = @r OUTPUT;
SELECT @r AS [Rows], @n AS [Next], CONVERT(int, @d) AS Done;
'@
}

function Get-SIPublishedCopyByMark {
    <# The setting SI_Data_CopyByMark: $true = on (the default, and anything unknown), $false = off (every record read and
       compared on every copy, as before). Read when a copy begins -- a change holds from the next one. #>
    $v = Get-Variable -Name SI_Data_CopyByMark -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    # "$v", not [string]$v: with the setting not set, Get-Variable answers nothing, and [string] of nothing stays null
    "$v".Trim() -notmatch '^(?i)(off|false|0|no)$'
}

function Get-SIPublishedCopyFullCheckSql {
    <# READS ONLY. The three copies whose records are taken by the mark, with the hours since each one's last full check (-1 =
       never). No row = a database whose procedure does not know the mark yet: the copies are made as before. #>
    @'
SET NOCOUNT ON;
IF EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'sidata.PublishedCopyRefreshRange') AND name = N'@Mode') AND COL_LENGTH(N'sidata.PublishedCopy', N'FullAt') IS NOT NULL
    EXEC (N'SELECT t.Name AS TableName, CASE WHEN c.FullAt IS NULL THEN -1 ELSE DATEDIFF(HOUR, c.FullAt, SYSUTCDATETIME()) END AS FullHours
FROM (VALUES (1, N''Ci''), (2, N''CiRecord''), (3, N''CiFinding'')) AS t(N, Name) LEFT JOIN sidata.PublishedCopy AS c ON c.TableName = t.Name ORDER BY t.N;');
'@
}

function Get-SIPublishedCopyFullDoneSql {
    <# One copy's full check is done (written after its last range). #>
    'SET NOCOUNT ON; UPDATE sidata.PublishedCopy SET FullAt = SYSUTCDATETIME() WHERE TableName = CONVERT(nvarchar(64), @Table);'
}

function Get-SIPublishedCopyBoundsSql {
    <# #881 The next @Count range bounds of one copy after @From, @Size values apart (a read): rows K, in order. #>
    'SET NOCOUNT ON; EXEC sidata.PublishedCopyRefreshRange @Table = @Table, @HasFrom = @HasFrom, @From = @From, @Size = @Size, @Count = @Count;'
}

function Get-SIPublishedCopyFigureSql {
    <# #881 One copy's figures after its refresh (sidata.PublishedCopy: rows written, milliseconds, when). #>
    @'
SET NOCOUNT ON;
MERGE sidata.PublishedCopy AS x
USING (SELECT CONVERT(nvarchar(64), @Table) AS TableName) AS s ON x.TableName = s.TableName
WHEN MATCHED THEN UPDATE SET [Rows] = CONVERT(bigint, @Rows), Milliseconds = CONVERT(int, @Ms), CopiedAt = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (TableName, [Rows], Milliseconds) VALUES (s.TableName, CONVERT(bigint, @Rows), CONVERT(int, @Ms));
'@
}

function Get-SIPublishedCopyWorkers {
    <# How many ranges run at once: the database's own cores (Get-SIDataFillWorkers when the data sync's code is loaded),
       else the schedulers it sees, else 2 -- a measurement of the database, never a fixed count. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    if (Get-Command -Name Get-SIDataFillWorkers -ErrorAction SilentlyContinue) { return (Get-SIDataFillWorkers -Invoke $Invoke) }
    $n = 0
    foreach ($sql in @('SELECT MAX(cpu_limit) FROM sys.dm_user_db_resource_governance WHERE database_id = DB_ID();', "SELECT COUNT(*) FROM sys.dm_os_schedulers WHERE status = N'VISIBLE ONLINE';")) {
        try { $v = & $Invoke $sql @{} 'scalar'; if ($null -ne $v -and -not ($v -is [System.DBNull])) { $n = [int]$v } } catch { $n = 0 }
        if ($n -ge 1) { break }
    }
    if ($n -lt 1) { 2 } else { $n }
}

function Test-SIPublishedCopyTransientError {
    <# PURE. Is a failed range's error one of Microsoft's TRANSIENT SQL answers, so the same range may simply run again (review
       S4)? -Numbers: the SQL error numbers (SqlException.Errors); -Message: the error's text. Transient: a deadlock victim (1205),
       a client timeout (-2), the Azure SQL "not available / busy / failover / resource" errors (40613, 40501, 40197, 49918, 49919,
       49920), and a connection that was reset or closed under the command. Anything else is not: it fails the refresh. #>
    param([AllowNull()][int[]]$Numbers = @(), [AllowNull()][AllowEmptyString()][string]$Message = '')
    $codes = @(1205, -2, 40613, 40501, 40197, 49918, 49919, 49920, 10053, 10054, 233, 64)
    foreach ($n in @($Numbers)) { if ($codes -contains [int]$n) { return $true } }
    [bool]([string]$Message -match '(?i)deadlocked on lock|deadlock victim|Timeout expired|transport-level error|connection was forcibly closed|forcibly closed by the remote host|connection reset|Connection reset by peer|broken pipe|is not currently available|\b(40613|40501|40197|49918|49919|49920)\b')
}

function Invoke-SIPublishedCopyRangeWave {
    <# #881 One wave: every range of -Ranges AT ONCE, each on its own connection, no command time limit; waits for all. Answers,
       in the order of -Ranges, @{ Failed; Rows ($null = the copy is not there); Ms; Numbers; Message } -- an error is ANSWERED
       (with its SQL error numbers), never thrown, so the caller can tell a transient one from any other. #>
    param([Parameter(Mandatory)]$Info, [Parameter(Mandatory)][object[]]$Ranges,
          # #1741: -TimeoutSeconds = the stall time (0 = no limit, as before): a range that writes nothing for that long is ended
          # by the database's own command timeout. -Tick: called every -TickSeconds while the wave waits (the caller's lock beat).
          [int]$TimeoutSeconds = 0, [scriptblock]$Tick, [int]$TickSeconds = 30)
    $sql = Get-SIPublishedCopyRangeSql -ByMark:(@($Ranges).Count -gt 0 -and ($Ranges[0] -is [System.Collections.IDictionary]) -and $Ranges[0].Contains('Mode'))
    $work = {
        param([string]$Cs, [string]$Token, [string]$Text, [hashtable]$R, [int]$Timeout)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            # #1741: the writer's own connections carry their name (SI-SqlPacing.ps1 $script:SISqlPacingCopyApp -- the same text):
            # the pacing's waiting-job read never takes the writer's own ranges for another job that waits
            # (by its keyword: PowerShell sets a builder's property as a dictionary KEY -- "Keyword not supported: 'ApplicationName'")
            $csb = New-Object System.Data.SqlClient.SqlConnectionStringBuilder($Cs); $csb['Application Name'] = 'SecurityInsight published copy'
            $cn = New-Object System.Data.SqlClient.SqlConnection($csb.ConnectionString)
            if ($Token) { $cn.AccessToken = $Token }
            try {
                $cn.Open()
                $c = $cn.CreateCommand(); $c.CommandText = $Text; $c.CommandTimeout = [Math]::Max(0, $Timeout)
                foreach ($k in 'Table', 'HasFrom', 'From', 'Size', 'HasTo', 'To') { $v = $R[$k]; if ($null -eq $v) { $v = [System.DBNull]::Value }; [void]$c.Parameters.AddWithValue('@' + $k, $v) }
                if ($R.ContainsKey('Mode')) { [void]$c.Parameters.AddWithValue('@Mode', [int]$R['Mode']) }
                $rd = $c.ExecuteReader(); $rows = $null; $fixed = 0L
                try { if ($rd.Read()) { $rows = $(if ($rd.IsDBNull(0)) { $null } else { [long]$rd.GetValue(0) }); if ($rd.FieldCount -gt 3 -and -not $rd.IsDBNull(3)) { $fixed = [long]$rd.GetValue(3) } } } finally { $rd.Close() }
                [pscustomobject]@{ Failed = $false; Rows = $rows; Repaired = $fixed; Ms = $sw.ElapsedMilliseconds; Numbers = @(); Message = '' }
            } finally { $cn.Dispose() }
        } catch {
            $nums = New-Object System.Collections.Generic.List[int]
            $e = $_.Exception
            while ($e) { if ($e -is [System.Data.SqlClient.SqlException]) { foreach ($x in $e.Errors) { $nums.Add([int]$x.Number) } }; $e = $e.InnerException }
            [pscustomobject]@{ Failed = $true; Rows = $null; Ms = $sw.ElapsedMilliseconds; Numbers = $nums.ToArray(); Message = [string]$_.Exception.Message }
        }
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Max(1, $Ranges.Count))
    $pool.Open()
    $jobs = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($r in $Ranges) {
            $ps = [powershell]::Create(); $ps.RunspacePool = $pool
            $null = $ps.AddScript($work.ToString()).AddArgument([string]$Info.ConnectionString).AddArgument([string]$Info.AccessToken).AddArgument($sql).AddArgument([hashtable]$r).AddArgument([int]$TimeoutSeconds)
            $jobs.Add(@($ps, $ps.BeginInvoke()))
        }
        $out = New-Object System.Collections.Generic.List[object]
        $slice = [Math]::Max(1, $TickSeconds) * 1000
        foreach ($j in $jobs) {
            $o = $null
            # #1741: while the wave waits, the caller's beat goes on (a range is bounded by -TimeoutSeconds, so this never holds for ever)
            while (-not $j[1].AsyncWaitHandle.WaitOne($slice)) { if ($Tick) { try { $null = & $Tick } catch { } } }
            try {
                $res = @($j[0].EndInvoke($j[1]))
                if ($res.Count) { $o = $res[-1] }
                elseif ($j[0].Streams.Error.Count -gt 0) { $o = [pscustomobject]@{ Failed = $true; Rows = $null; Ms = 0L; Numbers = @(); Message = [string]$j[0].Streams.Error[0].Exception.Message } }
            } catch { $o = [pscustomobject]@{ Failed = $true; Rows = $null; Ms = 0L; Numbers = @(); Message = [string]$_.Exception.Message } }
            if ($null -eq $o) { $o = [pscustomobject]@{ Failed = $true; Rows = $null; Ms = 0L; Numbers = @(); Message = 'the range answered nothing' } }
            $out.Add($o)
        }
        , $out.ToArray()
    } finally {
        foreach ($j in $jobs) { try { $j[0].Dispose() } catch { } }
        $pool.Close(); $pool.Dispose()
    }
}

function Invoke-SIPublishedCopyRangesParallel {
    <#
        #881 Runs Get-SIPublishedCopyRangeSql for every range of -Ranges (@{ Table; HasFrom; From; Size; HasTo; To }) AT ONCE,
        each on its own connection (-ConnectionInfo: the seam's SIConnectionInfo), with no command time limit; waits for all.
        Answers @{ Rows ($null = the copy is not there); Ms } per range, in the order of -Ranges. The same shape as
        Invoke-SIDataParallelRanges (SI-DataViewContext.ps1), whose ranges are numbers -- these are key values as text.
        Review S4: a range that fails with one of Microsoft's TRANSIENT SQL answers (Test-SIPublishedCopyTransientError: a
        deadlock, a timeout, Azure SQL busy / failover, a reset connection) runs again, after a growing pause (2, 4, 8 ... s,
        at most a minute), up to -TransientRetries times -- a bound on Microsoft's errors, never on SI's own work. A range is
        IDEMPOTENT (sidata.PublishedCopyRefreshRange makes its rows equal to the source's, in its own transaction): a repeat
        writes the same rows. Any other error -- or a transient one past its retries -- is thrown after every range has ended,
        as before (the copies stay stale, the next refresh does it again). -Wave / -Sleep / -Log are seams.
    #>
    param([Parameter(Mandatory)][scriptblock]$ConnectionInfo, [Parameter(Mandatory)][object[]]$Ranges,
          [scriptblock]$Wave = { param($info, $ranges, $stall, $tick, $tickSec) Invoke-SIPublishedCopyRangeWave -Info $info -Ranges $ranges -TimeoutSeconds ([int]$stall) -Tick $tick -TickSeconds $(if ([int]$tickSec -ge 1) { [int]$tickSec } else { 30 }) },
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Log = { param($l, $m) },
          [int]$TransientRetries = 5,
          # #1741 THE STALL RULE: a range that wrote nothing for -StallSeconds (0 = no limit, as before) is ended by the database's
          # command timeout and is NOT run again -- the refresh is stopped and says so (the caller reports it); -Tick / -TickSeconds:
          # the caller's lock beat while a wave waits
          [int]$StallSeconds = 0, [scriptblock]$Tick, [int]$TickSeconds = 30)
    if ($Ranges.Count -eq 0) { return , @() }
    $results = New-Object object[] $Ranges.Count
    $pending = @(0..($Ranges.Count - 1))
    $attempt = 0
    while ($pending.Count) {
        $info = & $ConnectionInfo   # asked again for every attempt: a fresh token after a long pause
        # assigned first, then @(): a wave answers `, $array` -- @(& $Wave ...) would wrap that array as ONE element
        $outs = & $Wave $info @($pending | ForEach-Object { $Ranges[$_] }) $StallSeconds $Tick $TickSeconds; $outs = @($outs)
        $again = New-Object System.Collections.Generic.List[int]; $err = $null
        for ($i = 0; $i -lt $pending.Count; $i++) {
            $idx = $pending[$i]; $o = $(if ($i -lt $outs.Count) { $outs[$i] } else { $null })
            if ($null -eq $o) { $o = [pscustomobject]@{ Failed = $true; Rows = $null; Ms = 0L; Numbers = @(); Message = 'the range answered nothing' } }
            if (-not [bool]$o.Failed) { $results[$idx] = [pscustomobject]@{ Rows = $o.Rows; Ms = [long]$o.Ms; Repaired = $(if ($o.PSObject.Properties['Repaired']) { [long]$o.Repaired } else { 0L }) }; continue }
            # #1741 the stall time was reached: never run again, the refresh stops
            if ($StallSeconds -gt 0 -and [long]$o.Ms -ge ([long]$StallSeconds * 1000L - 2000L)) {
                if ($null -eq $err) { $err = ("published copies: nothing was written to {0}Pub for {1} minute(s) -- the copy writing is stopped (the stall rule of the run's steps); the pages keep the copies as they are and they are written again later ({2})" -f $Ranges[$idx].Table, [Math]::Round($StallSeconds / 60.0, 1), [string]$o.Message) }
                continue
            }
            $transient = Test-SIPublishedCopyTransientError -Numbers @($o.Numbers) -Message ([string]$o.Message)
            # #1741: a timed-out or throttled range is the database in real distress -- the pacing backs off as for a person
            # (Write-SISqlPacingDistress: the same note the data seam makes for its own statements)
            if ($transient -and (Get-Command -Name Write-SISqlPacingDistress -ErrorAction SilentlyContinue)) {
                try { $dx = New-Object System.Exception([string]$o.Message); $dx.Data['SISqlNumbers'] = [int[]]@($o.Numbers); $null = Write-SISqlPacingDistress -ErrorRecord $dx } catch { }
            }
            if ($transient -and $attempt -lt $TransientRetries) { $again.Add($idx); continue }
            if ($null -eq $err) {
                $r = $Ranges[$idx]
                $err = ("published copies: {0}Pub, the range after '{1}': {2}{3}" -f $r.Table, $(if ([int]$r.HasFrom -eq 1) { [string]$r.From } else { '(the start)' }), [string]$o.Message,
                        $(if ($transient) { (' (a transient SQL error, still there after {0} retries)' -f $attempt) } else { '' }))
            }
        }
        if ($err) { throw $err }
        if ($again.Count) {
            $attempt++
            $pause = [int][Math]::Min(60, [Math]::Pow(2, $attempt))
            & $Log 'WARN' ("published copies: {0} range(s) of {1}Pub met a transient SQL error (a deadlock, a timeout or Azure SQL busy) -- run again in {2} s (retry {3} of {4})" -f $again.Count, $Ranges[$again[0]].Table, $pause, $attempt, $TransientRetries)
            & $Sleep $pause
        }
        $pending = $again.ToArray()
    }
    , $results
}

function Get-SIPublishedCopyComparedSql {
    <# The rows of one copy's SOURCE table (what a refresh walks and compares), from the database's own row count -- no scan. #>
    "SELECT SUM(p.rows) AS N FROM sys.partitions AS p WHERE p.object_id = OBJECT_ID(N'sidata.' + @Table) AND p.index_id IN (0, 1);"
}

function Format-SIPublishedCopyTimeText {
    <# PURE. Where one copy's time went, as one line's text. -Lap: one item of Invoke-SIPublishedCopyRefresh's Copies. #>
    param([Parameter(Mandatory)]$Lap)
    $cmp = $(if ($null -eq $Lap.Compared) { 'the rows compared are not known' } else { '{0:N0} row(s) compared' -f [long]$Lap.Compared })
    ('{0}Pub -- where the time went: {1:N0} s comparing and writing ({2:N0} wave(s), the longest {3:N1} s; all ranges added up {4:N0} s), {5:N0} s finding the next keys, {6:N0} s waiting on purpose ({7:N0} pause(s)), {8:N0} s waiting to try again, {9:N0} s other; {10}, {11:N0} written' -f
        $Lap.Table, $Lap.WorkSeconds, $Lap.Waves, $Lap.LongestSeconds, $Lap.RangeSeconds, $Lap.KeySeconds, $Lap.PausedSeconds, $Lap.Pauses, $Lap.RetrySeconds, $Lap.OtherSeconds, $cmp, $Lap.Rows)
}

function Invoke-SIPublishedCopyRefresh {
    <#
        #881 THE PUBLISHED COPIES MADE EQUAL TO THEIR SOURCES, RANGE BY RANGE (the engine's driver: the pipeline runner and the
        update reach it through Invoke-SIPublishedCopyCatchUp). For each of the ten copies the key ranges of a wave run AT ONCE,
        each its own short transaction on its own connection -- as many as the database has cores (Get-SIPublishedCopyWorkers),
        one fewer each time the database is saturated (SI-SqlPacing.ps1) and one more again when it is not; the range size
        follows the measured time of the wave before (Get-SIDataNextSize; -FirstSize is only where it starts). A seam without
        a connection to hand out (a test's fake) runs the ranges one after another. ONE REFRESHER at a time: the session lock
        si-published-copy-refresh on a connection of its own for the whole refresh (another one running = Held, nothing
        done). A progress line every -ProgressSeconds and one line per copy that changed. No time limit.
        Returns @{ Ok (every copy refreshed); Held; Tables; Rows; Ranges; Seconds; Missing (copies not there); Copies }. Throws on a
        failure (the caller says it): the copies stay stale, CopiedAt is not moved, the next catch-up refreshes.
        -Beat (2026-10-24): called while the refresh makes progress -- when it starts and then at most every -BeatSeconds,
        after a range or a wave has ended -- so the pipeline runner can keep ITS lock alive while the run's copy is written
        (a 15-50 minute copy outlived the lock's 15 minutes and the next wake-up could start a run beside it). Only progress
        beats: a refresh that hangs or dies stops beating, and the lock lapses as before. A beat that fails never stops it.
        -RangeWave: how one wave runs (Invoke-SIPublishedCopyRangesParallel's seam; default its own) -- the update's runs under its beat.
        2026-12-28 WHERE THE TIME GOES (measurement only -- the same ranges, sizes and pauses): Copies holds one item per copy
        (Table, Rows, Compared, Ranges, Waves, Seconds and its parts: WorkSeconds, LongestSeconds, RangeSeconds, KeySeconds,
        PausedSeconds + Pauses, RetrySeconds, OtherSeconds), said as a second line under the copy's own.
        2026-12-28 BY THE MARK (setting SI_Data_CopyByMark, on by default; off = everything below as before): the records of the
        CIs, their records and their findings are read only where the source says they were written since the copy took them
        (sidata.PublishedCopyRefreshRange @Mode). ONCE A WEEK PER TABLE every record is compared as well, at most one table in
        one refresh, and the rows it had to repair are said (Copies: Repaired; 0 expected, more = a warning -- except a table's
        first check, which also takes what the older comparison left). The first ranges are small (1,000) and their size follows
        the measured times as a fixed part and a part per row. A seam without a connection of its own, or a database whose
        procedure does not know the mark: as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log = { param($l, $m) }, [int]$Workers = 0, [long]$FirstSize = 10000,
          [long]$TargetMs = 2000, [double]$ProgressSeconds = 60, [scriptblock]$Beat, [double]$BeatSeconds = 60, [scriptblock]$RangeWave,
          # #1489 each copy's time and rows: { param($Name, $Seconds, $Rows) } ('close-out: copy <table>Pub'); none = not timed
          [scriptblock]$Phase,
          # #1741 THE STALL RULE of the run's steps: nothing written for -StallSeconds = the refresh is stopped (thrown, said by the
          # caller); 0 = no limit, as before. While a wave waits, -Beat goes on (bounded by this time).
          [int]$StallSeconds = 0)
    $res = [pscustomobject]@{ Ok = $false; Held = $false; Tables = 0; Rows = 0L; Ranges = 0L; Seconds = 0.0; Missing = @(); Copies = @() }
    $ci = $null; if ($Invoke.PSObject.Properties['SIConnectionInfo'] -and $Invoke.SIConnectionInfo) { $ci = $Invoke.SIConnectionInfo }
    $maxWorkers = 1
    if ($ci -and $Workers -ne 1) { $maxWorkers = $(if ($Workers -gt 1) { $Workers } else { Get-SIPublishedCopyWorkers -Invoke $Invoke }) }
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
    $tgt = $TargetMs
    $nextSize = {
        param([long]$cur, [long]$ms)
        if (Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue) { return (Get-SIDataNextSize -Current $cur -ElapsedMs $ms -TargetMs $tgt -Minimum 1) }
        $limit = [Math]::Min([double]([long]::MaxValue / 2), 2.0 * $cur)
        $w = if ($ms -le 0) { $limit } else { [Math]::Min($limit, [Math]::Floor([double]$cur * $tgt / $ms)) }
        [long][Math]::Max(1, $w)
    }
    $val = { param($row, $n) if ($null -eq $row) { $null } elseif ($row -is [System.Collections.IDictionary]) { $v = $row[$n]; if ($v -is [System.DBNull]) { $null } else { $v } } else { $v = $row.$n; if ($v -is [System.DBNull]) { $null } else { $v } } }
    $lockCn = $null
    # #1741 (Invardia's yes 2026-12-19): the copy writer follows the people, like the data sync (SI-SqlPacing.ps1, the reason
    # the 2026-12-01 review kept it out and why that no longer holds): nobody on the web app and no other job waiting a minute
    # for the database = no pre-emptive pause; a person, a waiting job (-Pacer.WatchStarved) or a throttled / timed-out
    # statement = the rule as before. Switched back to what it was when the refresh ends.
    $paceWas = $null; $pacer = $null
    if ($paced -and (Get-Command -Name Set-SISqlPacingUserAware -ErrorAction SilentlyContinue)) {
        $paceWas = Set-SISqlPacingUserAware -On $true
        try { $pacer = Get-SISqlPacer -Invoke $Invoke -Log $Log; $pacer.WatchStarved = $true } catch { $pacer = $null }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew(); $said = [double]0
    $beatState = @{ At = [double]::NegativeInfinity }
    $beatNow = { if ($Beat -and ($clock.Elapsed.TotalSeconds - $beatState.At) -ge $BeatSeconds) { $beatState.At = $clock.Elapsed.TotalSeconds; try { $null = & $Beat } catch { } } }
    try {
        if ($ci) {
            # one refresher at a time: the session lock, on a connection held for the whole refresh
            $info = & $ci
            $lockCn = New-Object System.Data.SqlClient.SqlConnection([string]$info.ConnectionString)
            if ($info.AccessToken) { $lockCn.AccessToken = [string]$info.AccessToken }
            $lockCn.Open()
            $lc = $lockCn.CreateCommand(); $lc.CommandTimeout = 0
            $lc.CommandText = "DECLARE @l int; EXEC @l = sp_getapplock @Resource = N'si-published-copy-refresh', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = 0; SELECT @l;"
            if ([int]$lc.ExecuteScalar() -lt 0) { $res.Held = $true; return $res }
        }
        & $beatNow
        if ($maxWorkers -gt 1) { & $Log 'INFO' ("published copies: the merged assets' copies are refreshed {0} range(s) at a time (the database's cores)" -f $maxWorkers) }
        $missing = New-Object System.Collections.Generic.List[string]
        $copies = New-Object System.Collections.Generic.List[object]
        # by the mark: asked once per refresh; a question that fails or is not answered = as before
        $byMark = $false; $fullTable = ''; $fullFirst = $false
        if ($ci -and (Get-SIPublishedCopyByMark)) {
            try {
                $marks = @(@(& $Invoke (Get-SIPublishedCopyFullCheckSql) @{} 'rows') | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and [string](& $val $_ 'TableName') -and $null -ne (& $val $_ 'FullHours') })
                $byMark = ($marks.Count -eq 3)
                # the longest without a full check, once a week has passed (never checked = first, in this order)
                $oldest = -2
                foreach ($k in $marks) {
                    $h = [int](& $val $k 'FullHours')
                    if ($h -lt 0) { $fullTable = [string](& $val $k 'TableName'); $fullFirst = $true; break }
                    if ($h -ge 168 -and $h -gt $oldest) { $oldest = $h; $fullTable = [string](& $val $k 'TableName') }
                }
            } catch { $byMark = $false }
            if (-not $byMark) { $fullTable = ''; $fullFirst = $false }
        }
        $startSize = $(if ($byMark -and -not $PSBoundParameters.ContainsKey('FirstSize')) { 1000L } else { $FirstSize })
        $canFit = $byMark -and (Get-Command -Name New-SIDataSizeFit -ErrorAction SilentlyContinue) -and (Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue)
        foreach ($t in $script:SIPublishedCopyTables) {
            $mode = $(if (-not $byMark) { 0 } elseif ($t -eq $fullTable) { 2 } else { 1 })
            $repaired = 0L
            $fit = $(if ($canFit) { New-SIDataSizeFit } else { $null })
            # where this copy's time goes, in milliseconds (measurement only)
            $lap = @{ Work = 0L; Longest = 0L; Ranges = 0L; Keys = 0L; Paused = 0L; Pauses = 0; Retry = 0L; Waves = 0L }
            $retrySleep = { param($s) $rz = [Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Seconds $s; $lap.Retry += $rz.ElapsedMilliseconds }
            $tw = [Diagnostics.Stopwatch]::StartNew(); $rows = 0L; $ranges = 0L; $size = [Math]::Max(1L, $startSize); $workersNow = $maxWorkers; $lastMs = 0L
            $hasFrom = 0; $from = $null; $done = $false; $gone = $false
            while (-not $done) {
                if ($paced) {
                    $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log
                    if ([long]$pace.WaitedMs -gt 0) { $lap.Paused += [long]$pace.WaitedMs; $lap.Pauses++ }
                    if ($pace.Shrink) { $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)); $workersNow = [Math]::Max(1, $workersNow - 1) }
                    elseif ($workersNow -lt $maxWorkers -and [string]$pace.State -eq 'normal') { $workersNow++ }
                }
                $sz = [int][Math]::Min([double][int]::MaxValue, [double]$size)
                $sw = [Diagnostics.Stopwatch]::StartNew(); $ms = 0L
                # #1741: with the stall rule on a real connection even ONE range goes through the wave (its command timeout)
                if ($workersNow -le 1 -and -not ($ci -and $StallSeconds -gt 0)) {
                    # one range: its upper bound worked out by the procedure (the @Size-th value after the last one)
                    $rp1 = @{ Table = $t; HasFrom = $hasFrom; From = $from; Size = $sz; HasTo = 0; To = $null }; if ($byMark) { $rp1['Mode'] = $mode }
                    $row = @(& $Invoke (Get-SIPublishedCopyRangeSql -ByMark:$byMark) $rp1 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                    $n = & $val $row 'Rows'
                    if ($null -eq $n) { $gone = $true; break }
                    $rows += [long]$n; $ranges++
                    if ($byMark) { $repaired += [long](& $val $row 'Repaired') }
                    $next = & $val $row 'Next'
                    $done = ([int](& $val $row 'Done')) -eq 1 -or $null -eq $next
                    $from = $next; $hasFrom = 1
                    $ms = $sw.ElapsedMilliseconds
                    $lap.Work += $ms; $lap.Ranges += $ms; $lap.Waves++; if ($ms -gt $lap.Longest) { $lap.Longest = $ms }
                } else {
                    # a wave: the next bounds first (a read), then every range of the wave at once. Fewer bounds than ranges
                    # wanted = the column ends inside this wave: its last range is open upwards (worked out by the procedure)
                    $bounds = @(@(& $Invoke (Get-SIPublishedCopyBoundsSql) @{ Table = $t; HasFrom = $hasFrom; From = $from; Size = $sz; Count = $workersNow } 'rows') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { [string](& $val $_ 'K') })
                    $lap.Keys += $sw.ElapsedMilliseconds
                    $wave = New-Object System.Collections.Generic.List[object]
                    $pf = $hasFrom; $pv = $from
                    foreach ($k in $bounds) { $wave.Add(@{ Table = $t; HasFrom = $pf; From = $pv; Size = $sz; HasTo = 1; To = $k }); $pf = 1; $pv = $k }
                    # (the open range is asked for every row that is left: its own TOP takes them all, so nothing past it is left out)
                    if ($bounds.Count -lt $workersNow) { $wave.Add(@{ Table = $t; HasFrom = $pf; From = $pv; Size = [int]::MaxValue; HasTo = 0; To = $null }); $done = $true }
                    if ($byMark) { foreach ($w1 in $wave) { $w1['Mode'] = $mode } }
                    $rpWave = @{}; if ($RangeWave) { $rpWave['Wave'] = $RangeWave }
                    $rpWave['Sleep'] = $retrySleep   # the same pause between retries, timed
                    $rpTick = [int][Math]::Max(1, [Math]::Min(30, $BeatSeconds))
                    $ww = [Diagnostics.Stopwatch]::StartNew(); $retryWas = $lap.Retry
                    foreach ($r in (Invoke-SIPublishedCopyRangesParallel -ConnectionInfo $ci -Ranges $wave.ToArray() -Log $Log -StallSeconds $StallSeconds -Tick $beatNow -TickSeconds $rpTick @rpWave)) {
                        $lap.Ranges += [long]$r.Ms
                        if ($null -eq $r.Rows) { $gone = $true } else { $rows += [long]$r.Rows; if ($byMark) { $repaired += [long]$r.Repaired } }
                        if ([long]$r.Ms -gt $ms) { $ms = [long]$r.Ms }
                    }
                    $wms = [Math]::Max(0L, $ww.ElapsedMilliseconds - ($lap.Retry - $retryWas))
                    $lap.Work += $wms; $lap.Waves++; if ($wms -gt $lap.Longest) { $lap.Longest = $wms }
                    if ($gone) { break }
                    $ranges += $wave.Count; $hasFrom = $pf; $from = $pv
                }
                $lastMs = $ms
                # a range / a wave has ended: progress -- the caller's lock is kept alive
                & $beatNow
                $size = $(if ($null -ne $fit) { Get-SIDataNextSize -Current $size -ElapsedMs $ms -TargetMs $tgt -Minimum 1 -Fit $fit } else { & $nextSize $size $ms })
                $now = $clock.Elapsed.TotalSeconds
                if (-not $done -and ($now - $said) -ge $ProgressSeconds) {
                    $said = $now
                    & $Log 'INFO' ("published copies: {0}Pub -- {1:N0} range(s), {2:N0} row(s) written so far" -f $t, $ranges, $rows)
                }
            }
            if ($gone) { $missing.Add($t); continue }
            $null = & $Invoke (Get-SIPublishedCopyFigureSql) @{ Table = $t; Rows = [string]$rows; Ms = [string][Math]::Min([long][int]::MaxValue, $tw.ElapsedMilliseconds) } 'nonquery'
            if ($mode -eq 2) {
                $null = & $Invoke (Get-SIPublishedCopyFullDoneSql) @{ Table = $t } 'nonquery'
                $msg = ("published copies: {0}Pub -- the weekly full check: every record compared, {1:N0} had to be repaired{2}" -f $t, $repaired, $(if ($repaired -eq 0) { '' } elseif ($fullFirst) { " (this table's first check: it also takes what the earlier comparison left)" } else { ' (0 expected)' }))
                & $Log $(if ($repaired -gt 0 -and -not $fullFirst) { 'WARN' } else { 'INFO' }) $msg
            }
            $res.Tables++; $res.Rows += $rows; $res.Ranges += $ranges
            $tMs = $tw.ElapsedMilliseconds
            $item = [pscustomobject]@{ Table = $t; Rows = $rows; Mode = $mode; Repaired = $repaired; Compared = $null; Ranges = $ranges; Waves = $lap.Waves; Seconds = $tMs / 1000.0
                WorkSeconds = $lap.Work / 1000.0; LongestSeconds = $lap.Longest / 1000.0; RangeSeconds = $lap.Ranges / 1000.0; KeySeconds = $lap.Keys / 1000.0
                PausedSeconds = $lap.Paused / 1000.0; Pauses = $lap.Pauses; RetrySeconds = $lap.Retry / 1000.0
                OtherSeconds = [Math]::Max(0L, $tMs - $lap.Work - $lap.Keys - $lap.Paused - $lap.Retry) / 1000.0 }
            $copies.Add($item)
            if ($rows -gt 0 -or $tw.Elapsed.TotalSeconds -ge $ProgressSeconds) {
                & $Log 'INFO' ("published copies: {0}Pub -- {1:N0} row(s) written in {2:N0} range(s), {3:N0} s" -f $t, $rows, $ranges, $tw.Elapsed.TotalSeconds)
                # measurement only: a count that cannot be read, or a line that cannot be made, never stops the refresh
                try {
                    $cn = & $val (@(@(& $Invoke (Get-SIPublishedCopyComparedSql) @{ Table = $t } 'rows') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) 'N'
                    if ($null -ne $cn) { $item.Compared = [long]$cn }
                } catch { }
                try { & $Log 'INFO' ('published copies: ' + (Format-SIPublishedCopyTimeText -Lap $item)) } catch { }
            }
            if ($Phase) { try { $null = & $Phase ('close-out: copy {0}Pub' -f $t) $tw.Elapsed.TotalSeconds $rows } catch { } }
        }
        $res.Missing = $missing.ToArray(); $res.Copies = $copies.ToArray()
        $res.Ok = ($res.Tables -eq $script:SIPublishedCopyTables.Count)
        $res.Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
        $res
    } finally {
        if ($lockCn) {
            try { $lc = $lockCn.CreateCommand(); $lc.CommandText = "EXEC sp_releaseapplock @Resource = N'si-published-copy-refresh', @LockOwner = N'Session';"; [void]$lc.ExecuteNonQuery() } catch { }
            $lockCn.Dispose()
        }
        if ($null -ne $paceWas) { try { $null = Set-SISqlPacingUserAware -On $paceWas } catch { } }
        if ($pacer) { $pacer.WatchStarved = $false }
    }
}

function Get-SIDataCiSwapOpenSql {
    <# READS ONLY. 2026-10-29 The open mark of a replace of the findings per CI (engine\pro-data\_shared\SI-DataCi.ps1,
       Invoke-SIDataCiFindingSwap), as the one column CiFindingSwapOpen ('' when there is none). The same read as
       Get-SIDataCiFindingSwapOpenSql there (a test keeps the two equal). #>
    "SELECT CASE WHEN OBJECT_ID('sidata.ViewState') IS NULL THEN N'' ELSE ISNULL((SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = N'cifinding-swap'), N'') END AS CiFindingSwapOpen;"
}

function Get-SIDataCiSwapOpen {
    <#
        2026-10-29 Is a replace of the findings per CI under way (or stopped part-way)? The data sync replaces them a range at a
        time and keeps the mark open until the stored set is the staged one; meanwhile the source table is part old, part new.
        The copy refresh and the publish HOLD while it is open, so a half-replaced set never becomes what the pages show.
        Answers the mark's text ('open <collection>'), '' when there is none or it cannot be read (a read that fails is
        not a reason to hold: the copies were taken as before).
    #>
    param([scriptblock]$Invoke)
    if (-not $Invoke) { return '' }
    try {
        foreach ($r in @(& $Invoke (Get-SIDataCiSwapOpenSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $v = $null
            if ($r -is [System.Collections.IDictionary]) { if ($r.Contains('CiFindingSwapOpen')) { $v = $r['CiFindingSwapOpen'] } }
            elseif ($r.PSObject.Properties['CiFindingSwapOpen']) { $v = $r.CiFindingSwapOpen }
            if ($v -is [string] -and $v -match '^open\b') { return $v }
        }
    } catch { }
    ''
}

function Get-SIDataCiSwapOpenText {
    <# PURE. The one plain line while the findings per CI are being replaced (-Mark: Get-SIDataCiSwapOpen's answer). #>
    param([Parameter(Mandatory)][string]$Mark, [Parameter(Mandatory)][ValidateSet('copies', 'publish')][string]$What)
    $c = ($Mark -replace '^open\s*', '').Trim(); if (-not $c) { $c = 'the newest collection' }
    if ($What -eq 'copies') { return ('the copies the pages show wait: the findings per CI of {0} are being replaced by the data sync (or it stopped part-way) -- the pages keep showing the published run, and the copies are refreshed once the replace is whole' -f $c) }
    ('not published now: the findings per CI of {0} are being replaced by the data sync (or it stopped part-way) -- the pages keep showing the published run; a run publishes once the replace is whole' -f $c)
}

function Get-SIPublishedCopyCatchUpSql {
    <# The catch-up of the shown run's copies (sidata.PublishedCopyCatchUp), one row: Ready (the procedure is there), Stale,
       Refreshed, PublishedAt, CopiedAt, Ranged (#881: the copies can be refreshed range by range by the engine's driver --
       sidata.PublishedCopyRefreshRange is there), Now (the database's time, ISO text). @WhatIf = '1': only whether they are
       stale. @MarkFor (ISO text, '' = none): the engine refreshed the copies itself, range by range, for the publish of that
       PublishedAt -- only the claim (CopiedAt) is made, and only while that is still the publish shown. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PublishedRun') IS NULL
   OR NOT EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'sidata.PublishedCopyCatchUp') AND name = N'@Refreshed')
BEGIN
    SELECT CONVERT(bit, 0) AS Ready, CONVERT(bit, 0) AS Stale, CONVERT(bit, 0) AS Refreshed, CAST(NULL AS datetime2(0)) AS PublishedAt, CAST(NULL AS datetime2(0)) AS CopiedAt,
           CONVERT(bit, 0) AS Ranged, CAST(NULL AS nvarchar(30)) AS Now;
    RETURN;
END
DECLARE @s bit, @r bit, @p datetime2(0), @c datetime2(0), @w bit = CASE WHEN @WhatIf = N'1' THEN 1 ELSE 0 END,
        @m datetime2(0) = TRY_CONVERT(datetime2(0), NULLIF(@MarkFor, N''), 126), @now nvarchar(30) = CONVERT(nvarchar(30), SYSUTCDATETIME(), 126),
        @ranged bit = CASE WHEN OBJECT_ID(N'sidata.PublishedCopyRefreshRange') IS NOT NULL
                            AND EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'sidata.PublishedCopyCatchUp') AND name = N'@MarkFor') THEN 1 ELSE 0 END;
IF @m IS NOT NULL AND @ranged = 1
    EXEC sidata.PublishedCopyCatchUp @Stale = @s OUTPUT, @Refreshed = @r OUTPUT, @PublishedAt = @p OUTPUT, @CopiedAt = @c OUTPUT, @MarkFor = @m;
ELSE
    EXEC sidata.PublishedCopyCatchUp @WhatIf = @w, @Stale = @s OUTPUT, @Refreshed = @r OUTPUT, @PublishedAt = @p OUTPUT, @CopiedAt = @c OUTPUT;
-- 2026-10-29 the open replace of the findings per CI (the caller holds the copies while it is open)
SELECT CONVERT(bit, 1) AS Ready, ISNULL(@s, 0) AS Stale, ISNULL(@r, 0) AS Refreshed, @p AS PublishedAt, @c AS CopiedAt, @ranged AS Ranged, @now AS Now,
       CASE WHEN OBJECT_ID(N'sidata.ViewState') IS NULL THEN NULL ELSE (SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = N'cifinding-swap' AND Value LIKE N'open%') END AS CiFindingSwapOpen;
'@
}

function Get-SIPublishedCopyCatchUpText {
    <# PURE. The one plain line about the shown run's copies, or '' when there is nothing to say. -Result: Invoke-SIPublishedCopyCatchUp's.
       -AfterPublish (#881: every publish leaves the copies to be caught up right after it): a refresh is the normal course,
       said as how much it wrote -- never as a warning. #>
    param([Parameter(Mandatory)]$Result, [switch]$AfterPublish)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $fmt = { param($d) if ($null -eq $d) { 'never' } else { [string]::Format($inv, '{0:yyyy-MM-dd HH:mm} UTC', ([datetime]$d)) } }
    $how = ''
    if ($Result.PSObject.Properties['Refresh'] -and $Result.Refresh) { $how = [string]::Format($inv, ' ({0:N0} row(s) written in {1:N0} range(s), {2:N0} s)', $Result.Refresh.Rows, $Result.Refresh.Ranges, $Result.Refresh.Seconds) }
    if ($AfterPublish) {
        switch ([string]$Result.Action) {
            'refreshed' { return ('the merged assets'' pages (CIs and assets) now show the published run{0}' -f $how) }
            'current'   { return '' }
        }
    }
    $what = 'the merged assets'' pages (CIs and assets) showed a copy older than the run the web app shows (run published {0}, copy {1})' -f (& $fmt $Result.PublishedAt), (& $fmt $Result.CopiedAt)
    switch ([string]$Result.Action) {
        'refreshed'     { return ('{0} -- refreshed now{1}; every page shows the same run again' -f $what, $how) }
        'would-refresh' { return ('{0} -- the update would refresh it now' -f $what) }
        'held'          { return ('{0} -- not refreshed this time ({1}); the next wake-up tries again' -f $what, $(if ($Result.Reason) { $Result.Reason } else { 'another publish or refresh was running, or a copy is missing' })) }
        'failed'        { return ('the copies of the merged assets could not be checked or refreshed ({0}) -- the next wake-up tries again' -f $Result.Reason) }
    }
    ''
}

function Invoke-SIPublishedCopyCatchUp {
    <#
        The shown run's copies caught up when they are older than it (CopiedAt NULL or older than the publish). NEVER throws.
        Used by the pipeline runner after every publish attempt and on every wake-up (Invoke-SIDataPublishRun) and by the update
        (setup\Invoke-SIContainerUpdate.ps1 step 9g). -Invoke: the data database seam (sql, params, mode 'rows'); -WhatIf: only
        whether they are stale.
        #881 RANGE BY RANGE: on a database that has sidata.PublishedCopyRefreshRange the engine refreshes the copies itself
        (Invoke-SIPublishedCopyRefresh: the ranges at once, each its own short transaction, a progress line), and only when
        every range of every copy is done does it claim them (CopiedAt, for the publish it was for). An older
        database: the procedure as before. -AfterPublish: this run just published -- the refresh is said as INFO, not as a
        stale copy.
        Returns @{ Action ('not-yet' | 'current' | 'refreshed' | 'would-refresh' | 'held' | 'failed'); Stale; PublishedAt;
        CopiedAt; Reason; Lines; Refresh }. Said: one line when they were stale or could not be checked (a data-health
        warning; warn only, never a block), nothing when they are current.
        -Wave (2026-11-12): how one wave of ranges runs (handed to the range driver; default Invoke-SIPublishedCopyRangeWave) --
        the update runs it under its background beat, so one long wave never looks like a dead update.
    #>
    param([scriptblock]$Invoke, [switch]$WhatIf, [switch]$AfterPublish, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Beat, [scriptblock]$Wave,
          # #1489 handed to the range driver: each copy's time and rows (Invoke-SIPublishedCopyRefresh -Phase)
          [scriptblock]$Phase,
          # #1741 handed to the range driver: the stall rule (Invoke-SIPublishedCopyRefresh -StallSeconds; 0 = none) and how
          # often the beat may go (-BeatSeconds; not given = the driver's own default)
          [int]$StallSeconds = 0, [double]$BeatSeconds = -1)
    $res = [pscustomobject]@{ Action = 'not-yet'; Stale = $false; PublishedAt = $null; CopiedAt = $null; Reason = ''; Lines = @(); Refresh = $null }
    $bit = { param($x) ($x -eq $true) -or ([string]$x -in @('1', 'True', 'true')) }
    $ask = {
        param([string]$w, [string]$mark)
        $rows = @(& $Invoke (Get-SIPublishedCopyCatchUpSql) @{ WhatIf = $w; MarkFor = $mark } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { throw 'the database answered no result' }
        $r = $rows[0]
        $val = { param($n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
        [pscustomobject]@{ Ready = (& $bit (& $val 'Ready')); Stale = (& $bit (& $val 'Stale')); Refreshed = (& $bit (& $val 'Refreshed'))
                           PublishedAt = (& $val 'PublishedAt'); CopiedAt = (& $val 'CopiedAt'); Ranged = (& $bit (& $val 'Ranged')); Now = [string](& $val 'Now'); SwapOpen = [string](& $val 'CiFindingSwapOpen') }
    }
    try {
        if (-not $Invoke) { return $res }
        # first only ask (a database that refreshes range by range is refreshed by the engine itself, below)
        $a = & $ask '1' ''
        if (-not $a.Ready) { return $res }
        # 2026-10-29 never while the findings per CI are being replaced (their source table is part old, part new): one plain line
        if ($a.SwapOpen -match '^open\b') { $res.PublishedAt = $a.PublishedAt; $res.CopiedAt = $a.CopiedAt; $res.Stale = [bool]$a.Stale; $res.Action = 'held'; $res.Reason = (Get-SIDataCiSwapOpenText -Mark $a.SwapOpen -What copies); & $Log 'INFO' $res.Reason; return $res }
        $res.PublishedAt = $a.PublishedAt; $res.CopiedAt = $a.CopiedAt
        if (-not $a.Stale) { $res.Action = 'current' }
        elseif ($WhatIf) { $res.Stale = $true; $res.Action = 'would-refresh' }
        elseif ($a.Ranged -and $null -ne $a.PublishedAt -and $Invoke.PSObject.Properties['SIConnectionInfo'] -and $Invoke.SIConnectionInfo) {
            # review S3: the engine's range driver ONLY on a seam that can hand out connections -- it then takes the refresher
            # lock si-published-copy-refresh for the whole refresh. A seam without one (the update's) never refreshes unlocked:
            # it goes to the database's procedure below, which takes the same lock itself (another refresher = nothing done).
            $rfWave = @{}; if ($Wave) { $rfWave['RangeWave'] = $Wave }; if ($Phase) { $rfWave['Phase'] = $Phase }; if ($StallSeconds -gt 0) { $rfWave['StallSeconds'] = $StallSeconds }; if ($BeatSeconds -ge 0) { $rfWave['BeatSeconds'] = $BeatSeconds }
            $res.Refresh = Invoke-SIPublishedCopyRefresh -Invoke $Invoke -Log $Log -Beat $Beat @rfWave
            if ($res.Refresh.Held) { $res.Stale = $true; $res.Action = 'held'; $res.Reason = 'another refresh of the copies was running' }
            elseif (-not $res.Refresh.Ok) { $res.Stale = $true; $res.Action = 'held'; $res.Reason = ('a copy is not there: {0}' -f (@($res.Refresh.Missing) -join ', ')) }
            else {
                # every range of every copy is done: claimed for the publish it was for (PublishedAt as asked before it began)
                $m = & $ask '0' ([datetime]$a.PublishedAt).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
                if ($m.Refreshed) { $res.Action = 'refreshed' }
                else { $res.Stale = $true; $res.Action = 'held'; $res.Reason = 'a newer publish came while the copies were refreshed' }
            }
        } else {
            # an older database, or a seam without connections: the procedure refreshes (under the refresher lock) and claims them itself
            $o = & $ask '0' ''
            $res.Stale = $o.Stale -and -not $o.Refreshed
            $res.Action = if ($o.Refreshed) { 'refreshed' } elseif (-not $o.Stale) { 'current' } else { 'held' }
        }
    } catch {
        $res.Action = 'failed'; $res.Reason = $_.Exception.Message
    }
    $line = Get-SIPublishedCopyCatchUpText -Result $res -AfterPublish:$AfterPublish
    if ($line) { $res.Lines = @($line); & $Log $(if ($AfterPublish -and $res.Action -eq 'refreshed') { 'INFO' } else { 'WARN' }) $line }
    $res
}

function Invoke-SIPublishedCopyRunEnd {
    <#
        #1741 (3.1.107, Invardia's yes 2026-12-19): the copies the CI and asset pages read, written at a pipeline run's END --
        after the run record closed, while the runner still holds the install's lock (engine\flow\Invoke-SIJobFlowRun.ps1,
        $pipeRunOne). The early publish (#1650) moves only the pointer now; the daily mail and the verification no longer wait
        for the copies. Invoke-SIPublishedCopyCatchUp (copies current = one cheap read; stale = range by range, claimed only
        when every range is done) under -Beat, with THE STALL RULE (-StallSeconds: nothing written for that long = stopped).
        NEVER throws. Returns the catch-up's answer plus Stopped ($true = the stall rule stopped the writing; Reason says it).
    #>
    param([scriptblock]$Invoke, [scriptblock]$Beat, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Phase, [int]$StallSeconds = 3600, [double]$BeatSeconds = -1)
    $cu = @{}; if ($Phase) { $cu['Phase'] = $Phase }; if ($BeatSeconds -ge 0) { $cu['BeatSeconds'] = $BeatSeconds }
    $r = $null
    try { $r = Invoke-SIPublishedCopyCatchUp -Invoke $Invoke -Log $Log -AfterPublish -Beat $Beat -StallSeconds $StallSeconds @cu } catch { $r = $null }
    if ($null -eq $r) { $r = [pscustomobject]@{ Action = 'failed'; Stale = $true; PublishedAt = $null; CopiedAt = $null; Reason = 'the copies could not be checked'; Lines = @(); Refresh = $null } }
    $stopped = ([string]$r.Action -eq 'failed') -and ([string]$r.Reason -match 'the copy writing is stopped')
    $r | Add-Member -NotePropertyName Stopped -NotePropertyValue ([bool]$stopped) -Force
    $r
}

function Get-SIDataPublishSnapshotPruneSql {
    <# The executive-view copies no pointer names any more, past the data retention (the schema file stays additive: this
       removal lives here). Answers how many were removed. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.RiskExecViewSnapshot') IS NULL OR OBJECT_ID(N'sidata.PublishedRun') IS NULL BEGIN SELECT 0; RETURN; END
DELETE s FROM sidata.RiskExecViewSnapshot AS s
WHERE s.SnapshotAt < DATEADD(DAY, -ISNULL(TRY_CONVERT(int, @KeepDays), 90), SYSUTCDATETIME())
  AND NOT EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.ExecViewDetailedId = s.SnapshotId OR p.ExecViewSummaryId = s.SnapshotId);
SELECT @@ROWCOUNT;
'@
}

function Format-SIDataPublishTime {
    <# PURE. A UTC time as the ISO text the statements convert (style 126), or $null. #>
    param($Time)
    if ($null -eq $Time -or [string]$Time -eq '') { return $null }
    $d = if ($Time -is [datetime]) { [datetime]$Time } else { [datetime]::Parse([string]$Time, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
    $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-SIDataPublishText {
    <# PURE. The one plain line the run log says. -Result: Invoke-SIDataPublishRun's answer. #>
    param([Parameter(Mandatory)]$Result)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Result.Published) {
        $when = if ($Result.CollectionTime) { [string]::Format($inv, ' of {0:yyyy-MM-dd HH:mm} UTC', ([datetime]$Result.CollectionTime)) } else { '' }
        return ('the web app now shows this run: its collection{0} is published{1}' -f $when, $(if ($Result.Reason) { ' (' + ([string]$Result.Reason).TrimEnd(' ', ';') + ')' } else { '' }))
    }
    if ($Result.Skipped) { return ('the web app keeps showing the last complete run: {0}' -f $Result.Reason) }
    'the web app keeps showing the last complete run -- this run is not published: {0}' -f $Result.Reason
}

function Write-SIDataPublishCopiesLine {
    <# The publish batch's word on the shown run's copies (CopiesCaughtUp / CopiesNote), as one WARN line -- nothing when the
       copies were current. Never throws. #>
    param($Rows, [scriptblock]$Log = { param($l, $m) })
    try {
        $r = @(@($Rows) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        if ($null -eq $r) { return }
        $val = { param($n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
        $caught = & $val 'CopiesCaughtUp'; $note = [string](& $val 'CopiesNote')
        if (($caught -eq $true) -or ([string]$caught -in @('1', 'True', 'true'))) { & $Log 'WARN' 'the merged assets'' pages (CIs and assets) showed a copy older than the run the web app shows -- refreshed now; every page shows the same run again' }
        elseif ($note) { & $Log 'WARN' ('the copies of the merged assets could not be checked or refreshed ({0}) -- the next wake-up tries again' -f $note) }
    } catch { }
}

function Test-SIDataPublishWaitsForSync {
    <# PURE. 3.1.88 (#1641): is -Reason the publisher's answer "the newest data is still being prepared by the data sync" (jobs on
       their own schedules: a newer collection its data sync has not finished -- shown at the next wake-up after it ends)? #>
    param([AllowNull()][AllowEmptyString()][string]$Reason)
    [bool]("$Reason" -like 'the newest data is still being prepared by the data sync*')
}

function Set-SIDataPublishOwed {
    <# A trusted run whose publish failed on the way (a time-out, a lost connection) is still to be shown: what the publisher was
       asked is kept (sidata.ViewState 'publish-owed:...'), the next wake-up asks it again. NEVER throws: $true = kept. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][hashtable]$Prm)
    try {
        $how = '{0}|{1}|{2}' -f $Prm.Grains, $Prm.NeedCiBuild, $Prm.AllowPartial
        $null = & $Invoke @'
SET XACT_ABORT ON;
BEGIN TRAN;
DELETE FROM sidata.ViewState WHERE Name LIKE N'publish-owed:%';
INSERT sidata.ViewState (Name, Value) VALUES (N'publish-owed:run', @OwedRun), (N'publish-owed:from', @OwedFrom), (N'publish-owed:to', @OwedTo), (N'publish-owed:how', @OwedHow);
COMMIT;
'@ @{ OwedRun = [string]$Prm.FlowRunId; OwedFrom = [string]$Prm.RunStartedUtc; OwedTo = [string]$Prm.RunEndedUtc; OwedHow = $how } 'nonquery'
        $true
    } catch { $false }
}

function Clear-SIDataPublishOwed {
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try { $null = & $Invoke "DELETE FROM sidata.ViewState WHERE Name LIKE N'publish-owed:%';" @{} 'nonquery' } catch { }   # (left behind: the next wake-up looks again)
}

function Get-SIDataPublishOwed {
    <# The run that is still to be shown (Set-SIDataPublishOwed): @{ FlowRunId; RunStartedUtc; RunEndedUtc; Grains; NeedCiBuild;
       AllowPartial }, $null = none. It is dropped when the web app shows it already, or when a newer run has begun to write its
       data (that run is shown at its own end; the tables are no longer this run's). NEVER throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $rows = @(& $Invoke @'
IF OBJECT_ID(N'sidata.ViewState') IS NULL BEGIN SELECT TOP (0) N'' AS Run; RETURN; END;
DECLARE @run nvarchar(64), @from nvarchar(64), @to nvarchar(64), @how nvarchar(64), @end datetime2(3);
SELECT @run = MAX(CASE WHEN Name = N'publish-owed:run' THEN Value END), @from = MAX(CASE WHEN Name = N'publish-owed:from' THEN Value END),
       @to = MAX(CASE WHEN Name = N'publish-owed:to' THEN Value END), @how = MAX(CASE WHEN Name = N'publish-owed:how' THEN Value END)
FROM sidata.ViewState WHERE Name LIKE N'publish-owed:%';
SET @end = TRY_CONVERT(datetime2(3), @to, 126);
SELECT @run AS Run, @from AS StartedUtc, @to AS EndedUtc, @how AS How,
       CASE WHEN @end IS NULL OR EXISTS (SELECT 1 FROM sidata.PublishedRun WHERE Name = N'current' AND (FlowRunId = @run OR DetailedCollectionTime > @end))
              OR EXISTS (SELECT 1 FROM sidata.Collection WHERE Kind = N'Detailed' AND CollectionTime > @end)
              OR EXISTS (SELECT 1 FROM sidata.RiskExecView WHERE GeneratedAt > @end)
              OR EXISTS (SELECT 1 FROM sidata.CiBuildState WHERE Name = N'LastBuildStart' AND CONVERT(datetime2(3), SWITCHOFFSET(TRY_CONVERT(datetimeoffset(7), LEFT(Value, 64)), 0)) > @end)
            THEN 1 ELSE 0 END AS Dropped
WHERE @run IS NOT NULL;
'@ @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $null }
        $r = $rows[0]; $val = { param($n) if ($r -is [System.Collections.IDictionary]) { [string]$r[$n] } elseif ($r.PSObject.Properties[$n]) { [string]$r.$n } else { '' } }
        $how = @((& $val 'How') -split '\|')
        if (-not (& $val 'Run')) { return $null }
        if ((& $val 'Dropped') -ne '0' -or $how.Count -ne 3) { Clear-SIDataPublishOwed -Invoke $Invoke; return $null }
        @{ FlowRunId = (& $val 'Run'); RunStartedUtc = (& $val 'StartedUtc'); RunEndedUtc = (& $val 'EndedUtc'); Grains = $how[0]; NeedCiBuild = $how[1]; AllowPartial = $how[2] }
    } catch { $null }
}

function Invoke-SIDataPublishRun {    <#
        Publish (or not) one ended run. NEVER throws. -Invoke: the data database seam (sql, params, mode 'rows'), $null = no
        database (nothing to publish). -State + -Map: a pipeline run (Source 'run'); -Source 'schedules': no run, the
        newest complete collection; -Source 'update': an install that has data and NOTHING published yet (the update that
        brought the published run) is published once -- the newest complete collection, its copies filled -- and every later
        wake-up only reads that something is published and catches up the shown run's copies when they are older than it
        (Invoke-SIPublishedCopyCatchUp). Returns @{ Published; Skipped (the run was not eligible -- the
        database was not asked); Reason; CollectionId; CollectionTime; Partial; Text }.
        -SkipCopyCatchUp (the run's end, live 2026-11-09/10): only the decision and the pointer -- the copies are caught up by
        the same wake-up AFTER the update hand-off and the lock release, under the wake-up's own beat (Invoke-SIJobFlowRun.ps1,
        the upkeep). A long copy refresh at the run's end held the run's report, the lock and the waiting update back, and a
        large install's runner was stopped as dead in it.
    #>
    param([scriptblock]$Invoke, $State, $Map, $Previous, [ValidateSet('run', 'schedules', 'update')][string]$Source = 'run', [string]$SolutionVersion = '',
          [bool]$AllowPartial = (Test-SIPublishPartialRun), [int]$RetentionDays = 0, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Beat,
          [switch]$SkipCopyCatchUp,
          # 3.1.88 (#1650): the run is still going and its data sync step has just succeeded -- Get-SIDataPublishEarlyEligibility
          # decides instead of Get-SIDataPublishEligibility; its end time is now; a run not eligible (yet) is skipped quietly
          # and keeps no 'refused' row (its end decides that)
          [switch]$Early,
          # SI_Data_ShowFindingsFirst: with -Early, the data sync step still runs and its findings are ready
          [switch]$FindingsReady,
          # #1489 each copy's time and rows when the copies are caught up here (Invoke-SIPublishedCopyCatchUp -Phase)
          [scriptblock]$Phase)
    $res = [pscustomobject]@{ Published = $false; Skipped = $false; Reason = ''; CollectionId = $null; CollectionTime = $null; Partial = $false; Text = '' }
    $owed = $null; $prm = $null; $asked = $false
    $cuPh = @{}; if ($Phase) { $cuPh['Phase'] = $Phase }   # #1489 (only when given: a stand-in catch-up of a test has no -Phase)
    try {
        if (-not $Invoke) { $res.Skipped = $true; $res.Reason = 'this install has no database'; $res.Text = Get-SIDataPublishText -Result $res; return $res }
        if ($Source -eq 'update') {
            # one read on every wake-up; the publisher (its lock, its checks) only while nothing is published
            $n = @(& $Invoke "SELECT CASE WHEN OBJECT_ID(N'sidata.PublishedRun') IS NULL OR OBJECT_ID(N'sidata.PublishedRunSet') IS NULL THEN 1 ELSE (SELECT COUNT(*) FROM sidata.PublishedRun WHERE Name = N'current') END AS N" @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            $has = if ($n.Count) { $v = if ($n[0] -is [System.Collections.IDictionary]) { $n[0]['N'] } else { $n[0].N }; [int]$v -gt 0 } else { $true }
            # a run is published: its copies of the merged assets caught up when they are older than it (one cheap read when not)
            # a trusted run whose publish failed on the way is asked for again first
            if ($has) { $owed = Get-SIDataPublishOwed -Invoke $Invoke }
            if ($has -and -not $owed) { $null = Invoke-SIPublishedCopyCatchUp -Invoke $Invoke -Log $Log -Beat $Beat @cuPh; $res.Skipped = $true; $res.Reason = 'a run is published'; return $res }
        }
        $prm = @{ Source = $Source; FlowRunId = ''; RunStartedUtc = ''; RunEndedUtc = ''; SolutionVersion = $SolutionVersion
                  Grains = 'Detailed,Summary'; NeedCiBuild = '0'; AllowPartial = $(if ($AllowPartial) { '1' } else { '0' }); RefuseWhy = ''
                  SnapshotKeepDays = $(if ($RetentionDays -gt 0) { $RetentionDays } elseif ([int]$global:SI_Pro_DataRetentionDays -gt 0) { [int]$global:SI_Pro_DataRetentionDays } else { 90 }) }
        if ($owed) { $prm.Source = 'run'; foreach ($k in @($owed.Keys)) { $prm[$k] = $owed[$k] } }
        elseif ($Source -eq 'run') {
            if (-not $State) { throw 'no run record' }
            if ($Early) {
                $el = Get-SIDataPublishEarlyEligibility -State $State -Map $Map -FindingsReady:$FindingsReady
                if (-not $el.Eligible) { $res.Skipped = $true; $res.Reason = $el.Why; $res.Text = ''; return $res }
            } else {
            $el = Get-SIDataPublishEligibility -State $State -Map $Map -Previous $Previous
            }
            $prm.FlowRunId = [string]$State.FlowRunId
            # a re-run that finishes the run before it: the run's own collection is looked for from THAT run's start
            $prm.RunStartedUtc = Format-SIDataPublishTime $(if ($el.StartedUtc) { $el.StartedUtc } else { $State.StartedUtc })
            if ($el.Eligible -and $el.ContinuesRunId) { & $Log 'INFO' ('this re-run finishes run {0} (every step before the re-run succeeded there): the two are published as one run' -f $el.ContinuesRunId) }
            # (early: the run has not ended -- its collection is looked for up to now)
            $prm.RunEndedUtc = Format-SIDataPublishTime $(if ($State.EndedUtc -and -not $Early) { $State.EndedUtc } else { [datetime]::UtcNow })
            if (-not $el.Eligible) {
                $res.Skipped = $true; $res.Reason = $el.Why; $res.Text = Get-SIDataPublishText -Result $res
                & $Log 'INFO' $res.Text
                # a run of the WHOLE pipeline that did not end trusted is what the banner calls "the newest run did not
                # complete": its reason is kept (a stage or a step run on its own is not a run of the data, and is not kept)
                if (Test-SIDataPublishWholeRun -State $State) {
                    $prm.RefuseWhy = $el.Why
                    try { Write-SIDataPublishCopiesLine -Rows @(& $Invoke (Get-SIDataPublishSql) $prm 'rows') -Log $Log } catch { & $Log 'WARN' ('why this run is not shown could not be kept ({0})' -f $_.Exception.Message) }
                    # #881 the shown run's copies caught up when they are older than it (range by range)
                    if (-not $SkipCopyCatchUp) { $null = Invoke-SIPublishedCopyCatchUp -Invoke $Invoke -Log $Log -Beat $Beat @cuPh }
                }
                return $res
            }
            $prm.Grains = $el.Grains; $prm.NeedCiBuild = $(if ($el.NeedCiBuild) { '1' } else { '0' })
        }
        # the rows as one list, however the seam hands them back (one array, or one row after the other)
        $asked = $true
        $rows = @(& $Invoke (Get-SIDataPublishSql) $prm 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { throw 'the database answered no result' }
        $r = $rows[0]
        $val = { param($n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
        $bit = { param($x) ($x -eq $true) -or ([string]$x -in @('1', 'True', 'true')) }
        $res.Published = & $bit (& $val 'Published')
        $res.Reason = [string](& $val 'Reason')
        $res.CollectionId = & $val 'CollectionId'
        $res.CollectionTime = & $val 'CollectionTime'
        $res.Partial = & $bit (& $val 'Partial')
        # answered: no longer owed (only a passing 'not now' keeps it for the next wake-up)
        if ($owed -and ($res.Published -or $res.Reason -notmatch 'another publish was running|are being replaced by the data sync')) { Clear-SIDataPublishOwed -Invoke $Invoke }
        # an attempt that did not publish caught up the shown run's copies when they were older than it: said (a data-health warning)
        Write-SIDataPublishCopiesLine -Rows $rows -Log $Log
        # #881 the copies follow the pointer range by range, right after it moved (CopiedAt only when every range is done); an
        # attempt that did not publish catches up copies older than the shown run the same way
        if (-not $SkipCopyCatchUp) { $null = Invoke-SIPublishedCopyCatchUp -Invoke $Invoke -Log $Log -AfterPublish:$res.Published -Beat $Beat @cuPh }
        # 'schedules': nothing newer is the normal answer of most wake-ups -- not said ('update': nothing complete yet, the same)
        # 3.1.88 (#1641): a newer collection its data sync has not finished yet is held -- said once per wake-up, as a wait
        if ($Source -eq 'schedules' -and -not $res.Published -and (Test-SIDataPublishWaitsForSync -Reason $res.Reason)) {
            $res.Skipped = $true; $res.Text = [string]$res.Reason
            & $Log 'INFO' $res.Text
            return $res
        }
        if (($Source -in @('schedules', 'update')) -and -not $res.Published -and -not $owed) { $res.Skipped = $true; $res.Text = ''; return $res }
        $res.Text = Get-SIDataPublishText -Result $res
        # 3.1.88 (#1650): published while the run goes on -- said so
        if ($Early -and $FindingsReady -and $res.Published) { $res.Text += ' -- as soon as its findings were stored; the remediation tasks of this run follow' }
        elseif ($Early -and $res.Published) { $res.Text += ' -- as soon as its data sync finished; the steps after it no longer hold the pages back' }
        # #901 / #1746 published with reports not complete in this run (shown at their last complete result, or with no result
        # yet): said as a WARNING, by name (never a silent publish)
        & $Log $(if ($res.Published -and [string]$res.Reason -notmatch 'report\(s\) not complete in this run') { 'INFO' } else { 'WARN' }) $res.Text
        if ($res.Published) {
            try { $null = & $Invoke (Get-SIDataPublishSnapshotPruneSql) @{ KeepDays = [string]$prm.SnapshotKeepDays } 'scalar' }
            catch { & $Log 'WARN' ('the older executive-view copies were not removed this time ({0}) -- the next publish tries again' -f $_.Exception.Message) }
        }
    } catch {
        $res.Published = $false
        # a trusted run at its end (not -Early: its end asks again) is asked for again by the next wake-up
        $again = [bool]$owed -or ($asked -and $Source -eq 'run' -and -not $Early -and $prm -and (Set-SIDataPublishOwed -Invoke $Invoke -Prm $prm))
        $res.Reason = ('it could not be published ({0}) -- {1}' -f $_.Exception.Message, $(if ($again) { 'the next wake-up tries again' } else { 'the next trusted run publishes' }))
        $res.Text = Get-SIDataPublishText -Result $res
        & $Log 'WARN' $res.Text
    }
    $res
}
