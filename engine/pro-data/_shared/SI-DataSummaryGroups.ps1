#Requires -Version 5.1
<#
    THE SUMMARY GROUPINGS, STORED PER COLLECTION (Pro; REQUIREMENTS #636 -- owner 2026-10-19: "summary could be build as views
    with the detailed data instead"). The data sync writes, once per complete Detailed collection, the groupings of
    data-model\summary-groupings.locked.json -- computed by THE engine function (engine\_shared\SI-SummaryGroupings.ps1
    Invoke-SISummaryGrouping -AsSql) from the collection's findings -- into sidata.SummaryGroup (every finding),
    sidata.SummaryGroupCounted (#264: without the exempted ones) and sidata.SummaryGroupState (built at, the definition's hash,
    how many groups). The grouped views page, sort and filter those typed, indexed rows -- never a GROUP BY over every finding
    per request, never a second Risk Analysis (the pattern of sidata.CveSummary, #767).
    EXISTING INSTALLS: the schema adds the tables (the updater applies sql\si-data-schema.sql); the next data sync fills every
    stored complete collection, newest first, within a time budget (the rest follow on the next runs). #1217 (live 2026-11-12,
    a large install: the Summary of the ONLY collection the web app listed -- the published one -- said "not built ... comes
    with the next data sync" for a day and would have kept saying it): a collection the web app can show is NEVER left to a
    later run -- the published collection, the complete one before it (the list and the comparison show it, the retention
    keeps it) and every complete collection newer than the published one (the run's own, published at the end of the run)
    are written first and the time budget never stops them; the budget paces only the older ones. Before, the budget let
    only the newest through when one collection took longer than the budget, so a published collection whose grouped rows
    were missed once (its prepared context failed that run) was passed over by every run after it. #1218 (owner 2026-11-12:
    "Last 7 runs"): the retention keeps the newest SI_Data_KeepCollections complete collections, so the shown set is the
    published one + the newest kept ones at or before it (TOP (that count)) + the newer ones. A collection is written
    again when it was derived or prepared again after its rows were built, or when the definition changed. Until a collection
    has its rows the grouped view says they are being prepared. The retention removes them with the collection
    (Get-SIDataPurgeCollectionSql). Never fails the data sync.
#>

if (-not (Get-Command -Name Invoke-SISummaryGrouping -ErrorAction SilentlyContinue)) {
    . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-SummaryGroupings.ps1'))
}

function Get-SIDataSummaryGroupsSchemaCheckSql {
    <# 1 when the database carries the three tables, every finding column the definition reads and the published collection's view (#1217); else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.SummaryGroup') IS NOT NULL AND OBJECT_ID('sidata.vPublishedCollection') IS NOT NULL AND OBJECT_ID('sidata.SummaryGroupCounted') IS NOT NULL AND OBJECT_ID('sidata.SummaryGroupState') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'HasExploit') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskRating') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'DepartmentId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'Category') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'Subcategory') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'ContextAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'ResolvedAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'CiLifecycleAt') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'MitreTactics') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'MitreTechniques') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ComplianceTags') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'Cvss') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroupState', 'Groupings') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroup', 'AttributesJson') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroupCounted', 'AttributesJson') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'FixRemediation') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'SourceFirstDetected') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataSummaryGroupsPendingSql {
    <#
        Complete Detailed collections whose views' columns are derived (risk rating, exploit flag) and whose context is prepared
        (category, subcategory), and whose grouped rows are missing -- new loads and, once, every collection stored before the
        tables existed -- older than the derive, the prepared context, the departments' resolution (ResolvedAt: the department
        grouping) or the CI lifecycle's stamp (CiLifecycleAt: the active-CI filter) (#1478), or built from another definition (@Hash). Never a
        retired collection.
        #1217 Shown = 1: a collection the web app can show -- the published one (sidata.vPublishedCollection) and the complete
        one before it, or one newer than the published one (the run's own, published at the end of the run). Those come first
        (newest first), then the rest, newest first; the caller never leaves a Shown one to a later run.
        #1218 -Keep: the web app can show every collection the retention keeps -- the newest -Keep complete ones at or before
        the published one are Shown (TOP (-Keep); at least 2; not given = 2, the old rule).
    #>
    param([int]$Keep = 2)
    $k = [Math]::Max(2, $Keep)
    $live = ''; $liveK = ''
    if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c'; $liveK = Get-SIDataLiveFilter -Alias 'k' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    $pub = "(SELECT TOP (1) pc.CollectionTime FROM sidata.vPublishedCollection AS pc WHERE pc.Kind = N'Detailed')"
    $shown = "CASE WHEN c.CollectionTime >= $pub OR c.CollectionId IN (SELECT TOP ($k) k.CollectionId FROM sidata.Collection AS k WHERE k.Status = 'Complete' AND k.Kind = 'Detailed'$liveK AND k.CollectionTime <= $pub ORDER BY k.CollectionTime DESC) THEN 1 ELSE 0 END"
    "SELECT c.CollectionId, c.CollectionTime, $shown AS Shown FROM sidata.Collection AS c LEFT JOIN sidata.SummaryGroupState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.DerivedAt IS NOT NULL AND c.ContextAt IS NOT NULL AND (s.CollectionId IS NULL OR s.BuiltAt < c.DerivedAt OR s.BuiltAt < c.ContextAt OR s.BuiltAt < c.ResolvedAt OR s.BuiltAt < c.CiLifecycleAt OR s.DefinitionHash <> @Hash)$live ORDER BY Shown DESC, c.CollectionTime DESC"
}

function Get-SIDataSummaryGroupsLifecycleSchemaCheckSql {
    <# #1355: 1 when the database carries what the grouped Summary rows need AND the lifecycle tables (the findings the lifecycle
       view counts, their groupings and their mark) and the key figures' table; else 0. #>
    (Get-SIDataSummaryGroupsSchemaCheckSql).Replace(' THEN 1 ELSE 0 END', " AND OBJECT_ID('sidata.FindingLifecycleRisk') IS NOT NULL AND OBJECT_ID('sidata.SummaryGroupLifecycle') IS NOT NULL AND OBJECT_ID('sidata.SummaryGroupLifecycleState') IS NOT NULL AND OBJECT_ID('sidata.KeyFigure') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'KeyFiguresAt') IS NOT NULL THEN 1 ELSE 0 END")
}

function Get-SIDataSummaryGroupsLifecyclePendingSql {
    <#
        #1355: the complete Detailed collections whose key figures stored the findings the lifecycle view counts (the marker KeyFigure
        meta 'lifecycle_rows', written in the same transaction as sidata.FindingLifecycleRisk) and whose lifecycle groupings are
        missing, older than those figures or of another definition (@Hash). Newest first. A collection figured before the marker
        existed is never pending: the views do not offer the choice for it (owner 2026-11-24: hide, no back-fill).
    #>
    $live = ''
    if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.SummaryGroupLifecycleState AS s ON s.CollectionId = c.CollectionId" +
    " WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.KeyFiguresAt IS NOT NULL" +
    " AND EXISTS (SELECT 1 FROM sidata.KeyFigure AS k WHERE k.CollectionId = c.CollectionId AND k.Block = N'meta' AND k.Figure = N'lifecycle_rows')" +
    " AND (s.CollectionId IS NULL OR s.BuiltAt < c.KeyFiguresAt OR s.DefinitionHash <> @Hash)$live ORDER BY c.CollectionTime DESC"
}

function Invoke-SIDataSummaryGroupsLifecycle {
    <#
    .SYNOPSIS  #1355 Writes the grouped Summary rows of the findings the "Within Accepted Lifecycle" view counts (after the key figures,
               which store those findings). Never throws.
    .NOTES     The SAME engine statement as the grouped Summary rows (Invoke-SISummaryGrouping -AsSql -Lifecycle), over
               sidata.FindingLifecycleRisk. Every pending collection is written in this run (the key figures bound how many have
               the marker: the kept ones), paced by the database's own load. Until a collection has them the Summary view does not
               offer the choice for it.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, $Plan)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
        if (([int](& $Invoke (Get-SIDataSummaryGroupsLifecycleSchemaCheckSql) @{} 'scalar')) -ne 1) {
            & $Log 'INFO' 'groupings   : the database does not have the tables of the "Within Accepted Lifecycle" Summary rows yet (the updater adds them) -- the Summary view does not offer that choice until then.'
            return [pscustomobject]@{ Status = 'no-schema'; Collections = 0 }
        }
        $pending = @(@(& $Invoke (Get-SIDataSummaryGroupsLifecyclePendingSql) @{ Hash = $Plan.Hash } 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
        if ($DryRun) {
            & $Log 'INFO' ("groupings   : {0} collection(s) would get their `"Within Accepted Lifecycle`" Summary rows; nothing is written." -f $pending.Count)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Pending = $pending.Count }
        }
        if ($pending.Count -eq 0) { return [pscustomobject]@{ Status = 'ok'; Collections = 0; Pending = 0; Groups = 0 } }
        $sql = Invoke-SISummaryGrouping -AsSql -Lifecycle -Plan $Plan
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        $done = 0; $groups = [long]0
        foreach ($p in $pending) {
            if ($paced) { $null = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log }
            $cid = $(if ($p -is [System.Collections.IDictionary]) { $p['CollectionId'] } else { $p.CollectionId })
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $n = if (Get-Command -Name Invoke-SIDataNarrowOrWide -ErrorAction SilentlyContinue) { Invoke-SIDataNarrowOrWide -Invoke $Invoke -Sql $sql -Params @{ CollectionId = [int]$cid; Hash = $Plan.Hash } -Mode 'scalar' -CollectionId ([long]$cid) -What 'the "Within Accepted Lifecycle" Summary rows' -Log $Log }
                  else { & $Invoke $sql @{ CollectionId = [int]$cid; Hash = $Plan.Hash } 'scalar' }
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            if ("$n" -match '^\d+$') { $groups += [long]"$n" }
            $done++
        }
        & $Log 'OK' ("groupings   : {0} collection(s) got their `"Within Accepted Lifecycle`" Summary rows ({1} group(s))" -f $done, $groups)
        return [pscustomobject]@{ Status = 'ok'; Collections = $done; Groups = $groups; Pending = 0 }
    } catch {
        & $Log 'WARN' ("groupings   : the `"Within Accepted Lifecycle`" Summary rows were not completed this run -- {0}. They are tried again on the next run; until then the Summary view does not offer that choice for the collection." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

function Get-SIDataSummaryGroupsSql {
    <# ONE collection (@CollectionId, @Hash): THE engine function's statement (Invoke-SISummaryGrouping -AsSql). #>
    param($Plan)
    Invoke-SISummaryGrouping -AsSql -Plan $Plan
}

# #1480 the finding columns a merge can change for a finding (its asset, and what a later step works out from the asset): a
# grouping key on one of them matches ANY value (its old value is no longer stored); the asset key itself matches the merged
# assets; every other key is the finding's own (its load, its own JSON) and matches its value
$script:SIDataScopedAssetColumn = 'f.AssetKey'
$script:SIDataScopedAssetBound = @('f.Tier', 'f.DepartmentId', 'f.AssetName', 'f.ExemptionId', 'f.CiLifecycle')

function Get-SIDataSummaryGroupsScopedSql {
    <#
        #1480 ONE collection (@CollectionId, @Hash) whose findings a new merge moved (sidata.MergeScope): only the groups the
        merged assets touch, computed by THE engine statement (Get-SISummaryGroupingSqlText -Changes: its one read of the
        collection's findings into #f, its per-grouping aggregates over the groups in #ak and its attributes -- word for word)
        and written in place of those groups' stored rows, in ONE transaction; the state's counts moved by the rows taken out
        and put in, its time / hash kept. THE TOUCHED GROUPS (#ak), per grouping: the groups of the collection's findings and
        its stored rows whose keys match a finding on a merged asset (#fx, whatever its CI's lifecycle) -- an asset key when it
        is a merged asset, a key the asset decides ($script:SIDataScopedAssetBound) any value, every other key its value. So
        the asset grouping rebuilds the merged assets' groups, a recommendation grouping their recommendations, the tier and
        department groupings in whole. -1 when the collection's rows are not built of this definition (the run's step builds
        them). Throws when the engine statement no longer has the parts this one is made of (the collection then takes
        today's full path; a test holds the parts).
    #>
    param($Plan)
    if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
    $groupings = @($Plan.Groupings)
    $text = Get-SISummaryGroupingSqlText -Plan $Plan -Groupings $groupings -Changes
    $life = Get-SISummaryGroupingLifecycleSql
    $fm = [regex]::Match($text, '(?s)CREATE TABLE #f \(.*?(?=CREATE TABLE #fx \()')
    $where = 'WHERE f.CollectionId = @CollectionId' + $life + ';'
    if (-not $fm.Success -or -not $fm.Value.Contains($where) -or -not $fm.Value.Contains('INSERT #f (')) { throw 'the summary groupings statement no longer reads the findings the way the scoped rebuild takes it' }
    $fBlock = $fm.Value
    $fxBlock = $fBlock.Replace('CREATE TABLE #f (', 'CREATE TABLE #fx (').Replace('INSERT #f (', 'INSERT #fx (').Replace($where, 'WHERE f.CollectionId = @CollectionId AND f.AssetKey IN (SELECT sa.K FROM #sa AS sa);')
    $mm = [regex]::Match($text, '(?s)CREATE TABLE #s \(.*?(?=DECLARE @recomputed)')
    if (-not $mm.Success -or -not $mm.Value.Contains('EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = ')) { throw 'the summary groupings statement no longer computes the groups the way the scoped rebuild takes it' }
    $middle = $mm.Value
    $apply = {
        param($a, $tk, $f)
        "`r`nCROSS APPLY (SELECT MIN(t.V COLLATE Latin1_General_100_BIN2) COLLATE DATABASE_DEFAULT AS V FROM (SELECT LEFT(LTRIM(RTRIM(ts.[value])), $($f.Max)) AS V FROM STRING_SPLIT($a.x_$($f.Name), N';') AS ts WHERE LTRIM(RTRIM(ts.[value])) <> N'') AS t GROUP BY t.V) AS $tk"
    }
    $ak = foreach ($g in $groupings) {
        $gid = $g.Id.Replace("'", "''")
        $fExpr = @(); $xExpr = @(); $fApply = ''; $xApply = ''
        for ($i = 0; $i -lt 3; $i++) {
            $kf = $g.Keys[$i]
            if (-not $kf) { $fExpr += "N''"; $xExpr += $null; continue }
            $fd = $Plan.Fields[$kf]
            if ($fd.Kind -eq 'tokens') { $fApply = & $apply 'f' 'tk' $fd; $xApply = & $apply 'x' 'xk' $fd; $fExpr += 'tk.V'; $xExpr += 'xk.V' }
            else { $fExpr += ('f.x_' + $kf); $xExpr += ('x.x_' + $kf) }
        }
        $pred = {
            param([string[]]$c)
            $assetP = @(); $eq = @()
            for ($i = 0; $i -lt 3; $i++) {
                $kf = $g.Keys[$i]; if (-not $kf) { continue }
                $fd = $Plan.Fields[$kf]
                if ($fd.Sql -eq $script:SIDataScopedAssetColumn) { $assetP += ("EXISTS (SELECT 1 FROM #sa AS sa WHERE LEFT(LTRIM(RTRIM(sa.K)), {0}) = {1})" -f $fd.Max, $c[$i]) }
                elseif ($script:SIDataScopedAssetBound -contains $fd.Sql) { }
                else { $eq += ('{0} = {1}' -f $xExpr[$i], $c[$i]) }
            }
            $ex = "EXISTS (SELECT 1 FROM #fx AS x$xApply$(if ($eq.Count) { ' WHERE ' + ($eq -join ' AND ') }))"
            (@($assetP) + @($ex)) -join ' AND '
        }
        $st = @('g.Key1', 'g.Key2', 'g.Key3')
@"
INSERT #ak (GroupingId, Key1, Key2, Key3)
SELECT N'$gid', c.K1, c.K2, c.K3 FROM (
    SELECT $($fExpr[0]) AS K1, $($fExpr[1]) AS K2, $($fExpr[2]) AS K3 FROM #f AS f$fApply WHERE $(& $pred $fExpr)
    UNION SELECT g.Key1, g.Key2, g.Key3 FROM sidata.SummaryGroup AS g WHERE g.CollectionId = @CollectionId AND g.GroupingId = N'$gid' AND $(& $pred $st)
    UNION SELECT g.Key1, g.Key2, g.Key3 FROM sidata.SummaryGroupCounted AS g WHERE g.CollectionId = @CollectionId AND g.GroupingId = N'$gid' AND $(& $pred $st)
) AS c;
"@
    }
    $mCols = @($Plan.Measures | ForEach-Object { $_.Id })
    $list = "GroupingId, Key1, Key2, Key3, Label, $($mCols -join ', '), AttributesJson"
    $gids = (';' + ((@($groupings | ForEach-Object { $_.Id })) -join ';') + ';').Replace("'", "''")
    $match = 'EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = g.GroupingId AND ak.Key1 = g.Key1 AND ak.Key2 = g.Key2 AND ak.Key3 = g.Key3)'
@"
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF NOT EXISTS (SELECT 1 FROM sidata.SummaryGroupState AS st WHERE st.CollectionId = @CollectionId AND st.DefinitionHash = @Hash AND st.Groupings = N'$gids') BEGIN SELECT CONVERT(int, -1); RETURN; END;
CREATE TABLE #sa (K NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #sa (K) SELECT ms.FromKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId UNION SELECT ms.ToKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId;
$fBlock
$fxBlock
CREATE TABLE #ak (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                  Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
$($ak -join "`r`n")
CREATE INDEX ix ON #ak (GroupingId, Key1, Key2, Key3);
$middle
DECLARE @findings BIGINT = (SELECT COUNT_BIG(*) FROM #f);
DECLARE @dg INT, @dc INT, @ig INT, @ic INT;
BEGIN TRAN;
DELETE g FROM sidata.SummaryGroup AS g WHERE g.CollectionId = @CollectionId AND $match;
SET @dg = @@ROWCOUNT;
INSERT sidata.SummaryGroup (CollectionId, $list)
SELECT @CollectionId, $list FROM #s WHERE Counted = 0;
SET @ig = @@ROWCOUNT;
DELETE g FROM sidata.SummaryGroupCounted AS g WHERE g.CollectionId = @CollectionId AND $match;
SET @dc = @@ROWCOUNT;
INSERT sidata.SummaryGroupCounted (CollectionId, $list)
SELECT @CollectionId, $list FROM #s WHERE Counted = 1;
SET @ic = @@ROWCOUNT;
UPDATE sidata.SummaryGroupState SET Groups = Groups - @dg + @ig, CountedGroups = CountedGroups - @dc + @ic, Findings = @findings WHERE CollectionId = @CollectionId;
COMMIT;
SELECT @ig;
"@
}

function Invoke-SIDataSummaryGroupsScoped {
    <# #1480 The scoped grouped Summary rows of ONE collection whose findings a new merge moved (Get-SIDataSummaryGroupsScopedSql).
       Throws on a failure (the collection then takes today's full path). #>
    param([Parameter(Mandatory)]$Scope, $Plan)
    $i = $Scope.Invoke
    if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
    if (([int](& $i (Get-SIDataSummaryGroupsSchemaCheckSql) @{} 'scalar')) -ne 1) { return }
    & $i (Get-SIDataSummaryGroupsScopedSql -Plan $Plan) @{ CollectionId = [int]$Scope.CollectionId; Hash = $Plan.Hash } 'scalar'
}

function Register-SIDataScopedStepsSummaryGroups {
    <# #1480 This file's scoped step (the grouped Summary rows; the lifecycle rows stay today's full step), registered with the
       scoped re-derive (SI-DataScopedRederive.ps1 calls every Register-SIDataScopedSteps* function once it is loaded). #>
    if (-not (Get-Command -Name Register-SIDataScopedStep -ErrorAction SilentlyContinue)) { return }
    Register-SIDataScopedStep -Name 'Invoke-SIDataSummaryGroups' -Block { param($Scope) $null = Invoke-SIDataSummaryGroupsScoped -Scope $Scope }
}
Register-SIDataScopedStepsSummaryGroups

function Invoke-SIDataSummaryGroups {
    <#
    .SYNOPSIS  Writes the grouped rows of every complete collection that has none (or older ones). Never throws.
    .NOTES     The collections the web app can show first (#1217: the run's own, the published one, the one before it --
               newest first), then the rest newest first. -BudgetSeconds: when the OTHER collections of an existing install
               take longer than this in one run, they follow on the next runs (said); it never stops a collection the web app
               can show. A pace, not a limit on the data: every finding of a collection is counted. Paced by the database's own
               load (SI-SqlPacing.ps1) when loaded.
               #1218 -Keep: how many complete collections the retention keeps (the data sync's count) -- the newest -Keep at or
               before the published one are shown, so built in this run however long it takes (paced, never skipped); with
               7 kept, the first run after the update builds up to 7 of them once each.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900, $Plan, [int]$Keep = 2)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
        if (([int](& $Invoke (Get-SIDataSummaryGroupsSchemaCheckSql) @{} 'scalar')) -ne 1) {
            & $Log 'WARN' 'groupings   : the database does not have the grouped Summary tables yet -- run setup\Initialize-SIDataSql.ps1 again (the updater does it); the grouped views say they are being prepared until then.'
            return [pscustomobject]@{ Status = 'no-schema'; Collections = 0 }
        }
        $pending = @(@(& $Invoke (Get-SIDataSummaryGroupsPendingSql -Keep $Keep) @{ Hash = $Plan.Hash } 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
        if ($DryRun) {
            & $Log 'INFO' ("groupings   : {0} collection(s) would get their grouped Summary rows; nothing is written." -f $pending.Count)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Pending = $pending.Count }
        }
        if ($pending.Count -eq 0) { return [pscustomobject]@{ Status = 'ok'; Collections = 0; Pending = 0; Groups = 0 } }
        $sql = Get-SIDataSummaryGroupsSql -Plan $Plan
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        $done = 0; $groups = [long]0
        # #1180: collections done of all, said and recorded as the step's progress (at most every minute; a collection is
        # ONE statement, so this moves once per collection)
        $sgTick = $null
        if (Get-Command -Name New-SIStepProgressTicker -ErrorAction SilentlyContinue) { $sgTick = New-SIStepProgressTicker -What 'groupings   : the grouped Summary rows' -Unit 'collections' -Total ([long]$pending.Count) -Invoke $Invoke -Log $Log -EverySeconds 60 }
        foreach ($p in $pending) {
            # #1217 a collection the web app can show is never left to a later run: the budget paces only the others
            $sv = if ($p -is [System.Collections.IDictionary]) { $p['Shown'] } else { $p.Shown }
            $shown = ("$sv" -eq '1') -or ($sv -eq $true)
            if ($done -gt 0 -and -not $shown -and $clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { break }
            if ($paced) { $null = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            # 2026-10-25 over this run's narrow findings (read ONCE, shared with the steps after) where they can be made
            $n = if (Get-Command -Name Invoke-SIDataNarrowOrWide -ErrorAction SilentlyContinue) { Invoke-SIDataNarrowOrWide -Invoke $Invoke -Sql $sql -Params @{ CollectionId = [int]$p['CollectionId']; Hash = $Plan.Hash } -Mode 'scalar' -CollectionId ([long]$p['CollectionId']) -What 'the grouped Summary rows' -Log $Log }
                  else { & $Invoke $sql @{ CollectionId = [int]$p['CollectionId']; Hash = $Plan.Hash } 'scalar' }
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            if ("$n" -match '^\d+$') { $groups += [long]"$n" }
            $done++
            if ($sgTick -and $done -lt $pending.Count) { $null = Step-SIStepProgressTicker -Ticker $sgTick -Done $done }
        }
        $left = $pending.Count - $done
        & $Log 'OK' ("groupings   : {0} collection(s) got their grouped Summary rows ({1} group(s)) -- the grouped views read them" -f $done, $groups)
        if ($left -gt 0) { & $Log 'INFO' ("groupings   : {0} older collection(s) follow on the next run(s) -- their grouped views say they are being prepared until then" -f $left) }
        return [pscustomobject]@{ Status = 'ok'; Collections = $done; Groups = $groups; Pending = $left }
    } catch {
        & $Log 'WARN' ("groupings   : the grouped Summary rows were not completed this run -- {0}. They are tried again on the next run; until then the grouped views say the collection is being prepared." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}
