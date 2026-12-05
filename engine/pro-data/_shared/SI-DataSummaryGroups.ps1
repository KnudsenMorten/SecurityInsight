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
    # (2026-12-01) rows rewritten here no longer match the collection's finding hashes: it is never the base of a build from what
    # changed again -- cleared FIRST, so a scoped write that fails leaves it cleared, never a base whose rows moved
    if ([string](& $i (Get-SIDataSummaryGroupsDeltaSchemaCheckSql) @{} 'scalar') -eq '1') { $null = & $i 'SET NOCOUNT ON; UPDATE sidata.SummaryGroupState SET BuildPrint = NULL, HashedRows = NULL WHERE CollectionId = CONVERT(int, @CollectionId);' @{ CollectionId = [string]$Scope.CollectionId } 'nonquery' }
    & $i (Get-SIDataSummaryGroupsScopedSql -Plan $Plan) @{ CollectionId = [int]$Scope.CollectionId; Hash = $Plan.Hash } 'scalar'
}

function Register-SIDataScopedStepsSummaryGroups {
    <# #1480 This file's scoped step (the grouped Summary rows; the lifecycle rows stay today's full step), registered with the
       scoped re-derive (SI-DataScopedRederive.ps1 calls every Register-SIDataScopedSteps* function once it is loaded). #>
    if (-not (Get-Command -Name Register-SIDataScopedStep -ErrorAction SilentlyContinue)) { return }
    Register-SIDataScopedStep -Name 'Invoke-SIDataSummaryGroups' -Block { param($Scope) $null = Invoke-SIDataSummaryGroupsScoped -Scope $Scope }
}
Register-SIDataScopedStepsSummaryGroups

# ---------------------------------------------------------------------------------------------------------------------
#  THE SUMMARY GROUPS FROM WHAT CHANGED (owner 2026-12-01: the largest install spent ~2 h a run rebuilding groups whose
#  findings did not change). Behind the data sync's ONE switch SI_Data_ChangedSet: off = the statement above, exactly as
#  before; on (the default) = this statement; shadow = this statement in full, then built from the changes and compared.
# ---------------------------------------------------------------------------------------------------------------------

# THE INPUTS of the build from what changed -- every table and column its statement reads, and how a change of it is found
# (a test parses the statement and fails on a source not listed here; nothing in it reads the clock but the state's BuiltAt):
#   sidata.Finding        the plan's field columns (data-model\summary-groupings.locked.json 'sql', each a plain f.<Column>:
#                         exemption, department, tier, CI lifecycle, category ... are the finding's own columns, written by
#                         their steps BEFORE this one) + CiLifecycle (the active filter) -> CHANGE = the finding's RowHash, made
#                         from the values as read, compared with the base's stored hashes (every finding, both sides)
#   sidata.Collection     the base's marks (DerivedAt, ContextAt, ResolvedAt, CiLifecycleAt) and time -> a mark moved after
#                         the base's rows were built = the base is not used (a full build)
#   sidata.SummaryGroupState / SummaryGroup / SummaryGroupCounted / SummaryGroupFindingHash   the base's own rows, print and
#                         hashes, written in one transaction by this statement -> another print / a rewrite (the scoped merge
#                         clears the print) / hashes not whole = a full build
# Time-driven inputs: none -- an exemption that expired, a due date that passed reach the groupings only as the finding's own
# columns of this run (e.g. ExemptionId), which the RowHash holds.
$script:SIDataSummaryGroupsDeltaInputs = [ordered]@{
    Tables         = @('sidata.Finding', 'sidata.Collection', 'sidata.SummaryGroupState', 'sidata.SummaryGroup', 'sidata.SummaryGroupCounted', 'sidata.SummaryGroupFindingHash')
    FindingExtra   = @('FindingId', 'CollectionId', 'CiLifecycle')
    CollectionCols = @('CollectionId', 'CollectionTime', 'Kind', 'Status', 'DerivedAt', 'ContextAt', 'ResolvedAt', 'CiLifecycleAt')
}
function Get-SIDataSummaryGroupsDeltaInputs { $script:SIDataSummaryGroupsDeltaInputs }

function Get-SIDataSummaryGroupsDeltaSchemaCheckSql {
    <# 1 when the database has the summary groups' finding hashes and the state's two columns (sql\si-data-schema.sql), else 0. #>
    (Get-SIDataSummaryGroupsSchemaCheckSql).Replace(' THEN 1 ELSE 0 END', " AND OBJECT_ID('sidata.SummaryGroupFindingHash') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroupState', 'BuildPrint') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroupState', 'HashedRows') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroupState', 'BuildKind') IS NOT NULL AND COL_LENGTH('sidata.SummaryGroupState', 'BuildSeconds') IS NOT NULL THEN 1 ELSE 0 END")
}

function Get-SIDataSummaryGroupsDeltaSql {
    <#
        PURE. ONE collection (@CollectionId, @Hash, @Print, @Full '0'/'1', @Compare '0'/'1'): the grouped Summary rows built
        from what changed against an earlier collection's stored rows (the BASE), or in full -- ONE statement, the SAME code:
        a full build is this statement with every group touched.
          * #f: the collection's findings, one read, the engine's own value expressions (Get-SISummaryGroupingSqlText -Changes
            -Parts) plus each finding's id and RowHash = SHA-256 over every value the groupings read (NULL-marked, length-prefixed)
            -- so two findings with the same RowHash stand in the same groups with the same values.
          * THE BASE: the newest complete Detailed collection before this one whose stored rows are of this definition and this
            statement (@Print, recorded with the rows), not older than its derive / prepared context / departments / CI
            lifecycle, and whose finding hashes (sidata.SummaryGroupFindingHash, written with its rows in their transaction)
            are whole. None (or @Full = 1) = a full build.
          * THE CHANGED FINDINGS (#fx): every RowHash whose count differs between this collection and the base -- this
            collection's findings with it, and the base's (read again by id and checked against their stored hash: any
            finding of the base that moved since its rows were built = a full build). New, gone and changed findings alike.
          * THE TOUCHED GROUPS (#ak): per grouping, every group a changed finding stands in, on either side (a full build:
            every group of the collection). Each is computed again IN FULL from the collection's findings by the engine's own
            aggregates (distinct counts recomputed, never added); every other group is CARRIED from the base's stored rows
            as they are -- its findings are the same findings with the same values.
          * THE TOTALS (seconds): every grouping without a tokens key holds every finding once, in both variants, and no
            group twice -- else THROW before anything is written (the caller builds the collection in full as before).
          * written in ONE transaction exactly as the full build writes, plus the state's @Print and the collection's finding
            hashes; only the newest hashes are kept (this collection's, its base's and any newer collection's).
        @Compare = 1: nothing is written -- the rows are compared, every column byte for byte, with the collection's stored
        rows (the shadow check). Answers one row: Groups, FullBuild, Base, Why, ChangedRows, Recomputed, Carried, Differences.
    #>
    param($Plan)
    if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
    $groupings = @($Plan.Groupings)
    $pt = Get-SISummaryGroupingSqlText -Plan $Plan -Groupings $groupings -Changes -Parts
    $life = Get-SISummaryGroupingLifecycleSql
    $used = @($pt.Used)
    $cols = @($pt.Cols)
    $mCols = @($Plan.Measures | ForEach-Object { $_.Id })
    $sel = @($pt.SelList) -join ", "
    $vSel = (@(for ($i = 0; $i -lt $used.Count; $i++) { '{0} AS [x_{1}]' -f $pt.SelList[$i], $used[$i] })) -join ",`r`n       "
    $vCols = (@($cols | ForEach-Object { 'v.[' + $_ + ']' })) -join ', '
    $fCols = (@($cols | ForEach-Object { 'f.[' + $_ + ']' })) -join ', '
    $part = { param($a, $c) 'CASE WHEN {0}.[{1}] IS NULL THEN 0x00 ELSE 0x01 + CAST(DATALENGTH({0}.[{1}]) AS binary(4)) + CAST({0}.[{1}] AS varbinary(max)) END' -f $a, $c }
    # THE ROW HASH in ONE hash call per row, no large-object work (measured at 400k findings: a varbinary(max) chain, or a hash per
    # chunk and per token list, cost more than the read itself): each value NULL-marked (0x00), and either its bytes when it is
    # at most $short bytes long (0x01 + its length + its bytes) or else its own SHA-256 (0x02 + its length + 32 bytes) -- so the
    # whole input is at most (values x ($short + 5)) bytes, under the 8000 of one hash call, never truncated; long values (a
    # remediation text, a token list) are rare and pay one more call each
    $short = 200
    if ($used.Count * ($short + 5) -gt 8000) { throw 'summary groups: too many values for one row hash' }
    $pieces = foreach ($u in $used) {
        "CASE WHEN x.[x_{0}] IS NULL THEN 0x00 WHEN DATALENGTH(x.[x_{0}]) <= {1} THEN 0x01 + CAST(DATALENGTH(x.[x_{0}]) AS binary(4)) + CAST(x.[x_{0}] AS varbinary({1})) ELSE 0x02 + CAST(DATALENGTH(x.[x_{0}]) AS binary(4)) + CAST(HASHBYTES('SHA2_256', CAST(x.[x_{0}] AS varbinary(max))) AS binary(32)) END" -f $u, $short
    }
    $rowHash = "HASHBYTES('SHA2_256', " + ($pieces -join ' + ') + ')'
    $gid = ([string]$pt.Gids).Replace("'", "''")
    # each grouping's aggregate twice: over the touched groups (#ak) and the full build's own (every group) -- chosen per grouping
    # at run time (#gw); the full one's distinct-pass counters renamed so the batch declares each name once
    $ptFull = Get-SISummaryGroupingSqlText -Plan $Plan -Groupings $groupings -Parts
    if (@($ptFull.Ins).Count -ne $groupings.Count -or @($pt.Ins).Count -ne $groupings.Count) { throw 'the summary groupings statement no longer gives one aggregate per grouping' }
    $insEither = for ($gi = 0; $gi -lt $groupings.Count; $gi++) {
        $gq = $groupings[$gi].Id.Replace("'", "''")
        "IF EXISTS (SELECT 1 FROM #gw WHERE GroupingId = N'$gq')`r`nBEGIN`r`n" + ([string]@($ptFull.Ins)[$gi]).Replace('@sgMet', '@sgWhole') + "`r`nEND`r`nELSE`r`nBEGIN`r`n" + [string]@($pt.Ins)[$gi] + "`r`nEND;"
    }
    $allG = @($groupings | ForEach-Object { "(N'" + $_.Id.Replace("'", "''") + "')" })
    if (@($pt.AkIns | Where-Object { ([string]$_) -notmatch 'FROM #fx AS f' }).Count) { throw 'the summary groupings statement no longer finds the touched groups the way the build from what changed takes it' }
    # the groupings every finding stands in exactly once (no tokens key): their findings add up to the collection's
    $whole = @($groupings | Where-Object { $g = $_; -not @($g.Keys | Where-Object { $_ -and $Plan.Fields[$_].Kind -eq 'tokens' }).Count } | ForEach-Object { "(N'" + $_.Id.Replace("'", "''") + "')" })
    $ex = 'x_' + $Plan.Exempted
    $hcols = @('GroupingId', 'Key1', 'Key2', 'Key3', 'Label') + $mCols + @('AttributesJson')
    $h = { param($a) "HASHBYTES('SHA2_256', " + ((@($hcols | ForEach-Object { & $part $a $_ })) -join ' + ') + ')' }
    $mSel = (@($mCols | ForEach-Object { 'g.' + $_ })) -join ', '
    $notAk = 'NOT EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = g.GroupingId AND ak.Key1 = g.Key1 AND ak.Key2 = g.Key2 AND ak.Key3 = g.Key3)'
    $list = $pt.List
    # PER REPORT (seconds): each report's group holds exactly the collection's findings of that report, in both variants
    $reportCheck = ''
    $rg = @($groupings | Where-Object { @($_.Keys | Where-Object { $_ }).Count -eq 1 -and $Plan.Fields[$_.Keys[0]].Sql -eq 'f.ReportName' -and $Plan.Fields[$_.Keys[0]].Kind -eq 'text' }) | Select-Object -First 1
    if ($rg) {
        $rk = 'x_' + $rg.Keys[0]; $rid = $rg.Id.Replace("'", "''")
        $reportCheck = @"
IF EXISTS (SELECT 1 FROM (SELECT v.Counted, f.[$rk] AS K, COUNT_BIG(*) AS N FROM #f AS f CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v (Counted) WHERE v.Counted = 0 OR f.[$ex] = N'0' GROUP BY v.Counted, f.[$rk]) AS a
           FULL JOIN (SELECT s.Counted, s.Key1 AS K, CONVERT(bigint, s.Findings) AS N FROM #s AS s WHERE s.GroupingId = N'$rid') AS b ON b.Counted = a.Counted AND b.K = a.K
           WHERE a.K IS NULL OR b.K IS NULL OR a.N <> b.N)
    THROW 50013, N'the grouped Summary rows built from what changed do not hold each report''s findings -- nothing was written', 1;
"@
    }
@"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @C INT = CONVERT(int, @CollectionId);
DECLARE @B INT = NULL, @why NVARCHAR(200) = NULL, @fullBuild BIT = CONVERT(bit, @Full), @cmpOnly BIT = CONVERT(bit, @Compare);
DECLARE @ct DATETIME2(7) = (SELECT CONVERT(datetime2(7), c.CollectionTime) FROM sidata.Collection AS c WHERE c.CollectionId = @C);
IF @fullBuild = 1 SET @why = N'a full build was asked for';
ELSE
BEGIN
    SELECT TOP (1) @B = s.CollectionId
    FROM sidata.SummaryGroupState AS s JOIN sidata.Collection AS c ON c.CollectionId = s.CollectionId
    WHERE s.CollectionId <> @C AND c.Kind = N'Detailed' AND c.Status = N'Complete' AND CONVERT(datetime2(7), c.CollectionTime) < @ct
      AND s.DefinitionHash = @Hash AND s.Groupings = N'$gid' AND s.BuildPrint = @Print AND s.HashedRows IS NOT NULL AND s.HashedRows = s.Findings
      AND c.DerivedAt IS NOT NULL AND c.ContextAt IS NOT NULL AND s.BuiltAt >= c.DerivedAt AND s.BuiltAt >= c.ContextAt
      AND s.BuiltAt >= ISNULL(c.ResolvedAt, s.BuiltAt) AND s.BuiltAt >= ISNULL(c.CiLifecycleAt, s.BuiltAt)
    ORDER BY c.CollectionTime DESC, c.CollectionId DESC;
    IF @B IS NULL BEGIN SET @fullBuild = 1; SET @why = N'no earlier collection has grouped rows of this build with their finding hashes'; END
    ELSE IF (SELECT COUNT_BIG(*) FROM sidata.SummaryGroupFindingHash AS h WHERE h.CollectionId = @B) <> (SELECT s.HashedRows FROM sidata.SummaryGroupState AS s WHERE s.CollectionId = @B)
    BEGIN SET @fullBuild = 1; SET @why = N'the finding hashes of the earlier collection are not whole'; SET @B = NULL; END
END;
IF @cmpOnly = 1 AND @fullBuild = 1 BEGIN SELECT CONVERT(int, -1) AS Groups, CONVERT(bit, 1) AS FullBuild, @B AS Base, @why AS Why, CONVERT(bigint, 0) AS ChangedRows, CONVERT(bigint, 0) AS Recomputed, CONVERT(bigint, 0) AS Carried, CONVERT(bigint, -1) AS Differences; RETURN; END;
CREATE TABLE #f ($($pt.Def), FindingId BIGINT NOT NULL, RowHash BINARY(32) NULL);
INSERT #f ($($cols -join ', '), FindingId)
SELECT $sel, f.FindingId
FROM sidata.Finding AS f
WHERE f.CollectionId = @C$life;
UPDATE x SET RowHash = $rowHash FROM #f AS x;
CREATE TABLE #dh (RowHash BINARY(32) NOT NULL PRIMARY KEY);
CREATE TABLE #fx ($($pt.Def));
CREATE TABLE #bx (FindingId BIGINT NOT NULL PRIMARY KEY, RowHash BINARY(32) NOT NULL);
CREATE TABLE #fb ($($pt.Def), FindingId BIGINT NOT NULL, RowHash BINARY(32) NULL);
IF @fullBuild = 0
BEGIN
    INSERT #dh (RowHash)
    SELECT COALESCE(a.H, b.H) FROM (SELECT x.RowHash AS H, COUNT_BIG(*) AS N FROM #f AS x GROUP BY x.RowHash) AS a
    FULL JOIN (SELECT hb.RowHash AS H, COUNT_BIG(*) AS N FROM sidata.SummaryGroupFindingHash AS hb WHERE hb.CollectionId = @B GROUP BY hb.RowHash) AS b ON b.H = a.H
    WHERE a.H IS NULL OR b.H IS NULL OR a.N <> b.N;
    INSERT #fx ($($cols -join ', '))
    SELECT $fCols FROM #f AS f WHERE EXISTS (SELECT 1 FROM #dh AS d WHERE d.RowHash = f.RowHash);
    INSERT #bx (FindingId, RowHash)
    SELECT hb.FindingId, hb.RowHash FROM sidata.SummaryGroupFindingHash AS hb WHERE hb.CollectionId = @B AND EXISTS (SELECT 1 FROM #dh AS d WHERE d.RowHash = hb.RowHash);
    -- the changed findings of the base read again by id (the stored rows, never the narrow copy of this run: [sidata].[Finding]) and checked
    INSERT #fb ($($cols -join ', '), FindingId)
    SELECT $sel, f.FindingId
    FROM [sidata].[Finding] AS f JOIN #bx AS bx ON bx.FindingId = f.FindingId
    WHERE f.CollectionId = @B;
    UPDATE x SET RowHash = $rowHash FROM #fb AS x;
    IF (SELECT COUNT_BIG(*) FROM #fb AS x JOIN #bx AS bx ON bx.FindingId = x.FindingId AND bx.RowHash = x.RowHash) <> (SELECT COUNT_BIG(*) FROM #bx)
       OR (SELECT COUNT_BIG(*) FROM #fb) <> (SELECT COUNT_BIG(*) FROM #bx)
    BEGIN
        IF @cmpOnly = 1 BEGIN SELECT CONVERT(int, -1) AS Groups, CONVERT(bit, 1) AS FullBuild, @B AS Base, N'the earlier collection''s findings moved since its grouped rows were built' AS Why, CONVERT(bigint, 0) AS ChangedRows, CONVERT(bigint, 0) AS Recomputed, CONVERT(bigint, 0) AS Carried, CONVERT(bigint, -1) AS Differences; RETURN; END;
        SET @fullBuild = 1; SET @B = NULL; SET @why = N'the earlier collection''s findings moved since its grouped rows were built'; TRUNCATE TABLE #fx;
    END
    ELSE
        INSERT #fx ($($cols -join ', ')) SELECT $fCols FROM #fb AS f;
END;
DECLARE @changed BIGINT = (SELECT COUNT_BIG(*) FROM #fx);
CREATE TABLE #ak (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                  Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
IF @fullBuild = 0
BEGIN
$(@($pt.AkIns) -join "`r`n")
END;
CREATE INDEX ix ON #ak (GroupingId, Key1, Key2, Key3);
-- per grouping, worked out WHOLE (every group, nothing carried -- the own aggregate of the full build) when a full build runs or the
-- changes touch at least half of the groups of it in the base (a cost choice only: either way every group is exact)
CREATE TABLE #gw (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #gw (GroupingId)
SELECT g.Id FROM (VALUES $($allG -join ', ')) AS g (Id)
WHERE @fullBuild = 1
   OR (SELECT COUNT_BIG(*) FROM #ak AS ak WHERE ak.GroupingId = g.Id) * 2 >= (SELECT COUNT_BIG(*) FROM sidata.SummaryGroup AS sg WHERE sg.CollectionId = @B AND sg.GroupingId = g.Id);
DECLARE @whole INT = (SELECT COUNT(*) FROM #gw);
CREATE TABLE #s (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Counted BIT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                 Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Label NVARCHAR(1000) NULL, $($pt.MDef), N1 FLOAT NULL, N2 FLOAT NULL, N3 FLOAT NULL, AttributesJson NVARCHAR(MAX) NULL);
$($insEither -join "`r`n")
$(@($pt.Attr) -join "`r`n")
DECLARE @recomputed BIGINT = (SELECT COUNT_BIG(*) FROM #s);
IF @fullBuild = 0
BEGIN
    -- every group no changed finding stands in: carried from the stored rows of the base as they are
    INSERT #s (GroupingId, Counted, Key1, Key2, Key3, Label, $($mCols -join ', '), AttributesJson)
    SELECT g.GroupingId, CONVERT(bit, 0), g.Key1, g.Key2, g.Key3, g.Label, $mSel, g.AttributesJson
    FROM sidata.SummaryGroup AS g WHERE g.CollectionId = @B AND $notAk AND NOT EXISTS (SELECT 1 FROM #gw AS w WHERE w.GroupingId = g.GroupingId);
    INSERT #s (GroupingId, Counted, Key1, Key2, Key3, Label, $($mCols -join ', '), AttributesJson)
    SELECT g.GroupingId, CONVERT(bit, 1), g.Key1, g.Key2, g.Key3, g.Label, $mSel, g.AttributesJson
    FROM sidata.SummaryGroupCounted AS g WHERE g.CollectionId = @B AND $notAk AND NOT EXISTS (SELECT 1 FROM #gw AS w WHERE w.GroupingId = g.GroupingId);
END;
DECLARE @carried BIGINT = (SELECT COUNT_BIG(*) FROM #s) - @recomputed;
DECLARE @findings BIGINT = (SELECT COUNT_BIG(*) FROM #f);
DECLARE @countedFindings BIGINT = (SELECT COUNT_BIG(*) FROM #f WHERE [$ex] = N'0');
-- THE TOTALS: every grouping without a tokens key holds every finding once, in both variants, and no group twice
IF EXISTS (SELECT 1 FROM (VALUES $($whole -join ', ')) AS w (Id)
           WHERE ISNULL((SELECT SUM(CONVERT(bigint, s.Findings)) FROM #s AS s WHERE s.GroupingId = w.Id AND s.Counted = 0), 0) <> @findings
              OR ISNULL((SELECT SUM(CONVERT(bigint, s.Findings)) FROM #s AS s WHERE s.GroupingId = w.Id AND s.Counted = 1), 0) <> @countedFindings)
    THROW 50011, N'the grouped Summary rows built from what changed do not add up to the collection''s findings -- nothing was written', 1;
IF EXISTS (SELECT 1 FROM #s GROUP BY GroupingId, Counted, Key1, Key2, Key3 HAVING COUNT_BIG(*) > 1)
    THROW 50012, N'the grouped Summary rows built from what changed hold a group twice -- nothing was written', 1;
$reportCheck
IF @cmpOnly = 1
BEGIN
    SELECT s.Counted, s.GroupingId, $(& $h 's') AS H INTO #new FROM #s AS s;
    SELECT CONVERT(bit, 0) AS Counted, o.GroupingId, $(& $h 'o') AS H INTO #old FROM sidata.SummaryGroup AS o WHERE o.CollectionId = @C
    UNION ALL SELECT CONVERT(bit, 1), o.GroupingId, $(& $h 'o') FROM sidata.SummaryGroupCounted AS o WHERE o.CollectionId = @C;
    SELECT CONVERT(int, (SELECT COUNT(*) FROM #s WHERE Counted = 0)) AS Groups, CONVERT(bit, 0) AS FullBuild, @B AS Base, @why AS Why, @changed AS ChangedRows, @recomputed AS Recomputed, @carried AS Carried,
           (SELECT COUNT_BIG(*) FROM (SELECT Counted, GroupingId, H, COUNT(*) AS N FROM #new GROUP BY Counted, GroupingId, H) AS a
            FULL JOIN (SELECT Counted, GroupingId, H, COUNT(*) AS N FROM #old GROUP BY Counted, GroupingId, H) AS b ON b.Counted = a.Counted AND b.GroupingId = a.GroupingId AND b.H = a.H
            WHERE a.H IS NULL OR b.H IS NULL OR a.N <> b.N) AS Differences;
    RETURN;
END;
DECLARE @groups INT = (SELECT COUNT(*) FROM #s WHERE Counted = 0);
DECLARE @counted INT = (SELECT COUNT(*) FROM #s WHERE Counted = 1);
BEGIN TRAN;
DELETE FROM sidata.SummaryGroup WHERE CollectionId = @C;
INSERT sidata.SummaryGroup (CollectionId, $list)
SELECT @C, $list FROM #s WHERE Counted = 0;
DELETE FROM sidata.SummaryGroupCounted WHERE CollectionId = @C;
INSERT sidata.SummaryGroupCounted (CollectionId, $list)
SELECT @C, $list FROM #s WHERE Counted = 1;
DELETE FROM sidata.SummaryGroupState WHERE CollectionId = @C;
INSERT sidata.SummaryGroupState (CollectionId, BuiltAt, DefinitionHash, Groups, CountedGroups, Findings, Groupings, BuildPrint, HashedRows) VALUES (@C, SYSUTCDATETIME(), @Hash, @groups, @counted, @findings, N'$gid', @Print, @findings);
DELETE FROM sidata.SummaryGroupFindingHash WHERE CollectionId = @C;
INSERT sidata.SummaryGroupFindingHash (CollectionId, FindingId, RowHash) SELECT @C, x.FindingId, x.RowHash FROM #f AS x;
-- only the newest finding hashes are kept: of this collection, of its base and of any newer collection
UPDATE s SET HashedRows = NULL FROM sidata.SummaryGroupState AS s
WHERE s.HashedRows IS NOT NULL AND s.CollectionId <> @C AND s.CollectionId <> ISNULL(@B, -1)
  AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = s.CollectionId AND CONVERT(datetime2(7), c.CollectionTime) > @ct);
COMMIT;
-- (after the commit: the state of their collection no longer names them, so a failure here only leaves rows the next build removes)
DELETE hb FROM sidata.SummaryGroupFindingHash AS hb
WHERE hb.CollectionId <> @C AND hb.CollectionId <> ISNULL(@B, -1)
  AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = hb.CollectionId AND CONVERT(datetime2(7), c.CollectionTime) > @ct);
SELECT @groups AS Groups, @fullBuild AS FullBuild, @B AS Base, @why AS Why, @changed AS ChangedRows, @recomputed AS Recomputed, @carried AS Carried, CONVERT(bigint, 0) AS Differences, @whole AS WholeGroupings;
"@
}

function Get-SIDataSummaryGroupsDeltaRunSql {
    <#
        PURE. 3.1.68 part 2 (RUN-WEIGHT-1, owner "remove all the code that touches old collections"): the statement a RUN executes --
        Get-SIDataSummaryGroupsDeltaSql's own text with its prune of the EARLIER collections' finding hashes left out (the UPDATE of
        their state's HashedRows and the DELETE of their hash rows): those go in idle time (Invoke-SIDataSummaryGroupsHashPrune). The
        build's print stays the print of the whole statement (the rows it writes are the same), so no collection is built again for
        it. Throws when the statement no longer carries the two parts word for word (a test holds them).
    #>
    param([Parameter(Mandatory)][string]$Sql)
    $t = $Sql -replace "`r`n", "`n"
    $u = [regex]::Match($t, '(?s)\nUPDATE s SET HashedRows = NULL FROM sidata\.SummaryGroupState AS s\n.*?\);\n(?=COMMIT;)')
    $d = [regex]::Match($t, '(?s)\nDELETE hb FROM sidata\.SummaryGroupFindingHash AS hb\n.*?\);\n(?=SELECT @groups AS Groups)')
    if (-not $u.Success -or -not $d.Success) { throw 'the summary groups statement no longer prunes the earlier finding hashes the way the run leaves them out' }
    $t = $t.Remove($d.Index, $d.Length).Insert($d.Index, "`n").Remove($u.Index, $u.Length).Insert($u.Index, "`n")
    $t -replace "`n", "`r`n"
}

function Get-SIDataSummaryGroupsHashPruneSql {
    <#
        3.1.68 part 2 (RUN-WEIGHT-1): THE IDLE TIME'S PRUNE of the finding hashes a run leaves (Get-SIDataSummaryGroupsDeltaRunSql) --
        ONE batch: the hashes are kept for the two newest collections whose state names them (the newest built one: the next build's
        base, and its own base -- what the build's own prune keeps); every other state's HashedRows is cleared, then at most @Batch
        hash rows of collections whose state no longer names them go. Answers the rows removed; the caller repeats until 0.
    #>
    @'
SET NOCOUNT ON;
DECLARE @k TABLE (CollectionId int PRIMARY KEY);
INSERT @k (CollectionId) SELECT TOP (2) s.CollectionId FROM sidata.SummaryGroupState AS s JOIN sidata.Collection AS c ON c.CollectionId = s.CollectionId WHERE s.HashedRows IS NOT NULL ORDER BY c.CollectionTime DESC;
UPDATE s SET HashedRows = NULL FROM sidata.SummaryGroupState AS s WHERE s.HashedRows IS NOT NULL AND NOT EXISTS (SELECT 1 FROM @k AS k WHERE k.CollectionId = s.CollectionId);
DELETE TOP (CONVERT(int, @Batch)) hb FROM sidata.SummaryGroupFindingHash AS hb WHERE NOT EXISTS (SELECT 1 FROM @k AS k WHERE k.CollectionId = hb.CollectionId) /* one-statement-ok: at most @Batch hash rows of earlier collections */;
SELECT CONVERT(bigint, @@ROWCOUNT);
'@
}

function Invoke-SIDataSummaryGroupsHashPrune {
    <# 3.1.68 part 2 (RUN-WEIGHT-1): the idle mode's prune of the earlier collections' finding hashes, batch after batch, asking
       -StopNow before every batch. Never throws. Answers the rows removed. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$StopNow, [scriptblock]$Log, [int]$Batch = 50000)
    $total = 0L
    try {
        if ([string](& $Invoke (Get-SIDataSummaryGroupsDeltaSchemaCheckSql) @{} 'scalar') -ne '1') { return 0L }
        $sql = Get-SIDataSummaryGroupsHashPruneSql
        while ($true) {
            if ($StopNow) { $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'stop' }; if ($w) { break } }
            $n = [long](& $Invoke $sql @{ Batch = [string]$Batch } 'scalar')
            $total += $n
            if ($n -lt $Batch) { break }
        }
        if ($total -gt 0 -and $Log) { & $Log 'INFO' ('groupings   : {0:N0} finding hash row(s) of earlier collections removed in idle time' -f $total) }
    } catch { if ($Log) { & $Log 'WARN' ('groupings   : the earlier collections'' finding hashes were not all removed ({0}) -- the next idle pass goes on' -f $_.Exception.Message) } }
    $total
}

function Get-SIDataSummaryGroupsBuildPrint {
    <# PURE. The build's print (64 hex): SHA-256 of the definition's hash and the statement's text -- a release that changes the
       statement (or the engine parts it is made of) gives another print, so the next run builds in full once. #>
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][string]$Sql)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $b = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(('sg-delta-1|{0}|{1}' -f $Plan.Hash, $Sql.Replace("`r`n", "`n")))) } finally { $sha.Dispose() }
    ([BitConverter]::ToString($b)).Replace('-', '')
}

function Get-SIDataSummaryGroupsMeasuredChoice {
    <# THE MEASURED CHOICE (coordinator 2026-12-01): from the recorded times of the newest 7 builds (sidata.SummaryGroupState
       BuildKind / BuildSeconds, per finding): 'before' (the statement of before) when the newest build from what changed took
       longer per finding than the newest full build (of before, else of this statement); else 'mine' (this statement: from what
       changed, or in full when it has no base). No build from what changed among them = 'mine' (measured again: within 7 runs a
       slower path is tried once more). A cost choice only -- every row is exact either way. Never throws (any doubt = 'mine').
       Returns @{ Kind; Why }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $rows = @(@(& $Invoke 'SET NOCOUNT ON; SELECT TOP (7) BuildKind, BuildSeconds, Findings FROM sidata.SummaryGroupState WHERE BuildKind IS NOT NULL AND BuildSeconds IS NOT NULL AND Findings > 0 ORDER BY BuiltAt DESC, CollectionId DESC;' @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $rate = @{}
        foreach ($r in $rows) { $k = [string](Get-SIDataSummaryGroupsRowValue $r 'BuildKind'); if ($k -and -not $rate.ContainsKey($k)) { $rate[$k] = [double](Get-SIDataSummaryGroupsRowValue $r 'BuildSeconds') / [double](Get-SIDataSummaryGroupsRowValue $r 'Findings') } }
        if (-not $rate.ContainsKey('changes')) { return [pscustomobject]@{ Kind = 'mine'; Why = 'no recent build from what changed' } }
        $ref = $(if ($rate.ContainsKey('before')) { $rate['before'] } elseif ($rate.ContainsKey('full')) { $rate['full'] } else { $null })
        if ($null -eq $ref) { return [pscustomobject]@{ Kind = 'mine'; Why = 'no recent full build to compare with' } }
        $why = 'from what changed {0:N1} s per 100,000 findings, in full {1:N1} s' -f (100000 * $rate['changes']), (100000 * $ref)
        if ($rate['changes'] -gt $ref) { return [pscustomobject]@{ Kind = 'before'; Why = 'measured: ' + $why } }
        [pscustomobject]@{ Kind = 'mine'; Why = 'measured: ' + $why }
    } catch { [pscustomobject]@{ Kind = 'mine'; Why = 'the recorded times were not readable' } }
}

function Save-SIDataSummaryGroupsBuildTime {
    <# Records how a collection's grouped rows were built (changes | full | before) and how long it took -- the measured choice
       reads it. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $CollectionId, [string]$Kind, [double]$Seconds)
    try { $null = & $Invoke 'SET NOCOUNT ON; UPDATE sidata.SummaryGroupState SET BuildKind = @K, BuildSeconds = CONVERT(float, @S) WHERE CollectionId = CONVERT(int, @C);' @{ C = [string]$CollectionId; K = $Kind; S = $Seconds.ToString('R', [Globalization.CultureInfo]::InvariantCulture) } 'nonquery' } catch { }
}

function Test-SIDataSummaryGroupsFromChangesOn {
    <# SI_Data_SummaryGroupsFromChanges: $false only for the exact words off / false / 0 -- the job's own value ($global:, the
       custom file) when set, else the solution setting. Not set / not readable = on (the default). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Value = $global:SI_Data_SummaryGroupsFromChanges)
    $v = $Value
    if ($null -eq $v -or "$v".Trim() -eq '') {
        try {
            $rows = @(@(& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = N'SI_Data_SummaryGroupsFromChanges' AND Scope = N'solution';" @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($rows.Count) { $v = Get-SIDataSummaryGroupsRowValue $rows[0] 'ValueJson' }
        } catch { $v = $null }
    }
    if ($null -eq $v) { return $true }
    ("$v".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant() -notin 'off', 'false', '0'
}

function Get-SIDataSummaryGroupsRowValue {
    <# PURE. One column of a reader row (dictionary or object); DBNull = $null. #>
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { $v = $Row[$Name] } }
    elseif ($Row.PSObject.Properties[$Name]) { $v = $Row.$Name }
    if ($v -is [System.DBNull]) { return $null }
    $v
}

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
    # -ChangedSet (the data sync's SI_Data_ChangedSet mode, owner 2026-12-01): 'on' = each collection built from what changed
    # against an earlier collection's stored rows (Get-SIDataSummaryGroupsDeltaSql; in full when there is no usable one);
    # 'shadow' = built in full by that statement, then from the changes and compared (the full rows are kept); 'off' / not
    # given = the statement of before, exactly. -FullBuild: every collection in full (by the same statement). Anything that
    # goes wrong in it = the collection is built by the statement of before, said.
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900, $Plan, [int]$Keep = 2,
          [string]$ChangedSet = 'off', [switch]$FullBuild)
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
        $dSql = $null; $dPrint = $null; $sgNoCompare = $false
        if ("$ChangedSet" -in 'on', 'shadow') {
            try {
                if ([string](& $Invoke (Get-SIDataSummaryGroupsDeltaSchemaCheckSql) @{} 'scalar') -eq '1') {
                    $dSql = Get-SIDataSummaryGroupsDeltaSql -Plan $Plan; $dPrint = Get-SIDataSummaryGroupsBuildPrint -Plan $Plan -Sql $dSql
                    # SI_Data_SummaryGroupsFromChanges 'off' (the job's own value, else the solution setting): every group, by the same statement
                    if (-not $FullBuild -and -not (Test-SIDataSummaryGroupsFromChangesOn -Invoke $Invoke)) { $FullBuild = [switch]$true; $sgNoCompare = $true; & $Log 'INFO' 'groupings   : SI_Data_SummaryGroupsFromChanges is off -- every group is worked out again' }
                }
                else { & $Log 'INFO' 'groupings   : the database does not have the summary groups'' finding hashes yet (the update adds them) -- built in full as before' }
            } catch { $dSql = $null; & $Log 'INFO' ("groupings   : the build from what changed is not available ({0}) -- built in full as before" -f $_.Exception.Message) }
        }
        # 3.1.68 part 2 (RUN-WEIGHT-1): in a run (build scope 'newest') the earlier collections' finding hashes are left to idle time
        # (Get-SIDataSummaryGroupsDeltaRunSql: the same statement without its prune; the print stays the whole statement's)
        $dRun = $dSql
        if ($dSql -and (Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) -and (Get-SIDataBuildScope) -eq 'newest') {
            try { $dRun = Get-SIDataSummaryGroupsDeltaRunSql -Sql $dSql }
            catch { $dSql = $null; $dRun = $null; & $Log 'INFO' ("groupings   : the build from what changed is not available ({0}) -- built in full as before" -f $_.Exception.Message) }
        }
        $runOne = {
            param($cid, [string]$full, [string]$cmp)
            $pp = @{ CollectionId = [int]$cid; Hash = $Plan.Hash; Print = $dPrint; Full = $full; Compare = $cmp }
            $rr = if (Get-Command -Name Invoke-SIDataNarrowOrWide -ErrorAction SilentlyContinue) { Invoke-SIDataNarrowOrWide -Invoke $Invoke -Sql $dRun -Params $pp -Mode 'reader' -CollectionId ([long]$cid) -What 'the grouped Summary rows' -Log $Log }
                  else { & $Invoke $dRun $pp 'reader' }
            @(@($rr) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        }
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
            $n = $null
            $kind = 'before'
            $useMine = [bool]$dSql
            if ($useMine -and -not $FullBuild -and "$ChangedSet" -ne 'shadow') {
                # THE MEASURED CHOICE: the faster path from the recorded times of the last builds (a cost choice only; every row exact either way)
                $mc = Get-SIDataSummaryGroupsMeasuredChoice -Invoke $Invoke
                if ($mc.Kind -eq 'before') { $useMine = $false; & $Log 'INFO' ("groupings   : collection {0} built by the statement of before -- {1}" -f $p['CollectionId'], $mc.Why) }
            }
            if ($useMine) {
                $cidNow = $p['CollectionId']
                try {
                    $r = & $runOne $cidNow $(if ($FullBuild -or "$ChangedSet" -eq 'shadow') { '1' } else { '0' }) '0'
                    $n = Get-SIDataSummaryGroupsRowValue $r 'Groups'
                    $fb = Get-SIDataSummaryGroupsRowValue $r 'FullBuild'
                    $kind = $(if ($fb -eq $true -or "$fb" -eq '1' -or "$fb" -eq 'True') { 'full' } else { 'changes' })
                    if ($fb -eq $true -or "$fb" -eq '1' -or "$fb" -eq 'True') { & $Log 'INFO' ("groupings   : collection {0} built in full -- {1}" -f $cidNow, (Get-SIDataSummaryGroupsRowValue $r 'Why')) }
                    else { & $Log 'INFO' ("groupings   : collection {0} built from what changed since collection {1} -- {2:N0} changed finding row(s), {3:N0} group row(s) computed again, {4:N0} carried" -f $cidNow, (Get-SIDataSummaryGroupsRowValue $r 'Base'), [long](Get-SIDataSummaryGroupsRowValue $r 'ChangedRows'), [long](Get-SIDataSummaryGroupsRowValue $r 'Recomputed'), [long](Get-SIDataSummaryGroupsRowValue $r 'Carried')) }
                    # (2026-12-04) SI_Data_SummaryGroupsFromChanges off = no shadow comparison either (the setting's text says so)
                    if ("$ChangedSet" -eq 'shadow' -and -not $sgNoCompare) {
                        try {
                            $c = & $runOne $cidNow '0' '1'
                            $dd = [long](Get-SIDataSummaryGroupsRowValue $c 'Differences')
                            if ($dd -gt 0) { & $Log 'WARN' ("groupings   : collection {0}: the rows built from what changed differ from the full build in {1:N0} row(s) -- the full build is kept" -f $cidNow, $dd) }
                            elseif ($dd -eq 0) { & $Log 'INFO' ("groupings   : collection {0}: the rows built from what changed equal the full build" -f $cidNow) }
                        } catch { & $Log 'WARN' ("groupings   : collection {0}: the shadow compare did not run -- {1}" -f $cidNow, $_.Exception.Message) }
                    }
                } catch {
                    $n = $null
                    & $Log 'WARN' ("groupings   : collection {0}: the build from what changed stopped ({1}) -- built in full as before" -f $cidNow, $_.Exception.Message)
                }
                if ($null -ne $n) { $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds; if ("$n" -match '^\d+$') { $groups += [long]"$n" }; $done++
                    Save-SIDataSummaryGroupsBuildTime -Invoke $Invoke -CollectionId $cidNow -Kind $kind -Seconds $sw.Elapsed.TotalSeconds
                    if ($sgTick -and $done -lt $pending.Count) { $null = Step-SIStepProgressTicker -Ticker $sgTick -Done $done }
                    continue }
            }
            # 2026-10-25 over this run's narrow findings (read ONCE, shared with the steps after) where they can be made
            $n = if (Get-Command -Name Invoke-SIDataNarrowOrWide -ErrorAction SilentlyContinue) { Invoke-SIDataNarrowOrWide -Invoke $Invoke -Sql $sql -Params @{ CollectionId = [int]$p['CollectionId']; Hash = $Plan.Hash } -Mode 'scalar' -CollectionId ([long]$p['CollectionId']) -What 'the grouped Summary rows' -Log $Log }
                  else { & $Invoke $sql @{ CollectionId = [int]$p['CollectionId']; Hash = $Plan.Hash } 'scalar' }
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            if ("$n" -match '^\d+$') { $groups += [long]"$n" }
            if ($dSql) { Save-SIDataSummaryGroupsBuildTime -Invoke $Invoke -CollectionId $p['CollectionId'] -Kind 'before' -Seconds $sw.Elapsed.TotalSeconds }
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
