#Requires -Version 5.1
<#
    THE FINDINGS BROWSER AND THE PIVOTS, PRE-COMPUTED PER COLLECTION (REQUIREMENTS #812, 2026-10-19 -- owner rule "SI views:
    SQL-cached + indexed columns"; a large customer, 1,117,524 finding rows). The findings browser counted and sorted every
    finding of the collection on each open, its tier x severity x domain pivot grouped them with a distinct count of assets,
    and the Weighted risk score's Pivot tab grouped them again per request and per filter choice list. The data sync now
    writes, ONCE per complete Detailed collection, in one statement (Invoke-SIDataFindingPivots):
      * Finding.ImportanceRank -- the browser's default order as a number (IX_Finding_Importance pages it by a seek);
      * sidata.FindingPivotCell (+ Counted twin) -- the browser's pivot cells, over every report and per report;
      * sidata.PivotCell -- the Weighted risk pivot's cube (CI x tier x domain x report x severity x department x service x
        exempted), from which every pivot over those fields is a GROUP BY of thousands of rows;
      * sidata.FindingPivotState -- when (the pages read none of it before the state row is written).
    Exactly the values the pages computed per request before (a real-SQL test holds them equal: SIv3-StoredPivots.Tests.ps1).
    EXISTING INSTALLS: the schema adds the column, the index and the tables (the updater applies sql\si-data-schema.sql); the
    next data sync fills every stored complete collection, newest first, within a time budget. Never fails the data sync.
#>

# the web app's own expressions -- the C# tests compare them with ProDataSql.TierExpr("f.Tier") and
# ProDataSql.Sorts[FindingSorts.Importance], so the stored order and cells are the browser's own
$script:SIDataPivotTierWords = "CASE WHEN TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N'')) BETWEEN 0 AND 3 THEN CONVERT(nvarchar(12), TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N''))) ELSE N'Unclassified' END"
$script:SIDataImportanceOrder = "CASE WHEN CASE WHEN TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N'')) BETWEEN 0 AND 3 THEN CONVERT(nvarchar(12), TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N''))) ELSE N'Unclassified' END = N'Unclassified' THEN 9 ELSE TRY_CONVERT(int, CASE WHEN TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N'')) BETWEEN 0 AND 3 THEN CONVERT(nvarchar(12), TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N''))) ELSE N'Unclassified' END) END, f.RiskScore DESC, f.AssetName, f.Title"

function Get-SIDataFindingPivotsSchemaCheckSql {
    <# 1 when the database carries the tables, the rank column and the finding columns they read; else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.FindingPivotCell') IS NOT NULL AND OBJECT_ID('sidata.FindingPivotCellCounted') IS NOT NULL AND OBJECT_ID('sidata.PivotCell') IS NOT NULL AND OBJECT_ID('sidata.FindingPivotState') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ImportanceRank') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskScoreWeighted') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'DepartmentId') IS NOT NULL AND OBJECT_ID('sidata.ServiceMember') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataFindingPivotsPendingSql {
    <#
        Complete Detailed collections whose views' columns are derived (the weighted score comes from there) and whose rows
        are missing -- new loads and, once, every collection stored before the tables existed -- or older than the derive (an
        asset merge or a repair derived the collection again; the services are derived with it). Newest first. Never retired.
    #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.FindingPivotState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.DerivedAt IS NOT NULL AND (s.CollectionId IS NULL OR s.BuiltAt < c.DerivedAt)$live ORDER BY c.CollectionTime DESC"
}

function Get-SIDataFindingPivotsSql {
    <#
        ONE collection (@CollectionId). (1) the importance rank of every finding, set in batches of finding ids (short
        statements, the clustered order: a page reads it only once the state row below exists); (2) the browser's pivot cells
        and the Weighted pivot's cube, both variants, with the state row in ONE transaction. Answers the number of cells.
        Reads the narrow finding columns only (never DetailJson); every finding counted -- no cap, no sample.
    #>
    (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #r (FindingId BIGINT NOT NULL PRIMARY KEY, Rn BIGINT NOT NULL);
INSERT #r (FindingId, Rn)
SELECT f.FindingId, ROW_NUMBER() OVER (ORDER BY {ORDER}, f.FindingId)
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId;
DECLARE @lo BIGINT = (SELECT ISNULL(MIN(FindingId), 0) - 1 FROM #r), @top BIGINT = (SELECT ISNULL(MAX(FindingId), 0) FROM #r);
WHILE @lo < @top
BEGIN
    UPDATE f SET ImportanceRank = r.Rn
    FROM sidata.Finding AS f JOIN #r AS r ON r.FindingId = f.FindingId
    WHERE f.CollectionId = @CollectionId AND f.FindingId > @lo AND f.FindingId <= @lo + 100000;
    SET @lo = @lo + 100000;
END;
CREATE TABLE #c (Counted BIT NOT NULL, ByReport BIT NOT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Tier NVARCHAR(12) COLLATE DATABASE_DEFAULT NOT NULL,
                 Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NOT NULL, SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL, Findings BIGINT NOT NULL, Assets BIGINT NOT NULL,
                 Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL);
-- #855: every cell carries its findings' CI lifecycle as a key (an asset has one lifecycle, so the distinct assets add up)
INSERT #c (Counted, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, Lc)
SELECT v.Counted, CONVERT(bit, 0), NULL, {TIER}, COALESCE(f.Severity, N''), COALESCE(f.SecurityDomain, N''), COUNT_BIG(*), COUNT_BIG(DISTINCT f.AssetKey), f.CiLifecycle
FROM sidata.Finding AS f CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v (Counted)
WHERE f.CollectionId = @CollectionId AND (v.Counted = 0 OR f.ExemptionId IS NULL)
GROUP BY v.Counted, f.CiLifecycle, {TIER}, COALESCE(f.Severity, N''), COALESCE(f.SecurityDomain, N'');
INSERT #c (Counted, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, Lc)
SELECT v.Counted, CONVERT(bit, 1), f.ReportName, {TIER}, COALESCE(f.Severity, N''), COALESCE(f.SecurityDomain, N''), COUNT_BIG(*), COUNT_BIG(DISTINCT f.AssetKey), f.CiLifecycle
FROM sidata.Finding AS f CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v (Counted)
WHERE f.CollectionId = @CollectionId AND f.ReportName IS NOT NULL AND (v.Counted = 0 OR f.ExemptionId IS NULL)
GROUP BY v.Counted, f.CiLifecycle, f.ReportName, {TIER}, COALESCE(f.Severity, N''), COALESCE(f.SecurityDomain, N'');
CREATE TABLE #m (Exempted BIT NOT NULL, ServicePrimary BIT NOT NULL, ServiceKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, ServiceName NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL,
                 AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, AssetName NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, AssetKind NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL, Tier TINYINT NULL,
                 SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NULL, DepartmentId INT NULL,
                 Findings BIGINT NOT NULL, RiskSum FLOAT NULL, WeightedSum FLOAT NULL, WeightedMax FLOAT NULL, WeightedN BIGINT NOT NULL, Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL);
WITH ps AS (
    SELECT sm.AssetKey, MIN(sm.ServiceKey) AS FirstService FROM sidata.ServiceMember AS sm WHERE sm.CollectionId = @CollectionId GROUP BY sm.AssetKey
)
INSERT #m (Exempted, ServicePrimary, ServiceKey, ServiceName, AssetKey, AssetName, AssetKind, Tier, SecurityDomain, ReportName, Severity, DepartmentId, Findings, RiskSum, WeightedSum, WeightedMax, WeightedN, Lc)
SELECT CASE WHEN f.ExemptionId IS NULL THEN 0 ELSE 1 END, CASE WHEN sm.ServiceKey IS NULL OR sm.ServiceKey = ps.FirstService THEN 1 ELSE 0 END,
       sm.ServiceKey, sm.ServiceName, f.AssetKey, f.AssetName, a.AssetKind, f.Tier, f.SecurityDomain, f.ReportName, f.Severity, f.DepartmentId,
       COUNT_BIG(*), SUM(f.RiskScore), SUM(f.RiskScoreWeighted), MAX(f.RiskScoreWeighted), COUNT_BIG(f.RiskScoreWeighted), f.CiLifecycle
FROM sidata.Finding AS f
LEFT JOIN sidata.Asset AS a ON a.AssetKey = f.AssetKey
LEFT JOIN sidata.ServiceMember AS sm ON sm.CollectionId = f.CollectionId AND sm.AssetKey = f.AssetKey
LEFT JOIN ps ON ps.AssetKey = f.AssetKey
WHERE f.CollectionId = @CollectionId
GROUP BY CASE WHEN f.ExemptionId IS NULL THEN 0 ELSE 1 END, CASE WHEN sm.ServiceKey IS NULL OR sm.ServiceKey = ps.FirstService THEN 1 ELSE 0 END,
         sm.ServiceKey, sm.ServiceName, f.AssetKey, f.AssetName, a.AssetKind, f.Tier, f.SecurityDomain, f.ReportName, f.Severity, f.DepartmentId, f.CiLifecycle;
DECLARE @cells INT = (SELECT COUNT(*) FROM #c WHERE Counted = 0);
DECLARE @cube INT = (SELECT COUNT(*) FROM #m);
DECLARE @findings BIGINT = (SELECT ISNULL(SUM(Findings), 0) FROM #c WHERE Counted = 0 AND ByReport = 0);
DECLARE @counted BIGINT = (SELECT ISNULL(SUM(Findings), 0) FROM #c WHERE Counted = 1 AND ByReport = 0);
BEGIN TRAN;
DELETE FROM sidata.FindingPivotCell WHERE CollectionId = @CollectionId;
INSERT sidata.FindingPivotCell (CollectionId, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, CiLifecycle)
SELECT @CollectionId, c.ByReport, c.ReportName, c.Tier, c.Severity, c.SecurityDomain, c.Findings, c.Assets, c.Lc FROM #c AS c WHERE c.Counted = 0;
DELETE FROM sidata.FindingPivotCellCounted WHERE CollectionId = @CollectionId;
INSERT sidata.FindingPivotCellCounted (CollectionId, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, CiLifecycle)
SELECT @CollectionId, c.ByReport, c.ReportName, c.Tier, c.Severity, c.SecurityDomain, c.Findings, c.Assets, c.Lc FROM #c AS c WHERE c.Counted = 1;
DELETE FROM sidata.PivotCell WHERE CollectionId = @CollectionId;
INSERT sidata.PivotCell (CollectionId, Exempted, ServicePrimary, ServiceKey, ServiceName, AssetKey, AssetName, AssetKind, Tier, SecurityDomain, ReportName, Severity, DepartmentId, Findings, RiskSum, WeightedSum, WeightedMax, WeightedN, CiLifecycle)
SELECT @CollectionId, m.Exempted, m.ServicePrimary, m.ServiceKey, m.ServiceName, m.AssetKey, m.AssetName, m.AssetKind, m.Tier, m.SecurityDomain, m.ReportName, m.Severity, m.DepartmentId, m.Findings, m.RiskSum, m.WeightedSum, m.WeightedMax, m.WeightedN, m.Lc FROM #m AS m;
DELETE FROM sidata.FindingPivotState WHERE CollectionId = @CollectionId;
INSERT sidata.FindingPivotState (CollectionId, BuiltAt, Findings, CountedFindings, Cells, CubeRows) VALUES (@CollectionId, SYSUTCDATETIME(), @findings, @counted, @cells, @cube);
COMMIT;
SELECT @cells;
'@).Replace('{ORDER}', $script:SIDataImportanceOrder).Replace('{TIER}', $script:SIDataPivotTierWords)
}

function Invoke-SIDataFindingPivots {
    <# .SYNOPSIS Writes the browser's rank and cells and the pivot cube of every complete collection that has none (or older ones). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'pivots' -Rows 'findings order and pivot cells' -Page 'Findings and the Weighted risk score pivot' `
        -SchemaSql (Get-SIDataFindingPivotsSchemaCheckSql) -PendingSql (Get-SIDataFindingPivotsPendingSql) -BuildSql (Get-SIDataFindingPivotsSql) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
}

# ---------------------------------------------------------------------------------------------------------------------
#  #1480 (owner 2026-11-28 "Rebuild only what moved") THE PIVOTS' SCOPED VERSION -- a NEW asset merge into an older, already
#  built collection (SI-DataScopedRederive.ps1; the moved findings in sidata.MergeScope, with their values when they moved).
#  * the importance rank: the SAME order as Get-SIDataFindingPivotsSql worked out again for the collection, and only a finding
#    whose rank is not the one it holds is written (a moved finding whose tier or name changed moves the ranks after it);
#  * the pivot cells (both pivots, both variants): the From and To assets' part of every cell they touch, as built (their cube
#    rows before the pass) taken away and as now added -- findings and distinct assets both add up over assets, so no finding
#    of another asset is read (the old AND the new values of a moved finding are covered); a cell no finding is left in goes, a new one comes (its CellId is the table's own
#    identity, as in a full build);
#  * the Weighted pivot's cube: the rows of every From and To asset from the SAME expressions, restricted to those assets;
#  * the state: its counts from the rows. Never a mark, never BuiltAt.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataScopedFindingPivotsSql {
    <# ONE collection's scope (@CollectionId): see above. Answers the rows written. #>
    $base = (Get-SIDataFindingPivotsSql).Replace("`r`n", "`n")
    $mStart = $base.IndexOf('CREATE TABLE #m ')
    $mEnd = $base.IndexOf('DECLARE @cells INT')
    $rStart = $base.IndexOf('CREATE TABLE #r ')
    $rEnd = $base.IndexOf('DECLARE @lo BIGINT')
    if ($mStart -lt 0 -or $mEnd -lt $mStart -or $rStart -lt 0 -or $rEnd -lt $rStart) { throw 'the pivot statement could not be scoped' }
    $rank = $base.Substring($rStart, $rEnd - $rStart)
    $cube = $base.Substring($mStart, $mEnd - $mStart)
    $w = 'WHERE f.CollectionId = @CollectionId' + "`n" + 'GROUP BY CASE WHEN f.ExemptionId IS NULL'
    if ($cube.IndexOf($w) -lt 0 -or $cube.IndexOf('WHERE sm.CollectionId = @CollectionId GROUP BY sm.AssetKey') -lt 0) { throw 'the pivot statement could not be scoped' }
    $cube = $cube.Replace($w, 'WHERE f.CollectionId = @CollectionId AND f.AssetKey IN (SELECT x.K FROM #aff AS x)' + "`n" + 'GROUP BY CASE WHEN f.ExemptionId IS NULL')
    $cube = $cube.Replace('WHERE sm.CollectionId = @CollectionId GROUP BY sm.AssetKey', 'WHERE sm.CollectionId = @CollectionId AND sm.AssetKey IN (SELECT x.K FROM #aff AS x) GROUP BY sm.AssetKey')
    # the cells are keyed on the browser's tier words; the cube holds the finding's tier as it is
    $tier = $script:SIDataPivotTierWords.Replace('f.Tier', 'r.Tier')
    $cellKey = "c.Tier = p.Tier AND c.Severity = p.Severity AND c.SecurityDomain = p.SecurityDomain AND c.ByReport = p.ByReport AND (c.ReportName = p.ReportName OR (c.ReportName IS NULL AND p.ReportName IS NULL)) AND (c.Lc = p.CiLifecycle OR (c.Lc IS NULL AND p.CiLifecycle IS NULL))"
    $rowKey = 'r.Sgn, v.Counted, b.ByReport, CASE WHEN b.ByReport = 1 THEN r.ReportName END, ' + $tier + ", COALESCE(r.Severity, N''), COALESCE(r.SecurityDomain, N''), r.Lc"
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #aff (K NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #aff (K) SELECT ms.FromKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId UNION SELECT ms.ToKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId;
-- the importance rank: the same order, written only where it differs
$rank
$cube
-- the browser's cells of the From and To assets only: what they held as built (their cube rows before this pass) taken away,
-- what they hold now (#m) added. A cell's findings and its distinct assets both add up over assets (an asset is in a cell
-- or not), so every other asset's part of a cell is kept as built -- no finding outside the From and To assets is read.
-- One row per finding group: the cube's primary service row (a finding of an asset in several services is in one).
CREATE TABLE #d (Counted BIT NOT NULL, ByReport BIT NOT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Tier NVARCHAR(12) COLLATE DATABASE_DEFAULT NOT NULL,
                 Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NOT NULL, SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL, Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL,
                 Findings BIGINT NOT NULL, Assets BIGINT NOT NULL);
WITH r AS (
    SELECT CONVERT(int, -1) AS Sgn, p.Exempted, p.AssetKey, p.Tier, p.SecurityDomain, p.ReportName, p.Severity, p.CiLifecycle AS Lc, p.Findings
    FROM sidata.PivotCell AS p WHERE p.CollectionId = @CollectionId AND p.ServicePrimary = 1 AND p.AssetKey IN (SELECT x.K FROM #aff AS x)
    UNION ALL
    SELECT CONVERT(int, 1), m.Exempted, m.AssetKey, m.Tier, m.SecurityDomain, m.ReportName, m.Severity, m.Lc, m.Findings FROM #m AS m WHERE m.ServicePrimary = 1
), k AS (
    SELECT r.Sgn, v.Counted, b.ByReport, CASE WHEN b.ByReport = 1 THEN r.ReportName END AS ReportName, $tier AS Tier,
           COALESCE(r.Severity, N'') AS Severity, COALESCE(r.SecurityDomain, N'') AS SecurityDomain, r.Lc, r.AssetKey, SUM(r.Findings) AS Findings
    FROM r CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v (Counted) CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS b (ByReport)
    WHERE (v.Counted = 0 OR r.Exempted = 0) AND (b.ByReport = 0 OR r.ReportName IS NOT NULL)
    GROUP BY $rowKey, r.AssetKey
)
INSERT #d (Counted, ByReport, ReportName, Tier, Severity, SecurityDomain, Lc, Findings, Assets)
SELECT k.Counted, k.ByReport, k.ReportName, k.Tier, k.Severity, k.SecurityDomain, k.Lc, SUM(k.Sgn * k.Findings), SUM(k.Sgn)
FROM k GROUP BY k.Counted, k.ByReport, k.ReportName, k.Tier, k.Severity, k.SecurityDomain, k.Lc;
CREATE TABLE #c (Counted BIT NOT NULL, ByReport BIT NOT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Tier NVARCHAR(12) COLLATE DATABASE_DEFAULT NOT NULL,
                 Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NOT NULL, SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL, Findings BIGINT NOT NULL, Assets BIGINT NOT NULL, Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL);
INSERT #c (Counted, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, Lc)
SELECT c.Counted, c.ByReport, c.ReportName, c.Tier, c.Severity, c.SecurityDomain, ISNULL(p.Findings, 0) + c.Findings, ISNULL(p.Assets, 0) + c.Assets, c.Lc
FROM #d AS c LEFT JOIN sidata.FindingPivotCell AS p ON p.CollectionId = @CollectionId AND $cellKey
WHERE c.Counted = 0 AND (c.Findings <> 0 OR c.Assets <> 0);
INSERT #c (Counted, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, Lc)
SELECT c.Counted, c.ByReport, c.ReportName, c.Tier, c.Severity, c.SecurityDomain, ISNULL(p.Findings, 0) + c.Findings, ISNULL(p.Assets, 0) + c.Assets, c.Lc
FROM #d AS c LEFT JOIN sidata.FindingPivotCellCounted AS p ON p.CollectionId = @CollectionId AND $cellKey
WHERE c.Counted = 1 AND (c.Findings <> 0 OR c.Assets <> 0);
BEGIN TRAN;
DECLARE @a INT = 0;
UPDATE f SET ImportanceRank = r.Rn
FROM sidata.Finding AS f JOIN #r AS r ON r.FindingId = f.FindingId
WHERE f.CollectionId = @CollectionId AND (f.ImportanceRank IS NULL OR f.ImportanceRank <> r.Rn) /* one-statement-ok: only the findings whose place in the order moved (a full build writes every rank) */;
SET @a += @@ROWCOUNT;
-- the touched cells, both variants: a cell left empty goes, a new cell comes (its CellId is the table's own identity, as in a full build)
DELETE p FROM sidata.FindingPivotCell AS p JOIN #c AS c ON c.Counted = 0 AND $cellKey WHERE p.CollectionId = @CollectionId AND c.Findings = 0;
UPDATE p SET Findings = c.Findings, Assets = c.Assets FROM sidata.FindingPivotCell AS p JOIN #c AS c ON c.Counted = 0 AND $cellKey WHERE p.CollectionId = @CollectionId AND c.Findings > 0 AND (p.Findings <> c.Findings OR p.Assets <> c.Assets);
INSERT sidata.FindingPivotCell (CollectionId, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, CiLifecycle)
SELECT @CollectionId, c.ByReport, c.ReportName, c.Tier, c.Severity, c.SecurityDomain, c.Findings, c.Assets, c.Lc FROM #c AS c
WHERE c.Counted = 0 AND c.Findings > 0 AND NOT EXISTS (SELECT 1 FROM sidata.FindingPivotCell AS p WHERE p.CollectionId = @CollectionId AND $cellKey);
DELETE p FROM sidata.FindingPivotCellCounted AS p JOIN #c AS c ON c.Counted = 1 AND $cellKey WHERE p.CollectionId = @CollectionId AND c.Findings = 0;
UPDATE p SET Findings = c.Findings, Assets = c.Assets FROM sidata.FindingPivotCellCounted AS p JOIN #c AS c ON c.Counted = 1 AND $cellKey WHERE p.CollectionId = @CollectionId AND c.Findings > 0 AND (p.Findings <> c.Findings OR p.Assets <> c.Assets);
INSERT sidata.FindingPivotCellCounted (CollectionId, ByReport, ReportName, Tier, Severity, SecurityDomain, Findings, Assets, CiLifecycle)
SELECT @CollectionId, c.ByReport, c.ReportName, c.Tier, c.Severity, c.SecurityDomain, c.Findings, c.Assets, c.Lc FROM #c AS c
WHERE c.Counted = 1 AND c.Findings > 0 AND NOT EXISTS (SELECT 1 FROM sidata.FindingPivotCellCounted AS p WHERE p.CollectionId = @CollectionId AND $cellKey);
DELETE FROM sidata.PivotCell WHERE CollectionId = @CollectionId AND AssetKey IN (SELECT x.K FROM #aff AS x);
INSERT sidata.PivotCell (CollectionId, Exempted, ServicePrimary, ServiceKey, ServiceName, AssetKey, AssetName, AssetKind, Tier, SecurityDomain, ReportName, Severity, DepartmentId, Findings, RiskSum, WeightedSum, WeightedMax, WeightedN, CiLifecycle)
SELECT @CollectionId, m.Exempted, m.ServicePrimary, m.ServiceKey, m.ServiceName, m.AssetKey, m.AssetName, m.AssetKind, m.Tier, m.SecurityDomain, m.ReportName, m.Severity, m.DepartmentId, m.Findings, m.RiskSum, m.WeightedSum, m.WeightedMax, m.WeightedN, m.Lc FROM #m AS m;
SET @a += @@ROWCOUNT;
UPDATE sidata.FindingPivotState SET
    Cells = (SELECT COUNT(*) FROM sidata.FindingPivotCell WHERE CollectionId = @CollectionId),
    CubeRows = (SELECT COUNT(*) FROM sidata.PivotCell WHERE CollectionId = @CollectionId),
    Findings = (SELECT ISNULL(SUM(Findings), 0) FROM sidata.FindingPivotCell WHERE CollectionId = @CollectionId AND ByReport = 0),
    CountedFindings = (SELECT ISNULL(SUM(Findings), 0) FROM sidata.FindingPivotCellCounted WHERE CollectionId = @CollectionId AND ByReport = 0)
WHERE CollectionId = @CollectionId;
COMMIT;
SELECT @a;
"@
}

function Register-SIDataScopedStepsPivots {
    <# #1480 the pivots' scoped version (see above), in the scoped re-derive's step table: the From and To assets' part of each cell, as built and as now. #>
    if (-not (Get-Command -Name Register-SIDataScopedStep -ErrorAction SilentlyContinue)) { return }
    Register-SIDataScopedStep -Name 'Invoke-SIDataFindingPivots' -Block { param($Scope) [void](& $Scope.Invoke (Get-SIDataScopedFindingPivotsSql) @{ CollectionId = $Scope.CollectionId } 'scalar') }
}
Register-SIDataScopedStepsPivots
