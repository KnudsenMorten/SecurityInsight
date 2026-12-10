#Requires -Version 5.1
<#
    SecurityInsight Pro -- #1480 / #1472 (SCALE-3 switch-over #1475) AN ASSET MERGE IS A KEY MAPPING.

    sidata.AssetKeyMap (FromKey, ToKey, MergeId, MergedAt, Via) records every merge the data sync makes (SI-DataAssetMerge.ps1),
    in the merge's own transaction; sidata.AssetKeyMapFinal holds the mapping FLATTENED (FromKey -> FinalKey, every hop
    followed), rebuilt in that same transaction with a cycle check -- a reader never follows hops. Both are written only while
    the one switch SI_Data_OneModel is on (SI-DataOneModel.ps1, Read-SIDataOneModelMode); switched off, the merge is today's
    statement, word for word, and nothing here is written.
      * NO READER VIEW maps through it: a key mapped inside sidata.vFinding cannot be sought by a CI page (measured on the
        runner: 49 pages instead of 7), and the merge moves the rows themselves; sidata.FindingAt does not map either.
      * #1472 the load: a phantom key the map already knows is merged at the END OF THE LOAD STEP (Invoke-SIDataAssetKeyMapAtLoad,
        the merge's own guards and statement, restricted to mapped keys) -- not again by the repair after it.
    A merge INTO a key makes that key a live asset again: its own old row (FromKey = To) goes. A key that became a ledger asset
    again keeps no row. So the mapping cannot form a cycle; the cycle check is the guard that proves it on every write (a cycle
    found = the map write is rolled back to its save point, the merge itself stands as today, said).

    THE TABLE INVENTORY (Get-SIDataMergeTableClasses): every per-collection sidata table, classed by what an asset merge does
    to it and by which of the build steps (Get-SIDataMergeRederiveStepNames, the data sync's order) writes it. A test holds it
    to the schema: a table added later without a class fails the build. PS 5.1 + 7. No PowerShell module.
#>

function Get-SIDataMergeRederiveStepNames {
    <# PURE. THE build steps the data sync runs on a collection whose rows moved, in its order (Invoke-SIDataSyncCore 4b ->
       4d (5)). A test holds every name to a function of the engine. #>
    @('Invoke-SIDataDeriveCollection', 'Invoke-SIDataRiskPartsBackfill', 'Invoke-SIDataSummaryRiskParts', 'Invoke-SIDataResponsibility',
      'Invoke-SIDataExemptedVariants', 'Set-SIDataViewsReady', 'Invoke-SIDataCveSummary', 'Invoke-SIDataAssetRiskSummary', 'Invoke-SIDataDomainCategory',
      'Invoke-SIDataReportPreview', 'Invoke-SIDataChanges', 'Invoke-SIDataTier0', 'Invoke-SIDataFindingPivots', 'Invoke-SIDataViewContext',
      'Invoke-SIDataSummaryGroups', 'Invoke-SIDataRemediations', 'Invoke-SIDataKeyFigures', 'Invoke-SIDataSummaryGroupsLifecycle')
}

function Get-SIDataMergeTableClassNames {
    <# PURE. The classes of the inventory and what a merge does to a table of each:
         per-finding       a column of the finding row an asset resolution writes (department, services, tier, exemption,
                           lifecycle, CMDB context, risk parts): re-resolved, written only where a value differs
         per-asset         every row is ONE asset's: the rows of the affected assets rebuilt
         additive          counts / sums / distinct-asset counts per group: stored - the affected assets' share before + after
         regroup           a group value that does not add up over assets (MAX / MIN / AVG / names / top asset / distinct non-asset
                           values): the touched groups rebuilt
         renumber          a row number or rank over the whole collection: the table rebuilt by its own step
         cross-collection  compared with the collection before (what changed, key figures, summary-group lifecycle): its own step
                           (the scoped statements come with #1478)
         step-state        the step's own per-collection state row: written again by the step that rebuilt
         day               the per-day aggregates: the touched days re-aggregated, as today
         load              written by the load and moved by the merge statement itself, as today
         history           the finding history: written by the history step, and by the merge's re-state
         not-derived       no build step writes it and a merge does not change it #>
    @('per-finding', 'per-asset', 'additive', 'regroup', 'renumber', 'cross-collection', 'step-state', 'day', 'load', 'history', 'not-derived')
}

function Get-SIDataMergeTableClasses {
    <#
        PURE. THE INVENTORY: every sidata table that carries a CollectionId -> @{ Class; Step; Why }. Step = the build step
        (Get-SIDataMergeRederiveStepNames) or the part of the data sync that writes it. A test holds this list to the schema both
        ways (every such table classed, every classed table in the schema).
    #>
    $t = [ordered]@{}
    $add = { param($n, $c, $s, $w) $t["sidata.$n"] = [pscustomobject]@{ Class = $c; Step = $s; Why = $w } }
    # the finding rows and what the load writes beside them
    & $add 'Finding' 'per-finding' 'Invoke-SIDataDeriveCollection, Invoke-SIDataRiskPartsBackfill, Invoke-SIDataResponsibility, Invoke-SIDataExemptedVariants, Invoke-SIDataViewContext' 'the derived columns of each finding (views, risk parts, department, services, exemption, lifecycle, CMDB context)'
    & $add 'Recommendation' 'load' 'the merge statement' 'moved to the kept asset by the merge itself'
    & $add 'AssetCorrelation' 'not-derived' 'the load (correlation evidence)' 'written per CI by the load; the merge leaves it (as today)'
    & $add 'FindingEvidence' 'not-derived' 'the load (correlation evidence)' 'per finding, keyed by the finding id; the merge leaves it'
    # the per-day aggregates (Invoke-SIDataFindingDaily, re-aggregated for every day a merge touched, as today)
    foreach ($n in 'FindingDaily', 'FindingDailyCounted', 'AssetDaily', 'AssetDailyCounted') { & $add $n 'day' 'Invoke-SIDataFindingDaily' 'the days the merge touched are aggregated again' }
    # the collection views' data
    foreach ($n in 'FindingFacet', 'FindingFacetCounted') { & $add $n 'regroup' 'Invoke-SIDataDeriveCollection' 'MaxScore per facet value' }
    & $add 'FindingFacetStage' 'step-state' 'Invoke-SIDataDeriveCollection' 'the facets'' staging rows, per asset, emptied by the step'
    foreach ($n in 'DepartmentFacet', 'DepartmentFacetCounted') { & $add $n 'additive' 'Invoke-SIDataResponsibility' 'findings, distinct assets and score sums per department / severity / tier' }
    & $add 'ServiceMember' 'per-asset' 'Invoke-SIDataDeriveCollection (services)' 'one row per service and asset'
    foreach ($n in 'ServiceAsset', 'ServiceAssetCounted') { & $add $n 'per-asset' 'Invoke-SIDataDeriveCollection (services)' 'one row per service and asset' }
    foreach ($n in 'ServiceRisk', 'ServiceRiskCounted') { & $add $n 'regroup' 'Invoke-SIDataDeriveCollection (services)' 'the top asset, MaxWeighted and the shared assets per service' }
    & $add 'IssueContext' 'regroup' 'Invoke-SIDataViewContext' 'the asset names shown per issue'
    foreach ($n in 'CveSummary', 'CveSummaryCounted') { & $add $n 'regroup' 'Invoke-SIDataCveSummary' 'MaxRisk and the best tier per CVE' }
    & $add 'CveSummaryState' 'step-state' 'Invoke-SIDataCveSummary' 'the step''s counts'
    foreach ($n in 'AssetRiskSummary', 'AssetRiskSummaryCounted') { & $add $n 'per-asset' 'Invoke-SIDataAssetRiskSummary' 'one row per asset' }
    & $add 'AssetRiskSummaryState' 'step-state' 'Invoke-SIDataAssetRiskSummary' 'the step''s counts'
    & $add 'DomainCategory' 'regroup' 'Invoke-SIDataDomainCategory' 'the distinct domain / category pairs'
    & $add 'DomainCategoryState' 'step-state' 'Invoke-SIDataDomainCategory' 'the step''s counts'
    & $add 'ReportPreviewCount' 'renumber' 'Invoke-SIDataReportPreview' 'RowId over the whole collection'
    & $add 'ReportPreviewState' 'step-state' 'Invoke-SIDataReportPreview' 'the step''s counts'
    & $add 'CiFindingSummary' 'renumber' 'Invoke-SIDataViewContext' 'RowId over the whole collection'
    & $add 'CiFindingSummaryState' 'step-state' 'Invoke-SIDataViewContext' 'the step''s counts'
    # what changed (against the collection before)
    foreach ($n in 'FindingChange', 'FindingChangeCounted', 'AssetChange', 'AssetChangeCounted', 'ChangeCount', 'ChangeCountCounted') { & $add $n 'cross-collection' 'Invoke-SIDataChanges' 'compared with the collection before' }
    & $add 'ChangeState' 'step-state' 'Invoke-SIDataChanges' 'the step''s counts'
    # the tier-0 board
    foreach ($n in 'Tier0Asset', 'Tier0AssetCounted') { & $add $n 'per-asset' 'Invoke-SIDataTier0' 'one row per tier-0 asset (the row id is the table''s own identity)' }
    & $add 'Tier0AssetState' 'step-state' 'Invoke-SIDataTier0' 'the step''s counts'
    # the pivots
    foreach ($n in 'FindingPivotCell', 'FindingPivotCellCounted', 'PivotCell') { & $add $n 'renumber' 'Invoke-SIDataFindingPivots' 'CellId over the whole collection' }
    & $add 'FindingPivotState' 'step-state' 'Invoke-SIDataFindingPivots' 'the step''s counts'
    # summary groups (the aggregates file group, #1478)
    foreach ($n in 'SummaryGroup', 'SummaryGroupCounted') { & $add $n 'regroup' 'Invoke-SIDataSummaryGroups' 'MaxRisk and the best tier per group' }
    & $add 'SummaryGroupState' 'step-state' 'Invoke-SIDataSummaryGroups' 'the step''s counts'
    # 3.1.66 the builds from what changed keep their own working state per collection: written again by the step that rebuilds
    & $add 'SummaryGroupFindingHash' 'step-state' 'Invoke-SIDataSummaryGroups' 'each finding''s hash of the values the groupings read, the base of the next build from what changed -- written again by the step; a merge that moves a finding changes its hash, so its groups are built again'
    & $add 'CiFindingKeyInput' 'step-state' 'the findings per CI (SI-DataCiFindingDelta.ps1)' 'per finding key the hash of what its stored row is made from and its part (the CI) -- the findings per CI build from changes; a merge that moves a key to another CI changes its part, so that part is built again in full'
    & $add 'SummaryGroupLifecycle' 'cross-collection' 'Invoke-SIDataSummaryGroupsLifecycle' 'the groups'' lifecycle across the kept collections'
    & $add 'SummaryGroupLifecycleState' 'step-state' 'Invoke-SIDataSummaryGroupsLifecycle' 'the step''s counts'
    # remediations
    & $add 'Remediation' 'regroup' 'Invoke-SIDataRemediations' 'MaxRiskScore, the best tier and the departments per fix'
    & $add 'RemediationAsset' 'renumber' 'Invoke-SIDataRemediations' 'AssetRank / FixRank over the whole collection'
    # key figures (the aggregates file group, #1478)
    foreach ($n in 'KeyFigure', 'KeyFigureInput', 'FindingLifecycleRisk') { & $add $n 'cross-collection' 'Invoke-SIDataKeyFigures' 'the key figures compare with the collections before' }
    # remediation tasks: built after the build steps for the newest collection (Invoke-SIDataRemediationTasks), never by a merge
    foreach ($n in 'RemediationTask', 'RemediationTaskFinding', 'RemediationTaskRollup', 'RemediationTaskTrend') { & $add $n 'not-derived' 'Invoke-SIDataRemediationTasks' 'built for the newest collection after the build steps; the merge does not touch it' }
    # #1484 what each task build read (per build, CI and link): written by that build; a merge changes the merged CIs' inputs, so the next build builds them (never carried)
    foreach ($n in 'RemediationTaskBuildInput', 'RemediationTaskCiInput', 'RemediationTaskLinkInput') { & $add $n 'not-derived' 'Invoke-SIDataRemediationTasks' 'what a task build read, written by that build; the merge does not touch it -- a merged CI''s inputs differ at the next build, which builds it' }
    # the finding history
    foreach ($n in 'FindingStateMember', 'FindingStateDelta', 'HistoryRun', 'HistoryCompare') { & $add $n 'history' 'Invoke-SIDataHistory' 'the finding history of the collection' }
    # the run's own bookkeeping
    & $add 'MergeScope' 'not-derived' 'the merge (SI-DataScopedRederive.ps1)' 'the moved findings a collection still owes a rebuild for'
    & $add 'MergeScopePass' 'not-derived' 'the merge (SI-DataScopedRederive.ps1)' 'a scoped pass that started and has not finished'
    & $add 'MergeScopeStepDone' 'not-derived' 'the scoped count updates (SI-DataSql.ps1 Get-SIDataScopedStepDoneSql)' 'a scoped count update applied for the scope it names (#1538), removed with the scope'
    foreach ($n in 'Collection', 'CollectionPartial', 'CollectionReportCarry', 'CollectionSource', 'CollectionBuildInputs', 'ChangedSetRun', 'ChangedSetCarry', 'ChangedSetReportPrint', 'FindingHash', 'FindingHashState',
                   'PartitionMoveTouched', 'PartitionMoveVerified', 'RaMailOutbox', 'VulnOpenCountState', 'VulnSbFinding') {
        & $add $n 'not-derived' 'the data sync''s own bookkeeping' 'not an aggregate of the findings'
    }
    $t
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE KEY MAP (written inside the merge's transaction; switch on only)
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataAssetKeyMapReadySql {
    <# 1 when the database carries the key map (both tables), else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.AssetKeyMap') IS NOT NULL AND OBJECT_ID('sidata.AssetKeyMapFinal') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataAssetKeyMapRebuildSql {
    <#
        The final mapping rebuilt from sidata.AssetKeyMap, every hop followed (at most 100), and the CYCLE CHECK: @kmCycle = 1
        when a key is reached twice on one path. Run inside the caller's transaction; on a cycle the caller rolls back to its
        save point. Declares @kmCycle (the caller may not).
    #>
    @'
DECLARE @kmCycle int = 0;
CREATE TABLE #kmc (Root nvarchar(400) NOT NULL, K nvarchar(400) NOT NULL, D int NOT NULL, Cyc bit NOT NULL);
WITH r AS (
    SELECT m.FromKey AS Root, m.ToKey AS K, 1 AS D, CONVERT(nvarchar(max), NCHAR(31) + m.FromKey + NCHAR(31) + m.ToKey + NCHAR(31)) AS P,
           CONVERT(bit, CASE WHEN m.FromKey = m.ToKey THEN 1 ELSE 0 END) AS Cyc
    FROM sidata.AssetKeyMap AS m
    UNION ALL
    SELECT r.Root, n.ToKey, r.D + 1, r.P + n.ToKey + NCHAR(31), CONVERT(bit, CASE WHEN CHARINDEX(NCHAR(31) + n.ToKey + NCHAR(31), r.P) > 0 THEN 1 ELSE 0 END)
    FROM r JOIN sidata.AssetKeyMap AS n ON n.FromKey = r.K
    WHERE r.Cyc = 0 AND r.D < 100
)
INSERT #kmc (Root, K, D, Cyc) SELECT Root, K, D, Cyc FROM r OPTION (MAXRECURSION 100);
IF EXISTS (SELECT 1 FROM #kmc WHERE Cyc = 1 OR D >= 100) SET @kmCycle = 1;
IF @kmCycle = 0
BEGIN
    DELETE FROM sidata.AssetKeyMapFinal;
    INSERT sidata.AssetKeyMapFinal (FromKey, FinalKey)
    SELECT c.Root, c.K FROM #kmc AS c
    WHERE c.D = (SELECT MAX(x.D) FROM #kmc AS x WHERE x.Root = c.Root);
END
DROP TABLE #kmc;
'@
}

function Get-SIDataAssetKeyMapWriteSql {
    <#
        The key map's part of ONE merge (@From -> @To, @Via), inside the merge's transaction, after the rows moved: To is a live
        asset, so its own old row goes; From's row is To now; the final mapping is rebuilt with the cycle check. A cycle (never
        expected: see the file header) rolls back to the save point -- the map stays as it was, the merge itself stands, as
        today -- and @kmCycle = 1 is answered by the merge. Declares @kmCycle.
    #>
    @"
SAVE TRANSACTION kmap;
DELETE FROM sidata.AssetKeyMap WHERE FromKey = @To;
UPDATE sidata.AssetKeyMap SET ToKey = @To, MergedAt = SYSUTCDATETIME(), Via = LEFT(@Via, 64) WHERE FromKey = @From;
IF @@ROWCOUNT = 0 INSERT sidata.AssetKeyMap (FromKey, ToKey, Via) VALUES (@From, @To, LEFT(@Via, 64));
$(Get-SIDataAssetKeyMapRebuildSql)
IF @kmCycle = 1 ROLLBACK TRANSACTION kmap;
"@
}

function Get-SIDataAssetKeyMapPruneSql {
    <# #1472 a mapped key that is a LEDGER asset again keeps no row (its findings are its own): the rows go and the final mapping
       is rebuilt (cycle check). Answers the keys whose row went (FromKey). #>
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @gone TABLE (FromKey nvarchar(400));
DELETE m OUTPUT deleted.FromKey INTO @gone FROM sidata.AssetKeyMap AS m WHERE EXISTS (SELECT 1 FROM sidata.Asset AS a WHERE a.AssetKey = m.FromKey AND a.KeySource = N'ledger');
IF EXISTS (SELECT 1 FROM @gone)
BEGIN
$(Get-SIDataAssetKeyMapRebuildSql)
    IF @kmCycle = 1 BEGIN ROLLBACK; SELECT CAST(NULL AS nvarchar(400)) AS FromKey WHERE 1 = 0; RETURN; END
END
COMMIT;
SELECT FromKey FROM @gone;
"@
}

function Get-SIDataAssetKeyMapPendingSql {
    <# #1472 how many keys the map knows are an asset row again (the load wrote them again this run) -- 0 = nothing to do. #>
    "SELECT COUNT_BIG(*) FROM sidata.AssetKeyMapFinal AS k JOIN sidata.Asset AS a ON a.AssetKey = k.FromKey WHERE a.KeySource <> N'ledger';"
}

function Get-SIDataAssetKeyMapKeysSql {
    <# #1472 the keys the map knows (FromKey). #>
    'SET NOCOUNT ON; SELECT FromKey FROM sidata.AssetKeyMapFinal;'
}
