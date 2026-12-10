#Requires -Version 5.1
<#
    SecurityInsight Pro -- #1480 (owner 2026-11-28: "Rebuild only what moved") A NEW ASSET MERGE INTO OLDER KEPT COLLECTIONS
    REBUILDS ONLY WHAT MOVED -- THE FOUNDATION.

    With SI_Data_OneModel on, the merge (SI-DataAssetMerge.ps1 Get-SIDataMergeAssetSql -Scoped) moves the rows as today but no
    longer clears DerivedAt / ServicesDerivedAt / ResolvedVersion of a collection that was already built: it records the moved
    findings in sidata.MergeScope instead, in its own transaction. The data sync then (step 4e, Invoke-SIDataScopedRederivePending)
    handles every collection with scope rows, oldest first:
      * ONLY THE MERGE CHANGED? (Test-SIDataScopedEligible) the collection's recorded build inputs against today's -- a check
        that cannot be made counts as "changed". Changed = TODAY'S FULL RE-DERIVE of the collection (its three marks cleared,
        the run's steps derive it), with one log line saying why.
      * else EVERY BUILD STEP in the data sync's order (Get-SIDataMergeRederiveStepNames): its SCOPED version when one is
        registered (Register-SIDataScopedStep, given the scope: the moved findings, the affected assets, the collection), else
        TODAY'S FULL STEP for this collection (Get-SIDataScopedFullStepSql: the step's own "pending" mark cleared, so the run's
        step rebuilds it exactly as today). A scoped path needs the history's re-state (Invoke-SIDataHistoryRestate, the history
        owner's); without it the collection takes the full path.
      * the scope rows go only once the collection is handled (its marks cleared, or its scoped steps done): a run that stops
        before leaves them, and the next run handles them first.
    Until a scoped step is registered, every collection takes today's full path -- the same rows as today, by construction.
    No PowerShell module. PS 5.1 + 7.
#>

$script:SIDataScopedSteps = [ordered]@{}
# the steps a scoped pass left to today's step for a collection (Invoke-SIDataScopedFullStep): '<step> (collection <id>)'
$script:SIDataScopedFallbacks = New-Object System.Collections.Generic.List[string]
function Get-SIDataScopedFallbacks { , $script:SIDataScopedFallbacks.ToArray() }
function Reset-SIDataScopedFallbacks { $script:SIDataScopedFallbacks.Clear() }

function Register-SIDataScopedStep {
    <# A build step's SCOPED version: -Block { param($Scope) ... } (Scope: Get-SIDataScopedScope). -Name: a name of
       Get-SIDataMergeRederiveStepNames. Registered at file load by the step's own file. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][scriptblock]$Block)
    if ($Name -notin @(Get-SIDataMergeRederiveStepNames)) { throw "not a build step: $Name" }
    $script:SIDataScopedSteps[$Name] = $Block
}

function Reset-SIDataScopedSteps { $script:SIDataScopedSteps = [ordered]@{} }

function Get-SIDataScopedSteps { $script:SIDataScopedSteps }

function Get-SIDataScopedFullStepSql {
    <#
        PURE. TODAY'S FULL STEP for ONE collection (@C): the statement that clears that step's own "pending" mark, so the data
        sync's step rebuilds the collection exactly as it does today. A step whose mark is the collection's DerivedAt /
        ContextAt also makes every later step that reads that mark rebuild it (as today). '' = the step holds nothing per
        collection a merge changes.
    #>
    param([Parameter(Mandatory)][string]$Name)
    $col = { param($c, $v) "IF COL_LENGTH('sidata.Collection', '$c') IS NOT NULL EXEC sp_executesql N'UPDATE sidata.Collection SET $c = $v WHERE CollectionId = @c', N'@c int', @c = @C;" }
    $state = { param($t) "IF OBJECT_ID('sidata.$t') IS NOT NULL EXEC sp_executesql N'DELETE FROM sidata.$t WHERE CollectionId = @c', N'@c int', @c = @C;" }
    switch ($Name) {
        'Invoke-SIDataDeriveCollection'      { (& $col 'DerivedAt' 'NULL') + "`n" + (& $col 'ServicesDerivedAt' 'NULL') }
        'Invoke-SIDataRiskPartsBackfill'     { & $col 'RiskPartsAt' 'NULL' }
        'Invoke-SIDataSummaryRiskParts'      { '' }
        'Invoke-SIDataResponsibility'        { & $col 'ResolvedVersion' 'NULL' }
        'Invoke-SIDataExemptedVariants'      { & $col 'ExemptedDerivedAt' 'NULL' }
        'Set-SIDataViewsReady'               { '' }
        'Invoke-SIDataCveSummary'            { & $state 'CveSummaryState' }
        'Invoke-SIDataAssetRiskSummary'      { & $state 'AssetRiskSummaryState' }
        'Invoke-SIDataDomainCategory'        { & $state 'DomainCategoryState' }
        'Invoke-SIDataReportPreview'         { & $state 'ReportPreviewState' }
        'Invoke-SIDataChanges'               { (& $state 'ChangeState') + "`nIF OBJECT_ID('sidata.ChangeState') IS NOT NULL EXEC sp_executesql N'DELETE FROM sidata.ChangeState WHERE PrevCollectionId = @c', N'@c int', @c = @C;" }
        'Invoke-SIDataTier0'                 { & $state 'Tier0AssetState' }
        'Invoke-SIDataFindingPivots'         { & $state 'FindingPivotState' }
        'Invoke-SIDataViewContext'           { & $col 'ContextAt' 'NULL' }
        'Invoke-SIDataSummaryGroups'         { & $state 'SummaryGroupState' }
        'Invoke-SIDataRemediations'          { & $col 'RemediationAt' 'NULL' }
        'Invoke-SIDataKeyFigures'            { & $col 'KeyFiguresAt' 'NULL' }
        'Invoke-SIDataSummaryGroupsLifecycle' { & $state 'SummaryGroupLifecycleState' }
        default { throw "not a build step: $Name" }
    }
}

function Get-SIDataMergeScopeRowHashExpr {
    <#
        PURE. A moved finding's OWN values that the steps after the merge group by (reviewer A, coordinator 2026-11-29): its
        tier, severity, domain, report, CVE / configuration, title, scores, rating, exemption, lifecycle, name, CVSS, exploit,
        category -- everything but its asset key and its department (the department step re-resolves the moved findings; the
        per-asset rows carry it). Recorded when the finding moves (sidata.MergeScope.RowHash) and compared after the
        departments' and the derive's steps: a step that groups by these values rebuilds only what moved only while they are
        unchanged, else it is today's step for the collection (Test-SIDataScopedMovedUnchanged).
    #>
    param([string]$Alias = 'f')
    $a = $Alias
    "HASHBYTES('SHA2_256', CONCAT_WS(NCHAR(31), CONVERT(nvarchar(10), $a.Tier), $a.Severity, $a.SecurityDomain, $a.ReportName, $a.Cve, $a.ConfigurationId, $a.Title, CONVERT(nvarchar(40), CONVERT(binary(8), $a.RiskScore), 2), CONVERT(nvarchar(40), CONVERT(binary(8), $a.RiskScoreWeighted), 2), $a.RiskRating, CONVERT(nvarchar(30), $a.ExemptionId), $a.CiLifecycle, $a.AssetName, CONVERT(nvarchar(40), CONVERT(binary(8), $a.Cvss), 2), CONVERT(nvarchar(4), $a.HasExploit), $a.RaCategory, N'~'))"
}

function Test-SIDataScopedMovedUnchanged {
    <# ONE collection's scope (-Scope): $true when every moved finding's own values (Get-SIDataMergeScopeRowHashExpr) are what
       they were when it moved -- the steps that group by them change only by the asset key. #>
    param([Parameter(Mandatory)]$Scope)
    $n = [long](& $Scope.Invoke ("SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId WHERE ms.CollectionId = @C AND (ms.RowHash IS NULL OR ms.RowHash <> " + (Get-SIDataMergeScopeRowHashExpr -Alias 'f') + ");") @{ C = [int]$Scope.CollectionId } 'scalar')
    $n -eq 0
}

function Invoke-SIDataScopedFullStep {
    <# Today's step for ONE collection (its own mark cleared; the run's step rebuilds it): what a scoped step does when the
       moved findings' own values changed. #>
    param([Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][string]$Name)
    $s = Get-SIDataScopedFullStepSql -Name $Name
    if ($s) { [void](& $Scope.Invoke ($s + "`nSELECT 1;") @{ C = [int]$Scope.CollectionId } 'scalar') }
    $script:SIDataScopedFallbacks.Add(('{0} (collection {1})' -f $Name, [int]$Scope.CollectionId))
}

function Get-SIDataMergeScopeReadySql { "SELECT CASE WHEN OBJECT_ID('sidata.MergeScope') IS NOT NULL AND OBJECT_ID('sidata.MergeScopePass') IS NOT NULL AND COL_LENGTH('sidata.MergeScope', 'OldTier') IS NOT NULL THEN 1 ELSE 0 END" }

function Get-SIDataMergeScopePendingSql {
    <# The collections with scope rows, oldest first, with their counts. 3.1.66 S0-7: within the build scope (SI-DataBuildRule.ps1)
       -- the run rebuilds the newest collection; an older one's rebuild is the data sync's idle mode's (scope 'all' = as before). #>
    $scope = ''; if (Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) { if ((Get-SIDataBuildScope) -ne 'all') { $scope = ' WHERE EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = s.CollectionId' + (Get-SIDataBuildFilter -Alias 'c') + ')' } }
    "SET NOCOUNT ON; SELECT s.CollectionId, COUNT_BIG(*) AS Findings FROM sidata.MergeScope AS s$scope GROUP BY s.CollectionId ORDER BY s.CollectionId;"
}

function Get-SIDataMergeScopeFullSql {
    <# TODAY'S FULL RE-DERIVE of ONE collection (@C): its three marks cleared (as the merge did before) and its scope rows gone,
       in one transaction. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRAN;
UPDATE sidata.Collection SET DerivedAt = NULL WHERE CollectionId = @C;
IF COL_LENGTH('sidata.Collection', 'ServicesDerivedAt') IS NOT NULL EXEC sp_executesql N'UPDATE sidata.Collection SET ServicesDerivedAt = NULL WHERE CollectionId = @c', N'@c int', @c = @C;
IF COL_LENGTH('sidata.Collection', 'ResolvedVersion') IS NOT NULL EXEC sp_executesql N'UPDATE sidata.Collection SET ResolvedVersion = NULL WHERE CollectionId = @c', N'@c int', @c = @C;
DELETE FROM sidata.MergeScope WHERE CollectionId = @C;
IF OBJECT_ID('sidata.MergeScopePass') IS NOT NULL DELETE FROM sidata.MergeScopePass WHERE CollectionId = @C;
IF OBJECT_ID('sidata.MergeScopeStepDone') IS NOT NULL DELETE FROM sidata.MergeScopeStepDone WHERE CollectionId = @C;
COMMIT;
SELECT 1;
'@
}

function Get-SIDataMergeScopeDoneSql {
    <# THE END OF A SCOPED PASS of ONE collection (@C): its scope rows, its pass row and its steps' done marks (#1538) gone, in
       one transaction. #>
    "SET NOCOUNT ON; SET XACT_ABORT ON; BEGIN TRAN; DELETE FROM sidata.MergeScope WHERE CollectionId = @C; DELETE FROM sidata.MergeScopePass WHERE CollectionId = @C; IF OBJECT_ID('sidata.MergeScopeStepDone') IS NOT NULL DELETE FROM sidata.MergeScopeStepDone WHERE CollectionId = @C; COMMIT; SELECT 1;"
}

function Get-SIDataScopedScope {
    <# The scope of ONE collection, read once: the moved findings (FindingId, FromKey, ToKey) and the affected assets (every
       From and To). A scoped step reads what it needs from it or from sidata.MergeScope (WHERE CollectionId = @C). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId)
    $rows = @(@(& $Invoke 'SET NOCOUNT ON; SELECT FindingId, FromKey, ToKey FROM sidata.MergeScope WHERE CollectionId = @C ORDER BY FindingId;' @{ C = $CollectionId } 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
    $assets = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $rows) { [void]$assets.Add([string]$r['FromKey']); [void]$assets.Add([string]$r['ToKey']) }
    [pscustomobject]@{ CollectionId = $CollectionId; FindingIds = @($rows | ForEach-Object { [long]$_['FindingId'] }); Assets = @($assets); Rows = $rows; Invoke = $Invoke }
}

function Test-SIDataScopedEligible {
    <#
        ONLY THE MERGE CHANGED since collection -CollectionId was built? Its build inputs as recorded when it was built
        (sidata.Collection.BuildInputsPrint / BuildInputsParts, Set-SIDataCollectionBuildInputs) against today's
        (Get-SIDataBuildInputsPrint, SI-DataBuildInputs.ps1: the build fingerprint, the release, the writer files, the views'
        stored columns, the departments' inputs, the CMDB, the exemptions, the tags, the lifecycle). -Current: today's print
        (@{ Print; Parts }, worked out once by the caller); else worked out here. Not recorded, not readable or different =
        NOT eligible (fail closed: today's full re-derive), and Why names the inputs that changed. Returns @{ Eligible; Why }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, $Current)
    try {
        $row = @(@(& $Invoke "SET NOCOUNT ON; IF COL_LENGTH('sidata.Collection', 'BuildInputsPrint') IS NOT NULL AND OBJECT_ID(N'sidata.CollectionBuildInputs') IS NOT NULL EXEC sp_executesql N'SELECT c.BuildInputsPrint AS P, b.Parts AS Q FROM sidata.Collection AS c LEFT JOIN sidata.CollectionBuildInputs AS b ON b.CollectionId = c.CollectionId WHERE c.CollectionId = @c', N'@c int', @c = @C;" @{ C = $CollectionId } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $then = $null; $thenParts = @()
        if ($row) { $then = $row['P']; if ($row['Q'] -isnot [System.DBNull] -and $null -ne $row['Q']) { $thenParts = @(([string]$row['Q']) -split "`n") } }
        if ($null -eq $then -or $then -is [System.DBNull] -or -not ([string]$then).Trim()) {
            return [pscustomobject]@{ Eligible = $false; Why = 'its build inputs were not recorded when it was built, so it cannot be shown that only the merge changed' }
        }
        if (-not $Current) {
            if (-not (Get-Command -Name Get-SIDataBuildInputsPrint -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Eligible = $false; Why = 'the build inputs cannot be worked out here' } }
            $Current = Get-SIDataBuildInputsPrint -Invoke $Invoke -Parts
        }
        if ([string]$Current.Print -ceq ([string]$then).Trim()) { return [pscustomobject]@{ Eligible = $true; Why = '' } }
        $changed = @(Compare-SIDataBuildInputsParts -Then $thenParts -Now @($Current.Parts))
        $what = if ($changed.Count) { ($changed | Select-Object -First 5) -join ', ' } else { 'inputs' }
        [pscustomobject]@{ Eligible = $false; Why = ("its build inputs changed since it was built ({0})" -f $what) }
    } catch { [pscustomobject]@{ Eligible = $false; Why = ('its build inputs could not be compared ({0})' -f $_.Exception.Message) } }
}

function Get-SIDataCollectionBuildInputsSql {
    <# The build inputs (@P, @Q) recorded on every complete collection built since @Since (its DerivedAt): what it was built with.
       The print on sidata.Collection; the parts' text in sidata.CollectionBuildInputs (3.1.88: no document on sidata.Collection,
       which every view reads). One transaction; answers the number of collections written. #>
    @"
SET NOCOUNT ON; DECLARE @n int = 0;
IF COL_LENGTH('sidata.Collection', 'BuildInputsPrint') IS NOT NULL AND OBJECT_ID(N'sidata.CollectionBuildInputs') IS NOT NULL
EXEC sp_executesql N'SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @ids TABLE (CollectionId int PRIMARY KEY);
UPDATE sidata.Collection SET BuildInputsPrint = @p OUTPUT inserted.CollectionId INTO @ids WHERE Status = N''Complete'' AND DerivedAt IS NOT NULL AND DerivedAt >= CONVERT(datetime2(3), @s, 126);
SET @n = @@ROWCOUNT;
UPDATE b SET Parts = @q FROM sidata.CollectionBuildInputs AS b JOIN @ids AS i ON i.CollectionId = b.CollectionId;
INSERT sidata.CollectionBuildInputs (CollectionId, Parts) SELECT i.CollectionId, @q FROM @ids AS i WHERE NOT EXISTS (SELECT 1 FROM sidata.CollectionBuildInputs AS b WHERE b.CollectionId = i.CollectionId);
COMMIT;', N'@p char(64), @q nvarchar(max), @s nvarchar(40), @n int OUTPUT', @p = @P, @q = @Q, @s = @Since, @n = @n OUTPUT;
SELECT @n;
"@
}

function Set-SIDataCollectionBuildInputs {
    <# The run's end: the collections it built (DerivedAt since -Since, the database clock at the run's start) record the build
       inputs they were built with (-Current: @{ Print; Parts }). Never throws: a collection without them takes the full path
       on its next merge. Returns the collections written. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Since, $Current, [scriptblock]$Log)
    try {
        if (-not $Current -or -not $Current.Print) { return 0 }
        [int](& $Invoke (Get-SIDataCollectionBuildInputsSql) @{ P = [string]$Current.Print; Q = (@($Current.Parts) -join "`n"); Since = $Since } 'scalar')
    } catch { if ($Log) { & $Log 'WARN' ("assets      : the build inputs of this run's collections were not recorded ({0}) -- a later merge into them derives them again in full." -f $_.Exception.Message) }; 0 }
}

function Get-SIDataMergeScopePassStartSql {
    <# A scoped pass for ONE collection (@C) is about to change rows: answers 1 = go on (its start is written, the database's
       clock), 0 = a pass started after the scope was marked and never finished (it died part way: its count updates are not
       safe to apply twice -- the caller takes the full path). A pass row older than the scope (left by an earlier scope) is
       started again. #>
    @'
SET NOCOUNT ON;
DECLARE @marked datetime2(3) = (SELECT MIN(MarkedAt) FROM sidata.MergeScope WHERE CollectionId = @C);
IF EXISTS (SELECT 1 FROM sidata.MergeScopePass WHERE CollectionId = @C AND StartedAt >= @marked) BEGIN SELECT 0; RETURN; END;
DELETE FROM sidata.MergeScopePass WHERE CollectionId = @C;
INSERT sidata.MergeScopePass (CollectionId, StartedAt) VALUES (@C, SYSUTCDATETIME());
SELECT 1;
'@
}

function Invoke-SIDataScopedRederive {
    <#
        ONE collection with scope rows (see the file header): today's full re-derive, or every step scoped / full. -Eligibility:
        the "only the merge changed" check (default Test-SIDataScopedEligible). Returns @{ CollectionId; Path ('full' | 'scoped');
        Why; Scoped (the steps run scoped); Full (the steps left to today's full step) }. Never throws: a failure takes the full
        path, said. A pass that started and never finished (sidata.MergeScopePass) takes the full path: its count updates must
        not be applied twice. -StopAfterStep (tests only): the pass ends there as a process that died would -- nothing after it.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [scriptblock]$Log, [scriptblock]$Eligibility, [string]$StopAfterStep = '', $Current)
    if (-not $Log) { $Log = { param($l, $m) } }
    $full = {
        param([string]$why)
        [void](& $Invoke (Get-SIDataMergeScopeFullSql) @{ C = $CollectionId } 'scalar')
        & $Log 'INFO' ("assets      : collection {0} holds merged findings; it is derived again in full -- {1}." -f $CollectionId, $why)
        [pscustomobject]@{ CollectionId = $CollectionId; Path = 'full'; Why = $why; Scoped = @(); Full = @(Get-SIDataMergeRederiveStepNames) }
    }
    try {
        if (@($script:SIDataScopedSteps.Keys).Count -eq 0) { return (& $full 'no build step rebuilds only what moved yet') }
        if (-not (Get-Command -Name Invoke-SIDataHistoryRestate -ErrorAction SilentlyContinue)) { return (& $full 'the finding history cannot be written again for only the moved findings yet') }
        $e = if ($Eligibility) { & $Eligibility $Invoke $CollectionId } else { Test-SIDataScopedEligible -Invoke $Invoke -CollectionId $CollectionId -Current $Current }
        if (-not $e.Eligible) { return (& $full ([string]$e.Why)) }
        if ([string](& $Invoke (Get-SIDataMergeScopePassStartSql) @{ C = $CollectionId } 'scalar') -ne '1') { return (& $full 'a rebuild of only what moved started earlier and did not finish') }
        $scope = Get-SIDataScopedScope -Invoke $Invoke -CollectionId $CollectionId
        $scoped = New-Object System.Collections.Generic.List[string]; $left = New-Object System.Collections.Generic.List[string]
        foreach ($n in Get-SIDataMergeRederiveStepNames) {
            if ($script:SIDataScopedSteps.Contains($n)) { & $script:SIDataScopedSteps[$n] $scope; $scoped.Add($n) }
            else { $s = Get-SIDataScopedFullStepSql -Name $n; if ($s) { [void](& $Invoke ($s + "`nSELECT 1;") @{ C = $CollectionId } 'scalar') }; $left.Add($n) }
            if ($StopAfterStep -and $n -eq $StopAfterStep) { return [pscustomobject]@{ CollectionId = $CollectionId; Path = 'stopped'; Why = "stopped after $n"; Scoped = $scoped.ToArray(); Full = $left.ToArray() } }
        }
        $rs = Invoke-SIDataHistoryRestate -Invoke $Invoke -CollectionId ([long]$CollectionId) -FindingIds ([long[]]@($scope.FindingIds))
        if ($rs -and $rs.PSObject.Properties['Differences'] -and [long]$rs.Differences -gt 0) {
            & $Log 'WARN' ("assets      : collection {0}: the finding history of the moved findings differed from their rows after the rebuild ({1} difference(s) in {2} compared) -- the next history step writes that collection's history again in full." -f $CollectionId, [long]$rs.Differences, [long]$rs.Compared)
        }
        # #1538 the steps' done marks go with the scope they were for (Get-SIDataScopedStepDoneSql)
        [void](& $Invoke (Get-SIDataMergeScopeDoneSql) @{ C = $CollectionId } 'scalar')
        & $Log 'INFO' ("assets      : collection {0}: only the {1} moved finding(s) and what they touch were rebuilt ({2} step(s) rebuilt in full)." -f $CollectionId, @($scope.FindingIds).Count, $left.Count)
        [pscustomobject]@{ CollectionId = $CollectionId; Path = 'scoped'; Why = ''; Scoped = $scoped.ToArray(); Full = $left.ToArray() }
    } catch {
        & $full ('the rebuild of only what moved failed ({0})' -f $_.Exception.Message)
    }
}

function Invoke-SIDataScopedRederivePending {
    <#
        Every collection with scope rows (step 4e, after the merges; also the ones a stopped run left), oldest first:
        Invoke-SIDataScopedRederive. -Full (the switch off): today's full re-derive for each. Returns the results. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [switch]$Full, [scriptblock]$Eligibility, $Current)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        if ([int](& $Invoke (Get-SIDataMergeScopeReadySql) @{} 'scalar') -ne 1) { return @() }
        $pend = @(@(& $Invoke (Get-SIDataMergeScopePendingSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
        foreach ($p in $pend) {
            $c = [int]$p['CollectionId']
            if ($Full) {
                [void](& $Invoke (Get-SIDataMergeScopeFullSql) @{ C = $c } 'scalar')
                $out.Add([pscustomobject]@{ CollectionId = $c; Path = 'full'; Why = 'the one model is switched off'; Scoped = @(); Full = @(Get-SIDataMergeRederiveStepNames) })
            } else { $out.Add((Invoke-SIDataScopedRederive -Invoke $Invoke -CollectionId $c -Log $Log -Eligibility $Eligibility -Current $Current)) }
        }
    } catch { if ($Log) { & $Log 'WARN' ("assets      : the collections that hold merged findings could not all be handled ({0}) -- the next run handles them first." -f $_.Exception.Message) } }
    $out.ToArray()
}

function Resolve-SIDataMergeOneModel {
    <# #1480 / #1472 the asset merges' read of the ONE switch (SI_Data_OneModel), through the ONE shared reader (SI-DataOneModel.ps1
       Read-SIDataOneModelMode, loaded here when it is not): @{ Mode; On; Source }. Read once per run by the data sync, which hands
       it to the four places of this part: the key map at load, the merge with its key map and scope, the merge day's totals and
       the build inputs with the rebuild of only what moved. The reader not there (an older caller) = off: as in 3.1.56. Never throws. #>
    param([scriptblock]$Invoke)
    try {
        if (-not (Get-Command -Name Read-SIDataOneModelMode -ErrorAction SilentlyContinue)) {
            $p = Join-Path $PSScriptRoot 'SI-DataOneModel.ps1'
            if ([IO.File]::Exists($p)) { . $p }
        }
        if (Get-Command -Name Read-SIDataOneModelMode -ErrorAction SilentlyContinue) { return (Read-SIDataOneModelMode -Invoke $Invoke) }
    } catch { }
    [pscustomobject]@{ Mode = 'off'; On = $false; Source = 'not loaded' }
}

function Invoke-SIDataScopedStepRegistrations {
    <# Every step file's registration (a function named Register-SIDataScopedSteps<group>): called at the end of this file's
       load, so a step file loaded BEFORE this one (which starts the step table empty) is registered too; a file loaded after it
       registers itself at its own load. #>
    foreach ($c in @(Get-Command -Name 'Register-SIDataScopedSteps*' -CommandType Function -ErrorAction SilentlyContinue)) { try { & $c.Name } catch { } }
}
Invoke-SIDataScopedStepRegistrations
