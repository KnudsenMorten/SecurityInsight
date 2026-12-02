#Requires -Version 7.0
<#
    3.1.68 part 2 -- RUN-WEIGHT-1 (owner 2026-12-01 ~21:10Z, repeated 2026-12-02: "remove all the code that touches old collections"):
    a pipeline run writes, compares and builds ONLY the newest complete collection; anything about older kept collections happens in
    idle time. This suite proves the finding history's part of it (engine\pro-data\_shared\SI-DataHistory.ps1):
      * NO statement of a run walks sidata.FindingState -- not the newest collection's first write, not its rewrite (the Reset path:
        its marks moved, the sample difference), not an asset merge's restate (Invoke-SIDataHistoryRestate). The states only the
        rewritten / restated findings held go by their own ids (Remove-SIDataHistoryMembers -OwnStates, Remove-SIDataHistoryStatesById);
      * the END STATE is the one 8d7a3b9e0 (the 3.1.68 release, the walk still in the run) leaves -- every history table, by content
        (Get-ScaleFingerprint -Logical) -- at once when nothing else left states behind, and after the idle retire when something did;
      * the idle retire walks the states no member refers to ALSO when no collection leaves (before: it returned early and such states
        stayed for ever), bounded by its stop question.
    The run's build steps (the fold, the Summary groupings, the key figures) naming only the newest collection, the older collections
    untouched by the run and built by the idle mode: SIv3-NewestOnlyBackfills (real SQL, statement capture).
    Runs on the Azure test runner (TEST_SQL_*: _SITestSql.ps1).
#>

BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    # 3.1.69: the finding history is OFF by default -- this suite proves it switched ON (the support opt-in)
    $script:HistModelBefore = $global:SI_Data_HistoryModel; $global:SI_Data_HistoryModel = 'on'
    . (Join-Path $PSScriptRoot '_SITestProgress.ps1'); Start-SITestProgress -Suite 'SIv3-RunNewestOnly'
    $script:OneModelBefore = $global:SI_Data_OneModel; $global:SI_Data_OneModel = 'off'
    . (Join-Path $PSScriptRoot '_SIHistoryScaleKit.ps1')
    # THE ORACLE: the 3.1.68 release (the orphan-state walk still in the run)
    $script:BaseRef = '8d7a3b9e0'
    $script:Old = $null
    if ($env:SI_TEST_LOCALSQL) { $script:Old = Get-ScaleOldCode -Ref $script:BaseRef }
    # a statement that walks every finding state: the keyed walk's window / open window, or its top read
    $script:WalkRx = 'FROM sidata\.FindingState AS s WHERE s\.StateId > CONVERT\(bigint, @After\)|IDENT_CURRENT\(N''sidata\.FindingState''\)'
    function script:New-Spy($Db) {
        $cap = New-Object System.Collections.Generic.List[object]
        $inner = $Db.Seam
        $spy = { param($Sql, $Params, $Mode) $cap.Add([pscustomobject]@{ Sql = [string]$Sql; P = $Params }); & $inner $Sql $Params $Mode }.GetNewClosure()
        [pscustomobject]@{ Seam = $spy; Cap = $cap }
    }
    function script:Get-Walks($Cap) { @($Cap | Where-Object { $_.Sql -match $script:WalkRx }) }
    # the run's history step (the data sync's: -Part newest, a deadline) on -Seam, the new code or the 3.1.68 release's
    function script:Invoke-RunHistory([scriptblock]$Seam, [switch]$OldCode) {
        $work = { Invoke-SIDataHistory -Invoke $Seam -Mode 'on' -Log $script:Quiet -FirstSize 700 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddHours(1)) }
        if ($OldCode) { & { . $script:Old.History; & $work } } else { & $work }
    }
    function script:Get-Orphans($Db) { [long](& $Db.Seam 'SELECT COUNT_BIG(*) FROM sidata.FindingState AS s WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = s.StateId)' @{} 'scalar') }
    function script:Assert-SameHistory($A, $B, [string]$Why) {
        $t = @('sidata.FindingState', 'sidata.FindingStateMember', 'sidata.FindingStateDelta', 'sidata.HistoryRun', 'sidata.Finding')
        $d = Compare-ScaleFingerprint (Get-ScaleFingerprint $A -Logical -Tables $t) (Get-ScaleFingerprint $B -Logical -Tables $t)
        ($d -join "`n") | Should -BeNullOrEmpty -Because $Why
    }
}

AfterAll { $global:SI_Data_OneModel = $script:OneModelBefore; $global:SI_Data_HistoryModel = $script:HistModelBefore }

Describe 'offline: no orphan-state walk is reachable from a run path' {
    It 'Reset-SIDataHistoryCollection and Invoke-SIDataHistoryRestate never call the walk; the idle retire is its only caller' {
        $text = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistory.ps1'))
        $callers = @([regex]::Matches($text, '(?m)^(?!\s*#).*Remove-SIDataHistoryOrphanStates -Invoke') | ForEach-Object { $_.Value.Trim() })
        $callers.Count | Should -Be 2 -Because ('only the idle retire and the idle orphan walk walk the states: ' + ($callers -join ' | '))
        $idleFns = [regex]::Match($text, '(?s)function Invoke-SIDataHistoryIdleRetire \{.*?\r?\n\}\r?\n').Value + [regex]::Match($text, '(?s)function Invoke-SIDataHistoryOrphanWalkIdle \{.*?\r?\n\}\r?\n').Value
        foreach ($c in $callers) { $idleFns.Contains($c) | Should -BeTrue -Because "'$c' is in idle time" }
        # the orphan walk's callers: the idle retire (no collection to retire) and -OutsideRun's end -- never a run
        @([regex]::Matches($text, '(?m)^(?!\s*#).*Invoke-SIDataHistoryOrphanWalkIdle -Invoke') | ForEach-Object { $_.Value.Trim() }).Count | Should -Be 2
        $text | Should -Match ([regex]::Escape('if (-not $stopped -and -not $NoRetire) { $null = Invoke-SIDataHistoryOrphanWalkIdle -Invoke $Invoke -StopNow $stopNow -Log $siSay }'))
        $text.IndexOf('Invoke-SIDataHistoryOrphanWalkIdle -Invoke $Invoke -StopNow $stopNow') | Should -BeGreaterThan $text.IndexOf('if ($OutsideRun) {', $text.IndexOf('$res.Deferred = $siHistDeferred.Count'))
        foreach ($fn in 'Reset-SIDataHistoryCollection', 'Invoke-SIDataHistoryRestate') {
            (Get-Command $fn).Definition | Should -Not -Match 'Remove-SIDataHistoryOrphanStates' -Because "$fn runs in a run"
        }
        (Get-Command Reset-SIDataHistoryCollection).Definition | Should -Match ([regex]::Escape('Remove-SIDataHistoryMembers -Invoke $Invoke -CollectionId $c -OwnStates'))
        (Get-Command Reset-SIDataHistoryCollection).Definition | Should -Match ([regex]::Escape('Remove-SIDataHistoryStatesLastIn -Invoke $Invoke -CollectionId $c'))
        (Get-Command Remove-SIDataHistoryStatesLastIn).Definition | Should -Match ([regex]::Escape('WHERE s.LastCollectionId = @C AND s.StateId > @L ORDER BY s.StateId'))
        (Get-Command Invoke-SIDataHistoryRestate).Definition | Should -Match ([regex]::Escape('Remove-SIDataHistoryStatesById -Invoke $Invoke -StateIds @($oldStates) -UnlessWriting'))
        foreach ($f in 'SI-DataScopedRederive.ps1', 'SI-DataSync.ps1', 'SI-DataSyncIdle.ps1') {
            [IO.File]::ReadAllText((Join-Path $script:Root "engine\pro-data\_shared\$f")) | Should -Not -Match 'Remove-SIDataHistoryOrphanStates'
        }
    }
    It 'the other run steps that touched EARLIER collections leave them to idle time: Summary risk parts, departments'' backfills, finding hashes, task rows, the removed collections'' linked findings, the retention' {
        foreach ($f in 'engine\pro-data\_shared\SI-DataFindingFold.ps1', 'engine\pro-data\_shared\SI-DataResponsibility.ps1', 'engine\pro-data\_shared\SI-DataRemediationTask.ps1', 'engine\pro-data\_shared\SI-DataSyncIdle.ps1') { . (Join-Path $script:Root $f) }
        try {
            # the Summary rows' risk score parts: the newest Summary collection only in a run (the key's lead), every row otherwise
            Get-SIDataSummaryRiskPartsSql | Should -Not -Match 'MAX\(x\.CollectionTime\)'
            Get-SIDataSummaryRiskPartsSql -NewestOnly | Should -Match ([regex]::Escape('WHERE s.RiskAssetDerived IS NULL AND s.CollectionTime = (SELECT MAX(x.CollectionTime) FROM sidata.SummaryRow AS x);'))
            $calls = New-Object System.Collections.Generic.List[string]
            $inv = { param($s, $p, $m) $calls.Add([string]$s); if ($m -eq 'scalar') { if ($s -match 'RiskAssetDerived IS NULL') { return 0 }; return '1' }; , @() }.GetNewClosure()
            Set-SIDataBuildScope -Scope 'newest'
            $null = Invoke-SIDataSummaryRiskParts -Invoke $inv -Log $script:Quiet
            @($calls | Where-Object { $_ -match 'UPDATE TOP' -and $_ -match 'MAX\(x\.CollectionTime\)' }).Count | Should -Be 1 -Because 'in a run (scope newest) the newest Summary rows only'
            Set-SIDataBuildScope -Scope 'all'; $calls.Clear()
            $null = Invoke-SIDataSummaryRiskParts -Invoke $inv -Log $script:Quiet
            @($calls | Where-Object { $_ -match 'UPDATE TOP' -and $_ -notmatch 'MAX\(x\.CollectionTime\)' }).Count | Should -Be 1 -Because 'the idle mode (scope all / one) does every row'
            # the Summary groupings: the run's statement = the whole statement without its prune of earlier finding hashes, nothing else
            $plan = Get-SISummaryGroupingPlan
            $whole = Get-SIDataSummaryGroupsDeltaSql -Plan $plan
            $run = Get-SIDataSummaryGroupsDeltaRunSql -Sql $whole
            $whole | Should -Match 'UPDATE s SET HashedRows = NULL FROM sidata\.SummaryGroupState AS s'
            $run | Should -Not -Match 'UPDATE s SET HashedRows = NULL'
            $run | Should -Not -Match 'DELETE hb FROM sidata\.SummaryGroupFindingHash'
            $run | Should -Match 'INSERT sidata\.SummaryGroupFindingHash \(CollectionId, FindingId, RowHash\)'
            $strip = { param($t) (($t -replace "`r`n", "`n") -split "`n" | Where-Object { $_.Trim() }) }
            $wl = @(& $strip $whole); $rl = @(& $strip $run)
            @(Compare-Object $wl $rl | Where-Object { $_.SideIndicator -eq '=>' }).Count | Should -Be 0 -Because 'the run''s statement adds nothing'
            @(Compare-Object $wl $rl | Where-Object { $_.SideIndicator -eq '<=' }).Count | Should -Be 6 -Because 'exactly the two prune statements (3 lines each) are left out'
            (Get-Command Invoke-SIDataSummaryGroups).Definition | Should -Match ([regex]::Escape('$dRun = Get-SIDataSummaryGroupsDeltaRunSql -Sql $dSql'))
            (Get-SIDataSummaryGroupsHashPruneSql) | Should -Match 'SELECT TOP \(2\) s\.CollectionId FROM sidata\.SummaryGroupState'
            # the fold: no sweep of the removed collections in a run, the rest of the statement word for word
            $fold = Get-SIDataFoldApplySqlText -Rules @()
            $frun = Get-SIDataFoldRunSql -Sql $fold
            foreach ($s in $script:SIDataFoldSweeps) { $fold.Contains($s) | Should -BeTrue; $frun.Contains($s) | Should -BeFalse }
            (Get-Command Invoke-SIDataFindingFold).Definition | Should -Match ([regex]::Escape("(Get-SIDataBuildScope) -eq 'newest') {"))
            # the departments' two backfills, the task retention: only outside the run's scope
            (Get-Command Invoke-SIDataResponsibility).Definition | Should -Match ([regex]::Escape("if (`$withName -and `$siRespOlder) { `$null = Invoke-SIDataDepartmentNameBackfill"))
            (Get-Command Invoke-SIDataResponsibility).Definition | Should -Match ([regex]::Escape("if (`$siRespOlder) { `$null = Invoke-SIDataDepartmentFacetRepair"))
            (Get-Command Invoke-SIDataRemediationTasks).Definition | Should -Match ([regex]::Escape('while ($rtOlder) {'))
            (Get-Command Invoke-SIDataRemediationTasks).Definition | Should -Match ([regex]::Escape('if ($chg -and $rtOlder) {'))
            # the core: the old hashes and the retention left to the idle mode, the idle mode asked for them
            $core = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1'))
            $core | Should -Match ([regex]::Escape("if (`$csMode -ne 'off' -and -not `$siOlderInIdle) { Clear-SIDataChangedSetOldHashes"))
            $core | Should -Match ([regex]::Escape("if (Get-Command -Name Set-SIDataIdleFlag -ErrorAction SilentlyContinue) { `$null = Set-SIDataIdleFlag -Invoke `$Invoke -Name 'idle:cleanup' }"))
            $i = $core.IndexOf('$ret = Invoke-SIDataRetention'); $i | Should -BeGreaterThan $core.IndexOf('if ($siOlderInIdle) {', $core.IndexOf("# ---- 6. retention"))
            [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\Invoke-SIDataSync.ps1')) | Should -Match ([regex]::Escape('Invoke-SIDataSummaryRiskParts -Invoke $invoke -DryRun:$DryRun -Log $log -NewestOnly:$__sumNewest'))
            # the idle mode does every one of them, and the work signal waits for them
            $idle = (Get-Command Invoke-SIDataSyncIdle).Definition
            foreach ($u in 'summary risk parts', 'department backfills', 'old hashes', 'summary groups hashes', 'task retention', 'linked findings sweep', 'retention') {
                $idle | Should -Match ([regex]::Escape("& `$unit '$u'")) -Because "the idle mode runs '$u'"
                Get-SIDataIdleUnitNames | Should -Contain $u
            }
            foreach ($fn in 'Invoke-SIDataSummaryRiskParts', 'Invoke-SIDataDepartmentNameBackfill', 'Invoke-SIDataDepartmentFacetRepair', 'Clear-SIDataChangedSetOldHashes', 'Invoke-SIDataSummaryGroupsHashPrune', 'Invoke-SIRemediationTaskRetentionIdle', 'Invoke-SIDataFoldSweep', 'Invoke-SIDataRetention') { $idle | Should -Match ([regex]::Escape($fn)) }
            Get-SIDataIdleWorkSql | Should -Match ([regex]::Escape("OR Name = N'idle:cleanup'"))
            (Get-SIDataIdleContract).CleanupFlag | Should -Be 'idle:cleanup'
            # review A (3.1.68 round 2): the Summary rows' retention, the asset metadata prune, the merge days of older collections,
            # Vulnerabilities over time in full, the duplicate scan of every asset -- none in a run
            foreach ($u in 'summary retention', 'merge days', 'asset metadata retention', 'history states') { $idle | Should -Match ([regex]::Escape("& `$unit '$u'")); Get-SIDataIdleUnitNames | Should -Contain $u }
            $idle.IndexOf("& `$unit 'retention'") | Should -BeLessThan $idle.IndexOf("& `$unit 'linked findings sweep'") -Because 'review B3: the retention first, the sweeps after it'
            $idle.IndexOf("& `$unit 'history states'") | Should -BeLessThan $idle.IndexOf("& `$unit 'finding history'") -Because 'review A LOW 7: the walk never waits for the migration'
            Get-SIDataIdleWorkSql | Should -Match ([regex]::Escape("OR Name LIKE N'daily-pending:%'"))
            $entry = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\Invoke-SIDataSync.ps1'))
            $entry | Should -Match ([regex]::Escape('-DryRun:$DryRun -Log $log -NoPurge:$__sumNewest'))
            $core | Should -Match ([regex]::Escape("(Get-SIDataVulnLifecycleIncrementalSql) @{ Full = '0' } 'scalar'"))
            $core | Should -Not -Match ([regex]::Escape('& $Invoke (Get-SIDataVulnLifecycleSql)'))
            $core.IndexOf('$apr = Invoke-SIDataAssetPropertiesPrune') | Should -BeGreaterThan $core.IndexOf('if ($siOlderInIdle) {', $core.IndexOf('# ---- 6b.'))
            $core | Should -Match ([regex]::Escape("`$null = Set-SIDataIdleFlag -Invoke `$Invoke -Name ('daily-pending:' + [string]`$d)"))
            . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataAssetMerge.ps1')
            Get-SIDataDuplicateAssetsSql -NewestOnly | Should -Match ([regex]::Escape('AND p.AssetKey IN (SELECT DISTINCT fn.AssetKey FROM sidata.Finding AS fn WHERE fn.CollectionId = (SELECT TOP (1) nc.CollectionId'))
            Get-SIDataDuplicateAssetsSql | Should -Not -Match 'fn\.CollectionId' -Because 'outside a run (scope all): every asset, word for word as before'
            (Get-Command Invoke-SIDataDuplicateAssetMerge).Definition | Should -Match ([regex]::Escape('(Get-SIDataDuplicateAssetsSql -NewestOnly:$dupNewest)'))
            # the stop questions (review A5 / A6, B3)
            (Get-Command Invoke-SIDataRetention).Parameters.ContainsKey('StopNow') | Should -BeTrue
            (Get-Command Remove-SIDataCollection).Parameters.ContainsKey('StopNow') | Should -BeTrue
            (Get-Command Invoke-SIDataFoldSweep).Parameters.ContainsKey('StopNow') | Should -BeTrue
            (Get-Command Clear-SIDataChangedSetOldHashes).Parameters.ContainsKey('StopNow') | Should -BeTrue
            (Get-Command Invoke-SIDataSummaryRiskParts).Parameters.ContainsKey('StopNow') | Should -BeTrue
            $calls.Clear()
            $null = Invoke-SIDataRetention -Invoke $inv -RetentionDays 90 -StopNow { 'a run starts (test)' }
            @($calls | Where-Object { $_ -match '(?i)\bDELETE\b' }).Count | Should -Be 0 -Because 'a stop before the first collection removes nothing'
            # review B2: the fold goes on with its whole statement when the run's text cannot be made
            (Get-Command Invoke-SIDataFindingFold).Definition | Should -Match ([regex]::Escape("try { `$sql = Get-SIDataFoldRunSql -Sql `$sql }"))
        } finally { Set-SIDataBuildScope -Scope 'all' }
    }
    It 'the targeted statements seek the named states only (never a window over every state)' {
        $sql = (Get-Command Remove-SIDataHistoryMembers).Definition
        $sql | Should -Match ([regex]::Escape('OUTPUT deleted.StateId INTO @g (StateId)'))
        $sql | Should -Match ([regex]::Escape('DELETE s FROM sidata.FindingState AS s WHERE s.StateId IN (SELECT DISTINCT g.StateId FROM @g AS g) AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId)'))
        (Get-Command Remove-SIDataHistoryStatesById).Definition | Should -Match ([regex]::Escape('AS k ON k.Id = s.StateId WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId)'))
        $calls = New-Object System.Collections.Generic.List[string]
        $inv = { param($s, $p, $m) $calls.Add([string]$s); if ($m -eq 'scalar') { return 0 }; , @() }.GetNewClosure()
        (Remove-SIDataHistoryStatesById -Invoke $inv -StateIds @()) | Should -Be 0
        $calls.Count | Should -Be 0 -Because 'nothing named = nothing read'
        $null = Remove-SIDataHistoryStatesById -Invoke $inv -StateIds @(1..12001 | ForEach-Object { [string]$_ })
        @($calls | Where-Object { $_ -match 'DELETE s FROM sidata\.FindingState' }).Count | Should -Be 3 -Because '5,000 ids a statement'
    }
}

Describe 'REAL SQL: Vulnerabilities over time from its mark (the days with new events) = the full statement, row for row (review A MED 2)' -Skip:(-not $script:HasSql) {
    BeforeAll {
        . (Join-Path $PSScriptRoot '_SIDataStatsKit.ps1')
        $script:LcTag = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:LcA = "SILcA$($script:LcTag)"; $script:LcB = "SILcB$($script:LcTag)"
        $script:SA = New-SIStatsDb $script:LcA; $script:SB = New-SIStatsDb $script:LcB
        # items of two sources (a third arrives later); events over 20 days: each source's first snapshot (its baseline -- a run,
        # or a day without a run), new opens, closes by reason, reopens
        $script:LcSeed1 = @'
SET NOCOUNT ON;
DECLARE @d0 date = CAST(SYSUTCDATETIME() AS date);
;WITH n AS (SELECT TOP (60) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects)
INSERT vuln.VulnerabilityItem (SysId, CorrelationId, Cve, State, FirstSeen, LastSeen, Source)
SELECT CONVERT(uniqueidentifier, CONCAT('00000000-0000-0000-0000-', RIGHT(CONCAT('000000000000', i), 12))), CONCAT(N'ci-', i % 9), CONCAT(N'CVE-2026-', i), N'Open', SYSUTCDATETIME(), SYSUTCDATETIME(),
       CASE WHEN i <= 40 THEN N'mde' ELSE N'mdc' END FROM n;
DECLARE @e TABLE (I int, Action nvarchar(20), FromState nvarchar(20), ToState nvarchar(20), Reason nvarchar(400), RunId nvarchar(64), D int);
INSERT @e SELECT i, N'Open', NULL, N'Open', NULL, N'r1', -20 FROM (SELECT TOP (30) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects) AS x;
INSERT @e SELECT 30 + i, N'Open', NULL, N'Open', NULL, N'r2', -15 FROM (SELECT TOP (10) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects) AS x;
INSERT @e SELECT 40 + i, N'Open', NULL, N'Open', NULL, NULL, -10 FROM (SELECT TOP (10) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects) AS x;
INSERT @e VALUES (2, N'Close', N'Open', N'Closed', N'Remediated: fixed', N'r3', -14), (3, N'Close', N'Open', N'Closed', N'AssetRetired', N'r3', -14), (4, N'EngineerClose', N'Open', N'Closed', N'by an engineer', NULL, -13),
                 (2, N'Reopen', N'Closed', N'Open', NULL, N'r4', -8), (33, N'Close', N'Open', N'Closed', N'Remediated', N'r4', -8), (44, N'Close', N'Open', N'Closed', N'NoLongerMonitored', N'r5', -6),
                 (7, N'Seen', N'Open', N'Open', NULL, N'r5', -6), (45, N'Open', NULL, N'Open', NULL, N'r6', -5);
INSERT vuln.VulnerabilityEvent (SysId, Action, FromState, ToState, Reason, RunId, Actor, [At])
SELECT CONVERT(uniqueidentifier, CONCAT('00000000-0000-0000-0000-', RIGHT(CONCAT('000000000000', e.I), 12))), e.Action, e.FromState, e.ToState, e.Reason, e.RunId, N'si', DATEADD(hour, 6, CAST(DATEADD(day, e.D, @d0) AS datetime2(0)))
FROM @e AS e ORDER BY e.D, e.I;
'@
        # new events after the first build: closes and a reopen, a NEW source with its first snapshot, an event BACKDATED before
        # the mark's days (written now, dated 12 days ago), opens of the second source without a run
        $script:LcSeed2 = @'
SET NOCOUNT ON;
DECLARE @d0 date = CAST(SYSUTCDATETIME() AS date);
INSERT vuln.VulnerabilityItem (SysId, CorrelationId, Cve, State, FirstSeen, LastSeen, Source)
SELECT CONVERT(uniqueidentifier, CONCAT('00000000-0000-0000-0000-', RIGHT(CONCAT('000000000000', 60 + i), 12))), N'ci-x', CONCAT(N'CVE-2027-', i), N'Open', SYSUTCDATETIME(), SYSUTCDATETIME(), N'tvm'
FROM (SELECT TOP (5) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects) AS x;
DECLARE @e TABLE (I int, Action nvarchar(20), FromState nvarchar(20), ToState nvarchar(20), Reason nvarchar(400), RunId nvarchar(64), D int);
INSERT @e VALUES (5, N'Close', N'Open', N'Closed', N'Remediated', N'r8', -3), (6, N'Close', N'Open', N'Closed', N'AssetRetired', N'r8', -3), (33, N'Reopen', N'Closed', N'Open', NULL, N'r8', -3),
                 (8, N'Close', N'Open', N'Closed', N'Remediated', N'r0', -12),
                 (51, N'Open', NULL, N'Open', NULL, NULL, -1), (52, N'Open', NULL, N'Open', NULL, NULL, -1);
INSERT @e SELECT 60 + i, N'Open', NULL, N'Open', NULL, N'r9', -2 FROM (SELECT TOP (5) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects) AS x;
INSERT vuln.VulnerabilityEvent (SysId, Action, FromState, ToState, Reason, RunId, Actor, [At])
SELECT CONVERT(uniqueidentifier, CONCAT('00000000-0000-0000-0000-', RIGHT(CONCAT('000000000000', e.I), 12))), e.Action, e.FromState, e.ToState, e.Reason, e.RunId, N'si', DATEADD(hour, 7, CAST(DATEADD(day, e.D, @d0) AS datetime2(0)))
FROM @e AS e;
'@
        function script:Get-LcRows($S) {
            $cols = @(& $S "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'sidata.VulnLifecycleDaily') AND c.name <> N'ComputedAt' ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['N'] })
            @(& $S ("SELECT CONCAT_WS(N'|', " + (($cols | ForEach-Object { "CONVERT(nvarchar(40), [$_], 23)" }) -join ', ') + ") AS R FROM sidata.VulnLifecycleDaily ORDER BY [Day]") @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['R'] })
        }
    }
    AfterAll { foreach ($d in $script:LcA, $script:LcB) { if ($d) { Remove-SIStatsDb $d } } }
    It 'the first build (no mark) = the full statement; new events = only the days from the earliest one again, the same rows as the full statement; nothing new = the last day only' {
        foreach ($s in $script:SA, $script:SB) { $null = & $s $script:LcSeed1 @{} 'nonquery' }
        # A: the run's statement (no mark: every day, and the mark); B: the full statement of before
        $n1 = [int](& $script:SA (Get-SIDataVulnLifecycleIncrementalSql) @{ Full = '0' } 'scalar')
        $null = & $script:SB (Get-SIDataVulnLifecycleSql) @{} 'scalar'
        $a1 = Get-LcRows $script:SA; $b1 = Get-LcRows $script:SB
        $a1.Count | Should -BeGreaterThan 15
        $n1 | Should -Be $a1.Count -Because 'no mark: every day'
        (Compare-Object $a1 $b1 -CaseSensitive) | Should -BeNullOrEmpty -Because 'the first build is the full statement'
        [string](& $script:SA "SELECT Value FROM sidata.ViewState WHERE Name = N'vuln-lifecycle'" @{} 'scalar') | Should -Match '^v1\|\d+$'
        $old = @(& $script:SA "SELECT CONVERT(nvarchar(10), [Day], 23) + N'|' + CONVERT(nvarchar(40), ComputedAt, 126) AS K FROM sidata.VulnLifecycleDaily WHERE [Day] < DATEADD(day, -12, CAST(SYSUTCDATETIME() AS date)) ORDER BY [Day]" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['K'] })
        Start-Sleep -Milliseconds 1100
        foreach ($s in $script:SA, $script:SB) { $null = & $s $script:LcSeed2 @{} 'nonquery' }
        $n2 = [int](& $script:SA (Get-SIDataVulnLifecycleIncrementalSql) @{ Full = '0' } 'scalar')
        $null = & $script:SB (Get-SIDataVulnLifecycleSql) @{} 'scalar'
        $a2 = Get-LcRows $script:SA; $b2 = Get-LcRows $script:SB
        (Compare-Object $a2 $b2 -CaseSensitive) | Should -BeNullOrEmpty -Because 'the days from the earliest new event = the full statement (a new source''s baseline, a backdated event, opens without a run)'
        $n2 | Should -Be 13 -Because 'the days from 12 days ago to today, never the days before'
        $old2 = @(& $script:SA "SELECT CONVERT(nvarchar(10), [Day], 23) + N'|' + CONVERT(nvarchar(40), ComputedAt, 126) AS K FROM sidata.VulnLifecycleDaily WHERE [Day] < DATEADD(day, -12, CAST(SYSUTCDATETIME() AS date)) ORDER BY [Day]" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['K'] })
        (Compare-Object $old $old2 -CaseSensitive) | Should -BeNullOrEmpty -Because 'the days before the earliest new event are not written again'
        # nothing new: the last day built only (today's row), the same rows
        $n3 = [int](& $script:SA (Get-SIDataVulnLifecycleIncrementalSql) @{ Full = '0' } 'scalar')
        $n3 | Should -Be 1
        (Compare-Object (Get-LcRows $script:SA) $b2 -CaseSensitive) | Should -BeNullOrEmpty
        # a mark of another version or above the events (events removed): the full build again, the same rows
        $null = & $script:SA "UPDATE sidata.ViewState SET Value = N'v1|999999999' WHERE Name = N'vuln-lifecycle'" @{} 'nonquery'
        [int](& $script:SA (Get-SIDataVulnLifecycleIncrementalSql) @{ Full = '0' } 'scalar') | Should -Be $b2.Count
        (Compare-Object (Get-LcRows $script:SA) $b2 -CaseSensitive) | Should -BeNullOrEmpty
        Write-Host ('LIFECYCLE: first build {0} day(s); new events: {1} day(s) written again of {2}; nothing new: {3}' -f $n1, $n2, $b2.Count, $n3)
    }
}

Describe 'REAL SQL: the history in a run never walks the states, and ends where 8d7a3b9e0 ends' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:E = New-ScaleEstate -N 2500 -Edge
        $null = Invoke-SIDataHistory -Invoke $script:E.Db.Seam -Mode 'on' -Log $script:Quiet -Days 0 -FirstSize 900
        $script:Newest = [long]$script:E.C[-1]
        $script:Mid = [long]$script:E.C[1]
    }
    AfterAll { if ($script:E) { Remove-ScaleDb $script:E.Db } }

    It 'the newest collection written again (its marks moved: the Reset path): no walk, the same end state as 8d7a3b9e0' {
        $a = Copy-ScaleDb $script:E.Db; $b = Copy-ScaleDb $script:E.Db
        try {
            foreach ($d in $a, $b) { $null = & $d.Seam "UPDATE sidata.Collection SET DerivedAt = DATEADD(second, 5, DerivedAt) WHERE CollectionId = $($script:Newest);" @{} 'nonquery' }
            $ra = Invoke-RunHistory $a.Seam -OldCode
            $sb = New-Spy $b
            $rb = Invoke-RunHistory $sb.Seam
            $ra.Written | Should -Be 1; $rb.Written | Should -Be 1
            $rb.Status | Should -Be $ra.Status; $rb.Verified | Should -Be $ra.Verified; $rb.Differences | Should -Be $ra.Differences
            (Get-Walks $sb.Cap).Count | Should -Be 0 -Because 'the run never walks sidata.FindingState'
            @($sb.Cap | Where-Object { $_.Sql -match 'OUTPUT deleted\.StateId INTO @g' }).Count | Should -BeGreaterThan 0 -Because 'the rewrite took its own states with its members'
            Assert-SameHistory $a $b 'the rewrite of the newest collection'
            (Get-Orphans $b) | Should -Be 0
        } finally { Remove-ScaleDb $a; Remove-ScaleDb $b }
    }
    It 'the same with states left behind ELSEWHERE (an older collection lost members): the run leaves them, the idle retire takes them -- then the same end state as 8d7a3b9e0' {
        $a = Copy-ScaleDb $script:E.Db; $b = Copy-ScaleDb $script:E.Db
        try {
            foreach ($d in $a, $b) { $null = & $d.Seam "DELETE FROM sidata.FindingStateMember WHERE CollectionId = $($script:E.C[0]) AND FindingId % 7 = 0; UPDATE sidata.Collection SET DerivedAt = DATEADD(second, 5, DerivedAt) WHERE CollectionId = $($script:Newest);" @{} 'nonquery' }
            $orph = Get-Orphans $b
            $orph | Should -BeGreaterThan 0 -Because 'the case needs states nobody refers to'
            $null = Invoke-RunHistory $a.Seam -OldCode
            $sb = New-Spy $b
            $null = Invoke-RunHistory $sb.Seam
            (Get-Walks $sb.Cap).Count | Should -Be 0
            (Get-Orphans $b) | Should -BeGreaterThan 0 -Because 'the run leaves states some other collection left behind'
            # IDLE TIME: no collection to retire, so the retire walks the states (bounded by its stop question)
            $ir = Invoke-SIDataHistoryIdleRetire -Invoke $b.Seam -Log $script:Quiet -ReaderWaitSeconds 0
            $ir.Collections | Should -Be 0
            $ir.States | Should -BeGreaterThan 0
            (Get-Orphans $b) | Should -Be 0
            (Get-Orphans $a) | Should -Be 0
            Assert-SameHistory $a $b 'the rewrite with states left elsewhere, after the idle retire'
        } finally { Remove-ScaleDb $a; Remove-ScaleDb $b }
    }
    It 'an asset merge''s restate (Invoke-SIDataHistoryRestate): no walk, the same end state as 8d7a3b9e0 (with states left elsewhere: after the idle retire)' {
        $a = Copy-ScaleDb $script:E.Db; $b = Copy-ScaleDb $script:E.Db
        try {
            $moved = @(@(& $a.Seam "SELECT TOP (60) FindingId FROM sidata.Finding WHERE CollectionId = $($script:Mid) AND AssetKey IS NOT NULL ORDER BY CHECKSUM(FindingId * 31)" @{} 'reader') | ForEach-Object { $_ } | ForEach-Object { [long]$_['FindingId'] })
            $moved.Count | Should -Be 60
            foreach ($d in $a, $b) {
                $null = & $d.Seam ("DELETE FROM sidata.FindingStateMember WHERE CollectionId = $($script:E.C[0]) AND FindingId % 11 = 0; UPDATE sidata.Finding SET AssetKey = N'ci-merged-into', AssetName = N'merged host' WHERE CollectionId = $($script:Mid) AND FindingId IN (" + ($moved -join ',') + ');') @{} 'nonquery'
            }
            $oa = & { . $script:Old.History; Invoke-SIDataHistoryRestate -Invoke $a.Seam -CollectionId $script:Mid -FindingIds $moved -BatchSize 17 }
            $sb = New-Spy $b
            $ob = Invoke-SIDataHistoryRestate -Invoke $sb.Seam -CollectionId $script:Mid -FindingIds $moved -BatchSize 17
            $oa.Restated | Should -BeTrue; $ob.Restated | Should -BeTrue
            $ob.Findings | Should -Be $oa.Findings; $ob.NewStates | Should -Be $oa.NewStates
            (Get-Walks $sb.Cap).Count | Should -Be 0 -Because 'the restate runs in a run: it never walks sidata.FindingState'
            # the states only the moved findings held went with the restate (their ids): what is left is what the older collection left
            $null = Invoke-SIDataHistoryIdleRetire -Invoke $b.Seam -Log $script:Quiet -ReaderWaitSeconds 0
            (Get-Orphans $a) | Should -Be 0; (Get-Orphans $b) | Should -Be 0
            Assert-SameHistory $a $b 'the restate'
        } finally { Remove-ScaleDb $a; Remove-ScaleDb $b }
    }
    It 'the restate alone (nothing left elsewhere): its own states go at once -- the same end state as 8d7a3b9e0 with no idle pass' {
        $a = Copy-ScaleDb $script:E.Db; $b = Copy-ScaleDb $script:E.Db
        try {
            $moved = @(@(& $a.Seam "SELECT TOP (40) FindingId FROM sidata.Finding WHERE CollectionId = $($script:Newest) AND AssetKey IS NOT NULL ORDER BY CHECKSUM(FindingId * 17)" @{} 'reader') | ForEach-Object { $_ } | ForEach-Object { [long]$_['FindingId'] })
            foreach ($d in $a, $b) { $null = & $d.Seam ("UPDATE sidata.Finding SET AssetKey = N'ci-merged-2', AssetName = N'merged two' WHERE CollectionId = $($script:Newest) AND FindingId IN (" + ($moved -join ',') + ');') @{} 'nonquery' }
            $null = & { . $script:Old.History; Invoke-SIDataHistoryRestate -Invoke $a.Seam -CollectionId $script:Newest -FindingIds $moved }
            $sb = New-Spy $b
            $null = Invoke-SIDataHistoryRestate -Invoke $sb.Seam -CollectionId $script:Newest -FindingIds $moved
            (Get-Walks $sb.Cap).Count | Should -Be 0
            Assert-SameHistory $a $b 'the restate of the newest collection'
            (Get-Orphans $b) | Should -Be 0
        } finally { Remove-ScaleDb $a; Remove-ScaleDb $b }
    }
    It 'the idle retire walks the states also when no collection leaves -- and a stop question that answers stops it before it starts' {
        $b = Copy-ScaleDb $script:E.Db
        try {
            $null = & $b.Seam "DELETE FROM sidata.FindingStateMember WHERE CollectionId = $($script:E.C[0]) AND FindingId % 5 = 0;" @{} 'nonquery'
            $o0 = Get-Orphans $b; $o0 | Should -BeGreaterThan 0
            $s1 = Invoke-SIDataHistoryIdleRetire -Invoke $b.Seam -Log $script:Quiet -ReaderWaitSeconds 0 -StopNow { 'a run started (test)' }
            $s1.Stopped | Should -Be 'a run started (test)'; $s1.States | Should -Be 0
            (Get-Orphans $b) | Should -Be $o0 -Because 'a stop leaves them for the next pass'
            $lines = New-Object System.Collections.Generic.List[string]
            $s2 = Invoke-SIDataHistoryIdleRetire -Invoke $b.Seam -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -ReaderWaitSeconds 0
            $s2.Stopped | Should -BeNullOrEmpty; $s2.States | Should -Be $o0
            (Get-Orphans $b) | Should -Be 0
            ($lines -join "`n") | Should -Match 'finding state\(s\) no collection holds removed'
            # coordinator review: the walk is NOT made on every idle pass -- two passes in a row, no flag and a walk just made: the
            # second walks nothing (no statement reads every state)
            [string](& $b.Seam "SELECT Value FROM sidata.ViewState WHERE Name = N'history:orphan-walk'" @{} 'scalar') | Should -Not -BeNullOrEmpty -Because 'the complete walk keeps its time'
            [int](& $b.Seam "SELECT COUNT(*) FROM sidata.ViewState WHERE Name = N'history:orphans'" @{} 'scalar') | Should -Be 0
            $null = & $b.Seam "DELETE FROM sidata.FindingStateMember WHERE CollectionId = $($script:E.C[0]) AND FindingId % 13 = 0;" @{} 'nonquery'
            $left = Get-Orphans $b; $left | Should -BeGreaterThan 0
            foreach ($k in 1, 2) {
                $sp = New-Spy $b
                $s3 = Invoke-SIDataHistoryIdleRetire -Invoke $sp.Seam -Log $script:Quiet -ReaderWaitSeconds 0
                $s3.States | Should -Be 0
                (Get-Walks $sp.Cap).Count | Should -Be 0 -Because "idle pass $k with no flag and a walk within 24 h walks nothing"
            }
            (Get-Orphans $b) | Should -Be $left
            # the flag (a removal skipped while a history was written) makes the next pass walk; the 24 h safety net does too
            $null = Set-SIDataHistoryOrphanFlag -Invoke $b.Seam
            $sp = New-Spy $b
            $s4 = Invoke-SIDataHistoryIdleRetire -Invoke $sp.Seam -Log $script:Quiet -ReaderWaitSeconds 0
            (Get-Walks $sp.Cap).Count | Should -BeGreaterThan 0
            $s4.States | Should -Be $left
            [int](& $b.Seam "SELECT COUNT(*) FROM sidata.ViewState WHERE Name = N'history:orphans'" @{} 'scalar') | Should -Be 0 -Because 'a walk that ends clears the flag'
            $null = & $b.Seam "DELETE FROM sidata.FindingStateMember WHERE CollectionId = $($script:E.C[0]) AND FindingId % 17 = 0; UPDATE sidata.ViewState SET Value = CONVERT(nvarchar(40), DATEADD(hour, -25, SYSUTCDATETIME()), 126) WHERE Name = N'history:orphan-walk';" @{} 'nonquery'
            $s5 = Invoke-SIDataHistoryIdleRetire -Invoke $b.Seam -Log $script:Quiet -ReaderWaitSeconds 0
            $s5.States | Should -BeGreaterThan 0 -Because 'no walk in 24 h: the safety net walks'
            (Get-Orphans $b) | Should -Be 0
            # a skipped removal raises the flag: Remove-SIDataHistoryStatesById while a pending collection's history is being written
            $null = & $b.Seam "UPDATE sidata.HistoryRun SET State = N'writing' WHERE CollectionId = $($script:E.C[-1]);" @{} 'nonquery'
            (Remove-SIDataHistoryStatesById -Invoke $b.Seam -StateIds @('1', '2') -UnlessWriting) | Should -Be 0
            [int](& $b.Seam "SELECT COUNT(*) FROM sidata.ViewState WHERE Name = N'history:orphans'" @{} 'scalar') | Should -Be 1
        } finally { Remove-ScaleDb $b }
    }
}
