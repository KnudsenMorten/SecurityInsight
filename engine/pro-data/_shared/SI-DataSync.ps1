#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE DATA SYNC (REQUIREMENTS §9.3.3 phase B): Log Analytics -> the Pro database.

    Invoke-SIDataSyncCore is the whole algorithm behind two seams, so it runs offline in the tests exactly as it runs
    in the container:
        -Query   scriptblock (kql) -> rows          Log Analytics (throws on failure)
        -Invoke  scriptblock (sql, params, mode)    the Pro database (SI-DataSql.ps1)

    THE ALGORITHM
      1. The database must carry the sidata schema (setup\Initialize-SIDataSql.ps1) -- otherwise the run stops. Additive
         columns added to the schema later (FindingDaily.ScoreMax) are added here when missing, guarded, never altered.
      2. Every Risk Analysis Detailed collection of this edition in the look-back window is listed with its row count
         and size; what SQL already holds is read; the run-health END records say which runs ended 'success'.
      3. Per collection (oldest first): already loaded -> skipped; producing run not shown complete -> HELD (never
         loaded: partial data is never stored as a collection); a load that died part way -> its rows are removed and
         it is loaded again; otherwise loaded.
      4. A load: the run row, a 'Loading' collection row, the findings A PAGE AT A TIME (Read-SIDataPages: the pages
         are planned from the collection's measured size, each answer well under the query limits; a page is written
         set-based in measured chunks BEFORE the next page is read, so the job holds one page whatever the size of
         the collection; a page that is still too large is cut in two, alone), then the CIs (assets + identifiers) and the
         Defender for Cloud recommendations in force at that time, then the CIs' correlation evidence (#299,
         SI-DataEvidence.ps1: the source records behind each CI, the rule and confidence that joined them, the id history
         and the conflicts, and the collection's per-CI correlation rows). The collection becomes 'Complete' only when the
         findings written equal the rows Log Analytics held. Then that day's FindingDaily is recomputed.
      4b. The collection views' data (#241): every complete collection without it gets its columns filled from
         DetailJson (in measured FindingId ranges) and its per-collection aggregates (sidata.FindingFacet). A database
         whose schema predates these columns is said once; the load itself is not affected.
      4c. Asset responsibility (#254, SI-DataResponsibility.ps1): the tags of the CIs just loaded are stored, every CI
         gets its department, and every collection resolved with another policy (or never) is resolved again -- each
         finding stamped with its department and the source of that answer, plus a per-department aggregate.
      5. VulnLifecycleDaily is recomputed from vuln.VulnerabilityEvent (when the close-loop is installed).
      4f. Full asset metadata (#408 / #412, SI-DataAssetMetadata.ps1): ONLY when SI_AssetProperties = 'full', every
         SI_AssetProperties_CL snapshot (one per profiler run) inside the retention window is stored generically in
         sidata.AssetMetadata (one row per CI, source system, record and item; the source object as JSON, arrays kept as
         arrays), once per snapshot -- older snapshots are KEPT, so the asset page shows the history.
      6. Retention: collections older than SI_Pro_DataRetentionDays are purged in batches (sidata only); the full asset
         metadata after SI_AssetProperties_RetentionDays (6b).
      6a. The collections' own retention (#717 / #1218, SI-DataSql.ps1 Invoke-SIDataCollectionRetention): per grain the
         newest SI_Data_KeepCollections (3) complete collections are kept -- one fewer per run while the database is 70 % full
         or more, never fewer than 2 (Resolve-SIDataKeepCollections, decided once per run); the finding rows of older ones,
         and of collections a stopped run left 'Loading' once a newer one is complete, are removed (the collection row and
         its aggregates stay, marked).
      6c. How full the database is: above 70 % of its maximum size the run says so (SI-DataSql.ps1 Get-SIDataFill).

    A source table that does not exist yet (a fresh install) is skipped with one line; any other failure stops the run.
    PS 5.1 safe.
#>

# #904 (a large install 2026-10-26: "The database ... has reached its size quota"; the narrow findings, the groupings, the
# remediations and the key figures of a collection failed, each only a WARN line, and the run ended Success): EVERY part of
# the data sync that can fail on its own -- its key in Invoke-SIDataSyncCore's result, the words the run says, and the step id
# its failure is reported under (Job si-datasync, FailedStep). A part that fails keeps its last complete result and the job
# completes (owner: "a report fails alone, the job completes"); its failure is a WARNING of the run, on the run record and to
# Invardia (Get-SIDataSyncPartFailures / Send-SIDataSyncPartFailures).
$script:SIDataSyncParts = [ordered]@{
    DataModel           = @{ Name = 'the findings per CI'; Step = 'ci-findings' }
    Narrow              = @{ Name = 'the narrow findings'; Step = 'narrow-findings' }
    ExemptedTwins       = @{ Name = 'the counted aggregates without exempted findings'; Step = 'exempted-twins' }
    ViewsReady          = @{ Name = 'the collection views'' ready marks'; Step = 'views-ready' }
    ViewContext         = @{ Name = 'the prepared view columns'; Step = 'view-context' }
    Remediations        = @{ Name = 'the remediations'; Step = 'remediations' }
    KeyFigures          = @{ Name = 'the key figures'; Step = 'key-figures' }
    CveSummary          = @{ Name = 'the CVE summary'; Step = 'cve-summary' }
    AssetRiskSummary    = @{ Name = 'the asset risk summary'; Step = 'asset-risk-summary' }
    DomainCategory      = @{ Name = 'the domain and category totals'; Step = 'domain-category' }
    ReportPreview       = @{ Name = 'the report previews'; Step = 'report-preview' }
    CiFindingSummary    = @{ Name = 'the findings-per-CI summary'; Step = 'ci-finding-summary' }
    FindingPivots       = @{ Name = 'the finding pivots'; Step = 'finding-pivots' }
    Changes             = @{ Name = 'the changes since the previous collection'; Step = 'changes' }
    Tier0               = @{ Name = 'the top tier-0 assets'; Step = 'tier0' }
    SummaryGroups       = @{ Name = 'the Summary groupings'; Step = 'summary-groups' }
    VulnOpenCounts      = @{ Name = 'the open vulnerability counts'; Step = 'vuln-open-counts' }
    ColumnChoices       = @{ Name = 'the column choices'; Step = 'column-choices' }
    Holds               = @{ Name = 'the closing of older held collections'; Step = 'holds' }
    AssetMetadata       = @{ Name = 'the full asset metadata'; Step = 'asset-metadata' }
    CollectionRetention = @{ Name = 'the collections'' own retention'; Step = 'collection-retention' }
    ViewVersion         = @{ Name = 'the views'' data mark'; Step = 'views-mark' }
}

function Test-SIDataLaServerSideFailure {
    <# PURE. Did Log Analytics fail on ITS OWN side ("Something went wrong processing your query on the server",
       "ExecuteRemoteSubQuery failure ... Unavailable" -- a PartialError / EngineError answer)? -ErrorRecord: an ErrorRecord, an
       exception or a text; its message, response body and error details are read. The pattern is SI-ErrorClass.ps1's
       (Get-SIOwnWarningPatternsState), the one place it is written.
       NOT an answer refused for its SIZE: Log Analytics says "Something went wrong ..." there too, beside
       E_QUERY_RESULT_SET_TOO_LARGE -- asked again unchanged it is refused again, after every pause; only a smaller read helps. #>
    param([AllowNull()]$ErrorRecord)
    if ($null -eq $ErrorRecord) { return $false }
    if (-not (Get-Command -Name Get-SIOwnWarningPatternsState -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, '..', '..', '_shared', 'SI-ErrorClass.ps1')) }
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add([string]$(if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception.Message } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord.Message } else { $ErrorRecord }))
    try { if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $ErrorRecord.ErrorDetails) { $parts.Add([string]$ErrorRecord.ErrorDetails.Message) } } catch { }
    try { if (Get-Command -Name Get-SIKqlErrorText -ErrorAction SilentlyContinue) { $parts.Add([string](Get-SIKqlErrorText -ErrorRecord $ErrorRecord)) } } catch { }
    $all = $parts -join ' | '
    if ($all -match (Get-SIOwnWarningPatternsState).LaAnswerTooLarge) { return $false }
    [bool]($all -match (Get-SIOwnWarningPatternsState).LogAnalyticsServerSide)
}

function Invoke-SIDataLaReadRetry {
    <#
        One read of the data sync from Log Analytics (-Read { } -> its answer), tried again when Log Analytics failed on its
        OWN side (Test-SIDataLaServerSideFailure) -- working rule 4: a platform failure is retried in the run, a read is
        idempotent. 2026-11-20 (Invardia B6142C3C / status hand-back 1F452EB2: at a large install the data sync's read got
        "Something went wrong processing your query on the server ... ExecuteRemoteSubQuery failure ... Unavailable" after a
        day of work, and the whole step failed on that one answer). -Waits: the pauses in seconds before each new attempt
        (bounded); every other failure, and the last one, is thrown unchanged at once. -Log { param($Level, $Text) },
        -Sleep { param($Seconds) } (tests).
    #>
    param([Parameter(Mandatory)][scriptblock]$Read, [int[]]$Waits = @(30, 60, 120), [scriptblock]$Log, [scriptblock]$Sleep)
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $try = 0
    while ($true) {
        try { return (& $Read) }
        catch {
            $e = $_
            if ($try -ge @($Waits).Count -or -not (Test-SIDataLaServerSideFailure -ErrorRecord $e)) { throw }
            $w = [int]@($Waits)[$try]; $try++
            if ($Log) { try { & $Log 'WARN' ('Log Analytics failed on its own side for a read of the data sync ("Something went wrong processing your query on the server") -- reading again in {0} s (attempt {1} of {2})' -f $w, $try, @($Waits).Count) } catch { } }
            if ($w -gt 0) { & $Sleep $w }
        }
    }
}

# #1478 the six prepared-context columns the meaning rules (the fold) read (SI-DataFindingFold.ps1 Get-SIDataFoldSourceSql) --
# every other column it reads is written by the load
$script:SIDataFoldContextColumns = @('AffectedProduct', 'AffectedVendor', 'AffectedVersion', 'Category', 'Subcategory', 'Component')

function Get-SIDataSyncRowValue {
    <# PURE. #1478 One column of a reader row (dictionary or object); DBNull = $null -- the data sync's own (SI-DataChangedSet.ps1's
       twin): every entry point that loads this file has it, whether or not it loads the changed-set file. #>
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { $v = $Row[$Name] } }
    elseif ($Row.PSObject.Properties[$Name]) { $v = $Row.$Name }
    if ($v -is [System.DBNull]) { return $null }
    $v
}

function Get-SIDataFoldEarlyTargetSql {
    <# The newest complete, trusted Detailed collection (the build steps' filter), whether it is derived yet and whether Risk Analysis wrote its row columns at
       insert (RaRowsAt before the derive; NULL = the derive writes them). #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    # #1226 / #1488 only a trusted, current collection is built (the build steps' own filter)
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }
    "SET NOCOUNT ON; SELECT TOP (1) c.CollectionId, CASE WHEN c.DerivedAt IS NULL THEN 0 ELSE 1 END AS Derived, CASE WHEN COL_LENGTH('sidata.Collection', 'RaRowsAt') IS NULL THEN NULL ELSE 1 END AS HasMark FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.Status = N'Complete'$live ORDER BY c.CollectionTime DESC;"
}

function Invoke-SIDataFoldEarly {
    <#
        #1478 THE FOLD BEFORE THE AGGREGATES (owner-approved 2026-11-28): the newest complete collection, not derived yet, gets
        the six prepared-context columns the fold reads (THE context's own fill, Get-SIDataFindingContextSql, over a list of
        just those six -- the same expressions, the same values) and then the fold (Invoke-SIDataFindingFold), so every
        aggregate the data sync builds after it is built ONCE on the rows that are published. THE EVIDENCE CONTRACT in this order:
        sidata.FindingEvidence.RowJson is the finding as the LOAD wrote it plus the six context values -- the copy BEFORE the derive,
        the departments and the rest of the context (no reader reads those from it: the pages read the evidence row's own columns,
        the data quality its load columns); a row restored from it comes back that way and its collection is derived again (the
        rebuild after the fold), so every column of it is filled as in the order of before. The evidence rows it moves carry
        every value the fold reads. Row columns not written yet (RaRowsAt not set: no vulnerability step ran first) are filled
        first by that step's own fill (Invoke-SIDataRowColumnsFill), so the evidence copy carries the values the data quality
        counts read. The fold writes the collection's fold mark (-BeforeContext): the fold after the prepared context passes it
        over, so the collection is folded and built ONCE per run (2026-11-30). Not run (today's order: the fold after the
        prepared context, the rebuild after it) when the collection is derived already, when its row columns could not be
        filled, or when the database lacks the columns. Returns the fold's answer with its CollectionId, or $null (with -Why).
        Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log = { param($l, $m) }, $Equivalence)
    $why = ''
    try {
        if (-not (Get-Command -Name Get-SIDataFindingContextSql -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Get-SIViewStoredColumns -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Fold = $null; Why = 'the prepared context is not loaded' } }
        if (-not (Get-Command -Name Invoke-SIDataFindingFold -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataFindingFold.ps1') }
        $list = Get-SIViewStoredColumns
        if (-not $list) { return [pscustomobject]@{ Fold = $null; Why = 'the context list is not there' } }
        $six = @(@($list.finding) | Where-Object { $script:SIDataFoldContextColumns -contains [string]$_.column })
        if ($six.Count -ne $script:SIDataFoldContextColumns.Count) { return [pscustomobject]@{ Fold = $null; Why = 'the context list does not name the columns the fold reads' } }
        $sub = [pscustomobject]@{ ci = @(); finding = $six }
        if (([string](& $Invoke (Get-SIDataFindingContextSchemaCheckSql -List $sub) @{} 'scalar')) -ne '1' -or ([string](& $Invoke (Get-SIDataFoldSchemaCheckSql) @{} 'scalar')) -ne '1') { return [pscustomobject]@{ Fold = $null; Why = 'the database does not have the columns yet' } }
        $tg = @(@(& $Invoke (Get-SIDataFoldEarlyTargetSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if (-not $tg) { return [pscustomobject]@{ Fold = $null; Why = 'no complete collection' } }
        $cid = [long](Get-SIDataSyncRowValue $tg 'CollectionId')
        if ([string](Get-SIDataSyncRowValue $tg 'Derived') -eq '1') { return [pscustomobject]@{ Fold = $null; Why = 'the newest collection is derived already' } }
        $hm = Get-SIDataSyncRowValue $tg 'HasMark'
        $rowsAtInsert = $false
        if ($null -ne $hm -and -not ($hm -is [System.DBNull])) { $rowsAtInsert = ([string](& $Invoke 'SET NOCOUNT ON; SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = CONVERT(int, @C) AND RaRowsAt IS NOT NULL) THEN 1 ELSE 0 END;' @{ C = [string]$cid } 'scalar')) -eq '1' }
        # 2026-11-30 the row columns not written yet (no vulnerability step ran before this data sync, and Risk Analysis does not
        # stamp RaRowsAt): they are filled NOW, by the fill the vulnerability step runs (Invoke-SIDataRowColumnsFill -- the same
        # expressions and rows as the derive; the derive then writes them once, not again). Before this the early fold gave up
        # here on most runs, and the fold after the context moved the rows and the whole collection was built a second time.
        # A fill that does not complete: today's order, as before.
        if (-not $rowsAtInsert -and $null -ne $hm -and -not ($hm -is [System.DBNull]) -and (Get-Command -Name Invoke-SIDataRowColumnsFill -ErrorAction SilentlyContinue)) {
            $rf = Invoke-SIDataRowColumnsFill -Invoke $Invoke -CollectionId ([int]$cid) -Log $Log
            if ($rf -and $rf.Filled) { $rowsAtInsert = ([string](& $Invoke 'SET NOCOUNT ON; SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = CONVERT(int, @C) AND RaRowsAt IS NOT NULL) THEN 1 ELSE 0 END;' @{ C = [string]$cid } 'scalar')) -eq '1' }
        }
        if (-not $rowsAtInsert) { return [pscustomobject]@{ Fold = $null; Why = 'Risk Analysis did not write the row columns at insert' } }
        # the six columns, in FindingId ranges sized from the time of the one before (THE context fill's statement over six columns)
        $fill = Get-SIDataFindingContextSql -List $sub
        $b = @(@(& $Invoke (Get-SIDataFindingContextBoundsSql) @{ CollectionId = [int]$cid } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $lo = Get-SIDataSyncRowValue $b 'Lo'; $hi = Get-SIDataSyncRowValue $b 'Hi'
        if ($null -ne $lo -and -not ($lo -is [System.DBNull])) {
            $after = [long]$lo - 1; $size = 5000L; $lastMs = 0L
            $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
            # 2026-11-30 each range's size from this loop's own measurements (Get-SIDataNextSize -Fit): a fixed cost per range
            # no longer halves the size down to one id
            $fit = $null; if (Get-Command -Name New-SIDataSizeFit -ErrorAction SilentlyContinue) { $fit = New-SIDataSizeFit }
            while ($after -lt [long]$hi) {
                # paced by the database's own load between ranges, as the full context fill (SI-SqlPacing.ps1)
                if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log; if ($pace -and $pace.Shrink) { $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)) } }
                $upto = [long][Math]::Min([double]$hi, [double]$after + [double]$size)
                $sw = [Diagnostics.Stopwatch]::StartNew()
                $null = & $Invoke $fill @{ CollectionId = [int]$cid; After = $after; Upto = $upto } 'scalar'
                $after = $upto; $lastMs = $sw.ElapsedMilliseconds
                if (Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue) { $size = Get-SIDataNextSize -Current $size -ElapsedMs $lastMs -TargetMs 5000 -Minimum 1 -Fit $fit }
            }
        }
        # -BeforeContext: the fold writes the collection's fold mark now -- the fold after the prepared context (every collection
        # due its fold, Invoke-SIDataFindingFoldPending) then passes this one over: ONE fold of it per run
        $fold = if ($null -ne $Equivalence) { Invoke-SIDataFindingFold -Invoke $Invoke -CollectionId $cid -Equivalence $Equivalence -Log $Log -BeforeContext } else { Invoke-SIDataFindingFold -Invoke $Invoke -CollectionId $cid -Log $Log -BeforeContext }
        if ($fold) { $fold | Add-Member -NotePropertyName CollectionId -NotePropertyValue $cid -Force }
        return [pscustomobject]@{ Fold = $fold; Why = '' }
    } catch {
        return [pscustomobject]@{ Fold = $null; Why = ('not done (' + $_.Exception.Message + ')') }
    }
}

function Clear-SIDataFoldDeriveMarks {
    <# #1478 The derive marks of each collection cleared (DerivedAt, ServicesDerivedAt, ResolvedVersion -- as a merge clears
       them, SI-DataAssetMerge.ps1): the views' chain derives it again and every aggregate built from it is pending again. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [long[]]$CollectionIds = @())
    foreach ($c in @($CollectionIds)) {
        $null = & $Invoke "SET NOCOUNT ON; UPDATE sidata.Collection SET DerivedAt = NULL WHERE CollectionId = CONVERT(int, @C); IF COL_LENGTH('sidata.Collection', 'ServicesDerivedAt') IS NOT NULL EXEC sp_executesql N'UPDATE sidata.Collection SET ServicesDerivedAt = NULL WHERE CollectionId = CONVERT(int, @c)', N'@c nvarchar(20)', @c = @C; IF COL_LENGTH('sidata.Collection', 'ResolvedVersion') IS NOT NULL EXEC sp_executesql N'UPDATE sidata.Collection SET ResolvedVersion = NULL WHERE CollectionId = CONVERT(int, @c)', N'@c nvarchar(20)', @c = @C;" @{ C = [string]$c } 'nonquery'
    }
}

function Invoke-SIDataSyncCore {
    param(
        [Parameter(Mandatory)][scriptblock]$Query,
        [Parameter(Mandatory)][scriptblock]$Invoke,
        [Parameter(Mandatory)][string]$EditionMajor,
        [Parameter(Mandatory)]$Settings,                 # Resolve-SIDataSettings output
        [switch]$DryRun,
        [datetime]$Now = [datetime]::UtcNow,
        [scriptblock]$Log,
        $Responsibility,                                 # Resolve-SIDataResponsibilitySettings output; $null = the defaults
        $ReleaseStore,                                   # New-SIVulnReleaseStore over cfg.GuardRelease: held collections an Admin may release once; $null = none
        # #830 the copy of the report rows to Log Analytics (SendToLogAnalytics; not set = off): only while it is on is
        # SI_RiskAnalysis_Detailed_CL listed, as the fallback for a run whose result could not go to the database
        [AllowNull()]$ReportCopy = $global:SendToLogAnalytics,
        # #834 the settings database (cfg.FlowRun / FlowStepRun): when the pipeline started this data sync, the rows of the
        # collections it marks removed are left to the pipeline runner's wake-ups (they run while no run is running)
        [scriptblock]$SettingsInvoke,
        # #1038 (1) data out as its own job: { param([string]$Stage, $DataModel) } -- called with 'storing' right before the
        # findings per CI are replaced and with 'stored' (+ their result) right after, before every later phase; the data
        # sync marks the collection ready for data out there (engine\data-out\SI-DataOutJob.ps1). Never fails the sync.
        [scriptblock]$OnFindingsStored,
        # SI_Data_ShowFindingsFirst (engine\_shared\data-sql\SI-DataFindingsFirst.ps1): @{ Run (this pipeline run); CollectionId
        # (filled here); OnReady = { param($Result, $Phase) } } -- OnReady is called once, after the CI findings summary: the web
        # app moves to this run's findings there, before the tasks. $null = every step in the order of before, word for word.
        [AllowNull()][hashtable]$FindingsFirst
    )
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    if ($null -eq $Responsibility -and (Get-Command -Name Resolve-SIDataResponsibilitySettings -ErrorAction SilentlyContinue)) { $Responsibility = Resolve-SIDataResponsibilitySettings -Globals @{} }
    # closures: a plain block would find $Log in the scope it is called in -- inside a function with a -Log of its own
    # that is a different block, and one that calls back here recurses until the call depth overflows
    $info = { param($m) & $Log 'INFO' $m }.GetNewClosure()
    $ok   = { param($m) & $Log 'OK' $m }.GetNewClosure()
    $warn = { param($m) & $Log 'WARN' $m }.GetNewClosure()
    $lookback = [int]$Settings.LookbackDays
    # SCALE-3 the ONE switch (SI_Data_OneModel, SI-DataOneModel.ps1) for the asset merges' part (#1480 / #1472), read ONCE per run
    # through its named reader (SI-DataScopedRederive.ps1) and handed to the four places of the part. Its reader not loaded (an
    # older caller) = off: the part runs as before.
    $oneModel = [pscustomobject]@{ Mode = 'off'; On = $false; Source = 'not loaded' }
    if (Get-Command -Name Resolve-SIDataMergeOneModel -ErrorAction SilentlyContinue) {
        $oneModel = Resolve-SIDataMergeOneModel -Invoke $Invoke
        if (Get-Command -Name Get-SIDataOneModelText -ErrorAction SilentlyContinue) { & $info (Get-SIDataOneModelText $oneModel) }
    }
    # #1480 the database clock at the run's start: the collections this run builds record the build inputs they were built with
    # (switch on only; off = nothing of it)
    $buildSince = $null; $buildInputs = $null
    if ($oneModel.On -and -not $DryRun) { try { $buildSince = [string](& $Invoke 'SELECT CONVERT(nvarchar(40), SYSUTCDATETIME(), 126);' @{} 'scalar') } catch { $buildSince = $null } }
    # PER-PHASE TIMING (2026-10-25): every phase says its seconds in the log AND writes them to cfg.StepPhaseTime (Write-SIStepPhase,
    # readable through the Support app) -- measurement only, it never fails the data sync. A plain block: called only here.
    if (-not (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue)) {
        $spf = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-StepPhase.ps1')
        if (Test-Path -LiteralPath $spf) { . $spf }
    }
    $phaseInvoke = $Invoke; if ($SettingsInvoke) { $phaseInvoke = $SettingsInvoke }
    $phaseClock = [Diagnostics.Stopwatch]::StartNew()
    # #1372 the data sync's whole time so far: the measure of the statistics refresh's budget at its end (step 6d)
    $syncClock = [Diagnostics.Stopwatch]::StartNew()
    # the phases finished so far (the progress mark). The SQL pacing's own waits are said once at the end of the step
    # (Write-SIDataSyncStepLoad, 3.1.66), no longer per phase
    $phasePaced = @{ S = 0.0; N = 0 }
    $phase = {
        # -Part (#1469, measurement only): a PART of the phase running now, its seconds given -- written as its own row, the
        # phase clock left running (the phase's own row keeps its whole time); no progress mark, no pacing row
        param([string]$Name, [long]$Rows = -1, [double]$PartSeconds = -1)
        if ($PartSeconds -ge 0) {
            & $Log 'INFO' ("timing      : {0} -- {1:N1} s{2}" -f $Name, $PartSeconds, $(if ($Rows -ge 0) { (', {0:N0} row(s)' -f $Rows) } else { '' }))
            if (-not $DryRun -and (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue)) { $null = Write-SIStepPhase -Invoke $phaseInvoke -Job 'asset-datasync' -Phase $Name -Seconds $PartSeconds -Rows $Rows }
            return
        }
        $sec = $phaseClock.Elapsed.TotalSeconds; $phaseClock.Restart()
        & $Log 'INFO' ("timing      : {0} -- {1:N1} s{2}" -f $Name, $sec, $(if ($Rows -ge 0) { (', {0:N0} row(s)' -f $Rows) } else { '' }))
        if (-not $DryRun -and (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue)) { $null = Write-SIStepPhase -Invoke $phaseInvoke -Job 'asset-datasync' -Phase $Name -Seconds $sec -Rows $Rows }
        # #576: the running step's progress on Operations > Jobs -- the phase just finished and how many phases are done
        # (the data sync does not know its number of phases in advance: no total). Best effort, never fails the sync.
        $phasePaced.N = [int]$phasePaced.N + 1
        if (-not $DryRun -and (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue)) { $null = Write-SIStepProgress -Invoke $phaseInvoke -Job 'asset-datasync' -Phase ('finished: ' + $Name) -Done $phasePaced.N -Force }
        # moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' / 'if they block time' (RUN-WEIGHT-1) -- the SQL pacing's
        # waits and the database's peak (#1489: a DMV read, or an Azure metrics call, per phase) are read ONCE at the end of the
        # step (Write-SIDataSyncStepLoad), never per phase
    }

    # A table that does not exist yet reads as $null (said once); every other failure is rethrown.
    # ($syncLaRead, not $Query: called from inside a function with a -Query of its own -- the page reader -- it would find that one)
    $syncLaRead = $Query
    $readOrSkip = {
        param([string]$kql, [string]$table)
        try { , @(& $syncLaRead $kql) }
        catch {
            if (Test-SIKqlTableMissing -ErrorRecord $_ -TableName $table) { & $warn ("{0} does not exist in this workspace yet -- skipped." -f $table); return $null }
            # a refused read stops the sync (going on would read findings as solved): which permission, and that what is stored stands
            if ((Get-Command -Name Test-SIKqlAccessRefused -ErrorAction SilentlyContinue) -and (Test-SIKqlAccessRefused -ErrorRecord $_)) {
                throw ('{0} could not be read: the permission is missing (the role Log Analytics Reader on the workspace, for the identity SecurityInsight runs as). Nothing was changed: the data already stored stands. Azure answered: {1}' -f $table, (([string]$_.Exception.Message -split "`n")[0]))
            }
            throw
        }
    }

    $result = [ordered]@{ Plan = @(); Loaded = @(); Held = @(); Skipped = @(); Refused = @(); Untimed = @(); Released = @(); AssetDays = 0; ReportNames = $null; Merges = $null; Derived = @(); Exempted = @(); Cmdb = $null; Tags = $null; Responsibility = $null; Lifecycle = $null; Retention = $null; DryRun = [bool]$DryRun }

    # ---- 1. schema -----------------------------------------------------------------------------------------------
    if ([int](& $Invoke (Get-SIDataSchemaCheckSql) @{} 'scalar') -ne 1) {
        throw 'the Pro database does not have the data tables yet -- run setup\Initialize-SIDataSql.ps1 once, then run this again.'
    }
    # The highest finding score per daily group (#245) -- an ADDITIVE column a database set up earlier does not have yet.
    if (-not $DryRun) { [void](& $Invoke (Get-SIDataScoreMaxColumnSql) @{} 'scalar') }
    # The exemption MARK on every finding (#264) -- additive columns, so a finding exempted before this sync lands marked.
    # 3.1.59: an index build of sidata.Finding that is PAUSED (an update pauses it; the index build job resumes it) makes SQL refuse
    # schema work on the table (10637). The columns are then added by a later run -- one INFO line, never a failed sync (3.1.58: the
    # data sync failed at installs with a paused build). Any other error fails the sync as before.
    if (-not $DryRun) { try { [void](& $Invoke (Get-SIDataExemptionColumnsSql) @{} 'scalar') } catch { if ("$($_.Exception.Message)" -match '(?i)resumable index|10637') { & $info 'exemptions  : the exemption columns could not be checked while an index build of the finding table is paused -- this run uses the columns the table already has; a later run checks them again' } else { throw } } }
    # The distinct assets at every grain (#295) -- additive tables a database set up earlier does not have yet.
    if (-not $DryRun) { [void](& $Invoke (Get-SIDataAssetDailyTablesSql) @{} 'scalar') }
    # #855 W10: the CI lifecycle on every finding and on the derived tables that carry it -- additive columns (the schema file's
    # own statements), so an install whose schema was applied before them stamps from this run on. Never fails the sync.
    if (-not $DryRun) { try { [void](& $Invoke (Get-SIDataCiLifecycleColumnsSql) @{} 'scalar') } catch { if ("$($_.Exception.Message)" -match '(?i)resumable index|10637') { & $info 'lifecycle   : the lifecycle columns could not be checked while an index build of the finding table is paused -- this run uses the columns the table already has; a later run checks them again' } else { & $warn ("lifecycle   : the lifecycle columns could not be added ({0}) -- the findings count as active this run; the next update adds them" -f $_.Exception.Message) } } }
    # #717: the retention mark (sidata.Collection.RetiredAt) -- additive; from here on every step leaves a collection whose
    # rows the retention removed out (Get-SIDataLiveFilter). A database without it reads as before.
    $retiredReady = $false
    try {
        $rr = if ($DryRun) { & $Invoke (Get-SIDataRetiredReadySql) @{} 'scalar' } else { & $Invoke (Get-SIDataRetiredColumnsSql) @{} 'scalar' }
        $retiredReady = ([string]$rr -eq '1')
    } catch { & $warn ("collections : the retention mark could not be added ({0}) -- old collections are not removed this run; the next run tries again" -f $_.Exception.Message) }
    Set-SIDataRetiredReady -Ready $retiredReady
    # #1226 (SCALE-3 A): from here on no build step builds a collection that is not trusted, nor one that was never built beside
    # a newer trusted one (Get-SIDataBuildFilter) -- what the database can carry of the rule, read once. Never fails the sync.
    if (Get-Command -Name Set-SIDataBuildReady -ErrorAction SilentlyContinue) {
        try { Set-SIDataBuildReady -Answer (& $Invoke (Get-SIDataBuildReadySql) @{} 'scalar') } catch { Set-SIDataBuildReady -Answer 0 }
    }
    # 3.1.66 S0-6 / S0-7 THE RUN BUILDS THE NEWEST COLLECTION ONLY (SI-DataBuildRule.ps1 Set-SIDataBuildScope): every build step
    # below builds the newest trusted complete collection; older collections and the backfills go to the data sync's idle mode
    # (SI-DataSyncIdle.ps1) -- only where it is loaded, and not when its fallback is set (SI_Data_NewestOnly = off: every
    # collection and backfill in the run, as before). Back to 'all' at the end of the core. (Each name asked first: a job that loads
    # this file without the idle mode's -- the correlation, through SI-DataCi.ps1 -- has none of them.)
    $siOlderInIdle = $false
    if ((Get-Command -Name Set-SIDataBuildScope -ErrorAction SilentlyContinue) -and (Get-Command -Name Invoke-SIDataSyncIdle -ErrorAction SilentlyContinue) -and (Get-Command -Name Test-SIDataNewestOnlyOff -ErrorAction SilentlyContinue) -and -not (Test-SIDataNewestOnlyOff)) { Set-SIDataBuildScope -Scope 'newest'; $siOlderInIdle = $true }
    # #1488 (owner 2026-11-12: a stopped run is never built): a collection never shown whose run ended cancelled, stopped or
    # failed (and that no re-run continues) is recorded not trusted here -- before the stopped-run finish, the loads and every
    # build step below, so none of them takes it. One line per collection. Never fails the sync.
    $stoppedReadOk = $true
    if (Get-Command -Name Set-SIDataStoppedRunTrust -ErrorAction SilentlyContinue) {
        $sr = Set-SIDataStoppedRunTrust -Invoke $Invoke -SettingsInvoke $SettingsInvoke -DryRun:$DryRun -Log $Log
        $result['StoppedRuns'] = @($sr.Recorded)
        $stoppedReadOk = [bool]$sr.ReadOk
    }
    # "A data sync is running" (sidata.ViewState 'sync'), before the first row is stored: the web app keeps serving the
    # pages it has until this run's end mark (step 7), and says so in its header. Never fails the data sync.
    if (-not $DryRun -and (Get-Command -Name Set-SIDataSyncRunning -ErrorAction SilentlyContinue)) { $result['SyncRunning'] = Set-SIDataSyncRunning -Invoke $Invoke -Now $Now -Log $Log }
    # 3.1.86 (SQL-STATS): from here the full statistics pass is OWED (cfg.InstallState 'StatisticsRefreshOwed') -- the next wake-up
    # of the pipeline runs it even when this run is cancelled or an update is started after it. Never fails the data sync.
    if (-not $DryRun -and $SettingsInvoke) {
        try {
            if (-not (Get-Command -Name Save-SIDataStatisticsOwed -ErrorAction SilentlyContinue)) {
                $stfo = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'data-sql', 'SI-DataStatistics.ps1')
                if (Test-Path -LiteralPath $stfo) { . $stfo }
            }
            if (Get-Command -Name Save-SIDataStatisticsOwed -ErrorAction SilentlyContinue) { $result['StatisticsOwed'] = Save-SIDataStatisticsOwed -Invoke $SettingsInvoke -NowUtc ([datetime]::UtcNow) }
        } catch { }
    }

    # ---- 2a. held collections an Admin RELEASED (Operations > Guards (safety checks), "Release: load this collection anyway") ------
    # Read first: a released collection older than the look-back window widens the listing just enough to reach it.
    $released = Read-SIDataReleasedCollections -Store $ReleaseStore -Log $Log
    $listDays = $lookback
    foreach ($r in $released) { $age = [int][Math]::Ceiling(($Now - $r.CollectionTime).TotalDays) + 1; if ($age -gt $listDays) { $listDays = $age } }

    # ---- 2. what exists ------------------------------------------------------------------------------------------
    # #830 (owner 2026-10-20): Pro reads Risk Analysis Detailed from the DATABASE only -- Risk Analysis writes its result there
    # itself (#638) and its collections are completed below (Get-SIDataRaPendingSql). The report rows in Log Analytics
    # (SI_RiskAnalysis_Detailed_CL) are an optional output, OFF by default (SendToLogAnalytics, Test-SIRaReportCopyOn): only
    # while it is on are they listed here -- the fallback for a run whose result could not go to the database.
    $laCopy = $false
    try {
        if (-not (Get-Command -Name Test-SIRaReportCopyOn -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'risk-analysis', '_shared', 'RA-Findings.ps1')) }
        $laCopy = [bool](Test-SIRaReportCopyOn -Value $ReportCopy)
    } catch { $laCopy = $false }
    $collections = @(); $runs = @()
    if ($laCopy) {
        $collections = & $readOrSkip (Get-SIDataCollectionsKql -EditionMajor $EditionMajor -LookbackDays $listDays) 'SI_RiskAnalysis_Detailed_CL'
        if ($null -eq $collections) { $collections = @() }
    }
    # a reader answer is ONE array object (as in SI-VulnTarget.ps1): assigned first, then enumerated
    $loadedRaw = & $Invoke (Get-SIDataLoadedSql) @{ Kind = 'Detailed'; Since = (Format-SIDataSqlTime -Time $Now.AddDays(-($listDays + 1))) } 'reader'
    $loaded = @($loadedRaw)
    if ($laCopy) {
        # the run-health END records WITH their message (Get-SIDataRunHealthKql): a held collection says what was incomplete
        $runs = & $readOrSkip (Get-SIDataRunHealthKql -LookbackDays ($listDays + 1)) 'SI_RunHealth_CL'
        if ($null -eq $runs) { $runs = @() }
        & $info ("collections : {0} Risk Analysis Detailed collection(s) of edition {1} in Log Analytics in the last {2} day(s); {3} already in the database" -f @($collections).Count, $EditionMajor, $listDays, @($loaded | Where-Object { $_ -and [string]$_['Status'] -eq 'Complete' }).Count)
    } else {
        & $info ("collections : the Risk Analysis Detailed results are read from the database ({0} complete in the last {1} day(s)); the copy of the report rows to Log Analytics is off, so Log Analytics is not read for them" -f @($loaded | Where-Object { $_ -and [string]$_['Status'] -eq 'Complete' }).Count, $listDays)
    }
    $result['ReportCopy'] = $laCopy

    # ---- 3. the plan ---------------------------------------------------------------------------------------------
    $loadedRows = @($loaded | ForEach-Object { if ($_) { [pscustomobject]@{ CollectionId = $_['CollectionId']; CollectionTime = $_['CollectionTime']; Status = $_['Status']; Source = $(if ($_ -is [System.Collections.IDictionary] -and $_.Contains('Source') -and $_['Source'] -isnot [System.DBNull]) { [string]$_['Source'] } else { '' })
        Retired = ($_ -is [System.Collections.IDictionary] -and $_.Contains('Retired') -and $_['Retired'] -isnot [System.DBNull] -and [int]$_['Retired'] -eq 1) } } })
    $plan = Get-SIDataLoadPlan -Collections @($collections) -Loaded $loadedRows -Runs @($runs) -Now $Now -LookbackDays $lookback
    # a wider listing (for a released collection) never plans anything else outside the usual window
    if ($listDays -gt $lookback) {
        $edge = $Now.AddDays(-$lookback)
        $plan = @($plan | Where-Object { $_.CollectionTime -ge $edge -or (Find-SIDataReleasedCollection -Released $released -CollectionTime $_.CollectionTime) })
    }
    # #414: a held collection a newer complete one superseded is no longer held (no event, no mail, no release offered)
    $plan = @(Set-SIDataSupersededPlan -Plan @($plan) -Released $released)
    $superseded = @($plan | Where-Object { $_ -and [string]$_.Action -eq 'Superseded' })
    if ($superseded.Count) { & $info ("superseded  : {0} held collection(s) are superseded by a newer complete collection -- no longer held, not loaded" -f $superseded.Count) }
    # #448: a collection held only because its run was PARTIAL is loaded now, marked partial (a warning, never a block);
    # only a real failure (the run failed outright, is still running, or left no record) stays held
    $plan = @(Set-SIDataPartialRunPlan -Plan @($plan) -Loaded $loadedRows -Runs @($runs))
    foreach ($pp in @($plan | Where-Object { $_ -and $_.Partial -and [string]$_.ReleasedBy -like 'the current rules*' })) {
        & $warn ("partial     : the collection of {0:yyyy-MM-dd HH:mm} UTC is loaded and MARKED PARTIAL -- its Risk Analysis run did not finish every report; what it missed is unknown, not resolved" -f $pp.CollectionTime)
    }
    $plan = @(Set-SIDataReleasedPlan -Plan @($plan) -Released $released -Loaded $loadedRows -Runs @($runs) -Store $ReleaseStore -DryRun:$DryRun -Log $Log)
    # #414: the guard switched off (Settings > Guards) -- what is still held is loaded anyway, marked partial
    if (@($plan | Where-Object { $_ -and [string]$_.Action -eq 'Hold' }).Count -and (Get-Command -Name Test-SIGuardOn -ErrorAction SilentlyContinue) -and
        -not (Test-SIGuardOn -GuardId 'datasync.collection.held' -Log $Log)) {
        $plan = @(Set-SIDataGuardOffPlan -Plan @($plan) -Loaded $loadedRows -Runs @($runs))
    }
    $result.Plan = $plan
    $result.Superseded = $superseded
    foreach ($p in $plan) {
        $line = ("{0:yyyy-MM-dd HH:mm:ss} UTC  {1,8} row(s)  {2,-6} {3}" -f $p.CollectionTime, $p.Rows, $p.Action, $p.Reason)
        if ($p.Action -eq 'Hold') { & $warn ('  ' + $line + ' -- not loaded; it is tried again on the next run') } else { & $info ('  ' + $line) }
    }
    $result.Held = @($plan | Where-Object { $_.Action -eq 'Hold' })
    $result.Skipped = @($plan | Where-Object { $_.Action -eq 'Skip' })
    # #294: REFUSED -- collections whose rows lack their finding id, and rows that carry no CollectionTime at all (they
    # belong to no collection, so the listing above never shows them). Never loaded; said here and in run health.
    $result.Refused = @($plan | Where-Object { $_.Action -eq 'Refuse' })
    foreach ($p in $result.Refused) { & $warn ("  {0:yyyy-MM-dd HH:mm:ss} UTC  {1,8} row(s)  REFUSED -- {2}. It is not loaded as a day." -f $p.CollectionTime, $p.Rows, $p.Reason) }
    $untimed = @(); if ($laCopy) { $untimed = & $readOrSkip (Get-SIDataUntimedRowsKql -LookbackDays $lookback) 'SI_RiskAnalysis_Detailed_CL' }
    $result.Untimed = @(@($untimed) | Where-Object { $_ -and $_.PSObject.Properties["UntimedRows"] -and [long](ConvertTo-SIDataNumber $_.UntimedRows) -gt 0 } | ForEach-Object {
        [pscustomobject]@{ Hour = (ConvertTo-SIDataUtc $_.Hour); Rows = [long](ConvertTo-SIDataNumber $_.UntimedRows) } })
    foreach ($u in $result.Untimed) { & $warn ("  {0:yyyy-MM-dd HH:00} UTC  {1,8} row(s)  REFUSED -- they arrived without a CollectionTime, so they belong to no collection (a Risk Analysis run whose key columns were lost). They are not loaded." -f $u.Hour, $u.Rows) }
    $todo = @($plan | Where-Object { $_.Action -in 'Load', 'Reload' })
    # #725: a collection whose run stopped after ALL its reports were Complete (before it marked itself) is marked in first,
    # so the adoption below completes and delivers it -- never one with any report not Complete (Invoke-SIDataRaFinish)
    # #1488 never finished blind: when whether a run was stopped could not be read, no stopped run's collection is finished
    # this run (it waits for the next run, which reads it again) -- one line
    if ($stoppedReadOk) { $result['Finished'] = @(Invoke-SIDataRaFinish -Invoke $Invoke -DryRun:$DryRun -Log $Log) }
    else {
        $result['Finished'] = @()
        & $warn 'risk analysis: no collection of a run that stopped before marking it is finished this run -- whether its run was stopped could not be read; the next data sync checks again'
    }
    # #638: the collections Risk Analysis wrote itself and marked in -- completed here (never loaded from Log Analytics)
    $adopt = @(@(& $Invoke (Get-SIDataRaPendingSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['CollectionId'] } | ForEach-Object {
        [pscustomobject]@{ CollectionId = [int]$_['CollectionId']; CollectionTime = (ConvertTo-SIDataUtc $_['CollectionTime']); RaPartialReason = $(if ($_['RaPartialReason'] -is [System.DBNull]) { '' } else { [string]$_['RaPartialReason'] })
                           SolutionVersion = $(if ($_['SolutionVersion'] -is [System.DBNull]) { '' } else { [string]$_['SolutionVersion'] }) } })
    # an install that never showed data: ONE waiting collection is completed, the best one (Select-SIDataFirstCollection)
    if ($adopt.Count) { $first = Select-SIDataFirstCollection -Adopt $adopt -Invoke $Invoke -Log $Log; $adopt = @($first.Adopt); $result['NotFirst'] = @($first.Skipped) }
    if ($adopt.Count) { & $info ("risk analysis: {0} collection(s) Risk Analysis wrote itself are completed here (not read from Log Analytics)" -f $adopt.Count) }
    $result['Adopted'] = @()

    $index = $null   # the correlation index, read below when collections are loaded (step 4f reuses it)
    if ($todo.Count -gt 0 -or $adopt.Count -gt 0) {
        if ($DryRun) {
            & $info ("dry run     : {0} collection(s) would be loaded; nothing is written." -f $todo.Count)
        } else {
            # ---- identity sources, read once per run -------------------------------------------------------------
            $profiles = New-Object System.Collections.Generic.List[object]
            # RUN-WEIGHT-1 (moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' / 'if they block time'): the profiled
            # assets per source are COUNTED here, from the rows this run reads anyway -- per source the assets of its newest
            # collection (each row is an asset's newest profile, so the assets whose newest row is the source's newest
            # collection). The data-quality step takes these counts (.HeldSources) instead of reading Log Analytics again.
            # A table that does not exist is left out (as before: the data-quality step reads a missing source as nothing).
            $heldSources = [ordered]@{}
            # every table of identities below is read whole or not at all, in parts when one answer cannot carry it
            # (Read-SIDataWhole), and all of them in ONE window: its end is fixed here
            $idWindowEnd = [datetime]::UtcNow
            $profiledRows = @{}   # table -> its rows in that window: the evidence and the tags read the same assets
            foreach ($pair in @(@('endpoint', 'SI_Endpoint_Profile_CL'), @('identity', 'SI_Identity_Profile_CL'), @('azure', 'SI_Azure_Profile_CL'), @('publicip', 'SI_PublicIP_Profile_CL'))) {
                $idKind = $pair[0]; $byTime = @{}; $timeOf = @{}
                $idRead = Read-SIDataWhole -ReadOrSkip $readOrSkip -Table $pair[1] -Kql (Get-SIDataProfileKql -TableName $pair[1] -WindowEnd $idWindowEnd) -What 'the asset profiles' -Log $Log -OnRows {
                  param($idRows)
                  foreach ($r in $idRows) { if ($r) { $pr = [SIDataProfile]::new(); $pr.Kind = $idKind; $pr.SI_AssetId = [string]$r.SI_AssetId; $pr.SI_AssetName = [string]$r.SI_AssetName; $pr.Tier = $r.Tier; $pr.CollectionTime = $r.CollectionTime
                    $pr.SI_TierSetBy = [string]::Intern([string]$r.SI_TierSetBy); $pr.SI_TierReason = [string]$r.SI_TierReason; $pr.SI_TierClaims = [string]$r.SI_TierClaims; $profiles.Add($pr)
                    $tk = [string]$r.CollectionTime; if ($byTime.ContainsKey($tk)) { $byTime[$tk]++ } else { $byTime[$tk] = [long]1; $timeOf[$tk] = $r.CollectionTime } } }
                }
                if ($idRead.Exists) {
                    $profiledRows[$pair[1]] = [long]$idRead.Rows
                    $newest = $null; $atNewest = [long]0
                    foreach ($tk in @($byTime.Keys)) { $t = $null; try { $t = ConvertTo-SIDataUtc $timeOf[$tk] } catch { $t = $null }; if ($null -eq $t) { continue }; if ($null -eq $newest -or $t -gt $newest) { $newest = $t; $atNewest = [long]$byTime[$tk] } elseif ($t -eq $newest) { $atNewest += [long]$byTime[$tk] } }
                    $heldSources[$pair[0]] = [pscustomobject]@{ Source = $pair[0]; Rows = [long]$idRead.Rows; Newest = $newest; Assets = $atNewest }
                }
            }
            $result['HeldSources'] = $heldSources
            $index = Read-SIDataIdentityIndex -ReadOrSkip $readOrSkip -WindowEnd $idWindowEnd -Log $Log
            # #297/#298: an asset id that is only an IDENTIFIER of one asset (an Entra or Defender device id) is that asset
            $owners = New-SIDataIdentifierOwners -Index $index -Profiles $profiles.ToArray()
            # #408: the full asset metadata (SI_AssetProperties_CL) is NOT folded into sidata.Asset.PropertiesJson any more --
            # it has its own generic store (sidata.AssetMetadata, step 4f, only when SI_AssetProperties = full). The CI's
            # PropertiesJson carries SecurityInsight's own tier attribution (#244); bags stored before are pruned by 6b.
            $props = @{}
            # identifier value -> SI_AssetId, so a Defender for Cloud resource id finds its CI
            $assetOfId = @{}
            foreach ($k in @($index.Keys)) { $assetOfId[$k] = $index[$k].SIAssetId; foreach ($i in $index[$k].Identifiers) { if (-not $assetOfId.ContainsKey($i.Value)) { $assetOfId[$i.Value] = $index[$k].SIAssetId } } }
            foreach ($p in $profiles) { $l = $p.SI_AssetId.ToLowerInvariant(); if ($l -and -not $assetOfId.ContainsKey($l)) { $assetOfId[$l] = $p.SI_AssetId } }
            & $info ("identity    : {0} profiled asset(s), {1} in the correlation map ({2} with a ledger id)" -f $profiles.Count, $index.Count, @($index.Values | Where-Object { $_.IdSource -eq 'ledger' -and $_.CorrelationId }).Count)

            # ---- the correlation evidence (#299): what each source record says about itself, read once per run -----
            # A database whose schema predates the evidence tables is told once; the loads are not affected.
            $evidenceReady = $false; $evidenceProfiles = @{}
            if (Get-Command -Name Get-SIDataEvidenceSchemaCheckSql -ErrorAction SilentlyContinue) {
                $evidenceReady = ([int](& $Invoke (Get-SIDataEvidenceSchemaCheckSql) @{} 'scalar')) -eq 1
                if ($evidenceReady) { $evidenceProfiles = Read-SIDataEvidenceProfiles -ReadOrSkip $readOrSkip -WindowEnd $idWindowEnd -KnownRows $profiledRows -Log $Log }
                else { & $warn 'correlation : the database does not have the correlation evidence tables yet -- run setup\Initialize-SIDataSql.ps1 again to add them; the asset page''s evidence and the correlation quality report stay empty until then.' }
            }

            $chunk = [long]0; $batch = [long]0
            if (@($todo | Where-Object { $_.Partial }).Count) { [void](& $Invoke (Get-SIDataPartialTableSql) @{} 'scalar') }
            # One collection at a time, oldest first (the plan's order). Each one is complete in the database before the
            # next begins, so when a run stops part way the collections it finished STAY finished -- the next run has
            # fewer to load, never more -- and what one collection needed in memory is handed back before the next.
            $profileRows = $profiles.ToArray()
            foreach ($item in $todo) {
                $one = Invoke-SIDataLoadCollection -Item $item -Query $Query -Invoke $Invoke -EditionMajor $EditionMajor -LookbackDays $listDays `
                    -Profiles $profileRows -Index $index -Owners $owners -Properties $props -AssetOfId $assetOfId -ChunkChars ([ref]$chunk) -BatchSize ([ref]$batch) -Log $Log `
                    -EvidenceReady:$evidenceReady -EvidenceProfiles $evidenceProfiles
                # 3.1.83 review round 2: a load that waits for the next data sync (a removal it needs stopped beside an index build
                # paused between two idle windows) is not loaded -- recorded under Deferred, said by the load, the run goes on
                # (scoped review) its collection carries a DEFERRAL MARK until it is loaded: never removed as a stale load meanwhile
                if ($one -and $one.PSObject.Properties['Deferred'] -and $one.Deferred) { $result['Deferred'] = @(@($result['Deferred']) + @($one) | Where-Object { $_ }); $null = Set-SIDataDeferredMark -Invoke $Invoke -CollectionIds @([int]$one.CollectionId); Clear-SIDataMemory; continue }
                $result.Loaded += $one
                # (scoped review) loaded: the deferral mark of the earlier load it replaced goes (its collection was removed with it)
                if ($null -ne $item.ExistingId) { $null = Set-SIDataDeferredMark -Invoke $Invoke -CollectionIds @([int]$item.ExistingId) -Clear }
                # a RELEASED collection: loaded once, MARKED PARTIAL (the web app badges it wherever it is used), the release applied
                if ($item.Partial) { $result.Released += (Complete-SIDataReleasedLoad -Item $item -Loaded $one -Invoke $Invoke -Store $ReleaseStore -Log $Log) }
                Clear-SIDataMemory
            }
            foreach ($item in $adopt) {
                $one = Invoke-SIDataAdoptRaCollection -Item $item -Query $Query -Invoke $Invoke -Profiles $profileRows -Index $index -Owners $owners -Properties $props -AssetOfId $assetOfId `
                    -ChunkChars ([ref]$chunk) -Log $Log -EvidenceReady:$evidenceReady -EvidenceProfiles $evidenceProfiles
                if ($one -and $one.PSObject.Properties['Deferred'] -and $one.Deferred) { $result['Deferred'] = @(@($result['Deferred']) + @($one) | Where-Object { $_ }); $null = Set-SIDataDeferredMark -Invoke $Invoke -CollectionIds @([int]$one.CollectionId); Clear-SIDataMemory; continue }
                $result.Loaded += $one
                if ($one -and $one.PSObject.Properties['CollectionId'] -and $null -ne $one.CollectionId) { $null = Set-SIDataDeferredMark -Invoke $Invoke -CollectionIds @([int]$one.CollectionId) -Clear }
                $result['Adopted'] += $one
                Clear-SIDataMemory
            }
            # nothing below reads these: their memory is free before the tags of every asset are read
            $evidenceProfiles = $null; $profiles = $null; $profileRows = $null; $owners = $null; $assetOfId = $null; Clear-SIDataMemory
            # ---- 4c (a). the CIs' platform tags and groupings (current state), for the responsibility policy --------
            if (Get-Command -Name Read-SIDataAssetTagSet -ErrorAction SilentlyContinue) {
                $tagSet = Read-SIDataAssetTagSet -ReadOrSkip $readOrSkip -Index $index -WindowEnd $idWindowEnd -KnownRows $profiledRows -Log $Log
                $newest = (@(@($todo) + @($adopt) | Sort-Object CollectionTime) | Select-Object -Last 1).CollectionTime
                $tagItems = Get-SIDataAssetTagItems -Into $tagSet -SeenAt $newest
                $result.Tags = Write-SIDataAssetTags -Invoke $Invoke -Items $tagItems -ChunkChars ([ref]$chunk)
                if ($result.Tags -lt 0) { & $warn 'tags        : the database does not have the asset tag table yet -- run setup\Initialize-SIDataSql.ps1 again to add it.' }
                else { & $ok ("tags        : the platform tags of {0} CI(s) stored" -f $result.Tags) }
                $tagsUnread = @($tagItems | Where-Object { "$_".Contains('"Source":"not-read"') }).Count
                if ($tagsUnread) { & $info ("tags        : the subscription tags of {0} CI(s) could not be read -- those of the last good read stay, and so does the department they gave" -f $tagsUnread) }
            }
            # ---- 4c (b). #1472 (SI_Data_OneModel on) the keys the key map already knows, resolved at the end of the load: a
            # phantom the load wrote again is merged into its asset here, with the merge's own guards and statement (the rows
            # end as the repair would leave them; its days are re-aggregated with the repairs' below), not again by the repair
            if ($oneModel.On -and (Get-Command -Name Invoke-SIDataAssetKeyMapAtLoad -ErrorAction SilentlyContinue)) {
                $result['KeyMapAtLoad'] = Invoke-SIDataAssetKeyMapAtLoad -Invoke $Invoke -Log $Log
            }
        }
    } else {
        & $info 'load        : nothing new to load.'
    }

    & $phase 'collections loaded' ([long](@($result.Loaded | ForEach-Object { if ($_ -and $_.PSObject.Properties['Findings']) { [long]$_.Findings } else { 0L } }) | Measure-Object -Sum).Sum)
    # ---- 4 (z). #834 the collections the retention removes are MARKED now, right after the loads -- before any step below
    # derives, prepares or groups them (measured at internal 2026-10-20: the run prepared the context, the CVE rows, the
    # pivots ... of a collection its own retention removed at the end: one collection in three). The same plan and the
    # same guards as the removal (Invoke-SIDataCollectionRetention: the newest kept complete collections (#1218),
    # the published run's and a result waiting for the data sync are never marked); only the rows wait. Never fails the run.
    # #1218 (owner 2026-11-12: "Last 7 runs" / "If a database passes 70% full, SI keeps fewer and warns instead of hitting the
    # limit"): how many complete collections per grain keep their findings THIS run -- decided ONCE here (SI_Data_KeepCollections,
    # one fewer per run while the database is 70 % full or more, never below 2; one warning line then) and used by both marks,
    # the Summary groupings' shown set and the key figures below. Never fails the run.
    $keepSet = if ($script:SIDataKeepCollectionsDefault -ge 2) { [int]$script:SIDataKeepCollectionsDefault } else { 3 }   # owner 2026-11-12: 3 (was 7)
    if ($Settings -and $Settings.PSObject.Properties['KeepCollections'] -and [int]$Settings.KeepCollections -ge 2) { $keepSet = [int]$Settings.KeepCollections }
    $keepNow = $keepSet
    if ($retiredReady -and (Get-Command -Name Resolve-SIDataKeepCollections -ErrorAction SilentlyContinue)) {
        $result['KeepCollections'] = Resolve-SIDataKeepCollections -Invoke $Invoke -Setting $keepSet -DryRun:$DryRun -Log $Log
        if ($result['KeepCollections'] -and [int]$result['KeepCollections'].Keep -ge 2) { $keepNow = [int]$result['KeepCollections'].Keep }
    }
    if (-not $DryRun -and $retiredReady) { $result['CollectionMarks'] = Invoke-SIDataCollectionRetention -Invoke $Invoke -MarkOnly -RowsRemovedBy 'by the pipeline runner''s next wake-ups, in key ranges' -Log $Log -KeepCollections $keepNow }

    & $phase 'retention marks'
    # ---- 4e. what earlier loads stored wrong (#296, #297/#298): report names, duplicate and phantom assets ---------
    # Guarded and idempotent (SI-DataRepair.ps1); a dry run reports only. The days they touched are re-aggregated here;
    # the views, services, departments and counted twins of those collections are derived again by the steps below.
    $repairDays = New-Object System.Collections.Generic.List[string]
    # 3.1.66 S0-6: the report names of earlier loads are a backfill of the idle mode (new loads always carry them)
    if (-not $siOlderInIdle -and (Get-Command -Name Invoke-SIDataReportNameBackfill -ErrorAction SilentlyContinue)) {
        $rb = [long]0
        $result.ReportNames = Invoke-SIDataReportNameBackfill -Invoke $Invoke -DryRun:$DryRun -BatchSize ([ref]$rb) -Log $Log
        if (-not $DryRun) { foreach ($d in @($result.ReportNames.Days)) { if ($d -and -not $repairDays.Contains([string]$d)) { $repairDays.Add([string]$d) } } }
    }
    if ($result.Contains('KeyMapAtLoad') -and $result['KeyMapAtLoad']) { foreach ($d in @($result['KeyMapAtLoad'].Days)) { if ($d -and -not $repairDays.Contains([string]$d)) { $repairDays.Add([string]$d) } } }
    # #1480 step 6 (switch on): the database's clock before this run's merges and the days other repairs touched -- a merge day
    # whose collection's scope rows are all from this run has only what moved counted again (below); any other day in full
    $scopeSince = ''; $preMergeDays = @(); if ($oneModel.On -and -not $DryRun -and (Get-Command -Name Invoke-SIDataFindingDailyScoped -ErrorAction SilentlyContinue)) { $scopeSince = [string](& $Invoke 'SELECT CONVERT(nvarchar(40), SYSUTCDATETIME(), 126)' @{} 'scalar'); $preMergeDays = @($repairDays) }
    # 3.1.66 S0-7b: the older collections already waiting for a rebuild before this run's merges (the merges' own are marked below)
    $siMergeBefore = $null; if ($siOlderInIdle -and -not $DryRun -and (Get-Command -Name Get-SIDataOlderUnbuiltIds -ErrorAction SilentlyContinue)) { $siMergeBefore = Get-SIDataOlderUnbuiltIds -Invoke $Invoke }
    if (Get-Command -Name Invoke-SIDataDuplicateAssetMerge -ErrorAction SilentlyContinue) {
        # #1480 (SI_Data_OneModel on): every merge is also recorded in the key map, in its own transaction; off: as before
        if ($oneModel.On) { $result.Merges = Invoke-SIDataDuplicateAssetMerge -Invoke $Invoke -DryRun:$DryRun -Log $Log -KeyMap -Scoped }
        else { $result.Merges = Invoke-SIDataDuplicateAssetMerge -Invoke $Invoke -DryRun:$DryRun -Log $Log }
        if (-not $DryRun) { foreach ($d in @($result.Merges.Days)) { if ($d -and -not $repairDays.Contains([string]$d)) { $repairDays.Add([string]$d) } } }
    }
    # 3.1.68 part 2 (RUN-WEIGHT-1, review A MED 4): in the newest-only mode only the NEWEST collection's day is counted again here;
    # an older day the merge touched is marked ('daily-pending:<day>', the idle mode's work signal) and counted in idle time, as the
    # merge's rebuild of its older collection is ("Updating" until then)
    if ($siOlderInIdle -and -not $DryRun -and $repairDays.Count -and (Get-Command -Name Set-SIDataIdleFlag -ErrorAction SilentlyContinue)) {
        $siNewestDay = [string](& $Invoke "SET NOCOUNT ON; SELECT TOP (1) CONVERT(nvarchar(10), CAST(c.CollectionTime AS date), 23) FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.Status = N'Complete' ORDER BY c.CollectionTime DESC, c.CollectionId DESC;" @{} 'scalar')
        foreach ($d in @($repairDays.ToArray())) {
            if ([string]$d -eq $siNewestDay) { continue }
            $null = Set-SIDataIdleFlag -Invoke $Invoke -Name ('daily-pending:' + [string]$d)
            [void]$repairDays.Remove([string]$d)
        }
    }
    foreach ($d in $repairDays) { if ($scopeSince -and $preMergeDays -notcontains [string]$d -and (Invoke-SIDataFindingDailyScoped -Invoke $Invoke -Day ([string]$d) -Since $scopeSince -Log $Log)) { continue }; [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Day ([string]$d) -Log $Log) }
    # #1480 (owner 2026-11-28 "Rebuild only what moved") every collection a NEW merge moved findings in that was already built
    # (recorded in sidata.MergeScope; also what a stopped run left): only what moved is rebuilt, or -- when anything but the merge
    # changed since it was built, or a step has no scoped version yet -- the collection is derived again in full by the steps
    # below, as before. Switched off: every such collection in full (the merge records none then).
    # #1480 today's build inputs (SI-DataBuildInputs.ps1), worked out once here -- after the loads and the CIs' tags -- for the
    # "only the merge changed" check and for what this run's collections record at its end
    if ($oneModel.On -and -not $DryRun -and (Get-Command -Name Get-SIDataBuildInputsPrint -ErrorAction SilentlyContinue)) {
        try {
            # the departments read the CIs' tags only when their policy names tags as a source: only those tag names count
            $biTags = $null; $biPolicy = ''
            if ($Responsibility) {
                [string[]]$biTags = @(); if (@($Responsibility.Sources) -contains 'tags') { [string[]]$biTags = @($Responsibility.TagNames | ForEach-Object { [string]$_ }) }
                $biPolicy = ConvertTo-Json -Compress -InputObject ([ordered]@{ Sources = @($Responsibility.Sources | ForEach-Object { [string]$_ }); TagNames = @($Responsibility.TagNames | ForEach-Object { [string]$_ }); DefaultDepartment = [string]$Responsibility.DefaultDepartment })
            }
            $buildInputs = Get-SIDataBuildInputsPrint -Invoke $Invoke -Parts -TagNames $biTags -Policy $biPolicy
        }
        catch { $buildInputs = $null; & $warn ("assets      : the build inputs could not be read ({0}) -- a merge into an older collection derives it again in full this run." -f $_.Exception.Message) }
    }
    if (-not $DryRun -and (Get-Command -Name Invoke-SIDataScopedRederivePending -ErrorAction SilentlyContinue)) {
        # #1480 step 4: the run's department settings for the departments of only what moved (switch on)
        if ($oneModel.On -and (Get-Command -Name Set-SIDataScopedResponsibilitySettings -ErrorAction SilentlyContinue)) { Set-SIDataScopedResponsibilitySettings -Settings $Responsibility }
        $result['ScopedRederive'] = Invoke-SIDataScopedRederivePending -Invoke $Invoke -Log $Log -Full:(-not $oneModel.On) -Current $buildInputs
    }
    # 3.1.66 S0-7 / S0-7b: a merge's rebuild of an OLDER collection is the idle mode's (the newest is rebuilt by this run's steps);
    # until then such a collection keeps its published state and is marked "Updating" (SI-DataSyncIdle.ps1)
    if ($null -ne $siMergeBefore -and (Get-Command -Name Set-SIDataMergeRebuildMarks -ErrorAction SilentlyContinue)) { $result['MergeRebuildMarks'] = Set-SIDataMergeRebuildMarks -Invoke $Invoke -Before $siMergeBefore -Log $Log }

    & $phase 'repairs (report names, duplicate assets)'
    # ---- 4 (y). #855 W10: the newest and the published collection, stored before the lifecycle was stamped, are stamped ONCE
    # and marked to be derived again -- by this run's own steps below (the views' data, the departments, every per-collection
    # aggregate, the context, the summaries, the remediations, the key figures), so every view counts active CIs by default
    # from the first data sync after the update. Bounded to those two collections; never fails the data sync.
    if (Get-Command -Name Invoke-SIDataCiLifecycleRestamp -ErrorAction SilentlyContinue) { $result['LifecycleRestamp'] = Invoke-SIDataCiLifecycleRestamp -Invoke $Invoke -DryRun:$DryRun -Log $Log }
    & $phase 'lifecycle restamp'
    # ---- 4a. the distinct assets of every day loaded before sidata.AssetDaily existed (#295) -----------------------
    # Each such day is recomputed ONCE (its FindingDaily and AssetDaily, and the counted twins where the day has them):
    # until then its trend shows the assets as unknown, never as a sum of per-group counts. Idempotent.
    # the seam answers its rows as ONE array: unrolled here, so each pending day is one item (never the whole answer as one)
    # 3.1.66 S0-6: days loaded before the table existed are a backfill of the idle mode (a load works out its own day's assets)
    $pendAd = @(); if (-not $siOlderInIdle) { $pendAd = @(@(& $Invoke (Get-SIDataAssetDailyPendingSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ }) }
    $result.AssetDays = $pendAd.Count
    if ($pendAd.Count -gt 0) {
        if ($DryRun) { & $info ("assets      : {0} day(s) would get their distinct asset counts; nothing is written." -f $pendAd.Count) }
        else {
            foreach ($p in $pendAd) {
                $counted = [bool]$p['Counted']
                if ($counted) { [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Counted -Day ([string]$p['Day']) -Log $Log) }
                else { [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Day ([string]$p['Day']) -Log $Log) }
            }
            & $ok ("assets      : {0} day(s) got their distinct asset counts (an asset counts once per group, never once per finding group added up)" -f $pendAd.Count)
        }
    }

    & $phase 'asset days'
    # #1478 THE FOLD BEFORE THE AGGREGATES: the newest collection (not derived yet) is folded now, on the six context columns
    # the fold reads -- every aggregate below is then built once on its final rows (Invoke-SIDataFoldEarly). The fold after the
    # prepared context stays (older collections, restores) and moves nothing more of this one.
    if (-not $DryRun) {
        $siEarly = Invoke-SIDataFoldEarly -Invoke $Invoke -Log $Log
        $result['FindingFoldEarly'] = $siEarly
        if ($siEarly.Fold) { & $info ("linked findings: the newest collection folded before its views are built ({0:N0} row(s) moved out)" -f [long]$siEarly.Fold.Moved) }
        elseif ($siEarly.Why) { & $info ("linked findings: the newest collection is folded after its prepared context -- {0}" -f $siEarly.Why) }
        & $phase 'linked findings (before the views)'
    }
    # #1478 THE VIEWS' CHAIN (4b .. 4d (2e)) and the prepared context (4d (3)) as two blocks: run once here, and once more for a
    # collection whose rows the meaning rules (the fold, below) moved -- see there.
    $siViewsChain = {
    # ---- 4b. the collection views' data (#241): columns from DetailJson + per-collection aggregates ---------------
    # Every complete collection without it -- the ones just loaded and, once, every one loaded before the columns
    # existed. A database whose schema predates them is said once and the load is NOT affected.
    $viewsReady = [int](& $Invoke (Get-SIDataViewsSchemaCheckSql) @{} 'scalar')
    $servicesReady = $false
    if ($viewsReady -ne 1) {
        & $warn 'views       : the database does not have the collection views'' columns yet -- run setup\Initialize-SIDataSql.ps1 again to add them; the web app''s collection views stay empty until then.'
    } else {
        # the Services view (#255): only when the database also carries its columns and tables -- said once otherwise
        $servicesReady = ([int](& $Invoke (Get-SIDataServicesSchemaCheckSql) @{} 'scalar')) -eq 1
        if (-not $servicesReady) {
            & $warn 'services    : the database does not have the Services view''s tables yet -- run setup\Initialize-SIDataSql.ps1 again to add them; the Services view stays empty until then.'
        } else {
            # the Pro database's own CMDB (#256): when configured it is THE service source; else the CMDB.csv fallback
            $cmdb = Use-SIDataCmdbServiceSource -Invoke $Invoke
            $result.Cmdb = $cmdb
            if ($cmdb.Used) { & $info ("services    : the CMDB is authoritative ({0}, {1} service(s) in force) -- services come from it" -f $cmdb.ActiveSource, $cmdb.Services) }
            elseif ($cmdb.HasCmdb) { & $info 'services    : the SecurityInsight CMDB holds no service yet -- services come from the CMDB columns Risk Analysis carries' }
        }
        # #590 the finding's fix columns (how to fix, recommended update, affected software): derived only when the database
        # carries them -- an older database is said once and everything else is derived as before
        $fixReady = $false
        if (Get-Command -Name Get-SIDataFixSchemaCheckSql -ErrorAction SilentlyContinue) { $fixReady = ([int](& $Invoke (Get-SIDataFixSchemaCheckSql) @{} 'scalar')) -eq 1 }
        if (-not $fixReady) { & $warn 'fixes       : the database does not have the findings'' fix columns yet -- run setup\Initialize-SIDataSql.ps1 again (the updater does it); the fix of each finding stays in its stored row until then.' }
        $pendRaw = & $Invoke (Get-SIDataUnderivedSql -Services:$servicesReady) @{} 'reader'
        $pending = @(@($pendRaw) | Where-Object { $_ })
        if ($DryRun) {
            & $info ("views       : {0} collection(s) would get their views' data; nothing is written." -f $pending.Count)
        } elseif ($pending.Count -gt 0) {
            $deriveBatch = [long]0
            foreach ($p in $pending) {
                $result.Derived += (Invoke-SIDataDeriveCollection -Invoke $Invoke -CollectionId ([int]$p['CollectionId']) -BatchSize ([ref]$deriveBatch) -Services:$servicesReady -Fix:$fixReady -Log $Log)
            }
            & $ok (Format-SIDataViewsLine -Derived @($result.Derived))
            if ($servicesReady) {
                & $ok ("services    : {0} collection(s) got their service membership ({1} service row(s), sources: {2})" -f @($result.Derived).Count,
                    (@($result.Derived | ForEach-Object { $_.Services }) | Measure-Object -Sum).Sum, ((Get-SIDataServiceSources | ForEach-Object { $_.Name }) -join ', '))
            }
        }
    }

    # #1318 the rows the phase covered: worked out here + stored with their values when Risk Analysis inserted them
    & $phase 'views (derive)' ([long](Get-SIDataViewsRowCounts -Derived @($result.Derived)).Total)
    # ---- 4b (2). the risk score's parts as columns (2026-10-29): the collections stored before the parts were columns get
    # them, newest first, within 20 minutes per run (the rest on the next runs; a stopped collection goes on where it stopped).
    # A new collection got them with its derive above. Never fails the run.
    if (Get-Command -Name Invoke-SIDataRiskPartsBackfill -ErrorAction SilentlyContinue) {
        $result['RiskParts'] = Invoke-SIDataRiskPartsBackfill -Invoke $Invoke -DryRun:$DryRun -BudgetSeconds 1200 -Log $Log
        & $phase 'risk score parts' ([long]$result['RiskParts'].Rows)
    }
    # the same parts on the Risk Analysis Summary rows (written by Risk Analysis before this step, or loaded earlier)
    if (Get-Command -Name Invoke-SIDataSummaryRiskParts -ErrorAction SilentlyContinue) {
        $result['SummaryRiskParts'] = Invoke-SIDataSummaryRiskParts -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    # ---- 4c. asset responsibility (#254): each finding's department, pre-resolved ---------------------------------
    if ($Responsibility -and (Get-Command -Name Invoke-SIDataResponsibility -ErrorAction SilentlyContinue)) {
        if (@($Responsibility.Problems).Count) {
            & $warn ('departments : the responsibility settings are not valid -- nothing is resolved this run: ' + (@($Responsibility.Problems) -join '; '))
        } else {
            $result.Responsibility = Invoke-SIDataResponsibility -Invoke $Invoke -Settings $Responsibility -DryRun:$DryRun -Log $Log
        }
    }

    & $phase 'departments'
    # ---- 4d. exempted findings (#264): every aggregate's counted twin, per collection ------------------------------
    # After the views, the services and the departments: each twin is computed from the same collection as its base, over
    # the findings without an exemption mark. A database without the twins is said once; the rest is not affected.
    if ($viewsReady -eq 1) {
        $exReady = [int](& $Invoke (Get-SIDataExemptedSchemaCheckSql) @{} 'scalar')
        if ($exReady -ne 1) {
            & $warn 'exempted    : the database does not have the counted aggregates yet -- run setup\Initialize-SIDataSql.ps1 again to add them; until then the pages count exempted findings as before.'
        } else {
            $deptReady = $false
            if (Get-Command -Name Get-SIDataResponsibilitySchemaCheckSql -ErrorAction SilentlyContinue) { $deptReady = ([int](& $Invoke (Get-SIDataResponsibilitySchemaCheckSql) @{} 'scalar')) -eq 1 }
            $exPendRaw = & $Invoke (Get-SIDataUnexemptedSql) @{} 'reader'
            $exPending = @(@($exPendRaw) | Where-Object { $_ })
            $result.Exempted = @()
            if ($DryRun) {
                & $info ("exempted    : {0} collection(s) would get their counted aggregates; nothing is written." -f $exPending.Count)
            } elseif ($exPending.Count -gt 0) {
                # #745 (a large customer 2026-10-17, 1,138,554 findings): a counted twin that did not finish failed the whole
                # data sync, so the collection was never shown. The twins are counts the pages also work out themselves
                # (as before the twins existed) -- a collection whose twins fail is said and tried again on the next run.
                foreach ($p in $exPending) {
                    try {
                        $result.Exempted += (Invoke-SIDataExemptedVariants -Invoke $Invoke -Services:$servicesReady -Departments:$deptReady -Log $Log -Collection ([pscustomobject]@{
                            CollectionId = $p['CollectionId']; CollectionTime = $p['CollectionTime']; Derived = $p['Derived']; Resolved = $p['Resolved']; ServicesDerived = $p['ServicesDerived'] }))
                    } catch {
                        & $warn ("exempted    : the counted aggregates of the collection of {0} were not completed this run -- {1}. They are tried again on the next run; until then the pages count exempted findings as before." -f $p['CollectionTime'], $_.Exception.Message)
                        # #904: a part that failed is reported as that part's failure, never only this WARN line
                        $result['ExemptedTwins'] = [pscustomobject]@{ Status = 'failed'; Error = ('the collection of {0}: {1}' -f $p['CollectionTime'], $_.Exception.Message) }
                    }
                }
                & $ok ("exempted    : {0} collection(s) got their counted aggregates (exempted findings left out of the twins; kept in the data)" -f @($result.Exempted | Where-Object { $_.Stamped }).Count)
            }
        }
    }

    & $phase 'exempted (counted twins)'
    # ---- 4d (2). the collections whose view data is written are shown by the collection views from here on --------------
    # (sidata.Collection.ViewsReadyAt, SI-DataViewContext.ps1). After the views' aggregates, the departments and the counted
    # aggregates: until now a collection was listed as soon as its rows were loaded, minutes before any of them. Every
    # complete collection without the mark, so a run that died is finished by the next one.
    if (-not $DryRun -and (Get-Command -Name Set-SIDataViewsReady -ErrorAction SilentlyContinue)) {
        $result['ViewsReady'] = Set-SIDataViewsReady -Invoke $Invoke -Views:($viewsReady -eq 1) -Log $Log
    }

    & $phase 'views ready'
    # ---- 4d (2b). one row per CVE, per collection (sidata.CveSummary + its counted twin), SI-DataViewContext.ps1 -- what
    # Security recommendations > Summary > Vulnerabilities (CVE) pages over (a large customer 2026-10-19: grouping 1.1 million finding rows per
    # request ran past the 90 s limit). After the views' columns (the CVSS and the exploit flag come from the derive), newest
    # collection first, before the prepared context (the longest step). Never fails the data sync.
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataCveSummary -ErrorAction SilentlyContinue)) {
        $result['CveSummary'] = Invoke-SIDataCveSummary -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }

    & $phase 'cve summary'
    # ---- 4d (2c). one row per CI, per collection (sidata.AssetRiskSummary + its counted twin), and the Domain -> Category
    # pairs (sidata.DomainCategory), SI-DataViewContext.ps1 -- what Assets & services > Risk scores / Assets (CIs) at risk page over and what
    # the Security owners page lists (2026-10-19, the same large customer: both read every finding of the collection per
    # request). After the views' columns (the weighted score and the rating come from the derive), newest collection first,
    # before the prepared context. Never fails the data sync.
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataAssetRiskSummary -ErrorAction SilentlyContinue)) {
        $result['AssetRiskSummary'] = Invoke-SIDataAssetRiskSummary -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    & $phase 'asset risk summary'
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataDomainCategory -ErrorAction SilentlyContinue)) {
        $result['DomainCategory'] = Invoke-SIDataDomainCategory -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    & $phase 'domain category'
    # #812: Reports > Outputs' preview counts per collection (sidata.ReportPreviewCount) -- never grouped per page open
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataReportPreview -ErrorAction SilentlyContinue)) {
        $result['ReportPreview'] = Invoke-SIDataReportPreview -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    & $phase 'report preview'
    # ---- 4d (2d). What changed per collection pair (sidata.FindingChange / AssetChange / ChangeCount + counted twins +
    # ChangeState) and the wall board's top tier-0 assets (sidata.Tier0Asset + counted twin + state), SI-DataChanges.ps1 --
    # /Collection/Changes compared every finding of two collections per request, the wall board grouped every finding per
    # refresh (2026-10-19, #812). After the views' columns and the view-data mark (the pair is the listed previous
    # collection), newest collection first, before the prepared context. Never fails the data sync.
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataChanges -ErrorAction SilentlyContinue)) {
        $result['Changes'] = Invoke-SIDataChanges -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    # 3.1.66 S0-7c: the newest pair compared with a collection before it that waits for its rebuild is marked so -- the page says
    # it (SI-DataSyncIdle.ps1); the idle mode compares the pair again once that collection is rebuilt
    if ($siOlderInIdle -and -not $DryRun -and $viewsReady -eq 1 -and (Get-Command -Name Set-SIDataChangesSpanMarks -ErrorAction SilentlyContinue)) { $null = Set-SIDataChangesSpanMarks -Invoke $Invoke -Log $Log }
    & $phase 'changes'
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataTier0 -ErrorAction SilentlyContinue)) {
        $result['Tier0'] = Invoke-SIDataTier0 -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }

    & $phase 'tier 0'
    # ---- 4d (2e). the findings browser's default order (Finding.ImportanceRank) and pivot cells (sidata.FindingPivotCell + its
    # counted twin) and the Weighted risk pivot's cube (sidata.PivotCell), SI-DataPivots.ps1 -- #812: the browser counted and
    # sorted every finding per open, both pivots grouped every finding per request. After the views' columns (the weighted
    # score comes from the derive), newest collection first, before the prepared context. Never fails the data sync.
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataFindingPivots -ErrorAction SilentlyContinue)) {
        $result['FindingPivots'] = Invoke-SIDataFindingPivots -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }

    & $phase 'pivots'
    }
    . $siViewsChain
    # ---- 4d (3). what the views show by default, prepared: each finding's context as columns and one row per CVE / issue
    # (sidata.IssueContext) -- every complete collection without it, newest first (SI-DataViewContext.ps1). After the views'
    # columns (the derive writes the fix columns). Never fails the data sync. #745: AFTER the collection is shown -- the
    # prepared context is the longest part of a large collection's sync, and a collection without it is read by the web app
    # from the finding rows, so it never holds the collection back.
    # #1319 (SCALE-2) THE DATA SYNC WORKS ON WHAT CHANGED (SI_Data_ChangedSet, SI-DataChangedSet.ps1): read ONCE here, used by
    # the prepared context and the findings per CI. On (the default) carries the unchanged findings' results from the published
    # collection with the automatic full builds and the sample check; off = every phase exactly as before.
    $csMode = 'off'
    # #1467 MEASUREMENT ONLY: the view context's statement groups as sub-phases of 'view context' in cfg.StepPhaseTime ('view
    # context: field fill (collection 57)', 'view context: issue rows: keys (collection 57)', 'view context: linked findings',
    # ...) next to the phase's own row, which keeps its meaning and total (these rows are never added up: the readers of the
    # table take its newest time only). A closure with its own references (it is called from inside Invoke-SIDataViewContext).
    $vcWrite = Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue
    $vcLog = $Log; $vcInvoke = $phaseInvoke; $vcDry = [bool]$DryRun
    $vcPhase = {
        param([string]$Name, [double]$Seconds, [long]$Rows = -1)
        & $vcLog 'INFO' ("timing      : view context: {0} -- {1:N1} s{2}" -f $Name, $Seconds, $(if ($Rows -ge 0) { (', {0:N0} row(s)' -f $Rows) } else { '' }))
        if (-not $vcDry -and $vcWrite) { $null = & $vcWrite -Invoke $vcInvoke -Job 'asset-datasync' -Phase ('view context: ' + $Name) -Seconds $Seconds -Rows $Rows }
    }.GetNewClosure()
    $vcSub = [Diagnostics.Stopwatch]::StartNew()
    if (-not $DryRun -and (Get-Command -Name Read-SIDataChangedSetMode -ErrorAction SilentlyContinue)) {
        $csRead = $null
        if (Get-Command -Name Reset-SIDataChangedSetRunState -ErrorAction SilentlyContinue) { Reset-SIDataChangedSetRunState }
        try { $csRead = Read-SIDataChangedSetMode -Invoke $Invoke } catch { $csRead = $null }
        if ($csRead) {
            $csMode = [string]$csRead.Mode
            & $info ("what changed: {0} ({1}) -- {2}" -f $csMode, [string]$csRead.Source, $(switch ($csMode) { 'off' { 'every phase is built in full' } 'shadow' { 'troubleshooting: the Summary groupings are built in full and compared with a build from what changed; the finding views and the findings per CI are always built in full and are no longer compared' } default { 'only the CIs that changed are worked out again for the findings per CI and What changed; the finding views are always built in full' } }))
            # 2026-12-04 (speed batch A item 1): no run makes finding hashes any more -- every leftover goes in idle time (SI-DataSyncIdle.ps1
            # 'old hashes', Clear-SIDataChangedSetLeftovers); the run itself removes none
        }
    }
    if (-not $DryRun) { & $vcPhase 'what changed: mode and old hashes' $vcSub.Elapsed.TotalSeconds -1 }
    $siContextChain = {
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataViewContext -ErrorAction SilentlyContinue)) {
        # moved on purpose 2026-12-04 (datasync speed batch A, item 1, owner-approved): the prepared view columns are ALWAYS the
        # full fill -- no finding hashes, no pairs, no carry. Measured at a large install: the build from what changed spent
        # ~6,000 s on its finding hashes per collection (the hashes were made even when the full fill was chosen) and carried
        # 4 % of the findings; ~86-96 % of the findings change every run. SI_Data_ChangedSet still drives the phases that do not
        # hash findings (the findings per CI's staging by changed CIs, What changed); the findings per CI's work rows are full too.
        # (3.1.82 #1563) the times are read back through the seam they are written with (the settings database)
        $result['ViewContext'] = Invoke-SIDataViewContext -Invoke $Invoke -DryRun:$DryRun -Log $Log -PhaseTime $vcPhase -PhaseInvoke $vcInvoke
    }
    }
    . $siContextChain
    $vcSub.Restart()
    # ---- #1364 THE MEANING RULES (fold) of the recommendation equivalence, on the newest complete collection, once its context is
    # stored (the rules read the affected software) and BEFORE anything is built from it: a finding that restates another finding of
    # its CI (Defender for Cloud "Update openssl" next to that server's openssl CVEs) is MOVED out of sidata.Finding into
    # sidata.FindingEvidence -- one finding everywhere, the other its evidence (SI-DataFindingFold.ps1). Never fails the step.
    if ($viewsReady -eq 1 -and -not $DryRun) {
        try {
            if (-not (Get-Command -Name Invoke-SIDataFindingFold -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataFindingFold.ps1') }
            # #1492 every collection due its fold, newest first, each once (its mark), then the check -- no longer the TOP (1) newest only
            $result['FindingFold'] = Invoke-SIDataFindingFoldPending -Invoke $Invoke -Log $Log
        } catch { & $warn ('linked findings: the meaning rules were not applied this run -- ' + $_.Exception.Message) }
        & $vcPhase 'linked findings' $vcSub.Elapsed.TotalSeconds -1
    }
    # #1478 THE AGGREGATES ON THE FINAL ROWS: the fold needs the prepared context (it reads the affected software and the
    # categories -- SI-DataFindingFold.ps1 Get-SIDataFoldSourceSql, columns the context fills from the document), so it runs
    # after every aggregate the views' chain built from the collection's rows (its views' data, services, departments, counted
    # twins, CVE / CI summaries, Domain -> Category, report preview, What changed, tier-0, pivots) and the prepared context.
    # Measured at internal 2026-11-27: What changed listed 83 findings the fold had moved out. A collection whose rows the fold
    # moved (or moved back) is derived again NOW -- its marks cleared as a merge clears them (SI-DataAssetMerge.ps1), then the
    # same two blocks once more, which build only that collection -- so every aggregate, the summary groups and key figures
    # after it and the finding history are built once more on the rows that are published. Never fails the data sync.
    # The fold's answer: one result (this collection) or one per collection it folded (each with its CollectionId); every
    # collection whose rows moved is marked, then the two blocks once -- their pending reads pick exactly those (and a What
    # changed whose pair is one of them).
    $siRefold = New-Object System.Collections.Generic.List[long]
    # #1492 the fold's answer is Invoke-SIDataFindingFoldPending's (one result per collection in .Results, each with its
    # CollectionId): Get-SIDataFoldRebuildIds gives every collection whose rows it moved out or back
    if (Get-Command -Name Get-SIDataFoldRebuildIds -ErrorAction SilentlyContinue) {
        foreach ($siFc in @(Get-SIDataFoldRebuildIds -FoldResult $result['FindingFold'])) { if (-not $siRefold.Contains([long]$siFc)) { $siRefold.Add([long]$siFc) } }
    }
    if ($siRefold.Count) {
        try {
            Clear-SIDataFoldDeriveMarks -Invoke $Invoke -CollectionIds $siRefold
            & $info ("linked findings: rows moved in {0} collection(s) -- their views, summaries and What changed are built again on their rows now" -f $siRefold.Count)
            $siPhaseFirst = $phase
            $phase = { param([string]$Name, [long]$Rows = -1) & $siPhaseFirst ($Name + ' (again, after the linked findings)') $Rows }   # no closure: the phase block finds the run's clock where it is called
            try { . $siViewsChain; . $siContextChain } finally { $phase = $siPhaseFirst }
            $result['FindingFoldRebuilt'] = $siRefold
        } catch { & $warn ('linked findings: the collections'' views were not built again after the meaning rules -- ' + $_.Exception.Message + '. They are built again on the next run.') }
    }

    & $phase 'view context'
    # ---- 4d (4). #636 THE SUMMARY GROUPINGS of the Detailed findings, per collection (sidata.SummaryGroup + its counted twin,
    # SI-DataSummaryGroups.ps1 -- data-model\summary-groupings.locked.json through THE engine function Invoke-SISummaryGrouping):
    # per recommendation with its affected assets, per asset, tier, Domain > Category > Subcategory, risk rating, department,
    # severity and report -- what the grouped views, the management summary and the status report read instead of the
    # Summary step's rows. After the prepared context (the category and subcategory columns come from there). Never fails
    # the data sync.
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataSummaryGroups -ErrorAction SilentlyContinue)) {
        # #1218: the shown set = the published collection + the newest kept ones at or before it + the newer ones
        # moved on purpose 2026-12-04 (datasync speed batch A, owner-approved): the grouped rows are built by the statement of before
        # (every group, no finding hashes) -- the build from what changed (2026-12-01, -ChangedSet) cost MORE than the full build
        # at a large install (measured: 5,752 s from what changed against 5,207 s in full for ~800k findings; ~90 % of the
        # findings' grouped values move every run, so nearly every group was computed again AND the hashes were made and stored).
        # The same rows either way (SIv3-SummaryGroupsDelta proves the build from what changed equals the full one).
        # (review 1) SI_Data_ChangedSet = shadow (troubleshooting) keeps its compare: built in full and compared with the build
        # from what changed, the full rows kept -- exactly as before; on / off = the statement of before
        if ($csMode -eq 'shadow') { $result['SummaryGroups'] = Invoke-SIDataSummaryGroups -Invoke $Invoke -DryRun:$DryRun -Log $Log -Keep $keepNow -ChangedSet 'shadow' }
        else { $result['SummaryGroups'] = Invoke-SIDataSummaryGroups -Invoke $Invoke -DryRun:$DryRun -Log $Log -Keep $keepNow }
    }

    & $phase 'summary groups'
    # ---- 4d (5). #636 the remediations (one fix applied to many assets: sidata.Remediation / RemediationAsset and each
    # finding's key) and the key figures of the Executive overview and report (sidata.KeyFigure) -- per collection, from
    # the prepared columns, so AFTER the context. Each never fails the data sync (SI-DataRemediation.ps1, SI-DataKeyFigures.ps1).
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataRemediations -ErrorAction SilentlyContinue)) {
        $result['Remediations'] = Invoke-SIDataRemediations -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    & $phase 'remediations'
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataKeyFigures -ErrorAction SilentlyContinue)) {
        # #1218: every kept collection gets its key figures (once each), paced, never one of them left to a later run
        # #1500 MEASUREMENT ONLY: each step and statement group of the key figures as a sub-phase in cfg.StepPhaseTime ('key
        # figures: patches: matrix (collection 57)', ...), next to the phase's own row (never added up, as the view context's)
        $kfPhase = {
            param([string]$Name, [double]$Seconds, [long]$Rows = -1)
            & $vcLog 'INFO' ("timing      : key figures: {0} -- {1:N1} s{2}" -f $Name, $Seconds, $(if ($Rows -ge 0) { (', {0:N0} row(s)' -f $Rows) } else { '' }))
            if (-not $vcDry -and $vcWrite) { $null = & $vcWrite -Invoke $vcInvoke -Job 'asset-datasync' -Phase ('key figures: ' + $Name) -Seconds $Seconds -Rows $Rows }
        }.GetNewClosure()
        $result['KeyFigures'] = Invoke-SIDataKeyFigures -Invoke $Invoke -DryRun:$DryRun -Log $Log -Keep $keepNow -PhaseTime $kfPhase
    }
    # #1355 the Summary groupings of the findings the "Within Accepted Lifecycle" view counts -- AFTER the key figures, which store
    # those findings. Never fails the data sync; a failure is a failure of the Summary groupings part (its step, its words).
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataSummaryGroupsLifecycle -ErrorAction SilentlyContinue)) {
        $sgl = Invoke-SIDataSummaryGroupsLifecycle -Invoke $Invoke -DryRun:$DryRun -Log $Log
        $sgNow = $result['SummaryGroups']
        if ($sgl -and [string]$sgl.Status -eq 'failed' -and -not ($sgNow -and [string]$sgNow.Status -eq 'failed')) {
            $result['SummaryGroups'] = [pscustomobject]@{ Status = 'failed'; Error = ('the "Within Accepted Lifecycle" rows: {0}' -f [string]$sgl.Error) }
        }
    }

    & $phase 'key figures'
    # ---- 4e (b). #448 ONLY CURRENT HOLDS: every stored held collection at or before the newest collection that is in the
    # database now (loaded in this run or before) is closed -- it is loaded, or a newer one is (guard.release.supersede).
    if ($ReleaseStore -and -not $DryRun -and $ReleaseStore.PSObject.Methods['Supersede']) {
        $newestIn = @($plan | Where-Object { $_ -and [string]$_.Action -in @('Load', 'Reload', 'Skip') } | Sort-Object CollectionTime | Select-Object -Last 1)
        if ($newestIn.Count) {
            $supKey = Get-SIDataReleaseKey -CollectionTime $newestIn[0].CollectionTime
            $supText = [string]::Format([Globalization.CultureInfo]::InvariantCulture, 'closed by the current rules: the collection of {0:yyyy-MM-dd HH:mm} UTC (or a newer one) is loaded', $newestIn[0].CollectionTime)
            try {
                $sup = @($ReleaseStore.Supersede($script:SIDataReleaseConnector, 'datasync.collection.held', $supKey, $true, $supText, 'data sync'))
                $result['SupersededHolds'] = $sup.Count
                if ($sup.Count) { & $ok ("holds       : {0} older held collection(s) closed -- {1}" -f $sup.Count, $supText) }
            } catch {
                & $warn ("holds       : the older held collections could not be closed -- {0}. They are tried again on the next run." -f $_.Exception.Message)
                $result['Holds'] = [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
            }
        }
    }

    & $phase 'holds'
    # ---- 4f. the full asset metadata (#301 / #408): SI_AssetProperties_CL -> sidata.AssetMetadata, ONLY when 'full' ---
    # Generic: one row per (CI, source system, record, item), the source object as JSON (arrays stay arrays). Never fails
    # the data sync: a failure here is said, and the findings load is not affected (SI-DataAssetMetadata.ps1).
    if (Get-Command -Name Invoke-SIDataAssetMetadataSync -ErrorAction SilentlyContinue) {
        $amMode = 'security'; if ($Settings.PSObject.Properties['AssetPropertiesMode'] -and [string]$Settings.AssetPropertiesMode) { $amMode = [string]$Settings.AssetPropertiesMode }
        $amDays = 3; if ($Settings.PSObject.Properties['AssetPropertiesRetentionDays'] -and [int]$Settings.AssetPropertiesRetentionDays -ge 1) { $amDays = [int]$Settings.AssetPropertiesRetentionDays }
        $amRead = { Read-SIDataIdentityIndex -ReadOrSkip $readOrSkip -Log $Log }
        try {
            $result['AssetMetadata'] = Invoke-SIDataAssetMetadataSync -Query $Query -Invoke $Invoke -ReadOrSkip $readOrSkip -Mode $amMode -Index $index -ReadIndex $amRead `
                -LookbackDays ([Math]::Max($lookback, $amDays) + 1) -RetentionDays $amDays -Now $Now -DryRun:$DryRun -Log $Log
        } catch {
            & $warn ("metadata    : the full asset metadata was not stored this run -- {0}. It is tried again on the next run; the findings load is not affected." -f $_.Exception.Message)
            $result['AssetMetadata'] = [pscustomobject]@{ Mode = $amMode; Status = 'failed'; Error = $_.Exception.Message }
        }
    }

    & $phase 'asset metadata'
    # ---- 4g. the v3 data model (V3-DATA-MODEL part 2, M5): CIs, their linked objects, the findings per CI and the provider
    # records -> sidata.Ci / CiLink / CiFinding / CiDaily / CiRecord (SI-DataCi.ps1). Never fails the data sync.
    # a data sync started again in the SAME run finds its findings per CI built and shown: they are kept, never replaced again
    # under the pages (SI-DataFindingsFirst.ps1); the collection is marked ready for data out again, as a second build would
    $ffKept = $null
    if ($FindingsFirst -and -not $DryRun) { $ffKept = Read-SIDataFindingsBuilt -Invoke $Invoke -SettingsInvoke $SettingsInvoke -Run ([string]$FindingsFirst.Run) }
    if ($ffKept) {
        $FindingsFirst.CollectionId = [string]$ffKept.CollectionId
        $result['DataModel'] = $ffKept
        & $info ("v3 model    : the findings per CI of this run are stored already ({0:N0} finding(s)) -- kept as they are; the data sync goes on with what is left" -f [long]$ffKept.Findings)
        if ($OnFindingsStored) { try { & $OnFindingsStored 'stored' $result['DataModel'] } catch { & $warn ("data out    : the collection was not marked ready for data out ({0}) -- the data sync sends data out itself" -f $_.Exception.Message) } }
    } elseif (Get-Command -Name Invoke-SIDataCiSync -ErrorAction SilentlyContinue) {
        # the pages read the copy, never the set that is replaced now
        if (-not $DryRun -and (Get-Command -Name Clear-SIDataFindingsShownBeforeReplace -ErrorAction SilentlyContinue)) { Clear-SIDataFindingsShownBeforeReplace -Invoke $Invoke -Log $Log }
        # -LaQuery: the raw reader for its pages (#639) -- $readOrSkip reads a variable named $Query, which inside the page reader
        # would be the page reader's own
        if ($OnFindingsStored) { try { & $OnFindingsStored 'storing' $null } catch { & $warn ("data out    : the data-out lock was not taken ({0}) -- the findings per CI are stored as usual" -f $_.Exception.Message) } }
        if ($csMode -ne 'off') { $result['DataModel'] = Invoke-SIDataCiSync -Invoke $Invoke -ReadOrSkip $readOrSkip -LaQuery $Query -LookbackDays ($lookback + 1) -DryRun:$DryRun -Log $Log -Phase $phase -ChangedSet $csMode }
        else { $result['DataModel'] = Invoke-SIDataCiSync -Invoke $Invoke -ReadOrSkip $readOrSkip -LaQuery $Query -LookbackDays ($lookback + 1) -DryRun:$DryRun -Log $Log -Phase $phase }
        # #1319 what each phase built from what changed, compared and found (Get-SIDataSyncIssues says a difference)
        if ($csMode -ne 'off') {
            $csAll = New-Object System.Collections.Generic.List[object]
            foreach ($src in @($result['ViewContext'], $result['DataModel'])) {
                if ($src -and $src.PSObject.Properties['ChangedSet']) { foreach ($x in @($src.ChangedSet)) { if ($x) { $csAll.Add($x) } } }
            }
            $result['ChangedSet'] = $csAll.ToArray()
        }
        # #1038 (1): the collection is marked ready for data out NOW -- before the CI summary, the column choices, the
        # clean-up, the views and everything after the core -- and the data-out job is started on it
        if ($OnFindingsStored) { try { & $OnFindingsStored 'stored' $result['DataModel'] } catch { & $warn ("data out    : the collection was not marked ready for data out ({0}) -- the data sync sends data out itself" -f $_.Exception.Message) } }
    }
    & $phase 'findings per CI (v3 model)' ([long]$(if ($result['DataModel'] -and $result['DataModel'].PSObject.Properties['Findings']) { $result['DataModel'].Findings } else { -1 }))
    # ---- 4g (2). #812: the CI findings' summary (sidata.CiFindingSummary) under the collection sidata.CiFinding holds -- after
    # the CI build, what Assets (CIs) > Findings per finding key pages over (never a GROUP BY over every CI finding per request).
    # Never fails the data sync.
    if (Get-Command -Name Invoke-SIDataCiFindingSummary -ErrorAction SilentlyContinue) {
        $result['CiFindingSummary'] = Invoke-SIDataCiFindingSummary -Invoke $Invoke -DryRun:$DryRun -Log $Log
    }
    & $phase 'CI findings summary'
    # ---- THE FINDINGS ARE SHOWN NOW (SI_Data_ShowFindingsFirst): what the pages read of this run is stored -- only when the
    # findings per CI are the newest collection's, whole; else the run is shown at its data sync's end, as before.
    if ($FindingsFirst -and -not $DryRun -and $viewsReady -eq 1) {
        try {
            $ffWas = $result['DataModel']
            if (-not $ffKept -and $ffWas -and $ffWas.PSObject.Properties['Status'] -and [string]$ffWas.Status -eq 'ok') {
                $ffCid = Get-SIDataFindingsStored -Invoke $Invoke
                if ($ffCid -and (Save-SIDataFindingsBuilt -SettingsInvoke $SettingsInvoke -Run ([string]$FindingsFirst.Run) -CollectionId $ffCid -DataModel $ffWas)) { $FindingsFirst.CollectionId = $ffCid }
            }
            if ([string]$FindingsFirst.CollectionId) { & $FindingsFirst.OnReady $result $phase }
            else { & $info 'shown data  : the findings per CI are not the newest collection''s, whole -- this run is shown when its data sync ends' }
        } catch { & $warn ("shown data  : the findings could not be shown before the tasks ({0}) -- this run is shown when its data sync ends" -f $_.Exception.Message) }
    }
    # ---- 4g (2b). the remediation tasks per CI (sidata.RemediationTask / RemediationTaskFinding, SI-DataRemediationTask.ps1):
    # the newest collection's tasks, AFTER the findings per CI and their lifecycle (a task closes only on what the lifecycle
    # knows). Additive to the Remediations of 4d (5), which are unchanged. Never fails the data sync.
    if ($viewsReady -eq 1 -and (Get-Command -Name Invoke-SIDataRemediationTasks -ErrorAction SilentlyContinue)) {
        # #1524 the step says where it is on Operations > Jobs (a plain block: it runs inside the step, which finds $phaseInvoke and
        # Write-SIStepProgress by scope); best effort
        $rtProgress = { param($ph, $d, $t) if (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue) { $null = Write-SIStepProgress -Invoke $phaseInvoke -Job 'asset-datasync' -Phase $ph -Done $d -Total $t -Force } }
        $result['RemediationTasks'] = Invoke-SIDataRemediationTasks -Invoke $Invoke -DryRun:$DryRun -Log $Log -OnProgress $rtProgress -ChangedSet $csMode
    }
    & $phase 'remediation tasks'
    # ---- 4g (2c). #1332 / #1334 THE FINDING HISTORY MODEL (SI_Data_HistoryModel, SI-DataHistory.ps1; OFF by default since 3.1.69, on = a support-only opt-in): after the
    # LAST writer of the collection's rows, every kept complete collection is also recorded as states + a narrow membership
    # (the oldest first -- an existing install's migration is this same loop, resumable), compared row for row with the stored
    # rows and What changed checked from its change set. A difference is a WARNING (the fix request); the stored rows and the
    # full builds are what is published. Off = nothing of it runs. Never fails the data sync.
    # #1480 the collections this run built record the build inputs they were built with (a later merge into one of them rebuilds
    # only what moved only when today's inputs print the same)
    if ($buildSince -and $buildInputs -and (Get-Command -Name Set-SIDataCollectionBuildInputs -ErrorAction SilentlyContinue)) {
        $result['BuildInputs'] = Set-SIDataCollectionBuildInputs -Invoke $Invoke -Since $buildSince -Current $buildInputs -Log $Log
    }
    if ($viewsReady -eq 1 -and -not $DryRun -and (Get-Command -Name Read-SIDataHistoryMode -ErrorAction SilentlyContinue)) {
        $hmRead = $null
        try { $hmRead = Read-SIDataHistoryMode -Invoke $Invoke } catch { $hmRead = $null }
        if ($hmRead) {
            & $info ("history     : {0} ({1}){2}" -f [string]$hmRead.Mode, [string]$hmRead.Source, $(if ([string]$hmRead.Mode -eq 'off') { ' -- not written' } else { ' -- the newest collection recorded as finding states and reconciled with its stored rows when written (counts and checksums); the history keeps the newest + 2 complete collections' }))
            # #1445 the history step says where it is on Operations > Jobs (which collection, writing / comparing, ranges and findings
            # done) -- the step paces these itself (start / end of each part, at most every 15 s between); best effort. A plain block
            # (no closure): it runs inside the step, which finds $phaseInvoke and Write-SIStepProgress (loaded in this function) by scope
            $histProgress = { param($ph, $d, $t) if (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue) { $null = Write-SIStepProgress -Invoke $phaseInvoke -Job 'asset-datasync' -Phase $ph -Done $d -Total $t -Force } }
            # #1481 the ONE switch (SI_Data_OneModel), read once for the history step and its serving: on = the sample compare and no
            # every-run readers' compare; off = the full compare and the readers' compare, as before
            # (3.1.69: with the history off nothing more is read for it -- the switch, the partitions)
            $histOne = $null; if ([string]$hmRead.Mode -ne 'off' -and (Get-Command -Name Resolve-SIDataHistoryOneModel -ErrorAction SilentlyContinue)) { $histOne = Resolve-SIDataHistoryOneModel -Invoke $Invoke; if (Get-Command -Name Get-SIDataOneModelText -ErrorAction SilentlyContinue) { & $info ("history     : {0}" -f (Get-SIDataOneModelText $histOne)) } }
            # speed lane D2: when the history leaves by partition, the index build job's idle window runs its migration (the oldest-first
            # loop, resumable) -- the data sync then does only the NEWEST collection and its change-set pair (and the change-set checks
            # of older collections that are current); the fill and the rewrite of the other older collections follow in idle time,
            # read from their stored rows until then. Otherwise (no partitions, or SI_Data_RetireByPartition off: no idle window
            # writes the history) every collection, as before.
            $histPart = 'all'
            if ([string]$hmRead.Mode -ne 'off' -and (Get-Command -Name Test-SIDataHistoryOnPartitions -ErrorAction SilentlyContinue) -and (Get-Command -Name Invoke-SIDataHistory).Parameters.ContainsKey('Part')) {
                try { if (Test-SIDataHistoryOnPartitions -Invoke $Invoke) { $histPart = 'newest' } } catch { $histPart = 'all' }
            }
            # 3.1.66 S0-6: the data sync's idle mode writes the older collections' history (Invoke-SIDataHistory -OutsideRun, the same
            # oldest-first loop) -- the run always does only the newest collection and its pair
            if ($siOlderInIdle -and (Get-Command -Name Invoke-SIDataHistory).Parameters.ContainsKey('Part')) { $histPart = 'newest' }
            # 3.1.67 HIST-NEWEST-1 (owner 2026-12-01, RUN-WEIGHT-1): THE RUN WRITES THE NEWEST COLLECTION ONLY, always -- nothing of
            # an older collection is written, compared or checked in a run (an older one not current is read from its stored rows)
            if ((Get-Command -Name Invoke-SIDataHistory).Parameters.ContainsKey('Part')) { $histPart = 'newest' }
            # 2026-11-30 (3.1.63) THE HISTORY NEVER HOLDS THE RUN: its compare hashes every column of every finding, and on a small
            # database (S2: 446k page reads per compare range; another install: 260 of 135,068 findings in 21 h) the newest
            # collection's compare crawled for hours while the customer got no data. The step now gets as long as the data sync
            # has taken so far (at least 10 minutes) -- measured, not a fixed cap -- and then stops the way it already stops at a
            # window's end: the stored rows and the full builds are what is shown and sent, nothing unverified is served, and the
            # write / compare goes on from where it stopped (the idle window, or the next run).
            # (said only when the history is written at all; where the rest goes on depends on who writes the older collections:
            # -Part newest = the idle window and the next run, -Part all = the next run only)
            $histDeadline = $null
            if ([string]$hmRead.Mode -ne 'off') {
                if ((Get-Command -Name Invoke-SIDataHistory).Parameters.ContainsKey('DeadlineUtc')) {
                    $histDeadline = [datetime]::UtcNow.AddSeconds([Math]::Max(600.0, [double]$syncClock.Elapsed.TotalSeconds))
                    & $info ("history     : the finding history may take until {0:HH:mm} UTC this run (as long as the data sync so far){1}" -f $histDeadline, $(if ($histPart -eq 'newest') { ' -- only the newest collection is written and checked; if it is not done by then it goes on in idle time or on the next run' } else { '; what is left goes on on the next run' }))
                }
                $result['History'] = Invoke-SIDataHistory -Invoke $Invoke -Mode ([string]$hmRead.Mode) -Log $Log -OnProgress $histProgress -OneModel $histOne -Part $histPart -DeadlineUtc $histDeadline
                # 3.1.66 S0-6: older collections left to idle time -- the idle mode's work signal says so (SI-DataSyncIdle.ps1)
                # 3.1.67 HIST-NEWEST-1 (review B M3): the run always writes the newest only, so the signal is raised whenever older
                # collections were left (whatever the newest-only switch) -- and while histories beyond the newest + 2 (or incomplete)
                # are left to retire: the idle mode removes them continuously until done (owner "how can we start cleanup that runs all night")
                if ($result['History'] -and ([int]$result['History'].Deferred -gt 0 -or [string]$result['History'].Status -eq 'progress' -or ($result['History'].PSObject.Properties['RetireLeft'] -and [int]$result['History'].RetireLeft -gt 0)) -and (Get-Command -Name Set-SIDataIdleFlag -ErrorAction SilentlyContinue)) { $null = Set-SIDataIdleFlag -Invoke $Invoke -Name 'idle:history' }
            }
            # #1332 the readers on the history: a collection is read from its history only once what every reader returns was
            # compared the same (SI-DataHistoryServe.ps1); any difference = its readers read the stored rows + a warning
            if ([string]$hmRead.Mode -ne 'off' -and (Get-Command -Name Invoke-SIDataHistoryServe -ErrorAction SilentlyContinue)) { $result['HistoryServe'] = Invoke-SIDataHistoryServe -Invoke $Invoke -Mode ([string]$hmRead.Mode) -Log $Log -OneModel $histOne }
            # 3.1.69 THE HISTORY OFF (the default, owner 2026-12-02 "turn off then as default"): nothing of the history is written,
            # compared or retired in the run -- only ONE bounded UPDATE of the run rows: no collection is served from its history
            # any more (every HistoryRun.Serves = 0), so every reader reads the stored rows. The history an earlier release left
            # is removed by the idle mode in small paced batches (its work signal raised when any is left); never in the run.
            if ([string]$hmRead.Mode -eq 'off' -and (Get-Command -Name Get-SIDataHistoryServesOffSql -ErrorAction SilentlyContinue)) {
                try {
                    $hsOff = [int](& $Invoke (Get-SIDataHistoryServesOffSql) @{} 'scalar')
                    $result['HistoryServe'] = [pscustomobject]@{ Status = 'off'; ServedOff = $hsOff }
                    if ($hsOff -gt 0) { & $info ("history     : off -- {0} collection(s) are no longer read from the finding history; every page reads the stored findings" -f $hsOff) }
                    $hsLeft = [string](& $Invoke "SET NOCOUNT ON; SELECT CASE WHEN OBJECT_ID(N'sidata.HistoryRun') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.HistoryRun) THEN 1 ELSE 0 END;" @{} 'scalar')
                    if ($hsLeft -eq '1' -and (Get-Command -Name Set-SIDataIdleFlag -ErrorAction SilentlyContinue)) {
                        $null = Set-SIDataIdleFlag -Invoke $Invoke -Name 'idle:history'
                        & $info 'history     : off -- the finding history kept by an earlier release is removed in idle time, in small batches (the run does not wait for it)'
                    }
                } catch { & $Log 'WARN' ("history     : the finding history could not be switched off for the readers this run ({0}) -- the next run tries again" -f $_.Exception.Message) }
            }
        }
    }
    & $phase 'finding history'
    # 2026-10-25 this run's narrow findings (SI-DataFindingNarrow.ps1) are emptied once the last step that reads them is done
    # #904: a narrow fill that FAILED this run is a part that failed (taken before the run's state is emptied)
    if (Get-Command -Name Get-SIDataFindingNarrowState -ErrorAction SilentlyContinue) { $result['Narrow'] = Get-SIDataFindingNarrowState }
    if (-not $DryRun -and (Get-Command -Name Clear-SIDataFindingNarrow -ErrorAction SilentlyContinue)) { Clear-SIDataFindingNarrow -Invoke $Invoke -Log $Log; & $phase 'narrow findings emptied' }
    # ---- 4g (3). the column chooser's lists (sidata.ColumnChoice, SI-DataPageLists.ps1): the CI fields, identifier types,
    # source properties and finding fields the data views offer as extra columns -- after the CI build and the full asset
    # metadata (they are read from both); written again only when the data they are read from moved. The web app reads them
    # instead of sampling the data on a page open. Never fails the data sync.
    # (a part with a mark for this run and collection ended well before the data sync was started again: Test-SIDataSyncPartDone;
    # $FindingsFirst $null = no mark is read or written)
    $ffDone = { param([string]$Part) [bool]($FindingsFirst -and -not $DryRun -and (Test-SIDataSyncPartDone -Invoke $Invoke -First $FindingsFirst -Part $Part)) }
    $ffMark = { param([string]$Part) if ($FindingsFirst -and -not $DryRun) { Set-SIDataSyncPartDone -Invoke $Invoke -First $FindingsFirst -Part $Part } }
    if ((& $ffDone 'column choices')) { & $info 'columns     : done earlier in this run' }
    elseif (Get-Command -Name Invoke-SIDataColumnChoices -ErrorAction SilentlyContinue) {
        $result['ColumnChoices'] = Invoke-SIDataColumnChoices -Invoke $Invoke -DryRun:$DryRun -Log $Log
        if ($result['ColumnChoices'] -and $result['ColumnChoices'].PSObject.Properties['Status'] -and [string]$result['ColumnChoices'].Status -eq 'ok') { & $ffMark 'column choices' }
    }

    & $phase 'column choices'
    if (-not $DryRun) {
        # ---- 5. close-loop statistics ----------------------------------------------------------------------------
        # 3.1.68 part 2 (RUN-WEIGHT-1): only the days from the earliest day a new event came in for (its mark); every day only when
        # the mark is missing -- the same rows as the full statement (Get-SIDataVulnLifecycleIncrementalSql; SIv3-RunNewestOnly)
        $ffLc = & $ffDone 'close-loop statistics'
        $n = 0
        if (-not $ffLc) { $n = [int](& $Invoke (Get-SIDataVulnLifecycleIncrementalSql) @{ Full = '0' } 'scalar') }
        $result.Lifecycle = $n
        if ($ffLc) { & $info 'lifecycle   : the close-loop statistics were done earlier in this run' }
        elseif ($n -lt 0) { & $info 'lifecycle   : the vulnerability close-loop is not installed in this database -- no lifecycle statistics.' }
        else { & $ok ("lifecycle   : {0} day(s) of opened / closed / reopened statistics recomputed" -f $n) }
        # the open items by severity and asset tier, both variants (sidata.VulnOpenCount, SI-DataPageLists.ps1) -- what
        # Vulnerabilities over time shows as "open now"; never fails the data sync
        if (-not $ffLc -and $n -ge 0 -and (Get-Command -Name Invoke-SIDataVulnOpenCounts -ErrorAction SilentlyContinue)) {
            $result['VulnOpenCounts'] = Invoke-SIDataVulnOpenCounts -Invoke $Invoke -Log $Log
        }
        if (-not $ffLc -and ($n -lt 0 -or -not $result['VulnOpenCounts'] -or -not $result['VulnOpenCounts'].PSObject.Properties['Status'] -or [string]$result['VulnOpenCounts'].Status -ne 'failed')) { & $ffMark 'close-loop statistics' }

        & $phase 'close-loop statistics'
        # ---- 6. retention ----------------------------------------------------------------------------------------
        # 3.1.68 part 2 (RUN-WEIGHT-1, owner "remove all the code that touches old collections"): the removal of collections past
        # the retention days (and of what no collection refers to any more) is the data sync's IDLE MODE's work ('retention')
        if ($siOlderInIdle) {
            # the idle mode's work signal: the earlier collections' clean-up and backfills wait for it (SI-DataSyncIdle.ps1 CleanupFlag)
            if (Get-Command -Name Set-SIDataIdleFlag -ErrorAction SilentlyContinue) { $null = Set-SIDataIdleFlag -Invoke $Invoke -Name 'idle:cleanup' }
            $result.Retention = [pscustomobject]@{ Cutoff = (Get-SIDataRetentionCutoff -RetentionDays ([int]$Settings.RetentionDays) -Now $Now); Collections = 0; Findings = 0L; Recommendations = 0L; Runs = 0L; Assets = 0L; Identifiers = 0L; Tags = 0L; Evidence = 0L; InIdle = $true }
            & $info ("retention   : {0} day(s) -- collections past it are removed in idle time" -f $Settings.RetentionDays)
        } else {
            $ret = Invoke-SIDataRetention -Invoke $Invoke -RetentionDays ([int]$Settings.RetentionDays) -LookbackDays $lookback -Now $Now
            $result.Retention = $ret
            & $ok ("retention   : {0} day(s) -- removed {1} collection(s) ({2} finding row(s), {3} recommendation row(s)), {4} run(s), {5} asset(s) not seen since {6:yyyy-MM-dd}" -f `
                $Settings.RetentionDays, $ret.Collections, $ret.Findings, $ret.Recommendations, $ret.Runs, $ret.Assets, $ret.Cutoff)
            # 3.1.83: SQL Server refused a delete beside an index build paused between two idle windows -- the rows stay
            if ($ret.PSObject.Properties['Paused'] -and $ret.Paused) { & $info ("retention   : the removal stopped beside {0} -- the rows past retention stay and the next data sync goes on with them" -f $ret.Paused) }
            foreach ($pk in @(@(if ($ret.PSObject.Properties['PausedKinds']) { $ret.PausedKinds }) | Where-Object { $_ })) { & $info ('retention   : ' + (Get-SIDataPausedKindLine -Kind $pk)) }
            foreach ($nr in @(@(if ($ret.PSObject.Properties['NotRemoved']) { $ret.NotRemoved }) | Where-Object { $_ })) { & $warn ([string]::Format([Globalization.CultureInfo]::InvariantCulture, "retention   : collection {0} of {1:yyyy-MM-dd HH:mm} UTC could not be removed ({2}) -- it stays, the others are removed; the next pass tries it again", $nr.CollectionId, $nr.CollectionTime, $nr.Why)) }
            # (scoped review) a load that waits beside a paused index build is never removed as a stale load -- named once it is older than the look-back
            foreach ($dk in @(@(if ($ret.PSObject.Properties['DeferredKept']) { $ret.DeferredKept }) | Where-Object { $_ })) { & $warn ([string]::Format([Globalization.CultureInfo]::InvariantCulture, "retention   : the collection of {0:yyyy-MM-dd HH:mm} UTC has waited since {1} for a removal beside a paused index build -- older than the look-back, it is KEPT until it is loaded or removed by hand", $dk.CollectionTime, $dk.Since)) }
        }

        & $phase 'retention'
        # ---- 6a. #717 / #1218 the collections' own retention: per grain the newest $keepNow complete collections are kept
        # (SI_Data_KeepCollections, decided once above); the rows of older ones, and of collections a stopped run left
        # 'Loading', are removed. Never fails the run.
        # #834 (measured at internal 2026-10-20, a small database: 26.3 min, most of it the pacing waiting on the database
        # this very sync had saturated): started by the pipeline, the sync only marks; the pipeline runner's wake-ups remove
        # the rows once the run has ended, while no run is running (Invoke-SIDataStoppedRunCleanup).
        # #1037 (owner 2026-11-01: "servicenow is most critical" / "cleanup is low prio"; a sync started by hand to resend to
        # ServiceNow spent ~4 h removing old collections here, before its data out): started by hand or on its own schedule
        # too, the sync ONLY MARKS -- the data out never waits on a removal, however the sync is started. The rows go the
        # same way as a pipeline-started sync's: the pipeline runner's wake-ups finish the marked collections in key ranges
        # inside their time budget -- during a run (#1063) paced by the database's load and giving way to the data sync and a data out, when idle as before -- in both
        # pipeline and schedules mode. A marked collection is never derived, prepared or shown again, so no reader is left on it.
        if ($retiredReady -and (& $ffDone 'collection retention')) { & $info 'retention   : the older collections were marked earlier in this run' }
        elseif ($retiredReady) {
            $byPipeline = Test-SIDataRunByPipeline -Invoke $SettingsInvoke
            $rowsBy = if ($byPipeline) { 'by the pipeline runner''s wake-ups, in key ranges, once this run is over -- during a later run paced by the database''s load, giving way to the data sync and a data out; with nothing going as fast as the load allows' }
                      else { 'by the pipeline runner''s next wake-ups, in key ranges -- after this data sync has sent its data out' }
            $result['CollectionRetention'] = Invoke-SIDataCollectionRetention -Invoke $Invoke -MarkOnly -RowsRemovedBy $rowsBy -Log $Log -KeepCollections $keepNow
            if (-not ($result['CollectionRetention'] -and [string]$result['CollectionRetention'].Status -eq 'failed')) { & $ffMark 'collection retention' }
        }
    }
    & $phase 'collection retention'
    if ($DryRun -and $retiredReady) { $result['CollectionRetention'] = Invoke-SIDataCollectionRetention -Invoke $Invoke -DryRun -Log $Log -KeepCollections $keepNow }
    # ---- 6c. #717 how full the database is (its used share of its maximum size); above 70 % the run says so. Never fails.
    # #1218: when the keep count already said how full it is (one warning line), the reading is taken without a second line
    $fillLog = $Log
    if ($result['KeepCollections'] -and $result['KeepCollections'].Full) { $fillLog = { param($l, $m) } }
    $result['DatabaseFill'] = Get-SIDataFill -Invoke $Invoke -Log $fillLog
    if (-not $DryRun) {

        & $phase 'database fill'
        # ---- 6b. the full asset metadata's own retention (#301; SI_AssetProperties_RetentionDays, default 3) ------
        $apDays = 3
        if ($Settings.PSObject.Properties['AssetPropertiesRetentionDays'] -and [int]$Settings.AssetPropertiesRetentionDays -ge 1) { $apDays = [int]$Settings.AssetPropertiesRetentionDays }
        # 3.1.68 part 2 (RUN-WEIGHT-1): a read of every asset's stored metadata -- the data sync's idle mode does it ('asset metadata retention')
        if ($siOlderInIdle) {
            & $info ("asset data  : full asset metadata older than {0} day(s) is removed in idle time" -f $apDays)
        } else {
            $apr = Invoke-SIDataAssetPropertiesPrune -Invoke $Invoke -RetentionDays $apDays -Now $Now
            $result['AssetPropertiesPrune'] = $apr
            & $ok ("asset data  : full asset metadata older than {0} day(s) removed -- {1} stored object(s), {2} older asset bag(s) (collected before {3:yyyy-MM-dd HH:mm} UTC)" -f $apr.RetentionDays, $apr.MetadataRows, $apr.Assets, $apr.Cutoff)
            # 3.1.83 review round 2: SQL Server refused a removal beside an index build paused between two idle windows -- the rows stay
            if ($apr.PSObject.Properties['Paused'] -and $apr.Paused) { & $info ("asset data  : the removal stopped beside {0} -- the metadata past retention stays and the next data sync goes on with it" -f $apr.Paused) }
        }

        & $phase 'asset metadata retention'
        # ---- 6d. #1372 (owner 2026-11-25: "Refresh stats in the run") the statistics of the tables this data sync rewrote,
        # refreshed BEFORE the views' mark moves the pages to the new rows -- so the first page read never sets off the
        # database's own refresh of a large table (engine\_shared\data-sql\SI-DataStatistics.ps1). A tenth of the data sync's
        # own time as its budget; what is left goes to the refresh after the run. Never fails the data sync.
        try {
            if (-not (Get-Command -Name Invoke-SIDataStatisticsRefreshRewritten -ErrorAction SilentlyContinue)) {
                $stf = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'data-sql', 'SI-DataStatistics.ps1')
                if (Test-Path -LiteralPath $stf) { . $stf }
            }
            if (Get-Command -Name Invoke-SIDataStatisticsRefreshRewritten -ErrorAction SilentlyContinue) {
                # (3.1.85: -RecordInvoke -- a failure it warns of is recorded for the heartbeat's Database.statsRefreshFailed)
                $result['Statistics'] = Invoke-SIDataStatisticsRefreshRewritten -Invoke $Invoke -SyncSeconds $syncClock.Elapsed.TotalSeconds -Log $Log -RecordInvoke $SettingsInvoke
            }
        } catch { & $Log 'WARN' ('statistics   : the tables this data sync rewrote were not refreshed ({0}) -- the refresh after the run does it; the data is not affected' -f $_.Exception.Message) }
        & $phase 'statistics (rewritten tables)' ([long]$(if ($result['Statistics']) { $result['Statistics'].Refreshed } else { -1 }))
        # ---- 7. the views' data mark: what the web app's result caches of the data views are kept under -- last, so a
        # page read under the new mark sees everything this run stored (SI-DataViewContext.ps1). Never fails the data sync.
        if (Get-Command -Name Set-SIDataViewVersion -ErrorAction SilentlyContinue) { $result['ViewVersion'] = Set-SIDataViewVersion -Invoke $Invoke -Log $Log }
        # the mark takes "a data sync is running" away with it; when the mark could not be set, it is taken away here
        if ((Get-Command -Name Clear-SIDataSyncRunning -ErrorAction SilentlyContinue) -and -not ($result['ViewVersion'] -and [string]$result['ViewVersion'].Status -eq 'ok')) {
            $null = Clear-SIDataSyncRunning -Invoke $Invoke -Log $Log
        }
    }
    & $phase 'views mark'
    # the SQL pacing's waits and the database's peak over the whole step: once, at its end (RUN-WEIGHT-1, 3.1.66)
    $result['StepLoad'] = Write-SIDataSyncStepLoad -Invoke $Invoke -PhaseInvoke $phaseInvoke -Seconds $syncClock.Elapsed.TotalSeconds -DryRun:([bool]$DryRun) -Log $Log
    # 3.1.66: the build scope back to 'all' for whatever runs after the core in this process
    if ($siOlderInIdle) { Set-SIDataBuildScope -Scope 'all' }
    [pscustomobject]$result
}

function Write-SIDataSyncStepLoad {
    <#
        The data sync's load, ONCE at the end of the step (moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' /
        'if they block time' (RUN-WEIGHT-1) -- until 3.1.65 every phase read it):
          * the seconds the SQL pacing waited in this process (Get-SISqlPacingSummary, in memory): one row 'data sync: paused'
            and one line -- the sum the per-phase rows '<phase>: paused' gave;
          * the database's peak data read and log write over the whole step (Write-SIStepPhaseDbPeak, ONE read): the rows
            'data sync: peak data read %' / 'data sync: peak log write %' and one line.
        -Invoke: the data seam (the pacer's key and the peak's read); -PhaseInvoke: the phase rows' seam. -DryRun writes nothing.
        Measurement only: NEVER throws, never fails the sync. Returns @{ PausedSeconds; Peak }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$PhaseInvoke, [double]$Seconds = 0, [switch]$DryRun, [scriptblock]$Log)
    $out = [pscustomobject]@{ PausedSeconds = 0.0; Peak = $null }
    try {
        if (-not $PhaseInvoke) { $PhaseInvoke = $Invoke }
        if (-not $Log) { $Log = { param($l, $m) } }
        if (Get-Command -Name Get-SISqlPacingSummary -ErrorAction SilentlyContinue) { try { $out.PausedSeconds = [double](Get-SISqlPacingSummary -Invoke $Invoke).PausedSeconds } catch { $out.PausedSeconds = 0.0 } }
        if ($out.PausedSeconds -gt 0) {
            & $Log 'INFO' ("timing      : data sync -- of it {0:N1} s waited by the SQL pacing (the database was saturated)" -f $out.PausedSeconds)
            if (-not $DryRun -and (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue)) { $null = Write-SIStepPhase -Invoke $PhaseInvoke -Job 'asset-datasync' -Phase 'data sync: paused' -Seconds $out.PausedSeconds }
        }
        if (-not $DryRun -and (Get-Command -Name Write-SIStepPhaseDbPeak -ErrorAction SilentlyContinue)) {
            $out.Peak = Write-SIStepPhaseDbPeak -Invoke $PhaseInvoke -Read $Invoke -Job 'asset-datasync' -Phase 'data sync' -Seconds $Seconds -Log $Log
            $pkText = Format-SIStepPhasePeakText -Peak $out.Peak
            if ($pkText) { & $Log 'INFO' ("timing      : data sync -- {0}" -f $pkText) }
        }
    } catch { }
    $out
}

# =====================================================================================================================
#  RELEASING A HELD COLLECTION ONCE (operator 2026-10-05: "how can i release these guards").
#  A collection is HELD when the Risk Analysis run that produced it is not shown complete (working rule 4: partial data is
#  never stored as a collection). Every held collection is stored as a RELEASE CANDIDATE in cfg.GuardRelease (connector
#  'datasync/detailed', kind 'collection', run id = the collection time) -- the same table and states as the vulnerability
#  connector's held closes: held -> released (an Admin, ONCE, with a reason, audited) -> applied | expired (7 days).
#  The next data sync LOADS a released collection once and MARKS IT PARTIAL (sidata.CollectionPartial: the reason, who,
#  when); the web app shows a "partial" badge wherever it is used. A collection whose rows lack their key columns
#  (Refuse) is never loaded, released or not -- data that cannot be placed in a day is not a day.
# =====================================================================================================================
$script:SIDataReleaseConnector = 'datasync/detailed'

# =====================================================================================================================
#  THE DATA SYNC OF A RUN THAT IS NOT COMPLETE (owner 2026-10-12 / 13: one failed step must not cost the customer the rest
#  of the run; and: the rules towards ServiceNow and a CMDB are never compromised by it).
#  When a step of the pipeline failed (the CI build, Risk Analysis), the pipeline still starts the data sync and says so
#  in the step's own record (cfg.FlowStepRun.RetryReason: "... on what is stored ..." -- engine\_shared\SI-Pipeline.ps1,
#  $script:SIPipelineStoredMark). The data sync then does what it always does with what is stored -- it loads only WHOLE
#  collections whose run is shown complete, keys every asset by the ledger's id or its own asset id (never a provisional
#  id) and closes no finding on a collection that is not complete -- and it SENDS NOTHING TO AN OUTPUT (data out: the
#  ServiceNow import set, the Excel files): no writer acts on a run that is not complete. When it cannot be told whether
#  the run is complete, the outputs are held too (they send only what changed, so the next complete run sends it).
# =====================================================================================================================
$script:SIDataStoredMark = 'on what is stored'

function Get-SIDataRunOnStoredSql {
    <# One guarded statement over the settings database: the reason the pipeline gave when it started this job after a
       failed step ('' = it did not: a complete run, a run on the job's own schedule, or a run started by hand). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL OR OBJECT_ID(N'cfg.FlowRun') IS NULL OR COL_LENGTH(N'cfg.FlowStepRun', N'RetryReason') IS NULL SELECT CAST(N'' AS NVARCHAR(1000));
ELSE SELECT ISNULL((SELECT TOP (1) s.RetryReason FROM cfg.FlowStepRun AS s JOIN cfg.FlowRun AS r ON r.FlowRunId = s.FlowRunId
                     WHERE s.Job = @Job AND s.State IN (N'Starting', N'Running') AND r.State = N'Running' AND s.RetryReason LIKE @Mark
                     ORDER BY r.StartedUtc DESC), N'');
'@
}

function Get-SIDataCollectionTrustSql {
    <# #1226: a Detailed collection and ITS OWN trust verdict (sidata.CollectionTrust, written by Risk Analysis with the collection).
       -ByTime: the collection @CollectionTime names (the one a data-out mark is made from -- Invardia 2026-11-12: "read the verdict
       by the collection being sent"); else the newest complete one. Found = 0: no verdict recorded for it. A database without the
       table answers none. Retired collections are left out the way every data-sync read leaves them out (Get-SIDataLiveFilter). #>
    param([switch]$ByTime)
    $live = if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { Get-SIDataLiveFilter } else { '' }
    $pick = if ($ByTime) { 'DECLARE @t datetime2(3) = TRY_CONVERT(datetime2(3), @CollectionTime, 126);' }
            else { "DECLARE @t datetime2(3) = (SELECT TOP (1) CollectionTime FROM sidata.Collection WHERE Kind = N'Detailed' AND Status = N'Complete'{LIVE} ORDER BY CollectionTime DESC);" }
    (@'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionTrust') IS NULL OR OBJECT_ID('sidata.Collection') IS NULL
BEGIN SELECT CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS bit) AS Trusted, CAST(NULL AS nvarchar(2000)) AS Why, CAST(0 AS int) AS Found WHERE 1 = 0; RETURN; END
{PICK}
IF @t IS NULL BEGIN SELECT CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS bit) AS Trusted, CAST(NULL AS nvarchar(2000)) AS Why, CAST(0 AS int) AS Found WHERE 1 = 0; RETURN; END
SELECT @t AS CollectionTime, ct.Trusted, ct.Why, CASE WHEN ct.CollectionTime IS NULL THEN 0 ELSE 1 END AS Found
FROM (SELECT 1 AS One) AS o LEFT JOIN sidata.CollectionTrust AS ct ON ct.CollectionTime = @t AND ct.Grain = N'Detailed';
'@).Replace('{PICK}', $pick).Replace('{LIVE}', $live)
}

function Get-SIDataCollectionTrust {
    <#
        #1226 (Invardia 2026-11-12: "tie the trust check to the collection's own run"): THE COLLECTION'S OWN VERDICT, read by
        its time and grain -- exactly what Risk Analysis decided for the source data THIS collection was built on (incl. the
        role-read exception). @{ Found; Trusted; Known; Why; CollectionTime }. Found $false (no verdict for it: an older Risk
        Analysis, or no collection / table) -> the caller falls back to Get-SIDataUpstreamTrust and says so. Never throws.
    #>
    param([scriptblock]$Invoke, $CollectionTime = $null)
    $none = { param($why) [pscustomobject]@{ Found = $false; Trusted = $true; Known = $false; Why = $why; CollectionTime = $null } }
    if (-not $Invoke) { return (& $none 'no database to read the collection''s verdict from') }
    try {
        # -CollectionTime: THE collection a data-out mark is made from (as SQL's ISO text, the way Risk Analysis wrote it)
        $byTime = ($null -ne $CollectionTime -and "$CollectionTime".Trim())
        $ctText = if ($CollectionTime -is [datetime]) { Format-SIDataSqlTime -Time $CollectionTime } else { "$CollectionTime".Trim() }
        # a text time (with or without a zone, e.g. '...Z') becomes the same zone-less ISO text Risk Analysis wrote
        if ($CollectionTime -isnot [datetime]) {
            $pt = [datetime]::MinValue
            if ([datetime]::TryParse($ctText, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal), [ref]$pt)) {
                $ctText = $pt.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
            }
        }
        # the reader answers ONE array object (', $rows.ToArray()'): assigned first, then unwrapped -- as every data-sync read does
        $raw = if ($byTime) { & $Invoke (Get-SIDataCollectionTrustSql -ByTime) @{ CollectionTime = $ctText } 'reader' } else { & $Invoke (Get-SIDataCollectionTrustSql) @{} 'reader' }
        $rows = @(@($raw) | Where-Object { $_ })
        if ($rows.Count -eq 0) { return (& $none $(if ($byTime) { ('the collection time {0} could not be read as a time' -f $ctText) } else { 'no complete collection to judge' })) }
        $r = $rows[0]
        $val = { param($n) try { $r[$n] } catch { $null } }
        $t = & $val 'CollectionTime'
        if ([int](& $val 'Found') -ne 1) { $o = & $none 'no verdict was recorded with this collection'; $o.CollectionTime = $t; return $o }
        $tr = [bool](& $val 'Trusted')
        $why = [string](& $val 'Why')
        [pscustomobject]@{ Found = $true; Trusted = $tr; Known = $true; CollectionTime = $t
                           Why = $(if ($tr) { '' } else { ('this collection is not trusted: it was {0}' -f $(if ($why.Trim()) { $why.Trim() } else { 'built on incomplete source data' })) }) }
    } catch { return (& $none ('the collection''s verdict could not be read: ' + $_.Exception.Message)) }
}

function Get-SIDataUpstreamTrust {
    <#
        #1226 (owner 2026-11-12: "only send in data for the latest collection that completed ... we dont trust the data"),
        THE HOLD HALF: is the collection this sync stores TRUSTED -- built on whole profile data? The SAME rule Risk Analysis
        applies to itself (engine\_shared\SI-RunOutcome.ps1: Get-SIUpstreamRunHealthKql + Get-SIUpstreamOutcome): a profile
        run (endpoint / identity / azure / publicip) whose newest run ended 'success-partial' makes the collection NOT
        trusted -- nothing is sent out from it. EXCEPT when the only reason is the identity run's role read (#899 RolesOnly):
        Risk Analysis already holds just the reports that read roles (each keeps its last complete result), the rest is
        whole and trusted. A report that lost parts is NOT this rule: it keeps its last complete result per report.
        @{ Trusted; Known; Why }. Never throws: a read that fails = NOT trusted (owner 2026-12-29: not known is not whole); an
        install where no run was recorded yet has nothing to judge, as before. -Query: the sync's Log Analytics seam { param($kql) rows }.
    #>
    param([scriptblock]$Query)
    $ok = { param($why) [pscustomobject]@{ Trusted = $true; Known = $true; Why = $why } }
    if (-not $Query -or -not (Get-Command -Name Get-SIUpstreamRunHealthKql -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Get-SIUpstreamOutcome -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Trusted = $true; Known = $false; Why = 'the source runs could not be checked (their check is not loaded)' }
    }
    try {
        $rows = @(Get-SIUpstreamRuns -Query $Query)   # a part whose last line is late is asked for again first
        $o = Get-SIUpstreamOutcome -Rows $rows
        if ([string]$o.ExitReason -ne 'success-partial') { return (& $ok '') }
        if ($o.RolesOnly) { return (& $ok 'only the Entra role read of the identity run was partial -- the reports that read roles keep their last complete result; the rest is whole') }
        return [pscustomobject]@{ Trusted = $false; Known = $true; Why = ('this collection is not trusted: it was {0}' -f [string]$o.Message) }
    } catch {
        if ($_.Exception.Message -match '(?i)failed to resolve table|SEM0100') { return [pscustomobject]@{ Trusted = $true; Known = $false; Why = [string]$_.Exception.Message } }
        return [pscustomobject]@{ Trusted = $false; Known = $true; Why = ('it is not known whether the sources were read whole ({0}), so this collection is not trusted' -f [string]$_.Exception.Message) }
    }
}

# =====================================================================================================================
#  #1237 (Invardia 2026-11-13: "a held install must never go quiet") -- EVERY data-out decision of a data sync on the trust
#  of the collection it sends is RECORDED in the settings database: cfg.InstallState 'DataOutTrust', one row, replaced by
#  each run (never in a dry run). The hourly heartbeat reads it with the data-out progress (Get-SIHeartbeatDataOutSql) and
#  says a held output as phase / lastResult 'held', heldReason 'untrusted', + heldSinceUtc (the first run of the current
#  row of held runs) and newestTrustedUtc (the CollectionTime of the newest trusted collection). Value (<= 400, plain
#  key=value pairs, no JSON -- a JSON reader turns ISO texts into local times): held=1|0; since=; collection=; trusted=;
#  at= -- each time ISO-8601 UTC (yyyy-MM-ddTHH:mm:ssZ), a pair left out when not known.
# =====================================================================================================================
$script:SIDataOutTrustStateName = 'DataOutTrust'

function ConvertTo-SIDataOutTrustIso {
    <# PURE. A time (a [datetime] or a text; no zone = UTC) as yyyy-MM-ddTHH:mm:ssZ, or $null. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull] -or "$Value".Trim() -eq '') { return $null }
    try {
        $d = $null
        if ($Value -is [datetime]) { $d = $(if ($Value.Kind -eq [DateTimeKind]::Local) { $Value.ToUniversalTime() } else { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }) }
        else { $d = [datetime]::Parse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) }
        $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    } catch { $null }
}

function ConvertFrom-SIDataOutTrustText {
    <# PURE. The stored value -> @{ Held; HeldSinceUtc; CollectionUtc; NewestTrustedUtc; AtUtc } (times as ISO texts or
       $null), or $null for nothing / a text that is not a record. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    $kv = @{}
    foreach ($p in ("$Text" -split ';')) { $i = $p.IndexOf('='); if ($i -gt 0) { $kv[$p.Substring(0, $i).Trim().ToLowerInvariant()] = $p.Substring($i + 1).Trim() } }
    if (-not $kv.ContainsKey('held')) { return $null }
    [pscustomobject]@{ Held = ($kv['held'] -eq '1'); HeldSinceUtc = (ConvertTo-SIDataOutTrustIso $kv['since']); CollectionUtc = (ConvertTo-SIDataOutTrustIso $kv['collection'])
                       NewestTrustedUtc = (ConvertTo-SIDataOutTrustIso $kv['trusted']); AtUtc = (ConvertTo-SIDataOutTrustIso $kv['at']) }
}

function ConvertTo-SIDataOutTrustText {
    <# PURE. A record (Get-SIDataOutTrustNext) as the stored value (<= 400). #>
    param([Parameter(Mandatory)]$Record)
    $pairs = @(('held={0}' -f $(if ($Record.Held) { '1' } else { '0' })))
    foreach ($k in @(@('since', 'HeldSinceUtc'), @('collection', 'CollectionUtc'), @('trusted', 'NewestTrustedUtc'), @('at', 'AtUtc'))) {
        $v = ConvertTo-SIDataOutTrustIso $Record.($k[1]); if ($v) { $pairs += ('{0}={1}' -f $k[0], $v) }
    }
    ($pairs -join ';')
}

function Get-SIDataOutTrustNext {
    <#
        PURE. The record after THIS run's decision. -Previous: the stored record ($null = none yet); -Verdict: the judgement
        of the collection data out sends from (@{ Known; Trusted }); -CollectionTime: that collection; -NewestTrusted: the
        newest trusted collection the data database knows (Get-SIDataNewestTrustedSql; $null = not read).
          held      = the verdict is KNOWN and NOT trusted -- nothing went out from the collection
          since     = held: the previous record's since when it was held too (the row of held runs goes on), else -NowUtc;
                      not held: none (a trusted run -- or one not held for its trust -- ends the row)
          trusted   = the newest of the previous one, -NewestTrusted and (a trusted verdict) this collection's own time
          at        = -NowUtc (when this run decided)
    #>
    param([AllowNull()]$Previous, [AllowNull()]$Verdict, [AllowNull()]$CollectionTime, [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()]$NewestTrusted)
    $held = [bool]($null -ne $Verdict -and [bool]$Verdict.Known -and -not [bool]$Verdict.Trusted)
    $now = ConvertTo-SIDataOutTrustIso $NowUtc
    $ct = ConvertTo-SIDataOutTrustIso $CollectionTime
    $max = { param([object[]]$t) @($t | Where-Object { $_ } | Sort-Object -Descending) | Select-Object -First 1 }
    $cands = @($(if ($Previous) { $Previous.NewestTrustedUtc }), (ConvertTo-SIDataOutTrustIso $NewestTrusted))
    if ($null -ne $Verdict -and [bool]$Verdict.Known -and [bool]$Verdict.Trusted) { $cands += $ct }
    $since = $null
    if ($held) { $since = $(if ($Previous -and $Previous.Held -and $Previous.HeldSinceUtc) { [string]$Previous.HeldSinceUtc } else { $now }) }
    [pscustomobject]@{ Held = $held; HeldSinceUtc = $since; CollectionUtc = $ct; NewestTrustedUtc = (& $max $cands); AtUtc = $now }
}

function Get-SIDataOutTrustReadSql {
    <# PURE. The settings database's record (Value, UpdatedAt); none on a database without the table. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value, UpdatedAt FROM cfg.InstallState WHERE Name = N'$($script:SIDataOutTrustStateName)';"
}

function Get-SIDataOutTrustWriteSql {
    <# PURE. Replace the record (@Value <= 400, @By) -- one row, the way cfg.InstallState 'StatisticsRefresh' is written. A
       database without the table yet: nothing. #>
    $n = $script:SIDataOutTrustStateName
@"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$n')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$n';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', @Value, NULL, LEFT(@By, 256));
END
"@
}

function Get-SIDataNewestTrustedSql {
    <# PURE. The data database: the CollectionTime of the newest Detailed collection recorded TRUSTED (sidata.CollectionTrust),
       at or before @CollectionTime ('' = any). NULL on a database without the table or with no trusted collection. #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.CollectionTrust') IS NULL BEGIN SELECT CAST(NULL AS datetime2(3)); RETURN; END
DECLARE @t datetime2(3) = TRY_CONVERT(datetime2(3), NULLIF(@CollectionTime, N''), 126);
SELECT MAX(CollectionTime) FROM sidata.CollectionTrust WHERE Grain = N'Detailed' AND Trusted = 1 AND (@t IS NULL OR CollectionTime <= @t);
'@
}

function Save-SIDataOutTrustRecord {
    <#
        Record this run's decision (Get-SIDataOutTrustNext) in the settings database (-SettingsInvoke), the newest trusted
        collection read from the data database (-DataInvoke). NEVER throws and never changes what was sent: the record that
        was written, or $null (no seam, or a read / write that failed -- said verbose only; the heartbeat then says what it
        said before).
    #>
    param([scriptblock]$SettingsInvoke, [scriptblock]$DataInvoke, [AllowNull()]$Verdict, [AllowNull()]$CollectionTime, [Parameter(Mandatory)][datetime]$NowUtc, [string]$By = 'datasync')
    if (-not $SettingsInvoke) { return $null }
    try {
        $prev = $null
        $raw = & $SettingsInvoke (Get-SIDataOutTrustReadSql) @{} 'reader'
        foreach ($r in @(@($raw) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $v = $(if ($r -is [System.Collections.IDictionary]) { $r['Value'] } else { $r.Value }); $prev = ConvertFrom-SIDataOutTrustText ([string]$v); break
        }
        $newest = $null
        if ($DataInvoke) {
            # the collection's own time to the millisecond (zone-less ISO, as datetime2 reads it); '' = not known (any)
            $ctText = ''
            if ($null -ne $CollectionTime -and "$CollectionTime".Trim()) {
                try {
                    $cd = $(if ($CollectionTime -is [datetime]) { $(if ($CollectionTime.Kind -eq [DateTimeKind]::Local) { $CollectionTime.ToUniversalTime() } else { $CollectionTime }) }
                            else { [datetime]::Parse("$CollectionTime".Trim(), [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) })
                    $ctText = $cd.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
                } catch { $ctText = '' }
            }
            try { $newest = & $DataInvoke (Get-SIDataNewestTrustedSql) @{ CollectionTime = $ctText } 'scalar' } catch { $newest = $null; Write-Verbose ("data out trust record: the newest trusted collection was not read -- {0}" -f $_.Exception.Message) }
        }
        $rec = Get-SIDataOutTrustNext -Previous $prev -Verdict $Verdict -CollectionTime $CollectionTime -NowUtc $NowUtc -NewestTrusted $newest
        $null = & $SettingsInvoke (Get-SIDataOutTrustWriteSql) ([ordered]@{ Value = (ConvertTo-SIDataOutTrustText -Record $rec); By = $(if ($By) { $By } else { 'datasync' }) }) 'nonquery'
        $rec
    } catch { Write-Verbose ("data out trust record: not written -- {0}" -f $_.Exception.Message); $null }
}

function Add-SIDataOutTrustNote {
    <# The run's catalogue note si-out-1501 (data out held: the collection is not trusted) -- once per run, in the run's notes
       (SI_RunNoteCodes): the data sync's run report carries it as a Reports[] item on every run that holds. -Record: the
       record this run wrote (its since / trusted go in the detail). Never throws. #>
    param([AllowNull()]$Verdict, [AllowNull()]$Record, [string]$Step = 'data-out')
    try {
        if (-not ($null -ne $Verdict -and [bool]$Verdict.Known -and -not [bool]$Verdict.Trusted)) { return }
        if (-not ($global:SI_RunNoteCodes -is [System.Collections.Generic.List[object]])) { $global:SI_RunNoteCodes = New-Object System.Collections.Generic.List[object] }
        if (@($global:SI_RunNoteCodes | Where-Object { $_ -and [string]$_.Code -eq 'si-out-1501' }).Count) { return }
        $t = ('data out is held: {0}; nothing was sent to the outputs from it this run' -f $(if ("$($Verdict.Why)".Trim()) { "$($Verdict.Why)".Trim() } else { 'the collection is not trusted' }))
        if ($Record -and $Record.HeldSinceUtc) { $t += ('; held since {0}' -f $Record.HeldSinceUtc) }
        if ($Record -and $Record.NewestTrustedUtc) { $t += ('; the newest trusted collection is of {0}' -f $Record.NewestTrustedUtc) }
        $global:SI_RunNoteCodes.Add([pscustomobject]@{ Code = 'si-out-1501'; Text = $t; Step = $Step })
    } catch { }
}

function Get-SIDataRunOnStored {
    <# Did the pipeline start this job after a failed step, on what is stored? @{ OnStored; Known; Why }. Never throws:
       a database that cannot be read answers Known = $false (the caller then holds its outputs). No seam = a run outside
       the pipeline's database: Known, not on stored. #>
    param([scriptblock]$Invoke, [string]$Job = 'asset-datasync')
    if (-not $Invoke) { return [pscustomobject]@{ OnStored = $false; Known = $true; Why = '' } }
    try {
        $why = [string](& $Invoke (Get-SIDataRunOnStoredSql) @{ Job = $Job; Mark = ('%' + $script:SIDataStoredMark + '%') } 'scalar')
        [pscustomobject]@{ OnStored = [bool]$why.Trim(); Known = $true; Why = $why.Trim() }
    } catch {
        [pscustomobject]@{ OnStored = $false; Known = $false; Why = [string]$_.Exception.Message }
    }
}

function Get-SIDataReleaseKey {
    <# PURE. The release key of one collection (cfg.GuardRelease RunId): 'collection@<UTC time>'. Not a bare date, so no
       JSON reader turns it into a [datetime] on the way back. #>
    param([Parameter(Mandatory)][datetime]$CollectionTime)
    'collection@' + (Format-SIDataSqlTime -Time $CollectionTime)
}

function ConvertFrom-SIDataReleaseKey {
    <# PURE. 'collection@<UTC time>' -> the UTC [datetime]; $null for anything else. #>
    param([string]$Key)
    if ($Key -notmatch '^collection@(.+)$') { return $null }
    try { ConvertTo-SIDataUtc $Matches[1] } catch { $null }
}

function ConvertTo-SIDataHeldCollectionSet {
    <# PURE. One held plan item -> the release candidate cfg.GuardRelease stores (no item list: the whole collection is held). #>
    param([Parameter(Mandatory)]$Item)
    $key = Get-SIDataReleaseKey -CollectionTime $Item.CollectionTime
    $summary = [pscustomobject]@{ CollectionTime = ($Item.CollectionTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture))
                                  Rows = [long]$Item.Rows; Reason = [string]$Item.Reason; RunDetail = [string]$Item.RunDetail; ByAsset = @(); ByCve = @() }
    [pscustomobject]@{ GuardId = 'datasync.collection.held'; Connector = $script:SIDataReleaseConnector; ConnectorKind = 'collection'; RunId = $key
                       HeldCount = [int][Math]::Min([long]$Item.Rows, [long][int]::MaxValue); Items = @(); ItemsJson = '[]'
                       SummaryJson = (ConvertTo-Json -InputObject $summary -Compress -Depth 4) }
}

function Read-SIDataReleasedCollections {
    <# The RELEASED (not yet applied) collection candidates: @{ Release; CollectionTime; Key; By }. Never throws. #>
    param($Store, [scriptblock]$Log)
    if ($null -eq $Store) { return , @() }
    $out = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($r in @($Store.Open($script:SIDataReleaseConnector))) {
            if ($null -eq $r -or [string]$r.State -ne 'released') { continue }
            $t = ConvertFrom-SIDataReleaseKey -Key ([string]$r.RunId)
            if ($null -eq $t) { continue }
            $out.Add([pscustomobject]@{ Release = $r; CollectionTime = $t; Key = (Get-SIDataReleaseKey -CollectionTime $t); By = [string]$r.ReleasedBy
                                        ReleasedUtc = $(if ($r.PSObject.Properties['ReleasedUtc']) { $r.ReleasedUtc } else { $null }) })
        }
    } catch { if ($Log) { & $Log 'WARN' ("release     : the released collections could not be read -- {0}. Held collections stay held." -f $_.Exception.Message) } }
    , $out.ToArray()
}

function Find-SIDataReleasedCollection {
    <# PURE. The released candidate of one collection time, or $null. #>
    param([AllowEmptyCollection()][object[]]$Released = @(), [Parameter(Mandatory)]$CollectionTime)
    $t = ConvertTo-SIDataUtc $CollectionTime
    if ($null -eq $t) { return $null }
    $k = Get-SIDataReleaseKey -CollectionTime $t
    @($Released | Where-Object { $_ -and $_.Key -eq $k }) | Select-Object -First 1
}

function Set-SIDataReleasedPlan {
    <#
        The plan with the releases applied:
          Hold + released     -> Load (Reload when an unfinished load exists) ONCE, Partial = true, the reason kept
          Hold, not released  -> stays Hold; its release candidate is stored (once per collection)
          Skip + released     -> already loaded: the release is marked applied
          Refuse + released   -> never loaded (no key columns): the release is closed as expired, with the reason
        -DryRun stores and marks nothing.
    #>
    param([AllowEmptyCollection()][object[]]$Plan = @(), [AllowEmptyCollection()][object[]]$Released = @(), [AllowEmptyCollection()][object[]]$Loaded = @(),
          [AllowEmptyCollection()][object[]]$Runs = @(), $Store, [switch]$DryRun, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) } }
    $seen = @{}
    foreach ($p in @($Plan)) {
        if ($null -eq $p) { continue }
        $rel = Find-SIDataReleasedCollection -Released $Released -CollectionTime $p.CollectionTime
        if ($rel) { $seen[$rel.Key] = $true }
        if ($p.Action -eq 'Hold' -and $rel) {
            $was = [string]$p.Reason
            $existing = @($Loaded | Where-Object { $_ -and (ConvertTo-SIDataUtc $_.CollectionTime) -and (Get-SIDataReleaseKey -CollectionTime (ConvertTo-SIDataUtc $_.CollectionTime)) -eq $rel.Key }) | Select-Object -First 1
            $p.Partial = $true; $p.ReleasedBy = $rel.By; $p.Release = $rel.Release
            $p.PartialReason = (@($was, [string]$p.RunDetail) | Where-Object { "$_".Trim() }) -join ' -- '
            $p.Run = Select-SIDataCoveringRun -SnapshotTime $p.CollectionTime -Runs @($Runs)
            if ($existing) { $p.Action = 'Reload'; $p.ExistingId = $existing.CollectionId } else { $p.Action = 'Load' }
            $p.Reason = ('released once by {0}: loaded although {1} -- marked partial' -f $(if ($rel.By) { $rel.By } else { 'an Admin' }), $was)
            continue
        }
        if ($p.Action -eq 'Hold' -and $Store -and -not $DryRun) {
            try {
                $why = $Store.Save((ConvertTo-SIDataHeldCollectionSet -Item $p))
                if ($why) { & $Log 'WARN' ("release     : {0:yyyy-MM-dd HH:mm} UTC cannot be offered for release -- {1}" -f $p.CollectionTime, $why) }
            } catch { & $Log 'WARN' ("release     : {0:yyyy-MM-dd HH:mm} UTC could not be stored for release -- {1}" -f $p.CollectionTime, $_.Exception.Message) }
            continue
        }
        if ($rel -and $Store -and -not $DryRun) {
            try {
                if ($p.Action -eq 'Skip') { $Store.Finish($rel.Release, 'applied', '', 'already loaded as a complete collection -- nothing to release') }
                elseif ($p.Action -eq 'Refuse') { $Store.Finish($rel.Release, 'expired', '', ('not loaded: ' + [string]$p.Reason)) }
            } catch { & $Log 'WARN' ("release     : the release of {0:yyyy-MM-dd HH:mm} UTC could not be closed -- {1}" -f $p.CollectionTime, $_.Exception.Message) }
        }
    }
    foreach ($r in @($Released)) {
        if ($r -and -not $seen.ContainsKey($r.Key)) { & $Log 'WARN' ("release     : the released collection of {0:yyyy-MM-dd HH:mm} UTC is no longer in Log Analytics -- it cannot be loaded" -f $r.CollectionTime) }
    }
    # unrolled: the caller collects it with @() (a wrapped array would arrive as ONE element)
    foreach ($p in @($Plan)) { if ($null -ne $p) { $p } }
}

function Complete-SIDataReleasedLoad {
    <# A released collection just loaded: marked partial in sidata.CollectionPartial, its release applied. Never throws. #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)]$Loaded, [Parameter(Mandatory)][scriptblock]$Invoke, $Store, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) } }
    $rel = $Item.Release
    $ru = ''
    if ($rel -and $rel.PSObject.Properties['ReleasedUtc'] -and $rel.ReleasedUtc) { $u = ConvertTo-SIDataUtc $rel.ReleasedUtc; if ($u) { $ru = Format-SIDataSqlTime -Time $u } }
    $marked = $false
    try {
        [void](& $Invoke (Get-SIDataMarkPartialSql) @{ CollectionId = [int]$Loaded.CollectionId; Reason = [string]$Item.PartialReason; By = [string]$Item.ReleasedBy; ReleasedUtc = $ru } 'scalar')
        $marked = $true
    } catch { & $Log 'WARN' ("release     : {0:yyyy-MM-dd HH:mm} UTC was loaded but could not be marked partial -- {1}" -f $Item.CollectionTime, $_.Exception.Message) }
    if ($rel -and $Store) {
        try { $Store.Finish($rel, 'applied', [string]$Loaded.CollectionId, ('loaded once as collection {0} ({1} finding(s)), marked partial' -f $Loaded.CollectionId, $Loaded.Findings)) }
        catch { & $Log 'WARN' ("release     : the release of {0:yyyy-MM-dd HH:mm} UTC could not be marked applied -- {1}" -f $Item.CollectionTime, $_.Exception.Message) }
    }
    & $Log 'OK' ("release     : {0:yyyy-MM-dd HH:mm} UTC loaded once as released by {1} -- {2} finding(s), MARKED PARTIAL in the web app" -f $Item.CollectionTime, $(if ($Item.ReleasedBy) { $Item.ReleasedBy } else { 'an Admin' }), $Loaded.Findings)
    [pscustomobject]@{ CollectionId = $Loaded.CollectionId; CollectionTime = $Item.CollectionTime; Findings = $Loaded.Findings; ReleasedBy = [string]$Item.ReleasedBy
                       Reason = [string]$Item.PartialReason; Marked = $marked }
}

function Get-SIDataRefusedSummary {
    <# PURE (#294). The run-health sentence for what this sync REFUSED to load (empty when nothing was refused). #>
    param($Result)
    if ($null -eq $Result) { return '' }
    $parts = New-Object System.Collections.Generic.List[string]
    $refused = @(); if ($Result.PSObject.Properties['Refused']) { $refused = @($Result.Refused | Where-Object { $_ }) }
    $untimed = @(); if ($Result.PSObject.Properties['Untimed']) { $untimed = @($Result.Untimed | Where-Object { $_ }) }
    foreach ($r in $refused) { $parts.Add(('the Risk Analysis collection of {0:yyyy-MM-dd HH:mm} UTC was NOT loaded as a day: {1}' -f $r.CollectionTime, [string]$r.Reason)) }
    if ($untimed.Count) {
        $n = 0L; foreach ($u in $untimed) { $n += [long]$u.Rows }
        $parts.Add(('{0} Risk Analysis row(s) arrived without a CollectionTime ({1}) and were NOT loaded -- they belong to no collection' -f $n, ((@($untimed | ForEach-Object { '{0:yyyy-MM-dd HH:00} UTC' -f $_.Hour })) -join ', ')))
    }
    ($parts -join ' | ')
}

function Test-SIDataRefusalReportedBefore {
    <#
        PURE (#426). $true when this sync's refused-data guard event came back 'already-reported' -- every cause it carried
        (each refused collection, each hour of rows without a collection time) was reported by an earlier run (#414). Such a
        refusal is no new partial run. $false when there was no such event, when any refused event was reported now, or when
        the guard is off / could not decide (then run health is the only signal and stays partial).
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$GuardResults)
    $ref = @(@($GuardResults) | Where-Object { $_ -and $_.PSObject.Properties['Event'] -and $_.Event -and [string]$_.Event.GuardId -eq 'datasync.collection.refused' })
    if (-not $ref.Count) { return $false }
    foreach ($r in $ref) { if ([string]$r.Status -ne 'already-reported') { return $false } }
    $true
}

function Format-SIDataCutAnswer {
    <# PURE. #639: the failure of a Log Analytics answer the service CUT (too large) -- a failed read, never a shorter result:
       what it did not return is unknown, not absent. The service's own words stay in it (Read-SIDataPages recognises a
       paged read's cut by them and reads that page again in halves). #>
    param([long]$Rows = 0, [string]$ErrorText = '')
    'Log Analytics returned only a part of the answer (it was too large; {0} row(s) arrived) -- the read is failed: what it did not return is unknown, not absent. {1}' -f $Rows, $ErrorText
}

function Test-SIDataOutOfMemory {
    <# PURE. Did this failure come from the job running out of memory (an answer larger than it can hold)? #>
    param([AllowNull()]$ErrorRecord)
    $ex = $ErrorRecord
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ex = $ErrorRecord.Exception }
    $depth = 0
    while ($ex -is [System.Exception] -and $depth -lt 8) {
        if ($ex -is [System.OutOfMemoryException]) { return $true }
        $ex = $ex.InnerException
        $depth++
    }
    $false
}

function Clear-SIDataMemory {
    <#
        Hands back the memory nothing refers to any more: one full collection that also closes the gaps large blocks
        leave behind (a Log Analytics answer and its rows are large blocks). After every collection, and after a read
        that ran out of memory -- not after every page. Never throws.
    #>
    try {
        [System.Runtime.GCSettings]::LargeObjectHeapCompactionMode = [System.Runtime.GCLargeObjectHeapCompactionMode]::CompactOnce
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
    } catch { }
}

function Read-SIDataPages {
    <#
        Reads ONE large result a PAGE at a time and hands each page's rows to -OnRows before the next page is read, so
        what is held is one page -- whatever the size of the whole (a collection of 70,000 rows read as a few large
        answers ran the job out of memory, every night, with one more collection to load each time).
        A page is a list of cuts (Get-SIDataPageFilter): -KqlOf builds the query of a page from its cuts -- its rows,
        or with $true how many rows it holds. The -Pages planned pages never overlap and together are every row.
          * An answer too large to return, or to hold: THAT page is cut in two and read again. Nothing of it was
            written, and no other page is read again. A page of one row (or of rows no key tells apart) cannot be cut:
            the read stops with what is wrong -- no row is ever left out.
          * -OnRows returns the measured size of the page it stored (characters). A page more than twice -TargetChars
            cuts every page still to read by the measured factor: the size of a page follows what was measured, not a
            fixed number (working rule 5).
          * -TooLargeText { param($Held, $OneKey, $Why, $CountRow) text }: the words of "cannot be cut" (none = the page's own).
            -MaxRefusedInRow: so many pages refused one after the other with none read between them stop the read -- smaller
            pages do not help there (0 = no such stop).
        Returns @{ Pages; Rows; Cuts }. Any other failure throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$KqlOf, [long]$Pages = 1,
          [Parameter(Mandatory)][scriptblock]$OnRows, [long]$TargetChars = 16MB, [string]$What = 'rows', [scriptblock]$Log,
          [scriptblock]$TooLargeText, [int]$MaxRefusedInRow = 0)
    $refusedInRow = 0
    if ($Pages -lt 1) { $Pages = 1 }
    $pageQueue = New-Object 'System.Collections.Generic.Queue[object]'
    for ($pageNo = [long]0; $pageNo -lt $Pages; $pageNo++) { $pageQueue.Enqueue([pscustomobject]@{ Cuts = @([pscustomobject]@{ Parts = $Pages; Part = $pageNo }) }) }
    $pagesRead = 0L; $rowsRead = 0L; $cutsMade = 0L
    while ($pageQueue.Count -gt 0) {
        $page = $pageQueue.Dequeue()
        $pageRows = $null; $tooLarge = ''
        try { $pageRows = @(& $Query (& $KqlOf $page.Cuts $false)) }
        catch {
            if (Test-SIDataOutOfMemory -ErrorRecord $_) { $tooLarge = 'too large for this job''s memory' }
            elseif (Test-SIDataResponseTooLarge -Text (Get-SIKqlErrorText -ErrorRecord $_)) { $tooLarge = 'too large to read in one answer' }
            else { throw }
        }
        if ($tooLarge) {
            $pageRows = $null
            Clear-SIDataMemory
            # how many rows the page holds, and whether their keys differ: one row cannot be made smaller
            $held = -1L; $oneKey = $false
            $countRow = @(& $Query (& $KqlOf $page.Cuts $true)) | Select-Object -First 1
            if ($countRow -and $countRow.PSObject.Properties['PageRows']) {
                $heldN = ConvertTo-SIDataNumber $countRow.PageRows
                if ($null -ne $heldN) { $held = [long]$heldN }
                $oneKey = ([string]$countRow.OneKey) -match '^(?i:true|1)$'
            }
            if ($held -eq 0) { continue }   # nothing in this page: nothing to read
            $refusedInRow++
            if ($held -eq 1 -or ($held -gt 1 -and $oneKey) -or @($page.Cuts).Count -gt 64 -or ($MaxRefusedInRow -gt 0 -and $refusedInRow -ge $MaxRefusedInRow)) {
                if ($TooLargeText) { throw ([string](& $TooLargeText $held ($held -eq 1 -or $oneKey) $tooLarge $countRow)) }
                throw ("{0}: one row is {1} -- it cannot be read, so nothing of this load is shown." -f $What, $tooLarge)
            }
            foreach ($half in 0, 1) { $pageQueue.Enqueue([pscustomobject]@{ Cuts = @($page.Cuts) + @([pscustomobject]@{ Parts = [long]2; Part = [long]$half }) }) }
            $cutsMade++
            if ($Log) { & $Log 'INFO' ("  {0}: a part was {1} -- it is read again in two smaller parts" -f $What, $tooLarge) }
            continue
        }
        $refusedInRow = 0
        $pageCount = $pageRows.Count
        $pageChars = 0L
        $stored = @(& $OnRows $pageRows)
        if ($stored.Count -gt 0) { $pageChars = [long]$stored[$stored.Count - 1] }
        $pageRows = $null
        $pagesRead++; $rowsRead += $pageCount
        # measured, not assumed: a page far larger than planned -> every page still to read is cut by that factor
        if ($TargetChars -gt 0 -and $pageChars -gt (2 * $TargetChars) -and $pageCount -gt 1 -and $pageQueue.Count -gt 0) {
            $factor = [long][Math]::Ceiling([double]$pageChars / [double]$TargetChars)
            $rest = $pageQueue.ToArray()
            $pageQueue.Clear()
            foreach ($restPage in $rest) {
                for ($piece = [long]0; $piece -lt $factor; $piece++) { $pageQueue.Enqueue([pscustomobject]@{ Cuts = @($restPage.Cuts) + @([pscustomobject]@{ Parts = $factor; Part = $piece }) }) }
            }
            $cutsMade++
            if ($Log) { & $Log 'INFO' ("  {0}: its rows are larger than measured beforehand -- the {1} part(s) still to read are read as {2}" -f $What, $rest.Count, $pageQueue.Count) }
        }
    }
    [pscustomobject]@{ Pages = $pagesRead; Rows = $rowsRead; Cuts = $cutsMade }
}

function Read-SIDataWhole {
    <#
        ONE result read WHOLE OR NOT AT ALL, however large: the asset map, the profile rows, the evidence and the tags of every
        asset (one or more rows per SI_AssetId). One Log Analytics answer carries at most 64,000,000 bytes and 500,000 rows; a
        large install's map is over both (about 605,000 rows), and the data sync stopped there on every run.
          1. MEASURED first: the rows and the size of the result, and the snapshot it is read at (-PinLet), one small answer. Well
             under both limits: ONE read, the query as it is. Else it is read in planned parts. -KnownRows: the count a read of the
             same assets in the same window gave already; while that is small nothing is measured.
          2. A PART is the query's own RESULT filtered on a hash of its asset id (tolower: two spellings of one id stay
             together). `distinct` and `arg_max ... by SI_AssetId` are therefore done before the filter, by the same query. And
             they stay right across parts: the hash is a function of a column of the row, so two equal rows always fall in the
             same part -- no row is in two parts, none is in no part.
             A part that is refused for its size is cut in two, alone (Read-SIDataPages) -- never asked again as it was.
          3. WHOLE: the rows of the parts together must be exactly the rows counted, and no asset may be in two parts. A row that
             reached Log Analytics between the count and the last part makes the two differ: then the same window is counted once
             more. The window only ever gains rows and the parts do not overlap, so parts that together hold exactly the later
             count hold exactly those rows. Anything else THROWS: what was handed to -OnRows is not the result.
        -OnRows { param($Rows) } gets each part's rows as it is read; nothing of a part is kept here. The caller uses what it built
        only when this call returned. The order of the rows is not defined (it is not in one answer either), but the rows of one
        asset always come in one part.
        -ReadOrSkip { param($kql, $table) }: the reader; $null = the table does not exist. Returns @{ Exists; Rows; Parts }.
        Its variables start with wr: the blocks it calls find their own names through this function's scope.
    #>
    param([Parameter(Mandatory)][scriptblock]$ReadOrSkip, [Parameter(Mandatory)][string]$Kql, [Parameter(Mandatory)][string]$Table,
          [Parameter(Mandatory)][scriptblock]$OnRows, [string]$PinLet = '', [long]$KnownRows = -1, [string]$What = 'the rows', [scriptblock]$Log)
    if (-not (Get-Command -Name Get-SILaPartFilter -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, '..', '..', '_shared', 'SI-LaParts.ps1')) }
    $wrSkip = $ReadOrSkip; $wrTable = $Table; $wrOnRows = $OnRows; $wrName = ('{0} ({1})' -f $What, $Table)
    $wr = @{ Kql = $Kql; Missing = $false; Rows = 0L; Parts = 0L; Count = $KnownRows; Bytes = -1.0; Pinned = (-not $PinLet); Seen = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
    $wrInv = [Globalization.CultureInfo]::InvariantCulture
    $wrRead = { param([string]$wrK) $wrA = & $wrSkip $wrK $wrTable; if ($null -eq $wrA) { $wr.Missing = $true } else { $wrA } }
    # one answer's own limits; a read near them (80 %) is planned in parts. The data's size is the service's estimate, the answer is
    # JSON: 2.5 times the data at most (Get-SILaPartPlan) -- so a planned part's answer is at most half of what one may carry
    $wrRowLimit = 500000L; if (Get-Command -Name Get-SILaServiceRowLimit -ErrorAction SilentlyContinue) { $wrRowLimit = [long](Get-SILaServiceRowLimit) }
    $wrByteLimit = 64000000L
    $wrPages = 1L
    if ($KnownRows -lt 0 -or $KnownRows -gt 20000) {
        $wrM = Get-SILaMeasured -Read $wrRead -Query $wr.Kql -PinLet $PinLet
        if ($wr.Missing) { return [pscustomobject]@{ Exists = $false; Rows = 0L; Parts = 0L } }
        if ($wrM.Rows -ge 0) { $wr.Count = [long]$wrM.Rows; $wr.Bytes = [double]$wrM.Bytes }
        if ($PinLet -and (Test-SILaPinValue $wrM.Pin)) { $wr.Kql = Set-SILaPinnedLet -Query $wr.Kql -Name $PinLet -Value $wrM.Pin; $wr.Pinned = $true }
        if ($wrM.Rows -gt (0.8 * $wrRowLimit) -or ($wrM.Bytes * 2.5) -gt (0.8 * $wrByteLimit)) {
            $wrPages = Get-SILaPartPlan -Rows $wrM.Rows -Bytes $wrM.Bytes -TargetBytes ($wrByteLimit / 2)
            if ($Log) { & $Log 'INFO' ([string]::Format($wrInv, '  {0}: {1:N0} row(s), about {2:N0} MB -- more than one Log Analytics answer carries safely, read in {3} parts', $wrName, $wrM.Rows, ($wrM.Bytes / 1e6), $wrPages)) }
        }
    }
    $wrKqlOf = {
        param($wrCuts, $wrCountOnly)
        $wrQ = Get-SILaPartQuery -Query $wr.Kql -Filter (Get-SILaPartFilter -Cuts @($wrCuts) -Key 'tolower(SI_AssetId)')
        if ($wrCountOnly) { $wrQ = Get-SILaPartQuery -Query $wrQ -Filter "| summarize PageRows = count(), KeyMin = min(tolower(SI_AssetId)), KeyMax = max(tolower(SI_AssetId))`n| project PageRows, OneKey = (KeyMin == KeyMax), KeyMin" }
        $wrQ
    }
    $wrOnPart = {
        param($wrRows)
        $wrKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($wrR in $wrRows) {
            if ($null -eq $wrR) { continue }
            $wrId = [string]$wrR.SI_AssetId
            if ($wrKeys.Add($wrId) -and $wrId -and $wr.Seen.Contains($wrId)) { throw ('{0}: the rows of one asset came in two parts -- the read is not whole and nothing of it is used' -f $wrName) }
            $wr.Rows++
        }
        $wr.Seen.UnionWith($wrKeys); $wr.Parts++
        $null = & $wrOnRows $wrRows
        0L
    }
    $wrTooLarge = {
        param([long]$wrHeld, [bool]$wrOne, [string]$wrWhy, $wrCount)
        # WHICH asset: in this job's own log only -- the error's text goes to support (si-la-1702), and names no asset
        if ($wrOne -and $Log -and $wrCount -and $wrCount.PSObject.Properties['KeyMin']) { & $Log 'WARN' ([string]::Format($wrInv, '  {0}: the asset whose {1:N0} row(s) do not fit in one answer is {2}', $wrName, $wrHeld, $wrCount.KeyMin)) }
        $wrSize = 'its size is not known'
        if ($wr.Count -ge 0) { $wrSize = [string]::Format($wrInv, 'it holds {0:N0} row(s){1}', $wr.Count, $(if ($wr.Bytes -ge 0) { [string]::Format($wrInv, ', about {0:N0} MB', ($wr.Bytes / 1e6)) } else { '' })) }
        # (the words of one asset are recognised: Get-SIOwnWarningPatternsState, OneAssetTooLarge)
        $wrPart = if ($wrOne) { 'one asset has more rows than one answer of Log Analytics can hold' } else { 'a part that was made smaller again and again does not fit' }
        [string]::Format($wrInv, '{0} cannot be read: {1} ({2:N0} row(s), {3}). {4}; planned in {5} part(s), {6} read. One Log Analytics answer carries at most {7:N0} rows and {8:N0} bytes. The read is not whole and nothing of it is used.',
            $wrName, $wrPart, $wrHeld, $wrWhy, $wrSize, $wrPages, $wr.Parts, $wrRowLimit, $wrByteLimit)
    }
    $wrDone = Read-SIDataPages -Query $wrRead -KqlOf $wrKqlOf -Pages $wrPages -OnRows $wrOnPart -What $wrName -Log $Log -TooLargeText $wrTooLarge -MaxRefusedInRow ([int](3 * $wrPages + 16))
    if ($wr.Missing) {
        if ($wr.Rows -gt 0 -or $wr.Count -gt 0) { throw ('{0}: the table answered at first and was not found in a later part -- the read is not whole and nothing of it is used' -f $wrName) }
        return [pscustomobject]@{ Exists = $false; Rows = 0L; Parts = 0L }
    }
    # one answer, not cut: whole, as it always was. Parts: whole only when proven (3. above)
    if ($wrPages -gt 1 -or $wrDone.Cuts -gt 0) {
        if (-not $wr.Pinned) { throw ('{0}: it was read in parts, but the snapshot it is read at could not be fixed first -- parts of two snapshots are not one result, and nothing of it is used' -f $wrName) }
        if ($wr.Rows -ne $wr.Count) {
            $wrM = Get-SILaMeasured -Read $wrRead -Query $wr.Kql
            if ($wr.Rows -ne [long]$wrM.Rows) {
                throw ([string]::Format($wrInv, '{0}: {1:N0} row(s) were read in {2} part(s), but Log Analytics holds {3} -- the read is not whole and nothing of it is used', $wrName, $wr.Rows, $wr.Parts,
                    $(if ($wrM.Rows -ge 0) { [string]::Format($wrInv, '{0:N0}', $wrM.Rows) } elseif ($wr.Count -ge 0) { [string]::Format($wrInv, '{0:N0} (counted before; not countable after)', $wr.Count) } else { 'a number that could not be counted' })))
            }
        }
        if ($Log) { & $Log 'INFO' ([string]::Format($wrInv, '  {0}: read whole in {1} part(s), {2:N0} row(s), as counted', $wrName, $wr.Parts, $wr.Rows)) }
    }
    [pscustomobject]@{ Exists = $true; Rows = $wr.Rows; Parts = $wr.Parts }
}

function Read-SIDataIdentityIndex {
    <# The newest asset map as the identity index (New-SIDataIdentityIndex), built part by part: no more than one part's rows are
       held beside it. A map that does not exist yet = an empty index; a map that cannot be read whole throws. #>
    param([Parameter(Mandatory)][scriptblock]$ReadOrSkip, [datetime]$WindowEnd = [datetime]::UtcNow, [scriptblock]$Log)
    $mapIndex = @{}
    $null = Read-SIDataWhole -ReadOrSkip $ReadOrSkip -Table 'SI_ObjectMap_CL' -Kql (Get-SIDataObjectMapKql -WindowEnd $WindowEnd) -PinLet 'snap' -What 'the correlation map' -Log $Log -OnRows {
        param($mapPart)
        $null = New-SIDataIdentityIndex -MapRows $mapPart -Into $mapIndex
    }
    $mapIndex
}

function Invoke-SIDataLoadRecommendations {
    <# The recommendations in force at one collection's time -> sidata.Recommendation, a page at a time. Returns the rows written. #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId,
          [Parameter(Mandatory)]$Set, [hashtable]$AssetOfId = @{}, [ref]$ChunkChars, [scriptblock]$Log)
    $cid = $CollectionId
    $tText = Format-SIDataSqlTime -Time $Item.CollectionTime
    $set = $Set
    # ---- recommendations in force at that time ------------------------------------------------------------------
    # A large tenant's snapshot is larger than one answer, so it is read in pages like the findings: the pages are
    # planned from its measured size, and each page is stored before the next is read.
    $recState = @{ Written = 0L }
    try {
        $recPlanned = 1; $recEmpty = $false
        $recSize = @(& $Query (Get-SIDataRecommendationsKql -AsOf $Item.CollectionTime -Measure)) | Select-Object -First 1
        if ($recSize -and $recSize.PSObject.Properties['PageRows']) {
            $recRowCount = [long](ConvertTo-SIDataNumber $recSize.PageRows)
            $recEmpty = ($recRowCount -le 0)
            $recPlanned = Get-SIDataPartitionCount -Rows $recRowCount -Bytes ([double](ConvertTo-SIDataNumber $recSize.PageBytes))
        }
        # #1416 (a): the snapshot read is never presented as whole when it is not -- no complete snapshot left in the window
        # (the accepted-snapshot rule's step 3): said plainly with the collection; Risk Analysis ends every report that reads
        # it as not complete, so no finding is closed off it
        if (-not $recEmpty -and (Get-Command -Name Get-SIAzureRecPartialKql -ErrorAction SilentlyContinue)) {
            $recPartial = ''
            try { $recPartial = Get-SIAzureRecPartialReason -Rows @(& $Query (Get-SIAzureRecPartialKql -AsOf $Item.CollectionTime)) }
            catch { $recPartial = ''; & $Log 'WARN' ("  {0}: whether the Defender for Cloud recommendation snapshot is complete could not be read ({1}) -- the recommendations are stored as read" -f $tText, (([string]$_.Exception.Message -split "`n") | Select-Object -First 1)) }
            if ($recPartial) { & $Log 'WARN' ("  {0}: the Defender for Cloud recommendations stored with this collection are NOT complete -- {1}. They are stored as read; what is missing from them is unknown, not resolved." -f $tText, $recPartial) }
        }
        if (-not $recEmpty) {
            $recSql = Get-SIDataInsertRecommendationSql
            $recKql = {
                param($cuts, $countOnly)
                Get-SIDataRecommendationsKql -AsOf $Item.CollectionTime -PageFilter (Get-SIDataPageFilter -Cuts $cuts) -CountOnly:([bool]$countOnly)
            }
            $onRecRows = {
                param($rows)
                $items = New-Object System.Collections.Generic.List[string]
                $chars = 0L
                for ($ri = 0; $ri -lt $rows.Count; $ri++) {
                    $r = $rows[$ri]
                    $rows[$ri] = $null
                    if (-not $r) { continue }
                    $json = ConvertTo-SIDataRecommendationJson -Row $r -AssetOfId $AssetOfId -KeyOf $set.KeyOf -TierOf $set.TierOf
                    $items.Add($json)
                    $chars += $json.Length + 1
                }
                if ($items.Count -gt 0) {
                    $recLong = Format-SIDataTooLong -Columns (Measure-SIDataTooLong -Sql $recSql -Items $items.ToArray()).Columns
                    if ($recLong) { & $Log 'WARN' ("  {0}: Defender for Cloud recommendations: {1}" -f $tText, $recLong) }
                    $recState.Written += Write-SIDataJsonRows -Invoke $Invoke -Sql $recSql -Items $items.ToArray() -Params @{ CollectionId = $cid } -ChunkChars $ChunkChars -What 'recommendations'
                }
                $chars
            }
            [void](Read-SIDataPages -Query $Query -KqlOf $recKql -Pages $recPlanned -OnRows $onRecRows -What ('recommendations of ' + $tText) -Log $Log)
        }
    }
    catch {
        if (Test-SIKqlTableMissing -ErrorRecord $_ -TableName 'SI_AzureRecommendation_CL') { & $Log 'WARN' 'SI_AzureRecommendation_CL does not exist in this workspace yet -- no recommendations stored.' }
        else { throw }
    }
    $recState.Written
}
# =====================================================================================================================
#  ONE INCOMPLETE REPORT DOES NOT HOLD A WHOLE RUN -- PER-REPORT LOADING (owner 2026-10-14: "one missing report must not
#  block the whole flow"). A Risk Analysis run in which a report could not be completed (its verdict NotComplete in
#  sidata.RaReportStatus -- a short answer, a query that failed, a report not in the run) is loaded like any other: every
#  report that IS complete is current at once. For each report that is NOT complete:
#    * the rows this run did store for it are KEPT (never removed);
#    * the rows of its LAST COMPLETE collection that this run did not return are CARRIED into this collection, each marked
#      with the time of that collection (sidata.Finding.CarriedFrom) -- shown "from <date>", never as current, never
#      dropped: what is missing from a report that could not be completed is UNKNOWN, not resolved;
#    * no complete earlier result: #1746 (owner 2026-12-19) the report shows NO rows -- this run's rows of it are removed --
#      marked "not complete in this run -- no result yet" (before: this run's rows were shown, marked as not complete);
#    * per report, what was done is stored (sidata.CollectionReportCarry) and said on the collection (sidata.CollectionPartial,
#      by 'per report' when every cause of the run's incompleteness is a named report -- the run's own judgement,
#      sidata.Collection.RaPartialScope; anything else keeps the whole-collection partial mark as before).
#  The closes act per report too (Resolve-SIReportScopedComplete, close-loop\_shared\SI-VulnDesired.ps1): a report that is
#  not complete closes nothing, the complete ones close as usual. A database the updater has not updated yet (no
#  CarriedFrom column / CollectionReportCarry table) is said once and gets the whole-collection mark as before.
# =====================================================================================================================
$script:SIDataPerReportBy = 'per report'

function Get-SIDataCarrySchemaCheckSql {
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'CarriedFrom') IS NOT NULL AND OBJECT_ID('sidata.CollectionReportCarry') IS NOT NULL AND OBJECT_ID('sidata.RaReportStatus') IS NOT NULL AND OBJECT_ID('sidata.CollectionPartial') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataViewsRowCounts {
    <# PURE. #1318 The finding rows the views step covered, over its collections: Worked = worked out by the data sync,
       Stored = stored with their values when Risk Analysis inserted them (SI_Data_ParseAtInsert on), Total = both. #>
    param([AllowEmptyCollection()][object[]]$Derived = @())
    $w = 0L; $s = 0L; $f = 0L
    foreach ($d in @($Derived)) {
        if (-not $d) { continue }
        $w += [long]$d.Findings; $f += [long]$d.Facets
        if ($d.PSObject.Properties['TypedAtInsert'] -and [string]$d.ParseAtInsert -eq 'on') { $s += [long]$d.TypedAtInsert }
    }
    [pscustomobject]@{ Worked = $w; Stored = $s; Total = $w + $s; Facets = $f }
}

function Format-SIDataViewsLine {
    <# PURE. The views step's line: with rows stored with their values at insert, both counts; else as before. #>
    param([AllowEmptyCollection()][object[]]$Derived = @())
    $c = Get-SIDataViewsRowCounts -Derived $Derived
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $n = @($Derived | Where-Object { $_ }).Count
    if ($c.Stored -gt 0) {
        return [string]::Format($inv, "views       : {0} collection(s) got their views' data ({1} finding row(s) stored with their values at insert, {2} worked out here, {3} aggregate row(s))", $n, $c.Stored, $c.Worked, $c.Facets)
    }
    [string]::Format($inv, "views       : {0} collection(s) got their views' data ({1} finding row(s), {2} aggregate row(s))", $n, $c.Worked, $c.Facets)
}

function Get-SIDataCarryColumnsSql {
    <# The columns of sidata.Finding a carried row takes from its source row (every stored column but its own id, its collection, the carry mark and Risk Analysis' per-run bookkeeping).
       #1318 never the parse-at-insert marks (TypedOnInsert, TypedStatement): a carried row is derived by the data sync as before. #>
    "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('sidata.Finding') AND is_identity = 0 AND is_computed = 0 AND name NOT IN ('FindingId', 'CollectionId', 'CarriedFrom', 'RaReport', 'RaBucket', 'RaSeq', 'RaDedup', 'RaSort', 'RaInView', 'TypedOnInsert', 'TypedStatement') ORDER BY column_id"
}

function Get-SIDataCarryMaxDays {
    <# PURE. How old a carried report result may be: NO LIMIT (owner 2026-10-22: "remove the 7 days"). A report that could
       not be completed always carries its last complete result, however old, shown with its date -- never dropped, never
       closed. 0 = no limit. -Value is accepted and ignored (the source-dropout setting no longer bounds the carry). #>
    param($Value)
    0
}

# #1323 stability + data-quality review: the carry is NOT one statement any more. A held report can be ~1 M rows with their
# documents; one INSERT in one transaction on S3 is a heavy log, holds locks the Risk Analysis writes wait on, can time out,
# and a rollback after the exact clear (below) would leave the report with NO rows. So, per collection:
#   1. PLAN (Get-SIDataCarrySql, one short statement): which reports, from which last complete collection; the INTENT is
#      written first -- sidata.ViewState 'carry:<collection>' (the collection is never marked Complete while it is there,
#      Get-SIDataCompleteCollectionSql) and per report a mark 'xc:<collection>:<hash>' = 'f=<from collection>;l=<last
#      source FindingId carried>' (the source collection is PINNED by it: a retry carries from the same one);
#   2. CLEAR (Get-SIDataCarryClearSql, batched): a report held for 'unreadable-slices' loses this run's rows first, so it
#      shows EXACTLY its last complete result (owner: no mixing);
#   3. RANGES (Get-SIDataCarryRangeSql): the source rows in FindingId ranges, each range its own transaction together with
#      its mark -- a range is in exactly once, a retry goes on after the last one (sized from each range's measured time);
#   4. FINISH (Get-SIDataCarryFinishSql): the rows read back -- carried = the source's (exact: every source row; else every
#      source row this run has no row of the same finding for) -- then the per-report record, and the marks go, in ONE
#      transaction. A count that does not match: nothing is recorded, the marks stay, the caller's load fails and the next
#      data sync finishes it.
function Get-SIDataCarrySql {
    <#
        THE PLAN (see above): the incomplete reports of the collection's run, the last collection in which each was complete
        (its verdict there was not NotComplete; a collection from before the verdicts existed counts when it carries no
        verdict at all and no partial mark), and the intent marks. Answers one row per report: ReportName, FromId, FromTime,
        Reason, TooOldTime, MaxDays, Exact (held for 'unreadable-slices' with a last complete result), Mark, Done (1: the
        carry of this collection was finished before -- nothing is written again), Last, SrcMax, SrcMin.
        @MaxDays: a last complete result OLDER than that many days before this collection is not carried; 0 = no limit.
        -Columns is accepted for the callers of before (the plan takes no column).
    #>
    param([string[]]$Columns = @())
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c INT = CONVERT(int, @CollectionId);
DECLARE @t DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @c);
DECLARE @pend NVARCHAR(64) = N'carry:' + CONVERT(nvarchar(20), @c);
-- the marks of collections that are gone
DELETE v FROM sidata.ViewState v
WHERE (v.Name LIKE N'carry:%' AND NOT EXISTS (SELECT 1 FROM sidata.Collection x WHERE x.CollectionId = TRY_CONVERT(int, SUBSTRING(v.Name, 7, 20))))
   OR (v.Name LIKE N'xc:%' AND NOT EXISTS (SELECT 1 FROM sidata.Collection x WHERE x.CollectionId = TRY_CONVERT(int, SUBSTRING(v.Name, 4, IIF(CHARINDEX(N':', v.Name + N':', 4) > 4, CHARINDEX(N':', v.Name + N':', 4) - 4, 0)))));
DECLARE @inc TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY, Reason NVARCHAR(2000) NULL);
INSERT @inc SELECT ReportName, MAX(Reason) FROM sidata.RaReportStatus WHERE CollectionTime = @t AND Grain = N'Detailed' AND State = N'NotComplete' GROUP BY ReportName;
DECLARE @max INT = ISNULL(TRY_CONVERT(int, @MaxDays), 0);
DECLARE @src TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY, FromId INT NULL, FromTime DATETIME2(3) NULL, Reason NVARCHAR(2000) NULL, TooOldTime DATETIME2(3) NULL,
                    Mark NVARCHAR(64) NOT NULL, Exact BIT NOT NULL DEFAULT 0);
INSERT @src (ReportName, FromId, FromTime, Reason, TooOldTime, Mark) SELECT i.ReportName,
       CASE WHEN @max > 0 AND g.CollectionTime < DATEADD(day, -@max, @t) THEN NULL ELSE g.CollectionId END,
       CASE WHEN @max > 0 AND g.CollectionTime < DATEADD(day, -@max, @t) THEN NULL ELSE g.CollectionTime END,
       i.Reason,
       CASE WHEN @max > 0 AND g.CollectionTime < DATEADD(day, -@max, @t) THEN g.CollectionTime END,
       N'xc:' + CONVERT(nvarchar(20), @c) + N':' + LEFT(CONVERT(nvarchar(64), HASHBYTES('SHA2_256', i.ReportName), 2), 40)
FROM @inc i OUTER APPLY (
    SELECT TOP (1) p.CollectionId, p.CollectionTime FROM sidata.Collection p
    WHERE p.Kind = N'Detailed' AND p.Status = N'Complete' AND p.CollectionId <> @c AND p.CollectionTime < @t$(if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { Get-SIDataLiveFilter -Alias p })
      AND (EXISTS (SELECT 1 FROM sidata.RaReportStatus s WHERE s.CollectionTime = p.CollectionTime AND s.Grain = N'Detailed' AND s.ReportName = i.ReportName AND s.State <> N'NotComplete')
           OR (NOT EXISTS (SELECT 1 FROM sidata.RaReportStatus s WHERE s.CollectionTime = p.CollectionTime AND s.Grain = N'Detailed')
               AND NOT EXISTS (SELECT 1 FROM sidata.CollectionPartial x WHERE x.CollectionId = p.CollectionId)))
    ORDER BY p.CollectionTime DESC) g;
-- a carry already begun keeps its source collection (the mark pins it) -- only while that source is still a LIVE complete
-- collection (#1323 data-quality review 2: a pin checked only for the row's existence carried 0 rows from a source the
-- retention had retired, the read-back 0 = 0 passed, and the report was published EMPTY). A pin whose source is no longer
-- live is answered PinLost = 1: the caller drops what was carried from it and plans again from a live source, or -- none
-- left -- fails closed (the report stays held, the collection is never marked complete).
DECLARE @pinLost TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY);
INSERT @pinLost (ReportName)
SELECT s.ReportName FROM @src s CROSS APPLY (SELECT TRY_CONVERT(int, SUBSTRING(v.Value, 3, IIF(CHARINDEX(N';', v.Value + N';') > 3, CHARINDEX(N';', v.Value + N';') - 3, 0))) AS F FROM sidata.ViewState v WHERE v.Name = s.Mark) m
WHERE EXISTS (SELECT 1 FROM sidata.ViewState v WHERE v.Name = @pend)
  AND (m.F IS NULL OR NOT EXISTS (SELECT 1 FROM sidata.Collection x WHERE x.CollectionId = m.F AND x.Kind = N'Detailed' AND x.Status = N'Complete'$(if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { Get-SIDataLiveFilter -Alias x })));
UPDATE s SET FromId = m.F, FromTime = (SELECT x.CollectionTime FROM sidata.Collection x WHERE x.CollectionId = m.F), TooOldTime = NULL
FROM @src s CROSS APPLY (SELECT TRY_CONVERT(int, SUBSTRING(v.Value, 3, IIF(CHARINDEX(N';', v.Value + N';') > 3, CHARINDEX(N';', v.Value + N';') - 3, 0))) AS F FROM sidata.ViewState v WHERE v.Name = s.Mark) m
WHERE EXISTS (SELECT 1 FROM sidata.ViewState v WHERE v.Name = @pend) AND m.F IS NOT NULL AND s.ReportName NOT IN (SELECT l.ReportName FROM @pinLost l);
-- #1323 review (owner: no mixing): a report HELD for slices that could not be read and that HAS a last complete result
-- shows EXACTLY that result, row for row (the clear and the ranges below)
DECLARE @exact TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY);
IF COL_LENGTH('sidata.RaReportStatus', 'HoldKind') IS NOT NULL
BEGIN
    DECLARE @xq NVARCHAR(MAX) = N'SELECT DISTINCT s.ReportName FROM sidata.RaReportStatus s WHERE s.CollectionTime = @t AND s.Grain = N''Detailed'' AND s.State = N''NotComplete'' AND s.HoldKind = N''unreadable-slices'''
        + CASE WHEN COL_LENGTH('sidata.RaReportStatus', 'HeldRaReport') IS NOT NULL THEN N' AND s.HeldRaReport IS NULL' ELSE N'' END;
    INSERT @exact (ReportName) EXEC sp_executesql @xq, N'@t datetime2(3)', @t = @t;
    UPDATE s SET Exact = 1 FROM @src s WHERE s.FromId IS NOT NULL AND s.ReportName IN (SELECT e.ReportName FROM @exact e);
END
-- #1746 (owner 2026-12-19: "when we excempt reports then run must be trusted"): a run whose every cause is a named report
-- (RaPartialScope 'reports') may be published as the trusted run -- so EVERY report of it that is not complete shows exactly
-- its last complete result (no mix inside a report), and one with no complete earlier result shows no rows (Scope, below:
-- the caller removes this run's rows of it). Any other run (scope 'run' / not recorded) is carried as before. A carry this
-- release finds BEGUN the old way (ranges carried already, this run's rows still there) is finished the old way: its
-- read-back must match what it began with.
DECLARE @scope NVARCHAR(16) = N'';
IF COL_LENGTH('sidata.Collection', 'RaPartialScope') IS NOT NULL
    EXEC sp_executesql N'SELECT @s = ISNULL(RaPartialScope, N'''') FROM sidata.Collection WHERE CollectionId = @c', N'@c int, @s nvarchar(16) OUTPUT', @c = @c, @s = @scope OUTPUT;
IF @scope = N'reports'
    UPDATE s SET Exact = 1 FROM @src s
    WHERE s.FromId IS NOT NULL
      AND NOT (ISNULL((SELECT TRY_CONVERT(bigint, SUBSTRING(v.Value, CHARINDEX(N';l=', v.Value) + 3, 30)) FROM sidata.ViewState v WHERE v.Name = s.Mark), 0) > 0
               AND EXISTS (SELECT 1 FROM sidata.Finding f WHERE f.CollectionId = @c AND f.ReportName = s.ReportName AND f.CarriedFrom IS NULL));
DECLARE @done BIT = CASE WHEN NOT EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = @pend) AND EXISTS (SELECT 1 FROM sidata.CollectionReportCarry WHERE CollectionId = @c) THEN 1 ELSE 0 END;
IF @done = 0 AND EXISTS (SELECT 1 FROM @src WHERE FromId IS NOT NULL)
BEGIN
    BEGIN TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM sidata.ViewState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @pend)
        INSERT sidata.ViewState (Name, Value) VALUES (@pend, N'pending');
    INSERT sidata.ViewState (Name, Value)
    SELECT s.Mark, N'f=' + CONVERT(nvarchar(20), s.FromId) + N';l=0' FROM @src s
    WHERE s.FromId IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.ViewState v WHERE v.Name = s.Mark);
    COMMIT TRANSACTION;
END
SELECT s.ReportName, s.FromId, s.FromTime, s.Reason, s.TooOldTime, @max AS MaxDays, s.Exact, s.Mark, @done AS Done, ISNULL(@scope, N'') AS Scope,
       CASE WHEN s.ReportName IN (SELECT l.ReportName FROM @pinLost l) THEN 1 ELSE 0 END AS PinLost,
       ISNULL((SELECT TRY_CONVERT(bigint, SUBSTRING(v.Value, CHARINDEX(N';l=', v.Value) + 3, 30)) FROM sidata.ViewState v WHERE v.Name = s.Mark), 0) AS Last,
       ISNULL((SELECT MAX(f.FindingId) FROM sidata.Finding f WHERE f.CollectionId = s.FromId AND f.ReportName = s.ReportName), 0) AS SrcMax,
       ISNULL((SELECT MIN(f.FindingId) FROM sidata.Finding f WHERE f.CollectionId = s.FromId AND f.ReportName = s.ReportName), 0) AS SrcMin
FROM @src s ORDER BY s.ReportName;
"@
}

function Get-SIDataCarryClearSql {
    <# #1323 review: ONE batch of this run's rows of a report held for 'unreadable-slices' (Invoke-SIDataBatchedDelete; a
       carried row is never removed). Only after the plan wrote the intent mark. #1746: also of a report not complete with NO
       earlier complete result (it shows no rows). #>
    "DELETE TOP (@Batch) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId) AND ReportName = @ReportName AND CarriedFrom IS NULL; SELECT @@ROWCOUNT;"
}

function Get-SIDataCarryDropCarriedSql {
    <# #1323 data-quality review 2: ONE batch of the rows a carry brought into the collection for a report from a source that is
       no longer kept (Invoke-SIDataBatchedDelete; this run's own rows are never removed here). #>
    "DELETE TOP (@Batch) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId) AND ReportName = @ReportName AND CarriedFrom IS NOT NULL; SELECT @@ROWCOUNT;"
}

function Get-SIDataCarrySameFindingSql {
    <#
        PURE. THE CARRY'S ONE RULE "this run has a row of the same finding" for source row -Source of collection -Target, as a
        NOT EXISTS condition: a row of this run's own (CarriedFrom NULL) of the same report with the same asset and
        configuration -- or the same title when the source row has no configuration. Exactly the rule of before
        (ISNULL(k.AssetKey, '') = ISNULL(f.AssetKey, '')), written so the asset is a SEEK on the collection's rows by asset
        (the existing index IX_Finding_Views (CollectionId, AssetKey), which carries ReportName, ConfigurationId and Title):
        ISNULL(k, '') = ISNULL(f, '') holds exactly when k is not NULL and k = ISNULL(f, ''), or k is NULL and
        ISNULL(f, '') = ''. Before (2026-11-30, a large install): the ISNULL around the row's own column read every row of the
        collection for every range -- ~20 s per range, all of it the same.
    #>
    param([string]$Target = '@c', [string]$Source = 'f')
    $same = "k.ReportName = $Source.ReportName AND k.CarriedFrom IS NULL AND ISNULL(k.ConfigurationId, N'') = ISNULL($Source.ConfigurationId, N'') AND ($Source.ConfigurationId IS NOT NULL OR ISNULL(k.Title, N'') = ISNULL($Source.Title, N''))"
    "NOT EXISTS (SELECT 1 FROM sidata.Finding k WHERE k.CollectionId = $Target AND k.AssetKey = ISNULL($Source.AssetKey, N'') AND $same)
                  AND NOT (ISNULL($Source.AssetKey, N'') = N'' AND EXISTS (SELECT 1 FROM sidata.Finding k WHERE k.CollectionId = $Target AND k.AssetKey IS NULL AND $same))"
}

function Get-SIDataCarryRangeSql {
    <#
        ONE range of a report's source rows (FindingId after the mark's last, up to @UpTo), in its own transaction together with
        its mark: in exactly once. @Exact = 1 (a held report shown exactly): every source row; else (as before) only a source
        row this run has no row of the same finding for (AssetKey + ConfigurationId, or + Title without one). Answers the rows
        added. -Columns: Get-SIDataCarryColumnsSql's names (checked; nothing else reaches the statement).
    #>
    param([Parameter(Mandatory)][string[]]$Columns)
    $safe = @($Columns | Where-Object { $_ -match '^[A-Za-z_][A-Za-z0-9_]*$' })
    $list = ($safe | ForEach-Object { '[{0}]' -f $_ }) -join ', '
    $cols = ($safe | ForEach-Object { 'f.[{0}]' -f $_ }) -join ', '
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c INT = CONVERT(int, @CollectionId);
DECLARE @src INT = CONVERT(int, @FromId);
DECLARE @hi BIGINT = CONVERT(bigint, @UpTo);
DECLARE @ft DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @src);
DECLARE @n INT = 0;
BEGIN TRANSACTION;
DECLARE @last BIGINT = (SELECT TRY_CONVERT(bigint, SUBSTRING(Value, CHARINDEX(N';l=', Value) + 3, 30)) FROM sidata.ViewState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Mark);
IF @last IS NOT NULL AND @last < @hi
BEGIN
    INSERT sidata.Finding (CollectionId, $list, CarriedFrom)
    SELECT @c, $cols, @ft
    FROM sidata.Finding f
    WHERE f.CollectionId = @src AND f.ReportName = @ReportName AND f.FindingId > @last AND f.FindingId <= @hi
      AND (CONVERT(int, @Exact) = 1 OR ($(Get-SIDataCarrySameFindingSql -Target '@c' -Source 'f')));
    SET @n = @@ROWCOUNT;
    UPDATE sidata.ViewState SET Value = N'f=' + CONVERT(nvarchar(20), @src) + N';l=' + CONVERT(nvarchar(20), @hi), UpdatedAt = SYSUTCDATETIME() WHERE Name = @Mark;
END
COMMIT TRANSACTION;
SELECT @n;
"@
}

function Get-SIDataCarryFinishSql {
    <#
        THE READ-BACK and the record (see above). @Plan: the plan's rows (JSON). @Done = 1: only the record is answered. Else
        per carried report the rows are counted -- carried = the source's (exact: every source row and none of this run;
        else every source row this run has no row of the same finding for) -- and only when every one matches the record
        is written and the marks go, in one transaction. Answers the record rows (Ok = 1) or the reports that do not match
        (Ok = 0, Expected, Carried, ThisRun) and writes nothing.
    #>
    (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c INT = CONVERT(int, @CollectionId);
DECLARE @pend NVARCHAR(64) = N'carry:' + CONVERT(nvarchar(20), @c);
DECLARE @r TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY, FromId INT NULL, FromTime DATETIME2(3) NULL, Reason NVARCHAR(2000) NULL, Exact BIT NOT NULL, Mark NVARCHAR(64) NULL, TooOldTime DATETIME2(3) NULL);
INSERT @r SELECT j.ReportName, j.FromId, CONVERT(datetime2(3), NULLIF(j.FromTime, N''), 126), j.Reason, ISNULL(j.Exact, 0), j.Mark, CONVERT(datetime2(3), NULLIF(j.TooOldTime, N''), 126)
FROM OPENJSON(@Plan) WITH (ReportName nvarchar(256), FromId int, FromTime nvarchar(40), Reason nvarchar(2000), Exact bit, Mark nvarchar(64), TooOldTime nvarchar(40)) j;
IF CONVERT(int, @Done) = 0
BEGIN
    DECLARE @chk TABLE (ReportName NVARCHAR(256) NOT NULL, Expected BIGINT NOT NULL, Carried BIGINT NOT NULL, ThisRun BIGINT NOT NULL, Exact BIT NOT NULL);
    INSERT @chk SELECT r.ReportName,
        (SELECT COUNT_BIG(*) FROM sidata.Finding f WHERE f.CollectionId = r.FromId AND f.ReportName = r.ReportName
            AND (r.Exact = 1 OR ({SAME}))),
        (SELECT COUNT_BIG(*) FROM sidata.Finding f WHERE f.CollectionId = @c AND f.ReportName = r.ReportName AND f.CarriedFrom IS NOT NULL),
        (SELECT COUNT_BIG(*) FROM sidata.Finding f WHERE f.CollectionId = @c AND f.ReportName = r.ReportName AND f.CarriedFrom IS NULL),
        r.Exact
    FROM @r r WHERE r.FromId IS NOT NULL;
    IF EXISTS (SELECT 1 FROM @chk WHERE Expected <> Carried OR (Exact = 1 AND ThisRun > 0))
    BEGIN
        SELECT ReportName, Expected, Carried, ThisRun, CAST(0 AS bit) AS Ok FROM @chk WHERE Expected <> Carried OR (Exact = 1 AND ThisRun > 0) ORDER BY ReportName;
        RETURN;
    END
    BEGIN TRANSACTION;
    DELETE FROM sidata.CollectionReportCarry WHERE CollectionId = @c OR NOT EXISTS (SELECT 1 FROM sidata.Collection x WHERE x.CollectionId = sidata.CollectionReportCarry.CollectionId);
    INSERT sidata.CollectionReportCarry (CollectionId, ReportName, FromCollectionId, FromTime, CarriedRows, ThisRunRows, Reason)
    SELECT @c, r.ReportName, r.FromId, r.FromTime,
           (SELECT COUNT(*) FROM sidata.Finding f WHERE f.CollectionId = @c AND f.ReportName = r.ReportName AND f.CarriedFrom IS NOT NULL),
           (SELECT COUNT(*) FROM sidata.Finding f WHERE f.CollectionId = @c AND f.ReportName = r.ReportName AND f.CarriedFrom IS NULL),
           LEFT(r.Reason, 2000)
    FROM @r r;
    DELETE FROM sidata.ViewState WHERE Name = @pend OR Name IN (SELECT r.Mark FROM @r r WHERE r.Mark IS NOT NULL);
    COMMIT TRANSACTION;
END
SELECT x.ReportName, x.FromCollectionId, x.FromTime, x.CarriedRows, x.ThisRunRows, x.Reason, CAST(1 AS bit) AS Ok,
       (SELECT r.TooOldTime FROM @r r WHERE r.ReportName = x.ReportName) AS TooOldTime, CONVERT(int, @MaxDays) AS MaxDays
FROM sidata.CollectionReportCarry x WHERE x.CollectionId = @c ORDER BY x.ReportName;
'@).Replace('{SAME}', (Get-SIDataCarrySameFindingSql -Target '@c' -Source 'f'))
}

function Get-SIDataScopeSql {
    <# What the run's incompleteness covers, as Risk Analysis judged it (sidata.Collection.RaPartialScope): 'reports' | 'run' | '' (not recorded). #>
    @'
IF COL_LENGTH('sidata.Collection', 'RaPartialScope') IS NULL SELECT CAST(N'' AS NVARCHAR(16));
ELSE EXEC sp_executesql N'SELECT ISNULL((SELECT RaPartialScope FROM sidata.Collection WHERE CollectionId = CONVERT(int, @c)), N'''')', N'@c nvarchar(20)', @c = @CollectionId;
'@
}

function Format-SIDataCarryText {
    <#
        PURE. The words of the per-report mark and log lines: per report "from <date> -- this run's report could not be
        completed", or that no complete earlier result exists. -Rows: Get-SIDataCarrySql's rows. Returns @{ Text; Lines }.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $g = { param($r, [string]$n) if ($r -is [System.Collections.IDictionary]) { $v = $r[$n] } elseif ($r.PSObject.Properties[$n]) { $v = $r.$n } else { $v = $null }; if ($v -is [System.DBNull]) { $null } else { $v } }
    $parts = New-Object System.Collections.Generic.List[string]
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $name = [string](& $g $r 'ReportName'); if (-not $name) { continue }
        $why = ([string](& $g $r 'Reason')).Trim()
        $why = ([regex]::Replace($why, '\s*\((?:audit\s*)?#\d+\)', '')).Trim()
        if ($why.Length -gt 200) { $why = $why.Substring(0, 197) + '...' }
        $from = & $g $r 'FromTime'
        $carried = [int](& $g $r 'CarriedRows'); $own = [int](& $g $r 'ThisRunRows')
        if ($null -ne $from -and "$from" -ne '') {
            $ft = ConvertTo-SIDataUtc $from
            $p = [string]::Format($inv, "{0}: from {1:yyyy-MM-dd HH:mm} UTC -- this run's report could not be completed", $name, $ft)
            $l = [string]::Format($inv, "{0}: this run's report could not be completed -- its last complete result (from {1:yyyy-MM-dd HH:mm} UTC) is shown: {2} row(s) carried, {3} row(s) this run did return kept; nothing of it is closed", $name, $ft, $carried, $own)
        } elseif ($null -ne (& $g $r 'TooOldTime') -and "$(& $g $r 'TooOldTime')" -ne '') {
            $ot = ConvertTo-SIDataUtc (& $g $r 'TooOldTime'); $md = [int](& $g $r 'MaxDays')
            $p = [string]::Format($inv, "{0}: this run's report could not be completed; its last complete result (from {1:yyyy-MM-dd HH:mm} UTC) is older than {2} day(s) and is not shown -- the {3} row(s) this run did return are shown, not complete", $name, $ot, $md, $own)
            $l = $p + '; nothing of it is closed'
        } elseif ($own -gt 0) {
            # (a record from before #1746: this run's rows of it were kept and shown)
            $p = [string]::Format($inv, "{0}: this run's report could not be completed and no complete earlier result exists -- the {1} row(s) it did return are shown, not complete", $name, $own)
            $l = $p + '; nothing of it is closed'
        } else {
            # #1746: no complete earlier result -- the report shows no rows until a run completes it
            $p = [string]::Format($inv, "{0}: not complete in this run and no complete earlier result exists -- no result yet, it shows no rows", $name)
            $l = $p + '; nothing of it is closed'
        }
        if ($why) { $p += ' (' + $why + ')'; $l += ' (' + $why + ')' }
        $parts.Add($p); $lines.Add($l)
    }
    [pscustomobject]@{ Text = ($parts -join '; '); Lines = $lines.ToArray() }
}

function Invoke-SIDataCarryRanged {
    <#
        THE CARRY OF ONE COLLECTION (see "the carry is NOT one statement" above): plan + intent, the exact clear, the ranges,
        the read-back and the record. Answers the record rows (ReportName, FromCollectionId, FromTime, CarriedRows,
        ThisRunRows, Reason, AddedNow, TooOldTime, MaxDays). Throws when a report's rows read back do not match its source
        (the marks stay: the collection is not marked Complete and the next data sync finishes it). -RangeRows: the first
        range's size in source FindingIds; each next one follows the last one's measured time (Get-SIDataNextSize).
    #>
    param([Parameter(Mandatory)][int]$CollectionId, [Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string[]]$Columns,
          [scriptblock]$Log, [long]$RangeRows = 20000, [long]$TargetMs = 5000,
          # progress inside the load: a line (and the step's progress record through -ProgressInvoke) at most every
          # -ProgressSeconds while a report is carried
          [int]$ProgressSeconds = 180, [scriptblock]$ProgressInvoke,
          # 3.1.83 review round 2: a delete of the carry SQL Server refuses beside an index build paused between two idle windows
          # (Invoke-SIDataBatchedDelete stops) DEFERS the carry: -Deferred gets the build's words and nothing more is done -- the
          # intent marks stay, the collection is not marked complete and the next data sync finishes the carry (no row lost). A
          # caller that takes no deferral gets an error, as before.
          [ref]$Deferred)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $defer = {
        param([string]$why)
        $w = if ($why) { $why } else { 'a paused index build' }
        if (-not $Deferred) { throw ('the carry could not remove rows beside {0} -- the collection is not marked complete; the next data sync finishes the carry' -f $w) }
        $Deferred.Value = $w
    }
    $ProgressClock = [Diagnostics.Stopwatch]::StartNew()
    $max = [string](Get-SIDataCarryMaxDays)
    $plan = @(@(& $Invoke (Get-SIDataCarrySql) @{ CollectionId = [string]$CollectionId; MaxDays = $max } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['ReportName'] })
    $v = { param($r, [string]$n) $x = $r[$n]; if ($x -is [System.DBNull]) { $null } else { $x } }
    # #1323 data-quality review 2: a PINNED source that is no longer live (retired, removed, no longer complete) is never read
    # back as "0 = 0". What was carried from it goes, its mark goes, and the report is planned again from a live source; no live
    # source left = FAIL CLOSED -- the report stays held and the collection is not marked complete (never published with the
    # report empty).
    $lost = @($plan | Where-Object { [int](& $v $_ 'PinLost') -eq 1 })
    if ($lost.Count) {
        $none = @($lost | Where-Object { $null -eq (& $v $_ 'FromId') })
        if ($none.Count) {
            throw ('the carry of {0} was begun from a collection that is no longer kept, and no other complete result of it is left -- the report stays held and the collection is not marked complete (never shown with the report empty)' -f ((@($none | ForEach-Object { [string]$_['ReportName'] })) -join ', '))
        }
        foreach ($r in $lost) {
            $b = [long]5000
            $cst = $false; $csw = ''
            $gone = Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataCarryDropCarriedSql) -Params @{ CollectionId = [string]$CollectionId; ReportName = [string]$r['ReportName'] } -BatchSize ([ref]$b) -Stopped ([ref]$cst) -StopWhy ([ref]$csw)
            # (deferred: its mark stays -- the next data sync finds the pin lost again and removes the rest first)
            if ($cst) { & $defer $csw; return @() }
            $null = & $Invoke 'SET NOCOUNT ON; DELETE FROM sidata.ViewState WHERE Name = @Mark; SELECT @@ROWCOUNT;' @{ Mark = [string]$r['Mark'] } 'scalar'
            if ($Log) { & $Log 'WARN' ("  per report  : {0}: the collection its carry was begun from is no longer kept -- {1} row(s) carried from it removed; carried again from its last complete result that is kept" -f [string]$r['ReportName'], $gone) }
        }
        $plan = @(@(& $Invoke (Get-SIDataCarrySql) @{ CollectionId = [string]$CollectionId; MaxDays = $max } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['ReportName'] })
        if (@($plan | Where-Object { [int](& $v $_ 'PinLost') -eq 1 }).Count) { throw 'the carry could not be planned again from a kept collection -- the report stays held and the collection is not marked complete' }
    }
    $done = [bool]($plan.Count -and [int](& $v $plan[0] 'Done') -eq 1)
    $added = @{}
    if (-not $done) {
        foreach ($r in $plan) {
            $name = [string]$r['ReportName']; $added[$name] = 0L
            $fromId = & $v $r 'FromId'
            if ($null -eq $fromId -and [string](& $v $r 'Scope') -ne 'reports') { continue }
            if ($null -eq $fromId) {
                # #1746 (owner 2026-12-19: "when we excempt reports then run must be trusted"): in a run whose every cause is a
                # named report (scope 'reports': it may be the trusted run), a report not complete with NO earlier complete
                # result shows NO rows -- never a part of a report as if it were the report. This run's rows of it are removed
                # (batched; a removal deferred beside an index build is finished by the next data sync -- the collection is
                # not marked complete before). It shows "not complete in this run -- no result yet" and closes nothing; the run
                # may then be the trusted run (sidata.CollectionHeldOnly). Any other run keeps them, shown, as before.
                $b = [long]5000
                $cst = $false; $csw = ''
                $gone = Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataCarryClearSql) -Params @{ CollectionId = [string]$CollectionId; ReportName = $name } -BatchSize ([ref]$b) -Stopped ([ref]$cst) -StopWhy ([ref]$csw)
                if ($cst) { & $defer $csw; return @() }
                if ($gone -gt 0 -and $Log) { & $Log 'INFO' ("  per report  : {0}: {1} row(s) of this run removed -- not complete in this run and no complete earlier result: it shows no rows (no result yet)" -f $name, $gone) }
                continue
            }
            $exact = [int](& $v $r 'Exact') -eq 1
            if ($exact) {
                $b = [long]5000
                $cst = $false; $csw = ''
                $gone = Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataCarryClearSql) -Params @{ CollectionId = [string]$CollectionId; ReportName = $name } -BatchSize ([ref]$b) -Stopped ([ref]$cst) -StopWhy ([ref]$csw)
                # (deferred: the intent mark stays; the next data sync clears the rest and carries the report)
                if ($cst) { & $defer $csw; return @() }
                if ($gone -gt 0 -and $Log) { & $Log 'INFO' ("  per report  : {0}: {1} row(s) of this run removed -- it shows exactly its last complete result" -f $name, $gone) }
            }
            $last = [long](& $v $r 'Last'); $srcMax = [long](& $v $r 'SrcMax'); $srcMin = [long](& $v $r 'SrcMin')
            if ($last -lt ($srcMin - 1)) { $last = $srcMin - 1 }
            $size = [Math]::Max(500L, $RangeRows)
            $rangeSql = Get-SIDataCarryRangeSql -Columns $Columns
            # 2026-11-30 each range's size from this report's own measurements (a part every range costs + a part per id):
            # a fixed cost per range no longer halves the size to its floor and stays there (Get-SIDataNextSize -Fit)
            $fit = $null; if (Get-Command -Name New-SIDataSizeFit -ErrorAction SilentlyContinue) { $fit = New-SIDataSizeFit }
            $walkFrom = $last; $span = [Math]::Max(1L, $srcMax - $walkFrom)
            while ($last -lt $srcMax) {
                $hi = [Math]::Min($srcMax, $last + $size)
                $sw = [Diagnostics.Stopwatch]::StartNew()
                $n = [long](& $Invoke $rangeSql @{ CollectionId = [string]$CollectionId; FromId = [string]$fromId; ReportName = $name; Mark = [string]$r['Mark']
                                                   UpTo = $hi.ToString($inv); Exact = $(if ($exact) { '1' } else { '0' }) } 'scalar')
                $sw.Stop()
                $added[$name] += $n
                $last = $hi
                $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 500 -Fit $fit
                # progress inside the load (a carry can take a long time): rows carried so far and how much of the earlier
                # result is read, every few minutes -- in the log and in the step's progress record
                if ($last -lt $srcMax -and $ProgressClock.Elapsed.TotalSeconds -ge $ProgressSeconds) {
                    $ProgressClock.Restart()
                    $pct = [int][Math]::Floor(100.0 * [double]($last - $walkFrom) / [double]$span)
                    if ($Log) { & $Log 'INFO' ([string]::Format($inv, '  per report  : {0}: {1:N0} row(s) of its last complete result carried so far ({2} % of it read)', $name, $added[$name], $pct)) }
                    if ($ProgressInvoke -and (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue)) { $null = Write-SIStepProgress -Invoke $ProgressInvoke -Phase ('loading a collection: carrying ' + $name) -Done $added[$name] -Force }
                }
            }
        }
    }
    $json = ConvertTo-Json -Compress -Depth 3 -InputObject @($plan | ForEach-Object {
        [ordered]@{ ReportName = [string]$_['ReportName']; FromId = (& $v $_ 'FromId')
                    FromTime = $(if ($null -ne (& $v $_ 'FromTime')) { ([datetime](& $v $_ 'FromTime')).ToString('yyyy-MM-ddTHH:mm:ss.fff', $inv) } else { '' })
                    Reason = [string](& $v $_ 'Reason'); Exact = ([int](& $v $_ 'Exact') -eq 1); Mark = [string](& $v $_ 'Mark')
                    TooOldTime = $(if ($null -ne (& $v $_ 'TooOldTime')) { ([datetime](& $v $_ 'TooOldTime')).ToString('yyyy-MM-ddTHH:mm:ss.fff', $inv) } else { '' }) } })
    if (-not $plan.Count) { $json = '[]' }
    $fin = @(@(& $Invoke (Get-SIDataCarryFinishSql) @{ CollectionId = [string]$CollectionId; Plan = $json; Done = $(if ($done) { '1' } else { '0' }); MaxDays = $max } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['ReportName'] })
    $bad = @($fin | Where-Object { -not [bool]$_['Ok'] })
    if ($bad.Count) {
        throw ('the carried rows of {0} do not match their last complete result ({1}) -- the collection is not marked complete; the next data sync finishes the carry' -f `
            (@($bad | ForEach-Object { [string]$_['ReportName'] }) -join ', '), (@($bad | ForEach-Object { 'expected {0}, carried {1}, this run {2}' -f $_['Expected'], $_['Carried'], $_['ThisRun'] }) -join '; '))
    }
    foreach ($f in $fin) { $f['AddedNow'] = $(if ($added.ContainsKey([string]$f['ReportName'])) { [long]$added[[string]$f['ReportName']] } else { 0L }) }
    $fin
}

function Invoke-SIDataCarryReports {
    <#
        One collection Risk Analysis wrote, before it is marked complete: its incomplete reports keep their last complete rows
        (see above). Returns @{ Ready; Reports (rows); Text; Scope }. Ready = $false: the database is not updated yet (said
        once) -- nothing is carried and the caller marks the whole collection as before. Throws on a database error (the
        caller's load fails and is tried again, as any load).
    #>
    param([Parameter(Mandatory)][int]$CollectionId, [Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $ready = ([int](& $Invoke (Get-SIDataCarrySchemaCheckSql) @{} 'scalar')) -eq 1
    if (-not $ready) {
        if (-not $script:SIDataCarryNotReadySaid) {
            & $Log 'WARN' '  per report  : the database does not have the per-report columns yet (the updater adds them) -- a run with a report that could not be completed is marked partial as a whole until then.'
            $script:SIDataCarryNotReadySaid = $true
        }
        return [pscustomobject]@{ Ready = $false; Reports = @(); Text = ''; Scope = '' }
    }
    $cols = @(@(& $Invoke (Get-SIDataCarryColumnsSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [string]$_['name'] } | Where-Object { $_ })
    # 3.1.83 review round 2: deferred beside a paused index build -- Deferred names it; the caller leaves the collection unmarked
    $dfr = ''
    $rows = @(Invoke-SIDataCarryRanged -CollectionId $CollectionId -Invoke $Invoke -Columns $cols -Log $Log -ProgressInvoke $Invoke -Deferred ([ref]$dfr))
    if ($dfr) { return [pscustomobject]@{ Ready = $true; Reports = @(); Text = ''; Scope = ''; Deferred = $dfr } }
    $scope = ''
    try { $scope = ([string](& $Invoke (Get-SIDataScopeSql) @{ CollectionId = [string]$CollectionId } 'scalar')).Trim().ToLowerInvariant() } catch { $scope = '' }
    $fmt = Format-SIDataCarryText -Rows $rows
    foreach ($l in $fmt.Lines) { & $Log 'WARN' ('  per report  : ' + $l) }
    [pscustomobject]@{ Ready = $true; Reports = $rows; Text = $fmt.Text; Scope = $scope; Deferred = '' }
}

# =====================================================================================================================
#  #638 COLLECTIONS RISK ANALYSIS WROTE ITSELF. Risk Analysis writes its Detailed result straight into sidata.Finding, a
#  query slice at a time, and marks the collection when every slice is in (RaCompletedAt). The data sync does NOT load such a
#  collection from Log Analytics (it would load it twice); it does the rest of a load -- each finding's CI key, the CIs and
#  their identifiers, the correlation evidence, the recommendations in force, the daily aggregates -- and marks it 'Complete'.
# =====================================================================================================================
function Get-SIDataRaFinishSql {
    <#
        A COLLECTION WHOSE RUN STOPPED AFTER ITS VERDICTS WERE FINAL (live 2026-10-16: a Detailed run stored all 65 reports,
        then ran out of memory building its workbook before it marked its collection; it was never delivered). Such a
        collection is marked in (RaCompletedAt) HERE, so the adoption below completes it like any other -- ONLY when:
          * Detailed, written by Risk Analysis, still 'Loading', never marked in, not retired;
          * Risk Analysis recorded its VERDICTS FINAL (RaVerdictsFinalAt, Set-RAStreamVerdictsFinal): the guards, the
            per-report verdicts and the Log Analytics post were settled and nothing held the run -- its partial reason / scope
            persisted at that moment, so the adoption delivers it as partial when it was partial. A collection WITHOUT the
            marker (a run that stopped earlier, a refused or undelivered post, every collection from before the marker
            existed) is NEVER finished here (the trust rule: per-report states alone are not the run's verdict);
          * its run has ENDED: a newer Detailed collection exists (one run at a time per install), or it is older than 8 days;
          * #1488 (owner 2026-11-12: a stopped run is never built -- this overrides the delivery of a stopped run's collection
            above): never a collection recorded NOT trusted -- by Risk Analysis' own verdict, or because its pipeline run was
            cancelled / stopped, or failed in its Risk Analysis step (Set-SIDataStoppedRunTrust, which runs first; when that
            could not read the pipeline's record, the data sync does not call this step at all). What it still finishes: a
            collection whose run a re-run / stage run / step run continues, one with no pipeline record, and one of a run that
            failed only after its Risk Analysis step. Known gap (unchanged): a re-run started to deliver such a collection does
            not finish it as long as no newer collection exists and it is younger than 8 days -- the "ended" gate above.
        -Apply '0' = only list them. Returns CollectionId, CollectionTime, Partial, Reports, Rows per collection finished.
    #>
    $body = @'
DECLARE @c TABLE (CollectionId int PRIMARY KEY, CollectionTime datetime2(3), Partial nvarchar(2000));
INSERT @c (CollectionId, CollectionTime, Partial)
SELECT c.CollectionId, c.CollectionTime, c.RaPartialReason
FROM sidata.Collection c
WHERE c.Kind = N''Detailed'' AND c.Source = N''risk-analysis'' AND c.Status = N''Loading'' AND c.RaCompletedAt IS NULL AND c.RaVerdictsFinalAt IS NOT NULL{RET}{TRUST}
  AND (EXISTS (SELECT 1 FROM sidata.Collection n WHERE n.Kind = N''Detailed'' AND n.CollectionTime > c.CollectionTime) OR c.CollectionTime < DATEADD(day, -8, SYSUTCDATETIME()));
IF @Apply = N''1''
    UPDATE x SET RaCompletedAt = SYSUTCDATETIME(), [Rows] = (SELECT COUNT_BIG(*) FROM sidata.Finding f WHERE f.CollectionId = x.CollectionId)
    FROM sidata.Collection x JOIN @c c ON c.CollectionId = x.CollectionId WHERE x.Status = N''Loading'' AND x.RaCompletedAt IS NULL AND x.RaVerdictsFinalAt IS NOT NULL;
SELECT c.CollectionId, c.CollectionTime, c.Partial,
       (SELECT COUNT(*) FROM sidata.RaReportStatus s WHERE s.CollectionTime = c.CollectionTime AND s.Grain = N''Detailed'') AS Reports,
       (SELECT COUNT_BIG(*) FROM sidata.Finding f WHERE f.CollectionId = c.CollectionId) AS [Rows]
FROM @c c ORDER BY c.CollectionTime;
'@
    # #1488 (owner 2026-11-12: a stopped run is never built -- this overrides #725's finish of a stopped run): never a
    # collection recorded NOT trusted (its own verdict, or its run stopped before it finished: Set-SIDataStoppedRunTrust,
    # which runs before this step); a database without the verdict table as before
    $trust = " AND NOT EXISTS (SELECT 1 FROM sidata.CollectionTrust AS ct WHERE ct.CollectionTime = c.CollectionTime AND ct.Grain = N''Detailed'' AND ct.Trusted = 0)"
    $withRet = $body.Replace('{RET}', ' AND c.RetiredAt IS NULL').Replace('{TRUST}', '')
    $noRet = $body.Replace('{RET}', '').Replace('{TRUST}', '')
    $withRetT = $body.Replace('{RET}', ' AND c.RetiredAt IS NULL').Replace('{TRUST}', $trust)
    $noRetT = $body.Replace('{RET}', '').Replace('{TRUST}', $trust)
    @"
IF COL_LENGTH('sidata.Collection', 'RaVerdictsFinalAt') IS NULL OR OBJECT_ID(N'sidata.RaReportStatus') IS NULL
    SELECT TOP (0) CAST(0 AS int) AS CollectionId, CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS nvarchar(2000)) AS Partial, CAST(0 AS int) AS Reports, CAST(0 AS bigint) AS [Rows];
ELSE IF OBJECT_ID(N'sidata.CollectionTrust') IS NULL AND COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL EXEC sp_executesql N'$noRet', N'@Apply nvarchar(1)', @Apply = @Apply;
ELSE IF OBJECT_ID(N'sidata.CollectionTrust') IS NULL EXEC sp_executesql N'$withRet', N'@Apply nvarchar(1)', @Apply = @Apply;
ELSE IF COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL EXEC sp_executesql N'$noRetT', N'@Apply nvarchar(1)', @Apply = @Apply;
ELSE EXEC sp_executesql N'$withRetT', N'@Apply nvarchar(1)', @Apply = @Apply;
"@
}

function Invoke-SIDataRaFinish {
    <#
        The data sync's step for the collections Get-SIDataRaFinishSql describes: marks them in and says ONE line per
        collection. A dry run sends nothing (a dry run of the data sync sends no statement that can write). Returns the
        collections @{ CollectionId; CollectionTime; Reports; Rows } (unrolled; wrap the call in @()). Never throws (a
        failure is one warning; the collection stays held, as before).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    if ($DryRun) { return }
    try {
        $raw = @(& $Invoke (Get-SIDataRaFinishSql) @{ Apply = '1' } 'reader')
        $out = @($raw | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['CollectionId'] -and $_['CollectionId'] -isnot [System.DBNull] } | ForEach-Object {
            [pscustomobject]@{ CollectionId = [int]$_['CollectionId']; CollectionTime = (ConvertTo-SIDataUtc $_['CollectionTime']); Reports = [int]$_['Reports']; Rows = [long]$_['Rows']
                               Partial = $(if ($null -eq $_['Partial'] -or $_['Partial'] -is [System.DBNull]) { '' } else { [string]$_['Partial'] }) } })
        foreach ($o in $out) {
            & $Log 'WARN' ("risk analysis: the collection of {0:yyyy-MM-dd HH:mm:ss} UTC ({1} report(s), {2:N0} row(s)) had its verdicts final but its run stopped before marking it -- it is completed here and delivered{3}" -f `
                $o.CollectionTime, $o.Reports, $o.Rows, $(if ($o.Partial) { ', marked partial as its run judged it' } else { '' }))
        }
        $out
    } catch {
        & $Log 'WARN' ("risk analysis: the collections a stopped run left with every report complete could not be checked ({0}) -- they stay held; the next data sync tries again" -f $_.Exception.Message)
    }
}

function Get-SIDataRaPendingSql {
    <# The Risk Analysis collections whose result is in and that the data sync has not completed yet, oldest first. #>
    @'
IF COL_LENGTH('sidata.Collection', 'RaCompletedAt') IS NULL SELECT TOP (0) CAST(0 AS int) AS CollectionId, CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS nvarchar(2000)) AS RaPartialReason, CAST(NULL AS nvarchar(64)) AS SolutionVersion;
ELSE IF COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL EXEC sp_executesql N'SELECT CollectionId, CollectionTime, RaPartialReason, SolutionVersion FROM sidata.Collection WHERE Kind = ''Detailed'' AND Source = ''risk-analysis'' AND Status = ''Loading'' AND RaCompletedAt IS NOT NULL ORDER BY CollectionTime';
ELSE EXEC sp_executesql N'SELECT CollectionId, CollectionTime, RaPartialReason, SolutionVersion FROM sidata.Collection WHERE Kind = ''Detailed'' AND Source = ''risk-analysis'' AND Status = ''Loading'' AND RaCompletedAt IS NOT NULL AND RetiredAt IS NULL ORDER BY CollectionTime';
'@
}

function Get-SIDataFirstCollectionSql {
    <#
        READS ONLY. What Select-SIDataFirstCollection judges by: one row per live Detailed collection Risk Analysis wrote that is
        waiting for the data sync or is complete -- Shown (1 = this install has shown data: a collection was ever ready, or a run
        ever published; a complete collection the retention removed was ready), Waiting, Trusted (0 = recorded not trusted),
        Verdicts (its reports with a verdict -- Risk Analysis writes one for every report switched on), NotComplete.
        No rows on a database without one of the columns or tables: nothing is judged.
    #>
    @"
SET NOCOUNT ON;
IF COL_LENGTH('sidata.Collection', 'RaCompletedAt') IS NULL OR COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL OR COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NULL
   OR OBJECT_ID('sidata.RaReportStatus') IS NULL OR OBJECT_ID('sidata.PublishedRun') IS NULL OR OBJECT_ID('sidata.CollectionTrust') IS NULL
BEGIN SELECT TOP (0) CAST(0 AS int) AS CollectionId; RETURN; END
EXEC sp_executesql N'
DECLARE @shown int = CASE WHEN EXISTS (SELECT 1 FROM sidata.PublishedRun WHERE Name = N''current'' AND DetailedCollectionId IS NOT NULL)
    OR EXISTS (SELECT 1 FROM sidata.Collection WHERE Kind = N''Detailed'' AND (ViewsReadyAt IS NOT NULL OR (Status = N''Complete'' AND RetiredAt IS NOT NULL))) THEN 1 ELSE 0 END;
SELECT c.CollectionId, c.CollectionTime, @shown AS Shown, CASE WHEN c.Status = N''Loading'' THEN 1 ELSE 0 END AS Waiting,
       CASE WHEN EXISTS (SELECT 1 FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = c.CollectionTime AND t.Grain = N''Detailed'' AND t.Trusted = 0) THEN 0 ELSE 1 END AS Trusted,
       (SELECT COUNT(*) FROM sidata.RaReportStatus AS s WHERE s.CollectionTime = c.CollectionTime AND s.Grain = N''Detailed'') AS Verdicts,
       (SELECT COUNT(*) FROM sidata.RaReportStatus AS s WHERE s.CollectionTime = c.CollectionTime AND s.Grain = N''Detailed'' AND s.State = N''NotComplete'') AS NotComplete
FROM sidata.Collection AS c
WHERE c.Kind = N''Detailed'' AND c.RetiredAt IS NULL AND (c.Status = N''Complete'' OR (c.Status = N''Loading'' AND c.Source = N''risk-analysis'' AND c.RaCompletedAt IS NOT NULL))
ORDER BY c.CollectionTime;';
"@
}

function Select-SIDataFirstCollection {
    <#
        THE FIRST DATA A NEW INSTALL SHOWS IS ITS BEST. While nothing is published, the web app shows the newest complete collection:
        with several waiting (the data sync failed for days) each would be completed, oldest first, and shown in turn -- also one
        whose run could not finish many reports. So ONLY at an install that never showed data (Shown = 0), ONE is completed: the one
        with the fewest reports that are not complete, the newest of equals; one without verdicts comes after any with them, one
        recorded not trusted is never it. A collection an earlier data sync completed but did not get ready is judged with them: when
        that is the best, none of the waiting ones is taken. The others stay as they are -- the retention sets the older ones aside
        once the chosen one is complete, and the next data sync takes a newer one (its reports that are not complete then show
        the chosen one's rows, Invoke-SIDataCarryReports).
        Every other install, a question that cannot be answered, and no collection that can be judged: -Adopt unchanged.
        Returns @{ Adopt; Skipped = @(@{ CollectionId; CollectionTime; Why }) }. Never throws.
    #>
    param([AllowEmptyCollection()][object[]]$Adopt = @(), [Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $same = [pscustomobject]@{ Adopt = @($Adopt); Skipped = @() }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    try {
        $rows = @(@(& $Invoke (Get-SIDataFirstCollectionSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['CollectionId'] -and $null -ne $_['Shown'] })
        if ($rows.Count -eq 0 -or [int]$rows[0]['Shown'] -ne 0) { return $same }
        $usable = @($rows | Where-Object { [int]$_['Trusted'] -eq 1 -and [int]$_['Verdicts'] -gt 0 })
        if ($usable.Count -eq 0) {
            if (@($Adopt).Count -gt 1) { & $Log 'INFO' ('risk analysis: this install has not shown data yet and {0} collections wait, but none of them can be judged (no report verdicts, or not trusted) -- they are completed in their order' -f @($Adopt).Count) }
            return $same
        }
        $best = @($usable | Sort-Object { [int]$_['NotComplete'] }, @{ Expression = { [datetime]$_['CollectionTime'] }; Descending = $true })[0]
        $bestId = [int]$best['CollectionId']
        $bestText = [string]::Format($inv, '{0:yyyy-MM-dd HH:mm} UTC ({1} of {2} report(s) not complete)', [datetime]$best['CollectionTime'], [int]$best['NotComplete'], [int]$best['Verdicts'])
        $byId = @{}; foreach ($r in $rows) { $byId[[int]$r['CollectionId']] = $r }
        $take = @($Adopt | Where-Object { [int]$_.CollectionId -eq $bestId }); $skipped = New-Object System.Collections.Generic.List[object]
        foreach ($a in @($Adopt | Where-Object { [int]$_.CollectionId -ne $bestId })) {
            $r = $byId[[int]$a.CollectionId]
            $why = if ($null -eq $r) { 'it could not be judged' } elseif ([int]$r['Trusted'] -ne 1) { 'it is recorded not trusted' } elseif ([int]$r['Verdicts'] -eq 0) { 'it has no report verdicts' }
                   elseif ([int]$r['NotComplete'] -gt [int]$best['NotComplete']) { '{0} of {1} report(s) not complete' -f [int]$r['NotComplete'], [int]$r['Verdicts'] } else { 'as complete, but older' }
            $skipped.Add([pscustomobject]@{ CollectionId = [int]$a.CollectionId; CollectionTime = $a.CollectionTime; Why = $why })
        }
        if ($skipped.Count) {
            & $Log 'WARN' ([string]::Format($inv, 'risk analysis: this install has not shown data yet, so it starts with its best collection, {0}{1}; not completed this run: {2}', $bestText, $(if ($take.Count) { '' } else { ' -- completed before, not ready yet' }),
                ((@($skipped | ForEach-Object { [string]::Format($inv, '{0:yyyy-MM-dd HH:mm} ({1})', $_.CollectionTime, $_.Why) })) -join '; ')))
        }
        [pscustomobject]@{ Adopt = $take; Skipped = $skipped.ToArray() }
    } catch {
        & $Log 'WARN' ('risk analysis: whether this install has shown data yet could not be read ({0}) -- the waiting collections are completed in their order' -f $_.Exception.Message)
        $same
    }
}

function Get-SIDataRaAssetsSql {
    <# The assets of one Risk Analysis collection's findings: the asset id Risk Analysis wrote, a name, the tier the rows tell about the ASSET. #>
    'SELECT RaAssetId, MIN(AssetName) AS AssetName, MIN(RaAssetTier) AS Tier, MIN(SecurityDomain) AS SecurityDomain FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId) AND RaAssetId IS NOT NULL GROUP BY RaAssetId;'
}

function Get-SIDataRaSetAssetKeySql {
    <# Each finding keyed to its CI (the ledger's id), from the asset id Risk Analysis wrote. #>
    @'
UPDATE f SET AssetKey = j.K
FROM sidata.Finding f JOIN OPENJSON(@j) WITH (A nvarchar(400), K nvarchar(400)) j ON f.RaAssetId = j.A
WHERE f.CollectionId = CONVERT(int, @CollectionId);
SELECT @@ROWCOUNT;
'@
}

# =====================================================================================================================
#  #877 A REPORT RISK ANALYSIS HELD BACK (owner 2026-10-22: "Hold back that report"). A report whose rows of its run had to
#  go and could not be removed -- even in measured batches -- is held back by the run instead of failing it: its verdict
#  is NotComplete and sidata.RaReportStatus.HeldRaReport names the ordinal of those rows (RA-SqlStream.ps1). They are
#  removed HERE, FIRST, when the data sync takes the collection in -- before its CI keys, CIs, evidence, recommendations,
#  the per-report carry, the lifecycle stamp and the mark 'Complete' -- so nothing built from the collection, and nothing
#  that reads a complete collection (the groupings, the views, the key figures, the closes, the web app), ever reads a part
#  of that report as the report. The carry then shows the report's last complete result, marked; nothing of it is closed.
#  The removal is batched and measured (halved when a batch runs into the command timeout). When even that fails, the
#  collection is NOT taken in this time (said plainly; the earlier collection stays current) and the next data sync tries
#  again -- a partial report is never delivered as the report.
# =====================================================================================================================
function Get-SIDataHeldReportsSql {
    <# The reports Risk Analysis held back in one collection's run: ReportName, HeldRaReport (none on a database without the column). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RaReportStatus') IS NULL OR COL_LENGTH('sidata.RaReportStatus', 'HeldRaReport') IS NULL
    SELECT TOP (0) CAST(N'' AS nvarchar(256)) AS ReportName, CAST(0 AS int) AS HeldRaReport;
ELSE
    EXEC sp_executesql N'SELECT s.ReportName, s.HeldRaReport FROM sidata.RaReportStatus s JOIN sidata.Collection c ON c.CollectionTime = s.CollectionTime
        WHERE c.CollectionId = CONVERT(int, @c) AND s.Grain = N''Detailed'' AND s.HeldRaReport IS NOT NULL ORDER BY s.HeldRaReport', N'@c nvarchar(20)', @c = @CollectionId;
'@
}

function Get-SIDataHeldRowsBatchSql {
    <# ONE batch of a held-back report's rows of its run (the rows Risk Analysis wrote: RaSeq set; a carried row has none). Answers the rows removed. #>
    'DELETE TOP (CONVERT(int, @Batch)) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId) AND RaReport = CONVERT(int, @Report) AND RaSeq IS NOT NULL; SELECT @@ROWCOUNT;'
}

function Remove-SIDataHeldReportRows {
    <#
        The rows of every report Risk Analysis held back in collection -CollectionId, removed in measured batches: the size
        grows (at most double) when a batch is fast, shrinks when slow, is HALVED when a batch runs into the command timeout;
        a batch of ONE that still times out three times, or any other error, THROWS with the report named (the caller's
        load of this collection fails and is tried again by the next data sync). Returns @{ Reports; Removed }.
    #>
    param([Parameter(Mandatory)][int]$CollectionId, [Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [string]$What = '', [long]$StartSize = 5000, [long]$TargetMs = 5000)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $held = @(@(& $Invoke (Get-SIDataHeldReportsSql) @{ CollectionId = [string]$CollectionId } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['HeldRaReport'] -and -not ($_['HeldRaReport'] -is [System.DBNull]) })
    $total = 0L
    foreach ($h in $held) {
        $name = [string]$h['ReportName']; $ord = [int]$h['HeldRaReport']
        $size = [Math]::Max(1L, $StartSize); $floor = 0; $removed = 0L; $walk = 0L
        # #1397: done only when PROVEN -- a pass that finds nothing (the same condition, the same index)
        while ($true) {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $n = 0L
            try { $n = [long](@(& $Invoke (Get-SIDataHeldRowsBatchSql) @{ CollectionId = [string]$CollectionId; Report = [string]$ord; Batch = [string]$size } 'scalar')[-1]) }
            catch {
                $msg = [string]$_.Exception.Message
                if ($msg -match '(?i)timeout') {
                    if ($size -le 1) {
                        $floor++
                        if ($floor -lt 3) { continue }
                    } else { $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)); continue }
                }
                throw ("{0}: the rows report '{1}' left in this run (held back by Risk Analysis) could not be removed ({2}) -- the collection is not taken in this time, so no part of that report is ever shown as the report; the earlier collection stays current and the next data sync tries again" -f $What, $name, $msg)
            }
            $sw.Stop(); $floor = 0
            $removed += $n; $walk += $n
            if ($n -lt $size) {
                if ($walk -eq 0) { break }        # this pass found nothing: no row of the report is left
                $walk = 0L; continue              # rows were removed in this pass: ask again from the start to prove it
            }
            $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 1
        }
        $total += $removed
        & $Log 'WARN' ("  {0}: report '{1}' was held back by its Risk Analysis run -- {2} row(s) it left in this run are removed before the collection is taken in; it shows its last complete result, nothing of it is closed" -f $What, $name, $removed)
    }
    [pscustomobject]@{ Reports = @($held | ForEach-Object { [string]$_['ReportName'] }); Removed = $total }
}

function New-SIDataDeferredLoad {
    <# PURE. 3.1.83 review round 2: the answer of a load that WAITS for the next data sync -- a removal it needs stopped beside an
       index build paused between two idle windows (Deferred = the build's words). Nothing of it is marked complete; the caller
       leaves it out of what was loaded and goes on (Invoke-SIDataSyncCore: Deferred). #>
    param($Item, [int]$CollectionId, [string]$Why)
    [pscustomobject]@{ CollectionId = $CollectionId; CollectionTime = $(if ($Item) { $Item.CollectionTime } else { $null }); Findings = 0L; Assets = 0; Recommendations = 0; Pages = 0; Seconds = 0L
                       Deferred = $(if ($Why) { $Why } else { 'a paused index build' }) }
}

# one small object per asset (SI-DataModel.ps1, SIDataIdentity: why)
class SIDataProfile { [string]$Kind; [string]$SI_AssetId; [string]$SI_AssetName; [object]$Tier; [object]$CollectionTime; [string]$SI_TierSetBy; [string]$SI_TierReason; [string]$SI_TierClaims }
class SIDataFindingAsset { [string]$SI_AssetId; [string]$AssetName; [object]$Tier; [string]$SecurityDomain }

function Write-SIDataCiIdentifiers {
    <# The identifiers of one load's CIs (-Set: Build-SIDataAssets -NoIdentifiers), built and written -BatchCis CIs at a time: the
       same rows in the same order as one list of them all, which is never held. Returns the identifiers too long to store. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Set, [hashtable]$Index = @{}, [ref]$ChunkChars, [int]$BatchCis = 2000)
    $tooLong = 0
    for ($at = 0; $at -lt $Set.Assets.Count; $at += $BatchCis) {
        $part = Get-SIDataCiIdentifiers -Assets $Set.Assets[$at..([Math]::Min($at + $BatchCis, $Set.Assets.Count) - 1)] -Members $Set.Members -Index $Index
        $tooLong += $part.Skipped
        [void](Write-SIDataJsonRowsFrom -Invoke $Invoke -Sql (Get-SIDataUpsertIdentifierSql) -Source $part.Rows -ChunkChars $ChunkChars -What 'asset identifiers' -Convert {
            param($x) ConvertTo-SIDataJsonObject -Values ([ordered]@{ AssetKey = $x.AssetKey; IdentifierType = $x.IdentifierType
            IdentifierValue = $x.IdentifierValue; SeenAt = $x.SeenAt }) })
    }
    $tooLong
}

function Invoke-SIDataAdoptRaCollection {
    <# One collection Risk Analysis wrote: the rest of its load (see above), then 'Complete'. Returns the shape Invoke-SIDataLoadCollection returns. #>
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Invoke,
          [AllowEmptyCollection()][object[]]$Profiles = @(), [hashtable]$Index = @{}, $Owners, [hashtable]$Properties = @{}, [hashtable]$AssetOfId = @{},
          [ref]$ChunkChars, [scriptblock]$Log, [switch]$EvidenceReady, [hashtable]$EvidenceProfiles = @{})
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $cid = [int]$Item.CollectionId
    $tText = Format-SIDataSqlTime -Time $Item.CollectionTime
    # progress inside the load (2026-11-30): the step's progress record names the part of the load running now, so a long
    # load is seen moving between its first and its last line (Write-SIStepProgress: nothing outside a job execution, never throws)
    $part = { param([string]$What) if (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue) { $null = Write-SIStepProgress -Invoke $Invoke -Phase ('loading a collection: ' + $What) -Force } }
    & $part 'reports held back'
    # ---- #877 FIRST: the rows of a report the run HELD BACK go before anything reads the collection (see above) ---------
    $null = Remove-SIDataHeldReportRows -CollectionId $cid -Invoke $Invoke -Log $Log -What $tText
    & $part 'the CI of each finding'
    # ---- each finding's CI key (#297/#298: an id that is only another asset's identifier belongs to that asset) ----------
    $raw = @(& $Invoke (Get-SIDataRaAssetsSql) @{ CollectionId = [string]$cid } 'reader')
    $byAsset = @{}; $map = New-Object System.Collections.Generic.List[string]; $resolved = 0
    foreach ($x in $raw) {
        foreach ($h in @($x)) {
            if (-not $h) { continue }
            $aid0 = ([string]$h['RaAssetId']).Trim(); if (-not $aid0) { continue }
            $aid = $aid0
            if ($null -ne $Owners) { $rs = Resolve-SIDataFindingAssetId -Id $aid0 -Owners $Owners; if ($rs.Resolved) { $aid = $rs.Id; $resolved++ } }
            $key = (Get-SIDataAssetKey -SIAssetId $aid -Index $Index).Key; if (-not $key) { $key = $aid }
            if ($key -cne $aid0) { $map.Add((ConvertTo-SIDataJsonObject -Values ([ordered]@{ A = $aid0; K = $key }))) }
            $tier = $null; if ($null -ne $h['Tier'] -and $h['Tier'] -isnot [System.DBNull]) { $tier = ConvertTo-SIDataTier $h['Tier'] }
            $l = $aid.ToLowerInvariant()
            $nm = $(if ($null -eq $h['AssetName'] -or $h['AssetName'] -is [System.DBNull]) { '' } else { [string]$h['AssetName'] })
            $sd = $(if ($null -eq $h['SecurityDomain'] -or $h['SecurityDomain'] -is [System.DBNull]) { '' } else { [string]$h['SecurityDomain'] })
            if (-not $byAsset.ContainsKey($l)) { $fa = [SIDataFindingAsset]::new(); $fa.SI_AssetId = $aid; $fa.AssetName = $nm; $fa.Tier = $tier; $fa.SecurityDomain = [string]::Intern($sd); $byAsset[$l] = $fa }
            elseif ($null -ne $tier -and ($null -eq $byAsset[$l].Tier -or $tier -lt $byAsset[$l].Tier)) { $byAsset[$l].Tier = $tier }
        }
    }
    $raw = $null
    for ($i = 0; $i -lt $map.Count; $i += 2000) {
        $n = [Math]::Min(2000, $map.Count - $i)
        [void](& $Invoke (Get-SIDataRaSetAssetKeySql) @{ CollectionId = [string]$cid; j = ('[' + (($map.GetRange($i, $n).ToArray()) -join ',') + ']') } 'scalar')
    }
    if ($resolved -gt 0) { & $Log 'INFO' ("  {0} asset id(s) Risk Analysis wrote are another asset's identifier -- their findings are kept on that asset" -f $resolved) }
    # ---- the CIs ------------------------------------------------------------------------------------------------
    & $part 'the CIs'
    $set = Build-SIDataAssets -Profiles $Profiles -FindingAssets @($byAsset.Values) -Index $Index -Properties $Properties -SeenAt $Item.CollectionTime -NoIdentifiers
    $kindCoverage = Get-SIDataKindCoverage -FindingAssets @($byAsset.Values) -Set $set
    foreach ($dk in @($kindCoverage.Dropped)) { & $Log 'WARN' ("  {0}: findings on {1} {2} asset(s), but 0 CIs of kind {2} were stored -- the web app's '{2}' filter shows none of them" -f $tText, $kindCoverage.Implied[$dk], $dk) }
    # #1399 the CIs and their identifiers written in asset chunks (Write-SIDataJsonRowsFrom) -- the JSON of every asset is never held at once
    $nAssets = Write-SIDataJsonRowsFrom -Invoke $Invoke -Sql (Get-SIDataUpsertAssetSql) -Source @($set.Assets) -ChunkChars $ChunkChars -What 'assets' -Convert {
        param($x) ConvertTo-SIDataJsonObject -Values ([ordered]@{ AssetKey = $x.AssetKey; AssetName = $x.AssetName; AssetKind = $x.AssetKind
        AssetKinds = $x.AssetKinds; Tier = $x.Tier; KeySource = $x.KeySource; LastSeen = $x.LastSeen; PropertiesJson = $x.PropertiesJson }) }
    $set.Skipped = Write-SIDataCiIdentifiers -Invoke $Invoke -Set $set -Index $Index -ChunkChars $ChunkChars
    $tierFilled = [int](& $Invoke (Get-SIDataFindingTierFromAssetSql) @{ CollectionId = $cid } 'scalar')
    if ($tierFilled -gt 0) { & $Log 'INFO' ("  {0} finding(s) without a tier took the tier of their asset" -f $tierFilled) }
    $evidence = $null
    if ($EvidenceReady) {
        & $part 'the correlation evidence'
        try { $evidence = Invoke-SIDataEvidence -Invoke $Invoke -Set $set -CollectionId $cid -CollectionTime $Item.CollectionTime -Index $Index -EvidenceProfiles $EvidenceProfiles -ChunkChars $ChunkChars -Log $Log }
        catch { & $Log 'WARN' ("  {0}: the correlation evidence could not be written ({1}) -- the collection loads without it; the next collection's load computes it." -f $tText, $_.Exception.Message) }
    }
    & $part 'the recommendations'
    $nRec = Invoke-SIDataLoadRecommendations -Item $Item -Query $Query -Invoke $Invoke -CollectionId $cid -Set $set -AssetOfId $AssetOfId -ChunkChars $ChunkChars -Log $Log
    # ---- per report: a report this run could not complete keeps its last complete rows, marked (see above) -----------
    $carry = $null
    & $part 'the reports this run could not complete'
    if (Get-Command -Name Invoke-SIDataCarryReports -ErrorAction SilentlyContinue) { $carry = Invoke-SIDataCarryReports -CollectionId $cid -Invoke $Invoke -Log $Log }
    # 3.1.83 review round 2: the carry was DEFERRED beside an index build paused between two idle windows -- the collection is NOT
    # marked complete (its rows and marks stay; the next data sync finishes it), one INFO line, and this data sync goes on
    if ($carry -and $carry.PSObject.Properties['Deferred'] -and $carry.Deferred) {
        & $Log 'INFO' ("  the collection of {0} UTC waits for the next data sync -- a removal of its carried rows stopped beside {1}; nothing of it is lost and it is not marked complete yet" -f $tText, $carry.Deferred)
        return (New-SIDataDeferredLoad -Item $Item -CollectionId $cid -Why ([string]$carry.Deferred))
    }
    # ---- #855 W10: each finding's CI lifecycle, BEFORE the collection is marked complete and any aggregate is built from it.
    # A failure leaves the collection unstamped (its findings count as active, as before) and never stops the load.
    & $part 'the CI lifecycle of each finding'
    # It is said in the run record too (Get-SIDataSyncIssues): what counts as active is then not certain.
    $lifecycleError = ''
    try { $null = Invoke-SIDataCiLifecycleStamp -Invoke $Invoke -CollectionId $cid }
    catch { $lifecycleError = $_.Exception.Message; & $Log 'WARN' ("  {0}: the CIs' lifecycle was not stamped on the findings ({1}) -- they count as active until the collection is stamped (the newest one is, on the next run)." -f $tText, $_.Exception.Message) }
    # ---- complete --------------------------------------------------------------------------------------------------
    & $part 'marking it complete'
    $rows = [long](& $Invoke 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId);' @{ CollectionId = [string]$cid } 'scalar')
    $done = [int](& $Invoke (Get-SIDataCompleteCollectionSql) @{ CollectionId = $cid; Rows = [int]$rows } 'scalar')
    if ($done -ne 1) { throw ("{0}: the collection Risk Analysis wrote could not be marked complete ({1} row(s))" -f $tText, $rows) }
    $perReport = [bool]($carry -and $carry.Ready -and @($carry.Reports).Count -gt 0)
    if ($perReport -and [string]$carry.Scope -eq 'reports') {
        # every cause of the run's incompleteness is a named report: the collection is current, those reports are marked
        [void](& $Invoke (Get-SIDataMarkPartialSql) @{ CollectionId = $cid; Reason = [string]$carry.Text; By = $script:SIDataPerReportBy; ReleasedUtc = '' } 'scalar')
        & $Log 'WARN' ("  the collection of {0} UTC is loaded; {1} report(s) could not be completed in this run and show their last complete result, marked -- what they missed is unknown, not resolved" -f $tText, @($carry.Reports).Count)
    } elseif ([string]$Item.RaPartialReason -or $perReport) {
        [void](& $Invoke (Get-SIDataPartialTableSql) @{} 'scalar')
        $why = (@([string]$Item.RaPartialReason, $(if ($perReport) { [string]$carry.Text } else { '' })) | Where-Object { "$_".Trim() }) -join ' -- '
        [void](& $Invoke (Get-SIDataMarkPartialSql) @{ CollectionId = $cid; Reason = $why; By = 'the current rules (a partial run is loaded, marked partial)'; ReleasedUtc = '' } 'scalar')
        & $Log 'WARN' ("  the collection of {0} UTC is MARKED PARTIAL -- its Risk Analysis run did not finish every report; what it missed is unknown, not resolved" -f $tText)
    }
    $daily = [int](Invoke-SIDataFindingDaily -Invoke $Invoke -Day $Item.CollectionTime.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture))
    $clock.Stop()
    $seconds = [long][Math]::Round($clock.Elapsed.TotalSeconds)
    & $Log 'OK' ("  completed {0} (written by Risk Analysis): {1} row(s), {2} second(s) -- {3} asset(s), {4} recommendation(s); {5} daily aggregate row(s)" -f $tText, $rows, $seconds, $nAssets, $nRec, $daily)
    [pscustomobject]@{ CollectionId = $cid; CollectionTime = $Item.CollectionTime; Findings = $rows; Assets = $nAssets; Recommendations = $nRec; Pages = 0; Seconds = $seconds; LifecycleError = $lifecycleError; Evidence = $evidence; KindCoverage = $kindCoverage; WrittenByRiskAnalysis = $true
                       IncompleteReports = $(if ($perReport) { @($carry.Reports | ForEach-Object { [string]$_['ReportName'] }) } else { @() }); IncompleteText = $(if ($perReport) { [string]$carry.Text } else { '' }) }
}

function Invoke-SIDataLoadCollection {
    <# Loads ONE collection (see the file header, step 4). Returns @{ CollectionId; CollectionTime; Findings; Assets; Recommendations; Pages; Seconds }.
       The collection row is 'Loading' from its first row to its last: it becomes 'Complete' only after every page is in the
       database, so a load that stops part way -- for any reason -- is found unfinished by the next run and loaded again. #>
    param(
        [Parameter(Mandatory)]$Item,
        [Parameter(Mandatory)][scriptblock]$Query,
        [Parameter(Mandatory)][scriptblock]$Invoke,
        [Parameter(Mandatory)][string]$EditionMajor,
        [int]$LookbackDays = 3,
        [AllowEmptyCollection()][object[]]$Profiles = @(),
        [hashtable]$Index = @{},
        $Owners,                                         # New-SIDataIdentifierOwners (#297/#298); $null = ids are used as they come
        [hashtable]$Properties = @{},
        [hashtable]$AssetOfId = @{},
        [ref]$ChunkChars,
        [ref]$BatchSize,
        [scriptblock]$Log,
        [switch]$EvidenceReady,                          # #299: the database carries the correlation evidence tables
        [hashtable]$EvidenceProfiles = @{}
    )
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $tText = Format-SIDataSqlTime -Time $Item.CollectionTime
    $clock = [Diagnostics.Stopwatch]::StartNew()
    if ($Item.Action -eq 'Reload' -and $null -ne $Item.ExistingId) {
        $rm = Remove-SIDataCollection -Invoke $Invoke -CollectionId ([int]$Item.ExistingId) -BatchSize $BatchSize
        # 3.1.83 review round 2: the removal stopped beside an index build paused between two idle windows -- the earlier load stays
        # (its row too) and this collection waits for the next data sync, which removes the rest first; one INFO line
        if ($rm.PSObject.Properties['Paused'] -and $rm.Paused) {
            & $Log 'INFO' ("  the collection of {0} UTC waits for the next data sync -- the removal of its unfinished earlier load stopped beside {1} ({2} row(s) removed so far); nothing is lost" -f $tText, $rm.Paused, $rm.Findings)
            return (New-SIDataDeferredLoad -Item $Item -CollectionId ([int]$Item.ExistingId) -Why ([string]$rm.Paused))
        }
        & $Log 'INFO' ("  removed the unfinished earlier load of {0} ({1} row(s))" -f $tText, $rm.Findings)
    }
    $runId = ''
    if ($Item.Run) {
        $runId = [string]$Item.Run.RunId
        $st = ConvertTo-SIDataUtc $Item.Run.StartedAt
        $dur = ConvertTo-SIDataNumber $Item.Run.DurationSec; if ($null -eq $dur) { $dur = 0 }
        if ($runId) {
            & $Invoke (Get-SIDataRunUpsertSql) @{ RunId = $runId; Engine = 'risk-analysis'; CollectionTime = $tText; Verdict = [string]$Item.Run.ExitReason
                StartedAt = $(if ($st) { Format-SIDataSqlTime -Time $st } else { '' }); EndedAt = $(if ($st) { Format-SIDataSqlTime -Time $st.AddSeconds($dur) } else { '' })
                SolutionVersion = [string]$Item.SolutionVersion } 'nonquery'
        }
    }
    $cid = [int](& $Invoke (Get-SIDataNewCollectionSql) @{ CollectionTime = $tText; Kind = 'Detailed'; RunId = $runId; SolutionVersion = [string]$Item.SolutionVersion } 'scalar')
    if ($cid -le 0) { throw ("the collection {0} could not be registered in the database" -f $tText) }

    # ---- findings, a page at a time -------------------------------------------------------------------------------
    # The number of pages comes from the collection's MEASURED size; each page is written to the database before the
    # next one is read (Read-SIDataPages), so the job holds one page -- not the collection, and never several.
    $planned = Get-SIDataPartitionCount -Rows $Item.Rows -Bytes $Item.Bytes
    $keyOf = @{}
    $findingAssets = @{}
    $state = @{ Written = 0L; Resolved = 0L; TooLong = @{}; TooLongReports = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
    $noteLong = { param([string[]]$texts) $m = Measure-SIDataTooLong -Sql $findingSql -Items $texts; foreach ($k in @($m.Columns.Keys)) { $state.TooLong[$k] = [long]$state.TooLong[$k] + [long]$m.Columns[$k] }; foreach ($k in $m.KeyReports) { [void]$state.TooLongReports.Add($k) } }
    $findingSql = Get-SIDataInsertFindingSql
    $findingKql = {
        param($cuts, $countOnly)
        Get-SIDataFindingsKql -CollectionTime $Item.CollectionTime -EditionMajor $EditionMajor -LookbackDays $LookbackDays -PageFilter (Get-SIDataPageFilter -Cuts $cuts) -CountOnly:([bool]$countOnly)
    }
    $onRows = {
        param($rows)
        # One page. Each row becomes its insert text and is LET GO at once; the texts go to the database a chunk at a
        # time. So what is held is this page's rows not yet stored and one chunk -- never a second copy of the page.
        $items = New-Object System.Collections.Generic.List[string]
        $pending = 0L; $chars = 0L
        for ($ri = 0; $ri -lt $rows.Count; $ri++) {
            $r = $rows[$ri]
            $rows[$ri] = $null
            if ($null -eq $r) { continue }
            $aid = ([string]$r.SI_AssetId).Trim()
            # #297/#298: keyed to the asset that carries the id -- never a second asset for one device
            if ($aid -and $null -ne $Owners) {
                $rs = Resolve-SIDataFindingAssetId -Id $aid -Owners $Owners
                if ($rs.Resolved) { $r.SI_AssetId = $rs.Id; $aid = $rs.Id; $state.Resolved++ }
            }
            # #297: an attack-path row takes its SOURCE asset's tier; the path's TARGET tier never becomes the asset's
            $tiers = Get-SIDataRowTiers -Row $r
            if ($tiers.IsPath -and $r.PSObject.Properties['Tier']) { $r.Tier = $tiers.FindingTier }
            if ($aid) {
                $l = $aid.ToLowerInvariant()
                if (-not $keyOf.ContainsKey($l)) { $keyOf[$l] = (Get-SIDataAssetKey -SIAssetId $aid -Index $Index).Key }
                $t = $tiers.AssetTier
                if (([string]$keyOf[$l]).Length -gt 400) { }   # an id longer than the database keeps: no asset can be stored under it (said below)
                elseif (-not $findingAssets.ContainsKey($l)) { $findingAssets[$l] = [pscustomobject]@{ SI_AssetId = $aid; AssetName = [string]$r.AssetName; Tier = $t; SecurityDomain = [string]$r.SecurityDomain } }
                elseif ($null -ne $t -and ($null -eq $findingAssets[$l].Tier -or $t -lt $findingAssets[$l].Tier)) { $findingAssets[$l].Tier = $t }
            }
            $json = ConvertTo-SIDataFindingJson -Row $r -KeyOf $keyOf
            $r = $null
            $items.Add($json)
            $pending += $json.Length + 1; $chars += $json.Length + 1
            # a chunk's worth is ready (the size the database last took in good time): store it and let it go
            $chunkAt = [long]2000000; if ($ChunkChars -and $ChunkChars.Value -gt 0) { $chunkAt = [long]$ChunkChars.Value }
            if ($pending -ge $chunkAt) {
                & $noteLong $items.ToArray()
                $state.Written += Write-SIDataJsonRows -Invoke $Invoke -Sql $findingSql -Items $items.ToArray() -Params @{ CollectionId = $cid } -ChunkChars $ChunkChars -What ('findings of ' + $tText)
                $items.Clear(); $pending = 0L
            }
        }
        if ($items.Count -gt 0) {
            & $noteLong $items.ToArray()
            $state.Written += Write-SIDataJsonRows -Invoke $Invoke -Sql $findingSql -Items $items.ToArray() -Params @{ CollectionId = $cid } -ChunkChars $ChunkChars -What ('findings of ' + $tText)
        }
        $chars
    }
    $read = Read-SIDataPages -Query $Query -KqlOf $findingKql -Pages $planned -OnRows $onRows -What $tText -Log $Log
    $written = $state.Written
    if ($state.Resolved -gt 0) { & $Log 'INFO' ("  {0} finding(s) named their asset by a device id another asset carries -- kept on that asset" -f $state.Resolved) }
    if ($written -ne $Item.Rows) {
        throw ("{0}: Log Analytics held {1} row(s) for this collection but {2} were read -- the collection is NOT loaded (an incomplete copy is never shown as a collection)." -f $tText, $Item.Rows, $written)
    }

    # values too long for their column: counted and said (never the value); a report whose keys are among them is not verified
    $longText = Format-SIDataTooLong -Columns $state.TooLong
    if ($longText) {
        & $Log 'WARN' ("  {0}: {1}" -f $tText, $longText)
        if ($state.TooLongReports.Count) {
            $longKeys = Format-SIDataTooLong -Columns $state.TooLong -KeysOnly
            $longHeld = @(Set-SIDataTooLongHold -Invoke $Invoke -CollectionTime $tText -Reports @($state.TooLongReports) -Why ("can't be verified in this run: " + $longKeys))
            & $Log 'WARN' ("  {0}: nothing that is missing from {1} is closed on this collection" -f $tText, (@($state.TooLongReports) -join ', '))
            # it lasts (three collections in a row, as the holds of Risk Analysis): the report, the column and what a person can do
            foreach ($h in @($longHeld | Where-Object { $_.HeldRuns -ge 3 })) {
                & $Log 'WARN' ("  report '{0}' could not be verified for {1} Detailed runs in a row, and nothing that is missing from it is closed until it can be: {2}. {3}" -f $h.Report, $h.HeldRuns, $longKeys, (Get-SIDataTooLongAdvice))
            }
        }
    }

    # ---- the CIs ------------------------------------------------------------------------------------------------
    $set = Build-SIDataAssets -Profiles $Profiles -FindingAssets @($findingAssets.Values) -Index $Index -Properties $Properties -SeenAt $Item.CollectionTime -NoIdentifiers
    # #428: every asset kind the findings imply must arrive as CIs of that kind -- else the web app's kind filter shows 0
    $kindCoverage = Get-SIDataKindCoverage -FindingAssets @($findingAssets.Values) -Set $set
    foreach ($dk in @($kindCoverage.Dropped)) { & $Log 'WARN' ("  {0}: findings on {1} {2} asset(s), but 0 CIs of kind {2} were stored -- the web app's '{2}' filter shows none of them" -f $tText, $kindCoverage.Implied[$dk], $dk) }
    if ($kindCoverage.Kindless -gt 0) { & $Log 'WARN' ("  {0}: {1} CI(s) with findings have no asset kind -- no kind filter shows them" -f $tText, $kindCoverage.Kindless) }
    # #1399 the CIs and their identifiers written in asset chunks (Write-SIDataJsonRowsFrom) -- the JSON of every asset is never held at once
    $nAssets = Write-SIDataJsonRowsFrom -Invoke $Invoke -Sql (Get-SIDataUpsertAssetSql) -Source @($set.Assets) -ChunkChars $ChunkChars -What 'assets' -Convert {
        param($x) ConvertTo-SIDataJsonObject -Values ([ordered]@{ AssetKey = $x.AssetKey; AssetName = $x.AssetName; AssetKind = $x.AssetKind
        AssetKinds = $x.AssetKinds; Tier = $x.Tier; KeySource = $x.KeySource; LastSeen = $x.LastSeen; PropertiesJson = $x.PropertiesJson }) }
    $set.Skipped = Write-SIDataCiIdentifiers -Invoke $Invoke -Set $set -Index $Index -ChunkChars $ChunkChars
    if ($set.Skipped -gt 0) { & $Log 'WARN' ("  {0} identifier(s) are longer than 256 characters and were not stored" -f $set.Skipped) }
    # A finding without a tier on an asset that has one takes the asset's tier -- the pages never show a finding as
    # Unclassified while the Tier board shows its asset in a tier.
    $tierFilled = [int](& $Invoke (Get-SIDataFindingTierFromAssetSql) @{ CollectionId = $cid } 'scalar')
    if ($tierFilled -gt 0) { & $Log 'INFO' ("  {0} finding(s) without a tier took the tier of their asset" -f $tierFilled) }

    # ---- the correlation evidence of these CIs (#299) -------------------------------------------------------------
    # Reporting on the correlation, not the collection: a failure here is said loudly and the collection still loads --
    # its CorrelatedAt stays empty, so the pages say "not computed for this collection" instead of showing a part.
    $evidence = $null; $evidenceError = ''
    if ($EvidenceReady) {
        try {
            $evidence = Invoke-SIDataEvidence -Invoke $Invoke -Set $set -CollectionId $cid -CollectionTime $Item.CollectionTime -Index $Index -EvidenceProfiles $EvidenceProfiles -ChunkChars $ChunkChars -Log $Log
        } catch {
            # #639: said in the run record too (Get-SIDataSyncIssues), never only here
            $evidenceError = $_.Exception.Message
            & $Log 'WARN' ("  {0}: the correlation evidence could not be written ({1}) -- the collection loads without it; the next collection's load computes it." -f $tText, $_.Exception.Message)
        }
    }

    # ---- recommendations in force at that time (Invoke-SIDataLoadRecommendations) ----
    $nRec = Invoke-SIDataLoadRecommendations -Item $Item -Query $Query -Invoke $Invoke -CollectionId $cid -Set $set -AssetOfId $AssetOfId -ChunkChars $ChunkChars -Log $Log

    # ---- #855 W10: each finding's CI lifecycle, BEFORE the collection is marked complete and any aggregate is built from it.
    # A failure leaves the collection unstamped (its findings count as active, as before) and never stops the load.
    # It is said in the run record too (Get-SIDataSyncIssues): what counts as active is then not certain.
    $lifecycleError = ''
    try { $null = Invoke-SIDataCiLifecycleStamp -Invoke $Invoke -CollectionId $cid }
    catch { $lifecycleError = $_.Exception.Message; & $Log 'WARN' ("  {0}: the CIs' lifecycle was not stamped on the findings ({1}) -- they count as active until the collection is stamped (the newest one is, on the next run)." -f $tText, $_.Exception.Message) }
    # ---- complete -----------------------------------------------------------------------------------------------
    $done = [int](& $Invoke (Get-SIDataCompleteCollectionSql) @{ CollectionId = $cid; Rows = [int]$written } 'scalar')
    if ($done -ne 1) { throw ("{0}: the collection could not be marked complete -- the database does not hold all {1} row(s)." -f $tText, $written) }
    $daily = [int](Invoke-SIDataFindingDaily -Invoke $Invoke -Day $Item.CollectionTime.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture))
    $clock.Stop()
    $seconds = [long][Math]::Round($clock.Elapsed.TotalSeconds)
    # one plain line per collection: what was loaded, in how many pages, and how long it took
    & $Log 'OK' ("  loaded {0}: {1} row(s) in {2} page(s), {3} second(s) -- {4} asset(s), {5} recommendation(s); {6} daily aggregate row(s) for {7:yyyy-MM-dd}" -f $tText, $written, $read.Pages, $seconds, $nAssets, $nRec, $daily, $Item.CollectionTime)
    [pscustomobject]@{ CollectionId = $cid; CollectionTime = $Item.CollectionTime; Findings = $written; Assets = $nAssets; Recommendations = $nRec; Pages = $read.Pages; Seconds = $seconds; LifecycleError = $lifecycleError; Evidence = $evidence; EvidenceError = $evidenceError; KindCoverage = $kindCoverage }
}

function Test-SIDataOutHoldForStaleFindings {
    <#
        PURE. #881 Must the outputs be held because the findings per CI of the newest collection were NOT stored (the part
        failed, or its read was short) and sidata.CiFinding still holds the previous collection's set? -DataModel: the core's
        DataModel result. $true = hold (nothing is sent from a set that is not the newest -- never a "resolved" or a removal).
        No result at all (the part did not run, e.g. no findings to store) = not held.
    #>
    param($DataModel)
    if ($null -eq $DataModel) { return $false }
    $st = if ($DataModel -is [System.Collections.IDictionary]) { [string]$DataModel['Status'] } elseif ($DataModel.PSObject.Properties['Status']) { [string]$DataModel.Status } else { '' }
    $st -eq 'failed'
}

function Get-SIDataSyncIssues {
    <#
        PURE. #639 (working rule 4): every failure the data sync's core CAUGHT and went on from, as run issues
        (@{ Level = WARNING | FAILED; Text }, SI-RunOutcome.ps1) -- so none of them ends a run 'success':
          WARNING  (#881: a PART that fails never fails the step -- it keeps its last complete result and opens a fix request)
                   the findings per CI of the newest collection were not stored (a failure, a short read, the database not
                   updated: the stored findings per CI are kept as they were, no finding is closed), every other part of the
                   core that failed (view columns, remediations, key figures, summaries, pivots, changes ...);
          WARNING  the v3 model's conveniences and the lifecycle (the findings are stored; nothing was closed), the full asset
                   metadata (each snapshot is kept in Log Analytics and stored by the next run), a collection's correlation
                   evidence (the collection loads; its pages say "not computed for this collection").
        -Result: Invoke-SIDataSyncCore's result.
    #>
    param($Result)
    $out = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Result) { return }
    $get = { param($o, [string]$n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $p = $o.PSObject.Properties[$n]; if ($p) { $p.Value } }
    $dm = & $get $Result 'DataModel'
    if ($dm) {
        # #881 A PART THAT FAILS NEVER FAILS THE STEP (owner 2026-10-22: "we cannot loose data (prio 1) but if a report fails,
        # then let it fail so job completes so we can fix issue"): the findings per CI keep what they stored before (the swap
        # never ran; no finding is closed on a short read), so it is a WARNING of the run -- the run's report opens the fix
        # request -- and the job completes. Only the core load still fails the step (a collection not loaded is not shown).
        $part = { param([string]$t) if ($t -match '^the findings per CI') { $t } else { 'the findings per CI: ' + $t } }
        $iss = & $get $dm 'Issues'
        if ($null -ne $iss) { foreach ($i in @($iss)) { if ($i) { $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = $(if ([string]$i.Level -eq 'FAILED') { (& $part ([string]$i.Text)) + ' -- this part failed; the stored findings per CI are kept as they were' } else { [string]$i.Text }) }) } } }
        elseif ([string](& $get $dm 'Status') -eq 'failed') { $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('the findings per CI of the newest collection were not stored -- {0} -- this part failed; the stored findings per CI are kept as they were, no finding was closed' -f [string](& $get $dm 'Error')) }) }
    }
    # #881 every other PART of the data sync that failed this run keeps its last complete result (each part replaces its set
    # in one step at its end, or keeps a mark the next run goes on from); its pages show that, and the run says it -- a
    # WARNING that opens a fix request. Never a stop: the other parts and the job complete.
    # #904: every part of the result that can fail (the same map Get-SIDataSyncPartFailures reports to Invardia)
    $parts = $script:SIDataSyncParts
    foreach ($k in $parts.Keys) {
        if ($k -in @('DataModel', 'AssetMetadata')) { continue }
        $p = & $get $Result $k
        if ($p -and [string](& $get $p 'Status') -eq 'failed') {
            $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('{0} were not built this run ({1}) -- this part failed; its pages show the last complete result and the next run builds it' -f $parts[$k].Name, [string](& $get $p 'Error')) })
        }
    }
    # #1319 the quick build from what changed (SI_Data_ChangedSet): a difference from the full build (the full build was kept, or
    # this run was built in full before anything was published) or a check that could not run -- a WARNING, so the run's report
    # opens the fix request; never a value of a finding (ids and column names only)
    foreach ($cs in @(& $get $Result 'ChangedSet')) {
        if (-not $cs -or -not (Get-Command -Name Get-SIDataChangedSetWarningText -ErrorAction SilentlyContinue)) { continue }
        $w = Get-SIDataChangedSetWarningText -Result $cs
        if ($w) { $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = $w }) }
    }
    # #1332 the finding history: a difference from the stored rows / the full build, or a step that did not complete -- a
    # WARNING, so the run's report opens the fix request; never a value of a finding (ids and column names only)
    $hm = & $get $Result 'History'
    if ($hm -and (Get-Command -Name Get-SIDataHistoryWarningText -ErrorAction SilentlyContinue)) {
        foreach ($w in @(Get-SIDataHistoryWarningText -Result $hm)) { if ($w) { $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = $w }) } }
    }
    # #1332 the readers on the history: what a reader returns differed between the history and the stored rows (its readers
    # read the stored rows), or the step could not decide -- a WARNING (the fix request); reader names and counts only
    $hs = & $get $Result 'HistoryServe'
    if ($hs -and (Get-Command -Name Get-SIDataHistoryServeWarningText -ErrorAction SilentlyContinue)) {
        foreach ($w in @(Get-SIDataHistoryServeWarningText -Result $hs)) { if ($w) { $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = $w }) } }
    }
    # #1484 the remediation tasks from changes: their check found a difference (the collection was built in full before it was
    # marked) -- a WARNING, so the run's report opens the fix request; counts only
    $rtk = & $get $Result 'RemediationTasks'
    if ($rtk -and (Get-Command -Name Get-SIRemediationTaskWarningText -ErrorAction SilentlyContinue)) {
        $w = Get-SIRemediationTaskWarningText -Result $rtk
        if ($w) { $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = $w }) }
    }
    # 3.1.83 (scoped review): loads that WAIT for the next data sync beside a paused index build -- a WARNING of the run, so the
    # fleet telemetry shows it (each collection named; nothing of it is lost, it is kept until it is loaded)
    $dfl = @(& $get $Result 'Deferred' | Where-Object { $_ })
    if ($dfl.Count) {
        $names = @($dfl | ForEach-Object { $t0 = & $get $_ 'CollectionTime'; if ($t0 -is [datetime]) { $t0.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { [string]$t0 } })
        $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('{0} collection(s) wait for the next data sync -- a removal they need stopped beside {1} ({2}); nothing of them is lost and they are kept until they are loaded' -f $dfl.Count, [string](& $get $dfl[0] 'Deferred'), ($names -join ', ')) })
    }
    $am = & $get $Result 'AssetMetadata'
    if ($am -and [string](& $get $am 'Status') -eq 'failed') {
        $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('the full asset metadata was not stored this run ({0}) -- its snapshots stay in Log Analytics and the next run stores them' -f [string](& $get $am 'Error')) })
    }
    $rs = & $get $Result 'LifecycleRestamp'
    if ($rs -and [string](& $get $rs 'Status') -eq 'failed' -and -not @(& $get $Result 'Loaded' | Where-Object { $_ -and [string](& $get $_ 'LifecycleError') })) {
        $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('which machines are active and which are deleted was not marked on the findings of the newest run ({0}) -- findings of deleted machines count as active until the next data sync marks them' -f [string](& $get $rs 'Error')) })
    }
    foreach ($l in @(& $get $Result 'Loaded')) {
        if (-not $l) { continue }
        $ee = [string](& $get $l 'EvidenceError')
        if ($ee) {
            $t = & $get $l 'CollectionTime'
            $tt = if ($t -is [datetime]) { $t.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { [string]$t }
            $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('the correlation evidence of the collection of {0} was not written ({1}) -- the collection is loaded; its evidence shows "not computed"' -f $tt, $ee) })
        }
        # the lifecycle was not put on the findings: a deleted machine counts as active -- unless this run's second try did it
        $le = [string](& $get $l 'LifecycleError')
        if ($le -and "$(& $get $l 'CollectionId')" -notin @(& $get (& $get $Result 'LifecycleRestamp') 'Stamped' | ForEach-Object { "$_" })) {
            $t = & $get $l 'CollectionTime'
            $tt = if ($t -is [datetime]) { $t.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { [string]$t }
            $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('which machines are active and which are deleted was not marked on the findings of {0} ({1}) -- findings of deleted machines count as active until a later data sync marks them' -f $tt, $le) })
        }
        # per report: a report the run could not complete is a WARNING on that report, never a hold on the run
        $ir = [string](& $get $l 'IncompleteText')
        if ($ir) {
            $t = & $get $l 'CollectionTime'
            $tt = if ($t -is [datetime]) { $t.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { [string]$t }
            $out.Add([pscustomobject]@{ Level = 'WARNING'; Text = ('the collection of {0} is loaded; report(s) that could not be completed show their last complete result and close nothing: {1}' -f $tt, $ir) })
        }
    }
    # one issue per item: @(Get-SIDataSyncIssues ...) counts the issues
    $out.ToArray()
}

function Get-SIDataSyncPartFailures {
    <#
        PURE. #904: every PART of the data sync that failed this run (-Result: Invoke-SIDataSyncCore's result), most severe
        first: @(@{ Part; Step; Name; Error; ErrorClass }) -- Step = the part's id ($script:SIDataSyncParts), ErrorClass =
        'database-full' when Azure SQL refused it for the database's size quota (1105 / 40544 / "reached its size quota"), else
        the class of its own error (Get-SIErrorClass; 'unknown' when that is not loaded). A full database comes first: it is
        the cause of the others.
    #>
    param($Result)
    if ($null -eq $Result) { return @() }
    $get = { param($o, [string]$n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $p = $o.PSObject.Properties[$n]; if ($p) { $p.Value } }
    $full = New-Object System.Collections.Generic.List[object]; $rest = New-Object System.Collections.Generic.List[object]
    foreach ($k in $script:SIDataSyncParts.Keys) {
        $p = & $get $Result $k
        if (-not $p -or [string](& $get $p 'Status') -ne 'failed') { continue }
        $err = [string](& $get $p 'Error'); if (-not $err) { $err = [string](& $get $p 'Text') }
        $cls = if ((Get-Command -Name Test-SIDatabaseFullError -ErrorAction SilentlyContinue) -and (Test-SIDatabaseFullError $err)) { 'database-full' }
               elseif ("$err" -match '(?i)has reached its size quota|filegroup is full|\b(1105|40544)\b') { 'database-full' }
               elseif (Get-Command -Name Get-SIErrorClass -ErrorAction SilentlyContinue) { Get-SIErrorClass -Message $err -Service 'sql' }
               else { 'unknown' }
        $f = [pscustomobject]@{ Part = $k; Step = [string]$script:SIDataSyncParts[$k].Step; Name = [string]$script:SIDataSyncParts[$k].Name; Error = $err; ErrorClass = $cls }
        if ($cls -eq 'database-full') { $full.Add($f) } else { $rest.Add($f) }
    }
    @($full.ToArray()) + @($rest.ToArray())
}

function Get-SIDataSyncPartFailureText {
    <# PURE. #904: the run record's words for the failed parts: "PART FAILED <step> (<class>): <name> -- <error>", one per part. #>
    param([object[]]$Failures)
    @(@($Failures) | Where-Object { $_ } | ForEach-Object {
        $e = ([string]$_.Error -split "`n")[0].Trim(); if ($e.Length -gt 300) { $e = $e.Substring(0, 297) + '...' }
        'PART FAILED {0} ({1}): {2} -- {3}' -f $_.Step, $_.ErrorClass, $_.Name, $e })
}

function Send-SIDataSyncPartFailures {
    <#
        #904: each failed part (-Failures: Get-SIDataSyncPartFailures, at most -Max, the most severe first) to Invardia through
        the existing failure uplink (Send-SITelemetryFailure -Job datasync): FailedStep = the part, ErrorClass its class,
        Outcome warning (the job completed -- -Partial). A part that failed on a FULL database carries the catalogue code
        si-data-1404 (opensTicket: a ticket for support). -Send { param($Failure, $Code) } is the test seam (default:
        Send-SITelemetryFailure). Never throws; returns what was sent: @(@{ Step; ErrorClass; Code; Status }).
    #>
    param([object[]]$Failures, [int]$Max = 5, [scriptblock]$Send, $StartedAt)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($f in @(@($Failures) | Where-Object { $_ } | Select-Object -First $Max)) {
        $code = if ([string]$f.ErrorClass -eq 'database-full') { 'si-data-1404' } else { '' }
        $st = 'not-sent'
        try {
            if ($Send) { $r = & $Send $f $code; $st = if ($r -and $r.PSObject.Properties['Status']) { [string]$r.Status } else { 'sent' } }
            elseif (Get-Command -Name Send-SITelemetryFailure -ErrorAction SilentlyContinue) {
                $a = @{ Job = 'datasync'; Step = [string]$f.Step; ErrorMessage = ('{0} failed: {1}' -f $f.Name, $f.Error); ErrorClass = [string]$f.ErrorClass; Partial = $true }
                if ($code) { $a.Code = $code }
                if ($StartedAt) { $a.StartedAt = $StartedAt }
                $r = Send-SITelemetryFailure @a
                $st = if ($r -and $r.PSObject.Properties['Status']) { [string]$r.Status } else { 'unknown' }
            } else { $st = 'no-telemetry-client' }
        } catch { $st = 'error' }
        $out.Add([pscustomobject]@{ Step = [string]$f.Step; ErrorClass = [string]$f.ErrorClass; Code = $code; Status = $st })
    }
    $out.ToArray()
}

# =====================================================================================================================
#  3.1.66 THE DATA SYNC STARTS WHEN RISK ANALYSIS DETAILED ENDS (moved on purpose 2026-12-01: owner 'if they block time let
#  them go too'). It no longer NEEDS the vulnerability connector to start (config\job-flow.locked.json 'waitsInside'); it
#  waits for it INSIDE, by the run's own record -- right before its first heavy database write, so two heavy writers never
#  run at once on the database (the vulnerability connector fills the collection's row columns). The wait ends when that
#  step has ENDED (done or failed), when it is not part of this run, or when the run is no longer running -- never on a
#  clock (a step that runs ends by its own run limit). A failed one: the data sync goes on with what is stored (the ticket
#  states as the last complete load left them) and no absent finding is counted or closed this run -- one plain line.
# =====================================================================================================================

function Get-SIDataWaitInsideSql {
    <# READS ONLY (the settings database). This execution's pipeline run and the state of the step it waits for: one row
       (RunState, State, Ended (1 = the step has ended), Error, Found (0 = that step is not part of the run)), none = this
       execution is not a step of a pipeline run. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL OR OBJECT_ID(N'cfg.FlowRun') IS NULL
    SELECT CAST(NULL AS nvarchar(16)) AS RunState, CAST(NULL AS nvarchar(16)) AS State, CAST(0 AS int) AS Ended, CAST(NULL AS nvarchar(1000)) AS Error, CAST(NULL AS nvarchar(64)) AS ErrorClass, CAST(0 AS int) AS Found WHERE 1 = 0;
ELSE
    SELECT TOP (1) r.State AS RunState, v.State,
           CASE WHEN v.EndedUtc IS NOT NULL OR v.State NOT IN (N'Waiting', N'Queued', N'Starting', N'Running') THEN 1 ELSE 0 END AS Ended,
           v.Error, v.ErrorClass, CASE WHEN v.Job IS NULL THEN 0 ELSE 1 END AS Found
    FROM cfg.FlowStepRun AS me
    JOIN cfg.FlowRun AS r ON r.FlowRunId = me.FlowRunId
    LEFT JOIN cfg.FlowStepRun AS v ON v.FlowRunId = me.FlowRunId AND v.Job IN (@Wait, N'si-' + @Wait, N'caj-si-' + @Wait)
    WHERE me.Job IN (@Job, N'si-' + @Job, N'caj-si-' + @Job) AND me.Execution = @Execution
    ORDER BY r.StartedUtc DESC;
'@
}

function Wait-SIDataSyncInsideStep {
    <#
        The wait INSIDE (see above) for -Wait (a job key) in this execution's pipeline run. -Invoke: the settings database
        ('reader'). -Sleep / -Log / -Clock seams. Answers @{ Outcome; Seconds; Why }: Outcome 'none' (no pipeline run, or the
        step is not in it -- nothing waited for), 'ended' (it ended done), 'failed' (it ended, not done: Why says how),
        'run-ended' (the run is no longer running), 'unknown' (the record could not be read: said, not waited for). A line
        about once a minute while it waits. Never throws.
    #>
    param([scriptblock]$Invoke, [string]$Job = 'asset-datasync', [string]$Wait = 'asset-vulnerabilities', [string]$Execution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME,
          [int]$PollSeconds = 10, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Log = { param($l, $m) Write-Host $m }, [scriptblock]$Clock)
    $out = [ordered]@{ Outcome = 'none'; Seconds = 0.0; Why = '' }
    if (-not $Invoke -or -not $Execution) { $out.Why = 'not a step of a pipeline run'; return [pscustomobject]$out }
    $sw = [Diagnostics.Stopwatch]::StartNew(); $said = -1.0
    $el = { if ($Clock) { [double](& $Clock) } else { $sw.Elapsed.TotalSeconds } }
    $get = { param($r, $n) if ($null -eq $r) { $null } elseif ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    while ($true) {
        $row = $null
        try { $row = @(@(& $Invoke (Get-SIDataWaitInsideSql) @{ Job = $Job; Wait = $Wait; Execution = $Execution } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
        catch { $out.Outcome = 'unknown'; $out.Why = $_.Exception.Message; & $Log 'WARN' ("data sync : whether the step {0} of this run has ended could not be read ({1}) -- the data sync goes on without waiting for it" -f $Wait, $out.Why); break }
        if ($null -eq $row) { $out.Why = 'not a step of a pipeline run'; break }
        if ([int](& $get $row 'Found') -ne 1) { $out.Why = ('{0} is not a step of this run' -f $Wait); break }
        if ([int](& $get $row 'Ended') -eq 1) {
            $st = [string](& $get $row 'State')
            $ec = [string](& $get $row 'ErrorClass')
            # 3.1.66 H1 (release review): a step switched off (Disabled / Off) or skipped because this run was started again from a
            # later step (Skipped, before-rerun) brought NO vulnerability input this run -- nothing is frozen ('none'); only a step
            # that failed, was held (Held / Skipped for another reason) or never ended is 'failed'
            if ($st -in 'Disabled', 'Off' -or ($st -eq 'Skipped' -and $ec -eq 'before-rerun')) { $out.Outcome = 'none'; $out.Why = ('{0} was {1} this run{2}' -f $Wait, $st, $(if ($ec) { ' (' + $ec + ')' } else { '' })) }
            elseif ($st -in 'Succeeded', 'Success', 'Done') { $out.Outcome = 'ended' } else { $out.Outcome = 'failed'; $e = & $get $row 'Error'; $out.Why = ('{0}{1}' -f $st, $(if ($e -and $e -isnot [System.DBNull]) { ': ' + [string]$e } else { '' })) }
            break
        }
        if ([string](& $get $row 'RunState') -ne 'Running') { $out.Outcome = 'run-ended'; $out.Why = ('the run is {0}' -f [string](& $get $row 'RunState')); break }
        $now = & $el
        if ($said -lt 0 -or ($now - $said) -ge 60) { & $Log 'INFO' ("data sync : waiting for the step {0} of this run to end before the first heavy database write ({1:N0} s so far; it is {2})" -f $Wait, $now, [string](& $get $row 'State')); $said = $now }
        & $Sleep $PollSeconds
    }
    $out.Seconds = & $el
    [pscustomobject]$out
}
