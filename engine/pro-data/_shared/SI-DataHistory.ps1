#Requires -Version 5.1
<#
    THE FINDING HISTORY MODEL (REQUIREMENTS #1332, with #1334; design note SCALE-3 #1330 track B; docs\DESIGN.md
    "Finding history model"). One setting, SI_Data_HistoryModel = off (THE DEFAULT since 3.1.69, owner 2026-12-02: "turn off
    then as default") | on | shadow. On and shadow are a support-only opt-in (diagnosis of the history itself). Off = the data
    sync writes, compares and retires nothing of the history in a run; the readers read the stored rows (every
    HistoryRun.Serves set to 0 -- Get-SIDataHistoryServesOffSql, one bounded UPDATE of the run rows); the idle mode removes the
    history left by earlier releases in small paced batches (Invoke-SIDataHistoryIdleRetire -All, stoppable). Until 3.1.69 it
    was on by default (owner 2026-11-23); the text below describes the history when it is switched on.

    BESIDE sidata.Finding, never instead of it. After the last writer of a collection's rows (the data sync's remediation
    tasks), every kept complete Detailed collection is ALSO recorded as:
      sidata.FindingState        one row per DISTINCT finding state, content-addressed by a SHA-256 over every column of
                                 sidata.Finding but the row's identity and the per-run columns, and the document's BYTES with
                                 the run's own fields emptied in place (JSON_MODIFY keeps their position);
      sidata.FindingStateMember  one NARROW row per finding: its CollectionId + FindingId (the same values as in
                                 sidata.Finding -- links and work tables stay valid), its state, its key's hash, the per-run
                                 columns (ImportanceRank, the Risk Analysis ordering / tracing columns) and the emptied run
                                 fields' values;
      sidata.FindingStateDelta   the states whose count changed against the collection before it -- a KEYS-ONLY compare of
                                 two memberships, so a gone finding is found by the full key compare, never a change set.
    sidata.FindingAt(@CollectionId) gives a collection back with exactly sidata.Finding's columns.

    3.1.66 (owner 2026-12-01: "history only, warehouse style"): a written collection is RECONCILED per load, as a warehouse
    checks a load -- the row counts and an order-independent content checksum of both sides (Get-SIDataHistoryReconcileRangeSql:
    per row SHA-256 of FindingId + the very state hash the write keyed the state by + the key hash + the member's columns + the
    run values, summed in four 7-byte slices; the new states of the load hashed again from their own columns), never the row-for-
    row compare through sidata.FindingAt. Equal = 'verified' (served as before); not equal = 'differs' (never served, the stored
    rows serve, a warning saying what differs). The full compare below is kept as code and runs ON DEMAND only
    (Invoke-SIDataHistory -FullCompare / the job value SI_Data_HistoryFullCompare = on, Test-SIDataHistoryFullCompare).
    UNTIL 3.1.66 -- PRIO 1 (SCALE-2 #1314 (5)): every run compares, row for row, every column, byte for byte:
      collection  sidata.Finding of the collection vs sidata.FindingAt of it (per FindingId, a SHA-256 of every column);
      changes     What changed built from the change set (only the finding keys whose states moved are grouped) vs the
                  stored full build (sidata.FindingChange / FindingChangeCounted / ChangeCount 'findings').
    The old model (the full rows, the full builds) is built every run as the check. ANY difference = HistoryRun 'differs',
    a WARNING of the run (the run's report opens the fix request; finding ids and column names only, never a value), and
    the old model's rows are the ones in place before publish -- a difference never publishes unverified data. A collection
    that differs is never the base of a change set.
    Mode on: the history is written, verified and used for the change set; shadow: the same, said as troubleshooting; off:
    nothing of this file is read or written. A database without the tables of this build = off, said.
    Migration of an existing install: the kept collections without a current history are written OLDEST FIRST through the
    same path, in FindingId ranges (sized from the measured time of the one before, paced by the database's own load),
    resumable from HistoryRun.UptoFindingId after a stop, a lost connection or the time budget.
    STORAGE (#1332 storage lane, owner 2026-11-23 "Yes, all"): the members and the states live on the collection partitions
    (PS_SICollection: members by CollectionId, states by HomeCollectionId), so #1317's cut and fold see them (an empty
    partition only) and the history LEAVES BY PARTITION in the index build job's idle window / the update's bounded step
    (engine\pro-settings\SI-ProPartitionMove.ps1 Invoke-SIHistoryPartitionRetention) -- never row deletes there. History window
    = SI_Data_HistoryDays, DEFAULT 30 (owner decision 3; 0 = the history follows the kept collections). A collection no longer
    stored in full is FROZEN as it was published (decision 4): its history is never written again; only a VERIFIED history is
    kept frozen (an unverified one leaves with the collection's rows). A database whose history is not on the partitions (an
    unreleased build), or SI_Data_RetireByPartition off: the data sync's paced removal below, the same rules.
    THE MIGRATION (the oldest-first loop below) also runs OUTSIDE a run (-OutsideRun: the index build job's idle window, the
    update's 4 / 8-minute step): bounded by -DeadlineUtc and -ShouldStop at every range, resumable at every range (the write's
    UptoFindingId, the compare's VerifyUpto + its running checksum), never while a pipeline run holds the install's lock
    (cfg.PipelineLock 'install' with a run's FlowRunId and a beat in the last 15 minutes), with one progress line per
    collection; a collection counts as migrated only when its checksum on both sides is equal and every row compared the same.
    Never fails the data sync: a failure is said, recorded 'failed', and the old model serves as before.
    PowerShell 5.1 and 7 (no ?. / ??). No PowerShell module: every statement through the data sync's seam.
#>

if (-not (Get-Command -Name Get-SIDataChangedSetColumnPart -ErrorAction SilentlyContinue) -or -not $script:SIDataRowWriter) { . (Join-Path $PSScriptRoot 'SI-DataChangedSet.ps1') }
if (-not (Get-Command -Name Get-SIDataChangesSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataChanges.ps1') }
# #1332 the readers on the history: which collection is served from it, and the compare of what every reader returns
if (-not (Get-Command -Name Invoke-SIDataHistoryServe -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataHistoryServe.ps1') }

$script:SIDataHistory = [ordered]@{
    Setting      = 'SI_Data_HistoryModel'
    DaysSetting  = 'SI_Data_HistoryDays'
    # the state hash's own rule (another rule = another ColumnSet = written again). hm2 (2026-11-24, #1354): the release that
    # wrote a row is no longer part of its state -- under hm1 every finding was a new state in every collection after a release
    Rule         = 'hm2'
    # the columns of sidata.Finding the RUN moves (kept on the member, never in the state). The last three (#1354): the ROW'S
    # WRITER (SI-DataChangedSet.ps1 $script:SIDataRowWriter, the one list the finding hash leaves out too) -- which release wrote
    # the row and how the insert typed it (#1318); they describe the writer, not the finding, and move with every release
    Member       = @('ImportanceRank', 'RaSeq', 'RaSort', 'RaBucket', 'RaDedup', 'RaReport', 'RaInView', 'RaTraceHash', 'RaTraceKey', 'RaTraceSuffixed') + @($script:SIDataRowWriter.Columns)
    Identity     = @('FindingId', 'CollectionId')
    # #1332 readers: the PAGE KEYS -- state columns ALSO copied onto the member (sql\si-data-schema.sql @SIHistKeys, the same
    # list), so the history is read off the member's narrow indexes; sidata.FindingAt takes them from the member
    PageKeys     = @('AssetKey', 'Severity', 'Tier', 'RiskScore', 'RiskScoreWeighted', 'Cvss', 'ExemptionId', 'Cve', 'ConfigurationId', 'RiskAssetSide', 'RiskVulnSide',
                     # the columns the top pages SHOW (the findings list, the CI page): a shown row needs no state
                     'AssetName', 'RiskRating', 'Title', 'ReportName', 'SecurityDomain', 'CiLifecycle', 'HasExploit', 'Category', 'Subcategory', 'DepartmentName',
                     # #1477 (for #1485): the rest of the findings page's columns -- a page served from the history reads no more pages than the stored one
                     'MitreTactics', 'MitreTechniques', 'ComplianceTags', 'RiskAssetBase', 'RiskAssetFactors', 'RiskAssetPoints', 'RiskAssetDerived', 'RiskVulnBase', 'RiskVulnFactors', 'RiskVulnPoints', 'RiskVulnDerived',
                     # (for #1485) the exempted-scope findings page shows it
                     'ExemptedUntil')
    # review B3: the page keys THIS release added -- a collection whose members were written without them gets them filled in
    # place from its states (a page key is a copy of a state column), not written again in full
    PageKeysAdded = @('MitreTactics', 'MitreTechniques', 'ComplianceTags', 'RiskAssetBase', 'RiskAssetFactors', 'RiskAssetPoints', 'RiskAssetDerived',
                      'RiskVulnBase', 'RiskVulnFactors', 'RiskVulnPoints', 'RiskVulnDerived', 'ExemptedUntil')
    # the document's fields the run moves: emptied in the state when their value is plain (a string of [0-9A-Za-z:.+ _-] or a
    # whole number), put back from the member; any other value stays in the state as it is (the state then changes per run)
    # (#1354: SolutionVersion = the release that wrote the row, the document's twin of RaRowSolutionVersion; the same list and
    # order as sql\si-data-schema.sql @SIHistRf)
    RunFields    = @('CollectionTime', 'TimeGenerated', 'si_collection_time', '_TimeReceived', '_ItemId', '_BilledSize') + @($script:SIDataRowWriter.DocFields)
    # the collection's marks of a later rewrite of its rows (a history older than any of them is written again)
    Stamps       = @('DerivedAt', 'ResolvedAt', 'ServicesDerivedAt', 'ExemptedDerivedAt', 'CorrelatedAt', 'ContextAt', 'CiLifecycleAt', 'RiskPartsAt', 'TypedAt', 'RaRowsAt', 'RemediationAt')
    FirstSize    = 5000
    WindowFirstSize = 100          # #1477 a bounded window's first range (grows by the time target, at most double a range)
    FillBudgetSeconds = 1800       # review A (5f27fe6f8): the data sync's time a run for filling the new page keys in place (the rest next run)
    TargetMs     = 5000
    BudgetSeconds = 3600          # the OLDER kept collections (the migration) are paced by it; the newest is never left
    # 3.1.67 HIST-NEWEST-1 (owner 2026-12-01 "prior we kept only 2 extra besides new" / "all incomplete must go"; replaces
    # decision 3's 30 days): the history FOLLOWS THE KEPT COLLECTIONS (the newest + 2, SI_Data_KeepCollections) -- 0 days, always.
    # SI_Data_HistoryDays is no longer read (Read-SIDataHistoryDays); -Days stays a parameter for diagnosis and the tests only
    DaysDefault  = 0
    RunLockMinutes = 15           # a run's beat on the install's lock younger than this = the run holds it (SI-CollectionRunGate)
    StopEverySeconds = 20         # outside a run: the lock is read again at most this often
    # IN A RUN (the data sync's -DeadlineUtc, never -OutsideRun): the write / compare of a collection stops EARLY when its
    # MEASURED pace cannot finish before the deadline (Test-SIDataHistoryPaceShort) -- measured over the last PaceRanges ranges
    # (a measurement window, never a limit on the work), judged only once PaceMeasured ranges are measured
    PaceRanges   = 3
    PaceMeasured = 2
    Clock        = $null          # tests only: a block giving the UTC time in place of the real clock ($null = the real one)
}

function Get-SIDataHistoryContract { $script:SIDataHistory }

function Resolve-SIDataHistoryOneModel {
    <# #1481 the finding history's read of the ONE switch (SI_Data_OneModel), through the ONE shared reader (SI-DataOneModel.ps1
       Read-SIDataOneModelMode, loaded here when it is not): @{ Mode; On; Source }. Read once per run by the data sync and handed
       to Invoke-SIDataHistory and Invoke-SIDataHistoryServe. Never throws: without the reader the default, on. #>
    param([scriptblock]$Invoke)
    try {
        if (-not (Get-Command -Name Read-SIDataOneModelMode -ErrorAction SilentlyContinue)) {
            $p = Join-Path $PSScriptRoot 'SI-DataOneModel.ps1'
            if ([IO.File]::Exists($p)) { . $p }
        }
        if (Get-Command -Name Read-SIDataOneModelMode -ErrorAction SilentlyContinue) { return (Read-SIDataOneModelMode -Invoke $Invoke) }
    } catch { }
    [pscustomobject]@{ Mode = 'on'; On = $true; Source = 'the default' }
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE SWITCH
# ---------------------------------------------------------------------------------------------------------------------

function ConvertTo-SIDataHistoryMode {
    <# PURE. A stored value -> 'off' | 'shadow' | 'on'. OFF BY DEFAULT (3.1.69, owner 2026-12-02 "turn off then as default";
       on by default 2026-11-23 .. 3.1.68): only the exact words on / true / 1 and shadow switch it on (a support-only opt-in);
       anything else -- empty, not set, off, a typo -- is off. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return 'off' }
    if ($Value -is [bool]) { if ($Value) { return 'on' }; return 'off' }
    $v = ("$Value".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant()
    if ($v -in 'on', 'true', '1', '$true') { return 'on' }
    if ($v -eq 'shadow') { return 'shadow' }
    'off'
}

function Get-SIDataHistoryServesOffSql {
    <# PURE. 3.1.69 THE HISTORY OFF: no collection is served from its history -- every HistoryRun.Serves = 0, ONE bounded UPDATE
       of the run rows only (one row per collection; nothing on a database without them). Answers how many it turned off.
       The readers then read the stored rows (sidata.FindingHistoryServes asks Serves = 1), exactly as with no history. #>
    "SET NOCOUNT ON; DECLARE @n int = 0; IF OBJECT_ID(N'sidata.HistoryRun') IS NOT NULL AND COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE Serves = 1; SET @n = @@ROWCOUNT;', N'@n int OUTPUT', @n = @n OUTPUT; SELECT @n;"
}

function Get-SIDataHistorySchemaCheckSql {
    <# 1 when the database has every object this build uses (sql\si-data-schema.sql), else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.FindingState') IS NOT NULL AND OBJECT_ID('sidata.FindingStateMember') IS NOT NULL AND OBJECT_ID('sidata.HistoryRun') IS NOT NULL AND OBJECT_ID('sidata.HistoryCompare') IS NOT NULL AND OBJECT_ID('sidata.FindingStateDelta') IS NOT NULL AND OBJECT_ID('sidata.FindingAt') IS NOT NULL AND OBJECT_ID('sidata.PublishedRun') IS NOT NULL AND OBJECT_ID('sidata.ChangeState') IS NOT NULL AND COL_LENGTH('sidata.FindingState', 'HomeCollectionId') IS NOT NULL AND COL_LENGTH('sidata.HistoryRun', 'SumHistory') IS NOT NULL AND COL_LENGTH('sidata.HistoryRun', 'WriteS4') IS NOT NULL THEN 1 ELSE 0 END"
}

function Read-SIDataHistorySetting {
    <# One solution setting's stored value (cfg.Setting), $null when not set or not readable. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Name)
    try {
        $rows = @(@(& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = @N AND Scope = N'solution';" @{ N = $Name } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $null }
        return (Get-SIDataChangedSetRowValue $rows[0] 'ValueJson')
    } catch { return $null }
}

function Read-SIDataHistoryMode {
    <# The install's switch: the job's own value when set (-Value, $global:SI_Data_HistoryModel), else the solution setting.
       Not set / not readable = the default, OFF (3.1.69). A database without this build's objects = off, said. @{ Mode; Source }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Value = $global:SI_Data_HistoryModel)
    if ($null -ne $Value -and "$Value".Trim() -ne '') { $o = [pscustomobject]@{ Mode = (ConvertTo-SIDataHistoryMode $Value); Source = 'job' } }
    else {
        $v = Read-SIDataHistorySetting -Invoke $Invoke -Name $script:SIDataHistory.Setting
        $o = [pscustomobject]@{ Mode = (ConvertTo-SIDataHistoryMode $v); Source = $(if ($null -eq $v) { 'the default' } else { 'setting' }) }
    }
    if ($o.Mode -ne 'off') {
        $ready = $false
        try { $ready = ([string](& $Invoke (Get-SIDataHistorySchemaCheckSql) @{} 'scalar') -eq '1') } catch { $ready = $false }
        if (-not $ready) { $o = [pscustomobject]@{ Mode = 'off'; Source = 'the database does not have its tables yet (the next schema apply adds them)' } }
    }
    $o
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE COLUMNS
# ---------------------------------------------------------------------------------------------------------------------

function Read-SIDataHistoryColumns {
    <# sidata.Finding's columns in their order and FindingState's. @{ All; State; Missing; Set } -- State = the state columns
       (every Finding column but the identity and the member's), in ordinal name order for the hash; Missing = state columns
       FindingState does not have yet (the next schema apply adds them: nothing is written until then); Set = the column
       list's identity. Throws on a name that is not a plain identifier. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    # review B3 (A and B nit): a page key is a copy of a STATE column -- never a run field the strip empties in the document, never a
    # member column, never the identity; else the in-place fill (and the page copies) would not be what a full write writes
    $pkClash = @($script:SIDataHistory.PageKeys | Where-Object { @($script:SIDataHistory.RunFields) -contains $_ -or @($script:SIDataHistory.Member) -contains $_ -or @($script:SIDataHistory.Identity) -contains $_ })
    if ($pkClash.Count) { throw ("a page key is also a run field, a member column or the identity: {0}" -f ($pkClash -join ', ')) }
    $paClash = @(@($script:SIDataHistory.PageKeysAdded) | Where-Object { $_ -and @($script:SIDataHistory.PageKeys) -notcontains $_ })
    if ($paClash.Count) { throw ("a page key said to be added is not a page key: {0}" -f ($paClash -join ', ')) }
    $rows = @(@(& $Invoke "SELECT c.name AS N, c.column_id AS I, CASE WHEN COL_LENGTH(N'sidata.FindingState', c.name) IS NULL THEN 0 ELSE 1 END AS S, CASE WHEN COL_LENGTH(N'sidata.FindingStateMember', c.name) IS NULL THEN 0 ELSE 1 END AS M FROM sys.columns AS c JOIN sys.types AS t ON t.user_type_id = c.user_type_id WHERE c.object_id = OBJECT_ID(N'sidata.Finding') AND c.is_computed = 0 AND t.name NOT IN (N'timestamp', N'rowversion') ORDER BY c.column_id;" @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $all = New-Object System.Collections.Generic.List[string]; $state = New-Object System.Collections.Generic.List[string]; $missing = New-Object System.Collections.Generic.List[string]
    $member = New-Object System.Collections.Generic.List[string]
    $skip = @($script:SIDataHistory.Member) + @($script:SIDataHistory.Identity)
    foreach ($r in $rows) {
        $n = [string](Get-SIDataChangedSetRowValue $r 'N')
        if (-not (Test-SIDataChangedSetColumnName $n)) { throw 'a column name of sidata.Finding is not a plain identifier' }
        $all.Add($n)
        # #1354 a per-run column the member does not have yet (moved there by a later build): the next schema apply adds it
        if ($script:SIDataHistory.Member -contains $n) {
            $member.Add($n)
            $mv0 = Get-SIDataChangedSetRowValue $r 'M'
            if ($null -ne $mv0 -and [int]$mv0 -ne 1) { $missing.Add('member ' + $n) }
        }
        if ($skip -contains $n) { continue }
        $state.Add($n)
        if ([int](Get-SIDataChangedSetRowValue $r 'S') -ne 1) { $missing.Add($n) }
        # a page key the member does not have yet: the next schema apply adds it (nothing is written until then)
        $mv = Get-SIDataChangedSetRowValue $r 'M'
        if ($script:SIDataHistory.PageKeys -contains $n -and $null -ne $mv -and [int]$mv -ne 1) { $missing.Add('member ' + $n) }
    }
    $sorted = $state.ToArray(); [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $keys = @($script:SIDataHistory.PageKeys | Where-Object { $sorted -contains $_ })
    $set = Get-SIDataChangedSetSha -Length 16 -Text ('{0}|{1}|{2}|keys:{3}' -f $script:SIDataHistory.Rule, ($sorted -join ','), ($script:SIDataHistory.RunFields -join ','), ($keys -join ','))
    # review B3: the column set the members carried BEFORE this release added its page keys (PageKeysAdded) -- a collection written
    # under it gets the new columns FILLED IN PLACE from its states (Invoke-SIDataHistoryPageKeyFill), never a full rewrite
    $pka = @(@($script:SIDataHistory.PageKeysAdded) | Where-Object { $_ })
    $keysBefore = @($keys | Where-Object { $pka -notcontains $_ })
    $setBefore = Get-SIDataChangedSetSha -Length 16 -Text ('{0}|{1}|{2}|keys:{3}' -f $script:SIDataHistory.Rule, ($sorted -join ','), ($script:SIDataHistory.RunFields -join ','), ($keysBefore -join ','))
    $added = @($keys | Where-Object { $pka -contains $_ })
    [pscustomobject]@{ All = $all.ToArray(); State = [string[]]$sorted; Member = [string[]]$member.ToArray(); Missing = $missing.ToArray(); Set = $set; SetBefore = $setBefore; KeysAdded = [string[]]$added }
}

function Get-SIDataHistoryKeyHashExpr {
    <# PURE. The finding key's hash exactly as What changed builds K (SI-DataChanges.ps1: the CI, the issue and the report,
       upper-cased, right-trimmed, NCHAR(31) between). -Alias: the sidata.Finding alias. #>
    param([string]$Alias = 'f')
    if (-not (Test-SIDataChangedSetColumnName $Alias)) { throw 'not a plain alias' }
    $a = $Alias
    "HASHBYTES('SHA2_256', CONCAT(UPPER(RTRIM(COALESCE($a.AssetKey, N'name:' + LOWER(COALESCE($a.AssetName, N''))))), NCHAR(31), UPPER(RTRIM(COALESCE($a.Cve, $a.ConfigurationId, $a.Title, N''))), NCHAR(31), UPPER(RTRIM(COALESCE($a.ReportName, N'')))))"
}

function Get-SIDataHistoryStripApply {
    <# PURE. The APPLY chain that empties the run's own fields in a finding's document (-Alias: the sidata.Finding alias):
       j.J = a single JSON object (no key named twice); r.RV = the plain run fields' values as [{k,t,v}] (NULL = none);
       d<n>.D = the document after the n-th field. The result is d<count>.D. #>
    param([string]$Alias = 'f')
    $a = $Alias
    $rf = (@($script:SIDataHistory.RunFields | ForEach-Object { if ($_ -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,63}$') { throw 'a run field is not a plain name' }; "N'$_'" })) -join ', '
    $first = "SUBSTRING($a.DetailJson, PATINDEX(N'%[^' + CHAR(9) + CHAR(10) + CHAR(13) + CHAR(32) + N']%', $a.DetailJson), 1)"
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(" CROSS APPLY (SELECT CASE WHEN $a.DetailJson IS NOT NULL AND $first = N'{' AND ISJSON($a.DetailJson) = 1 THEN 1 ELSE 0 END AS J0) AS j0")
    [void]$sb.Append(" OUTER APPLY (SELECT COUNT_BIG(*) AS N, COUNT_BIG(DISTINCT o.[key] COLLATE Latin1_General_BIN2) AS D FROM OPENJSON(CASE WHEN j0.J0 = 1 THEN $a.DetailJson END) AS o) AS jk")
    [void]$sb.Append(" CROSS APPLY (SELECT CASE WHEN j0.J0 = 1 AND jk.N = jk.D THEN 1 ELSE 0 END AS J) AS j")
    [void]$sb.Append(" OUTER APPLY (SELECT (SELECT o.[key] AS k, o.[type] AS t, o.[value] AS v FROM OPENJSON(CASE WHEN j.J = 1 THEN $a.DetailJson END) AS o WHERE o.[key] COLLATE Latin1_General_BIN2 IN ($rf) AND ((o.[type] = 1 AND LEN(o.[value]) BETWEEN 1 AND 200 AND o.[value] COLLATE Latin1_General_BIN2 NOT LIKE N'%[^-0-9A-Za-z:.+ _]%') OR (o.[type] = 2 AND LEN(o.[value]) BETWEEN 1 AND 18 AND o.[value] COLLATE Latin1_General_BIN2 NOT LIKE N'%[^0-9-]%' AND o.[value] NOT LIKE N'_%-%' AND o.[value] <> N'-' AND (o.[value] = N'0' OR (o.[value] NOT LIKE N'0%' AND o.[value] NOT LIKE N'-0%')))) ORDER BY o.[key] COLLATE Latin1_General_BIN2 FOR JSON PATH) AS RV) AS r")
    [void]$sb.Append(" CROSS APPLY (SELECT $a.DetailJson AS D) AS d0")
    $i = 0
    foreach ($k in $script:SIDataHistory.RunFields) {
        $i++
        [void]$sb.Append((" CROSS APPLY (SELECT CASE WHEN r.RV IS NOT NULL AND CHARINDEX(N'""k"":""{0}""', r.RV) > 0 THEN JSON_MODIFY(d{1}.D, N'$.""{0}""', N'') ELSE d{1}.D END AS D) AS d{2}" -f $k, ($i - 1), $i))
    }
    $sb.ToString()
}

function Get-SIDataHistoryStateHashExpr {
    <# PURE. The state's SHA-256 (-Columns: the state columns in ordinal name order, DetailJson among them -- its emptied bytes
       are hashed, from the strip chain's result). #>
    # 3.1.66 -DocExpr: the emptied document's expression (default: the strip chain's result over sidata.Finding). The
    # reconciliation passes the STATE's own stored document (s.[DetailJson], the very bytes the write hashed) to check that a
    # state written by this load holds what its hash says -- the same expression otherwise, column for column
    param([Parameter(Mandatory)][string[]]$Columns, [string]$Alias = 'f', [string]$DocExpr = '')
    $last = 'd{0}.D' -f @($script:SIDataHistory.RunFields).Count
    if ($DocExpr) { $last = $DocExpr }
    $parts = foreach ($c in $Columns) {
        if ($c -eq 'DetailJson') { "CASE WHEN $last IS NULL THEN 0x00 ELSE 0x01 + CAST(DATALENGTH($last) AS binary(4)) + CAST($last AS varbinary(max)) END" }
        else { Get-SIDataChangedSetColumnPart -Alias $Alias -Column $c }
    }
    "HASHBYTES('SHA2_256', CAST('$($script:SIDataHistory.Rule)' AS varbinary(8)) + " + (@($parts) -join ' + ') + ')'
}

function Get-SIDataHistoryWriteRangeSql {
    <#
        PURE. ONE FindingId range (@After < FindingId <= @Upto) of one collection (@CollectionId) into the history: the state of
        every finding (a new hash = a new FindingState row, one per distinct hash), its member row (the range's members are
        replaced: a resumed range is written once), the states' first / last seen, and the resume mark -- ONE transaction.
        Answers the members written.
    #>
    param([Parameter(Mandatory)][string[]]$StateColumns, [string[]]$MemberColumns = @($script:SIDataHistory.Member),
          # #1480 -Ids: the findings @Ids (a JSON array of FindingIds) of the collection instead of a range -- the SAME hash and strip
          # expressions; the resume mark is not moved (Invoke-SIDataHistoryRestate)
          [switch]$Ids)
    $hash = Get-SIDataHistoryStateHashExpr -Columns $StateColumns
    $key = Get-SIDataHistoryKeyHashExpr -Alias 'f'
    $apply = Get-SIDataHistoryStripApply -Alias 'f'
    $last = 'd{0}.D' -f @($script:SIDataHistory.RunFields).Count
    $plain = @($StateColumns | Where-Object { $_ -ne 'DetailJson' })
    $ins = (@($plain | ForEach-Object { '[{0}]' -f $_ })) -join ', '
    $sel = (@($plain | ForEach-Object { 'f.[{0}]' -f $_ })) -join ', '
    # the member's own columns (those sidata.Finding has, -MemberColumns) + the page keys (copies of state columns: the
    # readers' indexes are on the member)
    $mlist = @($script:SIDataHistory.Member | Where-Object { $MemberColumns -contains $_ }) + @($script:SIDataHistory.PageKeys | Where-Object { $StateColumns -contains $_ })
    $mcols = (@($mlist | ForEach-Object { '[{0}]' -f $_ })) -join ', '
    $msel = (@($mlist | ForEach-Object { 'f.[{0}]' -f $_ })) -join ', '
    $docIns = ''; $docSel = ''
    if ($StateColumns -contains 'DetailJson') { $docIns = ', [DetailJson]'; $docSel = ', h.Doc' }
    # 3.1.66 the load's control totals: the reconciliation's row hash over what this range wrote (Get-SIDataHistoryLoadRowHashExpr)
    $wrow = Get-SIDataHistoryLoadRowHashExpr -FindingId 'h.FindingId' -StateHash 'h.StateHash' -KeyHash 'h.KeyHash' -MemberAlias 'f' -MemberColumns $mlist -RunValues 'h.RunValues'
    # review B M6: the members a range REPLACES are taken out of the totals first (the history side's own row hash, the same helper),
    # so a range written again -- a retry after its commit, a restate on a collection still being written -- counts once: the totals
    # are always what the members hold, never added twice
    $prow = Get-SIDataHistoryLoadRowHashExpr -FindingId 'm.FindingId' -StateHash 's.StateHash' -KeyHash 'm.KeyHash' -MemberAlias 'm' -MemberColumns $mlist -RunValues 'm.[RunValues]'
    $sql = @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @C INT = CONVERT(int, @CollectionId), @A BIGINT = CONVERT(bigint, @After), @U BIGINT = CONVERT(bigint, @Upto);
CREATE TABLE #h (FindingId BIGINT NOT NULL PRIMARY KEY, StateHash BINARY(32) NOT NULL, KeyHash BINARY(32) NOT NULL, Doc NVARCHAR(MAX) NULL, RunValues NVARCHAR(2000) NULL);
INSERT #h (FindingId, StateHash, KeyHash, Doc, RunValues)
SELECT f.FindingId, $hash, $key, $last, r.RV
FROM sidata.Finding AS f$apply
WHERE f.CollectionId = @C AND f.FindingId > @A AND f.FindingId <= @U;
CREATE INDEX ix ON #h (StateHash);
BEGIN TRAN;
INSERT sidata.FindingState (HomeCollectionId, StateHash, KeyHash, FirstCollectionId, LastCollectionId, $ins$docIns)
SELECT @C, h.StateHash, h.KeyHash, @C, @C, $sel$docSel
FROM #h AS h JOIN sidata.Finding AS f ON f.CollectionId = @C AND f.FindingId = h.FindingId
WHERE h.FindingId = (SELECT MIN(x.FindingId) FROM #h AS x WHERE x.StateHash = h.StateHash)
  AND NOT EXISTS (SELECT 1 FROM sidata.FindingState AS s WITH (UPDLOCK, HOLDLOCK) WHERE s.StateHash = h.StateHash);
DECLARE @new BIGINT = @@ROWCOUNT;
DECLARE @pn BIGINT, @p1 DECIMAL(38, 0), @p2 DECIMAL(38, 0), @p3 DECIMAL(38, 0), @p4 DECIMAL(38, 0);
SELECT @pn = COUNT_BIG(*), @p1 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 1, 7)))), 0), @p2 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 8, 7)))), 0), @p3 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 15, 7)))), 0), @p4 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 22, 7)))), 0)
FROM (SELECT $prow AS H FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId WHERE m.CollectionId = @C AND m.FindingId > @A AND m.FindingId <= @U) AS x;
DELETE FROM sidata.FindingStateMember WHERE CollectionId = @C AND FindingId > @A AND FindingId <= @U /* one-statement-ok: one FindingId range of one collection */;
INSERT sidata.FindingStateMember (CollectionId, FindingId, StateId, KeyHash, $mcols, RunValues)
SELECT @C, f.FindingId, s.StateId, h.KeyHash, $msel, h.RunValues
FROM #h AS h JOIN sidata.Finding AS f ON f.CollectionId = @C AND f.FindingId = h.FindingId JOIN sidata.FindingState AS s ON s.StateHash = h.StateHash;
DECLARE @m BIGINT = @@ROWCOUNT;
UPDATE s SET LastCollectionId = CASE WHEN s.LastCollectionId < @C THEN @C ELSE s.LastCollectionId END,
             FirstCollectionId = CASE WHEN s.FirstCollectionId > @C THEN @C ELSE s.FirstCollectionId END
FROM sidata.FindingState AS s WHERE s.StateHash IN (SELECT StateHash FROM #h) AND (s.LastCollectionId < @C OR s.FirstCollectionId > @C) /* one-statement-ok: only the states of this one FindingId range (#h) */;
-- 3.1.66 THE LOAD'S CONTROL TOTALS, in the range's own transaction (a range rolled back or written again counts once): the count and
-- the slice sums of every written row's hash -- FindingId + the state hash + the key hash + the member's columns + the run values,
-- the reconciliation's own row hash (Get-SIDataHistoryReconcileRangeSql), from the rows as this write read them
DECLARE @wn BIGINT, @w1 DECIMAL(38, 0), @w2 DECIMAL(38, 0), @w3 DECIMAL(38, 0), @w4 DECIMAL(38, 0);
SELECT @wn = COUNT_BIG(*), @w1 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 1, 7)))), 0), @w2 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 8, 7)))), 0), @w3 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 15, 7)))), 0), @w4 = ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 22, 7)))), 0)
FROM (SELECT $wrow AS H FROM #h AS h JOIN sidata.Finding AS f ON f.CollectionId = @C AND f.FindingId = h.FindingId) AS x;
UPDATE sidata.HistoryRun SET UptoFindingId = @U, Members = ISNULL(Members, 0) + @m, NewStates = ISNULL(NewStates, 0) + @new,
       WriteN = WriteN - @pn + @wn, WriteS1 = WriteS1 - @p1 + @w1, WriteS2 = WriteS2 - @p2 + @w2, WriteS3 = WriteS3 - @p3 + @w3, WriteS4 = WriteS4 - @p4 + @w4 WHERE CollectionId = @C;
COMMIT;
SELECT @m;
"@
    if (-not $Ids) { return $sql }
    # #1480 the named findings instead of the range: the statement above with ONLY its range and its resume mark replaced --
    # every hash, strip and member expression is the full write's own text
    $t = $sql -replace "`r`n", "`n"
    $swap = [ordered]@{
        'DECLARE @C INT = CONVERT(int, @CollectionId), @A BIGINT = CONVERT(bigint, @After), @U BIGINT = CONVERT(bigint, @Upto);' = "DECLARE @C INT = CONVERT(int, @CollectionId);`nSELECT DISTINCT k.Id INTO #k FROM OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k WHERE k.Id IS NOT NULL;`nCREATE UNIQUE CLUSTERED INDEX cx ON #k (Id);"
        'WHERE f.CollectionId = @C AND f.FindingId > @A AND f.FindingId <= @U;' = 'WHERE f.CollectionId = @C AND f.FindingId IN (SELECT k.Id FROM #k AS k);'
        'DELETE FROM sidata.FindingStateMember WHERE CollectionId = @C AND FindingId > @A AND FindingId <= @U /* one-statement-ok: one FindingId range of one collection */;' = 'DELETE FROM sidata.FindingStateMember WHERE CollectionId = @C AND FindingId IN (SELECT k.Id FROM #k AS k) /* one-statement-ok: the named findings of one collection */;'
        "UPDATE sidata.HistoryRun SET UptoFindingId = @U, Members = ISNULL(Members, 0) + @m, NewStates = ISNULL(NewStates, 0) + @new,`n       WriteN = WriteN - @pn + @wn, WriteS1 = WriteS1 - @p1 + @w1, WriteS2 = WriteS2 - @p2 + @w2, WriteS3 = WriteS3 - @p3 + @w3, WriteS4 = WriteS4 - @p4 + @w4 WHERE CollectionId = @C;" = 'UPDATE sidata.HistoryRun SET NewStates = ISNULL(NewStates, 0) + @new WHERE CollectionId = @C;'
        'WHERE m.CollectionId = @C AND m.FindingId > @A AND m.FindingId <= @U) AS x;' = 'WHERE m.CollectionId = @C AND m.FindingId IN (SELECT k.Id FROM #k AS k)) AS x;'
    }
    foreach ($k in $swap.Keys) {
        if ($t.IndexOf($k) -lt 0 -or $t.IndexOf($k) -ne $t.LastIndexOf($k)) { throw 'the write statement is not the one the restate was written for' }
        $t = $t.Replace($k, $swap[$k])
    }
    $t
}

function Invoke-SIDataHistoryPageKeyFill {
    <#
        Review B3 (wired: Invoke-SIDataHistory fills the page keys this release added before its collections are written or compared):
        page-key columns added to the member row (-Columns) filled IN PLACE from each member's own state -- a page key IS a copy of a
        state column (Get-SIDataHistoryWriteRangeSql writes f.[col] where the state holds the same f.[col]), so the state's value is
        exactly what a full rewrite would write, also for a frozen collection whose stored rows are gone. In FindingId ranges, each
        one statement, sized by its time; -StopNow is asked before every range (the run's budget, the window's end): a stop leaves
        the collection to be filled again from its start (the fill only sets each copy to its state's value: doing it twice is the
        same). Throws when a range cannot finish at one finding. Returns @{ Members; Seconds; Stopped }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][string[]]$Columns,
          [long]$FirstSize = $script:SIDataHistory.FirstSize, [long]$TargetMs = $script:SIDataHistory.TargetMs, [scriptblock]$StopNow)
    foreach ($col in $Columns) { if (-not (Test-SIDataChangedSetColumnName $col)) { throw 'a page key is not a plain name' } }
    $setList = (@($Columns | ForEach-Object { 'm.[{0}] = s.[{0}]' -f $_ })) -join ', '
    $sql = "SET NOCOUNT ON; UPDATE m SET $setList FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId WHERE m.CollectionId = CONVERT(int, @CollectionId) AND m.FindingId > CONVERT(bigint, @After) AND m.FindingId <= CONVERT(bigint, @Upto) /* one-statement-ok: one FindingId range of one collection */; SELECT @@ROWCOUNT;"
    $c = [string]$CollectionId
    $lh = @(@(& $Invoke 'SET NOCOUNT ON; SELECT MIN(FindingId) AS Lo, MAX(FindingId) AS Hi FROM sidata.FindingStateMember WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $lo = Get-SIDataChangedSetRowValue $lh 'Lo'; $hi = Get-SIDataChangedSetRowValue $lh 'Hi'
    $clock = [Diagnostics.Stopwatch]::StartNew(); $n = 0L
    if ($null -ne $lo -and -not ($lo -is [System.DBNull])) {
        $after = [long]$lo - 1; $size = [Math]::Max(1L, $FirstSize)
        while ($after -lt [long]$hi) {
            if ($StopNow) { $why = [string](& $StopNow); if ($why) { return [pscustomobject]@{ Members = $n; Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1); Stopped = $why } } }
            $upto = [long][Math]::Min([double]$hi, [double]$after + [double]$size)
            $rr = Invoke-SIDataHistoryRange -Invoke $Invoke -Sql $sql -Mode 'scalar' -CollectionId $c -After $after -Upto $upto -What 'page-key range'
            if ($rr.Stopped) { throw ('the page keys could not be filled: {0}' -f $rr.Stopped) }
            if ($null -ne $rr.Answer -and -not ($rr.Answer -is [System.DBNull])) { $n += [long]$rr.Answer }
            $span = [Math]::Max(1L, [long]$rr.Upto - $after); $after = [long]$rr.Upto
            if (Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue) { $size = Get-SIDataNextSize -Current $span -ElapsedMs ([long]$rr.Ms) -TargetMs $TargetMs -Minimum 1 }
        }
    }
    [pscustomobject]@{ Members = $n; Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1); Stopped = '' }
}

function Update-SIDataHistoryDeltasAround {
    <# The change sets a collection whose states were written again is in: its own against the collection before it, and the
       NEXT collection's against it (review B1: a rewrite or a restate of an older collection must not leave the next one's
       change set naming the replaced states). Returns @{ Prev; Next } (the collection ids, $null = none). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$CollectionId)
    $prev = & $Invoke (Get-SIDataHistoryPrevSql) @{ CollectionId = $CollectionId } 'scalar'
    if ($null -ne $prev -and -not ($prev -is [System.DBNull])) { $null = & $Invoke (Get-SIDataHistoryDeltaSql) @{ CollectionId = $CollectionId; Prev = [string]$prev } 'reader' } else { $prev = $null }
    $next = & $Invoke 'SET NOCOUNT ON; SELECT TOP (1) h.CollectionId FROM sidata.HistoryRun AS h WHERE h.PrevCollectionId = CONVERT(int, @C) ORDER BY h.CollectionId;' @{ C = $CollectionId } 'scalar'
    if ($null -ne $next -and -not ($next -is [System.DBNull])) { $null = & $Invoke (Get-SIDataHistoryDeltaSql) @{ CollectionId = [string]$next; Prev = $CollectionId } 'reader' } else { $next = $null }
    [pscustomobject]@{ Prev = $prev; Next = $next }
}

function Invoke-SIDataHistoryRestate {
    <#
        #1480 THE NAMED FINDINGS OF ONE COLLECTION STATED AGAIN from the collection's current rows (an asset merge / a report-name
        repair moved them): their new states are written with the full write's own statement (Get-SIDataHistoryWriteRangeSql
        -Ids: the same hash and strip expressions), their members re-pointed (a finding no longer in the collection loses its
        member), the states nobody refers to any more go (as a full rewrite's Reset does), the change set of this collection
        (against the one before it) and of the next one (against this) made again, the members counted, and the run row
        re-stamped (HistoryRun.StampHash = the collection's marks now) -- so no full rewrite of the collection follows. The end
        state equals a full rewrite of the collection (SIv3-FindingHistoryPerf). In FindingId batches, each one transaction;
        a collection with no history row is left to the history step. Returns @{ CollectionId; Findings; NewStates; Restated }.
    #>
    param([Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][AllowEmptyCollection()][long[]]$FindingIds, [scriptblock]$Invoke = $script:SIDataHistoryInvoke,
          [int]$BatchSize = 5000)
    if (-not $Invoke) { throw 'Invoke-SIDataHistoryRestate needs -Invoke (the data database seam)' }
    $c = [string]$CollectionId
    $res = [ordered]@{ CollectionId = $CollectionId; Findings = 0L; NewStates = 0L; Restated = $false }
    $ids = @($FindingIds | Sort-Object -Unique)
    if (-not $ids.Count) { return [pscustomobject]$res }
    $hr = @(@(& $Invoke 'SET NOCOUNT ON; SELECT State, NewStates FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if (-not $hr) { return [pscustomobject]$res }
    # review B (c41e08c77) should-fix 1: the collection is NOT served and its marks are cleared FIRST -- whatever fails below (a
    # write, the compare throwing), it is never served on restated states that were not compared; stamped current only after a clean compare
    $null = & $Invoke "SET NOCOUNT ON; UPDATE sidata.HistoryRun SET StampHash = NULL WHERE CollectionId = CONVERT(int, @C); IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE CollectionId = CONVERT(int, @C)', N'@C nvarchar(20)', @C = @C;" @{ C = $c } 'nonquery'
    $ns0 = Get-SIDataChangedSetRowValue $hr 'NewStates'; $ns0 = $(if ($null -eq $ns0 -or $ns0 -is [System.DBNull]) { 0L } else { [long]$ns0 })
    $cols = Read-SIDataHistoryColumns -Invoke $Invoke
    if ($cols.Missing.Count) { throw ('the history table lacks {0} column(s) of the findings: the next update adds them' -f $cols.Missing.Count) }
    $mc = @($script:SIDataHistory.Member); if ($cols.PSObject.Properties['Member'] -and $null -ne $cols.Member) { $mc = @($cols.Member) }
    $sql = Get-SIDataHistoryWriteRangeSql -StateColumns $cols.State -MemberColumns $mc -Ids
    # 3.1.66 the load's control totals move with the restated members: the history side of the named findings is summed before and
    # after (the reconciliation's own row hash), and the totals take the difference once the restate reconciled clean
    $rsHas = $null -ne (& $Invoke 'SET NOCOUNT ON; SELECT WriteN FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C) AND WriteN IS NOT NULL;' @{ C = $c } 'scalar')
    $rsSql = Get-SIDataHistoryReconcileRangeSql -StateColumns $cols.State -MemberColumns $mc -Ids -HistoryOnly
    $rsSum = {
        $acc = '0|0|0|0|0'
        for ($q = 0; $q -lt $ids.Count; $q += [Math]::Max(1, $BatchSize)) {
            $qj = '[' + ((@($ids[$q..([Math]::Min($ids.Count, $q + [Math]::Max(1, $BatchSize)) - 1)]) | ForEach-Object { [string][long]$_ }) -join ',') + ']'
            $qr = @(@(& $Invoke $rsSql @{ CollectionId = $c; Ids = $qj } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $acc = Add-SIDataHistorySum -A $acc -B ('{0}|{1}' -f (Get-SIDataChangedSetRowValue $qr 'NN'), (Get-SIDataChangedSetRowValue $qr 'SN'))
        }
        $acc
    }
    $rsBefore = $(if ($rsHas) { & $rsSum } else { $null })
    # review A2: the CIs the named findings stand on, before (their members) and after (their rows) -- every finding of them is
    # compared after the restate, so a caller that left out a finding the merge also moved is found
    $keyOf = {
        param([string]$Sql)
        $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        for ($i = 0; $i -lt $ids.Count; $i += 5000) {
            $j = '[' + ((@($ids[$i..([Math]::Min($ids.Count, $i + 5000) - 1)]) | ForEach-Object { [string][long]$_ }) -join ',') + ']'
            foreach ($r in @(@(& $Invoke $Sql @{ C = $c; Ids = $j } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) { $v = Get-SIDataChangedSetRowValue $r 'K'; if ($null -ne $v -and -not ($v -is [System.DBNull])) { [void]$s.Add([string]$v) } }
        }
        , $s
    }
    $keys = & $keyOf "SET NOCOUNT ON; SELECT DISTINCT m.AssetKey AS K FROM sidata.FindingStateMember AS m JOIN OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k ON k.Id = m.FindingId WHERE m.CollectionId = CONVERT(int, @C);"
    # 3.1.68 part 2 (RUN-WEIGHT-1): the states the named findings' members refer to NOW -- after the restate, those of them no member
    # refers to any more go (below): the states only the old members held, sought by their own ids, never a walk of every state
    $oldStates = & $keyOf "SET NOCOUNT ON; SELECT DISTINCT CONVERT(nvarchar(20), m.StateId) AS K FROM sidata.FindingStateMember AS m JOIN OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k ON k.Id = m.FindingId WHERE m.CollectionId = CONVERT(int, @C);"
    for ($i = 0; $i -lt $ids.Count; $i += [Math]::Max(1, $BatchSize)) {
        $part = @($ids[$i..([Math]::Min($ids.Count, $i + [Math]::Max(1, $BatchSize)) - 1)])
        $j = '[' + (($part | ForEach-Object { [string][long]$_ }) -join ',') + ']'
        $m = & $Invoke $sql @{ CollectionId = $c; Ids = $j } 'scalar'
        if ($null -ne $m -and -not ($m -is [System.DBNull])) { $res.Findings += [long]$m }
    }
    foreach ($k in (& $keyOf "SET NOCOUNT ON; SELECT DISTINCT f.AssetKey AS K FROM sidata.Finding AS f JOIN OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k ON k.Id = f.FindingId WHERE f.CollectionId = CONVERT(int, @C);")) { [void]$keys.Add($k) }
    # the states only the old members held (as the full rewrite's Reset removes them) -- the keyed walk (#1446); never while a
    # pending collection is being written (the step's own rule). 3.1.68 (review A M-A of 3.1.67, owner "nothing in the run scans all
    # data"): only when a member moved to another state -- nothing restated = no state was left behind, no walk of every state
    # 3.1.68 part 2 (RUN-WEIGHT-1, owner "remove all the code that touches old collections"): never the walk of every state here (a
    # restate runs in a run) -- only the states the named findings' members held before (their own ids, Remove-SIDataHistoryStatesById)
    if ($res.Findings -gt 0 -and $oldStates.Count) { $null = Remove-SIDataHistoryStatesById -Invoke $Invoke -StateIds @($oldStates) -UnlessWriting }
    # the change sets this collection is in: against the collection before it, and the next one's against it
    $null = Update-SIDataHistoryDeltasAround -Invoke $Invoke -CollectionId $c
    # the members counted (the marks are stamped current only after the compare below is clean)
    $have = Get-SIDataHistoryStampColumns -Invoke $Invoke
    $sh = Get-SIDataHistoryStampHashExpr -Alias 'c' -Have $have
    $null = & $Invoke ("SET NOCOUNT ON; UPDATE h SET Members = (SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId) FROM sidata.HistoryRun AS h JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId WHERE h.CollectionId = CONVERT(int, @C);") @{ C = $c } 'nonquery'
    $after = & $Invoke 'SET NOCOUNT ON; SELECT NewStates FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'scalar'
    if ($null -ne $after -and -not ($after -is [System.DBNull])) { $res.NewStates = [long]$after - $ns0 }
    # review A2: the restated findings AND every finding of their CIs compared with the stored rows (the full compare's own
    # statement over those findings). Any difference: the collection is not served and its marks are cleared, so the next
    # history step writes it again in full and compares it -- never a restated state served without its compare
    $cmpIds = New-Object 'System.Collections.Generic.HashSet[long]'
    foreach ($i in $ids) { [void]$cmpIds.Add([long]$i) }
    $kl = @($keys)
    for ($i = 0; $i -lt $kl.Count; $i += 500) {
        $kj = ConvertTo-Json -Compress -InputObject @($kl[$i..([Math]::Min($kl.Count, $i + 500) - 1)])
        foreach ($r in @(@(& $Invoke "SET NOCOUNT ON; SELECT f.FindingId AS Id FROM sidata.Finding AS f WHERE f.CollectionId = CONVERT(int, @C) AND f.AssetKey IN (SELECT k.[value] FROM OPENJSON(@KeyList) AS k) UNION SELECT m.FindingId FROM sidata.FindingStateMember AS m WHERE m.CollectionId = CONVERT(int, @C) AND m.AssetKey IN (SELECT k.[value] FROM OPENJSON(@KeyList) AS k);" @{ C = $c; KeyList = $kj } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) { [void]$cmpIds.Add([long](Get-SIDataChangedSetRowValue $r 'Id')) }
    }
    # 3.1.66 (owner 2026-12-01 "history only, warehouse style"): RECONCILED over those findings (counts + content checksums,
    # Get-SIDataHistoryReconcileRangeSql -Ids); the full compare's own statement only when it is asked for (Test-SIDataHistoryFullCompare)
    $rFull = Test-SIDataHistoryFullCompare
    $vsql = $(if ($rFull) { Get-SIDataHistoryVerifyRangeSql -Columns $cols.All -Ids } else { Get-SIDataHistoryReconcileRangeSql -StateColumns $cols.State -MemberColumns $mc -Ids })
    $all = @($cmpIds | Sort-Object)
    # review B M6: a collection still being WRITTEN holds members only up to its resume mark -- the findings past it are not written
    # yet (the write replaces whatever the restate put there, its totals taken out first), so they are not compared now
    if ([string](Get-SIDataChangedSetRowValue $hr 'State') -eq 'writing') {
        $um = & $Invoke 'SET NOCOUNT ON; SELECT UptoFindingId FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'scalar'
        $umv = $(if ($null -eq $um -or $um -is [System.DBNull]) { 0L } else { [long]$um })
        $all = @($all | Where-Object { [long]$_ -le $umv })
    }
    $res['Compared'] = [long]$all.Count; $res['Differences'] = 0L; $res['Detail'] = ''
    for ($i = 0; $i -lt $all.Count; $i += [Math]::Max(1, $BatchSize)) {
        $j = '[' + ((@($all[$i..([Math]::Min($all.Count, $i + [Math]::Max(1, $BatchSize)) - 1)]) | ForEach-Object { [string][long]$_ }) -join ',') + ']'
        $r = @(@(& $Invoke $vsql @{ CollectionId = $c; Ids = $j } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($rFull) { $d = [long](Get-SIDataChangedSetRowValue $r 'D'); $dt = [string](Get-SIDataChangedSetRowValue $r 'Detail') }
        else { $ro = Get-SIDataHistoryReconcileOutcome -Row $r -Where 'the restated findings'; $d = [long]$ro.D; $dt = [string]$ro.Detail }
        if ($d -gt 0) { $res['Differences'] += $d; if (-not $res['Detail']) { $res['Detail'] = $dt } }
    }
    # stamped current ONLY after a clean compare (the marks were cleared first): the next history step then finds it current;
    # it stays unserved until the serving step's readers' compare serves it again. Any difference: the marks stay cleared --
    # the next history step writes it again in full and compares it
    if ($res['Differences'] -eq 0 -and $rsBefore) {
        $ic = [Globalization.CultureInfo]::InvariantCulture
        $b0 = @($rsBefore.Split('|') | ForEach-Object { [decimal]::Parse($_, $ic) }); $b1 = @((& $rsSum).Split('|') | ForEach-Object { [decimal]::Parse($_, $ic) })
        $dl = for ($q = 0; $q -lt 5; $q++) { ($b1[$q] - $b0[$q]).ToString($ic) }
        $null = & $Invoke 'SET NOCOUNT ON; UPDATE sidata.HistoryRun SET WriteN = WriteN + CONVERT(bigint, @N), WriteS1 = WriteS1 + CONVERT(decimal(38, 0), @S1), WriteS2 = WriteS2 + CONVERT(decimal(38, 0), @S2), WriteS3 = WriteS3 + CONVERT(decimal(38, 0), @S3), WriteS4 = WriteS4 + CONVERT(decimal(38, 0), @S4) WHERE CollectionId = CONVERT(int, @C) AND WriteN IS NOT NULL;' @{ C = $c; N = $dl[0]; S1 = $dl[1]; S2 = $dl[2]; S3 = $dl[3]; S4 = $dl[4] } 'nonquery'
    }
    if ($res['Differences'] -eq 0) {
        $null = & $Invoke ("SET NOCOUNT ON; UPDATE h SET StampHash = $sh FROM sidata.HistoryRun AS h JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId WHERE h.CollectionId = CONVERT(int, @C);") @{ C = $c } 'nonquery'
    }
    $res.Restated = $true
    [pscustomobject]$res
}

function Get-SIDataHistoryStampHashExpr {
    <# The collection's marks as ONE hash (-Alias: the sidata.Collection alias; -Have: the marks this database has): status,
       kind, time, every rewrite mark, and the importance rank's build time (it writes onto the rows) -- NULL kept apart. #>
    param([Parameter(Mandatory)][string]$Alias, [string[]]$Have = @())
    if (-not (Test-SIDataChangedSetColumnName $Alias)) { throw 'not a plain alias' }
    $parts = @("ISNULL(CONVERT(nvarchar(16), $Alias.Status), N'-')", "ISNULL(CONVERT(nvarchar(16), $Alias.Kind), N'-')", "ISNULL(CONVERT(nvarchar(30), $Alias.CollectionTime, 126), N'-')", "ISNULL(CONVERT(nvarchar(30), $Alias.RetiredAt, 126), N'-')")
    foreach ($s in @($script:SIDataHistory.Stamps | Where-Object { $Have -contains $_ })) { $parts += ("ISNULL(CONVERT(nvarchar(30), {0}.[{1}], 126), N'-')" -f $Alias, $s) }
    $parts += "ISNULL((SELECT CONVERT(nvarchar(30), MAX(ps.BuiltAt), 126) FROM sidata.FindingPivotState AS ps WHERE ps.CollectionId = $Alias.CollectionId), N'-')"
    "HASHBYTES('SHA2_256', CONCAT(" + ($parts -join ", N'|', ") + '))'
}

function Get-SIDataHistoryStampColumns {
    <# The marks sidata.Collection has (of the contract's Stamps, + RetiredAt which the hash always reads). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $in = (@($script:SIDataHistory.Stamps | ForEach-Object { "N'$_'" })) -join ', '
    $rows = @(@(& $Invoke "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'sidata.Collection') AND c.name IN ($in);" @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    , [string[]]@($rows | ForEach-Object { [string](Get-SIDataChangedSetRowValue $_ 'N') })
}

function Get-SIDataHistoryRowHashExpr {
    <# PURE. One row's SHA-256 over EVERY column (-Columns, in sidata.Finding's order), NULL-marked and length-prefixed --
       the byte-exact, case-sensitive compare of the two models (never EXCEPT under the case-insensitive collation). #>
    param([Parameter(Mandatory)][string[]]$Columns, [string]$Alias = 'f')
    "HASHBYTES('SHA2_256', " + ((@($Columns | ForEach-Object { Get-SIDataChangedSetColumnPart -Alias $Alias -Column $_ })) -join ' + ') + ')'
}

function Get-SIDataHistoryVerifyRangeSql {
    <# PURE. ONE FindingId range of one collection: sidata.Finding vs sidata.FindingAt, per FindingId, every column. Answers
       the rows that differ (missing on either side, or another hash) and up to 5 of them with the columns that differ. #>
    # #1481 -Sample (SI_Data_OneModel on): only the findings of the sampled CIs on both sides -- the rolling part of the run
    # (@RollSlot) and the 10 % sample (@Seed, @SamplePct), the changed set's own choice (Get-SIDataChangedSetSampleSql)
    # -Ids (review A2, the restate's own compare): the findings @Ids (a JSON array of FindingIds) instead of a range -- the same
    # statement with only its range swapped
    param([Parameter(Mandatory)][string[]]$Columns, [switch]$Sample, [switch]$Ids)
    if ($Ids) {
        $t = (Get-SIDataHistoryVerifyRangeSql -Columns $Columns) -replace "`r`n", "`n"
        $swap = [ordered]@{
            'DECLARE @C INT = CONVERT(int, @CollectionId), @A BIGINT = CONVERT(bigint, @After), @U BIGINT = CONVERT(bigint, @Upto);' = "DECLARE @C INT = CONVERT(int, @CollectionId);`nSELECT DISTINCT k.Id INTO #k FROM OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k WHERE k.Id IS NOT NULL;`nCREATE UNIQUE CLUSTERED INDEX cx ON #k (Id);"
            'FROM sidata.Finding AS f WHERE f.CollectionId = @C AND f.FindingId > @A AND f.FindingId <= @U;' = 'FROM sidata.Finding AS f WHERE f.CollectionId = @C AND f.FindingId IN (SELECT k.Id FROM #k AS k);'
            'FROM sidata.FindingAt(@C) AS f WHERE f.FindingId > @A AND f.FindingId <= @U;' = 'FROM sidata.FindingAt(@C) AS f WHERE f.FindingId IN (SELECT k.Id FROM #k AS k);'
        }
        foreach ($k in $swap.Keys) {
            if ($t.IndexOf($k) -lt 0 -or $t.IndexOf($k) -ne $t.LastIndexOf($k)) { throw 'the compare statement is not the one the restate''s compare was written for' }
            $t = $t.Replace($k, $swap[$k])
        }
        return $t
    }
    $smp = ''; if ($Sample) { $smp = ' AND (' + (Get-SIDataChangedSetSampleSql -Asset 'f.AssetKey') + ') = 1' }
    $h = Get-SIDataHistoryRowHashExpr -Columns $Columns -Alias 'f'
    # #1434 only the columns the hash reads go into the history rows' table (tempdb)
    $sel = (@($Columns | ForEach-Object { 'f.[{0}]' -f $_ })) -join ', '
    $cmp = (@($Columns | ForEach-Object { "CASE WHEN ({0}) = ({1}) THEN N'' ELSE N'{2};' END" -f (Get-SIDataChangedSetColumnPart -Alias 'a' -Column $_), (Get-SIDataChangedSetColumnPart -Alias 'b' -Column $_), $_ })) -join ', '
    @"
SET NOCOUNT ON;
DECLARE @C INT = CONVERT(int, @CollectionId), @A BIGINT = CONVERT(bigint, @After), @U BIGINT = CONVERT(bigint, @Upto);
-- #1445 the STORED rows are read ONCE into a table of their own too (only the columns the hash reads) and hashed from there:
-- hashed straight off sidata.Finding the statement was 85-90 % of the range (runner, 30k-finding collection: 20,000 rows
-- 64.8 s, while the same hash over the same columns from a table took 3.4 s). Every table of the compare is KEYED by FindingId
-- (both sides are unique by their primary keys) and the two sides are merged in key order: the same method at every size
SELECT $sel INTO #or FROM sidata.Finding AS f WHERE f.CollectionId = @C AND f.FindingId > @A AND f.FindingId <= @U$smp;
CREATE TABLE #o (FindingId BIGINT NOT NULL PRIMARY KEY CLUSTERED, H VARBINARY(8000) NULL);
INSERT #o (FindingId, H) SELECT f.FindingId, $h FROM #or AS f;
-- #1434 the history's rows are read ONCE into a table of their own (only the columns the hash reads) and hashed from there:
-- hashed straight off sidata.FindingAt, the document's rebuild (a chain of JSON_MODIFY steps) was worked out again for every
-- place the hash names the column (runner: 5,000 findings 32.7-36.1 s straight, 16.3-16.9 s through the table -- the same values
-- hashed, the same answer)
SELECT $sel INTO #nr FROM sidata.FindingAt(@C) AS f WHERE f.FindingId > @A AND f.FindingId <= @U$smp;
CREATE TABLE #n (FindingId BIGINT NOT NULL PRIMARY KEY CLUSTERED, H VARBINARY(8000) NULL);
INSERT #n (FindingId, H) SELECT f.FindingId, $h FROM #nr AS f;
CREATE TABLE #d (FindingId BIGINT NOT NULL PRIMARY KEY CLUSTERED, Missing INT NOT NULL);
INSERT #d (FindingId, Missing) SELECT COALESCE(o.FindingId, n.FindingId), CASE WHEN o.FindingId IS NULL OR n.FindingId IS NULL THEN 1 ELSE 0 END
FROM #o AS o FULL JOIN #n AS n ON n.FindingId = o.FindingId WHERE o.FindingId IS NULL OR n.FindingId IS NULL OR o.H <> n.H OPTION (MERGE JOIN);
-- the detail: the first five rows that differ, their columns compared from the two sides' rows already read (#or, #nr)
SELECT TOP (5) d.FindingId, d.Missing INTO #t FROM #d AS d ORDER BY d.FindingId;
SELECT (SELECT COUNT_BIG(*) FROM #o) AS N, (SELECT COUNT_BIG(*) FROM #n) AS NN, (SELECT COUNT_BIG(*) FROM #d) AS D,
       (SELECT CONCAT(ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 1, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 8, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 15, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 22, 7)))), 0)) FROM #o) AS SO,
       (SELECT CONCAT(ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 1, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 8, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 15, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 22, 7)))), 0)) FROM #n) AS SN,
       (SELECT STRING_AGG(CONVERT(nvarchar(max), x.T), N'; ') WITHIN GROUP (ORDER BY x.FindingId) FROM (SELECT t.FindingId, CONCAT(N'finding ', t.FindingId, N': ', CASE WHEN t.Missing = 1 THEN N'missing' ELSE (SELECT CONCAT($cmp) FROM #or AS a JOIN #nr AS b ON b.FindingId = a.FindingId WHERE a.FindingId = t.FindingId) END) AS T FROM #t AS t) AS x) AS Detail;
"@
}

function Get-SIDataHistoryMemberList {
    <# PURE. 3.1.66 the member's columns the write fills from sidata.Finding (Get-SIDataHistoryWriteRangeSql's own list): the
       per-run columns this database has (-MemberColumns) and the page keys (copies of state columns). #>
    param([Parameter(Mandatory)][string[]]$StateColumns, [string[]]$MemberColumns = @($script:SIDataHistory.Member))
    , [string[]](@($script:SIDataHistory.Member | Where-Object { $MemberColumns -contains $_ }) + @($script:SIDataHistory.PageKeys | Where-Object { $StateColumns -contains $_ }))
}

function Get-SIDataHistoryLoadRowHashExpr {
    <# PURE. 3.1.66 THE ONE ROW HASH of the load's control totals and of the reconciliation, for every side: SHA-256 of the FindingId
       (8 bytes), the state hash (32), the key hash (32), every member column (-MemberColumns of -MemberAlias: the per-run columns
       and the page copies, each NULL-marked and length-prefixed as Get-SIDataChangedSetColumnPart) and the run values (the same
       marking). Each argument is an expression: the write passes its #h values, the stored side the write's own expressions, the
       history side the member's and the state's columns -- the same bytes when the history holds what was written. #>
    param([Parameter(Mandatory)][string]$FindingId, [Parameter(Mandatory)][string]$StateHash, [Parameter(Mandatory)][string]$KeyHash,
          [Parameter(Mandatory)][string]$MemberAlias, [string[]]$MemberColumns = @(), [Parameter(Mandatory)][string]$RunValues)
    $part = { param($x) "CASE WHEN $x IS NULL THEN 0x00 ELSE 0x01 + CAST(DATALENGTH($x) AS binary(4)) + CAST($x AS varbinary(max)) END" }
    $mp = (@($MemberColumns | ForEach-Object { ' + ' + (Get-SIDataChangedSetColumnPart -Alias $MemberAlias -Column $_) })) -join ''
    "HASHBYTES('SHA2_256', CAST($FindingId AS binary(8)) + CAST($StateHash AS varbinary(32)) + CAST($KeyHash AS varbinary(32))$mp + $(& $part $RunValues))"
}

function Get-SIDataHistoryReconcileRangeSql {
    <#
        PURE. 3.1.66 (owner 2026-12-01: "history only, warehouse style") THE RECONCILIATION of one written collection, ONE FindingId
        range (@After < FindingId <= @Upto) of @CollectionId -- a load reconciled as a warehouse does: row COUNTS and an
        order-independent content CHECKSUM of both sides, never a row-for-row / column-for-column compare and never the document
        rebuilt through sidata.FindingAt.
          the stored side   per row of sidata.Finding: SHA-256( FindingId | the STATE HASH -- the write's own expression
                            (Get-SIDataHistoryStateHashExpr over the write's strip chain: every state column, the document with
                            the run's fields emptied) | the key hash (the write's) | every member column the write copies (per-run
                            columns + page keys) | the emptied run fields' values (the strip chain's RV) );
          the history side  per member: SHA-256( FindingId | its state's StateHash | KeyHash | the same member columns | RunValues ),
                            read off the member and the state's narrow hash column only;
        each side's checksum = the count and the SUMS of four 7-byte slices of those row hashes (exact decimals, additive -- the
        same whatever the ranges, Add-SIDataHistorySum). The FindingId inside every row hash makes the checksum position-aware: a
        state SWAPPED between two findings changes both rows' hashes (a plain sum / XOR of the state hashes would cancel).
        THE NEW STATES of this load (HomeCollectionId = FirstCollectionId = @C, referred to by this range's members): each one's
        stored columns and stored document hashed again with the write's expression and compared with its StateHash -- a state
        whose content is not what its hash says is counted (BS), so what FindingAt rebuilds from is covered too.
        Answers N (stored rows), NN (members), SO / SN (the two checksums' slices), BS. -Ids: the findings @Ids (a JSON array of
        FindingIds) instead of a range (the restate's own check).
    #>
    # 3.1.66 -HistoryOnly: the history side alone (the write recorded the stored side's control totals: HistoryRun.WriteN / WriteS1..4)
    param([Parameter(Mandatory)][string[]]$StateColumns, [string[]]$MemberColumns = @($script:SIDataHistory.Member), [switch]$Ids, [switch]$HistoryOnly)
    $hash = Get-SIDataHistoryStateHashExpr -Columns $StateColumns
    $self = Get-SIDataHistoryStateHashExpr -Columns $StateColumns -Alias 's' -DocExpr 's.[DetailJson]'
    $key = Get-SIDataHistoryKeyHashExpr -Alias 'f'
    $apply = Get-SIDataHistoryStripApply -Alias 'f'
    $mlist = Get-SIDataHistoryMemberList -StateColumns $StateColumns -MemberColumns $MemberColumns
    # one row hash for every side (Get-SIDataHistoryLoadRowHashExpr): the stored side with the write's own expressions
    $rowO = Get-SIDataHistoryLoadRowHashExpr -FindingId 'f.FindingId' -StateHash $hash -KeyHash $key -MemberAlias 'f' -MemberColumns $mlist -RunValues 'r.[RV]'
    $rowN = Get-SIDataHistoryLoadRowHashExpr -FindingId 'm.FindingId' -StateHash 's.StateHash' -KeyHash 'm.KeyHash' -MemberAlias 'm' -MemberColumns $mlist -RunValues 'm.[RunValues]'
    if ($Ids) {
        $decl = "DECLARE @C INT = CONVERT(int, @CollectionId);`nSELECT DISTINCT k.Id INTO #k FROM OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k WHERE k.Id IS NOT NULL;`nCREATE UNIQUE CLUSTERED INDEX cx ON #k (Id);"
        $wf = 'f.CollectionId = @C AND f.FindingId IN (SELECT k.Id FROM #k AS k)'; $wm = 'm.CollectionId = @C AND m.FindingId IN (SELECT k.Id FROM #k AS k)'
    } else {
        $decl = 'DECLARE @C INT = CONVERT(int, @CollectionId), @A BIGINT = CONVERT(bigint, @After), @U BIGINT = CONVERT(bigint, @Upto);'
        $wf = 'f.CollectionId = @C AND f.FindingId > @A AND f.FindingId <= @U'; $wm = 'm.CollectionId = @C AND m.FindingId > @A AND m.FindingId <= @U'
    }
    $sum = { param($t) "CONCAT(ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 1, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 8, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 15, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(H, 22, 7)))), 0)) FROM $t" }
    $stored = "CREATE TABLE #o (FindingId BIGINT NOT NULL PRIMARY KEY CLUSTERED, H VARBINARY(32) NOT NULL);`nINSERT #o (FindingId, H) SELECT f.FindingId, $rowO`nFROM sidata.Finding AS f$apply`nWHERE $wf;"
    $outO = "(SELECT COUNT_BIG(*) FROM #o) AS N, (SELECT $(& $sum '#o')) AS SO"
    if ($HistoryOnly) { $stored = '-- the stored side: the control totals the write recorded'; $outO = 'CONVERT(bigint, NULL) AS N, CONVERT(nvarchar(200), NULL) AS SO' }
    @"
SET NOCOUNT ON;
$decl
$stored
CREATE TABLE #n (FindingId BIGINT NOT NULL PRIMARY KEY CLUSTERED, H VARBINARY(32) NOT NULL, StateId BIGINT NOT NULL);
INSERT #n (FindingId, H, StateId) SELECT m.FindingId, $rowN, m.StateId
FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId
WHERE $wm;
DECLARE @bs BIGINT = (SELECT COUNT_BIG(*) FROM sidata.FindingState AS s WHERE s.HomeCollectionId = @C AND s.FirstCollectionId = @C AND s.StateId IN (SELECT n.StateId FROM #n AS n) AND $self <> s.StateHash);
SELECT $outO, (SELECT COUNT_BIG(*) FROM #n) AS NN, (SELECT $(& $sum '#n')) AS SN, @bs AS BS;
"@
}

function Get-SIDataHistoryReconcileOutcome {
    <# PURE. 3.1.66 one reconciliation answer (N, NN, SO, SN, BS) -> @{ D; Detail }: D = the count difference, + 1 when the counts
       are equal but the checksums are not, + the new states whose content is not their hash; Detail in plain words (counts and
       FindingId bounds only, never a value). -Where: the range's words. #>
    param($Row, [string]$Where = '')
    $n = [long](Get-SIDataChangedSetRowValue $Row 'N'); $nn = [long](Get-SIDataChangedSetRowValue $Row 'NN')
    $bsv = Get-SIDataChangedSetRowValue $Row 'BS'; $bs = $(if ($null -eq $bsv -or $bsv -is [System.DBNull]) { 0L } else { [long]$bsv })
    $same = ([string](Get-SIDataChangedSetRowValue $Row 'SO') -eq [string](Get-SIDataChangedSetRowValue $Row 'SN'))
    $d = [Math]::Abs($n - $nn) + $(if ($n -eq $nn -and -not $same) { 1L } else { 0L }) + $bs
    $parts = @()
    if ($n -ne $nn) { $parts += ('{0:N0} stored row(s), {1:N0} member(s)' -f $n, $nn) }
    if (-not $same) { $parts += 'the content checksums differ' }
    if ($bs -gt 0) { $parts += ('{0:N0} new state(s) whose content is not their hash' -f $bs) }
    [pscustomobject]@{ D = [long]$d; Detail = $(if ($parts.Count) { ($(if ($Where) { $Where + ': ' } else { '' }) + ($parts -join ', ')) } else { '' }) }
}

function Get-SIDataHistoryReconcileSum {
    <# 3.1.66 the reconciliation's checksum of one whole collection in ONE statement, both sides, in the form HistoryRun keeps
       ('R|rows|s1|s2|s3|s4'): @{ Stored; History; BadStates }. For a test and for support; the run reconciles in ranges. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)]$Columns)
    $mc = @($script:SIDataHistory.Member); if ($Columns.PSObject.Properties['Member'] -and $null -ne $Columns.Member) { $mc = @($Columns.Member) }
    $r = @(@(& $Invoke (Get-SIDataHistoryReconcileRangeSql -StateColumns $Columns.State -MemberColumns $mc) @{ CollectionId = [string]$CollectionId; After = '-1'; Upto = '9223372036854775807' } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    [pscustomobject]@{
        Stored    = 'R|' + (Add-SIDataHistorySum -A '0|0|0|0|0' -B ('{0}|{1}' -f (Get-SIDataChangedSetRowValue $r 'N'), (Get-SIDataChangedSetRowValue $r 'SO')))
        History   = 'R|' + (Add-SIDataHistorySum -A '0|0|0|0|0' -B ('{0}|{1}' -f (Get-SIDataChangedSetRowValue $r 'NN'), (Get-SIDataChangedSetRowValue $r 'SN')))
        BadStates = [long](Get-SIDataChangedSetRowValue $r 'BS')
    }
}

function Test-SIDataHistoryFullCompare {
    <# 3.1.66 Is the FULL row/column compare asked for (ON DEMAND only: the owner's "history only, warehouse style")? -Value
       (Invoke-SIDataHistory -FullCompare) when given, else the job's own value $global:SI_Data_HistoryFullCompare; only the
       words on / true / 1 / yes say yes. Not set = no: every run reconciles. #>
    param($Value = $global:SI_Data_HistoryFullCompare)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $false }
    if ($Value -is [bool] -or $Value -is [System.Management.Automation.SwitchParameter]) { return [bool]$Value }
    ("$Value".Trim().ToLowerInvariant() -in 'on', 'true', '1', 'yes')
}

function Get-SIDataHistoryDeltaSql {
    <# PURE. The change set of one collection (@CollectionId) against @Prev: per state, its count in each (keys only, the two
       memberships), only where they differ -- replacing what the collection held. Answers @{ Opened; Closed }. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @C INT = CONVERT(int, @CollectionId), @P INT = CONVERT(int, @Prev);
BEGIN TRAN;
DELETE FROM sidata.FindingStateDelta WHERE CollectionId = @C /* one-statement-ok: one collection's change set (only what changed) */;
INSERT sidata.FindingStateDelta (CollectionId, PrevCollectionId, StateId, KeyHash, NPrev, NNow)
SELECT @C, @P, COALESCE(b.StateId, a.StateId), COALESCE(b.KeyHash, a.KeyHash), ISNULL(a.N, 0), ISNULL(b.N, 0)
FROM (SELECT StateId, MIN(KeyHash) AS KeyHash, COUNT(*) AS N FROM sidata.FindingStateMember WHERE CollectionId = @P GROUP BY StateId) AS a
FULL JOIN (SELECT StateId, MIN(KeyHash) AS KeyHash, COUNT(*) AS N FROM sidata.FindingStateMember WHERE CollectionId = @C GROUP BY StateId) AS b ON b.StateId = a.StateId
WHERE ISNULL(a.N, 0) <> ISNULL(b.N, 0);
DECLARE @o BIGINT = (SELECT ISNULL(SUM(CONVERT(bigint, NNow - NPrev)), 0) FROM sidata.FindingStateDelta WHERE CollectionId = @C AND NNow > NPrev);
DECLARE @x BIGINT = (SELECT ISNULL(SUM(CONVERT(bigint, NPrev - NNow)), 0) FROM sidata.FindingStateDelta WHERE CollectionId = @C AND NPrev > NNow);
UPDATE sidata.HistoryRun SET PrevCollectionId = @P, Opened = @o, Closed = @x WHERE CollectionId = @C;
COMMIT;
SELECT @o AS Opened, @x AS Closed;
'@
}

function Get-SIDataHistoryChangesCheckSql {
    <#
        PURE. #1334 WHAT CHANGED FROM THE CHANGE SET, checked against the stored full build: THE SAME statement as
        Get-SIDataChangesSql, with three differences -- (1) only the finding keys whose states moved (sidata.FindingStateDelta
        of B against A) are grouped from the two collections' rows; (2) the newer collection's CIs for the 'absent' reason are
        read from ALL of its rows (the narrow columns), not from the grouped keys; (3) instead of writing, the listed rows
        (both variants) and the 'findings' counts -- the unchanged keys counted from the memberships -- are compared, every
        column byte for byte, with sidata.FindingChange / FindingChangeCounted / ChangeCount / ChangeCountCounted of the pair.
        Answers @{ Rows; Differences; Detail }; Differences -1 = the stored pair is another or missing (not checked).
    #>
    # 3.1.72 What changed reads each side by its own CollectionId and the asset names once (#an); the check gives its key cut
    # to the statement (the finding keys whose states moved: a finding's member -- one per finding, PK_FindingStateMember --
    # with a moved key hash) and swaps each side's CI read for its own source (the same rows as before)
    $cut = "`nAND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS hm JOIN #dk AS dk ON dk.K = hm.KeyHash WHERE hm.CollectionId = f.CollectionId AND hm.FindingId = f.FindingId)"
    $full = (Get-SIDataChangesSql -KeyCut $cut) -replace "`r`n", "`n"
    $ba = 'SELECT Counted, AssetKey INTO #ba FROM #v WHERE Side = 1 AND AssetKey IS NOT NULL GROUP BY Counted, AssetKey;'
    if (-not $full.Contains($ba)) { throw 'What changed''s statement is not the one this check was written for (the CIs)' }
    $full = $full.Replace($ba, "SELECT x.Counted, x.AssetKey INTO #ba FROM (SELECT CONVERT(bit, 0) AS Counted, COALESCE(f.AssetKey, N'') AS AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId UNION SELECT CONVERT(bit, 1), COALESCE(f.AssetKey, N'') FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.ExemptionId IS NULL) AS x GROUP BY x.Counted, x.AssetKey;")
    # the asset names: also those of the CIs the two collections' members stand on (the CI rows below read them)
    $anFrom = "UNION SELECT f.AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL);"
    $ani = $full.IndexOf($anFrom)
    if ($ani -lt 0 -or $full.IndexOf($anFrom, $ani + 1) -ge 0) { throw 'What changed''s statement is not the one this check was written for (the asset names)' }
    $full = $full.Substring(0, $ani) + "UNION SELECT f.AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL`n                     UNION SELECT st.AssetKey FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE m.CollectionId IN (@A, @CollectionId) AND st.AssetKey IS NOT NULL);" + $full.Substring($ani + $anFrom.Length)
    # #1334 the CI rows (AssetChange): a CI a changed finding stands on is grouped from the two collections' rows; every other
    # CI from the narrow members and their states (the same columns: name, risk, tier, exemption) -- never the wide rows
    foreach ($c in '@A', '@CollectionId') {
        $aFrom = "FROM sidata.Finding AS f`nLEFT JOIN #an AS an ON an.AssetKey = f.AssetKey`nWHERE f.CollectionId = $c AND f.AssetKey IS NOT NULL`nGROUP BY f.AssetKey;"
        $ai = $full.IndexOf($aFrom)
        if ($ai -lt 0 -or $full.IndexOf($aFrom, $ai + 1) -ge 0) { throw 'What changed''s statement is not the one this check was written for (the CI rows)' }
        $aTo = "FROM (SELECT f.AssetKey, f.AssetName, f.RiskScore, f.Tier, f.ExemptionId FROM sidata.Finding AS f WHERE f.CollectionId = $c AND f.AssetKey IS NOT NULL AND EXISTS (SELECT 1 FROM #dca AS dc WHERE dc.AssetKey = f.AssetKey)`n      UNION ALL`n      SELECT st.AssetKey, st.AssetName, st.RiskScore, st.Tier, st.ExemptionId FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE m.CollectionId = $c AND st.AssetKey IS NOT NULL AND NOT EXISTS (SELECT 1 FROM #dca AS dc WHERE dc.AssetKey = st.AssetKey)) AS f`nLEFT JOIN #an AS an ON an.AssetKey = f.AssetKey`nGROUP BY f.AssetKey;"
        $full = $full.Substring(0, $ai) + $aTo + $full.Substring($ai + $aFrom.Length)
    }
    $declA = 'IF @A IS NULL BEGIN SELECT -1; RETURN; END;'
    if (-not $full.Contains($declA)) { throw 'What changed''s statement is not the one this check was written for (the pair)' }
    $pre = @'
IF @A IS NULL OR NOT EXISTS (SELECT 1 FROM sidata.ChangeState AS cs WHERE cs.CollectionId = @CollectionId AND cs.PrevCollectionId = @A)
   OR NOT EXISTS (SELECT 1 FROM sidata.HistoryRun AS hr WHERE hr.CollectionId = @CollectionId AND hr.PrevCollectionId = @A AND hr.State IN (N'written', N'verified'))
BEGIN SELECT CONVERT(bigint, -1) AS [Rows], CONVERT(bigint, -1) AS Differences, CAST(NULL AS nvarchar(1000)) AS Detail; RETURN; END;
SELECT DISTINCT KeyHash AS K INTO #dk FROM sidata.FindingStateDelta WHERE CollectionId = @CollectionId AND PrevCollectionId = @A;
CREATE CLUSTERED INDEX cx ON #dk (K);
SELECT DISTINCT st.AssetKey INTO #dca FROM sidata.FindingStateDelta AS d JOIN sidata.FindingState AS st ON st.StateId = d.StateId WHERE d.CollectionId = @CollectionId AND d.PrevCollectionId = @A AND st.AssetKey IS NOT NULL;
CREATE CLUSTERED INDEX cx ON #dca (AssetKey);
'@
    $full = $full.Replace($declA, $pre)
    # 'returned' depends on what was stored of older collections, not on this pair: this check reads it as the 'new' it is made from
    $full = [regex]::Replace($full, '(?s)-- SI:RETURNED a finding.*?-- SI:RETURNED end\r?\n', '')
    $asNew = "CASE WHEN r.Change = N'returned' THEN N'new' ELSE r.Change END AS Change"
    $j = $full.IndexOf('BEGIN TRAN;')
    if ($j -lt 0) { throw 'What changed''s statement is not the one this check was written for (the write)' }
    $cols = @('ChangeKey', 'Change', 'ChangeReason', 'AssetKey', 'AssetName', 'Issue', 'Title', 'ReportName', 'SeverityBefore', 'SeverityAfter', 'RiskBefore', 'RiskAfter', 'RiskDelta', 'TierBefore', 'TierAfter')
    $was = { param($t) "(SELECT r.CollectionId, $((@($cols | ForEach-Object { if ($_ -eq 'Change') { $asNew } else { "r.$_" } })) -join ', ') FROM sidata.$t AS r)" }
    $wasN = { param($t) "(SELECT r.CollectionId, r.What, $asNew, SUM(r.N) AS N FROM sidata.$t AS r GROUP BY r.CollectionId, r.What, CASE WHEN r.Change = N'returned' THEN N'new' ELSE r.Change END)" }
    $hx = { param($al) "HASHBYTES('SHA2_256', " + ((@($cols | ForEach-Object { Get-SIDataChangedSetColumnPart -Alias $al -Column $_ })) -join ' + ') + ')' }
    $acols = @('AssetKey', 'AssetName', 'Change', 'FindingsBefore', 'FindingsAfter', 'RiskBefore', 'RiskAfter', 'RiskDelta', 'TierBefore', 'TierAfter')
    $hxa = { param($al) "HASHBYTES('SHA2_256', " + ((@($acols | ForEach-Object { Get-SIDataChangedSetColumnPart -Alias $al -Column $_ })) -join ' + ') + ')' }
    $tail = @"
-- the unchanged keys the change set did not group: their states are the same in both, so they are unchanged in both variants
DECLARE @unch0 BIGINT = (SELECT COUNT_BIG(DISTINCT m.KeyHash) FROM sidata.FindingStateMember AS m WHERE m.CollectionId = @CollectionId AND NOT EXISTS (SELECT 1 FROM #dk AS dk WHERE dk.K = m.KeyHash));
DECLARE @unch1 BIGINT = (SELECT COUNT_BIG(DISTINCT m.KeyHash) FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId WHERE m.CollectionId = @CollectionId AND s.ExemptionId IS NULL AND NOT EXISTS (SELECT 1 FROM #dk AS dk WHERE dk.K = m.KeyHash));
SELECT c.Counted, $(& $hx 'c') AS H INTO #new FROM #fc AS c WHERE c.Change <> N'unchanged';
SELECT CONVERT(bit, 0) AS Counted, $(& $hx 'x') AS H INTO #old FROM $(& $was 'FindingChange') AS x WHERE x.CollectionId = @CollectionId
UNION ALL SELECT CONVERT(bit, 1), $(& $hx 'x') FROM $(& $was 'FindingChangeCounted') AS x WHERE x.CollectionId = @CollectionId;
SELECT c.Counted, c.Change, COUNT_BIG(*) + CASE WHEN c.Change = N'unchanged' THEN CASE WHEN c.Counted = 1 THEN @unch1 ELSE @unch0 END ELSE 0 END AS N INTO #cnt FROM #fc AS c GROUP BY c.Counted, c.Change;
INSERT #cnt (Counted, Change, N) SELECT v.Counted, N'unchanged', v.N FROM (VALUES (CONVERT(bit, 0), @unch0), (CONVERT(bit, 1), @unch1)) AS v (Counted, N) WHERE v.N > 0 AND NOT EXISTS (SELECT 1 FROM #cnt AS q WHERE q.Counted = v.Counted AND q.Change = N'unchanged');
SELECT CONVERT(bit, 0) AS Counted, x.Change, x.N INTO #ocnt FROM $(& $wasN 'ChangeCount') AS x WHERE x.CollectionId = @CollectionId AND x.What = N'findings'
UNION ALL SELECT CONVERT(bit, 1), x.Change, x.N FROM $(& $wasN 'ChangeCountCounted') AS x WHERE x.CollectionId = @CollectionId AND x.What = N'findings';
DECLARE @dr BIGINT = (SELECT COUNT_BIG(*) FROM (SELECT Counted, H, COUNT(*) AS N FROM #new GROUP BY Counted, H) AS a FULL JOIN (SELECT Counted, H, COUNT(*) AS N FROM #old GROUP BY Counted, H) AS b ON b.Counted = a.Counted AND b.H = a.H WHERE a.H IS NULL OR b.H IS NULL OR a.N <> b.N);
DECLARE @dc BIGINT = (SELECT COUNT_BIG(*) FROM #cnt AS a FULL JOIN #ocnt AS b ON b.Counted = a.Counted AND b.Change = a.Change COLLATE DATABASE_DEFAULT WHERE a.Change IS NULL OR b.Change IS NULL OR a.N <> b.N);
SELECT c.Counted, $(& $hxa 'c') AS H INTO #anew FROM #ac AS c;
SELECT CONVERT(bit, 0) AS Counted, $(& $hxa 'x') AS H INTO #aold FROM sidata.AssetChange AS x WHERE x.CollectionId = @CollectionId
UNION ALL SELECT CONVERT(bit, 1), $(& $hxa 'x') FROM sidata.AssetChangeCounted AS x WHERE x.CollectionId = @CollectionId;
DECLARE @da BIGINT = (SELECT COUNT_BIG(*) FROM (SELECT Counted, H, COUNT(*) AS N FROM #anew GROUP BY Counted, H) AS a FULL JOIN (SELECT Counted, H, COUNT(*) AS N FROM #aold GROUP BY Counted, H) AS b ON b.Counted = a.Counted AND b.H = a.H WHERE a.H IS NULL OR b.H IS NULL OR a.N <> b.N);
SELECT c.Counted, c.Change, COUNT_BIG(*) AS N INTO #acnt FROM #ac AS c GROUP BY c.Counted, c.Change;
SELECT CONVERT(bit, 0) AS Counted, x.Change, x.N INTO #oacnt FROM sidata.ChangeCount AS x WHERE x.CollectionId = @CollectionId AND x.What = N'assets'
UNION ALL SELECT CONVERT(bit, 1), x.Change, x.N FROM sidata.ChangeCountCounted AS x WHERE x.CollectionId = @CollectionId AND x.What = N'assets';
SET @dc = @dc + (SELECT COUNT_BIG(*) FROM #acnt AS a FULL JOIN #oacnt AS b ON b.Counted = a.Counted AND b.Change = a.Change COLLATE DATABASE_DEFAULT WHERE a.Change IS NULL OR b.Change IS NULL OR a.N <> b.N);
SET @dr = @dr + @da;
SELECT (SELECT COUNT_BIG(*) FROM #new) AS [Rows], @dr + @dc AS Differences,
       CASE WHEN @dr + @dc = 0 THEN CAST(NULL AS nvarchar(1000)) ELSE CONCAT(N'listed rows differing: ', @dr, N'; counts differing: ', @dc) END AS Detail;
"@
    $full.Substring(0, $j) + $tail
}

function Get-SIDataHistoryPendingSql {
    <# The kept complete Detailed collections, OLDEST FIRST, with their history row (NULL = none) and their marks' hash now.
       #1359 Checked = 1 when every check from the change set (what changed, the summary groups, the key figures) has an outcome
       recorded since the collection was verified that is not 'failed' (a verified collection without them gets only those). #>
    # -NewestOnly (3.1.67 HIST-NEWEST-1, review B M1): the NEWEST kept complete collection only -- a run with -Part newest reads
    # nothing of the older ones (no counts, no bounds, no stamps, no checks)
    param([string[]]$Have = @(), [switch]$NewestOnly)
    $sh = Get-SIDataHistoryStampHashExpr -Alias 'c' -Have $Have
    # #1478 (G) checked = a recorded outcome of each check, made since the collection was verified, that is not failed (a
    # not-ready one stands while nothing changed: an aggregate the install does not build is never asked again every run), AND
    # made against the pair as it is now: the change set's pair (PrevCollectionId) is the collection's base now
    # (np: What changed's pair with a written / verified history, as Get-SIDataHistoryPrevSql) and that pair was not written
    # again after the check -- else the change set is worked out again and the checks are made again
    $np = "(SELECT h2.CollectionId, h2.WrittenAt FROM ($(Get-SIDataChangePrevSql -Of 'c')) AS pv JOIN sidata.HistoryRun AS h2 ON h2.CollectionId = pv.CollectionId AND h2.State IN (N'written', N'verified'))"
    $checked = "CASE WHEN h.State = N'verified' AND h.VerifiedAt IS NOT NULL AND ISNULL(h.PrevCollectionId, -1) = ISNULL(np.CollectionId, -1) AND NOT EXISTS (SELECT 1 FROM (VALUES (N'changes'), (N'summary-groups'), (N'key-figures')) AS r (R) WHERE NOT EXISTS (SELECT 1 FROM sidata.HistoryCompare AS q WHERE q.CollectionId = c.CollectionId AND q.Reader = r.R AND q.At >= h.VerifiedAt AND q.At >= ISNULL(np.WrittenAt, h.VerifiedAt) AND q.Outcome <> N'failed')) THEN 1 ELSE 0 END"
    "SET NOCOUNT ON; SELECT c.CollectionId, c.CollectionTime, $sh AS Stamp, h.State, h.StampHash, h.ColumnSet, h.UptoFindingId, h.VerifyUpto, $checked AS Checked, (SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS hm WHERE hm.CollectionId = c.CollectionId) AS HM, (SELECT MIN(f.FindingId) FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId) AS Lo, (SELECT MAX(f.FindingId) FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId) AS Hi, (SELECT COUNT_BIG(*) FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId) AS N FROM sidata.Collection AS c LEFT JOIN sidata.HistoryRun AS h ON h.CollectionId = c.CollectionId OUTER APPLY $np AS np WHERE c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL$(if ($NewestOnly) { " AND c.CollectionId = (SELECT TOP (1) x.CollectionId FROM sidata.Collection AS x WHERE x.Kind = N'Detailed' AND x.Status = N'Complete' AND x.RetiredAt IS NULL ORDER BY x.CollectionTime DESC, x.CollectionId DESC)" }) ORDER BY c.CollectionTime, c.CollectionId;"
}

function Get-SIDataHistoryOlderNotCurrentSql {
    <# PURE. 3.1.67 HIST-NEWEST-1 (review B M1/M3). The kept complete collections OLDER than the newest have a history that
       is not current (none, not written / verified, its marks moved, another column set) and not retired -- what idle time writes.
       One row per kept collection (a handful), the marks' hash only: no member, finding or bound is counted. @Set: the column set. #>
    param([string[]]$Have = @())
    $sh = Get-SIDataHistoryStampHashExpr -Alias 'c' -Have $Have
    "SET NOCOUNT ON; DECLARE @n int = (SELECT TOP (1) x.CollectionId FROM sidata.Collection AS x WHERE x.Kind = N'Detailed' AND x.Status = N'Complete' AND x.RetiredAt IS NULL ORDER BY x.CollectionTime DESC, x.CollectionId DESC); SELECT c.CollectionId FROM sidata.Collection AS c LEFT JOIN sidata.HistoryRun AS h ON h.CollectionId = c.CollectionId WHERE c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL AND c.CollectionId <> ISNULL(@n, -1) AND ISNULL(h.State, N'') <> N'retired' AND ISNULL(RTRIM(h.ColumnSet), N'') <> N'fill-failed' AND NOT (ISNULL(h.State, N'') = N'verified' AND h.StampHash = $sh AND h.ColumnSet = @Set);"
}

function ConvertTo-SIDataHistoryBytes {
    <# PURE. A binary value (byte[] / DBNull / $null) as hex text, '' when none -- to compare two hashes. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return '' }
    if ($Value -is [byte[]]) { return [System.BitConverter]::ToString($Value) }
    if ($Value -is [object[]] -and @($Value | Where-Object { $_ -isnot [byte] }).Count -eq 0) { return [System.BitConverter]::ToString([byte[]]$Value) }
    [string]$Value
}

function Get-SIDataHistoryPendingWritingSql {
    <# PURE. #1477 A subquery: one row (1) while a collection the step will still write -- Detailed, Complete, not retired -- has
       its history 'writing'. A 'writing' row of a retired or gone collection leaves with the idle retire (Invoke-SIDataHistoryIdleRetire)
       and never holds anything back. #>
    "SELECT TOP (1) 1 FROM sidata.HistoryRun AS h JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId WHERE h.State = N'writing' AND c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL"
}

function Get-SIDataHistoryIncompleteSql {
    <# PURE. 3.1.67 HIST-NEWEST-1 (owner 2026-12-01 "we dont support old incomplete collections" / "all incomplete must go"):
       every history whose fill or write NEVER FINISHED by its own markers -- its fill failed (ColumnSet 'fill-failed'), or its
       write / step of an EARLIER release stopped part way (State 'writing' / 'failed' with a column set that is neither this
       release's @Set nor @Before) -- of a KEPT collection. (review B M2: a COMPLETE history under another column set -- a
       release that added a column -- is NOT incomplete: it is never retired here; idle time writes it again as before.)
       (review A H3: one no longer kept leaves with the idle retire, whatever its state) but the NEWEST kept complete one (the
       run writes that one afresh), @Skip (the newest one's change-set pair -- review A L2: its change set must not go with
       it) and the published one. Never one already 'retired'. (A write of THIS release stopped part way -- 'writing' at its
       mark, its column set current -- goes on from its mark, as before.) Answers CollectionId, State, ColumnSet,
       CollectionTime, Why (older-columns | fill-failed). #>
    @'
SET NOCOUNT ON;
DECLARE @n int = (SELECT TOP (1) c.CollectionId FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL ORDER BY c.CollectionTime DESC, c.CollectionId DESC);
SELECT h.CollectionId, h.State, h.ColumnSet, c.CollectionTime,
       CASE WHEN h.ColumnSet = N'fill-failed' THEN N'fill-failed' ELSE N'older-write' END AS Why
FROM sidata.HistoryRun AS h JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId
WHERE h.State <> N'retired'
  AND c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL
  AND (@n IS NULL OR h.CollectionId <> @n)
  AND h.CollectionId <> CONVERT(int, @Skip)
  AND NOT EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N'current' AND p.DetailedCollectionId = h.CollectionId)
  AND (h.ColumnSet = N'fill-failed' OR (h.State IN (N'writing', N'failed') AND (h.ColumnSet IS NULL OR h.ColumnSet NOT IN (@Set, @Before))))
ORDER BY h.CollectionId;
'@
}

function Set-SIDataHistoryIncompleteRetired {
    <# 3.1.67 HIST-NEWEST-1. Every incomplete history (Get-SIDataHistoryIncompleteSql) is RETIRED -- never filled, never written
       again, not in a run and not in idle time: no longer served (Serves 0, BEFORE anything of it goes), its run row marked
       'retired' (the step and the serving step leave it alone; the stored rows serve a kept collection) -- ONE UPDATE of its own
       run row, nothing deleted (review A H1). Its members and the states only it held
       leave in IDLE TIME (Invoke-SIDataHistoryIdleRetire: bounded, yielding, the readers' wait first), never in a run.
       One INFO line per collection. -Skip: a collection id never retired here (the newest one's change-set pair; -1 = none).
       Returns the collections retired as @{ CollectionId; When; Why }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Set, [string]$Before = '', [scriptblock]$Log = { param($l, $m) }, [long]$Skip = -1)
    if (-not $Before) { $Before = $Set }
    $rows = @(@(& $Invoke (Get-SIDataHistoryIncompleteSql) @{ Set = $Set; Before = $Before; Skip = [string]$Skip } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $cid = [string](Get-SIDataChangedSetRowValue $r 'CollectionId')
        $why = [string](Get-SIDataChangedSetRowValue $r 'Why')
        $whyText = switch ($why) {
            'fill-failed'   { 'its fill of the new page columns failed' }
            default         { 'its write by an earlier release stopped part way and never finished' }
        }
        $null = & $Invoke @'
SET NOCOUNT ON;
IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE CollectionId = CONVERT(int, @C) AND Serves = 1;', N'@C nvarchar(20)', @C = @C;
UPDATE sidata.HistoryRun SET State = N'retired', Diff = LEFT(CONCAT(N'retired as incomplete: ', @Why), 1000) WHERE CollectionId = CONVERT(int, @C) AND State <> N'retired';
'@ @{ C = $cid; Why = $why } 'nonquery'
        $when = Get-SIDataChangedSetRowValue $r 'CollectionTime'
        $whenText = $(if ($when -is [datetime]) { $when.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { ('{0} (no longer kept)' -f $cid) })
        & $Log 'INFO' ("history     : the collection of {0}: its history is incomplete -- {1} -- so it is retired, never filled or written again (its stored rows serve while it is kept)" -f $whenText, $whyText)
        $out.Add([pscustomobject]@{ CollectionId = [long]$cid; When = $whenText; Why = $why })
    }
    # (no member goes here: the readers' wait before the members of a once-served collection go is the idle retire's)
    $out.ToArray()
}

function Get-SIDataHistoryOnlyCopySql {
    <# PURE. 3.1.69 (review: data safety) THE ONE TEST of a HISTORY-ONLY copy: a collection still KEPT (not retired) whose stored
       rows are gone (no row in sidata.Finding) while its history members are there -- the history is then its ONLY copy and must
       never be removed while the collection is kept (retention retires the collection first). -Alias: the sidata.Collection
       alias. Used by every path that removes history (Get-SIDataHistoryRetireWorkSql, both branches; engine\pro-settings\
       SI-ProPartitionMove.ps1, the emptying of the history when it is off) so the two can never drift. No single quote in it (it is also put inside
       a dynamic statement). #>
    param([string]$Alias = 'c')
    if ($Alias -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,30}$') { throw 'not a plain alias' }
    "$Alias.RetiredAt IS NULL AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS hof WHERE hof.CollectionId = $Alias.CollectionId) AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS hom WHERE hom.CollectionId = $Alias.CollectionId)"
}

function Get-SIDataHistoryRetireWorkSql {
    <# PURE. 3.1.67 HIST-NEWEST-1. The histories to retire, oldest first: every history row of a collection NO LONGER KEPT (gone,
       retired from the store, not complete) -- unless @Days > 0 keeps a verified one that young -- and every KEPT collection's
       history retired as incomplete that still has members; never the published collection's. Kept = 1 for the latter.
       -All (3.1.69, the history OFF): EVERY history row, the published collection's too, oldest first, Kept = 0 (its run row
       goes once its members are gone) -- nothing is served from the history when it is off, every reader reads the stored rows.
       3.1.69 (review, data safety): NEITHER branch ever lists a HISTORY-ONLY copy (Get-SIDataHistoryOnlyCopySql: a kept
       collection whose stored rows are gone and whose members are there) -- it leaves only once retention retires it. #>
    param([switch]$All)
    $only = Get-SIDataHistoryOnlyCopySql -Alias 'c'
    if ($All) {
        return @"
SET NOCOUNT ON;
SELECT h.CollectionId, c.CollectionTime, 0 AS Kept
FROM sidata.HistoryRun AS h LEFT JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId
WHERE NOT (c.CollectionId IS NOT NULL AND $only)
ORDER BY h.CollectionId;
"@
    }
    @"
SET NOCOUNT ON;
SELECT h.CollectionId, c.CollectionTime,
       CASE WHEN c.CollectionId IS NOT NULL AND c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL THEN 1 ELSE 0 END AS Kept
FROM sidata.HistoryRun AS h LEFT JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId
WHERE NOT EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N'current' AND p.DetailedCollectionId = h.CollectionId)
  AND NOT (c.CollectionId IS NOT NULL AND $only)
  AND (
        ((c.CollectionId IS NULL OR c.RetiredAt IS NOT NULL OR c.Status <> N'Complete' OR c.Kind <> N'Detailed')
         AND (CONVERT(int, @Days) <= 0 OR c.CollectionId IS NULL OR c.CollectionTime < DATEADD(day, -CONVERT(int, @Days), SYSUTCDATETIME()) OR h.State <> N'verified'))
     OR (h.State = N'retired' AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId))
      )
ORDER BY h.CollectionId;
"@
}
function Invoke-SIDataHistoryIdleRetire {
    <# 3.1.67 HIST-NEWEST-1 (owner 2026-12-01 "how can we start cleanup that runs all night"): IN IDLE TIME, the histories beyond
       the kept collections (newest + 2) and the incomplete ones leave CONTINUOUSLY -- collection after collection, batch after
       batch (Remove-SIDataHistoryMembers: one keyed walk, at most 50,000 members a statement, each its own committed statement),
       for as long as the window lasts; -StopNow is asked before every batch (the window's end, an update that wants to go, a
       pipeline run that took the install's lock -- read again at most every 20 s), and a stop leaves the rest for the next pass
       (the state is the database: nothing to resume but what is left). A collection whose members are gone loses its change
       set, compares and (no longer kept) its run row; then the states no member refers to (one keyed walk, also stoppable).
       One INFO line per collection (members, seconds, rows/s), one summary line. Returns @{ Collections; Members; States;
       Seconds; RowsPerSecond; Stopped; Left }. Never throws past its caller's catch. #>
    # -DeadlineUtc: the window's end (also the end of any wait the load pacing makes); -ReaderWaitSeconds: $null = the readers'
    # cache time + 5 (SI-FindingSource.ps1 CacheSeconds), a test passes 0
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$StopNow, [scriptblock]$Log = { param($l, $m) }, [int]$Days = 0,
          $DeadlineUtc = $null, $ReaderWaitSeconds = $null,
          # -NoOrphanWalk (3.1.68 part 2): with no collection to retire, do NOT walk the states here -- the caller does it at its
          # own end (Invoke-SIDataHistory -OutsideRun: after its migration, the lowest priority of the window)
          [switch]$NoOrphanWalk,
          # -All (3.1.69, the history OFF -- the idle mode only, never a run): every collection's history leaves, the published
          # one's too (Get-SIDataHistoryRetireWorkSql -All), the same paced, stoppable batches; served collections stop being
          # served first, as below
          [switch]$All)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $work = @(@(& $Invoke (Get-SIDataHistoryRetireWorkSql -All:$All) @{ Days = [string]$Days } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $out = [pscustomobject]@{ Collections = 0; Members = 0L; States = 0L; Seconds = 0.0; RowsPerSecond = 0.0; Stopped = ''; Left = $work.Count }
    $ask = { if (-not $StopNow) { return '' }; $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'whether to stop could not be read' }; $w }
    if (-not $work.Count) {
        if ($NoOrphanWalk) { return $out }
        $ow = Invoke-SIDataHistoryOrphanWalkIdle -Invoke $Invoke -StopNow $StopNow -Log $Log
        $out.States = $ow.States; $out.Stopped = $ow.Stopped; $out.Seconds = $ow.Seconds
        return $out
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    # review A M3: a collection still SERVED from its history stops being served FIRST, and nothing of it goes before every reader's
    # seam has seen that (the rule of Reset-SIDataHistoryCollection: the readers decide from lists at most CacheSeconds old)
    $ids = (@($work | ForEach-Object { [string][long](Get-SIDataChangedSetRowValue $_ 'CollectionId') }) -join ',')
    $was = 0
    try { $was = [int](& $Invoke ("SET NOCOUNT ON; DECLARE @n int = 0; IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE Serves = 1 AND CollectionId IN ({0}); SET @n = @@ROWCOUNT;', N'@n int OUTPUT', @n = @n OUTPUT; SELECT @n;" -f $ids) @{} 'scalar') } catch { $was = 1 }
    if ($was -gt 0) {
        $wait = $ReaderWaitSeconds
        if ($null -eq $wait) { $wait = 20; if (Get-Command -Name Get-SIFindingSourceContract -ErrorAction SilentlyContinue) { $wait = [int](Get-SIFindingSourceContract).CacheSeconds + 5 } }
        if ([int]$wait -gt 0) { Start-Sleep -Seconds ([int]$wait) }
    }
    # review B L4: between batches the retire gives way to the database's load (SI's housekeeping rule: waits while the database is
    # busy, never past the window's end)
    $dlP = $(if ($null -ne $DeadlineUtc) { ([datetime]$DeadlineUtc).ToUniversalTime() } else { [datetime]::MaxValue })
    $siRetireInvoke = $Invoke
    # (the closure cannot see a dot-sourced function: the function is captured first and called through the variable)
    $siPaceFn = ${function:Invoke-SISqlPacing}
    $pace = $(if ($siPaceFn) { { param($ms) $null = & $siPaceFn -Invoke $siRetireInvoke -LastBatchMs ([long]$ms) -Housekeeping -DeadlineUtc $dlP }.GetNewClosure() } else { $null })
    foreach ($x in $work) {
        $why = & $ask; if ($why) { $out.Stopped = $why; break }
        $cid = [string](Get-SIDataChangedSetRowValue $x 'CollectionId'); $kept = ([int](Get-SIDataChangedSetRowValue $x 'Kept') -eq 1)
        $when = Get-SIDataChangedSetRowValue $x 'CollectionTime'
        $whenText = $(if ($when -is [datetime]) { $when.ToString('yyyy-MM-dd HH:mm', $inv) + ' UTC' } else { ('{0} (no longer stored)' -f $cid) })
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $m = [long](Remove-SIDataHistoryMembers -Invoke $Invoke -CollectionId $cid -KeepPublished:(-not $All) -StopNow $StopNow -Pace $pace)
        $out.Members += $m
        $rest = [string](& $Invoke 'SET NOCOUNT ON; SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.FindingStateMember WHERE CollectionId = CONVERT(int, @C)) THEN 1 ELSE 0 END;' @{ C = $cid } 'scalar')
        if ($rest -eq '1') {
            $out.Stopped = [string](& $ask); if (-not $out.Stopped) { $out.Stopped = 'members are left' }
            & $Log 'INFO' ([string]::Format($inv, 'history     : retire -- the collection of {0}: {1:N0} member(s) removed in {2:N1} s, stopped ({3}); the next idle pass goes on', $whenText, $m, $sw.Elapsed.TotalSeconds, $out.Stopped))
            break
        }
        $tail = $(if ($kept) { '' } else { ' DELETE FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C) AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = CONVERT(int, @C));' })
        $null = & $Invoke ('SET NOCOUNT ON; DELETE FROM sidata.FindingStateDelta WHERE CollectionId = CONVERT(int, @C); DELETE FROM sidata.FindingStateDelta WHERE PrevCollectionId = CONVERT(int, @C); DELETE FROM sidata.HistoryCompare WHERE CollectionId = CONVERT(int, @C);' + $tail) @{ C = $cid } 'nonquery'
        $out.Collections++
        $rate = $(if ($sw.Elapsed.TotalSeconds -gt 0) { $m / $sw.Elapsed.TotalSeconds } else { 0.0 })
        & $Log 'INFO' ([string]::Format($inv, 'history     : retire -- the collection of {0}{1}: {2:N0} member(s) removed in {3:N1} s ({4:N0} rows/s)', $whenText, $(if ($kept) { ' (kept; its incomplete history)' } else { ' (no longer kept)' }), $m, $sw.Elapsed.TotalSeconds, $rate))
    }
    $out.Left = $work.Count - $out.Collections
    if ($out.Collections -gt 0 -and -not $out.Stopped) {
        $token = Get-SIDataHistoryOrphanFlagToken -Invoke $Invoke
        $out.States = [long](Remove-SIDataHistoryOrphanStates -Invoke $Invoke -UnlessWriting -StopNow $StopNow)
        $why2 = & $ask
        if ($why2) { $out.Stopped = $why2; $null = Set-SIDataHistoryOrphanFlag -Invoke $Invoke }
        elseif ([string](& $Invoke ('SET NOCOUNT ON; ' + (Get-SIDataHistoryPendingWritingSql) + ';') @{} 'scalar') -ne '1') { $null = Complete-SIDataHistoryOrphanWalk -Invoke $Invoke -Token $token }
    } elseif ($out.Members -gt 0) {
        # members went but the walk did not run (stopped): their states may be left -- the next pass walks
        $null = Set-SIDataHistoryOrphanFlag -Invoke $Invoke
    }
    $out.Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
    $out.RowsPerSecond = $(if ($clock.Elapsed.TotalSeconds -gt 0) { [Math]::Round(($out.Members + $out.States) / $clock.Elapsed.TotalSeconds, 0) } else { 0.0 })
    & $Log 'INFO' ([string]::Format($inv, 'history     : retire -- {0} collection(s) left the history ({1:N0} member(s), {2:N0} finding state(s) no collection holds) in {3:N1} s, {4:N0} rows/s{5}', $out.Collections, $out.Members, $out.States, $out.Seconds, $out.RowsPerSecond, $(if ($out.Stopped) { ('; stopped ({0}) -- {1} left, the next idle pass goes on' -f $out.Stopped, $out.Left) } else { ' -- nothing beyond the newest + 2 is left' })))
    $out
}

function Get-SIDataHistoryOrphanStatesRangeSql {
    <# PURE. #1434 ONE KEY WINDOW of sidata.FindingState (@After < StateId <= @Upto; -Open: every state after @After, the walk's
       last window): at most @Max states in it that no member refers to go (the old loop's 20,000 a statement: one transaction
       never holds more). Answers Deleted; the walk repeats a window while a statement deleted @Max. -UnlessWriting: nothing goes
       while a collection's history is being written (the retention's rule). Both bounds are the statement's own parameters
       (two statements, no "@Upto IS NULL OR"): the clustered key's lead is sought on both ends, a window never reads past
       itself. No ORDER BY: on the collection partitions an ordered TOP would read every partition's rest each time. Walked from
       0 to past the last state, the states removed are EXACTLY those of the old loop (DELETE TOP (20000) ... WHERE NOT EXISTS
       until 0) -- every state no member refers to. #>
    param([switch]$UnlessWriting, [switch]$Open)
    # #1477 only a collection still PENDING (Detailed, Complete, not retired) being written holds the states back: a row left
    # 'writing' by a retired or gone collection is never resumed, and must never block the clean-up
    $w = if ($UnlessWriting) { ' AND NOT EXISTS (' + (Get-SIDataHistoryPendingWritingSql) + ')' } else { '' }
    $u = if ($Open) { '' } else { ' AND s.StateId <= CONVERT(bigint, @Upto)' }
    @"
SET NOCOUNT ON;
DELETE TOP (CONVERT(int, @Max)) s FROM sidata.FindingState AS s WHERE s.StateId > CONVERT(bigint, @After)$u AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId)$w /* one-statement-ok: one key window of the states, at most @Max rows */;
SELECT CONVERT(bigint, @@ROWCOUNT) AS Deleted;
"@
}

function Remove-SIDataHistoryOrphanStates {
    <# #1434 Every state no member refers to any more, in ONE walk of FindingState's key (Get-SIDataHistoryOrphanStatesRangeSql):
       windows of StateIds up to the table's identity (IDENT_CURRENT: no state is above it unless reseeded; not readable =
       MAX(StateId)), each window sized from the measured time of the one before (Get-SIDataNextSize), at most -MaxRows states
       a statement (a window is repeated while it deletes that many), then the open window past it (whatever lies above -- a
       state made since, a reseeded identity -- is never left). Returns the states removed. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$UnlessWriting, [long]$FirstSize = 50000, [long]$TargetMs = $script:SIDataHistory.TargetMs,
          [int]$MaxRows = 20000,
          # -StopNow (3.1.67 HIST-NEWEST-1, the idle retire): asked before every window ('' = go on); a stop ends the walk, the next
          # pass walks again (a state nobody holds harms no reader)
          [scriptblock]$StopNow)
    # a history being written = nothing goes (the statement's own rule too): the walk is not started
    if ($UnlessWriting -and [string](& $Invoke ('SET NOCOUNT ON; ' + (Get-SIDataHistoryPendingWritingSql) + ';') @{} 'scalar') -eq '1') { return 0L }
    $sql = Get-SIDataHistoryOrphanStatesRangeSql -UnlessWriting:$UnlessWriting
    $open = Get-SIDataHistoryOrphanStatesRangeSql -UnlessWriting:$UnlessWriting -Open
    $top = & $Invoke "SET NOCOUNT ON; SELECT CONVERT(bigint, COALESCE(IDENT_CURRENT(N'sidata.FindingState'), (SELECT MAX(s.StateId) FROM sidata.FindingState AS s), 0));" @{} 'scalar'
    $top = if ($null -eq $top -or $top -is [System.DBNull]) { 0L } else { [long]$top }
    $after = 0L; $size = [Math]::Max(1L, $FirstSize); $total = 0L; $max = [Math]::Max(1, $MaxRows)
    $sized = [bool](Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue)
    while ($after -lt $top) {
        if ($StopNow) { $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'whether to stop could not be read' }; if ($w) { return $total } }
        $upto = [long][Math]::Min([double]$top, [double]$after + [double]$size)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        do { $k = [long](& $Invoke $sql @{ After = [string]$after; Upto = [string]$upto; Max = [string]$max } 'scalar'); $total += $k } while ($k -ge $max)
        $after = $upto
        if ($sized) { $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 1000 }
    }
    do { $k = [long](& $Invoke $open @{ After = [string]$after; Max = [string]$max } 'scalar'); $total += $k } while ($k -ge $max)
    $total
}
$script:SIDataHistoryOrphanMark = [ordered]@{ Flag = 'history:orphans'; Walked = 'history:orphan-walk'; EveryHours = 24 }

function Set-SIDataHistoryOrphanFlag {
    <# 3.1.68 part 2: states nobody refers to MAY be left (a removal was skipped while a history was being written, a walk was
       stopped) -- the idle retire walks the states on its next pass (sidata.ViewState 'history:orphans'). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    # (review B4: each setting gives the flag a NEW value -- a walk clears only the value it started from, so a flag set while it
    # walked survives it)
    try { $null = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL RETURN; DECLARE @v nvarchar(64) = CONVERT(nvarchar(36), NEWID()); UPDATE sidata.ViewState SET Value = @v, UpdatedAt = SYSUTCDATETIME() WHERE Name = @N; IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (@N, @v);" @{ N = [string]$script:SIDataHistoryOrphanMark.Flag } 'nonquery'; $true } catch { $false }
}

function Test-SIDataHistoryOrphanWalkDue {
    <# 3.1.68 part 2 (coordinator review): does the idle retire walk every state now? Only when the flag says states may be left,
       or -- the safety net -- no complete walk in the last EveryHours (sidata.ViewState 'history:orphan-walk' = its UTC time).
       Never a walk on every idle pass. A read that fails = no walk (the next pass asks again). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $v = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL BEGIN SELECT 0; RETURN; END; SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = @F) THEN 1 WHEN NOT EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = @W AND TRY_CONVERT(datetime2(0), Value, 126) >= DATEADD(hour, -CONVERT(int, @H), SYSUTCDATETIME())) THEN 1 ELSE 0 END;" @{ F = [string]$script:SIDataHistoryOrphanMark.Flag; W = [string]$script:SIDataHistoryOrphanMark.Walked; H = [string]$script:SIDataHistoryOrphanMark.EveryHours } 'scalar'
        return ([string]$v -eq '1')
    } catch { return $false }
}

function Complete-SIDataHistoryOrphanWalk {
    <# 3.1.68 part 2: a walk of every state ran to its end -- the flag goes (review B4: only the value -Token the walk started from;
       none = no flag was set then, so none goes) and its time is kept (the 24 h safety net). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [AllowEmptyString()][string]$Token = '')
    try { $null = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL RETURN; DELETE FROM sidata.ViewState WHERE Name = @F AND Value = @T; UPDATE sidata.ViewState SET Value = CONVERT(nvarchar(40), SYSUTCDATETIME(), 126), UpdatedAt = SYSUTCDATETIME() WHERE Name = @W; IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (@W, CONVERT(nvarchar(40), SYSUTCDATETIME(), 126));" @{ F = [string]$script:SIDataHistoryOrphanMark.Flag; W = [string]$script:SIDataHistoryOrphanMark.Walked; T = $Token } 'nonquery'; $true } catch { $false }
}

function Get-SIDataHistoryOrphanFlagToken {
    <# 3.1.68 part 2 (review B4): the flag's value now ('' = no flag) -- read when a walk starts. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try { $v = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL BEGIN SELECT CAST(N'' AS nvarchar(64)); RETURN; END; SELECT ISNULL((SELECT Value FROM sidata.ViewState WHERE Name = @F), N'');" @{ F = [string]$script:SIDataHistoryOrphanMark.Flag } 'scalar'; if ($null -eq $v -or $v -is [System.DBNull]) { return '' }; return [string]$v } catch { return '' }
}

function Invoke-SIDataHistoryOrphanWalkIdle {
    <#
        3.1.68 part 2 (RUN-WEIGHT-1; reviewer: "orphans can stay forever"): IN IDLE TIME, the states no member refers to (a restate
        that met a history being written, a stopped walk, a state some other path left) -- since no run walks the states any more.
        ONLY when the flag says states may be left, or once in 24 h as the safety net (Test-SIDataHistoryOrphanWalkDue) -- never
        on every idle pass. Bounded by -StopNow (asked before it starts and before every key window). A stopped walk sets the
        flag (the next pass walks again); a walk that ends clears it and keeps its time. Returns @{ States; Stopped; Seconds; Walked }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$StopNow, [scriptblock]$Log = { param($l, $m) })
    $out = [pscustomobject]@{ States = 0L; Stopped = ''; Seconds = 0.0; Walked = $false }
    if (-not (Test-SIDataHistoryOrphanWalkDue -Invoke $Invoke)) { return $out }
    $ask = { if (-not $StopNow) { return '' }; $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'whether to stop could not be read' }; $w }
    $why0 = & $ask
    if ($why0) { $out.Stopped = $why0; return $out }
    $sw0 = [Diagnostics.Stopwatch]::StartNew(); $out.Walked = $true
    $token = Get-SIDataHistoryOrphanFlagToken -Invoke $Invoke
    $out.States = [long](Remove-SIDataHistoryOrphanStates -Invoke $Invoke -UnlessWriting -StopNow $StopNow)
    $why1 = & $ask
    if ($why1) { $out.Stopped = $why1; $null = Set-SIDataHistoryOrphanFlag -Invoke $Invoke }
    elseif ([string](& $Invoke ('SET NOCOUNT ON; ' + (Get-SIDataHistoryPendingWritingSql) + ';') @{} 'scalar') -eq '1') { $null = Set-SIDataHistoryOrphanFlag -Invoke $Invoke }
    else { $null = Complete-SIDataHistoryOrphanWalk -Invoke $Invoke -Token $token }
    $out.Seconds = [Math]::Round($sw0.Elapsed.TotalSeconds, 1)
    if ($out.States -gt 0) { & $Log 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'history     : retire -- {0:N0} finding state(s) no collection holds removed in {1:N1} s', $out.States, $out.Seconds)) }
    $out
}

function Remove-SIDataHistoryStatesLastIn {
    <# 3.1.68 part 2 (RUN-WEIGHT-1): the states whose LAST collection is -CollectionId that no member refers to any more -- the
       states a rewrite of that collection leaves (its own, and any its earlier members held that lost them outside the step) --
       in ONE keyed walk of IX_FindingState_Last (LastCollectionId, then StateId): windows of at most -Size states of that
       collection, each read once; never a walk of every state. Returns the states removed. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$CollectionId, [long]$Size = 20000)
    $sql = @"
SET NOCOUNT ON;
DECLARE @C INT = CONVERT(int, @CollectionId), @L BIGINT = CONVERT(bigint, @After), @H BIGINT, @n BIGINT = 0;
SELECT @H = MAX(k.StateId) FROM (SELECT TOP (CONVERT(int, @Size)) s.StateId FROM sidata.FindingState AS s WHERE s.LastCollectionId = @C AND s.StateId > @L ORDER BY s.StateId) AS k;
IF @H IS NOT NULL
BEGIN
    DELETE s FROM sidata.FindingState AS s WHERE s.LastCollectionId = @C AND s.StateId > @L AND s.StateId <= @H AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId) /* one-statement-ok: one StateId window of one collection's last states */;
    SET @n = @@ROWCOUNT;
END
SELECT @H AS Upto, @n AS Deleted;
"@
    $after = [long]::MinValue; $total = 0L
    while ($true) {
        $r = @(@(& $Invoke $sql @{ CollectionId = $CollectionId; After = [string]$after; Size = [string]([Math]::Max(1L, $Size)) } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $u = Get-SIDataChangedSetRowValue $r 'Upto'
        if ($null -eq $u -or $u -is [System.DBNull]) { break }
        $total += [long](Get-SIDataChangedSetRowValue $r 'Deleted')
        $after = [long]$u
    }
    $total
}

function Remove-SIDataHistoryStatesById {
    <# 3.1.68 part 2 (RUN-WEIGHT-1): the NAMED states (-StateIds) that no member refers to any more go, 5,000 ids a statement, each
       sought by its key (never a walk of every state -- what a run may do). -UnlessWriting: nothing goes while a pending
       collection's history is being written (the walk's own rule; the idle retire takes them later). Returns the states removed. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [AllowEmptyCollection()][string[]]$StateIds = @(), [switch]$UnlessWriting)
    $ids = @($StateIds | Where-Object { "$_" -match '^\d+$' } | Sort-Object -Unique)
    if (-not $ids.Count) { return 0L }
    $w = if ($UnlessWriting) { ' AND NOT EXISTS (' + (Get-SIDataHistoryPendingWritingSql) + ')' } else { '' }
    # a history being written: nothing goes now -- the idle retire walks the states on its next pass (the flag)
    if ($UnlessWriting -and [string](& $Invoke ('SET NOCOUNT ON; ' + (Get-SIDataHistoryPendingWritingSql) + ';') @{} 'scalar') -eq '1') { $null = Set-SIDataHistoryOrphanFlag -Invoke $Invoke; return 0L }
    $sql = "SET NOCOUNT ON; DELETE s FROM sidata.FindingState AS s JOIN OPENJSON(@Ids) WITH (Id BIGINT '`$') AS k ON k.Id = s.StateId WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId)$w /* one-statement-ok: at most 5,000 named states */; SELECT CONVERT(bigint, @@ROWCOUNT);"
    $total = 0L
    for ($i = 0; $i -lt $ids.Count; $i += 5000) {
        $j = '[' + ((@($ids[$i..([Math]::Min($ids.Count, $i + 5000) - 1)])) -join ',') + ']'
        $n = & $Invoke $sql @{ Ids = $j } 'scalar'
        if ($null -ne $n -and -not ($n -is [System.DBNull])) { $total += [long]$n }
    }
    # a history that started being written meanwhile held a statement back: the flag, so the idle retire looks
    if ($UnlessWriting -and [string](& $Invoke ('SET NOCOUNT ON; ' + (Get-SIDataHistoryPendingWritingSql) + ';') @{} 'scalar') -eq '1') { $null = Set-SIDataHistoryOrphanFlag -Invoke $Invoke }
    $total
}

function Remove-SIDataHistoryMembers {
    <# #1434 One collection's members, in ONE walk of its FindingIds (each range read once; the old DELETE TOP (50000) loop sought
       the collection's start again in every pass). -KeepPublished: never the published collection's (the retention's rule).
       Returns the members removed. #>
    # -MaxRows: at most the old loop's 50,000 members a statement (one transaction never holds more)
    # -StopNow (3.1.67 HIST-NEWEST-1, the idle retire): asked before every batch after the first ('' = go on) -- a stop leaves the
    # rest for the next pass (each batch is its own committed statement)
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$CollectionId, [switch]$KeepPublished, [long]$FirstSize = 50000, [long]$TargetMs = $script:SIDataHistory.TargetMs, [long]$MaxRows = 50000,
          [scriptblock]$StopNow, [scriptblock]$Pace,
          # -OwnStates (3.1.68 RUN-WEIGHT-1, owner "remove all the code that touches old collections"): with each batch of members,
          # the states those members referred to that no member refers to any more go too (the batch's own StateIds, sought by
          # IX_FindingStateMember_State) -- exactly the states only this collection held, never a walk of every state.
          # -StatesRemoved receives their count.
          [switch]$OwnStates, [ref]$StatesRemoved)
    $keep = if ($KeepPublished) { " AND NOT EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N'current' AND p.DetailedCollectionId = @C)" } else { '' }
    $own = if ($OwnStates) { ' OUTPUT deleted.StateId INTO @g (StateId)' } else { '' }
    $ownDrop = if ($OwnStates) {
        "`r`n    DELETE s FROM sidata.FindingState AS s WHERE s.StateId IN (SELECT DISTINCT g.StateId FROM @g AS g) AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId) /* one-statement-ok: only the states of this batch's members */;`r`n    SET @s = @@ROWCOUNT;"
    } else { '' }
    $sql = @"
SET NOCOUNT ON;
DECLARE @C INT = CONVERT(int, @CollectionId), @L BIGINT = CONVERT(bigint, @After), @H BIGINT, @n BIGINT = 0, @s BIGINT = 0;
DECLARE @g TABLE (StateId BIGINT NOT NULL);
SELECT @H = MAX(k.FindingId) FROM (SELECT TOP (CONVERT(int, @Size)) m.FindingId FROM sidata.FindingStateMember AS m WHERE m.CollectionId = @C AND m.FindingId > @L ORDER BY m.FindingId) AS k;
IF @H IS NOT NULL
BEGIN
    DELETE FROM sidata.FindingStateMember$own WHERE CollectionId = @C AND FindingId > @L AND FindingId <= @H$keep /* one-statement-ok: one FindingId range of one collection */;
    SET @n = @@ROWCOUNT;$ownDrop
END
SELECT @H AS Upto, @n AS Deleted, @s AS States;
"@
    $statesTotal = 0L
    $after = [long]::MinValue; $size = [Math]::Min([Math]::Max(1L, $FirstSize), [Math]::Max(1L, $MaxRows)); $total = 0L
    $sized = [bool](Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue)
    $first = $true; $lastMs = 0L
    while ($true) {
        # -Pace (3.1.67, review B L4): the idle retire gives way to the database's load between batches (SI's housekeeping rule) --
        # 3.1.68 (review A LOW): BEFORE the stop question, so a run that took the lock during a wait is seen before the next batch
        if (-not $first -and $Pace) { try { $null = & $Pace $lastMs } catch { } }
        if (-not $first -and $StopNow) { $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'whether to stop could not be read' }; if ($w) { break } }
        $first = $false
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = @(@(& $Invoke $sql @{ CollectionId = $CollectionId; After = [string]$after; Size = [string]$size } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $u = Get-SIDataChangedSetRowValue $r 'Upto'
        if ($null -eq $u -or $u -is [System.DBNull]) { break }
        $d = [long](Get-SIDataChangedSetRowValue $r 'Deleted'); $total += $d; $lastMs = $sw.ElapsedMilliseconds
        $sv = Get-SIDataChangedSetRowValue $r 'States'; if ($null -ne $sv -and -not ($sv -is [System.DBNull])) { $statesTotal += [long]$sv }
        # the published collection is kept: nothing of it goes, so nothing more is read
        if ($KeepPublished -and $d -eq 0) { break }
        $after = [long]$u
        if ($sized) { $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 1000 }
        $size = [Math]::Min($size, [Math]::Max(1L, $MaxRows))
    }
    if ($StatesRemoved) { $StatesRemoved.Value = $statesTotal }
    $total
}

function Reset-SIDataHistoryCollection {
    <# A collection's history is written again: its change set and members go (paced), its row starts over. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)]$Stamp, [Parameter(Mandatory)][string]$ColumnSet, $Lo)
    $c = [string]$CollectionId
    # #1332 readers: the collection is no longer served from its history BEFORE anything of it goes (its readers read the
    # stored rows from this moment until it is written and compared again)
    $was = & $Invoke "SET NOCOUNT ON; DECLARE @n int = 0; IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE CollectionId = CONVERT(int, @C) AND Serves = 1; SET @n = @@ROWCOUNT;', N'@C nvarchar(20), @n int OUTPUT', @C = @C, @n = @n OUTPUT; SELECT @n;" @{ C = $c } 'scalar'
    # the readers' seams decide from lists at most this old (SI-FindingSource.ps1 CacheSeconds): the members of a collection they
    # read from its history go only after every seam has seen that it is not served any more
    if ($null -ne $was -and -not ($was -is [System.DBNull]) -and [int]$was -gt 0) {
        $wait = 20; if (Get-Command -Name Get-SIFindingSourceContract -ErrorAction SilentlyContinue) { $wait = [int](Get-SIFindingSourceContract).CacheSeconds + 5 }
        Start-Sleep -Seconds $wait
    }
    $null = & $Invoke 'SET NOCOUNT ON; DELETE FROM sidata.FindingStateDelta WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'nonquery'
    # the states ONLY this collection holds go with it and are made again from its rows: a state that differed (or that a
    # rewrite left behind) is never matched again by its hash; a state another collection holds stays (it was checked there).
    # The members go FIRST (every member's state is there: FK_FindingStateMember_State), then every state no member refers to
    # any more -- exactly the states only this collection held (a new state is written in the same transaction as its members)
    # #1434 each in ONE keyed walk (each row read once): the old DELETE TOP loops read again from the start in every pass
    # 3.1.68 part 2 RUN-WEIGHT-1 (owner 2026-12-01 "remove all the code that touches old collections"): NO walk of every state, ever,
    # here (this runs in a run: the newest collection's rewrite, the sample difference's rewrite). The states go with their members,
    # batch by batch (Remove-SIDataHistoryMembers -OwnStates: each batch's own StateIds) -- exactly the states only this collection
    # held, so a state that differed is never matched again; a state some other collection left behind waits for the idle retire
    $siResetStates = 0L
    $null = [long](Remove-SIDataHistoryMembers -Invoke $Invoke -CollectionId $c -OwnStates -StatesRemoved ([ref]$siResetStates))
    # and the states whose last collection is this one that no member refers to (its earlier members lost outside the step) -- one
    # keyed walk of this collection's states (IX_FindingState_Last), so the rewrite makes them again as the walk of before did
    $siResetStates += [long](Remove-SIDataHistoryStatesLastIn -Invoke $Invoke -CollectionId $c)
    $upto = if ($null -eq $Lo -or $Lo -is [System.DBNull]) { '0' } else { [string]([long]$Lo - 1) }
    $null = & $Invoke @'
SET NOCOUNT ON;
DELETE FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C);
-- 3.1.66 the load's CONTROL TOTALS start at 0 (the write adds every range's count + slice sums; NULL = a write begun before them)
INSERT sidata.HistoryRun (CollectionId, State, UptoFindingId, Members, NewStates, StampHash, ColumnSet, WriteN, WriteS1, WriteS2, WriteS3, WriteS4) VALUES (CONVERT(int, @C), N'writing', CONVERT(bigint, @Upto), 0, 0, CASE WHEN @Stamp = N'' THEN NULL ELSE CONVERT(binary(32), @Stamp, 2) END, @Set, 0, 0, 0, 0, 0);
'@ @{ C = $c; Upto = $upto; Stamp = (ConvertTo-SIDataHistoryBytes $Stamp).Replace('-', ''); Set = $ColumnSet } 'nonquery'
}

function Test-SIDataHistoryTimeout {
    <# PURE. #1477 Is this failure a statement that ran past its time limit (SQL -2 / 258 -- the client's timeout, e.g. the
       bounded window's 120 s; SqlException numbers or the seam's SISqlNumbers anywhere in the chain)? #>
    param([AllowNull()]$ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord } else { $null }
    while ($ex) {
        if ($ex -is [System.Data.SqlClient.SqlException]) { if ([int]$ex.Number -in -2, 258) { return $true }; foreach ($er in @($ex.Errors)) { if ([int]$er.Number -in -2, 258) { return $true } } }
        try { if ($ex.Data -and $ex.Data.Contains('SISqlNumbers') -and @(@($ex.Data['SISqlNumbers']) | Where-Object { [int]$_ -in -2, 258 }).Count) { return $true } } catch { }
        $ex = $ex.InnerException
    }
    $false
}

function Invoke-SIDataHistoryRange {
    <# #1477 ONE range statement (@CollectionId, @After < FindingId <= @Upto) that never ends a step on a statement time limit:
       a range that runs past it (Test-SIDataHistoryTimeout) is cut in half and run again from the same mark, down to ONE
       finding. Safe to run again: a write range is one transaction (XACT_ABORT ON: a timeout rolls it back) that replaces
       its own members; a compare range only reads. Only a single finding that cannot finish stops (Stopped = why; the
       collection stays at its mark). Returns @{ Answer; Upto (where this range ended); Ms (the finished statement's time);
       Cut (times halved); Stopped }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [Parameter(Mandatory)][string]$Mode,
          [Parameter(Mandatory)][string]$CollectionId, [Parameter(Mandatory)][long]$After, [Parameter(Mandatory)][long]$Upto,
          [scriptblock]$Log = { param($l, $m) }, [string]$What = 'range', [hashtable]$Extra)
    $u = $Upto; $cut = 0
    while ($true) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $prm = @{ CollectionId = $CollectionId; After = [string]$After; Upto = [string]$u }; if ($Extra) { foreach ($k in $Extra.Keys) { $prm[$k] = [string]$Extra[$k] } }
            $a = & $Invoke $Sql $prm $Mode
            return [pscustomobject]@{ Answer = $a; Upto = $u; Ms = $sw.ElapsedMilliseconds; Cut = $cut; Stopped = '' }
        } catch {
            if (-not (Test-SIDataHistoryTimeout $_)) { throw }
            $span = $u - $After
            if ($span -le 1) {
                return [pscustomobject]@{ Answer = $null; Upto = $After; Ms = $sw.ElapsedMilliseconds; Cut = $cut; Stopped = ('one finding (after {0}) ran past the statement''s time limit' -f $After) }
            }
            $half = [long][Math]::Floor($span / 2)
            & $Log 'INFO' ("history     : a {0} of {1:N0} finding(s) ran past the statement's time limit -- cut to {2:N0} and run again from the same mark" -f $What, $span, $half)
            $u = $After + $half; $cut++
        }
    }
}

function Test-SIDataHistoryPaceShort {
    <# PURE. 3.1.65 (live 2026-12-01: a compare made no progress for 25 minutes until the run's deadline stopped it).
       Would the write / compare of a collection IN A RUN not finish before the deadline at its MEASURED pace? -At / -Pos: the
       time (seconds, any one epoch) and the mark (FindingId) at the end of each of the last ranges, oldest first; -Hi: the
       collection's last FindingId; -Now / -DeadlineAt: seconds on the same epoch. The pace is measured in FindingIds per second
       (the same for a full and a sampled compare and for a write): over the window up to NOW (a pause or a slow range since
       counts) and over the newest range alone -- the FASTER of the two is taken, so a pace that is only picking up is never
       stopped. A window with no progress = no pace = it cannot finish. Never $true before -Measured ranges are measured (one
       range end more than that: the first range end only starts the measurement), and never while the range size is still
       RAMPING UP (the newest range at least double the one before it -- Get-SIDataNextSize's growth while a range is under its
       time target): a range that costs the same whatever its size makes small first ranges look slow; judged once the size
       has settled (or shrinks: a paced / cut range). #>
    param([double[]]$At, [long[]]$Pos, [double]$Now, [long]$Hi, [double]$DeadlineAt, [int]$Measured = $script:SIDataHistory.PaceMeasured)
    $n = @($At).Count
    if ($n -lt ([Math]::Max(1, $Measured) + 1) -or @($Pos).Count -ne $n) { return $false }
    $last = $n - 1
    if ($n -ge 3) {
        $sizeNow = $Pos[$last] - $Pos[$last - 1]; $sizeBefore = $Pos[$last - 1] - $Pos[$last - 2]
        if ($sizeBefore -gt 0 -and $sizeNow -ge 2 * $sizeBefore) { return $false }
    }
    $left = [double]($Hi - $Pos[$last]); if ($left -le 0) { return $false }
    $span = $Now - $At[0]; $moved = [double]($Pos[$last] - $Pos[0])
    $rate = $(if ($span -gt 0) { $moved / $span } else { 0.0 })
    $step = $At[$last] - $At[$last - 1]; $stepMoved = [double]($Pos[$last] - $Pos[$last - 1])
    if ($step -le 0 -and $stepMoved -gt 0) { return $false }
    $rLast = $(if ($step -gt 0) { $stepMoved / $step } else { 0.0 })
    $best = [Math]::Max($rate, $rLast)
    if ($best -le 0) { return $true }
    ($Now + $left / $best) -gt $DeadlineAt
}

function Invoke-SIDataHistoryWrite {
    <# One collection into the history: from its resume mark (or from the start), in FindingId ranges, then 'written' once every
       finding is a member (else it throws). Returns @{ Members; NewStates }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)]$Columns,
          [Parameter(Mandatory)]$Lo, [Parameter(Mandatory)]$Hi, [Parameter(Mandatory)][long]$Findings, [long]$Upto,
          [long]$FirstSize = $script:SIDataHistory.FirstSize, [long]$TargetMs = $script:SIDataHistory.TargetMs, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$StopNow, [scriptblock]$OnRange, [long]$DoneBefore = 0)
    $c = [string]$CollectionId
    # #1445 the progress record: after every range, the ranges and the findings written so far (-OnRange: param($ranges, $done))
    # (-DoneBefore, #1477: the members a resumed write already holds -- its progress goes on from there, never from 0)
    $ranges = 0L; $doneW = [Math]::Max(0L, $DoneBefore)
    if ($null -ne $Lo -and -not ($Lo -is [System.DBNull])) {
        $from = [Math]::Max([long]$Lo, $Upto + 1)
        if ($from -le [long]$Hi) {
            $mc = @($script:SIDataHistory.Member); if ($Columns.PSObject.Properties['Member'] -and $null -ne $Columns.Member) { $mc = @($Columns.Member) }
            $sql = Get-SIDataHistoryWriteRangeSql -StateColumns $Columns.State -MemberColumns $mc
            # ONE range per statement (one transaction each: its states, members and resume mark together); before every range
            # the stop question (the window's end, an update that wants to go, a run that took the install's lock) -- a stop
            # leaves the collection 'writing' at its mark, and the next window goes on from there
            $after = $from - 1; $size = [Math]::Max(1L, $FirstSize); $lastMs = 0L
            $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
            $sized = [bool](Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue)
            while ($after -lt [long]$Hi) {
                if ($StopNow) { $why = [string](& $StopNow); if ($why) { return [pscustomobject]@{ Members = 0L; NewStates = 0L; Stopped = $why; Upto = $after } } }
                if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log; if ($pace.Shrink) { $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)) } }
                $upto = [long][Math]::Min([double]$Hi, [double]$after + [double]$size)
                # #1477 a range past the statement's time limit is cut and run again (Invoke-SIDataHistoryRange)
                $rr = Invoke-SIDataHistoryRange -Invoke $Invoke -Sql $sql -Mode 'scalar' -CollectionId $c -After $after -Upto $upto -Log $Log -What 'write range'
                if ($rr.Stopped) { return [pscustomobject]@{ Members = 0L; NewStates = 0L; Stopped = [string]$rr.Stopped; Upto = $after } }
                $wm = $rr.Answer; $lastMs = [long]$rr.Ms
                if ($rr.Cut -gt 0) { $size = [Math]::Max(1L, [long]$rr.Upto - $after) }
                $after = [long]$rr.Upto
                # (3.1.65: the third value is the range's mark -- the measured pace of a write in a run, Test-SIDataHistoryPaceShort)
                if ($OnRange) { $ranges++; if ($null -ne $wm -and -not ($wm -is [System.DBNull])) { $doneW += [long]$wm }; try { & $OnRange $ranges $doneW $after } catch { } }
                if ($sized) { $size = Get-SIDataNextSize -Current $size -ElapsedMs $lastMs -TargetMs $TargetMs -Minimum 1 }
            }
        }
    }
    $r = @(@(& $Invoke 'SET NOCOUNT ON; SELECT (SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = CONVERT(int, @C)) AS M, (SELECT NewStates FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C)) AS S;' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $m = [long](Get-SIDataChangedSetRowValue $r 'M')
    if ($m -ne $Findings) { throw ('the history of the collection holds {0:N0} member(s) for {1:N0} finding(s)' -f $m, $Findings) }
    $null = & $Invoke "SET NOCOUNT ON; UPDATE sidata.HistoryRun SET State = N'written', Members = CONVERT(bigint, @M), WrittenAt = SYSUTCDATETIME() WHERE CollectionId = CONVERT(int, @C);" @{ C = $c; M = [string]$m } 'nonquery'
    $s = Get-SIDataChangedSetRowValue $r 'S'
    [pscustomobject]@{ Members = $m; NewStates = $(if ($null -eq $s) { 0L } else { [long]$s }); Stopped = ''; Upto = $Hi }
}

function Invoke-SIDataHistoryVerify {
    <# The collection compared row for row: sidata.Finding vs sidata.FindingAt, every column, in FindingId ranges, and its
       CHECKSUM on both sides (Add-SIDataHistorySum). RESUMABLE (#1332 storage): after every range the mark, the rows, the
       differences and both running checksums are kept in HistoryRun (VerifyUpto ...); -Resume goes on from them; -StopNow is
       asked before every range (a stop = @{ Stopped = why }, the collection stays 'written'). Verified ONLY when every row is
       the same, the members are the rows, and the two checksums are equal. Records HistoryCompare 'collection' and HistoryRun
       verified / differs. Returns @{ Rows; Differences; Detail; Stopped; Checksum; Upto }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)]$Columns, $Lo, $Hi,
          [long]$FirstSize = $script:SIDataHistory.FirstSize, [long]$TargetMs = $script:SIDataHistory.TargetMs, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$StopNow, [switch]$Resume, [scriptblock]$OnRange,
          # #1481 (SI_Data_OneModel on): @{ Seed; Pct; Slot } -- only the findings of the sampled CIs are compared (the rolling
          # part Slot of 0..6 and Pct % of the CIs by Seed), on both sides; the members are still counted against EVERY finding
          [hashtable]$Sample,
          # 3.1.66 (owner 2026-12-01 "history only, warehouse style") -Reconcile: THE RUN'S CHECK -- counts + content checksums of
          # both sides (Get-SIDataHistoryReconcileRangeSql), never the row-for-row compare through FindingAt. Without it: the FULL
          # compare, on demand only (Test-SIDataHistoryFullCompare). The same ranges, stops, pace and resume either way; a resume
          # only goes on from a mark the SAME check left (the checksums of the two are different sums)
          [switch]$Reconcile)
    $c = [string]$CollectionId; $rows = 0L; $ranges = 0L; $diff = 0L; $detail = New-Object System.Collections.Generic.List[string]
    $extra = $null; if ($Sample -and -not $Reconcile) { $extra = @{ Seed = [string][int]$Sample.Seed; SamplePct = [string][int]$Sample.Pct; RollSlot = [string][int]$Sample.Slot } }
    if ($Reconcile) { $Sample = $null }
    # the reconciliation's checksums are kept as 'R|rows|s1|s2|s3|s4' (the full compare's without the 'R|')
    $tag = $(if ($Reconcile) { 'R|' } else { '' })
    $sumO = '0|0|0|0|0'; $sumN = '0|0|0|0|0'
    $after = $(if ($null -ne $Lo -and -not ($Lo -is [System.DBNull])) { [long]$Lo - 1 } else { 0L })
    $resumed = $false
    if ($Resume) {
        $st = @(@(& $Invoke 'SET NOCOUNT ON; SELECT VerifyUpto, VerifyRows, VerifyDiff, SumStored, SumHistory, Diff FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C) AND VerifyUpto IS NOT NULL;' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($st -and ([string](Get-SIDataChangedSetRowValue $st 'SumStored')).StartsWith('R|') -ne [bool]$Reconcile) { $st = $null }
        if ($st) {
            $after = [Math]::Max($after, [long](Get-SIDataChangedSetRowValue $st 'VerifyUpto')); $rows = [long](Get-SIDataChangedSetRowValue $st 'VerifyRows'); $diff = [long](Get-SIDataChangedSetRowValue $st 'VerifyDiff')
            $sumO = ([string](Get-SIDataChangedSetRowValue $st 'SumStored')).Substring($tag.Length); $sumN = ([string](Get-SIDataChangedSetRowValue $st 'SumHistory')).Substring($tag.Length)
            $t0 = [string](Get-SIDataChangedSetRowValue $st 'Diff'); if ($t0) { $detail.Add($t0) }
            $resumed = $true
        }
    }
    if (-not $resumed) { $null = & $Invoke 'SET NOCOUNT ON; UPDATE sidata.HistoryRun SET VerifyUpto = NULL, VerifyRows = NULL, VerifyDiff = NULL, SumStored = NULL, SumHistory = NULL WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'nonquery' }
    $nNew = $rows
    # 3.1.66 THE LOAD'S CONTROL TOTALS (HistoryRun.WriteN / WriteS1..4, recorded by the write in each range's own transaction): when
    # the write recorded them, the reconciliation reads ONLY the history side and compares it with them (warehouse control totals);
    # a collection written before them (NULL) is reconciled against its stored rows read now, as before
    $recorded = $null
    if ($Reconcile) {
        $wt = @(@(& $Invoke 'SET NOCOUNT ON; SELECT WriteN, WriteS1, WriteS2, WriteS3, WriteS4 FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C) AND WriteN IS NOT NULL AND WriteS1 IS NOT NULL AND WriteS2 IS NOT NULL AND WriteS3 IS NOT NULL AND WriteS4 IS NOT NULL;' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($wt) {
            $ic = [Globalization.CultureInfo]::InvariantCulture
            $recorded = '{0}|{1}|{2}|{3}|{4}' -f ([decimal](Get-SIDataChangedSetRowValue $wt 'WriteN')).ToString($ic), ([decimal](Get-SIDataChangedSetRowValue $wt 'WriteS1')).ToString($ic), ([decimal](Get-SIDataChangedSetRowValue $wt 'WriteS2')).ToString($ic), ([decimal](Get-SIDataChangedSetRowValue $wt 'WriteS3')).ToString($ic), ([decimal](Get-SIDataChangedSetRowValue $wt 'WriteS4')).ToString($ic)
        }
    }
    if ($null -ne $Lo -and -not ($Lo -is [System.DBNull])) {
        if ($Reconcile) {
            $mcR = @($script:SIDataHistory.Member); if ($Columns.PSObject.Properties['Member'] -and $null -ne $Columns.Member) { $mcR = @($Columns.Member) }
            $sql = Get-SIDataHistoryReconcileRangeSql -StateColumns $Columns.State -MemberColumns $mcR -HistoryOnly:([bool]$recorded)
        }
        else { $sql = Get-SIDataHistoryVerifyRangeSql -Columns $Columns.All -Sample:([bool]$Sample) }
        $size = [Math]::Max(1L, $FirstSize); $lastMs = 0L
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
        while ($after -lt [long]$Hi) {
            if ($StopNow) { $why = [string](& $StopNow); if ($why) { return [pscustomobject]@{ Rows = $rows; Differences = $diff; Detail = ($detail -join '; '); Stopped = $why; Checksum = ''; Upto = $after } } }
            if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log; if ($pace.Shrink) { $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)) } }
            $upto = [long][Math]::Min([double]$Hi, [double]$after + [double]$size)
            # #1477 a range past the statement's time limit is cut and run again (Invoke-SIDataHistoryRange); it only reads
            $rr = Invoke-SIDataHistoryRange -Invoke $Invoke -Sql $sql -Mode 'reader' -CollectionId $c -After $after -Upto $upto -Log $Log -What $(if ($Reconcile) { 'reconciliation range' } else { 'compare range' }) -Extra $extra
            if ($rr.Stopped) { return [pscustomobject]@{ Rows = $rows; Differences = $diff; Detail = ($detail -join '; '); Stopped = [string]$rr.Stopped; Checksum = ''; Upto = $after } }
            $r = @(@($rr.Answer) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $lastMs = [long]$rr.Ms
            if ($rr.Cut -gt 0) { $size = [Math]::Max(1L, [long]$rr.Upto - $after) }
            $upto = [long]$rr.Upto
            $nn = [long](Get-SIDataChangedSetRowValue $r 'NN')
            $ro = $null
            if ($recorded) {
                # 3.1.66 the history side alone: the range's members counted and summed (compared with the control totals at the end);
                # a state this load made whose content is not its hash differs here
                $rows += $nn
                $bsv = Get-SIDataChangedSetRowValue $r 'BS'; $d = $(if ($null -eq $bsv -or $bsv -is [System.DBNull]) { 0L } else { [long]$bsv })
                if ($d -gt 0) { $ro = [pscustomobject]@{ D = $d; Detail = ('findings after {0} up to {1}: {2:N0} new state(s) whose content is not their hash' -f $after, $upto, $d) } }
            } else {
                $n = [long](Get-SIDataChangedSetRowValue $r 'N'); $rows += $n
                # 3.1.66 the reconciliation answers counts + checksums: the range differs when they do (Get-SIDataHistoryReconcileOutcome)
                if ($Reconcile) { $ro = Get-SIDataHistoryReconcileOutcome -Row $r -Where ('findings after {0} up to {1}' -f $after, $upto); $d = [long]$ro.D } else { $d = [long](Get-SIDataChangedSetRowValue $r 'D') }
                $sumO = Add-SIDataHistorySum -A $sumO -B ('{0}|{1}' -f $n, (Get-SIDataChangedSetRowValue $r 'SO'))
            }
            $diff += $d
            $sumN = Add-SIDataHistorySum -A $sumN -B ('{0}|{1}' -f $nn, (Get-SIDataChangedSetRowValue $r 'SN'))
            if ($d -gt 0 -and $detail.Count -lt 5) { $t = $(if ($ro) { [string]$ro.Detail } else { [string](Get-SIDataChangedSetRowValue $r 'Detail') }); if ($t) { $detail.Add($t) } }
            $after = $upto
            $dt = ($detail -join '; '); if ($dt.Length -gt 1000) { $dt = $dt.Substring(0, 997) + '...' }
            $null = & $Invoke 'SET NOCOUNT ON; UPDATE sidata.HistoryRun SET VerifyUpto = CONVERT(bigint, @U), VerifyRows = CONVERT(bigint, @R), VerifyDiff = CONVERT(bigint, @D), SumStored = @SO, SumHistory = @SN, Diff = @T WHERE CollectionId = CONVERT(int, @C);' @{ C = $c; U = [string]$after; R = [string]$rows; D = [string]$diff; SO = ($tag + $sumO); SN = ($tag + $sumN); T = $(if ($dt) { $dt } else { $null }) } 'nonquery'
            # #1445 the progress record: the ranges and the findings compared so far
            # (3.1.65: the third value is the range's mark -- the measured pace of a compare in a run, Test-SIDataHistoryPaceShort)
            if ($OnRange) { $ranges++; try { & $OnRange $ranges $rows $after } catch { } }
            if (Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue) { $size = Get-SIDataNextSize -Current $size -ElapsedMs $lastMs -TargetMs $TargetMs -Minimum 1 }
        }
    }
    $members = [long](& $Invoke 'SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'scalar')
    # #1481 the members against EVERY finding of the collection (a sample compares only some of them)
    $all = $rows; if ($Sample -or $recorded) { $all = [long](& $Invoke 'SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'scalar') }
    if ($members -ne $all) { $diff += [Math]::Abs($members - $all); $detail.Add(('{0:N0} member(s) for {1:N0} finding(s)' -f $members, $all)) }
    if ($recorded) {
        # 3.1.66 the history side against the load's control totals: the count the write recorded vs the members and the rows
        # stored now (a row added or gone since the write), and the checksum the write recorded vs the members' checksum
        $sumO = $recorded
        $wn = [long][decimal]($recorded.Split('|')[0])
        if ($wn -ne $all -and $members -eq $all) { $diff += [Math]::Abs($wn - $all); $detail.Add(('the write recorded {0:N0} row(s), the collection holds {1:N0}' -f $wn, $all)) }
    }
    if ($Sample) {
        # review A1: errors that net to zero outside the sample (a stray member + a missing one) -- both counted over the WHOLE
        # collection, each one keyed anti-join (linear): members without a finding, findings without a member
        $x = @(@(& $Invoke 'SET NOCOUNT ON; SELECT (SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m WHERE m.CollectionId = CONVERT(int, @C) AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId)) AS Stray, (SELECT COUNT_BIG(*) FROM sidata.Finding AS f WHERE f.CollectionId = CONVERT(int, @C) AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = f.CollectionId AND m.FindingId = f.FindingId)) AS Lost;' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $stray = [long](Get-SIDataChangedSetRowValue $x 'Stray'); $lost = [long](Get-SIDataChangedSetRowValue $x 'Lost')
        if ($stray -gt 0 -or $lost -gt 0) { $diff += ($stray + $lost); $detail.Add(('{0:N0} member(s) without a finding, {1:N0} finding(s) without a member' -f $stray, $lost)) }
    }
    if ($sumO -ne $sumN -and $diff -eq 0) { $diff += 1; $detail.Add('the checksums of the two sides differ') }
    # 3.1.66 a reconciliation that differs says what (counts / checksum) and that the full compare can be run on demand
    if ($Reconcile -and $diff -gt 0) { $detail.Add('the reconciliation (counts and content checksums) differs -- the full row-for-row compare can be run on demand (Invoke-SIDataHistory -FullCompare, or the job value SI_Data_HistoryFullCompare = on)') }
    $text = ($detail -join '; '); if ($text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
    $outcome = if ($diff -eq 0) { 'same' } else { 'differs' }
    $state = if ($diff -eq 0) { 'verified' } else { 'differs' }
    $null = & $Invoke @'
SET NOCOUNT ON;
INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), @Rd, CONVERT(bigint, @R), CONVERT(bigint, @D), @O, @T);
UPDATE sidata.HistoryRun SET State = @S, Differences = CONVERT(bigint, @D), Diff = @T, VerifyUpto = NULL, VerifyRows = CONVERT(bigint, @R), VerifyDiff = CONVERT(bigint, @D), SumStored = @SO, SumHistory = @SN,
       VerifiedAt = CASE WHEN @S = N'verified' THEN SYSUTCDATETIME() ELSE VerifiedAt END WHERE CollectionId = CONVERT(int, @C);
IF @Slot <> N'' AND COL_LENGTH(N'sidata.HistoryRun', N'RollSlot') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET RollSlot = CONVERT(tinyint, @Slot) WHERE CollectionId = CONVERT(int, @C);', N'@Slot nvarchar(4), @C nvarchar(20)', @Slot = @Slot, @C = @C;
'@ @{ C = $c; R = [string]$rows; D = [string]$diff; O = $outcome; T = $(if ($text) { $text } else { $null }); S = $state; SO = ($tag + $sumO); SN = ($tag + $sumN)
       # 3.1.66 the reconciliation is recorded under a name of its own: 'collection' stays the FULL compare's (on demand)
       Rd = $(if ($Reconcile) { 'collection (reconciled)' } elseif ($Sample) { 'collection (sample)' } else { 'collection' }); Slot = $(if ($Sample) { [string][int]$Sample.Slot } else { '' }) } 'nonquery'
    [pscustomobject]@{ Rows = $rows; Differences = $diff; Detail = $text; Stopped = ''; Checksum = $sumN; Upto = $Hi }
}

function Add-SIDataHistorySum {
    <# PURE. Two checksums 'rows|s1|s2|s3|s4' added (decimal, exact): the collection's checksum is the same whatever ranges it
       was read in. An empty / malformed side counts as 0. #>
    param([string]$A, [string]$B)
    $pa = @("$A".Split('|')); $pb = @("$B".Split('|'))
    $out = for ($i = 0; $i -lt 5; $i++) {
        $x = [decimal]0; $y = [decimal]0
        if ($i -lt $pa.Count) { [void][decimal]::TryParse($pa[$i], [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$x) }
        if ($i -lt $pb.Count) { [void][decimal]::TryParse($pb[$i], [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$y) }
        ($x + $y).ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    $out -join '|'
}

function Get-SIDataHistoryCollectionSumSql {
    <# PURE. The checksum of one collection in ONE statement ('rows|s1|s2|s3|s4', the same rule as the compare): -From 'stored'
       (sidata.Finding) or 'history' (sidata.FindingAt). For a test and for support; the run compares in ranges. #>
    param([Parameter(Mandatory)][string[]]$Columns, [ValidateSet('stored', 'history')][string]$From = 'history')
    $h = Get-SIDataHistoryRowHashExpr -Columns $Columns -Alias 'f'
    $src = if ($From -eq 'stored') { 'sidata.Finding AS f WHERE f.CollectionId = CONVERT(int, @CollectionId)' } else { 'sidata.FindingAt(CONVERT(int, @CollectionId)) AS f' }
    "SET NOCOUNT ON; SELECT $h AS H INTO #x FROM $src; SELECT CONCAT(COUNT_BIG(*), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 1, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 8, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 15, 7)))), 0), N'|', ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 22, 7)))), 0)) FROM #x AS x;"
}

function Get-SIDataHistoryPrevSql {
    <# The collection the change set of @CollectionId is against: What changed's pair (the listed previous collection), when its
       history is written or verified and its marks did not move since (a 'differs' / stale one is never a base). #>
    $prev = Get-SIDataChangePrevSql -Of 'b'
    "SET NOCOUNT ON; SELECT pv.CollectionId FROM sidata.Collection AS b CROSS APPLY ($prev) AS pv JOIN sidata.HistoryRun AS h ON h.CollectionId = pv.CollectionId AND h.State IN (N'written', N'verified') WHERE b.CollectionId = CONVERT(int, @CollectionId);"
}

function Get-SIDataHistoryPairSql {
    <# speed lane D2. What changed's pair of @CollectionId (the collection its change set is against), whatever its history's
       state -- one scalar, NULL when there is none. #>
    $prev = Get-SIDataChangePrevSql -Of 'b'
    "SET NOCOUNT ON; SELECT pv.CollectionId FROM sidata.Collection AS b CROSS APPLY ($prev) AS pv WHERE b.CollectionId = CONVERT(int, @CollectionId);"
}

function Get-SIDataHistoryNewestPairSql {
    <# speed lane D2. The NEWEST kept complete Detailed collection (N: the last one the step's pending list holds -- the same
       filter and order) and What changed's pair of it (P, NULL when none): the collections a data sync with -Part newest does. #>
    $prev = Get-SIDataChangePrevSql -Of 'n'
    "SET NOCOUNT ON; SELECT n.CollectionId AS N, (SELECT x.CollectionId FROM ($prev) AS x) AS P FROM (SELECT TOP (1) c.CollectionId, c.CollectionTime FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL ORDER BY c.CollectionTime DESC, c.CollectionId DESC) AS n;"
}

function Invoke-SIDataHistoryChangesCheck {
    <# #1334 What changed from the change set vs the stored full build of the pair. Records HistoryCompare 'changes'.
       Returns @{ Rows; Differences; Detail; Outcome }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId)
    $c = [string]$CollectionId
    $r = @(@(& $Invoke (Get-SIDataHistoryChangesCheckSql) @{ CollectionId = [int]$CollectionId } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $rows = [long](Get-SIDataChangedSetRowValue $r 'Rows'); $d = [long](Get-SIDataChangedSetRowValue $r 'Differences'); $t = [string](Get-SIDataChangedSetRowValue $r 'Detail')
    $outcome = if ($d -lt 0) { 'not-ready' } elseif ($d -eq 0) { 'same' } else { 'differs' }
    $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), N'changes', CONVERT(bigint, @R), CONVERT(bigint, @D), @O, @T);" @{ C = $c; R = [string]([Math]::Max(0L, $rows)); D = [string]([Math]::Max(0L, $d)); O = $outcome; T = $(if ($t) { $t } else { $null }) } 'nonquery'
    # #1478 (D) a difference of an AGGREGATE never changes the history's state: the history was compared row for row and
    # stays the base of the next change set (Invoke-SIDataHistoryChecks rebuilds the aggregate in full and checks again)
    [pscustomobject]@{ Rows = $rows; Differences = $d; Detail = $t; Outcome = $outcome }
}

function Invoke-SIDataHistorySummaryGroupsCheck {
    <# #1334 the summary groups FROM THE CHANGES (Get-SISummaryGroupingSqlText -Changes: the groups a changed finding stands in
       computed again, every other group carried from @Prev's stored rows) vs the stored full build, every column. Records
       HistoryCompare 'summary-groups'. Returns @{ Rows; Differences; Detail; Outcome; Recomputed }. Not loaded / no plan =
       not-ready. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, $Prev, $Plan)
    $c = [string]$CollectionId
    if ($null -eq $Prev -or $Prev -is [System.DBNull] -or -not (Get-Command -Name Get-SISummaryGroupingSqlText -ErrorAction SilentlyContinue)) {
        # #1359 recorded too: a collection without a pair has its checks made (Pending: Checked), never made again every run
        $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), N'summary-groups', 0, 0, N'not-ready', NULL);" @{ C = $c } 'nonquery'
        return [pscustomobject]@{ Rows = 0L; Differences = -1L; Detail = $null; Outcome = 'not-ready'; Recomputed = 0L }
    }
    if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
    $sql = Get-SISummaryGroupingSqlText -Plan $Plan -Groupings @($Plan.Groupings) -Changes
    $r = @(@(& $Invoke $sql @{ CollectionId = [int]$CollectionId; Prev = [string]$Prev; Hash = [string]$Plan.Hash } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $rows = [long](Get-SIDataChangedSetRowValue $r 'Rows'); $d = [long](Get-SIDataChangedSetRowValue $r 'Differences'); $t = [string](Get-SIDataChangedSetRowValue $r 'Detail')
    $rc = Get-SIDataChangedSetRowValue $r 'Recomputed'
    $outcome = if ($d -lt 0) { 'not-ready' } elseif ($d -eq 0) { 'same' } else { 'differs' }
    $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), N'summary-groups', CONVERT(bigint, @R), CONVERT(bigint, @D), @O, @T);" @{ C = $c; R = [string]([Math]::Max(0L, $rows)); D = [string]([Math]::Max(0L, $d)); O = $outcome; T = $(if ($t) { $t } else { $null }) } 'nonquery'
    # #1478 (D) never the history's state (see Invoke-SIDataHistoryChangesCheck)
    [pscustomobject]@{ Rows = $rows; Differences = $d; Detail = $t; Outcome = $outcome; Recomputed = $(if ($null -eq $rc) { 0L } else { [long]$rc }) }
}

function Invoke-SIDataHistoryChecks {
    <#
        #1359 THE CHECKS FROM THE CHANGE SET of one verified collection -- what changed, the summary groups, the key figures --
        each timed, each on its own: a check that cannot finish (a statement timeout, a lost connection) is recorded as
        HistoryCompare Outcome 'failed' (Detail = the error without a value) and is made again by the next data sync (Pending:
        Checked = 0); it never makes the collection's history 'failed' -- the history is written and compared row for row, so it
        stays the base of the next collection's change set. A real difference still sets the collection 'differs' (unchanged).
        Returns @{ Changes; SummaryGroups; KeyFigures; Seconds = @{ Changes; SummaryGroups; KeyFigures } }.
    #>
    # #1478 -RefreshDelta: the change set is worked out again against the collection's pair as it is NOW before the checks (the
    # checks-only path: a pair that became a base later, or was written again, after this collection's change set). -Log: the
    # rebuild of an aggregate that differed is said.
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [switch]$RefreshDelta, [scriptblock]$Log = { param($l, $m) })
    $c = [string]$CollectionId
    $secs = [ordered]@{ Changes = 0L; SummaryGroups = 0L; KeyFigures = 0L }
    # #1478 (E) NO PAIR: What changed lists this collection against no other (the first one kept, or the one before it was
    # retired) -- nothing to check; said as such, never as not-ready
    $listed = & $Invoke "SET NOCOUNT ON; SELECT pv.CollectionId FROM sidata.Collection AS b CROSS APPLY ($(Get-SIDataChangePrevSql -Of 'b')) AS pv WHERE b.CollectionId = CONVERT(int, @C);" @{ C = $c } 'scalar'
    if ($null -eq $listed -or $listed -is [System.DBNull]) {
        $null = & $Invoke "SET NOCOUNT ON; DELETE FROM sidata.FindingStateDelta WHERE CollectionId = CONVERT(int, @C); UPDATE sidata.HistoryRun SET PrevCollectionId = NULL WHERE CollectionId = CONVERT(int, @C) AND PrevCollectionId IS NOT NULL; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) SELECT CONVERT(int, @C), r.R, 0, 0, N'no-pair', NULL FROM (VALUES (N'changes'), (N'summary-groups'), (N'key-figures')) AS r (R);" @{ C = $c } 'nonquery'
        $np = { [pscustomobject]@{ Rows = 0L; Differences = -1L; Detail = $null; Outcome = 'no-pair'; Recomputed = 0L; Carried = 0L; Rebuilt = $false } }
        return [pscustomobject]@{ Changes = (& $np); SummaryGroups = (& $np); KeyFigures = (& $np); Seconds = [pscustomobject]$secs }
    }
    # #1478 (G) the change set against the pair as it is now: a pair that was no base when this collection was written (failed,
    # written again) and is one now, or one written again after it -- the keys-only compare of the two memberships again
    if ($RefreshDelta) {
        $pv = & $Invoke (Get-SIDataHistoryPrevSql) @{ CollectionId = $c } 'scalar'
        if ($null -ne $pv -and -not ($pv -is [System.DBNull])) { $null = @(& $Invoke (Get-SIDataHistoryDeltaSql) @{ CollectionId = $c; Prev = [string]$pv } 'reader') }
        else { $null = & $Invoke 'SET NOCOUNT ON; DELETE FROM sidata.FindingStateDelta WHERE CollectionId = CONVERT(int, @C); UPDATE sidata.HistoryRun SET PrevCollectionId = NULL WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'nonquery' }
    }
    $one = {
        param([string]$Reader, [scriptblock]$Do)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try { $r = & $Do }
        catch {
            $e = Get-SIDataChangedSetSafeError $_
            try { $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), @R, NULL, NULL, N'failed', LEFT(@T, 1000));" @{ C = $c; R = $Reader; T = $e } 'nonquery' } catch { }
            $r = [pscustomobject]@{ Rows = 0L; Differences = -1L; Detail = $e; Outcome = 'failed'; Recomputed = 0L; Carried = 0L }
        }
        $sw.Stop()
        , @($r, [long][Math]::Round($sw.Elapsed.TotalSeconds))
    }
    # #1478 (D) A DIFFERENCE = THAT AGGREGATE REBUILT IN FULL from the collection's rows as they are now, then checked again
    # (both outcomes recorded; the first is the run's WARNING). A wrong aggregate is never kept silently; the history's state
    # is never changed by it. A rebuild that cannot finish is said, and the check is made again next run.
    $rebuild = {
        param([string]$Reader, $First, [scriptblock]$Build, [scriptblock]$Check)
        $First | Add-Member -NotePropertyName Rebuilt -NotePropertyValue $false -Force
        if ([long]$First.Differences -le 0 -or [string]$First.Outcome -ne 'differs') { return $First }
        try {
            & $Build
            $First.Rebuilt = $true
            $again = & $one $Reader $Check
            $First | Add-Member -NotePropertyName After -NotePropertyValue $again[0] -Force
            & $Log 'WARN' ("history     : {0} of the collection differed from the change set ({1}) -- it was built again in full from the collection's rows; checked again: {2}" -f $Reader, [string]$First.Detail, $(if ([string]$again[0].Outcome -eq 'same') { 'the same' } else { [string]$again[0].Outcome }))
        } catch {
            $e = Get-SIDataChangedSetSafeError $_
            try { $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), @R, NULL, NULL, N'failed', LEFT(CONCAT(N'the rebuild in full: ', @T), 1000));" @{ C = $c; R = $Reader; T = $e } 'nonquery' } catch { }
            & $Log 'WARN' ("history     : {0} of the collection differed from the change set and was not built again this run ({1}); it is checked again next run" -f $Reader, $e)
        }
        $First
    }
    $a = & $one 'changes' { Invoke-SIDataHistoryChangesCheck -Invoke $Invoke -CollectionId $CollectionId }
    $secs.Changes = $a[1]
    $chg = & $rebuild 'changes' $a[0] { $null = & $Invoke (Get-SIDataChangesSql) @{ CollectionId = [int]$CollectionId } 'scalar' } { Invoke-SIDataHistoryChangesCheck -Invoke $Invoke -CollectionId $CollectionId }
    # #1334 the summary groups / key figures from the changes against the pair of the change set
    $sgPrev = $null; $sgErr = $null
    try { $sgPrev = & $Invoke 'SET NOCOUNT ON; SELECT PrevCollectionId FROM sidata.HistoryRun WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'scalar' } catch { $sgErr = $_ }
    $b = & $one 'summary-groups' { if ($sgErr) { throw $sgErr }; Invoke-SIDataHistorySummaryGroupsCheck -Invoke $Invoke -CollectionId $CollectionId -Prev $sgPrev }
    $secs.SummaryGroups = $b[1]
    $sgb = & $rebuild 'summary-groups' $b[0] {
        $plan = Get-SISummaryGroupingPlan
        $null = & $Invoke (Invoke-SISummaryGrouping -AsSql -Plan $plan) @{ CollectionId = [int]$CollectionId; Hash = [string]$plan.Hash } 'scalar'
    } { Invoke-SIDataHistorySummaryGroupsCheck -Invoke $Invoke -CollectionId $CollectionId -Prev $sgPrev }
    # figure by figure: carried where none of a figure's inputs moved
    $k = & $one 'key-figures' { if ($sgErr) { throw $sgErr }; Invoke-SIDataHistoryKeyFiguresCheck -Invoke $Invoke -CollectionId $CollectionId -Prev $sgPrev }
    $secs.KeyFigures = $k[1]
    $kfb = & $rebuild 'key-figures' $k[0] {
        # the key figures' own step builds the collection again (its mark cleared), then the lifecycle groupings built from them
        $null = & $Invoke 'SET NOCOUNT ON; UPDATE sidata.Collection SET KeyFiguresAt = NULL WHERE CollectionId = CONVERT(int, @C);' @{ C = $c } 'nonquery'
        $kr = Invoke-SIDataKeyFigures -Invoke $Invoke -Log $Log
        if ($kr -and $kr.PSObject.Properties['Status'] -and [string]$kr.Status -eq 'failed') { throw ('the key figures were not built: ' + [string]$kr.Error) }
        if (Get-Command -Name Invoke-SIDataSummaryGroupsLifecycle -ErrorAction SilentlyContinue) { $null = Invoke-SIDataSummaryGroupsLifecycle -Invoke $Invoke -Log $Log }
    } { Invoke-SIDataHistoryKeyFiguresCheck -Invoke $Invoke -CollectionId $CollectionId -Prev $sgPrev }
    [pscustomobject]@{ Changes = $chg; SummaryGroups = $sgb; KeyFigures = $kfb; Seconds = [pscustomobject]$secs }
}

function Get-SIDataHistoryKeyFiguresCheckSql {
    <#
        PURE. #1334 THE KEY FIGURES FROM THE CHANGE SET, figure by figure, against the collection before it (@Prev), compared with
        the collection's stored full build (sidata.KeyFigure), every column byte for byte. A figure is CARRIED from @Prev's
        stored rows only when NONE of its inputs moved since @Prev's figures were built (Collection.KeyFiguresAt, less one
        second: it is stored to the second); every other figure is the full build's own rows:
          lifecycle figures  patching / opened_30d, fixed_30d, mean_days_to_fix -- sidata.CiFindingState: no row of a CVE finding
                             marked (ChangedAt) or gone (CiFindingStateGone) since, and no row whose first-detected / closed time
                             crossed a window edge between the two collection times (the window moves with the run time);
          CI figures         coverage / *, identity / users_without_mfa -- the CI rows both builds read are the same multiset
                             (sidata.KeyFigureInput: each build's fingerprint of its #d); the stale admins are not carried;
          both               the same settings (the collection's 'meta' rows equal), the collection after @Prev, and the
                             lifecycle's own marks written since before @Prev's figures were built;
          every other figure (the findings' figures, the patches, the protection score, the headline) is the full build's:
                             they read the findings and their asset-to-CI mapping through CiLink / RecordIdentifier / CiRecord,
                             which have no complete change signal.
        Answers [Rows], Differences (-1 = not checked: no stored figures of either), Detail, Carried (the figures carried).
    #>
    $cols = @('Block', 'Figure', 'Dim1', 'Dim2', 'Value', 'Assets', 'Total', 'Available', 'Note', 'Items', 'VeryHigh', 'Servers', 'Clients')
    $h = { param($a) "HASHBYTES('SHA2_256', " + ((@($cols | ForEach-Object { Get-SIDataChangedSetColumnPart -Alias $a -Column $_ })) -join ' + ') + ')' }
    @"
SET NOCOUNT ON;
DECLARE @C INT = CONVERT(int, @CollectionId), @P INT = CONVERT(int, @Prev);
DECLARE @tP datetime2(3), @tC datetime2(3), @tb datetime2(3);
SELECT @tP = CollectionTime, @tb = DATEADD(second, -1, CONVERT(datetime2(3), KeyFiguresAt)) FROM sidata.Collection WHERE CollectionId = @P;
SELECT @tC = CollectionTime FROM sidata.Collection WHERE CollectionId = @C;
IF @tb IS NULL OR @tC IS NULL OR NOT EXISTS (SELECT 1 FROM sidata.KeyFigure WHERE CollectionId = @P) OR NOT EXISTS (SELECT 1 FROM sidata.KeyFigure WHERE CollectionId = @C)
BEGIN SELECT CONVERT(bigint, -1) AS [Rows], CONVERT(bigint, -1) AS Differences, CAST(NULL AS nvarchar(1000)) AS Detail, CONVERT(bigint, 0) AS Carried; RETURN; END;
-- the settings the two builds used (their 'meta' rows), and the windows
DECLARE @metaSame bit = CASE WHEN EXISTS (SELECT $(& $h 'a') FROM sidata.KeyFigure AS a WHERE a.CollectionId = @P AND a.Block = N'meta'
                                          EXCEPT SELECT $(& $h 'b') FROM sidata.KeyFigure AS b WHERE b.CollectionId = @C AND b.Block = N'meta')
                               OR EXISTS (SELECT $(& $h 'b') FROM sidata.KeyFigure AS b WHERE b.CollectionId = @C AND b.Block = N'meta'
                                          EXCEPT SELECT $(& $h 'a') FROM sidata.KeyFigure AS a WHERE a.CollectionId = @P AND a.Block = N'meta') THEN 0 ELSE 1 END;
DECLARE @R int = (SELECT TOP (1) CONVERT(int, Value) FROM sidata.KeyFigure WHERE CollectionId = @C AND Block = N'meta' AND Figure = N'window' AND Dim1 = N'recent_days');
DECLARE @M int = (SELECT TOP (1) CONVERT(int, Value) FROM sidata.KeyFigure WHERE CollectionId = @C AND Block = N'meta' AND Figure = N'window' AND Dim1 = N'mttr_days');
DECLARE @S int = (SELECT TOP (1) CONVERT(int, Value) FROM sidata.KeyFigure WHERE CollectionId = @C AND Block = N'meta' AND Figure = N'window' AND Dim1 = N'stale_admin_days');
-- the lifecycle's own marks were written since before @Prev's figures were built (the first run that wrote them says when:
-- sidata.CiBuildState 'LifecycleMarksSince', SI-DataCiLifecycle.ps1 Set-SIDataLifecycleMarks)
DECLARE @lcSince datetime2(3) = (SELECT TOP (1) TRY_CONVERT(datetime2(3), Value, 127) FROM sidata.CiBuildState WHERE Name = N'LifecycleMarksSince');
DECLARE @base bit = CASE WHEN @metaSame = 1 AND @tC > @tP THEN 1 ELSE 0 END;
DECLARE @lcOk bit = CASE WHEN @base = 1 AND @lcSince < @tb
    AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState WHERE FindingKey LIKE N'CVE-%' AND ChangedAt > @tb)
    AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingStateGone WHERE FindingKey LIKE N'CVE-%' AND GoneAt > @tb) THEN 1 ELSE 0 END;
-- the CI rows both builds read (sidata.KeyFigureInput, recorded by each build from its own #d): the same multiset
DECLARE @ciOk bit = CASE WHEN @base = 1 AND EXISTS (SELECT 1 FROM sidata.KeyFigureInput AS a JOIN sidata.KeyFigureInput AS b ON b.CollectionId = @C
    WHERE a.CollectionId = @P AND a.CiRows = b.CiRows AND a.CiFp1 = b.CiFp1 AND a.CiFp2 = b.CiFp2) THEN 1 ELSE 0 END;
-- the window edges: a row whose time lies where the window moved between the two collection times
DECLARE @openedOk bit = CASE WHEN @lcOk = 1 AND @R IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState WHERE FindingKey LIKE N'CVE-%'
    AND ((FirstDetected > DATEADD(day, -@R, @tP) AND FirstDetected <= DATEADD(day, -@R, @tC)) OR (FirstDetected > @tP AND FirstDetected <= @tC))) THEN 1 ELSE 0 END;
DECLARE @fixedOk bit = CASE WHEN @lcOk = 1 AND @R IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState WHERE FindingKey LIKE N'CVE-%'
    AND ((ClosedAt > DATEADD(day, -@R, @tP) AND ClosedAt <= DATEADD(day, -@R, @tC)) OR (ClosedAt > @tP AND ClosedAt <= @tC))) THEN 1 ELSE 0 END;
DECLARE @mttrOk bit = CASE WHEN @lcOk = 1 AND @M IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState WHERE FindingKey LIKE N'CVE-%'
    AND ((ClosedAt > DATEADD(day, -@M, @tP) AND ClosedAt <= DATEADD(day, -@M, @tC)) OR (ClosedAt > @tP AND ClosedAt <= @tC))) THEN 1 ELSE 0 END;
-- (the stale admins are not carried: their window moves with the run time over the last sign-ins as each build READ them,
-- which only the build itself holds -- the full build's row is used)
CREATE TABLE #carry (Block NVARCHAR(16) COLLATE DATABASE_DEFAULT NOT NULL, Figure NVARCHAR(48) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #carry (Block, Figure) SELECT v.B, v.F FROM (VALUES
    (N'patching', N'opened_30d', @openedOk), (N'patching', N'fixed_30d', @fixedOk), (N'patching', N'mean_days_to_fix', @mttrOk),
    (N'coverage', N'not_onboarded', @ciOk), (N'coverage', N'not_onboarded_status', @ciOk), (N'coverage', N'not_seen_30d', @ciOk), (N'coverage', N'azure_vm_no_agent', @ciOk),
    (N'identity', N'users_without_mfa', @ciOk)) AS v (B, F, Ok) WHERE v.Ok = 1;
-- the figures from the change set: the carried ones from @Prev's rows, every other one the full build's
SELECT $(& $h 'k') AS H INTO #new FROM sidata.KeyFigure AS k
WHERE (k.CollectionId = @P AND EXISTS (SELECT 1 FROM #carry AS c WHERE c.Block = k.Block AND c.Figure = k.Figure))
   OR (k.CollectionId = @C AND NOT EXISTS (SELECT 1 FROM #carry AS c WHERE c.Block = k.Block AND c.Figure = k.Figure));
SELECT $(& $h 'k') AS H INTO #old FROM sidata.KeyFigure AS k WHERE k.CollectionId = @C;
DECLARE @d bigint = (SELECT COUNT_BIG(*) FROM (SELECT H, COUNT(*) AS N FROM #new GROUP BY H) AS a FULL JOIN (SELECT H, COUNT(*) AS N FROM #old GROUP BY H) AS b ON b.H = a.H
                     WHERE a.H IS NULL OR b.H IS NULL OR a.N <> b.N);
SELECT (SELECT COUNT_BIG(*) FROM #new) AS [Rows], @d AS Differences,
       CASE WHEN @d = 0 THEN CAST(NULL AS nvarchar(1000)) ELSE (SELECT LEFT(CONCAT(N'carried figures: ', STRING_AGG(CONVERT(nvarchar(max), c.Block + N'/' + c.Figure), N', ')), 1000) FROM #carry AS c) END AS Detail,
       (SELECT COUNT_BIG(*) FROM #carry) AS Carried;
"@
}

function Invoke-SIDataHistoryKeyFiguresCheck {
    <# #1334 the key figures from the change set (Get-SIDataHistoryKeyFiguresCheckSql) vs the stored full build. Records
       HistoryCompare 'key-figures'. Returns @{ Rows; Differences; Detail; Outcome; Carried }. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, $Prev)
    $c = [string]$CollectionId
    if ($null -eq $Prev -or $Prev -is [System.DBNull]) {
        # #1359 recorded too (see Invoke-SIDataHistorySummaryGroupsCheck)
        $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), N'key-figures', 0, 0, N'not-ready', NULL);" @{ C = $c } 'nonquery'
        return [pscustomobject]@{ Rows = 0L; Differences = -1L; Detail = $null; Outcome = 'not-ready'; Carried = 0L }
    }
    $r = @(@(& $Invoke (Get-SIDataHistoryKeyFiguresCheckSql) @{ CollectionId = $c; Prev = [string]$Prev } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $rows = [long](Get-SIDataChangedSetRowValue $r 'Rows'); $d = [long](Get-SIDataChangedSetRowValue $r 'Differences'); $t = [string](Get-SIDataChangedSetRowValue $r 'Detail')
    $cr = Get-SIDataChangedSetRowValue $r 'Carried'
    $outcome = if ($d -lt 0) { 'not-ready' } elseif ($d -eq 0) { 'same' } else { 'differs' }
    $null = & $Invoke "SET NOCOUNT ON; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) VALUES (CONVERT(int, @C), N'key-figures', CONVERT(bigint, @R), CONVERT(bigint, @D), @O, @T);" @{ C = $c; R = [string]([Math]::Max(0L, $rows)); D = [string]([Math]::Max(0L, $d)); O = $outcome; T = $(if ($t) { $t } else { $null }) } 'nonquery'
    # #1478 (D) never the history's state (see Invoke-SIDataHistoryChangesCheck)
    [pscustomobject]@{ Rows = $rows; Differences = $d; Detail = $t; Outcome = $outcome; Carried = $(if ($null -eq $cr) { 0L } else { [long]$cr }) }
}
function Get-SIDataHistoryOnPartitionsSql {
    <# 1 when the history leaves by partition: both history tables have EVERY index on PS_SICollection and at least one
       boundary is cut (no boundary = one partition, which no partition step can ever empty), else 0. #>
    @'
SET NOCOUNT ON;
DECLARE @ps int = (SELECT data_space_id FROM sys.partition_schemes WHERE name = N'PS_SICollection');
DECLARE @pf int = (SELECT function_id FROM sys.partition_functions WHERE name = N'PF_SICollection');
SELECT CASE WHEN @ps IS NULL OR @pf IS NULL THEN 0
            WHEN OBJECT_ID(N'sidata.FindingStateMember', N'U') IS NULL OR OBJECT_ID(N'sidata.FindingState', N'U') IS NULL THEN 0
            WHEN EXISTS (SELECT 1 FROM sys.indexes AS x WHERE x.object_id IN (OBJECT_ID(N'sidata.FindingStateMember'), OBJECT_ID(N'sidata.FindingState')) AND x.is_hypothetical = 0 AND x.data_space_id <> @ps) THEN 0
            WHEN NOT EXISTS (SELECT 1 FROM sys.partition_range_values AS v WHERE v.function_id = @pf) THEN 0
            ELSE 1 END;
'@
}

function Test-SIDataHistoryOnPartitions {
    <# The history leaves by partition (Get-SIDataHistoryOnPartitionsSql) AND SI_Data_RetireByPartition is on (on by default:
       off only for false / 0 / off / no). Not readable = $false (the paced removal serves). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Switch = (Get-Variable -Name 'SI_Data_RetireByPartition' -Scope Global -ValueOnly -ErrorAction SilentlyContinue))
    try {
        if ($null -eq $Switch -or "$Switch".Trim() -eq '') { $Switch = Read-SIDataHistorySetting -Invoke $Invoke -Name 'SI_Data_RetireByPartition' }
        if ($null -ne $Switch) {
            if ($Switch -is [bool]) { if (-not $Switch) { return $false } }
            elseif ((("$Switch".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant()) -in @('0', 'false', 'off', 'no', '$false')) { return $false }
        }
        return ([string](& $Invoke (Get-SIDataHistoryOnPartitionsSql) @{} 'scalar') -eq '1')
    } catch { return $false }
}

function Read-SIDataHistoryDays {
    <# The history window in days: ALWAYS 0 = the history follows the kept collections (3.1.67 HIST-NEWEST-1, owner 2026-12-01
       "prior we kept only 2 extra besides new": the newest + 2 complete collections, nothing frozen beyond them). The job value
       and the solution setting SI_Data_HistoryDays are no longer read (-Value is kept so a caller's call stays valid). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Value = $null)
    [int]$script:SIDataHistory.DaysDefault
}

function Get-SIDataHistoryRunLockSql {
    <# 1 when a PIPELINE RUN holds the install's lock (cfg.PipelineLock 'install': a holder with a run's FlowRunId and a beat
       younger than @Minutes), else 0. Not there = 0. The index build job and an update hold it without a FlowRunId. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.PipelineLock', N'U') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @m int = TRY_CONVERT(int, @Minutes), @r int = 0;
IF @m IS NULL OR @m < 1 SET @m = 15;
IF COL_LENGTH(N'cfg.PipelineLock', N'FlowRunId') IS NOT NULL
    EXEC sp_executesql N'SELECT @r = CASE WHEN EXISTS (SELECT 1 FROM cfg.PipelineLock WHERE LockId = N''install'' AND Holder IS NOT NULL AND FlowRunId IS NOT NULL AND HeartbeatUtc >= DATEADD(minute, -@m, SYSUTCDATETIME())) THEN 1 ELSE 0 END', N'@m int, @r int OUTPUT', @m = @m, @r = @r OUTPUT;
SELECT @r;
'@
}

function Test-SIDataHistoryRunHoldsLock {
    <# $true when a pipeline run holds the install's lock (Get-SIDataHistoryRunLockSql). A read that fails = $true: the
       migration outside a run never goes on when it cannot tell. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try { [string](& $Invoke (Get-SIDataHistoryRunLockSql) @{ Minutes = [string]$script:SIDataHistory.RunLockMinutes } 'scalar') -eq '1' } catch { $true }
}

function Get-SIDataHistoryBehindText {
    <# PURE. The plain words for a history more than one run behind (an in-run stop left a collection older than the newest
       unchecked). -Part newest: the older collections go on in idle time; 'all': only the runs write the history. #>
    param([string]$When, [string]$Part = 'all')
    'the finding history is more than one run behind (the collection of {0} is not yet checked) -- the stored rows are shown and sent; it catches up {1}' -f $When, $(if ($Part -eq 'newest') { 'in idle time and on the next runs' } else { 'on the next runs' })
}

function Get-SIDataHistoryWarningText {
    <# PURE. The run's warning for the history step's result, or '' when there is nothing to say. Ids and column names only. #>
    param($Result)
    if ($null -eq $Result) { return @() }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($d in @(Get-SIDataChangedSetRowValue $Result 'Differing')) {
        if (-not $d) { continue }
        $out.Add(('the finding history of the collection of {0} differed from the stored rows ({1} -- {2:N0} difference(s): {3}) -- the stored rows and the full builds are what is shown and sent; nothing different was published' -f (Get-SIDataChangedSetRowValue $d 'When'), (Get-SIDataChangedSetRowValue $d 'Reader'), [long](Get-SIDataChangedSetRowValue $d 'Differences'), (Get-SIDataChangedSetRowValue $d 'Detail')))
    }
    # 2026-11-30 (3.1.63) never silent: an in-run stop (the run's time for the history used) that left a collection OLDER than the
    # newest unchecked = the history is more than one run behind -- one warning (a stop at the newest one alone is the usual case)
    $behind = Get-SIDataChangedSetRowValue $Result 'Behind'
    if ($behind) { $out.Add((Get-SIDataHistoryBehindText -When ([string]$behind) -Part ([string](Get-SIDataChangedSetRowValue $Result 'Part')))) }
    if ([string](Get-SIDataChangedSetRowValue $Result 'Status') -eq 'failed') {
        $out.Add(('the finding history was not completed this run ({0}) -- the stored rows and the full builds are what is shown and sent; it goes on from where it stopped next run' -f (Get-SIDataChangedSetRowValue $Result 'Error')))
    }
    $out.ToArray()
}

function Invoke-SIDataHistory {
    <#
    .SYNOPSIS  The data sync's history step (after the remediation tasks): every kept complete Detailed collection's history
               written (oldest first -- the migration of an existing install is this same loop), checked row for row, its
               change set and What changed from it checked; then the retention. Never throws.
    .NOTES     -Mode: the switch (Read-SIDataHistoryMode). -BudgetSeconds paces the OLDER collections only: the newest is never
               left to a later run. -OutsideRun (the index build job's idle window, the update's bounded step): EVERY
               collection obeys -DeadlineUtc and -ShouldStop ('' = go on) before every range, nothing starts or goes on while a
               pipeline run holds the install's lock (Test-SIDataHistoryRunHoldsLock, read again at most every 20 s), a stop
               says where the collection stands in one progress line and the next window goes on from there; the retention is
               left to the partition step. A collection whose stored rows are gone but whose history is there is FROZEN: never
               written again (decision 4). #1359: the checks from the change set (Invoke-SIDataHistoryChecks: one statement each
               over the whole collection) run in the data sync only -- a bounded window writes and compares row for row, the
               next data sync makes the checks of every verified collection that lacks them (Pending: Checked); a check that
               cannot finish is recorded 'failed' and made again, the collection stays verified (the base of the next change
               set). IN A RUN with -DeadlineUtc and -Part newest (3.1.65): a write / compare whose measured pace cannot finish
               the collection before the deadline stops early, the same stop as at the deadline (Test-SIDataHistoryPaceShort);
               the idle window carries the rest. -Part all (the run the only writer): the plain deadline, as before.
               Returns @{ Status (ok | progress | waiting | off | dry-run | no-schema | failed);
               Mode; Collections; Written; Verified; Frozen; Differences; Differing; Error; Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Mode = 'on', [switch]$DryRun, [scriptblock]$Log,
          [int]$BudgetSeconds = $script:SIDataHistory.BudgetSeconds, [long]$FirstSize = $script:SIDataHistory.FirstSize, [int]$Days = -1,
          [switch]$OutsideRun, $DeadlineUtc = $null, [scriptblock]$ShouldStop, [scriptblock]$OnProgress,
          # 3.1.66 (owner 2026-12-01 "i propose these chk go out"): the checks from the change set (Invoke-SIDataHistoryChecks)
          # are NOT made in a run any more -- ON DEMAND only (diagnosis, the tests): -ChangeSetChecks. Off = a verified collection
          # needs nothing more, a written one is compared row for row only (what every reader reads is unchanged)
          [switch]$ChangeSetChecks,
          # #1481 the ONE switch (SI_Data_OneModel, Read-SIDataOneModelMode -- read once by the caller; not given = read here, on by
          # default): on = the compare of the sampled CIs only; off = the full compare of every finding, as before
          $OneModel = $null,
          # speed lane D2 -- WHAT THIS CALL DOES: 'all' = every kept collection (as before; the idle window's -OutsideRun is always
          # this); 'newest' = the data sync when the history leaves by partition (Test-SIDataHistoryOnPartitions: the index build
          # job's idle window runs the migration, Invoke-SIHistoryMigrationStep): only the NEWEST collection and the collection its
          # change set is against are filled / written / compared / checked here, plus the change-set checks of older collections
          # that are already current; the fill and the rewrite of every OTHER older collection is left to the idle window
          # (resumable at every range, never while a run holds the install's lock -- the same oldest-first loop). An older
          # collection left so is read from its stored rows until it is written and compared again (never from a history that is
          # not current); a FROZEN one (its stored rows gone, its history the only copy) is still filled here. A collection whose
          # change-set pair was left so gets its change-set checks in a later data sync, once the pair is written again (never a
          # check against a pair that is not current: that would only report differences that are not there).
          [ValidateSet('all', 'newest')][string]$Part = 'all',
          # 3.1.67 HIST-NEWEST-1 (review A M1): -NoRetire = no idle retire in this call (the UPDATER's bounded step: never there)
          [switch]$NoRetire,
          # 3.1.66 (owner 2026-12-01 "history only, warehouse style"): every written collection is RECONCILED (counts + content
          # checksums, Get-SIDataHistoryReconcileRangeSql) -- the full row-for-row compare runs ON DEMAND only: -FullCompare, or the
          # job value $global:SI_Data_HistoryFullCompare = on (Test-SIDataHistoryFullCompare); $null = the job value
          $FullCompare = $null)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $res = [ordered]@{ Status = 'ok'; Mode = $Mode; Part = $Part; Collections = 0; Written = 0; Verified = 0; Frozen = 0; Waiting = 0; Deferred = 0; Retired = 0; RetireLeft = 0; Differences = 0L; Differing = @(); Behind = $null; Error = $null; Lines = @() }
    if ($Mode -eq 'off') { $res.Status = 'off'; return [pscustomobject]$res }
    if ($DryRun) { $res.Status = 'dry-run'; return [pscustomobject]$res }
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param([string]$l, [string]$m) $lines.Add($m); & $Log $l $m }
    # 3.1.67 the same, as a CLOSURE for the functions this step calls with -Log (their own $Log would otherwise be found first by
    # $say's dynamic scope -- itself, an endless call)
    $siSay = { param([string]$l, [string]$m) $lines.Add($m); & $Log $l $m }.GetNewClosure()
    $differing = New-Object System.Collections.Generic.List[object]
    # THE STOP QUESTION: the window's end, the caller's reason (an update wants to go), and outside a run the install's lock
    $siHistStop = [pscustomobject]@{ LockAt = [datetime]::MinValue; Why = '' }
    $deadline = if ($null -ne $DeadlineUtc) { ([datetime]$DeadlineUtc).ToUniversalTime() } else { $null }
    $histInvoke = $Invoke; $histOutside = [bool]$OutsideRun; $histOuter = $ShouldStop
    # the deadline's reason in plain words: a window's end outside a run, the run's own time for the history inside one (the data
    # sync's -DeadlineUtc); and where a stopped collection goes on
    $siHistDeadlineWhy = $(if ($OutsideRun) { 'the window''s time is used' } else { 'this run''s time for the finding history is used' })
    $siHistGoesOn = $(if ($OutsideRun) { 'the next window goes on from there' } elseif ($Part -eq 'newest') { 'it is read from its stored rows until it goes on from there, in idle time or on the next run' } else { 'it is read from its stored rows until it goes on from there on the next run' })
    $siHistWhat = $(if ($OutsideRun) { 'migration -- ' } else { '' })
    # 3.1.65 THE MEASURED PACE (in a run only, and only with -Part newest: a deadline set, never -OutsideRun -- the idle window
    # keeps its own end and carries what the run leaves; with -Part all the run is the ONLY writer of the history, so it works
    # to the plain deadline exactly as before -- a pace stop there would only make less progress per run): after every
    # write / compare range its mark and time (the range loops' -OnRange); before the next range the stop question asks whether
    # the collection can still finish before the deadline at that pace (Test-SIDataHistoryPaceShort) -- if not, it stops NOW,
    # the same stop as at the deadline (the stored rows shown, nothing unverified served, it goes on from its mark), instead of
    # holding the run until the deadline. The clock is the real one (the contract's Clock: tests only).
    $siHistNow = { if ($script:SIDataHistory.Clock) { ([datetime](& $script:SIDataHistory.Clock)).ToUniversalTime() } else { [datetime]::UtcNow } }
    $siHistPace = [pscustomobject]@{ On = (-not $OutsideRun -and $null -ne $deadline -and $Part -eq 'newest'); Key = ''; Hi = 0L
                                     DeadlineAt = $(if ($null -ne $deadline) { $deadline.Ticks / 1e7 } else { 0.0 })
                                     At = (New-Object System.Collections.Generic.List[double]); Pos = (New-Object System.Collections.Generic.List[long]) }
    $siHistPaceWhy = 'this run''s time for the finding history would not be enough at the measured pace'
    $siHistPaceSee = {
        param([string]$What, $Mark)
        if (-not $siHistPace.On -or $null -eq $Mark) { return }
        $m = [long]$Mark; $key = '{0}|{1}' -f $siHistProg.Nth, $What
        # a new collection, a new pass (write -> compare, a sample's full rewrite): the measurement starts again
        if ($siHistPace.Key -ne $key -or ($siHistPace.Pos.Count -and $m -le $siHistPace.Pos[$siHistPace.Pos.Count - 1])) { $siHistPace.Key = $key; $siHistPace.At.Clear(); $siHistPace.Pos.Clear() }
        $siHistPace.At.Add((& $siHistNow).Ticks / 1e7); $siHistPace.Pos.Add($m)
        while ($siHistPace.At.Count -gt ([int]$script:SIDataHistory.PaceRanges + 1)) { $siHistPace.At.RemoveAt(0); $siHistPace.Pos.RemoveAt(0) }
    }
    $stopNow = {
        if ($siHistStop.Why) { return $siHistStop.Why }
        # moved on purpose 2026-12-01 (3.1.65): the clock is $siHistNow (the real UTC time; a test's clock in the contract)
        if ($null -ne $deadline -and (& $siHistNow) -ge $deadline) { $siHistStop.Why = $siHistDeadlineWhy; return $siHistStop.Why }
        if ($siHistPace.On -and $siHistPace.At.Count) {
            $pShort = $false
            try { $pShort = Test-SIDataHistoryPaceShort -At $siHistPace.At.ToArray() -Pos $siHistPace.Pos.ToArray() -Now ((& $siHistNow).Ticks / 1e7) -Hi $siHistPace.Hi -DeadlineAt $siHistPace.DeadlineAt } catch { $pShort = $false }
            if ($pShort) { $siHistStop.Why = $siHistPaceWhy; return $siHistStop.Why }
        }
        if ($histOuter) { $w = ''; try { $w = [string](& $histOuter) } catch { $w = 'whether to stop could not be read' }; if ($w) { $siHistStop.Why = $w; return $w } }
        if ($histOutside -and ([datetime]::UtcNow - $siHistStop.LockAt).TotalSeconds -ge $script:SIDataHistory.StopEverySeconds) {
            $siHistStop.LockAt = [datetime]::UtcNow
            if (Test-SIDataHistoryRunHoldsLock -Invoke $histInvoke) { $siHistStop.Why = 'a pipeline run holds the install''s lock'; return $siHistStop.Why }
        }
        ''
    }
    try {
        if ($OutsideRun) {
            $w0 = & $stopNow
            if ($w0) { & $say 'INFO' ("history     : the migration of the finding history waits -- {0}; nothing was written" -f $w0); $res.Status = 'waiting'; $res.Lines = $lines.ToArray(); return [pscustomobject]$res }
        }
        # #1481 the one switch, once: on = the sample compare; off (or the switch's code not there) = the full compare, as before
        $om = $OneModel
        if ($null -eq $om) { $om = Resolve-SIDataHistoryOneModel -Invoke $Invoke }
        # 3.1.66 the full compare only when asked for; the sample (#1481) is part of the full compare only
        # (owner 2026-12-01 ~05:10Z "we run daily so idle runs for datachecks give nothing": the idle window -- -OutsideRun -- never
        # takes the job value; there only an explicit -FullCompare asks for it. A reconciliation that differs never starts it either)
        $siHistFull = $(if ($null -ne $FullCompare) { Test-SIDataHistoryFullCompare -Value $FullCompare } elseif ($OutsideRun) { $false } else { Test-SIDataHistoryFullCompare })
        $siHistCheck = $(if ($siHistFull) { 'compared row for row with the stored rows' } else { 'reconciled with the stored rows (counts and content checksums)' })
        $siHistOne = $siHistFull -and ($null -ne $om -and [bool]$om.On -and [bool](Get-Command -Name Get-SIDataChangedSetSampleSql -ErrorAction SilentlyContinue) -and [bool](Get-Command -Name Get-SIDataChangedSetNextRollSlot -ErrorAction SilentlyContinue))
        $cols = Read-SIDataHistoryColumns -Invoke $Invoke
        if ($cols.Missing.Count) {
            & $say 'WARN' ("history     : the finding history waits for the next update -- {0} column(s) of the findings are not in the history table yet; the stored rows serve as before" -f $cols.Missing.Count)
            $res.Status = 'no-schema'; $res.Lines = $lines.ToArray(); return [pscustomobject]$res
        }
        if ($Days -lt 0) { $Days = Read-SIDataHistoryDays -Invoke $Invoke }
        # speed lane D2 (-Part newest): the collections this call does in full -- the newest kept collection and its change-set pair
        # (What changed's previous collection); $null = every collection (-Part all, and always outside a run)
        $siHistKeep = $null
        $siHistDeferred = New-Object 'System.Collections.Generic.HashSet[long]'
        # 3.1.67 HIST-NEWEST-1 (owner 2026-12-01, RUN-WEIGHT-1): the NEWEST kept complete collection (-1 = none) -- the run writes and
        # checks it only; the change-set pair (P) is READ for the change set when its history is current, never written or compared
        $siHistNewestId = -1L; $siHistPairId = -1L
        foreach ($kr in @(@(& $Invoke (Get-SIDataHistoryNewestPairSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $kv = Get-SIDataChangedSetRowValue $kr 'N'; if ($null -ne $kv -and -not ($kv -is [System.DBNull])) { $siHistNewestId = [long]$kv }
            $kp = Get-SIDataChangedSetRowValue $kr 'P'; if ($null -ne $kp -and -not ($kp -is [System.DBNull])) { $siHistPairId = [long]$kp }
        }
        if ($Part -eq 'newest' -and -not $OutsideRun) {
            $siHistKeep = New-Object 'System.Collections.Generic.HashSet[long]'
            if ($siHistNewestId -ge 0) { [void]$siHistKeep.Add($siHistNewestId) }
        }
        # 3.1.67 HIST-NEWEST-1 (owner 2026-12-01 "all incomplete must go"): every incomplete history but the newest kept collection's
        # is RETIRED first -- never filled, never written again (in the run or in idle time); one INFO line per collection
        $siHistRetired = @(Set-SIDataHistoryIncompleteRetired -Invoke $Invoke -Set $cols.Set -Before $cols.SetBefore -Log $siSay -Skip $siHistPairId)
        $res.Retired = $siHistRetired.Count
        # review B3: a collection whose members were written before this release's page keys gets them FILLED IN PLACE from its
        # states (exactly what a full rewrite writes -- SIv3-FindingHistoryScale 'review B3'), and its column set moves on: no
        # full rewrite. Review A (5f27fe6f8): BOUNDED like the migration -- the data sync gives it FillBudgetSeconds a run, a window
        # its own stop question; a collection not reached (or cut mid-way: filled again from its start, the fill only sets each copy
        # to its state's value) waits for the next run UNSERVED and is neither written again nor compared until it is filled (the
        # step and the serving step leave it alone); one line says the progress. A fill that FAILS for one collection never stops
        # the step: a warning naming it, the collection unserved and marked so the step writes it again in full, the others go on.
        $siFillWaits = New-Object 'System.Collections.Generic.HashSet[long]'
        if (@($cols.KeysAdded).Count -and $cols.SetBefore -ne $cols.Set) {
            # 3.1.67 HIST-NEWEST-1: only a KEPT complete collection's history is filled (a collection no longer kept leaves the
            # history with its rows; nothing frozen is filled), never one retired as incomplete. (review B nit 2's "written again in
            # full" for an older column set is gone: such a history is retired above -- Set-SIDataHistoryIncompleteRetired)
            $toFill = @(@(& $Invoke "SET NOCOUNT ON; SELECT h.CollectionId, c.CollectionTime FROM sidata.HistoryRun AS h JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId WHERE h.ColumnSet = @S AND h.State <> N'retired' AND c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL ORDER BY h.CollectionId DESC;" @{ S = $cols.SetBefore } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            $fillClock = [Diagnostics.Stopwatch]::StartNew(); $fillDone = 0; $fillMembers = 0L
            # (the step's stop question under a name of its own: inside the fill, "$StopNow" is the fill's own parameter -- this block)
            $siHistFillOuterStop = $stopNow; $siHistFillOutside = [bool]$OutsideRun
            $fillStop = {
                if ($siHistFillOutside) { $w = & $siHistFillOuterStop; if ($w) { return $w } }
                if ($fillClock.Elapsed.TotalSeconds -ge [double]$script:SIDataHistory.FillBudgetSeconds) { return ('this run''s {0:N0} s for the new page columns are used' -f [double]$script:SIDataHistory.FillBudgetSeconds) }
                ''
            }
            $fillWhy = ''
            foreach ($tf in $toFill) {
                $tc = [long](Get-SIDataChangedSetRowValue $tf 'CollectionId'); $tw = Get-SIDataChangedSetRowValue $tf 'CollectionTime'
                $twText = $(if ($tw -is [datetime]) { $tw.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { [string]$tc })
                # speed lane D2 (-Part newest): an older kept collection is filled in idle time (read from its stored rows until then
                # -- the step and the serving step leave it alone, as a collection waiting for its fill). 3.1.67 HIST-NEWEST-1: never
                # a frozen one any more (only kept collections are listed above), so the run fills the NEWEST collection only
                if ($null -ne $siHistKeep -and -not $siHistKeep.Contains($tc)) { [void]$siFillWaits.Add($tc); [void]$siHistDeferred.Add($tc); continue }
                if (-not $fillWhy) { $fillWhy = [string](& $fillStop) }
                if ($fillWhy) { [void]$siFillWaits.Add($tc); continue }
                try {
                    $f = Invoke-SIDataHistoryPageKeyFill -Invoke $Invoke -CollectionId $tc -Columns @($cols.KeysAdded) -FirstSize $FirstSize -StopNow $fillStop
                    if ($f.Stopped) { $fillWhy = [string]$f.Stopped; [void]$siFillWaits.Add($tc); continue }
                    # review B (b6736c997) nit 1: the fill was good -- only the column set's move can fail now: tried again once, else the
                    # collection goes back to waiting (filled again next run, the same values); never written again in full for it
                    $moved = $false
                    foreach ($try in 1, 2) {
                        try { $null = & $Invoke 'SET NOCOUNT ON; UPDATE sidata.HistoryRun SET ColumnSet = @New WHERE CollectionId = CONVERT(int, @C) AND ColumnSet = @S;' @{ C = [string]$tc; New = $cols.Set; S = $cols.SetBefore } 'nonquery'; $moved = $true; break } catch { $moveErr = Get-SIDataChangedSetSafeError $_ }
                    }
                    if (-not $moved) {
                        [void]$siFillWaits.Add($tc)
                        & $say 'WARN' ("history     : the collection of {0}: its new page column(s) were filled but could not be marked so ({1}) -- it waits, not read from its history, and is filled again next run" -f $twText, $moveErr)
                        continue
                    }
                    # review A (b6736c997) S1: a FROZEN collection (its stored rows gone, its history what was published) cannot be compared
                    # with its stored rows again -- once verified and filled exactly from its states, it is read from its history again
                    $null = & $Invoke "SET NOCOUNT ON; IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = CONVERT(int, @C)) EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 1, ServedAt = SYSUTCDATETIME() WHERE CollectionId = CONVERT(int, @C) AND State = N''verified''', N'@C nvarchar(20)', @C = @C;" @{ C = [string]$tc } 'nonquery'
                    $fillDone++; $fillMembers += [long]$f.Members
                } catch {
                    # never the step's end, the others go on. A collection that still has its stored rows is written again in full (its
                    # column set is neither the one before nor this one); a FROZEN one (review A b6736c997 S1: never written again) waits,
                    # unserved, and its fill is tried again next run
                    $fe = Get-SIDataChangedSetSafeError $_
                    $frozen = $false
                    try { $frozen = ([long](& $Invoke 'SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @C);' @{ C = [string]$tc } 'scalar') -eq 0) } catch { $frozen = $true }
                    if ($frozen) {
                        [void]$siFillWaits.Add($tc)
                        try { $null = & $Invoke "SET NOCOUNT ON; IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE CollectionId = CONVERT(int, @C)', N'@C nvarchar(20)', @C = @C;" @{ C = [string]$tc } 'nonquery' } catch { }
                        & $say 'WARN' ("history     : the collection of {0}: its new page column(s) could not be filled ({1}) -- it keeps only its history, so it waits, not read from its history, and its fill is tried again next run" -f $twText, $fe)
                    } elseif ($tc -ne $siHistNewestId) {
                        # 3.1.67 HIST-NEWEST-1: an OLDER collection whose fill failed is never written again -- its history is retired
                        # (never served; its stored rows serve while it is kept; its members leave in IDLE TIME -- the idle retire, after
                        # the readers' wait -- never in a run)
                        try { $null = & $Invoke "SET NOCOUNT ON; IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE CollectionId = CONVERT(int, @C)', N'@C nvarchar(20)', @C = @C; UPDATE sidata.HistoryRun SET State = N'retired', Diff = N'retired as incomplete: fill-failed' WHERE CollectionId = CONVERT(int, @C);" @{ C = [string]$tc } 'nonquery' } catch { }
                        $res.Retired++
                        & $say 'INFO' ("history     : the collection of {0}: its new page column(s) could not be filled ({1}) -- its history is incomplete, so it is retired, never filled or written again (its stored rows serve while it is kept)" -f $twText, $fe)
                    } else {
                        try { $null = & $Invoke "SET NOCOUNT ON; UPDATE sidata.HistoryRun SET ColumnSet = N'fill-failed' WHERE CollectionId = CONVERT(int, @C) AND ColumnSet = @S; IF COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL EXEC sys.sp_executesql N'UPDATE sidata.HistoryRun SET Serves = 0 WHERE CollectionId = CONVERT(int, @C)', N'@C nvarchar(20)', @C = @C;" @{ C = [string]$tc; S = $cols.SetBefore } 'nonquery' } catch { }
                        & $say 'WARN' ("history     : the collection of {0}: its new page column(s) could not be filled ({1}) -- it is not read from its history, and its history is written again in full" -f $twText, $fe)
                    }
                }
            }
            $fillLater = $siFillWaits.Count - $siHistDeferred.Count
            if ($toFill.Count) { & $say 'INFO' ("history     : the {0} page column(s) this release added: {1} of {2} collection(s) filled in place ({3:N0} member(s), {4:N1} s){5}{6}" -f @($cols.KeysAdded).Count, $fillDone, $toFill.Count, $fillMembers, $fillClock.Elapsed.TotalSeconds, $(if ($fillLater -gt 0) { ('; {0} wait for the next run, not read from their history until then ({1})' -f $fillLater, $fillWhy) } elseif ($siHistDeferred.Count) { '' } else { ' -- no collection is written again' }), $(if ($siHistDeferred.Count) { ('; {0} older collection(s) are filled in idle time, read from their stored rows until then' -f $siHistDeferred.Count) } else { '' })) }
            # review A (b6736c997) N2: the collections waiting for their fill, on their own in the step's result (the run report reads it)
            $res.Waiting = $siFillWaits.Count - $siHistDeferred.Count
        }
        $have = Get-SIDataHistoryStampColumns -Invoke $Invoke
        # #1477 the history an earlier step left UNFINISHED of a collection no longer kept is never resumed (the pending list holds
        # only kept collections; a 'writing' row of one no longer kept never holds the clean-up back: Get-SIDataHistoryPendingWritingSql).
        # 3.1.67 HIST-NEWEST-1 (review A of b72886b42, H3): it leaves with the IDLE RETIRE below -- bounded, yielding -- never in a
        # run (the run deletes no history of another collection) and never in the updater (-NoRetire).
        # 3.1.67 HIST-NEWEST-1 (owner "how can we start cleanup that runs all night"): IDLE TIME retires every history beyond the
        # kept collections and every incomplete one FIRST, continuously, until the window ends or a run starts (resumed next pass)
        if ($OutsideRun -and -not $NoRetire) {
            $ir = Invoke-SIDataHistoryIdleRetire -Invoke $Invoke -StopNow $stopNow -Log $siSay -Days $(if ($Days -gt 0) { $Days } else { 0 }) -DeadlineUtc $deadline -NoOrphanWalk
            $res.RetireLeft = [int]$ir.Left
            if ($ir.Stopped) { $res.Status = 'progress'; $res.Lines = $lines.ToArray(); $res.Differing = $differing.ToArray(); return [pscustomobject]$res }
        }
        # #1477 a bounded window (the update's step, the index build job: a time limit on every statement) starts its first range
        # small and grows it by the time target (at most double a range), never at the run's first size
        if ($OutsideRun) { $FirstSize = [Math]::Max(1L, [Math]::Min($FirstSize, [long]$script:SIDataHistory.WindowFirstSize)) }
        $pending = @(@(& $Invoke (Get-SIDataHistoryPendingSql -Have $have -NewestOnly:($null -ne $siHistKeep)) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        # 3.1.67 HIST-NEWEST-1 (review B M1): with -Part newest the run reads the newest collection only -- the older ones that idle time
        # writes are known by their marks alone (Get-SIDataHistoryOlderNotCurrentSql: one row per kept collection, nothing counted)
        if ($null -ne $siHistKeep) {
            foreach ($oc in @(@(& $Invoke (Get-SIDataHistoryOlderNotCurrentSql -Have $have) @{ Set = $cols.Set } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) { [void]$siHistDeferred.Add([long](Get-SIDataChangedSetRowValue $oc 'CollectionId')) }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $i = 0; $stopped = ''
        # #1445 THE PROGRESS RECORD (-OnProgress: param($phase, $done, $total); the data sync writes it to the step's progress record,
        # Operations > Jobs): which collection of how many, writing or comparing, the ranges and the findings done -- at the start
        # and end of each sub-step and at most every 15 s between. Measurement only: it never touches the history, never throws.
        # Plain blocks (no closures): called from the range loops below, they find the step's variables by scope.
        $siHistProg = [pscustomobject]@{ At = [datetime]::MinValue; Key = ''; Nth = 0; All = $pending.Count; Total = 0L; R = 0L; LogAt = [datetime]::UtcNow }
        $siHistTell = {
            param([string]$What, [long]$Ranges, [long]$Done, [bool]$Now)
            # #1524 a plain line in the run's log at most every 3 minutes while a collection is written or compared (counts only)
            if ($What -in 'writing', 'comparing' -and ([datetime]::UtcNow - $siHistProg.LogAt).TotalSeconds -ge 180) {
                $siHistProg.LogAt = [datetime]::UtcNow
                try { & $Log 'INFO' ('history     : collection {0} of {1} -- {2}, {3:N0} of {4:N0} finding(s)' -f $siHistProg.Nth, $siHistProg.All, $What, $Done, $siHistProg.Total) } catch { }
            }
            if (-not $OnProgress) { return }
            $siHistProg.R = $Ranges
            try {
                $key = '{0}|{1}' -f $siHistProg.Nth, $What
                if (-not $Now -and $siHistProg.Key -eq $key -and ([datetime]::UtcNow - $siHistProg.At).TotalSeconds -lt 15) { return }
                $siHistProg.Key = $key; $siHistProg.At = [datetime]::UtcNow
                $txt = 'finding history: collection {0} of {1} -- {2}, {3:N0} range(s), {4:N0} of {5:N0} finding(s)' -f $siHistProg.Nth, $siHistProg.All, $What, $Ranges, $Done, $siHistProg.Total
                $null = & $OnProgress $txt $Done $siHistProg.Total
            } catch { }
        }
        # (3.1.65: and the range's mark to the measured pace, $siHistPaceSee)
        $siHistOnWrite = { param($r, $d, $at) & $siHistTell 'writing' $r $d $false; try { & $siHistPaceSee 'writing' $at } catch { } }
        $siHistOnVerify = { param($r, $d, $at) & $siHistTell 'comparing' $r $d $false; try { & $siHistPaceSee 'comparing' $at } catch { } }
        foreach ($p in $pending) {
            $i++
            $siHistProg.Nth = $i
            $cid = [long](Get-SIDataChangedSetRowValue $p 'CollectionId'); $when = Get-SIDataChangedSetRowValue $p 'CollectionTime'
            # review A (5f27fe6f8): a collection waiting for its new page columns is neither written again nor compared until filled
            if ($siFillWaits.Contains($cid)) { $res.Collections++; continue }
            $whenText = if ($when -is [datetime]) { $when.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { [string]$when }
            $newest = ($i -eq $pending.Count)
            $state = [string](Get-SIDataChangedSetRowValue $p 'State')
            # binary values in plain assignments only: a function's output unrolls a byte[] into object[]
            if ($p -is [System.Collections.IDictionary]) { $stampNow = $p['Stamp']; $stampWas = $p['StampHash'] } else { $stampNow = $p.Stamp; $stampWas = $p.StampHash }
            $current = ($state -in 'written', 'verified') -and ((ConvertTo-SIDataHistoryBytes $stampNow) -eq (ConvertTo-SIDataHistoryBytes $stampWas)) -and ([string](Get-SIDataChangedSetRowValue $p 'ColumnSet') -eq $cols.Set)
            $res.Collections++
            # 3.1.67 HIST-NEWEST-1: a history retired as incomplete is never written again (its stored rows serve while it is kept);
            # only the NEWEST collection is written afresh (a newest one can only carry the mark when the one after it left)
            if ($state -eq 'retired' -and -not $newest) { continue }
            # (and a fill that failed is never followed by a full rewrite of an older collection either -- it is retired next step)
            if (-not $newest -and ([string](Get-SIDataChangedSetRowValue $p 'ColumnSet')).Trim() -eq 'fill-failed') { continue }
            $n = [long](Get-SIDataChangedSetRowValue $p 'N'); $hm = [long](Get-SIDataChangedSetRowValue $p 'HM')
            # FROZEN (decision 4): the stored rows are gone, the history holds it -- it is what was published, never written again
            if ($n -eq 0 -and $hm -gt 0) { $res.Frozen++; continue }
            # #1359 a verified collection whose checks from the change set are not all recorded (a bounded window wrote and
            # verified it, or a check could not finish) gets ONLY those checks -- in the data sync, never in a bounded window
            $checksOnly = $false
            if ($current -and $state -eq 'verified') {
                if ($OutsideRun -or -not $ChangeSetChecks -or [string](Get-SIDataChangedSetRowValue $p 'Checked') -eq '1') { continue }
                $checksOnly = $true
            }
            # speed lane D2 (-Part newest): an older collection that must be written (or whose write / compare goes on) is left to the
            # idle window -- it is read from its stored rows until it is written and compared again, as any collection not yet verified
            # 3.1.67 HIST-NEWEST-1 (RUN-WEIGHT-1): no exception any more for an older collection's change-set checks -- nothing of an
            # older collection is written, compared or checked in the run
            if ($null -ne $siHistKeep -and -not $siHistKeep.Contains($cid)) { [void]$siHistDeferred.Add($cid); continue }
            if (-not $OutsideRun -and -not $newest -and $clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { & $say 'INFO' ("history     : the older collections' history follows on the next run(s) (from the collection of {0})" -f $whenText); break }
            if ($OutsideRun) { $w1 = & $stopNow; if ($w1) { $stopped = $w1; & $say 'INFO' ("history     : migration -- stopped before the collection of {0} ({1}); the next window goes on" -f $whenText, $w1); break } }
            $lo = Get-SIDataChangedSetRowValue $p 'Lo'; $hi = Get-SIDataChangedSetRowValue $p 'Hi'
            # (the measured pace starts again with every collection: never judged by another collection's ranges)
            $siHistPace.Hi = $(if ($null -ne $hi -and -not ($hi -is [System.DBNull])) { [long]$hi } else { 0L }); $siHistPace.Key = ''; $siHistPace.At.Clear(); $siHistPace.Pos.Clear()
            $stopArg = $(if ($OutsideRun -or $null -ne $deadline -or $ShouldStop) { $stopNow } else { $null })
            try {
              if (-not $checksOnly) {
                $resumeVerify = $current -and $state -eq 'written' -and $null -ne (Get-SIDataChangedSetRowValue $p 'VerifyUpto')
                if (-not $current) {
                    $resume = ($state -eq 'writing') -and ((ConvertTo-SIDataHistoryBytes $stampNow) -eq (ConvertTo-SIDataHistoryBytes $stampWas)) -and ([string](Get-SIDataChangedSetRowValue $p 'ColumnSet') -eq $cols.Set)
                    $upto = 0L; $had = 0L
                    if ($resume) {
                        $u = Get-SIDataChangedSetRowValue $p 'UptoFindingId'; if ($null -ne $u) { $upto = [long]$u }
                        # #1477 a write that could not finish goes on from its mark -- and says so
                        $had = [long](& $Invoke 'SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = CONVERT(int, @C);' @{ C = [string]$cid } 'scalar')
                        & $say 'INFO' ("history     : the collection of {0}: its history goes on from where an earlier step stopped ({1:N0} of {2:N0} finding(s) written)" -f $whenText, $had, $n)
                    }
                    else { Reset-SIDataHistoryCollection -Invoke $Invoke -CollectionId $cid -Stamp $stampNow -ColumnSet $cols.Set -Lo $lo; if ($null -ne $lo -and -not ($lo -is [System.DBNull])) { $upto = [long]$lo - 1 } }
                    $siHistProg.Total = $n; & $siHistTell 'writing' 0 $had $true
                    $w = Invoke-SIDataHistoryWrite -Invoke $Invoke -CollectionId $cid -Columns $cols -Lo $lo -Hi $hi -Findings $n -Upto $upto -FirstSize $FirstSize -Log $Log -StopNow $stopArg -OnRange $siHistOnWrite -DoneBefore $had
                    if ($w.Stopped) {
                        $stopped = [string]$w.Stopped
                        $done = [long](& $Invoke 'SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = CONVERT(int, @C);' @{ C = [string]$cid } 'scalar')
                        & $say 'INFO' ("history     : {5}the collection of {0}: {1:N0} of {2:N0} finding(s) written ({3} %), stopped ({4}); {6}" -f $whenText, $done, $n, $(if ($n -gt 0) { [Math]::Floor(100.0 * $done / $n) } else { 100 }), $stopped, $siHistWhat, $siHistGoesOn)
                        if (-not $OutsideRun -and -not $newest) { $res.Behind = $whenText }
                        break
                    }
                    $res.Written++
                    $prev = & $Invoke (Get-SIDataHistoryPrevSql) @{ CollectionId = [string]$cid } 'scalar'
                    $dl = $null
                    if ($null -ne $prev -and -not ($prev -is [System.DBNull])) { $dl = @(@(& $Invoke (Get-SIDataHistoryDeltaSql) @{ CollectionId = [string]$cid; Prev = [string]$prev } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
                    # 3.1.67 HIST-NEWEST-1: an older collection written AFTER a newer one (the run writes the newest only; idle time writes
                    # the older ones) -- the newer one's change set against it is worked out again (review B1's rule: never a change set
                    # naming replaced states)
                    $nx = & $Invoke 'SET NOCOUNT ON; SELECT TOP (1) h.CollectionId FROM sidata.HistoryRun AS h WHERE h.PrevCollectionId = CONVERT(int, @C) AND h.CollectionId <> CONVERT(int, @C) ORDER BY h.CollectionId;' @{ C = [string]$cid } 'scalar'
                    if ($null -ne $nx -and -not ($nx -is [System.DBNull])) { $null = @(& $Invoke (Get-SIDataHistoryDeltaSql) @{ CollectionId = [string]$nx; Prev = [string]$cid } 'reader') }
                    & $say 'INFO' ("history     : the collection of {0}: {1:N0} finding(s), {2:N0} new state(s){3}{4}" -f $whenText, $w.Members, $w.NewStates, $(if ($resume) { ' (resumed)' } else { '' }), $(if ($dl) { (', {0:N0} opened / {1:N0} closed against the collection before it' -f [long](Get-SIDataChangedSetRowValue $dl 'Opened'), [long](Get-SIDataChangedSetRowValue $dl 'Closed')) } else { '' }))
                }
                $siHistProg.Total = $n; & $siHistTell 'comparing' 0 0 $true
                # #1481 SI_Data_OneModel on: only the sampled CIs are compared -- this collection's rolling part (the one after the
                # part of the newest earlier collection, so every CI is compared in full within 7 collections) and 10 % of the CIs
                $smp = $null
                if ($siHistOne) {
                    $ls = & $Invoke 'SET NOCOUNT ON; IF COL_LENGTH(N''sidata.HistoryRun'', N''RollSlot'') IS NOT NULL EXEC sys.sp_executesql N''SELECT TOP (1) RollSlot FROM sidata.HistoryRun WHERE CollectionId < CONVERT(int, @C) AND RollSlot IS NOT NULL ORDER BY CollectionId DESC'', N''@C nvarchar(20)'', @C = @C;' @{ C = [string]$cid } 'scalar'
                    $smp = @{ Seed = [int]($cid % 2147483647); Pct = [int](Get-SIDataChangedSetContract).SamplePercent; Slot = (Get-SIDataChangedSetNextRollSlot -Last $ls) }
                }
                $v = Invoke-SIDataHistoryVerify -Invoke $Invoke -CollectionId $cid -Columns $cols -Lo $lo -Hi $hi -FirstSize $FirstSize -Log $Log -StopNow $stopArg -Resume:$resumeVerify -OnRange $siHistOnVerify -Sample $smp -Reconcile:(-not $siHistFull)
                if ($smp -and -not $v.Stopped -and $v.Differences -gt 0) {
                    # a difference in the sample: the collection's history is written again IN FULL and compared IN FULL, in this
                    # step, before anything is published from it -- and it stays a warning (the fix request), whatever the full compare finds
                    $differing.Add([pscustomobject]@{ When = $whenText; Reader = 'the collection (sample)'; Differences = $v.Differences; Detail = $v.Detail })
                    & $say 'WARN' ("history     : the collection of {0}: the compare of its sampled CIs (part {1} of 7 and {2} %) found {3:N0} difference(s) -- its history is written again in full and compared in full now" -f $whenText, $smp.Slot, $smp.Pct, $v.Differences)
                    Reset-SIDataHistoryCollection -Invoke $Invoke -CollectionId $cid -Stamp $stampNow -ColumnSet $cols.Set -Lo $lo
                    $u2 = $(if ($null -ne $lo -and -not ($lo -is [System.DBNull])) { [long]$lo - 1 } else { 0L })
                    $w2 = Invoke-SIDataHistoryWrite -Invoke $Invoke -CollectionId $cid -Columns $cols -Lo $lo -Hi $hi -Findings $n -Upto $u2 -FirstSize $FirstSize -Log $Log -StopNow $stopArg -OnRange $siHistOnWrite
                    if ($w2.Stopped) { $v = [pscustomobject]@{ Rows = 0L; Differences = $v.Differences; Detail = $v.Detail; Stopped = [string]$w2.Stopped; Checksum = ''; Upto = $u2 } }
                    else {
                        # its own change set AND the next collection's against it (review B1)
                        $null = Update-SIDataHistoryDeltasAround -Invoke $Invoke -CollectionId ([string]$cid)
                        $v = Invoke-SIDataHistoryVerify -Invoke $Invoke -CollectionId $cid -Columns $cols -Lo $lo -Hi $hi -FirstSize $FirstSize -Log $Log -StopNow $stopArg -OnRange $siHistOnVerify
                    }
                }
                if (-not $v.Stopped) { & $siHistTell 'compared' $siHistProg.R ([long]$v.Rows) $true }
                if ($v.Stopped) {
                    $stopped = [string]$v.Stopped
                    & $say 'INFO' ("history     : {5}the collection of {0}: written, {1:N0} of {2:N0} finding(s) compared ({3} %), stopped ({4}); {6}" -f $whenText, $v.Rows, $n, $(if ($n -gt 0) { [Math]::Floor(100.0 * $v.Rows / $n) } else { 100 }), $stopped, $siHistWhat, $siHistGoesOn)
                    if (-not $OutsideRun -and -not $newest) { $res.Behind = $whenText }
                    break
                }
                if ($v.Differences -gt 0) { $differing.Add([pscustomobject]@{ When = $whenText; Reader = $(if ($siHistFull) { 'the collection' } else { 'the collection (reconciliation)' }); Differences = $v.Differences; Detail = $v.Detail }) }
                else { $res.Verified++ }
                $vText = $(if ($v.Differences -gt 0) { ('{0:N0} difference(s)' -f $v.Differences) } elseif ($siHistFull) { 'the same, checksum equal on both sides' } else { 'the same, counts and checksums equal on both sides' })
              } else {
                $v = [pscustomobject]@{ Differences = 0L }
                $vText = 'the same (compared before)'
              }
                # #1359 a bounded window (the update's step, the index build job) writes and compares row for row in ranges only:
                # the checks from the change set are each ONE statement over the whole collection (the summary groups compute
                # every group a changed finding stands in again), so they are never started under a window's statement limit
                # -- the next data sync makes them (no statement limit there). Before, the update's 120 s limit stopped the
                # summary groups' check of a large collection and the collection's history ended 'failed'.
                if ($OutsideRun) {
                    & $say $(if ($v.Differences -gt 0) { 'WARN' } else { 'OK' }) ("history     : migration -- the collection of {0} {2}: {1}; the checks from the change set follow in the next data sync" -f $whenText, $vText, $siHistCheck)
                    continue
                }
                # 3.1.66 the checks from the change set are on demand only (-ChangeSetChecks): the reconciliation (the full compare when asked for) is the outcome
                if (-not $ChangeSetChecks) {
                    & $say $(if ($v.Differences -gt 0) { 'WARN' } else { 'OK' }) ("history     : the collection of {0} {2}: {1}" -f $whenText, $vText, $siHistCheck)
                    $res.Differences += [Math]::Max(0L, [long]$v.Differences)
                    continue
                }
                # speed lane D2 (-Part newest): the change-set checks only against a pair that is current -- a pair left to the idle
                # window is checked against once it is written again (a later data sync: the collection's checks are then pending)
                if ($null -ne $siHistKeep -and $siHistDeferred.Count) {
                    $pp = & $Invoke (Get-SIDataHistoryPairSql) @{ CollectionId = [string]$cid } 'scalar'
                    if ($null -ne $pp -and -not ($pp -is [System.DBNull]) -and $siHistDeferred.Contains([long]$pp)) {
                        & $say $(if ($v.Differences -gt 0) { 'WARN' } else { 'OK' }) ("history     : the collection of {0} {2}: {1}; the checks from the change set follow in a later data sync, once the collection before it is written again in idle time" -f $whenText, $vText, $siHistCheck)
                        $res.Differences += [Math]::Max(0L, [long]$v.Differences)
                        continue
                    }
                }
                $ck = Invoke-SIDataHistoryChecks -Invoke $Invoke -CollectionId $cid -RefreshDelta:$checksOnly -Log $Log
                $ch = $ck.Changes; $sg = $ck.SummaryGroups; $kf = $ck.KeyFigures
                if ($ch.Differences -gt 0) { $differing.Add([pscustomobject]@{ When = $whenText; Reader = 'what changed'; Differences = $ch.Differences; Detail = $ch.Detail }) }
                if ($sg.Differences -gt 0) { $differing.Add([pscustomobject]@{ When = $whenText; Reader = 'the summary groups'; Differences = $sg.Differences; Detail = $sg.Detail }) }
                if ($kf.Differences -gt 0) { $differing.Add([pscustomobject]@{ When = $whenText; Reader = 'the key figures'; Differences = $kf.Differences; Detail = $kf.Detail }) }
                $res.Differences += [Math]::Max(0L, [long]$v.Differences) + [Math]::Max(0L, [long]$ch.Differences) + [Math]::Max(0L, [long]$sg.Differences) + [Math]::Max(0L, [long]$kf.Differences)
                $sayOutcome = { param($o) switch ($o.Outcome) { 'same' { 'the same' } 'not-ready' { 'not checked (no stored build of the pair or no change set yet)' } 'no-pair' { 'nothing to check (What changed lists it against no collection)' } 'failed' { ('not finished ({0}) -- made again next run' -f $o.Detail) } default { ('{0:N0} difference(s){1}' -f $o.Differences, $(if ($o.PSObject.Properties['Rebuilt'] -and $o.Rebuilt -and $o.PSObject.Properties['After']) { (' -- built again in full, then ' + $(if ([string]$o.After.Outcome -eq 'same') { 'the same' } else { [string]$o.After.Outcome })) } else { '' })) } } }
                $warn = $v.Differences -gt 0 -or $ch.Differences -gt 0 -or $sg.Differences -gt 0 -or $kf.Differences -gt 0 -or @($ch, $sg, $kf | Where-Object { $_.Outcome -eq 'failed' }).Count -gt 0
                & $say $(if ($warn) { 'WARN' } else { 'OK' }) ("history     : the collection of {0} {11}: {1}; from the change set -- what changed (findings and CIs): {2}; the summary groups ({3:N0} group row(s) computed again, the rest carried): {4}; the key figures ({5:N0} figure(s) carried): {6} (the checks took {7:N0} s: {8:N0} / {9:N0} / {10:N0})" -f $whenText, $vText, (& $sayOutcome $ch), [long]$sg.Recomputed, (& $sayOutcome $sg), [long]$kf.Carried, (& $sayOutcome $kf), ($ck.Seconds.Changes + $ck.Seconds.SummaryGroups + $ck.Seconds.KeyFigures), $ck.Seconds.Changes, $ck.Seconds.SummaryGroups, $ck.Seconds.KeyFigures, $siHistCheck)
            } catch {
                $err = Get-SIDataChangedSetSafeError $_
                try { $null = & $Invoke "SET NOCOUNT ON; UPDATE sidata.HistoryRun SET State = CASE WHEN State = N'writing' THEN N'writing' ELSE N'failed' END, Diff = @T WHERE CollectionId = CONVERT(int, @C);" @{ C = [string]$cid; T = $err } 'nonquery' } catch { }
                throw
            }
        }
        if ($stopped) { $res.Status = 'progress' }
        # (the stop is asked before every write / compare range; the change-set checks, a sample difference's full rewrite and the
        # retention are not cut mid-way, so a step can end one statement -- or one such collection -- past its deadline: bounded)
        if ($res.Behind) { & $say 'WARN' ('history     : ' + (Get-SIDataHistoryBehindText -When $res.Behind -Part $Part)) }
        $res.Deferred = $siHistDeferred.Count
        if ($res.Deferred) { & $say 'INFO' ("history     : {0} older collection(s) are written and compared in idle time (the index build job's window, resumable) -- they are read from their stored rows until then; this run's newest collection is complete" -f $res.Deferred) }
        if ($OutsideRun) {
            $vk = [long](& $Invoke "SET NOCOUNT ON; SELECT COUNT_BIG(*) FROM sidata.HistoryRun AS h JOIN sidata.Collection AS c ON c.CollectionId = h.CollectionId WHERE h.State = N'verified' AND c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL;" @{} 'scalar')
            & $say 'INFO' ("history     : migration -- {0} of {1} kept collection(s) verified by checksum{2}" -f $vk, ($pending.Count), $(if ($stopped) { '; the rest goes on in the next window' } elseif ($vk -lt $pending.Count) { '' } else { '; nothing waits' }))
            # 3.1.68 part 2: the states no member refers to -- LAST in the window (its lowest priority), only when flagged or once in
            # 24 h, bounded by the window's stop question (Invoke-SIDataHistoryOrphanWalkIdle)
            if (-not $stopped -and -not $NoRetire) { $null = Invoke-SIDataHistoryOrphanWalkIdle -Invoke $Invoke -StopNow $stopNow -Log $siSay }
        } else {
            # 3.1.67 HIST-NEWEST-1 (review A of b72886b42, H1/H2): THE RUN DELETES NO HISTORY OF ANOTHER COLLECTION -- no retention,
            # no member removal, no walk of the states (the old paced retention, Remove-SIDataHistoryRetiredMembers and Close-SIDataHistoryLeftOver are gone (3.1.68) /
            # Remove-SIDataHistoryOrphanStates are not called here any more). It only COUNTS what is left to retire; the data sync
            # raises the idle mode's work signal for it and idle time removes it continuously (Invoke-SIDataHistoryIdleRetire)
            try { $res.RetireLeft = @(@(& $Invoke (Get-SIDataHistoryRetireWorkSql) @{ Days = [string]$Days } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }).Count } catch { $res.RetireLeft = 0 }
            if ($res.RetireLeft -gt 0) { & $say 'INFO' ("history     : {0} collection history(ies) beyond the newest + 2 (or incomplete) are retired in idle time, continuously until done -- the run does not wait for them" -f $res.RetireLeft) }
        }
    } catch {
        # the whole error stays in this process only (a test reads it; never logged, recorded or sent: it can quote a value)
        $script:SIDataHistoryLastError = $_
        $res.Status = 'failed'; $res.Error = Get-SIDataChangedSetSafeError $_
        & $say 'WARN' ("history     : the finding history was not completed this run -- {0}. The stored rows and the full builds serve as before; it goes on from where it stopped next run." -f $res.Error)
    }
    $res.Differing = $differing.ToArray()
    $res.Lines = $lines.ToArray()
    [pscustomobject]$res
}
