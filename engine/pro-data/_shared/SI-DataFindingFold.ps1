#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE MEANING RULES IN THE DATABASE (REQUIREMENTS #1364; owner 2026-11-25: "you cannot have 2 identical
    recommendations; only one ... we cannot have 2 similar tasks").

    The fold rules of the recommendation equivalence (#693: data-model/recommendation-equivalence.locked.json, match "fold" --
    e.g. Defender for Cloud's "Update <software>" on a server is evidence on that server's Defender for Endpoint CVE findings for
    that software) were applied ONLY where findings are made from SI_Finding_CL (RA-Findings.ps1 Merge-SIFindingFolds) and in
    the ServiceNow close-loop (SI-VulnLinked.ps1). The findings per CI made from the database -- the NORMAL path since #829 (the
    copy to SI_Finding_CL is off by default) -- and the remediation tasks (always built from sidata.Finding) never applied them:
    the same weakness was a second finding and a second task ("Update openssl", configuration) next to the CVE-based ones.

    HERE THE SAME RULES ARE APPLIED TO THE STORED RESULT, ONCE PER COLLECTION, before anything reads it (owner 2026-11-25, "what
    is the best way to solve this" -> the row is MOVED): an evidence finding's rows are moved OUT of sidata.Finding into
    sidata.FindingEvidence (the whole row kept, with the key of the canonical finding it is evidence on -- the FIRST canonical by
    ordinal lower-cased key, as Merge-SIFindingFolds names it -- and the rule). #693: "the evidence finding is NOT a finding of
    its own" -- so every reader of sidata.Finding (the security recommendation views and exports, key figures, summary groups,
    tasks, data out, the history ...) shows and counts ONE finding without a change of its own. What reads the evidence: the
    findings per CI (detected by + si_finding_evidence on the canonical finding), the lifecycle (the evidence finding's row is
    carried onto the canonical key as an alias, never closed as fixed), the remediation tasks (its old task closes as "task
    changed"), the data quality counts (a report's rows = its findings + its evidence rows: never fewer than the source).
    UN-FOLD: an evidence row whose fold no longer holds (its CVE findings are gone) is moved BACK as its own finding (the same
    row, the same key; a new FindingId). Idempotent: worked out again, only what changed moves.

    THE RULE IS THE TEMPLATE'S, evaluated by the engine's OWN functions (Test-SIFindingFoldSide, ConvertTo-SIFindingMatchValue)
    over the DISTINCT values of the fields it names (never per finding); SQL only joins the rows to those values by CI. A rule
    naming a field the stored findings do not carry is not applied (said once). Writes only sidata.Finding / FindingEvidence of
    that collection. Never fails the data sync. No PowerShell module. PowerShell 5.1 and 7.
#>

$script:SIFoldRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# 2026-12-04 the fold statement's own version, part of every collection's fold mark (Get-SIDataFoldRulesHash): BUMP IT whenever
# the fold's statements change what a fold writes -- every kept collection is then folded once more by the next run
$script:SIDataFoldVersion = 'fold-2'
if (-not (Get-Command -Name Test-SIFindingFoldSide -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIFoldRoot, 'data-model', 'SI-RecommendationEquivalence.ps1')) }
if (-not (Get-Command -Name Get-SIDataFullListSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIFoldRoot, '_shared', 'data-sql', 'SI-FullListSql.ps1')) }

function Get-SIDataFoldColumns {
    <# PURE. The SI fields a fold rule may read in the database -> their expression over a finding row f (bk = its own key parts). #>
    [ordered]@{
        si_finding_type     = "CASE WHEN bk.FKey LIKE N'CVE-[0-9][0-9][0-9][0-9]-%' THEN N'cve' ELSE N'recommendation' END"
        si_finding_key      = 'bk.FKey'
        si_cve              = 'f.Cve'
        si_title            = 'f.Title'
        si_report_name      = 'f.ReportName'
        si_security_domain  = 'f.SecurityDomain'
        si_category         = 'f.Category'
        si_subcategory      = 'f.Subcategory'
        si_component        = 'f.Component'
        si_affected_product = 'f.AffectedProduct'
        si_affected_vendor  = 'f.AffectedVendor'
        si_affected_version = 'f.AffectedVersion'
    }
}

function Get-SIDataFoldApplySql {
    <# PURE. A row's OWN key (before any fold): its owner and finding key, as the findings per CI make them. #>
    @'
CROSS APPLY (SELECT f.RaFindingKey AS BK) AS b
CROSS APPLY (SELECT CHARINDEX(N'|', b.BK) AS P) AS sp
CROSS APPLY (SELECT LEFT(b.BK, CASE WHEN sp.P > 1 THEN sp.P - 1 ELSE 0 END) AS Own, SUBSTRING(b.BK, sp.P + 1, 900) AS KeyPart) AS o
CROSS APPLY (SELECT LEFT(CASE WHEN LOWER(f.ConfigurationId) = o.KeyPart THEN f.ConfigurationId ELSE o.KeyPart END, 256) AS FKey) AS bk
'@
}

function Get-SIDataFoldWidth {
    <# PURE. #1403 the width a fold value is compared at: an affected list in full (max), any other value 4000 as before. #>
    param([string]$Field)
    if ($Field -like 'si_affected_*' -or $Field -like 'Affected*') { return 'max' }
    '4000'
}

function Get-SIDataFoldSourceSql {
    <# PURE. The rows a rule is worked out over, alias f: the collection's (@c) findings and its evidence rows (their stored row);
       EvidenceId is NULL for a finding. #>
    $flds = 'ConfigurationId', 'Cve', 'Title', 'ReportName', 'SecurityDomain', 'Category', 'Subcategory', 'Component', 'AffectedProduct', 'AffectedVendor', 'AffectedVersion'
    # #1403 the affected lists read in FULL (a list that fills its NVARCHAR(400) column, from the finding's document)
    $a = (@($flds | ForEach-Object {
                if ($_ -like 'Affected*') { '{0} AS {1}' -f (Get-SIDataFullListSql -Column ('f0.' + $_) -Bytes 800 -Keys ('si_affected_' + $_.Substring(8).ToLowerInvariant()), ('SI_' + $_) -Json 'f0.DetailJson'), $_ }
                else { "f0.$_" } })) -join ', '
    $b = (@($flds | ForEach-Object { if ($_ -in 'ConfigurationId', 'Title', 'ReportName') { "COALESCE(j0.$_, e0.$_)" } else { "j0.$_" } })) -join ', '
    $w = (@($flds | ForEach-Object { "$_ nvarchar($(Get-SIDataFoldWidth $_)) '$.$_'" })) -join ', '
@"
(SELECT f0.FindingId, CAST(NULL AS bigint) AS EvidenceId, f0.RaFindingKey, $a
 FROM sidata.Finding AS f0 WHERE f0.CollectionId = @c AND f0.RaFindingKey IS NOT NULL
 UNION ALL
 SELECT CAST(NULL AS bigint), e0.EvidenceId, e0.OwnKey, $b
 FROM sidata.FindingEvidence AS e0 CROSS APPLY OPENJSON(e0.RowJson) WITH ($w) AS j0 WHERE e0.CollectionId = @c) AS f
"@
}

function Get-SIDataFoldRuleFields {
    <# PURE. The SI fields one side of a rule reads: its conditions' fields and its side of the 'on' pairs (captures left out). #>
    param([Parameter(Mandatory)]$Rule, [ValidateSet('Evidence', 'Canonical')][string]$Side)
    $l = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Rule.$Side)) { $f = [string]$c.Field; if ($f -and -not $l.Contains($f)) { $l.Add($f) } }
    $caps = New-Object System.Collections.Generic.List[string]
    if ($Side -eq 'Evidence') { foreach ($c in @($Rule.Evidence)) { if ($null -ne $c.Regex) { foreach ($n in $c.Regex.GetGroupNames()) { if ($n -notmatch '^\d+$') { $caps.Add($n) } } } } }
    foreach ($p in @($Rule.On)) { $f = [string]$p.$Side; if ($f -and -not $caps.Contains($f) -and -not $l.Contains($f)) { $l.Add($f) } }
    , $l.ToArray()
}

function Get-SIDataFoldValuesSql {
    <# One rule side: the DISTINCT values of its fields over the collection's rows (@CollectionId). c0..cn = the fields in order. #>
    param([Parameter(Mandatory)][string[]]$Fields)
    $cols = Get-SIDataFoldColumns
    $sel = @(for ($i = 0; $i -lt $Fields.Count; $i++) { "CONVERT(nvarchar({2}), {0}) AS c{1}" -f $cols[$Fields[$i]], $i, (Get-SIDataFoldWidth $Fields[$i]) })
    @"
SET NOCOUNT ON;
DECLARE @c INT = CONVERT(int, @CollectionId);
SELECT DISTINCT $($sel -join ', ')
FROM $(Get-SIDataFoldSourceSql)
$(Get-SIDataFoldApplySql)
WHERE sp.P > 1;
"@
}

function ConvertTo-SIDataFoldMatches {
    <#
        PURE. One rule side over its distinct values (-Rows: c0..cn of -Fields) -> the values that meet the side, each with the
        values it is matched on (one per 'on' pair, joined by U+001F; a list field gives one per item): @( @{ V = @(c0..cn); M } ).
        The engine's own rule functions decide (Test-SIFindingFoldSide, ConvertTo-SIFindingMatchValue) -- the same as at publish.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][string[]]$Fields, [Parameter(Mandatory)]$Rule, [ValidateSet('Evidence', 'Canonical')][string]$Side)
    $out = New-Object System.Collections.Generic.List[object]
    $sep = [string][char]31
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $vals = @(for ($i = 0; $i -lt $Fields.Count; $i++) { $x = $r[('c{0}' -f $i)]; if ($x -is [System.DBNull]) { $null } else { $x } })
        $item = [ordered]@{}
        for ($i = 0; $i -lt $Fields.Count; $i++) {
            $v = $vals[$i]
            # a stored list (';'-separated) is its items, as the finding carries them
            if ($null -ne $v -and $Fields[$i] -in 'si_affected_product', 'si_affected_vendor', 'si_affected_version' -and [string]$v -match ';') { $v = @(([string]$v).Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $item[$Fields[$i]] = $v
        }
        $caps = Test-SIFindingFoldSide -Finding ([pscustomobject]$item) -Conditions @($Rule.$Side)
        if ($null -eq $caps) { continue }
        $parts = New-Object System.Collections.Generic.List[object]
        $ok = $true
        foreach ($p in @($Rule.On)) {
            $n = [string]$p.$Side
            $pv = if ($Side -eq 'Evidence' -and $caps.ContainsKey($n)) { @($caps[$n]) } else { @(Get-SIFindingFieldValues ([pscustomobject]$item) $n | ForEach-Object { ConvertTo-SIFindingMatchValue $_ }) }
            $pv = @($pv | Where-Object { $_ } | Select-Object -Unique)
            if ($pv.Count -eq 0) { $ok = $false; break }
            $parts.Add($pv)
        }
        if (-not $ok) { continue }
        # every combination of the pairs' values (one pair: its values)
        $combos = @('')
        $firstPart = $true
        foreach ($pv in $parts) {
            $combos = @(foreach ($c in $combos) { foreach ($x in $pv) { if ($firstPart) { [string]$x } else { $c + $sep + [string]$x } } })
            $firstPart = $false
        }
        if (@($Rule.On).Count -eq 0) { $combos = @('*') }
        foreach ($m in $combos) { $out.Add(@{ V = $vals; M = $m }) }
    }
    , $out.ToArray()
}

function Get-SIDataFoldCarrySql {
    <#
        PURE. #1492 A REPORT CARRIED FROM AN EARLIER COLLECTION CARRIES ITS EVIDENCE TOO. The carry (SI-DataSync.ps1, a report this
        run did not complete) copies the source collection's sidata.Finding rows only; a row the source's fold had moved into
        sidata.FindingEvidence was not carried -- the carried report held fewer of the source's rows (internal 2026-11-27: 96).
        Here, as the fold's FIRST step for collection @CollectionId -- one statement, before the rule values are read, so the
        decision sees these rows like any other evidence row of @c --, every evidence row of the source of each report @c carried
        (sidata.CollectionReportCarry) that @c holds under no key of its own (a finding or an evidence row) is copied as @c's
        evidence row (its kept row with @c's CollectionId and the source's time as CarriedFrom). The fold's decision that follows
        judges it against @c's OWN findings: still evidence (its canonical named again), or back as its own finding when its
        canonical is not in @c. Copies nothing a second time (a fold that failed after it copies nothing again and judges the
        rows on its next run). A database without the carry record: nothing. Answers the rows copied.
        (3.1.82 #1563) WRITTEN SO IT STARTS FROM THE CARRY. At a large install (620,000 findings) this copy took 3,861 s and 1.68
        billion page reads with NO carried report for the collection: its plan (Query Store 91255) read every evidence row of every
        collection (the ISJSON filter estimated at ONE row, 7,254 real) and, for each, looked for a finding of @c with that key --
        a read of the collection's whole partition per evidence row (no index holds RaFindingKey) -- before it joined the carry
        record that would have left nothing. Now: no carried report = nothing is read; else (1) the source evidence rows of the
        carried reports are staged first (#cs, the carry record first), (2) the rows @c holds under their key are found in ONE
        pass each (its evidence rows; its findings by one hash join over the collection's rows), (3) the same-finding probe
        seeks by asset per staged row. The rule (Get-SIDataFoldCarryNotHeldSql) and the rows written are the same.
    #>
    $same = "s.ReportName = c.ReportName AND s.CarriedFrom IS NULL AND ISNULL(s.ConfigurationId, N'') = ISNULL(c.ConfigurationId, N'')`n                  AND (c.ConfigurationId IS NOT NULL OR ISNULL(s.Title, N'') = ISNULL(c.Title, N''))"
    $sqlText = @'
SET NOCOUNT ON;
DECLARE @c INT = CONVERT(int, @CollectionId);
DECLARE @n INT = 0;
-- (the table's presence is asked first, on its own: a statement that names a table the database does not have is never
-- compiled -- a database without the carry record answers 0, as before)
IF OBJECT_ID(N'sidata.CollectionReportCarry') IS NOT NULL
IF EXISTS (SELECT 1 FROM sidata.CollectionReportCarry AS k0 WHERE k0.CollectionId = @c AND k0.FromCollectionId IS NOT NULL AND k0.FromCollectionId <> @c)
BEGIN
    -- (1) the source evidence rows of the reports @c carried -- the carry record first (FORCE ORDER: never the evidence first)
    -- (the asset as the probe compares it, read once per row; only a row that is JSON is staged and read)
    SELECT e.EvidenceId, e.FindingId, e.OwnKey, e.CanonicalKey, e.RuleId, e.ReportName, e.ConfigurationId, e.Title, e.Severity,
           ISNULL(e.CarriedFrom, src.CollectionTime) AS CarriedFrom, e.RowJson,
           CASE WHEN ISJSON(e.RowJson) = 1 THEN ISNULL(JSON_VALUE(e.RowJson, '$.AssetKey'), N'') END AS AssetKey
    INTO #cs
    FROM sidata.CollectionReportCarry AS k
    JOIN sidata.Collection AS src ON src.CollectionId = k.FromCollectionId
    JOIN sidata.FindingEvidence AS e ON e.CollectionId = k.FromCollectionId AND e.ReportName = k.ReportName
    WHERE k.CollectionId = @c AND k.FromCollectionId IS NOT NULL AND k.FromCollectionId <> @c AND ISJSON(e.RowJson) = 1
    OPTION (FORCE ORDER);
    -- (2) the rows @c already holds under their key: its evidence rows, its findings (one hash join over the collection's rows)
    CREATE TABLE #held (OwnKey NVARCHAR(900) COLLATE DATABASE_DEFAULT NOT NULL);
    INSERT #held (OwnKey)
    SELECT c.OwnKey FROM #cs AS c WHERE EXISTS (SELECT 1 FROM sidata.FindingEvidence AS x WHERE x.CollectionId = @c AND x.OwnKey = c.OwnKey);
    INSERT #held (OwnKey)
    SELECT DISTINCT c.OwnKey FROM #cs AS c INNER HASH JOIN sidata.Finding AS f ON f.RaFindingKey = c.OwnKey WHERE f.CollectionId = @c;
    -- (3) the copy: what @c does not hold under its key, nor as the same finding (seeks by asset)
    INSERT sidata.FindingEvidence (CollectionId, FindingId, OwnKey, CanonicalKey, RuleId, ReportName, ConfigurationId, Title, Severity, CarriedFrom, MovedAt, RowJson)
    SELECT @c, c.FindingId, c.OwnKey, c.CanonicalKey, c.RuleId, c.ReportName, c.ConfigurationId, c.Title, c.Severity, c.CarriedFrom, SYSUTCDATETIME(),
           JSON_MODIFY(JSON_MODIFY(c.RowJson, '$.CollectionId', @c), '$.CarriedFrom', CONVERT(nvarchar(30), c.CarriedFrom, 126))
    FROM #cs AS c
    WHERE NOT EXISTS (SELECT 1 FROM #held AS h WHERE h.OwnKey = c.OwnKey)
      AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS s WHERE s.CollectionId = @c AND s.AssetKey = c.AssetKey
                  AND {SAME})
      AND NOT (c.AssetKey = N'' AND EXISTS (SELECT 1 FROM sidata.Finding AS s WHERE s.CollectionId = @c AND s.AssetKey IS NULL
                  AND {SAME}))
    ORDER BY c.EvidenceId;
    SET @n = @@ROWCOUNT;
    DROP TABLE #cs, #held;
END
SELECT @n;
'@
    $sqlText.Replace('{SAME}', $same)
}

function Get-SIDataFoldCarryNotHeldSql {
    <#
        PURE. #1492 (review A) a source evidence row e of a carried report the collection -Target does NOT already hold -- the ONE
        rule of the evidence copy and of the check, so the check counts exactly what the copy would bring:
          * not under its key: no evidence row and no finding of the collection with that key (a copy made before, or a row the
            fold moved back as a carried finding);
          * not as THE SAME FINDING the way the carry decides it (SI-DataSync.ps1 Get-SIDataCarryRangeSql): no row of this run's own
            (CarriedFrom NULL) of the same report with the same asset and configuration -- or the same title when the row has no
            configuration. A row this run returned under another key is that finding: its evidence row is not copied (it would
            come back as a second finding of the same asset and configuration).
        An exact carry has no row of this run's own (the carry's read-back refuses one), so the rule is the same for both.
        Evidence rows of a NULL report are never carried: the carry record is per report (none exists today).
        (3.1.82 #1563) The copy (Get-SIDataFoldCarrySql) spells this same rule over its staged rows (#cs: the key probes as one
        pass each, the asset read once per row); SIv3-DataSyncSlowStatements.Tests.ps1 proves it copies the same rows as this one.
    #>
    param([Parameter(Mandatory)][string]$Target)
    # (3.1.63) the same-finding probe written as the carry's own (SI-DataSync.ps1 Get-SIDataCarrySameFindingSql, 3.1.61) so the
    # asset is a SEEK on the collection's rows by asset (IX_Finding_Views (CollectionId, AssetKey)), never a read of every row:
    # ISNULL(s, '') = ISNULL(a, '') holds exactly when s is not NULL and s = ISNULL(a, ''), or s is NULL and ISNULL(a, '') = ''
    $same = "s.ReportName = e.ReportName AND s.CarriedFrom IS NULL AND ISNULL(s.ConfigurationId, N'') = ISNULL(e.ConfigurationId, N'')`n                  AND (e.ConfigurationId IS NOT NULL OR ISNULL(s.Title, N'') = ISNULL(e.Title, N''))"
    @"
AND NOT EXISTS (SELECT 1 FROM sidata.FindingEvidence AS x WHERE x.CollectionId = $Target AND x.OwnKey = e.OwnKey)
      AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = $Target AND f.RaFindingKey = e.OwnKey)
      AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS s WHERE s.CollectionId = $Target AND s.AssetKey = ISNULL(JSON_VALUE(e.RowJson, '$.AssetKey'), N'')
                  AND $same)
      AND NOT (ISNULL(JSON_VALUE(e.RowJson, '$.AssetKey'), N'') = N'' AND EXISTS (SELECT 1 FROM sidata.Finding AS s WHERE s.CollectionId = $Target AND s.AssetKey IS NULL
                  AND $same))
"@
}

function Get-SIDataFoldRulesHash {
    <#
        PURE. #1492 the fold rules as one value (64 hex): a collection folded under other rules is folded once more.
        2026-12-04 (datasync speed batch A, reviews 1 + 3): TWO PARTS. The first 48 = the SHA-256 of the RULES exactly as every
        release before wrote it (a 3.1.80 mark has the same first 48), so What changed's pair check (Get-SIDataChangesSpanSql,
        LEFT 48) sees the same rules across an update; the last 16 = the SHA-256 of the fold's own version
        ($script:SIDataFoldVersion) and the columns its rules read -- a release that changes either (or the rules) folds every
        kept collection once more (the whole value differs).
    #>
    param($Equivalence)
    $sb = New-Object System.Text.StringBuilder
    foreach ($r in @(if ($null -ne $Equivalence) { $Equivalence.Folds })) {
        if ($null -eq $r) { continue }
        [void]$sb.Append('g=').Append([string]$r.Group)
        foreach ($side in 'Evidence', 'Canonical') {
            [void]$sb.Append(';').Append($side)
            foreach ($c in @($r.$side)) { if ($null -eq $c) { continue }; [void]$sb.Append('|').Append([string]$c.Field).Append('=').Append($(if ($null -ne $c.Regex) { '~' + $c.Regex.ToString() } else { [string]$c.EqualsValue })) }
        }
        foreach ($p in @($r.On)) { if ($null -ne $p) { [void]$sb.Append(';on=').Append([string]$p.Evidence).Append('>').Append([string]$p.Canonical) } }
        [void]$sb.Append("`n")
    }
    $vc = New-Object System.Text.StringBuilder
    [void]$vc.Append('v=').Append([string]$script:SIDataFoldVersion).Append("`n")
    $fc = $null; try { $fc = Get-SIDataFoldColumns } catch { $fc = $null }
    if ($fc) { foreach ($k in @($fc.Keys | Sort-Object)) { [void]$vc.Append('c=').Append([string]$k).Append('>').Append([string]$fc[$k]).Append("`n") } }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $h1 = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sb.ToString())) | ForEach-Object { $_.ToString('x2') })
        $h2 = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($vc.ToString() + '|' + $sb.ToString())) | ForEach-Object { $_.ToString('x2') })
        $h1.Substring(0, 48) + $h2.Substring(0, 16)
    } finally { $sha.Dispose() }
}

function Get-SIDataFoldCurrentSql {
    <#
        PURE. 2026-12-04 (datasync speed batch A; review 3): 1 when collection @CollectionId is folded under the rules @Hash AND the
        fold is newer than every write of the columns the rules read, else 0 -- the mark sidata.ViewState 'fold:<id>' names the
        rules, its UpdatedAt is LATER than the collection's ContextAt (the prepared context, which writes the six fold-read
        columns, set at the end of every fill) and its DerivedAt (the derive), both set, and the collection's ContextSet is the
        list this release fills (@Set). Every writer of those columns therefore makes the mark stale:
          * the view context's fill (first fill, a ContextSet change, a refill after DerivedAt moved) -- ContextAt moves on;
          * a rederive (the asset merge, the repair, the scoped rederive, the run's own rederive) -- DerivedAt goes NULL, then
            moves on; the scoped rederive's 'ContextAt NULL' -- ContextAt NULL;
          * a fill still pending for another list -- ContextSet <> @Set;
          * the fold before the views (its early fill of the six columns) -- the mark it writes predates the derive and context
            of the same run, so the findings per CI fold once more (and write a fresh mark the tasks then trust).
        Strictly later (DATETIME2(0) seconds): a fold in the same second as a fill is not trusted -- the safe side.
    #>
    "SET NOCOUNT ON; SELECT CASE WHEN OBJECT_ID(N'sidata.ViewState') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.ViewState AS v JOIN sidata.Collection AS c ON c.CollectionId = CONVERT(int, @CollectionId) WHERE v.Name = N'fold:' + CONVERT(nvarchar(20), CONVERT(int, @CollectionId)) AND v.Value = @Hash AND c.ContextAt IS NOT NULL AND c.DerivedAt IS NOT NULL AND v.UpdatedAt > c.ContextAt AND v.UpdatedAt > c.DerivedAt AND c.ContextSet = @Set) THEN 1 ELSE 0 END;"
}

function Test-SIDataFindingFoldCurrent {
    <#
        2026-12-04 (datasync speed batch A, owner-approved: "the fold runs 3 times and moves 0 rows: run it once"). $true when the
        collection is already folded under the run's rules AND after the last write of the columns the rules read
        (Get-SIDataFoldCurrentSql) -- the findings per CI and the remediation tasks then do not fold it again: a second fold under
        the same rules on the same rows moves nothing. Any doubt (no mark, other rules, a fill or derive after it, the prepared
        list not known here, a read that fails) = $false: the fold runs exactly as before. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, $Equivalence)
    try {
        if (-not (Get-Command -Name Get-SIViewFindingSetId -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Get-SIViewStoredColumns -ErrorAction SilentlyContinue)) { return $false }
        $list = Get-SIViewStoredColumns
        if (-not $list) { return $false }
        $set = Get-SIViewFindingSetId -List $list
        $idx = $Equivalence; if ($null -eq $idx) { $idx = Get-SIRecommendationEquivalence }
        $v = & $Invoke (Get-SIDataFoldCurrentSql) @{ CollectionId = [string]$CollectionId; Hash = (Get-SIDataFoldRulesHash -Equivalence $idx); Set = [string]$set } 'scalar'
        return ([string]$v -eq '1')
    } catch { return $false }
}

function Invoke-SIDataFindingFoldOnce {
    <#
        2026-12-04 (datasync speed batch A): the fold of a step that reads the collection AFTER the data sync folded it (the findings
        per CI, the remediation tasks). Folded already under these rules (Test-SIDataFindingFoldCurrent) = nothing is run and the
        answer is the fold's own 'ok' with nothing moved (Skipped = $true) -- the callers' next steps (the lifecycle's aliases of
        the evidence) read the evidence rows the first fold stored, as before. Not folded = Invoke-SIDataFindingFold, exactly as
        before. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, $Equivalence, [scriptblock]$Log)
    if (Test-SIDataFindingFoldCurrent -Invoke $Invoke -CollectionId $CollectionId -Equivalence $Equivalence) {
        return [pscustomobject]@{ Status = 'ok'; Rules = 0; Folded = 0L; Findings = 0L; Restored = 0L; Moved = 0L; Carried = 0L; Error = ''; Skipped = $true }
    }
    if ($null -ne $Equivalence) { return (Invoke-SIDataFindingFold -Invoke $Invoke -CollectionId $CollectionId -Equivalence $Equivalence -Log $Log) }
    Invoke-SIDataFindingFold -Invoke $Invoke -CollectionId $CollectionId -Log $Log
}

function Get-SIDataFoldPendingWhere {
    <# PURE. #1492 a collection that is due its fold (alias c): complete, its context stored, not folded under the rules @Hash. #>
    param([string]$Filter = '')
    "c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.ContextAt IS NOT NULL$Filter AND NOT EXISTS (SELECT 1 FROM sidata.ViewState AS v WHERE v.Name = N'fold:' + CONVERT(nvarchar(20), c.CollectionId) AND v.Value = @Hash)"
}

function Get-SIDataFoldPendingSql {
    <# PURE. #1492 every collection due its fold, newest first. -Filter: the build's own filters (alias c). #>
    param([string]$Filter = '')
    "SET NOCOUNT ON; SELECT c.CollectionId FROM sidata.Collection AS c WHERE $(Get-SIDataFoldPendingWhere -Filter $Filter) ORDER BY c.CollectionTime DESC, c.CollectionId DESC;"
}

function Get-SIDataFoldCheckSql {
    <#
        PURE. #1492 THE CHECK (warn only): Unfolded = the collections still due their fold after the step; Examples = a few
        collection ids. Seconds: a count over sidata.Collection and the fold marks.
        moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' / 'if they block time' (RUN-WEIGHT-1) -- the carried
        evidence scan (ISJSON + the same-finding probe over every carried report's evidence rows of every complete collection,
        CarryLost) left the run; the fold's own carry (Get-SIDataFoldCarrySql) still copies them, and the scan lives in the tests.
    #>
    param([string]$Filter = '')
    $w = Get-SIDataFoldPendingWhere -Filter $Filter
    @"
SET NOCOUNT ON;
SELECT (SELECT COUNT(*) FROM sidata.Collection AS c WHERE $w) AS Unfolded,
       (SELECT STRING_AGG(CONVERT(nvarchar(20), z.CollectionId), N', ') FROM (SELECT TOP (5) c.CollectionId FROM sidata.Collection AS c WHERE $w ORDER BY c.CollectionTime DESC) AS z) AS UnfoldedIds;
"@
}

$script:SIDataFoldSweeps = @(
    'DELETE e FROM sidata.FindingEvidence AS e WHERE NOT EXISTS (SELECT 1 FROM sidata.Collection AS x WHERE x.CollectionId = e.CollectionId);',
    'DELETE v FROM sidata.ViewState AS v WHERE v.Name LIKE N''fold:%'' AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS x WHERE x.CollectionId = TRY_CONVERT(int, SUBSTRING(v.Name, 6, 20)));')

function Get-SIDataFoldRunSql {
    <#
        PURE. 3.1.68 part 2 (RUN-WEIGHT-1, owner "remove all the code that touches old collections"): the fold statement a RUN
        executes -- Get-SIDataFoldApplySqlText's own text without its two sweeps of the collections the retention removed (their
        evidence rows, their fold marks: a read of every evidence row): those go in idle time (Invoke-SIDataFoldSweep). Everything
        the fold does to ITS collection is the same text. Throws when the statement no longer carries the two sweeps word for word.
    #>
    param([Parameter(Mandatory)][string]$Sql)
    foreach ($s in $script:SIDataFoldSweeps) {
        if (-not $Sql.Contains($s)) { throw 'the fold statement no longer sweeps the removed collections the way the run leaves it out' }
        $Sql = $Sql.Replace($s, '-- (3.1.68: the removed collections'' rows go in idle time)')
    }
    $Sql
}

function Invoke-SIDataFoldSweep {
    <# 3.1.68 part 2 (RUN-WEIGHT-1): the idle mode's sweep of the collections the retention removed -- their evidence rows and their
       fold marks (the two statements the run's fold leaves out, word for word). Never throws. Answers the rows removed. #>
    # review A LOW 6: the evidence rows in batches (one removed collection at a time, by its key), -StopNow asked before every batch
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [scriptblock]$StopNow, [int]$Batch = 20000)
    $n = 0L
    try {
        if ([string](& $Invoke "SELECT CASE WHEN OBJECT_ID(N'sidata.FindingEvidence') IS NOT NULL AND OBJECT_ID(N'sidata.ViewState') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -ne '1') { return 0L }
        $ask = { if (-not $StopNow) { return '' }; $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'stop' }; $w }
        # the removed collections that still have evidence rows (the same rows as the fold's own sweep: no collection row)
        $gone = @(@(& $Invoke 'SET NOCOUNT ON; SELECT DISTINCT e.CollectionId FROM sidata.FindingEvidence AS e WHERE NOT EXISTS (SELECT 1 FROM sidata.Collection AS x WHERE x.CollectionId = e.CollectionId);' @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [string]$_['CollectionId'] })
        foreach ($c in $gone) {
            while ($true) {
                if (& $ask) { return $n }
                $k = [long](& $Invoke 'SET NOCOUNT ON; DELETE TOP (CONVERT(int, @B)) e FROM sidata.FindingEvidence AS e WHERE e.CollectionId = CONVERT(int, @C) AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS x WHERE x.CollectionId = e.CollectionId) /* one-statement-ok: one batch of one removed collection */; SELECT CONVERT(bigint, @@ROWCOUNT);' @{ C = $c; B = [string]$Batch } 'scalar')
                $n += $k
                if ($k -lt $Batch) { break }
            }
        }
        if (& $ask) { return $n }
        $n += [long](& $Invoke ('SET NOCOUNT ON; ' + $script:SIDataFoldSweeps[1] + ' SELECT CONVERT(bigint, @@ROWCOUNT);') @{} 'scalar')
        if ($n -gt 0 -and $Log) { & $Log 'INFO' ('linked findings: {0:N0} row(s) of removed collections swept in idle time' -f $n) }
        $n
    } catch { if ($Log) { & $Log 'WARN' ('linked findings: the removed collections'' rows were not swept ({0}) -- the next idle pass goes on' -f $_.Exception.Message) }; $n }
}

function Get-SIDataFoldApplySqlText {
    <#
        THE FOLD of collection @CollectionId, ONE transaction: @ev / @cv (JSON) = the evidence / canonical values of every rule
        (r = the rule's order, m = the value matched on, v0.. = the side's field values), -EvFields / -CvFields per rule. Per CI,
        by rule order: an evidence finding (a finding, or an evidence row already moved) that is not canonical-side ITSELF is
        evidence on the FIRST canonical FINDING (by ordinal lower-cased key) of that CI with the same value. Then: an evidence
        row whose fold no longer holds is moved BACK into sidata.Finding (its whole row, its own key); one whose canonical changed
        names the new one; a finding newly folded is moved OUT into sidata.FindingEvidence. Answers: Evidence (rows held as
        evidence now), Findings (evidence findings), Restored (rows moved back), Moved (rows moved out).
    #>
    param([AllowEmptyCollection()][object[]]$Rules = @())
    $cols = Get-SIDataFoldColumns
    $parts = New-Object System.Collections.Generic.List[string]
    $names = New-Object System.Collections.Generic.List[string]
    $ri = 0
    foreach ($r in $Rules) {
        $ri++
        $names.Add(("WHEN {0} THEN N'{1}'" -f $ri, ([string]$r.Group).Replace("'", "''")))
        foreach ($side in 'ev', 'cv') {
            $flds = if ($side -eq 'ev') { $r.EvFields } else { $r.CvFields }
            $with = @("r int '$.r'", "m nvarchar(4000) '$.m'") + @(for ($i = 0; $i -lt $flds.Count; $i++) { "v$i nvarchar($(Get-SIDataFoldWidth $flds[$i])) '$.v$i'" })
            $on = @(for ($i = 0; $i -lt $flds.Count; $i++) { "ISNULL(CONVERT(nvarchar($(Get-SIDataFoldWidth $flds[$i])), $($cols[$flds[$i]])), N'') = ISNULL(j.v$i, N'') COLLATE DATABASE_DEFAULT" })
            $tbl = if ($side -eq 'ev') { '#e' } else { '#c' }
            # a canonical is a FINDING (never an evidence row)
            $only = if ($side -eq 'cv') { ' AND f.EvidenceId IS NULL' } else { '' }
            $parts.Add(@"
INSERT $tbl (R, Own, BaseKey, M)
SELECT DISTINCT $ri, LEFT(o.Own, 450), b.BK, j.m
FROM $(Get-SIDataFoldSourceSql)
$(Get-SIDataFoldApplySql)
JOIN OPENJSON(@$side) WITH ($($with -join ', ')) AS j ON j.r = $ri AND $($on -join ' AND ')
WHERE sp.P > 1$only;
"@)
        }
    }
    $ruleName = if ($names.Count) { 'CASE @r ' + ($names -join ' ') + ' END' } else { "N''" }
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c INT = CONVERT(int, @CollectionId);
-- ONE transaction for the whole fold: the moves and the collection's fold mark land together or not at all
BEGIN TRAN;
CREATE TABLE #e (R INT NOT NULL, Own NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, BaseKey NVARCHAR(900) COLLATE DATABASE_DEFAULT NOT NULL, M NVARCHAR(4000) COLLATE DATABASE_DEFAULT NOT NULL);
CREATE TABLE #c (R INT NOT NULL, Own NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, BaseKey NVARCHAR(900) COLLATE DATABASE_DEFAULT NOT NULL, M NVARCHAR(4000) COLLATE DATABASE_DEFAULT NOT NULL);
$($parts -join "`n")
CREATE INDEX IX_c ON #c (R, Own, M) INCLUDE (BaseKey);
-- the canonical of each evidence finding (its own key), rule by rule: the first canonical finding (ordinal, lower-cased key) of
-- its CI with the same value, never itself; a finding that is canonical-side for that rule is never folded (no chain)
CREATE TABLE #t (BaseKey NVARCHAR(900) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Target NVARCHAR(900) COLLATE DATABASE_DEFAULT NOT NULL, RuleId NVARCHAR(128) NULL);
-- (3.1.63) the probe "already a target" seeks an index on Target -- a nonclustered key stops at 1,700 bytes and Target is
-- NVARCHAR(900) (1,800), so the index is made only when every Target this fold can write fits: each one is LOWER of a #c key
-- (the same length). A longer key: no index, the same probe reads #t as before. The rows are the same either way.
IF NOT EXISTS (SELECT 1 FROM #c WHERE DATALENGTH(LOWER(BaseKey) COLLATE Latin1_General_BIN2) > 1700)
    CREATE INDEX IX_t_Target ON #t (Target);
DECLARE @r INT = 1, @rn INT = (SELECT ISNULL(MAX(R), 0) FROM (SELECT R FROM #e UNION ALL SELECT R FROM #c) AS x);
WHILE @r <= @rn
BEGIN
    INSERT #t (BaseKey, Target, RuleId)
    SELECT e.BaseKey, MIN(LOWER(c.BaseKey) COLLATE Latin1_General_BIN2), $ruleName
    FROM (SELECT DISTINCT BaseKey, Own, M FROM #e WHERE R = @r) AS e
    JOIN #c AS c ON c.R = @r AND c.Own = e.Own AND c.M = e.M AND c.BaseKey <> e.BaseKey
    WHERE NOT EXISTS (SELECT 1 FROM #t AS t WHERE t.BaseKey = e.BaseKey)
      AND NOT EXISTS (SELECT 1 FROM #t AS t1 WHERE t1.Target = e.BaseKey)
      AND NOT EXISTS (SELECT 1 FROM #c AS s WHERE s.R = @r AND s.BaseKey = e.BaseKey)
      AND NOT EXISTS (SELECT 1 FROM #t AS t2 WHERE t2.BaseKey = c.BaseKey)
    GROUP BY e.BaseKey;
    SET @r = @r + 1;
END
-- the row as sidata.Finding holds it now (every stored column but the identity): the move back reads the kept row by it
DECLARE @cols NVARCHAR(MAX), @with NVARCHAR(MAX);
SELECT @cols = STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(c.name)), N', ') WITHIN GROUP (ORDER BY c.column_id),
       @with = STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(c.name) + N' '
                 + CASE WHEN t.name IN (N'nvarchar', N'nchar') THEN t.name + N'(' + CASE WHEN c.max_length = -1 THEN N'max' ELSE CONVERT(nvarchar(10), c.max_length / 2) END + N')'
                        WHEN t.name IN (N'varchar', N'char', N'varbinary', N'binary') THEN t.name + N'(' + CASE WHEN c.max_length = -1 THEN N'max' ELSE CONVERT(nvarchar(10), c.max_length) END + N')'
                        WHEN t.name IN (N'decimal', N'numeric') THEN t.name + N'(' + CONVERT(nvarchar(5), c.precision) + N', ' + CONVERT(nvarchar(5), c.scale) + N')'
                        WHEN t.name IN (N'datetime2', N'time', N'datetimeoffset') THEN t.name + N'(' + CONVERT(nvarchar(5), c.scale) + N')'
                        ELSE t.name END
                 + N' ''$."' + c.name + N'"'''), N', ') WITHIN GROUP (ORDER BY c.column_id)
FROM sys.columns AS c JOIN sys.types AS t ON t.user_type_id = c.user_type_id
WHERE c.object_id = OBJECT_ID(N'sidata.Finding') AND c.is_identity = 0 AND c.is_computed = 0 AND t.name NOT IN (N'timestamp', N'rowversion');
CREATE TABLE #back (EvidenceId BIGINT NOT NULL PRIMARY KEY, RowJson NVARCHAR(MAX) NOT NULL);
INSERT #back (EvidenceId, RowJson)
SELECT e.EvidenceId, e.RowJson FROM sidata.FindingEvidence AS e
WHERE e.CollectionId = @c AND NOT EXISTS (SELECT 1 FROM #t AS t WHERE t.BaseKey = e.OwnKey COLLATE DATABASE_DEFAULT)
  AND ISJSON(e.RowJson) = 1 AND JSON_VALUE(e.RowJson, '$.CollectionId') IS NOT NULL AND JSON_VALUE(e.RowJson, '$.RaFindingKey') IS NOT NULL;
-- the evidence of a collection the retention removed goes with it
DELETE e FROM sidata.FindingEvidence AS e WHERE NOT EXISTS (SELECT 1 FROM sidata.Collection AS x WHERE x.CollectionId = e.CollectionId);
DECLARE @restored INT = 0, @moved INT = 0;
DECLARE @ins NVARCHAR(MAX) = N'INSERT sidata.Finding (' + @cols + N') SELECT j.* FROM #back AS b CROSS APPLY OPENJSON(b.RowJson) WITH (' + @with + N') AS j;';
-- (1) a fold that no longer holds: the row back as its own finding (the same row, the same key)
IF EXISTS (SELECT 1 FROM #back)
BEGIN
    EXEC sp_executesql @ins;
    SET @restored = @@ROWCOUNT;
    DELETE e FROM sidata.FindingEvidence AS e JOIN #back AS b ON b.EvidenceId = e.EvidenceId;
END
-- (2) evidence whose canonical changed names the new one
UPDATE e SET CanonicalKey = t.Target, RuleId = t.RuleId
FROM sidata.FindingEvidence AS e JOIN #t AS t ON t.BaseKey = e.OwnKey COLLATE DATABASE_DEFAULT
WHERE e.CollectionId = @c AND (e.CanonicalKey <> t.Target COLLATE DATABASE_DEFAULT OR ISNULL(e.RuleId, N'') <> ISNULL(t.RuleId, N''));
-- (3) the new folds: the whole row kept as evidence, then out of the findings
INSERT sidata.FindingEvidence (CollectionId, FindingId, OwnKey, CanonicalKey, RuleId, ReportName, ConfigurationId, Title, Severity, CarriedFrom, MovedAt, RowJson)
SELECT @c, f.FindingId, f.RaFindingKey, t.Target, t.RuleId, f.ReportName, f.ConfigurationId, f.Title,
       CASE LOWER(LTRIM(RTRIM(f.Severity))) WHEN N'very high' THEN N'critical' WHEN N'critical' THEN N'critical' WHEN N'high' THEN N'high' WHEN N'medium-high' THEN N'medium'
            WHEN N'medium' THEN N'medium' WHEN N'moderate' THEN N'medium' WHEN N'low' THEN N'low' ELSE N'info' END,
       f.CarriedFrom, SYSUTCDATETIME(),
       (SELECT x.* FROM sidata.Finding AS x WHERE x.CollectionId = f.CollectionId AND x.FindingId = f.FindingId FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)
FROM sidata.Finding AS f JOIN #t AS t ON t.BaseKey = f.RaFindingKey COLLATE DATABASE_DEFAULT
WHERE f.CollectionId = @c;
SET @moved = @@ROWCOUNT;
DELETE f FROM sidata.Finding AS f JOIN #t AS t ON t.BaseKey = f.RaFindingKey COLLATE DATABASE_DEFAULT WHERE f.CollectionId = @c /* one-statement-ok: only the folded rows (#t), in the same transaction as their evidence rows and checked against that count */;
IF @@ROWCOUNT <> @moved THROW 51364, N'the evidence rows moved and the finding rows removed differ -- nothing is changed', 1;
-- (4) #1492 the collection is folded under these rules: its mark (sidata.ViewState 'fold:<id>' = the rules' hash); the marks of
-- the collections the retention removed go
-- #1492 (review B) ONLY once the collection's prepared context is stored: the rules read the columns the context fills, so a
-- fold made before it (the findings per CI, the tasks) decides on what is there and is done again once the context is in.
-- 2026-11-30 OR the fold before the views (@Early = 1, Invoke-SIDataFoldEarly): it filled exactly those columns first with the
-- context's own statement (the same expressions, the same values), so its decision is the one the fold after the context
-- would make -- the collection is folded ONCE per run, not again after its context
IF ISNULL(@Mark, N'') <> N'' AND OBJECT_ID(N'sidata.ViewState') IS NOT NULL
   AND (ISNULL(CONVERT(nvarchar(1), @Early), N'0') = N'1' OR EXISTS (SELECT 1 FROM sidata.Collection AS mc WHERE mc.CollectionId = @c AND mc.ContextAt IS NOT NULL))
BEGIN
    UPDATE sidata.ViewState SET Value = LEFT(@Hash, 64), UpdatedAt = SYSUTCDATETIME() WHERE Name = @Mark;
    IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (LEFT(@Mark, 64), LEFT(@Hash, 64));
    DELETE v FROM sidata.ViewState AS v WHERE v.Name LIKE N'fold:%' AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS x WHERE x.CollectionId = TRY_CONVERT(int, SUBSTRING(v.Name, 6, 20)));
END
COMMIT;
SELECT (SELECT COUNT(*) FROM sidata.FindingEvidence WHERE CollectionId = @c) AS Evidence, (SELECT COUNT(*) FROM #t) AS Findings,
       @restored AS Restored, @moved AS Moved;
"@
}

function Get-SIDataFoldSchemaCheckSql { "SELECT CASE WHEN OBJECT_ID('sidata.FindingEvidence') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RaFindingKey') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'AffectedProduct') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'Component') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'Category') IS NOT NULL THEN 1 ELSE 0 END" }

function Get-SIDataFoldAliasStageSql {
    <#
        The lifecycle's key changes of the evidence of collection @CollectionId into sidata.CiFindingLifecycleStage (Kind a: o =
        owner, a = the evidence finding's own key, c = the canonical finding's key as the findings per CI name it) -- the lifecycle
        carries the evidence finding's row onto the canonical key (Get-SIDataFindingStateSql -WithEquivalence), never closing it.
    #>
    @'
SET NOCOUNT ON;
INSERT sidata.CiFindingLifecycleStage (Kind, OwnerKey, FindingKey, Canonical)
SELECT DISTINCT N'a', LEFT(o.Own, 450), LEFT(bk.FKey, 256), LEFT(ck.CKey, 256)
FROM sidata.FindingEvidence AS e
CROSS APPLY (SELECT CHARINDEX(N'|', e.OwnKey) AS P) AS sp
CROSS APPLY (SELECT LEFT(e.OwnKey, CASE WHEN sp.P > 1 THEN sp.P - 1 ELSE 0 END) AS Own, SUBSTRING(e.OwnKey, sp.P + 1, 900) AS KeyPart) AS o
CROSS APPLY (SELECT LEFT(CASE WHEN LOWER(e.ConfigurationId) = o.KeyPart THEN e.ConfigurationId ELSE o.KeyPart END, 256) AS FKey) AS bk
CROSS APPLY (SELECT SUBSTRING(e.CanonicalKey, CHARINDEX(N'|', e.CanonicalKey) + 1, 900) AS TPart) AS tp
OUTER APPLY (SELECT TOP (1) x.ConfigurationId FROM sidata.Finding AS x
             WHERE x.CollectionId = e.CollectionId AND x.RaFindingKey = e.CanonicalKey AND LOWER(x.ConfigurationId) = tp.TPart) AS cx
CROSS APPLY (SELECT COALESCE(cx.ConfigurationId, tp.TPart) AS CKey) AS ck
WHERE e.CollectionId = CONVERT(int, @CollectionId) AND sp.P > 1 AND CHARINDEX(N'|', e.CanonicalKey) > 1;
SELECT @@ROWCOUNT;
'@
}

function Invoke-SIDataFindingFold {
    <#
    .SYNOPSIS  The fold rules of the run's recommendation equivalence applied to collection -CollectionId in the database (see the
               header). Returns @{ Status (ok | none | no-schema | failed); Rules; Folded; Findings; Restored; Error }. Never throws.
    .PARAMETER Equivalence  the index (ConvertTo-SIRecommendationEquivalenceIndex; default: the run's, Get-SIRecommendationEquivalence)
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, $Equivalence, [scriptblock]$Log,
          # 2026-11-30 the fold before the views (Invoke-SIDataFoldEarly only): the columns the rules read were filled first with
          # the prepared context's own statement, so the collection's fold mark is written now (see the mark in the statement)
          [switch]$BeforeContext)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $res = [pscustomobject]@{ Status = 'ok'; Rules = 0; Folded = 0L; Findings = 0L; Restored = 0L; Moved = 0L; Carried = 0L; Error = '' }
    try {
        if (([string](& $Invoke (Get-SIDataFoldSchemaCheckSql) @{} 'scalar')) -ne '1') { $res.Status = 'no-schema'; return $res }
        $idx = $Equivalence
        if ($null -eq $idx) { $idx = Get-SIRecommendationEquivalence }
        # #1492 a report carried from an earlier collection brings its evidence rows first, so the rules below see them
        $cc = & $Invoke (Get-SIDataFoldCarrySql) @{ CollectionId = [string]$CollectionId } 'scalar'
        if ($null -ne $cc -and -not ($cc -is [System.DBNull])) { $res.Carried = [long]$cc }
        $cols = Get-SIDataFoldColumns
        $rules = New-Object System.Collections.Generic.List[object]
        $ev = New-Object System.Collections.Generic.List[object]; $cv = New-Object System.Collections.Generic.List[object]
        foreach ($rule in @(if ($null -ne $idx) { $idx.Folds })) {
            if ($null -eq $rule) { continue }
            $ef = Get-SIDataFoldRuleFields -Rule $rule -Side Evidence; $cf = Get-SIDataFoldRuleFields -Rule $rule -Side Canonical
            $miss = @(@($ef) + @($cf) | Where-Object { -not $cols.Contains($_) } | Select-Object -Unique)
            if ($miss.Count) { & $Log 'INFO' ("linked findings: the rule '{0}' reads {1}, which the stored findings do not carry -- it is applied where the findings are published, not here" -f $rule.Group, ($miss -join ', ')); continue }
            if (@($ef).Count -eq 0 -or @($cf).Count -eq 0) { continue }
            $n = $rules.Count + 1
            $p = @{ CollectionId = [string]$CollectionId }
            $eRows = @(@(& $Invoke (Get-SIDataFoldValuesSql -Fields $ef) $p 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            $cRows = @(@(& $Invoke (Get-SIDataFoldValuesSql -Fields $cf) $p 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            $em = ConvertTo-SIDataFoldMatches -Rows $eRows -Fields $ef -Rule $rule -Side Evidence
            $cm = ConvertTo-SIDataFoldMatches -Rows $cRows -Fields $cf -Rule $rule -Side Canonical
            # only the canonical values some evidence is matched on (the statement joins few values, never every product)
            $want = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); foreach ($x in $em) { [void]$want.Add([string]$x.M) }
            $cm = @($cm | Where-Object { $want.Contains([string]$_.M) })
            if ($em.Count -eq 0 -or $cm.Count -eq 0) { continue }
            foreach ($x in $em) { $o = [ordered]@{ r = $n; m = $x.M }; for ($i = 0; $i -lt $ef.Count; $i++) { $o["v$i"] = $(if ($null -eq $x.V[$i]) { $null } else { [string]$x.V[$i] }) }; $ev.Add($o) }
            foreach ($x in $cm) { $o = [ordered]@{ r = $n; m = $x.M }; for ($i = 0; $i -lt $cf.Count; $i++) { $o["v$i"] = $(if ($null -eq $x.V[$i]) { $null } else { [string]$x.V[$i] }) }; $cv.Add($o) }
            $rules.Add([pscustomobject]@{ Group = $rule.Group; EvFields = [string[]]$ef; CvFields = [string[]]$cf })
        }
        $res.Rules = $rules.Count
        # no rule with anything to fold: the statement only gives an earlier fold of this collection its own key back
        $sql = Get-SIDataFoldApplySqlText -Rules $rules.ToArray()
        # 3.1.68 part 2 (RUN-WEIGHT-1): in a run (build scope 'newest') no sweep of the removed collections (idle time does it)
        # review B2: the run's text cannot be made (the statement changed) -- the fold goes on with its whole statement, sweep
        # included, and says so (fail-safe: never a fold left undone for it)
        if ((Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) -and (Get-SIDataBuildScope) -eq 'newest') {
            try { $sql = Get-SIDataFoldRunSql -Sql $sql }
            catch { & $Log 'WARN' ('linked findings: the fold of this run includes its sweep of removed collections ({0})' -f $_.Exception.Message) }
        }
        $j ={ param($l) $t = ConvertTo-Json -InputObject @($l.ToArray()) -Compress -Depth 4; if (-not $t -or $t -eq 'null') { '[]' } else { $t } }
        # #1492 the collection's fold mark (the rules' hash), written in the fold's own transaction
        $fp = @{ CollectionId = [string]$CollectionId; ev = (& $j $ev); cv = (& $j $cv); Mark = ('fold:{0}' -f $CollectionId); Hash = (Get-SIDataFoldRulesHash -Equivalence $idx); Early = $(if ($BeforeContext) { '1' } else { '0' }) }
        $r = @(@(& $Invoke $sql $fp 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($null -ne $r) {
            $g = { param($n) $x = $null; try { $x = $r[$n] } catch { $x = $null }; if ($null -eq $x -or $x -is [System.DBNull]) { 0L } else { [long]$x } }
            $res.Folded = & $g 'Evidence'; $res.Findings = & $g 'Findings'; $res.Restored = & $g 'Restored'; $res.Moved = & $g 'Moved'
        }
        if ($res.Carried -gt 0) { & $Log 'INFO' ('linked findings: {0:N0} evidence row(s) of a report carried from an earlier collection were carried with it' -f $res.Carried) }
        if ($res.Moved -gt 0 -or $res.Restored -gt 0) {
            & $Log 'OK' ('linked findings: {0:N0} finding(s) that restate another finding of the same CI are evidence on it ({1:N0} row(s) moved out of the findings this run; rules: {2}){3}' -f $res.Findings, $res.Moved, (@($rules | Where-Object { $_.Group } | ForEach-Object { $_.Group }) -join ', '), $(if ($res.Restored -gt 0) { (' -- {0:N0} row(s) are their own finding again' -f $res.Restored) } else { '' }))
        }
        return $res
    } catch {
        $res.Status = 'failed'; $res.Error = $_.Exception.Message
        & $Log 'WARN' ('linked findings: the meaning rules were not applied in the database this run -- {0}. The findings are kept as each report gives them.' -f $_.Exception.Message)
        return $res
    }
}

function Get-SIDataFoldFilter {
    <# The build's own filters for alias c (the retention's mark, #1226's build rule) where the data sync has loaded them; else ''. #>
    $f = ''
    if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $f += Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $f += Get-SIDataBuildFilter -Alias 'c' }
    $f
}

function Invoke-SIDataFindingFoldCheck {
    <#
    .SYNOPSIS  #1492 THE CHECK, warn only: the collections still due their fold. Returns @{ Status; Unfolded; CarryLost; Line }.
               Never throws. CarryLost is always 0 since 3.1.66 (the carried evidence scan left the run, RUN-WEIGHT-1 -- see
               Get-SIDataFoldCheckSql); the field stays so the status record (cfg.InstallState 'LinkedFindings') keeps its shape.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Equivalence, [string]$Filter, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $res = [pscustomobject]@{ Status = 'ok'; Unfolded = 0L; CarryLost = 0L; Line = '' }
    try {
        if (-not $PSBoundParameters.ContainsKey('Filter')) { $Filter = Get-SIDataFoldFilter }
        $idx = $Equivalence; if ($null -eq $idx) { $idx = Get-SIRecommendationEquivalence }
        $r = @(@(& $Invoke (Get-SIDataFoldCheckSql -Filter $Filter) @{ Hash = (Get-SIDataFoldRulesHash -Equivalence $idx) } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $g = { param($n) $x = $null; try { $x = $r[$n] } catch { $x = $null }; if ($null -eq $x -or $x -is [System.DBNull]) { $null } else { $x } }
        $res.Unfolded = [long](& $g 'Unfolded')
        $parts = New-Object System.Collections.Generic.List[string]
        if ($res.Unfolded -gt 0) { $parts.Add(('{0:N0} complete collection(s) were not put through the linked-findings rules (e.g. {1})' -f $res.Unfolded, [string](& $g 'UnfoldedIds'))) }
        if ($parts.Count) {
            $res.Line = 'linked findings: ' + ($parts -join '; ') + ' -- a data-quality defect; nothing was blocked, the next data sync folds them'
            & $Log 'WARN' $res.Line
        }
    } catch {
        $res.Status = 'failed'
        & $Log 'WARN' ('linked findings: whether every collection was folded could not be checked this run -- {0}. Nothing was blocked.' -f $_.Exception.Message)
    }
    $res
}

function Invoke-SIDataFindingFoldPending {
    <#
    .SYNOPSIS  #1492 EVERY COLLECTION IS FOLDED, EXACTLY ONCE: the meaning rules applied to each complete collection whose context
               is stored and that is not folded under the current rules (its mark sidata.ViewState 'fold:<id>' missing or naming
               other rules), newest first -- not only the newest one (a collection a sync passed over stayed unfolded for good).
               A rule change folds every kept collection once more. Then the check (Invoke-SIDataFindingFoldCheck).
               Returns @{ Status; Collections (the ids folded); Results; Newest (the newest collection's fold result); Check }.
               Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Equivalence, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $res = [pscustomobject]@{ Status = 'ok'; Collections = @(); Results = @(); Newest = $null; Check = $null; Error = '' }
    try {
        if (([string](& $Invoke (Get-SIDataFoldSchemaCheckSql) @{} 'scalar')) -ne '1' -or ([string](& $Invoke "SELECT CASE WHEN OBJECT_ID(N'sidata.ViewState') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar')) -ne '1') { $res.Status = 'no-schema'; return $res }
        $idx = $Equivalence; if ($null -eq $idx) { $idx = Get-SIRecommendationEquivalence }
        $filter = Get-SIDataFoldFilter
        $hash = Get-SIDataFoldRulesHash -Equivalence $idx
        $ids = @(@(& $Invoke (Get-SIDataFoldPendingSql -Filter $filter) @{ Hash = $hash } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { [long]$_['CollectionId'] })
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($id in $ids) {
            $f = Invoke-SIDataFindingFold -Invoke $Invoke -CollectionId $id -Equivalence $idx -Log $Log
            $f | Add-Member -NotePropertyName CollectionId -NotePropertyValue $id -Force
            $out.Add($f)
        }
        $res.Collections = [long[]]$ids; $res.Results = $out.ToArray()
        if ($out.Count) { $res.Newest = $out[0] }
        if (@($out | Where-Object { $_.Status -eq 'failed' }).Count) { $res.Status = 'failed' }
        if ($ids.Count -gt 1) { & $Log 'INFO' ('linked findings: {0} collections were put through the rules this run ({1})' -f $ids.Count, ($ids -join ', ')) }
        $res.Check = Invoke-SIDataFindingFoldCheck -Invoke $Invoke -Equivalence $idx -Filter $filter -Log $Log
    } catch {
        $res.Status = 'failed'; $res.Error = $_.Exception.Message
        & $Log 'WARN' ('linked findings: the meaning rules were not applied in the database this run -- {0}. The findings are kept as each report gives them.' -f $_.Exception.Message)
    }
    $res
}

function Get-SIDataFoldStateRecordSql {
    <#
        PURE. #1492 THE CHECK'S RECORD for Invardia's status (cfg.InstallState 'LinkedFindings', the settings database -- read by the
        heartbeat's one cfg read, Warnings si-data-1407 while either count is above 0): {unfolded, carryLost, checkedUtc, sinceUtc,
        checkFailed}. sinceUtc = when the check first found either above 0 (kept while it stays above 0); null when both are 0.
        @Failed = 1 (the check could not be read this run): the LAST counts and sinceUtc are kept, checkedUtc is stamped again and
        checkFailed is true -- a defect that was seen stays on the status until a check that is read says otherwise (never let
        go because nothing was measured); no record yet: nothing. Answers the record as it is now (U, L, F, S).
    #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    BEGIN TRAN;
    DECLARE @old NVARCHAR(MAX) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'LinkedFindings');
    IF CONVERT(int, @Failed) = 1
    BEGIN
        IF ISJSON(@old) = 1
            UPDATE cfg.InstallState SET Value = JSON_MODIFY(JSON_MODIFY(@old, '$.checkedUtc', @Now), '$.checkFailed', CAST(1 AS bit)), UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256)
            WHERE Name = N'LinkedFindings';
    END
    ELSE
    BEGIN
        DECLARE @u BIGINT = CONVERT(bigint, @Unfolded), @l BIGINT = CONVERT(bigint, @CarryLost);
        DECLARE @since NVARCHAR(40) = NULL;
        IF @u > 0 OR @l > 0
            SET @since = CASE WHEN ISJSON(@old) = 1 AND JSON_VALUE(@old, '$.sinceUtc') IS NOT NULL
                                   AND (ISNULL(TRY_CONVERT(bigint, JSON_VALUE(@old, '$.unfolded')), 0) > 0 OR ISNULL(TRY_CONVERT(bigint, JSON_VALUE(@old, '$.carryLost')), 0) > 0)
                              THEN JSON_VALUE(@old, '$.sinceUtc') ELSE @Now END;
        DECLARE @v NVARCHAR(MAX) = (SELECT @u AS unfolded, @l AS carryLost, @Now AS checkedUtc, @since AS sinceUtc, CAST(0 AS bit) AS checkFailed FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES);
        IF @old IS NOT NULL
            UPDATE cfg.InstallState SET Value = @v, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'LinkedFindings';
        ELSE
            INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'LinkedFindings', @v, NULL, LEFT(@By, 256));
    END
    COMMIT;
    SELECT JSON_VALUE(Value, '$.unfolded') AS U, JSON_VALUE(Value, '$.carryLost') AS L, JSON_VALUE(Value, '$.checkFailed') AS F, JSON_VALUE(Value, '$.sinceUtc') AS S
    FROM cfg.InstallState WHERE Name = N'LinkedFindings' AND ISJSON(Value) = 1;
END
'@
}

function Save-SIDataFoldStateRecord {
    <#
    .SYNOPSIS  #1492 the linked-findings check's counts recorded for Invardia's status (Get-SIDataFoldStateRecordSql), from the run's
               key numbers (-Metrics: the duplicate check's, dup.fold-unfolded / dup.fold-carry-lost). -Failed (the check could not
               be read this run): the last counts are KEPT on the status, stamped again and marked checkFailed, with ONE WARN line
               naming them. Without both numbers and without -Failed nothing is written. Never throws; answers $true when written.
    #>
    param([Parameter(Mandatory)][scriptblock]$SettingsInvoke, [AllowNull()][object[]]$Metrics, [switch]$Failed, [datetime]$NowUtc = [datetime]::UtcNow, [string]$By = 'datasync', [scriptblock]$Log)
    $uv = '0'; $lv = '0'
    if (-not $Failed) {
        $u = @(@($Metrics) | Where-Object { $_ -and [string]$_.Key -eq 'dup.fold-unfolded' })
        $l = @(@($Metrics) | Where-Object { $_ -and [string]$_.Key -eq 'dup.fold-carry-lost' })
        if (-not $u.Count -or -not $l.Count) { return $false }
        $uv = [string][long]$u[0].Value; $lv = [string][long]$l[0].Value
    }
    try {
        $p = @{ Unfolded = $uv; CarryLost = $lv; Failed = $(if ($Failed) { '1' } else { '0' }); By = $By
                Now = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        $r = @(@(& $SettingsInvoke (Get-SIDataFoldStateRecordSql) $p 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($Failed) {
            $g = { param($n) $x = $null; try { $x = $r[$n] } catch { $x = $null }; if ($null -eq $x -or $x -is [System.DBNull]) { '' } else { [string]$x } }
            $had = ($null -ne $r)
            if ($Log) {
                & $Log 'WARN' $(if ($had) { ('linked findings: whether every collection was put through the linking rules could not be checked this run -- the last counts ({0} collection(s) not linked, {1} carried linked finding(s) missing) stay on the status until a check is read' -f (& $g 'U'), (& $g 'L')) }
                                else { 'linked findings: whether every collection was put through the linking rules could not be checked this run -- nothing was measured before, so the status has nothing to keep' })
            }
            return $had
        }
        return $true
    } catch {
        if ($Log) { & $Log 'INFO' ('linked findings: the check''s counts could not be recorded for the status ({0})' -f $_.Exception.Message) }
        return $false
    }
}

function Get-SIDataFoldRebuildIds {
    <#
        PURE. #1492 + #1478 the collections whose rows the fold moved out or back this run -- the ones the data sync derives again
        (their views, summaries and What changed on the rows that are published). -FoldResult: the data sync's FindingFold result --
        Invoke-SIDataFindingFoldPending's (one result per collection in .Results, each with its CollectionId), or a single fold
        result with its CollectionId. Each id once, in the fold's order (newest first).
    #>
    param([AllowNull()]$FoldResult)
    $out = New-Object System.Collections.Generic.List[long]
    $items = @(foreach ($x in @($FoldResult | Where-Object { $_ })) { if ($x.PSObject.Properties['Results']) { @($x.Results) } else { $x } })
    foreach ($f in @($items | Where-Object { $_ })) {
        $mv = 0L; $rs = 0L
        try { if ($f.PSObject.Properties['Moved']) { $mv = [long]$f.Moved }; if ($f.PSObject.Properties['Restored']) { $rs = [long]$f.Restored } } catch { }
        if ($mv -le 0 -and $rs -le 0) { continue }
        if (-not $f.PSObject.Properties['CollectionId'] -or $null -eq $f.CollectionId -or $f.CollectionId -is [System.DBNull]) { continue }
        $id = [long]$f.CollectionId
        if (-not $out.Contains($id)) { $out.Add($id) }
    }
    $out.ToArray()   # unrolled: callers take @(...) -- an empty list gives nothing, never one empty item
}

function Select-SIDataFoldStateSource {
    <#
        PURE. #1492 (review A) WHERE THE STATUS RECORD'S COUNTS COME FROM this sync, so a warning never sticks for good:
          1. the fold's OWN check (Invoke-SIDataFindingFoldPending .Check, run by every data sync right after the fold): its
             result always replaces the record -- 0 / 0 clears it, whatever the duplicate check did;
          2. else the duplicate check's key numbers dup.fold-unfolded / dup.fold-carry-lost (the same check, read again later);
          3. else nothing was measured this sync: Failed -- the last counts are kept and stamped again (checkFailed).
        Answers @{ Source ('fold' | 'duplicate-check' | 'none'); Failed; Metrics (the two key numbers, or none) }.
    #>
    param([AllowNull()]$FoldResult, [AllowNull()]$DuplicateCheck)
    $ck = $null
    if ($null -ne $FoldResult -and $FoldResult.PSObject.Properties['Check']) { $ck = $FoldResult.Check }
    if ($null -ne $ck -and $ck.PSObject.Properties['Status'] -and [string]$ck.Status -eq 'ok') {
        return [pscustomobject]@{ Source = 'fold'; Failed = $false
            Metrics = @([pscustomobject]@{ Key = 'dup.fold-unfolded'; Value = [double]$ck.Unfolded }, [pscustomobject]@{ Key = 'dup.fold-carry-lost'; Value = [double]$ck.CarryLost }) }
    }
    if ($null -ne $DuplicateCheck -and $DuplicateCheck.PSObject.Properties['Status'] -and [string]$DuplicateCheck.Status -eq 'ok') {
        $m = @(@($DuplicateCheck.Metrics) | Where-Object { $_ -and [string]$_.Key -in 'dup.fold-unfolded', 'dup.fold-carry-lost' })
        if (@($m | ForEach-Object { [string]$_.Key } | Select-Object -Unique).Count -eq 2) { return [pscustomobject]@{ Source = 'duplicate-check'; Failed = $false; Metrics = $m } }
    }
    [pscustomobject]@{ Source = 'none'; Failed = $true; Metrics = @() }
}
