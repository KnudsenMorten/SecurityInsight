#Requires -Version 7.0
<#
    SecurityInsight Pro -- WHAT A VIEW SHOWS BY DEFAULT IS PREPARED IN SQL (owner 2026-10-11: "dont foget the caching in sql
    so performance works flawless", "indexing", "again all views must be having the new requirement and performance fast").

    A column of a data view's default layout is a stored column this file fills -- the web app then reads a page of 50 rows
    by key from columns, and never works a value out of a JSON document (sidata.Ci.DocJson, sidata.Finding.DetailJson).

    THE LIST of those columns is ONE file, read by this script AND by the web app (embedded there):
        pro-management/src/SI.Management.Core/ProData/DataModel/view-stored-columns.json
    Adding a field = one entry in that file + its guarded column in sql/si-data-schema.sql (a test names a missing line).

    WHAT IS FILLED
      sidata.Finding   the finding context of each finding (affected product / vendor / version, description, fix, remediation,
                       more details, published, exploit words, category, subcategory, impact, CMDB group) -- per collection,
                       once, from DetailJson, in measured FindingId ranges
      sidata.IssueContext   one row per collection + CVE / issue key: the DISTINCT values over every finding of the key, the
                       first affected asset names and the exact number of affected assets -- set-based from the columns above
      sidata.Collection.ContextAt   when a collection got both (NULL = not yet: the web app reads its context as before)
      sidata.Ci        the CI context of the list (scalar fields, list fields as their JSON text) for every CI whose content
                       hash moved or that was filled for an older list; the identifier values and the linked object ids of
                       every CI, written only where they changed

    EXISTING INSTALLS: the schema adds the columns (the updater applies it); the next data sync fills every collection that
    has no ContextAt (newest first, within a time budget per run -- the rest follow on the next runs) and every CI.
    Never fails the data sync: a failure is said, and the web app keeps reading what is not prepared the way it did.
    No PowerShell module: the statements run through the data sync's own SQL seam.
#>

# #1181: which failures of a range are a brief network / platform failure (tried again) -- the one shared classification
if (-not (Get-Command -Name Test-SISqlConnectTransient -ErrorAction SilentlyContinue)) {
    $__siSqlRetry = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) (Join-Path '_shared' 'SI-SqlRetry.ps1')
    if (Test-Path -LiteralPath $__siSqlRetry) { . $__siSqlRetry }
}

$script:SIViewStoredColumnsPath = [System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))),
    'pro-management', 'src', 'SI.Management.Core', 'ProData', 'DataModel', 'view-stored-columns.json')

function Get-SIViewStoredColumns {
    <#
        THE list (view-stored-columns.json) as an object with .ci and .finding -- or $null when the file is not there or an
        entry is not well formed (a column / field name is a plain identifier: it becomes SQL text). PURE apart from the read.
    #>
    param([string]$Path = $script:SIViewStoredColumnsPath)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $doc = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
    $ci = @($doc.ci); $fi = @($doc.finding)
    foreach ($e in $ci) {
        if ([string]$e.column -notmatch '^[A-Za-z][A-Za-z0-9]{0,60}$') { return $null }
        if ([string]$e.type -cnotmatch '^(NVARCHAR\((?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|4000)\)|JSON|LIST|INT|FLOAT|BIT|DATETIME2\(3\))$') { return $null }
        if ([string]$e.key -notmatch '^(ci\.f\.[a-z][a-z0-9_]{0,80}|ci\.i\.[A-Za-z0-9_]{1,64}|ci\.links)$') { return $null }
    }
    foreach ($e in $fi) {
        if ([string]$e.column -notmatch '^[A-Za-z][A-Za-z0-9]{0,60}$') { return $null }
        if ([string]$e.issue -and [string]$e.issue -notmatch '^[A-Za-z][A-Za-z0-9]{0,60}$') { return $null }
        if ([string]$e.type -cnotmatch '^(NVARCHAR\((?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|4000|MAX)\)|INT|FLOAT|DATETIME2\(3\))$') { return $null }
        foreach ($f in @($e.fields)) { if ([string]$f -notmatch '^[A-Za-z][A-Za-z0-9_]{0,80}$') { return $null } }
        foreach ($g in @($e.flags)) { if ($g -and [string]$g.field -notmatch '^[A-Za-z][A-Za-z0-9_]{0,80}$') { return $null } }
    }
    [pscustomobject]@{ ci = $ci; finding = $fi }
}

function Get-SIViewFindingSetId {
    <#
        PURE. The identity of the FINDING list, as Get-SIViewCiSetId is the CI list's: the first 8 bytes (hex) of the SHA-256
        of "key|column|issue|type|fields|flags" per entry (fields ','-joined; flags as field=words, ','-joined), one per
        line. Stored on every collection the list was prepared for (sidata.Collection.ContextSet); the web app computes the
        same from its copy of the file, so a changed list makes every collection count as not prepared until the next data
        sync prepared it again -- an added field reaches the collections already stored.
    #>
    param([Parameter(Mandatory)]$List)
    $text = (@($List.finding) | ForEach-Object {
        $fields = (@($_.fields) | Where-Object { $_ } | ForEach-Object { [string]$_ }) -join ','
        $flags = (@($_.flags) | Where-Object { $_ } | ForEach-Object { '{0}={1}' -f [string]$_.field, [string]$_.words }) -join ','
        '{0}|{1}|{2}|{3}|{4}|{5}' -f [string]$_.key, [string]$_.column, [string]$_.issue, [string]$_.type, $fields, $flags
    }) -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
    [System.BitConverter]::ToString($hash, 0, 8).Replace('-', '')
}

function Get-SIViewDateSql {
    <#
        PURE. A date text (ISO 8601, as the sources and Risk Analysis write it) as DATETIME2(3) in UTC: the plain and the 'Z'
        forms directly, a form with an offset moved to UTC; anything else is no date (NULL) -- never a guess.
    #>
    param([Parameter(Mandatory)][string]$Expr)
    "COALESCE(TRY_CONVERT(datetime2(3), LEFT($Expr, 23), 127), TRY_CONVERT(datetime2(3), SWITCHOFFSET(TRY_CONVERT(datetimeoffset(3), $Expr), N'+00:00')))"
}

function Get-SIViewCiSetId {
    <#
        PURE. The identity of the CI list: the first 8 bytes (hex) of the SHA-256 of "key|column|type" per entry, one per
        line. Stored on every CI the list was filled for (sidata.Ci.CtxSet); the web app computes the same from its copy of
        the file, so a changed list makes every CI count as not filled until the next data sync filled it again.
    #>
    param([Parameter(Mandatory)]$List)
    $text = (@($List.ci) | ForEach-Object { '{0}|{1}|{2}' -f [string]$_.key, [string]$_.column, [string]$_.type }) -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
    [System.BitConverter]::ToString($hash, 0, 8).Replace('-', '')
}

function Get-SIViewTypeLength {
    <# PURE. 'NVARCHAR(400)' -> 400. #>
    param([Parameter(Mandatory)][string]$Type)
    [int]([regex]::Match($Type, '\((\d+)\)').Groups[1].Value)
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE FINDING CONTEXT (sidata.Finding columns) AND THE ISSUE CONTEXT (sidata.IssueContext), per collection
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataFindingContextSchemaCheckSql {
    <# 1 when the database carries every finding context column, Collection.ContextAt and sidata.IssueContext; else 0. #>
    param([Parameter(Mandatory)]$List)
    $parts = @(@($List.finding) | ForEach-Object { "COL_LENGTH('sidata.Finding', '{0}') IS NOT NULL" -f [string]$_.column })
    $parts += "COL_LENGTH('sidata.Collection', 'ContextAt') IS NOT NULL"
    $parts += "COL_LENGTH('sidata.Collection', 'ContextSet') IS NOT NULL"
    $parts += "OBJECT_ID('sidata.IssueContext') IS NOT NULL"
    $parts += @(@($List.finding) | Where-Object { [string]$_.issue } | ForEach-Object { "COL_LENGTH('sidata.IssueContext', '{0}') IS NOT NULL" -f [string]$_.issue })
    'SELECT CASE WHEN ' + ($parts -join ' AND ') + ' THEN 1 ELSE 0 END'
}

function Get-SIDataUncontextedSql {
    <#
        Complete collections whose context is not prepared -- new loads and, once, every collection loaded before the
        columns existed; a collection prepared for ANOTHER list (@Set = Get-SIViewFindingSetId: a field was added -- every
        collection once more); and a collection whose views' columns were derived again after its context (the derive
        rewrites the fix columns). Newest first.
    #>
    # #717: never a collection whose finding rows the retention removed
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter }   # #1226
    "SELECT CollectionId, CollectionTime FROM sidata.Collection WHERE Status = 'Complete' AND (ContextAt IS NULL OR ContextSet IS NULL OR ContextSet <> @Set OR (DerivedAt IS NOT NULL AND DerivedAt > ContextAt))$live ORDER BY CollectionTime DESC"
}

function Get-SIDataFindingContextSql {
    <#
        One FindingId range of one collection: every finding context column from DetailJson (the whole Risk Analysis row),
        parsed ONCE per finding (OPENJSON: its properties, only the list's kept). A column is the FIRST of its field names that has a value -- the same
        rule the web app applies to the row itself (an empty text and an empty list are passed over; a list is kept as its
        items, '; '-joined) -- cut at the column's length. The exploit column is words: each flag that is set, else 'no' when
        a flag is known. Re-running a range writes the same values.
    #>
    param([Parameter(Mandatory)]$List)
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($List.finding)) {
        foreach ($f in @($e.fields)) { if ($f -and -not $names.Contains([string]$f)) { $names.Add([string]$f) } }
        foreach ($g in @($e.flags)) { if ($g -and -not $names.Contains([string]$g.field)) { $names.Add([string]$g.field) } }
    }
    # #740 (a large customer 2026-10-17: 1,138,554 findings, 3 h+ silent): the fill read each finding's JSON as ~170 typed
    # NVARCHAR(MAX) columns (OPENJSON ... WITH, a text and an AS JSON column per field name) and worked every value out in
    # nested COALESCEs that SQL Server expands into repeated evaluations -- millions of pages per batch. Now each finding's
    # JSON is read ONCE as its own properties (OPENJSON without a schema: key, value, type), only the properties of the list
    # are kept, the value of each is worked out ONCE per property (a list joined only when it is a list), and the per-name
    # values are taken in ONE aggregate per finding. The same value as before for every field (key matched exactly, as the
    # path did; the scalar = a text / number / true-false; a list = its items; an object = its JSON text).
    $flagNames = New-Object System.Collections.Generic.HashSet[string]
    $fieldNames = New-Object System.Collections.Generic.HashSet[string]
    foreach ($e in @($List.finding)) {
        foreach ($g in @($e.flags)) { if ($g) { [void]$flagNames.Add([string]$g.field) } }
        foreach ($f in @($e.fields)) { if ($f) { [void]$fieldNames.Add([string]$f) } }
    }
    $agg = New-Object System.Collections.Generic.List[string]
    $keys = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $names.Count; $i++) {
        $lit = "N'" + $names[$i].Replace("'", "''") + "'"
        $keys.Add($lit)
        if ($fieldNames.Contains($names[$i])) { $agg.Add(("MAX(CASE WHEN o.[key] = {1} THEN p.V END) AS v{0}" -f $i, $lit)) }
        if ($flagNames.Contains($names[$i])) { $agg.Add(("MAX(CASE WHEN o.[key] = {1} THEN p.S END) AS s{0}" -f $i, $lit)) }
    }
    # the value of one field: its text; a list as its items; an object as its JSON text; nothing for '' and []
    $value = { param([int]$i) ('j.v{0}' -f $i) }
    # a value as a number, or none: a text longer than any number is none -- SQL Server answers TRY_CONVERT of a very long
    # text with "String or binary data would be truncated" instead of NULL, and that failed the fill of the whole collection
    $num = { param([string]$x) "TRY_CONVERT(float, CASE WHEN LEN($x) <= 4000 THEN CONVERT(nvarchar(4000), $x) END)" }
    # each column's new value (n.[column]), what it is set from, and how it is compared with what the row holds
    $set = New-Object System.Collections.Generic.List[string]
    $newv = New-Object System.Collections.Generic.List[string]
    $cmpNew = New-Object System.Collections.Generic.List[string]
    $cmpOld = New-Object System.Collections.Generic.List[string]
    # compared EXACTLY: a text as its bytes (never by the collation -- 'A' and 'a', 'x' and 'x ' are different values), a
    # number as its 8 bytes, a whole number and a date as they are
    $cmp = {
        param([string]$col, [string]$type)
        $how = '{0}.[' + $col + ']'
        if ($type -like 'NVARCHAR*') { $how = 'CONVERT(varbinary(max), {0}.[' + $col + '])' }
        elseif ($type -eq 'FLOAT') { $how = 'CONVERT(binary(8), {0}.[' + $col + '])' }
        $cmpNew.Add(($how -f 'n')); $cmpOld.Add(($how -f 'f'))
        $set.Add(("    [{0}] = n.[{0}]" -f $col))
    }
    foreach ($e in @($List.finding)) {
        $type = [string]$e.type
        $len = 0; if ($type -match '^NVARCHAR\(\d+\)$') { $len = Get-SIViewTypeLength -Type $type }
        $flags = @(@($e.flags) | Where-Object { $_ })
        if ($flags.Count -gt 0) {
            $on = New-Object System.Collections.Generic.List[string]
            $known = New-Object System.Collections.Generic.List[string]
            foreach ($g in $flags) {
                $i = $names.IndexOf([string]$g.field)
                $on.Add(("CASE WHEN LOWER(j.s{0}) = N'true' OR {2} <> 0 THEN N'{1}' END" -f $i, ([string]$g.words).Replace("'", "''"), (& $num ("j.s{0}" -f $i))))
                $known.Add(("j.s{0} IS NOT NULL" -f $i))
            }
            $newv.Add(("LEFT(COALESCE(NULLIF(CONCAT_WS(N'; ', {1}), N''), CASE WHEN {2} THEN N'no' END), {3}) AS [{0}]" -f [string]$e.column, ($on -join ', '), ($known -join ' OR '), $len))
            & $cmp ([string]$e.column) $type
            continue
        }
        $vals = @(@($e.fields) | Where-Object { $_ } | ForEach-Object { & $value ($names.IndexOf([string]$_)) })
        if ($vals.Count -eq 0) { continue }
        $expr = if ($vals.Count -eq 1) { $vals[0] } else { 'COALESCE(' + ($vals -join ', ') + ')' }
        # a text is cut at its column's length -- a column that holds the whole text (NVARCHAR(MAX): description,
        # remediation, evidence) is never cut; a number and a date are stored as such (a value that is none stays empty)
        $stored = "LEFT($expr, $len)"
        if ($type -eq 'NVARCHAR(MAX)') { $stored = $expr }
        elseif ($type -eq 'FLOAT') { $stored = & $num $expr }
        elseif ($type -eq 'INT') { $stored = "TRY_CONVERT(int, $(& $num $expr))" }
        elseif ($type -eq 'DATETIME2(3)') { $stored = Get-SIViewDateSql -Expr "CONVERT(nvarchar(64), $expr)" }
        $newv.Add(("{1} AS [{0}]" -f [string]$e.column, $stored))
        & $cmp ([string]$e.column) $type
    }
    # LOG VOLUME (2026-10-18: the database's log write at 100 % for hours of a full run): a finding whose prepared values are
    # already exactly these is NOT written again -- a collection prepared once more (a field was added to the list, its views
    # were derived again) rewrote every column of every finding, the same values, and an update is what the log is made of.
    # The values written are the same as before; the number returned is the findings of the range (written or not).
    @"
UPDATE f SET
$($set -join ",`r`n")
FROM sidata.Finding AS f
OUTER APPLY (
    SELECT $($agg -join ",`r`n           ")
    FROM OPENJSON(CASE WHEN ISJSON(f.DetailJson) = 1 AND LEFT(LTRIM(f.DetailJson), 1) = N'{' THEN f.DetailJson END) AS o
    CROSS APPLY (SELECT CASE WHEN o.[type] IN (1, 2, 3) THEN o.[value] END AS S,
                        CASE WHEN o.[type] IN (1, 2, 3) THEN NULLIF(o.[value], N'')
                             WHEN o.[type] = 4 THEN (SELECT STRING_AGG(CONVERT(nvarchar(max), e.[value]), N'; ') WITHIN GROUP (ORDER BY CONVERT(int, e.[key])) FROM OPENJSON(o.[value]) AS e WHERE e.[value] IS NOT NULL AND LTRIM(RTRIM(e.[value])) <> N'')
                             WHEN o.[type] = 5 THEN o.[value] END AS V) AS p
    WHERE o.[key] IN ($($keys -join ', '))
) AS j
CROSS APPLY (SELECT $($newv -join ",`r`n                    ")) AS n
WHERE f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto
  AND EXISTS (SELECT $($cmpNew -join ', ') EXCEPT SELECT $($cmpOld -join ', '));
SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @CollectionId AND FindingId > @After AND FindingId <= @Upto;
"@
}

# How many affected asset names an issue row carries inline (the most risky first); the number of affected assets is exact.
$script:SIDataIssueAssetNames = 20

function Get-SIDataIssueContextSql {
    <#
        ONE collection: sidata.IssueContext, replacing what the collection held, and Collection.ContextAt / ContextSet (the
        list it was prepared for, @Set) -- one transaction.
        A key is a CVE id or a configuration id; a finding belongs to the key it carries in EITHER column (what the views
        match: Cve = key OR ConfigurationId = key). Each context column is the DISTINCT items over every finding of the key
        (an item = a ';'-separated part of the finding's value), the most risky finding's first; the software is each
        finding's own list, else "product version (vendor)". A NUMBER column is the HIGHEST over the key's findings (the
        highest EPSS, the most attack paths) and a DATE column the EARLIEST (the earliest end of support, the earliest due
        date) -- what a person prioritises on. A text is never cut. Reads the finding context COLUMNS (never DetailJson).
        Returns the number of issue rows.
        -Timed (#1467, measurement only): the SAME statements with a time mark after each of its ten statement groups -- each mark
        a line of its own ending in '-- #1467 timing', so the statement without those lines is exactly the statement without
        -Timed -- and ONE more answer before the number: 'N|group=ms;group=ms;...' (the first answer, so a scalar read gets it;
        the number itself still follows as before). ConvertFrom-SIDataIssueContextTimed reads it.
    #>
    param([Parameter(Mandatory)]$List, [switch]$Timed)
    $by = @{}; foreach ($e in @($List.finding)) { $by[[string]$e.key] = [string]$e.column }
    $all = @(@($List.finding) | Where-Object { [string]$_.issue })
    $cols = @($all | Where-Object { [string]$_.type -like 'NVARCHAR*' })
    $typed = @($all | Where-Object { [string]$_.type -notlike 'NVARCHAR*' })
    $typedDecl = ''; $typedCols = ''; $typedAgg = ''; $typedSel = ''
    foreach ($e in $typed) {
        $agg = 'MAX'; if ([string]$e.type -eq 'DATETIME2(3)') { $agg = 'MIN' }
        $typedDecl += (", [{0}] {1} NULL" -f [string]$e.issue, [string]$e.type)
        $typedCols += (", [{0}]" -f [string]$e.issue)
        $typedAgg += (", {0}(f.[{1}]) AS [{2}]" -f $agg, [string]$e.column, [string]$e.issue)
        $typedSel += (", a.[{0}]" -f [string]$e.issue)
    }
    $values = New-Object System.Collections.Generic.List[string]
    $pivot = New-Object System.Collections.Generic.List[string]
    $n = 0
    foreach ($e in $cols) {
        $n++
        $src = "f.[{0}]" -f [string]$e.column
        if ([string]$e.key -eq 'fc.software' -and $by.ContainsKey('fc.software#product') -and $by.ContainsKey('fc.version') -and $by.ContainsKey('fc.vendor')) {
            $src = ("COALESCE(f.[{0}], f.[{1}] + CASE WHEN NULLIF(f.[{2}], N'') IS NOT NULL THEN N' ' + f.[{2}] ELSE N'' END + CASE WHEN NULLIF(f.[{3}], N'') IS NOT NULL THEN N' (' + f.[{3}] + N')' ELSE N'' END)" -f
                [string]$e.column, $by['fc.software#product'], $by['fc.version'], $by['fc.vendor'])
        }
        $values.Add(("({0}, CONVERT(nvarchar(max), {1}))" -f $n, $src))
        $pivot.Add(("MAX(CASE WHEN g.Col = {0} THEN g.T END) AS [{1}]" -f $n, [string]$e.issue))
    }
    $names = ($cols | ForEach-Object { '[{0}]' -f [string]$_.issue }) -join ', '
    $pnames = ($cols | ForEach-Object { 'p.[{0}]' -f [string]$_.issue }) -join ', '
    # #1213 B3 (SCALE-3): the collection's findings are READ ONCE -- the columns the issue rows are made of, of the findings that
    # carry a CVE or a configuration id, into #f (keyed on FindingId) -- and every step below reads #f instead of reading the
    # wide finding rows again (four reads of sidata.Finding before: the two key sides, the items, the counts, the asset
    # names). The same rows, the same values (SELECT ... INTO keeps each column's type and collation).
    $fset = New-Object System.Collections.Generic.List[string]
    $addF = { param([string]$c) if ($c -and -not ($fset | Where-Object { $_ -ieq $c })) { $fset.Add($c) } }
    foreach ($c in 'FindingId', 'Cve', 'ConfigurationId', 'RiskScore', 'AssetKey', 'AssetName') { & $addF $c }
    foreach ($e in $cols) {
        & $addF ([string]$e.column)
        if ([string]$e.key -eq 'fc.software' -and $by.ContainsKey('fc.software#product') -and $by.ContainsKey('fc.version') -and $by.ContainsKey('fc.vendor')) {
            & $addF $by['fc.software#product']; & $addF $by['fc.version']; & $addF $by['fc.vendor']
        }
    }
    foreach ($e in $typed) { & $addF ([string]$e.column) }
    $fsel = ($fset | ForEach-Object { 'f.[{0}]' -f $_ }) -join ', '
    # LOG VOLUME (2026-10-18): a row that is already exactly this is kept, not removed and written again (a collection prepared
    # once more rewrote every issue row, the same values). Compared EXACTLY: a text as its bytes, a number as its 8 bytes.
    # Every column the table has is one of these -- else (a column this list does not know) the collection's rows are all
    # replaced, as before, so what the table holds is always exactly what was worked out.
    $known = @('CollectionId', 'IssueKey', 'Findings', 'Assets', 'AssetNamesShown', 'AssetNames') + @($all | ForEach-Object { [string]$_.issue })
    $knownSql = ($known | ForEach-Object { "N'$_'" }) -join ', '
    $cmpX = New-Object System.Collections.Generic.List[string]; $cmpT = New-Object System.Collections.Generic.List[string]
    foreach ($c in @(@('IssueKey', 'NVARCHAR'), @('Findings', 'INT'), @('Assets', 'INT'), @('AssetNamesShown', 'INT'), @('AssetNames', 'NVARCHAR')) + @($all | ForEach-Object { , @([string]$_.issue, [string]$_.type) })) {
        $how = '{0}.[' + $c[0] + ']'
        if ($c[1] -like 'NVARCHAR*') { $how = 'CONVERT(varbinary(max), {0}.[' + $c[0] + '])' } elseif ($c[1] -eq 'FLOAT') { $how = 'CONVERT(binary(8), {0}.[' + $c[0] + '])' }
        $cmpX.Add(($how -f 'x')); $cmpT.Add(($how -f 't'))
    }
    $sql = @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
-- #1432 ONE SPELLING, EVERY RUN: a key, an item and an asset name are grouped ignoring case and trailing blanks (the database's
-- collation), and the spelling a group kept was whichever the plan met first -- two runs over the same rows stored 'CVE-1' once
-- and 'cve-1 ' the next time. Each is now the group's BYTE-FIRST spelling: the smallest by its UTF-16LE bytes, with an end mark
-- (0x01) added before the compare so that two spellings that differ only by trailing blanks or trailing zero bytes -- which a
-- text compare, and even a plain binary compare, calls equal -- are told apart (the mark is taken off again); the groups, their
-- counts and their order are unchanged.
-- the collection's findings, read ONCE (#1213 B3): only the findings that carry a key, only the columns used below
SELECT $fsel INTO #f FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId AND ((f.Cve IS NOT NULL AND f.Cve <> N'') OR (f.ConfigurationId IS NOT NULL AND f.ConfigurationId <> N''));
CREATE UNIQUE CLUSTERED INDEX CX_f ON #f (FindingId);
CREATE TABLE #k (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, FindingId BIGINT NOT NULL, Rn INT NOT NULL, PRIMARY KEY (K, FindingId));
WITH m AS (
    SELECT f.Cve AS K, f.FindingId, f.RiskScore FROM #f AS f WHERE f.Cve IS NOT NULL AND f.Cve <> N''
    UNION
    SELECT f.ConfigurationId, f.FindingId, f.RiskScore FROM #f AS f WHERE f.ConfigurationId IS NOT NULL AND f.ConfigurationId <> N''
)
INSERT #k (K, FindingId, Rn)
SELECT m.K, m.FindingId, ROW_NUMBER() OVER (PARTITION BY m.K ORDER BY m.RiskScore DESC, m.FindingId) FROM m;
-- #1432 (a large install: the prepared context 4 h): each key's column VALUES are made distinct first (byte for byte, the most
-- risky finding's place kept: MIN(Rn)) and only those are split into items -- the findings of one CVE carry the same
-- description, remediation, fix ... thousands of times, and every copy was split and sorted. The items and their places are
-- the same as before: an item's place is the lowest place of any finding whose value holds it, which is the lowest place of
-- the distinct values that hold it.
-- (grouped on the value's SHA-256 and length only -- never on the long text itself, which a grouping sorts and spills -- and the
-- value then read from ONE finding of each group: every finding of a group holds exactly these bytes)
CREATE TABLE #u0 (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Col TINYINT NOT NULL, Rn INT NOT NULL, F BIGINT NOT NULL);
INSERT #u0 (K, Col, Rn, F)
SELECT k.K, c.Col, MIN(k.Rn), MIN(k.FindingId)
FROM #k AS k
JOIN #f AS f ON f.FindingId = k.FindingId
CROSS APPLY (VALUES $($values -join ",`r`n                    ")) AS c (Col, V)
WHERE c.V IS NOT NULL
GROUP BY k.K, c.Col, HASHBYTES('SHA2_256', CONVERT(varbinary(max), c.V)), DATALENGTH(c.V);
CREATE TABLE #u (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Col TINYINT NOT NULL, V NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL, Rn INT NOT NULL);
INSERT #u (K, Col, V, Rn)
SELECT u.K, u.Col, c.V, u.Rn
FROM #u0 AS u
JOIN #f AS f ON f.FindingId = u.F
CROSS APPLY (VALUES $($values -join ",`r`n                    ")) AS c (Col, V)
WHERE c.Col = u.Col;
CREATE TABLE #v (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Col TINYINT NOT NULL, Item NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL, Rn INT NOT NULL);
INSERT #v (K, Col, Item, Rn)
SELECT u.K, u.Col, LTRIM(RTRIM(s.[value])), u.Rn
FROM #u AS u
CROSS APPLY STRING_SPLIT(u.V, N';') AS s
WHERE LTRIM(RTRIM(s.[value])) <> N'';
-- (the distinct values are split: they leave tempdb now, never next to the items until the statement ends)
DROP TABLE #u0, #u;
CREATE TABLE #a (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Findings INT NOT NULL, Assets INT NOT NULL$typedDecl);
INSERT #a (K, Findings, Assets$typedCols)
SELECT CONVERT(nvarchar(256), SUBSTRING(MIN(CONVERT(varbinary(512), k.K) + 0x01), 1, DATALENGTH(MIN(CONVERT(varbinary(512), k.K) + 0x01)) - 1)) COLLATE DATABASE_DEFAULT, COUNT(*), COUNT(DISTINCT f.AssetKey)$typedAgg
FROM #k AS k JOIN #f AS f ON f.FindingId = k.FindingId
GROUP BY k.K;
CREATE TABLE #n (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Shown INT NOT NULL, Names NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NULL);
WITH nm AS (
    SELECT k.K, CONVERT(nvarchar(400), SUBSTRING(MIN(CONVERT(varbinary(800), f.AssetName) + 0x01), 1, DATALENGTH(MIN(CONVERT(varbinary(800), f.AssetName) + 0x01)) - 1)) COLLATE DATABASE_DEFAULT AS AssetName, MIN(k.Rn) AS Rn
    FROM #k AS k JOIN #f AS f ON f.FindingId = k.FindingId
    WHERE f.AssetName IS NOT NULL AND LTRIM(RTRIM(f.AssetName)) <> N''
    GROUP BY k.K, f.AssetName
), r AS (
    SELECT nm.K, nm.AssetName, nm.Rn, ROW_NUMBER() OVER (PARTITION BY nm.K ORDER BY nm.Rn, nm.AssetName) AS P FROM nm
)
INSERT #n (K, Shown, Names)
SELECT r.K, COUNT(*), STRING_AGG(CONVERT(nvarchar(max), r.AssetName), N', ') WITHIN GROUP (ORDER BY r.P)
FROM r WHERE r.P <= $($script:SIDataIssueAssetNames)
GROUP BY r.K;
SELECT TOP (0) CollectionId, IssueKey, Findings, Assets, AssetNamesShown, AssetNames, $names$typedCols INTO #ic FROM sidata.IssueContext;
WITH d AS (
    SELECT v.K, v.Col, CONVERT(nvarchar(max), SUBSTRING(MIN(CONVERT(varbinary(max), v.Item) + 0x01), 1, DATALENGTH(MIN(CONVERT(varbinary(max), v.Item) + 0x01)) - 1)) COLLATE DATABASE_DEFAULT AS Item, MIN(v.Rn) AS Rn FROM #v AS v GROUP BY v.K, v.Col, v.Item
), g AS (
    SELECT d.K, d.Col, STRING_AGG(CONVERT(nvarchar(max), d.Item), N'; ') WITHIN GROUP (ORDER BY d.Rn, d.Item) AS T
    FROM d GROUP BY d.K, d.Col
), p AS (
    SELECT g.K, $($pivot -join ",`r`n           ")
    FROM g GROUP BY g.K
)
-- #1467 the pivot is STORED first (one row per key), then joined: joined straight from the CTE the plan could compute the
-- items' aggregates again for every key (100,000 findings: 231 s on one core, against 4 s for the same rows at 300,000) -- the
-- same expressions, the same groups; every value is fixed by its group (the items of a key and column are told apart by the
-- collation and ordered by place, then item), so the rows are the same bytes whatever the plan
-- (3.1.82 #1563) EVERY GROUPING HERE IS A STREAM AGGREGATE (ORDER GROUP): at a large install (620,000 findings) the plan once
-- made the pivot's grouping a HASH aggregate over its 36 nvarchar(max) MAX() columns (estimated 11,863 keys, 183,000 real): it
-- spilled 233 GB of tempdb in 5,503 s and failed; the same statement with the stream aggregate (its plan on every night before
-- and after) took 18-41 s. The hint names that plan's own shape; the groups and their values do not change
SELECT p.* INTO #p FROM p OPTION (ORDER GROUP);
CREATE UNIQUE CLUSTERED INDEX CX_p ON #p (K);
INSERT #ic (CollectionId, IssueKey, Findings, Assets, AssetNamesShown, AssetNames, $names$typedCols)
SELECT @CollectionId, a.K, a.Findings, a.Assets, ISNULL(nn.Shown, 0), nn.Names, $pnames$typedSel
FROM #a AS a
LEFT JOIN #n AS nn ON nn.K = a.K
LEFT JOIN #p AS p ON p.K = a.K;
DECLARE @n INT = @@ROWCOUNT;
DROP TABLE #v, #p;
-- the compare below looks up each stored row's IssueKey in #ic: without this index every stored row scanned all of #ic
-- (rows x rows -- a large install's DELETE ran 2 h+ at 2.6 billion page reads on 2026-11-30); same rows, same values
CREATE CLUSTERED INDEX CX_ic ON #ic (IssueKey);
DECLARE @whole bit = CASE WHEN EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.IssueContext') AND name NOT IN ($knownSql)) THEN 1 ELSE 0 END;
BEGIN TRAN;
IF @whole = 1
    DELETE FROM sidata.IssueContext WHERE CollectionId = @CollectionId;
ELSE
    DELETE t FROM sidata.IssueContext AS t
    WHERE t.CollectionId = @CollectionId
      AND NOT EXISTS (SELECT 1 FROM #ic AS x WHERE x.IssueKey = t.IssueKey
                      AND NOT EXISTS (SELECT $($cmpX -join ', ') EXCEPT SELECT $($cmpT -join ', ')));
INSERT sidata.IssueContext (CollectionId, IssueKey, Findings, Assets, AssetNamesShown, AssetNames, $names$typedCols)
SELECT x.CollectionId, x.IssueKey, x.Findings, x.Assets, x.AssetNamesShown, x.AssetNames, $(($cols | ForEach-Object { 'x.[{0}]' -f [string]$_.issue }) -join ', ')$($typedCols.Replace(', [', ', x.['))
FROM #ic AS x
WHERE NOT EXISTS (SELECT 1 FROM sidata.IssueContext AS t WHERE t.CollectionId = @CollectionId AND t.IssueKey = x.IssueKey);
UPDATE sidata.Collection SET ContextAt = SYSUTCDATETIME(), ContextSet = @Set WHERE CollectionId = @CollectionId;
COMMIT;
SELECT @n;
"@
    if (-not $Timed) { return $sql }
    Add-SIDataIssueContextTiming -Sql $sql
}

# #1467 the issue rows' ten statement groups, each with the text its time mark follows (the end of the group's last
# statement). Each anchor occurs exactly once in the statement; a mark after the INSERT #ic would change @@ROWCOUNT, so the
# group 'items and pivot' is marked after the DECLARE @n that reads it.
$script:SIDataIssueTimingMarks = @(
    @('read findings',   'CREATE UNIQUE CLUSTERED INDEX CX_f ON #f (FindingId);'),
    @('keys',            'ORDER BY m.RiskScore DESC, m.FindingId) FROM m;'),
    @('distinct values', 'HASHBYTES(''SHA2_256'', CONVERT(varbinary(max), c.V)), DATALENGTH(c.V);'),
    @('values read',     'WHERE c.Col = u.Col;'),
    @('items split',     'DROP TABLE #u0, #u;'),
    @('counts',          "FROM #k AS k JOIN #f AS f ON f.FindingId = k.FindingId`nGROUP BY k.K;"),
    @('asset names',     'GROUP BY r.K;'),
    @('items and pivot', 'CREATE UNIQUE CLUSTERED INDEX CX_p ON #p (K);'),
    @('joined',          'DECLARE @n INT = @@ROWCOUNT;'),
    @('write',           'COMMIT;')
)
$script:SIDataIssueTimingTag = '-- #1467 timing'
# #1467 which failures of the timed issue rows are Azure SQL's platform answers (a timeout, a deadlock, throttling, a failover):
# THE shared classifier Test-SISqlStatementTransient (engine\_shared\SI-SqlRetry.ps1). Such a failure fails the step as before --
# the statement as it is would meet the same database, and a second full run is never started on it
if (-not (Get-Command -Name Test-SISqlStatementTransient -ErrorAction SilentlyContinue)) {
    $sqlRetryFile = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-SqlRetry.ps1')
    if (Test-Path -LiteralPath $sqlRetryFile) { . $sqlRetryFile }
}

function Add-SIDataIssueContextTiming {
    <#
        PURE. The issue rows' statement (-Sql, Get-SIDataIssueContextSql) with its time marks: a declaration after SET XACT_ABORT
        ON, one mark line after each group's anchor and, after COMMIT's mark, one answer 'N|group=ms;...' before 'SELECT @n;'.
        Every added line ends in the timing tag; nothing else is changed. THROWS when an anchor is not there exactly once.
    #>
    param([Parameter(Mandatory)][string]$Sql)
    # (the statement's own lines end as its source file's do, the lists joined into it end in CR LF: each added line ends as
    # the line it follows does)
    $tag = $script:SIDataIssueTimingTag
    $at = {
        param([string]$Text, [string]$Anchor)
        $re = [regex]::Escape($Anchor).Replace('\n', '\r?\n')
        $ms = [regex]::Matches($Text, $re)
        if ($ms.Count -ne 1) { throw ("the issue context statement is not in the shape its timing knows ({0})" -f $Anchor) }
        $e = $Text.IndexOf("`n", $ms[0].Index + $ms[0].Length, [StringComparison]::Ordinal)
        if ($e -lt 0) { throw ("the issue context statement is not in the shape its timing knows ({0}: no line end)" -f $Anchor) }
        $eol = $(if ($e -gt 0 -and $Text[$e - 1] -eq "`r") { "`r`n" } else { "`n" })
        [pscustomobject]@{ At = $e + 1; Eol = $eol }
    }
    $out = $Sql
    $p = & $at $out 'SET XACT_ABORT ON;'
    $out = $out.Insert($p.At, ("DECLARE @tm nvarchar(max) = N'', @t0 datetime2(7) = SYSUTCDATETIME(); {0}{1}" -f $tag, $p.Eol))
    foreach ($m in $script:SIDataIssueTimingMarks) {
        $p = & $at $out $m[1]
        $line = "SET @tm = CONCAT(@tm, N'{0}=', DATEDIFF(millisecond, @t0, SYSUTCDATETIME()), N';'); SET @t0 = SYSUTCDATETIME(); {1}{2}" -f $m[0], $tag, $p.Eol
        if ($m[0] -eq 'write') { $line += ("SELECT CONCAT(@n, N'|', @tm); {0}{1}" -f $tag, $p.Eol) }
        $out = $out.Insert($p.At, $line)
    }
    $out
}

function Remove-SIDataIssueContextTiming {
    <# PURE. A statement with every line that ends in the timing tag taken out (what -Timed added) -- the tests' proof. #>
    param([Parameter(Mandatory)][string]$Sql)
    [regex]::Replace($Sql, ('(?m)^[^\r\n]*' + [regex]::Escape($script:SIDataIssueTimingTag) + '\r?\n'), '')
}

function ConvertFrom-SIDataIssueContextTimed {
    <#
        PURE. The answer of the timed issue statement -> @{ Issues = the number of issue rows; Groups = @(@{ Name; Seconds }) }.
        An answer without the times (a number: a seam that answers as before) is its number and no groups. Never throws.
    #>
    param($Value)
    $out = [ordered]@{ Issues = 0L; Groups = @(); Read = $true }
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return [pscustomobject]$out }
    $s = [string]$Value
    $bar = $s.IndexOf('|')
    if ($bar -lt 0) { try { $out.Issues = [long]$Value } catch { $out.Issues = 0L }; return [pscustomobject]$out }
    $n = 0L; if (-not [long]::TryParse($s.Substring(0, $bar), [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $out.Read = $false }; $out.Issues = $n
    $g = New-Object System.Collections.Generic.List[object]
    foreach ($part in $s.Substring($bar + 1).Split(';')) {
        $eq = $part.LastIndexOf('='); if ($eq -le 0) { continue }
        $ms = 0L; if (-not [long]::TryParse($part.Substring($eq + 1), [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$ms)) { continue }
        $g.Add([pscustomobject]@{ Name = $part.Substring(0, $eq); Seconds = ($ms / 1000.0) })
    }
    $out.Groups = $g.ToArray()
    [pscustomobject]$out
}

# (3.1.82 #1563) THE ISSUE ROWS' FIRST ATTEMPT IS BOUNDED BY THEIR OWN MEASURED TIME. A large install's issue rows took 18-41 s
# on every night but one, when a new plan ran 5,503 s and failed on the tempdb quota before the statement ran again as it is.
# The first attempt (the timed form, every data sync) now ends at a limit worked out from this install's own newest times of
# the same block ('view context: issue rows (collection N)' in cfg.StepPhaseTime, read where the data sync writes it):
# FACTOR x the SLOWEST of the newest five -- per finding, at this collection's findings, when every one of those collections
# is still there to be counted (else the slowest in seconds) -- never under FLOOR seconds. The slowest, not the median: the
# limit must never stop a run as slow as one this install already finished (review round 1: a median of five never moved
# after one slow run, so the limit locked itself in). Every time the block took is recorded -- the plain run after a stopped
# attempt too -- so a run that is really larger raises the next limit at once. The price, said plainly: ONE slow run (a slow
# plain run after a stopped attempt too) loosens the limit for the next FIVE runs, until it leaves the newest five; scaling by
# findings never lifts the limit above FACTOR x the slowest in seconds (review round 2). No times yet = no limit. A first
# attempt that reaches the limit is stopped (one transaction, XACT_ABORT: nothing of it is kept), said in ONE line, and the
# statement runs again as a new statement without a limit -- its rows are needed (rule 5: measured, never a fixed cap).
# FACTOR and FLOOR are Invoke-SIDataViewContext's -IssueLimitFactor / -IssueLimitFloorSeconds (defaults below there).

function Get-SIDataIssueRowsTimesSql {
    <# READS ONLY. The newest five measured times of the issue rows block (Phase names its collection; Seconds), newest first;
       none when there is no table. Read through the database the times are written to (the data sync's settings seam). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.StepPhaseTime') IS NULL
    SELECT CAST(NULL AS nvarchar(128)) AS Phase, CAST(NULL AS float) AS Seconds WHERE 1 = 0;
ELSE
    SELECT TOP (5) p.Phase, p.Seconds FROM cfg.StepPhaseTime AS p
    WHERE p.Job = N'asset-datasync' AND p.Phase LIKE N'view context: issue rows (collection %' AND p.Seconds > 0
    ORDER BY p.StepPhaseTimeId DESC;
'@
}

function ConvertTo-SIDataIssueRowsTimes {
    <# PURE. The times read (Phase, Seconds) -> @(@{ CollectionId (0 = not named); Seconds }), newest first. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    @(foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $s = & $get $r 'Seconds'; if ($null -eq $s -or $s -is [System.DBNull]) { continue }
        $m = [regex]::Match([string](& $get $r 'Phase'), '\(collection (\d+)\)\s*$')
        [pscustomobject]@{ CollectionId = $(if ($m.Success) { [long]$m.Groups[1].Value } else { 0L }); Seconds = [double]$s; Findings = -1L }
    })
}

function Get-SIDataIssueRowsLimit {
    <#
        PURE. The first attempt's limit. -Times: @(@{ Seconds; Findings (that collection's; <= 0 = not known) }), the newest
        five; -Findings: this collection's (<= 0 = not known). Answers @{ Seconds (0 = no limit); Base (the slowest, scaled);
        Runs; Scaled; Basis (the words of the warning) }.
    #>
    param([AllowEmptyCollection()][object[]]$Times = @(), [long]$Findings = -1, [double]$Factor = 5, [double]$FloorSeconds = 60)
    $t = @(@($Times) | Where-Object { $null -ne $_ -and [double]$_.Seconds -gt 0 } | Select-Object -First 5)
    if ($t.Count -eq 0) { return [pscustomobject]@{ Seconds = 0; Base = 0.0; Runs = 0; Scaled = $false; Basis = '' } }
    $scaled = $Findings -gt 0 -and @($t | Where-Object { [long]$_.Findings -le 0 }).Count -eq 0
    $slowest = (@($t | ForEach-Object { [double]$_.Seconds }) | Measure-Object -Maximum).Maximum
    if ($scaled) {
        # (review round 2) scaled by this collection's findings, but NEVER above the slowest in seconds: a small collection's
        # time per finding times a very large collection must not lift the limit so high that it stops nothing -- scaling only
        # ever lowers it (a smaller collection than the slowest)
        $per = (@($t | ForEach-Object { [double]$_.Seconds / [double]$_.Findings }) | Measure-Object -Maximum).Maximum
        $base = [Math]::Min($per * $Findings, $slowest)
        $basis = ('{0} x the slowest of its newest {1} run(s) at this collection''s {2:N0} findings: {3:N1} s, never above their slowest {4:N1} s' -f $Factor, $t.Count, $Findings, $base, $slowest)
    } else {
        $base = $slowest
        $basis = ('{0} x the slowest of its newest {1} run(s), {2:N1} s' -f $Factor, $t.Count, $base)
    }
    $lim = [int][Math]::Ceiling([Math]::Max($FloorSeconds, $Factor * $base))
    [pscustomobject]@{ Seconds = $lim; Base = $base; Runs = $t.Count; Scaled = $scaled; Basis = $basis }
}

function Test-SIDataIssueLimitReached {
    <# PURE. Did a statement run with a call limit end at that limit (a client 'execution timeout', SQL -2)? Never throws. #>
    param($ErrorRecord)
    try {
        $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord } else { $null }
        if ($null -eq $ex) { return ([string]$ErrorRecord -match '(?i)execution timeout expired|timeout period elapsed') }
        while ($ex) {
            if ($ex -is [System.Data.SqlClient.SqlException] -and $ex.Number -eq -2) { return $true }
            if ([string]$ex.Message -match '(?i)execution timeout expired|timeout period elapsed') { return $true }
            $ex = $ex.InnerException
        }
    } catch { }
    $false
}

function Get-SIDataFindingContextBoundsSql {
    <#
        The FindingId range of one collection and its number of findings (for the progress line). Reads the clustered key
        (sidata.Finding PK_Finding = CollectionId, FindingId): a seek, never a scan of other collections.
    #>
    "SELECT MIN(FindingId) AS Lo, MAX(FindingId) AS Hi, COUNT_BIG(*) AS N FROM sidata.Finding WHERE CollectionId = @CollectionId"
}

function Format-SIDataFillProgress {
    <#
        PURE. The progress of a field fill in plain words: "field fill: rows 120,000 of 1,138,554, about 25 min left". The
        time left is the pace so far; under a minute it says "less than a minute left", with nothing done yet "working".
    #>
    param([long]$Done, [long]$Total, [double]$Seconds)
    if ($Total -lt $Done) { $Total = $Done }
    $text = 'field fill: rows {0:N0} of {1:N0}' -f $Done, $Total
    if ($Done -le 0 -or $Seconds -le 0) { return "$text, working" }
    $left = ($Total - $Done) * ($Seconds / $Done)
    if ($left -lt 60) { return "$text, less than a minute left" }
    '{0}, about {1:N0} min left' -f $text, [Math]::Ceiling($left / 60)
}

function Get-SIDataContextMarkName {
    <# PURE. The resume mark of one collection's field fill for one list (sidata.ViewState.Name, at most 64). #>
    param([Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][string]$SetId)
    ('ctx:{0}:{1}' -f $CollectionId, $SetId)
}

function Get-SIDataContextMarkReadSql {
    <#
        The FindingId up to which a collection's field fill is complete, or nothing. A mark written BEFORE the collection's
        views were derived again (Collection.DerivedAt after it) is not used: the derive rewrote the columns the fill reads.
    #>
    "IF OBJECT_ID('sidata.ViewState') IS NOT NULL SELECT TOP (1) v.Value FROM sidata.ViewState AS v JOIN sidata.Collection AS c ON c.CollectionId = @CollectionId WHERE v.Name = @Name AND (c.DerivedAt IS NULL OR c.DerivedAt <= v.UpdatedAt);"
}

function Get-SIDataContextMarkWriteSql {
    <# Keep the resume mark (@Name, @Value = the FindingId up to which every range is filled). #>
    "IF OBJECT_ID('sidata.ViewState') IS NOT NULL BEGIN UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = @Name; IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (@Name, @Value); END"
}

function Get-SIDataContextLeftOutPrint {
    <# PURE. #1488 the reports a field fill left out, as ONE fixed-width value (64 hex characters, the SHA-256 of the SORTED,
       distinct report numbers '.'-joined): it always fits sidata.ViewState.Value, however many reports are left out. #>
    param([AllowEmptyCollection()][int[]]$Reports = @())
    $t = 'er1|' + ((@($Reports | Sort-Object -Unique) | ForEach-Object { [string]$_ }) -join '.')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)) } finally { $sha.Dispose() }
    -join @($h | ForEach-Object { $_.ToString('X2') })
}

function Test-SIDataContextResumeOk {
    <# PURE. #1488 may a field fill go on from its resume mark? Only when the record of the reports the last run left out is
       there and names EXACTLY the reports left out now (-Now, Get-SIDataContextLeftOutPrint). No record, an empty one, one in
       another form (a list written before) = no. #>
    param([AllowNull()]$Recorded, [Parameter(Mandatory)][string]$Now)
    if ($null -eq $Recorded -or $Recorded -is [System.DBNull]) { return $false }
    $r = ([string]$Recorded).Trim()
    ($r -match '^[0-9A-F]{64}$') -and [string]::Equals($r, $Now, [StringComparison]::Ordinal)
}
function Get-SIDataContextMarkClearSql {
    <# The collection is prepared: its resume mark goes. #>
    "IF OBJECT_ID('sidata.ViewState') IS NOT NULL DELETE FROM sidata.ViewState WHERE Name = @Name;"
}

function Get-SIDataFillWorkers {
    <#
        How many field-fill ranges run at once: the database's own cores (sys.dm_user_db_resource_governance.cpu_limit --
        what a vCore tier gives it), else the schedulers the database sees (a DTU tier answers cpu_limit 0: measured at a
        large customer's S7, 2026-10-22: 12 schedulers, max DOP 8), else 2. A measurement of the database, never a fixed
        count; the fill gives one back each time the database is saturated (SI-SqlPacing.ps1).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    # #881 each view read on its own, each refusal its own: an identity without VIEW DATABASE PERFORMANCE STATE (a data sync
    # failed on it at one install) is refused the first at compile time -- the whole statement, past its TRY -- so the
    # schedulers are asked separately, and a refusal of both is the default, never a failure
    $reads = @(
        'SELECT MAX(cpu_limit) FROM sys.dm_user_db_resource_governance WHERE database_id = DB_ID();'
        "SELECT COUNT(*) FROM sys.dm_os_schedulers WHERE status = N'VISIBLE ONLINE';"
    )
    $n = 0
    foreach ($sql in $reads) {
        try { $v = & $Invoke $sql @{} 'scalar'; if ($null -ne $v -and -not ($v -is [System.DBNull])) { $n = [int]$v } } catch { $n = 0 }
        if ($n -ge 1) { break }
    }
    if ($n -lt 1) { $n = 2 }
    [Math]::Max(1, $n)
}

function Get-SIDataRangeRetryWait {
    <#
        PURE. #1181: the pause (seconds) before range attempt -Attempt + 1, or $null when the range is not tried again. A range is
        tried again only when its error is a brief PLATFORM failure -- the connection could not be opened at the network level
        (Test-SISqlConnectTransient: "No such host is known", "network-related or instance-specific", a reset, 40613 ...) or the
        statement met one of Azure SQL's platform answers / lost its session (Test-SISqlStatementTransient) -- and -Attempt (the
        number of retries this range has had so far + 1) is within -Waits. A query defect (a syntax error, a type mismatch, a
        permission, a full database) is never tried again (rule 4). Without the shared classification loaded: never.
    #>
    param([AllowNull()]$ErrorRecord, [int]$Attempt, [int[]]$Waits)
    if ($null -eq $ErrorRecord -or $Attempt -lt 1 -or $Attempt -gt @($Waits).Count) { return $null }
    $net = (Get-Command -Name Test-SISqlConnectTransient -ErrorAction SilentlyContinue) -and (Test-SISqlConnectTransient -ErrorRecord $ErrorRecord)
    $stmt = (Get-Command -Name Test-SISqlStatementTransient -ErrorAction SilentlyContinue) -and (Test-SISqlStatementTransient -ErrorRecord $ErrorRecord)
    if (-not ($net -or $stmt)) { return $null }
    [int]@($Waits)[$Attempt - 1]
}

function Get-SIDataRangeErrorLine {
    <# PURE. #1181: a range's error in one short line for the log: the innermost message (the driver's own words, without
       PowerShell's 'Exception calling "Open"' wrapper), its first line; a long one keeps its start and its end (the cause). #>
    param([AllowNull()]$ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    $msg = ''
    if ($ex -is [System.Exception]) { while ($ex) { if ([string]$ex.Message) { $msg = [string]$ex.Message }; $ex = $ex.InnerException } }
    else { $msg = [string]$ErrorRecord }
    $line = (($msg -split "`n")[0]).Trim()
    # a wrapper that carries the driver's words only in its text (no inner exception): those words
    while ($line -match '^Exception calling "[^"]+" with "\d+" argument\(s\): "(.*)"$') { $line = $Matches[1].Trim() }
    # long: its start and its END (the driver says the cause last: "... error: 0 - No such host is known.)")
    if ($line.Length -gt 240) { $line = $line.Substring(0, 110) + ' ... ' + $line.Substring($line.Length - 125) }
    $line
}

function Invoke-SIDataParallelRanges {
    <#
        Runs -Sql (parameters @CollectionId, @After, @Upto; answers a row count) for every range of -Ranges (@(after, upto)
        pairs) AT ONCE, each on its own connection (-ConnectionInfo: the seam's SIConnectionInfo -- connection string and a
        current token), with no command time limit; waits for all of them. Answers @{ N; Ms } per range; the first error of
        any range is thrown after every range has ended (a range is idempotent: the next run fills it again).
        -Params: more parameters every range's statement takes (the findings per CI: the rating bands); -UpperName: the
        name the range's upper bound goes by (the findings per CI's key ranges call it @Upper).
    #>
    # THE WATCHDOG (owner 2026-11-10, a large install: the data sync waited 4 hours in silence on ONE range of a field fill --
    # the database idle, nothing said, nobody told): still no time limit on a statement that WORKS (no fixed limits), but the
    # wait is watched. -Log: about once a minute, while ranges are still out, one line saying what each waits on (its wait
    # type, how long, and the session that blocks it with that session's program, host and statement) -- read from the
    # database's own request views over a separate connection. A range that has made NO progress for -StallSeconds (it is
    # waiting on a lock / is blocked, or its session has gone) is cancelled and filled again (a range is idempotent); a
    # range stalled a second time ends the call with an error naming what it waited on -- the caller's step then says so and
    # goes on, never a silent hang.
    # A BRIEF NETWORK FAILURE IS TRIED AGAIN (#1181, a large install 2026-11-11: a range lost its session, its new connection
    # then failed with "No such host is known" -- a name look-up that failed for a moment -- and the whole field fill was given
    # up; the next step ran an hour longer reading what was not prepared). Rule 4: a PLATFORM failure is retried in the run. A
    # range whose connection cannot be opened at the network level, or whose statement lost its session / met one of Azure
    # SQL's platform answers (Get-SIDataRangeRetryWait), starts again on a new connection after a pause (-RetryWaits, default
    # Get-SISqlConnectRetryWaits: 4 more attempts over about 1.5 minutes), and the log says so in one plain line. A range is
    # idempotent, so this is safe; the other ranges keep running meanwhile. A query defect is never tried again; past the last
    # attempt the error ends the call exactly as before.
    param([Parameter(Mandatory)][scriptblock]$ConnectionInfo, [Parameter(Mandatory)][string]$Sql, [Parameter(Mandatory)][long]$CollectionId,
          [Parameter(Mandatory)][object[]]$Ranges, [hashtable]$Params, [string]$UpperName = 'Upto',
          [scriptblock]$Log, [int]$StallSeconds = 900, [int]$WatchSeconds = 60,
          # what the ranges do and the watch's name in its lines (the clean-up of old data uses this helper too)
          [string]$What = 'the field fill', [string]$Watch = 'fill watch  ',
          # #1181 the pauses (seconds) before each new attempt of a range after a brief network failure
          [int[]]$RetryWaits,
          # TESTS ONLY: the text of a script block run for each range in place of the database statement (the same
          # parameters as the range's own work); never set by the product
          [string]$RangeRunner)
    if (-not $PSBoundParameters.ContainsKey('RetryWaits')) {
        $RetryWaits = if (Get-Command -Name Get-SISqlConnectRetryWaits -ErrorAction SilentlyContinue) { @(Get-SISqlConnectRetryWaits) } else { @(5, 10, 20, 45) }
    }
    if ($Log -and $Watch -cne 'fill watch  ') { $watchLog = $Log; $watchName = $Watch; $Log = { param($l, $m) & $watchLog $l (([string]$m) -replace '^fill watch  :', ($watchName + ':') -replace ' is filled again ', ' runs again ') }.GetNewClosure() }
    $info = & $ConnectionInfo
    $more = @{}; if ($Params) { foreach ($k in $Params.Keys) { if ([string]$k -notin 'CollectionId', 'After', $UpperName) { $more[[string]$k] = $Params[$k] } } }
    $tag = 'SI-fill-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $live = [hashtable]::Synchronized(@{})
    # A LOCK WAIT ENDS ON THE DATABASE (2026-11-10, measured on the Linux test runner: SqlCommand.Cancel does NOT interrupt a
    # statement waiting on a lock -- it waits for the statement, and blocked the watch with it): every range's batch starts
    # with SET LOCK_TIMEOUT = the stall time. A statement that WORKS is never limited (no fixed limits); only a wait for
    # another session's lock ends, with the database's own error 1222 -- the range is then filled again once (idempotent);
    # a second one ends the call naming what it waited on.
    $lockMs = [long][Math]::Max(1000, [long]$StallSeconds * 1000)
    # a cancel / close that may itself wait (a lost connection) runs on its own runspace, never on the watch's thread
    $loose = {
        param($lv)
        if (-not $lv) { return }
        try {
            $p2 = [powershell]::Create()
            $null = $p2.AddScript('param($l) try { $l.Cmd.Cancel() } catch { }; try { $l.Cn.Dispose() } catch { }').AddArgument($lv)
            $null = $p2.BeginInvoke()
        } catch { }
    }
    $work = {
        param([string]$Cs, [string]$Token, [string]$Text, [long]$Cid, [long]$After, [long]$Upto, [hashtable]$More, [string]$UpName, [string]$App, [hashtable]$Live, [long]$LockMs)
        # the range's program name: the watchdog finds its session by it
        # (the builder's keyword is 'Application Name' -- PowerShell sets a builder's keys through its indexer)
        $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder($Cs); $b['Application Name'] = $App
        $cn = New-Object System.Data.SqlClient.SqlConnection($b.ConnectionString)
        # (no token: a connection string that signs in by itself -- the tests' local server)
        if ($Token) { $cn.AccessToken = $Token }
        try {
            $cn.Open()
            $c = $cn.CreateCommand(); $c.CommandText = ('SET LOCK_TIMEOUT {0};' -f $LockMs) + "`n" + $Text; $c.CommandTimeout = 0   # limit-ok: only a wait for another session's lock ends (the stall time); the work itself has no limit
            [void]$c.Parameters.AddWithValue('@CollectionId', $Cid); [void]$c.Parameters.AddWithValue('@After', $After); [void]$c.Parameters.AddWithValue('@' + $UpName, $Upto)
            if ($More) { foreach ($k in $More.Keys) { $v = $More[$k]; if ($null -eq $v) { $v = [System.DBNull]::Value }; [void]$c.Parameters.AddWithValue('@' + $k, $v) } }
            $Live[$App] = @{ Cmd = $c; Cn = $cn }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $v = $c.ExecuteScalar()
            [pscustomobject]@{ N = $(if ($null -eq $v -or $v -is [System.DBNull]) { 0L } else { [long]$v }); Ms = $sw.ElapsedMilliseconds }
        } finally { $Live.Remove($App); $cn.Dispose() }
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Max(1, $Ranges.Count))
    $pool.Open()
    $jobs = New-Object System.Collections.Generic.List[object]
    $rangeScript = if ($RangeRunner) { $RangeRunner } else { $work.ToString() }
    # A CURRENT TOKEN FOR EVERY CONNECTION (2026-11-20, Invardia run-monitor 83EC46B2: "the prepared view columns failed: Login
    # failed for user '<token-identified principal>'. Token is expired."): a range started again after a stall or a brief
    # network failure, and the watch's read of the request views, can come an hour or more after the call began -- each takes
    # the seam's token NOW (-ConnectionInfo hands out a current one), never the one read when the call started. Not readable =
    # the one read at the start, as before.
    $current = {
        try { $f = & $ConnectionInfo; if ($f -and "$($f.ConnectionString)".Trim()) { return $f } } catch { }
        $info
    }
    $start = {
        # $try: the watchdog's attempt (a stall); $net: the retries after a brief network failure so far (#1181)
        param($i, $try, $net)
        $r = $Ranges[$i]; $app = '{0}-{1}-{2}-{3}' -f $tag, $i, $try, [int]$net
        $now = if ([int]$try -le 1 -and [int]$net -eq 0) { $info } else { & $current }
        $ps = [powershell]::Create(); $ps.RunspacePool = $pool
        $null = $ps.AddScript($rangeScript).AddArgument([string]$now.ConnectionString).AddArgument([string]$now.AccessToken).AddArgument($Sql).AddArgument($CollectionId).AddArgument([long]$r[0]).AddArgument([long]$r[1]).AddArgument($more).AddArgument($UpperName).AddArgument($app).AddArgument($live).AddArgument($lockMs)
        [pscustomobject]@{ I = $i; Try = $try; Net = [int]$net; App = $app; Ps = $ps; Ar = $ps.BeginInvoke(); Since = [datetime]::UtcNow; StallSince = $null; Wait = ''; Cancelled = $false; CancelledAt = $null }
    }
    try {
        for ($i = 0; $i -lt $Ranges.Count; $i++) { $jobs.Add((& $start $i 1 0)) }
        $out = @{}; $err = $null; $lastDone = $null
        $open = New-Object System.Collections.Generic.List[object]; foreach ($j in $jobs) { $open.Add($j) }
        # #1181 ranges waiting out their pause after a brief network failure: @{ I; Try; Net; Due }
        $retry = New-Object System.Collections.Generic.List[object]
        while ($open.Count -gt 0 -or $retry.Count -gt 0) {
            # a range whose pause is over starts again on a new connection (none once the call already has its error)
            foreach ($q in @($retry | Where-Object { [datetime]::UtcNow -ge $_.Due })) {
                $null = $retry.Remove($q)
                if ($null -eq $err) { $n = & $start $q.I $q.Try $q.Net; $jobs.Add($n); $open.Add($n) }
            }
            if ($open.Count -eq 0) {
                if ($retry.Count -gt 0) { $nextMs = [Math]::Max(50, [int][Math]::Ceiling((@($retry | ForEach-Object { $_.Due } | Sort-Object)[0] - [datetime]::UtcNow).TotalMilliseconds)); Start-Sleep -Milliseconds $nextMs }
                continue
            }
            # wait for any range, at most one watch interval (or until the next pause is over)
            $waitMs = [Math]::Max(1, $WatchSeconds) * 1000
            if ($retry.Count -gt 0) { $waitMs = [Math]::Max(50, [Math]::Min($waitMs, [int][Math]::Ceiling((@($retry | ForEach-Object { $_.Due } | Sort-Object)[0] - [datetime]::UtcNow).TotalMilliseconds))) }
            $handles = @($open | ForEach-Object { $_.Ar.AsyncWaitHandle })
            $null = [System.Threading.WaitHandle]::WaitAny([System.Threading.WaitHandle[]]$handles, $waitMs)
            # a cancelled range that has still not come back two minutes later (its cancel / close did not end it: a dead
            # connection) is given up -- handled as cancelled, never waited on again
            foreach ($j in @($open | Where-Object { $_.Cancelled -and -not $_.Ar.IsCompleted -and $_.CancelledAt -and ([datetime]::UtcNow - $_.CancelledAt).TotalSeconds -ge 120 })) {
                $null = $open.Remove($j)
                if ($Log) { & $Log 'WARN' ('fill watch  : range {0} did not end after its cancel -- given up' -f ($j.I + 1)) }
                if ($j.Try -ge 2) { if ($null -eq $err) { $err = [System.TimeoutException]::new(('range {0} of {3} made no progress for {1} min twice: {2}' -f ($j.I + 1), [Math]::Round($StallSeconds / 60), $j.Wait, $What)) } }
                else { $n = & $start $j.I 2 $j.Net; $jobs.Add($n); $open.Add($n) }
            }
            foreach ($j in @($open | Where-Object { $_.Ar.IsCompleted })) {
                $null = $open.Remove($j); $lastDone = [datetime]::UtcNow
                $rangeErr = $null; $res = @()
                try {
                    $res = @($j.Ps.EndInvoke($j.Ar))
                    if ($j.Ps.Streams.Error.Count -gt 0) { $rangeErr = $j.Ps.Streams.Error[0].Exception }
                } catch { $rangeErr = $_.Exception }
                # the database ended a lock wait (SET LOCK_TIMEOUT, error 1222): that range made no progress -- a stall
                $lockOut = $rangeErr -and ("$($rangeErr.Message)" -match 'Lock request time out|\b1222\b')
                if ($lockOut -and -not $j.Cancelled) {
                    $j.Cancelled = $true
                    if (-not $j.Wait) { $j.Wait = 'a lock it waited for' }
                    if ($Log) { & $Log 'WARN' ('fill watch  : range {0} waited {1} min for a lock and was stopped by the database ({2})' -f ($j.I + 1), [Math]::Round($StallSeconds / 60), $j.Wait) }
                }
                if (-not $j.Cancelled) {
                    # #1181 a brief network failure (the open, or the session lost under the statement): the same range again
                    # after a pause, on a new connection -- while the call has no error yet and the range has attempts left
                    $pause = $null
                    if ($rangeErr -and $null -eq $err) { $pause = Get-SIDataRangeRetryWait -ErrorRecord $rangeErr -Attempt ($j.Net + 1) -Waits $RetryWaits }
                    if ($null -ne $pause) {
                        $retry.Add([pscustomobject]@{ I = $j.I; Try = $j.Try; Net = $j.Net + 1; Due = [datetime]::UtcNow.AddSeconds($pause) })
                        if ($Log) { & $Log 'WARN' ('fill watch  : range {0} of {1} met a brief network failure reaching the database ({2}) -- tried again in {3} s (attempt {4} of {5})' -f ($j.I + 1), $What, (Get-SIDataRangeErrorLine $rangeErr), $pause, ($j.Net + 1), @($RetryWaits).Count) }
                    } else {
                        if ($rangeErr -and $null -eq $err) {
                            $err = $rangeErr
                            if ($j.Net -gt 0 -and $Log) { & $Log 'WARN' ('fill watch  : range {0} of {1} still could not reach the database after {2} attempt(s) -- given up for this run ({3})' -f ($j.I + 1), $What, ($j.Net + 1), (Get-SIDataRangeErrorLine $rangeErr)) }
                        }
                        if ($res.Count) { $out[$j.I] = $res[-1] }
                    }
                }
                if ($j.Cancelled) {
                    # the stalled range again, on a fresh connection; a second stall is the end of this call
                    if ($j.Try -ge 2) { if ($null -eq $err) { $err = [System.TimeoutException]::new(('range {0} of {3} made no progress for {1} min twice: {2}' -f ($j.I + 1), [Math]::Round($StallSeconds / 60), $j.Wait, $What)) } }
                    else { $n = & $start $j.I 2 $j.Net; $jobs.Add($n); $open.Add($n); if ($Log) { & $Log 'WARN' ('fill watch  : range {0} is filled again on a fresh connection (it had made no progress for {1} min: {2})' -f ($j.I + 1), [Math]::Round($StallSeconds / 60), $j.Wait) } }
                }
                $j.Ps.Dispose()
            }
            # nothing out: done, or only ranges waiting out their pause (the loop starts them when it is over)
            if ($open.Count -eq 0) { continue }
            # what the ranges still out are waiting on, from the database's own views (a separate connection)
            $seen = @{}
            try {
                $wi = & $current
                $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder([string]$wi.ConnectionString); $b['Application Name'] = "$tag-watch"
                $wc = New-Object System.Data.SqlClient.SqlConnection($b.ConnectionString); if ($wi.AccessToken) { $wc.AccessToken = [string]$wi.AccessToken }
                try {
                    $wc.Open(); $q = $wc.CreateCommand(); $q.CommandTimeout = 30   # limit-ok: the watch's own read of the request views; a slow read is skipped this minute, never the work
                    $q.CommandText = @"
SELECT s.program_name AS App, r.status AS St, r.wait_type AS WaitType, r.wait_time AS WaitMs, r.blocking_session_id AS Blocker,
       bs.program_name AS BlockerApp, bs.host_name AS BlockerHost, bs.status AS BlockerStatus, bs.open_transaction_count AS BlockerTrans,
       LEFT(REPLACE(REPLACE(COALESCE(bt.text, bst.text, N''), CHAR(13), N' '), CHAR(10), N' '), 160) AS BlockerSql
FROM sys.dm_exec_sessions AS s
LEFT JOIN sys.dm_exec_requests AS r ON r.session_id = s.session_id
LEFT JOIN sys.dm_exec_sessions AS bs ON bs.session_id = r.blocking_session_id
LEFT JOIN sys.dm_exec_requests AS br ON br.session_id = r.blocking_session_id
OUTER APPLY sys.dm_exec_sql_text(br.sql_handle) AS bt
LEFT JOIN sys.dm_exec_connections AS bc ON bc.session_id = r.blocking_session_id
OUTER APPLY sys.dm_exec_sql_text(bc.most_recent_sql_handle) AS bst
WHERE s.program_name LIKE @tag + N'-%' AND s.program_name <> @tag + N'-watch';
"@
                    [void]$q.Parameters.AddWithValue('@tag', $tag)
                    $rd = $q.ExecuteReader()
                    while ($rd.Read()) {
                        $blk = if ($rd['Blocker'] -isnot [System.DBNull] -and [int]$rd['Blocker'] -gt 0) { ' -- blocked by session {0} ({1} on {2}, {3}, {4} open transaction(s)): {5}' -f $rd['Blocker'], $rd['BlockerApp'], $rd['BlockerHost'], $rd['BlockerStatus'], $rd['BlockerTrans'], $rd['BlockerSql'] } else { '' }
                        $seen[[string]$rd['App']] = [pscustomobject]@{ Lock = ("$($rd['WaitType'])" -like 'LCK_*') -or $blk; Text = ('{0} {1} {2:N0} s{3}' -f $rd['St'], $(if ($rd['WaitType'] -is [System.DBNull]) { 'running' } else { $rd['WaitType'] }), $(if ($rd['WaitMs'] -is [System.DBNull]) { 0 } else { [long]$rd['WaitMs'] / 1000 }), $blk) }
                    }
                    $rd.Close()
                } finally { $wc.Dispose() }
            } catch { $seen = $null; if ($Log) { & $Log 'INFO' ('fill watch  : the database''s request views could not be read ({0}) -- the ranges are watched by their own sessions only' -f $_.Exception.Message) } }
            $now = [datetime]::UtcNow; $parts = @()
            foreach ($j in $open) {
                $s = if ($null -ne $seen) { $seen[$j.App] } else { $null }
                # no progress = waiting on a lock / blocked, or the range's session is gone while its call is still out
                $stuck = ($null -ne $seen) -and ($null -eq $s -or $s.Lock)
                # the views cannot be read (no right to them): a range still out four stall times after the last of its
                # peers came back is taken as stalled -- the peers did the same work on the same database
                if ($null -eq $seen -and $null -ne $lastDone) {
                    $ref = if ($j.Since -gt $lastDone) { $j.Since } else { $lastDone }   # a range filled again counts from its own start
                    if (($now - $ref).TotalSeconds -ge 4 * $StallSeconds) { $stuck = $true; if ($null -eq $j.StallSince) { $j.StallSince = $ref.AddSeconds(3 * $StallSeconds) } }
                }
                $j.Wait = if ($s) { $s.Text } elseif ($null -ne $seen) { 'its session is gone' } else { 'unknown' }
                if ($stuck) { if ($null -eq $j.StallSince) { $j.StallSince = $now } } else { $j.StallSince = $null }
                $parts += ('range {0}: {1}' -f ($j.I + 1), $j.Wait)
                # a lock wait is ended by the database itself (above); the watch steps in only when that did not happen -- the
                # session is gone, the views cannot be read, or the lock time-out did not come within a minute of its due time
                $grace = if ($s -and $s.Lock) { 60 } else { 0 }
                if ($stuck -and -not $j.Cancelled -and ($now - $j.StallSince).TotalSeconds -ge ($StallSeconds + $grace)) {
                    $j.Cancelled = $true; $j.CancelledAt = $now
                    if ($Log) { & $Log 'WARN' ('fill watch  : range {0} made no progress for {1} min -- stopped ({2})' -f ($j.I + 1), [Math]::Round($StallSeconds / 60), $j.Wait) }
                    # never on this thread: a cancel / close can itself wait on the same hang (measured) -- its own runspace
                    & $loose $live[$j.App]; try { $null = $j.Ps.BeginStop($null, $null) } catch { }
                }
            }
            if ($Log) { & $Log 'INFO' ('fill watch  : {0} range(s) still out -- {1}' -f $open.Count, ($parts -join '; ')) }
        }
        if ($err) { throw $err }
        , @(for ($i = 0; $i -lt $Ranges.Count; $i++) { $out[$i] })
    } finally {
        # never wait here on a range that is still out (given up, or the call threw): stop it and close its connection
        # without waiting, and let the pool close in the background -- the cleanup must not become the next hang
        $still = @($jobs | Where-Object { -not $_.Ar.IsCompleted })
        foreach ($j in $still) { & $loose $live[$j.App]; try { $null = $j.Ps.BeginStop($null, $null) } catch { } }
        foreach ($j in @($jobs | Where-Object { $_.Ar.IsCompleted })) { try { $j.Ps.Dispose() } catch { } }
        if ($still.Count) { try { $null = $pool.BeginClose($null, $null) } catch { } } else { $pool.Close(); $pool.Dispose() }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  3.1.66 THE CHEAPER PATH PER COLLECTION, FROM MEASURED TIME (moved on purpose 2026-12-01: owner 'are there more findings
#  that kills time unneccassary'). The quick build (what changed) pays its preparation -- the pairs, the copy, its check,
#  the compare -- before it saves anything; at a collection where most findings changed (17,000 findings, a large share
#  moving) the full fill is cheaper. Each collection's whole time and path is already a row of cfg.StepPhaseTime ('view
#  context: path: full (collection 57)', 'path: changed-set (...)' -- its preparation included). Per collection: the
#  newest measurements of both paths, as seconds per finding (the collection's own size), and the cheaper path is taken;
#  the other one is measured again once the time spent on the chosen path since its last measurement is ten times what
#  measuring it again costs extra (at most a tenth of the time goes to re-measuring -- a measured pace, no fixed count).
#  Nothing measured for one of the two = the quick build, exactly as before. Both paths write the same rows (the quick
#  build's own sample check and the tests hold it); the full path also covers the findings per CI of that collection.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataContextPathTimesSql {
    <# READS ONLY. The newest path rows of the view context (cfg.StepPhaseTime, the data sync's) with their collection's
       finding count; none when the database has no such table. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.StepPhaseTime') IS NULL OR OBJECT_ID(N'sidata.Finding') IS NULL
    SELECT CAST(NULL AS nvarchar(128)) AS Phase, CAST(NULL AS float) AS Seconds, CAST(NULL AS bigint) AS Findings WHERE 1 = 0;
ELSE
    SELECT t.Phase, t.Seconds, (SELECT COUNT_BIG(*) FROM sidata.Finding AS f WHERE f.CollectionId = t.Cid) AS Findings
    FROM (SELECT TOP (60) p.StepPhaseTimeId, p.Phase, p.Seconds,
                 TRY_CONVERT(int, SUBSTRING(p.Phase, CHARINDEX(N'(collection ', p.Phase) + 12, CHARINDEX(N')', p.Phase + N')', CHARINDEX(N'(collection ', p.Phase) + 12) - CHARINDEX(N'(collection ', p.Phase) - 12)) AS Cid
          FROM cfg.StepPhaseTime AS p
          WHERE p.Job = N'asset-datasync' AND p.Phase LIKE N'view context: path: %(collection %)'
          ORDER BY p.StepPhaseTimeId DESC) AS t
    ORDER BY t.StepPhaseTimeId DESC;
'@
}

function Select-SIDataContextPath {
    <#
        PURE. The path for the next collection from the measured path rows, NEWEST FIRST: @(@{ Path; Seconds; Findings }) --
        Path 'full' or 'changed-set' ('full after the quick build differed' counts as the quick build's cost: that is what
        choosing it cost). Returns @{ Path ('full' | 'changed-set'); Why; Full; Quick (seconds per 1,000 findings, the
        median of the newest three; -1 = not measured); Remeasure }.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    $seq = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $ph = [string](& $get $r 'Path'); $s = & $get $r 'Seconds'; $n = & $get $r 'Findings'
        if ($null -eq $s -or $null -eq $n -or $s -is [System.DBNull] -or $n -is [System.DBNull] -or [double]$n -le 0) { continue }
        $k = $null
        if ($ph -eq 'full') { $k = 'full' } elseif ($ph -eq 'changed-set' -or $ph -eq 'full after the quick build differed') { $k = 'changed-set' }
        if ($null -eq $k) { continue }
        $seq.Add([pscustomobject]@{ K = $k; Cost = (1000.0 * [double]$s / [double]$n) })
    }
    $med = { param($xs) $a = @($xs | Select-Object -First 3 | Sort-Object); if ($a.Count -eq 0) { -1.0 } else { [double]$a[[int][Math]::Floor(($a.Count - 1) / 2)] } }
    $full = & $med @($seq | Where-Object { $_.K -eq 'full' } | ForEach-Object { $_.Cost })
    $quick = & $med @($seq | Where-Object { $_.K -eq 'changed-set' } | ForEach-Object { $_.Cost })
    $o = [ordered]@{ Path = 'changed-set'; Why = ''; Full = $full; Quick = $quick; Remeasure = $false }
    if ($full -lt 0 -or $quick -lt 0) { $o.Why = 'both paths are not measured yet: what changed, as before'; return [pscustomobject]$o }
    $cheap = $(if ($full -lt $quick) { 'full' } else { 'changed-set' })
    $other = $(if ($cheap -eq 'full') { 'changed-set' } else { 'full' })
    $cc = $(if ($cheap -eq 'full') { $full } else { $quick }); $oc = $(if ($cheap -eq 'full') { $quick } else { $full })
    # the chosen path's time since the other one was last measured (newest first: up to the first row of the other)
    $spent = 0.0
    foreach ($x in $seq) { if ($x.K -eq $other) { break }; $spent += [double]$x.Cost }
    $extra = $oc - $cc
    if ($spent -ge 10.0 * $extra) {
        $o.Path = $other; $o.Remeasure = $true
        $o.Why = ('measured again: the {0} path ({1:N1} s per 1,000 findings) is timed once more -- the {2} path ({3:N1} s) ran ten times what this costs extra since its last measurement' -f $other, $oc, $cheap, $cc)
    } else {
        $o.Path = $cheap
        $o.Why = ('the {0} path is the cheaper one here, measured: {1:N1} s per 1,000 findings against {2:N1} s for the {3} path' -f $cheap, $cc, $oc, $other)
    }
    [pscustomobject]$o
}

function Get-SIDataContextPathChoice {
    <# The path for the collection now (Select-SIDataContextPath over Get-SIDataContextPathTimesSql). Never throws: a read that
       fails = the quick build, as before. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $rows = @(@(& $Invoke (Get-SIDataContextPathTimesSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object {
            $ph = [string]$(if ($_ -is [System.Collections.IDictionary]) { $_['Phase'] } else { $_.Phase })
            $m = [regex]::Match($ph, '^view context: path: (?<p>.+?) \(collection \d+\)$')
            [pscustomobject]@{ Path = $(if ($m.Success) { $m.Groups['p'].Value } else { '' }); Seconds = $(if ($_ -is [System.Collections.IDictionary]) { $_['Seconds'] } else { $_.Seconds }); Findings = $(if ($_ -is [System.Collections.IDictionary]) { $_['Findings'] } else { $_.Findings }) } })
        return (Select-SIDataContextPath -Rows $rows)
    } catch { return [pscustomobject]@{ Path = 'changed-set'; Why = ('the measured times could not be read ({0}): what changed, as before' -f $_.Exception.Message); Full = -1.0; Quick = -1.0; Remeasure = $false } }
}

function Invoke-SIDataViewContext {
    <#
    .SYNOPSIS  Prepares the finding context and the issue context of every complete collection that has none. Never throws.
    .NOTES     Newest collection first. -BudgetSeconds: when the collections of an existing install take longer than this in
               one run, the rest follow on the next runs (said); a collection without its context is read by the web app the
               way it was before, so nothing is wrong meanwhile. A pace, not a limit on the data.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 1200, [long]$TargetMs = 5000, $List,
        # #740: how often a long field fill says how far it is (seconds; a line only while rows are left)
        [double]$ProgressSeconds = 60,
        # ranges filled at once: 0 = the database's cores (Get-SIDataFillWorkers); 1 = one after another
        [int]$Workers = 0,
        # #1319 (SCALE-2) the data sync's switch SI_Data_ChangedSet (the setting is on by default and the data sync passes it; not passed = off): off = exactly as before; shadow / on = the findings
        # that did not change since the published collection carry its prepared columns (SI-DataChangedSet.ps1). The seed and
        # the sample's share: tests only (0 / -1 = a random seed, the contract's share)
        [string]$ChangedSet = 'off', [int]$ChangedSetSeed = 0, [int]$ChangedSetSamplePercent = -1,
        # #1337 SI_Data_LoadPerReport (SI-DataReportEarly.ps1): '' = the setting; off = exactly as before; on (default) = their ranges are left out of this fill; shadow =
        # the reports Risk Analysis filled early are compared with this fill first (a difference is a warning), every row is
        # still filled here
        [string]$LoadPerReport = '',
        # #1467 MEASUREMENT ONLY: { param([string]$Name, [double]$Seconds, [long]$Rows) } gets each statement group's time per
        # collection ('field fill (collection 57)', 'issue rows: keys (collection 57)', ...); the issue rows then run with their
        # time marks (Get-SIDataIssueContextSql -Timed). Not given = exactly as before. A failing callback is ignored.
        [scriptblock]$PhaseTime,
        # (3.1.82 #1563) where -PhaseTime's rows are READ back (the seam of the database they are written to: the data sync's
        # settings seam); not given = -Invoke
        [scriptblock]$PhaseInvoke,
        # (3.1.82 #1563) the issue rows' first attempt: its limit = this factor x the slowest of the newest five measured runs,
        # never under the floor. limit-ok: 5 -- the slowest good night at a large install was 1.9 x its median (18-37 s), the failed
        # plan 150 x; 5 lets every run as slow as one already seen through with room and stops a runaway plan in minutes
        [double]$IssueLimitFactor = 5,
        # limit-ok: 60 s -- a small install's block takes seconds; under a minute a moment of database noise would stop it
        [double]$IssueLimitFloorSeconds = 60)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $vcPt = { param([string]$Name, [long]$Cid, [double]$Seconds, [long]$Rows = -1) if ($PhaseTime) { try { $null = & $PhaseTime ('{0} (collection {1})' -f $Name, $Cid) $Seconds $Rows } catch { } } }
    $vcGw = [Diagnostics.Stopwatch]::new()
    $vcCsResults = New-Object System.Collections.Generic.List[object]
    $early = [ordered]@{ Mode = 'off'; Reports = 0; Rows = 0L; Compared = 0L; Differences = 0L; Rejected = 0 }
    if (Get-Command -Name Get-SIDataLoadPerReportMode -ErrorAction SilentlyContinue) { $early.Mode = $(if ($LoadPerReport) { Get-SIDataLoadPerReportMode -Value $LoadPerReport } else { Get-SIDataLoadPerReportMode }) }
    try {
        if (-not $List) { $List = Get-SIViewStoredColumns }
        if (-not $List) {
            & $Log 'WARN' 'context     : the list of prepared view columns (view-stored-columns.json) is not in this install or not well formed -- nothing is prepared; the views read their context from the finding rows.'
            return [pscustomobject]@{ Status = 'no-list'; Collections = 0 }
        }
        if (([int](& $Invoke (Get-SIDataFindingContextSchemaCheckSql -List $List) @{} 'scalar')) -ne 1) {
            & $Log 'WARN' 'context     : the database does not have the views'' prepared columns yet -- run setup\Initialize-SIDataSql.ps1 again (the updater does it); the views read their context from the finding rows until then.'
            return [pscustomobject]@{ Status = 'no-schema'; Collections = 0 }
        }
        # the list the collections are prepared for: one prepared for another list (a field was added) is prepared once more
        $setId = Get-SIViewFindingSetId -List $List
        $pendRaw = & $Invoke (Get-SIDataUncontextedSql) @{ Set = $setId } 'reader'
        $pending = @(@($pendRaw) | Where-Object { $_ })
        if ($DryRun) {
            & $Log 'INFO' ("context     : {0} collection(s) would get their prepared context; nothing is written." -f $pending.Count)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Pending = $pending.Count }
        }
        if ($pending.Count -eq 0) { return [pscustomobject]@{ Status = 'ok'; Collections = 0; Pending = 0 } }
        $fill = Get-SIDataFindingContextSql -List $List
        $fillAll = $fill
        $vcCsOn = ($ChangedSet -in 'shadow', 'on') -and [bool](Get-Command -Name Start-SIDataViewContextChangedSet -ErrorAction SilentlyContinue)
        $issue = Get-SIDataIssueContextSql -List $List
        # #1467 the timed form is measurement only: when it cannot be made (the statement is not in the shape its marks know),
        # the step goes on with the statement as it is -- said once -- and never fails because of its timing
        $issueTimed = $null; $vcTimedFailed = New-Object System.Collections.Generic.List[string]; $vcTimedWhy = ''
        if ($PhaseTime) {
            try { $issueTimed = Get-SIDataIssueContextSql -List $List -Timed }
            catch { $issueTimed = $null; & $Log 'WARN' ("context     : the issue rows are prepared without their statement times this run ({0})" -f $_.Exception.Message) }
        }
        # (3.1.82 #1563) this install's own newest times of the block (read where they are written), each with its collection's
        # findings (counted in this database; a collection no longer kept = not known); kept in memory, newest first, so a time
        # recorded by this run counts for its next collection at once. None = no limit.
        $vcTimes = New-Object System.Collections.Generic.List[object]
        if ($issueTimed) {
            try {
                $vcRead = $(if ($PhaseInvoke) { $PhaseInvoke } else { $Invoke })
                foreach ($t in @(ConvertTo-SIDataIssueRowsTimes -Rows @(@(& $vcRead (Get-SIDataIssueRowsTimesSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }))) { $vcTimes.Add($t) }
                $vcN = @{}
                foreach ($t in $vcTimes) {
                    if ([long]$t.CollectionId -le 0) { continue }
                    if (-not $vcN.ContainsKey([long]$t.CollectionId)) {
                        $vcN[[long]$t.CollectionId] = -1L
                        try { $bb = @(@(& $Invoke (Get-SIDataFindingContextBoundsSql) @{ CollectionId = [int]$t.CollectionId } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]; if ($bb -and $null -ne $bb['N'] -and -not ($bb['N'] -is [System.DBNull])) { $vcN[[long]$t.CollectionId] = [long]$bb['N'] } } catch { }
                    }
                    $t.Findings = $vcN[[long]$t.CollectionId]
                }
            } catch { $vcTimes.Clear() }
        }
        $vcRecord = { param([long]$Cid, [double]$Seconds, [long]$Findings) $vcTimes.Insert(0, [pscustomobject]@{ CollectionId = $Cid; Seconds = $Seconds; Findings = $Findings }) }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $size = [long]5000; $done = 0; $rows = [long]0; $issues = [long]0
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        foreach ($p in $pending) {
            if ($done -gt 0 -and $clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { break }
            $cid = [int]$p['CollectionId']
            $vcGw.Restart(); $vcFillSec = 0.0; $vcMine = -1L; $vcAll = [Diagnostics.Stopwatch]::StartNew(); $vcFindings = -1L
            $bRaw = & $Invoke (Get-SIDataFindingContextBoundsSql) @{ CollectionId = $cid } 'reader'
            $b = @($bRaw) | Select-Object -First 1
            $fill = $fillAll; $vcCsState = $null; $vcCsCheck = $null
            if ($b -and $null -ne $b['Lo'] -and -not ($b['Lo'] -is [System.DBNull])) {
                $hi = [long]$b['Hi']; $lo = [long]$b['Lo']; $after = $lo - 1
                # #1319 shadow / on: the unchanged findings' prepared columns from the published collection (SI-DataChangedSet.ps1);
                # $null (off) or a full build leaves the fill exactly as it is
                $vcMarkTail = ''
                $vcBoundSec = $vcGw.Elapsed.TotalSeconds; $vcGw.Restart()
                if ($vcCsOn) {
                    # the mark as it is stored: a quick build's mark names its build, base and seed -- the same build goes on with the same
                    # sample, anything else is filled again from the start (a full fill always reads the whole collection)
                    $vcMarkRaw = $null
                    try { $vcMarkRaw = & $Invoke (Get-SIDataContextMarkReadSql) @{ Name = (Get-SIDataContextMarkName -CollectionId $cid -SetId $setId); CollectionId = $cid } 'scalar' } catch { $vcMarkRaw = $null }
                    if ($vcMarkRaw -is [System.DBNull]) { $vcMarkRaw = $null }
                    # 3.1.66 (moved on purpose 2026-12-01: owner 'are there more findings that kills time unneccassary'): the
                    # cheaper path for THIS collection from the measured times of both (cfg.StepPhaseTime 'path: ...' rows)
                    $vcChoice = $null
                    if ($ChangedSet -eq 'on') { $vcChoice = Get-SIDataContextPathChoice -Invoke $Invoke; if ($vcChoice.Path -eq 'full') { & $Log 'INFO' ("context     : collection {0} -- {1}" -f $cid, $vcChoice.Why) } }
                    $vcPreferFull = ($null -ne $vcChoice -and $vcChoice.Path -eq 'full')
                    $vcCsState = Start-SIDataViewContextChangedSet -Invoke $Invoke -CollectionId $cid -List $List -SetId $setId -Fill $fillAll -Mode $ChangedSet -Lo $lo -Hi $hi -Seed $ChangedSetSeed -SamplePercent $ChangedSetSamplePercent -Log $Log -ResumeMark ([string]$vcMarkRaw) -PreferFull:$vcPreferFull -PreferFullWhy $(if ($vcPreferFull) { [string]$vcChoice.Why } else { '' })
                    if ($vcCsState) {
                        $fill = [string]$vcCsState.Fill; $vcMarkTail = [string]$vcCsState.MarkTail
                        if (-not $vcCsState.ResumeOk) { try { $null = & $Invoke (Get-SIDataContextMarkWriteSql) @{ Name = (Get-SIDataContextMarkName -CollectionId $cid -SetId $setId); Value = [string]($lo - 1) } 'nonquery' } catch { } }
                    }
                    & $vcPt 'what changed: prepare' $cid $vcGw.Elapsed.TotalSeconds -1
                }
                $vcGw.Restart()
                # NO LIMITS (owner 2026-10-22, a large install: hours serial while the database sat at 4 % CPU): ONLY THE ROWS NOT YET
                # FILLED -- a fill that a run left half done goes on from the last range it finished (sidata.ViewState
                # 'ctx:<collection>:<list>', kept after every wave) instead of reading every finding's JSON again
                $mark = Get-SIDataContextMarkName -CollectionId $cid -SetId $setId
                # (#1488: the resume mark is read further down, once this run's reports left out are known)
                & $vcPt 'bounds and mark' $cid ($vcBoundSec + $vcGw.Elapsed.TotalSeconds) -1
                $vcGw.Restart()
                # #740: a long fill is never silent -- one plain line about once a minute: the rows so far, of how many, and
                # about how long is left (from the pace so far)
                $total = $hi - $lo + 1
                $nv = $b['N']; if ($null -ne $nv -and -not ($nv -is [System.DBNull])) { $total = [long]$nv }
                $vcFindings = [long]$total
                $mine = [long]0; $fillClock = [Diagnostics.Stopwatch]::StartNew(); $said = [double]0
                # #1337 the reports Risk Analysis filled as each was complete (SI-DataReportEarly.ps1): only those that still
                # match; shadow compares them with this fill first, on leaves their own rows out (not with a quick build of #1319)
                $earlyOn = $early.Mode -ne 'off' -and [bool](Get-Command -Name Get-SIDataReportEarlyIntervals -ErrorAction SilentlyContinue)
                $skipNow = @()
                # #1488 a collection whose early fill is not used is never silent: ONE line naming why
                if ($earlyOn -and $null -ne $vcCsState -and [string]$vcCsState.Build -ne 'full') {
                    & $Log 'INFO' ("context     : collection {0} -- the reports filled as each was complete are not used: this run fills only the findings that changed ({1} build)" -f $cid, [string]$vcCsState.Build)
                }
                if ($earlyOn -and ($null -eq $vcCsState -or [string]$vcCsState.Build -eq 'full')) {
                    $ePrint = Get-SIDataEarlyPrint -Invoke $Invoke
                    $eiv = Get-SIDataReportEarlyIntervals -Invoke $Invoke -CollectionId $cid -SetId $setId -Print $ePrint
                    $early.Rejected += @($eiv.Rejected).Count
                    foreach ($rj in @($eiv.Rejected)) { & $Log 'WARN' ("context     : collection {0}, {1} -- that report filled as it was complete is not taken; it is filled here as before" -f $cid, $rj) }
                    if (@($eiv.Intervals).Count -eq 0 -and @($eiv.Rejected).Count -eq 0) {
                        $noWhy = if (-not $ePrint) { 'the view values are not worked out as the findings are stored' } else { 'Risk Analysis left no report filled (its log names why, report by report)' }
                        & $Log 'INFO' ("context     : collection {0} -- no report was filled as it was complete: {1}; every finding is filled here" -f $cid, $noWhy)
                    }
                    if (@($eiv.Intervals).Count -gt 0) {
                        if ($early.Mode -eq 'shadow') {
                            $dn = 0L; $dr = New-Object System.Collections.Generic.List[string]
                            foreach ($x in @($eiv.Intervals)) {
                                # #1488 by report: that report's OWN rows of its range (rows of other reports inside it are not its)
                                $diffSql = Get-SIDataFindingContextDiffSql -Fill (Get-SIDataContextReportFill -Fill $fillAll -Report ([int]$x.Report))
                                $d = [long](& $Invoke $diffSql @{ CollectionId = $cid; After = ([long]$x.Lo - 1); Upto = [long]$x.Hi } 'scalar')
                                $early.Compared += [long]$x.Rows; $dn += $d; if ($d -gt 0) { $dr.Add(('report {0}: {1}' -f $x.Report, $d)) }
                            }
                            $early.Differences += $dn; $early.Reports += @($eiv.Intervals).Count
                            if ($dn -gt 0) { & $Log 'WARN' ("context     : collection {0} -- {1:N0} of {2:N0} finding(s) filled as their report was complete differ from the data sync's own fill ({3}); the data sync's values are kept" -f $cid, $dn, $early.Compared, ($dr -join ', ')) }
                            else { & $Log 'INFO' ("context     : collection {0} -- the {1:N0} finding(s) of {2} report(s) filled as each report was complete match the data sync's own fill (check mode: every row is filled here too)" -f $cid, $early.Compared, @($eiv.Intervals).Count) }
                        } else {
                            # #1488 on: the reports filled as each was complete are left out by their OWN rows (CollectionId +
                            # RaReport), not by their FindingId range -- every other row, also one of another report or a carried
                            # row inside such a range, is filled here exactly as before
                            $skipNow = @($eiv.Intervals | ForEach-Object { [int]$_.Report } | Sort-Object -Unique)
                            $fill = Get-SIDataContextReportFill -Fill $fill -SkipReports $skipNow
                            foreach ($x in @($eiv.Intervals)) { $early.Rows += [long]$x.Rows; $mine += [long]$x.Rows }
                            $early.Reports += @($eiv.Intervals).Count
                        }
                    }
                    & $vcPt 'reports filled early' $cid $vcGw.Elapsed.TotalSeconds -1
                }
                # ONLY THE ROWS NOT YET FILLED (see above): the resume mark. #1488 the reports a run LEFT OUT are recorded beside
                # it ('ctxer:<collection>:<list>' = Get-SIDataContextLeftOutPrint: a fixed-width print of the SORTED report list,
                # whatever its length): a fill goes on from the mark ONLY when this run leaves out EXACTLY the same reports --
                # else a report not taken this run would keep rows below the mark that no fill wrote; the fill then starts from
                # the first row (it writes only rows whose values differ). No record (a mark written before) = from the first
                # row. The record is NEVER written blindly: when it cannot be saved, this run does not resume, keeps no resume
                # point at all (its mark is removed and not written again) and says so in one WARNING line.
                $erName = 'ctxer:{0}:{1}' -f $cid, $setId
                $erNow = Get-SIDataContextLeftOutPrint -Reports @($skipNow)
                $markOff = $false
                try {
                    $wm = & $Invoke (Get-SIDataContextMarkReadSql) @{ Name = $mark; CollectionId = $cid } 'scalar'
                    if ($null -ne $wm -and -not ($wm -is [System.DBNull])) {
                        $w = 0L; $wmText = [string]$wm; if ($vcMarkTail -and $wmText.EndsWith($vcMarkTail)) { $wmText = $wmText.Substring(0, $wmText.Length - $vcMarkTail.Length) }
                        if ([long]::TryParse($wmText, [ref]$w) -and $w -gt $after -and $w -le $hi) {
                            $erWas = $null
                            try { $erWas = & $Invoke (Get-SIDataContextMarkReadSql) @{ Name = $erName; CollectionId = $cid } 'scalar' } catch { $erWas = $null }
                            if (Test-SIDataContextResumeOk -Recorded $erWas -Now $erNow) { & $Log 'INFO' ("context     : collection {0} goes on where the last run left its field fill" -f $cid); $after = $w }
                            else { & $Log 'INFO' ("context     : collection {0} -- its field fill starts from the first finding again: the reports left out of the last run's fill are not the ones left out now" -f $cid) }
                        }
                    }
                } catch { }
                # a fill that starts from the first row: the OLD resume mark goes FIRST, before the new record is written -- a
                # run stopped before its first range then leaves no mark that the new record would let the next run go on from
                # ("starts from the first row" = $after is still Lo - 1: the fill position begins there for every collection,
                # and only the resume above moves it. The changed-set path's own resume is the other case -- it uses no early
                # fill, so its set of reports left out is empty and the record still pairs with its mark. Keep that true when
                # editing the start of the fill.)
                $erWrite = $true
                if ($after -eq $lo - 1) {
                    try { $null = & $Invoke (Get-SIDataContextMarkClearSql) @{ Name = $mark } 'nonquery' }
                    catch {
                        $erWrite = $false; $markOff = $true
                        & $Log 'WARN' ("context     : collection {0} -- its old resume point could not be removed ({1}); the fill starts from the first finding and keeps no resume point this run" -f $cid, $_.Exception.Message)
                    }
                }
                if ($erWrite) {
                    try { $null = & $Invoke (Get-SIDataContextMarkWriteSql) @{ Name = $erName; Value = $erNow } 'nonquery' }
                    catch {
                        $markOff = $true; $after = $lo - 1
                        try { $null = & $Invoke (Get-SIDataContextMarkClearSql) @{ Name = $mark } 'nonquery' } catch { }
                        & $Log 'WARN' ("context     : collection {0} -- the record of the reports left out of its field fill could not be saved ({1}); the fill starts from the first finding and keeps no resume point this run" -f $cid, $_.Exception.Message)
                    }
                }
                $vcGw.Restart()
                # PARALLEL RANGES, SIZED TO THE DATABASE: as many ranges at once as the database has cores (its own
                # resource governance), one fewer each time the database is saturated (SI-SqlPacing.ps1), one more again
                # when it is not -- disjoint FindingId ranges, each on its own connection, no command time limit. A seam
                # without a connection to hand out (a test's fake) fills the ranges one after another, as before.
                $ci = $null; if ($Invoke.PSObject.Properties['SIConnectionInfo'] -and $Invoke.SIConnectionInfo) { $ci = $Invoke.SIConnectionInfo }
                $maxWorkers = 1
                if ($ci -and $Workers -ne 1) { $maxWorkers = $(if ($Workers -gt 1) { $Workers } else { Get-SIDataFillWorkers -Invoke $Invoke }) }
                $workersNow = $maxWorkers
                if ($maxWorkers -gt 1) { & $Log 'INFO' ("context     : collection {0} -- the field fill runs {1} range(s) at a time (the database's cores)" -f $cid, $maxWorkers) }
                # #1180: the step's progress record (rows filled of all) moves with the fill, every few minutes -- the stall
                # check sees a long fill moving; the progress line above stays the log's word. PROGRESS-TICK-1 (#1195): the
                # record's count says what it is ("field fill rows 629,554 of 1,582,849" in the heartbeat's
                # runningSteps[].progress), and a record that cannot be written is said once in the log, never silently (its
                # warning only: the fill's own line above already says the rows once a minute)
                $ctxTick = $null
                $ctxWarn = { param($l, $m) if ([string]$l -ne 'INFO') { & $Log $l $m } }.GetNewClosure()
                if (Get-Command -Name New-SIStepProgressTicker -ErrorAction SilentlyContinue) { $ctxTick = New-SIStepProgressTicker -What ("the views' prepared context of collection {0}" -f $cid) -Unit 'field fill rows' -Total $total -Invoke $Invoke -Log $ctxWarn }
                # 2026-11-30 each range's size from this fill's own measurements (a part every range costs + a part per id):
                # a fixed cost per range no longer halves the size to its floor (Get-SIDataNextSize -Fit)
                $ctxFit = $null; if (Get-Command -Name New-SIDataSizeFit -ErrorAction SilentlyContinue) { $ctxFit = New-SIDataSizeFit }
                foreach ($vcCsPass in 1, 2) {
                    while ($after -lt $hi) {
                        # the database's own load paces the ranges (SI-SqlPacing.ps1): a pause, a smaller range and fewer ranges
                        # at once only while it is saturated -- every range is still filled, with the same values
                        if ($paced) {
                            $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log
                            if ($pace.Shrink) { $size = [Math]::Max(500L, [long][Math]::Floor($size / 2)); $workersNow = [Math]::Max(1, $workersNow - 1) }
                            elseif ($workersNow -lt $maxWorkers -and [string]$pace.State -eq 'normal') { $workersNow++ }
                        }
                        $wave = New-Object System.Collections.Generic.List[object]
                        $from = $after
                        for ($k = 0; $k -lt $workersNow -and $from -lt $hi; $k++) {
                            $to = [Math]::Min($hi, $from + $size)
                            $wave.Add(@($from, $to)); $from = $to
                        }
                        if ($wave.Count -eq 0) { $after = $from; continue }
                        $sw = [Diagnostics.Stopwatch]::StartNew()
                        if ($wave.Count -gt 1) {
                            $res = Invoke-SIDataParallelRanges -ConnectionInfo $ci -Sql $fill -CollectionId $cid -Ranges $wave.ToArray() -Log $Log
                            $n = [long]0; $ms = [long]0
                            foreach ($r in $res) { $n += [long]$r.N; if ([long]$r.Ms -gt $ms) { $ms = [long]$r.Ms } }
                        } else {
                            $n = [long](& $Invoke $fill @{ CollectionId = $cid; After = $wave[0][0]; Upto = $wave[0][1] } 'scalar')
                            $ms = $sw.ElapsedMilliseconds
                        }
                        $sw.Stop(); $lastMs = $ms
                        $rows += $n; $mine += $n
                        if ($ctxTick) { $null = Step-SIStepProgressTicker -Ticker $ctxTick -Done $mine }
                        $after = $from
                        # the wave is whole: everything up to $after is filled -- the next run starts from there
                        if (-not $markOff) { try { $null = & $Invoke (Get-SIDataContextMarkWriteSql) @{ Name = $mark; Value = ([string]$after + $vcMarkTail) } 'nonquery' } catch { } }
                        $size = Get-SIDataNextSize -Current $size -ElapsedMs $ms -TargetMs $TargetMs -Minimum 500 -Fit $ctxFit
                        $now = $fillClock.Elapsed.TotalSeconds
                        if ($after -lt $hi -and ($now - $said) -ge $ProgressSeconds) {
                            $said = $now
                            & $Log 'INFO' ("context     : " + (Format-SIDataFillProgress -Done $mine -Total $total -Seconds $now))
                        }
                    }
                    # #1319 the quick build is compared with the full one (shadow: every carried finding; on: the sample); on + a
                    # difference: the whole collection is filled again with the field fill as it is (the full build), before anything
                    # is published -- the fill writes only what differs, so what it holds then is exactly the full build's
                    if ($vcCsPass -eq 1 -and $vcCsState -and [string]$vcCsState.Build -in 'shadow', 'changed-set') {
                        $vcFillSec += $vcGw.Elapsed.TotalSeconds; $vcGw.Restart()
                        $vcCsCheck = Test-SIDataViewContextChangedSet -Invoke $Invoke -State $vcCsState -List $List -CollectionId $cid -Lo $lo -Hi $hi -Log $Log
                        & $vcPt 'what changed: compare' $cid $vcGw.Elapsed.TotalSeconds -1
                        $vcGw.Restart()
                        if ($vcCsCheck.Redo) {
                            $fill = $fillAll; $after = $lo - 1; $vcMarkTail = ''
                            try { $null = & $Invoke (Get-SIDataContextMarkWriteSql) @{ Name = $mark; Value = [string]$after } 'nonquery' } catch { }
                            continue
                        }
                    }
                    break
                }
                $vcFillSec += $vcGw.Elapsed.TotalSeconds; $vcMine = $mine
                & $vcPt 'field fill' $cid $vcFillSec $vcMine
            }
            $vcGw.Restart()
            $vcIt = $null; $vcRerun = $false
            if ($issueTimed) {
                # #1467: the timed statement answers 'N|group=ms;...' first -- the same number of issue rows, and its groups' times. A
                # timed run that fails is said and the statement as it is runs instead (one transaction, XACT_ABORT: nothing of the
                # failed run is kept; the statement writes only what differs); a failure of that one fails the step as before
                $vcLimit = Get-SIDataIssueRowsLimit -Times $vcTimes.ToArray() -Findings $vcFindings -Factor $IssueLimitFactor -FloorSeconds $IssueLimitFloorSeconds
                $vcP = @{ CollectionId = $cid; Set = $setId }
                if ([int]$vcLimit.Seconds -gt 0) { $vcP['SICommandTimeoutSec'] = [int]$vcLimit.Seconds }
                $vcTw = [Diagnostics.Stopwatch]::StartNew()
                try { $vcIt = ConvertFrom-SIDataIssueContextTimed (& $Invoke $issueTimed $vcP 'scalar') }
                catch {
                    # a platform answer (timeout, deadlock, throttling, failover: Test-SISqlStatementTransient) fails the step as before --
                    # no second full run on a database that just answered so; any other failure of the timed form: the statement as it
                    # is, said once for the step (below)
                    $vcTe = $_
                    $vcRerun = $true
                    # (3.1.82 #1563) the first attempt reached ITS OWN measured limit: not the database's answer -- ONE line, and the
                    # statement runs again as a new statement (below), without a limit
                    if ([int]$vcLimit.Seconds -gt 0 -and (Test-SIDataIssueLimitReached -ErrorRecord $vcTe)) {
                        & $Log 'WARN' ("context     : collection {0} -- building its issue rows took longer than this install has ever needed ({1:N0} s limit = {2}{3}); that attempt was stopped after {4:N0} s and nothing of it was kept, and they are being built again now without a limit" -f $cid, [int]$vcLimit.Seconds, [string]$vcLimit.Basis, $(if ([double]$IssueLimitFactor * [double]$vcLimit.Base -lt $IssueLimitFloorSeconds) { (', never under {0:N0} s' -f $IssueLimitFloorSeconds) } else { '' }), $vcTw.Elapsed.TotalSeconds)
                        $vcIt = $null
                    } else {
                        $vcTransient = $true
                        if (Get-Command -Name Test-SISqlStatementTransient -ErrorAction SilentlyContinue) { $vcTransient = [bool](Test-SISqlStatementTransient -ErrorRecord $vcTe) }
                        if ($vcTransient) { & $Log 'WARN' ("context     : collection {0} -- the timed statement of the issue rows met a temporary database answer ({1}); the step stops as before and is tried again on the next run" -f $cid, [string]$vcTe.Exception.Message); throw }
                        $vcIt = $null; $vcTimedFailed.Add([string]$cid); if (-not $vcTimedWhy) { $vcTimedWhy = [string]$vcTe.Exception.Message }
                    }
                }
                if ($vcIt -and -not $vcIt.Read) { & $Log 'WARN' ("context     : collection {0} -- the issue rows' answer was not a number; their count is not known this run (the rows are stored)" -f $cid) }
            }
            if ($vcIt) {
                $issues += [long]$vcIt.Issues
                $vcSec = $vcGw.Elapsed.TotalSeconds
                & $vcPt 'issue rows' $cid $vcSec ([long]$vcIt.Issues)
                & $vcRecord $cid $vcSec $vcFindings
                foreach ($vg in @($vcIt.Groups)) { & $vcPt ('issue rows: ' + [string]$vg.Name) $cid ([double]$vg.Seconds) -1 }
            } else {
                $vcPw = [Diagnostics.Stopwatch]::StartNew()
                $vcN1 = [long](& $Invoke $issue @{ CollectionId = $cid; Set = $setId } 'scalar')
                $issues += $vcN1
                # (3.1.82 #1563, review round 1) a run again after a timed attempt that did not finish (its limit, or another
                # failure): THIS run's time is recorded as the block's time, so a collection that is really larger raises the next
                # limit at once -- the limit never locks itself in
                if ($vcRerun) { & $vcPt 'issue rows' $cid $vcPw.Elapsed.TotalSeconds $vcN1; & $vcRecord $cid $vcPw.Elapsed.TotalSeconds $vcFindings }
            }
            $vcGw.Restart()
            # the collection is prepared (its ContextAt is set): its resume mark is no longer needed
            try { $null = & $Invoke (Get-SIDataContextMarkClearSql) @{ Name = (Get-SIDataContextMarkName -CollectionId $cid -SetId $setId) } 'nonquery' } catch { }
            try { $null = & $Invoke (Get-SIDataContextMarkClearSql) @{ Name = ('ctxer:{0}:{1}' -f $cid, $setId) } 'nonquery' } catch { }   # #1488 the reports left out go with it
            # #1337 and so are the marks of its reports filled early
            if (Get-Command -Name Remove-SIDataReportEarlyLoad -ErrorAction SilentlyContinue) { Remove-SIDataReportEarlyLoad -Invoke $Invoke -CollectionId $cid }
            # #1319 the phase's record is finished only now (a collection whose prepared context did not complete is never a base)
            if ($vcCsState) {
                $vcCsRes = ConvertTo-SIDataChangedSetResult -State $vcCsState -Check $vcCsCheck
                if ($vcCsState.RunId) {
                    $finalBuild = if ($vcCsRes.FellBack) { 'full' } else { [string]$vcCsState.Build }
                    try { Complete-SIDataChangedSetRun -Invoke $Invoke -RunId ([long]$vcCsState.RunId) -Build $finalBuild -Outcome 'ok' -Findings $vcCsState.Findings -Carried $vcCsRes.Carried -Compared $vcCsRes.Compared -Differences $vcCsRes.Differences -Detail $vcCsRes.Detail -SampleCis $vcCsRes.SampleCis -FellBack:([bool]$vcCsRes.FellBack) }
                    catch { $vcCsRes.Problem = ('its record was not written: {0}' -f (Get-SIDataChangedSetSafeError $_)) }
                }
                $vcCsResults.Add($vcCsRes)
            }
            & $vcPt 'marks and record' $cid $vcGw.Elapsed.TotalSeconds -1
            # #1487 which path the collection took (its whole time; Rows = the findings carried unchanged, -1 when none were):
            # 'full' (what changed is off or decided a full build), 'changed-set' / 'shadow' (the quick build / its check mode), or
            # 'full after the quick build differed' (the sample check found a difference: everything filled again)
            $vcPath = 'full'; $vcCarried = -1L
            if ($vcCsState) {
                $vcPath = [string]$vcCsState.Build
                if ($vcPath -in 'changed-set', 'shadow') { $vcCarried = [long]$vcCsState.Carried }
                if ($vcCsCheck -and $vcCsCheck.Redo) { $vcPath = 'full after the quick build differed' }
            }
            & $vcPt ('path: ' + $vcPath) $cid $vcAll.Elapsed.TotalSeconds $vcCarried
            $done++
        }
        if ($vcTimedFailed.Count -gt 0) { & $Log 'WARN' ("context     : the timed issue rows did not run for {0} collection(s) ({1}: {2}); they were prepared without their statement times" -f $vcTimedFailed.Count, ($vcTimedFailed -join ', '), $vcTimedWhy) }
        $left = $pending.Count - $done
        & $Log 'OK' ("context     : {0} collection(s) got their prepared context ({1} finding row(s), {2} CVE / issue row(s))" -f $done, $rows, $issues)
        if ($early.Mode -eq 'on' -and $early.Rows -gt 0) { & $Log 'INFO' ("context     : {0:N0} finding row(s) of {1} report(s) were filled as each report was complete and are not read again here" -f $early.Rows, $early.Reports) }
        if ($left -gt 0) { & $Log 'INFO' ("context     : {0} older collection(s) follow on the next run(s) -- their views read the context from the finding rows until then" -f $left) }
        return [pscustomobject]@{ Status = 'ok'; Collections = $done; Findings = $rows; Issues = $issues; Pending = $left; ChangedSet = $vcCsResults.ToArray(); Early = [pscustomobject]$early }
    } catch {
        & $Log 'WARN' ("context     : the views' prepared context was not completed this run -- {0}. It is tried again on the next run; the views read what is not prepared from the finding rows." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message; ChangedSet = $vcCsResults.ToArray() }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE CI CONTEXT (sidata.Ci columns)
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataCiContextSchemaCheckSql {
    <# 1 when sidata.Ci carries every column of the list and the two markers, and the tables the identifiers come from exist. #>
    param([Parameter(Mandatory)]$List)
    $parts = @(@($List.ci) | ForEach-Object { "COL_LENGTH('sidata.Ci', '{0}') IS NOT NULL" -f [string]$_.column })
    $parts += "COL_LENGTH('sidata.Ci', 'CtxHash') IS NOT NULL"
    $parts += "COL_LENGTH('sidata.Ci', 'CtxSet') IS NOT NULL"
    foreach ($t in 'AssetIdentifier', 'CiRecord', 'RecordIdentifier', 'CiLink') { $parts += ("OBJECT_ID('sidata.{0}') IS NOT NULL" -f $t) }
    'SELECT CASE WHEN ' + ($parts -join ' AND ') + ' THEN 1 ELSE 0 END'
}

function Get-SIDataCiIdentifierColumnsSql {
    <#
        The identifier VALUES and the linked object ids of every CI as columns (the LIST entries), SET-BASED: the collection's
        identifiers of the CI (sidata.AssetIdentifier), the identifiers of each of its records (sidata.RecordIdentifier) and
        every native id it links (sidata.CiLink) -- what the web app read per page before. A value once, sorted, '; '-joined.
        Only a CI whose values moved is written. Answers the number of CIs written; '' when the list has no such entry.
    #>
    # -Ranged (2026-10-29): the same statement for ONE CiId range (/*R:..*/ markers, Invoke-SIDataCiViewColumns) -- every
    # identifier, record and link of a CI is read with its CI, so each CI's values are exactly the whole statement's
    param([Parameter(Mandatory)]$List, [switch]$Ranged)
    $lists = @(@($List.ci) | Where-Object { [string]$_.type -eq 'LIST' })
    if ($lists.Count -eq 0) { return '' }
    $sel = New-Object System.Collections.Generic.List[string]
    $set = New-Object System.Collections.Generic.List[string]
    $diff = New-Object System.Collections.Generic.List[string]
    foreach ($e in $lists) {
        $col = [string]$e.column
        if ([string]$e.key -eq 'ci.links') {
            $sel.Add(("MAX(CASE WHEN g.T = N'#links' THEN g.Vs END) AS [{0}]" -f $col))
        } else {
            $sel.Add(("MAX(CASE WHEN g.T = N'{0}' THEN g.Vs END) AS [{1}]" -f ([string]$e.key).Substring(5), $col))
        }
        $set.Add(("[{0}] = p.[{0}]" -f $col))
        $diff.Add(("ISNULL(c.[{0}], N'') <> ISNULL(p.[{0}], N'')" -f $col))
    }
    $sql = @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #i (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, T NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, V NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #i (CiId, T, V)
SELECT c.CiId, ai.IdentifierType, ai.IdentifierValue FROM sidata.Ci AS c JOIN sidata.AssetIdentifier AS ai ON ai.AssetKey = c.CiId WHERE 1 = 1/*R:c.CiId*/
UNION
SELECT r.CiId, ri.IdType, ri.IdValue FROM sidata.CiRecord AS r JOIN sidata.RecordIdentifier AS ri ON ri.RecordKey = r.RecordKey WHERE r.CiId IS NOT NULL/*R:r.CiId*/
UNION
SELECT l.CiId, N'#link', l.NativeId FROM sidata.CiLink AS l WHERE 1 = 1/*R:l.CiId*/;
CREATE TABLE #g (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, T NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Vs NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NULL);
INSERT #g (CiId, T, Vs)
SELECT d.CiId, d.T, STRING_AGG(CONVERT(nvarchar(max), d.V), N'; ') WITHIN GROUP (ORDER BY d.V)
FROM (SELECT DISTINCT i.CiId, i.T, i.V FROM #i AS i WHERE i.T <> N'#link') AS d
GROUP BY d.CiId, d.T;
INSERT #g (CiId, T, Vs)
SELECT d.CiId, N'#links', STRING_AGG(CONVERT(nvarchar(max), d.V), N'; ') WITHIN GROUP (ORDER BY d.T0, d.V)
FROM (SELECT i.CiId, i.V, MIN(i.T) AS T0 FROM #i AS i WHERE i.T IN (N'#link', N'SI_AssetId') GROUP BY i.CiId, i.V) AS d
GROUP BY d.CiId;
SELECT g.CiId, $($sel -join ', ')
INTO #p
FROM #g AS g GROUP BY g.CiId;
CREATE UNIQUE CLUSTERED INDEX CX_pci ON #p (CiId);
UPDATE c SET $($set -join ', ')
FROM sidata.Ci AS c LEFT JOIN #p AS p ON p.CiId = c.CiId
WHERE ($($diff -join ' OR '))/*R:c.CiId*/;
SELECT @@ROWCOUNT;
"@
    if ($Ranged) { return $sql }
    Expand-SIDataViewRangeMarker -Sql $sql
}

function Expand-SIDataViewRangeMarker {
    <# PURE. The statement without its range markers (/*R:..*/): the whole-table statement of before. #>
    param([Parameter(Mandatory)][string]$Sql)
    [regex]::Replace($Sql, '/\*R:[A-Za-z0-9_\.\[\]]+\*/', '')
}

function Get-SIDataCiContextFieldsSql {
    <#
        The CI document fields of the list as columns of sidata.Ci -- SET-BASED, for the CIs whose content hash moved since
        their columns were filled (CtxHash <> ContentHash) or that were filled for another list (CtxSet <> @Set: a field was
        added -- every CI once more, without a CI build). The document is parsed ONCE per CI (OPENJSON ... WITH), in batches
        of -BatchSize so no transaction holds the table long. A text field is cut at its column's length; a number (INT /
        FLOAT), a yes / no (BIT) and a date (DATETIME2(3), UTC) are stored typed; a list / object field (JSON) is kept as its
        JSON text, a scalar in such a field as its text. Answers the number of CIs filled.
    #>
    # -Ranged (2026-10-29): the same UPDATE for ONE CiId range (/*R:c.CiId*/), without the loop -- the loop of batches ran
    # inside ONE command, so the client waited for every batch of the whole table at once
    param([Parameter(Mandatory)]$List, [int]$BatchSize = 2000, [switch]$Ranged)
    $set = New-Object System.Collections.Generic.List[string]
    $with = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($List.ci)) {
        $key = [string]$e.key; $col = [string]$e.column; $type = [string]$e.type
        if (-not $key.StartsWith('ci.f.')) { continue }
        $field = $key.Substring(5)
        if ($type -eq 'JSON') {
            $set.Add(("[{0}] = COALESCE(j.[{0}], j.[{0}__s])" -f $col))
            $with.Add(("[{0}] NVARCHAR(MAX) '$.{1}' AS JSON" -f $col, $field))
            $with.Add(("[{0}__s] NVARCHAR(4000) '$.{1}'" -f $col, $field))
        } elseif ($type -ne 'LIST') {
            # a text is cut at its column's length; a number, a yes / no and a date are stored as such, so a filter or a
            # sort compares values (a value that is not one stays empty -- never a guess)
            $src = "j.[$col]"
            if ($type -eq 'INT') { $set.Add(("[{0}] = TRY_CONVERT(int, TRY_CONVERT(float, {1}))" -f $col, $src)) }
            elseif ($type -eq 'FLOAT') { $set.Add(("[{0}] = TRY_CONVERT(float, {1})" -f $col, $src)) }
            elseif ($type -eq 'BIT') { $set.Add(("[{0}] = CASE LOWER({1}) WHEN N'true' THEN 1 WHEN N'false' THEN 0 WHEN N'1' THEN 1 WHEN N'0' THEN 0 END" -f $col, $src)) }
            elseif ($type -eq 'DATETIME2(3)') { $set.Add(("[{0}] = {1}" -f $col, (Get-SIViewDateSql -Expr $src))) }
            else { $set.Add(("[{0}] = LEFT({1}, {2})" -f $col, $src, (Get-SIViewTypeLength -Type $type))) }
            $with.Add(("[{0}] NVARCHAR(4000) '$.{1}'" -f $col, $field))
        }
    }
    $fill = ''
    if ($set.Count -gt 0) { $fill = ($set -join ', ') + ', ' }
    $apply = ''
    if ($with.Count -gt 0) { $apply = "OUTER APPLY OPENJSON(CASE WHEN ISJSON(c.DocJson) = 1 AND LEFT(LTRIM(c.DocJson), 1) = N'{' THEN c.DocJson END) WITH ($($with -join ', ')) AS j" }
    if ($Ranged) {
        return @"
SET NOCOUNT ON;
UPDATE c SET ${fill}CtxHash = ISNULL(c.ContentHash, 0x00), CtxSet = @Set
FROM sidata.Ci AS c
$apply
WHERE (c.CtxHash IS NULL OR c.CtxHash <> ISNULL(c.ContentHash, 0x00) OR c.CtxSet IS NULL OR c.CtxSet <> @Set)/*R:c.CiId*/;
SELECT @@ROWCOUNT;
"@
    }
    @"
SET NOCOUNT ON;
DECLARE @b INT = 1, @t INT = 0;
WHILE @b > 0
BEGIN
    UPDATE TOP ($BatchSize) c SET ${fill}CtxHash = ISNULL(c.ContentHash, 0x00), CtxSet = @Set
    FROM sidata.Ci AS c
    $apply
    WHERE c.CtxHash IS NULL OR c.CtxHash <> ISNULL(c.ContentHash, 0x00) OR c.CtxSet IS NULL OR c.CtxSet <> @Set;
    SET @b = @@ROWCOUNT; SET @t += @b;
END
SELECT @t;
"@
}

function Invoke-SIDataCiViewColumns {
    <#
    .SYNOPSIS  Fills the CI context columns of the list (identifier values and linked object ids, then the document fields).
               Never throws.
    .NOTES     The identifiers first: a CI is marked filled (CtxHash / CtxSet) only by the second statement, so a run that
               stops between the two leaves every CI read from its document by the web app -- never half-filled columns shown.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, $List)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        if (-not $List) { $List = Get-SIViewStoredColumns }
        if (-not $List) {
            & $Log 'WARN' 'v3 model    : the list of prepared view columns (view-stored-columns.json) is not in this install or not well formed -- the CI context columns are not filled; the views read it from the CI document.'
            return [pscustomobject]@{ Status = 'no-list' }
        }
        if (([int](& $Invoke (Get-SIDataCiContextSchemaCheckSql -List $List) @{} 'scalar')) -ne 1) {
            & $Log 'WARN' 'v3 model    : the database does not have the CI context columns yet -- run setup\Initialize-SIDataSql.ps1 again (the updater does it); the views read the CI context from the CI document until then.'
            return [pscustomobject]@{ Status = 'no-schema' }
        }
        $nI = 0; $nF = 0
        $setId = Get-SIViewCiSetId -List $List
        if ((Get-Command -Name Test-SIDataRangedSeam -ErrorAction SilentlyContinue) -and (Test-SIDataRangedSeam $Invoke)) {
            # 2026-10-29 a CiId range at a time (live: 8,139 s as two commands over every CI): per range the identifiers, then the
            # fields of the same CIs -- a CI is still marked filled only by the second, each range one command per statement
            $idR = Get-SIDataCiIdentifierColumnsSql -List $List -Ranged; $fR = Get-SIDataCiContextFieldsSql -List $List -Ranged; $inv = $Invoke
            $ans = Invoke-SIDataKeyRanges -Invoke $Invoke -Table 'sidata.Ci' -Column 'CiId' -What 'v3 model    : the CI context columns' -Log $Log -Step {
                param($r)
                $a = 0L; $b = 0L; $sw = [Diagnostics.Stopwatch]::StartNew()
                if ($idR) { $p = Add-SIDataRangeParams -Params @{} -Range $r; $a = [long](& $inv (Expand-SIDataRangeMarker -Sql $idR -Range $r) $p 'scalar') }
                $msI = $sw.ElapsedMilliseconds
                $p = Add-SIDataRangeParams -Params @{ Set = $setId } -Range $r; $b = [long](& $inv (Expand-SIDataRangeMarker -Sql $fR -Range $r) $p 'scalar')
                [pscustomobject]@{ I = $a; F = $b; Text = ('identifiers on {0:N0} CI(s) ({1:N1} s), fields on {2:N0} CI(s) ({3:N1} s)' -f $a, ($msI / 1000.0), $b, (($sw.ElapsedMilliseconds - $msI) / 1000.0)) }
            }
            foreach ($x in @($ans)) { $nI += [int]$x.I; $nF += [int]$x.F }
        } else {
            $idSql = Get-SIDataCiIdentifierColumnsSql -List $List
            if ($idSql) { $nI = [int](& $Invoke $idSql @{} 'scalar') }
            $nF = [int](& $Invoke (Get-SIDataCiContextFieldsSql -List $List) @{ Set = $setId } 'scalar')
        }
        & $Log 'OK' ("v3 model    : the CI context columns filled on {0} CI(s); identifier values and linked objects written on {1} CI(s)" -f $nF, $nI)
        return [pscustomobject]@{ Status = 'ok'; Fields = $nF; Identifiers = $nI }
    } catch {
        & $Log 'WARN' ("v3 model    : the CI context columns were not filled this run ({0}) -- the views read the CI context from the CI document until the next run" -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  WHAT THE DATA SYNC LAST STORED, AS ONE VALUE (sidata.ViewState 'data')
#  The web app keeps the pages it read for its data views until this value moves (and asks a few narrow counts beside it,
#  so data stored by anything else is noticed too) -- a result is never kept by time alone.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataViewVersionSql {
    <#
        Sets sidata.ViewState 'data' to @Value and takes the "a data sync is running" row away in the SAME transaction (the
        web app sees the end mark and the end of the run together, so its kept pages move once); answers 1, or 0 on a
        database without the table (nothing is written).
        3.1.88 (review of #1641): in the same transaction 'sync-ended' -- the mark ONLY a data sync that FINISHED writes (the
        idle pass moves 'data' too, never this one). A schedules-mode wake-up shows a collection only when it was marked ready
        at or before it (sidata.PublishedRunSet, marker si-publish-sched-finished).
    #>
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID('sidata.ViewState') IS NULL
    SELECT 0;
ELSE
BEGIN
    BEGIN TRAN;
    UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = N'data';
    IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (N'data', @Value);
    UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = N'sync-ended';
    IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (N'sync-ended', @Value);
    DELETE FROM sidata.ViewState WHERE Name = N'sync';
    COMMIT;
    SELECT 1;
END
"@
}

# ---------------------------------------------------------------------------------------------------------------------
#  "A DATA SYNC IS RUNNING" (sidata.ViewState 'sync')
#  One row the data sync writes when it starts to write (Value = its start time, UTC; UpdatedAt = the same moment by the
#  database's clock) and takes away when it ends -- with its end mark (above), or by itself when the run fails. While the
#  row is there and younger than the web app's limit, the web app keeps serving the pages it has (the figures a data sync
#  moves while it runs do not move its result cache) and says "data is being refreshed" in its header. A row older than the
#  limit is a run that died: it is ignored. A database without the table: nothing is written, everything is as before.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataSyncRunningSql {
    <# Writes the 'sync' row (@Value = the start time); answers 1, or 0 on a database without the table. #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID('sidata.ViewState') IS NULL
    SELECT 0;
ELSE
BEGIN
    UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = N'sync';
    IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (N'sync', @Value);
    SELECT 1;
END
"@
}

function Get-SIDataSyncEndedSql {
    <# Takes the 'sync' row away; answers the rows removed (0 or 1), or 0 on a database without the table. #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID('sidata.ViewState') IS NULL
    SELECT 0;
ELSE
BEGIN
    DELETE FROM sidata.ViewState WHERE Name = N'sync';
    SELECT @@ROWCOUNT;
END
"@
}

function Set-SIDataSyncRunning {
    <#
    .SYNOPSIS  Says "a data sync is running" (sidata.ViewState 'sync'). Never throws.
    .NOTES     Called once, before the first write of a data sync that writes. Without it (a database without the table, or
               a failure here) the web app behaves as before: its kept pages move with every figure the run changes.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [datetime]$Now = [datetime]::UtcNow, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        $value = $Now.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $done = ([string](& $Invoke (Get-SIDataSyncRunningSql) @{ Value = $value } 'scalar')) -eq '1'
        return [pscustomobject]@{ Status = $(if ($done) { 'ok' } else { 'no-schema' }); Value = $value }
    } catch {
        & $Log 'WARN' ("views       : the web app could not be told that a data sync is running ({0}) -- its pages are read again whenever this run stores something, as before." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

function Clear-SIDataSyncRunning {
    <#
    .SYNOPSIS  Takes "a data sync is running" away (sidata.ViewState 'sync'). Never throws.
    .NOTES     The end mark (Set-SIDataViewVersion) takes it away itself; this is for a run that ends without one -- it failed,
               or the mark could not be set. A run that is killed leaves the row: the web app ignores it once it is older
               than its limit.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        $n = 0; $a = & $Invoke (Get-SIDataSyncEndedSql) @{} 'scalar'; if ("$a" -match '^\d+$') { $n = [int]"$a" }
        return [pscustomobject]@{ Status = 'ok'; Removed = $n }
    } catch {
        & $Log 'WARN' ("views       : the web app could not be told that the data sync ended ({0}) -- it shows 'data is being refreshed' and keeps its pages until its own limit passes." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  ONE ROW PER CVE, PRE-COMPUTED PER COLLECTION (sidata.CveSummary / CveSummaryCounted / CveSummaryState)
#  A large customer, 2026-10-19 (1,117,524 finding rows): Security recommendations > Summary > Vulnerabilities (CVE) "keeps loading and
#  hangs for minutes", then "This view took too long and was stopped: the Pro database did not answer within 90 seconds."
#  The page grouped every finding of the collection by CVE (distinct assets, highest CVSS, most critical severity and tier)
#  on each request -- and again for every filter's counts. The aggregate is now worked out HERE, once per collection, and
#  the page pages, sorts and filters its typed, indexed rows (one row per CVE: thousands, not a million).
#  ONE pass over the collection's CVE findings, grouped by (CVE, asset, counted) into a narrow temp table; both variants are
#  rolled up from it -- every finding (CveSummary) and the findings without an exemption mark (CveSummaryCounted, the #264
#  twin the pages read when exempted findings are left out) -- and written with the state row in ONE transaction, so a page
#  sees the old rows or the new ones, never half. Every finding is counted: no cap, no sample, the same statement at every
#  size. The severity rank and the tier words are the web app's own (SeverityOrder.SqlRank, ProDataSql.TierExpr -- a test
#  holds this text to them).
#  EXISTING INSTALLS: the schema adds the tables (the updater applies sql\si-data-schema.sql); the next data sync fills every
#  complete collection, newest first, within a time budget (the rest follow on the next runs). Until a collection has its
#  rows the page says they are being prepared -- it never groups the finding rows itself. Never fails the data sync.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataCveSummarySchemaCheckSql {
    <# 1 when the database carries the three tables and the finding columns they are built from; else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.CveSummary') IS NOT NULL AND OBJECT_ID('sidata.CveSummaryCounted') IS NOT NULL AND OBJECT_ID('sidata.CveSummaryState') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'Cvss') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'HasExploit') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataCveSummaryPendingSql {
    <#
        Complete Detailed collections whose views' columns are derived (the CVSS and the exploit flag come from there) and
        whose per-CVE rows are missing -- new loads and, once, every collection stored before the tables existed -- or older
        than the derive (an asset merge or a repair derived the collection again). Newest first. Never a retired collection.
    #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.CveSummaryState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.DerivedAt IS NOT NULL AND (s.CollectionId IS NULL OR s.BuiltAt < c.DerivedAt)$live ORDER BY c.CollectionTime DESC"
}

# the web app's own expressions (SeverityOrder.SqlRank("f.Severity"), ProDataSql.TierExpr("b.BestTier")) -- the C# tests
# compare these strings with the web app's, so the page and the rows it reads rank and word severity and tier alike
$script:SIDataCveSeverityRank = "CASE LOWER(REPLACE(REPLACE(REPLACE(LTRIM(RTRIM(COALESCE(f.Severity, N''))), N' ', N''), N'-', N''), N'_', N'')) WHEN N'veryhigh' THEN 0 WHEN N'critical' THEN 0 WHEN N'high' THEN 1 WHEN N'mediumhigh' THEN 2 WHEN N'medium' THEN 3 WHEN N'moderate' THEN 3 WHEN N'low' THEN 4 WHEN N'informational' THEN 5 WHEN N'info' THEN 5 WHEN N'information' THEN 5 WHEN N'' THEN 7 WHEN N'none' THEN 7 WHEN N'(none)' THEN 7 ELSE 6 END"
$script:SIDataCveTierWords = "CASE WHEN TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), b.BestTier), N'Tier', N'')) BETWEEN 0 AND 3 THEN CONVERT(nvarchar(12), TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), b.BestTier), N'Tier', N''))) ELSE N'Unclassified' END"

function Get-SIDataCveSummarySql {
    <#
        ONE collection (@CollectionId): its per-CVE rows in both variants and its state row, replacing what it held -- one
        transaction. Answers the number of CVE rows (every finding). Reads the narrow finding columns only (never DetailJson).
        A row: the CVE, its title, the most critical severity (and its rank), the highest CVSS, whether any finding has a
        known exploit, the exact number of distinct assets, the findings, the highest and the total risk score, the most
        critical tier and the findings on tier 0 -- exactly what the page computed per request before.
    #>
    (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #g (Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL, AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, Counted BIT NOT NULL,
                 N INT NOT NULL, Title NVARCHAR(1000) NULL, SevKey NVARCHAR(40) NULL, Cvss FLOAT NULL, X INT NOT NULL,
                 MaxRisk FLOAT NULL, TotalRisk FLOAT NULL, BestTier TINYINT NULL, T0 INT NOT NULL);
INSERT #g (Cve, AssetKey, Counted, N, Title, SevKey, Cvss, X, MaxRisk, TotalRisk, BestTier, T0)
SELECT f.Cve, f.AssetKey, CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END,
       COUNT(*), MAX(f.Title), MIN(CONCAT({RANK}, N'|', f.Severity)), MAX(f.Cvss), MAX(CASE WHEN f.HasExploit = 1 THEN 1 ELSE 0 END),
       MAX(f.RiskScore), SUM(f.RiskScore), MIN(f.Tier), SUM(CASE WHEN f.Tier = 0 THEN 1 ELSE 0 END)
FROM sidata.Finding AS f
-- #855: the CVEs of ACTIVE CIs only (a finding no CI carries, or of a collection stored before the lifecycle, counts as active):
-- the page says so; the key (CollectionId, Cve) cannot take the lifecycle in an additive schema
WHERE f.CollectionId = @CollectionId AND f.Cve IS NOT NULL AND (f.CiLifecycle IS NULL OR f.CiLifecycle = N'active')
GROUP BY f.Cve, f.AssetKey, CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END;
CREATE TABLE #s (Counted BIT NOT NULL, Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL, Title NVARCHAR(1000) NULL, Severity NVARCHAR(30) NULL,
                 SeverityRank INT NOT NULL, Cvss FLOAT NULL, HasExploit BIT NOT NULL, Assets INT NOT NULL, Findings INT NOT NULL,
                 MaxRisk FLOAT NULL, TotalRisk FLOAT NULL, Tier NVARCHAR(12) NOT NULL, Tier0Findings INT NOT NULL, PRIMARY KEY (Counted, Cve));
WITH b AS (
    SELECT CONVERT(bit, 0) AS Counted, g.Cve, MAX(g.Title) AS Title, MIN(g.SevKey) AS SevKey, MAX(g.Cvss) AS Cvss, MAX(g.X) AS X,
           COUNT(DISTINCT g.AssetKey) AS Assets, SUM(g.N) AS Findings, MAX(g.MaxRisk) AS MaxRisk, SUM(g.TotalRisk) AS TotalRisk,
           MIN(g.BestTier) AS BestTier, SUM(g.T0) AS T0
    FROM #g AS g GROUP BY g.Cve
    UNION ALL
    SELECT CONVERT(bit, 1), g.Cve, MAX(g.Title), MIN(g.SevKey), MAX(g.Cvss), MAX(g.X),
           COUNT(DISTINCT g.AssetKey), SUM(g.N), MAX(g.MaxRisk), SUM(g.TotalRisk), MIN(g.BestTier), SUM(g.T0)
    FROM #g AS g WHERE g.Counted = 1 GROUP BY g.Cve
)
INSERT #s (Counted, Cve, Title, Severity, SeverityRank, Cvss, HasExploit, Assets, Findings, MaxRisk, TotalRisk, Tier, Tier0Findings)
SELECT b.Counted, b.Cve, b.Title, NULLIF(SUBSTRING(b.SevKey, CHARINDEX(N'|', b.SevKey) + 1, 30), N''), ISNULL(TRY_CONVERT(int, LEFT(b.SevKey, 1)), 7),
       b.Cvss, CONVERT(bit, b.X), b.Assets, b.Findings, b.MaxRisk, b.TotalRisk, {TIER}, b.T0
FROM b;
DECLARE @cves INT = (SELECT COUNT(*) FROM #s WHERE Counted = 0);
DECLARE @counted INT = (SELECT COUNT(*) FROM #s WHERE Counted = 1);
DECLARE @findings BIGINT = (SELECT ISNULL(SUM(CONVERT(bigint, g.N)), 0) FROM #g AS g);
BEGIN TRAN;
DELETE FROM sidata.CveSummary WHERE CollectionId = @CollectionId;
INSERT sidata.CveSummary (CollectionId, Cve, Title, Severity, SeverityRank, Cvss, HasExploit, Assets, Findings, MaxRisk, TotalRisk, Tier, Tier0Findings)
SELECT @CollectionId, s.Cve, s.Title, s.Severity, s.SeverityRank, s.Cvss, s.HasExploit, s.Assets, s.Findings, s.MaxRisk, s.TotalRisk, s.Tier, s.Tier0Findings FROM #s AS s WHERE s.Counted = 0;
DELETE FROM sidata.CveSummaryCounted WHERE CollectionId = @CollectionId;
INSERT sidata.CveSummaryCounted (CollectionId, Cve, Title, Severity, SeverityRank, Cvss, HasExploit, Assets, Findings, MaxRisk, TotalRisk, Tier, Tier0Findings)
SELECT @CollectionId, s.Cve, s.Title, s.Severity, s.SeverityRank, s.Cvss, s.HasExploit, s.Assets, s.Findings, s.MaxRisk, s.TotalRisk, s.Tier, s.Tier0Findings FROM #s AS s WHERE s.Counted = 1;
DELETE FROM sidata.CveSummaryState WHERE CollectionId = @CollectionId;
INSERT sidata.CveSummaryState (CollectionId, BuiltAt, Cves, CountedCves, Findings) VALUES (@CollectionId, SYSUTCDATETIME(), @cves, @counted, @findings);
COMMIT;
SELECT @cves;
'@).Replace('{RANK}', $script:SIDataCveSeverityRank).Replace('{TIER}', $script:SIDataCveTierWords)
}

function Get-SIDataCveExploitSql {
    <#
        #1388 (owner 2026-11-25 "Verified/kit, build now") THE ACTIVELY EXPLOITED CVEs of the NEWEST collection that has per-CVE
        rows -- what the finding model's "Days to fix an actively exploited finding" reads: sidata.CveSummary.ExploitVerified /
        InExploitKit = 1 when any active finding of that CVE says the exploit is VERIFIED (si_exploit_verified, the report's
        IsExploitVerified: Defender vulnerability management's exploitVerified, Exposure Graph's isExploitVerified, the public IP
        scan's verified) or IN AN EXPLOIT KIT (si_in_exploit_kit / IsInExploitKit: Defender's exploitInKit, Exposure Graph's
        isInExploitKit); never the exploit-available flag. Its own pass, apart from the per-CVE statement (which reads narrow
        columns only): ONE parse of each CVE finding's row of that one collection, only while its columns are not worked out
        (NULL) -- once per collection, so an existing install gets them on its next data sync without rewriting a stored
        finding. Answers the per-CVE rows written (0 = nothing to do, -1 = the database has no such columns yet).
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CveSummary') IS NULL OR COL_LENGTH('sidata.CveSummary', 'ExploitVerified') IS NULL OR COL_LENGTH('sidata.CveSummary', 'InExploitKit') IS NULL
BEGIN SELECT -1; RETURN; END
DECLARE @c INT = (SELECT TOP (1) c.CollectionId FROM sidata.Collection AS c WHERE EXISTS (SELECT 1 FROM sidata.CveSummary AS s WHERE s.CollectionId = c.CollectionId) ORDER BY c.CollectionTime DESC);
IF @c IS NULL BEGIN SELECT 0; RETURN; END
-- the columns are named through dynamic SQL: this statement compiles on a database the updater has not updated yet
EXEC sp_executesql N'
IF NOT EXISTS (SELECT 1 FROM sidata.CveSummary WHERE CollectionId = @c AND (ExploitVerified IS NULL OR InExploitKit IS NULL)) BEGIN SELECT 0; RETURN; END
CREATE TABLE #x (Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, V BIT NOT NULL, K BIT NOT NULL);
INSERT #x (Cve, V, K)
-- one-statement-ok: one collection''s CVE findings, once per collection -- the same scope as the per-CVE statement above
SELECT LEFT(f.Cve, 100),
       CONVERT(bit, MAX(CASE WHEN LOWER(j.v1) IN (N''true'', N''1'') OR LOWER(j.v2) IN (N''true'', N''1'') THEN 1 ELSE 0 END)),
       CONVERT(bit, MAX(CASE WHEN LOWER(j.k1) IN (N''true'', N''1'') OR LOWER(j.k2) IN (N''true'', N''1'') THEN 1 ELSE 0 END))
FROM sidata.Finding AS f
CROSS APPLY OPENJSON(CASE WHEN ISJSON(f.DetailJson) = 1 THEN f.DetailJson END)
     WITH (v1 NVARCHAR(16) ''$.si_exploit_verified'', v2 NVARCHAR(16) ''$.IsExploitVerified'', k1 NVARCHAR(16) ''$.si_in_exploit_kit'', k2 NVARCHAR(16) ''$.IsInExploitKit'') AS j
WHERE f.CollectionId = @c AND f.Cve IS NOT NULL AND (f.CiLifecycle IS NULL OR f.CiLifecycle = N''active'')
GROUP BY LEFT(f.Cve, 100);
UPDATE s SET ExploitVerified = ISNULL(x.V, 0), InExploitKit = ISNULL(x.K, 0)
FROM sidata.CveSummary AS s LEFT JOIN #x AS x ON x.Cve = s.Cve
WHERE s.CollectionId = @c;
SELECT @@ROWCOUNT;', N'@c INT', @c = @c;
'@
}

function Invoke-SIDataCveSummary {
    <#
    .SYNOPSIS  Writes the per-CVE rows of every complete collection that has none (or older than its derive). Never throws.
    .NOTES     Newest collection first, so the collection the page opens by default is the first one written. -BudgetSeconds:
               when the collections of an existing install take longer than this in one run, the rest follow on the next
               runs (said); the page says a collection's list is being prepared until then. A pace, not a limit on the data:
               every finding of a collection is counted. Paced by the database's own load (SI-SqlPacing.ps1) when loaded.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        if (([int](& $Invoke (Get-SIDataCveSummarySchemaCheckSql) @{} 'scalar')) -ne 1) {
            & $Log 'WARN' 'cves        : the database does not have the per-CVE tables yet -- run setup\Initialize-SIDataSql.ps1 again (the updater does it); Security recommendations > Summary > Vulnerabilities (CVE) says its list is being prepared until then.'
            return [pscustomobject]@{ Status = 'no-schema'; Collections = 0 }
        }
        $pending = @(@(& $Invoke (Get-SIDataCveSummaryPendingSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
        if ($DryRun) {
            & $Log 'INFO' ("cves        : {0} collection(s) would get their per-CVE rows; nothing is written." -f $pending.Count)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Pending = $pending.Count }
        }
        # #1388 the actively exploited CVEs of the newest collection (verified / in a kit), once per collection -- after the rows
        $exploit = {
            try {
                $x = & $Invoke (Get-SIDataCveExploitSql) @{} 'scalar'
                if ("$x" -match '^\d+$' -and [long]"$x" -gt 0) { & $Log 'OK' ("cves        : the newest collection's {0} CVE row(s) say whether an exploit is verified or in an exploit kit (the days to fix an actively exploited finding)" -f $x) }
            } catch { & $Log 'WARN' ("cves        : whether an exploit is verified or in an exploit kit was not worked out this run -- {0}. Tried again on the next run; until then no finding is due sooner for it." -f $_.Exception.Message) }
        }
        if ($pending.Count -eq 0) { & $exploit; return [pscustomobject]@{ Status = 'ok'; Collections = 0; Pending = 0; Cves = 0 } }
        $sql = Get-SIDataCveSummarySql
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        $done = 0; $cves = [long]0
        foreach ($p in $pending) {
            if ($done -gt 0 -and $clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { break }
            if ($paced) { $null = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $n = & $Invoke $sql @{ CollectionId = [int]$p['CollectionId'] } 'scalar'
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            if ("$n" -match '^\d+$') { $cves += [long]"$n" }
            $done++
        }
        $left = $pending.Count - $done
        & $exploit
        & $Log 'OK' ("cves        : {0} collection(s) got their per-CVE rows ({1} CVE row(s)) -- Security recommendations > Summary > Vulnerabilities (CVE) reads them" -f $done, $cves)
        if ($left -gt 0) { & $Log 'INFO' ("cves        : {0} older collection(s) follow on the next run(s) -- their Vulnerabilities list says it is being prepared until then" -f $left) }
        return [pscustomobject]@{ Status = 'ok'; Collections = $done; Cves = $cves; Pending = $left }
    } catch {
        & $Log 'WARN' ("cves        : the per-CVE rows were not completed this run -- {0}. They are tried again on the next run; until then Security recommendations > Summary > Vulnerabilities (CVE) says the collection's list is being prepared." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  ONE ROW PER CI, AND THE DOMAIN -> CATEGORY PAIRS, PRE-COMPUTED PER COLLECTION (2026-10-19, the same rule as the per-CVE
#  rows above: "SI views: SQL-cached + indexed columns" -- a large customer, 1,117,524 finding rows / ~3,000 CIs).
#  (1) sidata.AssetRiskSummary / AssetRiskSummaryCounted / AssetRiskSummaryState: Assets & services > Risk scores, the Weighted risk
#      score's distribution tab and Assets (CIs) at risk grouped every finding of the collection by CI on each request
#      (#284 measured 1.5 s on ring 1). ONE pass over the collection's findings, grouped by CI with both variants side by
#      side (every finding / the findings without an exemption mark -- the #264 twin), written with the state row in ONE
#      transaction. Exactly the aggregate the pages computed before (a real-SQL test holds the two equal).
#  (2) sidata.DomainCategory / DomainCategoryState: the Security owners page read the Category of EVERY finding's DetailJson
#      of the newest collection on each page open. The distinct pairs are written once per collection.
#  EXISTING INSTALLS: the schema adds the tables (the updater applies sql\si-data-schema.sql); the next data sync fills every
#  complete collection, newest first, within a time budget (the rest follow on the next runs). Until a collection has its
#  rows the pages say they are being prepared -- they never group the finding rows themselves. Never fails the data sync.
# ---------------------------------------------------------------------------------------------------------------------

function Invoke-SIDataCollectionSummary {
    <#
    .SYNOPSIS  The shared runner of a per-collection summary: schema check, the pending collections (newest first), one build
               statement per collection within a time budget. Never throws. Used by Invoke-SIDataAssetRiskSummary and
               Invoke-SIDataDomainCategory.
    .NOTES     -BudgetSeconds is a pace, not a limit on the data: every finding of a collection is read. Paced by the
               database's own load (SI-SqlPacing.ps1) when loaded.
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Tag, [Parameter(Mandatory)][string]$Rows,
        [Parameter(Mandatory)][string]$Page, [Parameter(Mandatory)][string]$SchemaSql, [Parameter(Mandatory)][string]$PendingSql,
        [Parameter(Mandatory)][string]$BuildSql, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900
    )
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $label = $Tag.PadRight(12)
    try {
        if (([int](& $Invoke $SchemaSql @{} 'scalar')) -ne 1) {
            & $Log 'WARN' ("{0}: the database does not have the {1} tables yet -- run setup\Initialize-SIDataSql.ps1 again (the updater does it); {2} says its list is being prepared until then." -f $label, $Rows, $Page)
            return [pscustomobject]@{ Status = 'no-schema'; Collections = 0 }
        }
        $pending = @(@(& $Invoke $PendingSql @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
        if ($DryRun) {
            & $Log 'INFO' ("{0}: {1} collection(s) would get their {2}; nothing is written." -f $label, $pending.Count, $Rows)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Pending = $pending.Count }
        }
        if ($pending.Count -eq 0) { return [pscustomobject]@{ Status = 'ok'; Collections = 0; Pending = 0; Rows = 0 } }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        $done = 0; $written = [long]0
        foreach ($p in $pending) {
            if ($done -gt 0 -and $clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { break }
            if ($paced) { $null = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $n = & $Invoke $BuildSql @{ CollectionId = [int]$p['CollectionId'] } 'scalar'
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            if ("$n" -match '^\d+$') { $written += [long]"$n" }
            $done++
        }
        $left = $pending.Count - $done
        & $Log 'OK' ("{0}: {1} collection(s) got their {2} ({3} row(s)) -- {4} reads them" -f $label, $done, $Rows, $written, $Page)
        if ($left -gt 0) { & $Log 'INFO' ("{0}: {1} older collection(s) follow on the next run(s) -- {2} says its list is being prepared until then" -f $label, $left, $Page) }
        return [pscustomobject]@{ Status = 'ok'; Collections = $done; Rows = $written; Pending = $left }
    } catch {
        & $Log 'WARN' ("{0}: the {1} were not completed this run -- {2}. They are tried again on the next run; until then {3} says the collection's list is being prepared." -f $label, $Rows, $_.Exception.Message, $Page)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

function Get-SIDataAssetRiskSummarySchemaCheckSql {
    <# 1 when the database carries the three tables and the finding columns they are built from; else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.AssetRiskSummary') IS NOT NULL AND OBJECT_ID('sidata.AssetRiskSummaryCounted') IS NOT NULL AND OBJECT_ID('sidata.AssetRiskSummaryState') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskScoreWeighted') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskRating') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataAssetRiskSummaryPendingSql {
    <#
        Complete Detailed collections whose views' columns are derived (the weighted score and the risk rating come from
        there) and whose per-CI rows are missing -- new loads and, once, every collection stored before the tables existed --
        or older than the derive (an asset merge or a repair derived the collection again). Newest first. Never retired.
    #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.AssetRiskSummaryState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.DerivedAt IS NOT NULL AND (s.CollectionId IS NULL OR s.BuiltAt < c.DerivedAt)$live ORDER BY c.CollectionTime DESC"
}

function Get-SIDataAssetRiskSummarySql {
    <#
        ONE collection (@CollectionId): its per-CI rows in both variants and its state row, replacing what it held -- one
        transaction. Answers the number of CI rows (every finding). Reads the narrow finding columns only (never DetailJson).
        A row: the CI key, its findings' asset name (MAX) and most critical tier (MIN), the findings, those with a CVE, the
        total / highest / average risk score and weighted score, the findings rated critical and high -- exactly what Risk
        score (CollectionViewSql.AssetRiskLive) and Assets (CollectionViewSql.AssetsLive) computed per request before. The
        counted variant is every column over the findings without an exemption mark (a CI with none of those has no row).
        The state row also carries the Tier board's "Unclassified findings" line (ProDataSql.UnclassifiedFindingsText before).
    #>
    (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #a (AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY,
                 AssetName NVARCHAR(400) NULL, Tier TINYINT NULL, Findings BIGINT NOT NULL, Vulnerabilities BIGINT NOT NULL,
                 TotalRisk FLOAT NULL, MaxRisk FLOAT NULL, AvgRisk FLOAT NULL, TotalWeighted FLOAT NULL, MaxWeighted FLOAT NULL, AvgWeighted FLOAT NULL,
                 CriticalRated INT NOT NULL, HighRated INT NOT NULL,
                 cAssetName NVARCHAR(400) NULL, cTier TINYINT NULL, cFindings BIGINT NOT NULL, cVulnerabilities BIGINT NOT NULL,
                 cTotalRisk FLOAT NULL, cMaxRisk FLOAT NULL, cAvgRisk FLOAT NULL, cTotalWeighted FLOAT NULL, cMaxWeighted FLOAT NULL, cAvgWeighted FLOAT NULL,
                 cCriticalRated INT NOT NULL, cHighRated INT NOT NULL, Uncl BIGINT NOT NULL, cUncl BIGINT NOT NULL, Wr FLOAT NULL, cWr FLOAT NULL,
                 Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL);
-- #855: each CI row carries its CI's lifecycle (every finding of one CI has the same) and its unclassified findings, so a view
-- counts the lifecycle a person chose (default: active) -- the Tier board's unclassified line too
INSERT #a
SELECT f.AssetKey,
       MAX(f.AssetName), MIN(f.Tier), COUNT_BIG(*), SUM(CASE WHEN f.Cve IS NOT NULL THEN 1 ELSE 0 END),
       SUM(f.RiskScore), MAX(f.RiskScore), AVG(f.RiskScore), SUM(f.RiskScoreWeighted), MAX(f.RiskScoreWeighted), AVG(f.RiskScoreWeighted),
       SUM(CASE WHEN f.RiskRating = N'Critical' THEN 1 ELSE 0 END), SUM(CASE WHEN f.RiskRating = N'High' THEN 1 ELSE 0 END),
       MAX(CASE WHEN f.ExemptionId IS NULL THEN f.AssetName END), MIN(CASE WHEN f.ExemptionId IS NULL THEN f.Tier END),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END), SUM(CASE WHEN f.ExemptionId IS NULL AND f.Cve IS NOT NULL THEN 1 ELSE 0 END),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScore END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScore END), AVG(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScore END),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScoreWeighted END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScoreWeighted END), AVG(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScoreWeighted END),
       SUM(CASE WHEN f.ExemptionId IS NULL AND f.RiskRating = N'Critical' THEN 1 ELSE 0 END), SUM(CASE WHEN f.ExemptionId IS NULL AND f.RiskRating = N'High' THEN 1 ELSE 0 END),
       SUM(CASE WHEN {UNCL} THEN 1 ELSE 0 END), SUM(CASE WHEN f.ExemptionId IS NULL AND {UNCL} THEN 1 ELSE 0 END),
       SUM(COALESCE(f.RiskScoreWeighted, f.RiskScore)), SUM(CASE WHEN f.ExemptionId IS NULL THEN COALESCE(f.RiskScoreWeighted, f.RiskScore) END),
       MAX(f.CiLifecycle)
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL
GROUP BY f.AssetKey;
DECLARE @assets INT = (SELECT COUNT(*) FROM #a);
DECLARE @counted INT = (SELECT COUNT(*) FROM #a WHERE cFindings > 0);
DECLARE @findings BIGINT = (SELECT ISNULL(SUM(a.Findings), 0) FROM #a AS a);
-- the Tier board's unclassified line: the findings without a CI key are a seek on (CollectionId, AssetKey IS NULL)
DECLARE @nk BIGINT = 0, @cnk BIGINT = 0;
SELECT @nk = COUNT_BIG(*), @cnk = ISNULL(SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END), 0)
FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NULL AND {UNCL};
DECLARE @uf BIGINT = (SELECT ISNULL(SUM(a.Uncl), 0) FROM #a AS a) + @nk;
DECLARE @ua BIGINT = (SELECT COUNT_BIG(*) FROM #a AS a WHERE a.Uncl > 0);
DECLARE @cuf BIGINT = (SELECT ISNULL(SUM(a.cUncl), 0) FROM #a AS a) + @cnk;
DECLARE @cua BIGINT = (SELECT COUNT_BIG(*) FROM #a AS a WHERE a.cUncl > 0);
BEGIN TRAN;
DELETE FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId;
INSERT sidata.AssetRiskSummary (CollectionId, AssetKey, AssetName, Tier, Findings, Vulnerabilities, TotalRisk, MaxRisk, AvgRisk, TotalWeighted, MaxWeighted, AvgWeighted, CriticalRated, HighRated, TotalWeightedOrRisk, CiLifecycle, Unclassified)
SELECT @CollectionId, a.AssetKey, a.AssetName, a.Tier, a.Findings, a.Vulnerabilities, a.TotalRisk, a.MaxRisk, a.AvgRisk, a.TotalWeighted, a.MaxWeighted, a.AvgWeighted, a.CriticalRated, a.HighRated, a.Wr, a.Lc, a.Uncl FROM #a AS a;
DELETE FROM sidata.AssetRiskSummaryCounted WHERE CollectionId = @CollectionId;
INSERT sidata.AssetRiskSummaryCounted (CollectionId, AssetKey, AssetName, Tier, Findings, Vulnerabilities, TotalRisk, MaxRisk, AvgRisk, TotalWeighted, MaxWeighted, AvgWeighted, CriticalRated, HighRated, TotalWeightedOrRisk, CiLifecycle, Unclassified)
SELECT @CollectionId, a.AssetKey, a.cAssetName, a.cTier, a.cFindings, a.cVulnerabilities, a.cTotalRisk, a.cMaxRisk, a.cAvgRisk, a.cTotalWeighted, a.cMaxWeighted, a.cAvgWeighted, a.cCriticalRated, a.cHighRated, a.cWr, a.Lc, a.cUncl FROM #a AS a WHERE a.cFindings > 0;
DELETE FROM sidata.AssetRiskSummaryState WHERE CollectionId = @CollectionId;
INSERT sidata.AssetRiskSummaryState (CollectionId, BuiltAt, Assets, CountedAssets, Findings, UnclassifiedFindings, UnclassifiedAssets, UnclassifiedWithoutAsset,
                                     CountedUnclassifiedFindings, CountedUnclassifiedAssets, CountedUnclassifiedWithoutAsset)
VALUES (@CollectionId, SYSUTCDATETIME(), @assets, @counted, @findings, @uf, @ua, @nk, @cuf, @cua, @cnk);
COMMIT;
SELECT @assets;
'@).Replace('{UNCL}', "$($script:SIDataAssetTierWords) = N'Unclassified'")
}

# the web app's own tier words over the finding (ProDataSql.TierExpr("f.Tier")) -- the C# tests compare this string with the
# web app's, so the Tier board's unclassified line counts exactly what it counted per request before
$script:SIDataAssetTierWords = "CASE WHEN TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N'')) BETWEEN 0 AND 3 THEN CONVERT(nvarchar(12), TRY_CONVERT(int, REPLACE(CONVERT(nvarchar(32), f.Tier), N'Tier', N''))) ELSE N'Unclassified' END"

function Invoke-SIDataAssetRiskSummary {
    <# .SYNOPSIS Writes the per-CI rows of every complete collection that has none (or older than its derive). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'assetrisk' -Rows 'per-CI rows' -Page 'Assets & services > Risk scores / Assets (CIs) at risk' `
        -SchemaSql (Get-SIDataAssetRiskSummarySchemaCheckSql) -PendingSql (Get-SIDataAssetRiskSummaryPendingSql) -BuildSql (Get-SIDataAssetRiskSummarySql) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
}

function Get-SIDataDomainCategorySchemaCheckSql {
    <# 1 when the database carries the two tables; else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.DomainCategory') IS NOT NULL AND OBJECT_ID('sidata.DomainCategoryState') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataDomainCategoryPendingSql {
    <# Complete Detailed collections without their pairs (or with pairs older than a re-derive). Newest first. Never retired. #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.DomainCategoryState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND (s.CollectionId IS NULL OR (c.DerivedAt IS NOT NULL AND s.BuiltAt < c.DerivedAt))$live ORDER BY c.CollectionTime DESC"
}

function Get-SIDataDomainCategorySql {
    <#
        ONE collection (@CollectionId): its distinct Domain -> Category pairs (the finding's SecurityDomain, the Category of
        its Risk Analysis row -- an invalid JSON row has none, never a failure) and its state row, replacing what it held --
        one transaction. Every pair (no TOP: the page reads the first 500 in name order, as it did). Answers the number.
        Exactly the expression ExemptionStore.CategoryPairsSql read per request before.
        #834 (measured at internal 2026-10-20, a small database: this one SELECT DISTINCT over every finding's DetailJson took
        239 s per collection): a collection whose views' columns were derived with the Category stored (sidata.Finding.RaCategory,
        the same expression -- Get-SIDataDeriveFindingSql) reads the pairs from its narrow index (IX_Finding_RaCategory, one
        range of the collection); a collection derived before the column existed (it is empty) reads DetailJson as before.
    #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #p (Domain NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL, Category NVARCHAR(128) COLLATE DATABASE_DEFAULT NOT NULL);
DECLARE @stored bit = 0;
IF COL_LENGTH('sidata.Finding', 'RaCategory') IS NOT NULL
   AND EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = @CollectionId AND c.DerivedAt IS NOT NULL)
    EXEC sp_executesql N'SELECT @s = CASE WHEN EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = @c AND f.RaCategory IS NOT NULL) THEN 1 ELSE 0 END;
IF @s = 1
    INSERT #p (Domain, Category)
    SELECT DISTINCT f.SecurityDomain, f.RaCategory FROM sidata.Finding AS f
    WHERE f.CollectionId = @c AND f.SecurityDomain IS NOT NULL AND f.RaCategory IS NOT NULL;', N'@c int, @s bit OUTPUT', @c = @CollectionId, @s = @stored OUTPUT;
IF @stored = 0
INSERT #p (Domain, Category)
SELECT DISTINCT x.Domain, x.Category
FROM (SELECT f.SecurityDomain AS Domain, LEFT(CASE WHEN ISJSON(f.DetailJson) = 1 THEN JSON_VALUE(f.DetailJson, '$.Category') END, 128) AS Category
      FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.SecurityDomain IS NOT NULL) AS x
WHERE x.Category IS NOT NULL;
DECLARE @n INT = (SELECT COUNT(*) FROM #p);
BEGIN TRAN;
DELETE FROM sidata.DomainCategory WHERE CollectionId = @CollectionId;
INSERT sidata.DomainCategory (CollectionId, Domain, Category) SELECT @CollectionId, p.Domain, p.Category FROM #p AS p;
DELETE FROM sidata.DomainCategoryState WHERE CollectionId = @CollectionId;
INSERT sidata.DomainCategoryState (CollectionId, BuiltAt, Pairs) VALUES (@CollectionId, SYSUTCDATETIME(), @n);
COMMIT;
SELECT @n;
'@
}

function Invoke-SIDataDomainCategory {
    <# .SYNOPSIS Writes the Domain -> Category pairs of every complete collection that has none. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'categories' -Rows 'domain/category pairs' -Page 'the Security owners page' `
        -SchemaSql (Get-SIDataDomainCategorySchemaCheckSql) -PendingSql (Get-SIDataDomainCategoryPendingSql) -BuildSql (Get-SIDataDomainCategorySql) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
}
# ---- Reports > Outputs' preview counts (sidata.ReportPreviewCount / ReportPreviewState) ---------------------------------
# The findings of a collection per (report, domain, severity, tier, CVE or not) -- exactly the group SqlReportStore.PreviewSql
# computed from every finding on each open of the Outputs page. Every finding (the page has no exempted toggle).

function Get-SIDataReportPreviewSchemaCheckSql {
    "SELECT CASE WHEN OBJECT_ID('sidata.ReportPreviewCount') IS NOT NULL AND OBJECT_ID('sidata.ReportPreviewState') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataReportPreviewPendingSql {
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.ReportPreviewState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND (s.CollectionId IS NULL OR (c.DerivedAt IS NOT NULL AND s.BuiltAt < c.DerivedAt))$live ORDER BY c.CollectionTime DESC"
}

function Get-SIDataReportPreviewSql {
    <# ONE collection (@CollectionId): its preview groups and state row, replacing what it held -- one transaction. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #p (RowId INT IDENTITY(1, 1) NOT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NULL,
                 Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NULL, Tier TINYINT NULL, IsCve BIT NOT NULL, Findings BIGINT NOT NULL);
INSERT #p (ReportName, SecurityDomain, Severity, Tier, IsCve, Findings)
SELECT f.ReportName, f.SecurityDomain, f.Severity, f.Tier, CASE WHEN f.Cve IS NULL OR f.Cve = N'' THEN 0 ELSE 1 END, COUNT_BIG(*)
FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId
GROUP BY f.ReportName, f.SecurityDomain, f.Severity, f.Tier, CASE WHEN f.Cve IS NULL OR f.Cve = N'' THEN 0 ELSE 1 END;
DECLARE @n INT = (SELECT COUNT(*) FROM #p);
DECLARE @findings BIGINT = (SELECT ISNULL(SUM(Findings), 0) FROM #p);
BEGIN TRAN;
DELETE FROM sidata.ReportPreviewCount WHERE CollectionId = @CollectionId;
INSERT sidata.ReportPreviewCount (CollectionId, RowId, ReportName, SecurityDomain, Severity, Tier, IsCve, Findings)
SELECT @CollectionId, p.RowId, p.ReportName, p.SecurityDomain, p.Severity, p.Tier, p.IsCve, p.Findings FROM #p AS p;
DELETE FROM sidata.ReportPreviewState WHERE CollectionId = @CollectionId;
INSERT sidata.ReportPreviewState (CollectionId, BuiltAt, Groups, Findings) VALUES (@CollectionId, SYSUTCDATETIME(), @n, @findings);
COMMIT;
SELECT @n;
'@
}

function Invoke-SIDataReportPreview {
    <# .SYNOPSIS Writes the Outputs page's preview counts of every complete collection that has none. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'preview' -Rows 'preview counts' -Page 'Reports > Outputs' `
        -SchemaSql (Get-SIDataReportPreviewSchemaCheckSql) -PendingSql (Get-SIDataReportPreviewPendingSql) -BuildSql (Get-SIDataReportPreviewSql) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
}

# ---- Assets (CIs) > Findings per finding key (sidata.CiFindingSummary / CiFindingSummaryState) ---------------------------
# One row per finding x tier x severity x CMDB group of sidata.CiFinding -- exactly CiSql.SummaryLiveSpec, which grouped every
# CI finding on each request. sidata.CiFinding holds the findings of ONE collection (its CollectionTime), replaced by each CI
# build: the summary is written under that collection, after the CI build of the run, and again when the CI build replaced
# the rows (their count differs). The page reads the summary of the collection the run published.

function Get-SIDataCiFindingSummarySchemaCheckSql {
    "SELECT CASE WHEN OBJECT_ID('sidata.CiFindingSummary') IS NOT NULL AND OBJECT_ID('sidata.CiFindingSummaryState') IS NOT NULL AND OBJECT_ID('sidata.CiFinding') IS NOT NULL AND OBJECT_ID('sidata.Ci') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataCiFindingSummaryPendingSql {
    # #855: a summary built before it carried the CIs' lifecycle (a row without it) is built again once
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.CollectionTime = (SELECT MAX(cf.CollectionTime) FROM sidata.CiFinding AS cf) AND (NOT EXISTS (SELECT 1 FROM sidata.CiFindingSummaryState AS s WHERE s.CollectionId = c.CollectionId AND s.CiFindings = (SELECT COUNT_BIG(*) FROM sidata.CiFinding)) OR EXISTS (SELECT 1 FROM sidata.CiFindingSummary AS x WHERE x.CollectionId = c.CollectionId AND x.CiLifecycle IS NULL))"
}

function Get-SIDataCiFindingSummarySql {
    <# The CI findings' summary under @CollectionId, replacing what it held -- one transaction. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #s (RowId INT IDENTITY(1, 1) NOT NULL, RowKey NVARCHAR(600) COLLATE DATABASE_DEFAULT NOT NULL, Domain NVARCHAR(128) COLLATE DATABASE_DEFAULT NULL,
                 FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Title NVARCHAR(1000) NULL, Tier TINYINT NULL, Severity NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL,
                 CmdbId NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, CmdbName NVARCHAR(400) NULL, CiCount BIGINT NOT NULL, MaxRiskScore FLOAT NULL, WeightedTotal FLOAT NULL,
                 RiskRating NVARCHAR(16) NULL, Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NOT NULL);
-- #855: the CI's lifecycle is a KEY of every row (a CI without a lifecycle, or a finding without a CI, is active) -- the page
-- reads the lifecycle a person chose (default: active); the RowKey stays the grid's key per lifecycle
INSERT #s (RowKey, Domain, FindingKey, Title, Tier, Severity, CmdbId, CmdbName, CiCount, MaxRiskScore, WeightedTotal, RiskRating, Lc)
SELECT CONCAT(f.FindingKey, N'|', COALESCE(CONVERT(nvarchar(4), f.Tier), N''), N'|', COALESCE(f.Severity, N''), N'|', COALESCE(c.CmdbId, N'')),
       MAX(f.SecurityDomain), f.FindingKey, MAX(f.Title), f.Tier, f.Severity, c.CmdbId, MAX(c.CmdbName), COUNT_BIG(DISTINCT COALESCE(f.CiId, f.AssetId)),
       MAX(f.RiskScore), SUM(ISNULL(f.WeightedRiskScore, 0)), MAX(f.RiskRating), ISNULL(NULLIF(c.Lifecycle, N''), N'active')
FROM sidata.CiFinding AS f
LEFT JOIN sidata.Ci AS c ON c.CiId = f.CiId
GROUP BY ISNULL(NULLIF(c.Lifecycle, N''), N'active'), f.FindingKey, f.Tier, f.Severity, c.CmdbId;
DECLARE @n INT = (SELECT COUNT(*) FROM #s);
DECLARE @rows BIGINT = (SELECT COUNT_BIG(*) FROM sidata.CiFinding);
BEGIN TRAN;
DELETE FROM sidata.CiFindingSummary WHERE CollectionId = @CollectionId;
INSERT sidata.CiFindingSummary (CollectionId, RowId, RowKey, Domain, FindingKey, Title, Tier, Severity, CmdbId, CmdbName, CiCount, MaxRiskScore, WeightedTotal, RiskRating, CiLifecycle)
SELECT @CollectionId, s.RowId, s.RowKey, s.Domain, s.FindingKey, s.Title, s.Tier, s.Severity, s.CmdbId, s.CmdbName, s.CiCount, s.MaxRiskScore, s.WeightedTotal, s.RiskRating, s.Lc FROM #s AS s;
DELETE FROM sidata.CiFindingSummaryState WHERE CollectionId = @CollectionId;
INSERT sidata.CiFindingSummaryState (CollectionId, BuiltAt, Groups, CiFindings) VALUES (@CollectionId, SYSUTCDATETIME(), @n, @rows);
COMMIT;
SELECT @n;
'@
}

function Invoke-SIDataCiFindingSummary {
    <# .SYNOPSIS Writes the CI findings' summary of the collection sidata.CiFinding holds, when it has none or an older one. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'cisummary' -Rows 'CI findings summary' -Page 'Assets (CIs) > Findings per finding key' `
        -SchemaSql (Get-SIDataCiFindingSummarySchemaCheckSql) -PendingSql (Get-SIDataCiFindingSummaryPendingSql) -BuildSql (Get-SIDataCiFindingSummarySql) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
}


# ---------------------------------------------------------------------------------------------------------------------
#  A COLLECTION IS SHOWN BY THE VIEWS WHEN ITS VIEW DATA IS READY (sidata.Collection.ViewsReadyAt)
#  'Complete' says every finding row of a collection is loaded -- minutes before its views' aggregates, its prepared
#  context, its departments and its counted aggregates are written. The collection views list on this mark instead, so a
#  page never opens a collection it would have to work out row by row. Every OTHER reader keeps reading 'Complete'.
#  Set for EVERY complete collection that has no mark yet, on every run: a run that died before this step leaves its
#  collection out of the views (the previous one stays the newest shown), and the next run finishes and marks it.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataViewsReadySql {
    <#
        Marks the complete collections whose view data is written. -Views: the database has the views' columns -- a Detailed
        collection counts only once its aggregates exist (DerivedAt); without it every complete collection is marked (the
        views have nothing prepared to wait for). Answers the collections marked, or -1 on a database without the column
        (nothing is written; the web app then lists on 'Complete' as before). Run from text, so it compiles there too.
    #>
    param([switch]$Views)
    $ready = ''
    if ($Views) { $ready = " AND (Kind <> N''Detailed'' OR DerivedAt IS NOT NULL)" }
    # #717: a collection whose finding rows the retention removed stays out of the collection views' list
    if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $ready += (Get-SIDataLiveFilter) }
    # #1488 the build rule (#1226): a collection no build step may build is never marked shown -- not one recorded not trusted
    # (a stopped run's), not one never shown beside a newer trusted one. Else such a collection, once its derive was done,
    # became "built" on the next run's mark: shown, and built again by every step after any re-derive. (Inside the quoted
    # statement below: its quotes doubled.)
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $ready += ((Get-SIDataBuildFilter) -replace "'", "''") }
    @"
SET NOCOUNT ON;
IF COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NULL BEGIN SELECT -1; RETURN; END
DECLARE @n INT;
EXEC sp_executesql N'
UPDATE sidata.Collection SET ViewsReadyAt = SYSUTCDATETIME() WHERE Status = N''Complete'' AND ViewsReadyAt IS NULL$ready;
SET @n = @@ROWCOUNT;', N'@n INT OUTPUT', @n = @n OUTPUT;
SELECT @n;
"@
}

function Set-SIDataViewsReady {
    <#
    .SYNOPSIS  Makes the collections whose view data is written visible to the collection views. Never throws.
    .NOTES     Called by the data sync after the views' aggregates, the prepared context, the departments and the counted
               aggregates -- a step of those that failed has said so itself and does not keep a collection hidden.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$Views, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        # (an answer that is not a number -- a database that answered nothing -- is "none marked", never an error)
        $n = 0; $a = & $Invoke (Get-SIDataViewsReadySql -Views:$Views) @{} 'scalar'; if ("$a" -match '^-?\d+$') { $n = [int]"$a" }
        if ($n -lt 0) { return [pscustomobject]@{ Status = 'no-schema'; Marked = 0 } }
        if ($n -gt 0) { & $Log 'OK' ("views       : {0} collection(s) are now shown by the collection views -- their view data is written" -f $n) }
        return [pscustomobject]@{ Status = 'ok'; Marked = $n }
    } catch {
        & $Log 'WARN' ("views       : the collections of this run could not be marked ready for the views ({0}) -- the collection views keep showing the previous collection until the next run." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

function Set-SIDataViewVersion {
    <#
    .SYNOPSIS  Marks that the data sync stored data: a new value in sidata.ViewState 'data'. Never throws.
    .NOTES     Called once at the end of a data sync that writes. Without it (a database without the table, or a failure
               here) the web app still notices new data by its own counts -- nothing is shown stale because of this.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        $value = [guid]::NewGuid().ToString('N')
        $done = [int](& $Invoke (Get-SIDataViewVersionSql) @{ Value = $value } 'scalar')
        if ($done -ne 1) { & $Log 'INFO' 'views       : the database does not have the views'' data mark yet (setup\Initialize-SIDataSql.ps1 adds it; the updater runs it) -- the web app notices new data by its own counts.' }
        return [pscustomobject]@{ Status = $(if ($done -eq 1) { 'ok' } else { 'no-schema' }); Value = $value }
    } catch {
        & $Log 'WARN' ("views       : the views' data mark was not set this run ({0}) -- the web app notices new data by its own counts." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}

# #1337 the reports Risk Analysis filled as each was complete (SI-DataReportEarly.ps1) -- loaded with the field fill
if (-not (Get-Command -Name Get-SIDataReportEarlyIntervals -ErrorAction SilentlyContinue)) {
    $__siEarly = Join-Path $PSScriptRoot 'SI-DataReportEarly.ps1'
    if (Test-Path -LiteralPath $__siEarly) { . $__siEarly }
}

# ---------------------------------------------------------------------------------------------------------------------
#  #1480 (owner 2026-11-28 "Rebuild only what moved") THE VIEW STEPS' SCOPED VERSIONS -- a NEW asset merge into an older,
#  already built collection (SI-DataScopedRederive.ps1). The rows moved from FromKey to ToKey (sidata.MergeScope). What these
#  steps store from a finding is its own columns -- the asset KEY only in a count of DISTINCT assets and in the per-asset rows:
#    CVE summary          Assets (both variants) of the CVEs of the moved findings; everything else is the findings' own values
#    asset risk summary   the rows of every From and To asset (both variants), the state's asset counts
#    domain / category    the pairs are the findings' own domain and category: nothing moves
#    report preview       the counts are per report / domain / severity / tier / CVE: nothing moves
#    view context         the field fill is each finding's own document: nothing moves; the issue rows' Assets of the keys of
#                         the moved findings
#  Never a collection's mark (DerivedAt, ContextAt ...) nor a state's BuiltAt: the steps after them see nothing new.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataScopedAffectedAssetsSql {
    <# PURE. #aff = every From and To asset of the collection's scope (@CollectionId). #>
    'CREATE TABLE #aff (K NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #aff (K) SELECT ms.FromKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId UNION SELECT ms.ToKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId;'
}

function Get-SIDataScopedCveSummarySql {
    <# ONE collection's scope: the per-CVE rows (both variants) of every CVE a moved finding carries, from the SAME expressions as
       Get-SIDataCveSummarySql restricted to those CVEs -- so a moved finding's new tier, lifecycle or exemption counts in its
       CVE as in today's step, and its old one no longer -- and the state's counts from the rows. #>
    $n = (Get-SIDataCveSummarySql).Replace("`r`n", "`n")
    $where = "WHERE f.CollectionId = @CollectionId AND f.Cve IS NOT NULL AND (f.CiLifecycle IS NULL OR f.CiLifecycle = N'active')"
    $cut = $n.IndexOf('DECLARE @cves INT')
    if ($n.IndexOf($where) -lt 0 -or $cut -lt 0) { throw 'the per-CVE statement could not be scoped' }
    $head = $n.Substring(0, $cut).Replace($where, $where + ' AND f.Cve IN (SELECT k.Cve FROM #k AS k)')
    $head = $head.Replace('SET XACT_ABORT ON;', @'
SET XACT_ABORT ON;
CREATE TABLE #k (Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #k (Cve) SELECT DISTINCT f.Cve FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId
WHERE ms.CollectionId = @CollectionId AND f.Cve IS NOT NULL;
'@)
    $head + @'
BEGIN TRAN;
DELETE FROM sidata.CveSummary WHERE CollectionId = @CollectionId AND Cve IN (SELECT k.Cve FROM #k AS k);
INSERT sidata.CveSummary (CollectionId, Cve, Title, Severity, SeverityRank, Cvss, HasExploit, Assets, Findings, MaxRisk, TotalRisk, Tier, Tier0Findings)
SELECT @CollectionId, s.Cve, s.Title, s.Severity, s.SeverityRank, s.Cvss, s.HasExploit, s.Assets, s.Findings, s.MaxRisk, s.TotalRisk, s.Tier, s.Tier0Findings FROM #s AS s WHERE s.Counted = 0;
DELETE FROM sidata.CveSummaryCounted WHERE CollectionId = @CollectionId AND Cve IN (SELECT k.Cve FROM #k AS k);
INSERT sidata.CveSummaryCounted (CollectionId, Cve, Title, Severity, SeverityRank, Cvss, HasExploit, Assets, Findings, MaxRisk, TotalRisk, Tier, Tier0Findings)
SELECT @CollectionId, s.Cve, s.Title, s.Severity, s.SeverityRank, s.Cvss, s.HasExploit, s.Assets, s.Findings, s.MaxRisk, s.TotalRisk, s.Tier, s.Tier0Findings FROM #s AS s WHERE s.Counted = 1;
UPDATE sidata.CveSummaryState SET
    Cves = (SELECT COUNT(*) FROM sidata.CveSummary WHERE CollectionId = @CollectionId),
    CountedCves = (SELECT COUNT(*) FROM sidata.CveSummaryCounted WHERE CollectionId = @CollectionId),
    Findings = (SELECT ISNULL(SUM(CONVERT(bigint, Findings)), 0) FROM sidata.CveSummary WHERE CollectionId = @CollectionId)
WHERE CollectionId = @CollectionId;
COMMIT;
SELECT (SELECT COUNT(*) FROM #s);
'@
}

function Get-SIDataScopedAssetRiskSummarySql {
    <# ONE collection's scope: the per-CI rows of every From and To asset, both variants, from the SAME expressions as
       Get-SIDataAssetRiskSummarySql (restricted to those assets), and the state's counts from the rows (the findings without an
       asset are not moved: their count stays). #>
    $n = (Get-SIDataAssetRiskSummarySql).Replace("`r`n", "`n")
    $from = 'WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL' + "`n" + 'GROUP BY f.AssetKey;'
    if ($n.IndexOf($from) -lt 0 -or $n.IndexOf('DECLARE @assets INT') -lt 0) { throw 'the per-CI statement could not be scoped' }
    $head = $n.Substring(0, $n.IndexOf('DECLARE @assets INT')).Replace($from, 'WHERE f.CollectionId = @CollectionId AND f.AssetKey IN (SELECT x.K FROM #aff AS x)' + "`n" + 'GROUP BY f.AssetKey;')
    $head = $head.Replace('SET XACT_ABORT ON;', "SET XACT_ABORT ON;`n" + (Get-SIDataScopedAffectedAssetsSql))
    $head + @'
BEGIN TRAN;
DELETE FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId AND AssetKey IN (SELECT x.K FROM #aff AS x);
INSERT sidata.AssetRiskSummary (CollectionId, AssetKey, AssetName, Tier, Findings, Vulnerabilities, TotalRisk, MaxRisk, AvgRisk, TotalWeighted, MaxWeighted, AvgWeighted, CriticalRated, HighRated, TotalWeightedOrRisk, CiLifecycle, Unclassified)
SELECT @CollectionId, a.AssetKey, a.AssetName, a.Tier, a.Findings, a.Vulnerabilities, a.TotalRisk, a.MaxRisk, a.AvgRisk, a.TotalWeighted, a.MaxWeighted, a.AvgWeighted, a.CriticalRated, a.HighRated, a.Wr, a.Lc, a.Uncl FROM #a AS a;
DELETE FROM sidata.AssetRiskSummaryCounted WHERE CollectionId = @CollectionId AND AssetKey IN (SELECT x.K FROM #aff AS x);
INSERT sidata.AssetRiskSummaryCounted (CollectionId, AssetKey, AssetName, Tier, Findings, Vulnerabilities, TotalRisk, MaxRisk, AvgRisk, TotalWeighted, MaxWeighted, AvgWeighted, CriticalRated, HighRated, TotalWeightedOrRisk, CiLifecycle, Unclassified)
SELECT @CollectionId, a.AssetKey, a.cAssetName, a.cTier, a.cFindings, a.cVulnerabilities, a.cTotalRisk, a.cMaxRisk, a.cAvgRisk, a.cTotalWeighted, a.cMaxWeighted, a.cAvgWeighted, a.cCriticalRated, a.cHighRated, a.cWr, a.Lc, a.cUncl FROM #a AS a WHERE a.cFindings > 0;
UPDATE st SET
    Assets = (SELECT COUNT(*) FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId),
    CountedAssets = (SELECT COUNT(*) FROM sidata.AssetRiskSummaryCounted WHERE CollectionId = @CollectionId),
    Findings = (SELECT ISNULL(SUM(Findings), 0) FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId),
    UnclassifiedFindings = (SELECT ISNULL(SUM(Unclassified), 0) FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId) + st.UnclassifiedWithoutAsset,
    UnclassifiedAssets = (SELECT COUNT_BIG(*) FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId AND Unclassified > 0),
    CountedUnclassifiedFindings = (SELECT ISNULL(SUM(Unclassified), 0) FROM sidata.AssetRiskSummaryCounted WHERE CollectionId = @CollectionId) + st.CountedUnclassifiedWithoutAsset,
    CountedUnclassifiedAssets = (SELECT COUNT_BIG(*) FROM sidata.AssetRiskSummaryCounted WHERE CollectionId = @CollectionId AND Unclassified > 0)
FROM sidata.AssetRiskSummaryState AS st
WHERE st.CollectionId = @CollectionId;
COMMIT;
SELECT (SELECT COUNT(*) FROM #a);
'@
}

function Get-SIDataScopedIssueContextSql {
    <# ONE collection's scope: the issue rows of every key (a CVE or a configuration id) the moved findings carry -- their distinct
       assets and their asset names (the most risky first), from the SAME statements as Get-SIDataIssueContextSql over the
       findings of those keys -- written only where they differ. The items and the typed columns are the findings' own
       documents: a merge does not change them. #>
    param([Parameter(Mandatory)]$List)
    $n = (Get-SIDataIssueContextSql -List $List).Replace("`r`n", "`n")
    $where = "WHERE f.CollectionId = @CollectionId AND ((f.Cve IS NOT NULL AND f.Cve <> N'') OR (f.ConfigurationId IS NOT NULL AND f.ConfigurationId <> N''));"
    $cut = $n.IndexOf('SELECT TOP (0) CollectionId, IssueKey')
    if ($n.IndexOf($where) -lt 0 -or $cut -lt 0) { throw 'the issue rows statement could not be scoped' }
    $head = $n.Substring(0, $cut).Replace($where, $where.TrimEnd(';') + "`n  AND (f.Cve IN (SELECT t.K FROM #tk AS t) OR f.ConfigurationId IN (SELECT t.K FROM #tk AS t));")
    $head = $head.Replace('SET XACT_ABORT ON;', @'
SET XACT_ABORT ON;
CREATE TABLE #tk (K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #tk (K)
SELECT x.K FROM (
    SELECT f.Cve AS K FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId
    WHERE ms.CollectionId = @CollectionId AND f.Cve IS NOT NULL AND f.Cve <> N''
    UNION
    SELECT f.ConfigurationId FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId
    WHERE ms.CollectionId = @CollectionId AND f.ConfigurationId IS NOT NULL AND f.ConfigurationId <> N''
) AS x;
'@)
    $head + @'
BEGIN TRAN;
UPDATE ic SET Assets = a.Assets, AssetNamesShown = ISNULL(nn.Shown, 0), AssetNames = nn.Names
FROM sidata.IssueContext AS ic
JOIN #a AS a ON a.K = ic.IssueKey
LEFT JOIN #n AS nn ON nn.K = a.K
WHERE ic.CollectionId = @CollectionId AND ic.IssueKey IN (SELECT t.K FROM #tk AS t)
  AND (ic.Assets <> a.Assets OR ic.AssetNamesShown <> ISNULL(nn.Shown, 0)
       OR CONVERT(varbinary(max), ISNULL(ic.AssetNames, N'~')) <> CONVERT(varbinary(max), ISNULL(nn.Names, N'~')));
DECLARE @a INT = @@ROWCOUNT;
COMMIT;
SELECT @a;
'@
}

function Get-SIDataScopedMovedKeysChangedSql {
    <# ONE collection's scope: 1 when a moved finding's value among -Columns ('Domain', 'Category', 'Report', 'Severity', 'Tier')
       is not what it was when it moved (sidata.MergeScope's recorded value), else 0. #>
    param([Parameter(Mandatory)][string[]]$Columns)
    $map = @{ Domain = @('OldDomain', 'SecurityDomain'); Category = @('OldCategory', 'RaCategory'); Report = @('OldReport', 'ReportName'); Severity = @('OldSeverity', 'Severity'); Tier = @('OldTier', 'Tier') }
    $cond = @($Columns | ForEach-Object { $p = $map[$_]; "NOT ((ms.$($p[0]) IS NULL AND f.$($p[1]) IS NULL) OR CONVERT(varbinary(800), ms.$($p[0])) = CONVERT(varbinary(800), f.$($p[1])))" }) -join ' OR '
    "SET NOCOUNT ON; SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId WHERE ms.CollectionId = @C AND ($cond)) THEN 1 ELSE 0 END;"
}

function Get-SIDataScopedReportPreviewSql {
    <# ONE collection's scope: the preview counts of the groups (report, domain, severity, tier, CVE or not) of the moved findings'
       OLD and NEW values, recounted from the SAME expression as Get-SIDataReportPreviewSql. A group that comes or goes would
       number the rows anew (RowId is the build's own order): then nothing is written and -1 is answered (today's step). #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #g (ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NULL,
                 Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NULL, Tier TINYINT NULL, IsCve BIT NOT NULL);
INSERT #g (ReportName, SecurityDomain, Severity, Tier, IsCve)
SELECT ms.OldReport, ms.OldDomain, ms.OldSeverity, ms.OldTier, CASE WHEN f.Cve IS NULL OR f.Cve = N'' THEN 0 ELSE 1 END
FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId WHERE ms.CollectionId = @CollectionId
UNION
SELECT f.ReportName, f.SecurityDomain, f.Severity, f.Tier, CASE WHEN f.Cve IS NULL OR f.Cve = N'' THEN 0 ELSE 1 END
FROM sidata.MergeScope AS ms JOIN sidata.Finding AS f ON f.CollectionId = ms.CollectionId AND f.FindingId = ms.FindingId WHERE ms.CollectionId = @CollectionId;
CREATE TABLE #c (ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, SecurityDomain NVARCHAR(128) COLLATE DATABASE_DEFAULT NULL,
                 Severity NVARCHAR(30) COLLATE DATABASE_DEFAULT NULL, Tier TINYINT NULL, IsCve BIT NOT NULL, Findings BIGINT NOT NULL);
INSERT #c (ReportName, SecurityDomain, Severity, Tier, IsCve, Findings)
SELECT g.ReportName, g.SecurityDomain, g.Severity, g.Tier, g.IsCve,
       (SELECT COUNT_BIG(*) FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId
          AND (f.ReportName = g.ReportName OR (f.ReportName IS NULL AND g.ReportName IS NULL)) AND (f.SecurityDomain = g.SecurityDomain OR (f.SecurityDomain IS NULL AND g.SecurityDomain IS NULL))
          AND (f.Severity = g.Severity OR (f.Severity IS NULL AND g.Severity IS NULL)) AND (f.Tier = g.Tier OR (f.Tier IS NULL AND g.Tier IS NULL))
          AND CASE WHEN f.Cve IS NULL OR f.Cve = N'' THEN 0 ELSE 1 END = g.IsCve)
FROM #g AS g;
-- a group that comes (no stored row) or goes (no finding left): the rows are numbered anew -- today's step
IF EXISTS (SELECT 1 FROM #c AS c WHERE c.Findings = 0)
   OR EXISTS (SELECT 1 FROM #c AS c WHERE NOT EXISTS (SELECT 1 FROM sidata.ReportPreviewCount AS p WHERE p.CollectionId = @CollectionId
          AND (p.ReportName = c.ReportName OR (p.ReportName IS NULL AND c.ReportName IS NULL)) AND (p.SecurityDomain = c.SecurityDomain OR (p.SecurityDomain IS NULL AND c.SecurityDomain IS NULL))
          AND (p.Severity = c.Severity OR (p.Severity IS NULL AND c.Severity IS NULL)) AND (p.Tier = c.Tier OR (p.Tier IS NULL AND c.Tier IS NULL)) AND p.IsCve = c.IsCve))
BEGIN SELECT -1; RETURN; END;
BEGIN TRAN;
UPDATE p SET Findings = c.Findings FROM sidata.ReportPreviewCount AS p JOIN #c AS c
  ON (p.ReportName = c.ReportName OR (p.ReportName IS NULL AND c.ReportName IS NULL)) AND (p.SecurityDomain = c.SecurityDomain OR (p.SecurityDomain IS NULL AND c.SecurityDomain IS NULL))
 AND (p.Severity = c.Severity OR (p.Severity IS NULL AND c.Severity IS NULL)) AND (p.Tier = c.Tier OR (p.Tier IS NULL AND c.Tier IS NULL)) AND p.IsCve = c.IsCve
WHERE p.CollectionId = @CollectionId AND p.Findings <> c.Findings;
DECLARE @a INT = @@ROWCOUNT;
COMMIT;
SELECT @a;
'@
}

function Register-SIDataScopedStepsView {
    <# #1480 the view steps' scoped versions (see above), in the scoped re-derive's step table. The groups of a moved finding's
       OLD values (recorded in sidata.MergeScope when it moved) and of its NEW ones are both recounted (reviewer A, coordinator
       2026-11-29). TODAY'S step for the collection only where a group cannot be kept by its key: a preview group that comes or
       goes (its rows are numbered in the build's own order), a moved finding whose domain or category changed (the pairs). #>
    # the foundation (SI-DataScopedRederive.ps1) not loaded: nothing to register -- a job without it never reaches a scoped step
    if (-not (Get-Command -Name Register-SIDataScopedStep -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Invoke-SIDataScopedFullStep -ErrorAction SilentlyContinue)) { return }
    Register-SIDataScopedStep -Name 'Invoke-SIDataCveSummary' -Block { param($Scope) [void](& $Scope.Invoke (Get-SIDataScopedCveSummarySql) @{ CollectionId = $Scope.CollectionId } 'scalar') }
    Register-SIDataScopedStep -Name 'Invoke-SIDataAssetRiskSummary' -Block { param($Scope) [void](& $Scope.Invoke (Get-SIDataScopedAssetRiskSummarySql) @{ CollectionId = $Scope.CollectionId } 'scalar') }
    Register-SIDataScopedStep -Name 'Invoke-SIDataDomainCategory' -Block {
        param($Scope)
        if ([string](& $Scope.Invoke (Get-SIDataScopedMovedKeysChangedSql -Columns 'Domain', 'Category') @{ C = $Scope.CollectionId } 'scalar') -eq '1') { Invoke-SIDataScopedFullStep -Scope $Scope -Name 'Invoke-SIDataDomainCategory' }
    }
    Register-SIDataScopedStep -Name 'Invoke-SIDataReportPreview' -Block {
        param($Scope)
        if ([string](& $Scope.Invoke (Get-SIDataScopedMovedKeysChangedSql -Columns 'Report', 'Domain', 'Severity', 'Tier') @{ C = $Scope.CollectionId } 'scalar') -ne '1') { return }
        if ([int](& $Scope.Invoke (Get-SIDataScopedReportPreviewSql) @{ CollectionId = $Scope.CollectionId } 'scalar') -lt 0) { Invoke-SIDataScopedFullStep -Scope $Scope -Name 'Invoke-SIDataReportPreview' }
    }
    Register-SIDataScopedStep -Name 'Invoke-SIDataViewContext' -Block {
        param($Scope)
        $list = Get-SIViewStoredColumns
        if (-not $list) { Invoke-SIDataScopedFullStep -Scope $Scope -Name 'Invoke-SIDataViewContext'; return }
        [void](& $Scope.Invoke (Get-SIDataScopedIssueContextSql -List $list) @{ CollectionId = $Scope.CollectionId } 'scalar')
    }
}
Register-SIDataScopedStepsView
