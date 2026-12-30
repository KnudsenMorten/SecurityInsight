#Requires -Version 5.1
<#
    THE READERS' FINDING SOURCE (REQUIREMENTS #1332, the finding history model; docs\DESIGN.md "Finding history model",
    "The readers"). The engine's READER jobs (data out, the vulnerability close-loop) read the findings through ONE seam: a
    statement that READS sidata.Finding / sidata.vExemptedFinding / sidata.vCurrentFinding is sent to sidata.vFinding /
    sidata.vExemptedFindingServed / sidata.vCurrentFindingServed (sql\si-data-schema.sql), which give every collection back
    either as its stored rows or as its history -- the history only for a collection whose every compare of its run was the
    same (sidata.FindingSourceOf). A statement that WRITES the findings (INSERT / UPDATE / DELETE / MERGE / TRUNCATE / ALTER /
    an index ON it, or an UPDATE / DELETE through its alias) is never changed (one-statement-ok: this help text names the
    statements it leaves alone -- it is no statement). A quoted name (OBJECT_ID('sidata.Finding'),
    COL_LENGTH(...)) is never changed. While no collection is served from the history (sidata.FindingSourceActive), or on a
    database without these objects, every statement goes exactly as written -- the readers read the tables as before.
    The web app and the MCP server do the same in SI.Management.Core (ProData\FindingSource.cs, the same rules, the same
    test cases). The data sync's own builders are NOT routed: they read while the rows are being rewritten.
    PowerShell 5.1 and 7. No PowerShell module.
#>

# #1486 THE COLLECTION-PARAMETER CONTRACT (review A L-1486-3) -- what the stored-rows check (Get-SIFindingSourceStoredGuardSql,
# FindingSource.cs GuardStored) sees as a collection a read takes: a parameter named ...CollectionId or ...BaselineId (one id),
# ...CollectionIds or src (a JSON list of ids or of { FromId | CollectionId }), and ANY parameter the statement compares to a
# CollectionId column (CollectionId = @X, = TRY_CONVERT(int, @X), IN (@X ...)). A reader that takes its collections any other
# way (a parameter compared to something else, a collection worked out inside the statement) is NOT checked -- it must read
# only the working set, or go through the history-aware view, or say what it does not show (the web app's cross-collection
# reads are listed and held by FindingSourceCrossCollectionTests).
# ($script: is read in the script that CALLS a function, not in this file: a job started from another script finds the function
# there already, so this file is not loaded again and its variables are empty. The state is therefore made where it is missing.)
function Get-SIFindingSourceContract {
    <# Which name a reader of findings is served from, and the limits of the source lists. #>
    if ($null -eq $script:SIFindingSource) {
        $script:SIFindingSource = [ordered]@{
    # name read -> name served (the views of sql\si-data-schema.sql)
    Routes      = [ordered]@{ 'sidata.Finding' = 'sidata.vFinding'; 'sidata.vExemptedFinding' = 'sidata.vExemptedFindingServed'; 'sidata.vCurrentFinding' = 'sidata.vCurrentFindingServed' }
    # #1485 the findings list's statement of ONE older served collection (one model on): the history branch alone, no union
    HistoryRoutes = [ordered]@{ 'sidata.Finding' = 'sidata.vFindingHistory'; 'sidata.vExemptedFinding' = 'sidata.vExemptedFindingServed'; 'sidata.vCurrentFinding' = 'sidata.vCurrentFindingServed' }
    ContextKey  = 'si.finding.source'
    # a reader that keeps today's stored rows while its history plan is slower (the findings list, REQUIREMENTS #1332): never routed
    StoredMarker = '/* si.finding.source: stored */'
    # the source lists are decided ONCE per statement from a cached answer this old at most; a collection that stops being served
    # keeps its (verified) history this long at most -- the history step waits this long before it removes members it served
    CacheSeconds = 15
    MaxListChars = 3800
    # the ids a collection made AFTER the answer can take within its cache time: read from their stored rows
    AheadIds     = 20
}
    }
    $script:SIFindingSource
}
$null = Get-SIFindingSourceContract

function Test-SIFindingSourceWrites {
    <# PURE. Does -Sql WRITE sidata.Finding (then it is never routed)? A write target, an index ON it, or an UPDATE / DELETE
       through an alias the statement gives it. #>
    param([AllowEmptyString()][string]$Sql)
    if (-not $Sql) { return $false }
    $t = '(?:\[?sidata\]?\.\[?Finding\]?)(?![A-Za-z0-9_\]])'
    if ($Sql -match ('(?is)\b(?:UPDATE|INSERT(?:\s+INTO)?|DELETE(?:\s+TOP\s*\(\s*[^)]*\))?(?:\s+FROM)?|MERGE(?:\s+INTO)?|TRUNCATE\s+TABLE|ALTER\s+TABLE|ON|INTO)\s+' + $t)) { return $true }
    # #1485: a maintenance or DDL statement naming the table (a statistics update, statistics or the table dropped, a DBCC check)
    # is never routed -- the served view is no table (the web app: FindingSource.cs Maintenance, the same cases)
    if ($Sql -match ('(?is)\b(?:UPDATE\s+STATISTICS|DROP\s+(?:TABLE|STATISTICS)(?:\s+IF\s+EXISTS)?)\s+' + $t + '|\bDBCC\s+\w+\s*\(\s*' + $t)) { return $true }
    $kw = @('AS', 'WITH', 'WHERE', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'OUTER', 'ON', 'GROUP', 'ORDER', 'UNION', 'SET', 'SELECT', 'FROM', 'AND', 'OR', 'OPTION', 'PIVOT', 'UNPIVOT', 'TABLESAMPLE')
    foreach ($m in [regex]::Matches($Sql, '(?i)' + $t + '\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*)')) {
        $a = $m.Groups[1].Value
        if ($kw -contains $a.ToUpperInvariant()) { continue }
        if ($Sql -match ('(?i)\b(?:UPDATE|DELETE(?:\s+TOP\s*\(\s*[^)]*\))?(?:\s+FROM)?)\s+' + [regex]::Escape($a) + '\b(?!\.)')) { return $true }
    }
    $false
}

function ConvertTo-SIFindingSourceSql {
    <# PURE. -Sql with every READ of the routed names sent to the served views; unchanged when it writes the findings. A name
       right after a quote, a bracket or a dot (a quoted name, another schema's) is left as it is. #>
    # -Params (#1486, review B on 8b808c84d 1): the statement's parameters -- the history route's ELSE (the stored rows, when the
    # collection is not served at READ time) carries the stored-rows check for the collections it names
    param([AllowEmptyString()][string]$Sql, [switch]$OneModel, [switch]$HistoryOnly, $Params = $null)
    if (-not $Sql -or $Sql -notmatch '(?i)sidata\.(Finding|vExemptedFinding|vCurrentFinding)(?![A-Za-z0-9_])') { return $Sql }
    if (Test-SIFindingSourceWrites -Sql $Sql) { return $Sql }
    # #1485 the one model ON (SI_Data_OneModel): the stored marker keeps nothing on the stored rows; OFF: as before.
    # -HistoryOnly: the findings list's statement of one older served collection -> the history branch alone
    if (-not $OneModel -and -not $HistoryOnly -and $Sql.Contains([string](Get-SIFindingSourceContract).StoredMarker)) { return $Sql }
    $map = if ($HistoryOnly) { (Get-SIFindingSourceContract).HistoryRoutes } else { (Get-SIFindingSourceContract).Routes }
    $out = $Sql
    foreach ($k in $map.Keys) {
        $out = [regex]::Replace($out, '(?i)(?<![A-Za-z0-9_.''\[\]])' + [regex]::Escape($k) + '(?![A-Za-z0-9_])', [string]$map[$k])
    }
    # #1485 review should-fix 1: the history-only statement re-checks in the same batch that the collection is served NOW (as
    # the union view's FindingSourceOf does at every read); not = the statement exactly as written (the stored rows). The web
    # app builds the very same text (FindingSource.cs HistoryGuard).
    if ($HistoryOnly) {
        $else = $Sql; if ($null -ne $Params) { $else = Get-SIFindingSourceStoredGuardSql -Sql $Sql -Params $Params -NamedOnly }
        return ("IF EXISTS (SELECT 1 FROM sidata.FindingHistoryServes(TRY_CONVERT(int, @CollectionId)) AS siServes)`nBEGIN`n;" + $out.TrimEnd() + "`nEND`nELSE`nBEGIN`n;" + $else.TrimEnd() + "`nEND")
    }
    $out
}

function Get-SIFindingSourceDecision {
    <#
        PURE. What the seam does with one statement: 'as-written' | 'served' | 'history' (the web app decides by the same rules:
        FindingSource.cs Decide). -Lists: the readers' lists; -Params: the statement's parameters; -FindingsList: the findings
        list's statement (the stored marker counts as one).
        OFF (as before): the findings list as written; any other reader to the served views while any collection is served.
        ON (#1485): CollectionId a collection of the WORKING SET (or none, for the findings list) = as written (its rows in
        sidata.Finding, byte-identical and no slower); the findings list of an older served collection = the history branch
        alone; any other reader to the served views while any collection is served. A statement that also names a baseline
        collection (BaselineId) is never sent as written on the working-set rule.
    #>
    param([AllowEmptyString()][string]$Sql, $Lists, $Params = $null, [switch]$FindingsList)
    if (-not $Sql -or $Sql -notmatch '(?i)sidata\.(Finding|vExemptedFinding|vCurrentFinding)(?![A-Za-z0-9_])') { return 'as-written' }
    if (Test-SIFindingSourceWrites -Sql $Sql) { return 'as-written' }
    $fl = [bool]$FindingsList -or $Sql.Contains([string](Get-SIFindingSourceContract).StoredMarker)
    $p = { param($o, $n) if ($null -eq $o) { return $null }; if ($o.PSObject.Properties[$n]) { $o.$n } elseif ($o -is [System.Collections.IDictionary] -and $o.Contains($n)) { $o[$n] } else { $null } }
    $active = [bool](& $p $Lists 'Active'); $one = [bool](& $p $Lists 'OneModel')
    if (-not $one) { if ($fl -or -not $active) { return 'as-written' }; return 'served' }
    $in = { param($list, $id) $s = [string]$list; ($s -cmatch '^\[(\d+(,\d+)*)?\]$') -and (@($s.Trim('[', ']').Split(',') | Where-Object { $_ -ne '' }) -contains ([string]$id)) }
    $named = $false; $cid = $null; $base = $false
    if ($Params -is [System.Collections.IDictionary]) {
        foreach ($k in @($Params.Keys)) {
            $kn = ([string]$k).TrimStart('@')
            if ($kn -eq 'CollectionId') { $named = $true; $v = $Params[$k]; if ($null -ne $v -and $v -isnot [System.DBNull]) { $n = 0L; if ([long]::TryParse(([string]$v).Trim(), [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $cid = $n } } }
            if ($kn -eq 'BaselineId') { $base = $true }
        }
    }
    $ws = & $p $Lists 'WorkingSet'; $sv = & $p $Lists 'Served'
    if ($fl) {
        if ($null -eq $cid -or (& $in $ws $cid)) { return 'as-written' }
        if ($active -and (& $in $sv $cid)) { return 'history' }
        return 'as-written'
    }
    if ($named -and $null -ne $cid -and (& $in $ws $cid) -and -not $base) { return 'as-written' }
    if ($active) { return 'served' }
    'as-written'
}

function Get-SIFindingSourceListsSql {
    <# The served / stored lists, the newest collection id and the one switch (#1485 SI_Data_OneModel, sidata.OneModelOn);
       nothing served on a database without them; the switch off on one without its column. The web app sends the same text. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.FindingSourceLists') IS NULL OR OBJECT_ID(N'sidata.vFinding') IS NULL SELECT CAST(N'[]' AS nvarchar(max)) AS Served, CAST(N'[]' AS nvarchar(max)) AS Stored, 0 AS MaxId, CONVERT(bit, 0) AS OneModel, CAST(N'[]' AS nvarchar(max)) AS WorkingSet ELSE IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.FindingSourceLists') AND name = N'WorkingSet') OR OBJECT_ID(N'sidata.vFindingHistory') IS NULL EXEC (N'SELECT Served, Stored, MaxId, CONVERT(bit, 0) AS OneModel, CAST(N''[]'' AS nvarchar(max)) AS WorkingSet FROM sidata.FindingSourceLists()') ELSE EXEC (N'SELECT Served, Stored, MaxId, OneModel, WorkingSet FROM sidata.FindingSourceLists()');"
}

function ConvertTo-SIFindingSourceLists {
    <# PURE. The lists' row -> @{ Active; Served; Stored; MaxId }. Active only when a collection is served AND both lists fit
       one session-context value (else: not active -- the tables, as before). #>
    param($Row)
    $g = { param($n) if ($null -eq $Row) { return $null }; if ($Row -is [System.Collections.IDictionary]) { $v = $Row[$n] } else { $v = $Row.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
    $sv = [string](& $g 'Served'); $st = [string](& $g 'Stored'); $mx = & $g 'MaxId'; $om = & $g 'OneModel'; $ws = [string](& $g 'WorkingSet')
    if ($ws -cnotmatch '^\[(\d+(,\d+)*)?\]$') { $ws = '[]' }
    # #1486 a row WITHOUT the switch's column is a database before it (off, as before). A row WITH it that answers nothing or no
    # on / off is a switch that cannot be read: the STORED ROWS answer (design (a): they are kept and complete -- the same data,
    # only slower), one warning per process says si-set-0401, and a collection whose stored rows are gone stops (Fallback)
    $hasOm = $false
    if ($null -ne $Row) { if ($Row -is [System.Collections.IDictionary]) { $hasOm = $Row.Contains('OneModel') } else { $hasOm = $null -ne $Row.PSObject.Properties['OneModel'] } }
    $one = $false
    if ($hasOm) {
        $ok1 = $false
        if ($null -ne $om) { try { $one = [System.Convert]::ToBoolean($om, [Globalization.CultureInfo]::InvariantCulture); $ok1 = $true } catch { $ok1 = $false } }
        if (-not $ok1) {
            $null = Write-SIFindingSourceFallbackWarning -Why $(if ($null -eq $om) { 'the one data model switch came back empty' } else { 'the one data model switch came back as neither on nor off' })
            return (Get-SIFindingSourceFallbackLists)
        }
    }
    $mxl = if ($null -eq $mx) { 0L } else { [long]$mx }
    if ($st -cmatch '^\[(\d+(,\d+)*)?\]$') { $ahead = (1..(Get-SIFindingSourceContract).AheadIds | ForEach-Object { [string]($mxl + $_) }) -join ','; $st = if ($st -eq '[]') { "[$ahead]" } else { $st.TrimEnd(']') + ",$ahead]" } }
    if (-not $sv) { $sv = '[]' }; if (-not $st) { $st = '[]' }
    $ok = ($sv -cmatch '^\[(\d+(,\d+)*)?\]$') -and ($st -cmatch '^\[(\d+(,\d+)*)?\]$') -and $sv -ne '[]' -and $sv.Length -le (Get-SIFindingSourceContract).MaxListChars -and $st.Length -le (Get-SIFindingSourceContract).MaxListChars
    [pscustomobject]@{ Active = [bool]$ok; Served = $sv; Stored = $st; MaxId = $(if ($null -eq $mx) { 0L } else { [long]$mx }); OneModel = [bool]$one; WorkingSet = $ws }
}

function Read-SIFindingSourceLists {
    <# The database's lists now. #1486: lists that cannot be read (and the one data model switch with them) = the STORED ROWS
       (design (a): kept and complete -- the same data, only slower; OFF exactly as 3.1.56), one warning per process says
       si-set-0401; the answer is marked Fallback, so a collection whose stored rows are gone stops instead of reading fewer. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $r = $null
    try { $r = @(@(& $Invoke (Get-SIFindingSourceListsSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
    catch {
        $why = 'the database did not answer (' + $_.Exception.GetType().Name + ')'
        $null = Write-SIFindingSourceFallbackWarning -Why ('the findings'' sources could not be read: ' + $why)
        return (Get-SIFindingSourceFallbackLists)
    }
    $l = ConvertTo-SIFindingSourceLists -Row $r
    # a read that answered: the next failure is a new incident and is said again (once)
    if (-not ($l.PSObject.Properties['Fallback'] -and $l.Fallback)) { $global:SIFindingSourceFallbackWarned = $null }
    $l
}

function Get-SIFindingSourceFallbackLists {
    <# PURE. #1486 the answer when the lists or the switch cannot be read: nothing served (the stored rows), Fallback marked. #>
    [pscustomobject]@{ Active = $false; Served = '[]'; Stored = '[]'; MaxId = 0L; OneModel = $false; WorkingSet = '[]'; Fallback = $true }
}

function Write-SIFindingSourceFallbackWarning {
    <# #1486 ONE warning per incident (never per page or statement): the readers read the stored rows because the lists or the
       one data model switch could not be read; a read that answers again resets it (Read-SIFindingSourceLists). The seam asks
       the lists at most every CacheSeconds (15 s), the fallback answer too -- a database that fails is not asked per statement.
       Returns $true when it was said now. #>
    param([string]$Why)
    if ($global:SIFindingSourceFallbackWarned) { return $false }
    $global:SIFindingSourceFallbackWarned = $true
    Write-Warning ('si-set-0401: {0} -- the findings are read from their stored rows (complete, only slower) until the setting can be read; a collection kept only in its history is not read (the read stops with this code)' -f $Why)
    $true
}

function Get-SIFindingSourceStoredGuardSql {
    <# PURE. #1486 THE STORED-ROWS CHECK in front of a read of the findings that takes them from the stored rows: no collection
       the read takes is kept ONLY in its history (history members, no stored rows) -- such a read stops with si-set-0401 and
       nothing comes back, never fewer rows (a compare page never shows everything as new). An empty collection (a history
       run without members) is not history-only -- it reads 0, as in 3.1.56. A write, or a statement that reads no finding,
       goes exactly as written. The web app sends the same text (FindingSource.cs GuardStored).
       The collections a read takes: every parameter ending in CollectionId / BaselineId (one id each) and every LIST of them --
       a parameter ending in CollectionIds, or src (data out's carried reports, [{ ReportName, FromId }]) -- review B on
       8b808c84d 2. A read naming none: in the fallback any history-only collection stops it; outside it (-NamedOnly) it goes
       as written.
       -ServedNow (the served views): a collection the batch's session lists serve AND whose history serves it at read time is
       read from its history -- no stop for it; anything else the view takes from the stored rows is checked AT READ TIME, so
       a collection unserved within the readers' 15 s cache window never reads 0 (review B on 8b808c84d 1). #>
    # -Routed: $Sql is already routed to the served views (the seam decided it reads the findings) -- not judged again by its text
    param([AllowEmptyString()][string]$Sql, $Params = $null, [switch]$NamedOnly, [switch]$ServedNow, [switch]$Routed)
    if (-not $Routed) {
        if (-not $Sql -or $Sql -notmatch '(?i)sidata\.(Finding|vExemptedFinding|vCurrentFinding)(?![A-Za-z0-9_])') { return $Sql }
        if (Test-SIFindingSourceWrites -Sql $Sql) { return $Sql }
    }
    $names = New-Object System.Collections.Generic.List[string]; $lists = New-Object System.Collections.Generic.List[string]
    if ($Params -is [System.Collections.IDictionary]) {
        $seen = @{}
        foreach ($k0 in @($Params.Keys)) {
            $k = ([string]$k0).TrimStart('@')
            if ($k -notmatch '^[A-Za-z_][A-Za-z0-9_]*$' -or $seen.ContainsKey($k.ToLowerInvariant())) { continue }
            if ($k -match '(?i)(CollectionIds|^src)$') { $seen[$k.ToLowerInvariant()] = $true; $lists.Add($k) }
            elseif ($k -match '(?i)(CollectionId|BaselineId)$') { $seen[$k.ToLowerInvariant()] = $true; $names.Add($k) }
        }
        # (review B on 70e0dd10f) a parameter of ANY name the statement compares to a CollectionId column is a collection it
        # reads -- the compare page's @A / @B, a page's @c
        $keyOf = @{}; foreach ($k0 in @($Params.Keys)) { $keyOf[([string]$k0).TrimStart('@').ToLowerInvariant()] = ([string]$k0).TrimStart('@') }
        foreach ($mm in [regex]::Matches($Sql, '(?i)\bCollectionId\s*(?:=|IN\s*\()\s*(?:TRY_CONVERT\s*\(\s*int\s*,\s*|CONVERT\s*\(\s*int\s*,\s*)?@([A-Za-z_][A-Za-z0-9_]*)')) {
            $u = $mm.Groups[1].Value.ToLowerInvariant()
            if ($keyOf.ContainsKey($u) -and -not $seen.ContainsKey($u)) { $seen[$u] = $true; $names.Add($keyOf[$u]) }
        }
    }
    if (($names.Count + $lists.Count) -eq 0 -and $NamedOnly) { return $Sql }
    Get-SIFindingSourceStoredGuardText -Names @($names | Sort-Object) -Lists @($lists | Sort-Object) -ServedNow:$ServedNow -Sql $Sql
}

function Get-SIFindingSourceStoredGuardText {
    <# PURE. #1486 the check's text for the named collection parameters (-Names: one id each; -Lists: JSON lists of ids or of
       objects with FromId / CollectionId; none of either = any collection), then the statement. #>
    param([string[]]$Names = @(), [string[]]$Lists = @(), [switch]$ServedNow, [string]$Sql)
    $decl = ''; $ins = @(); $ps = @(); $as = @(); $n = 0
    foreach ($x in @($Names | Where-Object { $_ })) { $n++; $decl += (', @siC{0} int = TRY_CONVERT(int, @{1})' -f $n, $x); $ins += ('h.CollectionId = @c{0}' -f $n); $ps += ('@c{0} int' -f $n); $as += ('@c{0} = @siC{0}, ' -f $n) }
    $m = 0
    foreach ($x in @($Lists | Where-Object { $_ })) {
        $m++; $decl += (', @siL{0} nvarchar(max) = CONVERT(nvarchar(max), @{1})' -f $m, $x)
        $ins += ("h.CollectionId IN (SELECT TRY_CONVERT(int, CASE WHEN j.type = 5 THEN COALESCE(JSON_VALUE(j.value, ''`$.FromId''), JSON_VALUE(j.value, ''`$.CollectionId'')) WHEN j.type IN (1, 2) THEN j.value END) FROM OPENJSON(CASE WHEN ISJSON(@l{0}) = 1 THEN @l{0} ELSE N''[]'' END) AS j)" -f $m)
        $ps += ('@l{0} nvarchar(max)' -f $m); $as += ('@l{0} = @siL{0}, ' -f $m)
    }
    $in = if ($ins.Count) { '(' + ($ins -join ' OR ') + ')' } else { '1 = 1' }
    $plist = (@($ps) + '@o int OUTPUT') -join ', '
    $served = ''
    if ($ServedNow) { $served = " AND NOT (EXISTS (SELECT 1 FROM OPENJSON(ISNULL(CONVERT(nvarchar(max), SESSION_CONTEXT(N''si.finding.served'')), N''[]'')) AS sj WHERE TRY_CONVERT(int, sj.value) = h.CollectionId) AND EXISTS (SELECT 1 FROM sidata.FindingHistoryServes(h.CollectionId) AS hs))" }
    "IF OBJECT_ID(N'sidata.HistoryRun') IS NOT NULL AND OBJECT_ID(N'sidata.FindingStateMember') IS NOT NULL`n" +
    "BEGIN`n" +
    "    DECLARE @siStoredGone int = 0$decl;`n" +
    "    EXEC sys.sp_executesql N'SELECT @o = CASE WHEN EXISTS (SELECT 1 FROM sidata.HistoryRun AS h WHERE $in AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = h.CollectionId) AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId)$served) THEN 1 ELSE 0 END', N'$plist', $(($as -join ''))@o = @siStoredGone OUTPUT;`n" +
    "    IF @siStoredGone = 1 THROW 50401, N'si-set-0401: a collection this read needs is kept only in its history (its stored findings are gone) and cannot be read from it now -- nothing is read rather than fewer findings', 1;`n" +
    $(if ($ins.Count) {
        # 3.1.69 review A M2: a NAMED collection that is no longer kept (retired) with neither stored rows nor history stops the
        # same way -- never an empty page (only when the database has the retirement mark; a read naming none goes as before)
        "    IF COL_LENGTH(N'sidata.Collection', N'RetiredAt') IS NOT NULL EXEC sys.sp_executesql N'SELECT @o = CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection AS h WHERE $in AND h.RetiredAt IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = h.CollectionId) AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId)) THEN 2 ELSE 0 END', N'$plist', $(($as -join ''))@o = @siStoredGone OUTPUT;`n" +
        "    IF @siStoredGone = 2 THROW 50401, N'si-set-0401: a collection this read needs is no longer kept (retired: its findings were removed) -- nothing is read rather than an empty page', 1;`n"
    } else { '' }) +
    "END;`n" + $Sql
}
function Test-SIFindingSourceActive {
    <# Is any collection served from the history now? #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    (Read-SIFindingSourceLists -Invoke $Invoke).Active
}

function Get-SIFindingSourceContextSql {
    <# PURE. The statement that hands one statement its source lists (session context of its connection): -Served / -Stored
       JSON arrays of ids, -MaxId the newest id known. -Clear: no lists (every collection's stored rows). #>
    param([string]$Served = '[]', [string]$Stored = '[]', [long]$MaxId = 0, [switch]$Clear)
    if ($Clear) { return "EXEC sys.sp_set_session_context @key = N'si.finding.served', @value = NULL; EXEC sys.sp_set_session_context @key = N'si.finding.stored', @value = NULL; EXEC sys.sp_set_session_context @key = N'si.finding.maxid', @value = NULL;" }
    foreach ($x in $Served, $Stored) { if ($x -cnotmatch '^\[(\d+(,\d+)*)?\]$') { throw 'a source list is not a list of ids' } }
    "EXEC sys.sp_set_session_context @key = N'si.finding.served', @value = N'$Served'; EXEC sys.sp_set_session_context @key = N'si.finding.stored', @value = N'$Stored'; EXEC sys.sp_set_session_context @key = N'si.finding.maxid', @value = $MaxId;"
}

function New-SIFindingSourceInvoke {
    <#
        A reader job's seam (-Invoke: & $invoke $sql $params $mode ...) whose READS of the findings go to the served views, the
        source decided ONCE per statement: the lists (asked at most every CacheSeconds) handed to the statement as session
        context in the same batch. Not active = every statement exactly as written. -Lists forces the answer (a test).
        Every other argument goes through unchanged; the seam's own marks (note properties) are kept.
        -OnlyOneModel (#1485): a reader that read the tables directly before the one model routes ONLY while the one model is
        ON (SI_Data_OneModel, as the database answers it); OFF = every statement exactly as written, as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Lists = $null, [int]$CacheSeconds = (Get-SIFindingSourceContract).CacheSeconds, [switch]$OnlyOneModel)
    $inner = $Invoke
    $route = ${function:ConvertTo-SIFindingSourceSql}
    $ctx = ${function:Get-SIFindingSourceContextSql}
    $read = ${function:Read-SIFindingSourceLists}
    $decide = ${function:Get-SIFindingSourceDecision}
    $guard = ${function:Get-SIFindingSourceStoredGuardSql}
    $state = @{ Lists = $Lists; Fixed = ($null -ne $Lists); At = [datetime]::MinValue; Cache = $CacheSeconds; OnlyOne = [bool]$OnlyOneModel }
    # SUP-2026-00687 (3.1.44, internal's first run): NOT a GetNewClosure(). A closure runs in its own module scope, and the
    # inner seam New-SIRecordSqlInvoke builds names Invoke-SIRecordSqlDb, which the reader job loaded in ITS script scope --
    # inside the closure "Invoke-SIRecordSqlDb is not recognized" and the close-loop failed. The wrapper's state is kept in
    # one process-wide table under an id, and the wrapper runs where it is called, exactly like the seam it wraps.
    if ($null -eq $global:SIFindingSourceSeams) { $global:SIFindingSourceSeams = [hashtable]::Synchronized(@{}) }
    $id = [guid]::NewGuid().ToString('N')
    $global:SIFindingSourceSeams[$id] = @{ Inner = $inner; Route = $route; Ctx = $ctx; Read = $read; Decide = $decide; Guard = $guard; State = $state }
    $outer = [scriptblock]::Create(@"
`$e = `$global:SIFindingSourceSeams['$id']
`$a = @(`$args)
if (`$a.Count -gt 0 -and `$a[0] -is [string]) {
    `$st = `$e.State
    if (-not `$st.Fixed -and ([datetime]::UtcNow - `$st.At).TotalSeconds -ge `$st.Cache) {
        `$st.Lists = & `$e.Read -Invoke `$e.Inner; `$st.At = [datetime]::UtcNow
    }
    `$l = `$st.Lists
    `$one = [bool](`$l -and `$l.PSObject.Properties['OneModel'] -and `$l.OneModel)
    if (`$l -and `$l.PSObject.Properties['Fallback'] -and `$l.Fallback) {
        # #1486 the lists or the switch could not be read: the stored rows answer; a collection whose stored rows are gone stops
        `$pr = if (`$a.Count -gt 1) { `$a[1] } else { `$null }
        `$a[0] = & `$e.Guard -Sql `$a[0] -Params `$pr
    } elseif (`$l) {
        `$pr = if (`$a.Count -gt 1) { `$a[1] } else { `$null }
        `$d = 'as-written'
        if (-not `$st.OnlyOne -or `$one) { `$d = & `$e.Decide -Sql `$a[0] -Lists `$l -Params `$pr }
        `$r = `$a[0]
        if (`$d -eq 'served') { `$r = & `$e.Route -Sql `$a[0] -OneModel:`$one } elseif (`$d -eq 'history') { `$r = & `$e.Route -Sql `$a[0] -HistoryOnly -Params `$pr }
        # #1486 NEVER FEWER ROWS outside the fallback too (reviews B on 81459a1df and 8b808c84d): a read that reaches the stored
        # rows of a collection it names is checked first -- as written always; through the served views AT READ TIME (what the
        # batch's lists and the history serve then is read from the history); the history route's ELSE (above)
        if (`$d -eq 'as-written') { `$a[0] = & `$e.Guard -Sql `$a[0] -Params `$pr -NamedOnly }
        else {
            if (`$d -eq 'served') { `$r = & `$e.Guard -Sql `$r -Params `$pr -NamedOnly -ServedNow -Routed }
            if (-not [object]::ReferenceEquals(`$r, `$a[0]) -and `$r -cne `$a[0]) { `$a[0] = (& `$e.Ctx -Served `$l.Served -Stored `$l.Stored -MaxId `$l.MaxId) + "``n" + `$r }
        }
    }
}
& `$e.Inner @a
"@)
    foreach ($p in @($inner.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' })) {
        $outer | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
    }
    $outer | Add-Member -NotePropertyName SIFindingSourceRouted -NotePropertyValue $true -Force
    $outer
}