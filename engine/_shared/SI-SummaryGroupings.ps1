#Requires -Version 5.1
<#
    THE SUMMARY GROUPINGS -- ONE DEFINITION, ONE FUNCTION, BOTH EDITIONS (REQUIREMENTS #636, owner 2026-10-19: "summary could
    be build as views with the detailed data instead. it is just views with groupings of data instead, like group per tier
    category" / "community must switch" / "same core functionality").

    The Summary-shaped views (one row per recommendation with its affected assets, per asset, per tier, per Domain > Category
    > Subcategory, per risk rating, per department, per severity, per report) are GROUPINGS OF THE DETAILED FINDINGS -- never
    a second Risk Analysis. data-model\summary-groupings.locked.json declares them (keys and measures); this file is the ONE
    engine function that computes them, Invoke-SISummaryGrouping:

      * -Rows / -Pager  the Detailed result in the run (a run that does not stream to the database -- its management mail and outputs read it);
      * -AsSql          the statement that computes the very same groupings for ONE stored collection (@CollectionId) in the
                        Pro database and writes them, typed and indexed, into sidata.SummaryGroup / SummaryGroupCounted /
                        SummaryGroupState (the data sync runs it: engine\pro-data\_shared\SI-DataSummaryGroups.ps1).

    Both read ONE compiled plan of the definition (Get-SISummaryGroupingPlan): the same fields, the same normalisation of each
    value (the same trimming, the same tier words, the same severity words), the same measures. A test holds the two paths
    equal on the same findings (tests\pester\SIv3-SummaryGroupings.Tests.ps1, on a real SQL Server too). There is no second
    summary logic anywhere: a new grouping is one entry in the definition.

    Every finding counts: no cap, no sample. The counted variant (#264) leaves out the rows with an exemption mark.
    PURE except Invoke-SISummaryGrouping -AsSql (returns text) -- nothing here reads or writes a database.
#>

$script:SISummaryGroupingDefinitionPath = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'data-model', 'summary-groupings.locked.json')
$script:SISummaryGroupingPlanCache = $null

function Get-SISummaryGroupingDefinition {
    <# The definition (data-model\summary-groupings.locked.json) as an object, with .Hash = SHA-256 of its text (the data sync
       writes a collection again when the definition changed). -Path: another file (tests). #>
    param([string]$Path = $script:SISummaryGroupingDefinitionPath)
    $text = [IO.File]::ReadAllText($Path)
    $def = $text | ConvertFrom-Json
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($text -replace "`r`n", "`n"))) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
    $def | Add-Member -NotePropertyName Hash -NotePropertyValue $hash.Substring(0, 32) -Force
    $def
}

function Get-SISummaryGroupingPlan {
    <#
        PURE. The definition compiled once: .Fields (name -> @{ Kind; Max; Sql; Row; PathRow }), .Measures, .Groupings
        (each with .Keys[3] -- '' for an unused key -- and .LabelField), .SeverityWords, .Exempted, .Hash, .MeasureIds.
        Refuses a definition that names an unknown field, an unknown kind or op, or more than three keys.
    #>
    param($Definition)
    if (-not $Definition) {
        if ($script:SISummaryGroupingPlanCache) { return $script:SISummaryGroupingPlanCache }
        $Definition = Get-SISummaryGroupingDefinition
        $cache = $true
    } else { $cache = $false }
    # 'tokens' (#812): a ';'-list -- a finding counts once under each distinct token (MITRE tactics / techniques, compliance
    # controls); 'band': a number into the labelled bands the field declares (the CVSS bands)
    # 'date' (2026-10-20): the day yyyy-MM-dd, none = no value -- an attribute's first seen
    $kinds = @('text', 'tier', 'tierNumber', 'severity', 'id', 'number', 'flag', 'presence', 'tokens', 'band', 'date')
    $ops = @('count', 'countDistinct', 'max', 'min', 'sum')
    $fields = [ordered]@{}
    foreach ($p in $Definition.fields.PSObject.Properties) {
        $f = $p.Value
        if ($kinds -cnotcontains [string]$f.kind) { throw ("summary groupings: field '{0}' has an unknown kind '{1}'" -f $p.Name, $f.kind) }
        if ([string]$p.Name -notmatch '^[a-zA-Z][a-zA-Z0-9]{0,30}$') { throw ("summary groupings: '{0}' is not a field name" -f $p.Name) }
        $max = 0; if ($f.PSObject.Properties['max']) { $max = [int]$f.max }
        if ($f.kind -in 'text', 'tokens' -and $max -le 0) { throw ("summary groupings: {0} field '{1}' needs 'max'" -f $f.kind, $p.Name) }
        if ($f.kind -eq 'tokens' -and $max -gt 400) { throw ("summary groupings: tokens field '{0}': a token is a key, at most 400 characters" -f $p.Name) }
        $split = @(); if ($f.PSObject.Properties['split']) { $split = @($f.split | ForEach-Object { [string]$_ } | Where-Object { $_ -and $_ -ne ';' }) }
        $bands = @(); $else = ''
        if ($f.kind -eq 'band') {
            foreach ($b in @($f.bands)) {
                $atLeast = $b.PSObject.Properties['atLeast']; $above = $b.PSObject.Properties['above']
                if (-not ($atLeast -or $above) -or -not [string]$b.label) { throw ("summary groupings: band field '{0}': every band needs 'atLeast' or 'above' and a 'label'" -f $p.Name) }
                $bands += [pscustomobject]@{ Op = $(if ($atLeast) { '>=' } else { '>' }); Value = [double]$(if ($atLeast) { $atLeast.Value } else { $above.Value }); Label = [string]$b.label }
            }
            if ($bands.Count -eq 0 -or -not $f.PSObject.Properties['else']) { throw ("summary groupings: band field '{0}' needs 'bands' and 'else'" -f $p.Name) }
            $else = [string]$f.else
        }
        $fields[$p.Name] = [pscustomobject]@{ Name = $p.Name; Kind = [string]$f.kind; Max = $max; Sql = [string]$f.sql; Split = $split; Bands = $bands; Else = $else
            Row = @($f.row | ForEach-Object { [string]$_ }); PathRow = @($(if ($f.PSObject.Properties['pathRow']) { $f.pathRow | ForEach-Object { [string]$_ } })) }
    }
    $need = { param($n, $what) if (-not $fields.Contains([string]$n)) { throw ("summary groupings: {0} names the unknown field '{1}'" -f $what, $n) } }
    # a tokens field is only ever a grouping key (one per grouping): a finding stands under several of its values
    $noTokens = { param($n, $what) if ($n -and $fields[[string]$n].Kind -eq 'tokens') { throw ("summary groupings: {0} names the tokens field '{1}' -- a tokens field is a grouping key only" -f $what, $n) } }
    $measures = foreach ($m in @($Definition.measures)) {
        if ($ops -cnotcontains [string]$m.op) { throw ("summary groupings: measure '{0}' has an unknown op '{1}'" -f $m.id, $m.op) }
        if ([string]$m.id -notmatch '^[A-Z][A-Za-z0-9]{0,40}$') { throw ("summary groupings: '{0}' is not a measure id" -f $m.id) }
        $fld = ''; if ($m.PSObject.Properties['field'] -and $m.field) { $fld = [string]$m.field; & $need $fld ("measure '{0}'" -f $m.id); & $noTokens $fld ("measure '{0}'" -f $m.id) }
        if ($m.op -ne 'count' -and -not $fld) { throw ("summary groupings: measure '{0}' needs a field" -f $m.id) }
        $wf = ''; $wv = ''
        if ($m.PSObject.Properties['where'] -and $m.where) { $wf = [string]$m.where.field; $wv = [string]$m.where.equals; & $need $wf ("measure '{0}' (where)" -f $m.id); & $noTokens $wf ("measure '{0}' (where)" -f $m.id) }
        [pscustomobject]@{ Id = [string]$m.id; Op = [string]$m.op; Field = $fld; WhereField = $wf; WhereEquals = $wv }
    }
    $groupings = foreach ($g in @($Definition.groupings)) {
        $keys = @($g.keys | ForEach-Object { [string]$_ })
        if ($keys.Count -lt 1 -or $keys.Count -gt 3) { throw ("summary groupings: grouping '{0}' needs 1 to 3 keys" -f $g.id) }
        foreach ($k in $keys) { & $need $k ("grouping '{0}'" -f $g.id) }
        if (@($keys | Where-Object { $fields[$_].Kind -eq 'tokens' }).Count -gt 1) { throw ("summary groupings: grouping '{0}' has more than one tokens key" -f $g.id) }
        if ([string]$g.id -notmatch '^[a-z][a-z0-9\-]{0,39}$') { throw ("summary groupings: '{0}' is not a grouping id" -f $g.id) }
        $lf = ''; if ($g.PSObject.Properties['labelField'] -and $g.labelField) { $lf = [string]$g.labelField; & $need $lf ("grouping '{0}' (label)" -f $g.id); & $noTokens $lf ("grouping '{0}' (label)" -f $g.id) }
        # attributes (owner 2026-10-20, the Summary report's columns per row): max / min of a field, or a list of its distinct
        # values -- never over a tokens field, and only on a grouping without a tokens key (the rows of a key are looked up)
        $attrs = @(foreach ($a in @($(if ($g.PSObject.Properties['attributes']) { $g.attributes }))) {
            if ([string]$a.id -notmatch '^[A-Z][A-Za-z0-9]{0,40}$') { throw ("summary groupings: '{0}' is not an attribute id (grouping '{1}')" -f $a.id, $g.id) }
            if (@('max', 'min', 'list', 'first') -cnotcontains [string]$a.op) { throw ("summary groupings: attribute '{0}' of grouping '{1}' has an unknown op '{2}'" -f $a.id, $g.id, $a.op) }
            $ord = @(); if ($a.PSObject.Properties['order']) { $ord = @($a.order | ForEach-Object { [string]$_ } | Where-Object { $_ }) }
            if ($a.op -eq 'first' -and $ord.Count -lt 1) { throw ("summary groupings: attribute '{0}' of grouping '{1}' ('first') needs 'order'" -f $a.id, $g.id) }
            & $need ([string]$a.field) ("grouping '{0}' (attribute '{1}')" -f $g.id, $a.id); & $noTokens ([string]$a.field) ("grouping '{0}' (attribute '{1}')" -f $g.id, $a.id)
            if ($fields[[string]$a.field].Kind -notin 'text', 'date', 'tier', 'severity', 'band') { throw ("summary groupings: attribute '{0}' of grouping '{1}' reads a {2} field -- a text or date field only" -f $a.id, $g.id, $fields[[string]$a.field].Kind) }
            $am = 0; if ($a.PSObject.Properties['max']) { $am = [int]$a.max }
            if ($a.op -eq 'list' -and ($am -lt 1 -or $am -gt 100)) { throw ("summary groupings: list attribute '{0}' of grouping '{1}' needs 'max' 1..100" -f $a.id, $g.id) }
            [pscustomobject]@{ Id = [string]$a.id; Op = [string]$a.op; Field = [string]$a.field; Max = $am; Order = $ord }
        })
        if ($attrs.Count -and @($keys | Where-Object { $fields[$_].Kind -eq 'tokens' }).Count) { throw ("summary groupings: grouping '{0}' has attributes and a tokens key" -f $g.id) }
        if (@($attrs | ForEach-Object Id | Select-Object -Unique).Count -ne $attrs.Count) { throw ("summary groupings: grouping '{0}' names an attribute twice" -f $g.id) }
        while ($keys.Count -lt 3) { $keys += '' }
        [pscustomobject]@{ Id = [string]$g.id; Label = [string]$g.label; Keys = $keys; LabelField = $lf; Attributes = $attrs }
    }
    $sev = [ordered]@{}
    foreach ($p in $Definition.severityWords.PSObject.Properties) { $sev[[string]$p.Name] = [string]$p.Value }
    $ex = [string]$Definition.exempted; & $need $ex 'exempted'
    $plan = [pscustomobject]@{ Fields = $fields; Measures = @($measures); Groupings = @($groupings); SeverityWords = $sev; Exempted = $ex
        Hash = $(if ($Definition.PSObject.Properties['Hash']) { [string]$Definition.Hash } else { '' }); MeasureIds = @($measures | ForEach-Object { $_.Id }) }
    if ($cache) { $script:SISummaryGroupingPlanCache = $plan }
    $plan
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE NORMALISATION -- the same rule on both paths (PowerShell here, the SQL expression below)
# ---------------------------------------------------------------------------------------------------------------------

function ConvertTo-SISummaryGroupingValue {
    <# PURE. One raw value normalised by its field's kind (see the definition's comment). Returns a string, a [double] or $null. #>
    param($Field, [AllowNull()]$Value, $Plan)
    if ($Field.Kind -eq 'tokens') { return , (ConvertTo-SISummaryGroupingTokens -Field $Field -Value $Value) }
    if ($Field.Kind -eq 'date') { return (ConvertTo-SISummaryGroupingDay $Value) }
    $s = ''
    if ($null -ne $Value -and -not ($Value -is [DBNull])) {
        if ($Value -is [bool]) { $s = $(if ($Value) { 'true' } else { 'false' }) }
        elseif ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal]) { $s = ([double]$Value).ToString('R', [Globalization.CultureInfo]::InvariantCulture) }
        else { $s = ([string]$Value).Trim() }
        # Log Analytics returns an empty dynamic value as text
        if (@('{}', '[]', 'null', '@{}') -contains $s) { $s = '' }
    }
    switch ($Field.Kind) {
        'text' { if ($s.Length -gt $Field.Max) { return $s.Substring(0, $Field.Max) }; return $s }
        'tier' { $t = ConvertTo-SISummaryGroupingTier $s; if ($null -eq $t) { return 'Unclassified' }; return [string]$t }
        'tierNumber' { return (ConvertTo-SISummaryGroupingTier $s) }
        'severity' {
            if (-not $s) { return 'None' }
            $k = ($s.ToLowerInvariant() -replace '[\s\-_]', '')
            if ($Plan.SeverityWords.Contains($k)) { return [string]$Plan.SeverityWords[$k] }
            return 'Other'
        }
        'id' { $n = 0L; if ([long]::TryParse($s, [ref]$n)) { return [string]$n }; return '0' }
        'number' { $d = 0.0; if ($s -and [double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }; return $null }
        'flag' { if ($s -match '^(?i:true|1)$') { return '1' }; return '0' }
        'presence' { if ($s) { return '1' }; return '0' }
        'band' {
            $d = 0.0
            if (-not $s -or -not [double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return '' }
            foreach ($b in $Field.Bands) { if (($b.Op -eq '>=' -and $d -ge $b.Value) -or ($b.Op -eq '>' -and $d -gt $b.Value)) { return $b.Label } }
            return $Field.Else
        }
    }
    $s
}

function ConvertTo-SISummaryGroupingTokens {
    <#
        PURE. A tokens field's value as its distinct tokens (string[]): a list (an array, a JSON array text, or a text) joined
        with ';', every separator of the field's 'split' turned into ';', split on ';', each trimmed and cut to 'max', empty ones
        dropped, distinct ignoring case (as SQL groups) -- the ordinal-first spelling kept (#1358). Written to the pipeline one by one (wrap the call in @()). The twin of the SQL CROSS APPLY in
        Get-SISummaryGroupingSqlText (and of the data sync's derive of the list columns).
    #>
    param($Field, [AllowNull()]$Value)
    $items = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Value -or $Value -is [DBNull]) { return }
    if ($Value -is [string]) {
        $t = $Value.Trim()
        if ($t.StartsWith('[') -and $t.EndsWith(']')) {
            try { foreach ($x in @($t | ConvertFrom-Json)) { if ($null -ne $x) { $items.Add([string]$x) } } } catch { $items.Add($t) }
        } else { $items.Add($t) }
    } elseif ($Value -is [System.Collections.IEnumerable]) {
        foreach ($x in $Value) { if ($null -ne $x) { $items.Add([string]$x) } }
    } else { $items.Add([string]$Value) }
    $s = $items -join ';'
    foreach ($sep in $Field.Split) { $s = $s.Replace($sep, ';') }
    # #1358 one token ignoring case, in the order first met, spelled as its ordinal-first spelling (the SQL's MIN under a
    # binary collation): User;user is the one token User
    $seen = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::OrdinalIgnoreCase)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($p in $s.Split(';')) {
        $v = $p.Trim()
        if ($v.Length -gt $Field.Max) { $v = $v.Substring(0, $Field.Max) }
        if (-not $v -or @('{}', '[]', 'null', '@{}') -contains $v) { continue }
        $at = 0
        if ($seen.TryGetValue($v, [ref]$at)) { if ([string]::CompareOrdinal($v, $out[$at]) -lt 0) { $out[$at] = $v } }
        else { $seen[$v] = $out.Count; $out.Add($v) }
    }
    $out.ToArray()
}

function ConvertTo-SISummaryGroupingDay {
    <# PURE. A date as its day 'yyyy-MM-dd' (a [datetime] / [datetimeoffset], or a text read in the invariant culture -- an
       offset is taken to UTC); anything else = $null. The twin of CONVERT(nvarchar(10), CONVERT(date, x), 23). #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
    $t = ([string]$Value).Trim()
    if (-not $t) { return $null }
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
        return $d.UtcDateTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    }
    $null
}

function ConvertTo-SISummaryGroupingTier {
    <# PURE. 0..3 from '0', 2, 'Tier1', '1.0'; else $null. #>
    param([AllowNull()][string]$Text)
    if (-not $Text) { return $null }
    $t = $Text -replace '(?i)^tier\s*', ''
    $d = 0.0
    if (-not [double]::TryParse($t, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ($d -ne [Math]::Floor($d) -or $d -lt 0 -or $d -gt 3) { return $null }
    [int]$d
}

function Get-SISummaryGroupingSqlValue {
    <# The SQL expression of one field's normalised value over sidata.Finding (alias f) -- the twin of ConvertTo-SISummaryGroupingValue. #>
    param($Field, $Plan)
    $x = $Field.Sql
    switch ($Field.Kind) {
        'text' { return ("LEFT(LTRIM(RTRIM(ISNULL(CONVERT(nvarchar(4000), {0}), N''))), {1})" -f $x, $Field.Max) }
        'tier' { return ("CASE WHEN {0} BETWEEN 0 AND 3 THEN CONVERT(nvarchar(12), {0}) ELSE N'Unclassified' END" -f $x) }
        'tierNumber' { return ("CASE WHEN {0} BETWEEN 0 AND 3 THEN CONVERT(tinyint, {0}) END" -f $x) }
        'severity' {
            $norm = "LOWER(REPLACE(REPLACE(REPLACE(LTRIM(RTRIM(COALESCE({0}, N''))), N' ', N''), N'-', N''), N'_', N''))" -f $x
            $when = foreach ($k in $Plan.SeverityWords.Keys) { "WHEN N'{0}' THEN N'{1}'" -f $k.Replace("'", "''"), ([string]$Plan.SeverityWords[$k]).Replace("'", "''") }
            return ("CASE {0} WHEN N'' THEN N'None' {1} ELSE N'Other' END" -f $norm, ($when -join ' '))
        }
        'id' { return ("CONVERT(nvarchar(32), ISNULL(CONVERT(bigint, {0}), 0))" -f $x) }
        'number' { return ("CONVERT(float, {0})" -f $x) }
        'flag' { return ("CASE WHEN {0} = 1 THEN N'1' ELSE N'0' END" -f $x) }
        'presence' { return ("CASE WHEN {0} IS NULL THEN N'0' ELSE N'1' END" -f $x) }
        # the list as stored, every separator of 'split' turned into ';' -- the grouping splits it (Get-SISummaryGroupingSqlText, one CROSS APPLY)
        'tokens' {
            $e = "ISNULL(CONVERT(nvarchar(4000), {0}), N'')" -f $x
            foreach ($sep in $Field.Split) { $e = "REPLACE({0}, N'{1}', N';')" -f $e, $sep.Replace("'", "''") }
            return $e
        }
        'band' {
            $when = foreach ($b in $Field.Bands) { "WHEN CONVERT(float, {0}) {1} {2} THEN N'{3}'" -f $x, $b.Op, $b.Value.ToString('R', [Globalization.CultureInfo]::InvariantCulture), $b.Label.Replace("'", "''") }
            return ("CASE WHEN {0} IS NULL THEN N'' {1} ELSE N'{2}' END" -f $x, ($when -join ' '), $Field.Else.Replace("'", "''"))
        }
        'date' { return ("CONVERT(nvarchar(10), CONVERT(date, {0}), 23)" -f $x) }
    }
    throw ("summary groupings: no SQL for kind '{0}'" -f $Field.Kind)
}

function Get-SISummaryGroupingKeySql {
    <# PURE. #1358 The stored key of a group: the grouped expression's BINARY-FIRST spelling among the group's findings
       (MIN under Latin1_General_100_BIN2), so a group whose findings spell a key User and user is stored as User every time,
       whatever order the plan reads them in. An unused key ('') and a number key stay as they are. The row path's twin:
       Invoke-SISummaryGrouping keeps the ordinal-first spelling. #>
    param([Parameter(Mandatory)][string]$Expr, $Field)
    if ($null -eq $Field -or $Expr -eq "N''" -or $Field.Kind -in 'tierNumber', 'number') { return $Expr }
    'MIN({0} COLLATE Latin1_General_100_BIN2)' -f $Expr
}

function Get-SISummaryGroupingRowValues {
    <# PURE. One Detailed row -> @{ field = normalised value } for every field of the plan (the row's first present column wins;
       an attack-path row takes the 'pathRow' column for the tier when it has it -- Get-SIDataRowTiers). #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Plan)
    $props = $Row.PSObject.Properties
    $get = {
        param([string[]]$names)
        foreach ($n in $names) {
            if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($n)) { $v = $Row[$n]; if ($null -ne $v -and "$v" -ne '') { return $v } } ; continue }
            $p = $props[$n]; if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { return $p.Value }
        }
        $null
    }
    $rep = [string](& $get @('AssetDetectedInReportName', 'ReportName')); $cat = [string](& $get @('Category'))
    $isPath = $rep.StartsWith('Attack_Paths') -or $cat.StartsWith('AttackPath') -or $cat -eq 'Attack Paths'
    $out = @{}
    foreach ($f in $Plan.Fields.Values) {
        $raw = $null
        if ($isPath -and $f.PathRow.Count) { $raw = & $get $f.PathRow; if ($null -ne $raw -and $null -eq (ConvertTo-SISummaryGroupingTier ([string]$raw))) { $raw = $null } }
        if ($null -eq $raw) { $raw = & $get $f.Row }
        $out[$f.Name] = ConvertTo-SISummaryGroupingValue -Field $f -Value $raw -Plan $Plan
    }
    $out
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE ONE FUNCTION
# ---------------------------------------------------------------------------------------------------------------------

function Invoke-SISummaryGrouping {
    <#
    .SYNOPSIS  THE summary groupings of the Detailed findings (data-model\summary-groupings.locked.json) -- in the run, or as SQL.
    .DESCRIPTION
        -Rows / -Pager (Community; and any caller with the Detailed rows): the groupings computed in memory. A pager is any
        object with .Next() returning the next page of rows or $null (New-RARowPager) -- the rows are never held all at once.
        Returns one object per (grouping, counted, keys): GroupingId, Counted (False = every finding, True = without the
        exempted ones), Key1, Key2, Key3 ('' when unused), Label, then one property per measure (Findings, Assets, ...).
        -AsSql (Pro): the statement that computes exactly these rows for ONE stored collection (@CollectionId, plus @Hash: the
        definition's hash) from sidata.Finding and replaces the collection's sidata.SummaryGroup / SummaryGroupCounted /
        SummaryGroupState rows in ONE transaction. It answers the number of groups (every finding). One read of the
        collection's narrow finding columns (never DetailJson), no cap, no sample.
        -Grouping: only these grouping ids (default: every one).
    #>
    [CmdletBinding(DefaultParameterSetName = 'Rows')]
    param(
        [Parameter(ParameterSetName = 'Rows')][AllowNull()][AllowEmptyCollection()][object[]]$Rows = @(),
        [Parameter(ParameterSetName = 'Pager', Mandatory)]$Pager,
        [Parameter(ParameterSetName = 'Sql', Mandatory)][switch]$AsSql,
        # #1355: -AsSql over the findings the "Within Accepted Lifecycle" view counts, into the lifecycle tables
        [Parameter(ParameterSetName = 'Sql')][switch]$Lifecycle,
        $Plan,
        [string[]]$Grouping
    )
    if (-not $Plan) { $Plan = Get-SISummaryGroupingPlan }
    $groupings = @($Plan.Groupings | Where-Object { -not $Grouping -or $Grouping -contains $_.Id })
    if ($AsSql) { return (Get-SISummaryGroupingSqlText -Plan $Plan -Groupings $groupings -Lifecycle:$Lifecycle) }

    $acc = @{}                                     # "<grouping>|<counted>|k1|k2|k3" -> accumulator (case-insensitive, as SQL groups)
    $order = New-Object System.Collections.Generic.List[string]
    $sep = [string][char]31
    $add = {
        param($vals)
        $exempt = ([string]$vals[$Plan.Exempted]) -eq '1'
        foreach ($g in $groupings) {
          # a tokens key: the finding stands under each of its distinct tokens (none = not in this grouping), as the SQL's CROSS APPLY
          $ti = -1; for ($i = 0; $i -lt 3; $i++) { if ($g.Keys[$i] -and $Plan.Fields[$g.Keys[$i]].Kind -eq 'tokens') { $ti = $i } }
          $base = @(foreach ($kf in $g.Keys) { if ($kf -and $Plan.Fields[$kf].Kind -ne 'tokens') { [string]$vals[$kf] } else { '' } })
          $tuples = New-Object System.Collections.Generic.List[object]
          if ($ti -lt 0) { $tuples.Add($base) }
          else { foreach ($tok in @($vals[$g.Keys[$ti]] | Where-Object { $_ })) { $t = [object[]]$base.Clone(); $t[$ti] = [string]$tok; $tuples.Add($t) } }
          foreach ($k in $tuples) {
            foreach ($counted in @($false, $true)) {
                if ($counted -and $exempt) { continue }
                $id = $g.Id + $sep + $(if ($counted) { '1' } else { '0' }) + $sep + ($k -join $sep)
                $a = $acc[$id]
                if ($null -eq $a) {
                    $a = @{ G = $g.Id; C = $counted; K = $k; Label = $null; M = @{}; A = @{} }
                    foreach ($at in @($g.Attributes)) {
                        $a.A[$at.Id] = switch ($at.Op) {
                            # #1473 one value per spelling class (ignoring case), its ordinal-first spelling
                            'list' { , [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase) }
                            'first' { @{ Rank = [int]::MaxValue; V = $null } }
                            default { $null }
                        }
                    }
                    foreach ($m in $Plan.Measures) {
                        # assigned directly, never through a pipeline (an empty set written to the pipeline would arrive as nothing)
                        if ($m.Op -eq 'count') { $a.M[$m.Id] = [long]0 }
                        elseif ($m.Op -eq 'countDistinct') { $a.M[$m.Id] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
                        else { $a.M[$m.Id] = $null }
                    }
                    $acc[$id] = $a; $order.Add($id)
                } else {
                    # #1358 the key's one spelling: the ordinal-first of the group's spellings (the SQL's MIN under a binary collation)
                    for ($ki = 0; $ki -lt 3; $ki++) { if ([string]::CompareOrdinal([string]$k[$ki], [string]$a.K[$ki]) -lt 0) { $a.K[$ki] = [string]$k[$ki] } }
                }
                # #1473 THE ONE SPELLING of a label / max / min / first / list value: the largest (smallest) ignoring case, as
                # before, and among the spellings that are equal ignoring case the ordinal-first -- never the first one met
                if ($g.LabelField) {
                    $lv = [string]$vals[$g.LabelField]
                    if (Test-SISummaryGroupingBetter -New $lv -Old $a.Label -Larger) { $a.Label = $lv }
                }
                # the attributes: the empty text / no date never counts (the SQL's NULLIF)
                foreach ($at in @($g.Attributes)) {
                    $v = $vals[$at.Field]
                    if ($null -eq $v -or ([string]$v) -eq '') { continue }
                    $v = [string]$v
                    switch ($at.Op) {
                        'max' { if (Test-SISummaryGroupingBetter -New $v -Old $a.A[$at.Id] -Larger) { $a.A[$at.Id] = $v } }
                        'min' { if (Test-SISummaryGroupingBetter -New $v -Old $a.A[$at.Id]) { $a.A[$at.Id] = $v } }
                        'list' { $d = $a.A[$at.Id]; $was = $null; if (-not $d.TryGetValue($v, [ref]$was) -or [string]::CompareOrdinal($v, $was) -lt 0) { $d[$v] = $v } }
                        'first' {
                            $rank = 1000; for ($i = 0; $i -lt $at.Order.Count; $i++) { if ([string]::Equals($at.Order[$i], $v, [StringComparison]::OrdinalIgnoreCase)) { $rank = $i + 1; break } }
                            $cur = $a.A[$at.Id]
                            # a ranked value is the definition's own word (the SQL answers the order's literal)
                            if ($rank -lt $cur.Rank) { $cur.Rank = $rank; $cur.V = $(if ($rank -lt 1000) { [string]$at.Order[$rank - 1] } else { $v }) }
                            elseif ($rank -eq 1000 -and $cur.Rank -eq 1000 -and (Test-SISummaryGroupingBetter -New $v -Old $cur.V -Larger)) { $cur.V = $v }
                        }
                    }
                }
                foreach ($m in $Plan.Measures) {
                    if ($m.WhereField -and [string]$vals[$m.WhereField] -ne $m.WhereEquals) { continue }
                    switch ($m.Op) {
                        'count' { $a.M[$m.Id] = $a.M[$m.Id] + 1 }
                        'countDistinct' { $v = [string]$vals[$m.Field]; if ($v) { [void]$a.M[$m.Id].Add($v) } }
                        'max' { $v = $vals[$m.Field]; if ($null -ne $v -and ($null -eq $a.M[$m.Id] -or [double]$v -gt [double]$a.M[$m.Id])) { $a.M[$m.Id] = [double]$v } }
                        'min' { $v = $vals[$m.Field]; if ($null -ne $v -and ($null -eq $a.M[$m.Id] -or [double]$v -lt [double]$a.M[$m.Id])) { $a.M[$m.Id] = $v } }
                        'sum' { $v = $vals[$m.Field]; if ($null -ne $v) { $a.M[$m.Id] = $(if ($null -eq $a.M[$m.Id]) { [double]$v } else { [double]$a.M[$m.Id] + [double]$v }) } }
                    }
                }
            }
          }
        }
    }
    if ($PSCmdlet.ParameterSetName -eq 'Pager') {
        while ($null -ne ($page = $Pager.Next())) { foreach ($r in @($page)) { if ($null -ne $r) { & $add (Get-SISummaryGroupingRowValues -Row $r -Plan $Plan) } } }
    } else {
        foreach ($r in @($Rows)) { if ($null -ne $r) { & $add (Get-SISummaryGroupingRowValues -Row $r -Plan $Plan) } }
    }
    foreach ($id in $order) {
        $a = $acc[$id]
        $o = [ordered]@{ GroupingId = $a.G; Counted = [bool]$a.C; Key1 = $a.K[0]; Key2 = $a.K[1]; Key3 = $a.K[2]; Label = $a.Label }
        foreach ($m in $Plan.Measures) {
            $v = $a.M[$m.Id]
            $o[$m.Id] = switch ($m.Op) { 'count' { [long]$v } 'countDistinct' { [long]$v.Count } default { $v } }
        }
        $o['AttributesJson'] = Get-SISummaryGroupingAttributesJson -Grouping @($groupings | Where-Object { $_.Id -eq $a.G })[0] -Values $a.A
        [pscustomobject]$o
    }
}

function Test-SISummaryGroupingBetter {
    <# PURE. #1473 Whether -New replaces -Old as a group's value: larger (-Larger) / smaller ignoring case, or equal ignoring
       case and ordinal-first (the SQL's TOP (1) ... ORDER BY the value, then its Latin1_General_100_BIN2 spelling). #>
    param([string]$New, $Old, [switch]$Larger)
    if ($null -eq $Old) { return $true }
    $c = [string]::Compare($New, [string]$Old, [StringComparison]::OrdinalIgnoreCase)
    if ($c -eq 0) { return ([string]::CompareOrdinal($New, [string]$Old) -lt 0) }
    if ($Larger) { return ($c -gt 0) }
    $c -lt 0
}

function Get-SISummaryGroupingAttributesJson {
    <# PURE. One group's attributes as the compact JSON the SQL path stores (FOR JSON PATH, WITHOUT_ARRAY_WRAPPER): a property
       per attribute in the definition's order, an attribute without a value left out, a list = its first 'max' distinct values
       in ascending order joined with '; '. $null for a grouping without attributes (or none with a value). #>
    param($Grouping, [hashtable]$Values)
    if (-not $Grouping -or -not @($Grouping.Attributes).Count) { return $null }
    $o = [ordered]@{}
    foreach ($at in $Grouping.Attributes) {
        $v = $Values[$at.Id]
        switch ($at.Op) {
            'list' { $items = @(@($v.Values) | Sort-Object { $_ } -Culture ([Globalization.CultureInfo]::InvariantCulture) | Select-Object -First $at.Max); if ($items.Count) { $o[$at.Id] = $items -join '; ' } }
            'first' { if ($null -ne $v.V) { $o[$at.Id] = [string]$v.V } }
            default { if ($null -ne $v) { $o[$at.Id] = [string]$v } }
        }
    }
    if ($o.Count -eq 0) { return $null }
    [pscustomobject]$o | ConvertTo-Json -Compress
}

function Get-SISummaryGroupingLifecycleSql {
    <#
        PURE. #855 (owner 2026-10-21: "default filter is active, so it should be active only"): the Pro database's grouped rows
        are of the findings of ACTIVE CIs only (sidata.Finding.CiLifecycle; a finding no CI carries, or of a collection stored
        before the lifecycle was stamped, counts as active). The definition's keys (Key1-3) are the groupings' own, so the
        lifecycle is a filter of the rows, never a fourth key; the pages say so. The row path (Risk Analysis) is unchanged.
    #>
    " AND (f.CiLifecycle IS NULL OR f.CiLifecycle = N'active')"
}

function Get-SISummaryGroupingSqlText {
    <# The -AsSql statement (see Invoke-SISummaryGrouping). One pass over the collection into #f (the normalised fields), one
       aggregate per grouping into #s, then ONE transaction replaces the stored rows and the state row. #>
    # -Parts: the statement's parts instead of its text (with -Changes: each grouping's aggregate over the groups in #ak only) -- the summary groups built from what changed
    # (engine\pro-data\_shared\SI-DataSummaryGroups.ps1 Get-SIDataSummaryGroupsDeltaSql) puts them together with its own read
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][object[]]$Groupings, [switch]$Changes, [switch]$Lifecycle, [switch]$Parts)
    # -Lifecycle (#1355, Pro; owner 2026-11-24: the security recommendations views' "Within Accepted Lifecycle"): the SAME
    # statement over the findings the lifecycle view counts (sidata.FindingLifecycleRisk -- written by the key figures from the
    # wall board's own verdict), into sidata.SummaryGroupLifecycle / SummaryGroupLifecycleState. Those findings carry no
    # exemption mark (the key figures count none), so the one variant is the counted one; the CI lifecycle is the key figures'
    # own (active in-scope CIs), never filtered again here.
    if ($Lifecycle -and $Changes) { throw 'the lifecycle groupings are built in full, never from the changes' }
    # -Changes (#1334, the finding history; Pro): the SAME statement built FROM THE CHANGES of the collection against @Prev and
    # COMPARED with the stored rows instead of written -- the groups no changed finding stands in are carried from @Prev's stored
    # rows, the groups a changed finding (sidata.FindingStateDelta, either side) stands in are computed again from the
    # collection; it answers [Rows], Differences (-1 = @Prev's rows are not of this definition / not built: not checked), Detail.
    $used = New-Object System.Collections.Generic.List[string]
    $use = { param($n) if ($n -and -not $used.Contains($n)) { $used.Add($n) } }
    & $use $Plan.Exempted
    foreach ($g in $Groupings) { foreach ($k in $g.Keys) { & $use $k }; & $use $g.LabelField; foreach ($at in @($g.Attributes)) { & $use $at.Field } }
    foreach ($m in $Plan.Measures) { & $use $m.Field; & $use $m.WhereField }
    $colType = {
        param($f)
        switch ($f.Kind) { 'text' { "nvarchar($($f.Max)) COLLATE DATABASE_DEFAULT NOT NULL" } 'tokens' { 'nvarchar(4000) COLLATE DATABASE_DEFAULT NOT NULL' } 'band' { 'nvarchar(64) COLLATE DATABASE_DEFAULT NOT NULL' } 'tierNumber' { 'tinyint NULL' } 'number' { 'float NULL' } 'date' { 'nvarchar(10) COLLATE DATABASE_DEFAULT NULL' } default { 'nvarchar(32) COLLATE DATABASE_DEFAULT NOT NULL' } }
    }
    $cols = @($used | ForEach-Object { 'x_' + $_ })
    $def = @($used | ForEach-Object { '{0} {1}' -f ('x_' + $_), (& $colType $Plan.Fields[$_]) }) -join ', '
    $sel = @($used | ForEach-Object { Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$_] -Plan $Plan }) -join ",`r`n       "
    $mCols = @($Plan.Measures | ForEach-Object { $_.Id })
    $mDef = @($Plan.Measures | ForEach-Object { if ($_.Op -in 'count', 'countDistinct') { '{0} INT NOT NULL' -f $_.Id } elseif ($_.Field -and $Plan.Fields[$_.Field].Kind -eq 'tierNumber') { '{0} TINYINT NULL' -f $_.Id } else { '{0} FLOAT NULL' -f $_.Id } }) -join ', '
    $mExpr = foreach ($m in $Plan.Measures) {
        $cond = if ($m.WhereField) { "f.x_{0} = N'{1}'" -f $m.WhereField, $m.WhereEquals.Replace("'", "''") } else { '' }
        $val = if ($m.Field) { 'f.x_' + $m.Field } else { '' }
        switch ($m.Op) {
            'count' { if ($cond) { "SUM(CASE WHEN $cond THEN 1 ELSE 0 END)" } else { 'COUNT(*)' } }
            'countDistinct' { if ($cond) { "COUNT(DISTINCT CASE WHEN $cond THEN NULLIF($val, N'') END)" } else { "COUNT(DISTINCT NULLIF($val, N''))" } }
            'max' { if ($cond) { "MAX(CASE WHEN $cond THEN $val END)" } else { "MAX($val)" } }
            'min' { if ($cond) { "MIN(CASE WHEN $cond THEN $val END)" } else { "MIN($val)" } }
            # an EXACT sum (owner 2026-11-23, #1334 decision 5): decimal(38,10) does not depend on the order SQL adds in, so the
            # full build and the build from the changes (a carried group + a recomputed one) give the same bits
            'sum' { if ($cond) { "CONVERT(float, SUM(CONVERT(decimal(38, 10), CASE WHEN $cond THEN $val END)))" } else { "CONVERT(float, SUM(CONVERT(decimal(38, 10), $val)))" } }
        }
    }
    # #1468 the two levels (see below) -- #1474 with the two variants folded into level 1: per measure its level-1 columns
    # over the findings -- a<n> over every finding, c<n> over the counted ones (the findings without an exemption mark,
    # $ex: exactly the rows the counted variant always kept) -- and its level-2 expression over the level-1 rows r, where
    # v.Counted picks the variant's column ($pick) and r.d = the level's distinct field
    $ex = "f.x_$($Plan.Exempted) = N'0'"
    $pick = { param($n) "CASE WHEN v.Counted = 0 THEN r.a$n ELSE r.c$n END" }
    # -Lifecycle has one variant (every finding the lifecycle view counts): its level 1 carries the every-finding columns only
    $singleVariant = [bool]$Lifecycle
    if ($singleVariant) { $pick = { param($n) "r.a$n" } }
    $dFields = @($Plan.Measures | Where-Object { $_.Op -eq 'countDistinct' } | ForEach-Object { $_.Field } | Select-Object -Unique)
    $mL1 = @{}; $mL2 = @{}; $mi = 0; $ctr = 0
    foreach ($m in $Plan.Measures) {
        $mi++
        $cond = if ($m.WhereField) { "f.x_{0} = N'{1}'" -f $m.WhereField, $m.WhereEquals.Replace("'", "''") } else { '' }
        $cc = if ($cond) { "$ex AND $cond" } else { $ex }
        $val = if ($m.Field) { 'f.x_' + $m.Field } else { '' }
        $aE = ''; $cE = ''
        switch ($m.Op) {
            'count' { $aE = $(if ($cond) { "SUM(CASE WHEN $cond THEN 1 ELSE 0 END)" } else { 'COUNT(*)' }); $cE = "SUM(CASE WHEN $cc THEN 1 ELSE 0 END)"; $mL2[$m.Id] = 'SUM({0})' -f (& $pick $mi) }
            'max' { $aE = $(if ($cond) { "MAX(CASE WHEN $cond THEN $val END)" } else { "MAX($val)" }); $cE = "MAX(CASE WHEN $cc THEN $val END)"; $mL2[$m.Id] = 'MAX({0})' -f (& $pick $mi) }
            'min' { $aE = $(if ($cond) { "MIN(CASE WHEN $cond THEN $val END)" } else { "MIN($val)" }); $cE = "MIN(CASE WHEN $cc THEN $val END)"; $mL2[$m.Id] = 'MIN({0})' -f (& $pick $mi) }
            # the exact sum of the exact partial sums: the same decimal(38,10) value, the same float
            'sum' { $aE = $(if ($cond) { "SUM(CONVERT(decimal(38, 10), CASE WHEN $cond THEN $val END))" } else { "SUM(CONVERT(decimal(38, 10), $val))" }); $cE = "SUM(CONVERT(decimal(38, 10), CASE WHEN $cc THEN $val END))"; $mL2[$m.Id] = 'CONVERT(float, SUM({0}))' -f (& $pick $mi) }
            # COUNT(DISTINCT [CASE WHEN cond THEN] NULLIF(x, N'') [END]) = the level-1 rows (one per class of x) of the variant
            # (level 2 keeps for the counted one only the rows with a counted finding: r.nc > 0) whose x is not empty [and at
            # least one of whose findings of the variant meets cond]
            'countDistinct' {
                if ($cond) { $aE = "MAX(CASE WHEN $cond THEN 1 ELSE 0 END)"; $cE = "MAX(CASE WHEN $cc THEN 1 ELSE 0 END)" }
                $mL2[$m.Id] = $(if ($cond) { "SUM(CASE WHEN NULLIF(r.d, N'') IS NOT NULL AND $(& $pick $mi) = 1 THEN 1 ELSE 0 END)" } else { "SUM(CASE WHEN NULLIF(r.d, N'') IS NOT NULL THEN 1 ELSE 0 END)" })
            }
        }
        $mL1[$m.Id] = $(if (-not $aE) { '' } elseif ($singleVariant) { "$aE AS a$mi" } else { "$aE AS a$mi, $cE AS c$mi" })
    }
    $akIns = New-Object System.Collections.Generic.List[string]
    $ins = foreach ($g in $Groupings) {
        # a tokens key (#812): each distinct trimmed token of the finding's list, cut to the field's 'max' -- the finding stands
        # under each (ConvertTo-SISummaryGroupingTokens is the row path's twin)
        $keyOf = {
            param($kf)
            if (-not $kf) { return "N''" }
            if ($Plan.Fields[$kf].Kind -eq 'tokens') { return 'tk.V' }
            'f.x_' + $kf
        }
        $k = @(foreach ($kf in $g.Keys) { & $keyOf $kf })
        # #1358 THE KEY'S ONE SPELLING: SQL groups the keys ignoring case (User and user are one group), but a group's key taken
        # as the grouped column is whichever spelling the plan met first -- the full build and the build from the changes then
        # stored the same group as User once and user once (a false difference of the history compare). The stored key is the
        # group's binary-first spelling (Get-SISummaryGroupingKeySql); the grouping, the matching and every count are unchanged.
        $kSel = @(for ($i = 0; $i -lt 3; $i++) { Get-SISummaryGroupingKeySql -Expr $k[$i] -Field $(if ($g.Keys[$i]) { $Plan.Fields[$g.Keys[$i]] } else { $null }) })
        $grp = @(@('v.Counted') + @($g.Keys | Where-Object { $_ } | ForEach-Object { & $keyOf $_ })) -join ', '
        $lab = if ($g.LabelField) { 'MAX(f.x_{0})' -f $g.LabelField } else { 'NULL' }
        $tok = @($g.Keys | Where-Object { $_ -and $Plan.Fields[$_].Kind -eq 'tokens' })
        $apply = ''
        if ($tok.Count) {
            $tf = $Plan.Fields[$tok[0]]
            # one token per finding ignoring case (as before), its binary-first spelling (#1358: a list holding User and user)
            $apply = "`r`nCROSS APPLY (SELECT MIN(t.V COLLATE Latin1_General_100_BIN2) COLLATE DATABASE_DEFAULT AS V FROM (SELECT LEFT(LTRIM(RTRIM(ts.[value])), $($tf.Max)) AS V FROM STRING_SPLIT(f.x_$($tf.Name), N';') AS ts WHERE LTRIM(RTRIM(ts.[value])) <> N'') AS t GROUP BY t.V) AS tk"
        }
        $only = ''
        $wc = "v.Counted = 0 OR f.x_$($Plan.Exempted) = N'0'"
        if ($Changes) {
            # the groups a changed finding stands in (either side), with the grouping's own keys
            $akIns.Add(@"
INSERT #ak (GroupingId, Key1, Key2, Key3)
SELECT DISTINCT N'$($g.Id)', $($k -join ', ')
FROM #fx AS f$apply;
"@)
            $wc = "($wc) AND EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = N'$($g.Id)' AND ak.Key1 = $($k[0]) AND ak.Key2 = $($k[1]) AND ak.Key3 = $($k[2]))"
        }
        if ($dFields.Count -eq 0) {
@"
INSERT #s (GroupingId, Counted, Key1, Key2, Key3, Label, $($mCols -join ', '))
SELECT N'$($g.Id)', v.Counted, $($kSel -join ', '), $lab,
       $($mExpr -join ', ')
FROM #f AS f CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v(Counted)$apply
WHERE $wc
GROUP BY $grp;
"@
            continue
        }
        # #1468 THE DISTINCT COUNTS IN TWO LEVELS. Five COUNT(DISTINCT) in one GROUP BY made the server spool the rows and
        # aggregate them once per distinct expression (~6 passes over both variants, per grouping: the time of the step at
        # the largest installs). Now level 1 groups by the keys AND one distinct field (the same expressions, the same
        # collation -- so the same classes COUNT(DISTINCT) used), carrying partial measures and one 0/1 flag per conditional
        # distinct; level 2 groups those rows by the keys: a count = the sum of the partial counts, max / min of the partial
        # ones, the exact decimal sum of the partial exact sums, the key = the binary-first of the binary-first spellings, a
        # distinct count = the level-1 rows whose value is not empty (and whose flag is set). The first distinct field
        # carries every other measure; each further distinct field is one more pass whose counts update the rows it made --
        # every group must be met, or the statement stops before anything is written.
        # #1474 THE TWO VARIANTS FOLDED INTO LEVEL 1: level 1 reads every finding ONCE (no longer once per variant) and
        # carries each partial twice -- over every finding (a<n>) and over the counted ones (c<n>: the same expression under
        # $ex, the rows the counted variant always kept), plus nc = how many counted findings the level-1 row holds. Level 2
        # makes the two variants from the level-1 rows (CROSS APPLY (VALUES (0), (1)) -- the lifecycle statement keeps only
        # the first, as before); the counted variant keeps only the level-1 rows with a counted finding (nc > 0), so a
        # counted group exists exactly when it has one, and each column takes its variant's partial.
        $usedIx = @(for ($i = 0; $i -lt 3; $i++) { if ($g.Keys[$i]) { $i } })
        $gSel = @($usedIx | ForEach-Object { '{0} AS g{1}' -f $k[$_], ($_ + 1) })
        $gGrp = @($usedIx | ForEach-Object { 'r.g{0}' -f ($_ + 1) })
        $sSel = @(foreach ($i in $usedIx) {
            $fk = $Plan.Fields[$g.Keys[$i]]
            if ($fk.Kind -notin 'tierNumber', 'number') {
                if ($singleVariant) { '{0} AS sa{1}' -f $kSel[$i], ($i + 1) }
                else { '{0} AS sa{2}, {1} AS sc{2}' -f $kSel[$i], (Get-SISummaryGroupingKeySql -Expr ("CASE WHEN $ex THEN {0} END" -f $k[$i]) -Field $fk), ($i + 1) }
            }
        })
        $k2 = @(for ($i = 0; $i -lt 3; $i++) {
            if (-not $g.Keys[$i]) { "N''" }
            elseif ($Plan.Fields[$g.Keys[$i]].Kind -in 'tierNumber', 'number') { 'r.g{0}' -f ($i + 1) }
            elseif ($singleVariant) { 'MIN(r.sa{0} COLLATE Latin1_General_100_BIN2)' -f ($i + 1) }
            else { 'MIN(CASE WHEN v.Counted = 0 THEN r.sa{0} ELSE r.sc{0} END COLLATE Latin1_General_100_BIN2)' -f ($i + 1) }
        })
        $grp1 = @(@($g.Keys | Where-Object { $_ } | ForEach-Object { & $keyOf $_ })) -join ', '
        $wc1 = if ($Changes) { "`r`n      WHERE EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = N'$($g.Id)' AND ak.Key1 = $($k[0]) AND ak.Key2 = $($k[1]) AND ak.Key3 = $($k[2]))" } else { '' }
        $level1 = {
            param([string]$dField, [string[]]$extra)
            $cols = $gSel + @("f.x_$dField AS d") + @($(if (-not $singleVariant) { "SUM(CASE WHEN $ex THEN 1 ELSE 0 END) AS nc" })) + @($extra | Where-Object { $_ })
            "(SELECT $($cols -join ', ')`r`n      FROM #f AS f$apply$wc1`r`n      GROUP BY $(if ($grp1) { $grp1 + ', ' })f.x_$dField) AS r`r`nCROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v(Counted)$(if (-not $singleVariant) { "`r`nWHERE v.Counted = 0 OR r.nc > 0" })"
        }
        $d0 = $dFields[0]
        $x1 = @($sSel) + @($(if ($g.LabelField) { if ($singleVariant) { 'MAX(f.x_{0}) AS La' -f $g.LabelField } else { 'MAX(f.x_{0}) AS La, MAX(CASE WHEN {1} THEN f.x_{0} END) AS Lc' -f $g.LabelField, $ex } }))
        $x2 = foreach ($m in $Plan.Measures) {
            if ($m.Op -eq 'countDistinct' -and $m.Field -ne $d0) { '0'; continue }   # the further pass's UPDATE sets it
            if ($mL1[$m.Id]) { $x1 += $mL1[$m.Id] }
            $mL2[$m.Id]
        }
        $lab2 = if (-not $g.LabelField) { 'NULL' } elseif ($singleVariant) { 'MAX(r.La)' } else { 'MAX(CASE WHEN v.Counted = 0 THEN r.La ELSE r.Lc END)' }
        # #1474 a number key (number / tierNumber): its raw value is kept in N<n> (#s only, never stored) and the further pass
        # joins on it -- the stored key is the value as text, which compared back to the number need not be equal
        $nIx = @($usedIx | Where-Object { $Plan.Fields[$g.Keys[$_]].Kind -in 'tierNumber', 'number' })
        $nCol = ''; $nSel = ''
        if ($nIx.Count) { $nCol = ', ' + (@($nIx | ForEach-Object { 'N{0}' -f ($_ + 1) }) -join ', '); $nSel = ', ' + (@($nIx | ForEach-Object { 'r.g{0}' -f ($_ + 1) }) -join ', ') }
        $text = @"
INSERT #s (GroupingId, Counted, Key1, Key2, Key3, Label, $($mCols -join ', ')$nCol)
SELECT N'$($g.Id)', v.Counted, $($k2 -join ', '), $lab2,
       $($x2 -join ', ')$nSel
FROM $(& $level1 $d0 $x1)
GROUP BY v.Counted$(if ($gGrp.Count) { ', ' + ($gGrp -join ', ') });
"@
        foreach ($df in @($dFields | Select-Object -Skip 1)) {
            $ms = @($Plan.Measures | Where-Object { $_.Op -eq 'countDistinct' -and $_.Field -eq $df })
            $x1 = @($ms | ForEach-Object { $mL1[$_.Id] } | Where-Object { $_ })
            $set = @($ms | ForEach-Object { 's.{0} = a.{0}' -f $_.Id }) -join ', '
            $on = @(@('a.Counted = s.Counted') + @($usedIx | ForEach-Object { if ($nIx -contains $_) { 's.N{0} = a.g{0}' -f ($_ + 1) } else { 's.Key{0} = a.g{0}' -f ($_ + 1) } })) -join ' AND '
            $ctr++
            $text += @"

DECLARE @sgMet$ctr INT;
UPDATE s SET $set
FROM #s AS s JOIN (SELECT v.Counted$(if ($gGrp.Count) { ', ' + ($gGrp -join ', ') }), $(@($ms | ForEach-Object { '{0} AS {1}' -f $mL2[$_.Id], $_.Id }) -join ', ')
    FROM $(& $level1 $df $x1)
    GROUP BY v.Counted$(if ($gGrp.Count) { ', ' + ($gGrp -join ', ') })) AS a ON $on
WHERE s.GroupingId = N'$($g.Id)';
SET @sgMet$ctr = @@ROWCOUNT;
IF @sgMet$ctr <> (SELECT COUNT(*) FROM #s WHERE GroupingId = N'$($g.Id)') THROW 50001, N'the distinct counts of one grouping did not meet every group -- nothing was written', 1;
"@
        }
        $text
    }
    # the attributes (owner 2026-10-20): per grouping that has them, an index on its keys and ONE update of its rows -- each
    # row's attributes read from the findings of its keys (the counted variant without the exempted), as one JSON object
    # #1473 THE ONE SPELLING (owner-approved 2026-11-28 with #1478): MAX / MIN / DISTINCT under the case-insensitive collation
    # answer whichever of a value's case-variant spellings the plan meets first, so the same findings gave a group's label, a
    # max / min / first attribute or a list item another spelling from run to run (and a carried group of the build from the
    # changes another than the full build). Each is now the value the collation picks as before (the largest / smallest / the
    # same class), spelled by its binary-first spelling among the group's findings: TOP (1) ... ORDER BY the value, then its
    # Latin1_General_100_BIN2 spelling -- and a list item the binary-first spelling of its class (GROUP BY the value).
    $one = {
        param([string]$Col, [string]$Alias, [string]$Where, [switch]$Desc)
        "(SELECT TOP (1) {1}.{0} FROM #f AS {1} WHERE {2} ORDER BY {1}.{0}{3}, {1}.{0} COLLATE Latin1_General_100_BIN2)" -f $Col, $Alias, $Where, $(if ($Desc) { ' DESC' } else { '' })
    }
    $attr = foreach ($g in @($Groupings | Where-Object { @($_.Attributes).Count -or $_.LabelField })) {
        $kf = @($g.Keys | Where-Object { $_ })
        # a tokens key is matched through its list, never by the column (no grouping with a label or attributes has one)
        if (@($kf | Where-Object { $Plan.Fields[$_].Kind -eq 'tokens' }).Count) { throw ("summary groupings: the grouping '{0}' has a label or attributes and a tokens key -- not supported" -f $g.Id) }
        $match = { param($alias) @(for ($i = 0; $i -lt $kf.Count; $i++) { '{0}.x_{1} = s.Key{2}' -f $alias, $kf[$i], ($i + 1) }) -join ' AND ' }
        $cnt = { param($alias) "(s.Counted = 0 OR {0}.x_{1} = N'0')" -f $alias, $Plan.Exempted }
        $items = foreach ($at in @($g.Attributes)) {
            $x = 'f.x_' + $at.Field
            $nz = "NULLIF({0}, N'')" -f $x
            $w3 = '{0} AND {1} AND f3.x_{2} <> N''''' -f (& $match 'f3'), (& $cnt 'f3'), $at.Field
            switch ($at.Op) {
                'max' { '{0} AS [{1}]' -f (& $one ('x_' + $at.Field) 'f3' $w3 -Desc), $at.Id }
                'min' { '{0} AS [{1}]' -f (& $one ('x_' + $at.Field) 'f3' $w3), $at.Id }
                'first' {
                    $rank = "CASE WHEN {0} IS NULL THEN NULL {1} ELSE 1000 END" -f $nz, ((@(for ($i = 0; $i -lt $at.Order.Count; $i++) { "WHEN {0} = N'{1}' THEN {2}" -f $x, $at.Order[$i].Replace("'", "''"), ($i + 1) })) -join ' ')
                    $back = @(for ($i = 0; $i -lt $at.Order.Count; $i++) { "WHEN {0} THEN N'{1}'" -f ($i + 1), $at.Order[$i].Replace("'", "''") }) -join ' '
                    'CASE MIN({0}) {1} WHEN 1000 THEN {2} END AS [{3}]' -f $rank, $back, (& $one ('x_' + $at.Field) 'f3' $w3 -Desc), $at.Id
                }
                'list' {
                    $f2 = 'f2.x_' + $at.Field
                    "(SELECT STRING_AGG(n.V, N'; ') WITHIN GROUP (ORDER BY n.V) FROM (SELECT TOP ({0}) MIN({1} COLLATE Latin1_General_100_BIN2) COLLATE DATABASE_DEFAULT AS V FROM #f AS f2 WHERE {2} AND {3} AND {1} <> N'' GROUP BY {1} ORDER BY {1}) AS n) AS [{4}]" -f $at.Max, $f2, (& $match 'f2'), (& $cnt 'f2'), $at.Id
                }
            }
        }
        $ix = 'IX_f_' + ($g.Id -replace '[^A-Za-z0-9]', '_')
        $inc = @(@($g.Attributes | ForEach-Object { 'x_' + $_.Field }) + @($(if ($g.LabelField) { 'x_' + $g.LabelField })) + @('x_' + $Plan.Exempted) | Where-Object { $_ } | Select-Object -Unique | Where-Object { $kf -notcontains $_.Substring(2) })
        $text = "CREATE INDEX $ix ON #f ($((@($kf | ForEach-Object { 'x_' + $_ })) -join ', ')) INCLUDE ($($inc -join ', '));"
        if (@($g.Attributes).Count) {
            $text += @"

UPDATE s SET AttributesJson = (SELECT $($items -join ",`r`n       ")
    FROM #f AS f WHERE $(& $match 'f') AND $(& $cnt 'f')
    FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
FROM #s AS s WHERE s.GroupingId = N'$($g.Id)';
"@
        }
        if ($g.LabelField) {
            # the label: MAX's value (the largest under the collation, as the aggregate made it), its binary-first spelling
            $text += @"

UPDATE s SET Label = $(& $one ('x_' + $g.LabelField) 'f3' ('{0} AND {1} AND f3.x_{2} IS NOT NULL' -f (& $match 'f3'), (& $cnt 'f3'), $g.LabelField) -Desc)
FROM #s AS s WHERE s.GroupingId = N'$($g.Id)' AND s.Label IS NOT NULL;
"@
        }
        $text
    }
    $list = "GroupingId, Key1, Key2, Key3, Label, $($mCols -join ', '), AttributesJson"
    # #812: the groupings these rows hold -- a page whose grouping is not among them says the collection is being prepared
    $gids = ';' + ((@($Groupings | ForEach-Object { $_.Id })) -join ';') + ';'
    if ($Parts) {
        return [pscustomobject]@{ Def = $def; Cols = $cols; Used = $used.ToArray(); SelList = @($used | ForEach-Object { Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$_] -Plan $Plan })
            MDef = $mDef; List = $list; Ins = @($ins); Attr = @($attr); AkIns = $akIns.ToArray(); Gids = $gids }
    }
    if ($Changes) { return (Get-SISummaryGroupingChangesTail -Plan $Plan -Def $def -Cols $cols -Sel $sel -MDef $mDef -List $list -Ins $ins -Attr $attr -AkIns $akIns.ToArray() -Gids $gids) }
    if ($Lifecycle) {
        $insSingleVariant = @($ins | ForEach-Object { $_.Replace('CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v(Counted)', 'CROSS APPLY (VALUES (CONVERT(bit, 0))) AS v(Counted)') })
        $text = @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #f ($def);
INSERT #f ($($cols -join ', '))
SELECT $sel
FROM sidata.Finding AS f
JOIN sidata.FindingLifecycleRisk AS lr ON lr.CollectionId = f.CollectionId AND lr.FindingId = f.FindingId
WHERE f.CollectionId = @CollectionId;
CREATE TABLE #s (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Counted BIT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                 Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Label NVARCHAR(1000) NULL, $mDef, N1 FLOAT NULL, N2 FLOAT NULL, N3 FLOAT NULL, AttributesJson NVARCHAR(MAX) NULL);
$($insSingleVariant -join "`r`n")
$($attr -join "`r`n")
DECLARE @groups INT = (SELECT COUNT(*) FROM #s WHERE Counted = 0);
DECLARE @findings BIGINT = (SELECT COUNT_BIG(*) FROM #f);
BEGIN TRAN;
DELETE FROM sidata.SummaryGroupLifecycle WHERE CollectionId = @CollectionId;
INSERT sidata.SummaryGroupLifecycle (CollectionId, $list)
SELECT @CollectionId, $list FROM #s WHERE Counted = 0;
DELETE FROM sidata.SummaryGroupLifecycleState WHERE CollectionId = @CollectionId;
INSERT sidata.SummaryGroupLifecycleState (CollectionId, BuiltAt, DefinitionHash, Groups, Findings, Groupings) VALUES (@CollectionId, SYSUTCDATETIME(), @Hash, @groups, @findings, N'$($gids)');
COMMIT;
SELECT @groups;
"@
        # its own working tables (#lf / #ls): this statement runs AFTER the key figures, whose stepped run leaves its #f on a
        # session it shares -- a #f of an outer scope would be what the statements here bind to (found by the real-SQL test)
        return ([regex]::Replace([regex]::Replace($text, '#f\b', '#lf'), '#s\b', '#ls'))
    }
@"
SET NOCOUNT ON;
SET XACT_ABORT ON;
CREATE TABLE #f ($def);
INSERT #f ($($cols -join ', '))
SELECT $sel
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId$(Get-SISummaryGroupingLifecycleSql);
CREATE TABLE #s (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Counted BIT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                 Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Label NVARCHAR(1000) NULL, $mDef, N1 FLOAT NULL, N2 FLOAT NULL, N3 FLOAT NULL, AttributesJson NVARCHAR(MAX) NULL);
$($ins -join "`r`n")
$($attr -join "`r`n")
DECLARE @groups INT = (SELECT COUNT(*) FROM #s WHERE Counted = 0);
DECLARE @counted INT = (SELECT COUNT(*) FROM #s WHERE Counted = 1);
DECLARE @findings BIGINT = (SELECT COUNT_BIG(*) FROM #f);
BEGIN TRAN;
DELETE FROM sidata.SummaryGroup WHERE CollectionId = @CollectionId;
INSERT sidata.SummaryGroup (CollectionId, $list)
SELECT @CollectionId, $list FROM #s WHERE Counted = 0;
DELETE FROM sidata.SummaryGroupCounted WHERE CollectionId = @CollectionId;
INSERT sidata.SummaryGroupCounted (CollectionId, $list)
SELECT @CollectionId, $list FROM #s WHERE Counted = 1;
DELETE FROM sidata.SummaryGroupState WHERE CollectionId = @CollectionId;
INSERT sidata.SummaryGroupState (CollectionId, BuiltAt, DefinitionHash, Groups, CountedGroups, Findings, Groupings) VALUES (@CollectionId, SYSUTCDATETIME(), @Hash, @groups, @counted, @findings, N'$($gids)');
COMMIT;
SELECT @groups;
"@
}

function Get-SISummaryGroupingChangesTail {
    <#
        PURE. The -Changes statement of Get-SISummaryGroupingSqlText (#1334, Pro): the collection's findings (#f, one read of the
        narrow columns, as the full build), the CHANGED findings of both sides (#fx: the collection's findings whose state is in
        its change set, and @Prev's -- read through sidata.FindingAt -- whose state is in it), the groups they stand in (#ak),
        those groups computed again exactly as the full build computes them, every other group CARRIED from @Prev's stored rows,
        and the result compared -- every column, byte for byte -- with the collection's stored rows (the full build). Nothing
        is written. Not checked (-1) when @Prev's or the collection's stored rows are not of this definition and fresh, or the
        collection's change set is not against @Prev.
    #>
    param($Plan, [string]$Def, [string[]]$Cols, [string]$Sel, [string]$MDef, [string]$List, [object[]]$Ins, [object[]]$Attr, [object[]]$AkIns, [string]$Gids)
    $life = Get-SISummaryGroupingLifecycleSql
    $mCols = @($Plan.Measures | ForEach-Object { $_.Id })
    $hcols = @('GroupingId', 'Key1', 'Key2', 'Key3', 'Label') + $mCols + @('AttributesJson')
    $part = { param($a, $c) 'CASE WHEN {0}.[{1}] IS NULL THEN 0x00 ELSE 0x01 + CAST(DATALENGTH({0}.[{1}]) AS binary(4)) + CAST({0}.[{1}] AS varbinary(max)) END' -f $a, $c }
    $h = { param($a) "HASHBYTES('SHA2_256', " + ((@($hcols | ForEach-Object { & $part $a $_ })) -join ' + ') + ')' }
    $gid = $Gids.Replace("'", "''")
@"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @P INT = CONVERT(int, @Prev);
IF NOT EXISTS (SELECT 1 FROM sidata.SummaryGroupState AS ps JOIN sidata.Collection AS pc ON pc.CollectionId = ps.CollectionId
               WHERE ps.CollectionId = @P AND ps.DefinitionHash = @Hash AND ps.Groupings = N'$gid' AND ps.BuiltAt >= ISNULL(pc.DerivedAt, ps.BuiltAt) AND ps.BuiltAt >= ISNULL(pc.ContextAt, ps.BuiltAt) AND ps.BuiltAt >= ISNULL(pc.ResolvedAt, ps.BuiltAt) AND ps.BuiltAt >= ISNULL(pc.CiLifecycleAt, ps.BuiltAt))
   OR NOT EXISTS (SELECT 1 FROM sidata.SummaryGroupState AS cs JOIN sidata.Collection AS cc ON cc.CollectionId = cs.CollectionId
               WHERE cs.CollectionId = @CollectionId AND cs.DefinitionHash = @Hash AND cs.Groupings = N'$gid' AND cs.BuiltAt >= ISNULL(cc.DerivedAt, cs.BuiltAt) AND cs.BuiltAt >= ISNULL(cc.ContextAt, cs.BuiltAt) AND cs.BuiltAt >= ISNULL(cc.ResolvedAt, cs.BuiltAt) AND cs.BuiltAt >= ISNULL(cc.CiLifecycleAt, cs.BuiltAt))
   OR NOT EXISTS (SELECT 1 FROM sidata.HistoryRun AS hr WHERE hr.CollectionId = @CollectionId AND hr.PrevCollectionId = @P AND hr.State IN (N'written', N'verified'))
BEGIN SELECT CONVERT(bigint, -1) AS [Rows], CONVERT(bigint, -1) AS Differences, CAST(NULL AS nvarchar(1000)) AS Detail; RETURN; END;
CREATE TABLE #f ($Def);
INSERT #f ($($Cols -join ', '))
SELECT $Sel
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId$life;
CREATE TABLE #fx ($Def);
INSERT #fx ($($Cols -join ', '))
SELECT $Sel
FROM sidata.Finding AS f JOIN sidata.FindingStateMember AS hm ON hm.CollectionId = f.CollectionId AND hm.FindingId = f.FindingId
WHERE f.CollectionId = @CollectionId AND hm.StateId IN (SELECT d.StateId FROM sidata.FindingStateDelta AS d WHERE d.CollectionId = @CollectionId AND d.PrevCollectionId = @P)$life;
INSERT #fx ($($Cols -join ', '))
SELECT $Sel
FROM sidata.FindingAt(@P) AS f JOIN sidata.FindingStateMember AS hm ON hm.CollectionId = @P AND hm.FindingId = f.FindingId
WHERE hm.StateId IN (SELECT d.StateId FROM sidata.FindingStateDelta AS d WHERE d.CollectionId = @CollectionId AND d.PrevCollectionId = @P)$life;
CREATE TABLE #ak (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                  Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
$($AkIns -join "`r`n")
CREATE INDEX ix ON #ak (GroupingId, Key1, Key2, Key3);
CREATE TABLE #s (GroupingId VARCHAR(40) COLLATE DATABASE_DEFAULT NOT NULL, Counted BIT NOT NULL, Key1 NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                 Key2 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Key3 NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Label NVARCHAR(1000) NULL, $MDef, N1 FLOAT NULL, N2 FLOAT NULL, N3 FLOAT NULL, AttributesJson NVARCHAR(MAX) NULL);
$($Ins -join "`r`n")
$($Attr -join "`r`n")
DECLARE @recomputed BIGINT = (SELECT COUNT_BIG(*) FROM #s);
-- every group no changed finding stands in: carried from @Prev's stored rows as they are
INSERT #s (GroupingId, Counted, Key1, Key2, Key3, Label, $($mCols -join ', '), AttributesJson)
SELECT g.GroupingId, CONVERT(bit, 0), g.Key1, g.Key2, g.Key3, g.Label, $((@($mCols | ForEach-Object { 'g.' + $_ })) -join ', '), g.AttributesJson
FROM sidata.SummaryGroup AS g WHERE g.CollectionId = @P
  AND NOT EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = g.GroupingId AND ak.Key1 = g.Key1 AND ak.Key2 = g.Key2 AND ak.Key3 = g.Key3);
INSERT #s (GroupingId, Counted, Key1, Key2, Key3, Label, $($mCols -join ', '), AttributesJson)
SELECT g.GroupingId, CONVERT(bit, 1), g.Key1, g.Key2, g.Key3, g.Label, $((@($mCols | ForEach-Object { 'g.' + $_ })) -join ', '), g.AttributesJson
FROM sidata.SummaryGroupCounted AS g WHERE g.CollectionId = @P
  AND NOT EXISTS (SELECT 1 FROM #ak AS ak WHERE ak.GroupingId = g.GroupingId AND ak.Key1 = g.Key1 AND ak.Key2 = g.Key2 AND ak.Key3 = g.Key3);
SELECT s.Counted, s.GroupingId, $(& $h 's') AS H INTO #new FROM #s AS s;
SELECT CONVERT(bit, 0) AS Counted, o.GroupingId, $(& $h 'o') AS H INTO #old FROM sidata.SummaryGroup AS o WHERE o.CollectionId = @CollectionId
UNION ALL SELECT CONVERT(bit, 1), o.GroupingId, $(& $h 'o') FROM sidata.SummaryGroupCounted AS o WHERE o.CollectionId = @CollectionId;
SELECT COALESCE(a.Counted, b.Counted) AS Counted, COALESCE(a.GroupingId, b.GroupingId) AS GroupingId INTO #d
FROM (SELECT Counted, GroupingId, H, COUNT(*) AS N FROM #new GROUP BY Counted, GroupingId, H) AS a
FULL JOIN (SELECT Counted, GroupingId, H, COUNT(*) AS N FROM #old GROUP BY Counted, GroupingId, H) AS b ON b.Counted = a.Counted AND b.GroupingId = a.GroupingId AND b.H = a.H
WHERE a.H IS NULL OR b.H IS NULL OR a.N <> b.N;
SELECT (SELECT COUNT_BIG(*) FROM #new) AS [Rows], (SELECT COUNT_BIG(*) FROM #d) AS Differences,
       (SELECT STRING_AGG(CONVERT(nvarchar(max), CONCAT(x.GroupingId, N': ', x.N)), N'; ') FROM (SELECT GroupingId, COUNT(*) AS N FROM #d GROUP BY GroupingId) AS x) AS Detail,
       @recomputed AS Recomputed;
"@
}
# ---------------------------------------------------------------------------------------------------------------------
#  READING THE RESULT (both editions): one grouping's rows, the most findings first
# ---------------------------------------------------------------------------------------------------------------------

function Select-SISummaryGroupingRows {
    <# PURE. The rows of one grouping and variant from a result of Invoke-SISummaryGrouping, sorted: most findings, then the key. #>
    param([AllowEmptyCollection()][object[]]$Result = @(), [Parameter(Mandatory)][string]$GroupingId, [bool]$Counted = $false, [int]$Top = 0)
    $r = @($Result | Where-Object { $_ -and $_.GroupingId -eq $GroupingId -and [bool]$_.Counted -eq $Counted } |
        Sort-Object -Property @{ Expression = { [long]$_.Findings }; Descending = $true }, @{ Expression = { [string]$_.Key1 } }, @{ Expression = { [string]$_.Key2 } }, @{ Expression = { [string]$_.Key3 } })
    if ($Top -gt 0) { return @($r | Select-Object -First $Top) }
    $r
}
