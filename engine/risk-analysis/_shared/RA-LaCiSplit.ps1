#Requires -Version 5.1
#######################################################################################################
#  SecurityInsight - Risk Analysis engine
#  3.1.121: the query of a report that Log Analytics refuses as too heavy because it builds the whole CI lookup (twice:
#  _ciLink and _subTierG) in one question. Loaded by RA-LaPartedRead.ps1; used for a report's own query only.
#
#  Why the result cut cannot help: every part of it builds both lookups again. Why the source cut must not be used: a
#  finding whose CI is in another part would come back without its tier, its CMDB values and its scope -- a wrong row.
#
#  What is done instead -- the SAME query text, asked with less work, and the same rows:
#    1. the subscription tiers (_subTierG) alone, cut at the source, the parts merged by their minimum;
#    2. which CIs the findings need: for every finding its own key and its PARENT's key (a child resource no CI links takes
#       its parent's tier), matched against _ciLink cut at the source -- the answer is only CI ids and the group of findings;
#    3. the report's query itself, with _ciLink limited to those CI ids (at the block's own first filter, so the block runs
#       unchanged) and _subTierG as the values of step 1. When the ids are too many for one request the findings are read in
#       groups; a group's ids hold the parents of its findings, wherever the parent's own finding is.
#  The findings and the CI build must be the same before and after: when a new one arrived meanwhile the read starts again.
#  3.1.122: and what came back is compared with the whole result, like every report read in parts (Complete-RALaReportParts):
#  not equal = read once more, then NOT COMPLETE. When the whole can't be counted, a report with one row per finding is ACCOUNTED
#  FOR instead (Compare-RALaCiSplitRead): every finding of the snapshot, without the asset list, against what each request says
#  it did with it. Neither can be answered = the rows are used, the report is NOT VERIFIED in this run and nothing that is
#  missing from it is closed.
#  PowerShell 5.1-safe: no ternary, no null-conditional.
#######################################################################################################

$script:RALaCiSplitGroups = 1024          # the groups the findings are hashed into (packed into as few requests as fit)
$script:RALaCiSplitMaxIdChars = 500000    # the CI ids of one request, in characters
$script:RALaCiSplitManyCis = 200000       # from this many assets the list of needed assets starts in 4 parts (233,010: refused in 1 and 2)
# a finding by what it is: its key in the snapshot (the accepted-snapshot rule's _siKey), as a number
$script:RALaCiSplitFindingKey = 'abs(hash(strcat(tostring(column_ifexists("PrimaryEntityId", "")), "|", tostring(column_ifexists("RowKind", "")), "|", tolower(tostring(column_ifexists("ResourceIdLower", ""))), "|", tolower(tostring(column_ifexists("AssessmentKey", "")))))) % 1000000007'

function Get-RALaLetStatement {
    <# PURE. The span of `let <name> = ... ;` in a query: @{ Start; Length; Text }, $null when it is not there. A statement
       ends at the first line that ends with ';' (comment lines do not count). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Query, [Parameter(Mandatory)][string]$Name)
    $m = [regex]::Match($Query, '(?m)^[ \t]*let[ \t]+' + [regex]::Escape($Name) + '[ \t]*=')
    if (-not $m.Success) { return $null }
    $e = [regex]::Match($Query.Substring($m.Index), '(?m)^(?![ \t]*//).*;[ \t]*\r?$')
    if (-not $e.Success) { return $null }
    $len = $e.Index + $e.Length
    return @{ Start = $m.Index; Length = $len; Text = $Query.Substring($m.Index, $len) }
}

function Get-RALaCiSplitPlan {
    <#
        PURE. Can this report's query be asked with the CI lookup limited to the CIs its findings need? Only the shape this
        file knows: the findings in _rec (with _k and DeviceKey), _ciLink joined on _k and on the parent key, _subTierG by
        _sub, each CI block with its one anchor. Returns @{ Can; Head (every statement before the final one, without
        _subTierG); Main (the final statement); SubTier; Link; Rec; CanGroup }. CanGroup = $false when the final statement
        puts findings together (summarize, count, distinct, top ...): its findings must then be read in ONE request, because
        rows of two groups would be two rows of one result.
    #>
    param([AllowEmptyString()][string]$Query = '')
    $no = @{ Can = $false }
    $link = Get-RALaLetStatement -Query $Query -Name '_ciLink'
    $sub = Get-RALaLetStatement -Query $Query -Name '_subTierG'
    $rec = Get-RALaLetStatement -Query $Query -Name '_rec'
    if ($null -eq $link -or $null -eq $sub -or $null -eq $rec) { return $no }
    $anchor = [regex]::Escape('| where isnotempty(_ciId)')
    if ([regex]::Matches($Query, $anchor).Count -ne 2) { return $no }
    if ([regex]::Matches($link.Text, $anchor).Count -ne 1 -or [regex]::Matches($sub.Text, $anchor).Count -ne 1) { return $no }
    if ($link.Text -notmatch '\|\s*project\s+_ciKey\s*,\s*si_ci_id\s*=\s*_ciId\b') { return $no }
    if ($sub.Text -notmatch '\|\s*summarize\s+Tier_BySub\s*=\s*min\(.*\)\s+by\s+_sub\s*;\s*$') { return $no }
    if ($rec.Text -notmatch '\b_k\s*=' -or $rec.Text -notmatch '\bDeviceKey\s*=') { return $no }
    if (-not ($link.Start -lt $rec.Start -and $rec.Start -lt $sub.Start)) { return $no }
    $end = $sub.Start + $sub.Length
    $main = $Query.Substring($end)
    if ($main -match '(?m)^[ \t]*let[ \t]') { return $no }
    # the two joins this file knows how to feed -- another use of the lookup would need keys that are not asked for
    if ($main -notmatch '\(_ciLink\)\s+on\s+\$left\._k\s*==\s*\$right\._ciKey') { return $no }
    if ([regex]::Matches($main, '\b_ciLink\b').Count -ne 2) { return $no }
    if ($main -notmatch '_kp\s*=\s*iff\(isempty\(si_ci_id\)\s+and\s+array_length\(_seg\)\s*>\s*9,\s*strcat_array\(array_slice\(_seg,\s*0,\s*array_length\(_seg\)\s*-\s*3\),\s*"/"\),\s*""\)') { return $no }
    $together = $main -match '(?m)^[ \t]*\|[ \t]*(summarize|count|distinct|top|top-nested|take|limit|sample|serialize|make-series|partition)\b'
    return @{ Can = $true; Head = $Query.Substring(0, $sub.Start); Main = $main; SubTier = $sub.Text; Link = $link.Text; Rec = $rec.Text; CanGroup = (-not $together); Excluded = $(if ($together) { '' } else { Get-RALaCiSplitExcluded -Main $main }) }
}

function Get-RALaCiSplitExcluded {
    <# PURE. The KQL that says a finding (a row of _rec) is left out by the excluded configuration ids. '' = the final statement
       leaves rows out in a way this file does not know: such a report is never accounted for. Known are the scope of the
       asset, the exclusion line of the report, and the engine's own last filter (Add-RAFinalScopeFilter), whose
       ConfigurationId is the AssessmentKey. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Main)
    $n = [regex]::Matches($Main, '(?m)^[ \t]*\|[ \t]*where\b').Count
    if ([regex]::Matches($Main, '(?m)^[ \t]*\|[ \t]*where coalesce\(si_in_scope_, true\)[ \t]*\r?$').Count -ne 1) { return '' }
    if ([regex]::Matches($Main, '(?m)^[ \t]*\|[ \t]*where not \(Recommendation in \(SI_ExcludedConfigurationIds\)\) and not \(AssessmentKey in \(SI_ExcludedConfigurationIds\)\)[ \t]*\r?$').Count -ne 1) { return '' }
    $x = 'Recommendation in (SI_ExcludedConfigurationIds) or AssessmentKey in (SI_ExcludedConfigurationIds)'
    $last = [regex]::Matches($Main, '(?m)^\| where not\(tostring\(column_ifexists\("ConfigurationId", ""\)\) in \((?<ids>dynamic\(\[.*\]\))\)\)[ \t]*\r?$')
    if ($last.Count -gt 1 -or $n -ne (2 + $last.Count)) { return '' }
    if ($last.Count -eq 1) {
        if ($Main -notmatch '(?m)^[ \t]*\|[ \t]*extend ConfigurationId\s*=\s*AssessmentKey[ \t]*\r?$') { return '' }
        $x += ' or tostring(AssessmentKey) in ({0})' -f $last[0].Groups['ids'].Value
    }
    return $x
}

function Get-RALaCiSplitSubTierQuery {
    <# PURE. Step 1: the subscription tiers on their own (the block, asked for its rows). _siR: the row as a number, for
       -Count: how many rows there are and the sum of _siR. #>
    param([Parameter(Mandatory)][hashtable]$Plan, [switch]$Count)
    return ($Plan.SubTier + "`n_subTierG`n" + '| extend _siR = abs(hash(strcat(_sub, "|", tostring(Tier_BySub)))) % 1000000007' + $(if ($Count) { "`n| summarize SIRows = count(), SIKeySum = sum(_siR)" } else { '' }))
}

function Get-RALaCiSplitNeedQuery {
    <# PURE. Step 2: the CI ids the findings need, with the group of the findings that need them. Every parent key is asked
       for, also when the finding has a CI of its own: an extra CI joins no finding, a missing one would lose a tier.
       _siH: the key the CI was found by, as a number; _siR: the row as a number, for -Count (the rows and the sum of _siR). #>
    param([Parameter(Mandatory)][hashtable]$Plan, [switch]$Count)
    return ($Plan.Head + "`n" + (Get-RALaCiSplitKeysLet) + @"

_ciLink
| project _ciKey, si_ci_id
| join kind=inner (_siNeed) on _ciKey
| extend _siH = abs(hash(_ciKey)) % 1000000007
| distinct si_ci_id, _siG, _siH
| extend _siR = abs(hash(strcat(si_ci_id, "|", tostring(_siG), "|", tostring(_siH)))) % 1000000007
"@ + $(if ($Count) { "`n| summarize SIRows = count(), SIKeySum = sum(_siR)" } else { '' }))
}

function Get-RALaCiSplitKeysLet {
    <# PURE. _siNeed: every key a finding looks its asset up by (its own and its parent's), with the finding's group. #>
    return (@"
let _siNeed = _rec
    | extend _siG = abs(hash(DeviceKey)) % $($script:RALaCiSplitGroups), _siSeg = split(_k, "/")
    | project _siG, _siKeys = pack_array(_k, iff(array_length(_siSeg) > 9, strcat_array(array_slice(_siSeg, 0, array_length(_siSeg) - 3), "/"), ""))
    | mv-expand _ciKey = _siKeys to typeof(string)
    | where isnotempty(_ciKey)
    | distinct _ciKey, _siG;
"@)
}

function Get-RALaCiSplitFindingsQuery {
    <# PURE. Every finding of the snapshot in one row, WITHOUT the asset list: how many, and the sum of their keys. #>
    param([Parameter(Mandatory)][hashtable]$Plan)
    return ($Plan.Head + "`n_rec`n| summarize SIFindings = count(), SIFindingSum = sum($($script:RALaCiSplitFindingKey))")
}

function Get-RALaCiSplitAccountMain {
    <# PURE. The final statement that asks one request what it did with its findings, in one row: how many it started from and
       the sum of their keys; how many are left out because their asset SAYS it is out of scope (never "the rest", and never
       a finding whose asset was not found); how many by the excluded configuration ids; how many have no asset; and by how
       many keys (with their sum) an asset was found. The scope is asked as the report asks it: of the asset the finding's OWN
       key finds, an empty scope = in scope; a parent gives a child its tier, never its scope. #>
    param([Parameter(Mandatory)][hashtable]$Plan)
    return ((Get-RALaCiSplitKeysLet) + @"

_rec
| join kind=leftouter (_ciLink | project _ciKey, si_ci_id, si_in_scope_) on `$left._k == `$right._ciKey
| extend _siOut = (isnotempty(si_ci_id) and not(coalesce(si_in_scope_, true))), _siEx = ($($Plan.Excluded))
| summarize SIFindings = count(), SIFindingSum = sum($($script:RALaCiSplitFindingKey)), SIOutOfScope = countif(_siOut), SIExcluded = countif(not(_siOut) and _siEx), SINoAsset = countif(isempty(si_ci_id))
| extend _siOne = 1
| join kind=leftouter (
    _ciLink
    | project _ciKey
    | join kind=inner (_siNeed) on _ciKey
    | extend _siH = abs(hash(_ciKey)) % 1000000007
    | distinct _siG, _siH
    | summarize SIKeys = count(), SIKeysSum = sum(_siH)
    | extend _siOne = 1
  ) on _siOne
| project SIFindings, SIFindingSum, SIOutOfScope, SIExcluded, SINoAsset, SIKeys, SIKeysSum
"@)
}

function Get-RALaCiSplitStampQuery {
    <# PURE. The newest CI build and the findings' snapshot: the same before and after = every read saw the same data. #>
    param([Parameter(Mandatory)][hashtable]$Plan)
    $upTo = $Plan.Head.Substring(0, $Plan.Head.LastIndexOf($Plan.Rec, [StringComparison]::Ordinal))
    if ($null -eq (Get-RALaLetStatement -Query $upTo -Name '_recLatest')) { $snap = '""' } else { $snap = 'tostring(_recLatest)' }
    # _siCis: the rows of that build (how large the asset list is, and whether rows of the same build were still arriving)
    return ($upTo + "`nprint _siBuild = tostring(toscalar(SI_CI_CL | where TimeGenerated > ago(30d) | summarize max(todatetime(si_collection_time)))), _siSnap = $snap, _siCis = tolong(toscalar(SI_CI_CL | where TimeGenerated > ago(30d) | where todatetime(si_collection_time) == toscalar(SI_CI_CL | where TimeGenerated > ago(30d) | summarize max(todatetime(si_collection_time))) | count))")
}

function ConvertTo-RALaCiSplitLiteral {
    <# PURE. One string as a KQL literal. #>
    param([AllowEmptyString()][string]$Value)
    return ('"' + $Value.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t') + '"')
}

function Get-RALaCiSplitMainQuery {
    <# PURE. Step 3: the report's query, _ciLink limited to -Ids at its own first filter, _subTierG as the values read.
       -Groups: only the findings of those groups ($null = every finding). -Main: another final statement over the same
       findings and assets (Get-RALaCiSplitAccountMain). #>
    param([Parameter(Mandatory)][hashtable]$Plan, [AllowEmptyCollection()][string[]]$Ids = @(), [Parameter(Mandatory)][string]$SubTierLet, [AllowNull()][int[]]$Groups, [string]$Main = '')
    $anchor = '| where isnotempty(_ciId)'
    $f = if (@($Ids).Count -eq 0) { ' | where 1 == 0' } else { ' | where _ciId in (' + ((@($Ids) | ForEach-Object { ConvertTo-RALaCiSplitLiteral $_ }) -join ',') + ')' }
    $at = $Plan.Link.IndexOf($anchor, [StringComparison]::Ordinal) + $anchor.Length
    $link = $Plan.Link.Substring(0, $at) + $f + $Plan.Link.Substring($at)
    $rec = $Plan.Rec
    if ($null -ne $Groups) {
        $semi = $rec.LastIndexOf(';')
        $rec = $rec.Substring(0, $semi) + "`n| where (abs(hash(DeviceKey)) % $($script:RALaCiSplitGroups)) in (" + (@($Groups) -join ',') + ")`n" + $rec.Substring($semi)
    }
    # (positions, never a text replace: an id or a block that looks like another one is not touched)
    $head = $Plan.Head
    $l = $head.IndexOf($Plan.Link, [StringComparison]::Ordinal); $r = $head.LastIndexOf($Plan.Rec, [StringComparison]::Ordinal)
    $head = $head.Substring(0, $l) + $link + $head.Substring($l + $Plan.Link.Length, $r - $l - $Plan.Link.Length) + $rec + $head.Substring($r + $Plan.Rec.Length)
    return ($head + "`n" + $SubTierLet + "`n" + $(if ($Main) { $Main } else { $Plan.Main }))
}

function Get-RALaCiSplitCell {
    <# PURE. One cell of a row (an object or a dictionary). #>
    param($Row, [Parameter(Mandatory)][string]$Name)
    if ($Row -is [System.Collections.IDictionary]) { return $Row[$Name] }
    $p = $Row.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function ConvertTo-RALaCiSplitSubTierLet {
    <# PURE. The rows of _subTierG (from one or more parts) as the same table: one row per subscription, the lowest tier. #>
    param([AllowNull()][object[]]$Rows)
    $by = New-Object 'System.Collections.Generic.SortedDictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $s = [string](Get-RALaCiSplitCell -Row $r -Name '_sub')
        if (-not $s) { continue }
        $t = Get-RALaCiSplitCell -Row $r -Name 'Tier_BySub'
        $v = $null; if ($null -ne $t -and "$t" -ne '') { $v = [int]$t }
        if (-not $by.ContainsKey($s)) { $by[$s] = $v } elseif ($null -ne $v -and ($null -eq $by[$s] -or $v -lt [int]$by[$s])) { $by[$s] = $v }
    }
    $cells = @(foreach ($k in $by.Keys) { '{0},{1}' -f (ConvertTo-RALaCiSplitLiteral $k), $(if ($null -eq $by[$k]) { 'int(null)' } else { [string]$by[$k] }) })
    return ('let _subTierG = datatable(_sub:string, Tier_BySub:int) [' + ($cells -join ",`n") + '];')
}

function Get-RALaCiSplitPacks {
    <# PURE. The groups of findings packed into as few requests as the ids fit in. -Need: group -> its set of CI ids. Every
       group is in exactly one pack, also a group that needs no CI. One pack = @{ Groups ($null = all); Ids }. #>
    param([Parameter(Mandatory)][hashtable]$Need, [bool]$CanGroup = $true, [long]$MaxChars = $script:RALaCiSplitMaxIdChars, [int]$GroupCount = $script:RALaCiSplitGroups)
    $new = { @{ Groups = (New-Object System.Collections.Generic.List[int]); Ids = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)); Chars = 0L } }
    $packs = New-Object System.Collections.Generic.List[object]
    $cur = & $new
    for ($g = 0; $g -lt $GroupCount; $g++) {
        $ids = @(); if ($Need.ContainsKey($g)) { $ids = @($Need[$g]) }
        $add = 0L; foreach ($i in $ids) { if (-not $cur.Ids.Contains($i)) { $add += $i.Length + 3 } }
        if ($cur.Groups.Count -gt 0 -and ($cur.Chars + $add) -gt $MaxChars) { $packs.Add($cur); $cur = & $new }
        $cur.Groups.Add($g)
        foreach ($i in $ids) { if ($cur.Ids.Add($i)) { $cur.Chars += $i.Length + 3 } }
    }
    $packs.Add($cur)
    if ($packs.Count -eq 1) { return , @(@{ Groups = $null; Ids = @($cur.Ids) }) }
    if (-not $CanGroup) { return , @() }   # its findings belong in one request and the ids do not fit in one
    return , @(foreach ($p in $packs) { @{ Groups = $p.Groups.ToArray(); Ids = @($p.Ids) } })
}

function Get-RALaCiSplitSums {
    <# PURE. What was received, as the source counts it: the rows, those with a tier, the sum of -Column (a row without it is
       said in NoKey: nothing can be equal then). #>
    param([AllowNull()][object[]]$Rows, [Parameter(Mandatory)][string]$Column)
    [long]$n = 0; [long]$t = 0; [long]$s = 0; [long]$no = 0
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $n++
        if ("$(Get-RALaCiSplitCell -Row $r -Name 'CriticalityTier')" -ne '') { $t++ }
        $k = Get-RALaCiSplitCell -Row $r -Name $Column
        if ("$k" -eq '') { $no++ } else { $s += [long]$k }
    }
    return @{ Rows = $n; Tiered = $t; Sum = $s; NoKey = $no }
}

function Compare-RALaCiSplitRead {
    <#
        3.1.122. Is a report read by the split whole, when the whole result can't be counted? Every finding is ACCOUNTED FOR,
        with questions that each hold no more assets than a request of the read itself:
          1. the subscription tiers and the needed assets, piece by piece: the source's count and sum = what was received
          2. each request: the source's rows, rows with a tier and sum over what the rows say = what was received
          3. each request: the assets were found by exactly the keys step 1 found them by (an asset lost from the list is a
             difference here, never "out of scope" and never "no asset")
          4. each request: its findings = rows received + out of scope + excluded, each of the three COUNTED, none the rest
          5. all requests together: the findings and the sum of their keys = the whole snapshot's, asked without the assets
          6. the data is the one that was read, and it did not change while it was checked
        WEAKER than the count of the whole result in one point: the whole is never worked out a second time without the
        split, so that the needed assets give the same rows as all assets is held by the tests, not proven in the run.
        -Got: what Invoke-RALaCiSplitRead returned. Returns @{ Verdict; Why; Said }: 'equal'; 'different' (a number differs);
        'none' (a question had no answer, or the report leaves rows out in a way that is not known).
    #>
    param([Parameter(Mandatory)][hashtable]$Plan, [Parameter(Mandatory)][hashtable]$Got, [Parameter(Mandatory)][scriptblock]$Read,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $none = { param($w) @{ Verdict = 'none'; Why = $w; Said = '' } }
    $diff = { param($w) @{ Verdict = 'different'; Why = $w; Said = '' } }
    if (-not $Plan.CanGroup -or -not $Plan.Excluded) { return (& $none 'its findings can''t be accounted for one by one') }
    # one row of numbers; no answer, or a number missing, throws
    $ask = {
        param([string]$Q, [string[]]$Names)
        $a = @((Invoke-RALaPartedRead -Query $Q -Read $Read -What 'the report''s query' -Sleep $Sleep -Whole).Rows)
        if ($a.Count -ne 1) { throw 'the source''s count came back without a number' }
        $o = @{}
        foreach ($k in $Names) {
            $v = Get-RALaCiSplitCell -Row $a[0] -Name $k
            if ("$v" -eq '') { if ($k -like '*Sum') { $v = 0 } else { throw 'the source''s count came back without a number' } }   # no rows: the sum of nothing
            $o[$k] = [long]$v
        }
        return $o
    }
    # the source's count of a list, piece by piece as it was read
    $askList = {
        param([string]$Q, [int]$Parts)
        $t = @{ SIRows = 0L; SIKeySum = 0L }
        for ($i = 0; $i -lt $Parts; $i++) {
            $x = & $ask $(if ($Parts -eq 1) { $Q } else { Get-RALaSourcePartQuery -Query $Q -Parts $Parts -Part $i }) @('SIRows', 'SIKeySum')
            $t.SIRows += $x.SIRows; $t.SIKeySum += $x.SIKeySum
        }
        return $t
    }
    try {
        foreach ($l in @(@{ N = 'subscription tier(s)'; Q = (Get-RALaCiSplitSubTierQuery -Plan $Plan -Count); G = $Got.SubTier }, @{ N = 'needed asset(s)'; Q = (Get-RALaCiSplitNeedQuery -Plan $Plan -Count); G = $Got.NeedList })) {
            $x = & $askList $l.Q ([int]$l.G.Parts)
            if ($l.G.NoKey -gt 0 -or $x.SIRows -ne $l.G.Rows -or $x.SIKeySum -ne $l.G.Sum) { return (& $diff ('the source holds {0} {1} for it, the run retrieved {2}{3}' -f $x.SIRows, $l.N, $l.G.Rows, $(if ($x.SIRows -eq $l.G.Rows) { ', but they are not the same' } else { '' }))) }
        }
        $all = @{ SIFindings = 0L; SIFindingSum = 0L; SIOutOfScope = 0L; SIExcluded = 0L; SINoAsset = 0L; SIKeys = 0L }
        [long]$received = 0; [long]$tiered = 0
        $account = Get-RALaCiSplitAccountMain -Plan $Plan
        foreach ($p in $Got.Packs) {
            $c = & $ask ((Get-RALaCiSplitMainQuery -Plan $Plan -Ids $p.Ids -SubTierLet $Got.SubLet -Groups $p.Groups) + "`n" + $script:RALaReportCheckLine) @('SIRows', 'SITiered', 'SIKeySum')
            if ($c.SIRows -ne $p.Sums.Rows) { return (& $diff ('the source holds {0} row(s) for one of its requests, the run retrieved {1}' -f $c.SIRows, $p.Sums.Rows)) }
            if ($c.SITiered -ne $p.Sums.Tiered) { return (& $diff ('the source holds {0} row(s) for one of its requests, the run retrieved {1}, but {2} of the source''s have a tier and {3} of the run''s' -f $c.SIRows, $p.Sums.Rows, $c.SITiered, $p.Sums.Tiered)) }
            if ($p.Sums.NoKey -gt 0 -or $c.SIKeySum -ne $p.Sums.Sum) { return (& $diff ('the source holds {0} row(s) for one of its requests, the run retrieved {1}, but they are not the same rows' -f $c.SIRows, $p.Sums.Rows)) }
            $a = & $ask (Get-RALaCiSplitMainQuery -Plan $Plan -Ids $p.Ids -SubTierLet $Got.SubLet -Groups $p.Groups -Main $account) @('SIFindings', 'SIFindingSum', 'SIOutOfScope', 'SIExcluded', 'SINoAsset', 'SIKeys', 'SIKeysSum')
            if ($a.SIKeys -ne $p.Keys -or $a.SIKeysSum -ne $p.KeysSum) { return (& $diff ('one of its requests found its assets by {0} key(s), the asset list has {1}{2}' -f $a.SIKeys, $p.Keys, $(if ($a.SIKeys -eq $p.Keys) { ', but not the same' } else { '' }))) }
            if ($a.SIFindings -ne ($p.Sums.Rows + $a.SIOutOfScope + $a.SIExcluded)) { return (& $diff ('one of its requests started from {0} finding(s): {1} retrieved, {2} out of scope, {3} excluded' -f $a.SIFindings, $p.Sums.Rows, $a.SIOutOfScope, $a.SIExcluded)) }
            foreach ($k in @($all.Keys)) { $all[$k] += $a[$k] }
            $received += $p.Sums.Rows; $tiered += $p.Sums.Tiered
        }
        $w = & $ask (Get-RALaCiSplitFindingsQuery -Plan $Plan) @('SIFindings', 'SIFindingSum')
        if ($w.SIFindings -ne $all.SIFindings -or $w.SIFindingSum -ne $all.SIFindingSum) { return (& $diff ('the source holds {0} finding(s) for this report, its requests account for {1}{2}' -f $w.SIFindings, $all.SIFindings, $(if ($w.SIFindings -eq $all.SIFindings) { ', but they are not the same' } else { '' }))) }
        $end = Invoke-RALaCiSplitStamp -Plan $Plan -Read $Read -Sleep $Sleep
        if ($end.Text -cne $Got.Stamp.Text -or $end.Cis -ne $Got.Stamp.Cis) { return (& $diff 'its data changed while it was checked') }
    } catch { return (& $none ('its findings could not be accounted for ({0})' -f (("$($_.Exception.Message)" -split "`n") | Select-Object -First 1).Trim())) }
    $said = [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0:N0} finding(s) in the snapshot = {1:N0} retrieved ({2:N0} with a tier) + {3:N0} out of scope + {4:N0} excluded; {5:N0} without an asset; {6:N0} asset key(s) found; {7:N0} request(s)',
        $all.SIFindings, $received, $tiered, $all.SIOutOfScope, $all.SIExcluded, $all.SINoAsset, $all.SIKeys, @($Got.Packs).Count)
    return @{ Verdict = 'equal'; Why = ''; Said = $said }
}

function Invoke-RALaCiSplitStamp {
    <# The stamp, asked: @{ Text (the CI build and the snapshot); Cis (the assets of that build) }. #>
    param([Parameter(Mandatory)][hashtable]$Plan, [Parameter(Mandatory)][scriptblock]$Read, [string]$What = 'the report''s query', [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $byResult = [pscustomobject]@{ Can = $false; Anchor = ''; DedupeColumn = '' }
    $o = @((Invoke-RALaPartedRead -Query (Get-RALaCiSplitStampQuery -Plan $Plan) -Read $Read -What $What -Source $byResult -Sleep $Sleep).Rows)
    if ($o.Count -ne 1) { throw (New-RALaServiceBusyError -What $What) }
    $n = Get-RALaCiSplitCell -Row $o[0] -Name '_siCis'
    $cis = 0L; if ("$n" -ne '') { $cis = [long]$n }
    return @{ Text = ('{0}|{1}' -f (Get-RALaCiSplitCell -Row $o[0] -Name '_siBuild'), (Get-RALaCiSplitCell -Row $o[0] -Name '_siSnap')); Cis = $cis }
}

function Invoke-RALaCiSplitRead {
    <#
        The three steps. -Read { param($Kql) rows } is the reader. Returns @{ Rows; Parts } and what Compare-RALaCiSplitRead
        compares (Packs, SubLet, SubTier, NeedList, Stamp); $null when the query's findings belong in one request and their CI
        ids do not fit in one (the caller goes on as before). Any part that cannot be read throws: never fewer rows, never a
        row without its CI.
    #>
    param([Parameter(Mandatory)][hashtable]$Plan, [Parameter(Mandatory)][scriptblock]$Read, [string]$What = 'the report''s query',
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          # the column of the query its result is cut by ('' = a hash of the whole row)
          [string]$KeyColumn = '')
    $byKey = [pscustomobject]@{ Can = $false; Anchor = ''; DedupeColumn = ''; KeyColumn = $KeyColumn }
    $bySource = [pscustomobject]@{ Can = $true; Anchor = '| where isnotempty(_ciId)'; DedupeColumn = '' }
    for ($try = 1; $try -le 2; $try++) {
        $before = Invoke-RALaCiSplitStamp -Plan $Plan -Read $Read -What $What -Sleep $Sleep
        $sub = Invoke-RALaPartedRead -Query (Get-RALaCiSplitSubTierQuery -Plan $Plan) -Read $Read -What $What -Source $bySource -Sleep $Sleep
        $subLet = ConvertTo-RALaCiSplitSubTierLet -Rows @($sub.Rows)
        $subGot = Get-RALaCiSplitSums -Rows @($sub.Rows) -Column '_siR'; $subGot.Parts = [int]$sub.Parts
        # an asset list known to be refused whole and in two parts: not asked that way first (each refusal waits 30 + 60 + 120 s)
        $needRows = Invoke-RALaPartedRead -Query (Get-RALaCiSplitNeedQuery -Plan $Plan) -Read $Read -What $What -Source $bySource -Sleep $Sleep -Parts $(if ($before.Cis -ge $script:RALaCiSplitManyCis) { 4 } else { 1 })
        $needGot = Get-RALaCiSplitSums -Rows @($needRows.Rows) -Column '_siR'; $needGot.Parts = [int]$needRows.Parts
        $need = @{}
        $keysOf = @{}   # group -> the keys its assets were found by (a key two assets share is one key)
        foreach ($r in @($needRows.Rows)) {
            $id = [string](Get-RALaCiSplitCell -Row $r -Name 'si_ci_id'); $g = [int](Get-RALaCiSplitCell -Row $r -Name '_siG')
            if (-not $id) { continue }
            if (-not $need.ContainsKey($g)) { $need[$g] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
            [void]$need[$g].Add($id)
            if (-not $keysOf.ContainsKey($g)) { $keysOf[$g] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
            [void]$keysOf[$g].Add([string](Get-RALaCiSplitCell -Row $r -Name '_siH'))
        }
        $packs = Get-RALaCiSplitPacks -Need $need -CanGroup ([bool]$Plan.CanGroup)
        if (@($packs).Count -eq 0) { return $null }
        $rows = New-Object System.Collections.Generic.List[object]
        $n = 0
        $gotPacks = New-Object System.Collections.Generic.List[object]
        foreach ($p in $packs) {
            $q = Get-RALaCiSplitMainQuery -Plan $Plan -Ids $p.Ids -SubTierLet $subLet -Groups $p.Groups
            $a = Invoke-RALaPartedRead -Query $q -Read $Read -What $What -Source $byKey -Sleep $Sleep
            foreach ($x in @($a.Rows)) { $rows.Add($x) }
            $n += [int]$a.Parts
            [long]$keys = 0; [long]$keysSum = 0
            foreach ($g in $(if ($null -eq $p.Groups) { @($keysOf.Keys) } else { $p.Groups })) { if ($keysOf.ContainsKey([int]$g)) { foreach ($h in $keysOf[[int]$g]) { $keys++; if ($h) { $keysSum += [long]$h } } } }
            $gotPacks.Add(@{ Groups = $p.Groups; Ids = $p.Ids; Keys = $keys; KeysSum = $keysSum; Sums = (Get-RALaCiSplitSums -Rows @($a.Rows) -Column 'SICutKey') })
        }
        if ((Invoke-RALaCiSplitStamp -Plan $Plan -Read $Read -What $What -Sleep $Sleep).Text -ceq $before.Text) {
            if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
                Write-Info ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, "{0} was read with the assets its findings need, in {1} part(s) ({2:N0} row(s)) -- the whole asset list did not fit in one question", $What, $n, $rows.Count))
            }
            return @{ Rows = $rows.ToArray(); Parts = $n; Packs = $gotPacks.ToArray(); SubLet = $subLet; SubTier = $subGot; NeedList = $needGot; Stamp = $before }
        }
    }
    throw (New-RALaServiceBusyError -What $What)   # new data arrived during both tries: the parts are not one state
}

function Invoke-RALaReportRead {
    <#
        A REPORT's own query (or its count). The shape the split above knows: the whole query first, once; refused for a limit =
        the split, and its rows are used only as far as the check allows:
          equal to the whole result     -> complete
          the whole can't be counted    -> every finding accounted for (Compare-RALaCiSplitRead) -> complete
          not equal, by either check    -> the split and the check once more; not equal again = not complete. A difference with
                                           the whole result is only ever taken back by the whole result
          neither can be answered       -> the rows are used, the report is not verified in this run (nothing closes on it)
        The run's log says which check it was, with its numbers.
        Its count is one number: asked through the split when the assets fit in one question, else refused.
        Any other report: Invoke-RALaPartedRead, which cuts it at its assets or by its result rows and checks it by its name.
        Returns @{ Rows; Parts; NotVerified }.
    #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][scriptblock]$Read, [string]$What = 'the report''s query',
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [string]$ReportName = '')
    $plan = Get-RALaCiSplitPlan -Query $Query
    if ($plan.Can) {
        $acc = New-Object System.Collections.Generic.List[object]
        try {
            $got = & $Read $Query
            foreach ($x in @($got)) { if ($null -eq $x) { continue }; if ($x -is [array]) { foreach ($y in $x) { if ($null -ne $y) { $acc.Add($y) } } } else { $acc.Add($x) } }
            return @{ Rows = $acc.ToArray(); Parts = 1; NotVerified = '' }
        } catch { if (-not (Test-RALaLimitPartialError -Err $_)) { throw } }
        if (Test-RALaCountQuery -Query $Query) {
            $s = Invoke-RALaCiSplitRead -Plan $plan -Read $Read -What $What -Sleep $Sleep
            if ($null -ne $s) { return @{ Rows = $s.Rows; Parts = $s.Parts; NotVerified = '' } }
        } else {
            $said = if ($ReportName) { 'report ''{0}''' -f $ReportName } else { $What }
            $cutText = 'each part with the assets its findings need'
            $keyed = Get-RALaCiSplitPlan -Query (Get-RALaReportKeyedQuery -Query $Query)
            $notEqual = $null; $byWhole = $false
            while ($keyed.Can) {
                $s = Invoke-RALaCiSplitRead -Plan $keyed -Read $Read -What $What -Sleep $Sleep -KeyColumn 'SICutKey'
                if ($null -eq $s) { break }
                $rows = New-Object System.Collections.Generic.List[object]
                foreach ($x in @($s.Rows)) { $rows.Add($x) }
                $cmp = $null
                try { $cmp = Complete-RALaReportParts -Query $Query -Read $Read -Rows $rows -Parts ([int]$s.Parts) -ReportName $ReportName -Sleep $Sleep -AssetCut -CutText $cutText }
                catch {
                    if ($null -ne $notEqual -or -not ($_.Exception.Data -and $_.Exception.Data.Contains('SIRALaNotEqual'))) { throw }
                    $notEqual = $_.Exception; $byWhole = $true
                }
                $why = ''; $checked = ''
                if ($null -ne $cmp) {
                    $why = [string]$cmp.NotVerified
                    if (-not $why) { $checked = [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, 'checked against the whole answer: the same {0:N0} row(s), {1:N0} with a tier', $rows.Count, [long]$cmp.WithTier) }
                    elseif ($byWhole) { throw $notEqual }
                    else {
                        $acct = Compare-RALaCiSplitRead -Plan $keyed -Got $s -Read $Read -Sleep $Sleep
                        if ($acct.Verdict -eq 'equal') { $checked = 'the whole answer can''t be counted, so every finding was accounted for: ' + $acct.Said; $why = '' }
                        elseif ($acct.Verdict -eq 'different') {
                            if ($null -ne $notEqual) { throw $notEqual }
                            $notEqual = New-RALaNotWholeError -NotEqual -Parts ([int]$s.Parts) -ReportName $ReportName -Cut $cutText -Why ([string]$acct.Why)
                            $cmp = $null
                        }
                        else { $why = '{0}; {1}' -f $why, [string]$acct.Why }
                    }
                }
                if ($null -eq $cmp) {
                    if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) { Write-Info ("{0}: what was read is not equal to the whole answer ({1}) -- its data can have changed while it was read; it is read and checked once more" -f $said, [string]$notEqual.Data['SIRALaNotEqual']) }
                    continue
                }
                if ($checked -and (Get-Command -Name Write-Info -ErrorAction SilentlyContinue)) { Write-Info ('{0}: {1}' -f $said, $checked) }
                if ($why) {
                    if ($null -ne $notEqual) { throw $notEqual }
                    $why = 'read in {0} part(s), {1}, not compared with the whole answer: {2}' -f [int]$s.Parts, $cutText, $why
                    Add-RALaUnverifiedReport -ReportName $ReportName -Why $why
                    if (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) { Write-Warn2 ("{0} was {1}. Its rows are used; a finding that is missing from them is not counted as gone in this run" -f $said, $why) }
                }
                return @{ Rows = $rows.ToArray(); Parts = [int]$s.Parts; NotVerified = $why }
            }
            if ($null -ne $notEqual) { throw $notEqual }
        }
    }
    return (Invoke-RALaPartedRead -Query $Query -Read $Read -What $What -ReportName $ReportName -Sleep $Sleep)
}
