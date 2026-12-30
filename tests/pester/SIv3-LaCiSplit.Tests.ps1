#Requires -Version 5.1
<#
    3.1.121 -- a report's query that builds the whole CI lookup twice is refused by Log Analytics at a large estate, in one
    part and in every part of its result. What must hold (engine\risk-analysis\_shared\RA-LaCiSplit.ps1):
      * the rows are EQUAL to the uncut answer -- tier, CMDB name and scope included -- also for a child resource whose parent
        is in another part, for a subscription finding, and for a finding no CI knows;
      * a report that puts findings together (Summary, a count) is never read in groups of findings;
      * a report's own query is never cut like a lookup (its findings would lose their CI, or be kept once per CI);
      * 3.1.122: what came back is compared with the whole result: not equal = once more, then NOT COMPLETE; the whole can't be
        counted = every finding is ACCOUNTED FOR instead (its own Describe below); neither can be answered = the rows are used
        and the report is NOT VERIFIED, so nothing that is missing from it is closed;
      * new data between the reads: read again, and said as not read when it changes twice; a refused part = no rows at all;
      * the control: the reader of 3.1.120 gives up on the same answers.
    The texts are the SHIPPED queries. OFFLINE: a fake Log Analytics that answers those texts from a small estate and refuses
    a question that builds more CIs than it can hold. The row equality on real data is a live check, not this file's.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', 'risk-analysis', '_shared', 'RA-LaPartedRead.ps1'))
    $script:Info = New-Object System.Collections.Generic.List[string]
    function script:Write-Info { param($m) $script:Info.Add([string]$m) }

    # the shipped query texts: ReportName -> the lines of its `- |-` block
    $script:Queries = @{}
    $name = ''; $in = $false; $buf = $null; $pad = 0
    foreach ($line in [IO.File]::ReadAllLines([IO.Path]::Combine($script:SIRoot, 'risk-analysis-detection', 'RiskAnalysis_Queries_Locked.yaml'))) {
        if ($in) {
            if ($line.Trim() -and ($line.Length - $line.TrimStart().Length) -lt $pad) { $script:Queries[$name] = ($buf -join "`n"); $in = $false }
            else { $buf.Add($line); continue }
        }
        if ($line -match '^\s*-?\s*ReportName:\s*(\S+)') { $name = $Matches[1]; continue }
        if ($name -and $line -match '^(\s*)- \|-?\s*$' -and -not $script:Queries.ContainsKey($name)) { $in = $true; $buf = New-Object System.Collections.Generic.List[string]; $pad = $Matches[1].Length + 2 }
    }
    if ($in) { $script:Queries[$name] = ($buf -join "`n") }
    $script:Detailed = $script:Queries['Azure_DefenderRecommendations_Detailed']
    $script:Summary = $script:Queries['Azure_DefenderRecommendations_Summary']

    function script:Refusal([string]$Text = 'Low memory condition (E_LOW_MEMORY_CONDITION)') {
        $ex = New-Object System.InvalidOperationException("Log Analytics returned a PARTIAL answer (x: $Text) -- Query execution has exceeded the allowed limits")
        $ex.Data['SIRALaPartial'] = 'Limit'; $ex.Data['SIRALaPartialRows'] = [long]0; $ex
    }
    function script:HashOf([string]$s) { $h = 7L; foreach ($c in $s.ToCharArray()) { $h = ($h * 31 + [int]$c) % 1000003 }; $h }

    # the estate: 120 resources in 3 subscriptions, each with a CI and a finding; 24 child resources without a CI (their
    # parent has one); 3 subscription findings; 5 findings no CI knows; one CI that is out of scope
    $script:Cis = New-Object System.Collections.Generic.List[object]
    $script:Recs = New-Object System.Collections.Generic.List[object]
    for ($i = 1; $i -le 120; $i++) {
        $sub = 'sub-{0}' -f ($i % 3)
        $key = '/subscriptions/{0}/resourcegroups/rg/providers/microsoft.sql/servers/srv{1}' -f $sub, $i
        $script:Cis.Add([pscustomobject]@{ Id = "ci:$i"; Key = $key; Sub = $sub; Tier = 1 + ($i % 3); Name = "srv$i"; InScope = ($i -ne 7) })
        $script:Recs.Add([pscustomobject]@{ K = $key; Dev = $key; Sub = ''; Rec = "r$($i % 4)" })
        if ($i % 5 -eq 0) { $k = "$key/databases/db"; $script:Recs.Add([pscustomobject]@{ K = $k; Dev = $k; Sub = ''; Rec = 'child' }) }
    }
    $script:Cis[2].Tier = 0
    foreach ($s in 0, 1, 2) { $script:Recs.Add([pscustomobject]@{ K = "/subscriptions/sub-$s"; Dev = "/subscriptions/sub-$s"; Sub = "sub-$s"; Rec = 'plan' }) }
    for ($i = 1; $i -le 5; $i++) { $script:Recs.Add([pscustomobject]@{ K = "/subscriptions/sub-9/x/y$i"; Dev = "/subscriptions/sub-9/x/y$i"; Sub = ''; Rec = 'unknown' }) }

    # what one CI block of a question builds: every CI, its source part, the ids it is limited to, or none
    function script:BuiltBy([string]$Text) {
        $m = [regex]::Match($Text, '\| where isnotempty\(_ciId\)(?<f>[^\r\n]*)')
        $f = $m.Groups['f'].Value
        if ($f -match 'abs\(hash\(_ciId\)\) % (\d+) == (\d+)') { $n = [int]$Matches[1]; $p = [int]$Matches[2]; return , @($script:Cis | Where-Object { ((HashOf $_.Id) % $n) -eq $p }) }
        if ($f -match '1 == 0') { return , @() }
        if ($f -match '_ciId in \((.*)\)') { $set = @{}; foreach ($x in $Matches[1] -split ',') { $set[$x.Trim('"')] = 1 }; return , @($script:Cis | Where-Object { $set.ContainsKey($_.Id) }) }
        return , $script:Cis.ToArray()   # never @() around the list: PowerShell answers "Argument types do not match"
    }
    # as the query: array_slice(_seg, 0, array_length(_seg) - 3) -- its end counts too, so the last type and name go
    function script:ParentOf([string]$k) { $s = $k -split '/'; if ($s.Count -gt 9) { ($s[0..($s.Count - 3)]) -join '/' } else { '' } }
    function script:Ask([string]$q) {
        $script:Asked.Add($q)
        if ($q -match 'print _siBuild') { $b = "b$($script:Build)"; if ($script:Moves -gt 0) { $script:Moves--; $script:Build++ }; return , @([pscustomobject]@{ _siBuild = $b; _siSnap = 's'; _siCis = $script:CiCount }) }
        $findingKey = { param($r) [long](HashOf ('{0}|{1}' -f $r.K, $r.Rec)) }
        if ($q -match 'SIFindings = count\(\)' -and $q -notmatch 'SIOutOfScope') {   # the snapshot, without the asset list
            [long]$fs = 0; foreach ($r in $script:Recs) { $fs += & $findingKey $r }
            return , @([pscustomobject]@{ SIFindings = $script:Recs.Count; SIFindingSum = $fs })
        }
        $link = Get-RALaLetStatement -Query $q -Name '_ciLink'; $sub = Get-RALaLetStatement -Query $q -Name '_subTierG'
        $linkCis = @(); if ($link) { $linkCis = BuiltBy $link.Text }
        $subCis = @(); if ($sub -and $sub.Text -notmatch 'datatable\(') { $subCis = BuiltBy $sub.Text }
        $isCheck = $q -match 'SIKeySum = sum\(SICutKey\)'
        if ($q -match 'SIOutOfScope' -and -not $script:AccountFits) { throw (Refusal) }
        if (-not ($isCheck -and $script:CheckFits) -and (@($linkCis).Count + @($subCis).Count) -gt $script:Holds) { throw (Refusal) }
        if ($script:FailMain -and $q -match '_siG|datatable\(_sub' -and $q -notmatch '_siNeed') { throw 'the connection was closed' }
        $tiers = @{}
        if ($sub -and $sub.Text -match 'datatable\(') { foreach ($m in [regex]::Matches($sub.Text, '"([^"]+)",(\d+)')) { $tiers[$m.Groups[1].Value] = [int]$m.Groups[2].Value } }
        else { foreach ($c in $subCis) { if (-not $tiers.ContainsKey($c.Sub) -or $c.Tier -lt $tiers[$c.Sub]) { $tiers[$c.Sub] = $c.Tier } } }
        $listOf = { param($l) if ($q -match 'summarize SIRows = count\(\), SIKeySum = sum\(_siR\)') { [long]$ls = 0; foreach ($x in $l) { $ls += $x._siR }; return , @([pscustomobject]@{ SIRows = @($l).Count; SIKeySum = $ls }) }; return , @($l) }
        if (-not $link) { return (& $listOf @($tiers.Keys | ForEach-Object { [pscustomobject]@{ _sub = $_; Tier_BySub = $tiers[$_]; _siR = [long](HashOf "$_|$($tiers[$_])") } })) }
        # two assets with one key: the service keeps one of those it sees
        $byKey = @{}; foreach ($c in $linkCis) { if (-not $byKey.ContainsKey($c.Key) -or [string]::CompareOrdinal($c.Id, $byKey[$c.Key].Id) -lt 0) { $byKey[$c.Key] = $c } }
        if ($q -match 'let _siNeed' -and $q -notmatch 'SIOutOfScope') {
            $need = @{}
            foreach ($r in $script:Recs) { $g = (HashOf $r.Dev) % 1024; foreach ($k in $r.K, (ParentOf $r.K)) { if ($k -and $byKey.ContainsKey($k)) { $nk = "$($byKey[$k].Id)|$g|$(HashOf $k)"; $need[$nk] = [pscustomobject]@{ si_ci_id = $byKey[$k].Id; _siG = $g; _siH = [long](HashOf $k); _siR = [long](HashOf $nk) } } } }
            return (& $listOf @($need.Values))
        }
        $groups = $null; if ($q -match 'abs\(hash\(DeviceKey\)\) % 1024\) in \(([\d,]+)\)') { $groups = @{}; foreach ($x in $Matches[1] -split ',') { $groups[[int]$x] = 1 } }
        # the excluded configuration ids: the scope block's list, and the engine's own last filter (the account names the same
        # ids of the AssessmentKey, which is the report's ConfigurationId)
        $ex = @{}
        foreach ($m in [regex]::Matches($q, 'let SI_ExcludedConfigurationIds = dynamic\(\[(.*?)\]\)|(?:column_ifexists\("ConfigurationId", ""\)\)|tostring\(AssessmentKey\)) in \(dynamic\(\[(.*?)\]\)')) { foreach ($x in ($m.Groups[1].Value + ',' + $m.Groups[2].Value) -split ',') { if ($x.Trim()) { $ex[$x.Trim().Trim('"')] = 1 } } }
        if ($q -match 'SIOutOfScope') {   # what one request did with its findings
            $o = [pscustomobject]@{ SIFindings = 0L; SIFindingSum = 0L; SIOutOfScope = 0L; SIExcluded = 0L; SINoAsset = 0L; SIKeys = 0L; SIKeysSum = 0L }; $found = @{}
            foreach ($r in $script:Recs) {
                $g = [int]((HashOf $r.Dev) % 1024)
                if ($groups -and -not $groups.ContainsKey($g)) { continue }
                $c = $byKey[$r.K]; $o.SIFindings++; $o.SIFindingSum += & $findingKey $r
                if (-not $c) { $o.SINoAsset++ }
                if ($c -and -not $c.InScope) { $o.SIOutOfScope++ } elseif ($ex.ContainsKey($r.Rec)) { $o.SIExcluded++ }
                foreach ($k in $r.K, (ParentOf $r.K)) { if ($k -and $byKey.ContainsKey($k)) { $found["$g|$(HashOf $k)"] = [long](HashOf $k) } }
            }
            foreach ($v in $found.Values) { $o.SIKeys++; $o.SIKeysSum += $v }
            return , @($o)
        }
        $rows = foreach ($r in $script:Recs) {
            if ($groups -and -not $groups.ContainsKey([int]((HashOf $r.Dev) % 1024))) { continue }
            $c = $byKey[$r.K]
            if ($c -and -not $c.InScope) { continue }
            if ($ex.ContainsKey($r.Rec)) { continue }
            $p = $null; if (-not $c) { $pk = ParentOf $r.K; if ($pk) { $p = $byKey[$pk] } }
            $t = @(@($c, $p) | Where-Object { $_ } | ForEach-Object { $_.Tier }); if ($r.Sub -and $tiers.ContainsKey($r.Sub)) { $t += $tiers[$r.Sub] }
            [pscustomobject]@{ Key = $r.K; Rec = $r.Rec; Ci = $(if ($c) { $c.Id } else { '' }); Name = $(if ($c) { $c.Name } else { '' }); Tier = $(if ($t.Count) { ($t | Measure-Object -Minimum).Minimum } else { '' }) }
        }
        $rows = @($rows | ForEach-Object { $_ | Add-Member -NotePropertyName CriticalityTier -NotePropertyValue $_.Tier -PassThru })
        if ($q -match 'extend SICutKey =') {
            $rows = @($rows | ForEach-Object { $_ | Add-Member -NotePropertyName SICutKey -NotePropertyValue ([long](HashOf ('{0}|{1}|{2}|{3}|{4}' -f $_.Key, $_.Rec, $_.Ci, $_.Name, $_.Tier))) -PassThru })
            if ($isCheck) { return , @([pscustomobject]@{ SIRows = $rows.Count; SITiered = @($rows | Where-Object { "$($_.CriticalityTier)" -ne '' }).Count; SIKeySum = [long]($rows | Measure-Object -Property SICutKey -Sum).Sum }) }
            if ($q -match '\| where SICutKey % (\d+) == (\d+)') { $kn = [long]$Matches[1]; $kp = [long]$Matches[2]; $rows = @($rows | Where-Object { ($_.SICutKey % $kn) -eq $kp }) }
            if ($script:Lose -gt 0) { $script:Lose--; $rows = @($rows | Select-Object -Skip 1) }
        }
        if ($q -match '(?m)^\| count') { return , @([pscustomobject]@{ Count = @($rows).Count }) }
        return , @($rows)
    }
    $script:Read = { param($q) $a = Ask $q; , $a }
    $script:NoWait = { param($s) }
    function script:TextOf($Rows) { (@($Rows) | ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.Key, $_.Rec, $_.Ci, $_.Name, $_.Tier } | Sort-Object) -join "`n" }
}

Describe 'a report''s query with the whole CI lookup in it, refused as too heavy' -Tag 'none' {
    BeforeEach {
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Holds = 100000; $script:Build = 1; $script:Moves = 0; $script:FailMain = $false; $script:CheckFits = $false; $script:Lose = 0
        $script:AccountFits = $false; $script:CiCount = 120L
        $script:Name = 'Azure_DefenderRecommendations_Detailed'; Clear-RALaUnverifiedReport -ReportName $script:Name
        $script:RALaCiSplitMaxIdChars = 500000
        $script:Whole = TextOf (Ask $script:Detailed); $script:Asked.Clear()
    }
    AfterEach { $script:RALaCiSplitMaxIdChars = 500000 }

    It 'the fake is a real test: the uncut answer has the child''s tier from its parent, the subscription''s lowest tier, no out-of-scope row' {
        $script:Whole | Should -Match '(?m)srv5/databases/db\|child\|\|\|3$'
        $script:Whole | Should -Match '(?m)^/subscriptions/sub-0\|plan\|\|\|0$'
        $script:Whole | Should -Not -Match 'srv7\|'
        ($script:Whole -split "`n").Count | Should -Be 151
    }
    It 'it fits: one question, exactly the query' {
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait
        TextOf $r.Rows | Should -BeExactly $script:Whole
        $script:Asked.Count | Should -Be 1
        $script:Asked[0] | Should -BeExactly $script:Detailed
    }
    It 'CONTROL: the reader of 3.1.120 gives up on it' {
        $script:Holds = 130
        { Invoke-RALaPartedRead -Query $script:Detailed -What 'the report''s query' -Read $script:Read -Sleep $script:NoWait } | Should -Throw '*temporarily unavailable*'
    }
    It 'refused whole: every row equal to the uncut answer, nothing twice, nothing missing' {
        $script:Holds = 130
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait
        TextOf $r.Rows | Should -BeExactly $script:Whole
    }
    It 'the lookups themselves too heavy: cut at the source, the subscription tier still the lowest of ALL parts' {
        $script:Holds = 40; $script:RALaCiSplitMaxIdChars = 200
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait
        TextOf $r.Rows | Should -BeExactly $script:Whole
        @($script:Asked | Where-Object { $_ -match 'abs\(hash\(_ciId\)\) %' }).Count | Should -BeGreaterThan 2
    }
    It 'findings in groups: a child finds its parent also when the parent''s own finding is in another part' {
        $script:Holds = 130; $script:RALaCiSplitMaxIdChars = 200
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait
        $r.Parts | Should -BeGreaterThan 3
        TextOf $r.Rows | Should -BeExactly $script:Whole
        # the case itself is in the estate: a child and its parent whose groups went into different requests
        $main = @($script:Asked | Where-Object { $_ -match 'abs\(hash\(DeviceKey\)\) % 1024\) in \(' })
        $partOf = { param($k) $g = (HashOf $k) % 1024; for ($i = 0; $i -lt $main.Count; $i++) { $null = $main[$i] -match '% 1024\) in \(([\d,]+)\)'; if (($Matches[1] -split ',') -contains "$g") { return $i } }; -1 }
        $apart = @($script:Recs | Where-Object { $_.Rec -eq 'child' -and (& $partOf $_.K) -ne (& $partOf (ParentOf $_.K)) })
        $apart.Count | Should -BeGreaterThan 0
    }
    It 'the group filter is inside _rec and the id filter at the CI block''s first filter -- the rest of the text is unchanged' {
        $plan = Get-RALaCiSplitPlan -Query $script:Detailed
        $plan.Can | Should -BeTrue; $plan.CanGroup | Should -BeTrue
        $q = Get-RALaCiSplitMainQuery -Plan $plan -Ids @('ci:"1', 'ci:2') -SubTierLet 'let _subTierG = datatable(_sub:string, Tier_BySub:int) [];' -Groups @(1, 2)
        (Get-RALaLetStatement -Query $q -Name '_ciLink').Text | Should -Match ([regex]::Escape('| where isnotempty(_ciId) | where _ciId in ("ci:\"1","ci:2")'))
        (Get-RALaLetStatement -Query $q -Name '_rec').Text | Should -Match '% 1024\) in \(1,2\)\s*;\s*$'
        $back = $q.Replace(' | where _ciId in ("ci:\"1","ci:2")', '').Replace("`n| where (abs(hash(DeviceKey)) % 1024) in (1,2)`n", '')
        $strip = { param($t) ($t -replace '(?s)let _subTierG\s*=.*?;[ \t]*(?=\n)', '') -replace '\s+', '' }
        (& $strip $back) | Should -BeExactly (& $strip $script:Detailed)
    }
    It 'a report that puts findings together is read in ONE request, never in groups: <_>' -ForEach @('Summary', 'count') {
        $q = if ($_ -eq 'Summary') { $script:Summary } else { $script:Detailed.TrimEnd() + "`n| count" }
        (Get-RALaCiSplitPlan -Query $q).Can | Should -BeTrue
        (Get-RALaCiSplitPlan -Query $q).CanGroup | Should -BeFalse
        $script:Holds = 130
        $null = Invoke-RALaReportRead -Query $q -Read $script:Read -Sleep $script:NoWait
        @($script:Asked | Where-Object { $_ -match 'hash\(DeviceKey\)\) % 1024\) in' }).Count | Should -Be 0
    }
    It 'new data between the reads: read again and equal; new data twice: not read, never a mix' {
        $script:Holds = 130; $script:Moves = 1
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait
        TextOf $r.Rows | Should -BeExactly $script:Whole
        $script:Moves = 10
        { Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait } | Should -Throw '*could not be read*'
    }
    It 'a part that fails for another reason fails the read -- no rows of the other parts' {
        $script:Holds = 130; $script:FailMain = $true; $script:RALaCiSplitMaxIdChars = 200
        { Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait } | Should -Throw '*connection was closed*'
    }
    It 'the whole can be counted and is equal: complete, checked once, and the check''s column is not in the rows' {
        $script:Holds = 130; $script:CheckFits = $true
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait -ReportName $script:Name
        TextOf $r.Rows | Should -BeExactly $script:Whole
        $r.NotVerified | Should -BeExactly ''
        Get-RALaUnverifiedReport -ReportName $script:Name | Should -BeExactly ''
        @($script:Asked | Where-Object { $_ -match 'summarize SIRows' }).Count | Should -Be 1
        @($r.Rows | Where-Object { $_.PSObject.Properties['SICutKey'] }).Count | Should -Be 0
    }
    It 'the whole can''t be counted: the rows are used, and the report is not verified in this run' {
        $script:Holds = 130
        $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait -ReportName $script:Name
        TextOf $r.Rows | Should -BeExactly $script:Whole
        $r.NotVerified | Should -Match 'not compared with the whole answer.*could not be accounted for'
        Get-RALaUnverifiedReport -ReportName $script:Name | Should -Match 'each part with the assets its findings need'
        @($r.Rows | Where-Object { $_.PSObject.Properties['SICutKey'] }).Count | Should -Be 0
    }
    It 'a finding lost <Times> time(s): <Ends>' -ForEach @(@{ Times = 1; Ends = 'read once more, complete' }, @{ Times = 2; Ends = 'not complete, never only "not verified"' }) {
        $script:Holds = 130; $script:CheckFits = $true; $script:Lose = $Times
        $e = $null; $r = $null
        try { $r = Invoke-RALaReportRead -Query $script:Detailed -Read $script:Read -Sleep $script:NoWait -ReportName $script:Name } catch { $e = $_ }
        @($script:Asked | Where-Object { $_ -match 'summarize SIRows' }).Count | Should -Be 2 -Because 'one more read, never a third'
        if ($Times -eq 1) { TextOf $r.Rows | Should -BeExactly $script:Whole; $r.NotVerified | Should -BeExactly '' }
        else { "$($e.Exception.Message)" | Should -Match 'could not be shown to be whole'; $e.Exception.Data['SIRALookupUnavailable'] | Should -BeTrue }
        Get-RALaUnverifiedReport -ReportName $script:Name | Should -BeExactly ''
    }
    It 'not equal, and then the whole can''t be counted: the difference stands -- not complete' {
        $script:Holds = 130; $script:CheckFits = $true; $script:Lose = 1
        $reader = { param($q) $a = Ask $q; if ($q -match 'summarize SIRows') { $script:CheckFits = $false }; , $a }
        { Invoke-RALaReportRead -Query $script:Detailed -Read $reader -Sleep $script:NoWait -ReportName $script:Name } | Should -Throw '*could not be shown to be whole*'
        Get-RALaUnverifiedReport -ReportName $script:Name | Should -BeExactly ''
    }
    It 'a Summary whose assets don''t fit in one request ends with an error that says why (NOT COMPLETE), never empty and never short' {
        $script:Holds = 130; $script:RALaCiSplitMaxIdChars = 200
        $e = $null; $r = 'nothing came back'
        try { $r = Invoke-RALaReportRead -Query $script:Summary -Read $script:Read -Sleep $script:NoWait -ReportName 'Azure_DefenderRecommendations_Summary' } catch { $e = $_ }
        $r | Should -BeExactly 'nothing came back'
        "$($e.Exception.Message)" | Should -Match 'the report''s query could not be read.*findings are unknown for this run, not resolved'
        $e.Exception.Data['SIRALookupUnavailable'] | Should -BeTrue -Because 'the run ends such a report not complete and keeps its last complete result'
        @($script:Asked | Where-Object { $_ -match 'hash\(DeviceKey\)\) % 1024\) in' }).Count | Should -Be 0
    }
    It 'its count is asked through the split, and is a number: no check, no mark' {
        $script:Holds = 130
        $r = Invoke-RALaReportRead -Query ($script:Detailed.TrimEnd() + "`n| count") -Read $script:Read -Sleep $script:NoWait -ReportName $script:Name
        [long]@($r.Rows)[0].Count | Should -Be 151
        @($script:Asked | Where-Object { $_ -match 'SICutKey' }).Count | Should -Be 0
        Get-RALaUnverifiedReport -ReportName $script:Name | Should -BeExactly ''
    }
    It 'another error of the whole query is passed on at once' {
        $n = @{ C = 0 }
        { Invoke-RALaReportRead -Query $script:Detailed -Read { param($q) $n.C++; throw 'SemanticError' } -Sleep $script:NoWait } | Should -Throw '*SemanticError*'
        $n.C | Should -Be 1
    }
}

Describe 'the whole result can''t be counted: every finding is accounted for (3.1.122)' {
    BeforeEach {
        $script:Asked = New-Object System.Collections.Generic.List[string]; $script:Info.Clear()
        $script:Holds = 100000; $script:Build = 1; $script:Moves = 0; $script:FailMain = $false; $script:CheckFits = $false; $script:Lose = 0
        $script:AccountFits = $true; $script:CiCount = 120L
        $script:Name = 'Azure_DefenderRecommendations_Detailed'; Clear-RALaUnverifiedReport -ReportName $script:Name
        $script:RALaCiSplitMaxIdChars = 200
        $script:CisBefore = $script:Cis.ToArray(); $script:RecsBefore = $script:Recs.ToArray()
        # one asset key two assets have, in two parts of the asset list; and a recommendation that is excluded
        $script:Cis.Add([pscustomobject]@{ Id = 'ci:11b'; Key = $script:Cis[10].Key; Sub = $script:Cis[10].Sub; Tier = $script:Cis[10].Tier; Name = 'srv11'; InScope = $true })
        # a child no asset has, of a resource that is out of scope: the report keeps it (a parent gives its tier, never its scope)
        $script:OutChild = $script:Cis[6].Key + '/databases/db'
        $script:Recs.Add([pscustomobject]@{ K = $script:OutChild; Dev = $script:OutChild; Sub = ''; Rec = 'child' })
        $script:Q = $script:Detailed.Replace('let SI_ExcludedConfigurationIds = dynamic([]);', 'let SI_ExcludedConfigurationIds = dynamic(["r1"]);')
        $script:Q | Should -Not -BeExactly $script:Detailed
        $script:Whole = TextOf (Ask $script:Q); $script:Asked.Clear()
        $script:Holds = 130
        $script:IsRows = { param($q) $q -match 'extend SICutKey =' -and $q -match 'datatable\(_sub' -and $q -notmatch 'SIKeySum|SIOutOfScope' }
        $script:Go = { param($Reader = $script:Read, $Query = $script:Q) $o = @{ R = $null; E = $null }; try { $o.R = Invoke-RALaReportRead -Query $Query -Read $Reader -Sleep $script:NoWait -ReportName $script:Name } catch { $o.E = $_ }; $o }
    }
    AfterEach {
        $script:RALaCiSplitMaxIdChars = 500000
        $script:Cis.Clear(); foreach ($c in $script:CisBefore) { $script:Cis.Add($c) }
        $script:Recs.Clear(); foreach ($c in $script:RecsBefore) { $script:Recs.Add($c) }
    }

    It 'out of scope, excluded, child, subscription, an asset key two assets have, no asset: equal to the whole, complete, and the log has the numbers' {
        $o = & $script:Go
        $o.E | Should -BeNullOrEmpty
        TextOf $o.R.Rows | Should -BeExactly $script:Whole
        $o.R.NotVerified | Should -BeExactly ''
        Get-RALaUnverifiedReport -ReportName $script:Name | Should -BeExactly ''
        $ex = @($script:Recs | Where-Object { $_.Rec -eq 'r1' }).Count
        $ex | Should -BeGreaterThan 0
        $line = @($script:Info | Where-Object { $_ -match 'every finding was accounted for' })
        $line.Count | Should -Be 1
        $line[0] | Should -Match ([regex]::Escape(('{0} finding(s) in the snapshot = {1} retrieved' -f $script:Recs.Count, @($o.R.Rows).Count)))
        $line[0] | Should -Match ([regex]::Escape(('+ 1 out of scope + {0} excluded; 33 without an asset' -f $ex)))
        @($o.R.Rows | Where-Object { $_.Key -eq $script:OutChild }).Count | Should -Be 1 -Because 'its parent is out of scope, the child itself is not'
        @($o.R.Rows | Where-Object { $_.Key -eq $script:Cis[6].Key }).Count | Should -Be 0
        @($script:Asked | Where-Object { $_ -match 'SIOutOfScope' }).Count | Should -BeGreaterThan 2 -Because 'each request is asked, not only the first'
        @($o.R.Rows | Where-Object { $_.PSObject.Properties['SICutKey'] }).Count | Should -Be 0
    }
    It 'the scope is asked with the report''s own words, of the finding''s own asset only' {
        $main = (Get-RALaCiSplitPlan -Query $script:Detailed).Main
        $account = Get-RALaCiSplitAccountMain -Plan (Get-RALaCiSplitPlan -Query (Get-RALaReportKeyedQuery -Query $script:Q))
        # the report: one filter on the scope, before the parent is joined, and the parent gives only its tier
        [regex]::Matches($main, 'si_in_scope_').Count | Should -Be 1
        $main | Should -Match '\| where coalesce\(si_in_scope_, true\)'
        $main | Should -Match '\(_ciLink \| project _kp = _ciKey, Tier_ByParent = si_tier\) on _kp'
        # the account: the same expression, so an asset without a scope value is in scope in both
        $account | Should -Match ([regex]::Escape('_siOut = (isnotempty(si_ci_id) and not(coalesce(si_in_scope_, true)))'))
        $account | Should -Match 'on \$left\._k == \$right\._ciKey'
    }
    It 'the engine''s own last filter (an excluded configuration id) is known, and counted' {
        $o = & $script:Go $script:Read ($script:Q.TrimEnd() + "`n" + '| where not(tostring(column_ifexists("ConfigurationId", "")) in (dynamic(["r2"])))')
        $o.R.NotVerified | Should -BeExactly ''
        @($o.R.Rows | Where-Object { $_.Rec -in 'r1', 'r2' }).Count | Should -Be 0
        @($script:Info | Where-Object { $_ -match ('\+ {0} excluded' -f @($script:Recs | Where-Object { $_.Rec -in 'r1', 'r2' }).Count) }).Count | Should -Be 1
    }
    It 'a report that leaves rows out in a way that is not known is never accounted for: not verified' {
        $o = & $script:Go $script:Read ($script:Q.TrimEnd() + "`n| where Impact > 5")
        $o.E | Should -BeNullOrEmpty
        $o.R.NotVerified | Should -Match 'can''t be accounted for'
        @($script:Asked | Where-Object { $_ -match 'SIOutOfScope' }).Count | Should -Be 0
    }
    It 'one row lost in one request, <Times> time(s): <Ends>' -ForEach @(@{ Times = 1; Ends = 'read once more, complete' }, @{ Times = 99; Ends = 'not complete' }) {
        $script:Lose = $Times
        $o = & $script:Go
        if ($Times -eq 1) { TextOf $o.R.Rows | Should -BeExactly $script:Whole; $o.R.NotVerified | Should -BeExactly '' }
        else { $o.R | Should -BeNullOrEmpty; "$($o.E.Exception.Message)" | Should -Match 'could not be shown to be whole.*for one of its requests'; $o.E.Exception.Data['SIRALookupUnavailable'] | Should -BeTrue }
    }
    It 'an asset lost from the list when it was received (<Id>): never verified, never complete' -ForEach @(@{ Id = 'ci:8' }, @{ Id = 'ci:7' }) {
        $gone = $Id
        $o = & $script:Go { param($q) $a = Ask $q; if ($q -match 'let _siNeed' -and $q -notmatch 'SIOutOfScope|SIKeySum') { $a = @($a | Where-Object { $_.si_ci_id -ne $gone }) }; , $a }
        $o.R | Should -BeNullOrEmpty
        "$($o.E.Exception.Message)" | Should -Match 'needed asset\(s\)'
    }
    It 'an asset lost from the request itself (in scope): not "out of scope", not "no asset" -- never verified, never complete' {
        # every question of the request lacks it the same way, so its rows and its own count agree
        $o = & $script:Go { param($q) if ($q -match 'datatable\(_sub') { $q = $q.Replace('"ci:8",', '').Replace(',"ci:8"', '') }; $a = Ask $q; , $a }
        $o.R | Should -BeNullOrEmpty
        "$($o.E.Exception.Message)" | Should -Match 'found its assets by \d+ key\(s\), the asset list has \d+'
    }
    It 'a group of findings that is in no request: the snapshot has more than the requests account for' {
        Mock Get-RALaCiSplitPacks {
            $all = New-Object System.Collections.Generic.List[string]; foreach ($v in $Need.Values) { foreach ($i in $v) { if (-not $all.Contains($i)) { $all.Add($i) } } }
            $g0 = [int]((HashOf $script:Recs[$script:Recs.Count - 1].Dev) % 1024)   # a finding without an asset: no asset key is missed
            return , @(@{ Groups = @(0..1023 | Where-Object { $_ -ne $g0 }); Ids = $all.ToArray() })
        }
        $o = & $script:Go
        $o.R | Should -BeNullOrEmpty
        "$($o.E.Exception.Message)" | Should -Match 'finding\(s\) for this report, its requests account for'
    }
    It 'a recommendation that arrives <When>: <Ends>' -ForEach @(@{ When = 'between the read and the check'; Every = $false; Ends = 'read again, complete with it' }, @{ When = 'during both tries'; Every = $true; Ends = 'not complete, no false pass' }) {
        $st = @{ N = 0; Every = $Every }
        $o = & $script:Go {
            param($q)
            if ($q -match 'SIKeySum = sum\(_siR\)' -and $q -notmatch 'let _ciLink' -and ($st.N -eq 0 -or $st.Every)) {   # the first question of the check
                $st.N++; $k = '/subscriptions/sub-9/x/new{0}' -f $st.N
                $script:Recs.Add([pscustomobject]@{ K = $k; Dev = $k; Sub = ''; Rec = 'unknown' })
            }
            $a = Ask $q; , $a
        }
        $st.N | Should -BeGreaterThan 0
        if ($Every) { $o.R | Should -BeNullOrEmpty; "$($o.E.Exception.Message)" | Should -Match 'could not be shown to be whole' }
        else { $o.R.NotVerified | Should -BeExactly ''; (TextOf $o.R.Rows) | Should -Match 'x/new1\|' }
    }
    It 'assets of the same build that were still arriving: read again, then not complete' {
        $o = & $script:Go { param($q) if ($q -match 'print _siBuild') { $script:CiCount++ }; $a = Ask $q; , $a }
        $o.R | Should -BeNullOrEmpty
        "$($o.E.Exception.Message)" | Should -Match 'its data changed while it was checked'
    }
    It 'both checks give the same verdict: <What>' -ForEach @(@{ What = 'untouched' }, @{ What = 'one row removed' }, @{ What = 'one tier taken away' }, @{ What = 'one tier changed at the source' }) {
        $case = $What; $script:CheckFits = $true   # (never $what: the readers have a parameter of that name)
        $plan = Get-RALaCiSplitPlan -Query (Get-RALaReportKeyedQuery -Query $script:Q)
        $done = @{ N = 0 }
        $reader = {
            param($q) $a = Ask $q
            if ((& $script:IsRows $q) -and $done.N -eq 0 -and @($a).Count -gt 0) {
                if ($case -eq 'one row removed') { $done.N++; $a = @($a | Select-Object -Skip 1) }
                elseif ($case -eq 'one tier taken away') { $t = @($a | Where-Object { "$($_.CriticalityTier)" -ne '' }); if ($t.Count) { $done.N++; $t[0].CriticalityTier = '' } }
            }
            , $a
        }
        $got = Invoke-RALaCiSplitRead -Plan $plan -Read $reader -Sleep $script:NoWait -KeyColumn 'SICutKey'
        $tier = $script:Cis[1].Tier
        try {
            if ($case -eq 'one tier changed at the source') { $script:Cis[1].Tier = 9 }
            $byAccount = (Compare-RALaCiSplitRead -Plan $plan -Got $got -Read $script:Read -Sleep $script:NoWait).Verdict
            $rows = New-Object System.Collections.Generic.List[object]; foreach ($x in $got.Rows) { $rows.Add($x) }
            $byWhole = 'equal'
            try { $c = Complete-RALaReportParts -Query $script:Q -Read $script:Read -Rows $rows -Parts 2 -Sleep $script:NoWait -AssetCut; if ($c.NotVerified) { $byWhole = 'none' } }
            catch { $byWhole = $(if ($_.Exception.Data.Contains('SIRALaNotEqual')) { 'different' } else { "$_" }) }
        } finally { $script:Cis[1].Tier = $tier }
        $byWhole | Should -BeExactly $(if ($case -eq 'untouched') { 'equal' } else { 'different' })
        $byAccount | Should -BeExactly $byWhole
    }
    It 'today''s check stays first: the whole can be counted = nothing is accounted for one by one, and the log says so' {
        $script:CheckFits = $true
        $o = & $script:Go
        $o.R.NotVerified | Should -BeExactly ''
        @($script:Asked | Where-Object { $_ -match 'SIOutOfScope' }).Count | Should -Be 0
        @($script:Info | Where-Object { $_ -match 'checked against the whole answer: the same \d+ row\(s\)' }).Count | Should -Be 1
    }
    It 'the asset list starts in <Parts> part(s) at <Cis> assets' -ForEach @(@{ Cis = 199999; Parts = 1 }, @{ Cis = 200000; Parts = 4 }) {
        $script:CiCount = [long]$Cis
        $o = & $script:Go
        TextOf $o.R.Rows | Should -BeExactly $script:Whole
        $first = @($script:Asked | Where-Object { $_ -match 'let _siNeed' })[0]
        if ($Parts -eq 4) { $first | Should -Match 'abs\(hash\(_ciId\)\) % 4 == 0' } else { $first | Should -Not -Match 'hash\(_ciId\)\) %' }
    }
    It 'the questions read the two tables the report itself reads, and no other' {
        $null = & $script:Go
        $own = @([regex]::Matches($script:Q, '\bSI_\w+_CL\b') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        $all = @([regex]::Matches(($script:Asked -join "`n"), '\bSI_\w+_CL\b') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        $all | Should -Be $own
    }
}

Describe 'a report''s own query is never cut like a lookup' {
    It '<_>: refused whole, its parts cut the RESULT' -ForEach @('Device_Certificates_Detailed', 'PublicIP_Vulnerabilities_Detailed') {
        $q = $script:Queries[$_]
        (Get-RALaSourcePartition -Query $q).Can | Should -BeTrue -Because 'the text alone looks like a lookup: this is what 3.1.120 cut at the source'
        $asked = New-Object System.Collections.Generic.List[string]
        $r = Invoke-RALaReportRead -Query $q -Read { param($k) $asked.Add($k); if ($k -match 'summarize SIRows') { return , @([pscustomobject]@{ SIRows = 4; SITiered = 0; SIKeySum = 6 }) }; if ($k -notmatch 'where SICutKey % 2') { throw (Refusal 'Query execution has exceeded the allowed limits') }; , @([pscustomobject]@{ si_ci_id = 'one'; Cve = 'a'; SICutKey = 1 }, [pscustomobject]@{ si_ci_id = 'one'; Cve = 'b'; SICutKey = 2 }) } -Sleep { param($s) }
        @($asked | Where-Object { $_ -match 'hash\(_ciId\)' }).Count | Should -Be 0
        @($r.Rows).Count | Should -Be 4 -Because 'two findings of one asset in each part are two findings, never one'
    }
    It 'the Log Analytics reader sends a report''s query this way and a lookup the way it was' {
        $script:Went = ''
        function script:Invoke-LogAnalyticsKqlQuery { param($WorkspaceResourceId, $Query) , @([pscustomobject]@{ a = 1 }) }
        Mock Invoke-RALaReportRead { $script:Went = "report $ReportName"; @{ Rows = @(); Parts = 1 } }
        $null = Invoke-LogAnalyticsKqlQueryParted -WorkspaceResourceId '/x' -Query 'T' -What 'the report''s query' -ReportName 'R_Detailed'
        $script:Went | Should -Be 'report R_Detailed'
        $script:Went = ''
        $rows = Invoke-LogAnalyticsKqlQueryParted -WorkspaceResourceId '/x' -Query 'T' -What 'the lookup ''_x'''
        $script:Went | Should -Be ''
        @($rows).Count | Should -Be 1
    }
    It 'the split knows the reports it is for, and no other: both Azure Defender recommendation reports' {
        $can = @($script:Queries.Keys | Where-Object { (Get-RALaCiSplitPlan -Query $script:Queries[$_]).Can } | Sort-Object)
        $can | Should -Be @('Azure_DefenderRecommendations_Detailed', 'Azure_DefenderRecommendations_Summary')
        $script:Queries.Count | Should -BeGreaterThan 100
    }
}
