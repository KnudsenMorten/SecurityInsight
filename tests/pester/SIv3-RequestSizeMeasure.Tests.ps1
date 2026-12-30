#Requires -Version 7.0
<#
    3.1.122 -- THE SIZE OF A REQUEST IS MEASURED, OR THE MEASUREMENT FAILS. It is never a smaller number.

    Live 23 Dec, a large install: a report was given up at part 1 of 2 because "the query text" was 6.3 MB in every part.
    No text of the report is that large, and the same report was sent in 128 parts the day before. The number is what is left
    after subtracting the lookups split per part, so it is wrong when a lookup's own size was counted too small.
    What these tests keep true, on the real functions:
      (1) PowerShell answers a property whose getter fails with nothing, no error -- why a count must not hang on one;
      (2) the count in pieces is the same number as before, also at the borders of the pieces;
      (3) a count that fails stops the measurement with its own error, marked as memory when it was memory;
      (4) a request over the limit only by a rest nobody can name is asked in more parts, and given up when more parts do not
          make that rest smaller; a piece with a NAME that is too large is given up at once, as before;
      (5) a Summary report's assets are counted once when one slice was asked in parts.
    OFFLINE. NO EMOJI IN THIS FILE.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $ra = Join-Path $script:SIRoot 'engine/risk-analysis/_shared'
    . (Join-Path $ra 'RA-ProfileAugment.ps1')
    . (Join-Path $ra 'RA-GraphHunting.ps1')
    . (Join-Path $ra 'RA-AutoBucketing.ps1')
    . (Join-Path $ra 'RA-SummaryBucketMerge.ps1')
    function script:Write-Info  { param($m) }
    function script:Write-Warn2 { param($m) $script:Warned += , [string]$m }
    function script:Get-OldBytes { param([string]$T) [System.Text.Encoding]::UTF8.GetByteCount($T) + [regex]::Matches($T, '["\\\r\n\t]').Count }
}

Describe '(1) a property getter that fails gives nothing in PowerShell, a method call throws' -Tag 'none' {
    BeforeAll {
        Add-Type -TypeDefinition 'public class SIFailingGetter { public int Count { get { throw new System.OutOfMemoryException("no memory"); } } public int Get() { throw new System.OutOfMemoryException("no memory"); } }'
    }
    It 'the getter: no error, nothing returned, and a sum with it is silently too small' {
        $o = New-Object SIFailingGetter
        $v = 'untouched'; $err = $null
        try { $v = $o.Count } catch { $err = $_ }
        $err | Should -BeNullOrEmpty
        $v | Should -BeNullOrEmpty
        (5 + $o.Count) | Should -Be 5
    }
    It 'the same failure in a method call is an error' {
        { (New-Object SIFailingGetter).Get() } | Should -Throw
    }
}

Describe '(2) the count in pieces is the same number' {
    It 'every escaped character, text without any, other letters, and an empty text' {
        foreach ($t in @("a`"b\c`r`nd`te", 'plain', ([string][char]0xE6 + [char]0x20AC + '"'), ([char]::ConvertFromUtf32(0x1F600) + "`n"), ('"' * 1000))) {
            Get-RARequestWireBytes -Text $t | Should -Be (Get-OldBytes $t)
        }
        Get-RARequestWireBytes -Text '' | Should -Be 0
        Get-RARequestWireBytes -Text $null | Should -Be 0
    }
    It 'at the borders of the pieces: one less, exactly, one more, several pieces' {
        foreach ($len in @(65535, 65536, 65537, 131072, 200001)) {
            $sb = New-Object System.Text.StringBuilder
            while ($sb.Length -lt $len) { [void]$sb.Append('"0123","ab\c",' + "`n") }
            $t = $sb.ToString().Substring(0, $len - 1) + '"'
            Get-RARequestWireBytes -Text $t | Should -Be (Get-OldBytes $t) -Because "$len characters"
        }
    }
    It 'a piece of one character counts the same' {
        Get-RAEscapedCharCount -Text "`"a`"`n\" -Piece 1 | Should -Be 4
    }
}

Describe '(3) a count that fails is an error, never a smaller number' {
    It 'out of memory: its own error, recognised as memory by the bucket loop' {
        Mock Get-RAEscapedCharCount { throw (New-Object System.OutOfMemoryException) }
        $err = $null; $v = $null
        try { $v = Get-RARequestWireBytes -Text 'abc"' } catch { $err = $_ }
        $v | Should -BeNullOrEmpty
        [string]$err.Exception.Message | Should -Match 'the size of a request could not be measured \(Risk Analysis ran out of memory counting it\)'
        Test-RABucketOutOfMemory -Err $err | Should -BeTrue
        Test-RAOutOfMemoryError -Err $err | Should -BeTrue
        Test-RALookupTooLargeError -Err $err | Should -BeFalse -Because 'nothing was found to be too large'
    }
    It 'any other failure: its own error, not called memory' {
        Mock Get-RAEscapedCharCount { throw 'something else' }
        $err = $null; try { $null = Get-RARequestWireBytes -Text 'abc"' } catch { $err = $_ }
        [string]$err.Exception.Message | Should -Match 'could not be measured \(something else\)'
        Test-RABucketOutOfMemory -Err $err | Should -BeFalse
    }
    It 'the shape of a request stops on it too' {
        Mock Get-RAEscapedCharCount { throw (New-Object System.OutOfMemoryException) }
        $script:_RAHybridLookups = @()
        { Assert-RAHybridQueryFits -Query 'let a = 1;' -BucketCount 2 } | Should -Throw '*could not be measured*'
    }
}

Describe '(4) one more try with more parts, before a report is given up' {
    BeforeEach {
        $global:SI_HuntingRequestCapBytes = 100000
        $script:Warned = @(); $script:_RAUnnamedRest = $null; $script:_HybridCacheReport = 7
        # a split lookup of -Chars characters whose recorded size is -Short bytes too small
        function script:Invoke-Ask { param([int]$Chars, [int]$Short, [int]$Parts)
            $let = "let _ciLink = datatable(a:string) [`n`"" + ('x' * $Chars) + "`",`n];"
            $script:_RAHybridLookups = @(@{ Name = '_ciLink'; Rows = 5; TotalRows = 10; WireBytes = ((Get-RARequestWireBytes -Text $let) - $Short); Whole = $false; Cut = $false })
            $e = $null; try { Assert-RAHybridQueryFits -Query "$let`n_ciLink | count" -BucketCount $Parts } catch { $e = $_ }
            $e
        }
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null }

    It 'the live shape: a rest nobody can name at 2 parts is a size refusal the loop splits on, not "cannot make it fit"' {
        $e = Invoke-Ask -Chars 900000 -Short 200000 -Parts 2
        Test-RALookupTooLargeError -Err $e | Should -BeFalse
        [string]$e.Exception.Message | Should -Match '413 Request Entity Too Large: the query is asked in more parts'
        Get-RABucketFailureAction -Err $e -AllTimedOut $false | Should -Be 'Split'
        $s = $script:_RAHybridLastRequest
        Get-RARefusedRequestVerdict -Err $e | Should -BeNullOrEmpty -Because 'the rest is counted with what splitting shrinks'
        Test-RASplitCanStillFit -Err $e -InlineBytes ([long]$s.HashBytes) -OverheadBytes ([long]$s.FixedBytes) -LimitBytes 100000 | Should -BeTrue
    }
    It 'the rest gets smaller with more parts: asked on, and a part that fits is sent' {
        Test-RALookupTooLargeError -Err (Invoke-Ask -Chars 900000 -Short 400000 -Parts 2) | Should -BeFalse
        Test-RALookupTooLargeError -Err (Invoke-Ask -Chars 225000 -Short 110000 -Parts 8) | Should -BeFalse
        Invoke-Ask -Chars 56000 -Short 27000 -Parts 32 | Should -BeNullOrEmpty
    }
    It 'more parts leave the rest as it was: given up with the named error -- it is not split without end' {
        Test-RALookupTooLargeError -Err (Invoke-Ask -Chars 300000 -Short 200000 -Parts 2) | Should -BeFalse
        Test-RALookupTooLargeError -Err (Invoke-Ask -Chars 300000 -Short 200000 -Parts 2) | Should -BeFalse -Because 'the other part of the same two is no comparison'
        Test-RALookupTooLargeError -Err (Invoke-Ask -Chars 300000 -Short 200000 -Parts 8) | Should -BeTrue
        @($script:Warned | Where-Object { $_ -match 'si-ra-0302.*_ciLink \d+ KB \(5 of 10 rows, split per slice\), query text \d+ KB; together' }).Count | Should -Be 1 -Because 'the log names the lookups, their sizes and the rest'
    }
    It 'a rest that never gets smaller, and one that gets a little smaller every time, both END: the reason is given, at the second count or when it fits' {
        $asked = 0; $parts = 2; $e = $null
        do { $asked++; $e = Invoke-Ask -Chars 300000 -Short 200000 -Parts $parts; $parts = $parts * 4 } while ($null -ne $e -and -not (Test-RALookupTooLargeError -Err $e) -and $asked -lt 20)
        $asked | Should -Be 2
        [string]$e.Exception.Message | Should -Match 'splitting the query into more parts cannot make it fit'
        # 70 % of it at every step: always "smaller", so asked on -- and then it is under the limit, never an endless split
        $script:_HybridCacheReport = 9
        $asked = 0; $parts = 2; $rest = 900000.0; $e = $null
        do { $asked++; $e = Invoke-Ask -Chars ([int]$rest) -Short ([int]($rest - 1000)) -Parts $parts; $parts = $parts * 4; $rest = $rest * 0.7 } while ($null -ne $e -and -not (Test-RALookupTooLargeError -Err $e) -and $asked -lt 20)
        $e | Should -BeNullOrEmpty -Because 'it fits in the end'
        $asked | Should -BeLessThan 12
    }
    It 'the next report starts again' {
        $null = Invoke-Ask -Chars 300000 -Short 200000 -Parts 2
        $script:_HybridCacheReport = 8
        Test-RALookupTooLargeError -Err (Invoke-Ask -Chars 300000 -Short 200000 -Parts 8) | Should -BeFalse
    }
    It 'a piece with a name that is too large by itself is given up at once, also when there is a rest' {
        $big = "let _odd = print a = `"$('y' * 150000)`";"
        $script:_RAHybridLookups = @()
        $e = $null; try { Assert-RAHybridQueryFits -Query "$big`n_odd" -BucketCount 2 } catch { $e = $_ }
        Test-RALookupTooLargeError -Err $e | Should -BeTrue
        $script:_RAHybridLookups = @(@{ Name = '_pairs'; Rows = 5; TotalRows = 5; WireBytes = 150000; Whole = $true; Cut = $false })
        $e = $null; try { Assert-RAHybridQueryFits -Query ("let _pairs = datatable(a:string) [`n`"$('z' * 150000)`",`n];`n_pairs | count") -BucketCount 2 } catch { $e = $_ }
        Test-RALookupTooLargeError -Err $e | Should -BeTrue
    }
}

Describe '(5) the parts of one slice by lookup key' {
    BeforeAll {
        $script:Yaml = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'risk-analysis-detection/RiskAnalysis_Queries_Locked.yaml')) -replace "`r", ''
        # the Summary reports with a cut point: whose numbers can be put together from parts of one asset ...
        $script:Divided = @('Identity_Admin_LogonTo_VulnerableDevice_Summary', 'Identity_Admin_LogonTo_InternetExposedDevice_Summary', 'Identity_Admin_LogonTo_LowTierDevice_Summary', 'Identity_EligibleAdmin_LogonTo_ExploitableDevice_Summary')
        # ... and whose cannot: such a slice stays a named loss (NOT COMPLETE)
        $script:NotDivided = @{
            'Azure_Recommendations_Summary' = 'its UniqueIssues is a dcount'
            'Attack_Paths_Summary_Github_to_Azure_Resources' = 'already summarized'
            'Attack_Paths_Summary_Public_IP_to_VM_with_CVE_Exploitation' = 'already summarized'
            'Attack_Paths_Summary_Identity_Group_Membership_to_Privileged_Resources' = 'already summarized'
            'Attack_Paths_Summary_Data_Sensitivity_to_Exposed_Credentials' = 'already summarized'
            'Attack_Paths_Summary_Credential_Based_Lateral_Movement' = 'already summarized'
            'Attack_Paths_Summary_ServicePrincipal_Impersonates_Users' = 'its AssetCount is a dcount'
            'Attack_Paths_Summary_Workload_ManagedIdentity_to_Azure_Resources' = 'its AssetCount is a dcount'
            'Attack_Paths_Summary_SignIn_Entitlement_to_Tier0_Servers' = 'its AssetCount is a dcount'
            'Attack_Paths_Summary_Owner_to_Privileged_Service_Principal' = 'its AssetCount is a dcount'
        }
        function script:Get-QueryText { param([string]$Block)
            $ls = $Block.Substring($Block.IndexOf('ReportQuery:')) -split "`n"; $out = New-Object System.Collections.Generic.List[string]
            foreach ($l in @($ls | Select-Object -Skip 2)) { if ($l.Trim() -and $l -notmatch '^ {8}') { break }; $out.Add($l) }
            return ($out -join "`n")
        }
        # the report's OWN final summarize over made-up rows: every aggregate it uses is worked out here, an unknown one fails
        function script:Get-CellValue { param([string]$Col, $Row)
            switch -Regex ($Col) {
                '^(AssetId|UserDisplayName|UserEntraId|AssetName)$' { return "$Col-$($Row.Asset)" }
                '^(DeviceName|DeviceShown|MdeDeviceId)$' { return "$Col-$($Row.Device)" }
                '^RiskFactor_Probability$' { return $Row.N }
                '^(RiskFactor_Probability_Detailed|RiskFactorIds)$' { return "$Col-$($Row.N)" }
                '^RiskFactor_Consequence$' { return 3 }
                default { return "$Col-same" }
            }
        }
        function script:Get-ExprValue { param([string]$Expr, $Row)
            $x = $Expr.Trim()
            while ($x -match '^tostring\s*\((.*)\)$') { $x = $Matches[1].Trim() }
            if ($x -match '^"(.*)"$') { return $Matches[1] }
            if ($x -match '^column_ifexists\(') { return '' }
            if ($x -match '^strcat\((.*)\)$') { return ((@([regex]::Matches($Matches[1], '"[^"]*"|\w+') | ForEach-Object { if ($_.Value[0] -eq '"') { $_.Value.Trim('"') } else { Get-CellValue -Col $_.Value -Row $Row } })) -join '') }
            if ($x -match '^\w+$') { return (Get-CellValue -Col $x -Row $Row) }
            throw "the test does not know the expression: $Expr"
        }
        function script:Get-AggRow { param([string]$Query, [object[]]$Rows)
            $code = [regex]::Replace($Query, '(?m)//.*$', '')
            $t = $code.Substring($code.LastIndexOf('| summarize') + 11)
            $by = [regex]::Match($t, '(?m)^\s*by\s'); $aggs = $t.Substring(0, $by.Index)
            $items = New-Object System.Collections.Generic.List[string]; $d = 0; $f = 0; $s = $aggs + ','
            for ($i = 0; $i -lt $s.Length; $i++) { if ($s[$i] -eq '(') { $d++ } elseif ($s[$i] -eq ')') { $d-- } elseif ($s[$i] -eq ',' -and $d -eq 0) { $v = $s.Substring($f, $i - $f).Trim(); if ($v) { $items.Add($v) }; $f = $i + 1 } }
            $o = [ordered]@{}
            $keyText = ($t.Substring($by.Index + $by.Length) -split '\|')[0]
            foreach ($k in @($keyText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) { $o[$k] = "$k-one" }
            foreach ($it in $items) {
                if ($it -match '^arg_max\((.*)\)$') {
                    $cs = @($Matches[1] -split ',' | ForEach-Object { $_.Trim() }); $best = $null
                    foreach ($r in $Rows) { $v = Get-CellValue -Col $cs[0] -Row $r; if ($null -eq $best -or $v -gt $best.V) { $best = @{ V = $v; R = $r } } }
                    foreach ($c in $cs) { $o[$c] = Get-CellValue -Col $c -Row $best.R }
                    continue
                }
                $null = $it -match '(?s)^(\w+)\s*=\s*(.*)$'; $n = $Matches[1]; $e = $Matches[2].Trim()
                $o[$n] = switch -Regex ($e) {
                    '^count\(\)$' { [long]$Rows.Count; break }
                    '^dcount\((\w+)\)$' { [long]@($Rows | ForEach-Object { Get-CellValue -Col $Matches[1] -Row $_ } | Sort-Object -Unique).Count; break }
                    '^strcat_array\(array_sort_asc\(make_set\((.*)\)\), "(.)"\)$' { $x = $Matches[1]; $dl = $Matches[2]; (@($Rows | ForEach-Object { Get-ExprValue -Expr $x -Row $_ } | Sort-Object -Unique) -join $dl); break }
                    '^make_set\((.*)\)$' { $x = $Matches[1]; , @($Rows | ForEach-Object { Get-ExprValue -Expr $x -Row $_ } | Sort-Object -Unique); break }
                    '^max\((.*)\)$' { $x = $Matches[1]; ($Rows | ForEach-Object { Get-ExprValue -Expr $x -Row $_ } | Measure-Object -Maximum).Maximum; break }
                    '^min\((.*)\)$' { $x = $Matches[1]; @($Rows | ForEach-Object { Get-ExprValue -Expr $x -Row $_ } | Sort-Object)[0]; break }
                    '^(any|take_any)\((.*)\)$' { Get-ExprValue -Expr $Matches[2] -Row $Rows[0]; break }
                    default { throw "the test does not know the aggregate: $it" }
                }
            }
            [pscustomobject]$o
        }
    }
    It 'every report that declares needed keys can be divided, and the filter stands before the cut point' {
        $n = 0
        foreach ($blk in @($script:Yaml -split "(?m)^\s+- ReportName: " | Select-Object -Skip 1 | Where-Object { $_ -match 'LookupNeededKeys:' })) {
            $name = ($blk -split "`n")[0].Trim(); $n++
            $keys = [regex]::Match($blk, '(?m)^        Keys: \|-\n(?<k>(?:          .*\n)+)').Groups['k'].Value
            $keys | Should -Not -BeNullOrEmpty -Because $name
            $lookup = [regex]::Match($blk, '- Lookup: (\S+)').Groups[1].Value
            $script:_RALookupNeededKeys = @(@{ Lookup = $lookup; Column = 'c'; Keys = (($keys -split "`n" | ForEach-Object { $_.Trim() }) -join "`n") })
            $q = "let $lookup = datatable(c:string) [];`n" + (Get-QueryText $blk)
            Test-RALookupPartPossible -Query $q -PartCount 4 -ReportName $name | Should -Be ($name -notin @($script:NotDivided.Keys)) -Because $name
            $p = Add-RALookupPartFilter -Query $q -PartCount 4 -PartIndex 3
            $p.IndexOf('% 4) == 3   // lookup part') | Should -BeGreaterThan 0
            $p.IndexOf('// lookup part') | Should -BeLessThan $p.IndexOf('//__SI_LOOKUP_KEYS_HERE__')
            (Add-RALookupPartFilter -Query $q -PartCount 1) | Should -Be $q
        }
        $n | Should -BeGreaterThan 20
    }
    It 'every Summary report with a cut point is listed: the ones whose numbers can be put together from parts of one asset, and why the others are a named loss' {
        $seen = @{}; $table = New-Object System.Collections.Generic.List[string]; $noCut = New-Object System.Collections.Generic.List[string]
        foreach ($blk in @($script:Yaml -split "(?m)^\s+- ReportName: " | Select-Object -Skip 1)) {
            if ($blk.IndexOf('ReportQuery:') -lt 0) { continue }   # a report set (it lists reports by name, it has no query)
            $q = Get-QueryText $blk; $at = $q.IndexOf('//__SI_LOOKUP_KEYS_HERE__'); $name = ($blk -split "`n")[0].Trim()
            if ($at -lt 0) {   # no cut point: its lookups are never divided, so nothing has to be added up
                if ($name -like '*Summary*') { $noCut.Add($name); Test-RALookupPartPossible -Query $q -PartCount 4 | Should -BeFalse -Because $name }
                continue
            }
            $why = Get-RAPartedSummaryVerdict -Text $q.Substring($at) -Before $q.Substring(0, $at) -RowsMerged ($name -like '*_Summary*')
            $table.Add(('{0,-90} {1}' -f $name, $(if ($why) { "not divided: $why" } else { 'may be added up' })))
            if ($script:NotDivided.ContainsKey($name)) { $why | Should -Match $script:NotDivided[$name] -Because $name }
            else { $why | Should -Be '' -Because $name }
            if ($name -like '*Summary*') { $seen[$name] = $why }
        }
        Write-Host ("verdict per report with a cut point:`n  " + (@($table | Sort-Object) -join "`n  "))
        Write-Host ("Summary reports: {0}; with a cut point {1} (above); without one, never divided {2}:`n  {3}" -f ($seen.Count + $noCut.Count), $seen.Count, $noCut.Count, (@($noCut | Sort-Object) -join "`n  "))
        ($seen.Count + $noCut.Count) | Should -BeGreaterThan 60 -Because 'every Summary report of the shipped queries is asked'
        $table.Count | Should -BeGreaterThan $seen.Count -Because 'the Detailed reports are asked too'
        foreach ($n in @($script:Divided) + @($script:NotDivided.Keys)) { $seen.ContainsKey($n) | Should -BeTrue -Because "$n has a cut point" }
        $seen.Count | Should -Be (@($script:Divided).Count + $script:NotDivided.Count) -Because 'a new Summary report with a cut point is placed in one of the two lists on purpose'
    }
    It '<_>: ONE asset in four parts gives the numbers of the whole' -ForEach @('Identity_Admin_LogonTo_VulnerableDevice_Summary', 'Identity_Admin_LogonTo_InternetExposedDevice_Summary', 'Identity_Admin_LogonTo_LowTierDevice_Summary', 'Identity_EligibleAdmin_LogonTo_ExploitableDevice_Summary') {
        $name = $_
        $blk = @($script:Yaml -split "(?m)^\s+- ReportName: " | Where-Object { ($_ -split "`n")[0].Trim() -eq $name })[0]
        $q = Get-QueryText $blk
        # nine rows: one account on seven devices, two accounts on one device each; the first one's rows are in all four parts
        $rows = @(for ($i = 0; $i -lt 9; $i++) { @{ Asset = $(if ($i -lt 7) { 'a1' } else { "a$($i - 5)" }); Device = "d$i"; N = $i } })
        $whole = @(Get-AggRow -Query $q -Rows $rows)
        $parts = @(for ($p = 0; $p -lt 4; $p++) { $mine = @($rows | Where-Object { $_.N % 4 -eq $p }); if ($mine.Count) { Get-AggRow -Query $q -Rows $mine } })
        $parts.Count | Should -Be 4
        $m = Merge-RASummaryBucketRows -Rows $parts -Query $q
        @($m.Rows).Count | Should -Be 1
        $whole[0].AssetCount | Should -Be 3; $whole[0].TotalIssues | Should -Be 9
        foreach ($c in @($whole[0].PSObject.Properties.Name)) {
            ((@($m.Rows[0].$c) | Sort-Object) -join '~') | Should -Be ((@($whole[0].$c) | Sort-Object) -join '~') -Because "$name, $c"
        }
    }
    It 'an aggregate that parts of one asset cannot be added up to is refused, one that can is not' {
        $f = { param($agg) Get-RAPartedSummaryVerdict -Text "T`n| summarize $agg by Tier`n| order by Tier asc" }
        & $f 'N = count(), M = max(x), S = sum(y), L = make_set(z), D = dcount(z)' | Should -Be ''
        & $f 'D = dcount(DeviceKey), P = make_set(strcat(Name, "|", DeviceKey))' | Should -Be ''
        & $f 'D = dcount(DeviceKey), P = make_set(strcat(Name, "|", OtherId))' | Should -Match 'its D is a dcount'
        & $f 'A = avg(x)' | Should -Match 'its A is a avg'
        & $f 'P = percentile(x, 95)' | Should -Match 'percentile'
        Get-RAPartedSummaryVerdict -Text "T`n| summarize a = count() by b, c`n| summarize sum(a) by b" | Should -Match 'already summarized'
        Get-RAPartedSummaryVerdict -Text "T`n| distinct a, b" | Should -Match 'distinct'
        Get-RAPartedSummaryVerdict -Text "T`n| mv-apply f = fs on (summarize s = make_set(f))`n| extend x = 1" | Should -Be '' -Because 'that summarize is inside one row'
    }
    It 'a number worked out from more than one, and a column without a name, are refused: <Agg>' -ForEach @(
        @{ Agg = 'OpenPct = countif(Open) * 100.0 / count(), N = count()'; Want = 'its OpenPct is worked out from more than one number' }
        @{ Agg = 'A = sum(x) / count()'; Want = 'its A is worked out from more than one number' }
        @{ Agg = 'A = max(x) - min(x)'; Want = 'its A is worked out from more than one number' }
        @{ Agg = 'TotalIssues = sum(x), count()'; Want = 'cannot be read: count\(\)' }
        @{ Agg = 'avg(z)'; Want = 'cannot be read: avg\(z\)' }
        @{ Agg = '(a, b) = arg_max(x, y)'; Want = 'cannot be read' }
        @{ Agg = 'arg_max(x, *)'; Want = 'cannot be read' }
    ) {
        Get-RAPartedSummaryVerdict -Text "T`n| summarize $Agg by Tier" | Should -Match $Want
    }
    It 'a dcount is counted again only from a list that is whole and still there: <Case>' -ForEach @(
        @{ Case = 'there'; List = 'L = make_set(x)'; After = '| order by Tier asc'; Ok = $true }
        @{ Case = 'named by a project'; List = 'L = make_set(x)'; After = '| project Tier, D, L'; Ok = $true }
        @{ Case = 'a limit on its length'; List = 'L = make_set(x, 5)'; After = '| order by Tier asc'; Ok = $false }
        @{ Case = 'taken away'; List = 'L = make_set(x)'; After = '| project-away L'; Ok = $false }
        @{ Case = 'taken away by a pattern'; List = 'L = make_set(x)'; After = '| project-away L*'; Ok = $false }
        @{ Case = 'not in the project'; List = 'L = make_set(x)'; After = '| project Tier, D'; Ok = $false }
    ) {
        $v = Get-RAPartedSummaryVerdict -Text "T`n| summarize D = dcount(x), $List by Tier`n$After"
        if ($Ok) { $v | Should -Be '' } else { $v | Should -Match 'its D is a dcount' }
    }
    It '(1) strings and comments are read in one pass, and brackets that do not match are never "yes": <Case>' -ForEach @(
        @{ Case = 'a bracket in a single-quoted text before the summarize'; Text = "| extend a = split(b, '(')[0]`n| summarize A = avg(x) by Tier"; Want = 'its A is a avg' }
        @{ Case = 'a closing bracket in a single-quoted text'; Text = "| where a != ')'`n| summarize A = avg(x) by Tier"; Want = 'its A is a avg' }
        @{ Case = 'a verbatim single-quoted text'; Text = "| where a matches regex @'\(x'`n| summarize A = avg(x) by Tier"; Want = 'its A is a avg' }
        @{ Case = 'a verbatim double-quoted text that ends in a backslash'; Text = "| where a startswith @`"C:\(\`"`n| summarize A = avg(x) by Tier"; Want = 'its A is a avg' }
        @{ Case = 'a // inside a text'; Text = "| extend l = strcat(`"https://x/`", id) | distinct a"; Want = 'distinct' }
        @{ Case = 'a // inside a single-quoted text'; Text = "| extend l = strcat('https://x/(', id) | distinct a"; Want = 'distinct' }
        @{ Case = 'an apostrophe and a bracket in a comment'; Text = "| extend a = 1   // the device's (own`n| summarize A = avg(x) by Tier"; Want = 'its A is a avg' }
        @{ Case = 'a quote in a comment'; Text = "| extend a = 1   // 5`" (`n| distinct a"; Want = 'distinct' }
        @{ Case = 'a bracket that is never closed'; Text = "| extend a = strcat(b, c`n| summarize A = avg(x) by Tier"; Want = 'brackets cannot be read' }
        @{ Case = 'a bracket too many'; Text = "| extend a = 1) | extend b = (2"; Want = 'brackets cannot be read' }
        @{ Case = 'brackets of two kinds crossed'; Text = "| extend a = (b[0)]"; Want = 'brackets cannot be read' }
        @{ Case = 'a text without its end quote'; Text = "| extend a = 'b`n| summarize A = avg(x) by Tier"; Want = 'no end quote' }
    ) { Get-RAPartedSummaryVerdict -Text $Text | Should -Match $Want }
    It '(1) ... and the same texts in a report that can be divided are no reason against it' {
        Get-RAPartedSummaryVerdict -Text "| extend a = split(b, '(')[0], l = strcat('https://x/', id), p = @'\('   // the device's (own`n| summarize N = count(), L = make_set(strcat(a, ')')) by Tier`n| order by Tier asc" | Should -Be ''
    }
    It '(2) rows that would come once per part, a Detailed report too: <Case>' -ForEach @(
        @{ Case = 'union'; Text = '| union (Other | project a)'; Want = 'union' }
        @{ Case = 'join kind=rightouter'; Text = '| join kind=rightouter (O) on k'; Want = "kind 'rightouter'" }
        @{ Case = 'join kind = fullouter with a hint'; Text = '| join hint.strategy=broadcast kind = fullouter (O) on k'; Want = "kind 'fullouter'" }
        @{ Case = 'join kind=rightanti'; Text = '| join kind=rightanti (O) on k'; Want = "kind 'rightanti'" }
        @{ Case = 'join kind=rightsemi'; Text = '| join kind=rightsemi (O) on k'; Want = "kind 'rightsemi'" }
        @{ Case = 'a join without a kind (one left row per key of each part)'; Text = '| join (O) on k'; Want = "kind 'innerunique'" }
        @{ Case = 'count (one row per part)'; Text = '| count'; Want = 'count' }
        @{ Case = 'a value from the row before'; Text = '| order by a asc | extend n = row_number()'; Want = 'neighbouring rows' }
        @{ Case = 'a step this check does not know'; Text = '| evaluate pivot(a)'; Want = 'evaluate' }
    ) {
        Get-RAPartedSummaryVerdict -Text "$Text`n| project a, k" | Should -Match $Want
        Get-RAPartedSummaryVerdict -Text "$Text`n| summarize N = count() by k" | Should -Match $Want
    }
    It '(2) a join that starts from the divided rows is no reason: <_>' -ForEach @('inner', 'leftouter', 'leftsemi', 'leftanti') {
        Get-RAPartedSummaryVerdict -Text "| join kind=$_ (O) on k | lookup (P) on k`n| project a, k" | Should -Be ''
    }
    It '(2) a later statement goes on with the divided rows themselves, once, or the report is not divided' {
        $b = "let Other = T1;`nlet Rows = T`n"
        Get-RAPartedSummaryVerdict -Text "| extend a = 1;`nRows`n| project a" -Before $b | Should -Be ''
        Get-RAPartedSummaryVerdict -Text "| extend a = 1;`nOther`n| project a" -Before $b | Should -Match 'another statement'
        Get-RAPartedSummaryVerdict -Text "| extend a = 1;`nRows`n| join kind=inner (Rows | project a) on a" -Before $b | Should -Match 'another statement'
        Get-RAPartedSummaryVerdict -Text "| extend a = 1;`nRows`n| project a" | Should -Match 'another statement'
    }
    It '(3) a filter after the summarize reads group columns alone: <Where>' -ForEach @(
        @{ Where = 'Findings > 5'; Want = 'filters its groups by Findings' }
        @{ Where = 'Tier == 0 and Findings > 5'; Want = 'filters its groups by Findings' }
        @{ Where = 'array_length(Names) > 1'; Want = 'filters its groups by Names' }
        @{ Where = 'column_ifexists("Findings", 0) > 5'; Want = 'filters its groups by Findings' }
        @{ Where = 'Band == "High"'; Want = 'filters its groups by Band' }
        @{ Where = 'Tier == 0'; Want = '' }
        @{ Where = 'isnotempty(Domain) and Domain in ("Findings", ''b'') and not(Tier > 2)'; Want = '' }
    ) {
        $v = Get-RAPartedSummaryVerdict -Text "| summarize Findings = count(), Top = max(s), Names = make_set(n) by Tier, Domain`n| extend Band = iff(Top > 5, `"High`", `"Low`")`n| where $Where`n| order by Tier asc"
        if ($Want) { $v | Should -Match $Want } else { $v | Should -Be '' }
    }
    It '(3) a group column worked out again from a number of the group, and rows made or joined after the summarize, are refused' {
        Get-RAPartedSummaryVerdict -Text "| summarize N = max(x) by Tier`n| extend Tier = iff(N > 5, 0, 1)" | Should -Match 'group column Tier'
        Get-RAPartedSummaryVerdict -Text "| summarize N = count(), L = make_set(x) by Tier`n| mv-expand L" | Should -Match "after its summarize the rows go through 'mv-expand'"
    }
    It '(4) count and sum after a step that makes several rows of one: the parts add up to the whole' {
        $q = "| join kind=inner (Links) on Asset`n| mv-expand Cve = Cves`n| summarize Findings = count(), Points = sum(P) by Tier"
        Get-RAPartedSummaryVerdict -Text $q | Should -Be ''
        # seven rows, joined with 1..3 links each, then 1..4 CVEs each; the parts divide the rows BEFORE that
        $base = @(0..6 | ForEach-Object { [pscustomobject]@{ I = $_; Links = 1 + ($_ % 3); Cves = 1 + ($_ % 4); P = 10 + $_ } })
        $sum = { param($rows) $n = 0; $p = 0; foreach ($r in $rows) { for ($l = 0; $l -lt $r.Links; $l++) { for ($c = 0; $c -lt $r.Cves; $c++) { $n++; $p += $r.P } } }; [pscustomobject]@{ Tier = 0; Findings = [long]$n; Points = [long]$p } }
        $whole = & $sum $base
        $parts = @(0..3 | ForEach-Object { $k = $_; & $sum @($base | Where-Object { $_.I % 4 -eq $k }) })
        $m = Merge-RASummaryBucketRows -Rows $parts -Query $q
        @($m.Rows).Count | Should -Be 1
        $m.Rows[0].Findings | Should -Be $whole.Findings; $m.Rows[0].Points | Should -Be $whole.Points
        $whole.Findings | Should -BeGreaterThan $base.Count -Because 'the step does make several rows of one'
    }
    It '(5) what the merge would get wrong is refused: <Case>' -ForEach @(
        @{ Case = 'a list written over by its length'; Text = '| summarize X = make_set(a) by Tier | extend X = array_length(X)'; Want = 'its X is written over' }
        @{ Case = 'a sum written over by a constant'; Text = '| summarize S = sum(a) by Tier | extend S = 5'; Want = 'its S is written over' }
        @{ Case = 'a length whose list is taken away'; Text = '| summarize L = make_set(a) by Tier | extend N = array_length(L) | project-away L'; Want = 'its N is worked out from L, which is taken away' }
        @{ Case = 'a length whose list is not in the project'; Text = '| summarize L = make_set(a) by Tier | extend N = array_length(L) | project Tier, N'; Want = 'its N is worked out from L' }
        @{ Case = 'a sentence whose number is taken away'; Text = '| summarize C = count() by Tier | extend T = strcat("n: ", tostring(C)) | project-away C'; Want = 'its T is worked out from C' }
        @{ Case = 'a band whose maximum is taken away'; Text = '| summarize M = max(s) by Tier | extend Band = iff(M > 5, "High", "Low") | project-away M'; Want = 'its Band is worked out from M' }
        @{ Case = 'pairs that end in something that is no asset'; Text = '| summarize D = dcount(CveId), P = make_set(strcat(AssetName, "|", CveId)) by Tier'; Want = 'its D is a dcount' }
        @{ Case = 'a shortened list beside the whole one'; Text = '| summarize D = dcount(x), L = make_set(x), Few = make_set(x, 5) by Tier'; Want = 'its D is a dcount' }
    ) { Get-RAPartedSummaryVerdict -Text $Text | Should -Match $Want }
    It '(5) ... and what it gets right is not: <Text>' -ForEach @(
        @{ Text = '| summarize L = make_set(a) by Tier | extend N = array_length(L)' }
        @{ Text = '| summarize L = make_set(a) by Tier | extend L = array_sort_asc(L)' }
        @{ Text = '| summarize M = max(s) by Tier | extend M = coalesce(M, 0)' }
        @{ Text = '| summarize M = max(s) by Tier | extend Top = coalesce(M, 0) | project-away M' }
        @{ Text = '| summarize M = max(s) by Tier | extend Band = iff(M > 5, "High", "Low")' }
    ) { Get-RAPartedSummaryVerdict -Text $Text | Should -Be '' }
    It '(5) the latest and the earliest time of a group come from any part, never from the first: <Case>' -ForEach @(
        @{ Case = 'ISO text'; A = '2026-12-01T10:00:00Z'; B = '2026-12-20T10:00:00.5Z'; C = '2025-12-31T10:00:00Z' }
        @{ Case = 'a [datetime], over the end of a year'; A = [datetime]'2026-12-01T10:00:00Z'; B = [datetime]'2027-01-02T10:00:00Z'; C = [datetime]'2026-02-03T10:00:00Z' }
        @{ Case = 'a duration'; A = '09:00:00'; B = '1.02:00:00'; C = '00:10:00' }
    ) {
        $q = '| summarize arg_max(Seen, Who), First = min(Seen), Last = max(Seen), N = count() by Tier'
        Get-RAPartedSummaryVerdict -Text $q | Should -Be ''
        $m = Merge-RASummaryBucketRows -Query $q -Rows @(
            [pscustomobject]@{ Tier = 0; Seen = $A; Who = 'a'; First = $A; Last = $A; N = 1 }, [pscustomobject]@{ Tier = 0; Seen = $null; Who = 'none'; First = $null; Last = $null; N = 1 }
            [pscustomobject]@{ Tier = 0; Seen = $B; Who = 'b'; First = $B; Last = $B; N = 1 }, [pscustomobject]@{ Tier = 0; Seen = $C; Who = 'c'; First = $C; Last = $C; N = 1 })
        @($m.Rows).Count | Should -Be 1
        $m.Rows[0].Seen | Should -Be $B; $m.Rows[0].Who | Should -Be 'b'; $m.Rows[0].Last | Should -Be $B; $m.Rows[0].First | Should -Be $C; $m.Rows[0].N | Should -Be 4
    }
    It '(6) a report whose groups are never put together again is not divided when it summarizes; the engine gives its name' {
        $script:_RALookupNeededKeys = @(@{ Lookup = '_l'; Column = 'c'; Keys = '| project __siNeeded = pack_array(x)' })
        $q = "let _l = 1;`nT`n//__SI_LOOKUP_KEYS_HERE__`n| summarize N = count() by x"
        Test-RALookupPartPossible -Query $q -PartCount 4 -ReportName 'My_Devices_Summary' | Should -BeTrue
        Test-RALookupPartPossible -Query $q -PartCount 4 -ReportName 'My_Devices' | Should -BeFalse
        Test-RALookupPartPossible -Query "let _l = 1;`nT`n//__SI_LOOKUP_KEYS_HERE__`n| project x" -PartCount 4 -ReportName 'My_Devices' | Should -BeTrue
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/risk-analysis/Invoke-RiskAnalysis.ps1')) | Should -Match 'Test-RALookupPartPossible -Query \$Query [^\r\n]*-ReportName \(\[string\]\$ReportName\)'
    }
    It 'a query without the cut point, or with keys in another form, is not divided' {
        $script:_RALookupNeededKeys = @(@{ Lookup = '_l'; Column = 'c'; Keys = '| project __siNeeded = todynamic(x)' })
        Test-RALookupPartPossible -Query "let _l = 1;`nT`n//__SI_LOOKUP_KEYS_HERE__`n| count" -PartCount 4 | Should -BeFalse
        $script:_RALookupNeededKeys = @(@{ Lookup = '_l'; Column = 'c'; Keys = '| project __siNeeded = pack_array(x)' })
        Test-RALookupPartPossible -Query "let _l = 1;`nT | count" -PartCount 4 | Should -BeFalse
        Test-RALookupPartPossible -Query "let _l = 1;`nT`n//__SI_LOOKUP_KEYS_HERE__`n| project x" -PartCount 4 | Should -BeTrue
    }
    It 'a Summary group put together from two parts counts an account that is in both ONCE' {
        $q = "T | summarize AssetCount = dcount(AssetId), TotalIssues = count(), ImpactedAssetPairs = make_set(strcat(UserDisplayName, `" -> `", DeviceName, `"|`", AssetId)) by Tier"
        $a = [pscustomobject]@{ Tier = 0; AssetCount = 2; TotalIssues = 3; ImpactedAssetPairs = @('u1 -> d1|id1', 'u1 -> d2|id1', 'u2 -> d1|id2') }
        $b = [pscustomobject]@{ Tier = 0; AssetCount = 1; TotalIssues = 1; ImpactedAssetPairs = @('u1 -> d3|id1') }
        $m = Merge-RASummaryBucketRows -Rows @($a, $b) -Query $q
        @($m.Rows).Count | Should -Be 1
        $m.Rows[0].AssetCount | Should -Be 2; $m.Rows[0].TotalIssues | Should -Be 4; @($m.Rows[0].ImpactedAssetPairs).Count | Should -Be 4
    }
}

Describe '(6) the first slice: a lookup far over the limit is not built, and the report starts at the count it needs' {
    BeforeAll {
        function script:Invoke-LogAnalyticsKqlQuery {
            param($WorkspaceResourceId, $Query, $TimeoutSec)
            $global:RA_LastLaQueryColumnTypes = @{ _ciKey = 'string'; si_ci_id = 'string'; si_tier = 'int' }
            return , @($script:LinkRows)
        }
        $script:LinkRows = @(for ($i = 0; $i -lt 6000; $i++) { [pscustomobject]@{ _ciKey = ('key-{0:x8}-abcdef' -f $i); si_ci_id = ('ci-{0:x8}-0123456789' -f $i); si_tier = ($i % 4) } })
        $script:LinkQuery = "let _ciLink = SI_CI_CL | project _ciKey, si_ci_id, si_tier;`nExposureGraphNodes | join kind=leftouter (_ciLink) on `$left.k == `$right._ciKey"
        function script:Invoke-Slice { param([int]$Count, [int]$Index)
            $r = @{ Text = $null; Err = $null }
            try { $r.Text = Resolve-ProfileCLLetBlocks -Query $script:LinkQuery -WorkspaceResourceId '/ws' -BucketCount $Count -BucketIndex $Index } catch { $r.Err = $_ }
            $r
        }
    }
    BeforeEach {
        foreach ($n in 'Rows', 'Snapshot', 'ColumnTypes', 'BucketGroups', 'KeyIndex') { Set-Variable -Scope Script -Name ('_Hybrid{0}Cache' -f $n) -Value @{} }
        $script:_HybridBucketGroupsWhole = @{}; $script:_HybridCacheLastUse = @{}; $script:_HybridCacheReport = 0
        $script:_CrossDomainBucketCoalesce = @(); $script:_SkipEGBucketForCrossDomain = $false; $script:_RALookupNeededKeys = @(); $script:_RALookupNeededKeySets = @{}
        $script:_LastHybridInlineBytes = 0; $script:_RAHybridLastRequest = $null
        $global:SI_HuntingRequestCapBytes = 100000
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null }

    It 'the live size: 535,968 rows of about 220 bytes need 256 slices, not 2' {
        $global:SI_HuntingRequestCapBytes = 1048576
        Get-RANeededSliceCount -Rows 535968 -BytesPerRow 220 -OverheadBytes 52000 | Should -Be 256
        Get-RANeededSliceCount -Rows 0 -BytesPerRow 220 | Should -Be 1
        Get-RANeededSliceCount -Rows 100 -BytesPerRow 220 | Should -Be 1
    }
    It 'at 2 slices nothing is built; the refusal is a size refusal and names the count; at that count every slice fits and no row is missing' {
        $e = (Invoke-Slice -Count 2 -Index 0).Err
        [string]$e.Exception.Message | Should -Match '413 Request Entity Too Large'
        Test-IsBucketOverflowError -Err $e | Should -BeTrue
        Get-RARefusedRequestVerdict -Err $e | Should -BeNullOrEmpty -Because 'splitting shrinks it'
        $s = $script:_RAHybridLastRequest
        Test-RASplitCanStillFit -Err $e -InlineBytes ([long]$s.HashBytes) -OverheadBytes ([long]$s.FixedBytes) -LimitBytes 100000 | Should -BeTrue
        $n = Get-RAFirstSliceCount -Err $e -Current 2 -Cap 131072
        $n | Should -BeGreaterOrEqual 4
        $ids = New-Object 'System.Collections.Generic.HashSet[string]'; $rows = 0
        for ($i = 0; $i -lt $n; $i++) {
            $r = Invoke-Slice -Count $n -Index $i
            $r.Err | Should -BeNullOrEmpty
            Get-RARequestWireBytes -Text $r.Text | Should -BeLessThan 100000
            foreach ($m in [regex]::Matches($r.Text, 'key-[0-9a-f]{8}-abcdef')) { $rows++; [void]$ids.Add($m.Value) }
        }
        $rows | Should -Be 6000; $ids.Count | Should -Be 6000
    }
    It 'a slice that fits is built as before, letter for letter' {
        $global:SI_HuntingRequestCapBytes = 100000
        $a = (Invoke-Slice -Count 16 -Index 3).Text
        $global:SI_HuntingRequestCapBytes = 10485760
        (Invoke-Slice -Count 16 -Index 3).Text | Should -BeExactly $a
    }
    It 'the count is only taken when it is at least twice the one asked and under the cap; another error names none' {
        $x = New-RARequestTooLargeNotBuiltError -Lookup 'l' -Rows 5 -CapBytes 10
        Get-RAFirstSliceCount -Err $x -Current 2 -Cap 1000 | Should -Be 0
        $x.Data['SIRANeededSlices'] = 256
        Get-RAFirstSliceCount -Err $x -Current 2 -Cap 1000 | Should -Be 256
        Get-RAFirstSliceCount -Err $x -Current 200 -Cap 1000 | Should -Be 0
        Get-RAFirstSliceCount -Err $x -Current 2 -Cap 100 | Should -Be 0
        Get-RAFirstSliceCount -Err $null -Current 2 -Cap 100 | Should -Be 0
    }
    It 'a lookup that fits keeps the count the run came with, small or remembered: no install gets more queries than before' {
        $script:LinkRows = @($script:LinkRows | Select-Object -First 300)
        foreach ($count in 1, 2, 8, 64) {
            $r = Invoke-Slice -Count $count -Index 0
            $r.Err | Should -BeNullOrEmpty -Because "$count slices were enough"
            Get-RAFirstSliceCount -Err $r.Err -Current $count -Cap 131072 | Should -Be 0
        }
    }
    It 'starting again never doubles rows: it is decided before the first slice is asked, and every start removes what the report stored' {
        $src = (Get-Content -LiteralPath (Join-Path $script:SIRoot 'engine/risk-analysis/Invoke-RiskAnalysis.ps1') -Raw) -replace "`r", ''
        $loop = $src.IndexOf('while (-not $bucketRunSucceeded -and -not $reportCannotFit) {')
        $first = $src.IndexOf('for ($b = $__soFrom; $b -lt $__soTo; $b++) {', $loop)
        $again = $src.IndexOf('{ $bucketCountToUse = [int]$__abFirstCount; continue }', $first)
        $loop | Should -BeGreaterThan 0; $first | Should -BeGreaterThan $loop; $again | Should -BeGreaterThan $first
        $top = $src.Substring($loop, $first - $loop)
        $top | Should -Match '(?m)^  \$ResultAll = @\(\)'
        $top | Should -Match '(?m)^  if \(\$script:RAStreamOn -and -not \(.{0,90}\)\) \{ Clear-RAStreamReport -Stream \$script:RAStream'
        $src.Substring($first, $again - $first) | Should -Match '\$needEscalation = \$true; \$lastBucketRunError = \$errMsg\s+\$bucketAttemptDone = \$true\s+\$resp = \$null\s+continue'
    }
    It 'the engine asks it for the first slice only, before anything is split, never in one part of a split report, and starts again at that count' {
        $src = Get-Content -LiteralPath (Join-Path $script:SIRoot 'engine/risk-analysis/Invoke-RiskAnalysis.ps1') -Raw
        $at = $src.IndexOf('$__abFirstCount = Get-RAFirstSliceCount -Err $_')
        $at | Should -BeGreaterThan 0
        $src.Substring($at - 160, 160) | Should -Match '\$b -eq \$__soFrom -and \$null -eq \$script:RAScaleSplit -and \$failedBucketIndices\.Count -eq 0'
        $at | Should -BeLessThan $src.IndexOf('$bucketOverflowAttempt++')
        $src | Should -Match 'if \(\$needEscalation -and \$__abFirstCount -gt 0\) \{ \$bucketCountToUse = \[int\]\$__abFirstCount; continue \}'
    }
}
