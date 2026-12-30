#Requires -Version 5.1
<#
    3.1.122 THE GLOBAL ADMINISTRATOR REPORTS BUILD THEIR ASSET LIST FOR THE HOLDERS ONLY -- THE SAME ROWS.
    Identity_TooManyGlobalAdmins (Summary and Detailed) list the holders of ONE role, but built the asset list of every
    identity of the tenant first. The block now starts from the ids that hold the role in ANY row of the window
    (Get-RACiRoleFilterLine). Which row of an id counts, the newest build, the class, the scope and the role test come after
    it and are as before.
      * the text: the line stands in exactly these two reports, before the newest-row step, is made by the generator and is
        kept when the engine writes the block again (another number of days, another scope)
      * equal rows: a model that runs the block's own row-choosing lines, read from the shipped query, over the same rows
        with and without the line. A line it does not know fails the test. It is a model: the queries themselves are run
        against each other on Log Analytics apart from this suite.
      * the fingerprint of both reports is carried: no finding closes as report changed.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    foreach ($f in 'engine\_shared\SI-Yaml.ps1', 'engine\_shared\SI-KqlError.ps1', 'engine\risk-analysis\_shared\RA-CiKql.ps1', 'engine\risk-analysis\_shared\RA-LaPartedRead.ps1', 'engine\risk-analysis\_shared\RA-SqlStream.ps1') { . (Join-Path $script:SIRoot $f) }
    $cat = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml')) | ConvertFrom-SIYaml
    $script:Entries = @{}; $script:Q = @{}
    foreach ($e in @($cat.Reports)) { $script:Entries[[string]$e.ReportName] = $e; $script:Q[[string]$e.ReportName] = ((@($e.ReportQuery) -join "`n") -replace "`r", '') }
    $script:Two = @('Identity_TooManyGlobalAdmins_Summary', 'Identity_TooManyGlobalAdmins_Detailed')
    $script:LineRx = '(?m)^[ \t]*\| where _ciId in \(SI_CI_CL [^\n]*\n'
    function script:Without([string]$Query) { [regex]::Replace($Query, $script:LineRx, '') }

    # the lines of the asset block, from the source to the projection; the lines inside a bracket belong to the one before
    function script:BlockLines([string]$Query) {
        $b = [regex]::Match($Query, '(?s)//__SI_CI_ASSET_BEGIN__(.*?)//__SI_CI_ASSET_END__').Groups[1].Value
        $depth = 0; $cur = ''; $out = New-Object System.Collections.Generic.List[string]
        foreach ($l in ($b -split "`n")) {
            if (-not $l.Trim()) { continue }
            if ($depth -eq 0 -and $l.Trim().StartsWith('|') -and $cur) { $out.Add($cur); $cur = '' }
            $cur = ($cur + ' ' + $l.Trim()).Trim()
            $depth += ([regex]::Matches($l, '\(')).Count - ([regex]::Matches($l, '\)')).Count
        }
        if ($cur) { $out.Add($cur) }
        , $out.ToArray()
    }
    function script:HasRole($Value, [string]$Role) { $null -ne $Value -and (@($Value) -join '","') -match ('(?i)(?<![A-Za-z0-9])' + [regex]::Escape($Role) + '(?![A-Za-z0-9])') }
    function script:AgeDays($Row) { ($script:Now - $Row.Time).TotalDays }
    function script:RunBlock([string]$Query, [object[]]$Table) {
        $rows = @($Table); $names = New-Object System.Collections.Generic.List[string]
        foreach ($l in (BlockLines $Query)) {
            if ($l -match '^let _ciAsset = SI_CI_CL') { continue }
            if ($l -match '^\| where TimeGenerated > ago\((\d+)d\)$') { $d = [int]$Matches[1]; $rows = @($rows | Where-Object { (AgeDays $_) -lt $d }); $names.Add('window'); continue }
            if ($l -match '^\| extend _ciId = tostring\(si_ci_id\)') { continue }
            if ($l -ceq '| where isnotempty(_ciId)') { $rows = @($rows | Where-Object { $_.Id }); continue }
            if ($l -match '^\| where _ciId in \(SI_CI_CL \| where TimeGenerated > ago\((\d+)d\) \| where tostring\(column_ifexists\("si_entra_roles_permanent", dynamic\(null\)\)\) has "([^"]+)" or tostring\(column_ifexists\("si_entra_roles_eligible", dynamic\(null\)\)\) has "([^"]+)" \| summarize by _ciWithRole = tostring\(si_ci_id\)\)$') {
                $d = [int]$Matches[1]; $rp = $Matches[2]; $re = $Matches[3]
                $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
                foreach ($r in $Table) { if ((AgeDays $r) -lt $d -and ((HasRole $r.Permanent $rp) -or (HasRole $r.Eligible $re))) { [void]$ids.Add([string]$r.Id) } }
                $rows = @($rows | Where-Object { $ids.Contains([string]$_.Id) }); $names.Add('role'); continue
            }
            if ($l -match '^\| summarize _ciBuild = max\(_ciT\), _ciSeen = [^|]*arg_max\(iff\(_ciKind == "seen", datetime\(1900-01-01\), _ciT\), \*\) by _ciId$') {
                $by = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
                foreach ($r in $rows) {
                    $t = $r.Time; if ($r.Kind -eq 'seen') { $t = [datetime]'1900-01-01' }
                    if (-not $by.ContainsKey($r.Id)) { $by[$r.Id] = @{ Row = $r; T = $t; Build = $r.Time }; continue }
                    $x = $by[$r.Id]; if ($t -gt $x.T) { $x.T = $t; $x.Row = $r }; if ($r.Time -gt $x.Build) { $x.Build = $r.Time }
                }
                $rows = @(foreach ($x in $by.Values) { $c = $x.Row.PSObject.Copy(); $c | Add-Member Build $x.Build -Force; $c }); $names.Add('newest'); continue
            }
            if ($l -ceq '| where _ciKind != "seen"') { $rows = @($rows | Where-Object { $_.Kind -ne 'seen' }); continue }
            if ($l -match '^\| where _ciBuild == toscalar\(SI_CI_CL \| where TimeGenerated > ago\((\d+)d\) \| summarize max\(todatetime\(si_collection_time\)\)\)$') {
                $max = ($Table | ForEach-Object { $_.Time } | Measure-Object -Maximum).Maximum; $rows = @($rows | Where-Object { $_.Build -eq $max }); $names.Add('build'); continue
            }
            if ($l -ceq '| where tostring(si_class) in ("identity")') { $rows = @($rows | Where-Object { $_.Class -ceq 'identity' }); continue }
            if ($l -ceq '| where coalesce(tobool(column_ifexists("si_account_enabled", bool(null))), true) and not(si_tags_ has_any (dynamic(["--excluded--si"])))') {
                $rows = @($rows | Where-Object { $_.Enabled -ne $false -and "$($_.Tags)".ToLowerInvariant() -notlike '*--excluded--si*' }); $names.Add('scope'); continue
            }
            if ($l -match '^\| (mv-apply|extend) ') { continue }   # columns only, no row leaves
            if ($l -match '^\| project si_ci_id = _ciId') { break }
            throw ('the model does not know this line of the block: ' + $l)
        }
        $script:Steps = $names.ToArray()
        # the report's own part: the holders, and more than five of them
        $ga = @($rows | Where-Object { (HasRole $_.Permanent 'Global Administrator') -or (HasRole $_.Eligible 'Global Administrator') } | Sort-Object Id -CaseSensitive)
        if ($ga.Count -le 5) { $ga = @() }
        $ga | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Id, $_.Name, ($_.Permanent -join ','), ($_.Eligible -join ',') }
    }
    $script:Now = [datetime]'2026-12-25T06:00:00'
    $script:B3 = $script:Now.AddHours(-2); $script:B2 = $script:B3.AddDays(-1); $script:B1 = $script:B3.AddDays(-6)
    function script:Row([string]$Id, [datetime]$Time, [string[]]$Permanent = @(), [string[]]$Eligible = @(), [string]$Name = '', $Enabled = $true, [string]$Tags = '', [string]$Kind = '', [string]$Class = 'identity') {
        if (-not $Name) { $Name = 'name ' + $Id }
        [pscustomobject]@{ Id = $Id; Time = $Time; Permanent = $Permanent; Eligible = $Eligible; Name = $Name; Enabled = $Enabled; Tags = $Tags; Kind = $Kind; Class = $Class }
    }
    $script:GA = 'Global Administrator'
    function script:Admins([int]$N) { 1..$N | ForEach-Object { Row ('ga{0}' -f $_) $script:B1 @($script:GA); Row ('ga{0}' -f $_) $script:B3 @($script:GA) } }
    function script:Others { 1..20 | ForEach-Object { Row ('u{0}' -f $_) $script:B2 @('Global Reader'); Row ('u{0}' -f $_) $script:B3 @() @('User Administrator') } }
    # both reports, with and without the line, over the same rows: equal, and the answer handed back
    function script:Both([object[]]$Table) {
        $res = $null
        foreach ($n in $script:Two) {
            $new = @(RunBlock $script:Q[$n] $Table); $script:Steps | Should -Contain 'role'
            $old = @(RunBlock (Without $script:Q[$n]) $Table); $script:Steps | Should -Not -Contain 'role'
            foreach ($s in 'window', 'newest', 'build', 'scope') { $script:Steps | Should -Contain $s }
            ($new -join "`n") | Should -BeExactly ($old -join "`n") -Because $n
            $res = $new
        }
        $res
    }
}

Describe 'the line: where it stands, who writes it' -Tag 'none' {
    It 'stands once in both reports of the pair and in no other report' {
        foreach ($n in $script:Two) { ([regex]::Matches($script:Q[$n], $script:LineRx)).Count | Should -Be 1 -Because $n }
        @($script:Q.Keys | Where-Object { $script:Two -notcontains $_ -and $script:Q[$_] -match '_ciWithRole' }) -join ', ' | Should -BeExactly ''
    }
    It 'comes before the newest row of an id is chosen (after it, it would save nothing)' {
        foreach ($n in $script:Two) { $script:Q[$n].IndexOf('_ciWithRole') | Should -BeLessThan $script:Q[$n].IndexOf('| summarize _ciBuild = max(_ciT)') -Because $n }
    }
    It 'names the role the report itself tests' {
        foreach ($n in $script:Two) {
            $role = Get-RACiBlockRole -Block $script:Q[$n]
            $role | Should -BeExactly 'Global Administrator'
            $script:Q[$n] | Should -Match ([regex]::Escape(('tostring(si_entra_roles_permanent) has "{0}" or tostring(si_entra_roles_eligible) has "{0}"' -f $role)))
        }
    }
    It 'is written by the generator, and kept when the engine writes the block again' {
        foreach ($n in $script:Two) {
            Resolve-RACiBlocks -Query $script:Q[$n] -StaleDays 30 | Should -BeExactly $script:Q[$n] -Because $n
            $r = Resolve-RACiBlocks -Query $script:Q[$n] -StaleDays 45
            Get-RACiBlockRole -Block $r | Should -BeExactly 'Global Administrator'
            $r | Should -Match '_ciId in \(SI_CI_CL \| where TimeGenerated > ago\(45d\)' -Because 'both reads look at the same window'
            Without $r | Should -BeExactly (Resolve-RACiBlocks -Query (Without $script:Q[$n]) -StaleDays 45) -Because 'nothing else of the block changes'
        }
    }
    It 'a block without a role has no line; a lookup never takes one; a name that could end the text is refused' {
        Get-RACiKqlBlock -Kind asset -Classes identity | Should -Not -Match '_ciWithRole'
        foreach ($k in 'link', 'subtier', 'peer') { { Get-RACiKqlBlock -Kind $k -RoleInAnyRow 'Global Administrator' } | Should -Throw }
        foreach ($bad in 'a" or 1 == 1', 'a;b', "a`nb") { { Get-RACiKqlBlock -Kind asset -RoleInAnyRow $bad } | Should -Throw }
    }
    It 'the block still has one statement end, and can still be cut at its source' {
        $b = Get-RACiKqlBlock -Kind asset -Classes identity -RoleInAnyRow 'Global Administrator'
        ([regex]::Matches($b, ';')).Count | Should -Be 1
        $p = Get-RALaSourcePartition -Query $b
        $p.Can | Should -BeTrue; $p.DedupeColumn | Should -BeExactly 'si_ci_id'
    }
}

Describe 'equal rows with and without the line' {
    It 'exactly five holders: nothing is listed' { @(Both (@(Admins 5) + @(Others))).Count | Should -Be 0 }
    It 'exactly six holders: all six are listed' { @(Both (@(Admins 6) + @(Others))).Count | Should -Be 6 }
    It 'a holder with the role eligible only counts as the sixth' {
        $r = @(Both (@(Admins 5) + @(Others) + @(Row 'el' $script:B3 @() @('User Administrator', $script:GA))))
        $r.Count | Should -Be 6; $r -join ' ' | Should -Match '\bel\|'
    }
    It 'a disabled holder is left out: five are left, nothing is listed' { @(Both (@(Admins 5) + @(Row 'off' $script:B3 @($script:GA) -Enabled $false))).Count | Should -Be 0 }
    It 'a holder without a known account state counts' { @(Both (@(Admins 5) + @(Row 'unk' $script:B3 @($script:GA) -Enabled $null))).Count | Should -Be 6 }
    It 'an excluded holder is left out: five are left, nothing is listed' { @(Both (@(Admins 5) + @(Row 'ex' $script:B3 @($script:GA) -Tags '["--Excluded--SI"]'))).Count | Should -Be 0 }
    It 'the role lost in the newest build: not listed, although an older row in the window has it' {
        $t = @(Admins 5) + @(Row 'lost' $script:B1 @($script:GA)) + @(Row 'lost' $script:B3 @('Global Reader'))
        @(Both $t).Count | Should -Be 0
        @(Both ($t + @(Row 'ga6' $script:B3 @($script:GA)))) -join ' ' | Should -Not -Match 'lost'
    }
    It 'the role gained in the newest build: listed' { @(Both (@(Admins 5) + @(Row 'new' $script:B1 @()) + @(Row 'new' $script:B3 @($script:GA)))).Count | Should -Be 6 }
    It 'an id whose newest row has another name and case is listed once, with the newest name' {
        $r = @(Both (@(Admins 5) + @(Row 'ren' $script:B1 @($script:GA) -Name 'Old Name') + @(Row 'ren' $script:B3 @($script:GA) -Name 'NEW name')))
        $r.Count | Should -Be 6; @($r | Where-Object { $_ -clike 'ren|NEW name|*' }).Count | Should -Be 1
    }
    It 'two ids that differ in case only stay two ids, each judged on its own rows' {
        $r = @(Both (@(Admins 5) + @(Row 'Ab' $script:B3 @($script:GA)) + @(Row 'aB' $script:B3 @('Global Reader'))))
        $r.Count | Should -Be 6; @($r | Where-Object { $_ -clike 'aB|*' }).Count | Should -Be 0
    }
    It 'an id with a newer sign-of-life row keeps the roles of its full row' { @(Both (@(Admins 5) + @(Row 'sn' $script:B1 @($script:GA)) + @(Row 'sn' $script:B3 -Kind 'seen'))).Count | Should -Be 6 }
    It 'an id that is not in the newest build, or older than the window, or of another class is not listed' {
        @(Both (@(Admins 5) + @(Row 'gone' $script:B2 @($script:GA)) + @(Row 'old' $script:Now.AddDays(-31) @($script:GA)) + @(Row 'dev' $script:B3 @($script:GA) -Class 'device'))).Count | Should -Be 0
    }
    It 'no holder at all: an empty answer both ways' { @(Both @(Others)).Count | Should -Be 0 }
    It 'control: the model sees the line -- a line for another role loses the holders' {
        $n = $script:Two[1]; $wrong = [regex]::Replace($script:Q[$n], $script:LineRx, { param($m) $m.Value.Replace('Global Administrator', 'User Administrator') })
        @(RunBlock $wrong (@(Admins 6) + @(Others))).Count | Should -Be 0
        @(RunBlock $script:Q[$n] (@(Admins 6) + @(Others))).Count | Should -Be 6
    }
}

Describe 'the fingerprint is carried' {
    It 'the carry holds the fingerprint of the query without the line, so nothing closes as report changed' {
        $doc = Get-RAFingerprintCarry -Path (Join-Path $script:SIRoot 'data-model\report-fingerprint-carry.locked.json')
        foreach ($n in $script:Two) {
            $e = $script:Entries[$n]; $s = @{ TierScope = $e.CriticalityTierLevelScope; SeverityScope = $e.SecuritySeverityScope }
            $was = Get-RAReportQueryFingerprint -Query (Without $script:Q[$n]) @s
            $was | Should -Not -Be (Get-RAReportQueryFingerprint -Query $script:Q[$n] @s)
            @(Get-RAReportQueryFingerprintCarry -Query $script:Q[$n] -ReportName $n -Carry $doc @s) | Should -Contain $was -Because $n
        }
    }
}
