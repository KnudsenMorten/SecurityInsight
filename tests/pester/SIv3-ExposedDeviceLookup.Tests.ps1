#Requires -Version 5.1
<#
    3.1.122 THE DEVICE LOOKUP OF THE "ADMIN CAN SIGN IN TO AN INTERNET-EXPOSED DEVICE" REPORTS HOLDS THE EXPOSED DEVICES ONLY.
    Both reports (Summary and Detailed) join their rows to the device lookup (_ciPeer) and keep a row only when its device has
    the risk factor internet_exposed (or the mark, below). The lookup holds only those devices (Get-RACiKqlBlock -PeerFactor), so it is smaller.
      * the text: the filter stands in these two reports only, after one CI per key is chosen, and is kept when the engine
        writes the block again; the report still tests the factor itself, right after the join
      * no row lost: a small stand-in does the join and the test over made-up accounts and devices, with both lookups. A row
        can be ADDED where one device key belongs to two CIs, one exposed and one not, and the lookup is read in parts
      * no exposed device at all: the empty lookup keeps its column types, so the query still runs
      * a device of which it could not be read whether it is exposed (the mark on its CI) stays in the lookup, marked as such
      * the fingerprint is not carried: with that device the reports list something else than before
    WHAT THE STAND-IN DOES NOT PROVE: it has no exposure graph. That the graph's "can authenticate to" edges, group members
    and device nodes give the same rows on both sides is taken from the query text (nothing before the join changed), not
    measured here. It says nothing about how many bytes a real request has.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    foreach ($f in 'engine\_shared\SI-Yaml.ps1', 'engine\_shared\SI-KqlError.ps1', 'engine\risk-analysis\_shared\RA-CiKql.ps1', 'engine\risk-analysis\_shared\RA-LaPartedRead.ps1', 'engine\risk-analysis\_shared\RA-ProfileAugment.ps1', 'engine\risk-analysis\_shared\RA-SqlStream.ps1') { . (Join-Path $script:SIRoot $f) }
    $cat = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml')) | ConvertFrom-SIYaml
    $script:Entries = @{}; $script:Q = @{}
    foreach ($e in @($cat.Reports)) { $script:Entries[[string]$e.ReportName] = $e; $script:Q[[string]$e.ReportName] = ((@($e.ReportQuery) -join "`n") -replace "`r", '') }
    $script:Two = @('Identity_Admin_LogonTo_InternetExposedDevice_Summary', 'Identity_Admin_LogonTo_InternetExposedDevice_Detailed')
    $script:LineRx = '(?m)^[ \t]*\| extend _ciNotRead = [^\n]*\n[ \t]*\| where set_has_element\(si_rf_p, "internet_exposed"\) or _ciNotRead[ \t]*\n(?=[ \t]*\| project _peerKey)'
    function script:Without([string]$Query) { [regex]::Replace($Query, $script:LineRx, '').Replace(', peer_exposure_not_read = _ciNotRead;', ';') }
    function script:Peer([string]$Query) { [regex]::Match($Query, '(?s)//__SI_CI_PEER_BEGIN__.*?//__SI_CI_PEER_END__').Value }

    # the stand-in: one CI per key (the first of a tie), the block's factor filter, then the report's join and its own test
    function script:Lookup([object[]]$Cis, [string]$Block) {
        $by = [ordered]@{}; foreach ($c in $Cis) { foreach ($k in $c.Keys) { if (-not $by.Contains($k)) { $by[$k] = $c } } }
        $f = Get-RACiBlockPeerFactor -Block $Block
        $mark = $Block -match 'peer_exposure_not_read = _ciNotRead'
        $out = [ordered]@{}
        foreach ($k in $by.Keys) {
            $c = $by[$k]; $open = $mark -and $c.NotRead -and $c.Factors -notcontains 'internet_exposed'
            if (-not $f -or $c.Factors -contains $f -or $open) { $out[$k] = [pscustomobject]@{ Id = $c.Id; Factors = $c.Factors; Open = $open } }
        }
        $out
    }
    function script:Report([object[]]$Logons, $Peer) {
        foreach ($l in $Logons) {
            $p = $null; if ($Peer.Contains($l.Device)) { $p = $Peer[$l.Device] }             # leftouter: no match = empty
            if ($null -eq $p -or -not ($p.Factors -contains 'internet_exposed' -or $p.Open)) { continue }     # | where set_has_element(peer_rf_p, ...) or _exposureOpen
            '{0}|{1}|{2}|{3}' -f $l.User, $l.Device, $p.Id, $(if ($p.Open) { 'not known' } else { $p.Factors -join ',' })
        }
    }
    function script:Ci([string]$Id, [string[]]$Keys, [string[]]$Factors, [switch]$NotRead) { [pscustomobject]@{ Id = $Id; Keys = $Keys; Factors = $Factors; NotRead = [bool]$NotRead } }
}

Describe 'the filter: where it stands, who writes it' -Tag 'none' {
    It 'stands once in both reports and in no other report' {
        foreach ($n in $script:Two) { ([regex]::Matches($script:Q[$n], $script:LineRx)).Count | Should -Be 1 -Because $n }
        @($script:Q.Keys | Where-Object { $script:Two -notcontains $_ -and (Get-RACiBlockPeerFactor -Block (Peer $script:Q[$_])) }) -join ', ' | Should -BeExactly ''
    }
    It 'comes after one CI per key is chosen: a key keeps the CI it had, exposed or not' {
        foreach ($n in $script:Two) { Peer $script:Q[$n] | Should -Match '\| summarize arg_max\(_ciBuild, \*\) by _ciKey\s*\n\s*\| extend _ciNotRead = [^\n]*\n\s*\| where set_has_element\(si_rf_p, "internet_exposed"\) or _ciNotRead\s*\n\s*\| project _peerKey' }
    }
    It 'the report uses the lookup once and tests the same factor right after the join, before anything is counted' {
        foreach ($n in $script:Two) {
            $rest = $script:Q[$n].Substring($script:Q[$n].IndexOf('//__SI_CI_PEER_END__'))
            $code = [regex]::Replace($rest, '(?m)//[^\n]*$', '')
            ([regex]::Matches($code, '\b_ciPeer\b')).Count | Should -Be 1 -Because $n
            $between = [regex]::Match($code, '(?s)\(_ciPeer\) on [^\n]*\n(.*?)\| where set_has_element\(peer_rf_p, "internet_exposed"\) or _exposureOpen')
            $between.Success | Should -BeTrue
            $between.Groups[1].Value | Should -Match '\| extend _exposureOpen = coalesce\(tobool\(column_ifexists\("peer_exposure_not_read", bool\(null\)\)\), false\)'
            $between.Groups[1].Value | Should -Not -Match '\|\s*(?!extend\b)\w' -Because 'only columns are added between the join and the test'
        }
    }
    It 'only the mark brings a device in: not an empty answer, not a device with the factor, not one that Defender no longer lists' {
        foreach ($n in $script:Two) {
            $line = [regex]::Match((Peer $script:Q[$n]), '(?m)\| extend _ciNotRead = ([^\n]*)$').Groups[1].Value
            $line | Should -BeExactly 'coalesce(tobool(todynamic(tostring(column_ifexists("si_internet_exposed_detail", ""))).NotRead), false) and not(set_has_element(si_rf_p, "internet_exposed")) and (set_has_element(_ciLive, "mde") or not(tostring(_ciOld) contains "\"mde\""))' -Because $n
        }
    }
    It 'is written by the generator, and kept when the engine writes the block again' {
        foreach ($n in $script:Two) {
            Resolve-RACiBlocks -Query $script:Q[$n] -StaleDays 30 | Should -BeExactly $script:Q[$n] -Because $n
            $r = Resolve-RACiBlocks -Query $script:Q[$n] -StaleDays 45
            Get-RACiBlockPeerFactor -Block (Peer $r) | Should -BeExactly 'internet_exposed'
            Without $r | Should -BeExactly (Resolve-RACiBlocks -Query (Without $script:Q[$n]) -StaleDays 45)
        }
    }
    It 'another block never takes it, and only a factor id is accepted; the block can still be cut at its source' {
        foreach ($k in 'link', 'asset', 'subtier') { { Get-RACiKqlBlock -Kind $k -PeerFactor internet_exposed } | Should -Throw }
        { Get-RACiKqlBlock -Kind peer -PeerFactor 'x") or (1 == 1' } | Should -Throw
        $b = Get-RACiKqlBlock -Kind peer -Classes device -PeerFactor internet_exposed
        ([regex]::Matches($b, ';')).Count | Should -Be 1
        $p = Get-RALaSourcePartition -Query $b
        $p.Can | Should -BeTrue; $p.DedupeColumn | Should -BeExactly '_peerKey'
    }
}

Describe 'no row is lost with the smaller lookup (stand-in, no exposure graph)' {
    BeforeAll {
        $script:Cis = @(
            (Ci 'exposed1' @('d1', 'd1-azure') @('internet_exposed', 'no_edr')), (Ci 'exposed2' @('d2') @('internet_exposed')),
            (Ci 'inside' @('d3') @('no_edr')), (Ci 'nofactor' @('d4') @()),
            (Ci 'tieInside' @('t1') @()), (Ci 'tieExposed' @('t1', 't2') @('internet_exposed')))
        $script:Logons = @(foreach ($u in 'a', 'b') { foreach ($d in 'd1', 'd1-azure', 'd2', 'd3', 'd4', 't1', 't2', 'unknown') { [pscustomobject]@{ User = $u; Device = $d } } })
    }
    It 'exposed, not exposed, no factor, unknown device, two keys of one device, one key of two CIs, the lookup read in one piece: the same rows' {
        foreach ($n in $script:Two) {
            $newL = Lookup $script:Cis (Peer $script:Q[$n]); $oldL = Lookup $script:Cis (Peer (Without $script:Q[$n]))
            $new = @(Report $script:Logons $newL); $old = @(Report $script:Logons $oldL)
            $old.Count | Should -Be 8
            ($new -join "`n") | Should -BeExactly ($old -join "`n") -Because $n
            $newL.Count | Should -BeLessThan $oldL.Count -Because 'that is all the change is for'
        }
    }
    It 'one key of two CIs, the lookup read in two parts: no row is lost, and the exposed device''s row is added' {
        # each part holds its own CIs; the parts are put together and the first row of a key is kept
        $inParts = { param([string]$Block) $m = [ordered]@{}; foreach ($part in @($script:Cis[0..4]), @($script:Cis[5])) { $l = Lookup $part $Block; foreach ($k in $l.Keys) { if (-not $m.Contains($k)) { $m[$k] = $l[$k] } } }; $m }
        $old = @(Report $script:Logons (& $inParts (Peer (Without $script:Q[$script:Two[0]])))); $new = @(Report $script:Logons (& $inParts (Peer $script:Q[$script:Two[0]])))
        @($old | Where-Object { $new -cnotcontains $_ }).Count | Should -Be 0
        @($new | Where-Object { $old -cnotcontains $_ } | ForEach-Object { ($_ -split '\|')[1] } | Select-Object -Unique) | Should -Be @('t1')
    }
    It 'a device that was not read is in the list and marked; the others stay as they were' {
        $cis = @($script:Cis) + @((Ci 'notread' @('n1') @('no_edr') -NotRead), (Ci 'exposedMarked' @('n2') @('internet_exposed') -NotRead))
        $logons = @($script:Logons) + @(foreach ($d in 'n1', 'n2') { [pscustomobject]@{ User = 'a'; Device = $d } })
        foreach ($n in $script:Two) {
            $new = @(Report $logons (Lookup $cis (Peer $script:Q[$n]))); $old = @(Report $logons (Lookup $cis (Peer (Without $script:Q[$n]))))
            @($old | Where-Object { $new -cnotcontains $_ }).Count | Should -Be 0 -Because $n
            @($new | Where-Object { $old -cnotcontains $_ }) | Should -Be @('a|n1|notread|not known') -Because $n
        }
    }
    It 'control: a filter on another factor gives other rows (the stand-in sees the filter)' {
        $wrong = (Peer $script:Q[$script:Two[0]]).Replace('| where set_has_element(si_rf_p, "internet_exposed")', '| where set_has_element(si_rf_p, "no_edr")')
        @(Report $script:Logons (Lookup $script:Cis $wrong)).Count | Should -Not -Be 8
    }
    It 'no exposed device: the empty lookup is sent with its column types (a list stays a list)' {
        $body = [regex]::Match((Peer $script:Q[$script:Two[0]]), '(?s)let _ciPeer =(.*?);').Groups[1].Value
        $t = Convert-RowsToKqlDatatable -LetVarName '_ciPeer' -Rows @() -BodyKqlForSchemaHint $body -ColumnTypes @{ _peerKey = 'string'; peer_ci_id = 'string'; peer_tier = 'int'; peer_cmdb_id = 'string'; peer_cmdb_name = 'string'; peer_cmdb_criticality = 'string'; peer_cmdb_data_sensitivity = 'string'; peer_rf_p = 'dynamic'; peer_rf_names = 'dynamic'; peer_in_scope = 'bool'; peer_exposure_not_read = 'bool' }
        $t | Should -Match 'peer_rf_p:dynamic'; $t | Should -Match 'peer_rf_names:dynamic'; $t | Should -Match '_peerKey:string'; $t | Should -Match 'peer_exposure_not_read:bool'; $t | Should -Match '\) \[\];$'
    }
}

Describe 'the fingerprint is not carried: the reports list something else' {
    It 'no declared change gives the two reports the fingerprint they had without the filter' {
        $doc = Get-RAFingerprintCarry -Path (Join-Path $script:SIRoot 'data-model\report-fingerprint-carry.locked.json')
        foreach ($n in $script:Two) {
            $e = $script:Entries[$n]; $s = @{ TierScope = $e.CriticalityTierLevelScope; SeverityScope = $e.SecuritySeverityScope }
            $was = Get-RAReportQueryFingerprint -Query (Without $script:Q[$n]) @s
            $was | Should -Not -Be (Get-RAReportQueryFingerprint -Query $script:Q[$n] @s)
            @(Get-RAReportQueryFingerprintCarry -Query $script:Q[$n] -ReportName $n -Carry $doc @s) | Should -Not -Contain $was -Because $n
        }
    }
}
