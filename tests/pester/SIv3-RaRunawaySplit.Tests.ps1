#Requires -Version 7.0
<#
    #1557 -- THE RUNAWAY SPLIT (live at the largest install, 2026-12-03/04, read only; the evidence is named in REQUIREMENTS #1557).
    Identity_Admin_LogonTo_LowTierDevice_Detailed: 29 query slices were refused for their SIZE at every depth from 6 to 12
    (33,554,432 slices). Two lookups cut to the slice's KEYS (996 KB + 848 KB) were over the 1 MB request limit on their own
    and did not shrink, while the one lookup the slice hash splits (575 bytes) did -- and the size test counted all three as
    "inlined, shrinks with the split", so every refusal read "a finer split makes it smaller" and the #880 measured stop was
    never asked. At depth 12 the per-slice grouping of that small lookup made 33.5 M lists and ran the worker out of memory.
    A worker that died earlier on the same report left a progress record that kept "232 of 236" from reaching 236.

    THE FIX (review round 1: no depth cap; a key-cut lookup MAY shrink -- it is measured against the slice it was split from;
    one slice is lost, never the report): what these tests keep true, on the REAL code:
      (1) the REAL sub-slice pass (its text lifted from Invoke-RiskAnalysis.ps1) over the REAL report and the REAL
          Invoke-GraphHuntingQuery: a slice whose key-cut lookups never shrink is a NAMED loss after two splits (si-ra-0302),
          its siblings' rows are kept, the report is NOT COMPLETE -- in a bounded number of requests (3.1.81: no end);
      (2) the same pass on a report whose key-cut lookups DO shrink at the next split finishes with every row, nothing lost;
      (3) the measure itself (two levels, 413 only) and the fit bytes;
      (4) the per-slice grouping: never one list per slice past the rows, the two newest counts kept, the hash numbers
          reused, their length checked, the groups let go when the one-slice path takes over;
      (5) out of memory: in key discovery it is split (as 3.1.81); in the local grouping below the dense limit it is split
          too; past it the slice "could not be built in memory" (si-ra-0303);
      (6) a dead worker's progress record is not counted;
      (7) the column-fill count says how far it is (#1558); the cause code; no depth cap anywhere.
    OFFLINE (Log Analytics and advanced hunting are stand-ins). NO EMOJI IN THIS FILE.
#>

BeforeAll {
    . (Join-Path $PSScriptRoot '_LowTierCutHarness.ps1')
    $ra = Join-Path $script:SIRoot 'engine\risk-analysis\_shared'
    . (Join-Path $ra 'RA-BucketFilters.ps1')
    . (Join-Path $ra 'RA-ScaleOut.ps1')
    . (Join-Path $ra 'RA-SqlStream.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-StepPhase.ps1')
    . (Join-Path $script:SIRoot 'container\_shared\SI-ContainerConfig.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UplinkCauses.ps1')
    $script:EnginePath = Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'
    $script:EngineText = [IO.File]::ReadAllText($script:EnginePath)
    $script:EngineNC = (($script:EngineText -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    $script:ScaleNC = (([IO.File]::ReadAllText((Join-Path $ra 'RA-ScaleOut.ps1')) -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"

    # ---- THE REAL SUB-SLICE PASS: its text, from its first line to the line after it, run here as the engine runs it ----
    $s = $script:EngineText.IndexOf('      # BFS queue: each item = @{ N = parent-index')
    $e = $script:EngineText.IndexOf('      if ($prunedSubtreeCount -gt 0) {', $s)
    if ($s -lt 0 -or $e -lt 0) { throw 'the sub-slice pass was not found in Invoke-RiskAnalysis.ps1' }
    $script:PassText = $script:EngineText.Substring($s, $e - $s)
    # the engine's own small helpers the pass calls (lifted, not copied)
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:EnginePath, [ref]$null, [ref]$null)
    foreach ($fn in 'Replace-BucketFilterBlock', 'Add-RABucketLoss', 'Reset-RABucketLoss') {
        . ([scriptblock]::Create(($ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $fn }, $true)).Extent.Text))
    }
    $script:_BucketFilterBeginMark = '//__BUCKET_FILTER_BEGIN__'
    $script:_BucketFilterEndMark = '//__BUCKET_FILTER_END__'
    # what the pass reaches that is outside it (the stream is off here; the rows are read from the stand-in's answer)
    function script:Get-RABucketRows { param($Resp) @{ Ok = $true; Rows = @(@($Resp.Results) | ForEach-Object { [string]$_.AdditionalProperties['Row'] }); Error = $null } }
    function script:Invoke-RABucketReauth { }
    function script:Assert-RAScaleOutWorkerLive { param($Where) }
    function script:Test-RABucketCountWanted { param($Rows) $false }
    function script:Get-RADfcCountedRows { param($Rows) $Rows }

    function script:Invoke-RealPass {
        # one report's sub-slice pass, from the buckets that failed at -Count slices (the main pass's hand-over)
        param([int]$Count, [int[]]$Failed)
        Reset-RABucketLoss
        $failedBucketIndices = New-Object System.Collections.Generic.List[int]; foreach ($f in $Failed) { $failedBucketIndices.Add($f) }
        $bucketCountToUse = $Count; $subFanOut = 4; $capBucket = 1048576; $queryKey = $null
        $__abBusySlices = 0; $__abEarlySavedAt = 0; $__abSplitWorking = 0; $prunedSubtreeCount = 0
        $__abMemRoots = @{}; $__abSplitCause = @{}; $__abSplitSlices = @{}; $__gwFinest = @{}; $__gwRoots = @{}; $__gwSeen = @{}
        $__gwCanSplit = { param([long]$Count) (Test-RASubSplitAddressable -SliceCount $Count -FanOut 2) }
        $__rb = New-RARecoveryBudget -Minutes 600; $__rbStart = { }; $__rpBeat = $null
        $ResultAll = @(); $ReportName = $script:Name
        $Query = $script:Q.Replace("//__BUCKET_FILTER_BEGIN__`n| where 1 == 1`n//__BUCKET_FILTER_END__", "//__BUCKET_FILTER_BEGIN__`n| where 1 == 1`n//__BUCKET_FILTER_END__")
        $global:AutoBucketCount = $false; $global:GraphQueryMaxRetries = 1; $global:GraphReconnectMaxAgeMinutes = 50
        $global:SI_BucketLateRetries = 0; $global:SI_BucketTransientRetries = 1
        $script:RAGatewaySplitAt = 2; $script:RAScaleRole = ''; $script:RAStreamOn = $false
        . ([scriptblock]::Create($script:PassText))
        @{ Rows = @($ResultAll); Lost = @($script:_RABucketLoss); Slices = $__abSplitSlices; Pruned = $prunedSubtreeCount }
    }
    function script:New-CiLinkRows { param([int]$Count)
        @(0..($Count - 1) | ForEach-Object { [pscustomobject]@{ _ciKey = (Get-Guid "k$_"); si_ci_id = ('ci-identity-' + (Get-Guid "i$_")); si_class = 'identity'; si_asset_name = ('user{0}' -f $_) } })
    }
    function script:Use-Hunting {
        # advanced hunting as the harness answers it, with a bound: a pass that does not end is a failure, not a hang
        $script:Calls = 0
        Mock Invoke-LogAnalyticsKqlQuery { if ($Query -match '_dtKey') { $script:F.OwnNew } elseif ($Query -match '_peerKey') { $script:F.PeerRows } else { @() } }
        Mock Resolve-ProfileAugmentPlan { @{ Query = $Query; Plans = @() } }
        Mock Invoke-SIHuntingQueryRest { $script:Calls++; if ($script:Calls -gt $script:CallCap) { throw 'TEST HARNESS: the pass asked advanced hunting more often than any ending pass would' }; Invoke-FakeHunting -Query $Query }
    }
}

AfterAll {
    $global:SI_HuntingRequestCapBytes = $null
    $global:SI_StepProgressTickerNow = $null
    if ($script:Sha1) { $script:Sha1.Dispose() }
}

Describe '#1557 (1) the REAL sub-slice pass: a slice whose key-cut lookups never shrink is ONE named loss, the rest of the report is kept' -Tag 'none' {
    BeforeAll {
        $base = New-Fixture -Devices 2000
        # the live shape: ONE admin account signs in to every device, so its slice carries every device key at any slice count;
        # every device also has its own user (those slices are small and must come back)
        $script:Stuck = [pscustomobject]@{ Devices = $base.Devices; PeerRows = $base.PeerRows; OwnNew = $base.OwnNew; OwnOld = $base.OwnOld
                                           Pairs = @(@($base.Devices | ForEach-Object { [pscustomobject]@{ User = 'admin-one'; Mde = $_.Mde; Node = $_.Node } }) + @($base.Pairs)) }
    }
    BeforeEach {
        Reset-State
        $global:SI_HuntingRequestCapBytes = 262144; $script:Cap = [long]262144; $script:CallCap = 400
        $script:F = $script:Stuck; $script:SliceCache = @{}
        Use-Hunting
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null; $script:Cap = [long]1MB }

    It '3.1.122: the admin''s slice is asked in parts by the device keys its rows need -- every row back once, nothing lost, COMPLETE' {
        $root = [int](Get-SISha256Bucket -Key 'admin-one' -BucketCount 2)
        $r = Invoke-RealPass -Count 2 -Failed @($root)
        $script:Calls | Should -BeLessThan $script:CallCap
        @($r.Lost).Count | Should -Be 0
        # (as it is, not in @(): the function hands back ONE array)
        $want = Invoke-DeviceSide -Pairs @($script:F.Pairs | Where-Object { [int](Get-SISha256Bucket -Key $_.User -BucketCount 2) -eq $root }) -Peer $script:F.PeerRows -Own $script:F.OwnOld
        @($want | Where-Object { $_ -like 'admin-one|*' }).Count | Should -BeGreaterThan 1000 -Because 'the fixture''s admin has the devices'
        @($r.Rows | Sort-Object) | Should -Be $want
        $script:LookupParts.Count | Should -BeGreaterThan 0
        Get-RALostSliceVerdict -Lost $r.Lost | Should -BeNullOrEmpty -Because 'the report is COMPLETE'
        # the run log names the lookups, their rows and sizes, and the rest
        $w = @($script:Warned | Where-Object { $_ -match 'is too large \(si-ra-0302\) and splitting it did not make it smaller' })
        $w.Count | Should -BeGreaterThan 0
        $w[0] | Should -Match '_ciPeer \d+ KB \([\d,]+ of [\d,]+ rows, cut to the slice''s keys\)'
        $w[0] | Should -Match '_deviceTierOwn \d+ KB \('
        $w[0] | Should -Match 'query text \d+ KB; together \d+ KB, one request can carry 256 KB'
    }
    It 'a report whose keys cannot be divided (another key form): it ends -- the slice is lost with the plain reason (si-ra-0302), its siblings'' rows are in, NOT COMPLETE' {
        $other = $script:DeviceKeys.Replace('pack_array(DeviceCiKey)', 'todynamic(strcat("[\"", DeviceCiKey, "\"]"))')
        $script:_RALookupNeededKeys = @(@{ Lookup = '_ciPeer'; Column = '_peerKey'; Keys = $other }, @{ Lookup = '_deviceTierOwn'; Column = '_dtKey'; Keys = $other })
        $root = [int](Get-SISha256Bucket -Key 'admin-one' -BucketCount 2)
        $r = Invoke-RealPass -Count 2 -Failed @($root)
        $script:Calls | Should -BeLessThan $script:CallCap -Because '3.1.81 split this slice without end (33.5 M slices live)'
        @($r.Lost).Count | Should -Be 1 -Because 'only the slice that cannot fit is lost'
        # lost at 128 slices: refused at 8 (no parent measure), 32 (not shrunk once) and 128 (not shrunk twice in a row)
        $r.Lost[0] | Should -Match '^query slice \d+/128: refused as too large \(si-ra-0302\) -- (two|three|\d+) of the report''s lookups did not get small enough over the last two splits of this query slice to fit within four more; with the query text they are .+, more than the 256 KB a query to Microsoft Defender can carry'
        $r.Lost[0] | Should -Match 'unknown for this run, not resolved$'
        $r.Lost[0] | Should -Not -Match '_ciPeer|_deviceTierOwn' -Because 'no internal lookup names in a customer''s reason'
        @($r.Rows).Count | Should -BeGreaterThan 0 -Because 'the slices that fit are kept'
        @($r.Rows | Where-Object { $_ -like 'admin-one|*' }).Count | Should -Be 0
        @($script:Warned | Where-Object { $_ -match 'is too large \(si-ra-0302\) and splitting it did not make it smaller: .*_ciPeer \d+ KB' }).Count | Should -BeGreaterThan 0 -Because 'the run log names the lookup and its size, also for a lost slice'
        [bool]$r.Slices[$root].Lost | Should -BeTrue
        # the report's verdict: NOT COMPLETE with that reason, and its cause code is si-ra-0302
        $v = Get-RALostSliceVerdict -Lost $r.Lost
        $v.State | Should -Be 'NotComplete'
        $v.Reason | Should -Match 'si-ra-0302'
        Resolve-SIReportCauseCode -Cause (Get-SIReportCause -State 'NotComplete' -Text $v.Reason) | Should -Be 'si-ra-0302'
    }
}

Describe '#1557 (2) the REAL sub-slice pass: a report whose key-cut lookups shrink at the next split still finishes with every row' {
    BeforeAll {
        $base = New-Fixture -Devices 2000
        # 16 admin accounts, each signing in to its own 125 devices: a slice of 2 holds ~8 of them (over the limit), a slice
        # of 8 holds ~2 (well under it) -- the key-cut lookups shrink with the split, as they do for most reports
        $pairs = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt 2000; $i++) { $d = $base.Devices[$i]; $pairs.Add([pscustomobject]@{ User = ('admin-{0}' -f [int][Math]::Floor($i / 125)); Mde = $d.Mde; Node = $d.Node }) }
        $script:Spread = [pscustomobject]@{ Devices = $base.Devices; PeerRows = $base.PeerRows; OwnNew = $base.OwnNew; OwnOld = $base.OwnOld; Pairs = $pairs.ToArray() }
    }
    BeforeEach {
        Reset-State
        $global:SI_HuntingRequestCapBytes = 131072; $script:Cap = [long]131072; $script:CallCap = 400
        $script:F = $script:Spread; $script:SliceCache = @{}
        Use-Hunting
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null; $script:Cap = [long]1MB }

    It 'both halves refused at 2 slices, split, every row back, nothing lost (the fix must not stop what 3.1.81 finishes)' {
        # the precondition: at 2 slices the requests ARE refused
        $e0 = $null; try { $null = Invoke-Part -Slices 2 -Index 0 } catch { $e0 = $_ }
        [string]$e0 | Should -Match '413'
        Reset-State; $script:SliceCache = @{}; $script:Calls = 0
        $r = Invoke-RealPass -Count 2 -Failed @(0, 1)
        @($r.Lost).Count | Should -Be 0
        @($r.Rows | Sort-Object) | Should -Be (Invoke-DeviceSide -Pairs $script:F.Pairs -Peer $script:F.PeerRows -Own $script:F.OwnOld)
    }
}

Describe '#1557 (2b) the REAL sub-slice pass: lookups that stay the same for ONE split and then shrink -- the report finishes COMPLETE (review round 2)' {
    BeforeAll {
        # AT THE REAL 1 MB LIMIT (the reviewer's case, ~1.1 MB): 6,000 devices, two accounts on 3,000 each
        $base = New-Fixture -Devices 6000
        # two admin accounts that share their slice at 2, 8 AND 32 slices and part at 128: the slice that holds both carries
        # every device key (over the limit) at 8 and at 32 -- the same key-cut lookups for one split -- and each alone fits
        $names = @(0..3999 | ForEach-Object { 'adm-{0}' -f $_ })
        $pair = $null
        $by32 = @{}
        foreach ($n in $names) { $k = [int](Get-SISha256Bucket -Key $n -BucketCount 32); if (-not $by32.ContainsKey($k)) { $by32[$k] = New-Object System.Collections.Generic.List[string] }; $by32[$k].Add($n) }
        foreach ($k in @($by32.Keys)) {
            $g = $by32[$k]
            for ($i = 0; $i -lt $g.Count -and -not $pair; $i++) { for ($j = $i + 1; $j -lt $g.Count; $j++) {
                if ((Get-SISha256Bucket -Key $g[$i] -BucketCount 128) -ne (Get-SISha256Bucket -Key $g[$j] -BucketCount 128)) { $pair = @($g[$i], $g[$j]); break } } }
            if ($pair) { break }
        }
        $script:PairNames = $pair
        $pairs = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt 6000; $i++) { $d = $base.Devices[$i]; $pairs.Add([pscustomobject]@{ User = $(if ($i -lt 3000) { $pair[0] } else { $pair[1] }); Mde = $d.Mde; Node = $d.Node }) }
        $script:OnceSame = [pscustomobject]@{ Devices = $base.Devices; PeerRows = $base.PeerRows; OwnNew = $base.OwnNew; OwnOld = $base.OwnOld; Pairs = $pairs.ToArray() }
    }
    BeforeEach {
        Reset-State
        $global:SI_HuntingRequestCapBytes = $null; $script:Cap = [long]1MB; $script:CallCap = 400
        $script:F = $script:OnceSame; $script:SliceCache = @{}
        Use-Hunting
    }

    It 'refused at 8 and at 32 with the same lookups, then each account fits at 128: every row back, nothing lost (1bd51bb8f lost it)' {
        $script:PairNames | Should -Not -BeNullOrEmpty
        $root = [int](Get-SISha256Bucket -Key $script:PairNames[0] -BucketCount 2)
        # the precondition: both accounts together are refused at the real limit, each alone fits
        $i8 = [int](Get-SISha256Bucket -Key $script:PairNames[0] -BucketCount 8)
        $e8 = $null; try { $null = Invoke-Part -Slices 8 -Index $i8 } catch { $e8 = $_ }
        [string]$e8 | Should -Match '413'
        Reset-State; $script:SliceCache = @{}; $script:Calls = 0
        $r = Invoke-RealPass -Count 2 -Failed @($root)
        @($r.Lost).Count | Should -Be 0 -Because 'one split that did not shrink the lookups is not two'
        @($r.Rows | Sort-Object) | Should -Be (Invoke-DeviceSide -Pairs $script:F.Pairs -Peer $script:F.PeerRows -Own $script:F.OwnOld)
        Get-RALostSliceVerdict -Lost $r.Lost | Should -BeNullOrEmpty -Because 'the report is COMPLETE'
    }
}

Describe '3.1.122 the REAL sub-slice pass: one account''s slice of 1.0 to 1.1 MB -- above, at and just below what a request can carry -- always ends COMPLETE' {
    BeforeAll {
        # one admin account on 5,300 devices and nobody else: the same request at any slice count, about 1.05 MB on the wire
        # (4,700 devices were 932,843 bytes: 198 bytes a device)
        $base = New-Fixture -Devices 5300
        $script:One = [pscustomobject]@{ Devices = $base.Devices; PeerRows = $base.PeerRows; OwnNew = $base.OwnNew; OwnOld = $base.OwnOld
                                         Pairs = @($base.Devices | ForEach-Object { [pscustomobject]@{ User = 'admin-one'; Mde = $_.Mde; Node = $_.Node } }) }
        $script:F = $script:One; $script:SliceCache = @{}
        $script:OneWant = Invoke-DeviceSide -Pairs $script:One.Pairs -Peer $script:One.PeerRows -Own $script:One.OwnOld
        $script:OneRoot = [int](Get-SISha256Bucket -Key 'admin-one' -BucketCount 2)
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null; $script:Cap = [long]1MB }

    # Engine: what the engine counts a request can carry; Service: from how many bytes the service refuses -- both as the
    # request's own size plus this many bytes
    It '<Name>' -TestCases @(
        @{ Name = '10% above the limit';                                              Share = 1.1; Engine = 0;    Service = 0;     Refused = $true }
        @{ Name = '1 byte above the limit';                                           Share = 1.0; Engine = -1;   Service = -1;    Refused = $true }
        @{ Name = 'exactly at the limit';                                             Share = 1.0; Engine = 0;    Service = 0;     Refused = $true }
        @{ Name = '1 byte below the limit: sent as it is';                            Share = 1.0; Engine = 1;    Service = 1;     Refused = $false }
        @{ Name = 'just below by the engine''s count, refused by the service anyway'; Share = 1.0; Engine = 2000; Service = -2000; Refused = $true }
    ) {
        param($Name, $Share, $Engine, $Service, $Refused)
        # the size of the account's own request as the PASS asks it (nothing refused here): the pass writes the engine's real
        # slice filter, a longer text than Invoke-Part's stand-in, so only its own request says where the limit is
        Reset-State; $script:F = $script:One; $script:SliceCache = @{}; $script:CallCap = 400
        $global:SI_HuntingRequestCapBytes = 1200000; $script:Cap = [long]1200000
        Use-Hunting
        foreach ($d in $script:Decl) { $script:_RALookupReductionOn[(Get-RALookupReductionId -Declaration @{ Lookup = $d.Lookup; Column = $d.Column; KeysKql = $script:DeviceKeys })] = $true }
        $null = Invoke-RealPass -Count 2 -Failed @($script:OneRoot)
        $script:LookupParts.Count | Should -Be 0 -Because 'nothing is refused at this limit'
        $size = [long](@($script:Requests | ForEach-Object { [long]$_.Bytes }) | Measure-Object -Maximum).Maximum
        $size | Should -BeGreaterThan 1000000 -Because 'the fixture is the live size'
        $size | Should -BeLessThan 1160000

        Reset-State; $script:F = $script:One; $script:SliceCache = @{}
        foreach ($d in $script:Decl) { $script:_RALookupReductionOn[(Get-RALookupReductionId -Declaration @{ Lookup = $d.Lookup; Column = $d.Column; KeysKql = $script:DeviceKeys })] = $true }
        $global:SI_HuntingRequestCapBytes = [long]([Math]::Floor($size / $Share)) + $Engine
        $script:Cap = [long]([Math]::Floor($size / $Share)) + $Service
        $script:Calls = 0
        $r = Invoke-RealPass -Count 2 -Failed @($script:OneRoot)
        @($r.Lost).Count | Should -Be 0
        @($r.Rows | Sort-Object) | Should -Be $script:OneWant
        ($script:LookupParts.Count -gt 0) | Should -Be $Refused -Because 'only a slice that does not fit is asked in parts'
        $script:Calls | Should -BeLessThan 60 -Because 'it is not split without end'
        Get-RALostSliceVerdict -Lost $r.Lost | Should -BeNullOrEmpty -Because 'the report is COMPLETE'
    }
}

Describe '3.1.122 the service''s own size refusal (status 413, code "UnknownError", an html text) is "too large" -- never an unknown fault, a retry or a defect' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-GraphRest.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-ErrorClass.ps1')
        . (Join-Path $ra 'RA-SqlStream.ps1')
        Mock Invoke-SIGraphHttp { [pscustomobject]@{ Ok = $false; StatusCode = 413; Body = $script:TooLargeBody; RetryAfterSec = 0 } }
        # through the engine's own transport, as a run gets it
        $script:Live413 = $null; try { $null = Invoke-SIHuntingQueryRest -Query 'T | take 1' -Token 'x' } catch { $script:Live413 = $_ }
    }
    BeforeEach { Reset-State }
    It 'the transport hands it on with its status line and its text' {
        [string]$script:Live413 | Should -Match '^413 Request Entity Too Large -- \{"error":\{"code":"UnknownError","message":"<html>'
    }
    It 'every place that judges a failed slice says: split, too large' {
        Get-RABucketFailureAction -Err $script:Live413 | Should -BeExactly 'Split'
        Test-IsBucketOverflowError $script:Live413 | Should -BeTrue
        Test-RABucketExplicitTooLarge -Err $script:Live413 | Should -BeTrue
        Test-RABucketBusyAnswer -Err $script:Live413 | Should -BeFalse
        Test-RABucketOutOfMemory -Err $script:Live413 | Should -BeFalse
        Test-RASplitCanStillFit -Err $script:Live413 -InlineBytes 900000 -OverheadBytes 100000 | Should -BeTrue
        Test-RALookupPartRefused -Action (Get-RABucketFailureAction -Err $script:Live413) -Err $script:Live413 | Should -BeFalse -Because 'a part that is too large is split, it is no refusal of the way it is asked'
        Test-RACountRefusedForSize -Message ([string]$script:Live413) | Should -BeTrue
    }
    It 'the measure of the refused request names the lookups with si-ra-0302' {
        $shape = @{ BodyBytes = 1060000L; FixedBytes = 1050000L; CutBytes = 0L; HashBytes = 10000L; BucketCount = 8; Lookups = @(@{ Name = '_ciPeer'; Rows = 7000; WireBytes = 1000000L; Whole = $true; Cut = $false; TotalRows = 7000; Placeholder = $false }) }
        $script:_RAHybridLastRequest = $shape
        Get-RARefusedRequestVerdict -Err $script:Live413 | Should -Match '_ciPeer'
        ($script:Warned -join "`n") | Should -Match 'si-ra-0302'
        $f = Get-RAFixedLookupMeasure -Err $script:Live413 -Shape @{ BodyBytes = 1060000L; FixedBytes = 60000L; CutBytes = 1000000L; HashBytes = 0L; BucketCount = 32; Lookups = @(@{ Name = '_ciPeer'; Rows = 7000; WireBytes = 1000000L; Whole = $false; Cut = $true; TotalRows = 9000; Placeholder = $false }) } -ParentCutBytes 1000000
        $f.OverLimit | Should -BeTrue; $f.AtLimit | Should -BeTrue; $f.Reason | Should -Match 'si-ra-0302'
    }
    It 'the hunting layer asks it once: no retry, no pause' {
        $script:Calls = 0
        # the real transport is loaded here: it takes no empty token
        $script:GraphAccessToken = 'x'
        Mock Resolve-ProfileAugmentPlan { @{ Query = $Query; Plans = @() } }
        Mock Invoke-SIHuntingQueryRest { $script:Calls++; throw $script:Live413 }
        { Invoke-GraphHuntingQuery -Query 'DeviceInfo | take 1' -MaxRetries 4 } | Should -Throw '*413 Request Entity Too Large*'
        $script:Calls | Should -Be 1
    }
}

Describe '#1557 (2c) the REAL sub-slice pass: lookups that lose only a few rows a split are asked in parts by key, early (review round 2; 3.1.122)' {
    BeforeAll {
        $base = New-Fixture -Devices 2000
        # one admin account on 1,800 devices; 200 other accounts each on one of the other 200 devices: the admin's slice loses a
        # few of those at every split (1,825 -> ~1,806 -> ~1,801 device keys) -- smaller each time, never small enough to fit
        $pairs = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt 2000; $i++) { $d = $base.Devices[$i]; $pairs.Add([pscustomobject]@{ User = $(if ($i -lt 1800) { 'admin-slow' } else { 'user-{0}' -f $i }); Mde = $d.Mde; Node = $d.Node }) }
        $script:Slow = [pscustomobject]@{ Devices = $base.Devices; PeerRows = $base.PeerRows; OwnNew = $base.OwnNew; OwnOld = $base.OwnOld; Pairs = $pairs.ToArray() }
    }
    BeforeEach {
        Reset-State
        $global:SI_HuntingRequestCapBytes = 262144; $script:Cap = [long]262144; $script:CallCap = 400
        $script:F = $script:Slow; $script:SliceCache = @{}
        Use-Hunting
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null; $script:Cap = [long]1MB }

    It 'stops splitting by the account at 128 slices and asks that slice in parts -- every row back, nothing lost (1bd51bb8f split on; until 3.1.122 the slice was lost)' {
        $root = [int](Get-SISha256Bucket -Key 'admin-slow' -BucketCount 2)
        $r = Invoke-RealPass -Count 2 -Failed @($root)
        @($script:Warned | Where-Object { $_ -match '^query slice \d+/128 of bucket \d+ is too large \(si-ra-0302\)' }).Count | Should -Be 1
        @($r.Lost).Count | Should -Be 0
        @($r.Rows | Sort-Object) | Should -Be (Invoke-DeviceSide -Pairs @($script:F.Pairs | Where-Object { [int](Get-SISha256Bucket -Key $_.User -BucketCount 2) -eq $root }) -Peer $script:F.PeerRows -Own $script:F.OwnOld)
    }
}

Describe '#1557 (3) the measure: key-cut lookups are judged against the slice they were split from, over two levels' {
    BeforeAll {
        $script:E413 = $null; try { throw [System.Exception]::new('Response status code does not indicate success: 413 (Request Entity Too Large)') } catch { $script:E413 = $_ }
        $script:E504 = $null; try { throw [System.Exception]::new('Response status code does not indicate success: 504 (Gateway Timeout)') } catch { $script:E504 = $_ }
        function script:New-Shape { param([long]$Fixed, [long]$Cut, [long]$Hash)
            @{ BodyBytes = ($Fixed + $Cut + $Hash); FixedBytes = $Fixed; CutBytes = $Cut; HashBytes = $Hash; BucketCount = 8
               Lookups = @(@{ Name = '_a'; Rows = 1; WireBytes = $Hash; Whole = $false; Cut = $false }, @{ Name = '_b'; Rows = 7042; WireBytes = 1019904; Whole = $false; Cut = $true }, @{ Name = '_c'; Rows = 9983; WireBytes = 868352; Whole = $false; Cut = $true }) }
        }
    }
    It 'no parent measure: not "not shrunk" -- one level is never a verdict; the key-cut lookups count as shrinking (as 3.1.81)' {
        $s = New-Shape -Fixed 30000 -Cut 1888256 -Hash 575
        $m = Get-RAFixedLookupMeasure -Err $script:E413 -Shape $s -ParentCutBytes -1 -CapBytes 1MB
        $m.NotShrunk | Should -BeFalse; $m.OverLimit | Should -BeTrue; $m.Reason | Should -BeNullOrEmpty; $m.CutBytes | Should -Be 1888256
        $fb = Get-RASplitFitBytes -Shape $s -ParentCutBytes -1
        $fb.Inline | Should -Be (575 + 1888256); $fb.Overhead | Should -Be 30000
    }
    It 'the live numbers, the same as in the slice it was split from: not shrunk, over the limit, the plain reason; they are now part of what does not shrink' {
        $s = New-Shape -Fixed 30000 -Cut 1888256 -Hash 575
        $m = Get-RAFixedLookupMeasure -Err $script:E413 -Shape $s -ParentCutBytes 1888256 -CapBytes 1MB
        $m.NotShrunk | Should -BeTrue; $m.OverLimit | Should -BeTrue
        $m.Reason | Should -Be 'refused as too large (si-ra-0302) -- two of the report''s lookups did not get small enough over the last two splits of this query slice to fit within four more; with the query text they are 1.8 MB, more than the 1.0 MB a query to Microsoft Defender can carry; this slice''s findings are unknown for this run, not resolved'
        # ONE split that did not shrink them changes nothing (review round 2): they still count as shrinking
        $one = Get-RASplitFitBytes -Shape $s -ParentCutBytes 1888256 -ParentNotShrunk $false -CapBytes 1MB
        $one.Inline | Should -Be (575 + 1888256); $one.Overhead | Should -Be 30000
        # the SECOND in a row: they are part of what a finer split does not shrink
        $fb = Get-RASplitFitBytes -Shape $s -ParentCutBytes 1888256 -ParentNotShrunk $true -CapBytes 1MB
        $fb.Inline | Should -Be 575; $fb.Overhead | Should -Be (30000 + 1888256)
        Test-RASplitCanStillFit -Err $script:E413 -InlineBytes $fb.Inline -OverheadBytes $fb.Overhead -LimitBytes 1MB | Should -BeFalse
    }
    It 'a few rows less per split is NOT shrinking: at that rate four more splits would not make it fit (review round 2)' {
        # 1,888,256 -> 1,880,000 bytes: 0.44 % less a split; four more at that rate leave ~1.85 MB
        Test-RAKeyCutNotShrunk -Fixed 30000 -Cut 1880000 -ParentCut 1888256 -Cap 1MB | Should -BeTrue
        $m = Get-RAFixedLookupMeasure -Err $script:E413 -Shape (New-Shape -Fixed 30000 -Cut 1880000 -Hash 575) -ParentCutBytes 1888256 -CapBytes 1MB
        $m.NotShrunk | Should -BeTrue; $m.Reason | Should -Match '^refused as too large \(si-ra-0302\)'
        # a real shrink (a third a split) fits within four more: shrinking
        Test-RAKeyCutNotShrunk -Fixed 30000 -Cut 1258837 -ParentCut 1888256 -Cap 1MB | Should -BeFalse
        Test-RAKeyCutNotShrunk -Fixed 30000 -Cut 5 -ParentCut -1 -Cap 1MB | Should -BeFalse -Because 'no parent measure is never a verdict'
    }
    It 'smaller than in the parent: shrinking -- it goes on splitting, judged as before' {
        $m = Get-RAFixedLookupMeasure -Err $script:E413 -Shape (New-Shape -Fixed 30000 -Cut 1200000 -Hash 575) -ParentCutBytes 1888256 -CapBytes 1MB
        $m.NotShrunk | Should -BeFalse; $m.Reason | Should -BeNullOrEmpty
        (Get-RASplitFitBytes -Shape (New-Shape -Fixed 30000 -Cut 1200000 -Hash 575) -ParentCutBytes 1888256).Inline | Should -Be (575 + 1200000)
    }
    It 'not shrunk but under the limit, or a refusal that is not for size: no reason' {
        (Get-RAFixedLookupMeasure -Err $script:E413 -Shape (New-Shape -Fixed 30000 -Cut 400000 -Hash 900000) -ParentCutBytes 400000 -CapBytes 1MB).Reason | Should -BeNullOrEmpty
        $t = Get-RAFixedLookupMeasure -Err $script:E504 -Shape (New-Shape -Fixed 30000 -Cut 1888256 -Hash 575) -ParentCutBytes 1888256 -CapBytes 1MB
        $t.NotShrunk | Should -BeTrue; $t.OverLimit | Should -BeFalse; $t.Reason | Should -BeNullOrEmpty
    }
    It 'without a request shape: nothing measured, the old bytes stand' {
        $m = Get-RAFixedLookupMeasure -Err $script:E413 -Shape $null -ParentCutBytes 5
        $m.CutBytes | Should -Be -1; $m.NotShrunk | Should -BeFalse
        $o = Get-RASplitFitBytes -Shape $null -InlineBytes 77 -OverheadBytes 88
        $o.Inline | Should -Be 77; $o.Overhead | Should -Be 88
    }
}

Describe '#1557 (4) the per-slice grouping' {
    BeforeEach { $script:_HybridBucketGroupsCache = @{}; $script:_HybridBucketGroupsWhole = @{}; $script:_HybridBucketGroupsLast = @{} }
    It 'one list per slice only while the slices do not outnumber the rows (or 65,536): the live 33,554,432 / 535,341 is not' {
        Test-RAHybridBucketGroupsDense -BucketCount 33554432 -RowCount 535341 | Should -BeFalse
        Test-RAHybridBucketGroupsDense -BucketCount 535341 -RowCount 535341 | Should -BeTrue
        Test-RAHybridBucketGroupsDense -BucketCount 1024 -RowCount 10 | Should -BeTrue
    }
    It 'the rows of ONE slice are exactly the rows the hash puts there, at any count; one hash array, no list per slice' {
        $rows = New-CiLinkRows -Count 500
        foreach ($n in @(8, 1000, 33554432)) {
            foreach ($probe in @(0, 137, 499)) {
                $i = [int](Get-SISha256Bucket -Key ([string]$rows[$probe]._ciKey) -BucketCount $n)
                $want = @($rows | Where-Object { (Get-SISha256Bucket -Key ([string]$_._ciKey) -BucketCount $n) -eq $i } | ForEach-Object { [string]$_._ciKey } | Sort-Object)
                $got = Get-RAHybridSliceRowsSparse -CacheKey '_l|t' -VarName '_l' -AllRows $rows -BucketCount $n -BucketIndex $i
                @($got.Rows | ForEach-Object { [string]$_._ciKey } | Sort-Object) | Should -Be $want -Because "slice $i of $n"
            }
        }
        @($script:_HybridBucketGroupsCache.Keys) | Should -Be @('_l|t::h32')
    }
    It 'kept hash numbers of another length are never used: they are made again for the rows as they are now' {
        $rows = New-CiLinkRows -Count 50
        $script:_HybridBucketGroupsCache['_l|t::h32'] = @{ Hash = [uint32[]]@(1, 2, 3); Unkeyed = 0 }
        Get-RAHybridRowHashesIfKept -CacheKey '_l|t' -RowCount 50 | Should -BeNullOrEmpty
        $i = [int](Get-SISha256Bucket -Key ([string]$rows[7]._ciKey) -BucketCount 70000)
        $got = Get-RAHybridSliceRowsSparse -CacheKey '_l|t' -AllRows $rows -BucketCount 70000 -BucketIndex $i
        @($got.Rows | ForEach-Object { [string]$_._ciKey }) | Should -Contain ([string]$rows[7]._ciKey)
        ([uint32[]]$script:_HybridBucketGroupsCache['_l|t::h32'].Hash).Length | Should -Be 50
    }
    It 'an unkeyable lookup is copied whole into the slice (as the per-slice groups do)' {
        $got = Get-RAHybridSliceRowsSparse -CacheKey 'x|t' -AllRows @(1..5 | ForEach-Object { [pscustomobject]@{ NoKeyHere = "v$_" } }) -BucketCount 4194304 -BucketIndex 77
        @($got.Rows).Count | Should -Be 5; $got.Whole | Should -BeTrue
    }
    It 'the groups keep the two newest counts; the one-slice path lets them all go (the hash numbers stay)' {
        foreach ($n in 8, 32, 128) { $script:_HybridBucketGroupsCache[('_l|t::{0}' -f $n)] = @{} }
        $script:_HybridBucketGroupsCache['_l|t::h32'] = @{ Hash = [uint32[]]@(); Unkeyed = 0 }
        Remove-RAHybridBucketGroupsOtherCounts -CacheKey '_l|t' -Keep @('_l|t::128', '_l|t::32')
        @($script:_HybridBucketGroupsCache.Keys | Sort-Object) | Should -Be @('_l|t::128', '_l|t::32', '_l|t::h32')
        Remove-RAHybridBucketGroupsOtherCounts -CacheKey '_l|t' -Keep @()
        @($script:_HybridBucketGroupsCache.Keys) | Should -Be @('_l|t::h32')
    }
    Context 'the REAL report''s _ciLink at 4,194,304 slices, after 8 slices' {
        BeforeEach {
            Reset-State
            $script:F = New-Fixture -Devices 300; $script:SliceCache = @{}; $script:CallCap = 1000
            $script:Link = New-CiLinkRows -Count 400
            Use-Hunting
            Mock Invoke-LogAnalyticsKqlQuery { if ($Query -match '_dtKey') { $script:F.OwnNew } elseif ($Query -match '_peerKey') { $script:F.PeerRows } elseif ($Query -match 'si_linked_objects') { $script:Link } else { @() } }
        }
        It 'grouped at 8 (one list per slice), then only the asked slice''s rows at 4,194,304 -- the 8-slice groups let go, no group of 4,194,304 made' {
            $null = Invoke-Part -Slices 8 -Index 0
            @($script:_HybridBucketGroupsCache.Keys | Where-Object { ([string]$_).EndsWith('::8') }).Count | Should -BeGreaterThan 0
            $n = 4194304
            $i = [int](Get-SISha256Bucket -Key ([string]$script:Link[3]._ciKey) -BucketCount $n)
            $want = @($script:Link | Where-Object { (Get-SISha256Bucket -Key ([string]$_._ciKey) -BucketCount $n) -eq $i }).Count
            $null = Invoke-Part -Slices $n -Index $i
            $line = @($script:Info | Where-Object { $_ -match "^\[hybrid\] '_ciLink' bucket " })[-1]
            $line | Should -Match ([regex]::Escape(("bucket {0}/{1}: {2}/400 row(s) inlined" -f ($i + 1), $n, $want)))
            @($script:_HybridBucketGroupsCache.Keys | Where-Object { ([string]$_).EndsWith('::' + $n) }).Count | Should -Be 0 -Because '3.1.81 made one list per slice here'
            @($script:_HybridBucketGroupsCache.Keys | Where-Object { ([string]$_).EndsWith('::8') }).Count | Should -Be 0 -Because 'the per-slice groups are let go once the one-slice path takes over'
        }
    }
}

Describe '#1557 (5) out of memory: key discovery and the dense grouping are split (as 3.1.81); past the dense limit the slice could not be built' {
    BeforeAll { $script:Oom = $null; try { throw [System.OutOfMemoryException]::new() } catch { $script:Oom = $_ } }
    BeforeEach {
        Reset-State
        $script:F = New-Fixture -Devices 300; $script:SliceCache = @{}; $script:CallCap = 1000
        $script:Link = New-CiLinkRows -Count 400
        Use-Hunting
        Mock Invoke-LogAnalyticsKqlQuery { if ($Query -match '_dtKey') { $script:F.OwnNew } elseif ($Query -match '_peerKey') { $script:F.PeerRows } elseif ($Query -match 'si_linked_objects') { $script:Link } else { @() } }
    }
    It 'key discovery runs out of memory: the raw out-of-memory reaches the bucket loop -- Split, never the report-ending error' {
        Set-CiPeerCutByEarlierReport
        Mock Invoke-RALookupKeyDiscovery { throw [System.OutOfMemoryException]::new() }
        $e = $null; try { $null = Invoke-Part -Slices 8 -Index 0 } catch { $e = $_ }
        $e | Should -Not -BeNullOrEmpty
        Test-RAReportCannotRunError -Err $e | Should -BeFalse
        Get-RABucketFailureAction -Err $e | Should -Be 'Split'
    }
    It 'the per-slice grouping runs out of memory at 8 slices (one list per slice): Split, marked for the memory split' {
        $script:_CurrentBucketCount = 8; $null = Get-SlicePairs; $script:_CurrentBucketCount = 0
        Mock Get-SISha256Bucket { throw [System.OutOfMemoryException]::new() }
        $e = $null; try { $null = Invoke-Part -Slices 8 -Index 0 } catch { $e = $_ }
        $e | Should -Not -BeNullOrEmpty
        Test-RAReportCannotRunError -Err $e | Should -BeFalse
        Get-RABucketFailureAction -Err $e | Should -Be 'Split'
    }
    It 'past the dense limit (4,194,304 slices of 400 rows): the slice could not be built in memory (si-ra-0303), plainly said' {
        $script:_CurrentBucketCount = 4194304; $null = Get-SlicePairs; $script:_CurrentBucketCount = 0
        Mock Get-SISha256UInt32 { throw [System.OutOfMemoryException]::new() }
        $e = $null; try { $null = Invoke-Part -Slices 4194304 -Index 0 } catch { $e = $_ }
        $e | Should -Not -BeNullOrEmpty
        Test-RAReportCannotRunError -Err $e | Should -BeTrue
        Get-RABucketFailureAction -Err $e | Should -Be 'Fail' -Because 'a slice of one key per slice cannot be made smaller'
        $e.Exception.Message | Should -Match '^could not be built in memory \(si-ra-0303\) -- Risk Analysis ran out of memory preparing the report''s lookups for 4,194,304 query slices'
        Resolve-SIReportCauseCode -Cause (Get-SIReportCause -State 'NotComplete' -Text $e.Exception.Message) | Should -Be 'si-ra-0303'
    }
}

Describe '#1557 (6) a dead worker''s progress record is not counted' {
    BeforeAll {
        $script:Rows = @(
            @{ Execution = 'caj-si-raworker-detailed-rbq87'; Phase = 'report Device_Missing_CVEs_Detailed'; Done = 231; Total = 232 }
            @{ Execution = 'caj-si-raworker-detailed-bdccw'; Phase = 'report Identity_Admin_LogonTo_LowTierDevice_Detailed'; Done = 1; Total = 2 }
            @{ Execution = 'caj-si-raworker-detailed-g5wpr'; Phase = 'report Identity_Admin_LogonTo_LowTierDevice_Detailed'; Done = 0; Total = 2 })
        $script:Open = @('Device_Missing_CVEs_Detailed', 'Identity_Admin_LogonTo_LowTierDevice_Detailed')
        function script:New-MemStore {
            $docs = [hashtable]::Synchronized(@{})
            [pscustomobject]@{
                Docs   = $docs
                Read   = { param($p) if ($docs.ContainsKey($p)) { $docs[$p] } else { $null } }.GetNewClosure()
                Write  = { param($p, $t) $docs[$p] = $t }.GetNewClosure()
                List   = { param($pre) @($docs.Keys | Where-Object { $_.StartsWith($pre) } | Sort-Object) }.GetNewClosure()
                Claim  = { param($p, $t) if ($docs.ContainsKey($p)) { $false } else { $docs[$p] = $t; $true } }.GetNewClosure()
                Remove = { param($p) $docs.Remove($p) }.GetNewClosure()
            }
        }
    }
    It 'the live "232 of 236": without the holders every record counts; with them the dead attempt''s record is left out (232 of 234)' {
        $old = Get-RAScaleOutSliceProgress -Rows $script:Rows -OpenReports $script:Open
        $old.Done | Should -Be 232; $old.Total | Should -Be 236
        $new = Get-RAScaleOutSliceProgress -Rows $script:Rows -OpenReports $script:Open -Workers @('caj-si-raworker-detailed-rbq87', 'caj-si-raworker-detailed-bdccw')
        $new.Done | Should -Be 232; $new.Total | Should -Be 234
    }
    It 'the holders are the started marks of the items without a marker; an unknown holder means no record is left out' {
        $w = @(Get-RAScaleOutOpenWorkers -Started @{ 0 = 'w-done'; 5 = 'caj-si-raworker-detailed-rbq87'; 17 = 'caj-si-raworker-detailed-bdccw' } -Markers @([pscustomobject]@{ Part = 0 }))
        @($w | Sort-Object) | Should -Be @('caj-si-raworker-detailed-bdccw', 'caj-si-raworker-detailed-rbq87')
        @(Get-RAScaleOutOpenWorkers -Started @{ 5 = 'x'; 17 = '' } -Markers @()).Count | Should -Be 0
    }
    It 'the wait: attempt 2 of the item overwrote its started mark, so the line counts the live holders only' {
        $T0 = [datetime]::SpecifyKind([datetime]'2026-12-04T21:00:00', 'Utc')
        $plan = New-RAScaleOutPlan -Reports @([pscustomobject]@{ Name = 'Small_Detailed'; HasEntry = $true }, [pscustomobject]@{ Name = 'Device_Missing_CVEs_Detailed'; HasEntry = $true }, [pscustomobject]@{ Name = 'Identity_Admin_LogonTo_LowTierDevice_Detailed'; HasEntry = $true })
        $script:St = New-MemStore
        $script:M = New-RAScaleOutManifest -Grain Detailed -TimeText '2026-12-02T22:08:38.000' -CollectionTime $T0 -CollectionId 7 -Items $plan -Now $T0
        $script:ItemOf = @{}; foreach ($it in @($script:M.Items)) { $script:ItemOf[[string]$it.Report] = [int]$it.Item }
        $w = @{ 'Small_Detailed' = 'w-small'; 'Device_Missing_CVEs_Detailed' = 'caj-si-raworker-detailed-rbq87'; 'Identity_Admin_LogonTo_LowTierDevice_Detailed' = 'caj-si-raworker-detailed-g5wpr' }
        foreach ($k in $w.Keys) { & $script:St.Write (Get-RAScaleOutPath -Engine 'ra-detailed' -RunId $script:M.RunId -Kind started -Item $script:ItemOf[$k]) ('{"Worker":"' + $w[$k] + '"}') }
        Write-SICollectPartMarker -Store $script:St -Engine 'ra-detailed' -RunId $script:M.RunId -Marker (New-SICollectPartMarker -Part $script:ItemOf['Small_Detailed'] -State done)
        & $script:St.Write (Get-RAScaleOutPath -Engine 'ra-detailed' -RunId $script:M.RunId -Kind started -Item $script:ItemOf['Identity_Admin_LogonTo_LowTierDevice_Detailed']) '{"Worker":"caj-si-raworker-detailed-bdccw","Attempt":2}'
        $script:now = $T0; $script:polls = 0
        $script:log = New-Object System.Collections.Generic.List[string]
        $sleep = { param($s) $script:now = $script:now.AddSeconds($s); $script:polls++
            if ($script:polls -eq 20) { foreach ($k in @('Device_Missing_CVEs_Detailed', 'Identity_Admin_LogonTo_LowTierDevice_Detailed')) { Write-SICollectPartMarker -Store $script:St -Engine 'ra-detailed' -RunId $script:M.RunId -Marker (New-SICollectPartMarker -Part $script:ItemOf[$k] -State done) } } }
        $slice = { param($open, $workers) Get-RAScaleOutSliceProgress -Rows $script:Rows -OpenReports $open -Workers @($workers) }
        $res = Wait-RAScaleOutItems -Store $script:St -Manifest $script:M -UseKeda $true -LocalWorker { throw 'not expected' } -Sleep $sleep -Now { $script:now } -Log { param($l, $t) $script:log.Add($t) } -SliceProgress $slice
        $res.State | Should -Be 'succeeded'
        $lines = @($script:log | Where-Object { $_ -match 'query slices' })
        $lines.Count | Should -BeGreaterThan 0
        $lines | ForEach-Object { $_ | Should -Match 'query slices 232 of 234 done' }
    }
}

Describe '#1558 the column-fill count of a report says how far it is' {
    It 'a line every few minutes while it counts, with the stored rows done of all; the same snapshot' {
        $script:Clock = [datetime]::SpecifyKind([datetime]'2026-12-05T01:00:00', 'Utc')
        $global:SI_StepProgressTickerNow = { $script:Clock }
        $script:Page = 0
        Mock Invoke-RAStreamSql {
            $script:Clock = $script:Clock.AddMinutes(4); $script:Page++
            if ($script:Page -le 3) { @(@{ K = '__rows'; N = 50000; LastId = ($script:Page * 50000) }, @{ K = 'Col'; N = 10 }) } else { @(@{ K = '__rows'; N = 7; LastId = 150007 }, @{ K = 'Col'; N = 1 }) }
        }
        $fake = [pscustomobject]@{ Grain = 'Detailed'; TimeText = '2026-12-05T00:00:00.000'; CollectionId = 1; Invoke = $null; Current = [pscustomobject]@{ Name = 'Big_Detailed'; Ordinal = 3; Columns = @('Col') } }
        $script:Lines = New-Object System.Collections.Generic.List[string]
        # the report's own beat moves with every page (#1274); the count writes no progress record of its own
        $script:Beats = 0
        Mock Step-RAReportProgressBeat { $script:Beats++ }
        Mock Write-SIStepProgress { throw 'the column-fill count must not write a progress record of its own' }
        $beat = [pscustomobject]@{ Stream = $null; Phase = 'report Big_Detailed'; Done = 3L; Total = 9L; Now = { $script:Clock }; Calls = 0L }
        $snap = Get-RAStreamColumnFill -Stream $fake -Total 150007 -Log { param($l, $t) $script:Lines.Add([string]$t) } -Beat $beat
        $snap['__rows'] | Should -Be 150007
        $snap['Col'] | Should -Be 31
        $script:Lines.Count | Should -BeGreaterOrEqual 2
        $script:Lines[0] | Should -Match "^report 'Big_Detailed': column-fill check: stored rows counted 50,000 of 150,007"
        $script:Beats | Should -Be 4 -Because 'one beat per page read'
        # an unsliced report right after a sliced one: the beat left over is the EARLIER report's -- never stepped
        $script:Beats = 0; $script:Page = 0
        $old = [pscustomobject]@{ Stream = $null; Phase = 'report Earlier_Sliced_Detailed'; Done = 7L; Total = 8L; Now = { $script:Clock }; Calls = 0L }
        $null = Get-RAStreamColumnFill -Stream $fake -Total 150007 -Log { param($l, $t) } -Beat $old
        $script:Beats | Should -Be 0 -Because 'the earlier report''s record is not rewritten with its old done / total'
        $global:SI_StepProgressTickerNow = $null
    }
    It 'the report''s end passes the stored rows, a log and the report''s beat to it' {
        $script:EngineNC | Should -Match ([regex]::Escape('Get-RAStreamColumnFill -Stream $script:RAStream -Columns @($cur.Columns) -Total ([long]$fin.Stored) -Log { param($l, $t) Write-Info $t } -Beat (Get-Variable -Name __rpBeat -ValueOnly -ErrorAction SilentlyContinue)'))
    }
}

Describe '#1557 WIRING: the pass measures and loses one slice; no depth cap anywhere' {
    It 'no depth cap (#887, owner 2026-10-22): no cap function, no setting' {
        $script:EngineNC | Should -Not -Match 'SplitDepthCap'
        $script:EngineText | Should -Match ([regex]::Escape('no depth cap (owner 2026-10-22, no fixed limits)'))
    }
    It 'the refusal is measured against the slice it was split from, and the measure travels with the slice' {
        $script:EngineNC | Should -Match ([regex]::Escape('$__fx = Get-RAFixedLookupMeasure -Err $_ -Shape $script:_RAHybridLastRequest -ParentCutBytes $(if ($item.ContainsKey(''PC'')) { [long]$item.PC } else { -1L })'))
        # FX (the reason #880 names the loss by) only after two splits in a row; the fit test uses the run's request limit
        $script:EngineNC | Should -Match ([regex]::Escape('PC = [long]$__fx.CutBytes; NS = [bool]$__fx.NotShrunk; FX = $(if ([bool]$__fx.NotShrunk -and [bool]$__fx.OverLimit -and $item.ContainsKey(''NS'') -and [bool]$item.NS) { [string]$__fx.Reason } else { '''' }) })'))
        $script:EngineNC | Should -Match ([regex]::Escape('-ParentNotShrunk ($item.ContainsKey(''NS'') -and [bool]$item.NS)'))
        $script:EngineNC | Should -Match ([regex]::Escape('-LimitBytes ([long](Get-RAHuntingRequestCapBytes)))'))
        # a slice that could not be built in memory is named plainly, its code first
        $script:EngineNC | Should -Match ([regex]::Escape('Add-RABucketLoss ($(if ([string]$subErr -match ''^could not be built in memory \(si-ra-0303\)'') { "query slice {0}/{1}: {2}" -f ($subN + 1), $newT, $subErr }'))
        # the #880 stop names a slice lost for such lookups by that reason
        $script:EngineNC | Should -Match '(?s)if \(\$item\.ContainsKey\(''FX''\) -and \[string\]\$item\.FX\) \{.{0,400}Add-RABucketLoss \("query slice \{0\}/\{1\}: \{2\}" -f \(\$pN \+ 1\), \$pT, \[string\]\$item\.FX\)'
    }
    It 'the scale-out wait hands the open items'' holders to the slice progress' {
        $script:ScaleNC | Should -Match ([regex]::Escape('$sp = & $SliceProgress @(Get-RAScaleOutOpenReports -Manifest $Manifest -Markers $markers) @(Get-RAScaleOutOpenWorkers -Started $started -Markers $markers)'))
        $script:EngineNC | Should -Match ([regex]::Escape('-SliceProgress { param($open, $workers) Get-RAScaleOutSliceProgress -Rows (Get-RAWorkerSliceRows -Stream $script:RAStream -SinceUtc $__soSince) -OpenReports $open -Workers @($workers) }'))
    }
}
