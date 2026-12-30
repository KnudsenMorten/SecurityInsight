#Requires -Version 7.0
<#
    3.1.122 -- A QUERY SLICE ASKED IN PARTS BY ITS LOOKUP KEYS, AND DEFENDER REFUSES THE PARTS.

    A slice whose key-cut lookup alone is over the request limit is divided by the lookup keys its rows need. When Defender
    refuses such a part (any error that is not a throttle, a timeout or a size), the slice falls back to a NAMED LOSS (NOT
    COMPLETE, with the lookup's name and the reason): the run goes on, fewer rows are never shown as the whole, and the report does
    not try this way again in the same run. The engine's own smaller-slices pass is run here, with a made-up Defender.
    OFFLINE. NO EMOJI IN THIS FILE.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $ra = Join-Path $script:SIRoot 'engine/risk-analysis/_shared'
    foreach ($f in 'RA-ProfileAugment', 'RA-GraphHunting', 'RA-BucketFilters', 'RA-AutoBucketing', 'RA-SummaryBucketMerge') { . (Join-Path $ra "$f.ps1") }
    $eng = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/risk-analysis/Invoke-RiskAnalysis.ps1')) -replace "`r", ''
    $a = $eng.IndexOf('      # BFS queue: each item'); $z = $eng.IndexOf('      }   # v2.2.363 -- close')
    if ($a -lt 0 -or $z -lt $a) { throw 'the smaller-slices pass was not found in the engine' }
    $script:Pass = [scriptblock]::Create($eng.Substring($a, $z - $a))

    function Write-Info  { param($m) $script:Log.Add([string]$m) }
    function Write-Warn2 { param($m) $script:Log.Add([string]$m) }
    function Write-Err2  { param($m) $script:Log.Add([string]$m) }
    function Start-Sleep { param($Seconds) $script:Slept++ }
    function Invoke-RABucketReauth { }
    function Add-RABucketLoss { param([string]$Reason) $script:_RABucketLoss.Add($Reason) }
    function Get-RABucketRows { param($Resp) @{ Ok = $true; Rows = @($Resp) } }
    function Get-RADfcCountedRows { param([long]$Rows) $Rows }
    function Test-RABucketCountWanted { param([long]$Rows) $false }
    function Replace-BucketFilterBlock { param($Query, $BucketFilterKql) $Query }
    function New-BucketFilterKql { '' }
    function New-SubBucketFilterKql { '' }
    # the made-up Defender: the slices in $script:TooLarge are over the limit at every count (their lookup does not shrink),
    # a part by the lookup keys answers what $script:OnPart says, every other slice answers one row
    function Invoke-GraphHuntingQuery { param($Query, $ReconnectMaxAgeMinutes, $MaxRetries)
        $m = [regex]::Match([string]$Query, '% (\d+)\) == (\d+)   // lookup part')
        if ($m.Success) {
            $script:PartAsks.Add(('{0}:{1}' -f $script:_CurrentBucketIndex, $m.Groups[2].Value))
            $e = & $script:OnPart ([int]$m.Groups[2].Value) $script:PartAsks.Count
            if ($e) { throw $e }
            return [pscustomobject]@{ Slice = $script:_CurrentBucketIndex; Part = [int]$m.Groups[2].Value }
        }
        if ($script:_CurrentBucketIndex -in $script:TooLarge) {
            $script:_RAHybridLastRequest = @{ BodyBytes = 1600000L; FixedBytes = 50000L; HashBytes = 1000L; CutBytes = 1500000L; BucketCount = $script:_CurrentBucketCount
                Lookups = @(@{ Name = '_ciPeer'; Rows = 900; WireBytes = 1500000L; Whole = $false; Cut = $true; TotalRows = 5000; Placeholder = $false }) }
            $script:_LastHybridInlineBytes = 1501000; $script:_LastHybridQueryBodyOverheadBytes = 50000
            throw '413 Request Entity Too Large'
        }
        return [pscustomobject]@{ Slice = $script:_CurrentBucketIndex; Part = -1 }
    }
    function Invoke-Pass { param([int]$Count = 1, [string]$Report = 'R1')
        $ReportName = $Report; $bucketCountToUse = $Count; $subFanOut = 4; $capBucket = 131072; $prunedSubtreeCount = 0; $queryKey = ''
        $failedBucketIndices = New-Object System.Collections.Generic.List[int]; foreach ($t in $script:TooLarge) { $failedBucketIndices.Add($t) }
        $Query = "let _ciPeer = datatable(k:string) [];`nT`n//__SI_LOOKUP_KEYS_HERE__`n| project x"
        $__rb = New-RARecoveryBudget -Minutes 0; $__rbStart = { }; $__rpBeat = $null
        $__gwSeen = @{}; $__gwRoots = @{}; $__gwFinest = @{}; $__gwCanSplit = { param([long]$Count) $true }
        $__abMemRoots = @{}; $__abSplitCause = @{}; $__abSplitSlices = @{}; $__abBusySlices = 0; $__abSplitWorking = 0; $__abEarlySavedAt = 0
        $ResultAll = @()
        . $script:Pass
        return @{ Rows = @($ResultAll); Lost = @($__abSplitSlices.Values | Where-Object { $_.Lost }).Count }
    }
    $script:Refusal = '400 BadRequest: Fix syntax errors in your query. SyntaxError: a recognition error occurred.'
}

Describe 'Defender refuses the parts of a query slice' -Tag 'none' {
    BeforeEach {
        $script:Log = New-Object System.Collections.Generic.List[string]; $script:PartAsks = New-Object System.Collections.Generic.List[string]
        $script:_RABucketLoss = New-Object System.Collections.Generic.List[string]; $script:Slept = 0
        $script:RALookupPartRefusals = @{}; $script:RAScaleRole = ''; $script:RAStreamOn = $false; $script:RAGatewaySplitAt = 2
        $script:TooLarge = @(0)
        $script:_RALookupNeededKeys = @(@{ Lookup = '_ciPeer'; Column = 'k'; Keys = '| project __siNeeded = pack_array(x)' })
        $global:SI_HuntingRequestCapBytes = 1048576; $global:SI_BucketTransientRetries = 3; $global:SI_BucketLateRetries = 1; $global:AutoBucketCount = $false
    }
    AfterEach { $global:SI_HuntingRequestCapBytes = $null; $global:SI_BucketTransientRetries = $null; $global:SI_BucketLateRetries = $null; $global:AutoBucketCount = $null }

    It 'every part answered: the slice is complete, no loss, and one plain line says so' {
        $script:OnPart = { param($p, $n) $null }
        $r = Invoke-Pass
        $script:PartAsks.Count | Should -Be 4
        @($r.Rows | Where-Object { $_.Part -ge 0 }).Count | Should -Be 4
        $script:_RABucketLoss.Count | Should -Be 0; $r.Lost | Should -Be 0
        $l = @($script:Log | Where-Object { $_ -match "^lookup parts: 'R1'" }); $l.Count | Should -Be 1
        $l[0] | Should -Match '1 query slice\(s\).*: 1 read completely$'
    }
    It 'refused from the first part on (all parts): one try, ONE named loss with the lookup and the reason, the pass goes on to its end' {
        $script:OnPart = { param($p, $n) $script:Refusal }
        $r = Invoke-Pass
        $script:PartAsks.Count | Should -Be 1 -Because 'the other parts of a refused slice are not asked'
        $script:_RABucketLoss.Count | Should -Be 1; $r.Lost | Should -Be 1
        $script:_RABucketLoss[0] | Should -Match 'si-ra-0302.*_ciPeer.*Microsoft Defender refused.*SyntaxError.*unknown for this run, not resolved'
        @($r.Rows).Count | Should -BeGreaterThan 0 -Because 'the rows of the slices that fit are kept'
        $l = @($script:Log | Where-Object { $_ -match "^lookup parts: 'R1'" }); $l.Count | Should -Be 1
        $l[0] | Should -Match '0 read completely, 1 NOT COMPLETE because Microsoft Defender refused the parts \(400 BadRequest'
    }
    It 'only the first part refused: the later ones would answer, the slice is lost all the same' {
        $script:OnPart = { param($p, $n) if ($p -eq 0) { $script:Refusal } }
        $r = Invoke-Pass
        $script:PartAsks.Count | Should -Be 1
        $script:_RABucketLoss.Count | Should -Be 1; $r.Lost | Should -Be 1
    }
    It 'one later part refused: the rows of the parts before it stay as partial rows, the slice is a named loss as a whole' {
        $script:OnPart = { param($p, $n) if ($p -eq 2) { $script:Refusal } }
        $r = Invoke-Pass
        $script:PartAsks.Count | Should -Be 3
        @($r.Rows | Where-Object { $_.Part -ge 0 }).Count | Should -Be 2
        $script:_RABucketLoss.Count | Should -Be 1; $r.Lost | Should -Be 1
    }
    It 'any other error is a refusal too, also one that reads as "no such table"' {
        foreach ($e in @('400 BadRequest: something nobody has seen', "Failed to resolve table expression named 'DeviceTvmSoftwareInventory'", 'Fix semantic errors in your query. SemanticError')) {
            $script:RALookupPartRefusals = @{}; $script:_RABucketLoss.Clear(); $script:Err = $e
            $script:OnPart = { param($p, $n) $script:Err }
            $null = Invoke-Pass
            $script:_RABucketLoss.Count | Should -Be 1 -Because $e
        }
    }
    It 'refused once: the next slice of the report is not asked this way, it is a named loss at once; another report has its own try' {
        $script:TooLarge = @(0, 1)
        $script:OnPart = { param($p, $n) $script:Refusal }
        $r = Invoke-Pass -Count 2
        $script:PartAsks.Count | Should -Be 1
        $script:_RABucketLoss.Count | Should -Be 2; $r.Lost | Should -Be 2
        @($script:_RABucketLoss | Where-Object { $_ -match '_ciPeer' }).Count | Should -Be 2
        ($script:Log -join "`n") | Should -Match '2 query slice\(s\).*0 read completely, 2 NOT COMPLETE'
        $script:PartAsks.Clear(); $script:_RABucketLoss.Clear(); $script:Log.Clear(); $script:TooLarge = @(0)
        $null = Invoke-Pass -Report 'R1'
        $script:PartAsks.Count | Should -Be 0 -Because 'remembered for the run'
        $script:_RABucketLoss.Count | Should -Be 1
        $null = Invoke-Pass -Report 'R2'
        $script:PartAsks.Count | Should -Be 1
    }
    It 'a throttle (429) is asked again as usual and is no refusal: the slice is complete' {
        $script:OnPart = { param($p, $n) if ($n -eq 2) { '429 Too Many Requests' } }
        $r = Invoke-Pass
        $script:PartAsks.Count | Should -Be 5; $script:PartAsks[1] | Should -Be $script:PartAsks[2]
        $script:Slept | Should -BeGreaterThan 0
        @($r.Rows | Where-Object { $_.Part -ge 0 }).Count | Should -Be 4
        $script:_RABucketLoss.Count | Should -Be 0
        Get-RALookupPartRefusal -Report 'R1' | Should -Be ''
    }
    It 'a throttle that never ends: a named loss as today, not remembered as a refusal, and the line says a part was not read' {
        $script:OnPart = { param($p, $n) if ($p -eq 1) { '429 Too Many Requests' } }
        $null = Invoke-Pass
        $script:_RABucketLoss.Count | Should -Be 1
        Get-RALookupPartRefusal -Report 'R1' | Should -Be ''
        ($script:Log -join "`n") | Should -Match "lookup parts: 'R1'.*0 read completely, 1 NOT COMPLETE because a part could not be read"
    }
}
