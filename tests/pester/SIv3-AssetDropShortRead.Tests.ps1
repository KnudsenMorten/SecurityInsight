#Requires -Version 5.1
<#
    A SHORT DEVICE READ NEVER BECOMES THE NEW NORMAL (3.1.82, fix request 7e1408a4). The asset-drop check takes a level
    that two complete collections agree on as the new normal. So a read that stopped early must never look complete:
      * Entra ID devices: a read that stopped early (a page failed after its retries) says so -- on the streaming path and
        on the normal path, as Defender for Endpoint and Intune already did. Its records then say "not complete", its feed
        is not registered at the close, and its count can never become the level the check compares with.
      * Fewer devices read than the source itself counts (Entra ID's device count, Exposure Management's node count) is
        said with both numbers -- since 3.1.83 (#1602) beyond the tolerance the read is also NOT complete.
    On 1216a5992 every test that expects a pull record or a warning is red (the reader said nothing); the "no warning"
    checks pass there too. Offline; PowerShell 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $ap = Join-Path $script:SIRoot 'engine\asset-profiling'
    . (Join-Path $ap '_shared\Write-SIStyle.ps1')
    . (Join-Path $ap 'shared\SI-FullAssetProperties.ps1')
    . (Join-Path $ap 'shared\SI-DiscoverStream.ps1')
    . (Join-Path $ap 'shared\Invoke-SIPagedRest.ps1')
    . (Join-Path $ap 'shared\HuntingQuery.ps1')
    . (Join-Path $script:SIRoot 'auth\Get-SIGraphToken.ps1')      # a command is mocked only once it exists
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RecordCapture.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RecordSql.ps1')
    . (Join-Path $ap 'discovery\Get-DiscoveryFromEntra.ps1')
    . (Join-Path $ap 'discovery\Get-DiscoveryFromEndpointViaEG.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-05T02:00:00', [DateTimeKind]::Utc)
    function script:Devices([int]$n) { @(1..$n | ForEach-Object { [pscustomobject]@{ id = "o$_"; deviceId = "d$_"; displayName = "pc$_"; operatingSystem = 'Windows' } }) }
    # what Invoke-SIPagedRest answers when page 2 failed after its retries (the rows of page 1 kept)
    function script:ShortPage([int]$n, [bool]$Stream) {
        $rows = Devices $n
        [pscustomobject]@{ Count = $n; Rows = $(if ($Stream) { @() } else { $rows }); Complete = $false; Pages = 1; Retries = 3; Error = 'Entra /devices: page 2 failed after 4 attempt(s) -- HTTP 429 too many requests' }
    }
    # the record row ConvertTo-SIRecordRows makes for a record of -Provider: complete exactly as that provider's pull says
    # (no pull recorded = complete, SI-RecordCapture.ps1)
    function script:RecordRow([string]$key, [string]$provider) {
        $pull = $null; if ($null -ne $global:SIRecordCaptureState) { $pull = $global:SIRecordCaptureState.Pulls[$provider] }
        $complete = $true; if ($pull) { $complete = [bool]$pull.Complete }
        [pscustomobject][ordered]@{ si_record_key = $key; si_provider = $provider; si_record_type = 'device'; si_class = 'device'; si_asset_name = "name-$key"
            si_collection_time = $script:Now; si_collection_complete = $complete }
    }
    function script:JItems([string]$j) { $a = ConvertFrom-Json -InputObject $j; @($a | ForEach-Object { $_ }) }
    # a database seam that records every close statement and answers its one row
    function script:Seam {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        {
            param($Sql, $Params, $Mode)
            $script:Calls.Add(@{ Sql = $Sql; Params = $Params; Mode = $Mode })
            if ($Params.ContainsKey('k')) { return [pscustomobject]@{ Closed = @(JItems $Params.k).Count; Feeds = @(JItems $Params.f).Count } }
            @()
        }
    }
    function script:StreamOn { $global:SI_DiscoverStream = [pscustomobject]@{ Parts = 1 }; $global:SI_DiscoverStreamCounts = @{} }
    function script:StreamOff { $global:SI_DiscoverStream = $null; $global:SI_DiscoverStreamCounts = $null }
}

Describe 'Entra ID devices: a read that stopped early is not complete' -Tag 'none' {
    BeforeEach {
        $null = Reset-SIRecordCapture
        Mock Get-SIGraphToken { 't' }
        Mock Add-SIDiscoverStreamAssets { }
        Mock Get-SIGraphObjectCount { $null }
    }
    AfterEach { script:StreamOff; $global:SIRecordCaptureState = $null }

    It 'the normal path records the Entra pull NOT complete, with the reason' {
        script:StreamOff
        Mock Invoke-SIPagedRest { script:ShortPage 999 $false }
        $null = @(Get-DiscoveryFromEntra 3>$null)
        $p = $global:SIRecordCaptureState.Pulls['entra']
        $p | Should -Not -BeNullOrEmpty -Because 'the reader must say how its read went (1216a5992 said nothing: the records counted as complete)'
        $p.Complete | Should -BeFalse
        $p.Error | Should -Match 'page 2 failed'
    }
    It 'the streaming path records the Entra pull NOT complete, with the reason' {
        script:StreamOn
        Mock Invoke-SIPagedRest { script:ShortPage 999 $true }
        $null = @(Get-DiscoveryFromEntra 3>$null)
        $p = $global:SIRecordCaptureState.Pulls['entra']
        $p | Should -Not -BeNullOrEmpty
        $p.Complete | Should -BeFalse
        $global:SI_DiscoverStreamCounts['Entra'] | Should -Be 999
    }
    It 'a read that came whole records the Entra pull complete' {
        script:StreamOff
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 3; Rows = (Devices 3); Complete = $true; Pages = 1; Retries = 0; Error = $null } }
        $null = @(Get-DiscoveryFromEntra)
        $global:SIRecordCaptureState.Pulls['entra'].Complete | Should -BeTrue
    }
    It 'the short read''s feed is not registered at the close -- its count can never become the asset-drop level' {
        script:StreamOff
        Mock Invoke-SIPagedRest { script:ShortPage 999 $false }
        $null = @(Get-DiscoveryFromEntra 3>$null)
        $close = New-SIRecordFeedClose -Engine 'endpoint'
        $rows = @((RecordRow 'e1' 'entra'), (RecordRow 'e2' 'entra'))
        $null = @(Set-SIRecordFeedPins -Rows $rows -Close $close)
        $close.Incomplete.ContainsKey('entra|device') | Should -BeTrue
        @($close.Pins).Count | Should -Be 0
        $seam = script:Seam
        $r = Complete-SIRecordFeeds -Close $close -Invoke $seam -CollectionTime $script:Now
        @($script:Calls | Where-Object { $_.Params.ContainsKey('f') -and [string]$_.Params.f -match 'entra' }).Count | Should -Be 0 -Because 'a feed whose read was not complete is never registered as a good collection'
        $r.Feeds | Should -Be 0
    }
    It 'streaming: fewer devices read than Entra ID counts is said with both numbers -- and (3.1.83, #1602) the read is NOT complete' {
        script:StreamOn
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 2200; Rows = @(); Complete = $true; Pages = 3; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 3400L }
        $null = @(Get-DiscoveryFromEntra -WarningVariable w 3>$null)
        $t = (@($w) | ForEach-Object { [string]$_ }) -join "`n"
        $t | Should -Match 'Entra ID devices: 2\D?200 read, but Entra ID reports 3\D?400 devices'
        $global:SIRecordCaptureState.Pulls['entra'].Complete | Should -BeFalse -Because '3.1.83 (#1602): a short read beyond the tolerance is not complete -- its devices are unknown, never gone'
    }
    It 'streaming: no warning when the read matches the count' {
        script:StreamOn
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 3400; Rows = @(); Complete = $true; Pages = 4; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 3400L }
        $null = @(Get-DiscoveryFromEntra -WarningVariable w 3>$null)
        @($w | Where-Object { [string]$_ -match 'Entra ID reports' }).Count | Should -Be 0
    }
    It 'streaming: no warning for a small gap (devices enrolled while the read ran: at most 1 % or 10)' {
        script:StreamOn
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 3390; Rows = @(); Complete = $true; Pages = 4; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 3400L }
        $null = @(Get-DiscoveryFromEntra -WarningVariable w 3>$null)
        @($w | Where-Object { [string]$_ -match 'Entra ID reports' }).Count | Should -Be 0
        # 1 % of 3,424 = 34: a gap of exactly 34 is not said, a gap of 45 (of 3,435: limit 34) is
        Mock Get-SIGraphObjectCount { 3424L }
        $null = @(Get-DiscoveryFromEntra -WarningVariable w2 3>$null)
        @($w2 | Where-Object { [string]$_ -match 'Entra ID reports' }).Count | Should -Be 0
        Mock Get-SIGraphObjectCount { 3435L }
        $null = @(Get-DiscoveryFromEntra -WarningVariable w3 3>$null)
        @($w3 | Where-Object { [string]$_ -match 'Entra ID reports' }).Count | Should -Be 1
    }
}

Describe 'Exposure Management devices: fewer read than counted is said with both numbers' {
    BeforeEach {
        $null = Reset-SIRecordCapture
        Mock Get-SIGraphToken { 't' }
        Mock Add-SIDiscoverStreamAssets { }
        script:StreamOn
    }
    AfterEach { script:StreamOff; $global:SIRecordCaptureState = $null }

    It 'warns with both numbers when the buckets bring fewer nodes than the count -- and (3.1.83, #1602) the read is NOT complete' {
        Mock Invoke-SIHuntingGraphRequest {
            if ([string]$Query -match '\| count$') { return [pscustomobject]@{ Ok = $true; Rows = @([pscustomobject]@{ Count = 3000 }); Error = '' } }
            [pscustomobject]@{ Ok = $true; Error = ''; Rows = @(1..2200 | ForEach-Object { [pscustomobject]@{ NodeId = "n$_"; NodeName = "pc$_"; NodeLabel = 'device'; NodePropertiesJson = '' } }) }
        }
        $null = @(Get-DiscoveryFromEndpointViaEG -WarningVariable w 3>$null 6>$null)
        $t = (@($w) | ForEach-Object { [string]$_ }) -join "`n"
        $t | Should -Match 'Exposure Management devices: 2\D?200 read, but Exposure Management reports 3\D?000 devices'
        $global:SI_DiscoverStreamCounts['EndpointEG'] | Should -Be 2200
        $global:SIRecordCaptureState.Pulls['eg'].Complete | Should -BeFalse -Because '3.1.83 (#1602): a short read beyond the tolerance is not complete'
    }
    It 'says nothing when the buckets bring every counted node' {
        Mock Invoke-SIHuntingGraphRequest {
            if ([string]$Query -match '\| count$') { return [pscustomobject]@{ Ok = $true; Rows = @([pscustomobject]@{ Count = 5 }); Error = '' } }
            [pscustomobject]@{ Ok = $true; Error = ''; Rows = @(1..5 | ForEach-Object { [pscustomobject]@{ NodeId = "n$_"; NodeName = "pc$_"; NodeLabel = 'device'; NodePropertiesJson = '' } }) }
        }
        $null = @(Get-DiscoveryFromEndpointViaEG -WarningVariable w 3>$null 6>$null)
        @($w | Where-Object { [string]$_ -match 'Exposure Management reports' }).Count | Should -Be 0
    }
}
