#Requires -Version 5.1
<#
    A SHORT READ IS NEVER A DROP OF ASSETS (3.1.83, REQUIREMENTS #1602, fix request 7e1408a4 -- the full fix after 3.1.82's
    quick fix). At one install the asset-drop check held a device feed 10 times (4,868 -> 2,200) because a device READ
    stopped early, not because devices were deleted. Now:
      * the readers: every device reader that can read the source's own count compares its rows with it -- short by more
        than the tolerance (the larger of 10 and 1 % of the count) = the read is NOT complete, with "n read of m"; the count
        is kept per feed (the capture's SourceCounts, never on the pull). A reader with no count of its own says so.
      * the close: the counts travel (also through a run's hand-over) onto the close (Close.Expected). A read its reader
        found short is never judged (not complete, not registered) -- the close REPORTS it as the asset-drop check's event,
        held, once per episode, so the trips stay visible to the support partner.
      * the check: the customer's choice keeps its meaning exactly (confirm holds one run then confirms; accept takes it
        at once). The source's count only names the source and its numbers in the words.
      * the identified guard report carries the source and the counts in its existing ActionText -- no new key.
    On c156ac1fb (3.1.82) the tests here are red (the functions and parameters do not exist there). Offline; PS 5.1 and 7.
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
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RecordHandover.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-Guard.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-CollectParts.ps1')
    . (Join-Path $ap 'discovery\Get-DiscoveryFromEntra.ps1')
    . (Join-Path $ap 'discovery\Get-DiscoveryFromEndpointViaEG.ps1')
    . (Join-Path $ap 'discovery\Get-SIEgAdComputers.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-06T02:00:00', [DateTimeKind]::Utc)
    $script:LastGood = [datetime]::SpecifyKind([datetime]'2026-12-05T02:00:00', [DateTimeKind]::Utc)
    $script:Set = [pscustomobject]@{ Percent = 30; Action = 'confirm'; MinRecords = 20 }
    function script:JItems([string]$j) { $a = ConvertFrom-Json -InputObject $j; @($a | ForEach-Object { $_ }) }
    function script:StreamOn { $global:SI_DiscoverStream = [pscustomobject]@{ Parts = 1 }; $global:SI_DiscoverStreamCounts = @{} }
    function script:StreamOff { $global:SI_DiscoverStream = $null; $global:SI_DiscoverStreamCounts = $null }
    function script:Devices([int]$n) { @(1..$n | ForEach-Object { [pscustomobject]@{ id = "o$_"; deviceId = "d$_"; displayName = "pc$_"; operatingSystem = 'Windows' } }) }
    # the close's database seam: the history read answers -DropRows; the writes answer what they were sent; every statement kept
    function script:Seam([object[]]$DropRows = @()) {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:DropRows = @($DropRows)
        { param($Sql, $Params, $Mode)
          if ($Params.ContainsKey('deltaKeys')) { return $null }
          $script:Calls.Add(@{ Sql = $Sql; Params = $Params; Mode = $Mode })
          if ($Params.ContainsKey('h')) { return $script:DropRows }
          if ($Params.ContainsKey('r')) { $n = @(JItems $Params.r).Count; return [pscustomobject]@{ Seen = $n; Changed = $n; Identifiers = 0 } }
          if ($Params.ContainsKey('k')) { return [pscustomobject]@{ Closed = @(JItems $Params.k).Count; Feeds = @(JItems $Params.f).Count } }
          [pscustomobject]@{ Properties = 0; Added = 0; NewContext = 0 } }
    }
    function script:DropRow([int]$now, [int]$records, [string]$state, $when = $script:LastGood) { [pscustomobject]@{ Provider = 'entra'; RecordType = 'device'; NowRecords = $now; CollectionTime = $when; Records = $records; State = $state } }
    function script:EntraClose([string[]]$keys) {
        $c = New-SIRecordFeedClose -Engine 'endpoint'
        $rows = @($keys | ForEach-Object { [pscustomobject][ordered]@{ si_record_key = $_; si_provider = 'entra'; si_record_type = 'device'; si_collection_time = $script:Now; si_collection_complete = $true } })
        $null = Set-SIRecordFeedPins -Rows $rows -Close $c
        $c
    }
    function script:Ctx([string]$Mode) {
        [pscustomobject]@{ Mode = $Mode; Endpoint = 'https://stub.example.test/report'; AccessCode = 'x'; Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.83'; Hosting = 'container'
            RuntimeIdentity = 'mi'; InstallId = $(if ($Mode -eq 'anonymous') { '0f3c9a2e-5b7d-4c1a-9e8f-1a2b3c4d5e6f' } else { '' }); TenantId = $(if ($Mode -eq 'anonymous') { '' } else { '00000000-0000-0000-0000-000000000001' }); StateDirectory = '' }
    }
}

Describe 'The readers: the rows read against the source''s own count' -Tag 'none' {
    BeforeEach {
        $global:SIRecordCaptureState = $null; $null = Reset-SIRecordCapture -Engine 'endpoint' -Clear
        Mock Get-SIGraphToken { 't' }
        Mock Add-SIDiscoverStreamAssets { }
    }
    AfterEach { script:StreamOff; $global:SIRecordCaptureState = $null }

    It 'the tolerance is the larger of 10 and 1 % of the source''s count -- relative, never a cap; an unknown count is never a guess' {
        (Test-SISourceReadShort -Read 90 -Count 100).Short | Should -BeFalse -Because '10 of 100 is within 10'
        (Test-SISourceReadShort -Read 89 -Count 100).Short | Should -BeTrue
        $c = Test-SISourceReadShort -Read 3390 -Count 3424
        ($c.Known, $c.Short, $c.Tolerance) | Should -Be @($true, $false, 34)
        (Test-SISourceReadShort -Read 3389 -Count 3424).Short | Should -BeTrue
        (Test-SISourceReadShort -Read 2200 -Count 4870).Short | Should -BeTrue -Because 'the install''s case'
        (Test-SISourceReadShort -Read 499990 -Count 500000).Short | Should -BeFalse -Because '1 % of 500,000 is 5,000'
        $u = Test-SISourceReadShort -Read 5 -Count $null
        ($u.Known, $u.Short) | Should -Be @($false, $false)
    }
    It 'Entra ID, streaming: 2,200 read of 4,870 is a SHORT read -- NOT complete, with both numbers; the count kept beside the pull, never on it' {
        script:StreamOn
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 2200; Rows = @(); Complete = $true; Pages = 3; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 4870L }
        $null = @(Get-DiscoveryFromEntra 3>$null)
        $p = $global:SIRecordCaptureState.Pulls['entra']
        $p.Complete | Should -BeFalse -Because 'a short read is unknown, never a deletion'
        $p.Error | Should -Match 'Entra ID devices: 2\D?200 read, but Entra ID reports 4\D?870 devices -- a short read'
        $p.PSObject.Properties['Expected'] | Should -BeNullOrEmpty
        $c = $global:SIRecordCaptureState.SourceCounts['entra|device']
        ($c.Count, $c.Read, $c.Source) | Should -Be @(4870, 2200, 'Entra ID')
    }
    It 'Entra ID, the normal path: a count within the tolerance keeps the read complete, the count kept' {
        script:StreamOff
        $devs = Devices 30
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 30; Rows = $devs; Complete = $true; Pages = 1; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 35L }
        $null = @(Get-DiscoveryFromEntra)
        $global:SIRecordCaptureState.Pulls['entra'].Complete | Should -BeTrue -Because '5 of 35 is within 10'
        $global:SIRecordCaptureState.SourceCounts['entra|device'].Count | Should -Be 35
    }
    It 'Entra ID: a count that cannot be read -- $null, or a read that THROWS -- is unknown: complete, no count kept, the source does not fail' {
        script:StreamOn
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 2200; Rows = @(); Complete = $true; Pages = 3; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { $null }
        $null = @(Get-DiscoveryFromEntra 6>$null)
        $global:SIRecordCaptureState.Pulls['entra'].Complete | Should -BeTrue
        $global:SIRecordCaptureState.PSObject.Properties['SourceCounts'] | Should -BeNullOrEmpty
        Mock Get-SIGraphObjectCount { throw 'HTTP 503 the count endpoint is down' }
        { $null = @(Get-DiscoveryFromEntra 6>$null) } | Should -Not -Throw
        $global:SIRecordCaptureState.Pulls['entra'].Complete | Should -BeTrue -Because 'a count that throws is unknown, never a short read'
    }
    It 'Exposure Management endpoint nodes: short of the node count = NOT complete; the device feed''s count is the node count minus the other nodes read' {
        script:StreamOn
        Mock Invoke-SIHuntingGraphRequest {
            if ([string]$Query -match '\| count$') { return [pscustomobject]@{ Ok = $true; Rows = @([pscustomobject]@{ Count = 3000 }); Error = '' } }
            $r = @(1..2200 | ForEach-Object { [pscustomobject]@{ NodeId = "n$_"; NodeName = "pc$_"; NodeLabel = 'device'; NodePropertiesJson = '' } })
            $r += @(1..40 | ForEach-Object { [pscustomobject]@{ NodeId = "v$_"; NodeName = "vm$_"; NodeLabel = 'microsoft.compute/virtualmachines'; NodePropertiesJson = '' } })
            [pscustomobject]@{ Ok = $true; Error = ''; Rows = $r }
        }
        $null = @(Get-DiscoveryFromEndpointViaEG 3>$null 6>$null)
        $p = $global:SIRecordCaptureState.Pulls['eg']
        $p.Complete | Should -BeFalse
        $p.Error | Should -Match 'Exposure Management devices: 2\D?240 read, but Exposure Management reports 3\D?000 devices -- a short read'
        $c = $global:SIRecordCaptureState.SourceCounts['eg|device']
        ($c.Count, $c.Read) | Should -Be @(2960, 2200)
    }
    It 'Exposure Management endpoint nodes: every counted node came = complete, the device count kept' {
        script:StreamOn
        Mock Invoke-SIHuntingGraphRequest {
            if ([string]$Query -match '\| count$') { return [pscustomobject]@{ Ok = $true; Rows = @([pscustomobject]@{ Count = 7 }); Error = '' } }
            $r = @(1..5 | ForEach-Object { [pscustomobject]@{ NodeId = "n$_"; NodeName = "pc$_"; NodeLabel = 'device'; NodePropertiesJson = '' } })
            $r += @(1..2 | ForEach-Object { [pscustomobject]@{ NodeId = "a$_"; NodeName = "arc$_"; NodeLabel = 'microsoft.hybridcompute/machines'; NodePropertiesJson = '' } })
            [pscustomobject]@{ Ok = $true; Error = ''; Rows = $r }
        }
        $null = @(Get-DiscoveryFromEndpointViaEG 6>$null)
        $global:SIRecordCaptureState.Pulls['eg'].Complete | Should -BeTrue
        $global:SIRecordCaptureState.SourceCounts['eg|device'].Count | Should -Be 5
    }
    It 'Exposure Management AD computer accounts: fewer read than its count beyond the tolerance = NOT complete; a whole read keeps the count' {
        $node = { param($i) [pscustomobject]@{ NodeId = "N$i"; NodeLabel = 'computer-account'; NodeName = "SRV$i"; EntityIds = @(); NodeProperties = '{"rawData":{}}' } }
        $script:AdRows = @(1..50 | ForEach-Object { & $node $_ })
        $q = { param($k) if ($k -match '\| count') { @{ Ok = $true; Rows = @([pscustomobject]@{ Count = 100 }); Error = '' } } elseif ($k -match 'by DomainSid') { @{ Ok = $true; Rows = @(); Error = '' } } else { @{ Ok = $true; Rows = $script:AdRows; Error = '' } } }
        $out = Invoke-SIEgAdComputerCapture -Query $q
        $out.Text | Should -Match '50 read, but Exposure Management reports 100 -- a short read -- this read is NOT complete'
        $global:SIRecordCaptureState.Pulls['eg'].Complete | Should -BeFalse
        $global:SIRecordCaptureState.SourceCounts['eg|computer_account'].Count | Should -Be 100
        $null = Reset-SIRecordCapture -Engine 'endpoint' -Clear
        $script:AdRows = @(1..95 | ForEach-Object { & $node $_ })
        $null = Invoke-SIEgAdComputerCapture -Query $q
        $global:SIRecordCaptureState.Pulls['eg'].Complete | Should -BeTrue -Because '5 of 100 is within 10'
    }
    It 'the readers with no count of their own say so (Defender for Endpoint, Intune, the one-query Exposure Graph path)' {
        $src = { param($f) [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) }
        (& $src 'engine\asset-profiling\discovery\Get-DiscoveryFromMDE.ps1') | Should -Match 'gives no device count of its own -- this read is judged by the asset-drop check as before'
        (& $src 'engine\asset-profiling\discovery\Get-SIIntuneContext.ps1') | Should -Match 'Intune gives no device count of its own'
        (& $src 'engine\asset-profiling\discovery\Get-DiscoveryFromEndpointViaEG.ps1') | Should -Match 'own node count is not read on this path'
    }
}

Describe 'The count travels to the close -- and never says anything about completeness' {
    BeforeEach { $global:SIRecordCaptureState = $null; $null = Reset-SIRecordCapture -Engine 'endpoint' -Clear }
    AfterEach { $global:SIRecordCaptureState = $null }

    It 'recording a count creates NO pull: a provider no reader said anything about stays "no pull" (its records complete as before)' {
        Set-SIRecordSourceCount -Provider 'Entra' -RecordType 'Device' -Count 4870 -Read 4866 -Source 'Entra ID'
        $global:SIRecordCaptureState.Pulls.ContainsKey('entra') | Should -BeFalse
        $global:SIRecordCaptureState.SourceCounts['entra|device'].Count | Should -Be 4870
    }
    It 'two counts of one feed in one process (two readers, or a re-read): the NEWEST wins' {
        Set-SIRecordSourceCount -Provider 'eg' -RecordType 'device' -Count 3000 -Read 2990 -Source 'Exposure Management'
        Set-SIRecordSourceCount -Provider 'eg' -RecordType 'device' -Count 3100 -Read 3095 -Source 'Exposure Management'
        $global:SIRecordCaptureState.SourceCounts['eg|device'].Count | Should -Be 3100
        $close = New-SIRecordFeedClose -Engine 'endpoint'
        Add-SIRecordFeedCloseExpected -Close $close -Counts @{ 'eg|device' = [pscustomobject]@{ Count = 3000L; Read = 2990L; Source = 'x' } }
        Add-SIRecordFeedCloseExpected -Close $close -Counts $global:SIRecordCaptureState.SourceCounts
        $close.Expected['eg|device'].Count | Should -Be 3100 -Because 'a later add replaces the earlier'
    }
    It 'through the run''s hand-over: saved beside the pulls, merged (discovery first, the newest wins, a part without counts removes none)' {
        Set-SIRecordSourceCount -Provider 'entra' -RecordType 'device' -Count 4870 -Read 4866 -Source 'Entra ID'
        $saved = New-Object System.Collections.Generic.List[string]
        $store = [pscustomobject]@{ Write = { param($Path, $Text) $saved.Add([string]$Text) }.GetNewClosure() }
        Add-SIRecordPart -Provider entra -RecordType device -Key 'd1' -Part device -Object @{ deviceId = 'd1' }
        $null = Save-SIRecordHandover -Store $store -Engine 'endpoint' -RunId 'r1' -Who 'discover' -Buckets 1
        $doc = $saved[0] | ConvertFrom-Json
        $doc.SourceCounts.'entra|device'.Count | Should -Be 4870
        $part = '{"Who":"part-00001","Pulls":[{"Provider":"entra","Complete":true,"Error":""}],"Records":[]}' | ConvertFrom-Json
        $m = Merge-SIRecordHandover -Documents @($part, $doc)
        $m.SourceCounts['entra|device'].Count | Should -Be 4870
        $m.Pulls['entra'].PSObject.Properties['Expected'] | Should -BeNullOrEmpty
    }
    It 'a close published by several processes keeps the counts through its own hand-over and the merge' {
        $close = New-SIRecordFeedClose -Engine 'endpoint'
        $close.Expected['entra|device'] = [pscustomobject]@{ Count = 4870L; Read = 4866L; Source = 'Entra ID' }
        $back = (ConvertTo-Json -InputObject (ConvertTo-SIRecordFeedCloseData -Close $close) -Depth 8) | ConvertFrom-Json
        $other = (ConvertTo-Json -InputObject (ConvertTo-SIRecordFeedCloseData -Close (New-SIRecordFeedClose -Engine 'endpoint')) -Depth 8) | ConvertFrom-Json
        $merged = Merge-SIRecordFeedCloses -Engine 'endpoint' -Closes @($other, $back)
        $merged.Expected['entra|device'].Count | Should -Be 4870
    }
}

Describe 'END TO END: a short Entra ID read -> its pull -> the publish -> the close: never judged, reported held' {
    BeforeEach {
        $global:SIRecordCaptureState = $null; $null = Reset-SIRecordCapture -Engine 'endpoint' -Clear
        script:StreamOff
        Mock Get-SIGraphToken { 't' }
        $script:Raised = New-Object System.Collections.Generic.List[object]
        Mock Invoke-SIGuardCalls { foreach ($c in @($Calls)) { $script:Raised.Add($c) } }
    }
    AfterEach { $global:SIRecordCaptureState = $null }

    It '30 of 100 devices read: the records are written not complete, no Entra collection is registered, and ONE held event names the short read' {
        $devs = Devices 30
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 30; Rows = $devs; Complete = $true; Pages = 1; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 100L }
        $null = @(Get-DiscoveryFromEntra 3>$null)
        $seam = script:Seam @((DropRow 30 100 'good'))
        $o = @{}
        $null = Publish-SIRecords -RunContext ([pscustomobject]@{ CollectionTime = $script:Now; RunId = 'r1' }) -Engine 'endpoint' -SqlInvoke $seam -Outcome $o 3>$null 6>$null
        [int]$o['Sql'] | Should -Be 30 -Because 'the records that came are written'
        $w = @($script:Calls | Where-Object { $_.Params.ContainsKey('r') })
        @($w | ForEach-Object { JItems $_.Params.r } | Where-Object { $_.Complete -eq $true }).Count | Should -Be 0 -Because 'every record of a short read says "not complete"'
        @($script:Calls | Where-Object { $_.Params.ContainsKey('k') -and [string]$_.Params.f -match 'entra' }).Count | Should -Be 0 -Because 'a short read is never registered: its count can never become the asset-drop level'
        $script:Raised.Count | Should -Be 1
        $c = $script:Raised[0]
        ($c.GuardId, $c.Outcome, $c.Subject, $c.HeldCount, $c.Job) | Should -Be @('collection.source.asset-drop', 'held', 'entra device', 70, 'si-endpoint')
        $c.Detail | Should -Match '^Entra ID devices: a short read of Entra ID \(30 of 100\), not a drop of assets\. SecurityInsight keeps the last good data'
        $c.ReportNote | Should -Be 'Entra ID devices: a short read of Entra ID (30 of 100), not a drop of assets; the last good data is kept.'
        @($c.CauseKeys) | Should -Be @('short-read|entra|device|2026-12-05T02:00:00.000Z') -Because 'once per episode: the feed and its last good collection'
    }
    It 'ZERO rows of 4,870 (the most severe short read: no record written at all) is reported held, and reaches the guard record' {
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 0; Rows = @(); Complete = $true; Pages = 1; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 4870L }
        $null = @(Get-DiscoveryFromEntra 3>$null)
        $global:SIRecordCaptureState.Pulls['entra'].Complete | Should -BeFalse
        $seam = script:Seam @((DropRow 0 4868 'good'))
        $null = Publish-SIRecords -RunContext ([pscustomobject]@{ CollectionTime = $script:Now; RunId = 'r0' }) -Engine 'endpoint' -SqlInvoke $seam 3>$null 6>$null
        $script:Raised.Count | Should -Be 1 -Because 'a read that wrote no record was never seen by the close''s feeds -- it is found by its count'
        $c = $script:Raised[0]
        ($c.Outcome, $c.Subject, $c.HeldCount) | Should -Be @('held', 'entra device', 4870)
        $c.ReportNote | Should -Be 'Entra ID devices: a short read of Entra ID (0 of 4870), not a drop of assets; the last good data is kept.'
        # the same call through the real guard path to the GUARD-1 record
        function global:Test-SITelemetryEnabled { $true }
        try {
            $global:SI_TelemetryHalted = $null
            $script:Sent0 = New-Object System.Collections.Generic.List[object]
            $tx = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Sent0.Add($Record); [pscustomobject]@{ Status = 'ok' } }
            $r = Send-SIGuardEvent @c -RunId 'run-zero' -StateStore (New-SIGuardMemoryStateStore) -Globals @{} -TelemetryContext (Ctx 'identified') -RunHealth { } -Log { param($l, $m) } -TelemetryTransport $tx
        } finally { Remove-Item Function:\global:Test-SITelemetryEnabled -ErrorAction SilentlyContinue }
        ($r.Status, $r.Telemetry.State) | Should -Be @('recorded', 'sent')
        $script:Sent0[0].GuardOutcome | Should -Be 'held'
        $script:Sent0[0].ActionText | Should -BeLike 'Entra ID devices: a short read of Entra ID (0 of 4870), not a drop of assets; the last good data is kept. *'
    }
    It 'NEGATIVE: a whole read (98 of 100) raises nothing and its collection is registered as usual' {
        $devs = Devices 98
        Mock Invoke-SIPagedRest { [pscustomobject]@{ Count = 98; Rows = $devs; Complete = $true; Pages = 1; Retries = 0; Error = $null } }
        Mock Get-SIGraphObjectCount { 100L }
        $null = @(Get-DiscoveryFromEntra)
        $seam = script:Seam @((DropRow 98 100 'good'))
        $null = Publish-SIRecords -RunContext ([pscustomobject]@{ CollectionTime = $script:Now; RunId = 'r1' }) -Engine 'endpoint' -SqlInvoke $seam 6>$null
        $script:Raised.Count | Should -Be 0
        @($script:Calls | Where-Object { $_.Params.ContainsKey('k') -and [string]$_.Params.f -match 'entra' }).Count | Should -Be 1
    }
}

Describe 'The short-read event reaches the guard report, once per episode' {
    BeforeAll { function global:Test-SITelemetryEnabled { $true } }
    AfterAll { Remove-Item Function:\global:Test-SITelemetryEnabled -ErrorAction SilentlyContinue }

    It 'held, the note FIRST in the identified report''s existing ActionText, no new field; the same episode is not reported again; a new episode is' {
        $global:SI_TelemetryHalted = $null; $global:SI_GuardSeenThisRun = @{}
        $short = [pscustomobject]@{ Feed = 'entra|device'; Provider = 'entra'; RecordType = 'device'; Read = 2200L; Count = 4870L; Source = 'Entra ID'; Text = 'Entra ID devices: a short read of Entra ID (2200 of 4870), not a drop of assets. SecurityInsight keeps the last good data for the ones this read did not bring until a complete read comes in' }
        $store = New-SIGuardMemoryStateStore
        $script:Sent = New-Object System.Collections.Generic.List[object]
        $script:Logs = New-Object System.Collections.Generic.List[string]
        $script:Store = $store; $script:Short = $short
        $tx = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Sent.Add($Record); [pscustomobject]@{ Status = 'ok' } }
        $lg = { param($l, $m) $script:Logs.Add(('{0} {1}' -f $l, $m)) }
        $send = { param($lastGood, $runId)
            $call = @(Get-SIGuardCallsForShortRead -Short @($script:Short) -Engine 'endpoint' -LastGood @{ 'entra|device' = [pscustomobject]@{ Time = $lastGood; Records = 4868L } })[0]
            Send-SIGuardEvent @call -RunId $runId -StateStore $script:Store -Globals @{} -TelemetryContext (Ctx 'identified') -RunHealth { } -Log $lg -TelemetryTransport $tx
        }
        $r1 = & $send '2026-12-05T02:00:00.000Z' 'run-1'
        $why = '{0} | telemetry {1} | {2}' -f $r1.Reason, $r1.Telemetry.State, ($script:Logs -join ' || ')
        $r1.Status | Should -Be 'recorded' -Because $why
        $r1.Telemetry.State | Should -Be 'sent' -Because $why
        $sent = $script:Sent
        $sent.Count | Should -Be 1
        $rec = $sent[0]
        ($rec.GuardId, $rec.GuardOutcome, $rec.HeldCount) | Should -Be @('collection.source.asset-drop', 'held', 2670)
        $rec.ActionText | Should -BeLike 'Entra ID devices: a short read of Entra ID (2200 of 4870), not a drop of assets; the last good data is kept. *'
        @($rec.PSObject.Properties.Name | Where-Object { (Get-SIGuardWire).Fields -notcontains $_ }) | Should -BeNullOrEmpty -Because 'every field is one the receiver already takes'
        @($rec.Measured.PSObject.Properties.Name) | Should -Be @('previousAssets', 'currentAssets', 'changePercent') -Because 'the drop event''s own values -- no new key'
        ($rec.Measured.previousAssets, $rec.Measured.currentAssets) | Should -Be @(4868, 2200)
        (& $send '2026-12-05T02:00:00.000Z' 'run-2').Status | Should -Be 'already-reported' -Because 'still short against the same last good collection: the same episode'
        $sent.Count | Should -Be 1
        (& $send '2026-12-07T02:00:00.000Z' 'run-3').Status | Should -Be 'recorded' -Because 'after a whole read, a new short read is a new episode'
        $sent.Count | Should -Be 2
    }
    It 'raised only when the short read is also a drop by the check''s own rule: the words "far fewer assets than last time" stay true' {
        $s = { param($read) [pscustomobject]@{ Feed = 'entra|device'; Provider = 'entra'; RecordType = 'device'; Read = [long]$read; Count = 4870L; Source = 'Entra ID'; Text = 't' } }
        $lg = @{ 'entra|device' = [pscustomobject]@{ Time = '2026-12-05T02:00:00.000Z'; Records = 4868L } }
        @(Get-SIGuardCallsForShortRead -Short @((& $s 4800)) -LastGood $lg -Percent 30).Count | Should -Be 0 -Because '4,800 of 4,870 is a short read (not complete, in the log) but not far fewer than last time'
        @(Get-SIGuardCallsForShortRead -Short @((& $s 3408)) -LastGood $lg -Percent 30).Count | Should -Be 1 -Because '3,408 is -30.0 % against 4,868: at the limit'
        @(Get-SIGuardCallsForShortRead -Short @((& $s 3420)) -LastGood $lg -Percent 30).Count | Should -Be 0 -Because '-29.7 % (rounded to one decimal, as the check rounds its own change)'
        @(Get-SIGuardCallsForShortRead -Short @((& $s 4800)) -LastGood $lg -Percent 1).Count | Should -Be 1 -Because 'the limit is the check''s own setting'
        @(Get-SIGuardCallsForShortRead -Short @((& $s 0)) -LastGood @{} -Percent 30).Count | Should -Be 0 -Because 'no last good collection: nothing is kept, nothing to report as held'
        @(Get-SIGuardCallsForShortRead -Short @((& $s 0)) -LastGood @{ 'entra|device' = [pscustomobject]@{ Time = 'x'; Records = 19L } } -Percent 30 -MinRecords 20).Count | Should -Be 0 -Because 'a feed too small to judge'
    }
    It 'the anonymous report carries none of the note' {
        $ev = New-SIGuardEvent -GuardId 'collection.source.asset-drop' -Outcome held -HeldCount 2670 -Subject 'entra device' -ReportNote 'Entra ID devices: a short read of Entra ID (2200 of 4870), not a drop of assets; the last good data is kept.'
        $an = New-SIGuardTelemetryRecord -Event $ev -Trip (Get-SIGuardTripState -Previous $null -NowUtc $script:Now) -Context (Ctx 'anonymous')
        $an.PSObject.Properties['ActionText'] | Should -BeNullOrEmpty
        ($an | ConvertTo-Json -Depth 5) | Should -Not -Match 'Entra ID'
    }
}

Describe 'Which feeds the close reports as short (Get-SIRecordShortReads)' {
    It 'every feed with a count whose read is short of it beyond the tolerance -- also one the close saw no record of' {
        $c = New-SIRecordFeedClose -Engine 'endpoint'
        $c.Incomplete['entra|device'] = $true; $c.Incomplete['mde|device'] = $true; $c.Incomplete['eg|device'] = $true
        $c.Expected['entra|device'] = [pscustomobject]@{ Count = 4870L; Read = 2200L; Source = 'Entra ID' }
        $c.Expected['eg|device'] = [pscustomobject]@{ Count = 3000L; Read = 2995L; Source = 'Exposure Management' }    # within: not complete for another reason
        $c.Expected['eg|computer_account'] = [pscustomobject]@{ Count = 100L; Read = 50L; Source = 'Exposure Management' } # short, but its feed is not in Incomplete
        $s = @(Get-SIRecordShortReads -Close $c)
        @($s | ForEach-Object { $_.Feed }) | Should -Be @('eg|computer_account', 'entra|device') -Because 'mde has no count of its own and eg device was read whole; a short read that wrote no record is listed all the same (review round 2)'
        ($s[1].Read, $s[1].Count, $s[1].Source) | Should -Be @(2200, 4870, 'Entra ID')
    }
    It 'NEGATIVE: one of several processes publishing the same collection does not report it (its starter''s close does)' {
        $c = New-SIRecordFeedClose -Engine 'endpoint'
        $c.Incomplete['entra|device'] = $true
        $c.Expected['entra|device'] = [pscustomobject]@{ Count = 4870L; Read = 2200L; Source = 'Entra ID' }
        $c | Add-Member -NotePropertyName Judge -NotePropertyValue $false
        Mock Invoke-SIGuardCalls { throw 'must not be called' }
        { Send-SIRecordShortReadEvents -Close $c -Invoke (script:Seam) -CollectionTime $script:Now } | Should -Not -Throw
        Should -Invoke Invoke-SIGuardCalls -Times 0 -Exactly
    }
}

Describe 'The asset-drop check keeps the customer''s choice; the count only names the source' {
    BeforeEach { Mock Send-SIRecordFeedDropEvents { } }

    It 'confirm (the default): 2,200 now against 4,868 is HELD as today, whatever the source counts -- the count is named in the words' {
        $close = script:EntraClose @('e1', 'e2')
        $close.Expected['entra|device'] = [pscustomobject]@{ Count = 2205L; Read = 2203L; Source = 'Entra ID' }
        $r = Complete-SIRecordFeeds -Close $close -Invoke (script:Seam @((DropRow 2200 4868 'good'))) -CollectionTime $script:Now 6>$null
        ($r.Drops[0].Action, $r.Drops[0].Event, $r.Drops[0].Confirmed) | Should -Be @('hold', $true, $false) -Because 'a count proves no asset gone: it never takes a drop at once'
        $r.Drops[0].Text | Should -Match '^Entra ID devices: 2200 now, 4868 last time \(-54\.8 %\); Entra ID itself counts 2205 -- fewer assets recorded than read \(2200 of 2203\)\. SecurityInsight keeps the last good data'
        $c = @($script:Calls | Where-Object { $_.Params.ContainsKey('k') })[0]
        @(JItems $c.Params.f)[0].State | Should -Be 'drop' -Because 'the state the confirm round knows -- no new state'
    }
    It 'the next run at the same level is confirmed as today (one run later)' {
        $close = script:EntraClose @('e1')
        $close.Expected['entra|device'] = [pscustomobject]@{ Count = 2205L; Read = 2203L; Source = 'Entra ID' }
        $r = Complete-SIRecordFeeds -Close $close -Invoke (script:Seam @((DropRow 2201 2200 'drop'), (DropRow 2201 4868 'good'))) -CollectionTime $script:Now 6>$null
        ($r.Drops[0].Action, $r.Drops[0].Confirmed) | Should -Be @('accept', $true)
    }
    It 'accept: taken at once as today, the source counting MORE than were read changes nothing; the event holds nothing' {
        $saved = $global:SI_Pro_SourceDropout_AssetDropAction
        try {
            $global:SI_Pro_SourceDropout_AssetDropAction = 'accept'
            $close = script:EntraClose @('e1')
            $close.Expected['entra|device'] = [pscustomobject]@{ Count = 9000L; Read = 8995L; Source = 'Entra ID' }
            $r = Complete-SIRecordFeeds -Close $close -Invoke (script:Seam @((DropRow 2200 4868 'good'))) -CollectionTime $script:Now 6>$null
        } finally { $global:SI_Pro_SourceDropout_AssetDropAction = $saved }
        $r.Drops[0].Action | Should -Be 'accept'
        $call = @(Get-SIGuardCallsForRecordDrop -Drops @($r.Drops))[0]
        ($call.Outcome, $call.HeldCount) | Should -Be @('warning', 0)
        $call.ReportNote | Should -Be 'Entra ID devices: 2200 now, 4868 last time; Entra ID itself counts 9000 -- fewer assets recorded than read (2200 of 8995).'
    }
    It 'no count: the words and the decision are exactly today''s; the note says the source gives none' {
        $close = script:EntraClose @('e1', 'e2')
        $r = Complete-SIRecordFeeds -Close $close -Invoke (script:Seam @((DropRow 2200 4868 'good'))) -CollectionTime $script:Now 6>$null
        $r.Drops[0].Text | Should -Be 'Entra ID devices: 2200 now, 4868 last time (-54.8 %). SecurityInsight keeps the last good data for the missing ones until the next complete read shows the same level'
        (@(Get-SIGuardCallsForRecordDrop -Drops @($r.Drops))[0]).ReportNote | Should -Be 'Entra ID devices: 2200 now, 4868 last time (the source gives no count of its own).'
    }
}
