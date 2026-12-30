#Requires -Version 5.1
<#
    DEFENDER FOR CLOUD'S ASSESSMENTS READ FOR SEVERAL SUBSCRIPTIONS AT A TIME (SI_AzureReadLanes;
    engine/asset-profiling/discovery/SI-AzureReadLanes.ps1). OFFLINE: the lanes ask a made-up Azure. What stays true:
      * the answer is the one of reading the subscriptions one after the other: the same rows in the same order, the same
        failed subscriptions with the same words, the same "not used" ones;
      * Azure asks to slow down (429 / 503): one request at a time, none before the time it named, then up again step by step;
      * a subscription that could not be read makes the read NOT complete; a lane that ends early leaves nothing out unsaid;
      * the way back: 1 / off, a caller's own page block, a support session, a host's own tokens = one after the other.
#>

BeforeDiscovery { $script:Pwsh7 = $PSVersionTable.PSVersion.Major -ge 7 }

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1')
    . (Join-Path $script:SIRoot 'engine\asset-profiling\discovery\Invoke-SIArgPaged.ps1')
    . (Join-Path $script:SIRoot 'engine\asset-profiling\discovery\Get-SIMdcAssessmentSources.ps1')
    $script:Said = New-Object System.Collections.Generic.List[string]
    function Write-SIReadProgress { param([string]$Text) $script:Said.Add($Text) }
    $script:LanesWas = $global:SI_AzureReadLanes

    # the made-up Azure, shared by every lane and the main thread: @{ Pages: uri -> JSON; Error: uri -> text; Slow: uri -> how
    # many 429 answers first; Wait; Delay: ms per page; Log: uri + start + end; Now / Most: requests at one moment }
    function script:New-FakeAzure {
        $f = [hashtable]::Synchronized(@{ Pages = [hashtable]::Synchronized(@{}); Error = [hashtable]::Synchronized(@{}); Slow = [hashtable]::Synchronized(@{}); Wait = 1; Delay = 20
                Log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)); Now = 0; Most = 0 })
        [AppDomain]::CurrentDomain.SetData('SIFakeAzure', $f)
        $f
    }
    $script:Fetch = @'
param([string]$Uri, [scriptblock]$OnRetry)
$f = [AppDomain]::CurrentDomain.GetData('SIFakeAzure')
[System.Threading.Monitor]::Enter($f.SyncRoot)
try { $f.Now = [int]$f.Now + 1; if ([int]$f.Now -gt [int]$f.Most) { $f.Most = [int]$f.Now } } finally { [System.Threading.Monitor]::Exit($f.SyncRoot) }
$t0 = [datetime]::UtcNow
try {
    while ($f.Slow.ContainsKey($Uri) -and ([int]$f.Slow[$Uri] -gt 0)) {
        $f.Slow[$Uri] = [int]$f.Slow[$Uri] - 1
        if ($OnRetry) { & $OnRetry 429 $f.Wait 1 4 'Defender for Cloud assessments API' }
        [void]$f.Log.Add(@{ Uri = $Uri; Kind = 'slow'; At = [datetime]::UtcNow })
        Start-Sleep -Seconds $f.Wait
    }
    Start-Sleep -Milliseconds $f.Delay
    if ($f.Error.ContainsKey($Uri)) { throw [string]$f.Error[$Uri] }
    if ($f.Pages.ContainsKey($Uri)) { return ([string]$f.Pages[$Uri] | ConvertFrom-Json) }
    return ('{"value":[]}' | ConvertFrom-Json)
} finally {
    [System.Threading.Monitor]::Enter($f.SyncRoot)
    try { $f.Now = [int]$f.Now - 1 } finally { [System.Threading.Monitor]::Exit($f.SyncRoot) }
    [void]$f.Log.Add(@{ Uri = $Uri; Kind = 'page'; At = $t0; End = [datetime]::UtcNow })
}
'@
    # the same Azure for the reads one after the other
    $script:Serial = { param([string]$Uri) & ([scriptblock]::Create($script:Fetch)) $Uri $null }
    function script:AUri([string]$Sub) { 'https://management.azure.com/subscriptions/{0}/providers/Microsoft.Security/assessments?api-version=2021-06-01' -f $Sub }
    function script:APage([string]$Sub, [int]$From, [int]$Count, [string]$Next = '') {
        $v = @(for ($i = $From; $i -lt ($From + $Count); $i++) {
                $res = "/subscriptions/$Sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm$i"
                @{ id = "$res/providers/Microsoft.Security/assessments/k$i"; name = "k$i"; properties = @{ resourceDetails = @{ Source = 'Azure'; Id = $res }; displayName = "a $i"; status = @{ code = 'Unhealthy'; firstEvaluationDate = '2026-01-05T00:00:00Z'; statusChangeDate = '2026-10-22T08:00:00Z' }; metadata = @{ severity = 'High' } } } })
        $o = @{ value = $v }; if ($Next) { $o['nextLink'] = $Next }
        ConvertTo-Json -InputObject $o -Depth 8 -Compress
    }
    function script:Fill($F, [int]$Subs, [int]$Pages = 1) {
        for ($s = 1; $s -le $Subs; $s++) {
            $u = AUri "s$s"
            for ($p = 1; $p -le $Pages; $p++) {
                $n = ''; if ($p -lt $Pages) { $n = (AUri "s$s") + "&page=$($p + 1)" }
                $F.Pages[$u] = APage "s$s" ($p * 10) (1 + ($s % 3)) $n
                $u = $n
            }
        }
        @(1..$Subs | ForEach-Object { "s$_" })
    }
    function script:AnswerText($R) {
        ConvertTo-Json -Depth 6 -Compress -InputObject ([ordered]@{ Rows = @($R.Rows); Complete = $R.Complete; Failed = @($R.Failed.Keys | ForEach-Object { "$_=$($R.Failed[$_])" }); Per = @($R.PerSubscription.Keys | Sort-Object | ForEach-Object { "$_=$($R.PerSubscription[$_])" }); Error = $R.Error; NotUsed = @($R.NotUsed); Subs = @($R.Subscriptions) })
    }
}
AfterAll { $global:SI_AzureReadLanes = $script:LanesWas; [AppDomain]::CurrentDomain.SetData('SIFakeAzure', $null) }

Describe 'how many subscriptions are read at a time' -Tag 'none' {
    It 'four when nothing is set, never more than there are; 1, off, few subscriptions and Windows PowerShell = one' {
        Get-SIAzureReadLanes -Items 50 -Setting $null -PsMajor 7 | Should -Be 4
        Get-SIAzureReadLanes -Items 50 -Setting 8 -PsMajor 7 | Should -Be 8
        Get-SIAzureReadLanes -Items 5 -Setting '8' -PsMajor 7 | Should -Be 5
        foreach ($x in 1, '1', 0, 'off', $false) { Get-SIAzureReadLanes -Items 50 -Setting $x -PsMajor 7 | Should -Be 1 }
        Get-SIAzureReadLanes -Items 3 -Setting $null -PsMajor 7 | Should -Be 1
        Get-SIAzureReadLanes -Items 50 -Setting $null -PsMajor 5 | Should -Be 1
    }
    It 'one in a support session and where the host hands out the tokens' {
        Mock Test-SISupportRequestRoute { $false }
        $was = @{}; foreach ($n in 'SI_TokenProvider', 'SI_InstallTokenProvider') { $was[$n] = Get-Variable -Scope Global -Name $n -ValueOnly -ErrorAction Ignore; Set-Variable -Scope Global -Name $n -Value $null }
        try {
            Test-SIAzureReadLanesAllowed | Should -BeTrue
            $global:SI_TokenProvider = { 'x' }; Test-SIAzureReadLanesAllowed | Should -BeFalse; $global:SI_TokenProvider = $null
            $global:SI_InstallTokenProvider = { 'x' }; Test-SIAzureReadLanesAllowed | Should -BeFalse; $global:SI_InstallTokenProvider = $null
            Mock Test-SISupportRequestRoute { $true }
            Test-SIAzureReadLanesAllowed | Should -BeFalse
        } finally { foreach ($n in $was.Keys) { Set-Variable -Scope Global -Name $n -Value $was[$n] } }
    }
    It 'the setting is in the catalog and the reference file' {
        $cat = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\settings.catalog.locked.json')) | ConvertFrom-Json
        $s = @($cat.settings | Where-Object { $_.name -eq 'SI_AzureReadLanes' })
        ($s.Count, $s[0].type, $s[0].min, $s[0].group) | Should -Be @(1, 'int', 1, 'Collection scope & limits')
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\SecurityInsight.custom.sample.reference.ps1')) | Should -Match '# \$global:SI_AzureReadLanes = 4'
    }
}

Describe 'the gate: as fast as Azure lets us' {
    It 'lets as many through as allowed; one after "slow down"; one more after every ten good pages, never above the setting' {
        $g = New-SIAzureReadGate -Max 3
        1..3 | ForEach-Object { $null = Enter-SIAzureReadGate -Gate $g }
        ($g.InFlight, $g.Peak) | Should -Be @(3, 3)
        1..3 | ForEach-Object { Exit-SIAzureReadGate -Gate $g -Clean $true }
        Set-SIAzureReadGateSlow -Gate $g -WaitSeconds 0
        ($g.Allowed, $g.Slowed) | Should -Be @(1, 1)
        $seen = @(1..25 | ForEach-Object { $null = Enter-SIAzureReadGate -Gate $g; Exit-SIAzureReadGate -Gate $g -Clean $true; $g.Allowed })
        ($seen[8], $seen[9], $seen[18], $seen[19], $seen[24]) | Should -Be @(1, 2, 2, 3, 3)
        # a page that failed or was slowed is no good page
        Set-SIAzureReadGateSlow -Gate $g
        1..12 | ForEach-Object { $null = Enter-SIAzureReadGate -Gate $g; Exit-SIAzureReadGate -Gate $g -Clean $false }
        $g.Allowed | Should -Be 1
    }
    It 'sends nothing before the time Azure named has passed; a shorter wait never shortens a longer one' {
        $g = New-SIAzureReadGate -Max 2
        Set-SIAzureReadGateSlow -Gate $g -WaitSeconds 1.5; Set-SIAzureReadGateSlow -Gate $g -WaitSeconds 0
        (Enter-SIAzureReadGate -Gate $g) | Should -BeGreaterOrEqual 1.4
    }
    It 'a stop ends the waiting' {
        $g = New-SIAzureReadGate -Max 1; $null = Enter-SIAzureReadGate -Gate $g
        $c = New-Object System.Threading.CancellationTokenSource; $c.Cancel()
        { Enter-SIAzureReadGate -Gate $g -Cancel $c } | Should -Throw '*stopped*'
    }
    It 'waiting for its turn is not part of a subscription''s own time' {
        $g = { param($Uri) Start-Sleep -Milliseconds 120; [pscustomobject]@{ value = @([pscustomobject]@{ id = $Uri }); nextLink = $(if ($Uri -eq 'https://management.azure.com/a') { 'https://management.azure.com/b' } else { $null }) } }
        { Read-SIMdcArmPages -Uri 'https://management.azure.com/a' -Get $g -TimeoutMinutes 0.0005 } | Should -Throw
        @((Read-SIMdcArmPages -Uri 'https://management.azure.com/a' -Get $g -TimeoutMinutes 0.0005 -PausedSeconds { 60 }).Items).Count | Should -Be 2
    }
}

Describe 'several at a time gives the answer of one after the other' -Skip:(-not $script:Pwsh7) {
    BeforeEach { $script:Said.Clear(); $global:SI_AzureReadLanes = 4; $script:F = New-FakeAzure }
    It 'the same rows in the same order, over several pages, with more than one request at a time' {
        $subs = Fill $script:F 12 3
        $one = Read-SIMdcArmAssessments -SubscriptionIds $subs -Get $script:Serial
        $script:F.Most | Should -Be 1
        $script:F.Delay = 100
        $four = Read-SIMdcArmAssessments -SubscriptionIds $subs -LaneFetch $script:Fetch
        $one.Complete | Should -BeTrue
        @($one.Rows).Count | Should -BeGreaterThan 40
        (AnswerText $four) | Should -Be (AnswerText $one)
        $script:F.Most | Should -BeGreaterThan 1
        $script:F.Most | Should -BeLessOrEqual 4
        ($script:Said -join "`n") | Should -Match 'Defender for Cloud assessments: 12 of 12 subscription\(s\) read in \d+ s, up to [2-4] at a time; the longest: s\d+'
    }
    It 'a subscription that cannot be read, and one that does not use Defender for Cloud: the same words, never complete' {
        $subs = Fill $script:F 8
        $script:F.Error[(AUri 's3')] = 'Defender for Cloud assessments API failed. HTTP Status: 500 (InternalServerError) Response: {}'
        $script:F.Error[(AUri 's6')] = 'Defender for Cloud assessments API failed. HTTP Status: 409 (Conflict) Response: {"error":{"code":"MissingSubscriptionRegistration","message":"The subscription is not registered to use namespace ''Microsoft.Security''."}}'
        $one = Read-SIMdcArmAssessments -SubscriptionIds $subs -Get $script:Serial
        $four = Read-SIMdcArmAssessments -SubscriptionIds $subs -LaneFetch $script:Fetch
        $four.Complete | Should -BeFalse -Because 'a part that was not read is never "nothing there"'
        @($four.Failed.Keys) | Should -Be @('s3')
        @($four.NotUsed) | Should -Be @('s6')
        (AnswerText $four) | Should -Be (AnswerText $one)
    }
    It 'Azure asks to slow down: one at a time from then on, nothing before the time it named, and the answer is whole' {
        $subs = Fill $script:F 12
        $script:F.Slow[(AUri 's2')] = 1; $script:F.Wait = 2
        $four = Read-SIMdcArmAssessments -SubscriptionIds $subs -LaneFetch $script:Fetch
        $four.Complete | Should -BeTrue
        @($four.PerSubscription.Keys).Count | Should -Be 12
        $slow = @($script:F.Log | Where-Object { $_.Kind -eq 'slow' })[0].At
        $after = @($script:F.Log | Where-Object { ($_.Kind -eq 'page') -and ($_.At -gt $slow.AddMilliseconds(200)) } | Sort-Object { $_.At })
        $after.Count | Should -BeGreaterThan 3
        ($after[0].At - $slow).TotalSeconds | Should -BeGreaterOrEqual 1.8 -Because 'no other subscription is asked for in the time Azure named'
        for ($i = 1; $i -lt [Math]::Min(8, $after.Count); $i++) { $after[$i].At | Should -BeGreaterOrEqual $after[$i - 1].End -Because 'one request at a time' }
        ($script:Said -join "`n") | Should -Match 'Azure asked to slow down 1 time\(s\)'
        ($script:Said -join "`n") | Should -Match 'no answer \(HTTP 429\).*retry 1/3 in 2s' -Because 'what a lane says is said by the run'
    }
    It 'lanes that end before they read anything: said, and every subscription is read one after the other' {
        $subs = Fill $script:F 6
        $one = Read-SIMdcArmAssessments -SubscriptionIds $subs -Get $script:Serial
        Mock Get-SIAzureReadLaneText { 'param($S, $n) [void]$S.Errors.Add(''this lane could not start'')' }
        Mock Get-SIMdcArmGetDefault { $script:Serial }
        $r = Read-SIMdcArmAssessments -SubscriptionIds $subs -LaneFetch $script:Fetch
        (AnswerText $r) | Should -Be (AnswerText $one)
        ($script:Said -join "`n") | Should -Match '6 subscription\(s\) were not read side by side \(this lane could not start\)'
    }
    It 'the progress line while the lanes read' {
        $subs = Fill $script:F 8; $script:F.Delay = 700
        $null = Read-SIMdcArmAssessments -SubscriptionIds $subs -LaneFetch $script:Fetch -ProgressSeconds 0.5
        ($script:Said -join "`n") | Should -Match 'Defender for Cloud assessments: \d+ of 8 subscription\(s\) read \(\d+ assessment\(s\) so far'
    }
    It 'missing severities: the first list in order that knows a name wins, whichever came back first' {
        $rows = { @(1..3 | ForEach-Object { [pscustomobject]@{ ResourceId = "/r$_"; AssessmentKey = "n$_"; Severity = ''; SubscriptionId = "s$_" } }) }
        $subs = @(1..6 | ForEach-Object { "s$_" })
        foreach ($s in $subs) { $script:F.Pages[('https://management.azure.com/subscriptions/{0}/providers/Microsoft.Security/assessmentMetadata?api-version=2021-06-01' -f $s)] = '{"value":[{"name":"N1","properties":{"severity":"from ' + $s + '"}},{"name":"n2","properties":{"severity":"Low"}}]}' }
        $a = @(& $rows); $b = @(& $rows)
        $ea = Add-SIMdcMissingSeverity -Rows $a -SubscriptionIds $subs -Get $script:Serial
        $eb = Add-SIMdcMissingSeverity -Rows $b -SubscriptionIds $subs -LaneFetch $script:Fetch
        (ConvertTo-Json -InputObject $b -Compress) | Should -Be (ConvertTo-Json -InputObject $a -Compress)
        $eb | Should -Be $ea
    }
}

Describe 'the way back' {
    BeforeEach { $script:F = New-FakeAzure }
    It 'with <Value> and with a caller''s own page block no lane is started' -ForEach @(@{ Value = 1 }, @{ Value = 'off' }) {
        Mock Invoke-SIAzureReadLanes { throw 'no lane may be started' }
        Mock Get-SIMdcArmGetDefault { $script:Serial }
        Mock Test-SIAzureReadLanesAllowed { $true }
        $subs = Fill $script:F 6
        $global:SI_AzureReadLanes = $Value
        (Read-SIMdcArmAssessments -SubscriptionIds $subs).Complete | Should -BeTrue
        $global:SI_AzureReadLanes = 4
        (Read-SIMdcArmAssessments -SubscriptionIds $subs -Get $script:Serial).Complete | Should -BeTrue
        Should -Invoke Invoke-SIAzureReadLanes -Times 0 -Exactly
    }
}

Describe 'the Azure collection says where its time goes' {
    It 'one line with the seconds of every part, before the producer ends' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\asset-profiling\discovery\Get-DiscoveryFromAzureResources.ps1'))
        foreach ($p in 'the resources', 'Defender for Cloud assessments and exposure', 'Defender for Cloud summary', 'other clouds', 'management groups', 'backup, access, policy, changes and updates') { $t | Should -Match ([regex]::Escape("'$p'")) }
        $t.IndexOf('AzureResources: seconds per part') | Should -BeGreaterThan $t.IndexOf('Invoke-SIAzureContextCapture')
    }
}
