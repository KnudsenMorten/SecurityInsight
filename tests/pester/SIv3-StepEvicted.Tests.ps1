#Requires -Version 5.1
<#
    3.1.97 -- AZURE STOPPED A STEP'S CONTAINER WHILE IT RAN (live 2026-12-16, 01:04-05:24Z at five installs): Container Apps
    evicted the replica ("Pod - <replica> has a failed container ... reason: Evicted By Legion", then BackoffLimitExceeded and
    PodDeletion). The ARM execution only says Failed, the engine had recorded its start and wrote no run log (it was killed), so
    the pipeline reported the step as si-flow-1208 "step-unclassified" -- a ticket for SecurityInsight -- and never started it
    again. Kept true here:
      * the platform's events of THIS execution's replica say it (Get-SIJobFlowContainerStartQuery Evicted / PodEndAt,
        Read-SIJobFlowEvictionRows): evicted, settled "not evicted", or "not known yet";
      * an evicted step that is safe to run again (it collects, correlates or runs on what is stored -- the data sync carries
        on from what it finished and publishes nothing half) is started again ONCE in the run; evicted again, or a step that
        writes to the customer's systems / a ticket / a mail, it ends class platform-evicted, code si-flow-1223, never
        step-unclassified;
      * "not known yet" holds the step (it neither fails nor starts again) until the events arrive, at most StartDecideMaxMinutes;
      * a failure the step's own log names, or settled "not evicted", is judged as before.
    Offline: fake ARM, fake clock, fake platform events. PS 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-JobFlow.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-UplinkCauses.ps1'))
    $script:Map = Get-SIJobFlowMap
    $script:Catalogue = @(Get-Content -Raw (Join-Path $script:SIRoot 'data-model\errors.locked.json') | ConvertFrom-Json)
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-12-16T01:00:00', 'Utc')

    # a fake ARM: each start of a job takes the next scripted status of that job (default Succeeded)
    function script:New-EvictArm([hashtable]$Outcomes = @{}) {
        $script:Arm = @{ Outcomes = $Outcomes; Starts = (New-Object System.Collections.Generic.List[string]); Exec = @{}; N = @{} }
        {
            param($Method, $Path, $Body)
            if ($Method -eq 'POST' -and $Path -match '/jobs/caj-si-([a-z0-9\-]+)/start$') {
                $k = $Matches[1]; $i = 0; if ($script:Arm.N.ContainsKey($k)) { $i = $script:Arm.N[$k] }; $script:Arm.N[$k] = $i + 1
                $name = 'caj-si-{0}-e{1}' -f $k, ($i + 1); $script:Arm.Starts.Add($k)
                $list = @(); if ($script:Arm.Outcomes.ContainsKey($k)) { $list = @($script:Arm.Outcomes[$k]) }
                $script:Arm.Exec[$name] = $(if ($i -lt $list.Count) { $list[$i] } else { 'Succeeded' })
                return [pscustomobject]@{ name = $name }
            }
            if ($Method -eq 'GET' -and $Path -match '/executions/([a-z0-9\-]+)$') { return [pscustomobject]@{ properties = [pscustomobject]@{ status = $script:Arm.Exec[$Matches[1]] } } }
            throw "unexpected ARM call $Method $Path"
        }
    }
    # the platform's events per execution: $true evicted, $false not, 'pending' not known yet, 'pending-then-evicted' the
    # first probe not known, later ones evicted. The engine always recorded its start (it ran), no run log (it was killed).
    function script:New-EvictEvidence([hashtable]$Evicted = @{}) {
        $script:Ev = @{ Evicted = $Evicted; Probes = (New-Object System.Collections.Generic.List[object]) }
        {
            param($Job, $Execution, $StartedUtc, $EndedUtc)
            $script:Ev.Probes.Add([pscustomobject]@{ Execution = $Execution; At = $script:Clock })
            $e = $null; if ($script:Ev.Evicted.ContainsKey($Execution)) { $e = $script:Ev.Evicted[$Execution] }
            $n = @($script:Ev.Probes | Where-Object { $_.Execution -eq $Execution }).Count
            $hit = $null; $pend = $false
            switch ($e) {
                'pending' { $pend = $true }
                'pending-then-evicted' { if ($n -le 1) { $pend = $true } else { $hit = $true } }
                default { $hit = $e }
            }
            [pscustomobject]@{ HasStartRecord = $true; HasTranscript = $false; HasContainerStarted = $true; ContainerStartPending = $false; HasEviction = $hit; EvictionPending = $pend }
        }
    }
    function script:Invoke-EvictFlow([string[]]$Jobs, $Arm, $Evidence, [int]$Retries = 1) {
        $script:Clock = $script:T0; $script:Logs = New-Object System.Collections.Generic.List[string]
        $d = New-SIDefaultJobFlow -Installed $Jobs -Map $script:Map
        foreach ($s in @($d.Steps)) { $s.Enabled = $true }
        $p = @{ Definition = $d; Seams = (New-SIJobFlowArmSeams -SubscriptionId 'sub' -ResourceGroup 'rg' -Arm $Arm); Save = { param($s) }
                Now = { $script:Clock }; Sleep = { param($s) $script:Clock = $script:Clock.AddSeconds($s) }; Log = { param($l, $m) $script:Logs.Add("$l $m") }
                Map = $script:Map; PollSeconds = 30; Previous = $null; Force = $true; StartRetries = $Retries; StartEvidence = $Evidence }
        Invoke-SIJobFlow @p
    }
    function script:Get-Step($State, [string]$Job) { @($State.Steps | Where-Object { $_.Job -eq $Job })[0] }
}

Describe 'the platform''s events: evicted, not evicted, not known yet (pure)' -Tag 'none' {
    BeforeAll { $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-16T02:20:00', 'Utc') }
    It 'the query asks for this execution''s eviction and its own pod''s end' {
        $q = Get-SIJobFlowContainerStartQuery -Execution 'caj-si-asset-datasync-124qyki' -StartedUtc $script:T0 -EndedUtc $script:T0.AddHours(5)
        $q | Should -Match "Evicted = countif\(ReplicaName startswith 'caj-si-asset-datasync-124qyki-' and \(Reason startswith 'Evicted' or Log has 'reason: Evicted'\)\)"
        $q | Should -Match "PodEndAt = maxif\(TimeGenerated, Reason == 'PodDeletion' and ReplicaName startswith 'caj-si-asset-datasync-124qyki-'\)"
        $q | Should -Match 'Started = countif' -Because 'the start question is unchanged'
    }
    It 'the live answer (one eviction event of the replica): evicted' {
        $r = Read-SIJobFlowEvictionRows -Rows @([pscustomobject]@{ Scheduled = 1; Started = 1; Evicted = 1; PodEndAt = '2026-12-16T02:12:42Z' }) -NowUtc $script:Now
        $r.Evicted | Should -BeTrue; $r.Pending | Should -BeFalse
    }
    It 'its pod''s end arrived without one, old enough: settled not evicted; too young or not there yet: not known yet' {
        (Read-SIJobFlowEvictionRows -Rows @([pscustomobject]@{ Scheduled = 1; Evicted = 0; PodEndAt = '2026-12-16T02:12:42Z' }) -NowUtc $script:Now).Evicted | Should -BeFalse
        $y = Read-SIJobFlowEvictionRows -Rows @([pscustomobject]@{ Scheduled = 1; Evicted = 0; PodEndAt = '2026-12-16T02:19:30Z' }) -NowUtc $script:Now
        $y.Evicted | Should -BeNullOrEmpty; $y.Pending | Should -BeTrue
        $n = Read-SIJobFlowEvictionRows -Rows @([pscustomobject]@{ Scheduled = 1; Evicted = 0; PodEndAt = $null }) -NowUtc $script:Now
        $n.Evicted | Should -BeNullOrEmpty; $n.Pending | Should -BeTrue
    }
    It 'no event of the execution, no answer, an answer of an older query: not told, nothing to wait for' {
        foreach ($rows in @(@(), @($null), @([pscustomobject]@{ Scheduled = 0; Evicted = 0; PodEndAt = $null }), @([pscustomobject]@{ Scheduled = 1; Started = 1 }))) {
            $x = Read-SIJobFlowEvictionRows -Rows $rows -NowUtc $script:Now
            $x.Evicted | Should -BeNullOrEmpty; $x.Pending | Should -BeFalse
        }
    }
    It 'the probe passes them on from the platform''s events' {
        $ev = New-SIJobFlowStartEvidence -Query { param($k) if ($k -match 'ContainerAppSystemLogs') { [pscustomobject]@{ Scheduled = 1; Started = 1; OwnEnd = 1; JobEnd = 1; EndAt = '2026-12-16T02:12:42Z'; Ended = 1; Evicted = 1; PodEndAt = '2026-12-16T02:12:42Z' } } else { [pscustomobject]@{ Mine = 1; Stamped = 5 } } } -ListBlobs { param($p) @() }
        $p = $ev.Probe('asset-datasync', 'caj-si-asset-datasync-124qyki', $script:T0, $script:T0.AddHours(5), $script:Now)
        $p.HasEviction | Should -BeTrue; $p.EvictionPending | Should -BeFalse
        $p.HasContainerStarted | Should -BeTrue
    }
}

Describe 'an evicted step in a run' {
    It 'the data sync evicted once: started again ONCE, carries on, the run goes on' {
        $arm = New-EvictArm @{ 'asset-datasync' = @('Failed', 'Succeeded') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-datasync') $arm (New-EvictEvidence @{ 'caj-si-asset-datasync-e1' = $true })
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-datasync' }).Count | Should -Be 2
        $st = Get-Step $s 'asset-datasync'
        $st.State | Should -Be 'Success'
        $st.Attempts | Should -Be 2
        $st.RetryReason | Should -Match "Azure stopped the step's container while it ran.*started again once in this run.*caj-si-asset-datasync-e1"
        @($script:Logs | Where-Object { $_ -match "^WARN step \d+ asset-datasync: Azure stopped the step's container while it ran" }).Count | Should -Be 1
    }
    It 'evicted again after the one start again: platform-evicted, si-flow-1223 -- never step-unclassified' {
        $arm = New-EvictArm @{ 'asset-datasync' = @('Failed', 'Failed') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-datasync') $arm (New-EvictEvidence @{ 'caj-si-asset-datasync-e1' = $true; 'caj-si-asset-datasync-e2' = $true })
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-datasync' }).Count | Should -Be 2 -Because 'once, never a third start'
        $st = Get-Step $s 'asset-datasync'
        $st.State | Should -Be 'Failed'; $st.ErrorClass | Should -Be 'evicted'
        $st.Error | Should -Match 'also after it was started again once in this run'
        $f = Get-SIJobFlowStepFailure -Step $st
        $f.ErrorClass | Should -Be 'platform-evicted'; $f.Code | Should -Be 'si-flow-1223'
        $c = Get-SIJobFlowStepCode -Step $st -Catalogue $script:Catalogue
        $c.Code | Should -Be 'si-flow-1223'; $c.Class | Should -Be 'platform-5xx'
    }
    It 'a step that writes to the customer''s systems (the CMDB connector) is never started a second time: evicted, not safe' {
        $arm = New-EvictArm @{ 'asset-cmdb' = @('Failed') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-cmdb') $arm (New-EvictEvidence @{ 'caj-si-asset-cmdb-e1' = $true })
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-cmdb' }).Count | Should -Be 1
        $st = Get-Step $s 'asset-cmdb'
        $st.ErrorClass | Should -Be 'evicted'
        $st.Error | Should -Match 'not started again in this run, because it writes to your systems, a ticket or a mail'
        (Get-SIJobFlowStepFailure -Step $st).Code | Should -Be 'si-flow-1223'
    }
    It 'no retries set (SI_FLOW_START_RETRIES = 0): not started again, and it says so' {
        $arm = New-EvictArm @{ 'asset-datasync' = @('Failed') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-datasync') $arm (New-EvictEvidence @{ 'caj-si-asset-datasync-e1' = $true }) -Retries 0
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-datasync' }).Count | Should -Be 1
        (Get-Step $s 'asset-datasync').Error | Should -Match 'no retries are set'
    }
    It 'not known yet: HELD (neither failed nor started again) until the events arrive, then started again' {
        $arm = New-EvictArm @{ 'asset-datasync' = @('Failed', 'Succeeded') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-datasync') $arm (New-EvictEvidence @{ 'caj-si-asset-datasync-e1' = 'pending-then-evicted' })
        @($script:Ev.Probes | Where-Object { $_.Execution -eq 'caj-si-asset-datasync-e1' }).Count | Should -BeGreaterOrEqual 2
        @($script:Logs | Where-Object { $_ -match 'whether Azure stopped its container is not known yet' }).Count | Should -Be 1 -Because 'said once, not at every look'
        @($script:Logs | Where-Object { $_ -match 'asset-datasync: failed' }) | Should -BeNullOrEmpty -Because 'a held step is not failed meanwhile'
        (Get-Step $s 'asset-datasync').State | Should -Be 'Success'
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-datasync' }).Count | Should -Be 2
    }
    It 'never told: decided on what it has after StartDecideMaxMinutes -- as before, not started again' {
        $arm = New-EvictArm @{ 'asset-datasync' = @('Failed') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-datasync') $arm (New-EvictEvidence @{ 'caj-si-asset-datasync-e1' = 'pending' })
        $st = Get-Step $s 'asset-datasync'
        $st.State | Should -Be 'Failed'; $st.ErrorClass | Should -Be 'job-failed'
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-datasync' }).Count | Should -Be 1
        $held = @($script:Ev.Probes | Where-Object { $_.Execution -eq 'caj-si-asset-datasync-e1' })
        ($held[-1].At - $held[0].At).TotalMinutes | Should -BeLessOrEqual ($script:SIJobFlow.StartDecideMaxMinutes + 5)
    }
    It 'settled not evicted: judged as before -- failed, not started again, step-unclassified' {
        $arm = New-EvictArm @{ 'asset-datasync' = @('Failed') }
        $s = Invoke-EvictFlow @('endpoint', 'asset-datasync') $arm (New-EvictEvidence @{ 'caj-si-asset-datasync-e1' = $false })
        $st = Get-Step $s 'asset-datasync'
        $st.ErrorClass | Should -Be 'job-failed'
        @($script:Arm.Starts | Where-Object { $_ -eq 'asset-datasync' }).Count | Should -Be 1
        (Get-SIJobFlowStepFailure -Step $st).Code | Should -Be 'si-flow-1208'
    }
}

Describe 'the words and the code' {
    It 'every sentence is the one the classifier knows; the run fault code is si-flow-1223' {
        foreach ($k in 'retried', 'gave-up', 'not-safe', 'no-retries') {
            $t = Get-SIJobFlowEvictedText -Kind $k -Execution 'caj-si-asset-datasync-e1'
            Get-SIErrorClass -Message $t | Should -Be 'platform-evicted'
            Resolve-SIRunFaultCode -Text $t | Should -Be 'si-flow-1223'
            $t | Should -Not -Match '(?i)Legion|evict|replica|pod\b'
        }
        @(Get-SIErrorClasses) | Should -Contain 'platform-evicted'
    }
    It 'the catalogue: Azure''s, no ticket, plain words, in both copies' {
        $e = @($script:Catalogue | Where-Object code -eq 'si-flow-1223')
        $e.Count | Should -Be 1
        $e[0].causeClass | Should -Be 'platform-5xx'; $e[0].opensTicket | Should -BeFalse; $e[0].whoActs | Should -Be 'nobody'
        $e[0].customerText | Should -Not -Match '(?i)\b(step-unclassified|job-failed|evicted|Legion|FailureCode|Invardia|caj-si|ErrorClass|causeClass)\b'
        (Get-FileHash (Join-Path $script:SIRoot 'data-model\errors.locked.json')).Hash | Should -Be (Get-FileHash (Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json')).Hash
    }
}
