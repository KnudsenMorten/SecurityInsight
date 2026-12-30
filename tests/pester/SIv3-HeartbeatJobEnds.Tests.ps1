#Requires -Version 5.1
<#
    THE HEARTBEAT'S JobEnds (framework JOB-ENDS-1; Invardia's heartbeatstate.ts): how each of the install's own jobs ended, so a
    job that ends badly is seen, also when a good run follows. OFFLINE: every answer of Azure is made up, nothing is sent.

    What must hold:
      1  The switch: off on every ring until Invardia takes the field (server first), 'on' per install; in the resend-without list.
      2  Good, bad, neither: Succeeded; Failed / Degraded, or ended without success at the run limit or for memory; stopped by a
         person or an update, or still going.
      3  What is not known is null, never a number; a job whose newest runs are not known is left out.
      4  The reason: oom only when Azure says so about that run.
      5  Only our own jobs, by their fixed names; at most 40; exactly the agreed keys.
      6  The reads: few, never again after a 429, a failed one costs one job, the pages of the field Jobs are used again.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-30T09:07:00', [DateTimeKind]::Utc)
    $script:C = Get-SIHeartbeatFieldsContract
    $script:SavedSub = $global:SI_AzSubscriptionId; $script:SavedRg = $global:SI_Bootstrap_ResourceGroupName
    # one run: it ended -HoursAgo ago after -Minutes
    function script:Run([string]$Status, [double]$HoursAgo, [double]$Minutes = 10, [string]$Name = 'caj-si-endpoint-aaaaaaa', [string]$Said = '') {
        $end = $script:Now.AddHours(-$HoursAgo)
        $p = [ordered]@{ status = $Status; startTime = $end.AddMinutes(-$Minutes).ToString('o'); endTime = $(if ($Status -eq 'Running') { $null } else { $end.ToString('o') }) }
        if ($Said) { $p.detailedStatus = [pscustomobject]@{ replicas = @([pscustomobject]@{ name = 'r'; containers = @([pscustomobject]@{ name = 'c'; code = 137; status = 'Terminated'; additionalInformation = $Said }) }) } }
        [pscustomobject]@{ name = $Name; properties = [pscustomobject]$p }
    }
    function script:Ended([object[]]$Runs, [bool]$CutOff = $false, $Limit = 86400) { Get-SIHeartbeatJobEnd -Executions $Runs -CutOff $CutOff -LimitSeconds $Limit -NowUtc $script:Now }
    function script:ArmJob([string]$Name, [string]$Cron = '', [string]$Memory = '4Gi', [int]$Timeout = 86400) {
        $cfg = [ordered]@{ triggerType = $(if ($Cron) { 'Schedule' } else { 'Manual' }); replicaTimeout = $Timeout }
        if ($Cron) { $cfg.scheduleTriggerConfig = [pscustomobject]@{ cronExpression = $Cron } }
        [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ configuration = [pscustomobject]$cfg
                           template = [pscustomobject]@{ containers = @([pscustomobject]@{ resources = [pscustomobject]@{ cpu = 2; memory = $Memory } }) } } }
    }
    # Azure, played: -Runs job name -> its runs ('throw <text>' = the read fails with it); every address asked is kept
    function script:Play([object[]]$Jobs, [hashtable]$Runs = @{}, $PeakBytes = $null) {
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:PJobs = $Jobs; $script:PRuns = $Runs; $script:PPeak = $PeakBytes
        { param($Path)
          $script:Asked.Add([string]$Path)
          if ($Path -match '/jobs\?') { return [pscustomobject]@{ value = @($script:PJobs) } }
          if ($Path -match '/jobs/([^/]+)/executions\?') {
              $r = $script:PRuns[$Matches[1]]
              if ($r -is [string]) { throw ($r -replace '^throw ', '') }
              return [pscustomobject]@{ value = @($r | Where-Object { $null -ne $_ }) }
          }
          if ($Path -match '/metrics\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ timeseries = @([pscustomobject]@{ data = @([pscustomobject]@{ maximum = $null }, [pscustomobject]@{ maximum = $script:PPeak }) }) }) } }
          throw "unexpected address $Path" }
    }
    $script:OnlyEnds = @{}; foreach ($n in $script:C.Names) { $script:OnlyEnds[$n] = ($n -eq 'JobEnds') }
    function script:Tick([scriptblock]$Arm, [scriptblock]$Query, [hashtable]$Switch = $script:OnlyEnds) {
        $global:SI_AzSubscriptionId = '11111111-aaaa-4aaa-8aaa-111111111111'; $global:SI_Bootstrap_ResourceGroupName = 'rg-core'
        $global:SI_HeartbeatFieldProblemsSaid = $false
        $script:Said = New-Object System.Collections.Generic.List[string]
        $a = @{ Ring = 0; NowUtc = $script:Now; Switch = $Switch; Arm = $Arm; Installed = '3.1.0'; Log = { param($l) $script:Said.Add([string]$l) } }
        if ($Query) { $a.JobEndsQuery = $Query }
        New-SIHeartbeatFields @a
    }
}

AfterAll {
    $global:SI_AzSubscriptionId = $script:SavedSub; $global:SI_Bootstrap_ResourceGroupName = $script:SavedRg; $global:SI_HeartbeatFieldProblemsSaid = $null
}

Describe '1 the switch' -Tag 'none' {
    BeforeAll {
        # >>> the rings JobEnds goes on in 'auto' (ConfirmedRings.JobEnds) -- the ONE line to change with the switch
        $script:Rings = @(0, 1, 2, 3)
    }
    It 'JobEnds is a field; its confirmed rings are exactly the switch''s' {
        @($script:C.Names) | Should -Contain 'JobEnds'
        (@($script:C.ConfirmedRings['JobEnds']) -join ',') | Should -BeExactly (@($script:Rings) -join ',')
        @(Get-SIHeartbeatFieldDropOrder) | Should -Contain 'JobEnds'
        Get-SITelemetryOptionalFields | Should -Contain 'JobEnds' -Because 'a heartbeat refused with it goes again without it'
    }
    It 'auto follows the rings; per install on = on and off = off' {
        foreach ($r in 0..3) { (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'JobEnds' -Ring $r -Value $null -EnvValue $null -RingUnknownOn).On | Should -Be (@($script:Rings) -contains $r) }
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'JobEnds' -Ring 0 -Value $null -EnvValue 'on').On | Should -BeTrue
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'JobEnds' -Ring 0 -Value 'off' -EnvValue $null).On | Should -BeFalse
    }
}

Describe '2 and 3: how one job ended' -Tag 'none' {
    It 'a good job: no bad run, the newest good one' {
        $e = Ended @((Run 'Succeeded' 1), (Run 'Succeeded' 13), (Run 'Succeeded' 25))
        $e.Runs24h | Should -Be 2; $e.Bad24h | Should -Be 0; $e.BadInARow | Should -Be 0
        $e.LastBad | Should -BeNullOrEmpty; $e.LastGood.End | Should -Be $script:Now.AddHours(-1)
    }
    It 'a bad run followed by a good one is still counted' {
        $e = Ended @((Run 'Succeeded' 1), (Run 'Failed' 3), (Run 'Succeeded' 25))
        $e.Bad24h | Should -Be 1; $e.BadInARow | Should -Be 0; $e.LastBad.End | Should -Be $script:Now.AddHours(-3)
    }
    It 'three bad in a row, whatever order Azure lists them in' {
        $r = @((Run 'Succeeded' 30), (Run 'Failed' 9), (Run 'Failed' 1), (Run 'Degraded' 5))
        $e = End $r
        $e.BadInARow | Should -Be 3; $e.Bad24h | Should -Be 3; $e.LastBad.End | Should -Be $script:Now.AddHours(-1); $e.LastGood.End | Should -Be $script:Now.AddHours(-30)
    }
    It 'a run still going is neither good nor bad' {
        $e = Ended @((Run 'Running' 0), (Run 'Failed' 2), (Run 'Succeeded' 26))
        $e.Runs24h | Should -Be 1; $e.Bad24h | Should -Be 1; $e.BadInARow | Should -Be 1
        Ended @((Run 'Running' 0)) | Should -BeNullOrEmpty -Because 'no run of it ended: there is nothing to tell'
    }
    It 'a run a person or an update stopped is neither, and does not end a row of bad ones' {
        $e = Ended @((Run 'Stopped' 1), (Run 'Failed' 2), (Run 'Succeeded' 26))
        $e.Runs24h | Should -Be 2; $e.Bad24h | Should -Be 1; $e.BadInARow | Should -Be 1
        Ended @((Run 'Stopped' 1), (Run 'Stopped' 30)) | Should -BeNullOrEmpty
    }
    It 'stopped at its own run limit is bad, for the time' {
        $e = Ended -Runs @((Run 'Stopped' 1 60), (Run 'Succeeded' 26)) -Limit 3600
        $e.BadInARow | Should -Be 1; $e.LastBad.Reason | Should -Be 'time-limit'
        (Ended -Runs @((Run 'Failed' 1 60), (Run 'Succeeded' 26)) -Limit 3600).LastBad.Reason | Should -Be 'time-limit'
        (Ended -Runs @((Run 'Failed' 1 20), (Run 'Succeeded' 26)) -Limit 3600).LastBad.Reason | Should -Be ''
    }
    It 'a history shorter than 24 hours: both counts are null, the rest is known' {
        $e = Ended @((Run 'Failed' 1), (Run 'Succeeded' 5))
        $e.Runs24h | Should -BeNullOrEmpty; $e.Bad24h | Should -BeNullOrEmpty; $e.BadInARow | Should -Be 1
        $null -eq $e.Runs24h | Should -BeTrue -Because 'null, not 0'
    }
    It 'a list that was cut off: null inside the day, a number when it reaches past it; not newest first = left out' {
        $null -eq (Ended -Runs @((Run 'Succeeded' 1), (Run 'Succeeded' 2)) -CutOff $true).Runs24h | Should -BeTrue
        (Ended -Runs @((Run 'Succeeded' 1), (Run 'Succeeded' 25)) -CutOff $true).Runs24h | Should -Be 1
        Ended -Runs @((Run 'Succeeded' 25), (Run 'Succeeded' 1)) -CutOff $true | Should -BeNullOrEmpty -Because 'the newest run may be on a page that was not read'
    }
    It 'a run whose result Azure does not know: as the newest one the job is left out, further back only the bad count is null' {
        Ended @((Run 'Unknown' 1), (Run 'Succeeded' 26)) | Should -BeNullOrEmpty
        $e = Ended @((Run 'Succeeded' 1), (Run 'Unknown' 2), (Run 'Succeeded' 26))
        $e.Runs24h | Should -Be 2; $null -eq $e.Bad24h | Should -BeTrue
        (Ended @((Run 'Failed' 1), (Run 'Unknown' 2), (Run 'Failed' 3), (Run 'Succeeded' 26))).BadInARow | Should -Be 1 -Because 'only what is known is counted'
    }
}

Describe '4 the reason' -Tag 'none' {
    It 'killed for memory: only when Azure says so about the run; an exit code alone is not that' {
        (Ended @((Run 'Failed' 1 10 'x' 'OOMKilled'), (Run 'Succeeded' 26))).LastBad.Reason | Should -Be 'oom'
        (Ended @((Run 'Stopped' 1 10 'x' 'OOMKilled'), (Run 'Succeeded' 26))).BadInARow | Should -Be 1
        (Ended @((Run 'Failed' 1 10 'x' 'exit code 137'), (Run 'Succeeded' 26))).LastBad.Reason | Should -Be ''
    }
    It 'the run''s events: <Want>' -ForEach @(
        @{ Ev = @{ N = 9; Oom = 1; Deadline = 0; Image = 0; Started = 1 }; Want = 'oom' }
        @{ Ev = @{ N = 9; Oom = 0; Deadline = 1; Image = 0; Started = 1 }; Want = 'time-limit' }
        @{ Ev = @{ N = 4; Oom = 0; Deadline = 0; Image = 3; Started = 0 }; Want = 'image' }
        @{ Ev = @{ N = 9; Oom = 0; Deadline = 0; Image = 1; Started = 1 }; Want = 'failed' }
        @{ Ev = @{ N = 9; Oom = 0; Deadline = 0; Image = 0; Started = 1 }; Want = 'failed' }
        @{ Ev = $null; Want = 'unknown' }) {
        $run = [pscustomobject]@{ Name = 'x'; Start = $script:Now.AddHours(-2); End = $script:Now.AddHours(-1); State = 'bad'; Reason = '' }
        Resolve-SIHeartbeatJobEndReason -Run $run -Events $(if ($Ev) { [pscustomobject]$Ev } else { $null }) -NowUtc $script:Now | Should -Be $Want
    }
    It 'events that can still be on their way: unknown, not failed' {
        $run = [pscustomobject]@{ Name = 'x'; Start = $script:Now.AddMinutes(-9); End = $script:Now.AddMinutes(-5); State = 'bad'; Reason = '' }
        Resolve-SIHeartbeatJobEndReason -Run $run -Events ([pscustomobject]@{ N = 2; Oom = 0; Deadline = 0; Image = 0; Started = 1 }) -NowUtc $script:Now | Should -Be 'unknown'
    }
    It 'only names of runs go into the query' {
        $q = Get-SIHeartbeatJobEndEventsKql -Executions @('caj-si-endpoint-abc1234', "x' or 1==1", 'other-job-1') -NowUtc $script:Now
        $q | Should -Match "Ex in \('caj-si-endpoint-abc1234'\)"
        Get-SIHeartbeatJobEndEventsKql -Executions @("x'") -NowUtc $script:Now | Should -BeNullOrEmpty
    }
}

Describe '5 which jobs, how many, which keys' -Tag 'none' {
    It 'every fixed name of the product is sent as itself, a chosen name as a number, anybody else''s job not at all' {
        $names = 'caj-si-endpoint', 'caj-si-updater', 'caj-si-updater-wake', 'caj-si-endpoint-worker', 'caj-si-raworker-detailed', 'caj-si-ra-contoso-board', 'caj-si-ra-acme', 'caj-pim-engine', 'my-backup', 'caj-si-something-else'
        $got = @(Select-SIHeartbeatJobEndJobs -ArmJobs @($names | ForEach-Object { ConvertFrom-SIHeartbeatArmJob (ArmJob $_) }) -MapKeys @((Get-SIJobFlowMap).Jobs.Keys))
        (@($got.Job | Sort-Object) -join ',') | Should -Be 'endpoint,endpoint-worker,raworker-detailed,risk-analysis-extra-1,risk-analysis-extra-2,updater,updater-wake'
        ($got.Job -join ' ') | Should -Not -Match 'contoso|acme'
    }
    It 'every name that can be sent is one Invardia takes' {
        foreach ($k in @(@((Get-SIJobFlowMap).Jobs.Keys) + @($script:C.JobEndsMoreKeys))) { $k | Should -MatchExactly '^[a-z0-9][a-z0-9-]{0,47}$' }
    }
    It 'more than 40 jobs: 40 go, and the ones that end worst are among them' {
        $jobs = @(1..50 | ForEach-Object { [pscustomobject]@{ Job = ('job-{0:00}' -f $_); Arm = [pscustomobject]@{ Trigger = 'Manual'; Cron = '' } } })
        $ends = @{}; foreach ($j in $jobs) { $ends[$j.Job] = Ended @((Run 'Succeeded' 1), (Run 'Succeeded' 25)) }
        $ends['job-49'] = Ended @((Run 'Failed' 1), (Run 'Failed' 2), (Run 'Succeeded' 25)); $ends['job-50'] = Ended @((Run 'Succeeded' 1), (Run 'Failed' 2), (Run 'Succeeded' 25))
        $v = [object[]]@(ConvertTo-SIHeartbeatJobEnds -Jobs $jobs -Ends $ends -NowUtc $script:Now)
        $v.Count | Should -Be 40; @($v.job) | Should -Contain 'job-49'; @($v.job) | Should -Contain 'job-50'
        Test-SIHeartbeatField -Name 'JobEnds' -Value $v | Should -BeNullOrEmpty
    }
    It 'exactly the agreed keys, and the check refuses anything else' {
        $jobs = @([pscustomobject]@{ Job = 'endpoint'; Arm = [pscustomobject]@{ Trigger = 'Schedule'; Cron = '0 18 * * *' } })
        $new = { , [object[]]@(ConvertTo-SIHeartbeatJobEnds -Jobs $jobs -Ends @{ endpoint = (Ended @((Run 'Failed' 1), (Run 'Succeeded' 25))) } -Reasons @{ endpoint = 'oom' } -Memory @{ endpoint = [long]97 } -NowUtc $script:Now) }
        $v = & $new
        (@($v[0].PSObject.Properties.Name | Sort-Object) -join ',') | Should -BeExactly 'bad24h,badInARow,job,lastBadReason,lastBadUtc,lastGoodUtc,memoryPeakPercent,readUtc,runs24h,runsPerDay'
        $v[0].runsPerDay | Should -Be 1; $v[0].lastBadReason | Should -Be 'oom'; $v[0].memoryPeakPercent | Should -Be 97; $v[0].readUtc | Should -Be '2026-12-30T09:07:00Z'
        Test-SIHeartbeatField -Name 'JobEnds' -Value $v | Should -BeNullOrEmpty
        foreach ($bad in @(@{ badInARow = $null }, @{ readUtc = $null }, @{ memoryPeakPercent = 101 }, @{ memoryPeakPercent = 12.5 }, @{ runsPerDay = 1441 }, @{ lastBadReason = 'crash' }, @{ job = 'Not A Name' }, @{ runs24h = -1 }, @{ lastBadUtc = 'yesterday' })) {
            $w = & $new; foreach ($k in $bad.Keys) { $w[0].$k = $bad[$k] }
            Test-SIHeartbeatField -Name 'JobEnds' -Value $w | Should -Not -BeNullOrEmpty -Because ($bad.Keys -join ',')
        }
        $w = & $new; $w[0] | Add-Member -NotePropertyName more -NotePropertyValue 1
        Test-SIHeartbeatField -Name 'JobEnds' -Value $w | Should -Not -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'JobEnds' -Value ([object[]]@($v[0], $v[0])) | Should -Match 'repeats'
    }
    It 'how often its timer starts it: <Cron> -> <Want>' -ForEach @(
        @{ Cron = '0 18 * * *'; Want = 1 }, @{ Cron = '*/5 * * * *'; Want = 288 }, @{ Cron = '7,22,37,52 * * * *'; Want = 96 }, @{ Cron = '0 21,22 * * *'; Want = 2 }
        @{ Cron = '0 3 * * 0'; Want = 0 }, @{ Cron = '0 3 1 * *'; Want = 0 }, @{ Cron = '* * * * *'; Want = 1440 }, @{ Cron = 'not a cron'; Want = $null }) {
        Get-SIHeartbeatCronRunsPerDay -Cron $Cron | Should -Be $Want
    }
    It 'the memory: the highest value, whole, at most 100; no value = null' {
        $a = { param($b) [pscustomobject]@{ value = @([pscustomobject]@{ timeseries = @([pscustomobject]@{ data = @([pscustomobject]@{ maximum = $b }, [pscustomobject]@{ maximum = 1MB }) }) }) } }
        Get-SIHeartbeatJobMemoryPercent -Answer (& $a (3.4 * 1GB)) -MemoryGi 4 | Should -Be 85
        Get-SIHeartbeatJobMemoryPercent -Answer (& $a (5 * 1GB)) -MemoryGi 4 | Should -Be 100
        $null -eq (Get-SIHeartbeatJobMemoryPercent -Answer ([pscustomobject]@{ value = @() }) -MemoryGi 4) | Should -BeTrue
        $null -eq (Get-SIHeartbeatJobMemoryPercent -Answer (& $a 1GB) -MemoryGi $null) | Should -BeTrue
    }
}

Describe '6 the reads of a tick' -Tag 'none' {
    It 'the field is built from the one job list, a read per own job and one query for a reason nobody told' {
        $arm = Play -Jobs @((ArmJob 'caj-si-endpoint'), (ArmJob 'caj-si-updater' '0 21,22 * * *'), (ArmJob 'caj-pim-engine')) -PeakBytes (3GB) -Runs @{
            'caj-si-endpoint' = @((Run 'Failed' 2 10 'caj-si-endpoint-abc1234'), (Run 'Succeeded' 25)); 'caj-si-updater' = @((Run 'Succeeded' 11), (Run 'Succeeded' 35)) }
        $script:Kql = New-Object System.Collections.Generic.List[string]
        $f = Tick $arm { param($Kql) $script:Kql.Add($Kql); [pscustomobject]@{ Ex = 'caj-si-endpoint-abc1234'; N = 6; Oom = 1; Deadline = 0; Image = 0; Started = 1 } }
        @($f.Keys) -join ',' | Should -Be 'JobEnds'
        @($f['JobEnds'].job) -join ',' | Should -Be 'endpoint,updater'
        $e = $f['JobEnds'][0]
        $e.bad24h | Should -Be 1; $e.badInARow | Should -Be 1; $e.lastBadReason | Should -Be 'oom'; $e.memoryPeakPercent | Should -Be 75; $null -eq $e.runsPerDay | Should -BeTrue
        $f['JobEnds'][1].runsPerDay | Should -Be 2; $null -eq $f['JobEnds'][1].memoryPeakPercent | Should -BeTrue -Because 'it did not run in the window'
        $script:Kql.Count | Should -Be 1
        @($script:Asked | Where-Object { $_ -match 'caj-pim' }).Count | Should -Be 0
        @($script:Asked | Where-Object { $_ -match '/metrics\?' }).Count | Should -Be 1
        ($f | ConvertTo-Json -Depth 6) | Should -Not -Match 'caj-si|rg-core|abc1234'
    }
    It 'a read that fails leaves that job out, says so, and never stops the heartbeat' {
        $arm = Play -Jobs @((ArmJob 'caj-si-endpoint'), (ArmJob 'caj-si-identity')) -Runs @{ 'caj-si-endpoint' = 'throw HTTP Status: 500'; 'caj-si-identity' = @((Run 'Succeeded' 1), (Run 'Succeeded' 25)) }
        $f = Tick $arm
        @($f['JobEnds'].job) -join ',' | Should -Be 'identity'
        ($script:Said -join ' ') | Should -Match 'how 1 job\(s\) ended was not read'
        $f = Tick { param($Path) throw 'AuthorizationFailed: 403' }
        @($f.Keys).Count | Should -Be 0
    }
    It 'Azure asks for fewer calls: nothing more is asked this time' {
        $jobs = @('endpoint', 'identity', 'azure', 'publicip' | ForEach-Object { ArmJob "caj-si-$_" })
        $runs = @{}; foreach ($j in $jobs) { $runs[$j.name] = 'throw HTTP Status: 429 TooManyRequests' }
        $f = Tick (Play -Jobs $jobs -Runs $runs)
        @($f.Keys).Count | Should -Be 0
        @($script:Asked | Where-Object { $_ -match '/executions\?' }).Count | Should -Be 1
    }
    It 'the runs the field Jobs has read are not asked for again, and Jobs is the same with and without JobEnds' {
        $runs = @{ 'caj-si-updater' = @((Run 'Succeeded' 11), (Run 'Succeeded' 35)) }
        $both = @{} + $script:OnlyEnds; $both['Jobs'] = $true
        $alone = @{} + $both; $alone['JobEnds'] = $false
        $a = Tick (Play -Jobs @((ArmJob 'caj-si-updater' '0 21 * * *')) -Runs $runs) $null $alone
        $b = Tick (Play -Jobs @((ArmJob 'caj-si-updater' '0 21 * * *')) -Runs $runs) $null $both
        @($script:Asked | Where-Object { $_ -match '/executions\?' }).Count | Should -Be 1
        ($b['Jobs'] | ConvertTo-Json -Depth 5) | Should -BeExactly ($a['Jobs'] | ConvertTo-Json -Depth 5)
        @($b['JobEnds']).Count | Should -Be 1
    }
    It 'the pages stop when they tell all that is asked; an answer that is none is a failed read' {
        $script:N = 0
        $arm = { param($Path) $script:N++; [pscustomobject]@{ value = @((Run 'Succeeded' (1 + 24 * ($script:N - 1))), (Run 'Failed' (2 + 24 * ($script:N - 1)))); nextLink = "https://example.invalid/p$($script:N)" } }
        $r = Read-SIHeartbeatJobExecutions -Arm $arm -Path '/x' -NowUtc $script:Now -Pages 5
        $script:N | Should -Be 2; $r.CutOff | Should -BeTrue; $r.Executions.Count | Should -Be 4
        { Read-SIHeartbeatJobExecutions -Arm { param($Path) $null } -Path '/x' -NowUtc $script:Now } | Should -Throw
    }
}
