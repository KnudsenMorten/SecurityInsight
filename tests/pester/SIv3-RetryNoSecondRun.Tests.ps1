#Requires -Version 5.1
<#
    ONE START, ONE RUN, also when the platform replaces the runner (live 2026-12-20, internal, 3.1.107): Azure replaced
    the pod of ONE manually started execution of caj-si-flow (SI_FLOW_FORCE=1) right after its run ended, before it had
    closed its request and released the install's lock. The retried replica re-read the force, queued a NEW request, got
    the lock at once (the holder is the execution name, the same for both replicas) and ran a second full run.
    The rule (Invoke-SIPipelineDrain step 1): a runner that finds the install's lock held under its OWN holder name is a
    retried replica of the execution that already took the request -- the request is not queued again; the drain resumes
    an unfinished run or closes the finished run's request, and starts nothing new for it. Another holder, or a free lock,
    behaves as before. Offline; doc control over a temp folder; PS 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-JobFlow.ps1'))
    $script:Map = Get-SIJobFlowMap
    $script:SavedStart = $global:SI_Pipeline_StartTime; $script:SavedTz = $global:SI_Pipeline_TimeZone
    $global:SI_Pipeline_StartTime = $null; $global:SI_Pipeline_TimeZone = $null
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-12-20T01:00:00', 'Utc')
    $script:Logs = New-Object System.Collections.Generic.List[string]
    $script:LogSb = { param($l, $m) $script:Logs.Add(('{0} {1}' -f $l, $m)) }
    $script:Me = 'caj-si-flow-x'
    function script:New-RetryTempDir { $d = Join-Path ([IO.Path]::GetTempPath()) ('siretry-{0}' -f ([guid]::NewGuid().ToString('N').Substring(0, 10))); New-Item -ItemType Directory -Path $d -Force | Out-Null; $d }
    # every row of the queue document (List returns only the open ones)
    function script:Get-QueueRows { $t = [IO.File]::ReadAllText((Join-Path $script:Dir 'pipeline-queue.json')); @(@(ConvertFrom-Json -InputObject $t) | Where-Object { $_ }) }
    # the earlier replica's state: it holds the lock for run R1 and its request is Running for R1
    function script:Set-EarlierReplica {
        param([string]$RunState)
        $ended = if ($RunState -eq 'Running') { $null } else { $script:QClock.AddMinutes(-1) }
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R1'; State = $RunState; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:QClock.AddHours(-2); EndedUtc = $ended
                                             HeartbeatUtc = $script:QClock.AddMinutes(-1); LastSlotUtc = $script:T0; Steps = @() }
        ($script:Ctl.AcquireLock($script:Me, 'pipeline runner', 15)).Acquired | Should -BeTrue
        $null = $script:Ctl.HeartbeatLock($script:Me, 'R1', 'publishing run R1')
        $q = $script:Ctl.Enqueue((New-SIPipelineRequest -Scope pipeline -Trigger 'manual' -RequestedBy 'support'))
        $script:Ctl.MarkRunning($q.Id, 'R1') | Should -BeTrue
        $script:Row1 = [long]$q.Id
    }
    function script:Invoke-Retry {
        param([string]$Holder = $script:Me)
        # what the retried replica hands the drain: SI_FLOW_FORCE=1 again -> a request for the whole pipeline
        $req = New-SIPipelineRequest -Scope pipeline -Trigger 'manual' -RequestedBy 'support' -RequestedUtc $script:QClock
        Invoke-SIPipelineDrain -Definition $script:Def -Control $script:Ctl -LoadLast { $script:LastRun } -RunOne $script:RunOne -Request $req -Holder $Holder -Now { $script:QClock } -Log $script:LogSb
    }
}
AfterAll { $global:SI_Pipeline_StartTime = $script:SavedStart; $global:SI_Pipeline_TimeZone = $script:SavedTz }

Describe 'a retried replica of the same execution never starts a second run' {
    BeforeEach {
        $script:Dir = New-RetryTempDir
        $script:QClock = $script:T0.AddHours(5)   # away from the 01:00 slot, which has run: only the Run now is in play
        $script:Ctl = New-SIPipelineDocControl -Docs (New-SIPipelineFileDocs -Folder $script:Dir) -Now { $script:QClock }
        $script:Def = New-SIDefaultJobFlow -Installed @('ptc', 'identity', 'asset-correlation', 'asset-datasync') -Map $script:Map -StartTime '01:00' -TimeZone 'UTC'
        $script:RunLog = New-Object System.Collections.Generic.List[string]
        $script:LastRun = $null
        $script:Logs.Clear()
        $script:RunOne = {
            param($Req, $Prev, $Fid)
            $script:RunLog.Add($(if ($Req) { Get-SIPipelineRequestKey $Req } else { 'resume' }))
            $s = [pscustomobject]@{ FlowRunId = $Fid; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:QClock; EndedUtc = $script:QClock; HeartbeatUtc = $script:QClock
                                    LastSlotUtc = $script:T0; Steps = @() }
            $script:LastRun = $s; $s
        }
    }
    AfterEach { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue }

    It '(a) the live case: the earlier replica''s run ended, its request is still Running -- nothing is queued, the request is closed, no second run' {
        Set-EarlierReplica -RunState 'Succeeded'
        $out = Invoke-Retry
        $script:RunLog.Count | Should -Be 0 -Because 'the run of this start already happened (R1); a retry never runs it again'
        @($out.Queued).Count | Should -Be 0
        $rows = @(Get-QueueRows)
        @($rows | Where-Object { $_.State -eq 'Queued' }).Count | Should -Be 0 -Because 'the start is not queued again'
        $rows.Count | Should -Be 1
        $r1 = @($rows | Where-Object { [long]$_.Id -eq $script:Row1 })[0]
        $r1.State | Should -Be 'Done'
        $r1.Outcome | Should -Be 'Succeeded'
        @($script:Logs | Where-Object { $_ -match 'not queued again -- an earlier replica of this same execution already took this start request \(run R1\); an unfinished run is resumed, a finished one is closed' }).Count | Should -Be 1
        $script:Ctl.ReadLock() | Should -BeNullOrEmpty -Because 'the lock is released at the end'
    }

    It '(b) a replica that died mid-run: the run is resumed once, and no new request is queued or run' {
        Set-EarlierReplica -RunState 'Running'
        $out = Invoke-Retry
        @($script:RunLog) | Should -Be @('resume') -Because 'the unfinished run R1 is resumed, and nothing starts after it'
        @($out.Queued).Count | Should -Be 0
        $rows = @(Get-QueueRows)
        @($rows | Where-Object { $_.State -in @('Queued', 'Running') }).Count | Should -Be 0
        $rows.Count | Should -Be 1
        (@($rows | Where-Object { [long]$_.Id -eq $script:Row1 })[0]).State | Should -Be 'Done'
    }

    It '(c) another runner holds the install: the request is queued and waits, as before' {
        ($script:Ctl.AcquireLock('caj-si-flow-other', 'pipeline runner', 15)).Acquired | Should -BeTrue
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R0'; State = 'Running'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:QClock.AddHours(-1); EndedUtc = $null
                                             HeartbeatUtc = $script:QClock; LastSlotUtc = $script:T0; Steps = @() }
        $out = Invoke-Retry
        $out.Outcome | Should -Be 'Busy'
        $script:RunLog.Count | Should -Be 0
        @($script:Ctl.List() | Where-Object { $_.State -eq 'Queued' -and $_.Scope -eq 'pipeline' }).Count | Should -Be 1
        ($script:Logs -join "`n") | Should -Not -Match 'not queued again'
    }

    It '(d) a free lock: the request is queued and run once, as before' {
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R0'; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:T0; EndedUtc = $script:T0.AddHours(1)
                                             HeartbeatUtc = $script:T0.AddHours(1); LastSlotUtc = $script:T0; Steps = @() }
        $out = Invoke-Retry
        $out.Outcome | Should -Be 'Ran'
        @($script:RunLog) | Should -Be @('pipeline|')
        @($out.Queued).Count | Should -Be 1
        @($script:Ctl.List()).Count | Should -Be 0
        ($script:Logs -join "`n") | Should -Not -Match 'not queued again'
    }

    It '(e) a lock read that fails never holds a start back: the request is queued as before' {
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R0'; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:T0; EndedUtc = $script:T0.AddHours(1)
                                             HeartbeatUtc = $script:T0.AddHours(1); LastSlotUtc = $script:T0; Steps = @() }
        $script:Ctl | Add-Member -MemberType ScriptMethod -Name LockHolder -Value { throw 'the lock could not be read' } -Force
        $out = Invoke-Retry
        @($script:RunLog) | Should -Be @('pipeline|')
        @($out.Queued).Count | Should -Be 1
    }

    It 'wiring: the drain reads the lock''s holder (without taking it) BEFORE it queues the request, and the runner hands it its holder' {
        $src = ${function:Invoke-SIPipelineDrain}.ToString()
        $check = $src.IndexOf('$Control.LockHolder()')
        $enq = $src.IndexOf('$Control.Enqueue($Request)')
        $check | Should -BeGreaterThan -1
        $enq | Should -BeGreaterThan -1
        $check | Should -BeLessThan $enq
        $src.IndexOf('$Control.AcquireLock(') | Should -BeGreaterThan $enq -Because 'the check only reads; the lock is still taken in step 3'
        $run = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'engine/flow/Invoke-SIJobFlowRun.ps1')
        $run | Should -Match 'Invoke-SIPipelineDrain [^\r\n]*-Request \$pipeRequest -Holder \$lockHolder'
        $run | Should -Match ([regex]::Escape('$lockHolder = if ($env:CONTAINER_APP_JOB_EXECUTION_NAME) { [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME }'))
    }
}
