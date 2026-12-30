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
    3.1.109 (#1750) -- THE GAP AFTER THE LOCK IS RELEASED: a replica that dies after its drain released the lock (the upkeep,
    the run-health end) left a Done request and a free lock, so the retry queued again. A Run now names its job execution
    (cfg.PipelineQueue.Execution / the queue document's Execution); Enqueue answers SameExecution for an execution that has a
    row in ANY state, and the drain queues nothing. The beat-requeue copy names no execution (else it would be lost). On the
    runner's SQL Server: the shipped statement, an older table without the column, and the updater's ONE schema apply adding
    the column to an install that lacks it.
#>

BeforeDiscovery {
    $script:HasSql = $false
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        . (Join-Path $PSScriptRoot '_SITestSql.ps1')
        if (-not $env:SI_TEST_LOCALSQL) { $null = Initialize-SITestSqlEnv }
        $script:HasSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type])
    }
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-JobFlow.ps1'))
    # DATA-SI3-B004/B007: the file-backed stores are test doubles now (the runner ships SQL only)
    . (Join-Path $PSScriptRoot '_SIFlowFileStores.ps1')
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

Describe 'a retried replica of the same execution never starts a second run' -Tag 'database' {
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

Describe '#1750 the gap after the lock is released: one job execution, one start (3.1.109)' {
    BeforeAll {
        # a Run now of job execution -Exec (Add-Member: the request shape of any release; '' = no execution, as a VM)
        function script:New-ExecRequest {
            param([string]$Exec, [string]$Scope = 'pipeline', [string]$Target = '')
            $r = New-SIPipelineRequest -Scope $Scope -Target $Target -Trigger 'manual' -RequestedBy 'support' -RequestedUtc $script:QClock
            if ($Exec) { $r | Add-Member -NotePropertyName Execution -NotePropertyValue $Exec -Force }
            $r
        }
        function script:Invoke-ExecDrain {
            param($Request, [string]$Holder)
            Invoke-SIPipelineDrain -Definition $script:Def -Control $script:Ctl -LoadLast { $script:LastRun } -RunOne $script:RunOne -Request $Request -Holder $Holder -Now { $script:QClock } -Log $script:LogSb
        }
    }
    BeforeEach {
        $script:Dir = New-RetryTempDir
        $script:QClock = $script:T0.AddHours(5)
        $script:Ctl = New-SIPipelineDocControl -Docs (New-SIPipelineFileDocs -Folder $script:Dir) -Now { $script:QClock }
        $script:Def = New-SIDefaultJobFlow -Installed @('ptc', 'identity', 'asset-correlation', 'asset-datasync') -Map $script:Map -StartTime '01:00' -TimeZone 'UTC'
        $script:RunLog = New-Object System.Collections.Generic.List[string]
        $script:Logs.Clear()
        # the slot of the day has run: only the Run now is in play
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R0'; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:T0; EndedUtc = $script:T0.AddHours(1)
                                             HeartbeatUtc = $script:T0.AddHours(1); LastSlotUtc = $script:T0; Steps = @() }
        $script:RunOne = {
            param($Req, $Prev, $Fid)
            $script:RunLog.Add($(if ($Req) { Get-SIPipelineRequestKey $Req } else { 'resume' }))
            $s = [pscustomobject]@{ FlowRunId = $Fid; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:QClock; EndedUtc = $script:QClock; HeartbeatUtc = $script:QClock
                                    LastSlotUtc = $script:T0; Steps = @() }
            $script:LastRun = $s; $s
        }
    }
    AfterEach { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue }

    It '(f) the run ended, its request is Done and the lock is FREE (the replica died in the upkeep) -- the retry queues nothing and runs nothing' {
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me) -Holder $script:Me
        @($script:RunLog) | Should -Be @('pipeline|')
        $script:Ctl.ReadLock() | Should -BeNullOrEmpty -Because 'the first replica released the lock before it died'
        # the retried replica: the same execution, the same SI_FLOW_FORCE
        $out = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me) -Holder $script:Me
        @($script:RunLog) | Should -Be @('pipeline|') -Because 'one start, one run'
        @($out.Queued).Count | Should -Be 0
        $rows = @(Get-QueueRows)
        $rows.Count | Should -Be 1
        @($rows | Where-Object { $_.State -eq 'Queued' }).Count | Should -Be 0
        [string]$rows[0].Execution | Should -BeExactly $script:Me -Because 'the row keeps the execution that asked'
        @($script:Logs | Where-Object { $_ -match ('the pipeline: not queued again -- this execution already asked for it \(request {0}, done\); an unfinished run is resumed, a finished one is closed' -f [long]$rows[0].Id) }).Count | Should -Be 1
    }

    It '(f2) a Run now (<Scope> <Target>) that finds the same request already waiting (no execution) runs it once; the retry of that execution queues nothing' -ForEach @(
        @{ Scope = 'pipeline'; Target = ''; Key = 'pipeline|' }
        @{ Scope = 'step'; Target = 'asset-datasync'; Key = 'step|asset-datasync' }
        @{ Scope = 'stage'; Target = 'correlate'; Key = 'stage|correlate' }
    ) {
        # the same request waits already -- the web app's, which names no execution
        ($script:Ctl.Enqueue((New-ExecRequest -Exec '' -Scope $Scope -Target $Target))).Outcome | Should -Be 'Queued'
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me -Scope $Scope -Target $Target) -Holder $script:Me
        @($script:RunLog) | Should -Be @($Key)
        $script:Ctl.ReadLock() | Should -BeNullOrEmpty
        $rows = @(Get-QueueRows)
        $rows.Count | Should -Be 1 -Because 'kept once'
        [string]$rows[0].Execution | Should -BeExactly $script:Me -Because 'the row that served this execution''s request names it'
        # the retried replica of that execution
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me -Scope $Scope -Target $Target) -Holder $script:Me
        @($script:RunLog) | Should -Be @($Key) -Because 'one start, one run'
        @(Get-QueueRows).Count | Should -Be 1
        ($script:Logs -join "`n") | Should -Match 'this execution already asked for it'
    }

    It '(g) THE LOSS THE REQUEUE MUST NOT CAUSE: a request of an execution that goes back to wait (an unfinished run still beats) is queued again and runs later' {
        $first = $script:Ctl.Enqueue((New-ExecRequest -Exec $script:Me))
        $first.Outcome | Should -Be 'Queued'
        $script:RunOne = { param($Req, $Prev, $Fid) $script:RunLog.Add('busy'); [pscustomobject]@{ FlowRunId = $Fid; State = 'Running'; Outcome = 'Busy' } }
        $out = Invoke-ExecDrain -Request $null -Holder 'caj-si-flow-y'
        $out.Outcome | Should -Be 'Blocked'
        $waiting = @($script:Ctl.List() | Where-Object { $_.State -eq 'Queued' })
        $waiting.Count | Should -Be 1 -Because 'the request went back to wait -- never answered SameExecution by its own original'
        [long]$waiting[0].Id | Should -Not -Be ([long]$first.Id)
        (@(Get-QueueRows | Where-Object { [long]$_.Id -eq [long]$first.Id })[0]).Outcome | Should -Be 'Requeued'
        # the next wake-up runs it
        $script:RunOne = { param($Req, $Prev, $Fid) $script:RunLog.Add($(if ($Req) { Get-SIPipelineRequestKey $Req } else { 'resume' })); $s = [pscustomobject]@{ FlowRunId = $Fid; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:QClock; EndedUtc = $script:QClock; HeartbeatUtc = $script:QClock; LastSlotUtc = $script:T0; Steps = @() }; $script:LastRun = $s; $s }
        $null = Invoke-ExecDrain -Request $null -Holder 'caj-si-flow-z'
        @($script:RunLog) | Should -Be @('busy', 'pipeline|')
        @($script:Ctl.List()).Count | Should -Be 0
    }

    It '(h) another job execution asks: queued and run, as before' {
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me) -Holder $script:Me
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec 'caj-si-flow-other') -Holder 'caj-si-flow-other'
        @($script:RunLog) | Should -Be @('pipeline|', 'pipeline|')
        ($script:Logs -join "`n") | Should -Not -Match 'this execution already asked'
    }

    It '(i) no execution (a VM, a manual start): every start queues and runs, as before' {
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec '') -Holder 'VM1:100:aaaa'
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec '') -Holder 'VM1:200:bbbb'
        @($script:RunLog) | Should -Be @('pipeline|', 'pipeline|')
        @(Get-QueueRows | Where-Object { $_.PSObject.Properties['Execution'] }).Count | Should -Be 0 -Because 'a row of no execution is written as before'
    }

    It '(j) a request a person cancelled while it waited stays cancelled when its execution is retried' {
        ($script:Ctl.AcquireLock('caj-si-flow-other', 'pipeline runner', 15)).Acquired | Should -BeTrue
        $busy = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me) -Holder $script:Me
        $busy.Outcome | Should -Be 'Busy'
        $id = [long]@($script:Ctl.List() | Where-Object { $_.State -eq 'Queued' })[0].Id
        $script:Ctl.Cancel($id, 'a person') | Should -BeTrue
        $script:Ctl.ReleaseLock('caj-si-flow-other')
        $null = Invoke-ExecDrain -Request (New-ExecRequest -Exec $script:Me) -Holder $script:Me
        $script:RunLog.Count | Should -Be 0
        @($script:Ctl.List()).Count | Should -Be 0
        ($script:Logs -join "`n") | Should -Match 'this execution already asked for it \(request \d+, cancelled\)'
    }

    It '(k) #1760 (3.1.110): a LATER execution whose Run now was kept on a waiting row of another is kept on it -- its retry after that run never runs again' {
        # another runner holds the install: execution A asks, then execution B asks the same -- kept once
        ($script:Ctl.AcquireLock('caj-si-flow-other', 'pipeline runner', 15)).Acquired | Should -BeTrue
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R0'; State = 'Running'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:QClock.AddHours(-1); EndedUtc = $null
                                             HeartbeatUtc = $script:QClock; LastSlotUtc = $script:T0; Steps = @() }
        (Invoke-ExecDrain -Request (New-ExecRequest -Exec 'caj-si-flow-a') -Holder 'caj-si-flow-a').Outcome | Should -Be 'Busy'
        (Invoke-ExecDrain -Request (New-ExecRequest -Exec 'caj-si-flow-b') -Holder 'caj-si-flow-b').Outcome | Should -Be 'Busy'
        $rows = @(Get-QueueRows)
        $rows.Count | Should -Be 1 -Because 'kept once'
        [string]$rows[0].Execution | Should -BeExactly 'caj-si-flow-a'
        @($rows[0].AlsoExecutions) | Should -Be @('caj-si-flow-b') -Because 'the later execution is kept on the row that serves it'
        # the earlier run ends; the next wake-up runs the request once
        $script:Ctl.ReleaseLock('caj-si-flow-other')
        $script:LastRun = [pscustomobject]@{ FlowRunId = 'R0'; State = 'Succeeded'; Outcome = 'New'; Scope = 'pipeline'; StartedUtc = $script:T0; EndedUtc = $script:T0.AddHours(1)
                                             HeartbeatUtc = $script:T0.AddHours(1); LastSlotUtc = $script:T0; Steps = @() }
        $null = Invoke-ExecDrain -Request $null -Holder 'caj-si-flow-z'
        @($script:RunLog) | Should -Be @('pipeline|')
        # THE RETRY of the later execution (its pod replaced): nothing queued, nothing run
        $out = Invoke-ExecDrain -Request (New-ExecRequest -Exec 'caj-si-flow-b') -Holder 'caj-si-flow-b'
        @($script:RunLog) | Should -Be @('pipeline|') -Because 'one start, one run -- also for the execution that was kept as a later one'
        @($out.Queued).Count | Should -Be 0
        @(Get-QueueRows).Count | Should -Be 1
        ($script:Logs -join "`n") | Should -Match 'this execution already asked for it \(request \d+, done\)'
    }

    It '(k2) #1760: the beat-requeue copy keeps no later execution (they stay on the original); the copy runs later, the later execution''s retry runs nothing' {
        ($script:Ctl.Enqueue((New-ExecRequest -Exec 'caj-si-flow-a'))).Outcome | Should -Be 'Queued'
        ($script:Ctl.Enqueue((New-ExecRequest -Exec 'caj-si-flow-b'))).Outcome | Should -Be 'Deduplicated'
        $script:RunOne = { param($Req, $Prev, $Fid) $script:RunLog.Add('busy'); [pscustomobject]@{ FlowRunId = $Fid; State = 'Running'; Outcome = 'Busy' } }
        (Invoke-ExecDrain -Request $null -Holder 'caj-si-flow-y').Outcome | Should -Be 'Blocked'
        $waiting = @(Get-QueueRows | Where-Object { $_.State -eq 'Queued' })
        $waiting.Count | Should -Be 1
        $waiting[0].PSObject.Properties['Execution'] | Should -BeNullOrEmpty
        $waiting[0].PSObject.Properties['AlsoExecutions'] | Should -BeNullOrEmpty -Because 'the copy keeps no later execution'
        $orig = @(Get-QueueRows | Where-Object { $_.Outcome -eq 'Requeued' })[0]
        @($orig.AlsoExecutions) | Should -Be @('caj-si-flow-b')
        $q = $script:Ctl.Enqueue((New-ExecRequest -Exec 'caj-si-flow-b'))
        $q.Outcome | Should -Be 'SameExecution'; [long]$q.Id | Should -Be ([long]$orig.Id)
        @(Get-QueueRows | Where-Object { $_.State -eq 'Queued' }).Count | Should -Be 1 -Because 'the copy still waits -- never lost'
    }

    It 'wiring: the runner names its execution on every Run now; Enqueue stays as the outside callers send it; the drain answers SameExecution before it queues' {
        $run = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'engine/flow/Invoke-SIJobFlowRun.ps1')
        $run | Should -Match ([regex]::Escape('$pipeExecution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME'))
        @([regex]::Matches($run, '\$pipeRequest = New-SIPipelineRequest [^\r\n]*-Execution \$pipeExecution \}')).Count | Should -Be 4
        @([regex]::Matches($run, '\$pipeRequest = New-SIPipelineRequest ')).Count | Should -Be 4
        Get-SIPipelineSqlText 'Enqueue' | Should -Not -Match '@Execution' -Because 'the updater and the summary rebuild send Enqueue with their own parameters'
        $ex = Get-SIPipelineSqlText 'EnqueueExecution'
        $look = [regex]::Match($ex, 'SELECT TOP \(1\) @s = Id[^\r\n]*?ORDER BY Id;').Value
        $look | Should -Match 'Execution = @e'
        $look | Should -Not -Match 'State =' -Because 'a row of the execution in ANY state counts'
        $src = ${function:Invoke-SIPipelineDrain}.ToString()
        $src.IndexOf("'SameExecution'") | Should -BeGreaterThan $src.IndexOf('$Control.Enqueue($Request)')
        $src.IndexOf("'SameExecution'") | Should -BeLessThan $src.IndexOf('$queued.Add($Request)')
        $src | Should -Match ([regex]::Escape("if (`$back.PSObject.Properties['Execution']) { `$back.Execution = '' }"))
        $src | Should -Match ([regex]::Escape("if (`$back.PSObject.Properties['AlsoExecutions']) { `$back.AlsoExecutions = [string[]]@() }"))
    }
}

Describe '#1750 on the runner''s SQL Server: the shipped statement, an older table, and the updater''s schema apply' -Skip:(-not $script:HasSql) {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine/pro-settings/SI-ProSchema.ps1')
        $script:SqlBase = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
        $script:SqlInv = {
            param([string]$Db, [string]$Sql, $P, [string]$Mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection("$($script:SqlBase);Database=$Db"); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = $Sql
                if ($P) { foreach ($k in @($P.Keys)) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
                if ($Mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                if ($Mode -eq 'scalar') { return $c.ExecuteScalar() }
                $r = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                try { do { while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $out.Add($h) } } while ($r.NextResult()) } finally { $r.Close() }
                return , $out.ToArray()
            } finally { $cn.Close() }
        }
        $script:Pro = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql/si-pro-settings.sql'))
        $script:QueueTable = [regex]::Match($script:Pro, '(?s)CREATE TABLE cfg\.PipelineQueue \(.*?\n\);').Value
        $script:QueueWaiting = [regex]::Match($script:Pro, 'CREATE UNIQUE INDEX UX_PipelineQueue_Waiting ON cfg\.PipelineQueue[^\r\n]*').Value
        $script:ExecColumn = [regex]::Match($script:Pro, "IF COL_LENGTH\('cfg\.PipelineQueue', 'Execution'\) IS NULL\r?\nALTER TABLE cfg\.PipelineQueue ADD Execution NVARCHAR\(128\) NULL;").Value
        $script:ExecIndex = [regex]::Match($script:Pro, "IF NOT EXISTS \(SELECT 1 FROM sys\.indexes WHERE name = 'IX_PipelineQueue_Execution' AND object_id = OBJECT_ID\('cfg\.PipelineQueue'\)\)\r?\nCREATE INDEX IX_PipelineQueue_Execution ON cfg\.PipelineQueue \(Execution\);").Value
        # 3.1.110 (#1760): the later executions' column and its filtered index
        $script:AlsoColumn = [regex]::Match($script:Pro, "IF COL_LENGTH\('cfg\.PipelineQueue', 'AlsoExecutions'\) IS NULL\r?\nALTER TABLE cfg\.PipelineQueue ADD AlsoExecutions NVARCHAR\(2000\) NULL;").Value
        $script:AlsoIndex = [regex]::Match($script:Pro, "IF NOT EXISTS \(SELECT 1 FROM sys\.indexes WHERE name = 'IX_PipelineQueue_AlsoExecutions' AND object_id = OBJECT_ID\('cfg\.PipelineQueue'\)\)\r?\nCREATE INDEX IX_PipelineQueue_AlsoExecutions ON cfg\.PipelineQueue [^\r\n]*;").Value
        function script:New-RetryDb {
            param([switch]$WithExecution, [switch]$WithAlso)
            $db = 'siretry_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            [void](& $script:SqlInv 'master' "CREATE DATABASE [$db]" @{} 'nonquery')
            [void](& $script:SqlInv $db "IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg');" @{} 'nonquery')
            foreach ($x in @($script:QueueTable, $script:QueueWaiting)) { $x | Should -Not -BeNullOrEmpty; [void](& $script:SqlInv $db $x @{} 'nonquery') }
            if ($WithExecution) {
                foreach ($x in @($script:ExecColumn, $script:ExecIndex)) { $x | Should -Not -BeNullOrEmpty -Because 'the schema file carries the column and its index'; [void](& $script:SqlInv $db $x @{} 'nonquery') }
            }
            if ($WithAlso) {
                foreach ($x in @($script:AlsoColumn, $script:AlsoIndex)) { $x | Should -Not -BeNullOrEmpty -Because 'the schema file carries the 3.1.110 column and its index'; [void](& $script:SqlInv $db $x @{} 'nonquery') }
            }
            $db
        }
        function script:Remove-RetryDb([string]$Db) { try { [void](& $script:SqlInv 'master' "ALTER DATABASE [$Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$Db]" @{} 'nonquery') } catch { } }
        function script:New-RetryRequest([string]$Exec, [string]$Scope = 'pipeline', [string]$Target = '') {
            $r = New-SIPipelineRequest -Scope $Scope -Target $Target -Trigger 'manual' -RequestedBy 'support'
            if ($Exec) { $r | Add-Member -NotePropertyName Execution -NotePropertyValue $Exec -Force }
            $r
        }
    }

    It '(j1) the shipped statement: an execution that asked once -- whatever its row''s state -- is SameExecution; another execution and no execution queue as before' {
        $db = New-RetryDb -WithExecution
        try {
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            $ctl = New-SIPipelineSqlControl -Invoke $seam
            $a = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))
            $a.Outcome | Should -Be 'Queued'
            [string](& $iv $db 'SELECT Execution FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$a.Id } 'scalar') | Should -BeExactly 'caj-si-flow-a'
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET State = N'Done', Outcome = N'Succeeded' WHERE Id = @i" @{ i = [long]$a.Id } 'nonquery')
            $b = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))
            $b.Outcome | Should -Be 'SameExecution'
            [long]$b.Id | Should -Be ([long]$a.Id)
            $b.State | Should -Be 'Done'
            [int](& $iv $db 'SELECT COUNT(*) FROM cfg.PipelineQueue' @{} 'scalar') | Should -Be 1
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))).Outcome | Should -Be 'Queued'
            ($ctl.Enqueue((New-RetryRequest '' 'step' 'asset-datasync'))).Outcome | Should -Be 'Queued'
            ($ctl.Enqueue((New-RetryRequest '' 'step' 'asset-datasync'))).Outcome | Should -Be 'Deduplicated'
            [int](& $iv $db 'SELECT COUNT(*) FROM cfg.PipelineQueue WHERE Execution IS NULL' @{} 'scalar') | Should -Be 1
            # (j1 f2) an execution whose request is served by a waiting row of no execution: the row now names it; done, a retry is SameExecution
            $s = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-c' 'step' 'asset-datasync'))
            $s.Outcome | Should -Be 'Deduplicated'
            [string](& $iv $db 'SELECT Execution FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$s.Id } 'scalar') | Should -BeExactly 'caj-si-flow-c'
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET State = N'Done', Outcome = N'Succeeded' WHERE Id = @i" @{ i = [long]$s.Id } 'nonquery')
            $r = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-c' 'step' 'asset-datasync'))
            $r.Outcome | Should -Be 'SameExecution'
            [long]$r.Id | Should -Be ([long]$s.Id)
            # a waiting row that already names an execution keeps it
            $d = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-d'))
            $d.Outcome | Should -Be 'Deduplicated'
            [string](& $iv $db 'SELECT Execution FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$d.Id } 'scalar') | Should -BeExactly 'caj-si-flow-b'
        } finally { Remove-RetryDb $db }
    }

    It '(j4) #1760 (3.1.110): a LATER execution merged into a waiting row of another is kept on it (AlsoExecutions) -- its retry is SameExecution whatever the row''s state; no row added' {
        $db = New-RetryDb -WithExecution -WithAlso
        try {
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            $ctl = New-SIPipelineSqlControl -Invoke $seam
            $a = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))
            $a.Outcome | Should -Be 'Queued'
            $b = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))
            $b.Outcome | Should -Be 'Deduplicated'; [long]$b.Id | Should -Be ([long]$a.Id)
            [string](& $iv $db 'SELECT Execution FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$a.Id } 'scalar') | Should -BeExactly 'caj-si-flow-a' -Because 'the first execution stays on the row'
            [string](& $iv $db 'SELECT AlsoExecutions FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$a.Id } 'scalar') | Should -BeExactly '|caj-si-flow-b|'
            # a third, and the second once more while it waits: kept once each
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-c'))).Outcome | Should -Be 'Deduplicated'
            $again = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))
            $again.Outcome | Should -Be 'SameExecution'; $again.State | Should -Be 'Queued'
            [string](& $iv $db 'SELECT AlsoExecutions FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$a.Id } 'scalar') | Should -BeExactly '|caj-si-flow-b|caj-si-flow-c|'
            # the row runs, then ends: the retry of the LATER execution never queues a second run
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET State = N'Running', FlowRunId = N'R1' WHERE Id = @i" @{ i = [long]$a.Id } 'nonquery')
            $r1 = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))
            $r1.Outcome | Should -Be 'SameExecution'; [long]$r1.Id | Should -Be ([long]$a.Id); $r1.State | Should -Be 'Running'
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET State = N'Done', Outcome = N'Succeeded' WHERE Id = @i" @{ i = [long]$a.Id } 'nonquery')
            foreach ($x in 'caj-si-flow-b', 'caj-si-flow-c', 'caj-si-flow-a') {
                $r2 = $ctl.Enqueue((New-RetryRequest $x))
                $r2.Outcome | Should -Be 'SameExecution' -Because $x; [long]$r2.Id | Should -Be ([long]$a.Id); $r2.State | Should -Be 'Done'
            }
            [int](& $iv $db 'SELECT COUNT(*) FROM cfg.PipelineQueue' @{} 'scalar') | Should -Be 1 -Because 'no request duplicated, none lost'
            # a name a prefix of another is not taken for it ('|' bounds every name)
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow'))).Outcome | Should -Be 'Queued'
            # another execution, no execution: as before
            ($ctl.Enqueue((New-RetryRequest '' 'step' 'asset-datasync'))).Outcome | Should -Be 'Queued'
            [int](& $iv $db 'SELECT COUNT(*) FROM cfg.PipelineQueue WHERE AlsoExecutions IS NOT NULL' @{} 'scalar') | Should -Be 1
        } finally { Remove-RetryDb $db }
    }

    It '(j4 b) #1760: the beat-requeue copy names no execution and keeps no later ones -- they stay on the original; the copy is never lost' {
        $db = New-RetryDb -WithExecution -WithAlso
        try {
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            $ctl = New-SIPipelineSqlControl -Invoke $seam
            $a = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))).Outcome | Should -Be 'Deduplicated'
            # the drain's requeue: the original Done 'Requeued', its copy (the row as read by Next) queued again
            $next = $ctl.NextQueued()
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET State = N'Done', Outcome = N'Requeued' WHERE Id = @i" @{ i = [long]$a.Id } 'nonquery')
            $back = $next; $back.Id = 0
            if ($back.PSObject.Properties['Execution']) { $back.Execution = '' }
            if ($back.PSObject.Properties['AlsoExecutions']) { $back.AlsoExecutions = [string[]]@() }
            $copy = $ctl.Enqueue($back)
            $copy.Outcome | Should -Be 'Queued'
            (& $iv $db 'SELECT Execution FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$copy.Id } 'scalar') -is [DBNull] | Should -BeTrue
            (& $iv $db 'SELECT AlsoExecutions FROM cfg.PipelineQueue WHERE Id = @i' @{ i = [long]$copy.Id } 'scalar') -is [DBNull] | Should -BeTrue
            $rb = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))
            $rb.Outcome | Should -Be 'SameExecution'; [long]$rb.Id | Should -Be ([long]$a.Id) -Because 'the later execution stays on the original, as the first does'
            [string](& $iv $db "SELECT State FROM cfg.PipelineQueue WHERE Id = @i" @{ i = [long]$copy.Id } 'scalar') | Should -Be 'Queued' -Because 'the copy still waits to run'
        } finally { Remove-RetryDb $db }
    }

    It '(j5) #1760: a database without the 3.1.110 column (the update has not reached it) dedups as 3.1.109; a name with ''|'' is never written into the list' {
        $db = New-RetryDb -WithExecution
        try {
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            $ctl = New-SIPipelineSqlControl -Invoke $seam
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))).Outcome | Should -Be 'Queued'
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))).Outcome | Should -Be 'Deduplicated'
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-b'))).Outcome | Should -Be 'Deduplicated' -Because 'without the column a later execution is not kept (3.1.109)'
        } finally { Remove-RetryDb $db }
        $db = New-RetryDb -WithExecution -WithAlso
        try {
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            $ctl = New-SIPipelineSqlControl -Invoke $seam
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))).Outcome | Should -Be 'Queued'
            ($ctl.Enqueue((New-RetryRequest 'x|y'))).Outcome | Should -Be 'Deduplicated'
            (& $iv $db 'SELECT AlsoExecutions FROM cfg.PipelineQueue' @{} 'scalar') -is [DBNull] | Should -BeTrue -Because 'a name with the separator is never kept (it could match another)'
            # the 2000-character bound: a list that is full keeps the row as it is (the request is still served -- Deduplicated)
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET AlsoExecutions = N'|' + REPLICATE(N'z', 1990) + N'|'" @{} 'nonquery')
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-long'))).Outcome | Should -Be 'Deduplicated'
            [int](& $iv $db 'SELECT LEN(AlsoExecutions) FROM cfg.PipelineQueue' @{} 'scalar') | Should -Be 1992
        } finally { Remove-RetryDb $db }
    }

    It '(j2) a table without the column (a database the update has not reached): EnqueueExecution compiles and queues as before' {
        $db = New-RetryDb
        try {
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            $ctl = New-SIPipelineSqlControl -Invoke $seam
            $a = $ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))
            $a.Outcome | Should -Be 'Queued'
            [void](& $iv $db "UPDATE cfg.PipelineQueue SET State = N'Done' WHERE Id = @i" @{ i = [long]$a.Id } 'nonquery')
            ($ctl.Enqueue((New-RetryRequest 'caj-si-flow-a'))).Outcome | Should -Be 'Queued'
        } finally { Remove-RetryDb $db }
    }

    It '(j3) THE UPDATER''S SCHEMA STEP adds the column and its index to an install that lacks them -- its rows kept -- and again is a no-op' {
        # the release before: the same schema files without the 3.1.109 blocks
        $old = Join-Path ([IO.Path]::GetTempPath()) ('siretry-old-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $db = 'siretry_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        try {
            New-Item -ItemType Directory -Force -Path (Join-Path $old 'sql') | Out-Null
            foreach ($f in Get-SIProSchemaFileList) { Copy-Item -LiteralPath (Join-Path $script:SIRoot $f.File) -Destination (Join-Path $old $f.File) }
            $was = [regex]::Replace($script:Pro, '(?s)\r?\n-- 3\.1\.109 \(live 2026-12-20\): the job execution that asked.*?CREATE INDEX IX_PipelineQueue_Execution ON cfg\.PipelineQueue \(Execution\);\r?\n', "`n")
            $was | Should -Not -Be $script:Pro -Because 'the release before had no Execution column'
            $was | Should -Not -Match "COL_LENGTH\('cfg\.PipelineQueue', 'Execution'\)"
            # 3.1.110 (#1760): nor the later executions' column
            $was2 = [regex]::Replace($was, '(?s)\r?\n-- 3\.1\.110 \(#1760\): the LATER job executions.*?CREATE INDEX IX_PipelineQueue_AlsoExecutions ON cfg\.PipelineQueue [^\r\n]*;\r?\n', "`n")
            $was2 | Should -Not -Be $was
            $was = $was2
            $was | Should -Not -Match 'AlsoExecutions'
            [IO.File]::WriteAllText((Join-Path $old 'sql/si-pro-settings.sql'), $was)
            [void](& $script:SqlInv 'master' "CREATE DATABASE [$db]" @{} 'nonquery')
            $iv = $script:SqlInv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params $Mode }.GetNewClosure()
            # the install as the release before left it, with a request in its queue
            (Invoke-SIProSchemaApply -SIRoot $old -Invoke $seam -Log { }).Action | Should -Be 'applied'
            ((& $iv $db "SELECT COL_LENGTH('cfg.PipelineQueue', 'Execution')" @{} 'scalar') -is [DBNull]) | Should -BeTrue -Because 'the release before had no Execution column'
            [void](& $iv $db "INSERT cfg.PipelineQueue (Scope, Trg, RequestedBy) VALUES (N'pipeline', N'manual', N'someone');" @{} 'nonquery')
            # the update: the ONE apply the updater's database step runs, from this release
            $r = Invoke-SIProSchemaApply -SIRoot $script:SIRoot -Invoke $seam -Log { }
            $r.Action | Should -Be 'applied'
            [int](& $iv $db "SELECT COL_LENGTH('cfg.PipelineQueue', 'Execution')" @{} 'scalar') | Should -Be 256 -Because 'NVARCHAR(128)'
            [int](& $iv $db "SELECT COUNT(*) FROM sys.indexes WHERE name = 'IX_PipelineQueue_Execution' AND object_id = OBJECT_ID('cfg.PipelineQueue')" @{} 'scalar') | Should -Be 1
            [int](& $iv $db 'SELECT COUNT(*) FROM cfg.PipelineQueue WHERE Execution IS NULL' @{} 'scalar') | Should -Be 1 -Because 'the request that waited is kept'
            [int](& $iv $db "SELECT COL_LENGTH('cfg.PipelineQueue', 'AlsoExecutions')" @{} 'scalar') | Should -Be 4000 -Because '3.1.110: NVARCHAR(2000)'
            [int](& $iv $db "SELECT COUNT(*) FROM sys.indexes WHERE name = 'IX_PipelineQueue_AlsoExecutions' AND object_id = OBJECT_ID('cfg.PipelineQueue') AND has_filter = 1" @{} 'scalar') | Should -Be 1
            [int](& $iv $db 'SELECT COUNT(*) FROM cfg.PipelineQueue WHERE AlsoExecutions IS NULL' @{} 'scalar') | Should -Be 1
            # again: replay-safe
            (Invoke-SIProSchemaApply -SIRoot $script:SIRoot -Invoke $seam -Log { }).Action | Should -Be 'applied'
            # and the new statement works on the updated install
            ((New-SIPipelineSqlControl -Invoke $seam).Enqueue((New-RetryRequest 'caj-si-flow-a' 'step' 'asset-datasync'))).Outcome | Should -Be 'Queued'
        } finally {
            Remove-RetryDb $db
            Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'the updater''s database step runs this ONE apply (the same files, the same order)' {
        $u = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterDatabase.ps1')
        $u | Should -Match 'Invoke-SIProSchemaApply '
    }
}
