#Requires -Version 5.1
<#
    #1101 STOP THE RUNNING RUN, THEN UPDATE (setup\Stop-SIRunAndUpdate.ps1 + setup\_shared\SI-StopRunAndUpdate.ps1).
    Live 2026-11-04: a support session cancelled the running run and started the updater at the same moment; the cancel took
    minutes to stop the run's executions, the updater saw the run still going and stepped aside. Proven here on a fake
    install (ARM, the Pro database, the update state, the clock -- all stubs in SCRIPT scope):
      * the plan, with and without a running run (only output without -Apply; nothing started);
      * THE ORDER: the updater is never started before the stop is confirmed (executions stay Running for N polls);
      * the limit: not confirmed in time = stop, say what still runs, no updater;
      * -SkipUpdate; the version read back (updated / stepped aside); no run running = straight to the update;
      * it never starts a pipeline step (only caj-si-flow with SI_FLOW_CANCEL=1 and the updater are ever started);
      * the one start-body builder (New-SIJobStartTemplate) and the updater's body unchanged.
      * #1158: a cancel only on a run the run record NAMES (read, with its id) -- a record that could not be read means
        nothing is cancelled and nothing is started (refused-run-unread), in a Support session after a read through the
        support grant; the real script path wired to that decision.
    Offline; PS 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-StopRunAndUpdate.ps1'))
    $script:Sub = '22222222-2222-2222-2222-222222222222'
    $script:Rg = 'rg-si-test'
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-11-04T10:00:00', 'Utc')

    # the update client's reader (Pro; not loaded here): the stub reads the fake state JSON
    function Get-SIInvardiaUpdateStatus {
        param([AllowNull()][string]$Json)
        $o = $Json | ConvertFrom-Json
        [pscustomobject]@{ Code = $o.code; LastCheckUtc = $o.lastCheckUtc; LastError = ''; Summary = 'state'; Holds = @() }
    }

    function New-TestJob {
        param([string]$Name, [hashtable]$Env = @{}, [hashtable]$Tags = @{})
        $envList = @([pscustomobject]@{ name = 'SI_KEEP'; value = 'kept' }, [pscustomobject]@{ name = 'SI_SECRET'; secretRef = 'a-secret' })
        foreach ($k in $Env.Keys) { $envList += [pscustomobject]@{ name = $k; value = $Env[$k] } }
        [pscustomobject]@{ name = $Name; id = ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $script:Sub, $script:Rg, $Name)
            tags = [pscustomobject]$Tags
            properties = [pscustomobject]@{ configuration = [pscustomobject]@{ replicaTimeout = 3600 }
                template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'main'; image = 'acr.azurecr.io/si:1'; env = $envList; resources = [pscustomobject]@{ cpu = 1; memory = '2Gi' } }) } } }
    }
    function New-TestExec { param([string]$Name, [string]$Status = 'Running', [datetime]$Start)
        [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ status = $Status; startTime = $Start.ToString('o'); endTime = $null } } }
    function Stop-TestExec { param($Exec, [string]$Status = 'Stopped') $Exec.properties.status = $Status; $Exec.properties.endTime = $script:W.Clock.ToString('o') }

    # THE FAKE INSTALL. -Running: a run is going (runner + the identity step + a worker). After the cancel starts, the cancel
    # execution ends after -CancelPolls polls (the run then reads Cancelled, the runner stops) and the run's executions after
    # -StepPolls more (-NeverStop: never). The updater ends after -UpdPolls polls: installs -UpdTo, or steps aside (-UpdSkips).
    function New-TestWorld {
        param([bool]$Running = $true, [int]$CancelPolls = 1, [int]$StepPolls = 3, [switch]$NeverStop, [int]$UpdPolls = 2, [string]$UpdTo = '3.0.41', [switch]$UpdSkips)
        $jobs = @(
            (New-TestJob 'caj-si-flow' @{ SI_SQL_SERVER = 'server.database.windows.net'; SI_SQL_DATABASE = 'sqldb-x' })
            (New-TestJob 'caj-si-identity'); (New-TestJob 'caj-si-azure-producer'); (New-TestJob 'caj-si-azure-worker'); (New-TestJob 'caj-si-asset-datasync')
            (New-TestJob 'caj-si-heartbeat')
            (New-TestJob 'caj-si-updater' @{ SI_UPDATER_RING = '2'; SI_UPDATER_KEY_VAULT = 'kv-x' } @{ 'si-installed' = '3.0.40'; 'si-installed-utc' = '2026-11-01T18:30:00Z' })
        )
        $ex = @{}; foreach ($j in $jobs) { $ex[[string]$j.name] = New-Object System.Collections.Generic.List[object] }
        $ex['caj-si-heartbeat'].Add((New-TestExec 'caj-si-heartbeat-h1' 'Running' $script:T0.AddMinutes(-1)))   # never a step
        $ex['caj-si-flow'].Add((New-TestExec 'caj-si-flow-old' 'Succeeded' $script:T0.AddDays(-1)))
        $run = [ordered]@{ FlowRunId = 'run-7'; State = 'Succeeded'; Trg = 'schedule'; StartedUtc = $script:T0.AddDays(-1); Step = '' }
        if ($Running) {
            $ex['caj-si-flow'].Add((New-TestExec 'caj-si-flow-runner' 'Running' $script:T0.AddHours(-2)))
            $ex['caj-si-identity'].Add((New-TestExec 'caj-si-identity-s1' 'Running' $script:T0.AddMinutes(-40)))
            $ex['caj-si-azure-worker'].Add((New-TestExec 'caj-si-azure-worker-w1' 'Running' $script:T0.AddMinutes(-30)))
            $run = [ordered]@{ FlowRunId = 'run-8'; State = 'Running'; Trg = 'schedule'; StartedUtc = $script:T0.AddHours(-2); Step = 'identity' }
        }
        $script:W = @{ Jobs = $jobs; Ex = $ex; Run = $run; Clock = $script:T0; Calls = (New-Object System.Collections.Generic.List[object]); Audit = (New-Object System.Collections.Generic.List[string])
                       CancelPolls = $CancelPolls; StepPolls = $StepPolls; NeverStop = [bool]$NeverStop; UpdPolls = $UpdPolls; UpdTo = $UpdTo; UpdSkips = [bool]$UpdSkips
                       CancelExec = $null; CancelAge = 0; UpdExec = $null; UpdAge = 0; AtUpdaterStart = $null; StateCheckUtc = $script:T0.AddHours(-20); StateAction = 'update' }
    }

    # one poll of time: the fake install moves on
    $script:Tick = {
        $w = $script:W
        if ($w.CancelExec) {
            $w.CancelAge++
            if ($w.CancelAge -eq $w.CancelPolls) {
                Stop-TestExec $w.CancelExec 'Succeeded'
                $w.Run.State = 'Cancelled'
                foreach ($e in @($w.Ex['caj-si-flow'] | Where-Object { $_.name -eq 'caj-si-flow-runner' })) { Stop-TestExec $e }
            }
            if (-not $w.NeverStop -and $w.CancelAge -ge ($w.CancelPolls + $w.StepPolls)) {
                foreach ($j in 'caj-si-identity', 'caj-si-azure-worker') { foreach ($e in @($w.Ex[$j] | Where-Object { $_.properties.status -eq 'Running' })) { Stop-TestExec $e } }
            }
        }
        # #1150: a young wake-up of the runner (W.Wake) ends after W.WakePolls polls
        if ($w.Wake) { $w.WakeAge++; if ($w.WakeAge -ge $w.WakePolls -and $w.Wake.properties.status -eq 'Running') { Stop-TestExec $w.Wake 'Succeeded' } }
        # live 2026-11-14: the runner's normal cadence -- every poll the wake-up ends and a NEW one starts
        if ($w.WakeRenew -and $w.Wake) {
            if ($w.Wake.properties.status -eq 'Running') { Stop-TestExec $w.Wake 'Succeeded' }
            $w.WakeN++; $w.Wake = New-TestExec ('caj-si-flow-wake{0}' -f $w.WakeN) 'Running' $w.Clock; $w.Ex['caj-si-flow'].Add($w.Wake)
        }
        # live 2026-11-14: ANOTHER updater execution holds the update and installs it after W.OtherPolls polls
        if ($w.OtherExec) {
            $w.OtherAge++
            if ($w.OtherAge -eq $w.OtherPolls) {
                Stop-TestExec $w.OtherExec 'Succeeded'
                $u = @($w.Jobs | Where-Object { $_.name -eq 'caj-si-updater' })[0]
                $u.tags.'si-installed' = $w.UpdTo; $w.StateAction = 'applied'; $w.StateCheckUtc = $w.Clock
            }
        }
        if ($w.UpdExec) {
            $w.UpdAge++
            if ($w.UpdAge -eq $w.UpdPolls) {
                Stop-TestExec $w.UpdExec 'Succeeded'
                $u = @($w.Jobs | Where-Object { $_.name -eq 'caj-si-updater' })[0]
                $w.StateCheckUtc = $w.Clock
                if ($w.UpdSkips) { $u.tags | Add-Member -NotePropertyName 'si-update-waits' -NotePropertyValue ('{0:yyyy-MM-ddTHH:mm:ssZ}|{0:yyyy-MM-ddTHH:mm:ssZ}|run|a pipeline run is going (run-9)' -f $w.Clock) -Force; $w.StateAction = 'waiting' }
                else { $u.tags.'si-installed' = $w.UpdTo; $w.StateAction = 'applied' }
            }
        }
    }
    $script:Sleep = { param($s) $script:W.Clock = $script:W.Clock.AddSeconds($s); & $script:Tick }
    $script:Now = { $script:W.Clock }

    $script:Arm = {
        param([string]$Method, [string]$Path, $Body)
        $w = $script:W
        $w.Calls.Add([pscustomobject]@{ Method = $Method; Path = $Path; Body = $Body; At = $w.Clock })
        $p = $Path -replace '\?.*$', ''
        if ($Method -eq 'GET' -and $p -match '/providers/Microsoft\.App/jobs$') { return [pscustomobject]@{ value = @($w.Jobs) } }
        if ($Method -eq 'GET' -and $p -match '/jobs/([^/]+)/executions$') { $k = [string]$Matches[1]; $list = $w['Ex'][$k]; return [pscustomobject]@{ value = $(if ($null -ne $list) { $list.ToArray() } else { @() }) } }
        if ($Method -eq 'GET' -and $p -match '/jobs/([^/]+)$') { return @($w.Jobs | Where-Object { $_.name -eq $Matches[1] })[0] }
        if ($Method -eq 'POST' -and $p -match '/jobs/([^/]+)/start$') {
            $job = $Matches[1]
            $name = '{0}-z{1}' -f $job, ($w.Calls.Count)
            $e = New-TestExec $name 'Running' $w.Clock
            if ($job -eq 'caj-si-updater' -and $w.OtherUpd -and -not $w.OtherExec) {
                # the scheduled updater started a moment before this one
                $w.OtherExec = New-TestExec 'caj-si-updater-scheduled' 'Running' $w.Clock.AddSeconds(-28); $w.Ex['caj-si-updater'].Add($w.OtherExec)
            }
            if ($job -eq 'caj-si-updater') {
                # what runs at the moment the updater is started (the run's jobs and the runner; the heartbeat is not one)
                $w.AtUpdaterStart = @(foreach ($k in @($w.Ex.Keys)) { if ($k -notin 'caj-si-heartbeat', 'caj-si-updater') { foreach ($x in @($w.Ex[$k] | Where-Object { $_.properties.status -eq 'Running' })) { '{0} {1}' -f $k, $x.name } } })
                $w.UpdExec = $e
            } elseif ($job -eq 'caj-si-flow') { $w.CancelExec = $e }
            $w.Ex[$job].Add($e)
            return [pscustomobject]@{ name = $name; id = ('{0}/executions/{1}' -f $p, $name) }
        }
        throw ('unexpected ARM call: {0} {1}' -f $Method, $Path)
    }

    $script:Sql = {
        param([string]$Query, $Params, [string]$Mode)
        $w = $script:W
        if ($Query -match 'INSERT cfg\.AuditEvent') { $w.Audit.Add([string]$Params['Action']); return 'Saved' }
        # #1150: the stored pipeline (W.Def = its JSON; none = no row)
        if ($Query -match 'FROM cfg\.JobFlow WHERE FlowId') { if ($w.Def) { return , @(@{ DefinitionJson = $w.Def; Mode = 'flow' }) }; return , @() }
        # #1150: a run that starts AFTER the plan -- from the W.StartRunOnRead-th read of the run record on
        if ($Query -match 'SELECT TOP \(1\) \* FROM cfg\.FlowRun' -and $w.StartRunOnRead) {
            $w.RunReads++
            if ($w.RunReads -ge $w.StartRunOnRead -and $w.Run.FlowRunId -ne 'run-9') { $w.Run = [ordered]@{ FlowRunId = 'run-9'; State = 'Running'; Trg = 'schedule'; StartedUtc = $w.Clock.AddSeconds(55); Step = '' } }
        }
        if ($Query -match 'FROM cfg\.FlowStepRun WHERE FlowRunId = @FlowRunId') {
            if (-not $w.Run.Step) { return , @() }
            return , @(@{ StepOrder = 2; GroupNo = 2; Job = $w.Run.Step; Stage = 'collect'; State = $(if ($w.Run.State -eq 'Running') { 'Running' } else { 'Interrupted' }); Execution = 'caj-si-identity-s1'
                          StartedUtc = $script:T0.AddMinutes(-40); EndedUtc = $null; ErrorClass = ''; Error = ''; Attempts = 1; RetryReason = '' })
        }
        if ($Query -match 'SELECT TOP \(1\) \* FROM cfg\.FlowRun') {
            return , @(@{ FlowRunId = $w.Run.FlowRunId; Day = '2026-11-04'; Trg = $w.Run.Trg; FromStep = ''; State = $w.Run.State; StartedUtc = $w.Run.StartedUtc; EndedUtc = $null; HeartbeatUtc = $null
                          StopReason = ''; SlotUtc = $null; LastSlotUtc = $null; Note = ''; Scope = 'pipeline'; Target = ''; RequestedBy = ''; RequestId = 0; Version = '3.0.40'; CancelledBy = '' })
        }
        throw ('unexpected SQL: ' + $Query)
    }
    $script:ReadState = { '{{"code":{{"lastVersion":"3.0.41","lastSequence":41,"lastRing":"2","lastAction":"{0}","hold":""}},"lastCheckUtc":"{1:o}"}}' -f $script:W.StateAction, $script:W.StateCheckUtc }

    function Invoke-TestRun {
        param([switch]$Apply, [switch]$SkipUpdate, [int]$TimeoutMinutes = 30, [string]$RunId = '', [switch]$NoSql)
        $script:Said = New-Object System.Collections.Generic.List[string]
        $a = @{ Arm = $script:Arm; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Reason = 'the run hangs on the old release'; RunId = $RunId
                SkipUpdate = $SkipUpdate; Apply = $Apply; TimeoutMinutes = $TimeoutMinutes; PollSeconds = 30; By = 'support (test)'
                ReadUpdateState = $script:ReadState; Sleep = $script:Sleep; Now = $script:Now; Say = { param($l, $c) $script:Said.Add($l) } }
        if ($NoSql) { $a.SqlWhy = 'the database does not answer from here (test)' } else { $a.Sql = $script:Sql }
        Invoke-SIStopRunAndUpdate @a
    }
    function Get-StartCalls { @($script:W.Calls | Where-Object { $_.Method -eq 'POST' -and $_.Path -match '/start' }) }
    function Get-BodyEnv { param($Body) $h = @{}; foreach ($e in @($Body.containers[0].env)) { $h[[string]$e.name] = $(if ($e.PSObject.Properties['value']) { [string]$e.value } else { '@' + [string]$e.secretRef }) }; $h }
}

Describe '0. the plan (the only output without -Apply)' -Tag 'none' {
    It 'a running run: its id, trigger, step and age, every running execution, the versions, what will happen -- nothing started' {
        New-TestWorld -Running $true
        $r = Invoke-TestRun
        $r.Mode | Should -Be 'plan'; $r.Outcome | Should -Be 'plan'; $r.ExitCode | Should -Be 0
        $txt = $script:Said -join "`n"
        $txt | Should -Match 'running run    : run-8 -- trigger schedule, step identity, started 2026-11-04 08:00Z \(2 h 0 min ago\)'
        $txt | Should -Match 'executing      : caj-si-identity' -Because ($script:Said -join ' || ')
        $txt | Should -Match 'executing      : caj-si-flow caj-si-flow-runner \(2 h 0 min\)  \[the pipeline runner\]'
        $txt | Should -Match 'executing      : caj-si-identity caj-si-identity-s1 \(40 min\)'
        $txt | Should -Match 'executing      : caj-si-azure-worker caj-si-azure-worker-w1 \(30 min\)'
        $txt | Should -Not -Match 'heartbeat' -Because 'the heartbeat is never a step of a run'
        $txt | Should -Match 'installed      : 3\.0\.40'
        $txt | Should -Match 'ring serves    : 3\.0\.41 \(sequence 41, ring 2'
        $txt | Should -Match 'will           : 1\. cancel: start caj-si-flow once with SI_FLOW_CANCEL=1, SI_FLOW_CANCEL_RUN=run-8'
        $txt | Should -Match 'will           : 2\. wait up to 30 min'
        $txt | Should -Match 'will           : 3\. read the run state AGAIN, then start caj-si-updater once'
        $txt | Should -Match 'limit          : 30 min'
        $txt | Should -Match 'PLAN ONLY -- nothing was started'
        @(Get-StartCalls).Count | Should -Be 0
        $script:W.Audit.Count | Should -Be 0
    }
    It 'no running run: says none, steps 1-2 will be skipped -- nothing started' {
        New-TestWorld -Running $false
        $r = Invoke-TestRun
        $txt = $script:Said -join "`n"
        $txt | Should -Match 'running run    : none -- the last run run-7 is succeeded'
        $txt | Should -Match 'executing      : nothing'
        $txt | Should -Match 'will           : 1-2\. skipped: no pipeline run is running'
        @(Get-StartCalls).Count | Should -Be 0
        $r.Outcome | Should -Be 'plan'
    }
    It '#1158: the run record cannot be read here: said, and refused -- nothing started, even in the plan' {
        New-TestWorld -Running $true
        $r = Invoke-TestRun -NoSql
        $r.Outcome | Should -Be 'refused-run-unread'; $r.ExitCode | Should -Be 1
        ($script:Said -join "`n") | Should -Match 'running run    : NOT READ -- the database does not answer from here \(test\); nothing is stopped or started'
        @(Get-StartCalls).Count | Should -Be 0
    }
    It '-RunId of another run than the running one: refused, nothing started' {
        New-TestWorld -Running $true
        $r = Invoke-TestRun -RunId 'run-5' -Apply
        $r.Outcome | Should -Be 'refused'; $r.ExitCode | Should -Be 1
        $r.Summary | Should -Match 'run run-5 is not the running run \(run-8 is\)'
        @(Get-StartCalls).Count | Should -Be 0
    }
}

Describe 'THE ORDER: the updater is never started before the stop is confirmed' {
    It 'the run''s executions stay Running for 3 polls after the cancel: the updater starts only once nothing of the run executes' {
        New-TestWorld -Running $true -CancelPolls 1 -StepPolls 3 -UpdPolls 2
        $r = Invoke-TestRun -Apply
        $starts = @(Get-StartCalls)
        $starts.Count | Should -Be 2
        $starts[0].Path | Should -Match '/jobs/caj-si-flow/start'
        $starts[1].Path | Should -Match '/jobs/caj-si-updater/start'
        @($script:W.AtUpdaterStart) | Should -BeNullOrEmpty -Because 'nothing of the run may execute when the updater starts'
        $script:W.CancelExec.properties.status | Should -Be 'Succeeded'
        $script:W.Run.State | Should -Be 'Cancelled'
        # it waited: at least the 4 polls the run needed to stop (1 for the cancel + 3 for the executions)
        ($starts[1].At - $starts[0].At).TotalSeconds | Should -BeGreaterOrEqual (4 * 30)
        ($script:Said -join "`n") | Should -Match '   waiting \(\d+ of 30 min\): cancel execution .*still executing: .*caj-si-identity caj-si-identity-s1'
        ($script:Said -join "`n") | Should -Match '2\. WAIT: confirmed stopped -- the cancel execution caj-si-flow-z\d+ ended Succeeded; run run-8 reads Cancelled; no job of the run executing \(read back\)'
        $r.Outcome | Should -Be 'updated'
    }
    It 'the cancel is the product''s: caj-si-flow once, its own environment kept, SI_FLOW_CANCEL=1 + the reason + who + the run' {
        New-TestWorld -Running $true
        $null = Invoke-TestRun -Apply
        $c = @(Get-StartCalls)[0]
        $env = Get-BodyEnv $c.Body
        $env['SI_FLOW_CANCEL'] | Should -Be '1'
        $env['SI_FLOW_CANCEL_REASON'] | Should -Be 'the run hangs on the old release'
        $env['SI_AUDIT_STARTED_BY'] | Should -Be 'support (test)'
        $env['SI_FLOW_CANCEL_RUN'] | Should -Be 'run-8'
        $env['SI_KEEP'] | Should -Be 'kept'; $env['SI_SECRET'] | Should -Be '@a-secret'
        $env['SI_SQL_SERVER'] | Should -Be 'server.database.windows.net'
        ($script:Said -join "`n") | Should -Match '1\. CANCEL: caj-si-flow started once with SI_FLOW_CANCEL=1 for run run-8 -- execution caj-si-flow-z\d+ \(read back: Running\); audit: job\.flowrun\.cancel written'
    }
    It 'framework UPDATE-NOW: -CancelEnv marks the cancel forced (SI_FLOW_CANCEL_FORCED=1) and never replaces the cancel''s own values; -SkipUpdate starts no updater' {
        New-TestWorld -Running $true
        $script:Said = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIStopRunAndUpdate -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Reason 'forced update to 3.1.60: owner' -Apply -SkipUpdate -PollSeconds 30 -By 'SecurityInsight update (forced)' `
                 -Sql $script:Sql -ReadUpdateState $script:ReadState -Sleep $script:Sleep -Now $script:Now -Say { param($l, $c) $script:Said.Add($l) } `
                 -CancelEnv @{ SI_FLOW_CANCEL_FORCED = '1'; SI_FLOW_CANCEL = '0'; SI_FLOW_CANCEL_RUN = 'run-x' }
        $r.Outcome | Should -Be 'stopped'
        $starts = @(Get-StartCalls)
        $starts.Count | Should -Be 1 -Because 'only the cancel is started'
        $env = Get-BodyEnv $starts[0].Body
        $env['SI_FLOW_CANCEL_FORCED'] | Should -Be '1'
        $env['SI_FLOW_CANCEL'] | Should -Be '1'
        $env['SI_FLOW_CANCEL_RUN'] | Should -Be 'run-8'
        $env['SI_AUDIT_STARTED_BY'] | Should -Be 'SecurityInsight update (forced)'
    }
    It 'review 3.1.60 B#2: -StepFilter / -OnlyRunExecutions -- a job outside the set, or an execution older than the run, never holds the confirmation' {
        $mk = {
            New-TestWorld -Running $true
            # a config backup that never ends, and an identity execution that started long before the run (never stopped by the cancel)
            $script:W.Jobs += (New-TestJob 'caj-si-config-backup'); $script:W.Ex['caj-si-config-backup'] = New-Object System.Collections.Generic.List[object]
            $script:W.Ex['caj-si-config-backup'].Add((New-TestExec 'caj-si-config-backup-b1' 'Running' $script:T0.AddMinutes(-5)))
            $script:W.Ex['caj-si-asset-datasync'].Add((New-TestExec 'caj-si-asset-datasync-old' 'Running' $script:T0.AddHours(-10)))
        }
        $args0 = @{ Arm = $script:Arm; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Reason = 'forced update to 3.1.60: owner'; Apply = $true; SkipUpdate = $true; PollSeconds = 30; TimeoutMinutes = 5
                    Sql = $script:Sql; ReadUpdateState = $script:ReadState; Sleep = $script:Sleep; Now = $script:Now; Say = { param($l, $c) } }
        & $mk
        (Invoke-SIStopRunAndUpdate @args0).Outcome | Should -Be 'timeout' -Because 'without the set, the backup and the old execution hold the confirmation'
        & $mk
        $r = Invoke-SIStopRunAndUpdate @args0 -StepFilter { param($n) $n -notmatch 'config-backup' } -OnlyRunExecutions
        $r.Outcome | Should -Be 'stopped'
    }
    It 'each step has its line, and both starts are on the audit trail' {
        New-TestWorld -Running $true
        $null = Invoke-TestRun -Apply
        foreach ($s in '== 0. PLAN', '1. CANCEL:', '2. WAIT:', '3. START:', '4. WAIT:', '5. SUMMARY:') { @($script:Said | Where-Object { $_.StartsWith($s) }).Count | Should -Be 1 -Because $s }
        @($script:W.Audit) | Should -Be @('job.flowrun.cancel', 'job.execution.start')
    }
    It 'the audit row cannot be written (the database refuses the write, the run record reads): said, the run goes on' {
        New-TestWorld -Running $true
        $noWrite = { param([string]$Query, $Params, [string]$Mode) if ($Query -match 'INSERT cfg\.AuditEvent') { throw 'The INSERT permission was denied on the object ''AuditEvent''.' }; & $script:Sql $Query $Params $Mode }
        $script:Said = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIStopRunAndUpdate -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Reason 'the run hangs on the old release' -Apply -PollSeconds 30 -By 'support (test)' `
                 -Sql $noWrite -ReadUpdateState $script:ReadState -Sleep $script:Sleep -Now $script:Now -Say { param($l, $c) $script:Said.Add($l) }
        ($script:Said -join "`n") | Should -Match 'audit: job\.flowrun\.cancel NOT written'
        $r.Outcome | Should -Be 'updated'
        @($script:W.AtUpdaterStart) | Should -BeNullOrEmpty
    }
}

Describe 'the limit: not confirmed in time = stop, say what still runs, never the updater' {
    It 'executions that never stop: after -TimeoutMinutes the run stops here and the updater is NOT started' {
        New-TestWorld -Running $true -NeverStop
        $r = Invoke-TestRun -Apply -TimeoutMinutes 3
        $r.Outcome | Should -Be 'timeout'; $r.ExitCode | Should -Be 1
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 0
        $line = @($script:Said | Where-Object { $_ -like '2. WAIT:*' })[0]
        $line | Should -Match 'NOT confirmed stopped after 3 min -- still: '
        $line | Should -Match 'caj-si-identity caj-si-identity-s1'
        $line | Should -Match 'caj-si-azure-worker caj-si-azure-worker-w1'
        $line | Should -Match 'the updater was NOT started'
        $r.Summary | Should -Match 'the updater was not started'
        @($r.Started | ForEach-Object Job) | Should -Be @('caj-si-flow')
    }
}

Describe '-SkipUpdate, no run running, the version read back' {
    It '-SkipUpdate: stops and confirms, never starts the updater' {
        New-TestWorld -Running $true
        $r = Invoke-TestRun -Apply -SkipUpdate
        $r.Outcome | Should -Be 'stopped'; $r.ExitCode | Should -Be 0
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 0
        $r.Summary | Should -Match '^stopped run run-8 at step identity; update not started \(-SkipUpdate\); nothing else was started$'
    }
    It 'no run running: steps 1-2 skipped and said, straight to the update -- caj-si-flow is never started' {
        New-TestWorld -Running $false
        $r = Invoke-TestRun -Apply
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-flow' }).Count | Should -Be 0
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 1
        ($script:Said -join "`n") | Should -Match '1-2\. skipped: no pipeline run is running -- nothing was cancelled'
        $r.Outcome | Should -Be 'updated'
    }
    It '-RunId of a run that is not running: never touched, straight to the update' {
        New-TestWorld -Running $false
        $r = Invoke-TestRun -Apply -RunId 'run-7'
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-flow' }).Count | Should -Be 0
        ($script:Said -join "`n") | Should -Match '1-2\. skipped: no pipeline run is running \(run run-7 is not running\)'
        $r.Outcome | Should -Be 'updated'
    }
    It 'updated: "updated a -> b" read back from the updater job''s si-installed' {
        New-TestWorld -Running $true -UpdTo '3.0.41'
        $r = Invoke-TestRun -Apply
        $r.Outcome | Should -Be 'updated'; $r.ExitCode | Should -Be 0
        $r.Summary | Should -Match '^stopped run run-8 at step identity; updated 3\.0\.40 -> 3\.0\.41 \(read back: the updater job''s si-installed\); nothing else was started$'
        ($script:Said -join "`n") | Should -Match '3\. START: caj-si-updater started once \(update now\) -- execution caj-si-updater-z\d+ \(read back: Running\); audit: job\.execution\.start written'
    }
    It 'not updated: the updater''s own outcome (it stepped aside, its check) -- never "updated"' {
        New-TestWorld -Running $true -UpdSkips
        $r = Invoke-TestRun -Apply
        $r.Outcome | Should -Be 'not-updated'; $r.ExitCode | Should -Be 1
        $r.Summary | Should -Match 'not updated -- still 3\.0\.40: it stepped aside: a pipeline run is going \(run-9\)'
        $r.Summary | Should -Match 'its check of ring 2: waiting 3\.0\.41'
    }
    It 'the updater body is the update-now start: its own environment kept, SI_UPDATER_MODE = update-now' {
        New-TestWorld -Running $false
        $null = Invoke-TestRun -Apply
        $env = Get-BodyEnv (@(Get-StartCalls)[0].Body)
        $env['SI_UPDATER_MODE'] | Should -Be 'update-now'
        $env['SI_UPDATER_RING'] | Should -Be '2'; $env['SI_SECRET'] | Should -Be '@a-secret'
    }
}

Describe '#1150: -Apply reads the run state AGAIN right before it starts the updater (an install 2026-11-07: a run started a minute after the plan)' {
    It 'a run that started after the plan: the updater is NOT started, said, exit 1 -- nothing else started' {
        New-TestWorld -Running $false
        $script:W.StartRunOnRead = 2
        $r = Invoke-TestRun -Apply
        $r.Outcome | Should -Be 'run-started'; $r.ExitCode | Should -Be 1
        @(Get-StartCalls).Count | Should -Be 0 -Because 'neither the updater nor a cancel is started'
        $line = @($script:Said | Where-Object { $_ -like '3. READ AGAIN:*' })[0]
        $line | Should -Match 'pipeline run run-9 is running now .* it started after the plan'
        $line | Should -Match 'The updater was NOT started'
        $r.Summary | Should -Match 'the update is installed after that run by itself'
    }
    It 'after a cancel: the cancelled run itself never holds the start (it reads Cancelled), the updater starts' {
        New-TestWorld -Running $true
        $r = Invoke-TestRun -Apply
        $r.Outcome | Should -Be 'updated'
        ($script:Said -join "`n") | Should -Match '3\. READ AGAIN: no pipeline run is running'
    }
    It 'a young wake-up of the runner (the run record reads no run): waited for; it ends -> the updater starts' {
        New-TestWorld -Running $false
        $script:W.Wake = New-TestExec 'caj-si-flow-wake' 'Running' $script:T0.AddMinutes(-1); $script:W.WakePolls = 1; $script:W.WakeAge = 0
        $script:W.Ex['caj-si-flow'].Add($script:W.Wake)
        $r = Invoke-TestRun -Apply
        ($script:Said -join "`n") | Should -Match 'waiting before the start: a wake-up of the pipeline runner executes \(caj-si-flow caj-si-flow-wake'
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 1
        $r.Outcome | Should -Be 'updated'
    }
    It 'a wake-up that keeps running past the wait (it started a run): NOT started' {
        New-TestWorld -Running $false
        $script:W.Wake = New-TestExec 'caj-si-flow-wake' 'Running' $script:T0.AddSeconds(-30); $script:W.WakePolls = 999; $script:W.WakeAge = 0
        $script:W.Ex['caj-si-flow'].Add($script:W.Wake)
        $a = @{ Arm = $script:Arm; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Reason = 'the run hangs on the old release'; Apply = $true; PollSeconds = 30; By = 'support (test)'
                ReadUpdateState = $script:ReadState; Sleep = $script:Sleep; Now = $script:Now; Say = { param($l, $c) }; Sql = $script:Sql; WakeWaitMinutes = 2 }
        $r = Invoke-SIStopRunAndUpdate @a
        $r.Outcome | Should -Be 'run-started'
        $r.Summary | Should -Match 'still after 2 min'
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 0
    }
    It 'live 2026-11-14: the runner''s normal cadence (a NEW wake-up every poll, none starts a step) never holds the start: the updater starts' {
        New-TestWorld -Running $false
        $script:W.WakeN = 0; $script:W.WakeRenew = $true
        $script:W.Wake = New-TestExec 'caj-si-flow-wake0' 'Running' $script:T0.AddSeconds(-20); $script:W.WakePolls = 999; $script:W.WakeAge = 0
        $script:W.Ex['caj-si-flow'].Add($script:W.Wake)
        $a = @{ Arm = $script:Arm; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Reason = 'security release'; Apply = $true; PollSeconds = 30; By = 'support (test)'
                ReadUpdateState = $script:ReadState; Sleep = $script:Sleep; Now = $script:Now; Say = { param($l, $c) }; Sql = $script:Sql; WakeWaitMinutes = 2 }
        $r = Invoke-SIStopRunAndUpdate @a
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 1 -Because "outcome '$($r.Outcome)': $($r.Summary)"
        $r.Outcome | Should -Be 'updated'
    }
    It 'live 2026-11-14: the sign-in methods read (its own 15-minute schedule) is never a step of a run: it holds nothing' {
        New-TestWorld -Running $false
        $sm = New-TestJob 'caj-si-signin-methods'; $script:W.Jobs = @($script:W.Jobs) + $sm
        $script:W.Ex['caj-si-signin-methods'] = New-Object System.Collections.Generic.List[object]
        $script:W.Ex['caj-si-signin-methods'].Add((New-TestExec 'caj-si-signin-methods-1' 'Running' $script:T0.AddSeconds(-14)))
        $r = Invoke-TestRun -Apply
        $r.Outcome | Should -Be 'updated' -Because $r.Summary
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-flow' }).Count | Should -Be 0 -Because 'nothing was cancelled'
    }
    It 'live 2026-11-14: -TargetVersion an install already runs = nothing cancelled, the updater not started (a fresh run on it is left alone)' {
        New-TestWorld -Running $true
        @($script:W.Jobs | Where-Object { $_.name -eq 'caj-si-updater' })[0].tags.'si-installed' = '3.0.41'
        $a = @{ Arm = $script:Arm; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Reason = 'security release'; Apply = $true; PollSeconds = 30; By = 'support (test)'
                ReadUpdateState = $script:ReadState; Sleep = $script:Sleep; Now = $script:Now; Say = { param($l, $c) }; Sql = $script:Sql; TargetVersion = '3.0.41' }
        $r = Invoke-SIStopRunAndUpdate @a
        $r.Outcome | Should -Be 'already-current' -Because $r.Summary
        @(Get-StartCalls).Count | Should -Be 0 -Because 'neither a cancel nor the updater'
        $r.Summary | Should -Match 'already on 3\.0\.41'
    }
    It 'live 2026-11-14: another updater execution holds the update -- its end is waited for and the version read back ("updated", never "not updated")' {
        New-TestWorld -Running $false -UpdPolls 1 -UpdSkips
        $script:W.OtherUpd = $true; $script:W.OtherPolls = 4; $script:W.OtherAge = 0
        $r = Invoke-TestRun -Apply
        $r.Outcome | Should -Be 'updated' -Because "$($r.Summary) || said: $($script:Said -join ' || ')"
        ($script:Said -join "`n") | Should -Match 'another updater execution runs \(caj-si-updater caj-si-updater-scheduled\)'
    }
    It 'the decision: <Why> -> <Want>' -ForEach @(
        @{ Why = 'a run this script did not cancel';  Run = @{ Running = $true; Id = 'run-9' }; Cancelled = '';      Act = @{};                                  Want = 'refuse' }
        @{ Why = 'the run this script cancelled';     Run = @{ Running = $true; Id = 'run-8' }; Cancelled = 'run-8'; Act = @{};                                  Want = 'go' }
        @{ Why = 'a step executes';                   Run = $null;                               Cancelled = '';      Act = @{ Steps = @('caj-si-identity x (1 min)') }; Want = 'refuse' }
        @{ Why = 'only a young wake-up';              Run = $null;                               Cancelled = '';      Act = @{ Wakes = @('caj-si-flow w (20 s)') };      Want = 'wait' }
        @{ Why = 'nothing';                           Run = @{ Running = $false; Id = 'run-7' }; Cancelled = '';      Act = @{};                                  Want = 'go' }
    ) {
        $run = if ($Run) { [pscustomobject]@{ Running = $Run.Running; Id = $Run.Id; StartedUtc = $script:T0; Trigger = 'schedule' } } else { $null }
        $act = [pscustomobject]@{ Runner = @($Act.Runner | Where-Object { $_ }); Steps = @($Act.Steps | Where-Object { $_ }); Wakes = @($Act.Wakes | Where-Object { $_ }) }
        (Get-SIStopRunStartCheck -Run $run -Activity $act -CancelledRunId $Cancelled).Verdict | Should -Be $Want
    }
}

Describe '#1150: the plan warns when the next scheduled run is near' {
    It 'the warning: <Why>' -ForEach @(
        @{ Why = 'the next slot in 5 min';   Due = @{ Action = 'Wait'; NextMin = 5 };   Want = 'the next scheduled run starts at 2026-11-04 10:05Z \(in 5 min\)' }
        @{ Why = 'a run is due now';         Due = @{ Action = 'Start'; NextMin = $null }; Want = 'a scheduled run is DUE now' }
        @{ Why = 'the next slot in 3 hours'; Due = @{ Action = 'Wait'; NextMin = 180 }; Want = '^$' }
        @{ Why = 'a run is going (Busy)';    Due = @{ Action = 'Busy'; NextMin = $null }; Want = '^$' }
    ) {
        $d = [pscustomobject]@{ Action = $Due.Action; NextUtc = $(if ($null -ne $Due.NextMin) { $script:T0.AddMinutes($Due.NextMin) } else { $null }) }
        Get-SIStopRunSlotWarning -Due $d -NowUtc $script:T0 -WithinMinutes 10 | Should -Match $Want
        Get-SIStopRunSlotWarning -Due $null -NowUtc $script:T0 | Should -Be ''
    }
    It 'the plan reads the stored schedule (daily at 10:05, now 10:00) and says it' {
        New-TestWorld -Running $false
        $script:W.Def = '{"schema":1,"mode":"flow","cadence":"daily","startTime":"10:05","timeZone":"UTC","steps":[]}'
        $null = Invoke-TestRun
        ($script:Said -join "`n") | Should -Match 'WARNING        : the next scheduled run starts at 2026-11-04 10:05Z \(in 5 min\)'
    }
}

Describe 'it never starts a pipeline step' {
    It 'in every case only caj-si-flow WITH SI_FLOW_CANCEL=1 and the updater are started' {
        $cases = @(@{ R = $true; S = $false }, @{ R = $true; S = $true }, @{ R = $false; S = $false })
        foreach ($c in $cases) {
            New-TestWorld -Running $c.R
            $null = Invoke-TestRun -Apply -SkipUpdate:$c.S
            foreach ($s in @(Get-StartCalls)) {
                $job = [regex]::Match($s.Path, '/jobs/([^/]+)/start').Groups[1].Value
                $job | Should -BeIn @('caj-si-flow', 'caj-si-updater')
                if ($job -eq 'caj-si-flow') { (Get-BodyEnv $s.Body)['SI_FLOW_CANCEL'] | Should -Be '1' -Because 'the runner is only ever started to cancel' }
                foreach ($k in 'SI_FLOW_FORCE', 'SI_FLOW_STAGE', 'SI_FLOW_STEP', 'SI_FLOW_FROM_STEP', 'SI_FLOW_DRAIN') { (Get-BodyEnv $s.Body).ContainsKey($k) | Should -BeFalse -Because "$k would start a run or a step" }
            }
            @($script:W.Calls | Where-Object { $_.Method -ne 'GET' -and $_.Path -notmatch '/start' }) | Should -BeNullOrEmpty -Because 'nothing else is written (no stop, no PATCH)'
        }
    }
    It 'STATIC: the engine file starts exactly two jobs, and never names a run / step start variable' {
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-StopRunAndUpdate.ps1'))
        ([regex]::Matches($src, "& \`$Arm 'POST'")).Count | Should -Be 2
        $src | Should -Not -Match 'SI_FLOW_(FORCE|STAGE|STEP|FROM_STEP|DRAIN)'
        $src | Should -Not -Match "'(PUT|PATCH|DELETE)'"
    }
}

Describe 'the one start-body builder (engine\_shared\SI-UpdaterStart.ps1)' {
    It 'New-SIJobStartTemplate keeps every variable (secret references too), replaces a same-named one, adds the rest last' {
        $j = New-TestJob 'caj-si-flow' @{ SI_FLOW_CANCEL = '0' }
        $b = New-SIJobStartTemplate -Job $j -Env ([ordered]@{ SI_FLOW_CANCEL = '1'; SI_FLOW_CANCEL_REASON = 'why' })
        @($b.containers[0].env | ForEach-Object name) | Should -Be @('SI_KEEP', 'SI_SECRET', 'SI_FLOW_CANCEL', 'SI_FLOW_CANCEL_REASON')
        @($b.containers[0].env | Where-Object name -eq 'SI_FLOW_CANCEL').Count | Should -Be 1
        $b.containers[0].env[1].secretRef | Should -Be 'a-secret'
        $b.containers[0].image | Should -Be 'acr.azurecr.io/si:1'
        $b.containers[0].resources.memory | Should -Be '2Gi'
    }
    It 'New-SIUpdateNowStartTemplate is unchanged: SI_UPDATER_MODE last, an earlier one replaced, the same JSON as before' {
        $j = New-TestJob 'caj-si-updater' @{ SI_UPDATER_MODE = 'old' }
        $b = New-SIUpdateNowStartTemplate -Job $j -Mode 'second-pass'
        ($b | ConvertTo-Json -Depth 10 -Compress) | Should -Be '{"containers":[{"name":"main","image":"acr.azurecr.io/si:1","env":[{"name":"SI_KEEP","value":"kept"},{"name":"SI_SECRET","secretRef":"a-secret"},{"name":"SI_UPDATER_MODE","value":"second-pass"}],"resources":{"cpu":1,"memory":"2Gi"}}]}'
        { New-SIUpdateNowStartTemplate -Job ([pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @() } } }) } | Should -Throw '*the updater job has no container to start*'
    }
}

Describe 'the database seams (no parameters on Invardia''s audited SQL path)' {
    It 'Get-SIStopRunDatabase reads the jobs'' pointer (DATA-SI3-B004), else the updater job''s own -- never a copied SI_CFG_ setting' {
        $ptr = New-TestJob -Name 'caj-si-flow' -Env @{ SI_SQL_SERVER = 'server.database.windows.net'; SI_SQL_DATABASE = 'sqldb-si-pro' }
        $d = Get-SIStopRunDatabase -Jobs @($ptr) -Flow $ptr
        $d.Server | Should -Be 'server.database.windows.net'
        $d.Database | Should -Be 'sqldb-si-pro'
        # before the move: the jobs carry only the old copied names -- the updater job's own pointer finds the database
        $old = New-TestJob -Name 'caj-si-flow' -Env @{ SI_CFG_SI_ProSqlServer = 'old-server'; SI_CFG_SI_ProSqlDatabase = 'db-old' }
        $upd = New-TestJob -Name 'caj-si-updater' -Env @{ SI_UPDATER_PRO_SQL_SERVER = 'server'; SI_UPDATER_PRO_SQL_DATABASE = 'db-b' }
        $p = Get-SIStopRunDatabase -Jobs @($old, $upd) -Flow $old
        $p.Server | Should -Be 'server.database.windows.net'
        $p.Database | Should -Be 'db-b'
        $none = Get-SIStopRunDatabase -Jobs @($old) -Flow $old
        $none.Server | Should -BeNullOrEmpty
    }
    It 'STATIC: the script''s ARM and update-state seams call captured functions (a GetNewClosure block does not see the script''s functions)' {
        $src = Get-Content -LiteralPath ([IO.Path]::Combine($script:SIRoot, 'setup', 'Stop-SIRunAndUpdate.ps1')) -Raw
        $src | Should -Match '\$siArm = \$\{function:Invoke-SIArm\}'
        $src | Should -Match '\$siKvRead = \$\{function:Get-SIKeyVaultSecretValue\}'
        $src | Should -Not -Match '\{\s*Invoke-SIArm -Method'
    }
    It 'ConvertTo-SIStopRunInlineSql: text quoted, numbers, bit, time, NULL; a bad name refused' {
        $q = ConvertTo-SIStopRunInlineSql -Query 'SELECT @A, @B, @C, @D, @E;' -Params ([ordered]@{ A = "it's"; B = 42; C = $true; D = [datetime]::SpecifyKind([datetime]'2026-11-04T10:00:00', 'Utc'); E = $null })
        $q | Should -Match ([regex]::Escape("DECLARE @A nvarchar(max) = N'it''s';"))
        $q | Should -Match 'DECLARE @B bigint = 42;'
        $q | Should -Match 'DECLARE @C bit = 1;'
        $q | Should -Match "DECLARE @D datetime2\(7\) = '2026-11-04T10:00:00\.0000000';"
        $q | Should -Match 'DECLARE @E nvarchar\(max\) = NULL;'
        $q | Should -Match 'SELECT @A, @B, @C, @D, @E;$'
        { ConvertTo-SIStopRunInlineSql -Query 'x' -Params @{ 'a;drop' = 1 } } | Should -Throw
    }
    It 'New-SIStopRunSupportSql: reads go read-only with the reason, the run record loads through it' {
        $script:SupportCalls = New-Object System.Collections.Generic.List[object]
        $inv = { param($Server, $Database, $Query, $Reason, [bool]$ReadOnly)
            $script:SupportCalls.Add([pscustomobject]@{ Server = $Server; Query = $Query; ReadOnly = $ReadOnly; Reason = $Reason })
            if ($Query -match 'cfg\.FlowStepRun') { return [pscustomobject]@{ Rows = @() } }
            [pscustomobject]@{ Rows = @([pscustomobject]@{ FlowRunId = 'run-1'; Day = '2026-11-04'; Trg = 'manual'; FromStep = ''; State = 'Running'; StartedUtc = [datetime]'2026-11-04T09:00:00Z'; EndedUtc = $null; HeartbeatUtc = $null; StopReason = ''; SlotUtc = $null; LastSlotUtc = $null; Note = '' }) } }
        $sql = New-SIStopRunSupportSql -Server 'server.database.windows.net' -Database 'db' -Reason 'Stop-SIRunAndUpdate: test' -Invoke $inv
        $v = (Read-SIStopRunRun -Sql $sql).View
        $v.Id | Should -Be 'run-1'; $v.Running | Should -BeTrue; $v.Trigger | Should -Be 'manual'
        @($script:SupportCalls | Where-Object { -not $_.ReadOnly }) | Should -BeNullOrEmpty
        $script:SupportCalls[1].Query | Should -Match "DECLARE @FlowRunId nvarchar\(max\) = N'run-1';"
        $script:SupportCalls[0].Reason | Should -Be 'Stop-SIRunAndUpdate: test'
    }
}

Describe 'the script (setup\Stop-SIRunAndUpdate.ps1) with its seams' {
    It 'plan by default; -WhatIf beats -Apply; it reaches the engine with the reason and who' {
        New-TestWorld -Running $true
        $script:Said = New-Object System.Collections.Generic.List[string]
        # dot-sourced: the stubs read the fake install from THIS file's script scope (a script run gets its own)
        $p = [IO.Path]::Combine($script:SIRoot, 'setup', 'Stop-SIRunAndUpdate.ps1')
        $r = @(. $p -ResourceGroupName $script:Rg -SubscriptionId $script:Sub -Reason 'the run hangs on the old release' -Arm $script:Arm -Sql $script:Sql -ReadUpdateState $script:ReadState -Sleep $script:Sleep -Now $script:Now -By 'support (test)' -Apply -WhatIf 6>$null) | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] } | Select-Object -Last 1
        $r.Mode | Should -Be 'plan'
        @(Get-StartCalls).Count | Should -Be 0
        $r2 = @(. $p -ResourceGroupName $script:Rg -SubscriptionId $script:Sub -Reason 'the run hangs on the old release' -Arm $script:Arm -Sql $script:Sql -ReadUpdateState $script:ReadState -Sleep $script:Sleep -Now $script:Now -By 'support (test)' -Apply 6>$null) | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] } | Select-Object -Last 1
        $r2.Outcome | Should -Be 'updated'
        $r2.Summary | Should -Match 'updated 3\.0\.40 -> 3\.0\.41'
    }
}

Describe 'the audit rows where vendor support holds no standing database admin (the support grant, just in time)' {
    # live 2026-11-08 at the vendor's own install: after the Support app's standing admin was taken away it kept only the
    # read-only role, and the audit row job.execution.start "could not be written". Each row now opens the support grant
    # first (Invardia's Open-InvardiaSupportGrant), is written, and the grant is closed again.
    BeforeAll {
        $script:G = @{ Owner = $false; Opens = 0; Closes = 0; Refuse = $false }
        $script:SqlRO = {
            param([string]$Query, $Params, [string]$Mode)
            if ($Query -match 'AS IsReadOnly') { return , @(@{ UserName = 'Invardia Support'; IsOwner = [int]$script:G.Owner; IsReader = 0; IsReadOnly = 1 }) }
            if ($Query -match 'INSERT cfg\.AuditEvent' -and -not $script:G.Owner) { throw 'The INSERT permission was denied on the object ''AuditEvent''.' }
            & $script:Sql $Query $Params $Mode
        }
        $script:GrantSeam = @{
            Open = { param($Level, $Reason) $script:G.Opens++; if ($script:G.Refuse) { throw 'The grant job caj-si-support-grant execution x ended ''Failed'' (exit 3 = no consent on record in the product).' }; $script:G.Owner = $true; [pscustomobject]@{ Level = $Level; MaxUntil = '2026-11-04T11:00:00Z' } }
            Close = { param($Reason) $script:G.Closes++; $script:G.Owner = $false }
            Sleep = { param($s) }; ReadBackTries = 2; ReadBackSeconds = 0
        }
        function script:Invoke-GrantRun {
            $script:Said = New-Object System.Collections.Generic.List[string]
            Invoke-SIStopRunAndUpdate -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Reason 'the run hangs on the old release' -Apply -TimeoutMinutes 30 -PollSeconds 30 `
                -By 'Invardia support (test)' -Sql $script:SqlRO -ReadUpdateState $script:ReadState -Sleep $script:Sleep -Now $script:Now -Say { param($l, $c) $script:Said.Add($l) } -SupportGrant $script:GrantSeam
        }
        function script:Reset-Grant([bool]$Owner, [bool]$Refuse) { $script:G.Owner = $Owner; $script:G.Opens = 0; $script:G.Closes = 0; $script:G.Refuse = $Refuse }
    }
    It 'read-only: each of the two rows opens the grant, is written, and closes it -- said in the run''s own lines' {
        New-TestWorld -Running $true
        Reset-Grant $false $false
        $r = Invoke-GrantRun
        $r.Outcome | Should -Be 'updated'
        @($script:W.Audit) | Should -Be @('job.flowrun.cancel', 'job.execution.start')
        $script:G.Opens | Should -Be 2; $script:G.Closes | Should -Be 2
        $script:G.Owner | Should -BeFalse -Because 'NEGATIVE: the grant never stays open after the run'
        $txt = $script:Said -join "`n"
        $txt | Should -Match 'opening the support grant \(setup, at most 1 h\) for: the audit row job\.flowrun\.cancel'
        $txt | Should -Match 'opening the support grant \(setup, at most 1 h\) for: the audit row job\.execution\.start'
        $txt | Should -Match 'support grant closed again'
        $txt | Should -Match '1\. CANCEL: .*audit: job\.flowrun\.cancel written'
        $txt | Should -Match '3\. START: .*audit: job\.execution\.start written'
    }
    It 'the grant refused: each row NOT written, said as a WARNING -- the stop and the update go on' {
        New-TestWorld -Running $true
        Reset-Grant $false $true
        $r = Invoke-GrantRun
        $r.Outcome | Should -Be 'updated' -Because 'an audit row that cannot be written never stops the main action'
        $script:W.Audit.Count | Should -Be 0
        $script:G.Closes | Should -Be 0
        $txt = $script:Said -join "`n"
        $txt | Should -Match 'audit: job\.flowrun\.cancel NOT written -- WARNING: the audit row job\.flowrun\.cancel was not made: the support grant could not be opened \(.*no consent on record'
        $txt | Should -Match 'audit: job\.execution\.start NOT written -- WARNING: '
        @(Get-StartCalls).Count | Should -Be 2 -Because 'the cancel and the update start were made all the same'
    }
    It 'a standing right: written as before, no grant asked' {
        New-TestWorld -Running $true
        Reset-Grant $true $false
        $null = Invoke-GrantRun
        @($script:W.Audit) | Should -Be @('job.flowrun.cancel', 'job.execution.start')
        $script:G.Opens | Should -Be 0 -Because 'NEGATIVE: never a grant where the right is there'
        $script:G.Closes | Should -Be 0
        ($script:Said -join "`n") | Should -Not -Match 'support grant'
    }
    It 'NEGATIVE: no -SupportGrant (not a Support session) -- no probe is sent, the rows as before' {
        New-TestWorld -Running $true
        $null = Invoke-TestRun -Apply
        @($script:W.Audit) | Should -Be @('job.flowrun.cancel', 'job.execution.start')
    }
    It 'the script wires the support grant only in a Support session over Invardia''s SQL call' {
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Stop-SIRunAndUpdate.ps1'))
        $t | Should -Match ([regex]::Escape('if ($support -and -not $SupportGrant -and (Get-Command -Name Invoke-InvardiaSupportSql -ErrorAction SilentlyContinue))'))
        $t | Should -Match ([regex]::Escape('$SupportGrant = New-SISupportGrantSeams -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroupName'))
        # 3.1.99 SUPPORT-CHANGE-SIGNED-1: the ticket and the staff token reach the opener, and a missing ticket is said before the stop
        $t | Should -Match ([regex]::Escape('-Ticket $Ticket -AccessToken $(if ($AccessToken) {'))
        $t.IndexOf('$SupportGrant.Mode.Why') | Should -BeGreaterThan 0
        $t.IndexOf('$SupportGrant.Mode.Why') | Should -BeLessThan $t.IndexOf('$r = Invoke-SIStopRunAndUpdate @a')
    }
    It '3.1.99 the PUBLISHED single file can send the signed open: it carries the grant seams, the signed mode and the parameters' {
        $b = [IO.Path]::Combine($script:SIRoot, 'release', 'Build-SISupportScripts.ps1')
        $out = Join-Path $TestDrive 'pub'
        $null = & $b -OutDir $out -Name 'Stop-SIRunAndUpdate' -Version '9.9.9' -Commit 'abcdef0123456789abcdef0123456789abcdef01' -SkipExternalParse 3>$null 6>$null
        $f = @(Get-ChildItem -LiteralPath $out -Recurse -Filter 'Stop-SIRunAndUpdate.ps1')[0]
        $f | Should -Not -BeNullOrEmpty
        $x = [IO.File]::ReadAllText($f.FullName)
        $x | Should -Match 'function New-SISupportGrantSeams'
        $x | Should -Match "SignedFrom\s+= '3\.1\.99'"
        $x | Should -Match ([regex]::Escape('$signedArgs[''Signed''] = $true'))
        $x | Should -Match '\[securestring\]\$AccessToken'
        (Get-Command -Name $f.FullName).Parameters.Keys | Should -Contain 'Ticket'
    }
}

Describe '#1158: a cancel only on a run the run record NAMES -- never on a record that could not be read' {
    # live 2026-11-09 (an idle install: a 21-second stand-alone job taken for a run, SI_FLOW_CANCEL=1 sent) and 2026-11-14 (a
    # 5 h 36 min pipeline run cancelled blind): the Support app is read-only in the database, the read of cfg.FlowRun was
    # refused, and the plan decided "a run is going" from what executed in Azure.
    BeforeAll {
        $script:G2 = @{ Reader = $false; Owner = $false; Opens = (New-Object System.Collections.Generic.List[string]); Closes = 0; Refuse = $false }
        $script:SqlDenied = {
            param([string]$Query, $Params, [string]$Mode)
            if ($Query -match 'AS IsReadOnly') { return , @(@{ UserName = 'Invardia Support'; IsOwner = [int]$script:G2.Owner; IsReader = [int]$script:G2.Reader; IsReadOnly = 1 }) }
            if ($Query -match 'FROM cfg\.FlowRun\b' -and -not ($script:G2.Reader -or $script:G2.Owner)) { throw 'The SELECT permission was denied on the object ''FlowRun'', database ''sqldb-x'', schema ''cfg''.' }
            if ($Query -match 'INSERT cfg\.AuditEvent' -and -not $script:G2.Owner) { throw 'The INSERT permission was denied on the object ''AuditEvent''.' }
            & $script:Sql $Query $Params $Mode
        }
        $script:Grant2 = @{
            Open = { param($Level, $Reason) $script:G2.Opens.Add([string]$Level); if ($script:G2.Refuse) { throw 'The grant job caj-si-support-grant execution x ended ''Failed'' (exit 3 = no consent on record in the product).' }
                     if ($Level -eq 'setup') { $script:G2.Owner = $true } else { $script:G2.Reader = $true }; [pscustomobject]@{ Level = $Level; MaxUntil = '2026-11-04T11:00:00Z' } }
            Close = { param($Reason) $script:G2.Closes++; $script:G2.Owner = $false; $script:G2.Reader = $false }
            Sleep = { param($s) }; ReadBackTries = 2; ReadBackSeconds = 0
        }
        function script:Reset-G2([bool]$Refuse = $false) { $script:G2.Reader = $false; $script:G2.Owner = $false; $script:G2.Opens.Clear(); $script:G2.Closes = 0; $script:G2.Refuse = $Refuse }
        function script:Invoke-DeniedRun {
            param([switch]$Apply, [System.Collections.IDictionary]$Grant, [string]$RunId = '')
            $script:Said = New-Object System.Collections.Generic.List[string]
            $a = @{ Arm = $script:Arm; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Reason = 'the run hangs on the old release'; RunId = $RunId; Apply = $Apply; PollSeconds = 30
                    By = 'Invardia support (test)'; Sql = $script:SqlDenied; ReadUpdateState = $script:ReadState; Sleep = $script:Sleep; Now = $script:Now; Say = { param($l, $c) $script:Said.Add($l) } }
            if ($Grant) { $a.SupportGrant = $Grant }
            Invoke-SIStopRunAndUpdate @a
        }
        function script:Add-StandAloneJob {
            $sm = New-TestJob 'caj-si-sign-in-report'; $script:W.Jobs = @($script:W.Jobs) + $sm
            $script:W.Ex['caj-si-sign-in-report'] = New-Object System.Collections.Generic.List[object]
            $script:W.Ex['caj-si-sign-in-report'].Add((New-TestExec 'caj-si-sign-in-report-1' 'Running' $script:T0.AddSeconds(-21)))
        }
    }

    It '(a) the record is refused + the run''s jobs execute in Azure: NO cancel, NO updater, refused-run-unread, exit 1' {
        New-TestWorld -Running $true; Reset-G2
        $r = Invoke-DeniedRun -Apply
        $r.Outcome | Should -Be 'refused-run-unread'; $r.Mode | Should -Be 'refused'; $r.ExitCode | Should -Be 1
        @($script:W.Calls | Where-Object { $_.Method -ne 'GET' }) | Should -BeNullOrEmpty -Because 'NEGATIVE: no start, no cancel, nothing written in Azure'
        @($r.Started) | Should -BeNullOrEmpty
        $script:W.Audit.Count | Should -Be 0
        $r.Summary | Should -Match 'nothing was cancelled and nothing was started: the run record could not be read \(.*SELECT permission was denied on the object ''FlowRun'''
        $r.Summary | Should -Match 'a job executing in Azure is never taken for a run \(executing now: .*caj-si-identity caj-si-identity-s1'
        $r.Summary | Should -Match 'start the updater plainly \(it waits for a running run by itself\), or run this again once the run record can be read'
        ($script:Said -join "`n") | Should -Match 'will           : nothing: the run record could not be read'
        @($script:Said | Where-Object { $_ -like 'REFUSED: *' }).Count | Should -Be 1
        $script:W.Run.State | Should -Be 'Running' -Because 'the run goes on, untouched'
    }
    It '(a) an idle install with only a 21-second stand-alone job executing: NO cancel (the live case of 2026-11-09)' {
        New-TestWorld -Running $false; Reset-G2; Add-StandAloneJob
        $r = Invoke-DeniedRun -Apply
        $r.Outcome | Should -Be 'refused-run-unread'
        @(Get-StartCalls).Count | Should -Be 0
    }
    It '(a) -RunId given but the record is refused: still NO cancel (the id alone is never enough)' {
        New-TestWorld -Running $true; Reset-G2
        $r = Invoke-DeniedRun -Apply -RunId 'run-8'
        $r.Outcome | Should -Be 'refused-run-unread'
        @(Get-StartCalls).Count | Should -Be 0
    }
    It '(a) the plan alone says it the same way (nothing started, exit 1)' {
        New-TestWorld -Running $true; Reset-G2
        $r = Invoke-DeniedRun
        $r.Outcome | Should -Be 'refused-run-unread'; $r.ExitCode | Should -Be 1
        @(Get-StartCalls).Count | Should -Be 0
    }
    It '(b) the record READ names a running run: the cancel as today -- once, for that run, then the update' {
        New-TestWorld -Running $true
        $r = Invoke-TestRun -Apply
        $starts = @(Get-StartCalls)
        $starts[0].Path | Should -Match '/jobs/caj-si-flow/start'
        (Get-BodyEnv $starts[0].Body)['SI_FLOW_CANCEL_RUN'] | Should -Be 'run-8'
        @($starts | Where-Object { $_.Path -match 'caj-si-flow' }).Count | Should -Be 1
        $r.Outcome | Should -Be 'updated'
    }
    It '(c) the record READ names no running run: no cancel, the update as today' {
        New-TestWorld -Running $false
        $r = Invoke-TestRun -Apply
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-flow' }).Count | Should -Be 0
        @(Get-StartCalls | Where-Object { $_.Path -match 'caj-si-updater' }).Count | Should -Be 1
        $r.Outcome | Should -Be 'updated'
    }
    It 'a Support session, read-only: the record is read through the support grant (troubleshoot, closed again) -- then the cancel as today' {
        New-TestWorld -Running $true; Reset-G2
        $r = Invoke-DeniedRun -Apply -Grant $script:Grant2
        $r.Outcome | Should -Be 'updated' -Because $r.Summary
        $script:G2.Opens[0] | Should -Be 'troubleshoot'
        $script:G2.Closes | Should -Be $script:G2.Opens.Count -Because 'every grant opened is closed again'
        $script:G2.Reader | Should -BeFalse; $script:G2.Owner | Should -BeFalse
        (Get-BodyEnv (@(Get-StartCalls)[0].Body))['SI_FLOW_CANCEL_RUN'] | Should -Be 'run-8'
        ($script:Said -join "`n") | Should -Match 'opening the support grant \(troubleshoot, at most 1 h\) for: the read of the run record before any stop'
        ($script:Said -join "`n") | Should -Match 'running run    : run-8'
    }
    It 'a Support session, the grant refused: refused-run-unread, nothing started, the grant''s answer said' {
        New-TestWorld -Running $true; Reset-G2 $true
        $r = Invoke-DeniedRun -Apply -Grant $script:Grant2
        $r.Outcome | Should -Be 'refused-run-unread'
        @(Get-StartCalls).Count | Should -Be 0
        $r.Summary | Should -Match 'through the support grant: .*no consent on record'
    }
    It 'the decision: <Why> -> <Want>' -ForEach @(
        @{ Why = 'record not read, the run''s jobs execute';  Run = $null;                                RunId = '';      Act = @{ Runner = @('caj-si-flow r (5 h 36 min)'); Steps = @('caj-si-x s (1 h)') }; Want = 'refuse-unread'; Id = '' }
        @{ Why = 'record not read, a stand-alone job';         Run = $null;                                RunId = '';      Act = @{ Steps = @('caj-si-signin-methods e (21 s)') }; Want = 'refuse-unread'; Id = '' }
        @{ Why = 'record not read, -RunId given';              Run = $null;                                RunId = 'run-8'; Act = @{};  Want = 'refuse-unread'; Id = '' }
        @{ Why = 'record not read, nothing executes';          Run = $null;                                RunId = '';      Act = @{};  Want = 'refuse-unread'; Id = '' }
        @{ Why = 'record names a running run without an id';   Run = @{ Running = $true; Id = '' };        RunId = '';      Act = @{};  Want = 'refuse-unread'; Id = '' }
        @{ Why = 'record names running run-8';                 Run = @{ Running = $true; Id = 'run-8' };   RunId = '';      Act = @{};  Want = 'cancel'; Id = 'run-8' }
        @{ Why = 'record names run-8, -RunId run-8';           Run = @{ Running = $true; Id = 'run-8' };   RunId = 'run-8'; Act = @{};  Want = 'cancel'; Id = 'run-8' }
        @{ Why = 'record names run-8, -RunId run-5';           Run = @{ Running = $true; Id = 'run-8' };   RunId = 'run-5'; Act = @{};  Want = 'refuse'; Id = '' }
        @{ Why = 'record read, no run, jobs execute';          Run = @{ Running = $false; Id = 'run-7' };  RunId = '';      Act = @{ Steps = @('caj-si-x s (1 min)') }; Want = 'none'; Id = '' }
    ) {
        $run = if ($Run) { [pscustomobject]@{ Running = $Run.Running; Id = $Run.Id } } else { $null }
        $act = [pscustomobject]@{ Runner = @($Act.Runner | Where-Object { $_ }); Steps = @($Act.Steps | Where-Object { $_ }); Wakes = @($Act.Wakes | Where-Object { $_ }) }
        $d = Get-SIStopRunCancelDecision -Run $run -RunWhy 'denied (test)' -RunId $RunId -Activity $act
        $d.Verdict | Should -Be $Want
        $d.RunId | Should -Be $Id
    }
    It 'ASSERT-WIRING: the real script (setup\Stop-SIRunAndUpdate.ps1 -Apply) refuses on a refused record -- no cancel, exit 1' {
        New-TestWorld -Running $true; Reset-G2
        $p = [IO.Path]::Combine($script:SIRoot, 'setup', 'Stop-SIRunAndUpdate.ps1')
        $global:LASTEXITCODE = 0
        $r = @(. $p -ResourceGroupName $script:Rg -SubscriptionId $script:Sub -Reason 'the run hangs on the old release' -Arm $script:Arm -Sql $script:SqlDenied -ReadUpdateState $script:ReadState -Sleep $script:Sleep -Now $script:Now -By 'support (test)' -Apply 6>$null) | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] } | Select-Object -Last 1
        $r.Outcome | Should -Be 'refused-run-unread'
        $global:LASTEXITCODE | Should -Be 1
        @($script:W.Calls | Where-Object { $_.Method -ne 'GET' }) | Should -BeNullOrEmpty
    }
    It 'ASSERT-WIRING (static): the engine decides a run ONLY through Get-SIStopRunCancelDecision, and the cancel start sits behind its verdict' {
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-StopRunAndUpdate.ps1'))
        $body = $src.Substring($src.IndexOf('function Invoke-SIStopRunAndUpdate'))
        $body = $body.Substring(0, $body.IndexOf("`nfunction Write-SIStopRunAudit"))
        $body | Should -Match ([regex]::Escape('$dec = Get-SIStopRunCancelDecision -Run $rv -RunWhy $runRead.Why -RunId $RunId -Activity $act'))
        $body | Should -Match ([regex]::Escape('$running = ($dec.Verdict -eq ''cancel'')'))
        ([regex]::Matches($body, '\$running = ')).Count | Should -Be 1 -Because 'nothing else may set "a run is going"'
        $body | Should -Not -Match 'Runner\)\.Count \+ @\(\$act\.Steps\)\.Count' -Because 'NEGATIVE: what executes in Azure never decides a cancel'
        $guard = $body.IndexOf('if ($dec.Verdict -ne ''cancel'' -or -not $targetId) { throw')
        $cancel = $body.IndexOf('{0}/{1}/start?api-version={2}'' -f $inst.Base, $c.FlowJob')
        $guard | Should -BeGreaterThan 0; $cancel | Should -BeGreaterThan $guard
    }
}

Describe 'DATA-SI3-B011: the ring is read from the install''s database, never from the updater job''s environment' {
    It 'cfg.InstallState ''Ring'' first, else the Update ring setting; nothing readable = '''' (the ring of the updater''s last check)' {
        $sqlOf = { param($state, $setting) { param([string]$Query, $Params, [string]$Mode)
            $Query | Should -Match "cfg\.InstallState WHERE Name = N'Ring'"; $Query | Should -Match "Name = N'SI_UpdateRing'"; $Mode | Should -Be 'reader'
            $r = @(); if ($null -ne $state) { $r += @{ K = 'state'; V = $state } }; if ($null -ne $setting) { $r += @{ K = 'setting'; V = $setting } }; , $r }.GetNewClosure() }
        Read-SIStopRunRecordedRing -Sql (& $sqlOf '{"ring":3,"setBy":"t"}' '1') | Should -Be '3'
        Read-SIStopRunRecordedRing -Sql (& $sqlOf $null '"2"') | Should -Be '2'
        Read-SIStopRunRecordedRing -Sql (& $sqlOf '{"ring":"prod"}' '1') | Should -Be '1' -Because 'a recorded value that is not a ring falls to the setting'
        Read-SIStopRunRecordedRing -Sql (& $sqlOf $null $null) | Should -Be ''
        Read-SIStopRunRecordedRing -Sql { param($q, $p, $m) throw 'denied' } | Should -Be '' -Because 'never throws'
        Read-SIStopRunRecordedRing -Sql $null | Should -Be ''
    }
    It 'an SI_UPDATER_RING on the updater job has no effect on the ring said' {
        $job = New-TestJob 'caj-si-updater' @{ SI_UPDATER_RING = '0' } @{ 'si-installed' = '3.0.40' }
        (Get-SIStopRunVersions -Updater $job -UpdateStateJson '' -RecordedRing '3').Ring | Should -Be '3'
        (Get-SIStopRunVersions -Updater $job -UpdateStateJson '').Ring | Should -Be '' -Because 'the job''s variable is never read'
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-StopRunAndUpdate.ps1'))
        $src | Should -Not -Match "'SI_UPDATER_RING'"
    }
}
