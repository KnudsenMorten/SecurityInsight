#Requires -Version 5.1
<#
    THE HEARTBEAT'S Pipeline.state FOLLOWS THE RUN RECORD (live 2026-11-13, a large install: run a5860865 closed Succeeded at
    05:44:33Z with every step Success / Disabled; an update took the install right after and refreshed the published copies
    under the refresher's lock -- and the heartbeat at 06:38Z still said "running, step 12/12, run age 34.6 h, queued 1").

    The cause was in engine\_shared\SI-HeartbeatFields.ps1 Get-SIHeartbeatPipeline: since 2026-10-24 a run that had ended
    read 'running' while the published copies were written (the refresher's lock tested, Stale, published at or after the
    run's start) -- whoever wrote them, so also the update's own catch-up of the copies (Invoke-SIContainerUpdate 9j).

    What these tests keep true:
      * a run whose record is Succeeded / Failed / Stopped / Cancelled is never 'running' -- also while an update holds the
        install and writes the copies; its step / stepSinceUtc are empty, lastEndedUtc its own end, the counts its own;
      * the update holding the install is said by the field the contract already has: Jobs, the updater's newest execution,
        lastResult 'running' (no new key, no new value: Invardia's wire contract is closed);
      * a live run reads 'running' with its running step; no run reads 'idle'; nothing at all = no field;
      * queuedRuns is the waiting pipeline requests, the same in every case.
    Offline only.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    if (-not (Get-Command -Name Test-SIHeartbeatField -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1') }
    function script:U([string]$s) { [datetime]::SpecifyKind([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc) }
    $script:Now = U '2026-11-13T06:38:00'
    $script:Start = U '2026-11-11T20:02:00'
    $script:End = U '2026-11-13T05:44:33'
    $script:Def = ConvertTo-SIJobFlowJson -Definition (New-SIDefaultJobFlow -Installed @('identity', 'endpoint', 'risk-analysis-detailed'))
    $script:Jobs = @('privilege-tier-classifier', 'identity', 'endpoint', 'azure', 'publicip', 'asset-correlation', 'correlation',
                     'risk-analysis-summary', 'risk-analysis-detailed', 'data-sync', 'close-loop', 'close-loop-mail')
    function script:Row([string]$K, [string]$Name, [string]$S = $null, $T1 = $null, $T2 = $null, $N1 = $null, $N2 = $null, $Txt = $null) {
        [pscustomobject]@{ K = $K; Name = $Name; S = $S; T1 = $T1; T2 = $T2; T3 = $T2; T4 = $T1; N1 = $N1; N2 = $N2; Txt = $Txt; Txt2 = $null }
    }
    # the run record of the fault: 12 steps that ran to their end (Success), one switched off (Disabled); -Live = the same run
    # still going, the 9th step running and the rest waiting
    function script:Cfg([string]$State = 'Succeeded', [switch]$Live, $Queued = 1) {
        $rid = 'a5860865'
        $rows = New-Object System.Collections.Generic.List[object]
        $rows.Add((Row 'run' $rid $State $script:Start $(if ($Live) { $null } else { $script:End })))
        $rows.Add((Row 'run' 'r-prev' 'Succeeded' $script:Start.AddDays(-1) $script:Start.AddDays(-1).AddHours(30)))
        $o = 0
        foreach ($j in $script:Jobs) {
            $o++
            $st = $script:Start.AddHours($o); $en = $st.AddMinutes(50)
            $s = 'Success'
            if ($Live -and $o -eq 9) { $s = 'Running'; $en = $null } elseif ($Live -and $o -gt 9) { $s = 'Waiting'; $st = $null; $en = $null }
            $rows.Add((Row 'step' ('caj-si-' + $j) $s $st $en $o $o $rid))
            $rows.Add((Row 'step' ('caj-si-' + $j) 'Success' $script:Start.AddDays(-1).AddHours($o) $script:Start.AddDays(-1).AddHours($o).AddMinutes(45) $o $o 'r-prev'))
        }
        $rows.Add((Row 'step' 'caj-si-asset-tagging' 'Disabled' $null $null 13 13 $rid))
        $rows.Add((Row 'def' 'flow' -Txt $script:Def))
        if ($null -ne $Queued) { $rows.Add((Row 'queue' 'Queued' -N1 $Queued)) }
        , $rows.ToArray()
    }
    # the published copies as the update leaves them while it refreshes them: the refresher's lock held, older than the
    # publish, which is this run's own (at its end)
    $copyRow = [pscustomobject]@{ PublishedAt = $script:End; CopiedAt = $script:Start.AddDays(-1); Stale = $true; Refreshing = $true; RefreshMs = [long](20 * 60000) }
    $script:Data = { param($s, $p, $m) if ($s -match 'si-published-copy-refresh') { return , @($copyRow) }; throw 'not this read' }.GetNewClosure()
    $script:Sw = @{ Pipeline = $true; PipelineEta = $true; Jobs = $false; Sources = $false; Database = $false; Update = $false; Mail = $false; Warnings = $true; Security = $false; Published = $false; DataOut = $false; BuildPool = $false; UplinkBacklog = $false }
    function script:Beat($Rows) { (New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $script:Sw -CfgRows $Rows -DataInvoke $script:Data -Log { param($l) })['Pipeline'] }
}

Describe 'a closed run while an update holds the install (the fault of 2026-11-13)' -Tag 'none' {
    It 'Succeeded with an update writing the copies: succeeded -- never running; its own end, no step, 12 of 12, queued 1' {
        $p = Beat (Cfg)
        $p.state | Should -Be 'succeeded' -Because 'the run record says Succeeded; the update holding the install is not the run'
        $p.runId | Should -Be 'a5860865'
        $p.startedUtc | Should -Be '2026-11-11T20:02:00Z'
        $p.lastEndedUtc | Should -Be '2026-11-13T05:44:33Z'
        $p.step | Should -BeNullOrEmpty
        $p.stepSinceUtc | Should -BeNullOrEmpty
        $p.stepsDone | Should -Be 12
        $p.stepsTotal | Should -Be 12
        @($p.runningSteps).Count | Should -Be 0
        @($p.remainingSteps).Count | Should -Be 0
        $p.estimatedEndUtc | Should -BeNullOrEmpty
        $p.queuedRuns | Should -Be 1
        Test-SIHeartbeatField -Name 'Pipeline' -Value $p | Should -BeNullOrEmpty
    }
    It 'the seven agreed keys alone (no estimate) say the same' {
        $p = Get-SIHeartbeatPipeline -Rows (Cfg) -NowUtc $script:Now
        $p.state | Should -Be 'succeeded'
        # 3.1.97 (HEARTBEAT-FIELDS v15): + normalRunMinutes, the one key after them, when a successful full run is read
        @($p.PSObject.Properties.Name | Where-Object { $_ -ne 'normalRunMinutes' }) | Should -Be @((Get-SIHeartbeatFieldsContract).Fields.Pipeline)
        if ($p.PSObject.Properties['normalRunMinutes']) { @($p.PSObject.Properties.Name)[-1] | Should -Be 'normalRunMinutes' }
    }
    It 'Failed / Stopped / Cancelled with the copies written: their own state, never running' {
        (Beat (Cfg -State 'Failed')).state | Should -Be 'failed'
        # Invardia accepts 'stopped' since 2026-11-20 (PipelineStoppedRings = every ring): a stopped / cancelled run says so
        # FLEET-STATUS-1 (Invardia 2026-11-27): 'stopped' ONLY for a run cancelled the product's way; a run the runner ended
        # Stopped (its executions stopped from outside, a stop-on-failure step) is 'failed'
        (Beat (Cfg -State 'Stopped')).state | Should -Be 'failed'
        (Beat (Cfg -State 'Cancelled')).state | Should -Be 'stopped'
        # an install's 'off' still reads 'idle' for a cancelled run; a Stopped run stays 'failed' (an agreed value either way)
        $off = $script:Sw.Clone(); $off['PipelineStopped'] = $false
        (New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $off -CfgRows (Cfg -State 'Cancelled') -DataInvoke $script:Data -Log { param($l) })['Pipeline'].state | Should -Be 'idle'
        (New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $off -CfgRows (Cfg -State 'Stopped') -DataInvoke $script:Data -Log { param($l) })['Pipeline'].state | Should -Be 'failed'
    }
    It 'the copies being written leave the state exactly as without them' {
        $without = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $script:Sw -CfgRows (Cfg) -Log { param($l) }
        ((Beat (Cfg)) | ConvertTo-Json -Compress -Depth 5) | Should -Be ($without['Pipeline'] | ConvertTo-Json -Compress -Depth 5)
    }
    It 'the update is said by the field that already exists: Jobs, the updater''s newest execution, running' {
        $ex = @{ updater = @([pscustomobject]@{ properties = [pscustomobject]@{ startTime = '2026-11-13T05:46:10Z'; status = 'Running' } },
                             [pscustomobject]@{ properties = [pscustomobject]@{ startTime = '2026-11-12T05:30:00Z'; endTime = '2026-11-12T05:41:00Z'; status = 'Succeeded' } }) }
        $j = @(Get-SIHeartbeatJobs -Rows (Cfg) -Executions $ex | Where-Object { $_.name -eq 'updater' })
        $j.Count | Should -Be 1
        $j[0].lastResult | Should -Be 'running'
        $j[0].lastStartUtc | Should -Be '2026-11-13T05:46:10Z'
        $j[0].lastEndUtc | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Jobs' -Value ([object[]]$j) | Should -BeNullOrEmpty
    }
}

Describe 'a live run, no run, the queue' {
    It 'a live run: running, with its running step and since when' {
        $p = Beat (Cfg -State 'Running' -Live)
        $p.state | Should -Be 'running'
        $p.step | Should -Be 'risk-analysis-detailed'
        $p.stepSinceUtc | Should -Be (ConvertTo-SIHeartbeatUtc $script:Start.AddHours(9))
        $p.stepsDone | Should -Be 8
        $p.stepsTotal | Should -Be 12
        @($p.runningSteps | ForEach-Object step) | Should -Be @('risk-analysis-detailed')
        $p.queuedRuns | Should -Be 1
        Test-SIHeartbeatField -Name 'Pipeline' -Value $p | Should -BeNullOrEmpty
    }
    It 'no run recorded: idle (the pipeline only); nothing at all: no field' {
        $p = Get-SIHeartbeatPipeline -Rows @((Row 'def' 'flow' -Txt $script:Def)) -NowUtc $script:Now -Eta
        $p.state | Should -Be 'idle'
        $p.runId | Should -BeNullOrEmpty
        $p.step | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Pipeline' -Value $p | Should -BeNullOrEmpty
        Get-SIHeartbeatPipeline -Rows @() -NowUtc $script:Now | Should -BeNullOrEmpty
    }
    It 'queuedRuns is the waiting requests in every case; none read = null' {
        (Beat (Cfg -Queued 3)).queuedRuns | Should -Be 3
        (Beat (Cfg -State 'Running' -Live -Queued 3)).queuedRuns | Should -Be 3
        (Beat (Cfg -Queued 0)).queuedRuns | Should -Be 0
        (Beat (Cfg -Queued $null)).queuedRuns | Should -BeNullOrEmpty
    }
    It 'the closed list of states is unchanged' {
        (Get-SIHeartbeatFieldsContract).PipelineStates | Should -Be @('running', 'idle', 'failed', 'succeeded')
    }
}

Describe '#1753 Pipeline.queuedRequests (framework HEARTBEAT-QUEUED-REQUESTS-1, HEARTBEAT-FIELDS v18): ON on every ring since Invardia wrote ''queuedRequests live''' {
    BeforeAll {
        $script:SavedQueueSetting = Get-Variable -Name 'SI_Uplink_SendPipelineQueue' -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        $script:SavedQueueEnv = [Environment]::GetEnvironmentVariable('SI_UPLINK_SENDPIPELINEQUEUE')
        $global:SI_Uplink_SendPipelineQueue = $null
        [Environment]::SetEnvironmentVariable('SI_UPLINK_SENDPIPELINEQUEUE', $null)
        # a waiting request as the settings read gives it: Name = Target, S = Scope, T1 = RequestedUtc, N1 = Id, Txt = RequestedBy, Txt2 = Trg
        function script:QRow([long]$Id, [string]$Scope, [string]$Target, [string]$Trg, [string]$By, [datetime]$At) {
            [pscustomobject]@{ K = 'qreq'; Name = $Target; S = $Scope; T1 = $At; T2 = $null; T3 = $null; T4 = $null; N1 = $Id; N2 = $null; Txt = $By; Txt2 = $Trg }
        }
        # the fault of 2026-12-20: a support full run waits ahead of a person's from-step run
        $script:Waiting = @(
            (QRow 9 'from-step' 'asset-datasync' 'manual' 'jane.doe@contoso.example' $script:Now.AddMinutes(-20))
            (QRow 7 'pipeline' '' 'manual' 'Invardia support (an install)' $script:Now.AddMinutes(-60))
        )
        function script:BeatSw([object[]]$Rows, [hashtable]$Sw, $Ring = 1) { (New-SIHeartbeatFields -Ring $Ring -NowUtc $script:Now -Switch $Sw -CfgRows $Rows -DataInvoke $script:Data -Log { param($l) }) }
    }
    AfterAll {
        $global:SI_Uplink_SendPipelineQueue = $script:SavedQueueSetting
        [Environment]::SetEnvironmentVariable('SI_UPLINK_SENDPIPELINEQUEUE', $script:SavedQueueEnv)
    }

    It 'ON on rings 0-3 by itself (no setting, no job variable): the waiting requests are on the heartbeat' {
        @((Get-SIHeartbeatFieldsContract).PipelineQueueRings) -join ',' | Should -Be '0,1,2,3' -Because 'Invardia wrote queuedRequests live (HEARTBEAT-FIELDS v18)'
        foreach ($r in @(0, 1, 2, 3)) {
            (Resolve-SIUplinkPipelineQueueSwitch -Ring $r -Value $null -EnvValue '').On | Should -BeTrue -Because "ring $r is confirmed"
            $p = (BeatSw ((Cfg -Queued 2) + $script:Waiting) $script:Sw $r)['Pipeline']
            @($p.queuedRequests).Count | Should -Be 2 -Because "ring $r"
            Test-SIHeartbeatField -Name 'Pipeline' -Value $p | Should -BeNullOrEmpty
        }
    }

    It 'the switch OFF (the setting, the job variable, the tick''s own switch), or an anonymous caller whose ring is not known: no queuedRequests, and the heartbeat is byte for byte the one without the waiting requests' {
        (Resolve-SIUplinkPipelineQueueSwitch -Ring $null -Value $null -EnvValue '').On | Should -BeFalse -Because 'an unknown ring is on only for an identified caller (#1624)'
        (Resolve-SIUplinkPipelineQueueSwitch -Ring 1 -Value 'off' -EnvValue '').On | Should -BeFalse
        (Resolve-SIUplinkPipelineQueueSwitch -Ring 1 -Value $null -EnvValue 'off').On | Should -BeFalse
        try {
            $global:SI_Uplink_SendPipelineQueue = 'off'
            foreach ($r in @(0, 1, 2, 3, $null)) {
                $with = BeatSw ((Cfg -Queued 2) + $script:Waiting) $script:Sw $r
                $without = BeatSw (Cfg -Queued 2) $script:Sw $r
                $with['Pipeline'].PSObject.Properties['queuedRequests'] | Should -BeNullOrEmpty
                (ConvertTo-Json -InputObject $with -Depth 12 -Compress) | Should -BeExactly (ConvertTo-Json -InputObject $without -Depth 12 -Compress)
            }
        } finally { $global:SI_Uplink_SendPipelineQueue = $null }
        $sw = $script:Sw.Clone(); $sw['PipelineQueue'] = $false
        $with = BeatSw ((Cfg -Queued 2) + $script:Waiting) $sw
        (ConvertTo-Json -InputObject $with -Depth 12 -Compress) | Should -BeExactly (ConvertTo-Json -InputObject (BeatSw (Cfg -Queued 2) $sw) -Depth 12 -Compress)
    }

    It 'the target is Invardia''s own check, exactly: a real job key and a stage id pass; a target outside it or over 64 characters drops that entry alone, never the field' {
        $c = Get-SIHeartbeatFieldsContract
        $c.QueuedRequestTarget | Should -BeExactly '^[A-Za-z0-9 ._()/:-]{1,64}$'
        $rows = @(
            (QRow 1 'step' 'asset-datasync' 'manual' '' $script:Now.AddMinutes(-50))
            (QRow 2 'stage' 'correlate' 'manual' '' $script:Now.AddMinutes(-40))
            (QRow 3 'step' 'bad;target' 'manual' '' $script:Now.AddMinutes(-30))
            (QRow 4 'from-step' ('a' * 65) 'manual' '' $script:Now.AddMinutes(-20))
            (QRow 5 'step' ('Step A (x)/y:z_1.' + ('b' * 47)) 'manual' '' $script:Now.AddMinutes(-10))
        )
        @($rows[4].Name.Length) | Should -Be 64
        $q = Get-SIHeartbeatQueuedRequests -Rows $rows
        @($q | ForEach-Object { $_.target }) -join '|' | Should -BeExactly ('asset-datasync|correlate|Step A (x)/y:z_1.' + ('b' * 47))
        $sw = $script:Sw.Clone(); $sw['PipelineQueue'] = $true
        $p = (BeatSw ((Cfg -Queued 5) + $rows) $sw)['Pipeline']
        @($p.queuedRequests).Count | Should -Be 3 -Because 'the two bad entries are dropped alone'
        $p.queuedRuns | Should -Be 5
        # only bad ones: the key is left out, the rest of Pipeline is sent
        $bad = (BeatSw ((Cfg -Queued 2) + @($rows[2], $rows[3])) $sw)['Pipeline']
        $bad.PSObject.Properties['queuedRequests'] | Should -BeNullOrEmpty
        $bad.state | Should -Be 'succeeded'
        # SI's own check refuses what Invardia refuses
        $base = Get-SIHeartbeatPipeline -Rows (Cfg) -NowUtc $script:Now
        $e = { param($t) New-SIHeartbeatOrdered -Names $c.QueuedRequestFields -Values @{ kind = 'step'; target = $t; trigger = 'manual'; requester = 'unknown'; queuedUtc = '2026-11-13T06:00:00Z' } }
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'asset-datasync'), (& $e 'correlate'))) | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'bad;target'))) | Should -Match 'target'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e ('a' * 65)))) | Should -Match 'target'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e ''))) | Should -Match 'target'
    }

    It 'ON: the agreed shape -- oldest first, exactly kind, target, trigger, requester, queuedUtc; a class for who asked, never the stored text' {
        $sw = $script:Sw.Clone(); $sw['PipelineQueue'] = $true
        $p = (BeatSw ((Cfg -Queued 2) + $script:Waiting) $sw)['Pipeline']
        Test-SIHeartbeatField -Name 'Pipeline' -Value $p | Should -BeNullOrEmpty
        @($p.PSObject.Properties.Name)[-1] | Should -Be 'queuedRequests'
        $q = @($p.queuedRequests)
        $q.Count | Should -Be 2
        @($q[0].PSObject.Properties.Name) -join ',' | Should -Be 'kind,target,trigger,requester,queuedUtc'
        $q[0].kind | Should -Be 'pipeline'; $q[0].target | Should -BeNullOrEmpty; $q[0].trigger | Should -Be 'manual'; $q[0].requester | Should -Be 'support'
        $q[0].queuedUtc | Should -Be '2026-11-13T05:38:00Z'
        $q[1].kind | Should -Be 'from-step'; $q[1].target | Should -Be 'asset-datasync'; $q[1].requester | Should -Be 'person'
        $p.queuedRuns | Should -Be 2
        $json = ConvertTo-Json -InputObject $p -Depth 12 -Compress
        $json | Should -Not -Match 'jane\.doe|contoso|Invardia support' -Because 'no person''s name and no stored requester text leaves the install'
        $json | Should -Match '"queuedRequests":\[\{"kind":"pipeline","target":null,"trigger":"manual","requester":"support","queuedUtc":"2026-11-13T05:38:00Z"\}'
    }

    It 'ON: at most five (queuedRuns keeps the full count); nothing waiting = the key is left out, never []' {
        $sw = $script:Sw.Clone(); $sw['PipelineQueue'] = $true
        $many = @(1..7 | ForEach-Object { QRow $_ 'step' ('step-{0}' -f $_) 'manual' 'someone' $script:Now.AddMinutes(-100 + $_) })
        $p = (BeatSw ((Cfg -Queued 7) + $many) $sw)['Pipeline']
        @($p.queuedRequests).Count | Should -Be 5
        @($p.queuedRequests | ForEach-Object target) -join ',' | Should -Be 'step-1,step-2,step-3,step-4,step-5'
        $p.queuedRuns | Should -Be 7
        $none = (BeatSw (Cfg -Queued 0) $sw)['Pipeline']
        $none.PSObject.Properties['queuedRequests'] | Should -BeNullOrEmpty
    }

    It 'the invalid entries are dropped FIRST, then the five oldest are taken: bad rows at the head never hide the good ones' {
        $rows = @(1..3 | ForEach-Object { QRow $_ 'step' ('bad;{0}' -f $_) 'manual' '' $script:Now.AddMinutes(-200 + $_) }) +
                @(4..10 | ForEach-Object { QRow $_ 'step' ('step-{0}' -f $_) 'manual' '' $script:Now.AddMinutes(-100 + $_) })
        @((Get-SIHeartbeatQueuedRequests -Rows $rows) | ForEach-Object { $_.target }) -join ',' | Should -Be 'step-4,step-5,step-6,step-7,step-8'
        (Get-SIHeartbeatFieldsContract).QueuedRequestsRead | Should -BeGreaterThan ((Get-SIHeartbeatFieldsContract).MaxQueuedRequests) -Because 'the read is a window wider than the five sent'
    }

    It 'who asked, as a class: schedule first by the trigger, then support / update / person / unknown' {
        Get-SIHeartbeatRequesterClass -RequestedBy 'jane' -Trigger 'catch-up' | Should -Be 'schedule'
        Get-SIHeartbeatRequesterClass -RequestedBy '' -Trigger 'schedule' | Should -Be 'schedule'
        Get-SIHeartbeatRequesterClass -RequestedBy 'Invardia support (internal)' -Trigger 'manual' | Should -Be 'support'
        Get-SIHeartbeatRequesterClass -RequestedBy 'SecurityInsight update' -Trigger 'manual' | Should -Be 'update'
        Get-SIHeartbeatRequesterClass -RequestedBy 'update' -Trigger 'manual' | Should -Be 'update'
        Get-SIHeartbeatRequesterClass -RequestedBy 'caj-si-updater' -Trigger 'manual' | Should -Be 'update'
        Get-SIHeartbeatRequesterClass -RequestedBy 'admin@contoso.example' -Trigger 'manual' | Should -Be 'person'
        Get-SIHeartbeatRequesterClass -RequestedBy '' -Trigger 'manual' | Should -Be 'unknown'
    }

    It 'the check: the agreed entries pass; more than five, an empty list, an unknown value, a target for pipeline, a bad time are refused; a refusal strips it' {
        $base = Get-SIHeartbeatPipeline -Rows (Cfg) -NowUtc $script:Now
        $e = { param($k = 'step', $t = 'identity', $g = 'manual', $r = 'person', $u = '2026-11-13T06:00:00Z') New-SIHeartbeatOrdered -Names (Get-SIHeartbeatFieldsContract).QueuedRequestFields -Values @{ kind = $k; target = $t; trigger = $g; requester = $r; queuedUtc = $u } }
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e), (& $e 'pipeline' $null))) | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @(1..6 | ForEach-Object { & $e })) | Should -Match 'at most 5'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @()) | Should -Match 'empty'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'job'))) | Should -Match 'kind'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'step' 'identity' 'manual' 'jane@contoso.example'))) | Should -Match 'requester'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'pipeline' 'identity'))) | Should -Match 'target is not null'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'step' 'identity' 'now'))) | Should -Match 'trigger'
        Test-SIHeartbeatField -Name 'Pipeline' -Value (Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e 'step' 'identity' 'manual' 'person' '13-11-2026'))) | Should -Match 'queuedUtc'
        $with = Add-SIPipelineQueuedRequests -Pipeline $base -Requests @((& $e))
        Test-SIPipelineHasExtras $with | Should -BeTrue
        (Remove-SIPipelineEta $with).PSObject.Properties['queuedRequests'] | Should -BeNullOrEmpty -Because 'a refusal resends Pipeline without it'
        # its place: after stalledSteps, before housekeepingRowsLeft
        $hk = Add-SIPipelineHousekeeping -Pipeline $base -RowsLeft 3
        @((Add-SIPipelineQueuedRequests -Pipeline $hk -Requests @((& $e))).PSObject.Properties.Name)[-2..-1] -join ',' | Should -Be 'queuedRequests,housekeepingRowsLeft'
    }

    It 'the read: the oldest waiting requests (a window of 50) in the same batch, inside the queue''s own TRY' {
        $sql = Get-SIHeartbeatFieldsCfgSql
        $blk = [regex]::Match($sql, "(?s)IF OBJECT_ID\(N'cfg\.PipelineQueue'\) IS NOT NULL\s+BEGIN\s+BEGIN TRY(.*?)END TRY").Groups[1].Value
        $blk | Should -Match ([regex]::Escape("SELECT TOP (50) N'qreq', LEFT(Target, 128), LEFT(Scope, 32), RequestedUtc, Id, LEFT(RequestedBy, 256), LEFT(Trg, 128) FROM cfg.PipelineQueue WHERE PipelineId = N'daily' AND State = N'Queued' ORDER BY Id;"))
    }
}
