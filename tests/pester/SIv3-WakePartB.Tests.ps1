#Requires -Version 7.2
# SI-TestScope: PrivateRepo -- the queue start of the jobs that run as another identity, part B (engine + updater + setup)
<#
    SecurityInsight -- RIGHTS-1 7b PART B: the index build and asset tagging through their queues, and the schedule
    changes of the five jobs of another identity through the updater. What must hold:
      (1) THE CHECK (container\updater\_shared\SI-WakeValidate.ps1): the index build's values are each BOUNDED (fixed choices,
          a whole number in range, an anchored name pattern); asset tagging's stop needs its execution, of that job only;
      (2) THE RECEIVER: the stop is made only for an execution Azure lists for caj-si-asset-tagging; the index build is
          started with its own container and exactly the values asked;
      (3) THE SENDER and the runner's seams: a step of asset tagging is started through its queue and finds its new execution;
          the queue start OFF = the ARM start as before (the engine keeps its resource-group-wide right exactly as long);
      (4) THE SCHEDULE CHANGES: the runner LEAVES the rows of the five jobs; the updater applies exactly those, read back;
      (5) THE FLAG: SI-EngineJobScope.ps1's Kept list is empty; the run-limit heal never changes a job of another identity;
      (6) THE WIRING (runner, data sync, job requests, updater).
    OFFLINE: ARM, SQL and the queues are fakes. NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-WakeValidate.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterWake.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdaterStart.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-WakeSend.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-EngineJobScope.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-JobTriggerRequests.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataPausedBuild.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterJobTrigger.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-14T12:00:00', 'Utc')
    $script:Fresh = $script:Now.AddMinutes(-2)
    function script:PBMsg([string]$Json, [string]$Queue) { ConvertFrom-SIWakeMessage -Queue $Queue -Text $Json -InsertedUtc $script:Fresh -NowUtc $script:Now }
    $script:Base = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-si-test/providers/Microsoft.App/jobs'
    function script:New-PBJob([string]$Name, [string]$Trigger = 'Schedule', [string]$Cron = '50 5 * * *') {
        $cfg = [ordered]@{ triggerType = $Trigger; replicaTimeout = 3600 }
        if ($Trigger -eq 'Schedule') { $cfg.scheduleTriggerConfig = [pscustomobject]@{ cronExpression = $Cron; parallelism = 1; replicaCompletionCount = 1 } }
        else { $cfg.manualTriggerConfig = [pscustomobject]@{ parallelism = 1; replicaCompletionCount = 1 } }
        [pscustomobject]@{ name = $Name; tags = [pscustomobject]@{}
                           properties = [pscustomobject]@{ configuration = [pscustomobject]$cfg
                                                           template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'main'; image = 'cr/si:v1'; env = @([pscustomobject]@{ name = 'A'; value = 'b' }) }) } } }
    }
}

Describe '(1) the check: the index build''s values are bounded, asset tagging''s stop names its own execution' -Tag 'none' {
    It 'part B: the allow-list takes the index build''s values and refuses any other' {
        # exactly what the runner and the data sync send (Invoke-SIJobFlowRun.ps1, Get-SIDataPausedBuildStartEnv)
        foreach ($v in @(
            [ordered]@{ SI_INDEXBUILD_TABLE = 'sidata.Finding'; SI_INDEXBUILD_INDEX = 'IX_Finding_Key'; SI_INDEXBUILD_MINUTES = '75'; SI_INDEXBUILD_FORCE = '1'; SI_INDEXBUILD_PARTITIONSWITCH = '1'; SI_INDEXBUILD_CAP = '0' },
            [ordered]@{ SI_INDEXBUILD_TABLE = ''; SI_INDEXBUILD_INDEX = ''; SI_INDEXBUILD_MINUTES = '0'; SI_INDEXBUILD_FORCE = '0'; SI_INDEXBUILD_PARTITIONS = '1'; SI_INDEXBUILD_KEEP = '5' },
            (Get-SIDataPausedBuildStartEnv -Tables @('sidata.*') -For 'this data sync'),
            (Get-SIDataPausedBuildStartEnv -Tables @('sidata.*') -For 'the data sync''s idle work'))) {
            $t = New-SIWakeMessageText -Target 'index-build' -Id 'r1' -Values $v
            $r = PBMsg $t 'si-wake-index-build'
            $r.Ok | Should -BeTrue -Because $r.Why
            foreach ($k in @($v.Keys)) { if ([string]$v[$k] -ne '') { $r.Values[$k] | Should -BeExactly ([string]$v[$k]) } else { $r.Values.Contains($k) | Should -BeFalse } }
        }
        $bad = @(
            @('{"SI_INDEXBUILD_MINUTES":"1441"}', 'whole number 0..1440'), @('{"SI_INDEXBUILD_MINUTES":"-1"}', 'whole number'), @('{"SI_INDEXBUILD_MINUTES":"075"}', 'whole number'),
            @('{"SI_INDEXBUILD_MINUTES":" 5"}', 'whole number'), @('{"SI_INDEXBUILD_KEEP":"1"}', '2..999'),
            @('{"SI_INDEXBUILD_TABLE":"sidata.Finding;DROP TABLE x"}', 'must match'), @('{"SI_INDEXBUILD_TABLE":"Finding"}', 'must match'),
            @('{"SI_INDEXBUILD_INDEX":"IX x"}', 'must match'), @('{"SI_INDEXBUILD_INDEX":"IX''x"}', 'must match'), @('{"SI_INDEXBUILD_FORCE":"yes"}', 'one of'),
            @('{"SI_INDEXBUILD_CLEARTABLES":"dbo.*"}', 'one of'), @('{"SI_INDEXBUILD_CLEARFOR":"anything"}', 'one of'),
            @('{"SI_INDEXBUILD_SERVER":"sql.example.test"}', 'may not be set'), @('{"SI_UPDATER_MODE":"update-now"}', 'may not be set'),
            @('{"si_indexbuild_minutes":"5"}', 'may not be set'))
        foreach ($b in $bad) {
            $r = PBMsg ('{"v":1,"action":"start","job":"index-build","values":' + $b[0] + '}') 'si-wake-index-build'
            $r.Ok | Should -BeFalse -Because $b[0]; $r.Why | Should -Match ([regex]::Escape($b[1]))
        }
        (PBMsg '{"v":1,"action":"stop","job":"index-build","values":{"EXECUTION":"caj-si-index-build-ab12"}}' 'si-wake-index-build').Ok | Should -BeFalse -Because 'the index build is never stopped through its queue'
        (PBMsg '{"v":1,"action":"start","job":"index-build"}' 'si-wake-asset-tagging').Ok | Should -BeFalse -Because 'each queue starts its own job only'
    }
    It 'part B: asset-tagging stop takes only its own execution name' {
        $r = PBMsg '{"v":1,"action":"stop","job":"asset-tagging","values":{"EXECUTION":"caj-si-asset-tagging-ab12cd"}}' 'si-wake-asset-tagging'
        $r.Ok | Should -BeTrue; $r.Action | Should -Be 'stop'; $r.Values['EXECUTION'] | Should -Be 'caj-si-asset-tagging-ab12cd'
        (PBMsg '{"v":1,"action":"stop","job":"asset-tagging"}' 'si-wake-asset-tagging').Why | Should -Match 'needs EXECUTION'
        foreach ($x in 'caj-si-updater-ab12', 'caj-si-asset-tagging-AB12', 'caj-si-asset-tagging-', 'caj-si-asset-tagging-ab12/../x', 'caj-si-asset-tagging-12345678901234567') {
            (PBMsg ('{"v":1,"action":"stop","job":"asset-tagging","values":{"EXECUTION":"' + $x + '"}}') 'si-wake-asset-tagging').Ok | Should -BeFalse -Because $x
        }
        (PBMsg '{"v":1,"action":"start","job":"asset-tagging","values":{"EXECUTION":"caj-si-asset-tagging-ab12"}}' 'si-wake-asset-tagging').Ok | Should -BeFalse -Because 'a start takes no value'
    }
}

Describe '(2) the receiver: the stop and the index build start' {
    It 'the stop is made once per execution and only through the -Stop seam; a receiver without one refuses it' {
        $stopped = [System.Collections.Generic.List[string]]::new()
        $m = { param($id, $t) [pscustomobject]@{ Id = $id; PopReceipt = 'p'; Inserted = $script:Fresh; Text = $t } }
        # (named so: a -Receive block sees the receiver's own $msgs)
        $pbMsgs = @{ 'si-wake-asset-tagging' = @((& $m 'a' '{"v":1,"action":"stop","job":"asset-tagging","values":{"EXECUTION":"caj-si-asset-tagging-x1"}}'),
                                               (& $m 'b' '{"v":1,"action":"stop","job":"asset-tagging","values":{"EXECUTION":"caj-si-asset-tagging-x1"}}')) }
        $r = Invoke-SIUpdaterWakeJob -NowUtc $script:Now -Receive { param($Queue, $Max) @($pbMsgs[$Queue]) } -Remove { param($Queue, $mm) } -Start { throw 'never a start' } -Stop { param($T, $E) $stopped.Add("$T|$E"); $E }
        @($stopped) | Should -Be @('asset-tagging|caj-si-asset-tagging-x1')
        @($r.Results | ForEach-Object Result) | Should -Be @('started', 'collapsed')
        $r2 = Invoke-SIUpdaterWakeJob -NowUtc $script:Now -Receive { param($Queue, $Max) @($pbMsgs[$Queue]) } -Remove { param($Queue, $mm) } -Start { 'x' }
        @($r2.Results | ForEach-Object Result) | Should -Be @('refused', 'refused')
    }
    It 'the REAL run: an execution Azure does not list for caj-si-asset-tagging is never stopped; one it lists is; the index build starts with its own container and the values asked' {
        $calls = [System.Collections.Generic.List[string]]::new(); $bodies = [System.Collections.Generic.List[object]]::new()
        $ins = [datetime]::UtcNow.AddMinutes(-1).ToString('R')
        $q = { param($t) '<?xml version="1.0" encoding="utf-8"?><QueueMessagesList><QueueMessage><MessageId>id1</MessageId><InsertionTime>' + $ins + '</InsertionTime><PopReceipt>pr</PopReceipt><MessageText>' + $t + '</MessageText></QueueMessage></QueueMessagesList>' }
        $script:PBQueue = @{}
        $rest = { param($Method, $Uri, $Body, $Resource, $Headers) $calls.Add("$Method $Uri")
                  foreach ($k in @($script:PBQueue.Keys)) { if ($Method -eq 'GET' -and $Uri -like "*/$k/messages?*") { return [pscustomobject]@{ Status = 200; Body = $script:PBQueue[$k] } } }
                  if ($Method -eq 'GET') { return [pscustomobject]@{ Status = 200; Body = '<QueueMessagesList></QueueMessagesList>' } }
                  [pscustomobject]@{ Status = 204; Body = '' } }
        $arm = { param($Method, $Path, $Body) $calls.Add("ARM $Method $Path")
                 if ($Method -eq 'GET' -and $Path -like '*/caj-si-asset-tagging/executions') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'caj-si-asset-tagging-ok1' }) } }
                 if ($Method -eq 'GET') { return (New-PBJob 'caj-si-index-build' 'Manual') }
                 $bodies.Add($Body); [pscustomobject]@{ name = 'exec-1' } }
        $env = @{ SI_UPDATER_WAKE_ACCOUNT = 'stsitest01'; SI_UPDATER_SUBSCRIPTION_ID = '00000000-0000-0000-0000-000000000001'; SI_UPDATER_RESOURCE_GROUP = 'rg-si-test'; SI_UPDATER_JOB_NAME = 'caj-si-updater' }
        $script:PBQueue['si-wake-asset-tagging'] = & $q '{"v":1,"action":"stop","job":"asset-tagging","values":{"EXECUTION":"caj-si-asset-tagging-other"}}'
        $said = [System.Collections.Generic.List[string]]::new()
        $null = Invoke-SIUpdaterWakeRun -Rest $rest -Arm $arm -Env $env -Say { param($l, $t) $said.Add($t) }
        @($calls | Where-Object { $_ -like 'ARM POST*' }).Count | Should -Be 0
        @($said | Where-Object { $_ -match 'result=failed' -and $_ -match 'is_not_an_execution_of_caj-si-asset-tagging|is not an execution of caj-si-asset-tagging' }).Count | Should -Be 1
        $calls.Clear()
        $script:PBQueue['si-wake-asset-tagging'] = & $q '{"v":1,"action":"stop","job":"asset-tagging","values":{"EXECUTION":"caj-si-asset-tagging-ok1"}}'
        $null = Invoke-SIUpdaterWakeRun -Rest $rest -Arm $arm -Env $env -Say { param($l, $t) }
        @($calls | Where-Object { $_ -like 'ARM POST */jobs/caj-si-asset-tagging/stop/caj-si-asset-tagging-ok1' }).Count | Should -Be 1
        @($calls | Where-Object { $_ -like 'ARM POST */start' }).Count | Should -Be 0
        $calls.Clear(); $script:PBQueue.Clear()
        $script:PBQueue['si-wake-index-build'] = & $q '{"v":1,"action":"start","job":"index-build","values":{"SI_INDEXBUILD_TABLE":"sidata.Finding","SI_INDEXBUILD_INDEX":"IX_A","SI_INDEXBUILD_MINUTES":"60"}}'
        $null = Invoke-SIUpdaterWakeRun -Rest $rest -Arm $arm -Env $env -Say { param($l, $t) }
        @($calls | Where-Object { $_ -like 'ARM POST */jobs/caj-si-index-build/start' }).Count | Should -Be 1
        $c0 = @($bodies[$bodies.Count - 1].containers)[0]
        $c0.image | Should -Be 'cr/si:v1' -Because 'the job''s OWN container'
        @($c0.env | Where-Object { $_.name -eq 'SI_INDEXBUILD_INDEX' } | ForEach-Object value) | Should -Be @('IX_A')
        @($c0.env | Where-Object { $_.name -eq 'A' } | ForEach-Object value) | Should -Be @('b')
    }
}

Describe '(3) the sender and the runner''s seams' {
    It 'the sender: the index build''s values pass, an unknown name or a stop of another job is never sent' {
        $sent = [System.Collections.Generic.List[string]]::new(); $s = { param($q, $t) $sent.Add("$q|$t") }
        (Send-SIWakeRequest -Account 'st1' -Target 'index-build' -Values ([ordered]@{ SI_INDEXBUILD_SERVER = 'x' }) -Send $s).Ok | Should -BeFalse
        (Send-SIWakeRequest -Account 'st1' -Target 'dbinit' -Action 'stop' -Values ([ordered]@{ EXECUTION = 'caj-si-dbinit-1' }) -Send $s).Ok | Should -BeFalse
        (Send-SIWakeRequest -Account 'st1' -Target 'asset-tagging' -Action 'stop' -Send $s).Ok | Should -BeFalse
        (Send-SIWakeRequest -Account 'st1' -Target 'index-build' -Values ([ordered]@{ SI_INDEXBUILD_INDEX = "a`nb" }) -Send $s).Ok | Should -BeFalse
        $sent.Count | Should -Be 0
        $ok = Send-SIWakeRequest -Account 'st1' -Target 'index-build' -Values ([ordered]@{ SI_INDEXBUILD_MINUTES = '30' }) -Send $s -Id 'r1'
        $ok.Line | Should -Be 'queued r1 on si-wake-index-build'
        $sent[0] | Should -Match '^si-wake-index-build\|\{"v":1,"action":"start","job":"index-build","values":\{"SI_INDEXBUILD_MINUTES":"30"\},"id":"r1"'
        @((Get-SIWakeSendContract).Targets) | ForEach-Object { (Get-SIWakeSendContract).Queues.Contains($_) | Should -BeTrue }
        Get-SIWakeTarget -Job 'caj-si-asset-tagging' | Should -Be 'asset-tagging'; Get-SIWakeTarget -Job 'caj-si-flow' | Should -Be ''
    }
    It 'the pipeline''s asset-tagging step is started through its queue and finds its execution' {
        $calls = [System.Collections.Generic.List[string]]::new(); $state = @{ After = $false; Polls = 0 }
        $arm = { param($Method, $Path, $Body) $calls.Add("$Method $Path")
                 if ($Method -eq 'GET' -and $Path -like '*/caj-si-asset-tagging/executions') {
                     $state.Polls++
                     $v = @([pscustomobject]@{ name = 'caj-si-asset-tagging-old1' })
                     if ($state.After -and $state.Polls -ge 3) { $v = @([pscustomobject]@{ name = 'caj-si-asset-tagging-new2' }) + $v }
                     return [pscustomobject]@{ value = $v } }
                 [pscustomobject]@{ name = 'direct-1' } }
        $seams = New-SIJobFlowArmSeams -SubscriptionId '00000000-0000-0000-0000-000000000001' -ResourceGroup 'rg-si-test' -Arm $arm
        $seams.WakeSleep = { param($s) }
        $asked = [System.Collections.Generic.List[string]]::new()
        $seams.WakeSend = { param($T, $A, $V, $R) $asked.Add("$T|$A|$(if ($V) { $V['EXECUTION'] })"); $state.After = $true; [pscustomobject]@{ Ok = $true; Line = 'queued q1 on si-wake-asset-tagging'; Why = '' } }
        $seams.Start('asset-tagging') | Should -Be 'caj-si-asset-tagging-new2'
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 0 -Because 'the engine makes no start of a job of another identity'
        $seams.Stop('asset-tagging', 'caj-si-asset-tagging-new2')
        @($asked) | Should -Be @('asset-tagging|start|', 'asset-tagging|stop|caj-si-asset-tagging-new2')
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 0
        # no new execution within the wait: asked one more time, then the start fails -- never a direct start
        $state.After = $false; $state.Polls = 0
        $asks = [System.Collections.Generic.List[int]]::new(); $slept = @{ S = 0 }; $seams.WakeSleep = { param($s) $slept.S += $s }
        $seams.WakeSend = { param($T, $A, $V, $R) $asks.Add($slept.S); [pscustomobject]@{ Ok = $true; Line = 'queued q2 on si-wake-asset-tagging'; Why = '' } }
        { $seams.Start('asset-tagging') } | Should -Throw '*no execution was seen after 2 requests, 8 minutes each*'
        @($asks) | Should -Be @(0, 480) -Because 'the request lives 6 minutes on its queue, 2 more for a receiver that took it at the last moment'
        # a request lives no longer than the wait: given up, it never starts the job later on its own
        (Get-SIWakeSendContract).StepTtlSeconds | Should -Be $seams.WakeWaitSeconds; $seams.WakeWaitSeconds | Should -BeGreaterOrEqual 360; $seams.WakeGraceSeconds | Should -BeGreaterOrEqual 60
        # a start that comes after five minutes is found; reads that fail meanwhile are read again; a late one of the FIRST request is found too
        foreach ($at in 300, 700) {
            $slept.S = 0; $state.After = $false; $flaky = @{ N = 0 }
            $seams.Arm = { param($Method, $Path, $Body) $calls.Add("$Method $Path"); $flaky.N++; if ($slept.S -gt 20 -and $flaky.N % 3 -eq 0) { throw 'HTTP 503' }
                           [pscustomobject]@{ value = @($(if ($slept.S -ge $at) { [pscustomobject]@{ name = "caj-si-asset-tagging-late$at" } }), [pscustomobject]@{ name = 'caj-si-asset-tagging-old1' } | Where-Object { $_ }) } }
            $seams.Start('asset-tagging') | Should -Be "caj-si-asset-tagging-late$at"
        }
        $seams.Arm = $arm; $seams.WakeSleep = { param($s) }
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 0
        # an engine-own step is started over ARM as before
        $seams.Start('endpoint') | Should -Be 'direct-1'
    }
    It 'a direct start of another identity''s job is written into the run''s record BEFORE it is made; a start through the queue and an engine-own one are not' {
        $order = [System.Collections.Generic.List[string]]::new()
        $seams = New-SIJobFlowArmSeams -SubscriptionId '00000000-0000-0000-0000-000000000001' -ResourceGroup 'rg-si-test' -Arm { param($Method, $Path, $Body) if ($Method -eq 'POST') { $order.Add("start $(($Path -split '/')[-2])") }; if ($Path -like '*/executions') { return [pscustomobject]@{ value = @() } }; [pscustomobject]@{ name = 'd1' } }
        $seams.WakeNote = { param($T) $order.Add("note $T") }; $seams.WakeSend = { param($T, $A, $V, $R) $null }
        $null = $seams.Start('asset-tagging'); $null = $seams.Start('endpoint')
        @($order) | Should -Be @('note asset-tagging', 'start caj-si-asset-tagging', 'start caj-si-endpoint')
        # the write: the run that goes on, added to what is there; tried twice, never holding the start back
        $n = @{ I = 0; P = $null; Q = '' }
        Add-SIDirectStartMark -Invoke { param($Sql, $Params, $Mode) $n.I++; if ($n.I -eq 1) { throw 'busy' }; $n.P = $Params; $n.Q = $Sql } -Target 'index-build' -NowUtc ([datetime]'2026-12-15T10:00:00Z') | Should -BeTrue
        $n.P.Mark | Should -Be 'index-build@2026-12-15T10:00:00Z;'; $n.Q | Should -Match 'EndedUtc IS NULL'; $n.Q | Should -Match 'DirectStarts = LEFT\(ISNULL\(DirectStarts'
        Add-SIDirectStartMark -Invoke { throw 'down' } -Target 'updater' | Should -BeFalse; Add-SIDirectStartMark -Target 'updater' | Should -BeFalse
    }
    It 'a switch that is off falls back to direct starts while the resource-group right is still held' {
        $calls = [System.Collections.Generic.List[string]]::new()
        $arm = { param($Method, $Path, $Body) $calls.Add("$Method $Path"); if ($Method -eq 'GET' -and $Path -like '*/executions') { return [pscustomobject]@{ value = @() } }; if ($Method -eq 'GET') { return (New-PBJob 'caj-si-index-build' 'Manual') }; [pscustomobject]@{ name = 'direct-2' } }
        $seams = New-SIJobFlowArmSeams -SubscriptionId '00000000-0000-0000-0000-000000000001' -ResourceGroup 'rg-si-test' -Arm $arm
        $seams.WakeSend = { param($T, $A, $V, $R) $null }    # the runner's $siWakeSend: $null = the queue start is OFF
        $seams.Start('asset-tagging') | Should -Be 'direct-2'
        $seams.Stop('asset-tagging', 'caj-si-asset-tagging-1')
        @($calls | Where-Object { $_ -like 'POST */caj-si-asset-tagging/start' -or $_ -like 'POST */caj-si-asset-tagging/stop/caj-si-asset-tagging-1' }).Count | Should -Be 2
        # the data sync's clear: no account = the ARM start; an account = ONE request, never an ARM start
        $t = [pscustomobject]@{ SubscriptionId = 's'; ResourceGroup = 'r'; Base = $script:Base }
        $calls.Clear()
        (Start-SIDataPausedBuildClear -Target $t -Arm $arm).Started | Should -BeTrue
        @($calls | Where-Object { $_ -like 'POST */caj-si-index-build/start' }).Count | Should -Be 1
        $calls.Clear(); $sent = [System.Collections.Generic.List[string]]::new()
        $r = Start-SIDataPausedBuildClear -Target $t -Arm $arm -WakeAccount 'stsitest01' -WakeSend { param($q, $x) $sent.Add("$q|$x") }
        $r.Started | Should -BeTrue; $r.Execution | Should -Match '^queued [0-9a-f]{32} on si-wake-index-build$'
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 0
        $q, $x = $sent[0] -split '\|', 2
        (PBMsg $x $q).Ok | Should -BeTrue -Because 'the receiver accepts exactly what the data sync sends'
        # the secbundle gate reads the SAME switch row the senders read: off = the right is kept
        Get-SIWakeSwitchSql | Should -Match "Name = N'UpdaterWakeQueue' AND UpdatedBy = N'caj-si-updater'"
        Get-SIWakeReadySql | Should -Match "Name = N'UpdaterWakeRights' AND UpdatedBy = N'caj-si-updater'"
    }
    It 'the switch is on but the index build''s own queue is not ready: the data sync''s guard starts the job directly; ready = one request' {
        $c = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataPausedBuild.ps1'))
        $c | Should -Match ([regex]::Escape('Get-SIWakeAccount -Invoke $(if ($wi) { $wi } else { $Invoke }) -Target ''index-build'''))
        $sql = { param($q, $p, $m) @([pscustomobject]@{ Value = $(if ($q -match 'UpdaterWakeRights') { $script:PBReady } else { 'stsitest01' }) }) }
        $script:PBReady = '{"ready":["si-wake-updater","si-wake-image-check","si-wake-dbinit"]}'; Get-SIWakeAccount -Invoke $sql -Target 'index-build' | Should -Be ''
        $script:PBReady = '{"ready":["si-wake-updater","si-wake-image-check","si-wake-dbinit","si-wake-index-build"]}'; Get-SIWakeAccount -Invoke $sql -Target 'index-build' | Should -Be 'stsitest01'
    }
}

Describe '(4) the schedule changes of the five jobs go through the updater' {
    BeforeAll {
        function script:New-PBSql($Rows) {
            $w = @{ Rows = @($Rows); Recorded = [System.Collections.Generic.List[object]]::new(); Sql = [System.Collections.Generic.List[string]]::new(); Cut = $null; Changes = @(); Sends = @(); Unread = ''; Force = ''; Guard = 1 }
            $w.Invoke = { param($Sql, $Params, $Mode)
                # what the runner's hold is read from
                foreach ($q in @('SignedRequestEnforcement', 'Cut'), @('ConfigJournal', 'Changes'), @('CollectionSend', 'Sends')) {
                    if ($Sql -match "FROM cfg\.$($q[0])\b") { if ($w.Unread -eq $q[1]) { throw 'the database did not answer' }; if ($Mode -ne 'reader') { throw 'a write' }; return @($w[$q[1]] | Where-Object { $_ }) }
                }
                if ($Sql -match 'FROM sys\.triggers') { return $w.Guard }
                if ($Sql -match "Name = N'UpdateForce'") { if ($w.Force -eq 'unread') { throw 'the database did not answer' }; if ($Mode -ne 'reader') { throw 'a write' }; return @($(if ($w.Force) { [pscustomobject]@{ Value = $w.Force } })) }
                $w.Sql.Add($Sql)
                if ($Mode -eq 'reader') {
                    $f = $Sql.Substring([Math]::Max(0, $Sql.LastIndexOf('SELECT TOP')))
                    return @($w.Rows | Where-Object {
                        $j = $_.JobName
                        $inM = [regex]::Match($f, 'JobName IN \(([^)]*)\)'); $notM = [regex]::Match($f, 'JobName NOT IN \(([^)]*)\)')
                        ((-not $inM.Success) -or $inM.Groups[1].Value -match [regex]::Escape("N'$j'")) -and ((-not $notM.Success) -or $notM.Groups[1].Value -notmatch [regex]::Escape("N'$j'")) })
                }
                $w.Recorded.Add([pscustomobject]$Params) }.GetNewClosure()
            $w
        }
        function script:New-PBArm {
            $w = @{ Jobs = @{}; Calls = [System.Collections.Generic.List[string]]::new() }
            foreach ($n in 'caj-si-endpoint', 'caj-si-asset-tagging', 'caj-si-index-build', 'caj-si-flow') { $w.Jobs[$n] = New-PBJob $n }
            $w.Arm = { param($Method, $Path, $Body) $w.Calls.Add("$Method $Path"); $n = ($Path -split '/')[-1]
                if ($Method -eq 'GET' -and $Path -notmatch '/jobs/') { return [pscustomobject]@{ value = @($w.Jobs.Values) } }
                if ($Method -eq 'PATCH') { $j = $w.Jobs[$n]; $j.properties.configuration = $Body.properties.configuration; return $j }
                $w.Jobs[$n] }.GetNewClosure()
            $w
        }
        $script:PBRows = @([pscustomobject]@{ RequestId = 1; JobName = 'caj-si-endpoint'; Action = 'to-manual'; Cron = ''; RequestedBy = 'p'; AgeMinutes = 2 },
                           [pscustomobject]@{ RequestId = 2; JobName = 'caj-si-asset-tagging'; Action = 'to-manual'; Cron = ''; RequestedBy = 'p'; AgeMinutes = 2 },
                           [pscustomobject]@{ RequestId = 3; JobName = 'caj-si-index-build'; Action = 'to-schedule'; Cron = '0 3 * * *'; RequestedBy = 'p'; AgeMinutes = 2 })
    }
    It 'trigger rows of the five jobs are left for the updater and the updater applies only those' {
        $qs = @((Get-SIEngineJobScopeContract).QueueStart)
        $inst = @('caj-si-endpoint', 'caj-si-asset-tagging', 'caj-si-index-build', 'caj-si-flow')
        # the runner: the engine's own row applied; the rows of the jobs of another identity neither applied nor recorded
        $s = New-PBSql $script:PBRows; $a = New-PBArm
        $r = @(Invoke-SIJobTriggerRequests -Invoke $s.Invoke -Arm $a.Arm -Base $script:Base -Installed $inst -ExceptJobs $qs -Sleep { param($x) })
        @($r | ForEach-Object Job) | Should -Be @('caj-si-endpoint')
        @($s.Recorded | ForEach-Object Id) | Should -Be @(1)
        @($a.Calls | Where-Object { $_ -like 'PATCH *' }) | Should -Be @("PATCH $($script:Base)/caj-si-endpoint")
        $s.Sql[0] | Should -Match "AND JobName NOT IN \(N'caj-si-updater', N'caj-si-image-check', N'caj-si-index-build', N'caj-si-dbinit', N'caj-si-asset-tagging'\)"
        # the updater: ONLY the rows of the five jobs, read back, recorded; no engine scope read
        $s2 = New-PBSql $script:PBRows; $a2 = New-PBArm
        $r2 = @(Invoke-SIUpdaterJobTriggerStep -Root $script:SIRoot -Invoke $s2.Invoke -Arm $a2.Arm -Base $script:Base -Installed $inst -Sleep { param($x) })
        @($r2 | ForEach-Object Job) | Should -Be @('caj-si-asset-tagging', 'caj-si-index-build')
        @($r2 | ForEach-Object Outcome) | Should -Be @('applied', 'applied')
        $a2.Jobs['caj-si-asset-tagging'].properties.configuration.triggerType | Should -Be 'Manual'
        $a2.Jobs['caj-si-index-build'].properties.configuration.scheduleTriggerConfig.cronExpression | Should -Be '0 3 * * *'
        $a2.Jobs['caj-si-endpoint'].properties.configuration.triggerType | Should -Be 'Schedule' -Because 'the engine''s own job is the runner''s'
        @($a2.Calls | Where-Object { $_ -eq "GET $($script:Base)" }).Count | Should -Be 0 -Because 'the updater reads no engine scope'
        $s2.Sql[0] | Should -Match "AND JobName IN \(N'caj-si-updater', N'caj-si-image-check', N'caj-si-index-build', N'caj-si-dbinit', N'caj-si-asset-tagging'\)"
        # NOT applied, not recorded, one line: held, or not known; applied: enforced with nothing held, observe only with the same change
        $now = [datetime]::UtcNow; $one = '2026-12-01T00:00:00Z'
        $cut = { param($Adopted) [pscustomobject]@{ Id = 1; FromJournalId = 5; FromRequestId = 0; FromCollectionSendId = 0; StartedUtc = [datetime]$one; AdoptedUtc = $(if ($Adopted) { [datetime]$one } else { [DBNull]::Value }) } }
        $chg = [pscustomobject]@{ JournalId = 9; CommitId = 'c'; Entity = 'jobflow'; EntityKey = 'daily'; Op = 'update'; InitiatedBy = 'p'; CommittedUtc = $now.AddHours(-2); Signed = '' }
        $snd = [pscustomobject]@{ SendId = 3; Kind = 'resend'; Connector = 'cmdb'; RequestedBy = 'p'; RequestedUtc = $now.AddMinutes(-2); CorrelationId = 'x'; Signed = '' }
        $frc = { param([int]$Min) ConvertTo-Json -Compress -InputObject ([ordered]@{ v = 1; phase = 'holding'; version = '9.9.9'; holdUntilUtc = $now.AddMinutes($Min).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }) }
        $cases = @(@{ N = 'a change held'; Cut = (& $cut $true); Changes = @($chg); Go = $false; Say = 'wait while the pipeline is held' }, @{ N = 'a resend that waits'; Cut = (& $cut $true); Sends = @($snd); Go = $false; Say = 'wait while the pipeline is held' },
                   @{ N = 'the record unread'; Unread = 'Cut'; Go = $false; Say = 'could not be read' }, @{ N = 'the changes unread'; Cut = (& $cut $true); Unread = 'Changes'; Go = $false; Say = 'could not be read' }, @{ N = 'the resends unread'; Cut = (& $cut $true); Unread = 'Sends'; Go = $false; Say = 'could not be read' },
                   @{ N = 'enforced, nothing held'; Cut = (& $cut $true); Go = $true }, @{ N = 'observe only'; Cut = (& $cut $false); Changes = @($chg); Go = $true }, @{ N = 'nothing recorded yet'; Go = $true },
                   @{ N = 'a forced update is being installed'; Force = (& $frc 60); Go = $false; Say = 'wait while a forced update holds the pipeline' }, @{ N = 'a forced update held it, past its time'; Force = (& $frc -5); Go = $true }, @{ N = 'the forced update not readable (the runner holds nothing then)'; Force = 'unread'; Go = $true })
        foreach ($cs in $cases) {
            $s3 = New-PBSql $script:PBRows; foreach ($kk in 'Cut', 'Changes', 'Sends', 'Unread', 'Force') { if ($cs.ContainsKey($kk)) { $s3[$kk] = $cs[$kk] } }
            $a3 = New-PBArm; $said = [System.Collections.Generic.List[string]]::new()
            $r3 = @(Invoke-SIUpdaterJobTriggerStep -Root $script:SIRoot -Invoke $s3.Invoke -Arm $a3.Arm -Base $script:Base -Installed $inst -Sleep { param($x) } -Log { param($l, $m) $said.Add("$l $m") })
            $patched = @($a3.Calls | Where-Object { $_ -like 'PATCH *' }).Count
            if ($cs.Go) { $r3.Count | Should -Be 2 -Because $cs.N; $patched | Should -Be 2 -Because $cs.N }
            else {
                $r3.Count | Should -Be 0 -Because $cs.N; $patched | Should -Be 0 -Because $cs.N; $s3.Recorded.Count | Should -Be 0 -Because "$($cs.N): the rows wait"
                $said.Count | Should -Be 1 -Because $cs.N; $said[0] | Should -Match $cs.Say
            }
        }
        # a fresh left row asks the updater; the statement counts only the five jobs' waiting rows of the last 10 minutes
        Get-SIJobTriggerLeftSql -Jobs $qs | Should -Match "AppliedUtc IS NULL AND Action <> N'start-env' AND JobName IN \(N'caj-si-updater'.*\) AND RequestedUtc >= DATEADD\(MINUTE, -10, SYSUTCDATETIME\(\)\)"
        Get-SIJobTriggerPendingSql -OnlyJobs @("caj-si-x'); DROP TABLE y --") | Should -Match 'AND 1 = 0' -Because 'a name that is not a job name never reaches the statement'
    }
    It '3.1.96 security review: the updater carries out a request only while the guard against a rewritten request is in force' {
        $qs = @((Get-SIEngineJobScopeContract).QueueStart); $inst = @('caj-si-endpoint', 'caj-si-asset-tagging', 'caj-si-index-build', 'caj-si-flow')
        foreach ($g in 0, $null, 2) {
            $s = New-PBSql $script:PBRows; $s.Guard = $g; $a = New-PBArm; $said = [System.Collections.Generic.List[string]]::new()
            # (update day: the update's wake step runs before its database step -- on that first run the guard is not there yet)
            $r = @(Invoke-SIUpdaterJobTriggerStep -Root $script:SIRoot -Invoke $s.Invoke -Arm $a.Arm -Base $script:Base -Installed $inst -Sleep { param($x) } -Log { param($l, $m) $said.Add("$l $m") })
            $r.Count | Should -Be 0; @($a.Calls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 0; $s.Recorded.Count | Should -Be 0 -Because 'the rows wait, unchanged'
            @($said) | Should -Be @('WARN job trigger requests of the jobs of another identity: not carried out -- the guard that keeps a request from being rewritten is not in force (the next update applies the database schema again); the rows wait')
        }
        $s = New-PBSql $script:PBRows; $a = New-PBArm
        @(Invoke-SIUpdaterJobTriggerStep -Root $script:SIRoot -Invoke $s.Invoke -Arm $a.Arm -Base $script:Base -Installed $inst -Sleep { param($x) }).Count | Should -Be 2 -Because 'the guard in force: as before'
    }
    It '3.1.96: a change of a job of another identity the updater did not carry out within the day is closed by the runner as expired, never silently gone' {
        $qs = @((Get-SIEngineJobScopeContract).QueueStart)
        $runner = Get-SIJobTriggerPendingSql -ExceptJobs $qs
        $runner | Should -Match ("UPDATE cfg\.JobTriggerRequest SET AppliedUtc = SYSUTCDATETIME\(\), Outcome = N'expired', Detail = N'older than 24 h, not applied late -- the updater did not carry it out in time; ask again on Operations > Jobs' WHERE AppliedUtc IS NULL AND Action <> N'start-env' AND JobName IN \(N'caj-si-updater', N'caj-si-image-check', N'caj-si-index-build', N'caj-si-dbinit', N'caj-si-asset-tagging'\) AND RequestedUtc < DATEADD\(HOUR, -24, SYSUTCDATETIME\(\)\)")
        Get-SIJobTriggerPendingSql -OnlyJobs $qs | Should -Not -Match "not carry it out in time" -Because 'the updater expires its rows by its own decision, as before'
        Get-SIJobTriggerPendingSql | Should -Not -Match "not carry it out in time"
    }
    It '3.1.96 performance review: every note of a direct start in the engine has its time limit' {
        $hits = foreach ($fi in @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'engine') -Recurse -Filter *.ps1)) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($fi.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-SIDirectStartMark' }, $true)) {
                if (-not @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'LimitSeconds' }).Count) { '{0}:{1}' -f $fi.Name, $c.Extent.StartLineNumber } else { 'ok' }
            }
        }
        @($hits | Where-Object { $_ -ne 'ok' }) | Should -BeNullOrEmpty
        @($hits).Count | Should -BeGreaterOrEqual 8
    }
    It '3.1.96 performance review: a queued step''s wait ends by the clock, each read of its runs is bounded, and the lock is beaten by the clock between the reads' {
        $now = @{ T = [datetime]::SpecifyKind([datetime]'2026-12-16T10:00:00', 'Utc') }
        $beats = [System.Collections.Generic.List[datetime]]::new(); $reads = @{ N = 0; Pages = 0 }
        $seams = New-SIJobFlowArmSeams -SubscriptionId '00000000-0000-0000-0000-000000000001' -ResourceGroup 'rg-si-test' -Arm { param($M, $P, $B) throw 'only the bounded read is used while waiting' }
        $seams.WakeClock = { $now.T }
        $seams.WakeSleep = { param($s) $now.T = $now.T.AddSeconds($s) }
        # a slow ARM: each page of the runs takes 100 s and there is a second page
        $seams.WakeRead = { param($M, $P, $B) $reads.Pages++; $now.T = $now.T.AddSeconds(100); if ($P -notmatch 'page2') { $reads.N++; [pscustomobject]@{ value = @([pscustomobject]@{ name = 'old1' }); nextLink = 'https://management.azure.com/x/executions?page2' } } else { [pscustomobject]@{ value = @() } } }
        $seams.WakeBeat = New-SIJobFlowWaitBeat -Beat { $beats.Add($now.T) } -Clock { $now.T }
        $seams.WakeSend = { param($T, $A, $V, $R) [pscustomobject]@{ Ok = $true; Line = 'queued q on si-wake-asset-tagging'; Why = '' } }
        $t0 = $now.T
        { $seams.Start('asset-tagging') } | Should -Throw '*no execution was seen after 2 requests*'
        $took = ($now.T - $t0).TotalSeconds
        $took | Should -BeLessOrEqual (2 * (360 + 120 + 2 * 100 + 5) + 2 * 100) -Because 'each request''s wait ends at its limit by the clock, not after its sleeps'
        $beats.Count | Should -BeGreaterThan 0
        $gaps = @(for ($i = 1; $i -lt $beats.Count; $i++) { ($beats[$i] - $beats[$i - 1]).TotalSeconds }) + @(($beats[0] - $t0).TotalSeconds, ($now.T - $beats[-1]).TotalSeconds)
        ($gaps | Measure-Object -Maximum).Maximum | Should -BeLessOrEqual 160 -Because 'the lock is beaten between the reads, far inside the 15 minutes after which it counts as stale'
        # the beat itself: by the clock, the first call beats, a failing beat is tried at the next call
        $c = @{ T = $t0 }; $n = @{ B = 0; Fail = $true }
        $b = New-SIJobFlowWaitBeat -Beat { $n.B++; if ($n.Fail) { $n.Fail = $false; throw 'down' } } -Clock { $c.T } -EverySeconds 60
        & $b; & $b; $n.B | Should -Be 2 -Because 'a failed beat is tried again at once'
        $c.T = $c.T.AddSeconds(30); & $b; $n.B | Should -Be 2
        $c.T = $c.T.AddSeconds(31); & $b; $n.B | Should -Be 3
    }
}

Describe '(5) the flag and the run-limit heal' {
    It 'the Kept list is empty; the run-limit heal is skipped for a job that is not the engine''s own' {
        @((Get-SIEngineJobScopeContract).Kept).Count | Should -Be 0
        $w = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $a = $w.IndexOf('$retry.RaiseLimit = {'); $a | Should -BeGreaterThan 0
        $blk = $w.Substring($a, $w.IndexOf('Invoke-SIJobRunLimitHeal -Rest', $a) - $a)
        $blk | Should -Match ([regex]::Escape('Test-SIEngineJobQueueStart -Job $hj'))
        $blk | Should -Match 'Restart = \$false'
        $w.IndexOf("Test-SIEngineJobQueueStart -ErrorAction SilentlyContinue)) { . (Join-Path `$siRoot 'engine/_shared/SI-EngineJobScope.ps1') }") | Should -BeLessThan $a -Because 'the rule is loaded before the heal is wired'
    }
}

Describe '(6) the wiring' {
    It 'the runner, the data sync, the job requests and the updater use the queue start / the updater step' {
        $w = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $w | Should -Match ([regex]::Escape("`$ixW = & `$siWakeSend 'index-build' '' ('idle window: ' + `$IxWhat) `$IxEnv"))
        $w | Should -Match ([regex]::Escape('$ixExec = & $ixStart $ixEnv'))
        $w | Should -Match ([regex]::Escape('-Log $say -ExceptJobs $qsJobs'))
        $w | Should -Match ([regex]::Escape("Send-SIWakeRequest -Account `$jtAcct -Target 'updater' -Mode 'apply-settings'"))
        $w | Should -Match ([regex]::Escape('$armSeams.WakeSend = { param('))
        $w.IndexOf('$armSeams.WakeSend = { param(') | Should -BeGreaterThan $w.IndexOf('$siWakeSend = {')
        $jr = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\job-requests\Invoke-SIJobRequests.ps1'))
        $jr | Should -Match ([regex]::Escape("'caj-si-index-build' = 'index-build'; 'caj-si-asset-tagging' = 'asset-tagging'"))
        # each target only when its own queue is ready: the runner asks the read-back record, the job requests the receiver's rule
        $w | Should -Match ([regex]::Escape('if (-not $siWakeState.Ready[$Target]) { return $null }'))
        $jr | Should -Match ([regex]::Escape('if ($wa -and @($wakeRead.Queues) -ccontains [string](Get-SIWakeSendContract).Queues[$wakeTargets[$Job]]) {'))
        $ds = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-data\Invoke-SIDataSync.ps1'))
        ([regex]::Matches($ds, [regex]::Escape('-Seams @{ WakeInvoke = $guardCommon.Invoke }'))).Count | Should -Be 2
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $i = $u.IndexOf('$null = Invoke-SIUpdaterJobTriggerRunStep -Store $proStore -SubscriptionId $sub -ResourceGroup $rg')
        $i | Should -BeGreaterThan 0
        $i | Should -BeLessThan $u.IndexOf("Write-UpdLog 'apply-settings run: the settings handed over in the web app were applied -- nothing else runs'") -Because 'the apply-settings run the runner asks for applies them'
    }
}
