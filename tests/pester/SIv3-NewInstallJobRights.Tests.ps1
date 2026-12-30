#Requires -Version 7.0
<#
    3.1.107 (owner decision 3ef43d9b "A) Narrow it to the engine's own jobs"; Invardia's ask): a NEW install gives the engine NO
    job right on the resource group -- Bootstrap-ContainerAppJob.ps1 and setup\Grant-SIIdentity.ps1 give "Container Apps Jobs
    Contributor" per engine-own job only (the same rule and code path the updater uses: setup\_shared\SI-EngineJobGrants.ps1,
    engine\_shared\SI-EngineJobScope.ps1 Get-SIEngineOwnJobs), so a new install starts with no si-upd-0821:
      * the grant set of a new install (its jobs as Bootstrap makes them): one row per engine-own job, at that job; no row at the
        resource group; none on caj-si-updater, caj-si-support-query, the wake receiver or any job of another identity;
      * the decision both installers ask answers NO at a new install (and reads nothing);
      * THE FIRST PIPELINE START WORKS: every step of the default pipeline (config\job-flow.locked.json defaultFlow) is an
        engine-own job -- covered by its per-job row; none is a job of another identity (those are started through their queue);
      * the queues are proven before they are needed: the guided install gives the engine's Sender per wake queue in its
        updater step (setup\Install-SIUpdaterJob.ps1 step 3c, Invoke-SIUpdaterWakeConverge -- the updater's own code path) BEFORE
        the first run, and starts the updater once at its end, whose run turns the queue start on.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-EngineJobGrants.ps1'))
    $script:Sub = '00000000-1111-2222-3333-444444444444'; $script:RgName = 'rg-si'
    $script:Rg = "/subscriptions/$($script:Sub)/resourceGroups/$($script:RgName)"
    $script:Engine = 'eeeeeeee-1111-2222-3333-444444444444'; $script:Upd = 'dddddddd-1111-2222-3333-444444444444'
    $script:Job = {
        param([string]$Name, [string]$Principal)
        [pscustomobject]@{ name = $Name; id = "$($script:Rg)/providers/Microsoft.App/jobs/$Name"
            identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]@{ "/subscriptions/$($script:Sub)/resourceGroups/$($script:RgName)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-$Name" = [pscustomobject]@{ principalId = $Principal; clientId = [guid]::NewGuid().ToString() } } } }
    }
    $flow = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\job-flow.locked.json')) | ConvertFrom-Json
    $script:Pipeline = @($flow.defaultFlow | ForEach-Object { 'caj-si-' + [string]$_ })
    # a new install's jobs as Bootstrap makes them: the pipeline runner + every pipeline step as the engine; the updater, the wake
    # receiver and the support query as the updater identity
    $script:NewJobs = @(@('caj-si-flow', 'caj-si-heartbeat') + $script:Pipeline | ForEach-Object { & $script:Job $_ $script:Engine }) +
                      @('caj-si-updater', 'caj-si-updater-wake', 'caj-si-support-query', 'caj-si-image-check', 'caj-si-dbinit' | ForEach-Object { & $script:Job $_ $script:Upd })
}

Describe 'a new install: per job only, never the resource group' -Tag 'none' {
    It 'the grant set: one row per engine-own job at that job; no resource-group row; none on a job of another identity' {
        $plan = Get-SIEngineJobGrantPlan -Jobs $script:NewJobs -PrincipalId $script:Engine
        $rows = @($plan.Rows)
        $rows.Count | Should -Be (2 + $script:Pipeline.Count)
        @($rows | Where-Object { $_.Scope -ieq $script:Rg -or $_.Scope -notmatch '/providers/Microsoft\.App/jobs/caj-si-' }) | Should -BeNullOrEmpty
        @($rows | Where-Object { $_.Role -ne 'Container Apps Jobs Contributor' }) | Should -BeNullOrEmpty
        foreach ($n in 'caj-si-updater', 'caj-si-updater-wake', 'caj-si-support-query', 'caj-si-image-check', 'caj-si-dbinit') { @($rows | Where-Object { $_.Job -eq $n }) | Should -BeNullOrEmpty -Because $n }
        @($plan.Skipped | ForEach-Object Job) | Should -Contain 'caj-si-updater'
    }
    It 'the decision both installers ask: NO at a new install and at any other, reading nothing; only -Restore says yes' {
        $calls = [System.Collections.Generic.List[string]]::new()
        $arm = { param($m, $p, $b) $calls.Add("$m $p"); $null }.GetNewClosure()
        (Get-SIEngineJobRgGrantDecision -Arm $arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName).Give | Should -BeFalse
        (Get-SIEngineJobRgGrantDecision -Arm $arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -Restore).Give | Should -BeTrue
        $calls.Count | Should -Be 0
    }
    It 'Bootstrap and Grant-SIIdentity add the resource-group row ONLY on that decision, and the per-job rows always' {
        $b = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'Bootstrap-ContainerAppJob.ps1')); $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Grant-SIIdentity.ps1'))
        $b | Should -Match ([regex]::Escape('if ($rgGive -and $rgGive.Give) {'))
        $b | Should -Match ([regex]::Escape('$ej = Invoke-SIEngineJobGrants -Arm $ejArm -SubscriptionId $subId -ResourceGroup $ResourceGroupName -Apply'))
        $g | Should -Match ([regex]::Escape('if ($rgGive.Give) { @(Get-SIEngineJobsGrant'))
        $g | Should -Match ([regex]::Escape('@((Get-SIEngineJobGrantPlan -Jobs $jobsList -PrincipalId ([string]$principal)).Rows)'))
        foreach ($t in $b, $g) { $t | Should -Match ([regex]::Escape('Get-SIEngineJobRgGrantDecision -Arm $rgArm')) }
    }
}

Describe 'a new install: the first pipeline start works, and the queues are proven before they are needed' {
    It 'every step of the default pipeline is an engine-own job (covered per job); none is a job of another identity' {
        $c = Get-SIEngineJobScopeContract
        $script:Pipeline.Count | Should -BeGreaterThan 5
        foreach ($j in $script:Pipeline) {
            @($c.Never) | Should -Not -Contain $j -Because "$j is a pipeline step: the engine starts it with its per-job right"
            @($c.QueueStart) | Should -Not -Contain $j
        }
        $own = @((Get-SIEngineJobGrantPlan -Jobs $script:NewJobs -PrincipalId $script:Engine).Rows | ForEach-Object Job)
        foreach ($j in @('caj-si-flow') + $script:Pipeline) { $own | Should -Contain $j }
    }
    It 'the guided install gives the Sender per wake queue in its updater step before the first run, and starts the updater once at its end' {
        $gi = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstall.ps1'))
        $order = @([regex]::Matches($gi, "(?m)^\s{4}'(?<s>[a-z0-9-]+)'\s+=\s+'") | ForEach-Object { $_.Groups['s'].Value })
        $order.IndexOf('container-jobs') | Should -BeGreaterOrEqual 0
        $order.IndexOf('updater-job') | Should -BeGreaterThan $order.IndexOf('container-jobs')
        $order.IndexOf('first-run') | Should -BeGreaterThan $order.IndexOf('updater-job')
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SIUpdaterJob.ps1'))
        $u | Should -Match ([regex]::Escape('$wk = Invoke-SIUpdaterWakeConverge -Arm $wkArm -SubscriptionId $sub -ResourceGroup $ResourceGroupName -UpdaterJob $JobName -GrantReceiver'))
        $gi | Should -Match 'Start-SIInstallUpdaterOnce -'
        $gi.IndexOf("`$t['first-run']") | Should -BeGreaterThan 0
    }
}

Describe 'a new install: the queue start is ON before the first pipeline run (the updater runs once first, waited for)' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstall.ps1')
        . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstallData.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-WakeSend.ps1')
        function script:Write-SIInstallConsole { param($Ctx, $Text, $Color) }
        $script:NewCtx = { @{ Facts = @{ updaterJob = 'caj-si-updater' }; Values = @{ subscriptionId = $script:Sub }; Names = @{ ResourceGroup = $script:RgName }; SIRoot = $script:SIRoot } }
    }
    It 'off at first: the updater is started ONCE, its run waited for to its end, the switch read back ON' {
        $ctx = & $script:NewCtx
        $w = @{ Switch = ''; Starts = 0; Polls = 0; Slept = 0 }
        $r = Wait-SIInstallQueueStartOn -Ctx $ctx -ReadSwitch { $w.Switch }.GetNewClosure() -Start { $w.Starts++; $ctx.Facts['updaterStarted'] = 'caj-si-updater-x1'; $true }.GetNewClosure() `
            -State { $w.Polls++; if ($w.Polls -lt 3) { 'Running' } else { $w.Switch = 'stsiinstall'; 'Succeeded' } }.GetNewClosure() -Sleep { param($s) $w.Slept += $s }.GetNewClosure()
        $r.On | Should -BeTrue; $r.Started | Should -BeTrue
        $w.Starts | Should -Be 1; $w.Polls | Should -Be 3; $w.Slept | Should -Be 40
        # the end of the install then starts it no more (Start-SIInstallUpdaterOnce reads the same fact)
        $ctx.Facts['updaterStarted'] | Should -Be 'caj-si-updater-x1'
    }
    It 'on already: nothing is started; a run started before (an install run again) is waited for, never a second start' {
        $ctx = & $script:NewCtx; $n = @{ Starts = 0 }
        (Wait-SIInstallQueueStartOn -Ctx $ctx -ReadSwitch { 'stsiinstall' } -Start { $n.Starts++; $true }.GetNewClosure() -State { 'Succeeded' } -Sleep { param($s) }).On | Should -BeTrue
        $n.Starts | Should -Be 0
        $ctx.Facts['updaterStarted'] = 'caj-si-updater-x0'
        $s = @{ V = '' }
        $r = Wait-SIInstallQueueStartOn -Ctx $ctx -ReadSwitch { $s.V }.GetNewClosure() -Start { $n.Starts++; $true }.GetNewClosure() -State { $s.V = 'stsiinstall'; 'Succeeded' }.GetNewClosure() -Sleep { param($x) }
        $r.On | Should -BeTrue; $n.Starts | Should -Be 0
    }
    It 'never blocks the install: the run still going after the wait, or the switch not on, or a start refused -- said, the step goes on' {
        $ctx = & $script:NewCtx
        $r = Wait-SIInstallQueueStartOn -Ctx $ctx -ReadSwitch { '' } -Start { $ctx.Facts['updaterStarted'] = 'x'; $true }.GetNewClosure() -State { 'Running' } -Sleep { param($s) } -MaxMinutes 1 -PollSeconds 20
        $r.On | Should -BeFalse; $r.Why | Should -Match 'still running after 1 minutes'
        $ctx2 = & $script:NewCtx
        (Wait-SIInstallQueueStartOn -Ctx $ctx2 -ReadSwitch { '' } -Start { $false } -State { '' } -Sleep { param($s) }).Why | Should -Match 'could not be started'
        { Wait-SIInstallQueueStartOn -Ctx $ctx2 -ReadSwitch { throw 'db down' } -Start { throw 'arm down' } -State { '' } -Sleep { param($s) } } | Should -Not -Throw
    }
    It '3.1.122: the switch has THREE answers, and what was installed is written before the updater starts' {
        $ctx = & $script:NewCtx; $o = [System.Collections.Generic.List[string]]::new()
        $r = Wait-SIInstallQueueStartOn -Ctx $ctx -SaveRelease { $o.Add('row'); [pscustomobject]@{ Saved = $true; Why = '' } }.GetNewClosure() -ReadSwitch { throw 'the database did not answer' } -Start { $o.Add('start'); $true }.GetNewClosure() -State { 'Succeeded' } -Sleep { param($s) }
        $o -join ',' | Should -Be 'row,start'
        $r.State | Should -Be 'unread'; $r.On | Should -BeFalse; $r.Why | Should -Match 'could not be read'; $r.Why | Should -Not -Match 'has not switched on'
        # an answer that is no storage account's name is no answer; an empty one is "off"; one failed read is read again
        (Wait-SIInstallQueueStartOn -Ctx (& $script:NewCtx) -ReadSwitch { 0 } -Start { $true } -State { 'Succeeded' } -Sleep { param($s) }).State | Should -Be 'unread'
        (Wait-SIInstallQueueStartOn -Ctx (& $script:NewCtx) -ReadSwitch { '' } -Start { $true } -State { 'Succeeded' } -Sleep { param($s) }).State | Should -Be 'off'
        $n = @{ I = 0 }
        $on = Wait-SIInstallQueueStartOn -Ctx (& $script:NewCtx) -ReadSwitch { $n.I++; if ($n.I -eq 1) { throw 'once' }; 'stsiinstall' }.GetNewClosure() -Start { throw 'not started' } -State { '' } -Sleep { param($s) }
        $on.State | Should -Be 'on'; $on.Account | Should -Be 'stsiinstall'
    }
    It '3.1.122: what is not on this release is never written as installed: <Name>' -TestCases @(
        @{ Name = 'an engine job on another release'; Engine = 'v3.1.90-aaaaaaaaaaaa'; Web = '3.1.91'; Digest = 'sha256:' + ('b' * 64); Why = 'not on release 3\.1\.91: caj-si-flow \(3\.1\.90\)' }
        @{ Name = 'a web app whose release is not read'; Engine = 'v3.1.91-abcdef123456'; Web = ''; Digest = 'sha256:' + ('b' * 64); Why = 'ca-si-management \(release not read\)' }
        @{ Name = 'no digest of the updater''s image'; Engine = 'v3.1.91-abcdef123456'; Web = '3.1.91'; Digest = ''; Why = 'could not be read from the registry' }
    ) {
        param($Name, $Engine, $Web, $Digest, $Why)
        foreach ($l in 'SI-UpdaterJobPlan.ps1', 'SI-ImageUpdateJob.ps1', 'SI-UpdaterWakeSetup.ps1', 'SI-AcrBuild.ps1') { . (Join-Path $script:SIRoot "setup\_shared\$l") }
        $sql = [System.Collections.Generic.List[string]]::new()
        function Invoke-SIInstallSql { param($Ctx, $Server, $Database, $Query, $Mode) $sql.Add($Query) }
        $pkg = Join-Path $TestDrive 'pkg'; $null = [IO.Directory]::CreateDirectory($pkg); [IO.File]::WriteAllText((Join-Path $pkg 'VERSION'), '3.1.91'); [IO.File]::WriteAllText((Join-Path $pkg 'SOURCE-COMMIT.txt'), 'abcdef1234567890aa')
        $res = { param($n, $i, $t = @{}) [pscustomobject]@{ name = $n; id = "/x/$n"; tags = [pscustomobject]$t; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = "crsi.azurecr.io/$i" }) } } } }
        $az = { param([string]$Command, $Arguments)
            if ($Command -eq 'Get-SIContainerAppJobList') { return @((& $res 'caj-si-flow' "si-orchestrator:$Engine"), (& $res 'caj-si-updater' 'si-updater:v3.1.91-abcdef123456')) }
            if ($Command -eq 'Invoke-SIArm' -and $Arguments.Path -match 'containerApps') { return @((& $res 'ca-si-management' 'si-management:src-1' $(if ($Web) { @{ 'invardia-code-version' = $Web } } else { @{} }))) }
            if ($Command -eq 'Invoke-SIArm' -and $Arguments.Path -match '/runs\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ properties = [pscustomobject]@{ status = 'Succeeded'; outputImages = @([pscustomobject]@{ repository = 'si-updater'; tag = 'v3.1.91-abcdef123456'; digest = $Digest }) } }) } }
        }.GetNewClosure()
        $r = Save-SIInstallReleaseRow -Ctx @{ SIRoot = $pkg; Version = '3.1.91'; Facts = @{}; Values = @{ subscriptionId = $script:Sub }; Names = [pscustomobject]@{ ResourceGroup = $script:RgName; Acr = 'crsi' }; Seams = @{ Az = $az } }
        $r.Saved | Should -BeFalse; $r.Why | Should -Match $Why; $sql.Count | Should -Be 0
    }
    It 'the first-run step waits for it BEFORE it starts the pipeline' {
        $gi = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstall.ps1'))
        $fr = $gi.IndexOf("`$t['first-run']"); $fr | Should -BeGreaterThan 0
        $w = $gi.IndexOf('$qs = Wait-SIInstallQueueStartOn -Ctx $ctx', $fr); $s = $gi.IndexOf("Command 'Start-SIContainerAppJob'", $fr)
        $w | Should -BeGreaterThan $fr; $s | Should -BeGreaterThan $w
    }
    It 'right after install a start of another identity''s job goes through its queue: with the switch on, the engine reads the account' {
        $inv = { param($Sql, $Params, $Mode) if ($Sql -match 'UpdaterWakeQueue') { , @(@{ Value = 'stsiinstall' }) } elseif ($Sql -match 'UpdaterWakeRights') { , @(@{ Value = '{"ready":["si-wake-updater","si-wake-image-check","si-wake-dbinit","si-wake-index-build","si-wake-asset-tagging"]}' }) } else { , @() } }
        Get-SIWakeAccount -Invoke $inv | Should -Be 'stsiinstall'
        foreach ($tg in 'updater', 'image-check', 'dbinit', 'index-build', 'asset-tagging') { Get-SIWakeAccount -Invoke $inv -Target $tg | Should -Be 'stsiinstall' -Because $tg }
        $sent = [System.Collections.Generic.List[string]]::new()
        (Send-SIWakeRequest -Account 'stsiinstall' -Target 'dbinit' -Send { param($q, $x) $sent.Add($q) }.GetNewClosure()).Ok | Should -BeTrue
        @($sent) | Should -Be @('si-wake-dbinit')
        # counter-proof: switch off = the engine would start directly (which a new install no longer allows)
        Get-SIWakeAccount -Invoke { param($Sql, $Params, $Mode) , @(@{ Value = '' }) } | Should -Be ''
    }
}
