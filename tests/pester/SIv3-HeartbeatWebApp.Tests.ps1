#Requires -Version 5.1
<#
    3.1.86 THE HEARTBEAT'S WebApp BLOCK (REQUIREMENTS #1626; framework WEBAPP-HEALTH-SIGNAL-1 + HEARTBEAT-FIELDS WebApp, live at
    Invardia back office 1.0.1674). Invardia's wire contract is CLOSED: exactly { restarts1h, restarts24h, probeFailures1h,
    lastRestartUtc, lastRestartReason, readUtc } (heartbeatstate.ts WEBAPP_STATE_CONTRACT). What must hold:
      * the restarts / failed probes are mapped from the web app's Container Apps system log (a container that starts AGAIN
        in its replica is a restart; a replica's first start is not);
      * no web app (engine only) = no block; a read that fails = no block + ONE line, never a failed heartbeat, never zeros
        that are not known (a system log that does not reach the workspace included);
      * an anonymous install sends nothing (its tick sends no record at all);
      * on every ring by default; SI_UPLINK_SENDWEBAPP 'off' turns it off.
    Every read is a seam: nothing contacts Azure, Log Analytics or Invardia.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    $script:Utc = { param([string]$s) [datetime]::SpecifyKind([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc) }
    $script:Now = & $script:Utc '2026-12-08T12:00:00'
    $script:Iso = { param([double]$minutesAgo) $script:Now.AddMinutes(-$minutesAgo).ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
    $script:Ev = { param([string]$Replica, [string]$Reason, [double]$MinutesAgo, [string]$Log = '') [pscustomobject]@{ K = 'e'; T = (& $script:Iso $MinutesAgo); Replica = $Replica; Reason = $Reason; Log = $Log; N = $null } }
    $script:Tail = { param([long]$Probes1h = 0, [long]$EnvEvents = 500)
        @([pscustomobject]@{ K = 'p1'; T = (& $script:Iso 0); Replica = ''; Reason = ''; Log = ''; N = $Probes1h },
          [pscustomobject]@{ K = 'w'; T = (& $script:Iso 0); Replica = ''; Reason = ''; Log = ''; N = $EnvEvents }) }
    $script:Start = "Started container 'web'"
    $script:App = [pscustomobject]@{ id = '/subscriptions/s/resourceGroups/r/providers/Microsoft.App/containerApps/ca-si-web'; name = 'ca-si-web'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'web'; image = 'acr.example/si-web:3.1.86' }) } } }
    # the owner's case, shaped: replica A restarts three times (crash 5 h ago, a probe 40 min ago, OOM 20 min ago); replica B
    # (scheduled before the 48 h look-back) restarts once 2 h ago; replica C is a NEW replica (scale out) -- its first start
    # is not a restart; replica A's own first start (30 h ago) is not one either
    $script:Rows = @(
        (& $script:Ev 'ca-si-web--r1-aaa' 'AssigningReplica' 1800), (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 1799 $script:Start),
        (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerTerminated' 301 "Container 'web' was terminated with exit code '1' and reason 'Error'"),
        (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 300 $script:Start),
        (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 40 $script:Start),
        (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerTerminated' 21 "Container 'web' was terminated with exit code '137' and reason 'OOMKilled'"),
        (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 20 $script:Start),
        (& $script:Ev 'ca-si-web--r1-bbb' 'ContainerStarted' 120 $script:Start),
        (& $script:Ev 'ca-si-web--r1-ccc' 'AssigningReplica' 10), (& $script:Ev 'ca-si-web--r1-ccc' 'ContainerStarted' 9 $script:Start),
        [pscustomobject]@{ K = 'p'; T = (& $script:Iso 45); Replica = 'ca-si-web--r1-aaa'; Reason = ''; Log = ''; N = 3 }
    ) + @(& $script:Tail 4)
    $script:AllOff = { $s = @{}; foreach ($n in (Get-SIHeartbeatFieldsContract).Names) { $s[$n] = $false }; $s['WebApp'] = $true; $s }
}

Describe '3.1.86 WEBAPP-HEALTH-SIGNAL-1: the restart counts' -Tag 'none' {
    It 'maps the system log to EXACTLY the six agreed keys: restarts in 1 h / 24 h, failed probes, the last restart and why' {
        $v = ConvertFrom-SIHeartbeatWebAppRows -Rows $script:Rows -NowUtc $script:Now
        @($v.PSObject.Properties.Name) | Should -Be @('restarts1h', 'restarts24h', 'probeFailures1h', 'lastRestartUtc', 'lastRestartReason', 'readUtc')
        $v.restarts1h | Should -Be 2 -Because 'replica A at -40 min and -20 min'
        $v.restarts24h | Should -Be 4 -Because 'replica A three times + replica B once; a replica''s first start (A at -30 h, C at -9 min) is no restart'
        $v.probeFailures1h | Should -Be 4
        $v.lastRestartUtc | Should -BeExactly '2026-12-08T11:40:00Z'
        $v.lastRestartReason | Should -BeExactly 'oom'
        $v.readUtc | Should -BeExactly '2026-12-08T12:00:00Z'
        Test-SIHeartbeatField -Name 'WebApp' -Value $v | Should -BeNullOrEmpty
    }
    It 'names the reason: a probe of the replica just before = probe-failed, a terminated / crashed container = crash, nothing = unknown' {
        $base = @((& $script:Ev 'ca-si-web--r1-aaa' 'AssigningReplica' 100), (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 99 $script:Start))
        $p = ConvertFrom-SIHeartbeatWebAppRows -NowUtc $script:Now -Rows ($base + @((& $script:Ev 'ca-si-web--r1-aaa' 'ContainerTerminated' 31 "exit code '1'"), (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 30 $script:Start),
            [pscustomobject]@{ K = 'p'; T = (& $script:Iso 35); Replica = 'ca-si-web--r1-aaa'; Reason = ''; Log = ''; N = 6 }) + @(& $script:Tail 6))
        $p.lastRestartReason | Should -BeExactly 'probe-failed'
        $c = ConvertFrom-SIHeartbeatWebAppRows -NowUtc $script:Now -Rows ($base + @((& $script:Ev 'ca-si-web--r1-aaa' 'ContainerCrashing' 31 'crashing'), (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 30 $script:Start)) + @(& $script:Tail))
        $c.lastRestartReason | Should -BeExactly 'crash'
        $u = ConvertFrom-SIHeartbeatWebAppRows -NowUtc $script:Now -Rows ($base + @((& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 30 $script:Start)) + @(& $script:Tail))
        $u.lastRestartReason | Should -BeExactly 'unknown'
        $u.restarts1h | Should -Be 1
    }
    It 'no restart in 24 h: zeros, lastRestartUtc / lastRestartReason null (the keys are still there), and it passes' {
        $v = ConvertFrom-SIHeartbeatWebAppRows -NowUtc $script:Now -Rows (@((& $script:Ev 'ca-si-web--r1-aaa' 'AssigningReplica' 90), (& $script:Ev 'ca-si-web--r1-aaa' 'ContainerStarted' 89 $script:Start)) + @(& $script:Tail))
        $v.restarts1h | Should -Be 0; $v.restarts24h | Should -Be 0; $v.probeFailures1h | Should -Be 0
        $v.lastRestartUtc | Should -BeNullOrEmpty; $v.lastRestartReason | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'WebApp' -Value $v | Should -BeNullOrEmpty
    }
    It 'rides on the heartbeat through New-SIHeartbeatFields: ONE query of the web app''s own system log' {
        $script:Kql = New-Object System.Collections.Generic.List[string]
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (& $script:AllOff) -WebAppHealthApp $script:App -WebAppHealthQuery { param($Kql) $script:Kql.Add($Kql); $script:Rows }
        $f['WebApp'].restarts24h | Should -Be 4
        $script:Kql.Count | Should -Be 1
        $script:Kql[0] | Should -Match "ContainerAppSystemLogs \| where TimeGenerated between \(tL \.\. t1\) \| where ReplicaName startswith 'ca-si-web--'"
        $script:Kql[0] | Should -Match "Reason == 'ProbeFailed' and TimeGenerated >= h1"
    }
    It 'the shape is Invardia''s: an unknown key, 24 h below 1 h, a reason outside the list or a count over 10000 does not pass' {
        $ok = ConvertFrom-SIHeartbeatWebAppRows -Rows $script:Rows -NowUtc $script:Now
        $x = [pscustomobject][ordered]@{ restarts1h = [long]1; restarts24h = [long]1; probeFailures1h = [long]0; lastRestartUtc = $null; lastRestartReason = $null; readUtc = '2026-12-08T12:00:00Z'; revision = 'r1' }
        Test-SIHeartbeatField -Name 'WebApp' -Value $x | Should -Match 'agreed'
        $ok.restarts24h = [long]1; Test-SIHeartbeatField -Name 'WebApp' -Value $ok | Should -Match 'below restarts1h'
        $ok.restarts24h = [long]4; $ok.lastRestartReason = 'killed'; Test-SIHeartbeatField -Name 'WebApp' -Value $ok | Should -Match 'lastRestartReason'
        $ok.lastRestartReason = 'oom'; $ok.probeFailures1h = [long]10001; Test-SIHeartbeatField -Name 'WebApp' -Value $ok | Should -Match 'probeFailures1h'
        $ok.probeFailures1h = [long]0; $ok.readUtc = $null; Test-SIHeartbeatField -Name 'WebApp' -Value $ok | Should -Match 'readUtc'
    }
    It 'on every ring by default (owner: health telemetry on for identified installs); SI_UPLINK_SENDWEBAPP off turns it off' {
        foreach ($r in 0..3) { (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'WebApp' -Ring $r -Value $null -EnvValue $null).On | Should -BeTrue }
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'WebApp' -Ring 1 -Value $null -EnvValue 'off').On | Should -BeFalse
    }
}

Describe '3.1.86 WEBAPP-HEALTH-SIGNAL-1: what is NOT sent' {
    BeforeEach { $global:SI_HeartbeatFieldProblemsSaid = $false; $script:Lines = New-Object System.Collections.Generic.List[string] }
    AfterAll { Remove-Variable -Name SI_HeartbeatFieldProblemsSaid -Scope Global -ErrorAction SilentlyContinue }
    It 'no web app (engine only): no block, nothing queried, nothing said' {
        $script:Asked = 0
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (& $script:AllOff) -WebAppHealthApp $null -WebAppHealthQuery { param($Kql) $script:Asked++; $script:Rows } -Log { param($l) $script:Lines.Add($l) }
        $f.Contains('WebApp') | Should -BeFalse
        $script:Asked | Should -Be 0
        $script:Lines.Count | Should -Be 0
    }
    It 'no web app on the install''s containerApps page (read through -Arm): no block' {
        $global:SI_AzSubscriptionId = 's'; $global:SI_Bootstrap_ResourceGroupName = 'r'
        try {
            $arm = { param($Path) if ($Path -match '/containerApps\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'ca-other'; properties = [pscustomobject]@{} }) } }; $null }
            $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (& $script:AllOff) -Arm $arm -WebAppHealthQuery { param($Kql) throw 'must not be asked' } -Log { param($l) $script:Lines.Add($l) }
            $f.Contains('WebApp') | Should -BeFalse
            $script:Lines.Count | Should -Be 0
            # and WITH the web app on the page: the block goes
            $arm2 = { param($Path) if ($Path -match '/containerApps\?') { return [pscustomobject]@{ value = @($script:App) } }; $null }
            $g = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (& $script:AllOff) -Arm $arm2 -WebAppHealthQuery { param($Kql) $script:Rows }
            $g['WebApp'].restarts1h | Should -Be 2
        } finally { Remove-Variable -Name SI_AzSubscriptionId, SI_Bootstrap_ResourceGroupName -Scope Global -ErrorAction SilentlyContinue }
    }
    It 'a read that fails: no block and ONE line -- the other fields still go' {
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ WebApp = $true; SignIn = $true } -SignInWebApp $script:App -SignInAuth $null -SignInAuthRead $true `
                -WebAppHealthApp $script:App -WebAppHealthQuery { param($Kql) throw 'HTTP Status: 403 (Forbidden)' } -Log { param($l) $script:Lines.Add($l) }
        $f.Contains('WebApp') | Should -BeFalse
        $f['SignIn'].layer | Should -BeExactly 'none' -Because 'one field that cannot be read never costs the others'
        $script:Lines.Count | Should -Be 1
        $script:Lines[0] | Should -Match 'WebApp is left out'
        $script:Lines[0] | Should -Match '403'
    }
    It 'a system log that does not reach the workspace (no event of the environment in 24 h): no block + the line, never zeros' {
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (& $script:AllOff) -WebAppHealthApp $script:App -WebAppHealthQuery { param($Kql) @(& $script:Tail 0 0) } -Log { param($l) $script:Lines.Add($l) }
        $f.Contains('WebApp') | Should -BeFalse
        $script:Lines.Count | Should -Be 1
        $script:Lines[0] | Should -Match 'no event in 24 h'
        { ConvertFrom-SIHeartbeatWebAppRows -Rows @() -NowUtc $script:Now } | Should -Throw '*not whole*'
    }
    It 'anonymous (no install key): the tick sends nothing, so no block; the identified tick carries it' {
        $sent = New-Object System.Collections.Generic.List[object]
        $tr = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $sent.Add($Record); [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }.GetNewClosure()
        $ctx = { param([string]$Mode) [pscustomobject]@{ Mode = $Mode; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
                    Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.86'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 1
                    InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = 'no install key' } }
        $q = { param($Kql) $script:Rows }
        $a = Send-SIHeartbeatTick -Context (& $ctx 'anonymous') -Transport $tr -Now $script:Now -HeartbeatCounts { @{} } -Collections $false -RunProgress $false -FieldSwitch (& $script:AllOff) -SetupStepRows @() -WebAppHealthApp $script:App -WebAppHealthQuery $q
        $a.Status | Should -BeExactly 'skipped'
        $sent.Count | Should -Be 0
        $i = Send-SIHeartbeatTick -Context (& $ctx 'identified') -Transport $tr -Now $script:Now -HeartbeatCounts { @{} } -Collections $false -RunProgress $false -FieldSwitch (& $script:AllOff) -SetupStepRows @() -WebAppHealthApp $script:App -WebAppHealthQuery $q
        $i.Status | Should -BeExactly 'sent'
        $sent.Count | Should -Be 1
        @($sent[0].WebApp.PSObject.Properties.Name) | Should -Be @('restarts1h', 'restarts24h', 'probeFailures1h', 'lastRestartUtc', 'lastRestartReason', 'readUtc')
        $sent[0].WebApp.restarts1h | Should -Be 2
    }
}
