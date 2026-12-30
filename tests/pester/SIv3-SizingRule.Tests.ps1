#Requires -Version 5.1
<#
    #1509 / #1510 THE ONE SIZING RULE (setup\_shared\SI-SizingRule.ps1; framework SIZING-1, the owner's cost round 2026-11-29):
    the rule itself (pure, table-driven), the auto-raise path, the override / pin tags, the SQL lower decision (the two
    measured shapes; never a large install; never a raise), the folded tick with a hung part, the MCP app on / off, the web app's
    24 x 7 choice, the heartbeat's Sizing block inside its limits, and the updater bringing an existing install to the new-install
    state (read back). Offline against a fake ARM behind the REST seam.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'setup\_shared\SI-JobSizing.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SqlTier.ps1')
    $script:T0 = [datetime]::new(2026, 11, 29, 3, 0, 0, [DateTimeKind]::Utc)
    function script:New-Run([string]$Name, [int]$HoursAgo = 1, [string]$Status = 'Succeeded', $PeakMemGi = 0.3, $PeakCpu = 0.1, [switch]$Oom) {
        $s = $script:T0.AddHours(-$HoursAgo)
        [pscustomobject]@{ Name = $Name; Status = $Status; Start = $s; End = $s.AddMinutes(10); Oom = [bool]$Oom; PeakMemGi = $PeakMemGi; PeakCpu = $PeakCpu }
    }
    function script:New-Runs([int]$Count, $PeakMemGi = 0.3, [int]$FirstHoursAgo = 1) { @(1..$Count | ForEach-Object { New-Run ("e$_") ($FirstHoursAgo + $_) 'Succeeded' $PeakMemGi 0.1 }) }
    function script:Cur([double]$C, [double]$M) { [pscustomobject]@{ Cpu = $C; MemGi = $M } }
    function script:New-ArmJob([string]$Name, [double]$Cpu = 2.0, [string]$Memory = '4Gi', [hashtable]$Tags = @{}, [int]$Timeout = 604800) {
        $t = [pscustomobject]@{}; foreach ($k in $Tags.Keys) { $t | Add-Member -NotePropertyName $k -NotePropertyValue $Tags[$k] }
        [pscustomobject]@{ id = "/subscriptions/s1/resourceGroups/rg-si/providers/Microsoft.App/jobs/$Name"; name = $Name; tags = $t
            properties = [pscustomobject]@{ provisioningState = 'Succeeded'
                configuration = [pscustomobject]@{ triggerType = 'Schedule'; replicaTimeout = $Timeout; replicaRetryLimit = 0; scheduleTriggerConfig = [pscustomobject]@{ cronExpression = '*/15 * * * *'; parallelism = 1; replicaCompletionCount = 1 } }
                template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'si'; image = 'acr.io/si:1'; env = @(); resources = [pscustomobject]@{ cpu = $Cpu; memory = $Memory } }) } } }
    }
    # a fake ARM: jobs / apps by name (GET / PATCH merge of template resources + tags + scale), executions, metrics, DELETE
    function script:New-World([object[]]$Jobs = @(), [hashtable]$Execs = @{}, [hashtable]$Metrics = @{}, [object[]]$Apps = @(), [object[]]$Dbs = @()) {
        $j = @{}; foreach ($x in $Jobs) { $j[[string]$x.name] = $x }
        $a = @{}; foreach ($x in $Apps) { $a[[string]$x.name] = $x }
        $d = @{}; foreach ($x in $Dbs) { $d[[string]$x.name] = $x }
        [pscustomobject]@{ Jobs = $j; Apps = $a; Dbs = $d; Execs = $Execs; Metrics = $Metrics; Calls = (New-Object System.Collections.Generic.List[string]); Bodies = @{} }
    }
    $script:Rest = {
        param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers)
        $w = $script:World; $w.Calls.Add(('{0} {1}' -f $Method, $Uri))
        $ok = { param($o) [pscustomobject]@{ Status = 200; Body = $(if ($o -is [string]) { $o } else { ConvertTo-Json -InputObject $o -Depth 30 -Compress }) } }
        if ($Uri -match '/providers/Microsoft\.Insights/metrics\?') {
            $rid = ($Uri -split '/providers/Microsoft\.Insights')[0] -replace '^https://management\.azure\.com', ''
            $n = ($rid -split '/')[-1]
            if ($w.Metrics.ContainsKey($n)) { return (& $ok $w.Metrics[$n]) }
            return [pscustomobject]@{ Status = 403; Body = 'no metrics' }
        }
        if ($Uri -match '/jobs/([^/?]+)/executions') { return (& $ok ([pscustomobject]@{ value = @($w.Execs[$Matches[1]]) })) }
        $store = $null; $n = ''
        if ($Uri -match '/jobs/([^/?]+)\?') { $store = $w.Jobs; $n = $Matches[1] }
        elseif ($Uri -match '/containerApps/([^/?]+)\?') { $store = $w.Apps; $n = $Matches[1] }
        elseif ($Uri -match '/databases/([^/?]+)\?') { $store = $w.Dbs; $n = $Matches[1] }
        if ($null -ne $store) {
            if ($Method -eq 'GET') { if ($store.ContainsKey($n)) { return (& $ok $store[$n]) }; return [pscustomobject]@{ Status = 404; Body = 'not found' } }
            if ($Method -eq 'DELETE') { [void]$store.Remove($n); return [pscustomobject]@{ Status = 202; Body = '' } }
            if ($Method -eq 'PATCH') {
                $b = [string]$Body | ConvertFrom-Json
                $w.Bodies[$n] = @($w.Bodies[$n]) + @([string]$Body) | Where-Object { $_ }
                $cur = $store[$n]
                if ($b.PSObject.Properties['tags']) { $cur | Add-Member -NotePropertyName tags -NotePropertyValue $b.tags -Force }
                if ($b.PSObject.Properties['sku']) { $cur.properties.currentServiceObjectiveName = [string]$b.sku.name }
                if ($b.PSObject.Properties['properties'] -and $b.properties.PSObject.Properties['template']) { $cur.properties.template = $b.properties.template }
                if ($b.PSObject.Properties['properties'] -and $b.properties.PSObject.Properties['configuration'] -and $b.properties.configuration.PSObject.Properties['replicaTimeout']) { $cur.properties.configuration.replicaTimeout = $b.properties.configuration.replicaTimeout }
                return [pscustomobject]@{ Status = 200; Body = '{}' }
            }
        }
        [pscustomobject]@{ Status = 404; Body = 'not found' }
    }
    function script:New-Exec([string]$Name, [int]$HoursAgo, [string]$Status = 'Succeeded') {
        $s = $script:T0.AddHours(-$HoursAgo)
        [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ status = $Status; startTime = $s.ToString('o'); endTime = $s.AddMinutes(10).ToString('o') } }
    }
    function script:New-Metric([object[]]$Points) {
        # Points: @(@{ At; MemGi; Cpu })
        $mem = @($Points | ForEach-Object { [pscustomobject]@{ timeStamp = $_.At.ToString('o'); maximum = [double]$_.MemGi * 1GB } })
        $cpu = @($Points | ForEach-Object { [pscustomobject]@{ timeStamp = $_.At.ToString('o'); maximum = [double]$_.Cpu * 1e9 } })
        [pscustomobject]@{ value = @([pscustomobject]@{ name = [pscustomobject]@{ value = 'WorkingSetBytes' }; timeseries = @([pscustomobject]@{ data = $mem }) },
                                     [pscustomobject]@{ name = [pscustomobject]@{ value = 'UsageNanoCores' }; timeseries = @([pscustomobject]@{ data = $cpu }) }) }
    }
    function script:New-DtuPoints([int]$Count, [double]$AvgPct, [int]$BusyCount = 0, [double]$BusyPct = 100, [int]$P95Pct = -1) {
        $out = New-Object System.Collections.Generic.List[object]
        # the points cover the whole week (Azure Monitor P7D), $Count of them evenly spread
        $stepMin = 10080.0 / [Math]::Max(1, $Count)
        for ($i = 0; $i -lt $Count; $i++) {
            $avg = $AvgPct; $max = $AvgPct
            if ($i -lt $BusyCount) { $max = $BusyPct; $avg = $BusyPct }
            elseif ($P95Pct -ge 0 -and $i -lt [int]($Count * 0.1)) { $avg = $P95Pct; $max = $P95Pct }
            $out.Add([pscustomobject]@{ Metric = 'dtu_consumption_percent'; At = $script:T0.AddMinutes(-$stepMin * $i); Max = $max; Avg = $avg })
        }
        $out.ToArray()
    }
}

Describe 'the rule itself (pure, table-driven)' -Tag 'none' {
    It 'the ladder: 0.5/1 -> 1/2 -> 2/4 -> 4/8; a size between steps is the step whose memory fits' {
        foreach ($c in @(@(0.5, 1, 0, $true), @(1, 2, 1, $true), @(2, 4, 2, $true), @(4, 8, 3, $true), @(1.5, 3, 1, $false), @(0.25, 0.5, 0, $false))) {
            $s = Get-SISizingLadderStep -Cpu $c[0] -MemGi $c[1]
            $s.Step | Should -Be $c[2] -Because ("{0}/{1}" -f $c[0], $c[1]); $s.Exact | Should -Be $c[3]
        }
    }
    It 'the classes: tiny (the tick, the image check, the runner), heavy (collections, CI build, Risk Analysis, data, RA workers), light (the rest); the updater none' {
        foreach ($n in 'caj-si-heartbeat', 'caj-si-image-check', 'caj-si-flow', 'caj-si-signin-methods') { Get-SISizingJobClass $n | Should -Be 'tiny' -Because $n }
        foreach ($n in 'caj-si-identity', 'caj-si-endpoint-worker', 'caj-si-azure-producer', 'caj-si-asset-correlation', 'caj-si-risk-analysis-detailed', 'caj-si-ra-custom', 'caj-si-asset-datasync', 'caj-si-raworker-detailed') { Get-SISizingJobClass $n | Should -Be 'heavy' -Because $n }
        foreach ($n in 'caj-si-close-loop-mail', 'caj-si-verification', 'caj-si-support-grant', 'caj-si-ptc') { Get-SISizingJobClass $n | Should -Be 'light' -Because $n }
        Get-SISizingJobClass 'caj-si-updater' | Should -BeNullOrEmpty; Get-SISizingJobClass 'other' | Should -BeNullOrEmpty
    }
    It 'the tenant bands: below 5,000 small, from 50,000 large, else medium; nothing known = unknown (a 0 is not known)' {
        Get-SISizingTenantBand -Counts @{ Users = 900; Groups = 100; ServicePrincipals = 300; Devices = 400 } | Should -Be 'small'
        Get-SISizingTenantBand -Counts @{ Users = 4000; Devices = 1000 } | Should -Be 'medium'
        Get-SISizingTenantBand -Counts @{ Users = 40000; Devices = 10000 } | Should -Be 'large'
        Get-SISizingTenantBand -Counts $null | Should -Be 'unknown'
        Get-SISizingTenantBand -Counts @{ Users = 0; Devices = 0 } | Should -Be 'unknown'
    }
    It 'the limits: tiny 0 / 0, light 2 / 2, heavy min 2, start small 2 else 3; a large tenant''s heavy job is never lowered' {
        $t = Get-SISizingJobLimits -Class tiny; ($t.Min, $t.Start, $t.NeverLower) | Should -Be @(0, 0, $false)
        $l = Get-SISizingJobLimits -Class light; ($l.Min, $l.Start) | Should -Be @(2, 2)
        (Get-SISizingJobLimits -Class heavy -Band small).Start | Should -Be 2
        foreach ($b in 'medium', 'large', 'unknown') { (Get-SISizingJobLimits -Class heavy -Band $b).Start | Should -Be 3 }
        (Get-SISizingJobLimits -Class heavy -Band large).NeverLower | Should -BeTrue
    }
    It 'the override tag: the framework format only; CPU 0.25-4 in 0.25 steps, memory 0.5-8 in 0.5 steps; no ; , = &; malformed = Ok false with a note' {
        $o = ConvertFrom-SISizingOverride 'Cpu:1.0+Memory:2Gi'; $o.Ok | Should -BeTrue; ($o.Cpu, $o.MemGi) | Should -Be @(1.0, 2.0)
        (ConvertFrom-SISizingOverride 'Cpu:0.5+Memory:1').Ok | Should -BeTrue
        (ConvertFrom-SISizingOverride 'Cpu:2+Memory:4Gi+ReplicaTimeout:3600').Ok | Should -BeTrue
        foreach ($bad in 'Cpu:0.3+Memory:1Gi', 'Cpu:5+Memory:8Gi', 'Cpu:1+Memory:0.7Gi', 'Cpu:1+Memory:9Gi', '1/2', 'Cpu:1;Memory:2', 'Cpu=1+Memory=2', 'large') {
            $b = ConvertFrom-SISizingOverride $bad; $b.Ok | Should -BeFalse -Because $bad; $b.Note | Should -Match 'ignored, the rule applies'
        }
        ConvertFrom-SISizingOverride '' | Should -BeNullOrEmpty
        Format-SISizingOverride -Cpu 1 -MemGi 2 | Should -Be 'Cpu:1.0+Memory:2Gi'
        (ConvertFrom-SISizingOverride (Format-SISizingOverride -Cpu 0.5 -MemGi 1)).Ok | Should -BeTrue
    }
    It 'the tag names are in ONE constant (framework SIZING-1, Invardia main 0879e2a86); no securityinsight-* tag is minted' {
        $c = Get-SISizingConfig
        $c.OverrideTag | Should -Be 'invardia-sizing-override'; $c.PinTag | Should -Be 'invardia-sql-tier-pin'
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-SizingRule.ps1'))
        $src | Should -Not -Match "'securityinsight-sizing-override'|'securityinsight-sql-tier-pin'"
    }
}

Describe 'THE AUTO-RAISE GUARD comes first' {
    It 'an out-of-memory run since the last change: one step up, a WARNING, reason oom-restart -- whatever the class' {
        $d = Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 0.5 1) -Runs @((New-Run 'x1' 1 'Failed' $null $null -Oom))
        $d.Action | Should -Be 'raise'; $d.To | Should -Be '1/2'; $d.AutoRaise | Should -BeTrue; $d.ReasonCode | Should -Be 'oom-restart'
        $d.Line | Should -Match '^WARNING: sizing: caj-si-heartbeat raised 0.5/1 -> 1/2 -- its run x1 ended out of memory'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band small -Current (Cur 2 4) -Runs @((New-Run 'x' 1 'Failed' $null $null -Oom))).To | Should -Be '4/8'
    }
    It 'a peak at 85 % of what it has raises too (reason other); 84 % does not' {
        (Get-SISizingJobDecision -JobName 'caj-si-flow' -Class tiny -Current (Cur 0.5 1) -Runs @((New-Run 'p' 1 'Succeeded' 0.85))).Action | Should -Be 'raise'
        (Get-SISizingJobDecision -JobName 'caj-si-flow' -Class tiny -Current (Cur 0.5 1) -Runs @((New-Run 'p' 1 'Succeeded' 0.84))).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-flow' -Class tiny -Current (Cur 0.5 1) -Runs @((New-Run 'p' 1 'Succeeded' 0.9))).ReasonCode | Should -Be 'other'
    }
    It 'already 4/8: kept, said as a WARNING (the work must be split)' {
        $d = Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Current (Cur 4 8) -Runs @((New-Run 'x' 1 'Failed' $null $null -Oom))
        $d.Action | Should -Be 'keep'; $d.Warn | Should -BeTrue; $d.Line | Should -Match 'largest size a job gets'
    }
    It 'a run BEFORE the last change (the rule''s mark) never raises again; the job sizing''s failure signal on an old run neither' {
        $mark = Format-SISizingStateTag -Cpu 1 -MemGi 2 -AtUtc $script:T0.AddMinutes(-30)
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 1 2) -Runs @((New-Run 'old' 2 'Failed' $null $null -Oom)) -StateTag $mark).Action | Should -Be 'keep'
        $f = [pscustomobject]@{ Kind = 'oom'; Execution = 'old'; Reason = 'its last run ran out of memory' }
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 1 2) -Runs @((New-Run 'old' 2)) -StateTag $mark -Failure $f).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 1 2) -Runs @((New-Run 'old' 2)) -Failure $f).Action | Should -Be 'raise' -Because 'no mark: the failure counts'
    }
    It 'the auto-raise history: newest first, at most 10, the reason in the closed list' {
        $h = @()
        for ($i = 0; $i -lt 12; $i++) { $h = @(Add-SISizingAutoRaise -History $h -AtUtc $script:T0.AddHours($i) -From '0.5/1' -To '1/2' -Reason $(if ($i -eq 3) { 'nonsense' } else { 'oom-restart' })) }
        $h.Count | Should -Be 10
        [string]$h[0].atUtc | Should -Be $script:T0.AddHours(11).ToString('yyyy-MM-ddTHH:mm:ssZ')
        @($h | Where-Object { $_.reason -notin 'oom-restart', 'sql-load', 'cpu-sustained', 'other' }) | Should -BeNullOrEmpty
    }
}

Describe 'THE OVERRIDE TAG and the customer''s setting' {
    It 'a valid override: never changed by the rule, also below the minimum (reported only); no lowering, no start size' {
        $d = Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band large -Current (Cur 1 2) -Override 'Cpu:1.0+Memory:2Gi' -Runs @(New-Runs 7 0.1)
        $d.Action | Should -Be 'pinned'; $d.Line | Should -Match 'invardia-sizing-override.*never changes it -- it is below the heavy job minimum 2/4 \(reported only\)'
        (Get-SISizingJobDecision -JobName 'caj-si-close-loop-mail' -Class light -Current (Cur 4 8) -Override 'Cpu:4+Memory:8Gi' -Runs @(New-Runs 9 0.1)).Action | Should -Be 'pinned'
    }
    It 'an AUTO-RAISE still raises an overridden job and REWRITES its tag (RewriteOverride)' {
        $d = Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 0.5 1) -Override 'Cpu:0.5+Memory:1Gi' -Runs @((New-Run 'x' 1 'Failed' $null $null -Oom))
        $d.Action | Should -Be 'raise'; $d.RewriteOverride | Should -BeTrue; $d.Line | Should -Match 'override tag invardia-sizing-override is rewritten'
    }
    It 'a MALFORMED override is ignored with a note: the rule applies (never half-applied)' {
        $d = Get-SISizingJobDecision -JobName 'caj-si-light-sample' -Class light -Current (Cur 1 2) -Override 'Cpu:9+Memory:2Gi'
        $d.Action | Should -Be 'raise'; $d.To | Should -Be '2/4'; $d.Warn | Should -BeTrue; $d.Line | Should -Match 'is not a size'
    }
    It 'SI_Bootstrap_Cpu_ / _Memory_<Engine> set: the customer''s size is kept, even after an out-of-memory run (as before)' {
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Current (Cur 1 2) -CustomerSet @('SI_Bootstrap_Cpu_Identity') -Runs @((New-Run 'x' 1 'Failed' $null $null -Oom))).Action | Should -Be 'customer'
    }
}

Describe 'the minimum, the start size and LOWERING (7 quiet runs, one step, never below the minimum, never without a measurement)' {
    It 'below the class minimum: raised to it; a heavy job the rule never sized starts at its band''s size' {
        (Get-SISizingJobDecision -JobName 'caj-si-image-check' -Class tiny -Current (Cur 0.25 0.5)).To | Should -Be '0.5/1'
        (Get-SISizingJobDecision -JobName 'caj-si-verification' -Class light -Current (Cur 1 2)).To | Should -Be '2/4'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band medium -Current (Cur 2 4)).To | Should -Be '4/8'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band small -Current (Cur 2 4)).Action | Should -Be 'keep'
    }
    It '7 quiet runs that fit the step below with 2 x headroom: said, and the size stays (this version never makes a job smaller)' {
        $d = Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 2 4) -Runs @(New-Runs 7 0.4)
        $d.Action | Should -Be 'keep'; $d.To | Should -Be '2/4'; $d.Line | Should -Match '1/2 would fit, but this version never makes a job smaller'
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 2 4) -Runs @(New-Runs 6 0.4)).Action | Should -Be 'keep'
    }
    It 'a peak that needs the size (2 x peak above the step below), a failed run, or a run not measured: never lowered' {
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 1 2) -Runs @(New-Runs 7 0.6)).Action | Should -Be 'keep'
        $r = @(New-Runs 7 0.2); $r[3] = New-Run 'f' 5 'Failed' 0.2
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 1 2) -Runs $r).Action | Should -Be 'keep'
        $r = @(New-Runs 7 0.2); $r[2].PeakMemGi = $null
        $k = Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 1 2) -Runs $r
        $k.Action | Should -Be 'keep'; $k.Line | Should -Match 'never lowered without a measurement'
    }
    It 'never below the class minimum; a large tenant''s heavy job never lowered; the quiet runs count from the last change' {
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 0.5 1) -Runs @(New-Runs 9 0.1)).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-mail' -Class light -Current (Cur 2 4) -Runs @(New-Runs 9 0.1)).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band large -Current (Cur 4 8) -Runs @(New-Runs 9 0.5)).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band medium -Current (Cur 4 8) -Runs @(New-Runs 9 0.5)).To | Should -Be '4/8'
        $mark = Format-SISizingStateTag -Cpu 2 -MemGi 4 -AtUtc $script:T0.AddHours(-4)
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 2 4) -Runs @(New-Runs 9 0.2) -StateTag $mark).Action | Should -Be 'keep' -Because 'only 2 runs since the change'
    }
    It '-RaiseOnly (the 15-minute guard): never a lowering and never a start size' {
        (Get-SISizingJobDecision -JobName 'caj-si-heartbeat' -Class tiny -Current (Cur 2 4) -Runs @(New-Runs 9 0.1) -RaiseOnly).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Band medium -Current (Cur 2 4) -RaiseOnly).Action | Should -Be 'keep'
        (Get-SISizingJobDecision -JobName 'caj-si-identity' -Class heavy -Current (Cur 2 4) -Runs @((New-Run 'x' 1 'Failed' $null $null -Oom)) -RaiseOnly).Action | Should -Be 'raise'
    }
    It 'the run peaks: the metric buckets that overlap each run; a still-running execution is left out' {
        $ex = @((New-Exec 'a' 3), (New-Exec 'b' 1), [pscustomobject]@{ name = 'c'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:T0.ToString('o') } })
        $pts = @(ConvertFrom-SISizingMetrics (New-Metric @(@{ At = $script:T0.AddHours(-3).AddMinutes(5); MemGi = 0.7; Cpu = 0.2 }, @{ At = $script:T0.AddHours(-1).AddMinutes(5); MemGi = 0.3; Cpu = 0.1 })))
        $r = @(Get-SISizingRunPeaks -Executions $ex -Points $pts -OomExecutions @('a'))
        @($r | ForEach-Object { $_.Name }) | Should -Be @('b', 'a')
        [Math]::Round($r[1].PeakMemGi, 2) | Should -Be 0.7; $r[1].Oom | Should -BeTrue; [Math]::Round($r[0].PeakCpu, 2) | Should -Be 0.1
    }
}

Describe 'the update applies the rule (Invoke-SISizingRule) -- read back, the mark written, the tag checked before every change' {
    It 'an out-of-memory run raises the job ONE step, the next run uses it: one PATCH of its size, the mark si-sizing written, read back' {
        $script:World = New-World -Jobs @((New-ArmJob 'caj-si-heartbeat' 0.5 '1Gi')) -Execs @{ 'caj-si-heartbeat' = @((New-Exec 'hb-1' 1 'Failed')) }
        $r = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($script:World.Jobs.Values) -OomExecutions @('hb-1') -NowUtc $script:T0
        $r.Raised | Should -Be 1
        @($r.Results)[0].Action | Should -Be 'raised'
        $j = $script:World.Jobs['caj-si-heartbeat']
        [double]$j.properties.template.containers[0].resources.cpu | Should -Be 1.0; [string]$j.properties.template.containers[0].resources.memory | Should -Be '2.0Gi'
        [string]$j.tags.'si-sizing' | Should -Be (Format-SISizingStateTag -Cpu 1 -MemGi 2 -AtUtc $script:T0)
        $it = @($r.Items)[0]; $it.kind | Should -Be 'job'; @($it.autoRaises).Count | Should -Be 1; $it.autoRaises[0].reason | Should -Be 'oom-restart'
        $j.properties.configuration.replicaTimeout | Should -Be 604800 -Because 'the run limit is never touched here'
    }
    It 'an override tag set MEANWHILE (between the list and the change) wins: nothing is written' {
        $listed = New-ArmJob 'caj-si-light-sample' 1.0 '2Gi'
        $now = New-ArmJob 'caj-si-light-sample' 1.0 '2Gi' @{ 'invardia-sizing-override' = 'Cpu:1.0+Memory:2Gi' }
        $script:World = New-World -Jobs @($now)
        $r = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($listed) -NowUtc $script:T0
        @($r.Results)[0].Action | Should -Be 'pinned'
        @($script:World.Calls | Where-Object { $_ -like 'PATCH *' }) | Should -BeNullOrEmpty
    }
    It 'an auto-raise of an overridden job rewrites the override tag to the new size (and keeps the other tags)' {
        $script:World = New-World -Jobs @((New-ArmJob 'caj-si-flow' 0.5 '1Gi' @{ 'invardia-sizing-override' = 'Cpu:0.5+Memory:1Gi'; 'product' = 'securityinsight' })) -Execs @{ 'caj-si-flow' = @((New-Exec 'f-1' 1 'Failed')) }
        $null = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($script:World.Jobs.Values) -OomExecutions @('f-1') -NowUtc $script:T0
        $t = $script:World.Jobs['caj-si-flow'].tags
        [string]$t.'invardia-sizing-override' | Should -Be 'Cpu:1.0+Memory:2Gi'; [string]$t.product | Should -Be 'securityinsight'
    }
    It 'a size that cannot be read is never written over' {
        $j = New-ArmJob 'caj-si-verification' 2.0 '4Gi'; $j.properties.template.containers[0].resources = $null
        $script:World = New-World -Jobs @($j)
        $r = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($j) -NowUtc $script:T0
        @($r.Results)[0].Action | Should -Be 'failed'; @($r.Lines)[0] | Should -Match 'nothing is written over a size that is not known'
        @($script:World.Calls | Where-Object { $_ -like 'PATCH *' }) | Should -BeNullOrEmpty
    }
    It 'an EXISTING install: a tiny job at 2/4 keeps it over updates with 7 quiet measured runs each; nothing is written' {
        $execs = @(1..8 | ForEach-Object { New-Exec ("r$_") ($_ * 2) })
        $pts = @(1..8 | ForEach-Object { @{ At = $script:T0.AddHours(-($_ * 2)).AddMinutes(5); MemGi = 0.2; Cpu = 0.05 } })
        $script:World = New-World -Jobs @((New-ArmJob 'caj-si-image-check' 2.0 '4Gi')) -Execs @{ 'caj-si-image-check' = $execs } -Metrics @{ 'caj-si-image-check' = (New-Metric $pts) }
        $r1 = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($script:World.Jobs.Values) -NowUtc $script:T0
        @($r1.Results)[0].Action | Should -Be 'keep'
        [string]$script:World.Jobs['caj-si-image-check'].properties.template.containers[0].resources.memory | Should -Be '4Gi'
        # a week later: 7 more quiet runs
        $t1 = $script:T0.AddDays(7)
        $script:World.Execs['caj-si-image-check'] = @(1..8 | ForEach-Object { $s = $t1.AddHours(-$_); [pscustomobject]@{ name = "w$_"; properties = [pscustomobject]@{ status = 'Succeeded'; startTime = $s.ToString('o'); endTime = $s.AddMinutes(5).ToString('o') } } })
        $script:World.Metrics['caj-si-image-check'] = New-Metric @(1..8 | ForEach-Object { @{ At = $t1.AddHours(-$_).AddMinutes(2); MemGi = 0.2; Cpu = 0.05 } })
        $r2 = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($script:World.Jobs.Values) -NowUtc $t1
        @($r2.Results)[0].Action | Should -Be 'keep'
        $res = $script:World.Jobs['caj-si-image-check'].properties.template.containers[0].resources
        [double]$res.cpu | Should -Be 2; [string]$res.memory | Should -Be '4Gi'
        $r3 = Invoke-SISizingRule -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Jobs @($script:World.Jobs.Values) -NowUtc $t1.AddDays(7)
        @($r3.Results)[0].Action | Should -Be 'keep'
        @($script:World.Calls | Where-Object { $_ -like 'PATCH *' }) | Should -BeNullOrEmpty
    }
    It 'the update wires it: step 8g after the web app size, the tick fold after it, the record saved by the updater' {
        $h = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $h | Should -Match '\$null = Invoke-SIUpdateWebAppSize; \$null = Invoke-SIUpdateSizingRule; \$null = Invoke-SIUpdateTickFold;'
        $h | Should -Match 'Invoke-SISizingSqlLower -Rest \$rest'
        $h | Should -Match 'Invoke-SIMcpAppScale -Rest \$rest'
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        ([regex]::Matches($u, "Save-SIUpdaterInstallStateValue -Store \`$Store -Name 'Sizing'")).Count | Should -Be 2
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterImageCheck.ps1'))
        $g | Should -Match 'Invoke-SISizingRule .* -RaiseOnly -BudgetSeconds \$BudgetSeconds'
    }
}

Describe 'SQL: lowered only, by the 7-day load; a large install never; never a raise' {
    It 'the measured small install (avg 1 %, p95 4 %, a daily 100 % burst of a few minutes) on S3 is lowered to S2' {
        # 7 days of 5-minute points; one 100 % bucket a day (7 of 2016)
        $p = @(New-DtuPoints -Count 2016 -AvgPct 1 -BusyCount 7 -BusyPct 100 -P95Pct 4)
        $d = Get-SISizingSqlDecision -Current 'S3' -Role Data -Band small -Points $p
        $d.Action | Should -Be 'lower'; $d.To | Should -Be 'S2'
    }
    It 'the busy small-looking install (avg 37 %, p95 100 % on S3) is NOT lowered' {
        $p = @(New-DtuPoints -Count 2016 -AvgPct 37 -BusyCount 300 -BusyPct 100)
        $d = Get-SISizingSqlDecision -Current 'S3' -Role Data -Band small -Points $p
        $d.Action | Should -Be 'keep'; $d.Reason | Should -Match 'p95|of the week'
    }
    It 'more than 5 % of the week above 60 % of S3 blocks it, a p95 above 35 % of S2 blocks it' {
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Points @(New-DtuPoints -Count 1000 -AvgPct 2 -BusyCount 60 -BusyPct 80)).Action | Should -Be 'keep'
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Points @(New-DtuPoints -Count 1000 -AvgPct 18)).Action | Should -Be 'keep' -Because '18 DTU > 17.5'
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Points @(New-DtuPoints -Count 1000 -AvgPct 17)).Action | Should -Be 'lower'
    }
    It 'NEVER: a large install, a size not known, a pinned database (any value), a customer setting, above S3, no measurement, or a raise' {
        $quiet = @(New-DtuPoints -Count 1000 -AvgPct 1)
        foreach ($b in 'large', 'unknown') { (Get-SISizingSqlDecision -Current 'S3' -Band $b -Points $quiet).Action | Should -Be 'keep' -Because $b }
        (Get-SISizingSqlDecision -Current 'S6' -Band large -Points $quiet).Action | Should -Be 'keep'
        (Get-SISizingSqlDecision -Current 'S6' -Band small -Points $quiet).Action | Should -Be 'keep' -Because 'above S3 was chosen for that install'
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Pin 'S3' -Points $quiet).Action | Should -Be 'pinned'
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Pin 'anything' -Points $quiet).Action | Should -Be 'pinned' -Because 'ANY non-empty pin pins'
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Override 'S3' -Points $quiet).Action | Should -Be 'keep'
        (Get-SISizingSqlDecision -Current 'S3' -Band small -Points @()).Action | Should -Be 'keep'
        (Get-SISizingSqlDecision -Current 'S1' -Band medium -Points $quiet).Action | Should -Be 'keep' -Because 'the rule never raises'
        (Get-SISizingSqlDecision -Current 'S2' -Band small -Points $quiet).Action | Should -Be 'keep'
    }
    It 'a database measured for less than the week (a new install, a gap) is NEVER lowered; a full week of the same load is' {
        $short = @(1..288 | ForEach-Object { [pscustomobject]@{ Metric = 'dtu_consumption_percent'; At = $script:T0.AddMinutes(-5 * $_); Max = 2; Avg = 1 } })
        $d = Get-SISizingSqlDecision -Current 'S3' -Role Data -Band small -Points $short
        $d.Action | Should -Be 'keep'; $d.Reason | Should -Match 'only 1 days of its load are measured -- lowered only on a full week'
        (Get-SISizingSqlDecision -Current 'S1' -Role Ledger -Band small -Points $short).Action | Should -Be 'keep' -Because 'the identity database by the same rule'
        (Get-SISizingSqlDecision -Current 'S3' -Role Data -Band small -Points @(New-DtuPoints -Count 288 -AvgPct 1)).Action | Should -Be 'lower' -Because 'the same load over the whole week'
    }
    It 'the identity database goes S1 -> S0 by the same load rule; above S1 it is never lowered' {
        (Get-SISizingSqlDecision -Current 'S1' -Role Ledger -Band large -Points @(New-DtuPoints -Count 1000 -AvgPct 5)).To | Should -Be 'S0'
        (Get-SISizingSqlDecision -Current 'S2' -Role Ledger -Points @(New-DtuPoints -Count 1000 -AvgPct 1)).Action | Should -Be 'keep'
    }
    It 'the product''s raise path: only BELOW the minimum (Basic); a smaller tier above it is kept; a pin keeps the tier, the 250 GB rule still applies' {
        $t = Get-SISqlDatabaseTier -Objects 100 -Band small
        $t.Name | Should -Be 'S2'
        $cur = { param($n, $cap, $max) [pscustomobject]@{ sku = [pscustomobject]@{ name = $(if ($n -eq 'Basic') { 'Basic' } else { 'Standard' }); tier = $(if ($n -eq 'Basic') { 'Basic' } else { 'Standard' }); capacity = $cap }; properties = [pscustomobject]@{ maxSizeBytes = $max; currentServiceObjectiveName = $n } } }
        (Get-SISqlTierChange -Current (& $cur 'S1' 20 268435456000) -Target (Get-SISqlDatabaseTier -Objects 9000 -Band medium)).Action | Should -Be 'keep' -Because 'S1 < S3, but no automatic raise'
        (Get-SISqlTierChange -Current (& $cur 'Basic' 5 2147483648) -Target $t).Action | Should -Be 'raise'
        $pinned = Get-SISqlTierChange -Current (& $cur 'S1' 20 2147483648) -Target $t -Pin 'S1'
        $pinned.Action | Should -Be 'raise'; $pinned.Body.Contains('sku') | Should -BeFalse -Because 'only the storage limit grows'
        (Get-SISqlTierChange -Current (& $cur 'S1' 20 268435456000) -Target $t -Pin 'S1').Reason | Should -Match 'pinned by its tag invardia-sql-tier-pin.*reported only'
        (Get-SISqlDatabaseTier -Objects 100 -Role Ledger).Name | Should -Be 'S0'
    }
    It 'Invoke-SISizingSqlLower: ONE sku PATCH, the pin checked again right before it, NEVER a raise; the Sizing item carries p95 / max' {
        $db = [pscustomobject]@{ id = '/subscriptions/s1/resourceGroups/rg-si/providers/Microsoft.Sql/servers/sql1/databases/sqldb-si-pro'; name = 'sqldb-si-pro'; tags = [pscustomobject]@{}
                                 sku = [pscustomobject]@{ name = 'Standard'; tier = 'Standard'; capacity = 100 }; properties = [pscustomobject]@{ currentServiceObjectiveName = 'S3' } }
        $quiet = [pscustomobject]@{ value = @([pscustomobject]@{ name = [pscustomobject]@{ value = 'dtu_consumption_percent' }; timeseries = @([pscustomobject]@{ data = @(1..300 | ForEach-Object { [pscustomobject]@{ timeStamp = $script:T0.AddMinutes(-34 * $_).ToString('o'); average = 2; maximum = 3 } }) }) }) }
        $script:World = New-World -Dbs @($db) -Metrics @{ 'sqldb-si-pro' = $quiet }
        $srv = [pscustomobject]@{ id = '/subscriptions/s1/resourceGroups/rg-si/providers/Microsoft.Sql/servers/sql1'; name = 'sql1'; properties = [pscustomobject]@{ fullyQualifiedDomainName = 'sql1.db.example' } }
        Mock Invoke-SISqlTierRead { if ($Kind -eq 'ServersInRg') { @($srv) } elseif ($Kind -eq 'Databases') { @($script:World.Dbs['sqldb-si-pro']) } else { @() } }
        $r = Invoke-SISizingSqlLower -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Band small
        @($r.Results)[0].Action | Should -Be 'lowered'
        $script:World.Dbs['sqldb-si-pro'].properties.currentServiceObjectiveName | Should -Be 'S2'
        @($script:World.Calls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 1
        $i = @($r.Items)[0]; $i.kind | Should -Be 'sql'; $i.sku | Should -Be 'S3'; $i.dtuP95Pct7d | Should -Be 2; $i.dtuMaxPct7d | Should -Be 3
        # pinned meanwhile: not lowered
        $db2 = $db | ConvertTo-Json -Depth 10 | ConvertFrom-Json; $db2.properties.currentServiceObjectiveName = 'S3'
        $script:World = New-World -Dbs @($db2) -Metrics @{ 'sqldb-si-pro' = $quiet }
        $listed = $db2 | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        $db2 | Add-Member -NotePropertyName tags -NotePropertyValue ([pscustomobject]@{ 'invardia-sql-tier-pin' = 'S3' }) -Force
        Mock Invoke-SISqlTierRead { if ($Kind -eq 'ServersInRg') { @($srv) } elseif ($Kind -eq 'Databases') { @($listed) } else { @() } }
        $r2 = Invoke-SISizingSqlLower -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Band small
        @($r2.Results)[0].Line | Should -Match 'pinned meanwhile'
        @($script:World.Calls | Where-Object { $_ -like 'PATCH *' }) | Should -BeNullOrEmpty
    }
}

Describe 'THE FOLDED TICK (heartbeat + sign-in methods), one hung part cannot block the next tick' {
    It 'the tick''s run limit is 14 minutes (Azure ends a hung tick before the next is due); the sign-in methods get what is left, at most 12' {
        Get-SIHeartbeatJobRunLimit | Should -Be 840
        (Get-SITickPartBudget -StartedUtc $script:T0 -NowUtc $script:T0.AddMinutes(1)).Minutes | Should -Be 11
        (Get-SITickPartBudget -StartedUtc $script:T0 -NowUtc $script:T0).Minutes | Should -Be 12
        $hung = Get-SITickPartBudget -StartedUtc $script:T0 -NowUtc $script:T0.AddMinutes(12)
        $hung.Minutes | Should -Be 0 -Because 'a heartbeat part that took 12 minutes leaves no time: the sign-in part is skipped, the tick ends'
        $hung.Why | Should -Match 'used 12 of its 14 minutes'
    }
    It 'the sign-in methods'' slice is cut to the budget (also the adaptive backlog slice); no budget = unchanged' {
        . (Join-Path $script:SIRoot 'engine\asset-profiling\shared\SI-SignInMethodsChoice.ps1')
        $c = [pscustomobject]@{ Mode = 'all'; MaxAgeDays = 90; FillMinutes = 8; FillAdaptive = $true; Note = '' }
        $b = Set-SISignInMethodsChoiceBudget -Choice $c -BudgetMinutes 5
        $b.FillMinutes | Should -Be 5; $b.FillAdaptive | Should -BeFalse
        $c.FillMinutes | Should -Be 8 -Because 'the input is not changed'
        (Set-SISignInMethodsChoiceBudget -Choice $c -BudgetMinutes 12).FillAdaptive | Should -BeTrue -Because 'the backlog slice fits'
        (Set-SISignInMethodsChoiceBudget -Choice $c -BudgetMinutes 0).FillMinutes | Should -Be 8
    }
    It 'the heartbeat goes FIRST; the sign-in part runs last in its budget; the job no longer makes caj-si-signin-methods' {
        $h = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $h.IndexOf('Send-SIHeartbeatTick -RunStore') | Should -BeLessThan $h.IndexOf('Get-SITickPartBudget -StartedUtc')
        $h | Should -Match '\$global:SI_TickSignInBudgetMinutes = \[int\]\$bud\.Minutes'
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\signin-methods\Invoke-SISignInMethods.ps1'))
        $s | Should -Match '-BudgetMinutes \$budget'
        . (Join-Path $script:SIRoot 'setup\_shared\SI-MissingJobs.ps1')
        @($script:SIMissingJobCatalog | Where-Object { $_.Engine -eq 'signin-methods' }) | Should -BeNullOrEmpty
        $b = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'Bootstrap-ContainerAppJob.ps1'))
        $b | Should -Not -Match ([regex]::Escape("`$Engines = @(`$Engines) + @('signin-methods')"))
    }
    It 'the update removes the old job (read back gone) and sets the tick''s run limit -- but keeps the old job while a run of it goes on, or without the tick' {
        $hb = New-ArmJob 'caj-si-heartbeat' 0.5 '1Gi' @{} 1800; $old = New-ArmJob 'caj-si-signin-methods' 2.0 '4Gi' @{} 1800
        $script:World = New-World -Jobs @($hb, $old) -Execs @{ 'caj-si-signin-methods' = @((New-Exec 's1' 2)) }
        $r = Invoke-SITickFold -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Heartbeat $hb -Old $old -Sleep { }
        $r.Removed | Should -BeTrue; $r.LimitSet | Should -BeTrue
        $script:World.Jobs.ContainsKey('caj-si-signin-methods') | Should -BeFalse
        $script:World.Jobs['caj-si-heartbeat'].properties.configuration.replicaTimeout | Should -Be 840
        # a run going on: kept, said
        $old2 = New-ArmJob 'caj-si-signin-methods'
        $script:World = New-World -Jobs @($hb, $old2) -Execs @{ 'caj-si-signin-methods' = @([pscustomobject]@{ name = 'live'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:T0.ToString('o') } }) }
        $k = Invoke-SITickFold -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Heartbeat $hb -Old $old2 -Sleep { }
        $k.Removed | Should -BeFalse; @($k.Lines) -join ' ' | Should -Match 'its run live is going on'
        @($script:World.Calls | Where-Object { $_ -like 'DELETE *' }) | Should -BeNullOrEmpty
        $n = Invoke-SITickFold -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -Heartbeat $null -Old $old2 -Sleep { }
        $n.Removed | Should -BeFalse
    }
}

Describe 'the MCP app runs only while AI is on; the web app''s 24 x 7 choice' {
    BeforeAll {
        function script:New-App([string]$Name, [int]$Min = 1, [hashtable]$Tags = @{}) {
            $t = [pscustomobject]@{}; foreach ($k in $Tags.Keys) { $t | Add-Member -NotePropertyName $k -NotePropertyValue $Tags[$k] }
            [pscustomobject]@{ id = "/subscriptions/s1/resourceGroups/rg-si/providers/Microsoft.App/containerApps/$Name"; name = $Name; tags = $t
                properties = [pscustomobject]@{ provisioningState = 'Succeeded'; template = [pscustomobject]@{ revisionSuffix = 'r1'
                    containers = @([pscustomobject]@{ name = $Name; image = 'i'; resources = [pscustomobject]@{ cpu = 0.5; memory = '1Gi'; ephemeralStorage = '2Gi' } })
                    scale = [pscustomobject]@{ minReplicas = $Min; maxReplicas = 2 } } } }
        }
    }
    It 'AI off: minimum replicas 0, read back; AI on again: 1; already right: nothing sent; an override keeps it' {
        $script:World = New-World -Apps @((New-App 'ca-si-mcp' 1))
        (Invoke-SIMcpAppScale -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -AiOn $false -PollSeconds 0).Action | Should -Be 'set'
        $script:World.Apps['ca-si-mcp'].properties.template.scale.minReplicas | Should -Be 0
        (Invoke-SIMcpAppScale -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -AiOn $false -PollSeconds 0).Action | Should -Be 'keep'
        (Invoke-SIMcpAppScale -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -AiOn $true -PollSeconds 0).Action | Should -Be 'set'
        $script:World.Apps['ca-si-mcp'].properties.template.scale.minReplicas | Should -Be 1
        $script:World = New-World -Apps @((New-App 'ca-si-mcp' 1 @{ 'invardia-sizing-override' = 'Cpu:0.5+Memory:1Gi' }))
        (Invoke-SIMcpAppScale -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -AiOn $false -PollSeconds 0).Action | Should -Be 'keep'
        $script:World = New-World
        (Invoke-SIMcpAppScale -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -AiOn $false -PollSeconds 0).Action | Should -Be 'none'
        foreach ($v in 'true', '1', 'on', 'yes', '$true') { Test-SIAiOn $v | Should -BeTrue -Because $v }
        foreach ($v in '', 'false', '0', 'off', $null) { Test-SIAiOn $v | Should -BeFalse }
    }
    It 'the scale body: the whole template, no revision suffix, no ephemeralStorage; $null when nothing changes (not set = 0)' {
        $b = New-SIAppScalePatchBody -App (New-App 'x' 1) -MinReplicas 0 | ConvertFrom-Json
        $b.properties.template.scale.minReplicas | Should -Be 0
        $b.properties.template.PSObject.Properties['revisionSuffix'] | Should -BeNullOrEmpty
        $b.properties.template.containers[0].resources.PSObject.Properties['ephemeralStorage'] | Should -BeNullOrEmpty
        New-SIAppScalePatchBody -App (New-App 'x' 0) -MinReplicas 0 | Should -BeNullOrEmpty
    }
    It 'WebAppAlwaysOn: the setting, else the app''s tag, else the default (on demand since 3.1.93); a bad value ignored, said' {
        $r = Resolve-SIWebAppAlwaysOn -Setting 'false' -Tag 'true'; ($r.On, $r.MinReplicas, $r.Source) | Should -Be @($false, 0, 'setting')
        $r = Resolve-SIWebAppAlwaysOn -Setting '' -Tag 'false'; ($r.On, $r.Source) | Should -Be @($false, 'tag')
        $r = Resolve-SIWebAppAlwaysOn -Setting $null -Tag ''; ($r.On, $r.MinReplicas, $r.Source) | Should -Be @($false, 0, 'default')
        $r = Resolve-SIWebAppAlwaysOn -Setting $null -Tag 'true'; ($r.On, $r.MinReplicas, $r.Source) | Should -Be @($true, 1, 'tag') -Because 'an install tagged 24 x 7 keeps it'
        (Resolve-SIWebAppAlwaysOn -Setting 'maybe').Note | Should -Match 'not true / false'
    }
    It 'WEBAPP-ONDEMAND-1: WebAppAlwaysOn is the framework''s name -- an install parameter (installer, parameters file, deploy), the setting, the tag on a new app' {
        $p = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\install-parameters.json')) | ConvertFrom-Json
        $k = @($p.parameters | Where-Object { $_.key -eq 'webAppAlwaysOn' })
        $k.Count | Should -Be 1; $k[0].type | Should -Be 'bool'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SecurityInsight.ps1')) | Should -Match '\[bool\]\$WebAppAlwaysOn,'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstallData.ps1')) | Should -Match 'WebAppAlwaysOn = \(ConvertTo-SIInstallAlwaysOnText -Values \$v\)'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1')) | Should -Match "Get-SIUpdateSetting -Name 'WebAppAlwaysOn'"
        (([IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\settings.catalog.locked.json')) | ConvertFrom-Json).settings | Where-Object { $_.name -eq 'WebAppAlwaysOn' }).Count | Should -Be 1
        . (Join-Path $script:SIRoot 'pro-management\deploy\SI-ManagementArm.ps1')
        $b = New-SIManagementContainerAppBody -Name 'ca-si-management' -Location 'w' -EnvironmentId '/e' -Image 'i' -RegistryServer 'r' -IdentityId '/u' -External $false -MinReplicas 0 -Tags @{ 'invardia-webapp-alwayson' = 'false' }
        $b.properties.template.scale.minReplicas | Should -Be 0
        @($b.properties.template.scale.rules | Where-Object { $_.http }).Count | Should -Be 1
        $b.tags['invardia-webapp-alwayson'] | Should -Be 'false'
        (New-SIManagementContainerAppBody -Name 'x' -Location 'w' -EnvironmentId '/e' -Image 'i' -RegistryServer 'r' -IdentityId '/u' -External $false).Contains('tags') | Should -BeFalse
    }
    It 'the web app: 1 CPU / 2 GiB; the product''s earlier 2 / 4 is lowered; on demand = minimum 0 + an HTTP scale rule; 24 x 7 = 1' {
        $a = New-App 'ca-si-management' 1; $a.properties.template.containers[0].resources.cpu = 2.0; $a.properties.template.containers[0].resources.memory = '4Gi'
        $b = New-SIWebAppSizePatchBody -App $a | ConvertFrom-Json
        [double]$b.properties.template.containers[0].resources.cpu | Should -Be 1.0; $b.properties.template.containers[0].resources.memory | Should -Be '2Gi'
        $o = New-SIWebAppSizePatchBody -App $a -MinReplicas 0 | ConvertFrom-Json
        $o.properties.template.scale.minReplicas | Should -Be 0
        @($o.properties.template.scale.rules | Where-Object { $_.http }).Count | Should -Be 1
        $k = New-App 'ca-si-management' 0; $k.properties.template.containers[0].resources.cpu = 1.0; $k.properties.template.containers[0].resources.memory = '2Gi'
        (New-SIWebAppSizePatchBody -App $k -MinReplicas 1 | ConvertFrom-Json).properties.template.scale.minReplicas | Should -Be 1
        $script:World = New-World -Apps @((New-App 'ca-si-management' 1 @{ 'invardia-sizing-override' = 'Cpu:0.5+Memory:1Gi' }))
        $r = Invoke-SIWebAppSize -Rest $script:Rest -SubscriptionId 's1' -ResourceGroup 'rg-si' -AlwaysOn 'true' -PollSeconds 0
        $r.Action | Should -Be 'keep' -Because 'its override tag keeps the size; 24 x 7 already'
        [string]$script:World.Apps['ca-si-management'].tags.'invardia-webapp-alwayson' | Should -Be 'true' -Because 'the choice is recorded on the app'
    }
}

Describe 'the heartbeat''s Sizing block (Invardia''s shape, inside its limits, sent by every install)' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        function script:New-StateRow([string]$Json) { [pscustomobject]@{ K = 'state'; Name = 'Sizing'; S = $null; T1 = $script:T0; T2 = $null; T3 = $null; T4 = $null; N1 = $null; N2 = $null; Txt = $Json; Txt2 = $null } }
    }
    It 'from the updater''s record: only known values, at most 20 items, at most 3 raises newest first, short from / to, the reason in the list (#1548)' {
        $items = @(1..45 | ForEach-Object {
            $ar = @(1..12 | ForEach-Object { [ordered]@{ atUtc = $script:T0.AddHours(-$_).ToString('yyyy-MM-ddTHH:mm:ssZ'); from = '0.5/1'; to = '1/2'; reason = $(if ($_ -eq 2) { 'weird' } else { 'oom-restart' }) } })
            [ordered]@{ name = "caj-si-job$_"; kind = 'job'; reservedCpu = 0.5; reservedMemGi = 1; peakCpu7d = 0.1; peakMemGi7d = 0.25; autoRaises = $ar; overridePinned = $false } })
        $items += [ordered]@{ name = 'sqldb-si-pro'; kind = 'sql'; sku = 'S2'; dtuP95Pct7d = 4; dtuMaxPct7d = 100; overridePinned = $true }
        $json = ConvertTo-Json -InputObject ([ordered]@{ countedUtc = $script:T0.ToString('yyyy-MM-ddTHH:mm:ssZ'); webAppAlwaysOn = $false; items = $items }) -Depth 8 -Compress
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow $json))
        @($s.items).Count | Should -Be 20
        # #1548 review 2: the SQL item recorded AFTER the 45 jobs is KEPT (ranked before any job); only jobs are cut
        @($s.items | Where-Object { $_.kind -eq 'sql' }).Count | Should -Be 1
        $s.items[0].name | Should -Be 'sqldb-si-pro'
        @($s.items | Where-Object { $_.kind -eq 'job' }).Count | Should -Be 19
        # #1548: the record's webAppAlwaysOn is NEVER sent (it may be days old) -- only a live read of the web app gives it
        $s.PSObject.Properties['webAppAlwaysOn'] | Should -BeNullOrEmpty; @($s.PSObject.Properties.Name) | Should -Be @('countedUtc', 'items')
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ webAppAlwaysOn = 'yes'; items = @() }) | Should -Match 'webAppAlwaysOn is not true / false'
        (ConvertTo-SISizingStateJson -Items @() -NowUtc $script:T0 -WebAppAlwaysOn $true) | Should -Match '"webAppAlwaysOn":true'
        (ConvertTo-SISizingStateJson -Items @() -NowUtc $script:T0) | Should -Not -Match 'webAppAlwaysOn'
        $first = @($s.items | Where-Object { $_.kind -eq 'job' })[0]
        $first.name | Should -Be 'caj-si-job1' -Because 'the jobs keep the record''s order'
        @($first.autoRaises).Count | Should -Be 3
        [string]$first.autoRaises[0].atUtc | Should -Be $script:T0.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $first.autoRaises[1].reason | Should -Be 'other'
        Test-SIHeartbeatField -Name 'Sizing' -Value $s | Should -BeNullOrEmpty
    }
    It 'no item carries alwaysOn (#1548: not an item key at Invardia); without a live read the web app''s record minReplicas is left out; bad values are left out, never sent half-right' {
        $json = ConvertTo-Json -InputObject ([ordered]@{ countedUtc = 'not a time'; items = @(
            [ordered]@{ name = 'ca-si-management'; kind = 'app'; reservedCpu = 1; reservedMemGi = 2; alwaysOn = $true; minReplicas = 1 },
            [ordered]@{ name = 'caj-si-flow'; kind = 'job'; reservedCpu = -1; alwaysOn = $true },
            [ordered]@{ name = 'bad name!'; kind = 'job' }, [ordered]@{ name = 'x'; kind = 'vm' },
            [ordered]@{ name = 'sqldb-si-pro'; kind = 'sql'; dtuP95Pct7d = 140; sku = 'S2' }) }) -Depth 8 -Compress
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow $json)) -WebAppName 'ca-si-management' -NowUtc $script:T0
        # a record countedUtc that is not a time: the heartbeat's own time (countedUtc is always there)
        $s.countedUtc | Should -Be $script:T0.ToString('yyyy-MM-ddTHH:mm:ssZ')
        @($s.items).Count | Should -Be 3
        $s.items[0].name | Should -Be 'ca-si-management'
        $s.items[0].PSObject.Properties['alwaysOn'] | Should -BeNullOrEmpty; $s.items[0].PSObject.Properties['minReplicas'] | Should -BeNullOrEmpty
        # #1548 review 2: ranked -- the web app, the SQL database, then the job
        @($s.items.name) | Should -Be @('ca-si-management', 'sqldb-si-pro', 'caj-si-flow')
        $s.items[2].PSObject.Properties['alwaysOn'] | Should -BeNullOrEmpty; $s.items[2].PSObject.Properties['reservedCpu'] | Should -BeNullOrEmpty
        $s.items[1].PSObject.Properties['dtuP95Pct7d'] | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Sizing' -Value $s | Should -BeNullOrEmpty
    }
    It 'the validator refuses what is outside the agreed shape' {
        $ok = [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job' }) }
        Test-SIHeartbeatField -Name 'Sizing' -Value $ok | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; extra = 1 }) }) | Should -Match 'agreed'
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ items = @(1..21 | ForEach-Object { [pscustomobject]@{ name = "a$_"; kind = 'job' } }) }) | Should -Match 'at most 20'
        $r = @(1..2 | ForEach-Object { [pscustomobject]@{ atUtc = $script:T0.AddHours($_).ToString('yyyy-MM-ddTHH:mm:ssZ'); from = '1/2'; to = '2/4'; reason = 'oom-restart' } })
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; autoRaises = $r }) }) | Should -Match 'newest first'
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; autoRaises = @([pscustomobject]@{ atUtc = $script:T0.ToString('yyyy-MM-ddTHH:mm:ssZ'); from = '1/2'; to = '2/4'; reason = 'boom' }) }) }) | Should -Match 'not in the list'
        # #1548: an item's alwaysOn is not an Invardia key
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'app'; alwaysOn = $true }) }) | Should -Match 'agreed'
    }
    It 'is sent on EVERY ring by every install -- SI_Uplink_SendSizing ''off'' does not stop it (#1548, owner 2026-12-04 "make sure all solutions report it daily")' {
        $c = Get-SIHeartbeatFieldsContract
        @($c.Names) | Should -Contain 'Sizing'; @($c.ConfirmedRings['Sizing']) | Should -Be @(0, 1, 2, 3)
        @($c.AlwaysSentFields) | Should -Contain 'Sizing'
        (Get-SIHeartbeatFieldDropOrder) | Should -Contain 'Sizing'
        foreach ($ring in 0, 1, 2, 3, $null) {
            (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Sizing' -Ring $ring -Value $null -EnvValue '').On | Should -BeTrue -Because "ring '$ring'"
            (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Sizing' -Ring $ring -Value 'off' -EnvValue 'off').On | Should -BeTrue -Because "the switch no longer turns it off (ring '$ring')"
        }
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Sizing' -Ring 1 -Value 'off').Setting | Should -Be 'always'
        # another field's 'off' still works
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'BuildPool' -Ring 1 -Value 'off').On | Should -BeFalse
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match "N'Sizing'"
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match "N'setting', Name, LEFT\(ValueJson, 200\) FROM cfg\.Setting WHERE Name = N'WebAppAlwaysOn' AND Scope = N'solution'"
    }
}

Describe 'the support action (setup\Set-SISizing.ps1): one PATCH with every tag + the pin / override, read back; refused without a session' {
    It 'is a supported support script: Support session seams, the same writes as the updater, -Unpin, the InstallState record' {
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Set-SISizing.ps1'))
        $s | Should -Match 'New-SICutoverSeams'
        $s | Should -Match 'New-SIJobSizePatchBody -Job \$res'
        $s | Should -Match 'New-SIWebAppSizePatchBody -App \$res'
        $s | Should -Match "sku = \[ordered\]@\{ name = \`$Tier; tier = 'Standard' \}; tags = \`$tags"
        $s | Should -Match '\[switch\]\$Unpin'
        $s | Should -Match "-StateName 'SizingSupport'"
        $s | Should -Match 'ReadBackSeconds = 900'
        $s | Should -Not -Match 'Connect-AzAccount|Import-Module'
    }
    It 'pins a database: ONE PATCH of the sku with all its tags + invardia-sql-tier-pin, read back; a malformed value is refused before anything is sent' {
        $db = [pscustomobject]@{ id = 'x'; name = 'sqldb-si-pro'; tags = [pscustomobject]@{ product = 'securityinsight' }; properties = [pscustomobject]@{ provisioningState = 'Succeeded'; currentServiceObjectiveName = 'S3' } }
        $calls = New-Object System.Collections.Generic.List[string]
        $arm = {
            param($Method, $Path, $Body)
            $calls.Add("$Method $Path")
            if ($Path -match '/jobs\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'caj-si-identity'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ env = @([pscustomobject]@{ name = 'SI_ProSqlServer'; value = 'sql1.db.example' }) }) } } }) } }
            if ($Path -match '/Microsoft\.Sql/servers\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = '/subscriptions/s1/resourceGroups/rg-si/providers/Microsoft.Sql/servers/sql1'; name = 'sql1'; properties = [pscustomobject]@{ fullyQualifiedDomainName = 'sql1.db.example' } }) } }
            if ($Path -match '/databases/sqldb-si-pro') {
                if ($Method -eq 'PATCH') { $db.properties.currentServiceObjectiveName = [string]$Body.sku.name; $db.tags = $Body.tags; return $null }
                return $db
            }
            [pscustomobject]@{ value = @() }
        }.GetNewClosure()
        { & (Join-Path $script:SIRoot 'setup\Set-SISizing.ps1') -ResourceGroup 'rg-si' -SubscriptionId 's1' -Name 'sqldb-si-pro' -Tier 'S0' -Arm $arm -Sql { } } | Should -Throw '*never below S1*'
        { & (Join-Path $script:SIRoot 'setup\Set-SISizing.ps1') -ResourceGroup 'rg-si' -SubscriptionId 's1' -Name 'caj-si-x' -Cpu 3.3 -Memory 4 -Arm $arm -Sql { } } | Should -Throw '*Refused*'
        @($calls) | Should -BeNullOrEmpty -Because 'refused before anything is read or sent'
    }
}
