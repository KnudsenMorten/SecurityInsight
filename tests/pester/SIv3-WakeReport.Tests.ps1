#Requires -Version 7.2
# SI-TestScope: PrivateRepo -- what the queue starts have shown at an install (updater + receiver)
<#
    SecurityInsight -- THE PER-INSTALL REPORT OF THE QUEUE STARTS (setup\_shared\SI-WakeReport.ps1) and the receiver's notes it rests on
    (container\updater\_shared\SI-UpdaterWake.ps1). What must hold: a start counts as worked only when the receiver made it for a request
    and read the run back; one of exactly three answers per start; nothing unreadable is ever a yes; the last normal full run is
    clean only when every run of the five jobs in it is explained; a start that failed reaches the update's run report.
    OFFLINE: ARM, SQL and the queues are fakes. NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-WakeValidate.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterWake.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdaterStart.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-WakeReport.ps1')
    $script:Sub = '00000000-0000-0000-0000-000000000001'; $script:Rg = 'rg-si-test'
    $script:Base = "/subscriptions/$($script:Sub)/resourceGroups/$($script:Rg)/providers/Microsoft.App/jobs"
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-15T22:05:00', 'Utc')
    $script:Five = @('si-wake-updater', 'si-wake-image-check', 'si-wake-index-build', 'si-wake-dbinit', 'si-wake-asset-tagging')
    function script:New-WRExec([string]$Name, [string]$Start, [string]$Status = 'Succeeded', [string]$Mode = '') {
        $env = @(if ($Mode) { [pscustomobject]@{ name = 'SI_UPDATER_MODE'; value = $Mode } })
        [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ status = $Status; startTime = $Start; template = [pscustomobject]@{ containers = @([pscustomobject]@{ env = $env }) } } }
    }
    # an install where all is in place and the receiver has handled one index build; every test changes one thing
    function script:New-WRWorld {
        $w = @{ Calls = [System.Collections.Generic.List[string]]::new(); Rows = @{ UpdaterWakeQueue = 'stsi01' }; Run = @([pscustomobject]@{ FlowRunId = 'run-7'; StartedUtc = [datetime]'2026-12-15T18:00:00'; EndedUtc = [datetime]'2026-12-15T21:00:00'; Tagging = 1 }); SqlFails = $false; ArmFails = ''
                Tags = @{ 'si-wake-queue' = 'stsi01'; 'si-wake-started-index-build' = 'ab12@2612141210' }; Rules = $script:Five; NoReceiver = $false
                Cron = @{ 'caj-si-updater' = '30 16,21 * * *'; 'caj-si-image-check' = '*/15 * * * *' }
                Exec = @{ 'caj-si-updater-wake' = @(); 'caj-si-updater' = @((New-WRExec 'caj-si-updater-u1' '2026-12-14T21:30:04Z')); 'caj-si-image-check' = @((New-WRExec 'caj-si-image-check-i1' '2026-12-15T18:15:20Z'), (New-WRExec 'caj-si-image-check-i2' '2026-12-15T18:30:20Z'))
                          'caj-si-index-build' = @((New-WRExec 'caj-si-index-build-ab12' '2026-12-14T12:10:00Z')); 'caj-si-dbinit' = @(); 'caj-si-asset-tagging' = @() } }
            $w.Rows['UpdaterWakeRights'] = (ConvertTo-Json -Compress -InputObject ([ordered]@{ state = 'ok'; checkedUtc = '2026-12-15T22:04:00Z'; engine = 'e'; ready = $script:Five }))
        $w.Arm = {
            param([string]$Method, [string]$Path, $Body)
            $w.Calls.Add("$Method $Path"); $p = ($Path -split '\?')[0]
            if ($w.ArmFails -and $p -like $w.ArmFails) { throw 'AuthorizationFailed' }
            if ($p -match '/jobs/(?<j>[^/]+)/executions$') { return [pscustomobject]@{ value = @($w.Exec[$Matches['j']]) } }
            if ($p -match '/jobs/(?<j>[^/]+)$') {
                $j = $Matches['j']
                if ($j -eq 'caj-si-updater-wake') {
                    if ($w.NoReceiver) { return $null }
                    return [pscustomobject]@{ name = $j; tags = [pscustomobject]$w.Tags; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ eventTriggerConfig = [pscustomobject]@{ scale = [pscustomobject]@{ rules = @($w.Rules | ForEach-Object { [pscustomobject]@{ metadata = [pscustomobject]@{ queueName = $_ } } }) } } } } }
                }
                $cfg = if ($w.Cron[$j]) { [pscustomobject]@{ triggerType = 'Schedule'; scheduleTriggerConfig = [pscustomobject]@{ cronExpression = $w.Cron[$j] } } } else { [pscustomobject]@{ triggerType = 'Manual' } }
                return [pscustomobject]@{ name = $j; properties = [pscustomobject]@{ configuration = $cfg; template = [pscustomobject]@{ containers = @([pscustomobject]@{ env = @() }) } } }
            }
            $null
        }.GetNewClosure()
        $w.Sql = {
            param($Q, $P, $M)
            if ($w.SqlFails) { throw 'the database did not answer' }
            if ($Q -match 'cfg\.FlowRun') { return @($w.Run) }
            $n = if ([string]$Q -match "Name = N'(?<n>[A-Za-z]+)'") { $Matches['n'] } else { '' }
            @([pscustomobject]@{ Value = $(if ($w.Rows.ContainsKey($n)) { $w.Rows[$n] } else { '' }) })
        }.GetNewClosure()
        $w
    }
    function script:Get-WR($W) { Invoke-SIWakeReport -Arm $W.Arm -Sql $W.Sql -SubscriptionId $script:Sub -ResourceGroup $script:Rg -NowUtc $script:Now }
    function script:Of($R, [string]$T) { @($R.Starts | Where-Object { $_.Target -eq $T })[0] }
}

Describe 'the receiver''s notes' -Tag 'none' {
    It 'a start counts only when the run is read back; a refused or unread one is never noted as worked; a start Azure refused is noted as failed; a failed note changes nothing' {
        $msgs0 = @{ 'si-wake-index-build' = @('{"v":1,"action":"start","job":"index-build"}'); 'si-wake-dbinit' = @('{"v":1,"action":"start","job":"dbinit"}'); 'si-wake-image-check' = @('{"v":1,"action":"start","job":"image-check"}'); 'si-wake-updater' = @('{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"evil"}}') }
        $recv = { param($Queue, $Max) @($msgs0[$Queue] | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Id = "m-$Queue"; PopReceipt = 'p'; Inserted = $script:Now.AddMinutes(-1); Text = $_ } }) }
        $got = [System.Collections.Generic.List[object]]::new()
        $a = @{ NowUtc = $script:Now; Receive = $recv; Remove = { param($q, $m) }; Start = { param($T, $V) if ($T -eq 'dbinit') { throw 'AuthorizationFailed' }; "caj-si-$T-x1" }; ReadBack = { param($T, $E) $T -eq 'index-build' } }
        $r = Invoke-SIUpdaterWakeJob @a -Mark { param($Marks) foreach ($m in $Marks) { $got.Add($m) } }
        @($got | ForEach-Object { '{0}|{1}|{2}' -f $_.Target, $_.Execution, $_.Started } | Sort-Object) | Should -Be @('dbinit||False', 'index-build|caj-si-index-build-x1|True')
        $r.ExitCode | Should -Be 0
        $r2 = Invoke-SIUpdaterWakeJob @a -Mark { throw 'the tag write was refused' }
        @($r2.Results | ForEach-Object Result | Sort-Object) | Should -Be @($r.Results | ForEach-Object Result | Sort-Object)
        @((Invoke-SIUpdaterWakeJob @a).Results).Count | Should -Be 4 -Because 'an image without the report file answers the same'
    }
    It 'the note: newest first, at most eight, one entry per run, inside a tag''s 256 characters; only a name of that job' {
        $v = ''; foreach ($i in 1..12) { $v = Add-SIWakeMark -Value $v -Job 'caj-si-asset-tagging' -Execution ('caj-si-asset-tagging-abcdefghij{0:000000}' -f $i) -Utc $script:Now.AddMinutes($i) }
        $m = @(ConvertFrom-SIWakeMark -Value $v); $m.Count | Should -Be 8; $m[0].Suffix | Should -Be 'abcdefghij000012'; $v.Length | Should -BeLessOrEqual 256
        Add-SIWakeMark -Value 'a1@2612141210' -Job 'caj-si-dbinit' -Execution 'caj-si-updater-x' -Utc $script:Now | Should -Be 'a1@2612141210'
        @(ConvertFrom-SIWakeMark -Value 'x@99,evil,b2@2612141210').Count | Should -Be 1
    }
    It 'written as a merge of tags on the receiver''s own job only, keeping the earlier notes' {
        $w = New-WRWorld
        Save-SIWakeMarks -Arm $w.Arm -JobId "$($script:Base)/caj-si-updater-wake" -NowUtc $script:Now -Marks @([pscustomobject]@{ Target = 'index-build'; Job = 'caj-si-index-build'; Execution = 'caj-si-index-build-cd34'; Started = $true }, [pscustomobject]@{ Target = 'dbinit'; Job = 'caj-si-dbinit'; Execution = ''; Started = $false }) | Should -BeTrue
        @($w.Calls | Where-Object { $_ -notlike 'GET *' }) | Should -Be @("PATCH $($script:Base)/caj-si-updater-wake/providers/Microsoft.Resources/tags/default?api-version=2021-04-01")
        $seen = @{}; $in = $w.Arm; $null = Save-SIWakeMarks -Arm { param($m, $p, $b) if ($m -eq 'PATCH') { $seen.B = $b; return }; & $in $m $p $b } -JobId "$($script:Base)/caj-si-updater-wake" -NowUtc $script:Now -Marks @([pscustomobject]@{ Target = 'index-build'; Job = 'caj-si-index-build'; Execution = 'caj-si-index-build-cd34'; Started = $true })
        $seen.B.operation | Should -Be 'Merge'; $seen.B.properties.tags['si-wake-started-index-build'] | Should -Be 'cd34@2612152205,ab12@2612141210'
    }
    It 'the update''s write of the receiver keeps the notes' {
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterWakeSetup.ps1')) | Should -Match "(?s)\^si-wake-\(started\|failed\)-.{0,260}& \`$Arm 'PUT' \`$jPath \`$plan\.Body"
    }
}

Describe 'the three answers' {
    It 'worked, with the time; a person''s start is ready, not used here; a start SecurityInsight makes by itself needs one use' {
        $r = Get-WR (New-WRWorld)
        $i = Of $r 'index-build'; $i.Answer | Should -Be 'worked'; $i.Utc | Should -Be ([datetime]::SpecifyKind([datetime]'2026-12-14T12:10:00', 'Utc'))
        foreach ($t in 'dbinit', 'image-check') { $x = Of $r $t; $x.Answer | Should -Be 'ready, not used here'; $x.Why | Should -Be 'only a person makes this start' }
        foreach ($t in 'updater', 'asset-tagging') { $x = Of $r $t; $x.Answer | Should -Be 'not proven'; $x.Why | Should -Match 'makes this start by itself here' }
        $r.ReceiverProven | Should -BeTrue; $r.Failures.Count | Should -Be 0
        $r.Lines[0] | Should -Match '^WAKE-REPORT start=updater answer="not proven" why="'
        $r.Lines | Should -Contain 'WAKE-REPORT start=index-build answer="worked" when=2026-12-14T12:10Z why="a request through the queue started the job, read back"'
        @($r.Lines | Where-Object { $_ -match '^WAKE-REPORT receiver answer="proven"' }).Count | Should -Be 1
        $r.Lines[-1] | Should -Be 'WAKE-REPORT last-full-run answer="no direct start of another identity''s job" run=run-7 ended=2026-12-15T21:00Z why="every run of the five jobs in it that SecurityInsight started came through its queue or its own schedule; a person''s own Run now in the web app is seen only as far back as Azure''s list of a job''s last 100 runs reaches"'
    }
    It 'asset tagging is not a step here: ready, and the look-back is named as needed, never claimed' {
        $w = New-WRWorld; $w.Run[0].Tagging = 0
        $x = Of (Get-WR $w) 'asset-tagging'; $x.Answer | Should -Be 'ready, not used here'; $x.Why | Should -Match 'to be confirmed by Invardia''s look-back'
    }
    It 'runs of the jobs themselves prove nothing: dbinit started by the updater, image-check by its schedule' {
        $w = New-WRWorld; $w.Tags = @{ 'si-wake-queue' = 'stsi01' }; $w.Exec['caj-si-dbinit'] = @((New-WRExec 'caj-si-dbinit-z1' '2026-12-14T21:40:00Z'))
        $r = Get-WR $w
        $r.ReceiverProven | Should -BeFalse
        foreach ($s in $r.Starts) { $s.Answer | Should -Be 'not proven' -Because $s.Target; $s.Why | Should -Match 'receiver has not handled a real request' }
        @($r.Lines | Where-Object { $_ -match 'receiver answer="not proven"' }).Count | Should -Be 1
    }
    It 'not proven, with the reason: <Case>' -ForEach @(
        @{ Case = 'no grant on the queue'; Why = 'do not all read back'; Do = { param($w) $w.Rows['UpdaterWakeRights'] = $w.Rows['UpdaterWakeRights'].Replace('"si-wake-dbinit",', '') } }
        @{ Case = 'the receiver has no rule for it'; Why = 'not started by this queue'; Do = { param($w) $w.Rules = @('si-wake-updater') } }
        @{ Case = 'the switch is off'; Why = 'the queue start is not on'; Do = { param($w) $w.Rows['UpdaterWakeQueue'] = '' } }
        @{ Case = 'the read-back is yesterday''s'; Why = 'not read back in this run'; Do = { param($w) $w.Rows['UpdaterWakeRights'] = $w.Rows['UpdaterWakeRights'].Replace('2026-12-15', '2026-12-14') } }
        @{ Case = 'the database does not answer'; Why = 'could not be read'; Do = { param($w) $w.SqlFails = $true } }
        @{ Case = 'the receiver job cannot be read'; Why = 'the receiver job could not be read'; Do = { param($w) $w.ArmFails = '*/caj-si-updater-wake' } }
        @{ Case = 'the receiver is not there'; Why = 'the receiver job is not there'; Do = { param($w) $w.NoReceiver = $true } }
    ) {
        $w = New-WRWorld; & $Do $w; $x = Of (Get-WR $w) 'dbinit'
        $x.Answer | Should -Be 'not proven'; $x.Why | Should -Match ([regex]::Escape($Why))
    }
    It 'only reads' { $w = New-WRWorld; $null = Get-WR $w; @($w.Calls | Where-Object { $_ -notlike 'GET *' }).Count | Should -Be 0 }
}

Describe 'the last normal full run' {
    It 'a run of the queue in it is explained; any other is named, and the answer is not proven: <Case>' -ForEach @(
        @{ Case = 'asset tagging through its queue'; Proven = $true; Do = { param($w) $w.Tags['si-wake-started-asset-tagging'] = 'q1@2612151900'; $w.Exec['caj-si-asset-tagging'] = @((New-WRExec 'caj-si-asset-tagging-q1' '2026-12-15T19:00:02Z')) } }
        @{ Case = 'asset tagging started directly'; Proven = $false; Why = 'caj-si-asset-tagging started at 2026-12-15T19:00:02Z outside its queue'; Do = { param($w) $w.Exec['caj-si-asset-tagging'] = @((New-WRExec 'caj-si-asset-tagging-d1' '2026-12-15T19:00:02Z')) } }
        @{ Case = 'image-check off its schedule'; Proven = $false; Why = 'caj-si-image-check started at'; Do = { param($w) $w.Exec['caj-si-image-check'] += (New-WRExec 'caj-si-image-check-d1' '2026-12-15T18:37:00Z') } }
        @{ Case = 'the updater with a mode of its own choosing at its scheduled minute'; Proven = $false; Why = 'caj-si-updater started at'; Do = { param($w) $w.Cron['caj-si-updater'] = '30 19 * * *'; $w.Exec['caj-si-updater'] += (New-WRExec 'caj-si-updater-d1' '2026-12-15T19:30:00Z' 'Succeeded' 'pending-update') } }
        @{ Case = 'the updater on its schedule'; Proven = $true; Do = { param($w) $w.Cron['caj-si-updater'] = '30 19 * * *'; $w.Exec['caj-si-updater'] += (New-WRExec 'caj-si-updater-s1' '2026-12-15T19:30:40Z') } }
        @{ Case = 'a direct start after the run ended'; Proven = $true; Do = { param($w) $w.Exec['caj-si-dbinit'] = @((New-WRExec 'caj-si-dbinit-l1' '2026-12-15T21:30:00Z')) } }
        @{ Case = 'the runs of one job cannot be read'; Proven = $false; Why = 'could not be read'; Do = { param($w) $w.ArmFails = '*/caj-si-dbinit/executions' } }
        @{ Case = 'the list of runs may be cut before the run'; Proven = $false; Why = 'does not reach back'; Do = { param($w) $w.Exec['caj-si-image-check'] = @(0..99 | ForEach-Object { New-WRExec "caj-si-image-check-n$_" ([datetime]'2026-12-15T21:15:10').AddMinutes($_ / 10).ToString('yyyy-MM-ddTHH:mm:ssZ') }) } }
        @{ Case = 'no such run yet'; Proven = $false; Why = 'no normal full run has ended well yet'; Do = { param($w) $w.Run = @() } }
        @{ Case = 'the database does not answer'; Proven = $false; Why = 'could not be read'; Do = { param($w) $w.SqlFails = $true } }
    ) {
        $w = New-WRWorld; & $Do $w; $r = Get-WR $w
        $r.Run.Proven | Should -Be $Proven -Because $r.Run.Why
        if (-not $Proven) { $r.Run.Why | Should -Match ([regex]::Escape($Why)); $r.Lines[-1] | Should -Match 'last-full-run answer="not proven"' }
    }
    It 'a run longer than Azure''s list of 100: the run''s own record answers -- no direct start in it = proven, one in it = named; a run without the record stays not proven' {
        $long = { $w = New-WRWorld
            # 100 image checks every 15 minutes = 25 hours back; the run took 30
            $w.Run = @([pscustomobject]@{ FlowRunId = 'run-9'; StartedUtc = [datetime]'2026-12-14T14:00:00'; EndedUtc = [datetime]'2026-12-15T20:00:00'; Tagging = 0; DirectStarts = '' })
            $w.Exec['caj-si-image-check'] = @(0..99 | ForEach-Object { New-WRExec "caj-si-image-check-n$_" ([datetime]'2026-12-15T21:45:10').AddMinutes(-15 * $_).ToString('yyyy-MM-ddTHH:mm:ssZ') })
            $w }
        $w = & $long; $r = Get-WR $w; $r.Run.Proven | Should -BeTrue -Because $r.Run.Why
        $w = & $long; $w.Run[0].DirectStarts = 'asset-tagging@2026-12-14T15:00:00Z;'; $r = Get-WR $w; $r.Run.Proven | Should -BeFalse; $r.Run.Why | Should -Match 'asked to start a job itself: asset-tagging@2026-12-14T15:00:00Z'
        # the note is written before the start: asked for and then failed (no run of the job anywhere) still says no to the removal
        $w = & $long; $w.Exec['caj-si-updater'] = @(); $w.Run[0].DirectStarts = 'updater@2026-12-14T15:00:00Z;'; $r = Get-WR $w; $r.Run.Proven | Should -BeFalse; $r.Lines[-1] | Should -Match '^WAKE-REPORT last-full-run answer="not proven"'
        foreach ($none in $null, [DBNull]::Value) { $w = & $long; $w.Run[0].DirectStarts = $none; $r = Get-WR $w; $r.Run.Proven | Should -BeFalse; $r.Run.Why | Should -Match 'does not reach back' }
        # a start older than the receiver's eight newest notes is answered by the record; one it should have noted is not
        $w = & $long; $w.Tags['si-wake-started-index-build'] = (@(1..8 | ForEach-Object { 'm{0}@26121512{1:00}' -f $_, (10 + $_) }) -join ',')
        $w.Exec['caj-si-index-build'] = @((New-WRExec 'caj-si-index-build-x1' '2026-12-14T16:00:00Z')); (Get-WR $w).Run.Proven | Should -BeTrue
        $w.Exec['caj-si-index-build'] = @((New-WRExec 'caj-si-index-build-x2' '2026-12-15T13:00:00Z')); (Get-WR $w).Run.Proven | Should -BeFalse
    }
    It 'the statement takes only the pipeline''s own whole runs that ended well' {
        $q = Get-SIWakeReportRunSql
        foreach ($x in "State = N'Succeeded'", "Trg IN (N'schedule', N'catch-up', N'interval')", "ISNULL(r.Scope, N'pipeline') = N'pipeline'", "ISNULL(r.FromStep, N'') = N''") { $q | Should -Match ([regex]::Escape($x)) }
        $q | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE|MERGE)\b'
    }
    It 'the schedule check reads lists, ranges and steps, and guesses nothing' {
        $at = { param($s) [datetime]::SpecifyKind([datetime]$s, 'Utc') }
        Test-SIWakeReportCron -Cron '*/15 * * * *' -StartUtc (& $at '2026-12-15T18:16:59') | Should -BeTrue
        Test-SIWakeReportCron -Cron '*/15 * * * *' -StartUtc (& $at '2026-12-15T18:18:00') | Should -BeFalse
        Test-SIWakeReportCron -Cron '30 16,21 * * 1-5' -StartUtc (& $at '2026-12-15T21:31:00') | Should -BeTrue
        Test-SIWakeReportCron -Cron '30 16,21 * * 0,6' -StartUtc (& $at '2026-12-15T21:31:00') | Should -BeFalse
        Test-SIWakeReportCron -Cron '30 21 * * 7' -StartUtc (& $at '2026-12-13T21:30:00') | Should -BeTrue
        foreach ($bad in '', '@daily', '30 21 * *', 'x 21 * * *') { Test-SIWakeReportCron -Cron $bad -StartUtc (& $at '2026-12-15T21:30:00') | Should -BeFalse }
    }
}

Describe 'a start that failed reaches Invardia through the update''s run report' {
    BeforeAll {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterWakeReportStep' }, $true)
        . ([scriptblock]::Create(($fn.Extent.Text -replace '^function ', 'function script:')))
        $script:Log = [System.Collections.Generic.List[string]]::new(); $script:Fail = [System.Collections.Generic.List[string]]::new()
        function script:Write-UpdLog([string]$m) { $script:Log.Add($m) }
        function script:Add-SIUpdaterFailureIf([string]$Step, [string]$Text, [string]$Code = '', [string]$Transient = '') { $script:Fail.Add("$Step|$Text") }
        function script:Invoke-WRStep($W) { $script:Log.Clear(); $script:Fail.Clear(); $null = Invoke-SIUpdaterWakeReportStep -Store @{ Invoke = $W.Sql } -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Arm $W.Arm -Lib (Join-Path $script:SIRoot 'setup\_shared\SI-WakeReport.ps1') -Now $script:Now }
    }
    It 'a failed start since the last daily update is on the run report; one that worked since, or an old one, is not; a receiver that broke is' {
        $w = New-WRWorld; $w.Tags['si-wake-failed-dbinit'] = '2612151000'; Invoke-WRStep $w
        @($script:Fail).Count | Should -Be 1; $script:Fail[0] | Should -Be 'updater-wake|a start of caj-si-dbinit asked for through its queue did not happen (2026-12-15T10:00Z); none has worked since'
        @($script:Log | Where-Object { $_ -like 'WAKE-REPORT *' }).Count | Should -Be 7
        $w.Tags['si-wake-started-dbinit'] = 'ok1@2612151100'; Invoke-WRStep $w; $script:Fail.Count | Should -Be 0
        $w = New-WRWorld; $w.Tags['si-wake-failed-dbinit'] = '2612101000'; Invoke-WRStep $w; $script:Fail.Count | Should -Be 0
        $w = New-WRWorld; $w.Exec['caj-si-updater-wake'] = @((New-WRExec 'caj-si-updater-wake-f1' '2026-12-15T09:00:00Z' 'Failed')); Invoke-WRStep $w
        $script:Fail.Count | Should -Be 1; $script:Fail[0] | Should -Match 'answers the queue starts .* failed 1 time'
        # a person's start that failed before it reached a queue: that job's own failed run
        $w = New-WRWorld; $w.Exec['caj-si-job-requests'] = @((New-WRExec 'caj-si-job-requests-f1' '2026-12-15T09:00:00Z' 'Failed'), (New-WRExec 'caj-si-job-requests-o1' '2026-12-10T09:00:00Z' 'Failed')); Invoke-WRStep $w
        $script:Fail.Count | Should -Be 1; $script:Fail[0] | Should -Match 'starts people ask for in the web app \(caj-si-job-requests\) failed 1 time'
    }
    It 'a failure that stays true is in every log, and on the run report once a day' {
        $w = New-WRWorld; $w.Tags['si-wake-failed-dbinit'] = '2612151000'; $script:Saved = ''
        $sq = $w.Sql; $w.Sql = { param($Q, $P, $M) if ([string]$Q -match 'WakeFailuresSaid') { return @([pscustomobject]@{ Value = $script:Saved }) }; & $sq $Q $P $M }.GetNewClosure()
        function script:Save-SIUpdaterInstallStateValue { param($Store, $Name, $Value) if ($Name -eq 'WakeFailuresSaid') { $script:Saved = $Value }; $true }
        try {
            $run = { param($At) $script:Log.Clear(); $script:Fail.Clear(); $null = Invoke-SIUpdaterWakeReportStep -Store @{ Invoke = { param($Q, $P, $M) if ([string]$Q -match 'WakeFailuresSaid') { return @([pscustomobject]@{ Value = $script:Saved }) }; & $sq $Q $P $M } } -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Arm $w.Arm -Lib (Join-Path $script:SIRoot 'setup\_shared\SI-WakeReport.ps1') -Now $At }
            & $run $script:Now; $script:Fail.Count | Should -Be 1
            & $run $script:Now.AddHours(3); $script:Fail.Count | Should -Be 0; @($script:Log | Where-Object { $_ -match '^WARNING: a start of caj-si-dbinit' }).Count | Should -Be 1
            $w.Tags['si-wake-failed-dbinit'] = '2612160900'; & $run $script:Now.AddHours(13); $script:Fail.Count | Should -Be 0 -Because 'the same failure again the same day'
            & $run $script:Now.AddHours(23); $script:Fail.Count | Should -Be 1 -Because 'the next day'
            $script:Saved = 'no json'; & $run $script:Now.AddHours(23.5); $script:Fail.Count | Should -Be 1 -Because 'what cannot be read never hides a failure'
        } finally { Remove-Item function:Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue }
    }
    It 'never throws, never fails the update; unreadable = not proven' {
        { $script:Log.Clear(); $script:Fail.Clear(); $script:rr = Invoke-SIUpdaterWakeReportStep -Store $null -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Arm { throw 'down' } -Lib (Join-Path $script:SIRoot 'setup\_shared\SI-WakeReport.ps1') -Now $script:Now } | Should -Not -Throw
        @($script:Log | Where-Object { $_ -match 'answer="(worked|ready|proven|no direct)' }).Count | Should -Be 0; $script:Fail.Count | Should -Be 0
    }
}
