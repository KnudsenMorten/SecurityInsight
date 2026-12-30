#Requires -Version 7.2
# SI-TestScope: PrivateRepo -- the engine's starts, stops and writes of container jobs (RIGHTS-1 7b)
<#
    SecurityInsight -- NO DIRECT START, STOP OR WRITE OF ANOTHER IDENTITY'S JOB COMES BACK INTO THE ENGINE (framework RIGHTS-1 7b).
    The engine's code is scanned -- every file the engine jobs run, rare and conditional paths too -- for each place that starts,
    stops or writes a container job. Every place is ONE row of $script:Places:
      own       the target is a job that runs as the engine;
      fallback  the target is another identity's job, reached ONLY when its queue is not proven ready (Guard: the text that must stand
                before it in the same function / script part, and that leaves when the queue took the request);
      request   the updater's own code in a shared file (the engine never calls it), or not a job at all -- with why.
    A place without a row, a row without its place, a fallback that lost its guard = red. The table of WHO makes each start
    (SI-EngineJobScope.ps1 StartedBy, used by the per-install report) is checked against the same code.
    OFFLINE. NO EMOJI IN THIS FILE.
#>

BeforeDiscovery {
    # File | Match (a regex that meets exactly one scanned line of the file) | Kind | Job | Guard | When (how often the direct start can run)
    $script:Places = @(
        # ---- FALLBACKS: another identity's job, only while its queue is not ready ----
        @{ File = 'engine/_shared/SI-JobFlow.ps1'; Match = "\{0\}/\{1\}/start' -f \`$this\.Base"; Kind = 'fallback'; Job = 'caj-si-asset-tagging'; Guard = '$w = & $this.WakeSend $wk ''start'''; When = 'each pipeline run that has the step' }
        @{ File = 'engine/_shared/SI-JobFlow.ps1'; Match = "\{0\}/\{1\}/stop/\{2\}' -f \`$this\.Base"; Kind = 'fallback'; Job = 'caj-si-asset-tagging'; Guard = '$w = & $this.WakeSend $wk ''stop'''; When = 'only when a run is cancelled or the step passes its time limit' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "-Mode 'apply-settings'\)\s*$"; Kind = 'fallback'; Job = 'caj-si-updater'; Guard = 'if ($jtAcct) {'; When = 'only after a person changed the schedule of one of the five jobs' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "\`$ur = & \`$armSeams\.Arm 'POST'"; Kind = 'fallback'; Job = 'caj-si-updater'; Guard = '$wq = & $siWakeSend ''updater'' ''image-only'''; When = 'only when an image-only release waits for the install' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = 'Get-SIExecutionStopPath -Base \$armSeams\.Base -Job \$updaterJobName'; Kind = 'fallback'; Job = 'caj-si-updater'; Guard = 'if (@($upd.Dead).Count -and (& $siWakeOn)) {'; When = 'only when an update has stopped beating' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "^\s*\`$startUri = "; Kind = 'fallback'; Job = 'caj-si-updater'; Guard = 'if (& $siWakeOn) {'; When = 'only when an update waited for a pipeline run' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "\`$ixR = & \`$armSeams\.Arm 'POST'"; Kind = 'fallback'; Job = 'caj-si-index-build'; Guard = '$ixW = & $siWakeSend ''index-build'''; When = 'only in an idle window while an index or collection partitions wait' }
        @{ File = 'engine/pro-data/_shared/SI-DataPausedBuild.ps1'; Match = "\{0\}/\{1\}/start' -f \`$Target\.Base"; Kind = 'fallback'; Job = 'caj-si-index-build'; Guard = 'if ("$WakeAccount".Trim()'; When = 'only when a data sync finds an index build left paused' }
        @{ File = 'engine/_shared/SI-UpdateNowSignal.ps1'; Match = '\$script:SIUpdateNow\.ArmApi\) \$body\s*$'; Kind = 'fallback'; Job = 'caj-si-updater'; Guard = '$wq = Invoke-SIUpdateNowWakeStart -Invoke $Invoke -Mode ''update-now'' -Reason (''update now:'; When = 'only when Invardia asks for an update now' }
        @{ File = 'engine/_shared/SI-UpdateNowSignal.ps1'; Match = '\(New-SIUpdateNowStartTemplate -Job \$upd\)\s*$'; Kind = 'fallback'; Job = 'caj-si-updater'; Guard = '$wq = Invoke-SIUpdateNowWakeStart -Invoke $Invoke -Mode ''update-now'' -Reason (''update check before'; When = 'before a pipeline run when the last update check is old: at most once per run' }
        @{ File = 'engine/job-requests/Invoke-SIJobRequests.ps1'; Match = "\(\`$path \+ '/start'\)"; Kind = 'fallback'; Job = '(any job a person asks for)'; Guard = 'return $wr.Line'; When = 'only when a person presses Run now' }
        # ---- OWN: jobs that run as the engine ----
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "\`$armSeams\.Base, \`$wk, \[string\]\`$e\.name"; Kind = 'own'; Job = 'a collection worker of the step' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "Get-SIJobFlowJobName 'flow'"; Kind = 'own'; Job = 'caj-si-flow' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "\`$dsR = & \`$armSeams\.Arm 'POST'"; Kind = 'own'; Job = 'caj-si-asset-datasync' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = "\`$dhR = & \`$armSeams\.Arm 'POST'"; Kind = 'own'; Job = 'caj-si-verification' }
        @{ File = 'engine/flow/Invoke-SIJobFlowRun.ps1'; Match = 'Invoke-SIJobRunLimitHeal -Rest'; Kind = 'own'; Job = 'the step''s job, never another identity''s'; Guard = 'Test-SIEngineJobQueueStart -Job $hj' }
        @{ File = 'engine/data-out/SI-DataOutJob.ps1'; Match = "-Action '/start'"; Kind = 'own'; Job = 'caj-si-data-out' }
        @{ File = 'engine/support-grant/SI-SupportGrant.ps1'; Match = "\(\`$path \+ '/start'\)"; Kind = 'own'; Job = 'caj-si-heartbeat' }
        @{ File = 'engine/_shared/SI-UpdaterStart.ps1'; Match = "\(\`$path \+ '/start'\)"; Kind = 'own'; Job = 'caj-si-heartbeat' }
        # a signed repair: only a name of Get-SISupportRepairOwnJobs (the pipeline, its steps, the heartbeat, each running as the engine; never
        # asset tagging, which is no step of that list and runs as another identity: SIv3-SupportRepair). The size of the database is no
        # place here: the updater changes it
        @{ File = 'engine/support-grant/SI-SupportRepairAction.ps1'; Match = "\`$begin = .*\{0\}/\{1\}/start' -f \`$jobsPath"; Kind = 'own'; Job = 'the pipeline or the heartbeat'; Guard = 'if (-not $mine) { return' }
        @{ File = 'engine/support-grant/SI-SupportRepairAction.ps1'; Match = "/executions/\{2\}/stop' -f \`$jobsPath"; Kind = 'own'; Job = 'the heartbeat or a step that runs as the engine'; Guard = 'if (-not $mine) { return' }
        @{ File = 'container/Start-SIInContainer.ps1'; Match = 'Get-SIExecutionStopPath -Base'; Kind = 'own'; Job = 'the job''s own second execution' }
        @{ File = 'engine/_shared/SI-JobTriggerRequests.ps1'; Match = "'PATCH' \`$path \`$body"; Kind = 'own'; Job = 'the job of the row (the runner leaves the five: -ExceptJobs)'; Guard = 'if (@($ExceptJobs) -contains $req.JobName) { continue }' }
        # ---- NOT THE ENGINE'S: the updater runs these functions, or it is no job ----
        @{ File = 'engine/_shared/SI-JobFlow.ps1'; Match = "'PATCH' \(\[string\]\`$raw\.id\) \`$body"; Kind = 'request'; In = 'Invoke-SIJobOrchestrationRepair' }
        @{ File = 'engine/_shared/SI-JobFlow.ps1'; Match = "'PATCH' \`$id \(ConvertTo-SIArmJobTrigger"; Kind = 'request'; In = 'Invoke-SICollectProducerTrigger' }
        @{ File = 'engine/_shared/SI-JobFlow.ps1'; Match = "& \`$call 'PATCH' \(ConvertTo-Json"; Kind = 'request'; In = 'Invoke-SIFlowRunnerSchedule' }
        @{ File = 'engine/_shared/SI-JobFlow.ps1'; Match = "& \`$call 'PATCH' \('\{0\}/\{1\}\{2\}'"; Kind = 'request'; In = 'Invoke-SIJobFlowMigration' }
        @{ File = 'engine/index-build/SI-IndexBuildJob.ps1'; Match = "'PUT' \`$path \`$body"; Kind = 'request'; In = 'Invoke-SIIndexBuildJobEnsure' }
        @{ File = 'engine/_shared/SI-ExecutionLiveness.ps1'; Match = "/executions/\{2\}/stop"; Kind = 'request'; Job = 'the path only (PURE); each caller is a place of its own' }
    )
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-EngineJobScope.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-WakeSend.ps1')
    # THE FILES THE ENGINE RUNS: engine\, the container entry and its shared files, auth\. Left out: Invardia's vendored image update (it runs
    # as the updater identity in its own job) and the updater's own folder.
    function script:Get-DSFiles {
        @(Get-ChildItem -Path @('engine', 'container', 'auth' | ForEach-Object { Join-Path $script:SIRoot $_ }) -Recurse -Filter *.ps1 | ForEach-Object {
            $r = $_.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/')
            if ($r -notmatch '^(container/updater/|engine/_shared/vendor/)' -and $r -notmatch '\.sample\.ps1$') { [pscustomobject]@{ Rel = $r; Text = [IO.File]::ReadAllText($_.FullName) } }
        })
    }
    # THE SCAN of one file: the source lines (comments left out: they are no part of the syntax tree) that hold a start / stop path of a
    # job, a write verb in a file that works on container jobs, or a call of a function that makes one
    $script:Scanned = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)   # a text is scanned once
    function script:Find-DSPlaces([string]$Text) {
        if (-not $script:Scanned.ContainsKey($Text)) { $script:Scanned[$Text] = @(Read-DSPlaces $Text) }
        $script:Scanned[$Text]
    }
    function script:Read-DSPlaces([string]$Text) {
        $tok = $null; $err = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err)
        $jobs = $Text -match 'Microsoft\.App/jobs|caj-si-|\$armSeams|Arm/jobs'
        $lines = $Text -split "`r?`n"
        $at = [System.Collections.Generic.SortedSet[int]]::new()
        $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) | ForEach-Object {
            $v = [string]$_.Value
            if ($v.Length -lt 400 -and $v -match '(?i)(^|\}|\)|[a-z0-9])/(start|stop)(/|\?|$)') { [void]$at.Add($_.Extent.StartLineNumber) }
            elseif ($jobs -and $v -cmatch '^(PATCH|PUT|DELETE)$') {
                # a comparison (-in 'PUT', 'PATCH') or a ValidateSet makes no call
                $p = $_.Parent; $call = $false
                while ($p) { if ($p -is [System.Management.Automation.Language.AttributeAst] -or $p -is [System.Management.Automation.Language.BinaryExpressionAst] -or $p -is [System.Management.Automation.Language.HashtableAst]) { break }; if ($p -is [System.Management.Automation.Language.CommandAst]) { $call = $true; break }; $p = $p.Parent }
                if ($call) { [void]$at.Add($_.Extent.StartLineNumber) }
            }
        }
        $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Get-SIExecutionStopPath', 'Invoke-SIJobRunLimitHeal' }, $true) | ForEach-Object { [void]$at.Add($_.Extent.StartLineNumber) }
        foreach ($l in $at) {
            $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | Where-Object { $_.Extent.StartLineNumber -le $l -and $_.Extent.EndLineNumber -ge $l } | Sort-Object { $_.Extent.EndLineNumber - $_.Extent.StartLineNumber } | Select-Object -First 1
            [pscustomobject]@{ Line = $l; Text = $lines[$l - 1]; In = $(if ($fn) { $fn.Name } else { '' }); Before = ($lines[([Math]::Max(0, $l - 46))..([Math]::Max(0, $l - 2))] -join "`n") }
        }
    }
    # writes that touch no container job (checked by what they write to)
    $script:NotJobs = 'SI-AzRest\.ps1|SI-LogIngest\.ps1|SI-AcaWriteApi\.ps1|close-loop/|asset-tagging/|asset-profiling/|asset-trend/|asset-properties/|risk-analysis/|pro-settings/|SI-ContainerRunState\.ps1'
    # (the CMDB folder is a Pro part: named through the one seam, as everywhere outside it)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1')
    $script:NotJobs += '|' + [regex]::Escape((Get-SIProPartRelative -Name 'cmdb.folder') + '/')
    function script:Compare-DSPlaces($Files, $Places) {
        $bad = [System.Collections.Generic.List[string]]::new(); $used = @{}
        foreach ($f in $Files) {
            foreach ($h in @(Find-DSPlaces $f.Text)) {
                $isPath = $h.Text -match '/(start|stop)' -or $h.Text -match 'Get-SIExecutionStopPath|Invoke-SIJobRunLimitHeal'
                if (-not $isPath -and $f.Rel -match $script:NotJobs) { continue }
                $m = @(for ($i = 0; $i -lt $Places.Count; $i++) { if ($Places[$i].File -eq $f.Rel -and $h.Text -match $Places[$i].Match) { $i } })
                if ($m.Count -ne 1) { $bad.Add(('{0}:{1} [{2}] {3} row(s): {4}' -f $f.Rel, $h.Line, $h.In, $m.Count, $h.Text.Trim())); continue }
                $p = $Places[$m[0]]
                if ($used.ContainsKey($m[0])) { $bad.Add(('{0}:{1} a second place meets the row of line {2}' -f $f.Rel, $h.Line, $used[$m[0]])) }
                $used[$m[0]] = $h.Line
                if ($p.ContainsKey('Guard') -and $p.Guard -and -not $h.Before.Contains($p.Guard)) { $bad.Add(('{0}:{1} its guard is gone: {2}' -f $f.Rel, $h.Line, $p.Guard)) }
                if ($p.ContainsKey('In') -and $p.In -and $h.In -ne $p.In) { $bad.Add(('{0}:{1} is in {2}, not {3}' -f $f.Rel, $h.Line, $h.In, $p.In)) }
            }
        }
        for ($i = 0; $i -lt $Places.Count; $i++) { if (-not $used.ContainsKey($i)) { $bad.Add(('row without a place: {0} {1}' -f $Places[$i].File, $Places[$i].Match)) } }
        [pscustomobject]@{ Bad = $bad.ToArray(); Used = $used }
    }
    $script:Files = Get-DSFiles
}

Describe 'the engine starts, stops and writes no job of another identity outside the named fallbacks' -Tag 'none' {
    It 'every place in the engine''s code is in the list, exactly once, with its guard' -ForEach @(@{ Places = $script:Places }) {
        $script:Files.Count | Should -BeGreaterThan 100
        $r = Compare-DSPlaces $script:Files $Places
        @($r.Bad) -join "`n" | Should -Be ''
        # said in the run's output: the fallbacks with their line
        for ($i = 0; $i -lt $Places.Count; $i++) { if ($Places[$i].Kind -eq 'fallback') { Write-Host ('  fallback {0}:{1} {2} -- {3}' -f $Places[$i].File, $r.Used[$i], $Places[$i].Job, $Places[$i].When) } }
    }
    It 'MUTATION: a new direct start, stop or write is red; a fallback that lost its guard is red; a place that went is red' -ForEach @(@{ Places = $script:Places }) {
        $flow = 'engine/flow/Invoke-SIJobFlowRun.ps1'
        $with = { param($rel, $edit) @($script:Files | ForEach-Object { if ($_.Rel -eq $rel) { [pscustomobject]@{ Rel = $_.Rel; Text = (& $edit $_.Text) } } else { $_ } }) }
        foreach ($add in "`n`$null = & `$armSeams.Arm 'POST' ('{0}/caj-si-updater/start' -f `$armSeams.Base) @{}", "`n`$null = & `$armSeams.Arm 'POST' (`"`$(`$armSeams.Base)/caj-si-dbinit/stop/x`") @{}", "`n`$null = & `$armSeams.Arm 'PATCH' ('{0}/caj-si-index-build' -f `$armSeams.Base) `$b", "`n`$null = Invoke-SIArm -Method DELETE -Path `$p") {
            @((Compare-DSPlaces (& $with $flow { param($t) $t + $add }) $Places).Bad).Count | Should -BeGreaterThan 0 -Because $add
        }
        # a rare path in a file that has no start today
        @((Compare-DSPlaces (& $with 'engine/heartbeat/Invoke-SIHeartbeat.ps1' { param($t) $t + "`nif (`$false) { `$null = Invoke-SIArm -Method POST -Path (`$base + '/caj-si-image-check/start') }" }) $Places).Bad).Count | Should -BeGreaterThan 0
        foreach ($p in @($Places | Where-Object { $_.Kind -eq 'fallback' })) {
            $m = Compare-DSPlaces (& $with $p.File { param($t) $t.Replace($p.Guard, '# gone') }) $Places
            @($m.Bad | Where-Object { $_ -match 'its guard is gone' }).Count | Should -BeGreaterThan 0 -Because "$($p.File) $($p.Guard)"
        }
        @((Compare-DSPlaces $script:Files @($Places + @(@{ File = $flow; Match = 'no such line'; Kind = 'own' }))).Bad) | Should -Contain "row without a place: $flow no such line"
    }
    It 'every direct START of another identity''s job is written into the run''s record first (a person''s Run now has no database and is said so)' -ForEach @(@{ Places = $script:Places }) {
        $bad = [System.Collections.Generic.List[string]]::new(); $seen = 0
        foreach ($p in @($Places | Where-Object { $_.Kind -eq 'fallback' -and $_.File -ne 'engine/job-requests/Invoke-SIJobRequests.ps1' })) {
            $h = @(Find-DSPlaces (@($script:Files | Where-Object Rel -eq $p.File)[0].Text) | Where-Object { $_.Text -match $p.Match })[0]
            if ($h.Text -match '/stop/|Get-SIExecutionStopPath') { continue }   # a stop starts nothing
            $seen++
            $last = (@($h.Before -split "`n") | Select-Object -Last 6) -join "`n"
            if ($last -notmatch 'Add-SIDirectStartMark|\$this\.WakeNote') { $bad.Add("$($p.File):$($h.Line) $($h.Text.Trim())") }
        }
        $seen | Should -Be 8; @($bad) -join "`n" | Should -Be ''
    }
    It 'a comment is not a place' { @(Find-DSPlaces "# & `$armSeams.Arm 'POST' 'x/caj-si-updater/start'").Count | Should -Be 0 }
    It 'the functions the list gives to the updater are called by no engine file' -ForEach @(@{ Places = $script:Places }) {
        $names = @($Places | Where-Object { $_.ContainsKey('In') -and $_.In } | ForEach-Object { $_.In }); $names.Count | Should -Be 5
        $callers = @(foreach ($f in $script:Files) {
            if (-not @($names | Where-Object { $f.Text.Contains($_) }).Count) { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($f.Text, [ref]$null, [ref]$null)
            foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) { if ($names -contains $cmd.GetCommandName()) { '{0}:{1} {2}' -f $f.Rel, $cmd.Extent.StartLineNumber, $cmd.GetCommandName() } }
        })
        $callers | Should -BeNullOrEmpty -Because 'these functions are the update''s'
    }
}

Describe 'who makes each start (the table the per-install report uses)' {
    It 'every queue start has an owner; the targets the engine asks for by itself are exactly the ones the table gives to SecurityInsight' {
        $c = Get-SIEngineJobScopeContract
        @($c.StartedBy.Keys | Sort-Object) | Should -Be @($c.QueueStart | Sort-Object)
        # every request: Send-SIWakeRequest -Target <t> / $siWakeSend '<t>' / WakeSend $wk (the pipeline's step) -- by file
        $bySelf = [System.Collections.Generic.SortedSet[string]]::new(); $open = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $script:Files) {
            if ($f.Rel -eq 'engine/_shared/SI-WakeSend.ps1') { continue }   # the sender itself
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($f.Text, [ref]$null, [ref]$null)
            foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $t = $cmd.Extent.Text; $arg = $null
                if ($cmd.GetCommandName() -eq 'Send-SIWakeRequest') { $arg = if ($t -match '-Target\s+(\S+)') { $Matches[1] } else { '?' } }
                elseif ($t -match '^& \$siWakeSend\s+(\S+)') { $arg = $Matches[1] }
                if (-not $arg) { continue }
                if ($arg -match "^'([a-z-]+)'$") { [void]$bySelf.Add($Matches[1]) } else { $open.Add(('{0} {1}' -f $f.Rel, $arg)) }
            }
        }
        # a target that is not written out: the person's request job; the runner's own two blocks (their callers name the target, or it is
        # the pipeline's step)
        @($open | Sort-Object -Unique) | Should -Be @('engine/flow/Invoke-SIJobFlowRun.ps1 $Target', 'engine/flow/Invoke-SIJobFlowRun.ps1 $WTarget', 'engine/job-requests/Invoke-SIJobRequests.ps1 $tgt')
        # the pipeline's steps: the one of the five that can be a step is asset tagging
        $steps = @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\job-flow.locked.json')) | ConvertFrom-Json).jobs | Where-Object { -not ($_.PSObject.Properties['neverInFlow'] -and $_.neverInFlow) } | ForEach-Object key)
        $steps.Count | Should -BeGreaterThan 5
        foreach ($n in $c.QueueStart) { $k = $n -replace '^caj-si-', ''; if ($steps -contains $k) { [void]$bySelf.Add($k) } }
        $si = @($c.StartedBy.Keys | Where-Object { $c.StartedBy[$_] -eq 'si' } | ForEach-Object { $_ -replace '^caj-si-', '' } | Sort-Object)
        @($bySelf) | Should -Be $si -Because 'a start SecurityInsight makes by itself is never called a person''s'
        @($c.StartedBy.Keys | Where-Object { $c.StartedBy[$_] -eq 'person' }) | Should -Be @('caj-si-image-check', 'caj-si-dbinit')
    }
}
