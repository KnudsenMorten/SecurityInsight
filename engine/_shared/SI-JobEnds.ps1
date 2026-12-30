#Requires -Version 5.1
<#
    How this installation's own jobs ENDED: the heartbeat's optional field JobEnds (framework JOB-ENDS-1). A job cannot report
    its own crash, so the heartbeat job reads the ends of the others: Azure's own list of each job's runs. A bad run followed
    by a good one is still counted (bad24h), so it is seen too.

    One item per job, at most JobEndsMax, EXACTLY these keys (Test-SIHeartbeatField 'JobEnds'):
      job                the job's fixed name (the key of config/job-flow.locked.json or JobEndsMoreKeys, never a name somebody chose)
      runs24h, bad24h    the runs that ended in the last 24 hours, and the bad ones; null when the 24 hours are not fully known
      badInARow          the bad runs since the last good one, newest first
      lastBadUtc, lastGoodUtc   when the newest bad / good run ended; null = none in what Azure still lists
      lastBadReason      oom | time-limit | image | failed | unknown (null when there is no bad run)
      memoryPeakPercent  the highest memory of a run as a whole percent of what the job has; null = not read
      runsPerDay         how often its own timer starts it; 0 = less than once a day, null = it has no timer
      readUtc            when this was read

    GOOD = Succeeded. BAD = Failed / Degraded, or ended without success at its run limit or for memory. A run a person or an
    update stopped is NEITHER, and so is one still going. A job whose newest runs cannot be read is LEFT OUT, never sent as good.
    A run that was killed for memory is said only when Azure says so about that run: an exit code 137 alone is not that.

    Everything here is PURE but Read-SIHeartbeatJobExecutions and Get-SIHeartbeatJobEndsLive, which read through the scriptblocks
    they are given. Loaded by SI-HeartbeatFields.ps1, whose helpers and contract it uses. PS 5.1 and 7.
#>

function Select-SIHeartbeatJobEndJobs {
    <#
        PURE. The jobs of THIS product among -ArmJobs (ConvertFrom-SIHeartbeatArmJob) -> @{ Job; Arm } each, by name. A job is
        ours when it is named caj-si-<key> and the key is one of the job map's (-MapKeys) or of JobEndsMoreKeys. A Risk Analysis
        job of its own (caj-si-ra-<name>) carries a name somebody chose in the settings: it goes as risk-analysis-extra-<n>,
        numbered by name. Anything else in the resource group -- another product's, or one this list does not know -- is left out.
    #>
    param([object[]]$ArmJobs = @(), [string[]]$MapKeys = @())
    $c = $script:SIHeartbeatFields
    $known = @(@($MapKeys) + @($c.JobEndsMoreKeys))
    $out = New-Object System.Collections.Generic.List[object]
    $n = 0
    foreach ($a in @(@($ArmJobs) | Where-Object { $_ -and "$($_.Name)" -cmatch '^caj-si-[a-z0-9-]+$' } | Sort-Object -Property Name -Unique)) {
        $key = ([string]$a.Name).Substring(7)
        if ($known -ccontains $key) { $out.Add([pscustomobject]@{ Job = $key; Arm = $a }) }
        elseif ($key -cmatch '^ra-[a-z0-9-]+$') { $n++; $out.Add([pscustomobject]@{ Job = ('risk-analysis-extra-{0}' -f $n); Arm = $a }) }
    }
    $out.ToArray()
}

function Get-SIHeartbeatJobEndReasonOfText {
    <# PURE. What Azure's own words about a run say: oom | time-limit | image, '' when they say none of these. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not "$Text") { return '' }
    if ($Text -match '(?i)OOMKilled|out of memory') { return 'oom' }
    if ($Text -match '(?i)DeadlineExceeded|longer than specified deadline') { return 'time-limit' }
    if ($Text -match '(?i)ImagePull|ErrImage|InvalidImageName|ImageInspectError|failed to pull image|manifest unknown') { return 'image' }
    ''
}

function ConvertFrom-SIHeartbeatJobExecution {
    <#
        PURE. One run (ARM: name, properties.status / startTime / endTime / detailedStatus) -> @{ Name; Start; End; State; Reason }.
        State: good | bad | stopped (a person or an update ended it) | running | unknown (it ended, and Azure does not say how).
        Reason (a bad run): what the run itself tells, '' when it does not. $null for a run without a start time.
    #>
    param($Execution, $LimitSeconds)
    if ($null -eq $Execution) { return $null }
    $p = if ($Execution.PSObject.Properties['properties'] -and $Execution.properties) { $Execution.properties } else { $Execution }
    $of = { param($o, $n) if ($null -ne $o -and $o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $start = ConvertTo-SIHeartbeatTime (& $of $p 'startTime')
    if ($null -eq $start) { return $null }
    $end = ConvertTo-SIHeartbeatTime (& $of $p 'endTime')
    # what Azure says about each container of the run
    $said = New-Object System.Collections.Generic.List[string]
    foreach ($r in @(& $of (& $of $p 'detailedStatus') 'replicas')) {
        foreach ($k in @(& $of $r 'containers')) { foreach ($n in 'status', 'additionalInformation') { $t = [string](& $of $k $n); if ($t) { $said.Add($t) } } }
    }
    $reason = Get-SIHeartbeatJobEndReasonOfText ($said -join ' ')
    $limit = 0; $l = ConvertTo-SIHeartbeatInt $LimitSeconds; if ($null -ne $l) { $limit = [int]$l }
    $atLimit = [bool](Test-SIJobFlowExecutionAtLimit -Execution $Execution -LimitSeconds $limit)
    $state = switch -Regex ([string](& $of $p 'status')) {
        '^(?i)succeeded$' { 'good'; break }
        '^(?i)(failed|degraded)$' { 'bad'; break }
        '^(?i)(stopped|cancelled|canceled)$' { $(if ($atLimit -or $reason -eq 'oom') { 'bad' } else { 'stopped' }); break }
        '^(?i)(running|processing|starting|pending)$' { 'running'; break }
        default { $(if ($null -ne $end) { 'unknown' } else { 'running' }) }
    }
    if ($state -ne 'bad') { $reason = '' }
    elseif ($reason -ne 'oom' -and $atLimit) { $reason = 'time-limit' }
    [pscustomobject]@{ Name = [string](& $of $Execution 'name'); Start = $start; End = $end; State = [string]$state; Reason = $reason }
}

function Test-SIHeartbeatJobRunsNewestFirst {
    <# PURE. Are the runs, as Azure listed them, newest first? Only then does a list that was cut off still hold the newest. #>
    param([object[]]$Executions = @())
    $prev = $null
    foreach ($e in @($Executions)) {
        $x = ConvertFrom-SIHeartbeatJobExecution -Execution $e
        if ($null -eq $x) { continue }
        if ($null -ne $prev -and $x.Start -gt $prev) { return $false }
        $prev = $x.Start
    }
    $true
}

function Get-SIHeartbeatJobEnd {
    <#
        PURE. The ends of ONE job from the runs read (-Executions, ARM's order; -CutOff: there were more than were read) at
        -NowUtc: @{ Runs24h; Bad24h; BadInARow; LastBad; LastGood } -- LastBad the run itself (ConvertFrom-SIHeartbeatJobExecution).
        $null = the job is left out: its newest runs are not known (cut off and not newest first, or the newest ended run has no
        known result), or no run of it ended at all. A run without a known result further back ends the count of bad ones in a row.
        The last 24 hours are known only when a run that started before them was read too; else both counts are $null, never 0.
    #>
    param([object[]]$Executions = @(), [bool]$CutOff, $LimitSeconds, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($CutOff -and -not (Test-SIHeartbeatJobRunsNewestFirst -Executions $Executions)) { return $null }
    $now = $NowUtc.ToUniversalTime(); $from = $now.AddHours(-24)
    $runs = @(@($Executions) | ForEach-Object { ConvertFrom-SIHeartbeatJobExecution -Execution $_ -LimitSeconds $LimitSeconds } | Where-Object { $_ } | Sort-Object -Property Start -Descending)
    $ended = @($runs | Where-Object { $_.State -ne 'running' })
    $lastBad = $null; $lastGood = $null; $inARow = 0; $counting = $true
    foreach ($r in $ended) {
        if ($r.State -eq 'unknown') { if ($null -eq $lastGood) { if ($null -eq $lastBad) { return $null }; $counting = $false } }
        elseif ($r.State -eq 'good') { if ($null -eq $lastGood) { $lastGood = $r } }
        elseif ($r.State -eq 'bad') { if ($null -eq $lastBad) { $lastBad = $r }; if ($null -eq $lastGood -and $counting) { $inARow++ } }
        if ($null -ne $lastGood -and $null -ne $lastBad) { break }
    }
    if ($null -eq $lastBad -and $null -eq $lastGood) { return $null }
    $runs24 = $null; $bad24 = $null
    if (@($runs | Where-Object { $_.Start -le $from }).Count) {
        $day = @($ended | Where-Object { $t = $(if ($null -ne $_.End) { $_.End } else { $_.Start }); $t -gt $from -and $t -le $now })
        $runs24 = [long]$day.Count
        # a run whose result is not known makes the number of bad ones unknown too
        if (-not @($day | Where-Object { $_.State -eq 'unknown' }).Count) { $bad24 = [long]@($day | Where-Object { $_.State -eq 'bad' }).Count }
    }
    [pscustomobject]@{ Runs24h = $runs24; Bad24h = $bad24; BadInARow = [long]$inARow; LastBad = $lastBad; LastGood = $lastGood }
}

function Get-SIHeartbeatJobEndEventsKql {
    <#
        PURE. The ONE Log Analytics query that asks Azure why the runs -Executions ended: per run what its events say (Oom,
        Deadline, Image, Started) and how many there are. $null when no name is a run's name (nothing else goes into the query).
    #>
    param([string[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    $names = @(@($Executions) | Where-Object { "$_" -cmatch '^caj-si-[a-z0-9-]{1,80}$' } | Sort-Object -Unique | Select-Object -First $c.JobEndsMax)
    if (-not $names.Count) { return $null }
    $f = { param([datetime]$d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    # a container's event carries the replica ('<run>-<suffix>'), a job's event names the run in its text
    ("{0} | where TimeGenerated between (datetime({1}) .. datetime({2})) | where ReplicaName startswith 'caj-si-' or Log has 'Job Execution' " -f $c.WebAppLogTable, (& $f $NowUtc.AddDays(-[int]$c.JobEndsReasonDays)), (& $f $NowUtc)) +
    "| extend Ex = iff(isnotempty(ReplicaName), extract('^(.+)-[a-z0-9]+$', 1, ReplicaName), extract('Job Execution .([a-z0-9-]+).', 1, Log)) " +
    ("| where Ex in ({0}) " -f ((@($names | ForEach-Object { "'$_'" })) -join ', ')) +
    "| summarize N = count(), Oom = countif(Reason has 'OOMKilled' or Log has 'OOMKilled' or Log contains 'out of memory'), " +
    "Deadline = countif(Reason == 'DeadlineExceeded' or Log has 'DeadlineExceeded'), " +
    "Image = countif(Reason has_any ('ErrImagePull', 'ImagePullBackOff', 'InvalidImageName', 'ImageInspectError', 'ImagePullFailure') or Log contains 'failed to pull image' or Log has_any ('ErrImagePull', 'ImagePullBackOff', 'InvalidImageName')), " +
    "Started = countif(Reason == 'ContainerStarted') by Ex"
}

function Resolve-SIHeartbeatJobEndReason {
    <#
        PURE. The reason of a bad run (-Run): what the run itself told, else what its events say (-Events: the row of
        Get-SIHeartbeatJobEndEventsKql). 'failed' = its events were read and name none of the others. 'unknown' = no event of it
        was read, or it ended so short a time ago that they can still be on their way (Log Analytics delivers late).
    #>
    param([Parameter(Mandatory)]$Run, $Events, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($Run.Reason) { return [string]$Run.Reason }
    if ($null -eq $Events) { return 'unknown' }
    $n = { param($k) $v = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $Events $k); if ($null -eq $v) { 0 } else { $v } }
    if ((& $n 'Oom') -gt 0) { return 'oom' }
    if ((& $n 'Deadline') -gt 0) { return 'time-limit' }
    # an image that was fetched at a second try, and started, is not why the run ended
    if ((& $n 'Image') -gt 0 -and (& $n 'Started') -eq 0) { return 'image' }
    if ((& $n 'N') -le 0) { return 'unknown' }
    $end = $(if ($null -ne $Run.End) { $Run.End } else { $Run.Start })
    if (($NowUtc.ToUniversalTime() - $end).TotalMinutes -lt [int]$script:SIHeartbeatFields.JobEndsEventsLagMinutes) { return 'unknown' }
    'failed'
}

function Get-SIHeartbeatJobMemoryWindow {
    <# PURE. The last whole JobEndsMemoryHours of the day (00-04, 04-08 ... UTC) before -NowUtc: @{ From; To; Text } (Text = the
       timespan as Azure Monitor takes it). A fixed window, so the same numbers are read until the next one is whole. #>
    param([Parameter(Mandatory)][datetime]$NowUtc)
    $h = [int]$script:SIHeartbeatFields.JobEndsMemoryHours
    $u = $NowUtc.ToUniversalTime()
    $to = [datetime]::SpecifyKind($u.Date.AddHours([Math]::Floor($u.Hour / $h) * $h), 'Utc'); $from = $to.AddHours(-$h)
    [pscustomobject]@{ From = $from; To = $to; Text = ('{0}/{1}' -f (ConvertTo-SIHeartbeatUtc $from), (ConvertTo-SIHeartbeatUtc $to)) }
}

function Test-SIHeartbeatJobRanIn {
    <# PURE. Did one of the runs go on at some time between -From and -To? #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$From, [Parameter(Mandatory)][datetime]$To)
    foreach ($e in @($Executions)) {
        $x = ConvertFrom-SIHeartbeatJobExecution -Execution $e
        if ($null -eq $x -or $x.Start -ge $To) { continue }
        if ($(if ($null -ne $x.End) { $x.End } elseif ($x.State -eq 'running') { $To } else { $x.Start }) -gt $From) { return $true }
    }
    $false
}

function Get-SIHeartbeatJobMemoryPercent {
    <# PURE. The highest value of Azure Monitor's answer (bytes) as a whole percent of -MemoryGi, at most 100; $null = no value. #>
    param($Answer, $MemoryGi)
    $gi = ConvertTo-SIHeartbeatNumber $MemoryGi
    if ($null -eq $gi -or $gi -le 0 -or $null -eq $Answer) { return $null }
    $top = $null
    foreach ($v in @($Answer.value)) { foreach ($t in @($v.timeseries)) { foreach ($d in @($t.data)) {
        if ($null -eq $d -or -not $d.PSObject.Properties['maximum']) { continue }
        $m = ConvertTo-SIHeartbeatNumber $d.maximum
        if ($null -ne $m -and ($null -eq $top -or $m -gt $top)) { $top = $m }
    } } }
    if ($null -eq $top) { return $null }
    [long][Math]::Min(100, [Math]::Round(100.0 * $top / ($gi * 1GB), [MidpointRounding]::AwayFromZero))
}

function ConvertTo-SIHeartbeatJobEnds {
    <#
        PURE. The field: one item per job of -Jobs (Select-SIHeartbeatJobEndJobs) with an entry in -Ends (job -> Get-SIHeartbeatJobEnd).
        -Reasons (job -> reason) and -Memory (job -> percent) as read; a job that is in neither has unknown / null. More than
        JobEndsMax: the ones that end worst stay (most bad in a row, most bad in 24 hours, newest bad), then by name.
    #>
    param([object[]]$Jobs = @(), [System.Collections.IDictionary]$Ends = @{}, [System.Collections.IDictionary]$Reasons = @{},
          [System.Collections.IDictionary]$Memory = @{}, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    $when = { param($run) if ($null -eq $run) { $null } elseif ($null -ne $run.End) { ConvertTo-SIHeartbeatUtc $run.End } else { ConvertTo-SIHeartbeatUtc $run.Start } }
    $items = @(foreach ($j in @($Jobs)) {
        $e = $(if ($Ends.Contains([string]$j.Job)) { $Ends[[string]$j.Job] } else { $null })
        if ($null -eq $e) { continue }
        New-SIHeartbeatOrdered -Names $c.Fields.JobEnds -Values @{
            job = [string]$j.Job; runs24h = $e.Runs24h; bad24h = $e.Bad24h; badInARow = [long]$e.BadInARow
            lastBadUtc = (& $when $e.LastBad); lastGoodUtc = (& $when $e.LastGood)
            lastBadReason = $(if ($null -eq $e.LastBad) { $null } elseif ($Reasons.Contains([string]$j.Job)) { [string]$Reasons[[string]$j.Job] } else { 'unknown' })
            memoryPeakPercent = $(if ($Memory.Contains([string]$j.Job)) { $Memory[[string]$j.Job] } else { $null })
            runsPerDay = $(if ([string]$j.Arm.Trigger -eq 'Schedule') { Get-SIHeartbeatCronRunsPerDay -Cron ([string]$j.Arm.Cron) } else { $null })
            readUtc = (ConvertTo-SIHeartbeatUtc $NowUtc) }
    })
    if ($items.Count -gt $c.JobEndsMax) {
        $items = @($items | Sort-Object -Property @{ Expression = { $_.badInARow }; Descending = $true }, @{ Expression = { [long]$_.bad24h }; Descending = $true },
                       @{ Expression = { [string]$_.lastBadUtc }; Descending = $true }, @{ Expression = { $_.job } } | Select-Object -First $c.JobEndsMax)
    }
    # unrolled: callers take @( ... )
    @($items | Sort-Object -Property job)
}

function Test-SIHeartbeatReadThrottled {
    <# PURE. Does this error say Azure wants fewer calls (429)? #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    [bool]("$Message" -match '(?i)\b429\b|TooManyRequests|too many requests')
}

function Read-SIHeartbeatJobExecutions {
    <#
        The runs of ONE job through -Arm { param($Path) }, page by page, at most -Pages: @{ Executions; CutOff }. Stops early when
        the pages read tell all that is asked: newest first, a run from before the last 24 hours and a good one among them.
        Throws when a page is not answered (the job is then left out).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][datetime]$NowUtc, [int]$Pages = 3)
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Path; $i = 0; $from = $NowUtc.ToUniversalTime().AddHours(-24)
    while ($next -and $i -lt $Pages) {
        $i++
        $page = & $Arm $next
        if ($null -eq $page -or -not $page.PSObject.Properties['value']) { throw 'no answer' }
        foreach ($v in @($page.value)) { if ($null -ne $v) { $items.Add($v) } }
        $next = if ($page.PSObject.Properties['nextLink']) { [string]$page.nextLink } else { '' }
        if ($next) {
            $x = @($items | ForEach-Object { ConvertFrom-SIHeartbeatJobExecution -Execution $_ } | Where-Object { $_ })
            if (@($x | Where-Object { $_.Start -le $from }).Count -and @($x | Where-Object { $_.State -eq 'good' }).Count -and (Test-SIHeartbeatJobRunsNewestFirst -Executions $items.ToArray())) { break }
        }
    }
    [pscustomobject]@{ Executions = $items.ToArray(); CutOff = [bool]$next }
}

function Get-SIHeartbeatJobEndsLive {
    <#
        The field from Azure, for -ArmJobs (the ONE job list the tick has read). -Arm { param($Path) } reads one address, once;
        -Query { param($Kql) } the system log ($null = not read: a reason the runs do not tell is then 'unknown').
        Few calls: one list of runs per job, the memory of the jobs that ran in the last whole window, one query for the reasons
        that are not told. At the first 429, or after -BudgetSec, nothing more is asked this time and what is not read is left
        out; -Clock / the start of the list moves each half hour, so it is not always the same jobs. A read that fails costs that
        job only. Returns @{ Items; NotRead (how many jobs were left out because a read did not succeed); Throttled }.
    #>
    param([object[]]$ArmJobs = @(), [string[]]$MapKeys = @(), [Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)][scriptblock]$Arm,
          [scriptblock]$Query, [Parameter(Mandatory)][datetime]$NowUtc, [int]$BudgetSec = $script:SIHeartbeatFields.JobEndsBudgetSec)
    $c = $script:SIHeartbeatFields
    $jobs = @(Select-SIHeartbeatJobEndJobs -ArmJobs $ArmJobs -MapKeys $MapKeys)
    $ends = @{}; $reasons = @{}; $memory = @{}; $read = @{}; $notRead = 0; $throttled = $false
    if (-not $jobs.Count) { return [pscustomobject]@{ Items = @(); NotRead = 0; Throttled = $false } }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $first = [int]([long][Math]::Floor($NowUtc.ToUniversalTime().Ticks / [TimeSpan]::FromMinutes(30).Ticks) % $jobs.Count)
    for ($i = 0; $i -lt $jobs.Count; $i++) {
        $j = $jobs[($first + $i) % $jobs.Count]
        if ($throttled -or $clock.Elapsed.TotalSeconds -ge $BudgetSec) { $notRead++; continue }
        try {
            $x = Read-SIHeartbeatJobExecutions -Arm $Arm -Path ('{0}/{1}/executions?api-version={2}' -f $Base, $j.Arm.Name, $c.ArmJobsApi) -NowUtc $NowUtc -Pages $c.ExecutionPages
            $read[$j.Job] = $x
            $e = Get-SIHeartbeatJobEnd -Executions $x.Executions -CutOff $x.CutOff -LimitSeconds $j.Arm.ReplicaTimeoutSec -NowUtc $NowUtc
            if ($null -ne $e) { $ends[$j.Job] = $e }
        } catch { $notRead++; if (Test-SIHeartbeatReadThrottled $_.Exception.Message) { $throttled = $true } }
    }
    # why the newest bad runs ended: the run itself first, then ONE query for the ones that do not say it
    $rows = @{}
    $ask = @($ends.Keys | Where-Object { $b = $ends[$_].LastBad; $b -and -not $b.Reason -and $b.Start -ge $NowUtc.ToUniversalTime().AddDays(-[int]$c.JobEndsReasonDays) } | ForEach-Object { [string]$ends[$_].LastBad.Name })
    if ($Query -and $ask.Count) {
        try { $kql = Get-SIHeartbeatJobEndEventsKql -Executions $ask -NowUtc $NowUtc; if ($kql) { foreach ($r in @(& $Query $kql)) { if ($null -ne $r) { $rows[[string](Get-SIHeartbeatRowValue $r 'Ex')] = $r } } } } catch { $rows = @{} }
    }
    foreach ($k in @($ends.Keys)) { $b = $ends[$k].LastBad; if ($b) { $reasons[$k] = Resolve-SIHeartbeatJobEndReason -Run $b -Events $rows[[string]$b.Name] -NowUtc $NowUtc } }
    # the memory of the last whole window, of the jobs that ran in it
    $w = Get-SIHeartbeatJobMemoryWindow -NowUtc $NowUtc
    foreach ($j in $jobs) {
        if ($throttled -or $clock.Elapsed.TotalSeconds -ge $BudgetSec) { break }
        if (-not $ends.ContainsKey($j.Job) -or $null -eq $j.Arm.MemoryGi -or -not (Test-SIHeartbeatJobRanIn -Executions $read[$j.Job].Executions -From $w.From -To $w.To)) { continue }
        try {
            $a = & $Arm ('{0}/{1}/providers/Microsoft.Insights/metrics?api-version={2}&metricnames=UsageBytes&aggregation=Maximum&interval=PT15M&timespan={3}' -f $Base, $j.Arm.Name, $c.ArmMetricsApi, [uri]::EscapeDataString($w.Text))
            $m = Get-SIHeartbeatJobMemoryPercent -Answer $a -MemoryGi $j.Arm.MemoryGi
            if ($null -ne $m) { $memory[$j.Job] = $m }
        } catch { if (Test-SIHeartbeatReadThrottled $_.Exception.Message) { $throttled = $true } }
    }
    [pscustomobject]@{ Items = @(ConvertTo-SIHeartbeatJobEnds -Jobs $jobs -Ends $ends -Reasons $reasons -Memory $memory -NowUtc $NowUtc); NotRead = $notRead; Throttled = $throttled }
}
