#Requires -Version 5.1
<#
    SecurityInsight -- WHAT THE QUEUE STARTS HAVE SHOWN AT THIS INSTALL (framework RIGHTS-1 7b). READ ONLY, written to the updater's
    log on every run (lines that begin with WAKE-REPORT), for Invardia: is each of the five queue starts proven here, has the
    receiver handled a real request here, and did the last normal full run end without a direct start of another identity's job.

    THE EVIDENCE:
      * THE RECEIVER'S MARKS (container\updater\_shared\SI-UpdaterWake.ps1 writes them on its own job caj-si-updater-wake, as tags): for
        a start it made for a request AND read back -- si-wake-started-<target> = '<execution suffix>@<yyMMddHHmm>,...' (newest
        first, at most 8); for a request it could not start -- si-wake-failed-<target> = '<yyMMddHHmm>'. A run started by a
        schedule, by the updater or by hand in Azure is never marked.
      * the updater's read-back of this run (cfg.UpdaterWakeState 'UpdaterWakeRights'.ready) and the switch;
      * the receiver job's own queue rules;
      * WHO MAKES EACH START: SI-EngineJobScope.ps1 StartedBy (SIv3-EngineDirectStarts checks it against the code);
      * the last normal full run (cfg.FlowRun), its own record of the direct starts SecurityInsight made in it, and the executions of
        the five jobs in it. A person's own Run now is made by the request job, which has no database: it is in Azure's list only.

    ONE OF THREE ANSWERS PER START: worked | ready, not used here | not proven (with the reason). What cannot be read is never a yes.
    SecurityInsight does not read Azure's activity log: where an answer needs it, the line says so.
    Seams: -Arm { param([string]$Method, [string]$Path, $Body) } ($null for a GET that is 404; throws otherwise), -Sql
    { param($Query, $Params, $Mode) }. PS 5.1 and 7. NEVER throws.
#>

if (-not (Get-Command -Name Get-SIEngineJobScopeContract -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-EngineJobScope.ps1')) }

$script:SIWakeReport = [ordered]@{
    Receiver   = 'caj-si-updater-wake'
    Requests   = 'caj-si-job-requests'
    StartedTag = 'si-wake-started-'
    FailedTag  = 'si-wake-failed-'
    Keep       = 8            # marks kept per start (a tag value holds 256 characters)
    JobsApi    = '2025-07-01'
    TagsApi    = '2021-04-01'
    OnTag      = 'si-wake-queue'
    FreshHours = 2            # the read-back must be this run's
    FailHours  = 26           # a failed start is reported by the next daily update, once or twice, not for ever
    History    = 100          # Azure keeps at most this many ended executions of a job: a list this long may be cut (the run's own record answers then)
}

function Get-SIWakeReportContract { $script:SIWakeReport }

function Get-SIWakeReportProp {
    <# PURE. A nested value of an object or hashtable; $null when a step is missing. #>
    param($Object, [string[]]$Path)
    $o = $Object
    foreach ($p in $Path) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { $o = $o[$p] } elseif ($o.PSObject.Properties[$p]) { $o = $o.$p } else { return $null }
    }
    $o
}

function ConvertTo-SIWakeReportUtc {
    <# PURE. A time as ARM or the database returns it -> UTC; $null when there is none. #>
    param($Value)
    if ($Value -is [datetime]) { if ($Value.Kind -eq 'Unspecified') { return [datetime]::SpecifyKind($Value, 'Utc') }; return $Value.ToUniversalTime() }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal), [ref]$d)) { return $d }
    $null
}

function ConvertFrom-SIWakeMark {
    <# PURE. A started mark -> @(@{ Suffix; Utc }), newest first; an entry that is not one is left out. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    foreach ($e in @("$Value" -split ',')) {
        if ($e.Trim() -cmatch '^(?<s>[a-z0-9]{1,16})@(?<t>[0-9]{10})$') {
            $s = $Matches['s']; $d = [datetime]::MinValue
            if ([datetime]::TryParseExact($Matches['t'], 'yyMMddHHmm', [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal), [ref]$d)) { [pscustomobject]@{ Suffix = $s; Utc = $d } }
        }
    }
}

function Add-SIWakeMark {
    <# PURE. The started mark with execution -Execution of job -Job at -Utc put first (at most Keep entries). #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Execution, [Parameter(Mandatory)][datetime]$Utc)
    $sfx = if ($Execution.StartsWith($Job + '-', [StringComparison]::Ordinal)) { $Execution.Substring($Job.Length + 1) } else { '' }
    if ($sfx -cnotmatch '^[a-z0-9]{1,16}$') { return "$Value" }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $all = @([pscustomobject]@{ Suffix = $sfx; Utc = $Utc.ToUniversalTime() }) + @(ConvertFrom-SIWakeMark -Value $Value | Where-Object { $_.Suffix -cne $sfx })
    (@($all | Select-Object -First $script:SIWakeReport.Keep) | ForEach-Object { '{0}@{1}' -f $_.Suffix, $_.Utc.ToString('yyMMddHHmm', $inv) }) -join ','
}

function Save-SIWakeMarks {
    <#
        THE RECEIVER'S MARKS on its own job: a MERGE of tags only (no other tag, nothing of the job changes). -Marks:
        @(@{ Target; Job; Execution; Started (the run was read back) }). Returns $true when written. A failure is the caller's line.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobId, [Parameter(Mandatory)][object[]]$Marks, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIWakeReport
    $cur = & $Arm 'GET' ('{0}?api-version={1}' -f $JobId, $c.JobsApi) $null
    if (-not $cur) { throw ('{0} could not be read' -f $c.Receiver) }
    $set = [ordered]@{}
    foreach ($m in $Marks) {
        if ($m.Started) {
            $n = $c.StartedTag + $m.Target
            $set[$n] = Add-SIWakeMark -Value $(if ($set.Contains($n)) { $set[$n] } else { [string](Get-SIWakeReportProp $cur @('tags', $n)) }) -Job $m.Job -Execution $m.Execution -Utc $NowUtc
        } else { $set[$c.FailedTag + $m.Target] = $NowUtc.ToUniversalTime().ToString('yyMMddHHmm', [Globalization.CultureInfo]::InvariantCulture) }
    }
    $null = & $Arm 'PATCH' ('{0}/providers/Microsoft.Resources/tags/default?api-version={1}' -f $JobId, $c.TagsApi) ([ordered]@{ operation = 'Merge'; properties = [ordered]@{ tags = $set } })
    $true
}

function Test-SIWakeReportCron {
    <# PURE. Did 5-field cron -Cron (UTC) fire at the minute of -StartUtc or in the two minutes before it? A field this cannot
       read = $false (never guessed). #>
    param([AllowEmptyString()][string]$Cron, [Parameter(Mandatory)][datetime]$StartUtc)
    $f = @("$Cron".Trim() -split '\s+'); if ($f.Count -ne 5) { return $false }
    $hit = {
        param([string]$field, [int]$v, [int]$min, [int]$max)
        foreach ($p in $field -split ',') {
            if ($p -notmatch '^(\*|\d{1,2}(-\d{1,2})?)(/(\d{1,2}))?$') { return $false }
            $range = $Matches[1]; $step = if ($Matches[4]) { [int]$Matches[4] } else { 1 }; if ($step -lt 1) { return $false }
            $hasStep = [bool]$Matches[3]
            if ($range -eq '*') { $a = $min; $b = $max } elseif ($range -match '^(\d+)-(\d+)$') { $a = [int]$Matches[1]; $b = [int]$Matches[2] } else { $a = [int]$range; $b = if ($hasStep) { $max } else { $a } }
            if ($v -ge $a -and $v -le $b -and (($v - $a) % $step) -eq 0) { return $true }
        }
        $false
    }
    foreach ($back in 0, 1, 2) {
        $t = $StartUtc.ToUniversalTime().AddMinutes(-$back)
        $dow = [int]$t.DayOfWeek
        $dom = & $hit $f[2] $t.Day 1 31; $dw = (& $hit $f[4] $dow 0 7) -or ($dow -eq 0 -and (& $hit $f[4] 7 0 7))
        $day = if ($f[2] -ne '*' -and $f[4] -ne '*') { $dom -or $dw } else { $dom -and $dw }
        if ((& $hit $f[0] $t.Minute 0 59) -and (& $hit $f[1] $t.Hour 0 23) -and (& $hit $f[3] $t.Month 1 12) -and $day) { return $true }
    }
    $false
}

function Get-SIWakeReportRunSql {
    <# PURE. READ ONLY: the last NORMAL full run: started by the pipeline's own schedule, the whole pipeline, ended well; and
       whether asset tagging was one of its steps. #>
    $run = { param($ds) "SELECT TOP (1) r.FlowRunId, r.StartedUtc, r.EndedUtc, $ds AS DirectStarts, (SELECT COUNT(*) FROM cfg.FlowStepRun s WHERE s.FlowRunId = r.FlowRunId AND s.Job IN (N'asset-tagging', N'caj-si-asset-tagging') AND s.State <> N'Skipped') AS Tagging FROM cfg.FlowRun r WHERE r.State = N'Succeeded' AND r.EndedUtc IS NOT NULL AND r.Trg IN (N'schedule', N'catch-up', N'interval') AND ISNULL(r.Scope, N'pipeline') = N'pipeline' AND ISNULL(r.FromStep, N'') = N'' ORDER BY r.StartedUtc DESC;" }
    # (a database without the column yet: no run was recorded with it -- NULL)
    "IF OBJECT_ID(N'cfg.FlowRun') IS NOT NULL BEGIN IF COL_LENGTH(N'cfg.FlowRun', N'DirectStarts') IS NULL $(& $run 'CAST(NULL AS nvarchar(1000))') ELSE EXEC sp_executesql N'$((& $run 'r.DirectStarts').Replace("'", "''"))'; END"
}

function Get-SIWakeReportRunAnswer {
    <#
        PURE. Did run [-StartUtc, -EndUtc] end with no start of one of the five jobs outside its queue? -Jobs: @(@{ Target; Job;
        Trigger; Cron; Mode (the job's own SI_UPDATER_MODE); Marks (ConvertFrom-SIWakeMark); Executions (ARM); Read ('' = read, else
        why not) }). Every execution of them that started in the run must be explained: marked by the receiver; its own
        schedule; or the updater's own second start (its mode says so). Returns @{ Proven; Why }.
        -DirectStarts: the run's own record (cfg.FlowRun.DirectStarts, SI-WakeSend.ps1 Add-SIDirectStartMark): every start of one of them
        that SecurityInsight asked for itself in the run is in it, also one that then failed. '' = none; $null = the run was not recorded that way. With the record,
        Azure's list (at most 100 runs a job: about a day of a 15-minute job) need not reach back over a run that lasts longer, and
        the receiver's notes (the newest ones only) need not name a start older than the oldest of them: the record answers for both.
    #>
    param([Parameter(Mandatory)][datetime]$StartUtc, [Parameter(Mandatory)][datetime]$EndUtc, [Parameter(Mandatory)][object[]]$Jobs, [AllowNull()]$DirectStarts = $null)
    $bad = [System.Collections.Generic.List[string]]::new()
    $kept = $null -ne $DirectStarts -and $DirectStarts -isnot [DBNull]
    if ($kept) { foreach ($d in @(([string]$DirectStarts) -split ';' | Where-Object { $_.Trim() } | Select-Object -First 3)) { $bad.Add(('the run''s record says that SecurityInsight asked to start a job itself: {0}' -f $d.Trim())) } }
    foreach ($j in $Jobs) {
        if ($j.Read) { $bad.Add(('{0}: {1}' -f $j.Job, $j.Read)); continue }
        $oldest = $null
        foreach ($e in @($j.Executions)) {
            $at = ConvertTo-SIWakeReportUtc (Get-SIWakeReportProp $e @('properties', 'startTime')); $name = [string](Get-SIWakeReportProp $e @('name'))
            if (-not $at) { $bad.Add(('{0}: the start time of {1} is not known' -f $j.Job, $name)); continue }
            if (-not $oldest -or $at -lt $oldest) { $oldest = $at }
            if ($at -lt $StartUtc -or $at -gt $EndUtc) { continue }
            if (@($j.Marks | Where-Object { $name -ceq ('{0}-{1}' -f $j.Job, $_.Suffix) }).Count) { continue }
            $mode = ''
            foreach ($ct in @(Get-SIWakeReportProp $e @('properties', 'template', 'containers'))) { foreach ($v in @(Get-SIWakeReportProp $ct @('env'))) { if ($v -and [string](Get-SIWakeReportProp $v @('name')) -ceq 'SI_UPDATER_MODE') { $mode = [string](Get-SIWakeReportProp $v @('value')) } } }
            if ($j.Target -ceq 'updater' -and $mode -cin 'second-pass', 'post-roll') { continue }
            if ($j.Trigger -eq 'Schedule' -and $mode -ceq [string]$j.Mode -and (Test-SIWakeReportCron -Cron $j.Cron -StartUtc $at)) { continue }
            if ($kept -and @($j.Marks).Count -ge $script:SIWakeReport.Keep -and $at -lt @($j.Marks | ForEach-Object { $_.Utc } | Sort-Object)[0]) { continue }
            $bad.Add(('{0} started at {1:yyyy-MM-ddTHH:mm:ssZ} outside its queue and its schedule ({2})' -f $j.Job, $at, $name))
        }
        if (-not $kept -and @($j.Executions).Count -ge $script:SIWakeReport.History -and $oldest -and $oldest -gt $StartUtc) { $bad.Add(('{0}: Azure''s list of its runs does not reach back to the run''s start' -f $j.Job)) }
    }
    [pscustomobject]@{ Proven = ($bad.Count -eq 0); Why = (@($bad | Select-Object -First 3) -join '; ') }
}

function Get-SIWakeStartAnswer {
    <#
        PURE. One start's answer. -Marks: the receiver's marks of it (newest first). -Ready: '' = the queue, its rights and the
        receiver's rule read back in this run, else why not. -ReceiverProven: the receiver handled a real request here. -StartedBy:
        'person' (only a person in the web app makes it) | 'si' (SecurityInsight makes it by itself). -NotHere: SecurityInsight does not
        make it by itself AT THIS INSTALL (the last normal full run had no such step). Returns @{ Answer; Utc; Why }.
    #>
    param([object[]]$Marks = @(), [AllowEmptyString()][string]$Ready = '', [bool]$ReceiverProven, [Parameter(Mandatory)][ValidateSet('person', 'si')][string]$StartedBy, [bool]$NotHere)
    $m = @($Marks | Where-Object { $_ })
    if ($m.Count) { return [pscustomobject]@{ Answer = 'worked'; Utc = $m[0].Utc; Why = 'a request through the queue started the job, read back' } }
    $np = { param($w) [pscustomobject]@{ Answer = 'not proven'; Utc = $null; Why = $w } }
    if ($Ready) { return (& $np $Ready) }
    if (-not $ReceiverProven) { return (& $np 'the receiver has not handled a real request at this install yet') }
    if ($StartedBy -eq 'person') { return [pscustomobject]@{ Answer = 'ready, not used here'; Utc = $null; Why = 'only a person makes this start' } }
    if ($NotHere) { return [pscustomobject]@{ Answer = 'ready, not used here'; Utc = $null; Why = 'the last normal full run had no such step; no such start by the engine in the last 30 days: to be confirmed by Invardia''s look-back' } }
    & $np 'SecurityInsight makes this start by itself here, and none has gone through the queue yet'
}

function Invoke-SIWakeReport {
    <# THE REPORT (see the header). Returns @{ Lines; Failures (plain texts for the update's run report); Starts; ReceiverProven; Run }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$UpdaterJob = 'caj-si-updater', [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIWakeReport; $lines = [System.Collections.Generic.List[string]]::new(); $fails = [System.Collections.Generic.List[string]]::new(); $starts = [System.Collections.Generic.List[object]]::new()
    $short = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $run = [pscustomobject]@{ Proven = $false; RunId = ''; EndedUtc = $null; Why = 'the report did not run to its end' }; $recvProven = $false
    try {
        $sc = Get-SIEngineJobScopeContract
        $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
        $row = { param($n) [string](@(& $Sql ("SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$n' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;") @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { Get-SIWakeReportProp $_ @('Value') })[0]) }
        # ---- the receiver: its job, its rules, its marks ----
        $recv = $null; $recvWhy = ''
        try { $recv = & $Arm 'GET' ('{0}/{1}?api-version={2}' -f $base, $c.Receiver, $c.JobsApi) $null; if (-not $recv) { $recvWhy = 'the receiver job is not there' } } catch { $recvWhy = ('the receiver job could not be read ({0})' -f (& $short $_)) }
        $rules = @(@(Get-SIWakeReportProp $recv @('properties', 'configuration', 'eventTriggerConfig', 'scale', 'rules')) | ForEach-Object { [string](Get-SIWakeReportProp $_ @('metadata', 'queueName')) } | Where-Object { $_ })
        $on = [string](Get-SIWakeReportProp $recv @('tags', $c.OnTag))
        # ---- the updater's read-back of this run ----
        $ready = @(); $stateWhy = ''
        if (-not $Sql) { $stateWhy = 'the read-back could not be read (no database)' }
        else {
            try {
                $sw = & $row 'UpdaterWakeQueue'; $rt = & $row 'UpdaterWakeRights'; $ro = if ($rt) { $rt | ConvertFrom-Json -ErrorAction Stop } else { $null }
                $ck = ConvertTo-SIWakeReportUtc (Get-SIWakeReportProp $ro @('checkedUtc'))
                if ($sw.Trim() -cnotmatch '^[a-z0-9]{3,24}$' -or -not $on) { $stateWhy = 'the queue start is not on at this install' }
                elseif (-not $ck -or [Math]::Abs(($NowUtc - $ck).TotalHours) -gt $c.FreshHours) { $stateWhy = 'the queues were not read back in this run' }
                else { $ready = @(@(Get-SIWakeReportProp $ro @('ready')) | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
            } catch { $stateWhy = ('the read-back could not be read ({0})' -f (& $short $_)) }
        }
        # ---- the last normal full run ----
        $last = $null; $lastWhy = ''
        if (-not $Sql) { $lastWhy = 'no database' }
        else { try { $last = @(& $Sql (Get-SIWakeReportRunSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })[0]; if (-not $last) { $lastWhy = 'no normal full run has ended well yet' } } catch { $lastWhy = ('the runs could not be read ({0})' -f (& $short $_)) } }
        $marks = @{}; $targets = @($sc.QueueStart | ForEach-Object { $_ -replace '^caj-si-', '' })
        foreach ($t in $targets) { $marks[$t] = @(ConvertFrom-SIWakeMark -Value ([string](Get-SIWakeReportProp $recv @('tags', ($c.StartedTag + $t))))) }
        $recvProven = @($targets | Where-Object { $marks[$_].Count }).Count -gt 0
        # ---- per start ----
        foreach ($t in $targets) {
            $q = 'si-wake-' + $t
            $why = if ($recvWhy) { $recvWhy } elseif ($stateWhy) { $stateWhy } elseif ($ready -cnotcontains $q) { 'the queue and its rights do not all read back' } elseif ($rules -cnotcontains $q) { 'the receiver is not started by this queue' } else { '' }
            $notHere = [bool]($t -eq 'asset-tagging' -and $last -and [int](Get-SIWakeReportProp $last @('Tagging')) -eq 0)
            $a = Get-SIWakeStartAnswer -Marks $marks[$t] -Ready $why -ReceiverProven $recvProven -StartedBy ([string]$sc.StartedBy['caj-si-' + $t]) -NotHere $notHere
            $starts.Add([pscustomobject]@{ Target = $t; Answer = $a.Answer; Utc = $a.Utc; Why = $a.Why })
            $lines.Add(('WAKE-REPORT start={0} answer="{1}"{2} why="{3}"' -f $t, $a.Answer, $(if ($a.Utc) { ' when={0:yyyy-MM-ddTHH:mmZ}' -f $a.Utc } else { '' }), $a.Why))
            # a start that failed after the newest one that worked, since the last daily update: Invardia is told by the run report
            $ft = [string](Get-SIWakeReportProp $recv @('tags', ($c.FailedTag + $t))); $fu = @(ConvertFrom-SIWakeMark -Value ('x@' + $ft))[0]
            if ($fu -and ($NowUtc - $fu.Utc).TotalHours -le $c.FailHours -and -not ($marks[$t].Count -and $marks[$t][0].Utc -ge $fu.Utc)) { $fails.Add(('a start of {0} asked for through its queue did not happen ({1:yyyy-MM-ddTHH:mmZ}); none has worked since' -f ('caj-si-' + $t), $fu.Utc)) }
        }
        $newest = @($targets | ForEach-Object { $marks[$_] } | Sort-Object -Property Utc -Descending)[0]
        $lines.Add(('WAKE-REPORT receiver answer="{0}" why="{1}"' -f $(if ($recvProven) { 'proven' } else { 'not proven' }), $(if ($recvProven) { 'it handled a request at this install, last at {0:yyyy-MM-ddTHH:mmZ}, and the run it started was read back' -f $newest.Utc } elseif ($recvWhy) { $recvWhy } else { 'it has not handled a real request at this install yet' })))
        # ---- the executions: a receiver that broke, and the last normal full run ----
        $list = {
            param($job)
            $o = [System.Collections.Generic.List[object]]::new(); $next = '{0}/{1}/executions?api-version={2}' -f $base, $job, $c.JobsApi; $n = 0
            while ($next) { if ($n -ge 20) { throw 'the list of its runs did not end within 20 pages' }; $n++; $pg = & $Arm 'GET' $next $null; if ($null -eq $pg) { throw 'no answer' }; foreach ($x in @(Get-SIWakeReportProp $pg @('value'))) { if ($x) { $o.Add($x) } }; $next = [string](Get-SIWakeReportProp $pg @('nextLink')) }
            $o.ToArray()
        }
        foreach ($bj in @(@{ Name = $c.Receiver; What = 'the job that answers the queue starts' }, @{ Name = $c.Requests; What = 'the job that takes the starts people ask for in the web app' })) {
            if (-not $recv -and $bj.Name -eq $c.Receiver) { continue }
            try {
                $broke = @(@(& $list $bj.Name) | Where-Object { [string](Get-SIWakeReportProp $_ @('properties', 'status')) -eq 'Failed' } | ForEach-Object { ConvertTo-SIWakeReportUtc (Get-SIWakeReportProp $_ @('properties', 'startTime')) } | Where-Object { $_ -and ($NowUtc - $_).TotalHours -le $c.FailHours } | Sort-Object -Descending)
                if ($broke.Count) { $fails.Add(('{3} ({0}) failed {1} time(s) since {2:yyyy-MM-ddTHH:mmZ}' -f $bj.Name, $broke.Count, $broke[-1], $bj.What)) }
            } catch { $lines.Add(('WAKE-REPORT runs-of={0} answer="not proven" why="{1}"' -f $bj.Name, (& $short $_))) }
        }
        if (-not $last) { $run = [pscustomobject]@{ Proven = $false; RunId = ''; EndedUtc = $null; Why = $lastWhy } }
        else {
            $rs = ConvertTo-SIWakeReportUtc (Get-SIWakeReportProp $last @('StartedUtc')); $re = ConvertTo-SIWakeReportUtc (Get-SIWakeReportProp $last @('EndedUtc')); $rid = [string](Get-SIWakeReportProp $last @('FlowRunId'))
            if (-not $rs -or -not $re) { $run = [pscustomobject]@{ Proven = $false; RunId = $rid; EndedUtc = $re; Why = 'the run''s times are not known' } }
            else {
                $js = @(foreach ($t in $targets) {
                    $jn = if ($t -eq 'updater') { $UpdaterJob } else { 'caj-si-' + $t }
                    $j = $null; $ex = @(); $rw = $(if ($recvWhy) { $recvWhy } else { '' })
                    if (-not $rw) { try { $j = & $Arm 'GET' ('{0}/{1}?api-version={2}' -f $base, $jn, $c.JobsApi) $null; if ($j) { $ex = @(& $list $jn) } } catch { $rw = ('its runs could not be read ({0})' -f (& $short $_)) } }
                    $md = ''; foreach ($v in @(Get-SIWakeReportProp @(Get-SIWakeReportProp $j @('properties', 'template', 'containers'))[0] @('env'))) { if ($v -and [string](Get-SIWakeReportProp $v @('name')) -ceq 'SI_UPDATER_MODE') { $md = [string](Get-SIWakeReportProp $v @('value')) } }
                    [pscustomobject]@{ Target = $t; Job = $jn; Trigger = [string](Get-SIWakeReportProp $j @('properties', 'configuration', 'triggerType')); Cron = [string](Get-SIWakeReportProp $j @('properties', 'configuration', 'scheduleTriggerConfig', 'cronExpression')); Mode = $md; Marks = $marks[$t]; Executions = $ex; Read = $rw }
                })
                $ra = Get-SIWakeReportRunAnswer -StartUtc $rs -EndUtc $re -Jobs $js -DirectStarts $(if ($last -is [System.Collections.IDictionary]) { $last['DirectStarts'] } elseif ($last.PSObject.Properties['DirectStarts']) { $last.DirectStarts } else { $null })
                $run = [pscustomobject]@{ Proven = $ra.Proven; RunId = $rid; EndedUtc = $re; Why = $ra.Why }
            }
        }
    } catch { $run = [pscustomobject]@{ Proven = $false; RunId = ''; EndedUtc = $null; Why = ('not read ({0})' -f (& $short $_)) } }
    $lines.Add(('WAKE-REPORT last-full-run answer="{0}"{1}{2} why="{3}"' -f $(if ($run.Proven) { 'no direct start of another identity''s job' } else { 'not proven' }), $(if ($run.RunId) { ' run=' + $run.RunId } else { '' }), $(if ($run.EndedUtc) { ' ended={0:yyyy-MM-ddTHH:mmZ}' -f $run.EndedUtc } else { '' }),
        $(if ($run.Proven) { 'every run of the five jobs in it that SecurityInsight started came through its queue or its own schedule; a person''s own Run now in the web app is seen only as far back as Azure''s list of a job''s last 100 runs reaches' } else { $run.Why })))
    [pscustomobject]@{ Lines = $lines.ToArray(); Failures = $fails.ToArray(); Starts = $starts.ToArray(); ReceiverProven = $recvProven; Run = $run }
}
