#Requires -Version 5.1
<#
    SecurityInsight -- caj-si-updater-wake, THE RECEIVER (owner decision d9d532f5 "A) Queue start - the existing wake
    pattern"; framework RIGHTS-1 7b). The job is a copy of the updater job -- the updater's own image (same digest, same
    release path), the same command, the same identity -- started by its queues (event trigger, the queues read as the
    updater identity) with SI_UPDATER_MODE = wake. Start-SIUpdater.ps1 sends that mode HERE before anything else runs.

    WHAT IT DOES, per execution: every queue of the allow-list (SI-WakeValidate.ps1), in its order -- at most 20 messages in
    all are read; every message read is DELETED first (a request is answered once; a start that failed is asked again by
    its sender); then each message ON ITS OWN, oldest first: checked (ConvertFrom-SIWakeMessage) and, when allowed, the
    queue's ONE job is STARTED with its stored template -- a POST start with no body, or (a value chosen) the job's own
    container with that one variable set (New-SIJobStartTemplate: image, command, arguments, every other variable kept).
    A request id seen twice in one execution is answered once. ONE line per message, exactly:
        WAKE queue=<queue> id=<id|message id> job=<target|none> action=<action|none> by=<who|unknown> result=<started|collapsed|refused|failed> detail=<words>
    A request whose message could not be deleted is refused (not started; it comes back and is answered then). The same
    start (job + mode) asked twice in one execution is made once ("collapsed").
    It never changes or removes anything (it notes what it started as tags on its OWN job): stopping a dead updater execution is the UPDATER's own start's work (its
    overlap check, Get-SIUpdaterEarlierLiveness), which a plain start of the updater runs. The ONE stop it makes (part B): asset tagging's action 'stop' -- the pipeline's cancel of its step -- stops exactly the named execution, and only
    when Azure lists it as an execution of caj-si-asset-tagging (-Stop seam).
    Exit 0 (every message answered, refused ones too); 2 = no queue could be read. Seams for the tests. PS 5.1 and 7.
#>

if (-not (Get-Command -Name ConvertFrom-SIWakeMessage -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-WakeValidate.ps1') }

$script:SIUpdaterWake = [ordered]@{
    Job          = 'caj-si-updater-wake'
    Mode         = 'wake'
    MaxMessages  = 20
    Visibility   = 120          # seconds a read message is hidden before it is deleted (it is deleted at once)
    AccountEnv   = 'SI_UPDATER_WAKE_ACCOUNT'
    # the target -> the job it names (the updater's own name comes from SI_UPDATER_JOB_NAME, as for the image check)
    Jobs         = [ordered]@{ updater = 'caj-si-updater'; 'image-check' = 'caj-si-image-check'; dbinit = 'caj-si-dbinit'
                               # part B
                               'index-build' = 'caj-si-index-build'; 'asset-tagging' = 'caj-si-asset-tagging' }
    ArmApi       = '2025-07-01'
    StorageApi   = '2021-12-02'
}

function Get-SIUpdaterWakeContract { $script:SIUpdaterWake }

function Get-SIUpdaterWakeLogLine {
    <# PURE. THE line per message (never change its shape). #>
    param([string]$Queue, [string]$Id, [string]$Job, [string]$Action, [string]$By, [Parameter(Mandatory)][string]$Result, [string]$Detail)
    $clean = { param($v, $d) $x = (([string]$v) -replace '[\x00-\x1F\x7F]', ' ').Trim(); if (-not $x) { $d } else { $x -replace '\s', '_' } }
    'WAKE queue={0} id={1} job={2} action={3} by={4} result={5} detail={6}' -f (& $clean $Queue 'none'), (& $clean $Id 'none'), (& $clean $Job 'none'),
        (& $clean $Action 'none'), (& $clean $By 'unknown'), $Result, ((([string]$Detail) -replace '[\x00-\x1F\x7F]', ' ').Trim())
}

function ConvertFrom-SIUpdaterWakeQueueXml {
    <# PURE. Azure Queue storage's Get Messages answer -> @(@{ Id; PopReceipt; Inserted (UTC; MinValue when unreadable); Text }). #>
    param([AllowNull()][AllowEmptyString()][string]$Xml)
    if (-not "$Xml".Trim()) { return , @() }
    $x = [xml]($Xml -replace ('^' + [char]0xFEFF), '')
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($m in @($x.QueueMessagesList.QueueMessage)) {
        if ($null -eq $m) { continue }
        $ins = [datetime]::MinValue
        try { $ins = [datetime]::Parse([string]$m.InsertionTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal') } catch { }
        $out.Add([pscustomobject]@{ Id = [string]$m.MessageId; PopReceipt = [string]$m.PopReceipt; Inserted = $ins; Text = [string]$m.MessageText })
    }
    , $out.ToArray()
}

function Invoke-SIUpdaterWakeJob {
    <#
        THE EXECUTION (see the header). Seams:
          -Receive { param([string]$Queue, [int]$Max) } -> @(@{ Id; PopReceipt; Inserted; Text }) (read, not yet deleted)
          -Remove  { param([string]$Queue, $Message) }   -- deletes one; a failure is said (the message then ages out)
          -Start   { param([string]$Target, [System.Collections.IDictionary]$Values) } -> the execution name
          -Stop    { param([string]$Target, [string]$Execution) } -> the execution stopped (part B: asset tagging only)
          -ReadBack { param([string]$Target, [string]$Execution) } -> $true when Azure shows that execution of the target's job
          -Mark    { param([object[]]$Marks) }   -- @(@{ Target; Execution; Started }): each start read back, and each request that
                   could not be started, noted once at the end (setup\_shared\SI-WakeReport.ps1); a failure is one line, nothing else
          -Say     { param([string]$Level, [string]$Text) }
        Returns @{ ExitCode; Results = @(@{ Queue; Id; Target; Action; By; Result; Detail }); Lines }. NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Receive, [scriptblock]$Remove, [Parameter(Mandatory)][scriptblock]$Start,
          [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Say, [scriptblock]$Stop, [scriptblock]$ReadBack, [scriptblock]$Mark)
    if (-not $Say) { $Say = { param($l, $t) } }
    $c = $script:SIUpdaterWake
    $results = [System.Collections.Generic.List[object]]::new(); $lines = [System.Collections.Generic.List[string]]::new()
    $answer = {
        param($wkQueue, $id, $job, $act, $by, $result, $detail)
        $results.Add([pscustomobject]@{ Queue = $wkQueue; Id = $id; Target = $job; Action = $act; By = $by; Result = $result; Detail = $detail })
        $line = Get-SIUpdaterWakeLogLine -Queue $wkQueue -Id $id -Job $job -Action $act -By $by -Result $result -Detail $detail
        $lines.Add($line)
        & $Say $(if ($result -eq 'started') { 'INFO' } else { 'WARN' }) $line
    }
    $left = [int]$c.MaxMessages; $read = 0; $failedReads = 0
    $queues = @((Get-SIWakeAllowList).Keys | ForEach-Object { [string]$_ })
    $seen = @{}; $started = @{}; $noted = [System.Collections.Generic.List[object]]::new()
    # (the loop variable has a name no caller's block uses: a -Receive / -Start block sees this scope)
    foreach ($wkQueue in $queues) {
        if ($left -le 0) { break }
        $msgs = @()
        try { $msgs = @(& $Receive $wkQueue $left | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
        catch { $failedReads++; & $Say 'WARN' ('the wake queue {0} could not be read ({1})' -f $wkQueue, (([string]$_.Exception.Message) -split "`n")[0]); continue }
        $read++
        if (-not $msgs.Count) { continue }
        $msgs = @($msgs | Sort-Object -Property @{ Expression = { try { ([datetime]$_.Inserted).ToUniversalTime() } catch { [datetime]::MinValue } } }, @{ Expression = { [string]$_.Id } } | Select-Object -First $left)
        $left -= $msgs.Count
        # every message read is deleted FIRST; review 3.1.91 item 10: one that could NOT be deleted is NOT started (it comes back
        # on the queue after its hold, and the next execution answers it -- or refuses it as too old after 15 minutes)
        $undeleted = @{}
        foreach ($m in $msgs) { if ($Remove) { try { & $Remove $wkQueue $m } catch { $undeleted[[string]$m.Id] = (([string]$_.Exception.Message) -split "`n")[0] } } }
        foreach ($m in $msgs) {
            $mid = [string]$m.Id
            $req = $null
            try {
                $ins = [datetime]::MinValue; try { $ins = ([datetime]$m.Inserted).ToUniversalTime() } catch { }
                $req = ConvertFrom-SIWakeMessage -Queue $wkQueue -Text ([string]$m.Text) -InsertedUtc $ins -NowUtc $NowUtc
                $id = if ($req.Id) { $req.Id } else { $mid }
                if (-not $req.Ok) { & $answer $wkQueue $id $req.Target $req.Action $req.By 'refused' $req.Why; continue }
                if ($undeleted.ContainsKey($mid)) { & $answer $wkQueue $id $req.Target $req.Action $req.By 'refused' ('the request could not be deleted from the queue ({0}) -- not started now; it comes back on the queue and is answered while it is fresh' -f $undeleted[$mid]); continue }
                $key = '{0}|{1}' -f $wkQueue, $req.Id
                if ($req.Id -and $seen.ContainsKey($key)) { & $answer $wkQueue $id $req.Target $req.Action $req.By 'refused' 'the same request id was answered already in this execution'; continue }
                if ($req.Id) { $seen[$key] = $true }
                # part B: asset tagging's stop -- exactly the named execution of the queue's own job (never a start)
                if ($req.Action -ceq 'stop') {
                    $ex = [string]$req.Values['EXECUTION']
                    $sk = '{0}|stop|{1}' -f $req.Target, $ex
                    if ($started.ContainsKey($sk)) { & $answer $wkQueue $id $req.Target $req.Action $req.By 'collapsed' ('the same stop was made already in this execution ({0})' -f $ex); continue }
                    if (-not $Stop) { & $answer $wkQueue $id $req.Target $req.Action $req.By 'refused' 'this receiver makes no stop'; continue }
                    try { $null = & $Stop $req.Target $ex }
                    catch { & $answer $wkQueue $id $req.Target $req.Action $req.By 'failed' ('{0} {1} could not be stopped: {2}' -f $req.Target, $ex, (([string]$_.Exception.Message) -split "`n")[0]); continue }
                    $started[$sk] = $ex
                    & $answer $wkQueue $id $req.Target $req.Action $req.By 'started' ('stop of execution {0} asked{1}' -f $ex, $(if ($req.Reason) { '; reason: ' + $req.Reason } else { '' }))
                    continue
                }
                # review 3.1.91 item 12: ONE start per job and mode per execution -- a second request for the same start is collapsed
                $sk = '{0}|{1}' -f $req.Target, $(if ($req.Values.Count) { (@($req.Values.Keys) | ForEach-Object { '{0}={1}' -f $_, $req.Values[$_] }) -join ',' } else { '' })
                if ($started.ContainsKey($sk)) { & $answer $wkQueue $id $req.Target $req.Action $req.By 'collapsed' ('the same start was made already in this execution ({0})' -f $started[$sk]); continue }
                $exec = ''
                try { $exec = [string](& $Start $req.Target $req.Values) }
                catch { $noted.Add([pscustomobject]@{ Target = $req.Target; Execution = ''; Started = $false }); & $answer $wkQueue $id $req.Target $req.Action $req.By 'failed' ('{0} could not be started: {1}' -f $req.Target, (([string]$_.Exception.Message) -split "`n")[0]); continue }
                $started[$sk] = $(if ($exec) { $exec } else { 'started' })
                # noted as worked only when Azure shows the run (an unread one is neither worked nor failed)
                $shown = $false; if ($exec -and $ReadBack) { try { $shown = [bool](& $ReadBack $req.Target $exec) } catch { $shown = $false } }
                if ($shown) { $noted.Add([pscustomobject]@{ Target = $req.Target; Execution = $exec; Started = $true }) }
                $what = if ($req.Values.Count) { (@($req.Values.Keys) | ForEach-Object { '{0}={1}' -f $_, $req.Values[$_] }) -join ', ' } else { 'as stored' }
                $why = if ($req.Reason) { '; reason: ' + $req.Reason } else { '' }
                & $answer $wkQueue $id $req.Target $req.Action $req.By 'started' ('execution {0} ({1}){2}' -f $(if ($exec) { $exec } else { 'started' }), $what, $why)
            } catch {
                & $answer $wkQueue $mid '' '' '' 'failed' ('the request could not be answered -- SecurityInsight broke: {0}. Nothing was started.' -f (([string]$_.Exception.Message) -split "`n")[0])
            }
        }
    }
    if ($Mark -and $noted.Count) { try { $null = & $Mark $noted.ToArray() } catch { & $Say 'WARN' ('what was started could not be noted on the wake job ({0}) -- the starts themselves stand' -f (([string]$_.Exception.Message) -split "`n")[0]) } }
    $code = if ($read -eq 0 -and $failedReads -gt 0) { 2 } else { 0 }
    if (-not $results.Count -and $code -eq 0) { & $Say 'INFO' 'no wake request on the queues -- another execution has answered them; nothing to do' }
    [pscustomobject]@{ ExitCode = $code; Results = $results.ToArray(); Lines = $lines.ToArray() }
}

function Invoke-SIUpdaterWakeRun {
    <#
        THE REAL SEAMS for Invoke-SIUpdaterWakeJob, in the updater image (Start-SIUpdater.ps1, SI_UPDATER_MODE = wake; the run
        is already signed in as the updater identity): the queues over Azure Queue storage's REST API, the starts over ARM.
        -Rest: the updater's REST seam; -Arm { param([string]$Method, [string]$Path, $Body) } (path without api-version).
        -Env: the job's environment (SI_UPDATER_WAKE_ACCOUNT, SI_UPDATER_SUBSCRIPTION_ID, SI_UPDATER_RESOURCE_GROUP,
        SI_UPDATER_JOB_NAME). Returns the exit code.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][scriptblock]$Arm, [hashtable]$Env = @{}, [scriptblock]$Say)
    if (-not $Say) { $Say = { param($l, $t) Write-Host ('[{0}] {1}' -f $l, $t) } }
    $c = $script:SIUpdaterWake
    $get = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
    $acct = (& $get $c.AccountEnv).ToLowerInvariant(); $sub = & $get 'SI_UPDATER_SUBSCRIPTION_ID'; $rg = & $get 'SI_UPDATER_RESOURCE_GROUP'
    if ($acct -notmatch '^[a-z0-9]{3,24}$' -or -not $sub -or -not $rg) { & $Say 'WARN' ('the wake job does not name its storage account / subscription / resource group ({0}, SI_UPDATER_SUBSCRIPTION_ID, SI_UPDATER_RESOURCE_GROUP)' -f $c.AccountEnv); return 2 }
    $jobs = [ordered]@{}; foreach ($k in $c.Jobs.Keys) { $jobs[$k] = $c.Jobs[$k] }
    # review 3.1.91 item 11: only an UPDATER job name (caj-si-...updater) -- never another job of the install
    $un = & $get 'SI_UPDATER_JOB_NAME'; if ($un -cmatch '^caj-si-([a-z0-9]{1,20}-){0,3}updater$') { $jobs['updater'] = $un } elseif ($un) { & $Say 'WARN' ('SI_UPDATER_JOB_NAME {0} is not an updater job name -- caj-si-updater is started' -f ($un -replace '[^\w.-]', '?')) }
    $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $sub, $rg
    $qHead = { @{ 'x-ms-version' = $c.StorageApi; 'x-ms-date' = [datetime]::UtcNow.ToString('R'); Accept = 'application/xml' } }
    $receive = {
        param([string]$Queue, [int]$Max)
        $uri = 'https://{0}.queue.core.windows.net/{1}/messages?numofmessages={2}&visibilitytimeout={3}' -f $acct, $Queue, [Math]::Min(32, [Math]::Max(1, $Max)), $c.Visibility
        $r = & $Rest 'GET' $uri $null 'https://storage.azure.com/' (& $qHead)
        if ([int]$r.Status -lt 200 -or [int]$r.Status -ge 300) { throw ('HTTP {0}' -f [int]$r.Status) }
        @(ConvertFrom-SIUpdaterWakeQueueXml -Xml ([string]$r.Body) | ForEach-Object { $_ })
    }
    $remove = {
        param([string]$Queue, $Message)
        $uri = 'https://{0}.queue.core.windows.net/{1}/messages/{2}?popreceipt={3}' -f $acct, $Queue, [uri]::EscapeDataString([string]$Message.Id), [uri]::EscapeDataString([string]$Message.PopReceipt)
        $r = & $Rest 'DELETE' $uri $null 'https://storage.azure.com/' (& $qHead)
        if (([int]$r.Status -lt 200 -or [int]$r.Status -ge 300) -and [int]$r.Status -ne 404) { throw ('HTTP {0}' -f [int]$r.Status) }
    }
    $start = {
        param([string]$Target, [System.Collections.IDictionary]$Values)
        if (-not $jobs.Contains($Target)) { throw ('{0} is not a wake target' -f $Target) }
        $path = '{0}/{1}' -f $base, $jobs[$Target]
        $body = [ordered]@{}
        if ($Values -and $Values.Count) {
            $j = & $Arm 'GET' $path $null
            if ($null -eq $j) { throw ('{0} is not a job of this install' -f $jobs[$Target]) }
            $body = New-SIJobStartTemplate -Job $j -Env $Values -What $jobs[$Target]
        }
        $r = & $Arm 'POST' ($path + '/start') $body
        $n = ''
        if ($r) { if ($r.PSObject.Properties['name']) { $n = [string]$r.name }; if (-not $n -and $r.PSObject.Properties['id'] -and $r.id) { $n = ([string]$r.id -split '/')[-1] } }
        $n
    }
    $stop = {
        param([string]$Target, [string]$Execution)
        # part B: only asset tagging, only an execution Azure lists for THAT job
        if ($Target -cne 'asset-tagging' -or -not $jobs.Contains($Target)) { throw ('{0} is never stopped through its queue' -f $Target) }
        $path = '{0}/{1}' -f $base, $jobs[$Target]
        $list = & $Arm 'GET' ($path + '/executions') $null
        $mine = @(@($(if ($list -and $list.PSObject.Properties['value']) { $list.value } else { @() })) | Where-Object { $_ -and [string]$_.name -ceq $Execution })
        if (-not $mine.Count) { throw ('{0} is not an execution of {1}' -f $Execution, $jobs[$Target]) }
        $null = & $Arm 'POST' ('{0}/stop/{1}' -f $path, $Execution) ([ordered]@{})
        $Execution
    }
    $readBack = {
        param([string]$Target, [string]$Execution)
        for ($i = 0; $i -lt 4; $i++) {
            if ($i) { Start-Sleep -Seconds 2 }
            $x = $null; try { $x = & $Arm 'GET' ('{0}/{1}/executions/{2}' -f $base, $jobs[$Target], $Execution) $null } catch { $x = $null }
            if ($x -and [string]$x.name -ceq $Execution) { return $true }
        }
        $false
    }
    $mark = {
        param([object[]]$Marks)
        $wm = @($Marks | ForEach-Object { [pscustomobject]@{ Target = $_.Target; Job = $jobs[$_.Target]; Execution = $_.Execution; Started = $_.Started } })
        Save-SIWakeMarks -Arm $Arm -JobId ('{0}/{1}' -f $base, (Get-SIWakeReportContract).Receiver) -Marks $wm -NowUtc ([datetime]::UtcNow)
    }
    $wa = @{ Receive = $receive; Remove = $remove; Start = $start; Stop = $stop; NowUtc = [datetime]::UtcNow; Say = $Say }
    # an image without the report file notes nothing (the starts are the same)
    if (Get-Command -Name Save-SIWakeMarks -ErrorAction SilentlyContinue) { $wa.ReadBack = $readBack; $wa.Mark = $mark }
    $res = Invoke-SIUpdaterWakeJob @wa
    $res.ExitCode
}
