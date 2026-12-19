#Requires -Version 5.1
<#
    SecurityInsight -- THE ENGINE'S SIDE OF THE QUEUE START (owner decision d9d532f5 "A) Queue start - the existing wake
    pattern"; framework RIGHTS-1 7b). Part A (3.1.91): the updater, the image check and dbinit. Part B: the index
    build (its window's values) and asset tagging (a start, and the pipeline's stop of its step's execution).

    The engine never starts a job that runs as another identity once the queue start is ON at the install: it puts ONE
    request on that job's own queue (si-wake-updater / si-wake-image-check / si-wake-dbinit / si-wake-index-build /
    si-wake-asset-tagging), with the ONE right it holds there ("Storage Queue Data Message Sender"), and caj-si-updater-wake
    -- the receiver, the updater identity -- starts the job with its stored template (container\updater\_shared\
    SI-WakeValidate.ps1 names what a request may ask; it checks every value's bound itself).
    ON = cfg.UpdaterWakeState 'UpdaterWakeQueue' (written only by the updater; the engine may not write it) names the
    install's storage account: the updater writes it only when the queues of the updater, the image check and dbinit, the
    rights on them and the receiver read back (setup\_shared\SI-UpdaterWakeSetup.ps1). The index build and asset tagging need
    one thing more, per queue: the updater's read-back record 'UpdaterWakeRights' names the queue in "ready" (the queue, the
    engine's Sender and the receiver's two roles read back, and the receiver is started by it) -- an install whose roles on
    a queue are not given yet keeps the direct start of THAT job, the others are asked through their queue. OFF / not ready /
    not readable = the engine starts the job itself as before. No execution name comes back: a queued start says "queued <request
    id>"; the job's own run says the rest.
    PURE except Send-SIWakeRequest's -Send seam. PS 5.1 and 7.
#>

# THE CONTRACT is built by its function at every call, never read from a $script: variable set at load. 3.1.98 live (internal):
# another script had loaded this file before the pipeline runner; the runner found the functions and did not load it again, and a
# function's $script: is the CALLER's script scope -- the contract read empty there and its time limits became 0. However this
# file is loaded, Get-SIWakeSendContract answers the same values.
function Get-SIWakeSendContract {
    [ordered]@{
    Row     = 'UpdaterWakeQueue'
    Queues  = [ordered]@{ updater = 'si-wake-updater'; 'image-check' = 'si-wake-image-check'; dbinit = 'si-wake-dbinit'
                          'index-build' = 'si-wake-index-build'; 'asset-tagging' = 'si-wake-asset-tagging' }
    # the modes the engine may ask of the updater (the receiver refuses any other; the same list as its allow-list)
    Modes   = @('', 'update-now', 'pending-update', 'image-only', 'apply-settings')
    # part B: the value NAMES each target's action takes (the same names as the receiver's allow-list; it checks the bounds)
    Values  = [ordered]@{
        'index-build|start'   = @('SI_INDEXBUILD_TABLE', 'SI_INDEXBUILD_INDEX', 'SI_INDEXBUILD_MINUTES', 'SI_INDEXBUILD_KEEP', 'SI_INDEXBUILD_FORCE',
                                  'SI_INDEXBUILD_PARTITIONS', 'SI_INDEXBUILD_PARTITIONSWITCH', 'SI_INDEXBUILD_CAP', 'SI_INDEXBUILD_CLEAR',
                                  'SI_INDEXBUILD_CLEARTABLES', 'SI_INDEXBUILD_CLEARFOR')
        'asset-tagging|stop'  = @('EXECUTION')
    }
    Targets = @('updater', 'image-check', 'dbinit', 'index-build', 'asset-tagging')
    # part B: these targets are asked through their queue only when the updater's read-back record names the queue as ready
    ReadyRow     = 'UpdaterWakeRights'
    ReadyTargets = @('index-build', 'asset-tagging')
    # a start the pipeline waits for lives this long on its queue (Azure removes it then): given up = it never starts later on its own
    StepTtlSeconds = 360
    # an update that waited for a run (the runner's hand-over): after the install's lock is released only ONE call is left, the
    # request on the queue or the start itself. It has this long, all its tries together: well below the next wake-up (5 minutes)
    HandOffSeconds = 60
    # ... and the note of a direct start, written before the release, this long per try
    NoteSeconds    = 15
    }
}

function Get-SIWakeSendSeconds {
    <# One time limit of the contract (HandOffSeconds, NoteSeconds, StepTtlSeconds) as a whole number above 0. A limit that is
       not there, or not above 0, THROWS with its name -- never a 0 that a caller passes on as "no time at all". #>
    param([Parameter(Mandatory)][ValidateSet('HandOffSeconds', 'NoteSeconds', 'StepTtlSeconds')][string]$Name)
    $c = Get-SIWakeSendContract
    $v = 0
    if (-not ($c -and $c.Contains($Name) -and [int]::TryParse([string]$c[$Name], [ref]$v) -and $v -gt 0)) {
        throw ('the queue start''s time limit {0} could not be read (engine\_shared\SI-WakeSend.ps1)' -f $Name)
    }
    $v
}

function Get-SIWakeTarget {
    <# PURE. The queue-start target of job -Job (caj-si-<x>), '' when the job is not started through a queue. #>
    param([string]$Job)
    $k = ([string]$Job).Trim().ToLowerInvariant() -replace '^caj-si-', ''
    if (@((Get-SIWakeSendContract).Targets) -ccontains $k) { return $k }
    ''
}

function Get-SIWakeSwitchSql {
    <# PURE. The switch: the account the wake queues are in ('' = off, the engine starts as before). #>
    "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$((Get-SIWakeSendContract).Row)' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;"
}

function Get-SIWakeReadySql {
    <# PURE. The updater's read-back record of the wake queues (JSON; its "ready" names the queues proven ready). #>
    "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$((Get-SIWakeSendContract).ReadyRow)' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;"
}

function Test-SIWakeTargetReady {
    <# Is -Target's own queue ready at this install? The updater, the image check and dbinit: the switch alone says it (yes here).
       The index build and asset tagging: the updater's read-back record must name the queue in "ready". Not recorded or not
       readable = no (the caller starts the job as before). Never throws. #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Target)
    if (@((Get-SIWakeSendContract).ReadyTargets) -cnotcontains $Target) { return $true }
    if (-not $Invoke) { return $false }
    try {
        $v = [string](@(& $Invoke (Get-SIWakeReadySql) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
        if (-not $v.Trim()) { return $false }
        $o = $v | ConvertFrom-Json -ErrorAction Stop
        return [bool]($o -and $o.PSObject.Properties['ready'] -and @($o.ready) -ccontains [string](Get-SIWakeSendContract).Queues[$Target])
    } catch { return $false }
}

function Get-SIWakeAccount {
    <# The account the wake queues are in, read with -Invoke { param($Sql, $Params, $Mode) }; '' = off (also when it cannot be
       read). -Target: '' too when that target's own queue is not ready (Test-SIWakeTargetReady). #>
    param([scriptblock]$Invoke, [string]$Target = '')
    if (-not $Invoke) { return '' }
    try {
        $v = [string](@(& $Invoke (Get-SIWakeSwitchSql) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
        $v = $v.Trim().ToLowerInvariant()
        if ($v -match '^[a-z0-9]{3,24}$') { if ($Target -and -not (Test-SIWakeTargetReady -Invoke $Invoke -Target $Target)) { return '' }; return $v }
    } catch { }
    ''
}

function Get-SIDirectStartMarkSql {
    <# PURE. The ONE write of a direct start: added to the record of the pipeline run that goes on now (cfg.FlowRun.DirectStarts; none
       goes on = no row). @Mark. #>
    @"
IF COL_LENGTH(N'cfg.FlowRun', N'DirectStarts') IS NOT NULL
    EXEC sp_executesql N'UPDATE cfg.FlowRun SET DirectStarts = LEFT(ISNULL(DirectStarts, N'''') + @M, 1000) WHERE FlowRunId = (SELECT TOP (1) FlowRunId FROM cfg.FlowRun WHERE FlowId = N''daily'' AND EndedUtc IS NULL ORDER BY StartedUtc DESC);', N'@M nvarchar(120)', @M = @Mark;
"@
}

function Add-SIDirectStartMark {
    <# Called BEFORE the engine starts a job of another identity itself (its queue start is off or not ready): that it ASKED TO START it
       is written into the run's record, so "a full run without a direct start" is read from there (setup\_shared\SI-WakeReport.ps1).
       The note is there also when the start then fails: it can only delay that answer, never give it. Tried twice; never throws,
       never holds the start back. -Invoke { param($Sql, $Params, $Mode) }. -LimitSeconds: the time of one try (0 = no limit). #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Target, [datetime]$NowUtc = [datetime]::UtcNow, [int]$LimitSeconds = 0)
    if (-not $Invoke) { return $false }
    $mk = '{0}@{1};' -f ($Target -replace '[^a-z-]', ''), $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    foreach ($dsTry in 1, 2) {
        $dsP = [ordered]@{ Mark = $mk }; if ($LimitSeconds -gt 0) { $dsP.SICommandTimeoutSec = $LimitSeconds }
        try { $null = & $Invoke (Get-SIDirectStartMarkSql) $dsP 'nonquery'; return $true } catch { }
    }
    $false
}

function Invoke-SIWithinLimit {
    <#
        ONE call with ONE time limit for all its tries together. -Call { param([int]$TimeoutSec) } makes one try and throws with
        the answer's status (Response.StatusCode; 0 = no answer). Tried again only after no answer, 408, 409, 429 or 5xx, and only
        while time is left; a try gets at most half of what is left (Azure's answer and its body are waited for apart). Anything
        else, or the end of the time, throws. -Clock / -Sleep: test seams.
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [Parameter(Mandatory)][ValidateRange(2, 240)][int]$LimitSeconds, [int]$WaitSeconds = 5, [int]$TrySeconds = 20,
          [scriptblock]$Clock = { [datetime]::UtcNow }, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $t0 = & $Clock; $last = ''
    while ($true) {
        $left = $LimitSeconds - ((& $Clock) - $t0).TotalSeconds
        if ($left -lt 2) { throw ('no answer within {0} seconds{1}' -f $LimitSeconds, $(if ($last) { ' (' + $last + ')' } else { '' })) }
        try { return (& $Call ([int][Math]::Max(1, [Math]::Min($TrySeconds, [Math]::Floor($left / 2))))) }
        catch {
            $rs = if ($_.Exception.PSObject.Properties['Response']) { $_.Exception.Response } else { $null }
            $code = if ($rs -and $rs.PSObject.Properties['StatusCode']) { [int]$rs.StatusCode } else { -1 }
            if ($code -notin 0, 408, 409, 429 -and $code -lt 500) { throw }
            $last = (([string]$_.Exception.Message) -split "`n")[0]; if ($last.Length -gt 200) { $last = $last.Substring(0, 200) }
        }
        $left = $LimitSeconds - ((& $Clock) - $t0).TotalSeconds
        if ($left -gt 2) { & $Sleep ([int][Math]::Max(1, [Math]::Min($WaitSeconds, [Math]::Floor($left - 1)))) }
    }
}

function Send-SIWakeMessageWithin {
    <# Puts -Text on -Queue within -LimitSeconds, all tries together (the caller fetched the storage sign-in before). The same
       request as Send-SIQueueMessage (SI-AzRest.ps1), which tries for minutes. #>
    param([Parameter(Mandatory)][string]$Account, [Parameter(Mandatory)][string]$Queue, [Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][int]$LimitSeconds)
    $uri = Get-SIStorageUri -Account $Account -Service queue -Path ("$Queue/messages")
    $body = '<QueueMessage><MessageText>{0}</MessageText></QueueMessage>' -f [System.Security.SecurityElement]::Escape($Text)
    $ver = Get-SIStorageApiVersion
    $null = Invoke-SIWithinLimit -LimitSeconds $LimitSeconds -Call {
        param([int]$TimeoutSec)
        Invoke-SIAzRestRequest -Method POST -Uri $uri -Audience Storage -Body $body -ContentType 'application/xml' -Headers @{ 'x-ms-version' = $ver; 'x-ms-date' = [datetime]::UtcNow.ToString('R') } -TimeoutSec $TimeoutSec -MaxAttempts 1 -What ("Send to queue '{0}'" -f $Queue)
    }
}

function New-SIWakeMessageText {
    <# PURE. One request as the receiver reads it: raw JSON { v, action, job, values?, id, by?, reason? }. -Values: the
       part-B values (name -> text); the updater's mode comes from -Mode. #>
    param([Parameter(Mandatory)][ValidateSet('updater', 'image-check', 'dbinit', 'index-build', 'asset-tagging')][string]$Target, [string]$Mode = '',
          [Parameter(Mandatory)][string]$Id, [string]$By = '', [string]$Reason = '',
          [ValidateSet('start', 'stop')][string]$Action = 'start', [System.Collections.IDictionary]$Values)
    $m = [ordered]@{ v = 1; action = $Action; job = $Target }
    if ($Target -eq 'updater' -and "$Mode".Trim()) { $m.values = [ordered]@{ SI_UPDATER_MODE = "$Mode".Trim() } }
    elseif ($Values -and $Values.Count) { $vx = [ordered]@{}; foreach ($k in @($Values.Keys)) { $vx[[string]$k] = [string]$Values[$k] }; $m.values = $vx }
    $m.id = $Id
    $clean = { param($s, $n) $x = (([string]$s) -replace '[\x00-\x1F\x7F]', ' ').Trim(); if ($x.Length -gt $n) { $x.Substring(0, $n) } else { $x } }
    $b = & $clean $By 256; if ($b) { $m.by = $b }
    $r = & $clean $Reason 200; if ($r) { $m.reason = $r }
    ConvertTo-Json -InputObject $m -Compress -Depth 4
}

function Send-SIWakeRequest {
    <#
        Puts ONE request for -Target on its queue in -Account. -Send { param([string]$Queue, [string]$Text) } (the real
        one: Send-SIQueueMessage as the engine identity). Returns @{ Ok; Queue; Id; Line; Why }. NEVER throws.
        A mode, an action or a value NAME the receiver would refuse is not sent (said).
    #>
    param([Parameter(Mandatory)][string]$Account, [Parameter(Mandatory)][ValidateSet('updater', 'image-check', 'dbinit', 'index-build', 'asset-tagging')][string]$Target,
          [string]$Mode = '', [string]$By = 'caj-si-flow', [string]$Reason = '', [Parameter(Mandatory)][scriptblock]$Send, [string]$Id = '',
          [ValidateSet('start', 'stop')][string]$Action = 'start', [System.Collections.IDictionary]$Values)
    $c = (Get-SIWakeSendContract)
    $q = [string]$c.Queues[$Target]
    if (-not $Id) { $Id = [guid]::NewGuid().ToString('n') }
    $out = { param($ok, $why) [pscustomobject]@{ Ok = $ok; Queue = $q; Id = $Id; Line = $(if ($ok) { 'queued {0} on {1}' -f $Id, $q } else { '' }); Why = $why } }
    if ($Target -ne 'updater' -and "$Mode".Trim()) { return (& $out $false ('{0} takes no mode' -f $Target)) }
    if (@($c.Modes) -cnotcontains "$Mode".Trim()) { return (& $out $false ('the updater mode {0} is not one the queue start takes' -f $Mode)) }
    if ($Action -eq 'stop' -and $Target -ne 'asset-tagging') { return (& $out $false ('{0} is never stopped through its queue' -f $Target)) }
    $names = @($c.Values[('{0}|{1}' -f $Target, $Action)])
    if ($Values) {
        foreach ($k in @($Values.Keys)) {
            if ($names -cnotcontains [string]$k) { return (& $out $false ('{0} takes no {1} through its queue' -f $Target, $k)) }
            if ([string]$Values[$k] -match '[\x00-\x1F\x7F]') { return (& $out $false ('the value of {0} holds a control character' -f $k)) }
        }
    }
    if ($Action -eq 'stop' -and -not ($Values -and "$($Values['EXECUTION'])".Trim())) { return (& $out $false 'a stop names its execution') }
    try { $null = & $Send $q (New-SIWakeMessageText -Target $Target -Mode $Mode -Id $Id -By $By -Reason $Reason -Action $Action -Values $Values); & $out $true '' }
    catch { & $out $false ('the request could not be put on {0}: {1}' -f $q, (([string]$_.Exception.Message) -split "`n")[0]) }
}
