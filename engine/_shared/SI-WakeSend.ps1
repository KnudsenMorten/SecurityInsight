#Requires -Version 5.1
<#
    SecurityInsight -- THE ENGINE'S SIDE OF THE QUEUE START (owner decision d9d532f5 "A) Queue start - the existing wake
    pattern"; framework RIGHTS-1 7b). Part A (3.1.91): the updater, the image check and dbinit.

    The engine never starts a job that runs as another identity once the queue start is ON at the install: it puts ONE
    request on that job's own queue (si-wake-updater / si-wake-image-check / si-wake-dbinit), with the ONE right it holds
    there ("Storage Queue Data Message Sender"), and caj-si-updater-wake -- the receiver, the updater identity -- starts the
    job with its stored template (container\updater\_shared\SI-WakeValidate.ps1 names what a request may ask).
    ON = cfg.UpdaterWakeState 'UpdaterWakeQueue' (written only by the updater; the engine may not write it) names the install's storage account (the updater writes it only when the
    queues, the rights and the receiver read back: setup\_shared\SI-UpdaterWakeSetup.ps1). OFF / not readable = the engine
    starts the job itself as before (it keeps its resource-group-wide job right until part B). No execution name comes back:
    a queued start says "queued <request id>"; the job's own run says the rest.
    PURE except Send-SIWakeRequest's -Send seam. PS 5.1 and 7.
#>

$script:SIWakeSend = [ordered]@{
    Row     = 'UpdaterWakeQueue'
    Queues  = [ordered]@{ updater = 'si-wake-updater'; 'image-check' = 'si-wake-image-check'; dbinit = 'si-wake-dbinit' }
    # the modes the engine may ask of the updater (the receiver refuses any other; the same list as its allow-list)
    Modes   = @('', 'update-now', 'pending-update', 'image-only', 'apply-settings')
}

function Get-SIWakeSendContract { $script:SIWakeSend }

function Get-SIWakeSwitchSql {
    <# PURE. The switch: the account the wake queues are in ('' = off, the engine starts as before). #>
    "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$($script:SIWakeSend.Row)' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;"
}

function Get-SIWakeAccount {
    <# The account the wake queues are in, read with -Invoke { param($Sql, $Params, $Mode) }; '' = off (also when it cannot be read). #>
    param([scriptblock]$Invoke)
    if (-not $Invoke) { return '' }
    try {
        $v = [string](@(& $Invoke (Get-SIWakeSwitchSql) @{} 'reader' | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
        $v = $v.Trim().ToLowerInvariant()
        if ($v -match '^[a-z0-9]{3,24}$') { return $v }
    } catch { }
    ''
}

function New-SIWakeMessageText {
    <# PURE. One request as the receiver reads it: raw JSON { v, action, job, values?, id, by?, reason? }. #>
    param([Parameter(Mandatory)][ValidateSet('updater', 'image-check', 'dbinit')][string]$Target, [string]$Mode = '',
          [Parameter(Mandatory)][string]$Id, [string]$By = '', [string]$Reason = '')
    $m = [ordered]@{ v = 1; action = 'start'; job = $Target }
    if ($Target -eq 'updater' -and "$Mode".Trim()) { $m.values = [ordered]@{ SI_UPDATER_MODE = "$Mode".Trim() } }
    $m.id = $Id
    $clean = { param($s, $n) $x = (([string]$s) -replace '[\x00-\x1F\x7F]', ' ').Trim(); if ($x.Length -gt $n) { $x.Substring(0, $n) } else { $x } }
    $b = & $clean $By 256; if ($b) { $m.by = $b }
    $r = & $clean $Reason 200; if ($r) { $m.reason = $r }
    ConvertTo-Json -InputObject $m -Compress -Depth 4
}

function Send-SIWakeRequest {
    <#
        Puts ONE start request for -Target on its queue in -Account. -Send { param([string]$Queue, [string]$Text) } (the real
        one: Send-SIQueueMessage as the engine identity). Returns @{ Ok; Queue; Id; Line; Why }. NEVER throws.
        A mode the receiver would refuse is not sent (said).
    #>
    param([Parameter(Mandatory)][string]$Account, [Parameter(Mandatory)][ValidateSet('updater', 'image-check', 'dbinit')][string]$Target,
          [string]$Mode = '', [string]$By = 'caj-si-flow', [string]$Reason = '', [Parameter(Mandatory)][scriptblock]$Send, [string]$Id = '')
    $c = $script:SIWakeSend
    $q = [string]$c.Queues[$Target]
    if (-not $Id) { $Id = [guid]::NewGuid().ToString('n') }
    $out = { param($ok, $why) [pscustomobject]@{ Ok = $ok; Queue = $q; Id = $Id; Line = $(if ($ok) { 'queued {0} on {1}' -f $Id, $q } else { '' }); Why = $why } }
    if ($Target -ne 'updater' -and "$Mode".Trim()) { return (& $out $false ('{0} takes no mode' -f $Target)) }
    if (@($c.Modes) -cnotcontains "$Mode".Trim()) { return (& $out $false ('the updater mode {0} is not one the queue start takes' -f $Mode)) }
    try { $null = & $Send $q (New-SIWakeMessageText -Target $Target -Mode $Mode -Id $Id -By $By -Reason $Reason); & $out $true '' }
    catch { & $out $false ('the request could not be put on {0}: {1}' -f $q, (([string]$_.Exception.Message) -split "`n")[0]) }
}
