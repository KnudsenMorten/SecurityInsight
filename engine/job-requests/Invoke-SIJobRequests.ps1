#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight -- the JOB REQUEST JOB (caj-si-job-requests, REQUIREMENTS #1252): starts the job a person asked for in
    the web app (Run now, Stop, a schedule change's apply, a template release, a mail "send now"), as the ENGINE identity.
.DESCRIPTION
    STARTED BY ITS QUEUE si-job-requests (an event trigger, the queue read as the engine identity -- the web app holds only
    Storage Queue Data Message Sender on that one queue and no right on any job). Reads and deletes every message, answers
    each on its own (SI-JobRequests.ps1 for the whole design) and writes ONE line per message:
        JOB-REQUEST id=<id> job=<job> by=<who> result=<started|refused|failed> detail=<words>
    It needs no pipeline, no licence and no database: only the engine identity, the install's storage queue and ARM.
    Exit: 0 (every message answered, also when one was refused or failed), 2 the queue could not be read.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
try { Set-StrictMode -Off } catch { }
$siRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$say = { param([string]$Level, [string]$Message) Write-Host ('[{0}] {1}' -f $Level, $Message) -ForegroundColor $(if ($Level -eq 'WARN') { 'Yellow' } else { 'Gray' }) }

Write-Host '[STEP] SecurityInsight -- the jobs people asked for in the web app' -ForegroundColor Cyan
try {
    if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-AzRest.ps1') }
    if (-not (Get-Command -Name New-SIJobStartTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
    # the rest of the shared helpers' load chain (SUP-2026-00687: a function no loaded file defines fails the job at run time)
    if (-not (Get-Command -Name Get-SIKqlErrorSummary -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-KqlError.ps1') }
    if (-not (Get-Command -Name Get-SILogIngestToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-LogIngest.ps1') }
    if (-not (Get-Command -Name Get-SICertificateFromStore -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth/Find-SICertificate.ps1') }
    . (Join-Path $PSScriptRoot 'SI-JobRequests.ps1')
} catch {
    & $say 'WARN' ('the job requests could not be loaded ({0})' -f $_.Exception.Message)
    exit 2
}

$contract = Get-SIJobRequestsContract
# DATA-SI3-043: where the install's parts are comes from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, '..', '_shared', 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }
$account = "$([string]$global:SI_StorageAccount)".Trim(); if (-not $account) { $account = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key storageAccount }))".Trim() }
$sub = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsSubscriptionId }))".Trim()
$rg = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsResourceGroup }))".Trim()
$armApi = '2025-07-01'
$queue = $contract.Queue

$receive = {
    if (-not $account) { throw 'the install names no storage account (SI_StorageAccount)' }
    $all = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt 4; $i++) {
        $r = Invoke-SIStorageRequest -Method GET -Uri (Get-SIStorageUri -Account $account -Service queue -Path ("$queue/messages") -Query 'numofmessages=32&visibilitytimeout=120') -Headers @{ Accept = 'application/xml' } -AllowNotFound -What ("Read the queue '{0}'" -f $queue)
        if ($null -eq $r) { break }
        # #1356: one item per message (never the batch as one)
        $got = @(ConvertFrom-SIJobRequestQueueXml -Xml ([string]$r.Content) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        foreach ($m in $got) { $all.Add($m) }
        if ($got.Count -lt 32) { break }
    }
    $all.ToArray()
}
$remove = { param($m) Remove-SIQueueMessage -Account $account -Queue $queue -MessageId ([string]$m.Id) -PopReceipt ([string]$m.PopReceipt) }
$jobsPath = { '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $sub, $rg }
$installed = {
    if (-not $sub -or -not $rg) { throw 'where the install''s jobs are is not known (the install record names no subscription / resource group)' }
    @(Invoke-SIArm -Method GET -Path (& $jobsPath) -ApiVersion $armApi -List | ForEach-Object { [string]$_.name } | Where-Object { $_ -like 'caj-si-*' })
}
# d9d532f5 (framework RIGHTS-1 7b): THE QUEUE START -- a request for the updater, the image check or dbinit is forwarded as ONE
# request on that job's own queue (si-wake-*; this identity's only right there: Sender) once the queue start is on: the
# updater marks its receiver caj-si-updater-wake with the tag si-wake-queue = the account (this job has no database). The
# receiver starts the job as the updater identity, with its stored template; only the values its allow-list names pass
# (the updater: SI_UPDATER_MODE apply-settings; the image check and dbinit: none). Off = the start below, as before.
# Part B: the index build and asset tagging too (a Run now; no value passes for them) -- each only when the receiver is
# started by that job's own queue (its queue rule, written by the updater once the rights on the queue read back).
$wakeTargets = @{ 'caj-si-updater' = 'updater'; 'caj-si-image-check' = 'image-check'; 'caj-si-dbinit' = 'dbinit'
                  'caj-si-index-build' = 'index-build'; 'caj-si-asset-tagging' = 'asset-tagging' }
$wakeRead = @{ Done = $false; Account = ''; Queues = @() }
$wakeAccount = {
    if (-not $wakeRead.Done) {
        $wakeRead.Done = $true
        try {
            $wj = Invoke-SIArm -Method GET -Path ('{0}/caj-si-updater-wake' -f (& $jobsPath)) -ApiVersion $armApi -AllowNotFound
            $wt = if ($wj -and $wj.PSObject.Properties['tags'] -and $wj.tags -and $wj.tags.PSObject.Properties['si-wake-queue']) { "$($wj.tags.'si-wake-queue')".Trim().ToLowerInvariant() } else { '' }
            if ($wt -match '^[a-z0-9]{3,24}$') {
                $wakeRead.Queues = @($wj.properties.configuration.eventTriggerConfig.scale.rules | ForEach-Object { if ($_ -and $_.metadata) { [string]$_.metadata.queueName } } | Where-Object { $_ })
                $wakeRead.Account = $wt
            }
        } catch { $wakeRead.Account = ''; $wakeRead.Queues = @() }
    }
    [string]$wakeRead.Account
}
if (-not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-WakeSend.ps1') }
$start = {
    param([string]$Job, [System.Collections.IDictionary]$Env)
    if ($wakeTargets.ContainsKey($Job) -and (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) {
        $wa = & $wakeAccount
        if ($wa -and @($wakeRead.Queues) -ccontains [string](Get-SIWakeSendContract).Queues[$wakeTargets[$Job]]) {
            $tgt = $wakeTargets[$Job]; $mode = ''; $who = 'caj-si-job-requests'
            foreach ($k in @($Env.Keys)) {
                if ($tgt -eq 'updater' -and [string]$k -ceq 'SI_UPDATER_MODE') { $mode = [string]$Env[$k]; continue }
                # the web app's audit attribution (ChangeAttribution.JobEnv) is not carried: free text never reaches the
                # receiver; who asked goes in the request's "by" (said in the receiver's line), the correlation id stays here
                if ([string]$k -ceq 'SI_AUDIT_STARTED_BY') { if ("$($Env[$k])".Trim()) { $who = "$($Env[$k])".Trim() }; continue }
                if ([string]$k -ceq 'SI_AUDIT_CID') { continue }
                throw ('{0} is started through its queue, which takes no {1}' -f $Job, $k)
            }
            $wr = Send-SIWakeRequest -Account $wa -Target $tgt -Mode $mode -By $who -Reason 'a person asked in the web app' -Send { param($wq, $wt) $null = Send-SIQueueMessage -Account $wa -Queue $wq -Text $wt }
            if (-not $wr.Ok) { throw $wr.Why }
            return $wr.Line
        }
    }
    $path = '{0}/{1}' -f (& $jobsPath), $Job
    $body = [ordered]@{}
    if ($Env -and $Env.Count) {
        $j = Invoke-SIArm -Method GET -Path $path -ApiVersion $armApi
        if ($null -eq $j) { throw ('{0} is not a job of this install' -f $Job) }
        $body = New-SIJobRequestStartBody -Job $j -Env $Env -What $Job
    }
    $asked = [datetime]::UtcNow
    # (sent again only after a refusal: the rule of Invoke-SIAzRestRequest)
    try { $r = Invoke-SIArm -Method POST -Path ($path + '/start') -ApiVersion $armApi -Body $body }
    catch {
        # no answer, or a fault of Azure's own, does not say that nothing started: the job's executions are looked at, and the
        # one that began is the answer. Never a second start on a guess.
        $startErr = $_; $said = if ($startErr.Exception.PSObject.Properties['Response']) { $startErr.Exception.Response } else { $null }
        $code = if ($said) { [int]$said.StatusCode } else { -1 }
        if ($code -notin 0, 408 -and $code -lt 500) { throw $startErr }
        foreach ($wait in 0, 3, 6) {
            if ($wait) { Start-Sleep -Seconds $wait }
            try { $x = Select-SIJobRequestStarted -Executions @(Invoke-SIArm -Method GET -Path ($path + '/executions') -ApiVersion $armApi -List) -SinceUtc $asked } catch { $x = '' }
            if ($x) { return $x }
        }
        throw $startErr
    }
    $n = ''
    if ($r) { if ($r.PSObject.Properties['name']) { $n = [string]$r.name }; if (-not $n -and $r.PSObject.Properties['id'] -and $r.id) { $n = ([string]$r.id -split '/')[-1] } }
    $n
}

# #1672: the engine's own jobs (they carry exactly this job's identity), read once when a request needs them
$scope = {
    if (-not $sub -or -not $rg -or -not (Get-Command -Name Get-SIEngineJobScope -ErrorAction SilentlyContinue)) { return $null }
    Get-SIEngineJobScope -Jobs @(Invoke-SIArm -Method GET -Path (& $jobsPath) -ApiVersion $armApi -List) -OwnJob $contract.Job
}
$r = Invoke-SIJobRequestsJob -Receive $receive -Remove $remove -Installed $installed -Start $start -NowUtc ([datetime]::UtcNow) -Say $say -Scope $scope
exit $r.ExitCode
