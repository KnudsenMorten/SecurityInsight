#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight -- the pipeline runner (#269, #306). One wake-up: the queued runs of the install's pipeline, one after
    the other, each stage when the stage before it has ended, each step when the step before it has ended.

.DESCRIPTION
    The Daily pipeline = Collect -> Correlate -> Deliver (config\job-flow.locked.json). A schedule belongs to the
    pipeline; "Run now" works on the pipeline, on one stage or on one step. Nothing ever runs over anything else: every
    run -- scheduled or Run now -- takes the install's ONE lock; a request that finds it
    busy waits in the queue (engine\_shared\SI-Pipeline.ps1).

    The runner is the job caj-si-flow: its timer wakes it every 5 minutes. Each step's Container Apps job is started
    through Azure Resource Manager as the job's own identity (Container Apps Jobs Contributor on the jobs' resource group
    -- Bootstrap grants it), and polled until it ends. (The server route -- a scheduled task and the launchers -- is gone,
    DATA-SI3-B007.)

    Everything lives in the settings database only (DATA-SI3-B004, framework DATA-IN-SQL-1): the definition (cfg.JobFlow,
    written by Operations > Jobs; none stored = the default pipeline over the jobs that are installed), the run record
    (cfg.FlowRun + cfg.FlowStepRun), the lock and the queue (cfg.PipelineLock + cfg.PipelineQueue). Without the database
    the runner does nothing (one ERROR line, exit 1). A schema-1 flow is read as a pipeline (migrated in memory, lossless).
    Mode 'schedules' = the jobs run on their own timers: the schedule does nothing here (a request made explicitly still
    runs). Plus one run-health row per
    step and per run (SI_RunHealth_CL; Engine 'flow' / 'flow:<step>'), the audit trail (Pro: job.flow.run) and ONE
    telemetry run per run (#226).

    Environment (a container; the web app sets them on one execution): SI_FLOW_DRAIN=1 (run what waits in the queue
    now), SI_FLOW_FORCE=1 (Run the pipeline now), SI_FLOW_STAGE=<stage>, SI_FLOW_STEP=<job>, SI_FLOW_FROM_STEP=<job>
    (re-run from that step), SI_FLOW_TRIGGER (schedule | manual), SI_AUDIT_STARTED_BY (who asked).
    CANCEL THE RUNNING RUN (#700): SI_FLOW_CANCEL=1 with SI_FLOW_CANCEL_REASON=<why> (required) and SI_AUDIT_STARTED_BY
    (who), optionally SI_FLOW_CANCEL_RUN=<run id> -- the run is marked cancelled (never resumed), its running job
    executions are stopped, the lock is released at once and the cancel is on the audit trail; this execution then ends
    (the next queued request starts on the next wake-up). Web app: Operations > Jobs, "Cancel this run". Support: start
    caj-si-flow once with these values.
    Exit 0: every run succeeded, or there was nothing to do (or it waits in the queue), or its only failures were steps
    Microsoft throttled (#532, THROTTLE-IS-NORMAL); 1: a run failed or stopped.
#>
[CmdletBinding()]
param(

    [string]$FromStep = $env:SI_FLOW_FROM_STEP,
    [string]$Stage = $env:SI_FLOW_STAGE,
    [string]$Step = $env:SI_FLOW_STEP,
    [switch]$Force,
    [string]$Trigger = $(if ($env:SI_FLOW_TRIGGER) { $env:SI_FLOW_TRIGGER } else { 'schedule' }),
    # who asked for a Run now (the web app passes the person)
    [string]$RequestedBy = $(if ($env:SI_AUDIT_STARTED_BY) { $env:SI_AUDIT_STARTED_BY } else { '' }),

    # 3.1.66 (moved on purpose 2026-12-01: owner 'if they block time let them go too'): 10 s, was 30 -- a step that ended
    # starts the next one up to 20 s sooner; one execution read per running step per poll (well within ARM's read rate)
    [int]$PollSeconds = 10,
    # #700: cancel the running pipeline run (and nothing else) -- who asks is -RequestedBy, why is -CancelReason (required)
    [switch]$Cancel,
    [string]$CancelReason = $env:SI_FLOW_CANCEL_REASON,
    [string]$CancelRun = $env:SI_FLOW_CANCEL_RUN
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$siRoot = Split-Path -Parent (Split-Path -Parent $here)
. (Join-Path $siRoot 'engine/_shared/SI-JobFlow.ps1')
if (-not $Force -and "$env:SI_FLOW_FORCE" -in @('1', 'true', 'yes')) { $Force = $true }
if (-not $Cancel -and "$env:SI_FLOW_CANCEL" -in @('1', 'true', 'yes')) { $Cancel = $true }
# #1063 (3.0.30): A WAKE-UP DURING A RUN ONLY DOES THE HOUSEKEEPING. The container entry sets SI_FLOW_HOUSEKEEPING_ONLY=1
# when this execution woke up while another flow execution (the running run's runner) still runs (its execution guard,
# FlowBusy): the clean-up of old collections' rows below runs (paced, the lease, the running run's -RaRunning / -JobRunning),
# then this wake-up ends -- nothing else: no request, trigger change, publish, lock or queue. Before 3.0.30 the entry ended
# such a wake-up at once, so the in-run clean-up (#1063 (a)) never ran at an install whose runs go back to back.
$housekeepingOnly = ("$env:SI_FLOW_HOUSEKEEPING_ONLY" -in @('1', 'true', 'yes')) -and -not ($Cancel -or $Force -or $Stage -or $Step -or $FromStep)
# #700: the version this runner runs -- recorded on every new run, so the updater can tell a run of another version
$siVersion = ''
try { $vf = Join-Path $siRoot 'VERSION'; if (Test-Path -LiteralPath $vf) { $siVersion = ([IO.File]::ReadAllText($vf)).Trim() } } catch { $siVersion = '' }

$say = { param($Level, $Message) $c = switch ($Level) { 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Gray' } }; Write-Host ('[pipeline] {0}' -f $Message) -ForegroundColor $c }

# ---- the settings database (definition + run records + lock + queue + audit) -- the ONLY store (DATA-SI3-B004/B007) ----
# Every install has it (#750 (a)); the run record, the lock and the queue were kept in the storage account or a file when it
# was missing -- that route is gone: without the database the runner does nothing (one ERROR line, exit 1).
$proStore = $null
if (-not ([string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase)) {
    & $say 'ERROR' 'this runner has no database pointer (SI_SQL_SERVER / SI_SQL_DATABASE) -- its runs, lock and queue live only in the settings database, so NOTHING is run. Run the update (it writes the pointer onto every job), or start the job plainly.'
    exit 1
}
. {
    try {
        # The database store comes from the settings layer (engine/pro-settings/SI-ProSettings.ps1), which BOTH editions ship
        # (#750 (a)): the Community edition has the database and the web app, so its runs, lock, queue ("Run now") and
        # definition (Operations > Jobs) live there too. It used to come from the connector registry helper, which only the
        # Pro package carries -- the Community env 4 install (2026-10-28) ran its pipeline on the blob store while the web
        # app read an empty cfg.FlowRun / cfg.PipelineQueue. SI-CommunityPayload now refuses that dependency here.
        if (-not (Get-Command -Name New-SIProSettingsStore -ErrorAction SilentlyContinue)) {
            $ps = Join-Path $siRoot 'engine/pro-settings/SI-ProSettings.ps1'
            if (Test-Path -LiteralPath $ps) { . $ps }
        }
        if (Get-Command -Name New-SIProSettingsStore -ErrorAction SilentlyContinue) {
            $first = { param([object[]]$v) foreach ($x in $v) { if (-not [string]::IsNullOrWhiteSpace([string]$x)) { return [string]$x } }; '' }
            $proStore = New-SIProSettingsStore -Server ([string]$global:SI_ProSqlServer) -Database ([string]$global:SI_ProSqlDatabase) `
                -AppId (& $first @($global:SI_SPN_AppId, $global:HighPriv_Modern_ApplicationID_Azure)) `
                -TenantId (& $first @($global:SI_SPN_TenantId, $global:AzureTenantId)) `
                -CertThumbprint (& $first @($global:SI_SPN_CertThumbprint, $global:HighPriv_Modern_CertificateThumbprint_Azure))
        }
        $au = Join-Path $siRoot 'engine/pro-settings/SI-Audit.ps1'
        if ($proStore -and (Test-Path -LiteralPath $au) -and -not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { . $au }
    } catch { & $say 'ERROR' ('the settings database could not be opened ({0}) -- NOTHING is run (the runs, the lock and the queue live only there); the next wake-up tries again' -f $_.Exception.Message); exit 1 }
}
if (-not $proStore) { & $say 'ERROR' 'the settings database could not be opened (engine/pro-settings/SI-ProSettings.ps1 is missing) -- NOTHING is run'; exit 1 }

# ---- the seams: ARM ----
# DATA-SI3-043: where the jobs are comes from the install record (cfg.InstallState 'InstallNames'), read over the store
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1') }
$sub = Get-SIInstallTopology -Key jobsSubscriptionId -Store $proStore; if (-not $sub) { $sub = [string]$global:SI_AzSubscriptionId }
$rg  = Get-SIInstallTopology -Key jobsResourceGroup -Store $proStore; if (-not $rg) { $rg = [string]$global:SI_Bootstrap_ResourceGroupName }
if (-not $sub -or -not $rg) { throw 'the pipeline does not know where its jobs are: the install record names no subscription / resource group (the update records them)' }
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-AzRest.ps1') }
$seams = New-SIJobFlowArmSeams -SubscriptionId $sub -ResourceGroup $rg
# the plain ARM seams, kept: collecting in parts wraps $seams below, and the wrapper has no Arm / Base of its own
$armSeams = $seams
# RIGHTS-1 7b: which jobs are the engine's own / started through their queue (loaded at this file's scope)
if (-not (Get-Command -Name Test-SIEngineJobQueueStart -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-EngineJobScope.ps1') }
# (framework UPDATE-NOW point 8) an execution started without the job's own environment has no pointer: the entry point
# stops it before this runner (container/_shared/SI-ContainerConfig.ps1, Resolve-SIContainerPointer).
# the runner's own health check, on a run somebody asked for (a scheduled wake-up proves the timer is on): "neither mode"
# -- caj-si-flow without its timer and no job of the pipeline on its own -- means nothing runs by itself. Said plainly;
# every update repairs it (Invoke-SIJobOrchestrationRepair).
if (-not $Cancel -and ($Force -or $Stage -or $Step -or $FromStep -or "$env:SI_FLOW_DRAIN" -in @('1', 'true', 'yes'))) {
    try {
        # every page (Azure lists 20 jobs a page -- a job on page 2 counts too)
        $armJobs = New-Object System.Collections.Generic.List[object]; $p = $seams.Base; $pg = 0
        while ($p -and $pg -lt 50) { $r = & $seams.Arm 'GET' $p $null; $pg++; foreach ($v in @($r.value)) { if ($v) { $armJobs.Add($v) } }; $p = if ($r -and $r.PSObject.Properties['nextLink'] -and $r.nextLink) { [string]$r.nextLink } else { $null } }
        $nm = Test-SIJobOrchestrationNeitherMode -Jobs (ConvertTo-SIJobFlowTriggerList -ArmJobs $armJobs.ToArray())
        if ($nm.Neither) { & $say 'WARN' ('{0} -- this run was started by hand; the next update switches the install to the pipeline (now: setup\Switch-SIJobOrchestration.ps1 -Mode flow -Apply)' -f $nm.Why) }
    } catch { }
}
$installed = @()
try { $installed = @($seams.List() | Where-Object { $_ -like 'caj-si-*' }) } catch { & $say 'WARN' ('the jobs could not be listed ({0})' -f $_.Exception.Message) }
# #475: KEDA for the Collect stage -- an engine with a producer job runs as producer + workers, and its step follows the
# run's parts (Add-SIJobFlowCollectParts); the engine counts as installed by its producer
$producers = @($installed | Where-Object { $_ -match '^caj-si-.+-producer$' })
if ($producers.Count -and [string]$global:SI_StorageAccount) {
    if (-not (Get-Command -Name New-SICollectBlobStore -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-CollectParts.ps1') }
    $seams = Add-SIJobFlowCollectParts -Seams $seams -Store (New-SICollectBlobStore -Account ([string]$global:SI_StorageAccount)) -ProducerJobs $producers
    # #576: a running collection in parts shows its parts done of all on Operations > Jobs (best effort, never fails a poll)
    if ($proStore) {
        try {
            if (-not (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-StepPhase.ps1') }
            $seams.Progress = { param($PKey, $PExec, $PDone, $PTotal) Write-SIStepProgress -Invoke $proStore.Invoke -Job ([string]$PKey) -Execution ([string]$PExec) -Phase 'collecting in parts' -Done $PDone -Total $PTotal }
        } catch { & $say 'WARN' ('the collection''s progress is not shown in this run ({0})' -f $_.Exception.Message) }
    }
    foreach ($p in $producers) { $base = $p -replace '-producer$', ''; if ($installed -notcontains $base) { $installed += $base } }
    & $say 'INFO' ('collect in parts (producer + workers): {0}' -f ((@($producers | ForEach-Object { ($_ -replace '^caj-si-', '') -replace '-producer$', '' })) -join ', '))
}

# ---- CR8 step 2, SIGNED REQUESTS ENFORCED (framework 12.11f item 2, OPEN-04): FIRST, before anything acts -- the people's
# changes verified against their signed Entra tokens (signature, issuer, audience, time, person). OBSERVE ONLY at every install
# until a SuperAdmin there signs the adoption of the configuration the runner recorded (owner 2026-11-04, framework
# REQUIREMENTS.md:64-65): what would be refused is reported, nothing is held. Once adopted, a change made in the web app
# without a verified signed request HOLDS every NEW pipeline run (a running run is never stopped) and the web app's job
# trigger / start requests wait; a resend into a connector without one is refused. On the audit trail. A failed check holds nothing.
$signedHold = @{ Text = '' }
if ($proStore -and -not $housekeepingOnly) {
    try {
        $sgr = Join-Path $siRoot 'engine/_shared/SI-SignedRequests.ps1'
        if (Test-Path -LiteralPath $sgr) {
            . $sgr
            # 3.1.122: a hold is told as a guard event (page, mail, Invardia); without the guard code the hold is the same, only not told
            if (-not (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue)) { try { . (Join-Path $siRoot 'engine/_shared/SI-Guard.ps1') } catch { & $say 'WARN' ('signed requests: a hold is not told as a guard event ({0})' -f $_.Exception.Message) } }
            $sgTenant = @([string]$global:SI_SPN_TenantId, [string]$global:AzureTenantId, [string]$env:SI_TENANT_ID) | Where-Object { $_ } | Select-Object -First 1
            $sgRes = Invoke-SISignedRequestEnforcement -Invoke $proStore.Invoke -TenantId ([string]$sgTenant) -Audience ([string]$global:SI_Web_SignInClientId) -Version $siVersion -Log $say
            if ($sgRes -and $sgRes.Hold) { $signedHold.Text = [string]$sgRes.Hold }
        }
    } catch { & $say 'WARN' ('signed requests: not checked in this wake-up ({0})' -f $_.Exception.Message) }
}
# ---- framework UPDATE-NOW: A FORCED UPDATE HOLDS NEW RUNS (engine\_shared\SI-ForceUpdate.ps1). From the moment the updater's
# forced path starts waiting for the running run (v4, 2026-12-23: it never cancels it -- the run that is going goes on and is
# resumed as always) until its update is installed and read back, cfg.InstallState 'UpdateForce' holds every NEW run
# (schedule, catch-up, Run now -- the queue loop's -StartHold, as the signed-request hold) and the job trigger / start
# requests wait. Never a person's cancel (SI_FLOW_CANCEL), never for ever: a hold past its time holds nothing and is a
# WARNING. A hold that cannot be read holds nothing.
$forceHold = $false
if ($proStore -and -not $housekeepingOnly -and -not $Cancel) {
    try {
        $fuf = Join-Path $siRoot 'engine/_shared/SI-ForceUpdate.ps1'
        if (Test-Path -LiteralPath $fuf) {
            if (-not (Get-Command -Name Read-SIForceUpdateHold -ErrorAction SilentlyContinue)) { . $fuf }
            $fh = Read-SIForceUpdateHold -Invoke $proStore.Invoke
            if ($fh.Held) { $forceHold = $true; if (-not $signedHold.Text) { $signedHold.Text = [string]$fh.Text }; & $say 'INFO' $fh.Text }
            elseif ($fh.Expired) { & $say 'WARN' $fh.Text }
        }
    } catch { & $say 'WARN' ('forced update: whether new runs are held was not read in this wake-up ({0}) -- nothing is held' -f $_.Exception.Message) }
}
# ---- CR8 (framework 12.11f item 1): the job trigger changes the web app ASKED for (it holds start-only rights on the jobs)
# -- applied first, as this job's own identity, the trigger and tags only, read back, each row recorded. Never stops the run.
# They wait while a change without a verified signed request holds the pipeline (above), and while a forced update holds it.
if ($signedHold.Text) { & $say 'INFO' $(if ($forceHold -and $signedHold.Text -match '^a forced update') { 'job trigger and job start requests wait while a forced update holds the pipeline' } else { 'job trigger and job start requests wait while the pipeline is held for a change without a verified signed request' }) }
if ($proStore -and $armSeams -and -not $housekeepingOnly -and -not $signedHold.Text) {
    try {
        $jtr = Join-Path $siRoot 'engine/_shared/SI-JobTriggerRequests.ps1'
        if (Test-Path -LiteralPath $jtr) {
            . $jtr
            # RIGHTS-1 7b part B: the rows of the jobs of another identity are LEFT for the updater (it holds the job
            # rights); a fresh one asks it for an apply-settings run -- through si-wake-updater when the queue start is on,
            # else the updater started as before
            $qsJobs = @((Get-SIEngineJobScopeContract).QueueStart)
            $null = Invoke-SIJobTriggerRequests -Invoke $proStore.Invoke -Arm $armSeams.Arm -Base $armSeams.Base -Installed @($armSeams.List() | Where-Object { $_ -like 'caj-si-*' }) -Log $say -ExceptJobs $qsJobs
            try {
                $left = [int](@(& $proStore.Invoke (Get-SIJobTriggerLeftSql -Jobs $qsJobs) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['N'] } elseif ($_ -and $_.PSObject.Properties['N']) { $_.N } })[0])
                if ($left -gt 0) {
                    if (-not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-WakeSend.ps1') }
                    $jtAcct = Get-SIWakeAccount -Invoke $proStore.Invoke
                    if ($jtAcct) {
                        $jtW = Send-SIWakeRequest -Account $jtAcct -Target 'updater' -Mode 'apply-settings' -By 'caj-si-flow' -Reason 'job schedule changes wait for the updater' -Send { param($wq, $wt) $null = Send-SIQueueMessage -Account $jtAcct -Queue $wq -Text $wt }
                        if ($jtW.Ok) { & $say 'INFO' ('job trigger requests: {0} change(s) of a job of another identity -- the updater applies them ({1})' -f $left, $jtW.Line) }
                        else { & $say 'WARN' ('job trigger requests: the updater could not be asked ({0}) -- its next run applies them' -f $jtW.Why) }
                    } else {
                        if (-not (Get-Command -Name New-SIUpdateNowStartTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
                        if (-not (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1') }
                        $jtUpd = Get-SIInstallName -Role updater -Record (Read-SIInstallNamesRecord -Store $proStore)
                        if (-not "$jtUpd".Trim()) { $jtUpd = 'caj-si-updater' }
                        $jtJob = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $jtUpd) $null
                        $null = Add-SIDirectStartMark -Invoke $proStore.Invoke -Target 'updater' -LimitSeconds ((Get-SIWakeSendSeconds -Name NoteSeconds))
                        $null = & $armSeams.Arm 'POST' ('{0}/{1}/start' -f $armSeams.Base, $jtUpd) (New-SIUpdateNowStartTemplate -Job $jtJob -Mode 'apply-settings')
                        & $say 'INFO' ('job trigger requests: {0} change(s) of a job of another identity -- the updater was started to apply them' -f $left)
                    }
                }
            } catch { & $say 'WARN' ('job trigger requests: the updater could not be asked for the changes of the jobs of another identity ({0}) -- its next run applies them' -f $_.Exception.Message) }
        }
    } catch { & $say 'WARN' ('job trigger requests: not applied in this wake-up ({0})' -f $_.Exception.Message) }
}
# ---- #1292 (SECURE-WEB-1): the starts a person asked for that the web app cannot make itself (it holds no job right) --
# today the connector page's ServiceNow check. Started here as this job's own identity with a plain start (no override)
# and bound to the request, so the job takes its values (engine\_shared\SI-JobStartRequest.ps1). ALSO in a wake-up during a
# run: the check is the mail job outbox-only, it sends nothing and never touches the running run; while the mail job itself
# runs, the request waits for a later wake-up. A request names the FULL job name; the seam's Start takes the plain key (3.1.97, #1695).
if ($proStore -and $armSeams -and -not $signedHold.Text) {
    try {
        $jsr = Join-Path $siRoot 'engine/_shared/SI-JobStartRequest.ps1'
        if (Test-Path -LiteralPath $jsr) {
            if (-not (Get-Command -Name Invoke-SIJobRunnerStarts -ErrorAction SilentlyContinue)) { . $jsr }
            $rsSeams = $armSeams
            $null = Invoke-SIJobRunnerStarts -Invoke $proStore.Invoke -Installed @($armSeams.List() | Where-Object { $_ -like 'caj-si-*' }) -Log $say `
                -Start { param($j) $rsSeams.Start((Get-SIJobFlowKey $j)) } `
                -Running { param($j) $ex = & $rsSeams.Arm 'GET' ('{0}/{1}/executions' -f $rsSeams.Base, $j) $null
                           [bool]@(@($ex.value) | Where-Object { $_ -and [string]$_.properties.status -in 'Running', 'Processing' }).Count }
        }
    } catch { & $say 'WARN' ('the starts people asked for: not made in this wake-up ({0}) -- the next one tries again' -f $_.Exception.Message) }
}

# ---- the definition ----
$pipeDefinition = $null; $source = ''
$sqlFlow = New-SIJobFlowSqlStore -Invoke $proStore.Invoke
if ($sqlFlow) {
    try { $row = $sqlFlow.ReadDefinition(); if ($row) { $pipeDefinition = ConvertFrom-SIJobFlowJson -Json $row.Json; if ($row.Mode) { $pipeDefinition.Mode = $row.Mode.ToLowerInvariant() }; $source = 'the Pro database (cfg.JobFlow)' } }
    catch { & $say 'WARN' ('cfg.JobFlow could not be read ({0}) -- apply the Pro database schema again (it only adds)' -f $_.Exception.Message) }
}

if (-not $pipeDefinition) { $pipeDefinition = New-SIDefaultJobFlow -Installed $installed; $source = 'the default pipeline' }
& $say 'INFO' ('{0}: {1} -- {2} stage(s), {3} step(s), runs {4}' -f $pipeDefinition.Name, $source, @(Get-SIPipelineStages -Definition $pipeDefinition).Count, @($pipeDefinition.Steps).Count, (Get-SIJobFlowCadenceText -Definition $pipeDefinition))
$tzCheck = Resolve-SIPipelineTimeZone (Get-SIPipelineTimeZoneId $pipeDefinition)
if ($tzCheck.Fallback) { & $say 'WARN' $tzCheck.Why }
if ($pipeDefinition.PSObject.Properties['Migrated'] -and $pipeDefinition.Migrated) {
    & $say 'INFO' ('the stored pipeline was brought up to date as it was read (saving it on Operations > Jobs stores it so):')
    foreach ($n in @($pipeDefinition.MigrationNotes)) { & $say 'INFO' ('  ' + $n) }
}

# ---- what was asked (a Run now) ----
$pipeRequest = $null
$who = if ($RequestedBy) { $RequestedBy } else { '' }
# 3.1.109 (live 2026-12-20): the request names the job execution that asks -- a retried replica of it (the platform replaced
# the pod) finds that execution's row and queues nothing again (Enqueue: SameExecution). A VM has no execution name: as before.
$pipeExecution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME
if ($Step) { $pipeRequest = New-SIPipelineRequest -Scope step -Target $Step -Trigger 'manual' -RequestedBy $who -Execution $pipeExecution }
elseif ($Stage) { $pipeRequest = New-SIPipelineRequest -Scope stage -Target $Stage.ToLowerInvariant() -Trigger 'manual' -RequestedBy $who -Execution $pipeExecution }
elseif ($FromStep) { $pipeRequest = New-SIPipelineRequest -Scope from-step -Target $FromStep -Trigger 'manual' -RequestedBy $who -Execution $pipeExecution }
elseif ($Force) { $pipeRequest = New-SIPipelineRequest -Scope pipeline -Trigger $(if ($Trigger -eq 'schedule') { 'manual' } else { $Trigger }) -RequestedBy $who -Execution $pipeExecution }
# ---- ONE TRUSTED RUN (owner 2026-10-19: "we need the views to use last know good run"): the web app shows ONE published
# run, and it moves only here -- since 3.1.88 (#1650, owner 2026-12-09 "a") as soon as the data sync step of a whole-pipeline
# run succeeds and every earlier step succeeded (the step hook below; the daily mail and the verification no longer hold it
# back), else at the end of a run of the whole pipeline that is trusted (every step succeeded, the data sync and the
# verification included; the database checks the run's own data: engine/_shared/data-sql/SI-DataPublishedRun.ps1).
# The seam is the database the web app reads (the data database when it is its own). Never stops the pipeline.
$publishSql = $null
if ([string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase -and -not $housekeepingOnly) {
    try {
        . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataPublishedRun.ps1')
        . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataFindingsFirst.ps1')
        . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataStatistics.ps1')
        if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/data-model/SI-RecordSql.ps1') }
        $pubSrv = if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { [string]$global:SI_ProSqlServer }
        $pubDb = if ([string]$global:SI_Pro_DataSqlDatabase) { [string]$global:SI_Pro_DataSqlDatabase } else { [string]$global:SI_ProSqlDatabase }
        $publishSql = New-SIRecordSqlInvoke -Server $pubSrv -Database $pubDb
        # #1159 (live 2026-11-09/10, four large installs): the seam above hands out no connections (no SIConnectionInfo), so the
        # copies of the published run were refreshed by the database's procedure in ONE silent call -- no beat, no line -- and a
        # large install's runner was stopped as dead 15 minutes into it, every later wake-up 30 minutes into the same call. The
        # data seam carries SIConnectionInfo: the engine's range driver then refreshes range by range, beats the lock after every
        # range and says its progress (Invoke-SIPublishedCopyRefresh). Not there = the seam above, as before.
        try {
            if (-not (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) {
                . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataModel.ps1')
                . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataSql.ps1')
            }
            $publishSql = New-SIDataSqlInvoke -Server $pubSrv -Database $pubDb -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint
        } catch { & $say 'WARN' ('the copies the pages show are refreshed in one call in this wake-up ({0})' -f $_.Exception.Message) }
    } catch { & $say 'WARN' ('the run the web app shows is not moved by this wake-up ({0}) -- it keeps the last trusted run' -f $_.Exception.Message) }
}
# 2026-11-05 (owner: "Fix code + refresh now"): the pages never wait for a statistic -- the database updates a stale one in the
# background (engine/_shared/data-sql/SI-DataStatistics.ps1). One read when it is on already; set where the database's procedure
# may change the database (made by setup's admin), left as it is where it may not (made by the updater). Says nothing.
$statsOn = [bool](Get-Command -Name Invoke-SIDataStatisticsRefresh -ErrorAction SilentlyContinue)
if ($publishSql -and $statsOn) { $null = Invoke-SIDataStatisticsRefresh -Invoke $publishSql -AsyncOnly -Log $say }

# ---- THE WAKE-UP'S OWN BEAT (live 2026-11-09/10, four large installs: a wake-up refreshed the copies the pages show in one long
# call before it took the queue or the waiting update, never beat, and was stopped as dead 30 minutes after its start -- every
# 30 minutes, for 19 hours at one install). NO FRESH BEAT = DEAD (engine\_shared\SI-ExecutionLiveness.ps1): every long piece of
# a wake-up beats a lock row that names this execution, at most once a minute, on progress only (a hung piece stops beating).
#   * a wake-up during a run (housekeeping only): the clean-up's row 'housekeeping', taken by the container entry as its first act;
#   * a full wake-up: its own row 'wakeup', taken here first and beaten through the upkeep after the queue (judged as a
#     clean-up: it never holds another wake-up back). While it runs the queue, the install lock beats for it.
# Released at the end. Function blocks, not names: the beat runs inside closures that cannot see this script's functions.
$wkHolder = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME
$wkLock = if ($housekeepingOnly) { 'housekeeping' } else { 'wakeup' }
$wkWhat = if ($housekeepingOnly) { 'clean-up of old data' } else { 'the wake-up''s upkeep: the copies the pages show, the clean-up of old data' }
$wkBeatFn = ${function:Update-SIExecutionLockBeat}; $wkEnterFn = ${function:Enter-SIExecutionLock}
$wkState = @{ Store = $null; Held = $false; Last = [datetime]::MinValue }
if ($wkHolder -and $wkBeatFn -and -not $Cancel) {
    try {
        $wkState.Store = New-SIExecutionLockStore -Invoke $proStore.Invoke
        if ($wkState.Store) {
            $wkState.Held = if ($housekeepingOnly) { [bool](& $wkBeatFn -Store $wkState.Store -Lock $wkLock -Holder $wkHolder -What $wkWhat) }
                            else { [bool](& $wkEnterFn -Store $wkState.Store -Lock $wkLock -Holder $wkHolder -What $wkWhat) }
            if ($wkState.Held) { $wkState.Last = [datetime]::UtcNow }
        }
    } catch { $wkState.Held = $false }
}
$wkBeat = {
    if (-not $wkState.Store -or -not $wkState.Held -or ([datetime]::UtcNow - $wkState.Last).TotalSeconds -lt 60) { return }
    try { if (& $wkBeatFn -Store $wkState.Store -Lock $wkLock -Holder $wkHolder -What $wkWhat) { $wkState.Last = [datetime]::UtcNow } } catch { }
}.GetNewClosure()
$wkRelease = { if ($wkState.Store -and $wkState.Held) { Exit-SIExecutionLock -Store $wkState.Store -Lock $wkLock -Holder $wkHolder; $wkState.Held = $false } }

# ---- THE UPKEEP (Invoke-SIPipelineUpkeep): a full wake-up runs it AFTER the queue and the update hand-off (Get-SIPipelineUpkeepDecision);
# a wake-up during a run runs only the clean-up.
# (a) the copies the pages show (#881): the published run's copies caught up when they are older than it, range by range, each
#     range beating the wake-up's row; an install with complete data and NOTHING published yet is published once, here
#     (SUP-2026-00204; the schema apply cannot: it runs as the updater, without EXECUTE). A run's end moves only the pointer --
#     its copies follow here, after the lock was released and a waiting update was started.
# #1489 THE CLOSE-OUT IS TIMED: each part of the upkeep (the copies, the statistics, the clean-up) and each copy the pages show
# is a row of cfg.StepPhaseTime (Job 'flow', this execution), with the database's peak data read and log write while it ran
# (engine\_shared\SI-StepPhase.ps1). Written to the settings database, the peak read from the data database. Measurement
# only: silent, never fails the wake-up. A plain block (called inside the upkeep and the copy refresh: it finds these here).
$siUpPhaseWrite = $null; $siUpPhaseRead = $publishSql
if ($proStore) {
    if (-not (Get-Command -Name Write-SIStepPhaseDbPeak -ErrorAction SilentlyContinue)) { $spf = Join-Path $siRoot 'engine/_shared/SI-StepPhase.ps1'; if (Test-Path -LiteralPath $spf) { try { . $spf } catch { } } }
    $siUpPhaseWrite = $proStore.Invoke
}
$upkeepPhase = {
    param([string]$Name, [double]$Seconds, [long]$Rows = -1)
    if (-not $siUpPhaseWrite -or -not (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue)) { return }
    try {
        $null = Write-SIStepPhase -Invoke $siUpPhaseWrite -Job 'flow' -Phase $Name -Seconds $Seconds -Rows $Rows
        if ($siUpPhaseRead -and (Get-Command -Name Write-SIStepPhaseDbPeak -ErrorAction SilentlyContinue)) { $null = Write-SIStepPhaseDbPeak -Invoke $siUpPhaseWrite -Read $siUpPhaseRead -Job 'flow' -Phase $Name -Seconds $Seconds -Log $say }
    } catch { }
}
$upkeepPhaseArgs = @{ Phase = $upkeepPhase }
$upkeepCatchUp = { param($Beat) if ($publishSql) { $null = Invoke-SIDataPublishRun -Invoke $publishSql -Source update -SolutionVersion $siVersion -Log $say -Beat $Beat @upkeepPhaseArgs } }
# (b) 2026-11-05 STATISTICS KEPT FRESH (engine/_shared/data-sql/SI-DataStatistics.ps1): ONE refresh after a run, ONLY AFTER its
#     publish and the copies (Invardia, framework owner: the pages move to a run only at the publish), table by table, beaten
#     between tables. An update that waits goes first: the updater was started, and the upkeep is left to the next wake-up.
#     #1210: a pass through every table is recorded in the settings database (cfg.InstallState 'StatisticsRefresh') -- the
#     heartbeat sends its time as Database.statsRefreshedUtc (Invardia's check PERF-01).
$statsRecord = if ($proStore) { $proStore.Invoke } else { $null }
# (its result is the part's answer: the upkeep's phase row counts the statistics it refreshed -- #1489)
# 3.1.86 (framework SQL-STATS): -Resume -- the pass keeps its place after every table and a pass cut off goes on from it
$upkeepStats = { param($Beat) if ($publishSql -and $statsOn) { Invoke-SIDataStatisticsRefresh -Invoke $publishSql -When 'after the run, once the pages moved to it' -Log $say -Beat $Beat -RecordInvoke $statsRecord -Resume } }
# 3.1.86: is the full pass OWED (a data sync started after the last pass that went through every table -- a cancelled run's
# included)? Read once, only by a wake-up that does the upkeep; a read that fails = not owed (the pass after a run, as before)
$statsOwedRead = { if (-not ($publishSql -and $statsOn -and $statsRecord)) { return $false }; try { [bool](Test-SIDataStatisticsPassOwed -State (Read-SIDataStatisticsPassState -Invoke $statsRecord)) } catch { $false } }
# #1640 (3.1.88, framework SQL-STATS): THE ASSET BUILD REWRITES THE MERGED ASSETS' TABLES (sidata.Ci, CiRecord, CiBuildStage ...)
# -- only the data sync marked the full pass owed and refreshed what it rewrote, so a run that never reached its data sync left
# those tables stale. The runner now (a) marks the pass owed when the asset build STARTS, and (b) when it has ENDED (succeeded or
# failed after it started) refreshes the stale tables at once, before the next step starts: one table per call, a tenth of the
# build's own time as its budget (at least a minute; the rest goes to the full pass), the run's lock beaten after every table.
# Never fails a step (the step hook catches everything). The run block fills in the lock's control and holder (Control / Holder).
$siStepStats = @{ Map = $null; Control = $null; Holder = ''; RunStore = $null }
# #1650 (3.1.88): the runs this process has decided the early publish for (published, already shown, or never eligible)
$siEarlyPub = @{ Done = @{} }
try { $siStepStats.Map = Get-SIJobFlowMap } catch { $siStepStats.Map = $null }
# (c) #816 (owner 2026-10-20): a run that failed or was cancelled leaves its Detailed collection 'Loading' with all its rows, and
#     the collections' retention runs only at the end of a SUCCESSFUL data sync. So every wake-up removes stopped runs'
#     collections (and the older ones retention would), inside a time budget -- the published run's collection and a result
#     waiting for the data sync are never touched. Says only what it removed or what went wrong; beats with its lines.
$upkeepCleanup = {
    param($Beat)
    if (-not ($proStore -and [string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase)) { return }
    try {
        if (-not (Get-Command -Name Invoke-SIDataStoppedRunCleanup -ErrorAction SilentlyContinue)) {
            . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataModel.ps1')
            . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataSql.ps1')
        }
        $cleanSrv = if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { [string]$global:SI_ProSqlServer }
        $cleanDb = if ([string]$global:SI_Pro_DataSqlDatabase) { [string]$global:SI_Pro_DataSqlDatabase } else { [string]$global:SI_ProSqlDatabase }
        $cleanSql = New-SIDataSqlInvoke -Server $cleanSrv -Database $cleanDb -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint
        # the pacing's own line ('pacing: ...', one a minute at most) goes through: the log shows when the clean-up waits
        $cleanSay = $say
        $cleanLog = { param([string]$level, [string]$msg)
            if ($Beat) { try { $null = & $Beat } catch { } }
            if ($level -ne 'INFO' -or $msg -match 'still loading' -or $msg -match '^pacing:') { & $cleanSay $(if ($level -eq 'OK') { 'INFO' } else { $level }) $msg } }.GetNewClosure()
        # on its own schedules a job runs without a pipeline run record, so "no run is running" proves nothing: the idle rule is off
        $idleHours = if ($pipeDefinition.Mode -eq 'schedules') { 0 } else { 24 }
        # #882: while a run is going, the 'Loading' collections no live run owns are marked at once -- which run owns which is
        # read from the run records and the Risk Analysis Detailed job's running execution (a container; elsewhere: as before)
        $cleanRa = $null
        if ($seams -and $seams.PSObject.Methods['Running']) { $cleanRa = { $seams.Running('risk-analysis-detailed') } }
        # #1038 part 3: the clean-up is housekeeping -- it gives way to a data sync and a data out started on their own (by
        # hand, by support, on their own schedule), asked before every range, as it does to a pipeline run. Only the jobs this
        # install has (none listed = both asked; a job that is not there answers "not found" = not running).
        $cleanJobs = @('asset-datasync', 'data-out')
        if (@($installed).Count) { $cleanJobs = @($cleanJobs | Where-Object { @($installed) -contains ('caj-si-' + $_) }) }
        $cleanJob = $null
        if ($seams -and $seams.PSObject.Methods['Running']) { $cleanJob = { param($j) $seams.Running($j) } }
        # 2026-11-10 (owner: "just make sure that it finishes before next runs"): a wake-up removes up to almost the NEXT wake-up
        # -- the runner's own schedule, read from its job (one GET); not readable / a VM: the schedule a new install gets.
        # And the next scheduled run, by the runner's own rule (Get-SIJobFlowDue): the deadline the clean-up's pace is held to
        # (none on an install that runs its jobs on their own schedules).
        $cleanCron = ''
        if ($armSeams) {
            try {
                $fj = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $(if ($env:CONTAINER_APP_JOB_NAME) { [string]$env:CONTAINER_APP_JOB_NAME } else { 'caj-si-flow' })) $null
                if ($fj -and $fj.properties -and $fj.properties.configuration -and [string]$fj.properties.configuration.triggerType -eq 'Schedule' -and $fj.properties.configuration.scheduleTriggerConfig) {
                    $cleanCron = [string]$fj.properties.configuration.scheduleTriggerConfig.cronExpression
                }
            } catch { $cleanCron = '' }
        }
        if (-not $cleanCron) { $cleanCron = [string]$script:SIJobFlow.TickCron }
        # (not a cron at all: the window takes the schedule a new install gets -- Get-SIDataHousekeepingWindow -DefaultCron)
        if (-not $cleanCron) { $cleanCron = 'default' }
        $cleanFlow = $sqlFlow; $cleanDef = $pipeDefinition
        $cleanNext = {
            if (-not $cleanFlow -or -not $cleanDef -or [string]$cleanDef.Mode -eq 'schedules') { return $null }
            $d = Get-SIJobFlowDue -Definition $cleanDef -Previous $cleanFlow.Load() -NowUtc ([datetime]::UtcNow)
            if ($d.Action -eq 'Wait' -and $d.NextUtc) { ([datetime]$d.NextUtc).ToUniversalTime() } else { $null }
        }
        # #1218: the wake-up keeps what the last data sync decided to keep (SI_Data_KeepCollections, fewer while the database
        # is 70 % full or more) -- never fewer: it only removes what the data sync would
        $cleanKeep = Get-SIDataKeepCollectionsForWakeUp -Invoke $cleanSql -Setting (Get-SIDataKeepCollectionsSetting -Globals @{ SI_Data_KeepCollections = $global:SI_Data_KeepCollections })
        $null = Invoke-SIDataStoppedRunCleanup -Invoke $cleanSql -SettingsInvoke $proStore.Invoke -IdleStaleHours $idleHours -Log $cleanLog -RaRunning $cleanRa -JobRunning $cleanJob -Jobs $cleanJobs -WakeCron $cleanCron -NextRunUtc $cleanNext -Beat $Beat -KeepCollections $cleanKeep
    } catch { & $say 'WARN' ('stopped runs were not removed by this wake-up ({0}) -- the next one tries again' -f $_.Exception.Message) }
}
# ---- framework SEC-LANE-1 (owner 2026-11-14: "updated within 2 hr to ring 2-3"): AN IMAGE-ONLY SECURITY RELEASE THAT WAITS
# starts the updater from the wake-up -- ANY wake-up, the one during a run too: an image-only update never waits for a run and
# never stops one (it swaps images; a running execution keeps its own). A cheap, read-only ask of the install's ring on the
# updater's own update route (Request-SIInvardiaManifest, at most every 15 minutes), the updater started ONCE per release
# while none runs (engine\_shared\SI-ImageOnlyWake.ps1); one line when it starts it. A code release is never started here.
# Never stops the wake-up. -UpdaterJob: the updater job's name ('' = read from the install record here).
# d9d532f5 (framework RIGHTS-1 7b): THE QUEUE START -- once the install's wake queues are on (cfg.InstallState
# 'UpdaterWakeQueue', engine\_shared\SI-WakeSend.ps1), every start of the updater from here is ONE request on its queue
# si-wake-updater (the engine's only right there: Sender); caj-si-updater-wake starts it as the updater identity. Off or not
# readable = the start below, as before. Loaded at this file's scope (a load inside a block would not outlive the block).
if (-not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-WakeSend.ps1') }
$siWakeState = @{ Read = $false; Account = ''; Ready = @{}; Slept = 0 }
# a dead updater execution: the updater's start is asked for again after this many minutes while it still shows as running
$siWakeDeadAskMinutes = 15
$siWakeSend = {
    # -> $null = the queue start is OFF here (the caller starts as before); else Send-SIWakeRequest's answer
    # part B: -Values (the index build's window values; asset tagging's EXECUTION) and -Action (start | stop)
    # -WithinSeconds: one time limit for all tries of the send together (0 = the storage calls' own retries)
    param([string]$Target, [string]$Mode, [string]$Reason, [System.Collections.IDictionary]$Values, [string]$Action = 'start', [int]$WithinSeconds = 0)
    if (-not $proStore -or -not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) { return $null }
    if (-not $siWakeState.Read) { $siWakeState.Read = $true; $siWakeState.Account = Get-SIWakeAccount -Invoke $proStore.Invoke }
    if (-not $siWakeState.Account) { return $null }
    # part B: this target's own queue must be proven ready (the updater's read-back); else the caller starts it as before
    if (-not $siWakeState.Ready.ContainsKey($Target)) { $siWakeState.Ready[$Target] = [bool](Test-SIWakeTargetReady -Invoke $proStore.Invoke -Target $Target) }
    if (-not $siWakeState.Ready[$Target]) { return $null }
    $wAcct = [string]$siWakeState.Account
    # the step's own start is taken back by Azure when nobody took it while the runner waits for it (SI-JobFlow.ps1 WakeWaitSeconds)
    $wTtl = if ($Target -ceq 'asset-tagging' -and $Action -ne 'stop') { (Get-SIWakeSendSeconds -Name StepTtlSeconds) } else { 0 }
    Send-SIWakeRequest -Account $wAcct -Target $Target -Mode $Mode -By 'caj-si-flow' -Reason $Reason -Action $(if ($Action) { $Action } else { 'start' }) -Values $Values -Send { param($wq, $wt) if ($WithinSeconds -gt 0) { $null = Send-SIWakeMessageWithin -Account $wAcct -Queue $wq -Text $wt -LimitSeconds $WithinSeconds } else { $null = Send-SIQueueMessage -Account $wAcct -Queue $wq -Text $wt -TtlSeconds $wTtl } }
}
# part B: the pipeline's step of a job of another identity (asset tagging) is started / stopped through its queue too
if ($armSeams -and $armSeams.PSObject.Properties['WakeSend']) {
    $armSeams.WakeSend = { param([string]$WTarget, [string]$WAction, [System.Collections.IDictionary]$WValues, [string]$WReason) & $siWakeSend $WTarget '' $WReason $WValues $WAction }
    # the wait for the started job can last many minutes: the install's lock is beaten meanwhile
    $armSeams.WakeBeat = New-SIJobFlowWaitBeat -Beat { if ($siStepStats.Control -and "$($siStepStats.Holder)".Trim()) { $null = $siStepStats.Control.HeartbeatLock([string]$siStepStats.Holder, '', 'waiting for a step started through its queue') } }
    $armSeams.WakeNote = { param([string]$WTarget) $null = & $siDirectStart $WTarget }
}
# a job of another identity this runner starts ITSELF (its queue start off or not ready) is written into the run's record first,
# each try within the note's own limit (SI-WakeSend.ps1 NoteSeconds)
$siDirectStart = { param([string]$Target) if ($proStore -and -not (Add-SIDirectStartMark -Invoke $proStore.Invoke -Target $Target -LimitSeconds ((Get-SIWakeSendSeconds -Name NoteSeconds)))) { & $say 'WARN' ('the direct start of {0} could not be written into the run''s record' -f $Target) } }
$siWakeOn = {
    if (-not $proStore -or -not (Get-Command -Name Get-SIWakeAccount -ErrorAction SilentlyContinue)) { return $false }
    if (-not $siWakeState.Read) { $siWakeState.Read = $true; $siWakeState.Account = Get-SIWakeAccount -Invoke $proStore.Invoke }
    [bool]$siWakeState.Account
}
$imageOnlyWake = {
    param([string]$UpdaterJob)
    if (-not $proStore -or -not $armSeams) { return }
    try {
        if (-not "$UpdaterJob".Trim()) {
            if (-not (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1') }
            $UpdaterJob = Get-SIInstallName -Role updater -Record (Read-SIInstallNamesRecord -Store $proStore)
        }
        if (-not "$UpdaterJob".Trim()) { return }
        if (-not (Get-Command -Name Invoke-SIImageOnlyWakeCheck -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-ImageOnlyWake.ps1') }
        if (-not (Get-Command -Name Request-SIInvardiaManifest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InvardiaUpdate.ps1') }
        if (-not (Get-Command -Name Get-SITelemetryInstallKey -ErrorAction SilentlyContinue)) { $ts = Join-Path $siRoot 'engine/_shared/SI-TelemetrySend.ps1'; if (Test-Path -LiteralPath $ts) { . $ts } }
        if (-not (Get-Command -Name Read-SIInstallRing -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallRing.ps1') }
        if (-not (Get-Command -Name New-SIUpdateNowStartTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
        $iwRing = $null; try { $iwRow = Read-SIInstallRing -Store $proStore; if ($iwRow -and $null -ne $iwRow.Ring) { $iwRing = [int]$iwRow.Ring } } catch { $iwRing = $null }
        if (-not (Get-Command -Name Get-SILicenceHere -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallEdition.ps1') }
        if (-not (Get-Command -Name Get-SIInvardiaConnectSetting -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InvardiaConnect.ps1') }
        if (-not (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/SI-FeatureCatalog.ps1') }
        $iwJob = "$UpdaterJob".Trim()
        # 3.1.123: the ask carries the install key and the licence -- a Community installation without its yes and without a licence that counts sends neither
        $iw = Invoke-SIImageOnlyWakeCheck -Installed $siVersion -Ring $iwRing `
            -MayAsk { Test-SIImageOnlyWakeMayAsk -Edition { Read-SIRecordedEditionRow -Store $proStore } -Connect $global:SI_Invardia_Connect -LicenceCounts { (Get-SILicenceHere -License (Get-SILicense 3>$null) -TenantId ([string](Get-SIRunTenantId))).Counts } } `
            -Ask { $rs = { param($n) if (Get-Command -Name Get-SITelemetryInstallKey -ErrorAction SilentlyContinue) { [string](Get-SITelemetryInstallKey -Name $n) } else { '' } }
                   # -MaxAttempts 1: a 503 / 429 is never waited for here (the wake-up holds its lock before the run; the next one asks again)
                   Request-SIInvardiaManifest -Kind code -Seams @{ ReadSecret = $rs } -RunningVersion $siVersion -Ring $iwRing -InstallId '' -MaxAttempts 1 } `
            -ReadMark { $row = @(& $proStore.Invoke (Get-SIImageOnlyWakeReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
                        if ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } elseif ($row) { [string]$row.Value } else { '' } } `
            -SaveMark { param($Json) $null = & $proStore.Invoke (Get-SIImageOnlyWakeSaveSql) ([ordered]@{ Value = $Json; By = 'caj-si-flow' }) 'nonquery' } `
            -Executions { $ex = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, $iwJob) $null; @($ex.value) } `
            -Start { $wq = & $siWakeSend 'updater' 'image-only' 'an image-only security release waits for this install'
                     if ($wq) { if ($wq.Ok) { return $wq.Line }; throw $wq.Why }
                     $uj = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $iwJob) $null
                     $null = Add-SIDirectStartMark -Invoke $proStore.Invoke -Target 'updater' -LimitSeconds ((Get-SIWakeSendSeconds -Name NoteSeconds))
                     $ur = & $armSeams.Arm 'POST' ('{0}/{1}/start' -f $armSeams.Base, $iwJob) (New-SIUpdateNowStartTemplate -Job $uj -Mode 'image-only')
                     if ($ur -and $ur.PSObject.Properties['name']) { [string]$ur.name } else { '' } }
        if ($iw.Line) { & $say $(if ($iw.Status -in @('start-failed', 'error')) { 'WARN' } else { 'INFO' }) $iw.Line }
    } catch { & $say 'WARN' ('whether an image-only security update waits was not checked by this wake-up ({0}) -- the next one looks again' -f $_.Exception.Message) }
}
# #1063 (3.0.30): a wake-up during a run (the entry's FlowBusy) does its one job -- the clean-up; it starts nothing
if ($housekeepingOnly) {
    # SEC-LANE-1: the one exception -- an image-only security release starts the updater (it never touches the running run)
    & $imageOnlyWake ''
    # #1640 (3.1.88, framework SQL-STATS): THE FULL STATISTICS PASS WHILE THE RUN COLLECTS (engine/_shared/data-sql/SI-DataStatistics.ps1).
    # An install whose runs always run (or never end) never had a wake-up without a run, so the pass never came. This wake-up
    # runs it -- under its own 'housekeeping' row (exclusive: the container entry takes it before this script, and a second
    # wake-up that finds it held does nothing), beaten between tables -- when the pass is owed or older than a day, and only
    # while the running run is still collecting and no update waits. Before EVERY table both are asked again; either one =
    # it pauses there, and the next chance goes on from that table. Never fails the wake-up.
    $hkStPlan = @{ Do = $false; Part = $null }
    if ($proStore -and $sqlFlow -and [string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase) {
        try {
            if (-not (Get-Command -Name Get-SIDataStatisticsInRunDecision -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataStatistics.ps1') }
            $hkStCollect = @(@($pipeDefinition.Steps) | Where-Object { $_ -and [string]$_.Stage -eq 'collect' } | ForEach-Object { [string]$_.Job })
            $hkStFlow = $sqlFlow
            $hkStInCollect = { [bool](Test-SIDataStatisticsRunInCollect -Run ($hkStFlow.Load()) -CollectJobs $hkStCollect) }
            # an update waits: the updater's wait mark on its job (a container), read at most once a minute; a read that fails
            # counts as waiting (the pass pauses -- it never works beside an update it could not rule out). A VM: no mark.
            $hkStWait = @{ At = [datetime]::MinValue; Waits = $false; Job = '' }
            if ($armSeams) {
                if (-not (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1') }
                $hkStWait.Job = [string](Get-SIInstallName -Role updater -Record (Read-SIInstallNamesRecord -Store $proStore))
            }
            $hkStWaits = {
                if (-not $hkStWait.Job) { return $false }
                if (([datetime]::UtcNow - $hkStWait.At).TotalSeconds -lt 60) { return [bool]$hkStWait.Waits }
                $w = $true
                try {
                    $uj = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $hkStWait.Job) $null
                    $w = [bool]($uj -and $uj.tags -and $uj.tags.PSObject.Properties['si-update-waits'] -and (ConvertFrom-SIPipelineUpdateWaitsTag -Value ([string]$uj.tags.'si-update-waits')))
                } catch { $w = -not ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') }
                $hkStWait.At = [datetime]::UtcNow; $hkStWait.Waits = $w
                $w
            }
            # the cheap read first (the run record); the update's mark and the pass's state only while the run collects
            $hkStIn = [bool](& $hkStInCollect)
            $hkStUw = if ($hkStIn) { [bool](& $hkStWaits) } else { $false }
            $hkStPass = if ($hkStIn -and -not $hkStUw) { Read-SIDataStatisticsPassState -Invoke $proStore.Invoke } else { $null }
            $hkStDecision = Get-SIDataStatisticsInRunDecision -Pass $hkStPass -InCollect $hkStIn -UpdateWaits $hkStUw -NowUtc ([datetime]::UtcNow)
            if ($hkStDecision.Do) {
                if (-not (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) {
                    . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataModel.ps1')
                    . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataSql.ps1')
                }
                $hkStSrv = if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { [string]$global:SI_ProSqlServer }
                $hkStDb = if ([string]$global:SI_Pro_DataSqlDatabase) { [string]$global:SI_Pro_DataSqlDatabase } else { [string]$global:SI_ProSqlDatabase }
                $hkStSql = New-SIDataSqlInvoke -Server $hkStSrv -Database $hkStDb -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint
                $hkStRecord = $proStore.Invoke
                # (review of 3.1.88, B2) BOUNDED: at most $hkStBudget seconds per wake-up (the next one goes on -- the stale tables are
                # read again, largest change first); the tables the asset build rewrites soon after Collect (sidata.Ci*) are left to
                # its own refresh after it; the lock beaten while each table's call runs (B1); timed as its own phase
                $hkStBudget = 600
                $hkStPlan.Part = { param($Beat) Invoke-SIDataStatisticsRefreshRewritten -Invoke $hkStSql -BudgetSeconds $hkStBudget -Log $say -Beat $Beat -RecordInvoke $hkStRecord -By 'caj-si-flow' -Scope 'collect' -ExcludePrefix @('[sidata].[Ci') -MarkPassDone -Continue { Get-SIDataStatisticsInRunStop -InCollect (& $hkStInCollect) -UpdateWaits (& $hkStWaits) } }
                $hkStPlan.Do = $true
            }
        } catch { & $say 'WARN' ('the database''s statistics are not refreshed by this wake-up ({0}) -- the next one looks again; the data is not affected' -f $_.Exception.Message) }
    }
    if ($hkStPlan.Do) {
        $hkStClock = [Diagnostics.Stopwatch]::StartNew(); $hkStRows = -1L
        try { $null = & $wkBeat; $hkStOut = & $hkStPlan.Part $wkBeat; if ($hkStOut -and $hkStOut.PSObject.Properties['Refreshed']) { $hkStRows = [long]$hkStOut.Refreshed } }
        catch { & $say 'WARN' ('the database''s statistics were not refreshed by this wake-up ({0}) -- the next one goes on; the data is not affected' -f $_.Exception.Message) }
        try { & $upkeepPhase 'during the run: statistics while the run collects' $hkStClock.Elapsed.TotalSeconds $hkStRows } catch { }
    }
    $null = Invoke-SIPipelineUpkeep -Beat $wkBeat -Cleanup $upkeepCleanup -Log $say @upkeepPhaseArgs
    & $wkRelease
    & $say 'INFO' 'a wake-up during a run: the housekeeping is done for this wake-up; it starts nothing -- the running run goes on'
    exit 0
}
if ($pipeDefinition.Mode -eq 'schedules' -and -not $pipeRequest -and -not $Cancel) {
    & $say 'INFO' 'this install runs its jobs on their own schedules (Operations > Jobs: Schedules) -- the pipeline does nothing.'
    # no pipeline run judges the data here: the web app moves to the newest complete collection newer than the one it shows
    $schedPub = $null
    if ($publishSql) { $schedPub = Invoke-SIDataPublishRun -Invoke $publishSql -Source schedules -SolutionVersion $siVersion -Log $say -Beat $wkBeat }
    # the copies, then (a newer collection is shown) its statistics, then the clean-up -- never fails the wake-up
    # (3.1.86: also when the full pass is OWED -- a data sync of a job on its own schedule started after the last full pass)
    $null = Invoke-SIPipelineUpkeep -Beat $wkBeat -CatchUp $upkeepCatchUp -Statistics { param($Beat) Invoke-SIDataStatisticsRefresh -Invoke $publishSql -When 'after the newest collection was shown' -Log $say -Beat $Beat -RecordInvoke $statsRecord -Resume } `
        -Stats ([bool]($publishSql -and $statsOn -and (($schedPub -and $schedPub.Published) -or (& $statsOwedRead)))) -Cleanup $upkeepCleanup -Log $say @upkeepPhaseArgs
    & $wkRelease
    exit 0
}

# ---- the run record, the lock and the queue ----
$runStore = $null; $control = $null
# DATA-SI3-B004/B007: the settings database only -- never the storage account or a file
$runStore = $sqlFlow; $control = New-SIPipelineSqlControl -Invoke $proStore.Invoke -LockLog { param($l, $m) & $say $l $m }
$lockHolder = if ($env:CONTAINER_APP_JOB_EXECUTION_NAME) { [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME } else { '{0}:{1}:{2}' -f $env:COMPUTERNAME, $PID, ([guid]::NewGuid().ToString('n').Substring(0, 8)) }

# ---- #700: CANCEL THE RUNNING RUN, and nothing else (the web app's "Cancel this run", or support starting this job once
# with SI_FLOW_CANCEL=1). No people's SQL: the product marks, stops, releases and audits.
# The stops a cancel makes:
# the workers of a step (#882, Get-SIJobFlowWorkerJobs): the workers of a collection in parts (<engine>-worker) and the Risk
# Analysis queue workers (raworker-<grain>). The step's scale-out runs are CLOSED in the state store first (a worker the queue
# scaler starts later then discards their messages and writes nothing for them), then every running execution of the
# worker job that started since the step did is stopped. Called when a step is cancelled, ends without success, or is closed
# Interrupted -- live 2026-10-22: a Detailed step closed Interrupted at 09:40Z kept its worker querying until 10:30.
$stopWorkers = $null
$stopWorkers = {
        param($Job, $SinceUtc, $Execution)
        $errs = New-Object System.Collections.Generic.List[string]
        foreach ($w in @(Get-SIJobFlowWorkerJobs -Job $Job -Installed @($installed))) {
            if ([string]$w.RunsFolder -and [string]$global:SI_StorageAccount) {
                try {
                    if (-not (Get-Command -Name Close-SICollectRunsOf -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-CollectParts.ps1') }
                    $cr = Close-SICollectRunsOf -Store (New-SICollectBlobStore -Account ([string]$global:SI_StorageAccount)) -Engine ([string]$w.RunsFolder) -ProducerExecution ([string]$Execution) -SinceUtc $SinceUtc `
                              -Why ('the pipeline ended step {0} -- this run is over; its workers write nothing more for it' -f (Get-SIJobFlowKey $Job))
                    if (@($cr.Closed).Count) { & $say 'WARN' ('{0}: {1} queue run(s) closed for its workers ({2})' -f (Get-SIJobFlowKey $Job), @($cr.Closed).Count, (@($cr.Closed) -join ', ')) }
                    if ([string]$cr.Why) { $errs.Add(('{0}: its queue runs could not be closed ({1})' -f $w.RunsFolder, $cr.Why)) }
                } catch { $errs.Add(('{0}: its queue runs could not be closed ({1})' -f $w.RunsFolder, $_.Exception.Message)) }
            }
            $wk = [string]$w.Job
            if (-not $wk) { continue }
            $r = $null
            try { $r = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, $wk) $null } catch { if ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') { continue } else { $errs.Add(('{0}: {1}' -f $wk, $_.Exception.Message)); continue } }
            foreach ($e in @($r.value | Where-Object { $_ -and $_.properties -and [string]$_.properties.status -in @('Running', 'Processing') })) {
                if ($SinceUtc -and $e.properties.startTime -and ([datetime]$e.properties.startTime).ToUniversalTime() -lt ([datetime]$SinceUtc).ToUniversalTime().AddMinutes(-5)) { continue }
                try { $null = & $armSeams.Arm 'POST' ('{0}/{1}/stop/{2}' -f $armSeams.Base, $wk, [string]$e.name) @{}; & $say 'WARN' ('{0}: its worker {1} was stopped' -f (Get-SIJobFlowKey $Job), [string]$e.name) }
                catch {
                    # it ended between the list and the stop (400 "job execution ... not found"): already stopped, not a failure
                    if (Test-SIJobFlowStopAlreadyEnded -Message ([string]$_.Exception.Message)) { & $say 'INFO' ('{0}: its worker {1} had already ended' -f (Get-SIJobFlowKey $Job), [string]$e.name) }
                    else { $errs.Add(('{0} {1}: {2}' -f $wk, [string]$e.name, $_.Exception.Message)) }
                }
            }
        }
        if ($errs.Count) { throw ($errs -join '; ') }
    }
# the runner that holds the lock for the run: another execution of this job (container), or a runner process on this
# machine (VM: holder <computer>:<pid>:<tag>) -- never this execution / process itself
$stopRunner = . {
    { param($Holder) if ([string]$Holder -match '^caj-si-flow-[a-z0-9\-]+$') { $null = & $armSeams.Arm 'POST' ('{0}/{1}/stop/{2}' -f $armSeams.Base, (Get-SIJobFlowJobName 'flow'), [string]$Holder) @{} } else { throw ("'{0}' is not an execution of the pipeline job" -f $Holder) } }
}
# one audit record per cancel: who, why ($cancelAuditBy / $cancelAuditWhy, set by the caller), what was stopped, whether the
# lock was released. No GetNewClosure: a closure cannot see the functions this script dot-sourced.
$cancelAuditBy = ''; $cancelAuditWhy = ''
$cancelAudit = $null
if ($proStore -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) {
    $cancelAudit = {
        param($Res)
        $null = Write-SIAuditEvent -Store $proStore -Action 'job.flowrun.stop' -Actor (Get-SIAuditActor -Job 'pipeline runner') -ActorSource 'job' -Target ('flow/{0}' -f $Res.FlowRunId) `
            -Reason ('cancelled by {0}: {1}' -f $cancelAuditBy, $cancelAuditWhy) -Outcome $(if (@($Res.StopFailed).Count) { 'error' } else { 'ok' }) -OutcomeText $Res.Text -CorrelationId $Res.FlowRunId -JobRun $Res.FlowRunId `
            -After ([ordered]@{ cancelledBy = $cancelAuditBy; reason = $cancelAuditWhy; version = $Res.Version; stopped = @($Res.Stopped | ForEach-Object { '{0} {1}' -f $_.Job, $_.Execution }); notStopped = @($Res.StopFailed); lockReleased = $Res.LockReleased })
    }
}
$cancelArgsFor = {
    param($CBy, $CWhy)
    @{ Store = $runStore; Control = $control; Stop = { param($j, $e) $seams.Stop($j, $e) }; StopWorkers = $stopWorkers; StopRunner = $stopRunner; Self = $lockHolder
       By = $CBy; Reason = $CWhy; Audit = $cancelAudit; Log = $say }
}
if ($Cancel) {
    if (-not "$CancelReason".Trim()) {
        & $say 'ERROR' 'cancelling the running pipeline run needs a reason (SI_FLOW_CANCEL_REASON, or -CancelReason) -- nothing was cancelled'
        exit 1
    }
    $cancelBy = if ($who) { $who } else { 'support' }
    $cancelAuditBy = $cancelBy; $cancelAuditWhy = $CancelReason.Trim()
    try {
        $cancelArgs = & $cancelArgsFor $cancelBy $CancelReason.Trim()
        $cancelArgs.RunnerHolder = "$env:SI_FLOW_CANCEL_RUNNER".Trim(); $cancelArgs.FlowRunId = [string]$CancelRun
        $cx = Invoke-SIPipelineCancelRun @cancelArgs
    } catch { & $say 'ERROR' ('the pipeline run could not be cancelled: {0}' -f $_.Exception.Message); exit 1 }
    & $say $(if ($cx.Outcome -eq 'Cancelled' -and -not @($cx.StopFailed).Count) { 'INFO' } else { 'WARN' }) $cx.Text
    # framework UPDATE-NOW point 7 + 8.16: a run cancelled under a force (SI_FLOW_CANCEL_FORCED=1 on the cancel) sends ONE run
    # record -- Outcome warning, ErrorClass force-cancelled, Reports [ si-flow-1207 ] -- where a cancelled run otherwise sends
    # none. Never fails the cancel. UPDATE-NOW v4 (2026-12-23): an update, forced or not, never cancels a run any more -- the
    # updater never sets this mark; it stays for a run the owner / operator stops as a separate act, and older updaters.
    if ($cx.Outcome -eq 'Cancelled' -and "$env:SI_FLOW_CANCEL_FORCED" -in @('1', 'true', 'yes')) {
        try {
            if (-not (Get-Command -Name Send-SIForceCancelledRunRecord -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-ForceUpdate.ps1') }
            if (-not (Get-Command -Name Send-SITelemetryRunEnd -ErrorAction SilentlyContinue)) { $tsf = Join-Path $siRoot 'engine/_shared/SI-TelemetrySend.ps1'; if (Test-Path -LiteralPath $tsf) { . $tsf } }
            $fcStarted = $null; try { $fcLast = $runStore.Load(); if ($fcLast -and [string]$fcLast.FlowRunId -eq [string]$cx.FlowRunId) { $fcStarted = $fcLast.StartedUtc } } catch { $fcStarted = $null }
            $fc = Send-SIForceCancelledRunRecord -FlowRunId ([string]$cx.FlowRunId) -StartedUtc $fcStarted -Reason $CancelReason.Trim()
            & $say 'INFO' ('the run record of the run the forced update cancelled: {0}{1}' -f $fc.Status, $(if ($fc.PSObject.Properties['Reason'] -and "$($fc.Reason)".Trim()) { ' -- ' + $fc.Reason } else { '' }))
        } catch { & $say 'WARN' ('the run record of the run the forced update cancelled was not sent ({0})' -f $_.Exception.Message) }
    }
    # #1567 HB-EDGE-1 (3.1.83 review round 2): a CANCELLED run (a person's cancel; a forced update cancels none since v4) ends here, before the
    # edge block below -- its run-end heartbeat goes from here, so Invardia's Pipeline shows the cancel at once. Container only,
    # the short seam (Start-SIHeartbeatEdge without -Arm: one attempt, 20 s, no busy-retry); never fails the cancel.
    if ($cx.Outcome -eq 'Cancelled' -and $armSeams -and "$($armSeams.Base)".Trim()) {
        try {
            if (-not (Get-Command -Name Start-SIHeartbeatEdge -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
            $cxEdge = Start-SIHeartbeatEdge -Base ([string]$armSeams.Base) -Edge 'run-end' -FlowRunId ([string]$cx.FlowRunId)
            if ($cxEdge.Started) { & $say 'INFO' ('Invardia support link: the heartbeat at the cancelled run''s end was started ({0})' -f $cxEdge.Execution) }
            elseif ($cxEdge.Why) { & $say 'WARN' ('Invardia support link: the heartbeat at the cancelled run''s end could not be started ({0}) -- the half-hourly heartbeat goes on' -f $cxEdge.Why) }
        } catch { & $say 'WARN' ('Invardia support link: the heartbeat at the cancelled run''s end could not be started ({0}) -- the half-hourly heartbeat goes on' -f $_.Exception.Message) }
    }
    exit $(if (@($cx.StopFailed).Count) { 1 } else { 0 })
}

# ---- run health (every edition): one row per step and one per run ----
$rh = Join-Path $siRoot 'engine/asset-profiling/shared/Send-SIRunHealthRow.ps1'
if (-not (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $rh)) { try { . $rh } catch { & $say 'WARN' ('run health is not recorded: {0}' -f $_.Exception.Message) } }
# ---- #1567 HB-EDGE-1 (framework HEARTBEAT-FIELDS): a heartbeat when a run STARTS and one when it ENDS -- the runner starts ONE
# extra execution of caj-si-heartbeat (SI_HEARTBEAT_EXTRA = run-start | run-end; Start-SIHeartbeatEdge), so Invardia's Pipeline
# is never half an hour old around a run's edge. Container only (the VM has no heartbeat job); at most one per run and edge in
# this process; a start that fails is said once and never touches the run. The names are prefixed: this block is called from
# inside Invoke-SIJobFlow / Invoke-SIPipelineDrain, whose own variables it would see first.
# 3.1.83 review: the two ARM calls are SHORT (Start-SIHeartbeatEdge without -Arm = Invoke-SIHeartbeatEdgeArm: one attempt,
# 20 seconds, no busy-retry) -- never the runner's long ARM seam inside a customer's run. A CANCELLED run ($Cancel, above: a
# person's cancel -- an update never cancels a run, UPDATE-NOW v4) ends before this block and sends its run-end heartbeat from the cancel branch.
$siEdgeOn = $false; $siEdgeBase = ''; $siEdgeSent = @{}; $siEdgeSay = $say
if ($armSeams -and "$($armSeams.Base)".Trim()) {
    try {
        if (-not (Get-Command -Name Start-SIHeartbeatEdge -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
        if (-not (Get-Command -Name Test-SIHeartbeatEdgeDue -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-HeartbeatEdgeCap.ps1') }
        $siEdgeBase = [string]$armSeams.Base; $siEdgeOn = $true
    } catch { & $say 'WARN' ('the heartbeat at a run''s start and end is not sent from this runner ({0}) -- the half-hourly heartbeat goes on' -f $_.Exception.Message) }
}
$siRunEdge = {
    param([string]$SiEdge, [string]$SiEdgeRunId)
    if (-not $siEdgeOn -or -not (Get-Command -Name Start-SIHeartbeatEdge -ErrorAction SilentlyContinue)) { return }
    $siEdgeR = Start-SIHeartbeatEdge -Base $siEdgeBase -Edge $SiEdge -FlowRunId $SiEdgeRunId -Sent $siEdgeSent
    if ($siEdgeR.Started) { & $siEdgeSay 'INFO' ('Invardia support link: the heartbeat at the run''s {0} was started ({1})' -f $(switch ($SiEdge) { 'run-start' { 'start' } 'findings-stored' { 'stored findings (Risk Analysis Detailed)' } default { 'end' } }), $siEdgeR.Execution) }
    elseif ($siEdgeR.Why -and $siEdgeR.Why -ne 'sent already for this run' -and -not $siEdgeSent.Contains('said')) { $siEdgeSent['said'] = $true; & $siEdgeSay 'WARN' ('Invardia support link: the heartbeat at the run''s edge could not be started ({0}) -- the half-hourly heartbeat goes on' -f $siEdgeR.Why) }
}
# HB-EDGE-1 cap (2026-12-08: "a run that starts and ends within 15 min sends only its end"): the run-start edge goes from the
# run's beat once the run has run 15 minutes, only while it is Running, and only when no regular heartbeat reported it since it
# started (Test-SIHeartbeatEdgeDue; run-end gets the slot); decided ONCE per run in this process
$siEdgeStartLate = {
    param($SiEdgeState)
    if (-not $siEdgeOn -or -not $SiEdgeState -or -not "$($SiEdgeState.FlowRunId)".Trim()) { return }
    $siEdgeKey = 'late|' + [string]$SiEdgeState.FlowRunId
    if ($siEdgeSent.Contains($siEdgeKey) -or -not (Test-SIHeartbeatRunStartDue -StartedUtc $SiEdgeState.StartedUtc -NowUtc ([datetime]::UtcNow))) { return }
    $siEdgeSent[$siEdgeKey] = $true
    $siEdgeTick = $(if ($proStore) { Get-SIHeartbeatTickSentUtc -Invoke $proStore.Invoke } else { $null })
    if (Test-SIHeartbeatEdgeDue -Edge 'run-start' -State $SiEdgeState -NowUtc ([datetime]::UtcNow) -TickSentUtc $siEdgeTick) { & $siRunEdge 'run-start' ([string]$SiEdgeState.FlowRunId) }
}
# SI_Data_ShowFindingsFirst: THE RUN IS SHOWN WHEN ITS DATA SYNC SAYS ITS FINDINGS ARE STORED, while that step goes on with the
# tasks -- asked at every poll of the run (one read of a mark, only while the data sync runs). The same publisher and checks as
# below; the hook at the step's end stays for a run that was not shown here (SI-DataFindingsFirst.ps1). $siReadyPub.On: the
# setting, read once per process when a data sync first runs. Never fails a poll.
$siReadyPub = @{ On = $null; Done = @{} }
$siShowReady = {
    param($SiRdState)
    if (-not $publishSql -or -not $SiRdState -or -not "$($SiRdState.FlowRunId)".Trim() -or $siReadyPub.On -eq $false) { return }
    if ($siEarlyPub.Done.Contains([string]$SiRdState.FlowRunId) -or -not (Get-Command -Name Invoke-SIDataFindingsReadyPublish -ErrorAction SilentlyContinue)) { return }
    if ($null -eq $siReadyPub.On) {
        if (-not @(@($SiRdState.Steps) | Where-Object { $_ -and (Get-SIJobFlowKey ([string]$_.Job)) -eq 'asset-datasync' -and [string]$_.State -eq 'Running' }).Count) { return }
        $siReadyPub.On = [bool](Read-SIDataFindingsFirstMode -Invoke $(if ($proStore) { $proStore.Invoke } else { $publishSql })).On
        if (-not $siReadyPub.On) { return }
    }
    if (-not $siStepStats.Map) { try { $siStepStats.Map = Get-SIJobFlowMap } catch { $siStepStats.Map = $null } }
    $siRdOut = Invoke-SIDataFindingsReadyPublish -Invoke $publishSql -State $SiRdState -Map $siStepStats.Map -Done $siReadyPub.Done -Publish {
        param($SiRdRun)
        $siRdBeat = $null
        if ($siStepStats.Control -and "$($siStepStats.Holder)".Trim()) { $siRdBeat = New-SIPipelineLockBeat -Control $siStepStats.Control -Holder ([string]$siStepStats.Holder) -FlowRunId ([string]$SiRdRun.FlowRunId) -What ('run {0}: showing its findings (its tasks are being built)' -f $SiRdRun.FlowRunId) -Log $say -RunStore $siStepStats.RunStore -RunState $SiRdRun; $null = & $siRdBeat }
        Invoke-SIDataPublishRun -Invoke $publishSql -State $SiRdRun -Map $siStepStats.Map -Early -FindingsReady -SolutionVersion $siVersion -Log $say -Beat $siRdBeat -SkipCopyCatchUp @upkeepPhaseArgs
    }
    if ($siRdOut -eq 'shown') { $siEarlyPub.Done[[string]$SiRdState.FlowRunId] = $true }
}
$onStep = {
    param($State, $StepRec, $Phase)
    # 3.1.85 HB-EDGE-1 (Invardia's release gate RELEASE-KPI-GATE-1 reads "Findings intact" from the heartbeat): the Detailed
    # Risk Analysis step ENDED with Success = its findings are stored -- one heartbeat now, so Security.domains[] is current
    # within minutes, not up to the next scheduled heartbeat. Once per run (Start-SIHeartbeatEdge -Sent); a failed step sends
    # none (nothing new is stored -- the run's end sends its own). HB-EDGE-1 cap: only once the run has run 15 minutes -- a
    # short run's findings ride on its run-end (Test-SIHeartbeatEdgeDue).
    if ($Phase -eq 'End' -and $siEdgeOn -and $State -and "$($State.FlowRunId)".Trim()) {
        try { if ((Test-SIHeartbeatFindingsEdge -Step $StepRec) -and (Test-SIHeartbeatEdgeDue -Edge 'findings-stored' -State $State -NowUtc ([datetime]::UtcNow))) { & $siRunEdge 'findings-stored' ([string]$State.FlowRunId) } } catch { }
    }
    # #1640 (a) + (b): the asset build marks the full statistics pass owed at its start, and its stale tables are refreshed at its end
    if ($Phase -in @('Start', 'End') -and $StepRec -and $statsOn -and $statsRecord -and (Test-SIPipelineAssetBuild -Job ([string]$StepRec.Job) -Map $siStepStats.Map)) {
        try {
            $sbStarted = [string]$StepRec.State -notin @('Skipped', 'Disabled', 'Waiting') -and [string]$StepRec.ErrorClass -ne 'start-failed'
            if ($Phase -eq 'Start' -and $sbStarted) { $null = Save-SIDataStatisticsOwed -Invoke $statsRecord -By 'caj-si-flow' }
            elseif ($Phase -eq 'End' -and $sbStarted -and $publishSql -and [string]$StepRec.State -in @('Success', 'Failed') -and $StepRec.StartedUtc) {
                $sbEnd = if ($StepRec.EndedUtc) { ([datetime]$StepRec.EndedUtc).ToUniversalTime() } else { [datetime]::UtcNow }
                $sbSecs = [Math]::Max(0.0, ($sbEnd - ([datetime]$StepRec.StartedUtc).ToUniversalTime()).TotalSeconds)
                $sbBeat = $null
                if ($siStepStats.Control -and "$($siStepStats.Holder)".Trim()) { $sbBeat = New-SIPipelineLockBeat -Control $siStepStats.Control -Holder ([string]$siStepStats.Holder) -FlowRunId ([string]$State.FlowRunId) -What ('run {0}: the database''s statistics after the asset build' -f $State.FlowRunId) -Log $say -RunStore $siStepStats.RunStore -RunState $State }
                # (review of 3.1.88, B3) a tenth of the build's time, at least a minute, AT MOST 10 minutes (the next step waits for it);
                # timed as its own phase (cfg.StepPhaseTime, Job 'flow')
                $sbBudget = [Math]::Min((Get-SIDataStatisticsRewrittenBudget -SyncSeconds $sbSecs), 600.0)
                $sbClock = [Diagnostics.Stopwatch]::StartNew()
                $sbOut = Invoke-SIDataStatisticsRefreshRewritten -Invoke $publishSql -SyncSeconds $sbSecs -BudgetSeconds $sbBudget -Log $say -RecordInvoke $statsRecord -Beat $sbBeat -By 'caj-si-flow' -Scope 'step' -Writer 'the asset build'
                try { & $upkeepPhase 'between steps: statistics after the asset build' $sbClock.Elapsed.TotalSeconds $(if ($sbOut) { [long]$sbOut.Refreshed } else { -1L }) } catch { }
            }
        } catch { & $say 'WARN' ('statistics   : the tables the asset build rewrote were not refreshed ({0}) -- the full pass does it; the data is not affected' -f $_.Exception.Message) }
    }
    # #1650 (3.1.88, owner 2026-12-09 "a"): THE RUN IS SHOWN AS SOON AS ITS DATA SYNC STEP SUCCEEDS, when every earlier step of
    # this whole-pipeline run succeeded (Get-SIDataPublishEarlyEligibility) -- the same publisher and checks as the run's end;
    # the daily mail and the verification service no longer hold the pages back. Asked when a step ends (an earlier step that
    # ends after the data sync is asked again), once per run; the pointer and then the copies the pages show (range by range),
    # under the run's lock beat. A run already shown is not published again. Never fails a step.
    if ($Phase -eq 'End' -and $publishSql -and $State -and "$($State.FlowRunId)".Trim() -and -not $siEarlyPub.Done.Contains([string]$State.FlowRunId)) {
        try {
            $epRun = [string]$State.FlowRunId
            # (review of 3.1.88) the job map read again here when the read at the start failed, as the run's end does; still none =
            # not eligible yet (the eligibility fails closed: the asset build's check is never left out)
            if (-not $siStepStats.Map) { try { $siStepStats.Map = Get-SIJobFlowMap } catch { $siStepStats.Map = $null } }
            $epEl = Get-SIDataPublishEarlyEligibility -State $State -Map $siStepStats.Map
            if ($epEl.Eligible) {
                $siEarlyPub.Done[$epRun] = $true
                if (Test-SIDataPublishShowsRun -Invoke $publishSql -FlowRunId $epRun) { & $say 'INFO' ('the web app already shows run {0}' -f $epRun) }
                else {
                    $epBeat = $null
                    if ($siStepStats.Control -and "$($siStepStats.Holder)".Trim()) { $epBeat = New-SIPipelineLockBeat -Control $siStepStats.Control -Holder ([string]$siStepStats.Holder) -FlowRunId $epRun -What ('run {0}: showing its data (its data sync has finished)' -f $epRun) -Log $say -RunStore $siStepStats.RunStore -RunState $State }
                    if ($epBeat) { $null = & $epBeat }
                    # #1741 (Invardia's yes 2026-12-19): ONLY THE POINTER moves here -- the copies the CI and asset pages read are
                    # written at the run's END, after its record closed, inside the install's lock (below, $pipeRunOne): the daily
                    # mail and the verification no longer wait for them, and no new run can rewrite their source tables meanwhile
                    $null = Invoke-SIDataPublishRun -Invoke $publishSql -State $State -Map $siStepStats.Map -Early -SolutionVersion $siVersion -Log $say -Beat $epBeat -SkipCopyCatchUp @upkeepPhaseArgs
                }
            } elseif (-not $epEl.Later) { $siEarlyPub.Done[$epRun] = $true }
        } catch { & $say 'WARN' ('the web app keeps showing the last complete run until this run ends ({0})' -f $_.Exception.Message) }
    }
    if (-not (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue)) { return }
    $ctx = [pscustomobject]@{ RunId = $State.FlowRunId; Engine = ('flow:{0}' -f $StepRec.Job); ShardIndex = [int]$StepRec.Order; ShardCount = @($State.Steps).Count
                              CollectionTime = $State.StartedUtc; StartedAt = $(if ($StepRec.StartedUtc) { $StepRec.StartedUtc } else { [datetime]::UtcNow }) }
    $msg = 'execution={0}; class={1}; {2}' -f $StepRec.Execution, $StepRec.ErrorClass, $StepRec.Error
    if ([int]$StepRec.Attempts -gt 1) { $msg = '{0}; attempts={1}; {2}' -f $msg, $StepRec.Attempts, $StepRec.RetryReason }
    if ($Phase -eq 'Start') { Send-SIRunHealthRow -RunContext $ctx -Phase Start -NoTelemetry }
    # self-healing: the step's job was stopped at its run limit, the limit was raised and the step is started again -- one
    # row per action, not an END (the step's own END row follows when it has ended)
    # no sign of progress for 2 hours: a WARNING, once per step per run -- the step keeps running, nothing is stopped
    elseif ($Phase -eq 'Silent') { Send-SIRunHealthRow -RunContext $ctx -Phase Guard -ExitReason 'warning' -ErrorMessage ('execution={0}; {1}' -f $StepRec.Execution, (@(([string]$StepRec.RetryReason) -split ' \| ' | Where-Object { $_ -match 'no sign of progress' })[-1])) -NoTelemetry }
    elseif ($Phase -eq 'Heal') { Send-SIRunHealthRow -RunContext $ctx -Phase Guard -ExitReason 'self-healed' -ErrorMessage ('execution={0}; {1}' -f $StepRec.Execution, $StepRec.Error) -NoTelemetry }
    else { Send-SIRunHealthRow -RunContext $ctx -Phase End -ExitReason (Get-SIJobFlowStepExitReason $StepRec) -ErrorMessage $msg -NoTelemetry }
}

# ---- working rule 4: a step whose container never ran the engine (an Azure platform failure) is started again ----
$retry = @{}
$retry.StartEvidence = New-SIJobFlowStartEvidence -WorkspaceResourceId ([string]$global:SI_WorkspaceResourceId) -StorageAccount ([string]$global:SI_StorageAccount)
$nn = 0
$cfgRetries = if ($env:SI_FLOW_START_RETRIES) { $env:SI_FLOW_START_RETRIES } else { [string]$global:SI_Flow_StartRetries }
if ($cfgRetries -and [int]::TryParse($cfgRetries, [ref]$nn) -and $nn -ge 0 -and $nn -le 3) { $retry.StartRetries = $nn }
$cfgBackoff = if ($env:SI_FLOW_START_RETRY_BACKOFF) { $env:SI_FLOW_START_RETRY_BACKOFF } else { [string]$global:SI_Flow_StartRetryBackoffSeconds }
if ($cfgBackoff -and [int]::TryParse($cfgBackoff, [ref]$nn) -and $nn -ge 0 -and $nn -le 900) { $retry.StartRetryBackoffSeconds = $nn }
# ---- a running step that shows no sign of progress for 2 hours is REPORTED once (log + run health), never stopped: the
# probe reads when its job last wrote a console log line or a run-health record (Log Analytics, as the job's identity)
$retry.Progress = New-SIJobFlowProgressProbe -WorkspaceResourceId ([string]$global:SI_WorkspaceResourceId) -PartsJobs @($producers)
# ---- self-healing: a step whose job was stopped at its own run limit gets the limit raised by the update's sizing rule
# (setup\_shared\SI-JobSizing.ps1 -- the same code the update runs) and is started again once in the same run. The
# pipeline changes the job as its own identity (Container Apps Jobs Contributor on the jobs' resource group, the right
# it already has to start them); a run limit the customer set (SI_Bootstrap_ReplicaTimeout_<Engine>) is kept.
try {
    $sizingLib = Join-Path $siRoot 'setup/_shared/SI-JobSizing.ps1'
    if (Test-Path -LiteralPath $sizingLib) {
        . $sizingLib
        $healRest = New-SIUpdateRestSeam
        $healGlobals = @{}
        foreach ($gvar in @(Get-Variable -Scope Global -ErrorAction Ignore | Where-Object { $_.Name -match '^SI_Bootstrap_ReplicaTimeout_' })) { if ($null -ne $gvar.Value) { $healGlobals[$gvar.Name] = $gvar.Value } }
        # RIGHTS-1 7b part B: a job of ANOTHER identity (asset tagging as a step) is never changed by the engine --
        # its run limit is the update's to raise (its sizing step); the step is not started again in this run
        $retry.RaiseLimit = { param($Hit)
            $hj = [string]$Hit.JobName; if ($hj -and $hj -notlike 'caj-si-*') { $hj = 'caj-si-' + $hj }
            if ((Get-Command -Name Test-SIEngineJobQueueStart -ErrorAction SilentlyContinue) -and (Test-SIEngineJobQueueStart -Job $hj)) {
                return [pscustomobject]@{ Restart = $false; Raised = $false; OldSeconds = [int]$Hit.LimitSeconds; NewSeconds = 0; Lines = @()
                                          Why = ('{0} runs as another identity -- the engine never changes it; the next update raises its run limit' -f $hj) }
            }
            Invoke-SIJobRunLimitHeal -Rest $healRest -SubscriptionId $sub -ResourceGroup $rg -JobName ([string]$Hit.JobName) -HitLimitSeconds ([int]$Hit.LimitSeconds) -Globals $healGlobals
        }
    }
} catch { & $say 'WARN' ('a step stopped at its run limit is not started again in this run: the job sizing could not be loaded ({0})' -f $_.Exception.Message) }
# #882: a step the pipeline ends without success, cancels or closes Interrupted leaves no worker running for it
if ($stopWorkers) { $retry.StopWorkers = $stopWorkers }

# ---- the run goes on without one source: the state of each source lives in the install's database (sidata.SourceState).
# A failed collection is recorded as "on its last good collection" and nothing it wrote counts as a complete collection;
# without a database the run still goes on, and its sentence names the source without the date (or the date of the run before).
if ([string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase) {
    try {
        . (Join-Path $siRoot 'engine/_shared/SI-SourceState.ps1')
        if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/data-model/SI-RecordSql.ps1') }
        $sourceSql = New-SIRecordSqlInvoke
        if ($sourceSql) {
            $retry.SourceState = New-SISourceStateStore -Invoke $sourceSql
            # a source without a good collection for SI_Pro_SourceDropout_HoldDeliveryDays days (default 7) or more: delivery
            # waits until it collects again -- the calculation goes on (asked once per run, when Deliver would start)
            $sourceStore = $retry.SourceState
            $retry.DeliverHold = { Get-SISourceDeliveryHold -Sources @($sourceStore.Read()) -NowUtc ([datetime]::UtcNow) -HoldDays (Get-SISourceHoldDays) }
        }
        # one failed step does not cost the rest of the run: when the data sync ran all the same, the run's sentence says
        # "first collection, not complete yet" on an install whose database holds no complete collection yet (there is no
        # last good run to fall back on) -- asked once, at the end of such a run only
        $firstSrv = if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { [string]$global:SI_ProSqlServer }
        $firstDb = if ([string]$global:SI_Pro_DataSqlDatabase) { [string]$global:SI_Pro_DataSqlDatabase } else { [string]$global:SI_ProSqlDatabase }
        $firstSql = New-SIRecordSqlInvoke -Server $firstSrv -Database $firstDb
        if ($firstSql) { $retry.FirstRun = { Test-SIPipelineFirstRun -Invoke $firstSql } }
    } catch { & $say 'WARN' ('the state of the sources is not recorded in this run ({0}) -- a failed collection still does not stop the run' -f $_.Exception.Message) }
}

# ---- the failed step's own run log (its class + first error lines go into the run's report) ----
$stepLogs = . { New-SIJobFlowStepLogReader -StorageAccount ([string]$global:SI_StorageAccount) }
# 3.0.30: the same reader at the step's close -- a step whose engine wrote its run log is named by that log's last ERROR line
$retry.StepLogs = $stepLogs

# ---- one run: the runner + what every run reports (guards, run health, telemetry, audit) ----
# NOTE: the names below are prefixed -- this block runs inside Invoke-SIPipelineDrain, whose own variables it would see first.
# ---- CR3 (#657): release mode -- after a release that changed engine code, a status report every 30 minutes for 12 hours.
# Asked at every wake-up and from the lock heartbeat of a long run (at most once every 4 minutes per process; the half hour
# is claimed in the Pro database, so it goes out once). Never stops or slows the pipeline: anything wrong = no report.
$releaseTick = { if ($proStore -and (Get-Command -Name Invoke-SIReleaseModeReportTick -ErrorAction SilentlyContinue)) { try { $null = Invoke-SIReleaseModeReportTick -Invoke $proStore.Invoke } catch { } } }
& $releaseTick

# 2026-10-28: whether this wake-up started a run -- a wake-up that started none and failed on a temporary Azure SQL answer is a
# warning, never a failed run (the catch of the drain, below)
$wake = @{ RunStarted = $false }
# si-flow-1204: the reader of a step's newest sign of progress (engine\_shared\SI-StepPhase.ps1)
if (-not (Get-Command -Name Get-SIStepProgressLast -ErrorAction SilentlyContinue)) { $spf = Join-Path $siRoot 'engine/_shared/SI-StepPhase.ps1'; if (Test-Path -LiteralPath $spf) { try { . $spf } catch { } } }
$pipeRunOne = {
    param($PipeReq, $PipePrev, $PipeRunId)
    $wake.RunStarted = $true
    # #700: the version this runner runs (kept on a new run), and "was this run cancelled meanwhile?" at every poll
    $pArgs = @{ Definition = $pipeDefinition; Seams = $seams; Store = $runStore; OnStep = $onStep; Log = $say; PollSeconds = $PollSeconds; Previous = $PipePrev; Version = $siVersion
                Cancelled = $(if ($runStore.PSObject.Methods['Cancelled']) { { param($id) $runStore.Cancelled($id) } } else { $null })
                # si-flow-1203: the newest runs read once the run goes on -- a run / step much longer than usual is said, never stopped
                History = $(if ($runStore.PSObject.Methods['Recent']) { { $runStore.Recent() } } else { $null })
                # si-flow-1204: a step far past its last time is asked for its newest sign of progress (cfg.StepProgress / cfg.StepPhaseTime)
                StepProgress = $(if ($proStore -and (Get-Command -Name Get-SIStepProgressLast -ErrorAction SilentlyContinue)) { { param($j, $e, $s) Get-SIStepProgressLast -Invoke $proStore.Invoke -Job $j -Execution $e -SinceUtc $s } } else { $null })
                Heartbeat = { param($s) try { & $siShowReady $s } catch { }; $null = $control.HeartbeatLock($lockHolder, [string]$s.FlowRunId, (Get-SIPipelineStatusText -State $s -Definition $pipeDefinition)); & $releaseTick; try { & $siEdgeStartLate $s } catch { } } }
    foreach ($k in $retry.Keys) { $pArgs[$k] = $retry[$k] }
    if ($PipeReq) {
        $pArgs.FlowRunId = $PipeRunId; $pArgs.Trigger = [string]$PipeReq.Trigger; $pArgs.RequestedBy = [string]$PipeReq.RequestedBy; $pArgs.RequestId = [long]$PipeReq.Id; $pArgs.Note = [string]$PipeReq.Note
        switch ([string]$PipeReq.Scope) {
            'stage' { $pArgs.Scope = 'stage'; $pArgs.Target = [string]$PipeReq.Target }
            'step' { $pArgs.Scope = 'step'; $pArgs.Target = [string]$PipeReq.Target }
            'from-step' { $pArgs.FromStep = [string]$PipeReq.Target }
            default { $pArgs.Force = $true; if ($PipeReq.SlotUtc) { $pArgs.SlotUtc = $PipeReq.SlotUtc } }
        }
    }
    # #1640: the step hook beats this lock while it refreshes the statistics after the asset build (New-SIPipelineLockBeat)
    $siStepStats.Control = $control; $siStepStats.Holder = [string]$lockHolder
    # #1741: and the run's own record (the run store the poll loop beats with) -- the hook's work beats the run as well as the lock
    $siStepStats.RunStore = $runStore
    $pipeStart = [datetime]::UtcNow
    $pipeCtx = [pscustomobject]@{ RunId = ''; Engine = 'flow'; ShardIndex = 0; ShardCount = 1; CollectionTime = $pipeStart; StartedAt = $pipeStart; FailedStep = '' }
    $pipeResult = Invoke-SIJobFlow @pArgs
    if (-not $pipeResult -or $pipeResult.Outcome -in @('Busy', 'Wait', 'Done')) { return $pipeResult }
    # ONE TRUSTED RUN: the run has ended -- the web app moves to it only when it is trusted; otherwise it keeps the last
    # trusted run, and the reason is kept for the banner and Operations (the 'refused' row)
    # LIVE 2026-11-09/10 (four large installs): the run's end refreshed the copies the pages show in one long call that never
    # beat (the runner's seam handed out no connections, so the range driver never ran), and the runner was stopped as dead
    # 15 minutes after its last step -- before its report, its lock release and the waiting update. THE RUN'S END NOW: the
    # lock beaten, the decision and the pointer only (-SkipCopyCatchUp), the run's report; then the drain hands a waiting
    # update over and releases the lock; the copies and the statistics follow in the same wake-up's upkeep, under its own
    # beat (Get-SIPipelineUpkeepDecision / Invoke-SIPipelineUpkeep). The run record was closed before (Invoke-SIJobFlow).
    # #1129 (live 2026-11-05): the beat is built by New-SIPipelineLockBeat (a closure made here saw $null for $control / $lockHolder)
    $pipeBeat = New-SIPipelineLockBeat -Control $control -Holder $lockHolder -FlowRunId ([string]$pipeResult.FlowRunId) -What ('publishing run {0}' -f $pipeResult.FlowRunId) -Log $say
    $null = & $pipeBeat
    # #1650 (3.1.88): a trusted run the web app already shows (published when its data sync succeeded) is not published again
    # (that would make the copies the pages show stale and refill them); a run that did not end trusted still keeps its
    # reason (the 'refused' row) -- the pointer stays where it is
    if ($publishSql) {
        if (Test-SIDataPublishEndAlreadyShown -Invoke $publishSql -State $pipeResult -Map (Get-SIJobFlowMap) -Previous $PipePrev) { & $say 'INFO' ('the web app already shows run {0} -- it was shown as soon as its data sync finished' -f $pipeResult.FlowRunId) }
        else { $null = Invoke-SIDataPublishRun -Invoke $publishSql -State $pipeResult -Map (Get-SIJobFlowMap) -Previous $PipePrev -SolutionVersion $siVersion -Log $say -Beat $pipeBeat -SkipCopyCatchUp }
    }
    # #1567 HB-EDGE-1: the run record is closed, the lock beaten and the run published -- the heartbeat at the run's END goes
    # now (3.1.83 review: after the beat and the publish, so Invardia hears the published run; two short calls, <= 40 s)
    try { & $siRunEdge 'run-end' ([string]$pipeResult.FlowRunId) } catch { }
    # 2026-11-05 STATISTICS KEPT FRESH: ONE refresh after the run, ONLY AFTER the publish and its copies (Invardia, framework owner)
    # -- in the wake-up's upkeep now. An update that waits for THIS run goes first (#1129): the updater is started and the upkeep
    # is left to the next wake-up.
    # #277: the run's guards (a missed scheduled start, skipped / interrupted steps) mail and report themselves. A start that
    # was late ONLY because the previous run was still going is not one of them: the run's note says it, no guard event
    # MAIL-TRUE-BEFORE-SENT-1 (Invardia ruling 2026-12-19): a job that did not start or was interrupted can run again within
    # minutes, so its customer mail waits ONE re-measure of 60-120 s over Azure's execution list; it runs only when that mail
    # is about to leave (the lock is beaten first). The jobs run now, or ran successfully since the flow ended = not mailed.
    # 3.1.107 review: read by the jobs' Azure names (and a collection in parts' producer), a 404 = "the job is not there" --
    # New-SIGuardFlowRemeasure / Invoke-SIGuardFlowRemeasure (SI-Guard.ps1); the read is the seam's ArmFind (-AllowNotFound).
    $flowRemeasure = $null
    if ((Get-Command -Name New-SIGuardFlowRemeasure -ErrorAction SilentlyContinue) -and $armSeams -and $armSeams.Arm) {
        $rmFind = if ($armSeams.PSObject.Properties['ArmFind'] -and $armSeams.ArmFind) { $armSeams.ArmFind } else {
            $rmArmCall = $armSeams.Arm
            { param([string]$Path) try { & $rmArmCall 'GET' $Path $null } catch { if ("$($_.Exception.Message)" -match '\b404\b|ResourceNotFound') { $null } else { throw } } }.GetNewClosure()
        }
        $flowRemeasure = New-SIGuardFlowRemeasure -Read $rmFind -Base ([string]$armSeams.Base) -SinceUtc ([datetime]::UtcNow) -Beat $pipeBeat
    }
    if (Get-Command -Name Invoke-SIGuardCalls -ErrorAction SilentlyContinue) { $null = Invoke-SIGuardCalls -Calls @(Get-SIGuardCallsForFlow -Result $pipeResult -Remeasure $flowRemeasure) -Common @{ Engine = 'flow'; RunId = [string]$pipeResult.FlowRunId; Invoke = $(if ($proStore) { $proStore.Invoke } else { $null }) } }
    # 3.1.122: what goes to Invardia (this line, StepsOk) never counts a job that did not run because of the licence as a good step
    $pipeSummary = Get-SIJobFlowSummary -State $pipeResult -Reported
    $pipeText = Get-SIPipelineStatusText -State $pipeResult -Definition $pipeDefinition
    # #1392: a step a person's CANCEL closed (Interrupted, class 'cancelled') did not fail -- on 3.1.50 the cancel closed ptc,
    # whose execution had already ended Succeeded, and the report called it "failed (unknown)" with a stray line of its log
    $pipeBad = @($pipeResult.Steps | Where-Object { Test-SIJobFlowStepFailed -Step $_ } | Select-Object -First 1)
    # THE WARNING THAT OPENS A FIX REQUEST (owner 2026-10-13): a run that went on after a failed step names THAT step in
    # its report (not a source it went on without) -- Outcome warning + FailedStep + the step's own class, which Invardia
    # treats as a fix request. No new channel: the run's own run-health record and its report, as every run.
    $pipeWentAfter = @(Get-SIPipelineWentOnAfter -State $pipeResult -Definition $pipeDefinition | Select-Object -First 1)
    if ($pipeWentAfter.Count) { $pipeBad = $pipeWentAfter }
    $pipeCtx.RunId = $pipeResult.FlowRunId; $pipeCtx.StartedAt = $pipeResult.StartedUtc; $pipeCtx.CollectionTime = $pipeResult.StartedUtc
    # the run report's StepsOk (2026-10-29): every step that succeeded in this run, by its key -- a later ok report closes
    # the tickets of the steps it lists
    $pipeCtx | Add-Member -NotePropertyName StepsOk -NotePropertyValue ([string[]]@($pipeResult.Steps | Where-Object { $_ -and [string]$_.State -eq 'Success' -and -not (Test-SIJobFlowLicenceNotRun $_) } | ForEach-Object { Get-SIJobFlowKey ([string]$_.Job) } | Where-Object { $_ })) -Force
    $pipeStepLine = ''
    if ($pipeBad.Count) {
        $pipeCtx.FailedStep = Get-SIJobFlowKey ([string]$pipeBad[0].Job)
        # telemetry quality (owner 2026-10-10): the report names the failed step and carries THAT step's class + its first
        # error lines (its own run log), not the pipeline's summary line. Never fails the run.
        try {
            $pipeLog = $null
            try { $pipeLog = $stepLogs.Read([string]$pipeBad[0].Job, $pipeBad[0].StartedUtc, $pipeBad[0].EndedUtc) } catch { $pipeLog = $null }
            $pipeFail = Get-SIJobFlowStepFailure -Step $pipeBad[0] -LogLines $(if ($pipeLog) { @($pipeLog.Lines) } else { $null })
            $pipeCtx | Add-Member -NotePropertyName FailedStepError -NotePropertyValue ([string]$pipeFail.Text) -Force
            $pipeCtx | Add-Member -NotePropertyName FailedStepErrorClass -NotePropertyValue ([string]$pipeFail.ErrorClass) -Force
            # 3.1.83: a step failure with its own catalogue code (si-flow-1208 / 1209 / 1210) -- the run record carries it as ONE
            # Reports[] item (Send-SITelemetryRunEnd, FailureCode -- as the forced cancel's si-flow-1207)
            if ($pipeFail.PSObject.Properties['Code'] -and "$($pipeFail.Code)".Trim()) { $pipeCtx | Add-Member -NotePropertyName FailureCode -NotePropertyValue ([string]$pipeFail.Code) -Force }
            $pipeStepLine = 'step {0} failed ({1}): {2}; ' -f $pipeFail.Step, $pipeFail.ErrorClass, (($pipeFail.Text -split "`n")[0])
            # #850: the step's own cause (an out-of-memory, a timeout ...) goes on the STEP's run record too, so run health and
            # Operations > Jobs say why -- not only "the execution ended failed". Never fails the run.
            if ($pipeLog -and [string]$pipeBad[0].Error -match '^the execution ended ') {
                $pipeCause = Get-SIJobFlowStepCauseText -Recorded ([string]$pipeBad[0].Error) -Cause ([string]$pipeFail.Text)
                if ($pipeCause -ne [string]$pipeBad[0].Error) {
                    $pipeBad[0].Error = $pipeCause
                    try { $runStore.Save($pipeResult) } catch { & $say 'WARN' ('the failed step''s cause could not be put on its run record ({0})' -f $_.Exception.Message) }
                }
            }
            & $say 'WARN' ('{0}{1}' -f $pipeStepLine, $(if ($pipeLog) { '(from its run log ' + $pipeLog.Name + ')' } else { '' }))
        } catch { & $say 'WARN' ('the failed step''s own error could not be read ({0})' -f $_.Exception.Message) }
    }
    # a run held back by a failed collection or correlation says so in plain words (the log and the run's record)
    $pipeHeld = Get-SIPipelineHeldBackText -State $pipeResult
    if ($pipeHeld) { & $say 'WARN' $pipeHeld }
    # one failed step did not cost the rest of the run: the runner said which step failed, what ran all the same and what
    # was held, and kept it first in the run's note. Here: who must act (from the failed step's own class), and the same
    # words in the run's own run-health record -- a WARNING, never a success and never silent.
    $pipePartial = ''
    if (Test-SIPipelinePartialRun -State $pipeResult) {
        $pipePartial = Get-SIPipelinePartialText -State $pipeResult -Definition $pipeDefinition -Short -FirstRun:([string]$pipeResult.Note -like 'first collection, not complete yet:*')
        $pipeWho = Get-SIPipelineWhoActsText -ErrorClass $(if ($pipeCtx.PSObject.Properties['FailedStepErrorClass']) { [string]$pipeCtx.FailedStepErrorClass } else { '' })
        & $say 'WARN' $pipeWho
        $pipePartial = '{0}{1} {2}' -f $(if ((Get-SIJobFlowRunExitReason -State $pipeResult) -eq 'success-partial') { 'warning, to be fixed: ' } else { '' }), $pipePartial, $pipeWho
    }
    # a run that went on without a source says which one and from when its data is (the runner logged it and kept it in
    # the run's note; here it goes into the run's own run-health record)
    $pipeWentOn = Get-SIPipelineWentOnText -State $pipeResult -Definition $pipeDefinition
    # every run that rests on an older collection of a source says how old it is; and why delivery waited, when it did
    $pipeAges = @()
    if ($retry.SourceState -and [string]$pipeResult.Scope -ne 'step') {
        try { $pipeAges = @(Get-SISourceAgeText -Sources @($retry.SourceState.Read()) -NowUtc ([datetime]::UtcNow)) } catch { $pipeAges = @() }
        foreach ($pipeAge in $pipeAges) { & $say 'WARN' $pipeAge }
    }
    $pipeWaited = @($pipeResult.Steps | Where-Object { [string]$_.ErrorClass -eq 'source-too-old' } | Select-Object -First 1)
    $pipeSources = (@(@($pipeWentOn) + @($pipeAges) + @($pipeWaited | ForEach-Object { [string]$_.Error })) | Where-Object { $_ }) -join '; '
    # the measured cadence (a full run takes longer than the schedule's interval) is kept in the run's record too
    $pipeCadence = if ([string]$pipeResult.Note -match '(At this size a full run takes about \d+ hours, so data is refreshed about every \d+ hours\.)') { $Matches[1] } else { '' }
    # steps that showed no sign of progress for 2 hours and were left running: named once in the run's own record -- a
    # warning, never a failure (the run's outcome is not changed by it)
    $pipeSilent = @($pipeResult.Steps | Where-Object { [string]$_.RetryReason -match 'no sign of progress' } | ForEach-Object { [string]$_.Job })
    if ($pipeSilent.Count) { $pipeCadence = (@($pipeCadence, ('warning: {0} showed no sign of progress for 2 hours or more while running and was left running' -f ($pipeSilent -join ', '))) | Where-Object { $_ }) -join '; ' }
    if (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) {
        # #532: a run whose only failures were throttled steps is 'throttled' -- Outcome warning, no fix request
        Send-SIRunHealthRow -RunContext $pipeCtx -Phase End -AssetCount @($pipeResult.Steps).Count -ExitReason (Get-SIJobFlowRunExitReason -State $pipeResult) `
            -ErrorMessage ('{0}{1}; {2}{3}{4}{5}{6}{7}' -f $pipeStepLine, $pipeText, $pipeSummary, $(if ($pipeResult.StopReason) { '; ' + $pipeResult.StopReason } else { '' }), $(if ($pipeHeld) { '; ' + $pipeHeld } else { '' }), $(if ($pipeSources) { '; ' + $pipeSources } else { '' }), $(if ($pipeCadence) { '; ' + $pipeCadence } else { '' }), $(if ($pipePartial) { '; ' + $pipePartial } else { '' }))
    }
    # #1735: a run whose only failures are steps stopped from outside is no error (its run-health row above says interrupted and
    # sends nothing) -- it is said once, as a warning with its own code si-flow-1224. A run cancelled on purpose says nothing.
    try {
        $pipeStopped = Get-SIJobFlowStoppedStep -State $pipeResult
        if ($pipeStopped -and (Get-SIJobFlowRunExitReason -State $pipeResult) -eq 'interrupted' -and (Get-Command -Name Send-SITelemetryStoppedRun -ErrorAction SilentlyContinue)) {
            $null = Send-SITelemetryStoppedRun -RunContext $pipeCtx -Step $pipeStopped -RunId ([string]$pipeResult.FlowRunId) -EndedUtc $pipeResult.EndedUtc
        }
    } catch { & $say 'WARN' ('the report of the stopped run was not sent ({0})' -f $_.Exception.Message) }
    if ($proStore -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) {
        # #302 (AUDIT-1.1) + #306: the run names what was run (pipeline / stage / step) and who asked for it; a scheduled
        # run keeps the job as the actor and names who last set the pipeline.
        $pipeAfter = [ordered]@{ pipeline = [string]$pipeDefinition.Name; scope = [string]$pipeResult.Scope; target = [string]$pipeResult.Target; requestedBy = [string]$pipeResult.RequestedBy
                                 trigger = $pipeResult.Trigger; fromStep = $pipeResult.FromStep; state = $pipeResult.State
                                 steps = @($pipeResult.Steps | ForEach-Object { [ordered]@{ stage = $_.Stage; job = $_.Job; state = $_.State; execution = $_.Execution } }) }
        if (-not $pipeResult.RequestedBy -and -not (Get-SIJobAttribution -Invoke $proStore.Invoke)) {
            $setBy = Get-SIChangeAttribution -Invoke $proStore.Invoke -TargetKey 'jobflow/daily' -Kind 'flow' -Days 3650 -Log { param($l, $m) & $say 'WARN' $m }
            if ($setBy) { $pipeAfter['flowSetBy'] = $setBy.Actor }
        }
        $null = Write-SIAuditEvent -Store $proStore -Action 'job.flow.run' -Actor (Get-SIAuditActor -Job 'pipeline runner') -ActorSource 'job' -Target ('flow/{0}' -f $pipeResult.FlowRunId) `
            -Reason $(if ($pipeResult.RequestedBy) { 'run now by ' + $pipeResult.RequestedBy } else { '' }) `
            -Outcome $(if ($pipeResult.State -eq 'Succeeded') { 'ok' } elseif ($pipeResult.State -eq 'Cancelled' -or (Test-SIJobFlowThrottledOnly -State $pipeResult)) { 'held' } else { 'error' }) -OutcomeText ('{0}: {1}' -f $pipeText, $pipeSummary) -CorrelationId $pipeResult.FlowRunId -JobRun $pipeResult.FlowRunId `
            -After $pipeAfter
    }
    # #1741 (Invardia's yes 2026-12-19) THE COPIES THE CI AND ASSET PAGES READ, AT THE RUN'S END: the run record is closed, its
    # report sent -- and the install's lock is still this runner's (the drain releases it after this block), so no new run can
    # start and rewrite the copies' source tables while they are written. The pointer moved before (early, or at the end
    # above); until the copies are done the web app says the CI pages are being updated (PublishedRun CopiedAt < PublishedAt).
    # Copies already current = one cheap read. The lock is beaten while they are written (also while a wave waits); THE STALL RULE of the run's steps (Get-SIPipelineStallRule QuietMinutes): nothing written for that long = the
    # writing is stopped and reported (a warning row, as a silent step), the lock is released and the next run starts.
    # A CANCELLED run is skipped: the cancel released the lock (#700) -- the next wake-up's upkeep catches the copies up.
    if ($publishSql -and [string]$pipeResult.State -ne 'Cancelled') {
        try {
            $cpBeat = New-SIPipelineLockBeat -Control $control -Holder $lockHolder -FlowRunId ([string]$pipeResult.FlowRunId) -What ('run {0}: the CI and asset pages are updated to the run shown' -f $pipeResult.FlowRunId) -Log $say
            $null = & $cpBeat
            $cpStall = [int](Get-SIPipelineStallRule).QuietMinutes * 60
            $cpOut = Invoke-SIPublishedCopyRunEnd -Invoke $publishSql -Beat $cpBeat -Log $say -StallSeconds $cpStall @upkeepPhaseArgs
            if ($cpOut.Stopped -and (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue)) {
                Send-SIRunHealthRow -RunContext $pipeCtx -Phase Guard -ExitReason 'warning' -ErrorMessage ([string]$cpOut.Reason) -NoTelemetry
            }
        } catch { & $say 'WARN' ('the CI and asset pages were not updated at the run''s end ({0}) -- the next wake-up does it' -f $_.Exception.Message) }
        # SI_Data_ShowFindingsFirst, the proof: what was shown before the tasks is what is shown now (one log line; nothing to
        # compare = nothing is read)
        if (Get-Command -Name Write-SIDataShownChecksum -ErrorAction SilentlyContinue) { $null = Write-SIDataShownChecksum -Invoke $publishSql -Run ([string]$pipeResult.FlowRunId) -When 'end' -Log $say }
    }
    $pipeResult
}

# ---- never under an update (framework UPDATE-1.6: the updater runs on its own daily schedule, never in the pipeline) ----
# The updater never installs while a pipeline run is going (owner 2026-10-23, its run gate; replaces the 2026-10-12 rule
# that it installed at once); the pipeline does not start while an update runs -- it ends this wake-up (what waits stays
# queued; a due slot stays due) and the next wake-up tries again.
$updateRunning = . {
    # CR5 step 1 (#655): the updater job's name from the install record (cfg.InstallState 'InstallNames'), else today's name
    . (Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1')
    $updaterJobName = Get-SIInstallName -Role updater -Record (Read-SIInstallNamesRecord -Store $proStore)
    # NO FRESH BEAT = DEAD (engine\_shared\SI-ExecutionLiveness.ps1): an updater execution counts only while it beats the
    # install lock or its own row in the Pro database -- read here; an install without one keeps the old rule (no beats to read)
    $updLockStore = if ($proStore) { New-SIExecutionLockStore -Invoke $proStore.Invoke } else { $null }
    if ($null -eq $global:SI_ExecutionStopped) { $global:SI_ExecutionStopped = @{} }
    {
        # $armSeams, never $seams: with a producer job $seams is the collect-in-parts wrapper, whose Arm is $null -- the check
        # then failed on every wake-up ("The expression after '&' ...") and the pipeline could start under an update
        try { $r = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, $updaterJobName) $null }
        catch { if ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') { return '' } else { throw } }
        $updLocks = @(); $updKnown = $false
        if ($updLockStore -and @($r.value | Where-Object { Test-SIExecutionRunning $_ }).Count) {
            try { $lr = Read-SIExecutionLocks -Store $updLockStore; $updLocks = @($lr.Rows); $updKnown = [bool]$lr.Known }
            catch { & $say 'WARN' ('whether the update still works could not be read ({0}) -- a running update is waited for as before' -f $_.Exception.Message) }
        }
        $upd = Get-SIPipelineUpdateLiveness -Executions @($r.value) -Locks $updLocks -LocksKnown $updKnown -Stopped $global:SI_ExecutionStopped
        # #1406: an update that is quiet while Azure runs it is waited for -- never stopped, its lock never taken over; said once
        if ($null -eq $global:SI_ExecutionQuietSaid) { $global:SI_ExecutionQuietSaid = @{} }
        if (@($upd.Quiet).Count) { Write-SIExecutionQuietOnce -Live @($upd.Quiet) -Log $say -Said $global:SI_ExecutionQuietSaid }
        if (@($upd.Dead).Count -and (& $siWakeOn)) {
            # d9d532f5: the queue start is on -- the engine stops NOTHING of the updater. It asks for ONE plain updater start per
            # dead execution (si-wake-updater); the updater's own start stops the dead one (its overlap check, said and raised
            # to Invardia) and runs. Until Azure shows that execution ended, the pipeline waits (the next wake-up looks again).
            foreach ($dx in @($upd.Dead)) {
                $dn = [string]$dx.Name
                $dk = 'wake:' + $dn
                # review 3.1.91 item 13: asked again once SIWakeDeadAskMinutes have passed (never only once per process: a request
                # the receiver could not act on must not be the last one) -- at most one request per dead execution per 15 minutes
                # per runner process, and one per wake-up of a new process (the receiver collapses repeats within its execution and
                # the updater's own overlap check steps a second start aside)
                if ($global:SI_ExecutionStopped.ContainsKey($dk) -and ([datetime]::UtcNow - [datetime]$global:SI_ExecutionStopped[$dk]).TotalMinutes -lt $siWakeDeadAskMinutes) { continue }
                $wq = & $siWakeSend 'updater' '' ('dead-update:' + $dn)
                if ($wq -and $wq.Ok) { $global:SI_ExecutionStopped[$dk] = [datetime]::UtcNow; & $say 'WARN' ('caj-si-updater execution {0} has stopped beating -- the updater is started through its queue ({1}); its own start stops the dead one' -f $dn, $wq.Line) }
                elseif ($wq) { & $say 'WARN' ('caj-si-updater execution {0} has stopped beating, and the updater could not be asked to start ({1}) -- the next wake-up tries again' -f $dn, $wq.Why) }
            }
            # the 6-hour fallback of the stop path holds here too: a dead execution past it no longer holds the pipeline
            $dHold = @(@($upd.Dead) | Where-Object { -not ($_.PSObject.Properties['PastFallback'] -and $_.PastFallback) })
            if ($dHold.Count -and -not $upd.Running) { return ('caj-si-updater execution {0} (it has stopped beating; the updater''s own start stops it)' -f [string]$dHold[0].Name) }
        } elseif (@($upd.Dead).Count) {
            # a dead update is STOPPED, said, and raised to Invardia; the waiting work goes on in this wake-up
            $updStop = Invoke-SIExecutionDeadStop -Dead @($upd.Dead) -OthersLive ([bool]$upd.Running) -Stopped $global:SI_ExecutionStopped -Log $say `
                -Stop { param($n) $null = & $armSeams.Arm 'POST' (Get-SIExecutionStopPath -Base $armSeams.Base -Job $updaterJobName -Execution $n) @{} } `
                -Alert { param($ev) $null = Send-SIExecutionStoppedAlert -Event $ev -Log $say }
            if (@($updStop.Blocking).Count -and -not $upd.Running) { return ('caj-si-updater execution {0} (it could not be stopped)' -f @($updStop.Blocking)[0].Name) }
        }
        [string]$upd.Running
    }
}

# ---- 2026-10-23: AN UPDATE WAITS FOR THE PIPELINE (a container): the updater found a run going and left its wait mark on
# its own job (tag si-update-waits). The runner then starts no NEW run: it starts the updater (once per mark, with
# SI_UPDATER_MODE = pending-update -- the same start body as the heartbeat's "update now") and what waits in the queue
# starts after it, on the new build. Reading the mark fails = nothing is held back. This identity starts the pipeline's
# jobs already ("Container Apps Jobs Contributor" on the jobs' resource group, Bootstrap-ContainerAppJob.ps1) -- no new right.
$updateWaits = $null; $startUpdate = $null; $updateLetGo = $null
if ($updaterJobName) {
    # when this install's runner let go of it after its last run: an update that waits is counted from there (the copies the pages
    # read are written after the run's own end and can take hours). No Pro database = counted from the run's end, as before
    if ($proStore) { $updateLetGo = { param($RunId, $EndedUtc, $NowUtc) Get-SIPipelineUpdateLetGo -Invoke $proStore.Invoke -FlowRunId ([string]$RunId) -EndedUtc $EndedUtc -NowUtc $NowUtc } }
    if (-not (Get-Command -Name New-SIUpdateNowStartTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
    $updateWaits = {
        $j = $null
        try { $j = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $updaterJobName) $null }
        catch { if ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') { return $null } else { throw } }
        if (-not $j -or -not $j.tags -or -not $j.tags.PSObject.Properties['si-update-waits']) { return $null }
        ConvertFrom-SIPipelineUpdateWaitsTag -Value ([string]$j.tags.'si-update-waits')
    }
    $startUpdate = {
        param($W, $BeforeStart)
        $ex = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, $updaterJobName) $null
        $may = Get-SIPipelineUpdateStart -Waits $W -Executions @($ex.value)
        if ($may.Running) { return [pscustomobject]@{ Started = $true; Text = $may.Text; Seen = $true } }
        if (-not $may.Start) { return [pscustomobject]@{ Started = $false; Text = $may.Text; Seen = $true } }
        # #1129: the install's lock is released right before the updater is asked for -- the update's run gate then finds the install free.
        # EVERYTHING THAT CAN FAIL OR WAIT IS DONE BEFORE THE RELEASE; after it ONE call is left, with one time limit for all its
        # tries. It fails or runs out of time = this wake-up ends and takes nothing more (Invoke-SIPipelineDrain), the next one tries again.
        $within = (Get-SIWakeSendSeconds -Name HandOffSeconds)
        # d9d532f5: the queue start is on -- ONE request on si-wake-updater instead of the start
        if (& $siWakeOn) {
            # no sign-in to the storage account = nothing can be sent: the lock is given up and this wake-up ends, as after a failed send
            $noToken = ''; try { $null = Get-SIAzureToken -Audience Storage } catch { $noToken = (([string]$_.Exception.Message) -split "`n")[0] }
            if ($BeforeStart) { & $BeforeStart }
            if ($noToken) { throw ('the updater could not be asked to start: no sign-in to the storage account ({0})' -f $noToken) }
            $wq = & $siWakeSend 'updater' 'pending-update' 'an update waits for the pipeline' $null 'start' $within
            if (-not $wq -or -not $wq.Ok) { throw ('the updater could not be asked to start: {0}' -f $(if ($wq) { $wq.Why } else { 'the queue start is off' })) }
            return [pscustomobject]@{ Started = $true; Text = ('{0} ({1})' -f $updaterJobName, $wq.Line) }
        }
        $job = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $updaterJobName) $null
        $startBody = New-SIUpdateNowStartTemplate -Job $job -Mode 'pending-update' | ConvertTo-Json -Depth 50 -Compress
        if ($proStore) { $null = Add-SIDirectStartMark -Invoke $proStore.Invoke -Target 'updater' -LimitSeconds ((Get-SIWakeSendSeconds -Name NoteSeconds)) }
        $startUri = 'https://management.azure.com{0}/{1}/start?api-version={2}' -f $armSeams.Base, $updaterJobName, $script:SIJobFlow.ArmApi
        if ($BeforeStart) { & $BeforeStart }
        $ra = Invoke-SIWithinLimit -LimitSeconds $within -Call { param([int]$TimeoutSec) Invoke-SIAzRestRequest -Method POST -Uri $startUri -Body $startBody -TimeoutSec $TimeoutSec -MaxAttempts 1 -What 'the start of the updater' }
        $r = $null; if ($ra -and "$($ra.Content)".Trim()) { try { $r = $ra.Content | ConvertFrom-Json } catch { $r = $null } }
        # (Seen: Azure named the execution it started -- a request on the queue is no start yet)
        [pscustomobject]@{ Started = $true; Seen = [bool]($r -and $r.PSObject.Properties['name'] -and $r.name); Text = ('{0} execution {1}' -f $updaterJobName, $(if ($r -and $r.PSObject.Properties['name']) { [string]$r.name } else { '(started)' })) }
    }
}

# ---- never a NEW run on replaced code (a container): the image this execution started with, read once, against the
# flow job's image now -- an update rolls a new image into the job; a runner that started before it finishes what it runs
# and leaves the queue to the next wake-up (a new execution, on the new image). Unreadable = current (never stops a run).
$codeCurrent = $null
if ("$env:CONTAINER_APP_JOB_NAME".Trim()) {
    $flowJobName = "$env:CONTAINER_APP_JOB_NAME".Trim()
    $readFlowImage = {
        try { $j = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $flowJobName) $null; [string](@($j.properties.template.containers)[0].image) } catch { '' }
    }
    $flowStartImage = & $readFlowImage
    if ($flowStartImage) { $codeCurrent = { Test-SIPipelineCodeCurrent -StartImage $flowStartImage -NowImage (& $readFlowImage) } }
}

# ---- #1050 (owner 2026-11-01): AN INDEX THAT DID NOT FIT AN UPDATE is built in an idle window (cfg.IndexBuild).
# #1111 (owner 2026-11-05: "why not split this into 2 jobs" / "we cannot have env that doesnt upd suddently"): by THE INDEX
# BUILD JOB caj-si-index-build -- never by the updater (it has no index-build mode; anything that asks "is the updater
# running" sees only updates). When nothing is going (no run, no open step, no data sync, no data out) and NO UPDATE waits
# (the updater's wait mark) or runs, and the index's window fits (a resumable one: the window's minutes, it pauses at its
# end; a filtered one: its estimate -- or once after 7 days), this wake-up starts that job with the index and the window.
# The job takes the install's lock (a run waits for it) and gives it up -- pausing its build -- the moment an update wants
# to go. One plain line when it starts; nothing said while it waits. A job that is not there yet (an install the next update
# brings it to) is said once per wake-up as a warning. Never stops the wake-up.
# #1316 follow-up: on an install whose runs go back to back, a long-waiting index is built in the gap before a SCHEDULED run
# (Get-SIIndexBuildWindowDecision -StartDue) -- this wake-up then starts no run ($ixHoldsRun) and the run starts late.
$ixHoldsRun = ''
if ($updaterJobName -and $proStore -and $runStore -and $updateRunning) {
    try {
        if (-not (Get-Command -Name Get-SIIndexBuildWindowDecision -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-IndexBuild.ps1') }
        $ixRows = @(Read-SIIndexBuildRows -Invoke $proStore.Invoke)
        $ptSwitch = Test-SIIndexBuildPartitionSwitch -Value $global:SI_Data_RetireByPartition
        # #1316 x #1317: a columnstore index of sidata.Finding waits while the table's move onto the collection partitions is
        # pending -- never started for it now (the next index or the partitions go instead); it is built aligned after the move
        $ixRows = @((Select-SIColumnstoreRowsNotHeld -Rows $ixRows -Invoke $proStore.Invoke -SwitchOn $ptSwitch).Rows)
        # 3.1.115 review A-B1: while the move IN PLACE of sidata.Finding is underway its waiting rows are set aside -- the window
        # goes to the partition step below, which resumes the move's own paused build (never an index job that can only wait)
        $ixRows = @((Select-SIIndexRowsBesideMove -Rows $ixRows -Invoke $proStore.Invoke -SwitchOn $ptSwitch).Rows)
        # #1317 (SI_Data_RetireByPartition, on by default): the collection partitions in the same idle window -- the job is
        # started for them only when no index starts and partition work waits (read with the engine's own read rights)
        $ptWork = $false
        if (Test-SIIndexBuildPartitionSwitch -Value $global:SI_Data_RetireByPartition) {
            try { $ptWork = [int](& $proStore.Invoke (Get-SIPartitionWorkSql) @{ Low = '4' } 'scalar') -eq 1 } catch { $ptWork = $false; & $say 'WARN' ('whether the collection partitions wait could not be read ({0}) -- the next wake-up looks again' -f $_.Exception.Message) }
        }
        # 3.1.66 S0-6 THE DATA SYNC'S IDLE MODE (engine\pro-data\_shared\SI-DataSyncIdle.ps1): older collections or backfills wait --
        # read with the engine's own read rights; since when they wait is recorded (the gap rule: no idle window in 24 h). A full
        # pass that ran since the last run ended and left work waits for the next run (work it cannot do now)
        $dsWork = $false; $dsState = $null; $dsJobKey = 'asset-datasync'
        $dsFile = Join-Path $siRoot 'engine/pro-data/_shared/SI-DataSyncIdle.ps1'
        if ((-not @($installed).Count -or @($installed) -contains ('caj-si-' + $dsJobKey)) -and (Test-Path -LiteralPath $dsFile)) {
            try {
                if (-not (Get-Command -Name Get-SIDataIdleWorkSql -ErrorAction SilentlyContinue)) { . $dsFile }
                $dsWork = [int](& $proStore.Invoke (Get-SIDataIdleWorkSql) @{} 'scalar') -eq 1
                $dsState = Read-SIDataIdleState -Invoke $proStore.Invoke
                $null = Save-SIDataIdleWaitSince -Invoke $proStore.Invoke -Work $dsWork -State $dsState
                if ($dsWork) { $dsState = Read-SIDataIdleState -Invoke $proStore.Invoke; if (Test-SIDataIdleRanSinceRun -State $dsState -Invoke $proStore.Invoke) { $dsWork = $false } }
            } catch { $dsWork = $false; & $say 'WARN' ('whether the data sync''s idle work waits could not be read ({0}) -- the next wake-up looks again' -f $_.Exception.Message) }
        }
        if (@($ixRows | Where-Object { $_.State -in @('waiting', 'paused', 'building') }).Count -or $ptWork -or $dsWork) {
            if (-not (Get-Command -Name Get-SIDataHousekeepingBusy -ErrorAction SilentlyContinue)) {
                . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataModel.ps1')
                . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataSql.ps1')
            }
            $ixJobs = @('asset-datasync', 'data-out')
            if (@($installed).Count) { $ixJobs = @($ixJobs | Where-Object { @($installed) -contains ('caj-si-' + $_) }) }
            $ixJobRunning = if ($seams -and $seams.PSObject.Methods['Running']) { { param($j) $seams.Running($j) } } else { $null }
            $ixBusy = Get-SIDataHousekeepingBusy -SettingsInvoke $proStore.Invoke -JobRunning $ixJobRunning -Jobs $ixJobs
            $ixNow = [datetime]::UtcNow
            $ixDue = Get-SIJobFlowDue -Definition $pipeDefinition -Previous $runStore.Load() -NowUtc $ixNow
            $ixUpd = ''; try { $ixUpd = [string](& $updateRunning) } catch { $ixUpd = 'whether the updater runs could not be read' }
            # the updater's wait mark (an update waits to install): the update goes first -- unreadable = it may wait
            $ixWaits = ''; if ($updateWaits) { try { $ixW = & $updateWaits; if ($ixW) { $ixWaits = $(if ([string]$ixW.Reason) { [string]$ixW.Reason } else { 'the updater''s wait mark is set' }) } } catch { $ixWaits = 'whether an update waits could not be read' } }
            if (-not (Get-Command -Name New-SIJobStartTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
            $ixJobName = (Get-SIIndexBuildContract).Job
            # RIGHTS-1 7b part B: the index build job runs as the UPDATER identity -- once the queue start is on it is
            # started by ONE request on si-wake-index-build (its window's values, each bounded by the receiver's allow-list);
            # off = the start below, as before. Returns the words the line says ('execution <name>' / 'queued <id> on ...').
            $ixStart = {
                param([System.Collections.IDictionary]$IxEnv, [string]$IxWhat)
                $ixW = & $siWakeSend 'index-build' '' ('idle window: ' + $IxWhat) $IxEnv
                if ($ixW) { if (-not $ixW.Ok) { throw $ixW.Why }; return [string]$ixW.Line }
                $ixJob = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $ixJobName) $null
                $null = Add-SIDirectStartMark -Invoke $proStore.Invoke -Target 'index-build' -LimitSeconds ((Get-SIWakeSendSeconds -Name NoteSeconds))
                $ixR = & $armSeams.Arm 'POST' ('{0}/{1}/start' -f $armSeams.Base, $ixJobName) (New-SIJobStartTemplate -Job $ixJob -Env $IxEnv -What 'the index build job')
                'execution {0}' -f $(if ($ixR -and $ixR.PSObject.Properties['name']) { [string]$ixR.name } else { '(started)' })
            }
            $ixJobRunning = ''; $ixJobThere = $true; $ixRecent = $true
            try {
                $ixEx = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, $ixJobName) $null; $ixJobRunning = [string](Test-SIUpdateNowUpdaterRunning -Executions @($ixEx.value) -NowUtc $ixNow -RunLimitSeconds 86400)
                $ixRecent = Test-SIIndexBuildJobStartedRecently -Executions @($ixEx.value) -NowUtc $ixNow
            }
            catch { if ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') { $ixJobThere = $false } else { $ixJobRunning = 'whether the index build job runs could not be read' } }
            # #1316 follow-up: a SCHEDULED start (no run runs or resumes, no Run now) is the gap an index may take first on an
            # install whose runs go back to back -- the run then starts late (Get-SIIndexBuildWindowDecision -StartDue)
            $ixStartDue = ([string]$ixDue.Action -eq 'Start') -and -not [bool]$pipeRequest
            $ixDec = Get-SIIndexBuildWindowDecision -Rows $ixRows -NowUtc $ixNow -NextRunUtc $ixDue.NextUtc -Busy $ixBusy -UpdaterRunning $ixUpd -UpdateWaits $ixWaits -IndexJobRunning $ixJobRunning -RunDue ([string]$ixDue.Action -in @('Resume', 'Busy') -or [bool]$pipeRequest) -StartDue $ixStartDue -IndexJobStartedRecently $ixRecent -LastGapHoldUtc $(if ($ixStartDue) { Read-SIIndexBuildGapHold -Invoke $proStore.Invoke -NowUtc $ixNow } else { $null })
            # #1317: no index starts now -- the collection partitions, by the same window rule (a resumable piece of work). Its own
            # rule: idle windows only (a scheduled start counts as a run due -- the busy-install path is the update's bounded step)
            $ptStart = $false
            if (-not $ixDec.Start -and $ptWork) {
                $ptRunDue = ([string]$ixDue.Action -in @('Start', 'Resume', 'Busy') -or [bool]$pipeRequest)
                $ptDec = Get-SIIndexBuildWindowDecision -Rows @(Get-SIPartitionWorkRow -NowUtc $ixNow) -NowUtc $ixNow -NextRunUtc $ixDue.NextUtc -Busy $ixBusy -UpdaterRunning $ixUpd -UpdateWaits $ixWaits -IndexJobRunning $ixJobRunning -RunDue $ptRunDue
                if ($ptDec.Start) { $ixDec = $ptDec; $ptStart = $true }
            }
            if ($ixDec.Start -and -not $ixJobThere) {
                & $say 'WARN' ('index {0} on {1} waits: the index build job {2} is not there yet -- the next update makes it' -f $ixDec.Index.Name, $ixDec.Index.Table, $ixJobName)
            } elseif ($ixDec.Start -and $ptStart) {
                $ptKeep = Get-SIDataKeepCollectionsSetting -Globals @{ SI_Data_KeepCollections = $global:SI_Data_KeepCollections }
                $ixEnv = [ordered]@{ SI_INDEXBUILD_TABLE = ''; SI_INDEXBUILD_INDEX = ''; SI_INDEXBUILD_MINUTES = [string][Math]::Min(1440, [int]$ixDec.Minutes); SI_INDEXBUILD_FORCE = '0'; SI_INDEXBUILD_PARTITIONS = '1'; SI_INDEXBUILD_KEEP = [string][int]$ptKeep }
                $ixExec = & $ixStart $ixEnv 'the collection partitions'
                & $say 'INFO' ('the collection partitions: the index build job works on them now ({0}) -- {1}' -f $ixDec.Why, $ixExec)
            } elseif ($ixDec.Start) {
                $ixEnv = [ordered]@{ SI_INDEXBUILD_TABLE = [string]$ixDec.Index.Table; SI_INDEXBUILD_INDEX = [string]$ixDec.Index.Name; SI_INDEXBUILD_MINUTES = [string][Math]::Min(1440, [int]$ixDec.Minutes); SI_INDEXBUILD_FORCE = $(if ($ixDec.Force) { '1' } else { '0' }); SI_INDEXBUILD_PARTITIONSWITCH = $(if ($ptSwitch) { '1' } else { '0' }); SI_INDEXBUILD_CAP = $(if ($ixDec.PSObject.Properties['Cap'] -and $ixDec.Cap) { '1' } else { '0' }) }
                $ixExec = & $ixStart $ixEnv ('index ' + [string]$ixDec.Index.Name)
                & $say 'INFO' ('index {0} on {1}: the index build job builds it now ({2}) -- {3}' -f $ixDec.Index.Name, $ixDec.Index.Table, $ixDec.Why, $ixExec)
                # the gap before a scheduled run: THIS wake-up starts no run (the job takes the install's lock in its first
                # minute; the next wake-up finds it held and the run waits -- never cancelled), said once here
                if ($ixDec.HoldsRun) {
                    $null = Save-SIIndexBuildGapHold -Invoke $proStore.Invoke -NowUtc $ixNow
                    $ixHoldsRun = ('the scheduled run starts late: index {0} on {1} is built first (the runs go back to back, so no idle window comes); the next wake-up starts the run once the index build job lets the install go' -f $ixDec.Index.Name, $ixDec.Index.Table)
                    & $say 'WARN' $ixHoldsRun
                }
            }
            # 3.1.66 S0-6 / S0-6b: no index and no partition work starts now -- the data sync's idle mode (the data sync job, its own
            # identity and environment), by the same window rule (Get-SIDataIdleDecision). The gap before a scheduled run only once
            # the work waited 24 h without an idle pass: a BOUNDED slice after the run that was published (a run that runs or has
            # open steps is Busy), and the next run starts late -- at most once a day. While the pass works no NEW run starts (the
            # drain's hold below, from the pass's state).
            if (-not $ixDec.Start -and $dsWork) {
                $dsLock = ''; try { $dsLock = [string](& $proStore.Invoke (Get-SIDataIdleLockSql) @{} 'scalar') } catch { $dsLock = 'whether the install''s lock is held could not be read' }
                # 3.1.70 (live 2026-12-02): a run request that waits in the queue starts first -- no idle pass at this wake-up
                # (a due scheduled run's own request keeps the gap rule, -StartDue). Unreadable queue = a request may wait.
                $dsRunWaits = ''; try { $dsRunWaits = Get-SIDataIdleRunWaits -Queue @($control.List()) -StartDue $ixStartDue } catch { $dsRunWaits = 'whether a run waits in the queue could not be read' }
                $dsDec = Get-SIDataIdleDecision -NowUtc $ixNow -State $dsState -NextRunUtc $ixDue.NextUtc -Busy $ixBusy -UpdaterRunning $ixUpd -UpdateWaits $ixWaits -IndexJobRunning $ixJobRunning -LockHeld $dsLock -RunWaits $dsRunWaits `
                    -RunDue ([string]$ixDue.Action -in @('Resume', 'Busy') -or [bool]$pipeRequest) -StartDue $ixStartDue -LastGapHoldUtc $(if ($ixStartDue) { Read-SIIndexBuildGapHold -Invoke $proStore.Invoke -NowUtc $ixNow } else { $null })
                if (-not $dsDec.Start -and $dsDec.PSObject.Properties['RunWaits'] -and $dsDec.RunWaits) { & $say 'INFO' ('the data sync''s idle work does not start now: {0}' -f $dsDec.Why) }
                if ($dsDec.Start) {
                    $dsJobName = 'caj-si-' + $dsJobKey
                    $dsJob = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $dsJobName) $null
                    $dsR = & $armSeams.Arm 'POST' ('{0}/{1}/start' -f $armSeams.Base, $dsJobName) (New-SIJobStartTemplate -Job $dsJob -Env (Get-SIDataIdleStartEnv -Minutes ([int]$dsDec.Minutes) -Slice:([bool]$dsDec.HoldsRun)) -What 'the data sync job')
                    $null = Save-SIDataIdleState -Invoke $proStore.Invoke -By 'caj-si-flow' -Set ([ordered]@{ last = (Format-SIDataIdleTime $ixNow); until = (Format-SIDataIdleTime $ixNow.AddMinutes([int]$dsDec.Minutes + 5)); end = $null; outcome = $null; slice = $(if ($dsDec.HoldsRun) { 1 } else { 0 }) })
                    & $say 'INFO' ('the data sync works on earlier collections and backfills in idle time ({0}) -- execution {1}' -f $dsDec.Why, $(if ($dsR -and $dsR.PSObject.Properties['name']) { [string]$dsR.name } else { '(started)' }))
                    if ($dsDec.HoldsRun) {
                        $null = Save-SIIndexBuildGapHold -Invoke $proStore.Invoke -NowUtc $ixNow
                        $ixHoldsRun = ('the scheduled run starts late: the data sync works on earlier collections and backfills first, at most {0} min (the runs go back to back, so no idle window came in 24 h); the next wake-up starts the run once it has ended' -f [int]$dsDec.Minutes)
                        & $say 'WARN' $ixHoldsRun
                    }
                }
            }
        }
    } catch { & $say 'WARN' ('an index waiting for an idle window was not looked at by this wake-up ({0}) -- the next one tries again' -f $_.Exception.Message) }
}

# ---- a CANCELLED run is final (live 2026-10-19, ring 2): what a runner that never saw the cancel left running, or started
# again, is stopped by the runner that holds the lock now; a run written back to Running is ended Cancelled again
$closeCancelled = {
    param($CRun)
    Close-SIJobFlowCancelledRun -State $CRun -Stop $(if ($seams.PSObject.Methods['Stop']) { { param($j, $e) $seams.Stop($j, $e) } } else { $null }) `
        -Running $(if ($seams.PSObject.Methods['Running']) { { param($j) $seams.Running($j) } } else { $null }) -Save { param($s) $runStore.Save($s) } -NowUtc ([datetime]::UtcNow) -Log $say `
        -StopWorkers $stopWorkers
}

# ---- a step of a run that has ENDED is never left open (live 2026-10-21, ring 2: two step rows of runs cancelled two days
# earlier still said Running) -- every wake-up closes them with the reason, in one statement. Only ended runs' rows: never
# the run that is going on, never the lock. A failing close is said and never stops the wake-up.
if ($runStore -and $runStore.PSObject.Methods['CloseEndedRunSteps']) {
    # #882: what may still run for a started step row of an ended run is stopped FIRST -- its recorded execution and its
    # workers (their queue runs closed) -- never what the run going on now follows or runs (Get-SIJobFlowEndedStepStops).
    # A step closed here leaves nothing behind that writes for a run that is over. A failing stop is said, never fatal.
    if ($runStore.PSObject.Methods['EndedRunOpenSteps']) {
        try {
            $endedOpen = @($runStore.EndedRunOpenSteps())
            if ($endedOpen.Count) {
                $liveRun = $null
                try { $lr0 = $runStore.Load(); if ($lr0 -and [string]$lr0.State -notin $script:SIPipeline.RunFinished) { $liveRun = $lr0 } } catch { $liveRun = $null }
                foreach ($es in @(Get-SIJobFlowEndedStepStops -Rows $endedOpen -Live $liveRun)) {
                    if ([string]$es.Execution -and $seams.PSObject.Methods['Stop']) {
                        try { $seams.Stop([string]$es.Job, [string]$es.Execution); & $say 'WARN' ('{0}: execution {1} of a run that has ended was asked to stop' -f $es.Job, $es.Execution) }
                        catch { & $say 'WARN' ('{0}: execution {1} of a run that has ended could not be stopped ({2})' -f $es.Job, $es.Execution, $_.Exception.Message) }
                    }
                    if ($es.Workers -and $stopWorkers) {
                        try { $null = & $stopWorkers ([string]$es.Job) $es.SinceUtc ([string]$es.Execution) } catch { & $say 'WARN' ('{0}: the workers of a run that has ended could not be stopped ({1})' -f $es.Job, $_.Exception.Message) }
                    }
                    if ([string]$es.Why) { & $say 'INFO' ('{0}: {1}' -f $es.Job, $es.Why) }
                }
            }
        } catch { & $say 'WARN' ('what still runs for the open step rows of ended runs could not be read this time: {0}' -f $_.Exception.Message) }
    }
    try {
        $closedSteps = [int]$runStore.CloseEndedRunSteps()
        if ($closedSteps -gt 0) { & $say 'INFO' ('{0} step row(s) of runs that had already ended were still open -- closed (the run ended before they finished)' -f $closedSteps) }
    } catch { & $say 'WARN' ('the open step rows of ended runs could not be closed this time: {0}' -f $_.Exception.Message) }
}

# ---- #945 (owner 2026-10-29; live, a customer install: the correlation step's execution ended Failed on 28 Oct 03:09Z and the run still
# showed it running on 29 Oct, holding the install) -- EVERY wake-up, also one that finds the install busy, reads the
# executions of the running run's open steps. An execution that has ENDED (Failed / Stopped / Succeeded) at least 35 minutes
# ago while its step still says Running closes the step with that result (Get-SIJobFlowEndedExecutionCloses), only while the
# row still says Running with that execution. The run then goes on by the normal rules: the runner that holds it takes the
# close over at its next poll, or the next runner resumes it (a failed step's dependants are skipped, the run ends).
# Only reads executions and writes the one row: nothing is ever stopped here. A list that cannot be read closes nothing.
if ($armSeams -and $armSeams.PSObject.Methods['Executions'] -and $runStore -and $runStore.PSObject.Methods['CloseOpenStep']) {
    try {
        $eoRun = $runStore.Load()
        if ($eoRun -and [string]$eoRun.State -notin $script:SIJobFlow.RunFinished) {
            $eoParts = @{}; foreach ($eoP in @($producers)) { $eoParts[((([string]$eoP) -replace '^caj-si-', '') -replace '-producer$', '')] = $true }
            $eoLists = @{}
            foreach ($eoSt in @($eoRun.Steps | Where-Object { $_ -and [string]$_.State -eq 'Running' -and [string]$_.Execution -and -not ([string]$_.Execution).Contains('@') })) {
                $eoKey = Get-SIJobFlowKey ([string]$eoSt.Job)
                if ($eoLists.ContainsKey($eoKey)) { continue }
                $eoJob = if ($eoParts.ContainsKey($eoKey)) { $eoKey + '-producer' } else { $eoKey }
                try { $eoLists[$eoKey] = @($armSeams.Executions($eoJob)) }
                catch { $eoLists[$eoKey] = $null; & $say 'WARN' ('{0}: whether its execution {1} has ended could not be read this time ({2}) -- nothing is closed; the next wake-up reads again' -f $eoKey, $eoSt.Execution, $_.Exception.Message) }
            }
            foreach ($eoClose in @(Get-SIJobFlowEndedExecutionCloses -State $eoRun -ExecutionsByJob $eoLists -NowUtc ([datetime]::UtcNow) -PartsJobs $eoParts)) {
                try {
                    if ([int]$runStore.CloseOpenStep([string]$eoRun.FlowRunId, $eoClose) -gt 0) {
                        & $say 'WARN' ('step {0} {1}: its execution {2} ended {3} at {4:yyyy-MM-dd HH:mm}Z while the run still showed it running -- the step is closed {5}; the run goes on by the normal rules' -f $eoClose.Order, $eoClose.Job, $eoClose.Execution, $eoClose.Status.ToLowerInvariant(), $eoClose.EndedUtc, $eoClose.State.ToLowerInvariant())
                    }
                } catch { & $say 'WARN' ('step {0} {1}: its ended execution could not be recorded this time ({2}) -- the next wake-up tries again' -f $eoClose.Order, $eoClose.Job, $_.Exception.Message) }
            }
        }
    } catch { & $say 'WARN' ('whether the running steps'' executions have ended could not be checked this time: {0}' -f $_.Exception.Message) }
}

# (owner 2026-11-05: "it must not auto cancel a running job due to missing upd") -- no update is started on a busy wake-up to
# cancel the running run any more: a waiting update is installed between two runs (the wait mark, Invoke-SIPipelineDrain).

# framework SEC-LANE-1: an image-only security release that waits starts the updater (defined above, also run by a busy wake-up)
& $imageOnlyWake $updaterJobName

$drain = $null
try {
    # OPEN-04: a change without a verified signed request holds every NEW run (the sentence said above); a resume never
    $startHold = { [string]$signedHold.Text }.GetNewClosure()
    # 3.1.66 S0-6 / release review B: so does an idle pass of the data sync while it is ALIVE (its execution runs, read from
    # Azure -- whatever the time; not read: its state, inside its window + margin) and a NEW run would start now: the pass is
    # asked to stop at its next unit and the run starts once it has ended (a run never meets it at its data sync step); a pass
    # asked StopGraceMinutes ago that still runs is stopped (its work is resumable). Nothing would start = nothing held.
    $dsHoldText = ''
    if ($proStore -and (Test-Path -LiteralPath (Join-Path $siRoot 'engine/pro-data/_shared/SI-DataSyncIdle.ps1'))) {
        try {
            if (-not (Get-Command -Name Get-SIDataIdleRunHold -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/pro-data/_shared/SI-DataSyncIdle.ps1') }
            $dsState = Read-SIDataIdleState -Invoke $proStore.Invoke
            if ($dsState) {
                $dsAlive = $null; $dsExec = ''
                if ($armSeams -and $armSeams.PSObject.Methods['Running']) {
                    try { $dsR = $armSeams.Running('asset-datasync'); $dsExec = $(if ($dsR -and $dsR.PSObject.Properties['IdleExecution']) { [string]$dsR.IdleExecution } else { '' }); $dsAlive = [bool]$dsExec } catch { $dsAlive = $null; $dsExec = '' }
                }
                # review A delta: the record says a pass runs, Azure lists none (a stop, a kill) -- its end is recorded ('gone'), so
                # nothing (the updater's run gate, the hold of runs) waits for a pass that is not there
                if (Test-SIDataIdleGone -State $dsState -Alive $dsAlive) {
                    $null = Save-SIDataIdleState -Invoke $proStore.Invoke -By 'caj-si-flow' -Set ([ordered]@{ end = (Format-SIDataIdleTime ([datetime]::UtcNow)); outcome = 'gone' })
                    & $say 'INFO' ('the data sync''s idle pass that started {0} is not running any more (stopped, or it ended without saying so) -- recorded as ended' -f [string]$dsState.last)
                    $dsState = Read-SIDataIdleState -Invoke $proStore.Invoke
                }
                $dsWould = [bool]$pipeRequest
                if (-not $dsWould) { try { $dsWould = ([string](Get-SIJobFlowDue -Definition $pipeDefinition -Previous $runStore.Load() -NowUtc ([datetime]::UtcNow)).Action -eq 'Start') } catch { $dsWould = $true } }
                if (-not $dsWould) { try { $dsWould = [bool]@(@($control.List()) | Where-Object { $_ -and [string]$_.State -eq 'Queued' }).Count } catch { $dsWould = $true } }
                $dsHold = Get-SIDataIdleRunHold -State $dsState -Alive $dsAlive -RunWould $dsWould
                $dsHoldText = [string]$dsHold.Text
                if ($dsHold.AskStop) {
                    $dsAsked = Request-SIDataIdleStop -Invoke $proStore.Invoke -State $dsState -Why 'a pipeline run is due -- it starts when this pass has ended'
                    # review B NEW-2: a slice past its own end is stopped at once (no grace: the run it delays starts when the slice's
                    # time is used, as the runner said); any other pass when it still runs StopGraceMinutes after it was asked
                    if ($dsExec -and $armSeams.PSObject.Methods['Stop'] -and ($dsHold.StopAtOnce -or (Test-SIDataIdleStopOverdue -AskedUtc $dsAsked -Alive $dsAlive))) {
                        try {
                            $armSeams.Stop('asset-datasync', $dsExec)
                            # its end recorded at once (the pass cannot say it any more): the updater's gate never waits for it
                            $null = Save-SIDataIdleState -Invoke $proStore.Invoke -By 'caj-si-flow' -Set ([ordered]@{ end = (Format-SIDataIdleTime ([datetime]::UtcNow)); outcome = 'stopped' })
                            & $say 'WARN' ('the data sync''s idle pass {0} {1} -- its execution was stopped (its work goes on in the next idle window); the run starts now' -f $dsExec, $(if ($dsHold.StopAtOnce) { 'used its slice''s time' } else { 'was asked to stop {0} min ago and still ran' -f [int](Get-SIDataIdleContract).StopGraceMinutes }))
                            # stopped: the run it held starts in this wake-up (its first steps collect; the data sync step comes long after)
                            $dsHoldText = ''
                        }
                        catch { & $say 'WARN' ('the data sync''s idle pass {0} could not be stopped ({1}) -- the run waits for it; the next wake-up tries again' -f $dsExec, $_.Exception.Message) }
                    }
                }
            }
        } catch { $dsHoldText = '' }
    }
    if ($dsHoldText) { $dsHoldSigned = $startHold; $startHold = { $h = [string](& $dsHoldSigned); if (-not $h) { $h = [string]$dsHoldText }; $h }.GetNewClosure() }
    # #1316 follow-up: the index build job was started for the gap before the scheduled run -- no run from this wake-up (it
    # would take the install before the job does); held like a busy install, the next wake-up starts the run
    if ($ixHoldsRun) { $drain = [pscustomobject]@{ Outcome = 'Blocked'; Runs = @(); Lock = [pscustomobject]@{ What = $ixHoldsRun } } }
    else {
    $drain = Invoke-SIPipelineDrain -Definition $pipeDefinition -Control $control -LoadLast { $runStore.Load() } -RunOne $pipeRunOne -Request $pipeRequest -Holder $lockHolder -Log $say -UpdateRunning $updateRunning -CodeCurrent $codeCurrent -CloseCancelled $closeCancelled -UpdateWaits $updateWaits -StartUpdate $startUpdate -UpdateLetGo $updateLetGo -StartHold $startHold
    }
} catch {
    # #913: the pipeline lock could not be reached because Azure SQL answered a transient error for about a minute (the lock
    # calls retried it -- Invoke-SIPipelineLockCall). Nothing was started under it, so no run was affected: one WARN, a
    # run-health row of class transient-sql (Outcome warning, no FixKind -- never a product defect, never a red alert), exit 0.
    # The next wake-up (5 minutes) runs as usual and starts what waits.
    $lockClass = if (Get-Command -Name Get-SIPipelineErrorClassTag -ErrorAction SilentlyContinue) { Get-SIPipelineErrorClassTag -ErrorRecord $_ } else { '' }
    if ($lockClass -eq 'transient-sql') {
        & $say 'WARN' ('this wake-up started nothing: {0}' -f $_.Exception.Message)
        if (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) {
            $tsCtx = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = 'flow'; ShardIndex = 0; ShardCount = 1; CollectionTime = [datetime]::UtcNow; StartedAt = [datetime]::UtcNow
                                         FailedStep = 'lock'; FailedStepError = [string]$_.Exception.Message; FailedStepErrorClass = 'transient-sql' }
            try { Send-SIRunHealthRow -RunContext $tsCtx -Phase End -ExitReason 'success-partial' -ErrorMessage $_.Exception.Message } catch { }
        }
        exit 0
    }
    # 2026-10-28 (a small install): a wake-up failed opening the settings database on a broken pooled connection and raised the
    # red "run failing" alert though no run started. A wake-up that STARTED NO RUN and failed on a temporary Azure SQL answer
    # (Test-SISqlStatementTransient, after the open's own retry) is said as a warning of class transient-sql, exit 0; the next
    # wake-up runs as usual. Any other failure, or one after a run was started, is an error as before.
    if (-not $wake.RunStarted) {
        if (-not (Get-Command -Name Test-SISqlStatementTransient -ErrorAction SilentlyContinue)) { $sr = Join-Path $siRoot 'engine/_shared/SI-SqlRetry.ps1'; if (Test-Path -LiteralPath $sr) { . $sr } }
        if ((Get-Command -Name Test-SISqlStatementTransient -ErrorAction SilentlyContinue) -and (Test-SISqlStatementTransient -ErrorRecord $_)) {
            & $say 'WARN' ('this wake-up started nothing: the database answered a temporary Azure SQL error ({0}); the next wake-up tries again' -f (([string]$_.Exception.Message) -split "`n")[0].Trim())
            if (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) {
                $wsCtx = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = 'flow'; ShardIndex = 0; ShardCount = 1; CollectionTime = [datetime]::UtcNow; StartedAt = [datetime]::UtcNow
                                             FailedStep = 'wake-up'; FailedStepError = [string]$_.Exception.Message; FailedStepErrorClass = 'transient-sql' }
                try { Send-SIRunHealthRow -RunContext $wsCtx -Phase End -ExitReason 'success-partial' -ErrorMessage $_.Exception.Message } catch { }
            }
            exit 0
        }
    }    & $say 'ERROR' ('the pipeline could not run: {0}' -f $_.Exception.Message)
    if (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) {
        $failCtx = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = 'flow'; ShardIndex = 0; ShardCount = 1; CollectionTime = [datetime]::UtcNow; StartedAt = [datetime]::UtcNow; FailedStep = '' }
        # #1735: the same fault at the next wake-up, 5 minutes later, is not reported again for 22 hours (the first time always at
        # once; a fault after a run was started always). The run-health row is written every time.
        $wakeSaid = @{}
        if (-not $wake.RunStarted) {
            $failCtx | Add-Member -NotePropertyName NotStarted -NotePropertyValue $true -Force   # no heartbeat with this report (Test-SITelemetryRunStarted)
            $wakeErr = [string]$_.Exception.Message
            try {
                $wakeDue = Test-SIFlowWakeFailureDue -Invoke $(if ($proStore) { $proStore.Invoke } else { $null }) -Self "$env:CONTAINER_APP_JOB_EXECUTION_NAME" -Text $wakeErr -NowUtc ([datetime]::UtcNow) `
                                -Executions $(if ($armSeams -and "$($armSeams.Base)".Trim() -and "$env:CONTAINER_APP_JOB_NAME".Trim()) { { $wr = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, "$env:CONTAINER_APP_JOB_NAME") $null; @($wr.value) } } else { $null })
                if (-not $wakeDue.Due) { $wakeSaid.NoTelemetry = $true; & $say 'INFO' 'this fault was reported to Invardia less than 22 hours ago and still stands: not sent again' }
            } catch { $wakeSaid = @{} }
        }
        Send-SIRunHealthRow -RunContext $failCtx -Phase End -ExitReason 'error' -ErrorMessage $_.Exception.Message @wakeSaid
    }
    exit 1
}
# ---- THE UPKEEP, after the queue and the update hand-off (live 2026-11-09/10): the copies the pages show, the statistics after
# a run, the clean-up of old data -- under the wake-up's own row 'wakeup' (taken again here: a long run lets it go stale). Held
# by another live wake-up = that one does it. Never fails the wake-up.
$upkeepDo = Get-SIPipelineUpkeepDecision -Drain $drain -Owed $(if ($drain -and -not ($drain.PSObject.Properties['UpdateStarted'] -and [string]$drain.UpdateStarted) -and [string]$drain.Outcome -notin @('Busy', 'Blocked')) { & $statsOwedRead } else { $false })
if ($upkeepDo.Run) {
    $upkeepMine = $true
    if ($wkState.Store) {
        try { $wkState.Held = [bool](& $wkEnterFn -Store $wkState.Store -Lock $wkLock -Holder $wkHolder -What $wkWhat) } catch { $wkState.Held = $false }
        if ($wkState.Held) { $wkState.Last = [datetime]::UtcNow } else { $upkeepMine = $false; & $say 'INFO' 'another wake-up is bringing the copies the pages show and the clean-up of old data up to date -- this one leaves it to it' }
    }
    if ($upkeepMine) { $null = Invoke-SIPipelineUpkeep -Beat $wkBeat -CatchUp $upkeepCatchUp -Statistics $upkeepStats -Stats ([bool]$upkeepDo.Stats) -Cleanup $upkeepCleanup -Log $say @upkeepPhaseArgs }
} elseif ($upkeepDo.Why) { & $say 'INFO' $upkeepDo.Why }
& $wkRelease
# ---- #1201 DATA HEALTH NEVER DEPENDS ON A FINISHED RUN (engine\data-health\_shared\SI-DataHealthOnOwn.ps1): the check runs in the
# verification job, the pipeline's last step -- an install whose runs end earlier (failed, stopped for an update) never reported.
# After the queue, on a wake-up that holds no run: when the last report is older than 24 h and the install is idle (no run, no
# open step, no data sync, no data out), no update runs or waits, and the verification job neither runs nor started in the last
# 6 h, the verification job is started ONCE with SI_DATAHEALTH_ON_OWN=1 -- only the data health check, on the stored data.
# Never during a run; never fails or holds this wake-up.
if ($proStore -and $armSeams -and $drain -and [string]$drain.Outcome -notin @('Busy', 'Blocked')) {
    try {
        if (-not (Get-Command -Name Invoke-SIDataHealthOnOwnCheck -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/data-health/_shared/SI-DataHealthOnOwn.ps1') }
        if (-not (Get-Command -Name Get-SIDataHousekeepingBusy -ErrorAction SilentlyContinue)) {
            . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataModel.ps1')
            . (Join-Path $siRoot 'engine/_shared/data-sql/SI-DataSql.ps1')
        }
        if (-not (Get-Command -Name New-SIJobStartTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-UpdaterStart.ps1') }
        $dhJobs = @('asset-datasync', 'data-out')
        if (@($installed).Count) { $dhJobs = @($dhJobs | Where-Object { @($installed) -contains ('caj-si-' + $_) }) }
        $dhJobRunning = if ($seams -and $seams.PSObject.Methods['Running']) { { param($j) $seams.Running($j) } } else { $null }
        $dhJobName = Get-SIJobFlowJobName $script:SIDataHealthOnOwn.Job
        $null = Invoke-SIDataHealthOnOwnCheck -Invoke $proStore.Invoke -Log $say `
            -Busy { Get-SIDataHousekeepingBusy -SettingsInvoke $proStore.Invoke -JobRunning $dhJobRunning -Jobs $dhJobs } `
            -UpdaterRunning $updateRunning -UpdateWaits $updateWaits `
            -Executions { $r = & $armSeams.Arm 'GET' ('{0}/{1}/executions' -f $armSeams.Base, $dhJobName) $null; @($r.value) } `
            -Start { param($StartEnv)
                $dhJob = & $armSeams.Arm 'GET' ('{0}/{1}' -f $armSeams.Base, $dhJobName) $null
                $dhR = & $armSeams.Arm 'POST' ('{0}/{1}/start' -f $armSeams.Base, $dhJobName) (New-SIJobStartTemplate -Job $dhJob -Env $StartEnv -What 'the verification job')
                if ($dhR -and $dhR.PSObject.Properties['name']) { [string]$dhR.name } else { '' } }
    } catch { & $say 'WARN' ('data health: whether it must run on its own was not looked at by this wake-up ({0}) -- the next one tries again' -f $_.Exception.Message) }
}
# #277: a busy wake-up is normal operation (every 5 minutes of a long run) -- one INFO line, no row, not a guard. A Run now
# that waits in the queue is recorded once ("queued") so it is visible.
if ($drain.Outcome -in @('Busy', 'Blocked')) {
    if ($pipeRequest -and (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue)) {
        $qCtx = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = 'flow'; ShardIndex = 0; ShardCount = 1; CollectionTime = [datetime]::UtcNow; StartedAt = [datetime]::UtcNow; FailedStep = '' }
        Send-SIRunHealthRow -RunContext $qCtx -Phase End -ExitReason 'skipped' -ErrorMessage ('queued: {0} waits for the run that holds the install ({1})' -f (Get-SIPipelineRequestText $pipeRequest), $drain.Lock.What) -NoTelemetry
    }
    exit 0
}
# #532 THROTTLE-IS-NORMAL: a run whose only failures were throttled steps is not a failure of this job -- it exits 0, so the
# flow job's own execution is not shown as failed (its steps' engines ran again on their next schedule; the one "stuck"
# alert is raised by the engine itself). Any other failure exits 1, as before.
$bad = @($drain.Runs | Where-Object { $_ -and $_.PSObject.Properties['State'] -and [string]$_.State -in @('Failed', 'Stopped') -and -not (Test-SIJobFlowThrottledOnly -State $_) })
if ($bad.Count) { exit 1 }
exit 0
