#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight -- the heartbeat to Invardia, every half hour (#718; owner 2026-10-17: "like 30 min refresh").
.DESCRIPTION
    Runs as its own small container job (caj-si-heartbeat) on its OWN timer -- every 15 minutes since #723 (default
    "7,22,37,52 * * * *", SI_Bootstrap_ScheduleHeartbeat; the full heartbeat goes out ONCE per half hour (:00-:29, :30-:59 UTC),
    the half hour's claim decides, and every tick asks Invardia for the "update now" signal: engine\_shared\SI-UpdateNowSignal.ps1) --
    never a step of the pipeline: it runs whether or not a pipeline runs, so Invardia hears
    from the install every hour -- also during a 6-hour report or a 5-hour correlation, and also when the pipeline runner
    itself stopped. One identified heartbeat per half hour (engine\_shared\SI-HeartbeatJob.ps1, Send-SIHeartbeatTick):
    the same record as the end-of-run heartbeat; the pipeline's progress (runProgress) and the state of each collection
    (Collections) only where their switches say so (default off until Invardia confirms the fields).
    The same job in both editions. An anonymous install (no install key yet, either edition) sends no report from here; the
    support grant sweep and the outbox below run the same way in both.
    It reads only: the run record (cfg.FlowRun / cfg.FlowStepRun), the collection state (sidata.*, index reads) and one
    Graph count -- and on every tick it REVOKES an expired just-in-time grant of the Invardia Support app (#1021, the
    signed procedure cfg.SupportGrantSweep). LAST on every tick it sends again the run reports Invardia did not take at the
    end of their job (framework 8.4, the uplink outbox cfg.UplinkOutbox: oldest first, in rounds; a report taken is deleted
    from it). It never fails: anything that goes wrong is said once, and the job ends well (exit 0).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
try { Set-StrictMode -Off } catch { }
# #1510: when the tick started (each part's time budget is counted from it)
$script:SITickStartedUtc = [datetime]::UtcNow
# WEBAPP-ONDEMAND-1: what the tick keeps for the web app's wake, its last part (a cold start allows 90 s, twice)
$script:WakeReserveMinutes = 4
$here = $PSScriptRoot
$siRoot = Split-Path -Parent (Split-Path -Parent $here)
$say = { param([string]$Level, [string]$Message) Write-Host ('[{0}] {1}' -f $Level, $Message) -ForegroundColor $(if ($Level -eq 'WARN') { 'Yellow' } else { 'Gray' }) }

& $say 'STEP' 'SecurityInsight -- Invardia support link (every half hour)'
try {
    . (Join-Path $siRoot 'engine/_shared/SI-HeartbeatJob.ps1')
    if (-not (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue)) { $cat = Join-Path $siRoot 'engine/SI-FeatureCatalog.ps1'; if (Test-Path -LiteralPath $cat) { try { . $cat } catch { } } }
    if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { $ar = Join-Path $siRoot 'engine/_shared/SI-AzRest.ps1'; if (Test-Path -LiteralPath $ar) { try { . $ar } catch { } } }
} catch {
    & $say 'WARN' ('the Invardia support link could not be loaded ({0}) -- nothing is sent this half hour' -f $_.Exception.Message)
    exit 0
}

# a regular tick starts at a random second of its minute; an extra heartbeat (a run started or ended, support access) goes at once
if (Get-Command -Name Wait-SIStartOffset -ErrorAction SilentlyContinue) { $null = Wait-SIStartOffset -Skip:([bool]"$([Environment]::GetEnvironmentVariable('SI_HEARTBEAT_EXTRA'))".Trim()) }

# the Pro database: the half hour's claim, the release fields and the run record
$proInvoke = $null; $runStore = $null; $dataInvoke = $null
if ([string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase) {
    try {
        # the settings layer's own store (both editions ship it) -- the same sign-in the connector registry uses
        if (-not (Get-Command -Name New-SIProSettingsStore -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/pro-settings/SI-ProSettings.ps1') }
        $first = { param([object[]]$v) foreach ($x in $v) { if (-not [string]::IsNullOrWhiteSpace([string]$x)) { return [string]$x } }; '' }
        $pro = New-SIProSettingsStore -Server ([string]$global:SI_ProSqlServer) -Database ([string]$global:SI_ProSqlDatabase) `
            -AppId (& $first @($global:SI_SPN_AppId, $global:HighPriv_Modern_ApplicationID_Azure)) `
            -TenantId (& $first @($global:SI_SPN_TenantId, $global:AzureTenantId)) `
            -CertThumbprint (& $first @($global:SI_SPN_CertThumbprint, $global:HighPriv_Modern_CertificateThumbprint_Azure))
        if ($pro) { $proInvoke = $pro.Invoke }
        # the install's recorded facts (ring, update state, own links, environment) -- what the Pro settings layer reads for
        # every engine run at start (SI-ProSettings.ps1). Without them this job did not know its ring, so every per-ring
        # switch (Collections and the other new heartbeat fields) read as off (live 2026-10-16: the 19:07Z heartbeat went
        # without them).
        if ($pro -and -not $global:SI_InstallRingFacts) {
            if (-not (Get-Command -Name Read-SIInstallRingFacts -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-InstallRing.ps1') }
            $global:SI_InstallRingFacts = Read-SIInstallRingFacts -Store $pro
        }
        if ($proInvoke) {
            if (-not (Get-Command -Name New-SIJobFlowSqlStore -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-JobFlow.ps1') }
            $runStore = New-SIJobFlowSqlStore -Invoke $proInvoke
        }
    } catch { & $say 'INFO' ('the Pro database could not be opened ({0}) -- the report goes without the pipeline''s state' -f $_.Exception.Message); $proInvoke = $null; $runStore = $null }
    try {
        if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/data-model/SI-RecordSql.ps1') }
        $dSrv = if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { [string]$global:SI_ProSqlServer }
        $dDb = if ([string]$global:SI_Pro_DataSqlDatabase) { [string]$global:SI_Pro_DataSqlDatabase } else { [string]$global:SI_ProSqlDatabase }
        $dataInvoke = New-SIRecordSqlInvoke -Server $dSrv -Database $dDb
    } catch { $dataInvoke = $null }
}

# #1548: THE INSTALL'S NAMES BEFORE THE FIRST SEND -- the heartbeat's Sizing block finds the web app by its name (the install
# record: ca-si-web after the move, or the install's own name), so the names and the record are loaded HERE, not only for the
# performance samples below. A record that cannot be read is no error: the defaults answer. Never fails the job.
try {
    if (-not (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue)) { $nl = Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1'; if (Test-Path -LiteralPath $nl) { . $nl } }
    if ($proInvoke -and $null -eq $global:SI_InstallNames -and (Get-Command -Name Read-SIInstallNamesRecord -ErrorAction SilentlyContinue)) {
        $global:SI_InstallNames = Read-SIInstallNamesRecord -Store ([pscustomobject]@{ Invoke = $proInvoke })
    }
} catch { & $say 'INFO' ('the install''s names could not be read ({0}) -- the defaults are used' -f $_.Exception.Message) }

# Invardia 2026-11-20 (OPEN-01): THE EXTRA HEARTBEAT -- the support grant job started this execution right after a grant opened
# or closed (SI_HEARTBEAT_EXTRA = support-access): the heartbeat goes at once, outside the half hour's claim, so the change of
# SupportAccess lands within a minute. Nothing else of the tick runs in it (the regular ticks keep their own schedule).
# #1567 HB-EDGE-1 (framework HEARTBEAT-FIELDS): the pipeline runner starts this execution the same way when a run STARTS
# (SI_HEARTBEAT_EXTRA = run-start) and when it ENDS (run-end) -- the same full heartbeat, at once, outside the half hour's claim.
# 3.1.85: and when the Detailed Risk Analysis step has stored its findings (findings-stored) -- Invardia's release gate
# (RELEASE-KPI-GATE-1) reads "Findings intact" from Security.domains[] right after it.
$extraWhy = "$([Environment]::GetEnvironmentVariable('SI_HEARTBEAT_EXTRA'))".Trim().ToLowerInvariant()
$extra = ($extraWhy -in @('support-access', 'run-start', 'run-end', 'findings-stored', 'image-result'))
# HB-EDGE-1 cap (framework HEARTBEAT-FIELDS, 2026-12-08): at most ONE edge heartbeat per 15 min per install
# (engine\_shared\SI-HeartbeatEdgeCap.ps1, row cfg.InstallState 'HeartbeatEdge'). No database = every edge goes, as before.
$edgeGate = $null; $edgeRunId = ''
try { if (-not (Get-Command -Name Request-SIHeartbeatEdge -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-HeartbeatEdgeCap.ps1') } } catch { }
if ($proInvoke -and $extraWhy -in @('run-start', 'run-end', 'findings-stored') -and (Get-Command -Name Request-SIHeartbeatEdge -ErrorAction SilentlyContinue)) {
    # the run the runner named (SI_HEARTBEAT_RUNID); an older runner names none -- then the newest run record's
    $edgeRunId = ConvertTo-SIHeartbeatEdgeRunId ([Environment]::GetEnvironmentVariable('SI_HEARTBEAT_RUNID'))
    if (-not $edgeRunId -and $runStore) { try { $edgeLast = $runStore.Load(); if ($edgeLast) { $edgeRunId = ConvertTo-SIHeartbeatEdgeRunId ([string]$edgeLast.FlowRunId) } } catch { $edgeRunId = '' } }
    $edgeGate = Request-SIHeartbeatEdge -Invoke $proInvoke -Edge $extraWhy -NowUtc ([datetime]::UtcNow) -RunId $edgeRunId
    if (-not $edgeGate.Send) {
        & $say 'INFO' ('Invardia support link: {0}' -f $edgeGate.Line)
        # its own edge just owed (recorded in the row BEFORE the wait) and due soon: this execution waits for it (run-end first,
        # within one cap window) -- at most 10 minutes and never past its own run limit (what it used so far counts; N1)
        $edgeWait = Get-SIHeartbeatEdgeWaitSeconds -Gate $edgeGate -Edge $extraWhy -RunId $edgeRunId -NowUtc ([datetime]::UtcNow) -ElapsedSeconds ([datetime]::UtcNow - $script:SITickStartedUtc).TotalSeconds
        if ($edgeWait -le 0) { exit 0 }
        & $say 'INFO' ('Invardia support link: the {0} heartbeat waits {1} s for its slot' -f $extraWhy, $edgeWait)
        Start-Sleep -Seconds $edgeWait
        # N2: carried or sent meanwhile (a regular tick, another claim) = nothing more to send
        if (-not (Test-SIHeartbeatEdgeOwedStill -Read (Read-SIHeartbeatEdgeRecord -Invoke $proInvoke) -Edge $extraWhy -RunId $edgeRunId)) {
            & $say 'INFO' ('Invardia support link: the owed {0} heartbeat went meanwhile -- not sent again' -f $extraWhy); exit 0
        }
        $edgeGate = Request-SIHeartbeatEdge -Invoke $proInvoke -Edge $extraWhy -NowUtc ([datetime]::UtcNow) -RunId $edgeRunId
        if (-not $edgeGate.Send) { & $say 'INFO' ('Invardia support link: {0}' -f $edgeGate.Line); exit 0 }
    }
}
# HB-EDGE-1: when this tick's heartbeat is BUILT (an owed edge raised before it is not carried by it)
$tickBuiltUtc = [datetime]::UtcNow
$r = Send-SIHeartbeatTick -RunStore $runStore -RetryUntilUtc ($script:SITickStartedUtc.AddSeconds(660)) -DataInvoke $dataInvoke -ClaimInvoke $proInvoke -Extra:$extra -ExtraReason $(if ($extra) { $extraWhy } else { '' })
# ONE plain line per tick (live 2026-10-16: a tick that sent nothing must never be silent): what happened, the endpoint's
# host, the mode, Invardia's answer or the error, and which optional fields rode along (Get-SIHeartbeatTickLine)
& $say $(if ($r.Status -in @('failed', 'error')) { 'WARN' } else { 'INFO' }) ('Invardia support link: {0}' -f $(if ("$($r.Reason)".StartsWith("$($r.Status)")) { $r.Reason } else { '{0} -- {1}' -f $r.Status, $r.Reason }))
# an edge that did not land gives its claim back; a run-end / findings-stored that FAILED is owed (never lost silently)
if ($edgeGate) { Complete-SIHeartbeatEdge -Invoke $proInvoke -ClaimId $edgeGate.ClaimId -Sent ($r.Status -eq 'sent') -Owed (Get-SIHeartbeatEdgeOwedBack -Edge $extraWhy -RunId $edgeRunId -Status ([string]$r.Status) -PreviousOwed $edgeGate.PreviousOwed -NowUtc ([datetime]::UtcNow)) }
# SUPPORT-ACCESS-1 point 3: the answer's support session id kept with the session record (also on the extra heartbeat the
# grant job starts right after an open) -- the session, once closed, reports the id it was opened for. Never fails the job.
try {
    if ($proInvoke -and (Get-Command -Name Save-SISupportSessionIdFromAnswer -ErrorAction SilentlyContinue)) {
        $sidLine = Save-SISupportSessionIdFromAnswer -Invoke $proInvoke -Result $r
        if ($sidLine) { & $say 'INFO' $sidLine }
    }
} catch { & $say 'INFO' ('support sessions: the support session id was not kept ({0})' -f $_.Exception.Message) }
if ($extra) { exit 0 }
# HB-EDGE-1: the OWED edge on a regular tick -- carried by this tick's heartbeat, sent once it is due, or (older than 2 h)
# dropped with one line; lastRunId stays and the regular heartbeat carries the run's state as before
try {
    if ($proInvoke -and (Get-Command -Name Read-SIHeartbeatEdgeRecord -ErrorAction SilentlyContinue)) {
        $edgeRead = Read-SIHeartbeatEdgeRecord -Invoke $proInvoke
        if ($edgeRead -and $edgeRead.Record.owed) {
            $edgeOwed = $edgeRead.Record.owed
            $od = Get-SIHeartbeatOwedDecision -Record $edgeRead.Record -NowUtc ([datetime]::UtcNow) -TickSent ($r.Status -eq 'sent') -TickBuiltUtc $tickBuiltUtc
            if ($od.Action -in @('expire', 'carried')) { $null = Clear-SIHeartbeatEdgeOwed -Invoke $proInvoke -Read $edgeRead; & $say 'INFO' ('Invardia support link: {0}' -f $od.Why) }
            elseif ($od.Action -eq 'send') {
                $og = Request-SIHeartbeatEdge -Invoke $proInvoke -Edge ([string]$edgeOwed.edge) -NowUtc ([datetime]::UtcNow) -RunId ([string]$edgeOwed.runId)
                if ($og.Send) {
                    $r2 = Send-SIHeartbeatTick -RunStore $runStore -RetryUntilUtc ($script:SITickStartedUtc.AddSeconds(660)) -DataInvoke $dataInvoke -ClaimInvoke $proInvoke -Extra -ExtraReason ([string]$edgeOwed.edge)
                    & $say $(if ($r2.Status -in @('failed', 'error')) { 'WARN' } else { 'INFO' }) ('Invardia support link (the owed {0} heartbeat): {1}' -f $edgeOwed.edge, $(if ("$($r2.Reason)".StartsWith("$($r2.Status)")) { $r2.Reason } else { '{0} -- {1}' -f $r2.Status, $r2.Reason }))
                    Complete-SIHeartbeatEdge -Invoke $proInvoke -ClaimId $og.ClaimId -Sent ($r2.Status -eq 'sent') -Owed $og.PreviousOwed
                } elseif ($og.Line) { & $say 'INFO' ('Invardia support link: {0}' -f $og.Line) }
            }
        }
    }
} catch { & $say 'INFO' ('Invardia support link: the owed edge heartbeat was not checked this time ({0})' -f $_.Exception.Message) }

# #1396 DATA GETTING OLD (owner 2026-11-26: "why have nobody found out" / "fix it") -- on EVERY tick, both editions, with or
# without an install key (one small read; the run record only when the data is old): no new data has been published for
# longer than SI_Pro_StaleDataWarnHours (default 36, 0 = off; counted from when the shown collection became Complete) =
# ONE guard warning 'data.published.stale' per UTC day -- only when an install switched that check on (OFF by default) --
# on the Guards page, in run health and the report to Invardia (no mail, nothing held), naming the newest whole-pipeline
# run's result and failed step (engine\_shared\SI-StaleData.ps1). Silent otherwise. Never fails the job.
try {
    if ($dataInvoke) {
        if (-not (Get-Command -Name Invoke-SIStaleDataCheck -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-StaleData.ps1') }
        $sd = Invoke-SIStaleDataCheck -DataInvoke $dataInvoke -RunInvoke $proInvoke -Invoke $proInvoke
        if ($sd -and "$($sd.Line)".Trim()) { & $say $(if ($sd.Status -in @('raised', 'error')) { 'WARN' } else { 'INFO' }) $sd.Line }
    }
} catch { & $say 'INFO' ('data getting old: not checked this time ({0})' -f $_.Exception.Message) }

# #1021 THE SUPPORT GRANT SWEEP -- on EVERY tick: a just-in-time grant of the Invardia Support app that is past its maxUntil is
# revoked (the signed procedure cfg.SupportGrantSweep removes only what an EXPIRED grant added; never the read-only access).
# The grant job and the web app sweep too, so no one of them is the only revoker. Silent when there is nothing to do; a
# database the admin step has not reached yet is nothing to do. Never fails the job.
try {
    if ($proInvoke -and (Get-Command -Name Invoke-SISupportGrantSweep -ErrorAction SilentlyContinue)) {
        $sgDbs = Get-SISupportGrantDatabases
        if ($sgDbs.Count) {
            $sg = Invoke-SISupportGrantSweep -Databases $sgDbs -By 'caj-si-heartbeat'
            foreach ($l in @($sg.Lines)) { & $say $(if ($l -match 'failed|WARNING') { 'WARN' } else { 'INFO' }) ('support access: {0}' -f $l) }
            # Invardia 2026-11-20: an expired grant was revoked just now -- the new SupportAccess goes at once (one extra
            # heartbeat in this execution, outside the half hour's claim), not with the next half hour's
            # #1540 (b): support went DOWN (Invardia's answer: level read / none, or the session closed; or this install's consent
            # row is gone) while a grant is open -> it is closed AT ONCE through the signed close (the same path as an explicit
            # close), recorded in the session list, said in one plain line (SI-SupportGrant.ps1 Get-SISupportCloseReason)
            $cn = $null
            # round 2: in its OWN try -- a failure here is said as the close's, and never skips the sweep's extra heartbeat
            try {
                if (Get-Command -Name Get-SISupportCloseReason -ErrorAction SilentlyContinue) {
                    # the level in Invardia's answer is kept, also with no session open: the support job never opens above it, although
                    # only an update changes the consent itself
                    $heardLevel = $(if ($r -and $r.PSObject.Properties['SupportLevel']) { [string]$r.SupportLevel } else { '' })
                    if ($heardLevel) { $hn = Save-SISupportLevelHeard -Invoke @($sgDbs.Values)[0] -Level $heardLevel; if ($hn) { & $say 'WARN' ('support access: the support level Invardia told this install could not be kept ({0}) -- the next tick tries again' -f $hn) } }
                    # the session record (opened times) through the heartbeat's Pro settings store -- read in mode scalar
                    $sess = @(); try { $sf = Get-SISupportSessionsField -Invoke $proInvoke; if ($null -ne $sf.Wire) { $sess = @($sf.Wire) } } catch { $sess = @() }
                    $why = Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $sgDbs -NowUtc ([datetime]::UtcNow)) `
                        -AnswerState $(if ($r -and $r.PSObject.Properties['SupportState']) { [string]$r.SupportState } else { '' }) `
                        -AnswerLevel $(if ($r -and $r.PSObject.Properties['SupportLevel']) { [string]$r.SupportLevel } else { '' }) `
                        -AnswerUtc $(if ($r -and $r.PSObject.Properties['SupportAnswerUtc']) { [string]$r.SupportAnswerUtc } else { '' }) `
                        -Sessions $sess -ProDatabase ([string]@($sgDbs.Keys)[0])
                    if ($why) {
                        $cn = Invoke-SISupportGrantCloseNow -Databases $sgDbs -Reason $why -By 'caj-si-heartbeat'
                        & $say $(if (@($cn.Failed).Count) { 'WARN' } else { 'INFO' }) $cn.Line
                        if ([int]$cn.Closed -gt 0 -and -not @($cn.Failed).Count) {
                            $sl = Save-SISupportSessionEvent -Invoke $proInvoke -Event ([pscustomobject]@{ action = 'close'; result = 'ok'; atUtc = (Format-SISupportGrantUtc ([datetime]::UtcNow)) }) -By 'caj-si-heartbeat'
                            if ($sl) { & $say 'INFO' $sl }
                        }
                    }
                }
            } catch { & $say 'WARN' ('support access: the close when support went down could not run ({0}) -- the next tick tries again' -f $_.Exception.Message) }
            if ([int]$sg.Closed -gt 0 -or ($cn -and [int]$cn.Closed -gt 0)) {
                $rx = Send-SIHeartbeatTick -RunStore $runStore -RetryUntilUtc ($script:SITickStartedUtc.AddSeconds(660)) -DataInvoke $dataInvoke -ClaimInvoke $proInvoke -Extra
                & $say $(if ($rx.Status -in @('failed', 'error')) { 'WARN' } else { 'INFO' }) ('Invardia support link (support access changed): {0}' -f $(if ("$($rx.Reason)".StartsWith("$($rx.Status)")) { $rx.Reason } else { '{0} -- {1}' -f $rx.Status, $rx.Reason }))
            }
        }
    }
} catch { & $say 'INFO' ('support access: the expired-grant sweep could not run ({0})' -f $_.Exception.Message) }

# #1151 (5) NAM-02 INVARDIA'S NAME FOR THIS ENVIRONMENT -- on the full heartbeat's tick (once per half hour): GET
# /api/enrollments/environment with the install key; the last GOOD name is kept in cfg.InstallState 'InvardiaEnvironment', a
# failed read never blanks it (engine\_shared\SI-InvardiaEnvironment.ps1). Silent when nothing changed. Never fails the job.
try {
    if ($r.Status -in @('sent', 'failed', 'error') -and (Get-Command -Name Invoke-SIInvardiaEnvironmentRead -ErrorAction SilentlyContinue)) {
        $en = Invoke-SIInvardiaEnvironmentRead -Invoke $proInvoke
        if ($en -and "$($en.Line)".Trim()) { & $say $(if ($en.Status -in @('kept', 'error')) { 'WARN' } else { 'INFO' }) $en.Line }
    }
} catch { & $say 'INFO' ('environment name: not read this time ({0})' -f $_.Exception.Message) }

# #723 THE "UPDATE NOW" SIGNAL -- asked on EVERY tick (the job runs every 15 minutes); the full heartbeat above went out only
# on the half hour's first tick (the half hour's claim). A newer version signalled by Invardia starts the updater ONCE per signal --
# never while it runs, never waiting for or stopping a pipeline run. Never fails the job.
try {
    $fullTick = ($r.Status -in @('sent', 'failed', 'error'))
    if (-not (Get-Command -Name Invoke-SIRunOrderCheck -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-RunOrder.ps1') }
    $found = @{}
    $u = Invoke-SIUpdateNowCheck -Invoke $proInvoke -RunStore $runStore -FullTick:$fullTick -Found $found
    if ($u -and "$($u.Line)".Trim()) { & $say $(if ($u.Status -in @('start-failed', 'error')) { 'WARN' } else { 'INFO' }) $u.Line }
} catch { & $say 'INFO' ('update now: the signal could not be checked ({0})' -f $_.Exception.Message) }

# 3.1.129 A FULL RUN INVARDIA SUPPORT ORDERED: into the install's own queue, once per order; the pipeline runner starts it when
# nothing else runs. Looked at on every tick (an order that waits has an end). Never fails the job.
try {
    if (Get-Command -Name Invoke-SIRunOrderCheck -ErrorAction SilentlyContinue) {
        $ro = Invoke-SIRunOrderCheck -Invoke $proInvoke -Offered $(if ($found) { $found['RunNow'] }) -Context (Get-SITelemetryContext)
        if ($ro.Line) { & $say 'INFO' $ro.Line }
    }
} catch { & $say 'INFO' ('run order: not looked at this time ({0})' -f $_.Exception.Message) }

# #985 THE PRE-RUN CHECK -- once a day, on the tick 30 minutes before the next scheduled run: the updater looks for a newer
# release when its last look is more than 15 minutes old (a release after the daily update is installed before the night's
# run). Not when the signal above started it already. Never fails the job.
try {
    if (-not ($u -and $u.Started)) {
        $pr = Invoke-SIUpdatePreRunCheck -Invoke $proInvoke -RunStore $runStore
        if ($pr -and "$($pr.Line)".Trim()) { & $say $(if ($pr.Status -in @('start-failed', 'error')) { 'WARN' } else { 'INFO' }) $pr.Line }
    }
} catch { & $say 'INFO' ('update check before the run: not done ({0})' -f $_.Exception.Message) }

# #757 THE PERFORMANCE PAGE'S SAMPLES -- once an hour (the first tick of the hour; the others read one row and stop): the load of
# the databases and the web app over the hours not stored yet, and the sizes the install runs, into cfg.PerfSample
# (engine\_shared\SI-PerfSample.ps1). The web app reads them; it has no Azure right of its own (CR8). Never fails the job.
try {
    if (-not (Get-Command -Name Invoke-SIPerfSample -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-PerfSample.ps1') }
    if (-not (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue)) { $nl = Join-Path $siRoot 'engine/_shared/SI-InstallNames.ps1'; if (Test-Path -LiteralPath $nl) { try { . $nl } catch { } } }
    # the web app's name from the install record (the updater writes it; ca-si-web after the move), not only this job's defaults
    if ($proInvoke -and $null -eq $global:SI_InstallNames -and (Get-Command -Name Read-SIInstallNamesRecord -ErrorAction SilentlyContinue)) {
        try { $global:SI_InstallNames = Read-SIInstallNamesRecord -Store ([pscustomobject]@{ Invoke = $proInvoke }) } catch { }
    }
    $ps = Invoke-SIPerfSample -Invoke $proInvoke
    if ($ps.Status -ne 'not-due' -and "$($ps.Line)".Trim()) { & $say $(if ($ps.Status -eq 'error') { 'WARN' } else { 'INFO' }) $ps.Line }
} catch { & $say 'INFO' ('performance samples: not recorded ({0})' -f $_.Exception.Message) }

# framework 8.4 THE UPLINK OUTBOX -- LAST on EVERY tick (the heartbeat above went FIRST): the run reports Invardia did not take at
# the end of their job (cfg.UplinkOutbox) are sent again, oldest first, in rounds of at most 20 with at least 65 s between rounds,
# at most 5 rounds; the first answer that is not ok stops it for this tick. Nothing from it when this tick's heartbeat was not
# taken. The kept rows are bounded (7 days, 5,000) and a drop is said once (engine\_shared\SI-UplinkOutbox.ps1). Never fails the job.
try {
    if ($proInvoke -and (Get-Command -Name Invoke-SIUplinkOutboxTick -ErrorAction SilentlyContinue)) {
        $ob = Invoke-SIUplinkOutboxTick -Invoke $proInvoke -HeartbeatStatus ([string]$r.Status) -UntilUtc ($script:SITickStartedUtc.AddSeconds(720))
        foreach ($l in @($ob.Lines)) { & $say $(if ($ob.Status -in @('stopped', 'error')) { 'WARN' } else { 'INFO' }) $l }
    }
} catch { & $say 'INFO' ('Invardia support link, run results: not sent this tick ({0})' -f $_.Exception.Message) }

# #1510 THE FOLDED TICK (coordinator 2026-11-29: heartbeat + sign-in methods in ONE 15-minute job; #718's safety kept): the users'
# sign-in methods are read LAST, in what is left of the tick's time budget (Get-SITickPartBudget: the tick's run limit,
# Get-SIHeartbeatJobRunLimit, less a margin) -- the heartbeat above always goes FIRST, and the part's slice is cut so the tick
# ends before its run limit; Azure ends a tick that hangs at that limit, before the next tick is due, so no tick is ever kept
# from starting. A part that cannot be loaded or fails is said and the tick ends well. Until the update removed the old job
# caj-si-signin-methods both may run: the fill's claim row (cfg.InstallState 'SignInMethodsFill') lets only one read at a time.
# SI_TICK_SIGNIN_METHODS = off on the job: the tick sends the heartbeat only.
# (the parts below say "skip" by leaving this block; the web app's wake runs after it either way)
& {
try {
    $sm = Join-Path $siRoot 'engine/signin-methods/Invoke-SISignInMethods.ps1'
    if (-not (Test-Path -LiteralPath $sm)) { return }
    if (-not (Get-Command -Name Get-SITickPartBudget -ErrorAction SilentlyContinue)) { $cc = Join-Path $siRoot 'container/_shared/SI-ContainerConfig.ps1'; if (Test-Path -LiteralPath $cc) { . $cc } }
    if ("$([Environment]::GetEnvironmentVariable('SI_TICK_SIGNIN_METHODS'))".Trim() -match '^(?i)(0|off|false|no)$') { return }
    $bud = Get-SITickPartBudget -StartedUtc $script:SITickStartedUtc -NowUtc ([datetime]::UtcNow)
    # WEBAPP-ONDEMAND-1: the web app's wake runs after this part -- it keeps WakeReserveMinutes of the tick (a cold start: 90 s, twice)
    $bud = [pscustomobject]@{ Minutes = [int]$bud.Minutes - [int]$script:WakeReserveMinutes; Why = $(if ([int]$bud.Minutes -gt [int]$script:WakeReserveMinutes) { $bud.Why } else { 'the rest of the tick is kept for the web app''s wake' }) }
    if ($bud.Minutes -lt 1) { & $say 'INFO' ('sign-in methods (part of the tick): not read this tick -- {0}' -f $bud.Why); return }
    $global:SI_TickSignInBudgetMinutes = [int]$bud.Minutes
    & $say 'STEP' ('the tick''s second part: the users'' sign-in methods (at most {0} min)' -f [int]$bud.Minutes)
    & $sm
} catch { & $say 'INFO' ('sign-in methods (part of the tick): not run this tick ({0})' -f $_.Exception.Message) }
}
# WEBAPP-ONDEMAND-1 THE WEB APP'S WAKE FOR DUE MAIL -- LAST on every regular tick (after the outbox and the sign-in methods): when a management report's or the Waiting for you
# reminder's send time fell due and is not sent yet, ONE anonymous GET of the on-demand web app's /healthz starts it (its
# schedulers queue the mail); once per due time, hourly after a failed answer, never when nothing is due, never for a web app
# that runs 24 x 7 (engine\_shared\SI-WebAppWake.ps1). A failed wake is said (si-flow-1222). Never fails the job.
try {
    if (-not (Get-Command -Name Invoke-SIWebAppWake -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-WebAppWake.ps1') }
    if (-not (Get-Command -Name Get-SIPerfSampleTargets -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-PerfSample.ps1') }
    $wk = Invoke-SIWebAppWake -Invoke $proInvoke
    if ($wk.Status -notin @('nothing-due', 'no-database')) { & $say $(if ($wk.Status -in @('failed', 'no-address', 'error')) { 'WARN' } else { 'INFO' }) $wk.Line }
} catch { & $say 'INFO' ('web app wake: not checked this time ({0})' -f $_.Exception.Message) }

# never a failed execution: a heartbeat that did not go out is said, and the next tick tries again
exit 0
