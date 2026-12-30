#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight Pro -- the data backend sync: copies every COMPLETE Risk Analysis Detailed collection from Log
    Analytics into the Pro SQL database, keeps the daily aggregates current, and removes collections past retention.
.DESCRIPTION
    The Pro web app reads the database this fills (schema sidata, sql\si-data-schema.sql): the latest collection, any
    older one by its collection time, the CI view, and the pre-computed daily aggregates for dashboards and trends.
    It also copies each complete Risk Analysis SUMMARY collection (the RiskAnalysis_Summary workbook's rows, with their
    impacted assets) for the Risk Analysis Summary rows (#583, _shared\SI-DataSummary.ps1).

    Only a collection whose Risk Analysis run recorded success is loaded, each collection once; a re-run loads nothing
    twice. A collection whose run is not shown complete is held and tried again on the next run. See
    _shared\SI-DataSync.ps1 for the algorithm.

    Settings (config, or the Pro settings database):
        SI_ProSqlServer / SI_ProSqlDatabase           the Pro database (SI_Pro_DataSqlServer / SI_Pro_DataSqlDatabase
                                                      override them when the data lives in another database)
        SI_Pro_DataRetentionDays                      90 -- collections older than this are removed
        SI_Pro_DataLookbackDays                       3  -- how far back collections not yet loaded are caught up
        SI_Data_KeepCollections                       3  -- the newest complete collections per kind that keep their
                                                      findings (at least 2; fewer, one per run, while the database is
                                                      70 % full or more)
        SI_AssetProperties                            security (default) = the security profile only, nothing extra
                                                      stored; full = the full asset metadata (SI_AssetProperties_CL) is
                                                      stored generically in sidata.AssetMetadata for the asset page (#408)
        SI_AssetProperties_RetentionDays              3  -- the full asset metadata is removed after this many days
        SI_Pro_AuditRetentionMonths                   not set = the audit trail is kept forever; at least 13 -- older
                                                      audit rows are removed by this job's audited retention step
        SI_Pro_Responsibility_Sources / _TagNames / _DefaultDepartment   the asset responsibility policy (#254):
                                                      which department each finding belongs to (see
                                                      _shared\SI-DataResponsibility.ps1)
    Sign-in: the container job's managed identity, else the engine SPN by certificate. The identity needs
    db_datareader + db_datawriter in the Pro database (it also reads vuln.VulnerabilityEvent).
.PARAMETER DryRun
    Read and report what would be loaded; write nothing (no load, no aggregates, no retention).
.PARAMETER LookbackDays
    Override SI_Pro_DataLookbackDays for this run.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [int]$LookbackDays = 0
)

# Azure access: plain REST, no PowerShell modules (engine/_shared/SI-AzRest.ps1).
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../_shared/SI-AzRest.ps1') }
# 3.1.85 (framework TRUST-1 point 9): Defender for Cloud "not used" on a subscription -- the finding lifecycle holds its findings there
try { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'asset-profiling', 'discovery', 'Get-SIMdcAssessmentSources.ps1')) } catch { Write-Warning ("the Defender for Cloud subscription check is not loaded ({0})" -f $_.Exception.Message) }
$ErrorActionPreference = 'Stop'
try { Set-StrictMode -Off } catch { }

function Write-DataStep ($m) { Write-Host "[STEP] $m" -ForegroundColor Cyan }
function Write-DataInfo ($m) { Write-Host "[INFO] $m" -ForegroundColor Gray }
function Write-DataOk   ($m) { Write-Host "[OK]   $m" -ForegroundColor Green }
function Write-DataWarn ($m) { Write-Host "[WARN] $m" -ForegroundColor Yellow }

$here = $PSScriptRoot
$siRoot = Split-Path -Parent (Split-Path -Parent $here)
. (Join-Path $siRoot 'engine\_shared\SI-V3Snapshot.ps1')
. (Join-Path $siRoot 'engine\_shared\SI-KqlError.ps1')
# The completeness verdict is the close-loop's own (Get-SIVulnRunHealthKql, Test-SIVulnSnapshotComplete).
. (Join-Path $siRoot 'engine\close-loop\_shared\SI-VulnDesired.ps1')
. (Join-Path $here '_shared\SI-DataKql.ps1')
. (Join-Path $here '..\_shared\data-sql\SI-DataModel.ps1')
. (Join-Path $here '..\_shared\data-sql\SI-DataSql.ps1')
. (Join-Path $here '_shared\SI-DataSync.ps1')
. (Join-Path $here '_shared\SI-DataResponsibility.ps1')
. (Join-Path $here '_shared\SI-DataRepair.ps1')
. (Join-Path $here '_shared\SI-DataAssetMerge.ps1')
# #1480 / #1472 an asset merge is a key mapping (switch on only); the table inventory of what a merge touches
. (Join-Path $here '_shared\SI-DataAssetKeyMap.ps1')
# #1480 a new merge into older built collections rebuilds only what moved (every step today's full step until its scoped version exists)
. (Join-Path $here '_shared\SI-DataScopedRederive.ps1')
# #299: the correlation evidence per CI and the per-collection correlation rows
. (Join-Path $here '_shared\SI-DataEvidence.ps1')
# #408: the full asset metadata, stored generically -- only when SI_AssetProperties = full
. (Join-Path $here '_shared\SI-DataAssetMetadata.ps1')
# v3 data model: CIs, linked objects, findings per CI and provider records -> the Pro database
. (Join-Path $here '_shared\SI-DataCi.ps1')
# what the data views show by default, prepared as columns (the finding / issue context per collection, the CI context)
. (Join-Path $here '_shared\SI-DataViewContext.ps1')
# SCALE-3: the ONE switch between the one model (on, the default) and the old full path kept as the backup (SI_Data_OneModel)
. (Join-Path $here '_shared\SI-DataOneModel.ps1')
. (Join-Path $here '_shared\SI-DataChangedSet.ps1')
# #1480 / #1483 the ONE build inputs print (whether a collection's rows were made with today's inputs)
. (Join-Path $here '_shared\SI-DataBuildInputs.ps1')
# #1332 / #1334 the finding history model (states + membership beside the rows, checked row for row every run)
. (Join-Path $here '_shared\SI-DataHistory.ps1')
# #812: What changed per collection pair and the wall board's top tier-0 assets, stored per collection
. (Join-Path $here '_shared\SI-DataChanges.ps1')
# #812: the findings browser's order and pivot cells and the Weighted risk pivot's cube, stored per collection
. (Join-Path $here '_shared\SI-DataPivots.ps1')
# #636: the Summary groupings of the Detailed findings, stored per collection (THE engine function: engine\_shared\SI-SummaryGroupings.ps1)
. (Join-Path $here '_shared\SI-DataSummaryGroups.ps1')
# #636: the remediations (one fix, many assets) and the key figures of the Executive overview and report
. (Join-Path $here '_shared\SI-DataRemediation.ps1')
# #1277: the remediation tasks per CI (one task per thing to do on one CI, with its own lifecycle)
. (Join-Path $here '_shared\SI-DataRemediationTask.ps1')
. (Join-Path $here '_shared\SI-DataFindingNarrow.ps1')
# #1365: the duplicate check -- findings / tasks still two where the merge rules make one (a warning, never a block)
. (Join-Path $here '_shared\SI-DataDuplicateCheck.ps1')
. (Join-Path $here '_shared\SI-DataKeyFigures.ps1')
# what two pages open with, written by the data sync: the column chooser's lists and the open vulnerabilities by severity and tier
. (Join-Path $here '_shared\SI-DataPageLists.ps1')
# 3.1.66 S0-6 / S0-7: the run builds the newest collection only -- the older collections and the backfills are the idle mode's
. (Join-Path $here '_shared\SI-DataSyncIdle.ps1')
# 3.1.83: an ORPHANED paused index build on its tables (a stopped job) is aborted by the index build job before the work runs
. (Join-Path $here '_shared\SI-DataPausedBuild.ps1')

Write-DataStep 'SecurityInsight -- Pro data backend sync'
. (Join-Path $siRoot 'engine\SI-FeatureCatalog.ps1')
if (-not (Assert-SIFeatureOrSkip -Feature 'data-backend')) { return }

# Same auth bridge as the other Pro engines: platform names -> SI_SPN_*.
if (-not $global:SI_SPN_TenantId       -and $global:HighPriv_Modern_TenantID)                    { $global:SI_SPN_TenantId       = [string]$global:HighPriv_Modern_TenantID }
if (-not $global:SI_SPN_AppId          -and $global:HighPriv_Modern_ApplicationID_Azure)         { $global:SI_SPN_AppId          = [string]$global:HighPriv_Modern_ApplicationID_Azure }
if (-not $global:SI_SPN_CertThumbprint -and $global:HighPriv_Modern_CertificateThumbprint_Azure) { $global:SI_SPN_CertThumbprint = [string]$global:HighPriv_Modern_CertificateThumbprint_Azure }
if ([string]::IsNullOrWhiteSpace([string]$global:SI_WorkspaceResourceId)) {
    throw 'data sync: $global:SI_WorkspaceResourceId is empty. Run this through its container job or launcher so the configuration is loaded.'
}

$g = @{}
# #408: the asset-metadata level and its retention travel too (the retention was never passed here, so it was always 3)
# #1218: the complete collections per grain that keep their findings travel too
foreach ($n in 'SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_Pro_DataSqlServer', 'SI_Pro_DataSqlDatabase', 'SI_Pro_DataRetentionDays', 'SI_Pro_DataLookbackDays', 'SI_AssetProperties', 'SI_AssetProperties_RetentionDays', 'SI_Data_KeepCollections') {
    $g[$n] = Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue
}
if ($LookbackDays -gt 0) { $g['SI_Pro_DataLookbackDays'] = $LookbackDays }
$settings = Resolve-SIDataSettings -Globals $g
if (@($settings.Problems).Count) { throw ('data sync: ' + (@($settings.Problems) -join '; ')) }
$edition = ((Get-Content -LiteralPath (Join-Path $siRoot 'VERSION') -Raw).Trim() -split '\.')[0]

Write-DataInfo ("database  : {0}/{1}" -f $settings.Server, $settings.Database)
Write-DataInfo ("retention : {0} day(s); look-back {1} day(s){2}" -f $settings.RetentionDays, $settings.LookbackDays, $(if ($DryRun) { '   (DRY RUN -- nothing is written)' } else { '' }))

$wsId = Resolve-SIV3WorkspaceId
# Every read of this job goes through here. -RowsOnly: the rows are read straight from the answer's bytes -- the answer is
# never also held as one text and as a second copy of its tables (that is what ran a large install out of memory).
$query = {
    param([string]$kql)
    # Log Analytics failing on its own side is read again, a bounded number of times (Invoke-SIDataLaReadRetry, rule 4)
    $answer = Invoke-SIDataLaReadRetry -Read { Invoke-SILaQuery -WorkspaceId $wsId -Query $kql -Wait 600 -RowsOnly -ErrorAction Stop } -Log { param($l, $m) Write-DataWarn $m }
    # An answer the service CUT because it was too large says so beside the rows it did send. That is a FAILED read, never a
    # shorter result (#639, working rule 4: what was not read is UNKNOWN, never absent -- a cut object map or profile table
    # would make assets look gone). A read taken in pages (its query keys the rows: _pk) is taken again in smaller pages by
    # its reader (_shared\SI-DataSync.ps1, Read-SIDataPages); any other read fails the step that made it, which says so.
    if ($answer.Error) {
        $cut = ''
        try { $cut = ConvertTo-Json -InputObject $answer.Error -Depth 8 -Compress } catch { $cut = [string]$answer.Error }
        if (Test-SIDataResponseTooLarge -Text $cut) { throw (Format-SIDataCutAnswer -Rows @($answer.Results).Count -ErrorText $cut) }
    }
    @($answer.Results)
}
# #745: the views' aggregates and their counted twins are single statements over a whole collection -- 300 s was too short
# for a large customer's (1,138,554 findings, 314 s on S6), and that failed the whole data sync
$invoke = New-SIDataSqlInvoke -Server $settings.Server -Database $settings.Database -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint -CommandTimeoutSec 0
$log = {
    param([string]$level, [string]$msg)
    switch ($level) { 'OK' { Write-DataOk $msg } 'WARN' { Write-DataWarn $msg } default { Write-DataInfo $msg } }
}
# #1485 the one switch the readers follow: the value THIS data sync runs with (the job's custom-file value, else the solution
# setting, else on) recorded for them (cfg.InstallState; sidata.OneModelOn reads it) -- one rule for every part
if (Get-Command -Name Save-SIDataOneModelEffective -ErrorAction SilentlyContinue) {
    try { $null = Save-SIDataOneModelEffective -Invoke $invoke -Mode (Read-SIDataOneModelMode -Invoke $invoke) } catch { }
}

$rg = @{}
foreach ($n in 'SI_Pro_Responsibility_Sources', 'SI_Pro_Responsibility_TagNames', 'SI_Pro_Responsibility_DefaultDepartment') {
    # an EMPTY list is a value (the policy sources switched off), so presence is tested, not truthiness
    $var = Get-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue
    if ($var -and -not [object]::ReferenceEquals($null, $var.Value)) { $rg[$n] = $var.Value }
}
$responsibility = Resolve-SIDataResponsibilitySettings -Globals $rg
Write-DataInfo ("departments: sources {0}; tags {1}; default {2}" -f $(if (@($responsibility.Sources).Count) { @($responsibility.Sources) -join ' > ' } else { '(none)' }), (@($responsibility.TagNames) -join ', '), $(if ($responsibility.DefaultDepartment) { $responsibility.DefaultDepartment } else { 'Unassigned' }))

# #277: a tripped guard mails and reports itself (never fails the run)
try { . (Join-Path $siRoot 'engine\_shared\SI-Guard.ps1'); . (Join-Path $siRoot 'engine\pro-settings\SI-Audit.ps1') } catch { Write-DataWarn ("guard events are not sent: {0}" -f $_.Exception.Message) }
$guardCommon = @{ Engine = 'datasync'; Invoke = $(if (Get-Command -Name Get-SIGuardProInvoke -ErrorAction SilentlyContinue) { Get-SIGuardProInvoke -Default $invoke -Server $settings.Server -Database $settings.Database } else { $null }) }
# ---- 3.1.66 S0-6 / S0-7 THE IDLE MODE (SI_DATASYNC_MODE = idle: the pipeline runner's idle wake-up, or the bounded slice after a
# run when no idle window came in 24 h): the older collections and the backfills the run no longer does, with this job's own
# identity, settings, data model, responsibility policy and equivalence (all loaded above) -- _shared\SI-DataSyncIdle.ps1. Not a
# run: no run record, no data out, no run health; the repairs it makes are on the audit trail.
$siIdleReq = Read-SIDataIdleRequest
if ($siIdleReq.Idle -and -not $DryRun) {
    $siIdleSettings = $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke })
    $siIdleAudit = {
        param([string]$What, $R)
        if ($What -eq 'report-names' -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) {
            [void](Write-SIAuditEvent -Invoke $siIdleSettings -Action 'datasync.reportname.backfill' -Actor (Get-SIAuditActor -Job 'data sync') -ActorSource 'job' -Target 'sidata.Finding (ReportName)' `
                -Reason 'findings stored without the report they came from; each one''s own data names it (filled in idle time)' -Log $log `
                -After ([ordered]@{ findings = [long]$R.Findings; collections = @(@($R.Collections) | ForEach-Object { [ordered]@{ collectionId = $_.CollectionId; day = $_.Day; findings = $_.Findings } }) }))
        }
    }
    # 3.1.83: the idle work writes the same tables -- an orphaned paused build there is aborted first, as before the run's core
    if (Get-Command -Name Invoke-SIDataPausedBuildGuard -ErrorAction SilentlyContinue) { $null = Invoke-SIDataPausedBuildGuard -Invoke $invoke -Log $log -For 'the data sync''s idle work' -Seams @{ WakeInvoke = $guardCommon.Invoke } }
    $siIdleCode = Invoke-SIDataSyncIdleEntry -Invoke $invoke -SettingsInvoke $siIdleSettings -Settings $settings -Responsibility $responsibility -Minutes $siIdleReq.Minutes -Slice:$siIdleReq.Slice -Log $log -Audit $siIdleAudit
    exit $siIdleCode
}
# #294: run health (SI_RunHealth_CL), as the CMDB connector records its own -- so a snapshot this sync REFUSED is said
# where the operator looks for a run's verdict, not only in the log. Never fails the sync.
$runContext = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = 'asset-datasync'; ShardIndex = 0; ShardCount = 1; StartedAt = [datetime]::UtcNow; CollectionTime = [datetime]::UtcNow }
$healthFile = Join-Path $siRoot 'engine\asset-profiling\shared\Send-SIRunHealthRow.ps1'
if (-not (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $healthFile)) { try { . $healthFile } catch { Write-DataWarn ("run health is not recorded: {0}" -f $_.Exception.Message) } }
$sendHealth = {
    param([string]$phase, [string]$exit, [string]$err)
    if ($DryRun -or -not (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue)) { return }
    try { Send-SIRunHealthRow -RunContext $runContext -Phase $phase -ExitReason $exit -ErrorMessage $err -NoTelemetry } catch { }
}
# #317: the END record is sent from the finally at the very end of this script, ONCE, whatever happens after the START --
# success, a refused snapshot, a failure of the load, of the guard calls, of the exec view or of the audit step. It was
# sent from two places in the middle of the run: anything that failed between them (or after) left the run's START
# with no END, which run health shows as a run that never finished.
$rhEnd = @{ Exit = 'success'; Message = '' }
# #639 (working rule 4): every failure a step below CATCHES and goes on from is a run issue -- WARNING (the data is still
# whole elsewhere) or FAILED (data short or missing), one plain line each (SI-RunOutcome.ps1). They reach this run's END
# record; any FAILED one fails the job at the end, after every other step has run. Nothing ends green on a caught failure.
if (-not (Get-Command -Name Get-SIRunIssueOutcome -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-RunOutcome.ps1') }
$runIssues = New-Object System.Collections.Generic.List[object]
& $sendHealth 'Start' '' ''
try {
# Everything after the START sits inside this try, so its finally sends the END whatever fails (#317).
# Held collections an Admin may release once (Operations > Guards (safety checks)): cfg.GuardRelease in the Pro settings database, the
# same store as the vulnerability connector's held closes. No store = holds stay holds (said once).
$releaseStore = $null
try {
    if (-not (Get-Command -Name New-SIVulnReleaseStore -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\close-loop\_shared\SI-VulnRelease.ps1') }
    $relInvoke = if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke }
    $releaseStore = New-SIVulnReleaseStore -Invoke $relInvoke
} catch { Write-DataWarn ("release   : held collections cannot be offered for release -- {0}" -f $_.Exception.Message) }
# ---- #1038 (1) DATA OUT AS ITS OWN JOB (owner 2026-11-01: "servicenow is most critical"). Right after the findings per CI
# are stored (inside the core, before every later phase) the collection is MARKED ready for data out and caj-si-data-out is
# started on it (engine\data-out\SI-DataOutJob.ps1); while the findings per CI are replaced the sync holds the data-out lock,
# so a send never reads a set that is being replaced. An install without the job (or without the data-out tables, or where
# the job could not be started) gets data out from this sync, as before (the fallback below).
$dataOutHand = @{ Off = $true; DryRun = [bool]$DryRun; Invoke = $invoke; SettingsInvoke = $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke }); Log = $log
                  Holder = $(if ($env:CONTAINER_APP_JOB_EXECUTION_NAME) { [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME } else { 'datasync-' + $runContext.RunId })
                  Target = $null; Store = $null; Mark = $null; Hand = $null; Trust = $null }
try {
    . (Join-Path $siRoot 'engine\data-out\SI-DataOutJob.ps1')
    $dataOutHand.Target = Get-SIDataOutJobTarget
    $dataOutHand.Off = [bool]$DryRun
} catch { Write-DataWarn ("data out  : the data-out job cannot be used this run ({0}) -- the data sync sends data out itself" -f $_.Exception.Message) }
# #1226 (owner 2026-11-12) THE HOLD: a collection built on partial profile data is NOT trusted -- nothing is sent out from it
# (the job hand-off below and this sync's own fallback). A read that fails holds too: not known is not whole.
# THE FALLBACK, read once: the source runs' newest records (3.1.13's check) -- used only for a collection that carries no verdict
# of its own. Never "the newest complete collection's" verdict: Risk Analysis leaves ITS collection Loading until this sync
# completes it, so the newest COMPLETE one is the run before (agent review 2026-11-12).
$upstreamTrust = if (Get-Command -Name Get-SIDataUpstreamTrust -ErrorAction SilentlyContinue) { Get-SIDataUpstreamTrust -Query $query }
                 else { [pscustomobject]@{ Trusted = $true; Known = $false; Why = 'the check of the source runs is not loaded' } }
# Invardia 2026-11-12: "tie the trust check to the collection's own run" / "read the verdict by the collection being sent" -- a
# data-out mark is made from ONE collection (the set the findings per CI were made from, the DataModel's CollectionTime): that
# collection is judged by ITS OWN verdict (sidata.CollectionTrust, written by Risk Analysis with it, read by its exact time --
# Loading or Complete alike); the source runs' records only when it carries none. Each judgement said in one line. Never throws.
$judgeSent = {
    param($dm, [string]$Where)
    $ct = $null
    try { if ($null -ne $dm -and (Get-Command -Name Get-SIDataOutField -ErrorAction SilentlyContinue)) { $ct = Get-SIDataOutField $dm 'CollectionTime' } } catch { $ct = $null }
    $verdict = $upstreamTrust; $how = "the source runs' newest records decide"
    if ($null -ne $ct -and "$ct".Trim() -and (Get-Command -Name Get-SIDataCollectionTrust -ErrorAction SilentlyContinue)) {
        $own = Get-SIDataCollectionTrust -Invoke $invoke -CollectionTime $ct
        if ($own.Found) { $verdict = $own; $how = 'its own verdict' } else { $how = ('{0} -- the source runs'' newest records decide' -f $own.Why) }
    }
    $state = if (-not $verdict.Known) { ('not known ({0}) -- not held for that' -f $verdict.Why) } elseif ($verdict.Trusted) { 'built on complete source data' } else { 'built on incomplete source data -- HELD: nothing is sent from it, what the targets have stays, the next trusted run sends what changed' }
    try {
        $line = ('data out  : the collection {0} sends from ({1}) -- {2}: {3}' -f $Where, $(if ($ct) { $ct } else { 'not named' }), $how, $state)
        if ($verdict.Known -and $verdict.Trusted) { Write-DataInfo $line } else { Write-DataWarn $line }   # a hold / an unknown is never only info
    } catch { }
    $verdict
}
$onFindingsStored = {
    param([string]$Stage, $DataModel)
    if ($dataOutHand.Off) { return }
    if ($Stage -eq 'storing') {
        $dataOutHand.Store = Enter-SIDataOutStore -Invoke $dataOutHand.Invoke -Holder $dataOutHand.Holder -Log $dataOutHand.Log
        if ($dataOutHand.Store.Tables -and -not $dataOutHand.Store.Held) { & $dataOutHand.Log 'WARN' ('data out  : ' + [string]$dataOutHand.Store.Why) }
        return
    }
    try {
        $os = Get-SIDataRunOnStored -Invoke $dataOutHand.SettingsInvoke
        $sentTrust = & $judgeSent $DataModel 'the data-out job'
        $dataOutHand.Trust = $sentTrust
        $hold = [bool]$os.OnStored -or -not [bool]$os.Known -or ($sentTrust.Known -and -not $sentTrust.Trusted)
        $holdWhy = if ($os.OnStored) { 'the pipeline started this data sync after a failed step ({0})' -f $os.Why } elseif (-not $os.Known) { 'whether the pipeline''s run is complete could not be read ({0})' -f $os.Why } elseif ($sentTrust.Known -and -not $sentTrust.Trusted) { [string]$sentTrust.Why } else { '' }
        $tables = $(if ($dataOutHand.Store) { [bool]$dataOutHand.Store.Tables } else { Test-SIDataOutJobTables -Invoke $dataOutHand.Invoke })
        $plan = Get-SIDataOutMarkPlan -DataModel $DataModel -Hold $hold -HoldWhy $holdWhy -Tables $tables
        $dataOutHand.Mark = Invoke-SIDataOutReadyMark -Invoke $dataOutHand.Invoke -Plan $plan -DataModel $DataModel -MarkedBy $dataOutHand.Holder -Log $dataOutHand.Log
    } finally {
        # the findings per CI are stored and marked: the lock is freed BEFORE the job is started (it takes it)
        if ($dataOutHand.Store -and $dataOutHand.Store.Held) { Exit-SIDataOutStore -Invoke $dataOutHand.Invoke -Holder $dataOutHand.Holder }
    }
    $dataOutHand.Hand = Invoke-SIDataOutHandOff -Mark $dataOutHand.Mark -Log $dataOutHand.Log `
        -Installed { Test-SIDataOutJobInstalled -SubscriptionId $dataOutHand.Target.SubscriptionId -ResourceGroup $dataOutHand.Target.ResourceGroup } `
        -Start { Start-SIDataOutJobRun -SubscriptionId $dataOutHand.Target.SubscriptionId -ResourceGroup $dataOutHand.Target.ResourceGroup }
}
# ---- #1053 THE CORRELATION GATEKEEPER: the CIs the automatic correlation rules could NOT decide -- one hard id on two active
# CIs, the same short name / FQDN label on 2-3 server / VM CIs, a placeholder name -- every suspect named, stored in
# sidata.CiSuspect. Here, BEFORE the collection is loaded: the CI build ran (the asset correlation job), and the load's
# correlation evidence ("Possible duplicate") and the data-quality warnings at the end read this same result. A WARNING
# only: never blocks anything, and a failure is said and ignored (_shared\SI-CorrelationSuspects.ps1).
$global:SI_CorrelationSuspectsResult = $null
try {
    . (Join-Path $here '_shared\SI-CorrelationSuspects.ps1')
    $global:SI_CorrelationSuspectsResult = Invoke-SICorrelationSuspects -Invoke $invoke -DryRun:$DryRun -Log $log
} catch { Write-DataWarn ("correlation suspects: not checked this run -- {0}. Nothing was blocked." -f $_.Exception.Message) }
# 3.1.66 (moved on purpose 2026-12-01: owner 'if they block time let them go too'): the data sync starts when Risk Analysis
# Detailed ends and waits for the vulnerability connector HERE, right before its first heavy database write (two heavy writers
# never at once). A failed one: what is stored is used and no absent finding is counted or closed this run (SI-DataCi.ps1).
$global:SI_DataSync_VulnStepFailed = $false
if (-not $DryRun -and (Get-Command -Name Wait-SIDataSyncInsideStep -ErrorAction SilentlyContinue)) {
    # Risk Analysis Summary (optional, off by default) writes the database heavily too: waited for the same way when it is in the run
    $ws = Wait-SIDataSyncInsideStep -Invoke $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke }) -Wait 'risk-analysis' -Log $log
    if ($ws.Outcome -in 'ended', 'failed' -and $ws.Seconds -ge 1) { Write-DataInfo ("data sync : Risk Analysis Summary of this run ended ({0}); waited {1:N0} s for it" -f $ws.Outcome, $ws.Seconds) }
    $wi = Wait-SIDataSyncInsideStep -Invoke $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke }) -Log $log
    if ($wi.Outcome -eq 'failed') {
        $global:SI_DataSync_VulnStepFailed = $true
        Write-DataWarn ("data sync : the vulnerability connector of this run did not end done ({0}) -- the data sync goes on with what is stored: the ticket states as the last complete load left them, and no absent finding is counted or closed this run" -f $wi.Why)
    } elseif ($wi.Outcome -eq 'ended' -and $wi.Seconds -ge 1) { Write-DataInfo ("data sync : the vulnerability connector of this run ended; waited {0:N0} s for it" -f $wi.Seconds) }
}
# 3.1.83 (a large install, 2026-12-01: a forced stop left a resumable index build of sidata.Finding PAUSED with its row
# 'building', and SQL Server then refused the data sync's large writes on the table -- every later data sync failed): right
# before the core, an ORPHANED paused build on a sidata table (its row 'building' with no index build running, or no row and
# paused longer than the job's 7-day wait, or a row 'paused' the job would never resume and paused longer than 14 days; never one
# the job's pick resumes between two windows, never the finding history's members) is aborted by
# the index build job (the updater's identity; this job has no DDL right), on the audit trail -- one WARN line per index, at
# most a few minutes' wait; never fails the data sync (_shared\SI-DataPausedBuild.ps1). A dry run writes nothing, asks nothing.
if (-not $DryRun -and (Get-Command -Name Invoke-SIDataPausedBuildGuard -ErrorAction SilentlyContinue)) { $null = Invoke-SIDataPausedBuildGuard -Invoke $invoke -Log $log -Seams @{ WakeInvoke = $guardCommon.Invoke } }
# ---- SI_Data_ShowFindingsFirst (engine\_shared\data-sql\SI-DataFindingsFirst.ps1): THE FINDINGS ARE SHOWN BEFORE THE TASKS.
# Two parts of this file (the Summary rows, the executive views) belong before the publish, so each is one block that runs at ONE
# of two places: in $siShowFindings, or -- in the order of before -- where it always stood, below. Decided once, here.
$siFf = @{ Run = ''; CollectionId = ''; Summary = $false; ExecView = $false; Outcome = '' }
if (-not $DryRun) {
    try {
        . (Join-Path $siRoot 'engine\_shared\data-sql\SI-DataFindingsFirst.ps1')
        $siFfSql = $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke })
        $siFfRun = Get-SIDataFindingsFirstRun -Invoke $siFfSql
        if ($siFfRun) {
            $siFfMode = Read-SIDataFindingsFirstMode -Invoke $siFfSql
            if ($siFfMode.On) { . (Join-Path $siRoot 'engine\_shared\data-sql\SI-DataPublishedRun.ps1'); $siFf.Run = $siFfRun }
            Write-DataInfo ('shown data: {0} ({1})' -f $(if ($siFfMode.On) { 'the findings of this run are shown before its remediation tasks are built' } else { 'this run is shown when its data sync ends' }), $siFfMode.Source)
        }
    } catch { $siFf.Run = ''; Write-DataWarn ('shown data: this run is shown when its data sync ends ({0})' -f $_.Exception.Message) }
}
$siLoadSummary = {
    $__sumLib = Join-Path $here '..\_shared\SI-SummaryStep.ps1'
    if (-not (Get-Command -Name Get-SISummaryStepState -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__sumLib)) { . $__sumLib }
    # not knowable (no reader) = as before: the Summary rows are loaded
    $__sumStep = if (Get-Command -Name Get-SISummaryStepState -ErrorAction SilentlyContinue) { Get-SISummaryStepState -Invoke $invoke -StoredOnly } else { 'unknown' }
    if ($__sumStep -eq 'off') {
        Write-DataInfo 'summary   : the Risk Analysis Summary step is off -- no Summary rows to load (Security recommendations > Summary shows the groupings of the detailed findings).'
    } else {
    # 3.1.68 part 2 (RUN-WEIGHT-1): in the newest-only mode the Summary rows past retention are removed in idle time (-NoPurge),
    # and only the newest Summary collection's rows get their risk parts here -- earlier rows are the idle mode's backfill
    $__sumNewest = [bool]((Get-Command -Name Test-SIDataNewestOnlyOff -ErrorAction SilentlyContinue) -and -not (Test-SIDataNewestOnlyOff))
    try {
        . (Join-Path $here '..\_shared\data-sql\SI-DataSummary.ps1')
        $global:SI_DataSummaryResult = Invoke-SIDataSummarySync -Query $query -Invoke $invoke -EditionMajor $edition -Settings $settings -DryRun:$DryRun -Log $log -NoPurge:$__sumNewest
        # the Summary rows just loaded get the risk score's parts as columns (never fails the step)
        if (Get-Command -Name Invoke-SIDataSummaryRiskParts -ErrorAction SilentlyContinue) { $null = Invoke-SIDataSummaryRiskParts -Invoke $invoke -DryRun:$DryRun -Log $log -NewestOnly:$__sumNewest }
        # #881 a part that fails is a WARNING (it opens a fix request), never a failed step: the Summary collection stays out of the
        # database, so the run is not published (the publisher checks its summary) and the trusted run stays shown
        if ([string]$global:SI_DataSummaryResult.Problem) { Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('Risk Analysis Summary: ' + [string]$global:SI_DataSummaryResult.Problem + ' -- this part failed; the next run loads it') }
        foreach ($sf in @($global:SI_DataSummaryResult.Failed)) {
            if ($sf) { Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('the Summary rows of the collection of {0:yyyy-MM-dd HH:mm} UTC were not loaded ({1}) -- this part failed; they are not in the database and the next run tries again' -f $sf.CollectionTime, [string]$sf.Reason) }
        }
    } catch {
        Write-DataWarn ("summary   : the Summary report rows were not loaded this run -- {0}. The findings load is not affected." -f $_.Exception.Message)
        Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('the Summary report rows were not loaded this run ({0}) -- this part failed; the newest Summary collections are not in the database' -f $_.Exception.Message)
    }
    }
}
$siCarryExecView = {
    try {
        . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-AISummaryMode.ps1')
        . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-ExecView.ps1')
        . (Join-Path $here '..\_shared\data-sql\SI-DataExecView.ps1')
        $evAcct = [string]$global:SI_StorageAccount
        $evContainer = if ($global:SI_RATop50_BlobContainer) { [string]$global:SI_RATop50_BlobContainer } else { 'sistaging' }
        if ([string]::IsNullOrWhiteSpace($evAcct)) {
            Write-DataInfo 'exec view : SI_StorageAccount is not set, so the Risk Analysis executive view is not carried into the web app.'
        } else {
            $evRead = {
                param([string]$blobName)
                $ctx = New-SIAzStorageContext -StorageAccountName $evAcct -UseConnectedAccount -ErrorAction Stop
                $tmp = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), [System.IO.Path]::GetRandomFileName() + '.json')
                try {
                    $prev = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
                    try { Get-SIAzStorageBlobContent -Container $evContainer -Blob $blobName -Destination $tmp -Context $ctx -Force -ErrorAction Stop | Out-Null }
                    catch { if ($_.Exception.Message -match 'BlobNotFound|ResourceNotFound|404') { return $null }; throw }
                    finally { $ProgressPreference = $prev }
                    if (Test-Path -LiteralPath $tmp) { [System.IO.File]::ReadAllText($tmp) } else { $null }
                } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
            }
            $global:SI_ExecViewSyncResult = Invoke-SIDataExecViewSync -ReadView $evRead -Invoke $invoke -Top50BlobName ([string]$global:SI_RATop50_BlobName) -DryRun:$DryRun -Log $log
            # #639: a WARNING (the view stays whole in the blob Risk Analysis keeps; the Overview shows the one carried before)
            if ($global:SI_ExecViewSyncResult -and [string]$global:SI_ExecViewSyncResult.Problem) {
                Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('the Risk Analysis executive view was not carried into the web app ({0}) -- the Overview shows the one carried before' -f [string]$global:SI_ExecViewSyncResult.Problem)
            }
        }
    } catch {
        Write-DataWarn ("exec view : not carried this run -- {0}. The findings load is not affected." -f $_.Exception.Message)
        Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('the Risk Analysis executive view was not carried into the web app ({0}) -- the Overview shows the one carried before' -f $_.Exception.Message)
    }
}
$siShowFindings = {
    param($Result, $Phase)
    # an answer an earlier start of this step left behind is not this one's
    $null = Clear-SIDataFindingsFirstMark -Invoke $invoke -Name 'findings-ready'
    . $siLoadSummary; $siFf.Summary = $true
    & $Phase 'before the findings are shown: summary rows'
    . $siCarryExecView; $siFf.ExecView = $true
    # the score the executive views show: stored by the key figures above, put on the view before the publisher takes its copy
    . (Join-Path $siRoot 'engine\_shared\SI-ProtectionScore.ps1')
    . (Join-Path $siRoot 'engine\_shared\data-sql\SI-RaMailOutbox.ps1')
    $null = Update-SIRaExecViewProtection -Invoke $invoke -Log $log
    & $Phase 'before the findings are shown: executive views'
    if (-not (Get-Command -Name Invoke-SIDataStatisticsRefreshRewritten -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\data-sql\SI-DataStatistics.ps1') }
    $null = Invoke-SIDataStatisticsRefreshRewritten -Invoke $invoke -SyncSeconds ([datetime]::UtcNow - $runContext.StartedAt).TotalSeconds -Log $log -RecordInvoke $siFfSql
    & $Phase 'before the findings are shown: statistics'
    # which collection the stored findings per CI are: the web app reads them from it while their copy is written (it does nothing
    # until the run is shown)
    $null = Set-SIDataFindingsFirstMark -Invoke $invoke -Name 'cifinding-shown' -Value ([string]$siFf.CollectionId)
    $siFfBeat = { param($t) if (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue) { $null = Write-SIStepProgress -Invoke $siFfSql -Job 'asset-datasync' -Phase $(if ($siFf.Outcome -eq 'shown') { 'the CI and asset pages are updated to the run shown' } else { 'the findings are ready: waiting to be shown' }) } }
    $siFfWait = Wait-SIDataFindingsShown -Invoke $invoke -Run ([string]$siFf.Run) -CollectionId ([string]$siFf.CollectionId) -Beat $siFfBeat
    $siFf.Outcome = [string]$siFfWait.Outcome
    & $Phase 'the findings are shown: the wait for it'
    if (-not $siFfWait.Shown) {
        Write-DataInfo ('shown data: this run was not shown before its tasks ({0}) -- it is shown when its data sync ends' -f $(switch ($siFf.Outcome) { 'refused' { 'the check of the run said no; the pipeline''s log says why' } 'no-mark' { 'the database did not take the mark' } default { ('the pipeline did not answer in {0:N0} s' -f $siFfWait.Seconds) } }))
        return
    }
    Write-DataOk ('shown data: the web app shows the findings of this run ({0:N0} s after they were ready); the tasks follow' -f $siFfWait.Seconds)
    $null = Write-SIDataShownChecksum -Invoke $invoke -Run ([string]$siFf.Run) -When 'shown' -Log $log
    & $Phase 'the findings are shown: checksum'
    # the web app has left the copy by now or does within its own 30 s: the copy is not touched before that
    Start-Sleep -Seconds (Get-SIDataFindingsFirstWebSeconds)
    # the copies the CI and asset pages read (range by range, claimed only when every range is done). A copy that stops or fails
    # is caught up at the run's end, as before -- the tasks go on
    $siFfCopy = Invoke-SIPublishedCopyRunEnd -Invoke $invoke -Beat $siFfBeat -Log $log
    & $Phase ('the findings are shown: CI and asset pages ({0})' -f [string]$siFfCopy.Action)
}
$siFirst = $null
if ($siFf.Run) { $siFf.OnReady = $siShowFindings; $siFirst = $siFf }
# 2026-12-01 (3.1.66) owner "i want both": the data sync's load and build work gives way to a busy database only while people
# use the web app (SI-SqlPacing.ps1, Set-SISqlPacingUserAware); its deletes, the housekeeping and every other job keep the
# pacing as before. Off again when the data sync's work is done.
$paceUsers = [bool](Get-Command -Name Set-SISqlPacingUserAware -ErrorAction SilentlyContinue)
if ($paceUsers) { $null = Set-SISqlPacingUserAware -On $true }
try {
    # #834 -SettingsInvoke: the settings database, where the pipeline records its runs (the rows of the collections this
    # sync marks removed are then removed by the pipeline runner while no run is running)
    $res = Invoke-SIDataSyncCore -Query $query -Invoke $invoke -EditionMajor $edition -Settings $settings -DryRun:$DryRun -Log $log -Responsibility $responsibility -ReleaseStore $releaseStore -SettingsInvoke $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke }) `
        -OnFindingsStored $onFindingsStored -FindingsFirst $siFirst
} catch {
    # #1038 (1): a sync that stopped while it held the data-out lock frees it (only its own hold)
    if ($dataOutHand.Store -and $dataOutHand.Store.Held -and (Get-Command -Name Exit-SIDataOutStore -ErrorAction SilentlyContinue)) { Exit-SIDataOutStore -Invoke $dataOutHand.Invoke -Holder $dataOutHand.Holder }
    # the run stopped: "a data sync is running" is taken away now, so the web app's pages move to what is stored at once
    # instead of when its limit passes (the error below is the one that is reported)
    if (-not $DryRun -and (Get-Command -Name Clear-SIDataSyncRunning -ErrorAction SilentlyContinue)) { $null = Clear-SIDataSyncRunning -Invoke $invoke -Log $log }
    if ("$($_.Exception.Message)" -match 'NOT loaded|a chunk of \d+ wrote \d+|could not be marked complete') { if (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue) {
        $null = Send-SIGuardEvent @guardCommon -GuardId 'datasync.collection.short-read' -Outcome 'refused' -Detail $_.Exception.Message
    } else { Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.' } }
    throw
} finally {
    if ($paceUsers) { $null = Set-SISqlPacingUserAware -On $false }
}
$guardResults = @()
# owner 2026-10-17: a sync that LOADED a newer complete collection, held none, and leaves NOTHING held for this check clears
# an earlier "collection held" by itself. A held collection is never loaded by that: while one is still held (until it
# ends, or an Admin releases it once) the check stays open and says so; one the newer collection superseded is named.
$syncLoadedOne = (-not $DryRun) -and $res.PSObject.Properties['Loaded'] -and @($res.Loaded | Where-Object { $_ }).Count -gt 0
$heldCheck = $null
if ($syncLoadedOne) {
    $newest = @($res.Loaded | Where-Object { $_ -and $_.PSObject.Properties['CollectionTime'] -and $_.CollectionTime } | ForEach-Object { [datetime]$_.CollectionTime } | Sort-Object -Descending) | Select-Object -First 1
    $newestText = if ($newest) { [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:yyyy-MM-dd HH:mm} UTC', $newest) } else { 'this sync' }
    $stillHeld = 0; $openRead = $true
    if ($releaseStore) { try { $stillHeld = @(@($releaseStore.Open('datasync/detailed')) | Where-Object { $_ -and [string]$(if ($_ -is [System.Collections.IDictionary]) { $_['State'] } else { $_.State }) -eq 'held' }).Count } catch { $openRead = $false } }
    $superseded = 0; if ($res -is [System.Collections.IDictionary]) { if ($res.Contains('SupersededHolds')) { $superseded = [int]$res['SupersededHolds'] } } elseif ($res.PSObject.Properties['SupersededHolds']) { $superseded = [int]$res.SupersededHolds }
    if (-not $openRead) { Write-DataInfo 'guards    : the held collections could not be read -- "collection held" stays open' }
    elseif ($stillHeld -gt 0) { Write-DataInfo ("guards    : the collection of {0} is loaded; {1} older held collection(s) stay held until they end or an Admin releases one -- ""collection held"" stays open" -f $newestText, $stillHeld) }
    else {
        $heldCheck = @{ GuardId = 'datasync.collection.held'
                        Detail = $(if ($superseded -gt 0) { 'The collection of {0} was loaded complete; the {1} older held collection(s) were superseded by it (closed by the current rules, never loaded), so nothing is held any more.' -f $newestText, $superseded }
                                   else { 'The collection of {0} was loaded complete and nothing is held any more.' -f $newestText }) }
    }
}
if (Get-Command -Name Invoke-SIGuardCalls -ErrorAction SilentlyContinue) {
    $syncCalls = @(Get-SIGuardCallsForDataSync -Result $res)
    $guardResults = @(Invoke-SIGuardCalls -Calls $syncCalls -Common $guardCommon -Checked @($heldCheck | Where-Object { $_ }) -Complete ([bool]$heldCheck))
    # #733: the sync's other checks clear by themselves too -- a sync that read and wrote every collection in full clears
    # "not read in full"; one that refused nothing clears "rows without their key"; one that LOADED a collection whose
    # asset kinds all arrived clears "findings an asset kind filter cannot show". A check that tripped in this run stays open.
    if (-not $DryRun -and (Get-Command -Name Invoke-SIGuardHeal -ErrorAction SilentlyContinue)) {
        $syncChecks = @(@{ GuardId = 'datasync.collection.short-read'; Detail = 'Every collection was read and written in full.' },
                        @{ GuardId = 'datasync.collection.refused'; Detail = 'No Risk Analysis data arrived without its key columns.' })
        if ($syncLoadedOne) { $syncChecks += @{ GuardId = 'datasync.asset.kind-dropped'; Detail = 'Every asset kind of the loaded findings arrived with its assets.' } }
        $null = Invoke-SIGuardHeal -Checked $syncChecks -Calls $syncCalls -Complete $true -Common $guardCommon
    }
} else { Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.' }
$refusedNote = Get-SIDataRefusedSummary -Result $res
if ($refusedNote) { $rhEnd.Exit = 'success-partial'; $rhEnd.Message = [string]$refusedNote }
# #426: a refusal whose every cause was reported before (the guard said 'already-reported') is not a new partial run --
# ring 1 marked EVERY sync partial for two days over the same 14,624 rows without a collection time. The rows are still
# not loaded and the END still says so; only the verdict is success. A new cause (or the guard switched off) stays partial.
if ($refusedNote -and (Get-Command -Name Test-SIDataRefusalReportedBefore -ErrorAction SilentlyContinue) -and (Test-SIDataRefusalReportedBefore -GuardResults $guardResults)) {
    $rhEnd.Exit = 'success'; $rhEnd.Message = 'reported before, still not loaded (no new alert): ' + [string]$refusedNote
    Write-DataInfo 'refused   : every refused cause was reported in an earlier run -- this run is not marked partial for it again'
}
# #428: an asset kind the findings imply that arrived as 0 CIs (or CIs with no kind) -- the count anomaly on run health
$kindNote = Get-SIDataKindCoverageSummary -Result $res
if ($kindNote) { $rhEnd.Exit = 'success-partial'; $rhEnd.Message = (@([string]$rhEnd.Message, ('asset kinds: ' + $kindNote)) | Where-Object { $_ }) -join ' | ' }
# 3.1.83 (scoped review): the loads that wait for the next data sync beside a paused index build are counted on the summary line
# (and are a WARNING of the run: Get-SIDataSyncIssues)
$__deferred = @(if ($res -is [System.Collections.IDictionary]) { if ($res.Contains('Deferred')) { $res['Deferred'] } } elseif ($res -and $res.PSObject.Properties['Deferred']) { $res.Deferred }) | Where-Object { $_ }
Write-DataOk ("done      : loaded {0} (released, marked partial: {4}) | already loaded {1} | held (run not complete) {2} | refused (key columns missing) {3} | waiting beside a paused index build {5}" -f @($res.Loaded).Count, @($res.Skipped).Count, @($res.Held).Count, (@($res.Refused).Count + @($res.Untimed).Count), @($res.Released).Count, @($__deferred).Count)
# every released collection this run loaded is on the audit trail (the Admin's approval is audited by the web app)
if (@($res.Released).Count -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) -and $guardCommon.Invoke) {
    foreach ($rl in @($res.Released)) {
        [void](Write-SIAuditEvent -Invoke $guardCommon.Invoke -Action 'guard.release.apply' -Actor (Get-SIAuditActor -Job 'data sync') -ActorSource 'job' -Target ('collection/{0:yyyy-MM-ddTHH:mm:ss}' -f $rl.CollectionTime) `
            -Reason ('released by {0}: {1}' -f $rl.ReleasedBy, $rl.Reason) -WhatIfRun:$DryRun -Log $log `
            -After ([ordered]@{ collectionId = $rl.CollectionId; findings = [long]$rl.Findings; markedPartial = [bool]$rl.Marked }))
    }
}
# #725: every collection a stopped run left with all its reports Complete, completed by this run, is on the audit trail
$__finished = @(if ($res -and $res.PSObject.Properties['Finished']) { $res.Finished })
if ($__finished.Count -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) -and $guardCommon.Invoke) {
    foreach ($fc in $__finished) {
        [void](Write-SIAuditEvent -Invoke $guardCommon.Invoke -Action 'datasync.collection.finish' -Actor (Get-SIAuditActor -Job 'data sync') -ActorSource 'job' -Target ('collection/{0:yyyy-MM-ddTHH:mm:ss}' -f $fc.CollectionTime) `
            -Reason 'its run stopped after its verdicts were final, before it marked the collection -- completed by the data sync' -WhatIfRun:$DryRun -Log $log `
            -After ([ordered]@{ collectionId = $fc.CollectionId; reports = [int]$fc.Reports; findings = [long]$fc.Rows; partial = [bool]$fc.Partial }))
    }
}
$global:SI_DataSyncResult = $res
# #639: what the core caught (the findings per CI, the lifecycle, the full asset metadata, the correlation evidence)
foreach ($ci in @(Get-SIDataSyncIssues -Result $res)) { if ($ci) { $runIssues.Add($ci) } }
# #904: a PART that failed (a full database, a timeout, ...) is a failure of THAT part -- named on this run's END record
# (FailedStep + its class, success-partial) and sent to Invardia through the failure uplink (a full database opens a ticket).
# The job completes: each part keeps its last complete result and the next run builds what is missing.
$global:SI_DataSyncPartFailures = @()
if (Get-Command -Name Get-SIDataSyncPartFailures -ErrorAction SilentlyContinue) {
    $partFails = @(Get-SIDataSyncPartFailures -Result $res)
    $global:SI_DataSyncPartFailures = $partFails
    # the run report's StepsOk (2026-10-29): every part of the data sync that did not fail -- a later ok report closes the
    # tickets of the parts it lists (a part's failure is reported under its own step)
    if ($script:SIDataSyncParts) {
        $failedSteps = @($partFails | ForEach-Object { [string]$_.Step })
        $runContext | Add-Member -NotePropertyName StepsOk -NotePropertyValue ([string[]]@($script:SIDataSyncParts.Values | ForEach-Object { [string]$_.Step } | Where-Object { $_ -and $failedSteps -notcontains $_ })) -Force
    }
    if ($partFails.Count) {
        foreach ($pl in @(Get-SIDataSyncPartFailureText -Failures $partFails)) { Write-DataWarn $pl }
        $runContext | Add-Member -NotePropertyName FailedStep -NotePropertyValue ([string]$partFails[0].Step) -Force
        $runContext | Add-Member -NotePropertyName FailedStepError -NotePropertyValue ([string]$partFails[0].Error) -Force
        $runContext | Add-Member -NotePropertyName FailedStepErrorClass -NotePropertyValue ([string]$partFails[0].ErrorClass) -Force
        $rhEnd.Exit = Merge-SIExitReason $rhEnd.Exit 'success-partial'
        $rhEnd.Message = (@([string]$rhEnd.Message) + @(Get-SIDataSyncPartFailureText -Failures $partFails) | Where-Object { $_ }) -join ' | '
        if (-not $DryRun) {
            foreach ($sr in @(Send-SIDataSyncPartFailures -Failures $partFails -StartedAt $runContext.StartedAt)) {
                Write-DataInfo ("uplink    : the failure of {0} ({1}{2}) was reported to Invardia: {3}" -f $sr.Step, $sr.ErrorClass, $(if ($sr.Code) { ', ' + $sr.Code } else { '' }), $sr.Status)
            }
        }
    }
}

# ---- #583: THE SUMMARY REPORT ROWS (SI_RiskAnalysis_Summary_CL -> sidata.Summary*) (the Risk Analysis Summary rows) -------
# The same rows the RiskAnalysis_Summary workbook is built from, each complete Summary collection once, with its impacted
# assets as rows. #639: a Summary collection that is in Log Analytics and not in the database is MISSING data -- a FAILED
# issue of this run (the other steps still run; the next run tries again while it is inside the look-back window), and so
# is a plan that accounts for fewer collections than Log Analytics lists (_shared\SI-DataSummary.ps1).
# #636: the Summary step is optional and off by default -- while the stored pipeline has it off there is nothing to load and
# nothing to warn about (the views read the groupings of the Detailed findings, step 4d (4) of the core).
if (-not $siFf.Summary) { . $siLoadSummary }

# ---- DATA OUT (V3-DATA-MODEL 2.12, P5): the outputs, from the CIs, findings and records just stored, through each output
# map in force (the customer's column changes included). Every output is a listed connector (config\data-out.locked.json):
# its run and each item written, changed (column before / now) or no longer sent are on Configuration > Connectors > Runs. Runs
# after the findings and their lifecycle are stored. #639: an output that was not written, or not whole, is a FAILED issue
# of this run (the customer's file / hand-off is missing or short) -- the other steps still run.
# NO WRITER ACTS ON A RUN THAT IS NOT COMPLETE: when the pipeline started this data sync after a failed step (the CI build,
# Risk Analysis), the outputs are held -- nothing goes to the ServiceNow import set or an Excel output from such a run.
# They send only what changed, so the next complete run sends it. Held too when it cannot be told (_shared\SI-DataSync.ps1).
$onStored = Get-SIDataRunOnStored -Invoke $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke })
$holdOutputs = [bool]$onStored.OnStored -or -not [bool]$onStored.Known
# #881 the findings per CI are a PART that may fail without failing the step -- then sidata.CiFinding still holds the
# previous collection's set. No output is written from it this run (never a "resolved" or a removal from a set that is not
# the newest): the outputs send only what changed, so the next run that stores the newest set sends it.
$dmPart = $null; if ($res -and ($res -is [System.Collections.IDictionary] -or $res.PSObject.Properties['DataModel'])) { $dmPart = $res.DataModel }
# #1226: the fallback (no data-out job here) holds a collection that is not trusted too -- judged, like the mark, by the
# collection it would send from (its own verdict first)
$fallbackTrust = & $judgeSent $dmPart 'this data sync'
if ($fallbackTrust.Known -and -not $fallbackTrust.Trusted) { $holdOutputs = $true }
# #1237 (Invardia 2026-11-13: "a held install must never go quiet"): this run's decision on the collection's trust is RECORDED
# (cfg.InstallState 'DataOutTrust': held or not, since when the runs are held, the newest trusted collection) -- the hourly
# heartbeat says a held output from it (heldReason 'untrusted', heldSinceUtc, newestTrustedUtc), and a holding run's report
# carries the catalogue code si-out-1501. The verdict the data-out job's mark was made on, else this fallback's (the same
# collection). Never in a dry run; a record that cannot be written changes nothing that is sent (said verbose only).
if (-not $DryRun -and (Get-Command -Name Save-SIDataOutTrustRecord -ErrorAction SilentlyContinue)) {
    $trustUsed = $(if ($dataOutHand.Trust) { $dataOutHand.Trust } else { $fallbackTrust })
    $trustCt = $null
    try { if ($null -ne $dmPart -and (Get-Command -Name Get-SIDataOutField -ErrorAction SilentlyContinue)) { $trustCt = Get-SIDataOutField $dmPart 'CollectionTime' } } catch { $trustCt = $null }
    $trustRec = Save-SIDataOutTrustRecord -SettingsInvoke $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke }) -DataInvoke $invoke -Verdict $trustUsed -CollectionTime $trustCt -NowUtc ([datetime]::UtcNow) -By ([string]$dataOutHand.Holder)
    Add-SIDataOutTrustNote -Verdict $trustUsed -Record $trustRec
}
if (Test-SIDataOutHoldForStaleFindings -DataModel $dmPart) {
    Write-DataWarn 'data out  : held this run -- the findings per CI of the newest collection were not stored (a part failed); nothing is sent from the previous set, and the next run sends what changed.'
    $holdOutputs = $true
}
if ($onStored.OnStored) {
    Write-DataWarn ("partial   : this data sync was started after a failed step of the pipeline ({0}). What is stored whole is shown in the web app; nothing was closed, and nothing is sent to an output from this run." -f $onStored.Why)
    $rhEnd.Exit = 'success-partial'
    $rhEnd.Message = (@([string]$rhEnd.Message, 'ran after a failed step of the pipeline, on what is stored: the outputs were held, nothing was closed') | Where-Object { $_ }) -join ' | '
} elseif (-not $onStored.Known) {
    Write-DataWarn ("data out  : held this run -- whether the pipeline's run is complete could not be read ({0}). The outputs send only what changed, so the next run sends it." -f $onStored.Why)
}
# #1038 (1): handed to caj-si-data-out (marked and started right after the findings per CI were stored) -- this sync does not
# send data out itself. Not handed (no job at this install, no data-out tables, the job could not be started): sent here.
$dataOutHanded = [bool]($dataOutHand.Hand -and $dataOutHand.Hand.HandedToJob)
if ($dataOutHanded -and -not $holdOutputs) {
    Write-DataInfo ("data out  : sent by {0} (execution {1}), started when the findings per CI were stored -- its runs are on Configuration > Connectors > Runs" -f 'caj-si-data-out', $(if ($dataOutHand.Hand.Execution) { $dataOutHand.Hand.Execution } else { '?' }))
}
if (-not $DryRun -and -not $holdOutputs) {
if (-not $dataOutHanded) {
    try {
        . (Join-Path $siRoot 'engine\data-out\SI-DataOut.ps1')
        $doStore = $null
        try { $doStore = New-SIConnectorRegistryStore } catch { Write-DataWarn ("data out  : the runs are not recorded -- {0}" -f $_.Exception.Message) }
        # per report: the reports the newest run could not complete -- what they found is kept as last sent
        $doFrozen = @(); if ($res -and $res.PSObject.Properties['DataModel'] -and $res.DataModel -and $res.DataModel.PSObject.Properties['FrozenReports']) { $doFrozen = @($res.DataModel.FrozenReports | Where-Object { $_ }) }
        # CR2 (#656): while SecurityInsight's data is Unhealthy each output is held unless a SuperAdmin let its connector through
        $doHold = $null
        try {
            . (Join-Path $siRoot 'engine\_shared\SI-DataHealthHold.ps1')
            $doHold = { param([string]$Connector) Resolve-SIDataHealthHold -Channel $Connector }
        } catch { $doHold = { param([string]$Connector) [pscustomobject]@{ Held = $true; Reason = 'it could not be checked whether the data is good; nothing is sent until it can be' } }; Write-DataWarn ("data out  : HELD -- it could not be checked whether the data is good ({0}); nothing is sent in this run" -f $_.Exception.Message) }
        # #1560 V1-PARITY-1, THE RUN-TIME CHECK: while the v2.2 import check is open and not confirmed the ServiceNow outputs
        # write nothing (held, one line); every other output as before. No parity record = the hold above unchanged.
        try {
            if (-not (Get-Command -Name New-SIV1ParityDataOutHoldCheck -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\pro-settings\SI-V1Parity.ps1') }
            $doHold = New-SIV1ParityDataOutHoldCheck -Invoke $(if ($doStore) { $doStore.Invoke } else { $null }) -Inner $doHold
        } catch { $doHold = New-SIV1ParityDataOutHoldCheck -Inner $doHold -FailClosedWhy (("$($_.Exception.Message)") -split "`n")[0] }
        # #1485 the one model ON (SI_Data_OneModel): data out sent from here reads the findings as the data-out job does -- each
        # collection from its history once it serves, else its rows (the working set); OFF: the tables directly, as before
        $doInvoke = $invoke
        if (Get-Command -Name New-SIFindingSourceInvoke -ErrorAction SilentlyContinue) { $doInvoke = New-SIFindingSourceInvoke -Invoke $invoke -OnlyOneModel }
        $global:SI_DataOutResult = Invoke-SIDataOut -Invoke $doInvoke -Store $doStore -Edition 'pro' -Log $log -FrozenReports $doFrozen -HoldCheck $doHold
        # #881 an output that was not written whole is a WARNING of this run (it opens a fix request): the outputs send only what
        # changed, so the next run sends it -- the data sync itself completes
        foreach ($dr in @(Get-SIDataOutIssues -Results @($global:SI_DataOutResult))) { if ($dr) { $runIssues.Add([pscustomobject]@{ Level = 'WARNING'; Text = ([string]$dr.Text + $(if ([string]$dr.Level -eq 'FAILED') { ' -- this output failed; the next run sends what changed' } else { '' })) }) } }
        # #1038 (1): the mark this sync made is recorded as sent here (the job, when it is installed later, starts from it)
        if ($dataOutHand.Mark -and $dataOutHand.Mark.ReadyId -and (Get-Command -Name Set-SIDataOutReadyState -ErrorAction SilentlyContinue)) {
            $doFailed = Test-SIDataOutSendFailed -Results @($global:SI_DataOutResult)
            $doHeld = Get-SIDataOutHeldWhy -Results @($global:SI_DataOutResult)   # every output held: nothing went, the mark waits on
            $null = Set-SIDataOutReadyState -Invoke $invoke -ReadyId ([long]$dataOutHand.Mark.ReadyId) -State $(if ($doFailed) { 'failed' } elseif ($doHeld) { 'ready' } else { 'sent' }) -Why $(if ($doFailed) { Format-SIDataOutSendWhy -Results @($global:SI_DataOutResult) } else { $doHeld }) -By $dataOutHand.Holder
        }
    } catch {
        Write-DataWarn ("data out  : not run this time -- {0}. The data sync is not affected." -f $_.Exception.Message)
        Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('the data-out outputs were not written this run ({0}) -- this part failed; the next run sends what changed' -f $_.Exception.Message)
    }
}
}

# ---- #288: the Risk Analysis executive view (what each report's mail showed) for the web app's Overview -----------
# Read from the blob each Risk Analysis run keeps beside the shared Top-50 snapshot; never fails the data sync.
if (-not $siFf.ExecView) { . $siCarryExecView }
else {
    # carried before the findings were shown; what follows still reads the two files
    try {
        . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-AISummaryMode.ps1')
        . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-ExecView.ps1')
    } catch { }
}

# ---- THE DETAILED MAIL WITH ITS STORED PROTECTION SCORE (owner 2026-10-22: "protection score must be a %" / "one computation,
# never two that can differ") -- after the key figures (in the core) and after the executive view is carried: the kept Detailed
# view takes its collection's STORED score, then every Detailed mail waiting in sidata.RaMailOutbox is sent with it (or with
# the one line why), claimed so it is never sent twice, put back when the send fails (engine\_shared\data-sql\SI-RaMailOutbox.ps1).
try {
    . (Join-Path $siRoot 'engine\_shared\SI-ProtectionScore.ps1')
    . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-ReportMail.ps1')
    if (-not (Get-Command -Name Send-SIMail -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-MailTransport.ps1') }
    . (Join-Path $siRoot 'engine\_shared\data-sql\SI-RaMailOutbox.ps1')
    if (-not $DryRun) { $global:SI_RaExecProtectionResult = Update-SIRaExecViewProtection -Invoke $invoke -Log $log }
    $rmKf = $null; if ($res -and ($res -is [System.Collections.IDictionary] -or $res.PSObject.Properties['KeyFigures'])) { $rmKf = $res.KeyFigures }
    # review B1: whether THIS job can send is recorded for the Detailed runs -- they keep a mail for the stored score only then
    if (-not $DryRun) { $global:SI_RaMailSenderState = Set-SIRaMailSender -Invoke $invoke -MailSettings (Get-SIMailSettings) -Log $log }
    $rmSend = { param($m) $s = Get-SIMailSettings; if ($m.From) { $s.From = $m.From }; $r = Send-SIMail -Settings $s -To @($m.To) -Subject $m.Subject -BodyHtml $m.BodyHtml -Attachments @($m.Attachments) -Priority $m.Priority; @{ Sent = [bool]$r.Sent; Error = [string]$r.Error } }
    $global:SI_RaMailOutboxResult = Invoke-SIRaMailOutbox -Invoke $invoke -Role datasync -Send $rmSend -RunStartedUtc $runContext.StartedAt -KeyFigures $rmKf -DryRun:$DryRun -Log $log
    if ($global:SI_RaMailOutboxResult -and [int]$global:SI_RaMailOutboxResult.Failed -gt 0) {
        Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('{0} Risk Analysis Detailed mail(s) could not be sent this run -- they wait, and the next run sends them' -f [int]$global:SI_RaMailOutboxResult.Failed)
    }
} catch {
    Write-DataWarn ("risk analysis mail: the waiting Detailed mails were not sent this run -- {0}. They wait; the next run sends them." -f $_.Exception.Message)
    Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('the waiting Risk Analysis Detailed mails were not sent this run ({0}) -- they wait, and the next run sends them' -f $_.Exception.Message)
}

# ---- #260: the audit trail (it lives in the Pro SETTINGS database, which the data may share or not) -------------
# The responsibility re-resolution is a job-driven state change: one event when collections were (or, in a dry run,
# would be) resolved. Then the audited retention step: trail rows older than SI_Pro_AuditRetentionMonths (not set =
# kept forever, at least 13). A failure here is said and recorded; it never fails the data sync.
. (Join-Path $siRoot 'engine\pro-settings\SI-Audit.ps1')
$auditInvoke = $invoke
$psrv = [string]$global:SI_ProSqlServer; $pdb = [string]$global:SI_ProSqlDatabase
if ($psrv -and $pdb -and ($psrv -ne [string]$settings.Server -or $pdb -ne [string]$settings.Database)) {
    $auditInvoke = New-SIDataSqlInvoke -Server $psrv -Database $pdb -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint
}
$auditActor = Get-SIAuditActor -Job 'data sync'
$auditLog = { param([string]$level, [string]$msg) switch ($level) { 'OK' { Write-DataOk $msg } 'WARN' { Write-DataWarn $msg } default { Write-DataInfo $msg } } }
$resp = $res.Responsibility
if ($resp -and [int]$resp.Pending -gt 0) {
    [void](Write-SIAuditEvent -Invoke $auditInvoke -Action 'datasync.responsibility.resolve' -Actor $auditActor -ActorSource 'job' -Target 'sidata.Finding (department)' `
        -Reason 'the responsibility policy changed or new collections arrived' -WhatIfRun:$DryRun -Log $auditLog `
        -After ([ordered]@{ collections = [int]$resp.Pending; findings = [long](@($resp.Resolved | ForEach-Object { $_.Findings }) | Measure-Object -Sum).Sum; fingerprint = [string]$resp.Fingerprint }))
}
# #301: the full asset metadata pruned from the Pro database to SI_AssetProperties_RetentionDays -- one audited event.
$apPrune = $null; if ($res -and ($res -is [System.Collections.IDictionary] -or $res.PSObject.Properties['AssetPropertiesPrune'])) { $apPrune = $res.AssetPropertiesPrune }
if ($apPrune) {
    [void](Write-SIAuditEvent -Invoke $auditInvoke -Action 'datasync.assetproperties.prune' -Actor $auditActor -ActorSource 'job' -Target 'sidata.AssetMetadata + sidata.Asset (full asset metadata)' `
        -Reason ('full asset metadata is kept {0} day(s) (SI_AssetProperties_RetentionDays)' -f $apPrune.RetentionDays) -WhatIfRun:$DryRun -Log $auditLog `
        -After ([ordered]@{ retentionDays = [int]$apPrune.RetentionDays; assets = [long]$apPrune.Assets; metadataRows = [long]$apPrune.MetadataRows; cutoffUtc = ([datetime]$apPrune.Cutoff).ToString('o', [Globalization.CultureInfo]::InvariantCulture) }))
}
# #717: the collections' own retention -- what was removed, per collection and per table, is on the trail (product data is
# removed only by product code, and audited). One event per run that removed anything.
$colRet = $null; if ($res -and ($res -is [System.Collections.IDictionary] -or $res.PSObject.Properties['CollectionRetention'])) { $colRet = $res.CollectionRetention }
if ($colRet -and @($colRet.Removed).Count -gt 0) {
    [void](Write-SIAuditEvent -Invoke $auditInvoke -Action 'datasync.collection.retention' -Actor $auditActor -ActorSource 'job' -Target 'sidata.Finding + sidata.Recommendation + sidata.IssueContext + sidata.Summary* (older and abandoned collections)' `
        -Reason 'per kind the newest complete collections are kept (SI_Data_KeepCollections, fewer while the database is 70 % full or more); older collections, and collections a stopped run left loading, have their rows removed' -WhatIfRun:$DryRun -Log $auditLog `
        -After ([ordered]@{ rows = $colRet.Rows
                            collections = @(@($colRet.Removed) | ForEach-Object { [ordered]@{ kind = $_.Grain; collectionId = $_.CollectionId; collectionTimeUtc = ([datetime]$_.CollectionTime).ToString('o', [Globalization.CultureInfo]::InvariantCulture); why = $(if ($_.Why) { $_.Why } else { 'finished' }) } })
                            refused = @(@($colRet.Refused) | ForEach-Object { [ordered]@{ kind = $_.Grain; collectionId = $_.CollectionId } }) }))
}
# the run's END record says what the retention could not do and how full the database is above 70 % -- in plain words;
# the verdict is not changed by either (the data is whole; the next run tries the retention again)
if ($colRet -and [string]$colRet.Status -eq 'failed') { $rhEnd.Message = (@([string]$rhEnd.Message, ('retention: ' + [string]$colRet.Text)) | Where-Object { $_ }) -join ' | ' }
$dbFill = $null; if ($res -and ($res -is [System.Collections.IDictionary] -or $res.PSObject.Properties['DatabaseFill'])) { $dbFill = $res.DatabaseFill }
if ($dbFill -and $dbFill.Warn) { $rhEnd.Message = (@([string]$rhEnd.Message, ('database: ' + [string]$dbFill.Text)) | Where-Object { $_ }) -join ' | ' }
# #296 / #297-#298: every repair of stored data is on the trail (a dry run is recorded as one)
$rn = $res.ReportNames
if ($rn -and [long]$rn.Findings -gt 0) {
    [void](Write-SIAuditEvent -Invoke $auditInvoke -Action 'datasync.reportname.backfill' -Actor $auditActor -ActorSource 'job' -Target 'sidata.Finding (ReportName)' `
        -Reason 'findings stored without the report they came from; each one''s own data names it' -WhatIfRun:$DryRun -Log $auditLog `
        -After ([ordered]@{ findings = [long]$rn.Findings; collections = @(@($rn.Collections) | ForEach-Object { [ordered]@{ collectionId = $_.CollectionId; day = $_.Day; findings = $_.Findings } }) }))
}
$mg = $res.Merges
if ($mg -and (@($mg.Merged).Count -gt 0 -or @($mg.Skipped).Count -gt 0)) {
    [void](Write-SIAuditEvent -Invoke $auditInvoke -Action 'datasync.asset.merge' -Actor $auditActor -ActorSource 'job' -Target 'sidata.Asset (duplicates of one device)' `
        -Reason 'an asset whose id another asset carries (an Entra or Defender device id, an earlier asset id) is the same device' -WhatIfRun:$DryRun -Log $auditLog `
        -Outcome $(if (@($mg.Skipped).Count -gt 0) { 'held' } else { 'ok' }) -OutcomeText $(if (@($mg.Skipped).Count -gt 0) { ('{0} duplicate(s) not merged -- see the list' -f @($mg.Skipped).Count) } else { '' }) `
        -After ([ordered]@{ findingsMoved = [long]$mg.Findings
                            merged  = @(@($mg.Merged) | ForEach-Object { [ordered]@{ from = $_.From; fromName = $_.FromName; to = $_.To; toName = $_.ToName; via = $_.Via; findings = $_.Findings } })
                            skipped = @(@($mg.Skipped) | ForEach-Object { [ordered]@{ asset = $_.From; name = $_.FromName; why = $_.Reason } }) }))
}
try {
    $global:SI_AuditRetentionResult = Invoke-SIAuditRetention -Invoke $auditInvoke -Months (Get-Variable -Name SI_Pro_AuditRetentionMonths -Scope Global -ValueOnly -ErrorAction SilentlyContinue) `
        -DryRun:$DryRun -Actor $auditActor -Log $auditLog
} catch { Write-DataWarn ("audit     : the audit trail's retention step failed -- {0}. The trail is kept; it is tried again on the next run." -f $_.Exception.Message) }
if ($global:SI_AuditRetentionResult -and [string]$global:SI_AuditRetentionResult.Problem) { if (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue) {
    $null = Send-SIGuardEvent @guardCommon -GuardId 'audit.retention.refused' -Outcome 'refused' -Detail ([string]$global:SI_AuditRetentionResult.Problem) -Values @(@{ Name = 'retentionMonths'; Label = 'Retention set (months)'; Measured = (Get-Variable -Name SI_Pro_AuditRetentionMonths -Scope Global -ValueOnly -ErrorAction SilentlyContinue); Limit = 13 })
} else { Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.' } }

# ---- the tenant's own name for the web app's header (TENANT) -------------------------------------------------------
# Read from Entra ID (Graph GET /organization) as this engine's identity -- Directory.Read.All is in its grants -- and
# recorded in the Pro settings database (cfg.InstallState 'Tenant') only when it changed. So an install made before setup
# recorded it, or a renamed tenant, shows the right name the next day without anyone running a script. Read-only towards
# the tenant; never fails the data sync; a dry run reads nothing.
if (-not $DryRun) {
    try {
        $siTenantFile = Join-Path $siRoot 'engine\_shared\SI-InstallTenant.ps1'
        if (-not (Get-Command -Name Invoke-SIRecordInstallTenant -ErrorAction SilentlyContinue)) { . $siTenantFile }
        if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth\Get-SIGraphToken.ps1') }
        if (-not (Get-Command -Name Invoke-SIGraphRest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-GraphRest.ps1') }
        $global:SI_TenantRefreshResult = Invoke-SIRecordInstallTenant -Store ([pscustomobject]@{ Invoke = $auditInvoke }) -TenantId ([string]$global:SI_SPN_TenantId) -SetBy 'data sync' -OnlyIfChanged `
            -GraphGet { Invoke-SIGraphRest -Uri '/organization?$select=id,displayName,verifiedDomains' -Token (Get-SIGraphToken -Resource Graph) -TimeoutSec 30 -MaxAttempts 2 }
        if ($global:SI_TenantRefreshResult.Written) { Write-DataOk ("tenant    : {0}" -f $global:SI_TenantRefreshResult.Reason) }
        else { Write-DataInfo ("tenant    : {0}" -f $global:SI_TenantRefreshResult.Reason) }
    } catch { Write-DataWarn ("tenant    : the tenant's name was not refreshed -- {0}. The header keeps what is recorded." -f $_.Exception.Message) }
}

# ---- #1365 THE DUPLICATE CHECK -- 3.1.66 (owner 2026-12-01 "i propose these chk go out"): NOT run by the data sync any more.
# It only counted what the merge rules should have made one (it never changed a row); it stays callable ON DEMAND
# (Invoke-SIDataDuplicateCheck: the diagnostics script, the tests). No dup.* numbers from a run.
$global:SI_DuplicateCheckResult = $null
# What stays (seconds): no unique key makes a finding per CI stored twice impossible (sidata.CiFinding CX_CiFinding is not
# unique) -- the keys of this run's rows grouped once; a WARNING of the run when one is stored twice. Never blocks.
try {
    if (-not $DryRun -and (Get-Command -Name Invoke-SIDataDuplicateKeyCheck -ErrorAction SilentlyContinue)) {
        $siDupKey = Invoke-SIDataDuplicateKeyCheck -Invoke $invoke -Log $log
        if ([string]$siDupKey.Issue) { Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ([string]$siDupKey.Issue) }
    }
} catch { Write-DataWarn ("duplicates  : not checked this run -- {0}. Nothing was blocked." -f $_.Exception.Message) }
# #1492 the linked-findings check's two counts recorded for Invardia's status (cfg.InstallState 'LinkedFindings' -> Warnings
# si-data-1407 while either is above 0). The source is the fold's OWN check of this sync (it always replaces the record: 0 / 0
# clears it), else the duplicate check's key numbers; only when neither measured anything are the last counts KEPT on the status
# -- stamped again, marked checkFailed, one WARN line -- so a defect that was seen is never let go unmeasured, and never sticks.
try {
    if (-not $DryRun -and (Get-Command -Name Save-SIDataFoldStateRecord -ErrorAction SilentlyContinue)) {
        $siFoldSet = $(if ($guardCommon.Invoke) { $guardCommon.Invoke } else { $invoke })
        $siFoldRes = $null; if ($null -ne $res -and $res.PSObject.Properties['FindingFold']) { $siFoldRes = $res.FindingFold }
        $siFoldSrc = Select-SIDataFoldStateSource -FoldResult $siFoldRes -DuplicateCheck $global:SI_DuplicateCheckResult
        if (-not $siFoldSrc.Failed) { $null = Save-SIDataFoldStateRecord -SettingsInvoke $siFoldSet -Metrics @($siFoldSrc.Metrics) -Log $log }
        else { $null = Save-SIDataFoldStateRecord -SettingsInvoke $siFoldSet -Failed -Log $log }
    }
} catch { Write-DataWarn ("linked findings: the check's state was not recorded this run -- {0}" -f $_.Exception.Message) }

# ---- #577 step 2: DATA-QUALITY WARNINGS from a three-run fingerprint -------------------------------------------------
# The ONE point that measures the run's key numbers (assets per source, rows per Risk Analysis report, fill of the key
# columns, CIs per tier, active / to-retire CIs, CI owner fill) -- here, because this is the last Deliver step after every
# engine that produces them, and it holds the Pro database and the counts it loaded (RUN-WEIGHT-1: no Log Analytics read
# and no sidata.CiRecord scan for it in the run -- the Summary rows and the fill per source field are not measured here). Each number against the median of the
# last 3 runs; the likely cause from cfg.ChangeLog (the settings database); one line per anomaly on this run's END record;
# a mail only when the warnings differ from the last mailed run (at most one a day). NEVER blocks: no guard event, the verdict is unchanged, and a
# failure here is said and ignored (_shared\SI-DataQuality.ps1).
try {
    . (Join-Path $here '_shared\SI-DataQuality.ps1')
    $dqSmtp = $null
    if ((Get-Command -Name Send-SIMail -ErrorAction SilentlyContinue) -and (Get-Command -Name Get-SIGuardSmtp -ErrorAction SilentlyContinue)) { $dqSmtp = Get-SIGuardSmtp }
    # a plain block (no closure): it sees this script's functions and $dqSmtp when Invoke-SIDataQuality calls it
    $dqSend = { param([string[]]$to, [string]$subject, [string]$html) if (-not $dqSmtp) { return $false }; $r = Send-SIMail -Settings $dqSmtp -To $to -Subject $subject -BodyHtml $html; [bool]$r.Sent }
    # RUN-WEIGHT-1 (moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' / 'if they block time'): the assets per
    # source come from the counts this sync already holds (.HeldSources of the core); Log Analytics and sidata.CiRecord are
    # not read for the data quality in the run (the full computation, -Full, is the tests' only)
    $dqHeld = $null; if ($res -and ($res -is [System.Collections.IDictionary] -or $res.PSObject.Properties['HeldSources'])) { $dqHeld = $res.HeldSources }
    $global:SI_DataQualityResult = Invoke-SIDataQuality -Query $query -Invoke $invoke -SettingsInvoke $auditInvoke -Send $dqSend -RunId $runContext.RunId `
        -LookbackDays ([int]$settings.LookbackDays) -DryRun:$DryRun -Log $log -CorrelationSuspects $global:SI_CorrelationSuspectsResult -DuplicateCheck $global:SI_DuplicateCheckResult -HeldSources $dqHeld
    $dqLines = @($global:SI_DataQualityResult.Lines)
    if ($dqLines.Count) { $rhEnd.Message = (@([string]$rhEnd.Message) + $dqLines | Where-Object { $_ }) -join ' | ' }
    # classification incomplete (owner 2026-10-19): a WARNING of the run -- counts only -- that the telemetry carries to Invardia
    $dqClass = [string]$global:SI_DataQualityResult.ClassificationIssue
    if ($dqClass) { Add-SIRunIssue -Issues $runIssues -Level WARNING -Text $dqClass }
} catch {
    Write-DataWarn ("data quality: not measured this run -- {0}. Nothing was blocked." -f $_.Exception.Message)
    # #1053 the correlation suspects are said on their own (below) -- the data-quality step failing does not hide them
    # #639: a WARNING -- nothing is missing from the data; this run's numbers were not compared with the last runs'
    Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ('data quality was not measured this run ({0}) -- the data itself is not affected' -f $_.Exception.Message)
}

# #1053 correlation suspects (owner 2026-11-02): a WARNING of the run -- counts only, no name leaves the install -- that the
# status and the telemetry carry; whatever the data-quality step did. Never a FAILED issue: nothing is blocked.
$csIssue = ''; if ($global:SI_CorrelationSuspectsResult) { $csIssue = [string]$global:SI_CorrelationSuspectsResult.Issue }
if ($csIssue) { Add-SIRunIssue -Issues $runIssues -Level WARNING -Text $csIssue }

# MAIL-TRUE-BEFORE-SENT-1 point 5: an alarm mail of this run whose claim could not be read again went to no person -- the run's
# report to Invardia carries it as a WARNING naming the kind ("could not be checked again"), so it is never silent
foreach ($anc in @($global:SI_AlarmNotChecked | Where-Object { "$_".Trim() } | Select-Object -Unique)) { Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ([string]$anc) }

# ---- #639: THE RUN'S VERDICT -- what every step above caught, on the END record; a FAILED issue fails the job ----------
$issueOut = Get-SIRunIssueOutcome -Issues $runIssues.ToArray()
if ($issueOut.ExitReason -ne 'success') {
    $rhEnd.Exit = Merge-SIExitReason $rhEnd.Exit $issueOut.ExitReason
    $rhEnd.Message = (@([string]$rhEnd.Message, [string]$issueOut.Message) | Where-Object { $_ }) -join ' | '
    foreach ($ri in $runIssues) { Write-DataWarn ('{0,-9} : {1}' -f $ri.Level, $ri.Text) }
}
$global:SI_DataSyncIssues = $runIssues.ToArray()
if ($issueOut.Failed) {
    # after every step ran: the job fails, and its END record names every issue (the catch below keeps this message)
    throw ('the data sync did not deliver everything this run -- ' + [string]$rhEnd.Message)
}
} catch {
    $rhEnd.Exit = 'error'; $rhEnd.Message = $_.Exception.Message
    # a temporary Azure SQL error that outlasted the statement retry (SI-DataSql.ps1) is said as what it is: class
    # transient-sql on the report -- the platform's, never a product defect
    $tagEx = $_.Exception; $tagClass = ''
    while ($tagEx) { try { if ($tagEx.Data -and $tagEx.Data.Contains('SIErrorClass')) { $tagClass = [string]$tagEx.Data['SIErrorClass']; break } } catch { }; $tagEx = $tagEx.InnerException }
    if ($tagClass) {
        $runContext | Add-Member -NotePropertyName FailedStepError -NotePropertyValue ([string]$_.Exception.Message) -Force
        $runContext | Add-Member -NotePropertyName FailedStepErrorClass -NotePropertyValue $tagClass -Force
    }
    throw
} finally {
    # #317: the run's END record -- once, success or failure
    & $sendHealth 'End' $rhEnd.Exit $rhEnd.Message
    # 2026-10-29: a WHOLE data sync (every part delivered) reports its ok to Invardia, with every part it delivered (StepsOk) --
    # a part's failure is reported under that part's step (Send-SIDataSyncPartFailures), and only an ok that lists it closes
    # its ticket. Failures and warnings keep their own reports (the parts' and the pipeline's): nothing is sent twice.
    if (-not $DryRun -and [string]$rhEnd.Exit -eq 'success' -and (Get-Command -Name Send-SITelemetryRunEnd -ErrorAction SilentlyContinue)) {
        try { $null = Send-SITelemetryRunEnd -RunContext $runContext -ExitReason 'success' -ErrorMessage '' } catch { }
    }
}
