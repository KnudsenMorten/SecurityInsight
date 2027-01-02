<#
.SYNOPSIS
    SecurityInsight -- bring an install up to the release the updater job downloaded and checked:
    detect -> build -> roll -> verify -> roll back on failure. Only the updater job starts it.

.DESCRIPTION
    Started by the updater job caj-si-updater, which checked first who signed the release and that every byte is the signed one.
    Started by hand it says so and changes nothing (setup/_shared/SI-StartedBy.ps1). To update now: Azure portal > the resource
    group of SecurityInsight > caj-si-updater > Run now. What it does:

      1. DETECT   -- the install's containers (-ResourceGroupName, -AcrName, -SubscriptionId; the updater passes them) and
                     its settings, read from its DATABASE (DATA-SI3-B004: never a file). None -> "nothing to update", exit 0.
                     Which jobs run this registry's si-orchestrator image, and is any not on the image
                     built from THIS tree (tag = v<VERSION>-<content hash>)?
      2. BUILD    -- the registry builds the image from this solution folder (never a fixed path), only when the tag
                     is not already in the registry: packed here (.dockerignore applied), uploaded, built by ARM
                     scheduleRun and followed to its end (setup/_shared/SI-AcrBuild.ps1).
      3. ROLL     -- point each job at the new image, capturing its previous image first. #416: ONE ARM PATCH of its
                     template per job, all sent at once (never a PUT, never one job update after another).
      4. VERIFY   -- read every job back (one job list per poll); each must now carry the new image, and nothing else
                     on it may have changed (trigger, secrets, env, resources, identity, tags ...).
      5. ROLLBACK -- on any failure after a job changed, every changed job returns to its previous image,
                     and the script exits 1 so the updater reports the update as failed.
     4b. THE UPDATER ITSELF -- run by the updater (caj-si-updater): once every engine job read back on this tree's image (or
                     already ran it), the updater moves its OWN job to this release's updater image at once -- before the
                     steps below, never after a roll that failed. Never fails the update; a move that fails is retried by the
                     updater's next run. (Before 2026-11-12 this was the updater's very last step.)
     DATABASE STATEMENTS -- every statement of the steps below runs under a background beat (setup/_shared/SI-UpdateSqlBeat.ps1):
                     while it runs, the updater's own lock row is beaten every 5 minutes on a connection of its own, with one
                     log line "<step>: SQL statement running <N> min". The summary views' statements (9f) stop after 2 hours.
      6. TEMPLATES -- when a PERSON runs this script (the updater job publishes the templates itself, after its roll): once the
                     jobs run this tree, the default templates are installed or kept current in the install's database (#250,
                     setup\Publish-SITemplates.ps1 -InstallDefault, as the sign-in of this run: the schema, names and CMDB
                     ownership as configuration, the pack staged and recorded). A template change that needs a review is
                     never written here -- it waits on the Template releases page. Never fails the update: a problem is
                     reported, and the next run tries again.
      7. SQL SIZE -- (#507, setup/_shared/SI-SqlTier.ps1) the install's SI databases are raised to the size the rule gives
                     (never Basic: the Pro database S3, the identity ledger S1 -- #509) by one online ARM PATCH of the sku. Never
                     lowers by itself, never touches a database above S3 / Premium / vCore / in an elastic pool, never
                     fails the update; one line per database. A size the customer set (SI_Bootstrap_SqlServiceObjective,
                     the Pro database's setting first) applies both ways, never below S1. -DetectOnly: the plan only.
      9. QUEUE SCALING -- (#519, setup/_shared/SI-KedaConvert.ps1) identity / endpoint / Azure still running as one scheduled
                     job (an install made before queue scaling) move to a producer + queue-scaled workers, as a new install
                     gets them -- only a job SI's setup made that signs in with the managed identity, unless the install
                     switched queue scaling off. The old job loses its timer only after both new jobs are read back, and
                     is kept; any failure leaves it running. Never fails the update. -DetectOnly: the plan only.
     9r. OLD COLLECTION JOBS -- (setup/_shared/SI-OldCollectJobs.ps1) the old caj-si-azure / -endpoint / -identity job the move
                     above kept is removed by a later update -- only when, read live: SI's setup made it, its producer and
                     worker exist and read back, it has no timer, the pipeline does not start it, no run of it is going on
                     or started later than one hour after the producer was created, and the producer has completed a
                     collection. One ARM DELETE, read back gone, one line per job; otherwise kept, and the line says why.
                     Never another job; never fails the update. -DetectOnly: the plan only.
     9b. RISK ANALYSIS WORKERS -- (#742, setup/_shared/SI-RaWorkerJobs.ps1) ON BY DEFAULT where they can run (owner
                     2026-10-18): the Detailed Risk Analysis job gets its queue-scaled worker job (caj-si-raworker-detailed)
                     as a new install gets it, read back, and only then is told to hand its reports to it (SI_RA_SCALE_OUT /
                     SI_RA_WORKER_JOB). Only a job SI's setup made that signs in with the managed identity; queue scaling
                     switched off keeps it as it is (one line says why). SI_Bootstrap_RaScaleOut = $false (or
                     SI_UPDATER_RA_SCALE_OUT = off on the updater job): no worker is made, and a Risk Analysis job still
                     told it is a producer is told it is not (read back). Any failure leaves it running its reports itself.
                     Never fails the update. -DetectOnly: the plan only.
     9a. MISSING JOBS -- (#685, setup/_shared/SI-MissingJobs.ps1) a job this version needs that the install does not have
                     (caj-si-verification; #714 the mail job caj-si-close-loop-mail, with the SMTP relay password a Risk
                     Analysis job carries; #715 the ServiceNow connectors' caj-si-asset-vulns-servicenow and caj-si-asset-cmdb,
                     only where a ServiceNow connector of that direction is in the Pro database or a setting says ServiceNow
                     is used) is created as a new install gets it -- from a Pro job of the install (image,
                     sign-in, settings, secrets), in flow mode as a step of the pipeline -- and read back; one that does not
                     read back right is removed again. A job that exists is never touched. Never fails the update.
     10. PERMISSIONS -- (setup/_shared/SI-PermissionNote.ps1) read only: what SecurityInsight's collection identity holds is
                     compared with config\permissions.locked.json. Per read-only permission that is not granted yet: one
                     line (what it is for, what stays empty without it) and the two lines that grant them. Nothing else is
                     granted or changed here, nothing is said when all are granted, and the update never fails on it.
                     10a (#1390): the ONE permission DeviceManagementApps.Read.All (Intune deletion proof) is granted to the
                     collection identity where this sign-in may, and read back; otherwise one line names the Support step.
     9c. NIGHTLY SCHEDULE -- (setup/_shared/SI-NightlySchedule.ps1) ONCE per install: the update at 23:00 and the pipeline at
                     23:30 in the time zone of the install's Azure region (an unknown region: Danish time, said in one line).
                     The updater job on a shipped timer (the old 03:00 UTC, or the Danish-time ticks '0 21,22 * * *') gets the
                     region zone's UTC ticks; a pipeline start on a shipped value (23:30 Europe/Copenhagen, or the old 22:00)
                     gets 23:30 in the region's zone (Pro: the settings and the stored pipeline, with their change-log rows; a
                     folder install: its config files). A time the customer chose is kept. Never fails the update.
                     -DetectOnly: the plan only.
     9d. PIPELINE LAYOUT -- (#754, #748, setup/_shared/SI-PipelineLayout.ps1) the stored pipeline (cfg.JobFlow) as a new
                     install gets it: Risk Analysis Summary and Detailed side by side (layout level 3) on a pipeline still on
                     the default layout of its level, the verification service (the daily data health check) added where its
                     job is installed and the pipeline lacks it. Written only while nobody saved it meanwhile, read back, and
                     reading it again changes nothing. A pipeline a person changed is never re-laid. #636 (level 4): the Risk
                     Analysis Summary step switched off on a pipeline still the default of its level with every step on (one a
                     person changed keeps it, said in one line); then the scheduled management summary reports of the Summary
                     report's data show the Detailed report's (one line each). Never fails the update.
                     -DetectOnly: the plan only.
     9e. REPORT ROW COPY -- (#830, setup/_shared/SI-ReportCopyDefault.ps1) ONCE per install (cfg.InstallState
                     'ReportRowCopyDefault'): the copy of the Risk Analysis report rows to Log Analytics (SendToLogAnalytics,
                     SI_RiskAnalysis_Detailed_CL) is off, as in a new install (owner 2026-10-20: an optional output, off by
                     default). A value setup wrote (an import of the generated config file, setup, an update) is set off with
                     its change-log row; a value a person set on the Settings page is kept (one line); no stored value = the
                     solution-wide value off, which the jobs read after their environment. Never fails the update.
                     -DetectOnly: the plan only.
     9f. SUMMARY VIEWS -- (#842, setup/_shared/SI-SummaryGroupsRebuild.ps1) Pro: when collections hold Summary views written
                     from another definition than this release ships (data-model\summary-groupings.locked.json changed), ONE
                     run of the data sync step is queued in the pipeline's queue (cfg.PipelineQueue, the same statement and
                     dedup as Run now) -- it waits until no pipeline run is going -- so the views are written again now, not
                     on the next nightly run. A pipeline run or data sync already waiting, an install on its own job
                     schedules, or a pipeline without the data sync: nothing queued (one line says when they come). Nothing
                     to write again: nothing queued, nothing said. Never fails the update. -DetectOnly: the plan only.
     9i. KEY FIGURES -- (#855, engine/pro-data/_shared/SI-DataKeyFigures.ps1) Pro: the newest complete collections whose key
                     figures lack this release's marker are worked out again HERE with the engine's own statement and the
                     install's own protection-score settings -- no pipeline run, no data sync. Bounded (the newest 4, a time
                     budget). Nothing to do: nothing said. Never fails the update. -DetectOnly: how many would be.
     9j. PUBLISHED COPIES -- (engine/_shared/data-sql/SI-DataPublishedRun.ps1, Invoke-SIPublishedCopyCatchUp) Pro: a
                     published run whose copies of the merged assets (sidata.CiPub, AssetPub, ...) are older than it
                     (CopiedAt NULL or before PublishedAt) is refreshed now in the data database by sidata.PublishedCopyCatchUp
                     (only what changed). Current copies: nothing done, nothing said. Never fails the update. -DetectOnly:
                     only whether they are stale. #1357: a refresh says its header when it STARTS and the engine driver's
                     own lines as they come (a progress line a minute, one per copy); every range beats the update's row.
     9g. SIGN-IN FRONT STORE -- (#852, pro-management/deploy/SI-SigninFrontStore.ps1) Pro: what the shared sign-in front
                     1.3.0 needs before it starts, as a new install gets it -- the RSA key signin-front-dp in the install's Key
                     Vault (SI_UPDATER_KEY_VAULT, else SI_KeyVaultName), "Key Vault Crypto Service Encryption User" for the
                     web app's managed identity on THAT key only, the identity's contained user in the Pro database, the schema
                     signin owned by it and GRANT CREATE TABLE. Each piece only when missing, one line each, read back. Only
                     when ALL read back are the front's settings (SIGNIN_SQL_SERVER, SIGNIN_SQL_DATABASE,
                     SIGNIN_KEYVAULT_KEY_ID, SIGNIN_STATE_MI_CLIENT_ID) handed to the web app's front roll in this run
                     ($global:SI_SigninFrontStoreEnv): the front container gets them with every other setting kept. A piece
                     this update may not make is one customer action (setup\Set-SISigninFront.ps1 -Apply through the Support
                     app); a front 1.3.0 is then not rolled in -- the front keeps what it runs. An install that chose its own
                     sign-in is left alone. Never fails the update. -DetectOnly: the plan only.
     9k. OWN SQL TARGET -- (#865, setup/_shared/SI-OwnSqlConnector.ps1) Pro: SecurityInsight's own SQL vulnerability target
                     (cfg.Connector kind sql + direction vulnerability, `vulnerability-sql`) is always apply with create
                     and close -- one that is in test mode is set so, with its cfg.ChangeLog row, read back. A connector to
                     a customer system (ServiceNow, REST) and the SQL CMDB hand-off keep their own mode. An install that has
                     none gets it, switched on, unless a person removed it (the change log says so). On every update
                     (nothing to do: nothing said). Never fails the update. -DetectOnly: the plan only.
     9l. NIGHTLY 19:00 -- (setup/_shared/SI-NightlySchedule.ps1; owner 2026-10-21: "move the start time for all si jobs to
                     7pm on all sites" / "so they are done next morning") ONCE per install, right AFTER each part of 9c: the
                     updater on the region step's value (the zone's 23:00 ticks, tag '23:00 <zone>') gets the zone's 18:30
                     ticks and the tag '18:30 <zone>' (one PATCH of trigger + tags, read back; tag si-nightly-1900); a
                     pipeline start on the region step's value (23:30 in the region's zone) becomes 19:00 in the same zone
                     (Pro: the settings and the stored pipeline with their change-log rows, cfg.InstallState
                     'NightlySchedule1900'; a folder install: its config files, .si-update\nightly-schedule-1900.json). The
                     updater still runs before the pipeline the same evening. A time the customer chose is kept, said in
                     one line. Never fails the update. -DetectOnly: the plan only.
     9m. SERVICENOW DATA OUT -- (#903, setup/_shared/SI-SnowDataOutConnector.ps1) Pro: ONE ServiceNow connector (direction
                     data-out, always apply) feeds both ServiceNow Import Set outputs. While none exists, the connector the
                     data out used before becomes it (or one is created from the secret NAMES in use) -- keeping exactly
                     what is sent: switched on only where a ServiceNow output is on in SI_DataOut_Outputs, left off and said
                     where the outputs went to different instances; a table named only in its settings moves to its setting.
                     One transaction per connector with its cfg.ChangeLog row, guarded by RowVersion and the one-on rule,
                     read back. Never a delete, a secret value, an output switch, a close-loop / sql / rest row or a job.
                     Never fails the update. -DetectOnly: the plan only.
     9n. SERVICENOW STAGING STATUS -- (#912, setup/_shared/SI-SnowStagingStatus.ps1) Pro: a new install leaves
                     SI_DataOut_ServiceNowStagingStatusTable unset (= u_si_staging_status: every push is one batch, and nothing
                     is sent while that table cannot be written). The table is in the customer's ServiceNow, so an install that
                     ALREADY sends there (an Import Set table setting is set) gets the setting EMPTY, once, only while it has no
                     row: the rows go as before and the ServiceNow page warns until the customer's team creates the table and
                     the setting names it. With its cfg.ChangeLog row, read back. Never fails the update. -DetectOnly: the plan.
     9o. SERVICENOW ONE ROUTE -- (#914, setup/_shared/SI-SnowOneRoute.ps1) Pro: the older ServiceNow push was removed. ONCE per
                     install (cfg.InstallState 'SnowOneRoute') a setting of the older push that still holds a value is named
                     in one line of this log; nothing is deleted -- the rows stay and the code no longer reads them. Never
                     fails the update. -DetectOnly: the plan.
     11. SUPPORT ACCESS TO THE DATABASES -- NOT a step of the update: the Invardia Support app's database access (framework
                     section 4.1b: its place in the admin group and its own database user) is never removed and never
                     changed by an update. SecurityInsight reports both parts, read only, on the identified heartbeat;
                     Invardia repairs a missing part (owner 2026-10-18).
     12. DISPLAY NAMES -- (setup/_shared/SI-DisplayNames.ps1) the names people read, as a new install has them: the engine's
                     application "SecurityInsight" -> "SecurityInsight Engine", the web app's sign-in application "SecurityInsight
                     Management" -> "SecurityInsight" -- only from SecurityInsight's earlier default, found by id, read back, put
                     back on failure, never twice. The SQL admin group keeps its standard name grp-si-sql-admins (framework
                     NAMING, groups): where an earlier update renamed it, it gets that name back, and the SQL server's Entra
                     admin login text follows (the same sid); a name the customer chose is left as it is. Azure resources
                     keep their names. SI_Update_RenameDisplayNames (ON by default; the Pro setting first): off = the plan only.
                     Without the rights: one line, and setup\Set-SIDisplayNames.ps1 for an administrator. Never fails the update.
     13. ONE ACTIVE REVISION -- (SI #1414, setup/_shared/SI-SingleRevision.ps1; framework SEC-PATCH-PIPELINE-1 point 6) near the
                     end of the update (only the display names and the default templates follow it): every container app of the install with an ingress in Single revision mode with exactly one
                     active revision, its newest one proven healthy, 100 % of the traffic, no traffic label -- read back. An
                     app whose newest revision is not proven healthy is not changed. So the release that brings it reaches
                     it in the same update (the web app roll that follows then replaces the one revision in Single mode);
                     the updater does it again as its own last step. Not proven = a WARNING only (the failure record is the
                     updater's own last step); it never changes this script's exit code.

    -SizingOnly (#756): ONLY the size steps that read the customer's settings -- 7 (SQL database size), 8 (job size) and 8d
                     (web app size) -- for a run where the code is current already (caj-si-updater: the ring's release is
                     applied, so nothing is built or rolled). No image is built, no job is rolled, no template, config file or
                     customisation file is written; each step is idempotent and never fails the update; exit 0.

    -ImageOnly (framework SEC-LANE-1, owner 2026-11-14): THE SHORT IMAGE-ONLY PATH, run by the updater for an image-only
                     release (an image patch: the same code as the release the jobs run). Steps 1-5 ONLY: the engine image
                     is built in the install's own registry, and every engine job is pointed at it BY DIGEST
                     (<registry>/si-orchestrator:<tag>@sha256:<digest>, one ARM PATCH per job, read back; on a failure
                     every changed job is put back). Nothing else: no private-registry step (1b / 1c), no updater move
                     (4b -- the updater moves itself LAST, after the web app), and none of the steps after the roll (6-12:
                     no database, size, schedule, template or data step). A running execution keeps its image; the next one
                     takes the new one. A job that already runs this tree's image by its digest is left as it is.

    -DetectOnly is the default (reports, changes nothing). -Apply performs the update.
    -Save records the resource group / registry / subscription you pass in the install's database (the settings
    SI_Bootstrap_ResourceGroupName / _AcrName / _SubscriptionId through the one settings writer), so every later run finds the
    containers (#166). DATA-SI3-B004 (framework DATA-IN-SQL-1): this script reads NO settings file -- the install's settings come
    from its database: the updater job's own pointer (SI_UPDATER_PRO_SQL_SERVER / _DATABASE), else -SqlServer / -SqlDatabase,
    else the updater job of -ResourceGroupName read over ARM.
    Authentication (#521, no az CLI, no PowerShell module): SecurityInsight's own REST token client, signed in ONCE
    (setup/_shared/SI-UpdateRest.ps1) -- the updater job's identity (SI_UPDATER_AUTH / SI_UPDATER_CLIENT_ID: its managed
    identity or its certificate), else the run's own sign-in from the config (the SI_SPN_* app or managed identity, as
    the engines sign in). Every ARM call names its subscription in the URL.

.LINK
    https://invardia.com/docs/si/scripts/Invoke-SIContainerUpdate/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Apply,
    [switch]$DetectOnly,
    [string]$ResourceGroupName,
    [string]$AcrName,
    [string]$SubscriptionId,
    [switch]$Save,
    # DATA-SI3-B004: the install's database (the settings are read there); not given = the updater job's own pointer
    [string]$SqlServer,
    [string]$SqlDatabase,
    # Roll also where the settings name an updater job as the owner of this install's rollout. No way to start it by hand.
    [switch]$Force,
    # 90 (was 30): a private install builds on its agent pool inside its network, slower than the shared builders -- seen live
    # 2026-11-05, the build of the release image was still going after 30 minutes and the update gave up ("Timeout")
    [int]$BuildTimeoutMinutes = 90,
    # #405: RING 1 (internal) -- the templates shipped with this tree installed DIRECTLY (Publish-SITemplates
    # -InstallCurrent): no pack number, no gate, no pack recorded as a release. The ring 1 deploy passes it.
    [switch]$InstallTemplatesDirect,
    # #756: the code is current -- only the sizes the customer's settings set (steps 7, 8, 8d); nothing built or rolled.
    # The updater passes it on a run with no new code to install.
    [switch]$SizingOnly,
    # SEC-LANE-1: an image-only release -- build + swap the engine jobs by digest, nothing else (the description above)
    [switch]$ImageOnly
)

#Requires -Version 5.1   # after the help and the param block: before the help, it hides the help from Get-Help
# only for the updater job that checked this package: by hand it says so and stops (an updater of any earlier release passes)
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-StartedBy.ps1'))
if (-not (Test-SIStartedBy -By updater)) { Get-SIStartedByHandText -What update | ForEach-Object { Write-Host $_ -ForegroundColor Yellow }; exit 1 }
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Invoke-SIContainerUpdate' -Quiet:($false)
$siMark = $null
if ($WhatIfPreference) { $Apply = [switch]$false; if ($Save) { $Save = [switch]$false; Write-Host '-WhatIf: the container hosting is not saved in the install''s database.' -ForegroundColor Yellow } }   # -WhatIf = detect + plan: nothing is built or rolled
try {

$ErrorActionPreference = 'Stop'
$solRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot '_shared/SI-ContainerUpdate.ps1')
# #350: a deep install path is built from a short copy (a Windows host cannot read paths over 260 characters everywhere)
. (Join-Path $PSScriptRoot '_shared/SI-BuildStage.ps1')
# #521: Azure over REST only -- the one sign-in, the one seam (SI-UpdateRest.ps1) and the registry's own build (SI-AcrBuild.ps1)
. (Join-Path $PSScriptRoot '_shared/SI-UpdateRest.ps1')
. (Join-Path $PSScriptRoot '_shared/SI-AcrBuild.ps1')
# #416: the fast roll -- two-layer builds, queued builds, the parallel job swap
. (Join-Path $PSScriptRoot '_shared/SI-FastRoll.ps1')
# live 2026-11-12: every database statement below runs under the background beat (Invoke-SIUpdateSqlBeat): while it runs, the
# updater's own lock row is beaten every 5 minutes on a connection of its own, with one log line each -- a long statement is
# never taken for a dead update (the pipeline runner's rule: no beat for 15 minutes = dead)
. (Join-Path $PSScriptRoot '_shared/SI-UpdateSqlBeat.ps1')
# #1406 (live 2026-11-26): THE RUN'S BEAT -- from here to the end the update's sign of life is written from a thread and a
# connection of its own every minute while the update works, so no pipeline flow tick (of this release or the one before it)
# ever reads a working update as dead. Outside the updater (no row registered) nothing starts.
if (Get-Command -Name Start-SIUpdateRunBeat -ErrorAction SilentlyContinue) { $null = Start-SIUpdateRunBeat }
# the summary views' statements (9f) are the one place with a time limit: 2 hours -- a beaten statement is never alive for ever
$script:SIUpdateSummaryTimeoutSeconds = 7200
# #911 (e): a step with no log line for 20 minutes says "still working: <step>" -- started here unless the updater runs one
$updWatchLib = Join-Path $PSScriptRoot '_shared/SI-UpdateWatch.ps1'
$script:SIUpdateWatchOwn = $false
if (Test-Path -LiteralPath $updWatchLib) {
    if (-not (Get-Command -Name Start-SIUpdateWatch -ErrorAction SilentlyContinue)) { . $updWatchLib }
    if (-not $global:SI_UpdateWatch) { try { $null = Start-SIUpdateWatch -QuietMinutes 20; $script:SIUpdateWatchOwn = $true } catch { } }
}

# #427: the stage and the first warning are left for the updater (caj-si-updater), which reports a failed update to
# Invardia with the step it stopped in (build / roll / restore) and its first error (the 400 "imageType" of 2026-10-06)
# #911 (d) / (e): every step beats the install's lock (when the updater holds it -- Invoke-SIUpdaterLockBeat, the updater's
# run gate), and every line tells the watch, so a long step says "still working" and is never mistaken for a hang
function Step([string]$m) { $global:SI_UpdateStage = $m; Write-Host "==> $m" -ForegroundColor Cyan
    if (Get-Command -Name Set-SIUpdateWatchLine -ErrorAction SilentlyContinue) { Set-SIUpdateWatchLine -Step $m }
    if ($global:SI_UpdateRunBeat) { Set-SIUpdateRunBeatProgress }
    if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What $m -Force }
}
function Info([string]$m) { Write-Host "    $m"; if ($global:SI_UpdateRunBeat) { Set-SIUpdateRunBeatProgress }; if (Get-Command -Name Set-SIUpdateWatchLine -ErrorAction SilentlyContinue) { Set-SIUpdateWatchLine } }
function Warn([string]$m) { if (-not "$global:SI_UpdateFirstWarn".Trim()) { $global:SI_UpdateFirstWarn = $m }; Write-Host "    $m" -ForegroundColor Yellow; if ($global:SI_UpdateRunBeat) { Set-SIUpdateRunBeatProgress }; if (Get-Command -Name Set-SIUpdateWatchLine -ErrorAction SilentlyContinue) { Set-SIUpdateWatchLine } }
# framework rule 11g: a build pool that could not be brought back to 0 agents (or was removed and not made again) is a failure
# line of its OWN (step 'build-pool') -- the updater reports it also when the update itself succeeded; it never changes the exit code
function Add-SIUpdateBuildPoolFailure([string]$Text) {
    if ($null -eq $global:SI_UpdateFailures) { $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object] }
    $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'build-pool'; Code = ''; Text = $Text })
}
# framework rule 11g: the build pool's scale up / down and the updater's tier step (setup\_shared\SI-AcrBuildPool.ps1)
$bpLib = Join-Path $PSScriptRoot '_shared/SI-AcrBuildPool.ps1'
if (Test-Path -LiteralPath $bpLib) { . $bpLib }

# A SIZE THE CUSTOMER SET, as the update reads it (owner 2026-10-18: support sets it per install through the product's settings
# path): the install database's value (cfg.Setting, solution scope -- the Settings page, setup\Set-SIProSetting.ps1). '' when
# none is set. DATA-SI3-B004 / B011: never a file, never the updater job's variable (-EnvName is accepted and not read). The
# database is read ONCE per update, every name below (and the job sizes SI_Bootstrap_Cpu_* / _Memory_* / _ReplicaTimeout_*)
# in one parameterised statement, signed in with this update's own token; a database that cannot be read HOLDS the update
# (step 1b: nothing built or rolled -- never fallback values).
$script:SIUpdateProSettings = $null
$script:SIUpdateProSettingsRaw = @{}
$script:SIUpdateProSettingNames = @('SI_Bootstrap_SqlServiceObjective', 'SI_Bootstrap_WebAppCpu', 'SI_Bootstrap_WebAppMemory', 'WebAppAlwaysOn', 'SI_Updater_WebAppAlwaysOn')
function ConvertFrom-SIUpdateSettingJson {
    <# PURE. A cfg.Setting ValueJson ('"S2"', '2.5', 'null') -> its text ('' for none); text that is not JSON is taken as it is. #>
    param([AllowNull()]$Json)
    if ($null -eq $Json -or $Json -is [DBNull]) { return '' }
    $raw = "$Json".Trim()
    if (-not $raw) { return '' }
    $v = $raw; try { $v = ConvertFrom-Json -InputObject $raw } catch { $v = $raw }
    if ($null -eq $v) { return '' }
    if ($v -is [double] -or $v -is [decimal] -or $v -is [single]) { return $v.ToString([Globalization.CultureInfo]::InvariantCulture) }
    "$v".Trim()
}
# the tests' one seam for the install's database (gated on Pester, the guard's class-E rule -- DATA-IN-SQL-1 2b): a table of the
# stored values (name -> its JSON value; '(edition)' = the recorded edition) instead of the database; -Save records into a list
function Get-SIUpdateTestSettings { if ((Get-Module -Name Pester) -and $global:SI_UpdateTestSettings -is [System.Collections.IDictionary]) { $global:SI_UpdateTestSettings } else { $null } }
function Get-SIUpdateSetting {
    param([Parameter(Mandatory)][string]$Name, [string]$EnvName)
    if ($null -eq $script:SIUpdateProSettings -and (Get-SIUpdateTestSettings)) {
        $script:SIUpdateProSettings = @{}
        $ts = Get-SIUpdateTestSettings
        foreach ($k in @($ts.Keys)) {
            if ([string]$k -eq '(edition)') { $script:SIUpdateRecordedEdition = ([string]$ts[$k]).Trim().ToLowerInvariant(); continue }
            $script:SIUpdateProSettingsRaw[[string]$k] = $ts[$k]
            $script:SIUpdateProSettings[[string]$k] = $(if ($null -eq $ts[$k]) { '' } elseif ($ts[$k] -is [double] -or $ts[$k] -is [decimal]) { $ts[$k].ToString([Globalization.CultureInfo]::InvariantCulture) } else { "$($ts[$k])".Trim() })
        }
    }
    if ($null -eq $script:SIUpdateProSettings) {
        $script:SIUpdateProSettings = @{}
        $proSrv = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_PRO_SQL_SERVER'))".Trim(); if (-not $proSrv -and $globals.ContainsKey('SI_ProSqlServer')) { $proSrv = "$($globals['SI_ProSqlServer'])".Trim() }
        $proDb = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_PRO_SQL_DATABASE'))".Trim(); if (-not $proDb -and $globals.ContainsKey('SI_ProSqlDatabase')) { $proDb = "$($globals['SI_ProSqlDatabase'])".Trim() }
        if ($proSrv -and $proDb -and (Get-Command -Name Get-SIAzureToken -ErrorAction SilentlyContinue)) {
            if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
            $cn = $null
            try {
                $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
                if (-not $tok) { throw 'no access token for the database' }
                $cn = New-Object System.Data.SqlClient.SqlConnection
                $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
                $cn.AccessToken = $tok
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 0
                $ps = @(); $i = 0
                foreach ($n in $script:SIUpdateProSettingNames) { $p = '@n{0}' -f $i; $null = $cmd.Parameters.AddWithValue($p, $n); $ps += $p; $i++ }
                $cmd.CommandText = "IF OBJECT_ID('cfg.Setting') IS NOT NULL SELECT Name, ValueJson FROM cfg.Setting WHERE Scope = N'solution' AND (Name IN ({0}) OR Name LIKE N'SI[_]Bootstrap[_]Cpu[_]%' OR Name LIKE N'SI[_]Bootstrap[_]Memory[_]%' OR Name LIKE N'SI[_]Bootstrap[_]ReplicaTimeout[_]%'); IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'Edition'; IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT JSON_VALUE(Value, N'`$.ledgerSqlServer') AS LedgerSqlServer, JSON_VALUE(Value, N'`$.ledgerDatabase') AS LedgerDatabase FROM cfg.InstallState WHERE Name = N'InstallNames' AND ISJSON(Value) = 1;" -f ($ps -join ', ')
                Invoke-SIUpdateSqlBeat -What 'the settings' -Action {
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) {
                        $nm = [string]$rd.GetValue(0); $raw = $rd.GetValue(1)
                        $script:SIUpdateProSettings[$nm] = ConvertFrom-SIUpdateSettingJson $raw
                        $pv = $null; if ($null -ne $raw -and $raw -isnot [DBNull]) { try { $pv = ConvertFrom-Json -InputObject ([string]$raw) } catch { $pv = [string]$raw } }
                        $script:SIUpdateProSettingsRaw[$nm] = $pv
                    }
                    # DATA-SI3-030: the install's recorded edition (cfg.InstallState 'Edition'), in the same statement
                    if ($rd.NextResult() -and $rd.Read() -and -not $rd.IsDBNull(0)) { $script:SIUpdateRecordedEdition = ([string]$rd.GetValue(0)).Trim().ToLowerInvariant() }
                    # DATA-SI3-B004 (review 3.1.112 B2): the identity ledger's server and database are the install's WIRING, kept in
                    # its record (cfg.InstallState 'InstallNames') -- never a setting; read in the same statement so step 7 sizes it
                    if ($rd.NextResult() -and $rd.Read()) {
                        # (the two names of the list above; the statement's columns are named without the SI_ prefix)
                        foreach ($wn in @($script:SIUpdateGlobalNames | Where-Object { $_ -like 'SI_Ledger*' })) {
                            $wi = $rd.GetOrdinal(([string]$wn).Substring(3))
                            if (-not $rd.IsDBNull($wi) -and "$($rd.GetValue($wi))".Trim() -and -not $script:SIUpdateProSettings.ContainsKey($wn)) { $script:SIUpdateProSettings[$wn] = "$($rd.GetValue($wi))".Trim(); $script:SIUpdateProSettingsRaw[$wn] = "$($rd.GetValue($wi))".Trim() }
                        }
                    }
                    } finally { $rd.Dispose() }
                }
            } catch { $script:SIUpdateSettingsError = ("its database {0}/{1} could not be read ({2})" -f $proSrv, $proDb, $_.Exception.Message) }
            finally { if ($cn) { $cn.Dispose() } }
        } elseif ($proSrv -and $proDb) { $script:SIUpdateSettingsError = 'no sign-in for the install''s database here' }
    }
    if ($script:SIUpdateProSettings.ContainsKey($Name) -and "$($script:SIUpdateProSettings[$Name])".Trim()) { return "$($script:SIUpdateProSettings[$Name])".Trim() }
    ''
}
$script:SIUpdateRecordedEdition = ''
$script:SIUpdateSettingsError = ''
function Get-SIUpdateRecordedEdition {
    <# DATA-SI3-030. The install's RECORDED edition ('pro' | 'community' | ''), read with the settings (never a tag, never a file). #>
    $null = Get-SIUpdateSetting -Name 'SI_Bootstrap_SqlServiceObjective'
    if ($script:SIUpdateRecordedEdition -in 'pro', 'community') { return $script:SIUpdateRecordedEdition }
    ''
}
function Get-SIUpdateSettingValue {
    <# The stored value as its JSON type (a bool stays a bool, a list a list); $null when not set or not read. DATA-SI3-B004. #>
    param([Parameter(Mandatory)][string]$Name)
    $null = Get-SIUpdateSetting -Name $Name
    if ($script:SIUpdateProSettingsRaw.ContainsKey($Name)) { return $script:SIUpdateProSettingsRaw[$Name] }
    $null
}
# ---- 1. DETECT --------------------------------------------------------------------------------
Step '1. DETECT'
# DATA-SI3-B004: the install's settings this update decides with -- read from the install's DATABASE after the sign-in (step 1b
# below), never from a file. $globals keeps the names the steps read; the database pointer comes first.
$globals = @{}
$script:SIUpdateGlobalNames = @('SI_Bootstrap_ResourceGroupName', 'SI_Bootstrap_AcrName', 'SI_Bootstrap_SubscriptionId', 'SI_WorkspaceResourceId', 'SI_Bootstrap_UpdaterJob',
                   # #507: the SQL databases this install uses, and a database size the customer set (step 7)
                   'SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_LedgerSqlServer', 'SI_LedgerDatabase', 'SI_Pro_DataSqlServer', 'SI_Pro_DataSqlDatabase',
                   'SI_Bootstrap_SqlServiceObjective',
                   # the web app's size the customer set (step 8d; owner 2026-10-18)
                   'SI_Bootstrap_WebAppCpu', 'SI_Bootstrap_WebAppMemory',
                   # #519: queue scaling switched off by the customer, its worker cap, and the account of the shard queues (step 9)
                   'SI_Bootstrap_UseKEDA', 'SI_Bootstrap_KedaMaxReplicas', 'SI_StorageAccount',
                   # #742: the Risk Analysis workers -- on unless the customer switched them off -- and their cap (step 9b)
                   'SI_Bootstrap_RaScaleOut', 'SI_Bootstrap_RaMaxWorkers',
                   # #685: the timer a job this update creates gets in schedules mode (step 9a)
                   'SI_Bootstrap_ScheduleVerification', 'SI_Bootstrap_ScheduleConfigBackup', 'SI_Bootstrap_Engines',
                   # #714: the mail job's timer in schedules mode (its own setting, else the customer's send time)
                   'SI_Bootstrap_ScheduleCloseLoopMail', 'Mail_CloseLoop_Daily_SendTimeUtc',
                   # #715: whether ServiceNow is used (the settings Bootstrap reads) and the ServiceNow vulnerability job's timer
                   'SI_VulnSync_Target', 'SI_VulnSync_ServiceNowTable', 'SI_Bootstrap_ServiceNowVulnerabilities', 'SI_Bootstrap_ServiceNowCmdb',
                   'SI_EnableServiceNowCmdb', 'SI_Cmdb_Run', 'SI_Bootstrap_ScheduleVulnerabilitiesServiceNow',
                   # #723: the status report's own timer -- set = the customer's, never moved to the 15-minute timer
                   'SI_Bootstrap_ScheduleHeartbeat',
                   # the display names at an existing install (step 12): the switch, and the engine application's client id
                   'SI_Update_RenameDisplayNames', 'SI_SPN_AppId',
                   # #852: the install's Key Vault -- the sign-in front's key (step 9g)
                   'SI_KeyVaultName',
                   # DATA-SI3-B011: the updater's switches this script decides with (never the job's environment)
                   'SI_Updater_KedaConvert', 'SI_Updater_IdentityCleanup', 'SI_Updater_WebAppAlwaysOn')
# the database pointer: the updater job's own (SI_UPDATER_PRO_SQL_SERVER / _DATABASE, class A -- it runs this script), else the
# parameters, else read over ARM after the sign-in (1b). A pointer found here is put where every step of this script reads it
# (the updater's own pointer names, for this process only -- put back at the end)
function Get-SIUpdatePointer { [pscustomobject]@{ Server = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_PRO_SQL_SERVER'))".Trim(); Database = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_PRO_SQL_DATABASE'))".Trim() } }
$script:SIUpdatePointerSet = $false
# the pointer this script set for itself (a person's run) is put back at the end (the updater's own is never touched)
function Clear-SIUpdatePointer { foreach ($n in 'SI_UPDATER_PRO_SQL_SERVER', 'SI_UPDATER_PRO_SQL_DATABASE') { [Environment]::SetEnvironmentVariable($n, $null) } }
function Set-SIUpdatePointer([string]$Server, [string]$Database) {
    [Environment]::SetEnvironmentVariable('SI_UPDATER_PRO_SQL_SERVER', $Server); [Environment]::SetEnvironmentVariable('SI_UPDATER_PRO_SQL_DATABASE', $Database)
    $script:SIUpdatePointerSet = $true
}
if (-not (Get-SIUpdatePointer).Server -and "$SqlServer".Trim() -and "$SqlDatabase".Trim()) { Set-SIUpdatePointer "$SqlServer".Trim() "$SqlDatabase".Trim() }
# THE NIGHTLY SCHEDULE (setup/_shared/SI-NightlySchedule.ps1): the database's part (cfg.Setting / cfg.JobFlow) -- DATA-SI3-B004:
# no folder files are read or written
$nightlyLib = Join-Path $PSScriptRoot '_shared/SI-NightlySchedule.ps1'
$script:SINightlyRegion = $null
if (Test-Path -LiteralPath $nightlyLib) { . $nightlyLib }
# #1344 the image check job caj-si-image-check (every 15 minutes, image-only releases only) -- kept present in 9c
$imageCheckLib = Join-Path $PSScriptRoot '_shared/SI-ImageCheckJob.ps1'
if (Test-Path -LiteralPath $imageCheckLib) { . $imageCheckLib }
# #830 the report-row copy's one-time step (9e)
$reportCopyLib = Join-Path $PSScriptRoot '_shared/SI-ReportCopyDefault.ps1'
if (Test-Path -LiteralPath $reportCopyLib) { . $reportCopyLib }
# #865 SI's own SQL close-loop target always on (9k)
$ownSqlConnectorLib = Join-Path $PSScriptRoot '_shared/SI-OwnSqlConnector.ps1'
if (Test-Path -LiteralPath $ownSqlConnectorLib) { . $ownSqlConnectorLib }
# #903 one ServiceNow data-out connector for both outputs (9m)
$snowDataOutLib = Join-Path $PSScriptRoot '_shared/SI-SnowDataOutConnector.ps1'
if (Test-Path -LiteralPath $snowDataOutLib) { . $snowDataOutLib }
# #912 the ServiceNow staging status table: an install that already sends keeps sending (9n)
$snowStagingStatusLib = Join-Path $PSScriptRoot '_shared/SI-SnowStagingStatus.ps1'
if (Test-Path -LiteralPath $snowStagingStatusLib) { . $snowStagingStatusLib }
# #914 one route into ServiceNow: the older push's settings are named once and left in place (9o)
$snowOneRouteLib = Join-Path $PSScriptRoot '_shared/SI-SnowOneRoute.ps1'
if (Test-Path -LiteralPath $snowOneRouteLib) { . $snowOneRouteLib }
# DATA-SI3-B004 THE SETTINGS MOVE (step 1d before the build, step 4c after the roll; container\updater\_shared\SI-UpdaterDataMove.ps1).
# THIS release's own libraries, loaded here in this order on purpose: the updater that runs this script may be an older release
# whose process already holds older functions of the same names (the settings writer before cfg.SettingSet) -- what is
# dot-sourced here is what this script calls.
$script:SIDataMoveOn = $false
# S3 (review 3.1.112): the release carries the move -- a library of it that does not load HOLDS the
# update at step 1d (si-upd-0829): never a build and a roll without the move and the database pointer
$script:SIDataMoveLoadError = ''
$dataMoveLib = Join-Path $solRoot 'container/updater/_shared/SI-UpdaterDataMove.ps1'
if (Test-Path -LiteralPath $dataMoveLib) {
    try {
        foreach ($dl in 'engine/pro-settings/SI-Settings.ps1', 'engine/pro-settings/SI-V1Parity.ps1', 'engine/pro-settings/SI-ProSettings.ps1',
                        'engine/_shared/SI-InstallRing.ps1', 'container/_shared/SI-ContainerConfig.ps1',
                        # review 3.1.112 B2: the install's wiring -- its record (SI-InstallNames)
                        'engine/_shared/SI-InstallNames.ps1') { . (Join-Path $solRoot $dl) }
        # the close-loop's connector row (a Pro part, PUB-6: named only through the ONE seam). The Community copy does not carry
        # it (the gate 3.1.112: loading it unconditionally held every Community update at step 1d). A Community install's jobs
        # DO carry SI_VulnSync_* (the guided install), but no close-loop ever ran there: without this part the move records
        # that and goes on (Invoke-SIDataMoveConnectorFill's guard; 3.1.114, the Community update proof)
        if (-not (Get-Command -Name Get-SIProPartPath -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine/_shared/SI-ProParts.ps1') }
        $dmConn = Get-SIProPartPath -Root $solRoot -Name 'cmdb.connector'
        if ($dmConn) { . $dmConn }
        . $dataMoveLib
        $script:SIDataMoveOn = $true
    } catch { $script:SIDataMoveLoadError = $_.Exception.Message; Warn ("the settings move could not be loaded ({0}) -- the update is held at step 1d" -f $_.Exception.Message) }
}
$script:SIDataMoveReads = $null
function Get-SIUpdateDataMoveStore {
    <# The install's database for the settings move: the update's one pointer (Get-SIUpdatePointer -- the updater job's
       SI_UPDATER_PRO_SQL_*, -SqlServer / -SqlDatabase, or the pointer its updater job names). $null = none. #>
    $ptr = Get-SIUpdatePointer; $srv = $ptr.Server
    $db = $ptr.Database
    if (-not $srv -or -not $db) { return $null }
    New-SIDataMoveStore -Server $srv -Database $db -Token { Get-SIAzureToken -Resource 'https://database.windows.net/' }
}
function Get-SIUpdateRgTagEdition {   # the settings move's RgTag seam (evidence only): the resource group's edition tag (a GET, not a Container Apps write)
        $g = Invoke-SIRestJson -Rest $rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $target.ResourceGroupName) -ApiVersion '2021-04-01') -AllowNotFound -What 'the resource group'
        if (-not $g -or -not $g.PSObject.Properties['tags'] -or -not $g.tags) { return '' }
        $tv = { param($n) $p = @($g.tags.PSObject.Properties | Where-Object { $_.Name -ieq $n }) | Select-Object -First 1; if ($p) { "$($p.Value)".Trim().ToLowerInvariant() } else { '' } }
        if ((& $tv 'product') -eq 'si' -or (& $tv 'purpose') -eq 'securityinsight') { return (& $tv 'edition') }
        '' }
function Get-SIUpdateDataMoveSeams {
    <# The settings move's Azure calls, through this update's one REST sign-in (api-version = the roll's own). #>
    # (no closures: each call runs where this script's $rest / $sub / $target and its functions are in reach)
    @{
        ListJobs = { @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName) }
        PatchJob = { param($Name, $Body) & $rest 'PATCH' (Get-SIArmUri -Path ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $sub, $target.ResourceGroupName, $Name) -ApiVersion $script:SIFastRollArmApi) $Body 'https://management.azure.com/' @{ 'Content-Type' = 'application/json' } }
        RgTag    = { Get-SIUpdateRgTagEdition }
        Log      = { param($m) Info $m }
    }
}
function Get-SIUpdateDataMoveDefaultPointer {
    [pscustomobject]@{
        Server   = (Get-SIUpdatePointer).Server
        Database = (Get-SIUpdatePointer).Database
        KeyVault = $(if ("$([Environment]::GetEnvironmentVariable('SI_UPDATER_KEY_VAULT'))".Trim()) { "$([Environment]::GetEnvironmentVariable('SI_UPDATER_KEY_VAULT'))".Trim() } elseif ($globals.ContainsKey('SI_KeyVaultName')) { "$($globals['SI_KeyVaultName'])".Trim() } else { '' })
    }
}
# 4c THE SETTINGS STRIP: the moved settings taken off every engine job that runs this release (or later) -- after the roll read
# back, and on a run with no new code (a strip that did not finish is finished then). Never fails the update.
function Invoke-SIUpdateDataMoveStrip {
    param([string[]]$JobNames)
    # EXPAND FIRST, CONTRACT LATER (Invardia ruling 2026-12-23): this release leaves SI_CFG_* and the moved job values on every
    # job (unread), so a rollback to 3.1.111 still finds them -- the strip is SWITCHED OFF here ($script:SIDataMoveStripOn in
    # container\updater\_shared\SI-UpdaterDataMove.ps1) and switched on by the later release, once every install runs 3.1.112+
    if (-not $script:SIDataMoveStripOn) { return }
    if (-not $script:SIDataMoveOn -or -not $rest -or $ImageOnly) { return }
    try {
        $st = Get-SIUpdateDataMoveStore
        if (-not $st) { return }
        if (-not $script:SIDataMoveReads) { $script:SIDataMoveReads = Get-SIDataMoveTreeReads -Root $solRoot }
        $seams = Get-SIUpdateDataMoveSeams
        if (-not @($JobNames).Count) { $JobNames = @(& $seams.ListJobs | Where-Object { @($_.properties.template.containers | Where-Object { [string]$_.image -match '/si-orchestrator[:@]' }).Count } | ForEach-Object { [string]$_.name }) }
        $rel = (Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw).Trim()
        $null = Invoke-SIDataMoveStrip -Seams $seams -Store $st -Root $solRoot -Release $rel -JobNames $JobNames -Reads $script:SIDataMoveReads -Apply:($Apply -and -not $DetectOnly) -MarkDone
    } catch { Warn ("settings move: the moved settings were not taken off the jobs ({0}) -- harmless; the next update tries again" -f $_.Exception.Message) }
}
# (3.1.115) THE SETTINGS THAT WAITED FOR THIS RELEASE: step 1d keeps a value the running release does not know in the move's record --
# written HERE, once every engine job read back on this release and the updater is 3.1.115 or later (an earlier one leaves them to the
# post-roll run); also in the size pass: an update stopped in between. Never fails the update: this release reads a waiting value
# from the record.
function Invoke-SIUpdateDataMoveLate {
    if (-not $script:SIDataMoveOn -or -not $rest -or $ImageOnly -or -not $Apply -or $DetectOnly) { return }
    try {
        $st = Get-SIUpdateDataMoveStore
        if (-not $st) { return }
        $null = Invoke-SIDataMoveLateRows -Seams (Get-SIUpdateDataMoveSeams) -Store $st -Catalog @(Get-SISettingsCatalog -SIRoot $solRoot) -Retired @(Get-SISettingsRetiredNames -SIRoot $solRoot) `
                    -Root $solRoot -Release (Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw).Trim() -Reads $script:SIDataMoveReads
    } catch { Warn ("settings move: the settings that waited for this release were not written now ({0}) -- the next run tries again" -f $_.Exception.Message) }
}
function Add-SIUpdateHeldSettings {
    <# The values that still wait (step 1d) are this run's settings too: the updater's own switches among them apply now. A value in
       the database wins. A record that cannot be read = $script:SIUpdateSettingsError (the caller holds the update). #>
    param([Parameter(Mandatory)]$Store)
    try {
        $byName = Get-SIWaitingSettingMap -Catalog @(Get-SISettingsCatalog -SIRoot $solRoot)
        foreach ($h in @(Get-SIDataMoveHeldRows -State (Read-SIDataMoveState -Store $Store -Strict))) {
            $n = [string]$h.n; $v = Get-SIDataMoveField $h 'v'
            if ([string]$h.s -ne 'solution' -or $null -eq $v -or $script:SIUpdateProSettingNames -notcontains $n -or $script:SIUpdateProSettingsRaw.ContainsKey($n)) { continue }
            if (Get-SIWaitingSettingProblem -Row $h -ByName $byName) { continue }   # (named in the log by the move itself)
            $script:SIUpdateProSettings[$n] = ConvertFrom-SIUpdateSettingJson $v
            $script:SIUpdateProSettingsRaw[$n] = (Get-SIDataMoveRowValue -Row (ConvertFrom-SIDataMoveHeldRow -Held $h)).Value
            if ($script:SIUpdateGlobalNames -contains $n) { $globals[$n] = Get-SIUpdateSettingValue -Name $n }
        }
    } catch { $script:SIUpdateSettingsError = $_.Exception.Message }
}
$target =Resolve-SIContainerUpdateTarget -ResourceGroupName $ResourceGroupName -AcrName $AcrName -SubscriptionId $SubscriptionId -Globals $globals
if (-not $target) {
    if ($Save) { throw '-Save needs the containers to save: pass -ResourceGroupName, -AcrName and -SubscriptionId.' }
    Info 'No container hosting given -- pass -ResourceGroupName, -AcrName and -SubscriptionId of the install (its settings are read from its database).'
    exit 0
}
$sub = $target.SubscriptionId
Info ("resource group {0}, registry {1}" -f $target.ResourceGroupName, $target.AcrName)

# #521: THE ONE SIGN-IN of this update -- SecurityInsight's own REST token client, no az, no module. The updater job's
# identity (SI_UPDATER_*: managed identity or certificate), else the run's own sign-in from the config. A sign-in the
# updater already made in this process is kept.
$rest = $null; $signInError = ''
try { $who = Connect-SIUpdateRest -SubscriptionId $sub; $rest = New-SIUpdateRestSeam; Info ("signed in to Azure over REST as {0}" -f $who) }
catch { $signInError = $_.Exception.Message }

# ---- 1b. THE INSTALL'S SETTINGS, FROM ITS DATABASE (DATA-SI3-B004) ----------------------------------------------------
# no pointer yet: the install's updater job names it (read over ARM, as this sign-in); then every name above is read in ONE
# statement (Get-SIUpdateSetting) -- a pointer not known or a database that cannot be read HOLDS the update (below)
if (-not (Get-SIUpdatePointer).Server -and $rest -and -not (Get-SIUpdateTestSettings)) {
    # (a pointer that cannot be read is one line; the hold below then stops the update)
    try {
        . (Join-Path $PSScriptRoot '_shared/SI-SetupInstallTarget.ps1')
        $ptr = Resolve-SISetupInstall -SubscriptionId $sub -ResourceGroupName $target.ResourceGroupName -Script 'Invoke-SIContainerUpdate' `
                    -Arm { param([string]$Path) Invoke-SIRestJson -Rest $rest -Method GET -Uri ('https://management.azure.com{0}{1}' -f $Path, $(if ($Path -match '[?&]api-version=') { '' } else { '?api-version=2024-03-01' })) -AllowNotFound }
        if ($ptr.Ok) { Set-SIUpdatePointer $ptr.Server $ptr.Database; Info ("the install's database: {0}/{1} (named by its updater job)" -f $ptr.Server, $ptr.Database) }
        else { Warn $ptr.Line }
    } catch { Warn ("the install's database could not be found ({0})" -f $_.Exception.Message) }
}
$script:SIUpdateProSettingNames = @(@($script:SIUpdateProSettingNames) + @($script:SIUpdateGlobalNames) | Select-Object -Unique)
function Read-SIUpdateGlobals {
    <# The names the steps decide with, from the install's database into $globals (step 1b) -- and AGAIN after step 1d (S4, review
       3.1.112, DATA-SI3-B011): the values the settings move just imported (the updater's own switches among them: the identity
       clean-up, the queue conversion, the SQL size, ...) apply in the SAME run, never only from the next update on. #>
    param([switch]$Again)
    if ($Again) { $script:SIUpdateProSettings = $null; $script:SIUpdateProSettingsRaw = @{}; $script:SIUpdateRecordedEdition = ''; $script:SIUpdateSettingsError = '' }
    foreach ($n in @($script:SIUpdateGlobalNames)) { $v = Get-SIUpdateSettingValue -Name $n; if ($null -ne $v) { $globals[$n] = $v } }
    foreach ($n in @($script:SIUpdateProSettingsRaw.Keys)) { if ($n -match '^SI_Bootstrap_(Cpu|Memory|ReplicaTimeout)_' -and $null -ne $script:SIUpdateProSettingsRaw[$n]) { $globals[$n] = $script:SIUpdateProSettingsRaw[$n] } }
}
if ((Get-SIUpdatePointer).Server -or (Get-SIUpdateTestSettings)) { Read-SIUpdateGlobals }
# (3.1.115) ... and the values that still wait in the settings move's record: they are this install's settings
if ($script:SIDataMoveOn -and $rest -and (Get-SIUpdatePointer).Server -and -not (Get-SIUpdateTestSettings) -and -not $script:SIUpdateSettingsError) {
    try { $waitStore = Get-SIUpdateDataMoveStore; if ($waitStore) { Add-SIUpdateHeldSettings -Store $waitStore } } catch { $script:SIUpdateSettingsError = $_.Exception.Message }
}
# DATA-SI3-B011 / B004: THE INSTALL'S DATABASE DECIDES EVERY SETTING THIS UPDATE ACTS ON. A database pointer that is not known,
# or a database that cannot be read, HOLDS the update -- nothing built, nothing rolled, the install keeps the version it runs
# (exit 1 with one line, the failure on the run report), as the settings move's own hold does. Never an update on fallback
# values. (A sign-in that failed is said by its own step below.)
if ($rest) {
    $dbWhy = ''
    if (Get-SIUpdateTestSettings) { $dbWhy = '' }
    elseif (-not (Get-SIUpdatePointer).Server) { $dbWhy = 'the install''s database is not known (the updater job names no SI_UPDATER_PRO_SQL_SERVER / _DATABASE, and -SqlServer / -SqlDatabase were not given)' }
    else { $null = Get-SIUpdateSetting -Name 'SI_Bootstrap_SqlServiceObjective'; $dbWhy = "$script:SIUpdateSettingsError" }
    if ($dbWhy) {
        $holdLine = ('the update is held: {0} -- nothing was built or changed; the install keeps the version it runs, and the next update tries again' -f $dbWhy)
        Warn $holdLine
        if ($null -eq $global:SI_UpdateFailures) { $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object] }
        # si-upd-0829: the settings move's own code for "the database or the jobs could not be read" -- the same hold
        $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'roll'; Code = 'si-upd-0829'; Text = $holdLine })
        exit 1
    }
}
function Stop-SIUpdateDataMoveHold {
    <# S3 (review 3.1.112): the update is HELD -- nothing built or rolled; the failure report carries -Code / -Text. #>
    param([string]$Code, [string]$Text)
    $global:SI_UpdateFirstWarn = $Text
    Write-Host ("    {0}" -f $Text) -ForegroundColor Yellow
    if ($null -eq $global:SI_UpdateFailures) { $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object] }
    $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'roll'; Code = $Code; Text = $Text })
    exit 1
}
# 3.1.116 (review SF1): THE REGISTRY, BEFORE ANYTHING CHANGES. From this release on the updater builds and pulls only from the
# registry the install record names (topology key 'acr'), and only when it is in the install's own resource group
# (Start-SIUpdater.ps1 Get-SIUpdaterRegistry). An update that went on without that would build and roll -- and then EVERY later
# update would stop with si-upd-0831. So it is asked here, by the same rule, for the updater's run and for a person's.
$script:SIUpdateRegistryFill = ''   # the registry name the install record is given before the build (Set-SIUpdateRecordedRegistry); '' = none
$script:SIUpdateRegistryOld = ''    # ... and the one it names now, which was not found (3.1.121); '' = it names none
function Get-SIUpdateRecordStore {
    <# The database that holds the install record; $null = none configured. #>
    $ts = Get-SIUpdateTestSettings
    if ($ts) { $ts['(installstore)'] } else { Get-SIUpdateDataMoveStore }   # (tests, gated on Pester: a store of their own)
}
function Sync-SIUpdateInstallRecord {
    <# 3.1.121: the process holds the install record as the updater read it at its start (the FIRST update that records the install's
       place: without it). Read again after step 1d and after the registry was filled, so every later step of THIS run finds the build
       pool, the workspace ... that were just recorded. '' = done (or no database); else why the update is held. #>
    try {
        $st = Get-SIUpdateRecordStore; if (-not $st) { return '' }
        $rec = Get-SIDataMoveInstallRecord -Store $st
        if ($null -ne $rec) { $global:SI_InstallNames = $rec }
        ''
    } catch { 'the update is held: the install record could not be read again after the settings move ({0}); nothing was built or rolled -- the next nightly update tries again' -f $_.Exception.Message }
}
function Set-SIUpdateRecordedRegistry {
    <# The install record names no registry and Get-SIUpdateRegistryHold proved this run's own one: written with the settings move's
       one-key merge and READ BACK. Called once nothing before the build can hold any more. '' = done; else why the update is held. #>
    param([Parameter(Mandatory)][string]$Name)
    try {
        $st = Get-SIUpdateRecordStore
        $have = Get-SIDataMoveRecordProp -Record (Get-SIDataMoveInstallRecord -Store $st) -Key 'acr'
        $old = [string]$have
        if (-not $have -or ("$script:SIUpdateRegistryOld" -and $have -ieq $script:SIUpdateRegistryOld)) {
            $null = & $st.Invoke (Get-SIDataMoveRecordMergeSql) ([ordered]@{ Key = '$.acr'; KeyValue = $Name; By = 'update' }) 'nonquery'
            $have = Get-SIDataMoveRecordProp -Record (Get-SIDataMoveInstallRecord -Store $st) -Key 'acr'
        }
        if ($have -ine $Name) { throw ("the install record reads back '{0}'" -f $have) }
        Info ("the install record names the container registry now: {0} ({1}; this install's jobs run their images from it)" -f $have, $(if ($old) { 'it named {0}, which was not found or cannot be read' -f $old } else { 'it named none' }))
        ''
    } catch { 'the update is held: the container registry could not be recorded in the install record ({0}); nothing was built or rolled -- the next nightly update tries again' -f $_.Exception.Message }
}
function Get-SIUpdateRegistryHold {
    <#
        $null = go on; else why this update is held: @{ Code; Text; Place ($true = case 1) }. Reads only.
          1. the registry given is not in the install's own resource group (every run) -- 3.1.121: nor anywhere else in the
             subscription with exactly the address every job pulls its image from
          2. an install with an updater job (a job on the si-updater image): the registry name that updater will read -- the record's,
             or what step 1d imports from the jobs -- is no registry name, is no registry of that group, or the jobs disagree about
             it. -PlaceOnly leaves this part out (-Save alone, an image-only update). -AfterMove: step 1d is over.
             A record that names NONE is no hold when this run's own registry is proven: found in the install's own group (1.), a
             valid name, no job names another, and every SecurityInsight job runs its image from it. Then $script:SIUpdateRegistryFill
             = its name, and the record gets it right before the build (Set-SIUpdateRecordedRegistry) -- never in a held update.
        What cannot be read here (the registry, the job list) is no answer: the step that needs it says so and stops.
    #>
    param([switch]$PlaceOnly, [switch]$AfterMove)
    $script:SIUpdateRegistryFill = ''; $script:SIUpdateRegistryOld = ''
    # 3.1.122: the first call proves the registry anew and keeps it for every step of the update (Set-SIInstallRegistry); the one after
    # the settings move asks Azure for that same one once more (never the answer read before the move) and never forgets it
    if ($AfterMove) { $script:SIAcrRegistryCache = @{} } else { Set-SIInstallRegistry }
    $rg = $target.ResourceGroupName
    $hostsOf = { param($Jobs) @($Jobs | ForEach-Object { $_.properties.template.containers } | ForEach-Object { if ([string]$_.image -match '^([^/]+)/si-[a-z0-9-]+[:@]') { $Matches[1] } } | Select-Object -Unique) }
    $held = { param($code, $why, [bool]$place) [pscustomobject]@{ Code = $code; Place = $place; Text = ('the update is held: {0} -- nothing was built or rolled; the install keeps the version it runs. SecurityInsight support puts it right; nothing is needed from you' -f $why) } }
    try { $own = Get-SIAcrRegistry -Rest $rest -SubscriptionId $sub -AcrName $target.AcrName -ResourceGroup $rg -AllowNotFound } catch { return $null }
    # (3.1.121: the held text goes on the report -- the names are said here, in the update log only)
    if (-not $own) {
        # 3.1.121: elsewhere in the subscription, when every job pulls from exactly that address
        $jobs0 = @()
        try { $jobs0 = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $rg); $hosts0 = @(& $hostsOf $jobs0) }
        catch { Info ("registry: the jobs could not be read ({0})" -f $_.Exception.Message); return (& $held 'si-upd-0831' 'the container registry this update uses is not in the install''s own resource group, and the jobs that would name it could not be read' $true) }
        if ($hosts0.Count -gt 1) { Info ("registry: the jobs run their images from {0}" -f ($hosts0 -join ', ')); return (& $held 'si-upd-0831' 'the container registry this update uses is not in the install''s own resource group, and the jobs pull their images from more than one' $true) }
        # 3.1.124 (#1842): the updater's own job must be one of them, as in the updater's check (Get-SIUpdaterRegistry)
        # (an install without an updater job is updated by hand: nothing to compare)
        if ($hosts0.Count -eq 1 -and @($jobs0 | Where-Object { [string]$_.name -match '-updater$' }).Count -and -not @($jobs0 | ForEach-Object { $_.properties.template.containers } | Where-Object { [string]$_.image -match '/si-updater[:@]' }).Count) {
            Info 'registry: the updater job''s own image does not name a registry'
            return (& $held 'si-upd-0831' 'the container registry this update uses is not in the install''s own resource group, and the updater job''s own image does not name a registry' $true)
        }
        if ($hosts0.Count -eq 1) {
            try {
                $else0 = Find-SIAcrRegistryByServer -Rest $rest -SubscriptionId $sub -AcrName $target.AcrName -LoginServer ([string]$hosts0[0])
                if ($else0) { Set-SIInstallRegistry -SubscriptionId $sub -InstallGroup $rg -Registry $else0; $own = Get-SIAcrRegistry -Rest $rest -SubscriptionId $sub -AcrName $target.AcrName -ResourceGroup $rg -AllowNotFound }
            }
            catch { Info ("registry: {0}" -f $_.Exception.Message); return (& $held 'si-upd-0831' 'the container registry this update uses is not in the install''s own resource group, and the registries of the subscription could not be read' $true) }
            if ($own) { Info ("registry: '{0}' is in the resource group '{1}'; every job of this install pulls its image from it" -f $own.Name, $own.ResourceGroup) }
        }
    }
    if (-not $own) { Info ("registry: '{0}' is not in the resource group '{1}'" -f $target.AcrName, $rg); return (& $held 'si-upd-0831' 'the container registry this update uses is not in the install''s own resource group' $true) }
    Set-SIInstallRegistry -SubscriptionId $sub -InstallGroup $rg -Registry $own
    if ($PlaceOnly -or -not $script:SIDataMoveOn) { return $null }
    try { $jl = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $rg) } catch { return $null }
    # no updater job here: nothing reads the record's registry (setup records it when it creates the job)
    if (-not @($jl | Where-Object { @($_.properties.template.containers | Where-Object { [string]$_.image -match '/si-updater[:@]' }).Count }).Count) { return $null }
    $recStore = $null; $rec = $null
    try { $recStore = Get-SIUpdateRecordStore; if ($recStore) { $rec = Get-SIDataMoveInstallRecord -Store $recStore } }
    catch { return [pscustomobject]@{ Code = 'si-upd-0829'; Place = $false; Text = ('the update is held: the install record could not be read ({0}); nothing was built or rolled -- the next nightly update tries again' -f $_.Exception.Message) } }
    if (-not $recStore) { return (& $held 'si-upd-0831' 'no database is configured that names the install''s container registry') }
    $name = Get-SIDataMoveRecordProp -Record $rec -Key 'acr'
    if (-not $name) {
        # what the jobs name (step 1d imports one valid name while the move is open)
        $carried = Get-SIDataMoveTopologyValues -Jobs $jl
        $all = @(if ($carried.Contains('acr')) { $carried['acr'] }); $v = @($all | Where-Object { Test-SIInstallTopologyValue -Key acr -Value $_ })
        if ($v.Count -gt 1) { return (& $held 'si-upd-0831' 'the install record names no container registry and the jobs name different ones') }
        if ($all.Count -and -not $v.Count) { return (& $held 'si-upd-0831' 'the install record names no container registry and the one the jobs name is not a registry name') }
        if ($v.Count -and [string]$v[0] -ine $target.AcrName) { Info ("registry: the jobs name '{0}', this update uses '{1}'" -f $v[0], $target.AcrName); return (& $held 'si-upd-0831' 'the install record names no container registry and the jobs name another one than this update uses') }
        if ($v.Count -and -not $AfterMove -and -not (Get-SIDataMoveRecordProp -Record $rec -Key 'topologyMovedRelease')) { return $null }   # step 1d imports it
        # nothing to import: this run's own registry, when the running jobs prove it
        $hosts = @(& $hostsOf $jl)
        if (@($hosts | Where-Object { $_ -ine $own.LoginServer }).Count) { return (& $held 'si-upd-0831' 'the install record names no container registry and the jobs run their images from another one than this update uses') }
        if (-not (Test-SIInstallTopologyValue -Key acr -Value $own.Name)) { return (& $held 'si-upd-0831' 'the install record names no container registry and the one this update uses is not a registry name') }
        $script:SIUpdateRegistryFill = [string]$own.Name
        return $null
    }
    if (-not (Test-SIInstallTopologyValue -Key acr -Value $name)) { return (& $held 'si-upd-0831' 'the container registry the install record names is not a registry name') }
    if ($name -ine $target.AcrName) {
        try { $named = Get-SIAcrRegistry -Rest $rest -SubscriptionId $sub -AcrName $name -ResourceGroup $rg -AllowNotFound } catch { return $null }
        if (-not $named) {
            # 3.1.121: nowhere in the subscription either, and every job pulls from this run's own registry: the record gets that one
            $else = $true; try { $else = [bool](Get-SIAcrRegistry -Rest $rest -SubscriptionId $sub -AcrName $name -AllowNotFound) } catch { $else = $true }
            $hosts = @(& $hostsOf $jl)
            if (-not $else -and $hosts.Count -eq 1 -and $hosts[0] -ieq $own.LoginServer -and (Test-SIInstallTopologyValue -Key acr -Value $own.Name)) {
                $script:SIUpdateRegistryFill = [string]$own.Name; $script:SIUpdateRegistryOld = $name; return $null
            }
        }
        if (-not $named) { Info ("registry: the install record names '{0}', not in the resource group '{1}'" -f $name, $rg); return (& $held 'si-upd-0831' 'the container registry the install record names is not in the install''s own resource group') }
    }
    $null
}
# NEVER BESIDE THE AUTOMATIC UPDATE (3.1.132): an update that a PERSON starts, before its first change -- the updater runs now =
# waited for, then refused in words; else its mark goes on the updater job and the updater waits for its next run. The updater
# starts this same script itself (an older image too): it never waits for itself. The finally at the end takes the mark away.
if ($rest -and $Apply -and -not $DetectOnly -and ($SizingOnly -or $Force -or -not (Get-SIUpdaterManagedJob -Globals $globals))) {
    # the updater has it loaded already, and its own copy of the release doesn't hold this folder
    if (-not (Get-Command -Name Test-SIDeployMarkInUpdater -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($solRoot, 'container', 'updater', '_shared', 'SI-UpdateChannel.ps1')) }
    if (-not (Test-SIDeployMarkInUpdater)) {
        $markRest = $rest
        $siMark = Enter-SIDeployMark -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Who update -UpdaterJob ([string](Get-SIUpdaterManagedJob -Globals $globals)) -Say { param($t) Info $t } `
            -Arm { param($Method, $Path, $Body) Invoke-SIRestJson -Rest $markRest -Method $Method -Uri $(if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }) -Body $Body -AllowNotFound:($Method -eq 'GET') }
        if (-not $siMark.Ok) { Warn $siMark.Why; exit 1 }
    }
}
# (not on -SizingOnly and not where the updater job owns the roll and this run ends without one: neither builds nor rolls)
if ($rest -and -not $SizingOnly -and ($Save -or $Force -or -not (Get-SIUpdaterManagedJob -Globals $globals))) {
    $regRolls = [bool]($Apply -and -not $DetectOnly)
    $regHold = Get-SIUpdateRegistryHold -PlaceOnly:($ImageOnly -or ($Save -and -not $regRolls))
    if ($regHold -and ($regRolls -or $Save)) { Stop-SIUpdateDataMoveHold -Code $regHold.Code -Text $regHold.Text }
    if ($regHold) {
        Info ("the plan only -- on -Apply {0}" -f $regHold.Text)
        if ($regHold.Place) { exit 0 }   # without its registry there is nothing more to plan
    }
}
if ($Save -and (Get-Module -Name Pester) -and $global:SI_UpdateTestSaved -is [System.Collections.IList]) {
    # (tests, gated on Pester: what would be saved in the install's database)
    $null = $global:SI_UpdateTestSaved.Add([pscustomobject]@{ SubscriptionId = $sub; ResourceGroupName = $target.ResourceGroupName; AcrName = $target.AcrName })
    Info "saved in the install's database (test) -- every later run finds these containers."
} elseif ($Save) {
    $sp = Get-SIUpdatePointer
    if (-not $sp.Server) { throw ('-Save: the install''s database is not known -- give -SqlServer and -SqlDatabase') }
    . (Join-Path $PSScriptRoot '_shared/SI-SetupInstallTarget.ps1')
    $saved = Save-SIContainerHostingSql -Store (New-SISetupSqlStore -Server $sp.Server -Database $sp.Database -Token { [string](Get-SIAzureToken -Resource 'https://database.windows.net/') }) `
                -By 'setup: Invoke-SIContainerUpdate -Save' -SubscriptionId $sub -ResourceGroupName $target.ResourceGroupName -AcrName $target.AcrName
    Info ("saved in the install's database ({0}) -- every later run finds these containers." -f $(if ($saved.Changed) { 'written' } else { 'already there' }))
}
# the install's Azure region (its Container Apps environment, else its resource group) -> the nightly schedule's time zone
# (#756 -SizingOnly: no config file is written, so neither the region nor the folder's schedule is read)
if ($rest -and -not $SizingOnly -and (Get-Command -Name Get-SINightlyInstallRegion -ErrorAction SilentlyContinue)) {
    $script:SINightlyRegion = Get-SINightlyRegionZone (Get-SINightlyInstallRegion -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
}

# #1516: THE RESOURCE PROVIDERS, before any create of this update -- the install's one list (engine\_shared\SI-AzRest.ps1
# Get-SIResourceProviderList; Pro adds Azure SQL, a private install Microsoft.Network), each not Registered registered and waited
# for (about 4 minutes at most). A private install's network may be in another subscription: Microsoft.Network is checked there too, and
# read (never registered) in the subscriptions of its central DNS zones and of its hub (INSTALL-PROVIDERS-1 point 4).
# Never fails the update: one still registering is said, and the create that needs it registers and retries once itself.
if ($rest -and $Apply -and -not $DetectOnly -and -not $SizingOnly -and (Get-Command -Name Invoke-SIResourceProviderEnsure -ErrorAction SilentlyContinue)) {
    try {
        $rpPro = [bool]((Get-Variable -Name SI_ProSqlServer -Scope Global -ValueOnly -ErrorAction Ignore) -or (Get-Variable -Name SI_Pro_DataSqlServer -Scope Global -ValueOnly -ErrorAction Ignore))
        $rpSub = $sub; $rpPrivate = $false; $rpOther = @(); $rpNet = $null
        $rpArm = { param([string]$Method, [string]$Path, $Body) Invoke-SIRestJson -Rest $rest -Method $Method -Uri $(if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }) -Body $Body -AllowNotFound }
        try {
            $rpLib = Join-Path $PSScriptRoot '_shared/SI-PrivateNetwork.ps1'
            if (-not (Get-Command -Name Get-SIInstalledNetworkSubscriptions -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $rpLib)) { . $rpLib }
            $rpState = Get-SIInstallPrivateState -Arm $rpArm -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $target.ResourceGroupName)
            $rpPrivate = [bool]$rpState.Private
            if ($rpPrivate) {
                $rpNet = Get-SIInstalledNetworkSubscriptions -Arm $rpArm -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $target.ResourceGroupName) -VnetId ([string]$rpState.VnetId) -SubscriptionId $sub
                $rpOther = @($rpNet.Network)
            }
        } catch { Info ("whether this installation has its own network could not be read before the resource providers were checked ({0})" -f $_.Exception.Message) }
        $rpGet = { param($Ns) $p = Invoke-SIRestJson -Rest $rest -Method GET -Uri ('https://management.azure.com/subscriptions/{0}/providers/{1}?api-version=2021-04-01' -f $rpSub, $Ns) -AllowNotFound; if ($p) { [string]$p.registrationState } else { '' } }
        $rpReg = { param($Ns) $null = Invoke-SIRestJson -Rest $rest -Method POST -Uri ('https://management.azure.com/subscriptions/{0}/providers/{1}/register?api-version=2021-04-01' -f $rpSub, $Ns) -Body '{}' -Headers @{ 'Content-Type' = 'application/json' } }
        $rp = Invoke-SIResourceProviderEnsure -Namespace @(Get-SIResourceProviderList -Pro:$rpPro -Private:$rpPrivate) -Get $rpGet -Register $rpReg
        foreach ($l in @($rp.Lines)) { if (@($rp.Pending).Count -or @($rp.Failed).Count) { Warn $l } else { Info $l } }
        foreach ($rpSub in $rpOther) {
            # another subscription the update may not read: said, nothing to do there -- a create that needs it says so
            $rpSt = Get-SINetworkProviderLine -SubscriptionId $rpSub -Place 'the network of this installation' -Get { param($s) & $rpGet 'Microsoft.Network' }
            if (-not $rpSt.Warn) { Info $rpSt.Text; continue }
            $rp = Invoke-SIResourceProviderEnsure -Namespace @('Microsoft.Network') -Get $rpGet -Register $rpReg
            foreach ($l in @($rp.Lines)) { $l2 = 'subscription {0}: {1}' -f $rpSub, $l; if (@($rp.Pending).Count -or @($rp.Failed).Count) { Warn $l2 } else { Info $l2 } }
        }
        if ($rpNet) {
            foreach ($l in @($rpNet.Lines)) { Info $l }
            foreach ($rpAt in @(@($rpNet.Zones | ForEach-Object { @{ Id = $_; Place = 'a DNS zone of its private endpoints' } }) + @($rpNet.Hub | ForEach-Object { @{ Id = $_; Place = 'a network it is peered with, such as the hub' } }))) {
                $rpSub = [string]$rpAt.Id
                $rpLine = Get-SINetworkProviderLine -SubscriptionId $rpSub -Place $rpAt.Place -Get { param($s) & $rpGet 'Microsoft.Network' }
                if ($rpLine.Warn) { Warn $rpLine.Text } else { Info $rpLine.Text }
            }
        }
    } catch { Warn ("the resource providers could not be checked ({0}) -- a create that needs one registers it itself" -f $_.Exception.Message) }
}

# DATA-SI3-B004/B007: no customisation files are copied to the storage account any more -- every job reads its settings
# and the customer's own items from the settings database.
# Pro: once Upgrade-SIToPro.ps1 has installed the updater job, the JOB rolls these containers -- to what this
# customer's ring approves. A roll from here would put them on whatever this folder holds instead.
# #250: the default templates (template pack 1.0), installed or kept current once the jobs run this tree -- in a PERSON's run (its
# database pointer was given or found by this script). The updater job brings its own pointer and publishes the templates itself
# after its roll (Start-SIUpdater.ps1), so they are never published twice. (3.1.116: the condition read a variable an earlier
# change had removed -- the step never ran.)
$proTemplates = $script:SIUpdatePointerSet -and -not $ImageOnly -and (Test-Path -LiteralPath (Join-Path $solRoot 'setup/Publish-SITemplates.ps1'))
function Install-SIUpdateDefaultTemplates {
    if (-not $proTemplates) { return 0 }
    if (-not $Apply -or $DetectOnly) { Info 'the default templates (template pack 1.0) are installed or kept current on -Apply.'; return 0 }
    Step '6. TEMPLATES'
    try {
        $tplStore = Get-SIUpdateDataMoveStore   # the install's database, as this run's sign-in
        if (-not $tplStore) { throw 'the install''s database is not known' }
        if ($InstallTemplatesDirect) {
            # #405: ring 1 -- every template of this tree, directly (no pack, no gate)
            $r = & (Join-Path $solRoot 'setup/Publish-SITemplates.ps1') -InstallCurrent -PassThru -InstallPath $solRoot -Store $tplStore | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
        } else {
        $r = & (Join-Path $solRoot 'setup/Publish-SITemplates.ps1') -InstallDefault -PassThru -InstallPath $solRoot -Store $tplStore | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
        }
        if ($r -and $r.Mode -eq 'blocked') { Info ("default templates: waiting for a review on the Template releases page -- {0}" -f $r.Reason) }
        else { Info ("default templates: {0}" -f $(if ($r) { $r.Reason } else { 'done' })) }
    } catch {
        Warn ("The default templates were not installed: {0} -- the jobs run on; the next setup or update run tries again." -f $_.Exception.Message)
    }
    0
}
# #507: THE SQL DATABASE SIZE (setup/_shared/SI-SqlTier.ps1) -- every update raises a Basic (or smaller-than-the-rule)
# SI database to its size (#509: the Pro database S3, the identity ledger S1), by one online ARM PATCH of its sku. Without a
# size the customer set it never lowers, and never touches a database above S3, on Premium, on vCore or in an elastic pool.
# A size the customer set (SI_Bootstrap_SqlServiceObjective: the Pro database's setting, then the config, then the updater
# job's SI_UPDATER_SQL_SERVICE_OBJECTIVE) applies in BOTH directions (owner 2026-10-18: S2 on an S3 database lowers it),
# never below S1. One line per database in this log; the updater records the summary (cfg.InstallState 'SqlTier'). Never
# fails the update.
function Invoke-SIUpdateSqlTier {
    $lib = Join-Path $PSScriptRoot '_shared/SI-SqlTier.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        Step '7. SQL DATABASE SIZE'
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        # the tenant's size: Graph $count as this identity; else the collection jobs setup sized for it; else S1
        $sqlCounts = Get-SISqlTierTenantCounts -Rest $rest -SubscriptionId $sub
        $objects = Get-SISqlTierObjectCount -Counts $sqlCounts
        $sizeFrom = 'the directory'
        if ($null -eq $objects) { $objects = Get-SISqlTierObjectsFromJobs -Jobs @($script:SISqlTierJobs); $sizeFrom = 'the collection jobs'' size' }
        Info ("tenant size: {0}" -f $(if ($null -ne $objects) { '{0:N0}+ directory objects (from {1})' -f $objects, $sizeFrom } else { 'not readable by this identity (no directory read, no sized collection job)' }))
        $override = Get-SIUpdateSetting -Name 'SI_Bootstrap_SqlServiceObjective'
        $servers = @((& $envOr 'SI_UPDATER_PRO_SQL_SERVER'), (& $gv 'SI_ProSqlServer'), (& $gv 'SI_LedgerSqlServer'), (& $gv 'SI_Pro_DataSqlServer')) | Where-Object { $_ }
        $dbs = @((& $envOr 'SI_UPDATER_PRO_SQL_DATABASE'), (& $gv 'SI_ProSqlDatabase'), (& $gv 'SI_Pro_DataSqlDatabase')) | Where-Object { $_ }
        # the identity ledger: S1 at any tenant size (identifiers only; the record writes are in the Pro database)
        $ledger = @((& $gv 'SI_LedgerDatabase')) | Where-Object { $_ }
        # only a Pro install's database below its minimum is raised (to the minimum); a Community one never (owner 2026-11-30)
        # DATA-SI3-030: the RECORDED edition (cfg.InstallState 'Edition'), never a resource group tag
        $sqlEdition = Resolve-SISqlTierEdition -Recorded (Get-SIUpdateRecordedEdition)
        Info ('SQL database size: the edition is {0}' -f $(if ($sqlEdition) { $sqlEdition } else { 'not known (treated as Community: no tier is raised)' }))
        $up = Invoke-SISqlTierUpgrade -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -ServerFqdns @($servers) -DatabaseNames @($dbs) -LedgerDatabaseNames @($ledger) `
                -Objects $objects -Override $override -Band (Get-SISizingTenantBand -Counts $sqlCounts) -Edition $sqlEdition -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($up.Lines)) { if ($l -match 'NOT raised|NOT lowered|may not change|refused this identity|was not found') { Warn $l } else { Info $l } }
        $global:SI_UpdateSqlTier = Get-SISqlTierSummaryLine -Upgrade $up
    } catch { Warn ("SQL database size: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE INSTALL'S LOG ANALYTICS WORKSPACE, for the job size, the sizing rule and the permission note: the install record, else
# the updater's own setting, else the stored setting. '' = not known at all.
function Get-SIUpdateWorkspaceId {
    $envOr = { param($n) "$([Environment]::GetEnvironmentVariable($n))".Trim() }
    # DATA-SI3-043: where the parts of an install stand is the install record's to say (its format is checked there)
    $ws = $(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { "$(Get-SIInstallTopology -Key workspaceResourceId)".Trim() } else { '' })
    if (-not $ws) { $ws = & $envOr 'SI_UPDATER_WORKSPACE_RESOURCE_ID' }
    if (-not $ws -and $globals.ContainsKey('SI_WorkspaceResourceId')) { $ws = "$($globals['SI_WorkspaceResourceId'])".Trim() }
    $ws
}
# #509: THE JOB SIZE (setup/_shared/SI-JobSizing.ps1) -- every update re-applies the sizing rule setup uses at install
# (Get-SITenantSizedJobResources) to the identity / endpoint / CI build / Risk Analysis jobs, and raises a job whose last run
# ran out of memory or hit its replica timeout one band. The run limit is not sized: every engine job has the longest one
# Azure takes (the job floor, step 8c, sets it; this step applies the same value), and the pipeline job itself 7 days.
# Raises only, never above 4 CPU / 8 GiB; a size the customer
# set (SI_Bootstrap_Cpu_ / _Memory_ / _ReplicaTimeout_<Engine>) wins. One line per job changed. Never fails the update.
function Invoke-SIUpdateJobSizing {
    $lib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not @($script:SISqlTierJobs).Count -or -not $rest) { return }
    try {
        . $lib
        Step '8. JOB SIZE'
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        # the Pro database (the records the last collection wrote): signed in with this update's own token (REST client)
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        $sqlRows = $null
        if ($proSrv -and $proDb) {
            $sqlRows = {
                param([string]$Sql)
                $tok = ''; try { $tok = [string](Get-SIAzureToken -Resource 'https://database.windows.net/') } catch { $tok = '' }
                if (-not $tok.Trim()) { return @() }
                $cn = New-Object System.Data.SqlClient.SqlConnection
                $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
                $cn.AccessToken = $tok.Trim()
                try {
                    $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 0
                    Invoke-SIUpdateSqlBeat -What '8. JOB SIZE' -Action {
                        $rd = $cmd.ExecuteReader()
                        try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                    }
                } finally { $cn.Dispose() }
            }   # dynamic scope: $proSrv, $proDb come from this function
        }
        $ws = Get-SIUpdateWorkspaceId
        $js = Invoke-SIJobSizing -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs @($script:SISqlTierJobs) -Globals $globals `
                -SqlRows $sqlRows -WorkspaceResourceId $ws -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($js.Lines)) { if ($l -match 'NOT raised|not checked') { Warn $l } else { Info $l } }
        # #1510: the tenant's counts read here -- the sizing rule's band (step 8g)
        if ($js.PSObject.Properties['Counts']) { $script:SIUpdateSizingCounts = $js.Counts }
    } catch { Warn ("job size: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #519: QUEUE SCALING FOR EXISTING INSTALLS (setup/_shared/SI-KedaConvert.ps1) -- an install made before queue scaling still
# runs identity / endpoint / Azure as one scheduled job each. Every update moves such a job to what setup gives a new
# install: a producer + queue-scaled workers, built by Bootstrap's own job definitions from the old job (image, settings,
# identity, size, schedule). Only a job SI's setup made, signed in with the managed identity, not switched off
# (SI_Bootstrap_UseKEDA = $false / SI_UPDATER_USE_KEDA = false). The old job loses its timer only after both new jobs are
# read back, and before the producer gets it; it is kept. Any failure: the old job runs on. Never fails the update.
function Invoke-SIUpdateKedaConvert {
    $lib = Join-Path $PSScriptRoot '_shared/SI-KedaConvert.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not @($script:SISqlTierJobs).Count) { return }
    try {
        . $lib
        Step '9. QUEUE SCALING'
        # ON for every install (owner 2026-10-10: "live for r1 and r2"); the setting SI_Updater_KedaConvert = off
        # keeps that install on the PLAN only ("would move ..."), nothing changes there
        $kcOn = -not ((Get-SIUpdateSetting -Name 'SI_Updater_KedaConvert') -match '^(?i)(0|false|off|no)$')   # DATA-SI3-B011: the setting, never the job's variable
        if ($Apply -and -not $DetectOnly -and -not $kcOn) { Info 'queue scaling: the plan only -- queue scaling is switched off for this install''s updater.' }
        $kcWhatIf = (-not $Apply -or $DetectOnly -or -not $kcOn)
        if (-not $rest) { $kcWhatIf = $true }   # no Azure sign-in here: the plan only
        $kcJobs = @($script:SISqlTierJobs)
        if (-not $kcWhatIf) {
            # NO az CLI here (operator: "pure rest or arm only"): ARM and the queue data plane through this update's REST seam
            # (setup/_shared/SI-UpdateRest.ps1 over engine/_shared/SI-AzRest.ps1); every 4xx but 401 is an ANSWER for the
            # caller (409 = the queue exists, 404 = not there)
            $kcRest = $rest
            # the jobs as they are NOW (the roll and the job size above may have changed them): the new jobs take over their image and size
            try { $v = @(Get-SIArmJobList -Rest $kcRest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $kcJobs = $v } } catch { }
        } else { $kcRest = { param($Method, $Uri, $Body, $Resource, $Headers) [pscustomobject]@{ Status = 0; Body = '-WhatIf' } } }
        $kc = Invoke-SIKedaConvert -Rest $kcRest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $kcJobs -Globals $globals `
                -UpdaterUseKeda '' -WhatIf:$kcWhatIf   # DATA-SI3-B011: SI_Bootstrap_UseKEDA from the database (in -Globals) only
        foreach ($l in @($kc.Lines)) { if ($l -match 'NOT moved|not checked|could not') { Warn $l } else { Info $l } }
    } catch { Warn ("queue scaling: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #742: THE RISK ANALYSIS WORKERS FOR EXISTING INSTALLS (setup/_shared/SI-RaWorkerJobs.ps1) -- ON BY DEFAULT where they can
# run (owner 2026-10-18: "pls dont turn off things that improve time, why do that"; rule: existing installs reach new-install
# state): the update gives the install the worker job a new install gets, built from the Risk Analysis job (image, settings,
# identity, size), read back, and only then tells the Risk Analysis job (SI_RA_SCALE_OUT / SI_RA_WORKER_JOB). Only a job SI's
# setup made, signed in with the managed identity, queue scaling not switched off -- otherwise nothing changes and one line
# says why. The customer's SI_Bootstrap_RaScaleOut = $false (or SI_UPDATER_RA_SCALE_OUT = off): no worker is made, and a Risk
# Analysis job still told it is a producer is told it is not (read back). Idempotent: a second run finds 'present'. Any
# failure: the job runs its reports itself, as before; the next update tries again. Never fails the update.
function Invoke-SIUpdateRaWorkers {
    $lib = Join-Path $PSScriptRoot '_shared/SI-RaWorkerJobs.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not @($script:SISqlTierJobs).Count) { return }
    try {
        . $lib
        $rwJobs = @($script:SISqlTierJobs)
        if (-not @($rwJobs | Where-Object { [string]$_.name -eq 'caj-si-risk-analysis-detailed' }).Count) { return }
        Step '9b. RISK ANALYSIS WORKERS'
        $rwWhatIf = (-not $Apply -or $DetectOnly)
        if (-not $rest) { $rwWhatIf = $true }
        if (-not $rwWhatIf) { try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $rwJobs = $v } } catch { } }
        $rwRest = if ($rwWhatIf) { { param($Method, $Uri, $Body, $Resource, $Headers) [pscustomobject]@{ Status = 0; Body = '-WhatIf' } } } else { $rest }
        $rw = Invoke-SIRaWorkerJobs -Rest $rwRest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $rwJobs -Globals $globals `
                -UpdaterUseKeda '' -UpdaterRaScaleOut '' -WhatIf:$rwWhatIf   # DATA-SI3-B011: the settings (in -Globals) only
        foreach ($l in @($rw.Lines)) { if ($l -match 'NOT |not checked|could not') { Warn $l } else { Info $l } }
    } catch { Warn ("risk analysis workers: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE UPDATER'S OWN SIZE (owner 2026-10-10: the registry build ran out of memory on 0.5 CPU / 1 GiB): every update raises the
# updater job to at least 4 CPU / 8 GiB -- what setup gives a new install -- keeping its image and everything else (one
# read-modify-write PATCH of its template). Raises only; a bigger size is kept. The NEXT run uses it (this execution keeps
# the size it started with). Never fails the update.
function Invoke-SIUpdateUpdaterSize {
    if (-not $rest) { return }
    try {
        $name = [string](Get-SIUpdaterManagedJob -Globals $globals)
        if (-not $name.Trim()) { $name = [string][Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_NAME') }
        if (-not $name.Trim()) { return }
        Step '8b. UPDATER SIZE'
        $uri = 'https://management.azure.com/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}?api-version=2025-07-01' -f $sub, $target.ResourceGroupName, $name.Trim()
        $g = & $rest 'GET' $uri $null 'https://management.azure.com' @{}
        if (-not $g -or [int]$g.Status -ne 200) { Warn ("updater size: {0} could not be read (HTTP {1}) -- the next update tries again" -f $name, $(if ($g) { $g.Status } else { 0 })); return }
        $job = [string]$g.Body | ConvertFrom-Json
        $first = @($job.properties.template.containers | Where-Object { $_ }) | Select-Object -First 1
        if (-not $first) { return }
        # THE UPDATER'S RUN LIMIT (owner 2026-10-22: "i accept no limits" / "remove those stupid breaks"): the updater works out
        # key figures, published copies and schema batches over every row of a large install -- it gets the run limit every
        # engine job gets (Get-SIJobRunLimit, the longest Azure takes; a refusal above 24 hours is sent again as 24 hours by
        # Invoke-SIJobSizePatch). Raises only; the next updater run has it.
        $jsLib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
        if (-not (Get-Command -Name Invoke-SIJobSizePatch -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $jsLib)) { . $jsLib }
        if ((Get-Command -Name Get-SIJobRunLimit -ErrorAction SilentlyContinue) -and (Get-Command -Name Invoke-SIJobSizePatch -ErrorAction SilentlyContinue)) {
            $rtNow = 0; try { $rtNow = [int]"$($job.properties.configuration.replicaTimeout)" } catch { $rtNow = 0 }
            $rtWant = [int](Get-SIJobRunLimit)
            if ($rtNow -gt 0 -and $rtNow -lt $rtWant) {
                if (-not $Apply -or $DetectOnly) { Info ("updater run limit: {0} would be raised from {1} s to {2} s (re-run with -Apply)" -f $name, $rtNow, $rtWant) }
                else {
                    $rl = Invoke-SIJobSizePatch -Rest $rest -JobUri $uri -JobName $name.Trim() -ReplicaTimeout $rtWant -CurrentReplicaTimeout $rtNow
                    foreach ($l in @($rl.Lines)) { Info $l }
                    if ($rl.Ok) { Info ("updater run limit: {0} raised from {1} s to {2} s -- the next run uses it" -f $name, $rtNow, $rl.ReplicaTimeout) }
                    else { Warn ("updater run limit: {0} was NOT raised ({1}) -- the next update tries again" -f $name, $rl.Why) }
                    # the size below is worked out on the job as it is now
                    $g = & $rest 'GET' $uri $null 'https://management.azure.com' @{}
                    if ($g -and [int]$g.Status -eq 200) { $job = [string]$g.Body | ConvertFrom-Json; $first = @($job.properties.template.containers | Where-Object { $_ }) | Select-Object -First 1 }
                    # #1618 (framework JOB-RUN-LIMIT): READ BACK -- the job as Azure has it now carries the limit written
                    if ($rl.Ok) {
                        $rtBack = 0; try { $rtBack = [int]"$($job.properties.configuration.replicaTimeout)" } catch { $rtBack = 0 }
                        if ($rtBack -lt [int]$rl.ReplicaTimeout) { Warn ("updater run limit: {0} reads back {1} s after the raise to {2} s -- the next update tries again" -f $name, $rtBack, $rl.ReplicaTimeout) }
                    }
                }
            }
        }
        $body = New-SITemplateImagePatchBody -Resource $job -Image ([string]$first.image) -MinCpu 4 -MinMemoryGi 8
        $want = ($body | ConvertFrom-Json).properties.template.containers[0].resources
        $cur = '{0} CPU / {1}' -f $first.resources.cpu, $first.resources.memory
        if ([string]$want.cpu -eq [string]$first.resources.cpu -and [string]$want.memory -eq [string]$first.resources.memory) { Info ("updater size: {0} runs {1} -- nothing to raise" -f $name, $cur); return }
        if (-not $Apply -or $DetectOnly) { Info ("updater size: {0} would be raised from {1} to {2} CPU / {3} (re-run with -Apply)" -f $name, $cur, $want.cpu, $want.memory); return }
        $r = & $rest 'PATCH' $uri $body 'https://management.azure.com' @{ 'Content-Type' = 'application/json' }
        if (-not $r -or [int]$r.Status -lt 200 -or [int]$r.Status -ge 300) { Warn ("updater size: {0} was NOT raised (HTTP {1}) -- the next update tries again" -f $name, $(if ($r) { $r.Status } else { 0 })); return }
        Info ("updater size: {0} raised from {1} to {2} CPU / {3} -- the next run uses it" -f $name, $cur, $want.cpu, $want.memory)
    } catch { Warn ("updater size: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE JOB FLOOR (setup/_shared/SI-JobSizing.ps1, Invoke-SIJobFloor). Every update raises EVERY caj-si-* job (not the
# updater -- its own step gives it 4 / 8) to at least 2 CPU / 4 GiB (owner 2026-10-10: "money must not be the case", "time
# is critical"), a queue producer to at least its engine's single job, and gives it THE RUN LIMIT EVERY ENGINE JOB GETS:
# the longest one Azure takes (Get-SIJobRunLimit; owner 2026-10-13: "we are not to judge that and it breaks the whole
# solution") -- SecurityInsight chooses no run limit. It needs no run history: a job that never finished a run is raised
# like any other (a customer's CI build was stopped at 2 hours three runs in a row and four updates left it there). The
# pipeline job keeps its own rule; a run limit the customer set is left alone. Raises only. One line per job. The job list
# is read again afterwards, so the steps after this one see what the jobs have now. Never fails the update.
function Invoke-SIUpdateJobFloor {
    $lib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        if (-not @($all | Where-Object { [string]$_.name -like 'caj-si-*' }).Count) { return }
        Step ('8c. JOB FLOOR (the sizing rule''s minimum: the 5- / 15-minute jobs 0.5 CPU / 1 GiB, the others 2 CPU / 4 GiB; run limit {0}, the longest Azure takes)' -f (Format-SIJobTimeout -Seconds ([int](Get-SIJobRunLimit))))
        $fl = Invoke-SIJobFloor -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all -Globals $globals `
                -UpdaterName ([string](Get-SIUpdaterManagedJob -Globals $globals)) -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($fl.Lines)) { if ($l -match 'NOT raised|not checked') { Warn $l } else { Info $l } }
        if (@($fl.Results | Where-Object { $_.Action -eq 'raised' }).Count) {
            try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $script:SISqlTierJobs = $v } } catch { }
        }
    } catch { Warn ("job floor: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE ENGINE JOBS' RETRY LIMIT (2026-10-16 for Risk Analysis, every engine job since 2026-10-23; setup/_shared/SI-JobSizing.ps1
# Invoke-SIEngineJobRetryLimit): every job the pipeline starts gets replicaRetryLimit 0 -- a failed run is never restarted by
# Azure inside the same execution (the pipeline decides). The runner (caj-si-flow), the updater and the jobs that are no step
# keep theirs. One read-modify-write PATCH per job, read back; one line per job. The first time
# this reaches an install it also says, once, that the detailed Excel workbook is now off by default. Never fails the update.
function Invoke-SIUpdateEngineRetryLimit {
    $lib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        $res = @(Invoke-SIEngineJobRetryLimit -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all -WhatIf:(-not $Apply -or $DetectOnly))
        if (-not $res.Count) { return }
        Step '8e. ENGINE JOB RETRY LIMIT (0: a failed run is not restarted by Azure; the pipeline decides)'
        foreach ($r in $res) { if ($r.Action -eq 'failed') { Warn $r.Line } else { Info $r.Line } }
        if (@($res | Where-Object { $_.Action -eq 'set' -and [string]$_.Job -eq 'caj-si-risk-analysis-detailed' }).Count) {
            Info 'excel export: the detailed Risk Analysis workbook is now off by default (SI_RA_ExcelExport_Detailed) -- an install that set it keeps its choice; every row is in the web app. The summary workbook stays on.'
        }
    } catch { Warn ("retry limit: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #873 E -- THE RISK ANALYSIS JOBS' .NET GEN0 BUDGET (setup/_shared/SI-RaGcSetting.ps1): every Risk Analysis job, its extra
# report jobs and its queue workers get DOTNET_GCgen0size (256 MB) when it is missing -- what a new install gets
# (Get-SIRaJobEnvArgs). One read-modify-write PATCH of the first container's environment per job, read back; one line per
# job. A job that has the variable keeps its value. SI_Bootstrap_RaGcGen0Size = off: not added. Never fails the update.
function Invoke-SIUpdateRaGcSetting {
    $lib = Join-Path $PSScriptRoot '_shared/SI-RaGcSetting.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        if (-not (Get-Command -Name Get-SIArmJobList -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '_shared/SI-FastRoll.ps1') }
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        $res = @(Invoke-SIRaGcSetting -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all -Globals $globals -WhatIf:(-not $Apply -or $DetectOnly))
        if (-not $res.Count) { return }
        Step '8f. RISK ANALYSIS GC (a 256 MB gen0 budget for the scoring; no row changes)'
        foreach ($r in $res) { if ($r.Action -eq 'failed') { Warn $r.Line } else { Info $r.Line } }
    } catch { Warn ("risk analysis GC: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# "NEITHER MODE" (found live on a ring 2 install 2026-10-10: caj-si-flow had no timer and no job of the pipeline had its own
# -- nothing ran for 14 h): every update puts it back to the pipeline (flow mode), by the same plan and PATCH as
# setup\Switch-SIJobOrchestration.ps1 -Mode flow (engine\_shared\SI-JobFlow.ps1 Invoke-SIJobOrchestrationRepair), one plain
# warning line. -DetectOnly: the plan only. Any other state is left exactly as it is. Never fails the update.
function Invoke-SIUpdateOrchestration {
    if (-not $rest) { return }
    try {
        . (Join-Path $solRoot 'engine/_shared/SI-JobFlow.ps1')
        Step '9b. PIPELINE SCHEDULE'
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        # #732 (live 2026-10-17: one install's caj-si-flow was Manual and never ran; a queued run waited 6 h): the pipeline
        # runner of an existing install gets the schedule a new install gets ("*/5 * * * *") -- one read-modify-write PATCH
        # (whole template, run limit kept, no secret sent back), read back, one plain line. Never fails the update.
        try {
            $fr = Invoke-SIFlowRunnerSchedule -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all -WhatIf:(-not $Apply -or $DetectOnly)
            if ($fr.State -eq 'failed') { Warn $fr.Line } else { Info $fr.Line }
            if ($fr.State -eq 'patched') { try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $all = $v } } catch { } }
            $global:SI_UpdateFlowRunner = $fr
        } catch { Warn ("pipeline runner: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
        # #732 (owner 2026-10-17: ONE method everywhere): an install that runs its jobs on their own timers is moved to the
        # pipeline -- only when nothing runs (else one line, the next update tries again), everything read back, put back on
        # its timers if a step fails, one run queued when today's start would otherwise be skipped. -DetectOnly: the plan only.
        if ($fr -and $fr.State -eq 'schedules-mode') {
            try {
                $migSql = $null
                $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
                $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
                $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
                $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
                if ($proSrv -and $proDb) {
                    if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
                    # parameterised statements on the Pro database, signed in with this update's own token (a new connection per call)
                    $migSql = {
                        param([string]$Query, $Params, [string]$Mode)
                        $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
                        if (-not $tok) { throw 'no access token for the database' }
                        $cn = New-Object System.Data.SqlClient.SqlConnection
                        $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
                        $cn.AccessToken = $tok
                        try {
                            $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                            if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                            Invoke-SIUpdateSqlBeat -What '9b. PIPELINE SCHEDULE' -Action {
                                if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
                                $rd = $cmd.ExecuteReader()
                                try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                            }
                        } finally { $cn.Dispose() }
                    }   # dynamic scope: $proSrv, $proDb come from this function
                }
                $mig = Invoke-SIJobFlowMigration -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all -Sql $migSql -WhatIf:(-not $Apply -or $DetectOnly)
                foreach ($l in @($mig.Lines)) { if ($mig.State -in @('failed', 'reverted')) { Warn $l } else { Info $l } }
                $global:SI_UpdateFlowMigration = $mig
                if (@($mig.Changed).Count) { try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $all = $v } } catch { } }
            } catch { Warn ("switch to the pipeline: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
        }
        $arm = {
            param($Method, $Path, $Body)
            $u = 'https://management.azure.com{0}?api-version={1}' -f $Path, $script:SIFastRollArmApi
            Invoke-SIRestJson -Rest $rest -Method $Method -Uri $u -Body $(if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 10 -Compress } else { $null }) `
                -Headers @{ 'Content-Type' = 'application/json' } -What ('{0} {1}' -f $Method, ($Path -split '/')[-1])
        }
        $r = Invoke-SIJobOrchestrationRepair -Jobs $all -Arm $arm -WhatIf:(-not $Apply -or $DetectOnly) -Log { param($l, $m) if ($l -eq 'WARN') { Warn $m } else { Info $m } }
        $global:SI_UpdateOrchestration = $r
        # #1096 (found live: a collect producer kept its own daily timer beside the pipeline -- a second, full collection every
        # day that belonged to no run): in pipeline mode a producer whose engine is a step is started ONLY by the pipeline --
        # Manual, its cron remembered, read back; the state a new install has. Idempotent. Never fails the update.
        try { Invoke-SIUpdateCollectProducers -Arm $arm } catch { Warn ("collect producers: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
    } catch { Warn ("pipeline schedule: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE STORED PIPELINE (cfg.JobFlow), read for the steps that need it (the collect producers, the old collection jobs). A
# folder install (no Pro database): Ok with no definition (the default pipeline over the installed jobs). A Pro install whose
# row cannot be read: Ok = $false and the error -- the caller then changes nothing. Returns @{ Ok; Pro; Definition; Mode; Error }.
function Read-SIUpdateStoredJobFlow {
    # -Open: test seam { param($Server, $Database) } -> an open connection (default: the shared retry with this update's token)
    param([scriptblock]$Open)
    $def = $null; $storedMode = ''
    $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
    $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
    $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
    $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
    if (-not ($proSrv -and $proDb)) { return [pscustomobject]@{ Ok = $true; Pro = $false; Definition = $null; Mode = ''; Error = '' } }
    if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
    try {
        if (-not (Get-Command -Name Get-SIJobFlowSqlText -ErrorAction Ignore)) { . (Join-Path $solRoot 'engine/_shared/SI-JobFlow.ps1') }
        # the open through the shared retry (engine\_shared\SI-SqlRetry.ps1: a failover or a resume is tried again with a fresh token)
        if ($Open) { $cn = & $Open $proSrv $proDb }
        else {
            if (-not (Get-Command -Name Open-SISqlConnectionRetry -ErrorAction Ignore)) { . (Join-Path $solRoot 'engine/_shared/SI-SqlRetry.ps1') }
            $cn = Open-SISqlConnectionRetry -Server $proSrv -Database $proDb -Token { param([bool]$Fresh) ([string](Get-SIAzureToken -Resource 'https://database.windows.net/' -ForceRefresh:$Fresh)).Trim() }
        }
        try {
            $cmd = $cn.CreateCommand(); $cmd.CommandText = (Get-SIJobFlowSqlText -Name ReadDefinition); $cmd.CommandTimeout = 0
            # (the values are handed out of the beaten statement in one object: an assignment inside it would land in its own scope)
            $read = Invoke-SIUpdateSqlBeat -What 'the stored pipeline' -Action {
                $rd = $cmd.ExecuteReader()
                try { if ($rd.Read()) { [pscustomobject]@{ Def = $(if (-not $rd.IsDBNull(0)) { ConvertFrom-SIJobFlowJson -Json ([string]$rd.GetValue(0)) } else { $null }); Mode = $(if (-not $rd.IsDBNull(1)) { ([string]$rd.GetValue(1)).ToLowerInvariant() } else { '' }) } } } finally { $rd.Dispose() }
            }
            if ($read) { $def = $read.Def; $storedMode = [string]$read.Mode }
        } finally { $cn.Dispose() }
    } catch { return [pscustomobject]@{ Ok = $false; Pro = $true; Definition = $null; Mode = ''; Error = $_.Exception.Message } }
    [pscustomobject]@{ Ok = $true; Pro = $true; Definition = $def; Mode = $storedMode; Error = '' }
}
# THE OLD COLLECTION JOBS FROM BEFORE THE SPLIT (setup/_shared/SI-OldCollectJobs.ps1): the move to queue scaling (step 9) kept
# the old caj-si-azure / -endpoint / -identity job on purpose, without a timer. Every update removes such a job only when
# every condition holds, each read live: SI's own job (si-build tag), its producer and worker exist and read back, it has no
# timer, the pipeline does not start it, no run of it is going on or started since the split (one hour after the producer was
# created), and the producer has completed a collection. One ARM DELETE, read back gone, one plain line per job. Never any
# other job; no identity or registry is touched. Never fails the update; the next update tries again.
function Invoke-SIUpdateOldCollectJobs {
    $lib = Join-Path $PSScriptRoot '_shared/SI-OldCollectJobs.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        if (-not @($all | Where-Object { $script:SIOldCollectJobNames -contains ([string]$_.name).ToLowerInvariant() }).Count) { return }
        Step '9r. OLD COLLECTION JOBS (from before the collection was split in parts)'
        $sf = Read-SIUpdateStoredJobFlow
        $oc = Invoke-SIOldCollectJobRemoval -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all `
                -Definition $sf.Definition -DefinitionUnreadable:(-not $sf.Ok) -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($oc.Lines)) { if ($l -match 'NOT removed|not checked') { Warn $l } else { Info $l } }
        $global:SI_UpdateOldCollectJobs = $oc
    } catch { Warn ("old collection jobs: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #1096 THE COLLECT PRODUCERS IN THE PIPELINE (engine\_shared\SI-JobFlow.ps1 Invoke-SICollectProducerTrigger): the mode is the
# stored one (cfg.JobFlow Mode), else caj-si-flow on its timer = the pipeline; the pipeline is the stored one, else the default
# over the installed jobs. A Pro install whose stored pipeline cannot be read is left as it is (one line) -- a producer whose
# engine is not a step of the stored pipeline is that engine's only collection and must keep its timer.
function Invoke-SIUpdateCollectProducers {
    param([Parameter(Mandatory)][scriptblock]$Arm)
    $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
    if (-not @($all | Where-Object { [string]$_.name -match '^caj-si-.+-producer$' }).Count) { return }
    $sf = Read-SIUpdateStoredJobFlow
    if (-not $sf.Ok) { Warn ("collect producers: the stored pipeline could not be read ({0}) -- nothing changed; the next update tries again." -f $sf.Error); return }
    $def = $sf.Definition; $storedMode = $sf.Mode
    $flowJob = @($all | Where-Object { [string]$_.name -eq 'caj-si-flow' })[0]
    $mode = if ($storedMode -in @('flow', 'schedules')) { $storedMode } elseif ($flowJob -and [string]$flowJob.properties.configuration.triggerType -eq 'Schedule') { 'flow' } else { 'schedules' }
    Step '9q. COLLECT PRODUCERS (started only by the pipeline)'
    $cp = Invoke-SICollectProducerTrigger -Jobs $all -Arm $Arm -Mode $mode -Definition $def -WhatIf:(-not $Apply -or $DetectOnly)
    foreach ($l in @($cp.Lines)) { if ($l -match 'NOT taken off|not checked|not a step') { Warn $l } else { Info $l } }
    $global:SI_UpdateCollectProducers = $cp
}
# THE WEB APP'S SIZE (owner 2026-10-18: "reduce web app to 2cpus 4 gb ram" -- 7 days of telemetry: at most 0.1 CPU / 0.5 GiB
# used of 4 CPU / 8 GiB): every update SETS the Pro web app's own container (the name the install record gives, else
# ca-si-management) to 2 CPU / 4 GiB -- what setup gives a new install -- by one read-modify-write PATCH of its template
# (setup/_shared/SI-JobSizing.ps1, Invoke-SIWebAppSize): a smaller one is raised, one on the product's earlier 4 CPU / 8 GiB is
# lowered, any other larger size is the customer's and kept. A size the customer set (SI_Bootstrap_WebAppCpu /
# SI_Bootstrap_WebAppMemory: the Pro database's setting, then the config) wins, both ways. The sign-in front sidecar and the
# MCP server are not touched. No web app (an install without one, either edition): nothing to do. Waits for the new revision and reads the size back, so
# the web app roll after it is not refused as an operation in flight. Never fails the update.
function Invoke-SIUpdateWebAppSize {
    $lib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        # CR5 step 1 (#655): the install record the updater resolved ($global:SI_InstallNames), then SI_UPDATER_WEB_APP, then
        # today's name (engine/_shared/SI-InstallNames.ps1); a release without that file: the variable, then today's name
        $namesLib = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'engine', '_shared', 'SI-InstallNames.ps1')
        if (Test-Path -LiteralPath $namesLib) { . $namesLib; $name = Get-SIInstallName -Role web }
        else { $name = 'ca-si-management' }   # DATA-SI3-043: never the job's variable
        Step '8d. WEB APP SIZE (1 CPU / 2 GiB; 24 x 7 or on demand by WebAppAlwaysOn)'
        $webCpu = Get-SIUpdateSetting -Name 'SI_Bootstrap_WebAppCpu'; $webMem = Get-SIUpdateSetting -Name 'SI_Bootstrap_WebAppMemory'
        # WEBAPP-ONDEMAND-1: the setting WebAppAlwaysOn (the Settings page / the support script), recorded as the app's tag
        $webOn = Get-SIUpdateSetting -Name 'WebAppAlwaysOn'; if (-not $webOn) { $webOn = Get-SIUpdateSetting -Name 'SI_Updater_WebAppAlwaysOn' }
        $r = Invoke-SIWebAppSize -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Name $name -Cpu $webCpu -Memory $webMem -AlwaysOn $webOn -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($r.Lines)) { if ($l -match 'NOT raised|NOT lowered|could not') { Warn $l } else { Info $l } }
    } catch { Warn ("web app size: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #1509 / #1510 THE SIZING RULE (setup/_shared/SI-SizingRule.ps1; framework SIZING-1, the owner's cost round 2026-11-29): every
# job sized by ONE rule -- the auto-raise first (an out-of-memory run or a peak at 85 % of what it has: one step up), the class
# minimum, the start size by tenant size, and never a lowering but one: caj-si-heartbeat from 2/4 to 1/2, once, when a week of use shows that it fits; an override tag
# (invardia-sizing-override) is never changed. The SQL databases: LOWERED only (small S2 / medium S3 / the identity
# database S0, by the 7-day load rule; a large install never), a pinned one (invardia-sql-tier-pin) never touched. The MCP
# app runs only while AI is on. Everything measured goes into cfg.InstallState 'Sizing' (the heartbeat's Sizing block, behind
# its switch). Never fails the update.
function Invoke-SIUpdateSizingRule {
    $lib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        . (Join-Path $PSScriptRoot '_shared/SI-SqlTier.ps1')
        Step '8g. SIZING RULE (auto-raise first; no job is made smaller but the status report, once; override / pin tags kept; SQL lowered only)'
        $wi = (-not $Apply -or $DetectOnly)
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $band = Get-SISizingTenantBand -Counts $script:SIUpdateSizingCounts
        Info ('sizing: the tenant is {0} (from the counts the job size step read)' -f $band)
        $now = [datetime]::UtcNow
        # the state recorded by the last update (the auto-raise history), read from the Pro database
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        $state = $null
        if ($proSrv -and $proDb) {
            try {
                if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
                # the update's one Pro statement seam (a new connection per call, under the beat)
                $sqlStep = '8g. SIZING RULE'; $sql = $script:SIUpdateProSql   # dynamic scope: $proSrv, $proDb, $sqlStep come from this function
                $row = @(& $sql -Query "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'Sizing';" -Params $null -Mode 'reader') | Select-Object -First 1
                $v = if ($row -and $row.PSObject.Properties['Value']) { $row.Value } else { $null }
                if ($v) { $state = ConvertFrom-SISizingStateJson -Json ([string]$v) }
            } catch { Info ('sizing: the last sizing record could not be read ({0}) -- the auto-raise history starts again' -f $_.Exception.Message) }
        }
        # the runs that ended out of memory (Container Apps system log), and what the engines recorded of their runs, read once
        $oom = @(); $rows = @(); $rhRows = @(); $logRead = $false
        $ws = Get-SIUpdateWorkspaceId
        if ($ws) {
            try {
                $url = 'https://management.azure.com{0}/query?api-version=2017-10-01' -f $ws.TrimEnd('/')
                $rows = @(ConvertFrom-SILaQueryAnswer (Invoke-SIRestJson -Rest $rest -Method POST -Uri $url -Body (ConvertTo-Json -InputObject ([ordered]@{ query = (Get-SIJobSizingKql -Kind SystemLogs) }) -Compress) -What 'the Log Analytics query'))
                $oom = @($rows | ForEach-Object { [string]$_.Exec } | Where-Object { $_ } | Select-Object -Unique)
                $logRead = $true
            } catch { $oom = @(); Warn ('sizing: which runs ended out of memory could not be read from the log ({0}) -- a job is made larger only by its measured memory; the next update tries again' -f $_.Exception.Message) }
            try { $rhRows = @(ConvertFrom-SILaQueryAnswer (Invoke-SIRestJson -Rest $rest -Method POST -Uri $url -Body (ConvertTo-Json -InputObject ([ordered]@{ query = (Get-SIJobSizingKql -Kind RunHealthRows) }) -Compress) -What 'the Log Analytics query')) }
            catch { $rhRows = @(); Info ('sizing: what the engines recorded of their runs could not be read from the log ({0}) -- the next update tries again' -f $_.Exception.Message) }
        }
        $jobs = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        $sr = Invoke-SISizingRule -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $jobs -Band $band -Globals $globals `
                -OomExecutions $oom -SystemLogRows $rows -RunHealthRows $rhRows -LogRead $logRead -LogKnown ([bool]$ws) -State $state -UpdaterName ([string](Get-SIUpdaterManagedJob -Globals $globals)) -WhatIf:$wi -NowUtc $now
        foreach ($l in @($sr.Lines)) { if ($l -match 'WARNING|NOT ') { Warn $l } else { Info $l } }
        $items = New-Object System.Collections.Generic.List[object]
        foreach ($i in @($sr.Items)) { $items.Add($i) }
        # the SQL databases: lowered only
        $servers = @((& $envOr 'SI_UPDATER_PRO_SQL_SERVER'), (& $gv 'SI_ProSqlServer'), (& $gv 'SI_LedgerSqlServer'), (& $gv 'SI_Pro_DataSqlServer')) | Where-Object { $_ }
        $dbs = @((& $envOr 'SI_UPDATER_PRO_SQL_DATABASE'), (& $gv 'SI_ProSqlDatabase'), (& $gv 'SI_Pro_DataSqlDatabase')) | Where-Object { $_ }
        $ledger = @((& $gv 'SI_LedgerDatabase')) | Where-Object { $_ }
        # a size support asked for (a signed repair) is judged by the load after it, never put back on the load before it
        $supAt = $null
        if ($proSrv -and $proDb) {
            $supAt = [datetime]::MaxValue   # (not readable = not lowered)
            try {
                . (Join-Path $PSScriptRoot '_shared/SI-SupportRepairApply.ps1')
                $sqlStep = '8g. SIZING RULE'; $supSql = $script:SIUpdateProSql
                $supAt = Get-SISupportRepairLastSizeChange -Invoke { param($q, $p, $m) $x = @(& $supSql -Query $q -Params $null -Mode 'reader') | Select-Object -First 1; if ($x -and $x.PSObject.Properties['ChangedUtc']) { $x.ChangedUtc } }
            } catch { Info ('sizing: when support last changed the size of the database could not be read ({0}) -- it is not lowered now' -f $_.Exception.Message) }
        }
        $sq = Invoke-SISizingSqlLower -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -ServerFqdns @($servers) -DatabaseNames @($dbs) -LedgerDatabaseNames @($ledger) -SupportChangedUtc $supAt `
                -Band $band -Override (Get-SIUpdateSetting -Name 'SI_Bootstrap_SqlServiceObjective') -WhatIf:$wi
        foreach ($l in @($sq.Lines)) { if ($l -match 'WARNING|NOT ') { Warn $l } else { Info $l } }
        foreach ($i in @($sq.Items)) { $items.Add($i) }
        # the apps: the web app and the MCP app -- reserved and the 7-day peak; the MCP app only while AI is on
        $namesLib = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'engine', '_shared', 'SI-InstallNames.ps1')
        $webName = 'ca-si-management'; $mcpName = 'ca-si-mcp'; $webAppRead = $null
        if (Test-Path -LiteralPath $namesLib) { . $namesLib; $webName = Get-SIInstallName -Role web; try { $mcpName = Get-SIInstallName -Role mcp } catch { } }
        $ai = Test-SIAiOn -Value (Get-SIUpdateSetting -Name 'SI_EnableAI')
        $mc = Invoke-SIMcpAppScale -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Name $mcpName -AiOn $ai -WhatIf:$wi
        foreach ($l in @($mc.Lines)) { if ($l -match 'WARNING') { Warn $l } else { Info $l } }
        foreach ($an in @($webName, $mcpName)) {
            try {
                $au = 'https://management.azure.com/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}?api-version=2025-07-01' -f $sub, $target.ResourceGroupName, $an
                $app = Invoke-SIRestJson -Rest $rest -Uri $au -AllowNotFound -What ('the app {0}' -f $an)
                if (-not $app) { continue }
                $c0 = @($app.properties.template.containers | Where-Object { $_ })[0]
                $bad = New-Object System.Collections.Generic.List[object]
                $pts = @(Read-SISizingMetricPoints -Rest $rest -ResourceId ([string]$app.id) -Metrics @('WorkingSetBytes', 'UsageNanoCores') -Interval 'PT1H' -Failed $bad)
                foreach ($b in $bad) { Info ('sizing: {0} of the app {1} could not be read ({2}) -- it is left out of the record' -f $(if ($b.Metric -eq 'UsageNanoCores') { 'the processor use' } else { 'the memory use' }), $an, $b.Why) }
                $pm = @($pts | Where-Object { $_.Metric -eq 'WorkingSetBytes' } | ForEach-Object { if ($null -ne $_.Max) { $_.Max } else { $_.Avg } }) | Measure-Object -Maximum
                $pc = @($pts | Where-Object { $_.Metric -eq 'UsageNanoCores' } | ForEach-Object { if ($null -ne $_.Max) { $_.Max } else { $_.Avg } }) | Measure-Object -Maximum
                $ov = ConvertFrom-SISizingOverride -Value (Get-SISizingTag -Resource $app -Name (Get-SISizingConfig).OverrideTag)
                $mr = 0; try { if ($null -ne $app.properties.template.scale.minReplicas) { $mr = [int]$app.properties.template.scale.minReplicas } } catch { }
                $aoV = if ($an -eq $webName) { $mr -ge 1 } else { $null }
                if ($an -eq $webName) { $webAppRead = $app }
                $items.Add((New-SISizingItem -Name $an -Kind app -ReservedCpu ([double]$c0.resources.cpu) -ReservedMemGi (ConvertTo-SIJobMemoryGi ([string]$c0.resources.memory)) `
                    -PeakCpu7d $(if ($pc.Count) { [double]$pc.Maximum / 1e9 } else { $null }) -PeakMemGi7d $(if ($pm.Count) { [double]$pm.Maximum / 1GB } else { $null }) -OverridePinned ([bool]($ov -and $ov.Ok)) `
                    -AlwaysOn $aoV -MinReplicas $mr))
            } catch { Info ('sizing: the app {0} was not measured ({1})' -f $an, $_.Exception.Message) }
        }
        # the record (cfg.InstallState 'Sizing', saved by the updater) -- the auto-raises the 15-minute guard recorded are kept
        $webItem = @($items | Where-Object { $_ -and [string]$_.name -eq $webName -and $_.PSObject.Properties['alwaysOn'] })[0]
        # WEBAPP-ONDEMAND-1 v3 point 9: the idle proof -- the web app's Replicas metric (PT1H minimum) over the last 24 h, read
        # with this identity (Contributor on the resource group reads metrics); kept only when read and 24 h after an install or a
        # change of the choice (Get-SIWebAppIdleRecord); a failed read keeps none (the heartbeat leaves the field out, never 0)
        $idle = $null
        if ($webItem -and $webAppRead) {
            $created = ''; try { $created = [string]$webAppRead.systemData.createdAt } catch { $created = '' }
            $reading = Read-SIWebAppIdleHours -Rest $rest -ResourceId ([string]$webAppRead.id) -NowUtc $now
            $idle = Get-SIWebAppIdleRecord -Previous $state -AlwaysOn ([bool]$webItem.alwaysOn) -CreatedUtc $created -Reading $reading -NowUtc $now
            Info $(if ($idle.Why) { 'sizing: web app idle hours: {0}' -f $idle.Why } else { 'sizing: web app idle hours: {0} of the last 24 h at zero replicas' -f $idle.Hours })
        }
        $global:SI_UpdateSizing = ConvertTo-SISizingStateJson -Items $items.ToArray() -NowUtc $now -WebAppAlwaysOn $(if ($webItem) { [bool]$webItem.alwaysOn } else { $null }) -WebAppIdle $idle
    } catch { Warn ("sizing: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #1510 THE FOLDED TICK (coordinator 2026-11-29: heartbeat + sign-in methods in ONE 15-minute job, each part its own time budget;
# #718's safety kept by the tick's 14-minute run limit): an existing install's caj-si-signin-methods is REMOVED -- only when the
# tick caj-si-heartbeat is there and runs this release's code (it then reads the sign-in methods itself), and no run of the old
# job is going on (else one line, the next update tries again) -- by one ARM DELETE, READ BACK gone; the tick's run limit is
# set to the tick's own (Get-SIHeartbeatJobRunLimit, 14 minutes), read back. Never any other job. Never fails the update.
function Invoke-SIUpdateTickFold {
    $lib = Join-Path $PSScriptRoot '_shared/SI-JobSizing.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        $hb = @($all | Where-Object { [string]$_.name -eq 'caj-si-heartbeat' })[0]
        $old = @($all | Where-Object { [string]$_.name -eq 'caj-si-signin-methods' })[0]
        if (-not $hb -and -not $old) { return }
        Step '9t. THE TICK (heartbeat + sign-in methods in one 15-minute job)'
        $res = Invoke-SITickFold -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Heartbeat $hb -Old $old -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($res.Lines)) { if ($l -match 'WARNING|NOT ') { Warn $l } else { Info $l } }
    } catch { Warn ("the tick: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE PERMISSIONS AN EXISTING INSTALL HAS NOT GRANTED YET (setup/_shared/SI-PermissionNote.ps1; owner 2026-10-11: SecurityInsight
# may ask for more read-only permissions, "customers grant on their next permission setup run"). Every update compares what
# the collection identity holds with config/permissions.locked.json and says, per missing permission, ONE plain line (what
# it is for, read-only, what stays empty) and the two lines that grant them. READ ONLY (the ONE permission an update grants,
# #1390, is the step before it: Invoke-SIUpdatePermissionGrant): it grants nothing, changes nothing,
# never fails or holds the update, and says nothing when every permission is granted. A sign-in that may not read the
# directory: the collection engines' own check on their newest run (exact when that run checked this very list), else one
# line that it could not check -- never a guess.
function Invoke-SIUpdatePermissionNote {
    $lib = Join-Path $PSScriptRoot '_shared/SI-PermissionNote.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $ws = Get-SIUpdateWorkspaceId
        $n = Invoke-SIPermissionNote -Rest $rest -Jobs @($script:SISqlTierJobs) -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Globals $globals -WorkspaceResourceId $ws
        if (-not @($n.Lines).Count) { return }
        Step '10. PERMISSIONS (read only)'
        foreach ($l in @($n.Lines)) { Info $l }
    } catch { Info ("permissions: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #1390 THE ONE PERMISSION AN UPDATE GRANTS (setup/_shared/SI-PermissionUpdateGrant.ps1; owner 2026-11-25 "Yes, add the right"):
# DeviceManagementApps.Read.All (the Intune deletion proof) to the collection identity, only when missing, read back; nothing
# else is granted or widened. A sign-in that may not grant (the updater identity) is one information line naming Invardia's
# Support step. -DetectOnly / no -Apply: the plan. Runs before the permission note, so the note reads the result. Never fails
# the update.
function Invoke-SIUpdatePermissionGrant {
    $lib = Join-Path $PSScriptRoot '_shared/SI-PermissionUpdateGrant.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $gr = Invoke-SIPermissionUpdateGrant -Rest $rest -Jobs @($script:SISqlTierJobs) -SubscriptionId $sub -Apply:($Apply -and -not $DetectOnly)
        if (-not @($gr.Lines).Count) { return }
        Step '10a. PERMISSIONS -- the Intune deletion proof (DeviceManagementApps.Read.All)'
        foreach ($l in @($gr.Lines)) { Info $l }
    } catch { Info ("permissions: the update's grant was not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #685: THE JOBS A NEWER VERSION NEEDS (setup/_shared/SI-MissingJobs.ps1; rule: existing installs reach new-install state).
# caj-si-verification (the verification service and the daily data health check it runs) was created by no setup and no
# update until 2026-10-15. Every update creates such a job where it is missing -- from a Pro job of the install (its image,
# sign-in, settings and secrets), with the trigger Bootstrap gives a new install (in flow mode a step of the pipeline, no
# timer) -- and reads it back; a job that does not read back right is removed again. A job that exists is never touched.
# After the job floor and the queue scaling (it takes the donor's floored size and run limit), before the pipeline-schedule
# check (which then sees the new step). Never fails the update. -DetectOnly: the plan only.
function Invoke-SIUpdateMissingJobs {
    $lib = Join-Path $PSScriptRoot '_shared/SI-MissingJobs.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        # 3.1.129: the pipeline's map is read from THIS script's scope -- its functions may be there from a caller while its folder is not
        # (every update said "not checked"); so it is loaded here, as step 9b does
        . (Join-Path $solRoot 'engine/_shared/SI-JobFlow.ps1')
        . $lib
        $all = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        if (-not $all.Count) { throw 'Azure answered with no job at all' }
        if (-not @($all | Where-Object { [string]$_.name -like 'caj-si-*' }).Count) { return }
        Step '9a. MISSING JOBS'
        # #715: the ServiceNow connectors the Pro database holds (cfg.Connector: what the web app's Connectors / Get Started
        # pages write) -- a ServiceNow job is made only where the install uses ServiceNow. Not readable = the settings alone, said.
        $connectors = @()
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if ($proSrv -and $proDb) {
            if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
            try {
                $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
                if (-not $tok) { throw 'no access token for the database' }
                $cn = New-Object System.Data.SqlClient.SqlConnection
                $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
                $cn.AccessToken = $tok
                try {
                    $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 0
                    $cmd.CommandText = (Get-SIMissingJobConnectorSql)
                    # (the rows are the beaten statement's output: an assignment inside it would land in its own scope)
                    $connectors = @(Invoke-SIUpdateSqlBeat -What '9a. MISSING JOBS' -Action {
                        $rd = $cmd.ExecuteReader()
                        try { while ($rd.Read()) { [pscustomobject]@{ Kind = [string]$rd.GetValue(0); Direction = [string]$rd.GetValue(1) } } } finally { $rd.Dispose() }
                    })
                } finally { $cn.Dispose() }
            } catch { Info ("missing jobs: the connectors could not be read from the Pro database ({0}) -- a ServiceNow job is made only where a setting says ServiceNow is used; the next update reads them again." -f $_.Exception.Message) }
        }
        $conditions = Get-SIMissingJobConditions -Globals $globals -Connectors $connectors
        $mj = Invoke-SIMissingJobs -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Root $solRoot -Jobs $all -Globals $globals -WhatIf:(-not $Apply -or $DetectOnly) -Conditions $conditions
        foreach ($l in @($mj.Lines)) { if ($l -match 'NOT created|NOT moved|not checked') { Warn $l } else { Info $l } }
        # 3.1.129: how many of the jobs this install should have are there; a check that looked at none is a fault, never a quiet pass
        $mjAll = @($mj.Results | Where-Object { $_.Action -ne 'none' })
        if (-not $mjAll.Count) { throw ('no job was looked at' + $(if (@($mj.Lines).Count) { ': ' + [string]@($mj.Lines)[-1] })) }
        $mjOther = @(Get-SIMissingJobCoreGap -Jobs $all -Map (Get-SIJobFlowMap) -Engines $globals['SI_Bootstrap_Engines'] -Mode (Get-SIMissingJobMode -Jobs $all))
        foreach ($n in $mjOther) { Warn ('missing jobs: {0} is not there and an update can not create it -- run the container setup to create it; the update goes on' -f $n) }
        $mjThere = @($mjAll | Where-Object { $_.Action -in 'present', 'created', 'retimed' }).Count
        Info ('missing jobs: {0} of {1} jobs an update can add are there; {2} other job(s) missing' -f $mjThere, $mjAll.Count, $mjOther.Count)
        # review B1 (2026-10-22): an existing job gets the secret only another kind of job carries -- the data sync sends the
        # Risk Analysis Detailed mail, so it needs the SMTP relay password as the mail jobs have it (a new install: Bootstrap)
        $jb = Invoke-SIJobSecretBorrow -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Jobs $all -WhatIf:(-not $Apply -or $DetectOnly)
        foreach ($l in @($jb.Lines)) { if ($l -match 'did NOT|not checked') { Warn $l } else { Info $l } }
        if (@($mj.Results | Where-Object { $_.Action -eq 'created' }).Count) {
            try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $script:SISqlTierJobs = $v } } catch { }
        }
    } catch {
        $mjWhy = "missing jobs: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message
        Warn $mjWhy
        if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'settings' -Text $mjWhy }
    }
}
# #1413: A DELETED USER-ASSIGNED IDENTITY IS TAKEN OFF SI'S JOBS AND APPS (setup/_shared/SI-LiveIdentities.ps1, Invoke-SIDeadIdentityCleanup).
# ARM keeps a deleted identity listed on an existing job / app, but the next full write of it is refused ("FailedIdentityOperation
# ... was not found") -- a later outage. Right after the job steps (missing jobs, the image check): fail closed -- only with the
# resource group's identity list read completely AND the identity's own GET answering 404; a resource that still uses it (registry,
# secret, scale rule, a setting, its sign-in) is not touched (WARNING); one identity-only PATCH; one line per removed reference;
# read back. Never fails the update. -DetectOnly / no -Apply: the plan only.
function Invoke-SIUpdateDeadIdentities {
    if (-not $rest) { return }
    if (-not (Get-Command -Name Invoke-SIDeadIdentityCleanup -ErrorAction SilentlyContinue)) { $lib = Join-Path $PSScriptRoot '_shared/SI-LiveIdentities.ps1'; if (-not (Test-Path -LiteralPath $lib)) { return }; . $lib }
    # the off-switch (the setting SI_Updater_IdentityCleanup = off; DATA-SI3-B011): a live problem is stopped without a release
    if (-not (Test-SIDeadIdentityCleanupOn (Get-SIUpdateSetting -Name 'SI_Updater_IdentityCleanup'))) { Info 'identities: the clean-up of deleted identities is switched off (SI_Updater_IdentityCleanup = off) -- nothing checked'; return }
    try {
        $r = Invoke-SIDeadIdentityCleanup -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -WhatIf:(-not $Apply -or $DetectOnly)
        if (-not @($r.Removed).Count -and -not @($r.Problems).Count -and -not @($r.Held).Count -and -not @($r.Soft).Count -and -not @($r.Lines | Where-Object { $_ -match 'would lose|nothing removed|exists \(its own read' }).Count) { return }
        Step '9s. IDENTITIES (deleted identities taken off SI''s jobs and apps)'
        foreach ($l in @($r.Lines)) { if ($l -match '^WARNING') { Warn $l } else { Info $l } }
        if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { foreach ($p in @($r.Problems) + @($r.Soft)) { Add-SIUpdaterFailure -Step 'settings' -Text $p } }
    } catch { Warn ("identities: not checked ({0}) -- the update goes on; the next update checks again." -f $_.Exception.Message) }
}
# THE NIGHTLY SCHEDULE (setup/_shared/SI-NightlySchedule.ps1; owner 2026-10-15: "complete by 8am" / "11pm local time for region"),
# ONCE per install, in the time zone of the install's Azure region: (a) the updater job's timer -- on a shipped timer (the old
# '0 3 * * *', or the Danish-time '0 21,22 * * *' with its tag '23:00 Europe/Copenhagen' or none) -> the UTC hours that are 23:00
# in the region's zone (the updater ends the other tick itself), one read-modify-write PATCH of its trigger, read back, the zone
# recorded on the job (tags si-nightly-schedule + si-nightly-region); a timer the customer chose is kept. (b) Pro: a pipeline
# start on a shipped value (23:30 Europe/Copenhagen, or the old 22:00 where the Danish-time step never ran; cfg.Setting at any
# scope, and the stored pipeline cfg.JobFlow) becomes 23:30 in the region's zone, in one transaction with its change-log rows,
# recorded in cfg.InstallState 'NightlyScheduleRegion'. One plain line each. Never fails the update.
function Invoke-SIUpdateNightlySchedule {
    if (-not (Get-Command -Name Invoke-SINightlyUpdaterSchedule -ErrorAction SilentlyContinue)) { return }
    $wi = (-not $Apply -or $DetectOnly)
    $rz = if ($script:SINightlyRegion) { $script:SINightlyRegion } else { Get-SINightlyRegionZone '' }
    $regionSaid = $false
    try {
        if ($rest) {
            $name = [string](Get-SIUpdaterManagedJob -Globals $globals)
            if (-not $name.Trim()) { $name = [string][Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_NAME') }
            if (-not $name.Trim() -and @($script:SISqlTierJobs | Where-Object { [string]$_.name -eq 'caj-si-updater' }).Count) { $name = 'caj-si-updater' }
            if ($name.Trim()) {
                $u = Invoke-SINightlyUpdaterSchedule -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -JobName $name.Trim() -Region $rz.Region -WhatIf:$wi
                if (@($u.Lines).Count) { Step '9c. NIGHTLY SCHEDULE' }
                foreach ($l in @($u.Lines)) { if ($u.Action -eq 'failed') { Warn $l } else { Info $l } }
                if ($rz.Line -and @($u.Lines) -contains $rz.Line) { $regionSaid = $true }
                # no region was read: the job's own location decided the zone -- the pipeline follows it
                if (-not $rz.Known -and "$($u.Region)".Trim()) { $rz = Get-SINightlyRegionZone $u.Region }
                # 9l (owner 2026-10-21): the region step's 23:00 -> 18:30 in the same zone, once (tag si-nightly-1900)
                if (Get-Command -Name Get-SINightly1900UpdaterPlan -ErrorAction SilentlyContinue) {
                    $u9 = Invoke-SINightlyUpdaterSchedule -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -JobName $name.Trim() -Region $rz.Region -WhatIf:$wi -Step '1900'
                    if (@($u9.Lines).Count) { Step '9l. NIGHTLY 19:00 (the nightly update)' }
                    foreach ($l in @($u9.Lines)) { if ($u9.Action -eq 'failed') { Warn $l } elseif (-not ($regionSaid -and $l -eq $rz.Line)) { Info $l } }
                }
                # 9t #1457: the SECOND daily update check (08:30 local, after the nightly pipeline normally ends), once (tag
                # si-nightly-late): the 19:00 move's 18:30 ticks -> the 18:30 + 08:30 ticks in the same zone, read back; a timer of
                # the customer's own is kept. A new install has it from the start. Never fails the update.
                if (Get-Command -Name Get-SINightlyLateUpdaterPlan -ErrorAction SilentlyContinue) {
                    $um = Invoke-SINightlyUpdaterSchedule -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -JobName $name.Trim() -Region $rz.Region -WhatIf:$wi -Step 'late'
                    if (@($um.Lines).Count) { Step '9t. SECOND DAILY UPDATE CHECK (08:30)' }
                    foreach ($l in @($um.Lines)) { if ($um.Action -eq 'failed') { Warn $l } elseif (-not ($regionSaid -and $l -eq $rz.Line)) { Info $l } }
                }
                # 9n #1344 (owner IMAGE-30MIN-1, framework SEC-LANE-1 G5): the image check job next to the updater -- every 15 minutes
                # ('*/15 * * * *') it installs a newer image-only (security) release of the ring at once; made from the updater job
                # (its image, identity and settings: no new right), read back. Existing installs get it here. Never fails the update.
                if (Get-Command -Name Invoke-SIImageCheckJobEnsure -ErrorAction SilentlyContinue) {
                    $icArm = { param([string]$Method, [string]$Path, $Body) Invoke-SIRestJson -Rest $rest -Method $Method -Uri (Get-SIArmUri -Path $Path -ApiVersion (Get-SIImageCheckJobNames).AppApi) -Body $(if ($null -ne $Body) { ConvertTo-Json -InputObject $Body -Depth 30 -Compress } else { $null }) -Headers @{ 'Content-Type' = 'application/json' } -AllowNotFound:($Method -eq 'GET') }
                    $ic = Invoke-SIImageCheckJobEnsure -Arm $icArm -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -UpdaterJob $name.Trim() -WhatIf:$wi -Rest $rest
                    if ($ic.Action -ne 'kept') { Step '9n. IMAGE CHECK (every 15 minutes)'; if ($ic.Ok -and $ic.Reason -notmatch 'WARNING:') { Info $ic.Reason } else { Warn $ic.Reason } }
                }
            }
        }
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if (-not "$($rz.Region)".Trim()) { Warn "nightly schedule: the install's Azure region could not be read -- the daily pipeline's start time is checked on the next update."; return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        # parameterised statements on the Pro database, signed in with this update's own token (a new connection per call)
        $sql = {
            param([string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                Invoke-SIUpdateSqlBeat -What '9c. NIGHTLY SCHEDULE' -Action {
                    if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                }
            } finally { $cn.Dispose() }
        }   # dynamic scope: $proSrv, $proDb come from this function
        $p = Invoke-SINightlyPipelineStart -Sql $sql -Zone $rz.Zone -Region $rz.Region -WhatIf:$wi
        if (@($p.Lines).Count) { Step '9c. NIGHTLY SCHEDULE (the daily pipeline)' }
        if (@($p.Lines).Count -and $rz.Line -and -not $regionSaid) { Info $rz.Line }
        foreach ($l in @($p.Lines)) { if ($p.Action -eq 'failed') { Warn $l } else { Info $l } }
        # 9l (owner 2026-10-21): the region step's 23:30 -> 19:00 in the same zone, once (cfg.InstallState 'NightlySchedule1900')
        if (Get-Command -Name Invoke-SINightly1900PipelineStart -ErrorAction SilentlyContinue) {
            $p9 = Invoke-SINightly1900PipelineStart -Sql $sql -Zone $rz.Zone -Region $rz.Region -WhatIf:$wi
            if (@($p9.Lines).Count) { Step '9l. NIGHTLY 19:00 (the daily pipeline)' }
            foreach ($l in @($p9.Lines)) { if ($p9.Action -eq 'failed') { Warn $l } else { Info $l } }
        }
    } catch { Warn ("nightly schedule: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #830 THE REPORT-ROW COPY (setup/_shared/SI-ReportCopyDefault.ps1): the copy of the Risk Analysis report rows to Log Analytics
# reaches the new-install state (off) once -- what setup wrote is set off, what a person chose is kept. One plain line. Never
# fails the update.
function Invoke-SIUpdateReportCopy {
    if (-not (Get-Command -Name Invoke-SIReportCopyDefault -ErrorAction SilentlyContinue)) { return }
    try {
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        # parameterised statements on the Pro database, signed in with this update's own token (a new connection per call)
        $sql = {
            param([string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                Invoke-SIUpdateSqlBeat -What '9e. REPORT ROW COPY' -Action {
                    if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                }
            } finally { $cn.Dispose() }
        }   # dynamic scope: $proSrv, $proDb come from this function
        $r = Invoke-SIReportCopyDefault -Sql $sql -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($r.Lines).Count) { Step '9e. REPORT ROW COPY' }
        foreach ($l in @($r.Lines)) { if ($r.Action -eq 'failed') { Warn $l } else { Info $l } }
    } catch { Warn ("report rows: the copy to Log Analytics was not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# #842 THE SUMMARY VIEWS WRITTEN AGAIN AFTER AN UPDATE THAT CHANGED THEM (setup/_shared/SI-SummaryGroupsRebuild.ps1): collections
# whose Summary views were written from another definition than this release ships get ONE data sync queued in the pipeline's
# queue (it waits until no run is going), instead of waiting for the nightly run. Pro only. One plain line. Never fails the
# update; idempotent (nothing to write again = nothing queued, nothing said).
function Invoke-SIUpdateSummaryRebuild {
    $lib = Join-Path $PSScriptRoot '_shared/SI-SummaryGroupsRebuild.ps1'
    $defLib = Join-Path $solRoot 'engine/_shared/SI-SummaryGroupings.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not (Test-Path -LiteralPath $defLib)) { return }
    try {
        . $lib
        if (-not (Get-Command -Name Get-SISummaryGroupingDefinition -ErrorAction SilentlyContinue)) { . $defLib }
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        # the data lives in the Pro database unless the install keeps it in another one (as the data sync reads it)
        $dataSrv = & $gv 'SI_Pro_DataSqlServer'; $dataDb = & $gv 'SI_Pro_DataSqlDatabase'
        if (-not $dataSrv -or -not $dataDb) { $dataSrv = $proSrv; $dataDb = $proDb }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        if ($dataSrv -notmatch '\.') { $dataSrv = $dataSrv + '.database.windows.net' }
        $jobs = @($script:SISqlTierJobs)
        if ($rest) { try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $jobs = $v } } catch { } }
        $hasDataSync = [bool]@($jobs | Where-Object { [string]$_.name -eq 'caj-si-asset-datasync' }).Count
        # parameterised statements, signed in with this update's own token (a new connection per call). Live 2026-11-12: with no
        # time limit a statement here could keep a beaten update alive for ever -- it has a real one now (2 hours,
        # $script:SIUpdateSummaryTimeoutSeconds); a statement that reaches it is stopped, said as a warning, and the update goes on
        $open = {
            param([string]$Server, [string]$Database, [string]$Query, $Params)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$Server,1433;Database=$Database;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = $script:SIUpdateSummaryTimeoutSeconds
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                try {
                    Invoke-SIUpdateSqlBeat -What '9f. SUMMARY VIEWS' -Action {
                        $rd = $cmd.ExecuteReader()
                        try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                    }
                } catch {
                    # SqlClient's own timeout (error number -2), wherever PowerShell wrapped it
                    $e = $_.Exception; $timedOut = $false
                    while ($e) { if ($e -is [System.Data.SqlClient.SqlException] -and $e.Number -eq -2) { $timedOut = $true }; $e = $e.InnerException }
                    if ($timedOut) { throw ("a database statement of the summary views ran past its limit of {0} minutes and was stopped" -f [int]($script:SIUpdateSummaryTimeoutSeconds / 60)) }
                    throw
                }
            } finally { $cn.Dispose() }
        }
        $sql = { param([string]$Query, $Params, [string]$Mode) & $open $proSrv $proDb $Query $Params }        # dynamic scope: this function's values
        $dataSql = { param([string]$Query, $Params, [string]$Mode) & $open $dataSrv $dataDb $Query $Params }
        $r = Invoke-SISummaryGroupsRebuild -DataSql $dataSql -Sql $sql -Hash ([string](Get-SISummaryGroupingDefinition).Hash) -DataSyncInstalled $hasDataSync -WhatIf:(-not $Apply -or $DetectOnly) -FullRunFollows:([bool]$global:SI_UpdateFullRunFollows)
        if (@($r.Lines).Count) { Step '9f. SUMMARY VIEWS' }
        foreach ($l in @($r.Lines)) { if ($r.Action -eq 'failed') { Warn $l } else { Info $l } }
        $global:SI_UpdateSummaryRebuild = $r
    } catch { Warn ("summary views: whether they must be written again was not checked ({0}) -- the next data sync writes them; the next update checks again." -f $_.Exception.Message) }
}

# THE SHOWN RUN'S COPIES OF THE MERGED ASSETS CAUGHT UP (engine/_shared/data-sql/SI-DataPublishedRun.ps1, Invoke-SIPublishedCopyCatchUp;
# 2026-10-21: a publish that moved the pointer without refreshing the copies left the asset pages on a copy from before the CI
# lifecycle). A published run whose copies (sidata.CiPub, AssetPub, ...) are older than it is refreshed now by the database's
# own procedure (sidata.PublishedCopyCatchUp -> PublishedCopyRefreshAll: only what changed), in the data database -- existing
# installs correct themselves with no hand SQL. Pro only. One plain line only when they were stale. Never fails the update;
# idempotent (copies as new as the publish = nothing done, nothing said). No time limit on the statement: the refresh is as
# long as the data that changed.
function Invoke-SIUpdatePublishedCopy {
    $lib = Join-Path $solRoot 'engine/_shared/data-sql/SI-DataPublishedRun.ps1'
    if (-not (Test-Path -LiteralPath $lib)) { return }
    try {
        if (-not (Get-Command -Name Invoke-SIPublishedCopyCatchUp -ErrorAction SilentlyContinue)) { . $lib }
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        # the data lives in the Pro database unless the install keeps it in another one (as the data sync and the web app read it)
        $dataSrv = & $gv 'SI_Pro_DataSqlServer'; $dataDb = & $gv 'SI_Pro_DataSqlDatabase'
        if (-not $dataSrv -or -not $dataDb) { $dataSrv = $proSrv; $dataDb = $proDb }
        if ($dataSrv -notmatch '\.') { $dataSrv = $dataSrv + '.database.windows.net' }
        # parameterised statements on the data database, signed in with this update's own token (a new connection per call)
        $dataSql = {
            param([string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$dataSrv,1433;Database=$dataDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                Invoke-SIUpdateSqlBeat -What '9j. PUBLISHED COPIES' -Action {
                    if ($Mode -eq 'scalar') { return $cmd.ExecuteScalar() }
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                }
            } finally { $cn.Dispose() }
        }   # dynamic scope: $dataSrv, $dataDb come from this function
        # live 2026-11-09/10: without connections to hand out, the copies were refreshed by the database's procedure in ONE call
        # that never beat -- a long one is taken for a dead update. With them, the engine's range driver refreshes range by range,
        # re-checks every copy table each time (a cut-off refresh leaves none behind: CopiedAt moves only when all ten are done),
        # says its progress and beats this update's own row after every range (Invoke-SIUpdaterLockBeat).
        $dataInfo = { $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim(); @{ ConnectionString = "Server=tcp:$dataSrv,1433;Database=$dataDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"; AccessToken = $tok; CommandTimeout = 0 } }   # dynamic scope, as $dataSql (a closure could not see Get-SIAzureToken)
        $dataSql | Add-Member -NotePropertyName SIConnectionInfo -NotePropertyValue $dataInfo
        # #1357 (live 2026-11-25, the largest install: 4,520 ranges in 6,746 s with no line until the end): the step's header
        # is said when the refresh STARTS (its first beat or its first line -- the step header beats the update's rows at
        # once and tells the watch which step is working), and the driver's own lines (a progress line a minute, one per
        # copy, a transient retry) are said as they come, the same lines the pipeline runner writes. The catch-up's own
        # closing line stays the one line after the call. Copies that are current: nothing is said, as before.
        $copySaid = @{ Header = $false }
        $copyHeader = { if (-not $copySaid.Header) { $copySaid.Header = $true; Step '9j. PUBLISHED COPIES' } }
        $copyLog = {
            param([string]$Level, [string]$Message)
            if ($Message -match "^(the merged assets' pages|the copies of the merged assets could not)") { return }   # said after the call (its Lines)
            & $copyHeader
            if ($Level -eq 'WARN') { Warn $Message } else { Info $Message }
        }
        $copyBeat = { & $copyHeader; if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What '9j. PUBLISHED COPIES' } }
        # live 2026-11-12: ONE long wave of ranges (its statements run on connections of their own, the update waits for all) beat
        # only after it ended -- the wave runs under the background beat as well (a release whose engine driver takes no -Wave:
        # the call as before)
        $copyWave = @{}
        if ((Get-Command -Name Invoke-SIPublishedCopyCatchUp).Parameters.ContainsKey('Wave')) {
            $copyWave['Wave'] = { param($info, $ranges) Invoke-SIUpdateSqlBeat -What '9j. PUBLISHED COPIES' -Action { Invoke-SIPublishedCopyRangeWave -Info $info -Ranges $ranges } }
        }
        $r = Invoke-SIPublishedCopyCatchUp -Invoke $dataSql -WhatIf:(-not $Apply -or $DetectOnly) -Log $copyLog -Beat $copyBeat @copyWave
        if (@($r.Lines).Count) { & $copyHeader }
        foreach ($l in @($r.Lines)) { if ($r.Action -in @('failed', 'held')) { Warn $l } else { Info $l } }
        $global:SI_UpdatePublishedCopy = $r
    } catch { Warn ("published copies: not checked ({0}) -- the update goes on; the pipeline runner checks them on its next wake-up." -f $_.Exception.Message) }
}

# #855 THE KEY FIGURES WORKED OUT AGAIN RIGHT AFTER AN UPDATE THAT CHANGED THEM (owner 2026-10-21: "can we then auto-fix the data
# ... without running the full pipe" / "the trust of devices, executive numbers etc are important"): the newest complete
# collections whose figures lack this release's marker (Get-SIDataUnfiguredSql) are figured again HERE, with the engine's own
# statement (engine/pro-data/_shared/SI-DataKeyFigures.ps1) and the install's own protection-score settings -- no pipeline
# run, no data sync. Pro only. Bounded (the newest 4, a time budget); what is left the next data sync figures. One plain line.
# Never fails the update; idempotent (every collection carries the marker = nothing to do, nothing said).
function Invoke-SIUpdateKeyFigures {
    $lib = Join-Path $solRoot 'engine/pro-data/_shared/SI-DataKeyFigures.ps1'
    $psLib = Join-Path $solRoot 'engine/_shared/SI-ProtectionScore.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not (Test-Path -LiteralPath $psLib)) { return }
    try {
        . $psLib; . $lib
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        $dataSrv = & $gv 'SI_Pro_DataSqlServer'; $dataDb = & $gv 'SI_Pro_DataSqlDatabase'
        if (-not $dataSrv -or -not $dataDb) { $dataSrv = $proSrv; $dataDb = $proDb }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        if ($dataSrv -notmatch '\.') { $dataSrv = $dataSrv + '.database.windows.net' }
        # parameterised statements, signed in with this update's own token (a new connection per call); 'scalar' = the first
        # column of the first row, as the data sync's seam answers it
        $open = {
            param([string]$Server, [string]$Database, [string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$Server,1433;Database=$Database;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                Invoke-SIUpdateSqlBeat -What '9i. KEY FIGURES' -Action {
                    if ($Mode -eq 'scalar') { $v = $cmd.ExecuteScalar(); if ($v -is [DBNull]) { return $null }; return $v }
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                }
            } finally { $cn.Dispose() }
        }
        # the beat for the closure below (a closure runs in a scope of its own and does not see this script's functions)
        $sqlBeat = ${function:Invoke-SIUpdateSqlBeat}
        $dataSql = {
            param([string]$Query, $Params, [string]$Mode, [scriptblock]$OnRow)
            if ($Mode -ne 'session') { return (& $open $dataSrv $dataDb $Query $Params $Mode) }
            # NO TIME LIMIT (owner 2026-10-22: "i accept no limits"): the key figures of a large collection run as steps on ONE
            # connection (plain batches, so the #temp tables live between them), each step with no command time limit and a
            # progress line (Invoke-SIDataKeyFiguresStepped)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $scn = New-Object System.Data.SqlClient.SqlConnection
            $scn.ConnectionString = "Server=tcp:$dataSrv,1433;Database=$dataDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $scn.AccessToken = $tok
            try {
                $scn.Open()
                $sqlBeat = $sqlBeat   # a local copy: .GetNewClosure() keeps only this scope's variables
                $run = {
                    param([string]$StepSql, [string]$StepMode)
                    $sc = $scn.CreateCommand(); $sc.CommandText = $StepSql; $sc.CommandTimeout = 0
                    & $sqlBeat -What '9i. KEY FIGURES' -Action {
                        if ($StepMode -eq 'scalar') { $v = $sc.ExecuteScalar(); if ($v -is [DBNull]) { return $null }; return $v }
                        if ($StepMode -eq 'reader') {
                            $rd = $sc.ExecuteReader()
                            try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                            return
                        }
                        [void]$sc.ExecuteNonQuery()
                    }
                }.GetNewClosure()
                & $OnRow $run
            } finally { $scn.Dispose() }
        }
        $dataSql | Add-Member -NotePropertyName SISqlSession -NotePropertyValue $true
        # #1226 (SCALE-3 A): THE SAME BUILD RULE AS THE DATA SYNC (engine/_shared/data-sql/SI-DataBuildRule.ps1) -- a collection
        # that is not trusted, or one never built beside a newer trusted one, is never figured here either. Read once; a rule
        # that cannot be read = off (every complete collection, as before) and said.
        $ruleLib = Join-Path $solRoot 'engine/_shared/data-sql/SI-DataBuildRule.ps1'
        if (Test-Path -LiteralPath $ruleLib) {
            . $ruleLib
            try { Set-SIDataBuildReady -Answer (& $dataSql (Get-SIDataBuildReadySql) @{} 'scalar') }
            catch { Set-SIDataBuildReady -Answer 0; Info ("key figures: the build rule could not be read ({0}) -- every complete collection counts" -f $_.Exception.Message) }
        }
        # the install's own protection-score settings (the Settings page's value, else the config's): a list is kept as one
        # comma-separated value, as the score's reader takes it
        $names = @('SI_ProtectionScore_TierShares', 'SI_ProtectionScore_SeverityPoints', 'SI_ProtectionScore_MinorPointsCap', 'SI_ProtectionScore_GraceDays_Device', 'SI_ProtectionScore_GraceDays_Identity',
                   'SI_ProtectionScore_GraceDays_CloudResource', 'SI_ProtectionScore_GraceDays_PublicIp', 'SI_PatchCycle_CatchUpDays',
                   # #859: the key figures' windows (Get-SIKeyFigureWindowSettings) -- figured again with the install's own values
                   'SI_KeyFigures_RecentDays', 'SI_KeyFigures_MeanTimeToFixDays', 'SI_KeyFigures_StaleAdminDays', 'SI_KeyFigures_CveAgeBands',
                   # #860: the grace of the findings that are not patches (default 0) -- the refigure of existing installs uses them
                   'SI_ProtectionScore_OtherGraceDays_Device', 'SI_ProtectionScore_OtherGraceDays_Identity', 'SI_ProtectionScore_OtherGraceDays_CloudResource', 'SI_ProtectionScore_OtherGraceDays_PublicIp')
        $settings = @{}
        foreach ($n in $names) { $v = & $gv $n; if ($v) { $settings[$n] = $v } }
        try {
            $q = "IF OBJECT_ID('cfg.Setting') IS NOT NULL SELECT Name, ValueJson FROM cfg.Setting WHERE Scope = N'solution' AND Name IN (" + ((0..($names.Count - 1) | ForEach-Object { '@n' + $_ }) -join ', ') + ');'
            $p = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $p['n' + $i] = $names[$i] }
            foreach ($r in @(& $open $proSrv $proDb $q $p 'reader')) {
                $raw = [string]$r.ValueJson; if (-not $raw.Trim()) { continue }
                $v = $raw; try { $v = ConvertFrom-Json -InputObject $raw } catch { $v = $raw }
                if ($null -eq $v) { continue }
                $t = if ($v -is [System.Array]) { (@($v) | ForEach-Object { "$_".Trim() }) -join ',' } elseif ($v -is [double] -or $v -is [decimal]) { $v.ToString([Globalization.CultureInfo]::InvariantCulture) } else { "$v".Trim() }
                if ($t) { $settings[[string]$r.Name] = $t }
            }
        } catch { Info ("key figures: the Settings page's protection-score values could not be read ({0}) -- the config's values count" -f $_.Exception.Message) }
        if ($settings.ContainsKey('SI_PatchCycle_CatchUpDays')) { $global:SI_PatchCycle_CatchUpDays = $settings['SI_PatchCycle_CatchUpDays'] }
        if (-not $Apply -or $DetectOnly) {
            $n = @(& $dataSql (Get-SIDataUnfiguredSql) @{} 'reader').Count
            if ($n) { Step '9i. KEY FIGURES'; Info ("key figures: {0} collection(s) would be figured again with this release's figures" -f $n) }
            return
        }
        # #1406 (live 2026-11-26): the progress lines are said AS THEY COME (a range read, each step's time) -- never held until
        # the end: a long collection shows where its time goes, and every line is a sign of life of the update
        $kfSaid = @{ Header = $false }
        $kfLog = { param($l, $m)
            if (-not $kfSaid.Header) { $kfSaid.Header = $true; Step '9i. KEY FIGURES' }
            if ($l -eq 'WARN') { Warn $m } else { Info $m } }
        $r = Invoke-SIDataKeyFigures -Invoke $dataSql -Settings $settings -BudgetSeconds 900 -Log $kfLog
        if ([string]$r.Status -eq 'ok' -and [int]$r.Collections -eq 0) { return }
        if (-not $kfSaid.Header) { Step '9i. KEY FIGURES' }
        $global:SI_UpdateKeyFigures = $r
    } catch { Warn ("key figures: they were not worked out again ({0}) -- the update goes on; the next data sync works them out." -f $_.Exception.Message) }
}

# the update's parameterised statements on the Pro database, signed in with its own token (a new connection per call) --
# ONE definition for the steps that hand a -Sql seam on (9k, 9m, 9n, 9o); $proSrv / $proDb are the calling step's (dynamic scope)
$script:SIUpdateProSql = {
    param([string]$Query, $Params, [string]$Mode)
    $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
    if (-not $tok) { throw 'no access token for the database' }
    $cn = New-Object System.Data.SqlClient.SqlConnection
    $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
    $cn.AccessToken = $tok
    try {
        $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
        if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
        # $sqlStep: the calling step's name (dynamic scope), for the beat's log line
        Invoke-SIUpdateSqlBeat -What "$sqlStep" -Action {
            if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
            $rd = $cmd.ExecuteReader()
            try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; [pscustomobject]$o } } finally { $rd.Dispose() }
        }
    } finally { $cn.Dispose() }
}

# #865 SI'S OWN SQL CLOSE-LOOP TARGET ALWAYS ON (setup/_shared/SI-OwnSqlConnector.ps1; owner 2026-10-21: "for the sql it should
# be on always"): the connector of kind sql + direction vulnerability (`vulnerability-sql`, SecurityInsight's own record of every
# vulnerability's lifecycle -- Changes & trends) that is in test mode or cannot create / close is set to apply, create and
# close, with its cfg.ChangeLog row, read back. ServiceNow / REST connectors and the SQL CMDB hand-off are never touched.
# Pro only (the Pro database). On every update (nothing to do: nothing said). Never fails the update. -DetectOnly: the plan.
function Invoke-SIUpdateOwnSqlConnector {
    if (-not (Get-Command -Name Invoke-SIOwnSqlConnectorOn -ErrorAction SilentlyContinue)) { return }
    try {
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        # parameterised statements on the Pro database, signed in with this update's own token (a new connection per call)
        $sqlStep = '9k. OWN SQL TARGET'; $sql = $script:SIUpdateProSql   # dynamic scope: $proSrv, $proDb, $sqlStep come from this function
        # a missing one is created only where the ticket step is part of the program (the Community edition has none)
        if (-not (Get-Command -Name Get-SIProPartPath -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine/_shared/SI-ProParts.ps1') }
        $own = @{}
        if ((Get-SIProPartPath -Root $solRoot -Name 'cmdb.vulnloop') -and (Get-SIUpdateRecordedEdition) -ne 'community') { $own = @{ Server = $proSrv; Database = $proDb } }
        $r = Invoke-SIOwnSqlConnectorOn -Sql $sql @own -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($r.Lines).Count) { Step '9k. OWN SQL TARGET' }
        foreach ($l in @($r.Lines)) { if ($r.Action -eq 'failed') { Warn $l } else { Info $l } }
        $global:SI_UpdateOwnSqlConnector = $r
    } catch { Warn ("connectors: SecurityInsight's own SQL vulnerability target was not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# #1021 THE SUPPORT GRANT (setup/_shared/SI-SupportGrantUpdate.ps1; rule: existing installs reach the new-install state): the
# queue si-support-requests the Invardia Support session puts its request on (made, read back); no consent is derived here
# (2026-11-27: the level comes only from Invardia's GET /api/support/consent, applied by the updater). The job itself comes from the
# missing-jobs step; #1154: the job started by its queue (read back); #1832: no right of the Support app is taken
# away. Signing the procedures, the Support app's read-only user and its queue role need rights the updater does not have --
# the one Support-session step per install (setup\Install-SISupportGrantProcedure.ps1). Pro only. Silent when there is
# nothing to do. Never fails the update. -DetectOnly: the plan.
function Invoke-SIUpdateSupportGrant {
    $lib = Join-Path $PSScriptRoot '_shared/SI-SupportGrantUpdate.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        $wi = (-not $Apply -or $DetectOnly)
        $lines = New-Object System.Collections.Generic.List[object]
        $q = Invoke-SISupportGrantQueueEnsure -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Account (& $gv 'SI_StorageAccount') -WhatIf:$wi
        if ($q.Line) { $lines.Add(@($q.Action, $q.Line)) }
        $sqlStep = '9p. SUPPORT ACCESS'; $sql = $script:SIUpdateProSql   # dynamic scope: $proSrv, $proDb, $sqlStep come from this function
        # 2026-11-27 (Invardia, ROOT-RIGHTS-1 review): NO consent is derived from the Support app's Key Vault role any more --
        # the level comes only from Invardia's GET /api/support/consent, which the updater applies (SI-SupportPortalConsent.ps1)
        # #1154 (framework §5.5): the support grant job started by its queue (read back) -- the same step the updater runs on
        # every run. #1832: the Support app's rights are never taken away here
        if (Get-Command -Name Invoke-SISupportGrantQueueTrigger -ErrorAction SilentlyContinue) {
            $sgArm = { param([string]$Method, [string]$Path, $Body)
                $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 30 -Compress } else { $Body }
                Invoke-SIRestJson -Rest $rest -Method $Method -Uri ('https://management.azure.com' + $Path) -Body $b -Headers @{ 'Content-Type' = 'application/json' } -AllowNotFound:($Method -eq 'GET') }
            $tr = Invoke-SISupportGrantQueueTrigger -Arm $sgArm -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -StorageAccount (& $gv 'SI_StorageAccount') -WhatIf:$wi
            foreach ($l in @($tr.Lines)) { $lines.Add(@($(if ($l.Level -eq 'warn') { 'failed' } else { 'done' }), $l.Text)) }
        }
        if ($lines.Count) { Step '9p. SUPPORT ACCESS (just in time)' }
        foreach ($l in $lines) { if ($l[0] -eq 'failed') { Warn $l[1] } else { Info $l[1] } }
    } catch { Warn ("support access: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# #903 ONE SERVICENOW CONNECTOR FEEDS BOTH DATA-OUT OUTPUTS (setup/_shared/SI-SnowDataOutConnector.ps1; owner 2026-10-26: "if
# active they should be part of the data out for both cmdb and vulnerability"): the connector the ServiceNow data out used
# before becomes the data-out connector (or one is made from the secret names in use) -- keeping exactly what is sent, said,
# with its cfg.ChangeLog rows, read back. Pro only. Never fails the update. -DetectOnly: the plan.
function Invoke-SIUpdateSnowDataOut {
    if (-not (Get-Command -Name Invoke-SISnowDataOutConnectorOn -ErrorAction SilentlyContinue)) { return }
    try {
        # the engine's own reading of a connector row (which connector data out used before), when this tree carries it
        if (-not (Get-Command -Name Join-SIProPartPath -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'engine', '_shared', 'SI-ProParts.ps1')) }   # PUB-6: the ONE seam
        $connLib = Join-SIProPartPath -Root (Split-Path -Parent $PSScriptRoot) -Name 'cmdb.connector'
        if (-not (Get-Command -Name ConvertFrom-SIConnectorRow -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $connLib)) { try { . $connLib } catch { } }
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        $sqlStep = '9m. SERVICENOW DATA OUT'; $sql = $script:SIUpdateProSql   # dynamic scope: $proSrv, $proDb, $sqlStep come from this function
        $r = Invoke-SISnowDataOutConnectorOn -Sql $sql -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($r.Lines).Count -or @($r.Warnings).Count) { Step '9m. SERVICENOW DATA OUT' }
        foreach ($l in @($r.Lines)) { if ($r.Action -eq 'failed') { Warn $l } else { Info $l } }
        foreach ($w in @($r.Warnings)) { Warn $w }
        $global:SI_UpdateSnowDataOut = $r
    } catch { Warn ("connectors: the ServiceNow data-out connector was not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# #912 THE SERVICENOW STAGING STATUS TABLE (setup/_shared/SI-SnowStagingStatus.ps1): an install that already sends to ServiceNow
# gets SI_DataOut_ServiceNowStagingStatusTable EMPTY, once (its rows go as before, with a warning) -- the table is created in the
# customer's ServiceNow first. Pro only. Never fails the update. -DetectOnly: the plan.
function Invoke-SIUpdateSnowStagingStatus {
    if (-not (Get-Command -Name Invoke-SISnowStagingStatusUpdate -ErrorAction SilentlyContinue)) { return }
    try {
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        $sqlStep = '9n. SERVICENOW STAGING STATUS'; $sql = $script:SIUpdateProSql   # dynamic scope: $proSrv, $proDb, $sqlStep come from this function
        $r = Invoke-SISnowStagingStatusUpdate -Sql $sql -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($r.Lines).Count -or @($r.Warnings).Count) { Step '9n. SERVICENOW STAGING STATUS' }
        foreach ($l in @($r.Lines)) { if ($r.Action -eq 'failed') { Warn $l } else { Info $l } }
        foreach ($w in @($r.Warnings)) { Warn $w }
        $global:SI_UpdateSnowStagingStatus = $r
    } catch { Warn ("ServiceNow: the staging status setting was not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# #914 ONE ROUTE INTO SERVICENOW (setup/_shared/SI-SnowOneRoute.ps1): the older push's settings are named ONCE in this log and
# left in place (never deleted). Pro only. Never fails the update. -DetectOnly: the plan.
function Invoke-SIUpdateSnowOneRoute {
    if (-not (Get-Command -Name Invoke-SISnowOneRouteUpdate -ErrorAction SilentlyContinue)) { return }
    try {
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        $sqlStep = '9o. SERVICENOW ONE ROUTE'; $sql = $script:SIUpdateProSql   # dynamic scope: $proSrv, $proDb, $sqlStep come from this function
        $r = Invoke-SISnowOneRouteUpdate -Sql $sql -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($r.Lines).Count -or @($r.Warnings).Count) { Step '9o. SERVICENOW ONE ROUTE' }
        foreach ($l in @($r.Lines)) { Info $l }
        foreach ($w in @($r.Warnings)) { Warn $w }
        $global:SI_UpdateSnowOneRoute = $r
    } catch { Warn ("ServiceNow: the older push's settings were not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# THE PIPELINE A NEW INSTALL GETS (#754, #748; setup/_shared/SI-PipelineLayout.ps1): the stored pipeline (cfg.JobFlow) gets
# the current layout -- Risk Analysis Summary and Detailed side by side -- where it is still on the default layout of its own
# level, and the verification service (the daily data health check) where its job is installed and the pipeline lacks it.
# One parameterised UPDATE only while nobody saved the pipeline meanwhile, read back, idempotent. Pro only (the database).
# Never fails the update.
function Invoke-SIUpdatePipelineLayout {
    $lib = Join-Path $PSScriptRoot '_shared/SI-PipelineLayout.ps1'
    if (-not (Test-Path -LiteralPath $lib)) { return }
    try {
        . $lib
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return }
        if ($proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        # the install's jobs (after the missing jobs were made): the required step is added only where its job exists
        $jobs = @($script:SISqlTierJobs)
        if ($rest) { try { $v = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName); if ($v.Count) { $jobs = $v } } catch { } }
        $installed = @($jobs | ForEach-Object { [string]$_.name } | Where-Object { $_ -like 'caj-si-*' })
        if (-not $installed.Count) { return }
        # parameterised statements on the Pro database, signed in with this update's own token (a new connection per call)
        $sql = {
            param([string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { $pv })) } }
                Invoke-SIUpdateSqlBeat -What '9d. PIPELINE LAYOUT' -Action {
                    if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                }
            } finally { $cn.Dispose() }
        }   # dynamic scope: $proSrv, $proDb come from this function
        $r = Invoke-SIPipelineLayout -Sql $sql -Installed $installed -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($r.Lines).Count) { Step '9d. PIPELINE LAYOUT' }
        foreach ($l in @($r.Lines)) { if ($r.Action -eq 'failed') { Warn $l } else { Info $l } }
        $global:SI_UpdatePipelineLayout = $r
        # #636: the scheduled management summary reports of the Summary report's data show the Detailed report's once the Summary step is off
        $m = Invoke-SIMgmtReportsDetailed -Sql $sql -WhatIf:(-not $Apply -or $DetectOnly)
        if (@($m.Lines).Count -and -not @($r.Lines).Count) { Step '9d. PIPELINE LAYOUT' }
        foreach ($l in @($m.Lines)) { if ($m.Action -eq 'failed') { Warn $l } else { Info $l } }
    } catch { Warn ("pipeline layout: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# THE NAMES PEOPLE READ (setup/_shared/SI-DisplayNames.ps1; framework 12.11c item 5, #655; owner: "if a resource can be renamed,
# we do that. if not, we keep for now, display names are updated"). An existing install's directory objects get the names a new
# install gets: the engine's application "SecurityInsight" -> "SecurityInsight Engine", the web app's sign-in application
# "SecurityInsight Management" -> "SecurityInsight", the SQL admin group "grp-si-sql-admins" shown as "SecurityInsight SQL
# admins" -- only from SecurityInsight's earlier default, each found by its id, read back, put back on failure, recorded (never
# twice). Azure resources keep their names. SI_Update_RenameDisplayNames is ON by default (owner 2026-10-18: "everything that we
# can rename, must follow agreed naming. consistent" -- every existing install reaches the names a new install gets): the Pro
# database's value (the Settings page) first, then the config, then the job's variable; $false = one line per rename it WOULD
# make, nothing changed. It renames only where the record of earlier renames can be kept and read (the Pro database): without
# it, the plan only. Without the rights (the update's identity usually may not change an application or a role-assignable
# group) it says so in one plain line and names setup\Set-SIDisplayNames.ps1 for an administrator -- no right is ever granted
# here. Never fails the update.
function Invoke-SIUpdateDisplayNames {
    $lib = Join-Path $PSScriptRoot '_shared/SI-DisplayNames.ps1'
    if (-not (Test-Path -LiteralPath $lib) -or -not $rest) { return }
    try {
        . $lib
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $rg = $target.ResourceGroupName
        # the web app's sign-in application: the client id its web app signs in with (the install record's name, then today's, then the new)
        $webAppId = ''
        $namesLib = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'engine', '_shared', 'SI-InstallNames.ps1')
        $webNames = if (Test-Path -LiteralPath $namesLib) { . $namesLib; @(Get-SIInstallNameCandidates -Role web) } else { @('ca-si-management') }
        foreach ($wn in @(@($webNames) + @('ca-si-web') | Select-Object -Unique)) {
            $app = $null
            try { $app = Invoke-SIRestJson -Rest $rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}' -f $sub, $rg, $wn) -ApiVersion '2025-07-01') -AllowNotFound -What 'reading the web app' } catch { $app = $null }
            if (-not $app) { continue }
            foreach ($c in @($app.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and [string]$e.name -eq 'AzureAd__ClientId' -and [string]$e.value -match '^[0-9a-fA-F-]{36}$') { $webAppId = [string]$e.value } } }
            if ($webAppId) { break }
        }
        $engineAppId = & $envOr 'SI_SPN_AppId'; if (-not $engineAppId) { $engineAppId = & $gv 'SI_SPN_AppId' }
        if ($engineAppId -notmatch '^[0-9a-fA-F-]{36}$') { $engineAppId = '' }
        # the SQL admin group = the Pro SQL server's Entra admin (its sid)
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        $adminSid = ''; $adminLogin = ''; $adminTid = ''; $adminPath = ''
        if ($proSrv) {
            try {
                $srv = Invoke-SIRestJson -Rest $rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}' -f $sub, $rg, $proSrv.Split('.')[0]) -ApiVersion '2021-11-01') -AllowNotFound -What 'reading the database server'
                if ($srv -and $srv.properties -and $srv.properties.PSObject.Properties['administrators'] -and $srv.properties.administrators) {
                    $adminSid = [string]$srv.properties.administrators.sid; $adminLogin = [string]$srv.properties.administrators.login; $adminTid = [string]$srv.properties.administrators.tenantId
                    $adminPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}/administrators/ActiveDirectory' -f $sub, $rg, $proSrv.Split('.')[0]
                }
            } catch { }
        }
        if (-not $webAppId -and -not $engineAppId -and -not $adminSid) { return }
        $graph = {
            param([string]$Method, [string]$Uri, $Body)
            Invoke-SIRestJson -Rest $rest -Method $Method -Uri $Uri -Body $Body -Resource 'https://graph.microsoft.com/' -Headers @{ 'Content-Type' = 'application/json' }
        }
        # the record of earlier renames (never twice): cfg.InstallState 'DisplayNames' in the Pro database
        if ($proSrv -and $proSrv -notmatch '\.') { $proSrv = $proSrv + '.database.windows.net' }
        $sql = {
            param([string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $null = $cmd.Parameters.AddWithValue('@' + $k, [string]$Params[$k]) } }
                Invoke-SIUpdateSqlBeat -What '12. DISPLAY NAMES' -Action {
                    if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
                    $cmd.ExecuteScalar()
                }
            } finally { $cn.Dispose() }
        }   # dynamic scope: $proSrv, $proDb come from this function
        # the switch: the Pro database's value (the web app's Settings page) first, then the config, then the job's variable --
        # not set anywhere = ON (the default)
        $switchValues = @{}
        if ($globals.ContainsKey('SI_Update_RenameDisplayNames')) { $switchValues['SI_Update_RenameDisplayNames'] = $globals['SI_Update_RenameDisplayNames'] }
        if ($proSrv -and $proDb) { try { $sv = [string](& $sql (Get-SIDisplayNameSettingSql) $null 'scalar'); if ("$sv".Trim()) { $switchValues['SI_Update_RenameDisplayNames'] = $sv } } catch { } }
        $on = Test-SIDisplayNameRenameOn -Values $switchValues
        $wi = (-not $Apply -or $DetectOnly -or -not $on)
        $record = @{}; $recordRead = $false
        if ($on -and $proSrv -and $proDb) { try { $record = ConvertFrom-SIDisplayNamesRecord -Value ([string](& $sql (Get-SIDisplayNamesRecordSql -Read) $null 'scalar')); $recordRead = $true } catch { $record = @{} } }
        $plan = @(Get-SIDisplayNamePlan -Graph $graph -WebAppId $webAppId -EngineAppId $engineAppId -SqlAdminSid $adminSid -SqlAdminLogin $adminLogin -Done $record)
        # off: only what it WOULD rename (and what is held); a read this identity may not make is said only when the switch is on.
        # framework NAMING (groups): the SQL admin group's standard name restored where an earlier update renamed it
        $shown = @('rename', 'held', 'restore', 'restore-login'); if ($on) { $shown += 'unchecked' }
        $todo = @($plan | Where-Object { $shown -contains $_.Action })
        if (-not $todo.Count) { return }
        Step '12. DISPLAY NAMES'
        if (-not $on) { Info 'SI_Update_RenameDisplayNames is off: nothing is renamed; this is what the update would do.' }
        # an install whose record could not be read is never renamed by the update (the record keeps it from renaming twice)
        if (-not $wi -and $proSrv -and $proDb -and -not $recordRead) { $wi = $true; Info 'the record of earlier renames could not be read from the Pro database -- nothing is renamed in this run.' }
        # no Pro database = no record: the update could rename an object twice, so it only says what it would rename
        if (-not $wi -and -not ($proSrv -and $proDb)) { $wi = $true; Info 'this install has no Pro database to record renames in -- nothing is renamed by the update; an administrator renames with setup\Set-SIDisplayNames.ps1 -Apply.' }
        # the SQL server's Entra admin login text follows the group's name: the same PUT (same sid) the identity-names step makes
        $armCall = { param([string]$Method, [string]$Path, $Body) Invoke-SIRestJson -Rest $rest -Method $Method -Uri (Get-SIArmUri -Path $Path -ApiVersion '2021-11-01') -Body $Body -What 'the SQL server''s Entra admin' }
        $setLogin = if ($adminPath) { { param([string]$Name) Set-SISqlAdminLoginText -Arm $armCall -AdminPath $adminPath -Sid $adminSid -TenantId $adminTid -Name $Name } } else { $null }
        $r = Invoke-SIDisplayNameRenames -Graph $graph -Plan $plan -Apply:(-not $wi) -SetSqlAdminLogin $setLogin
        foreach ($it in @($r.Items | Where-Object { $_.Action -notin 'rename', 'restore', 'restore-login' -and $shown -contains $_.Action })) { Info $it.Line }
        # a missing right is the customer's action (one plain line), not a warning of the update
        foreach ($it in @($r.Items | Where-Object { $_.Action -in 'rename', 'restore', 'restore-login' })) { if ($it.State -in 'failed', 'put-back-failed') { Warn $it.Line } else { Info $it.Line } }
        if ($r.Renamed -gt 0 -and $proSrv -and $proDb) {
            try { $null = & $sql (Get-SIDisplayNamesRecordSql) @{ Value = (Merge-SIDisplayNamesRecord -Current $record -Done $r.Done); By = 'update' } 'nonquery' }
            catch { Warn ("display names: renamed, but the record could not be written ({0}) -- the next update reads the new names and leaves them." -f $_.Exception.Message) }
        }
    } catch { Warn ("display names: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
# #852 THE SIGN-IN FRONT'S STORE (pro-management/deploy/SI-SigninFrontStore.ps1; step 9g in the help above): the key, the
# identity's right on it, its database user, its schema and CREATE TABLE -- each only when missing, read back; the front's
# settings handed to this run's front roll only when everything reads back. Never fails the update.
function Invoke-SIUpdateSigninStore {
    $global:SI_SigninFrontStoreEnv = $null
    $planLib = [IO.Path]::Combine($solRoot, 'pro-management', 'deploy', 'SI-SigninFrontPlan.ps1')
    $storeLib = [IO.Path]::Combine($solRoot, 'pro-management', 'deploy', 'SI-SigninFrontStore.ps1')
    if (-not $rest -or -not (Test-Path -LiteralPath $planLib) -or -not (Test-Path -LiteralPath $storeLib)) { return $null }
    try {
        . $planLib
        if (-not (Get-Command -Name Invoke-SISigninFrontStore -ErrorAction SilentlyContinue)) { . $storeLib }
        $envOr = { param($n) $v = [Environment]::GetEnvironmentVariable($n); if ("$v".Trim()) { "$v".Trim() } else { '' } }
        $gv = { param($n) if ($globals.ContainsKey($n) -and "$($globals[$n])".Trim()) { "$($globals[$n])".Trim() } else { '' } }
        $proSrv = & $envOr 'SI_UPDATER_PRO_SQL_SERVER'; if (-not $proSrv) { $proSrv = & $gv 'SI_ProSqlServer' }
        $proDb = & $envOr 'SI_UPDATER_PRO_SQL_DATABASE'; if (-not $proDb) { $proDb = & $gv 'SI_ProSqlDatabase' }
        if (-not $proSrv -or -not $proDb) { return $null }   # no database recorded (either edition): no web app, no front
        $proSrv = Get-SISigninStoreSqlFqdn -Server $proSrv
        $kvName = & $envOr 'SI_UPDATER_KEY_VAULT'; if (-not $kvName) { $kvName = & $gv 'SI_KeyVaultName' }
        $rg = $target.ResourceGroupName
        # the web app (the install record's name, then today's) and its identity -- the front's identity
        $namesLib = [IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallNames.ps1')
        $webNames = if (Test-Path -LiteralPath $namesLib) { . $namesLib; @(Get-SIInstallNameCandidates -Role web) } else { @('ca-si-management') }
        $app = $null; $webName = ''
        foreach ($wn in @(@($webNames) + @('ca-si-management') | Where-Object { $_ } | Select-Object -Unique)) {
            try { $app = Invoke-SIRestJson -Rest $rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}' -f $sub, $rg, $wn) -ApiVersion '2025-07-01') -AllowNotFound -What 'reading the web app' } catch { $app = $null }
            if ($app) { $webName = $wn; break }
        }
        if (-not $app) { return $null }
        if ((Get-SISigninFrontChoice -App $app) -eq 'own') { return $null }   # its own sign-in, chosen: no front to prepare for
        # SECURE-WEB-1: Microsoft's built-in sign-in is on (SI_Web_BuiltInAuth=1): no front runs, so its store (the key
        # signin-front-dp and the web identity's right on it) is not prepared -- the updater has taken that right away
        $builtIn = $false
        foreach ($c0 in @($app.properties.template.containers)) { foreach ($e0 in @($c0.env)) { if ($e0 -and [string]$e0.name -eq 'SI_Web_BuiltInAuth' -and "$($e0.value)".Trim() -eq '1') { $builtIn = $true } } }
        if ($builtIn) { Info ('sign-in front store: {0} signs users in with Microsoft''s built-in sign-in -- no sign-in front, nothing to prepare' -f $webName); return $null }
        Step '9g. SIGN-IN FRONT STORE'
        if (-not $kvName) { Warn ('sign-in front store: the install''s Key Vault is not known here (SI_UPDATER_KEY_VAULT / SI_KeyVaultName) -- not checked; the front keeps what it runs.'); return $null }
        $id = Get-SISigninFrontWebIdentity -App $app
        if (-not $id) { Warn ('sign-in front store: {0} has no single user-assigned managed identity to give the store to -- not checked.' -f $webName); return $null }
        $arm = {
            param([string]$Method, [string]$Path, $Body)
            $u = if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }
            Invoke-SIRestJson -Rest $rest -Method $Method -Uri $u -Body $Body -AllowNotFound -What ('{0} {1}' -f $Method, ($Path -replace '\?.*$', ''))
        }
        # parameterised statements on the Pro database, signed in with this update's own token (a new connection per call)
        $sql = {
            param([string]$Query, $Params, [string]$Mode)
            $tok = ([string](Get-SIAzureToken -Resource 'https://database.windows.net/')).Trim()
            if (-not $tok) { throw 'no access token for the database' }
            $cn = New-Object System.Data.SqlClient.SqlConnection
            $cn.ConnectionString = "Server=tcp:$proSrv,1433;Database=$proDb;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;"
            $cn.AccessToken = $tok
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 0
                if ($Params) { foreach ($k in @($Params.Keys)) { $pv = $Params[$k]; $null = $cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $pv) { [DBNull]::Value } else { [string]$pv })) } }
                Invoke-SIUpdateSqlBeat -What '9g. SIGN-IN FRONT STORE' -Action {
                    if ($Mode -eq 'nonquery') { return $cmd.ExecuteNonQuery() }
                    $rd = $cmd.ExecuteReader()
                    try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $rd.GetValue($i) }; [pscustomobject]$o } } finally { $rd.Dispose() }
                }
            } finally { $cn.Dispose() }
        }   # dynamic scope: $proSrv, $proDb come from this function
        $wi = (-not $Apply -or $DetectOnly)
        # SI #1268: the front identity's database user is made by the database setup job caj-si-dbinit (the SQL admin), never
        # as this update -- the updater holds no ALTER ANY USER; read back by Invoke-SISigninFrontStore
        $userMaker = { param($ClientId, $UserName) Invoke-SISigninStoreUserViaDbInit -Arm $arm -SIRoot $solRoot -SubscriptionId $sub -ResourceGroup $rg }
        $r = Invoke-SISigninFrontStore -Arm $arm -Sql $sql -SubscriptionId $sub -ResourceGroup $rg -VaultName $kvName -SqlServer $proSrv -SqlDatabase $proDb `
                 -Identity $id -Apply:(-not $wi) -Log { param($m) Info $m } -UserMaker $userMaker
        $global:SI_UpdateSigninStore = $r
        # the marker (cfg.InstallState 'SigninFrontStore'): when it was checked, ready or not, what was made -- read by
        # people and support; the step itself always decides from what it reads (idempotent), never from this record
        if (-not $wi) {
            try {
                $v = ConvertTo-Json -Compress -InputObject ([ordered]@{ at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                        ready = [bool]$r.Ok; made = @($r.Actions); failed = [string]$r.Failed; key = 'signin-front-dp' })
                $null = & $sql (Get-SISigninStoreRecordSql) ([ordered]@{ Value = $v; By = 'update' }) 'nonquery'
            } catch { Info ('sign-in front store: the record could not be written ({0}) -- the next update writes it' -f $_.Exception.Message) }
        }
        if ($r.Ok) {
            $storeEnv = @($r.Env)
            # 9h (#852, front 1.4.0 on): the web app's own API -- api://<client id>, the scope user_impersonation and the app's
            # organisation-wide consent to it (SI-SigninFrontApi.ps1), read back; ONLY then SIGNIN_UPSTREAM_SCOPE (an access
            # token for the app's own API). #905: three outcomes kept apart (Get-SISigninFrontApiUpdateOutcome) -- the update
            # could not READ them (its identity has no directory read): an Info line only, the front stays on the ID token;
            # read and in place (or added): the scope handed out here; read, missing, and the WRITE refused: the ONE customer
            # action, naming setup\Set-SISigninFront.ps1 and what else it does.
            $pinNow = $null; try { $pinNow = Get-SISigninFrontPin -SIRoot $solRoot } catch { $pinNow = $null }
            if ($pinNow -and (Get-Command -Name Test-SISigninFrontWantsScope -ErrorAction SilentlyContinue) -and (Test-SISigninFrontWantsScope -Pin $pinNow) -and (Get-Command -Name Get-SISigninFrontApiUpdateOutcome -ErrorAction SilentlyContinue)) {
                Step '9h. SIGN-IN FRONT API SCOPE'
                $clientId = (Get-SISigninFrontWebSetting -App $app -Name 'AzureAd__ClientId').Trim()
                $graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIRestJson -Rest $rest -Method $Method -Uri $Uri -Body $Body -Resource 'https://graph.microsoft.com/' -Headers @{ 'Content-Type' = 'application/json' } }
                $fa = Invoke-SISigninFrontApi -Graph $graph -ClientId $clientId -Apply:(-not $wi)
                $global:SI_UpdateSigninApi = $fa
                $fo = Get-SISigninFrontApiUpdateOutcome -Result $fa -WebApp $webName -WhatIf:$wi
                foreach ($l in @($fo.Info)) { Info $l }
                foreach ($l in @($fo.Warn)) { Warn $l }
                if ($fa.Ok) { $storeEnv += ('SIGNIN_UPSTREAM_SCOPE={0}' -f $fa.Scope) }
                if ($fo.Action -and (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue)) { Add-SIUpdaterCustomerAction -Step 'post-roll' -Text $fo.Action -Class 'config-missing' }
            }
            $global:SI_SigninFrontStoreEnv = @($storeEnv)
            Info ('sign-in front store: the front gets {0} with its other settings kept' -f ((@($storeEnv) | ForEach-Object { ($_ -split '=', 2)[0] }) -join ', '))
            return $r
        }
        if ($wi) { return $r }
        $t = ('{0}: the shared sign-in front''s store is not ready ({1}). Run setup\Set-SISigninFront.ps1 -Apply through the Support app (as an administrator): it makes the key, the identity''s right on it and its database user, schema and grant, and reads them back. Until then a sign-in front that needs the store (1.3.0 on) is not rolled in -- the front keeps the version it runs.' -f $webName, $r.Why)
        Warn $t
        if (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue) { Add-SIUpdaterCustomerAction -Step 'post-roll' -Text $t -Class 'config-missing' }
        $r
    } catch { Warn ("sign-in front store: not checked ({0}) -- the update goes on; the front keeps what it runs; the next update tries again." -f $_.Exception.Message); $null }
}
# SI #1414 ONE ACTIVE REVISION (step 13 in the help above): the update's last step. Never fails the update; a result that is
# not proven is a WARNING here -- the failure record is the updater's own last step, after the web app roll.
function Invoke-SIUpdateSingleRevision {
    $lib = Join-Path $PSScriptRoot '_shared/SI-SingleRevision.ps1'
    if (-not (Test-Path -LiteralPath $lib)) { return $null }
    try {
        . $lib
        Step '13. ONE ACTIVE REVISION'
        if (-not $rest) { Warn ('one active revision: not checked -- no Azure sign-in ({0}); the updater checks it at its end.' -f $signInError); return $null }
        $namesLib = [IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallNames.ps1')
        $names = @()
        if (Test-Path -LiteralPath $namesLib) { try { . $namesLib; $names = @(@(Get-SIInstallNameCandidates -Role web) + @(Get-SIInstallNameCandidates -Role mcp)) } catch { $names = @() } }
        $wi = (-not $Apply -or $DetectOnly)
        $r = Invoke-SISingleRevision -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Apps @($names) -WhatIf:$wi -Log { param($m) Info $m }
        $global:SI_UpdateSingleRevision = $r
        if ($r.Ok) { Info $r.Text; return $r }
        # a WARNING only: the failure record belongs to the updater's own last step (after the web app roll -- a revision
        # still Activating here, before it, is not a failure)
        Warn $r.Text
        $r
    } catch {
        $t = 'one active revision NOT proven: the step stopped ({0}) -- an older revision may still answer; the updater checks it again at its end.' -f $_.Exception.Message
        Warn $t
        $null
    }
}
function Complete-SIUpdate { $null = Invoke-SIUpdateSqlTier; $null = Invoke-SIUpdateJobFloor; $null = Invoke-SIUpdateJobSizing; $null = Invoke-SIUpdateUpdaterSize; $null = Invoke-SIUpdateKedaConvert; $null = Invoke-SIUpdateRaWorkers; $null = Invoke-SIUpdateOldCollectJobs; $null = Invoke-SIUpdateEngineRetryLimit; $null = Invoke-SIUpdateRaGcSetting; $null = Invoke-SIUpdateMissingJobs; $null = Invoke-SIUpdateNightlySchedule; $null = Invoke-SIUpdateDeadIdentities; $null = Invoke-SIUpdateReportCopy; $null = Invoke-SIUpdateOrchestration; $null = Invoke-SIUpdatePipelineLayout; $null = Invoke-SIUpdateSummaryRebuild; $null = Invoke-SIUpdatePublishedCopy; $null = Invoke-SIUpdateKeyFigures; $null = Invoke-SIUpdateOwnSqlConnector; $null = Invoke-SIUpdateSnowDataOut; $null = Invoke-SIUpdateSnowStagingStatus; $null = Invoke-SIUpdateSnowOneRoute; $null = Invoke-SIUpdateSupportGrant; $null = Invoke-SIUpdateWebAppSize; $null = Invoke-SIUpdateSizingRule; $null = Invoke-SIUpdateTickFold; $null = Invoke-SIUpdateSigninStore; $null = Invoke-SIUpdatePermissionGrant; $null = Invoke-SIUpdatePermissionNote; $null = Invoke-SIUpdateSingleRevision; $null = Invoke-SIUpdateDisplayNames; if ($global:SI_UpdateRunBeat) { Stop-SIUpdateRunBeatAtEnd }; Install-SIUpdateDefaultTemplates }
$script:SISqlTierJobs = @()

# #756 THE CODE IS CURRENT, THE SIZES STILL FOLLOW THE SETTINGS (live 2026-10-19: SI_Bootstrap_SqlServiceObjective = S2 set,
# the updater found its release applied already and the database stayed S3). -SizingOnly runs only the size steps that read
# the customer's settings -- the SQL database (7), the jobs (8) and the web app (8d) -- each idempotent and never fatal. The
# registry is not read, no image is built, no job is rolled: the one job list is the tenant-size fallback and the jobs sized.
if ($SizingOnly) {
    if (-not $rest) { Warn ("sizes: not checked -- no Azure sign-in ({0}); the next update tries again." -f $signInError); exit 0 }
    try { $script:SISqlTierJobs = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName) }
    catch { Info ("sizes: the jobs could not be listed ({0}) -- the job size is not checked this run" -f $_.Exception.Message) }
    $null = Invoke-SIUpdateSqlTier; $null = Invoke-SIUpdateJobSizing; $null = Invoke-SIUpdateWebAppSize; $null = Invoke-SIUpdateSizingRule
    Info 'sizes: the code is current -- the SQL database, job and web app sizes were checked against the settings; no image was built or rolled.'
    # 4c: a strip an earlier update could not finish is finished now (only jobs that run this release, never an older image)
    Invoke-SIUpdateDataMoveLate; Invoke-SIUpdateDataMoveStrip
    exit 0
}

$managedBy = Get-SIUpdaterManagedJob -Globals $globals
if ($managedBy -and -not $Force) {
    Info ("These containers are updated by the updater job '{0}' (SecurityInsight Pro), to the version your update ring approves -- nothing to do here." -f $managedBy)
    Info 'To update now, start that job: Azure portal > the resource group of SecurityInsight > the job > Run now.'
    exit 0
}

# #178 / #521: this needs a sign-in with rights on the registry and the jobs. When the sync runs this hook on a VM that
# manages container hosting and nothing here can sign in, say the cause, once, and how to fix it -- not a message about
# the registry.
$acr = $null
if ($rest) { try { $acr = Get-SIAcrRegistry -Rest $rest -SubscriptionId $sub -AcrName $target.AcrName -ResourceGroup $target.ResourceGroupName } catch { $signInError = $_.Exception.Message } }
if (-not $acr) {
    Warn ("Container hosting is configured ({0} / {1}) but this machine cannot reach Azure with access to subscription {2}: {3}" -f $target.ResourceGroupName, $target.AcrName, $sub, $signInError)
    Warn 'Give the identity that runs this sync a sign-in SecurityInsight can use (SI_SPN_AppId + SI_SPN_TenantId + SI_SPN_CertThumbprint in the config, or a managed identity), or -- if the containers'
    Warn 'are updated by their own updater job -- remove SI_Bootstrap_ResourceGroupName / SI_Bootstrap_AcrName from this machine''s config.'
    exit 1
}

# ---- 1b. PRIVATE REGISTRY (framework installer rule 11 / 11b) ---------------------------------------------------------
# Rule 11 (general since 2026-11-04): made, recovered OR FOUND, every resource of a PRIVATE install ends private, read
# back; rule 11b: its registry is Premium, behind its private endpoint, admin user off, images built inside the network.
# The owner the same day: "if we have leftovers that are wrong, then we must handle that" -- existing installs reach the
# new-install state through the updater, not by a person's hand. A private install's registry made by an earlier release
# (Basic, public, admin user on) is converged HERE, before the build, so the build already runs on the agent pool in the
# network. Public installs: nothing (read only). Never fails the update: what cannot be done yet is said, and kept open.
$pnLib = Join-Path $PSScriptRoot '_shared/SI-PrivateNetwork.ps1'
# SEC-LANE-1 -ImageOnly: images only -- the registry's network settings are not converged here (the next full update does)
if ($ImageOnly) { Info 'image-only update: the images only -- the registry, the jobs'' settings and the database are not touched' }
if ($Apply -and -not $DetectOnly -and -not $ImageOnly -and (Test-Path -LiteralPath $pnLib)) {
    try {
        if (-not (Get-Command -Name Invoke-SIUpdatePrivateRegistry -ErrorAction SilentlyContinue)) { . $pnLib }
        # a name of its own: the build pool's functions have an (empty) -Rest parameter, and in this block $rest would be that one
        $pnRest = $rest
        $pnArm = {
            param([string]$Method, [string]$Path, $Body)
            $u = if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }
            Invoke-SIRestJson -Rest $pnRest -Method $Method -Uri $u -Body $Body -AllowNotFound -What ('{0} {1}' -f $Method, ($Path -replace '\?.*$', ''))
        }
        # the registry's sign-in user is the updater's own step in the same update (Start-SIUpdater.ps1, the post-roll run at
        # the latest): ONE place decides it, writes its record and honours support's -- never changed or said here
        $pr = Invoke-SIUpdatePrivateRegistry -Arm $pnArm -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $acr.ResourceGroup) -RegistryId ([string]$acr.Id) -AdminHandled
        if ($pr.Private) {
            Step '1b. PRIVATE REGISTRY'
            foreach ($l in @($pr.Lines)) { if ($pr.Ok) { Info $l } else { Warn $l } }
            # started by hand (no updater run around it): that step is not in this run
            if (-not (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue)) { Info 'the registry''s admin user is not handled in a run started by hand: the updater''s next run does it' }
            if (@($pr.Changed).Count) {
                # the registry read at the start is stale now (its public access): read again, so the build picks the agent pool
                $script:SIAcrRegistryCache = @{}
                $acr = Get-SIAcrRegistry -Rest $rest -SubscriptionId $sub -AcrName $target.AcrName -ResourceGroup $target.ResourceGroupName
            }
            # framework rule 11g: the build pool at tier S2 with 0 agents between builds -- an older pool is made again at S2
            # ONLY while no build runs (same subnet, read back); anything uncertain leaves it as it is (said). An updater image
            # from before rule 11g builds without scaling the pool: its pool is left as it is until the updater's next image.
            if (Get-Command -Name Invoke-SIBuildPoolConverge -ErrorAction SilentlyContinue) {
                if (-not (Test-SIBuildPoolOldUpdater)) {
                    $bc = Invoke-SIBuildPoolConverge -Arm $pnArm -RegistryId ([string]$acr.Id) -Pool (Get-SIPrivateNetworkNames).AgentPool
                    if ($bc.Line) { if ($bc.Ok) { Info $bc.Line } else { Warn $bc.Line } }
                    if ($bc.Failure) { Add-SIUpdateBuildPoolFailure $bc.Line }
                } else { Info 'the build pool is left as it is in this update: this updater image builds without scaling the pool; its next image (this update''s last step) scales it from the next update on' }
            }
        }
    } catch { Warn ("private registry: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}

# ---- 1c. RETURN ROUTE (#1095) -- REPORT ONLY ------------------------------------------------------------------------------
# A private install whose apps subnet has no route table (or one with neither a 0.0.0.0/0 nor a VirtualAppliance route): behind
# a firewall in a hub, replies to the customer's people time out. The updater only SAYS it (a warning in its log) -- it never
# makes a route: the next hop is the customer's firewall IP, a value it cannot know. Never fails the update.
if (-not $ImageOnly -and (Test-Path -LiteralPath $pnLib)) {
    try {
        if (-not (Get-Command -Name Get-SIUpdateReturnRouteReport -ErrorAction SilentlyContinue)) { . $pnLib }
        $rrArm = {
            param([string]$Method, [string]$Path, $Body)
            if ($Method -ne 'GET') { throw 'the return-route report only reads' }
            $u = if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }
            Invoke-SIRestJson -Rest $rest -Method $Method -Uri $u -Body $Body -AllowNotFound -What ('{0} {1}' -f $Method, ($Path -replace '\?.*$', ''))
        }
        $rrRep = Get-SIUpdateReturnRouteReport -Arm $rrArm -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $acr.ResourceGroup)
        if ($rrRep.Private -and $rrRep.Line) { Step '1c. RETURN ROUTE'; if ($rrRep.Warn) { Warn $rrRep.Line } else { Info $rrRep.Line } }
    } catch { Warn ("return route: not checked ({0}) -- the update goes on." -f $_.Exception.Message) }
}

$version = (Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw).Trim()
$tag     = Get-SIContainerImageTag -Version $version -ContentHash (Get-SIContainerContentHash -SolutionRoot $solRoot)
$newImage = ('{0}/si-orchestrator:{1}' -f $acr.LoginServer, $tag)
Info "image for this tree: $newImage"

# ---- 1d. SETTINGS MOVE (DATA-SI3-B004 / 030 / B011) -- BEFORE the build -----------------------------------------------------
# The release this script belongs to reads settings from the database only. What every job runs with today -- its SI_CFG_*
# values and the job values that are settings -- is kept (cfg.DataMoveSnapshot), imported where the database has no row
# (an existing row is never changed), compared row by row (cfg.DataMoveResult), and the database pointer is put on every
# engine job. ANY difference, or anything that could not be read: the update is HELD here -- nothing is built or rolled, the
# install keeps the version it runs, the failure report carries si-upd-0828 / 0829 (the count and up to five names, never a
# value), and the next nightly update tries again (container\updater\_shared\SI-UpdaterDataMove.ps1). -DetectOnly: the plan.
$dm = $null
if ($script:SIDataMoveLoadError -and -not $ImageOnly) {
    Step '1d. SETTINGS MOVE (the jobs'' settings into the database, compared row by row)'
    $dmLine = ('the update is held: the settings move could not be loaded ({0}); nothing was changed -- the next nightly update tries again' -f $script:SIDataMoveLoadError)
    if ($Apply -and -not $DetectOnly) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0829' -Text $dmLine }
    Info ("-DetectOnly: {0}" -f $dmLine)
}
if ($script:SIDataMoveOn -and -not $ImageOnly) {
    Step '1d. SETTINGS MOVE (the jobs'' settings into the database, compared row by row)'
    $dmApply = [bool]($Apply -and -not $DetectOnly)
    $dmStore = $null; try { $dmStore = Get-SIUpdateDataMoveStore } catch { $dmStore = $null }
    $dmSeams = Get-SIUpdateDataMoveSeams
    # S3 (review 3.1.112): ONE job list for the move -- a list that cannot be read HOLDS the update (never an empty engine list
    # that skips the pointer step); the move works on exactly this list (-Jobs)
    $dmJobs = $null; $dmListError = ''
    try { $dmJobs = @(& $dmSeams.ListJobs) } catch { $dmListError = $_.Exception.Message }
    if ($dmListError -or $null -eq $dmJobs) {
        $dmLine = ('the update is held: the settings move could not read the jobs ({0}); nothing was changed -- the next nightly update tries again' -f $dmListError)
        if ($dmApply) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0829' -Text $dmLine }
        Info ("-DetectOnly: {0}" -f $dmLine); $dmJobs = @()
    }
    $dmEngine = @()
    try { $dmEngine = @($dmJobs | Where-Object { @($_.properties.template.containers | Where-Object { ([string]$_.image).ToLowerInvariant().StartsWith(($acr.LoginServer + '/si-orchestrator').ToLowerInvariant()) }).Count } | ForEach-Object { [string]$_.name }) } catch { $dmEngine = @() }
    $dmCatalog = @(); try { $dmCatalog = @(Get-SISettingsCatalog -SIRoot $solRoot) } catch { $dmCatalog = @() }
    # (review 2 B-N2) the place this update itself runs in, compared with what the jobs and the record name
    $dmPlace = @{}; if ((Get-Command -Name Invoke-SIDataMovePreRoll).Parameters.ContainsKey('Place')) { $dmPlace.Place = [ordered]@{ jobsSubscriptionId = $sub; jobsResourceGroup = $target.ResourceGroupName; acr = [string]$acr.Name } }
    $dm = Invoke-SIDataMovePreRoll -Seams $dmSeams -Store $dmStore -Catalog $dmCatalog -Retired @(try { Get-SISettingsRetiredNames -SIRoot $solRoot } catch { }) -Root $solRoot `
              -Release $version -JobList $dmJobs -EngineJobs $dmEngine -Default (Get-SIUpdateDataMoveDefaultPointer) -Reads $script:SIDataMoveReads -Apply:$dmApply @dmPlace
    if ($dm.Hold -and $dmApply) {
        $global:SI_UpdateFirstWarn = [string]$dm.Text
        Write-Host ("    {0}" -f $dm.Text) -ForegroundColor Yellow
        if ($null -eq $global:SI_UpdateFailures) { $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object] }
        $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'roll'; Code = [string]$dm.Code; Text = [string]$dm.Text })
        exit 1
    }
    if ($dm.Hold) { Info ("-DetectOnly: the update would be HELD -- {0}" -f $dm.Text) }
    # S4 (review 3.1.112, DATA-SI3-B011): what the move imported -- the updater's own switches too -- applies in THIS run
    if ($dmApply -and -not $dm.Hold -and ((Get-SIUpdatePointer).Server -or (Get-SIUpdateTestSettings))) {
        Read-SIUpdateGlobals -Again
        if ($dmStore -and -not $script:SIUpdateSettingsError) { Add-SIUpdateHeldSettings -Store $dmStore }
        if ($script:SIUpdateSettingsError) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0829' -Text ('the update is held: the settings could not be read again after the settings move ({0}); nothing was built or rolled -- the next nightly update tries again' -f $script:SIUpdateSettingsError) }
        Info 'the settings were read again after the move -- every step of this run uses what the database holds now'
    }
    # 3.1.116 (review SF1): the move is over -- the record must name the registry now, else the update is held before the build
    if ($dmApply -and -not $dm.Hold) {
        $syncWhy = Sync-SIUpdateInstallRecord
        if ($syncWhy) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0829' -Text $syncWhy }
        $regHold = Get-SIUpdateRegistryHold -AfterMove
        if ($regHold) { Stop-SIUpdateDataMoveHold -Code $regHold.Code -Text $regHold.Text }
    }
}
$jobsRaw = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
$script:SISqlTierJobs = @($jobsRaw)   # #507: the tenant-size fallback (the collection jobs setup sized for the tenant)
$jobs = foreach ($j in $jobsRaw) {
    $img = $null
    try { $img = [string]$j.properties.template.containers[0].image } catch { }
    [pscustomobject]@{ Name = [string]$j.name; Image = $img }
}
$plan = @(Get-SIContainerUpdatePlan -Jobs @($jobs) -LoginServer $acr.LoginServer -TargetImage $newImage)
if ($plan.Count -eq 0) {
    Warn ("No job in {0} runs {1}/si-orchestrator -- nothing to roll. Run the container setup to create the jobs first." -f $target.ResourceGroupName, $acr.LoginServer)
    exit 0
}
$toUpdate = @($plan | Where-Object { $_.Action -eq 'update' })
# S3 (review 3.1.112): NEVER this release's image on a job without its database pointer -- every engine job the roll changes
# carries SI_SQL_SERVER / SI_SQL_DATABASE (put on by step 1d; read back here on the roll's own list), else the update is HELD
# (only where the move had a database to point the jobs at: an install with no database named and no setting on its jobs moves
# nothing and needs no pointer -- the move said so, State none)
if ($script:SIDataMoveOn -and -not $ImageOnly -and $Apply -and -not $DetectOnly -and $dm -and [string]$dm.State -ne 'none') {
    $noPtr = @(foreach ($u in $toUpdate) { $rj = @($jobsRaw | Where-Object { [string]$_.name -eq [string]$u.Name })[0]; if ($rj -and -not (Test-SIDataMoveOwnSettingsJob -Name $u.Name) -and -not (Get-SIDataMoveCurrentPointer -Job $rj)) { [string]$u.Name } })
    if ($noPtr.Count) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0829' -Text ('the update is held: {0} job(s) carry no database pointer ({1}) -- this release reads its settings from the database only; nothing was built or rolled, the next nightly update tries again' -f $noPtr.Count, ($noPtr -join ', ')) }
}
# THE VERSION MARK (invardia-code-version): the release being rolled -- the build the updater names when it is a build of this
# tree's VERSION, else that VERSION. Written on each job in the same PATCH as its image, and read back (Invoke-SIJobImageRoll)
$codeVersion = $version
$planned = if ($global:SI_UpdaterSelfMove -and $global:SI_UpdaterSelfMove.PSObject.Properties['Version']) { "$($global:SI_UpdaterSelfMove.Version)".Trim() } else { '' }
if ($planned -match '^\d+(\.\d+){2,3}$' -and $planned.StartsWith($version + '.', [StringComparison]::Ordinal)) { $codeVersion = $planned }
$codeBefore = @{}; $rawByName = @{}; foreach ($j in $jobsRaw) { $rawByName[[string]$j.name] = $j; $codeBefore[[string]$j.name] = Get-SIResourceTag -Resource $j -Name (Get-SIImageMarkNames).Code }
# A job Invardia's shared image update moved onto Microsoft's newest base for THIS version runs this code already: it is current
# (an update that is finished again never puts the older base back). Only when the registry says so (Get-SISharedImageState).
if (-not $ImageOnly -and @($toUpdate | Where-Object { [string]$_.PreviousImage -match '/si-orchestrator@sha256:' }).Count) {
    $siCache = @{}
    $baseCheck = if (Get-Command -Name Get-SIUpdaterSignedBaseCheck -ErrorAction SilentlyContinue) { Get-SIUpdaterSignedBaseCheck } else { $null }
    $kept = @(foreach ($u in $toUpdate) {
        if ([string]$u.PreviousImage -notmatch '/si-orchestrator@sha256:') { continue }
        $st = Get-SISharedImageState -Resource $rawByName[[string]$u.Name] -LoginServer $acr.LoginServer -Repo 'si-orchestrator' -CodeVersion $codeVersion -Rest $rest -BaseCheck $baseCheck -Cache $siCache
        if ($st.Ok) { [string]$u.Name }
        # the registry could not say which image it is (Known = $false): what runs is KEPT, never rolled blind -- said. ONLY a job whose own
        # version mark is the version being rolled: one on an earlier version (or with no mark) is rolled, or the update would be recorded as
        # done with that job still on the old code
        elseif (-not $st.Known -and [string]$codeBefore[[string]$u.Name] -ceq $codeVersion) { $null = Warn ("{0} runs an image the security image update may have put in, and the registry could not say which ({1}) -- it keeps the image it runs; the next update checks again" -f [string]$u.Name, $st.Why); [string]$u.Name }
    })
    if ($kept.Count) { $toUpdate = @($toUpdate | Where-Object { $kept -notcontains [string]$_.Name }); Info ("{0} job(s) run {1} on the newer Microsoft base the security image update put in -- kept: {2}" -f $kept.Count, $codeVersion, ($kept -join ', ')) }
}
# SEC-LANE-1 -ImageOnly: a job that already runs this tree's image pinned by its digest (<image>@sha256:...) is current
if ($ImageOnly) { $toUpdate = @($toUpdate | Where-Object { -not ([string]$_.PreviousImage).ToLowerInvariant().StartsWith($newImage.ToLowerInvariant() + '@sha256:') }) }
foreach ($p in $plan) { Info ("{0,-40} {1}  ({2})" -f $p.Name, $(if ($ImageOnly -and $p.Action -eq 'update' -and -not @($toUpdate | Where-Object { $_.Name -eq $p.Name }).Count) { 'current' } else { $p.Action }), $p.PreviousImage) }
# 4b. THE UPDATER ITSELF -- RIGHT AFTER THE ENGINE JOBS READ BACK HEALTHY (live 2026-11-12: the updater moved its own job as
# the LAST step of a run, so an update stopped in the steps after the roll left the updater on its old image). Only when the
# updater runs this script and planned the move (Invoke-SIUpdaterSelfMoveAfterEngine, container\updater\_shared\
# SI-UpdaterRollSteps.ps1); only after every engine job read back on this tree's image -- a roll that failed returns above
# (exit 1) and never gets here. The running execution finishes on its image; the next one starts on the new. Never fails
# the update (a failed move is retried by the next run, as before).
function Invoke-SIUpdateSelfMove {
    # (SEC-LANE-1 -ImageOnly never gets here: it exits before every call -- the updater moves itself LAST, after the web app)
    if (-not $Apply -or $DetectOnly -or -not $global:SI_UpdaterSelfMove) { return }
    if (-not (Get-Command -Name Invoke-SIUpdaterSelfMoveAfterEngine -ErrorAction SilentlyContinue)) { return }
    Step '4b. THE UPDATER ITSELF (right after the engine jobs read back healthy)'
    try { $null = Invoke-SIUpdaterSelfMoveAfterEngine }
    catch { Warn ("the updater itself: not moved now ({0}) -- the update goes on; its next run tries again." -f $_.Exception.Message) }
}
# ---- 1e. RIGHTS BEFORE CODE (#1862, setup/_shared/SI-RightsGive.ps1) ---------------------------------------------------------
# The NEW release's approved list against what the install's identities really hold, before anything is built or rolled: what this
# sign-in may give is given and read back. A right that is still missing keeps the old version ONLY when a job that works today
# would stop without it (the row's stopsJob, si-upd-0835); any other is said once and the release goes in. A read that did not
# come never holds. Nothing is ever taken away.
function Invoke-SIUpdateRightsFirst {
    $sh = Join-Path $PSScriptRoot '_shared'
    if ($ImageOnly -or -not $rest -or -not (Test-Path -LiteralPath (Join-Path $sh 'SI-RightsGive.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $sh 'SI-LiveRights.ps1'))) { return }
    try {
        . (Join-Path $sh 'SI-LiveRights.ps1'); . (Join-Path $sh 'SI-RightsGive.ps1'); . (Join-Path $sh 'SI-RightRemoval.ps1')
        $list = Read-SIRightsList
        if (-not $list) { return }   # the Community edition ships no list
        $get = { param([string]$Path) Invoke-SIRestJson -Rest $rest -Uri ('https://management.azure.com' + $Path) -AllowNotFound }
        $put = { param([string]$Path, $Body) Invoke-SIRestJson -Rest $rest -Method PUT -Uri ('https://management.azure.com' + $Path) -Body (ConvertTo-Json -InputObject $Body -Depth 10 -Compress) -Headers @{ 'Content-Type' = 'application/json' } }
        $graph = { param([string]$Uri) Invoke-SIRestJson -Rest $rest -Uri $Uri -Resource 'https://graph.microsoft.com/' }
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $sub, $target.ResourceGroupName
        $fs = @{}
        $factsLib = [IO.Path]::Combine($solRoot, 'container', 'updater', '_shared', 'SI-UpdaterLiveRights.ps1')
        if (Test-Path -LiteralPath $factsLib) {
            . $factsLib
            $store = $null; try { $store = Get-SIUpdateRecordStore } catch { $store = $null }
            $sql = if ($store -and $store.Invoke) { { param($Query, $Params, $Mode) & $store.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } }.GetNewClosure() } else { $null }
            $facts = Get-SIUpdaterLiveRightsFacts -Arm $get -Sql $sql -RgId $rgId; $fs = Get-SILiveRightsFeatureState @facts
        }
        # the oldest version the jobs of this roll run (their code mark, else their image tag)
        $have = @(foreach ($u in $toUpdate) { $m = "$($codeBefore[[string]$u.Name])"; if (-not $m -and "$($u.Image)" -match ':v(\d+\.\d+\.\d+)') { $m = $Matches[1] }; if ($m -match '^v?(\d+\.\d+\.\d+)') { [version]$Matches[1] } })
        $old = if ($have.Count) { "$(@($have | Sort-Object)[0])" } else { '' }
        $plan1 = [bool](-not $Apply -or $DetectOnly)
        $r = Invoke-SIRightsBeforeCode -List $list -Get $get -Graph $graph -Put $put -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -FeatureState $fs -RegistryName ([string]$target.AcrName) -Installed $old -PlanOnly:$plan1
        Step '1e. RIGHTS (what this version needs, before anything is built)'
        foreach ($l in @($r.Lines)) { Info $l }
        $script:SIUpdateRightsHold = [string]$r.Hold
    } catch { Info ("rights: not checked ({0}) -- the update goes on; the next update tries again." -f $_.Exception.Message) }
}
$script:SIUpdateRightsHold = ''
$null = Invoke-SIUpdateRightsFirst
if ($script:SIUpdateRightsHold -and $toUpdate.Count) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0835' -Text $script:SIUpdateRightsHold }
# 3.1.116 (review SF1): nothing before the build holds any more -- the registry an install record without one is given now
if ($script:SIUpdateRegistryFill -and $script:SIDataMoveOn -and -not $ImageOnly -and $Apply -and -not $DetectOnly) {
    $fillWhy = Set-SIUpdateRecordedRegistry -Name $script:SIUpdateRegistryFill
    if (-not $fillWhy) { $fillWhy = Sync-SIUpdateInstallRecord }
    if ($fillWhy) { Stop-SIUpdateDataMoveHold -Code 'si-upd-0829' -Text $fillWhy }
}
# SEC-LANE-1 -ImageOnly: nothing after the roll (and the updater moves itself last, in the updater's short path)
if ($toUpdate.Count -eq 0 -and $ImageOnly) { Info 'image-only update: every engine job runs this image already -- nothing to roll'; exit 0 }
if ($toUpdate.Count -eq 0) { Info 'Every job already runs this tree -- nothing to roll.'; Invoke-SIUpdateSelfMove; Invoke-SIUpdateDataMoveStrip -JobNames @($plan | ForEach-Object { [string]$_.Name }); exit (Complete-SIUpdate) }
if (-not $Apply -or $DetectOnly) { Info ("{0} job(s) would move to the new image. Re-run with -Apply to update." -f $toUpdate.Count); if ($ImageOnly) { exit 0 }; exit (Complete-SIUpdate) }

# ---- 2. BUILD ---------------------------------------------------------------------------------
# #416 (the fast roll, setup/_shared/SI-FastRoll.ps1): a Dockerfile with expensive lines before its first COPY is built in
# two layers -- the cached base (built only when its hash is missing) and the thin code layer per release.
# #521: the registry builds it over ARM (setup/_shared/SI-AcrBuild.ps1): packed here, uploaded, scheduled, followed; a
# failed build prints the end of its log.
Step '2. BUILD'
$bArgs = @{ Rest = $rest; AcrName = $target.AcrName; SubscriptionId = $sub; ResourceGroup = $acr.ResourceGroup }
# framework rule 11g: a private install's build pool is scaled up before the first build (read back) and back to 0 agents in
# the FINALLY below -- after a success, a failed or a timed-out build (read back). Inside the updater, its run holds the pool
# (one session for every image of the update) and the close here only leaves it.
$poolSession = [bool](Get-Command -Name Open-SIBuildPoolSession -ErrorAction SilentlyContinue)
$poolKeepUp = $false
if ($poolSession) { $poolKeepUp = Test-SIBuildPoolOldUpdater; $null = Open-SIBuildPoolSession }
try {
if (Test-SIAcrTag @bArgs -Repo 'si-orchestrator' -Tag $tag -LoginServer $acr.LoginServer) {
    Info "tag $tag is already in the registry -- not rebuilding."
} else {
    if ($poolSession) {
        $poolName = Resolve-SIAcrAgentPool -Rest $rest -Registry $acr
        if ($poolName) {
            $poolUp = Request-SIBuildPoolUp -Rest $rest -RegistryId ([string]$acr.Id) -Pool $poolName
            if ($poolUp.Line) { if ($poolUp.Ok) { Info $poolUp.Line } else { Warn $poolUp.Line } }
            if (-not $poolUp.Ok) { throw ("{0}. No job was changed." -f $poolUp.Line) }
        }
    }
    $layer = Get-SIImageLayerPlan -DockerfilePath (Join-Path $solRoot 'container/Dockerfile') -BaseRepo 'si-base' -LoginServer $acr.LoginServer
    $work = Join-Path ([IO.Path]::GetTempPath()) ('si-build-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        $file = 'container/Dockerfile'
        if ($layer.HasBase) {
            Info $layer.Reason
            $file = Join-Path $work 'Dockerfile.app'
            [IO.File]::WriteAllText($file, $layer.AppDockerfile)
            if (Test-SIAcrTag @bArgs -Repo $layer.BaseRepo -Tag $layer.BaseTag -LoginServer $acr.LoginServer) { Info ("base {0} is in the registry -- reused" -f $layer.BaseImage) }
            else {
                $baseCtx = Join-Path $work 'base-ctx'; New-Item -ItemType Directory -Force -Path $baseCtx | Out-Null
                $baseFile = Join-Path $work 'Dockerfile.base'; [IO.File]::WriteAllText($baseFile, $layer.BaseDockerfile)
                Push-Location -LiteralPath $baseCtx
                try { $b = Start-SIAcrBuild @bArgs -Image $layer.BaseImage -File $baseFile }
                catch { throw ("The base image build could not be queued ({0}). No job was changed." -f $_.Exception.Message) }
                finally { Pop-Location }
                $b = @(Wait-SIAcrBuilds @bArgs -Builds @($b) -TimeoutMinutes $BuildTimeoutMinutes -Log { param($m) Info $m })[0]
                # #1266: the log line that says a registry did not answer in time rides in the failure (the updater reports it as
                # transient: nothing was changed, the next update builds again)
                $why = if (Get-Command -Name Get-SIAcrBuildWhy -ErrorAction SilentlyContinue) { Get-SIAcrBuildWhy -Build $b } else { '' }
                if ($b.Status -ne 'Succeeded') { throw ("The base image build did not succeed ({0}{1}). No job was changed." -f $b.Status, $(if ($why) { ': ' + $why } else { '' })) }
            }
        } else { Info $layer.Reason }
        # queued, then followed: one build run, polled until it ends
        $script:EngineBuild = $null
        try {
            Invoke-SIInBuildContext -Path $solRoot -Log { param($m) Info $m } -Action {
                $script:EngineBuild = Start-SIAcrBuild @bArgs -Image "si-orchestrator:$tag" -File $file
            }
        } catch { throw ("The image build could not be queued ({0}). No job was changed." -f $_.Exception.Message) }
        $eb = @(Wait-SIAcrBuilds @bArgs -Builds @($script:EngineBuild) -TimeoutMinutes $BuildTimeoutMinutes -Log { param($m) Info $m })[0]
        $why = if (Get-Command -Name Get-SIAcrBuildWhy -ErrorAction SilentlyContinue) { Get-SIAcrBuildWhy -Build $eb } else { '' }
        if ($eb.Status -ne 'Succeeded') { throw ("The image build did not succeed ({0}{1}). No job was changed." -f $eb.Status, $(if ($why) { ': ' + $why } else { '' })) }
    } finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
} finally {
    if ($poolSession) {
        # -KeepUp only while an updater image from before rule 11g builds the rest of this update without scaling the pool
        $pc = Close-SIBuildPoolSession -KeepUp:$poolKeepUp
        if ($pc.Line) { if ($pc.Ok) { Info $pc.Line } else { Warn $pc.Line } }
        if ($pc.Closed -and $pc.Touched -and -not $pc.Ok) { Add-SIUpdateBuildPoolFailure $pc.Line }
    }
}

# ---- 3. ROLL / 4. VERIFY / 5. ROLLBACK ---------------------------------------------------------
# #416: every job by ONE ARM PATCH of its template (never a PUT -- secrets; never one job update after another -- 16 jobs
# took ~11 min), all sent at once, then every job read back: its image, and nothing else changed.
Step '3. ROLL (all jobs at once)'
$repoPrefix = ('{0}/si-orchestrator' -f $acr.LoginServer)
$rollLog = { param($m) Info $m }
# SEC-LANE-1 -ImageOnly: every job is pointed at the image BY DIGEST -- the digest the registry gives the tag just built (or
# found). Not readable = nothing is changed (exit 1): a swap "by digest" never falls back to the tag.
if ($ImageOnly) {
    $dg = ''
    try { $dg = [string](Get-SIAcrManifestDigest -Rest $rest -LoginServer $acr.LoginServer -Repo 'si-orchestrator' -Tag $tag) } catch { $dg = '' }
    if ($dg -notmatch '^sha256:[0-9a-f]{64}$') {
        Warn ("image-only update: the digest of si-orchestrator:{0} could not be read from the registry -- no job was changed" -f $tag)
        if ($null -eq $global:SI_UpdateFailures) { $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object] }
        $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'roll'; Code = ''; Text = ("the digest of si-orchestrator:{0} could not be read from the registry -- no job was changed" -f $tag) })
        exit 1
    }
    $newImage = '{0}@{1}' -f $newImage, $dg
    Info ("image-only update: every engine job is pointed at {0}" -f ($newImage -split '/')[-1])
}
$targets = @($toUpdate | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Image = $newImage; CodeVersion = $codeVersion } })
$results = @(Invoke-SIJobImageRoll -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Targets $targets -Jobs $jobsRaw -RepoPrefix $repoPrefix -Log $rollLog)
Step '4. VERIFY'
foreach ($r in $results) { if ($r.Ok) { Info ("{0} verified: {1}; nothing else changed" -f $r.Name, $tag) } else { Warn ("{0}: {1}" -f $r.Name, $r.Error) } }
$failed = @($results | Where-Object { -not $_.Ok })
$updated = @($toUpdate | Where-Object { $n = $_.Name; @($results | Where-Object { $_.Name -eq $n -and $_.Sent }).Count })

if ($failed.Count) {
    Warn ("Update failed: {0} of {1} job(s) -- {2}" -f $failed.Count, $toUpdate.Count, (($failed | ForEach-Object { $_.Name }) -join ', '))
    # SUP-2026-00198: each failure the updater reports is recorded with ITS step and its catalogue code -- the roll's own
    # failure is 'roll' (si-upd-0803 refused / si-upd-0805 not verified), and only a job that could not be PUT BACK is a
    # 'restore' failure (si-upd-0804). Until then a clean rollback was reported as "restore failed" with the roll's 400.
    # (a build-pool failure line recorded before the roll stays on the list -- rule 11g)
    if ($null -eq $global:SI_UpdateFailures) { $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object] }
    foreach ($grp in @($failed | Group-Object -Property { Get-SIRollFailureCode -Result $_ })) {
        $first = $grp.Group[0]
        $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'roll'; Code = $grp.Name
            Text = ("{0}: {1} of {2} job(s) not rolled to {3} ({4}); first: {5}: {6}" -f $grp.Name, $grp.Count, $toUpdate.Count, $tag, (($grp.Group | ForEach-Object { $_.Name }) -join ', '), $first.Name, $first.Error) })
    }
    # #350: restore only what still runs the image THIS update set -- a job someone else moved meanwhile keeps theirs.
    # The image each job goes back to is the one DETECT read BEFORE the roll (PreviousImage of the plan), never one read now.
    $nowList = @(); $nowImages = $null
    try {
        $nowList = @(Get-SIArmJobList -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName)
        $nowImages = @{}
        foreach ($j in $nowList) { if ($j) { try { $nowImages[[string]$j.name] = [string]$j.properties.template.containers[0].image } catch { } } }
    } catch { Warn ("the jobs could not be read before the rollback ({0}) -- every job this update sent is put back" -f $_.Exception.Message); $nowList = @($jobsRaw) }
    # a job whose PATCH answer was lost but which DOES run the new image now is put back too
    if ($nowImages) { $updated = @($toUpdate | Where-Object { $n = $_.Name; @($results | Where-Object { $_.Name -eq $n -and $_.Sent }).Count -or ($nowImages.ContainsKey($n) -and $nowImages[$n] -eq $newImage) }) }
    if ($updated.Count -eq 0) { Info 'no job runs the new image -- nothing to put back; every job runs the version it ran before' }
    else { Step '5. ROLLBACK' }
    $back = New-Object System.Collections.Generic.List[object]
    foreach ($r in @(Get-SIContainerRollbackPlan -Updated $updated -NewImage $newImage -Current $nowImages)) {
        if ($r.Action -eq 'skip') { Info ("{0} now runs {1} (changed by someone else since) -- left as it is" -f $r.Name, $r.Now); continue }
        $back.Add([pscustomobject]@{ Name = $r.Name; Image = $r.Image; CodeVersion = [string]$codeBefore[[string]$r.Name] })
    }
    if ($back.Count) {
        # ROLLBACK (Invardia 2026-12-23, DATA-SI3-B004): the jobs go back to the version each ran before -- when that is OLDER than
        # the release that recorded the settings write block (its web app writes cfg.Setting directly), the block THIS release
        # recorded is lifted first (container\updater\_shared\SI-UpdaterSettingDeny.ps1 Invoke-SIUpdaterSettingDenyLiftForRollback:
        # audited, read back). A lift that fails = NO swap: one clear line, the failure on the run report.
        $liftLib = [IO.Path]::Combine($solRoot, 'container', 'updater', '_shared', 'SI-UpdaterSettingDeny.ps1')
        $oldest = @($back | ForEach-Object { [string]$_.CodeVersion } | Where-Object { $_ -match '\d+\.\d+\.\d+' } | Sort-Object { [version]([regex]::Match($_, '\d+\.\d+\.\d+').Value) }) | Select-Object -First 1
        if ($oldest -and (Test-Path -LiteralPath $liftLib)) {
            . $liftLib
            $liftStore = $null; try { $liftStore = Get-SIUpdateDataMoveStore } catch { $liftStore = $null }
            $lift = Invoke-SIUpdaterSettingDenyLiftForRollback -Store $liftStore -SIRoot $solRoot -TargetVersion $oldest -Release $version -Log { param($m) Info $m }
            if (-not $lift.Ok) {
                Warn ([string]$lift.Line)
                $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'restore'; Code = 'si-upd-0829'; Text = [string]$lift.Line })
                exit 1
            }
        }
        foreach ($r in @(Invoke-SIJobImageRoll -Rest $rest -SubscriptionId $sub -ResourceGroup $target.ResourceGroupName -Targets $back.ToArray() -Jobs $nowList -RepoPrefix $repoPrefix -Log $rollLog)) {
            $prev = @($back | Where-Object { $_.Name -eq $r.Name })[0].Image
            if ($r.Ok) { Info ("{0} restored to {1}" -f $r.Name, $prev) }
            else {
                $rc = Get-SIRollFailureCode -Result $r -Restore
                Warn ("{0}: {1} could NOT be restored to {2}: {3} -- restore it by hand." -f $rc, $r.Name, $prev, $r.Error)
                $global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'restore'; Code = $rc; Text = ("{0}: {1} could not be put back on {2}: {3}" -f $rc, $r.Name, $prev, $r.Error) })
            }
        }
    }
    exit 1
}
Info ("{0} job(s) now run {1}." -f $toUpdate.Count, $tag)
# SEC-LANE-1 -ImageOnly: the images only -- none of the steps after the roll, and the updater moves itself last (the updater)
if ($ImageOnly) { Info 'image-only update: the engine jobs are done -- no step after the roll runs in an image-only update'; exit 0 }
# (3.1.115) every engine job runs this release: the settings that waited for it are written now
Invoke-SIUpdateDataMoveLate
# every engine job read back healthy: the updater moves itself NOW, before the steps that follow (4b above)
Invoke-SIUpdateSelfMove
# 4c (DATA-SI3-B004): the moved settings off every engine job that now runs this release -- SWITCHED OFF in this release (expand
# first, contract later: the jobs keep their old values, unread, so a rollback to 3.1.111 works); the later release switches it on
Invoke-SIUpdateDataMoveStrip -JobNames @($plan | ForEach-Object { [string]$_.Name })
# The update NEVER stops a running pipeline (owner 2026-10-16, reversing 2026-10-15: "i dont want it to stop it ... otherwise it
# will newer complete on large env where it takes more than 24 hr to complete"). A run in progress finishes: a job already
# running ends on the version it started with, every job started after the roll runs the new version.
exit (Complete-SIUpdate)
} finally {
    if ($siMark -and $siMark.Held) { Exit-SIDeployMark }
    if ($script:SIUpdatePointerSet) { Clear-SIUpdatePointer }   # a person's run: the pointer it set is put back
    if ($script:SIUpdateWatchOwn -and (Get-Command -Name Stop-SIUpdateWatch -ErrorAction SilentlyContinue)) { Stop-SIUpdateWatch }
    Stop-SIScriptRun -Run $siRun
}
