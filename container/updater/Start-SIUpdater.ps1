#Requires -Version 5.1
<#
.SYNOPSIS
    caj-si-updater -- keeps a CONTAINER-hosted SecurityInsight on the version its update ring approves.

.DESCRIPTION
    Runs nightly as its own Container Apps Job (#160, operator ruling 2026-09-29: "Updater job"), at 18:30 in the time zone of
    the install's Azure region (owner 2026-10-21: "move the start time for all si jobs to 7pm on all sites"): the job's timer
    is that zone's 18:30 in UTC (two ticks with daylight saving, e.g. '30 16,17 * * *' for West Europe) and the start that is
    not 18:30 there ends at once (Test-SIUpdaterRunNow, setup/_shared/SI-NightlySchedule.ps1; a job still on the earlier 23:00
    ticks is checked against 23:00); the daily pipeline starts after it, at 19:00. ONE SOURCE: Invardia's
    platform (operator 2026-10-06: "we are not having separate platforms like a si storage account for si updates. one
    solution: invardia"; framework UPDATE-1.7: "Solution (si, pim) decides WHAT version and WHICH Ring to release in
    updates, Invardia relays only"). SecurityInsight releases a build to a ring (setup\Publish-SIRelease.ps1 -Ring <n>);
    this job pulls what its OWN ring got, verifies it and applies it (_shared/SI-UpdaterInvardia.ps1):
      1. sign in ONCE with SecurityInsight's own REST token client (#521: no az CLI in the image, no PowerShell module, no
         fallback) as the job's managed identity (SI_UPDATER_AUTH = ManagedIdentity) or the SPN by certificate
         (/si/setup/_shared/SI-UpdateRest.ps1); every Azure call after it is ARM / data-plane REST;
      2. the licence request step (#239) and the customer's two switches;
      3. the install key (claimed automatically when missing), then the signed manifests of kind templates and code for
         the environment's ring (cfg.InstallState 'Ring'; no ring = no pull, said in plain words):
         signature against the embedded keys, product, kind, the SIGNED ring, sequence (no replay), size + SHA-256;
      4. a newer code release: wait while a manual deploy or an SI run is in progress, then the archive is extracted and
         its setup/Invoke-SIContainerUpdate.ps1 -Apply builds + rolls every SI job (the database step and the template gate
         first, restore on failure), then the Pro web app + MCP server, the record of what now runs (tags si-installed /
         si-installed-commit) and, LAST, the updater's own job (_shared/SI-UpdaterSelf.ps1; SI_UPDATER_SELF_UPDATE=0 = off).
         #416 the fast roll (_shared/SI-UpdaterFastRoll.ps1 + the release's setup/_shared/SI-FastRoll.ps1): every other
         image is queued in parallel with the engine roll (web / MCP only when their sources changed, the updater as a
         thin layer on its cached base), the jobs swap by one ARM PATCH each, all at once, verified;
      5. a newer template pack: verified, gated (a pack that changes templates in force is held for an Admin).

    ONE CLIENT FOR BOTH EDITIONS (framework PRO-COMMUNITY-SAME, owner 2026-11-11: "it must be same pro community"): every
    install -- Pro and Community -- runs the same steps: the licence request, the install key slot and claim, the ring (0-3),
    the run gate, the database step, the engine roll, the web app, the updater last, the state, the failure reports to
    Invardia (anonymous without an install key) and the "update now" start. ONLY the manifest address and its credential
    differ (_shared/SI-UpdaterInvardia.ps1 Resolve-SIUpdaterUpdateRoute): an install with a licence asks Invardia's install
    route with its install key; a Community install without one asks Invardia's anonymous Community route for its ring
    (_shared/SI-UpdaterCommunity.ps1) and takes the public release zip. Every install takes a new version at its NIGHTLY
    run; faster only by the owner's "Update now".

    SI's OWN UPDATE FEED IS RETIRED (2026-10-06): no storage container, no channel.json, no feed link (an updater still set up
    for it never pulls an image with this code). DATA-SI3-B011: the source is the setting SI_Updater_Source; a job that still
    carries the feed link (its old SI_UPDATER_SOURCE / _SOURCE_URL) changes NOTHING until that setting is recorded.

    Runs on PowerShell 7 in the container; every decision is 5.1-compatible so the offline gate exercises it.

    The job's environment carries ONLY the pointer, the sign-in and the topology: SI_UPDATER_TENANT_ID, SI_UPDATER_CLIENT_ID,
      SI_UPDATER_SUBSCRIPTION_ID, SI_UPDATER_RESOURCE_GROUP, SI_UPDATER_ACR, SI_UPDATER_KEY_VAULT, [SI_UPDATER_AUTH],
      [SI_UPDATER_CERT_PFX_B64 + SI_UPDATER_CERT_PASSWORD (certificate sign-in)], SI_UPDATER_PRO_SQL_SERVER,
      SI_UPDATER_PRO_SQL_DATABASE, plus the per-execution arguments (SI_UPDATER_MODE, ...).
    DATA-SI3-B011 (framework DATA-IN-SQL-1): the ring, the gates and the switches are read from the database ONLY
      (Get-SIUpdaterSetting, engine/_shared/SI-ProAutomation.ps1; cfg.InstallState 'Ring'); a control switch the database
      cannot give takes its safe value. The one-shot acceptances are rows: the Template releases page (templates), the
      'claim it again' request and the manual-step acceptance on Settings > Updates (cfg.ConfigApproval).
    THE CUSTOMER'S SWITCHES (owner decision 2026-10-05; engine/_shared/SI-ProAutomation.ps1), both ON by default:
      SI_LicenseRequest_Auto    the licence request step; off = Invardia is not asked.
      SI_InvardiaUpdate_Enabled the Invardia pull; off = no install key claim, no template
                                pack, no feature release -- but security releases from Invardia are installed also when this
                                is off (#1722, framework UPDATE-1.6 (g), owner decision 6d1ec645: "Yes, security releases install
                                anyway"; SI-ProAutomation.ps1 SecurityPassesSwitch). Every update call then carries
                                featureUpdatesOff: true and runningVersion. A security release brings everything released
                                before it, also features that were held back. A hold, a release that needs a manual step and a
                                stopped updater always win. Microsoft's security images are not part of this switch: they
                                install in any case. Rings 0 and 1 carry no security mark: an install there gets nothing.
      A database that cannot be read skips both steps for that run (security releases still pass).
#>
[CmdletBinding()]
param([switch]$DefineOnly)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterCore.ps1')
. (Join-Path $PSScriptRoot '_shared/SI-UpdateFeed.ps1')
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterLicence.ps1')
# SI_UPDATER_LICENCE_PULL (Invardia 2026-11-20): support asks for a licence of an EDITION (or the one kept before) through the update
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterLicencePull.ps1')
# #350: the deploy-lock check (a manual deploy marks the updater job) -- used by the Invardia path
. (Join-Path $PSScriptRoot '_shared/SI-UpdateChannel.ps1')
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterChannel.ps1')
# #350 (c): the updater's own image, rolled LAST from the same verified release (both editions)
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterSelf.ps1')
# #416: the fast roll on the update path -- every other image queued in parallel with the engine roll, waited for later
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterFastRoll.ps1')
# 2026-10-23: the run gate -- nothing changes the install while a pipeline run is going; the wait is handed to caj-si-flow
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterRunGate.ps1')
# ROLL-HUNG-1 (framework, 2026-11-20): a step of the awaited run that is HUNG (10x its usual length, 120 min, no log line since
# its start) is stopped so the roll goes on; a run that logs is never stopped. A missing file = the wait as before.
$siHungStep = Join-Path $PSScriptRoot '_shared/SI-UpdaterHungStep.ps1'
if (Test-Path -LiteralPath $siHungStep) { . $siHungStep }
# #750 (b): the roll steps both editions share (pre-roll, post-roll, self-retry, the state row, the running release)
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterRollSteps.ps1')
# IMAGE-PRUNE (owner 2026-11-12): after a healthy update, the install's own registry keeps only this release + the one before
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterImagePrune.ps1')
# #1344 (owner IMAGE-30MIN-1, framework SEC-LANE-1 G5): the image check every 15 minutes (SI_UPDATER_MODE = image-check, job
# caj-si-image-check) -- image-only releases of the ring only, applied at once; the job kept present by every run
$siImgChk = Join-Path $PSScriptRoot '_shared/SI-UpdaterImageCheck.ps1'
if (Test-Path -LiteralPath $siImgChk) { . $siImgChk }
# 3.1.94 (SHARED-METHOD-1 pick 1, IMAGE-NO-VERSION-1 v3): Invardia's shared image-update job caj-si-image-update, kept present
# by every update run (SI-UpdaterInvardia.ps1)
$siImgUpd = Join-Path $PSScriptRoot '_shared/SI-UpdaterImageUpdate.ps1'
if (Test-Path -LiteralPath $siImgUpd) { . $siImgUpd }
# the web app + MCP server roll (both editions have the web app)
$siWebRoll = Join-Path $PSScriptRoot '_shared/SI-UpdaterWebApp.ps1'
if (Test-Path -LiteralPath $siWebRoll) { . $siWebRoll }
# PEOPLE-SEARCH-1 (3.1.82): the web app's own sign-in client id recorded for the engine every update; the web identity's
# Microsoft Graph permissions taken off from 3.1.83 (built, not run in 3.1.82 -- expand-then-contract)
$siWebGraph = Join-Path $PSScriptRoot '_shared/SI-UpdaterWebGraphRoles.ps1'
if (Test-Path -LiteralPath $siWebGraph) { . $siWebGraph }
# the database step of an update -- the release's schema and grants BEFORE anything is rolled (#352, UPDATE-1.6 (j)); both
# editions have the database
$siDbStep = Join-Path $PSScriptRoot '_shared/SI-UpdaterDatabase.ps1'
if (Test-Path -LiteralPath $siDbStep) { . $siDbStep }
# #1764 (framework SQL-VA-BASELINE-1 v3): Defender's SQL vulnerability-assessment baseline for this install's own grants
$siVaStep = Join-Path $PSScriptRoot '_shared/SI-UpdaterSqlVaBaseline.ps1'
if (Test-Path -LiteralPath $siVaStep) { . $siVaStep }
# the secret hand-over -- the web app never writes a secret; this run stores what it handed over (SI-UpdaterSecretHandover.ps1)
# SI #1268: the environment report's Azure facts, read by the updater (the web app holds no Reader on the resource group)
$siEnvFacts = Join-Path $PSScriptRoot '_shared/SI-UpdaterEnvFacts.ps1'
if (Test-Path -LiteralPath $siEnvFacts) { . $siEnvFacts }
$siHandover = Join-Path $PSScriptRoot '_shared/SI-UpdaterSecretHandover.ps1'
if (Test-Path -LiteralPath $siHandover) { . $siHandover }
# a secret has an end date only when its content really ends (SECRET-EXPIRY-1): the names, the rules and the step at the end of the run
$siSecretDates = Join-Path $PSScriptRoot '_shared/SI-UpdaterSecretExpiry.ps1'
if (Test-Path -LiteralPath $siSecretDates) { . $siSecretDates }
# DATA-SI3-B004: the post-roll step that takes the direct write on cfg.Setting away once the web app runs this release
$siSetDeny = Join-Path $PSScriptRoot '_shared/SI-UpdaterSettingDeny.ps1'
if (Test-Path -LiteralPath $siSetDeny) { . $siSetDeny }
# DATA-SI3-B004: the settings move -- its pre-roll runs in the RELEASE's own setup\Invoke-SIContainerUpdate.ps1 (step 1d, before the
# build: an older updater runs it too); here only its post-roll follow-ups (the updater's own moved values, the one edition alert)
$siDataMove = Join-Path $PSScriptRoot '_shared/SI-UpdaterDataMove.ps1'
if (Test-Path -LiteralPath $siDataMove) { . $siDataMove }
# The two switches the customer has (automatic licence request, Pro updates from Invardia -- both ON by default) and the
# licence notice: engine/_shared/SI-ProAutomation.ps1, carried under /si (from a checkout: this solution's copy).
$siAutoRoot = Find-SIUpdaterLicenceRoot
# #521: Azure over REST only -- the one sign-in and seam (SI-UpdateRest.ps1, over engine/_shared/SI-AzRest.ps1 and
# auth/SI-ManagedIdentity.ps1) and the registry's own build (SI-AcrBuild.ps1), carried under /si (from a checkout: this
# solution's copy). The image has no Azure CLI. (The fast roll stays the RELEASE's: _shared/SI-UpdaterFastRoll.ps1.)
# SI-NightlySchedule.ps1 (owner 2026-10-21): the update runs at 18:30 in its Azure region's zone -- the job's UTC ticks, the other one ends here
# #911 (e): SI-UpdateWatch.ps1 -- a step with no log line for 20 minutes says "still working: <step>" (never mistaken for a hang)
# SI-WebKeyRing.ps1: the web app's sign-in keys encrypted with its own Key Vault key (the key, its grant, the web app's setting)
# SI-BuiltInAuth.ps1: Microsoft's built-in sign-in in front of the web app -- applied on every update (3.1.82: no opt-out)
foreach ($siUpdLib in 'SI-UpdateRest.ps1', 'SI-AcrBuild.ps1', 'SI-NightlySchedule.ps1', 'SI-UpdateWatch.ps1', 'SI-WebKeyRing.ps1', 'SI-BuiltInAuth.ps1') {
    if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'setup', '_shared', $siUpdLib)))) { . ([IO.Path]::Combine($siAutoRoot, 'setup', '_shared', $siUpdLib)) }
}
# SI-BuiltInAuthStandard.ps1: after the web app's switch, the MCP app behind Microsoft's authentication too, the sign-in
# front's leftovers, and the standard's check (one summary line)
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-BuiltInAuthStandard.ps1')))) { . ([IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-BuiltInAuthStandard.ps1')) }
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-ProAutomation.ps1')))) {
    . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-ProAutomation.ps1'))
}
# #427: every failure of this run reaches Invardia's uplink (_shared/SI-UpdaterTelemetry.ps1 records them; the release's
# engine/_shared/SI-TelemetrySend.ps1 sends them). A missing or broken file only means no report -- never a failed update.
try { . (Join-Path $PSScriptRoot '_shared/SI-UpdaterTelemetry.ps1') } catch { }
# #506: the run's stages to Invardia (framework §8.8 UPDATE-TRACK) -- a missing or broken file only means no tracking
try { . (Join-Path $PSScriptRoot '_shared/SI-UpdaterRunTrack.ps1') } catch { }
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-TelemetrySend.ps1')))) {
    try { . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-TelemetrySend.ps1')) } catch { }
}
# NO FRESH BEAT = DEAD (engine/_shared/SI-ExecutionLiveness.ps1): this update's own sign of life from its first moment, and the
# rule that an earlier update counts only while it shows one. A missing file = the old rule (every running one counts).
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-ExecutionLiveness.ps1')))) {
    try { . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-ExecutionLiveness.ps1')) } catch { }
}
# ROLL-HUNG-1: a step's newest sign of progress (cfg.StepProgress / cfg.StepPhaseTime) -- the query only
if ($siAutoRoot -and -not (Get-Command -Name Get-SIStepProgressLastSql -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-StepPhase.ps1')))) {
    try { . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-StepPhase.ps1')) } catch { }
}
# #308: the install's update ring, recorded in the Pro database whenever this run resolves one (engine/_shared/SI-InstallRing.ps1).
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-InstallRing.ps1')))) {
    . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-InstallRing.ps1'))
}
# CR5 step 1 (framework §12.11c item 6, #655): this install's own resource names from its record, never a literal
# (engine/_shared/SI-InstallNames.ps1; without it, the variables and today's names as before).
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-InstallNames.ps1')))) {
    . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-InstallNames.ps1'))
}
# 2026-10-23: the updater job's start body with SI_UPDATER_MODE (the second update) and "is an updater running" -- the same
# helpers the heartbeat's "update now" uses too (engine/_shared/SI-UpdaterStart.ps1, every edition)
if ($siAutoRoot -and (Test-Path -LiteralPath ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-UpdaterStart.ps1')))) {
    . ([IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-UpdaterStart.ps1'))
}
# framework UPDATE-NOW, A FORCED UPDATE: read on the 15-minute image check (Invardia's update-now signal, force + forceReason),
# carried out by SI_UPDATER_MODE = force-update (_shared/SI-UpdaterForce.ps1): the state row, the hold and the queue clear
# (engine/_shared/SI-ForceUpdate.ps1; the signal's reader engine/_shared/SI-UpdateNowSignal.ps1 is loaded only where the check asks), the product's cancel with its
# confirmation by the executions (setup/_shared/SI-StopRunAndUpdate.ps1, which loads the pipeline's queue statements). A file
# that is missing or does not load = no forced update from this image (said by the check), never a failed update.
foreach ($siFuLib in @(@('engine', '_shared', 'SI-ForceUpdate.ps1'), @('setup', '_shared', 'SI-StopRunAndUpdate.ps1'))) {
    $siFuPath = if ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, $siFuLib[0], $siFuLib[1], $siFuLib[2]) } else { '' }
    if ($siFuPath -and (Test-Path -LiteralPath $siFuPath)) { try { . $siFuPath } catch { Write-Host ('[updater] forced updates: {0} did not load ({1})' -f $siFuLib[2], $_.Exception.Message) } }
}
$siForce = Join-Path $PSScriptRoot '_shared/SI-UpdaterForce.ps1'
if (Test-Path -LiteralPath $siForce) { . $siForce }
# #1639 (framework CUSTOMER-TRUST-LAYER-1): the customer CA layer converged on every run (_shared/SI-UpdaterCustomerTrust.ps1)
$siCustTrust = Join-Path $PSScriptRoot '_shared/SI-UpdaterCustomerTrust.ps1'
if (Test-Path -LiteralPath $siCustTrust) { . $siCustTrust }

function Get-SIUpdaterInstallName {
    <#
        The name of one part of this install the updater acts on (-Role web | mcp | updater): the install record this run
        resolved ($global:SI_InstallNames, Invoke-SIUpdaterInstallNames), then today's name (DATA-SI3-043: never the job's
        variable). An image without SI-InstallNames.ps1: today's name.
    #>
    param([Parameter(Mandatory)][ValidateSet('web', 'mcp', 'updater')][string]$Role, [hashtable]$Env = @{})
    if (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue) { return (Get-SIInstallName -Role $Role -Env $Env) }
    # DATA-SI3-043: the job's variables SI_UPDATER_WEB_APP / _MCP_APP / _JOB_NAME are no longer read (the install record holds them)
    @{ web = 'ca-si-management'; mcp = 'ca-si-mcp'; updater = 'caj-si-updater' }[$Role]
}

function Invoke-SIUpdaterInstallNames {
    <#
        CR5 step 1 (framework §12.11c item 6, #655): THE INSTALL RECORD. The names this install runs with -- the web app, the
        MCP server and this updater job -- what is recorded (DATA-SI3-043: the settings move imported the job's values
        once), else this execution's own job name CONTAINER_APP_JOB_NAME for the updater, else today's name; stored in cfg.InstallState 'InstallNames' only when it changes, and kept for this process
        in $global:SI_InstallNames (every later lookup of the run, and the release's own update scripts, read it). Existing
        installs record TODAY's names: nothing is renamed, every lookup answers what it answered before. Without a
        database opened this run nothing is stored. Never throws, never fails the run. Returns the record (or $null).
    #>
    param([hashtable]$Env = @{}, $Store)
    try {
        if (-not (Get-Command -Name New-SIInstallNamesRecord -ErrorAction SilentlyContinue)) { return $null }
        # DATA-SI3-043: the RECORD decides (the settings move imported the job's SI_UPDATER_WEB_APP / _MCP_APP / _JOB_NAME once,
        # with its compare-or-hold); a role it does not name yet is filled -- the updater from the platform's own job name
        # (CONTAINER_APP_JOB_NAME), the others with today's name. The job's variables are never read.
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        # 3.1.121: a read that FAILED is no "no record" -- this run uses the names it knows and writes nothing (the write would
        # replace the whole record, the install's place with it)
        $cur = $null; $readBad = $false
        if ($Store) { try { $cur = Read-SIInstallNamesRecord -Store $Store -Strict } catch { $readBad = $true; Write-UpdLog ('WARNING: the install record could not be read ({0}) -- nothing is written to it; the next run tries again' -f (("$($_.Exception.Message)") -split "`n")[0]) } }
        # no record in the database (or none opened): the record this process already holds (keys the store has none of are kept)
        if ($null -eq $cur) { $cur = $global:SI_InstallNames }
        $names = @{}
        foreach ($role in 'web', 'mcp', 'updater') {
            $have = Get-SIInstallNameProp -Record $cur -Role $role
            $given = if ($role -eq 'updater' -and -not (Test-SIInstallNameValue $have)) { & $read 'CONTAINER_APP_JOB_NAME' } else { '' }
            # the 15-minute check runs this too, in a job of its own: it never writes itself, or a guess, down as the updater --
            # the updater's own next run records its name (until then every lookup takes today's name)
            if ($role -eq 'updater' -and (Test-SIInstallNotUpdaterJob $given)) { continue }
            $names[$role] = if (Test-SIInstallNameValue $have) { $have }
                            elseif (Test-SIInstallNameValue $given) { $given }
                            else { Get-SIInstallName -Role $role -NoRecord -Env $Env }
        }
        $rec = New-SIInstallNamesRecord -Names $names -Current $cur
        $global:SI_InstallNames = [pscustomobject]$rec.Record
        if ($Store -and $rec.Changed -and -not $readBad) {
            if (Save-SIInstallNamesRecord -Store $Store -Value $rec.Value) { Write-UpdLog ("install names recorded: web app {0}, MCP server {1}, updater {2}" -f $names.web, $names.mcp, $(if ($names['updater']) { $names['updater'] } else { '(its next run records it)' })) }
            else { Write-UpdLog 'WARNING: the install names could not be recorded in the Pro database -- this run uses them, the next run tries again' }
        }
        $global:SI_InstallNames
    } catch { $null }
}

function Invoke-SIUpdaterTopologyCheck {
    <# 3.1.115 review 2 (L2), once per update run: do the jobs still carry the storage account, workspace and data collection the
       install record names (Get-SIDataMoveTopologyDrift)? A difference = one WARNING line per job value and ONE entry on the run
       report (names of the jobs and the keys, never a value). It holds and changes nothing. Never throws. -Jobs { } -> the jobs
       (default: ARM). Returns the differences. #>
    param($Store, [string]$SubscriptionId, [string]$ResourceGroup, [scriptblock]$Jobs)
    try {
        if (-not $Store -or -not (Get-Command -Name Get-SIDataMoveTopologyDrift -ErrorAction SilentlyContinue)) { return }
        $rec = Get-SIDataMoveInstallRecord -Store $Store
        if (-not (Get-SIDataMoveRecordProp -Record $rec -Key 'topologyMovedRelease')) { return }
        $list = @(if ($Jobs) { & $Jobs } else { Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId })
        $drift = @(Get-SIDataMoveTopologyDrift -Jobs $list -Record $rec)
        foreach ($d in $drift) { Write-UpdLog ("WARNING: the job {0} sends its data by its own {1} '{2}', the install record names '{3}'" -f $d.Job, $d.Key, $d.Carries, $d.Record) }
        if ($drift.Count) {
            Add-SIUpdaterFailureIf 'settings' ('a job carries another place for its data than the install record names: {0} -- support corrects the job or the record; nothing was changed' -f (@($drift | ForEach-Object { '{0} ({1})' -f $_.Job, $_.Key } | Select-Object -Unique) -join ', '))
        }
        $drift
    } catch { Write-UpdLog ('whether the jobs still match the install record was not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
}

function Write-UpdLog([string]$m) {
    # #1344: an image check HOLDS its lines until it knows there is work (SI-UpdaterImageCheck.ps1 Start-SIUpdaterQuiet) --
    # one that finds nothing writes one line only
    if ($global:SI_UpdaterQuiet -is [System.Collections.Generic.List[string]]) { $global:SI_UpdaterQuiet.Add(("[{0:u}] {1}" -f [datetime]::UtcNow, $m)); return }
    Write-Host ("[{0:u}] {1}" -f [datetime]::UtcNow, $m)
    # #506: a log line after the step moved = the stage moved (silent when no run is tracked)
    if (Get-Command -Name Step-SIUpdateTrack -ErrorAction SilentlyContinue) { Step-SIUpdateTrack }
    # #911 (e) / (d): the watch hears the line; the install's lock (when this update holds it) is beaten with the step
    if (Get-Command -Name Set-SIUpdateWatchLine -ErrorAction SilentlyContinue) { Set-SIUpdateWatchLine -Step ("$global:SI_UpdaterStep") }
    if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What ("$global:SI_UpdaterStep") }
    # #1735: the steps this run went through -- its ok report names them (SI-UpdaterTelemetry.ps1 Get-SIUpdaterOkReport)
    if ($global:SI_UpdaterStepsSeen -is [System.Collections.Generic.List[string]] -and "$global:SI_UpdaterStep".Trim() -and -not $global:SI_UpdaterStepsSeen.Contains("$global:SI_UpdaterStep")) { $global:SI_UpdaterStepsSeen.Add("$global:SI_UpdaterStep") }
}
# The end of an update's output reaches the log (found 2026-11-13: the last minutes of a finished update never arrived in
# Log Analytics -- the container ended before its last lines were shipped). At the very end of the execution, on every
# way out: the console is flushed, the update waits a short, fixed time (-Seconds, 15 by default; never more than 30) so
# the log agent ships what was written, and flushes once more. Never throws; changes nothing the update did.
function Complete-SIUpdaterOutput {
    param([int]$Seconds = 15, [scriptblock]$Sleep)
    if ($Seconds -lt 0) { $Seconds = 0 }
    if ($Seconds -gt 30) { $Seconds = 30 }
    try { [Console]::Out.Flush() } catch { }
    try { [Console]::Error.Flush() } catch { }
    if ($Seconds -gt 0) { try { if ($Sleep) { & $Sleep $Seconds } else { Start-Sleep -Seconds $Seconds } } catch { } }
    try { [Console]::Out.Flush() } catch { }
    try { [Console]::Error.Flush() } catch { }
}
# #427: records a failure of this run for Invardia's uplink (SI-UpdaterTelemetry.ps1); without that file, nothing
function Add-SIUpdaterFailureIf([string]$Step, [string]$Text, [string]$Code = '', [string]$Transient = '') {
    $c = Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue
    if (-not $c) { return }
    # SUP-2026-00198: the failure's catalogue code (si-upd-0803 / 0804 / 0805) rides along where the recorder knows it
    $a = @{ Step = $Step; Text = $Text }
    if ("$Code".Trim() -and $c.Parameters.ContainsKey('Code')) { $a.Code = $Code }
    # #1266: the transient cause, where the caller KNOWS nothing was changed (the key ring's PATCH still busy: arm-409)
    if ("$Transient".Trim() -and $c.Parameters.ContainsKey('Transient')) { $a.Transient = $Transient }
    Add-SIUpdaterFailure @a
}
# 3.1.115 release review A-S4 / B-S2 (DATA-SI3-043): the install's REGISTRY is read only from the install record (topology key
# 'acr'). When the database could not be read, the record names none, or (B-S1) the name is no registry name or no registry of
# it is in the install's own resource group, the image check, the forced update and the nightly update end ON PURPOSE with
# si-upd-0831 -- never a parameter-binding error ('' to a mandatory -AcrName), never a registry guessed from anywhere else.
function Get-SIUpdaterRegistryHold {
    <# PURE. $null = go on; else @{ Code = 'si-upd-0831'; Text } -- why this run stops. -Problem: what a check of the named
       registry found ('' = nothing). #>
    param([AllowEmptyString()][string]$AcrName = '', [AllowEmptyString()][string]$StoreError = '', [AllowEmptyString()][string]$Problem = '')
    if ("$AcrName".Trim() -and -not "$Problem".Trim()) { return $null }
    $why = if ("$StoreError".Trim()) { 'the database could not be read ({0})' -f (("$StoreError".Trim()) -split "`n")[0] }
           elseif ("$Problem".Trim()) { "$Problem".Trim() }
           else { 'the install record names no registry' }
    # (the database not readable ends by itself; for the others who acts -- what support does is in the errors catalogue)
    $step = if ("$StoreError".Trim()) { '' } else { '. If it stays, SecurityInsight support puts it right; nothing is needed from you' }
    [pscustomobject]@{ Code = 'si-upd-0831'; Text = ('this run stops on purpose: {0} -- the registry is read only from the install record, never guessed; nothing was checked, built or changed, the next check tries again{1}' -f $why, $step) }
}

function Restore-SIUpdaterRecordedPlace {
    <#
        3.1.121: the install record names no registry (it was lost, or never written). It is filled again HERE, before the image
        check, the forced update and the nightly update ask for it -- an install never needs a person for a lost record -- and only
        when the running install PROVES it:
          * every SecurityInsight job runs its image from ONE registry, the updater's own job among them;
          * that registry has that address, in the install's own resource group or elsewhere in the subscription (Get-SIUpdaterRegistry);
          * no job names another registry, subscription or resource group than this run's own.
        The reason never carries a name or a value (3.1.121): what was found is in the update log only.
        One that disagrees or cannot be read = nothing is written and the run is held as before (si-upd-0831). The rest of the place
        (storage account, workspace, ...) comes back with it through the settings move's own compare-or-hold step.
        A record that names a registry is never touched. Returns @{ Name (''= held); Why; Written }. Never throws.
        -Jobs { } -> the jobs; -Registry { param($Name) } -> @{ name; loginServer } (tests; default: ARM).
    #>
    param($Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Jobs, [scriptblock]$Registry)
    $no = { param($w) [pscustomobject]@{ Name = ''; Why = $w; Written = $false } }
    try {
        if (-not $Store -or -not $Store.Invoke -or -not (Get-Command -Name Invoke-SIDataMoveTopology -ErrorAction SilentlyContinue)) { return (& $no 'the install record names no registry') }
        try { $rec = Get-SIDataMoveInstallRecord -Store $Store } catch { return (& $no ('the install record could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0])) }
        $have = [string](Get-SIDataMoveRecordProp -Record $rec -Key 'acr')
        if ($have) {   # one that is named is never replaced
            if ((Get-Command -Name Test-SIInstallTopologyValue -ErrorAction SilentlyContinue) -and -not (Test-SIInstallTopologyValue -Key acr -Value $have)) { return (& $no 'the registry the install record names is not a registry name') }
            return [pscustomobject]@{ Name = $have; Why = ''; Written = $false }
        }
        $lost = 'the install record names no registry, and '
        try { $all = @(if ($Jobs) { & $Jobs } else { Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId }) | Where-Object { $_ } }
        catch { return (& $no ($lost + ('the jobs could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]))) }
        # the registry every SecurityInsight job runs from; the updater's own job must be one of them
        $hosts = New-Object System.Collections.Generic.List[string]; $ownJob = $false
        foreach ($j in @($all)) {
            foreach ($c in @($j.properties.template.containers | Where-Object { $_ })) {
                if ([string]$c.image -notmatch '^([^/]+)/(si-[a-z0-9-]+)[:@]') { continue }
                $h = $Matches[1].ToLowerInvariant(); if ($Matches[2] -eq 'si-updater') { $ownJob = $true }
                if (-not $hosts.Contains($h)) { $hosts.Add($h) }
            }
        }
        if (-not $ownJob) { return (& $no ($lost + 'the updater job''s own image could not be read')) }
        if ($hosts.Count -ne 1) { Write-UpdLog ('registry: the jobs run their images from {0}' -f ($hosts -join ', ')); return (& $no ($lost + 'the jobs run their images from different ones')) }
        $name = (($hosts[0] -split '\.')[0] -split '-')[0]   # (an address may be <name>-<hash>.azurecr.io)
        $carried = Get-SIDataMoveTopologyValues -Jobs @($all)
        if ($carried.Contains('acr')) {
            $other = @($carried['acr'] | Where-Object { [string]$_ -ine $name })
            if ($other.Count) { Write-UpdLog ('registry: a job names {0}, the jobs run their images from {1}' -f ($other -join ', '), $name); return (& $no ($lost + 'a job names another one than the jobs run their images from')) }
        }
        foreach ($p in @(@('jobsSubscriptionId', $SubscriptionId), @('updaterSubscriptionId', $SubscriptionId), @('jobsResourceGroup', $ResourceGroup), @('updaterResourceGroup', $ResourceGroup))) {
            if (-not $carried.Contains($p[0])) { continue }
            if (@($carried[$p[0]] | Where-Object { [string]$_ -ine [string]$p[1] }).Count) { return (& $no ($lost + 'the jobs name another subscription or resource group than this update runs in')) }
        }
        try { $reg = if ($Registry) { & $Registry $name } else { Get-SIUpdaterRegistry -AcrName $name -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
        catch { return (& $no ($lost + ('the one the jobs run from is not usable: {0}' -f (Get-SIUpdaterRegistryWhy -Text $_.Exception.Message -AcrName $name -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId)))) }
        if (-not $reg -or [string]$reg.loginServer -ine $hosts[0]) { Write-UpdLog ('registry: the jobs run from {0}, the resource group has {1}' -f $hosts[0], [string]$reg.loginServer); return (& $no ($lost + 'the one the jobs run from is not the one Azure has under that name')) }
        $name = [string]$reg.name
        # proven: the place through the settings move's own step (fill only, compare or hold, read back) ...
        $place = [ordered]@{ jobsSubscriptionId = $SubscriptionId; jobsResourceGroup = $ResourceGroup; acr = $name }
        $rel = [string]$(if (Get-Command -Name Get-SIUpdaterRunningCodeVersion -ErrorAction SilentlyContinue) { try { Get-SIUpdaterRunningCodeVersion } catch { '' } }); if (-not $rel) { $rel = 'restored' }
        # (-LeaveOpen: the settings move itself records the import as done, at the end of the next update)
        $t = Invoke-SIDataMoveTopology -Store $Store -Jobs @($all) -Release $rel -Apply -LeaveOpen -TopologyLogger { param($m) Write-UpdLog $m } -Connected $null -Place $place
        if ($t.Hold) { return (& $no ($lost + 'the values the jobs carry do not agree with the install record or with this update')) }
        # ... and the registry itself when no job carries its name
        if (-not (Get-SIDataMoveRecordProp -Record (Get-SIDataMoveInstallRecord -Store $Store) -Key 'acr')) {
            $null = & $Store.Invoke (Get-SIDataMoveRecordMergeSql) ([ordered]@{ Key = '$.acr'; KeyValue = $name; By = 'caj-si-updater' }) 'nonquery'
        }
        $back = Get-SIDataMoveInstallRecord -Store $Store
        if ([string](Get-SIDataMoveRecordProp -Record $back -Key 'acr') -ine $name) { return (& $no ($lost + 'the registry could not be written to it')) }
        $global:SI_InstallNames = $back   # this process reads the record as it is now
        Write-UpdLog ('the install record named no registry: {0} was written, taken from the images this install''s jobs run and found in the resource group {1}' -f $name, $(if ($reg.PSObject.Properties['resourceGroup'] -and $reg.resourceGroup) { $reg.resourceGroup } else { $ResourceGroup }))
        [pscustomobject]@{ Name = $name; Why = ''; Written = $true }
    } catch { & $no ('the install record names no registry, and it could not be filled again ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]) }
}

function Get-SIUpdaterRegistryWhy {
    <# 3.1.121: the first line of what a registry check found, for the held text and the report: the registry's, the resource group's
       and the subscription's names are left out there and written to the update log only. #>
    param([AllowEmptyString()][string]$Text, [AllowEmptyString()][string]$AcrName, [AllowEmptyString()][string]$ResourceGroup, [AllowEmptyString()][string]$SubscriptionId)
    $line = ("$Text" -split "`n")[0].Trim(); $short = $line
    foreach ($p in @(@("'$AcrName'", 'it names'), @($AcrName, '(name in the update log)'), @($SubscriptionId, '(in the update log)'))) {
        if ("$($p[0])".Trim(" '")) { $short = $short -replace ('(?i)(?<![\w-])' + [regex]::Escape($p[0]) + '(?![\w-])'), $p[1] }
    }
    if ("$ResourceGroup".Trim()) { $short = $short -replace ('(?i)\s''?' + [regex]::Escape($ResourceGroup) + '''?(?![\w-])'), '' }
    if ($short -cne $line) { Write-UpdLog ('registry: {0}' -f $line) }
    $short
}

function Find-SIUpdaterImageRegistry {
    <#
        3.1.121: THE REGISTRY THE JOBS REALLY PULL FROM -- the address every SecurityInsight job of the install's resource group runs
        its image from, and the one registry of the subscription that has exactly that address (an address is unique in all of
        Azure, so it is that registry, whatever resource group it is in). Never one that only has the same name.
        Returns @{ Registry (ARM object, or $null); Server; Own (the updater's own job is among them); All (every registry read); Why }.
        Throws when the jobs or the registries cannot be read. No new right: the list holds what this identity may read.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $o = [pscustomobject]@{ Registry = $null; Server = ''; Own = $false; All = @(); Why = '' }
    try { $jobs = @(Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) }
    catch { throw ('the jobs could not be read ({0})' -f ("$($_.Exception.Message)" -split "`n")[0]) }
    $hosts = New-Object System.Collections.Generic.List[string]
    foreach ($j in $jobs) {
        foreach ($c in @($j.properties.template.containers | Where-Object { $_ })) {
            if ([string]$c.image -notmatch '^([^/]+)/(si-[a-z0-9-]+)[:@]') { continue }
            $h = $Matches[1].ToLowerInvariant(); if ($Matches[2] -eq 'si-updater') { $o.Own = $true }
            if (-not $hosts.Contains($h)) { $hosts.Add($h) }
        }
    }
    if (-not $hosts.Count) { $o.Why = 'no job of this install names the registry it pulls from'; return $o }
    if ($hosts.Count -gt 1) { Write-UpdLog ('registry: the jobs run their images from {0}' -f ($hosts -join ', ')); $o.Why = 'the jobs pull their images from more than one registry'; return $o }
    $o.Server = $hosts[0]
    try { $o.All = @(Invoke-SIUpdaterArm -Path ('/subscriptions/{0}/providers/Microsoft.ContainerRegistry/registries' -f (ConvertTo-SIUpdaterArmSegment $SubscriptionId)) -ApiVersion '2023-07-01' -List | Where-Object { $_ }) }
    catch { throw ('the registries of the subscription could not be read ({0})' -f ("$($_.Exception.Message)" -split "`n")[0]) }
    $hit = @($o.All | Where-Object { $_.properties -and [string]$_.properties.loginServer -ieq $o.Server })
    if ($hit.Count -eq 1) { $o.Registry = $hit[0] }
    else { Write-UpdLog ('registry: {0} registries of the subscription have the address {1}' -f $hit.Count, $o.Server); $o.Why = 'the registry the jobs pull their images from was not found in this subscription (or this identity cannot read it)' }
    $o
}
function Repair-SIUpdaterRecordedRegistry {
    <#
        3.1.121: the registry the install record names is not usable. When it is nowhere (not in the install's resource group, not in the
        subscription) and the jobs -- the updater's own among them -- all pull from ONE registry that Azure has (Find-SIUpdaterImageRegistry),
        the record gets that one: written, read back, said with the old and the new one in the log and in the run report's check stage
        ($global:SI_UpdaterRegistryNote). Anything else = nothing written, the run is held, Why says what was found.
        Returns @{ Name; Why; Written }. Never throws.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $no = { param($w) [pscustomobject]@{ Name = ''; Why = ('the registry the install record names is not usable: {0}' -f (Get-SIUpdaterRegistryWhy -Text $w -AcrName $AcrName -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId)); Written = $false } }
    try {
        $e = Find-SIUpdaterImageRegistry -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        if (-not $e.Registry) { return (& $no $e.Why) }
        if (-not $e.Own) { return (& $no 'the updater job''s own image does not name a registry') }
        $new = [string]$e.Registry.name
        if ($AcrName -match '^[a-zA-Z0-9]{5,50}$' -and (Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.ContainerRegistry/registries/' + $AcrName)) -ApiVersion '2023-07-01' -AllowNotFound)) { return (& $no 'it is there, but could not be read before') }
        if (@($e.All | Where-Object { [string]$_.name -ieq $AcrName }).Count) { return (& $no 'it is there, in another resource group, and the jobs pull their images from another one') }
        if ($new -cnotmatch '^[a-zA-Z0-9]{5,50}$') { return (& $no 'the one the jobs pull their images from has no registry name') }
        $null = & $Store.Invoke (Get-SIDataMoveRecordMergeSql) ([ordered]@{ Key = '$.acr'; KeyValue = $new; By = 'caj-si-updater' }) 'nonquery'
        $back = Get-SIDataMoveInstallRecord -Store $Store
        if ([string](Get-SIDataMoveRecordProp -Record $back -Key 'acr') -ine $new) { return (& $no 'the one the jobs pull their images from could not be written to the install record') }
        $global:SI_InstallNames = $back
        $global:SI_UpdaterRegistryNote = 'the install record named the container registry {0}, which was not found or cannot be read; it names {1} in the resource group {2} now, the one every job pulls its image from' -f $AcrName, $new, (([string]$e.Registry.id -split '/')[4])
        Write-UpdLog $global:SI_UpdaterRegistryNote
        [pscustomobject]@{ Name = $new; Why = ''; Written = $true }
    } catch { & $no ("$($_.Exception.Message)" -split "`n")[0] }
}
function Get-SIUpdaterRegistryProblem {
    <# 3.1.115 review B-S1: '' when the registry -AcrName is in the install's own resource group -ResourceGroup (one ARM read,
       Get-SIUpdaterRegistry: never one of the same name elsewhere); else what was found, for Get-SIUpdaterRegistryHold.
       -Keep (3.1.122): the one that was found is kept as THE registry of this run, for every step after it. Never throws. #>
    param([Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup, [switch]$Keep)
    try {
        $r = Get-SIUpdaterRegistry -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        if ($Keep -and (Get-Command -Name Set-SIInstallRegistry -ErrorAction SilentlyContinue)) { Set-SIInstallRegistry -SubscriptionId $SubscriptionId -InstallGroup $ResourceGroup -Registry $r }
        ''
    }
    catch { 'the registry the install record names is not usable: {0}' -f (Get-SIUpdaterRegistryWhy -Text $_.Exception.Message -AcrName $AcrName -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) }
}

function Get-SIUpdaterRegistryStepsHold {
    <#
        3.1.122 THE SECOND LOCK, before the first thing of an update is changed: every step that needs the registry is asked for it NOW, with
        the very function it uses later -- the engine image (SI-AcrBuild.ps1 Get-SIAcrRegistry), the web app's, the MCP server's, the
        sign-in front's and the updater's own image (the same, with the run's own resource group), the checks and the clean-up
        (Get-SIUpdaterRegistry) -- and each must answer with the one registry of this run, read from Azure now. '' = all of them do; else
        why the update is held (si-upd-0831; no names, they are in the log). A caller that has proven none (a test's part of a run) is
        not asked: the release's own check (setup\Invoke-SIContainerUpdate.ps1) stands. Never throws.
    #>
    param([Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $g = $global:SI_InstallRegistry
    if (-not $g) { return '' }
    $script:SIAcrRegistryCache = @{}   # (asked now, not what an earlier step read)
    $miss = New-Object System.Collections.Generic.List[string]
    foreach ($s in @(
            @('the engine image', { $r = Get-SIAcrRegistry -Rest (Get-SIUpdaterRest) -SubscriptionId $SubscriptionId -AcrName $AcrName -ResourceGroup $ResourceGroup; @($r.Id, $r.LoginServer) }),
            @('the web app''s and the updater''s own image', { $r = Get-SIAcrRegistry -Rest (Get-SIUpdaterRest) -SubscriptionId $SubscriptionId -AcrName $AcrName -ResourceGroup ([string]$global:SI_UpdaterResourceGroup); @($r.Id, $r.LoginServer) }),
            @('the image checks', { $r = Get-SIUpdaterRegistry -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup; @($r.id, $r.loginServer) }))) {
        try { $a = @(& $s[1]); if ([string]$a[0] -ine $g.Id -or [string]$a[1] -ine $g.LoginServer) { throw 'another registry than this run has proven' } }
        catch { $miss.Add($s[0]); Write-UpdLog ('registry: {0}: {1}' -f $s[0], ("$($_.Exception.Message)" -split "`n")[0]) }
    }
    if (-not $miss.Count) { return '' }
    'the update is held: the container registry of this install could not be found or read for {0} -- nothing was built or rolled; the install keeps the version it runs. SecurityInsight support puts it right; nothing is needed from you' -f ($miss -join ', ')
}

function Stop-SIUpdaterForRegistry {
    <# The run ends on purpose (Get-SIUpdaterRegistryHold): the held lines shown, one line with the code, one failure on the
       run report (step 'settings', the catalogue code). Returns the exit code 1.
       -Store (3.1.121; the nightly and the forced update): the install's own web app says it too, when the database can be reached;
       the 15-minute check does not (a check that goes well again does not write that row). #>
    param([Parameter(Mandatory)]$Hold, $Store)
    if (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue) { try { Stop-SIUpdaterQuiet -Flush } catch { } }
    Write-UpdLog ('WARNING: {0} ({1})' -f $Hold.Text, $Hold.Code)
    Add-SIUpdaterFailureIf 'settings' ([string]$Hold.Text) ([string]$Hold.Code)
    if ($Store -and (Get-Command -Name Save-SIUpdaterHeldState -ErrorAction SilentlyContinue)) { $null = Save-SIUpdaterHeldState -Store $Store -Text ('held ' + [string]$Hold.Code) }
    1
}

# framework rule 11g: the run's build-pool session closed (the pool back to 0 agents, read back, when the run scaled it up). A
# scale-down that fails is said and recorded as its own failure line ('build-pool'); the run's result is never changed by it.
function Close-SIUpdaterBuildPool {
    param([scriptblock]$Sleep, [scriptblock]$Now)
    if (-not (Get-Command -Name Close-SIBuildPoolSession -ErrorAction SilentlyContinue)) { return $null }
    $a = @{}; if ($Sleep) { $a['Sleep'] = $Sleep }; if ($Now) { $a['Now'] = $Now }
    $pc = Close-SIBuildPoolSession @a
    if ($pc.Line) { Write-UpdLog $(if ($pc.Ok) { [string]$pc.Line } else { 'WARNING: ' + [string]$pc.Line }) }
    if ($pc.Closed -and $pc.Touched -and -not $pc.Ok) { Add-SIUpdaterFailureIf 'build-pool' ([string]$pc.Line) }
    $pc
}

# ---- external calls: one small function each, so the run is testable end to end ---------------------
# #521 NO az CLI: SecurityInsight's own REST token client (/si/setup/_shared/SI-UpdateRest.ps1). The image's own steps call
# ARM through Invoke-SIUpdaterArm; the release's build / roll libraries take the seam itself (Get-SIUpdaterRest).
$script:SIUpdaterArmApi = '2025-07-01'   # Microsoft.App jobs / containerApps: the fast roll's own api-version (one schema)
# ... and kept GLOBAL too: the release's setup\Invoke-SIContainerUpdate.ps1 (another script) calls this file's functions for the
# early self-move, and there $script: is THAT script's scope -- the default below was empty ("Cannot bind argument to parameter
# 'ApiVersion' because it is an empty string", every release since 3.1.30; the move then waited for the run's end).
$global:SIUpdaterArmApi = $script:SIUpdaterArmApi

function Get-SIUpdaterRest {
    <# The REST seam of this run (setup/_shared/SI-UpdateRest.ps1) -- after Connect-SIUpdaterRest. Tests replace it. #>
    New-SIUpdateRestSeam
}

function Connect-SIUpdaterRest {
    <#
        THE ONE SIGN-IN of the run (framework 12.17: one connect path, no az login, no fallback): the job's managed identity
        (SI_UPDATER_AUTH = ManagedIdentity, SI_UPDATER_CLIENT_ID) or the SPN by certificate (SI_UPDATER_CERT_PFX_B64 /
        _PASSWORD / SI_UPDATER_TENANT_ID), recorded in SecurityInsight's REST client. Returns the identity in plain words.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId)
    Connect-SIUpdateRest -SubscriptionId $SubscriptionId -Env $Env
}

function Invoke-SIUpdaterArm {
    <#
        THE image's ARM seam: one call through the REST client. -Path '/subscriptions/...' (or a full URL); -ApiVersion
        (default: the Container Apps one). -List: every item (nextLink). -AllowNotFound: a 404 is $null. Anything else that
        is not a success THROWS '<what> failed: HTTP <code>: <what Azure said>'.
    #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Path, [string]$ApiVersion = $(if ($script:SIUpdaterArmApi) { $script:SIUpdaterArmApi } else { $global:SIUpdaterArmApi }), $Body, [switch]$AllowNotFound, [switch]$List)
    $rest = Get-SIUpdaterRest
    $uri = Get-SIArmUri -Path $Path -ApiVersion $ApiVersion
    if ($List) { return @(Get-SIRestList -Rest $rest -Uri $uri) }
    $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 60 -Compress } else { $Body }
    Invoke-SIRestJson -Rest $rest -Method $Method -Uri $uri -Body $b -AllowNotFound:$AllowNotFound -Headers @{ 'Content-Type' = 'application/json' }
}

function Invoke-SIUpdaterSupportQueue {
    <#
        THE SUPPORT REQUEST QUEUE (si-support-requests, every run; live 2026-11-04: missing at every install, so Invardia's
        "open a support session" failed with QueueNotFound): only a person-run update used to make it; the Support app holds
        its message-sender role on a queue that did not exist. The updater now makes it where the install has the support
        grant job (caj-si-support-grant: its SI_STORAGE_ACCOUNT names the account), control plane only, READ BACK
        (setup\_shared\SI-SupportGrantUpdate.ps1 Invoke-SISupportGrantQueueEnsure). No job = no support grant at this install,
        nothing said. NEVER throws, never fails the run. -GetJob { param($Name) } / -Ensure { param($Account) }: test seams.
        Returns @{ Action; Line } or $null.
    #>
    param([string]$SubscriptionId, [string]$ResourceGroup, [string]$SIRoot, [scriptblock]$GetJob, [scriptblock]$Ensure)
    try {
        if (-not $GetJob) { $GetJob = { param($Name) Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $Name)) -AllowNotFound } }
        $job = & $GetJob 'caj-si-support-grant'
        if (-not $job) { return $null }
        $acct = ''
        foreach ($c in @($job.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -eq 'SI_STORAGE_ACCOUNT' -and "$($e.value)".Trim()) { $acct = "$($e.value)".Trim() } } }
        $q = $null
        if ($Ensure) { $q = & $Ensure $acct }
        else {
            # the library is dot-sourced HERE and its function called HERE, in this scope -- never from a .GetNewClosure()
            # scriptblock: a closure runs in a module scope of its own and does not see a function this scope defined, so the
            # call threw "Invoke-SISupportGrantQueueEnsure is not recognized" on every run (live 2026-11-05..06, internal)
            $lib = Join-Path $SIRoot 'setup/_shared/SI-SupportGrantUpdate.ps1'
            if (-not (Test-Path -LiteralPath $lib)) { return $null }
            . $lib
            $rest = Get-SIUpdaterRest
            $q = Invoke-SISupportGrantQueueEnsure -Rest $rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Account $acct
        }
        if ($q -and $q.Line) { Write-UpdLog $(if ($q.Action -eq 'failed') { 'WARNING: ' + $q.Line } else { $q.Line }) }
        $q
    } catch { Write-UpdLog ('WARNING: support requests: the queue could not be checked ({0}) -- the next run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterSupportTrigger {
    <#
        #1154 (framework §5.5, 2026-11-08) THE SUPPORT GRANT JOB IS STARTED BY ITS QUEUE (every run, after the queue
        step): caj-si-support-grant to the event trigger on si-support-requests
        (the scaler signed in as the engine identity), read back (setup\_shared\SI-SupportGrantUpdate.ps1
        Invoke-SISupportGrantQueueTrigger). #1163 / #1832: the updater TAKES NO RIGHT of the Support app away and
        says nothing about them (framework ROOT-RIGHTS-1 point 4: they are Invardia's and stand by owner decision) -- no
        consent read here (a consent level, where SI needs one, comes only from Invardia's GET
        /api/support/consent, SI-SupportPortalConsent.ps1). The
        Support app is the one recorded on the install (cfg.InstallState 'SupportApp'). One line per change or failure,
        nothing when there is nothing to do. The library is dot-sourced and called HERE (never from a .GetNewClosure()
        scriptblock: see Invoke-SIUpdaterSupportQueue). NEVER throws, never fails the run.
        -Arm { param($Method, $Path, $Body) } / -SupportPrincipalId / -Sleep: test seams. -TenantId / -Ring: still accepted
        (the call site is unchanged), no longer used -- nothing is judged by ring or root. Returns the step's result or $null.
    #>
    param([string]$SubscriptionId, [string]$ResourceGroup, [string]$SIRoot, $Store, [scriptblock]$Arm, [AllowNull()]$SupportPrincipalId = $null, [scriptblock]$Sleep,
          [string]$TenantId = '', [AllowNull()]$Ring = $global:SI_UpdaterResolvedRing)
    try {
        $lib = Join-Path $SIRoot 'setup/_shared/SI-SupportGrantUpdate.ps1'
        if (-not (Test-Path -LiteralPath $lib)) { return $null }
        . $lib
        if (-not (Get-Command -Name Invoke-SISupportGrantQueueTrigger -ErrorAction SilentlyContinue)) { return $null }
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $sqlSeam = $null
        if ($Store -and $Store.Invoke) { $sqlSeam = { param($Query, $Params, $Mode) & $Store.Invoke $Query $null 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } } }
        if ($null -eq $SupportPrincipalId) {
            $SupportPrincipalId = ''
            if ($sqlSeam) {
                $app = Get-SISupportGrantRecordedApp -Sql $sqlSeam
                if ($app) { $SupportPrincipalId = Resolve-SISupportGrantPrincipal -Rest (Get-SIUpdaterRest) -AppId $app }
            }
        }
        $r = Invoke-SISupportGrantQueueTrigger -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Sleep $Sleep
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l.Level -eq 'warn') { 'WARNING: ' + $l.Text } else { $l.Text }) }
        # SUPPORT-CHANGE-SIGNED-1 point 4 (#1667): read back that only the Support app may put a request on the queue (a WARNING otherwise; nothing removed)
        if (Get-Command -Name Test-SISupportGrantQueueSenders -ErrorAction SilentlyContinue) {
            $qs = Test-SISupportGrantQueueSenders -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SupportPrincipalId ([string]$SupportPrincipalId)
            foreach ($l in @($qs.Lines)) { Write-UpdLog $(if ($l.Level -eq 'warn') { 'WARNING: ' + $l.Text } else { $l.Text }) }
        }
        $r
    } catch { Write-UpdLog ('WARNING: support requests: the queue trigger could not be checked ({0}) -- the next run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterKeyVaultPurgeStep {
    <#
        #1151 (6) SEC-03 KEY VAULT PURGE PROTECTION AT EXISTING INSTALLS (framework §4.5; owner 2026-11-03 "On everywhere"): on
        every update run (both editions; not in an apply-settings run) the install's Key Vault -- SI_UPDATER_KEY_VAULT, in the
        install's resource group only -- is brought to purge protection ON, as a new install creates it: read; on = nothing
        changed; off = one PATCH and a read-back with retries (setup\_shared\SI-SecurityBaseline.ps1
        Invoke-SIKeyVaultPurgeConverge). ONE-WAY: the line says it cannot be turned off again. It changes no table, job or
        image, so it does not wait for the run gate. NEVER throws, never fails or holds the update (a refused PATCH is one
        WARNING line and the next update tries again). The updater holds Contributor on the resource group (Install-SIUpdaterJob).
        Seams (tests): -Arm { param($Method, $Path, $Body) }, -Lib (the library file), -Sleep. Returns the converge result or $null.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep)
    try {
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $names = @(@(& $read 'SI_UPDATER_KEY_VAULT') | Where-Object { $_ -and $_ -match '^[A-Za-z0-9-]{3,24}$' } | Select-Object -Unique)
        if (-not $names.Count) { return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-SecurityBaseline.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $ids = @($names | ForEach-Object { '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.KeyVault/vaults/{2}' -f $SubscriptionId, $ResourceGroup, $_ })
        $r = if ($Sleep) { Invoke-SIKeyVaultPurgeConverge -Arm $Arm -VaultIds $ids -Sleep $Sleep } else { Invoke-SIKeyVaultPurgeConverge -Arm $Arm -VaultIds $ids }
        $bad = @($r.Results | Where-Object { $_.Action -in @('failed', 'unconfirmed', 'missing') } | ForEach-Object { [string]$_.Vault })
        foreach ($l in @($r.Lines)) {
            $isBad = $false; foreach ($b in $bad) { if ($l -like ('Key Vault {0}:*' -f $b)) { $isBad = $true } }
            Write-UpdLog $(if ($isBad) { 'WARNING: ' + $l } else { $l })
        }
        $r
    } catch { Write-UpdLog ('WARNING: Key Vault purge protection: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterRegistryAdminStep {
    <#
        THE REGISTRY'S ADMIN USER AT EXISTING INSTALLS: on every update run (both editions; not in an apply-settings run) the
        install's own container registry (-AcrName, in the install's resource group only) is brought to the state a new
        install ends in (setup\_shared\SI-SecurityBaseline.ps1 Invoke-SIRegistryAdminConverge): off already = one line;
        recorded in one tag on the registry, then turned off, each read back, only when no job and no app pulls with its
        password. What is not finished -- a job or app that still pulls with it (named), support's own record that it stays
        on, a read that was not complete, a refusal (of the record too), a change that does not read back -- is a
        WARNING line and a warning on the run report (si-upd-0832), never a failed or held update; the next update checks
        again. A registry that is not the install's own is not touched, said in the log.
        $global:SI_UpdaterCheckNote = the line 'off' or 'turned off': the message of the check stage in the update's run report
        (SI-UpdaterRunTrack.ps1) when this run opens one -- a neutral fact, never a warning.
        The release's private-registry step (setup\Invoke-SIContainerUpdate.ps1 1b) leaves the admin user to this step.
        The updater holds Contributor on the resource group (Install-SIUpdaterJob) -- no new right. NEVER throws.
        Seams (tests): -Arm { param($Method, $Path, $Body) }, -Lib (the library file), -Sleep. Returns the result or $null.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$AcrName = '',
          [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep)
    $global:SI_UpdaterCheckNote = ''
    $code = 'si-upd-0832'
    try {
        $acr = ("$AcrName".Trim() -split '\.')[0]
        if ($acr -notmatch '^[A-Za-z0-9]{1,50}$') { throw 'the updater job names no container registry' }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-SecurityBaseline.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { throw 'the release''s security-baseline file is missing' }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) {
            $Arm = {
                param([string]$Method, [string]$Path, $Body, [int]$Seconds = 0)
                # a read-back names the seconds it may take: ONE try that ends within them (the usual call tries 4 times, 120 s each)
                if ($Method -eq 'GET' -and $Seconds -gt 0) { return ((Invoke-SIAzRestRequest -Method GET -Uri ('https://management.azure.com' + $Path) -Audience Arm -TimeoutSec $Seconds -MaxAttempts 1 -What 'read the registry back').Content | ConvertFrom-Json) }
                if ($Seconds -gt 0) {
                    # a write with its own limit (3.1.121): two tries of that many seconds; a refusal is said as everywhere else
                    $w = Invoke-SIAzRestRequest -Method $Method -Uri ('https://management.azure.com' + $Path) -Audience Arm -Body (ConvertTo-Json -InputObject $Body -Depth 10 -Compress) -TimeoutSec $Seconds -MaxAttempts 2 -AllowStatus 400, 403, 404, 405, 409, 412, 423 -What 'change the registry'
                    if ([int]$w.StatusCode -ge 400) { throw ('{0} {1} failed: {2}' -f $Method, ($Path -replace '\?.*$', ''), (Format-SIRestFailure -Response @{ Status = [int]$w.StatusCode; Body = [string]$w.Content })) }
                    return
                }
                Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET')
            }
        }
        $a = @{ Arm = $Arm; RegistryId = ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ContainerRegistry/registries/{2}' -f $SubscriptionId, $ResourceGroup, $acr) }
        if ($Sleep) { $a.Sleep = $Sleep }
        $r = Invoke-SIRegistryAdminConverge @a
        if ($r.Action -in 'already', 'off') { $global:SI_UpdaterCheckNote = [string]$r.Line }
        if ($r.Action -in 'already', 'off', 'not-own') { Write-UpdLog $r.Line }
        else { Write-UpdLog ('WARNING: {0} ({1})' -f $r.Line, $code); Add-SIUpdaterFailureIf 'settings' $r.Line $code }
        $r
    } catch {
        $t = 'container registry: the admin user was not checked ({0}). Nothing was changed; the next update tries again' -f (("$($_.Exception.Message)") -split "`n")[0]
        Write-UpdLog ('WARNING: {0} ({1})' -f $t, $code); Add-SIUpdaterFailureIf 'settings' $t $code
        $null
    }
}

function Invoke-SIUpdaterSqlAuditStep {
    <#
        #1559 SQL AUDITING AT EXISTING INSTALLS (owner 2026-12-04: "most important is that we can troubleshoot in full and can
        show who made what change"; framework SECURITY-BASELINE-1's one form; the same converge as Key Vault purge protection
        above and PIM's CONVERGE-DEFAULTS): on every update run (both editions; not in an apply-settings run) the install's
        database server -- SI_UPDATER_PRO_SQL_SERVER, ONLY when it is in the install's resource group -- is brought to the
        new-install state: auditing on to the install's workspace, Azure's default groups + the change groups, and ONE filter
        that leaves out the install's own engine / web / MCP identities (their names from cfg.InstallState 'IdentityNames',
        resolved to client ids on THIS run). The updater, dbinit, tagging and the Support app are never left out. A server that
        already audits to a target that is not SI's is left as it is (one line, the reason). Read back
        (setup\_shared\SI-SecurityBaseline.ps1 Invoke-SISqlAuditConverge). NEVER throws, never fails or holds the update.
        The updater holds Contributor on the resource group (Install-SIUpdaterJob) -- no new right.
        Seams (tests): -Arm { param($Method, $Path, $Body) }, -Lib (the library file), -Sleep, -IdentityNames (the record's JSON;
        without it the record is read from -Store), -WorkspaceResourceId. Returns the converge result or $null.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '',
          $Store, [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep, [AllowNull()][string]$IdentityNames, [string]$WorkspaceResourceId = '')
    try {
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $srvName = ((& $read 'SI_UPDATER_PRO_SQL_SERVER') -split '\.')[0].Trim().ToLowerInvariant()
        if (-not $srvName -or $srvName -notmatch '^[a-z0-9][a-z0-9-]{0,62}$') { Write-UpdLog 'SQL auditing: no database server is named for this install -- not checked here'; return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-SecurityBaseline.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { Write-UpdLog 'SQL auditing: the release''s security-baseline file is missing -- not checked; the next update tries again'; return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $sid = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}' -f $SubscriptionId, $ResourceGroup, $srvName
        $srv = & $Arm 'GET' ('{0}?api-version={1}' -f $sid, $script:SIBaselineSqlApi) $null
        if (-not $srv) { Write-UpdLog ('SQL auditing: the database server {0} is not in the install''s resource group -- not changed here' -f $srvName); return $null }
        $ws = if ($WorkspaceResourceId) { $WorkspaceResourceId } elseif (Get-Command -Name Get-SIUpdaterWorkspaceResourceId -ErrorAction SilentlyContinue) { Get-SIUpdaterWorkspaceResourceId -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } else { '' }
        if (-not $ws) { Write-UpdLog 'SQL auditing: the install''s Log Analytics workspace is not known (the pipeline job names none) -- not changed this time'; return $null }
        # the identity-names record: a FAILED read (or no database to read it from) is INCOMPLETE -- the filter that is set is
        # kept and said; never 'no record = the standard names' (that is only for a read that found no record)
        $idn = $IdentityNames; $idnUnread = $false
        if (-not $PSBoundParameters.ContainsKey('IdentityNames')) {
            if ($Store -and $Store.Invoke) {
                try { $idn = [string](@(& $Store.Invoke "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'IdentityNames';" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 | ForEach-Object { $_.Value }) }
                catch { $idn = $null; $idnUnread = $true; Write-UpdLog ('WARNING: SQL auditing: the identity names could not be read ({0}) -- the audit filter that is set is kept' -f (("$($_.Exception.Message)") -split "`n")[0]) }
            } else { $idnUnread = $true; Write-UpdLog 'SQL auditing: the install''s database is not reachable for the identity names -- the audit filter that is set is kept' }
        }
        $r = if ($Sleep) { Invoke-SISqlAuditConverge -Arm $Arm -ServerId $sid -WorkspaceResourceId $ws -ResourceGroup $ResourceGroup -TenantId $TenantId -IdentityNames $idn -IdentityNamesUnreadable:$idnUnread -Sleep $Sleep }
             else { Invoke-SISqlAuditConverge -Arm $Arm -ServerId $sid -WorkspaceResourceId $ws -ResourceGroup $ResourceGroup -TenantId $TenantId -IdentityNames $idn -IdentityNamesUnreadable:$idnUnread }
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if (-not $r.Ok -and $l -match 'NOT|not changed') { 'WARNING: ' + $l } else { $l }) }
        $r
    } catch { Write-UpdLog ('WARNING: SQL auditing: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterVaultRoleStep {
    <#
        #1025b (security audit #987): on every update run (not in an apply-settings run) the install's Key Vault --
        SI_UPDATER_KEY_VAULT, in the install's resource group -- is READ for an application that is not one of SecurityInsight's
        own identities (the user-assigned identities in the resource group) and holds a role that can change its secrets
        (Key Vault Secrets Officer / Administrator / Data Access Administrator, at the vault or inherited). REPORT ONLY: one
        WARNING line per holder, the record cfg.InstallState 'VaultForeignRoles' (the hourly heartbeat's Warnings carry
        si-upd-0813 from it while it holds); nothing is removed (setup\_shared\SI-SecurityBaseline.ps1
        Invoke-SIVaultForeignRoleCheck). No new right: the updater reads role assignments with its resource-group role.
        NEVER throws, never fails or holds the update.
        Seams (tests): -Arm, -Lib, -Store, -NowUtc. Returns the check result or $null.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          $Store, [scriptblock]$Arm, [string]$Lib = '', [datetime]$NowUtc = ([datetime]::UtcNow))
    try {
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $vault = & $read 'SI_UPDATER_KEY_VAULT'
        if (-not $vault -or $vault -notmatch '^[A-Za-z0-9-]{3,24}$') { return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-SecurityBaseline.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $r = Invoke-SIVaultForeignRoleCheck -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $vault
        $hasStore = [bool]($Store -and $Store.Invoke)
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if (-not $r.Ok -or @($r.Findings).Count) { 'WARNING: ' + $l + $(if (@($r.Findings).Count -and $hasStore) { ' (si-upd-0813)' } else { '' }) } else { $l }) }
        if (-not $r.Ok -or -not $hasStore) { return $r }   # not read = nothing recorded (the last record ages out of the heartbeat)
        $prev = $null
        try { $row = @(& $Store.Invoke (Get-SIVaultForeignRoleStateSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]; $pv = if ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } elseif ($row) { [string]$row.Value } else { '' }; if ($pv.Trim()) { $prev = $pv | ConvertFrom-Json } } catch { $prev = $null }
        $json = Get-SIVaultForeignRoleStateJson -Findings @($r.Findings) -NowUtc $NowUtc -Previous $prev
        try { $null = & $Store.Invoke (Get-SIVaultForeignRoleStateSql) @{ Value = $json } 'nonquery' }
        catch { Write-UpdLog ('WARNING: Key Vault secret roles: the record could not be written ({0}) -- the status report does not say it this time' -f (("$($_.Exception.Message)") -split "`n")[0]) }
        $r
    } catch { Write-UpdLog ('WARNING: Key Vault secret roles: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterRgTagStep {
    <#
        #1296 (Invardia NAM-01 rg-tags-missing, ruling 2026-12-09, task ab638ef4): on every update run (not in an
        apply-settings run) the install's resource group gets every MISSING tag with the SAME value the guided installer sets,
        when that value is PROVEN (setup\_shared\SI-RgTags.ps1 Invoke-SIRgTagConverge), merged (no other tag changes) and READ
        BACK. A tag with a value is never changed; a value the updater cannot prove is never written (review A3 / B S7).
        THE EDITION LABEL (when the resource group's name does not record it): the install's recorded edition (cfg.InstallState
        'Edition', DATA-SI3-030); none recorded yet: Pro when the install has its database (-Store) AND a licence installed
        (SI-License in the install's Key Vault; -Licensed is the seam). A tag is written as a label, never read for a decision.
        THE OWNER only from the owner tag of the install's OWN other resources (exactly one distinct value) -- never a guessed
        person, never the Activity Log. Owner missing: a WARNING line on every update, and the record cfg.InstallState
        'RgOwnerTag' (state missing) -- the hourly heartbeat's Warnings carry si-upd-0807 from it while it holds (framework
        Warnings; the update's own run result is never changed: Invardia 2026-12-10, a partial result is not-normal). No Pro
        database to record it in = nothing is sent, the run log says it. Other tags left missing: said ONCE (when the set of
        missing tags changes), not on every update.
        The updater holds Contributor on the resource group -- no new right. NEVER throws, never fails or holds the update.
        Seams (tests): -Arm, -List, -Lib, -Store, -Licensed { } -> bool, -NowUtc. Returns the result or $null.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '',
          $Store, [scriptblock]$Arm, [scriptblock]$List, [string]$Lib = '', [scriptblock]$Licensed, [datetime]$NowUtc = ([datetime]::UtcNow))
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-RgTags.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { Write-UpdLog 'resource group tags: the release''s tag library is missing -- not checked; the next update tries again'; return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        if (-not $List) { $List = { param([string]$Path) Invoke-SIUpdaterArm -Path $Path -List } }
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $hasStore = [bool]($Store -and $Store.Invoke)
        # the edition LABEL the tag carries (written, never read for a decision): the install's recorded edition (cfg.InstallState
        # 'Edition', DATA-SI3-030); no record yet: Pro from the database AND the installed licence, else not written
        $ed = ''
        if ($hasStore -and (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue)) { try { $ed = [string](Get-SIRecordedEdition -Store $Store).Edition } catch { $ed = '' } }
        if (-not $ed -and $hasStore) {
            $lic = $false; $licWhy = ''
            if ($Licensed) { try { $lic = [bool](& $Licensed) } catch { $licWhy = "$($_.Exception.Message)" } }
            elseif ((& $read 'SI_UPDATER_KEY_VAULT') -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) {
                try { $lic = [bool]("$(Get-SIKeyVaultSecretValue -VaultName (& $read 'SI_UPDATER_KEY_VAULT') -Name 'SI-License')".Trim()) } catch { $licWhy = "$($_.Exception.Message)" }
            }
            # 3.1.122: a failed read is not "no licence" but not known: no label, and the log says so
            if ($licWhy) { Write-UpdLog ('WARNING: resource group tags: whether a licence is installed could not be read ({0}) -- not known, so no edition is taken from it; the next update tries again' -f ($licWhy -split "`n")[0]) }
            if ($lic) { $ed = 'pro' }
        }
        $r = Invoke-SIRgTagConverge -Arm $Arm -List $List -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId -Edition $ed
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l -match 'NOT read back|not checked|could not be read') { 'WARNING: ' + $l } else { $l }) }
        if (-not $r.Ok -and -not @($r.Missing).Count -and -not @($r.Set).Count) { return $r }   # nothing was read: nothing to record
        # the record (and what it said before)
        $prev = $null
        if ($hasStore) { try { $row = @(& $Store.Invoke (Get-SIRgTagStateSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]; $pv = if ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } elseif ($row) { [string]$row.Value } else { '' }; if ($pv.Trim()) { $prev = $pv | ConvertFrom-Json } } catch { $prev = $null } }
        $others = @(@($r.Missing) | Where-Object { $_ -ne 'owner' })
        $prevOthers = @(if ($prev -and $prev.PSObject.Properties['missing']) { @($prev.missing) | Where-Object { $_ -ne 'owner' } })
        $otherWhy = @(@($r.Why) | Where-Object { $_ -notlike 'owner (*' })
        if ($others.Count -and (($others -join ',') -ne ($prevOthers -join ','))) { Write-UpdLog ('resource group tags: left missing on {0}: {1}' -f $ResourceGroup, ($otherWhy -join '; ')) }
        if ($r.OwnerMissing) {
            $ow = @(@($r.Why) | Where-Object { $_ -like 'owner (*' })[0]
            Write-UpdLog ('WARNING: resource group tags: left missing on {0}: {1}{2}' -f $ResourceGroup, $ow, $(if ($hasStore) { ' -- the status report says it (si-upd-0807)' } else { ' -- the install''s database is not open, so nothing is sent; only this line says it' }))
        }
        if ($hasStore) {
            $json = Get-SIRgTagStateJson -OwnerMissing ([bool]$r.OwnerMissing) -Missing @($r.Missing) -NowUtc $NowUtc -Previous $prev
            try { $null = & $Store.Invoke (Get-SIRgTagStateSql) @{ Value = $json } 'nonquery' }
            catch { Write-UpdLog ('WARNING: resource group tags: the record could not be written ({0}) -- the status report does not say it this time' -f (("$($_.Exception.Message)") -split "`n")[0]) }
        }
        $r
    } catch { Write-UpdLog ('WARNING: resource group tags: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}
function Invoke-SIUpdaterJobRequestsStep {
    <#
        #1252 (SECURE-WEB-1 part 2): the web app's buttons (Run now, Stop, schedule changes' apply, template release, mail send
        now) put a request on the queue si-job-requests; caj-si-job-requests, started by that queue as the engine identity,
        starts the job. On every update run (both editions, an apply-settings run and the post-roll run too): the queue, the
        job's queue trigger, the web app's ONE right ("Storage Queue Data Message Sender" on that queue only) and -- only when
        all three read back -- cfg.InstallState 'JobRequestQueue', the switch the web app reads (setup\_shared\
        SI-JobRequestsUpdate.ps1, Invoke-SIJobRequestsConverge). Removes no right. NEVER throws, never fails or holds the
        update; a refusal is one line and the next run tries again. Seams (tests): -Arm, -Lib, -Sleep. Returns the result or $null.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep)
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-JobRequestsUpdate.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $sql = $null
        if ($Store -and $Store.Invoke) { $sql = { param($Query, $Params, $Mode) & $Store.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } } }
        $web = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterInstallName -Role web -Env $Env) } else { 'ca-si-management' }
        $a = @{ Arm = $Arm; Sql = $sql; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; WebApp = $web }
        if ($Sleep) { $a.Sleep = $Sleep }
        $global:SI_UpdaterStep = 'job-requests'
        $r = Invoke-SIJobRequestsConverge @a
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l.Level -eq 'warn') { 'WARNING: ' + $l.Text } else { $l.Text }) }
        $r
    } catch { Write-UpdLog ('WARNING: job requests: not checked ({0}) -- the web app''s buttons work as before; the next run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterEngineJobGrantsStep {
    <#
        #1672 (owner decision 3ef43d9b, framework RIGHTS-1): the engine identity's "Container Apps Jobs Contributor" as ONE
        assignment PER ENGINE-OWN JOB, on every update run (both editions; a job the update made -- a missing job, a Risk
        Analysis worker, a queue worker -- gets its assignment here): stable names, read back, recorded in cfg.InstallState
        'EngineJobGrants' (setup\_shared\SI-EngineJobGrants.ps1). Never on caj-si-updater, caj-si-support-query or any job that
        runs as another identity. An older install's resource-group-wide right is read, said and KEPT (the owner, 2026-12-27: no
        right is taken away); a per-job right that does not read back is a warning on the run report (si-upd-0821). NEVER throws,
        never fails or holds the update. Seams (tests): -Arm, -Lib, -Sleep.
    #>
    param($Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep)
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-EngineJobGrants.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $sql = $null
        if ($Store -and $Store.Invoke) { $sql = { param($Query, $Params, $Mode) & $Store.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } } }
        $a = @{ Arm = $Arm; Sql = $sql; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Apply = $true }
        if ($Sleep) { $a.Sleep = $Sleep }
        if ((Get-Command -Name Invoke-SIEngineJobGrants).Parameters.ContainsKey('ReportRgRight')) { $a.ReportRgRight = $true }
        $global:SI_UpdaterStep = 'engine-job-rights'
        $r = Invoke-SIEngineJobGrants @a
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l.Level -eq 'warn') { 'WARNING: ' + $l.Text } else { $l.Text }) }
        # the run report: a per-job right that does not read back (a warning, never a failed update)
        if ($r -and $r.PSObject.Properties['RgRight'] -and $r.RgRight -and "$($r.RgRight.Code)") { Add-SIUpdaterFailureIf 'engine-job-rights' ([string]$r.RgRight.Why) ([string]$r.RgRight.Code) }
        $r
    } catch { Write-UpdLog ('WARNING: engine job rights: not checked ({0}) -- the next run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterJobTriggerRunStep {
    <#
        RIGHTS-1 7b part B: the waiting cfg.JobTriggerRequest rows of the jobs of another identity applied as the
        updater identity (setup\_shared\SI-UpdaterJobTrigger.ps1: the runner's own decision and write, -OnlyJobs). No Pro
        database = nothing to do. NEVER throws, never fails or holds the update. Seams (tests): -Arm, -Lib.
    #>
    param($Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Arm, [string]$Lib = '')
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-UpdaterJobTrigger.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
        $installed = @()
        try { $installed = @(Invoke-SIUpdaterArm -Method GET -Path $base -List | ForEach-Object { [string]$_.name } | Where-Object { $_ -like 'caj-si-*' }) } catch { $installed = @() }
        $global:SI_UpdaterStep = 'job-trigger-requests'
        $root = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($file)))
        Invoke-SIUpdaterJobTriggerStep -Root $root -Invoke $Store.Invoke -Arm $Arm -Base $base -Installed $installed -Log { param($l, $m) Write-UpdLog $(if ($l -eq 'WARN') { 'WARNING: ' + $m } else { $m }) }
    } catch { Write-UpdLog ('WARNING: job trigger requests of the jobs of another identity: not applied ({0}) -- the next run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterWakeStep {
    <#
        Owner decision d9d532f5 (framework RIGHTS-1 7b; Invardia's conditions 2026-12-11): THE QUEUE START of the updater, the
        image check and dbinit, on every update run (both editions; before the roll and again after it, so the receiver
        follows the updater's image at once): the wake queues, the engine's ONE right on them (Sender), the receiver's
        Processor + Reader, the engine's account-wide queue roles read (one wider than the list is named and stays), the read-back of every
        right that reaches the queues, and caj-si-updater-wake -- the updater's own image and command -- each read back
        (setup\_shared\SI-UpdaterWakeSetup.ps1). A SECURITY finding of the read-back (the engine holding more than Sender on a
        wake queue) is reported: si-upd-0811 (the run report here; the heartbeat's Warnings from cfg.UpdaterWakeState
        'UpdaterWakeRights'); a receiver that differed from the updater: si-upd-0812. Removes no right. NEVER throws, never
        fails or holds the update. Seams (tests): -Arm, -Lib, -Sleep.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep, [scriptblock]$Graph)
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-UpdaterWakeSetup.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $sql = $null
        if ($Store -and $Store.Invoke) { $sql = { param($Query, $Params, $Mode) & $Store.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } } }
        $upd = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterInstallName -Role updater -Env $Env) } else { 'caj-si-updater' }
        $a = @{ Arm = $Arm; Sql = $sql; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; UpdaterJob = $upd }
        # review 3.1.91 item 1: the receiver's image is the release's updater image by its registry digest (never the updater's current one)
        if (Get-Command -Name Get-SIAcrManifestDigest -ErrorAction SilentlyContinue) { $a.ImageDigest = { param($LoginServer, $Repo, $Tag) Get-SIAcrManifestDigest -Rest (Get-SIUpdaterRest) -LoginServer $LoginServer -Repo $Repo -Tag $Tag -ExpectedLoginServer $LoginServer } }
        # N1 / F4: this updater's OWN release (its image's VERSION) -- the release record is written from it when there is none yet
        if ($siAutoRoot -and (Get-Command -Name Invoke-SIUpdaterWakeConverge).Parameters.ContainsKey('OwnVersion')) { try { $a.OwnVersion = ([IO.File]::ReadAllText([IO.Path]::Combine($siAutoRoot, 'VERSION'))).Trim() } catch { } }
        if ($Sleep) { $a.Sleep = $Sleep }
        # 3.1.94: an image Invardia's shared image update put on the receiver is kept (the registry names it; SI-UpdaterImageUpdate.ps1)
        if ((Get-Command -Name Get-SIUpdaterSharedImage -ErrorAction SilentlyContinue) -and (Get-Command -Name Invoke-SIUpdaterWakeConverge).Parameters.ContainsKey('SharedImage')) { $a.SharedImage = { param($Resource, $LoginServer, $Repo, $CodeVersion) Get-SIUpdaterSharedImage -Resource $Resource -LoginServer $LoginServer -Repo $Repo -CodeVersion $CodeVersion } }
        # bda69249: the updater's own Graph sign-in (GroupMember.Read.All, held) -- reads whether the engine is in / owns the SQL admin group
        if (-not $Graph -and (Get-Command -Name Get-SIUpdaterRest -ErrorAction SilentlyContinue)) {
            $Graph = { param([string]$Method, [string]$Uri, $Body)
                $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 30 -Compress } else { $Body }
                Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method $Method -Uri $Uri -Body $b -Resource 'https://graph.microsoft.com/' -Headers @{ 'Content-Type' = 'application/json' } }
        }
        if ($Graph -and (Get-Command -Name Invoke-SIUpdaterWakeConverge).Parameters.ContainsKey('Graph')) { $a.Graph = $Graph }
        $global:SI_UpdaterStep = 'updater-wake'

        # 3.1.122: a new install has no release record (only an update wrote one), so its queue start never came on. What the
        # installer read back is compared with this updater and the registry; all equal = recorded here, by the updater, as after an update
        if ($sql -and (Get-Command -Name Get-SIUpdaterInstalledReleaseDecision -ErrorAction SilentlyContinue)) {
            $irArgs = @{ Arm = $Arm; Sql = $sql; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; UpdaterJob = $upd }
            foreach ($k in 'OwnVersion', 'ImageDigest') { if ($a.ContainsKey($k)) { $irArgs[$k] = $a[$k] } }
            $ir = Get-SIUpdaterInstalledReleaseDecision @irArgs
            if ($ir.Act -eq 'record') {
                try {
                    $null = Save-SIUpdaterInstalledRecord -ResourceId $ir.ResourceId -Version $ir.Version -Commit $ir.Commit -SubscriptionId $SubscriptionId
                    $null = Save-SIUpdaterReleaseRow -Sql $sql -Version $ir.Version -Commit $ir.Commit
                    Write-UpdLog ('the installed release is recorded: {0} ({1})' -f $ir.Version, $ir.Why)
                } catch { Write-UpdLog ('WARNING: the installed release {0} could not be recorded ({1}) -- the next run tries again' -f $ir.Version, $_.Exception.Message) }
            } elseif ($ir.Act -eq 'no') { Write-UpdLog ('WARNING: the release the installer put here is not recorded: {0}' -f $ir.Why) }
        }
        $r = Invoke-SIUpdaterWakeConverge @a
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l.Level -eq 'warn') { 'WARNING: ' + $l.Text } else { $l.Text }) }
        $wc = Get-SIUpdaterWakeSetupContract
        # si-upd-0811 = a failed stage ONLY for a PROVEN extra right; a declined queue start (fail-safe) is a warning line above, "could not be checked" an info line
        if (@($r.Findings).Count) { Add-SIUpdaterFailureIf 'updater-wake' ('SECURITY: the engine identity holds more than "Storage Queue Data Message Sender" on a wake queue: {0}' -f (@($r.Findings) -join '; ')) $wc.FindingCode }
        # ... and what Azure did not answer about the engine's own queue roles is said too: a check not completed (si-upd-0816), nothing found
        if ($r.PSObject.Properties['Unchecked'] -and @($r.Unchecked).Count) { Add-SIUpdaterFailureIf 'updater-wake' ('the check of the update queues could not be completed: {0} -- the next update tries again' -f (@($r.Unchecked) -join '; ')) $wc.NotDoneCode }
        # OFF WHILE THE ENGINE'S OLD RIGHT IS GONE (si-upd-0817): then nothing can start these jobs by itself -- the one state a person must
        # solve. Recorded with its start (cfg.UpdaterWakeState 'UpdaterWakeOff'; the heartbeat carries the code while it lasts), on the run
        # report once per cause, in the log of every run; on again, or the engine able to start them itself = it ends
        $wkOff = @(@($wc.Queues) | Where-Object { [string]$r.State -ne 'on' -or @($r.Ready) -cnotcontains $_ } | ForEach-Object { $_ -replace '^si-wake-', 'caj-si-' })
        $wkRow = { param($v) if ($sql) { try { if ($null -ne $v) { $null = & $sql (Get-SIUpdaterWakeRowSql -Name $wc.OffRow) @{ Value = $v } 'nonquery' } else { [string](@(& $sql (Get-SIUpdaterWakeRowSql -Name $wc.OffRow -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })[0].Value) } } catch { $null } } }
        $wkPrev = $null; try { $wkT = [string](& $wkRow $null); if ($wkT.Trim()) { $wkPrev = $wkT | ConvertFrom-Json -ErrorAction Stop } } catch { $wkPrev = $null }
        $wkWas = [bool]($wkPrev -and "$($wkPrev.state)" -eq 'off')
        $wkNow = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $wkGone = ''
        # (which queues are ready could not be read = not known: nobody is told that the jobs cannot start, si-upd-0816 above says it)
        if ($r.PSObject.Properties['ReadyUnread'] -and $r.ReadyUnread) { $wkGone = 'unknown' }
        elseif ($wkOff.Count -and [string]$r.State -ne 'no-job') {
            $gf = [IO.Path]::Combine((Split-Path -Parent $file), 'SI-EngineJobGrants.ps1')
            if (-not (Get-Command -Name Get-SIEngineJobRgRightState -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $gf)) { . $gf }
            $wkGone = 'unknown'
            if (Get-Command -Name Get-SIEngineJobRgRightState -ErrorAction SilentlyContinue) { $wkGone = [string](Get-SIEngineJobRgRightState -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Sql $sql).Gone }
        }
        if ($wkGone -ceq 'yes') {
            $wkWhy = "$($r.Declined)".Trim()
            if (-not $wkWhy) { $wkWhy = (([string](@($r.Lines | Where-Object { $_.Text -match 'is not ready|waiting for Invardia|the engine starts the jobs of another identity as before' } | ForEach-Object Text)[0])) -replace '^updater wake: ', '').Trim() }
            if ($wkWhy.Length -gt 300) { $wkWhy = $wkWhy.Substring(0, 297) + '...' }
            $wkJobs = $wkOff -join ', '
            $wkSame = $wkWas -and ((@($wkPrev.jobs) -join ', ') -ceq $wkJobs)
            $wkSince = if ($wkWas -and $wkPrev.PSObject.Properties['sinceUtc'] -and $wkPrev.sinceUtc) { if ($wkPrev.sinceUtc -is [datetime]) { $wkPrev.sinceUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$wkPrev.sinceUtc } } else { $wkNow }
            $null = & $wkRow (ConvertTo-Json -Compress -InputObject ([ordered]@{ state = 'off'; sinceUtc = $wkSince; checkedUtc = $wkNow; jobs = @($wkOff); why = $wkWhy }))
            $wkSay = ('SecurityInsight cannot start {0}: the start through their queue is off at this install, and the engine no longer holds the right to start them itself. They run on their own schedule only, until the queue start is on again{1}' -f $wkJobs, $(if ($wkWhy) { " ($wkWhy)" } else { '' }))
            Write-UpdLog ('WARNING: {0} ({1})' -f $wkSay, $wc.OffCode)
            if (-not $wkSame) { Add-SIUpdaterFailureIf 'updater-wake' $wkSay $wc.OffCode }
        } elseif ($wkWas -and $wkGone -cne 'unknown') {
            $null = & $wkRow (ConvertTo-Json -Compress -InputObject ([ordered]@{ state = 'on'; sinceUtc = $wkNow; checkedUtc = $wkNow; jobs = @(); why = '' }))
            Write-UpdLog 'updater wake: SecurityInsight can start every one of these jobs again'
        }
        # THE UPDATER IDENTITY'S ROLES ON A WAKE QUEUE ARE NOT THERE (si-upd-0822, Invardia ruling 2026-12-18): a warning on the run report, so
        # Invardia gives them -- the updater never gives itself a data role. Nothing stands still meanwhile (the engine starts these jobs
        # itself); where it cannot, si-upd-0817 above says it and this one stays quiet
        $wkWait = @(if ($r.PSObject.Properties['Waiting']) { $r.Waiting })
        if ($wkWait.Count -and $wkGone -cne 'yes') {
            $wkGrant = ('the updater identity does not hold "Storage Queue Data Message Processor" and "Storage Queue Data Reader" on {0}: Invardia gives them. Until then the engine starts these jobs itself, as before' -f ($wkWait -join ', '))
            Write-UpdLog ('WARNING: updater wake: {0} ({1})' -f $wkGrant, $wc.GrantCode)
            Add-SIUpdaterFailureIf 'updater-wake' $wkGrant $wc.GrantCode
        }
        if (@($r.Drift).Count) { Add-SIUpdaterFailureIf 'updater-wake' ('the wake job {0} differed from the updater''s image / command or from what SecurityInsight writes (written back): {1}' -f $wc.Job, (@($r.Drift) -join '; ')) $wc.DriftCode }
        $r
    } catch {
        Write-UpdLog ('WARNING: updater wake: not checked ({0}) -- the queue starts stay as they were; the next run tries again' -f $_.Exception.Message)
        # B-L3: a step that could not run is on the run report, never only a log line -- as what it is: a check not completed (si-upd-0816)
        Add-SIUpdaterFailureIf 'updater-wake' ('the check of the update queues could not be completed ({0}) -- nothing was found; the next update tries again' -f (("$($_.Exception.Message)") -split "`n")[0]) 'si-upd-0816'
        $null
    }
}

function Invoke-SIUpdaterWakeReportStep {
    <#
        RIGHTS-1 7b: what the queue starts have shown at this install (setup\_shared\SI-WakeReport.ps1), READ ONLY: WAKE-REPORT lines in
        this log on every run. A start that did not happen, or a receiver that broke, since the last daily update goes on the
        run report. NEVER throws, never fails or holds the update. Seams (tests): -Arm, -Lib, -Now.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Arm, [string]$Lib = '', [datetime]$Now = [datetime]::UtcNow)
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-WakeReport.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) if ($Method -ne 'GET') { throw 'the report only reads' }; Invoke-SIUpdaterArm -Method $Method -Path $Path -AllowNotFound } }
        $sql = $null
        if ($Store -and $Store.Invoke) { $sql = { param($Query, $Params, $Mode) & $Store.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } } }
        $upd = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterInstallName -Role updater -Env $Env) } else { 'caj-si-updater' }
        $r = Invoke-SIWakeReport -Arm $Arm -Sql $sql -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $upd -NowUtc $Now
        foreach ($l in @($r.Lines)) { Write-UpdLog $l }
        $global:SI_UpdaterStep = 'updater-wake'
        # one that stays true for a day is in the log of every run, and on the run report once a day (cfg.InstallState 'WakeFailuresSaid')
        $said = @{}; $nowF = $Now.ToUniversalTime()
        if (@($r.Failures).Count -and $sql) {
            try { $sv = [string](@(& $sql "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'WakeFailuresSaid';" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })[0].Value); if ($sv.Trim()) { foreach ($sp in ($sv | ConvertFrom-Json -ErrorAction Stop).PSObject.Properties) { $said[$sp.Name] = [string]$sp.Value } } } catch { $said = @{} }
        }
        $new = [ordered]@{}; $inv = [Globalization.CultureInfo]::InvariantCulture
        foreach ($f in @($r.Failures)) {
            Write-UpdLog ('WARNING: {0}' -f $f)
            # the same failure: its text without the count and the times
            $fk = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes((([string]$f) -replace '\d{4}-\d\d-\d\dT[\d:]+Z', '' -replace ' failed \d+ time', ' failed')))) -replace '-', '').Substring(0, 16).ToLowerInvariant()
            $fu = [datetime]::MinValue
            $recent = $said.ContainsKey($fk) -and [datetime]::TryParse($said[$fk], $inv, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$fu) -and $fu -le $nowF -and ($nowF - $fu).TotalHours -lt 22
            if ($recent) { $new[$fk] = $said[$fk]; if (Get-Command -Name Add-SIUpdaterStanding -ErrorAction SilentlyContinue) { Add-SIUpdaterStanding -Step 'updater-wake' } } else { Add-SIUpdaterFailureIf 'updater-wake' $f; $new[$fk] = $nowF.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
        }
        if ($new.Count -and (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) { $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'WakeFailuresSaid' -Value (ConvertTo-Json -Compress -InputObject $new) }
        $r
    } catch { Write-UpdLog ('WARNING: WAKE-REPORT not written ({0}) -- nothing is proven by this run' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterWakeEntry {
    <#
        SI_UPDATER_MODE = wake: THIS EXECUTION IS caj-si-updater-wake (the receiver; container\updater\_shared\SI-UpdaterWake.ps1).
        Signs in as the job's identity (the updater identity), then reads its queues and starts what the allow-list lets it
        (SI-WakeValidate.ps1) -- nothing of the update runs. Returns the exit code.
    #>
    param([hashtable]$Env = @{})
    $get = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
    $sub = & $get 'SI_UPDATER_SUBSCRIPTION_ID'
    if (-not $sub) { Write-Host '[WARN] the wake job does not name its subscription (SI_UPDATER_SUBSCRIPTION_ID)'; return 2 }
    . (Join-Path $PSScriptRoot '_shared/SI-UpdaterWake.ps1')
    if ($siAutoRoot) { $wrf = [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-WakeReport.ps1'); if (Test-Path -LiteralPath $wrf) { . $wrf } }
    $wakeWho = Connect-SIUpdaterRest -Env $Env -SubscriptionId $sub
    Write-Host ('[INFO] updater wake: signed in as {0}' -f $wakeWho)
    $rest = Get-SIUpdaterRest
    $arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') }
    Invoke-SIUpdaterWakeRun -Rest $rest -Arm $arm -Env $Env
}

function Invoke-SIUpdaterSupportQueryStep {
    <#
        #1637 (framework PRIVATE-SUPPORT-READ-1 v2; owner decisions 15f4b90b + 48ae1150): the support read's Azure side on EVERY
        update run (both editions; before the roll and again after it): the read identity, its queue si-support-query, the read
        identity's three rights, the Invardia Support app's Sender right, and the job caj-si-support-query -- each read back
        (setup\_shared\SI-SupportQuerySetup.ps1).
          * THE IMAGE is the updater's OWN release image -- <the install's registry>/si-orchestrator@<the digest of this
            release's tag> -- never one read from another job; not in the registry yet = the job is only compared (-SkipJob).
          * THE REGISTRY is found by its login server across the subscription (SI_UPDATER_ACR, Get-SIUpdaterRegistry).
          * THE LEVEL, THE SUPPORT APP AND THE ENVIRONMENT come from Invardia's OWN answer this run (the support-consent step:
            $global:SI_UpdaterInvardiaSupportLevel / ...SupportAppId / ...EnvironmentId); the level falls back to the recorded one
            (cfg.SupportQueryInstall only -- never cfg.InstallState) when Invardia was not read. A GRANT of the Sender right is pinned to Invardia's app; a REMOVAL at level
            none takes SI's own assignment of Invardia's app AND of the recorded app.
          * THE INSTALL'S OWN VALUES the job needs are kept in cfg.SupportQueryInstall -- a table the ENGINE IS DENIED every write
            to: the install id (the install's Key Vault, SI-InstallId), the Invardia environment, the support level of EVERY kind
            (none | read | troubleshoot | setup, with the time it became that level) and the Support app Invardia names (pinned)
            -- the last two only from Invardia's own answer this run; read back. So is the check
            of the job (DriftJson): written only when the compare RAN ("same" never from a skipped compare), with the last
            execution compared (the next run compares every execution since); a difference is also in this run's own report
            (step post-roll, si-upd-0808) and the heartbeat raises si-upd-0808 from the table.
        Its own step name ('support-query'), reset afterwards. A Support app whose service principal cannot be read counts as
        no Support app. NEVER throws, never fails or holds the update; a refusal is one line, the next run tries again.
        Seams (tests): -Arm, -Lib, -Sleep, -InstallId, -SupportPrincipalId, -RecordedSupportPrincipalId, -Jobs, -Image,
        -RegistryServer, -InvardiaAppId, -InvardiaEnvironmentId, -InvardiaLevel, -InvardiaAppIdCleared, -InvardiaEnvironmentIdCleared
        (Invardia sent that value EXPLICITLY empty: the recorded one is cleared). Returns the result or $null.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep, [AllowNull()]$InstallId = $null, [AllowNull()]$SupportPrincipalId = $null,
          [AllowNull()]$RecordedSupportPrincipalId = $null, [object[]]$Jobs, [AllowNull()]$Image = $null, [AllowNull()]$RegistryServer = $null,
          [AllowNull()]$InvardiaAppId = $null, [AllowNull()]$InvardiaEnvironmentId = $null, [AllowNull()]$InvardiaLevel = $null,
          [AllowNull()]$InvardiaAppIdCleared = $null, [AllowNull()]$InvardiaEnvironmentIdCleared = $null,
          # #1639 test seam: the layer's accept state as Azure says it ({ private; decision; bundleSha256 }); default: read from Azure
          [scriptblock]$TrustState)
    # no Pro database at this run (nothing to read the install's state from): nothing to do, nothing said
    if (-not $Store -or -not $Store.Invoke) { return $null }
    $prevStep = $global:SI_UpdaterStep
    $global:SI_UpdaterStep = 'support-query'
    $senderSaved = $false
    try {
      # 3.1.110 (#1759): the inner try's finally records a Sender check this run did not reach (below)
      try {
        $root = if ($siAutoRoot) { $siAutoRoot } else { '' }
        $file = if ($Lib) { $Lib } elseif ($root) { [IO.Path]::Combine($root, 'setup', '_shared', 'SI-SupportQuerySetup.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        $dir = Split-Path -Parent $file
        if (-not (Get-Command -Name Get-SIDbInitTemplateJob -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($dir, 'SI-DbInitJob.ps1')) }
        if (-not (Get-Command -Name Resolve-SISupportGrantPrincipal -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($dir, 'SI-SupportGrantUpdate.ps1')) }
        $get = { param($k) if ($Env.ContainsKey($k)) { [string]$Env[$k] } else { [string][Environment]::GetEnvironmentVariable($k) } }
        $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        # the engine jobs' environment, location and workload profile (never their image)
        if (-not $PSBoundParameters.ContainsKey('Jobs')) { $Jobs = @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider 'Microsoft.App/jobs') -List | Where-Object { $_ }) }
        $tpl = Get-SIDbInitTemplateJob -Jobs $Jobs
        if (-not $tpl.Ok) { Write-UpdLog ('WARNING: support query: {0} -- checked again at the next update' -f $tpl.Problem); return $null }
        $tplJob = @($Jobs | Where-Object { [string]$_.name -eq $tpl.Name })[0]
        # N3: THE ENVIRONMENT is the one SecurityInsight's OWN updater job runs in (this job: the install record's updater, else
        # caj-si-updater) -- compared with the engine job's; never one outside the subscription
        $updName = Get-SIUpdaterInstallName -Role updater -Env $Env   # DATA-SI3-043: the install record, else today's name
        $ownJob = @($Jobs | Where-Object { [string]$_.name -eq $updName })[0]
        $ownEnv = ''; if ($ownJob) { try { $ownEnv = [string]$ownJob.properties.environmentId } catch { $ownEnv = '' } }
        $sqEnv = [string]$tpl.EnvironmentId
        if ($ownEnv) {
            if ($ownEnv -ine $sqEnv) { Write-UpdLog ('WARNING: support query: the engine job {0} runs in another Container Apps environment than the updater''s own job {1} -- the support query job is made in the updater''s' -f $tpl.Name, $updName) }
            $sqEnv = $ownEnv
        } else { Write-UpdLog ('support query: the updater''s own job {0} was not found in the list -- the engine job''s environment is used' -f $updName) }
        if ($sqEnv -notlike ('/subscriptions/{0}/*' -f $SubscriptionId)) { Write-UpdLog ('WARNING: support query: the environment {0} is not in the install''s subscription -- checked again at the next update' -f $sqEnv); return $null }
        $acct = Get-SISupportGrantJobEnvValue -Job $tplJob -Name 'SI_STORAGE_ACCOUNT'
        $wp = ''; try { $wp = [string]$tplJob.properties.workloadProfileName } catch { $wp = '' }
        # THE REGISTRY by its login server (the updater's own lookup across the subscription), and THE RELEASE'S OWN IMAGE
        if ($null -eq $RegistryServer) {
            $RegistryServer = ''
            $acrName = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acr })   # DATA-SI3-043: the install record
            if ($acrName) { try { $RegistryServer = [string](Get-SIUpdaterRegistry -AcrName $acrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup).loginServer } catch { $RegistryServer = '' } }
        }
        if (-not $RegistryServer) { Write-UpdLog 'WARNING: support query: the install''s registry is not known to this run -- checked again at the next update'; return $null }
        $skipJob = $false
        if ($null -eq $Image) {
            # the image the engine jobs RUN, read back, when they all run this release and the registry names it (as the database
            # setup job: Get-SIUpdaterReleaseOrchestratorImage) -- anything else = the job is not written in this run, and why is said
            $Image = ''
            $ri = Get-SIUpdaterReleaseOrchestratorImage -RegistryServer $RegistryServer -Version (Get-SIUpdaterReleaseVersion -SIRoot (Split-Path -Parent (Split-Path -Parent $dir))) -Jobs $Jobs
            if ($ri.Ok) { $Image = [string]$ri.Image }
            else { $skipJob = $true; $Image = '{0}/si-orchestrator:pending' -f $RegistryServer; Write-UpdLog ('support query: its job is not written in this run: {0} -- the next run tries again' -f $ri.Why) }
        }
        # Invardia's own answer this run (the support-consent step); the recorded state only as the fallback for the level
        if ($null -eq $InvardiaAppId) { $InvardiaAppId = [string](Get-Variable -Scope Global -Name SI_UpdaterInvardiaSupportAppId -ValueOnly -ErrorAction SilentlyContinue) }
        if ($null -eq $InvardiaEnvironmentId) { $InvardiaEnvironmentId = [string](Get-Variable -Scope Global -Name SI_UpdaterInvardiaEnvironmentId -ValueOnly -ErrorAction SilentlyContinue) }
        if ($null -eq $InvardiaLevel) { $InvardiaLevel = [string](Get-Variable -Scope Global -Name SI_UpdaterInvardiaSupportLevel -ValueOnly -ErrorAction SilentlyContinue) }
        # N1: Invardia sent the app / the environment EXPLICITLY empty -- the recorded one is cleared (the job then refuses)
        if ($null -eq $InvardiaAppIdCleared) { $InvardiaAppIdCleared = [bool](Get-Variable -Scope Global -Name SI_UpdaterInvardiaAppIdCleared -ValueOnly -ErrorAction SilentlyContinue) }
        if ($null -eq $InvardiaEnvironmentIdCleared) { $InvardiaEnvironmentIdCleared = [bool](Get-Variable -Scope Global -Name SI_UpdaterInvardiaEnvironmentIdCleared -ValueOnly -ErrorAction SilentlyContinue) }
        $appCleared = [bool]$InvardiaAppIdCleared; $envCleared = [bool]$InvardiaEnvironmentIdCleared
        if ("$InvardiaAppId" -notmatch $guid) { $InvardiaAppId = '' }
        if ("$InvardiaEnvironmentId" -notmatch $guid) { $InvardiaEnvironmentId = '' }
        # THE TRUSTED ROW (cfg.SupportQueryInstall: written only by the updater, the engine DENIED every write) -- the ONLY
        # recorded state the Sender logic uses: the level when Invardia was not read, and the recorded app. Nothing from
        # cfg.InstallState (an engine-writable table) feeds it.
        $readRow = { @(& $Store.Invoke (Get-SISupportQueryInstallSql -Read) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } | Where-Object { $null -ne $_ })[0] }
        $have = $null; try { $have = & $readRow } catch { $have = $null }
        # a row there that the UPDATER did not write is NOT trusted: no fallback, no recorded app; rewritten in full below
        $trusted = -not ($have -and [int]$have.RowThere -eq 1 -and [string]$have.UpdatedBy -ne 'caj-si-updater')
        $recLevel = if ($trusted -and $have -and [string]$have.SupportLevel -in 'none', 'read', 'troubleshoot', 'setup') { [string]$have.SupportLevel } else { '' }
        $recApp = if ($trusted -and $have -and [string]$have.SupportAppId -match $guid) { ([string]$have.SupportAppId).ToLowerInvariant() } else { '' }
        # the level (EVERY kind) and the app written ONLY from Invardia's own answer this run
        $ivLevel = if ("$InvardiaLevel".Trim().ToLowerInvariant() -in 'none', 'read', 'troubleshoot', 'setup') { "$InvardiaLevel".Trim().ToLowerInvariant() } else { '' }
        $level = if ($ivLevel) { $ivLevel } else { $recLevel }
        $resolve = { param($app) if (-not $app) { return '' }; try { [string](Resolve-SISupportGrantPrincipal -Rest (Get-SIUpdaterRest) -AppId $app) } catch { '' } }
        $spUnread = $false
        if ($null -eq $SupportPrincipalId) { $SupportPrincipalId = ''; if ($InvardiaAppId) { try { $SupportPrincipalId = [string](Resolve-SISupportGrantPrincipal -Rest (Get-SIUpdaterRest) -AppId $InvardiaAppId -Unread ([ref]$spUnread)) } catch { $spUnread = $true } } }
        if ($null -eq $RecordedSupportPrincipalId) { $RecordedSupportPrincipalId = if ($recApp -and $recApp -ne $InvardiaAppId) { & $resolve $recApp } else { [string]$SupportPrincipalId } }
        # the install id and the environment into cfg.SupportQueryInstall (the engine may not write it), read back
        if ($null -eq $InstallId) {
            $InstallId = ''
            $kv = & $get 'SI_UPDATER_KEY_VAULT'
            if ($kv.Trim() -and -not (Get-Module -Name Pester)) { try { $InstallId = ([string](Get-SIKeyVaultSecretValue -VaultName $kv.Trim() -Name 'SI-InstallId')).Trim() } catch { $InstallId = '' } }
        }
        if ("$InstallId" -notmatch $guid) { $InstallId = '' }
        $vals = @{ InstallId = $(if ($InstallId) { "$InstallId".ToLowerInvariant() } else { $null }); EnvironmentId = $(if ($InvardiaEnvironmentId) { "$InvardiaEnvironmentId".ToLowerInvariant() } elseif ($envCleared) { '' } else { $null }); SupportLevel = $(if ($ivLevel) { $ivLevel } else { $null }); SupportAppId = $(if ($InvardiaAppId) { "$InvardiaAppId".ToLowerInvariant() } elseif ($appCleared) { '' } else { $null }); DriftJson = $null }
        $readsBack = { param($h) -not (($InstallId -and [string]$h.InstallId -ne "$InstallId".ToLowerInvariant()) -or ($InvardiaEnvironmentId -and [string]$h.EnvironmentId -ne "$InvardiaEnvironmentId".ToLowerInvariant()) -or ($ivLevel -and [string]$h.SupportLevel -ne $ivLevel) -or ($InvardiaAppId -and [string]$h.SupportAppId -ne "$InvardiaAppId".ToLowerInvariant()) -or ($appCleared -and -not $InvardiaAppId -and [string]$h.SupportAppId) -or ($envCleared -and -not $InvardiaEnvironmentId -and [string]$h.EnvironmentId)) }
        if (-not $trusted) {
            # NOT the updater's row: rewritten IN FULL from Invardia's answer (every value this run), else marked untrusted
            # (no level, no app -- the view gives nothing, the job refuses) until a run can rewrite it
            $complete = $InstallId -and $InvardiaEnvironmentId -and $ivLevel -and ($InvardiaAppId -or $ivLevel -eq 'none')
            try {
                if ($complete) {
                    $null = & $Store.Invoke (Get-SISupportQueryInstallSql -Full) $vals 'nonquery'
                    $have = & $readRow
                    if ([string]$have.UpdatedBy -eq 'caj-si-updater' -and (& $readsBack $have)) { Write-UpdLog 'WARNING: support query: cfg.SupportQueryInstall held a row not written by the updater -- rewritten in full from Invardia''s answer, and read back' }
                    else { Write-UpdLog 'WARNING: support query: the rewritten install row does not read back -- the job refuses every request until it does' }
                } elseif ([string]$have.UpdatedBy -ne 'caj-si-updater (untrusted)') {
                    $null = & $Store.Invoke (Get-SISupportQueryInstallSql -Untrusted) @{} 'nonquery'
                    Write-UpdLog 'WARNING: support query: cfg.SupportQueryInstall holds a row not written by the updater -- marked untrusted (no level, no app: the job refuses every request) until Invardia''s answer rewrites it in full'
                    $have = & $readRow
                } else { Write-UpdLog 'WARNING: support query: the install row is still untrusted -- the job refuses every request until Invardia''s answer rewrites it in full' }
            } catch { Write-UpdLog ('WARNING: support query: the untrusted install row could not be handled ({0}) -- the job refuses every request until it is' -f $_.Exception.Message) }
        } elseif ($InstallId -or $InvardiaEnvironmentId -or $ivLevel -or $InvardiaAppId -or $appCleared -or $envCleared) {
            try {
                $null = & $Store.Invoke (Get-SISupportQueryInstallSql) $vals 'nonquery'
                $have = & $readRow
                if (-not (& $readsBack $have)) { Write-UpdLog 'WARNING: support query: the install''s own values do not read back in cfg.SupportQueryInstall -- the job refuses every request until they do' }
            } catch { Write-UpdLog ('WARNING: support query: the install''s own values could not be kept in the database ({0}) -- the job refuses every request until they are' -f $_.Exception.Message) }
        }
        if (-not $InstallId -and -not [string]$have.InstallId) { Write-UpdLog 'support query: the install has no lasting install id yet (SI-InstallId) -- the job refuses every request until it has one' }
        # the last check (the drift record): every execution since its last compared one is compared now
        $prev = $null; try { if ([string]$have.DriftJson) { $prev = [string]$have.DriftJson | ConvertFrom-Json -ErrorAction Stop } } catch { $prev = $null }
        $lastName = if ($prev -and $prev.PSObject.Properties['lastExecution']) { [string]$prev.lastExecution } else { '' }
        $lastUtc = if ($prev -and $prev.PSObject.Properties['lastExecutionUtc']) { [string]$prev.lastExecutionUtc } else { '' }
        $server = [string]$Store.Server; $db = [string]$Store.Database
        if (-not $server -or -not $db) { Write-UpdLog 'WARNING: support query: the database server is not known to this run -- checked again at the next update'; return $null }
        $a = @{ Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Location = $tpl.Location; EnvironmentId = $sqEnv
                Image = [string]$Image; RegistryServer = [string]$RegistryServer; StorageAccount = [string]$acct; Server = $server; Database = $db
                Level = $level; SupportPrincipalId = [string]$SupportPrincipalId; SupportPrincipalUnread = [bool]$spUnread; InvardiaSupportAppId = [string]$InvardiaAppId; RecordedSupportAppId = $recApp
                RecordedSupportPrincipalId = [string]$RecordedSupportPrincipalId; WorkloadProfileName = $wp; LastExecutionName = $lastName; LastExecutionUtc = $lastUtc; SkipJob = $skipJob; ExpectJob = [bool]$prev }
        if ($Sleep) { $a.Sleep = $Sleep }
        # #1639: the customer CA layer on this job is accepted only as AZURE says now (private + carry, the vault bundle's SHA-256),
        # read by the updater's own identity -- never from cfg.InstallState (engine-writable); any other value is a difference (si-upd-0808)
        if (($TrustState -or (Get-Command -Name Get-SIUpdaterCustomerTrustSupportQueryState -ErrorAction SilentlyContinue)) -and (Get-Command -Name Get-SISupportQueryTrustLayerState -ErrorAction SilentlyContinue)) {
            $a.TrustLayer = Get-SISupportQueryTrustLayerState -Record $(if ($TrustState) { & $TrustState } else { Get-SIUpdaterCustomerTrustSupportQueryState -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup })
        }
        # 3.1.94: the version the release's image was built from, and the image the shared image update may have put on the job
        if ((Get-Command -Name Invoke-SISupportQueryConverge).Parameters.ContainsKey('SharedImage')) {
            $sqVer = ''; try { $sqVer = ([IO.File]::ReadAllText([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $dir)), 'VERSION'))).Trim() } catch { $sqVer = '' }
            # (the release the updater recorded, when it is a build of that VERSION: what every mark names)
            $sqRec = if ($ownJob) { Get-SIUpdaterJobMark -Job $ownJob -Name 'si-installed' } else { '' }
            if ($sqVer -and $sqRec.StartsWith($sqVer + '.', [StringComparison]::Ordinal)) { $sqVer = $sqRec }
            $a.CodeVersion = $sqVer
            if (Get-Command -Name Get-SIUpdaterSharedImage -ErrorAction SilentlyContinue) { $a.SharedImage = { param($Resource, $LoginServer, $Repo, $CodeVersion) Get-SIUpdaterSharedImage -Resource $Resource -LoginServer $LoginServer -Repo $Repo -CodeVersion $CodeVersion } }
        }
        $r = Invoke-SISupportQueryConverge @a
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l.Level -eq 'warn') { 'WARNING: ' + $l.Text } else { $l.Text }) }
        # #1749 (b): the Support app's send right on si-support-query, CHECKED at every run -- recorded in cfg.InstallState
        # 'SupportQuerySender' (updater-only; the heartbeat raises si-upd-0827 from it) and, while it is missing at a level that
        # allows a read, said in this run's own report as a WARNING (si-upd-0827 is in the warning list: never a failed update).
        # Not known this run never overwrites known (the known fields are kept byte for byte).
        # 3.1.110 (#1759): not known this run (error / pending / unknown) = a streak on the kept record; the third nightly check in
        # a row is said too (Save-SIUpdaterSupportQuerySender)
        if ($r.PSObject.Properties['Sender']) { $null = Save-SIUpdaterSupportQuerySender -Store $Store -Sender $r.Sender; $senderSaved = $true }
        # THE CHECK -- only when it RAN ("same" is never written from a compare that did not run); in this run's own report too
        if (@($r.Drift).Count) {
            $what = (@($r.Drift) -join '; '); if ($what.Length -gt 300) { $what = $what.Substring(0, 297) + '...' }
            Add-SIUpdaterFailureIf 'post-roll' ('the support query job caj-si-support-query was changed outside SecurityInsight: {0}' -f $what) 'si-upd-0808'
        }
        if ($r.Compared -or @($r.Drift).Count) {
            try {
                $now = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                $since = $now; if ($prev -and "$($prev.state)" -eq 'changed' -and $prev.PSObject.Properties['sinceUtc'] -and $prev.sinceUtc) { $since = [string]$prev.sinceUtc }
                $rec = if (@($r.Drift).Count) {
                    $what = (@($r.Drift) -join '; '); if ($what.Length -gt 1200) { $what = $what.Substring(0, 1197) + '...' }
                    [ordered]@{ state = 'changed'; sinceUtc = $since; checkedUtc = $now; what = $what }
                } else { [ordered]@{ state = 'same'; checkedUtc = $now } }
                $rec.lastExecution = [string]$r.LastExecutionName; $rec.lastExecutionUtc = [string]$r.LastExecutionUtc
                $val = ConvertTo-Json -Compress -InputObject $rec
                $null = & $Store.Invoke (Get-SISupportQueryInstallSql) @{ InstallId = $null; EnvironmentId = $null; SupportLevel = $null; SupportAppId = $null; DriftJson = $val } 'nonquery'
            } catch { Write-UpdLog ('support query: the job''s check could not be recorded ({0})' -f $_.Exception.Message) }
        }
        $r
      } finally {
        # 3.1.110 (#1759, coordinator 2b): the step ended BEFORE the Sender check (a return above, or a throw) = not known this
        # run ('unknown'), in the same streak -- nothing real stays silent. The level: Invardia's answer this run, else the record's.
        if (-not $senderSaved) {
            $ul = "$(Get-Variable -Scope Global -Name SI_UpdaterInvardiaSupportLevel -ValueOnly -ErrorAction SilentlyContinue)".Trim().ToLowerInvariant()
            if ($null -ne $InvardiaLevel -and "$InvardiaLevel".Trim()) { $ul = "$InvardiaLevel".Trim().ToLowerInvariant() }
            if ($ul -notin 'none', 'read', 'troubleshoot', 'setup') { $ul = '' }
            # level none: the right is not wanted -- nothing to confirm, no streak
            if ($ul -ne 'none') { $null = Save-SIUpdaterSupportQuerySender -Store $Store -Sender ([pscustomobject]@{ State = 'unknown'; Level = $ul }) }
        }
      }
    } catch { Write-UpdLog ('WARNING: support query: not checked ({0}) -- the next run tries again' -f $_.Exception.Message); $null }
    finally { $global:SI_UpdaterStep = $prevStep }
}

function Save-SIUpdaterSupportQuerySender {
    <#
        #1749 (b) / 3.1.110 (#1759): this run's check of the Support app's send right on si-support-query, recorded in
        cfg.InstallState 'SupportQuerySender' (updater-only; the heartbeat raises si-upd-0827 from it) and, when it is MISSING
        (refused) or has NOT been KNOWN on the third nightly check in a row (error / pending / unknown for SenderUnknownHours) at a
        level that allows a read, said in this run's own report as a WARNING (si-upd-0827 is in the warning list: never a failed
        update). Decided by THIS run's state -- a refused sinceUtc kept on the record under a streak never says it again by
        itself. Needs SI-SupportQuerySetup.ps1 dot-sourced (else nothing). Never throws. Returns the record written, or $null.
    #>
    param($Store, $Sender)
    if (-not $Store -or -not $Store.Invoke -or -not $Sender -or -not (Get-Command -Name Get-SISupportQuerySenderRecord -ErrorAction SilentlyContinue)) { return $null }
    try {
        $prevSender = ''; try { $prevSender = [string](@(& $Store.Invoke (Get-SISupportQuerySenderSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0].Value) } catch { $prevSender = '' }
        $srec = Get-SISupportQuerySenderRecord -Sender $Sender -Previous $prevSender
        if (-not $srec) { return $null }
        $null = & $Store.Invoke (Get-SISupportQuerySenderSql) @{ Value = (ConvertTo-Json -Compress -InputObject $srec) } 'nonquery'
        $st = [string]$Sender.State
        $lvs = @((Get-SISupportQueryNames).SenderLevels)
        if ($st -eq 'refused' -and [string]$srec.level -in $lvs) {
            Add-SIUpdaterFailureIf 'post-roll' ('the Invardia Support app does not hold its send right on the queue si-support-query ({0}) although the support level {1} allows a read' -f $st, $srec.level) 'si-upd-0827'
        } elseif ($st -in 'error', 'pending', 'unknown' -and (Test-SISupportQuerySenderUnknownLong -Record $srec)) {
            Add-SIUpdaterFailureIf 'post-roll' ('the Invardia Support app''s send right on the queue si-support-query could not be confirmed since {0} ({1} on this check) although the support level {2} allows a read' -f $srec.unknownSinceUtc, $st, $srec.unknownLevel) 'si-upd-0827'
        }
        $srec
    } catch { Write-UpdLog ('WARNING: support query: the check of the Support app''s send right could not be recorded ({0}) -- the next update records it' -f $_.Exception.GetType().Name); $null }
}

function Invoke-SIUpdaterWebJobRightsStep {
    <#
        SECURE-WEB-1 (framework 12.11f, Invardia 2026-11-14): the internet-facing identities (every identity of the install's
        container apps: the web app with its sign-in front, the MCP app) hold NO job, owner / contributor, role-assignment,
        registry-push or vault-admin right. On every update run (both editions, also in an apply-settings run: it is a security
        rule, not a code change) they are READ (setup\_shared\SI-WebJobRights.ps1, Read-SIWebJobRights): one that is there is a
        SECURITY line and a finding Invardia hears at once (step 'web-rights'). Nothing is removed (the owner, 2026-12-27). NEVER
        throws, never fails or holds the update. Seams (tests): -Arm { param($Method, $Path, $ApiVersion) }, -Lib. Returns the
        result or $null.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Arm, [string]$Lib = '')
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-WebJobRights.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { Write-UpdLog 'WARNING: internet-facing identities: not checked (the rights library is missing from this release)'; return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, [string]$ApiVersion) Invoke-SIUpdaterArm -Method $Method -Path $Path -ApiVersion $ApiVersion -AllowNotFound:($Method -eq 'GET') } }
        $r = Read-SIWebJobRights -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l -match '^SECURITY:|NOT CHECKED') { 'WARNING: ' + $l } else { $l }) }
        foreach ($f in @($r.Found)) { Add-SIUpdaterFailureIf 'web-rights' ('SECURITY: the internet-facing identity {0} ({1}) holds "{2}" on {3}{4}' -f $f.Identity, $f.App, $f.Role, $f.Scope, $(if ($f.Jobs) { ' -- the job(s) {0} use the same identity' -f $f.Jobs } else { '' })) }
        $r
    } catch { Write-UpdLog ('WARNING: internet-facing identities: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Read-SIUpdaterAiSettingRows {
    <#
        #1257: the AI settings rows of cfg.Setting (SI_EnableAI, OpenAI_endpoint, OpenAI_deployment, OpenAI_apiVersion; the
        solution scope). @{ Known; Rows } -- Known = $false when there is no database or it could not be read (then no step
        changes anything on a guess).
    #>
    param($Store)
    if (-not ($Store -and $Store.Invoke)) { return [pscustomobject]@{ Known = $false; Rows = @() } }
    try {
        $rows = @(& $Store.Invoke "IF OBJECT_ID('cfg.Setting') IS NOT NULL SELECT Name, ValueJson FROM cfg.Setting WHERE Scope = N'solution' AND Name IN (N'SI_EnableAI', N'OpenAI_endpoint', N'OpenAI_deployment', N'OpenAI_apiVersion')" @{} 'reader' | ForEach-Object { $_ })
        [pscustomobject]@{ Known = $true; Rows = $rows }
    } catch { [pscustomobject]@{ Known = $false; Rows = @() } }
}

function Invoke-SIUpdaterAiSettingsStep {
    <#
        #1257 AI WITHOUT A KEY -- THE AI SETTINGS REACH THE WEB CHAT AND THE ENGINES (setup\_shared\SI-AiSettings.ps1,
        Invoke-SIAiSettings): with SI_EnableAI true the web app gets Chat__Endpoint / Chat__Deployment and every engine job
        OPENAI_ENDPOINT / OPENAI_DEPLOYMENT / OPENAI_APIVERSION from the database settings; with AI off the web app's two are
        removed. A PATCH only where a value differs (a new web revision only then), read back. Never a key. Settings that
        could not be read = nothing changed. On every run, also an apply-settings run (a saved setting arrives there).
        The setting SI_Updater_AiSettings = plan: the plan only (DATA-SI3-B011: the database only; the job's SI_UPDATER_AI_SETTINGS decides nothing). NEVER throws.
        Seams (tests): -Arm { param($Method, $Path, $ApiVersion, $Body) }, -Lib, -Sleep, -SettingRows + -SettingsKnown.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, $Store, [hashtable]$Env = @{},
          [scriptblock]$Arm, [string]$Lib = '', [scriptblock]$Sleep, [object[]]$SettingRows, [bool]$SettingsKnown = $true,
          # #1265 (c) (tests): the setting OpenAI_apiKey as read -- empty | set | unknown (default: one flag read from -Store)
          [string]$KeySetting = '')
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-AiSettings.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, [string]$ApiVersion, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -ApiVersion $ApiVersion -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        if ($null -eq $SettingRows) { $read = Read-SIUpdaterAiSettingRows -Store $Store; $SettingRows = @($read.Rows); $SettingsKnown = [bool]$read.Known }
        $mode = if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_AiSettings' } else { '' }
        $plan = ("$mode".Trim() -ieq 'plan')
        $global:SI_UpdaterStep = 'settings'
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $jobs = @()
        $want = Get-SIAiSettingsWant -Settings (ConvertFrom-SIAiSettingRows -Rows $SettingRows) -Known $SettingsKnown
        if ($want.State -eq 'on') { $jobs = @((& $Arm 'GET' ($rgId + '/providers/Microsoft.App/jobs') '2025-07-01' $null).value) }
        # #1265 (c): the setting OpenAI_apiKey (a flag only, never the value) -- decides whether a plain legacy key may go
        $keySet = if ($want.State -ne 'on') { 'unknown' } elseif ($KeySetting) { $KeySetting } elseif ($Store -and $Store.Invoke -and (Get-Command -Name Read-SIAiKeySetting -ErrorAction SilentlyContinue)) { Read-SIAiKeySetting -Invoke $Store.Invoke } else { 'unknown' }
        $p = @{ Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; WebAppName = (Get-SIUpdaterInstallName -Role web -Env $Env)
                Jobs = $jobs; Settings = (ConvertFrom-SIAiSettingRows -Rows $SettingRows); Known = $SettingsKnown; WhatIf = $plan; KeySetting = $keySet }
        if ($Sleep) { $p['Sleep'] = $Sleep }
        $r = Invoke-SIAiSettings @p
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l -match 'could not|does not read back|not checked|but ') { 'WARNING: ' + $l } else { $l }) }
        $r
    } catch { Write-UpdLog ('WARNING: AI settings: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterOpenAIRightsStep {
    <#
        #1257 AI WITHOUT A KEY: when the install has Azure OpenAI configured (OpenAI_endpoint -- the Pro setting, else a job's
        OPENAI_ENDPOINT, else the web app's Chat__Endpoint), whether the engine's identity and the web app's identity (web
        chat) hold "Cognitive Services OpenAI User" on THAT resource -- READ ONLY (setup\_shared\SI-OpenAIRights.ps1,
        Get-SIOpenAIRightsState). SecurityInsight never grants it: the customer or Invardia does, on the control plane; a
        missing one is a support step in the log -- never a failed update. Not configured: nothing is read.
        NEVER throws. Seams (tests): -Arm { param($Method, $Path, $ApiVersion, $Body) }, -Lib, -SettingRows.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, $Store, [hashtable]$Env = @{},
          [scriptblock]$Arm, [string]$Lib = '', [object[]]$SettingRows)
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-OpenAIRights.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # dot-sourced and called HERE, in this scope (never from a .GetNewClosure() block: see Invoke-SIUpdaterSupportQueue)
        . $file
        # a READ seam: GET only (the check sends nothing else; anything else is refused here too)
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, [string]$ApiVersion, $Body) if ($Method -ne 'GET') { throw ('the Azure OpenAI rights check only reads (refused: {0})' -f $Method) }; Invoke-SIUpdaterArm -Method GET -Path $Path -ApiVersion $ApiVersion -AllowNotFound } }
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $api = Get-SIOpenAIRightsApi
        $jobs = @((& $Arm 'GET' ($rgId + '/providers/Microsoft.App/jobs') $api.Apps $null).value)
        $apps = @((& $Arm 'GET' ($rgId + '/providers/Microsoft.App/containerApps') $api.Apps $null).value)
        if ($null -eq $SettingRows) { $SettingRows = @((Read-SIUpdaterAiSettingRows -Store $Store).Rows) }
        # OPENAI-CAP (owner 2026-11-21): with AI switched OFF in the settings nothing is checked and no support step is said --
        # an endpoint left in the settings must never read as "give the engine the AI role" (internal 3.1.41: it did)
        $aiOn = @($SettingRows | Where-Object { [string]$_.Name -eq 'SI_EnableAI' } | Where-Object { "$($_.ValueJson)".Trim('"', ' ') -match '^(?i:true|1)$' }).Count -gt 0
        if (-not $aiOn) { Write-UpdLog 'Azure OpenAI rights: AI is off in the settings -- not checked'; return $null }
        $endpoint = Resolve-SIOpenAIEndpointSetting -SettingRows $SettingRows -Jobs $jobs -Apps $apps
        if (-not $endpoint) { return $null }
        $principals = @(Get-SIOpenAIRightsPrincipals -Jobs $jobs -Apps $apps -WebAppName (Get-SIUpdaterInstallName -Role web -Env $Env))
        $global:SI_UpdaterStep = 'settings'
        $r = Get-SIOpenAIRightsState -Arm $Arm -SubscriptionId $SubscriptionId -Endpoint $endpoint -Principals $principals
        foreach ($l in @($r.Lines)) { Write-UpdLog $(if ($l -match 'NOT CHECKED|support step') { 'WARNING: ' + $l } else { $l }) }
        $r
    } catch { Write-UpdLog ('WARNING: Azure OpenAI rights: not checked ({0}) -- the next update checks again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterControlPlaneStep {
    <#
        #1270 CONTROL-PLANE VALUES (Invardia ruling 2026-11-15: install state is never changed by an ops SQL write): what
        Invardia sets on THIS job's environment -- SI_UPDATER_STATE_IDENTITYMOVEMODE (plan | apply | off) and
        SI_UPDATER_SETTINGS (a JSON object, allow-listed settings only, never a secret) and SI_UPDATER_OUTPUTS (the output
        columns / outputs shipped switched off, switched on or off as an Admin's change does) -- written into the Pro store by
        this update itself, each with its change-log row and read back (setup\_shared\SI-ControlPlaneValues.ps1). Runs
        BEFORE the identity-names step, so a mode set on the job is the mode that step reads in the same run. Each applied
        value is one line; a refusal is a warning, never a failed update. The library is dot-sourced and called HERE, in
        this scope (never from a .GetNewClosure() scriptblock: see Invoke-SIUpdaterSupportQueue). NEVER throws.
        -Lib: the test seam (another copy of the step file); -Store: the Pro store.
    #>
    param([hashtable]$Env = @{}, $Store, [string]$Lib = '')
    try {
        if (-not $Store) { return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-ControlPlaneValues.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        $global:SI_UpdaterStep = 'control-plane'
        . $file
        $root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $file))
        $cpv = Invoke-SIControlPlaneValues -Env $Env -Store $Store -SIRoot $root -UpdaterJob (Get-SIUpdaterInstallName -Role updater -Env $Env) -Log { param($m) Write-UpdLog $m }
        # owner 2026-11-17: the remediation task outputs on by default -- once per install that sends to ServiceNow, read back
        if (Get-Command -Name Invoke-SIDefaultTaskOutputsStep -ErrorAction SilentlyContinue) { $null = Invoke-SIDefaultTaskOutputsStep -Store $Store -SIRoot $root -Log { param($m) Write-UpdLog $m } }
        $cpv
    } catch { Write-UpdLog ('WARNING: control-plane values: not applied ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterSupportChangeStep {
    <#
        THE SUPPORT ADD-PERSON ACTION (owner 2026-12-16: "build the support add-person action"; framework SUPPORT-CHANGE-SIGNED-1
        + SUPPORT-SETTABLE-1): every Invardia-signed support change request the support grant job checked and handed over
        (cfg.InstallState 'SupportChange:<id>') is checked AGAIN, claimed once and carried out through the Access page's own
        statement -- add or raise only -- as THIS job's identity, read back, mailed to the SuperAdmins
        (setup\_shared\SI-SupportAccessAddApply.ps1). Every run, the apply-settings run the grant job asks for included. One
        SUPPORT-CHANGE line per request. The library is dot-sourced and called HERE (never from a .GetNewClosure() block).
        NEVER throws; never fails the update. -Lib / -Graph / -Mail: test seams.
    #>
    param($Store, [hashtable]$Env = @{}, [string]$Lib = '', [scriptblock]$Graph, [scriptblock]$Mail)
    try {
        if (-not $Store) { return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-SupportAccessAddApply.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        # (no step name of its own: it adds no failure; 'settings' is a name the uplink knows)
        $global:SI_UpdaterStep = 'settings'
        . $file
        $root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $file))
        if (-not $Graph) { $Graph = { param([string]$Uri) Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method GET -Uri $Uri -Resource 'https://graph.microsoft.com/' -AllowNotFound } }
        if (-not $Mail) {
            $kv = if ($Env.ContainsKey('SI_UPDATER_KEY_VAULT')) { [string]$Env['SI_UPDATER_KEY_VAULT'] } else { [string][Environment]::GetEnvironmentVariable('SI_UPDATER_KEY_VAULT') }
            $rs = if ($kv -and (Get-Command -Name New-SIUpdaterTrustSecretReader -ErrorAction SilentlyContinue)) { New-SIUpdaterTrustSecretReader -VaultName $kv } else { $null }
            $Mail = { param($Notice) Send-SISupportAccessAddMail -Notice $Notice -Store $Store -ReadSecret $rs -SIRoot $root }
        }
        $r = Invoke-SISupportAccessAddApply -Store $Store -Graph $Graph -NowUtc ([datetime]::UtcNow) -Mail $Mail -Log { param($m) Write-UpdLog $m }
        $r
    } catch { Write-UpdLog ('WARNING: support change: not carried out ({0}) -- the request stays and the next run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterSupportRepairStep {
    <#
        THE SIZE OF THE DATABASE ON A SIGNED SUPPORT REQUEST (owner 2026-12-28; framework STANDING-REPAIRS-1): each request the support
        grant job checked and handed over (cfg.InstallState 'SupportRepair:<id>') is checked again here, claimed once and carried out
        as THIS job's identity, only between two runs and holding the install's own lock; then what this identity can do with the
        database is recorded for the heartbeat (setup\_shared\SI-SupportRepairApply.ps1). Every run, the apply-settings run the grant
        job asks for included; the lock is let go of before this step ends. NEVER throws, never fails the update. -Lib: test seam.
    #>
    param($Store, [hashtable]$Env = @{}, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server, [string]$Database, [string]$Lib = '')
    try {
        if (-not $Store) { return $null }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-SupportRepairApply.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        $global:SI_UpdaterStep = 'settings'
        . $file
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $srHolder = Get-SIUpdaterRunGateHolder -Env $Env
        $srWhat = 'the size of the database, asked for by support'
        $a = @{
            Store = $Store; Holder = $srHolder; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Server = $Server; Database = $Database
            Execution = (& $read 'CONTAINER_APP_JOB_EXECUTION_NAME'); Log = { param($m) Write-UpdLog $m }
            Arm = {
                param($Method, $Path, $ApiVersion, $Body)
                switch ($Method) {
                    'LIST'  { Invoke-SIUpdaterArm -Path $Path -ApiVersion $ApiVersion -List }
                    'GET'   { Invoke-SIUpdaterArm -Path $Path -ApiVersion $ApiVersion -AllowNotFound }
                    default { Invoke-SIUpdaterArm -Method $Method -Path $Path -ApiVersion $ApiVersion -Body $Body }
                }
            }
            # the lock every run and every update takes. A rebuild is asked for first (the gate itself would wait for its end, holding
            # the lock); a rebuild that holds the lock is never taken over here (-TakeFrom '')
            Gate = {
                $srFree = "$(@(& $Store.Invoke "SELECT APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session');" @{} 'scalar' | ForEach-Object { $_ })[0])"
                if ($srFree -ne '1' -or "$(@(& $Store.Invoke (Get-SIUpdaterPartitionBuildNotedSql) @{} 'scalar' | ForEach-Object { $_ })[0])" -ne '0') { return $false }
                $srGate = Invoke-SIUpdaterRunGate -Store $Store -Holder $srHolder -What $srWhat -SubscriptionId $SubscriptionId -TakeFrom '' -BusyRetries 1
                [bool]($srGate.Go -and $srGate.LockTaken)
            }
            Beat = { $null = Invoke-SIUpdaterLockBeat -What 'settings'; $null = Update-SIUpdaterRunGateBeat -Store $Store -Holder $srHolder -What $srWhat }
            Release = { Exit-SIUpdaterRunGate -Store $Store -Holder $srHolder }
        }
        Invoke-SISupportRepairApply @a
    } catch { Write-UpdLog ('WARNING: support repair: not carried out ({0}) -- the request stays and the next run tries again, inside its time' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterVulnViewStep {
    <#
        THE VULNERABLE-ITEM VIEW (snowstage.vImportVulnerableItem) as the output map in force wants it: today's columns + the
        switched-on finding-field columns (engine\asset-cmdb\_shared\SI-VulnItemExtra.ps1, Invoke-SIVulnImportViewStep). The
        view is DDL, so it is the UPDATER's -- the engine holds no schema right and only fills the values. Runs after the
        control-plane values (SI_UPDATER_OUTPUTS switches a column in the same run) and again after a roll (a new release's
        schema step). Re-stated only when its columns differ; nothing switched on = metadata reads only. A failure leaves the
        view as it is (one warning; the next update tries again). Never throws, never fails the update. -Lib: test seam.
    #>
    param($Store, [string]$Lib = '', [string]$Root = '')
    try {
        if (-not $Store) { return $null }
        # PUB-6: the Pro part through the ONE seam (engine\_shared\SI-ProParts.ps1)
        $seam = if ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'engine', '_shared', 'SI-ProParts.ps1') } else { '' }
        if ($seam -and -not (Get-Command -Name Get-SIProPartPath -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $seam)) { . $seam }
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot -and (Get-Command -Name Get-SIProPartPath -ErrorAction SilentlyContinue)) { Get-SIProPartPath -Root $siAutoRoot -Name 'cmdb.vulnitemextra' } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        if (-not $Root) { $Root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $file))) }
        # (reported under the step 'control-plane': a step name Invardia's uplink already knows -- the view follows the outputs)
        $global:SI_UpdaterStep = 'control-plane'
        . $file
        Invoke-SIVulnImportViewStep -Invoke $Store.Invoke -SIRoot $Root -Log { param($m) Write-UpdLog $m }
    } catch { Write-UpdLog ('WARNING: the vulnerable-item view was not re-stated ({0}) -- it stays as it is; the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterIdentityNamesStep {
    <#
        #1145 THE IDENTITY NAMES (framework §5.5): the release's setup\_shared\SI-IdentityNamesStep.ps1 with this run's seams --
        ARM and Graph as the updater (its REST client: an answer, never a throw), SQL as the updater, and the database setup
        job's ARM for the SQL side (the job is the SQL admin). The library is dot-sourced and called HERE, in this scope (never
        from a .GetNewClosure() scriptblock: see Invoke-SIUpdaterSupportQueue). A step that stopped is a failure Invardia hears
        (step 'identity-names'); what the updater may not do is a support step in the log -- never a customer action, never a
        failed update. NEVER throws. -Lib: the test seam (another copy of the step file). Returns the step's result or $null.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '',
          [string]$Auth = 'ManagedIdentity', [string]$Lib = '')
    try {
        $file = if ($Lib) { $Lib } elseif ($siAutoRoot) { [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-IdentityNamesStep.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        $global:SI_UpdaterStep = 'identity-names'
        . $file
        $read = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $siInRest = Get-SIUpdaterRest
        $siInSub = $SubscriptionId
        $arm = { param([string]$Method, [string]$Path, $Body)
            $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 60 -Compress } else { $Body }
            $r = & $siInRest $Method (Get-SIArmUri -Path $Path -ApiVersion '2021-04-01') $b 'https://management.azure.com/' @{ 'Content-Type' = 'application/json' }
            [pscustomobject]@{ StatusCode = [int]$r.Status; Content = [string]$r.Body } }
        $graph = { param([string]$Method, [string]$Uri, $Body)
            $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 30 -Compress } else { $Body }
            $r = & $siInRest $Method $Uri $b 'https://graph.microsoft.com/' @{ 'Content-Type' = 'application/json' }
            [pscustomobject]@{ StatusCode = [int]$r.Status; Content = [string]$r.Body } }
        $sql = { param([string]$Server, [string]$Database, [string]$Query, [bool]$Change)
            $st = New-SIUpdaterProStore -Server $Server -Database $Database -SubscriptionId $siInSub
            $rows = & $st.Invoke $Query $null $(if ($Change) { 'nonquery' } else { 'reader' })
            foreach ($h in @($rows)) { if ($h) { [pscustomobject]$h } } }
        $jobArm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') }
        $self = if ($Auth -eq 'ManagedIdentity') { & $read 'SI_UPDATER_CLIENT_ID' } else { '' }
        $r = Invoke-SIUpdaterIdentityNames -SIRoot (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $file))) -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId `
                 -SelfClientId $self -SelfAuth $(if ($Auth -eq 'Certificate') { 'Certificate' } else { 'ManagedIdentity' }) -SelfExecution (& $read 'CONTAINER_APP_JOB_EXECUTION_NAME') -Arm $arm -Graph $graph -Sql $sql -JobArm $jobArm -Log { param($m) Write-UpdLog $m }
        foreach ($f in @($r.Failed)) { if ($f) { Add-SIUpdaterFailureIf 'identity-names' ([string]$f) } }
        $r
    } catch { Write-UpdLog ('WARNING: identity names: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Get-SIUpdaterRgPath {
    <# PURE. /subscriptions/<sub>/resourceGroups/<rg>/providers/<provider path>. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Provider)
    # 3.1.115 review B-S1: the subscription and the resource group are escaped -- a '/', '?', '#' or '%' in a value never
    # changes the ARM path (the provider part is the caller's, built from checked names)
    '/subscriptions/{0}/resourceGroups/{1}/providers/{2}' -f (ConvertTo-SIUpdaterArmSegment $SubscriptionId), (ConvertTo-SIUpdaterArmSegment $ResourceGroup), $Provider
}

function ConvertTo-SIUpdaterArmSegment {
    <# PURE. 3.1.115 review B-S1: ONE segment of an ARM path, escaped -- every character that would end or change the segment
       ('/', '\', '?', '#', '%', white space, control characters) percent-encoded; Azure's own name characters (letters, digits,
       '-', '_', '.', '(', ')') stay as they are. #>
    param([AllowEmptyString()][string]$Value)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in "$Value".ToCharArray()) {
        if ($ch -match '[\\/?#%\s]' -or [char]::IsControl($ch)) { foreach ($b in [Text.Encoding]::UTF8.GetBytes([string]$ch)) { [void]$sb.AppendFormat('%{0:X2}', $b) } }
        else { [void]$sb.Append($ch) }
    }
    $sb.ToString()
}

function Get-SIUpdaterRegistry {
    <#
        The install's registry as ARM knows it: @{ id; name; resourceGroup; loginServer } (what `az acr show` gave): looked up
        in -ResourceGroup -- the install's own (not given: this run's own resource group, $global:SI_UpdaterResourceGroup).
        3.1.121: one that is not there is taken from another resource group only when it is proven to be this install's: every job
        pulls its image from exactly its address (Find-SIUpdaterImageRegistry). 3.1.115 review B-S1 stays: never one that only has
        the same name, and the name must be a registry name. Throws when it is not found.
    #>
    param([Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup)
    if (-not "$ResourceGroup".Trim()) { $ResourceGroup = [string]$global:SI_UpdaterResourceGroup }
    if (-not "$ResourceGroup".Trim()) { throw ("the container registry '{0}' cannot be looked for: the install's resource group is not known" -f $AcrName) }
    if ("$AcrName" -cnotmatch '^[a-zA-Z0-9]{5,50}$') { throw ("'{0}' is not a container registry name" -f $AcrName) }
    # 3.1.122: the one this run has proven at its start is the answer for every step (SI-AcrBuild.ps1 Set-SIInstallRegistry)
    if (Get-Command -Name Get-SIInstallRegistry -ErrorAction SilentlyContinue) {
        $given = Get-SIInstallRegistry -SubscriptionId $SubscriptionId -InstallGroup $ResourceGroup -AcrName $AcrName
        if ($given) { return [pscustomobject]@{ id = $given.Id; name = $given.Name; resourceGroup = $given.ResourceGroup; loginServer = $given.LoginServer } }
    }
    $r = Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.ContainerRegistry/registries/' + (ConvertTo-SIUpdaterArmSegment $AcrName))) -ApiVersion '2023-07-01' -AllowNotFound
    if (-not $r) {
        $e = Find-SIUpdaterImageRegistry -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        # 3.1.124 (#1842): the updater's own job is one of them -- the other jobs alone prove nothing about where the updater pulls from
        if ($e.Registry -and $e.Own -and [string]$e.Registry.name -ieq $AcrName) { $r = $e.Registry }
        else { throw ("the container registry '{0}' was not found in the install's own resource group {1}, and {2}" -f $AcrName, $ResourceGroup, $(if ($e.Registry -and -not $e.Own) { 'the updater job''s own image does not name a registry' } elseif ($e.Registry) { 'the jobs pull their images from another one' } else { $e.Why })) }
    }
    $rg = if ([string]$r.id -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { $ResourceGroup }
    [pscustomobject]@{ id = [string]$r.id; name = [string]$r.name; resourceGroup = $rg
        loginServer = $(if ($r.properties -and $r.properties.PSObject.Properties['loginServer']) { [string]$r.properties.loginServer } else { ('{0}.azurecr.io' -f $AcrName.ToLowerInvariant()) }) }
}

function Get-SIUpdaterJobs {
    <# Every Container Apps job of the resource group (ARM shape, the fast roll's api-version). #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId)
    @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider 'Microsoft.App/jobs') -List | Where-Object { $_ })
}

function Get-SIUpdaterContainerApp {
    <# One container app (ARM shape), $null when there is none. #>
    param([AllowEmptyString()][string]$App, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId)
    if (-not $App) { return $null }
    Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/containerApps/' + $App)) -AllowNotFound
}

function Set-SIUpdaterImage {
    <#
        Points a Container Apps job or app's FIRST container at -Image (what `az containerapp (job) update --image` did): ONE
        read-modify-write -- the resource read, its whole template sent back by ARM PATCH with only that image changed
        (New-SITemplateImagePatchBody); never the configuration. Throws with what Azure said (a 409 = an operation in flight).
    #>
    param([Parameter(Mandatory)][ValidateSet('jobs', 'containerApps')][string]$Kind, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$Image, [double]$MinCpu = 0, [double]$MinMemoryGi = 0,
          # the version -Image was built from: the resource's invardia-code-version in the SAME write (given at all; '' = not known)
          [AllowEmptyString()][string]$CodeVersion)
    $mark = @{}; if ($PSBoundParameters.ContainsKey('CodeVersion')) { $mark.CodeVersion = $CodeVersion }
    $path = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/{0}/{1}' -f $Kind, $Name)
    # #911 (b): a 409 "an operation is in progress" is WAITED OUT -- the resource's provisioningState polled (bounded: at most
    # $script:SIUpdaterBusyWaitMinutes) and the PATCH sent again on a fresh read; never a failure at the first refusal
    Invoke-SIUpdaterPatchWhenFree -Name $Name -Read { Invoke-SIUpdaterArm -Path $path } `
        -Patch { param($now) $null = Invoke-SIUpdaterArm -Method PATCH -Path $path -Body (New-SITemplateImagePatchBody -Resource $now -Image $Image -MinCpu $MinCpu -MinMemoryGi $MinMemoryGi @mark) }
}

$script:SIUpdaterBusyWaitMinutes = 10
$script:SIUpdaterBusyPollSeconds = 15
# global too, for the same reason as $global:SIUpdaterArmApi (the early self-move runs from the release's own script)
$global:SIUpdaterBusyWaitMinutes = $script:SIUpdaterBusyWaitMinutes
$global:SIUpdaterBusyPollSeconds = $script:SIUpdaterBusyPollSeconds

function Test-SIUpdaterOperationInProgress {
    <# PURE. #911: is an ARM refusal "another operation is in progress on this resource" (HTTP 409 ContainerAppOperationInProgress
       / OperationInProgress / AnotherOperationInProgress, or a 409 that says an operation is in progress)? #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    [bool]("$Message" -match '(?i)ContainerAppOperationInProgress|AnotherOperationInProgress|\bOperationInProgress\b|HTTP 409\b.*operation.*in progress|operation .*is in progress')
}

function Invoke-SIUpdaterPatchWhenFree {
    <#
        #911 (b): ONE read-modify-write PATCH (-Read { } -> the resource, -Patch { param($Resource) }) that waits out "an
        operation is in progress" (Test-SIUpdaterOperationInProgress): the resource's properties.provisioningState is polled
        every -PollSeconds while it is InProgress / Updating / Provisioning / Deleting (and at least once), then it is read
        again and the PATCH sent again -- bounded by -WaitMinutes in all. Past it: the 409 is thrown with how long it was
        waited. Any other error is thrown at once. -Sleep / -Now / -Log are seams.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Patch,
          [double]$WaitMinutes = $(if ($script:SIUpdaterBusyWaitMinutes) { $script:SIUpdaterBusyWaitMinutes } else { $global:SIUpdaterBusyWaitMinutes }),
          [int]$PollSeconds = $(if ($script:SIUpdaterBusyPollSeconds) { $script:SIUpdaterBusyPollSeconds } else { $global:SIUpdaterBusyPollSeconds }),
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$Log = { param($m) Write-UpdLog $m })
    $t0 = & $Now; $tries = 0
    while ($true) {
        $res = & $Read
        if (-not $res) { throw ("{0} was not found" -f $Name) }
        try { & $Patch $res; return }
        catch {
            $msg = [string]$_.Exception.Message
            if (-not (Test-SIUpdaterOperationInProgress $msg)) { throw }
            $tries++
            $waited = ((& $Now) - $t0).TotalMinutes
            if ($waited -ge $WaitMinutes) { throw ("{0}: Azure still answered 'an operation is in progress' after {1:N0} min and {2} attempt(s) -- {3}" -f $Name, $waited, $tries, $msg) }
            & $Log ("{0}: another operation is in progress on it (409) -- waiting for it to finish, then the change is sent again ({1})" -f $Name, $tries)
            do {
                & $Sleep $PollSeconds
                $ps = ''; try { $cur = & $Read; if ($cur -and $cur.properties) { $ps = [string]$cur.properties.provisioningState } } catch { $ps = '' }
                $waited = ((& $Now) - $t0).TotalMinutes
            } while ($ps -in @('InProgress', 'Updating', 'Provisioning', 'Deleting', 'Creating') -and $waited -lt $WaitMinutes)
        }
    }
}

function Update-SIUpdaterTags {
    <# Tags on a resource as a MERGE (no other tag changes, no new revision): ARM PATCH <id>/providers/Microsoft.Resources/tags/default. #>
    param([Parameter(Mandatory)][string]$ResourceId, [Parameter(Mandatory)][hashtable]$Tags)
    $t = [ordered]@{}; foreach ($k in @($Tags.Keys | Sort-Object)) { $t[[string]$k] = [string]$Tags[$k] }
    $body = ConvertTo-Json -InputObject ([ordered]@{ operation = 'Merge'; properties = [ordered]@{ tags = $t } }) -Depth 5 -Compress
    $null = Invoke-SIUpdaterArm -Method PATCH -Path ($ResourceId.TrimEnd('/') + '/providers/Microsoft.Resources/tags/default') -ApiVersion '2021-04-01' -Body $body
}

function Test-SIUpdaterImageTag {
    <# Is <repo>:<tag> in the install's registry? The registry's own data plane (Test-SIAcrManifest). Never throws: $false = build it. #>
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Tag)
    try { [bool](Test-SIAcrManifest -Rest (Get-SIUpdaterRest) -LoginServer $LoginServer -Repo $Repo -Tag $Tag) } catch { $false }
}

function Get-SIUpdaterSqlToken {
    <# An Entra token for Azure SQL as this run's identity (the REST client). #>
    [string](Get-SIAzureToken -Resource 'https://database.windows.net/')
}

function Get-SIUpdaterAuthMode {
    <# PURE. SI_UPDATER_AUTH: 'ManagedIdentity' or 'Certificate' (the default). Anything else is refused. #>
    param([AllowEmptyString()][string]$Auth)
    $a = "$Auth".Trim()
    if (-not $a -or $a -ieq 'Certificate') { return 'Certificate' }
    if ($a -ieq 'ManagedIdentity') { return 'ManagedIdentity' }
    throw "SI_UPDATER_AUTH must be 'ManagedIdentity' or 'Certificate', not '$Auth'."
}

function Expand-SIUpdaterSolution {
    <# Extract ONLY SOLUTIONS/SecurityInsight/ from a GitHub zipball into -Destination (clean). Returns the file count.
       A path that leads out of its folder: the whole package is refused, before one file is unpacked, and the path is named. #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    $n = 0
    try {
        foreach ($e in $zip.Entries) {
            if ($e.FullName -match '(^|[\\/])\.\.([\\/]|$)|:|^[\\/]') { throw ("the archive holds an unsafe path '{0}' -- refused" -f $e.FullName) }
        }
        foreach ($e in $zip.Entries) {
            # GitHub zipballs use '/'; .NET Framework's own zip writer uses '\' -- accept both.
            $name = $e.FullName -replace '\\', '/'
            $i = $name.IndexOf('/'); if ($i -lt 0) { continue }
            $rel = $name.Substring($i + 1)
            if (-not $rel.StartsWith('SOLUTIONS/SecurityInsight/') -or $rel.EndsWith('/')) { continue }
            $sub = $rel.Substring('SOLUTIONS/SecurityInsight/'.Length)
            $dst = Join-Path $Destination $sub
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dst, $true)
            $n++
        }
    } finally { $zip.Dispose() }
    return $n
}

function New-SIUpdaterProStore {
    <#
        The Pro settings database as the updater's identity (an Entra token from the REST client), in the store shape the
        release's own pro-settings code takes: @{ Name; Invoke(sql, params, mode) }. A connection per call.
    #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][string]$SubscriptionId,
          # NO FRESH BEAT = DEAD: the store the update's sign of life is beaten through asks for its token on EVERY call -- a
          # long update outlives one token (60-90 minutes), and a beat that fails for that would make a working update look dead
          [switch]$FreshToken)
    $token = Get-SIUpdaterSqlToken
    if (-not $token) { throw 'no access token for the Pro database' }
    $tokenFn = if ($FreshToken) { ${function:Get-SIUpdaterSqlToken} } else { $null }
    $cs = 'Server=tcp:{0},1433;Database={1};Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;' -f $Server, $Database
    $invoke = {
        # -TimeoutSeconds (optional, #1317): a statement time limit for the bounded work that asks for one (the collection
        # partitions); 0 / not given = no limit, as before
        param([string]$sql, $p, [string]$mode, [int]$TimeoutSeconds = 0)
        $cn = New-Object System.Data.SqlClient.SqlConnection($cs)
        $cn.AccessToken = if ($tokenFn) { $t = [string](& $tokenFn); if ($t) { $t } else { $token } } else { $token }
        try {
            $cn.Open()
            $cmd = $cn.CreateCommand(); $cmd.CommandText = $sql; $cmd.CommandTimeout = [Math]::Max(0, $TimeoutSeconds)
            if ($p) { foreach ($k in $p.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [System.DBNull]::Value } else { $p[$k] })) } }
            if ($mode -eq 'reader') {
                $rd = $cmd.ExecuteReader()
                $out = New-Object System.Collections.Generic.List[object]
                while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) }
                $rd.Close(); , $out.ToArray()
            } elseif ($mode -eq 'scalar') { $cmd.ExecuteScalar() } else { [void]$cmd.ExecuteNonQuery() }
        } finally { $cn.Dispose() }
    }.GetNewClosure()
    # Server / Database / GetToken: the database step's one-connection transaction per schema file (#352)
    [pscustomobject]@{ Name = ('{0}/{1}' -f $Server, $Database); Invoke = $invoke; Server = $Server; Database = $Database; GetToken = { $token }.GetNewClosure() }
}

function Invoke-SIUpdaterTemplateGate {
    <#
        THE TEMPLATE GATE ON THE UPDATE PATH (the same gate PIM4EntraPS uses: every update path, the image roll included,
        goes through it, so a release never changes the templates in force unseen). For a Pro install (the Pro database is configured on the
        job) the approved release's OWN setup/Publish-SITemplates.ps1 plans its templates against the install's recorded
        template fingerprint. When the content in force would change, ONLY THE TEMPLATES wait (Proceed = $false): nothing of
        them is written until an Admin accepts the change on the web app's Template releases page or
        -AcceptFingerprint (a test seam; no job setting fills it -- DATA-SI3-B011) names exactly the fingerprint printed here. The code update never waits for
        it (owner 2026-11-09: nothing but a running run holds an update -- Invoke-SIUpdaterRoll rolls the code and records
        the template change as pending). The publish itself runs after the roll (Publish-SIUpdaterTemplates) and records
        the fingerprint only after it verified the write.
        (3.1.116) A release whose OWN templates do not validate is another thing: its publish would refuse all of them AFTER the
        roll, and the install would run new code on old templates. That state is named here (Refused = the item names) and
        Invoke-SIUpdaterRoll stops before anything is built. A customer's own change is an override, never in that list.
        Returns @{ Proceed; Accept; Fingerprint; Reason; Plan } (+ Refused). -Families: tests only.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)]$Store, [string]$AcceptFingerprint, [string[]]$Families)
    $publish = Join-Path $SIRoot 'setup/Publish-SITemplates.ps1'
    if (-not (Test-Path -LiteralPath $publish)) {
        return [pscustomobject]@{ Proceed = $true; Accept = $false; Fingerprint = ''; Reason = 'this release publishes no templates'; Plan = $null }
    }
    $a = @{ InstallPath = $SIRoot; Store = $Store; PassThru = $true }
    if ($Families) { $a.Families = $Families }
    # A release that can stage its templates puts them in cfg.TemplatePackStaged, so a held change can be reviewed and
    # accepted in the web app's Template releases page (an older release has no -Stage).
    if ((Get-Command -Name $publish).Parameters.ContainsKey('Stage')) { $a.Stage = $true; $a.StageOrigin = 'shipped' }
    $plan = & $publish @a | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
    if (-not $plan) { throw 'the release''s template plan returned nothing' }
    $refusedNames = @(Get-SIUpdaterRefusedTemplates -Plan $plan)
    if ($refusedNames.Count) {
        return [pscustomobject]@{ Proceed = $false; Accept = $false; Fingerprint = [string]$plan.Fingerprint; Reason = (Get-SIUpdaterRefusedTemplatesText -Names $refusedNames); Plan = $plan; Refused = $refusedNames }
    }
    $short = if ($plan.Fingerprint) { $plan.Fingerprint.Substring(0, [Math]::Min(12, $plan.Fingerprint.Length)) } else { '' }
    if (-not $plan.Moved) {
        return [pscustomobject]@{ Proceed = $true; Accept = $false; Fingerprint = $plan.Fingerprint; Reason = $plan.Reason; Plan = $plan }
    }
    # #405: a release whose templates are classified (the split install) installs its fix and default templates WITH the
    # code -- never held; the release's own publish accepts them itself (a customer's edits are overrides, never changed)
    if ($plan.PSObject.Properties['Auto'] -and $plan.Auto -and $plan.Allowed) {
        return [pscustomobject]@{ Proceed = $true; Accept = $false; Fingerprint = $plan.Fingerprint
            Reason = ('the templates of this release are installed with the code ({0} template(s) change; your own changes are kept)' -f @($plan.Changes).Count); Plan = $plan }
    }
    if ($AcceptFingerprint -and $AcceptFingerprint.Length -ge 12 -and $plan.Fingerprint.StartsWith($AcceptFingerprint, [StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{ Proceed = $true; Accept = $true; Fingerprint = $plan.Fingerprint; Reason = ('template change accepted for fingerprint {0}' -f $short); Plan = $plan }
    }
    [pscustomobject]@{ Proceed = $false; Accept = $false; Fingerprint = $plan.Fingerprint
        Reason = ('the template change waits for an Admin: this release changes {0} configuration template(s) in force (fingerprint {1}); none of them is written until it is accepted on the Template releases page. The code update goes on.' -f @($plan.Changes).Count, $short)
        Plan = $plan }
}

function Get-SIUpdaterRefusedTemplates {
    <# PURE. The names of the release's own templates its plan refused ('Refused', from 3.1.116 on; an older release's plan does
       not say it = none). #>
    param([AllowNull()]$Plan)
    if ($null -eq $Plan -or -not $Plan.PSObject.Properties['Refused']) { return }
    $Plan.Refused | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() }
}

function Get-SIUpdaterRefusedTemplatesText {
    <# PURE. Why an update with such templates is not installed (the count, up to five names). #>
    param([Parameter(Mandatory)][string[]]$Names)
    'the update is held: {0} configuration template(s) of this version do not pass SecurityInsight''s own check ({1}{2}) -- nothing was built or rolled; the install keeps the version it runs, and the next update tries again' -f $Names.Count,
        (@($Names | Select-Object -First 5) -join ', '), $(if ($Names.Count -gt 5) { ', ...' } else { '' })
}

function Publish-SIUpdaterTemplates {
    <# After a successful roll: the release's templates, through its own publish script (the gate runs again there). #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)]$Store, [string]$AcceptFingerprint, [switch]$Accept, [string[]]$Families)
    $a = @{ InstallPath = $SIRoot; Store = $Store; PassThru = $true; Apply = $true }
    if ($Accept) { $a.AcceptTemplateChange = $true; $a.AcceptFingerprint = $AcceptFingerprint }
    if ($Families) { $a.Families = $Families }
    & (Join-Path $SIRoot 'setup/Publish-SITemplates.ps1') @a | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
}

function Invoke-SIUpdaterPendingTemplates {
    <#
        A template change that waited while the code of the INSTALLED release (-SIRoot) rolled, accepted later with
        -AcceptFingerprint (a test seam): the same gate again, then the publish (written, read back, recorded).
        (An Admin's accept on the Template releases page publishes through the templates job instead.)
        Returns @{ Done; Fingerprint; Reason }: Done = published, or nothing waits any more. Throws when the publish fails.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)]$Store, [string]$AcceptFingerprint)
    $g = Invoke-SIUpdaterTemplateGate -SIRoot $SIRoot -Store $Store -AcceptFingerprint $AcceptFingerprint
    if (-not $g.Proceed) { return [pscustomobject]@{ Done = $false; Fingerprint = [string]$g.Fingerprint; Reason = [string]$g.Reason } }
    if ($g.Plan -and $g.Plan.PSObject.Properties['Moved'] -and -not $g.Plan.Moved) { return [pscustomobject]@{ Done = $true; Fingerprint = [string]$g.Fingerprint; Reason = 'the template change that waited is in force already -- nothing to publish' } }
    $pub = Publish-SIUpdaterTemplates -SIRoot $SIRoot -Store $Store -AcceptFingerprint $AcceptFingerprint -Accept:$g.Accept
    if (-not $pub -or $pub.Mode -ne 'applied') { throw ("configuration templates NOT published: {0}" -f $(if ($pub) { $pub.Reason } else { 'no result' })) }
    [pscustomobject]@{ Done = $true; Fingerprint = [string]$pub.Fingerprint; Reason = ('the template change that waited is published and verified ({0} change(s), accepted by fingerprint)' -f $pub.Written) }
}

function Read-SIUpdaterInstalledPack {
    <# The template pack the install recorded (cfg.InstallState 'TemplatePack'), '' when none. #>
    param([Parameter(Mandatory)]$Store)
    $rows = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = 'TemplatePack'" @{} 'reader' | ForEach-Object { $_ })
    if ($rows.Count) { $v = $rows[0]; if ($v -is [System.Collections.IDictionary]) { return ([string]$v['Value']).Trim() } else { return ([string]$v.Value).Trim() } }
    ''
}

function Read-SIUpdaterTemplateFingerprint {
    <# The template fingerprint in force (cfg.InstallState 'TemplateFingerprint'), '' when none or unreadable. Never throws. #>
    param([Parameter(Mandatory)]$Store)
    try {
        $rows = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = 'TemplateFingerprint'" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count) { $v = $rows[0]; if ($v -is [System.Collections.IDictionary]) { return ([string]$v['Value']).Trim() } else { return ([string]$v.Value).Trim() } }
    } catch { }
    ''
}

function Invoke-SIUpdaterTemplatePackGate {
    <#
        One VERIFIED template pack file through the INSTALLED release's own publish script (-SIRoot): staged in
        cfg.TemplatePackStaged and planned against the install -- the same fingerprint gate for every source (the feed's
        template channel, the `templates` manifest kind on Invardia's update platform). Content in force does not move -> published (verified, recorded);
        it moves -> HELD until the web app's Template releases page accepts it.
        Returns @{ Channel; Action = published | held; Version; Fingerprint; Reason }. Throws when the publish fails.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$PackFile, [Parameter(Mandatory)][string]$PackVersion,
          [AllowEmptyString()][string]$RingKey, [string]$Origin = 'feed', [string]$Deployed, [string]$AcceptFingerprint,
          # the signed manifest the pack came with (kept with the staged pack: the install job verifies it again)
          [AllowEmptyString()][string]$ManifestB64 = '', [AllowEmptyString()][string]$Signature = '', [AllowEmptyString()][string]$KeyId = '')
    $out = { param($act, $fp, $why) [pscustomobject]@{ Channel = $true; Action = $act; Version = $PackVersion; Fingerprint = $fp; Reason = $why } }
    $publish = Join-Path $SIRoot 'setup/Publish-SITemplates.ps1'
    if (-not (Test-Path -LiteralPath $publish) -or -not (Get-Command -Name $publish).Parameters.ContainsKey('PackPath')) {
        return (& $out 'held' '' ("HELD: template pack {0} is approved, but SecurityInsight {1} cannot take template packs -- update the code first" -f $PackVersion, $Deployed))
    }
    $stageArgs = @{ InstallPath = $SIRoot; Store = $Store; PackPath = $PackFile; Stage = $true; StageOrigin = $Origin; StageRing = $RingKey; PassThru = $true }
    if ($ManifestB64 -and (Get-Command -Name $publish).Parameters.ContainsKey('StageManifestB64')) { $stageArgs.StageManifestB64 = $ManifestB64; $stageArgs.StageSignature = $Signature; $stageArgs.StageKeyId = $KeyId }
    $plan = & $publish @stageArgs | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
    if (-not $plan) { throw 'the template pack plan returned nothing' }
    $fp = [string]$plan.SelectionFingerprint
    $short = if ($fp) { $fp.Substring(0, [Math]::Min(12, $fp.Length)) } else { '' }
    $accepted = $AcceptFingerprint -and $AcceptFingerprint.Length -ge 12 -and $fp.StartsWith($AcceptFingerprint, [StringComparison]::OrdinalIgnoreCase)
    # owner decision 2026-10-11: a pack that is in force already (ring 1's direct deploy put its content in) -- nothing to do
    if ($plan.PSObject.Properties['Decision'] -and [string]$plan.Decision -eq 'installed' -and -not $accepted) {
        return (& $out 'published' $fp ('{0}' -f $plan.Reason))
    }
    # #405: a template pack held by the customer's switch, rolled back from, or waiting for newer code -- say exactly that
    if (-not $plan.Allowed -and -not ($accepted -and [string]$plan.Decision -ne 'wait-code') -and $plan.PSObject.Properties['Decision'] -and [string]$plan.Decision -in @('hold', 'wait-code')) {
        return (& $out 'held' $fp ('HELD: {0}. It is staged on the Template releases page.' -f $plan.Reason))
    }
    if (-not $plan.Allowed -and -not $accepted) {
        return (& $out 'held' $fp ("HELD: template pack {0} changes {1} template(s) in force{2} (selection fingerprint {3}). Nothing was written. It is staged: release it in the web app's Template releases page." -f $PackVersion, @($plan.Changes).Count, $(if ($plan.Affected) { ", $($plan.Affected) of them overridden or switched off by you" } else { '' }), $short))
    }
    $a = @{ InstallPath = $SIRoot; Store = $Store; PackPath = $PackFile; Apply = $true; PassThru = $true }
    if ($accepted) { $a.AcceptFingerprint = $AcceptFingerprint }
    $pub = & $publish @a | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
    if (-not $pub -or $pub.Mode -ne 'applied') { throw ("template pack {0} NOT published: {1}" -f $PackVersion, $(if ($pub) { $pub.Reason } else { 'no result' })) }
    # #405 + owner decision 2026-10-11: a template pack installed automatically (every pack, not only Microsoft content) says so
    $auto = $plan.PSObject.Properties['Auto'] -and $plan.Auto -and -not $accepted
    & $out 'published' $fp ("template pack {0} {1} and verified ({2} change(s){3})" -f $PackVersion, $(if ($auto) { 'installed automatically' } else { 'published' }), $pub.Written, $(if ($accepted) { ', accepted by fingerprint' } else { '' }))
}

function Test-SIUpdaterTemplateSplit {
    <#
        #405: does a release (-SIRoot) run the SPLIT template install? Its own publish script says so in a plan (nothing
        written, nothing staged): Split = its shipped classification is present and marked reviewed. Then its code roll
        installs its fix and default templates even where the templates follow a template channel (that channel now
        carries only Microsoft content, and the release's publish keeps a newer pack in force). A release from before
        #405 has no Split -- $false.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)]$Store)
    $publish = Join-Path $SIRoot 'setup/Publish-SITemplates.ps1'
    if (-not (Test-Path -LiteralPath $publish)) { return $false }
    try { $plan = & $publish -InstallPath $SIRoot -Store $Store -PassThru | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1 }
    catch { return $false }
    [bool]($plan -and $plan.PSObject.Properties['Split'] -and $plan.Split)
}

function Save-SIUpdaterSqlTierRow {
    <#
        #507: the release's SQL database size line (setup\Invoke-SIContainerUpdate.ps1 step 7, $global:SI_UpdateSqlTier) into
        cfg.InstallState 'SqlTier' (at most 400 characters), with the time. Never throws: $true written, $false not.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][AllowEmptyString()][string]$Line)
    $v = "$Line".Trim(); if (-not $v) { return $false }
    if ($v.Length -gt 400) { $v = $v.Substring(0, 397) + '...' }
    $sql = @'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SqlTier')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'SqlTier';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SqlTier', @Value, NULL, @By);
    COMMIT;
END
'@
    try { $null = & $Store.Invoke $sql ([ordered]@{ Value = $v; By = 'caj-si-updater' }) 'nonquery'; Write-UpdLog $v; $true }
    catch { Write-UpdLog ("WARNING: the SQL database size could not be recorded in the Pro database: {0}" -f $_.Exception.Message); $false }
}

function ConvertTo-SIUpdaterPipelineScheduleValue {
    <# PURE. The update's pipeline-schedule check (Invoke-SIJobOrchestrationRepair) as the cfg.InstallState 'PipelineSchedule'
       value: {"state":"ok|repaired|would-repair|failed","why":"...","checkedUtc":"..."} (why at most 300 characters). '' for none. #>
    param([AllowNull()]$Result, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Result -or -not $Result.PSObject.Properties['State'] -or -not "$($Result.State)".Trim()) { return '' }
    $why = "$($Result.Why)".Trim(); if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    ([ordered]@{ state = "$($Result.State)"; why = $why; checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress)
}

function Save-SIUpdaterInstallStateValue {
    <# One cfg.InstallState row (-Name, -Value) written by the updater. Never throws: $true written, $false not. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][ValidateSet('UpdaterReport', 'UpdaterTried', 'PipelineSchedule', 'SecretHandover', 'EngineFingerprint', 'CommunityUpdateState', 'UpdateState', 'ImagePrune', 'ImageUpdateJob', 'ImageOnlyUpdate', 'ImageOnlyPrunePending', 'SignInAppOwner', 'WebAppName', 'Sizing', 'WebSignInClientId', 'WebGraphLookup', 'TrustLayer', 'TrustLayerMail', 'ImageBases', 'SecurityReleaseStart', 'SecretDates', 'WakeFailuresSaid', 'SizingUnreadSaid')][string]$Name, [AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return $false }
    $sql = @'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name)
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = @Name;
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (@Name, @Value, NULL, @By);
    COMMIT;
END
'@
    try { $null = & $Store.Invoke $sql ([ordered]@{ Name = $Name; Value = "$Value"; By = 'caj-si-updater' }) 'nonquery'; $true }
    catch { Write-UpdLog ("WARNING: {0} could not be recorded in the Pro database: {1}" -f $Name, $_.Exception.Message); $false }
}

function Save-SIUpdaterPipelineScheduleRow {
    <# The pipeline-schedule check into cfg.InstallState 'PipelineSchedule' -- the heartbeat's setup report reads it (job-layout
       = wrong while the pipeline is not scheduled and no job has its own timer). Never throws: $true written, $false not. #>
    param([Parameter(Mandatory)]$Store, [AllowNull()]$Result)
    Save-SIUpdaterInstallStateValue -Store $Store -Name 'PipelineSchedule' -Value (ConvertTo-SIUpdaterPipelineScheduleValue -Result $Result)
}

function Save-SIUpdaterEngineFingerprint {
    <#
        CR4 (#654): the engine fingerprint of the code just installed (-SIRoot: the extracted, verified release) into
        cfg.InstallState 'EngineFingerprint' -- { hash, version, since, strictFrom, strictVersion } (engine\_shared\
        SI-GuardStrict.ps1, New-SIEngineFingerprintRecord). A fingerprint that differs from the recorded one starts the
        24-hour stricter period of the safety checks; the same one keeps the record; the FIRST one an install records starts
        nothing. Never throws, never fails the update: $true recorded, $false not.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$SIRoot, [string]$Version = '', $NowUtc)
    try {
        if (-not (Get-Command -Name New-SIEngineFingerprintRecord -ErrorAction SilentlyContinue)) {
            foreach ($root in @($SIRoot, '/si')) {
                $f = [IO.Path]::Combine($root, 'engine', '_shared', 'SI-GuardStrict.ps1')
                if (Test-Path -LiteralPath $f) { . $f; break }
            }
        }
        if (-not (Get-Command -Name New-SIEngineFingerprintRecord -ErrorAction SilentlyContinue)) { Write-UpdLog 'engine fingerprint: this release does not carry it -- not recorded'; return $false }
        $now = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
        $hash = Get-SIEngineFingerprint -SIRoot $SIRoot
        if (-not $hash) { Write-UpdLog 'engine fingerprint: no engine folder in this release -- not recorded'; return $false }
        # the record before: a read that FAILS writes nothing -- recording the fingerprint as "the first one" would end an open
        # stricter period (the same engine code must never end or hide it); the next update records it
        $prev = $null
        try { $prev = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'EngineFingerprint'" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
        catch { Write-UpdLog ("WARNING: the engine fingerprint was not recorded -- the recorded one could not be read: {0}" -f $_.Exception.Message); return $false }
        $prevJson = if ($prev) { [string]$(if ($prev -is [System.Collections.IDictionary]) { $prev['Value'] } elseif ($prev -is [System.Data.DataRow]) { $prev['Value'] } else { $prev.Value }) } else { '' }
        $r = New-SIEngineFingerprintRecord -Previous $prevJson -Hash $hash -Version $Version -NowUtc $now
        if (-not $r) { return $false }
        $ok = Save-SIUpdaterInstallStateValue -Store $Store -Name 'EngineFingerprint' -Value ($r.Record | ConvertTo-Json -Compress)
        $short = $hash.Substring(0, 12)
        Write-UpdLog $(if ($r.First) { "engine fingerprint $short recorded (the first one: no stricter period)" }
                       elseif ($r.Changed) { "engine fingerprint $short -- the engine code changed: for 24 hours the safety checks warn earlier, at half of a limit; their limits stay as set" }
                       else { "engine fingerprint $short -- the engine code is unchanged" + $(if ($r.Record['strictFrom']) { ' (a stricter period that is open stays open: it started {0} with release {1})' -f $r.Record['strictFrom'], $r.Record['strictVersion'] } else { '' }) })
        return [bool]$ok
    } catch { Write-UpdLog ("WARNING: the engine fingerprint could not be recorded: {0}" -f $_.Exception.Message); return $false }
}

function Save-SIUpdaterReleaseScopes {
    <#
        CR3 (#657): the fingerprint of each component (collections per source, correlation, Risk Analysis per report, data out
        per channel -- config\release-scopes.locked.json) of the code just installed (-SIRoot) into cfg.ReleaseScope: a
        component whose code changed is Testing until 3 good daily runs; the FIRST record marks nothing Testing. A release
        that does not carry the component map records nothing. Never throws, never fails the update: $true recorded.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$SIRoot, [string]$Version = '', $NowUtc)
    try {
        if (-not (Get-Command -Name Save-SIReleaseScopeRecords -ErrorAction SilentlyContinue)) {
            foreach ($root in @($SIRoot, '/si')) {
                $f = [IO.Path]::Combine($root, 'engine', '_shared', 'SI-ReleaseControl.ps1')
                if (Test-Path -LiteralPath $f) { . $f; break }
            }
        }
        if (-not (Get-Command -Name Save-SIReleaseScopeRecords -ErrorAction SilentlyContinue)) { Write-UpdLog 'components: this release does not carry the component map -- not recorded'; return $false }
        if (-not (Test-Path -LiteralPath ([IO.Path]::Combine($SIRoot, 'config', 'release-scopes.locked.json')))) { Write-UpdLog 'components: this release does not carry the component map -- not recorded'; return $false }
        $r = Save-SIReleaseScopeRecords -Invoke $Store.Invoke -SIRoot $SIRoot -Version $Version -NowUtc $NowUtc
        Write-UpdLog ("components: {0}" -f $r.Reason)
        return [bool]$r.Ok
    } catch { Write-UpdLog ("WARNING: the components could not be recorded: {0}" -f $_.Exception.Message); return $false }
}

function Save-SIUpdaterStateRow {
    <# A control state (-State ok | missing; $null / '' = not known, nothing written) into cfg.InstallState -Name as
       {"state":"...","checkedUtc":"..."[,"expiresUtc":"..."]} -- the heartbeat's setup report reads it (secret-handover); from
       expiresUtc (the hand-over key's date) the heartbeat warns 90 days ahead, also when updates stand still. Never throws. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][ValidateSet('SecretHandover')][string]$Name, [AllowNull()][AllowEmptyString()][string]$State, [AllowNull()]$ExpiresUtc)
    if (-not "$State".Trim()) { return $false }
    $v = [ordered]@{ state = "$State".Trim(); checkedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($ExpiresUtc) { $v.expiresUtc = ([datetime]$ExpiresUtc).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $v = $v | ConvertTo-Json -Compress
    Save-SIUpdaterInstallStateValue -Store $Store -Name $Name -Value $v
}

function Invoke-SIUpdaterRecordEndpoints {
    <#
        Framework §8.4: the install's own links for the identified heartbeat. Reads the Container App FQDN of the web app and
        the MCP server (-WebApp / -McpApp, the names this updater already rolls) over ARM, keeps the list for this process
        ($global:SI_InstallEndpoints) and records it in cfg.InstallState 'Endpoints' (Save-SIInstallEndpointsRow), where every
        engine run reads it at start. An app that is not there, or has no ingress, is left out. -GetApp { param($App) } -> the
        ARM shape (the test seam; default Get-SIUpdaterContainerApp). NEVER throws, never fails the run. Returns the list.
    #>
    param($Store, [string]$SubscriptionId, [string]$ResourceGroup, [string]$WebApp = 'ca-si-management', [string]$McpApp = 'ca-si-mcp', [scriptblock]$GetApp)
    try {
        if (-not (Get-Command -Name ConvertTo-SITelemetryEndpointList -ErrorAction SilentlyContinue)) { return @() }
        if (-not $GetApp) { $GetApp = { param($App) Get-SIUpdaterContainerApp -App $App -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } }
        $items = New-Object System.Collections.Generic.List[object]
        # framework §8.9 kinds: webapp = the Pro web app, mcp = its MCP server
        foreach ($p in @(@('webapp', $WebApp), @('mcp', $McpApp))) {
            if (-not "$($p[1])".Trim()) { continue }
            $fqdn = ''
            try {
                $a = & $GetApp $p[1]
                if ($a) {
                    $fqdn = [string]$a.properties.configuration.ingress.fqdn
                    # 2026-11-16 (owner, framework 12.34): the MCP server is CLOSED to the internet (ingress external = false) --
                    # not a customer endpoint, so it is not reported (its internal address would read as a changed address)
                    if ($p[0] -eq 'mcp' -and "$($a.properties.configuration.ingress.external)" -notmatch '^(?i)true$') { $fqdn = '' }
                }
            } catch { $fqdn = '' }
            if ($fqdn.Trim()) { $items.Add([pscustomobject]@{ kind = $p[0]; url = $fqdn.Trim() }) }
        }
        $list = @(ConvertTo-SITelemetryEndpointList -Items $items.ToArray())
        if (-not $list.Count) { return @() }
        $global:SI_InstallEndpoints = $list
        if ($Store -and (Get-Command -Name Save-SIInstallEndpointsRow -ErrorAction SilentlyContinue)) {
            if (Save-SIInstallEndpointsRow -Store $Store -Endpoints $list) { Write-UpdLog ("install links recorded: {0}" -f (($list | ForEach-Object { '{0} {1}' -f $_.kind, $_.url }) -join ', ')) }
        }
        $list
    } catch { @() }
}

function Invoke-SIUpdaterRoll {
    <#
        From an EXTRACTED, verified release (-SIRoot) to running jobs: the release's own template gate first (Pro, unless the
        templates follow a template channel), then setup/Invoke-SIContainerUpdate.ps1 -Apply (build, roll, verify, restore on
        failure), then the release's templates. Shared by the feed and Invardia. Returns @{ Code (exit code); Held; Reason;
        TemplatesPending; TemplatesPendingFingerprint }.
        Pro: the database step (Invoke-SIUpdaterDatabase: schema, grants, record) comes FIRST of all; its failure = Code 1 with
        the Reason, and nothing is rolled (never new code on an old schema); the failure is reported to Invardia and the next
        update run tries again by itself.
        Owner 2026-11-09 ("we have no guards anywhere that blocks updates"): a template change that waits for an Admin never
        holds the code -- the code rolls, only the templates wait (TemplatesPending: one plain line; the change stays staged
        on the Template releases page). Held is never set by this function any more; the field stays for its callers.
        (3.1.116) Templates of the release ITSELF that do not validate: Code 1 with the Reason before anything is built or rolled.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName,
          [Parameter(Mandatory)][string]$SubscriptionId, $Store, [string]$AcceptFingerprint, [switch]$TemplatesFollowChannel,
          # #405: ring 1 -- the release's templates installed DIRECTLY after the roll (Publish-SITemplates -InstallCurrent)
          [switch]$InstallTemplatesDirect,
          # #416: the release's version + commit (the updater image tag) and this environment's app / updater names -- every
          # other image is queued in parallel with the engine roll
          [string]$Version = '', [string]$Commit = '', [string]$WebApp = 'ca-si-management', [string]$McpApp = 'ca-si-mcp',
          [string]$UpdaterJob = 'caj-si-updater', [switch]$SelfOff)
    # 3.1.122: every step that needs the registry finds it NOW, else nothing is changed at all
    $regHold = Get-SIUpdaterRegistryStepsHold -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    if ($regHold) {
        Write-UpdLog ('WARNING: {0} (si-upd-0831)' -f $regHold); Add-SIUpdaterFailureIf 'roll' $regHold 'si-upd-0831'
        return [pscustomobject]@{ Code = 1; Held = $false; Reason = $regHold; TemplatesPending = ''; TemplatesPendingFingerprint = '' }
    }
    # THE DATABASE FIRST (#352, framework UPDATE-1.6 (j)), both editions -- the release's own schema (additive, gated, one
    # transaction per file) and the grants its code needs, BEFORE the template gate, the build or any roll. Never new code on
    # an old schema: a failure here stops the update with nothing rolled. No database opened this run = skipped.
    # framework SEC-08: the database setup job caj-si-dbinit FIRST (the database work that needs the SQL admin group, as the
    # job's own identity): kept present on every update, run once its membership is proven -- a run that fails HOLDS the
    # update (nothing rolled, the installed version keeps running); anything else is a warning and today's path goes on.
    # Owner 2026-11-09: that hold is never silent and never waits for a person -- the failure goes to Invardia (the failure
    # uplink, step 'database') and the next update run starts the job again by itself (the release stays unapplied).
    if ($Store -and (Get-Command -Name Invoke-SIUpdaterDbJob -ErrorAction SilentlyContinue)) {
        # (reported under the step 'database' -- the update's database stage, a step name Invardia's uplink already knows)
        $global:SI_UpdaterStep = 'database'
        # #1493 (c): every wait of the job (its run, a late result, the settle waits -- up to 25 minutes per run, silent) beats
        # the install's lock at least once a minute: a lock older than 15 minutes is taken by the pipeline runner, which would
        # start a run UNDER this update
        $djSleep = if (Get-Command -Name Invoke-SIUpdaterBeatingSleep -ErrorAction SilentlyContinue) { { param($s) Invoke-SIUpdaterBeatingSleep -Seconds ([int]$s) -What 'the database setup job' } } else { { param($s) Start-Sleep -Seconds $s } }
        $dj = Invoke-SIUpdaterDbJob -SIRoot $SIRoot -Store $Store -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -Sleep $djSleep
        if (-not $dj.Ok) {
            Add-SIUpdaterFailureIf 'database' ([string]$dj.Reason)
            Write-UpdLog 'the database setup job failed: the installed version keeps running, Invardia is told, and the next update run tries again by itself'
            return [pscustomobject]@{ Code = 1; Held = $false; Reason = ("the database setup job failed, so nothing was rolled (the next update run tries again by itself): {0}" -f $dj.Reason); TemplatesPending = ''; TemplatesPendingFingerprint = '' }
        }
    }
    if ($Store -and (Get-Command -Name Invoke-SIUpdaterDatabase -ErrorAction SilentlyContinue)) {
        $global:SI_UpdaterStep = 'database'
        $db = Invoke-SIUpdaterDatabase -SIRoot $SIRoot -Store $Store -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId
        Write-UpdLog ("database: {0}" -f $db.Reason)
        if (-not $db.Ok) {
            Add-SIUpdaterFailureIf 'database' ([string]$db.Reason)
            return [pscustomobject]@{ Code = 1; Held = $false; Reason = ("the database was not updated, so nothing was rolled: {0}" -f $db.Reason) }
        }
    }
    $global:SI_UpdaterStep = 'templates'
    # #1112: the lock says at once that the database step is over (the web app's notice ends with it)
    if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What 'templates' -Force }
    # The template gate BEFORE anything changes (both editions: the database holds the templates in force).
    # An install whose ring takes template packs from a template channel keeps the templates that channel released:
    # the code roll does not republish the release's own templates over them.
    $tplGate = $null; $tplPending = $null
    $publishScript = Join-Path $SIRoot 'setup/Publish-SITemplates.ps1'
    $direct = $InstallTemplatesDirect -and $Store -and (Test-Path -LiteralPath $publishScript) -and (Get-Command -Name $publishScript).Parameters.ContainsKey('InstallCurrent')
    if ($direct) { Write-UpdLog 'configuration templates: ring 1 -- every template of this release is installed directly after the roll (no pack, no gate)'; $TemplatesFollowChannel = $true }
    # (3.1.116) no gate, but the same check: templates of the release that do not validate are found BEFORE the roll (a plan only,
    # nothing staged or written). A plan that could not be made is said, and the publish after the roll decides as before.
    $tplRefused = @()
    if ($direct) {
        try { $tplRefused = @(Get-SIUpdaterRefusedTemplates -Plan (& $publishScript -InstallPath $SIRoot -Store $Store -PassThru | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1)) }
        catch { Write-UpdLog ("configuration templates: they could not be checked before the roll ({0})" -f $_.Exception.Message) }
    }
    # #405: a release with the split install brings its fix and default templates WITH the code, also when the templates
    # follow a template channel (which carries only Microsoft content now; a newer pack in force is kept by the release)
    if (-not $direct -and $TemplatesFollowChannel -and $Store -and (Test-SIUpdaterTemplateSplit -SIRoot $SIRoot -Store $Store)) {
        Write-UpdLog 'configuration templates: this release installs its fix and default templates with the code; the Microsoft content follows the template channel'
        $TemplatesFollowChannel = $false
    }
    if ($TemplatesFollowChannel) {
        Write-UpdLog 'configuration templates follow the template channel -- the release''s own templates are not published by this roll'
    } elseif ($Store) {
        $tplGate = Invoke-SIUpdaterTemplateGate -SIRoot $SIRoot -Store $Store -AcceptFingerprint $AcceptFingerprint
        Write-UpdLog ("configuration templates: {0}" -f $tplGate.Reason)
        if ($tplGate.PSObject.Properties['Refused']) { $tplRefused = @($tplGate.Refused | Where-Object { "$_".Trim() }) }
        # owner 2026-11-09: a template change waiting for an Admin never holds the code -- the code rolls, only the
        # templates wait (nothing of them is published by this roll; the change stays staged on the Template releases page)
        if (-not $tplGate.Proceed) { $tplPending = $tplGate; $tplGate = $null }
    }
    if ($tplRefused.Count) {
        # nobody can accept these: the release itself is wrong. Before the prebuilds, the build and the roll
        $refusedText = Get-SIUpdaterRefusedTemplatesText -Names $tplRefused
        Write-UpdLog ('WARNING: ' + $refusedText)
        Add-SIUpdaterFailureIf 'templates' $refusedText
        return [pscustomobject]@{ Code = 1; Held = $false; Reason = $refusedText; TemplatesPending = ''; TemplatesPendingFingerprint = '' }
    }

    # #416: every OTHER image of this release starts building NOW, in parallel with the engine build and roll
    if (Get-Command -Name Start-SIUpdaterPrebuilds -ErrorAction SilentlyContinue) {
        $updTag = if ($Version -and (Get-Command -Name New-SIUpdaterBuildTag -ErrorAction SilentlyContinue)) { New-SIUpdaterBuildTag -Version $Version -Commit $Commit } else { '' }
        $null = Start-SIUpdaterPrebuilds -SIRoot $SIRoot -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterTag $updTag `
                    -WebApp $WebApp -McpApp $McpApp -UpdaterJob $UpdaterJob -SelfOff:$SelfOff
    }
    Write-UpdLog 'building and rolling the engine jobs'
    $global:SI_UpdaterStep = 'build'
    # #427: the release's Invoke-SIContainerUpdate.ps1 names its stage and its first warning here (build / roll / restore)
    $global:SI_UpdateStage = ''; $global:SI_UpdateFirstWarn = ''; $global:SI_UpdateSqlTier = ''; $global:SI_UpdateSizing = ''; $global:SI_UpdateOrchestration = $null; $global:SI_UpdateFailures = $null
    $global:LASTEXITCODE = 0
    & (Join-Path $SIRoot 'setup/Invoke-SIContainerUpdate.ps1') -Apply -ResourceGroupName $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId
    $code = if ($LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
    # #507: the release's SQL database size step (one line) -- recorded where the web app reads the install's state
    if ($Store -and "$global:SI_UpdateSqlTier".Trim()) { $null = Save-SIUpdaterSqlTierRow -Store $Store -Line ([string]$global:SI_UpdateSqlTier) }
    # #1509 / #1510: the sizing rule's record (reserved vs 7-day peak, the auto-raises) -- the heartbeat's Sizing block reads it
    if ($Store -and "$global:SI_UpdateSizing".Trim()) { $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'Sizing' -Value ([string]$global:SI_UpdateSizing) }
    # the pipeline-schedule check ("neither mode" repaired, or not) -- the heartbeat's setup report says it (job-layout)
    if ($Store -and $global:SI_UpdateOrchestration) { $null = Save-SIUpdaterPipelineScheduleRow -Store $Store -Result $global:SI_UpdateOrchestration }
    # CR4 (#654): the engine fingerprint of the code the jobs now run -- a changed one starts the 24-hour stricter period
    if ($code -eq 0 -and $Store) { $null = Save-SIUpdaterEngineFingerprint -Store $Store -SIRoot $SIRoot -Version $Version }
    # CR3 (#657): the fingerprint of each component of that code -- a changed component is Testing until 3 good daily runs
    if ($code -eq 0 -and $Store) { $null = Save-SIUpdaterReleaseScopes -Store $Store -SIRoot $SIRoot -Version $Version }
    # SUP-2026-00198: a release that records its failures (step + catalogue code) is reported as it recorded them -- the
    # roll as 'roll', ONLY a job that could not be put back as 'restore'. An older release: the stage it stopped in, as before.
    # (piped, never @($list): PowerShell 7 refuses @() around a list made with New-Object -- "Argument types do not match" -- and
    # the recorded failures, and why the roll failed, were lost)
    $recorded = @(if ($code -ne 0 -and $global:SI_UpdateFailures) { $global:SI_UpdateFailures | Where-Object { $_ -and "$($_.Step)".Trim() } })
    $notRestored = @($recorded | Where-Object { "$($_.Step)" -eq 'restore' })
    Write-UpdLog $(if ($code -eq 0) { 'engine jobs are on the approved version' }
                   elseif ($notRestored.Count) { "the update FAILED (exit $code) -- $($notRestored.Count) job restore(s) failed: see the update log, restore them by hand" }
                   else { Get-SIUpdaterUpdateFailedLine -Code $code -SelfMoved:(Test-SIUpdaterSelfMovedEarly) })
    # framework rule 11g: a build pool the release could not bring back to 0 agents (or removed and could not make again) is
    # reported as its own failure line ALSO when the update succeeded -- it never changes the update's result
    if ($code -eq 0 -and $global:SI_UpdateFailures) {
        foreach ($f in @($global:SI_UpdateFailures | Where-Object { $_ -and "$($_.Step)" -eq 'build-pool' })) { Write-UpdLog ('WARNING: ' + [string]$f.Text); Add-SIUpdaterFailureIf 'build-pool' ([string]$f.Text) }
    }
    if ($code -ne 0) {
        if ($recorded.Count) {
            foreach ($f in $recorded) { Add-SIUpdaterFailureIf ([string]$f.Step) ([string]$f.Text) ([string]$f.Code) }
        }
        # (only the build pool recorded: that is a line of its own, never why the roll failed)
        if (-not @($recorded | Where-Object { "$($_.Step)" -ne 'build-pool' }).Count) {
            $rollStep = if (Get-Command -Name ConvertTo-SIUpdaterRollStep -ErrorAction SilentlyContinue) { ConvertTo-SIUpdaterRollStep -Stage ([string]$global:SI_UpdateStage) } else { 'roll' }
            Add-SIUpdaterFailureIf $rollStep $(if ("$global:SI_UpdateFirstWarn".Trim() -and "$global:SI_UpdateFirstWarn" -notmatch '(?i)the update goes on|the next (update|run)\b.*\b(tries|checks|looks) again|its next run tries again') { [string]$global:SI_UpdateFirstWarn } elseif (Test-SIUpdaterSelfMovedEarly) { "the engine update ended with exit code $code after the engine jobs and the updater moved to the new release; the failed step is tried again by the next run" } else { "the engine update ended with exit code $code; every changed job was restored" })
        }
    }
    $global:SI_UpdaterStep = 'post-roll'
    # The jobs run the new version already: templates that could not be written don't undo that and don't stop the rest of the update (the web
    # app would stay old, and the whole update would be done again every night). The caller writes the version down and tries only them again.
    $tplFailed = { param([string]$What) $e = @(@(Get-SIUpdaterFailures) | Where-Object { "$($_.Step)" -eq 'templates' })[-1]; [pscustomobject]@{ Code = 0; Held = $false; Reason = ''; TemplatesFailed = $(if ($e) { [string]$e.Text } else { $What }) } }
    if ($code -eq 0 -and $direct) {
        try {
            $pub = & $publishScript -InstallPath $SIRoot -Store $Store -InstallCurrent -PassThru | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
            if (-not $pub -or $pub.Mode -ne 'applied') { Write-UpdLog ("configuration templates NOT installed: {0}" -f $(if ($pub) { $pub.Reason } else { 'no result' })); Add-SIUpdaterFailureIf 'templates' ("configuration templates NOT installed: {0}" -f $(if ($pub) { $pub.Reason } else { 'no result' })); return (& $tplFailed 'configuration templates NOT installed') }
            Write-UpdLog ("configuration templates installed directly ({0} change(s))" -f $pub.Written)
        } catch { Write-UpdLog ("configuration templates NOT installed: {0}" -f $_.Exception.Message); Add-SIUpdaterFailureIf 'templates' ("configuration templates NOT installed: {0}" -f $_.Exception.Message); return (& $tplFailed 'configuration templates NOT installed') }
    }
    if ($code -ne 0 -or -not $tplGate) {
        $pendText = ''; $pendFp = ''
        if ($code -eq 0 -and $tplPending) {
            $pendFp = [string]$tplPending.Fingerprint
            $pendText = 'the code is updated; the template change waits for an Admin (fingerprint {0}): accept it on the Template releases page' -f $(if ($pendFp) { $pendFp.Substring(0, [Math]::Min(12, $pendFp.Length)) } else { 'unknown' })
            Write-UpdLog ("configuration templates: {0}" -f $pendText)
        }
        return [pscustomobject]@{ Code = $code; Held = $false; Reason = ''; TemplatesPending = $pendText; TemplatesPendingFingerprint = $pendFp }
    }

    try {
        $pub = Publish-SIUpdaterTemplates -SIRoot $SIRoot -Store $Store -AcceptFingerprint $AcceptFingerprint -Accept:$tplGate.Accept
        if (-not $pub -or $pub.Mode -ne 'applied') { Write-UpdLog ("configuration templates NOT published: {0}" -f $(if ($pub) { $pub.Reason } else { 'no result' })); Add-SIUpdaterFailureIf 'templates' ("configuration templates NOT published: {0}" -f $(if ($pub) { $pub.Reason } else { 'no result' })); return (& $tplFailed 'configuration templates NOT published') }
        Write-UpdLog ("configuration templates published and verified ({0} change(s)); fingerprint {1} recorded" -f $pub.Written, $pub.Fingerprint.Substring(0, [Math]::Min(12, $pub.Fingerprint.Length)))
    } catch { Write-UpdLog ("configuration templates NOT published: {0}" -f $_.Exception.Message); Add-SIUpdaterFailureIf 'templates' ("configuration templates NOT published: {0}" -f $_.Exception.Message); return (& $tplFailed 'configuration templates NOT published') }
    [pscustomobject]@{ Code = 0; Held = $false; Reason = '' }
}

function Invoke-SIUpdaterSizingPass {
    <#
        #756: a run that installs NO new code (the ring's release is applied already) still applies the sizes the customer's
        settings set -- live 2026-10-19: SI_Bootstrap_SqlServiceObjective = S2 was set, the code was current, and the database
        stayed S3 because only the roll ran the size steps. Runs -SIRoot's setup/Invoke-SIContainerUpdate.ps1 -Apply -SizingOnly
        (the SQL database, job and web app sizes; nothing built or rolled) and records its SQL line in cfg.InstallState
        'SqlTier', as the roll does. -SIRoot: the SecurityInsight code this updater image carries (/si). -Why: what the run
        found (one line in the log). A release whose update script has no -SizingOnly is said in one line and skipped. -Run
        { param($Script, $Arguments) } is the test seam. NEVER throws, never fails the run: $true = the sizes were checked.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName,
          [Parameter(Mandatory)][string]$SubscriptionId, $Store, [string]$Why = 'the code is current', [scriptblock]$Run)
    try {
        $upd = Join-Path $SIRoot 'setup/Invoke-SIContainerUpdate.ps1'
        if (-not (Test-Path -LiteralPath $upd) -or -not (Get-Command -Name $upd).Parameters.ContainsKey('SizingOnly')) {
            Write-UpdLog ("sizes: {0} -- this updater's code has no settings-only size check; the next release applies the sizes" -f $Why); return $false
        }
        Write-UpdLog ("sizes: {0} -- nothing is built or rolled; checking the SQL database, job and web app sizes against the settings" -f $Why)
        $global:SI_UpdaterStep = 'sizes'
        $global:SI_UpdateStage = ''; $global:SI_UpdateFirstWarn = ''; $global:SI_UpdateSqlTier = ''; $global:SI_UpdateSizing = ''
        $a = @{ Apply = $true; SizingOnly = $true; ResourceGroupName = $ResourceGroup; AcrName = $AcrName; SubscriptionId = $SubscriptionId }
        $global:LASTEXITCODE = 0
        # its lines go to the log (Out-Host), never into this function's answer
        if ($Run) { & $Run $upd $a | Out-Host } else { & $upd @a | Out-Host }
        # the same record as after a roll (#507): the web app reads the install's database size from it
        if ($Store -and "$global:SI_UpdateSqlTier".Trim()) { $null = Save-SIUpdaterSqlTierRow -Store $Store -Line ([string]$global:SI_UpdateSqlTier) }
        # #1509 / #1510: the sizing rule's record (reserved vs 7-day peak, the auto-raises) -- the heartbeat's Sizing block reads it
        if ($Store -and "$global:SI_UpdateSizing".Trim()) { $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'Sizing' -Value ([string]$global:SI_UpdateSizing) }
        $true
    } catch { Write-UpdLog ("WARNING: sizes: not checked ({0}) -- the run goes on; the next run tries again" -f $_.Exception.Message); $false }
}

function Get-SIUpdaterDeployed {
    <# The registry and the version the SI jobs run now -> the forward-only version rule and the update record's from-version: the
       release recorded on the updater job when it was last applied (tag si-installed), the jobs' image tags as the fallback
       (they carry only the base version since the images are tagged by content). #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId,
          [hashtable]$Env = @{})
    $acr  = Get-SIUpdaterRegistry -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $updName = 'caj-si-updater'; try { $updName = [string](Get-SIUpdaterInstallName -Role updater -Env $Env) } catch { }
    $recorded = ''
    $all = @(Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId)
    $jobs = $all | ForEach-Object {
        if ([string]$_.name -eq $updName) { try { if ($_.tags -and $_.tags.PSObject.Properties['si-installed']) { $recorded = ([string]$_.tags.'si-installed').Trim() } } catch { } }
        $img = $null; try { $img = [string]$_.properties.template.containers[0].image } catch { }
        # (an image named by its digest alone carries its version in the job's own marks)
        [pscustomobject]@{ Name = [string]$_.name; Image = $img; ImageMark = (Get-SIUpdaterJobMark -Job $_ -Name 'invardia-image'); CodeVersion = (Get-SIUpdaterJobMark -Job $_ -Name 'invardia-code-version') }
    }
    # #1406: the record itself, for the decision (jobs on a version the record does not reach = an update stopped part-way)
    $global:SI_UpdaterRecordedVersion = $recorded
    # #1677: the jobs' image-tag version ALONE (v<version>-<commit12>, never via the record) -- the decision's proof that a
    # signed rollback really runs before it sets a stale-high record aside
    $global:SI_UpdaterTagVersion = ''; try { $global:SI_UpdaterTagVersion = [string](Get-SIDeployedVersionFromJobs -Jobs @($jobs) -LoginServer $acr.loginServer -Recorded '') } catch { }
    Get-SIDeployedVersionFromJobs -Jobs @($jobs) -LoginServer $acr.loginServer -Recorded $recorded
}

function Get-SIUpdaterSourceKind {
    <#
        PURE. What this updater is configured for: 'invardia' (the only source), or 'feed' -- SI's own update feed, RETIRED
        2026-10-06 (SI_UPDATER_SOURCE = feed, or a feed link SI_UPDATER_SOURCE_URL without SI_UPDATER_SOURCE): Invoke-SIUpdaterCore
        then changes nothing and says how to move. Anything else is refused.
    #>
    param([AllowEmptyString()][string]$Source, [AllowEmptyString()][string]$SourceUrl)
    $s = "$Source".Trim().ToLowerInvariant()
    if (-not $s) { if ("$SourceUrl".Trim()) { return 'feed' } else { return 'invardia' } }
    # 'community': what setup writes on a Community install's updater -- the SAME client runs; it is one of the facts the
    # client reads to pick the manifest address (Resolve-SIUpdaterUpdateRoute), never a second path
    if ($s -notin @('feed', 'invardia', 'community')) { throw "SI_UPDATER_SOURCE must be 'invardia' or 'feed' (or 'community'), not '$Source'." }
    $s
}

function Get-SIUpdaterAutoSwitches {
    <#
        The customer's two switches for this run (SI-ProAutomation.ps1): the Pro settings database first (-Store; a store
        that could not be opened = -StoreFailed), else ON -- never the job's environment (DATA-SI3-B011). An unreadable database turns both
        Invardia steps off for this run -- a switch set to off there is never overruled. Without SI-ProAutomation.ps1 in the
        image (an image built before the switches): $null, and both steps run as before.
    #>
    param([hashtable]$Env = @{}, $Store, [switch]$StoreFailed, [string]$StoreError)
    if (-not (Get-Command -Name Get-SIProAutoSwitches -ErrorAction SilentlyContinue)) { return $null }
    $settings = if ($StoreFailed) { [pscustomobject]@{ Ok = $false; Values = @{}; Secrets = @{}; Error = $StoreError } }
                elseif ($Store) { Read-SIProSolutionSettings -Store $Store }
                else { $null }
    Get-SIProAutoSwitches -Settings $settings -Env $Env
}

function Save-SIUpdaterInstallRing {
    <#
        Records the ring INVARDIA gave this install (cfg.InstallState 'Ring', source 'record'): the one row every part that asks
        Invardia reads. Written only when it changes. -NoRecord: Invardia has no ring on record -- the ring stays in the row, but no
        longer as Invardia's. A no-op without the Pro database; never fails the run.
    #>
    param($Store, [AllowNull()]$Ring, [switch]$NoRecord, [string]$Channel = '')
    if (-not $Store -or -not (Get-Command -Name Invoke-SIRecordInstallRing -ErrorAction SilentlyContinue)) { return $null }
    $row = $null; try { $row = Read-SIInstallRing -Store $Store } catch { $row = $null }
    $isRecord = [bool]($row -and $row.Source -ceq 'record')
    if ($NoRecord) {
        if (-not $isRecord) { return $null }
        $a = @{ Ring = $row.Ring; RingSource = 'updater'; OverRecord = $true; Channel = [string]$row.Channel }
    } else {
        if ($null -eq $Ring -or ($isRecord -and [int]$row.Ring -eq [int]$Ring)) { return $null }
        $a = @{ Ring = $Ring; RingSource = 'record'; Channel = $Channel }
    }
    $r = Invoke-SIRecordInstallRing -Store $Store -SetBy 'caj-si-updater' @a
    if ($r.Written -or $r.Reason -like 'the update ring could not be recorded*') { Write-UpdLog ("update ring: {0}" -f $r.Reason) }
    $r
}

function Get-SIUpdaterOwnTimer {
    <#
        The updater job's own timer: @{ Cron ('' when it has no timer or cannot be read -- the run then goes on); Zone (the
        zone the job records, tag si-nightly-schedule '18:30 <zone>'; none -> Europe/Copenhagen) }. Tests replace it.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$JobName)
    try {
        $j = Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $JobName)) -AllowNotFound
        if ($j -and (Get-Command -Name Get-SINightlyJobZone -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Cron = [string](Get-SINightlyJobCron $j); Zone = [string](Get-SINightlyJobZone $j) } }
    } catch { }
    [pscustomobject]@{ Cron = ''; Zone = '' }
}

function Test-SIUpdaterRunNow {
    <#
        THE NIGHTLY TICK (owner 2026-10-21: 18:30 / 19:00 local time for region). The job's timer is the UTC times that are
        18:30 in the zone of the install's Azure region (with daylight saving two ticks, e.g. '30 16,17 * * *' for
        Europe/Amsterdam; without it one; a job the update has not moved yet: its 23:00 ticks), and the job records that zone
        -- so on that timer the start that is NOT that time in the zone ends here,
        before anything is read or changed, with one plain line (exit 0, not a failure). A timer of the customer's own, a run
        started by hand, by a release or by the web app (SI_UPDATER_MODE), and an image without SI-NightlySchedule.ps1 always
        go on. #1425: a plain start by hand (no SI_UPDATER_MODE) minutes after the other tick goes on too -- the execution's own
        start time (Get-SIUpdaterOwnExecutionStart) tells it from the timer's start. Returns $true = go on.
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not (Get-Command -Name Test-SIUpdaterNightlyTick -ErrorAction SilentlyContinue)) { return $true }
    $mode = if ($Env.ContainsKey('SI_UPDATER_MODE')) { "$($Env['SI_UPDATER_MODE'])" } else { "$([Environment]::GetEnvironmentVariable('SI_UPDATER_MODE'))" }
    $u = $NowUtc.ToUniversalTime()
    # a purpose run goes on at once; any other start reads its own timer (one ARM read) -- the ticks depend on the zone
    if ($mode.Trim()) { return $true }
    $jn = if ($Env.ContainsKey('CONTAINER_APP_JOB_NAME')) { "$($Env['CONTAINER_APP_JOB_NAME'])".Trim() } else { "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_NAME'))".Trim() }
    if (-not $jn) { $jn = Get-SIUpdaterInstallName -Role updater -Env $Env }
    $own = Get-SIUpdaterOwnTimer -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $jn
    if (-not "$($own.Cron)".Trim()) { return $true }
    $t = Test-SIUpdaterNightlyTick -NowUtc $u -Cron ([string]$own.Cron) -Mode $mode -Zone ([string]$own.Zone)
    # #1425: a start by hand (a plain start of the job, no SI_UPDATER_MODE) within minutes of the other tick looked like that
    # tick and was declined. A start the clock puts on a tick reads the start time of THIS execution: a timer's execution
    # starts at the tick itself (ARM records the planned time), a start by hand later -- that one goes on. The start-minus-tick
    # difference is logged for every start judged this way. (Two updates at once: the overlap check below, as for every run.)
    if ($t.PSObject.Properties['OnTick'] -and $t.OnTick -and (Get-Command -Name Get-SIUpdaterOwnExecutionStart -ErrorAction SilentlyContinue)) {
        $xn = if ($Env.ContainsKey('CONTAINER_APP_JOB_EXECUTION_NAME')) { "$($Env['CONTAINER_APP_JOB_EXECUTION_NAME'])".Trim() } else { "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))".Trim() }
        $started = if ($xn) { Get-SIUpdaterOwnExecutionStart -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $jn -Execution $xn } else { $null }
        if ($started) {
            $t = Test-SIUpdaterNightlyTick -NowUtc $u -Cron ([string]$own.Cron) -Mode $mode -Zone ([string]$own.Zone) -StartedUtc $started
            $tickTxt = if ($t.Tick) { ' the {0} UTC tick' -f $t.Tick } else { ' the tick' }
            if (-not $t.OnTick) { Write-UpdLog ('nightly start: this execution started {0} s from{1} -- a start by hand, the update goes on' -f $t.OffsetSec, $tickTxt) }
            elseif ($t.Go) { Write-UpdLog ('nightly start: the timer''s start ({0} s after{1}) -- {2}' -f $t.OffsetSec, $tickTxt, $t.Why) }
            else { Write-UpdLog ('nightly start: the timer''s start ({0} s after{1})' -f $t.OffsetSec, $tickTxt) }
        }
    }
    if (-not $t.Go) { Write-UpdLog $t.Why }
    [bool]$t.Go
}

function Get-SIUpdaterOwnExecutionStart {
    <#
        #1425: the start time (UTC) of this execution of the updater job, as ARM lists it; $null when it cannot be read (the
        tick check then decides on the clock, as before). Tests replace it.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$JobName, [Parameter(Mandatory)][string]$Execution)
    try {
        $all = @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/{0}/executions' -f $JobName)) -List)
        $me = @($all | Where-Object { $_ -and [string]$_.name -eq $Execution })[0]
        if (-not $me) { return $null }
        $p = if ($me.PSObject.Properties['properties']) { $me.properties } else { $me }
        if ($p.PSObject.Properties['startTime'] -and $p.startTime -is [datetime]) { return $(if ($p.startTime.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($p.startTime, 'Utc') } else { $p.startTime.ToUniversalTime() }) }
        if ($p.PSObject.Properties['startTime'] -and "$($p.startTime)".Trim()) {
            return [datetime]::Parse([string]$p.startTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
        }
    } catch { }
    $null
}

function Invoke-SIUpdater {
    <# The run. (#521: the sign-in leaves no key file behind -- the certificate's temporary PFX is removed as it is read.) #>
    param([hashtable]$Env = @{})
    if (Get-Command -Name Initialize-SIUpdaterRunFacts -ErrorAction SilentlyContinue) { Initialize-SIUpdaterRunFacts }
    # (the mark that keeps Invardia's shared image update away is let go at the very end of the run, on every way out)
    $global:SI_UpdaterImageUpdateRunsNow = ''; $global:SI_UpdaterImageWritesRefused = ''
    try { Invoke-SIUpdaterCore -Env $Env }
    finally {
        if (Get-Command -Name Exit-SIDeployMark -ErrorAction SilentlyContinue) { Exit-SIDeployMark -Say { param($t) Write-UpdLog $t } }
        if (Get-Command -Name Exit-SIUpdaterImageWrites -ErrorAction SilentlyContinue) { Exit-SIUpdaterImageWrites }
    }
}

function Get-SIUpdaterFeedRetiredReason {
    <#
        PURE. SI's own update feed is RETIRED (operator 2026-10-06: "we are not having separate platforms like a si storage
        account for si updates. one solution: invardia"). An updater still configured for it (SI_UPDATER_SOURCE = feed, or a
        feed link SI_UPDATER_SOURCE_URL without SI_UPDATER_SOURCE = invardia) does NOTHING and says how to move. $null = not
        configured for the feed.
    #>
    param([AllowEmptyString()][string]$Source, [AllowEmptyString()][string]$SourceUrl)
    if ((Get-SIUpdaterSourceKind -Source $Source -SourceUrl $SourceUrl) -ne 'feed') { return $null }
    'SecurityInsight''s own update feed is RETIRED -- Pro updates come only from Invardia''s platform (signed manifests, the ring SI released to). Nothing was changed. Move this updater with: setup\Install-SIUpdaterJob.ps1 -Source invardia -UpdateRing <0-3> ... -Apply (it removes the feed link from the job).'
}

function Resolve-SIUpdaterSourceSetting {
    <#
        PURE. DATA-SI3-B011: the update SOURCE of this install. -Setting: SI_Updater_Source from the install's database
        ('' = no row, or the database not read). -JobSource / -JobSourceUrl: the job's OLD SI_UPDATER_SOURCE / SI_UPDATER_SOURCE_URL
        -- read ONLY as the fail-safe while no row exists (accepted.json knownLeftovers): a job that still carries SI's retired
        feed updates NOTHING, never Invardia. Returns @{ Run ($false = change nothing); Source ('' | invardia | community | feed);
        Line }.
    #>
    param([AllowEmptyString()][string]$Setting, [AllowEmptyString()][string]$JobSource, [AllowEmptyString()][string]$JobSourceUrl)
    $s = "$Setting".Trim().ToLowerInvariant()
    $retired = 'SecurityInsight''s own update feed is RETIRED -- updates come only from Invardia''s platform (signed manifests, the ring SI released to). Nothing was changed.'
    if ($s -eq 'feed') { return [pscustomobject]@{ Run = $false; Source = 'feed'; Line = ('update source: feed (the setting SI_Updater_Source). {0} Set SI_Updater_Source to invardia (or community) on the Settings page to take releases from Invardia.' -f $retired) } }
    if ($s -in 'invardia', 'community') { return [pscustomobject]@{ Run = $true; Source = $s; Line = ('update source: {0} (the setting SI_Updater_Source)' -f $s) } }
    # no row: the job's old values decide ONLY whether this is a retired-feed job -- then nothing changes until the setting is there
    $kind = try { Get-SIUpdaterSourceKind -Source $JobSource -SourceUrl $JobSourceUrl } catch { 'feed' }
    if ($kind -eq 'feed') { return [pscustomobject]@{ Run = $false; Source = ''; Line = ('update source: not recorded, and this updater job still carries SecurityInsight''s retired update feed. {0} Set SI_Updater_Source (invardia or community) on the Settings page, or move the job with setup\Install-SIUpdaterJob.ps1 -Source invardia ... -Apply.' -f $retired) } }
    [pscustomobject]@{ Run = $true; Source = ''; Line = '' }
}

function Invoke-SIUpdaterCore {
    param([hashtable]$Env = @{})
    $get = { param($k, $d = '') $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; if ([string]::IsNullOrWhiteSpace($v)) { $d } else { "$v".Trim() } }
    # (DATA-SI3-B011: the source is the setting SI_Updater_Source; the job's old SI_UPDATER_SOURCE / _SOURCE_URL only keep a
    # retired-feed job from changing anything while no row exists -- Resolve-SIUpdaterSourceSetting, after the settings read)
    $tenant = & $get 'SI_UPDATER_TENANT_ID'; $client = & $get 'SI_UPDATER_CLIENT_ID'; $sub = & $get 'SI_UPDATER_SUBSCRIPTION_ID'
    $rg = & $get 'SI_UPDATER_RESOURCE_GROUP'; $acrName = ''   # DATA-SI3-043: the registry from the install record, once the database is open
    $pfx = & $get 'SI_UPDATER_CERT_PFX_B64'; $pfxPw = & $get 'SI_UPDATER_CERT_PASSWORD'
    # #350 / #222: SI_UPDATER_AUTH = ManagedIdentity signs in as the job's user-assigned identity (SI_UPDATER_CLIENT_ID = its
    # client id) -- no certificate in the vault at all, as PIM's ca-pim-update. Default: the SPN by certificate.
    $auth = Get-SIUpdaterAuthMode -Auth (& $get 'SI_UPDATER_AUTH')
    $global:SI_UpdaterStep = 'settings'
    $need = @('SI_UPDATER_TENANT_ID', 'SI_UPDATER_CLIENT_ID', 'SI_UPDATER_SUBSCRIPTION_ID', 'SI_UPDATER_RESOURCE_GROUP', 'SI_UPDATER_ACR', 'SI_UPDATER_KEY_VAULT')
    if ($auth -eq 'Certificate') { $need += 'SI_UPDATER_CERT_PFX_B64' }
    foreach ($req in $need) { if (-not (& $get $req)) { throw "$req is not set on the updater job." } }
    # THE ONE UPDATE CLIENT (framework PRO-COMMUNITY-SAME): Pro and Community installs both run SI-UpdaterInvardia.ps1; the
    # manifest address it asks (the install route with the install key, or the anonymous Community route) is decided inside
    # it, by the licence and the install's recorded edition -- never by which files the image carries.
    # #1344: an image check holds its lines from the start (one line when it finds nothing)
    if ((& $get 'SI_UPDATER_MODE') -ieq 'image-check' -and (Get-Command -Name Start-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Start-SIUpdaterQuiet }
    $hook = Join-Path $PSScriptRoot '_shared/SI-UpdaterInvardia.ps1'
    if (-not (Test-Path -LiteralPath $hook)) { throw 'this updater image carries no update client -- run the install command of SecurityInsight again, or ask Invardia support.' }
    . $hook
    Write-UpdLog 'update client: Invardia (signed manifests)'

    $global:SI_UpdaterStep = 'signin'
    Write-UpdLog ('signing in over REST ({0})' -f $(if ($auth -eq 'ManagedIdentity') { 'managed identity' } else { 'service principal, certificate' }))
    $who = Connect-SIUpdaterRest -Env $Env -SubscriptionId $sub
    Write-UpdLog ("signed in as {0}" -f $who)
    # the nightly tick: on its zone's ticks only the start that is 18:30 (23:00 on a job not moved yet) in the region's zone goes on (SI-NightlySchedule.ps1)
    if (-not (Test-SIUpdaterRunNow -Env $Env -SubscriptionId $sub -ResourceGroup $rg)) { return 0 }
    # The SecurityInsight database (both editions), opened once: the customer's switches, the licence state mirror, the gates -- and
    # (NO FRESH BEAT = DEAD) the lock rows that tell whether an earlier update still works. Opened before the overlap check.
    $proSql = & $get 'SI_UPDATER_PRO_SQL_SERVER'; $proDb = & $get 'SI_UPDATER_PRO_SQL_DATABASE'
    $proStore = $null; $proStoreError = ''
    $global:SI_UpdaterStep = 'settings'
    if ($proSql -and $proDb) {
        try { $proStore = New-SIUpdaterProStore -Server $proSql -Database $proDb -SubscriptionId $sub }
        catch { $proStoreError = $_.Exception.Message; Write-UpdLog ("WARNING: the Pro settings database could not be opened: {0}" -f $proStoreError) }
    }
    # #427 / #1735: the telemetry switch on the Settings page and what earlier reports said, read when this run is reported -- the
    # 15-minute check included (it ends before the steps below)
    $script:SIUpdaterProStore = $proStore
    # DATA-SI3-043: the install's topology (the registry, ...) from the install record -- read once here, kept for the process
    if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) {   # no database opened: the record this process holds
        try { $acrName = Get-SIInstallTopology -Key acr -Store $proStore } catch { $acrName = '' }
    }
    # 3.1.115 review B-S1: the registry the record names must be IN the install's own resource group before anything is checked,
    # built or rolled -- never one of the same name elsewhere in the subscription; what the check found stops the run (si-upd-0831)
    $global:SI_UpdaterResourceGroup = $rg
    # 3.1.121: none recorded -- filled again when the running install proves it, else the reason for the hold (every kind of run)
    $acrProblem = ''
    if (Get-Command -Name Set-SIInstallRegistry -ErrorAction SilentlyContinue) { Set-SIInstallRegistry }   # 3.1.122: proven anew in every run, then the ONE answer for all of its steps
    if (-not $acrName -and $proStore) { $acrBack = Restore-SIUpdaterRecordedPlace -Store $proStore -SubscriptionId $sub -ResourceGroup $rg; $acrName = [string]$acrBack.Name; $acrProblem = [string]$acrBack.Why }
    if ($acrName) { $acrProblem = Get-SIUpdaterRegistryProblem -AcrName $acrName -SubscriptionId $sub -ResourceGroup $rg -Keep }
    # 3.1.121: one that is nowhere: the one the jobs really pull from is recorded, else held with what was found
    if ($acrName -and $acrProblem -and $proStore) { $acrFix = Repair-SIUpdaterRecordedRegistry -Store $proStore -AcrName $acrName -SubscriptionId $sub -ResourceGroup $rg; $acrProblem = [string]$acrFix.Why; if ($acrFix.Written) { $acrName = [string]$acrFix.Name; $acrProblem = Get-SIUpdaterRegistryProblem -AcrName $acrName -SubscriptionId $sub -ResourceGroup $rg -Keep } }
    if (-not $acrName) { Write-UpdLog 'WARNING: no registry is known from the install record -- the image check and the update stop on purpose (si-upd-0831) until it is' }
    # DATA-SI3-B011: the updater's settings (the gates, the switches, the addresses) -- read ONCE, from the database only. Not
    # readable: every control switch takes its safe value (Get-SIUpdaterSetting), the others the code's own default
    # (a test session that set its own settings and opened no database keeps them: the tests' one seam for the settings --
    # gated on Pester on the line below, the guard's class-E rule, DATA-IN-SQL-1 2b; listed in accepted.json knownLeftovers)
    $keepTestSettings = [bool](-not $proStore -and -not $proStoreError -and $global:SI_UpdaterSettings -and (Get-Module -Name Pester))
    if (-not $keepTestSettings) { $global:SI_UpdaterSettings = if ($proStoreError) { [pscustomobject]@{ Ok = $false; Values = @{}; Secrets = @{}; Error = $proStoreError } }
                                 elseif ($proStore -and (Get-Command -Name Read-SIProSolutionSettings -ErrorAction SilentlyContinue)) { Read-SIProSolutionSettings -Store $proStore }
                                 else { [pscustomobject]@{ Ok = $false; Values = @{}; Secrets = @{}; Error = 'the database pointer is not on the updater job' } } }
    # the licence request's address: the setting, checked by the licence client against Invardia's own hosts (Get-SILicenceRequestBaseUrl)
    $global:SI_LicenseRequest_BaseUrl = if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_LicenseRequest_BaseUrl' } else { '' }
    # DATA-SI3-B011: THE UPDATE SOURCE -- the setting SI_Updater_Source. Until a row exists, an updater job that still carries
    # SI's retired feed (its old SI_UPDATER_SOURCE = feed, or a feed link SI_UPDATER_SOURCE_URL) changes NOTHING -- never Invardia
    # (the one fail-safe read of the job's old values; accepted.json knownLeftovers)
    $srcPick = Resolve-SIUpdaterSourceSetting -Setting $(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_Source' } else { '' }) -JobSource (& $get 'SI_UPDATER_SOURCE') -JobSourceUrl (& $get 'SI_UPDATER_SOURCE_URL')
    if ($srcPick.Line) { Write-UpdLog $srcPick.Line }
    if (-not $srcPick.Run) { return 0 }
    # SI_Updater_Block: the releases the customer never takes (control switch; failSafe = none blocked; a security release passes)
    $blocked = @($(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_Block' } else { '' }) -split '[,\s]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })   # components only ('engine-image', space or comma separated)
    # 3.1.92: a post-roll database setup that did not run (pending for THIS code's version) is run by the updater's NEXT run
    # of any kind -- the image check, a plain or scheduled run -- never only by the next update (the post-roll run does its
    # own). Under the install's lock, never beside a run of the job; read back; still pending = si-upd-0814 again
    if ($proStore -and $siAutoRoot -and (& $get 'SI_UPDATER_MODE') -ine 'post-roll' -and (Get-Command -Name Invoke-SIUpdaterPostRollDbInitPending -ErrorAction SilentlyContinue)) {
        $pdSleep = if (Get-Command -Name Invoke-SIUpdaterBeatingSleep -ErrorAction SilentlyContinue) { { param($s) Invoke-SIUpdaterBeatingSleep -Seconds ([int]$s) -What 'the database setup job' } } else { { param($s) Start-Sleep -Seconds $s } }
        $null = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $siAutoRoot -Store $proStore -ResourceGroup $rg -SubscriptionId $sub -Env $Env -Seams @{ Sleep = $pdSleep }
        $global:SI_UpdaterStep = 'settings'
    }
    # every install's 15-minute check runs on the same quarter hour: each starts at its own second of the first minute -- HERE, before
    # the first call this run makes to Invardia (the registration below)
    if ((& $get 'SI_UPDATER_MODE') -ieq 'image-check' -and (Get-Command -Name Wait-SIStartOffset -ErrorAction SilentlyContinue)) { $null = Wait-SIStartOffset }
    # 3.1.100 (framework PRIVATE-SUPPORT-READ-1): the read identity id-si-support-read REGISTERED at Invardia on EVERY run --
    # the 15-minute image check, a nightly run with nothing to roll, the post-roll / forced / apply-settings runs -- in THIS
    # code, once per run (the roll no longer registers: it runs in the OLD updater's code). The identity is read only; one
    # log line per outcome; not registered = si-upd-0820 in the heartbeat (cfg.InstallState 'SupportQueryRegister')
    if (Get-Command -Name Invoke-SIUpdaterSupportQueryRegisterStep -ErrorAction SilentlyContinue) {
        $global:SI_UpdaterStep = 'support-query'
        $null = Invoke-SIUpdaterSupportQueryRegisterStep -SIRoot "$siAutoRoot" -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -Env $Env
        $global:SI_UpdaterStep = 'settings'
    }
    # 2026-10-23: the second update (SI_UPDATER_MODE = second-pass, started by the update that installed the release) waits
    # for that update to end first -- two updates never change the install at once. #1262: the post-roll run (SI_UPDATER_MODE
    # = post-roll, started by an update that moved the updater onto the release's image) waits the same way.
    # #1344 THE IMAGE CHECK (SI_UPDATER_MODE = image-check, every 15 minutes): its own short run -- BEFORE the overlap check
    # (which may stop a dead update; the check never stops anything) and before every step of a normal update run
    if ((& $get 'SI_UPDATER_MODE') -ieq 'image-check' -and (Get-Command -Name Invoke-SIUpdaterImageCheckRun -ErrorAction SilentlyContinue)) {
        # #1639: the customer CA layer read (and carried) at most once an hour between the nightly updates, so the heartbeat's
        # TrustLayer is never older than an hour and a renewal reaches every app and job the same hour
        if (Get-Command -Name Invoke-SIUpdaterCustomerTrustStep -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterCustomerTrustStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -MinMinutesSinceLast 55 }
        $acrHold = Get-SIUpdaterRegistryHold -AcrName $acrName -StoreError $proStoreError -Problem $acrProblem
        if ($acrHold) { return (Stop-SIUpdaterForRegistry -Hold $acrHold) }
        return (Invoke-SIUpdaterImageCheckRun -Env $Env -Store $proStore -StoreError $proStoreError -SubscriptionId $sub -ResourceGroup $rg -AcrName $acrName -Blocked $blocked)
    }
    $execs = $null
    # NO FRESH BEAT = DEAD (d): this update's own sign of life, from BEFORE it waits for an image check or an image update -- its 'updater' lock row, beaten at once and with
    # every log line (Invoke-SIUpdaterLockBeat), released at the end of the run
    $signOfLife = {
        if (-not $proStore -or $global:SI_UpdaterExecBeat -or -not (Get-Command -Name Register-SIUpdaterExecutionBeat -ErrorAction SilentlyContinue)) { return }
        # #1406 (review): the other executions Azure still runs -- a row one of them holds is never taken over (every mode:
        # apply-settings and the second pass skip the overlap check above, so they read the executions here)
        $busyNames = @()
        try {
            $bx = $execs
            if ($null -eq $bx) { $bx = @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $sub -ResourceGroup $rg -Provider ('Microsoft.App/jobs/{0}/executions' -f (Get-SIUpdaterInstallName -Role updater -Env $Env))) -List) }
            if (Get-Command -Name Get-SIUpdaterBusyExecutions -ErrorAction SilentlyContinue) { $busyNames = @(Get-SIUpdaterBusyExecutions -Executions @($bx) -Self (& $get 'CONTAINER_APP_JOB_EXECUTION_NAME')) }
            # (one the overlap check just stopped as dead may still read Running for a moment: never a reason to hold back)
            if ($global:SI_ExecutionStopped) { $busyNames = @($busyNames | Where-Object { -not $global:SI_ExecutionStopped.Contains([string]$_) }) }
        } catch { $busyNames = @() }
        try { $null = Register-SIUpdaterExecutionBeat -Store (New-SIUpdaterProStore -Server $proSql -Database $proDb -SubscriptionId $sub -FreshToken) -Holder (Get-SIUpdaterRunGateHolder -Env $Env) -Busy $busyNames } catch { }
    }
    if ((& $get 'SI_UPDATER_MODE') -in @('second-pass', 'post-roll')) {
        $selfExec = & $get 'CONTAINER_APP_JOB_EXECUTION_NAME'
        $updJobName = Get-SIUpdaterInstallName -Role updater -Env $Env
        Write-UpdLog (Wait-SIUpdaterPreviousEnded -Self $selfExec -Executions { @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $sub -ResourceGroup $rg -Provider ('Microsoft.App/jobs/{0}/executions' -f $updJobName)) -List) })
    }
    elseif ((& $get 'SI_UPDATER_MODE') -ine 'apply-settings' -and (Get-Command -Name Select-SIUpdaterEarlierRunning -ErrorAction SilentlyContinue)) {
        # #911: an hourly (or update-now) execution steps aside at once while an EARLIER execution of this job still runs --
        # two updates never change the install at once (live 2026-10-27: overlapping rolls, a 409 and a customer ticket).
        # The job's executions cannot be read: said, and the update goes on (the install lock still keeps runs out).
        $global:SI_UpdaterStep = 'overlap'
        try {
            $updJobName = Get-SIUpdaterInstallName -Role updater -Env $Env
            $execs = @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $sub -ResourceGroup $rg -Provider ('Microsoft.App/jobs/{0}/executions' -f $updJobName)) -List)
            # NO FRESH BEAT = DEAD: an earlier execution counts only while it beats (a dead one is stopped, said, raised to
            # Invardia, and this update goes on); without the lock rows every running one counts, as before
            $earlier = Get-SIUpdaterEarlierLiveness -Executions $execs -Self (& $get 'CONTAINER_APP_JOB_EXECUTION_NAME') -NowUtc ([datetime]::UtcNow) -Store $proStore `
                           -Stop { param($n) $null = Invoke-SIUpdaterArm -Method POST -Path (Get-SIExecutionStopPath -Base (Get-SIUpdaterRgPath -SubscriptionId $sub -ResourceGroup $rg -Provider 'Microsoft.App/jobs') -Job $updJobName -Execution $n) -Body @{} }
            if ($earlier) { Write-UpdLog (Get-SIUpdaterStepAsideText -Earlier $earlier); return 0 }
        } catch { Write-UpdLog ("WARNING: whether an earlier update still runs could not be read ({0}) -- this update goes on" -f $_.Exception.Message) }
        # #1344: an image check that runs now ends first (it steps aside at this update's own slot: seconds; or it finishes
        # a swap) -- two runs never change the install at once; nothing is stopped
        & $signOfLife
        if (Get-Command -Name Wait-SIUpdaterImageCheckEnded -ErrorAction SilentlyContinue) {
            $icLine = Wait-SIUpdaterImageCheckEnded -Executions { @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $sub -ResourceGroup $rg -Provider ('Microsoft.App/jobs/{0}/executions' -f (Get-SIImageCheckJobNames).Job)) -List) } `
                          -Sleep { param($s) if (Get-Command -Name Invoke-SIUpdaterBeatingSleep -ErrorAction SilentlyContinue) { Invoke-SIUpdaterBeatingSleep -Seconds ([int]$s) -What 'waiting for the image check to end' } else { Start-Sleep -Seconds $s } }
            if ($icLine) { Write-UpdLog $icLine }
        }
    }
    & $signOfLife
    # 3.1.94: from here on the run writes jobs and apps whole (its ensures, the roll, the steps after it) -- Invardia's shared image
    # update is kept away for all of it (Enter-SIUpdaterImageWrites: the mark is read back). Not possible = nothing is changed.
    if ((Get-Command -Name Test-SIUpdaterMayWriteImages -ErrorAction SilentlyContinue) -and -not (Test-SIUpdaterMayWriteImages -SubscriptionId $sub -ResourceGroup $rg -UpdaterJob (Get-SIUpdaterInstallName -Role updater -Env $Env) -What 'this update run')) {
        Add-SIUpdaterFailureIf 'settings' ('{0} -- nothing was changed; the next update run tries again' -f $(if ("$global:SI_UpdaterImageWritesWhy".Trim()) { "$global:SI_UpdaterImageWritesWhy" } else { 'the mark that keeps the security image update away while SecurityInsight changes its jobs could not be written and read back' }))
        return 1
    }
    # CR5 step 1 (#655): the names this install runs with, recorded -- every lookup below reads them (Get-SIUpdaterInstallName)
    $null = Invoke-SIUpdaterInstallNames -Env $Env -Store $proStore
    # THE SECRET HAND-OVER (Pro): the hand-over key, every secret the web app handed over (it never writes one itself), and
    # the web app's old Key Vault right removed -- on every run. SI_UPDATER_MODE = apply-settings (the short run the web app
    # starts after a paste) does ONLY this, then ends: no licence step, no update.
    $updMode = (& $get 'SI_UPDATER_MODE').ToLowerInvariant()
    # 3.1.115 review 2 (L2): the jobs' own storage / workspace / data collection against the record (a normal run only)
    if (-not $updMode) { $null = Invoke-SIUpdaterTopologyCheck -Store $proStore -SubscriptionId $sub -ResourceGroup $rg }
    if (Get-Command -Name Invoke-SIUpdaterSecretHandover -ErrorAction SilentlyContinue) {
        $global:SI_UpdaterStep = 'secret-handover'
        $ho = Invoke-SIUpdaterSecretHandover -Rest (Get-SIUpdaterRest) -Store $proStore -KeyVault (& $get 'SI_UPDATER_KEY_VAULT') -SubscriptionId $sub -ResourceGroup $rg `
                  -WebApp (Get-SIUpdaterInstallName -Role web -Env $Env) -Log { param($m) Write-UpdLog $m }
        foreach ($t in @($ho.Report)) { Add-SIUpdaterFailureIf 'secret-handover' $t }
        # the updater lacks its Key Vault right (the updater setup not re-run with its role grants): the customer's action,
        # reported as such (kv-403, Outcome warning, the exact command) -- never an update failure
        foreach ($t in @($(if ($ho.PSObject.Properties['CustomerAction']) { $ho.CustomerAction }))) { if (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue) { Add-SIUpdaterCustomerAction -Step 'secret-handover' -Text $t -Class 'kv-403' } }
        # the hand-over key ends within 90 days and has no successor (or has ended): a warning with its code, never a failed update
        if ($ho.PSObject.Properties['KeyWarning'] -and $ho.KeyWarning) { Write-UpdLog ('WARNING: {0} ({1})' -f $ho.KeyWarning, $script:SIHandoverKeyWarnCode); Add-SIUpdaterFailureIf 'secret-handover' $ho.KeyWarning $script:SIHandoverKeyWarnCode }
        # the setup report's secret-handover control (cfg.InstallState 'SecretHandover', read by the heartbeat)
        if ($proStore -and (Get-Command -Name Get-SIHandoverControlState -ErrorAction SilentlyContinue)) { $null = Save-SIUpdaterStateRow -Store $proStore -Name 'SecretHandover' -State (Get-SIHandoverControlState -Result $ho) -ExpiresUtc $(if ($ho.PSObject.Properties['Key'] -and $ho.Key) { $ho.Key.ExpiresUtc }) }
    }
    # the end dates of the secrets are set when this run ends (Complete-SIUpdaterSecretDates): it is signed in and it is not a check
    $global:SI_UpdaterSecretDates = @{ KeyVault = (& $get 'SI_UPDATER_KEY_VAULT'); SubscriptionId = "$sub"; ResourceGroup = "$rg" }
    # THE WEB APP'S SIGN-IN KEYS, ENCRYPTED (Pro, every run until done): its Key Vault key, the web identity's use of THAT key
    # only, then DataProtection__KeyVaultKeyId on the web app (setup\_shared\SI-WebKeyRing.ps1). Never a failed update.
    if ($proStore -and $updMode -ne 'apply-settings' -and (Get-Command -Name Invoke-SIUpdaterWebKeyRing -ErrorAction SilentlyContinue) -and (& $get 'SI_UPDATER_KEY_VAULT')) {
        $global:SI_UpdaterStep = 'web-keyring'
        try {
            $wk = Invoke-SIUpdaterWebKeyRing -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -SubscriptionId $sub -ResourceGroup $rg -WebApp (Get-SIUpdaterInstallName -Role web -Env $Env)
            foreach ($l in @($wk.Lines)) { Write-UpdLog $l }
            foreach ($t in @($wk.Report)) { Write-UpdLog ('WARNING: ' + $t); Add-SIUpdaterFailureIf 'web-keyring' $t }
            # 3.0.30: grants the updater cannot READ (401 / 403) are NOT KNOWN -- a warning line, never a failure and never a
            # customer action ("missing")
            foreach ($w in @($(if ($wk.PSObject.Properties['Warnings']) { $wk.Warnings }))) { if ($w) { Write-UpdLog ('WARNING: ' + [string]$w.Text) } }
            # the grant on the key (the updater may not give roles) or a vault without Azure RBAC: the customer's action,
            # reported as such (Outcome warning, the command) -- never an update failure. Each with ITS class (grant-missing,
            # config-missing ...); arm-403 only for an older converge that gives no class
            $wkActions = if ($wk.PSObject.Properties['Actions']) { @($wk.Actions | Where-Object { $_ }) } else { @(@($(if ($wk.PSObject.Properties['CustomerAction']) { $wk.CustomerAction })) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Text = [string]$_; Class = 'arm-403' } }) }
            foreach ($a in $wkActions) {
                Write-UpdLog ('NOTE: ' + [string]$a.Text)
                $aClass = if ([string]$a.Class) { [string]$a.Class } else { 'arm-403' }
                if (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue) { Add-SIUpdaterCustomerAction -Step 'web-keyring' -Text ([string]$a.Text) -Class $aClass }
            }
        } catch { Write-UpdLog ('WARNING: web sign-in keys: {0}' -f $_.Exception.Message) }
    }
    # THE SUPPORT LEVEL SET IN THE INVARDIA PORTAL (Pro, every run; framework SUPPORT ACCESS point 2): the updater -- never the
    # engine -- reads it with its own call to Invardia (the install key) and applies it in the Pro database, read back
    # (setup\_shared\SI-SupportPortalConsent.ps1). Invardia unreachable = the last level stays. Never a failed update.
    if ($proStore -and $updMode -ne 'apply-settings') {
        $pcLib = Join-Path $siAutoRoot 'setup/_shared/SI-SupportPortalConsent.ps1'
        if (Test-Path -LiteralPath $pcLib) {
            $global:SI_UpdaterStep = 'support-consent'
            try {
                . $pcLib
                $pcKey = ''
                if ((& $get 'SI_UPDATER_KEY_VAULT') -and -not (Get-Module -Name Pester)) { try { $pcKey = ([string](Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-Invardia-InstallKey')).Trim() } catch { $pcKey = '' } }
                # the shared REST seam (engine/_shared/SI-AzRest.ps1, loaded with SI-UpdateRest.ps1): Invardia is no Azure audience,
                # so it is exactly Invoke-RestMethod (-ErrorAction Stop) -- no direct call in this file (the raw-call ratchet)
                $pcGet = { param([string]$Uri, [hashtable]$Headers) Invoke-SIRestMethod -Method Get -Uri $Uri -Headers $Headers -TimeoutSec 15 }
                # SEC-RELEASE-TIMELINE-1 (3.1.92): the security image release overview, at most hourly, recorded for the web app's page (never throws)
                # 3.1.122: recorded Community, no yes to "Connect this install to Invardia" and no licence that counts here -- the stored key is
                # not sent for this overview (a page of dates; the shared image job reads its image list by itself). The last record stays.
                $sirKey = $pcKey; $sirLic = $null
                if ($sirKey -and (Get-Command -Name Get-SIUpdaterForceLicence -ErrorAction SilentlyContinue)) {
                    $sirLic = Get-SIUpdaterForceLicence -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -CommunityOnly
                    if ($sirLic -and -not $sirLic.UseKey) { $sirKey = '' }
                }
                $sirLib = Join-Path $siAutoRoot 'setup/_shared/SI-SecurityImageReleases.ps1'; if ((Test-Path -LiteralPath $sirLib) -and ($sirKey -or -not $pcKey)) { try { . $sirLib; $sir = Invoke-SISecurityImageReleaseRead -Get $pcGet -Sql $proStore.Invoke -InstallKey $sirKey -BaseUrl (Get-SIUpdaterBaseUrl); if ($sir.Line) { Write-UpdLog $(if ($sir.Action -eq 'failed') { 'WARNING: ' + $sir.Line } else { $sir.Line }) } } catch { Write-UpdLog ('WARNING: security image release overview: not read ({0})' -f $_.Exception.Message) } }
                # 3.1.123 (Invardia: "never sent without its yes"): the same rule here. An update never takes support access away: without the
                # yes nothing is sent and nothing is changed, and a level that is on is said; not known this time = the same
                $pcHeld = if ($pcKey -and -not $sirKey) { if ($sirLic.NotKnown -or ($global:SI_UpdaterSettings -and -not $global:SI_UpdaterSettings.Ok)) { 'not-known' } else { 'no-yes' } } else { '' }
                $pc = Invoke-SISupportPortalConsent -Get $pcGet -Sql $proStore.Invoke -InstallKey $sirKey -KeyHeld $pcHeld -BaseUrl (Get-SIUpdaterBaseUrl)
                # #1637: the Support app id Invardia named in THIS answer -- the only one the support query gives the Sender right to
                $global:SI_UpdaterInvardiaSupportAppId = if ($pc -and $pc.PSObject.Properties['AppId']) { [string]$pc.AppId } else { '' }
                $global:SI_UpdaterInvardiaEnvironmentId = if ($pc -and $pc.PSObject.Properties['EnvironmentId']) { [string]$pc.EnvironmentId } else { '' }
                $global:SI_UpdaterInvardiaSupportLevel = if ($pc -and $pc.PSObject.Properties['AnswerLevel']) { [string]$pc.AnswerLevel } else { '' }
                $global:SI_UpdaterInvardiaAppIdCleared = [bool]($pc -and $pc.PSObject.Properties['AppIdCleared'] -and $pc.AppIdCleared)
                $global:SI_UpdaterInvardiaEnvironmentIdCleared = [bool]($pc -and $pc.PSObject.Properties['EnvironmentIdCleared'] -and $pc.EnvironmentIdCleared)
                if ($pc.Line) { Write-UpdLog $(if ($pc.Action -eq 'failed') { 'WARNING: ' + $pc.Line } else { $pc.Line }) }
                if ($pc.Change -and -not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) {
                    $auLib = Join-Path $siAutoRoot 'engine/pro-settings/SI-Audit.ps1'
                    if (Test-Path -LiteralPath $auLib) { try { . $auLib } catch { } }
                }
                if ($pc.Change -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) {
                    try {
                        $null = Write-SIAuditEvent -Invoke $proStore.Invoke -Action 'support.consent.applied' -Actor 'caj-si-updater' -ActorSource 'job' -Target '/cfg/SupportConsent' `
                            -Reason 'the level set in the Invardia portal' -OutcomeText ('support consent: {0} -> {1}' -f $pc.Change.From, $pc.Change.To) `
                            -Before ([ordered]@{ level = $pc.Change.From }) -After ([ordered]@{ level = $pc.Change.To })
                    } catch { Write-UpdLog ('support consent: the audit row could not be written ({0})' -f $_.Exception.Message) }
                }
                # #1021: the Pro database's consent MIRRORED into every other product database (the identity ledger, the data
                # database: each support grant procedure checks its OWN database's consent), read back -- the list the database
                # setup job recorded; the same server, the updater's own identity. Never written by the Support app.
                if (Get-Command -Name Invoke-SISupportConsentMirror -ErrorAction SilentlyContinue) {
                    $__siMirrorServer = $proSql; $__siMirrorSub = $sub
                    $mr = Invoke-SISupportConsentMirror -ProSql $proStore.Invoke -Open { param([string]$Database) (New-SIUpdaterProStore -Server $__siMirrorServer -Database $Database -SubscriptionId $__siMirrorSub).Invoke }
                    foreach ($l in @($mr.Lines)) { Write-UpdLog $l }
                }
                # #1775 (framework SUPPORT-ACCESS-1): the level None (or a change back) reaches the databases NOW: the database
                # setup job removes the Support app's and the support read's users (or makes them again), read back -- started
                # by this run only when there is something to do (setup\_shared\SI-DbInitJob.ps1 Invoke-SIDbInitSupportLevel)
                if ($pc.Action -ne 'planned' -and (Get-Command -Name Invoke-SIUpdaterSupportLevelDbInit -ErrorAction SilentlyContinue)) {
                    $global:SI_UpdaterStep = 'support-consent'
                    $slSleep = if (Get-Command -Name Invoke-SIUpdaterBeatingSleep -ErrorAction SilentlyContinue) { { param($s) Invoke-SIUpdaterBeatingSleep -Seconds ([int]$s) -What 'the database setup job' } } else { { param($s) Start-Sleep -Seconds $s } }
                    $slRes = Invoke-SIUpdaterSupportLevelDbInit -SIRoot $siAutoRoot -Store $proStore -ResourceGroup $rg -SubscriptionId $sub -Env $Env -Seams @{ Sleep = $slSleep }
                    if ($slRes -and [string]$slRes.Action -eq 'ok' -and -not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { $auLib2 = Join-Path $siAutoRoot 'engine/pro-settings/SI-Audit.ps1'; if (Test-Path -LiteralPath $auLib2) { try { . $auLib2 } catch { } } }
                    if ($slRes -and [string]$slRes.Action -eq 'ok' -and (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) {
                        try {
                            $slRec = [string](@(& $proStore.Invoke "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'DbJobSupportLevel';" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } else { $_.Value } }) | Select-Object -First 1)
                            $slO = if ($slRec) { $slRec | ConvertFrom-Json } else { $null }
                            if ($slO -and [string]$slO.state -in 'removed', 'restored') {
                                $null = Write-SIAuditEvent -Invoke $proStore.Invoke -Action 'support.consent.applied' -Actor 'caj-si-updater' -ActorSource 'job' -Target '/cfg/SupportConsent' -Reason 'the level set in the Invardia portal' `
                                    -OutcomeText $(if ([string]$slO.level -eq 'none') { 'support level None: the Invardia Support app''s read-only user and the support read''s user removed from every SecurityInsight database, read back' } else { 'support level no longer None: the Invardia Support app''s read-only user made again where None removed it, read back' }) `
                                    -After ([ordered]@{ level = [string]$slO.level; state = [string]$slO.state; app = [string]$slO.app; read = $(if ($slO.PSObject.Properties['read']) { [string]$slO.read } else { '' }) })
                            }
                        } catch { Write-UpdLog ('support level: the audit row could not be written ({0})' -f $_.Exception.Message) }
                    }
                }
            } catch { Write-UpdLog ('WARNING: support consent (Invardia portal): not applied ({0}) -- the next run tries again' -f $_.Exception.Message) }
        }
        # the queue Invardia puts a support request on (made when missing, read back; never fails the run)
        $global:SI_UpdaterStep = 'support-queue'
        $null = Invoke-SIUpdaterSupportQueue -SubscriptionId $sub -ResourceGroup $rg -SIRoot $siAutoRoot
        # #1154: the support grant job started by that queue, THEN the Support app's rights on the jobs removed (read back each)
        $global:SI_UpdaterStep = 'support-trigger'
        $null = Invoke-SIUpdaterSupportTrigger -SubscriptionId $sub -ResourceGroup $rg -SIRoot $siAutoRoot -Store $proStore -TenantId $tenant
        # #1161: the Invardia Support app RECORDED where the record is missing (read from its own database user, insert only,
        # read back) -- records only, never a right; before the re-check below, which reads that record
        if (Get-Command -Name Invoke-SIUpdaterSupportAppRecord -ErrorAction SilentlyContinue) {
            $global:SI_UpdaterStep = 'support-app-record'
            $null = Invoke-SIUpdaterSupportAppRecord -SIRoot $siAutoRoot -Store $proStore
        }
        # #1151 (1) SEC-01 step 4: the Support app's standing access re-checked on EVERY run, also one that installs nothing --
        # read only, no database setup job (the state row the heartbeat's support-grant-jit reads); never after a rollback
        if (Get-Command -Name Invoke-SIUpdaterSupportStandingRecheck -ErrorAction SilentlyContinue) {
            $global:SI_UpdaterStep = 'support-standing'
            $null = Invoke-SIUpdaterSupportStandingRecheck -SIRoot $siAutoRoot -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -Server $proSql
        }
        # #1764 (framework SQL-VA-BASELINE-1 v3): Defender's SQL vulnerability-assessment baseline -- recorded only for an exact
        # match of the newest scan, the live sets and this install's own grants; a row no longer expected taken out; nothing
        # while a support session is open. Never fails the run (no step name of its own: it adds no failure)
        if ($proStore -and $siAutoRoot -and (Get-Command -Name Invoke-SIUpdaterSqlVaBaselineStep -ErrorAction SilentlyContinue)) {
            $null = Invoke-SIUpdaterSqlVaBaselineStep -SIRoot $siAutoRoot -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -Server $proSql
        }
        # #1547: the signed support procedures that are an EARLIER release's text, per product database -- read only; said as a
        # Support-app step (Invardia re-signs them through the Support app); this release's text everywhere = nothing said
        if (Get-Command -Name Invoke-SIUpdaterSupportProcedureCheck -ErrorAction SilentlyContinue) {
            # (no step name of its own: it adds no failure; its Support-app step goes under 'post-roll', a name the uplink knows)
            $__siSpcServer = $proSql; $__siSpcSub = $sub
            $null = Invoke-SIUpdaterSupportProcedureCheck -SIRoot $siAutoRoot -Store $proStore -Open { param([string]$Database) (New-SIUpdaterProStore -Server $__siSpcServer -Database $Database -SubscriptionId $__siSpcSub).Invoke }
        }
        # #1111: the index build job caj-si-index-build (the indexes that did not fit an update, built in idle windows -- the
        # updater itself never builds them outside its schema step) kept present, read back; never fails the run
        if (Get-Command -Name Invoke-SIUpdaterIndexBuildJob -ErrorAction SilentlyContinue) {
            $global:SI_UpdaterStep = 'index-build-job'
            $null = Invoke-SIUpdaterIndexBuildJob -SIRoot $siAutoRoot -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -UpdaterJob (Get-SIUpdaterInstallName -Role updater -Env $Env)
        }
        # #1145 (framework §5.5, owner 2026-11-04): every SI identity to its standard name, id-si-<role>, the updater itself last
        # (setup\_shared\SI-IdentityNamesStep.ps1). PLAN unless the install's IdentityMoveMode says apply; never fails the run.
        # #1270 FIRST the control-plane values on this job (SI_UPDATER_STATE_IDENTITYMOVEMODE, SI_UPDATER_SETTINGS) into the
        # store, read back -- the mode set on the job is the mode the identity-names step reads in this same run
        $null = Invoke-SIUpdaterControlPlaneStep -Env $Env -Store $proStore
        $null = Invoke-SIUpdaterIdentityNamesStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg -TenantId $tenant -Auth $auth
    }
    # SECURE-WEB-1: a job / owner / contributor / role-assignment right of an internet-facing identity is read and reported --
    # on EVERY run, before anything else may return (an apply-settings run included). Never fails or holds the update.
    $null = Invoke-SIUpdaterWebJobRightsStep -SubscriptionId $sub -ResourceGroup $rg
    # #1252: the web app's job buttons through the queue si-job-requests (queue, trigger, the web app's one right, the switch), read back
    $null = Invoke-SIUpdaterJobRequestsStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # d9d532f5: the queue start of the jobs of another identity (caj-si-updater-wake), read back
    $null = Invoke-SIUpdaterWakeStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # #1672: the engine identity's job right per engine-own job (stable names, read back, recorded) -- every run
    $null = Invoke-SIUpdaterEngineJobGrantsStep -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # RIGHTS-1 7b: what the queue starts have shown at this install, read only (WAKE-REPORT lines)
    $null = Invoke-SIUpdaterWakeReportStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # #1639 re-check S1: the customer CA layer converged BEFORE the support query step (a renewed bundle is on the job before it
    # is compared); once more after the job ensures below
    if (Get-Command -Name Invoke-SIUpdaterCustomerTrustStep -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterCustomerTrustStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg }
    # #1637: the support read (identity, queue, rights, the job caj-si-support-query), read back -- every run
    $null = Invoke-SIUpdaterSupportQueryStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # #1257: AI without a key -- the database's AI settings to the web chat (Chat__*) and the engine jobs (OPENAI_*), read
    # back; then the engine's (and the web chat's) right on the configured Azure OpenAI resource CHECKED (read only: the
    # customer or Invardia grants it; missing = a support step). Also in an apply-settings run (a saved setting arrives
    # there). Never fails or holds the update.
    $null = Invoke-SIUpdaterAiSettingsStep -SubscriptionId $sub -ResourceGroup $rg -Store $proStore -Env $Env
    $null = Invoke-SIUpdaterOpenAIRightsStep -SubscriptionId $sub -ResourceGroup $rg -Store $proStore -Env $Env
    # the vulnerable-item view as the output map in force wants it (after the control-plane values above; also in an
    # apply-settings run -- an Admin's column switch arrives there). Never fails or holds the update.
    $null = Invoke-SIUpdaterVulnViewStep -Store $proStore
    # RIGHTS-1 7b part B: the schedule changes of the jobs of another identity (the updater, image-check, index-build,
    # dbinit, asset-tagging), left by the pipeline runner -- applied here as the updater identity, read back, recorded. Every
    # run, the apply-settings run the runner asks for included. Never fails or holds the update.
    $null = Invoke-SIUpdaterJobTriggerRunStep -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # owner 2026-12-16: the support add-person action -- the signed requests the support grant job handed over, checked again
    # and carried out through the Access page's own statement (add or raise only), read back. Every run, the apply-settings
    # run the grant job asks for included. Never fails or holds the update.
    $null = Invoke-SIUpdaterSupportChangeStep -Store $proStore -Env $Env
    # owner 2026-12-28: the size of the install's own database on a signed support request, and the record the heartbeat lists it from
    $null = Invoke-SIUpdaterSupportRepairStep -Store $proStore -Env $Env -SubscriptionId $sub -ResourceGroup $rg -Server $proSql -Database $proDb
    if ($updMode -eq 'apply-settings') {
        if ($proSql -and $proDb -and -not $proStore) { throw "the Pro settings database could not be opened: $proStoreError" }
        Write-UpdLog 'apply-settings run: the settings handed over in the web app were applied -- nothing else runs'
        return 0
    }
    # #1151 (6) SEC-03: the install's Key Vault to purge protection ON (both editions; read, PATCH only when off, read back with
    # retries; one-way, said). Never fails or holds the update.
    $null = Invoke-SIUpdaterKeyVaultPurgeStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg
    # the install's own container registry to admin user OFF (both editions; only when nothing pulls with its password, a
    # complete read first, read back). Never fails or holds the update.
    $global:SI_UpdaterStep = 'settings'
    $null = Invoke-SIUpdaterRegistryAdminStep -SubscriptionId $sub -ResourceGroup $rg -AcrName $acrName
    # #1559: SQL auditing to the new-install state (on; the change groups; SI's own engine / web / MCP traffic left out by one
    # filter; a foreign audit target left as it is), read back. Never fails or holds the update.
    $global:SI_UpdaterStep = 'settings'
    $null = Invoke-SIUpdaterSqlAuditStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg -TenantId $tenant -Store $proStore
    # #1025b: an application other than SI's own identities that can change the install vault's secrets -- REPORTED (log +
    # si-upd-0813), never removed. Never fails or holds the update.
    $null = Invoke-SIUpdaterVaultRoleStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg -Store $proStore
    # #1296: the install's resource group gets every MISSING tag with the installer's value (the owner only from the install's
    # other resources, never guessed), merged and read back; no owner = said, and once to Invardia. Never fails or holds the update.
    $null = Invoke-SIUpdaterRgTagStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg -TenantId $tenant -Store $proStore
    # #1344: the image check job caj-si-image-check ('*/15 * * * *') kept present and on this updater's image, read back --
    # existing installs get it on their next update, no manual step. Never fails or holds the update; quiet when it is right.
    if (Get-Command -Name Invoke-SIUpdaterImageCheckJob -ErrorAction SilentlyContinue) { $global:SI_UpdaterStep = 'settings'; $null = Invoke-SIUpdaterImageCheckJob -SubscriptionId $sub -ResourceGroup $rg -UpdaterJob (Get-SIUpdaterInstallName -Role updater -Env $Env) -Quiet }
    # #1413: a deleted user-assigned identity taken off SI's jobs and apps (fail closed, identity-only PATCH, read back) -- right after
    # the job ensure, BEFORE the update's roll and the web app's revision checks. Never fails or holds the update.
    if (Get-Command -Name Invoke-SIUpdaterDeadIdentities -ErrorAction SilentlyContinue) { $global:SI_UpdaterStep = 'settings'; $null = Invoke-SIUpdaterDeadIdentities -SubscriptionId $sub -ResourceGroup $rg }
    # framework SEC-LANE-1 (owner 2026-11-14 "things must work automatically"): the image clean-up switch set off by hand on
    # this job is taken away by the updater itself once it runs 3.1.14+ (read back; one line) -- never by hand again
    if (Get-Command -Name Invoke-SIUpdaterPruneSwitchClear -ErrorAction SilentlyContinue) {
        $global:SI_UpdaterStep = 'settings'
        $updVer = ''; if ($siAutoRoot) { try { $updVer = ([IO.File]::ReadAllText([IO.Path]::Combine($siAutoRoot, 'VERSION'))).Trim() } catch { $updVer = '' } }
        $null = Invoke-SIUpdaterPruneSwitchClear -Env $Env -SubscriptionId $sub -ResourceGroup $rg -JobName (Get-SIUpdaterInstallName -Role updater -Env $Env) -Version $updVer
    }
    # #1639 (framework CUSTOMER-TRUST-LAYER-1 v5): the customer CA layer to what the install's vault says -- AFTER the job
    # ensures above (they write whole jobs), read back; the heartbeat's TrustLayer and the customer's expiry mails from it.
    # A public install is never touched. Never fails or holds the update.
    if (Get-Command -Name Invoke-SIUpdaterCustomerTrustStep -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterCustomerTrustStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg }
    # the same steps for every install from here (PRO-COMMUNITY-SAME): the licence ask, the endpoints, the update
    $switches = Get-SIUpdaterAutoSwitches -Env $Env -Store $proStore -StoreFailed:([bool]$proStoreError) -StoreError $proStoreError
    # Licence requests (#239): ask Invardia for this install's licence, install the approved file. Never fails the run.
    # Off when the customer switched SI_LicenseRequest_Auto off (it is ON by default).
    $global:SI_UpdaterStep = 'licence'
    # framework PRO-COMMUNITY-SAME (opt-in, owner 2026-11-11): the licence request carries the tenant -- a Community install that
    # did not say yes to "Connect this install to Invardia" (SI_Invardia_Connect) never asks; a Pro install asks, as before
    # #1845: an edition that could not be read asks for no licence in this run (the request carries the tenant)
    $connEd = Get-SIUpdaterEditionKnown -SubscriptionId $sub -ResourceGroup $rg -Store $proStore
    if ($connEd.NotKnown) { Write-UpdLog ('WARNING: {0} -- treated as not connected in this run, unless it said yes to it' -f $connEd.Why) }
    $connRoute = if ($connEd.NotKnown) { 'community' } else { (Resolve-SIUpdaterUpdateRoute -HasLicence $false -Edition $connEd.Edition -Source $(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_Source' } else { '' })).Route }
    $licenceAsk = Test-SIUpdaterInvardiaConnected -Route $connRoute
    $global:SI_UpdaterConnected = $licenceAsk
    # SI_UPDATER_LICENCE_PULL = request:pro-business | request:pro-enterprise | request:previous (Invardia 2026-11-20): a licence
    # request of that edition filed ONCE, then pulled on each update until Invardia delivers; installed only when it verifies
    # offline (trusted signer, this tenant, valid today, the edition asked for), the one before kept as SI-License-Previous,
    # read back, audited, once per value. No licence id is ever sent.
    # BEFORE the licence request below, so that step sees the licence in force. Never fails the run (one warning line).
    if ($updMode -ne 'post-roll' -and (Get-Command -Name Invoke-SIUpdaterLicencePull -ErrorAction SilentlyContinue)) {
        $null = Invoke-SIUpdaterLicencePull -Env $Env -Store $proStore -SubscriptionId $sub -Connected $licenceAsk -Log { param($m) Write-UpdLog $m } `
                    -Switch $(if ($switches) { $switches['SI_LicenseRequest_Auto'] } else { $null })
    }
    if ($updMode -eq 'post-roll') { $lr = $null }   # #1262: the post-roll run asks for no licence (see below)
    elseif (-not $licenceAsk) { Write-UpdLog ('licence request: ' + (Get-SIInvardiaConnectSkipText -What 'no licence request')); $lr = $null
        # an installed licence counts without the yes: verified offline and recorded, and a valid Pro licence for this tenant makes
        # the install Pro. BEFORE the update step, which reads the edition again. No licence installed: nothing said or written.
        $null = Invoke-SIUpdaterInstalledLicence -Env $Env -SubscriptionId $sub -Log { param($m) Write-UpdLog $m } -Store $proStore -QuietWithoutLicence
    }
    else {
    $lr = Invoke-SIUpdaterLicenceRequest -Env $Env -SubscriptionId $sub -Log { param($m) Write-UpdLog $m } -Store $proStore `
                -Switch $(if ($switches) { $switches['SI_LicenseRequest_Auto'] } else { $null })
    }
    # #427: a refused licence request is a failure Invardia hears about (the run itself goes on, as before)
    if (Get-Command -Name Get-SIUpdaterLicenceFailure -ErrorAction SilentlyContinue) { $lf = Get-SIUpdaterLicenceFailure -Result $lr; if ($lf) { Add-SIUpdaterFailureIf 'licence' $lf } }
    # framework §8.4: the web app's and MCP server's addresses, for the identified heartbeat's links (never fails the run)
    $global:SI_UpdaterStep = 'endpoints'
    $null = Invoke-SIUpdaterRecordEndpoints -Store $proStore -SubscriptionId $sub -ResourceGroup $rg `
                -WebApp (Get-SIUpdaterInstallName -Role web -Env $Env) -McpApp (Get-SIUpdaterInstallName -Role mcp -Env $Env)
    # SI #1268: the environment report's Azure facts (the install's resources and the role assignments at its resource group)
    # read with the updater's own rights and written to the Pro database, read back -- the web app reads them from SQL only.
    # (reported under the step 'endpoints': a step name Invardia's uplink already knows.) Never fails or holds the update.
    if ($proStore -and (Get-Command -Name Invoke-SIUpdaterEnvFactsStep -ErrorAction SilentlyContinue)) {
        $ef = Invoke-SIUpdaterEnvFactsStep -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
        Write-UpdLog $ef.Line
    }
    # framework RIGHTS-1.8: every identity's live Azure + Graph rights against the approved list, after the grant steps above
    # (read only; cfg.InstallState 'LiveRights' -> the heartbeat's live-rights-<role> steps). Never fails or holds the update.
    $siLive = Join-Path $PSScriptRoot '_shared/SI-UpdaterLiveRights.ps1'
    if (Test-Path -LiteralPath $siLive) { . $siLive; $null = Invoke-SIUpdaterLiveRightsStep -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -TenantId $tenant -SIRoot "$siAutoRoot" }
    # #1262 THE POST-ROLL RUN (SI_UPDATER_MODE = post-roll): started ONCE by an update that moved the updater onto the
    # release's image (Start-SIUpdaterSecondPass), so the release's post-roll steps run in the release's OWN code within its
    # own update -- not one scheduled update later. Everything above ran in this code already (the AI settings among it);
    # here only the post-roll steps (the web app steps, the built-in sign-in incl. the MCP standard and the key-ring move),
    # each with its own read-back. No licence request, no manifest read, no image roll, and it never starts another run.
    if ($updMode -eq 'post-roll') { return (Invoke-SIUpdaterPostRollRun -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg) }
    # framework UPDATE-NOW, THE FORCED RUN (SI_UPDATER_MODE = force-update, started by the 15-minute image check for a forced
    # environment signal): the customer's switches read again, new runs held, the queue cleared, the running run cancelled
    # and confirmed by its executions, the signal's version installed from the ring's signed manifest, ONE full run started,
    # the outcome reported at once (_shared/SI-UpdaterForce.ps1). The web app's after-steps run as after every update.
    if ($updMode -eq 'force-update') {
        if (-not (Get-Command -Name Invoke-SIUpdaterForceRun -ErrorAction SilentlyContinue)) { Write-UpdLog 'forced update: this updater image does not carry the forced path -- nothing was done; the nightly update runs as always'; return 0 }
        $acrHold = Get-SIUpdaterRegistryHold -AcrName $acrName -StoreError $proStoreError -Problem $acrProblem
        if ($acrHold) { return (Stop-SIUpdaterForRegistry -Hold $acrHold -Store $proStore) }
        $rcForce = Invoke-SIUpdaterForceRun -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg -AcrName $acrName -Blocked $blocked -Switches $switches
        Invoke-SIUpdaterWebAppStepsAfter -Rc $rcForce -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
        if ("$(@($rcForce)[-1])".Trim() -eq '0') { $null = Invoke-SIUpdaterVulnViewStep -Store $proStore }
        return $rcForce
    }
    $global:SI_UpdaterStep = 'updater'
    # #350: both of the customer's switches, stated on every run (PIM: 'licence.autoRequest' / 'updates.invardia')
    if ($switches) { foreach ($k in 'SI_LicenseRequest_Auto', 'SI_InvardiaUpdate_Enabled') { if ($switches[$k]) { Write-UpdLog ("switch {0} = {1}: {2}" -f $k, $(if ($switches[$k].On) { 'ON' } else { 'OFF' }), $switches[$k].Text) } } }
    # Pro updates from Invardia: off when the customer switched SI_InvardiaUpdate_Enabled off (it is ON by default).
    $updSwitch = if ($switches) { $switches['SI_InvardiaUpdate_Enabled'] } else { $null }
    if ($updSwitch) { Write-UpdLog ("Pro updates: {0}" -f $updSwitch.Text) }
    # #1722 (framework UPDATE-1.6 (g)): switched off = only a SECURITY release goes on -- the owner's decision 6d1ec645 ("Yes, security
    # releases install anyway"; Test-SIProSecurityPassesSwitch, on): a release whose SIGNED manifest says lane "security", or the signed
    # rollback from one this install took. A switch that could not be read: nothing
    $secOnly = [bool]($updSwitch -and -not $updSwitch.On)
    # A switch that could not be read is no "off": nothing is installed, and the run ends as failed so that somebody is told
    if ($secOnly -and "$($updSwitch.Source)" -eq 'unreadable') {
        throw ("the settings database could not be read, so this update does not know whether updates are switched on, and nothing was updated. The next update tries again. ({0}{1})" -f $updSwitch.Text, $(if ("$proStoreError".Trim()) { '; ' + $proStoreError } else { '' }))
    }
    if ($secOnly -and -not (Test-SIProSecurityPassesSwitch)) { return 0 }
    $acrHold = Get-SIUpdaterRegistryHold -AcrName $acrName -StoreError $proStoreError -Problem $acrProblem
    if ($acrHold) { return (Stop-SIUpdaterForRegistry -Hold $acrHold -Store $proStore) }
    if ($proSql -and $proDb -and -not $proStore) { throw "the Pro settings database could not be opened: $proStoreError" }
    $secArg = @{}; if ($secOnly) { $secArg.SecurityOnly = $true }
    $rcInvardia = (Invoke-SIUpdaterFromInvardia -Env $Env @secArg -SubscriptionId $sub -ResourceGroup $rg -AcrName $acrName -Blocked $blocked -Store $proStore `
                -Deployed (Get-SIUpdaterDeployed -ResourceGroup $rg -AcrName $acrName -SubscriptionId $sub -Env $Env))   # DATA-SI3-B011: a template change is accepted on the Template releases page only (never a job setting)
    # (updates off and no security release installed: none of the steps that follow an update)
    if ($secOnly -and -not $global:SI_UpdaterSecurityRelease) { return $rcInvardia }
    Invoke-SIUpdaterWebAppStepsAfter -Rc $rcInvardia -Env $Env -Store $proStore -SubscriptionId $sub -ResourceGroup $rg
    # after a roll that ended well: the schema step may have re-stated the vulnerable-item view (idempotent: unchanged = nothing)
    if ("$(@($rcInvardia)[-1])".Trim() -eq '0') { $null = Invoke-SIUpdaterVulnViewStep -Store $proStore }
    return $rcInvardia
}

function Invoke-SIUpdaterDataMovePostRoll {
    <#
        DATA-SI3-B004 / 030 in the post-roll run (_shared/SI-UpdaterDataMove.ps1 Invoke-SIDataMovePostRoll): the edition alert the
        settings move left pending, as this run's report (si-upd-0830, a warning -- once), and the install record's wiring filled
        again (the updater job's own moved values STAY on it in 3.1.112: expand first, contract later). The pointer helpers come from the solution's container\_shared\SI-ContainerConfig.ps1 (loaded here, in this
        function's scope only). No database, no move file, no solution root: nothing. Never throws.
    #>
    param([hashtable]$Env = @{}, $Store, [string]$SubscriptionId, [string]$ResourceGroup)
    try {
        if (-not $Store -or -not $siAutoRoot -or -not (Get-Command -Name Invoke-SIDataMovePostRoll -ErrorAction SilentlyContinue)) { return $null }
        $cc = [IO.Path]::Combine($siAutoRoot, 'container', '_shared', 'SI-ContainerConfig.ps1')
        if (-not (Get-Command -Name ConvertTo-SIJobPointerEnv -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $cc)) { . $cc }
        $rel = ''; try { $rel = ([IO.File]::ReadAllText([IO.Path]::Combine($siAutoRoot, 'VERSION'))).Trim() } catch { $rel = '' }
        if (-not $rel) { return $null }
        $jobsPath = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider 'Microsoft.App/jobs'
        $seams = @{
            ListJobs = { @(Invoke-SIUpdaterArm -Path $jobsPath -List -ApiVersion '2025-07-01' | Where-Object { $_ }) }
            PatchJob = { param($Name, $Body)
                try { $null = Invoke-SIUpdaterArm -Method PATCH -Path ('{0}/{1}' -f $jobsPath, $Name) -Body $Body -ApiVersion '2025-07-01'; [pscustomobject]@{ Status = 200; Body = '' } }
                catch { [pscustomobject]@{ Status = 400; Body = $_.Exception.Message } } }
            Log      = { param($m) Write-UpdLog $m }
            Send     = { param($Text, $Code) Write-UpdLog ('WARNING: ' + $Text); Add-SIUpdaterFailureIf 'post-roll' $Text $Code }
        }
        Invoke-SIDataMovePostRoll -Seams $seams -Store $Store -Root $siAutoRoot -UpdaterRoot $PSScriptRoot -Release $rel -UpdaterJob (Get-SIUpdaterInstallName -Role updater -Env $Env)
    } catch { Write-UpdLog ('settings move: the follow-ups did not run ({0}) -- the next post-roll run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterPostRollRun {
    <#
        #1262: the end of a post-roll run (SI_UPDATER_MODE = post-roll). The update that installed the release ran its
        post-roll steps in the OLD updater code (the updater moves itself to the release's image during that run, and the
        running execution finishes on its old image); this run, on the NEW image, runs them once more in the release's own
        code: Invoke-SIUpdaterWebAppStepsAfter -Rc 0 (that update ended well -- it is what started this run). Idempotent:
        every step reads first and changes only what differs. Never rolls an image, never reads the manifest, never starts
        another updater run, never stops or cancels anything. Returns 0 (a step that failed is reported as in any run).
    #>
    param([hashtable]$Env = @{}, $Store, [string]$SubscriptionId, [string]$ResourceGroup)
    $global:SI_UpdaterStep = 'post-roll'
    $ver = ''; if ($siAutoRoot) { try { $ver = ([IO.File]::ReadAllText([IO.Path]::Combine($siAutoRoot, 'VERSION'))).Trim() } catch { $ver = '' } }
    Write-UpdLog ('post-roll run: the post-roll steps of {0} in its own code (no image roll, no licence request, no further run)' -f $(if ($ver) { "SecurityInsight $ver" } else { 'this release' }))
    # 3.1.92: FIRST the database setup job caj-si-dbinit once more -- on the release's own image (by its digest) and with the
    # settings of THIS code, so a grant new in the release lands in this update (the update before the roll ran it in the old
    # code, on the old image). On every post-roll run; a run that did not complete is a loud warning (si-upd-0814), never a
    # rollback (_shared/SI-UpdaterDatabase.ps1 Invoke-SIUpdaterPostRollDbInit)
    if ($Store -and $siAutoRoot -and (Get-Command -Name Invoke-SIUpdaterPostRollDbInit -ErrorAction SilentlyContinue)) {
        $prSleep = if (Get-Command -Name Invoke-SIUpdaterBeatingSleep -ErrorAction SilentlyContinue) { { param($s) Invoke-SIUpdaterBeatingSleep -Seconds ([int]$s) -What 'the database setup job' } } else { { param($s) Start-Sleep -Seconds $s } }
        $null = Invoke-SIUpdaterPostRollDbInit -SIRoot $siAutoRoot -Store $Store -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -Env $Env -Sleep $prSleep
        $global:SI_UpdaterStep = 'post-roll'
    }
    Invoke-SIUpdaterWebAppStepsAfter -Rc 0 -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # DATA-SI3-B004 (coordinator 2026-12-22, decision 2 (a)): AFTER the roll only -- the web app and the updater run this release,
    # so nothing writes cfg.Setting directly any more: the direct write is taken away (idempotent; waits while the web app is older)
    if (Get-Command -Name Invoke-SIUpdaterSettingDenyStep -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterSettingDenyStep -SIRoot $siAutoRoot -Store $Store -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
    # DATA-SI3-B004 / 030: the settings move's follow-ups in the release's own code -- the edition alert it left (once), and the
    # updater job's own moved values off the job (only those no code of this release reads). Never fails the run.
    $null = Invoke-SIUpdaterDataMovePostRoll -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # the release's schema step may have re-stated the vulnerable-item view to today's columns: the switched-on ones again
    $null = Invoke-SIUpdaterVulnViewStep -Store $Store
    # SI #1414 THE LAST STEP, in the release's own code: nothing old answers -- one active revision per container app with an
    # ingress, read back (the update that installed this release ran in the OLD updater code, which may not have it). Not
    # proven = this run FAILS (exit 1); the step wrote the failure report (step post-roll)
    $rv = $null
    if (Get-Command -Name Invoke-SIUpdaterSingleRevisionStep -ErrorAction SilentlyContinue) {
        $rv = Invoke-SIUpdaterSingleRevisionStep -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -Apps @((Get-SIUpdaterInstallName -Role web -Env $Env), (Get-SIUpdaterInstallName -Role mcp -Env $Env))
    }
    # 3.1.94: caj-si-image-update in the release's own code, in the SAME update -- an install gets it from this update, not the next one
    if (Get-Command -Name Invoke-SIUpdaterPostRollImageJob -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterPostRollImageJob -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SettingsStore $Store }
    Write-UpdLog 'post-roll run: done'
    # #1735: not proven that only the newest revision answers = a failed run, never "installed, a step did not finish"
    if ($rv -and -not $rv.Ok) { $global:SI_UpdaterNotProven = $true; return 1 }
    $global:SI_UpdaterCompleted = $true
    0
}

function Invoke-SIUpdaterWebAppStepsAfter {
    <#
        The web app's two steps (_shared/SI-UpdaterWebApp.ps1, Invoke-SIUpdaterWebAppSteps): the sign-in app owned by this
        install's updater, then the web app under its standard name ca-si-management -- AFTER the update, and only when it
        did not fail (-Rc 0: a failed update never moves the web app; the next update checks again). SI_UPDATER_WEB_APP_MOVE=off
        on the job switches off only the name move; the owner step runs on every update. An image without them (an
        older image without the web app roll file) = nothing.
        Never throws, never changes the exit code, writes nothing to the pipeline.
    #>
    param($Rc, [hashtable]$Env = @{}, $Store, [string]$SubscriptionId, [string]$ResourceGroup)
    try {
        if (-not (Get-Command -Name Invoke-SIUpdaterWebAppSteps -ErrorAction SilentlyContinue)) { return }
        $last = @($Rc)[-1]
        if ($null -ne $last -and "$last".Trim() -ne '0') { Write-UpdLog 'web app: its sign-in app owner and name were not checked -- this update did not complete; the next update checks them'; return }
        # (reported under the step 'post-roll' -- a step name Invardia's uplink already knows)
        $global:SI_UpdaterStep = 'post-roll'
        $null = Invoke-SIUpdaterWebAppSteps -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    } catch { try { Write-UpdLog ('web app: its sign-in app owner and name could not be checked ({0}) -- the update goes on' -f $_.Exception.Message) } catch { } }
    # Microsoft's built-in sign-in (after the web app steps: the web app then runs this release under its standard name)
    $null = Invoke-SIUpdaterBuiltInAuthStep -Rc $Rc -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # PEOPLE-SEARCH-1 (3.1.82): the web app's OWN sign-in client id recorded for the engine (cfg.InstallState 'WebSignInClientId'
    # -- the only sign-in application the engine's scoped read accepts); the web identity's Graph permissions are kept on this
    # release (the web app's fallback) and taken off from 3.1.83 -- after a completed update only
    $null = Invoke-SIUpdaterWebGraphRolesAfter -Rc $Rc -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # #1252: once more after the update (and in the post-roll run, in the release's own code): the missing-jobs step of this
    # update has just made caj-si-job-requests, so the queue switch can be set in this same update
    $null = Invoke-SIUpdaterJobRequestsStep -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # d9d532f5: the receiver follows the updater's new image at once (caj-si-updater-wake)
    $null = Invoke-SIUpdaterWakeStep -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # #1672: once more after the update: a job this update made (a missing job, a worker) gets its per-job right now
    $null = Invoke-SIUpdaterEngineJobGrantsStep -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    # #1639: once more after the update: the roll's own job writes (missing jobs, workers, the wake job) are put back on the
    # customer CA layer, read back -- BEFORE the support query step (re-check S1: that job is compared against the layer as just converged)
    if (Get-Command -Name Invoke-SIUpdaterCustomerTrustStep -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterCustomerTrustStep -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
    # #1637: once more after the update: the support-query job runs the release's image (its whole PUT keeps the layer)
    $null = Invoke-SIUpdaterSupportQueryStep -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
}

function Invoke-SIUpdaterWebGraphRolesAfter {
    <#
        PEOPLE-SEARCH-1 (3.1.82): after an update that did not fail, (1) the web app's OWN sign-in client id (its container's
        AzureAd__ClientId) is recorded in cfg.InstallState 'WebSignInClientId' (-Store) -- the one sign-in application the
        engine's scoped read accepts (review B3); (2) the web identity's Microsoft Graph application permissions are read and
        said (_shared/SI-UpdaterWebGraphRoles.ps1 Invoke-SIUpdaterWebGraphRolesStep) -- nothing is removed (the owner,
        2026-12-27). -Arm / -Graph / -Step / -Record: test seams. Never throws; never
        fails the update. Returns the step's result, or $null.
    #>
    param($Rc = 0, [hashtable]$Env = @{}, $Store, [string]$SubscriptionId, [string]$ResourceGroup, [scriptblock]$Arm, [scriptblock]$Graph, [scriptblock]$Step, [scriptblock]$Record)
    try {
        $last = @($Rc)[-1]
        if ($null -ne $last -and "$last".Trim() -ne '0') { return $null }
        if (-not $Step) {
            if (-not (Get-Command -Name Invoke-SIUpdaterWebGraphRolesStep -ErrorAction SilentlyContinue)) { return $null }
            $Step = { param($a) Invoke-SIUpdaterWebGraphRolesStep @a }
        }
        $global:SI_UpdaterStep = 'post-roll'
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) if ($Method -eq 'GET') { Invoke-SIUpdaterArm -Method GET -Path $Path -AllowNotFound } else { Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body } } }
        if (-not $Graph) {
            $Graph = { param([string]$Method, [string]$Uri, $Body)
                $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 30 -Compress } else { $Body }
                Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method $Method -Uri $Uri -Body $b -Resource 'https://graph.microsoft.com/' -Headers @{ 'Content-Type' = 'application/json' } }
        }
        $webName = Get-SIUpdaterInstallName -Role web -Env $Env
        $appId = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/containerApps/' + $webName)
        if (-not $Record -and $Store -and (Get-Command -Name Save-SIUpdaterWebSignInClientId -ErrorAction SilentlyContinue)) {
            $st = $Store
            # (the closures cannot see dot-sourced functions: both are captured first and called through the variables; the two
            # save blocks are made here, not inside the record's closure, so they close over $saveVal and $st of this scope)
            $saveCid = ${function:Save-SIUpdaterWebSignInClientId}; $saveVal = ${function:Save-SIUpdaterInstallStateValue}
            $saveId = { param($v) & $saveVal -Store $st -Name 'WebSignInClientId' -Value $v }.GetNewClosure()
            $saveLookup = { param($v) & $saveVal -Store $st -Name 'WebGraphLookup' -Value $v }.GetNewClosure()
            $Record = { param($a) & $saveCid -Arm $a.Arm -WebAppId $a.WebAppId -Save $saveId -SaveLookup $saveLookup }.GetNewClosure()
        }
        if ($Record) { try { $rl = & $Record @{ Arm = $Arm; WebAppId = $appId }; if ($rl -and "$($rl.Line)".Trim()) { Write-UpdLog "$($rl.Line)" } } catch { } }
        & $Step @{ Arm = $Arm; Graph = $Graph; WebAppId = $appId }
    } catch { try { Write-UpdLog ('WARNING: the web identity''s Microsoft Graph permissions could not be checked ({0}) -- the update goes on' -f $_.Exception.Message) } catch { }; $null }
}

function Invoke-SIUpdaterBuiltInAuthStep {
    <#
        MICROSOFT'S BUILT-IN SIGN-IN IN FRONT OF THE WEB APP (framework SECURE-WEB-1 points 5-7; setup/_shared/SI-BuiltInAuth.ps1,
        Invoke-SIBuiltInAuthConverge). On every update that did not fail, ALWAYS in mode apply (3.1.82, SECURE-WEB-1: on by
        default, no opt-out; Get-SIBuiltInAuthUpdaterMode): switch it on, read back, an anonymous request must be refused;
        anything else puts back what ran before. An install already switched is read back only. Magic links (the Settings page's
        SIWeb_MagicLinksEnabled) decide whether /MagicLink and /MagicLinkRequest open without a sign-in.
        Then, in plan and apply (setup/_shared/SI-BuiltInAuthStandard.ps1, Invoke-SIBuiltInAuthStandardStep): the MCP app
        behind Microsoft's authentication (bearer tokens only, Return401; apply only after the web app reads back switched),
        the sign-in front's leftovers (removed or reported, never a failure) and the standard's summary line. Before that
        (#1260, Invoke-SIBuiltInAuthFrontDataClean): the front's stored images and its Key Vault keys deleted once the web
        app reads back without the front (plan: said only).
        One line per outcome; a failure is said, never fails the update. -Converge / -Arm / -Graph / -Probe / -Standard /
        -ListImages / -FrontDataClean / -FrontRegistry / -FrontKeyVault / -FrontVaultName: test seams.
        Returns the converge's result, or $null when it was not called.
    #>
    param($Rc = 0, [hashtable]$Env = @{}, $Store, [string]$SubscriptionId, [string]$ResourceGroup,
          [scriptblock]$Converge, [scriptblock]$Arm, [scriptblock]$Graph, [scriptblock]$Probe, [scriptblock]$Standard, [scriptblock]$ListImages,
          # test seams of the step after the switch (the key ring off Key Vault): the move itself, the install vault's ARM id
          [scriptblock]$KeyRingMove, [string]$VaultId,
          # test seams of the earlier sign-in's database tables (dropped after the switch): the drop, the release root
          [scriptblock]$SigninDrop, [string]$SIRoot,
          # test seams of the earlier sign-in's data-plane leftovers (#1260): the clean itself, the registry seam, the Key
          # Vault data-plane seam and the vault's name
          [scriptblock]$FrontDataClean, [hashtable]$FrontRegistry, [scriptblock]$FrontKeyVault, [string]$FrontVaultName)
    try {
        # SECURE-WEB-1 (3.1.82, owner + Invardia: ON BY DEFAULT, NO OPT-OUT -- as PIM and EPS): every update applies it and
        # reads it back. No switch (the job setting SI_Updater_BuiltInAuth was retired in 3.1.82 and is not read -- DATA-SI3-B011).
        $v = ''
        $mode = Get-SIBuiltInAuthUpdaterMode -Value $v
        if (-not $Converge -and -not (Get-Command -Name Invoke-SIBuiltInAuthConverge -ErrorAction SilentlyContinue)) { Write-UpdLog 'WARNING: built-in sign-in: not checked -- its library is not loaded; the next update tries again'; return $null }
        $last = @($Rc)[-1]
        if ($null -ne $last -and "$last".Trim() -ne '0') { Write-UpdLog 'built-in sign-in: not checked -- this update did not complete; the next update checks it'; return $null }
        $global:SI_UpdaterStep = 'post-roll'
        $webName = Get-SIUpdaterInstallName -Role web -Env $Env
        $appId = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/containerApps/' + $webName)
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) if ($Method -eq 'GET') { Invoke-SIUpdaterArm -Method GET -Path $Path -AllowNotFound } else { Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body } } }
        if (-not $Graph) {
            $Graph = { param([string]$Method, [string]$Uri, $Body)
                $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 30 -Compress } else { $Body }
                Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method $Method -Uri $Uri -Body $b -Resource 'https://graph.microsoft.com/' -Headers @{ 'Content-Type' = 'application/json' } }
        }
        if (-not $Probe -and (Get-Command -Name Invoke-SIUpdaterAnonymousProbe -ErrorAction SilentlyContinue)) { $Probe = { param([string]$Url) Invoke-SIUpdaterAnonymousProbe -Url $Url } }
        if (-not $Converge) { $Converge = { param($a) Invoke-SIBuiltInAuthConverge @a } }
        $magic = Read-SIBuiltInAuthMagicLinks -Store $Store
        $args1 = @{ Arm = $Arm; Graph = $Graph; Mode = $mode; AppId = $appId; MagicLinksOn = [bool]$magic }
        if ($Probe) { $args1['Probe'] = $Probe }
        $r = & $Converge $args1
        foreach ($l in @($r.Lines)) { if ("$l".Trim()) { Write-UpdLog $(if ($r.Ok) { "$l" } else { 'WARNING: ' + "$l" }) } }
        if ((-not $r.Ok) -and ($r.State -in @('failed', 'rolled-back')) -and (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue)) { Add-SIUpdaterFailureIf 'post-roll' ((@($r.Lines) | Select-Object -Last 1) -join '') }
        # SECURE-WEB-1: ONLY after a switch that read back (apply: applied / in-place), the web app's sign-in keys move to the
        # token-store container (Invoke-SIBuiltInAuthKeyRingMove). No right is taken away.
        $tcu = if ($r -and $r.PSObject.Properties['TokenContainerUri']) { "$($r.TokenContainerUri)".Trim() } else { '' }
        if ($mode -eq 'apply' -and $r.Ok -and $r.State -in @('applied', 'in-place') -and $tcu) {
            if (-not $KeyRingMove) { $KeyRingMove = { param($a) Invoke-SIBuiltInAuthKeyRingMove @a } }
            $args2 = @{ Arm = $Arm; AppId = $appId; ContainerUri = $tcu }
            if ($r.PSObject.Properties['WebIdentityName'] -and "$($r.WebIdentityName)".Trim()) { $args2['IdentityName'] = "$($r.WebIdentityName)".Trim() }
            if ($Probe) { $args2['Probe'] = $Probe }
            $k = & $KeyRingMove $args2
            foreach ($l in @($k.Lines)) { if ("$l".Trim()) { Write-UpdLog $(if ($k.Ok -or "$l" -like 'WARNING:*') { "$l" } else { 'WARNING: ' + "$l" }) } }
            # #1266: a PATCH that still answered 409 (the app busy) after the step's own retries changed nothing: reported as transient (arm-409), the next update tries again
            if ($k -and -not $k.Ok -and (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue)) {
                $kt = if ($k.PSObject.Properties['Transient']) { "$($k.Transient)".Trim() } else { '' }
                Add-SIUpdaterFailureIf 'post-roll' ((@($k.Lines) | Select-Object -Last 1) -join '') '' $kt
            }
            $r | Add-Member -NotePropertyName KeyRing -NotePropertyValue $k -Force
        }
        # SECURE-WEB-1 "no leftovers" (Invardia never touches an install's SQL): ONLY after a switch that read back, the
        # earlier sign-in front's database tables go -- the database setup job drops them (Invoke-SIUpdaterSigninSchemaDrop,
        # which reads the web app back switched itself first). SecurityInsight removes the tables itself: whatever is left is
        # ONE information line (the next update tries again) -- never a warning, never a support step, never a failure
        # (live 2026-11-23: an early 'Failed' execution status became a warning and an arm-403 support step at four installs).
        if ($mode -eq 'apply' -and $r.Ok -and $r.State -in @('applied', 'in-place')) {
            if (-not $SigninDrop -and (Get-Command -Name Invoke-SIUpdaterSigninSchemaDrop -ErrorAction SilentlyContinue)) { $SigninDrop = { param($a) Invoke-SIUpdaterSigninSchemaDrop @a } }
            if ($SigninDrop) {
                $sd = & $SigninDrop @{ SIRoot = $(if ("$SIRoot".Trim()) { "$SIRoot" } else { "$siAutoRoot" }); Store = $Store; Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; WebAppId = $appId }
                if ($sd -and "$($sd.Line)".Trim()) { Write-UpdLog "$($sd.Line)" }
                $r | Add-Member -NotePropertyName SigninDrop -NotePropertyValue $sd -Force
            }
        }
        # #1260 (Invardia works on control planes only): the earlier sign-in front's DATA-PLANE leftovers -- the signin-front
        # images in the install's own registry and the Key Vault keys signin-front-dp / SI-Web-KeyRing -- deleted by
        # SecurityInsight's own code (setup/_shared/SI-BuiltInAuthStandard.ps1 Invoke-SIBuiltInAuthFrontDataClean), which
        # reads the web app back itself first: switched, the built-in sign-in on, the latest ready revision running, nothing
        # running the front; the keys only once the web app runs on its own key store and id-si-web holds no role on them.
        # plan = says what would go. Before the standard's check, so its leftover lines say what is left after this.
        # A refusal is a warning and a support step, never a failure.
        $fdGo = ($mode -eq 'plan') -or ($mode -eq 'apply' -and $r.Ok -and $r.State -in @('applied', 'in-place'))
        if ($fdGo) {
            if (-not $FrontDataClean -and (Get-Command -Name Invoke-SIBuiltInAuthFrontDataClean -ErrorAction SilentlyContinue)) { $FrontDataClean = { param($a) Invoke-SIBuiltInAuthFrontDataClean @a } }
            if ($FrontDataClean) {
                try {
                    $envGet = { param($n) if ($Env.ContainsKey($n)) { "$($Env[$n])".Trim() } else { "$([Environment]::GetEnvironmentVariable($n))".Trim() } }
                    $fa = @{ Arm = $Arm; Mode = $mode; WebAppId = $appId }
                    # the registry: ONLY the install's own (SI_UPDATER_ACR) while it is in the install's resource group -- the
                    # updater's registry seam (SI-UpdaterImagePrune.ps1 New-SIUpdaterRegistrySeam), as the image clean-up
                    if ($PSBoundParameters.ContainsKey('FrontRegistry')) { if ($FrontRegistry) { $fa['Registry'] = $FrontRegistry } }
                    else {
                        $acrN = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acr })   # DATA-SI3-043
                        if (-not $acrN) { $fa['RegistryNote'] = 'the install record names no registry (acr)' }
                        else {
                            try {
                                $acrO = Get-SIUpdaterRegistry -AcrName $acrN -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
                                if ("$($acrO.resourceGroup)".Trim() -ine "$ResourceGroup".Trim()) { $fa['RegistryNote'] = ('the registry {0} is not in this install''s own resource group, so it may hold images of others -- nothing is deleted there' -f $acrN) }
                                else { $fa['Registry'] = New-SIUpdaterRegistrySeam -LoginServer ([string]$acrO.loginServer) -Rest (Get-SIUpdaterRest); $fa['LoginServer'] = [string]$acrO.loginServer }
                            } catch { $fa['RegistryNote'] = ('the registry {0} could not be read ({1})' -f $acrN, $_.Exception.Message) }
                        }
                    }
                    # the Key Vault: the install's own (SI_UPDATER_KEY_VAULT), its data plane through the run's REST seam
                    $fkv = if ($PSBoundParameters.ContainsKey('FrontVaultName')) { "$FrontVaultName".Trim() } else { & $envGet 'SI_UPDATER_KEY_VAULT' }
                    if ($fkv) {
                        $fa['VaultName'] = $fkv
                        $fa['KeyVault'] = if ($FrontKeyVault) { $FrontKeyVault } else { { param($m, $u, $b) Invoke-SIHandoverKv -Rest (Get-SIUpdaterRest) -Method $m -Uri $u -Body $b } }
                        $fa['VaultId'] = if ($PSBoundParameters.ContainsKey('VaultId')) { "$VaultId" } else { try { [string](Get-SIUpdaterVaultId -VaultName $fkv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) } catch { '' } }
                    }
                    $fd = & $FrontDataClean $fa
                    if ($fd) {
                        foreach ($l in @($fd.Lines)) { if ("$l".Trim()) { Write-UpdLog "$l" } }
                        foreach ($l in @($fd.Warnings)) { if ("$l".Trim()) { Write-UpdLog ('WARNING: ' + "$l") } }
                        foreach ($s in @($fd.Support)) {
                            if ("$s".Trim() -and (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue)) { Add-SIUpdaterCustomerAction -Step 'post-roll' -Text ('Support-app step: ' + "$s") -Class 'arm-403' }
                        }
                        if ($r) { $r | Add-Member -NotePropertyName FrontData -NotePropertyValue $fd -Force }
                    }
                } catch { try { Write-UpdLog ('WARNING: built-in sign-in: the earlier sign-in''s stored images and keys could not be checked ({0}) -- nothing was deleted, the update goes on' -f $_.Exception.Message) } catch { } }
            }
        }
        # then (SI-BuiltInAuthStandard.ps1): the MCP app behind Microsoft's authentication -- apply only after the web app reads
        # back switched -- the sign-in front's leftovers, and the standard's summary. A leftover is a warning, never a failure.
        if (-not $Standard -and (Get-Command -Name Invoke-SIBuiltInAuthStandardStep -ErrorAction SilentlyContinue)) { $Standard = { param($a) Invoke-SIBuiltInAuthStandardStep @a } }
        if ($Standard -and $mode -in 'plan', 'apply') {
            try {
                $mcpName = Get-SIUpdaterInstallName -Role mcp -Env $Env
                $sa = @{ Arm = $Arm; Graph = $Graph; Mode = $mode; WebAppId = $appId; WebResult = $r
                         McpAppId = (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/containerApps/' + $mcpName))
                         RoleScope = ('/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup) }
                if ($Probe) { $sa['Probe'] = $Probe }
                if (-not $ListImages -and (Get-Command -Name Get-SIBuiltInAuthFrontImageTags -ErrorAction SilentlyContinue)) { $ListImages = { param([string]$LoginServer, [string]$Repo) Get-SIBuiltInAuthFrontImageTags -Rest (Get-SIUpdaterRest) -LoginServer $LoginServer -Repo $Repo } }
                if ($ListImages) { $sa['ListImages'] = $ListImages }
                $s = & $Standard $sa
                if ($s) {
                    foreach ($l in @($s.Lines)) { if ("$l".Trim()) { Write-UpdLog "$l" } }
                    foreach ($l in @($s.Warnings)) { if ("$l".Trim()) { Write-UpdLog ('WARNING: ' + "$l") } }
                    if ($mode -eq 'apply' -and (-not $s.Ok) -and ([string]$s.McpState -in @('failed', 'rolled-back')) -and (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue)) {
                        Add-SIUpdaterFailureIf 'post-roll' ((@($s.Warnings) | Where-Object { "$_" -notmatch '^(leftover: |built-in sign-in standard: )' } | Select-Object -Last 1) -join '')
                    }
                }
            } catch { try { Write-UpdLog ('WARNING: built-in sign-in: the MCP app and the leftovers could not be checked ({0}) -- the update goes on' -f $_.Exception.Message) } catch { } }
        }
        $r
    } catch { try { Write-UpdLog ('WARNING: built-in sign-in: could not be checked ({0}) -- the update goes on' -f $_.Exception.Message) } catch { }; $null }
}

function Read-SIUpdaterPriorHealth {
    <#
        #1266 / framework TRANSIENT-RETRY-1: is the web app healthy on what it runs -- READ BACK, never assumed: the app (its
        latestRevisionName / latestReadyRevisionName) and that revision (its healthState) over ARM, judged by
        Test-SIUpdaterPriorHealthy. $true / $false when read; $null when anything could not be read (priorHealthy is then left
        out). -Arm { param($Path) } -> the ARM object or $null: the test seam. NEVER throws.
    #>
    param([hashtable]$Env = @{}, [scriptblock]$Arm)
    try {
        if (-not (Get-Command -Name Test-SIUpdaterPriorHealthy -ErrorAction SilentlyContinue)) { return $null }
        $get = { param($k) $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; if ([string]::IsNullOrWhiteSpace($v)) { '' } else { "$v".Trim() } }
        $sub = & $get 'SI_UPDATER_SUBSCRIPTION_ID'; $rg = & $get 'SI_UPDATER_RESOURCE_GROUP'
        if (-not $sub -or -not $rg) { return $null }
        if (-not $Arm) { $Arm = { param([string]$Path) Invoke-SIUpdaterArm -Method GET -Path $Path -AllowNotFound } }
        $appPath = Get-SIUpdaterRgPath -SubscriptionId $sub -ResourceGroup $rg -Provider ('Microsoft.App/containerApps/' + (Get-SIUpdaterInstallName -Role web -Env $Env))
        $app = & $Arm $appPath
        $rn = if ($app -and $app.PSObject.Properties['properties'] -and $app.properties -and $app.properties.PSObject.Properties['latestRevisionName']) { "$($app.properties.latestRevisionName)".Trim() } else { '' }
        $rev = if ($rn) { & $Arm ('{0}/revisions/{1}' -f $appPath, $rn) } else { $null }
        Test-SIUpdaterPriorHealthy -App $app -Revision $rev
    } catch { $null }
}

function Get-SIUpdaterReportMemory {
    <#
        #1735: where the updater keeps what it said about itself -- @{ Read; Write; CausesOnly }: cfg.InstallState 'UpdaterReport'.
        Without the database the 15-minute check keeps only its causes, in the tag si-updater-report on the updater job (the same
        tag write, with the same right, as the wait mark si-update-waits). $null = nothing is kept. Never throws.
        -Store / -Arm / -SetTags are the test seams.
    #>
    param($Store, [AllowEmptyString()][string]$Mode = '', [hashtable]$Env = @{}, [scriptblock]$Arm, [scriptblock]$SetTags)
    $row = $script:SIUpdaterReportMemory
    if (-not $row) { return $null }
    if ($Store) {
        # (a plain block: a closure runs in its own scope and cannot see the functions of this script)
        $put = { param($St, $Name, $Value) Save-SIUpdaterInstallStateValue -Store $St -Name $Name -Value $Value }
        return @{ CausesOnly = $false
                  Read  = { $x = @(& $Store.Invoke "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'UpdaterReport' AND UpdatedBy = N'caj-si-updater';" ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $_ })[0]; if ($x) { [string]$x.Value } else { '' } }.GetNewClosure()
                  Write = { param($Value) & $put $Store $row.Row $Value }.GetNewClosure() }
    }
    if ($Mode -ine 'image-check' -or (-not $Arm -and (Get-Module -Name Pester))) { return $null }
    $get = { param($k) $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; "$v".Trim() }
    $path = Get-SIUpdaterRgPath -SubscriptionId (& $get 'SI_UPDATER_SUBSCRIPTION_ID') -ResourceGroup (& $get 'SI_UPDATER_RESOURCE_GROUP') -Provider ('Microsoft.App/jobs/' + (Get-SIUpdaterInstallName -Role updater -Env $Env))
    if (-not $Arm) { $Arm = { param($Path) Invoke-SIUpdaterArm -Path $Path -AllowNotFound } }
    if (-not $SetTags) { $SetTags = { param($Id, $Tags) Update-SIUpdaterTags -ResourceId $Id -Tags $Tags } }
    @{ CausesOnly = $true
       Read  = { $j = & $Arm $path; if ($j -and $j.PSObject.Properties['tags'] -and $j.tags -and $j.tags.PSObject.Properties[$row.Tag]) { [string]$j.tags.($row.Tag) } else { '' } }.GetNewClosure()
       Write = { param($Value) & $SetTags $path @{ $row.Tag = "$Value" } }.GetNewClosure() }
}

function Invoke-SIUpdaterFailureReport {
    <#
        #1735: the ONE report of this run, and the ok report of an update that ended well (Send-SIUpdaterFailureReports).
        #427: at the end of the run, every failure it recorded (and a non-zero exit with none recorded) goes to Invardia's
        uplink: the telemetry switch (the Settings page only -- DATA-SI3-B011), identified with the install
        key from the Key Vault when there is one, anonymous otherwise. Never throws, never changes the exit code.
        -ReadKey { } -> the install key ('' = none) -- the test seam; default: the Key Vault secret over REST (only when a
        failure is to be reported).
    #>
    param([int]$ExitCode, $StartedAt, [hashtable]$Env = @{}, [scriptblock]$ReadKey, [scriptblock]$Send,
          # #1266: { } -> $true / $false / $null, the web app read back for a transient failure's priorHealthy (default:
          # Read-SIUpdaterPriorHealth over ARM; never in a test session) -- the test seam
          [scriptblock]$PriorHealth,
          # #1735: @{ Read; Write } -- the test seam of Get-SIUpdaterReportMemory
          [System.Collections.IDictionary]$Memory)
    try {
        if (-not (Get-Command -Name Send-SIUpdaterFailureReports -ErrorAction SilentlyContinue)) { return @() }
        $clean = (-not @(Get-SIUpdaterFailures).Count -and $ExitCode -eq 0)
        if ($clean -and -not $global:SI_UpdaterCompleted) { return @() }
        $get = { param($k) $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; if ([string]::IsNullOrWhiteSpace($v)) { '' } else { "$v".Trim() } }
        $settings = $null
        # (the settings this run read once, at its start -- else read now)
        if ($global:SI_UpdaterSettings -and $global:SI_UpdaterSettings.PSObject.Properties['Ok'] -and $global:SI_UpdaterSettings.Ok) { $settings = $global:SI_UpdaterSettings }
        elseif ($script:SIUpdaterProStore -and (Get-Command -Name Read-SIProSolutionSettings -ErrorAction SilentlyContinue)) { try { $settings = Read-SIProSolutionSettings -Store $script:SIUpdaterProStore } catch { $settings = $null } }
        $mode = & $get 'SI_UPDATER_MODE'
        if (-not $Memory) { try { $Memory = Get-SIUpdaterReportMemory -Store $script:SIUpdaterProStore -Mode $mode -Env $Env } catch { $Memory = $null } }
        # nothing installed, nothing recorded, and nothing said earlier that is still open: no report, and nothing more is read
        if ($clean -and -not "$global:SI_UpdaterApplied".Trim() -and $mode -notin 'post-roll', 'second-pass') {
            $keptNow = ''; if ($Memory) { try { $keptNow = [string](& $Memory.Read) } catch { $keptNow = '' } }
            $m0 = ConvertFrom-SIUpdaterReportMemory $keptNow
            if (-not $m0.Failed -and -not $m0.Steps.Count) { return @() }
        }
        # DATA-SI3-B011: the Settings switch only (never the job's SI_TELEMETRY_ENABLED)
        $on = Test-SIUpdaterTelemetryOn -Settings $settings
        # B-M2 / F2 (owner, relayed by Invardia: "consent comes first"): the queue start's codes (si-upd-0811 / 0812 / 0816) reach
        # Invardia on THIS path -- the updater's own run report, independent of the engine (the heartbeat's copy also reports
        # them). The customer's opt-out on the Settings page wins: then they are not sent here.
        $onlyCodes = @()
        $key = ''; $iid = ''
        if ($on) {
            if ($ReadKey) { try { $key = [string](& $ReadKey) } catch { $key = '' } }
            elseif ((& $get 'SI_UPDATER_KEY_VAULT') -and -not (Get-Module -Name Pester)) {
                try { $key = ([string](Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-Invardia-InstallKey')).Trim() } catch { $key = '' }
                # Invardia S16: the install's LASTING id (SI-InstallId, read only) on the identified run reports; none = no field
                if ($key) { try { $iid = ([string](Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-InstallId')).Trim() } catch { $iid = '' } }
            }
        }
        $a = @{ ExitCode = $ExitCode; On = $on; InstallKey = $key; InstallId = $iid; TenantId = (& $get 'SI_UPDATER_TENANT_ID'); StartedAt = $StartedAt; Mode = $mode; Memory = $Memory; Log = { param($m) Write-UpdLog $m } }
        if ($Send) { $a.Send = $Send }
        if ($onlyCodes.Count -and (Get-Command -Name Send-SIUpdaterFailureReports).Parameters.ContainsKey('OnlyCodes')) { $a.OnlyCodes = $onlyCodes }
        # (the job's own variables: this report is made at the end of the run, called without -Env)
        if (-not $PriorHealth -and -not (Get-Module -Name Pester)) { $PriorHealth = { Read-SIUpdaterPriorHealth } }
        if ($PriorHealth -and (Get-Command -Name Send-SIUpdaterFailureReports).Parameters.ContainsKey('PriorHealth')) { $a.PriorHealth = $PriorHealth }
        Send-SIUpdaterFailureReports @a
    } catch { @() }
}

function Complete-SIUpdaterSecretDates {
    <# The last step of an update run: the end dates of the secrets (SI-UpdaterSecretExpiry.ps1), after everything this run stored. Only
       when the run came past its secret hand-over (a check, a wake or a run that ended before it sets none). Never throws. #>
    param([AllowEmptyString()][string]$SIRoot)
    try {
        $w = $global:SI_UpdaterSecretDates; $global:SI_UpdaterSecretDates = $null
        if (-not $w -or -not (Get-Command -Name Invoke-SIUpdaterSecretDates -ErrorAction SilentlyContinue)) { return }
        $null = Invoke-SIUpdaterSecretDates -Rest (Get-SIUpdaterRest) -KeyVault $w.KeyVault -Store $script:SIUpdaterProStore -Settings $global:SI_UpdaterSettings `
                    -SubscriptionId $w.SubscriptionId -ResourceGroup $w.ResourceGroup -SIRoot $SIRoot -Log { param($m) Write-UpdLog $m }
    } catch { Write-UpdLog ('WARNING: secret end dates: {0}' -f $_.Exception.Message) }
}

if (-not $DefineOnly) {
    # d9d532f5: caj-si-updater-wake (SI_UPDATER_MODE = wake) is the RECEIVER -- it signs in, answers its queues and ends;
    # nothing of the update (no watch, no build pool, no track, no failure report) runs in it; the same one exit below
    $updWake = ("$([Environment]::GetEnvironmentVariable('SI_UPDATER_MODE'))".Trim() -ieq 'wake')
    $rc = 1
    $updStarted = [datetime]::UtcNow
    $global:SI_UpdaterRunStartedUtc = $updStarted   # #506: the 'check' stage of a tracked run starts here
    # #911 (e): the watch for a long silent step, for the whole run
    if (-not $updWake -and (Get-Command -Name Start-SIUpdateWatch -ErrorAction SilentlyContinue)) { try { $null = Start-SIUpdateWatch -QuietMinutes 20 } catch { } }
    # framework rule 11g: ONE build-pool session for the whole run -- every image of the update (the queued web app / MCP /
    # updater builds, the engine build of the release, the self-roll) scales the pool up lazily before its first build, and
    # the pool goes back to 0 agents in the finally, read back; a run that builds nothing never touches it.
    # (The outer try: the end of the output reaches the log on EVERY way out -- a success, a failure, a throw in the steps
    # after the run -- through Complete-SIUpdaterOutput in its finally, right before the exit.)
    try {
        if ($updWake) {
            $rc = 2
            try { $rc = Invoke-SIUpdaterWakeEntry } catch { Write-Host ('[WARN] updater wake: {0}' -f $_.Exception.Message) }
        } else {
        $siPoolOwn = [bool](Get-Command -Name Open-SIBuildPoolSession -ErrorAction SilentlyContinue)
        if ($siPoolOwn) { $null = Open-SIBuildPoolSession }
        try { $rc = Invoke-SIUpdater } catch {
            Write-UpdLog ("FAILED: {0}" -f $_.Exception.Message)
            Add-SIUpdaterFailureIf $(if ("$global:SI_UpdaterStep".Trim()) { "$global:SI_UpdaterStep" } else { 'updater' }) $_.Exception.Message
        } finally {
            if ($siPoolOwn) { try { $null = Close-SIUpdaterBuildPool } catch { } }
        }
        # #506: the tracked run's last stage (done / failed / rolled back / waiting); never changes the exit code
        try { if (Get-Command -Name Stop-SIUpdateTrack -ErrorAction SilentlyContinue) { $null = Stop-SIUpdateTrack -ExitCode $rc } } catch { }
        Complete-SIUpdaterSecretDates -SIRoot "$siAutoRoot"
        if (Get-Command -Name Stop-SIUpdateWatch -ErrorAction SilentlyContinue) { Stop-SIUpdateWatch }
        $null = Invoke-SIUpdaterFailureReport -ExitCode $rc -StartedAt $updStarted
        # the update's own sign of life ends with it (a later update or the pipeline never waits 15 minutes for a finished one)
        if (Get-Command -Name Unregister-SIUpdaterExecutionBeat -ErrorAction SilentlyContinue) { Unregister-SIUpdaterExecutionBeat }
        # (Write-Host, not Write-UpdLog: the run's lock and its watch are already let go -- this line must not touch them)
        if (-not $global:SI_ImageCheckIdle) { Write-Host ("[{0:u}] the update run has ended" -f [datetime]::UtcNow) }
        }
    } finally {
        Complete-SIUpdaterOutput
    }
    exit $rc
}
