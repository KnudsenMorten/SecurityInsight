#Requires -Version 5.1
<#
    SecurityInsight -- SENDING the telemetry records (#226): one `heartbeat` a day and one `run` report per engine run,
    through the framework uplink client (engine/_shared/AitUplink.ps1, a byte-identical copy of sync/_AitUplink.ps1 --
    SecurityInsight containers and Pro installs have no sync/ folder; SIv3-Telemetry.Tests.ps1 compares the two).

    WHEN: at the run-health END moment. Send-SIRunHealthRow calls Send-SITelemetryRunEnd from its `finally` for every
    Phase 'End' record, so every engine that records its run health reports its run -- success, success-partial, error
    and settings-error alike -- whether or not the Log Analytics record itself could be saved.

    WHAT (built by SI-Telemetry.ps1, which checks every value against the agreed lists, then shaped for the wire by the
    framework's New-AitUplinkReport, which drops anything the receiver would refuse):
      heartbeat  product, edition, version, hosting, runtime identity kind, licence state -- once per UTC day; an
                 IDENTIFIED (Pro / trial) heartbeat also carries Counts = users, guests, devices (#424,
                 SI-TelemetryCounts.ps1 -- the exact definitions are there); an anonymous one carries none
      run       the stable Job id, Outcome (ok / warning / failed from ExitReason), DurationMs, FailedStep, ErrorClass
                 (SI-ErrorClass.ps1) and Counts

    TWO MODES (Resolve-AitUplinkSender):
      anonymous   Community, and a Pro install that has no install key yet: the public community code, a random install
                  id kept on this machine, NO tenant, NO host name, NO error text -- the fields are never put in the
                  record -- and counts only as buckets.
      identified  Pro / trial with the install key from the install's Key Vault (SI-Invardia-InstallKey, the same key the
                  updater uses), read as the runtime identity. The tenant and host are carried; the error text is
                  redacted and shortened (here AND by the framework client AND by the receiver).

    OFF: $global:SI_Telemetry_Enabled = $false (or the environment variable SI_TELEMETRY_ENABLED = false). Then nothing is
    built, nothing is read, no file is written and no network call is made.

    RULE: TELEMETRY NEVER FAILS OR SLOWS A RUN. One attempt per record from the run, a 5-second timeout, no retry in the run.
    The first answer that is not 'ok' stops all telemetry for the rest of the process (no retry storm), and is said ONCE as
    a warning. Nothing here throws to its caller.
    THE OUTBOX (framework 8.4, agreed with Invardia 2026-11-05; SI-UplinkOutbox.ps1): a RUN record that was not taken --
    no answer, a timeout, a 429, any answer that is not ok, or not sent at all because an earlier report of this process
    was refused -- is kept in the install's own Pro database (cfg.UplinkOutbox) with ONE cheap insert (a 5-second lock
    timeout); a failed insert is said once and the record dropped. Identified installs with the Pro database open only; an
    install without SQL does nothing new. The heartbeat job sends the kept records again later (oldest first, in rounds,
    after its own heartbeat) -- never an engine run. Heartbeats and setup reports are never kept: the next one replaces them.

    PS 5.1 and 7.
#>

if (-not (Get-Command -Name New-SITelemetryRunRecord -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-Telemetry.ps1')) }
if (-not (Get-Command -Name New-AitUplinkReport -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'AitUplink.ps1')) }
if (-not (Get-Command -Name Get-SITelemetryHeartbeatCounts -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-TelemetryCounts.ps1')) }
# DATA-SI3-034: the install's recorded edition (the Edition the reports carry), one seam
if (-not (Get-Command -Name Get-SILicenceHere -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InstallEdition.ps1')) }
# the install key goes ONLY to Invardia's own address (Test-SITelemetryEndpointHost)
if (-not (Get-Command -Name Test-SITelemetryEndpointHost -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-OutboundTrust.ps1')) }
# CR4 (#654): the guard mode on the identified heartbeat (the stricter period after a release that changed engine code)
if (-not (Get-Command -Name ConvertTo-SIGuardModeWire -ErrorAction SilentlyContinue) -and [System.IO.File]::Exists([System.IO.Path]::Combine($PSScriptRoot, 'SI-GuardStrict.ps1'))) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-GuardStrict.ps1')) }
# CR3 (#657): release control -- the wave and release mode on the identified heartbeat, the 30-minute release-mode reports
if (-not (Get-Command -Name Resolve-SIReleaseControlSwitch -ErrorAction SilentlyContinue) -and [System.IO.File]::Exists([System.IO.Path]::Combine($PSScriptRoot, 'SI-ReleaseControl.ps1'))) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-ReleaseControl.ps1')) }
# the ring every report carries (Resolve-SIReportedRing) -- the same order the web app's header uses
if (-not (Get-Command -Name Resolve-SIReportedRing -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-ReportedRing.ps1')) }
# the setup report (Kind = setup, framework §8.7): the control list, once a day with the heartbeat (identified only)
if (-not (Get-Command -Name New-SISetupReport -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-SetupUplink.ps1')) }
# #517 / framework §12.6b: the installed licence's id on identified reports, and Invardia's "superseded by" answer
if (-not (Get-Command -Name Get-SILicenceSupersededFromAnswer -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-LicenceSuperseded.ps1')) }
# framework §8.9: the install's own links (endpoints) on the identified heartbeat -- behind SI_Telemetry_SendEndpoints (default off) -- and the deep Link on a failed run report
if (-not (Get-Command -Name Get-SITelemetryInstallEndpoints -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-TelemetryEndpoints.ps1')) }
# #709 / framework 8.16 UPLINK-CAUSES: the run record's Reports[] and the heartbeat's Capabilities / CiColumns / Licences
if (-not (Get-Command -Name ConvertTo-SIUplinkReports -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-UplinkCauses.ps1')) }
# #710 / framework 8.16: Invardia's answer names the install's environment (environmentId) -- kept for the customer mail's portal link
if (-not (Get-Command -Name Get-SIInvardiaEnvironmentIdFromAnswer -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaPortalLink.ps1')) }
# Invardia S16: the install's LASTING id (SI-InstallId) as InstallId on every identified record (never the anonymous id)
if (-not (Get-Command -Name Add-SIUplinkInstallId -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaInstallId.ps1')) }
# framework 8.4: a run record that was not taken is kept in the Pro database (cfg.UplinkOutbox); the heartbeat job sends it again
if (-not (Get-Command -Name Add-SIUplinkOutboxRecord -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-UplinkOutbox.ps1')) }
# framework PRO-COMMUNITY-SAME (opt-in, owner 2026-11-11): nothing that identifies a Community install leaves it without its yes
if (-not (Get-Command -Name Test-SIInvardiaConnect -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaConnect.ps1')) }

function Initialize-SIAitUplinkScope {
    <# The framework client (AitUplink.ps1, kept as it is) holds its closed lists and the community endpoint at script scope.
       When its functions were loaded by an outer script (a container entrypoint) and are called from an engine's own script,
       those lists are empty there: the record lost its Edition and Outcome, and an anonymous report its endpoint. Read once
       into the reading scope from the same file, before the client is used. Never throws. #>
    if ($null -ne $script:AitUplinkEditions -and $null -ne $script:AitUplinkInvardiaEndpoint) { return }
    try {
        $f = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'engine', '_shared', 'AitUplink.ps1')
        if ([System.IO.File]::Exists($f)) { . $f }
    } catch { }
}

function New-SITelemetrySendState {
    <# The sender's settings. Made when this file loads -- and again by the functions below when `$script:` is the scope
       of a script started from the one that loaded this file (its own scope: the functions are visible there, this
       table is not). The root comes from this function's own file, never from the caller. #>
    $file = [string]$MyInvocation.MyCommand.ScriptBlock.File
    $dir = if ($file) { [System.IO.Path]::GetDirectoryName($file) } else { $PSScriptRoot }
    @{
    SIRoot         = (Split-Path -Parent (Split-Path -Parent $dir))
    TimeoutSec     = 5
    # #1719: the half-hourly heartbeat is the largest record, and nobody waits for it -- a slow answer is not a refusal
    HeartbeatTimeoutSec = 30
    InstallKeyName = 'SI-Invardia-InstallKey'
    # Engine name (run-health Engine / launcher folder) -> the stable Job id agreed with the receiver (#226).
    Jobs           = @{
        'privilege-tier-classifier' = 'si-ptc'
        'endpoint'                  = 'si-endpoint'
        'identity'                  = 'si-identity'
        'azure'                     = 'si-azure'
        'publicip'                  = 'si-publicip'
        'asset-trend'               = 'si-trend'
        'trend'                     = 'si-trend'
        'schema-discovery'          = 'si-schema-discovery'
        'asset-tagging'             = 'si-asset-tagging'
        'asset-correlation'         = 'si-correlation'
        'correlation'               = 'si-correlation'
        'asset-properties'          = 'si-asset-properties'
        'asset-cmdb'                = 'si-cmdb'
        'cmdb'                      = 'si-cmdb'
        'asset-cmdb-sql'            = 'si-cmdb-sql'
        'vuln-closeloop'            = 'si-vuln-closeloop'
        'datasync'                  = 'si-datasync'
        # UPLINK-FIX: the data sync records its runs as 'asset-datasync' (its job's name) -- unmapped, none of them was reported
        'asset-datasync'            = 'si-datasync'
        'updater'                   = 'si-updater'
        'web'                       = 'si-web'
        # #269: the daily job flow -- ONE run for the whole flow; FailedStep names the first step that did not succeed
        'flow'                      = 'si-flow'
        # #427: a failed step of the guided install (setup/_shared/SI-GuidedInstall.ps1) -- Send-SITelemetryFailure
        'install'                   = 'si-install'
    }
    }
}
function Get-SITelemetrySendState {
    <# The value of $script:SITelemetrySend, made on first use in the scope that reads it: a function loaded by an outer script and called from an engine's script finds it set (the lists never depend on the caller's scope). #>
    if ($null -eq $script:SITelemetrySend) { $script:SITelemetrySend = New-SITelemetrySendState }
    , $script:SITelemetrySend
}
$script:SITelemetrySend = $null; $null = Get-SITelemetrySendState

# =====================================================================================================================
#  Pure decisions
# =====================================================================================================================
function Test-SITelemetryEnabled {
    <#
        PURE. Is telemetry on? The setting SI_Telemetry_Enabled (the settings layer, from the database) when it is set, else ON
        (the owner's decision: on by default, one setting to turn it off). false / 0 / off / no turn it off. DATA-SI3-030: never
        the job's environment; -EnvValue is a caller's own value (tests), never read from the process.
    #>
    param([AllowNull()]$Value = $global:SI_Telemetry_Enabled, [AllowNull()][AllowEmptyString()][string]$EnvValue = '')
    # #918: a test entry point's CHILD process (SI_TEST_GATE=1 outside a Pester session) never sends. Inside a Pester session the
    # gate is the test's own: its suites test the sender with their own stub (a value passed with -EnvValue always counts).
    if (-not $PSBoundParameters.ContainsKey('EnvValue') -and "$env:SI_TEST_GATE" -eq '1' -and -not (Get-Module -Name Pester)) { return $false }
    foreach ($v in @($Value, $EnvValue)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { return $v }
        $s = ([string]$v).Trim().Trim('$').ToLowerInvariant()
        if (-not $s) { continue }
        return -not ($s -in @('false', '0', 'off', 'no', 'disabled'))
    }
    return $true
}

function Resolve-SITelemetryJob {
    <# PURE. The stable Job id of an engine run, or $null (nothing is sent for an engine without one). Risk Analysis is
       two jobs: the Summary template is si-ra-summary, every other template si-ra-detailed. #>
    param([AllowEmptyString()][AllowNull()][string]$Engine, [AllowEmptyString()][AllowNull()][string]$ReportTemplate)
    $e = "$Engine".Trim().ToLowerInvariant()
    if (-not $e) { return $null }
    if ($e -eq 'risk-analysis') {
        if ("$ReportTemplate" -match '(?i)summary') { return 'si-ra-summary' }
        return 'si-ra-detailed'
    }
    if ((Get-SITelemetrySendState).Jobs.ContainsKey($e)) { return (Get-SITelemetrySendState).Jobs[$e] }
    return $null
}

function ConvertTo-SITelemetryExitReason {
    <# PURE. Run health's ExitReason as one of the four the telemetry maps. The tier classifier writes 'failure' for
       'error'; an empty or unknown value is $null (not reported rather than guessed). #>
    param([AllowEmptyString()][AllowNull()][string]$ExitReason)
    $x = "$ExitReason".Trim().ToLowerInvariant()
    if ($x -in @('success', 'success-partial', 'throttled', 'error', 'settings-error')) { return $x }   # throttled: #532
    if ($x -in @('failure', 'failed')) { return 'error' }
    if ($x -eq 'dry-run') { return 'success' }   # #276: a dry run that went well (a failed dry run keeps its own reason)
    return $null
}

function Get-SITelemetryHosting {
    <# PURE (reads env only). container | arc | vm: Container Apps sets CONTAINER_APP_* and IDENTITY_ENDPOINT +
       IDENTITY_HEADER; the Arc agent sets IDENTITY_ENDPOINT + IMDS_ENDPOINT; anything else is a VM. #>
    param([scriptblock]$GetEnv)
    if (-not $GetEnv) { $GetEnv = { param($n) [Environment]::GetEnvironmentVariable($n) } }
    $ep = [string](& $GetEnv 'IDENTITY_ENDPOINT'); $hd = [string](& $GetEnv 'IDENTITY_HEADER'); $imds = [string](& $GetEnv 'IMDS_ENDPOINT')
    if ([string](& $GetEnv 'CONTAINER_APP_JOB_NAME') -or [string](& $GetEnv 'CONTAINER_APP_NAME') -or ($ep -and $hd)) { return 'container' }
    if ($ep -and $imds) { return 'arc' }
    return 'vm'
}

function Get-SITelemetryRuntimeIdentity {
    <# PURE over -Vars (default: the run's globals). The KIND of identity the engines sign in as -- never which one:
       mi-<hosting> | spn-certificate | spn-secret. An SPN with a certificate thumbprint is spn-certificate; one with only
       a secret is spn-secret; nothing known is spn-certificate (the internal sign-in, certificate only). #>
    param([Parameter(Mandatory)][string]$Hosting, [System.Collections.IDictionary]$Vars)
    if (-not $Vars) {
        $Vars = @{ UseMi = $global:SI_UseManagedIdentity; PreferUami = $global:SI_PreferUami; UamiClientId = $global:SI_UAMI_ClientId
                   Thumbprint = @($global:SI_SPN_CertThumbprint, $global:SpnCertificateThumbprint) -join ''
                   Secret = @($global:SI_SPN_Secret, $global:SpnClientSecret) -join '' }
    }
    if ([bool]$Vars.UseMi -or ([bool]$Vars.PreferUami -and "$($Vars.UamiClientId)".Trim())) { return ('mi-' + $Hosting) }
    if ("$($Vars.Thumbprint)".Trim()) { return 'spn-certificate' }
    if ("$($Vars.Secret)".Trim()) { return 'spn-secret' }
    return 'spn-certificate'
}

function Get-SITelemetryLicenceInfo {
    <# PURE. A licence status (Get-SILicense) as Edition (community | pro | trial) + LicenceState (valid | grace |
       expired | none). Only a valid or grace licence makes the edition pro (trial when its sku says so). #>
    param([AllowNull()]$License)
    $st = if ($License) { "$($License.Status)" } else { '' }
    $state = switch ($st) { 'Valid' { 'valid' } 'Grace' { 'grace' } 'Expired' { 'expired' } default { 'none' } }
    $edition = 'community'
    # #510 (framework §12.6a): the sku names the edition -- a Community sku is community even while it verifies
    if ($state -in @('valid', 'grace')) {
        $sku = "$($License.Sku)".Trim()
        if ($sku -match '(?i)trial') { $edition = 'trial' }
        elseif ($sku -match '(?i)^(pro|trial)([^a-z]|$)|(^|[^a-z])msp([^a-z]|$)') { $edition = 'pro' }
    }
    [pscustomobject]@{ Edition = $edition; LicenceState = $state }
}

function Get-SITelemetryNoProText {
    <# PURE. Why an install that does not count as Pro reports without its install key, in one sentence that is true for the
       licence it has. The record decides the edition; the updater changes it (Invoke-SIUpdaterEditionFromLicence): a Valid Pro
       licence that names this tenant. #>
    param([AllowNull()]$License, [AllowNull()][AllowEmptyString()][string]$TenantId)
    if ($null -eq $License) { return 'no SecurityInsight Pro licence could be read in this run, and this install is not recorded as Pro' }
    $st = "$($License.Status)".Trim(); $why = "$($License.Reason)".Trim()
    if ((Get-SITelemetryLicenceInfo -License $License).Edition -eq 'community') {
        return ('no SecurityInsight Pro licence is in force (licence: {0}{1})' -f $(if ($st) { $st } else { 'unknown' }), $(if ($why) { ' -- ' + $why } else { '' }))
    }
    $head = 'this installation is recorded as Community although a valid SecurityInsight Pro licence is installed'
    if ($st -ne 'Valid') { return ('this installation is recorded as Community, and its SecurityInsight Pro licence is no longer valid (licence: {0}{1}) -- it is recorded as Pro once a valid licence is installed' -f $st, $(if ($why) { ' -- ' + $why } else { '' })) }
    $ids = @(@($License.TenantIds) | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    $tid = "$TenantId".Trim().ToLowerInvariant()
    if ($ids -contains $tid) { return ($head + ' -- the next update records it as Pro') }
    # the tenant is not known in this run: said as a condition, never as a fact
    if ($ids.Count -and $tid -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { return ($head + ' -- the next update records it as Pro when the licence names this tenant') }
    'this installation is recorded as Community, and the SecurityInsight Pro licence installed does not name this tenant'
}

function Get-SITelemetryCounts {
    <# PURE. The run's count under the name the receiver knows: identities for the identity engine, findings for Risk
       Analysis, assets otherwise. A negative count means "not counted" and is not sent. #>
    param([Parameter(Mandatory)][string]$Job, [long]$Count = -1)
    if ($Count -lt 0) { return @{} }
    $name = switch -Regex ($Job) { '^si-identity$' { 'identities' } '^si-ra-' { 'findings' } default { 'assets' } }
    @{ $name = $Count }
}

function Get-SITelemetryFailedStep {
    <# PURE. Which stage a run that did not end ok stopped in: the run context's FailedStep when the engine recorded it,
       'settings' for a settings error, 'ra-query' for a partial Risk Analysis run, else nothing. #>
    param([AllowNull()]$RunContext, [AllowEmptyString()][string]$ExitReason, [string]$Job)
    if ($ExitReason -eq 'success') { return $null }
    if ($ExitReason -eq 'settings-error') { return 'settings' }
    if ($RunContext -and $RunContext.PSObject.Properties['FailedStep'] -and "$($RunContext.FailedStep)".Trim()) {
        $s = ("$($RunContext.FailedStep)".Trim().ToLowerInvariant() -replace '[^a-z0-9\-]', '-') -replace '^[^a-z]+', ''
        if ($s.Length -gt 32) { $s = $s.Substring(0, 32) }
        if ($s -match '^[a-z][a-z0-9\-]{0,31}$') { return $s }
    }
    if ($ExitReason -eq 'success-partial' -and $Job -like 'si-ra-*') { return 'ra-query' }
    return $null
}

function Get-SITelemetryStepsOk {
    <#
        PURE. The steps a run report lists as finished well (StepsOk): Invardia resolves a step's ticket when a later report of
        the same job is ok and lists that step. -RunContext.StepsOk: the steps the engine finished (its stages, the pipeline's
        steps that succeeded, the data sync's parts that did not fail ...), in their order. -FailedStep: the report's own.
          ok        every listed step, and 'run' (the run as a whole -- the step a failure without a recorded step is reported under);
          warning   the listed steps BEFORE the failed one when it is in the list, else every listed step; never 'run';
          failed    none.
        Ids in the FailedStep shape (lower-case letters, digits, dashes, at most 32), each once, at most 50.
    #>
    param([AllowNull()]$RunContext, [AllowEmptyString()][string]$ExitReason, [AllowEmptyString()][string]$FailedStep = '')
    $out = New-Object System.Collections.Generic.List[string]
    $outcome = try { Get-SITelemetryOutcome -ExitReason $ExitReason } catch { 'failed' }
    if ($outcome -eq 'failed') { return }
    $norm = { param($v) $s = ("$v".Trim().ToLowerInvariant() -replace '[^a-z0-9\-]', '-') -replace '^[^a-z]+', ''; if ($s.Length -gt 32) { $s = $s.Substring(0, 32) }; if ($s -cmatch '^[a-z][a-z0-9\-]{0,31}$') { $s } else { '' } }
    $list = New-Object System.Collections.Generic.List[string]
    if ($RunContext -and $RunContext.PSObject.Properties['StepsOk']) { foreach ($x in @($RunContext.StepsOk)) { $n = & $norm $x; if ($n -and -not $list.Contains($n)) { $list.Add($n) } } }
    $failed = & $norm $FailedStep
    if ($outcome -eq 'warning') {
        $cut = if ($failed) { $list.IndexOf($failed) } else { -1 }
        $take = if ($cut -ge 0) { $cut } else { $list.Count }
        for ($i = 0; $i -lt $take; $i++) { if ($list[$i] -ne $failed -and $list[$i] -ne 'run') { $out.Add($list[$i]) } }
    } else {
        foreach ($x in $list) { $out.Add($x) }
        if (-not $out.Contains('run')) { $out.Add('run') }
    }
    [string[]]@($out | Select-Object -First 50)
}

function Get-SITelemetryIncompleteReports {
    <#
        PURE. #641: the reports of a Risk Analysis run that are not complete, from its run context (ReportsExpected,
        ReportsStored, ReportsIncomplete -- numbers; ReportsIncompleteLink -- the web app page that lists them).
        $null when the run has none (or is not a Risk Analysis run that counted them).
    #>
    param([AllowNull()]$RunContext)
    if ($null -eq $RunContext -or -not $RunContext.PSObject.Properties['ReportsIncomplete']) { return $null }
    $n = 0L; if (-not [long]::TryParse([string]$RunContext.ReportsIncomplete, [ref]$n) -or $n -le 0) { return $null }
    $num = { param($v) $x = 0L; if ([long]::TryParse([string]$v, [ref]$x) -and $x -ge 0) { $x } else { 0L } }
    $link = ''
    if ($RunContext.PSObject.Properties['ReportsIncompleteLink']) { $link = "$($RunContext.ReportsIncompleteLink)".Trim(); if ($link.Length -gt 400) { $link = '' } }
    [pscustomobject]@{ Expected = (& $num $RunContext.ReportsExpected); Stored = (& $num $RunContext.ReportsStored); Incomplete = $n; Link = $link }
}

function Test-SITelemetryHeartbeatDue {
    <# PURE. A heartbeat is due once per UTC day: when none was sent yet, or the last one was on an earlier UTC date. #>
    param([AllowEmptyString()][AllowNull()][string]$LastSentDate, [Parameter(Mandatory)][datetime]$NowUtc)
    $today = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    return ("$LastSentDate".Trim() -ne $today)
}

function ConvertTo-SITelemetryWire {
    <#
        PURE. A record from SI-Telemetry.ps1 (heartbeat or run, already checked) as the framework's Schema 2 wire record
        (New-AitUplinkReport). -Counts are the RAW counts: the framework buckets them itself in anonymous mode. In
        anonymous mode the tenant, the host and the error text are not passed at all -- the SI record does not carry
        them, and the framework would drop them anyway.
    #>
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][ValidateSet('anonymous', 'identified')][string]$Mode,
          [System.Collections.IDictionary]$Counts, $Now,
          # #517 / framework §12.6b: the installed licence's id -- on an IDENTIFIED report only, and only GUID-shaped (Invardia
          # refuses the whole report for anything else)
          [AllowEmptyString()][AllowNull()][string]$LicenceId,
          # framework §8.9: the install's own links as `endpoints` -- on an IDENTIFIED heartbeat only, and only while the send
          # gate is on (SI_Telemetry_SendEndpoints, default OFF; ConvertTo-SITelemetryEndpointList: kind + url (+ label),
          # at most 12, https, no query string); never on an anonymous record
          [AllowNull()][object[]]$Endpoints,
          # the deep link of an IDENTIFIED run report that did not end ok (the web app's run-health page), https only
          [AllowEmptyString()][AllowNull()][string]$Link,
          # MAIL-3 (#653, framework §12.11a item 4): the environment's name as the web app's header shows it -- optional,
          # on an IDENTIFIED heartbeat / run report only (a name says whose install it is: never anonymous)
          [AllowEmptyString()][AllowNull()][string]$EnvironmentName,
          # CR4 (#654, framework §12.11b item 5): the install's guard mode (ConvertTo-SIGuardModeWire) -- on an IDENTIFIED
          # heartbeat only; $null (no fingerprint recorded: an older install) = left out
          [AllowNull()]$GuardMode,
          # CR3 (#657, framework 12.11e item 4): wave { name, version, ring } and releaseMode { version, sinceUtc, untilUtc,
          # everyMinutes } -- on an IDENTIFIED heartbeat only, each as @{ Known; Value } (Get-SITelemetryReleaseFields):
          # Known = the field is sent (Value $null = JSON null: no wave / not in release mode); $null = left out
          [AllowNull()]$Wave, [AllowNull()]$ReleaseMode,
          # CR3 (framework 12.11e items 3 + 5(a), 2026-10-18): components (Testing / Stable per component) and evidence (the daily
          # counts and verdicts) -- identified heartbeat only, each @{ Known; Value } like wave; $null = left out
          [AllowNull()]$Components, [AllowNull()]$Evidence,
          # #709 / framework 8.16: the run record's Reports (ConvertTo-SIUplinkReports -- already shaped, at most 20, Detail only
          # when identified) and the heartbeat's probe (Get-SICapabilityProbe: Capabilities, CiColumns; Licences identified only)
          [AllowNull()][object[]]$Reports, [AllowNull()]$Probe,
          # framework 4.1b (owner 2026-10-18): the Invardia Support app's database access, READ ONLY (SI-SupportSqlAccess.ps1,
          # Get-SISupportSqlAccess .Wire: group, dbUser, checkedUtc, healedUtc -- healedUtc always null, SI never heals) -- on an
          # IDENTIFIED heartbeat only; $null (no Support app recorded, or not read) = left out
          [AllowNull()]$SupportSqlAccess,
          # CR2: the build label (Get-SITelemetryVersion; default: read here) -- the field `build` on a heartbeat / run report when it
          # differs from Version (the release); '' = no field. A test session reads no label of its own (pass -Build)
          [AllowNull()][AllowEmptyString()][string]$Build,
          # #1266 / framework TRANSIENT-RETRY-1 (Invardia 1.0.1093): the run record's Retry object -- a failed run report only,
          # shaped by ConvertTo-SITelemetryRetryWire (the closed keys and values); $null / not transient = left out
          [AllowNull()]$Retry,
          # framework RUN-MONITOR-STALE-1 (accepted by Invardia server-first): the run's OWN end as EndedUtc (ISO 8601 UTC, Z) on
          # every run record -- the moment the run ended, never the send time (a kept record goes again with the time it was
          # built with). $null / not a time = left out (the end is not known)
          [AllowNull()]$EndedUtc)
    $a = @{ Kind = [string]$Record.Kind; Mode = $Mode; Product = [string]$Record.Product; Version = [string]$Record.Version; Ring = $Record.Ring
            Edition = [string]$Record.Edition; Hosting = [string]$Record.Hosting; RuntimeIdentity = [string]$Record.RuntimeIdentity
            LicenceState = [string]$Record.LicenceState }
    if ($Now) { $a.Now = $Now }
    if ($Record.Kind -eq 'heartbeat' -and $Mode -eq 'identified' -and $Counts -and $Counts.Count) {
        # #424: the tenant counts ride ONLY on an identified heartbeat; an anonymous one never carries them.
        $h = @{}; foreach ($k in @($Counts.Keys)) { if ((Get-SITelemetryHeartbeatCountNames) -contains [string]$k) { $h[[string]$k] = $Counts[$k] } }
        if ($h.Count) { $a.Counts = $h }
    }
    if ($Record.Kind -eq 'run') {
        $a.Job = [string]$Record.Job; $a.Outcome = [string]$Record.Outcome; $a.DurationMs = $Record.DurationMs
        $a.FailedStep = [string]$Record.FailedStep; $a.ErrorClass = [string]$Record.ErrorClass
        if ($Counts -and $Counts.Count) { $h = @{}; foreach ($k in @($Counts.Keys)) { $h[[string]$k] = $Counts[$k] }; $a.Counts = $h }
    }
    if ($Mode -eq 'anonymous') {
        $a.InstallId = [string]$Record.InstallId
    } else {
        $a.TenantId = [string]$Record.ClaimedTenantId
        $a.HostName = [string]$Record.Host
        if ($Record.PSObject.Properties['ErrorText']) { $a.ErrorText = [string]$Record.ErrorText }
    }
    Initialize-SIAitUplinkScope
    $w = New-AitUplinkReport @a
    # #719 / #1743: the framework client keeps the first 40 Counts keys by name; Invardia takes up to 60 per record (live
    # 2026-12-19) -- SI shapes the identified heartbeat's Counts itself and puts them here in place of the client's
    # (SI-TelemetryCounts.ps1: the agreed names, whole numbers >= 0, at most 60)
    if ($w -and $a.ContainsKey('Counts') -and $Record.Kind -eq 'heartbeat' -and (Get-Command -Name ConvertTo-SITelemetryCountsWire -ErrorAction SilentlyContinue)) {
        $cw = ConvertTo-SITelemetryCountsWire -Counts $a.Counts
        if ($cw) { $w | Add-Member -NotePropertyName 'Counts' -NotePropertyValue $cw -Force }
    }
    # framework §8.5 CLOSE-LOOP: a run report that did not end ok names WHO fixes it -- customer-config (the customer's
    # permission, consent, licence or setting; Invardia shows "needs customer action" and opens no fix request) or
    # product-defect. Decided from the error class only (Get-SIErrorFixKind); no class = no FixKind. Added here, beside the
    # framework client, so AitUplink.ps1 stays as it is. Anonymous reports carry it too (an enum identifies nobody).
    if ($w -and $Record.Kind -eq 'run' -and "$($w.ErrorClass)".Trim() -and "$($w.Outcome)" -ne 'ok' -and (Get-Command -Name Get-SIErrorFixKind -ErrorAction SilentlyContinue)) {
        $fk = Get-SIErrorFixKind -ErrorClass ([string]$w.ErrorClass)
        if ($fk) { $w | Add-Member -NotePropertyName 'FixKind' -NotePropertyValue $fk -Force }
    }
    # the steps the run finished well (StepsOk, the FailedStep shape, at most 50): on identified and anonymous reports alike
    # (ids identify nobody) -- Invardia resolves a step's ticket on a later ok report that lists it
    if ($w -and $Record.Kind -eq 'run' -and $Record.PSObject.Properties['StepsOk'] -and @($Record.StepsOk | Where-Object { $_ }).Count) {
        $w | Add-Member -NotePropertyName 'StepsOk' -NotePropertyValue ([string[]]@($Record.StepsOk | Where-Object { $_ } | Select-Object -First 50)) -Force
    }
    # #1664 / review B S2: the run's own stable Code (Invardia's faultCodeOf reads "a Code the record sent" first) -- a catalogue
    # code only, never text; identified and anonymous alike (a code identifies nobody)
    if ($w -and $Record.Kind -eq 'run' -and $Record.PSObject.Properties['Code'] -and "$($Record.Code)" -cmatch '^si-[a-z]{2,8}-\d{4}$') {
        $w | Add-Member -NotePropertyName 'Code' -NotePropertyValue ([string]$Record.Code) -Force
    }
    # #1266 / framework TRANSIENT-RETRY-1: a failed step that changed nothing (the install stays on the version it ran) and that
    # SI's own code tries again carries Retry -- Invardia then tickets only a real failure or the third attempt. A failed run
    # report only; identified and anonymous alike (a version and an enum identify nobody). Anything outside the closed shape
    # is left out, never sent.
    if ($w -and $Record.Kind -eq 'run' -and "$($w.Outcome)" -ne 'ok' -and $null -ne $Retry) {
        $rw = ConvertTo-SITelemetryRetryWire $Retry -Now $Now
        if ($rw) { $w | Add-Member -NotePropertyName 'Retry' -NotePropertyValue $rw -Force }
    }
    # RUN-MONITOR-STALE-1: EndedUtc on every run record (ok or not, identified or anonymous -- a time identifies nobody)
    if ($w -and $Record.Kind -eq 'run') {
        $eu = ConvertTo-SITelemetryEndedUtc $EndedUtc
        if ($eu) { $w | Add-Member -NotePropertyName 'EndedUtc' -NotePropertyValue $eu -Force }
    }
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -in @('heartbeat', 'run') -and (Get-Command -Name ConvertTo-SILicenceIdOrEmpty -ErrorAction SilentlyContinue)) {
        $lid = ConvertTo-SILicenceIdOrEmpty $LicenceId
        if ($lid) { $w | Add-Member -NotePropertyName 'LicenceId' -NotePropertyValue $lid -Force }
    }
    # REMOVE-ME gate: Invardia refuses the WHOLE report (422) for a list its validator does not accept, and that validator is
    # not live yet -- the list rides only while SI_Telemetry_SendEndpoints is on (default off)
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -eq 'heartbeat' -and $Endpoints -and (Get-Command -Name ConvertTo-SITelemetryEndpointList -ErrorAction SilentlyContinue) -and (Test-SITelemetrySendEndpoints)) {
        $eps = @(ConvertTo-SITelemetryEndpointList -Items $Endpoints)
        if ($eps.Count) { $w | Add-Member -NotePropertyName 'endpoints' -NotePropertyValue $eps -Force }
    }
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -eq 'run' -and "$($w.Outcome)" -ne 'ok' -and "$Link".Trim() -and (Get-Command -Name ConvertTo-SITelemetryEndpointUrl -ErrorAction SilentlyContinue)) {
        $lk = ConvertTo-SITelemetryEndpointUrl $Link
        if ($lk) { $w | Add-Member -NotePropertyName 'Link' -NotePropertyValue $lk -Force }
    }
    # Invardia accepts the field since 2026-10-14 (it reads environmentName and EnvironmentName); no name, no field
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -in @('heartbeat', 'run')) {
        $en = ConvertTo-SITelemetryEnvironmentName $EnvironmentName
        if ($en) { $w | Add-Member -NotePropertyName 'environmentName' -NotePropertyValue $en -Force }
    }
    # Invardia 1.0.445 reads guardMode on an identified heartbeat (lenient: a value it does not understand is ignored, the
    # report is still taken); never on an anonymous one
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -eq 'heartbeat' -and $GuardMode) {
        $gmMode = if ($GuardMode -is [System.Collections.IDictionary]) { [string]$GuardMode['mode'] } elseif ($GuardMode.PSObject.Properties['mode']) { [string]$GuardMode.mode } else { '' }
        if ($gmMode -in @('strict', 'normal')) { $w | Add-Member -NotePropertyName 'guardMode' -NotePropertyValue ([pscustomobject]$GuardMode) -Force }
    }
    # CR3 (#657): the release fields -- behind SI_Telemetry_ReleaseControl (Get-SITelemetryReleaseFields decides); never anonymous
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -eq 'heartbeat') {
        foreach ($f in @(@{ N = 'wave'; V = $Wave }, @{ N = 'releaseMode'; V = $ReleaseMode }, @{ N = 'components'; V = $Components }, @{ N = 'evidence'; V = $Evidence })) {
            $fv = $f.V
            if ($null -eq $fv -or -not $fv.Known) { continue }
            $val = if ($null -ne $fv.Value) { [pscustomobject]$fv.Value } else { $null }
            $w | Add-Member -NotePropertyName $f.N -NotePropertyValue $val -Force
        }
    }
    # CR2 (Invardia 2026-10-18): Version is the release; the build label rides as `build` -- only when it says something else
    if ($w -and $Record.Kind -in @('heartbeat', 'run')) {
        $bl = if ($PSBoundParameters.ContainsKey('Build')) { [string]$Build } elseif (Get-Module -Name Pester) { '' } else { try { [string](Get-SITelemetryVersion) } catch { '' } }
        $bl = $bl.Trim()
        if ($bl -and $bl -ne [string]$w.Version -and $bl.Length -le 100) { $w | Add-Member -NotePropertyName 'build' -NotePropertyValue $bl -Force }
    }
    # framework 4.1b: supportSqlAccess { group, dbUser, checkedUtc, healedUtc } -- identified heartbeat only; group / dbUser are
    # true / false, or null when they could not be checked (never claimed); healedUtc is always null (Invardia heals, not SI)
    if ($w -and $Mode -eq 'identified' -and $Record.Kind -eq 'heartbeat' -and $SupportSqlAccess) {
        $sv = ConvertTo-SITelemetrySupportSqlAccessWire $SupportSqlAccess
        if ($sv) { $w | Add-Member -NotePropertyName 'supportSqlAccess' -NotePropertyValue $sv -Force }
    }
    # #709 / framework 8.16 UPLINK-CAUSES (Invardia 1.0.477). A problem here never costs the record: anything that fails is
    # left out, and the sender sends the record again without these fields when Invardia refuses it.
    if ($w -and $Record.Kind -eq 'run' -and $Reports -and @($Reports).Count) {
        try {
            $items = @(@($Reports) | Where-Object { $_ -and "$($_.Code)".Trim() -and "$($_.CauseClass)".Trim() } | Select-Object -First 20)
            if ($Mode -ne 'identified') { $items = @($items | ForEach-Object { $c = $_.PSObject.Copy(); if ($c.PSObject.Properties['Detail']) { $c.PSObject.Properties.Remove('Detail') }; $c }) }
            if ($items.Count) { $w | Add-Member -NotePropertyName 'Reports' -NotePropertyValue $items -Force; $w = Limit-SIUplinkRecordSize -Record $w }
        } catch { if ($w.PSObject.Properties['Reports']) { $w.PSObject.Properties.Remove('Reports') } }
    }
    if ($w -and $Record.Kind -eq 'heartbeat' -and $Probe) {
        try {
            # (framework RUN-NOW-1 point 6: runNow is not the tenant's but the version's, below -- it does not wait for the probe)
            if ($Probe.Capabilities -and @($Probe.Capabilities.Keys).Count) { $w | Add-Member -NotePropertyName 'Capabilities' -NotePropertyValue ([pscustomobject]$Probe.Capabilities) -Force }
            if (@($Probe.CiColumns).Count) { $w | Add-Member -NotePropertyName 'CiColumns' -NotePropertyValue @(@($Probe.CiColumns) | Select-Object -First 40) -Force }
            # the tenant's licences say whose tenant it is: an identified heartbeat only
            if ($Mode -eq 'identified' -and @($Probe.Licences).Count) { $w | Add-Member -NotePropertyName 'Licences' -NotePropertyValue @(@($Probe.Licences) | Select-Object -First 40) -Force }
        } catch { foreach ($n in 'Capabilities', 'CiColumns', 'Licences') { if ($w.PSObject.Properties[$n]) { $w.PSObject.Properties.Remove($n) } } }
    }
    # RUN-NOW-1 point 6: this version takes an order of a full run (SI-RunOrder.ps1) and answers it -- only an install with its own key can
    if ($w -and $Record.Kind -eq 'heartbeat' -and $Mode -eq 'identified') {
        try {
            $caps = [ordered]@{}; if ($w.PSObject.Properties['Capabilities'] -and $w.Capabilities) { foreach ($cp in $w.Capabilities.PSObject.Properties) { $caps[$cp.Name] = $cp.Value } }
            $caps['runNow'] = $true
            $w | Add-Member -NotePropertyName 'Capabilities' -NotePropertyValue ([pscustomobject]$caps) -Force
        } catch { }
    }
    $w
}

# the fields a record carries that Invardia may refuse; a refused record goes again ONCE without them (#657 release fields,
# #709 report causes and the capability probe; #718 the hourly heartbeat's collection state and pipeline progress; #719 the
# hourly heartbeat's eight further fields, SI-HeartbeatFields.ps1)
function Get-SITelemetryOptionalFields { @('wave', 'releaseMode', 'components', 'evidence', 'Reports', 'Capabilities', 'CiColumns', 'Licences', 'Collections', 'RunProgress',
                                          'Pipeline', 'Jobs', 'Sources', 'Database', 'Update', 'Mail', 'Warnings', 'Security', 'Published', 'DataOut', 'supportSqlAccess', 'build',
                                          # #1065 (3.0.30): in Invardia's closed list and taken leniently -- here only so a refusal never costs the record
                                          'setupSteps',
                                          # framework rule 11g: a private install's image build pool -- behind its own switch, off until Invardia confirms
                                          'BuildPool',
                                          # framework 8.4: the run records kept unsent (the outbox) -- behind its own switch (on: Invardia deployed it 2026-11-05)
                                          'UplinkBacklog',
                                          # #1395 LAST-RUN-1: the last finished pipeline run (total + each step) -- behind its own switch
                                          'LastRun',
                                          # #1264 (framework DOCS-FRESH): the docs' live version stamped at build time (Invardia 1.0.1085)
                                          'docsVersion',
                                          # #1266 TRANSIENT-RETRY-1 (Invardia 1.0.1093): a validator without it never costs the failure itself
                                          'Retry',
                                          # ScopedDirectory (Invardia 2026-12-05, every product): behind its own switch, off until the contract carries it
                                          'ScopedDirectory',
                                          # OPEN-04: the shared any-product SignedRequests (PIM's shape + SI's soft adoptedUtc / waitingSince) -- behind its own switch
                                          'SignedRequests',
                                          # framework HEARTBEAT-FIELDS (2026-12-07): the last day of the grace period -- behind SI_Uplink_SendLicenceWords
                                          'GraceUntil',
                                          # 3.1.97 (framework HEARTBEAT-FIELDS v14): the install's own resource group -- live at Invardia; here only so a refusal never costs the record
                                          'ResourceGroup',
                                          # framework STANDING-REPAIRS-1: what a signed repair can act on here
                                          'Repairs',
                                          # which support grant procedures are in place: not sent until Invardia takes it (SI-HeartbeatJob.ps1)
                                          'SupportGrantProcedures',
                                          # #1757 (framework HEARTBEAT-FIELDS v11): the open alerts with complete -- behind its own switch (rule (2))
                                          'Alerts',
                                          # framework JOB-ENDS-1: how the install's jobs ended -- behind its own switch, on for every ring
                                          'JobEnds') }

# framework HEARTBEAT-FIELDS (2026-12-07): the two LicenceState words added to the closed list. A validator without them
# refuses the WHOLE record, so a record carrying one that is not taken goes again ONCE with 'none' (Send-SITelemetryRecordWithFallback)
function Get-SITelemetryNewLicenceWords { @('waiting', 'unreadable') }
# (EndedUtc -- RUN-MONITOR-STALE-1 -- is NOT on this list: it rides on EVERY run record and Invardia took it server-first, so
#  a refused record is never sent a second time only to drop it, and a kept record goes again exactly as it was built)

function ConvertTo-SITelemetryEndedUtc {
    <# PURE. RUN-MONITOR-STALE-1: a run's end as Invardia takes it -- ISO 8601 UTC ending in Z (yyyy-MM-ddTHH:mm:ssZ); '' when
       -Value is not a time (the end is not known: the field is left out, never filled with the send time). A string already
       in that shape is kept as it is. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) {
        $s = $Value.Trim()
        if (-not $s) { return '' }
        if ($s -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $s }
        $d = [datetime]::MinValue
        if (-not [datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return '' }
        return $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    ''
}

# the closed cause list of TRANSIENT-RETRY-1 (a function, not a script variable: the list never depends on the caller's scope)
function Get-SITelemetryRetryCauses { @('arm-409', 'image-pull-timeout', 'queue-start-timeout', 'request-timeout', 'throttled', 'server-error', 'other') }

function ConvertTo-SITelemetryRetryWire {
    <#
        PURE. #1266 / framework TRANSIENT-RETRY-1: the run record's Retry object, EXACTLY Invardia's closed shape (1.0.1093):
          transient    bool, REQUIRED -- not $true = $null (no Retry: a real failure never carries one)
          priorVersion the version that stays installed (Invardia's version shape), else left out
          priorHealthy bool, ONLY when it was read back (latest ready revision = latest, Healthy) -- anything else left out
          willRetry    bool (SI's own code tries again: the next scheduled update)
          cause        arm-409 | image-pull-timeout | queue-start-timeout | request-timeout | throttled | server-error | other
                       (a value outside the list = other)
          attempt      whole number >= 1 (at most 1000), else left out
          nextTryUtc   RETRY-NEXTTRY-1 (live): when the next try is due -- ISO 8601 UTC ending in Z, at most 7 days ahead and 1
                       day back of -Now; anything else left out alone
        -Value: a hashtable or an object with those keys. Any other key is dropped.
    #>
    param([AllowNull()]$Value, $Now)
    if ($null -eq $Value) { return $null }
    $get = { param($k) if ($Value -is [System.Collections.IDictionary]) { if ($Value.Contains($k)) { $Value[$k] } else { $null } } elseif ($Value.PSObject.Properties[$k]) { $Value.$k } else { $null } }
    $t = & $get 'transient'
    if (-not ($t -is [bool]) -or -not $t) { return $null }
    $o = [ordered]@{ transient = $true }
    $pv = "$(& $get 'priorVersion')".Trim(); if ($pv -match '^[0-9A-Za-z][0-9A-Za-z.+-]{0,49}$') { $o['priorVersion'] = $pv }
    $ph = & $get 'priorHealthy'; if ($ph -is [bool]) { $o['priorHealthy'] = $ph }
    $wr = & $get 'willRetry'; if ($wr -is [bool]) { $o['willRetry'] = $wr }
    $c = "$(& $get 'cause')".Trim().ToLowerInvariant()
    $o['cause'] = if ((Get-SITelemetryRetryCauses) -contains $c) { $c } else { 'other' }
    $at = & $get 'attempt'; $n = 0
    if ($null -ne $at -and -not ($at -is [bool]) -and [int]::TryParse("$at", [ref]$n) -and $n -ge 1 -and $n -le 1000) { $o['attempt'] = $n }
    $nt = & $get 'nextTryUtc'
    if ($null -ne $nt) {
        $d = [datetime]::MinValue; $ok = $false
        if ($nt -is [datetime]) { $d = $nt.ToUniversalTime(); $ok = $true }
        elseif ("$nt" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d{1,9})?)?Z$') { $ok = [datetime]::TryParse("$nt", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d) }
        $ref = if ($Now) { ([datetime]$Now).ToUniversalTime() } else { [datetime]::UtcNow }
        if ($ok -and $d -le $ref.AddDays(7) -and $d -ge $ref.AddDays(-1)) { $o['nextTryUtc'] = $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    }
    [pscustomobject]$o
}

function ConvertTo-SITelemetrySupportSqlAccessWire {
    <# PURE. The heartbeat's supportSqlAccess, exactly { group, dbUser, checkedUtc, healedUtc }: group / dbUser true, false or
       null; checkedUtc an ISO UTC time (required -- none = $null, the field is left out); healedUtc always null (SecurityInsight
       never heals: Invardia does). Anything else in the input is dropped. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    $get = { param($k) if ($Value -is [System.Collections.IDictionary]) { if ($Value.Contains($k)) { $Value[$k] } else { $null } } elseif ($Value.PSObject.Properties[$k]) { $Value.$k } else { $null } }
    $tri = { param($v) if ($null -eq $v) { $null } elseif ($v -is [bool]) { $v } else { $null } }
    $c = & $get 'checkedUtc'
    if ($null -eq $c -or -not "$c".Trim()) { return $null }
    try { $iso = ([datetime]$c).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } catch { return $null }
    $o = [ordered]@{ group = (& $tri (& $get 'group')); dbUser = (& $tri (& $get 'dbUser')); checkedUtc = $iso; healedUtc = $null }
    # #1021 (agreed with Invardia 2026-11-01): the support grant's keys are ADDED -- never in place of the four above -- and
    # only when the heartbeat put them there (its switch SI_Uplink_SendSupportSqlAccessJit): readOnly true / false / null,
    # jitOpen true / false, jitUntil an ISO UTC time or null
    $has = { param($k) if ($Value -is [System.Collections.IDictionary]) { $Value.Contains($k) } else { [bool]$Value.PSObject.Properties[$k] } }
    if ((& $has 'readOnly') -or (& $has 'jitOpen') -or (& $has 'jitUntil')) {
        $o['readOnly'] = (& $tri (& $get 'readOnly'))
        $o['jitOpen'] = [bool](& $tri (& $get 'jitOpen'))
        $ju = & $get 'jitUntil'; $o['jitUntil'] = $null
        if ($null -ne $ju -and "$ju".Trim()) { try { $o['jitUntil'] = ([datetime]$ju).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } catch { $o['jitUntil'] = $null } }
    }
    [pscustomobject]$o
}

function Get-SITelemetryReleaseFields {
    <#
        CR3 (#657): the release fields of an IDENTIFIED heartbeat -- @{ On; Wave; ReleaseMode; Invoke; Rows; Reason }; Wave /
        ReleaseMode are @{ Known; Value } for ConvertTo-SITelemetryWire, or $null (left out). Nothing at all when:
        anonymous; SI_Telemetry_ReleaseControl does not allow it for this ring (Resolve-SIReleaseControlSwitch); held for 24
        hours after Invardia refused a heartbeat with them; no Pro database; a test session without -Rows. NEVER throws.
          -Rows    the cfg.InstallState rows (Read-SIReleaseControlRows) -- or the context's ReleaseRows (tests)
          -Invoke  the Pro database seam (default: the one the job has open, Get-SIReleaseControlInvoke)
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Invoke, $Rows)
    $out = [pscustomobject]@{ On = $false; Wave = $null; ReleaseMode = $null; Components = $null; Evidence = $null; Invoke = $Invoke; Rows = $null; Reason = '' }
    try {
        if (-not (Get-Command -Name Resolve-SIReleaseControlSwitch -ErrorAction SilentlyContinue)) { $out.Reason = 'this release does not carry release control'; return $out }
        if ($Context.Mode -eq 'anonymous') { $out.Reason = 'anonymous: never'; return $out }
        # #1624: identified only (anonymous returned above) -- every ring confirmed = on also when the ring is not known
        $sw = Resolve-SIReleaseControlSwitch -Ring $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null }) -RingUnknownOn
        if (-not $sw.On) { $out.Reason = $sw.Reason; return $out }
        if (-not $Rows -and $Context.PSObject.Properties['ReleaseRows']) { $Rows = $Context.ReleaseRows }
        if (-not $Rows) {
            if (-not $Invoke) {
                if (Get-Module -Name Pester) { $out.Reason = 'a test session never reads a database'; return $out }
                $Invoke = Get-SIReleaseControlInvoke
            }
            if (-not $Invoke) { $out.Reason = 'no Pro database is open in this run'; return $out }
            $Rows = Read-SIReleaseControlRows -Invoke $Invoke
        }
        $out.Invoke = $Invoke; $out.Rows = $Rows
        if (Test-SIReleaseControlHold -Hold ([string]$Rows.ReleaseControlHold) -NowUtc $NowUtc) { $out.Reason = 'held for 24 hours: Invardia refused a heartbeat that carried them'; return $out }
        $m = Get-SIReleaseModeFromFingerprint -Fingerprint ([string]$Rows.EngineFingerprint) -NowUtc $NowUtc
        if ($m.Known) { $out.ReleaseMode = [pscustomobject]@{ Known = $true; Value = $m.Wire } }
        $wv = Get-SIReleaseWaveFromUpdateState -Json ([string]$Rows.UpdateState)
        if ($wv.Known) { $out.Wave = [pscustomobject]@{ Known = $true; Value = $wv.Wave } }
        # framework 12.11e items 3 + 5(a): Testing / Stable per component and the daily evidence -- a failed read leaves
        # only these two out (the context's ReleaseEvidence in tests: @{ Components; Evidence })
        try {
            $ef = if ($Context.PSObject.Properties['ReleaseEvidence']) { $Context.ReleaseEvidence } elseif ($Invoke -and (Get-Command -Name Read-SIReleaseEvidenceFields -ErrorAction SilentlyContinue)) { Read-SIReleaseEvidenceFields -Invoke $Invoke -Rows $Rows -NowUtc $NowUtc } else { $null }
            if ($ef -and $ef.Components) { $out.Components = [pscustomobject]@{ Known = $true; Value = $ef.Components } }
            if ($ef -and $ef.Evidence) { $out.Evidence = [pscustomobject]@{ Known = $true; Value = $ef.Evidence } }
        } catch { $out.Components = $null; $out.Evidence = $null }
        $out.On = [bool]($out.ReleaseMode -or $out.Wave -or $out.Components -or $out.Evidence)
        $out.Reason = $sw.Reason
    } catch { $out.On = $false; $out.Wave = $null; $out.ReleaseMode = $null; $out.Reason = ("not read: {0}" -f $_.Exception.Message) }
    $out
}

function Get-SITelemetryGuardModeWire {
    <#
        CR4 (#654): the identified heartbeat's guardMode (ConvertTo-SIGuardModeWire), from the FIRST of:
          -Context.GuardMode       (tests, or a caller that has it)
          -Rows                    the cfg.InstallState rows already read (Read-SIReleaseControlRows: EngineFingerprint, GuardStrictEnd)
          -Invoke                  the Pro database the sender has open (Read-SIGuardModeState)
          Get-SIGuardModeNow       the guard code's own database (an engine run; never in a test session)
        LIVE 2026-10-18: the half-hourly heartbeat job has the Pro database open but not the guard code that finds it by
        itself, so it read "nothing recorded" and sent NO guardMode while the install was strict. $null = no fingerprint is
        recorded (an older install) or nothing could be read -- the field is left out. NEVER throws.
    #>
    param($Context, [scriptblock]$Invoke, $Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    try {
        if ($Context -and $Context.PSObject.Properties['GuardMode']) { return $Context.GuardMode }
        if (-not (Get-Command -Name ConvertTo-SIGuardModeWire -ErrorAction SilentlyContinue)) { return $null }
        if ($Rows -and $Rows.PSObject.Properties['EngineFingerprint'] -and "$($Rows.EngineFingerprint)".Trim()) {
            return (ConvertTo-SIGuardModeWire -Mode (Get-SIGuardModeFromState -Fingerprint ([string]$Rows.EngineFingerprint) -StrictEnd ([string]$Rows.GuardStrictEnd) -NowUtc $NowUtc))
        }
        if ($Invoke) { return (ConvertTo-SIGuardModeWire -Mode (Read-SIGuardModeState -Invoke $Invoke -NowUtc $NowUtc)) }
        if (Get-Module -Name Pester) { return $null }
        ConvertTo-SIGuardModeWire -Mode (Get-SIGuardModeNow -NowUtc $NowUtc)
    } catch { $null }
}

function Test-SITelemetryHasReleaseFields {
    <# PURE. Does a wire record carry a release field (wave / releaseMode)? #>
    param($Record)
    [bool]($Record -and ($Record.PSObject.Properties['wave'] -or $Record.PSObject.Properties['releaseMode'] -or $Record.PSObject.Properties['components'] -or $Record.PSObject.Properties['evidence']))
}

function Send-SITelemetryRecordWithFallback {
    <#
        CR3 (#657, framework 12.22 3(b)): one record through -Transport; a heartbeat with the release fields that is NOT taken
        is sent again ONCE without them -- when that one is taken, the fields are held back for 24 hours (-Invoke:
        cfg.InstallState 'ReleaseControlHold') and said once. Returns @{ Result; Record; Held }. Never throws past the transport.
    #>
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][scriptblock]$Transport, [Parameter(Mandatory)]$Context, [int]$TimeoutSec = 5,
          [scriptblock]$Invoke, [datetime]$NowUtc = [datetime]::UtcNow,
          # the heartbeat's second try (Get-SIHeartbeatRetryPause): it ends before this time. Only the heartbeat job gives one -- a
          # heartbeat an engine or the pipeline runner sends is tried once, so it never slows a run; -RetrySleep = tests
          [AllowNull()]$RetryUntilUtc, [scriptblock]$RetrySleep = { param($s) Start-Sleep -Seconds $s })
    # framework PRO-COMMUNITY-SAME (opt-in): never a record from an install that is not connected (every sender comes here)
    if ($Context -and $Context.PSObject.Properties['Connected'] -and -not [bool]$Context.Connected) {
        return [pscustomobject]@{ Result = [pscustomobject]@{ Status = 'skipped'; Reason = (Get-SIInvardiaConnectSkipText -What 'no record') }; Record = $Record; Held = $false }
    }
    # Invardia S16: every IDENTIFIED record (heartbeat, run -- not the setup report) carries the install's LASTING id as
    # InstallId; an anonymous record keeps only its own random id, and no lasting id (none / unreadable) = no field
    if ($Record -and [string]$Context.Mode -eq 'identified' -and $Context.PSObject.Properties['LastingInstallId']) {
        $Record = Add-SIUplinkInstallId -Record $Record -InstallId ([string]$Context.LastingInstallId)
    }
    $r = & $Transport $Record $Context.Endpoint $Context.AccessCode $TimeoutSec
    # #1719: not taken and NOT refused (a timeout, no answer, 5xx, 429) -- the fields are not the reason, so none is dropped: the same WHOLE
    # record goes once more when it is the heartbeat (the next one is half an hour away); any other record stays as it is for its own retry
    if ("$($r.Status)" -ne 'ok' -and -not (Test-SIUplinkRefused -Result $r)) {
        if ("$($Record.Kind)" -eq 'heartbeat' -and "$($r.Status)" -eq 'failed' -and $null -ne $RetryUntilUtc) {
            $pause = Get-SIHeartbeatRetryPause -Result $r -UntilUtc $RetryUntilUtc -TimeoutSec $TimeoutSec
            if ($pause -ge 0) { & $RetrySleep $pause; $r = & $Transport $Record $Context.Endpoint $Context.AccessCode $TimeoutSec }
        }
        if ("$($r.Status)" -eq 'ok' -or -not (Test-SIUplinkRefused -Result $r)) { return [pscustomobject]@{ Result = $r; Record = $Record; Held = $false } }
    }
    # #902: a record with HOLD items (class held-last-good / held-too-long, or the hold fields) that is NOT taken goes again
    # first WITHOUT those items only -- a validator that does not know the hold contract yet never costs the real failures
    if ("$($r.Status)" -ne 'ok' -and $Record -and $Record.PSObject.Properties['Reports'] -and (Get-Command -Name Get-SIUplinkCausesContract -ErrorAction SilentlyContinue)) {
        $hc = Get-SIUplinkCausesContract
        $isHold = { param($i) $i -and (([string]$i.CauseClass -in @([string]$hc.HoldClassInfo, [string]$hc.HoldClassEscalated)) -or $i.PSObject.Properties[[string]$hc.HoldFieldHeld]) }
        $all = @($Record.Reports)
        $keep = @($all | Where-Object { -not (& $isHold $_) })
        if ($keep.Count -lt $all.Count) {
            if ($keep.Count) { $Record.Reports = $keep } else { $Record.PSObject.Properties.Remove('Reports') }
            if (-not $global:SI_UplinkHoldsWarned) { $global:SI_UplinkHoldsWarned = $true; Write-SIUplinkDiag ("Invardia did not take the run report with the held reports ({0}) -- it goes again without them" -f "$($r.Reason)") }
            $r = & $Transport $Record $Context.Endpoint $Context.AccessCode $TimeoutSec
        }
    }
    $opt = @(Get-SITelemetryOptionalFields | Where-Object { $Record -and $Record.PSObject.Properties[$_] })
    # framework HEARTBEAT-FIELDS (2026-12-07): a LicenceState word a validator may not know yet ('waiting' / 'unreadable')
    $newWord = [bool]($Record -and $Record.PSObject.Properties['LicenceState'] -and (Get-SITelemetryNewLicenceWords) -contains "$($Record.LicenceState)")
    if ("$($r.Status)" -eq 'ok' -or (-not $opt.Count -and -not $newWord)) { return [pscustomobject]@{ Result = $r; Record = $Record; Held = $false } }
    $first = "$($r.Reason)"
    # #1719: a refusal that NAMES fields costs only those -- the record goes again without them; refused again, the rule below (all optional ones)
    $named = @(if ($r.PSObject.Properties['RefusedFields']) { $r.RefusedFields | ForEach-Object { ("$_" -split '[.\[]')[0] } | Where-Object { $opt -ccontains $_ } | Select-Object -Unique })
    # (a release field among them: the rule below, which also holds them back for 24 hours)
    if ($named.Count -and $named.Count -lt $opt.Count -and -not $newWord -and -not @($named | Where-Object { $_ -in 'wave', 'releaseMode', 'components', 'evidence' }).Count) {
        foreach ($n in $named) { $Record.PSObject.Properties.Remove($n) }
        $rn = & $Transport $Record $Context.Endpoint $Context.AccessCode $TimeoutSec
        if ("$($rn.Status)" -eq 'ok' -or -not (Test-SIUplinkRefused -Result $rn)) { return [pscustomobject]@{ Result = $rn; Record = $Record; Held = $false } }
        $opt = @($opt | Where-Object { $named -cnotcontains $_ })
    }
    $hadRelease = [bool](Test-SITelemetryHasReleaseFields $Record)
    # #709: a record with Reports[] / the capability probe that is NOT taken goes again without them -- the run record matters
    # more than its causes (framework 8.16: send without Reports rather than fail)
    foreach ($n in $opt) { $Record.PSObject.Properties.Remove($n) }
    if ($newWord) { $Record.LicenceState = 'none' }
    $r2 = & $Transport $Record $Context.Endpoint $Context.AccessCode $TimeoutSec
    if ("$($r2.Status)" -ne 'ok') { return [pscustomobject]@{ Result = $r2; Record = $Record; Held = $false } }
    if (@($opt | Where-Object { $_ -notin @('wave', 'releaseMode', 'components', 'evidence', 'Collections', 'RunProgress', 'Pipeline', 'Jobs', 'Sources', 'Database', 'Update', 'Mail', 'Warnings', 'Security', 'Published', 'LastRun', 'DataOut', 'supportSqlAccess', 'build', 'setupSteps', 'UplinkBacklog', 'docsVersion', 'Retry', 'SignedRequests', 'ScopedDirectory', 'GraceUntil', 'Alerts', 'JobEnds') }).Count) {
        if (-not $global:SI_UplinkCausesWarned) { $global:SI_UplinkCausesWarned = $true; Write-SIUplinkDiag ("Invardia did not take the Invardia support link's report with the report causes / capability fields ({0}) -- it was sent without them" -f (ConvertTo-AitUplinkRedacted -Text $first)) }
    }
    if (-not $hadRelease) { return [pscustomobject]@{ Result = $r2; Record = $Record; Held = $false } }
    $held = $false
    if (Get-Command -Name Save-SIReleaseControlHold -ErrorAction SilentlyContinue) { $held = Save-SIReleaseControlHold -Invoke $Invoke -NowUtc $NowUtc -Why (ConvertTo-AitUplinkRedacted -Text $first) }
    if (-not $global:SI_ReleaseControlWarned) {
        $global:SI_ReleaseControlWarned = $true
        try { Write-Warning ("Invardia did not take the Invardia support link's report with the release fields (wave, release mode) -- it was sent without them{0}. To turn them off: SI_Telemetry_ReleaseControl = off." -f $(if ($held) { ', and they are held back for 24 hours' } else { '' })) } catch { }
    }
    [pscustomobject]@{ Result = $r2; Record = $Record; Held = $held }
}

function ConvertTo-SITelemetryEnvironmentName {
    <# PURE. The environment's name for the uplink: trimmed, one line, without a ring / edition it carries itself
       ('Internal (ring 1, PRO)' -> 'Internal', the same name the mail subjects use), at most 100 characters; '' = left out. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $v = ("$Value" -replace '[\r\n\t]+', ' ').Trim()
    $v = ($v -replace '(?i)\s*\([^()]*\b(ring\s*\d|pro|community)\b[^()]*\)\s*$', '').Trim()
    if ($v.Length -gt 100) { $v = $v.Substring(0, 100).TrimEnd() }
    $v
}

function Get-SITelemetryEnvironmentName {
    <#
        The environment's name as the web app's header shows it (MAIL-3 / #653: the same name the mail subjects carry):
        SIWeb_EnvironmentName, else SI_EnvironmentName. Not set = '' (left out -- the install id is not a name). -Globals
        is the test seam.
    #>
    param([System.Collections.IDictionary]$Globals)
    foreach ($n in @('SIWeb_EnvironmentName', 'SI_EnvironmentName')) {
        $v = if ($Globals) { if ($Globals.Contains($n)) { $Globals[$n] } else { $null } } else { Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
        $v = ConvertTo-SITelemetryEnvironmentName ([string]$v)
        if ($v) { return $v }
    }
    ''
}

# =====================================================================================================================
#  This install: where state is kept, the install id, the install key, the endpoint
# =====================================================================================================================
function Get-SITelemetryStateDirectory {
    <# Where the install id and the last heartbeat date are kept: SI_TELEMETRY_STATE_DIR, else
       %ProgramData%\SecurityInsight\telemetry on Windows, else ~/.securityinsight/telemetry. #>
    param([scriptblock]$GetEnv)
    if (-not $GetEnv) { $GetEnv = { param($n) [Environment]::GetEnvironmentVariable($n) } }
    $d = [string](& $GetEnv 'SI_TELEMETRY_STATE_DIR')
    if ($d.Trim()) { return $d.Trim() }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        return [System.IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), 'SecurityInsight', 'telemetry')
    }
    $h = [Environment]::GetFolderPath('UserProfile'); if (-not $h) { $h = [System.IO.Path]::GetTempPath() }
    [System.IO.Path]::Combine($h, '.securityinsight', 'telemetry')
}

function Get-SITelemetryInstallId {
    <#
        The anonymous install id: a random GUID created ONCE and kept in <state>\install-id. It identifies nothing but
        "the same install as last time". When the file cannot be written (a read-only disk) a fresh id is used for this
        process. Never throws.
    #>
    param([Parameter(Mandatory)][string]$StateDirectory, [scriptblock]$GetEnv)
    # A CONTAINER keeps no file between runs: every run was a "new install" (6 installs reported for 3 -- fix request
    # 85bd728f). There the id is derived from the install's own storage account name (one per install, the same every
    # run); it still identifies nothing but "the same install as last time".
    if (-not $GetEnv) { $GetEnv = { param($n) [Environment]::GetEnvironmentVariable($n) } }
    $stg = "$(& $GetEnv 'SI_STORAGE_ACCOUNT')".Trim().ToLowerInvariant()
    if ($stg -and "$(& $GetEnv 'SI_ENGINE')".Trim()) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('securityinsight-install:' + $stg)) } finally { $sha.Dispose() }
        $b = New-Object byte[] 16; [Array]::Copy($h, $b, 16)
        $b[7] = [byte](($b[7] -band 0x0F) -bor 0x50); $b[8] = [byte](($b[8] -band 0x3F) -bor 0x80)   # a version-5 shaped GUID
        return ([guid]$b).ToString()
    }
    $guidRe = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $f = [System.IO.Path]::Combine($StateDirectory, 'install-id')
    $damaged = $false
    try {
        if ([System.IO.File]::Exists($f)) {
            $v = ([System.IO.File]::ReadAllText($f)).Trim().ToLowerInvariant()
            if ($v -match $guidRe) { return $v }
            $damaged = $true
        }
    } catch { }
    $new = [guid]::NewGuid().ToString()
    if ($damaged) {
        # A damaged file is replaced once, so the install keeps ONE id from here on.
        try { [System.IO.File]::WriteAllText($f, $new) } catch { }
        return $new
    }
    try {
        $null = [System.IO.Directory]::CreateDirectory($StateDirectory)
        # CreateNew: two engines starting together must not overwrite each other's id. The loser reads the winner's.
        $fs = New-Object System.IO.FileStream($f, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
        try { $b = [System.Text.Encoding]::ASCII.GetBytes($new); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
    } catch {
        try {
            $v = ([System.IO.File]::ReadAllText($f)).Trim().ToLowerInvariant()
            if ($v -match $guidRe) { return $v }
        } catch { }
    }
    return $new
}

function Get-SITelemetryLastHeartbeat {
    param([Parameter(Mandatory)][string]$StateDirectory)
    try {
        $f = [System.IO.Path]::Combine($StateDirectory, 'last-heartbeat')
        if ([System.IO.File]::Exists($f)) { return ([System.IO.File]::ReadAllText($f)).Trim() }
    } catch { }
    return ''
}

function Set-SITelemetryLastHeartbeat {
    param([Parameter(Mandatory)][string]$StateDirectory, [Parameter(Mandatory)][datetime]$NowUtc)
    try {
        $null = [System.IO.Directory]::CreateDirectory($StateDirectory)
        [System.IO.File]::WriteAllText([System.IO.Path]::Combine($StateDirectory, 'last-heartbeat'),
            $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture))
    } catch { }
}

# (3.1.116) THE DAY OF THE RUN-END HEARTBEAT, IN THE DATABASE. The file above does not outlive a container, so every execution
# sent "today's" heartbeat again and an install whose jobs all stopped at start looked alive at Invardia. The day is one row,
# cfg.InstallState 'RunEndHeartbeat' { day, status (claimed | sent | failed), atUtc }, claimed in ONE statement before anything is
# built. Not the setup report's row ('SetupReport'): the heartbeat job writes that one too, and it would hold this one back.
function Get-SITelemetryRunEndDaySql {
    <# -Done: how the claim of @Day ended (@Value). Default: claim @Day -- taken when there is no row, a row of another day, or one of
       this day that FAILED (Invardia did not take it: a later run tries again). Claimed or sent today is never taken again.
       Answers ONE row: Claimed (1 / 0). #>
    param([switch]$Done)
    if ($Done) {
        return @'
SET NOCOUNT ON;
UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'run-end'
 WHERE Name = N'RunEndHeartbeat' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.day') = @Day;
SELECT CAST(@@ROWCOUNT AS int) AS Updated;
'@
    }
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @cur NVARCHAR(MAX) = NULL, @has int = 0, @ok int = 0;
SELECT @cur = Value, @has = 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'RunEndHeartbeat';
IF @has = 0
BEGIN
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'RunEndHeartbeat', @Value, NULL, N'run-end');
    SET @ok = 1;
END
ELSE IF ISNULL(CASE WHEN ISJSON(@cur) = 1 THEN JSON_VALUE(@cur, '$.day') END, N'') <> @Day
     OR ISNULL(CASE WHEN ISJSON(@cur) = 1 THEN JSON_VALUE(@cur, '$.status') END, N'') = N'failed'
BEGIN
    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'run-end' WHERE Name = N'RunEndHeartbeat';
    SET @ok = 1;
END
COMMIT;
SELECT @ok AS Claimed;
'@
}

function Set-SITelemetryRunEndDay {
    <# The day's row: -Status claimed = the claim ($true only when THIS run got it; THROWS when the database cannot be read or
       written -- the caller then sends no heartbeat); sent | failed = how it ended. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][datetime]$NowUtc, [Parameter(Mandatory)][ValidateSet('claimed', 'sent', 'failed')][string]$Status)
    $u = $NowUtc.ToUniversalTime(); $inv = [Globalization.CultureInfo]::InvariantCulture; $day = $u.ToString('yyyy-MM-dd', $inv)
    $p = [ordered]@{ Day = $day; Value = ([ordered]@{ day = $day; status = $Status; atUtc = $u.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) } | ConvertTo-Json -Compress) }
    $row = @(& $Invoke (Get-SITelemetryRunEndDaySql -Done:($Status -ne 'claimed')) $p 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
    $n = if ($row -is [System.Collections.IDictionary]) { @($row.Values)[0] } elseif ($row) { @($row.PSObject.Properties)[0].Value } else { 0 }
    ([int]$n -gt 0)
}

function Test-SITelemetryContainerNeedsDay {
    <# (3.1.116) Whether a container without an open settings database sends no run-end heartbeat: always -- every container job
       starts with its database named (Start-SIInContainer.ps1 ends the run otherwise), so "not open" is a run that never read its
       settings. Only a test session, which opens none, goes by the state file. #>
    -not (Get-Module -Name Pester)
}

function Test-SITelemetryRunStarted {
    <# PURE. Did the run get past its start checks? No: ExitReason settings-error, or a run context that says NotStarted (the settings
       layer stopped it, a wake-up that failed before its run). Such a run sends its run record and NEVER a heartbeat. #>
    param([AllowNull()]$RunContext, [AllowEmptyString()][AllowNull()][string]$ExitReason)
    if ("$ExitReason" -eq 'settings-error') { return $false }
    -not ($RunContext -and $RunContext.PSObject.Properties['NotStarted'] -and [bool]$RunContext.NotStarted)
}

function Get-SITelemetryEndpoint {
    <# The report address: the setting SI_Telemetry_Endpoint, else '' (= the framework default, Invardia's). Never the job's environment. #>
    $e = @([string]$global:SI_Telemetry_Endpoint) | Where-Object { "$_".Trim() } | Select-Object -First 1
    return "$e".Trim()
}

function Get-SITelemetryInstallKey {
    <# Pro / trial only: the install key from the install's Key Vault (SI-Invardia-InstallKey), read as the runtime
       identity. '' when there is none or it cannot be read -- the install then reports anonymously. Never throws, never
       prints the value.
       -WithReason: @{ Key; Reason } -- Reason says in plain words why there is no key ('' when there is one); it names
       the secret and the vault, never a value.
       -Name: another secret read the same way (Invardia S16: SI-InstallId, the install's lasting id); default the install key. #>
    param([switch]$WithReason, [string]$Name)
    if ($null -eq (Get-SITelemetrySendState)) { $script:SITelemetrySend = New-SITelemetrySendState }
    $name = if ("$Name".Trim()) { "$Name".Trim() } else { (Get-SITelemetrySendState).InstallKeyName }
    $why = ''
    $key = ''
    try {
        # an internal install: the platform Key Vault (signed in by SecurityInsight itself -- auth/SI-PlatformConnect.ps1)
        if ($global:Context -and $global:KV_HighPriv_KeyVaultName) {
            try {
                if (-not (Get-Command -Name Get-SIPlatformSecret -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'auth', 'SI-PlatformConnect.ps1')) }
                $v = [string](Get-SIPlatformSecret -Context $global:Context -Name $name -AsPlainText -ErrorAction Stop 3>$null); if ($v.Trim()) { $key = $v.Trim() }
                else { $why = ('{0} is empty or missing in the platform Key Vault {1}' -f $name, [string]$global:KV_HighPriv_KeyVaultName) }
            } catch { $why = ('{0} could not be read from the platform Key Vault {1}: {2}' -f $name, [string]$global:KV_HighPriv_KeyVaultName, $_.Exception.Message) }
        }
        if (-not $key) {
            if (-not (Get-Command -Name Get-SIVaultName -ErrorAction SilentlyContinue)) {
                $h = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'auth', 'Get-SIVaultName.ps1'); if (Test-Path -LiteralPath $h) { . $h }
            }
            $vault = $null
            if (Get-Command -Name Get-SIVaultName -ErrorAction SilentlyContinue) { try { $vault = Get-SIVaultName -AllowMissing } catch { } }
            elseif ($global:SI_KeyVaultName) { $vault = [string]$global:SI_KeyVaultName }
            if (-not $vault) {
                if (-not $why) { $why = 'the install''s Key Vault is not known to this job (SI_KeyVaultName is not set)' }
            } else {
                if (-not (Get-Command -Name Get-SIKvSecret -ErrorAction SilentlyContinue)) {
                    $h = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'auth', 'Get-SIKvSecret.ps1'); if (Test-Path -LiteralPath $h) { . $h }
                }
                if (Get-Command -Name Get-SIKvSecret -ErrorAction SilentlyContinue) {
                    $kvWarn = $null
                    $v = [string](Get-SIKvSecret -VaultName $vault -SecretName $name -WarningVariable kvWarn -WarningAction SilentlyContinue)
                    $key = $v.Trim()
                    if (-not $key) {
                        $w = (@($kvWarn) | ForEach-Object { [string]$_ } | Select-Object -First 1)
                        $why = $(if ($w) { ('{0} could not be read from the Key Vault {1}: {2}' -f $name, $vault, ($w -replace '^Get-SIKvSecret:\s*', '')) }
                                 else { ('{0} is not in the Key Vault {1}, or this job''s identity may not read secrets there' -f $name, $vault) })
                    }
                } elseif (-not $why) { $why = 'the Key Vault reader (auth\Get-SIKvSecret.ps1) is not available in this job' }
            }
        }
    } catch { $key = ''; if (-not $why) { $why = ('{0} could not be read: {1}' -f $name, $_.Exception.Message) } }
    if ($key) { $why = '' }
    if ($WithReason) { return [pscustomobject]@{ Key = $key; Reason = $why } }
    return $key
}

function Get-SITelemetryVersion {
    <#
        The BUILD LABEL of this install: the stamped build (BUILD.json) as "<display>+<shortCommit>" -- e.g.
        "3.0.0-rc.12+0dc9062" -- so a fleet view tells the builds of one release apart. No BUILD.json: the VERSION file.
        CR2 (Invardia 2026-10-18): this is NOT what Version says on the uplink -- Version is the RELEASE the install runs
        (Get-SITelemetryReleaseVersion; Invardia matches installs to releases by it: the health hold, "who runs V"); the
        label rides as its own field `build` (heartbeat and run report; an optional field, resent without when refused).
    #>
    if ($null -eq (Get-SITelemetrySendState)) { $script:SITelemetrySend = New-SITelemetrySendState }
    try {
        $bj = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'BUILD.json')
        if ([System.IO.File]::Exists($bj)) {
            $j = [System.IO.File]::ReadAllText($bj) | ConvertFrom-Json
            $d = ([string]$j.display).Trim(); $sc = ([string]$j.shortCommit).Trim()
            if ($d) { return $(if ($sc) { '{0}+{1}' -f $d, $sc } else { $d }) }
        }
    } catch { }
    try {
        $f = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'VERSION')
        if ([System.IO.File]::Exists($f)) { return ([System.IO.File]::ReadAllText($f)).Trim() }
    } catch { }
    return ''
}

function Get-SITelemetryReleaseVersion {
    <# The RELEASE this install runs (BUILD.json 'release', stamped by Publish-SIRelease: 3.0.0.<build number>) -- what the
       error catalogue's fixedIn is compared with (#709). Not stamped (an older or a local package): the reported version,
       which never reads as newer than a fix. #>
    if ($null -eq (Get-SITelemetrySendState)) { $script:SITelemetrySend = New-SITelemetrySendState }
    try {
        $bj = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'BUILD.json')
        if ([System.IO.File]::Exists($bj)) {
            $j = [System.IO.File]::ReadAllText($bj) | ConvertFrom-Json
            if ($j.PSObject.Properties['release'] -and "$($j.release)".Trim()) {
                # #1476: the heartbeat, the run reports and Update.installed all take this -- an image-only patch reports its
                # own number (the VERSION its image runs), never the base its stamp may still name
                $rv = ''
                try { $vf = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'VERSION'); if ([System.IO.File]::Exists($vf)) { $rv = ([System.IO.File]::ReadAllText($vf)).Trim() } } catch { $rv = '' }
                return (Resolve-SITelemetryRunningRelease -Release ([string]$j.release) -Running $rv)
            }
        }
    } catch { }
    Get-SITelemetryVersion
}

function Resolve-SITelemetryRunningRelease {
    <# PURE. #1476: the same rule as Resolve-SIRunningRelease (SI-BuildInfo.ps1, not loaded by every caller of this file):
       -Running (the package's VERSION) wins over -Release (BUILD.json 'release') ONLY when it is an image-only patch of it --
       four parts, the same first three, higher. Anything else = -Release unchanged (never higher than what runs). #>
    param([AllowNull()][AllowEmptyString()][string]$Release, [AllowNull()][AllowEmptyString()][string]$Running)
    $r = "$Release".Trim(); $n = "$Running".Trim()
    if ($r -notmatch '^\d{1,6}(\.\d{1,12}){2,3}$' -or $n -notmatch '^\d{1,6}(\.\d{1,12}){3}$') { return $r }
    $p3 = { param($x) (@("$x".Split('.')) | Select-Object -First 3) -join '.' }
    if ((& $p3 $n) -ne (& $p3 $r)) { return $r }
    try { if ([version]$n -gt [version]$r) { return $n } } catch { }
    $r
}

function Get-SITelemetryDocsVersion {
    <# #1264 (framework DOCS-FRESH): the version this install's docs named as live when its package / image was BUILT --
       BUILD.json 'docsVersion' (stamped from docs\REQUIREMENTS.md section 0's marker, engine\_shared\SI-BuildInfo.ps1). Only
       a version (3 or 4 parts of digits) is returned; no BUILD.json, no key or anything else = ''. Never git, never throws.
       -Root: the solution root (default this install's). #>
    param([string]$Root)
    try {
        if (-not "$Root".Trim()) { if ($null -eq (Get-SITelemetrySendState)) { $script:SITelemetrySend = New-SITelemetrySendState }; $Root = (Get-SITelemetrySendState).SIRoot }
        $bj = [System.IO.Path]::Combine($Root, 'BUILD.json')
        if (-not [System.IO.File]::Exists($bj)) { return '' }
        $j = [System.IO.File]::ReadAllText($bj).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop
        if (-not $j.PSObject.Properties['docsVersion']) { return '' }
        $v = $j.docsVersion
        if ($v -isnot [string]) { return '' }
        $v = $v.Trim()
        if ($v -match '^\d{1,6}(\.\d{1,12}){2,3}$') { return $v }
    } catch { }
    ''
}

function Test-SITelemetryReleasedLabel {
    <# PURE. #918 / #919: is -Release (BUILD.json 'release') the label of a RELEASED build? Digits and dots only, 3 or 4 parts --
       3.0.1 (#919, from the next release on) and 3.0.0.202610272235 (before). Empty, a dev / rc / local label, or any letter
       is not. Decided by BUILD.json's release field, never by the number of parts of VERSION. @{ Released; Reason }. #>
    param([AllowNull()][AllowEmptyString()][string]$Release)
    $r = "$Release".Trim()
    if (-not $r) { return [pscustomobject]@{ Released = $false; Reason = 'BUILD.json carries no release (a dev tree, a test VM or a gate''s work folder)' } }
    if ($r -match '^\d+\.\d+\.\d+(\.\d+)?$') { return [pscustomobject]@{ Released = $true; Reason = ('release {0}' -f $r) } }
    [pscustomobject]@{ Released = $false; Reason = ("'{0}' is a dev or pre-release label" -f $r) }
}

function Test-SITelemetryReleasedBuild {
    <# #918: does this install run a RELEASED build? Reads ONLY BUILD.json's 'release' under the solution root (-Root; default
       the root of this file's tree) -- a dev tree has none, whatever its VERSION file says. @{ Released; Reason }. Never throws. #>
    param([string]$Root)
    try {
        if (-not "$Root".Trim()) { if ($null -eq (Get-SITelemetrySendState)) { $script:SITelemetrySend = New-SITelemetrySendState }; $Root = (Get-SITelemetrySendState).SIRoot }
        $bj = [System.IO.Path]::Combine($Root, 'BUILD.json')
        if (-not [System.IO.File]::Exists($bj)) { return [pscustomobject]@{ Released = $false; Reason = 'no BUILD.json (a dev tree, a test VM or a gate''s work folder)' } }
        $j = [System.IO.File]::ReadAllText($bj).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop
        Test-SITelemetryReleasedLabel -Release $(if ($j.PSObject.Properties['release']) { [string]$j.release } else { '' })
    } catch { [pscustomobject]@{ Released = $false; Reason = ('BUILD.json could not be read ({0})' -f $_.Exception.Message) } }
}

function Test-SITelemetryCommunitySendAllowed {
    <# #918 (2026-10-27: 210 "installs" on version 3.0.0 were test runs and dev runs): may a record go out with -AccessCode? Only
       the PUBLIC community code is gated -- an identified install's own key is never refused here. The community code needs a
       RELEASED build (Test-SITelemetryReleasedBuild; -Released overrides it, tests). @{ Allowed; Reason }. #>
    param([AllowNull()][AllowEmptyString()][string]$AccessCode, $Released)
    $community = if (Get-Variable -Name AitUplinkCommunityCode -Scope Script -ErrorAction SilentlyContinue) { [string]$script:AitUplinkCommunityCode } else { 'invardia-community-telemetry-v1' }
    if ("$AccessCode" -ne $community) { return [pscustomobject]@{ Allowed = $true; Reason = 'not the community code' } }
    $rel = if ($null -ne $Released) { [pscustomobject]@{ Released = [bool]$Released; Reason = $(if ($Released) { 'released' } else { 'not a released build' }) } } else { Test-SITelemetryReleasedBuild }
    if ($rel.Released) { return [pscustomobject]@{ Allowed = $true; Reason = $rel.Reason } }
    [pscustomobject]@{ Allowed = $false; Reason = ('not a released build ({0}) -- nothing is sent to the public community uplink' -f $rel.Reason) }
}

function Get-SITelemetryContext {
    <#
        Who and what this install reports as, once per process (cached in $global:SI_TelemetryContext). Every input can be
        injected (tests): -License (a Get-SILicense status), -InstallKey, -GetEnv, -StateDirectory, -Vars (runtime
        identity), -TenantId, -Version. Returns Mode (anonymous | identified), Endpoint, AccessCode, Edition, LicenceState,
        Version, Hosting, RuntimeIdentity, InstallId (anonymous only), TenantId (identified only), StateDirectory.
        The install key is looked up ONLY for a Pro / trial licence, a connected install, or -- an install with no recorded
        edition yet and a Community licence (DATA-SI3-034) -- once, to tell whether it is a Pro install: an install recorded
        as Community that is not connected never touches a Key Vault here.
    #>
    param([AllowNull()]$License, [AllowNull()][AllowEmptyString()][string]$InstallKey, [scriptblock]$GetEnv, [string]$StateDirectory,
          [System.Collections.IDictionary]$Vars, [AllowEmptyString()][string]$TenantId, [string]$Version, [switch]$Refresh,
          # #427: the edition when the caller knows it better than a licence status (the guided install, the updater)
          [ValidateSet('', 'community', 'pro', 'trial')][string]$Edition = '',
          # the ring (Resolve-SIReportedRing): -UpdaterRing = what the updater resolved in this process; -RingFacts = the
          # cfg.InstallState rows (default $global:SI_InstallRingFacts, read by the Pro settings layer at run start);
          # -RingSetting = SI_UpdateRing (default the global); -CommunityRing = config\update.custom.json's ring
          [AllowNull()]$UpdaterRing, [AllowNull()]$RingFacts, [AllowNull()]$RingSetting, [AllowNull()]$CommunityRing,
          # framework §8.4: the install's own links (default: Get-SITelemetryInstallEndpoints) -- identified installs only
          [AllowNull()][object[]]$Endpoints,
          # MAIL-3 (#653): the environment's name (default: Get-SITelemetryEnvironmentName) -- identified installs only
          [AllowNull()][AllowEmptyString()][string]$EnvironmentName,
          # Invardia S16: the install's LASTING id (SI-InstallId) -- identified installs only. Not given: read (only) from the
          # Key Vault the install key comes from -- unless the caller gave -InstallKey, then it gives this too ('' = none)
          [AllowNull()][AllowEmptyString()][string]$LastingInstallId)
    $injected = @($PSBoundParameters.Keys | Where-Object { $_ -ne 'Refresh' }).Count -gt 0
    if (-not $injected -and -not $Refresh -and $global:SI_TelemetryContext) { return $global:SI_TelemetryContext }
    if ($null -eq (Get-SITelemetrySendState)) { $script:SITelemetrySend = New-SITelemetrySendState }

    if (-not $PSBoundParameters.ContainsKey('License')) {
        $License = $null
        if (-not (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue)) {
            $cat = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'engine', 'SI-FeatureCatalog.ps1')
            # Loaded here for this call only (functions dot-sourced in a function vanish when it returns) -- enough: the
            # result is cached.
            if (Test-Path -LiteralPath $cat) { try { . $cat } catch { } }
        }
        if (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue) { try { $License = Get-SILicense 3>$null } catch { $License = $null } }
    }
    $li = Get-SITelemetryLicenceInfo -License $License
    # the edition the opt-in rule reads: the caller's, else the LICENCE's; at a recorded Community install only a licence that counts here
    # (3.1.122, Get-SILicenceHere: the updater's rule). Never "has a database" (both editions have one since 2026-10-18).
    # ON PURPOSE the updater and the reports still differ in one place: a recorded Pro install whose licence is expired, unreadable or missing,
    # and that did not say yes, keeps its update route and its key, and its reports stay not connected (decided 2026-12-25: Invardia watches
    # expired licences on its own side)
    $connEdition = if ($Edition) { $Edition } else { [string]$li.Edition }
    $npTid = $null; $hasTid = $PSBoundParameters.ContainsKey('TenantId')
    $tidHere = { if ($hasTid) { "$TenantId" }
                 elseif (Get-Command -Name Get-SIRunTenantId -ErrorAction SilentlyContinue) { try { [string](Get-SIRunTenantId) } catch { '' } } else { '' } }
    if ($Edition) { $li = [pscustomobject]@{ Edition = $Edition; LicenceState = $li.LicenceState } }
    else {
        # DATA-SI3-034: the edition reported (the EXISTING Edition field, same values) is the install's RECORDED edition
        # (engine\_shared\SI-InstallEdition.ps1) -- never "a database is configured": every install has one since 2026-10-18,
        # so a Community install with a database reported as Pro. A Pro install whose licence could not be read in this run
        # still reports as Pro (fix request 85bd728f) -- by its record, or with no record yet by its install key.
        $recorded = Get-SIRecordedEdition -GetEnv $GetEnv
        # BY DESIGN a recorded community wins over a valid Pro licence: the record decides the edition, the licence only
        # unlocks features. The one-way community -> pro flip on a VALID Pro licence naming this tenant is the data bundle's
        # (cfg.InstallEditionSet by the updater, audited; Invardia's ruling) -- not done here.
        if ($recorded.Edition -eq 'community') {
            if ($li.Edition -ne 'community') { $npTid = & $tidHere; if (-not (Get-SILicenceHere -License $License -TenantId $npTid).Counts) { $connEdition = 'community' } }
            $li = [pscustomobject]@{ Edition = 'community'; LicenceState = $li.LicenceState } }
        elseif ($recorded.Edition -eq 'pro') { if ($li.Edition -eq 'community') { $li = [pscustomobject]@{ Edition = 'pro'; LicenceState = $li.LicenceState } } }
        elseif ($li.Edition -eq 'community') {
            # no record yet (the design's default): pro when the install has an Invardia install key, else the licence's
            $probe = if ($PSBoundParameters.ContainsKey('InstallKey')) { "$InstallKey".Trim() }
                     else { $kp = $null; try { $kp = Get-SITelemetryInstallKey -WithReason } catch { $kp = $null }; if ($kp -is [string]) { $kp.Trim() } elseif ($kp) { "$($kp.Key)".Trim() } else { '' } }
            if ($probe -match '^inv-[^\s]{8,}$') { $li = [pscustomobject]@{ Edition = 'pro'; LicenceState = $li.LicenceState } }
        }
    }
    $hosting = Get-SITelemetryHosting -GetEnv $GetEnv
    $rt = Get-SITelemetryRuntimeIdentity -Hosting $hosting -Vars $Vars
    $key = ''
    # why this install reports anonymously (plain words; never a secret value) -- '' when it is identified
    $anonWhy = ''
    # framework PRO-COMMUNITY-SAME: a Community install that said yes to "Connect this install to Invardia" has its own install
    # key and reports with it, like Pro; without the yes its key is never read (and nothing is sent: Connected below)
    if ($li.Edition -ne 'community' -or (Get-SIInvardiaConnectSetting) -eq $true) {
        if ($PSBoundParameters.ContainsKey('InstallKey')) { $key = "$InstallKey".Trim(); if (-not $key) { $anonWhy = 'no install key was given' } }
        else {
            $kr = Get-SITelemetryInstallKey -WithReason
            if ($kr -is [string]) { $key = $kr.Trim() } else { $key = "$($kr.Key)".Trim(); $anonWhy = [string]$kr.Reason }
            if (-not $key -and -not $anonWhy) { $anonWhy = 'the install key (SI-Invardia-InstallKey) could not be read' }
        }
        if ($key -and $key -notmatch '^inv-[^\s]{8,}$') { $anonWhy = 'the value stored as the install key (SI-Invardia-InstallKey) is not an Invardia install key' }
        if ($key -notmatch '^inv-[^\s]{8,}$') { $key = '' }   # not an Invardia install key: report anonymously, never with it
    } else {
        # (the tenant is asked for only when a Pro licence is there: the sentence depends on it)
        if ($null -eq $npTid -and (Get-SITelemetryLicenceInfo -License $License).Edition -ne 'community') { $npTid = & $tidHere }
        $anonWhy = Get-SITelemetryNoProText -License $License -TenantId "$npTid"
    }
    Initialize-SIAitUplinkScope
    # THE INSTALL KEY GOES ONLY TO INVARDIA (https, invardia.com or a subdomain): a report address set to anything else is
    # used ANONYMOUSLY -- the key never leaves for it -- and said once per process
    $ep = Get-SITelemetryEndpoint
    if ($key -and $ep) {
        $epWhy = Test-SITelemetryEndpointHost -Endpoint $ep
        if ($epWhy) {
            if (-not [bool](Get-Variable -Name SI_TelemetryEndpointWarned -Scope Global -ValueOnly -ErrorAction SilentlyContinue)) {
                Write-Warning ('[telemetry] the report address is not Invardia''s ({0}) -- this install reports to it anonymously; its install key is sent only to Invardia' -f $epWhy)
                $global:SI_TelemetryEndpointWarned = $true
            }
            $key = ''; $anonWhy = 'the report address is not Invardia''s -- the install key is sent only to Invardia'
        }
    }
    $sender = Resolve-AitUplinkSender -Enabled $true -InstallKey $key -Endpoint $ep
    if ($sender.Mode -ne 'anonymous') { $anonWhy = '' }
    $dir = if ("$StateDirectory".Trim()) { $StateDirectory } else { Get-SITelemetryStateDirectory -GetEnv $GetEnv }
    $iid = ''; $tid = ''; $lasting = ''
    if ($sender.Mode -eq 'anonymous') { $iid = Get-SITelemetryInstallId -StateDirectory $dir -GetEnv $GetEnv }
    else {
        $tid = if ($PSBoundParameters.ContainsKey('TenantId')) { $TenantId }
               elseif (Get-Command -Name Get-SIRunTenantId -ErrorAction SilentlyContinue) { try { [string](Get-SIRunTenantId) } catch { '' } } else { '' }
        # Invardia S16: the install's LASTING id (SI-InstallId, made once by the licence knock) -- never the anonymous id
        # above; read only, and '' (no field) when there is none, it cannot be read or it is not a GUID
        $lasting = if ($PSBoundParameters.ContainsKey('LastingInstallId')) { ConvertTo-SIInvardiaInstallId $LastingInstallId }
                   elseif ($PSBoundParameters.ContainsKey('InstallKey')) { '' }
                   else { try { ConvertTo-SIInvardiaInstallId ([string](Get-SITelemetryInstallKey -Name 'SI-InstallId')) } catch { '' } }
    }
    # CR2: Version = the RELEASE this install runs (BUILD.json 'release', 3.0.0.<build number>); not known (a dev run) = the build
    # label, as before. The label itself rides as Build (the wire field `build`).
    $build = Get-SITelemetryVersion
    $ver = if ($PSBoundParameters.ContainsKey('Version')) { $Version } else { Get-SITelemetryReleaseVersion }
    $ring = Get-SITelemetryRing -Edition $li.Edition -BoundParameters $PSBoundParameters -UpdaterRing $UpdaterRing -RingFacts $RingFacts -RingSetting $RingSetting -CommunityRing $CommunityRing
    $ctx = [pscustomobject]@{
        Mode = $sender.Mode; Endpoint = $sender.Endpoint; AccessCode = $sender.AccessCode
        Edition = $li.Edition; LicenceState = $li.LicenceState; Version = $ver; Build = $build; Hosting = $hosting; RuntimeIdentity = $rt
        InstallId = $iid; TenantId = $tid; StateDirectory = $dir; Ring = $ring.Ring; RingSource = $ring.Source
        # Invardia S16: the install's LASTING id (identified only; '' = none -> no field). InstallId above stays the anonymous one.
        LastingInstallId = $lasting
        # why the install reports anonymously ('' when identified) -- said in the run's log by a caller that needs identified
        # (the data health record); never sent
        AnonymousReason = $anonWhy
        # #517: the installed licence's id (identified only; '' when it has no GUID-shaped id)
        LicenceId = $(if ($sender.Mode -ne 'anonymous' -and $License -and (Get-Command -Name ConvertTo-SILicenceIdOrEmpty -ErrorAction SilentlyContinue)) { ConvertTo-SILicenceIdOrEmpty ([string]$License.LicenseId) } else { '' })
        # framework HEARTBEAT-FIELDS (2026-12-07): the verifier's own word for the licence this run read (Valid / Grace /
        # Expired / NotYetValid / Invalid / Missing; '' = none read) and the last day of its grace period (yyyy-MM-dd, '' =
        # none) -- the heartbeat job turns them into LicenceState waiting / unreadable and GraceUntil (Get-SIHeartbeatLicenceFields)
        LicenceStatus = $(if ($License) { [string]$License.Status } else { '' })
        GraceUntil = $(if ($License -and $License.PSObject.Properties['GraceUntil'] -and $License.GraceUntil) { try { ([datetime]$License.GraceUntil).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } catch { '' } } else { '' })
        # framework §8.4: the install's own links -- identified only (an anonymous install never names its addresses)
        Endpoints = $(if ($sender.Mode -eq 'anonymous') { , @() }
                      elseif ($PSBoundParameters.ContainsKey('Endpoints')) { , @(ConvertTo-SITelemetryEndpointList -Items $Endpoints) }
                      else { , @(Get-SITelemetryInstallEndpoints) })
        # MAIL-3 (#653): the web app header's name -- identified only (a name says whose install it is)
        # framework PRO-COMMUNITY-SAME (opt-in): may anything go out at all? A Community install without its yes sends nothing --
        # not even the anonymous report (it carries the install's own id). Pro: connected, as before.
        Connected = [bool](Test-SIInvardiaConnect -Edition $connEdition -HasInstallKey ([bool]$key))
        EnvironmentName = $(if ($sender.Mode -eq 'anonymous') { '' }
                            elseif ($PSBoundParameters.ContainsKey('EnvironmentName')) { ConvertTo-SITelemetryEnvironmentName $EnvironmentName }
                            else { Get-SITelemetryEnvironmentName })
    }
    if (-not $injected) { $global:SI_TelemetryContext = $ctx }
    $ctx
}

function Initialize-SITelemetryLastingInstallId {
    <#
        Invardia 2026-11-01 (S16, answer 2): THE UPLINK JOB MAKES THE LASTING ID WHEN IT IS MISSING, so every identified install
        sends one -- also one whose licence never needed a knock. Called by the heartbeat job (Send-SIHeartbeatTick) on a tick
        it sends. -Context: an IDENTIFIED Get-SITelemetryContext without a LastingInstallId; anything else is returned as it is.
        The id is made by the licence knock's own code (Resolve-SIInvardiaInstallId: a GUID, written to SI-InstallId, read
        back -- an existing value is never rewritten; when the knock and this job make it at once, the kept one wins for both).
        FIRST WRITE WINS: with -ReadVersions { param($Name) } (the versions of SI-InstallId; default: the vault's, over REST)
        the id is the oldest version that holds a GUID, whichever side wrote it.
        Seams: -ReadSecret { param($Name) } / -WriteSecret { param($Name, $Value) }; default: the install's Key Vault (the
        reader the install key comes through; Set-SIAzKeyVaultSecret for the one write) -- never in a test session.
        A vault that cannot be read or written = no id THIS tick (said once per process), never a failure. Returns the context.
    #>
    param($Context, [scriptblock]$ReadSecret, [scriptblock]$WriteSecret, [scriptblock]$ReadVersions)
    try {
        if ($null -eq $Context -or [string]$Context.Mode -ne 'identified') { return $Context }
        # FIRST WRITE WINS: with the vault's versions the id is resolved every tick (the oldest GUID version), so a context
        # that read the newest value is corrected; without them a context that has an id keeps it
        if (-not $ReadVersions -and $ReadSecret -and $WriteSecret -and $Context.PSObject.Properties['LastingInstallId'] -and "$($Context.LastingInstallId)".Trim()) { return $Context }
        if (-not $ReadSecret -or -not $WriteSecret) {
            if (Get-Module -Name Pester) { return $Context }   # a test session never touches a vault without its seams
            # ONE vault for the read and the write: the install's own (the one the knock keeps SI-InstallId in). The read
            # THROWS on anything but "there is none" (Get-SIAzKeyVaultSecret: 404 = $null, 403 / network = an error), so a
            # vault this job cannot read is never taken for an empty one -- an existing id is never overwritten
            if (-not (Get-Command -Name Get-SIVaultName -ErrorAction SilentlyContinue)) {
                $h = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'auth', 'Get-SIVaultName.ps1'); if (Test-Path -LiteralPath $h) { . $h }
            }
            $vault = $null
            if (Get-Command -Name Get-SIVaultName -ErrorAction SilentlyContinue) { try { $vault = Get-SIVaultName -AllowMissing } catch { $vault = $null } }
            if (-not $vault -and $global:SI_KeyVaultName) { $vault = [string]$global:SI_KeyVaultName }
            if (-not $vault -or -not (Get-Command -Name Get-SIAzKeyVaultSecret -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Set-SIAzKeyVaultSecret -ErrorAction SilentlyContinue)) { return $Context }
            $kvGet = ${function:Get-SIAzKeyVaultSecret}; $kvSet = ${function:Set-SIAzKeyVaultSecret}; $kvVers = ${function:Get-SIInvardiaKvInstallIdVersions}
            if (-not $ReadVersions -and $kvVers) { $ReadVersions = { param($n) & $kvVers -VaultName $vault -Name $n }.GetNewClosure() }
            if (-not $ReadSecret) {
                $ReadSecret = { param($n) $s = & $kvGet -VaultName $vault -Name $n -ErrorAction Stop; if (-not $s) { return $null }; [System.Net.NetworkCredential]::new('', $s.SecretValue).Password }.GetNewClosure()
            }
            if (-not $WriteSecret) {
                $WriteSecret = { param($n, $v) $null = & $kvSet -VaultName $vault -Name $n -SecretValue (ConvertTo-SecureString -String $v -AsPlainText -Force) -ErrorAction Stop }.GetNewClosure()
            }
        }
        $id = Resolve-SIInvardiaInstallId -ReadSecret $ReadSecret -WriteSecret $WriteSecret -ReadVersions $ReadVersions
        if (-not $id -and -not [bool](Get-Variable -Name SI_LastingInstallIdWarned -Scope Global -ValueOnly -ErrorAction SilentlyContinue)) {
            $global:SI_LastingInstallIdWarned = $true
            Write-Host '  [telemetry] the install''s lasting id (SI-InstallId) could not be read or kept in the Key Vault -- the Invardia support link''s reports go without it this time'
        }
        $Context | Add-Member -NotePropertyName LastingInstallId -NotePropertyValue $id -Force
    } catch { }
    return $Context
}

function Get-SITelemetryRing {
    <#
        The ring this install reports (Resolve-SIReportedRing, the order the web app's header uses): the updater's ring in
        this process > the updater's recorded state > the ring recorded for the install > SI_UpdateRing > (Community) the
        ring in config\update.custom.json. Each input the caller did not pass is read from where the product keeps it.
        NEVER throws; returns @{ Ring; Source } (Ring $null = not known, left out of the report).
    #>
    param([string]$Edition, [System.Collections.IDictionary]$BoundParameters = @{}, [AllowNull()]$UpdaterRing, [AllowNull()]$RingFacts,
          [AllowNull()]$RingSetting, [AllowNull()]$CommunityRing)
    try {
        $bound = @($BoundParameters.Keys); $has = { param($n) $bound -contains $n }
        if (-not (& $has 'RingFacts')) { $RingFacts = $global:SI_InstallRingFacts }
        if (-not (& $has 'RingSetting')) { $RingSetting = $global:SI_UpdateRing }
        if (-not (& $has 'CommunityRing')) {
            $CommunityRing = $null
            if ($Edition -eq 'community') {
                $file = [System.IO.Path]::Combine((Get-SITelemetrySendState).SIRoot, 'config', 'update.custom.json')
                if (Test-Path -LiteralPath $file) { try { $CommunityRing = ([IO.File]::ReadAllText($file).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop).ring } catch { $CommunityRing = $null } }
            }
        }
        $us = ''; $ir = ''
        if ($RingFacts) {
            $p = { param($n) if ($RingFacts -is [System.Collections.IDictionary]) { if ($RingFacts.Contains($n)) { [string]$RingFacts[$n] } else { '' } } elseif ($RingFacts.PSObject.Properties[$n]) { [string]$RingFacts.$n } else { '' } }
            $us = & $p 'UpdateState'; $ir = & $p 'Ring'
        }
        Resolve-SIReportedRing -UpdaterRing $UpdaterRing -UpdateStateJson $us -InstallRingJson $ir -Setting $RingSetting -CommunityRing $CommunityRing
    } catch { [pscustomobject]@{ Ring = $null; Source = '' } }
}

# =====================================================================================================================
#  The one call: at the run-health END moment
# =====================================================================================================================
function Send-SITelemetryUplink {
    <#
        #517: the default transport. EXACTLY the framework client's post (Send-AitUplink: https only, a credential, the
        X-Ait-Uplink-Code header, one attempt, never throws) -- and it keeps Invardia's answer: a 202 {"supersededBy": "<id>"}
        (framework §12.6b) comes back as SupersededBy, and (#710, Invardia 1.0.488) a 202 {"environmentId": "<id>"} as
        EnvironmentId. Refusals without a network call are Send-AitUplink's own.
        Returns @{ Status; Reason; Sent; SupersededBy; EnvironmentId }; a failed one also HttpStatus (0 = no answer: a timeout, the network)
        and RefusedFields (the field names a refusal carries: { error, fields: [...] }).
    #>
    param([Parameter(Mandatory)][object]$Record, [AllowNull()][string]$Endpoint, [AllowNull()][string]$AccessCode, [int]$TimeoutSec = 5)
    # #918: a build that is not a RELEASE never sends to the PUBLIC community uplink (identified installs are unchanged)
    Initialize-SIAitUplinkScope
    $gate = Test-SITelemetryCommunitySendAllowed -AccessCode $AccessCode
    if (-not $gate.Allowed) { return [pscustomobject]@{ Status = 'skipped'; Reason = $gate.Reason; Sent = $false; SupersededBy = ''; EnvironmentId = '' } }
    if ("$Endpoint" -notmatch '^https://' -or -not "$AccessCode".Trim()) { return (Send-AitUplink -Record $Record -Endpoint $Endpoint -AccessCode $AccessCode -TimeoutSec $TimeoutSec) }
    try {
        $body = $Record | ConvertTo-Json -Depth 6 -Compress
        # an answer that sends it on is not followed: the code would go to that server too
        $answer = Invoke-RestMethod -Uri $Endpoint -Method Post -Headers @{ 'X-Ait-Uplink-Code' = $AccessCode; 'Content-Type' = 'application/json' } -Body $body -TimeoutSec $TimeoutSec -UseBasicParsing -MaximumRedirection 0 -ErrorAction Stop
        # #1540: the identified heartbeat's answer also says the support session state and the level (SUPPORT-ACCESS-1 point 2)
        # -- kept ONLY to CLOSE support access at once when it went down (never to open or raise anything)
        $sup = Get-SISupportFromAnswer $answer
        [pscustomobject]@{ Status = 'ok'; Reason = 'uplink accepted'; Sent = $true; SupersededBy = (Get-SILicenceSupersededFromAnswer $answer); EnvironmentId = (Get-SIInvardiaEnvironmentIdFromAnswer $answer)
                           SupportState = $sup.State; SupportLevel = $sup.Level; SupportSessionId = $sup.SessionId; SupportSessionOpenedUtc = $sup.SessionOpenedUtc }
    } catch {
        $x = Get-SIUplinkRefusal -ErrorRecord $_
        [pscustomobject]@{ Status = 'failed'; Reason = "uplink POST failed: $($_.Exception.Message)"; Sent = $false; SupersededBy = ''; EnvironmentId = ''; HttpStatus = $x.HttpStatus; RefusedFields = $x.Fields; RetryAfterSeconds = $x.RetryAfterSeconds }
    }
}

function Wait-SIStartOffset {
    <# A 15-minute job starts at a random second of its first minute (Invardia 2026-12-19: every install called in the same second).
       Waits 0..-MaxSeconds and returns the seconds; 0 and no wait outside a container job (no CONTAINER_APP_JOB_EXECUTION_NAME),
       or with -Skip (an execution somebody waits for). Never throws. #>
    param([int]$MaxSeconds = 60, [switch]$Skip, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [string]$Execution = [Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))
    if ($Skip -or $MaxSeconds -le 0 -or -not "$Execution".Trim()) { return 0 }
    try { $n = Get-Random -Minimum 0 -Maximum ($MaxSeconds + 1); if ($n -gt 0) { & $Sleep $n }; $n } catch { 0 }
}

function Get-SIUplinkRefusal {
    <# PURE. #1719: what a failed post was -- @{ HttpStatus (0 = no answer); Fields (the names a { "error": "...", "fields": [...] } body
       carries, else none); RetryAfterSeconds (the answer's Retry-After, 0 = none) }. Never throws. #>
    param([AllowNull()]$ErrorRecord)
    $ra = 0
    try {
        $h = $ErrorRecord.Exception.Response.Headers.RetryAfter
        if ($h -and $null -ne $h.Delta) { $ra = [int][Math]::Ceiling($h.Delta.TotalSeconds) } elseif ($h -and $null -ne $h.Date) { $ra = [int][Math]::Ceiling(($h.Date - [DateTimeOffset]::UtcNow).TotalSeconds) }
        if ($ra -lt 0) { $ra = 0 }
    } catch { $ra = 0 }
    $code = 0; $names = @()
    try { if ($ErrorRecord.Exception.PSObject.Properties['Response'] -and $ErrorRecord.Exception.Response) { $code = [int]$ErrorRecord.Exception.Response.StatusCode } } catch { $code = 0 }
    try {
        if ($ErrorRecord.ErrorDetails -and "$($ErrorRecord.ErrorDetails.Message)".Trim()) {
            $b = "$($ErrorRecord.ErrorDetails.Message)" | ConvertFrom-Json -ErrorAction Stop
            if ($b -and $b.PSObject.Properties['fields']) { $names = @($b.fields | Where-Object { $_ -is [string] -and $_ -match '^[A-Za-z][A-Za-z0-9_.\[\]]{0,127}$' }) }
        }
    } catch { $names = @() }
    [pscustomobject]@{ HttpStatus = $code; Fields = $names; RetryAfterSeconds = $ra }
}

function Get-SIHeartbeatRetryPause {
    <# PURE. The seconds before a heartbeat's ONE second try (Invardia 2026-12-19): 30 plus 0-30 random (-Extra), or the Retry-After of a
       429 / 503 when that is longer, at most 5 minutes. -1 = no second try: it would not end before -UntilUtc (no -UntilUtc: a pause of
       more than a minute is not taken). #>
    param([AllowNull()]$Result, [int]$Extra = (Get-Random -Minimum 0 -Maximum 31), [AllowNull()]$UntilUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$TimeoutSec = 30)
    $p = 30 + $Extra
    if ($Result -and $Result.PSObject.Properties['RetryAfterSeconds'] -and [int]$Result.HttpStatus -in 429, 503) { $p = [Math]::Max($p, [int]$Result.RetryAfterSeconds) }
    $p = [Math]::Min(300, $p)
    if ($null -eq $UntilUtc) { if ($p -gt 60) { return -1 } }
    elseif ($NowUtc.AddSeconds($p + $TimeoutSec) -gt [datetime]$UntilUtc) { return -1 }
    $p
}
function Test-SIUplinkRefused {
    <# PURE. #1719: did Invardia REFUSE the record (a 4xx that is not 408 / 429)? A timeout, no answer, a 5xx and "too many requests" say
       nothing about the record's fields. An answer without HttpStatus (a transport of a test) counts as a refusal, as before. #>
    param([AllowNull()]$Result)
    if (-not $Result -or "$($Result.Status)" -eq 'ok') { return $false }
    if (-not $Result.PSObject.Properties['HttpStatus']) { return $true }
    $c = [int]$Result.HttpStatus
    $c -ge 400 -and $c -le 499 -and $c -notin 408, 429
}

function Get-SISupportFromAnswer {
    <# PURE. #1540: from Invardia's heartbeat answer -- support.state ('open' | 'closed') and supportConsent.level ('none' |
       'read' | 'troubleshoot' | 'setup'); '' for anything absent or off those lists (absent is NEVER read as closed). #>
    param([AllowNull()]$Answer)
    $o = [pscustomobject]@{ State = ''; Level = ''; SessionId = ''; SessionOpenedUtc = '' }
    try {
        $get = { param($x, $n) if ($null -eq $x) { $null } elseif ($x -is [System.Collections.IDictionary]) { if ($x.Contains($n)) { $x[$n] } else { $null } } elseif ($x.PSObject.Properties[$n]) { $x.$n } else { $null } }
        $st = ("" + (& $get (& $get $Answer 'support') 'state')).Trim().ToLowerInvariant()
        if ($st -in 'open', 'closed') { $o.State = $st }
        $lv = ("" + (& $get (& $get $Answer 'supportConsent') 'level')).Trim().ToLowerInvariant()
        if ($lv -in 'none', 'read', 'troubleshoot', 'setup') { $o.Level = $lv }
        # SUPPORT-ACCESS-1 point 3: supportConsent.sessionId (a lower-case GUID, else '') + openedUtc of the session open now --
        # kept with this install's own session record, so a closed session reports the id it was opened for
        $sid = ("" + (& $get (& $get $Answer 'supportConsent') 'sessionId')).Trim().ToLowerInvariant()
        if ($sid -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
            $o.SessionId = $sid
            $ou = & $get (& $get $Answer 'supportConsent') 'openedUtc'
            $d = [datetime]::MinValue
            if ($ou -is [datetime]) { $o.SessionOpenedUtc = $ou.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
            elseif ([datetime]::TryParse(("" + $ou), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { $o.SessionOpenedUtc = $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        }
    } catch { }
    $o
}

function Invoke-SILicenceSupersededNotice {
    <#
        #517: Invardia says the installed licence was re-issued (-LicenceId = the newest one). Recorded for the updater's
        licence step, which knocks with currentLicenceId on its next run: -OnSuperseded (tests), else the Pro database this
        run opened ($global:SI_ProSettingsStore, set by the Pro settings layer) -- no second sign-in. One plain line in the
        run's log. NEVER throws; $true when recorded.
    #>
    param([Parameter(Mandatory)][string]$LicenceId, [scriptblock]$OnSuperseded, $NowUtc)
    $done = $false
    try {
        if ($OnSuperseded) { $null = & $OnSuperseded $LicenceId; $done = $true }
        elseif ($global:SI_ProSettingsStore -and (Get-Command -Name Save-SILicenceSupersededMark -ErrorAction SilentlyContinue)) {
            Save-SILicenceSupersededMark -Store $global:SI_ProSettingsStore -LicenceId $LicenceId -NowUtc $NowUtc; $done = $true
        }
    } catch { $done = $false }
    try {
        if ($done) { Write-Host (" [INFO] Invardia has issued a newer licence for this install ({0}); the updater fetches and installs it on its next run." -f $LicenceId) }
        else { Write-Host (" [INFO] Invardia has issued a newer licence for this install ({0}), but this run could not record it for the updater. The installed licence keeps working; the next run tries again." -f $LicenceId) }
    } catch { }
    $done
}

function Get-SITelemetryLogTail {
    <# The lines of this run's own transcript ($global:SI_TranscriptPath, or -Path), read while it is still open (shared
       read) -- the last -Tail lines. Never throws: @() when there is none. #>
    param([string]$Path = [string]$global:SI_TranscriptPath, [int]$Tail = 400)
    try {
        if (-not "$Path".Trim() -or -not [System.IO.File]::Exists($Path)) { return @() }
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try { $sr = New-Object System.IO.StreamReader($fs, $true); $text = $sr.ReadToEnd() } finally { $fs.Dispose() }
        $all = @($text -split "`r?`n")
        if ($all.Count -gt $Tail) { $all = @($all[($all.Count - $Tail)..($all.Count - 1)]) }
        return $all
    } catch { return @() }
}

function Resolve-SITelemetryFailureDetail {
    <#
        The words and the class a run report that did not end ok carries (owner 2026-10-10: most failed reports reached
        Invardia as 'unknown' with the pipeline's summary only, some with no text at all):
          1. the failing STEP's own words + class when the run context carries them (FailedStepError / FailedStepErrorClass
             -- the pipeline runner sets them from the failed step's run log), the summary kept after them;
          2. else the run's own message;
          3. no message -> the run's last log lines (-LogLines, else this run's transcript: Get-SITelemetryLogTail), the
             first error lines of it (Get-SIErrorLines).
        Returns @{ Text; ErrorClass ('' = classify the text); Source = step | message | log | '' }. Never throws.
    #>
    param([AllowNull()]$RunContext, [AllowEmptyString()][string]$ErrorMessage, [AllowEmptyString()][string]$ExitReason, [AllowNull()][string[]]$LogLines)
    $out = [pscustomobject]@{ Text = ''; ErrorClass = ''; Source = '' }
    try {
        $has = { param($n) $RunContext -and $RunContext.PSObject.Properties[$n] -and "$($RunContext.$n)".Trim() }
        $msg = "$ErrorMessage".Trim()
        if (& $has 'FailedStepError') {
            $out.Text = "$($RunContext.FailedStepError)".Trim()
            if ($msg -and $msg -ne $out.Text) { $out.Text = "{0}`n({1})" -f $out.Text, $msg }
            $out.Source = 'step'
            if (& $has 'FailedStepErrorClass') {
                $c = "$($RunContext.FailedStepErrorClass)".Trim().ToLowerInvariant()
                if ((Get-SIErrorClasses) -contains $c -and $c -ne 'unknown') { $out.ErrorClass = $c }
            }
            if (-not $out.ErrorClass) { $out.ErrorClass = Get-SIErrorClass -Message "$($RunContext.FailedStepError)" -ExitReason $ExitReason }
            if ($out.ErrorClass -eq 'unknown' -and $msg) { $c2 = Get-SIErrorClass -Message $msg -ExitReason $ExitReason; if ($c2 -ne 'unknown') { $out.ErrorClass = $c2 } }
            return $out
        }
        if ($msg) { $out.Text = $msg; $out.Source = 'message'; return $out }
        $lines = if ($null -ne $LogLines) { @($LogLines) } else { @(Get-SITelemetryLogTail) }
        $t = Get-SIErrorLines -Lines $lines
        if ($t) { $out.Text = $t; $out.Source = 'log' }
    } catch { }
    $out
}

function Send-SITelemetryRunEnd {
    <#
        Report one engine run (and, once per UTC day, the heartbeat before it). NEVER throws; returns
        @{ Status; Sent; Reason } -- Status: disabled | skipped | halted | ok | failed | error.
          -RunContext    the run-health context (Engine, StartedAt, ShardIndex, FailedStep when the engine recorded it)
          -ExitReason / -ErrorMessage / -AssetCount   what Send-SIRunHealthRow was given
          -Context       a Get-SITelemetryContext result (default: this install's, cached)
          -Transport     { param($Record, $Endpoint, $AccessCode, $TimeoutSec) } -> @{ Status } (default: the framework's
                         Send-AitUplink). The test seam.
          -Now           the clock (tests)
          -HeartbeatCounts { } -> @{ users; guests; devices } for an IDENTIFIED heartbeat (default:
                         Get-SITelemetryHeartbeatCounts, #424). Never called for an anonymous one. The test seam.
        A shard other than the first reports only a run that did not end ok, so a sharded run is one report, not N.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()]$RunContext, [AllowEmptyString()][string]$ExitReason, [AllowEmptyString()][string]$ErrorMessage,
          [long]$AssetCount = -1, $Context, [scriptblock]$Transport, $Now, [scriptblock]$HeartbeatCounts,
          # #427: a failure report from outside an engine run (the install, the updater) carries no heartbeat
          [switch]$NoHeartbeat,
          # #491: the setup report's closed list (default config\setup-catalog.locked.json) -- the test seam
          $SetupCatalog,
          # #517: { param($LicenceId) } when Invardia answers that the installed licence was re-issued (default: recorded for
          # the updater's licence step, Save-SILicenceSupersededMark on the Pro database the run has open) -- the test seam
          [scriptblock]$OnSuperseded,
          # #709: { } -> the capability probe (Get-SICapabilityProbe's shape) for the heartbeat (default: Get-SICapabilityProbe,
          # never in a test session) -- the test seam
          [scriptblock]$CapabilityProbe,
          # #710: { param($EnvironmentId) } when Invardia's answer names an environment id this install has not recorded yet
          # (default: Save-SIInvardiaEnvironmentMark on the Pro database the run has open) -- the test seam
          [scriptblock]$OnEnvironment,
          # framework 8.4: the Pro database a run record that is NOT taken is kept in (cfg.UplinkOutbox; default: the Pro
          # settings store the run has open -- never in a test session) -- the test seam
          [scriptblock]$OutboxInvoke,
          # #1618: the Pro database the setup report's day is read from / recorded in (cfg.InstallState 'SetupReport'); default:
          # the outbox's database outside a test session -- the test seam
          [scriptblock]$SetupDayInvoke,
          # (3.1.116) the Pro database the run-end heartbeat's day is claimed in (Set-SITelemetryRunEndDay), either mode; default: the
          # one the run has open, never in a test session -- the test seam
          [scriptblock]$HeartbeatDayInvoke,
          # #1624: { param($Kql) } -> the engines' newest run-end records { Engine; At; Gaps } for the setup report's
          # Permissions (default: Invoke-SITelemetryLaQuery -- never in a test session) -- the test seam
          [scriptblock]$PermissionRuns)
    $supSeen = ''
    $envSeen = $false
    $keptRun = $false
    $hbDay = $null
    $out = { param($s, $sent, $why) [pscustomobject]@{ Status = $s; Sent = @($sent); Reason = $why; SupersededBy = $supSeen; Kept = [bool]$keptRun } }
    try {
        if (-not (Test-SITelemetryEnabled)) { return (& $out 'disabled' @() 'telemetry is switched off (SI_Telemetry_Enabled)') }
        # an earlier report of this process was not taken: nothing more is SENT from it -- the run record is still built and
        # KEPT in the outbox where the Pro database is open (framework 8.4); without one, nothing is built
        $halted = [bool]$global:SI_TelemetryHalted
        if ($halted -and -not $OutboxInvoke -and -not (Get-SIUplinkOutboxInvoke)) { return (& $out 'halted' @() 'an earlier report in this process was not accepted -- nothing more is sent from it') }
        # A TEST SESSION NEVER SENDS. ~60 suites run engine code that reaches the run-health END record; none of them
        # may report to Invardia or write an install id on the test machine. Pester is never loaded by an engine run.
        # Only a test that hands in its own -Transport (a stub) gets past this line.
        if (-not $Transport -and (Get-Module -Name Pester)) { return (& $out 'skipped' @() 'a test session (Pester is loaded) never sends; pass -Transport to test the sender') }
        if ($null -eq $RunContext) { return (& $out 'skipped' @() 'no run context') }
        $job = Resolve-SITelemetryJob -Engine ([string]$RunContext.Engine) -ReportTemplate ([string]$global:ReportTemplate)
        if (-not $job) { return (& $out 'skipped' @() ("no telemetry job id for engine '{0}'" -f $RunContext.Engine)) }
        $exit = ConvertTo-SITelemetryExitReason $ExitReason
        if (-not $exit) { return (& $out 'skipped' @() ("run-health ExitReason '{0}' is not reported" -f $ExitReason)) }
        $shard = 0; if ($RunContext.PSObject.Properties['ShardIndex']) { $shard = [int]$RunContext.ShardIndex }
        if ($shard -gt 0 -and $exit -eq 'success') { return (& $out 'skipped' @() 'a successful shard other than the first is not reported separately') }
        # a part of a run in parts (a collection's producer before its hand-over, a part's worker) does not report the job's
        # ok: only the execution that knows the whole result does (the one that publishes the collection's records). Its
        # failures and warnings are still reported.
        if ($exit -eq 'success' -and $RunContext.PSObject.Properties['SuppressJobOk'] -and [bool]$RunContext.SuppressJobOk) { return (& $out 'skipped' @() 'a part of a run in parts does not report the job''s ok -- the execution that publishes the whole result does') }

        $nowUtc = if ($Now) { ([datetime]$Now).ToUniversalTime() } else { [datetime]::UtcNow }
        if (-not $Context) { $Context = Get-SITelemetryContext }
        # framework PRO-COMMUNITY-SAME (opt-in): a Community install that did not say yes sends nothing (Test-SIInvardiaConnect)
        if ($Context.PSObject.Properties['Connected'] -and -not [bool]$Context.Connected) { return (& $out 'skipped' @() (Get-SIInvardiaConnectSkipText -What 'no run report')) }
        if (-not $Transport) {
            # #918: a build that is not a RELEASE (no BUILD.json release, a dev or rc label) never sends to the PUBLIC community
            # uplink -- test runs, gate suites, the test VM and dev runs were counted as Community installs. Identified installs
            # (their own key) are unchanged. Said here, before anything is built, so it is never a "not sent" warning.
            $cg = Test-SITelemetryCommunitySendAllowed -AccessCode ([string]$Context.AccessCode)
            if (-not $cg.Allowed) { return (& $out 'skipped' @() $cg.Reason) }
            # #517: SI's sender (Send-SITelemetryUplink) -- the framework client's post, plus Invardia's answer (supersededBy)
            $Transport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) Send-SITelemetryUplink -Record $Record -Endpoint $Endpoint -AccessCode $AccessCode -TimeoutSec $TimeoutSec }
        }
        $anon = ($Context.Mode -eq 'anonymous')
        # framework 8.4: where a run record that is not taken is kept -- identified installs with the Pro database open only
        $obInvoke = $null
        if (-not $anon) { $obInvoke = if ($OutboxInvoke) { $OutboxInvoke } else { Get-SIUplinkOutboxInvoke } }
        if ($halted -and -not $obInvoke) { return (& $out 'halted' @() 'an earlier report in this process was not accepted -- nothing more is sent from it') }
        $lid = if (-not $anon -and $Context.PSObject.Properties['LicenceId']) { [string]$Context.LicenceId } else { '' }
        # framework §8.4: the install's own links (identified heartbeat) and the run-health deep link (identified failed run)
        $eps = @()
        if (-not $anon) { $eps = @(if ($Context.PSObject.Properties['Endpoints']) { @($Context.Endpoints) } else { @(Get-SITelemetryInstallEndpoints) }) }
        $runLink = if ($eps.Count) { Get-SITelemetryRunLink -Endpoints $eps } else { '' }
        # MAIL-3 (#653): the environment's name (identified only; a context built without it carries none)
        $envName = if (-not $anon -and $Context.PSObject.Properties['EnvironmentName']) { [string]$Context.EnvironmentName } else { '' }
        $base = @{ Edition = $Context.Edition; Version = $Context.Version; Hosting = $Context.Hosting; RuntimeIdentity = $Context.RuntimeIdentity
                   LicenceState = $Context.LicenceState; Now = $nowUtc
                   # framework §8.4 / §8.7: EVERY heartbeat and run report carries the install's ring (Invardia judges the update
                   # level against the version approved for it). Not known = left out, never guessed.
                   Ring = $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null }) }
        if ($anon) { $base.Anonymous = $true; $base.InstallId = $Context.InstallId } else { $base.TenantId = $Context.TenantId }

        $durMs = 0L
        if ($RunContext.PSObject.Properties['StartedAt'] -and $RunContext.StartedAt) {
            try { $durMs = [long][Math]::Max(0, ($nowUtc - ([datetime]$RunContext.StartedAt).ToUniversalTime()).TotalMilliseconds) } catch { $durMs = 0L }
        }
        $counts = Get-SITelemetryCounts -Job $job -Count $AssetCount
        $runArgs = @{} + $base
        $runArgs.Job = $job; $runArgs.ExitReason = $exit; $runArgs.DurationMs = $durMs; $runArgs.Counts = $counts
        $step = Get-SITelemetryFailedStep -RunContext $RunContext -ExitReason $exit -Job $job
        if ($exit -ne 'success') {
            # UPLINK-FIX (Invardia, 2026-10-07): a report that did not end ok ALWAYS carries FailedStep + ErrorClass (+ the
            # ErrorText when identified) -- Invardia's signature is built from the three, and an empty one cannot be acted on
            # (customer G 2026-10-07: two fix requests with none of them). No recorded step = 'run' (the run as a whole); no
            # message = a sentence that says so, never an empty text.
            if (-not $step) { $step = 'run' }
            # Telemetry quality (owner 2026-10-10, "use telemetry from si"): the report carries the FAILING STEP's own words
            # and class -- for the pipeline the step's (RunContext.FailedStepError / FailedStepErrorClass, set by the flow
            # runner from the step's own run log), never the pipeline's summary line. No text = the run's last log lines.
            $d = Resolve-SITelemetryFailureDetail -RunContext $RunContext -ErrorMessage $ErrorMessage -ExitReason $exit
            $msg = [string]$d.Text
            if (-not $msg) { $msg = ('{0} ended {1} without an error message (step {2})' -f $job, $exit, $step) }
            # The class is computed from the text here; in anonymous mode the TEXT itself never leaves this function.
            $runArgs.ErrorClass = if ($d.ErrorClass) { [string]$d.ErrorClass } else { Get-SIErrorClass -Message $msg -ExitReason $exit }
            # #532 (framework §12.18): a throttled run is ErrorClass 'throttled', Outcome 'warning' -- never a fix request
            if ($exit -eq 'throttled') { $runArgs.ErrorClass = 'throttled' }
            if (-not $anon) { $runArgs.ErrorMessage = $msg }
        }
        if ($step) { $runArgs.FailedStep = $step }
        # #641: a Risk Analysis run with a report that is NOT COMPLETE (Risk Analysis sets the numbers on its run context):
        # FailedStep ra-report, ErrorClass report-incomplete, the three report counts (numbers only -- the report NAMES stay
        # in the run's log and the database, never in the record) and, identified, the link to the web app's page of the run
        $headCode = ''
        $incN = Get-SITelemetryIncompleteReports -RunContext $RunContext
        if ($null -ne $incN -and $exit -ne 'success') {
            $c2 = @{}; foreach ($k in @($counts.Keys)) { $c2[$k] = $counts[$k] }
            $c2['reportsExpected'] = $incN.Expected; $c2['reportsStored'] = $incN.Stored; $c2['reportsIncomplete'] = $incN.Incomplete
            $counts = $c2; $runArgs.Counts = $counts
            $runArgs.FailedStep = (Get-SITelemetryState).ReportIncompleteStep
            $runArgs.ErrorClass = (Get-SITelemetryState).ReportIncompleteClass
            if ($incN.Link) { $runLink = $incN.Link }
            # #1664 (Invardia run monitor 2d3ec30d, framework 8.16 "every product warning needs a stable code"): the run's ONE
            # stable code -- EXACTLY the code of the record's Reports[0] item (Get-SIReportCauseHeadCode over the same facts and
            # the same hold switch the record's Reports[] are built with below; review B S1). Identified: in front of the text
            # (Invardia takes the first code in the text) and the "First cause" names the same report. Both modes: the run's
            # own Code field (code only, never text -- review B S2).
            $headHold = $false
            try { $headHold = [bool](Resolve-SIUplinkHoldFieldsSwitch -Ring $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null }) -RingUnknownOn:(-not $anon)).On } catch { $headHold = $false }
            $headCode = ''
            try { if ($RunContext.PSObject.Properties['ReportCauses'] -and $RunContext.ReportCauses -and (Get-Command -Name Get-SIReportCauseHeadCode -ErrorAction SilentlyContinue)) { $headCode = [string](Get-SIReportCauseHeadCode -Facts @($RunContext.ReportCauses) -HoldFields:$headHold) } } catch { $headCode = '' }
            # the text says how many, the names are on the page and in the run's log; #709 (identified only): the most severe
            # one's cause in plain words follows -- the report's id already travels in Reports[] (framework 8.16)
            if (-not $anon) {
                $runArgs.ErrorMessage = ('{0} of {1} Risk Analysis report(s) are not complete in this run -- the run''s page lists them' -f $incN.Incomplete, $incN.Expected)
                $head = ''
                try { if ($RunContext.PSObject.Properties['ReportCauses'] -and $RunContext.ReportCauses -and (Get-Command -Name Get-SIReportCauseHeadline -ErrorAction SilentlyContinue)) { $head = Get-SIReportCauseHeadline -Facts @($RunContext.ReportCauses) -HoldFields:$headHold } } catch { $head = '' }
                if ($head) { $runArgs.ErrorMessage += ('. First cause: {0}' -f $head) }
                if ($headCode) { $runArgs.ErrorMessage = '{0}: {1}' -f $headCode, [string]$runArgs.ErrorMessage }
            }
        }
        # 2026-11-20 (Invardia run-monitor alignment gaps, framework 8.16: "every product warning needs a stable code"): a run
        # fault SecurityInsight words itself (Get-SIRunFaultRules) carries its catalogue code -- as a Reports[] item (below)
        # and, identified, in front of the text (Invardia takes the first code in the text before the items' codes, so a run
        # whose items carry other codes still has ONE stable code). Not for a run whose code is already known (FailureCode)
        # nor for a Risk Analysis run with reports not complete (#1664: its first cause report's code is in front, above). Never fatal.
        # 3.1.83: a run whose code is already known (FailureCode) is still read by the rules -- a fault they know is a SECOND
        # item after the known one (deduplicated below), but never put in front of the text: the known code stays the run's
        # one stable code (Invardia takes the first code in the text).
        $runFaultCode = ''
        $runFaultCodes = @()
        $hasFailureCode = [bool]($RunContext.PSObject.Properties['FailureCode'] -and "$($RunContext.FailureCode)".Trim())
        # 3.1.83 R2: a discovery source that did not complete (si-col-0507) -- how many collections in a row (the engine counted
        # it, SI-SourceStreak.ps1 -> $global:SI_SourceHolds; not known = 1): from 3 in a row its code is si-col-0508
        # (held-too-long, a fix request), and the item carries HeldRuns
        $srcHeldRuns = 1
        try { $hr = @(@($global:SI_SourceHolds) | Where-Object { $_ } | ForEach-Object { [int]$_.HeldRuns }); if ($hr.Count) { $srcHeldRuns = [int]($hr | Measure-Object -Maximum).Maximum } } catch { $srcHeldRuns = 1 }
        if ($exit -ne 'success' -and $null -eq $incN) {
            try {
                # review round 2: EVERY code the rules know (Get-SIRunFaultCodes, rule order -- the discovery source's code
                # last, so a specific code its reason carries stays first); the first is the run's code
                $runFaultCodes = @(Get-SIRunFaultCodes -Text $msg | ForEach-Object { if ($_ -eq [string](Get-SIUplinkCausesState).SourceHoldCode) { Get-SISourceHoldCode -HeldRuns $srcHeldRuns } else { $_ } })
                if ($runFaultCodes.Count) { $runFaultCode = [string]$runFaultCodes[0] }
                if ($runFaultCode -and -not $hasFailureCode -and $runArgs.ContainsKey('ErrorMessage') -and [string]$runArgs.ErrorMessage -notmatch '\bsi-[a-z]{2,8}-\d{4}\b') {
                    $runArgs.ErrorMessage = '{0}: {1}' -f $runFaultCode, [string]$runArgs.ErrorMessage
                }
            } catch { $runFaultCode = ''; $runFaultCodes = @() }
        }
        # the steps this run finished well (StepsOk): a later ok report closes the tickets of the steps it lists
        $sok = @(Get-SITelemetryStepsOk -RunContext $RunContext -ExitReason $exit -FailedStep $(if ($runArgs.ContainsKey('FailedStep')) { [string]$runArgs.FailedStep } else { '' }))
        if ($sok.Count) { $runArgs.StepsOk = [string[]]$sok }
        $runRec = New-SITelemetryRunRecord @runArgs
        # #1743 (1), framework UPLINK-CAUSES: the record's class as Invardia's closed list names it (ConvertTo-SIUplinkRunClass) --
        # decided from the failure's own words here, where they are known (an anonymous record never carries them)
        if ($runRec.PSObject.Properties['ErrorClass'] -and "$($runRec.ErrorClass)".Trim() -and (Get-Command -Name ConvertTo-SIUplinkRunClass -ErrorAction SilentlyContinue)) {
            $rcText = '{0} {1}' -f "$msg", $(if ($RunContext.PSObject.Properties['FailedStepError']) { [string]$RunContext.FailedStepError } else { '' })
            try { $runRec.ErrorClass = ConvertTo-SIUplinkRunClass -ErrorClass ([string]$runRec.ErrorClass) -Text $rcText } catch { }
        }
        # #1664 / review B S2: the run's own Code (Invardia's noCodeGap reads it) -- the code only, never text, in both modes
        if ($headCode) { $runRec | Add-Member -NotePropertyName 'Code' -NotePropertyValue $headCode -Force }
        # fix requests 922d624b / 2f73f655: a failure sent with its catalogue code (Send-SITelemetryFailure -Code) carries it as the
        # record's own Code too -- the code only, never text (as the head code above)
        elseif ($RunContext.PSObject.Properties['RecordCode'] -and "$($RunContext.RecordCode)" -match '^si-[a-z]{2,8}-\d{4}$') { $runRec | Add-Member -NotePropertyName 'Code' -NotePropertyValue ([string]$RunContext.RecordCode) -Force }
        # #709 / framework 8.16: every report that failed, did not apply or deviated, with its code and cause (Risk Analysis
        # puts the facts on its run context as ReportCauses). Built here, never fatal: nothing = no Reports.
        $causeItems = @()
        try {
            if ($RunContext.PSObject.Properties['ReportCauses'] -and $RunContext.ReportCauses) {
                # #902: a report held on purpose goes with the hold contract only once Invardia takes it for this ring (REMOVE-ME switch)
                $holdOn = $false
                try { $holdOn = [bool](Resolve-SIUplinkHoldFieldsSwitch -Ring $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null }) -RingUnknownOn:(-not $anon)).On } catch { $holdOn = $false }
                $causeItems = @(ConvertTo-SIUplinkReports -Facts @($RunContext.ReportCauses) -Identified:(-not $anon) -Version (Get-SITelemetryReleaseVersion) -Region (Get-SIUplinkRegion) -HoldFields:$holdOn)
                # #902: the reports held on purpose (information only) -- a number on the run record, the names stay in the log
                $nHeld = @(@($RunContext.ReportCauses) | Where-Object { (Test-SIUplinkFactHeld -Fact $_) -eq 'info' }).Count
                if ($nHeld -gt 0) { $c3 = @{}; foreach ($k in @($counts.Keys)) { $c3[$k] = $counts[$k] }; $c3['reportsHeld'] = [long]$nHeld; $counts = $c3 }
            }
        } catch { $causeItems = @() }
        # SUP-2026-00198: a failure outside a report whose catalogue code is known (Send-SITelemetryFailure -Code: the
        # updater's roll / restore) is its own item, so the record names the code
        try {
            if ($hasFailureCode) {
                # 3.1.83: the item's Detail is the FAILED STEP's own words when the context carries them (Invardia splits the
                # unclassified fix requests by Detail -- the pipeline's summary line would make every step's one request)
                $fcText = if ($RunContext.PSObject.Properties['FailedStepError'] -and "$($RunContext.FailedStepError)".Trim()) { [string]$RunContext.FailedStepError } else { $ErrorMessage }
                $causeItems = @($causeItems) + @(ConvertTo-SIUplinkFailureItem -Code ([string]$RunContext.FailureCode) -Job ([string]$RunContext.Engine) -Step ([string]$RunContext.FailedStep) `
                                                   -Text $fcText -Identified:(-not $anon) -Version (Get-SITelemetryReleaseVersion) -Region (Get-SIUplinkRegion))
            }
        } catch { }
        # 2026-11-20: the run's own fault codes (Get-SIRunFaultCodes above) are items, each once, after a known FailureCode's
        try {
            $srcCodes = @([string](Get-SIUplinkCausesState).SourceHoldCode, [string](Get-SIUplinkCausesState).SourceHoldEscalatedCode)
            $holdOn2 = $false
            try { $holdOn2 = [bool](Resolve-SIUplinkHoldFieldsSwitch -Ring $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null }) -RingUnknownOn:(-not $anon)).On } catch { $holdOn2 = $false }
            foreach ($fc in @($runFaultCodes)) {
                if (-not $fc -or @(@($causeItems) | Where-Object { $_ -and [string]$_.Code -eq $fc }).Count) { continue }
                $fi = @(ConvertTo-SIUplinkFailureItem -Code $fc -Job ([string]$RunContext.Engine) -Step ([string]$step) `
                                                    -Text $msg -Identified:(-not $anon) -Version (Get-SITelemetryReleaseVersion) -Region (Get-SIUplinkRegion))
                # R2: a discovery source's item carries the hold fields (#902 contract: Held, KeptAgeHours not known, HeldRuns)
                if ($fi.Count -and $srcCodes -contains $fc -and $holdOn2) {
                    $c0 = Get-SIUplinkCausesState
                    $fi[0] | Add-Member -NotePropertyName ([string]$c0.HoldFieldHeld) -NotePropertyValue $true -Force
                    $fi[0] | Add-Member -NotePropertyName ([string]$c0.HoldFieldAge) -NotePropertyValue $null -Force
                    $fi[0] | Add-Member -NotePropertyName ([string]$c0.HoldFieldRuns) -NotePropertyValue ([long]$srcHeldRuns) -Force
                }
                $causeItems = @($causeItems) + $fi
            }
        } catch { }
        # 3.1.83 PATH G (framework 8.16: "an unknown failure gets the generic code of its CauseClass until it is given its own"):
        # a run that did not end ok with a KNOWN class and no code of its own carries the generic RUN code of its class
        # (Get-SIRunGenericCode; '' = a class left out on purpose). "No code of its own": no item from a report, a FailureCode
        # or a run-fault rule -- a discovery source's code (si-col-0507 / 0508) does not count (review round 2: the reason's
        # own class still gets its code beside it). The scoped notes (SI_RunNoteCodes, below) are added AFTER and never count:
        # a note is not the failure's code. A Risk Analysis run with reports not complete has its reports' items.
        # R1: SENT ONLY when Test-SIRunGenericCodesOn (one switch, off until Invardia's generic splitting is live). Never fatal.
        try {
            $srcCodes2 = @([string](Get-SIUplinkCausesState).SourceHoldCode, [string](Get-SIUplinkCausesState).SourceHoldEscalatedCode)
            $ownCodes = @(@($causeItems) | Where-Object { $_ -and "$($_.Code)".Trim() -and $srcCodes2 -notcontains [string]$_.Code })
            # #1624: identified installs only -- an anonymous (Community) record never carries a generic item
            if ((Test-SIRunGenericCodesOn) -and -not $anon -and $exit -ne 'success' -and $null -eq $incN -and -not $ownCodes.Count -and $runArgs.ContainsKey('ErrorClass')) {
                $gen = Get-SIRunGenericCode -ErrorClass ([string]$runArgs.ErrorClass) -Text $msg
                if ($gen) {
                    $causeItems = @($causeItems) + @(ConvertTo-SIUplinkFailureItem -Code $gen -Job ([string]$RunContext.Engine) -Step ([string]$step) `
                                                       -Text $msg -Identified:(-not $anon) -Version (Get-SITelemetryReleaseVersion) -Region (Get-SIUplinkRegion))
                }
            }
        } catch { }
        # #1227 (owner 2026-11-12): a SCOPED NOTE of a rule / tier source (the run stayed whole, so it is not a failure of the
        # run) still reaches the run report with its catalogue code -- the monitor shows the code, a fix request opens where
        # the catalogue says so. A code the catalogue does not know is dropped by ConvertTo-SIUplinkFailureItem. Never fatal.
        try {
            foreach ($n in @($global:SI_RunNoteCodes | Where-Object { $_ -and "$($_.Code)".Trim() } | Select-Object -First 10)) {
                $causeItems = @($causeItems) + @(ConvertTo-SIUplinkFailureItem -Code ([string]$n.Code) -Job ([string]$RunContext.Engine) -Step ([string]$n.Step) `
                                                   -Text ([string]$n.Text) -Identified:(-not $anon) -Version (Get-SITelemetryReleaseVersion) -Region (Get-SIUplinkRegion))
            }
        } catch { }
        # #1735: the OTHER records of this run (Send-SITelemetryFailure -Others). One with a catalogue code is an item beside the
        # run's own -- but only when the run's own failure has an item too: Invardia takes the one code it finds as the run's,
        # so another record's code must never stand for a failure that has none. The rest go into the text, without their codes.
        # Identified only for the text. Never fatal.
        try {
            if ($RunContext.PSObject.Properties['OtherRecords'] -and $RunContext.OtherRecords) {
                $hasOwn = [bool]@($causeItems | Where-Object { $_ }).Count
                $also = New-Object System.Collections.Generic.List[string]
                foreach ($o in @($RunContext.OtherRecords | Where-Object { $_ })) {
                    $oi = @(); if ($hasOwn -and "$($o.Code)".Trim()) { $oi = @(ConvertTo-SIUplinkFailureItem -Code ([string]$o.Code) -Job ([string]$RunContext.Engine) -Step ([string]$o.Step) -Text ([string]$o.Text) -Identified:(-not $anon) -Version (Get-SITelemetryReleaseVersion) -Region (Get-SIUplinkRegion)) }
                    if ($oi.Count) { if (-not @($causeItems | Where-Object { $_ -and [string]$_.Code -eq [string]$oi[0].Code -and [string]$_.Report -eq [string]$oi[0].Report }).Count) { $causeItems = @($causeItems) + $oi } }
                    else { $ot = ((([string]$o.Text) -replace '(?i)\bsi-[a-z]{2,8}-\d{4}\b:?', '') -replace '\s+', ' ').Trim(); if ($ot.Length -gt 300) { $ot = $ot.Substring(0, 297) + '...' }; $also.Add(('{0}: {1}' -f $o.Step, $ot)) }
                }
                if ($also.Count -and -not $anon -and $runRec.PSObject.Properties['ErrorText'] -and "$($runRec.ErrorText)".Trim()) { $runRec.ErrorText = '{0} | Also in this run: {1}' -f [string]$runRec.ErrorText, ((ConvertTo-AitUplinkRedacted -Text (@($also | Select-Object -First 8) -join ' | '))) }
            }
        } catch { }
        # a COMPLETE report with more rows than the source counted is a note, not a failure: never in Reports, kept on the
        # run's own record (RunContext.ReportNotes) and said once in the run log
        try {
            if ($RunContext.PSObject.Properties['ReportCauses'] -and $RunContext.ReportCauses) {
                $notes = @(Get-SIUplinkReportNotes -Facts @($RunContext.ReportCauses))
                if ($notes.Count) {
                    $RunContext | Add-Member -NotePropertyName 'ReportNotes' -NotePropertyValue $notes -Force
                    Write-Host ('  Note: {0} complete report(s) returned more rows than the source counted -- nothing is missing, no action ({1}).' -f $notes.Count, ((@($notes | Select-Object -First 5) | ForEach-Object { $_.Report }) -join ', '))
                }
            }
        } catch { }

        $queue = New-Object System.Collections.Generic.List[object]
        $relF = $null
        $hbDue =Test-SITelemetryHeartbeatDue -LastSentDate (Get-SITelemetryLastHeartbeat -StateDirectory $Context.StateDirectory) -NowUtc $nowUtc
        # a halted process sends nothing: no heartbeat and no setup report are built (only the run record, for the outbox)
        if ($halted) { $hbDue = $false }
        # (3.1.116) a run that never got past its start checks says nothing about the install being alive: only its run record goes
        if ($hbDue -and -not (Test-SITelemetryRunStarted -RunContext $RunContext -ExitReason $exit)) { $hbDue = $false }
        # (3.1.116) at most once a day per install: the day is claimed in the database. It cannot be read or written = no heartbeat
        # (the heartbeat job is the sign of life; a later run asks again). A container whose database is not open keeps no day at
        # all, so it sends none either. A machine that keeps its files goes by the file above.
        $hbDay = $null
        if ($hbDue -and -not $NoHeartbeat) {
            $dayInvoke = if ($HeartbeatDayInvoke) { $HeartbeatDayInvoke } else { Get-SIUplinkOutboxInvoke }
            if ($dayInvoke) {
                try { $hbDue = [bool](Set-SITelemetryRunEndDay -Invoke $dayInvoke -NowUtc $nowUtc -Status 'claimed') } catch { $hbDue = $false }
                if ($hbDue) { $hbDay = $dayInvoke }
            } elseif ([string]$Context.Hosting -eq 'container' -and (Test-SITelemetryContainerNeedsDay)) { $hbDue = $false }
        }
        if ($hbDue -and -not $NoHeartbeat) {
            # #424: users / guests / devices, Pro (identified) only. A count that cannot be computed is left out.
            $hbCounts = $null
            if (-not $anon) {
                # a test session never queries a workspace for them: only a handed-in -HeartbeatCounts stub runs there
                try { $hbCounts = if ($HeartbeatCounts) { & $HeartbeatCounts } elseif (-not (Get-Module -Name Pester)) { Get-SITelemetryHeartbeatCounts -NowUtc $nowUtc } }
                catch { $hbCounts = $null }
            }
            # CR3 (#657): the wave and release mode (identified only, behind SI_Telemetry_ReleaseControl) -- never fails the heartbeat
            $relF = $null
            if (-not $anon) { try { $relF = Get-SITelemetryReleaseFields -Context $Context -NowUtc $nowUtc } catch { $relF = $null } }
            # CR4 (#654): the guard mode (identified only): the context's when it carries one (tests), else the rows release
            # control read, else the database it has open, else the guard code's own read (Get-SITelemetryGuardModeWire) --
            # never fails the heartbeat (nothing recorded / not readable = left out)
            $gmWire = $null
            if (-not $anon) { $gmWire = Get-SITelemetryGuardModeWire -Context $Context -Invoke $(if ($relF) { $relF.Invoke } else { $null }) -Rows $(if ($relF) { $relF.Rows } else { $null }) -NowUtc $nowUtc }
            # #709: the capability probe (Capabilities, CiColumns; Licences identified only) -- once per process, never in a
            # test session without -CapabilityProbe, never fails the heartbeat
            $probe = $null
            try { $probe = if ($CapabilityProbe) { & $CapabilityProbe } elseif (-not (Get-Module -Name Pester)) { Get-SICapabilityProbe } } catch { $probe = $null }
            $queue.Add((ConvertTo-SITelemetryWire -Record (New-SITelemetryHeartbeat @base) -Mode $Context.Mode -Counts $hbCounts -Now $nowUtc -Endpoints $eps -LicenceId $lid -EnvironmentName $envName -GuardMode $gmWire `
                            -Wave $(if ($relF) { $relF.Wave } else { $null }) -ReleaseMode $(if ($relF) { $relF.ReleaseMode } else { $null }) -Components $(if ($relF) { $relF.Components } else { $null }) -Evidence $(if ($relF) { $relF.Evidence } else { $null }) -Probe $probe -Build $(if ($Context.PSObject.Properties['Build']) { [string]$Context.Build } else { '' })))
        }
        # #1266: a failure that changed nothing and is tried again (Send-SITelemetryFailure -Retry) carries its Retry object
        $retryIn = if ($exit -ne 'success' -and $RunContext.PSObject.Properties['Retry']) { $RunContext.Retry } else { $null }
        # RUN-MONITOR-STALE-1: the run's own end -- the run context's when it recorded one, else this moment (the run-health END:
        # the run has ended now). Built into the record BEFORE the send, so a kept record goes again with this time.
        $endedIn = $nowUtc
        foreach ($en in 'EndedUtc', 'EndedAt') { if ($RunContext.PSObject.Properties[$en] -and $RunContext.$en) { $endedIn = $RunContext.$en; break } }
        $runWire = ConvertTo-SITelemetryWire -Record $runRec -Mode $Context.Mode -Counts $counts -Now $nowUtc -Link $runLink -LicenceId $lid -EnvironmentName $envName -Reports $causeItems -Build $(if ($Context.PSObject.Properties['Build']) { [string]$Context.Build } else { '' }) -Retry $retryIn -EndedUtc $endedIn
        # #1735: a report that is information only (a run stopped from outside) names no error class and no item
        if ($runWire -and $exit -eq 'success-partial' -and $RunContext.PSObject.Properties['InformationOnly'] -and $RunContext.InformationOnly -eq $true) {
            foreach ($dropName in 'ErrorClass', 'FixKind', 'Reports') { if ($runWire.PSObject.Properties[$dropName]) { $runWire.PSObject.Properties.Remove($dropName) } }
        }
        # #1735: everything this run recorded is a hold -- the outcome 'held', which Invardia keeps as information
        if ($runWire -and $exit -eq 'success-partial' -and $RunContext.PSObject.Properties['Held'] -and $RunContext.Held -eq $true) { $runWire.Outcome = 'held' }
        # #1743 (1), framework UPLINK-CAUSES: a try that SecurityInsight tries again is a WARNING with its Retry; only the last one
        # (willRetry false, or no Retry) is failed
        if ($runWire -and "$($runWire.Outcome)" -eq 'failed' -and $runWire.PSObject.Properties['Retry'] -and $runWire.Retry -and $runWire.Retry.PSObject.Properties['willRetry'] -and $runWire.Retry.willRetry -eq $true) { $runWire.Outcome = 'warning' }
        $queue.Add($runWire)
        # framework 8.4: the run record as it would be sent, taken BEFORE the send (a refused send may strip fields from it) --
        # kept in the outbox when it is not taken. Only where an outbox applies (identified, the Pro database open).
        $runJson = ''
        if ($obInvoke -and $null -ne $runWire) { try { $runJson = ConvertTo-SIUplinkOutboxJson -Record $runWire } catch { $runJson = '' } }
        $runTaken = $false
        $keepRun = { param([string]$Why)
            if ($runTaken -or -not $runJson) { return $false }
            [bool](Add-SIUplinkOutboxRecord -Invoke $obInvoke -Job $job -Json $runJson -Answer $Why -NowUtc $nowUtc) }
        if ($halted) {
            $keptRun = & $keepRun 'not sent: an earlier report of this process was not taken'
            return (& $out 'halted' @() ('an earlier report in this process was not accepted -- nothing more is sent from it{0}' -f $(if ($keptRun) { '; the run report is kept and goes with a later report of the Invardia support link' } else { '' })))
        }
        # #491 / framework §8.7: the setup report (the control list) once a day with the heartbeat -- identified installs only,
        # LAST in the queue so a refused setup report never costs the heartbeat or the run report. SI_Telemetry_SetupControls:
        # all (default, owner 2026-10-18: "telemetry must be on") = every control in the catalog, and when Invardia refuses
        # that report it goes again once with only the minimum list; minimum = only the framework's minimum controls; off = none. Anything that fails here leaves the setup report out, nothing else.
        $setupMinimum = $null
        # #1618 (3.1.86): the heartbeat job sends the setup report once per UTC day from its own reads (SI-HeartbeatJob.ps1,
        # Get-SIHeartbeatSetupPlan) -- this path DEFERS to it: no report once the heartbeat has sent one (it owns it from then)
        # or when one was taken today (cfg.InstallState 'SetupReport', Test-SISetupReportDue). Never two on one day. Without the
        # Pro database (no outbox) nothing can be recorded and the heartbeat sends none: this path sends it as before.
        $setupRunEnd = $true
        $sdInvoke = if ($SetupDayInvoke) { $SetupDayInvoke } elseif (-not (Get-Module -Name Pester)) { $obInvoke } else { $null }
        if ($sdInvoke -and $hbDue -and -not $NoHeartbeat -and -not $anon) {
            try {
                $sdRows = @(& $sdInvoke (Get-SISetupHeartbeatSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                $sdRow = @($sdRows | Where-Object { [string]$(if ($_ -is [System.Collections.IDictionary]) { $_['K'] } else { $_.K }) -eq 'day' })[0]
                $sdJson = if ($sdRow) { [string]$(if ($sdRow -is [System.Collections.IDictionary]) { $sdRow['Txt'] } else { $sdRow.Txt }) } else { '' }
                $setupRunEnd = Test-SISetupReportDue -DayJson $sdJson -NowUtc $nowUtc -By 'run-end'
            } catch { $setupRunEnd = $true }
        }
        if ($hbDue -and -not $NoHeartbeat -and -not $anon -and $setupRunEnd) {
            try {
                $scope = Resolve-SISetupControlScope -Value $global:SI_Telemetry_SetupControls
                if ($scope -ne 'off') {
                    $cat = if ($SetupCatalog) { $SetupCatalog } else { Get-SISetupCatalog }
                    $us = ''; if ($global:SI_InstallRingFacts -and $global:SI_InstallRingFacts.PSObject.Properties['UpdateState']) { $us = [string]$global:SI_InstallRingFacts.UpdateState }
                    $ps = ''; if ($global:SI_InstallRingFacts -and $global:SI_InstallRingFacts.PSObject.Properties['PipelineSchedule']) { $ps = [string]$global:SI_InstallRingFacts.PipelineSchedule }
                    $states = Get-SISetupControlStates -Context $Context -ExitReason $exit -UpdateStateJson $us -NowUtc $nowUtc -PipelineScheduleJson $ps -SecretHandoverJson $(if ($global:SI_InstallRingFacts -and $global:SI_InstallRingFacts.PSObject.Properties['SecretHandover']) { [string]$global:SI_InstallRingFacts.SecretHandover } else { '' })
                    # #1569 / #1624 (UPLINK-SETUP): Permissions + MissingIds while SendPermissions is on (ON since #1624) --
                    # the INSTALL's, never this one engine's: every engine's newest run-end check (SI_RunHealth_CL
                    # PermissionGaps), newest per identity (Get-SISetupPermissionsFromRuns, ONE Log Analytics query; a test
                    # session only through -PermissionRuns). The Get Started steps only while SendGetStarted is on. Each in
                    # its own try: never the report.
                    $permSet = $null
                    try {
                        if ((Get-SISetupUplinkState).SendPermissions) {
                            $permQ = if ($PermissionRuns) { $PermissionRuns } elseif (-not (Get-Module -Name Pester)) { { param($Kql) Invoke-SITelemetryLaQuery -Query $Kql } } else { $null }
                            if ($permQ) { $permSet = Get-SISetupPermissionsFromRuns -RunQuery $permQ }
                        }
                    } catch { $permSet = $null }
                    $gsSteps = $null
                    if ((Get-SISetupUplinkState).SendGetStarted -and $obInvoke) {
                        try {
                            if (-not (Get-Command -Name Get-SISetupSteps -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-SetupSteps.ps1')) }
                            $gsSteps = ConvertTo-SISetupGetStarted -Steps @(Get-SISetupSteps -StateRows @(Read-SISetupStepRows -Invoke $obInvoke) -NowUtc $nowUtc) -Catalog $cat
                        } catch { $gsSteps = $null }
                    }
                    # 3.1.97 (framework HEARTBEAT-FIELDS v14): the install's own resource group, whichever job sends the report
                    $rgName = ''; try { if (-not (Get-Command -Name Get-SIHeartbeatArmScope -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InstallNames.ps1')) }; $rgName = [string](Get-SIHeartbeatArmScope).Rg } catch { $rgName = '' }
                    # #1758 (framework ENDPOINTS 8.9): the install's links, as the heartbeat carries them -- behind the setup report's ring switch
                    $epSetup = @(); try { $epSetup = @(Get-SISetupReportEndpoints -Endpoints @(if ($Context.PSObject.Properties['Endpoints']) { @($Context.Endpoints) } else { @(Get-SITelemetryInstallEndpoints) }) -Ring $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null })) } catch { $epSetup = @() }
                    $setup = New-SISetupReport -Context $Context -Catalog $cat -States $states -Scope $scope -Now $nowUtc -Permissions $permSet -GetStarted $gsSteps -ResourceGroup $rgName -Endpoints $epSetup
                    if ($setup) { $queue.Add($setup) }
                    # 'all' (the default) refused by Invardia goes again ONCE with only the minimum list (below); #1758: so does a
                    # report carrying Endpoints (a bad list refuses the whole report at Invardia)
                    if ($setup -and ($scope -eq 'all' -or $setup.PSObject.Properties['Endpoints'])) { $setupMinimum = New-SISetupReport -Context $Context -Catalog $cat -States $states -Scope 'minimum' -Now $nowUtc }
                }
            } catch { }
        }

        $sent = New-Object System.Collections.Generic.List[string]
        foreach ($w in $queue) {
            if ($null -eq $w) { throw 'the report could not be built (an anonymous report needs its install id)' }
            # CR3: a heartbeat refused WITH the release fields goes again once without them (Send-SITelemetryRecordWithFallback)
            $r = (Send-SITelemetryRecordWithFallback -Record $w -Transport $Transport -Context $Context -TimeoutSec (Get-SITelemetrySendState).TimeoutSec `
                    -Invoke $(if ($relF) { $relF.Invoke } else { $null }) -NowUtc $nowUtc).Result
            # the setup report with every control (SI_Telemetry_SetupControls = all, the default) that Invardia does not take
            # goes again ONCE with only the framework's minimum list -- said once per process; the minimum one decides
            if ("$($r.Status)" -ne 'ok' -and [string]$w.Kind -eq 'setup' -and $setupMinimum) {
                $firstWhy = ConvertTo-AitUplinkRedacted -Text ("$($r.Reason)")
                $r = & $Transport $setupMinimum $Context.Endpoint $Context.AccessCode (Get-SITelemetrySendState).TimeoutSec
                if ("$($r.Status)" -eq 'ok' -and -not $global:SI_SetupControlsFallbackSaid) {
                    $global:SI_SetupControlsFallbackSaid = $true
                    Write-Host ("  Invardia did not take the setup report with every SecurityInsight control ({0}) -- it was sent with the minimum control list instead." -f $firstWhy)
                }
                $setupMinimum = $null
            }
            if ("$($r.Status)" -ne 'ok') {
                # STOP at the first answer that is not ok -- for the rest of this process. No retry in the run. The RUN record,
                # when it was not taken (this one, or the one after a refused heartbeat), is kept in the outbox (framework 8.4)
                $global:SI_TelemetryHalted = $true
                # the heartbeat itself was not taken: the day is given back, a later run tries again
                if ($hbDay -and [string]$w.Kind -eq 'heartbeat') { try { $null = Set-SITelemetryRunEndDay -Invoke $hbDay -NowUtc $nowUtc -Status 'failed' } catch { }; $hbDay = $null }
                $why = ConvertTo-AitUplinkRedacted -Text ("$($r.Reason)")
                $keptRun = & $keepRun $why
                if (-not $global:SI_TelemetryWarned) {
                    $global:SI_TelemetryWarned = $true
                    Write-Warning ("The Invardia support link could not deliver this run's report ({0}). The run is not affected; nothing more is sent from this run{1}. To turn the Invardia support link off, set `$global:SI_Telemetry_Enabled = `$false." -f $why, $(if ($keptRun) { ' -- the run report is kept in this install''s database and goes with a later report of the Invardia support link' } else { '' }))
                }
                return (& $out 'failed' $sent $why)
            }
            if ([object]::ReferenceEquals($w, $runWire)) { $runTaken = $true }
            $sent.Add([string]$w.Kind)
            # #1618: a setup report taken here is recorded for the day (the heartbeat then sends none today)
            if ([string]$w.Kind -eq 'setup' -and $sdInvoke) { try { $null = & $sdInvoke (Get-SISetupReportDoneSql) ([ordered]@{ Value = (New-SISetupReportDayValue -NowUtc $nowUtc -By 'run-end'); By = 'run-end' }) 'reader' } catch { } }
            # #517: Invardia re-issued the installed licence -> recorded ONCE per process for the updater's licence step
            if (-not $supSeen -and $r.PSObject.Properties['SupersededBy']) {
                $sup = ConvertTo-SILicenceIdOrEmpty ([string]$r.SupersededBy)
                if ($sup -and $sup -ne $lid) { $supSeen = $sup; $null = Invoke-SILicenceSupersededNotice -LicenceId $sup -OnSuperseded $OnSuperseded -NowUtc $nowUtc }
            }
            # #710: Invardia names the install's environment (identified only) -> recorded once per process, and only when it
            # is not the id already recorded, for the customer mail's portal link (Send-SIMail)
            if (-not $anon -and -not $envSeen -and $r.PSObject.Properties['EnvironmentId']) {
                try {
                    $eid = ConvertTo-SIInvardiaEnvironmentIdOrEmpty ([string]$r.EnvironmentId)
                    if ($eid) {
                        $envSeen = $true
                        if ($eid -ne (Get-SIInvardiaEnvironmentIdKnown)) { $null = Invoke-SIInvardiaEnvironmentNotice -EnvironmentId $eid -OnEnvironment $OnEnvironment -NowUtc $nowUtc }
                    }
                } catch { }
            }
            if ($w.Kind -eq 'heartbeat') {
                Set-SITelemetryLastHeartbeat -StateDirectory $Context.StateDirectory -NowUtc $nowUtc
                if ($hbDay) { try { $null = Set-SITelemetryRunEndDay -Invoke $hbDay -NowUtc $nowUtc -Status 'sent' } catch { }; $hbDay = $null }
                try {
                    $how = if ($anon) { 'anonymous: no tenant, host name or error text' } else { 'identified by this install''s key' }
                    Write-Host (" [INFO] The Invardia support link sent today's health report ({0}). To turn the Invardia support link off, set `$global:SI_Telemetry_Enabled = `$false." -f $how)
                } catch { }
            }
        }
        return (& $out 'ok' $sent ("sent {0} report(s) ({1})" -f $sent.Count, $Context.Mode))
    } catch {
        # #702 (customer B 2026-10-15): a run that ran out of memory could not even build its report, so Invardia never
        # heard of the failure. Out of memory while preparing: let go of what can be let go and try ONCE more with the run
        # report alone (no heartbeat counts, no setup report -- the smallest report there is). Once per process.
        $prepErr = $_
        # a day claimed for a heartbeat that never went out is given back
        if ($hbDay) { try { $null = Set-SITelemetryRunEndDay -Invoke $hbDay -NowUtc $nowUtc -Status 'failed' } catch { }; $hbDay = $null }
        $isOom = $false; try { $isOom = [bool]((Get-Command -Name Test-SIOutOfMemoryText -ErrorAction SilentlyContinue) -and (Test-SIOutOfMemoryText $prepErr)) } catch { $isOom = $true }
        if ($isOom -and -not $script:SITelemetryOomRetried) {
            $script:SITelemetryOomRetried = $true
            try { [System.GC]::Collect(); [System.GC]::WaitForPendingFinalizers(); [System.GC]::Collect() } catch { }
            $again = @{}; foreach ($k in @($PSBoundParameters.Keys)) { $again[$k] = $PSBoundParameters[$k] }
            $again['NoHeartbeat'] = $true
            try { return (Send-SITelemetryRunEnd @again) } catch { $prepErr = $_ }
        }
        $global:SI_TelemetryHalted = $true
        if (-not $global:SI_TelemetryWarned) {
            $global:SI_TelemetryWarned = $true
            # si-upl-0601: the run record could not be built (data-model/errors.locked.json)
            try { Write-Warning ("The Invardia support link's report could not be prepared (si-upl-0601: {0}). The run is not affected." -f (ConvertTo-AitUplinkRedacted -Text $prepErr.Exception.Message)) } catch { }
        }
        return (& $out 'error' @() ("si-upl-0601: $($prepErr.Exception.Message)"))
    }
}

# =====================================================================================================================
#  #427: failures OUTSIDE an engine run -- the guided install's failed steps and the updater's failures
# =====================================================================================================================
function Send-SITelemetryFailure {
    <#
        Report ONE failure that happened outside an engine run (framework UPLINK-FIX, owner 2026-10-07: every failure a
        product can observe reaches the uplink): -Job install (a guided install step, Job si-install), updater (Job
        si-updater) or datasync (#904: a PART of the data sync that failed while the job completed, Job si-datasync), -Step the step id (FailedStep: the install step id, or download / verify / database / build / roll /
        restore / claim / licence / ...), -ErrorMessage the error. It is a `run` report with Outcome failed, ErrorClass from
        the text, the version, no heartbeat. The SAME rules as an engine run: the telemetry switch is honoured, identified
        with the install key where one is known (the text redacted), anonymous otherwise (no tenant, no host, no text). A
        test session never sends without -Transport. NEVER throws; returns the Send-SITelemetryRunEnd result.
          -Context   a Get-SITelemetryContext result (default: this process's)
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('install', 'updater', 'datasync')][string]$Job, [Parameter(Mandatory)][AllowEmptyString()][string]$Step,
          [AllowEmptyString()][string]$ErrorMessage, $StartedAt, $Context, [scriptblock]$Transport, $Now,
          # the class when the caller KNOWS it (a value of the closed list; anything else is classified from the text)
          [AllowEmptyString()][string]$ErrorClass,
          # ring 1 2026-10-10: something the CUSTOMER must do (a role grant to re-run) -- Outcome warning, never 'failed':
          # the update did not fail. With a customer-config class Invardia shows "needs customer action", no fix request.
          [switch]$CustomerAction,
          # #904: a PART of a job that failed while the job completed (-Job datasync: a part of the data sync) -- Outcome
          # warning, the class and FailedStep of that part; with a product-defect class Invardia opens a fix request
          [switch]$Partial,
          # SUP-2026-00198: the failure's error-catalogue code when the caller KNOWS it (si-upd-0803 a refused roll,
          # si-upd-0804 a failed restore, si-upd-0805 a roll that did not verify) -- sent as the record's Reports[] item
          # (ConvertTo-SIUplinkFailureItem), so Invardia files it under that code and never as 'unknown'
          [AllowEmptyString()][string]$Code,
          # #1266 / framework TRANSIENT-RETRY-1: the failure changed nothing, the install stays on the version it ran and SI's
          # own code tries again -- { transient; priorVersion; priorHealthy; willRetry; cause; attempt } (ConvertTo-SITelemetryRetryWire
          # shapes it). Only the caller that KNOWS this passes it; a real failure never does.
          [AllowNull()]$Retry,
          # #1735: the other records of the same run (@{ Step; Text; Code }) -- one run report, each with a code as an item of it
          [AllowNull()][object[]]$Others = @(),
          # #1735: everything the run recorded is a hold (an older version not installed): Outcome held (Invardia opens nothing for it)
          [switch]$Held,
          # the run's own end, when the caller sends more than one report of it
          $EndedUtc)
    try {
        $st = ("$Step".Trim().ToLowerInvariant() -replace '[^a-z0-9\-]', '-') -replace '^[^a-z]+', ''
        if (-not $st) { $st = 'unknown' }
        $rc = [pscustomobject]@{ Engine = $Job; ShardIndex = 0; StartedAt = $StartedAt; FailedStep = $st }
        if ($null -ne $Retry -and -not $CustomerAction) { $rc | Add-Member -NotePropertyName Retry -NotePropertyValue $Retry }
        if (@($Others | Where-Object { $_ }).Count) { $rc | Add-Member -NotePropertyName OtherRecords -NotePropertyValue @($Others | Where-Object { $_ }) }
        if ($Held) { $rc | Add-Member -NotePropertyName Held -NotePropertyValue $true }
        if ($EndedUtc) { $rc | Add-Member -NotePropertyName EndedUtc -NotePropertyValue $EndedUtc }
        if ("$Code".Trim()) {
            $rc | Add-Member -NotePropertyName FailureCode -NotePropertyValue "$Code".Trim().ToLowerInvariant()
            # fix requests 922d624b / 2f73f655: the record's own Code as well (Send-SITelemetryRunEnd sets it as it does a report's head code)
            $rc | Add-Member -NotePropertyName RecordCode -NotePropertyValue "$Code".Trim().ToLowerInvariant()
            # a registry / platform that did not answer Azure is the platform's, not 'unknown' (the 400 of 2026-10-19)
            if (-not "$ErrorClass".Trim() -and "$ErrorMessage" -match '(?i)connection refused|connection reset|i/o timeout|TLS handshake timeout|no such host|context deadline exceeded|Service Unavailable|Bad Gateway') { $ErrorClass = 'platform-5xx' }
        }
        if ("$ErrorClass".Trim()) { $rc | Add-Member -NotePropertyName FailedStepError -NotePropertyValue "$ErrorMessage"; $rc | Add-Member -NotePropertyName FailedStepErrorClass -NotePropertyValue "$ErrorClass".Trim() }
        $a = @{ RunContext = $rc; ExitReason = $(if ($CustomerAction -or $Partial) { 'success-partial' } else { 'error' }); ErrorMessage = "$ErrorMessage"; NoHeartbeat = $true }
        if ($Context) { $a.Context = $Context }
        if ($Transport) { $a.Transport = $Transport }
        if ($Now) { $a.Now = $Now }
        Send-SITelemetryRunEnd @a
    } catch { [pscustomobject]@{ Status = 'error'; Sent = @(); Reason = "$($_.Exception.Message)" } }
}

function Send-SITelemetryStoppedRun {
    <#
        #1735 / #1743 (1): ONE report of a pipeline run that was stopped from outside -- nobody known stopped it (a run a person
        cancelled on purpose is not this one and sends no class): framework UPLINK-CAUSES (Invardia 2026-12-19) names such a run
        ended-unknown, the product acts. Outcome failed, ErrorClass ended-unknown, its own code si-flow-1224 on the record and in
        front of the text, the step, the run's own end; sent ONCE, by the pipeline runner that saw the run end. NEVER throws.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$RunContext, [Parameter(Mandatory)][AllowEmptyString()][string]$Step, [AllowEmptyString()][string]$RunId = '', $EndedUtc, $Context, [scriptblock]$Transport, $Now)
    try {
        $st = ("$Step".Trim().ToLowerInvariant() -replace '[^a-z0-9\-]', '-') -replace '^[^a-z]+', ''; if (-not $st) { $st = 'run' }
        $txt = 'si-flow-1224: the pipeline run {0}ended because the step {1} was stopped from outside the pipeline (an update, a person or Azure stopped its execution) -- nothing failed in the step itself' -f $(if ("$RunId".Trim()) { "$RunId".Trim() + ' ' } else { '' }), $st
        $rc = [pscustomobject]@{ Engine = 'flow'; ShardIndex = 0; StartedAt = $RunContext.StartedAt; FailedStep = $st; FailedStepError = $txt; FailedStepErrorClass = 'ended-unknown'; RecordCode = 'si-flow-1224'; FailureCode = 'si-flow-1224'
                                 StepsOk = [string[]]@(if ($RunContext.PSObject.Properties['StepsOk']) { $RunContext.StepsOk }) }
        if ($EndedUtc) { $rc | Add-Member -NotePropertyName EndedUtc -NotePropertyValue $EndedUtc }
        $a = @{ RunContext = $rc; ExitReason = 'error'; ErrorMessage = $txt; NoHeartbeat = $true }
        if ($Context) { $a.Context = $Context }
        if ($Transport) { $a.Transport = $Transport }
        if ($Now) { $a.Now = $Now }
        Send-SITelemetryRunEnd @a
    } catch { [pscustomobject]@{ Status = 'error'; Sent = @(); Reason = "$($_.Exception.Message)" } }
}

function Send-SITelemetryJobOk {
    <#
        #1735: ONE ok report of a job outside an engine run (the updater, after an update that ended well): Outcome ok, the steps
        that are right (-StepsOk), the run's own end; no heartbeat. Invardia closes the job's open failure with it, and the
        tickets of the steps it names. The same rules as Send-SITelemetryFailure. NEVER throws.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('updater')][string]$Job, [AllowNull()][string[]]$StepsOk = @(), $StartedAt, $EndedUtc, $Context, [scriptblock]$Transport, $Now)
    try {
        $rc = [pscustomobject]@{ Engine = $Job; ShardIndex = 0; StartedAt = $StartedAt; FailedStep = ''; StepsOk = [string[]]@($StepsOk | Where-Object { $_ }) }
        if ($EndedUtc) { $rc | Add-Member -NotePropertyName EndedUtc -NotePropertyValue $EndedUtc }
        $a = @{ RunContext = $rc; ExitReason = 'success'; ErrorMessage = ''; NoHeartbeat = $true }
        if ($Context) { $a.Context = $Context }
        if ($Transport) { $a.Transport = $Transport }
        if ($Now) { $a.Now = $Now }
        Send-SITelemetryRunEnd @a
    } catch { [pscustomobject]@{ Status = 'error'; Sent = @(); Reason = "$($_.Exception.Message)" } }
}


# =====================================================================================================================
#  CR3 (#657): RELEASE MODE -- the identified heartbeat every 30 minutes for 12 hours after a release that changed engine code
# =====================================================================================================================
function Send-SIReleaseModeReport {
    <#
        One release-mode report, when one is due: an IDENTIFIED heartbeat (users, guests, devices, the guard mode, the wave)
        with releaseMode { version, sinceUtc, untilUtc, everyMinutes } -- counts only, never a name. Due = this install is in
        release mode (the engine fingerprint changed less than 12 hours ago, Get-SIReleaseModeFromFingerprint) AND no report
        of this half hour was sent: the half hour is CLAIMED in the Pro database first (cfg.InstallState 'ReleaseModeReport',
        one statement), so two processes never both send it. The same rules as every report: the telemetry switch, a test
        session never sends without -Transport, the first answer that is not ok stops telemetry for the process. Behind
        SI_Telemetry_ReleaseControl (auto = the confirmed rings only). NEVER throws; returns @{ Status; Reason }:
        sent | disabled | halted | skipped | not-due | failed | error.
          -Invoke          the Pro database seam (required: no database = nothing to read, nothing sent)
          -Context         a Get-SITelemetryContext result (default: this install's)
          -Transport       the test seam (default Send-SITelemetryUplink)
          -HeartbeatCounts { } -> @{ users; guests; devices } (default Get-SITelemetryHeartbeatCounts; never in a test session)
          -Rows            the cfg.InstallState rows (tests; default read through -Invoke)
    #>
    [CmdletBinding()]
    param([scriptblock]$Invoke, $Context, [scriptblock]$Transport, $Now, [scriptblock]$HeartbeatCounts, $Rows)
    $out = { param($s, $why) [pscustomobject]@{ Status = $s; Reason = $why } }
    try {
        if (-not (Test-SITelemetryEnabled)) { return (& $out 'disabled' 'telemetry is switched off (SI_Telemetry_Enabled)') }
        if ($global:SI_TelemetryHalted) { return (& $out 'halted' 'an earlier report in this process was not accepted') }
        if (-not $Transport -and (Get-Module -Name Pester)) { return (& $out 'skipped' 'a test session (Pester is loaded) never sends; pass -Transport to test the sender') }
        if (-not $Invoke -and -not $Rows) { return (& $out 'skipped' 'no Pro database') }
        $nowUtc = if ($Now) { ([datetime]$Now).ToUniversalTime() } else { [datetime]::UtcNow }
        if (-not $Context) { $Context = Get-SITelemetryContext }
        if ($Context.Mode -eq 'anonymous') { return (& $out 'skipped' 'an anonymous install sends no release-mode reports') }
        $rel = Get-SITelemetryReleaseFields -Context $Context -NowUtc $nowUtc -Invoke $Invoke -Rows $Rows
        if (-not $rel.Rows) { return (& $out 'skipped' $rel.Reason) }
        if (-not $rel.ReleaseMode -or $null -eq $rel.ReleaseMode.Value) {
            return (& $out 'not-due' $(if ($rel.ReleaseMode) { 'not in release mode' } elseif ($rel.Reason) { $rel.Reason } else { 'no engine fingerprint is recorded' }))
        }
        $mode = Get-SIReleaseModeFromFingerprint -Fingerprint ([string]$rel.Rows.EngineFingerprint) -NowUtc $nowUtc
        $slot = Get-SIReleaseModeSlot -Mode $mode -NowUtc $nowUtc
        if ($slot -lt 0) { return (& $out 'not-due' 'not in release mode') }
        $claimInvoke = if ($Invoke) { $Invoke } else { $rel.Invoke }
        if (-not $claimInvoke) { return (& $out 'skipped' 'no Pro database to claim the half hour in') }
        if (-not (Invoke-SIReleaseModeClaim -Invoke $claimInvoke -Mode $mode -Slot $slot -NowUtc $nowUtc)) { return (& $out 'not-due' ("the report of this half hour (slot {0}) was sent already" -f $slot)) }
        if (-not $Transport) { $Transport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) Send-SITelemetryUplink -Record $Record -Endpoint $Endpoint -AccessCode $AccessCode -TimeoutSec $TimeoutSec } }

        $base = @{ Edition = $Context.Edition; Version = $Context.Version; Hosting = $Context.Hosting; RuntimeIdentity = $Context.RuntimeIdentity
                   LicenceState = $Context.LicenceState; Now = $nowUtc; Ring = $(if ($Context.PSObject.Properties['Ring']) { $Context.Ring } else { $null }); TenantId = $Context.TenantId }
        $hbCounts = $null
        try { $hbCounts = if ($HeartbeatCounts) { & $HeartbeatCounts } elseif (-not (Get-Module -Name Pester)) { Get-SITelemetryHeartbeatCounts -NowUtc $nowUtc } } catch { $hbCounts = $null }
        $gmWire = $null
        try { if (Get-Command -Name ConvertTo-SIGuardModeWire -ErrorAction SilentlyContinue) { $gmWire = ConvertTo-SIGuardModeWire -Mode (Get-SIGuardModeFromState -Fingerprint ([string]$rel.Rows.EngineFingerprint) -StrictEnd ([string]$rel.Rows.GuardStrictEnd) -NowUtc $nowUtc) } } catch { $gmWire = $null }
        $eps = @(if ($Context.PSObject.Properties['Endpoints']) { @($Context.Endpoints) })
        $lid = if ($Context.PSObject.Properties['LicenceId']) { [string]$Context.LicenceId } else { '' }
        $envName = if ($Context.PSObject.Properties['EnvironmentName']) { [string]$Context.EnvironmentName } else { '' }
        $w = ConvertTo-SITelemetryWire -Record (New-SITelemetryHeartbeat @base) -Mode $Context.Mode -Counts $hbCounts -Now $nowUtc -Endpoints $eps -LicenceId $lid -EnvironmentName $envName `
                -GuardMode $gmWire -Wave $rel.Wave -ReleaseMode $rel.ReleaseMode -Components $rel.Components -Evidence $rel.Evidence -Build $(if ($Context.PSObject.Properties['Build']) { [string]$Context.Build } else { '' })
        if ($null -eq $w) { return (& $out 'error' 'the report could not be built') }
        $s = Send-SITelemetryRecordWithFallback -Record $w -Transport $Transport -Context $Context -TimeoutSec (Get-SITelemetrySendState).TimeoutSec -Invoke $claimInvoke -NowUtc $nowUtc
        if ("$($s.Result.Status)" -ne 'ok') {
            $global:SI_TelemetryHalted = $true
            $why = ConvertTo-AitUplinkRedacted -Text ("$($s.Result.Reason)")
            if (-not $global:SI_TelemetryWarned) {
                $global:SI_TelemetryWarned = $true
                Write-Warning ("The Invardia support link could not deliver the release-mode report ({0}). The run is not affected; nothing more is sent from this run." -f $why)
            }
            return (& $out 'failed' $why)
        }
        try { Write-Host (" [INFO] The Invardia support link sent a release-mode report (release {0}: every {1} minutes until {2}; counts only)." -f $(if ($mode.Version) { $mode.Version } else { 'with engine changes' }), $script:SIReleaseControl.EveryMinutes, (Format-SIGuardStrictUntil $mode.Until)) } catch { }
        & $out 'sent' ("slot {0} of release {1}" -f $slot, $mode.Version)
    } catch {
        & $out 'error' ("$($_.Exception.Message)")
    }
}

function Invoke-SIReleaseModeReportTick {
    <#
        The pipeline runner's call (engine\flow\Invoke-SIJobFlowRun.ps1): at every wake-up (every 5 minutes) and from its
        lock heartbeat during a long run. Asks Send-SIReleaseModeReport at most once every 4 minutes per process. NEVER
        throws; returns its result, or $null when it did not ask.
    #>
    param([scriptblock]$Invoke, [scriptblock]$Transport, $Now, [switch]$Force)
    try {
        $nowUtc = if ($Now) { ([datetime]$Now).ToUniversalTime() } else { [datetime]::UtcNow }
        $last = $global:SI_ReleaseModeTickAt
        if (-not $Force -and $last -and ($nowUtc - [datetime]$last).TotalMinutes -lt $script:SIReleaseControl.CheckMinutes -and $nowUtc -ge [datetime]$last) { return $null }
        $global:SI_ReleaseModeTickAt = $nowUtc
        # #882 -- A RUN OF MANY HOURS: the pipeline runner is ONE process that may live a whole day (it drains the queue and
        # follows each long run). A report that was not accepted halts telemetry for the process (built for a short engine
        # run), so one refused or lost half hour silenced every later release-mode report until the runner ended. In the
        # runner the halt lasts until the NEXT half hour: then the report of that half hour is asked again (the warning is
        # not said again). Still at most one report per half hour (the slot is claimed in the database first).
        $every = [Math]::Max(1, [int]$script:SIReleaseControl.EveryMinutes)
        $slotNow = [long][Math]::Floor(($nowUtc - [datetime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).TotalMinutes / $every)
        if ($global:SI_TelemetryHalted) {
            if ($null -eq $global:SI_ReleaseModeHaltSlot) { $global:SI_ReleaseModeHaltSlot = $slotNow }
            elseif ($slotNow -gt [long]$global:SI_ReleaseModeHaltSlot) { $global:SI_TelemetryHalted = $false; $global:SI_ReleaseModeHaltSlot = $null }
        } else { $global:SI_ReleaseModeHaltSlot = $null }
        $a = @{ Invoke = $Invoke; Now = $nowUtc }
        if ($Transport) { $a.Transport = $Transport }
        $res = Send-SIReleaseModeReport @a
        if ($global:SI_TelemetryHalted -and $null -eq $global:SI_ReleaseModeHaltSlot) { $global:SI_ReleaseModeHaltSlot = $slotNow }
        $res
    } catch { $null }
}
