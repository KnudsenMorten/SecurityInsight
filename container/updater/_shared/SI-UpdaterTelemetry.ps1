#Requires -Version 5.1
<#
    SecurityInsight updater -- #427: EVERY FAILURE OF AN UPDATE RUN REACHES INVARDIA'S UPLINK (framework UPLINK-FIX, owner
    2026-10-07: "every failure a product can observe reaches the uplink: scheduled runs AND guided-install step failures
    AND updater failures (download/verify, database, build, roll, restore, claim/licence refusals)"). Live 2026-10-06/07:
    the 16 PATCH 400 "imageType" roll and the byte[] SID database step were seen only in the job's console.

    During the run each failure is RECORDED with the step it happened in (Add-SIUpdaterFailure); at the end of the run
    (Send-SIUpdaterFailureReports, from Start-SIUpdater.ps1) they are ONE `run` report (#1735; Job si-updater, Outcome failed,
    warning or held, FailedStep = the step, ErrorClass + the error text, the other records as its items), and an update that
    ended well is one ok report through the release's SI-TelemetrySend.ps1
    (Send-SITelemetryFailure). The same rules as every SI report: the telemetry switch is honoured (the Pro Settings page's
    SI_Telemetry_Enabled first, then the job's SI_TELEMETRY_ENABLED); identified with the install key when the Key Vault has
    one, anonymous otherwise (no tenant, no host, no text); no heartbeat. NOTHING HERE EVER FAILS OR SLOWS THE UPDATE.

    Steps (FailedStep): signin, settings, claim, licence, manifest, download, verify, database, templates, build, roll,
    restore, post-roll, template-pack, updater (anything else).

    PS 5.1 and 7.
#>

$script:SIUpdaterTelemetry = @{ Max = 5 }
if ($null -eq $global:SI_UpdaterFailures) { $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object] }

function Resolve-SIUpdaterTelemetryEdition {
    <#
        DATA-SI3-034. The edition the updater's reports carry (the EXISTING Edition field), in order:
          1. the install's RECORDED edition (engine\_shared\SI-InstallEdition.ps1: cfg.InstallState 'Edition', read through
             the updater's database store -- DATA-SI3-030: never the job's environment, never a tag)
          2. no record: 'pro' when the updater has an install key, else 'community'
        Being CONNECTED, or having an install key, never makes a Community install Pro (a connected Community install has
        its own key, framework PRO-COMMUNITY-SAME). -Recorded: a Get-SIRecordedEdition result (default: read now);
        -GetEnv: accepted for the callers, never read. -Store: the database (default the updater's own). 'pro' | 'community'.
    #>
    param([AllowNull()][AllowEmptyString()][string]$InstallKey, $Recorded, [scriptblock]$GetEnv, $Store = $script:SIUpdaterProStore)
    if ($null -eq $Recorded) {
        if (-not (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue)) {
            foreach ($c in @('/si/engine/_shared/SI-InstallEdition.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-InstallEdition.ps1'))) { if (Test-Path -LiteralPath $c) { . $c; break } }
        }
        $Recorded = if (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue) { Get-SIRecordedEdition -Store $Store } else { [pscustomobject]@{ Edition = ''; Source = 'none' } }
    }
    $r = if ($Recorded -and $Recorded.PSObject.Properties['Edition']) { ([string]$Recorded.Edition).Trim().ToLowerInvariant() } else { '' }
    if ($r -in 'pro', 'community') { return $r }
    if ("$InstallKey".Trim()) { return 'pro' }
    'community'
}

function Add-SIUpdaterFailure {
    <# Records one failure of this run (-Step, -Text; -Code its error-catalogue code when the caller knows it, e.g.
       si-upd-0803 -- SUP-2026-00198). The same step and text twice is one failure. Never throws.
       -Transient (#1266, framework TRANSIENT-RETRY-1): the cause, when the CALLER KNOWS the step changed nothing and the next
       update tries it again (arm-409 / image-pull-timeout / queue-start-timeout / ...) -- the report then carries Retry. #>
    param([Parameter(Mandatory)][string]$Step, [AllowEmptyString()][string]$Text, [AllowEmptyString()][string]$Code = '', [AllowEmptyString()][string]$Transient = '')
    try {
        if ($null -eq $global:SI_UpdaterFailures) { $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object] }
        $t = "$Text".Trim()
        foreach ($f in $global:SI_UpdaterFailures) { if ($f.Step -eq $Step -and $f.Text -eq $t) { return } }
        $c = "$Code".Trim().ToLowerInvariant(); if ($c -notmatch '^si-[a-z]{2,8}-\d{4}$') { $c = '' }
        $tr = "$Transient".Trim().ToLowerInvariant(); if ($tr -notmatch '^[a-z0-9-]{1,40}$') { $tr = '' }
        $global:SI_UpdaterFailures.Add([pscustomobject]@{ Step = $Step; Text = $t; Code = $c; Transient = $tr })
    } catch { }
}

# #1266 / framework TRANSIENT-RETRY-1: the network timeouts of a registry pull (the base image's registry answered too late)
$script:SIUpdaterRegistryTimeout = '(?i)(Client\.Timeout exceeded|TLS handshake timeout|i/o timeout|context deadline exceeded|request canceled while waiting for connection)'
$script:SIUpdaterRegistryApi     = '(?i)(https://[^\s"'']+/v2/|mcr\.microsoft\.com)'

function Get-SIUpdaterTransientCause {
    <#
        PURE. #1266: the transient cause of ONE recorded updater failure (-Step, -Text), or '' (a real failure: no Retry). ONLY
        where the failure itself says nothing was changed -- the release's build step says "No job was changed" (it stops BEFORE
        any job is rolled; setup\Invoke-SIContainerUpdate.ps1, 2. BUILD):
          image-pull-timeout   the image build failed on a network timeout to a registry's API ('Get "https://mcr.microsoft.com/v2/":
                               ... Client.Timeout exceeded', 'TLS handshake timeout', 'i/o timeout')
          queue-start-timeout  the image build could not be queued (timed out) -- nothing was built, nothing rolled
        Anything else (a roll, a restore, a failed build of the code itself) is ''. The key-ring 409 is named by its caller
        (Add-SIUpdaterFailure -Transient arm-409), never guessed from a text.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Step, [AllowEmptyString()][AllowNull()][string]$Text)
    $s = "$Step".Trim().ToLowerInvariant(); $t = "$Text"
    if ($s -ne 'build' -or $t -notmatch '(?i)\bNo job was changed\b') { return '' }
    if ($t -match '(?i)could not be queued' -and $t -match '(?i)(timed out|timeout|deadline exceeded)') { return 'queue-start-timeout' }
    if ($t -match $script:SIUpdaterRegistryTimeout -and $t -match $script:SIUpdaterRegistryApi) { return 'image-pull-timeout' }
    ''
}

function Test-SIUpdaterPriorHealthy {
    <#
        PURE. #1266: is the web app healthy on what it runs, AS READ BACK (-App: the container app as ARM gives it, -Revision: its
        latest revision as ARM gives it)? $true = latestReadyRevisionName equals latestRevisionName and that revision's healthState
        is Healthy; $false = read, and not so; $null = not readable (no app, no revision name, no revision) -- never assumed.
    #>
    param($App, $Revision)
    try {
        if (-not $App -or -not $App.PSObject.Properties['properties'] -or -not $App.properties) { return $null }
        $p = $App.properties
        $latest = if ($p.PSObject.Properties['latestRevisionName']) { "$($p.latestRevisionName)".Trim() } else { '' }
        if (-not $latest) { return $null }
        $ready = if ($p.PSObject.Properties['latestReadyRevisionName']) { "$($p.latestReadyRevisionName)".Trim() } else { '' }
        if ($ready -ne $latest) { return $false }
        if (-not $Revision -or -not $Revision.PSObject.Properties['properties'] -or -not $Revision.properties) { return $null }
        $rn = if ($Revision.PSObject.Properties['name']) { "$($Revision.name)".Trim() } else { '' }
        if ($rn -and $rn -ne $latest) { return $null }
        $h = if ($Revision.properties.PSObject.Properties['healthState']) { "$($Revision.properties.healthState)".Trim() } else { '' }
        if (-not $h) { return $null }
        return ($h -eq 'Healthy')
    } catch { return $null }
}

function New-SIUpdaterRetry {
    <# PURE. #1266: the Retry object of a transient updater failure: transient, the version that stays (-PriorVersion; '' = left
       out), priorHealthy ONLY when it was read back (-PriorHealthy $true / $false; $null = left out), willRetry (the next
       scheduled update tries again), the cause. No attempt: Invardia counts the attempts of a job + step itself. -NextTryUtc
       (#1743 (1), RETRY-NEXTTRY-1): when the next try is due, when it is known. #>
    param([Parameter(Mandatory)][string]$Cause, [AllowEmptyString()][AllowNull()][string]$PriorVersion, [AllowNull()]$PriorHealthy, $NextTryUtc)
    $o = [ordered]@{ transient = $true }
    if ("$PriorVersion".Trim()) { $o['priorVersion'] = "$PriorVersion".Trim() }
    if ($PriorHealthy -is [bool]) { $o['priorHealthy'] = [bool]$PriorHealthy }
    $o['willRetry'] = $true
    $o['cause'] = $Cause
    if ($NextTryUtc -is [datetime]) { $o['nextTryUtc'] = $NextTryUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    [pscustomobject]$o
}

function Add-SIUpdaterCustomerAction {
    <#
        Records one thing the CUSTOMER must do (ring 1 2026-10-10, Invardia fix request: the updater may not use its secret
        hand-over key until the updater setup is re-run with its role grants). Reported like a failure, but as what it is:
        Outcome warning (the update did NOT fail), its own error class from the closed list -- one whose FixKind is
        customer-config, so Invardia shows "needs customer action" and opens no fix request -- and the exact command in the
        text. -Class: kv-403 / arm-403 / storage-403 / config-missing / licence-invalid (default kv-403). Never throws.
    #>
    param([Parameter(Mandatory)][string]$Step, [AllowEmptyString()][string]$Text, [string]$Class = 'kv-403')
    try {
        if ($null -eq $global:SI_UpdaterFailures) { $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object] }
        $t = "$Text".Trim()
        foreach ($f in $global:SI_UpdaterFailures) { if ($f.Step -eq $Step -and $f.Text -eq $t) { return } }
        $global:SI_UpdaterFailures.Add([pscustomobject]@{ Step = $Step; Text = $t; Kind = 'customer-action'; Class = $Class })
    } catch { }
}

function Get-SIUpdaterFailures {
    if ($null -eq $global:SI_UpdaterFailures) { return @() }
    @($global:SI_UpdaterFailures.ToArray())
}

# a record of these is never why an update failed: a check of something beside the roll, or work an earlier release left pending
$script:SIUpdaterWarningRecords = @{ Codes = @('si-upd-0808', 'si-upd-0811', 'si-upd-0812', 'si-upd-0814', 'si-upd-0816', 'si-upd-0817', 'si-upd-0821', 'si-upd-0822', 'si-upd-0823', 'si-upd-0824', 'si-upd-0825', 'si-upd-0827', 'si-upd-0832', 'si-upd-0830', 'si-upd-0833', 'si-upd-0834'); Steps = @('updater-wake', 'build-pool', 'database-rights') }
# the steps of the roll itself (its database, templates, build, roll and restore)
$script:SIUpdaterRollSteps = @('database', 'templates', 'build', 'roll', 'restore')

function Test-SIUpdaterFailureWarning {
    <# PURE. Is a recorded failure a WARNING -- reported, but never the cause of a failed update? #>
    param([AllowNull()]$Failure)
    if (-not $Failure) { return $true }
    $w = $script:SIUpdaterWarningRecords
    $c = if ($Failure.PSObject.Properties['Code']) { "$($Failure.Code)".Trim() } else { '' }
    # #1735 / #1743 (5): the build pool that could not be scaled back after the build is a note about its cost, whatever step
    # recorded it -- never the cause of a failed update; so are the two notes about what was found (traffic fixed on an old version, a
    # half move of a job)
    ($c -and $w.Codes -contains $c) -or $w.Steps -contains "$($Failure.Step)" -or "$($Failure.Text)" -match '(?i)\bcould not be scaled back\b|\btraffic was fixed by name\b|\bmove to a producer and workers was seen half done\b'
}

function Get-SIUpdaterRollFailures {
    <# PURE. The failures of THIS roll among -Failures: recorded after the first -Skip ones (what the run held before the roll began), of
       one of the roll's own steps, and no warning. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Failures = @(), [int]$Skip = 0)
    @(@($Failures | Where-Object { $_ }) | Select-Object -Skip $Skip | Where-Object { $script:SIUpdaterRollSteps -contains "$($_.Step)" -and -not (Test-SIUpdaterFailureWarning $_) })
}

function Get-SIUpdaterHoldShort {
    <# PURE. 3.1.121: a HELD update (si-upd-0828 / 0829 / 0831 / 0835) among -Failures as the short text of the update state row, which the
       web app says in full (UpdateStateReader.cs HeldText): 'held <code>', for 0828 with the settings' names -- never a value, never a
       scope -- as many whole names as fit, then '+N'. '' = no hold. At most 88 characters (the row shortens a text over 90). #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Failures = @())
    $f = @(@($Failures | Where-Object { $_ }) | Where-Object { "$($_.Code)" -in @('si-upd-0828', 'si-upd-0829', 'si-upd-0831', 'si-upd-0835') })[-1]
    if (-not $f) { return '' }
    $out = 'held ' + [string]$f.Code
    if ([string]$f.Code -ne 'si-upd-0828' -or "$($f.Text)" -notmatch '\(first: (.+?)\); nothing was changed') { return $out }
    $names = @($Matches[1] -split '\), ' | ForEach-Object { ($_ -replace '\s*\(.*$', '').Trim() } | Where-Object { $_ -match '^[A-Za-z0-9_.:-]{1,80}$' } | Select-Object -Unique)
    $all = $names.Count
    if ("$($f.Text)" -match 'is held: (\d+) value') { $all = [Math]::Max($all, [int]$Matches[1]) }
    $shown = @()
    foreach ($n in $names) { if (($out + ': ' + ((@($shown) + $n) -join ', ')).Length -gt 83) { break }; $shown += $n }
    if (-not $shown.Count) { return $out }
    $out + ': ' + ($shown -join ', ') + $(if ($all -gt $shown.Count) { ' +{0}' -f ($all - $shown.Count) } else { '' })
}

function Get-SIUpdaterFailureCause {
    <#
        PURE. The ONE recorded failure that explains a run that failed: the roll's own (its last one; a restore only when the roll
        recorded nothing else), else the last other failure, a check of the start (sign-in, licence, settings, manifest) after
        those, a customer action last. A warning is never the cause: only warnings = $null (the caller says the exit code).
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Failures = @())
    $real = @(@($Failures | Where-Object { $_ }) | Where-Object { -not (Test-SIUpdaterFailureWarning $_) })
    $act = { param($f) $f.PSObject.Properties['Kind'] -and "$($f.Kind)" -eq 'customer-action' }
    $roll = @($real | Where-Object { $script:SIUpdaterRollSteps -contains "$($_.Step)" })
    foreach ($set in @(
        , @($roll | Where-Object { "$($_.Step)" -ne 'restore' })
        , $roll
        , @($real | Where-Object { -not (& $act $_) -and "$($_.Step)" -notin 'licence', 'claim', 'signin', 'settings', 'manifest', 'updater' })
        , @($real | Where-Object { -not (& $act $_) })
        , $real)) { if (@($set).Count) { return @($set)[-1] } }
    $null
}

function ConvertTo-SIUpdaterRollStep {
    <#
        PURE. The step a failed engine roll stopped in, from the stage the release's setup/Invoke-SIContainerUpdate.ps1 last
        announced ($global:SI_UpdateStage: '2. BUILD', '3. ROLL ...', '4. VERIFY', '5. ROLLBACK'): build | roll | restore.
        Nothing announced (an older release) = roll.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Stage)
    $s = "$Stage"
    if ($s -match '(?i)ROLLBACK|RESTORE') { return 'restore' }
    if ($s -match '(?i)BUILD') { return 'build' }
    'roll'
}

function Get-SIUpdaterClaimFailure {
    <# PURE. The install key claim's result as a failure text, or '' when it is not one (bundle / present / claimed /
       held / off / waiting / network are not refusals; forbidden / conflict / invalid / error are). #>
    param($Claim)
    if (-not $Claim) { return '' }
    $a = "$($Claim.Action)"
    if ($a -in @('forbidden', 'conflict', 'invalid', 'error')) { return ("install key claim {0}: {1}" -f $a, "$($Claim.Reason)") }
    ''
}

function Get-SIUpdaterLicenceFailure {
    <# PURE. The licence request's result as a failure text, or '' (refused / rejected / invalid / error are failures). #>
    param($Result)
    if (-not $Result) { return '' }
    $a = "$($Result.Action)"
    if ($a -in @('refused', 'rejected', 'invalid', 'error')) { return ("licence request {0}: {1}" -f $a, "$($Result.Message)") }
    ''
}

function Test-SIUpdaterTelemetryOn {
    <#
        PURE. The telemetry switch for the updater's reports: the Pro Settings page's SI_Telemetry_Enabled (-Settings, a
        Read-SIProSolutionSettings result) when it is set, else ON (also its safe value when the database cannot be read: a
        control switch, failSafe on). DATA-SI3-B011: never the job's environment -- -EnvValue is accepted and never read.
    #>
    param($Settings, [AllowEmptyString()][AllowNull()][string]$EnvValue)
    $v = $null
    if ($Settings -and $Settings.PSObject.Properties['Values'] -and $Settings.Values -and $Settings.Values.ContainsKey('SI_Telemetry_Enabled')) { $v = $Settings.Values['SI_Telemetry_Enabled'] }
    foreach ($x in @($v)) {
        if ($null -eq $x) { continue }
        if ($x -is [bool]) { return $x }
        $s = ([string]$x).Trim().Trim('$').ToLowerInvariant()
        if (-not $s) { continue }
        return -not ($s -in @('false', '0', 'off', 'no', 'disabled'))
    }
    $true
}

function Get-SIUpdaterReportedVersion {
    <# The version this updater run reports to Invardia: the ENGINE release the install runs at the end of the run
       ($global:SI_UpdaterEngineVersion -- set when the run read what runs, and moved to the new release the moment a roll
       succeeded), '' when not known (the reports then carry the updater image's own release, as before). #>
    $v = "$global:SI_UpdaterEngineVersion".Trim()
    if ($v -match '^[0-9][0-9A-Za-z.+-]{0,49}$') { return $v }
    ''
}

function Get-SIUpdaterBuildErrorClass {
    <#
        PURE. #1735: the error class of a failed image build (step build) that the general classifier calls 'unknown', from the
        words Azure and the registry really used; '' = the text says nothing it knows (the class then stays 'unknown').
          arm-403         Azure or the registry refuses: no right, sign-in refused (HTTP 401 / 403, 'denied: requested access',
                          'unauthorized: authentication required'), registry builds not permitted in the subscription
                          (TasksOperationsNotAllowed), a policy or a lock
          mi-unavailable  no access token for the registry
          platform-timeout the build ran past its time, or the registry did not answer in time
          platform-5xx    the registry ended the build itself (status Error), its build pool is not ready, a name that does not
                          resolve, a connection that broke off
          platform-quota  #1735 / #1743 (1): the Azure quota of the customer's own subscription is used up (live at Invardia
                          2026-12-19; until 3.1.106 it stayed 'unknown') -- the customer acts
    #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $t = "$Text"
    if ($t -match '(?i)\bquota\b|QuotaExceeded') { return 'platform-quota' }
    if ($t -match '(?i)\bno access token for the registry\b') { return 'mi-unavailable' }
    if ($t -match '(?i)TasksOperationsNotAllowed|\bACR Tasks requests\b.*\bnot permitted\b|RequestDisallowedByPolicy|\bScopeLocked\b|\bHTTP 40[13]\b|\bdenied: requested access\b|\bunauthorized: authentication required\b|\bAuthorizationFailed\b|\bor this identity cannot read it\b') { return 'arm-403' }
    if ($t -match '(?i)\bdid not succeed \(Timeout\b|\bcontext deadline exceeded\b') { return 'platform-timeout' }
    if ($t -match '(?i)\bdid not succeed \(Error\b|\bHTTP 5\d\d\b|\bbuild pool could not be scaled up\b|\bagent pool\b.*\bnot (ready|available)\b|Temporary failure in name resolution|\bno such host\b|\bno answer: |\bunexpected EOF\b|\bUnable to load the service index\b') { return 'platform-5xx' }
    ''
}

function Get-SIUpdaterFailureCode {
    <# PURE. The catalogue code of a recorded failure: its own, else the first one its text names, else ''. #>
    param([AllowNull()]$Failure)
    if (-not $Failure) { return '' }
    $c = if ($Failure.PSObject.Properties['Code']) { "$($Failure.Code)".Trim().ToLowerInvariant() } else { '' }
    if ($c) { return $c }
    $m = [regex]::Match("$($Failure.Text)", '(?i)\bsi-[a-z]{2,8}-\d{4}\b')
    if ($m.Success) { return $m.Value.ToLowerInvariant() }
    ''
}

# an older version that was not installed, or updates that wait because the installed version is not known: a hold, never a failure
$script:SIUpdaterHoldCodes = @('si-upd-0809', 'si-upd-0810')

function Test-SIUpdaterInstalledOnly {
    <#
        PURE. #1735: the release IS installed (this run applied it) and a later step did not finish -- never a failed update.
        NOT when the run could not prove what answers now (-NotProven: an older revision still answers, an image digest that did
        not read back): that stays a failure.
    #>
    param([int]$ExitCode, [AllowEmptyString()][AllowNull()][string]$Applied = $global:SI_UpdaterApplied, [bool]$NotProven = [bool]$global:SI_UpdaterNotProven)
    $ExitCode -ne 0 -and [bool]"$Applied".Trim() -and -not $NotProven
}

function Get-SIUpdaterUncheckedText {
    <# PURE. #1735: a release that is installed with a step not finished, in a run that never got to the check that only the new
       version answers: that must be SAID -- a thing nobody checked may not read like a thing that is fine. '' = it was checked.
       (An older version that is PROVEN to answer is a failed run, never this text.) #>
    param([bool]$Checked = [bool]$global:SI_UpdaterRevisionsChecked)
    if ($Checked) { '' } else { '; it was not checked that only the new version answers -- the next update run checks it' }
}

function New-SIUpdaterRunReport {
    <#
        PURE. #1735: the ONE run report of an update run, from what it recorded (-Failures) and how it ended (-ExitCode):
        @{ Main; Others; Outcome } or $null (it ended well and recorded nothing).
          Outcome failed   the run failed -- ALWAYS, also when it recorded only warnings or customer actions (Main then says the
                           exit code); Main = the failure that explains it (Get-SIUpdaterFailureCause, as the tracked run says it);
                  warning  the run ended 0 -- whatever the records are: the update did not fail; or the release is installed and a
                           later step did not finish (-InstalledOnly);
                  held     the run ended 0 and everything it recorded is a hold (an older version not installed).
        -Step: the step the run was in (a failed run that recorded no cause).
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Failures = @(), [int]$ExitCode = 0, [bool]$InstalledOnly = $false, [AllowEmptyString()][string]$Step = '')
    $all = @($Failures | Where-Object { $_ })
    $isAct = { param($f) $f.PSObject.Properties['Kind'] -and "$($f.Kind)" -eq 'customer-action' }
    $isHold = { param($f) $script:SIUpdaterHoldCodes -contains (Get-SIUpdaterFailureCode $f) }
    $notAct = @($all | Where-Object { -not (& $isAct $_) })
    $main = $null; $outcome = 'warning'
    if ($ExitCode -ne 0) {
        $main = Get-SIUpdaterFailureCause -Failures $notAct
        if (-not $main) {
            $st = if ("$Step".Trim()) { "$Step".Trim() } else { 'updater' }
            $main = [pscustomobject]@{ Step = $st; Text = $(if ($InstalledOnly) { 'the release is installed, but the step {0} did not finish (exit code {1})' -f $st, $ExitCode } else { 'the update run ended with exit code {0}' -f $ExitCode }) }
        }
        if (-not $InstalledOnly) { $outcome = 'failed' }
    } else {
        if (-not $all.Count) { return $null }
        # a record with a code of its own first (the report is filed under it), a customer action last
        $plain = @($notAct | Where-Object { -not (& $isHold $_) })
        $coded = @($plain | Where-Object { Get-SIUpdaterFailureCode $_ })
        $main = if ($coded.Count) { $coded[0] } elseif ($plain.Count) { $plain[0] } elseif ($notAct.Count) { $notAct[0] } else { $all[0] }
        if (-not @($all | Where-Object { -not (& $isHold $_) }).Count) { $outcome = 'held' }
    }
    [pscustomobject]@{ Main = $main; Others = @($all | Where-Object { -not [object]::ReferenceEquals($_, $main) }); Outcome = $outcome }
}

# ---- #1735: what the updater keeps between its runs about its own reports (cfg.InstallState 'UpdaterReport') ------------
$script:SIUpdaterReportMemory = @{ Row = 'UpdaterReport'; Tag = 'si-updater-report'; RepeatHours = 22; GoneMinutes = 60; NightRepeatHours = 167; NightGoneMinutes = 2880; MaxCauses = 6; MaxSteps = 8
                                   Epoch = [datetime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc) }

function ConvertFrom-SIUpdaterReportMemory {
    <#
        PURE. The kept value -> @{ Failed; Steps; Causes }: Failed = a run was reported as failed and no ok since; Steps = the steps
        reported as failed or as a warning since the last ok that named them; Causes = cause -> @{ Said; Seen } (minutes since
        2026-01-01). Shape: <0|1>;<step,step>;<cause:said:seen,...>. Anything else = nothing kept.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $o = [pscustomobject]@{ Failed = $false; Steps = (New-Object System.Collections.Generic.List[string]); Causes = @{} }
    $p = "$Value".Trim().Split(';')
    if ($p.Count -ne 3 -or $p[0] -notin '0', '1') { return $o }
    $o.Failed = ($p[0] -eq '1')
    foreach ($s in $p[1].Split(',')) { if ($s -cmatch '^[a-z][a-z0-9\-]{0,31}$' -and -not $o.Steps.Contains($s)) { $o.Steps.Add($s) } }
    foreach ($c in $p[2].Split(',')) { if ($c -cmatch '^([0-9a-f]{8}):(\d{1,8}):(\d{1,8})$') { $o.Causes[$Matches[1]] = [pscustomobject]@{ Said = [int]$Matches[2]; Seen = [int]$Matches[3] } } }
    $o
}

function ConvertTo-SIUpdaterReportMemory {
    <# PURE. The value to keep (at most 400 characters; -CausesOnly: at most 256, a tag's length). #>
    param([Parameter(Mandatory)]$Memory, [switch]$CausesOnly)
    $m = $script:SIUpdaterReportMemory
    $causes = @($Memory.Causes.GetEnumerator() | Sort-Object { $_.Value.Seen } -Descending | Select-Object -First $m.MaxCauses | ForEach-Object { '{0}:{1}:{2}' -f $_.Key, $_.Value.Said, $_.Value.Seen })
    $steps = if ($CausesOnly) { @() } else { @($Memory.Steps | Select-Object -Last $m.MaxSteps | Where-Object { $_.Length -le 22 }) }
    '{0};{1};{2}' -f $(if ($Memory.Failed -and -not $CausesOnly) { 1 } else { 0 }), ($steps -join ','), ($causes -join ',')
}

function Get-SIUpdaterCauseKey {
    <# PURE. The key of one cause: its step, its code and its text without what differs from check to check (ids, times, counts,
       execution names) -- and whether it failed the run (a warning that becomes a failure is said at once). #>
    param([Parameter(Mandatory)]$Failure, [bool]$Failed = $false)
    $t = "$($Failure.Text)".ToLowerInvariant() -replace '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', '#' -replace '\b(ca?j?-[a-z0-9-]+?)-(?=[a-z0-9]*\d)[a-z0-9]{6,12}\b', '$1' -replace '\d+', '#' -replace '\s+', ' '
    $h = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes(('{0}|{1}|{2}|{3}' -f [int]$Failed, $Failure.Step, (Get-SIUpdaterFailureCode $Failure), $t.Trim()))), 0, 4) -replace '-', '').ToLowerInvariant() } finally { $h.Dispose() }
}

function Select-SIUpdaterNewCauses {
    <#
        PURE but for -Memory, which it brings up to date. #1735 gap 14: a lasting fault of the 15-minute check is reported once per
        cause per 22 hours; the first time always at once; a cause not seen for an hour is gone, and new when it comes back.
        Every other run (-Night: a nightly update, one on order) says the same cause once, and again after seven days; there a cause
        is gone when no run met it for two days. Returns the causes to report now.
    #>
    param([AllowEmptyCollection()][object[]]$Failures = @(), [Parameter(Mandatory)]$Memory, [bool]$Failed = $false, [Parameter(Mandatory)][datetime]$NowUtc, [switch]$Night)
    $m = $script:SIUpdaterReportMemory
    $now = [int][Math]::Floor(($NowUtc.ToUniversalTime() - $m.Epoch).TotalMinutes)
    $gone = $(if ($Night) { $m.NightGoneMinutes } else { $m.GoneMinutes }); $again = 60 * $(if ($Night) { $m.NightRepeatHours } else { $m.RepeatHours })
    foreach ($k in @($Memory.Causes.Keys)) { $c = $Memory.Causes[$k]; if ($now - $c.Seen -gt $m.NightGoneMinutes -and $now - $c.Said -ge 0) { $Memory.Causes.Remove($k) } elseif ($c.Said -gt $now + 5) { $Memory.Causes.Remove($k) } }
    foreach ($f in @($Failures | Where-Object { $_ })) {
        $k = Get-SIUpdaterCauseKey -Failure $f -Failed $Failed
        if ($Memory.Causes.ContainsKey($k) -and ($now - $Memory.Causes[$k].Seen) -le $gone -and ($now - $Memory.Causes[$k].Said) -lt $again) { $Memory.Causes[$k].Seen = $now }
        else { $Memory.Causes[$k] = [pscustomobject]@{ Said = $now; Seen = $now }; $f }
    }
}

function Add-SIUpdaterStanding {
    <# A step whose fault still stands although this run does not report it again: the run's ok never names it. #>
    param([Parameter(Mandatory)][string]$Step)
    if ($null -eq $global:SI_UpdaterStanding) { $global:SI_UpdaterStanding = New-Object System.Collections.Generic.List[string] }
    if (-not $global:SI_UpdaterStanding.Contains($Step)) { $global:SI_UpdaterStanding.Add($Step) }
}

function Initialize-SIUpdaterRunFacts {
    <# What this run did, for its own report: nothing yet. Called at the start of every run. #>
    $global:SI_UpdaterApplied = ''; $global:SI_UpdaterNotProven = $false; $global:SI_UpdaterCompleted = $false
    $global:SI_UpdaterRevisionsChecked = $false   # set by Invoke-SIUpdaterSingleRevisionStep when it proved that only the newest revision answers
    $global:SI_UpdaterStepsSeen = New-Object System.Collections.Generic.List[string]
    $global:SI_UpdaterStanding = New-Object System.Collections.Generic.List[string]
}

function Get-SIUpdaterOkReport {
    <#
        PURE. #1735 gap 1: is an ok report due, and which steps does it name? $null = none.
          due      the run ended 0 and reached its end (-Completed), was not the 15-minute check nor an apply-settings run, and
                     - installed a release, or did the steps that finish one (the post-roll run, the second pass), or
                     - an earlier failed run was reported and no ok since, or a step reported earlier is right again.
                   Nothing to do and nothing to close = none.
          StepsOk  the steps this run went through, and the steps reported earlier that a whole run looked at again and found right;
                   the steps of the roll only when this run installed a release. Never a step that warned in this run, nor one
                   whose fault still stands.
    #>
    param([int]$ExitCode, [AllowEmptyString()][string]$Mode = '', [bool]$Completed = $false, [AllowEmptyString()][string]$Applied = '', [Parameter(Mandatory)]$Memory,
          [AllowNull()][AllowEmptyCollection()][string[]]$Seen = @(), [AllowNull()][AllowEmptyCollection()][string[]]$NotOk = @())
    $md = "$Mode".Trim().ToLowerInvariant()
    if ($ExitCode -ne 0 -or -not $Completed -or $md -in 'image-check', 'apply-settings', 'wake') { return $null }
    $finish = $md -in 'post-roll', 'second-pass'
    $roll = @($script:SIUpdaterRollSteps) + @('download', 'verify', 'resume', 'record')
    $bad = @($NotOk | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    $ok = New-Object System.Collections.Generic.List[string]
    $add = { param($s) $s = "$s".Trim().ToLowerInvariant(); if ($s -cmatch '^[a-z][a-z0-9\-]{0,31}$' -and $bad -notcontains $s -and -not $ok.Contains($s)) { $ok.Add($s) } }
    foreach ($s in @($Seen)) { if ("$Applied".Trim() -or $roll -notcontains "$s") { & $add $s } }
    if ("$Applied".Trim()) { foreach ($s in $roll) { & $add $s } }
    if ($md -ne 'post-roll') { foreach ($s in @($Memory.Steps)) { if ("$Applied".Trim() -or $roll -notcontains "$s") { & $add $s } } }
    $closes = @($Memory.Steps | Where-Object { $ok.Contains($_) })
    if (-not ("$Applied".Trim() -or $finish -or $Memory.Failed -or $closes.Count)) { return $null }
    [pscustomobject]@{ StepsOk = [string[]]$ok.ToArray() }
}

function Send-SIUpdaterFailureReports {
    <#
        Sends this run's ONE report to Invardia (#1735; until 3.1.105 one per failure, at most 5, so one failed update was counted and
        mailed several times): New-SIUpdaterRunReport's main record, with the other records as its items. Then, when the run
        ended well and Get-SIUpdaterOkReport says so, the ok report with the steps that are right -- both with the same end time.
        Returns the results. NEVER throws.
          -On           the telemetry switch (Test-SIUpdaterTelemetryOn)
          -InstallKey / -TenantId   identified mode (the key from the Key Vault); '' = anonymous
          -InstallId     Invardia S16: the install's LASTING id (SI-InstallId) -- InstallId on the identified reports; '' = none
          -Send          { param($Step, $Text, $Failure, $Retry, $Report) } -- the test seam (no context, no network); the ok report
                         is asked of it as Step 'ok' with the steps as its text
          -PriorHealth   { } -> $true / $false / $null: the web app read back (Test-SIUpdaterPriorHealthy) -- asked at most once,
                         and only when the main failure is transient (#1266); $null or none = priorHealthy is left out
          -Mode          SI_UPDATER_MODE of this run
          -Memory        @{ Read = { } -> the kept value; Write = { param($Value) } } ($null = nothing is kept)
    #>
    param([int]$ExitCode = 0, [bool]$On = $true, [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][string]$TenantId = '',
          $StartedAt, [scriptblock]$Send, [scriptblock]$Log, [AllowEmptyString()][string]$InstallId = '', [scriptblock]$PriorHealth,
          # B-M2: only the failures with these codes (the queue start's security codes when the job's switch alone is off)
          [string[]]$OnlyCodes = @(), [AllowEmptyString()][string]$Mode = '', [AllowNull()][System.Collections.IDictionary]$Memory, $NowUtc,
          # test seams of the real sender (Send-SITelemetryFailure): its -Transport, and the context it is given
          [scriptblock]$Transport, $Context)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        if (-not $Log) { $Log = { param($m) } }
        $now = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
        $installedOnly = Test-SIUpdaterInstalledOnly -ExitCode $ExitCode
        $failed = $ExitCode -ne 0 -and -not $installedOnly
        $fails = @(Get-SIUpdaterFailures)
        if ($OnlyCodes.Count) { $fails = @($fails | Where-Object { $_.PSObject.Properties['Code'] -and $OnlyCodes -contains "$($_.Code)" }) }
        $rep = if ($OnlyCodes.Count -and -not $fails.Count) { $null } else { New-SIUpdaterRunReport -Failures $fails -ExitCode $ExitCode -InstalledOnly $installedOnly -Step "$global:SI_UpdaterStep" }
        if (-not $On) {
            if ($rep) { & $Log ("{0} finding(s) of this run are not reported to Invardia: telemetry is switched off (SI_Telemetry_Enabled)" -f (1 + @($rep.Others).Count)) }
            return @()
        }
        $isCheck = "$Mode".Trim() -ieq 'image-check'
        if (-not $rep -and ($isCheck -or $ExitCode -ne 0 -or -not $global:SI_UpdaterCompleted)) { return @() }
        $kept = ''; if ($Memory -and $Memory['Read']) { try { $kept = [string](& $Memory.Read) } catch { $kept = '' } }
        $mem = ConvertFrom-SIUpdaterReportMemory $kept

        # the steps of this run that are not right, whether they are reported now or not
        $notOk = @(@($fails | ForEach-Object { "$($_.Step)" }) + @($global:SI_UpdaterStanding | Where-Object { $_ }))
        $new = @()
        $before = @{}; foreach ($k in $mem.Causes.Keys) { $before[$k] = [pscustomobject]@{ Said = $mem.Causes[$k].Said; Seen = $mem.Causes[$k].Seen } }
        if ($rep) {
            $mine = @(@($rep.Main) + @($rep.Others))
            $new = @(Select-SIUpdaterNewCauses -Failures $mine -Memory $mem -Failed $failed -NowUtc $now -Night:(-not $isCheck))
            # a fault that was said already is not said again: by the 15-minute check for a day, by every other run for seven days
            if (-not $new.Count) { & $Log ('{0} finding(s) of this run were reported to Invardia less than {1} ago and still stand: not sent again' -f $mine.Count, $(if ($isCheck) { '{0} hours' -f $script:SIUpdaterReportMemory.RepeatHours } else { '7 days' })); $rep = $null }
            elseif ($new.Count -lt $mine.Count) {
                $rest = @($new | Where-Object { -not [object]::ReferenceEquals($_, $rep.Main) })
                $rep = if ($rest.Count -lt $new.Count) { [pscustomobject]@{ Main = $rep.Main; Others = $rest; Outcome = $rep.Outcome } }
                       elseif ($failed) { [pscustomobject]@{ Main = $rep.Main; Others = $new; Outcome = $rep.Outcome } }
                       else { New-SIUpdaterRunReport -Failures $new -ExitCode 0 }
            }
        }
        # an update that ended well ends what earlier ones said: the same fault is new when it comes back
        if (-not $isCheck -and $ExitCode -eq 0 -and $global:SI_UpdaterCompleted) {
            $still = @($fails | ForEach-Object { Get-SIUpdaterCauseKey -Failure $_ -Failed $failed })
            foreach ($k in @($mem.Causes.Keys)) { if ($still -notcontains $k) { $mem.Causes.Remove($k) } }
        }
        $okr = Get-SIUpdaterOkReport -ExitCode $ExitCode -Mode $Mode -Completed ([bool]$global:SI_UpdaterCompleted) -Applied "$global:SI_UpdaterApplied" -Memory $mem -Seen @($global:SI_UpdaterStepsSeen) -NotOk $notOk
        $save = {
            if (-not $Memory -or -not $Memory['Write']) { return }
            $v = ConvertTo-SIUpdaterReportMemory -Memory $mem -CausesOnly:([bool]$Memory['CausesOnly'])
            if ($v -cne "$kept" -and -not ($v -eq '0;;' -and -not "$kept".Trim())) { try { $null = & $Memory.Write $v } catch { } }
        }
        if (-not $rep -and -not $okr) { & $save; return @() }

        $ctx = $null
        if ($Context) { $ctx = $Context }
        if (-not $Send -and -not $ctx) {
            if ((Get-Module -Name Pester) -and -not $Transport) { return @() }   # a test session never sends without its seam
            # loaded by Start-SIUpdater.ps1 from the code the image carries (/si/engine/_shared/SI-TelemetrySend.ps1)
            if (-not (Get-Command -Name Send-SITelemetryFailure -ErrorAction SilentlyContinue)) { & $Log 'failures are not reported to Invardia: this image carries no telemetry client'; return @() }
            $global:SI_Telemetry_Enabled = $true   # the switch was decided above (Settings page, then the job)
            # framework PRO-COMMUNITY-SAME (opt-in): the run's connection decides (Start-SIUpdater / SI-UpdaterInvardia set it) -- a
            # connected install reports as before (anonymously without a key); one that did not say yes reports nothing (the
            # telemetry client's Connected gate, engine\_shared\SI-InvardiaConnect.ps1)
            # DATA-SI3-034: the RECORDED edition (no record yet: pro with an install key) -- never "connected = pro"
            $edition = Resolve-SIUpdaterTelemetryEdition -InstallKey "$InstallKey"
            # the ring: what this updater run resolved (its own state), else the setting -- framework §8.4 / §8.7
            $ctxArgs = @{ License = $null; InstallKey = "$InstallKey"; TenantId = "$TenantId"; Edition = $edition; UpdaterRing = $global:SI_UpdaterResolvedRing }
            # Invardia S16: the lasting id rides on the identified reports (a telemetry client without the parameter: left out)
            if ((Get-Command -Name Get-SITelemetryContext).Parameters.ContainsKey('LastingInstallId')) { $ctxArgs.LastingInstallId = "$InstallId" }
            # Version = the ENGINE release this install runs (the one this run just applied, or found running) -- never the
            # updater's own image release, which moves only on its next run; its own build label rides as `build`
            $engineVer = Get-SIUpdaterReportedVersion
            if ($engineVer) { $ctxArgs.Version = $engineVer }
            $ctx = Get-SITelemetryContext @ctxArgs
        }
        if ($rep) {
            $f = $rep.Main; $r = $null
            try {
                # a customer action: Outcome warning (the update did not fail), its own class (FixKind customer-config)
                # (#1735 / #1743 (5): a FAILED run stays failed -- also when what it recorded is a customer action)
                $ca = ($f.PSObject.Properties['Kind'] -and "$($f.Kind)" -eq 'customer-action') -and $rep.Outcome -ne 'failed'
                $codeArgs = @{ EndedUtc = $now }
                $fc = Get-SIUpdaterFailureCode $f
                if ($fc) { $codeArgs.Code = $fc }
                # #1266: the Retry object of a failure that changed nothing (its cause named by the caller, or the build step's own "No
                # job was changed" with a registry / queue timeout) -- never for a customer action, never for anything else.
                # priorHealthy only from the read-back.
                $retry = $null
                $cause = if ($ca) { '' } elseif ($f.PSObject.Properties['Transient'] -and "$($f.Transient)".Trim()) { "$($f.Transient)".Trim() } else { Get-SIUpdaterTransientCause -Step ([string]$f.Step) -Text ([string]$f.Text) }
                if ($cause) {
                    $health = $null; if ($PriorHealth) { try { $h = & $PriorHealth; if ($h -is [bool]) { $health = [bool]$h } } catch { $health = $null } }
                    # #1743 (1): the 15-minute check tries again in 15 minutes -- its next try is known; a nightly update's is not said
                    $nextTry = if ($isCheck) { $now.AddMinutes(15) } else { $null }
                    $retry = New-SIUpdaterRetry -Cause $cause -PriorVersion (Get-SIUpdaterReportedVersion) -PriorHealthy $health -NextTryUtc $nextTry
                    $codeArgs.Retry = $retry
                    & $Log ("{0}: a transient failure ({1}) -- nothing was changed, the next update tries again; reported with Retry" -f $f.Step, $cause)
                }
                # the code in front of the text when the text names none (Invardia takes the first code in the text)
                $txt = [string]$f.Text
                if ($fc -and $txt -notmatch '\bsi-[a-z]{2,8}-\d{4}\b') { $txt = '{0}: {1}' -f $fc, $txt }
                if ($installedOnly) { $txt = '{0} -- the release is installed; the step {1} did not finish and is tried again by the next update{2}' -f $txt, $f.Step, (Get-SIUpdaterUncheckedText) }
                if ($rep.Outcome -ne 'failed' -and -not $ca) { $codeArgs.Partial = $true }
                if ($rep.Outcome -eq 'held') { $codeArgs.Held = $true }
                if (@($rep.Others).Count) { $codeArgs.Others = @($rep.Others | Select-Object -First 19 | ForEach-Object { [pscustomobject]@{ Step = [string]$_.Step; Text = [string]$_.Text; Code = (Get-SIUpdaterFailureCode $_) } }) }
                if ($ca) { $codeArgs.CustomerAction = $true; $codeArgs.ErrorClass = [string]$f.Class }
                elseif ($f.PSObject.Properties['Kind'] -and "$($f.Kind)" -eq 'customer-action' -and "$($f.Class)".Trim()) { $codeArgs.ErrorClass = [string]$f.Class }
                elseif ("$($f.Step)" -eq 'build' -and (Get-Command -Name Get-SIErrorClass -ErrorAction SilentlyContinue) -and [string](Get-SIErrorClass -Message ([string]$f.Text)) -in 'unknown', 'graph-401') {
                    $bc = Get-SIUpdaterBuildErrorClass -Text ([string]$f.Text); if ($bc) { $codeArgs.ErrorClass = $bc }
                }
                if ($Transport -and -not $Send) { $codeArgs.Transport = $Transport }
                $r = if ($Send) { & $Send $f.Step $f.Text $f $retry $rep }
                     else { Send-SITelemetryFailure -Job updater -Step $f.Step -ErrorMessage $txt -Context $ctx -StartedAt $StartedAt @codeArgs }
            } catch { $r = [pscustomobject]@{ Status = 'error'; Reason = $_.Exception.Message } }
            $out.Add([pscustomobject]@{ Step = $f.Step; Status = $(if ($r) { "$($r.Status)" } else { '' }); Outcome = $rep.Outcome })
            # not taken by Invardia: nothing counts as said, and the next run says it
            if (-not $r -or "$($r.Status)" -in '', 'failed', 'error') {
                foreach ($x in $new) { $k = Get-SIUpdaterCauseKey -Failure $x -Failed $failed; if ($before.ContainsKey($k)) { $mem.Causes[$k] = $before[$k] } else { $mem.Causes.Remove($k) } }
            }
            # a hold opens nothing at Invardia, so there is nothing to close
            if ($rep.Outcome -eq 'failed') { $mem.Failed = $true }
            if ($rep.Outcome -ne 'held') { foreach ($s in @(@($rep.Main) + @($rep.Others) | ForEach-Object { "$($_.Step)".Trim().ToLowerInvariant() })) { if ($s) { $null = $mem.Steps.Remove($s); $mem.Steps.Add($s) } } }
        }
        if ($okr) {
            $r = $null
            try {
                $okArgs = @{}; if ($Transport -and -not $Send) { $okArgs.Transport = $Transport }
                $r = if ($Send) { & $Send 'ok' ($okr.StepsOk -join ',') $null $null $okr }
                     else { Send-SITelemetryJobOk -Job updater -StepsOk $okr.StepsOk -Context $ctx -StartedAt $StartedAt -EndedUtc $now @okArgs }
            } catch { $r = [pscustomobject]@{ Status = 'error'; Reason = $_.Exception.Message } }
            $out.Add([pscustomobject]@{ Step = 'ok'; Status = $(if ($r) { "$($r.Status)" } else { '' }); Outcome = 'ok' })
            # (not taken: it stays owed, and the next run that ends well sends it)
            if ($r -and "$($r.Status)" -in 'ok', 'sent') { $mem.Failed = $false; foreach ($s in @($okr.StepsOk)) { $null = $mem.Steps.Remove($s) } }
            else { $mem.Failed = $true }
        }
        & $save
        & $Log ("this run reported to Invardia: {0}" -f ((@($out | ForEach-Object { '{0} {1} ({2})' -f $_.Outcome, $(if ($_.Step -eq 'ok') { '' } else { $_.Step }), $_.Status })) -join ', '))
    } catch { }
    $out.ToArray()
}
