#Requires -Version 5.1
<#
    SecurityInsight -- the SETUP status report (uplink Kind = setup, framework §8.7 UPLINK-SETUP, #491): the control list of
    critical parameters, so Invardia's customer health dashboard can show what is set and what is not.

    THE CLOSED LIST is config\setup-catalog.locked.json ({ product, steps[], findings[], controls[] }; every item { id, title,
    why, fix, docUrl? } + required (steps), productDefect (findings), enum + critical (controls), retired). Ids are stable
    and lower-case and never removed. The release hands it over to Invardia as
    <handover>\docs\securityinsight\<version>\setup-catalog.json (setup\Release-SI.ps1) with the released version added.

    WHICH CONTROLS ARE SENT -- the setting SI_Telemetry_SetupControls:
      all (default)      every control in the catalog (the framework minimum + SecurityInsight's extras). Invardia refuses the
                         WHOLE report when it carries an id it does not know, so a refused 'all' report is sent again ONCE
                         with only the minimum list, and said once (SI-TelemetrySend.ps1).
      minimum            only the framework's minimum control set (Get-SISetupMinimumControlIds).
      off                no setup report (the heartbeat and run reports are not affected).
    The telemetry switch SI_Telemetry_Enabled = $false turns this off too.

    WHAT IS SENT: identified installs only (an install key); an anonymous install never sends a setup report. Every control
    in scope is in every report -- a control that could not be checked is 'unknown', never left out. `value` only for a
    control declared with an enum, and only one of its values (the ring 1|2|3, the updater schedule, ...). Never a secret,
    a user or group name, or error text.

    PURE builders + one state reader; SI-TelemetrySend.ps1 queues the report with the daily heartbeat. PS 5.1 and 7.
#>

if (-not (Get-Command -Name ConvertTo-SIReportedRing -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-ReportedRing.ps1')) }
# #1758 (framework ENDPOINTS 8.9 / HEARTBEAT-FIELDS v14): the install's own links on the setup report -- the heartbeat's list rules
if (-not (Get-Command -Name ConvertTo-SITelemetryEndpointList -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-TelemetryEndpoints.ps1')) }

function Get-SISetupUplinkState {
    <# The value of $script:SISetupUplink, made on first use in the scope that reads it: a function loaded by an outer script and called from an engine's script finds it set (the lists never depend on the caller's scope). #>
    if ($null -eq $script:SISetupUplink) { $script:SISetupUplink = @{
    SIRoot      = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    CatalogFile = 'setup-catalog.locked.json'
    Product     = 'securityinsight'
    # The framework's minimum control set as Invardia's closed list holds it today (data/setup/securityinsight.json, seed).
    # Every catalog control is sent by default (SI_Telemetry_SetupControls = all); this minimum list is the fallback when Invardia refuses that report.
    Minimum     = @('updater-deployed', 'updater-schedule', 'update-ring', 'uplink-key', 'licence-valid', 'mail-sender',
                    'alert-recipients', 'identity-permissions', 'last-run-24h', 'backup-configured', 'update-pinned')
    States      = @('ok', 'missing', 'wrong', 'unknown')
    Scopes      = @('minimum', 'all', 'off')
    IdPattern   = '^[a-z0-9][a-z0-9.-]{0,59}$'
    # #1569 (UPLINK-SETUP): permission ids as Invardia's validator takes them (setup.ts PERMISSION_ID) and its caps
    PermissionIdPattern = '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'
    MaxMissingIds = 200; MaxSteps = 100
    # #1569: the Get Started steps (getStarted[]) -- the heartbeat's setup steps (SI-SetupSteps.ps1, the same checks) by the
    # catalog's step ids. Invardia refuses the WHOLE setup report for a step id its closed list does not hold yet, and its list
    # is filled from the release hand-over (setup-catalog.json) only when it imports it. ON since 3.1.87 (#1624): Invardia
    # confirmed its import holds SI's steps (its data/setup/securityinsight.json). $false (the ONLY place) = the report goes
    # without GetStarted. A refused report is sent again with the minimum controls only (SI-TelemetrySend.ps1).
    SendGetStarted = $true
    # #1569 (3.1.83 review, auto-decision (b)): Permissions + MissingIds are HELD. Built from the run-end self-check of
    # WHICHEVER engine ends first, the numbers described one arbitrary identity, not the install. Decided: the setup report
    # moves into the heartbeat job (daily) and Permissions are aggregated there from every engine's recorded check, newest per
    # identity -- not built in 3.1.83. #1624 (owner 2026-12-08 "health telemetry must be on acrosss all solutions"): the
    # aggregate is BUILT -- every engine's newest run-end check (SI_RunHealth_CL PermissionGaps, last PermissionDays days),
    # newest per identity (ConvertTo-SISetupPermissionsFromRuns) -- so ON. $false (the ONLY place) = no Permissions /
    # MissingIds. Invardia's setup.ts takes both (Permissions { expected, missing, extra? }, MissingIds PERMISSION_ID).
    SendPermissions = $true
    # #1624: how far back an engine's run-end check counts (framework UPLINK-SETUP 2026-12-08: never more than 8 days)
    PermissionDays = 8
    # #1569 (8): the fixed MissingIds for the Pro database items that are not a role (setup.ts PERMISSION_ID)
    PermissionFixedIds = @{ connection = 'sql-connection'; 'sign-in' = 'sql-sign-in' }
    StepStates  = @{ ok = 'done'; missing = 'open'; 'n/a' = 'skipped' }
    # #1618 (3.1.86, framework UPLINK-SETUP UNKNOWN-NOT-GREEN): the setup report is built from the HALF-HOURLY HEARTBEAT's own
    # reads (Get-SISetupControlStatesFromHeartbeat) and sent by the heartbeat job once per UTC day; this cfg.InstallState row
    # holds { day, sentUtc, by } of the last report taken, so the run-end path and the heartbeat never send two on one day.
    DayRow      = 'SetupReport'
    # framework UPLINK-SETUP: mail-sender may carry the value 'off' (no mail on purpose / not set up) for every product, whatever
    # the closed list's enum says -- Invardia's validator takes exactly this one extra value (setup.ts MAIL_SENDER_OFF)
    MailOffControl = 'mail-sender'; MailOffValue = 'off'
    # identity-permissions: the heartbeat's Warnings codes that say SecurityInsight's identity is refused (SI-HeartbeatFields.ps1
    # WarningCodes GraphPermission / DefenderPermission / AzurePermission / ScoresPermission)
    PermissionWarnings = @('si-perm-1001', 'si-perm-1002', 'si-perm-1003', 'si-perm-1004')
    # sources-returned-rows: the data sources every install reads (Sources; logAnalytics is la-ingestion), each must have
    # answered within SourceMaxHours with no error class. Defender for Cloud is not one of them (optional per subscription:
    # absent = complete, never wrong -- owner rule); a source of this list that is absent from Sources never answered in 8 days
    ExpectedSources = @('defender', 'graph', 'azure', 'exposureGraph')
    # identity-permissions (framework UPLINK-SETUP 2026-12-08): a job's last good run counts within 2x its schedule interval,
    # never more than 8 days -- the collections run with the daily pipeline: 48 h
    PermissionWindowHours = 48
    SourceMaxHours  = 36
    # run-limits (framework JOB-RUN-LIMIT 12.24, Invardia decision 2026-12-08): EVERY SecurityInsight Container Apps job carries
    # Azure's 7-day run limit (the updater, the database init, the index build and the support SQL job included -- raised by the
    # update, read back); a job below it = wrong, named. THE TIMER EXCEPTION: a job on a fixed short timer (<= 1 h) that does no
    # customer-data processing keeps a limit under its interval and reports a stopped run -- they count as ok
    # (TimerJobs = Get-SITimerJobNames, container/_shared/SI-ContainerConfig.ps1). Not an install's job at all: the image patch
    # job (Invardia's resource group) and the sizing probe (a name, never a job) -- never judged.
    # Two jobs have a short limit of their own on purpose: the support query (900 s, PRIVATE-SUPPORT-READ-1) and the one that only
    # starts the updater from its queue (300 s). A run of theirs that long is a fault, and they process no customer data.
    RunLimitSec     = 604800
    JobPrefix       = 'caj-si-'
    TimerJobs       = @('caj-si-heartbeat', 'caj-si-signin-methods', 'caj-si-image-check', 'caj-si-image-update')
    OwnLimitJobs    = @('caj-si-image-patch', 'caj-si-sizing-probe', 'caj-si-support-query', 'caj-si-updater-wake')
    # #1618 reasonClass (Invardia 2026-12-08, closed list): why a control is 'unknown'. >>> THE SWITCH SendReasonClass: ON since
    # 3.1.87 -- Invardia confirmed its schema takes the key. The ONLY place to change. $false = built and logged, never sent.
    ReasonClasses   = @('no-access', 'not-applicable', 'not-run-yet', 'read-failed', 'not-measured')
    SendReasonClass = $true
    # 3.1.97 (framework HEARTBEAT-FIELDS v14 / ENDPOINTS 8.9): ResourceGroup -- the install's own resource group name, beside the
    # controls. LIVE at Invardia 2026-12-16 (d4d596334, migration 284; it takes it on the setup report too): always sent when
    # known and an Azure resource group name -- no switch.
    # #1758 (framework ENDPOINTS 8.9 / HEARTBEAT-FIELDS v14): Endpoints -- the install's own links (the heartbeat's list: web, mcp)
    # on the setup report too, after ResourceGroup. Invardia's setup report takes `Endpoints` (uplink.ts SETUP_FIELDS) but a bad
    # list REFUSES the whole report, so a report carrying it that is not taken goes again ONCE as the minimum report without it.
    # >>> THE SWITCH: SetupEndpointsRings -- Invardia ACCEPTED SI's shape 2026-12-21: every ring from 3.1.110.
    # Per install SI_Uplink_SendSetupEndpoints ('on' / 'off' / a ring list); SI_Telemetry_SendEndpoints off still keeps it out.
    SetupEndpointsRings = @(0, 1, 2, 3)
    SetupEndpointsSetting = 'SI_Uplink_SendSetupEndpoints'
    # backup-configured: the daily configuration backup job and how old its last good run may be
    BackupJob       = 'caj-si-config-backup'
    BackupMaxDays   = 2
    LastRunResults  = @{ complete = 'ok'; failed = 'wrong'; partial = 'wrong'; cancelled = 'wrong' }
} }    , $script:SISetupUplink
}
$script:SISetupUplink = $null; $null = Get-SISetupUplinkState

function Get-SISetupMinimumControlIds { @((Get-SISetupUplinkState).Minimum) }

function Get-SISetupCatalog {
    <# The closed list (config\setup-catalog.locked.json) as an object. Throws when it cannot be read -- a release must not hand over a broken list. #>
    param([string]$SIRoot = (Get-SISetupUplinkState).SIRoot)
    $f = [System.IO.Path]::Combine($SIRoot, 'config', (Get-SISetupUplinkState).CatalogFile)
    [IO.File]::ReadAllText($f).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop
}

function ConvertTo-SISetupCatalogHandover {
    <#
        PURE. The hand-over file for Invardia: { product, version, steps, findings, controls } -- exactly the fields Invardia's
        import accepts (no note, no other field), the version the release published. Returns the JSON text.
    #>
    param([Parameter(Mandatory)]$Catalog, [Parameter(Mandatory)][string]$Version)
    $o = [ordered]@{ product = [string]$Catalog.product; version = $Version.Trim()
                     steps = @($Catalog.steps); findings = @($Catalog.findings); controls = @($Catalog.controls) }
    ConvertTo-Json -InputObject $o -Depth 6
}

function Resolve-SISetupControlScope {
    <# PURE. SI_Telemetry_SetupControls -> minimum | all | off. Not set or not one of them = all (the default, owner
       2026-10-18: "telemetry must be on"); a report Invardia refuses with 'all' goes again once with the minimum list
       (Send-SITelemetryRunEnd). #>
    param([AllowNull()]$Value)
    $v = "$Value".Trim().Trim('$').ToLowerInvariant()
    if ($v -in @('false', 'none', 'disabled')) { $v = 'off' }
    if ((Get-SISetupUplinkState).Scopes -contains $v) { return $v }
    'all'
}

function Get-SISetupControlIds {
    <# PURE. The control ids a report carries for -Scope: minimum = the framework minimum; all = every catalog control not retired. #>
    param([Parameter(Mandatory)]$Catalog, [Parameter(Mandatory)][ValidateSet('minimum', 'all', 'off')][string]$Scope)
    if ($Scope -eq 'off') { return @() }
    $live = @(@($Catalog.controls) | Where-Object { $_ -and -not ($_.PSObject.Properties['retired'] -and $_.retired) } | ForEach-Object { [string]$_.id })
    if ($Scope -eq 'all') { return $live }
    @((Get-SISetupUplinkState).Minimum | Where-Object { $live -contains $_ })
}

function Get-SISetupControlStates {
    <#
        PURE. What this process can tell about the controls, from the telemetry context and the run that is ending:
          update-ring       the reported ring (value 1|2|3; ring 0 = development: ok without a value); none = missing
          uplink-key        identified (an install key) = ok, else missing
          licence-valid     valid = ok, grace / expired = wrong, none = missing
          licence-edition   the edition (value)
          last-run-24h      this run ended ok = ok (another outcome says nothing about the last 24 hours: unknown)
          updater-deployed / updater-schedule   the updater checked within 3 days (its recorded state) = ok / enabled
        Everything else stays unknown (the report says 'unknown', never leaves it out). Returns id -> @{ State; Value }.
    #>
    param([Parameter(Mandatory)]$Context, [AllowEmptyString()][string]$ExitReason = '', [AllowNull()][AllowEmptyString()][string]$UpdateStateJson,
          [datetime]$NowUtc = [datetime]::UtcNow,
          # job-layout: the update's pipeline-schedule check (cfg.InstallState 'PipelineSchedule', within 3 days): ok / repaired
          # = ok; would-repair / failed = wrong ("neither mode": the pipeline not scheduled and no job of it on its own timer)
          [AllowNull()][AllowEmptyString()][string]$PipelineScheduleJson,
          # secret-handover: the updater's hand-over key check (cfg.InstallState 'SecretHandover', within 3 days): ok, or missing =
          # the updater may not use its Key Vault key until the updater setup is re-run with its role grants
          [AllowNull()][AllowEmptyString()][string]$SecretHandoverJson)
    $s = @{}
    $prop = { param($n) if ($Context.PSObject.Properties[$n]) { $Context.$n } else { $null } }
    $ring = ConvertTo-SIReportedRing (& $prop 'Ring')
    $s['update-ring'] = if ($null -eq $ring) { @{ State = 'missing' } } elseif ($ring -ge 1) { @{ State = 'ok'; Value = [string]$ring } } else { @{ State = 'ok' } }
    $s['uplink-key'] = @{ State = $(if ("$(& $prop 'Mode')" -eq 'identified') { 'ok' } else { 'missing' }) }
    switch ("$(& $prop 'LicenceState')") { 'valid' { $s['licence-valid'] = @{ State = 'ok' } } 'grace' { $s['licence-valid'] = @{ State = 'wrong' } }
                                         'expired' { $s['licence-valid'] = @{ State = 'wrong' } } 'none' { $s['licence-valid'] = @{ State = 'missing' } } }
    $ed = "$(& $prop 'Edition')"; if ($ed) { $s['licence-edition'] = @{ State = 'ok'; Value = $ed } }
    if ("$ExitReason" -eq 'success') { $s['last-run-24h'] = @{ State = 'ok' } }
    if (-not [string]::IsNullOrWhiteSpace($UpdateStateJson)) {
        try {
            $o = $UpdateStateJson | ConvertFrom-Json -ErrorAction Stop
            $last = $null
            if ($o -and $o.PSObject.Properties['lastCheckUtc'] -and $o.lastCheckUtc) {
                $d = [datetime]::MinValue
                if ($o.lastCheckUtc -is [datetime]) { $last = $o.lastCheckUtc.ToUniversalTime() }
                elseif ([datetime]::TryParse("$($o.lastCheckUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { $last = $d }
            }
            if ($last -and ($NowUtc.ToUniversalTime() - $last).TotalDays -le 3) {
                $s['updater-deployed'] = @{ State = 'ok' }; $s['updater-schedule'] = @{ State = 'ok'; Value = 'enabled' }
            }
        } catch { }
    }
    if (-not [string]::IsNullOrWhiteSpace($PipelineScheduleJson)) {
        try {
            $p = $PipelineScheduleJson | ConvertFrom-Json -ErrorAction Stop
            $at = [datetime]::MinValue
            $fresh = $p.PSObject.Properties['checkedUtc'] -and [datetime]::TryParse("$($p.checkedUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$at) -and ($NowUtc.ToUniversalTime() - $at).TotalDays -le 3
            if ($fresh) {
                switch ("$($p.state)") { 'ok' { $s['job-layout'] = @{ State = 'ok' } } 'repaired' { $s['job-layout'] = @{ State = 'ok' } }
                                         'would-repair' { $s['job-layout'] = @{ State = 'wrong' } } 'failed' { $s['job-layout'] = @{ State = 'wrong' } } }
            }
        } catch { }
    }
    if (-not [string]::IsNullOrWhiteSpace($SecretHandoverJson)) {
        try {
            $h = $SecretHandoverJson | ConvertFrom-Json -ErrorAction Stop
            $at2 = [datetime]::MinValue
            $fresh2 = $h.PSObject.Properties['checkedUtc'] -and [datetime]::TryParse("$($h.checkedUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$at2) -and ($NowUtc.ToUniversalTime() - $at2).TotalDays -le 3
            if ($fresh2 -and "$($h.state)" -in @('ok', 'missing')) { $s['secret-handover'] = @{ State = "$($h.state)" } }
        } catch { }
    }
    $s
}

function Get-SISetupWireValue {
    <# PURE. A key of a heartbeat block (a dictionary or an object), or $null. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { $p.Value } else { $null }
}

function ConvertTo-SISetupUtc {
    <# PURE. A time (a [datetime] or ISO text) as UTC [datetime], or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return $d }
    $null
}

function Get-SISetupControlStatesFromHeartbeat {
    <#
        PURE (#1618, 3.1.86; framework UPLINK-SETUP, UNKNOWN-NOT-GREEN: "the fix for an unknown is a real check in the product,
        never a guessed ok"). The ten critical onboarding controls from what THIS heartbeat already read -- no new right, no new
        Azure call. -Wire: the heartbeat record with its fields (New-SIHeartbeatFields: Mail, Warnings, LastRun, Sources, Jobs,
        Collections), taken BEFORE the size limit drops a field. -Facts (the tick's own reads, all optional):
          ArmJobs        the install's Container Apps jobs (ConvertFrom-SIHeartbeatArmJob: Name, ReplicaTimeoutSec) -- $null = not read
          CfgRead        'ok' | 'failed' -- the heartbeat's read of its Pro database (the settings database); '' = no database
          MailMode / MailSender   SI_Mail_Mode and the one sender (Resolve-SIHeartbeatMailSender)
          AlertRecipients the number of guard mail recipients (SI_GuardMail_To, MailTo, the Pro SuperAdmins' addresses); $null = not read
          CiStatus       sidata.CiBuildState LastBuildStatus when Collections did not carry ciBuild ($null = not read)
        Returns id -> @{ State; Value?; Note }. Note is the plain reason (for the job's log and the tests): 'cannot tell: <why>'
        for every 'unknown'. Invardia's control item is CLOSED ({ id, state, value, sinceUtc }) -- the Note is never sent.
          mail-sender           the newest send after the newest failure = ok; a failure as new or newer = wrong; no mode, no sender
                                and never sent (or SI_Mail_Mode none) = unknown + value 'off' (framework: neutral)
          alert-recipients      at least one guard mail recipient = ok; none = missing
          identity-permissions  Warnings carries si-perm-1001..1004 = wrong; else every collection's last good run within 48 h
                                (2x its daily interval) = ok; never ran / older = unknown (not-run-yet / not-measured)
          sql-reachable         the heartbeat read its Pro database = ok; the read failed = wrong
          last-pipeline-run     LastRun.result complete = ok; failed / partial / cancelled = wrong
          last-ci-build         ciBuild complete (CiBuildState ok) = ok; failed / partial = wrong
          la-ingestion          Sources logAnalytics answered with its lag = ok; an error class = wrong
          sources-returned-rows every expected source answered within 36 h with no error class = ok; else wrong
          run-limits            every SecurityInsight job carries 604 800 s (JOB-RUN-LIMIT) = ok; any below it = wrong (named)
          backup-configured     caj-si-config-backup missing = missing; its last run succeeded within 2 days = ok; else wrong
    #>
    param([Parameter(Mandatory)]$Wire, [System.Collections.IDictionary]$Facts = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = Get-SISetupUplinkState
    $now = $NowUtc.ToUniversalTime()
    $fact = { param($n) if ($Facts -and $Facts.Contains($n)) { $Facts[$n] } else { $null } }
    $g = { param($o, $n) Get-SISetupWireValue -Object $o -Name $n }
    $s = @{}
    $set = { param($id, $state, $note, $value, $class) $h = @{ State = $state; Note = "$note" }; if ($null -ne $value) { $h.Value = $value }; if ($class) { $h.ReasonClass = $class }; $s[$id] = $h }
    $cant = { param($id, $why, $class) & $set $id 'unknown' ('cannot tell: ' + $why) $null $class }

    # mail-sender -- Mail (Get-SIHeartbeatMail) + SI_Mail_Mode / the one sender
    $mail = & $g $Wire 'Mail'
    $mode = "$(& $fact 'MailMode')".Trim(); $sender = "$(& $fact 'MailSender')".Trim()
    $sent = ConvertTo-SISetupUtc (& $g $mail 'lastSentUtc'); $failed = ConvertTo-SISetupUtc (& $g $mail 'lastFailedUtc')
    $wireMode = "$(& $g $mail 'mode')".Trim(); $wireSender = "$(& $g $mail 'sender')".Trim()
    if ($mode -ieq 'none') { & $set 'mail-sender' 'unknown' 'mail is switched off on purpose (SI_Mail_Mode none) -- reported as off' $st.MailOffValue 'not-applicable' }
    elseif ($sent -and (-not $failed -or $sent -gt $failed)) { & $set 'mail-sender' 'ok' 'the newest mail went out after the newest failure' $null }
    elseif ($failed) { & $set 'mail-sender' 'wrong' 'the newest mail send failed and none went out since' $null }
    elseif (-not $mode -and -not $sender -and -not $wireMode -and -not $wireSender) { & $set 'mail-sender' 'unknown' 'no mail mode, no sender and never sent -- mail is not set up, reported as off' $st.MailOffValue 'not-applicable' }
    elseif ($null -eq $mail) { & $cant 'mail-sender' 'the heartbeat carried no Mail block (switched off or not readable)' 'read-failed' }
    else { & $cant 'mail-sender' 'mail is set up but no mail has been sent or has failed yet' 'not-run-yet' }

    # alert-recipients -- the guard mail recipients (Get-SIGuardMailRecipients' order: SI_GuardMail_To, MailTo, SuperAdmins)
    $rc = & $fact 'AlertRecipients'
    if ($null -eq $rc) { & $cant 'alert-recipients' 'the recipient settings could not be read' 'read-failed' }
    elseif ([int]$rc -gt 0) { & $set 'alert-recipients' 'ok' ('{0} guard mail recipient(s)' -f [int]$rc) $null }
    else { & $set 'alert-recipients' 'missing' 'no SI_GuardMail_To, no MailTo and no SuperAdmin with a mail address' $null }

    # identity-permissions (framework UPLINK-SETUP, Invardia 1.0.1672): judged per job by its last good run within 2x that job's
    # schedule interval (never more than 8 days); a job that never ran = unknown; a run refused on permissions = wrong. The
    # refusals: this tick's Warnings (si-perm-1001..1004, read from run health NOW -- an EMPTY Warnings is a read); the last good
    # run of each job: the collections' sources (Sources lastGoodUtc, the same tick's read) within PermissionWindowHours
    $warnP = $Wire.PSObject.Properties['Warnings']
    if (-not $warnP -or $null -eq $warnP.Value) { & $cant 'identity-permissions' 'the heartbeat carried no Warnings block (switched off or not readable)' 'read-failed' }
    else {
        $codes = @(@($warnP.Value) | Where-Object { $_ } | ForEach-Object { [string](& $g $_ 'code') })
        $hit = @($codes | Where-Object { $st.PermissionWarnings -contains $_ })
        if ($hit.Count) { & $set 'identity-permissions' 'wrong' ('refused: ' + (($hit | Sort-Object -Unique) -join ', ')) $null }
        else {
            $ps = @{}; foreach ($x in @(@(& $g $Wire 'Sources') | Where-Object { $_ })) { $ps[[string](& $g $x 'source')] = $x }
            $never = New-Object System.Collections.Generic.List[string]; $old = New-Object System.Collections.Generic.List[string]
            foreach ($n in $st.ExpectedSources) {
                $t = ConvertTo-SISetupUtc (& $g $ps[$n] 'lastGoodUtc')
                if (-not $t) { $never.Add($n) } elseif (($now - $t).TotalHours -gt [double]$st.PermissionWindowHours) { $old.Add($n) }
            }
            if (-not $ps.Count) { & $cant 'identity-permissions' 'no run-health read this tick to judge the jobs by (Sources not carried)' 'read-failed' }
            elseif ($never.Count) { & $cant 'identity-permissions' ('no good run yet of: ' + ($never -join ', ')) 'not-run-yet' }
            elseif ($old.Count) { & $cant 'identity-permissions' ('no good run within {0} h (2x the daily schedule) of: {1}' -f $st.PermissionWindowHours, ($old -join ', ')) 'not-measured' }
            else { & $set 'identity-permissions' 'ok' ('no permission refusal; every collection ran well within {0} h' -f $st.PermissionWindowHours) $null }
        }
    }

    # sql-reachable -- the heartbeat's own read of its Pro database
    switch ("$(& $fact 'CfgRead')") {
        'ok'     { & $set 'sql-reachable' 'ok' 'the heartbeat read its Pro database' $null }
        'failed' { & $set 'sql-reachable' 'wrong' 'the heartbeat could not read its Pro database' $null }
        default  { & $cant 'sql-reachable' 'the heartbeat has no Pro database connection to try' 'not-measured' }
    }

    # last-pipeline-run -- LastRun (the last FINISHED run)
    $lr = & $g $Wire 'LastRun'
    $res = "$(& $g $lr 'result')".Trim().ToLowerInvariant()
    if ($null -eq $lr) { & $cant 'last-pipeline-run' 'no finished pipeline run is recorded yet (or LastRun is switched off)' 'not-run-yet' }
    elseif ($st.LastRunResults.ContainsKey($res)) { & $set 'last-pipeline-run' $st.LastRunResults[$res] ('the last finished run: ' + $res) $null }
    else { & $cant 'last-pipeline-run' 'the last run''s result is not one SecurityInsight knows' 'read-failed' }

    # last-ci-build -- Collections ciBuild, else sidata.CiBuildState read directly
    $ci = @(@(& $g $Wire 'Collections') | Where-Object { $_ -and [string](& $g $_ 'kind') -eq 'ciBuild' })[0]
    $ciState = if ($ci) { "$(& $g $ci 'state')" } else { switch ("$(& $fact 'CiStatus')".Trim().ToLowerInvariant()) { 'ok' { 'complete' } 'failed' { 'failed' } 'partial' { 'partial' } 'running' { 'running' } '' { '' } default { 'never' } } }
    switch ($ciState) {
        'complete' { & $set 'last-ci-build' 'ok' 'the last CI build completed' $null }
        'failed'   { & $set 'last-ci-build' 'wrong' 'the last CI build failed or was stopped' $null }
        'partial'  { & $set 'last-ci-build' 'wrong' 'the last CI build did not reach every CI' $null }
        'running'  { & $cant 'last-ci-build' 'a CI build runs now' 'not-run-yet' }
        'never'    { & $cant 'last-ci-build' 'no CI build is recorded yet' 'not-run-yet' }
        default    { & $cant 'last-ci-build' 'the CI build state could not be read' 'read-failed' }
    }

    # la-ingestion + sources-returned-rows -- Sources (run health, ONE Log Analytics query)
    $srcs = @(@(& $g $Wire 'Sources') | Where-Object { $_ })
    $bySrc = @{}; foreach ($x in $srcs) { $bySrc[[string](& $g $x 'source')] = $x }
    $la = $bySrc['logAnalytics']
    if (-not $srcs.Count -or -not $la) { & $cant 'la-ingestion' 'the run-health query did not run (Sources not carried)' 'read-failed'; & $cant 'sources-returned-rows' 'the run-health query did not run (Sources not carried)' 'read-failed' }
    elseif ("$(& $g $la 'lastErrorCode')".Trim()) {
        & $set 'la-ingestion' 'wrong' ('the run-health query failed: ' + (& $g $la 'lastErrorCode')) $null
        & $cant 'sources-returned-rows' 'the run-health query failed, so no source can be judged' 'read-failed'
    } elseif (-not "$(& $g $la 'lastGoodUtc')".Trim()) {
        # a query that answered has its time here, also when it found nothing: none = it failed in a way that has no class of its own (the
        # right to read the workspace is gone), so nobody could see whether the sources answered
        & $cant 'la-ingestion' 'the run-health query failed' 'read-failed'
        & $cant 'sources-returned-rows' 'the run-health query failed, so no source can be judged' 'read-failed'
    } else {
        if ($null -ne (& $g $la 'lagMin')) { & $set 'la-ingestion' 'ok' ('ingestion lag {0} min' -f (& $g $la 'lagMin')) $null }
        # #1774: lagMin is run health's lag, else the job log's -- unknown only when no SI table has a row of the last 6 hours
        else { & $cant 'la-ingestion' 'no SI table (run health or the job log) has a row of the last 6 hours to measure the ingestion by' 'not-measured' }
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($n in $st.ExpectedSources) {
            $x = $bySrc[$n]
            if (-not $x) { $bad.Add("$n (no good read in 8 days)"); continue }
            if ("$(& $g $x 'lastErrorCode')".Trim()) { $bad.Add(('{0} ({1})' -f $n, (& $g $x 'lastErrorCode'))); continue }
            $t = ConvertTo-SISetupUtc (& $g $x 'lastGoodUtc')
            if (-not $t -or ($now - $t).TotalHours -gt [double]$st.SourceMaxHours) { $bad.Add(('{0} (no good read in {1} h)' -f $n, $st.SourceMaxHours)) }
        }
        if ($bad.Count) { & $set 'sources-returned-rows' 'wrong' ('not answered: ' + ($bad -join ', ')) $null }
        else { & $set 'sources-returned-rows' 'ok' ('every source answered within {0} h' -f $st.SourceMaxHours) $null }
    }

    # run-limits (JOB-RUN-LIMIT) + backup-configured -- the job list the heartbeat read (ONE ARM list, already made)
    $arm = & $fact 'ArmJobs'
    if ($null -eq $arm) {
        & $cant 'run-limits' 'the job list could not be read' 'read-failed'
        & $cant 'backup-configured' 'the job list could not be read' 'read-failed'
    } else {
        $mine = @(@($arm) | Where-Object { $_ -and ([string]$_.Name).ToLowerInvariant().StartsWith($st.JobPrefix) -and $st.OwnLimitJobs -notcontains ([string]$_.Name).ToLowerInvariant() -and $st.TimerJobs -notcontains ([string]$_.Name).ToLowerInvariant() })
        if (-not $mine.Count) { & $cant 'run-limits' 'no SecurityInsight job was found in the install''s resource group' 'not-applicable' }
        else {
            $noRead = @($mine | Where-Object { $null -eq $_.PSObject.Properties['ReplicaTimeoutSec'] -or $null -eq $_.ReplicaTimeoutSec })
            $short = @($mine | Where-Object { $_.PSObject.Properties['ReplicaTimeoutSec'] -and $null -ne $_.ReplicaTimeoutSec -and [double]$_.ReplicaTimeoutSec -lt [double]$st.RunLimitSec })
            if ($short.Count) { & $set 'run-limits' 'wrong' ('below {0} s: {1}' -f $st.RunLimitSec, ((@($short | ForEach-Object { '{0} ({1} s)' -f $_.Name, $_.ReplicaTimeoutSec }) | Sort-Object) -join ', ')) $null }
            elseif ($noRead.Count) { & $cant 'run-limits' ('the run limit of {0} could not be read' -f ((@($noRead | ForEach-Object { $_.Name }) | Sort-Object) -join ', ')) 'read-failed' }
            else { & $set 'run-limits' 'ok' ('{0} job(s) carry {1} s; timer jobs (framework JOB-RUN-LIMIT timer exception) keep their own: {2}' -f $mine.Count, $st.RunLimitSec, ($st.TimerJobs -join ', ')) $null }
        }
        if (-not @(@($arm) | Where-Object { $_ -and ([string]$_.Name).ToLowerInvariant() -eq $st.BackupJob }).Count) { & $set 'backup-configured' 'missing' ('no {0} job' -f $st.BackupJob) $null }
        else {
            $jobsP = $Wire.PSObject.Properties['Jobs']
            $key = $st.BackupJob.Substring($st.JobPrefix.Length)
            $b = if ($jobsP -and $null -ne $jobsP.Value) { @(@($jobsP.Value) | Where-Object { $_ -and [string](& $g $_ 'name') -eq $key })[0] } else { $null }
            if (-not $jobsP -or $null -eq $jobsP.Value) { & $cant 'backup-configured' 'the heartbeat carried no Jobs block (switched off or not readable)' 'read-failed' }
            elseif (-not $b) { & $cant 'backup-configured' 'the backup job''s runs were not read' 'read-failed' }
            else {
                $end = ConvertTo-SISetupUtc (& $g $b 'lastEndUtc')
                if ("$(& $g $b 'lastResult')" -eq 'succeeded' -and $end -and ($now - $end).TotalDays -le [double]$st.BackupMaxDays) { & $set 'backup-configured' 'ok' 'the last backup succeeded within 2 days' $null }
                else { & $set 'backup-configured' 'wrong' ('the last backup: {0}' -f $(if ("$(& $g $b 'lastResult')") { "$(& $g $b 'lastResult')$(if ($end) { ' ' + $end.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) })" } else { 'never ran' })) $null }
            }
        }
    }
    $s
}

function Get-SISetupHeartbeatSql {
    <#
        #1618: ONE small read of the Pro database for the heartbeat's daily setup report (every table may be missing -- then no
        rows of it). Rows K, Name, N, Txt: 'day' = cfg.InstallState 'SetupReport' (the last report taken); 'setting' = the guard
        mail recipients' settings SI_GuardMail_To / MailTo (Scope solution); 'admins' = how many Pro SuperAdmins have a mail
        address (a count -- never their names). Read only.
    #>
    @'
SET NOCOUNT ON;
DECLARE @r TABLE (K NVARCHAR(16) NOT NULL, Name NVARCHAR(128) NULL, N BIGINT NULL, Txt NVARCHAR(4000) NULL);
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, Txt) SELECT N'day', Name, LEFT(Value, 4000) FROM cfg.InstallState WHERE Name = N'SetupReport';
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL
    INSERT @r (K, Name, Txt) SELECT N'setting', Name, LEFT(ValueJson, 4000) FROM cfg.Setting WHERE Name IN (N'SI_GuardMail_To', N'MailTo') AND Scope = N'solution';
IF OBJECT_ID(N'cfg.AccessAssignment') IS NOT NULL
BEGIN
    -- the same people the alarm mails reach (SI-Guard.ps1 Get-SIGuardSql 'SuperAdmins'): the mail address, else a shown name that is one
    IF COL_LENGTH(N'cfg.AccessAssignment', N'AccountMail') IS NULL
        INSERT @r (K, N) SELECT N'admins', COUNT_BIG(*) FROM cfg.AccessAssignment WHERE Role = N'SuperAdmin' AND PrincipalType = N'User' AND DisplayName LIKE N'%_@_%';
    ELSE
        INSERT @r (K, N) EXEC sp_executesql N'SELECT N''admins'', COUNT_BIG(*) FROM cfg.AccessAssignment WHERE Role = N''SuperAdmin'' AND PrincipalType = N''User'' AND (AccountMail LIKE N''%_@_%'' OR DisplayName LIKE N''%_@_%'');';
END
SELECT K, Name, N, Txt FROM @r;
'@
}

function Get-SISetupReportDoneSql {
    <# #1618: records the setup report Invardia took (@Value = New-SISetupReportDayValue) in cfg.InstallState 'SetupReport'. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'SetupReport';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SetupReport', @Value, NULL, @By);
END
SELECT CAST(1 AS int) AS Done;
'@
}

function Get-SISetupCiBuildSql {
    <# #1618: the CI build's last state (sidata.CiBuildState, the data database) when Collections did not carry ciBuild. #>
    "IF OBJECT_ID(N'sidata.CiBuildState') IS NOT NULL SELECT LEFT(Value, 40) AS Value FROM sidata.CiBuildState WHERE Name = N'LastBuildStatus';"
}

function New-SISetupReportDayValue {
    <# PURE. The 'SetupReport' row's value: { day (UTC), sentUtc, by (heartbeat | run-end) }. #>
    param([Parameter(Mandatory)][datetime]$NowUtc, [Parameter(Mandatory)][ValidateSet('heartbeat', 'run-end')][string]$By)
    $u = $NowUtc.ToUniversalTime(); $inv = [Globalization.CultureInfo]::InvariantCulture
    [ordered]@{ day = $u.ToString('yyyy-MM-dd', $inv); sentUtc = $u.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv); by = $By } | ConvertTo-Json -Compress
}

function Test-SISetupReportDue {
    <#
        PURE (#1618: never two setup reports on one UTC day). -DayJson: the 'SetupReport' row's value ('' = none). The heartbeat
        (-By heartbeat): due unless a report was taken today. The run-end path (-By run-end): due only while the heartbeat has
        never sent one (it owns the report from its first) and none was taken today.
    #>
    param([AllowNull()][AllowEmptyString()][string]$DayJson, [Parameter(Mandatory)][datetime]$NowUtc, [Parameter(Mandatory)][ValidateSet('heartbeat', 'run-end')][string]$By)
    $o = $null; if ("$DayJson".Trim()) { try { $o = $DayJson | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    $today = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if ($o -and $o.PSObject.Properties['day'] -and "$($o.day)" -eq $today) { return $false }
    if ($By -eq 'run-end' -and $o -and $o.PSObject.Properties['by'] -and "$($o.by)" -eq 'heartbeat') { return $false }
    $true
}

function Get-SISetupAlertRecipientCount {
    <# PURE. How many guard mail recipients: the addresses of SI_GuardMail_To / MailTo (-Globals first, then the 'setting' rows of
       Get-SISetupHeartbeatSql) + the SuperAdmins with an address ('admins'). $null when nothing could be read. Never an address out. #>
    param([object[]]$Rows, [System.Collections.IDictionary]$Globals = @{})
    $re = '[^@\s",;\[\]]+@[^@\s",;\[\]]+\.[^@\s",;\[\]]+'
    $n = 0; $read = $false
    foreach ($k in 'SI_GuardMail_To', 'MailTo') { if ($Globals -and $Globals.Contains($k) -and "$($Globals[$k])".Trim()) { $n += @([regex]::Matches("$($Globals[$k])", $re)).Count } }
    if ($null -ne $Rows) {
        $read = $true
        foreach ($r in @($Rows | Where-Object { $_ })) {
            $k = [string](Get-SISetupWireValue $r 'K')
            if ($k -eq 'setting') { $n += @([regex]::Matches([string](Get-SISetupWireValue $r 'Txt'), $re)).Count }
            elseif ($k -eq 'admins') { $v = 0L; if ([long]::TryParse("$(Get-SISetupWireValue $r 'N')", [ref]$v)) { $n += [int]$v } }
        }
    }
    if (-not $read -and $n -eq 0) { return $null }
    $n
}

function ConvertTo-SISetupControlLine {
    <# PURE. The job log's ONE line about the setup report: the controls left 'unknown' and why (Invardia's control item has no
       field for the reason -- it is said here). #>
    param([System.Collections.IDictionary]$States = @{})
    $u = @(@($States.Keys) | Sort-Object | Where-Object { "$($States[$_].State)" -eq 'unknown' -and "$($States[$_].Value)" -ne 'off' } | ForEach-Object { '{0} ({1}{2})' -f $_, $States[$_].Note, $(if ($States[$_].ReasonClass) { ' [' + $States[$_].ReasonClass + ']' } else { '' }) })
    if (-not $u.Count) { return 'setup report: every control known' }
    'setup report: unknown -- ' + ($u -join '; ')
}

function ConvertTo-SISetupPermissions {
    <#
        PURE (#1569, framework UPLINK-SETUP: "permissions: { expected, missing, extra } (counts) + missingIds[]"). From the
        engine's own permission self-check as it stands at the run's end (Complete-SIPermissionCheck, SI-PermissionCheck.ps1:
        the roles of its own token, its Azure role, its Pro database roles): expected = the permissions checked (ok or
        missing), missing = those missing, MissingIds = their ids (the catalog's permission names, config\permissions.locked.json
        -- never an object id or a person's name), unique, at most 200. A permission that could not be checked, or a role the
        Invardia Support step grants, is not counted (unknown is not missing). 'extra' is not sent: SecurityInsight does not
        read grants beyond its own list (Invardia reads absent as 0). $null = no check, or the check itself failed.
        Returns @{ Permissions = [ordered]@{ expected; missing }; MissingIds = @() }.
    #>
    param($Check)
    if ($null -eq $Check -or "$($Check.Error)".Trim()) { return $null }
    $st = Get-SISetupUplinkState
    $items = @(@($Check.Checked) | Where-Object { $_ -and [string]$_.State -in @('ok', 'missing') })
    if (-not $items.Count) { return $null }
    $miss = @($items | Where-Object { [string]$_.State -eq 'missing' })
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($m in $miss) { $id = ConvertTo-SISetupPermissionId -Area ([string]$m.Area) -Item ([string]$m.Item); if ($id -and -not $ids.Contains($id) -and $ids.Count -lt [int]$st.MaxMissingIds) { $ids.Add($id) } }
    [pscustomobject]@{ Permissions = [pscustomobject][ordered]@{ expected = [int]$items.Count; missing = [int]$miss.Count }; MissingIds = [string[]]$ids.ToArray() }
}

function ConvertTo-SISetupPermissionId {
    <#
        PURE (#1569 (8), 3.1.83 review). A self-check item as the catalog id Invardia's PERMISSION_ID takes
        (^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$), '' when none can be made:
          an API role      the role as the catalog names it (User.Read.All)
          Azure            the catalog item WITHOUT the scope the check names ("Reader (/subscriptions/..)" -> Reader), a space
                           as '-' ("Tag Contributor" -> Tag-Contributor)
          Pro database     the role name (db_datareader); the two items that are not a role get fixed ids: the database could
                           not be reached = sql-connection, no database user for the identity = sql-sign-in
        Never an object id, a scope or a person's name.
    #>
    param([AllowEmptyString()][string]$Area, [AllowEmptyString()][string]$Item)
    $st = Get-SISetupUplinkState
    $i = "$Item".Trim()
    if ($Area -eq 'Pro database') {
        if ($i -like 'connection*') { return [string]$st.PermissionFixedIds['connection'] }
        if ($i -like 'sign-in*') { return [string]$st.PermissionFixedIds['sign-in'] }
    }
    if ($Area -eq 'Azure') { $i = ($i -replace '\s*\(.*\)\s*$', '').Trim() -replace '\s+', '-' }
    if ($i -cmatch $st.PermissionIdPattern) { return $i }
    ''
}

function Get-SISetupPermissionsKql {
    <# PURE (#1624). The newest run-end record of each engine that carries its own permission check (PermissionGaps), within
       PermissionDays days -- the engines' own checks, never the job flow's step records ('flow:<engine>'). #>
    $d = [int](Get-SISetupUplinkState).PermissionDays
    "SI_RunHealth_CL | where TimeGenerated > ago({0}d) | extend Eng = tolower(tostring(column_ifexists('Engine', ''))), Ph = tostring(column_ifexists('Phase', '')), Gaps = tostring(column_ifexists('PermissionGaps', '')) | where Ph == 'End' and isnotempty(Gaps) and Eng !startswith 'flow:' | summarize arg_max(TimeGenerated, Gaps) by Engine = Eng | project Engine, At = tostring(TimeGenerated), Gaps" -f $d
}

function ConvertTo-SISetupPermissionsFromRuns {
    <#
        PURE (#1624, the 3.1.83 decision (b): "Permissions aggregated from every engine's recorded check, newest per
        identity"). -Rows = { Engine; At; Gaps } (Get-SISetupPermissionsKql; Gaps = ConvertTo-SIPermissionGapsJson). A record
        counts only when its check ran (no 'error') and says how many it could tell ('checked', written since #1624 -- an
        older record says nothing about 'expected' and is left out). Per identity (the record's identity, else its engine)
        the NEWEST record; then expected = the sum of 'checked', missing = the sum of 'missing', MissingIds = the missing
        items' catalog ids (ConvertTo-SISetupPermissionId), unique, at most MaxMissingIds. $null when no record counts.
        The same shape as ConvertTo-SISetupPermissions.
    #>
    param([object[]]$Rows = @())
    $st = Get-SISetupUplinkState
    $prop = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o[$n] } else { $null } } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $best = @{}
    foreach ($row in @($Rows)) {
        if ($null -eq $row) { continue }
        $j = $null; try { $j = [string](& $prop $row 'Gaps') | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null }
        if ($null -eq $j -or "$(& $prop $j 'error')".Trim()) { continue }
        $chk = & $prop $j 'checked'; $mis = & $prop $j 'missing'
        $c = 0; $m = 0
        if ($null -eq $chk -or -not [int]::TryParse("$chk", [ref]$c) -or $c -lt 0) { continue }
        if ($null -eq $mis -or -not [int]::TryParse("$mis", [ref]$m) -or $m -lt 0 -or $m -gt $c) { continue }
        $who = "$(& $prop $j 'identity')".Trim().ToLowerInvariant()
        if (-not $who) {
            $eng = "$(& $prop $row 'Engine')".Trim(); if (-not $eng) { $eng = "$(& $prop $j 'engine')".Trim() }
            $who = 'engine:' + $eng.ToLowerInvariant()
        }
        $at = [datetime]::MinValue; $v = & $prop $row 'At'
        if ($v -is [datetime]) { $at = $v.ToUniversalTime() }
        else { $p = [datetime]::MinValue; if ([datetime]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$p)) { $at = $p } }
        if (-not $best.ContainsKey($who) -or $at -gt $best[$who].At) { $best[$who] = [pscustomobject]@{ At = $at; Checked = $c; Missing = $m; Json = $j } }
    }
    if (-not $best.Count) { return $null }
    $exp = 0; $miss = 0
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($k in @($best.Keys | Sort-Object)) {
        $b = $best[$k]; $exp += $b.Checked; $miss += $b.Missing
        foreach ($i in @(& $prop $b.Json 'items')) {
            if ($null -eq $i -or "$(& $prop $i 'state')" -ne 'missing') { continue }
            $id = ConvertTo-SISetupPermissionId -Area ([string](& $prop $i 'area')) -Item ([string](& $prop $i 'item'))
            if ($id -and -not $ids.Contains($id) -and $ids.Count -lt [int]$st.MaxMissingIds) { $ids.Add($id) }
        }
    }
    [pscustomobject]@{ Permissions = [pscustomobject][ordered]@{ expected = [int]$exp; missing = [int]$miss }; MissingIds = [string[]]$ids.ToArray() }
}

function Get-SISetupPermissionsFromRuns {
    <# #1624. The install's Permissions for the setup report: ONE Log Analytics query (-RunQuery { param($Kql) } -> rows) and
       the aggregate. NEVER throws: not readable / no record that counts = $null (Permissions left out, never guessed). #>
    param([Parameter(Mandatory)][scriptblock]$RunQuery)
    try { return (ConvertTo-SISetupPermissionsFromRuns -Rows @(& $RunQuery (Get-SISetupPermissionsKql))) } catch { return $null }
}

function ConvertTo-SISetupGetStarted {
    <#
        PURE (#1569, UPLINK-SETUP getStarted[]). The heartbeat's setup steps (Get-SISetupSteps: { key, title, state, since?,
        checkedAt?, ... } -- each from a check that ran at this install) as Get Started steps { step, required, state, sinceUtc }:
        ok = done, missing = open, n/a = skipped; 'unknown' (the check ran and could not tell) is LEFT OUT, never guessed.
        Only ids the catalog's steps list holds (an unknown id rejects the whole report); required from the catalog.
    #>
    param([object[]]$Steps = @(), [Parameter(Mandatory)]$Catalog)
    $st = Get-SISetupUplinkState
    $defs = @{}; foreach ($s in @($Catalog.steps)) { if ($s -and -not ($s.PSObject.Properties['retired'] -and $s.retired)) { $defs[[string]$s.id] = $s } }
    $out = New-Object System.Collections.Generic.List[object]; $seen = @{}
    foreach ($x in @($Steps)) {
        if ($null -eq $x) { continue }
        $k = if ($x -is [System.Collections.IDictionary]) { [string]$x['key'] } else { [string]$x.key }
        $s = if ($x -is [System.Collections.IDictionary]) { [string]$x['state'] } else { [string]$x.state }
        if (-not $defs.ContainsKey($k) -or $seen.ContainsKey($k) -or -not $st.StepStates.ContainsKey($s)) { continue }
        $seen[$k] = 1
        $since = if ($x -is [System.Collections.IDictionary]) { $x['since'] } else { if ($x.PSObject.Properties['since']) { $x.since } else { $null } }
        $o = [ordered]@{ step = $k; required = [bool]$defs[$k].required; state = [string]$st.StepStates[$s] }
        if ("$since" -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { $o.sinceUtc = [string]$since }
        $out.Add([pscustomobject]$o)
        if ($out.Count -ge [int]$st.MaxSteps) { break }
    }
    , $out.ToArray()
}

function Test-SISetupResourceGroupName {
    <# PURE. 3.1.97 (framework HEARTBEAT-FIELDS v14): is -Value an Azure resource group name (1..90 letters, digits, . _ - ( ), not
       ending in .)? The same rule as the heartbeat's (Test-SIHeartbeatResourceGroupName); a test holds the two together. #>
    param($Value)
    [bool]($Value -is [string] -and $Value -cmatch '^[\p{L}\p{Nd}._\-()]{1,90}$' -and -not $Value.EndsWith('.'))
}

function Resolve-SISetupEndpointsSwitch {
    <# PURE. #1758: do the install's links go on the setup report? SI_Uplink_SendSetupEndpoints (setting) > the job variable
       SI_UPLINK_SENDSETUPENDPOINTS > auto (SetupEndpointsRings) -- the shared rules of Resolve-SIUplinkFieldSwitch
       (SI-HeartbeatJob.ps1); a process that has not loaded it gets the same rules here. -Value / -EnvValue: tests. Returns
       @{ On; Setting; Reason }. #>
    param([AllowNull()]$Ring, $Value = '__read__', $EnvValue = '__read__', [int[]]$ConfirmedRings)
    $st = Get-SISetupUplinkState
    $name = [string]$st.SetupEndpointsSetting
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name $name -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable($name.ToUpperInvariant()) }
    if (-not $PSBoundParameters.ContainsKey('ConfirmedRings')) { $ConfirmedRings = @($st.SetupEndpointsRings) }
    if (Get-Command -Name Resolve-SIUplinkFieldSwitch -ErrorAction SilentlyContinue) {
        return (Resolve-SIUplinkFieldSwitch -Name $name -Value $Value -EnvValue ([string]$EnvValue) -Ring $Ring -ConfirmedRings $ConfirmedRings)
    }
    $rn = -1
    if ($null -ne $Ring -and "$Ring".Trim() -ne '') { if (-not [int]::TryParse("$Ring", [ref]$rn)) { $rn = -1 } }
    $set = ''
    foreach ($v in @($Value, $EnvValue)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { $set = $(if ($v) { 'on' } else { 'off' }); break }
        $s = ([string]$v).Trim().Trim('$').ToLowerInvariant()
        if (-not $s) { continue }
        $set = $s; break
    }
    if ($set -in @('on', 'true', 'yes', 'enabled')) { return [pscustomobject]@{ On = $true; Setting = 'on'; Reason = "$name is on" } }
    if ($set -in @('off', 'false', 'no', 'disabled')) { return [pscustomobject]@{ On = $false; Setting = 'off'; Reason = "$name is off" } }
    if ($set -match '^(ring\s*)?[0-3](\s*[,;]\s*(ring\s*)?[0-3])*$') {
        $rings = @([regex]::Matches($set, '[0-3]') | ForEach-Object { [int]$_.Value })
        return [pscustomobject]@{ On = ($rn -ge 0 -and $rings -contains $rn); Setting = $set; Reason = "$name is on for ring(s) $($rings -join ', ')" }
    }
    [pscustomobject]@{ On = ($rn -ge 0 -and @($ConfirmedRings) -contains $rn); Setting = 'auto'; Reason = "$name is auto (confirmed rings: $(if (@($ConfirmedRings).Count) { @($ConfirmedRings) -join ', ' } else { 'none' }))" }
}

function Get-SISetupReportEndpoints {
    <# #1758. The setup report's Endpoints for this install: the checked list (ConvertTo-SITelemetryEndpointList: kind + url
       (+ label), each kind once, at most 12, https only) of -Endpoints, only while the switch is on for the ring
       (Resolve-SISetupEndpointsSwitch, -On overrides) AND the customer's own SI_Telemetry_SendEndpoints is on. Writes the
       entries one by one (none = left out), so every caller collects them with @(...). #>
    param([AllowNull()][object[]]$Endpoints, [AllowNull()]$Ring, [AllowNull()]$On = $null)
    $send = if ($null -ne $On) { [bool]$On } else { [bool](Resolve-SISetupEndpointsSwitch -Ring $Ring).On }
    if (-not $send -or -not (Test-SITelemetrySendEndpoints)) { return }
    ConvertTo-SITelemetryEndpointList -Items $Endpoints
}

function New-SISetupReport {
    <#
        PURE. The Kind=setup record for the uplink, or $null when nothing is to be sent (not identified, or -Scope off).
        Every control of -Scope is in it (Get-SISetupControlIds); a control without a state in -States is 'unknown'. A state
        outside the closed list becomes 'unknown'; a value is kept only for a control declared with an enum and only when
        it is one of the enum's values. Ids in -States outside the scope are NOT sent (an unknown id rejects the report).
        Fields: Schema, Kind, Product, Version, Ring, Edition, LastSeenUtc, [GetStarted], [Permissions, MissingIds], [ResourceGroup], [Endpoints], Controls --
        nothing else (Invardia refuses any other field on a setup report).
        #1758: -Endpoints (Get-SISetupReportEndpoints: already switched and checked) adds Endpoints after ResourceGroup when
        non-empty -- checked again here (ConvertTo-SITelemetryEndpointList), so a bad entry never reaches the wire.
        #1569: -Permissions (ConvertTo-SISetupPermissions) adds Permissions { expected, missing } + MissingIds only while
        SendPermissions is on (ON since #1624: the aggregate of every engine's newest check, ConvertTo-SISetupPermissionsFromRuns); -GetStarted (ConvertTo-SISetupGetStarted) adds GetStarted only while
        SendGetStarted is on (ON since 3.1.87: Invardia imported the hand-over's step ids).
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Catalog, [System.Collections.IDictionary]$States = @{},
          [ValidateSet('minimum', 'all', 'off')][string]$Scope = 'minimum', $Now, $Permissions, [object[]]$GetStarted,
          # 3.1.97: the install's own resource group (sent when it is an Azure resource group name; '' = not known, left out)
          [AllowEmptyString()][AllowNull()][string]$ResourceGroup = '',
          # #1758: the install's links (Get-SISetupReportEndpoints); none = left out
          [AllowNull()][object[]]$Endpoints)
    if ($Scope -eq 'off') { return $null }
    if ("$($Context.Mode)" -ne 'identified') { return $null }
    $ts = if ($Now) { ([datetime]$Now).ToUniversalTime() } else { [datetime]::UtcNow }
    $defs = @{}; foreach ($c in @($Catalog.controls)) { if ($c) { $defs[[string]$c.id] = $c } }
    $controls = New-Object System.Collections.Generic.List[object]
    foreach ($id in @(Get-SISetupControlIds -Catalog $Catalog -Scope $Scope)) {
        if ($id -notmatch (Get-SISetupUplinkState).IdPattern) { continue }
        $st = $States[$id]
        $state = if ($st -and (Get-SISetupUplinkState).States -contains "$($st.State)") { "$($st.State)" } else { 'unknown' }
        $item = [ordered]@{ id = $id; state = $state }
        $def = $defs[$id]
        if ($st -and $null -ne $st.Value -and "$($st.Value)" -ne '' -and $def -and $def.PSObject.Properties['enum'] -and (@($def.enum) -contains "$($st.Value)")) { $item['value'] = "$($st.Value)" }
        # #1618: framework UPLINK-SETUP -- the mail sender's 'off' is taken for every product whatever its enum (setup.ts:182)
        elseif ($st -and $id -eq (Get-SISetupUplinkState).MailOffControl -and "$($st.Value)" -ceq (Get-SISetupUplinkState).MailOffValue) { $item['value'] = "$($st.Value)" }
        # #1618: why it is unknown -- only behind SendReasonClass, only on 'unknown', only a class of the closed list
        if ((Get-SISetupUplinkState).SendReasonClass -and $state -eq 'unknown' -and $st -and (@((Get-SISetupUplinkState).ReasonClasses) -ccontains "$($st.ReasonClass)")) { $item['reasonClass'] = "$($st.ReasonClass)" }
        $controls.Add([pscustomobject]$item)
    }
    $o = [ordered]@{ Schema = 2; Kind = 'setup'; Product = (Get-SISetupUplinkState).Product }
    $ver = "$($Context.Version)".Trim(); if ($ver -match '^[0-9A-Za-z.+-]{1,50}$') { $o['Version'] = $ver }
    $ring = $null; if ($Context.PSObject.Properties['Ring']) { $ring = ConvertTo-SIReportedRing $Context.Ring }
    if ($null -ne $ring) { $o['Ring'] = [int]$ring }
    $ed = "$($Context.Edition)".Trim().ToLowerInvariant(); if (@('community', 'pro', 'trial') -contains $ed) { $o['Edition'] = $ed }
    $o['LastSeenUtc'] = $ts.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    if ((Get-SISetupUplinkState).SendGetStarted -and $null -ne $GetStarted -and @($GetStarted).Count) { $o['GetStarted'] = [object[]]@($GetStarted) }
    if ((Get-SISetupUplinkState).SendPermissions -and $null -ne $Permissions -and $Permissions.Permissions) {
        $o['Permissions'] = $Permissions.Permissions
        $o['MissingIds'] = [string[]]@($Permissions.MissingIds)
    }
    if (Test-SISetupResourceGroupName $ResourceGroup) { $o['ResourceGroup'] = $ResourceGroup }
    if ($null -ne $Endpoints) {
        $eps = @(ConvertTo-SITelemetryEndpointList -Items $Endpoints)
        if ($eps.Count) { $o['Endpoints'] = [object[]]$eps }
    }
    $o['Controls'] = $controls.ToArray()
    [pscustomobject]$o
}
