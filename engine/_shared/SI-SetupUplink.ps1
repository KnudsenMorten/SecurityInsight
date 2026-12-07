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
    # is filled from the release hand-over (setup-catalog.json) only when it imports it. REMOVE-ME: $true once Invardia says
    # its import holds SI's steps (its data/setup/securityinsight.json); until then the report goes without GetStarted. The
    # ONLY place to change. A refused report is sent again with the minimum controls only (SI-TelemetrySend.ps1).
    SendGetStarted = $false
    # #1569 (3.1.83 review, auto-decision (b)): Permissions + MissingIds are HELD. Built from the run-end self-check of
    # WHICHEVER engine ends first, the numbers described one arbitrary identity, not the install. Decided: the setup report
    # moves into the heartbeat job (daily) and Permissions are aggregated there from every engine's recorded check, newest per
    # identity -- not built in 3.1.83. REMOVE-ME when that aggregate is built: $true. The ONLY place to change.
    SendPermissions = $false
    # #1569 (8): the fixed MissingIds for the Pro database items that are not a role (setup.ts PERMISSION_ID)
    PermissionFixedIds = @{ connection = 'sql-connection'; 'sign-in' = 'sql-sign-in' }
    StepStates  = @{ ok = 'done'; missing = 'open'; 'n/a' = 'skipped' }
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

function New-SISetupReport {
    <#
        PURE. The Kind=setup record for the uplink, or $null when nothing is to be sent (not identified, or -Scope off).
        Every control of -Scope is in it (Get-SISetupControlIds); a control without a state in -States is 'unknown'. A state
        outside the closed list becomes 'unknown'; a value is kept only for a control declared with an enum and only when
        it is one of the enum's values. Ids in -States outside the scope are NOT sent (an unknown id rejects the report).
        Fields: Schema, Kind, Product, Version, Ring, Edition, LastSeenUtc, [GetStarted], [Permissions, MissingIds], Controls --
        nothing else (Invardia refuses any other field on a setup report).
        #1569: -Permissions (ConvertTo-SISetupPermissions) adds Permissions { expected, missing } + MissingIds only while
        SendPermissions is on (held in 3.1.83: one engine's check is not the install's -- see the state); -GetStarted (ConvertTo-SISetupGetStarted) adds GetStarted only while
        SendGetStarted is on (Invardia's closed list of SI's step ids is filled by its import of the hand-over first).
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$Catalog, [System.Collections.IDictionary]$States = @{},
          [ValidateSet('minimum', 'all', 'off')][string]$Scope = 'minimum', $Now, $Permissions, [object[]]$GetStarted)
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
    $o['Controls'] = $controls.ToArray()
    [pscustomobject]$o
}
