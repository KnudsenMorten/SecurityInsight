#Requires -Version 5.1
<#
    SECURITY BASELINE QUICK WINS (framework DOCS/REQUIREMENTS.md §12.11f CR8 items 4 + 5, §12.23 P7 / P8; SI #659).
    ONE library for the three changes, used by BOTH ways they reach an install:
      - a NEW install: the setup scripts, while the switch below is on (default ON since 2026-10-31, see
        Test-SISecurityBaselineNewInstall; Key Vault purge protection has its own switch, default OFF);
      - an EXISTING install: setup\Set-SICr8QuickWins.ps1, run through the Invardia Support app, one environment at a time
        (check first, a rollback record, read back after every change).
    The product updater changes none of this (§12.23 P8: "the updater changes no security; it only checks for drift") --
    EXCEPT Key Vault purge protection (#1151), SQL auditing (#1559) and the registry's admin user
    (Invoke-SIRegistryAdminConverge), which it converges on every update.

      1. the container registry's admin user OFF -- a static user name + password that can PUSH the image every job runs;
         only when no job and no app pulls with it (a managed-identity install pulls as its identity). Reversible.
      2. Key Vault purge protection ON -- a deleted vault (and its secrets) cannot be purged before its retention ends.
         ONE-WAY: Azure never turns purge protection off again.
      3. SQL auditing ON for the install's database server (every database on it) to the install's own Log Analytics
         workspace (diagnostic setting -> table SQLSecurityAuditEvents), the table kept at least 90 days. Reversible (the
         auditing setting is put back, the diagnostic setting removed). #1559: every sign-in and change by people and other
         identities is recorded (Azure's default groups + the change groups); SI's own engine / web / MCP service traffic is
         left out by ONE filter (the extended auditing setting's predicate). A server that already audits to a target that
         is not SI's is left as it is (skip, with the reason). The updater converges this on every update.

    Every function that talks to Azure takes -Arm, a script block  { param([string]$Method, [string]$Path, $Body) }:
    -Path is '/subscriptions/...?api-version=...'; it returns the parsed answer, $null for "not found" on a GET, and
    THROWS on any other error. Setup passes Invoke-SIArm; the cut-over passes the Support session's recording
    Invoke-InvardiaSupportArm; the tests pass a fake. No module, no az.
    PS 5.1 safe.
#>

# NO Set-StrictMode here -- it leaks into the caller's scope.

$script:SIBaselineAcrApi   = '2023-07-01'
$script:SIBaselineKvApi    = '2023-07-01'
$script:SIBaselineSqlApi   = '2021-11-01'
$script:SIBaselineDiagApi  = '2021-05-01-preview'
$script:SIBaselineLawApi   = '2022-10-01'
$script:SIBaselineAppApi   = '2025-07-01'
$script:SIBaselineAuditDiagName = 'si-sql-audit'
$script:SIBaselineAuditTable    = 'SQLSecurityAuditEvents'
$script:SIBaselineAuditDays     = 90
$script:SIBaselineMiApi         = '2023-01-31'
# #1559 (owner 2026-12-04: "most important is that we can troubleshoot in full and can show who made what change"; framework
# SECURITY-BASELINE-1, the ONE form): Azure's three default groups KEPT, the change groups ADDED, AUDIT_CHANGE_GROUP too (who
# changed or turned off the audit itself -- coordinator 2026-12-04). A customer's own extra groups are never dropped.
$script:SIBaselineAuditGroups = @(
    'SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP', 'FAILED_DATABASE_AUTHENTICATION_GROUP', 'BATCH_COMPLETED_GROUP',
    'DATABASE_ROLE_MEMBER_CHANGE_GROUP', 'DATABASE_PERMISSION_CHANGE_GROUP', 'DATABASE_PRINCIPAL_CHANGE_GROUP',
    'SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP', 'DATABASE_OBJECT_CHANGE_GROUP', 'SCHEMA_OBJECT_CHANGE_GROUP', 'AUDIT_CHANGE_GROUP')
# ONLY SI's own high-volume service identities are left out of the audit (the predicate). NEVER the updater, the database
# setup job (dbinit), tagging or the Support app: they make SI's schema and permission changes and must stay audited.
$script:SIBaselineAuditExcludedRoles = @('engine', 'web', 'mcp')
$script:SIBaselineAuditKeptRoles     = @('updater', 'dbinit', 'tagging')

# ON by default for a NEW install (2026-10-31, security audit): the registry's admin user off (only when every job and app
# pulls as its managed identity) and SQL auditing on. Off for one install: SI_SECURITY_BASELINE_NEW_INSTALL=0. An EXISTING
# install is not changed by this switch: the updater converges the registry's admin user, SQL auditing and Key Vault purge
# protection on every update, whatever the switch says; setup\Set-SISecurityBaseline.ps1 does the same by hand, one
# environment at a time. NOT YET PROVEN on a fresh test install -- the release that carries this needs that proof.
$script:SIBaselineNewInstallDefault = $true
# Key Vault purge protection is ONE-WAY (Azure never turns it off again). Owner decision 2026-11-03 (by mail): "On
# everywhere" -- ON by default for every new install (SI_SECURITY_BASELINE_KV_PURGE_PROTECTION=0 opts a test install out);
# every existing install was switched on through the Invardia Support app the same day, read back per install.
$script:SIBaselinePurgeProtectionDefault = $true

function ConvertFrom-SIBaselineSwitch {
    <# PURE. 1 / true / on / yes = $true; 0 / false / off / no = $false; anything else (unset included) = -Default. #>
    param([AllowNull()][string]$Value, [bool]$Default)
    $v = ([string]$Value).Trim().ToLowerInvariant()
    if ($v -in '1', 'true', 'on', 'yes') { return $true }
    if ($v -in '0', 'false', 'off', 'no') { return $false }
    return [bool]$Default
}

function Test-SISecurityBaselineNewInstall {
    <# PURE over the switch. True when a new install builds the security baseline (the registry's admin user off, SQL
       auditing on): the setting SI_SecurityBaseline_NewInstall (control switch; DATA-SI3-B004: never the environment) =
       1 / true / on / yes; 0 / false / off / no turns it off; anything else (unset included) = the built-in default (ON). Key Vault purge protection has its own switch
       (Test-SISecurityBaselinePurgeProtection). #>
    param([AllowNull()][string]$Value = $global:SI_SecurityBaseline_NewInstall, [bool]$Default = $script:SIBaselineNewInstallDefault)
    ConvertFrom-SIBaselineSwitch -Value $Value -Default $Default
}

function Test-SISecurityBaselineAppliesTo {
    <# PURE. Does setup apply the new-install baseline to THIS resource? Only to one THIS install created (-CreatedByThisInstall:
       the registry made in this run; the database server whose creation the guided install recorded), and only while the
       new-install switch is on. Running setup again over a live install (a re-run, "run the install command again") never
       changes a resource it did not create -- an existing install gets the baseline from the updater, on every update
       (Invoke-SIRegistryAdminConverge and its peers below), or from setup\Set-SISecurityBaseline.ps1. 2026-11-01. #>
    param([bool]$CreatedByThisInstall, [AllowNull()][string]$Value = $global:SI_SecurityBaseline_NewInstall, [bool]$Default = $script:SIBaselineNewInstallDefault)
    [bool]$CreatedByThisInstall -and (Test-SISecurityBaselineNewInstall -Value $Value -Default $Default)
}

function Test-SISecurityBaselinePurgeProtection {
    <# PURE over the switch. True when a new install's Key Vault is created with purge protection (ONE-WAY):
       the setting SI_SecurityBaseline_KvPurgeProtection = 0 / false / off / no turns it off (never the environment); anything else = the built-in default
       (ON, owner 2026-11-03). #>
    param([AllowNull()][string]$Value = $global:SI_SecurityBaseline_KvPurgeProtection, [bool]$Default = $script:SIBaselinePurgeProtectionDefault)
    ConvertFrom-SIBaselineSwitch -Value $Value -Default $Default
}

function Get-SIBaselineProp {
    <# PURE. A nested property of an ARM object (PSCustomObject or hashtable), $null when any step is missing. #>
    param($Object, [string[]]$Names)
    $o = $Object
    foreach ($n in $Names) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o = $o[$n] } else { return $null }; continue }
        $p = $o.PSObject.Properties[$n]
        if (-not $p) { return $null }
        $o = $p.Value
    }
    $o
}

function Get-SIBaselineEnvValue {
    <# PURE. The first non-empty value of environment variable -Name on any container of the given jobs / apps (ARM shape:
       properties.template.containers[].env[]). '' when none carries it. #>
    param([object[]]$Resources = @(), [Parameter(Mandatory)][string]$Name)
    foreach ($r in @($Resources | Where-Object { $null -ne $_ })) {
        foreach ($c in @(Get-SIBaselineProp $r @('properties', 'template', 'containers'))) {
            foreach ($e in @(Get-SIBaselineProp $c @('env'))) {
                if ($null -eq $e) { continue }
                if ([string](Get-SIBaselineProp $e @('name')) -eq $Name) {
                    $val = [string](Get-SIBaselineProp $e @('value'))
                    if ($val.Trim()) { return $val.Trim() }
                }
            }
        }
    }
    ''
}

function Get-SIBaselineArmList {
    <# Every item of an ARM list (follows nextLink). -Path includes the api-version. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path)
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Path
    for ($i = 0; $next -and $i -lt 50; $i++) {
        $page = & $Arm 'GET' $next $null
        if (-not $page) { break }
        foreach ($v in @(Get-SIBaselineProp $page @('value'))) { if ($null -ne $v) { $items.Add($v) } }
        $nl = [string](Get-SIBaselineProp $page @('nextLink'))
        $next = if ($nl) { $nl -replace '^https://management\.azure\.com', '' } else { '' }
    }
    $items.ToArray()
}

function Get-SIBaselineArmListComplete {
    <# Every item of an ARM list, or it THROWS: a page that does not answer, a page without its list, an item without its
       configuration, a next page that is not Azure's or repeats, more than -MaxPages pages. For a caller that acts on what is
       NOT in the list (Get-SIBaselineArmList returns what it got). -Path includes the api-version. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [int]$MaxPages = 200)
    $items = New-Object System.Collections.Generic.List[object]
    $seen = @{}; $next = $Path; $n = 0
    while ($next) {
        $n++
        if ($n -gt $MaxPages) { throw ('the list has more than {0} pages' -f $MaxPages) }
        if ($seen.ContainsKey($next)) { throw ('page {0} names a page that was read already' -f ($n - 1)) }
        $seen[$next] = $true
        $page = & $Arm 'GET' $next $null
        if ($null -eq $page) { throw ('page {0} gave no answer' -f $n) }
        # assigned as plain statements: an empty list must stay a list, never become $null
        $value = $null
        if ($page -is [System.Collections.IDictionary]) { $value = $page['value'] }
        elseif ($page.PSObject.Properties['value']) { $value = $page.PSObject.Properties['value'].Value }
        if ($null -eq $value) { throw ('page {0} carries no list' -f $n) }
        foreach ($v in @($value)) {
            if ($null -eq (Get-SIBaselineProp $v @('properties', 'configuration'))) { throw ('page {0} holds an item without its configuration' -f $n) }
            $items.Add($v)
        }
        $nl = ([string](Get-SIBaselineProp $page @('nextLink'))).Trim()
        $next = ''
        if ($nl) {
            $next = $nl -replace '^https://([a-z0-9-]+\.)*management\.azure\.com(:443)?(?=/)', ''
            if (-not $next.StartsWith('/')) { throw ('page {0} names a next page that is not Azure Resource Manager''s' -f $n) }
        }
    }
    $items.ToArray()
}

function Read-SIBaselineBack {
    <# Reads -Path back until -Test is true about it (an ARM change may finish a moment after its answer), at most -Tries
       reads, -PauseSeconds apart. Returns the last read. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][scriptblock]$Test,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Tries = 6, [int]$PauseSeconds = 5)
    $o = $null
    for ($i = 1; $i -le $Tries; $i++) {
        $o = & $Arm 'GET' $Path $null
        if ($o -and (& $Test $o)) { return $o }
        if ($i -lt $Tries) { & $Sleep $PauseSeconds }
    }
    $o
}

# ============================================================================================================== 1. REGISTRY

function ConvertTo-SIBaselineServerName {
    <# PURE. A registry's server as a job names it, comparable: lower case, no scheme, no path. #>
    param([AllowNull()][AllowEmptyString()][string]$Server)
    ((([string]$Server).Trim().ToLowerInvariant()) -replace '^https?://', '') -replace '/.*$', ''
}

function Get-SIRegistryAdminDecision {
    <#
        PURE. -Registry: the registry as ARM returns it (properties.adminUserEnabled, properties.loginServer). -Apps: the
        jobs and container apps that may pull from it (properties.configuration.registries[]).
        @{ Action = 'none' | 'off' | 'keep'; Reason; Users = names still pulling with the password }.
        'keep' = a job or app still signs in to THIS registry with its password: turning it off would stop that pull.
    #>
    param($Registry, [object[]]$Apps = @())
    $p = Get-SIBaselineProp $Registry @('properties')
    if (-not $p) { return @{ Action = 'none'; Reason = 'no container registry was found'; Users = @() } }
    if (-not [bool](Get-SIBaselineProp $p @('adminUserEnabled'))) { return @{ Action = 'none'; Reason = 'the registry''s admin user is already off'; Users = @() } }
    $server = ConvertTo-SIBaselineServerName ([string](Get-SIBaselineProp $p @('loginServer')))
    $users = New-Object System.Collections.Generic.List[string]
    foreach ($a in @($Apps | Where-Object { $null -ne $_ })) {
        foreach ($r in @(Get-SIBaselineProp $a @('properties', 'configuration', 'registries'))) {
            if ($null -eq $r) { continue }
            $rs = ConvertTo-SIBaselineServerName ([string](Get-SIBaselineProp $r @('server')))
            $pw = ([string](Get-SIBaselineProp $r @('passwordSecretRef'))).Trim()
            if ($pw -and (-not $server -or -not $rs -or $rs -eq $server)) { $users.Add([string](Get-SIBaselineProp $a @('name'))); break }
        }
    }
    if ($users.Count) {
        return @{ Action = 'keep'; Users = $users.ToArray()
                  Reason = ('the registry''s admin user stays on: {0} still pull(s) the image with its password -- they must pull as their managed identity first (run setup again with the managed identity)' -f ($users -join ', ')) }
    }
    @{ Action = 'off'; Reason = 'every job and app pulls its image as its managed identity: the registry''s admin user (a password that can replace the image) can be turned off'; Users = @() }
}

function Get-SIRegistryAdminPatchBody {
    <# PURE. The PATCH body that switches the registry's admin user on or off. #>
    param([Parameter(Mandatory)][bool]$Enabled)
    @{ properties = @{ adminUserEnabled = $Enabled } }
}

# THE RECORD ON THE REGISTRY ITSELF (3.1.119): the tag below, written with Azure's tags call as a MERGE of this ONE tag -- no
# other tag is read back into a write, sent or changed. Written BEFORE the setting it speaks of; without it nothing is changed.
#   "off by update <UTC date>"        the update turned it off, after its own check that no job and no app used it
#   "off by support <UTC date>"       support turned it off (Set-SISecurityBaseline)
#   "kept on by support <UTC date>"   support turned it on again (Set-SISecurityBaseline -Rollback): the updater leaves it on
# Only these exact texts count; any other value is no record. A record says nothing about the setting: that is always read.
$script:SIRegistryAdminTag = 'SI-RegistryAdminUser'
# (3.1.121) each of the two writes is told how many seconds one try may take (-Arm's 4th value): the updater keeps to it, two tries
# at most, so a step whose calls all hang ends well before the 15 minutes without a sign of life
$script:SIRegistryAdminWriteSeconds = 60

function Get-SIRegistryAdminMarkText {
    <# PURE. The record's text, with the UTC date. #>
    param([Parameter(Mandatory)][ValidateSet('off by update', 'off by support', 'kept on by support')][string]$What, [datetime]$Now = [datetime]::UtcNow)
    '{0} {1}' -f $What, $Now.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-SIRegistryAdminMark {
    <# PURE. The record on -Registry (as ARM returns it): @{ State = 'off' | 'held' | 'none'; By; Date; Text }. The tags are
       ENUMERATED, never asked for by a member name: a customer's tag may be called Keys or Count. #>
    param($Registry)
    $tags = Get-SIBaselineProp $Registry @('tags')
    $text = ''
    if ($tags -is [System.Collections.IDictionary]) { foreach ($e in $tags.GetEnumerator()) { if ([string]$e.Key -ieq $script:SIRegistryAdminTag) { $text = [string]$e.Value } } }
    elseif ($null -ne $tags) { foreach ($e in $tags.PSObject.Properties) { if ($e.Name -ieq $script:SIRegistryAdminTag) { $text = [string]$e.Value } } }
    $m = [regex]::Match($text, '\A(off by update|off by support|kept on by support) ([0-9]{4}-[0-9]{2}-[0-9]{2})\z')
    $d = [datetime]::MinValue
    if (-not $m.Success -or -not [datetime]::TryParseExact($m.Groups[2].Value, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return @{ State = 'none'; By = ''; Date = ''; Text = $text } }
    @{ State = $(if ($m.Groups[1].Value -ceq 'kept on by support') { 'held' } else { 'off' }); By = ($m.Groups[1].Value -split ' ')[-1]; Date = $m.Groups[2].Value; Text = $text }
}

function Read-SIRegistryAdminBack {
    <# Reads the registry after a change: @{ On = $true / $false as Azure answers it, $null when the last read gave no answer
       or no value; Mark = the record's text }. Stops at the first read that says what is asked for (-Enabled and / or
       -MarkText); at most 6 reads 5 seconds apart and 2 MINUTES IN ALL: every read is told how many seconds it may take
       (-Arm's 4th value: what is left, 30 at most), and none starts after them. NEVER throws. -Clock (tests): seconds since
       the start. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [AllowNull()]$Enabled = $null, [string]$MarkText = '',
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Clock)
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $Clock) { $Clock = { $watch.Elapsed.TotalSeconds } }
    $limit = 120
    for ($i = 1; ; $i++) {
        $read = $null; $mark = ''
        try {
            $o = & $Arm 'GET' $Path $null ([int][Math]::Max(1, [Math]::Min(30, [Math]::Floor($limit - [double](& $Clock)))))
            $read = Get-SIBaselineProp $o @('properties', 'adminUserEnabled'); $mark = [string](Get-SIRegistryAdminMark $o).Text
        } catch { $read = $null }
        if ($null -ne $read -and ($null -eq $Enabled -or [bool]$read -eq [bool]$Enabled) -and (-not $MarkText -or $mark -ceq $MarkText)) { break }
        if ($i -ge 6 -or ([double](& $Clock) + 5) -ge $limit) { break }
        & $Sleep 5
    }
    @{ On = $(if ($null -eq $read) { $null } else { [bool]$read }); Mark = $mark }
}

function Set-SIRegistryAdmin {
    <# Switches the registry's admin user (-Enabled) and READS IT BACK; nothing else is sent. Returns @{ Ok; Line; On }. Never
       throws for a read-back that disagrees or does not answer (Ok = $false, said); throws when Azure refuses the change. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][bool]$Enabled, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $path = '{0}?api-version={1}' -f $RegistryId.TrimEnd('/'), $script:SIBaselineAcrApi
    $null = & $Arm 'PATCH' $path (Get-SIRegistryAdminPatchBody -Enabled $Enabled) $script:SIRegistryAdminWriteSeconds
    # a value that is not in the answer is not "off": only a read true / false counts
    $back = Read-SIRegistryAdminBack -Arm $Arm -Path $path -Enabled $Enabled -Sleep $Sleep; $on = $back.On
    $name = ($RegistryId.TrimEnd('/') -split '/')[-1]
    if ($null -eq $on) { return @{ Ok = $false; On = $null; Mark = $back.Mark; Line = ('the admin user of registry {0} could not be read back after the change' -f $name) } }
    $said = if ($on) { 'ON' } else { 'OFF' }
    if ($on -ne $Enabled) { return @{ Ok = $false; On = $on; Mark = $back.Mark; Line = ('the admin user of registry {0} still reads {1} after the change' -f $name, $said) } }
    @{ Ok = $true; On = $on; Mark = $back.Mark; Line = ('the admin user of registry {0} is {1} (read back)' -f $name, $said) }
}

function Set-SIRegistryAdminRecorded {
    <#
        The record FIRST (-MarkText, a merge of that one tag), read back; then the admin user (-Enabled), read back.
        @{ Ok; Stage = 'record' | 'admin'; On; Why; Line }: Stage 'record' = the record is not there, so the admin user was NOT
        touched. A call that gave an error is read back first: its answer can be lost while the change was made. Why = that
        error ('' = none). Other = the record's text when the last read shows ANOTHER one than this call wrote (3.1.121: support and
        an update in the same seconds), else ''. NEVER throws. Line is the support script's; the updater says it in its own words.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][bool]$Enabled, [Parameter(Mandatory)][string]$MarkText,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $id = $RegistryId.TrimEnd('/'); $name = ($id -split '/')[-1]; $path = '{0}?api-version={1}' -f $id, $script:SIBaselineAcrApi
    $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0].Trim() }
    $why = ''
    try { $null = & $Arm 'PATCH' ('{0}/providers/Microsoft.Resources/tags/default?api-version=2021-04-01' -f $id) ([ordered]@{ operation = 'Merge'; properties = [ordered]@{ tags = [ordered]@{ ($script:SIRegistryAdminTag) = $MarkText } } }) $script:SIRegistryAdminWriteSeconds }
    catch { $why = & $first $_ }
    if ((Read-SIRegistryAdminBack -Arm $Arm -Path $path -MarkText $MarkText -Sleep $Sleep).Mark -cne $MarkText) {
        if (-not $why) { $why = 'it does not read back' }
        return @{ Ok = $false; Stage = 'record'; On = $null; Why = $why; Other = ''; Line = ('the admin user of registry {0} was NOT changed: its record, the tag {1}, could not be written first ({2})' -f $name, $script:SIRegistryAdminTag, $why) }
    }
    $why = ''
    try { $x = Set-SIRegistryAdmin -Arm $Arm -RegistryId $id -Enabled $Enabled -Sleep $Sleep }
    catch {
        $why = & $first $_
        $back = Read-SIRegistryAdminBack -Arm $Arm -Path $path -Enabled $Enabled -Sleep $Sleep; $on = $back.On
        $x = @{ Ok = ($null -ne $on -and $on -eq $Enabled); On = $on; Mark = $back.Mark; Line = ('the admin user of registry {0} {1} ({2})' -f $name, $(if ($null -eq $on) { 'could not be read after the change gave an error' } elseif ($on -eq $Enabled) { 'is {0} (read back), though the change gave an error' -f $(if ($on) { 'ON' } else { 'OFF' }) } else { 'was not changed: it still reads {0}' -f $(if ($on) { 'ON' } else { 'OFF' }) }), $why) }
    }
    $rec = if ($x.Ok) { ', recorded on the registry as "{0}" (tag {1})' } else { ' -- the record "{0}" (tag {1}) is on the registry already; it changes nothing by itself' }
    # the same read that said on / off holds the record too: another one than ours = somebody else wrote it in the same seconds
    $other = if ($null -ne $x.On -and [string]$x.Mark -cne $MarkText) { if ([string]$x.Mark) { [string]$x.Mark } else { 'no record' } } else { '' }
    if ($other) { $rec = ' -- BUT its record was changed at the same time: the tag {1} was written as "{0}" and now reads "{2}". Read the registry again and decide which one holds' }
    @{ Ok = $x.Ok; Stage = 'admin'; On = $x.On; Why = $why; Other = $other; Line = $x.Line + ($rec -f $MarkText, $script:SIRegistryAdminTag, $other) }
}

function Invoke-SIRegistryAdminConverge {
    <#
        THE UPDATER'S CALL, on every update: the install's OWN registry (-RegistryId, in the install's resource group) to
        admin user OFF -- the state a new install ends in.
          already      it is off: one line, no list read, no write
          off          recorded on the registry (the tag SI-RegistryAdminUser), then turned off, each read back -- only when
                       no job and no container app of the resource group pulls with the registry's password
                       (Get-SIRegistryAdminDecision)
          held         support's record says it is kept on: left on, nothing changed, said
          kept         a job or app pulls with it: left on, every one named
          not-own      not in the install's resource group, or no job of the install pulls from it: not touched
          not-checked  the registry, the jobs or the apps could not be read completely: nothing changed
          refused      the record could not be written (nothing was turned off), or the change gave an error and the registry
                       still reads on
          unconfirmed  the change does not read back, or it gave an error and the registry cannot be read
          other-record it is off, but its record was changed by somebody else in the same seconds (support's way back): said
        A record "off" while the user is on means nothing: the next update tries again and writes the new date.
        A record is written BEFORE the change, and the change can be refused: its date says when the update looked and found no
        use, never since when the user is off.
        'No job and no app used it' is said of this installation only, and only when the update's own check made the change:
        use from outside it cannot be seen.
        Every Line is sent on the run report through the uplink's redaction: no ':' or '=' right after the word password.
        Idempotent. NEVER THROWS. Returns [pscustomobject]@{ Registry; Action; Users; Line }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$RegistryId, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [datetime]$Now = [datetime]::UtcNow)
    $id = $RegistryId.Trim().TrimEnd('/')
    $name = ($id -split '/')[-1]
    $done = { param($Action, $Text, $Users = @()) [pscustomobject]@{ Registry = $name; Action = $Action; Users = @($Users); Line = ('container registry {0}: {1}' -f $name, $Text) } }
    $holdText = { param($Date) 'the admin user stays on, recorded as kept on by Invardia support since {0} -- the update changes nothing while that record stands' -f $Date }
    $what = 'the registry'
    try {
        $reg = & $Arm 'GET' ('{0}?api-version={1}' -f $id, $script:SIBaselineAcrApi) $null
        if ($null -eq $reg) { return (& $done 'not-own' 'it is not in the install''s own resource group -- its admin user was not touched') }
        $on = Get-SIBaselineProp $reg @('properties', 'adminUserEnabled')
        $server = ([string](Get-SIBaselineProp $reg @('properties', 'loginServer'))).Trim()
        if ($null -eq $on -or -not $server) { throw 'the answer does not say whether the admin user is on, or names no login server' }
        $mark = Get-SIRegistryAdminMark $reg
        if (-not [bool]$on) {
            $since = if ($mark.State -eq 'held') { ', but recorded as kept on by Invardia support since {0}' }
                     elseif ($mark.By -eq 'update') { ' -- the update''s check of {0} found that no job and no app of this installation used it; use from outside the installation is not known' }
                     else { '' }
            return (& $done 'already' ('the admin user is off (read)' + ($since -f $mark.Date)))
        }
        if ($mark.State -eq 'held') { return (& $done 'held' (& $holdText $mark.Date)) }
        $app = '{0}/providers/Microsoft.App' -f ($id -replace '(?i)/providers/Microsoft\.ContainerRegistry/.*$', '')
        $what = 'the jobs'
        $jobs = @(Get-SIBaselineArmListComplete -Arm $Arm -Path ('{0}/jobs?api-version={1}' -f $app, $script:SIBaselineAppApi))
        $what = 'the container apps'
        $apps = @(Get-SIBaselineArmListComplete -Arm $Arm -Path ('{0}/containerApps?api-version={1}' -f $app, $script:SIBaselineAppApi))
        $what = 'who pulls from it'
        $own = $false
        foreach ($j in $jobs) { foreach ($r in @(Get-SIBaselineProp $j @('properties', 'configuration', 'registries'))) { if ((ConvertTo-SIBaselineServerName ([string](Get-SIBaselineProp $r @('server')))) -eq (ConvertTo-SIBaselineServerName $server)) { $own = $true } } }
        if (-not $own) { return (& $done 'not-own' 'no job of this install pulls its image from it -- its admin user was not touched') }
        $d = Get-SIRegistryAdminDecision -Registry $reg -Apps ($jobs + $apps)
        if ($d.Action -eq 'keep') { return (& $done 'kept' ('the admin user stays on -- still used to pull the image by {0}. They must pull as their managed identity first; the next update checks again' -f (@($d.Users) -join ', ')) $d.Users) }
        if ($d.Action -ne 'off') { throw 'no decision could be made' }
        # read again right before the first write: support may have recorded that it stays on while the lists were read
        $what = 'the registry'
        $fresh = & $Arm 'GET' ('{0}?api-version={1}' -f $id, $script:SIBaselineAcrApi) $null
        if ($null -eq $fresh) { throw 'it gave no answer right before the change' }
        $mark = Get-SIRegistryAdminMark $fresh
        if ($mark.State -eq 'held') { return (& $done 'held' (& $holdText $mark.Date)) }
    } catch { return (& $done 'not-checked' ('the admin user was not checked -- {0} could not be read completely ({1}). Nothing was changed; the next update tries again' -f $what, (("$($_.Exception.Message)") -split "`n")[0].Trim())) }
    $x = Set-SIRegistryAdminRecorded -Arm $Arm -RegistryId $id -Enabled $false -MarkText (Get-SIRegistryAdminMarkText -What 'off by update' -Now $Now) -Sleep $Sleep
    if ($x.Stage -eq 'record') {
        $by = if ($x.Why -match '(?i)RequestDisallowedByPolicy|disallowed by policy') { 'an Azure policy refused its record' } else { 'its record could not be written first' }
        return (& $done 'refused' ('the admin user was left on -- {0}, the tag {1} on the registry ({2}). Nothing was turned off; the next update tries again' -f $by, $script:SIRegistryAdminTag, $x.Why))
    }
    if ($x.Other) {
        $om = Get-SIRegistryAdminMark @{ tags = @{ $script:SIRegistryAdminTag = $x.Other } }
        if ([bool]$x.On -and $om.State -eq 'held') { return (& $done 'held' (& $holdText $om.Date)) }
        if ($x.Ok) { return (& $done 'other-record' ('the admin user was turned off and read back, but its record was changed at the same time{0} (the tag {1} on the registry). When it is needed, support turns it on again' -f $(if ($om.State -eq 'held') { ' and now says kept on by Invardia support since {0}' -f $om.Date } else { '' }), $script:SIRegistryAdminTag)) }
    }
    if ($x.Ok) { return (& $done 'off' ('the admin user was turned off and read back -- no job and no app of this installation used it; use from outside the installation is not known (recorded in the registry''s tag {0})' -f $script:SIRegistryAdminTag)) }
    if (-not $x.Why) { return (& $done 'unconfirmed' 'the admin user was asked to be turned off, but it does not read back as off -- the next update checks again') }
    if ($null -eq $x.On) { return (& $done 'unconfirmed' ('turning the admin user off is not confirmed -- the change gave an error ({0}) and the registry could not be read after it; the next update checks again' -f $x.Why)) }
    & $done 'refused' ('the admin user could not be turned off ({0}). The next update tries again' -f $x.Why)
}

# ============================================================================================================== 2. KEY VAULT

function Get-SIKeyVaultPurgeDecision {
    <# PURE. -Vault: the vault as ARM returns it. @{ Action = 'none' | 'on'; Reason }. ONE-WAY: Azure never turns purge
       protection off again, so 'on' is said with that. #>
    param($Vault)
    $p = Get-SIBaselineProp $Vault @('properties')
    if (-not $p) { return @{ Action = 'none'; Reason = 'no Key Vault was found' } }
    if ([bool](Get-SIBaselineProp $p @('enablePurgeProtection'))) { return @{ Action = 'none'; Reason = 'purge protection is already on' } }
    $days = Get-SIBaselineProp $p @('softDeleteRetentionInDays')
    $d = if ($null -ne $days -and "$days" -ne '') { [int]$days } else { 90 }
    @{ Action = 'on'; Reason = ('purge protection can be turned on: a deleted vault and its secrets then cannot be purged for {0} days -- ONE-WAY, Azure never turns it off again; the vault''s name stays taken for those days after a delete' -f $d) }
}

function Set-SIKeyVaultPurgeProtection {
    <# Turns purge protection ON and READS IT BACK. ONE-WAY (there is no off). Returns @{ Ok; Line }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$VaultId, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $path = '{0}?api-version={1}' -f $VaultId.TrimEnd('/'), $script:SIBaselineKvApi
    $null = & $Arm 'PATCH' $path @{ properties = @{ enablePurgeProtection = $true } }
    $back = Read-SIBaselineBack -Arm $Arm -Path $path -Sleep $Sleep -Test { param($o) [bool](Get-SIBaselineProp $o @('properties', 'enablePurgeProtection')) }
    $name = ($VaultId -split '/')[-1]
    if ([bool](Get-SIBaselineProp $back @('properties', 'enablePurgeProtection'))) { return @{ Ok = $true; Line = ('Key Vault {0}: purge protection ON (read back; one-way)' -f $name) } }
    @{ Ok = $false; Line = ('Key Vault {0}: purge protection still reads off after the change' -f $name) }
}

function Invoke-SIKeyVaultPurgeConverge {
    <#
        #1151 (6) SEC-03 (framework §4.5 "Key Vault purge protection on"): brings each of the install's vaults (-VaultIds, ARM
        ids) to purge protection ON -- the step the UPDATER runs on every update, so an existing install reaches the state a new
        install is created with (setup also calls it for a vault it found). Per vault: read it; already on = nothing changed
        (said once); off = ONE PATCH { properties: { enablePurgeProtection: true } } and a READ-BACK with retries (an ARM
        change can show a moment after its answer). ONE-WAY: Azure never turns purge protection off again -- every line that
        turns it on says so. NEVER THROWS and never holds anything: a refused PATCH, a vault that cannot be read or a
        read-back that still says off is ONE line and the next update tries again. Idempotent.
        Returns @{ Results = @( @{ Vault; Action = already | on | failed | unconfirmed | missing } ); Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [string[]]$VaultIds = @(), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [int]$Tries = 10, [int]$PauseSeconds = 6)
    $results = New-Object System.Collections.Generic.List[object]
    $lines = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($id in @($VaultIds | Where-Object { "$_".Trim() })) {
        $vid = "$id".Trim().TrimEnd('/')
        if ($seen.ContainsKey($vid.ToLowerInvariant())) { continue }
        $seen[$vid.ToLowerInvariant()] = $true
        $name = ($vid -split '/')[-1]
        $path = '{0}?api-version={1}' -f $vid, $script:SIBaselineKvApi
        $res = 'failed'
        try {
            $v = $null
            try { $v = & $Arm 'GET' $path $null } catch { $lines.Add(('Key Vault {0}: purge protection not checked -- the vault could not be read ({1}); the next update tries again' -f $name, $_.Exception.Message)); $results.Add([pscustomobject]@{ Vault = $name; Action = 'failed' }); continue }
            if (-not $v) { $lines.Add(('Key Vault {0}: not found in the install''s resource group -- purge protection not checked' -f $name)); $results.Add([pscustomobject]@{ Vault = $name; Action = 'missing' }); continue }
            $d = Get-SIKeyVaultPurgeDecision -Vault $v
            if ($d.Action -ne 'on') { $lines.Add(('Key Vault {0}: purge protection is on (read)' -f $name)); $results.Add([pscustomobject]@{ Vault = $name; Action = 'already' }); continue }
            try { $null = & $Arm 'PATCH' $path @{ properties = @{ enablePurgeProtection = $true } } }
            catch { $lines.Add(('Key Vault {0}: purge protection could not be turned on ({1}) -- nothing else changed; the next update tries again' -f $name, $_.Exception.Message)); $results.Add([pscustomobject]@{ Vault = $name; Action = 'failed' }); continue }
            $back = $null
            try { $back = Read-SIBaselineBack -Arm $Arm -Path $path -Sleep $Sleep -Tries $Tries -PauseSeconds $PauseSeconds -Test { param($o) [bool](Get-SIBaselineProp $o @('properties', 'enablePurgeProtection')) } } catch { $back = $null }
            if ([bool](Get-SIBaselineProp $back @('properties', 'enablePurgeProtection'))) {
                $res = 'on'
                $lines.Add(('Key Vault {0}: purge protection turned ON and read back -- this cannot be turned off again (Azure keeps a deleted vault and its secrets for their retention days)' -f $name))
            } else {
                $res = 'unconfirmed'
                $lines.Add(('Key Vault {0}: purge protection was asked for (it cannot be turned off again), but it does not read back as on yet -- the next update reads it again' -f $name))
            }
        } catch { $res = 'failed'; $lines.Add(('Key Vault {0}: purge protection not checked ({1}) -- the next update tries again' -f $name, $_.Exception.Message)) }
        $results.Add([pscustomobject]@{ Vault = $name; Action = $res })
    }
    [pscustomobject]@{ Results = $results.ToArray(); Lines = $lines.ToArray() }
}

# ============================================================================================================== 3. SQL AUDIT

function Get-SISqlAuditDiagnosticBody {
    <# PURE. The diagnostic setting on the server's master database that sends the audit to the workspace, into the
       resource-specific table SQLSecurityAuditEvents (Dedicated). #>
    param([Parameter(Mandatory)][string]$WorkspaceResourceId)
    @{ properties = @{ workspaceId = $WorkspaceResourceId; logAnalyticsDestinationType = 'Dedicated'
                       logs = @(@{ category = $script:SIBaselineAuditTable; enabled = $true }) } }
}

function Get-SISqlAuditPrincipal {
    <# PURE. How Azure SQL's audit names a managed identity: '<clientId>@<tenantId>' (lower case). '' unless BOTH are GUIDs --
       nothing else ever enters the predicate (no quote, no operator). #>
    param([AllowNull()][string]$ClientId, [AllowNull()][string]$TenantId)
    $g = '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
    $c = ([string]$ClientId).Trim(); $t = ([string]$TenantId).Trim()
    if ($c -notmatch $g -or $t -notmatch $g) { return '' }
    ('{0}@{1}' -f $c, $t).ToLowerInvariant()
}

function Get-SISqlAuditActionId {
    <# PURE. A server-audit action code ('BCM ', 'RCM ': 4 characters, space padded) as the INTEGER a predicate's action_id
       compares with: the code's ASCII bytes read little-endian ('BCM ' = 0x204D4342 = 541934402). The 4-character code
       itself is refused or mismatched by the audit (framework SECURITY-BASELINE-1, proven live 2026-12-04). #>
    param([Parameter(Mandatory)][ValidatePattern('^[A-Z ]{1,4}$')][string]$Code)
    $b = [Text.Encoding]::ASCII.GetBytes($Code.PadRight(4))
    [int64][BitConverter]::ToUInt32($b, 0)
}

function Get-SISqlAuditPredicate {
    <#
        PURE. THE ONE AUDIT FILTER (framework SECURITY-BASELINE-1, proven live at internal 2026-12-04): PRINCIPAL **AND** ACTION,
        never the principal alone -- the engine and the web app run the support open / close / sweep, whose rights changes a
        principal-only filter would hide. Left out are ONLY the excluded identities' BATCH COMPLETED and RPC COMPLETED events:
          (server_principal_name <> '<engine>' AND server_principal_name <> '<web>' AND server_principal_name <> '<mcp>')
            OR (action_id <> 541934402 AND action_id <> 541934418)
        action_id as INTEGERS (Get-SISqlAuditActionId 'BCM ' / 'RCM '). Principals that are not '<guid>@<guid>' are dropped
        (never quoted into the filter); duplicates once. No principal = '' (audit everything).
    #>
    param([AllowNull()][string[]]$Principals = @())
    $ok = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($Principals)) {
        $x = ([string]$p).Trim().ToLowerInvariant()
        if ($x -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -and -not $ok.Contains($x)) { $ok.Add($x) }
    }
    if (-not $ok.Count) { return '' }
    '({0}) OR (action_id <> {1} AND action_id <> {2})' -f (@($ok | ForEach-Object { "server_principal_name <> '{0}'" -f $_ }) -join ' AND '), (Get-SISqlAuditActionId 'BCM '), (Get-SISqlAuditActionId 'RCM ')
}

function Get-SISqlAuditPredicateShape {
    <# PURE. What a predicate as Azure returns it says: @{ Form = 'none' | 'si' (SecurityInsight's form: the principals, OR the
       batch / RPC completed actions) | 'other' (anything else -- a principal-only filter included); Principals (sorted,
       lower case; SI's form only) }. #>
    param([AllowNull()][string]$Predicate)
    $p = [regex]::Replace(([string]$Predicate), '\s+', ' ').Trim()
    if (-not $p) { return @{ Form = 'none'; Principals = @() } }
    $m = [regex]::Match($p, "(?i)^\((?<p>[^()]*)\) OR \(action_id ?<> ?(?<a>\d+) AND action_id ?<> ?(?<b>\d+)\)$")
    if (-not $m.Success) { return @{ Form = 'other'; Principals = @() } }
    $acts = @([int64]$m.Groups['a'].Value, [int64]$m.Groups['b'].Value | Sort-Object)
    $wantActs = (@((Get-SISqlAuditActionId 'BCM '), (Get-SISqlAuditActionId 'RCM ')) | Sort-Object) -join ','
    if (($acts -join ',') -ne $wantActs) { return @{ Form = 'other'; Principals = @() } }
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($term in ([regex]::Split($m.Groups['p'].Value, '(?i) AND '))) {
        $t = [regex]::Match($term, "(?i)^ ?server_principal_name ?<> ?N?'([^']+)' ?$")
        if (-not $t.Success) { return @{ Form = 'other'; Principals = @() } }
        $n = $t.Groups[1].Value.Trim().ToLowerInvariant(); if (-not $names.Contains($n)) { $names.Add($n) }
    }
    @{ Form = 'si'; Principals = @($names | Sort-Object) }
}

function Test-SISqlAuditScopeMatch {
    <# PURE. Do the audited groups and the filter of -Setting (an auditing / extended auditing setting) match what SI wants:
       every group of the list present (a customer's extra group is fine) and the filter in SecurityInsight's form leaving out
       EXACTLY -Principals? A filter in any other form (a principal-only one, a customer's) does not match: it is REPLACED by
       SI's form, and the reason quotes it (the log). @{ Groups; Predicate; MissingGroups; Foreign; Reason }. #>
    param($Setting, [AllowNull()][string[]]$Principals = @())
    $have = @(@(Get-SIBaselineProp $Setting @('properties', 'auditActionsAndGroups')) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToUpperInvariant() })
    $missing = @($script:SIBaselineAuditGroups | Where-Object { $have -notcontains $_ })
    $wantText = Get-SISqlAuditPredicate -Principals $Principals
    $want = Get-SISqlAuditPredicateShape -Predicate $wantText
    $raw = [string](Get-SIBaselineProp $Setting @('properties', 'predicateExpression'))
    $is = Get-SISqlAuditPredicateShape -Predicate $raw
    $predOk = ($is.Form -eq $want.Form) -and ((@($is.Principals) -join ',') -eq (@($want.Principals) -join ','))
    $why = New-Object System.Collections.Generic.List[string]
    if ($missing.Count) { $why.Add(('{0} audit group(s) missing ({1})' -f $missing.Count, ($missing -join ', '))) }
    if (-not $predOk) {
        if ($is.Form -eq 'other') { $q = [regex]::Replace($raw, '\s+', ' ').Trim(); if ($q.Length -gt 300) { $q = $q.Substring(0, 297) + '...' }; $why.Add(('the filter on the server is not SecurityInsight''s form and is replaced: {0}' -f $q)) }
        else { $why.Add(('the filter leaves out {0} identit{1}, SI wants {2}' -f @($is.Principals).Count, $(if (@($is.Principals).Count -eq 1) { 'y' } else { 'ies' }), @($want.Principals).Count)) }
    }
    @{ Groups = (-not $missing.Count); Predicate = $predOk; MissingGroups = $missing; Foreign = ($is.Form -eq 'other'); Reason = ($why -join '; ') }
}

function Get-SISqlAuditSettingBody {
    <# PURE. The server's EXTENDED auditing setting (#1559; only that one carries predicateExpression, and it is the same server
       audit): on, to Azure Monitor (the diagnostic setting above), the groups of $script:SIBaselineAuditGroups plus any group
       -Current already audits (a customer's own group is never dropped), and SI's filter for -ExcludePrincipals
       ('<clientId>@<tenantId>', SI's engine / web / MCP identities only). No principal = an empty filter (audit everything).
       EVERY OTHER FIELD -Current holds (isDevopsAuditEnabled, queueDelayMs, retentionDays, isManagedIdentityInUse, the storage
       fields, ...) is SENT BACK as read: a PUT resets what it omits (framework SECURITY-BASELINE-1).
       -KeepPredicate: the filter -Current holds is sent back as it is (the identities to leave out were not all read: the
       missing groups are still added, the filter is never changed on a partial read). #>
    param([AllowNull()][string[]]$ExcludePrincipals = @(), $Current, [switch]$KeepPredicate)
    $groups = New-Object System.Collections.Generic.List[string]
    foreach ($g in @($script:SIBaselineAuditGroups) + @(@(Get-SIBaselineProp $Current @('properties', 'auditActionsAndGroups')) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToUpperInvariant() })) {
        if (-not $groups.Contains($g)) { $groups.Add($g) }
    }
    $props = [ordered]@{}
    $cp = Get-SIBaselineProp $Current @('properties')
    if ($cp -is [System.Collections.IDictionary]) { foreach ($k in @($cp.Keys)) { $props[[string]$k] = $cp[$k] } }
    elseif ($null -ne $cp) { foreach ($pp in @($cp.PSObject.Properties)) { $props[$pp.Name] = $pp.Value } }
    $props['state'] = 'Enabled'; $props['isAzureMonitorTargetEnabled'] = $true
    $props['auditActionsAndGroups'] = $groups.ToArray()
    $props['predicateExpression'] = if ($KeepPredicate) { [string](Get-SIBaselineProp $Current @('properties', 'predicateExpression')) } else { (Get-SISqlAuditPredicate -Principals $ExcludePrincipals) }
    # 3.1.82 (found live by PIM, framework SECURITY-BASELINE-1): Azure refuses predicateExpression = '' (HTTP 400
    # BlobAuditingPredicateExpressionEmpty -- the whole PUT fails). No filter = the field LEFT OUT (everything audited), never ''.
    if (-not ([string]$props['predicateExpression']).Trim()) { $props.Remove('predicateExpression') }
    @{ properties = $props }
}

function Get-SISqlAuditForeignTarget {
    <# PURE. Does the server already send its audit somewhere that is NOT SI's own workspace? THE ONE LIST (framework
       SECURITY-BASELINE-1): a diagnostic setting on master that carries the audit (SQLSecurityAuditEvents, or the audit /
       allLogs group) with a workspaceId that is not SI's, a storageAccountId, an eventHubAuthorizationRuleId OR an
       eventHubName alone, or a marketplacePartnerId; or the auditing setting's own storageEndpoint. '' = none; else one line
       naming it. Owner 2026-12-04: such a server is left as it is -- no second target, no change to the customer's feed. #>
    param($Auditing, $Extended, [object[]]$DiagnosticSettings = @(), [Parameter(Mandatory)][string]$WorkspaceResourceId)
    foreach ($a in @($Auditing, $Extended)) {
        $ep = [string](Get-SIBaselineProp $a @('properties', 'storageEndpoint'))
        if ($ep.Trim()) { return ('the server''s auditing already writes to the storage account {0}' -f $ep.Trim()) }
    }
    $mine = $WorkspaceResourceId.Trim().TrimEnd('/').ToLowerInvariant()
    foreach ($s in @($DiagnosticSettings | Where-Object { $null -ne $_ })) {
        $audit = $false
        foreach ($l in @(Get-SIBaselineProp $s @('properties', 'logs'))) {
            if ($null -eq $l) { continue }
            $cat = [string](Get-SIBaselineProp $l @('category')); $grp = [string](Get-SIBaselineProp $l @('categoryGroup'))
            if ([bool](Get-SIBaselineProp $l @('enabled')) -and ($cat -eq $script:SIBaselineAuditTable -or $grp -in 'audit', 'allLogs')) { $audit = $true }
        }
        if (-not $audit) { continue }
        $name = [string](Get-SIBaselineProp $s @('name'))
        $v = { param($n) ([string](Get-SIBaselineProp $s @('properties', $n))).Trim() }
        $ws = (& $v 'workspaceId').TrimEnd('/')
        if ($ws -and $ws.ToLowerInvariant() -ne $mine) { return ('the diagnostic setting {0} already sends the SQL audit to the workspace {1}' -f $name, ($ws -split '/')[-1]) }
        if (& $v 'storageAccountId') { return ('the diagnostic setting {0} already sends the SQL audit to the storage account {1}' -f $name, ((& $v 'storageAccountId') -split '/')[-1]) }
        if ((& $v 'eventHubAuthorizationRuleId') -or (& $v 'eventHubName')) { return ('the diagnostic setting {0} already sends the SQL audit to an event hub{1}' -f $name, $(if (& $v 'eventHubName') { ' (' + (& $v 'eventHubName') + ')' } else { '' })) }
        if (& $v 'marketplacePartnerId') { return ('the diagnostic setting {0} already sends the SQL audit to a partner solution' -f $name) }
    }
    ''
}

function Get-SISqlAuditExcludedPrincipals {
    <#
        #1559. The principals the audit filter leaves out: the install's OWN engine, web and MCP identities ONLY
        ($script:SIBaselineAuditExcludedRoles), each name from the identity-names record (cfg.InstallState 'IdentityNames',
        -IdentityNames: its JSON or the parsed object; no record = the standard names id-si-<role>), resolved to its client id
        by an ARM GET of the user-assigned identity in -ResourceGroup (re-read on every call: an identity move changes the
        client id). The tenant is the identity's own (properties.tenantId), else -TenantId.
        NEVER excluded: the updater, the database setup job, tagging, the Support app -- and an engine / web / MCP identity
        that is ALSO one of those (the same name or the same client id, an older install's shared identity) stays audited.
        A role that cannot be resolved is left out of the filter: that identity stays audited (more audit, never less).
        Returns @{ Principals = @('<clientId>@<tenantId>'); Complete; Lines }. Complete = $false when a read FAILED (not a
        plain 'not there'): the caller then changes no filter that is already set (the next update tries again). Never throws.
        -IdentityNamesUnreadable: the caller's read of the record FAILED (or its JSON does not parse): INCOMPLETE -- never
        'no record = the standard names'; nothing is left out (more audit, never less) and the filter that is set is kept.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$TenantId = '', $IdentityNames, [switch]$IdentityNamesUnreadable)
    $lines = [System.Collections.Generic.List[string]]::new()
    $rec = $IdentityNames
    $unread = [bool]$IdentityNamesUnreadable
    if ($rec -is [string]) { $rec = if ($rec.Trim()) { try { $rec | ConvertFrom-Json -ErrorAction Stop } catch { $unread = $true; $null } } else { $null } }
    if ($unread) {
        $lines.Add('the identity names of this install could not be read -- the audit filter that is set is kept (the next update tries again)')
        return @{ Principals = @(); Complete = $false; Lines = $lines.ToArray() }
    }
    $roles = Get-SIBaselineProp $rec @('roles')
    $nameOf = {
        param([string]$Role)
        $n = [string](Get-SIBaselineProp (Get-SIBaselineProp $roles @($Role)) @('name'))
        if (-not $n -and -not $roles) { $n = 'id-si-{0}' -f $Role }
        if ($n -match '^[A-Za-z0-9][A-Za-z0-9_-]{1,127}$') { $n } else { '' }
    }
    $resolve = {
        param([string]$Name)
        if (-not $Name) { return $null }
        $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $Name, $script:SIBaselineMiApi
        try { $o = & $Arm 'GET' $path $null } catch { return @{ Error = (([string]$_.Exception.Message) -split "`n")[0]; Transient = $true } }
        if (-not $o) { return @{ Error = 'not found in the install''s resource group' } }
        $t = [string](Get-SIBaselineProp $o @('properties', 'tenantId')); if (-not $t) { $t = $TenantId }
        @{ ClientId = ([string](Get-SIBaselineProp $o @('properties', 'clientId'))).ToLowerInvariant(); Principal = (Get-SISqlAuditPrincipal -ClientId ([string](Get-SIBaselineProp $o @('properties', 'clientId'))) -TenantId $t) }
    }
    try {
        # the identities that stay audited, by name and by client id
        $keptNames = @{}; $keptIds = @{}; $keptFailed = $false
        foreach ($k in $script:SIBaselineAuditKeptRoles) {
            $kn = & $nameOf $k
            if (-not $kn -or -not $roles -or -not (Get-SIBaselineProp $roles @($k))) { continue }
            $keptNames[$kn.ToLowerInvariant()] = $k
            $kr = & $resolve $kn
            if ($kr -and $kr.Transient) { $keptFailed = $true }
            if ($kr -and $kr.ClientId) { $keptIds[$kr.ClientId] = $k }
        }
        $out = New-Object System.Collections.Generic.List[string]; $complete = $true
        foreach ($role in $script:SIBaselineAuditExcludedRoles) {
            $n = & $nameOf $role
            if (-not $n) { if ($roles -and (Get-SIBaselineProp $roles @($role))) { $lines.Add(('{0}: no usable identity name in the record -- it stays audited' -f $role)) }; continue }
            if ($keptNames.ContainsKey($n.ToLowerInvariant())) { $lines.Add(('{0}: {1} is also the {2} identity -- it stays audited' -f $role, $n, $keptNames[$n.ToLowerInvariant()])); continue }
            $r = & $resolve $n
            if ($r -and $r.Transient) { $complete = $false }
            if (-not $r -or $r.Error -or -not $r.Principal) { $lines.Add(('{0}: {1} was not resolved ({2}) -- it stays audited' -f $role, $n, $(if ($r -and $r.Error) { $r.Error } else { 'no client id' }))); continue }
            if ($keptIds.ContainsKey($r.ClientId)) { $lines.Add(('{0}: {1} is also the {2} identity -- it stays audited' -f $role, $n, $keptIds[$r.ClientId])); continue }
            if (-not $out.Contains($r.Principal)) { $out.Add($r.Principal) }
            $lines.Add(('{0}: {1} ({2}) -- its service traffic is left out of the audit' -f $role, $n, $r.ClientId))
        }
        if ($keptFailed) { $complete = $false; $lines.Add('an identity that stays audited could not be read -- the filter is not changed this time') }
        return @{ Principals = $out.ToArray(); Complete = $complete; Lines = $lines.ToArray() }
    } catch {
        $lines.Add(('the identities were not resolved ({0}) -- the filter is not changed this time' -f $_.Exception.Message))
        return @{ Principals = @(); Complete = $false; Lines = $lines.ToArray() }
    }
}

function Test-SISqlAuditDiagnosticMatch {
    <# PURE. Does diagnostic setting -Setting send SQLSecurityAuditEvents to -WorkspaceResourceId? #>
    param($Setting, [Parameter(Mandatory)][string]$WorkspaceResourceId)
    $ws = [string](Get-SIBaselineProp $Setting @('properties', 'workspaceId'))
    if ($ws.Trim().ToLowerInvariant() -ne $WorkspaceResourceId.Trim().ToLowerInvariant()) { return $false }
    foreach ($l in @(Get-SIBaselineProp $Setting @('properties', 'logs'))) {
        if ($null -eq $l) { continue }
        $cat = [string](Get-SIBaselineProp $l @('category')); $grp = [string](Get-SIBaselineProp $l @('categoryGroup'))
        if ([bool](Get-SIBaselineProp $l @('enabled')) -and ($cat -eq $script:SIBaselineAuditTable -or $grp -in 'audit', 'allLogs')) { return $true }
    }
    $false
}

function Get-SISqlAuditDecision {
    <#
        PURE. -Auditing: the server's auditingSettings/default; -DiagnosticSettings: the master database's diagnostic
        settings; -Table: the workspace's SQLSecurityAuditEvents table ($null = not there yet). #1559: -Extended: the server's
        extendedAuditingSettings/default (the groups and the filter are read there; $null = read from -Auditing, no filter);
        -ExcludePrincipals: the filter SI wants (Get-SISqlAuditExcludedPrincipals).
        @{ Action = 'none' | 'on' | 'scope' | 'retention' | 'skip'; Reason; NeedsAuditing; NeedsDiagnostic; NeedsRetention;
           NeedsScope }.
          skip   the server already audits to a target that is not SI's workspace -- nothing is changed (owner 2026-12-04)
          scope  auditing is on to SI's workspace, but the groups or the filter differ -- the extended setting is rewritten
                 (existing installs reach the new-install state on their next update)
        Retention is only ever RAISED to 90 days, never lowered.
    #>
    param($Auditing, [object[]]$DiagnosticSettings = @(), $Table, [Parameter(Mandatory)][string]$WorkspaceResourceId, [int]$Days = $script:SIBaselineAuditDays,
          $Extended, [AllowNull()][string[]]$ExcludePrincipals = @())
    $foreign = Get-SISqlAuditForeignTarget -Auditing $Auditing -Extended $Extended -DiagnosticSettings $DiagnosticSettings -WorkspaceResourceId $WorkspaceResourceId
    if ($foreign) {
        return @{ Action = 'skip'; NeedsAuditing = $false; NeedsDiagnostic = $false; NeedsRetention = $false; NeedsScope = $false
                  Reason = ('{0} -- left as it is: SecurityInsight adds no second audit target and does not change the existing one' -f $foreign) }
    }
    $scopeOf = if ($Extended) { $Extended } else { $Auditing }
    $scope = Test-SISqlAuditScopeMatch -Setting $scopeOf -Principals $ExcludePrincipals
    $needScope = -not ($scope.Groups -and $scope.Predicate)
    $on =([string](Get-SIBaselineProp $Auditing @('properties', 'state'))) -eq 'Enabled' -and [bool](Get-SIBaselineProp $Auditing @('properties', 'isAzureMonitorTargetEnabled'))
    $diag = [bool]@($DiagnosticSettings | Where-Object { $null -ne $_ -and (Test-SISqlAuditDiagnosticMatch -Setting $_ -WorkspaceResourceId $WorkspaceResourceId) }).Count
    $ret = $null
    if ($Table) {
        $r = Get-SIBaselineProp $Table @('properties', 'retentionInDays')
        if ($null -eq $r -or "$r" -eq '' -or [int]$r -lt 0) { $r = Get-SIBaselineProp $Table @('properties', 'totalRetentionInDays') }
        if ($null -ne $r -and "$r" -ne '') { $ret = [int]$r }
    }
    $needRet = ($null -eq $ret) -or ($ret -lt $Days)
    $ws = ($WorkspaceResourceId -split '/')[-1]
    $left = @($ExcludePrincipals | Where-Object { "$_".Trim() }).Count
    $what = 'every sign-in and change by people and other identities is recorded; SecurityInsight''s own service traffic ({0} identit{1}) is left out' -f $left, $(if ($left -eq 1) { 'y' } else { 'ies' })
    if ($on -and $diag -and -not $needScope -and -not $needRet) { return @{ Action = 'none'; NeedsAuditing = $false; NeedsDiagnostic = $false; NeedsRetention = $false; NeedsScope = $false; Reason = ('SQL auditing is on to {0}: {1}; {2} is kept {3} days' -f $ws, $what, $script:SIBaselineAuditTable, $ret) } }
    if ($on -and $diag -and $needScope) { return @{ Action = 'scope'; NeedsAuditing = $true; NeedsDiagnostic = $false; NeedsRetention = $needRet; NeedsScope = $true
                                                    Reason = ('SQL auditing is on to {0}, but {1} -- set it so that {2}' -f $ws, $scope.Reason, $what) } }
    if ($on -and $diag) { return @{ Action = 'retention'; NeedsAuditing = $false; NeedsDiagnostic = $false; NeedsRetention = $true; NeedsScope = $false
                                    Reason = ('SQL auditing is on to {0}; {1} is kept {2} -- raise it to {3} days' -f $ws, $script:SIBaselineAuditTable, $(if ($null -eq $ret) { '(the table is not there yet)' } else { '{0} days' -f $ret }), $Days) } }
    @{ Action = 'on'; NeedsAuditing = $true; NeedsDiagnostic = -not $diag; NeedsRetention = $needRet; NeedsScope = $true
       Reason = ('SQL auditing can be turned on: {0}, in {1} ({2}, kept {3} days)' -f $what, $ws, $script:SIBaselineAuditTable, $Days) }
}

function Set-SISqlServerAudit {
    <#
        Turns SQL auditing on for -ServerId to -WorkspaceResourceId and READS IT BACK: the Microsoft.Insights provider is
        registered when it is not AND the diagnostic setting is made (it is refused without it -- PIM, 2026-10-14; never
        with -SkipDiagnostic), the diagnostic setting on
        master, the server's auditing setting, then the table's retention raised to 90 days (best effort: the table may
        only appear with the first events -- said, never a failure). Returns @{ Ok; Lines }.
        #1559: the EXTENDED auditing setting (the only one with the filter): the list of groups + -ExcludePrincipals (SI's
        engine / web / MCP identities, '<clientId>@<tenantId>'); a group the server already audits is kept. The read-back checks
        the state, the target, every group and the filter.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ServerId, [Parameter(Mandatory)][string]$WorkspaceResourceId,
          [int]$Days = $script:SIBaselineAuditDays, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$ProviderWaitSeconds = 300,
          # a diagnostic setting that already sends the audit to the workspace is there (Azure refuses a second one to the
          # same workspace): only the auditing setting and the retention are set
          [switch]$SkipDiagnostic,
          [AllowNull()][string[]]$ExcludePrincipals = @())
    $lines = New-Object System.Collections.Generic.List[string]
    $sub = ($ServerId -split '/')[2]
    $master = '{0}/databases/master' -f $ServerId.TrimEnd('/')
    $diagPath = '{0}/providers/Microsoft.Insights/diagnosticSettings/{1}?api-version={2}' -f $master, $script:SIBaselineAuditDiagName, $script:SIBaselineDiagApi
    $audPath = '{0}/extendedAuditingSettings/default?api-version={1}' -f $ServerId.TrimEnd('/'), $script:SIBaselineSqlApi
    if (-not $SkipDiagnostic) {
        # the Microsoft.Insights provider ONLY on the diagnostic-setting path (a diagnostic setting is refused without it --
        # PIM, 2026-10-14); a run that only rewrites the auditing setting (the diagnostic setting is there) registers nothing
        $prov = '/subscriptions/{0}/providers/Microsoft.Insights?api-version=2021-04-01' -f $sub
        $p = & $Arm 'GET' $prov $null
        if ([string](Get-SIBaselineProp $p @('registrationState')) -ne 'Registered') {
            $null = & $Arm 'POST' ('/subscriptions/{0}/providers/Microsoft.Insights/register?api-version=2021-04-01' -f $sub) @{}
            $waited = 0
            do { & $Sleep 10; $waited += 10; $p = & $Arm 'GET' $prov $null } while ([string](Get-SIBaselineProp $p @('registrationState')) -ne 'Registered' -and $waited -lt $ProviderWaitSeconds)
            $lines.Add(('the Microsoft.Insights provider: {0}' -f [string](Get-SIBaselineProp $p @('registrationState'))))
        }
        # a provider that reads Registered can still refuse the setting for a while (409 "register the subscription with
        # Microsoft.Insights" -- PIM, 2026-10-14): tried again for up to -ProviderWaitSeconds, then said plainly
        $waited = 0
        while ($true) {
            try { $null = & $Arm 'PUT' $diagPath (Get-SISqlAuditDiagnosticBody -WorkspaceResourceId $WorkspaceResourceId); break }
            catch {
                $m = [string]$_.Exception.Message
                if ($m -notmatch '\b409\b' -or $m -notmatch '(?i)Microsoft\.Insights|register') { throw }
                if ($waited -ge $ProviderWaitSeconds) { throw ('the diagnostic setting is still refused after {0} s: Azure says the subscription is not registered with Microsoft.Insights although the provider reads {1} -- auditing was NOT turned on; try again later ({2})' -f $waited, [string](Get-SIBaselineProp $p @('registrationState')), $m) }
                & $Sleep 30; $waited += 30
            }
        }
    }
    $cur = & $Arm 'GET' $audPath $null
    $null = & $Arm 'PUT' $audPath (Get-SISqlAuditSettingBody -ExcludePrincipals $ExcludePrincipals -Current $cur)
    $diagOk = if ($SkipDiagnostic) {
        [bool]@(Get-SIBaselineArmList -Arm $Arm -Path ('{0}/providers/Microsoft.Insights/diagnosticSettings?api-version={1}' -f $master, $script:SIBaselineDiagApi) | Where-Object { Test-SISqlAuditDiagnosticMatch -Setting $_ -WorkspaceResourceId $WorkspaceResourceId }).Count
    } else { Test-SISqlAuditDiagnosticMatch -Setting (& $Arm 'GET' $diagPath $null) -WorkspaceResourceId $WorkspaceResourceId }
    $wantEx = @($ExcludePrincipals)
    $audOk = { param($o) $m = Test-SISqlAuditScopeMatch -Setting $o -Principals $wantEx; ([string](Get-SIBaselineProp $o @('properties', 'state'))) -eq 'Enabled' -and [bool](Get-SIBaselineProp $o @('properties', 'isAzureMonitorTargetEnabled')) -and $m.Groups -and $m.Predicate }
    $audBack = Read-SIBaselineBack -Arm $Arm -Path $audPath -Sleep $Sleep -Test $audOk
    $scopeBack = Test-SISqlAuditScopeMatch -Setting $audBack -Principals $wantEx
    $ok = $diagOk -and (& $audOk $audBack)
    $srv = ($ServerId -split '/')[-1]; $ws = ($WorkspaceResourceId -split '/')[-1]
    $nEx = @($wantEx | Where-Object { "$_".Trim() }).Count
    $lines.Add($(if ($ok) { 'SQL auditing of server {0} is ON to {1} (read back: {2} audit groups; {3} SecurityInsight service identit{4} left out)' -f $srv, $ws, @(Get-SIBaselineProp $audBack @('properties', 'auditActionsAndGroups')).Count, $nEx, $(if ($nEx -eq 1) { 'y' } else { 'ies' }) } elseif (-not $diagOk) { 'SQL auditing of server {0} does NOT read back as on to {1}' -f $srv, $ws } elseif ($scopeBack.Reason) { 'SQL auditing of server {0} does NOT read back as set: {1}' -f $srv, $scopeBack.Reason } else { 'SQL auditing of server {0} does NOT read back as on to {1}' -f $srv, $ws }))
    $r = Set-SILaTableRetention -Arm $Arm -WorkspaceResourceId $WorkspaceResourceId -Days $Days
    $lines.Add($r.Line)
    @{ Ok = $ok; Lines = $lines.ToArray() }
}

function Set-SILaTableRetention {
    <# Raises the SQLSecurityAuditEvents table's retention to -Days (never lowers it) and reads it back. Best effort: a
       table that is not there yet is said (it appears with the first events; run the check again later). @{ Ok; Line }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$WorkspaceResourceId, [int]$Days = $script:SIBaselineAuditDays)
    $path = '{0}/tables/{1}?api-version={2}' -f $WorkspaceResourceId.TrimEnd('/'), $script:SIBaselineAuditTable, $script:SIBaselineLawApi
    try {
        $t = & $Arm 'GET' $path $null
        $cur = Get-SIBaselineProp $t @('properties', 'retentionInDays')
        if ($t -and $null -ne $cur -and "$cur" -ne '' -and [int]$cur -ge $Days) { return @{ Ok = $true; Line = ('{0} is kept {1} days' -f $script:SIBaselineAuditTable, [int]$cur) } }
        $null = & $Arm 'PATCH' $path @{ properties = @{ retentionInDays = $Days } }
        $back = & $Arm 'GET' $path $null
        $now = Get-SIBaselineProp $back @('properties', 'retentionInDays')
        if ($null -ne $now -and "$now" -ne '' -and [int]$now -ge $Days) { return @{ Ok = $true; Line = ('{0} is kept {1} days (read back)' -f $script:SIBaselineAuditTable, [int]$now) } }
        return @{ Ok = $false; Line = ('{0}: the retention reads {1} after the change -- run the check again later' -f $script:SIBaselineAuditTable, $now) }
    } catch {
        return @{ Ok = $false; Line = ('{0}: the {1}-day retention is set when the table exists (it appears with the first events -- run the check again later): {2}' -f $script:SIBaselineAuditTable, $Days, (([string]$_.Exception.Message) -split "`n")[0]) }
    }
}

function Restore-SISqlServerAudit {
    <# The rollback of Set-SISqlServerAudit: the auditing setting put back as it was (-Before = its properties), the
       diagnostic setting SI made removed (only when it was not there before). The table's retention is left (raising a
       retention loses nothing). Returns @{ Ok; Line }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ServerId, $Before, [bool]$DiagnosticExisted)
    # #1559: the EXTENDED setting (the same server audit; the only one that carries the filter) -- the groups and the filter
    # put back as recorded; a record from before #1559 (read from auditingSettings) has no filter = an empty one
    $audPath = '{0}/extendedAuditingSettings/default?api-version={1}' -f $ServerId.TrimEnd('/'), $script:SIBaselineSqlApi
    $props = ConvertTo-SISqlAuditRestoreProps -Before $Before
    $null = & $Arm 'PUT' $audPath @{ properties = $props }
    if (-not $DiagnosticExisted) {
        $diagPath = '{0}/databases/master/providers/Microsoft.Insights/diagnosticSettings/{1}?api-version={2}' -f $ServerId.TrimEnd('/'), $script:SIBaselineAuditDiagName, $script:SIBaselineDiagApi
        try { $null = & $Arm 'DELETE' $diagPath $null } catch { if ([string]$_.Exception.Message -notmatch '\b404\b') { throw } }
    }
    $back = & $Arm 'GET' $audPath $null
    $want = [string]$props['state']
    $now = [string](Get-SIBaselineProp $back @('properties', 'state'))
    # the filter compared as text (spaces collapsed, case ignored): the rollback puts back EXACTLY what was there
    $norm = { param($x) [regex]::Replace(([string]$x), '\s+', ' ').Trim().ToLowerInvariant() }
    $wantF = & $norm $props['predicateExpression']; $nowF = & $norm (Get-SIBaselineProp $back @('properties', 'predicateExpression'))
    $predOk = $wantF -eq $nowF
    @{ Ok = ($now -eq $want -and $predOk); Line = ('SQL auditing of server {0}: {1}, filter {2} (read back; was {3}, filter {4})' -f ($ServerId -split '/')[-1], $now, $(if ($nowF) { 'set' } else { 'none' }), $want, $(if ($wantF) { 'set' } else { 'none' })) }
}
function ConvertTo-SISqlAuditRestoreProps {
    <# PURE. #1559. The properties a rollback PUTs to the extended auditing setting from a recorded -Before (the setting's
       properties as read; $null = it was off): EVERY recorded field sent back as read (a PUT resets what it omits --
       framework SECURITY-BASELINE-1), the filter as recorded (none recorded = ''), state Disabled when none was recorded. #>
    param($Before)
    # (no filter = predicateExpression LEFT OUT: Azure refuses '' with HTTP 400 BlobAuditingPredicateExpressionEmpty)
    if (-not $Before) { return [ordered]@{ state = 'Disabled' } }
    $p = [ordered]@{}
    if ($Before -is [System.Collections.IDictionary]) { foreach ($k in @($Before.Keys)) { $p[[string]$k] = $Before[$k] } }
    else { foreach ($pp in @($Before.PSObject.Properties)) { $p[$pp.Name] = $pp.Value } }
    if (-not [string]$p['state']) { $p['state'] = 'Disabled' }
    if ($p.Contains('predicateExpression') -and -not ([string]$p['predicateExpression']).Trim()) { $p.Remove('predicateExpression') }
    $p
}
# ============================================================================================================== 4. JOBS ROLE (report only)

function Get-SIJobsRoleFinding {
    <# PURE. CR8 step 1 for SI (the web app's "Container Apps Jobs Contributor" on the resource group -> "Jobs Operator" on
       named jobs) is REPORTED here, never changed: the Jobs page still changes schedules, which Jobs Operator cannot.
       -Assignments: role assignments at the resource group (properties.roleDefinitionId, properties.principalId);
       -WebPrincipalId: the web app's identity. @{ Found; Line }. #>
    param([object[]]$Assignments = @(), [string]$WebPrincipalId)
    $contributor = '4e3d2b60-56ae-4dc6-a233-09c8e5a82e68'
    if (-not $WebPrincipalId) { return @{ Found = $false; Line = 'the web app''s identity was not found -- its jobs role was not checked' } }
    $hit = @($Assignments | Where-Object { $null -ne $_ -and ([string](Get-SIBaselineProp $_ @('properties', 'principalId'))) -eq $WebPrincipalId -and ([string](Get-SIBaselineProp $_ @('properties', 'roleDefinitionId'))) -match ('/' + $contributor + '$') })
    if ($hit.Count) { return @{ Found = $true; Line = 'the web app holds "Container Apps Jobs Contributor" on the resource group (it can change every job there) -- NOT changed here: start-only rights on named jobs would stop the Jobs page from changing job schedules' } }
    @{ Found = $false; Line = 'the web app holds no "Container Apps Jobs Contributor" on the resource group' }
}

# ============================================================================================================== 5. JOBS START-ONLY (CR8 item 1)

$script:SIBaselineRoleApi = '2022-04-01'
$script:SIBaselineJobsRoles = @{ Contributor = 'Container Apps Jobs Contributor'; Operator = 'Container Apps Jobs Operator'; Reader = 'Container Apps Jobs Reader' }
$script:SIBaselineChangeModeEnv = 'Jobs__ChangeMode'

function Get-SIBaselineRoleDefinitionIds {
    <# The role definition ids of the three Container Apps jobs roles, read from Azure BY NAME (never a guessed id).
       @{ Contributor; Operator; Reader } (lower-case GUIDs; '' when Azure does not know the name). #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId)
    $out = @{}
    foreach ($k in $script:SIBaselineJobsRoles.Keys) {
        $f = [uri]::EscapeDataString(("roleName eq '{0}'" -f $script:SIBaselineJobsRoles[$k]))
        $l = @(Get-SIBaselineArmList -Arm $Arm -Path ('/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions?$filter={1}&api-version={2}' -f $SubscriptionId, $f, $script:SIBaselineRoleApi))
        $out[$k] = if ($l.Count) { ([string](Get-SIBaselineProp $l[0] @('name'))).ToLowerInvariant() } else { '' }
    }
    $out
}

function Get-SIWebChangeMode {
    <# PURE. The web app's Jobs__ChangeMode as its container says ('' when not set = direct). #>
    param($WebApp)
    Get-SIBaselineEnvValue -Resources @($WebApp) -Name $script:SIBaselineChangeModeEnv
}

$script:SIBaselineStartRequestVersion = [version]'3.0.2'

function Test-SIBaselineStartRequestReady {
    <#
        PURE. #931: a web app without Container Apps Jobs Contributor can start a job only with no override (Azure Container
        Apps: an override needs jobs/write). The release that moved a start's values off the start is
        $script:SIBaselineStartRequestVersion; before it, the web app's Run now, template release and mail-only starts would
        fail. -Jobs: the install's jobs (ARM); the updater's 'si-installed' tag says the installed release.
        @{ Ready; Line }.
    #>
    param([object[]]$Jobs = @(), [version]$Needed = $script:SIBaselineStartRequestVersion)
    $upd = @(@($Jobs) | Where-Object { $_ -and [string](Get-SIBaselineProp $_ @('name')) -match '-updater$' })[0]
    $tag = if ($upd) { [string](Get-SIBaselineProp $upd @('tags', 'si-installed')) } else { '' }
    $v = $null
    if ($tag -match '^(\d+)\.(\d+)\.(\d+)') { $v = [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3]) }
    if (-not $v) { return @{ Ready = $false; Line = 'the installed release is not known (no si-installed tag on the updater) -- Container Apps Jobs Contributor stays' } }
    if ($v -lt $Needed) { return @{ Ready = $false; Line = ('the install runs {0}: the web app still starts jobs with their values on the start, which needs Container Apps Jobs Contributor -- it stays until {1} is installed' -f $tag, $Needed) } }
    @{ Ready = $true; Line = ('the install runs {0}: the web app starts jobs with no override' -f $tag) }
}

function Get-SIJobsStartOnlyDecision {
    <#
        PURE. CR8 item 1 for SI: the web app's rights on the jobs.
          -Assignments  role assignments that apply in the resource group (at the group and at each job: properties.scope,
                        principalId, roleDefinitionId); -Jobs the install's jobs (ARM); -WebPrincipalId; -RoleIds
                        (Get-SIBaselineRoleDefinitionIds); -ChangeMode the web app's Jobs__ChangeMode; -ResourceGroupId.
        @{ Action = 'none' | 'start-only' | 'skip'; ContributorOff = 'none' | 'remove' | 'wait'; Reason; ContributorReason;
           NeedReader (bool); NeedOperator (job ids); Contributor (assignments to remove) }.
        start-only        = Jobs Reader on the group + Jobs Operator on every caj-si-* job + Jobs__ChangeMode=request.
        ContributorOff    = removing Jobs Contributor, ONLY once start-only is complete (a SECOND run, after the pipeline ran green).
    #>
    param([object[]]$Assignments = @(), [object[]]$Jobs = @(), [string]$WebPrincipalId, [hashtable]$RoleIds = @{}, [string]$ChangeMode = '', [string]$ResourceGroupId = '')
    $none = @{ Action = 'skip'; ContributorOff = 'none'; NeedReader = $false; NeedOperator = @(); Contributor = @(); ContributorReason = '' }
    if (-not $WebPrincipalId) { $none.Reason = 'the web app (or its identity) was not found -- nothing to do for the jobs role'; return $none }
    foreach ($k in 'Contributor', 'Operator', 'Reader') { if (-not [string]$RoleIds[$k]) { $none.Reason = ('Azure does not know the role "{0}" here -- not changed' -f $script:SIBaselineJobsRoles[$k]); return $none } }
    $mine = @($Assignments | Where-Object { $null -ne $_ -and ([string](Get-SIBaselineProp $_ @('properties', 'principalId'))) -eq $WebPrincipalId })
    $has = { param($roleKey, $scope) [bool]@($mine | Where-Object { ([string](Get-SIBaselineProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $RoleIds[$roleKey]) -and ([string](Get-SIBaselineProp $_ @('properties', 'scope'))).TrimEnd('/') -ieq $scope.TrimEnd('/') }).Count }
    # #1637: never caj-si-support-query -- no principal but its own queue may start it (framework PRIVATE-SUPPORT-READ-1 v2)
    $named = @($Jobs | Where-Object { $null -ne $_ -and [string](Get-SIBaselineProp $_ @('name')) -like 'caj-si-*' -and [string](Get-SIBaselineProp $_ @('name')) -ne 'caj-si-support-query' })
    $needReader = -not (& $has 'Reader' $ResourceGroupId)
    $needOp = @($named | Where-Object { -not (& $has 'Operator' ([string](Get-SIBaselineProp $_ @('id')))) } | ForEach-Object { [string](Get-SIBaselineProp $_ @('id')) })
    $modeOk = ([string]$ChangeMode).Trim().ToLowerInvariant() -eq 'request'
    # only an assignment IN the install's resource group (at the group or a job) -- one made higher up is not this install's to remove
    $contrib = @($mine | Where-Object { ([string](Get-SIBaselineProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $RoleIds['Contributor']) -and
                                        ([string](Get-SIBaselineProp $_ @('properties', 'scope'))).TrimEnd('/').StartsWith($ResourceGroupId.TrimEnd('/'), [StringComparison]::OrdinalIgnoreCase) })
    $complete = -not $needReader -and -not $needOp.Count -and $modeOk -and $named.Count
    $r = @{ NeedReader = $needReader; NeedOperator = $needOp; Contributor = $contrib }
    if ($complete) { $r.Action = 'none'; $r.Reason = ('the web app is start-only: Jobs Reader on the group, Jobs Operator on {0} job(s), its trigger changes are requests' -f $named.Count) }
    elseif (-not $named.Count) { $r.Action = 'skip'; $r.Reason = 'no caj-si-* job found -- nothing to do' }
    else {
        $r.Action = 'start-only'
        $r.Reason = ('the web app becomes start-only: {0}{1}{2} (its own rights stay until the second run)' -f $(if ($needReader) { 'Jobs Reader on the group; ' } else { '' }), $(if ($needOp.Count) { 'Jobs Operator on {0} job(s); ' -f $needOp.Count } else { '' }), $(if (-not $modeOk) { 'Jobs__ChangeMode=request on the web app' } else { 'its mode is already request' }))
    }
    if (-not $contrib.Count) { $r.ContributorOff = 'none'; $r.ContributorReason = 'the web app holds no Container Apps Jobs Contributor' }
    elseif ($complete) { $r.ContributorOff = 'remove'; $r.ContributorReason = ('Container Apps Jobs Contributor ({0} assignment(s)) can be removed: start-only is in place -- run this only after the pipeline ran green since the first run' -f $contrib.Count) }
    else { $r.ContributorOff = 'wait'; $r.ContributorReason = 'Container Apps Jobs Contributor stays until start-only is complete (the step web-jobs-start-only first, then a green pipeline)' }
    $r
}

function Get-SIRoleAssignmentPutBody {
    <# PURE. A role assignment body (principal type ServicePrincipal: a managed identity). #>
    param([Parameter(Mandatory)][string]$RoleDefinitionId, [Parameter(Mandatory)][string]$PrincipalId)
    @{ properties = @{ roleDefinitionId = $RoleDefinitionId; principalId = $PrincipalId; principalType = 'ServicePrincipal' } }
}

function Add-SIBaselineRoleAssignment {
    <# PUTs one role assignment (a new id) and READS IT BACK. Returns @{ Ok; Id; Line }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$RoleGuid, [Parameter(Mandatory)][string]$PrincipalId, [string]$Label, [string]$AssignmentName = ([guid]::NewGuid().ToString()),
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $id = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}' -f $Scope.TrimEnd('/'), $AssignmentName
    $def = '/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $SubscriptionId, $RoleGuid
    $path = '{0}?api-version={1}' -f $id, $script:SIBaselineRoleApi
    $null = & $Arm 'PUT' $path (Get-SIRoleAssignmentPutBody -RoleDefinitionId $def -PrincipalId $PrincipalId)
    $back = Read-SIBaselineBack -Arm $Arm -Path $path -Sleep $Sleep -Test { param($o) ([string](Get-SIBaselineProp $o @('properties', 'principalId'))) -eq $PrincipalId }
    $ok = ([string](Get-SIBaselineProp $back @('properties', 'principalId'))) -eq $PrincipalId
    @{ Ok = $ok; Id = $id; Line = ('{0} on {1}: {2}' -f $Label, ($Scope -split '/')[-1], $(if ($ok) { 'granted (read back)' } else { 'does NOT read back' })) }
}

function Remove-SIBaselineRoleAssignment {
    <# DELETEs one role assignment by id and reads back that it is gone. Absent = nothing to do. @{ Ok; Line }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$AssignmentId, [string]$Label)
    $path = '{0}?api-version={1}' -f $AssignmentId, $script:SIBaselineRoleApi
    try { $null = & $Arm 'DELETE' $path $null } catch { if ([string]$_.Exception.Message -notmatch '\b404\b') { throw } }
    $back = & $Arm 'GET' $path $null
    @{ Ok = (-not $back); Line = ('{0}: {1}' -f $Label, $(if (-not $back) { 'removed (read back)' } else { 'still there after the delete' })) }
}

function Get-SIAppEnvPatchBody {
    <# PURE. The PATCH body that sets (or, with -Value $null / '', removes) one environment variable on EVERY container of a
       container app as ARM returned it -- the WHOLE template is sent back (a template PATCH replaces the container array);
       nothing else of the app is in the body. #>
    param([Parameter(Mandatory)]$App, [Parameter(Mandatory)][string]$Name, [AllowNull()][string]$Value)
    $tpl = (Get-SIBaselineProp $App @('properties', 'template')) | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    foreach ($c in @($tpl.containers)) {
        if ($null -eq $c) { continue }
        $env = @(@(Get-SIBaselineProp $c @('env')) | Where-Object { $null -ne $_ -and [string]$_.name -ne $Name })
        # (a [string] parameter turns $null into '': empty = remove the variable)
        if (-not [string]::IsNullOrEmpty($Value)) { $env += [pscustomobject]@{ name = $Name; value = $Value } }
        if ($c.PSObject.Properties['env']) { $c.env = $env } else { $c | Add-Member -NotePropertyName env -NotePropertyValue $env }
    }
    @{ properties = @{ template = $tpl } }
}

function Set-SIWebChangeMode {
    <# Sets the web app's Jobs__ChangeMode (-Value $null removes it) and READS IT BACK. @{ Ok; Line }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$AppId, [AllowNull()][string]$Value, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $path = '{0}?api-version={1}' -f $AppId.TrimEnd('/'), $script:SIBaselineAppApi
    $app = & $Arm 'GET' $path $null
    if (-not $app) { throw ('the web app {0} was not found' -f ($AppId -split '/')[-1]) }
    $null = & $Arm 'PATCH' $path (Get-SIAppEnvPatchBody -App $app -Name $script:SIBaselineChangeModeEnv -Value $Value)
    $want = [string]$Value
    $back = Read-SIBaselineBack -Arm $Arm -Path $path -Sleep $Sleep -Test { param($o) (Get-SIWebChangeMode -WebApp $o) -eq $want }
    $now = Get-SIWebChangeMode -WebApp $back
    @{ Ok = ($now -eq $want); Line = ('the web app''s {0}: {1} (read back{2})' -f $script:SIBaselineChangeModeEnv, $(if ($now) { $now } else { '(not set = direct)' }), $(if ($now -eq $want) { '' } else { '; WANTED ' + $(if ($want) { $want } else { '(not set)' }) })) }
}

# ============================================================================================================== 6. SECRETS IN SETTINGS (report)

$script:SIBaselineNotSecret = @('AI_MaxTokens', 'AI_MaxTokensPerRequest', 'OpenAI_MaxTokensPerRequest', 'SI_IdentityTokenTenantId')

function Get-SIPlainSecretFindings {
    <#
        PURE. CR8 item 4 ("no secret in plain settings"), READ-ONLY: on every job and app of the install --
          * an environment variable whose NAME looks like a credential and that carries a plain VALUE (not a secretRef);
          * a Container Apps secret held IN the app (no keyVaultUrl) instead of a Key Vault reference.
        Values are never read or printed (ARM does not return them). Returns @( @{ Resource; Kind = env | secret; Name } ).
    #>
    param([object[]]$Resources = @())
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Resources | Where-Object { $null -ne $_ })) {
        $rn = [string](Get-SIBaselineProp $r @('name'))
        foreach ($c in @(Get-SIBaselineProp $r @('properties', 'template', 'containers'))) {
            foreach ($e in @(Get-SIBaselineProp $c @('env'))) {
                if ($null -eq $e) { continue }
                $n = [string](Get-SIBaselineProp $e @('name')); $v = [string](Get-SIBaselineProp $e @('value'))
                if (-not $v -or [string](Get-SIBaselineProp $e @('secretRef'))) { continue }
                if ($script:SIBaselineNotSecret -contains $n) { continue }
                if ($n -match '(?i)(secret|password|passwd|pwd|apikey|api_key|token|credential|connectionstring|sas|privatekey|pfx|storagekey|accountkey|license)') { $out.Add(@{ Resource = $rn; Kind = 'env'; Name = $n }) }
            }
        }
        foreach ($s in @(Get-SIBaselineProp $r @('properties', 'configuration', 'secrets'))) {
            if ($null -eq $s) { continue }
            if (-not [string](Get-SIBaselineProp $s @('keyVaultUrl'))) { $out.Add(@{ Resource = $rn; Kind = 'secret'; Name = [string](Get-SIBaselineProp $s @('name')) }) }
        }
    }
    $out.ToArray()
}

function Set-SISqlServerAuditSetup {
    <# Setup's call (the guided install, behind the new-install switch): Set-SISqlServerAudit over setup's own ARM sign-in
       (Invoke-SIArm). Returns @{ Ok; Lines }. #1559: -IdentityResourceGroup (the install's resource group) + -TenantId: the
       engine / web / MCP identities (their standard names; one not made yet stays audited until the first update, which
       converges the filter) are left out of the audit. #>
    param([Parameter(Mandatory)][string]$ServerId, [Parameter(Mandatory)][string]$WorkspaceResourceId, [string]$SubscriptionId,
          [string]$IdentityResourceGroup = '', [string]$TenantId = '', [scriptblock]$Arm)
    $arm = if ($Arm) { $Arm } else { { param([string]$Method, [string]$Path, $Body) if ($Method -eq 'GET') { Invoke-SIArm -Path $Path -AllowNotFound } else { Invoke-SIArm -Method $Method -Path $Path -Body $Body } } }
    $ex = @(); $pre = @()
    if ($IdentityResourceGroup) {
        $sub = if ($SubscriptionId) { $SubscriptionId } else { ($ServerId -split '/')[2] }
        $res = Get-SISqlAuditExcludedPrincipals -Arm $arm -SubscriptionId $sub -ResourceGroup $IdentityResourceGroup -TenantId $TenantId -IdentityNames $null
        $ex = @($res.Principals); $pre = @($res.Lines)
    }
    $r = Set-SISqlServerAudit -Arm $arm -ServerId $ServerId -WorkspaceResourceId $WorkspaceResourceId -ExcludePrincipals $ex
    @{ Ok = $r.Ok; Lines = @($pre) + @($r.Lines) }
}

function Invoke-SISqlAuditConverge {
    <#
        #1559. THE UPDATER'S CALL (every update run; owner 2026-12-04, framework SECURITY-BASELINE-1's one form; the same as
        Key Vault purge protection and PIM's CONVERGE-DEFAULTS): the install's database server -ServerId (in the install's
        resource group) to the wanted SQL audit -- on to -WorkspaceResourceId, the groups, the filter leaving out the
        install's own engine / web / MCP identities (-IdentityNames, resolved to client ids now) -- read back.
          * a server that already audits to a target that is not SI's: NOTHING changed, the reason said (skip);
          * the identities not all read (a failed read, not a plain 'not there') and auditing already on: the filter is NOT
            changed this time (an ARM hiccup never widens or narrows the audit), said; the next update tries again;
            auditing OFF: it is not turned on this time (never with an empty or partial filter), said in one line;
          * nothing to do: one quiet line.
        Returns @{ Action; Ok; Lines; Decision }. Throws on an ARM error -- the caller says it and goes on.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ServerId, [Parameter(Mandatory)][string]$WorkspaceResourceId,
          [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '', $IdentityNames, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          # the caller's read of the identity-names record FAILED: incomplete (the filter that is set is kept), never the standard names
          [switch]$IdentityNamesUnreadable)
    $sid = $ServerId.TrimEnd('/'); $sub = ($sid -split '/')[2]; $srv = ($sid -split '/')[-1]
    $lines = New-Object System.Collections.Generic.List[string]
    $aud = & $Arm 'GET' ('{0}/auditingSettings/default?api-version={1}' -f $sid, $script:SIBaselineSqlApi) $null
    $ext = & $Arm 'GET' ('{0}/extendedAuditingSettings/default?api-version={1}' -f $sid, $script:SIBaselineSqlApi) $null
    $diags = @(Get-SIBaselineArmList -Arm $Arm -Path ('{0}/databases/master/providers/Microsoft.Insights/diagnosticSettings?api-version={1}' -f $sid, $script:SIBaselineDiagApi))
    $tbl = $null; try { $tbl = & $Arm 'GET' ('{0}/tables/{1}?api-version={2}' -f $WorkspaceResourceId.TrimEnd('/'), $script:SIBaselineAuditTable, $script:SIBaselineLawApi) $null } catch { $tbl = $null }
    $res = Get-SISqlAuditExcludedPrincipals -Arm $Arm -SubscriptionId $sub -ResourceGroup $ResourceGroup -TenantId $TenantId -IdentityNames $IdentityNames -IdentityNamesUnreadable:$IdentityNamesUnreadable
    $d = Get-SISqlAuditDecision -Auditing $aud -Extended $ext -DiagnosticSettings $diags -Table $tbl -WorkspaceResourceId $WorkspaceResourceId -ExcludePrincipals @($res.Principals)
    if ($d.Action -eq 'none') { return @{ Action = 'none'; Ok = $true; Lines = @(('SQL auditing of server {0}: {1}' -f $srv, $d.Reason)); Decision = $d } }
    if ($d.Action -eq 'skip') { return @{ Action = 'skip'; Ok = $true; Lines = @(('SQL auditing of server {0}: {1}' -f $srv, $d.Reason)); Decision = $d } }
    foreach ($l in @($res.Lines)) { $lines.Add(('SQL audit filter: {0}' -f $l)) }
    if ($d.Action -eq 'scope' -and -not $res.Complete) {
        # the FILTER is not changed on a partial read (an ARM hiccup never widens or narrows it); the missing GROUPS are still
        # added -- with the filter sent back exactly as it is -- and read back (review round 2)
        $cur = if ($ext) { $ext } else { $aud }
        $grpOk = (Test-SISqlAuditScopeMatch -Setting $cur -Principals @()).Groups
        $ok = $false
        if (-not $grpOk) {
            $keep = [string](Get-SIBaselineProp $cur @('properties', 'predicateExpression'))
            $audPath = '{0}/extendedAuditingSettings/default?api-version={1}' -f $sid, $script:SIBaselineSqlApi
            $null = & $Arm 'PUT' $audPath (Get-SISqlAuditSettingBody -Current $cur -KeepPredicate)
            $back = Read-SIBaselineBack -Arm $Arm -Path $audPath -Sleep $Sleep -Test { param($o) (Test-SISqlAuditScopeMatch -Setting $o -Principals @()).Groups -and ([string](Get-SIBaselineProp $o @('properties', 'predicateExpression'))) -ceq $keep }
            $ok = (Test-SISqlAuditScopeMatch -Setting $back -Principals @()).Groups -and ([string](Get-SIBaselineProp $back @('properties', 'predicateExpression'))) -ceq $keep
            $lines.Add($(if ($ok) { 'SQL auditing of server {0}: the missing audit groups were added (read back: {1} groups); the filter is kept as it is -- the identities to leave out were not all read, the next update sets it' -f $srv, @(Get-SIBaselineProp $back @('properties', 'auditActionsAndGroups')).Count }
                         else { 'SQL auditing of server {0}: the missing audit groups do NOT read back as added; the filter is kept as it is -- the next update tries again' -f $srv }))
        } else {
            $lines.Add(('SQL auditing of server {0}: the filter is not changed this time -- {1}; the identities to leave out were not all read, the next update tries again' -f $srv, $d.Reason))
        }
        if ($d.NeedsRetention) { $x = Set-SILaTableRetention -Arm $Arm -WorkspaceResourceId $WorkspaceResourceId; $lines.Add($x.Line) }
        return @{ Action = 'held'; Ok = $false; Lines = $lines.ToArray(); Decision = $d; GroupsAdded = [bool]$ok }
    }
    if ($d.Action -eq 'on' -and -not $res.Complete) {
        # auditing is OFF and the identities to leave out were not all read: auditing is never turned on with an empty or
        # partial filter -- nothing is written, said in one line; the next update tries again (release review 3.1.82)
        $lines.Add(('SQL auditing of server {0}: not turned on this time -- the identities to leave out were not all read, the next update tries again; if this repeats, the identity record needs repair -- tell your support partner' -f $srv))
        return @{ Action = 'held'; Ok = $false; Lines = $lines.ToArray(); Decision = $d; GroupsAdded = $false }
    }
    if ($d.Action -eq 'retention') { $x = Set-SILaTableRetention -Arm $Arm -WorkspaceResourceId $WorkspaceResourceId; $lines.Add($x.Line); return @{ Action = 'retention'; Ok = $x.Ok; Lines = $lines.ToArray(); Decision = $d } }
    $lines.Add(('SQL auditing of server {0}: {1}' -f $srv, $d.Reason))
    $r = Set-SISqlServerAudit -Arm $Arm -ServerId $sid -WorkspaceResourceId $WorkspaceResourceId -Sleep $Sleep -SkipDiagnostic:(-not $d.NeedsDiagnostic) -ExcludePrincipals @($res.Principals)
    foreach ($l in @($r.Lines)) { $lines.Add($l) }
    @{ Action = $d.Action; Ok = [bool]$r.Ok; Lines = $lines.ToArray(); Decision = $d }
}

# ============================================================================================================== 7. FOREIGN KEY VAULT SECRET ROLES (#1025b)
# Security audit #987 finding #1025 (open part #1025b): an application that is not one of SecurityInsight's own identities
# and holds a role that can READ AND WRITE the install vault's secrets (or give itself that) is REPORTED by the updater on
# every update -- e.g. an installer's "Key Vault Secrets Officer" made before setup marked its grant (the Support app's,
# when the install ran through it). REPORT ONLY: the updater never removes a right it did not make (the customer's admin,
# or Invardia through the Support app, removes it -- read back). People and groups are the customer's own admins and are
# never reported; "Key Vault Secrets User" (read) is not reported (a VM / Arc identity or an app registration of a
# server install holds it by design, Grant-SIIdentity.ps1). Built-in role GUIDs (the framework's Never list is by GUID).
$script:SIVaultWriteRoles = [ordered]@{
    'b86a8fe4-44ce-4948-aee5-eccb2c155cd7' = 'Key Vault Secrets Officer'
    '00482a5a-887f-4fb3-b363-3b7fe8e74483' = 'Key Vault Administrator'
    '8b54135c-b56d-4d72-a534-26097cfdc8d8' = 'Key Vault Data Access Administrator'
}
$script:SIVaultForeignRoleStateRow = 'VaultForeignRoles'

function Get-SIVaultForeignSecretRoles {
    <# PURE. The role assignments in -Assignments (ARM: properties.roleDefinitionId / principalId / principalType / scope) of a
       Key Vault WRITE role (SIVaultWriteRoles) held by a SERVICE PRINCIPAL whose object id is not in -OwnPrincipalIds.
       One item per assignment: @{ PrincipalId; Role; Scope }, sorted. #>
    param([object[]]$Assignments = @(), [string[]]$OwnPrincipalIds = @())
    $own = @($OwnPrincipalIds | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    $out = foreach ($a in @($Assignments | Where-Object { $null -ne $_ })) {
        $rid = ([string](Get-SIBaselineProp $a @('properties', 'roleDefinitionId'))).ToLowerInvariant()
        $guid = ($rid -split '/')[-1]
        if (-not $script:SIVaultWriteRoles.Contains($guid)) { continue }
        if ([string](Get-SIBaselineProp $a @('properties', 'principalType')) -ne 'ServicePrincipal') { continue }
        $pid0 = ([string](Get-SIBaselineProp $a @('properties', 'principalId'))).Trim().ToLowerInvariant()
        if (-not $pid0 -or $own -contains $pid0) { continue }
        [pscustomobject]@{ PrincipalId = $pid0; Role = $script:SIVaultWriteRoles[$guid]; Scope = [string](Get-SIBaselineProp $a @('properties', 'scope')) }
    }
    @($out | Sort-Object PrincipalId, Role, Scope)
}

function Get-SIVaultForeignRoleStateJson {
    <# PURE. The record cfg.InstallState 'VaultForeignRoles': { state found | none; findings [{ principalId; role; scope }];
       sinceUtc (the first check that found one, kept from -Previous); checkedUtc }. #>
    param([object[]]$Findings = @(), [Parameter(Mandatory)][datetime]$NowUtc, $Previous)
    $iso = { param($d) ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $found = [bool]@($Findings | Where-Object { $null -ne $_ }).Count
    $since = $null
    if ($found) {
        $since = & $iso $NowUtc
        if ($Previous -and "$($Previous.state)" -eq 'found' -and $null -ne $Previous.sinceUtc -and "$($Previous.sinceUtc)".Trim()) { $ps = $Previous.sinceUtc; $since = if ($ps -is [datetime]) { & $iso $ps } else { "$ps".Trim() } }
    }
    [ordered]@{ state = $(if ($found) { 'found' } else { 'none' })
                findings = @(@($Findings | Where-Object { $null -ne $_ }) | ForEach-Object { [ordered]@{ principalId = $_.PrincipalId; role = $_.Role; scope = $_.Scope } })
                sinceUtc = $since; checkedUtc = (& $iso $NowUtc) } | ConvertTo-Json -Compress -Depth 4
}

function Get-SIVaultForeignRoleStateSql {
    <# PURE. -Read: the record (column Value, '' none); else ONE row written or replaced (@Value). #>
    param([switch]$Read)
    $n = $script:SIVaultForeignRoleStateRow
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$n'), N'') END AS Value;" }
    @"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$n')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$n';
    ELSE INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$n', @Value, N'caj-si-updater');
END
"@
}

function Invoke-SIVaultForeignRoleCheck {
    <# READ ONLY. The install vault's role assignments (at the vault and inherited: atScope()) against the install's OWN
       identities (every user-assigned identity in -ResourceGroup). Returns @{ Ok (both lists read); Findings; Lines }.
       NEVER THROWS; nothing is changed. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$VaultName)
    $lines = New-Object System.Collections.Generic.List[string]
    $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    try {
        $rgPath = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $vaultId = '{0}/providers/Microsoft.KeyVault/vaults/{1}' -f $rgPath, $VaultName
        $mis = @(Get-SIBaselineArmList -Arm $Arm -Path ('{0}/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version={1}' -f $rgPath, $script:SIBaselineMiApi))
        $own = @($mis | ForEach-Object { [string](Get-SIBaselineProp $_ @('properties', 'principalId')) } | Where-Object { $_ })
        if (-not $own.Count) { $lines.Add(('Key Vault {0}: the install''s own identities could not be read -- the vault''s secret roles were not checked' -f $VaultName)); return @{ Ok = $false; Findings = @(); Lines = $lines.ToArray() } }
        $ras = @(Get-SIBaselineArmList -Arm $Arm -Path ('{0}/providers/Microsoft.Authorization/roleAssignments?$filter=atScope()&api-version={1}' -f $vaultId, $script:SIBaselineRoleApi))
        $f = @(Get-SIVaultForeignSecretRoles -Assignments $ras -OwnPrincipalIds $own)
        if ($f.Count) {
            foreach ($x in $f) { $lines.Add(('Key Vault {0}: the application {1} holds "{2}" ({3}) -- it can read and change every secret; it is not one of SecurityInsight''s identities. Not changed here: remove it in the vault''s Access control (IAM) if it is not yours' -f $VaultName, $x.PrincipalId, $x.Role, $x.Scope)) }
        } else { $lines.Add(('Key Vault {0}: no application other than SecurityInsight''s own identities can change its secrets' -f $VaultName)) }
        @{ Ok = $true; Findings = $f; Lines = $lines.ToArray() }
    } catch {
        $lines.Add(('Key Vault {0}: the secret roles were not checked ({1}) -- the next update tries again' -f $VaultName, (& $first $_)))
        @{ Ok = $false; Findings = @(); Lines = $lines.ToArray() }
    }
}