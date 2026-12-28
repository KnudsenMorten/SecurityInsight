#Requires -Version 5.1
<#
    SI-InstallNames.ps1 -- the names of THIS install's own Azure resources, read from one place (framework DOCS/REQUIREMENTS.md
    section 12.11c NAMING item 6, SI REQUIREMENTS #655 step 1): never a literal in the code that looks a resource up, so the names
    every install runs with today and the shorter names a NEW install gets later (a separate step) work side by side.

    TODAY'S NAME IS THE DEFAULT (owner 2026-10-14: existing installs keep what they have): an install with no record and no
    variable resolves exactly the names it runs with now -- nothing is renamed, nothing has to be set.

    Resolution, per role (the first that answers):
      1. the install record: cfg.InstallState 'InstallNames' (compact JSON, one name per role + recordedUtc), written by the
         updater (Save-SIInstallNamesRecord) from what it runs with -- preloaded per process in $global:SI_InstallNames
      2. the variables an install's updater job carries (SI_UPDATER_WEB_APP, SI_UPDATER_MCP_APP, SI_UPDATER_JOB_NAME; set by
         setup\Install-SIUpdaterJob.ps1)
      3. the default (Get-SIInstallNameDefaults): the app / job names every install has; for an IDENTITY the standard
         id-si-<role> (NAMING-PROGRAMME-1, #1755)
    A record that cannot be read is never an error: the next source answers.
    Get-SIInstallNameCandidates gives a FINDER every name worth trying, in order (the resolved name, the declared old
    identity names, the default), so a lookup keeps working on an install that still runs an earlier identity.
    IDENTITIES BY ROLE (#1755): an existing install keeps the identity it has (moves are Invardia's waves, IDENTITY-MOVE-1);
    the updater adds the identity each role signs in as to the record (Add-SIInstallIdentityNamesToRecord, fill only), a
    script resolves one with Resolve-SIInstallIdentityName, and the earlier names live ONLY in Get-SIInstallOldIdentityNames.

    Pure except Read-SIInstallNamesRecord / Save-SIInstallNamesRecord (one cfg.InstallState read / write over -Store).
    ASCII only; PowerShell 5.1-safe.
#>

function Get-SIInstallNameDefaults {
    <# PURE. The default name of each part: the app / job names every install runs with, and the STANDARD identity names
       (framework NAMING-PROGRAMME-1, owner 2026-11-09; id-si-<role>) -- what a NEW install gets. An EXISTING install's
       identity is never assumed from this table: a finder tries Get-SIInstallNameCandidates (the recorded name, the declared
       old names, then the standard one), and the install record names it by role (#1755). A table in a function, not a
       $script: variable, so a caller that dot-sources this file from another scope still sees it. #>
    [ordered]@{
        web             = 'ca-si-management'                 # the Pro web app
        mcp             = 'ca-si-mcp'                        # its MCP server
        updater         = 'caj-si-updater'                   # the product updater job
        templates       = 'caj-si-templates'                 # the template release job
        webIdentity     = 'id-si-web'                        # the web app's own identity
        mcpIdentity     = 'id-si-mcp'                        # the MCP server's own identity
        updaterIdentity = 'id-si-updater'                    # the updater job's own identity
        taggingIdentity = 'id-si-tagging'                    # asset tagging's own identity
    }
}

function Get-SIInstallOldIdentityNames {
    <# PURE. THE ONE declared list of the identity names earlier releases created (#1755; framework NAMING-PROGRAMME-1,
       IDENTITY-MOVE-1: identity moves are Invardia's waves, so an existing install keeps the identity it has). RECOGNITION
       ONLY -- a finder may try these to find an existing install's identity; nothing ever CREATES one of them, and no default
       anywhere may name one (SIv3-IdentityNameDefaults.Tests.ps1 reads this list and holds every other 'uami-' literal to it).
       -Role: engineIdentity | webIdentity | mcpIdentity | updaterIdentity | taggingIdentity -> that role's names; no -Role ->
       the whole table. An unknown role -> @(). #>
    param([string]$Role = '')
    $t = [ordered]@{
        engineIdentity  = @('uami-securityinsight')              # OLD-NAME-LIST
        webIdentity     = @('uami-si-management')                # OLD-NAME-LIST
        mcpIdentity     = @('uami-si-mcp')                       # OLD-NAME-LIST
        updaterIdentity = @('uami-si-updater')                   # OLD-NAME-LIST
        taggingIdentity = @('uami-securityinsight-tagging')      # OLD-NAME-LIST
    }
    if (-not "$Role".Trim()) { return $t }
    # unrolled on purpose: callers wrap it in @() (one name or several)
    if ($t.Contains($Role)) { return @($t[$Role]) }
    @()
}

function Get-SIInstallStandardIdentityName {
    <# PURE. The standard name of an identity role (id-si-<role>; the engine's is id-si-engine). '' for a role that is not
       an identity. #>
    param([Parameter(Mandatory)][string]$Role)
    if ($Role -eq 'engineIdentity') { return 'id-si-engine' }
    $d = Get-SIInstallNameDefaults
    if ($Role -like '*Identity' -and $d.Contains($Role)) { return [string]$d[$Role] }
    ''
}

function Resolve-SIInstallIdentityName {
    <#
        The identity a script acts on for -Role (engineIdentity | webIdentity | mcpIdentity | updaterIdentity |
        taggingIdentity), BY ROLE (#1755): the first that answers --
          1. -Given (the caller's parameter or saved setting)
          2. the install record (-Record, else $global:SI_InstallNames)
          3. -Attached: the identity the role's own app / job signs in as (a caller that already read it)
          4. the first of the candidates that EXISTS in the install's resource group (-Exists { param($Name) -> $true/$false }):
             the declared old names first, then -AlsoTry (a caller's own earlier pattern name, e.g. the engine's
             id-si-<ring>-<edition>-<hosting> of a pattern resource group), then the standard name -- an existing install
             keeps the identity it has
          5. the standard name (a NEW install)
        Reads only (the -Exists seam); never creates, renames or grants. A failing -Exists counts as "not there". Returns
        @{ Name; Source = given | record | attached | existing | standard }.
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowNull()][AllowEmptyString()][string]$Given = '', [AllowNull()]$Record = $null,
          [AllowNull()][AllowEmptyString()][string]$Attached = '', [scriptblock]$Exists, [string[]]$AlsoTry = @())
    $std = Get-SIInstallStandardIdentityName -Role $Role
    if (-not $std) { throw ("Resolve-SIInstallIdentityName: '{0}' is not an identity role" -f $Role) }
    if (Test-SIInstallNameValue $Given) { return [pscustomobject]@{ Name = "$Given".Trim(); Source = 'given' } }
    if ($Role -ne 'engineIdentity') {
        $rec = if ($null -ne $Record) { $Record } else { $global:SI_InstallNames }
        $v = Get-SIInstallNameProp -Record $rec -Role $Role
        if (Test-SIInstallNameValue $v) { return [pscustomobject]@{ Name = $v; Source = 'record' } }
    }
    if (Test-SIInstallNameValue $Attached) { return [pscustomobject]@{ Name = "$Attached".Trim(); Source = 'attached' } }
    if ($Exists) {
        foreach ($n in @(@(Get-SIInstallOldIdentityNames -Role $Role) + @($AlsoTry | Where-Object { Test-SIInstallNameValue $_ }) + @($std))) {
            $there = $false
            try { $there = [bool](& $Exists $n) } catch { $there = $false }
            if ($there) { return [pscustomobject]@{ Name = $n; Source = 'existing' } }
        }
    }
    [pscustomobject]@{ Name = $std; Source = 'standard' }
}

function Get-SIInstallNamesResProp {
    <# PURE. One nested property of an ARM object (a hashtable or a parsed JSON object); $null when a step is missing. #>
    param($Object, [string[]]$Path)
    $o = $Object
    foreach ($p in $Path) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { $o = if ($o.Contains($p)) { $o[$p] } else { $null } }
        elseif ($o.PSObject.Properties[$p]) { $o = $o.$p } else { return $null }
    }
    $o
}

function Get-SIInstallSignedInIdentityName {
    <#
        PURE apart from the -ClientIdOf seam. #1755 (IDENTITY-MOVE-1 point 8): the user-assigned identity a job or container app
        (-Resource, as ARM returns it) SIGNS IN AS -- an attached identity (identity.userAssignedIdentities) whose CLIENT ID one
        of its containers' settings names (AZURE_CLIENT_ID, SI_UAMI_ClientId, SI_UPDATER_CLIENT_ID,
        Identity__ManagedIdentityClientId, ...). A MATCH BY CLIENT ID ONLY: between an identity move's switch and its clean-up
        the old and the new identity are both attached, and only the setting says which one is live. '' when no setting names
        an attached identity (never "the first attached"). The attached entry's own clientId is used; -ClientIdOf
        { param($ResourceId) -> client id } answers for an entry that carries none (read only). -Names: only these identity
        names count (a role's candidates -- a job may also carry another role's identity, e.g. the engine's for the registry).
    #>
    param([AllowNull()]$Resource, [scriptblock]$ClientIdOf, [string[]]$Names = @())
    if ($null -eq $Resource) { return '' }
    $ua = Get-SIInstallNamesResProp $Resource @('identity', 'userAssignedIdentities')
    if ($null -eq $ua) { return '' }
    $keys = if ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }
    $named = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($part in 'containers', 'initContainers') {
        foreach ($c in @(Get-SIInstallNamesResProp $Resource @('properties', 'template', $part))) {
            foreach ($e in @(Get-SIInstallNamesResProp $c @('env'))) {
                $v = "$(Get-SIInstallNamesResProp $e @('value'))".Trim()
                if ($v -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { [void]$named.Add($v) }
            }
        }
    }
    if (-not $named.Count) { return '' }
    $only = @($Names | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    foreach ($k in $keys) {
        if ($only.Count -and $only -notcontains (([string]$k -split '/')[-1]).ToLowerInvariant()) { continue }
        $val = if ($ua -is [System.Collections.IDictionary]) { $ua[$k] } else { $ua.$k }
        $cid = "$(Get-SIInstallNamesResProp $val @('clientId'))".Trim()
        if (-not $cid -and $ClientIdOf) { try { $cid = "$(& $ClientIdOf ([string]$k))".Trim() } catch { $cid = '' } }
        if ($cid -and $named.Contains($cid)) { return ([string]$k -split '/')[-1] }
    }
    ''
}

function Resolve-SIInstallRoleIdentity {
    <#
        #1755 (framework IDENTITY-MOVE-1 point 8): the identity a setup / support script acts on for -Role when it is not
        given -- Resolve-SIInstallIdentityName with -Attached = the identity the role's OWN job or app (-Resources, as the
        script read them; read only) signs in as, by client id, among the role's candidate names (the declared earlier names,
        -AlsoTry, the standard name, the recorded one). So between an identity move's switch and its clean-up -- old and new
        both in the resource group and both attached -- the script acts on the identity the role really uses, never the old
        one because it is tried first. No resource read / no match: the record, then the identity in the resource group, else
        the standard name, as before. Returns @{ Name; Source }.
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowNull()][AllowEmptyString()][string]$Given = '', [AllowNull()]$Record = $null,
          [object[]]$Resources = @(), [scriptblock]$Exists, [scriptblock]$ClientIdOf, [string[]]$AlsoTry = @())
    if (Test-SIInstallNameValue $Given) { return [pscustomobject]@{ Name = "$Given".Trim(); Source = 'given' } }
    $rec = if ($null -ne $Record) { $Record } else { $global:SI_InstallNames }
    $names = @(@(Get-SIInstallOldIdentityNames -Role $Role) + @($AlsoTry) + @(Get-SIInstallStandardIdentityName -Role $Role) + @(Get-SIInstallNameProp -Record $rec -Role $Role) | Where-Object { Test-SIInstallNameValue $_ })
    $att = ''
    foreach ($r in @($Resources | Where-Object { $null -ne $_ })) {
        $att = Get-SIInstallSignedInIdentityName -Resource $r -ClientIdOf $ClientIdOf -Names $names
        if ($att) { break }
    }
    Resolve-SIInstallIdentityName -Role $Role -Record $rec -Attached $att -Exists $Exists -AlsoTry $AlsoTry
}

function Add-SIInstallIdentityNamesToRecord {
    <#
        PURE. #1755: an existing install reaches the new-install state through its RECORD, never a rename -- the identity each
        role's app / job signs in as (-Principals: Get-SIDbInitPrincipals' @{ component; name; clientId }, components web | mcp
        | updater | tagging) added to the install record (-Current) for every identity role it does NOT name yet. FILL ONLY:
        a role the record already names is never changed (an identity move is the only writer that changes one). Returns
        @{ Record; Value; Changed; Filled (role -> name, what was added) } -- Changed only when something was added.
    #>
    param([object[]]$Principals = @(), [AllowNull()]$Current = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $map = [ordered]@{ web = 'webIdentity'; mcp = 'mcpIdentity'; updater = 'updaterIdentity'; tagging = 'taggingIdentity' }
    $filled = [ordered]@{}
    foreach ($p in @($Principals | Where-Object { $_ })) {
        $c = if ($p -is [System.Collections.IDictionary]) { [string]$p['component'] } else { [string]$p.component }
        $n = if ($p -is [System.Collections.IDictionary]) { [string]$p['name'] } else { [string]$p.name }
        if (-not $map.Contains($c)) { continue }
        $role = $map[$c]
        if ($filled.Contains($role)) { continue }
        if (Test-SIInstallNameValue (Get-SIInstallNameProp -Record $Current -Role $role)) { continue }
        if (Test-SIInstallNameValue $n) { $filled[$role] = "$n".Trim() }
    }
    if (-not $filled.Count) {
        $keep = [ordered]@{}
        foreach ($r in (Get-SIInstallNameRoles)) { $v = Get-SIInstallNameProp -Record $Current -Role $r; if (Test-SIInstallNameValue $v) { $keep[$r] = $v } }
        return @{ Record = $keep; Value = ''; Changed = $false; Filled = $filled }
    }
    $names = @{}; foreach ($k in $filled.Keys) { $names[$k] = $filled[$k] }
    $rec = New-SIInstallNamesRecord -Names $names -Current $Current -NowUtc $NowUtc
    @{ Record = $rec.Record; Value = $rec.Value; Changed = $true; Filled = $filled }
}

function Get-SIInstallNameRoles { @((Get-SIInstallNameDefaults).Keys) }

function Get-SIInstallNameVariable {
    <# PURE. The updater job's variable that names -Role ('' = none). #>
    param([Parameter(Mandatory)][string]$Role)
    switch ($Role) {
        'web'     { 'SI_UPDATER_WEB_APP' }
        'mcp'     { 'SI_UPDATER_MCP_APP' }
        'updater' { 'SI_UPDATER_JOB_NAME' }
        default   { '' }
    }
}

function Test-SIInstallNameValue {
    <# PURE. A name accepted from a record or a variable: an Azure resource name, 2-90 letters, digits, '-', '_', '.'. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    [bool]("$Value".Trim() -match '^[A-Za-z0-9][A-Za-z0-9._-]{1,89}$')
}

function Get-SIInstallNameProp {
    <# PURE. One role's value from a record (a hashtable, a parsed JSON object or a JSON string); '' when it has none. #>
    param([AllowNull()]$Record, [Parameter(Mandatory)][string]$Role)
    if ($null -eq $Record) { return '' }
    if ($Record -is [string]) { $Record = ConvertFrom-SIInstallNamesValue -Value $Record; if ($null -eq $Record) { return '' } }
    if ($Record -is [System.Collections.IDictionary]) { if ($Record.Contains($Role)) { return "$($Record[$Role])".Trim() } else { return '' } }
    if ($Record.PSObject.Properties[$Role]) { return "$($Record.$Role)".Trim() }
    ''
}

function ConvertFrom-SIInstallNamesValue {
    <# PURE. The cfg.InstallState 'InstallNames' value (compact JSON) as an object; $null when empty or not JSON. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return $null }
    try { $o = "$Value" | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { return $o }
    $null
}

function Get-SIInstallName {
    <#
        THE name of one part of this install. -Role: web | mcp | updater | templates | webIdentity | mcpIdentity |
        updaterIdentity | taggingIdentity. Record -> variable -> today's name (see the header). -Record: the record a caller
        already holds (else $global:SI_InstallNames); -NoRecord skips it. -Env: variables to read before the process's own
        (the updater's run hashtable; tests). Never throws for a known role; an unknown role throws (a typo must never
        quietly become another resource).
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowNull()]$Record = $null, [switch]$NoRecord, [hashtable]$Env = @{})
    $defaults = Get-SIInstallNameDefaults
    if (-not $defaults.Contains($Role)) { throw ("Get-SIInstallName: unknown role '{0}' (known: {1})" -f $Role, ((Get-SIInstallNameRoles) -join ', ')) }
    if (-not $NoRecord) {
        $rec = if ($null -ne $Record) { $Record } else { $global:SI_InstallNames }
        $v = Get-SIInstallNameProp -Record $rec -Role $Role
        if (Test-SIInstallNameValue $v) { return $v }
    }
    $var = Get-SIInstallNameVariable -Role $Role
    if ($var) {
        $e = if ($Env.ContainsKey($var)) { "$($Env[$var])".Trim() } else { "$([Environment]::GetEnvironmentVariable($var))".Trim() }
        if (Test-SIInstallNameValue $e) { return $e }
    }
    [string]$defaults[$Role]
}

function Get-SIInstallNameCandidates {
    <# PURE apart from Get-SIInstallName's reads. Every name a FINDER tries for -Role, in order: the resolved name (record,
       variable, default), then -- for an identity role -- the declared old names (Get-SIInstallOldIdentityNames) BEFORE the
       standard default: an install without a record has both only during an identity move, and before its switch the OLD
       one is the live one (#1755). No duplicates (case-insensitive). #>
    param([Parameter(Mandatory)][string]$Role, [AllowNull()]$Record = $null, [hashtable]$Env = @{})
    $out = New-Object System.Collections.Generic.List[string]
    $default = [string](Get-SIInstallNameDefaults)[$Role]
    if (-not $default) { $null = Get-SIInstallName -Role $Role }   # an unknown role throws, as before
    # the name the install itself gives (its record, else the updater job's variable) -- first; the default comes last
    $rec = if ($null -ne $Record) { $Record } else { $global:SI_InstallNames }
    $own = Get-SIInstallNameProp -Record $rec -Role $Role
    if (-not (Test-SIInstallNameValue $own)) {
        $var = Get-SIInstallNameVariable -Role $Role
        $own = if ($var) { if ($Env.ContainsKey($var)) { "$($Env[$var])".Trim() } else { "$([Environment]::GetEnvironmentVariable($var))".Trim() } } else { '' }
    }
    $first = @(); if (Test-SIInstallNameValue $own) { $first = @("$own".Trim()) }   # never via $(if ...): one element would unroll to a string
    foreach ($n in @($first + @(Get-SIInstallOldIdentityNames -Role $Role) + @($default))) {
        if ((Test-SIInstallNameValue $n) -and -not @($out | Where-Object { $_ -ieq $n }).Count) { $out.Add("$n".Trim()) }
    }
    $out.ToArray()
}

function New-SIInstallNamesRecord {
    <#
        PURE. The record the updater stores: -Names (role -> name; an empty or invalid name is left out) over -Current (what
        is stored; a hashtable, object or JSON). A role -Names does not give keeps its stored value; a role neither gives is
        left out (its readers fall back to the variable, then today's name). Returns @{ Record (ordered, + recordedUtc);
        Value (compact JSON); Changed }.
    #>
    param([hashtable]$Names = @{}, [AllowNull()]$Current = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [ordered]@{}; $changed = $false
    foreach ($r in (Get-SIInstallNameRoles)) {
        $cur = Get-SIInstallNameProp -Record $Current -Role $r
        $new = if ($Names.ContainsKey($r)) { "$($Names[$r])".Trim() } else { '' }
        if (Test-SIInstallNameValue $new) { $out[$r] = $new } elseif (Test-SIInstallNameValue $cur) { $out[$r] = $cur }
        if ($out.Contains($r) -and $out[$r] -cne $cur) { $changed = $true }
    }
    # DATA-SI3-B004 (review 3.1.112 B2): every OTHER key of the stored record is kept as stored -- the install's wiring
    # (ledgerSqlServer, ledgerDatabase, managementAppId: setup and the settings move write them) is never dropped by the
    # updater's own write of the role names
    $roles = @(Get-SIInstallNameRoles)
    $curObj = if ($Current -is [string]) { ConvertFrom-SIInstallNamesValue -Value $Current } else { $Current }
    $curKeys = if ($null -eq $curObj) { @() } elseif ($curObj -is [System.Collections.IDictionary]) { @($curObj.Keys | ForEach-Object { [string]$_ }) } else { @($curObj.PSObject.Properties | ForEach-Object { $_.Name }) }
    foreach ($k in $curKeys) {
        if ($roles -contains $k -or $k -eq 'recordedUtc') { continue }
        $v = if ($curObj -is [System.Collections.IDictionary]) { $curObj[$k] } else { $curObj.$k }
        if ($null -ne $v -and "$v".Trim()) { $out[$k] = "$v".Trim() }
    }
    $out['recordedUtc'] = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    @{ Record = $out; Value = ($out | ConvertTo-Json -Compress); Changed = $changed }
}

function Read-SIInstallNamesRecord {
    <# The stored record (cfg.InstallState 'InstallNames') over -Store (the Pro database: $Store.Invoke $sql $params 'reader');
       $null when there is none, the table is not there, or it cannot be read. Never throws. #>
    param($Store)
    if (-not $Store -or -not $Store.Invoke) { return $null }
    $sql = "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';"
    try {
        # the store answers its rows as ONE array (', $out.ToArray()'): ForEach-Object unrolls it, as every reader does
        $row = @(& $Store.Invoke $sql ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $_ }) | Select-Object -First 1
        if (-not $row) { return $null }
        $v = if ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } elseif ($row.PSObject.Properties['Value']) { [string]$row.Value } else { [string]$row }
        ConvertFrom-SIInstallNamesValue -Value $v
    } catch { $null }
}

function Save-SIInstallNamesRecord {
    <# The record (-Value, compact JSON from New-SIInstallNamesRecord) into cfg.InstallState 'InstallNames'. Never throws:
       $true written, $false not. #>
    param($Store, [AllowEmptyString()][string]$Value, [string]$By = 'caj-si-updater')
    if (-not $Store -or -not $Store.Invoke -or -not "$Value".Trim()) { return $false }
    $sql = @'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'InstallNames')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'InstallNames';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'InstallNames', @Value, NULL, @By);
    COMMIT;
END
'@
    try { $null = & $Store.Invoke $sql ([ordered]@{ Value = "$Value"; By = $By }) 'nonquery'; $true } catch { $false }
}

# =====================================================================================================================
#  THE INSTALL'S WIRING (DATA-SI3-B004, review 3.1.112 B2) -- names that are not customer settings and that no Settings page
#  shows: the identity ledger's server and database and the web app's sign-in app, kept in the same record
#  (cfg.InstallState 'InstallNames': ledgerSqlServer, ledgerDatabase, managementAppId -- written by the guided install and by
#  the settings move from what every engine job carried as SI_CFG_*), and the vulnerability close-loop's database (its
#  connector row in cfg.Connector). The engines and setup read them as the globals they always read.
# =====================================================================================================================
$script:SIInstallWiringKeys = [ordered]@{
    ledgerSqlServer = 'SI_LedgerSqlServer'
    ledgerDatabase  = 'SI_LedgerDatabase'
    managementAppId = 'SI_Management_AppId'
}

function Get-SIInstallWiringKeys {
    <# PURE. Record key -> the global it sets (ledgerSqlServer -> SI_LedgerSqlServer, ...). #>
    $script:SIInstallWiringKeys
}

function Get-SIInstallWiring {
    <# PURE. -Record (the InstallNames record: object, hashtable or JSON) and -ConnectorSettings (the vulnerability SQL connector's
       SettingsJson, text or object) -> the globals they give: @{ SI_LedgerSqlServer; SI_LedgerDatabase; SI_Management_AppId;
       SI_VulnSync_SqlServer; SI_VulnSync_SqlDatabase } -- only the ones with a value. #>
    param([AllowNull()]$Record, [AllowNull()]$ConnectorSettings)
    $out = [ordered]@{}
    foreach ($k in $script:SIInstallWiringKeys.Keys) { $v = Get-SIInstallNameProp -Record $Record -Role $k; if ($v) { $out[$script:SIInstallWiringKeys[$k]] = $v } }
    $cs = $ConnectorSettings
    if ($cs -is [string]) { try { $cs = if ($cs.Trim()) { ConvertFrom-Json -InputObject $cs } else { $null } } catch { $cs = $null } }
    if ($cs) {
        $srv = "$(Get-SIInstallNameProp -Record $cs -Role 'server')".Trim(); $db = "$(Get-SIInstallNameProp -Record $cs -Role 'database')".Trim()
        if ($srv -and $db) { $out['SI_VulnSync_SqlServer'] = $srv; $out['SI_VulnSync_SqlDatabase'] = $db }
    }
    $out
}

function Set-SIInstallWiringGlobals {
    <# The wiring (Get-SIInstallWiring) read over -Store -- the InstallNames record and the vulnerability SQL connector row -- set
       as globals, each only where the global has no value yet. Never throws; returns the names set. #>
    param($Store)
    $set = New-Object System.Collections.Generic.List[string]
    if (-not $Store -or -not $Store.Invoke) { return @() }
    try {
        $rec = Read-SIInstallNamesRecord -Store $Store
        $conn = $null
        try {
            $row = @(& $Store.Invoke "IF OBJECT_ID('cfg.Connector') IS NOT NULL SELECT TOP (1) SettingsJson FROM cfg.Connector WHERE LOWER(Kind) = N'sql' AND (Direction IS NULL OR LOWER(Direction) IN (N'', N'vulnerability')) AND Enabled = 1 ORDER BY Name;" ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $_ }) | Select-Object -First 1
            if ($row) { $conn = if ($row -is [System.Collections.IDictionary]) { [string]$row['SettingsJson'] } else { [string]$row.SettingsJson } }
        } catch { $conn = $null }
        $w = Get-SIInstallWiring -Record $rec -ConnectorSettings $conn
        foreach ($n in @($w.Keys)) {
            $cur = Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue
            if ($null -ne $cur -and "$cur".Trim()) { continue }
            Set-Variable -Name $n -Scope Global -Value ([string]$w[$n])
            $set.Add($n)
        }
    } catch { }
    $set.ToArray()
}
