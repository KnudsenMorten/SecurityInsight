#Requires -Version 5.1
<#
    SecurityInsight setup -- WHICH INSTALL, AND ITS SETTINGS FROM ITS DATABASE (DATA-SI3-B004, framework DATA-IN-SQL-1).

    A setup script never reads a settings file (config\SecurityInsight.custom.ps1 is retired: the move imported it into the
    install's database) and never a folder it happens to run in. It finds the install's database by:
      1. -SqlServer / -SqlDatabase given (the caller knows them: the guided install, the updater, a support person);
      2. else the install's updater job's own database pointer (SI_UPDATER_PRO_SQL_SERVER / _DATABASE on the job in
         -ResourceGroupName, read over ARM -- the pointer every v3 install carries, Community and Pro);
      3. else it stops with one line that says what to give.
    The settings are then cfg.Setting (scope 'solution') -- Read-SIProSolutionSettings -- and the edition is the recorded one
    (cfg.InstallState 'Edition'). The hosting a setup script must remember (the resource group, registry, environment, region)
    is written with cfg.SettingSet (catalog keys) and the identity / updater job names into the existing install record
    cfg.InstallState 'InstallNames' -- Save-SIContainerHostingSql.

    PURE apart from the seams (-Arm, -Store, the setup sign-in's token). PS 5.1 and 7; no module.
#>

$script:SISetupInstallTargetRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# what the functions below use, loaded HERE (the caller's scope) -- a file dot-sourced inside a function would vanish with it
foreach ($__sit in @(@('New-SIProSettingsStore', 'engine\pro-settings\SI-ProSettings.ps1'), @('Set-SIProSetting', 'engine\pro-settings\SI-ProSettingWrite.ps1'),
                      @('Read-SIProSolutionSettings', 'engine\_shared\SI-ProAutomation.ps1'), @('Get-SIRecordedEdition', 'engine\_shared\SI-InstallEdition.ps1'),
                      @('ConvertTo-SIAdminStore', 'engine\pro-settings\SI-GrantProcedure.ps1'))) {
    if (-not (Get-Command -Name $__sit[0] -ErrorAction SilentlyContinue)) { $__p = [IO.Path]::Combine($script:SISetupInstallTargetRoot, $__sit[1]); if (Test-Path -LiteralPath $__p) { . $__p } }
}
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath ([IO.Path]::Combine($PSScriptRoot, 'SI-SetupArm.ps1')))) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SetupArm.ps1')) }

function Get-SISetupInstallPointerLine {
    <# PURE. The one line a setup script says when it cannot find the install's database. #>
    param([string]$Script = 'this script')
    ('{0}: the install''s database is not known -- give -SqlServer and -SqlDatabase, or -SubscriptionId and -ResourceGroupName of the install (its updater job names the database). Settings are never read from a file.' -f $Script)
}

function Get-SISetupJobPointer {
    <#
        PURE. The database pointer on a Container Apps job (its ARM resource, template env): @{ Server; Database } or $null.
        The updater's own pointer (SI_UPDATER_PRO_SQL_SERVER / _DATABASE) -- never a SI_CFG_ copy, never a secret.
    #>
    param($Job)
    try {
        $c = @($Job.properties.template.containers)[0]
        $v = @{}
        foreach ($e in @($c.env)) { if ($e -and $e.name) { $v[[string]$e.name] = [string]$e.value } }
        $s = "$($v['SI_UPDATER_PRO_SQL_SERVER'])".Trim(); $d = "$($v['SI_UPDATER_PRO_SQL_DATABASE'])".Trim()
        if ($s -and $d) { return [pscustomobject]@{ Server = $s; Database = $d } }
    } catch { }
    $null
}

function Resolve-SISetupInstall {
    <#
        Which install, and its database: @{ Ok; Server; Database; Source ('parameter' | 'updater-job' | ''); Line }.
        -Arm: { param([string]$Path) } -> the parsed ARM answer of a GET / list (default Invoke-SIArm). A next page comes with
        the query Azure gave it. Every page is read: a list that is not whole names no database (the Line says why). Never throws.
    #>
    param([string]$SqlServer, [string]$SqlDatabase, [string]$SubscriptionId, [string]$ResourceGroupName, [scriptblock]$Arm, [string]$Script = 'this script')
    $out = [pscustomobject]@{ Ok = $false; Server = ''; Database = ''; Source = ''; Line = '' }
    if ("$SqlServer".Trim() -and "$SqlDatabase".Trim()) { $out.Ok = $true; $out.Server = "$SqlServer".Trim(); $out.Database = "$SqlDatabase".Trim(); $out.Source = 'parameter'; return $out }
    if ("$SubscriptionId".Trim() -and "$ResourceGroupName".Trim()) {
        try {
            if (-not $Arm) {
                $Arm = { param([string]$Path) Invoke-SIArm -Method GET -Path $Path -ApiVersion '2024-03-01' -AllowNotFound }
            }
            $jobs = New-Object System.Collections.Generic.List[object]; $asked = @{}
            $next = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId.Trim(), $ResourceGroupName.Trim()
            while ($next) {
                if ($asked.ContainsKey($next)) { throw 'the list of its jobs gave the same next page twice, so it could not be read whole' }
                $asked[$next] = $true
                $list = & $Arm $next
                if ($asked.Count -gt 1 -and $null -eq $list) { throw 'a next page of the list of its jobs did not come, so it could not be read whole' }
                $isList = $list -and $list.PSObject.Properties['value']
                foreach ($j in @($(if ($isList) { $list.value } else { $list }))) { if ($j) { $jobs.Add($j) } }
                # the next page is a whole address (a region's own one too): it is asked at the host of the first page, the sign-in goes nowhere else
                $next = if ($isList -and $list.PSObject.Properties['nextLink']) { "$($list.nextLink)".Trim() -replace '(?i)^https://([a-z0-9-]+\.)*management\.azure\.com(:\d+)?(?=/)', '' } else { '' }
                if ($next -and -not $next.StartsWith('/')) { throw 'the next page of the list of its jobs is at another address, so it was not read' }
            }
            # the updater first (it carries the pointer by design); any other job that carries the same updater pointer after it
            foreach ($j in @($jobs.ToArray() | Sort-Object { if ("$($_.name)" -match 'updater') { 0 } else { 1 } })) {
                $p = Get-SISetupJobPointer -Job $j
                if ($p) { $out.Ok = $true; $out.Server = $p.Server; $out.Database = $p.Database; $out.Source = 'updater-job'; return $out }
            }
        } catch { $out.Line = ('{0} ({1})' -f (Get-SISetupInstallPointerLine -Script $Script), $_.Exception.Message); return $out }
    }
    $out.Line = Get-SISetupInstallPointerLine -Script $Script
    $out
}

function New-SISetupSqlStore {
    <#
        The install's database as WHOEVER SETUP SIGNED IN AS (the person, the app, the support session): a store whose
        connections carry the setup sign-in's database token (Get-SIAzureToken, setup\_shared\SI-SetupAzure.ps1). -Token: a token
        seam (tests). Whoever installs is an administrator of the database: all it writes goes as Get-SIAdminWriteSql says, with the
        product's own triggers only. -Component: the store of an identity of the product itself (the update), which is none.
    #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [scriptblock]$Token, [switch]$Component)
    if (-not $Token) {
        $Token = {
            $t = Get-SIAzureToken -Resource 'https://database.windows.net/'
            if ($t -is [System.Security.SecureString]) { $t = (New-Object System.Net.NetworkCredential('', $t)).Password }
            [string]$t
        }
    }
    $srv = if ($Server -match '\.') { $Server } else { $Server + '.database.windows.net' }
    # the shared store makes the connections (its retried open, its fresh-token open) with this token -- none of our own
    $store = New-SIProSettingsStore -Server $srv -Database $Database -AccessToken $Token
    if ($Component) { $store } else { ConvertTo-SIAdminStore -Store $store -SIRoot $script:SISetupInstallTargetRoot }
}

function Read-SISetupInstallSettings {
    <#
        The install's settings as setup reads them: name -> value of cfg.Setting (scope 'solution'). The pointer the caller
        resolved stays with the caller (Get-SISetupInstallSettings: Server / Database). A database that cannot be read THROWS -- a setup step never
        goes on with values it guessed.
    #>
    param([Parameter(Mandatory)]$Store, [string]$Server, [string]$Database)
    $s = Read-SIProSolutionSettings -Store $Store
    if (-not $s.Ok) { throw ("the install's settings could not be read from its database: {0}" -f $s.Error) }
    $h = @{}
    foreach ($k in @($s.Values.Keys)) { $h[[string]$k] = $s.Values[$k] }
    $h
}

function Get-SISetupInstallSettings {
    <#
        Resolve-SISetupInstall + the store + Read-SISetupInstallSettings in one call, for a setup script:
        @{ Ok; Line; Server; Database; Store; Settings (hashtable); Edition ('pro' | 'community' | '') }. Ok = $false with
        Line when the database is not known; a database that is known but cannot be read throws. -Store: a store seam.
    #>
    param([string]$SqlServer, [string]$SqlDatabase, [string]$SubscriptionId, [string]$ResourceGroupName, [scriptblock]$Arm, $Store, [string]$Script = 'this script')
    $t = Resolve-SISetupInstall -SqlServer $SqlServer -SqlDatabase $SqlDatabase -SubscriptionId $SubscriptionId -ResourceGroupName $ResourceGroupName -Arm $Arm -Script $Script
    $out = [pscustomobject]@{ Ok = $false; Line = $t.Line; Server = $t.Server; Database = $t.Database; Store = $null; Settings = @{}; Edition = '' }
    if (-not $t.Ok) { return $out }
    if (-not $Store) { $Store = New-SISetupSqlStore -Server $t.Server -Database $t.Database }
    $out.Store = $Store
    $out.Settings = Read-SISetupInstallSettings -Store $Store -Server $t.Server -Database $t.Database
    $out.Edition = [string](Get-SIRecordedEdition -Store $Store).Edition
    # the install record's names (the engine identity, the updater job, the identity ledger, the web app's sign-in app)
    $rec = Read-SIContainerHostingSql -Settings @{} -Store $Store
    foreach ($k in @($rec.Keys)) { if (-not $out.Settings.Contains($k)) { $out.Settings[$k] = $rec[$k] } }
    $out.Ok = $true
    $out
}

function Use-SISetupInstallSettings {
    <#
        For a setup script that decided with the globals a settings file once set: Get-SISetupInstallSettings, then each
        setting as a global (the names the script reads), so the rest of the script is unchanged. The database not known =
        the one line, thrown. Returns the Get-SISetupInstallSettings result.
    #>
    param([string]$SqlServer, [string]$SqlDatabase, [string]$SubscriptionId, [string]$ResourceGroupName, [scriptblock]$Arm, $Store, [string]$Script = 'this script')
    $i = Get-SISetupInstallSettings -SqlServer $SqlServer -SqlDatabase $SqlDatabase -SubscriptionId $SubscriptionId -ResourceGroupName $ResourceGroupName -Arm $Arm -Store $Store -Script $Script
    if (-not $i.Ok) { throw $i.Line }
    foreach ($k in @($i.Settings.Keys)) { if ("$k" -match '^[A-Za-z_][A-Za-z0-9_]*$') { Set-Variable -Name ([string]$k) -Scope Global -Value $i.Settings[$k] } }
    $i
}

function Get-SISetupSettingText {
    <# PURE. One setting from a Settings hashtable as trimmed text ('' = not set); a list is joined with ','. #>
    param([System.Collections.IDictionary]$Settings, [Parameter(Mandatory)][string]$Name)
    if (-not $Settings -or -not $Settings.Contains($Name) -or $null -eq $Settings[$Name]) { return '' }
    $v = $Settings[$Name]
    if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { return (@($v | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ',') }
    "$v".Trim()
}

# ---------------------------------------------------------------------------------------------------------------------
# The hosting a setup script remembers -- in the database (never a file)
# ---------------------------------------------------------------------------------------------------------------------
$script:SIContainerHostingSettingNames = [ordered]@{
    SubscriptionId    = 'SI_Bootstrap_SubscriptionId'
    ResourceGroupName = 'SI_Bootstrap_ResourceGroupName'
    AcrName           = 'SI_Bootstrap_AcrName'
    EnvName           = 'SI_Bootstrap_EnvName'
    Location          = 'SI_Bootstrap_Location'
}

# the install record's keys this file writes / reads (engine\_shared\SI-InstallNames.ps1 roles, plus the install's other databases
# and its web app's sign-in app -- topology, DATA-SI3-043 moves the rest)
$script:SIInstallNamesSettingMap = [ordered]@{
    engineIdentity  = 'SI_Bootstrap_ManagedIdentityName'
    updater         = 'SI_Bootstrap_UpdaterJob'
    ledgerDatabase  = 'SI_LedgerDatabase'
    managementAppId = 'SI_Management_AppId'
}
# DATA-SI3-B004 (review 3.1.112 B2): every key of the install's WIRING (the identity ledger's server and database, the web app's
# sign-in app) from THE one list -- engine\_shared\SI-InstallNames.ps1 Get-SIInstallWiringKeys
if (-not (Get-Command -Name Get-SIInstallWiringKeys -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath ([IO.Path]::Combine($script:SISetupInstallTargetRoot, 'engine', '_shared', 'SI-InstallNames.ps1')))) {
    . ([IO.Path]::Combine($script:SISetupInstallTargetRoot, 'engine', '_shared', 'SI-InstallNames.ps1'))
}
& {
    if (-not (Get-Command -Name Get-SIInstallWiringKeys -ErrorAction SilentlyContinue)) { return }
    $wk = Get-SIInstallWiringKeys
    foreach ($k in @($wk.Keys)) { if (-not $script:SIInstallNamesSettingMap.Contains([string]$k)) { $script:SIInstallNamesSettingMap[[string]$k] = [string]$wk[[string]$k] } }
}

function Get-SIInstallWiringNamesFrom {
    <# PURE apart from the one list. The install record's wiring keys (ledgerSqlServer, ledgerDatabase, managementAppId) from a
       settings table (-Table: setting name -> value), for Save-SIContainerHostingSql -Names. Empty values are left out. #>
    param([System.Collections.IDictionary]$Table)
    $o = @{}
    if (-not $Table -or -not (Get-Command -Name Get-SIInstallWiringKeys -ErrorAction SilentlyContinue)) { return $o }
    $wk = Get-SIInstallWiringKeys
    foreach ($k in @($wk.Keys)) { $v = "$($Table[[string]$wk[[string]$k]])".Trim(); if ($v) { $o[[string]$k] = $v } }
    $o
}

function Get-SIInstallNamesMergeSql {
    <# PURE. Merges one key (@Key = $.<name>, @KeyValue) into the install record cfg.InstallState 'InstallNames' (a JSON object;
       every other key is kept). #>
    @'
SET NOCOUNT ON;
DECLARE @cur NVARCHAR(MAX) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'InstallNames');
IF @cur IS NULL OR ISJSON(@cur) <> 1 SET @cur = N'{}';
DECLARE @new NVARCHAR(MAX) = JSON_MODIFY(@cur, @Key, @KeyValue);
IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'InstallNames')
    UPDATE cfg.InstallState SET Value = @new, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'InstallNames' AND Value <> @new;
ELSE
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'InstallNames', @new, NULL, LEFT(@By, 256));
SELECT @new AS Value;
'@
}

function Get-SIInstallTopologyChange {
    <#
        3.1.115 review 2 (L3): what -Names (record key -> value) would CHANGE of the install's topology in the install record: @{ Key;
        Before; After; Held }. A key the record does not name yet is no change. Held = the jobs' subscription or resource group:
        they say WHICH install this database belongs to, so setup never replaces them (Assert-SIInstallTopologyPlace); storage,
        workspace, data collection and registry may be corrected by a repeated setup, and it says before and after. Throws when
        the record cannot be read (nothing is written blind).
    #>
    param([Parameter(Mandatory)]$Store, [System.Collections.IDictionary]$Names = @{})
    if (-not (Get-Command -Name Get-SIInstallTopologyKeys -ErrorAction SilentlyContinue)) { return }
    $row = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';" ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $_ }) | Select-Object -First 1
    if (-not $row) { return }
    $rec = ConvertFrom-SIInstallNamesValue -Value ([string]$(if ($row -is [System.Collections.IDictionary]) { $row['Value'] } else { $row.Value }))
    foreach ($k in @((Get-SIInstallTopologyKeys).Keys)) {
        $after = "$($Names[[string]$k])".Trim(); $before = [string](Get-SIInstallNameProp -Record $rec -Role ([string]$k))
        if (-not $after -or -not $before -or [string]::Equals($before, $after, [StringComparison]::OrdinalIgnoreCase)) { continue }
        [pscustomobject]@{ Key = [string]$k; Before = $before; After = $after; Held = ([string]$k -in 'jobsSubscriptionId', 'jobsResourceGroup') }
    }
}

function Assert-SIInstallTopologyPlace {
    <# Throws BEFORE anything is written when -Names would move the install to another subscription or resource group than its
       database already names (Get-SIInstallTopologyChange). Returns the other changes, for the caller's before / after lines. #>
    param([Parameter(Mandatory)]$Store, [System.Collections.IDictionary]$Names = @{})
    $ch = @(Get-SIInstallTopologyChange -Store $Store -Names $Names)
    $held = @($ch | Where-Object { $_.Held })
    if ($held.Count) {
        throw ('this database already belongs to a SecurityInsight install in another place ({0}) -- nothing was written. Run setup again with the subscription and resource group of that install, or give a new database for a new install.' -f `
                   (@($held | ForEach-Object { '{0}: recorded {1}, given now {2}' -f $_.Key, $_.Before, $_.After }) -join '; '))
    }
    $ch
}

function Save-SIContainerHostingSql {
    <#
        Records where the containers are -- the catalog keys SI_Bootstrap_SubscriptionId / _ResourceGroupName / _AcrName /
        _EnvName / _Location through the one settings writer (Set-SIProSetting -> cfg.SettingSet), and the identity name / the
        updater job (and -Names: ledgerDatabase, managementAppId, the topology keys) into cfg.InstallState 'InstallNames'. Only the
        values given are written; a value given REPLACES the one stored (the line says before and after) -- except the jobs'
        subscription and resource group: another one than recorded throws before anything is written
        (Assert-SIInstallTopologyPlace). -By: who (the script). Returns @{ Changed; Lines }. Throws when a write fails.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$By, [string]$SubscriptionId, [string]$ResourceGroupName,
          [string]$AcrName, [string]$EnvName, [string]$Location, [string]$ManagedIdentityName, [string]$UpdaterJob, [System.Collections.IDictionary]$Names = @{}, [object[]]$Catalog)
    if (-not $Catalog) { $Catalog = @(([IO.File]::ReadAllText([IO.Path]::Combine($script:SISetupInstallTargetRoot, 'config', 'settings.catalog.locked.json')) | ConvertFrom-Json).settings) }
    $lines = New-Object System.Collections.Generic.List[string]; $changed = $false
    $was = @{}; foreach ($c in @(Assert-SIInstallTopologyPlace -Store $Store -Names $Names)) { if ($c) { $was[$c.Key] = $c.Before } }
    $given = @{ SubscriptionId = $SubscriptionId; ResourceGroupName = $ResourceGroupName; AcrName = $AcrName; EnvName = $EnvName; Location = $Location }
    foreach ($k in $script:SIContainerHostingSettingNames.Keys) {
        $v = "$($given[$k])".Trim(); if (-not $v) { continue }
        $name = $script:SIContainerHostingSettingNames[$k]
        $r = Set-SIProSetting -Store $Store -Catalog $Catalog -Name $name -Scope 'solution' -Action Set -Value $v -ChangedBy $By -Reason 'the container hosting (setup)' -PassThru
        if ($r -and "$($r.Outcome)" -eq 'Saved') { $changed = $true; $lines.Add(('{0} = {1}' -f $name, $v)) }
    }
    $nm = [ordered]@{}
    if ("$ManagedIdentityName".Trim()) { $nm['engineIdentity'] = "$ManagedIdentityName".Trim() }
    if ("$UpdaterJob".Trim()) { $nm['updater'] = "$UpdaterJob".Trim() }
    # DATA-SI3-043: the install's topology keys (Get-SIInstallTopologyKeys) are written here too -- setup is one of their two writers
    $topoKeys = if (Get-Command -Name Get-SIInstallTopologyKeys -ErrorAction SilentlyContinue) { @((Get-SIInstallTopologyKeys).Keys | ForEach-Object { [string]$_ }) } else { @() }
    foreach ($k in @($Names.Keys)) { if (($script:SIInstallNamesSettingMap.Contains([string]$k) -or $topoKeys -contains [string]$k) -and "$($Names[$k])".Trim()) { $nm[[string]$k] = "$($Names[$k])".Trim() } }
    foreach ($k in @($nm.Keys)) {
        $null = & $Store.Invoke (Get-SIInstallNamesMergeSql) ([ordered]@{ Key = ('$.' + $k); KeyValue = $nm[$k]; By = $By }) 'reader'
        $lines.Add($(if ($was.ContainsKey([string]$k)) { 'install record: {0} changed: {1} -> {2}' -f $k, $was[[string]$k], $nm[$k] } else { 'install record: {0} = {1}' -f $k, $nm[$k] })); $changed = $true
    }
    [pscustomobject]@{ Changed = $changed; Lines = $lines.ToArray() }
}

function Read-SIContainerHostingSql {
    <# The hosting as Resolve-SIContainerUpdateTarget / Get-SIProUpgradePlan take it (the names of the earlier file block), from
       a Settings hashtable plus the install record ('InstallNames': engineIdentity, updater, ledgerDatabase, managementAppId). Never throws. #>
    param([System.Collections.IDictionary]$Settings, $Store)
    $g = @{}
    foreach ($k in $script:SIContainerHostingSettingNames.Keys) { $n = $script:SIContainerHostingSettingNames[$k]; $t = Get-SISetupSettingText -Settings $Settings -Name $n; if ($t) { $g[$n] = $t } }
    foreach ($n in 'SI_WorkspaceResourceId', 'SI_KeyVaultName', 'SI_SPN_AppId', 'SI_SPN_TenantId') { $t = Get-SISetupSettingText -Settings $Settings -Name $n; if ($t) { $g[$n] = $t } }
    if ($Store) {
        try {
            $row = @(& $Store.Invoke "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $txt = if ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } elseif ($row) { [string]$row.Value } else { '' }
            if ($txt.Trim()) {
                $o = $txt | ConvertFrom-Json
                foreach ($k in $script:SIInstallNamesSettingMap.Keys) { if ($o.PSObject.Properties[$k] -and "$($o.$k)".Trim()) { $g[$script:SIInstallNamesSettingMap[$k]] = "$($o.$k)".Trim() } }
            }
        } catch { }
    }
    $g
}
