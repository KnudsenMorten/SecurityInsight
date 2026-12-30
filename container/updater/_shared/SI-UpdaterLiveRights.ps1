#Requires -Version 5.1
<#
    The updater's live-rights step (framework RIGHTS-1.8): on EVERY run, after the steps that grant, each SecurityInsight
    identity's live Azure + Microsoft Graph rights are read against the approved list (setup\_shared\si-identity-rights.json,
    setup\_shared\SI-LiveRights.ps1) and written to cfg.InstallState 'LiveRights' -- the heartbeat's setup steps
    live-rights-<role>. #1862: what is missing and the updater may give is GIVEN and read back first (setup\_shared\
    SI-RightsGive.ps1), so a gap closes by itself; nothing is ever removed. One log line per identity. NEVER throws, never
    fails or holds the update. An install without the list (Community) has no step.
    Seams (tests): -Arm { param([string]$Path) } (GET, parsed), -Put { param([string]$Path, $Body) } (none with an own -Arm = nothing given), -Graph { param([string]$Uri) } (GET, parsed), -Sql
    { param([string]$Query, [hashtable]$Params, [string]$Mode) }, -Log { param($m) }, -SIRoot.
#>

function Get-SIUpdaterLiveRightsSaveSql {
    <# PURE. The one write of cfg.InstallState 'LiveRights' (the same upsert as the updater's other rows). #>
@'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'LiveRights')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'updater' WHERE Name = N'LiveRights';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'LiveRights', @Value, NULL, N'updater');
    COMMIT;
END
'@
}

function Get-SIUpdaterLiveRightsFacts {
    <# The feature states' sources (see Get-SILiveRightsFeatureState): each read on its own; one that fails stays $null
       (its feature rows are then not judged). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$RgId, [string]$WebApp = 'ca-si-management')
    $f = @{ Settings = $null; WebEnv = $null; WebAuthOn = $null; WorkerJobs = $null; SqlPublicNetworkAccess = $null; StorageKeySource = $null; SqlMayChange = $null }
    if ($Sql) {
        try {
            $names = "N'SI_EnableAI', N'OpenAI_endpoint', N'OpenAI_deployment', N'SIWeb_MagicLinksEnabled', N'SI_Mail_Mode', N'SI_VulnSync_SqlDatabase', N'SI_Pro_AssetTagging_Apply'"
            $s = @{}
            foreach ($r in @(& $Sql ("IF OBJECT_ID('cfg.Setting') IS NOT NULL SELECT Name, ValueJson FROM cfg.Setting WHERE Name IN ($names)") @{} 'reader')) {
                if ($r) { $s["$(Get-SILiveRightsProp $r 'Name')"] = "$(Get-SILiveRightsProp $r 'ValueJson')" }
            }
            # DATA-SI3-B004 (review 3.1.112 B2): the close-loop's database is its connector row (cfg.Connector), not a setting
            if (-not $s.ContainsKey('SI_VulnSync_SqlDatabase')) {
                try {
                    foreach ($r in @(& $Sql "IF OBJECT_ID('cfg.Connector') IS NOT NULL SELECT TOP (1) JSON_VALUE(SettingsJson, N'`$.database') AS Db FROM cfg.Connector WHERE LOWER(Kind) = N'sql' AND (Direction IS NULL OR LOWER(Direction) IN (N'', N'vulnerability')) AND Enabled = 1 AND ISJSON(SettingsJson) = 1 ORDER BY Name;" @{} 'reader')) {
                        if ($r -and "$(Get-SILiveRightsProp $r 'Db')".Trim()) { $s['SI_VulnSync_SqlDatabase'] = "$(Get-SILiveRightsProp $r 'Db')".Trim() }
                    }
                } catch { }
            }
            $f.Settings = $s
        } catch { }
    }
    try {
        $app = & $Arm ('{0}/providers/Microsoft.App/containerApps/{1}?api-version=2025-07-01' -f $RgId, $WebApp)
        if ($app) {
            $e = @{}
            foreach ($c in @(Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $app 'properties') 'template') 'containers')) {
                foreach ($v in @(Get-SILiveRightsProp $c 'env')) { if ($v -and "$(Get-SILiveRightsProp $v 'name')") { $e["$(Get-SILiveRightsProp $v 'name')"] = "$(Get-SILiveRightsProp $v 'value')" } }
            }
            $f.WebEnv = $e
            try { $ac = & $Arm ('{0}/providers/Microsoft.App/containerApps/{1}/authConfigs/current?api-version=2025-07-01' -f $RgId, $WebApp); $f.WebAuthOn = ($ac -and (Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $ac 'properties') 'platform') 'enabled') -eq $true) } catch { }
        }
    } catch { }
    try {
        $jobs = @(Get-SILiveRightsProp (& $Arm ('{0}/providers/Microsoft.App/jobs?api-version=2025-07-01' -f $RgId)) 'value')
        $f.WorkerJobs = @(foreach ($j in @($jobs | Where-Object { $_ -and "$(Get-SILiveRightsProp $_ 'name')" -match '^caj-si-.+-worker$' })) {
            # #1833: how the job REALLY signs in, as the container itself decides it (Resolve-SIContainerAuthMode): the identity
            # named by SI_UAMI_CLIENTID, else the certificate, else the secret. A job never carries
            # the plain name SI_AuthMethod, so reading only that called every
            # install with worker jobs "certificate". '' = not known
            $names = @{}
            foreach ($c in @(Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $j 'properties') 'template') 'containers')) {
                foreach ($v in @(Get-SILiveRightsProp $c 'env')) { if ($v -and "$(Get-SILiveRightsProp $v 'name')") { $names["$(Get-SILiveRightsProp $v 'name')"] = "$(Get-SILiveRightsProp $v 'value')$(Get-SILiveRightsProp $v 'secretRef')".Trim() } }
            }
            $am = if ($names['SI_UAMI_CLIENTID']) { 'ManagedIdentity' } elseif ($names['SI_SPN_CERT_PFX_B64']) { 'Certificate' } elseif ($names['SI_SPN_SECRET']) { 'Secret' } else { "$($names['SI_AuthMethod'])" }
            @{ AuthMethod = $am } })
    } catch { }
    try {
        $srv = @(Get-SILiveRightsProp (& $Arm ('{0}/providers/Microsoft.Sql/servers?api-version=2023-08-01-preview' -f $RgId)) 'value' | Where-Object { $_ }) | Select-Object -First 1
        $f.SqlPublicNetworkAccess = if ($srv) { "$(Get-SILiveRightsProp (Get-SILiveRightsProp $srv 'properties') 'publicNetworkAccess')" } else { '' }
        # may THIS identity (the updater) change the size of the install's own database, by whatever role? Asked of Azure for that database
        $db = if ($Sql) { "$(& $Sql 'SELECT CONVERT(nvarchar(128), DB_NAME());' @{} 'scalar')".Trim() } else { '' }
        if ($srv -and $db -match '^[A-Za-z0-9._-]{1,128}$') {
            $pm = & $Arm ('{0}/databases/{1}/providers/Microsoft.Authorization/permissions?api-version=2022-04-01' -f "$(Get-SILiveRightsProp $srv 'id')", $db)
            if ($pm) {
                $has = { param($list) @(@($list) | Where-Object { "$_" -and 'Microsoft.Sql/servers/databases/write' -like "$_" }).Count -gt 0 }
                $f.SqlMayChange = @(@(Get-SILiveRightsProp $pm 'value') | Where-Object { $_ -and (& $has (Get-SILiveRightsProp $_ 'actions')) -and -not (& $has (Get-SILiveRightsProp $_ 'notActions')) }).Count -gt 0
            }
        }
    } catch { }
    try {
        $st = @(Get-SILiveRightsProp (& $Arm ('{0}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01' -f $RgId)) 'value' | Where-Object { $_ }) | Select-Object -First 1
        if ($st) { $f.StorageKeySource = "$(Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $st 'properties') 'encryption') 'keySource')" }
    } catch { }
    $f
}

function Invoke-SIUpdaterLiveRightsStep {
    <# See the file's help. Returns the read's result, or $null. #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$TenantId = '', [scriptblock]$Arm, [scriptblock]$Graph, [scriptblock]$Sql, [scriptblock]$Log, [string]$SIRoot = '', [scriptblock]$Put,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if (-not $Log) { $Log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } } }
    try {
        $root = if ($SIRoot) { $SIRoot } elseif ($script:siAutoRoot) { $script:siAutoRoot } elseif ($global:siAutoRoot) { $global:siAutoRoot } else { '' }
        $lib = if ($root) { [IO.Path]::Combine($root, 'setup', '_shared', 'SI-LiveRights.ps1') } else { '' }
        $rm = if ($root) { [IO.Path]::Combine($root, 'setup', '_shared', 'SI-RightRemoval.ps1') } else { '' }
        if (-not $lib -or -not (Test-Path -LiteralPath $lib) -or -not (Test-Path -LiteralPath $rm)) { return $null }
        . $lib; . $rm
        # the approved list beside SI-RightRemoval.ps1 (Read-SIRightsList); a copy without it (Community) has no step
        $list = Read-SIRightsList -Path ([IO.Path]::Combine((Split-Path -Parent $rm), (Get-SIRightsListFileName)))
        if (-not $list) {
            if (Test-Path -LiteralPath ([IO.Path]::Combine((Split-Path -Parent $rm), (Get-SIRightsListFileName)))) { throw 'the approved rights list does not parse' }
            return $null
        }
        $global:SI_UpdaterStep = 'live-rights'
        if (-not $Arm -and -not $Put) { $Put = { param([string]$Path, $Body) Invoke-SIUpdaterArm -Method PUT -Path $Path -Body $Body } }
        if (-not $Arm) { $Arm = { param([string]$Path) Invoke-SIUpdaterArm -Method GET -Path $Path -AllowNotFound } }
        if (-not $Graph) { $Graph = { param([string]$Uri) Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method GET -Uri $Uri -Resource 'https://graph.microsoft.com/' } }
        if (-not $Sql -and $Store -and $Store.Invoke) { $st = $Store; $Sql = { param($Query, $Params, $Mode) & $st.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } }.GetNewClosure() }
        if (-not $TenantId) { $TenantId = if ($Env.ContainsKey('SI_UPDATER_TENANT_ID')) { "$($Env['SI_UPDATER_TENANT_ID'])" } else { "$([Environment]::GetEnvironmentVariable('SI_UPDATER_TENANT_ID'))" } }
        $web = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterInstallName -Role web -Env $Env) } else { 'ca-si-management' }
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $facts = Get-SIUpdaterLiveRightsFacts -Arm $Arm -Sql $Sql -RgId $rgId -WebApp $web
        $fs = Get-SILiveRightsFeatureState @facts
        # the install's registry (in scope wherever it lives -- the updater setup grants Contributor on it): its name from the
        # install record (DATA-SI3-043, Get-SIInstallTopology -- never the job's environment value)
        $acrN = try { "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acr -Store $Store }))".Trim() } catch { '' }
        $ra = @{ List = $list; Graph = $Graph; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; TenantId = "$TenantId".Trim(); FeatureState = $fs; RegistryName = $acrN }
        $giveLib = [IO.Path]::Combine($root, 'setup', '_shared', 'SI-RightsGive.ps1')
        if ($Put -and (Test-Path -LiteralPath $giveLib)) {
            . $giveLib
            $gv = Invoke-SIRightsBeforeCode @ra -Get $Arm -Put $Put -Sleep $Sleep
            if (@($gv.Given).Count) { foreach ($l in @($gv.Lines | Where-Object { $_ -match 'read back\)$' })) { & $Log ('rights: ' + $l) } }
            foreach ($l in @($gv.Lines | Where-Object { $_ -like 'WARNING:*' })) { & $Log ($l -replace '^WARNING: ', 'WARNING: rights: ') }
        }
        $r = Invoke-SILiveRightsRead @ra -Arm $Arm
        foreach ($l in @($r.Lines)) { & $Log $l }
        # a read that did not come is written too (no roles, why): the heartbeat's live-rights step then says 'unknown'
        if ($Sql) {
            try { $null = & $Sql (Get-SIUpdaterLiveRightsSaveSql) @{ Value = (ConvertTo-SILiveRightsStateJson -Result $r) } 'nonquery' }
            catch { & $Log ('WARNING: live rights: the record could not be written ({0}) -- the status report does not say it this time' -f (("$($_.Exception.Message)") -split "`n")[0]) }
        }
        $r
    } catch { & $Log ('WARNING: live rights: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}
