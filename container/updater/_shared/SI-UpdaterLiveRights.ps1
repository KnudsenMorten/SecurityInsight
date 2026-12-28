#Requires -Version 5.1
<#
    The updater's live-rights step (framework RIGHTS-1.8): on EVERY run, after the steps that grant, each SecurityInsight
    identity's live Azure + Microsoft Graph rights are read against the approved list (setup\_shared\si-identity-rights.json,
    setup\_shared\SI-LiveRights.ps1) and written to cfg.InstallState 'LiveRights' -- the heartbeat's setup steps
    live-rights-<role>. READ ONLY: nothing is granted or removed. One log line per identity. NEVER throws, never fails or
    holds the update. An install without the list (Community) has no step.
    Seams (tests): -Arm { param([string]$Path) } (GET, parsed), -Graph { param([string]$Uri) } (GET, parsed), -Sql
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
    $f = @{ Settings = $null; WebEnv = $null; WebAuthOn = $null; WorkerJobs = $null; SqlPublicNetworkAccess = $null; StorageKeySource = $null }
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
            $am = ''
            foreach ($c in @(Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $j 'properties') 'template') 'containers')) {
                foreach ($v in @(Get-SILiveRightsProp $c 'env')) { if ($v -and "$(Get-SILiveRightsProp $v 'name')" -eq 'SI_AuthMethod') { $am = "$(Get-SILiveRightsProp $v 'value')" } }
            }
            @{ AuthMethod = $am } })
    } catch { }
    try {
        $srv = @(Get-SILiveRightsProp (& $Arm ('{0}/providers/Microsoft.Sql/servers?api-version=2023-08-01-preview' -f $RgId)) 'value' | Where-Object { $_ }) | Select-Object -First 1
        $f.SqlPublicNetworkAccess = if ($srv) { "$(Get-SILiveRightsProp (Get-SILiveRightsProp $srv 'properties') 'publicNetworkAccess')" } else { '' }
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
          [string]$TenantId = '', [scriptblock]$Arm, [scriptblock]$Graph, [scriptblock]$Sql, [scriptblock]$Log, [string]$SIRoot = '')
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
        $proof = { param($Row) Test-SIRightRemovalProof -Row $Row }
        $global:SI_UpdaterStep = 'live-rights'
        if (-not $Arm) { $Arm = { param([string]$Path) Invoke-SIUpdaterArm -Method GET -Path $Path -AllowNotFound } }
        if (-not $Graph) { $Graph = { param([string]$Uri) Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method GET -Uri $Uri -Resource 'https://graph.microsoft.com/' } }
        if (-not $Sql -and $Store -and $Store.Invoke) { $st = $Store; $Sql = { param($Query, $Params, $Mode) & $st.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } }.GetNewClosure() }
        if (-not $TenantId) { $TenantId = if ($Env.ContainsKey('SI_UPDATER_TENANT_ID')) { "$($Env['SI_UPDATER_TENANT_ID'])" } else { "$([Environment]::GetEnvironmentVariable('SI_UPDATER_TENANT_ID'))" } }
        $web = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterInstallName -Role web -Env $Env) } else { 'ca-si-management' }
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $facts = Get-SIUpdaterLiveRightsFacts -Arm $Arm -Sql $Sql -RgId $rgId -WebApp $web
        $fs = Get-SILiveRightsFeatureState @facts
        # the install's registry (in scope wherever it lives -- the updater setup grants Contributor on it): its name, SI_UPDATER_ACR
        $acrN = if ($Env.ContainsKey('SI_UPDATER_ACR')) { "$($Env['SI_UPDATER_ACR'])".Trim() } else { "$([Environment]::GetEnvironmentVariable('SI_UPDATER_ACR'))".Trim() }
        $r = Invoke-SILiveRightsRead -List $list -Arm $Arm -Graph $Graph -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId "$TenantId".Trim() -FeatureState $fs -RemovalProof $proof -RegistryName $acrN
        foreach ($l in @($r.Lines)) { & $Log $l }
        # a read that did not come is written too (no roles, why): the heartbeat's live-rights step then says 'unknown'
        if ($Sql) {
            try { $null = & $Sql (Get-SIUpdaterLiveRightsSaveSql) @{ Value = (ConvertTo-SILiveRightsStateJson -Result $r) } 'nonquery' }
            catch { & $Log ('WARNING: live rights: the record could not be written ({0}) -- the status report does not say it this time' -f (("$($_.Exception.Message)") -split "`n")[0]) }
        }
        $r
    } catch { & $Log ('WARNING: live rights: not checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}
