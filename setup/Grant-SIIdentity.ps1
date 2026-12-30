<#
.SYNOPSIS
    Grants a MANAGED IDENTITY (or an app registration) everything SecurityInsight needs (#222).

.DESCRIPTION
    Managed identity is the default sign-in (SI_AuthMethod = 'ManagedIdentity'). Container setup grants the job
    identity itself (Bootstrap-ContainerAppJob.ps1 -GrantIdentityRoles); this script does the same for a given identity
    -- the SAME plan (container\_shared\SI-ContainerConfig.ps1, Get-SIContainerIdentityGrantPlan):
      * Reader on the collection scope(s) (default: the SI subscription)
      * Monitoring Metrics Publisher on the DCR resource group, Log Analytics Reader on the workspace(s)
      * the storage data roles on SI's own storage account
      * Key Vault Secrets User on the vault holding the Azure OpenAI / Shodan / SMTP secrets (-KeyVaultName)
      * the read-only application permissions (Microsoft Graph, Defender XDR, Defender for Endpoint)
    -AllowSchemaCreate also grants Monitoring Contributor on the DCR resource group and Log Analytics Contributor on
    the workspace, so the first run can create its own tables and data collection rules.

    -Tagging (#236) grants the ASSET-TAGGING plan instead (container\_shared\SI-ContainerConfig.ps1,
    Get-SIAssetTaggingIdentityGrantPlan) -- the one SecurityInsight engine that WRITES. Use it on asset tagging's OWN
    identity, never on the collection identity (which stays read only): Defender for Endpoint Machine.ReadWrite.All,
    Tag Contributor at -TaggingScopes (default the reader scopes), Entra custom security attribute assignment, plus the
    reads its rules need and SI's own workspace and storage for its activity log. Opt-in: nothing writes until the
    identity holds these AND the setting SI_Pro_AssetTagging_Apply asks.
    DATA-SI3-B007 (3.1.112): no SecurityInsight 3.x install runs on a VM or an Arc server -- the VM and Arc identities are gone.

    Which identity:
      -PrincipalId <object id>                              any managed identity, by its object (principal) id
      -IdentityName <name> -IdentityResourceGroup <rg>      a USER-assigned identity
      -AppId <client id>                                    an app registration that signs in with a certificate, by its
                                                            application (client) id -- never looked up by its name

    Prints the plan with what is present / missing; changes nothing without -Apply. Signs in with no PowerShell module (Azure Cloud Shell, the browser, or the sign-in already open in this session)
    with rights to assign roles at those scopes and to grant application permissions (AppRoleAssignment.ReadWrite.All,
    or an Entra admin). A grant it cannot make is printed as a ready-to-run task for someone who can.

    Only part of the plan:
      -OnlyAppPermissions          only the application permissions (Microsoft Graph, Defender): no Azure role is read
                                   or granted and no install configuration is needed
      -Only <name>[,<name>...]     only these application permissions of the plan, by name; a name that is not in the
                                   plan stops the run (nothing outside the plan is ever granted)
    With -Apply the plan is printed first (per permission: present / missing -- will be granted), then the result per
    permission. Only what is missing is granted.

    Support staff run it inside an Invardia Support session opened for the environment: it then works through that
    session (no sign-in of its own), in a subscription the session names, and every change is recorded in the
    environment's audit log.

.EXAMPLE
    .\Grant-SIIdentity.ps1 -AppId <application (client) id> -SubscriptionId <subscription id> -WorkspaceResourceId <workspace resource id> -AllowSchemaCreate -Apply
.EXAMPLE
    .\Grant-SIIdentity.ps1 -IdentityName <asset tagging's identity> -IdentityResourceGroup <resource group> -Tagging -Apply
.EXAMPLE
    .\Grant-SIIdentity.ps1 -IdentityName <the engine identity> -IdentityResourceGroup <resource group> -SubscriptionId <subscription id> -Only SecurityAlert.Read.All,AccessReview.Read.All -Apply

.LINK
    https://invardia.com/docs/si/scripts/Grant-SIIdentity/
#>
[CmdletBinding(DefaultParameterSetName = 'Principal', SupportsShouldProcess)]
param(
    [Parameter(ParameterSetName = 'Principal', Mandatory)][string]$PrincipalId,
    [Parameter(ParameterSetName = 'Uami', Mandatory)][string]$IdentityName,
    [Parameter(ParameterSetName = 'Uami', Mandatory)][string]$IdentityResourceGroup,
    # an app registration (certificate sign-in): its application (client) id; its service principal is found by that id
    [Parameter(ParameterSetName = 'AppId', Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$AppId,
    # RETIRED (DATA-SI3-B004): no settings file is read -- given, it is refused with one line
    [string]$ConfigPath,
    # DATA-SI3-B004: the install's database (its settings are read there when -WorkspaceResourceId is not given); not given =
    # the updater job of -JobsResourceGroup / -IdentityResourceGroup names it
    [string]$SqlServer,
    [string]$SqlDatabase,
    # the subscription to work in; given, it wins over the install's settings (the guided install passes its own answer)
    [string]$SubscriptionId,
    [string[]]$ReaderScopes,
    [string]$KeyVaultName,
    [switch]$AllowSchemaCreate,
    # #236: the asset-tagging plan (writes) instead of the read-only collection plan -- for asset tagging's own identity
    [switch]$Tagging,
    # RETIRED 3.1.82 (PEOPLE-SEARCH-1): the web app's identity holds no Microsoft Graph permission -- grants nothing, says so.
    [switch]$WebApp,
    [string[]]$TaggingScopes,
    # With -Tagging: only what the job needs to RUN and report (its licence -- give -KeyVaultName --, the rules' reads, its
    # activity rows, its run log) -- never the writes. What setup now grants every install; fix request 85bd728f.
    [switch]$ReportOnly,
    # A container install has no config file on the machine running this: give its values instead (each wins over the config).
    [string]$WorkspaceResourceId,
    [string]$StorageAccountName,
    [string]$StorageResourceGroup,
    [string]$DcrResourceGroup,
    # With -Tagging: the install's container registry (resource id) -- the job pulls its image as its own identity (AcrPull)
    [string]$AcrRegistryId,
    # Only the application permissions of the plan (Microsoft Graph, Defender): no Azure role is read or granted, and no
    # install configuration is needed -- for a change that was approved as exactly that.
    [switch]$OnlyAppPermissions,
    # Only these application permissions of the plan, by name (e.g. SecurityAlert.Read.All). Implies -OnlyAppPermissions.
    # A name that is not in the plan stops the run: nothing outside the plan is ever granted.
    [string[]]$Only,
    # SI #1268: a CONTAINER install's resource group (default: -IdentityResourceGroup). When SecurityInsight's jobs (caj-si-*)
    # are there, the engine plan adds Container Apps Jobs Contributor on EACH engine-own job (the daily flow starts the jobs), read back.
    [string]$JobsResourceGroup,
    # ON PURPOSE ONLY: the engine's "Container Apps Jobs Contributor" on the whole resource group. A normal run -- a new install
    # included (3.1.107, owner decision 3ef43d9b) -- never gives it.
    [switch]$RestoreEngineGroupJobRight,
    [switch]$Apply
)

#Requires -Version 7.0   # after the help and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Grant-SIIdentity' -Quiet:($false)
if ($WhatIfPreference) { $Apply = $false }   # -WhatIf = the plan: nothing is granted
try {
$ErrorActionPreference = 'Stop'
$siRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $siRoot 'container\_shared\SI-ContainerConfig.ps1')
# Azure over native REST, no PowerShell module (#305). An existing sign-in in this process (the guided install) is reused;
# otherwise a person signs in here (Azure Cloud Shell, or the browser) -- an account that may assign roles and
# application permissions.
if (-not (Get-Command -Name Get-SISetupAzureContext -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupAzure.ps1')) }
if (-not (Get-Command -Name Invoke-SIGraphRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-GraphRest.ps1')) }
# ALWAYS loaded (its API versions are script values of THIS script's scope): Invoke-SIRetryNotThereYet, used for a grant
# to an identity that is minutes old
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupArm.ps1'))
# the condition of the engine's account-wide queue role (a new assignment has it from the start)
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-EngineQueueCondition.ps1'))
# Inside an Invardia Support session this signs in to nothing: the session is the sign-in and every change is recorded
# there (setup\_shared\SI-SetupAzure.ps1). A subscription the session does not name is refused before anything is read.
if (-not (Get-SISetupAzureContext)) { $null = Connect-SISetupAzure }
if ($SubscriptionId -and (Get-Command -Name Assert-SISupportSubscription -ErrorAction SilentlyContinue)) { Assert-SISupportSubscription -SubscriptionId $SubscriptionId }
if (@($Only | Where-Object { $_ }).Count) { $OnlyAppPermissions = $true }

function Get-SIGrantShortError {
    <# The first line of a failure, without the request path, short enough for one result line. #>
    param($ErrorRecord)
    $m = ([string]$ErrorRecord.Exception.Message -split "`r?`n")[0]
    if ($m -match 'failed:\s*(.+)$') { $m = $Matches[1] }
    if ($m.Length -gt 240) { $m = $m.Substring(0, 240) }
    return $m.Trim()
}

# PEOPLE-SEARCH-1 (3.1.82, framework; owner + Invardia 2026-12-04/05, expand-then-contract): no Microsoft Graph permission is
# GRANTED to the web app's identity any more -- the engine reads the answers into SecurityInsight's tables. -WebApp grants
# nothing (kept so an older command line says so instead of failing); an earlier grant stays as the web app's fallback where
# its lookup is on, and is removed in a later version.
if ($WebApp) {
    Write-Host 'SecurityInsight -- since 3.1.82 the web app''s identity is granted no Microsoft Graph permission: nothing to grant. (An earlier grant stays for now as the web app''s fallback where its own lookup is on; a later version removes it.)' -ForegroundColor Yellow
    return
}

# ---- the install's settings (workspace, DCR resource group, storage) -- not for the web app's identity ----
if ($OnlyAppPermissions) {
    # only application permissions: no install configuration is read, no Azure scope is needed
    $sub = if ($SubscriptionId) { $SubscriptionId } else { [string](Get-SISetupAzureContext).Subscription.Id }
    $ws = ''; $dcrRgId = ''; $stgId = ''; $kvId = ''
}
else {
# DATA-SI3-B004 (framework DATA-IN-SQL-1): NO settings file. The install's values are the parameters; not given, they are read
# from the install's database (its updater job names it) -- never from a file in this folder or the one this was started from.
if ("$ConfigPath".Trim()) { throw '-ConfigPath is no longer read: give -WorkspaceResourceId (and -StorageAccountName, -DcrResourceGroup), or -SqlServer / -SqlDatabase of the install.' }
if (-not $WorkspaceResourceId) {
    . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupInstallTarget.ps1'))
    $instRg = if ($JobsResourceGroup) { $JobsResourceGroup } elseif ($IdentityResourceGroup) { $IdentityResourceGroup } else { '' }
    $instSub = if ($SubscriptionId) { $SubscriptionId } else { [string](Get-SISetupAzureContext).Subscription.Id }
    $null = Use-SISetupInstallSettings -SqlServer $SqlServer -SqlDatabase $SqlDatabase -SubscriptionId $instSub -ResourceGroupName $instRg -Script 'Grant-SIIdentity'
}
if ($WorkspaceResourceId) { $global:SI_WorkspaceResourceId = $WorkspaceResourceId }
if ($StorageAccountName) { $global:SI_StorageAccount = $StorageAccountName }
if ($StorageResourceGroup) { $global:SI_StorageResourceGroup = $StorageResourceGroup }
if ($DcrResourceGroup) { $global:SI_DcrResourceGroup = $DcrResourceGroup }
$ws = [string]$global:SI_WorkspaceResourceId
if (-not $ws) { throw 'The install''s workspace is not known: give -WorkspaceResourceId (or set SI_WorkspaceResourceId on the Settings page).' }
$sub = if ($SubscriptionId) { $SubscriptionId } elseif ($global:SI_AzSubscriptionId) { [string]$global:SI_AzSubscriptionId } else { ($ws -split '/')[2] }
$dcrRg = if ($global:SI_DcrResourceGroup) { [string]$global:SI_DcrResourceGroup } else { ($ws -split '/')[4] }
$dcrRgId = '/subscriptions/{0}/resourceGroups/{1}' -f $sub, $dcrRg
$stgId = ''
if ($global:SI_StorageAccount) {
    $stgRg = if ($global:SI_StorageResourceGroup) { [string]$global:SI_StorageResourceGroup } else { $dcrRg }
    $stgId = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Storage/storageAccounts/{2}' -f $sub, $stgRg, [string]$global:SI_StorageAccount
}
$kvId = ''
if ($KeyVaultName) {
    $kv = Get-SIKeyVault -VaultName $KeyVaultName -SubscriptionId $sub -ErrorAction SilentlyContinue
    if (-not $kv) { throw "Key Vault '$KeyVaultName' was not found (or is not readable from here)." }
    $kvId = [string]$kv.ResourceId
}
if (-not $ReaderScopes) { $ReaderScopes = @("/subscriptions/$sub") }
}

# ---- the identity ----
$principal = switch ($PSCmdlet.ParameterSetName) {
    'Principal' { $PrincipalId }
    'Uami'      { (Get-SIUserAssignedIdentity -ResourceGroupName $IdentityResourceGroup -Name $IdentityName -SubscriptionId $sub).PrincipalId }
    'AppId'     { $sp = Find-SIGraphServicePrincipal -AppId $AppId
                  if (-not $sp -or -not $sp.id) { throw "No enterprise application (service principal) with the application id $AppId was found in this tenant." }
                  [string]$sp.id }
}
if ([string]::IsNullOrWhiteSpace($principal)) { throw 'The identity''s object (principal) id could not be resolved.' }
Write-Host ("SecurityInsight -- grants for the {2} {0} ({1})" -f $principal, $(if ($Apply) { 'applying' } else { 'checking only -- pass -Apply to grant' }), $(if ($PSCmdlet.ParameterSetName -eq 'AppId') { "app registration $AppId, service principal" } else { 'managed identity' }))

$plan = if ($Tagging) {
    # #236: asset tagging's OWN identity -- the write plan. Never the collection identity's plan widened.
    $tp = @(Get-SIAssetTaggingIdentityGrantPlan -ReaderScopes $ReaderScopes -TaggingScopes @($TaggingScopes | Where-Object { $_ }) `
        -DcrResourceGroupId $dcrRgId -WorkspaceResourceId $ws -StorageAccountId $stgId -LicenceKeyVaultId $kvId -AcrRegistryId $AcrRegistryId)
    if ($ReportOnly) {
        Write-Host '  Plan: ASSET TAGGING, REPORT ONLY (its licence, the rules'' reads, its activity rows and run log -- no writes) -- asset tagging''s own identity.' -ForegroundColor Yellow
        @($tp | Where-Object { -not $_.Write })
    } else {
        Write-Host '  Plan: ASSET TAGGING (writes Defender machine tags, Azure tags and Entra custom security attributes) -- use this only on asset tagging''s own identity.' -ForegroundColor Yellow
        $tp
    }
} else {
    @(Get-SIContainerIdentityGrantPlan -Mode ManagedIdentity -ReaderScopes $ReaderScopes -DcrResourceGroupId $dcrRgId `
        -WorkspaceResourceId $ws -DefenderWorkspaceResourceId ([string]$global:SI_DefenderWorkspaceResourceId) -StorageAccountId $stgId `
        -OpenAIKeyVaultId $kvId)
    # SI #1268: a container install's engine identity starts the jobs (the daily flow) -- Container Apps Jobs Contributor PER
    # ENGINE-OWN JOB (owner decision 3ef43d9b), read back below; an identity with no SI job gets none
    $jobsRg = if ("$JobsResourceGroup".Trim()) { "$JobsResourceGroup".Trim() } elseif ("$IdentityResourceGroup".Trim()) { "$IdentityResourceGroup".Trim() } else { '' }
    if ($jobsRg -and -not $OnlyAppPermissions) {
        $jobsList = @()
        try { $jobsList = @(Get-SIContainerAppJobList -ResourceGroupName $jobsRg -SubscriptionId $sub) } catch { Write-Host ('  the jobs of resource group {0} could not be read ({1}) -- Container Apps Jobs Contributor is not checked here' -f $jobsRg, (Get-SIGrantShortError $_)) -ForegroundColor Yellow }
        . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-EngineJobGrants.ps1'))
        # RIGHTS-1 7b (owner decision 3ef43d9b; 3.1.107): the resource-group-wide row is never given, a new install included --
        # only -RestoreEngineGroupJobRight gives it on purpose (Get-SIEngineJobRgGrantDecision); the per-job rows below are the right
        $rgArm = { param([string]$Method, [string]$Path, $Body) if ($Method -ne 'GET') { throw 'read only' }; Invoke-SIArm -Path $Path -AllowNotFound }
        $rgGive = Get-SIEngineJobRgGrantDecision -Arm $rgArm -SubscriptionId $sub -ResourceGroup $jobsRg -Restore:$RestoreEngineGroupJobRight
        if ($rgGive.Give) { @(Get-SIEngineJobsGrant -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $jobsRg) -Jobs $jobsList) }
        else { Write-Host ('  the engine''s right on the resource group: {0}' -f $rgGive.Why) -ForegroundColor DarkGray }
        # #1672 (owner decision 3ef43d9b): the same right PER ENGINE-OWN JOB too (stable names, read back; never caj-si-updater,
        # caj-si-support-query or a job that runs as another identity).
        if ($principal -and @($jobsList).Count) {
            @((Get-SIEngineJobGrantPlan -Jobs $jobsList -PrincipalId ([string]$principal)).Rows)
        }
    }
}
if ($AllowSchemaCreate) {
    $plan += [pscustomobject]@{ Kind = 'AzureRole'; Role = 'Monitoring Contributor'; Scope = $dcrRgId; Why = 'the first run creates its data collection rules' }
    $plan += [pscustomobject]@{ Kind = 'AzureRole'; Role = 'Log Analytics Contributor'; Scope = $ws; Why = 'the first run creates its tables' }
}
if ($OnlyAppPermissions) {
    $plan = @($plan | Where-Object { $_.Kind -eq 'AppRole' })
    $names = @($Only | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($names.Count) {
        $known = @($plan | ForEach-Object { [string]$_.Role })
        $unknown = @($names | Where-Object { $known -notcontains $_ })
        if ($unknown.Count) {
            throw ('Not an application permission of this plan: {0}. Nothing was changed. The plan holds: {1}.' -f ($unknown -join ', '), (($known | Select-Object -Unique) -join ', '))
        }
        $plan = @($plan | Where-Object { $names -contains [string]$_.Role })
        Write-Host ('  Only these application permissions: {0}. Nothing else is read or granted.' -f ($names -join ', '))
    } else {
        Write-Host '  Only the application permissions of the plan. No Azure role is read or granted.'
    }
}

$tasks = New-Object System.Collections.Generic.List[string]
$missing = 0
# GRANT-READ-1 (3.0.34): the install's OWN scopes -- its resource group and the SI resources it creates. A refusal (401 /
# 403) to read or make a grant OUTSIDE them is "not known": a customer task, and the run goes on (live 2026-11-04: the
# tenant root management group's role assignments could not be read by the installing admin, and that read stopped the
# whole install). A refusal INSIDE them still stops the run, as before.
$ownScopes = @()
if ($IdentityResourceGroup -and $sub) { $ownScopes += ('/subscriptions/{0}/resourceGroups/{1}' -f $sub, $IdentityResourceGroup) }
$ownScopes += @($dcrRgId, $stgId, $kvId | Where-Object { $_ })
foreach ($g in @($plan | Where-Object { $_.Kind -eq 'AzureRole' })) {
    $notKnown = ''
    $have = @()
    try { $have = @(Get-SIAzRoleAssignment -ObjectId $principal -Scope $g.Scope -RoleDefinitionName $g.Role -ErrorAction Stop | Where-Object { $_.Scope -eq $g.Scope }) }
    catch {
        if ((Get-SIGrantRefusalOutcome -Message ([string]$_.Exception.Message) -Scope $g.Scope -OwnScopes $ownScopes) -ne 'not-known') { throw }
        $notKnown = Get-SIGrantShortError $_
    }
    # #1672: a row with a stable AssignmentName is put under that name (a second run puts the same one)
    $raArgs = @{ ObjectId = $principal; Scope = $g.Scope; RoleDefinitionName = $g.Role; PrincipalType = 'ServicePrincipal' }
    if ($g.PSObject.Properties['AssignmentName'] -and "$($g.AssignmentName)".Trim()) { $raArgs.AssignmentName = "$($g.AssignmentName)".Trim() }
    $gCond = if ($Tagging) { '' } else { Get-SIEngineQueueGiveCondition -RoleName $g.Role }
    if ($gCond) { $raArgs.Condition = $gCond }
    $state = if ($have.Count) { 'present' } elseif ($Apply) {
        try {
            New-SIRoleAssignment @raArgs -ErrorAction Stop | Out-Null
            # SI #1268, #1862: every grant is read back from the scope (a few tries: ARM takes a write up async); only where this
            # account may not read the assignments at all the write's own answer is what there is
            if (-not $notKnown) {
                $back = $false
                foreach ($w in 0, 5, 10, 20) { if ($w) { Start-Sleep -Seconds $w }; try { if (@(Get-SIAzRoleAssignment -ObjectId $principal -Scope $g.Scope -RoleDefinitionName $g.Role -ErrorAction Stop | Where-Object { $_.Scope -eq $g.Scope }).Count) { $back = $true; break } } catch { } }
                if ($back) { 'granted' } else { $missing++; 'NO-READ' }
            } else { 'granted' }
        }
        catch {
            if ($_.Exception.Message -match 'Conflict|already exists') { 'present' }
            # the read was refused AND so is the write: whether the grant is there is not known -- a customer task
            elseif ($notKnown -and (Get-SIGrantRefusalOutcome -Message ([string]$_.Exception.Message) -Scope $g.Scope -OwnScopes $ownScopes) -eq 'not-known') { $missing++; 'UNKNOWN' }
            else { $missing++; 'FAILED' }
        }
    } elseif ($notKnown) { $missing++; 'UNKNOWN' } else { $missing++; 'MISSING' }
    Write-Host ('  [{0,-7}] {1,-34} on {2}' -f $state, $g.Role, $g.Scope)
    if ($state -eq 'UNKNOWN') {
        Write-Host ('            not known: this account may not read the role assignments there ({0}) -- a customer task, the run goes on' -f $notKnown) -ForegroundColor Yellow
    }
    if ($state -eq 'granted' -and $notKnown) { Write-Host '            Azure accepted it; it was not read back, because this account may not read the role assignments there' -ForegroundColor Yellow }
    if ($state -eq 'NO-READ') { Write-Host '            granted, but it does not read back yet -- run this again in a few minutes' -ForegroundColor Yellow }
    if ($state -in 'FAILED', 'MISSING', 'UNKNOWN', 'NO-READ') {
        $tasks.Add($(if ($state -eq 'UNKNOWN') { '# {0} -- NOT KNOWN: the account that ran setup may not read the role assignments at this scope; check it there and grant it when it is missing' -f $g.Why } else { '# {0}' -f $g.Why }))
        # #564: a portal path, never an az command (a customer has no az CLI); the guided install reads this line format
        $tasks.Add(('# Azure role "{1}" on "{2}" for the managed identity {0} -- Azure portal: open the scope > Access control (IAM) > Add > Add role assignment > {1} > Managed identity' -f $principal, $g.Role, $g.Scope))
    }
}

$appRoles = @($plan | Where-Object { $_.Kind -eq 'AppRole' })
if ($appRoles.Count) {
    # Microsoft Graph over REST as the signed-in account (setup\_shared\SI-GraphRest.ps1)
    $assigned = @()
    try { $assigned = @(Get-SIGraphAppRoleAssignments -ServicePrincipalId $principal) }
    catch { Write-Warning ('The application permissions the identity holds now could not be read ({0}) -- each one below is treated as missing.' -f (Get-SIGrantShortError $_)) }
    # 1. what is there now, read only: per permission present / missing / not in this tenant
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($grp in ($appRoles | Group-Object ResourceAppId)) {
        $res = $null; $looked = $false
        try { $res = Find-SIGraphServicePrincipal -AppId $grp.Name; $looked = $true } catch { }
        foreach ($g in $grp.Group) {
            $role = if ($res) { @($res.appRoles | Where-Object { $_.value -eq $g.Role })[0] } else { $null }
            # The API is not in this tenant at all (live 2026-10-06, Community rehearsal: no Defender for Endpoint, so no
            # WindowsDefenderATP service principal): there is nothing to grant and nothing to read -- not a missing grant,
            # which would hold the first run back for ever with a command that cannot work.
            $before = if ($looked -and -not $res) { 'ABSENT' }
                      elseif (-not $role) { 'UNKNOWN' }
                      elseif ($assigned | Where-Object { $_.appRoleId -eq $role.id -and $_.resourceId -eq $res.id }) { 'present' }
                      else { 'MISSING' }
            $rows.Add([pscustomobject]@{ Grant = $g; Resource = $res; Role = $role; Before = $before })
        }
    }
    if ($Apply) {
        Write-Host '  Application permissions -- the plan:'
        foreach ($r in $rows) {
            $what = switch ($r.Before) {
                'present' { 'present' }
                'MISSING' { 'missing -- will be granted' }
                'ABSENT'  { 'not in this tenant -- nothing to grant' }
                default   { 'not found on the API -- cannot be granted' }
            }
            Write-Host ('    {0,-40} {1}: {2}' -f $r.Grant.Role, $r.Grant.Resource, $what)
        }
        Write-Host '  Application permissions -- the result:'
    }
    # 2. the result per permission; only what is missing is granted, and only with -Apply
    foreach ($r in $rows) {
        $g = $r.Grant; $why = ''
        $state = if ($r.Before -eq 'ABSENT') { 'ABSENT' }
                 elseif ($r.Before -eq 'UNKNOWN') { $missing++; 'UNKNOWN' }
                 elseif ($r.Before -eq 'present') { 'present' }
                 elseif ($Apply) {
                     try {
                         $__siGrant = $r
                         Invoke-SIRetryNotThereYet -Waits @(10, 20, 30, 45, 60, 75) -Action { New-SIGraphAppRoleAssignment -ServicePrincipalId $principal -ResourceId $__siGrant.Resource.id -AppRoleId $__siGrant.Role.id } | Out-Null
                         # (the retry above: an identity made minutes ago is not known to every part of the directory yet --
                         # "not found" on ITS id is "not there yet" and is tried again, about 4 minutes; a refusal stops at
                         # once and is the reason shown. The grant itself stays right under -Apply.)
                         'granted'
                     }
                     catch {
                         $why = Get-SIGrantShortError $_
                         # it was there already (its read was refused, or someone granted it meanwhile): present, not a failure
                         if ($why -match '(?i)already exists') { $why = ''; 'present' } else { $missing++; 'FAILED' }
                     }
                 } else { $missing++; 'MISSING' }
        $tail = ''
        if ($state -eq 'ABSENT') { $tail = ' -- not in this tenant: nothing to grant, SecurityInsight reads nothing from it' }
        elseif ($state -eq 'FAILED' -and $why) { $tail = ' -- not granted: ' + $why }
        Write-Host ('  [{0,-7}] {1,-40} ({2}){3}' -f $state, $g.Role, $g.Resource, $tail)
        if ($state -in 'FAILED', 'MISSING', 'UNKNOWN') {
            $tasks.Add(('# API permission {0} on {1} (an Entra admin: Enterprise applications -> the identity -> Permissions, or AppRoleAssignment.ReadWrite.All)' -f $g.Role, $g.Resource))
        }
        elseif ($state -eq 'granted') { $r | Add-Member -NotePropertyName Given -NotePropertyValue $true -Force }
    }
    # 3. what was granted now is read back, all together (#1862): "granted" is said to be there only when it is
    $given = @($rows | Where-Object { $_.PSObject.Properties['Given'] })
    if ($given.Count) {
        $left = $given
        foreach ($w in 0, 5, 10, 20) {
            if ($w) { Start-Sleep -Seconds $w }
            try { $now = @(Get-SIGraphAppRoleAssignments -ServicePrincipalId $principal); $left = @($given | Where-Object { $x = $_; -not @($now | Where-Object { $_.appRoleId -eq $x.Role.id -and $_.resourceId -eq $x.Resource.id }).Count }) } catch { }
            if (-not $left.Count) { break }
        }
        foreach ($r in $left) {
            $missing++
            Write-Host ('  [{0,-7}] {1,-40} ({2}){3}' -f 'NO-READ', $r.Grant.Role, $r.Grant.Resource, ' -- granted, but it does not read back yet: run this again in a few minutes')
        }
        if (-not $left.Count) { Write-Host ('  {0} permission(s) granted now, read back.' -f $given.Count) }
    }
}

if ($missing) {
    Write-Warning ('{0} grant(s) missing. SecurityInsight fails on what is missing -- re-run with -Apply, or hand these to someone with rights there:' -f $missing)
    foreach ($t in $tasks) { Write-Host ('  ' + $t) -ForegroundColor Yellow }
} else { Write-Host '  All grants present.' -ForegroundColor Green }
Write-Host ''
if ($PSCmdlet.ParameterSetName -ne 'AppId') { Write-Host '  The install signs in as this identity: SI_AuthMethod = ManagedIdentity (and SI_ManagedIdentityClientId for a user-assigned identity) on the Settings page.' }
exit [int]($missing -gt 0)
} finally { Stop-SIScriptRun -Run $siRun }
