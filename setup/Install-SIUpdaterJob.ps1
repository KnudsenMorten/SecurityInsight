<#
.SYNOPSIS
    Create or update the updater job: the nightly job that keeps a CONTAINER-hosted SecurityInsight on the
    version its update ring approves (#160, operator ruling 2026-09-29: "Updater job").

.DESCRIPTION
    THE PRODUCT DOES THIS NOW: the install's database setup job (caj-si-dbinit) makes the database part of -GrantSql: the updater's database user and its rights
    as its own identity -- at the install and on every update -- so no person needs database admin rights for it. This
    script stays as a fallback: run it only when Invardia support asks for it.

    Shows what it would do by default; -Apply makes the changes. Idempotent -- re-running updates in place.

      1. started by the install command: builds the updater image (container/updater) in the customer's registry:
         si-updater:v<VERSION>-<build>. Started by hand: builds nothing -- the job keeps the image it runs (an older updater
         moves itself at the next update), and an installation without an updater job gets it from the install command;
      2. ensures the updater identity (a user-assigned managed identity) that Container Apps uses ONLY to resolve the two
         Key Vault-referenced secrets and to pull the image -- every Azure action the updater takes is done
         as the SPN, by certificate;
      3. creates or updates the job: scheduled, one replica, the SPN's certificate as a Key Vault REFERENCE (or none
         with -UseManagedIdentity; this script never reads or passes a secret value), the customer's own hosting values
         as environment; the update ring, the edition and the blocks are RECORDED in the install's database (step 3b,
         DATA-SI3-B011 / 030), never put on the job;
      4. creates or updates the image check job caj-si-image-check next to it: every 15 minutes ('*/15 * * * *' UTC) it asks
         Invardia for a newer image-only (security) release of the ring and installs only that, at once -- the updater's own
         image, identity and settings (no new right). A code release stays on the nightly update.

    ONE SOURCE: Invardia's platform (operator 2026-10-06: "one solution: invardia"; framework UPDATE-1.7). SecurityInsight's
    own update feed (a storage container + read-only link, channel.json) is RETIRED: -Source feed and -SourceUrlSecretName
    are refused, and a job that still carries the feed link (SI_UPDATER_SOURCE_URL + secret src-url) has both removed.

    The SPN needs rights to build in the registry and to update the SI jobs. -GrantSpnRoles assigns
    Contributor on the registry and on the resource group; without it the script prints what is required.
    The job also requests and renews the install's licence from Invardia (#239): SI_UPDATER_KEY_VAULT names the vault
    that holds SI-License, the pull token and the request state, and -GrantSpnRoles gives the SPN Key Vault Secrets
    Officer there. The install command builds the image with the SecurityInsight folder as its context (it carries the licence client).

    Pro database (#352): an update applies the release's database schema and the grants its code needs BEFORE it rolls any
    code, so the updater's identity needs db_datareader, db_datawriter, db_ddladmin and db_securityadmin on the Pro database.
    -GrantSql gives them (setup\Grant-SIUpdaterDatabase.ps1 -Apply, run as YOU -- the SQL server's Entra admin); without it
    the script prints the exact command. Until the identity has them, an update stops before rolling anything and says why.

    The job takes code and template packs from Invardia's signed manifests for ITS ring (#240, UPDATE-1.7); the install key
    (claimed automatically when missing) and the update state live in -KeyVaultName, which the identity reads and writes
    (-GrantSpnRoles: Key Vault Secrets Officer).

    The secret hand-over: the Pro web app never writes a secret -- it hands a pasted secret to the updater encrypted, and the
    updater stores it. -GrantSpnRoles therefore also gives the identity Key Vault Crypto Officer on the vault (its hand-over
    key is created and used there, never exported). No right of any identity is removed here.

.EXAMPLE
    .\Install-SIUpdaterJob.ps1 -SubscriptionId <sub> -ResourceGroupName <rg> -AcrName <acr> -EnvName <cae> `
        -KeyVaultName <kv> -TenantId <tenant> -UseManagedIdentity -UpdateRing 2 -ProSqlServer <server> -ProSqlDatabase <db> -Apply
.EXAMPLE
    .\Install-SIUpdaterJob.ps1 -SubscriptionId <sub> -ResourceGroupName <rg> -AcrName <acr> -EnvName <cae> `
        -KeyVaultName <kv> -CertSecretName <kv secret holding the SPN PFX> -SpnClientId <appId> -TenantId <tenant> -UpdateRing 3 -Apply

.LINK
    https://invardia.com/docs/si/scripts/Install-SIUpdaterJob/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [Parameter(Mandatory)][string]$AcrName,
    [Parameter(Mandatory)][string]$EnvName,
    [Parameter(Mandatory)][string]$KeyVaultName,
    [string]$CertSecretName,                                   # KV secret holding the SPN PFX (not with -UseManagedIdentity)
    # RETIRED (2026-10-06): SI's own update feed. Kept only to refuse it clearly -- Pro updates come only from Invardia.
    [string]$SourceUrlSecretName,
    # #240: the install's edition for the one update client -- invardia (Pro) or community (the Community edition: without a
    # licence the client reads Invardia's anonymous Community route). 'feed' is refused: the feed is retired. DATA-SI3-030: it is
    # recorded in the install's database (cfg.InstallState 'Edition', only when none is recorded yet), never on the job.
    [ValidateSet('invardia', 'community', 'feed')][string]$Source = 'invardia',
    [string]$SpnClientId,                                      # the SPN's app id (not with -UseManagedIdentity)
    [Parameter(Mandatory)][string]$TenantId,
    # 18:30 in the LOCAL time of the install's Azure region (owner 2026-10-21), as that time in UTC -- e.g. westeurope
    # '30 16,17 * * *' (summer + winter), westus '30 1,2 * * *'; the updater ends the start that is not 18:30 there
    # (setup/_shared/SI-NightlySchedule.ps1). Not given: computed from -Region, else from the location of the Container Apps
    # environment (-EnvName), else of the resource group; a region not known = Danish time, said in one line. The job records
    # the zone (tags si-nightly-schedule + si-nightly-region + si-nightly-1900), so the update's one-time steps have nothing to move. A -Schedule
    # given is a timer of your own (no tags). The daily pipeline starts after it, 19:00 in the same zone.
    [string]$Schedule   = '',
    [string]$Region     = '',
    # #350 / UPDATE-1.7: the update ring this environment pulls for (0-3) -- daily, like every ring. DATA-SI3-B011: RECORDED in the
    # install's database (cfg.InstallState 'Ring', the updater's only source), never put on the job. -1 = not set: the ring
    # recorded for the install stays; none = no pull.
    [ValidateRange(-1, 9)][int]$UpdateRing = -1,
    # Pro: the settings database the updater reads the customer's switches from and records its state in (the header shows it)
    [string]$ProSqlServer,
    [string]$ProSqlDatabase,
    [string]$Block      = '',                    # capabilities this customer blocks, e.g. 'engine-image' -- the setting SI_Updater_Block (DATA-SI3-B011)
    [string]$JobName    = 'caj-si-updater',
    # the updater identity's name: the guided install passes the name it gave the install; not given = BY ROLE (#1755): the
    # identity this install already has in the resource group (an earlier release's name included), else id-si-updater
    [string]$IdentityName = '',
    # the Pro web app (it hands its secrets to the updater)
    [string]$WebAppName = 'ca-si-management',
    # the Pro MCP server (CR5 step 1: recorded on the job with the web app's and the job's own name, SI_UPDATER_MCP_APP)
    [string]$McpAppName = 'ca-si-mcp',
    # #350 / #222: the job signs in as the updater identity (a user-assigned managed identity) -- no certificate in the vault,
    # as PIM's update job. -GrantSpnRoles then grants the IDENTITY what the SPN would get.
    [switch]$UseManagedIdentity,
    [switch]$GrantSpnRoles,
    # #352: give the updater's identity its database rights on the Pro database (as the caller -- the server's Entra admin)
    [switch]$GrantSql,
    # an EXISTING job keeps the image it runs (it rolls itself to the version its ring approves); -Image sets one on purpose
    # (a full reference, or a tag of si-updater in the registry). A new job gets the image the install command builds.
    [string]$Image,
    [switch]$Apply
)

#Requires -Version 5.1   # after the help and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Install-SIUpdaterJob' -Quiet:($false)
$siMark = $false
if ($WhatIfPreference) { $Apply = [switch]$false }   # -WhatIf = the plan: no image, identity, role or job is created
try {

$ErrorActionPreference = 'Stop'
$solRoot = Split-Path -Parent $PSScriptRoot
$sub = $SubscriptionId

function Step([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Info([string]$m) { Write-Host "    $m" }

# #521: Azure over ARM REST only -- no az CLI. setup's own sign-in (an existing one in this process is reused; else a person
# signs in -- Cloud Shell or the browser; an Invardia support session gives its tokens). Loaded only when -Apply needs it.
function Initialize-SIUpdaterJobRest {
    if (-not (Get-Command -Name Connect-SISetupAzure -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupAzure.ps1')) }
    # ALWAYS loaded (#616): its API versions are script values, and this script has its own script scope even when the
    # guided install that started it has the functions already
    . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupArm.ps1'))
    if (-not (Get-SISetupAzureContext)) { $null = Connect-SISetupAzure -TenantId $TenantId -SubscriptionId $sub }
}
function Grant-SIUpdaterJobRole {
    <# One role assignment, made only when missing. A failure does not stop the rest of the setup (the job is still made),
       but it is COUNTED ($script:SIUpdaterGrantsFailed): the run says at its end which rights are missing and ends in an
       error -- an updater without them fails at night, so "installed" would be untrue. #>
    param([Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Scope)
    # whether it is there could not be told: the grant is tried (as Bootstrap-ContainerAppJob.ps1 does), its own answer decides
    $have = $false; try { $have = [bool](Test-SIRoleAssignmentPresent -ObjectId $ObjectId -Scope $Scope -RoleDefinitionName $Role) } catch { $have = $false }
    try {
        if ($have) { return 'present' }
        $null = New-SIRoleAssignment -ObjectId $ObjectId -Scope $Scope -RoleDefinitionName $Role -PrincipalType ServicePrincipal
        # #1862: said to be there only when it reads back (a few tries: Azure takes the write up after a moment)
        foreach ($pause in 0, 5, 10, 20) { if ($pause) { Start-Sleep -Seconds $pause }; try { if (Test-SIRoleAssignmentPresent -ObjectId $ObjectId -Scope $Scope -RoleDefinitionName $Role) { return 'granted' } } catch { } }
        Write-Warning ("{0} on {1} for {2} was given, but it does not read back yet." -f $Role, $Scope, $ObjectId)
        $script:SIUpdaterGrantsFailed.Add(('{0} on {1} (given, does not read back yet)' -f $Role, ($Scope -split '/')[-1]))
        'NO-READ'
    } catch {
        # granted by someone else in the meantime (or the read missed it): there, not a failure
        if ("$($_.Exception.Message)" -match '(?i)RoleAssignmentExists|already exists') { return 'present' }
        Write-Warning ("{0} on {1} for {2} was not granted: {3}" -f $Role, $Scope, $ObjectId, $_.Exception.Message)
        $script:SIUpdaterGrantsFailed.Add(('{0} on {1}' -f $Role, ($Scope -split '/')[-1]))
        'FAILED'
    }
}
$script:SIUpdaterGrantsFailed = New-Object System.Collections.Generic.List[string]
$script:SIUpdaterRbacSay = ''; $script:SIUpdaterRbacOpen = ''   # what Invoke-SIUpdaterRbacRight could not do, and one it could not take away

function Invoke-SIUpdaterSqlSizeRight {
    <# 3.1.131: the updater's right to change the size of the install's own database. Contributor on the resource group covers it, so
       normally nothing is given; where no role of the updater allows it: one custom role on that one database, read back
       (setup\_shared\SI-SqlSizeRight.ps1). Returns its line; a right that is missing is counted like the others. -Arm: test seam. #>
    param([Parameter(Mandatory)][string]$ObjectId, [scriptblock]$Arm)
    if (-not (Get-Command -Name Grant-SISqlSizeRight -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SqlSizeRight.ps1')) }
    if (-not $Arm) {
        $Arm = {
            param($Method, $Path, $ApiVersion, $Body)
            switch ($Method) {
                'LIST'  { Invoke-SIArm -Method GET -Path $Path -ApiVersion $ApiVersion -List }
                'GET'   { Invoke-SIArm -Method GET -Path $Path -ApiVersion $ApiVersion -AllowNotFound }
                default { Invoke-SIArm -Method $Method -Path $Path -ApiVersion $ApiVersion -Body $Body }
            }
        }
    }
    $r = Grant-SISqlSizeRight -Arm $Arm -PrincipalId $ObjectId -SubscriptionId $sub -ResourceGroup $ResourceGroupName -Server $ProSqlServer -Database $ProSqlDatabase
    if ($r.State -in 'FAILED', 'NO-READ') { Write-Warning $r.Line; $script:SIUpdaterGrantsFailed.Add('the size of the Pro database') }
    $r.Line
}

function Invoke-SIUpdaterRbacRight {
    <# The updater's right to GIVE SecurityInsight's own identities their roles: Role Based Access Control Administrator on the
       install's resource group and nowhere else, ONLY with the condition the approved rights list requires (row
       updater.azure.RoleAssignmentWrite; the text comes from that list, never from here). Given by the person who installs --
       the updater never writes its own condition. No text, or a text that does not pass SecurityInsight's own check = not given.
       One that is there is never changed. It counts as given only when it reads back with exactly that condition; one that reads
       back otherwise is taken away again (only the one made here, by its own id). Returns its line. A failure is kept apart from the
       other rights ($script:SIUpdaterRbacSay): the updates run without this one, and nobody may add it by hand in the portal, where it
       would come without its limit. -Arm / -Sleep / -RightsList: test seams. #>
    param([Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$RgId, [scriptblock]$Arm, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, $RightsList)
    $label = 'Role Based Access Control Administrator on {0}' -f ($RgId.TrimEnd('/') -split '/')[-1]
    $script:SIUpdaterRbacSay = ''; $script:SIUpdaterRbacOpen = ''
    $bad = { param($Why) $l = '{0}: {1}' -f $label, $Why; Write-Warning $l; $script:SIUpdaterRbacSay = '{0}. The updates run without it; a right an update cannot give is then said as a support step. Do not add this right by hand: it needs a limit that only this command or SecurityInsight support gives it.' -f $l; $l }
    if (-not $Arm) {
        $Arm = { param($Method, $Path, $Body)
            switch ($Method) {
                'LIST'  { Invoke-SIArm -Method GET -Path $Path -ApiVersion '2022-04-01' -List }
                'GET'   { Invoke-SIArm -Method GET -Path $Path -ApiVersion '2022-04-01' -AllowNotFound }
                default { Invoke-SIArm -Method $Method -Path $Path -ApiVersion '2022-04-01' -Body $Body }
            } }
    }
    $row = $null; $cond = ''; $roleId = ''; $allowed = @()
    try {
        foreach ($lib in @('SI-LiveRights.ps1', 'Get-SILiveRightsApprovedRbacCondition'), @('SI-RightRemoval.ps1', 'Read-SIRightsList')) { if (-not (Get-Command -Name $lib[1] -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', $lib[0])) } }
        $list = if ($null -ne $RightsList) { $RightsList } else { Read-SIRightsList }
        $row = @(@($list.identities) | Where-Object { $_ -and "$($_.role)" -eq 'updater' } | ForEach-Object { $_.rights } | Where-Object { $_ -and "$($_.id)" -eq 'updater.azure.RoleAssignmentWrite' })[0]
        $cond = if ($row) { [string](Get-SILiveRightsApprovedRbacCondition -Row $row) } else { '' }
        $roleId = if ($row) { "$($row.roleDefinitionId)".Trim().ToLowerInvariant() } else { '' }
        $allowed = @(if ($row) { Get-SILiveRightsAllowedRbacRoleIds -Row $row })
        if ($cond -and -not (Test-SILiveRightsRbacCondition -Condition $cond -AllowedRoleIds $allowed).Ok) { $cond = '' }
    } catch { $cond = '' }
    if (-not $cond -or -not $roleId) { return (& $bad 'not given, because this copy of SecurityInsight does not say which roles it is limited to') }
    $rg = $RgId.TrimEnd('/'); $same = { param($c) ("$c" -replace '\s+', '') -ceq ($cond -replace '\s+', '') }
    $at = { @(& $Arm 'LIST' ("{0}/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '{1}'" -f $rg, $ObjectId) $null) |
            Where-Object { $_ -and "$($_.properties.principalId)" -ieq $ObjectId -and ("$($_.properties.scope)").TrimEnd('/') -ieq $rg -and ("$($_.properties.roleDefinitionId)" -split '/')[-1] -ieq $roleId } }
    try {
        $have = @(& $at)
        if ($have.Count) {
            $off = @($have | Where-Object { -not (Test-SILiveRightsRbacCondition -Condition "$($_.properties.condition)" -AllowedRoleIds $allowed).Ok })
            if (-not $off.Count) { return ('{0}: present' -f $label) }
            $free = @($off | Where-Object { -not "$($_.properties.condition)".Trim() })
            if ($free.Count) { $script:SIUpdaterRbacOpen = "$($free[0].id)"; return (& $bad 'it is there WITHOUT any limit. Nothing was changed') }
            return (& $bad ('it is there with another limit than SecurityInsight asks for. Nothing was changed: SecurityInsight support puts it right ({0})' -f "$($off[0].id)"))
        }
        $id = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}' -f $rg, [guid]::NewGuid().ToString()
        $said = ''
        try { $null = & $Arm 'PUT' $id @{ properties = @{ roleDefinitionId = ('{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f ($rg -replace '(?i)/resourceGroups/.*$', ''), $roleId); principalId = $ObjectId; principalType = 'ServicePrincipal'; condition = $cond; conditionVersion = '2.0' } } }
        catch { $said = "$($_.Exception.Message)" }
        # also after an error: Azure can have made it before its answer was lost (a plain refusal is looked at once)
        $got = $null; $pauses = if ($said -match '(?i)AuthorizationFailed|Forbidden|\b403\b') { @(0) } else { @(0, 5, 10, 20) }
        foreach ($pause in $pauses) { if ($pause) { & $Sleep $pause }; try { $got = & $Arm 'GET' $id $null } catch { $got = $null }; if ($got -and $got.properties) { break } }
        if (-not $got -or -not $got.properties) {
            if ($said) { return (& $bad ('not given: {0}' -f $said)) }
            return (& $bad ('Azure took it, but it does not read back yet, so its limit is not checked. Run this again to check it ({0})' -f $id))
        }
        if ((& $same $got.properties.condition) -and "$($got.properties.conditionVersion)" -eq '2.0') { return ('{0}: granted, limited to {1} roles, and read back' -f $label, $allowed.Count) }
        try {
            $null = & $Arm 'DELETE' $id $null; $left = $true
            foreach ($pause in 0, 5, 10, 20) { if ($pause) { & $Sleep $pause }; try { $left = & $Arm 'GET' $id $null } catch { $left = $true }; if (-not $left) { break } }
            if ($left) { throw 'it still reads back, or that could not be read' }
        }
        catch { $script:SIUpdaterRbacOpen = $id; return (& $bad ('it reads back WITHOUT its limit and could not be taken away again ({0})' -f $_.Exception.Message)) }
        & $bad 'it did not read back with its limit, and was taken away again'
    } catch { & $bad ('not given: {0}' -f $_.Exception.Message) }
}

function Invoke-SIUpdaterDirectoryRead {
    <# The updater identity's read access to the directory (Microsoft Graph Directory.Read.All) through Grant-SIIdentity -Only
       (its plan, only what is missing, read back). NEVER throws, never counted as a missing right of the updater: one plain
       line. -Grant: the test seam { param($PrincipalId, $SubscriptionId) } -> the grant script's exit code. #>
    param([Parameter(Mandatory)][string]$PrincipalId, [string]$SubscriptionId, [scriptblock]$Grant)
    $ok = 'directory read (Directory.Read.All) for the tenant size -- present'
    $no = 'directory read (Directory.Read.All) could NOT be given from this sign-in -- the updater then sizes the jobs for a large tenant. An Entra administrator can give it: .\setup\Grant-SIIdentity.ps1 -PrincipalId {0} -Only Directory.Read.All -Apply'
    try {
        if (-not $Grant) {
            $Grant = {
                param($p, $s)
                $a = @{ PrincipalId = $p; Only = @('Directory.Read.All'); Apply = $true }
                if ($s) { $a.SubscriptionId = $s }
                $null = & ([IO.Path]::Combine($PSScriptRoot, 'Grant-SIIdentity.ps1')) @a *>&1
                $LASTEXITCODE
            }
        }
        $code = & $Grant $PrincipalId $SubscriptionId
        if ([int]$code -eq 0) { return $ok }
        return ($no -f $PrincipalId)
    } catch { return (($no -f $PrincipalId) + (' ({0})' -f $_.Exception.Message)) }
}

function Invoke-SIUpdaterSigninAppRights {
    <# SI #1268 (the owner's approved rights list, 2026-11-15): the updater identity is given Microsoft Graph
       Application.ReadWrite.OwnedBy and made an OWNER of the web app's sign-in app registration (its client id read from the
       web app's AzureAd__ClientId), each only when missing, each READ BACK (setup\_shared\SI-UpdaterSigninRights.ps1) -- with
       this setup's sign-in: the updater can never give itself either. NEVER throws, never counted as a missing Azure role:
       a refusal is one plain customer step. -Graph / -App: test seams. Returns the lines. #>
    param([Parameter(Mandatory)][string]$PrincipalId, [scriptblock]$Graph, $App = $null, [switch]$NoApp)
    try {
        if (-not (Get-Command -Name Grant-SIUpdaterSigninRights -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-UpdaterSigninRights.ps1')) }
        if (-not $Graph) {
            if (-not (Get-Command -Name Invoke-SIGraphRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-GraphRest.ps1')) }
            $Graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIGraphRequest -Method $Method -Uri $Uri -Body $Body }
        }
        if (-not $App -and -not $NoApp) { try { $App = Get-SIContainerApp -ResourceGroupName $ResourceGroupName -Name $WebAppName -SubscriptionId $sub } catch { $App = $null } }
        $cid = ''
        foreach ($c in @(if ($App) { $App.properties.template.containers })) { foreach ($e in @($c.env)) { if ($e -and [string]$e.name -eq 'AzureAd__ClientId' -and [string]$e.value -match '^[0-9a-fA-F-]{36}$') { $cid = [string]$e.value } } }
        @((Grant-SIUpdaterSigninRights -Graph $Graph -PrincipalId $PrincipalId -SigninClientId $cid -Apply).Lines)
    } catch { @(('the updater identity''s rights on the sign-in app registration could not be checked ({0}) -- run setup again' -f $_.Exception.Message)) }
}

$version = (Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw).Trim()
# SI's own update feed is RETIRED (2026-10-06: "one solution: invardia"): Pro updates come only from Invardia.
if ($Source -eq 'feed' -or "$SourceUrlSecretName".Trim()) {
    throw 'SecurityInsight''s own update feed is retired -- Pro updates come only from Invardia''s platform. Run this without -Source feed / -SourceUrlSecretName (the default is Invardia); a job that still has the feed link gets it removed.'
}
if (-not $UseManagedIdentity -and (-not "$CertSecretName".Trim() -or -not "$SpnClientId".Trim())) { throw 'Sign-in by certificate needs -CertSecretName and -SpnClientId (or pass -UseManagedIdentity).' }
# ONE UPDATE CLIENT FOR BOTH EDITIONS (framework PRO-COMMUNITY-SAME, 2026-11-11): every copy carries the same client
# (container/updater/_shared/SI-UpdaterInvardia.ps1). -Source names the install's edition (invardia = Pro,
# community = the Community edition) -- DATA-SI3-030: recorded in the database (step 3b), never on the job; the client then asks Invardia's install route when the install has a
# licence, else -- a Community install -- Invardia's anonymous Community route. Nothing else differs; rings 0-3 for both.
# An image is made from this folder only for a caller that checked the package (SI-StartedBy.ps1). By hand: the image is kept, the rest is repaired
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-StartedBy.ps1'))
$mayBuild = (Test-SIStartedBy -By launcher) -or (Test-SIStartedBy -By updater)
if (-not (Test-Path -LiteralPath (Join-Path $solRoot 'container/updater/_shared/SI-UpdaterInvardia.ps1'))) { throw 'this copy carries no update client -- use a newer release.' }
if ($UpdateRing -gt 3) { throw "-UpdateRing $UpdateRing is not an update ring (0-3)." }
# -Image is kept apart: PowerShell names are case-blind, and $image below is the image this setup builds
$explicitImage = [string]$Image
# #1755: the identity BY ROLE when no name is given -- resolved after the sign-in (read only); the plan says so
. ([IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallNames.ps1'))
$identityByRole = -not "$IdentityName".Trim()
if ($identityByRole) { $IdentityName = '(the updater identity this install has, else id-si-updater)' }
# the nightly schedule: 18:30 in the local time of the install's Azure region (SI-NightlySchedule.ps1, pure)
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-NightlySchedule.ps1'))
$ownSchedule = [bool]"$Schedule".Trim()
$nightly = $null; $nightlyTags = @()
if (-not $ownSchedule -and "$Region".Trim()) { $nightly = Get-SINightlyNewInstallSchedule -Region $Region; $Schedule = $nightly.UpdaterCron; $nightlyTags = @($nightly.UpdaterTagArgs) }
Step 'Plan'
if ($ownSchedule) { Info ("job {0} in {1} (environment {2}), schedule '{3}' UTC (-Schedule: a timer of your own)" -f $JobName, $ResourceGroupName, $EnvName, $Schedule) }
elseif ($nightly) { Info ("job {0} in {1} (environment {2}), daily at {3} -- '{4}' UTC" -f $JobName, $ResourceGroupName, $EnvName, (Get-SINightlyScheduleText -Zone $nightly.Zone -Known $nightly.Known -At $nightly.UpdaterAt), $Schedule) }
else { Info ("job {0} in {1} (environment {2}), daily at 23:00 in the local time of the install's Azure region (read from the environment when applied)" -f $JobName, $ResourceGroupName, $EnvName) }
Info ("image: {0} -- pulled with identity {1}" -f $(if ("$Image".Trim()) { "$Image (-Image)" } elseif (-not $mayBuild) { 'the job keeps the image it runs (started by hand, this script makes no image)' } else { ('a NEW job gets {0}.azurecr.io/si-updater:v{1}-<build>; an EXISTING job keeps the image it runs unless that is an older release (never moved back to this version)' -f $AcrName, $version) }), $IdentityName)
if ($UseManagedIdentity) { Info ("sign-in: the job's managed identity {0} -- no certificate" -f $IdentityName) }
else { Info ("secret by Key Vault reference: {0}/{1} (SPN certificate)" -f $KeyVaultName, $CertSecretName) }
Info ("update source: Invardia -- the same update client for both editions; the install key (SI-Invardia-InstallKey, claimed automatically when missing) and the update state are read from {0} at run time{1}" -f $KeyVaultName, $(if ($Source -eq 'community') { '; without a licence it reads Invardia''s anonymous Community route for its ring (the release zip checked by the signed size and SHA-256)' } else { '' }))
if ($Block) { Info "customer blocks: $Block (the setting SI_Updater_Block, written in the install's database)" }
if ($UpdateRing -ge 0) { Info ("update ring {0} (recorded in the install's database): every run asks Invardia for what SecurityInsight released to ring {0}; the signed manifest must name ring {0} (UPDATE-1.7)" -f $UpdateRing) }
else { Info 'no -UpdateRing: the updater uses the ring recorded for the install (cfg.InstallState ''Ring'', or Update ring on the Settings page); with none recorded it asks Invardia for NOTHING (UPDATE-1.7: SecurityInsight decides the ring)' }
if ($ProSqlServer -and $ProSqlDatabase) { Info ("Pro database: {0}/{1} -- every update applies the release's schema and grants there first; the updater's identity needs db_datareader, db_datawriter, db_ddladmin and db_securityadmin ({2})" -f $ProSqlServer, $ProSqlDatabase, $(if ($GrantSql) { 'given by -GrantSql' } else { 'pass -GrantSql, or run setup\Grant-SIUpdaterDatabase.ps1 -Apply once' })) }
if (-not $Apply) {
    Info 'Nothing changed. Re-run with -Apply to create or update the job.'
    if (-not $GrantSpnRoles -and $UseManagedIdentity) { Info ("The identity {0} needs Contributor on registry {1} and resource group {2}, and Key Vault Secrets Officer and Key Vault Crypto Officer on {3} (or pass -GrantSpnRoles)." -f $IdentityName, $AcrName, $ResourceGroupName, $KeyVaultName) }
    elseif (-not $GrantSpnRoles) { Info ("The SPN {0} needs Contributor on registry {1} and on resource group {2} (or pass -GrantSpnRoles)." -f $SpnClientId, $AcrName, $ResourceGroupName) }
    exit 0
}

. Initialize-SIUpdaterJobRest
# never beside the automatic update (3.1.132): the same guard as every setup script a person starts; the finally takes the mark away
. ([IO.Path]::Combine($solRoot, 'container', 'updater', '_shared', 'SI-UpdateChannel.ps1'))
$siMark = Enter-SISetupGuard -SubscriptionId $sub -ResourceGroup $ResourceGroupName -UpdaterJob $JobName
if ($identityByRole) {
    # IDENTITY-MOVE-1 point 8: the identity the updater job SIGNS IN AS (by client id) wins over "exists in the resource
    # group" -- between an identity move's switch and its clean-up both exist. Read only.
    $updJobNow = $null; try { $updJobNow = Get-SIContainerAppJob -ResourceGroupName $ResourceGroupName -Name $JobName -SubscriptionId $sub } catch { $updJobNow = $null }
    $pick = Resolve-SIInstallRoleIdentity -Role updaterIdentity -Record ([pscustomobject]@{}) -Resources @($updJobNow) `
                -ClientIdOf { param($rid) $i = Get-SIUserAssignedIdentity -ResourceGroupName $ResourceGroupName -Name (([string]$rid -split '/')[-1]) -SubscriptionId $sub -ErrorAction SilentlyContinue; if ($i) { $i.ClientId } } `
                -Exists { param($n) [bool](Get-SIUserAssignedIdentity -ResourceGroupName $ResourceGroupName -Name $n -SubscriptionId $sub -ErrorAction SilentlyContinue) }
    $IdentityName = $pick.Name
    Info ("the updater identity: {0} ({1})" -f $IdentityName, $(switch ($pick.Source) { 'attached' { 'the one the updater job signs in as' } 'existing' { 'the one this install has' } default { 'a new install: the standard name' } }))
}
if (-not $ownSchedule -and -not $nightly) {
    # the install's Azure region: the Container Apps environment's location, else the resource group's
    $loc = ''
    try { $e0 = Get-SIManagedEnvironment -ResourceGroupName $ResourceGroupName -Name $EnvName -SubscriptionId $sub; if ($e0 -and $e0.PSObject.Properties['location']) { $loc = [string]$e0.location } } catch { }
    if (-not $loc.Trim()) { try { $g0 = Get-SIResourceGroupArm -Name $ResourceGroupName -SubscriptionId $sub; if ($g0 -and $g0.PSObject.Properties['location']) { $loc = [string]$g0.location } } catch { } }
    $nightly = Get-SINightlyNewInstallSchedule -Region $loc; $Schedule = $nightly.UpdaterCron; $nightlyTags = @($nightly.UpdaterTagArgs)
}
if ($nightly) {
    if ($nightly.Line) { Info $nightly.Line }
    Info ("nightly update: daily at {0} -- '{1}' UTC" -f (Get-SINightlyScheduleText -Zone $nightly.Zone -Known $nightly.Known -At $nightly.UpdaterAt), $Schedule)
}
Step '1. The updater image'
$acr = Get-SIContainerRegistry -ResourceGroupName $ResourceGroupName -Name $AcrName -SubscriptionId $sub
if (-not $acr) { throw ("the registry '{0}' was not found in resource group '{1}' (subscription {2})." -f $AcrName, $ResourceGroupName, $sub) }
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterJobPlan.ps1')
# 3.1.122: under the release's own tag (v<version>-<build>), as every update names it -- the queue start's receiver is found by it
$release = Get-SISetupRelease -SolutionRoot $solRoot
$image = '{0}/si-updater:{1}' -f $acr.loginServer, $release.Tag
# an existing job keeps the image it runs (a re-run for the role grants must never downgrade a self-rolled updater); an older one is raised
$existing = Get-SIContainerAppJob -ResourceGroupName $ResourceGroupName -Name $JobName -SubscriptionId $sub
if (-not $existing -and -not $mayBuild) { throw (@(Get-SIStartedByHandText -What part -Part 'updater job') -join [Environment]::NewLine) }
$runsVersion = Get-SIUpdaterImageVersion -Job $existing -DigestTags { param($Digest)
    foreach ($lib in 'SI-UpdateRest.ps1', 'SI-AcrBuild.ps1') { if (-not (Get-Command -Name $(if ($lib -eq 'SI-AcrBuild.ps1') { 'Get-SIAcrDigestTags' } else { 'New-SIUpdateRestSeam' }) -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', $lib)) } }
    @((Get-SIAcrDigestTags -Rest (New-SIUpdateRestSeam) -LoginServer ([string]$acr.loginServer) -Repo 'si-updater' -Digest $Digest).Tags) }
$imgPlan = Resolve-SIUpdaterJobImage -Existing $existing -Default $image -Explicit $explicitImage -LoginServer ([string]$acr.loginServer) -Version $(if ($mayBuild) { $version } else { '' }) -Runs $runsVersion
if ($imgPlan.Build -and -not $mayBuild) { throw $(if ($explicitImage) { 'The image {0} is made by the install command or the updater, and a script that is started by hand makes none. Nothing was changed. Run it again without -Image: the job keeps the image it runs.' -f $explicitImage } else { 'The updater job {0} names no image that can be kept, and a script that is started by hand makes none. Nothing was changed. Ask Invardia support.' -f $JobName }) }
if ($imgPlan.Unread) { Write-Warning $imgPlan.Why } else { Info $imgPlan.Why }
if (-not $imgPlan.Build) { $image = [string]$imgPlan.Image; Info $(if ($mayBuild -or $explicitImage) { 'no build: the job keeps its image' } else { 'no build: the job keeps its image, and the rest is repaired. When the updater is of an older release, it moves itself at the next update' }) } else {
# The SecurityInsight folder is the context: the licence request step (#239) carries its client from engine/ and setup/.
# The registry builds it (ACR Tasks over ARM REST: pack + upload + scheduleRun + poll; the .dockerignore honoured); .NET reads
# long paths, so a deep install path needs no short copy any more. The image name is relative to the registry.
$build = Invoke-SIAcrRestBuild -SubscriptionId $sub -ResourceGroup $ResourceGroupName -RegistryName $AcrName -SourcePath $solRoot `
            -ImageNames @("si-updater:$($release.Tag)") -DockerFilePath 'container/updater/Dockerfile' -OnPoll { param($s) Info ("build: {0}" -f $s) }
if (-not $build.Ok) { throw ("the updater image build did not succeed (run {0}: {1})." -f $build.RunId, $build.Status) }
Info "built $image"
$image = [string]$imgPlan.Image
}

Step '2. Identity for secret references and image pull'
$uami = Get-SIUserAssignedIdentity -ResourceGroupName $ResourceGroupName -Name $IdentityName -SubscriptionId $sub -ErrorAction SilentlyContinue
if (-not $uami) {
    $uami = New-SIUserAssignedIdentity -ResourceGroupName $ResourceGroupName -Name $IdentityName -Location ([string]$acr.location) -SubscriptionId $sub
    Info "created $IdentityName"
}
$kv = Get-SIKeyVaultArm -Name $KeyVaultName -SubscriptionId $sub
if (-not $kv) { throw ("the Key Vault '{0}' was not found in subscription {1} (or is not readable from here)." -f $KeyVaultName, $sub) }
foreach ($ra in @(@('Key Vault Secrets User', [string]$kv.id), @('AcrPull', [string]$acr.id))) {
    $state = Grant-SIUpdaterJobRole -ObjectId ([string]$uami.PrincipalId) -Role $ra[0] -Scope $ra[1]
    Info ("{0}: {1} ({2})" -f $IdentityName, $ra[0], $state)
}
if ($UseManagedIdentity) { $SpnClientId = [string]$uami.ClientId }
if ($GrantSpnRoles -and $UseManagedIdentity) {
    $rgId = [string](Get-SIResourceGroupArm -Name $ResourceGroupName -SubscriptionId $sub).id
    # Key Vault Crypto Officer: the secret hand-over key (created, read, decrypt inside the vault -- the web app writes no secret)
    foreach ($ra in @(@('Contributor', [string]$acr.id), @('Contributor', $rgId), @('Key Vault Secrets Officer', [string]$kv.id), @('Key Vault Crypto Officer', [string]$kv.id))) {
        $null = Grant-SIUpdaterJobRole -ObjectId ([string]$uami.PrincipalId) -Role $ra[0] -Scope $ra[1]
    }
    Info ("{0}: {1}" -f $IdentityName, (Invoke-SIUpdaterRbacRight -ObjectId ([string]$uami.PrincipalId) -RgId $rgId))
    if ($ProSqlServer -and $ProSqlDatabase) { Info ("{0}: {1}" -f $IdentityName, (Invoke-SIUpdaterSqlSizeRight -ObjectId ([string]$uami.PrincipalId))) }
    if (-not $script:SIUpdaterGrantsFailed.Count) { Info "$IdentityName`: Contributor on the registry and the resource group, Key Vault Secrets Officer and Key Vault Crypto Officer on $KeyVaultName" }
    else { Info ("{0}: NOT every right could be given -- missing: {1}" -f $IdentityName, ($script:SIUpdaterGrantsFailed.ToArray() -join '; ')) }
    # Owner 2026-10-17: the updater reads the tenant's size (users, groups, devices, service principals) to size the jobs.
    # Its identity gets READ access to the directory here -- one read-only Microsoft Graph permission, Directory.Read.All,
    # through the same grant step as the jobs' identity (Grant-SIIdentity -Only: nothing outside its plan, read back, only
    # what is missing). Without it the update sizes the jobs for a large tenant, so this never stops the setup.
    $dirRead = Invoke-SIUpdaterDirectoryRead -PrincipalId ([string]$uami.PrincipalId) -SubscriptionId $sub
    Info ("{0}: {1}" -f $IdentityName, $dirRead)
    # SI #1268: Application.ReadWrite.OwnedBy + owner of the sign-in app registration, each read back (the updater keeps the
    # sign-in app current on every update; it may change only the apps it owns)
    foreach ($l in @(Invoke-SIUpdaterSigninAppRights -PrincipalId ([string]$uami.PrincipalId))) { Info ("{0}: {1}" -f $IdentityName, $l) }
} elseif ($GrantSpnRoles) {
    $rgId = [string](Get-SIResourceGroupArm -Name $ResourceGroupName -SubscriptionId $sub).id
    # the SPN is named by its app (client) id: its service principal's object id is what a role assignment names
    $spnOid = Resolve-SIPrincipalObjectId -Id $SpnClientId
    foreach ($scope in @([string]$acr.id, $rgId)) { $null = Grant-SIUpdaterJobRole -ObjectId $spnOid -Role 'Contributor' -Scope $scope }
    # #239: the licence request step keeps its pull token and state in the vault and installs SI-License there.
    $null = Grant-SIUpdaterJobRole -ObjectId $spnOid -Role 'Key Vault Secrets Officer' -Scope ([string]$kv.id)
    # the secret hand-over key: created, read and used (decrypt) inside the vault by the updater
    $null = Grant-SIUpdaterJobRole -ObjectId $spnOid -Role 'Key Vault Crypto Officer' -Scope ([string]$kv.id)
    if ($ProSqlServer -and $ProSqlDatabase) { Info ("SPN {0}: {1}" -f $SpnClientId, (Invoke-SIUpdaterSqlSizeRight -ObjectId $spnOid)) }
    if (-not $script:SIUpdaterGrantsFailed.Count) { Info "SPN $SpnClientId`: Contributor on the registry and the resource group; Key Vault Secrets Officer (licence requests) and Key Vault Crypto Officer (the secret hand-over key) on $KeyVaultName" }
    else { Info ('SPN {0}: NOT every right could be given -- missing: {1}' -f $SpnClientId, ($script:SIUpdaterGrantsFailed.ToArray() -join '; ')) }
}

# Without -GrantSpnRoles nothing more is given -- but the person reads which of these rights is missing and where: without them the
# job is there, and its first update at night fails. Said here and as the last words of this run.
$rightsToGive = @()
if (-not $GrantSpnRoles) {
    $whoOid = if ($UseManagedIdentity) { [string]$uami.PrincipalId } else { try { Resolve-SIPrincipalObjectId -Id $SpnClientId } catch { '' } }
    $rgScope = '/subscriptions/{0}/resourceGroups/{1}' -f $sub, $ResourceGroupName
    $rightsToGive = @(foreach ($ra in @(@('Contributor', [string]$acr.id), @('Contributor', $rgScope), @('Key Vault Secrets Officer', [string]$kv.id), @('Key Vault Crypto Officer', [string]$kv.id))) {
        $why = 'missing'
        try { if (-not $whoOid) { throw 'who it is could not be read' }; if (Test-SIRoleAssignmentPresent -ObjectId $whoOid -Scope $ra[1] -RoleDefinitionName $ra[0]) { continue } } catch { $why = 'could not be checked' }
        '{0} on {1} ({2})' -f $ra[0], ($ra[1] -split '/')[-1], $why
    })
}
$rightsSay = if ($rightsToGive.Count) { 'NOT READY: the updater ({0}) needs these rights, and until it has them no update can be installed: {1}. Run this again with -GrantSpnRoles, or let someone who may assign roles in resource group {2} give them.' -f $(if ($UseManagedIdentity) { $IdentityName } else { 'SPN ' + $SpnClientId }), ($rightsToGive -join '; '), $ResourceGroupName } else { '' }
if ($rightsSay) { Write-Warning $rightsSay }

Step '3. Create or update the job'
$secretArgs = @()
if (-not $UseManagedIdentity) { $secretArgs += ("cert-pfx=keyvaultref:{0}secrets/{1},identityref:{2}" -f $kv.properties.vaultUri, $CertSecretName, $uami.id) }
$envArgs = @(
    "SI_UPDATER_TENANT_ID=$TenantId", "SI_UPDATER_CLIENT_ID=$SpnClientId", "SI_UPDATER_SUBSCRIPTION_ID=$sub",
    "SI_UPDATER_RESOURCE_GROUP=$ResourceGroupName", "SI_UPDATER_ACR=$AcrName", "SI_UPDATER_KEY_VAULT=$KeyVaultName"
)
# DATA-SI3-B011 / 030 (framework DATA-IN-SQL-1): the ring, the edition and the blocks are NOT job settings -- step 3b records them in
# the install's database; the job carries only its sign-in, its pointer and its topology
if ($UseManagedIdentity) { $envArgs += 'SI_UPDATER_AUTH=ManagedIdentity' } else { $envArgs += 'SI_UPDATER_CERT_PFX_B64=secretref:cert-pfx' }
if ($ProSqlServer -and $ProSqlDatabase) { $envArgs += @("SI_UPDATER_PRO_SQL_SERVER=$ProSqlServer", "SI_UPDATER_PRO_SQL_DATABASE=$ProSqlDatabase") }
# CR5 step 1 (framework section 12.11c item 6, #655): the names of the install's own web app, MCP server and this job, on the job --
# the updater records them in the install record (cfg.InstallState 'InstallNames') and every lookup reads them from there,
# never a literal. Today's names by default: an existing install records exactly what it runs with.
$envArgs += @("SI_UPDATER_WEB_APP=$WebAppName", "SI_UPDATER_MCP_APP=$McpAppName", "SI_UPDATER_JOB_NAME=$JobName")
if (-not $existing) {
    # the job definition as `az containerapp job create` arguments, translated to the ARM resource and PUT whole
    # (New-SIContainerAppJobFromArgs -> ConvertFrom-SIJobCreateArgs: an unknown flag is refused, never dropped)
    $cae = Get-SIManagedEnvironment -ResourceGroupName $ResourceGroupName -Name $EnvName -SubscriptionId $sub
    if (-not $cae) { throw ("the Container Apps environment '{0}' was not found in resource group '{1}'." -f $EnvName, $ResourceGroupName) }
    $createArgs = @('containerapp', 'job', 'create', '--name', $JobName, '--resource-group', $ResourceGroupName,
        '--environment', [string]$cae.id, '--trigger-type', 'Schedule', '--cron-expression', $Schedule, '--replica-timeout', '604800',
        '--replica-retry-limit', '0', '--parallelism', '1', '--replica-completion-count', '1',
        '--image', $image, '--registry-server', $acr.loginServer, '--registry-identity', [string]$uami.Id, '--mi-user-assigned', [string]$uami.Id,
    # the updater's size: 4 CPU / 8 GiB (owner 2026-10-10 -- the registry build ran out of memory on 0.5 CPU / 1 GiB)
        '--cpu', '4.0', '--memory', '8Gi') + $(if ($nightlyTags.Count) { @('--tags') + $nightlyTags } else { @() }) + $(if ($secretArgs.Count) { @('--secrets') + $secretArgs } else { @() }) + @('--env-vars') + $envArgs
    $null = New-SIContainerAppJobFromArgs -CreateArgs $createArgs -Location ([string]$cae.location) -EnvironmentId ([string]$cae.id) -SubscriptionId $sub
    Info "created $JobName"
} else {
    # UPDATE-1.6: the updater runs on its OWN daily schedule. An earlier switch to the pipeline could turn it to manual (it
    # was a pipeline step then) -- it gets its timer back here: a PATCH of only the trigger + tags (the remembered-timer tag
    # removed), never the secrets, BEFORE the update below (which sets a cron only on a Schedule job).
    if ($existing.PSObject.Properties['properties'] -and $existing.properties.configuration -and [string]$existing.properties.configuration.triggerType -eq 'Manual') {
        . (Join-Path $solRoot 'engine/_shared/SI-JobFlow.ps1')
        $body = ConvertTo-SIArmJobTrigger -Job $existing -Action 'to-schedule' -Cron $Schedule
        $null = Invoke-SIArm -Method PATCH -Path ([string]$existing.id) -ApiVersion '2025-07-01' -Body $body
        Info ("{0} had no timer ({1}) -- it runs on its own daily schedule again: '{2}' UTC" -f $JobName, [string]$existing.properties.configuration.triggerType, $Schedule)
    }
    # #171: an updater installed before 3.0.0 carried a GitHub token; #240 / feed retired 2026-10-06: a job that still carries
    # the feed link. Their env vars and secrets go -- in the SAME whole-job write as the update (READ-MODIFY-WRITE: the job is
    # read, its secret values read back, the changes applied, ONE PUT), so no secret is ever left referenced. Absent = nothing.
    # (DATA-SI3-B011: SI_UPDATER_SOURCE goes too -- the source is the setting SI_Updater_Source; the old value would keep the job idle)
    $legacyEnv = @('SI_UPDATER_GITHUB_TOKEN', 'SI_UPDATER_REPO', 'SI_UPDATER_SOURCE_REF', 'SI_UPDATER_SOURCE_URL', 'SI_UPDATER_SOURCE')
    $haveEnv = @()
    $containers = @($existing.properties.template.containers | Where-Object { $_ })
    if ($containers.Count) { $haveEnv = @($containers[0].env | Where-Object { $_ } | ForEach-Object { [string]$_.name }) }
    $dropEnv = @($legacyEnv | Where-Object { $haveEnv -contains $_ })
    $haveSecrets = @($existing.properties.configuration.secrets | Where-Object { $_ } | ForEach-Object { [string]$_.name })
    $dropSecrets = @(@('gh-token', 'src-url') | Where-Object { $haveSecrets -contains $_ })
    # its size: kept when at least 4 CPU / 8 GiB, else raised to that -- never lowered
    $size = Resolve-SIUpdaterJobSize -Existing $existing
    Info ("{0}: {1}" -f $JobName, $size.Why)
    $sizeArgs = @{}; if ($size.Change) { $sizeArgs.Cpu = $size.Cpu; $sizeArgs.Memory = $size.Memory }
    # the zone the timer is set for, recorded on the job (the update's one-time step then has nothing to move)
    if ($nightlyTags.Count) { $sizeArgs.Tags = $nightlyTags }
    if ($imgPlan.Source -eq 'raised') {
        # what the job says about its image is said of the new one (the shared image update and the next night's retry read these); the
        # digest of the image it ran before goes
        $raisedTags = @("si-updater-image=$($release.Tag)", 'invardia-image=updater', "invardia-code-version=$version")
        if ($existing.PSObject.Properties['tags'] -and $existing.tags -and $existing.tags.PSObject.Properties['si-updater-pending'] -and "$($existing.tags.'si-updater-pending')".Trim()) { $raisedTags += "si-updater-pending=$($release.Tag)" }
        $sizeArgs.Tags = @($nightlyTags) + $raisedTags
        if ($haveEnv -contains 'IU_IMAGE_DIGEST') { $dropEnv += 'IU_IMAGE_DIGEST' }
    }
    $null = Update-SIContainerAppJob -ResourceGroupName $ResourceGroupName -Name $JobName -SubscriptionId $sub @sizeArgs `
                -Cron $Schedule -Image $image -SetEnv $envArgs -RemoveEnv $dropEnv -SetSecrets $secretArgs -RemoveSecrets $dropSecrets `
                -AddIdentity ([string]$uami.Id) -RegistryServer ([string]$acr.loginServer) -RegistryIdentity ([string]$uami.Id)
    # (3.1.115: the job always HOLDS the identity it is told to sign in as -- else every token call answers 400 -- and pulls its image as it)
    if ($dropEnv.Count) { Info ("removed the legacy repository settings: {0}" -f ($dropEnv -join ', ')) }
    if ($dropSecrets -contains 'gh-token') { Info 'removed the legacy GitHub token secret (gh-token) from the job' }
    if ($dropSecrets -contains 'src-url') { Info 'removed the update feed link (src-url) from the job -- it now takes releases from Invardia' }
    Info "updated $JobName"
}
# #1344 (owner IMAGE-30MIN-1, framework SEC-LANE-1 G5): THE IMAGE CHECK next to the updater -- caj-si-image-check, every 15 minutes
# ('*/15 * * * *' UTC): it asks Invardia for a newer IMAGE-ONLY (security) release of the ring and installs only that, at once
# (a code release stays on the nightly update). Made from the updater job just written: the same image, identity, registry
# and Key Vault references -- no new right (setup\_shared\SI-ImageCheckJob.ps1), read back. Every update keeps it present.
Step '3b. The image check (every 15 minutes)'
. (Join-Path $PSScriptRoot '_shared/SI-ImageCheckJob.ps1')
$icArm = { param([string]$Method, [string]$Path, $Body) Invoke-SIArm -Method $Method -Path $Path -ApiVersion (Get-SIImageCheckJobNames).AppApi -Body $Body -AllowNotFound:($Method -eq 'GET') }
$ic = Invoke-SIImageCheckJobEnsure -Arm $icArm -SubscriptionId $sub -ResourceGroup $ResourceGroupName -UpdaterJob $JobName
if ($ic.Ok -and $ic.Reason -notmatch 'WARNING:') { Info $ic.Reason } else { Write-Warning $ic.Reason }
# d9d532f5 (framework RIGHTS-1 7b): THE QUEUE START -- caj-si-updater-wake (the updater's own image and command, started by
# the queues si-wake-updater / si-wake-image-check / si-wake-dbinit as the updater identity), the engine's ONE right on them
# (Sender), the receiver's Processor + Reader, and the read of the engine's account-wide queue roles, which are given with a condition that keeps them off every wake
# queue or si-support-query (setup\_shared\SI-UpdaterWakeSetup.ps1), read back. Every update keeps it so. Needs caj-si-flow
# (made by Bootstrap): a first install without it gets it from its first update.
Step '3b. The ring, the edition and the blocks in the install''s database'
# DATA-SI3-B011 / 030: what an earlier release put on the job is recorded where the updater reads it -- never on the job
if ($ProSqlServer -and $ProSqlDatabase -and ($UpdateRing -ge 0 -or "$Block".Trim() -or $PSBoundParameters.ContainsKey('Source'))) {
    try {
        . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupInstallTarget.ps1'))
        . ([IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallEdition.ps1'))
        . ([IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallRing.ps1'))
        $ijStore = New-SISetupSqlStore -Server $ProSqlServer -Database $ProSqlDatabase
        $ijBy = 'setup: Install-SIUpdaterJob'
        if ($UpdateRing -ge 0) { $rr = Invoke-SIRecordInstallRing -Store $ijStore -Ring $UpdateRing -RingSource parameter -ResourceGroupName $ResourceGroupName -SetBy $ijBy; Info ("update ring: {0}" -f $rr.Reason) }
        # the edition only when none is recorded yet (the guided install and Upgrade-SIToPro record it themselves; one way only).
        # S5 (review 3.1.112, DATA-SI3-030): only when the person NAMED the source (-Source; its default never decides), and pro
        # ONLY with a valid Pro licence naming this tenant (Test-SIProLicenceSummary) -- a Community install run without -Source,
        # or with -Source invardia and no licence, is never recorded Pro (the record never goes back)
        if ($PSBoundParameters.ContainsKey('Source') -and -not [string](Get-SIRecordedEdition -Store $ijStore).Edition) {
            $ed = Get-SIEditionToRecordForUpdater -SourceGiven $true -Source $Source -LicenceSummary (Read-SIInstallLicenceSummary -Store $ijStore)
            if ($ed) {
                $er = Set-SIRecordedEdition -Store $ijStore -Edition $ed -SetBy $ijBy -Reason $(if ($ed -eq 'pro') { 'the updater job was installed for Pro, with a valid Pro licence for this tenant' } else { 'the updater job was installed for this edition' }) -Evidence @{ source = 'Install-SIUpdaterJob -Source'; value = "$Source"; licence = $(if ($ed -eq 'pro') { 'valid, this tenant' } else { 'not needed' }) }
                Info ("edition: {0} ({1})" -f $ed, $er.Outcome)
            } else { Info 'edition: not recorded -- Pro is recorded only with a valid SecurityInsight Pro licence for this tenant (the updater records it on its next run once one is installed)' }
        }
        # the update source, when the person installing named it (-Source): the setting SI_Updater_Source (DATA-SI3-B011)
        if ($PSBoundParameters.ContainsKey('Source')) {
            . ([IO.Path]::Combine($solRoot, 'engine', 'pro-settings', 'SI-ProSettingWrite.ps1'))
            $catS = @(([IO.File]::ReadAllText([IO.Path]::Combine($solRoot, 'config', 'settings.catalog.locked.json')) | ConvertFrom-Json).settings)
            try { Set-SIProSetting -Store $ijStore -Catalog $catS -Name 'SI_Updater_Source' -Scope 'solution' -Action Set -Value "$Source" -ChangedBy $ijBy -Reason 'Install-SIUpdaterJob -Source'; Info "update source recorded: $Source (SI_Updater_Source)" }
            catch { Write-Warning ("the update source was not recorded ({0}) -- set SI_Updater_Source on the Settings page" -f $_.Exception.Message) }
        }
        if ("$Block".Trim()) {
            . ([IO.Path]::Combine($solRoot, 'engine', 'pro-settings', 'SI-ProSettingWrite.ps1'))
            $cat = @(([IO.File]::ReadAllText([IO.Path]::Combine($solRoot, 'config', 'settings.catalog.locked.json')) | ConvertFrom-Json).settings)
            try { Set-SIProSetting -Store $ijStore -Catalog $cat -Name 'SI_Updater_Block' -Scope 'solution' -Action Set -Value @("$Block" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -ChangedBy $ijBy -Reason 'Install-SIUpdaterJob -Block'; Info "customer blocks recorded: $Block" }
            catch { Write-Warning ("the blocks were not recorded ({0}) -- set SI_Updater_Block on the Settings page (a control switch: a second person approves it)" -f $_.Exception.Message) }
        }
    } catch {
        Write-Warning ("the ring / edition could not be recorded in the install's database ({0}) -- record the ring with setup\Set-SIInstallRing.ps1 -Ring <0-3>; the updater follows what is recorded" -f $_.Exception.Message)
    }
}

Step '3c. The queue start of the updater, the image check and dbinit'
. (Join-Path $PSScriptRoot '_shared/SI-UpdaterWakeSetup.ps1')
$wkArm = { param([string]$Method, [string]$Path, $Body) Invoke-SIArm -Method $Method -Path $Path -ApiVersion '2025-07-01' -Body $Body -AllowNotFound:($Method -eq 'GET') }
# -GrantReceiver: THIS script runs as the installing person (never as the updater), so it gives the receiver's two queue roles
# here; at an existing install Invardia's Support app gives them (task 3d3bea20) -- the updater only reads them back
$wk = Invoke-SIUpdaterWakeConverge -Arm $wkArm -SubscriptionId $sub -ResourceGroup $ResourceGroupName -UpdaterJob $JobName -GrantReceiver
foreach ($l in @($wk.Lines)) { if ($l.Level -eq 'warn') { Write-Warning $l.Text } else { Info $l.Text } }
# #352: the updater applies the release's database schema + grants before it rolls code -- its identity needs the rights
if ($ProSqlServer -and $ProSqlDatabase) {
    Step '4. The updater''s rights on the Pro database'
    $grantDb = Join-Path $solRoot 'setup/Grant-SIUpdaterDatabase.ps1'
    $gArgs = @{ SubscriptionId = $sub; SqlServer = $ProSqlServer; SqlDatabase = $ProSqlDatabase }
    if ($UseManagedIdentity) { $gArgs.ResourceGroupName = $ResourceGroupName; $gArgs.IdentityName = $IdentityName }
    else { $gArgs.ClientId = $SpnClientId; $gArgs.UserName = ('si-updater-' + $SpnClientId) }
    if (-not (Test-Path -LiteralPath $grantDb)) { Info 'this copy has no Pro database step (SecurityInsight Pro only) -- nothing to grant' }
    elseif ($GrantSql) { & $grantDb @gArgs -Apply }
    else {
        Info ("NOT granted yet -- until it is, an update stops before rolling anything. Run once, as the SQL server's Entra admin:")
        Info ("  .\setup\Grant-SIUpdaterDatabase.ps1 {0} -Apply" -f (($gArgs.GetEnumerator() | Sort-Object Name | ForEach-Object { '-{0} {1}' -f $_.Name, $_.Value }) -join ' '))
    }
}
Info ("{0} runs '{1}' UTC{3}; start it now from the Azure portal (Container Apps job {0} in resource group {2} -> Run now)" -f $JobName, $Schedule, $ResourceGroupName, $(if ($nightly) { ' = daily at ' + (Get-SINightlyScheduleText -Zone $nightly.Zone -Known $nightly.Known -At $nightly.UpdaterAt) } else { '' }))
# The job is there, but an updater whose identity lacks a right fails at night: said, with what is missing, and the run
# ends in an error (safe to run again once someone who may assign roles there has made the grants).
if ($script:SIUpdaterRbacSay) { Write-Host $script:SIUpdaterRbacSay -ForegroundColor Yellow }
if ($script:SIUpdaterRbacOpen) { throw ('The updater identity {0} has the right to give roles without its limit. Everything else is done. Remove this role assignment now (resource group {1} > Access control (IAM) > Role assignments): {2}' -f $IdentityName, $ResourceGroupName, $script:SIUpdaterRbacOpen) }
if ($script:SIUpdaterGrantsFailed.Count) {
    $missingRights = @($script:SIUpdaterGrantsFailed.ToArray() | Select-Object -Unique)
    throw ("The updater job {0} is installed, but {1} right(s) could not be given to its identity {2}: {3}. Until they are given the updater cannot update this install. Someone who may assign roles in resource group {4} grants them (Azure portal: the scope > Access control (IAM) > Add role assignment > the role > Managed identity > {2}), or runs this command again." -f $JobName, $missingRights.Count, $IdentityName, ($missingRights -join '; '), $ResourceGroupName)
}
if ($rightsSay) { Write-Host $rightsSay -ForegroundColor Yellow }
exit 0
} finally { if ($siMark) { Exit-SIDeployMark }; Stop-SIScriptRun -Run $siRun }
