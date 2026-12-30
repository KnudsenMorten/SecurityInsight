<#
.SYNOPSIS
    Creates or updates the Entra app registration the SecurityInsight Pro management web app signs in with, and the
    MCP server validates bearer tokens for. PLAN BY DEFAULT; -Apply makes the changes.

.DESCRIPTION
    One app registration serves both hosts:
      * the web app (Microsoft.Identity.Web, ID token only -- no client secret, no certificate, no credential at all);
      * the MCP server (JwtBearer: an access token for this app's API, carrying the Admin or Viewer app role).

    What -Apply does (Microsoft Graph REST, as whoever setup signed in as -- SecurityInsight's own REST sign-in: the guided
    install's, an Invardia support session's tokens, a person in Cloud Shell or the browser, or an app with a certificate;
    no az CLI, no PowerShell module). Least privilege (#223 b): a SERVICE PRINCIPAL
    needs only the APPLICATION permissions Application.ReadWrite.OwnedBy (or .All) + AppRoleAssignment.ReadWrite.All --
    creating the app makes the caller its owner; an EXISTING app must have the caller as an OWNER (with OwnedBy the
    caller sees and changes only apps it owns, so name an existing app by -AppId). Directory.ReadWrite.All is never
    needed. -SuperAdminUser / -AdminUser / -ViewerUser / -WallboardUser take a UPN (looked up: needs User.ReadBasic.All)
    or an object id (no lookup).
      1. the application: single tenant; app roles SuperAdmin + Admin + Viewer (shown as "SecurityInsight Reader") +
         Wallboard -- the roles of PIM Manager: Reader / (Delegated, assigned in the web app) / Admin / SuperAdmin.
         SuperAdmin/Admin/Viewer for users, groups AND applications, so an MCP client running as a service principal can
         be granted one; Wallboard for users only -- the kiosk account of a big screen, which sees the wall board page and
         nothing else; Department for users only (-DepartmentUser) -- sign-in for an external advisor invited as a B2B
         guest, or a department owner with no other role: it grants nothing itself, the web app shows only the
         departments that list the person. The Viewer role keeps its value and id, so every existing assignment keeps
         working as Reader.
         Security-group ids in the sign-in token (groupMembershipClaims), so the web app's Access page can map groups.
         Identifier URI api://<appId>; v2 access tokens;
         the delegated scope `mcp.access` MCP clients ask for (framework SECURE-WEB-1; `Estate.Read` kept as it is), the app role and the Access page still decide access;
         web platform with ID-token issuance; the redirect + logout URLs when -Fqdn is given;
      2. its service principal, with "assignment required" = No (#765, owner 2026-10-19 "SI decides"): any person of
         the directory may sign in, and the web app shows them nothing until a SuperAdmin gives them a role on its Access
         page (an app role assigned here is carried over into that page once, then the page decides);
      3. the SuperAdmin / Admin / Viewer / Wallboard role for every -SuperAdminUser / -AdminUser / -ViewerUser /
         -WallboardUser (an app role assignment only -- nobody signs in). Setup passes the person who runs it as
         -SuperAdminUser: the first SuperAdmin of the web app is whoever holds this app role; a SuperAdmin then assigns
         every other role and scope in the web app (Configuration > Access (roles + scopes)).
    It never adds a password or key credential. Re-running is safe: everything is looked up first and patched.

    Run it twice around the Container App deploy: once without -Fqdn (to get the client id the app needs), and once
    with -Fqdn (the redirect URI only exists after the Container App does).

.EXAMPLE
    .\New-SIManagementAppRegistration.ps1 -TenantId <tenant> -AdminUser admin@contoso.com
    # -> 'SecurityInsight Management' -- the same name in every environment (no ring, no environment in it).
    # An app created earlier under another name is found by -AppId (or -DisplayName '<its name>').
    .\New-SIManagementAppRegistration.ps1 -TenantId <tenant> -Fqdn ca-si-management.internal.<env-domain> -Apply
.EXAMPLE
    .\New-SIManagementAppRegistration.ps1 -TenantId <tenant> -AppId <the web app's client id> -Apply
    # an existing install: puts the registration back in the new-install state (e.g. "assignment required" switched off)

.LINK
    https://invardia.com/docs/si/scripts/New-SIManagementAppRegistration/
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F-]{36}$')][string]$TenantId,
    # ONE product-level name, identical in every environment (operator 2026-10-04: no release ring in names -- the name is
    # what a user sees on the consent screen). Several installs in one tenant share the name, so name an existing app by
    # -AppId (the deploy records it as SI_Management_AppId); a name that matches two apps is refused. -DisplayName wins.
    [string]$DisplayName = '',
    # kept for callers of earlier releases; it is no longer part of the name
    [ValidateSet('r0', 'r1', 'r2', 'prod')][string]$Ring = 'prod',
    # an EXISTING app by its appId (client id) instead of by display name -- use it when the caller holds only
    # Application.ReadWrite.OwnedBy, which lists only the apps the caller owns
    [ValidatePattern('^$|^[0-9a-fA-F-]{36}$')][string]$AppId = '',
    # the web app's host name (no scheme); adds https://<fqdn>/signin-oidc + the logout URL
    [string]$Fqdn = '',
    # the web app's top role (roles + scopes, licence, updates, template releases): setup passes the person who runs it
    [string[]]$SuperAdminUser = @(),
    [string[]]$AdminUser = @(),
    [string[]]$ViewerUser = @(),
    # the kiosk account(s) of a big screen: the Wallboard role sees only /Wallboard
    [string[]]$WallboardUser = @(),
    # #258: a person of a department who signs in with Entra and holds no other role -- an external advisor invited as a
    # B2B guest, or an owner. The role only lets them sign in; the web app scopes them to the departments that list them.
    [string[]]$DepartmentUser = @(),
    # #443 (a): the web app's user-assigned managed identity (its OBJECT / principal id). Given: the app trusts that
    # identity through a FEDERATED credential (no secret, no certificate), so the web app can redeem a sign-in for the
    # admin's delegated Exchange token -- the "Set up mail" click flow. Several installs in one tenant share the app:
    # each adds its own credential (named after its identity); nothing another install added is touched.
    [ValidatePattern('^$|^[0-9a-fA-F-]{36}$')][string]$WebIdentityPrincipalId = '',
    # SI #1268: the updater identity (its OBJECT / principal id). Given: it is made an OWNER of this app registration and given
    # Microsoft Graph Application.ReadWrite.OwnedBy, each read back (setup\_shared\SI-UpdaterSigninRights.ps1) -- the update
    # keeps the app current and may change only the apps it owns. setup\Install-SIUpdaterJob.ps1 does the same once the
    # updater identity exists (a new install makes the web app first).
    [ValidatePattern('^$|^[0-9a-fA-F-]{36}$')][string]$UpdaterPrincipalId = '',
    [switch]$Apply
)

#Requires -Version 7.0   # after the help and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf changes nothing
. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'setup', '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'New-SIManagementAppRegistration'
if ($WhatIfPreference) { $Apply = $false }   # -WhatIf = the plan: nothing is changed
try {
$ErrorActionPreference = 'Stop'

# the refused tenants: an internal list (internal\SI-RefusedTenants.ps1 -- publish strips it, so the public copy names none)
$refusedList = [IO.Path]::Combine($PSScriptRoot, 'internal', 'SI-RefusedTenants.ps1')
$refused = @(if (Test-Path -LiteralPath $refusedList) { & $refusedList })
if ($refused -contains $TenantId.ToLowerInvariant()) { throw "Tenant $TenantId is refused for SecurityInsight deployments." }

if (-not "$DisplayName".Trim()) { $DisplayName = 'SecurityInsight Management' }

$graph = 'https://graph.microsoft.com/v1.0'
. (Join-Path $PSScriptRoot 'SI-ManagementSignInCredential.ps1')
# #521: the Graph token comes from SecurityInsight's own REST sign-in (SI-ManagementArm.ps1) -- no az CLI, no module
. (Join-Path $PSScriptRoot 'SI-ManagementArm.ps1')
# #852: the web app's own API for the sign-in front 1.4.0 (the scope user_impersonation + its organisation-wide consent)
. (Join-Path $PSScriptRoot 'SI-SigninFrontApi.ps1')
# framework SECURE-WEB-1 (3): the MCP server's own delegated scope mcp.access (the same definition the update converges)
. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'setup', '_shared', 'SI-McpScope.ps1'))
$mode =if ($Apply) { 'APPLY' } else { 'PLAN (nothing is changed; add -Apply)' }

# Stable ids, so a re-run patches the same roles and scope instead of minting new ones.
$roleAdminId = '5f1e6c62-6a3b-4c38-9d8f-2a1d0c9e7a01'
$roleViewerId = '5f1e6c62-6a3b-4c38-9d8f-2a1d0c9e7a02'
$scopeId = '5f1e6c62-6a3b-4c38-9d8f-2a1d0c9e7a03'
$roleWallboardId = '5f1e6c62-6a3b-4c38-9d8f-2a1d0c9e7a04'
$roleSuperAdminId = '5f1e6c62-6a3b-4c38-9d8f-2a1d0c9e7a05'
$roleDepartmentId = '5f1e6c62-6a3b-4c38-9d8f-2a1d0c9e7a06'

$ownerHint = 'this identity needs Application.ReadWrite.OwnedBy (or .All) and must be an OWNER of the existing app (Entra admin center -> App registrations -> the app -> Owners)'
$assignHint = 'giving somebody a role in this app needs the Microsoft Graph permission AppRoleAssignment.ReadWrite.All, or a person with the Entra role Application Administrator or Cloud Application Administrator'
$userHint = 'looking up a user by UPN needs User.ReadBasic.All -- or pass the user''s OBJECT ID to -AdminUser / -ViewerUser / -WallboardUser (no lookup)'

function Write-Step([string]$Text) { Write-Host ''; Write-Host ('== ' + $Text) -ForegroundColor Cyan }

function Get-GraphRetryAfter {
    <# How long Microsoft asks to wait before the next try, in seconds (0 = it did not say). #>
    param($Response)
    $h = if ($Response) { $Response.Headers } else { $null }
    if ($null -eq $h) { return 0 }
    try { if ($h.RetryAfter -and $h.RetryAfter.Delta) { return [int]$h.RetryAfter.Delta.TotalSeconds } } catch { }
    $n = 0; try { $null = [int]::TryParse("$(@($h['Retry-After'])[0])", [ref]$n) } catch { $n = 0 }
    $n
}

function Test-SameAsAsked {
    <# PURE. Does what is there now (-Now) already hold everything that would be written (-Want)? A property that was not read, a
       list with something more or less: no. A list of objects is compared by their id. #>
    param($Now, $Want)
    if ($null -eq $Want) { return ($null -eq $Now) }
    if ($null -eq $Now) { return ($Want -is [array] -and -not $Want.Count) }
    if ($Want -is [array]) {
        $n = @($Now)
        if ($n.Count -ne $Want.Count) { return $false }
        foreach ($w in $Want) {
            if ($w -is [string] -or $w -is [ValueType]) { if ($n -cnotcontains $w) { return $false } }
            else { $o = @($n | Where-Object { [string]$_.id -eq [string]$w.id })[0]; if (-not $o -or -not (Test-SameAsAsked -Now $o -Want $w)) { return $false } }
        }
        return $true
    }
    if ($Want -is [System.Collections.IDictionary]) { foreach ($k in @($Want.Keys)) { if (-not $Now.PSObject.Properties[$k] -or -not (Test-SameAsAsked -Now $Now.$k -Want $Want[$k])) { return $false } }; return $true }
    if ($Want -is [psobject] -and $Want -isnot [string] -and $Want -isnot [ValueType]) { foreach ($p in $Want.PSObject.Properties) { if (-not $Now.PSObject.Properties[$p.Name] -or -not (Test-SameAsAsked -Now $Now.($p.Name) -Want $p.Value)) { return $false } }; return $true }
    "$Now" -ceq "$Want"
}

function Invoke-Graph {
    <# One Graph call (Invoke-RestMethod) with a token of setup's own sign-in (Get-GraphToken). Writes run only with -Apply;
       -Read runs in plan mode too. #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Url, $Body = $null, [switch]$Read,
          # a READ of something THIS RUN created a moment ago: "not found" is "not there yet" and is tried again, as for a write
          [switch]$JustCreated)
    Write-Host ('  {0} {1}' -f $Method.ToUpperInvariant(), $Url.Replace($graph, '')) -ForegroundColor DarkGray
    if (-not $Apply -and -not $Read) { return $null }
    $p = @{ Method = $Method; Uri = $Url; Headers = @{ Authorization = 'Bearer ' + (Get-GraphToken) }; ErrorAction = 'Stop' }
    if ($null -ne $Body) {
        $p.ContentType = 'application/json; charset=utf-8'
        $p.Body = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 12))
    }
    $busy = 0
    for ($attempt = 1; ; $attempt++) {
        try { return (Invoke-SIRestMethod @p) }   # #548: through the support recorder in a support session
        catch {
            $status = 0
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            # an object Graph just created is not readable on every replica yet: a write that 404s, or 400s naming an
            # object that "does not exist", on a fresh id is retried for a minute before it counts as a failure. Any other
            # 400 is the request itself (e.g. "Not a valid reference update": a principal the app role does not allow --
            # live 2026-10-06) and fails at once: waiting a minute does not change it.
            $detail = "$($_.ErrorDetails) $($_.Exception.Message)"
            $replication = $status -eq 404 -or ($status -eq 400 -and $detail -match '(?i)does not exist|not found|ResourceNotFound|Request_ResourceNotFound|does not reference a valid application object|NoBackingApplicationObject' -and $detail -notmatch '(?i)Not a valid reference update')
            if (($Method -ne 'get' -or $JustCreated) -and $replication -and $attempt -lt 13) { Start-Sleep -Seconds $script:GraphRetrySeconds; continue }   # customer A 2026-10-08: the service principal of a just-created app (NoBackingApplicationObject)
            # Microsoft is busy: waited for as long as it asks. 429 was not carried out, so every call may go again; after a 5xx
            # nobody knows whether a POST made something, so only the others go again
            if (($status -eq 429 -or ($status -ge 500 -and $Method -ne 'post')) -and $busy -lt 4) {
                $wait = Get-GraphRetryAfter -Response $_.Exception.Response
                if ($wait -gt 600) { throw ('Graph {0} {1} failed: Microsoft is busy and asks to wait {2} minutes. Run setup again after that time.' -f $Method.ToUpperInvariant(), $Url, [int][Math]::Ceiling($wait / 60)) }
                $busy++; $attempt--
                Start-Sleep -Seconds $(if ($wait -gt 0) { $wait } else { [Math]::Min(30, [Math]::Pow(2, $busy)) })
                continue
            }
            $hint = ''
            if ($status -eq 403) {
                $hint = if ($Url -match '/users[/?]') { ' -- ' + $userHint }
                        elseif ($Url -match '/appRoleAssignedTo(\?|$)') { ' -- ' + $assignHint }
                        elseif ($Url -match '/(applications|servicePrincipals)') { ' -- ' + $ownerHint }
                        else { ' -- the signed-in identity lacks the permission for this call' }
            }
            throw ('Graph {0} {1} failed: {2} {3}{4}' -f $Method.ToUpperInvariant(), $Url, $_.Exception.Message, $_.ErrorDetails, $hint)
        }
    }
}

$script:graphToken = $null
# the pause between two tries of a call that answered "not there yet" (tests set $global:SI_ManagementGraphRetrySeconds = 0)
$script:GraphRetrySeconds = 10
$siGraphRetry = Get-Variable -Scope Global -Name SI_ManagementGraphRetrySeconds -ValueOnly -ErrorAction Ignore
if ($null -ne $siGraphRetry) { $script:GraphRetrySeconds = [int]$siGraphRetry }
function Get-GraphToken {
    <# A Microsoft Graph token of the one sign-in: the guided install's own ($global:SI_InstallTokenProvider), else setup's
       REST sign-in (an existing sign-in of this process is reused; else Connect-SISetupAzure). Its tenant must be -TenantId. #>
    if (-not $script:graphToken) {
        if (-not (Get-Variable -Scope Global -Name SI_InstallTokenProvider -ValueOnly -ErrorAction Ignore)) { $null = Connect-SIManagementRest -TenantId $TenantId }
        $t = Get-SIManagementToken -Resource 'https://graph.microsoft.com'
        if (-not $t) { throw 'The sign-in could not issue a Microsoft Graph token.' }
        Assert-SIManagementTokenTenant -Token $t -TenantId $TenantId -What 'The Microsoft Graph sign-in'
        $script:graphToken = $t
    }
    return $script:graphToken
}

Write-Host ('SecurityInsight Pro management -- app registration {0}' -f $mode) -ForegroundColor White
Write-Host ('  tenant {0}; display name "{1}"' -f $TenantId, $DisplayName)

# ---------------------------------------------------------------------------------------------------------------
Write-Step '1. The application (roles, API, web sign-in)'
$app = $null
if ($AppId) {
    # by appId: with Application.ReadWrite.OwnedBy an app the caller does not own answers 403/404 -- say why
    try { $app = Invoke-Graph -Method get -Url ("$graph/applications(appId='{0}')?`$select=id,appId,displayName,passwordCredentials,keyCredentials,web,appRoles,groupMembershipClaims" -f $AppId) -Read }
    catch { throw ('The application {0} could not be read: {1}. If it exists, {2}.' -f $AppId, $_.Exception.Message, $ownerHint) }
    if ($app) { Write-Host ('  exists: appId {0} -- patched' -f $app.appId) }
    elseif ($Apply) { throw ('The application {0} was not found -- {1}.' -f $AppId, $ownerHint) }
} else {
    $filter = [uri]::EscapeDataString(("displayName eq '{0}'" -f $DisplayName.Replace("'", "''")))
    $found = Invoke-Graph -Method get -Url ("$graph/applications?`$filter=$filter&`$select=id,appId,displayName,passwordCredentials,keyCredentials,web,appRoles,groupMembershipClaims") -Read
    # CR5 (#655 step 2): the new-install name "SecurityInsight" is ALSO the name of SecurityInsight's engine app registration
    # (a Community install's sign-in with a secret). Under any name but today's, an app found by name is taken only when it
    # carries one of THIS app's stable role ids -- the engine's app is never patched into the web app's sign-in. Today's
    # name keeps today's behaviour exactly.
    if ($found -and $DisplayName -cne 'SecurityInsight Management') {
        $ours = @($roleSuperAdminId, $roleAdminId, $roleViewerId, $roleWallboardId, $roleDepartmentId)
        $mine = @(@($found.value) | Where-Object { $_ -and @(@($_.appRoles) | Where-Object { $_ -and $ours -contains [string]$_.id }).Count })
        $skipped = @($found.value).Count - $mine.Count
        if ($skipped -gt 0) { Write-Host ('  {0} other application(s) named "{1}" (not this web app''s sign-in: none of its roles) -- left alone' -f $skipped, $DisplayName) -ForegroundColor DarkGray }
        $found = [pscustomobject]@{ value = $mine }
    }
    # CR5 (#655 item 5): the sign-in application may carry its other name -- "SecurityInsight Management" renamed to
    # "SecurityInsight" by the update (setup\_shared\SI-DisplayNames.ps1), or the reverse. Not found under the name asked for:
    # the other name, taken only with THIS app's role ids (the engine's application "SecurityInsight" is never adopted).
    $alias = @{ 'SecurityInsight Management' = 'SecurityInsight'; 'SecurityInsight' = 'SecurityInsight Management' }
    if (-not ($found -and @($found.value).Count) -and $alias.ContainsKey($DisplayName)) {
        $other = [string]$alias[$DisplayName]
        $f2 = [uri]::EscapeDataString(("displayName eq '{0}'" -f $other))
        $found2 = Invoke-Graph -Method get -Url ("$graph/applications?`$filter=$f2&`$select=id,appId,displayName,passwordCredentials,keyCredentials,web,appRoles,groupMembershipClaims") -Read
        $ours = @($roleSuperAdminId, $roleAdminId, $roleViewerId, $roleWallboardId, $roleDepartmentId)
        $mine = @(@($(if ($found2) { $found2.value })) | Where-Object { $_ -and @(@($_.appRoles) | Where-Object { $_ -and $ours -contains [string]$_.id }).Count })
        if ($mine.Count) { Write-Host ('  found under its other name "{0}"' -f $other) -ForegroundColor DarkGray; $found = [pscustomobject]@{ value = $mine } }
    }
    if ($found -and @($found.value).Count -gt 1) { throw ("{0} applications are named '{1}' -- resolve that by hand first." -f @($found.value).Count, $DisplayName) }
    if ($found -and @($found.value).Count -eq 1) { $app = @($found.value)[0]; Write-Host ('  exists: appId {0} -- patched' -f $app.appId) }
    else { Write-Host '  (with Application.ReadWrite.OwnedBy only the caller''s own apps are listed: an existing app owned by someone else is not seen -- name it by -AppId)' -ForegroundColor DarkGray }
}
# CR5 (#655 item 5): an existing sign-in application keeps the name it HAS when that is one of its two names -- a setup run
# never names it back ("SecurityInsight" -> "SecurityInsight Management") nor renames an existing install (the update does
# that, setup\_shared\SI-DisplayNames.ps1). A name of the customer's own (found by -AppId) stays too: only a name of ours from
# an earlier release ("SecurityInsight Management <environment>") is replaced by -DisplayName.
if ($app -and $app.PSObject.Properties['displayName']) {
    $has = [string]$app.displayName
    if ($has -cne $DisplayName -and @('SecurityInsight Management', 'SecurityInsight') -ccontains $has -and @('SecurityInsight Management', 'SecurityInsight') -ccontains $DisplayName) {
        Write-Host ('  keeps its name "{0}"' -f $has) -ForegroundColor DarkGray
        $DisplayName = $has
    } elseif ($has -and $has -cne $DisplayName -and $has -cne 'SecurityInsight' -and $has -notlike 'SecurityInsight Management*') {
        Write-Host ('  keeps its own name "{0}" (setup would call it "{1}")' -f $has, $DisplayName) -ForegroundColor DarkGray
        $DisplayName = $has
    }
}

# PATCH-safe: a PATCH replaces the whole appRoles list, so EVERY role is always sent, each with its stable id and value
# (an id or value that changed would orphan the assignments made to it). Only display names / descriptions may change.
$roles = @(
    @{ id = $roleSuperAdminId; value = 'SuperAdmin'; displayName = 'SecurityInsight SuperAdmin'; isEnabled = $true
       description = 'Everything an Admin can do, plus roles and scopes in the web app, the licence, updates, template releases and support access.'
       allowedMemberTypes = @('User', 'Application') },
    @{ id = $roleAdminId; value = 'Admin'; displayName = 'SecurityInsight Admin'; isEnabled = $true
       description = 'Everything in the installation except roles and its own lifecycle; every MCP tool including settings_read.'
       allowedMemberTypes = @('User', 'Application') },
    @{ id = $roleViewerId; value = 'Viewer'; displayName = 'SecurityInsight Reader'; isEnabled = $true
       description = 'Reader: every view, export and the chat, no changes; the read-only MCP tools except settings_read.'
       allowedMemberTypes = @('User', 'Application') },
    @{ id = $roleWallboardId; value = 'Wallboard'; displayName = 'SecurityInsight Wallboard'; isEnabled = $true
       description = 'The big-screen kiosk account: the wall board page (KPIs + top 50 issues, auto-refresh) and nothing else.'
       allowedMemberTypes = @('User') },
    @{ id = $roleDepartmentId; value = 'Department'; displayName = 'SecurityInsight Department'; isEnabled = $true
       description = 'Sign-in for a person of a department (an external advisor as a B2B guest, an owner): grants nothing by itself; the web app shows only the departments that list them.'
       allowedMemberTypes = @('User') }
)
# (one block, used again when another setup turns out to have made the app at the same moment)
$ourRoles = $roles
$fromApp = {
$roles = @($ourRoles | ForEach-Object { $_.Clone() })
# What the customer changed stays: a role of his own is sent back as it was read (without 'origin', which only Microsoft fills in), and a role of ours that he switched off
# stays off. (The list is replaced whole: a role that is left out would be taken away.)
if ($app -and $app.PSObject.Properties['appRoles']) {
    $ourIds = @($roles | ForEach-Object { [string]$_.id })
    $nowRoles = @(@($app.appRoles) | Where-Object { $_ })
    foreach ($r in $roles) {
        $was = @($nowRoles | Where-Object { [string]$_.id -eq [string]$r.id }) | Select-Object -First 1
        if ($was -and $was.PSObject.Properties['isEnabled'] -and $null -ne $was.isEnabled -and -not [bool]$was.isEnabled) {
            $r.isEnabled = $false
            Write-Host ('  the role {0} was switched off on this application and stays off' -f $r.value) -ForegroundColor Yellow
        }
    }
    $ownRoles = @($nowRoles | Where-Object { $ourIds -notcontains [string]$_.id })
    $same = @($ownRoles | Where-Object { @($roles | ForEach-Object { [string]$_.value }) -contains [string]$_.value })
    if ($same.Count) { throw ('The application {0} has a role of its own with the value "{1}", which SecurityInsight needs for its own role. Nothing was changed: give that role another value (Entra admin center -> App registrations -> the app -> App roles), then run setup again.' -f $app.appId, (@($same | ForEach-Object { [string]$_.value }) -join '", "')) }
    if ($ownRoles.Count) {
        $roles += @($ownRoles | Select-Object -Property * -ExcludeProperty origin)
        Write-Host ('  keeps {0} other role(s) of this application: {1}' -f $ownRoles.Count, (@($ownRoles | ForEach-Object { [string]$_.value }) -join ', ')) -ForegroundColor DarkGray
    }
}
$web = @{ implicitGrantSettings = @{ enableIdTokenIssuance = $true; enableAccessTokenIssuance = $false } }
if ($Fqdn) {
    $h = $Fqdn.Trim().TrimEnd('/') -replace '^https?://', ''
    # ADDED to the app's redirect URIs, never replacing them: with one product-level name, every install in a tenant
    # shares the one app, and a replace would cut sign-in off for the others.
    $have = @()
    if ($app -and $app.PSObject.Properties['web'] -and $app.web -and $app.web.PSObject.Properties['redirectUris']) { $have = @($app.web.redirectUris | Where-Object { $_ }) }
    $web.redirectUris = @(@($have) + @("https://$h/signin-oidc") | Select-Object -Unique)
    $web.logoutUrl = "https://$h/signout-callback-oidc"
    Write-Host ('  redirect https://{0}/signin-oidc' -f $h)
}
}
. $fromApp
$scope = @{ id = $scopeId; value = 'Estate.Read'; type = 'Admin'; isEnabled = $true
            adminConsentDisplayName = 'Read SecurityInsight estate data'
            adminConsentDescription = 'Lets an MCP client call the read-only SecurityInsight tools as the signed-in user. The user still needs the Admin or Viewer app role.'
            userConsentDisplayName = 'Read SecurityInsight estate data'
            userConsentDescription = 'Lets the app call the read-only SecurityInsight tools as you.' }

$created = $null
if (-not $app) {
    $created = Invoke-Graph -Method post -Url "$graph/applications" -Body @{
        displayName = $DisplayName; signInAudience = 'AzureADMyOrg'; appRoles = $roles; web = $web
        # the security groups a user is in travel in the sign-in token, for the web app's group mapping
        groupMembershipClaims = 'SecurityGroup'
        # sign-in only: openid + profile (User.Read is the default delegated permission an ID-token app carries)
        requiredResourceAccess = @(@{ resourceAppId = '00000003-0000-0000-c000-000000000000'
                                      resourceAccess = @(@{ id = 'e1fe6dd8-ba31-4d61-89e7-88639da4683d'; type = 'Scope' }) })
    }
    $app = if ($created) { $created } else { [pscustomobject]@{ id = '<object id>'; appId = '<app id>' } }
    if ($created) {
        # TWO SETUPS AT ONCE: both looked before either app was there, and both made one. Looked once more now (after the moment Graph
        # needs to show a new app): one stays, by a rule that gives both setups the same answer -- the one that is in use already (it
        # has its service principal), else the older one. The app this run made a moment ago, which nothing uses yet, is taken away.
        Start-Sleep -Seconds $script:GraphRetrySeconds
        $f3 = [uri]::EscapeDataString(("displayName eq '{0}'" -f $DisplayName.Replace("'", "''")))
        $now3 = Invoke-Graph -Method get -Url ("$graph/applications?`$filter=$f3&`$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,web,appRoles,groupMembershipClaims") -Read
        $ids3 = @($ourRoles | ForEach-Object { [string]$_.id })
        $twins = @(@($(if ($now3) { $now3.value })) | Where-Object { $_ -and [string]$_.id -ne [string]$created.id -and @(@($_.appRoles) | Where-Object { $_ -and $ids3 -contains [string]$_.id }).Count })
        $when = { param($x) $d = $x.createdDateTime; if ($d -is [datetime]) { $d.ToUniversalTime().Ticks } elseif ($d) { ([datetimeoffset]::Parse([string]$d, [Globalization.CultureInfo]::InvariantCulture)).UtcTicks } else { [long]::MaxValue } }
        $stays = $null
        foreach ($t3 in @($twins | Sort-Object { & $when $_ }, { [string]$_.id })) {
            $used = Invoke-Graph -Method get -Url ("$graph/servicePrincipals?`$filter={0}&`$select=id" -f [uri]::EscapeDataString("appId eq '$($t3.appId)'")) -Read
            if ($used -and @($used.value).Count) { $stays = $t3; break }
            if (-not $stays -and ((& $when $t3) -lt (& $when $created) -or ((& $when $t3) -eq (& $when $created) -and [string]::CompareOrdinal([string]$t3.id, [string]$created.id) -lt 0))) { $stays = $t3 }
        }
        if ($stays) {
            try { $null = Invoke-Graph -Method delete -Url ("$graph/applications/{0}" -f $created.id) }
            catch { throw ('Another setup made the application "{0}" at the same moment, and the second one could not be taken away: {1}. Delete the application with client id {2} (Entra admin center -> App registrations), then run setup again.' -f $DisplayName, $_.Exception.Message, $created.appId) }
            Write-Host ('  another setup made this application at the same moment (appId {0}): that one is used, and the second one made here was taken away' -f $stays.appId) -ForegroundColor Yellow
            $app = $stays; $created = $null
            . $fromApp
        }
    }
}
if ($app -and -not $created -and $app.id -notlike '<*') {
    # A PATCH replaces a whole complex property: `web` is sent only with -Fqdn, so a re-run without it keeps the
    # redirect URI. (Both roles are always sent, so a patch never drops one.)
    # the name too: an app created by an earlier release carries the environment in its name; a re-run renames it (a name of the
    # customer's own was taken over into $DisplayName above, so it stays)
    $patch = @{ appRoles = $roles; displayName = $DisplayName }
    $patch.groupMembershipClaims = 'SecurityGroup'
    if ($Fqdn) { $patch.web = $web }
    if (Test-SameAsAsked -Now $app -Want $patch) { Write-Host '  its name, roles and sign-in settings are as they should be' -ForegroundColor DarkGray }
    else { Invoke-Graph -Method patch -Url ("$graph/applications/{0}" -f $app.id) -Body $patch | Out-Null }
}
# not $appId: PowerShell names are case-insensitive, so that would re-validate the -AppId parameter and refuse the
# plan-mode placeholder of an app that does not exist yet
$clientId = [string]$app.appId
# #852: the scope the sign-in front 1.4.0 asks for (user_impersonation) is sent WITH Estate.Read -- a PATCH replaces the
# whole list, and Graph refuses to drop an enabled scope; an app that has it keeps its id
# framework SECURE-WEB-1 (3): the MCP server's own delegated scope mcp.access (SI-McpScope.ps1) is sent WITH them too, and
# every OTHER scope the app has (an update may have added one) is sent back as read -- nothing is ever dropped
$siScopeId = $script:SISigninApiScopeId
$mcpScopeId = $script:SIMcpScopeId
$otherScopes = @(); $apiNow = $null
if ($app.id -notlike '<*') {
    try {
        $apiNow = Invoke-Graph -Method get -Url ("$graph/applications/{0}?`$select=api,identifierUris" -f $app.id) -Read -JustCreated
        $nowScopes = @(@($(if ($apiNow -and $apiNow.api) { $apiNow.api.oauth2PermissionScopes })) | Where-Object { $_ })
        $mine = @($nowScopes | Where-Object { [string]$_.value -ceq 'user_impersonation' }) | Select-Object -First 1
        if ($mine -and [string]$mine.id) { $siScopeId = [string]$mine.id }
        $mineMcp = @($nowScopes | Where-Object { [string]$_.value -ceq $script:SIMcpScope }) | Select-Object -First 1
        if ($mineMcp -and [string]$mineMcp.id) { $mcpScopeId = [string]$mineMcp.id }
        $otherScopes = @($nowScopes | Where-Object { [string]$_.value -cnotin @('Estate.Read', 'user_impersonation', $script:SIMcpScope) } | Select-Object -Property * -ExcludeProperty origin)
    } catch {
        # not read = not known: the list is replaced whole, so sending it now could take a scope away that somebody uses
        if (-not $created) { throw ('The scopes of the application {0} could not be read ({1}), so they were not changed. Run setup again.' -f $app.appId, $_.Exception.Message) }
    }
}
# an own address (identifier URI) that somebody gave the application stays beside ours
$ownUris = @(@($(if ($apiNow) { $apiNow.identifierUris })) | Where-Object { $_ -and [string]$_ -ne "api://$clientId" } | ForEach-Object { [string]$_ })
$apiWant = @{
    identifierUris = @(@("api://$clientId") + $ownUris)
    api = @{ requestedAccessTokenVersion = 2; oauth2PermissionScopes = @(@($scope, (New-SISigninApiScope -Id $siScopeId), (New-SIMcpApiScope -Id $mcpScopeId)) + @($otherScopes)) }
}
if (-not (Test-SameAsAsked -Now $apiNow -Want $apiWant)) { Invoke-Graph -Method patch -Url ("$graph/applications/{0}" -f $app.id) -Body $apiWant | Out-Null }
if ($Apply) {
    # read one second after the create it answered "not found" and stopped a new install: retried while it is "not there yet"
    $check = Invoke-Graph -Method get -Url ("$graph/applications/{0}?`$select=passwordCredentials,keyCredentials" -f $app.id) -Read -JustCreated
    if ($check -and ((@($check.passwordCredentials).Count + @($check.keyCredentials).Count) -gt 0)) {
        Write-Warning 'The application carries a password or key credential. The management app needs none -- review and remove it.'
    }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step '2. The service principal (no assignment required: SecurityInsight decides who has access)'
$sp = $null
if ($Apply -or $app.appId -notlike '<*') {
    $spFound = Invoke-Graph -Method get -Url ("$graph/servicePrincipals?`$filter={0}&`$select=id,appId,displayName,appRoleAssignmentRequired,tags" -f [uri]::EscapeDataString("appId eq '$clientId'")) -Read
    if ($spFound -and @($spFound.value).Count -eq 1) { $sp = @($spFound.value)[0]; Write-Host '  exists -- reused' }
}
if (-not $sp) { $sp = Invoke-Graph -Method post -Url "$graph/servicePrincipals" -Body @{ appId = $clientId } }
$spId = if ($sp) { $sp.id } else { '<service principal id>' }
# the enterprise app keeps its own copy of the name -- the one users see at sign-in -- so it is renamed with the app
# #765: appRoleAssignmentRequired = $false -- SecurityInsight decides (its Access page); the web app refuses every page to a
# signed-in person it gives no role. An install made before reaches this state through its update (SI-UpdaterWebApp.ps1,
# Set-SIUpdaterSignInOpen) or a re-run of this script.
# (tags somebody else put on it stay)
$spTags = @(@('WindowsAzureActiveDirectoryIntegratedApp') + @(@($(if ($sp) { $sp.tags })) | Where-Object { $_ } | ForEach-Object { [string]$_ }) | Select-Object -Unique)
$spWant = @{ appRoleAssignmentRequired = $false; tags = $spTags; displayName = $DisplayName }
if (-not (Test-SameAsAsked -Now $sp -Want $spWant)) { Invoke-Graph -Method patch -Url "$graph/servicePrincipals/$spId" -Body $spWant | Out-Null }

# ---------------------------------------------------------------------------------------------------------------
# #616 (a new customer install, 2026-10-12): a tenant that does not let users consent to applications stopped the first
# sign-in at "Approval required -- this app requires your admin's approval to: View users' basic profile; Maintain access
# to data you have given it access to". The web app asks for the sign-in permissions only; they are consented to here for
# the whole organisation, so nobody is asked. Needs DelegatedPermissionGrant.ReadWrite.All (or a role that may consent);
# without it this is a warning with what an administrator does, never a stop.
Write-Step '2b. Consent to the sign-in permissions for the organisation (sign in, read the signed-in person''s own profile)'
# ONE implementation (SI-ManagementSignInCredential.ps1, Invoke-SISignInConsent) -- the sign-in front's switch
# (setup\Set-SISigninFront.ps1) and the updater check the same grant: read, POST or PATCH (scopes only added), read back.
$signInScopes = (Get-SISignInConsentScopes) -join ' '
$signInConsent = 'not done'; $signInConsentError = ''
if ($sp -and $spId -notlike '<*') {
    try {
        $consentGraph = { param([string]$Method, [string]$Uri, $Body) if ($Method -eq 'GET') { Invoke-Graph -Method get -Url $Uri -Read } else { Invoke-Graph -Method $Method.ToLowerInvariant() -Url $Uri -Body $Body } }
        $c = Invoke-SISignInConsent -Graph $consentGraph -ServicePrincipalId $spId -ClientId $clientId -Apply:$Apply -GraphBase $graph
        if ($c.State -in 'in-place', 'given') { $signInConsent = 'in place'; Write-Host ('  ' + $c.Line) }
        elseif ($c.State -eq 'planned') { Write-Host ('  ' + $c.Line) }
        else { throw $c.Line }
    } catch {
        # reported in the result too (SignInConsent / SignInConsentError): the guided install ends its web app step as a
        # WARNING then -- a green install whose first sign-in says "Approval required" is not a finished install
        $signInConsent = 'failed'; $signInConsentError = [string]$_.Exception.Message
        Write-Warning ('The sign-in permissions were not consented to for the organisation: {0}' -f $_.Exception.Message)
    }
} else { Write-Host ('  POST /oauth2PermissionGrants  (for the organisation: {0})' -f $signInScopes) }

# #852: the sign-in front 1.4.0 sends the web app an access token for its own API -- the app's organisation-wide consent to
# its own scope user_impersonation (SI-SigninFrontApi.ps1: the URI and the scope checked, the grant added, read back). Without
# the right it is a warning; the update's step 9h and setup\Set-SISigninFront.ps1 -Apply make it later.
Write-Step '2c. The web app''s own API for the sign-in front (api://<client id>/user_impersonation, consented for the organisation)'
if ($sp -and $spId -notlike '<*') {
    $apiGraph = { param([string]$Method, [string]$Uri, $Body) if ($Method -eq 'GET') { Invoke-Graph -Method get -Url $Uri -Read } else { Invoke-Graph -Method $Method.ToLowerInvariant() -Url $Uri -Body $Body } }
    $fa = Invoke-SISigninFrontApi -Graph $apiGraph -ClientId $clientId -Apply:$Apply -GraphBase $graph
    foreach ($l in @($fa.Lines)) { if ($fa.State -in 'no-read', 'no-rights', 'failed') { Write-Warning $l } else { Write-Host ('  ' + $l) } }
} else { Write-Host ('  POST /oauth2PermissionGrants  (the app to itself, for the organisation: user_impersonation)') }

# ---------------------------------------------------------------------------------------------------------------
Write-Step '3. App role assignments (no sign-in as anyone)'
$wanted = @()
foreach ($u in $SuperAdminUser) { if ($u) { $wanted += [pscustomobject]@{ User = $u; RoleId = $roleSuperAdminId; Role = 'SuperAdmin' } } }
foreach ($u in $AdminUser) { if ($u) { $wanted += [pscustomobject]@{ User = $u; RoleId = $roleAdminId; Role = 'Admin' } } }
foreach ($u in $ViewerUser) { if ($u) { $wanted += [pscustomobject]@{ User = $u; RoleId = $roleViewerId; Role = 'Viewer' } } }
foreach ($u in $WallboardUser) { if ($u) { $wanted += [pscustomobject]@{ User = $u; RoleId = $roleWallboardId; Role = 'Wallboard' } } }
foreach ($u in $DepartmentUser) { if ($u) { $wanted += [pscustomobject]@{ User = $u; RoleId = $roleDepartmentId; Role = 'Department' } } }
if ($wanted.Count -eq 0) { Write-Host '  (none requested)' }
foreach ($w in $wanted) {
    # an object id needs no directory read; a UPN is looked up (User.ReadBasic.All)
    if ($w.User -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $uid = $w.User }
    else {
        $user = Invoke-Graph -Method get -Url ("$graph/users/{0}?`$select=id,userPrincipalName" -f [uri]::EscapeDataString($w.User)) -Read
        $uid = if ($user) { $user.id } else { '<user object id>' }
    }
    $have = $null
    if ($uid -notlike '<*' -and $sp) {
        # the resource side (the app's own service principal): AppRoleAssignment.ReadWrite.All is enough
        # the service principal may be seconds old: "not found" on its own id is "not there yet"
        $existing = Invoke-Graph -Method get -Url ("$graph/servicePrincipals/$spId/appRoleAssignedTo?`$top=999") -Read -JustCreated
        if ($existing) { $have = @($existing.value) | Where-Object { $_.principalId -eq $uid -and $_.appRoleId -eq $w.RoleId } | Select-Object -First 1 }
    }
    if ($have) { Write-Host ('  {0} already has {1}' -f $w.User, $w.Role); continue }
    if ($w.User -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
        # An object id may be an application. The role says who may hold it (allowedMemberTypes); an app given a
        # people-only role is refused HERE with a reason, not by Graph's "Not a valid reference update".
        $obj = $null; try { $obj = Invoke-Graph -Method get -Url ("$graph/directoryObjects/{0}?`$select=id" -f $uid) -Read } catch { }
        $kind = if ($obj -and $obj.PSObject.Properties['@odata.type']) { [string]$obj.'@odata.type' } else { '' }
        $allowed = @(@($roles | Where-Object { $_.id -eq $w.RoleId })[0].allowedMemberTypes)
        if ($kind -match '(?i)servicePrincipal$' -and $allowed -notcontains 'Application') {
            throw ("{0} is an application (a service principal), and the {1} role is for people only (allowed: {2}): an application cannot sign in to the web app. Name a person instead." -f $w.User, $w.Role, ($allowed -join ', '))
        }
    }
    Write-Host ('  {0} -> {1}' -f $w.User, $w.Role)
    Invoke-Graph -Method post -Url "$graph/servicePrincipals/$spId/appRoleAssignedTo" -Body @{ principalId = $uid; resourceId = $spId; appRoleId = $w.RoleId } | Out-Null
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step '4. The web app''s federated credential (its managed identity -- no secret, no certificate)'
$ficPresent = $false
if ($WebIdentityPrincipalId) {
    $fic = Get-SIManagementFederatedCredentialSpec -TenantId $TenantId -PrincipalId $WebIdentityPrincipalId
    $haveFic = @()
    if ($app.id -notlike '<*') {
        $list = Invoke-Graph -Method get -Url ("$graph/applications/{0}/federatedIdentityCredentials" -f $app.id) -Read
        if ($list) { $haveFic = @($list.value) }
    }
    if (Test-SIManagementFederatedCredential -Credentials $haveFic -TenantId $TenantId -PrincipalId $WebIdentityPrincipalId) {
        Write-Host ('  {0} exists -- reused' -f $fic.name); $ficPresent = $true
    } else {
        Write-Host ('  {0}: issuer {1}, subject {2}' -f $fic.name, $fic.issuer, $fic.subject)
        $made = Invoke-Graph -Method post -Url ("$graph/applications/{0}/federatedIdentityCredentials" -f $app.id) -Body $fic
        $ficPresent = [bool]$made
    }
} else { Write-Host '  -WebIdentityPrincipalId not given: the "Set up mail" click flow stays off (the page hands over setup\Set-SIMail.ps1).' }

# SI #1268: the updater identity as an OWNER of this app registration + Application.ReadWrite.OwnedBy, each read back
Write-Step '4b. The updater identity: an owner of this app registration, with Application.ReadWrite.OwnedBy (read back)'
$updaterSigninRights = $null
if ($UpdaterPrincipalId) {
    . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'setup', '_shared', 'SI-UpdaterSigninRights.ps1'))
    $updGraph = { param([string]$Method, [string]$Uri, $Body) if ($Method -eq 'GET') { Invoke-Graph -Method get -Url $Uri -Read } else { Invoke-Graph -Method $Method.ToLowerInvariant() -Url $Uri -Body $Body } }
    $updaterSigninRights = Grant-SIUpdaterSigninRights -Graph $updGraph -PrincipalId $UpdaterPrincipalId -SigninClientId $(if ($clientId -notlike '<*') { $clientId } else { '' }) -Apply:$Apply
    foreach ($l in @($updaterSigninRights.Lines)) { Write-Host ('  ' + $l) -ForegroundColor $(if ($l -match '^customer step') { 'Yellow' } else { 'Gray' }) }
} else { Write-Host '  -UpdaterPrincipalId not given: setup\Install-SIUpdaterJob.ps1 makes the updater identity an owner once it exists.' }

Write-Host ''
Write-Host ('  client id (AzureAd__ClientId):   {0}' -f $clientId)
Write-Host ('  API (MCP token audience):        api://{0}   (an MCP client asks for api://{0}/mcp.access)' -f $clientId)
Write-Host ('  service principal object id:     {0}' -f $spId)
if (-not $Fqdn) { Write-Host '  No redirect URI yet: re-run with -Fqdn <web app host> after the Container App exists.' -ForegroundColor Yellow }
if (-not $Apply) { Write-Host 'Plan only -- nothing was changed. Re-run with -Apply to make these changes.' -ForegroundColor Yellow }

[pscustomobject]@{ AppId = $clientId; ApplicationObjectId = $app.id; ServicePrincipalId = $spId; WebFederatedCredential = $ficPresent
                   SignInConsent = $signInConsent; SignInConsentError = $signInConsentError
                   UpdaterSigninRights = $(if ($updaterSigninRights) { [bool]$updaterSigninRights.Ok } else { $null }) }
} finally { Stop-SIScriptRun -Run $siRun }
