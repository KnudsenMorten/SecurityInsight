<#
.SYNOPSIS
    Gives the customer's Invardia Support app the access only SecurityInsight can grant -- or takes it away (#227).

.DESCRIPTION
    THE PRODUCT DOES THIS NOW: the install's database setup job (caj-si-dbinit) makes the database part: the Invardia Support app's own database user (in the install's run, and a support repair, that names the Support app)
    as its own identity -- at the install and on every update -- so no person needs database admin rights for it. This
    script stays as a fallback: run it only when Invardia support asks for it.

    The Invardia Support app ("Invardia Support" -- framework 12.11c; an older one may still carry its earlier, longer name.
    Invardia names it; SecurityInsight finds it only by its client id, never by a name), one per
    tenant, created by the customer with Invardia's New-InvardiaSupportApp.ps1) is used for installs, upgrades and
    troubleshooting, on the customer's request only. Its Azure roles and API permissions come from that script. This
    script adds what only SecurityInsight knows about -- and NO STANDING ADMIN: the
    Support app keeps only a read-only role; anything more it gets just in time, for at most 8 hours, at most at the level
    you consent to here, through the signed support grant procedures:

      Key Vault (the install's, SI_KeyVaultName)     troubleshoot: Key Vault Reader (names and metadata, NO secret values)
                                                     setup:        Key Vault Secrets Officer
      Pro database(s), Entra-only SQL                both levels:  in each product database the support grant's tables and
                                                                   its four SIGNED procedures, the Support app's OWN database
                                                                   user (from its client id: WITH SID, TYPE = E) in the
                                                                   standing READ-ONLY role si_support_read (metadata,
                                                                   health and query plans; no table data), and your CONSENT at
                                                                   this level -- the
                                                                   same steps the install's database setup job runs. NOT
                                                                   db_owner and NOT the SQL admin group: those come only
                                                                   while a support session is open (just in time).
      Just-in-time support grant                     both levels:  Storage Queue Data Message Sender on the queue
                                                                   si-support-requests ONLY -- the queue starts the support
                                                                   grant job; no right on a job is given (one an earlier
                                                                   release gave is kept)

    An install that still gives the Support app STANDING admin (db_owner, a member of the SQL admin group) from an earlier
    release: the update takes db_owner away once the just-in-time grant reads back, and Invardia support removes the group
    membership with setup\Remove-SISupportStandingAccess.ps1 (it keeps the server's own admin group and its other members).
    This script says what is still there; it does not add it again.

    The standing admin of earlier releases (db_owner for its own user, membership of the SQL admin group, ownership of SI's app
    registrations) is gone from this script: the Support app never administers the database. -LegacyStandingAccess is refused.

    -Remove takes every one of these away again (the group membership, its own database users, the consent and the
    ownership): the CUSTOMER's off-switch for the Support app (framework section 4.1a). Only -Remove takes a right away: a
    run at another level gives what is missing and says what it kept.
    -Remove is also WRITTEN DOWN, with its time, in every product database: support access stays taken away -- through updates,
    repairs and the level in the Invardia portal -- until YOU give it again: run this script without -Remove, or choose a level
    in the Invardia portal afterwards. In the portal choose None first and then the level: choosing the same level again is not
    a new choice, and support access stays taken away. -Remove ends the signed read-only support queries as well (the app's
    right on the queue si-support-query and the query job's database user).
    -WhatIf shows the plan and changes nothing. A grant this account cannot make is printed as a ready-to-run task for
    someone who can, and the script exits 1; nothing is half-done silently.

    Signs in without any PowerShell module (Azure Cloud Shell or the browser; an existing sign-in is reused) as an account
    that may assign roles on the vault and the resource group, and sign in to the Pro SQL server as an Entra admin (a member
    of its SQL admin group). Only -Remove changes a group member or an app owner: the SQL admin
    group is role-assignable, so that needs Privileged Role Administrator; an app owner needs Application Administrator.

.EXAMPLE
    .\Grant-SISupportAccess.ps1 -AppId <support app client id> -Level troubleshoot
.EXAMPLE
    .\Grant-SISupportAccess.ps1 -AppId <support app client id> -Remove

.LINK
    https://invardia.com/docs/si/scripts/Grant-SISupportAccess/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F-]{36}$')][string]$AppId,
    [ValidateSet('troubleshoot', 'setup')][string]$Level = 'troubleshoot',
    [switch]$Remove,
    # for the product's own callers (the install): support access the customer took away stays away -- nothing is given, exit 0
    [switch]$KeepWithdrawal,
    # refused since 3.1.99 (framework SQLADMIN-SUPPORT-NEVER-1): kept only so an old command gets a plain answer
    [switch]$LegacyStandingAccess,
    # RETIRED (DATA-SI3-B004): no settings file is read -- given, it is refused with one line
    [string]$ConfigPath,
    [ValidatePattern('^$|^[0-9a-fA-F-]{36}$')][string]$ManagementAppId = '',
    # DATA-SI3-B004: the install's database (its settings are read there); not given = the updater job of -ResourceGroupName names it
    [string]$SqlServer,
    [string]$SqlDatabase,
    [string]$SubscriptionId,
    [string]$ResourceGroupName
)

#Requires -Version 7.0   # after the help and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Grant-SISupportAccess' -Quiet:($false)
try {
if ($LegacyStandingAccess) {
    Write-Host 'Refused: -LegacyStandingAccess is gone -- the Invardia Support app never administers the database; run this without it (admin comes just in time, in a support session). Nothing was changed.' -ForegroundColor Red
    exit 3
}
$ErrorActionPreference = 'Stop'
$siRoot = Split-Path -Parent $PSScriptRoot
# Azure over native REST, no PowerShell module (#305). An existing sign-in in this process (the guided install) is reused;
# otherwise a person signs in here (Azure Cloud Shell, or the browser).
if (-not (Get-Command -Name Get-SISetupAzureContext -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupAzure.ps1')) }
if (-not (Get-SISetupAzureContext)) { $null = Connect-SISetupAzure }
# #1093: the support grant's statements compile in a database without the consent table (a free file, loaded below)
# SUPPORT-SQL-JIT-1 (3.1.82): the Support app's hold on the SQL admin group beyond a membership (owner / PIM for Groups)
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SupportGroupStanding.ps1'))
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SupportConsentSql.ps1'))
# #1151 SEC-01: the support grant's admin steps and read-back -- the ONE source the database setup job, the guided install and
# Install-SISupportGrantProcedure run (engine\pro-settings ships in both editions)
. ([IO.Path]::Combine($siRoot, 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1'))
# what an administrator writes runs with the product's own triggers only (Get-SIAdminWriteSql)
. ([IO.Path]::Combine($siRoot, 'engine', 'pro-settings', 'SI-GrantProcedure.ps1'))
if (-not (Get-Command -Name Get-SISupportAppOwnership -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($siRoot, 'engine', '_shared', 'SI-SupportSqlAccess.ps1')) }
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SupportAppDatabase.ps1'))
. ([IO.Path]::Combine($siRoot, 'engine', 'pro-settings', 'SI-Audit.ps1'))
# DATA-SI3-B004 (framework DATA-IN-SQL-1): the install's settings from its DATABASE -- never a settings file
if ("$ConfigPath".Trim()) { throw '-ConfigPath is no longer read: give -SqlServer and -SqlDatabase of the install (or -SubscriptionId and -ResourceGroupName).' }
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupInstallTarget.ps1'))
$instSub = $(if ($SubscriptionId) { $SubscriptionId } else { [string](Get-SISetupAzureContext).Subscription.Id })
$instWhy = ''
try { $inst = Use-SISetupInstallSettings -SqlServer $SqlServer -SqlDatabase $SqlDatabase -SubscriptionId $instSub -ResourceGroupName $ResourceGroupName -Script 'Grant-SISupportAccess' }
catch {
    # -Remove goes on with what it can reach: the customer may always end support access
    if (-not $Remove) { throw }
    $instWhy = ($_.Exception.Message -split "`n")[0]
    $instAt = Resolve-SISetupInstall -SqlServer $SqlServer -SqlDatabase $SqlDatabase -SubscriptionId $instSub -ResourceGroupName $ResourceGroupName -Script 'Grant-SISupportAccess'
    $inst = [pscustomobject]@{ Server = [string]$instAt.Server; Database = [string]$instAt.Database; Settings = @{}; Store = $null }
}
if (-not $ManagementAppId -and $global:SI_Management_AppId) { $ManagementAppId = [string]$global:SI_Management_AppId }

$tasks = New-Object System.Collections.Generic.List[string]
$failed = 0
function Show([string]$State, [string]$What) { Write-Host ('  [{0,-8}] {1}' -f $State, $What) }
function Get-SupportUserReadBack([scriptblock]$Read, [string]$Database) {
    # -Remove, the last word per database: is the support user gone? -Read answers present | gone | hidden (this account may not
    # see the database's users: an empty answer then proves nothing). Only a real "gone" is said as gone.
    $why = ''; $v = ''
    try { $v = [string](& $Read $Database) } catch { $why = $_.Exception.Message }
    if ($v -eq 'gone') { return [pscustomobject]@{ Ok = $true; State = 'gone'; Text = "the support user is gone from $Database" } }
    if ($v -eq 'present') { return [pscustomobject]@{ Ok = $false; State = 'STILL'; Text = "the support user is STILL there in $Database" } }
    if (-not $why) { $why = 'this account may not see the users of the database' }
    [pscustomobject]@{ Ok = $false; State = 'UNKNOWN'; Text = "the support user in $Database could not be checked -- $why" }
}
function Get-Token([string]$Resource) {
    [string](Get-SIAzureToken -Resource $Resource)
}
$graphHdr = @{ Authorization = 'Bearer ' + (Get-Token 'https://graph.microsoft.com') }
function Invoke-Graph([string]$Method, [string]$Url, $Body) {
    $a = @{ Method = $Method; Uri = $Url; Headers = $graphHdr }
    if ($null -ne $Body) { $a.ContentType = 'application/json'; $a.Body = ($Body | ConvertTo-Json -Compress) }
    Invoke-SIRestMethod @a   # #548: through the support recorder in a support session
}

# ---- the support app's service principal ----
$sp = Get-SISupportAppServicePrincipal -Graph { param([string]$m, [string]$u, $b) Invoke-Graph $m $u $b } -ClientId $AppId
# 3.1.121: -Remove when the app is already deleted from Entra: its roles and memberships went with it; its database users did not
# (they are found by the client id) -- the database part runs
$spGone = $false
if (-not $sp -and $Remove) { $spGone = $true; $sp = [pscustomobject]@{ id = ''; appId = $AppId; displayName = 'Invardia Support app (already deleted in Entra)' } }
if (-not $sp) { throw "No service principal for app $AppId in this tenant -- create the Invardia Support app first (New-InvardiaSupportApp.ps1)." }
# whose app it is (Get-SISupportAppOwnership): only Invardia's own gets access. -Remove is never refused: the customer may always end it
if (-not $Remove) {
    $spTid = ''; try { $spTid = [string](Get-SISetupAzureContext).Tenant.Id } catch { $spTid = '' }
    $spOwn = Get-SISupportAppOwnership -App $sp -ClientId $AppId -TenantId $spTid
    if ($spOwn.State -eq 'no-tag') {
        $spRec = ''
        try {
            $cn = New-Object System.Data.SqlClient.SqlConnection("Server=tcp:$([string]$inst.Server),1433;Database=$([string]$inst.Database);Encrypt=True;Connect Timeout=30;")
            $cn.AccessToken = Get-Token 'https://database.windows.net/'; $cn.Open()
            try { $c = $cn.CreateCommand(); $c.CommandText = Get-SISupportAppRecordReadSql; $spRec = ([string]$c.ExecuteScalar()).Trim() } finally { $cn.Dispose() }
        } catch { $spRec = '' }
        $spOwn = Get-SISupportAppOwnership -App $sp -ClientId $AppId -TenantId $spTid -RecordedAppId $spRec
    }
    if (-not $spOwn.Ok) { throw ('No support access was given: {0}. Nothing was changed.' -f $spOwn.Text) }
    if ($spOwn.Text) { Show 'note' $spOwn.Text }
}
Write-Host ('SecurityInsight -- {0} support access for "{1}" ({2}){3}' -f $(if ($Remove) { 'REMOVING' } else { $Level }), $sp.displayName, $AppId, $(if ($WhatIfPreference) { ' -- plan only (-WhatIf)' } else { '' }))

# ---- 0. THE CUSTOMER'S CHOICE, WRITTEN DOWN FIRST ----
# A customer's withdrawal of support access stays until the customer grants again: recorded in every product database before
# anything else is done (cfg.SupportWithdrawal; made here when the install does not have it yet).
$sqlServer = [string]$inst.Server   # DATA-SI3-B004: the install's database as resolved above
$dbs = @(@([string]$inst.Database, [string]$global:SI_LedgerDatabase, [string]$global:SI_Pro_DataSqlDatabase) | Where-Object { $_ } | Select-Object -Unique)
$wdKnown = @(Get-SIAdminTableTriggers -SIRoot $siRoot -SchemaText (Get-SISupportGrantSchemaSql))
# one statement in one database, one answer (its first value), read to the end: an error after the answer counts too
$wdRun = {
    param([string]$Db, [string]$Sql)
    $Sql = Get-SIAdminWriteSql -Query $Sql -Known $wdKnown
    $cn = New-Object System.Data.SqlClient.SqlConnection("Server=tcp:$sqlServer,1433;Database=$Db;Encrypt=True;Connect Timeout=30;")
    $cn.AccessToken = Get-Token 'https://database.windows.net/'; $cn.Open()
    try {
        $c = $cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 600
        $rd = $c.ExecuteReader(); $v = ''
        try { if ($rd.Read()) { $v = [string]$rd.GetValue(0) }; while ($rd.NextResult()) { } } finally { $rd.Dispose() }
        $v
    } finally { $cn.Dispose() }
}
# a trigger that is not part of SecurityInsight neither stops this script nor runs with it: it is named
$wdSay = {
    param([string]$Db)
    foreach ($l in @(Write-SIAdminPausedNote -Known $wdKnown -Database $Db -By (Get-SIAuditActor) -Read { param($s) & $wdRun $Db $s } -Write { param($s) if (-not $WhatIfPreference) { & $wdRun ([string]$inst.Database) $s } })) { Show 'note' ('{0}: {1}' -f $Db, $l) }
}
$wdAudit = {
    param([string]$Text, [string]$Level, [string]$Reason)
    if ($inst.Store) { $null = Write-SIAuditEvent -Store $inst.Store -Action 'support.consent.applied' -Actor (Get-SIAuditActor) -ActorSource 'setup' -Target '/cfg/SupportConsent' -Reason $Reason -OutcomeText $Text -After ([ordered]@{ level = $Level }) }
}
if ($Remove) {
    if ($instWhy) { $failed++; Show 'FAILED' ("the install's own database could not be read ({0}) -- what can be reached is taken away below" -f $instWhy) }
    $wdMain = $false; $wdNew = $false; $wdPortal = ''
    foreach ($db in $dbs) {
        try { & $wdSay $db } catch { $null = $_ }   # not readable: what follows says it
        if (-not $PSCmdlet.ShouldProcess("$db on $sqlServer", 'write down that support access is taken away')) { Show 'plan' ("{0}: write down that support access is taken away" -f $db); $wdMain = $true; continue }
        try {
            $w = ([string](& $wdRun $db (Get-SISupportWithdrawalWriteSql -Kind withdrawn -AppId $AppId))) -split '\|'
            if ($w.Count -lt 4 -or $w[0] -cne 'withdrawn') { throw 'it does not read back' }
            Show 'recorded' ("{0}: support access is taken away since {1}; it stays so until you give it again" -f $db, $w[1])
            if ($db -eq [string]$inst.Database) { $wdMain = $true; $wdNew = $w[3] -eq '1'; $wdPortal = $w[2] }
        } catch { $failed++; Show 'FAILED' ("{0}: that support access is taken away is not written down -- {1}" -f $db, ($_.Exception.Message -split "`n")[0]); $tasks.Add(("# database {0}: run this script again with -Remove as the SQL Entra admin" -f $db)) }
    }
    if (-not $wdMain) {
        if (-not $dbs.Count) { $failed++ }
        Show 'NOTE' 'The withdrawal is NOT recorded. Set the level to None in the Invardia portal: without it an update can give support access again. Then run this script again when the database answers.'
    }
    elseif ($wdPortal -in 'read', 'troubleshoot', 'setup') { Show 'note' ("the level in the Invardia portal was {0}: nothing here follows it any more. Set it to None there now, so that it shows your choice" -f $wdPortal) }
    if ($wdMain) { Show 'note' 'To give support access again later: run this script without -Remove, or choose a level in the Invardia portal. In the portal choose None FIRST and then the level: the same level chosen again is not a new choice, and support access then stays taken away' }
    if ($wdNew) { & $wdAudit 'support access taken away by the customer (-Remove)' 'none' 'the customer took support access away' }
}
else {
    $wdAt = New-Object System.Collections.Generic.List[string]; $wdWhy = ''
    foreach ($db in $dbs) {
        try { if (([string](& $wdRun $db (Get-SISupportWithdrawnCheckSql))).Trim() -eq 'withdrawn') { $wdAt.Add($db) } }
        catch { $wdWhy = '{0}: {1}' -f $db, ($_.Exception.Message -split "`n")[0] }
    }
    if ($wdAt.Count -and $KeepWithdrawal) {
        Show 'kept' ("support access was taken away by the customer ({0}) -- nothing is given. To give it again, the customer's admin runs this script: Grant-SISupportAccess.ps1 -AppId {1} -Level {2} (or chooses None and then a level in the Invardia portal)" -f ($wdAt -join ', '), $AppId, $Level)
        exit 0
    }
    if ($wdWhy) {
        Write-Warning ('No support access was given: whether it was taken away could not be read ({0}). Nothing was changed; run this again when the database answers.' -f $wdWhy)
        exit 1
    }
    # before the first change: what is written here are tables, and no foreign key carries it on to another one
    foreach ($db in $dbs) {
        try { $null = & $wdRun $db (Get-SIAdminTableCheckSql -Known $wdKnown); & $wdSay $db }
        catch { Write-Warning ('No support access was given: {0}: {1}' -f $db, ($_.Exception.Message -split "`n")[0]); exit 1 }
    }
    if ($wdAt.Count) {
        $wdSess = $null; if (Get-Command -Name Get-SISupportSession -ErrorAction SilentlyContinue) { $wdSess = Get-SISupportSession }
        if ($wdSess) { throw 'No support access was given: the customer took it away, and only the customer gives it again -- not an Invardia support session. Nothing was changed.' }
        foreach ($db in $wdAt) {
            if (-not $PSCmdlet.ShouldProcess("$db on $sqlServer", 'write down that support access is given again')) { Show 'plan' ("{0}: write down that support access is given again" -f $db); continue }
            $w = ([string](& $wdRun $db (Get-SISupportWithdrawalWriteSql -Kind granted -AppId $AppId))) -split '\|'
            if ($w[0] -cne 'granted') { throw ('{0}: that support access is given again does not read back. Nothing was given; run this again' -f $db) }
            Show 'recorded' ("{0}: support access is given again since {1}" -f $db, $w[1])
        }
        if (-not $WhatIfPreference) { & $wdAudit ('support access given again by the customer: {0}' -f $Level) $Level 'the customer gave support access again' }
    }
}

# ---- 1. Key Vault ----
$kvNames = @(@([string]$global:SI_KeyVaultName) | Where-Object { $_ })
# the install's settings not readable (-Remove): the vaults of its resource group
if (-not $kvNames.Count -and $instWhy -and $ResourceGroupName) { $kvNames = @(Get-SIArmResource -ResourceType 'Microsoft.KeyVault/vaults' -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue | Where-Object { $_ } | ForEach-Object { [string]$_.Name } | Where-Object { $_ }) }
if ($spGone) { Show 'gone' 'the app is deleted in Entra: its Azure roles, group membership and ownerships are gone with it -- its users in the databases are removed here' }
elseif ($kvNames.Count) { foreach ($kvName in $kvNames) {
    $kv = Get-SIKeyVault -VaultName $kvName -ErrorAction SilentlyContinue
    if (-not $kv) { Show 'MISSING' "Key Vault $kvName not found"; $failed++ }
    else {
        $want = if ($Level -eq 'setup') { 'Key Vault Secrets Officer' } else { 'Key Vault Reader' }
        foreach ($role in 'Key Vault Secrets Officer', 'Key Vault Reader') {
            $have = @(Get-SIAzRoleAssignment -ObjectId $sp.id -Scope $kv.ResourceId -RoleDefinitionName $role -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq $kv.ResourceId })
            $should = (-not $Remove) -and $role -eq $want
            if ($should -and -not $have.Count) {
                if ($PSCmdlet.ShouldProcess("$role on $kvName", 'grant')) {
                    try { New-SIRoleAssignment -ObjectId $sp.id -Scope $kv.ResourceId -RoleDefinitionName $role -PrincipalType ServicePrincipal | Out-Null; Show 'granted' "$role on $kvName" }
                    # #564: the write's own error is kept; the hand-over is a portal path (a customer has no az CLI)
                    catch { $failed++; Show 'FAILED' ("$role on $kvName -- " + $_.Exception.Message); $tasks.Add(('# Azure role "{1}" on "{2}" for the Invardia support app ({0}) -- Azure portal: Key vaults > {3} > Access control (IAM) > Add > Add role assignment > {1}' -f $sp.id, $role, $kv.ResourceId, $kvName)) }
                } else { Show 'plan' "grant $role on $kvName" }
            } elseif ($Remove -and $have.Count) {
                if ($PSCmdlet.ShouldProcess("$role on $kvName", 'remove')) {
                    try { Remove-SIRoleAssignment -ObjectId $sp.id -Scope $kv.ResourceId -RoleDefinitionName $role | Out-Null; Show 'removed' "$role on $kvName" }
                    catch { $failed++; Show 'FAILED' ("remove $role on $kvName -- " + $_.Exception.Message); $tasks.Add(('# remove Azure role "{1}" on "{2}" from the Invardia support app ({0}) -- Azure portal: Key vaults > {3} > Access control (IAM) > Role assignments > {1} > Remove' -f $sp.id, $role, $kv.ResourceId, $kvName)) }
                } else { Show 'plan' "remove $role on $kvName" }
            } elseif ($should) { Show 'present' "$role on $kvName" }
            # #1832: another level never takes a right away -- said, with how the customer ends it
            elseif ($have.Count) { Show 'kept' "$role on $kvName (from another level; to end it: run this with -Remove, then again at the level you want)" }
        }
    }
} } elseif ($instWhy) { $failed++; Show 'UNKNOWN' 'the install''s Key Vault is not known: give -ResourceGroupName, or take the role of the app away in the Azure portal (Key vault > Access control (IAM))' }
else { Show 'skipped' 'no Key Vault in this install (SI_KeyVaultName)' }

# ---- 2. Pro database(s) ----
# 3.1.121: -Remove names what it could not look at: an install record that is not readable, or names no identity database
if ($Remove -and -not ([string]$inst.Settings['SI_LedgerDatabase']).Trim()) {
    $failed++; Show 'UNKNOWN' 'the identity database: the install record could not be read or does not name it -- the support user in it was not looked for'
    $tasks.Add(('# SQL server {0}: run this again when the install record names the identity database, or drop the user of the application {1} in that database as the SQL Entra admin' -f $sqlServer, $AppId))
}
if ($sqlServer -and $dbs.Count) {
    $short = $sqlServer.Split('.')[0]
    $srv = @(Get-SIArmResource -ResourceType 'Microsoft.Sql/servers' -Name $short -ErrorAction SilentlyContinue)[0]
    $admin = $null
    if ($srv) { try { $admin = (Invoke-SIAzRestMethod -Method GET -Path ($srv.ResourceId + '/administrators/ActiveDirectory?api-version=2021-11-01')).Content | ConvertFrom-Json } catch { } }
    $sid = '0x' + ((([guid]$AppId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
    # #1151 SEC-01 (framework SECAUDIT-1a) and SQLADMIN-SUPPORT-NEVER-1: NO standing db_owner, for nobody's word.
    # The user itself (WITHOUT db_owner) and its read-only role come from the support grant's admin steps in 2b below.
    # The DROP below runs ONLY with -Remove: the customer's own off-switch.
    if ($Remove) {
        # one statement in one database, one answer: the drop below and the read-back at the end
        $userSql = $wdRun
        $userCheckSql = "SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $sid AND principal_id > 4) THEN 'present' WHEN HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION') = 1 OR HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER ANY USER') = 1 THEN 'gone' ELSE 'hidden' END;"
        foreach ($db in $dbs) {
            $sql = Get-SISupportUserDropSql -Sid $sid
            if (-not $PSCmdlet.ShouldProcess("$db on $sqlServer", 'drop the support user')) { Show 'plan' ("{0}: drop the support user" -f $db); continue }
            try {
                # its open sessions end too: a session goes on with what it had when it signed in
                $r = Remove-SISupportUserNow -Run { param($s) & $userSql $db $s } -Sid $sid
                $left = Get-SISupportSessionLeftText $r
                if ($left) { $failed++; Show 'FAILED' ("{0}: support user {1}, but {2}" -f $db, $r.State, $left); $tasks.Add(("# database {0}: run this script again with -Remove as the SQL Entra admin: it ends the sessions that are open" -f $db)) }
                else { Show $r.State ("{0}: support user{1}" -f $db, $(if ($r.Ended) { ", and {0} open session(s) of it ended" -f $r.Ended } else { '' })) }
            } catch {
                $failed++; Show 'FAILED' ("{0}: {1}" -f $db, $_.Exception.Message)
                $tasks.Add(("-- as the SQL Entra admin, in database {0}:`n{1}" -f $db, $sql))
            }
        }
        # the signed read-only support queries: their job's own user in the install's database (an update makes it again once
        # support access is given again)
        $rdDb = [string]$inst.Database; $rdUser = 'id-si-support-read'
        if (-not $PSCmdlet.ShouldProcess("$rdDb on $sqlServer", "drop the user of the support queries ($rdUser)")) { Show 'plan' ("{0}: drop the user of the support queries ({1})" -f $rdDb, $rdUser) }
        else {
            # its id from Azure: a run before this one may have dropped the user and left a session, and only the id finds that
            $rdSid = ''
            try {
                $rdId = @(Get-SIArmResource -ResourceType 'Microsoft.ManagedIdentity/userAssignedIdentities' -Name $rdUser -ErrorAction SilentlyContinue)
                if ($rdId.Count -eq 1) { $rdSid = '0x' + ((([guid][string]((Invoke-SIAzRestMethod -Method GET -Path ($rdId[0].ResourceId + '?api-version=2023-01-31')).Content | ConvertFrom-Json).properties.clientId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '') }
            } catch { $rdSid = '' }
            try {
                $r = Remove-SISupportUserNow -Run { param($s) & $userSql $rdDb $s } -UserName $rdUser -KnownSid $rdSid
                $rdNow = $r.State; $left = Get-SISupportSessionLeftText $r
                if ($rdNow -notin 'removed', 'absent') { throw 'it is still there' }
                # no user and no such identity found: nothing to take away, but no proof about a session either
                if ($rdNow -eq 'absent' -and -not $rdSid -and $r.Left -lt 0) { Show $rdNow ("{0}: the user of the support queries ({1}); {2}" -f $rdDb, $rdUser, $left) }
                elseif ($left) { throw ('{0}, but {1}' -f $rdNow, $left) }
                else { Show $rdNow ("{0}: the user of the support queries ({1}); support can read nothing through them" -f $rdDb, $rdUser) }
            } catch { $failed++; Show 'FAILED' ("{0}: the user of the support queries ({1}) -- {2}" -f $rdDb, $rdUser, ($_.Exception.Message -split "`n")[0]); $tasks.Add(("# database {0}: run this script again with -Remove as the SQL Entra admin" -f $rdDb)) }
        }
    }
    # (a) membership of the server's Entra admin GROUP: NEVER added (SQLADMIN-SUPPORT-NEVER-1), taken
    # away ONLY by -Remove. Without it, it is only READ: a standing membership still there is said, with who
    # removes it (the update never adds it; Invardia support's Remove-SISupportStandingAccess takes it away). The server's
    # own Entra admin (the group) is never changed here.
    if ($admin -and $admin.properties -and -not $spGone) {
        $isGroup = ([string]$admin.properties.administratorType -eq 'ActiveDirectory') -and $admin.properties.sid
        $grpId = [string]$admin.properties.sid
        $grp = $null; if ($isGroup) { try { $grp = Invoke-Graph Get "https://graph.microsoft.com/v1.0/groups/${grpId}?`$select=id,displayName" $null } catch { } }
        if ($grp) {
            # asked from the MEMBER's side: a plain /members listing leaves service principals out for many callers
            # (seen live 2026-10-03), which would read a real member as missing
            $member = $false; try { $member = @((Invoke-Graph Post "https://graph.microsoft.com/v1.0/directoryObjects/$($sp.id)/checkMemberGroups" @{ groupIds = @([string]$grp.id) }).value) -contains [string]$grp.id } catch { }
            if (-not $Remove) {
                if ($member) { Show 'standing' ("still a STANDING member of the SQL admin group {0} (an earlier release) -- not added again; Invardia support removes it (Remove-SISupportStandingAccess) once the just-in-time grant reads back" -f $grp.displayName) }
                else { Show 'ok' ("not a member of the SQL admin group {0} -- admin only just in time" -f $grp.displayName) }
            }
            elseif ($Remove -and $member) {
                if ($PSCmdlet.ShouldProcess("group $($grp.displayName)", 'remove member')) {
                    try { Invoke-Graph Delete "https://graph.microsoft.com/v1.0/groups/$($grp.id)/members/$($sp.id)/`$ref" $null | Out-Null; Show 'removed' "member of $($grp.displayName)" }
                    catch { $failed++; Show 'FAILED' "remove from $($grp.displayName)"; $tasks.Add(("# Entra admin center: Groups -> {0} -> Members -> remove '{1}'" -f $grp.displayName, $sp.displayName)) }
                } else { Show 'plan' "remove from the SQL admin group $($grp.displayName)" }
            }
            # SUPPORT-SQL-JIT-1 (3.1.82, PIM's security review): the APPLICATION owners are checked below -- the SQL admin GROUP's
            # owners and the Support app's PIM-for-Groups assignments / eligibilities on it are checked HERE: a Support app that
            # owns the group, or may activate itself into it, could add itself back. Read always; taken off (read back) with
            # -Remove; otherwise named with who removes it. Unreadable = NOT KNOWN, never "none".
            $siGsGraph = { param([string]$m, [string]$u, $b) Invoke-Graph $m $u $b }
            $gs = Get-SISupportGroupStanding -Graph $siGsGraph -GroupId ([string]$grp.id) -SpId ([string]$sp.id)
            if (-not $gs.Known) { Show 'unknown' ("the Support app's owner / PIM-for-Groups hold on {0} could not be read ({1}) -- NOT known, not 'none'" -f $grp.displayName, (@($gs.Unread) -join '; ')) }
            if (@($gs.Standing).Count) {
                $names = (@($gs.Standing | ForEach-Object { if ($_.Kind -eq 'owner') { 'direct owner' } elseif ($_.Kind -eq 'eligibility') { 'PIM eligibility (' + $_.AccessId + ')' } elseif ($_.Kind -like 'pending-*') { 'pending PIM request (' + $_.AccessId + ')' } else { 'PIM assignment without end or over 8 hours (' + $_.AccessId + ')' } }) -join ', ')
                if ($Remove) {
                    if ($PSCmdlet.ShouldProcess("group $($grp.displayName)", "remove the Support app's standing hold ($names)")) {
                        $gr = Remove-SISupportGroupStanding -Graph $siGsGraph -GroupId ([string]$grp.id) -SpId ([string]$sp.id) -State $gs -GroupName ([string]$grp.displayName) -Sleep { param($s) Start-Sleep -Seconds $s }
                        if ($gr.Ok) { Show 'removed' ("the Support app's hold on {0}: {1} (read back)" -f $grp.displayName, $names) }
                        else {
                            $failed++; Show 'FAILED' ("the Support app's hold on {0} is not proven gone ({1})" -f $grp.displayName, $gr.State)
                            foreach ($s in @($gr.Support)) { $tasks.Add(('# {0}' -f $s)) }
                            if (-not @($gr.Support).Count) { $tasks.Add(("# Entra admin center: Groups -> {0} -> Owners / Privileged Identity Management -> remove '{1}'" -f $grp.displayName, $sp.displayName)) }
                        }
                    } else { Show 'plan' ("remove the Support app's hold on {0}: {1}" -f $grp.displayName, $names) }
                } else { Show 'standing' ("the Support app holds {0} on the SQL admin group {1} -- it could add itself back; run this with -Remove, or Invardia support removes it (Remove-SISupportStandingAccess)" -f $names, $grp.displayName) }
            } elseif ($gs.Known) { Show 'ok' ("no owner, no PIM-for-Groups assignment or eligibility of the Support app on {0}" -f $grp.displayName) }
        }
    }
} else { Show 'skipped' 'no Pro database in this install' }

# ---- 2b. THE JUST-IN-TIME SUPPORT GRANT (#1021; framework SECAUDIT-1a) ----
# This script IS the customer's consent: its level is recorded in each product database (cfg.SupportConsent, Source
# customer), with the Support app's standing READ-ONLY role and the signed procedures the support grant job opens and closes
# its access through -- at most at this level, for at most 8 hours. Plus its ONE Azure role for the support grant: Storage
# Queue Data Message Sender on the queue si-support-requests (#1154: the queue starts the job; no right on the job is given
# -- one an earlier release gave is kept, #1832). Nothing of the access above is changed here. -Remove takes the consent and the role away.
# #1151 SEC-01: the tables, the signed procedures and the Support app's read-only user are put in place HERE first, by the
# support grant's own admin steps (engine\pro-settings\SI-SupportGrantSql.ps1 -- shipped in both editions, the release's own
# procedure text), then the consent, then the read-back.
if ($sqlServer -and $dbs.Count) {
    $sgTok = Get-Token 'https://database.windows.net/'
    $AppId = ([guid]$AppId).ToString()
    $sgRun = {
        # -Row: the first row (a read-back), else one scalar
        param([string]$Db, [string]$Sql, [switch]$Row)
        if (-not $Row) { return (& $wdRun $Db $Sql) }   # a write: see section 0
        $cn = New-Object System.Data.SqlClient.SqlConnection("Server=tcp:$sqlServer,1433;Database=$Db;Encrypt=True;Connect Timeout=30;")
        $cn.AccessToken = $sgTok; $cn.Open()
        try {
            $c = $cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 0
            $t = New-Object System.Data.DataTable; $t.Load($c.ExecuteReader()); if ($t.Rows.Count) { $t.Rows[0] } else { $null }
        } finally { $cn.Dispose() }
    }
    # #1151 SEC-01: THE JUST-IN-TIME PATH ITSELF, in each product database, BEFORE the consent -- the support grant's admin
    # steps (Get-SISupportGrantAdminSteps: schema = its tables and four procedures; user = the Support app's own user WITHOUT
    # db_owner, in the read-only role si_support_read; sign = the procedures signed, key removed; grants = the engine may run
    # them), the same steps the database setup job and the guided install run. Each only ADDS; nothing is removed. The
    # consent follows (below), then the READ-BACK.
    if (-not $Remove) {
        $sgUser = if ([string]$sp.displayName) { [string]$sp.displayName } else { 'invardia-support-app' }
        foreach ($db in $dbs) {
            $steps = @(Get-SISupportGrantAdminSteps -ClientId $AppId -UserName $sgUser -Level '' -By 'Grant-SISupportAccess')
            if (-not $PSCmdlet.ShouldProcess("$db on $sqlServer", 'the just-in-time support grant: tables, signed procedures, the Support app''s own user in the read-only role (no db_owner)')) {
                Show 'plan' ("{0}: the just-in-time support grant -- {1} (the Support app's own user in the read-only role {2}; no db_owner, no group)" -f $db, ((@($steps | ForEach-Object Step)) -join ', '), (Get-SISupportGrantContract).ReadRole); continue
            }
            foreach ($st in $steps) {
                try { $null = & $sgRun $db $st.Sql }
                catch { $failed++; Show 'FAILED' ("{0}: the support grant step {1} -- {2}" -f $db, $st.Step, $_.Exception.Message); $tasks.Add(("-- as the SQL Entra admin, in database {0} (the support grant step {1}): run setup\Grant-SISupportAccess.ps1 again, or ask Invardia support for its support grant install step (Install-SISupportGrantProcedure)" -f $db, $st.Step)); break }
            }
        }
    }
    foreach ($db in $dbs) {
        if ($Remove) {
            if (-not $PSCmdlet.ShouldProcess("$db on $sqlServer", 'remove the consent to the support grant')) { Show 'plan' ("{0}: remove the consent to the support grant" -f $db); continue }
            # the SAME lock the signed open takes before it reads the consent: a removal and an open never cross. Then it is read back.
            $rmSql = @'
SET XACT_ABORT ON;
DECLARE @lk int;
BEGIN TRANSACTION;
EXEC @lk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
IF @lk < 0 THROW 51805, N'support access is being opened or closed right now, and it was not finished within 60 seconds. The consent was NOT taken away: run this again', 1;
IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL DELETE FROM cfg.SupportConsent WHERE Id = 1;
COMMIT TRANSACTION;
IF OBJECT_ID(N'cfg.SupportConsent') IS NULL SELECT N'removed';
ELSE SELECT CASE WHEN EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1) THEN N'still there' ELSE N'removed' END;
'@
            try {
                $rmNow = [string](& $sgRun $db $rmSql)
                if ($rmNow -cne 'removed') { throw 'the consent is still there when it is read back. Run this again' }
                Show 'removed' ("{0}: the consent to the support grant (read back: it is gone)" -f $db)
            }
            catch { $failed++; Show 'FAILED' ("{0}: remove the consent -- {1}" -f $db, $_.Exception.Message); $tasks.Add(("-- as the SQL Entra admin, in database {0}:`n{1}" -f $db, $rmSql)) }
            continue
        }
        # the Support app in the standing READ-ONLY role where the database has it (the role and its rights -- metadata, health and
        # query plans, no data -- are made by the support grant's own install step), and the consent at this level where the database
        # carries cfg.SupportConsent. #1093: the consent's statements are dynamic SQL, so the batch compiles in a database that
        # does not carry the table yet -- the identity ledger of a new install, whose support grant tables come right after
        # this script (setup\_shared\SI-SupportConsentSql.ps1)
        if (-not $PSCmdlet.ShouldProcess("$db on $sqlServer", "the read-only role and the consent ($Level)")) { Show 'plan' ("{0}: the read-only role si_support_read and the consent to the support grant ({1})" -f $db, $Level); continue }
        $sgRes = Invoke-SISupportGrantDatabase -Run $sgRun -Database $db -Sid $sid -AppId $AppId -Level $Level
        if ($sgRes.State -eq 'ok') { Show 'ok' $sgRes.Text }
        else { $failed++; Show 'FAILED' $sgRes.Text; $tasks.Add(("-- as the SQL Entra admin, in database {0}:`n{1}" -f $db, $sgRes.Sql)) }
        # THE READ-BACK (read only): the just-in-time path is there and works -- tables, this release's procedures signed (key
        # removed, signer in db_owner), the Support app's own user in the read-only role, the consent, the engine may run them
        try {
            $sgState = ConvertFrom-SISupportGrantState -Row (& $sgRun $db (Get-SISupportGrantStateSql -ClientId $AppId) -Row)
            # the engine's EXECUTE in a database other than the Pro one, and its right on the claim of a signed request, come from the
            # database setup job's next run (its role si_engine there) -- said, not a failure of this script (a signed open works without)
            $hard = @($sgState.Lines | Where-Object { $_ -notmatch '^the engine \(si_engine\) (may EXECUTE|may not run cfg\.SupportChangeClaim)' })
            if ($sgState.Ok) { Show 'ok' ("{0}: the just-in-time support grant is in place (read back: 4 procedures signed, the read-only role, consent {1})" -f $db, $sgState.Consent) }
            elseif (-not $hard.Count) { Show 'note' ("{0}: the just-in-time support grant is in place; {1} -- the database setup job grants it on its next run" -f $db, ($sgState.Lines -join '; ')) }
            else { $failed++; Show 'FAILED' ("{0}: the just-in-time support grant does not read back -- {1}" -f $db, ($sgState.Lines -join '; ')) }
            # SHOWPLAN on the read-only role (owner 2026-11-27): a note only, never a failure
            foreach ($nt in @($(if ($sgState -and $sgState.PSObject.Properties['Notes']) { $sgState.Notes }) | Where-Object { $_ })) { Show 'note' ("{0}: {1}" -f $db, $nt) }
        } catch { $failed++; Show 'FAILED' ("{0}: the just-in-time support grant could not be read back -- {1}" -f $db, $_.Exception.Message) }
    }
    # the two Azure roles, each on its ONE resource
    $sgRg = [string]$global:SI_Bootstrap_ResourceGroupName
    $sgAcct = [string]$global:SI_StorageAccount
    $sgScopes = @()
    $sgStores = @()
    if ($sgAcct -and -not $spGone) { $sgStores = @(@(Get-SIArmResource -ResourceType 'Microsoft.Storage/storageAccounts' -Name $sgAcct -ErrorAction SilentlyContinue) | Where-Object { $_ } | Select-Object -First 1) }
    elseif ($instWhy -and $ResourceGroupName -and -not $spGone) { $sgStores = @(@(Get-SIArmResource -ResourceType 'Microsoft.Storage/storageAccounts' -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue) | Where-Object { $_ }) }
    foreach ($a in $sgStores) {
        $sgScopes += [pscustomobject]@{ Role = 'Storage Queue Data Message Sender'; Scope = ($a.ResourceId + '/queueServices/default/queues/si-support-requests'); Keep = $true }
        # the signed read-only support queries: the updater gives this right at the agreed level; only -Remove takes it away here
        if ($Remove) { $sgScopes += [pscustomobject]@{ Role = 'Storage Queue Data Message Sender'; Scope = ($a.ResourceId + '/queueServices/default/queues/si-support-query'); Keep = $true } }
    }
    # #1154 (framework §5.5): the job is STARTED BY ITS QUEUE -- no right on it is ever given. #1832: a start right an earlier
    # release gave (Container Apps Jobs Operator) is KEPT; only -Remove, the customer's off-switch, takes it away.
    $j = @(Get-SIArmResource -ResourceType 'Microsoft.App/jobs' -Name 'caj-si-support-grant' -ErrorAction SilentlyContinue)[0]
    if ($j -and -not $spGone) { $sgScopes += [pscustomobject]@{ Role = 'Container Apps Jobs Operator'; Scope = [string]$j.ResourceId; Keep = $false } }
    foreach ($s in $sgScopes) {
        $have = @(Get-SIAzRoleAssignment -ObjectId $sp.id -Scope $s.Scope -RoleDefinitionName $s.Role -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Scope).TrimEnd('/') -ieq $s.Scope.TrimEnd('/') })
        if (-not $s.Keep) {
            if (-not $have.Count) { Show 'ok' ("no {0} on {1} -- support asks through its queue only" -f $s.Role, ($s.Scope -split '/')[-1]); continue }
            if (-not $Remove) { Show 'kept' ("{0} on {1} (an earlier release gave it; -Remove takes it away)" -f $s.Role, ($s.Scope -split '/')[-1]); continue }
            if ($PSCmdlet.ShouldProcess("$($s.Role) on $(($s.Scope -split '/')[-1])", 'remove (support asks through its queue only)')) {
                try { Remove-SIRoleAssignment -ObjectId $sp.id -Scope $s.Scope -RoleDefinitionName $s.Role | Out-Null; Show 'removed' ("{0} on {1} -- support asks through its queue only" -f $s.Role, ($s.Scope -split '/')[-1]) }
                catch { $failed++; Show 'FAILED' ("remove {0} -- {1}" -f $s.Role, $_.Exception.Message); $tasks.Add(('# remove Azure role "{0}" on "{1}" from the Invardia support app ({2}) -- Azure portal: the job > Access control (IAM) > Role assignments > {0} > Remove' -f $s.Role, $s.Scope, $sp.id)) }
            } else { Show 'plan' ("remove {0} on {1}" -f $s.Role, ($s.Scope -split '/')[-1]) }
            continue
        }
        if (-not $Remove -and -not $have.Count) {
            if ($PSCmdlet.ShouldProcess("$($s.Role) on $(($s.Scope -split '/')[-1])", 'grant')) {
                try { New-SIRoleAssignment -ObjectId $sp.id -Scope $s.Scope -RoleDefinitionName $s.Role -PrincipalType ServicePrincipal | Out-Null; Show 'granted' ("{0} on {1}" -f $s.Role, ($s.Scope -split '/')[-1]) }
                catch { $failed++; Show 'FAILED' ("{0} on {1} -- {2}" -f $s.Role, ($s.Scope -split '/')[-1], $_.Exception.Message); $tasks.Add(('# Azure role "{0}" on "{1}" for the Invardia support app ({2}) -- Azure portal: the resource > Access control (IAM) > Add > Add role assignment > {0}' -f $s.Role, $s.Scope, $sp.id)) }
            } else { Show 'plan' ("grant {0} on {1}" -f $s.Role, ($s.Scope -split '/')[-1]) }
        } elseif ($Remove -and $have.Count) {
            if ($PSCmdlet.ShouldProcess("$($s.Role) on $(($s.Scope -split '/')[-1])", 'remove')) {
                try { Remove-SIRoleAssignment -ObjectId $sp.id -Scope $s.Scope -RoleDefinitionName $s.Role | Out-Null; Show 'removed' ("{0} on {1}" -f $s.Role, ($s.Scope -split '/')[-1]) }
                catch { $failed++; Show 'FAILED' ("remove {0} -- {1}" -f $s.Role, $_.Exception.Message) }
            } else { Show 'plan' ("remove {0} on {1}" -f $s.Role, ($s.Scope -split '/')[-1]) }
        } elseif (-not $Remove) { Show 'present' ("{0} on {1}" -f $s.Role, ($s.Scope -split '/')[-1]) }
    }
}

# ---- 3. owner of SI's app registrations ----
$apps = @(@([string]$global:SI_SPN_AppId, $ManagementAppId) | Where-Object { $_ -and -not $spGone } | Select-Object -Unique)
if (-not $apps.Count -and -not $spGone) { Show 'skipped' 'no SI app registration in this install (managed identity, no web app id given)' }
foreach ($a in $apps) {
    $app = $null; try { $app = Invoke-Graph Get "https://graph.microsoft.com/v1.0/applications(appId='$a')?`$select=id,displayName" $null } catch { }
    if (-not $app) {
        if ($Remove) { $failed++; Show 'MISSING' "app registration $a (not found, or this account cannot read it)" }
        else { Show 'skipped' "app registration $a could not be read -- its owners are not checked (nothing is added by default)" }
        continue
    }
    $owner = $false; try { $owner = @((Invoke-Graph Get "https://graph.microsoft.com/v1.0/applications/$($app.id)/owners?`$select=id" $null).value | Where-Object { $_.id -eq $sp.id }).Count -gt 0 } catch { }
    # #1022 / #1151 SEC-01 (owner 2026-10-31): the Support app is never made an owner; -Remove takes it away; the updater's owner step moves the sign-in app to the install's own updater
    if (-not $Remove) {
        if ($owner) { Show 'standing' ("still an OWNER of {0} (an earlier release) -- not added again; -Remove, or the update's owner step, takes it away" -f $app.displayName) }
        else { Show 'ok' ("not an owner of {0}" -f $app.displayName) }
    }
    elseif ($Remove -and $owner) {
        if ($PSCmdlet.ShouldProcess("app $($app.displayName)", 'remove owner')) {
            try { Invoke-Graph Delete "https://graph.microsoft.com/v1.0/applications/$($app.id)/owners/$($sp.id)/`$ref" $null | Out-Null; Show 'removed' "owner of $($app.displayName)" }
            catch { $failed++; Show 'FAILED' "remove owner of $($app.displayName)"; $tasks.Add(("# Entra admin center: App registrations -> {0} -> Owners -> remove '{1}'" -f $app.displayName, $sp.displayName)) }
        } else { Show 'plan' "remove as owner of $($app.displayName)" }
    }
}

# ---- 4. -Remove: read back, per database, whether the support user is gone ----
if ($Remove -and $sqlServer -and $dbs.Count -and -not $WhatIfPreference) {
    $readUser = { param([string]$Database) & $userSql $Database $userCheckSql }
    foreach ($db in $dbs) {
        $back = Get-SupportUserReadBack -Read $readUser -Database $db
        Show $back.State $back.Text
        if (-not $back.Ok) { $failed++ }
    }
}

if ($failed) {
    Write-Warning ('{0} item(s) not done. For someone with the rights:' -f $failed)
    foreach ($t in $tasks) { Write-Host ('  ' + $t) -ForegroundColor Yellow }
    exit 1
}
Write-Host '  Done.' -ForegroundColor Green
exit 0
} finally { Stop-SIScriptRun -Run $siRun }
