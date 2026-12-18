#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight -- the Invardia Support app's database access: a STANDING READ-ONLY user, admin ONLY JUST IN TIME
    (framework SECAUDIT-1a; owner 2026-11-04 point 3, and 2026-11-25: "the old support scripts can only give just-in-time
    access, never permanent").

.DESCRIPTION
    The Support app (the install answer supportAppId: an Entra application in the customer's tenant, created and
    consented to by the customer) runs the product's setup scripts for the customer later, through a recorded support
    session.

    WHAT IT HOLDS STANDING -- the only thing any install, update, repair or private-network path gives it:
      * ITS OWN CONTAINED DATABASE USER in each product database (the Pro database, the identity ledger, the data database
        where the install has one), made from the application's CLIENT id without a directory lookup --
            CREATE USER [<name>] WITH SID = 0x<the client id's 16 bytes, [guid]::ToByteArray() order, as hex>, TYPE = E
        -- in the read-only role si_support_read (VIEW DEFINITION + VIEW DATABASE STATE + SHOWPLAN: metadata, health and
        query plans, no data);
      * with the support grant's tables, its four SIGNED procedures and the customer's consent next to it (engine\
        pro-settings\SI-SupportGrantSql.ps1, Get-SISupportGrantAdminSteps -- the one source of those steps).
    ADMIN ONLY JUST IN TIME: more than read-only comes only through the signed support grant procedures (the support grant
    job caj-si-support-grant, started through its queue), for at most 8 hours, at most at the level the customer consented
    to, and it closes by itself. The Support app is NEVER made a member of the SQL admin group and NEVER put in db_owner
    by an install, an update, a repair or the private-network move.

    THE STANDING-ADMIN FUNCTIONS of earlier releases (db_owner for its user, the SQL admin group, "ensure both") are GONE since
    3.1.99 (framework SQLADMIN-SUPPORT-NEVER-1: never a member, on nobody's word), with Grant-SISupportAccess
    -LegacyStandingAccess and Remove-SISupportStandingAccess -Rollback. A source scan test holds every path to that
    (tests\pester\SIv3-SupportStandingGuards.Tests.ps1).
    The generic add of a managed identity to the SQL admin group (id-si-sql, id-si-dbinit) is
    Set-SISqlAdminGroupMember -- never called for the Support app.

    The UPDATE never adds anything for the Support app; it only takes the standing db_owner of an earlier release off where
    the just-in-time path reads back (setup\_shared\SI-SupportStandingUpdate.ps1). The heartbeat REPORTS the state, read only
    (engine\_shared\SI-SupportSqlAccess.ps1, which is also the one home of the SID and the read statements -- loaded below).
    Every function takes its outside calls as script blocks, so the tests run them offline:
        -Graph { param([string]$Method, [string]$Uri, $Body) }   Microsoft Graph; returns the answer, throws on a refusal
        -Sql   { param([string]$Database, [string]$Query) }      ONE scalar from that database; throws on a refusal
#>

# cfg.InstallState 'SupportApp' = the Support app's client id, so the heartbeat (which has no install answers) knows which
# application this is about. (The name is written out in each function: a file loaded from inside a function must not
# depend on a value of its own script scope.)

# the SID, the read of its user, the record's read, the service principal and the member-side membership check
. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-SupportSqlAccess.ps1'))
# #1092: a member added right after its group was made waits out Entra replication, then is read back
. ([IO.Path]::Combine($PSScriptRoot, 'SI-GroupMemberAdd.ps1'))

# ======================================================================================================================
# THE STANDING ACCESS EVERY PATH GIVES (SECAUDIT-1a): its own user in the read-only role si_support_read -- nothing more.
# ======================================================================================================================

function Get-SISupportAppReadOnlyAccessSql {
    <# PURE, SELF-CONTAINED (the support SQL job carries it word for word). The statements that give the Support app its
       own database user (by SID -- no directory lookup; an existing user with that SID is reused whatever its name) in the
       read-only role si_support_read (made when the database has none: VIEW DEFINITION + VIEW DATABASE STATE + SHOWPLAN --
       metadata, health and query plans, no data; the three are granted on every run, so a role made before SHOWPLAN
       (owner 2026-11-27) gains it here). The same right as the support grant's 'user' step (engine\pro-settings\SI-SupportGrantSql.ps1).
       NEVER db_owner, never any other role: it only ADDS the user and that one membership. Ends with ONE value:
       '<user>|<db_owner 1/0>|<si_support_read 1/0>' (a db_owner of an earlier release is READ, never changed here). #>
    param([Parameter(Mandatory)][string]$UserName, [Parameter(Mandatory)][string]$ClientId)
    $sid = '0x' + ((([guid]$ClientId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
    $un = $UserName.Replace(']', ']]').Replace("'", "''"); $uq = $UserName.Replace("'", "''")
    $has = { param($r) "CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = u.principal_id AND r.name = N'$r') THEN N'1' ELSE N'0' END" }
    @"
DECLARE @s nvarchar(400);
DECLARE @n sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $sid AND principal_id > 4 AND type NOT IN ('R', 'A', 'C', 'K'));
IF @n IS NULL BEGIN EXEC (N'CREATE USER [$un] WITH SID = $sid, TYPE = E'); SET @n = N'$uq'; END
IF DATABASE_PRINCIPAL_ID(N'si_support_read') IS NULL EXEC (N'CREATE ROLE [si_support_read] AUTHORIZATION [dbo]');
GRANT VIEW DEFINITION TO [si_support_read];
GRANT VIEW DATABASE STATE TO [si_support_read];
GRANT SHOWPLAN TO [si_support_read];
IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'si_support_read') AND m.member_principal_id = DATABASE_PRINCIPAL_ID(@n))
BEGIN SET @s = N'ALTER ROLE [si_support_read] ADD MEMBER ' + QUOTENAME(@n) + N';'; EXEC (@s); END
SELECT ISNULL((SELECT TOP (1) u.name COLLATE DATABASE_DEFAULT + N'|' + $(& $has 'db_owner') + N'|' + $(& $has 'si_support_read')
    FROM sys.database_principals u WHERE u.sid = $sid AND u.principal_id > 4), N'') AS Value;
"@
}

function ConvertFrom-SISupportAppReadRoleAnswer {
    <# PURE, SELF-CONTAINED. '<user>|<db_owner 1/0>|<si_support_read 1/0>' (Get-SISupportAppReadRoleCheckSql,
       Get-SISupportAppReadOnlyAccessSql) -> @{ User; Owner; ReadOnly; Hidden }. '' = no user; '?' = Hidden. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = ([string]$Text).Trim()
    if ($t -eq '?') { return [pscustomobject]@{ User = ''; Owner = $false; ReadOnly = $false; Hidden = $true } }
    if (-not $t) { return [pscustomobject]@{ User = ''; Owner = $false; ReadOnly = $false; Hidden = $false } }
    $p = $t.Split('|')
    if ($p.Count -lt 3) { return [pscustomobject]@{ User = $p[0]; Owner = ($p.Count -gt 1 -and $p[1] -eq '1'); ReadOnly = $false; Hidden = $false } }
    $user = ($p[0..($p.Count - 3)]) -join '|'
    [pscustomobject]@{ User = $user; Owner = ($p[$p.Count - 2] -eq '1'); ReadOnly = ($p[$p.Count - 1] -eq '1'); Hidden = $false }
}

function Invoke-SISupportAppReadOnlyAccess {
    <#
        SECAUDIT-1a: the Support app's own database user in the READ-ONLY role si_support_read, in each of -Databases. READ
        FIRST: a database that already has it gets no statement. With -Apply a missing user / membership is made and READ
        BACK. NEVER db_owner, never the SQL admin group. A db_owner held from an earlier release is READ and said (Owner),
        never changed here (the update takes it off where the just-in-time path reads back; Invardia support's
        Remove-SISupportStandingAccess.ps1 otherwise). Never throws. SELF-CONTAINED apart from
        ConvertTo-SISqlSidFromClientId, ConvertFrom-SISupportAppReadRoleAnswer, Get-SISupportAppReadOnlyAccessSql and
        Get-SISupportAppRightHint (the support SQL job carries all of them). Returns one @{ Database; State; User; Owner; Detail }:
          present   it was there                      granted   made now, and read back
          missing   not there (-Apply not given, or made but not there when read back)
          failed    the statements were refused       unchecked the database could not be read / hides its users
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string[]]$Databases, [Parameter(Mandatory)][string]$ClientId,
          [string]$UserName, [switch]$Apply, [scriptblock]$Retry)
    $null = [guid]$ClientId
    if (-not $UserName) { $UserName = 'invardia-support-app' }
    $sid = ConvertTo-SISqlSidFromClientId -ClientId $ClientId
    $check = @"
SELECT ISNULL((SELECT TOP (1) u.name COLLATE DATABASE_DEFAULT + N'|' + CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = u.principal_id AND r.name = N'db_owner') THEN N'1' ELSE N'0' END
    + N'|' + CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = u.principal_id AND r.name = N'si_support_read') THEN N'1' ELSE N'0' END
    FROM sys.database_principals u WHERE u.sid = $sid AND u.principal_id > 4),
    CASE WHEN ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, N'VIEW DEFINITION'), 0) = 1 THEN N'' ELSE N'?' END) AS Value;
"@
    $ownerNote = { param($o) if ($o) { ' -- it STILL holds db_owner from an earlier release (not changed here; the update or Invardia support takes it off)' } else { '' } }
    foreach ($db in @($Databases | Where-Object { $_ } | Select-Object -Unique)) {
        $row = { param($s, $u, $o, $d) [pscustomobject]@{ Database = $db; State = $s; User = [string]$u; Owner = [bool]$o; Detail = [string]$d } }
        $have = $null; $readWhy = ''
        try { $have = ConvertFrom-SISupportAppReadRoleAnswer ([string](& $Sql $db $check)) }
        catch {
            $readWhy = [string]$_.Exception.Message
            if ($Retry) { try { $have = ConvertFrom-SISupportAppReadRoleAnswer ([string](& $Retry $db $check)); $readWhy = '' } catch { $readWhy = [string]$_.Exception.Message } }
        }
        if ($readWhy) { & $row 'unchecked' '' $false ('could not be checked: {0}' -f $readWhy); continue }
        if ($have.User -and $have.ReadOnly) { & $row 'present' $have.User $have.Owner ('its own database user is there, in the read-only role si_support_read' + (& $ownerNote $have.Owner)); continue }
        if (-not $Apply) {
            if ($have.Hidden) { & $row 'unchecked' '' $false 'could not be checked: this connection cannot see the database''s users (no VIEW DEFINITION)'; continue }
            & $row 'missing' $have.User $have.Owner ($(if ($have.User) { 'its own database user is there, but not in the read-only role si_support_read' } else { 'it has no database user of its own' }) + (& $ownerNote $have.Owner))
            continue
        }
        try {
            $now = ConvertFrom-SISupportAppReadRoleAnswer ([string](& $Sql $db (Get-SISupportAppReadOnlyAccessSql -UserName $UserName -ClientId $ClientId)))
            if ($now.User -and $now.ReadOnly) { & $row 'granted' $now.User $now.Owner ('its own database user was made in the read-only role si_support_read (no db_owner), and read back' + (& $ownerNote $now.Owner)) }
            else { & $row 'missing' $now.User $now.Owner 'the statements ran, but its own database user in the read-only role is not there when read back' }
        } catch { & $row 'failed' '' $false ('its own read-only database user could not be made: {0}{1}' -f $_.Exception.Message, (Get-SISupportAppRightHint -Message $_.Exception.Message -Kind database)) }
    }
}

function Get-SISupportAppWhoAmISql {
    <# PURE. READS ONLY. Who this connection is in the database, and whether it has the owner role: '<user>|1' or '<user>|0'. #>
    "SELECT USER_NAME() + N'|' + CAST(ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) AS nvarchar(4))"
}

function Get-SISupportAppSignedInName {
    <# PURE. Who a database says the Support app is, for the proof's sentence: "dbo" = let in through the server's admin
       group; any other name = its own database user. Both are its access (section 4.1b). #>
    param([AllowNull()][AllowEmptyString()][string]$User)
    if (([string]$User).Trim() -ieq 'dbo') { return 'dbo (through the server''s admin group)' }
    '{0} (its own database user)' -f [string]$User
}

function Get-SISupportAppRecordSql {
    <# PURE. Records the Support app's client id on the install (cfg.InstallState 'SupportApp'), so the heartbeat -- which
       has no install answers -- knows which application to report on. Nothing when the table is not there; nothing
       written when the value is already that. Ends with the recorded value as one scalar. #>
    param([Parameter(Mandatory)][string]$ClientId, [string]$By = 'setup')
    $id = ([guid]$ClientId).ToString(); $b = ([string]$By).Replace("'", "''")
    if ($b.Length -gt 200) { $b = $b.Substring(0, 200) }
    $name = 'SupportApp'
    @"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$name')
        INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$name', N'$id', N'$b');
    ELSE IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$name' AND Value = N'$id')
        UPDATE cfg.InstallState SET Value = N'$id', UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'$b' WHERE Name = N'$name';
END
SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$name'), N'') END;
"@
}

function Get-SISupportAppRightHint {
    <# PURE. Why a refused write was refused, in the words of the right it needs -- appended to "could not be added / made: ...".
       -Kind group: a member of the admin group (role-assignable: Privileged Role Administrator); database: CREATE USER +
       db_owner (the database owner role, or the server's admin group). '' when the error does not say it is a right. #>
    param([AllowNull()][AllowEmptyString()][string]$Message, [ValidateSet('group', 'database')][string]$Kind)
    if ([string]$Message -notmatch '(?i)Authorization_RequestDenied|Insufficient privileges|\b403\b|Forbidden|permission|not have permission|denied') { return '' }
    if ($Kind -eq 'group') { return ' -- adding a member to the database admin group (a role-assignable group) needs Privileged Role Administrator (or Global Administrator), which this identity does not hold' }
    ' -- making a database user and adding it to a database role needs the database owner role (or membership of the server''s admin group), which this identity does not hold'
}

function Set-SISqlAdminGroupMember {
    <#
        A service principal (an install's OWN managed identity: id-si-sql, id-si-dbinit -- never the Invardia Support app,
        SECAUDIT-1a) is a member of the database server's admin group: added when it is not (a member is never added twice,
        NOTHING IS EVER REMOVED) and READ BACK from the directory. Never throws.
        Returns @{ State; Detail }:  present | added | planned (-Apply not given) | failed (the add was refused: "the member
        could not be added: ...") | unchecked (the directory could not be asked, or the add was accepted but does not read back yet).
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$ServicePrincipalId,
          [switch]$Apply, [scriptblock]$Sleep, [int[]]$Waits = @(5, 10, 15, 30),
          # #1092: how long a "not found" answer to the add (a group made moments ago) is waited for, and where that is said
          [int]$LimitSeconds = 300, [scriptblock]$Print)
    $res = { param($s, $d) [pscustomobject]@{ State = $s; Detail = [string]$d } }
    $is = $false
    try { $is = Test-SISupportAppGroupMember -Graph $Graph -GroupId $GroupId -ServicePrincipalId $ServicePrincipalId }
    catch { return (& $res 'unchecked' ('could not be checked: the directory did not answer whether it is a member ({0})' -f $_.Exception.Message)) }
    if ($is) { return (& $res 'present' 'already a member') }
    if (-not $Apply) { return (& $res 'planned' 'not a member -- it would be added') }
    # #1092: a group made minutes ago (Set-SISqlAdminGroup) answers 404 "Resource 'Group_<id>' does not exist" until Entra
    # has replicated it -- that answer is waited for and the add tried again, up to a stated limit, then READ BACK
    # (setup\_shared\SI-GroupMemberAdd.ps1); only past the limit is it a failure
    $a = Invoke-SIGroupMemberAddRetry -What 'the member' -Sleep $Sleep -Print $Print -LimitSeconds $LimitSeconds -ReadBackWaits $Waits `
        -Add { & $Graph 'POST' ("https://graph.microsoft.com/v1.0/groups/$GroupId/members/`$ref") @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$ServicePrincipalId" } } `
        -Test { Test-SISupportAppGroupMember -Graph $Graph -GroupId $GroupId -ServicePrincipalId $ServicePrincipalId }
    switch ($a.State) {
        'added' { return (& $res 'added' $(if ($a.WaitedSeconds) { 'added after {0} s of Entra replication, and read back from the directory' -f $a.WaitedSeconds } else { 'added, and read back from the directory' })) }
        'unchecked' { return (& $res 'unchecked' $a.Detail) }
        'notfound' { return (& $res 'failed' $a.Detail) }
        default { return (& $res 'failed' ('the member could not be added: {0}{1}' -f $a.Error, (Get-SISupportAppRightHint -Message $a.Error -Kind group))) }
    }
}

