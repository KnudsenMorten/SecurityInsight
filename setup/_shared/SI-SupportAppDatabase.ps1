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
       metadata, health and query plans; since 3.1.129 the database setup job adds five columns of cfg.Setting, no other table data; the three are granted on every run, so a role made before SHOWPLAN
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
-- #1775: nothing is made while this database's marker says the support level is None (no Invardia access)
-- (the table is in the main database only: whether it is there and what it says are TWO statements -- in one, a database
-- without the table refuses the whole batch and the user is never made)
DECLARE @levelNone bit = 0;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportConsentPortal' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, N'`$.level') = N'none') SET @levelNone = 1;
IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL IF EXISTS (SELECT 1 FROM cfg.SupportWithdrawal WHERE Kind = N'withdrawn' AND Id = (SELECT MAX(Id) FROM cfg.SupportWithdrawal)) SET @levelNone = 1;
IF @levelNone = 0
BEGIN
IF @n IS NULL BEGIN EXEC (N'CREATE USER [$un] WITH SID = $sid, TYPE = E'); SET @n = N'$uq'; END
IF DATABASE_PRINCIPAL_ID(N'si_support_read') IS NULL EXEC (N'CREATE ROLE [si_support_read] AUTHORIZATION [dbo]');
GRANT VIEW DEFINITION TO [si_support_read];
GRANT VIEW DATABASE STATE TO [si_support_read];
GRANT SHOWPLAN TO [si_support_read];
IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'si_support_read') AND m.member_principal_id = DATABASE_PRINCIPAL_ID(@n))
BEGIN SET @s = N'ALTER ROLE [si_support_read] ADD MEMBER ' + QUOTENAME(@n) + N';'; EXEC (@s); END
END
SELECT ISNULL((SELECT TOP (1) u.name COLLATE DATABASE_DEFAULT + N'|' + $(& $has 'db_owner') + N'|' + $(& $has 'si_support_read')
    FROM sys.database_principals u WHERE u.sid = $sid AND u.principal_id > 4), N'') AS Value;
"@
}

# ======================================================================================================================
# #1775 (framework SUPPORT-ACCESS-1 v2 points 1-2; Invardia ruling 2026-12-23 (a)): SUPPORT LEVEL 'NONE' = NO INVARDIA ACCESS
# AT ALL. At None the Support app's read-only user (and its si_support_read membership) and the support read's user
# (id-si-support-read) are REMOVED from every SI database by the database setup job (caj-si-dbinit, the SQL admin group) when
# the updater names it (SI_DBINIT_SUPPORT_LEVEL), and NO path makes them while the level is None (the job, the guided install,
# the support repair). A change back from None makes them again. "Never lose access" protects the CUSTOMER's own admin /
# break-glass -- never the Support app.
# ======================================================================================================================

function Get-SISupportLevelNoneSetSql {
    <# PURE. T-SQL that sets @levelNone: 1 = this database's marker says the support level is None (cfg.InstallState
       'SupportConsentPortal', written by the updater from the Invardia portal; the Pro database only), or the customer took
       support access away and did not give it again (the newest row of cfg.SupportWithdrawal, in any product database).
       TWO statements on purpose: SQL Server refuses ONE statement that both checks for the table and reads it where the table
       is missing (the sign-in database).
       Invoke-SISupportAppReadOnlyAccess carries the same text inline (the support SQL job carries it word for word; a test
       holds the two equal). #>
    "DECLARE @levelNone bit = 0; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportConsentPortal' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, N'$.level') = N'none') SET @levelNone = 1; IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL IF EXISTS (SELECT 1 FROM cfg.SupportWithdrawal WHERE Kind = N'withdrawn' AND Id = (SELECT MAX(Id) FROM cfg.SupportWithdrawal)) SET @levelNone = 1;"
}

function Get-SISupportLevelNoneCheckSql {
    <# PURE. READ ONLY, one scalar: 'level-none' = this database says the support level is None (Get-SISupportLevelNoneSetSql), else ''. #>
    "SET NOCOUNT ON; $(Get-SISupportLevelNoneSetSql) SELECT CASE WHEN @levelNone = 1 THEN N'level-none' ELSE N'' END AS Value;"
}

function Get-SISupportSessionListSql {
    <# PURE. READ ONLY, one scalar: the open sessions of one user in this database, by its SID (0x...): '57,61'; '' = none; '?' = this sign-in may not
       see them. Also after the user is dropped: an open session keeps the SID. #>
    param([Parameter(Mandatory)][ValidatePattern('^0x[0-9A-Fa-f]{2,170}$')][string]$Sid)
    "SELECT CASE WHEN HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DATABASE STATE') = 1 THEN ISNULL((SELECT STRING_AGG(CONVERT(nvarchar(max), session_id), N',') FROM sys.dm_exec_sessions WHERE (original_security_id = $Sid OR security_id = $Sid) AND database_id = DB_ID() AND session_id <> @@SPID), N'') ELSE N'?' END AS Value;"
}

function Stop-SISupportSession {
    <#
        Ends the open sessions of one user (-Sid) in one database, and counts what is left. Each KILL is a statement of its own: it can't be part of a
        transaction, and an administrator's sender lets a KILL alone through as it is (Get-SIAdminWriteSql).
        -Run { param($sql) } -> the first value, in that database. Returns @{ Ended; Left (-1 = not known); Why }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Run, [Parameter(Mandatory)][string]$Sid, [int]$Tries = 6, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $seen = @{}; $why = ''; $ids = @()
    for ($i = 1; $i -le $Tries; $i++) {
        try { $t = ([string](& $Run (Get-SISupportSessionListSql -Sid $Sid))).Trim() }
        catch { return [pscustomobject]@{ Ended = 0; Left = -1; Why = ($_.Exception.Message -split "`n")[0] } }
        if ($t -eq '?') { return [pscustomobject]@{ Ended = 0; Left = -1; Why = 'this sign-in may not see the sessions of the database' } }
        $ids = @($t -split ',' | Where-Object { $_ -match '^[0-9]{1,9}$' })
        if (-not $ids.Count) { return [pscustomobject]@{ Ended = $seen.Count; Left = 0; Why = '' } }
        if ($i -eq $Tries) { break }   # the last look only counts
        foreach ($id in $ids) { $seen[$id] = 1; try { $null = & $Run "KILL $id;" } catch { $why = ($_.Exception.Message -split "`n")[0] } }
        $null = & $Sleep 1
    }
    [pscustomobject]@{ Ended = @($seen.Keys | Where-Object { $_ -notin $ids }).Count; Left = $ids.Count; Why = $(if ($why) { $why } else { 'the database did not end it in time' }) }
}

function Get-SISupportSessionLeftText {
    <# PURE. What is said after the user is gone: '' = none of its sessions is open. #>
    param([Parameter(Mandatory)]$Stopped)
    if ($Stopped.Left -eq 0) { '' }
    elseif ($Stopped.Left -lt 0) { 'whether a session of it is still open is NOT KNOWN ({0})' -f $Stopped.Why }
    else { '{0} open session(s) of it are STILL THERE ({1})' -f $Stopped.Left, $Stopped.Why }
}

function Get-SISupportUserDropSql {
    <# PURE. In one database: DROP USER by SID. One scalar: 'removed' | 'absent'. #>
    param([Parameter(Mandatory)][ValidatePattern('^0x[0-9A-Fa-f]{2,170}$')][string]$Sid)
    "SET XACT_ABORT ON; IF EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $Sid AND principal_id > 4) BEGIN DECLARE @n sysname = (SELECT name FROM sys.database_principals WHERE sid = $Sid AND principal_id > 4); DECLARE @s nvarchar(300) = N'DROP USER ' + QUOTENAME(@n); EXEC (@s); SELECT 'removed'; END ELSE SELECT 'absent';"
}

function Remove-SISupportUserNow {
    <# The customer's own off-switch (Grant-SISupportAccess -Remove), one user in one database, by -Sid or by -UserName: its open sessions end, the user is
       dropped, and what came in meanwhile ends too. -KnownSid: with -UserName, its SID as the directory has it: when the user is gone already, its sessions are
       looked for by that. Returns @{ State removed | absent; Ended; Left (-1 = not known); Why }. Throws when the drop does. #>
    param([Parameter(Mandatory)][scriptblock]$Run, [string]$Sid = '', [string]$UserName = '', [string]$KnownSid = '', [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if (-not $Sid) {
        if ($UserName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') { throw 'Remove-SISupportUserNow: a SID or a safe user name is needed' }
        $Sid = ([string](& $Run "SELECT ISNULL((SELECT CONVERT(nvarchar(200), sid, 1) FROM sys.database_principals WHERE name = N'$UserName' AND type IN ('E', 'X', 'S')), N'') AS Value;")).Trim()
        if (-not $Sid) { $Sid = $KnownSid }
        if (-not $Sid) { return [pscustomobject]@{ State = 'absent'; Ended = 0; Left = -1; Why = 'its id is not known here' } }
    }
    $first = Stop-SISupportSession -Run $Run -Sid $Sid -Sleep $Sleep
    $state = ([string](& $Run (Get-SISupportUserDropSql -Sid $Sid))).Trim()
    $last = Stop-SISupportSession -Run $Run -Sid $Sid -Sleep $Sleep
    [pscustomobject]@{ State = $state; Ended = $first.Ended + $last.Ended; Left = $last.Left; Why = $last.Why }
}

function Get-SISupportUserRemoveSql {
    <#
        PURE. #1775: in ONE database, the support user -- by SID (-ClientId: the Support app; its user under any name) or by
        NAME (-UserName: id-si-support-read, a contained Entra user) -- REMOVED: every role membership taken off
        (si_support_read for the Support app), then DROP USER, read back. Never anyone else. Its open sessions are ended by the
        caller before and after it (Stop-SISupportSession: a KILL is a statement of its own). -Check: changes nothing, and says
        ready where it would remove. KEPT (nothing changed) when:
          level-changed  this database's marker says the level is no longer None (the Pro database: a change back between the
                         updater's decision and this run never drops)
          protected      the SID is dbo's or one of -ProtectedClientIds (the install's own identities, the job's own)
          grant-open     a just-in-time support grant is still open for it (the heartbeat closes it at None; the next run drops)
          owns           it owns a schema or an object (DROP USER would fail; said, never forced)
        ONE row: State (removed | absent | kept | ready), Why, User, Sid (0x...; '' = not known).
    #>
    param([string]$ClientId = '', [string]$UserName = '', [string[]]$ProtectedClientIds = @(), [switch]$Check)
    $hex = { param($c) '0x' + ((([guid]$c).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '') }
    if ($ClientId) { $sidExpr = & $hex $ClientId }
    elseif ($UserName -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') { $sidExpr = "(SELECT sid FROM sys.database_principals WHERE name = N'$UserName' AND type IN ('E', 'X', 'S'))" }
    else { throw 'Get-SISupportUserRemoveSql: a client id or a safe user name is needed' }
    $prot = @($ProtectedClientIds | Where-Object { $_ } | ForEach-Object { $g = [guid]::Empty; if ([guid]::TryParse([string]$_, [ref]$g) -and $g -ne [guid]::Empty) { & $hex $g } } | Select-Object -Unique)
    $protIn = if ($prot.Count) { ' OR @sid IN (' + ($prot -join ', ') + ')' } else { '' }
    @"
SET NOCOUNT ON;
DECLARE @sid varbinary(85) = $sidExpr;
DECLARE @n sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = @sid AND principal_id > 4 AND type NOT IN ('R', 'A', 'C', 'K'));
DECLARE @state nvarchar(16) = N'', @why nvarchar(400) = N'', @s nvarchar(600), @x nvarchar(128);
$(Get-SISupportLevelNoneSetSql)
DECLARE @openGrants int = NULL;   -- NULL = not read: the user stays
IF OBJECT_ID(N'cfg.SupportJitMarker') IS NULL SET @openGrants = 0; ELSE SELECT @openGrants = COUNT(*) FROM cfg.SupportJitMarker WHERE Sid = @sid AND ClosedUtc IS NULL AND ExpiresUtc > SYSUTCDATETIME();
IF @sid IS NULL OR @n IS NULL SET @state = N'absent';
ELSE IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL AND @levelNone = 0
    SELECT @state = N'kept', @why = N'level-changed: the support level is no longer None here -- nothing was removed';
ELSE IF @sid = (SELECT sid FROM sys.database_principals WHERE name = N'dbo')$protIn
    SELECT @state = N'kept', @why = N'protected: this SID is the database owner or one of the install''s own identities -- never removed';
ELSE IF @openGrants IS NULL
    SELECT @state = N'kept', @why = N'grant-unread: whether a support grant is open for it could not be read -- nothing was removed';
ELSE IF @openGrants > 0
    SELECT @state = N'kept', @why = N'grant-open: a support grant is still open for it -- the heartbeat closes it at None, the next run removes the user';
ELSE IF EXISTS (SELECT 1 FROM sys.schemas WHERE principal_id = DATABASE_PRINCIPAL_ID(@n)) OR EXISTS (SELECT 1 FROM sys.objects WHERE principal_id = DATABASE_PRINCIPAL_ID(@n))
    SELECT @state = N'kept', @why = N'owns: it owns a schema or an object -- not removed (Invardia support moves the ownership first)';
$(if ($Check) { "ELSE IF 1 = 1 SET @state = N'ready';" })
ELSE
BEGIN
    -- every role membership taken off (si_support_read for the Support app), then the user
    DECLARE r CURSOR LOCAL FAST_FORWARD FOR SELECT rp.name FROM sys.database_role_members AS m JOIN sys.database_principals AS rp ON rp.principal_id = m.role_principal_id WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(@n);
    OPEN r; FETCH NEXT FROM r INTO @x;
    WHILE @@FETCH_STATUS = 0 BEGIN SET @s = N'ALTER ROLE ' + QUOTENAME(@x) + N' DROP MEMBER ' + QUOTENAME(@n) + N';'; EXEC (@s); FETCH NEXT FROM r INTO @x; END
    CLOSE r; DEALLOCATE r;
    SET @s = N'DROP USER ' + QUOTENAME(@n) + N';'; EXEC (@s);
    IF EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = @sid) SELECT @state = N'kept', @why = N'the user is still there after the drop';
    ELSE SET @state = N'removed';
END
SELECT @state AS State, @why AS Why, ISNULL(@n, N'') AS [User], ISNULL(CONVERT(nvarchar(200), @sid, 1), N'') AS Sid;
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
    CASE WHEN ISNULL(HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DEFINITION'), 0) = 1 THEN N'' ELSE N'?' END) AS Value;
"@
    $ownerNote = { param($o) if ($o) { ' -- it STILL holds db_owner from an earlier release (not changed here; the update or Invardia support takes it off)' } else { '' } }
    # #1775 (SUPPORT-ACCESS-1): while the support level set in the Invardia portal is None, nothing is MADE -- not by the
    # guided install, the support repair or the private-network move (inline: the support SQL job carries this function
    # word for word; the same text as Get-SISupportLevelNoneSetSql, a test holds them equal)
    $levelNone = $false; $levelUnread = ''
    if ($Apply) {
        $noneQ = "SET NOCOUNT ON; DECLARE @levelNone bit = 0; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportConsentPortal' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, N'`$.level') = N'none') SET @levelNone = 1; IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL IF EXISTS (SELECT 1 FROM cfg.SupportWithdrawal WHERE Kind = N'withdrawn' AND Id = (SELECT MAX(Id) FROM cfg.SupportWithdrawal)) SET @levelNone = 1; SELECT CASE WHEN @levelNone = 1 THEN N'level-none' ELSE N'' END AS Value;"
        foreach ($db in @($Databases | Where-Object { $_ } | Select-Object -Unique)) {
            try { if (([string](& $Sql $db $noneQ)).Trim() -eq 'level-none') { $levelNone = $true } }
            catch {
                $lvWhy = [string]$_.Exception.Message
                if ($Retry) { try { if (([string](& $Retry $db $noneQ)).Trim() -eq 'level-none') { $levelNone = $true }; $lvWhy = '' } catch { $lvWhy = [string]$_.Exception.Message } }
                if ($lvWhy -and -not $levelUnread) { $levelUnread = '{0}: {1}' -f $db, ($lvWhy -split "`n")[0] }
            }
        }
    }
    # a level that can't be read can be None: no user is made in ANY database (one that is there stays as it is)
    $unreadNote = ' -- not made: the support level could not be read ({0}), and it can be None; run this again' -f $levelUnread
    $noneNote = ' -- not made: the support level is None (no Invardia access, the customer''s choice: set in the Invardia portal, or support access taken away here)'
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
        if (-not $Apply -or $levelNone) {
            if ($levelNone) { & $row 'missing' $have.User $have.Owner ($(if ($have.User) { 'its own database user is there, but not in the read-only role si_support_read' } else { 'it has no database user of its own' }) + $noneNote); continue }
            if ($have.Hidden) { & $row 'unchecked' '' $false 'could not be checked: this connection cannot see the database''s users (no VIEW DEFINITION)'; continue }
            & $row 'missing' $have.User $have.Owner ($(if ($have.User) { 'its own database user is there, but not in the read-only role si_support_read' } else { 'it has no database user of its own' }) + (& $ownerNote $have.Owner))
            continue
        }
        if ($levelUnread) { & $row 'unchecked' $have.User $have.Owner ($(if ($have.User) { 'its own database user is there, but not in the read-only role si_support_read' } else { 'it has no database user of its own' }) + $unreadNote); continue }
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

