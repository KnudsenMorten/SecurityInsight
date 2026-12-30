#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE INVARDIA SUPPORT APP'S JUST-IN-TIME DATABASE GRANT: ITS TABLES, ITS FOUR SIGNED PROCEDURES AND
    THE ADMIN STEPS THAT INSTALL THEM (#1021; framework DOCS/REQUIREMENTS.md SECAUDIT-1a, 4a "never lose SQL access",
    4b "consent means support always works"). The ONE source of this SQL: sql\si-pro-settings.sql carries the schema block
    word for word (the static test compares them), setup\Install-SISupportGrantProcedure.ps1 and the guided install run
    the admin steps, the job caj-si-support-grant and the heartbeat call the procedures.

    THE MODEL
      * cfg.SupportConsent      ONE row: the Support app (client id) and the level the CUSTOMER consented to (troubleshoot |
                                setup). Written by the customer's admin (Grant-SISupportAccess, the guided install: Source
                                customer) or ONCE, into an empty table, by the updater (Source derived, from the Support
                                app's Key Vault role). A trigger refuses every other writer -- the engine can never name a
                                principal or raise a level.
      * cfg.SupportJitMarker    one row per role a grant holds open: the role, the Support app's SID, whether the membership
                                was there BEFORE the grant (PreExisting), when it expires. Written in the SAME transaction
                                as the ALTER ROLE, so a role is never added without its marker (a crash mid-grant leaves a
                                marker that expires; nothing else).
      * cfg.SupportGrant        the journal: every open, close and expiry, who asked, why, the outcome.
      * cfg.SupportGrantOpen    adds the role of the granted level (setup = db_owner, troubleshoot = db_datareader; ALWAYS
                                the lower of the asked and the consented level) to the Support app's OWN user -- the SID
                                comes from cfg.SupportConsent, never from a parameter -- with maxUntil at most 8 h ahead.
                                A new open extends the open marker of the SAME role only: a session for looking never makes
                                the full rights of an earlier one longer (cfg.TR_SupportGrant_OwnEnd holds the same line
                                where an earlier release's signed procedure is still in place).
      * cfg.SupportGrantClose   removes what the open markers added (PreExisting = 0) and NOTHING ELSE: never removes a user,
                                never the read-only role si_support_read, never another principal. The Support app's open
                                sessions are ended (best effort).
      * cfg.SupportGrantSweep   the same, for the markers past their expiry only. Called by the grant job on every start,
                                by the heartbeat on every tick and by the web app every 5 minutes -- three independent
                                revokers, so a grant never outlives maxUntil because one of them did not run.
      * cfg.SupportGrantStatus  read only: signed, consent, the user, the read-only role, the open grant, an overdue or a
                                standing db_owner (a membership no open marker explains).
    The procedures are SIGNED by an in-database certificate whose user is a member of db_owner (owner decision 2026-11-01)
    -- the only way a caller without rights can add a member to a fixed role. EXPIRY 2099-12-31, a random password made
    inside SQL and never returned, the PRIVATE KEY REMOVED after signing: ALTERING a procedure drops its signature and nobody
    can sign it again but an admin. The schema file creates the procedures ONCE (IF OBJECT_ID ... IS NULL) and never alters
    them -- the updater cannot change a signed procedure (DENY ALTER), so a release's changed procedure reaches an existing
    install ONLY through the admin steps: their schema step drops a procedure whose text is EXACTLY an earlier release's
    (its SHA-256 listed in Earlier) and creates it again from this release's text; the sign step then signs it. Until an
    admin runs them there, the earlier procedure stays signed and working. The admin signs only a procedure whose text is
    exactly this release's (SHA-256, line endings ignored); a text changed by hand is never dropped and never signed.
    Tables and procedures are plain dbo-owned objects in cfg: the procedures write the tables through the ownership chain;
    the signature is needed only for the role change, the catalog reads of another principal and ending its sessions.

    PURE (text only). Strict-mode safe; PS 5.1 and 7.
#>

$script:SISupportGrant = [ordered]@{
    Marker       = 'si-support-grant v1'
    # a support session is at most this long (framework rule, owner 2026-11-04): the open procedure and the job both refuse more
    MaxHours     = 8
    # the number of this release's procedure texts, answered by cfg.SupportGrantStatus (raise it when a text changes and its
    # earlier hash goes into Earlier): an install that answers a lower one, or none, still has an earlier release's procedures
    TextNo       = 2
    # the SHA-256 (as the sign step computes it) of each procedure text an EARLIER release created -- exactly these, nothing
    # else: the admin steps drop such a procedure and create it again from this release's text, then sign it. A text that
    # is neither this release's nor listed here (changed by hand) is never dropped; the sign step refuses it.
    Earlier      = [ordered]@{
        # the open procedure as released 2026-11-01..2026-11-05: a session of up to 24 hours
        # ... and as released up to 3.1.81: the consent read BEFORE the lock (#1547, the race with a consent removal)
        # ... and as released up to 3.1.130: a later open lengthened every open role, also the one of another level
        Open   = @('0x7EDB463124FA33DA4FA52CB12B19D7BA1B66ED4CF10A18492740A685DAE18C85', '0x364D1716AA143505A51DCE64AB82C3402B3F08C2C0365850EE1555B860FED942',
                   '0xA98E626EDE68135C26BEF163F2DF334CAB69858663F06C738CED6F490037C4D2')
        # the status procedure as released up to 3.1.81: the Support app found only through the consent row (#1547: at Read
        # only it read the read-only user as not there)
        # ... and as released up to 3.1.130: the end shown was the last end of any role, not the end of the level shown
        Status = @('0xADA573CF1D1EE233A083BAE42D035D7E5D42C40AF2AE5FA9D0D28DC6723DE734', '0x8D89715C1B70A56316F1BECA25FCEB3840AF73EC95F29B3E82E6AD058A1CA1F3')
    }
    SignerPrefix = 'si_support_signer'
    ReadRole     = 'si_support_read'
    Procedures   = @('cfg.SupportGrantOpen', 'cfg.SupportGrantClose', 'cfg.SupportGrantSweep', 'cfg.SupportGrantStatus')
    Tables       = @('cfg.SupportConsent', 'cfg.SupportGrant', 'cfg.SupportJitMarker')
    # the claim of a signed open (sql\si-pro-settings.sql; the Pro database only)
    Claim        = 'cfg.SupportChangeClaim'
    # the role each level grants -- the ONLY roles a grant ever adds or removes
    LevelRole    = [ordered]@{ troubleshoot = 'db_datareader'; setup = 'db_owner' }
    # who may EXECUTE what (the engine through SI-EngineGrants, the web app through SI-ManagementGrants -- the admin step
    # grants the same, so a database the updater never reaches -- the ledger, the data database -- has them too)
    Execute      = [ordered]@{ si_engine = @('cfg.SupportGrantOpen', 'cfg.SupportGrantClose', 'cfg.SupportGrantSweep', 'cfg.SupportGrantStatus'); si_web = @('cfg.SupportGrantSweep') }
    # the THROW numbers of the procedures -> the job's result word
    # (text keys: an ordered dictionary indexed with a NUMBER is indexed by position)
    Errors       = [ordered]@{ '51801' = 'not-prepared'; '51802' = 'bad-request'; '51803' = 'no-consent'; '51804' = 'not-prepared'; '51805' = 'failed'; '51806' = 'refused' }
}

function Get-SISupportGrantContract { $script:SISupportGrant }

function Get-SISupportGrantSignedCheckSql {
    <# PURE. The statement every changing procedure starts with: refuse when THIS procedure is not signed by a support signer. #>
    "IF (NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = @@PROCID AND c.name LIKE N'$($script:SISupportGrant.SignerPrefix)%'))`n" +
    "        THROW 51801, N'the support grant procedure is not signed -- Install-SISupportGrantProcedure has not run on this database', 1;"
}

function Get-SISupportGrantProcedureText {
    <# PURE. The CREATE PROCEDURE text of one of the four procedures (-Name Open | Close | Sweep | Status), LF line endings,
       no trailing line break -- exactly what the schema block creates and SQL Server stores. #>
    param([Parameter(Mandatory)][ValidateSet('Open', 'Close', 'Sweep', 'Status')][string]$Name)
    $m = $script:SISupportGrant.Marker
    $px = $script:SISupportGrant.SignerPrefix
    $rr = $script:SISupportGrant.ReadRole
    $signed = Get-SISupportGrantSignedCheckSql
    $user = "type NOT IN ('R', 'A', 'C', 'K')"
    $hours = [int]$script:SISupportGrant.MaxHours
    $maxMinutes = $hours * 60 + 2   # two minutes for the clock difference between the job and SQL Server
    switch ($Name) {
        'Open' {
            $t = @"
CREATE PROCEDURE cfg.SupportGrantOpen
    @RequestId nvarchar(64), @Level nvarchar(16), @MaxUntilUtc nvarchar(40), @Reason nvarchar(400), @Ticket nvarchar(128) = NULL, @StartedBy nvarchar(256) = NULL
AS
BEGIN
    -- $m (SecurityInsight #1021): the Invardia Support app's just-in-time grant. The principal is ALWAYS the Support app of
    -- cfg.SupportConsent -- never a parameter; the level is the lower of the asked and the consented one; at most $hours hours.
    SET NOCOUNT ON; SET XACT_ABORT ON;
    $signed
    DECLARE @now datetime2(0) = SYSUTCDATETIME();
    DECLARE @until datetime2(0) = TRY_CONVERT(datetime2(0), REPLACE(REPLACE(@MaxUntilUtc, N'Z', N''), N'+00:00', N''), 126);
    IF @Level IS NULL OR @Level NOT IN (N'troubleshoot', N'setup') THROW 51802, N'the level must be troubleshoot or setup', 1;
    IF @until IS NULL OR @until <= @now OR @until > DATEADD(MINUTE, $maxMinutes, @now) THROW 51802, N'maxUntil must be a UTC time in the next $hours hours', 1;
    IF LEN(LTRIM(RTRIM(ISNULL(@Reason, N'')))) = 0 OR LEN(@Reason) > 200 THROW 51802, N'a reason of at most 200 characters is required', 1;
    IF TRY_CONVERT(uniqueidentifier, @RequestId) IS NULL THROW 51802, N'the request id must be a GUID', 1;
    DECLARE @app uniqueidentifier, @consent nvarchar(16), @sid varbinary(85), @uid int, @user sysname, @granted nvarchar(16), @role sysname;
    DECLARE @grant uniqueidentifier = CONVERT(uniqueidentifier, @RequestId), @pre bit, @s nvarchar(400), @lk int;
    BEGIN TRANSACTION;
    EXEC @lk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
    IF @lk < 0 THROW 51805, N'another support grant holds the lock -- try again', 1;
    -- the consent is read UNDER the lock (#1547): a consent removal (Read only / None) takes the same lock, so it is either
    -- seen here or waits until this grant is in -- never read before the lock and removed in between
    SELECT @app = AppId, @consent = [Level] FROM cfg.SupportConsent WITH (UPDLOCK, HOLDLOCK) WHERE Id = 1;
    IF @app IS NULL THROW 51803, N'no consent: the customer has not granted the Invardia Support app access here (Grant-SISupportAccess)', 1;
    SET @sid = CONVERT(varbinary(16), @app);
    SELECT TOP (1) @uid = principal_id, @user = name FROM sys.database_principals WHERE sid = @sid AND principal_id > 4 AND $user;
    IF @uid IS NULL THROW 51804, N'the Invardia Support app the customer agreed to has no database user here -- the customer agrees again (Grant-SISupportAccess), which also makes the user', 1;
    SET @granted = CASE WHEN @Level = N'setup' AND @consent = N'setup' THEN N'setup' ELSE N'troubleshoot' END;
    SET @role = CASE @granted WHEN N'setup' THEN N'db_owner' ELSE N'db_datareader' END;
    -- a new open extends what is open of ITS OWN role: another level keeps the end it was given
    UPDATE cfg.SupportJitMarker SET ExpiresUtc = @until WHERE ClosedUtc IS NULL AND RoleName = @role AND Sid = @sid AND ExpiresUtc < @until;
    IF (NOT EXISTS (SELECT 1 FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL AND RoleName = @role AND Sid = @sid))
    BEGIN
        SET @pre = CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(@role)) THEN 1 ELSE 0 END;
        IF @pre = 0 BEGIN SET @s = N'ALTER ROLE ' + QUOTENAME(@role) + N' ADD MEMBER ' + QUOTENAME(@user) + N';'; EXEC (@s); END
        INSERT cfg.SupportJitMarker (GrantId, RoleName, Sid, PreExisting, ExpiresUtc) VALUES (@grant, @role, @sid, @pre, @until);
    END
    INSERT cfg.SupportGrant (GrantId, Action, LevelAsked, LevelGranted, MaxUntilUtc, Reason, Ticket, StartedBy, Outcome)
    VALUES (@grant, N'open', @Level, @granted, @until, LEFT(@Reason, 200), LEFT(@Ticket, 64), LEFT(@StartedBy, 256), N'granted');
    COMMIT TRANSACTION;
    -- THE READ-BACK, from the catalog (never from the request)
    SELECT DB_NAME() AS [Database], @granted AS LevelGranted, @role AS RoleName,
           CONVERT(nvarchar(19), (SELECT MAX(ExpiresUtc) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL AND RoleName = @role AND Sid = @sid), 126) + N'Z' AS UntilUtc,
           CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(@role)) THEN 1 ELSE 0 END AS RoleHeld,
           CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr')) THEN 1 ELSE 0 END AS ReadOnlyHeld;
END
"@
        }
        { $_ -in 'Close', 'Sweep' } {
            $isClose = ($Name -eq 'Close')
            $filter = if ($isClose) { 'ClosedUtc IS NULL' } else { 'ClosedUtc IS NULL AND ExpiresUtc <= @now' }
            $params = if ($isClose) { '    @RequestId nvarchar(64), @Reason nvarchar(400) = NULL, @StartedBy nvarchar(256) = NULL' } else { '    @By nvarchar(64) = NULL' }
            $why = if ($isClose) { 'closed' } else { 'expired' }
            $check = if ($isClose) { "    IF TRY_CONVERT(uniqueidentifier, @RequestId) IS NULL THROW 51802, N'the request id must be a GUID', 1;`n" } else { '' }
            $journal = if ($isClose) {
                "    INSERT cfg.SupportGrant (GrantId, Action, Reason, StartedBy, Outcome, Detail) VALUES (CONVERT(uniqueidentifier, @RequestId), N'close', LEFT(@Reason, 200), LEFT(@StartedBy, 256), N'revoked', CONVERT(nvarchar(20), @closed) + N' open marker(s) closed, ' + CONVERT(nvarchar(20), @n) + N' role membership(s) removed');"
            } else {
                "    IF @closed > 0 INSERT cfg.SupportGrant (GrantId, Action, Reason, StartedBy, Outcome, Detail) VALUES (NEWID(), N'expire', N'maxUntil passed', LEFT(@By, 256), N'revoked', CONVERT(nvarchar(20), @closed) + N' open marker(s) expired, ' + CONVERT(nvarchar(20), @n) + N' role membership(s) removed');"
            }
            $t = @"
CREATE PROCEDURE cfg.SupportGrant$Name
$params
AS
BEGIN
    -- $m (SecurityInsight #1021): removes ONLY what the open grant markers added (PreExisting = 0) -- never a user, never
    -- the read-only role $rr, never another principal, never a membership the Support app had before the grant.
    SET NOCOUNT ON; SET XACT_ABORT ON;
    $signed
$check    DECLARE @now datetime2(0) = SYSUTCDATETIME(), @s nvarchar(400), @role sysname, @sid varbinary(85), @user sysname, @n int = 0, @closed int = 0, @lk int;
    DECLARE @todo TABLE (MarkerId bigint PRIMARY KEY, RoleName sysname, Sid varbinary(85), PreExisting bit);
    DECLARE @gone TABLE (Sid varbinary(85) PRIMARY KEY);
    BEGIN TRANSACTION;
    EXEC @lk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
    IF @lk < 0 THROW 51805, N'another support grant holds the lock -- try again', 1;
    INSERT @todo (MarkerId, RoleName, Sid, PreExisting) SELECT MarkerId, RoleName, Sid, PreExisting FROM cfg.SupportJitMarker WITH (UPDLOCK) WHERE $filter;
    SET @closed = @@ROWCOUNT;
    -- a role is removed only when a closing marker ADDED it and no marker that stays open holds the same role
    DECLARE c CURSOR LOCAL FAST_FORWARD FOR
        SELECT DISTINCT t.RoleName, t.Sid FROM @todo AS t
        WHERE t.PreExisting = 0 AND t.RoleName IN (N'db_owner', N'db_datareader')
          AND NOT EXISTS (SELECT 1 FROM cfg.SupportJitMarker AS k WHERE k.ClosedUtc IS NULL AND k.RoleName = t.RoleName AND k.Sid = t.Sid
                          AND NOT EXISTS (SELECT 1 FROM @todo AS x WHERE x.MarkerId = k.MarkerId));
    OPEN c; FETCH NEXT FROM c INTO @role, @sid;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @user = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = @sid AND principal_id > 4 AND $user);
        IF @user IS NOT NULL AND EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(@user) AND m.role_principal_id = DATABASE_PRINCIPAL_ID(@role))
        BEGIN
            SET @s = N'ALTER ROLE ' + QUOTENAME(@role) + N' DROP MEMBER ' + QUOTENAME(@user) + N';'; EXEC (@s); SET @n = @n + 1;
            IF (NOT EXISTS (SELECT 1 FROM @gone WHERE Sid = @sid)) INSERT @gone (Sid) VALUES (@sid);
        END
        FETCH NEXT FROM c INTO @role, @sid;
    END
    CLOSE c; DEALLOCATE c;
    UPDATE m SET ClosedUtc = @now, CloseReason = N'$why' FROM cfg.SupportJitMarker AS m JOIN @todo AS t ON t.MarkerId = m.MarkerId;
$journal
    COMMIT TRANSACTION;
    -- the Support app's open sessions end with its grant (a role change reaches a session only when it signs in again).
    -- Best effort: a session that cannot be ended is counted, never a failure.
    DECLARE @spid int, @ended int = 0, @notEnded int = 0;
    DECLARE k CURSOR LOCAL FAST_FORWARD FOR
        SELECT DISTINCT s.session_id FROM sys.dm_exec_sessions AS s JOIN @gone AS g ON s.original_security_id = g.Sid OR s.security_id = g.Sid WHERE s.session_id <> @@SPID;
    OPEN k; FETCH NEXT FROM k INTO @spid;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY SET @s = N'KILL ' + CONVERT(nvarchar(12), @spid) + N';'; EXEC (@s); SET @ended = @ended + 1; END TRY
        BEGIN CATCH SET @notEnded = @notEnded + 1; END CATCH
        FETCH NEXT FROM k INTO @spid;
    END
    CLOSE k; DEALLOCATE k;
    -- THE READ-BACK (4a): what is still open, and whether the Support app still has its read-only access
    DECLARE @app uniqueidentifier = (SELECT AppId FROM cfg.SupportConsent WHERE Id = 1);
    DECLARE @asid varbinary(85) = CASE WHEN @app IS NULL THEN (SELECT TOP (1) Sid FROM @todo) ELSE CONVERT(varbinary(16), @app) END;
    DECLARE @auid int = (SELECT TOP (1) principal_id FROM sys.database_principals WHERE sid = @asid AND principal_id > 4 AND $user);
    SELECT DB_NAME() AS [Database], @closed AS Closed, @n AS RolesRemoved, @ended AS SessionsEnded, @notEnded AS SessionsNotEnded,
           (SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL) AS StillOpen,
           CONVERT(nvarchar(19), (SELECT MAX(ExpiresUtc) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL), 126) + N'Z' AS UntilUtc,
           (SELECT COUNT(*) FROM @todo AS t JOIN sys.database_principals AS u ON u.sid = t.Sid AND u.principal_id > 4
              JOIN sys.database_role_members AS m ON m.member_principal_id = u.principal_id AND m.role_principal_id = DATABASE_PRINCIPAL_ID(t.RoleName)
             WHERE t.PreExisting = 0 AND NOT EXISTS (SELECT 1 FROM cfg.SupportJitMarker AS o WHERE o.ClosedUtc IS NULL AND o.RoleName = t.RoleName AND o.Sid = t.Sid)) AS RolesStillHeld,
           CASE WHEN @auid IS NULL THEN 0 ELSE 1 END AS UserPresent,
           CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @auid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr')) THEN 1 ELSE 0 END AS ReadOnlyHeld;
END
"@
        }
        'Status' {
            $t = @"
CREATE PROCEDURE cfg.SupportGrantStatus
AS
BEGIN
    -- $m (SecurityInsight #1021): READ ONLY -- the Support app's access in this database, for the heartbeat and the job.
    SET NOCOUNT ON;
    DECLARE @now datetime2(0) = SYSUTCDATETIME(), @app uniqueidentifier, @consent nvarchar(16), @sid varbinary(85), @uid int;
    SELECT @app = AppId, @consent = [Level] FROM cfg.SupportConsent WHERE Id = 1;
    -- #1547: at Read only / None there is no consent row -- the Support app is then the one the install RECORDED
    -- (cfg.InstallState 'SupportApp', the Pro database), else the ONE member of the read-only role (the other databases)
    IF @app IS NULL AND OBJECT_ID(N'cfg.InstallState') IS NOT NULL
        SELECT @app = TRY_CONVERT(uniqueidentifier, LTRIM(RTRIM(Value))) FROM cfg.InstallState WHERE Name = N'SupportApp';
    IF @app IS NOT NULL SET @sid = CONVERT(varbinary(16), @app);
    ELSE
        SELECT @sid = MIN(u.sid) FROM sys.database_role_members AS m JOIN sys.database_principals AS u ON u.principal_id = m.member_principal_id
         WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr') AND u.principal_id > 4 AND u.type NOT IN ('R', 'A', 'C', 'K') HAVING COUNT(*) = 1;
    SELECT TOP (1) @uid = principal_id FROM sys.database_principals WHERE sid = @sid AND principal_id > 4 AND $user;
    SELECT DB_NAME() AS [Database],
           CASE WHEN EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = @@PROCID AND c.name LIKE N'$px%') THEN 1 ELSE 0 END AS Signed,
           @consent AS Consent,
           CASE WHEN @uid IS NULL THEN 0 ELSE 1 END AS UserPresent,
           CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr')) THEN 1 ELSE 0 END AS ReadOnlyHeld,
           (SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL) AS JitOpen,
           -- the end of the level named beside it (the full rights first), never the later end of another level
           CONVERT(nvarchar(19), (SELECT TOP (1) ExpiresUtc FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL ORDER BY CASE WHEN RoleName = N'db_owner' THEN 0 ELSE 1 END, ExpiresUtc DESC), 126) + N'Z' AS JitUntilUtc,
           CASE WHEN EXISTS (SELECT 1 FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL AND RoleName = N'db_owner') THEN N'setup'
                WHEN EXISTS (SELECT 1 FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL) THEN N'troubleshoot' ELSE NULL END AS JitLevel,
           (SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL AND ExpiresUtc <= @now) AS JitOverdue,
           -- the number of these procedures' text: an answer without it is an earlier release's (Get-SISupportGrantProcedureState)
           $([int]$script:SISupportGrant.TextNo) AS TextNo,
           CASE WHEN @uid IS NOT NULL AND EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner'))
                 AND NOT EXISTS (SELECT 1 FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL AND RoleName = N'db_owner' AND PreExisting = 0) THEN 1 ELSE 0 END AS StandingOwner;
END
"@
        }
    }
    # no trailing line break: the text is stored exactly as the schema block sends it (the sign step compares its hash)
    ($t -replace "`r`n", "`n").TrimEnd()
}

function Get-SISupportGrantProcedureSha256 {
    <# PURE. The SHA-256 (hex) of a procedure's text as SQL Server stores it (UTF-16LE), line endings removed -- what the
       sign step compares with REPLACE(OBJECT_DEFINITION(...), CHAR(13), '') before it signs anything. #>
    param([Parameter(Mandatory)][ValidateSet('Open', 'Close', 'Sweep', 'Status')][string]$Name)
    $bytes = [Text.Encoding]::Unicode.GetBytes((Get-SISupportGrantProcedureText -Name $Name))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { '0x' + (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) -join '') } finally { $sha.Dispose() }
}

function Get-SISupportGrantReleasedSha256 {
    <# PURE. Every text SecurityInsight RELEASED of each support grant procedure, as SHA-256: this release's and the earlier ones
       of the contract (procedure name -> hashes). What proves that a signed procedure of an existing install is the product's
       own (setup\_shared\SI-SqlVaBaseline.ps1): an update does not renew them, so an install may still carry an earlier text. #>
    $out = @{}
    foreach ($n in 'Open', 'Close', 'Sweep', 'Status') {
        $old = @(if ($script:SISupportGrant.Earlier.Contains($n)) { @($script:SISupportGrant.Earlier[$n]) })
        $out['cfg.SupportGrant' + $n] = @(@(Get-SISupportGrantProcedureSha256 -Name $n) + $old)
    }
    $out
}

function Get-SISupportGrantSchemaSql {
    <#
        PURE. THE SCHEMA BLOCK -- the tables, the consent trigger and the four procedures, created ONCE (each guarded statement
        its own blank-line batch). sql\si-pro-settings.sql carries it between the GENERATED SUPPORT GRANT markers, word for
        word; the admin step runs it on the identity ledger and the data database (which the updater does not reach).
        Additive only; nothing here alters a procedure that is there (that would drop its signature).
    #>
    $b = New-Object System.Collections.Generic.List[string]
    $b.Add("IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg');")
    $b.Add(@"
-- the customer's consent to the Invardia Support app: ONE row (Id = 1)
IF OBJECT_ID(N'cfg.SupportConsent') IS NULL
CREATE TABLE cfg.SupportConsent (
    Id           TINYINT          NOT NULL CONSTRAINT PK_SupportConsent PRIMARY KEY CONSTRAINT CK_SupportConsent_One CHECK (Id = 1),
    AppId        UNIQUEIDENTIFIER NOT NULL,
    [Level]      NVARCHAR(16)     NOT NULL CONSTRAINT CK_SupportConsent_Level CHECK ([Level] IN (N'troubleshoot', N'setup')),
    Source       NVARCHAR(16)     NOT NULL CONSTRAINT CK_SupportConsent_Source CHECK (Source IN (N'customer', N'derived')),
    ConsentedBy  NVARCHAR(256)    NOT NULL,
    ConsentedUtc DATETIME2(0)     NOT NULL CONSTRAINT DF_SupportConsent_ConsentedUtc DEFAULT SYSUTCDATETIME()
);
"@)
    $b.Add(@"
-- the journal of every open, close and expiry
IF OBJECT_ID(N'cfg.SupportGrant') IS NULL
CREATE TABLE cfg.SupportGrant (
    EntryId      BIGINT           IDENTITY(1,1) NOT NULL CONSTRAINT PK_SupportGrant PRIMARY KEY,
    GrantId      UNIQUEIDENTIFIER NOT NULL,
    Action       NVARCHAR(8)      NOT NULL CONSTRAINT CK_SupportGrant_Action CHECK (Action IN (N'open', N'close', N'expire')),
    LevelAsked   NVARCHAR(16)     NULL,
    LevelGranted NVARCHAR(16)     NULL,
    MaxUntilUtc  DATETIME2(0)     NULL,
    Reason       NVARCHAR(200)    NULL,
    Ticket       NVARCHAR(64)     NULL,
    StartedBy    NVARCHAR(256)    NULL,
    Outcome      NVARCHAR(16)     NOT NULL,
    Detail       NVARCHAR(400)    NULL,
    AtUtc        DATETIME2(0)     NOT NULL CONSTRAINT DF_SupportGrant_AtUtc DEFAULT SYSUTCDATETIME()
);
"@)
    $b.Add(@"
-- one row per role a grant holds open, written with the role change in one transaction
IF OBJECT_ID(N'cfg.SupportJitMarker') IS NULL
CREATE TABLE cfg.SupportJitMarker (
    MarkerId     BIGINT           IDENTITY(1,1) NOT NULL CONSTRAINT PK_SupportJitMarker PRIMARY KEY,
    GrantId      UNIQUEIDENTIFIER NOT NULL,
    RoleName     SYSNAME          NOT NULL CONSTRAINT CK_SupportJitMarker_Role CHECK (RoleName IN (N'db_owner', N'db_datareader')),
    Sid          VARBINARY(85)    NOT NULL,
    PreExisting  BIT              NOT NULL,
    AddedUtc     DATETIME2(0)     NOT NULL CONSTRAINT DF_SupportJitMarker_AddedUtc DEFAULT SYSUTCDATETIME(),
    ExpiresUtc   DATETIME2(0)     NOT NULL,
    ClosedUtc    DATETIME2(0)     NULL,
    CloseReason  NVARCHAR(16)     NULL
);
"@)
    $b.Add(@"
-- the consent is the customer's: written by the database owner (the customer's admin: Grant-SISupportAccess, the guided
-- install), or ONCE into the empty table by the updater as a DERIVED consent (from the Support app's Key Vault role). Every
-- other writer is refused -- the engine can never name a principal or raise a level.
EXEC (N'CREATE OR ALTER TRIGGER cfg.TR_SupportConsent_Owner ON cfg.SupportConsent AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    IF ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) = 1 RETURN;
    IF (NOT EXISTS (SELECT 1 FROM deleted)) AND NOT EXISTS (SELECT 1 FROM inserted WHERE Source <> N''derived'')
       AND (SELECT COUNT(*) FROM cfg.SupportConsent) = (SELECT COUNT(*) FROM inserted)
       AND (ISNULL(IS_ROLEMEMBER(N''si_updater''), 0) = 1 OR ISNULL(IS_ROLEMEMBER(N''db_ddladmin''), 0) = 1) RETURN;
    -- the level the customer set in the Invardia portal, applied by the UPDATER from its own call to Invardia (framework
    -- SUPPORT ACCESS point 2): it may write a row only as ConsentedBy N''Invardia portal'', or remove the row (level none)
    IF (ISNULL(IS_ROLEMEMBER(N''si_updater''), 0) = 1 OR ISNULL(IS_ROLEMEMBER(N''db_ddladmin''), 0) = 1)
       AND NOT EXISTS (SELECT 1 FROM inserted WHERE Source <> N''customer'' OR ConsentedBy <> N''Invardia portal'') RETURN;
    THROW 51806, N''cfg.SupportConsent: the consent is written by the customer admin (Grant-SISupportAccess) only'', 1;
END');
"@)
    $b.Add(@"
-- each level keeps the end it was given. The open procedure of releases up to 3.1.130 lengthened EVERY open role with a new
-- open, and it stays signed in an existing install until an admin renews it: this trigger, which comes with the update, puts a
-- role back to the last end that was asked for ITS OWN level since it was opened. It only ever makes an end earlier.
EXEC (N'CREATE OR ALTER TRIGGER cfg.TR_SupportGrant_OwnEnd ON cfg.SupportGrant AFTER INSERT AS
BEGIN
    SET NOCOUNT ON;
    IF (NOT EXISTS (SELECT 1 FROM inserted WHERE Action = N''open'')) RETURN;
    UPDATE m SET ExpiresUtc = g.LastUntil
      FROM cfg.SupportJitMarker AS m
     CROSS APPLY (SELECT MAX(s.MaxUntilUtc) AS LastUntil FROM cfg.SupportGrant AS s
                   WHERE s.Action = N''open'' AND s.AtUtc >= m.AddedUtc
                     AND s.LevelGranted = CASE m.RoleName WHEN N''db_owner'' THEN N''setup'' ELSE N''troubleshoot'' END) AS g
     WHERE m.ClosedUtc IS NULL AND g.LastUntil < m.ExpiresUtc;
END');
"@)
    foreach ($n in 'Open', 'Close', 'Sweep', 'Status') {
        $text = (Get-SISupportGrantProcedureText -Name $n).Replace("'", "''")
        $b.Add(("-- {0}: created once, never altered (that would drop its signature)`nIF OBJECT_ID(N'cfg.SupportGrant{1}') IS NULL EXEC (N'{2}');" -f $script:SISupportGrant.Marker, $n, $text.TrimEnd()))
    }
    # LF only, whatever line endings this file was checked out with (the schema file's block is compared with it)
    ($b.ToArray() -join "`n`n") -replace "`r`n", "`n"
}

function Get-SISupportGrantSchemaFileBlock {
    <# PURE. The block as sql\si-pro-settings.sql carries it: the markers + Get-SISupportGrantSchemaSql. #>
    "-- >>> GENERATED SUPPORT GRANT (engine\pro-settings\SI-SupportGrantSql.ps1, Get-SISupportGrantSchemaSql) -- do not edit by hand`n`n" +
    (Get-SISupportGrantSchemaSql) + "`n`n-- <<< GENERATED SUPPORT GRANT"
}

function Get-SISupportGrantRenewSql {
    <#
        PURE. ADMIN STEPS ONLY (never in the schema file the updater runs): drops each procedure whose stored text is EXACTLY
        an earlier release's (its SHA-256 in the contract's Earlier list, compared as the sign step compares), so the schema
        that follows creates it from this release's text and the sign step signs it. A text that is this release's, or that
        no release made (changed by hand), is left as it is. '' when no earlier text is listed.
    #>
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($n in @($script:SISupportGrant.Earlier.Keys)) {
        $hashes = @($script:SISupportGrant.Earlier[$n] | Where-Object { "$_" -match '^0x[0-9A-Fa-f]{64}$' })
        if (-not $hashes.Count) { continue }
        $p = 'cfg.SupportGrant' + $n
        $out.Add(("-- {2}: an earlier release's {0}: replaced by this release's text below, then signed by the sign step`nIF OBJECT_ID(N'{0}') IS NOT NULL AND HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(N'{0}')), NCHAR(13), N'')) IN ({1}) DROP PROCEDURE {0};" -f $p, ($hashes -join ', '), $script:SISupportGrant.Marker))
    }
    ($out.ToArray() -join "`n`n")
}

function ConvertTo-SISupportGrantSid {
    <# PURE. The SID of an Entra application's database user: its CLIENT id as [guid]::ToByteArray() (0x + 32 hex). #>
    param([Parameter(Mandatory)][string]$ClientId)
    '0x' + ((([guid]$ClientId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
}

function Get-SISupportGrantAdminSteps {
    <#
        PURE. THE ADMIN STEPS, per database, in order -- run by the database owner (the guided install, or Invardia support
        through setup\Install-SISupportGrantProcedure.ps1). Each ONLY ADDS; nothing of today's access is removed (4a: the old
        path stays until the later, customer-run cut-over). @{ Step; Purpose; Sql }, each ending with one value (Value):
          schema   the tables, the trigger and the procedures (created once)
          user     the Support app's own database user (WITH SID = its client id, TYPE = E) when it has none, and the
                   read-only role si_support_read (VIEW DEFINITION, VIEW DATABASE STATE, SHOWPLAN -- metadata, health and
                   query plans, no data)
                   with the Support app in it: the standing read-only access 4a requires BEFORE anything is made JIT
          consent  the consent row (-Level, -Source customer | derived) -- a customer consent replaces a derived one; a
                   derived one never replaces a customer one
          sign     only a procedure whose text is THIS release's is signed (else refused, nothing signed); a new
                   certificate (2099, private key removed) whose user is in db_owner -- only when not signed yet; then (#1374)
                   every predecessor support signer certificate that signs nothing is dropped with its db_owner user
          grants   EXECUTE as the contract says (si_engine, si_web), DENY of writes on the three tables to the product's
                   roles, DENY ALTER on the procedures to si_updater
        -Level '' leaves the consent step out (a database whose consent is copied later).
    #>
    param([Parameter(Mandatory)][string]$ClientId, [string]$UserName = 'invardia-support-app', [ValidateSet('', 'troubleshoot', 'setup')][string]$Level = '',
          [ValidateSet('customer', 'derived')][string]$Source = 'customer', [string]$By = 'setup')
    $null = [guid]$ClientId
    $c = $script:SISupportGrant
    $sid = ConvertTo-SISupportGrantSid -ClientId $ClientId
    $un = $UserName.Replace(']', ']]'); $uq = $UserName.Replace("'", "''")
    $byq = ([string]$By).Replace("'", "''"); if ($byq.Length -gt 200) { $byq = $byq.Substring(0, 200) }
    $rr = $c.ReadRole; $px = $c.SignerPrefix
    $steps = [System.Collections.Generic.List[object]]::new()
    $steps.Add([pscustomobject]@{ Step = 'schema'; Purpose = 'the support grant tables, the consent trigger and the four procedures (created once, never altered; an earlier release''s procedure is replaced by this release''s)'
        Sql = (Get-SISupportGrantRenewSql) + "`n`n" + (Get-SISupportGrantSchemaSql) + "`nSELECT N'schema' AS Value;" })
    $steps.Add([pscustomobject]@{ Step = 'user'; Purpose = ('the Support app''s own database user and the standing READ-ONLY role {0} (metadata, health and query plans; no table data)' -f $rr); Sql = @"
DECLARE @s nvarchar(400);
DECLARE @n sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $sid AND principal_id > 4 AND type NOT IN ('R', 'A', 'C', 'K'));
IF @n IS NULL BEGIN EXEC (N'CREATE USER [$($un.Replace("'", "''"))] WITH SID = $sid, TYPE = E'); SET @n = N'$uq'; END
IF DATABASE_PRINCIPAL_ID(N'$rr') IS NULL EXEC (N'CREATE ROLE [$rr] AUTHORIZATION [dbo]');
GRANT VIEW DEFINITION TO [$rr];
GRANT VIEW DATABASE STATE TO [$rr];
GRANT SHOWPLAN TO [$rr];
-- DATA-SI3-040 (3.1.112): never the trail's value columns, also while a just-in-time support grant is open (the masked view
-- cfg.vAuditEventSupport is what support reads; sql\si-pro-settings.sql states the same DENY)
IF OBJECT_ID(N'cfg.AuditEvent') IS NOT NULL DENY SELECT ON OBJECT::cfg.AuditEvent (BeforeJson, AfterJson) TO [$rr];
IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr') AND m.member_principal_id = DATABASE_PRINCIPAL_ID(@n))
BEGIN SET @s = N'ALTER ROLE [$rr] ADD MEMBER ' + QUOTENAME(@n) + N';'; EXEC (@s); END
SELECT @n + N'|' + CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr') AND m.member_principal_id = DATABASE_PRINCIPAL_ID(@n)) THEN N'1' ELSE N'0' END AS Value;
"@ })
    if ($Level) {
        $guard = if ($Source -eq 'derived') { "AND NOT EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1 AND Source = N'customer')" } else { '' }
        $steps.Add([pscustomobject]@{ Step = 'consent'; Purpose = ('the customer''s consent: level {0} ({1})' -f $Level, $Source); Sql = @"
IF NOT EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1)
    INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, CONVERT(uniqueidentifier, N'$(([guid]$ClientId).ToString())'), N'$Level', N'$Source', N'$byq');
ELSE IF NOT EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1 AND AppId = CONVERT(uniqueidentifier, N'$(([guid]$ClientId).ToString())') AND [Level] = N'$Level' AND Source = N'$Source') $guard
    UPDATE cfg.SupportConsent SET AppId = CONVERT(uniqueidentifier, N'$(([guid]$ClientId).ToString())'), [Level] = N'$Level', Source = N'$Source', ConsentedBy = N'$byq', ConsentedUtc = SYSUTCDATETIME() WHERE Id = 1;
SELECT [Level] + N'|' + Source AS Value FROM cfg.SupportConsent WHERE Id = 1;
"@ })
    }
    $hashes = foreach ($n in 'Open', 'Close', 'Sweep', 'Status') { "(N'cfg.SupportGrant$n', $(Get-SISupportGrantProcedureSha256 -Name $n))" }
    $steps.Add([pscustomobject]@{ Step = 'sign'; Purpose = 'sign the four procedures with a new in-database certificate in db_owner (expiry 2099, private key removed) -- only this release''s text, only when unsigned; a predecessor support signer that signs nothing is dropped with its user (#1374)'; Sql = @"
DECLARE @want TABLE (Name sysname PRIMARY KEY, Sha varbinary(32));
INSERT @want (Name, Sha) VALUES $($hashes -join ', ');
IF EXISTS (SELECT 1 FROM @want AS w WHERE OBJECT_ID(w.Name) IS NULL)
    THROW 51807, N'a support grant procedure is missing -- run the schema step first; nothing was signed', 1;
IF EXISTS (SELECT 1 FROM @want AS w WHERE HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')) <> w.Sha)
    THROW 51807, N'a support grant procedure is not this release''s text (changed by hand?) -- nothing was signed', 1;
IF EXISTS (SELECT 1 FROM @want AS w WHERE NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint
                                                     WHERE cp.major_id = OBJECT_ID(w.Name) AND c.name LIKE N'$px%'))
BEGIN
    DECLARE @s nvarchar(max), @name sysname;
    DECLARE @cert sysname = N'${px}_' + FORMAT(SYSUTCDATETIME(), 'yyyyMMddHHmmssfff');
    DECLARE @pw nvarchar(200) = CONVERT(nvarchar(36), NEWID()) + N'Si1!' + CONVERT(nvarchar(36), NEWID());
    SET @s = N'CREATE CERTIFICATE ' + QUOTENAME(@cert) + N' ENCRYPTION BY PASSWORD = ' + QUOTENAME(@pw, '''')
           + N' WITH SUBJECT = ''SecurityInsight support grant signer'', EXPIRY_DATE = ''20991231'';';
    EXEC sys.sp_executesql @s;
    SET @s = N'CREATE USER ' + QUOTENAME(@cert) + N' FROM CERTIFICATE ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s;
    SET @s = N'ALTER ROLE db_owner ADD MEMBER ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s;
    DECLARE w CURSOR LOCAL FAST_FORWARD FOR SELECT Name FROM @want ORDER BY Name;
    OPEN w; FETCH NEXT FROM w INTO @name;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        -- an earlier support signature on the procedure goes first (one signer per procedure)
        DECLARE @old sysname = (SELECT TOP (1) c.name FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(@name) AND c.name LIKE N'$px%');
        IF @old IS NOT NULL BEGIN SET @s = N'DROP SIGNATURE FROM ' + @name + N' BY CERTIFICATE ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s; END
        SET @s = N'ADD SIGNATURE TO ' + @name + N' BY CERTIFICATE ' + QUOTENAME(@cert) + N' WITH PASSWORD = ' + QUOTENAME(@pw, '''') + N';';
        EXEC sys.sp_executesql @s;
        FETCH NEXT FROM w INTO @name;
    END
    CLOSE w; DEALLOCATE w;
    SET @s = N'ALTER CERTIFICATE ' + QUOTENAME(@cert) + N' REMOVE PRIVATE KEY;'; EXEC sys.sp_executesql @s;
END
-- #1374: a PREDECESSOR support signer that signs nothing any more (after a re-sign above, or a leftover of an earlier one --
-- seen live 2026-11-25: a 2026-11-04 signer signed nothing) is dropped in this same batch: first its certificate-mapped user
-- (its db_owner membership goes with it), then the certificate. A support signer that still signs anything is never touched.
DECLARE @oldc sysname, @oldu sysname, @ds nvarchar(400);
DECLARE oldsig CURSOR LOCAL FAST_FORWARD FOR
    SELECT c.name FROM sys.certificates AS c WHERE c.name LIKE N'$px%' AND NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS cp WHERE cp.thumbprint = c.thumbprint);
OPEN oldsig; FETCH NEXT FROM oldsig INTO @oldc;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @oldu = (SELECT TOP (1) u.name FROM sys.database_principals AS u JOIN sys.certificates AS c ON c.sid = u.sid WHERE c.name = @oldc AND u.[type] = 'C');
    IF @oldu IS NOT NULL BEGIN SET @ds = N'DROP USER ' + QUOTENAME(@oldu) + N';'; EXEC sys.sp_executesql @ds; END
    SET @ds = N'DROP CERTIFICATE ' + QUOTENAME(@oldc) + N';'; EXEC sys.sp_executesql @ds;
    FETCH NEXT FROM oldsig INTO @oldc;
END
CLOSE oldsig; DEALLOCATE oldsig;
SELECT CONVERT(nvarchar(10), COUNT(*)) AS Value FROM @want AS w WHERE EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint
                                                     WHERE cp.major_id = OBJECT_ID(w.Name) AND c.name LIKE N'$px%' AND c.pvt_key_encryption_type = 'NA');
"@ })
    $g = New-Object System.Collections.Generic.List[string]
    foreach ($role in $c.Execute.Keys) {
        foreach ($p in $c.Execute[$role]) { $g.Add("IF DATABASE_PRINCIPAL_ID(N'$role') IS NOT NULL GRANT EXECUTE ON OBJECT::$p TO [$role];") }
    }
    # 3.1.99 (owner decision a916bd92): the claim of a signed open, made by the Pro schema (no table or procedure of these steps) --
    # its EXECUTE for the engine is given here too, so an install without the signed grant procedure has it from this step
    $g.Add("IF OBJECT_ID(N'$($c.Claim)') IS NOT NULL AND DATABASE_PRINCIPAL_ID(N'si_engine') IS NOT NULL GRANT EXECUTE ON OBJECT::$($c.Claim) TO [si_engine];")
    foreach ($t in $c.Tables) { foreach ($role in 'si_engine', 'si_web', 'si_mcp', 'si_tagging', 'si_templates') { $g.Add("IF DATABASE_PRINCIPAL_ID(N'$role') IS NOT NULL DENY INSERT, UPDATE, DELETE ON OBJECT::$t TO [$role];") } }
    foreach ($p in $c.Procedures) { $g.Add("IF DATABASE_PRINCIPAL_ID(N'si_updater') IS NOT NULL DENY ALTER ON OBJECT::$p TO [si_updater];") }
    $g.Add("SELECT N'grants' AS Value;")
    $steps.Add([pscustomobject]@{ Step = 'grants'; Purpose = 'EXECUTE for the engine (open, close, sweep, status) and the web app (sweep); no product role may write the three tables; the updater may not alter the procedures'; Sql = ($g.ToArray() -join "`n") })
    $steps.ToArray()
}

function Get-SISupportGrantStateSql {
    <#
        PURE. READ ONLY, one row -- the read-back of the admin steps (the caller's own catalog view; the admin sees all):
        the tables, the procedures (there / this release's text / signed / private key gone / signer in db_owner), the
        Support app's user and its read-only role, the read-only role's SHOWPLAN (owner 2026-11-27), the consent, si_engine's
        EXECUTE on the four procedures and on the claim of a signed open (Pro database only).
    #>
    param([Parameter(Mandatory)][string]$ClientId)
    $sid = ConvertTo-SISupportGrantSid -ClientId $ClientId
    $c = $script:SISupportGrant; $px = $c.SignerPrefix; $rr = $c.ReadRole
    $hashes = foreach ($n in 'Open', 'Close', 'Sweep', 'Status') { "(N'cfg.SupportGrant$n', $(Get-SISupportGrantProcedureSha256 -Name $n))" }
    @"
DECLARE @want TABLE (Name sysname PRIMARY KEY, Sha varbinary(32));
INSERT @want (Name, Sha) VALUES $($hashes -join ', ');
DECLARE @uid int = (SELECT TOP (1) principal_id FROM sys.database_principals WHERE sid = $sid AND principal_id > 4 AND type NOT IN ('R', 'A', 'C', 'K'));
SELECT DB_NAME() AS [Database],
       (SELECT COUNT(*) FROM (VALUES (N'cfg.SupportConsent'), (N'cfg.SupportGrant'), (N'cfg.SupportJitMarker')) AS t(n) WHERE OBJECT_ID(t.n) IS NOT NULL) AS Tables,
       (SELECT COUNT(*) FROM @want WHERE OBJECT_ID(Name) IS NOT NULL) AS Procedures,
       (SELECT COUNT(*) FROM @want AS w WHERE HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')) = w.Sha) AS [Current],
       (SELECT COUNT(*) FROM @want AS w WHERE EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint
           WHERE cp.major_id = OBJECT_ID(w.Name) AND c.name LIKE N'$px%' AND c.pvt_key_encryption_type = 'NA' AND c.expiry_date >= '20991231')) AS Signed,
       CASE WHEN EXISTS (SELECT 1 FROM sys.certificates AS c JOIN sys.database_principals AS u ON u.sid = c.sid
                         JOIN sys.database_role_members AS m ON m.member_principal_id = u.principal_id AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner')
                         WHERE c.name LIKE N'$px%') THEN 1 ELSE 0 END AS SignerOwner,
       CASE WHEN @uid IS NULL THEN 0 ELSE 1 END AS UserPresent,
       CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr')) THEN 1 ELSE 0 END AS ReadOnlyHeld,
       CASE WHEN DATABASE_PRINCIPAL_ID(N'$rr') IS NULL THEN NULL WHEN EXISTS (SELECT 1 FROM sys.database_permissions AS rp WHERE rp.class = 0 AND rp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$rr')
           AND rp.permission_name = N'SHOWPLAN' AND rp.[state] IN ('G', 'W')) THEN 1 ELSE 0 END AS ReadRolePlan,
       CASE WHEN OBJECT_ID(N'cfg.SupportConsent') IS NULL THEN NULL ELSE (SELECT [Level] + N'|' + Source FROM cfg.SupportConsent WHERE Id = 1) END AS Consent,
       (SELECT COUNT(*) FROM @want AS w JOIN sys.database_permissions AS dp ON dp.class = 1 AND dp.major_id = OBJECT_ID(w.Name)
         WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND dp.permission_name = N'EXECUTE' AND dp.[state] IN ('G', 'W')) AS EngineExecute,
       CASE WHEN OBJECT_ID(N'$($c.Claim)') IS NULL THEN NULL WHEN EXISTS (SELECT 1 FROM sys.database_permissions AS dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'$($c.Claim)')
         AND dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND dp.permission_name = N'EXECUTE' AND dp.[state] IN ('G', 'W')) THEN 1 ELSE 0 END AS ClaimExecute,
       CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN 0 ELSE 1 END AS ProDatabase;
"@
}

function ConvertFrom-SISupportGrantState {
    <# PURE. The row of Get-SISupportGrantStateSql -> @{ Database; Tables; Procedures; Current; Signed; SignerOwner; UserPresent;
       ReadOnlyHeld; ReadRolePlan; Consent; EngineExecute; Ok; Lines; Notes }. Ok = the model is in place on this database.
       ReadRolePlan: the read-only role holds SHOWPLAN ($true / $false; $null = no role, or not read). A role WITHOUT it is a
       NOTE only (Notes), never a line of Lines and never a reason Ok is false: an install made before 2026-11-27 lacks it
       until Invardia gives it. #>
    param($Row)
    $get = { param($k) if ($null -eq $Row) { $null } elseif ($Row -is [System.Collections.IDictionary]) { $Row[$k] } elseif ($Row -is [System.Data.DataRow]) { $Row[$k] } elseif ($Row.PSObject.Properties[$k]) { $Row.$k } else { $null } }
    $s = { param($k) $v = & $get $k; if ($null -eq $v -or $v -is [System.DBNull]) { '' } else { [string]$v } }
    $i = { param($k) $n = 0; [void][int]::TryParse((& $s $k), [ref]$n); $n }
    $b = { param($k) (& $s $k) -in '1', 'True' }
    $o = [ordered]@{ Database = (& $s 'Database'); Tables = (& $i 'Tables'); Procedures = (& $i 'Procedures'); Current = (& $i 'Current'); Signed = (& $i 'Signed')
                     SignerOwner = (& $b 'SignerOwner'); UserPresent = (& $b 'UserPresent'); ReadOnlyHeld = (& $b 'ReadOnlyHeld'); Consent = (& $s 'Consent')
                     ReadRolePlan = $(switch (& $s 'ReadRolePlan') { { $_ -in '1', 'True' } { $true; break } { $_ -in '0', 'False' } { $false; break } default { $null } })
                     EngineExecute = (& $i 'EngineExecute'); ClaimExecute = $(switch (& $s 'ClaimExecute') { '1' { $true } '0' { $false } default { $null } }); Ok = $false; Lines = @(); Notes = @() }
    $l = New-Object System.Collections.Generic.List[string]
    if ($o.Tables -lt 3) { $l.Add(('{0} of the 3 support grant tables are there' -f $o.Tables)) }
    if ($o.Procedures -lt 4) { $l.Add(('{0} of the 4 support grant procedures are there' -f $o.Procedures)) }
    elseif ($o.Current -lt 4) { $l.Add(('{0} of the 4 procedures are this release''s text' -f $o.Current)) }
    if ($o.Signed -lt 4) { $l.Add(('{0} of the 4 procedures are signed (certificate to 2099, private key removed)' -f $o.Signed)) }
    if (-not $o.SignerOwner) { $l.Add('the signer certificate''s user is not in db_owner') }
    if (-not $o.UserPresent) { $l.Add('the Support app has no database user here') }
    elseif (-not $o.ReadOnlyHeld) { $l.Add(('the Support app is not in the read-only role {0}' -f $script:SISupportGrant.ReadRole)) }
    if (-not $o.Consent) { $l.Add('no consent is recorded here') }
    if ($o.EngineExecute -lt 4) { $l.Add(('the engine (si_engine) may EXECUTE {0} of the 4 procedures' -f $o.EngineExecute)) }
    if ($o.ClaimExecute -eq $false) { $l.Add('the engine (si_engine) may not run cfg.SupportChangeClaim -- the claim of a signed support request is not in place') }
    $o.Lines = $l.ToArray(); $o.Ok = ($l.Count -eq 0)
    $nt = @()
    if ($o.ReadRolePlan -eq $false) { $nt += 'the read-only support role cannot read query plans yet' }
    if ($null -eq $o.ClaimExecute -and (& $b 'ProDatabase')) { $nt += 'the claim of signed support requests (cfg.SupportChangeClaim) is not made here yet -- the update to 3.1.99 or later makes it' }
    $o.Notes = $nt
    [pscustomobject]$o
}

function Get-SISupportStandingOffSql {
    <#
        PURE. READS ONLY. #1151 (1), 3.1.124 (framework SUPPORT-APP-DB-1, the owner 2026-12-27): DOES THE SUPPORT APP HOLD A STANDING
        db_owner IN THIS DATABASE, and does the just-in-time path read back here? An update takes no right away: until 3.1.123
        this batch took the role off; now it says what is there. Run by the database setup job (caj-si-dbinit) when the updater
        names the Support app (SI_DBINIT_SUPPORT_STANDING_OFF). Never THROWS for "not ready": it answers. ONE row: State (none =
        it holds no db_owner | absent = it has no user here | kept = it holds db_owner), Roles (its roles), Why (kept: that an
        update takes no right away, and what of the just-in-time path does not read back).
    #>
    param([Parameter(Mandatory)][string]$ClientId)
    $c = $script:SISupportGrant
    $sid = ConvertTo-SISupportGrantSid -ClientId $ClientId
    $px = $c.SignerPrefix; $rr = $c.ReadRole
    $hashes = foreach ($n in 'Open', 'Close', 'Sweep', 'Status') { "(N'cfg.SupportGrant$n', $(Get-SISupportGrantProcedureSha256 -Name $n))" }
    @"
SET XACT_ABORT ON;
DECLARE @want TABLE (Name sysname PRIMARY KEY, Sha varbinary(32));
INSERT @want (Name, Sha) VALUES $($hashes -join ', ');
DECLARE @uid int = (SELECT TOP (1) principal_id FROM sys.database_principals WHERE sid = $sid AND principal_id > 4 AND type NOT IN ('R', 'A', 'C', 'K'));
DECLARE @state nvarchar(10) = N'kept', @why nvarchar(1000) = N'an update takes no right away; ', @consent int = 0, @open int = 0;
IF @uid IS NULL SET @state = N'absent';
ELSE IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner')) SET @state = N'none';
ELSE
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = @uid AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$rr')) SET @why += N'not in the read-only role $rr; ';
    IF (SELECT COUNT(*) FROM @want AS w WHERE HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')) = w.Sha) < 4 SET @why += N'the 4 support grant procedures are not all this release''s text; ';
    IF (SELECT COUNT(*) FROM @want AS w WHERE EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint
           WHERE cp.major_id = OBJECT_ID(w.Name) AND c.name LIKE N'$px%' AND c.pvt_key_encryption_type = 'NA' AND c.expiry_date >= '20991231')) < 4 SET @why += N'the 4 procedures are not all signed; ';
    IF NOT EXISTS (SELECT 1 FROM sys.certificates AS c JOIN sys.database_principals AS u ON u.sid = c.sid
                   JOIN sys.database_role_members AS m ON m.member_principal_id = u.principal_id AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner')
                   WHERE c.name LIKE N'$px%') SET @why += N'the signer is not in db_owner; ';
    IF (SELECT COUNT(*) FROM @want AS w JOIN sys.database_permissions AS dp ON dp.class = 1 AND dp.major_id = OBJECT_ID(w.Name)
        WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND dp.permission_name = N'EXECUTE' AND dp.[state] IN ('G', 'W')) < 4 SET @why += N'the engine may not run all 4 procedures; ';
    IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL EXEC sys.sp_executesql N'SELECT @o = COUNT(*) FROM cfg.SupportConsent WHERE Id = 1;', N'@o int OUTPUT', @o = @consent OUTPUT;
    IF @consent = 0 SET @why += N'no consent is recorded; ';
    IF OBJECT_ID(N'cfg.SupportJitMarker') IS NOT NULL EXEC sys.sp_executesql N'SELECT @o = COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL AND ExpiresUtc > SYSUTCDATETIME();', N'@o int OUTPUT', @o = @open OUTPUT;
    IF @open > 0 SET @why += N'a just-in-time grant is open now; ';
END
SELECT @state AS State,
       ISNULL((SELECT STRING_AGG(CONVERT(nvarchar(max), r.name), N',') FROM sys.database_role_members AS m
               JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = @uid), N'') AS Roles,
       LEFT(@why, 400) AS Why;
"@
}

function ConvertFrom-SISupportStandingOffRow {
    <# PURE. The row of Get-SISupportStandingOffSql -> @{ State (off | none | absent | kept); Roles[]; Why }. Anything that is not
       one of the four words is 'kept' (never read as "taken off"). #>
    param($Row)
    $get = { param($k) if ($null -eq $Row) { '' } elseif ($Row -is [System.Collections.IDictionary]) { [string]$Row[$k] } elseif ($Row -is [System.Data.DataRow]) { $v = $Row[$k]; if ($v -is [System.DBNull]) { '' } else { [string]$v } } elseif ($Row.PSObject.Properties[$k]) { [string]$Row.$k } else { '' } }
    $st = (& $get 'State').Trim().ToLowerInvariant()
    if ($st -notin 'off', 'none', 'absent', 'kept') { $st = 'kept' }
    $roles = @((& $get 'Roles') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $why = (& $get 'Why').Trim().TrimEnd(';').Trim()
    if ($st -eq 'kept' -and -not $why) { $why = 'no answer from the database' }
    if ($st -eq 'off' -and $roles -contains 'db_owner') { $st = 'kept'; $why = 'db_owner is still read back after the change' }
    [pscustomobject]@{ State = $st; Roles = $roles; Why = $why }
}

function Get-SISupportGrantVersionSql {
    <#
        PURE. READ ONLY (#1547): which release's text each of the four procedures carries in THIS database -- the hash exactly
        as the sign step computes it (SHA-256 of the stored text, line endings removed; '' when the procedure is missing or
        the reader may not see its text: VIEW DEFINITION), whether a support signer signs it, and the database's own list of
        the other support grant databases (cfg.InstallState 'SupportGrantDatabases', Pro database only; '' elsewhere).
        One row per procedure: Database, Name, Present, Sha, Signed, Databases.
    #>
    $px = $script:SISupportGrant.SignerPrefix
    $vals = (@($script:SISupportGrant.Procedures) | ForEach-Object { "(N'$_')" }) -join ', '
    @"
SET NOCOUNT ON;
DECLARE @dbs nvarchar(max) = N'';
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT @dbs = Value FROM cfg.InstallState WHERE Name = N'SupportGrantDatabases';
SELECT DB_NAME() AS [Database], v.n AS Name,
       CASE WHEN OBJECT_ID(v.n) IS NULL THEN 0 ELSE 1 END AS Present,
       ISNULL(CONVERT(nvarchar(66), HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(v.n)), NCHAR(13), N'')), 1), N'') AS Sha,
       CASE WHEN EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint
                         WHERE cp.major_id = OBJECT_ID(v.n) AND c.name LIKE N'$px%') THEN 1 ELSE 0 END AS Signed,
       ISNULL(@dbs, N'') AS Databases
FROM (VALUES $vals) AS v(n)
ORDER BY v.n;
"@
}

function ConvertFrom-SISupportGrantVersion {
    <#
        PURE (#1547). The rows of Get-SISupportGrantVersionSql for ONE database -> @{ Database; Current[]; Earlier[]; Other[];
        Missing[]; Unread[]; Databases[] }: Current = this release's text; Earlier = an earlier release's text (its hash in the
        contract's Earlier list -- the admin re-sign replaces it); Other = a text no release made (changed by hand: the admin
        steps never touch it); Missing = not there; Unread = there but its text could not be read (no VIEW DEFINITION).
    #>
    param([AllowNull()][string]$Database, $Rows)
    $get = { param($r, $k) if ($null -eq $r) { '' } elseif ($r -is [System.Collections.IDictionary]) { [string]$r[$k] } elseif ($r -is [System.Data.DataRow]) { $v = $r[$k]; if ($v -is [System.DBNull]) { '' } else { [string]$v } } elseif ($r.PSObject.Properties[$k]) { [string]$r.$k } else { '' } }
    $o = [ordered]@{ Database = "$Database"; Current = @(); Earlier = @(); Other = @(); Missing = @(); Unread = @(); Databases = @() }
    $cur = [System.Collections.Generic.List[string]]::new(); $ear = [System.Collections.Generic.List[string]]::new()
    $oth = [System.Collections.Generic.List[string]]::new(); $mis = [System.Collections.Generic.List[string]]::new(); $unr = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $name = (& $get $r 'Name').Trim(); if (-not $name) { continue }
        if (-not $o.Database) { $o.Database = (& $get $r 'Database').Trim() }
        if (-not @($o.Databases).Count) { $o.Databases = @((& $get $r 'Databases') -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9_.-]{1,128}$' } | Select-Object -Unique) }
        $short = $name -replace '^cfg\.SupportGrant', ''
        if ((& $get $r 'Present') -notin '1', 'True') { $mis.Add($name); continue }
        $sha = (& $get $r 'Sha').Trim().ToUpperInvariant() -replace '^0X', '0x'
        if (-not $sha) { $unr.Add($name); continue }
        $now = if ($short -in 'Open', 'Close', 'Sweep', 'Status') { (Get-SISupportGrantProcedureSha256 -Name $short).ToUpperInvariant() -replace '^0X', '0x' } else { '' }
        $old = @(if ($script:SISupportGrant.Earlier.Contains($short)) { @($script:SISupportGrant.Earlier[$short]) | ForEach-Object { ([string]$_).ToUpperInvariant() -replace '^0X', '0x' } })
        if ($now -and $sha -eq $now) { $cur.Add($name) } elseif ($old -contains $sha) { $ear.Add($name) } else { $oth.Add($name) }
    }
    $o.Current = $cur.ToArray(); $o.Earlier = $ear.ToArray(); $o.Other = $oth.ToArray(); $o.Missing = $mis.ToArray(); $o.Unread = $unr.ToArray()
    [pscustomobject]$o
}

function Get-SISupportGrantVersionLine {
    <#
        PURE (#1547). The updater's words for ONE database's version read: @{ Line; Support } -- Line '' when every procedure
        is this release's (nothing said); Support = the Support-app step (Invardia re-signs through the Support app) when one
        is an earlier release's text, else ''. Missing procedures are the database setup job's / the guided install's (said,
        no step); a hand-changed text is said as such (the admin steps never drop it); an unread text is "not checked".
    #>
    param([Parameter(Mandatory)]$Version)
    $db = if ("$($Version.Database)".Trim()) { "$($Version.Database)".Trim() } else { 'a product database' }
    $parts = [System.Collections.Generic.List[string]]::new(); $support = ''
    if (@($Version.Earlier).Count) {
        $support = ('the support procedures {0} in {1} are an earlier release''s -- Invardia re-signs them through the Support app (the admin steps, no support session open)' -f (@($Version.Earlier) -join ', '), $db)
        $parts.Add($support)
    }
    if (@($Version.Other).Count) { $parts.Add(('the support procedures {0} in {1} are no release''s text (changed by hand?) -- left as they are; the sign step refuses them' -f (@($Version.Other) -join ', '), $db)) }
    if (@($Version.Missing).Count) { $parts.Add(('the support procedures {0} are not in {1} yet -- the database setup job makes them' -f (@($Version.Missing) -join ', '), $db)) }
    if (@($Version.Unread).Count) { $parts.Add(('the support procedures {0} in {1}: not checked (their text cannot be read here)' -f (@($Version.Unread) -join ', '), $db)) }
    [pscustomobject]@{ Line = $(if ($parts.Count) { 'support procedures: ' + ($parts.ToArray() -join '; ') } else { '' }); Support = $support }
}

function Get-SISupportGrantCallSql {
    <# PURE. The one statement the job / the heartbeat / the web app sends: parameters only (never a value in the text). #>
    param([Parameter(Mandatory)][ValidateSet('Open', 'Close', 'Sweep', 'Status')][string]$Name)
    switch ($Name) {
        'Open'   { 'EXEC cfg.SupportGrantOpen @RequestId = @RequestId, @Level = @Level, @MaxUntilUtc = @MaxUntilUtc, @Reason = @Reason, @Ticket = @Ticket, @StartedBy = @StartedBy;' }
        'Close'  { 'EXEC cfg.SupportGrantClose @RequestId = @RequestId, @Reason = @Reason, @StartedBy = @StartedBy;' }
        'Sweep'  { 'EXEC cfg.SupportGrantSweep @By = @By;' }
        'Status' { "IF OBJECT_ID(N'cfg.SupportGrantStatus') IS NOT NULL EXEC cfg.SupportGrantStatus;" }
    }
}

function Get-SISupportGrantErrorResult {
    <#
        PURE. What a failed call means: the procedure's THROW number (from the exception, its inner exceptions, or the text)
        -> the job's result word (not-prepared | bad-request | no-consent | failed | refused). Anything else = 'failed'.
    #>
    param($ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    $nums = New-Object System.Collections.Generic.List[int]
    $text = ''
    for ($e = $ex; $null -ne $e; $e = $e.InnerException) {
        $text += ' ' + [string]$e.Message
        if ($e.PSObject.Properties['Number']) { try { $nums.Add([int]$e.Number) } catch { } }
    }
    foreach ($m in [regex]::Matches($text, '\b(518\d\d)\b')) { $nums.Add([int]$m.Groups[1].Value) }
    foreach ($n in $nums) { $k = [string]$n; if ($script:SISupportGrant.Errors.Contains($k)) { return [string]$script:SISupportGrant.Errors[$k] } }
    if ($text -match '(?i)not signed') { return 'not-prepared' }
    if ($text -match '(?i)no consent') { return 'no-consent' }
    if ($text -match '(?i)Could not find stored procedure') { return 'not-prepared' }
    'failed'
}
