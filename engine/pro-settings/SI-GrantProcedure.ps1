#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE CERTIFICATE-SIGNED GRANT PROCEDURE sigrant.ApplyComponentGrants (#672; framework
    DOCS/REQUIREMENTS.md §12.23 SQL-ACCESS P4 + P9 "five years without contact").

    WHY. ~95% of installs have no Support app and no contact. After setup the SQL admin group may be EMPTY for years, so
    every update's schema AND grants must be applied by the updater's OWN contained user -- no admin, no person, no Support
    app. Until this file the updater held db_securityadmin for the grants (a standing security right: it could grant
    anything to anyone and undo the audit trail's DENYs), which P4 forbids. The replacement:
      * ONE procedure, sigrant.ApplyComponentGrants (3.1.140; cfg.ApplyComponentGrants, its earlier name, is an UNSIGNED
        caller of it and nothing else: who still knows that name reaches the same rights), that applies ONLY the rows of the release's shipped grant list that pass
        FROZEN, general rules (below). Every rule is checked INSIDE the procedure -- a signed module never trusts its caller.
      * It is signed by an IN-DATABASE certificate created by the admin run (setup, or the Support-app cut-over
        setup\Install-SIGrantProcedure.ps1): EXPIRY_DATE 2099-12-31, a random password generated inside SQL and never
        returned, the PRIVATE KEY REMOVED right after signing. Nothing is stored, rotated or maintained (owner 2026-10-15:
        "Keep the in-database certificate"). The certificate's user holds exactly the rights the procedure exercises.
      * The updater gets EXECUTE on the procedure (role si_updater) and db_ddladmin for the schema -- nothing else of
        security. ALTERING the procedure drops its signature, so a tampered procedure has no rights at all; re-signing
        needs the private key, which no longer exists -- only an admin can install a new signed version (a new
        certificate). A release therefore NEVER changes the procedure: a design that needs a changed procedure is a design
        error (P9 point 2). The rules below are written to last.

    THE FROZEN RULES (one row of the shipped list = @{ action; permission; on; to; user; appId; component }):
      GRANT / DENY / REVOKE
        permission  SELECT, INSERT, UPDATE, DELETE or EXECUTE -- never CONTROL, ALTER, IMPERSONATE, TAKE OWNERSHIP, REFERENCES,
                    VIEW DEFINITION or any database-level right;
        on          SCHEMA::<s> or <s>.<object>, <s> one of the PRODUCT SCHEMAS compiled in; never EXECUTE on a whole schema
                    (it would reach this procedure); never this procedure itself; the object must be a table, view,
                    procedure or function (never a synonym: it could point outside the product schemas); an object that is
                    not there (yet) is SKIPPED, not refused;
        to          one of the product's COMPONENT ROLES compiled in -- never a fixed db_* role, never a user (except a
                    REVOKE from a user who is a member of a component role: the legacy direct grants), and `public` only
                    for a DENY or for GRANT EXECUTE on a procedure (the product's gated procedures check the caller
                    themselves);
        never       a GRANT or REVOKE that would lift an existing DENY of the same right (a DENY is lifted only by an admin).
      MEMBER        an EXISTING user into one of ITS component's roles (component + role compiled in); never the caller
                    itself, never dbo, a role, a certificate user or a member of db_owner.
      USER          a contained Entra user (WITH SID = the client id, TYPE = E -- the SI way: the server needs no directory
                    identity) for a COMPONENT compiled in, and only into that component's main role; a user whose SID is
                    already there is reused; a name held by another principal is refused (an admin resolves it).
      anything else is REFUSED. Every row comes back with its outcome (applied / skipped / refused / failed + the reason);
      one refused row never stops the others.

    WHO RUNS WHAT
      Get-SIGrantProcedureAdminSql      ONCE per install, by an admin (setup behind SI_Setup_SignedGrantProcedure, or the
                                        Support-app cut-over), and by the database setup job at every run. The product's own
                                        database procedure is made from the shipped text at every admin run: it is kept only
                                        when its whole text and its signer are the product's, else made and signed again.
      Get-SIReleaseGrantRows            the release's shipped list (SI-EngineGrants, SI-ManagementGrants, the schema files'
                                        own GRANT / DENY statements, the component members).
      Invoke-SIGrantProcedureApply      EVERY update, by the updater's own contained user (container\updater\_shared\
                                        SI-UpdaterDatabase.ps1) -- when the procedure is there and signed; else today's path.
    PURE except the -Invoke seams. Strict-mode safe; PS 5.1.
#>

$script:SIGrantProcSchema = 'sigrant'
$script:SIGrantProcName = 'sigrant.ApplyComponentGrants'
# the earlier name: an unsigned caller of the procedure, without its marker -- the database setup of the version before then makes its
# own text there again and signs it (an install that goes back a version)
$script:SIGrantProcEarlierName = 'cfg.ApplyComponentGrants'
$script:SIGrantProcMarker = 'si-component-grants v1'
# what every release before 3.1.140 had under that name: SHA-256 of its text from the name to the end (one text in all of them)
$script:SIGrantEarlierTextSha256 = '0x3B4F701584697B483B6140199395BFCCF954DF92D8F595F21CAD13AF1F606F7B'
# the signer has a name of its own: the version before drops every certificate named like ITS signer, which fails for one that is in use
$script:SIGrantSignerPrefix = 'si_component_signer'
$script:SIGrantEarlierSignerPrefix = 'si_grant_signer'
$script:SIGrantPermissions = @('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'EXECUTE')
$script:SIGrantSchemas = @('sidata', 'cfg', 'vuln', 'cmdbsync', 'snowstage')

# THE COMPONENTS, compiled in (the procedure carries the same list). Main = the role a new user of the component gets.
# Today's: engine, web (+ its audit writer role), mcp, updater, tagging, templates. RESERVED for components that may come
# later (P9 point 3: a component added in year 3 needs no admin): loader (P6, collect and store separate), api, worker,
# report. Every role is created once by the admin run, empty until a release uses it.
$script:SIGrantComponents = @(
    [pscustomobject]@{ Component = 'engine';    Role = 'si_engine';       Main = $true }
    [pscustomobject]@{ Component = 'web';       Role = 'si_web';          Main = $true }
    [pscustomobject]@{ Component = 'web';       Role = 'si_audit_writer'; Main = $false }
    [pscustomobject]@{ Component = 'mcp';       Role = 'si_mcp';          Main = $true }
    [pscustomobject]@{ Component = 'updater';   Role = 'si_updater';      Main = $true }
    [pscustomobject]@{ Component = 'tagging';   Role = 'si_tagging';      Main = $true }
    [pscustomobject]@{ Component = 'templates'; Role = 'si_templates';    Main = $true }
    [pscustomobject]@{ Component = 'loader';    Role = 'si_loader';       Main = $true }
    [pscustomobject]@{ Component = 'api';       Role = 'si_api';          Main = $true }
    [pscustomobject]@{ Component = 'worker';    Role = 'si_worker';       Main = $true }
    [pscustomobject]@{ Component = 'report';    Role = 'si_report';       Main = $true }
)

function Get-SIGrantComponentRoles { <# PURE. Every compiled component role, once (unrolled: callers wrap in @()). #> @($script:SIGrantComponents | ForEach-Object { $_.Role } | Select-Object -Unique) }

function Test-SIGrantRow {
    <#
        PURE MIRROR of the procedure's rules that need no database (the static test runs every shipped row through it, so
        a bad list fails offline, not at a customer). What only the database knows (the object's type, an existing DENY,
        membership) is the procedure's alone. Returns @{ Ok; Why }.
    #>
    param([Parameter(Mandatory)]$Row)
    $g = { param($k) if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($k)) { [string]$Row[$k] } else { '' } } elseif ($Row.PSObject.Properties[$k]) { [string]$Row.$k } else { '' } }
    $a = (& $g 'action').Trim().ToUpperInvariant(); $p = (& $g 'permission').Trim().ToUpperInvariant(); $on = (& $g 'on').Trim(); $to = (& $g 'to').Trim()
    $roles = @(Get-SIGrantComponentRoles)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w } }
    switch ($a) {
        { $_ -in 'GRANT', 'DENY', 'REVOKE' } {
            if ($p -notin $script:SIGrantPermissions) { return (& $no ('the permission must be {0}' -f ($script:SIGrantPermissions -join ', '))) }
            $schema = $null
            if ($on -match '^SCHEMA::(.+)$') {
                $schema = $Matches[1]
                if ($p -eq 'EXECUTE') { return (& $no 'EXECUTE on a whole schema is refused (it would reach the grant procedure)') }
            } elseif ($on -match '^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$') {
                $schema = $Matches[1]
                if (('{0}.{1}' -f $Matches[1], $Matches[2]) -ieq $script:SIGrantProcEarlierName) { return (& $no 'the grant procedure is never granted through itself') }
            } else { return (& $no 'the target must be <schema>.<object> or SCHEMA::<schema>') }
            if ($schema -notin $script:SIGrantSchemas) { return (& $no ("'{0}' is not a product schema" -f $schema)) }
            if ($to -in $roles) { return [pscustomobject]@{ Ok = $true; Why = '' } }
            if ($to -ieq 'public') {
                if ($a -eq 'DENY') { return [pscustomobject]@{ Ok = $true; Why = '' } }
                if ($a -eq 'GRANT' -and $p -eq 'EXECUTE' -and $on -notlike 'SCHEMA::*') { return [pscustomobject]@{ Ok = $true; Why = '(the procedure checks that the object is a procedure)' } }
                return (& $no 'public may only be DENIED, or GRANTED EXECUTE on a procedure')
            }
            if ($a -eq 'REVOKE' -and $to -and $to -notmatch '^(?i)db_' -and $to -ine 'dbo') { return [pscustomobject]@{ Ok = $true; Why = '(the procedure checks that the user is a member of a component role)' } }
            return (& $no ("'{0}' is not one of the product's component roles" -f $to))
        }
        'MEMBER' {
            $c = (& $g 'component').Trim().ToLowerInvariant()
            if (-not @($script:SIGrantComponents | Where-Object { $_.Component -eq $c -and $_.Role -eq $to }).Count) { return (& $no ("'{0}' is not a role of the component '{1}'" -f $to, $c)) }
            if (-not (& $g 'user').Trim()) { return (& $no 'a member needs the user') }
            return [pscustomobject]@{ Ok = $true; Why = '' }
        }
        'USER' {
            $c = (& $g 'component').Trim().ToLowerInvariant()
            if (-not @($script:SIGrantComponents | Where-Object { $_.Component -eq $c }).Count) { return (& $no ("'{0}' is not one of the product's components" -f $c)) }
            if ((& $g 'user') -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { return (& $no 'a user needs a safe name (letters, digits, space . _ @ -)') }
            $guid = [guid]::Empty
            if (-not [guid]::TryParse((& $g 'appId'), [ref]$guid)) { return (& $no 'a user needs its application (client) id') }
            return [pscustomobject]@{ Ok = $true; Why = '' }
        }
        default { return (& $no ("unknown action '{0}' (GRANT, DENY, REVOKE, MEMBER, USER)" -f $a)) }
    }
}

function Get-SIGrantProcedureText {
    <#
        PURE. THE FROZEN PROCEDURE. Every rule is checked inside it; every name is QUOTENAME'd; the permission comes from a
        fixed list; dynamic SQL runs under the signature (a nested module would not). LF line ends, no trailing line
        break, and a plain CREATE: exactly what SQL Server stores, so the whole text can be compared
        (Get-SIGrantProcedureSha256).
    #>
    $Name = $script:SIGrantProcName
    $m = $script:SIGrantProcMarker
    $comp = ($script:SIGrantComponents | ForEach-Object { "(N'{0}', N'{1}', {2})" -f $_.Component, $_.Role, $(if ($_.Main) { 1 } else { 0 }) }) -join ', '
    $sch = ($script:SIGrantSchemas | ForEach-Object { "(N'$_')" }) -join ', '
    $text = @"
CREATE PROCEDURE $Name
    @Rows nvarchar(max)
AS
BEGIN
    -- $m -- SecurityInsight #672, framework DOCS/REQUIREMENTS.md 12.23 P4 + P9. FROZEN: general rules for every future
    -- release. Signed by an in-database certificate whose private key was removed: altering this text drops the signature,
    -- and an unsigned copy has no rights at all. Rows: a JSON array of {action, permission, on, to, user, appId, component}.
    SET NOCOUNT ON;
    DECLARE @out TABLE (Seq int NOT NULL, [Action] nvarchar(20) NULL, Permission nvarchar(40) NULL, [Target] nvarchar(300) NULL,
                        Grantee nvarchar(300) NULL, Outcome nvarchar(10) NOT NULL, Reason nvarchar(400) NULL);
    DECLARE @comp TABLE (Component sysname NOT NULL, RoleName sysname NOT NULL, IsMain bit NOT NULL);
    INSERT @comp (Component, RoleName, IsMain) VALUES $comp;
    DECLARE @sch TABLE (SchemaName sysname NOT NULL);
    INSERT @sch (SchemaName) VALUES $sch;
    IF @Rows IS NULL OR ISJSON(@Rows) <> 1 OR LEFT(LTRIM(@Rows), 1) <> N'['
    BEGIN
        SELECT 0 AS Seq, CAST(NULL AS nvarchar(20)) AS [Action], CAST(NULL AS nvarchar(40)) AS Permission, CAST(NULL AS nvarchar(300)) AS [Target],
               CAST(NULL AS nvarchar(300)) AS Grantee, N'refused' AS Outcome, N'the input is not a JSON array of rows -- nothing was applied' AS Reason;
        RETURN;
    END
    DECLARE @i int, @a nvarchar(4000), @p nvarchar(4000), @on nvarchar(4000), @to nvarchar(4000), @user nvarchar(4000), @app nvarchar(4000), @c nvarchar(4000),
            @why nvarchar(400), @skip nvarchar(400), @s nvarchar(max), @schema nvarchar(4000), @obj nvarchar(4000), @t nvarchar(600), @type char(2),
            @oid int, @sid varbinary(85), @name sysname, @pid int, @g uniqueidentifier, @isSchema bit;
    DECLARE r CURSOR LOCAL FAST_FORWARD FOR
        SELECT CONVERT(int, [key]) + 1,
               UPPER(LTRIM(RTRIM(JSON_VALUE([value], '$.action')))), UPPER(LTRIM(RTRIM(JSON_VALUE([value], '$.permission')))),
               LTRIM(RTRIM(JSON_VALUE([value], '$.on'))), LTRIM(RTRIM(JSON_VALUE([value], '$.to'))), LTRIM(RTRIM(JSON_VALUE([value], '$.user'))),
               LTRIM(RTRIM(JSON_VALUE([value], '$.appId'))), LOWER(LTRIM(RTRIM(JSON_VALUE([value], '$.component'))))
        FROM OPENJSON(@Rows) ORDER BY CONVERT(int, [key]);
    OPEN r;
    FETCH NEXT FROM r INTO @i, @a, @p, @on, @to, @user, @app, @c;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SELECT @why = NULL, @skip = NULL, @s = NULL, @t = NULL, @type = NULL, @oid = NULL, @schema = NULL, @obj = NULL, @name = NULL, @pid = NULL, @isSchema = 0;
        IF @a IN (N'GRANT', N'DENY', N'REVOKE')
        BEGIN
            -- the permission: the five data verbs, nothing else
            IF @p IS NULL OR @p NOT IN (N'SELECT', N'INSERT', N'UPDATE', N'DELETE', N'EXECUTE')
                SET @why = N'the permission must be SELECT, INSERT, UPDATE, DELETE or EXECUTE';
            -- the target: a product schema, or an object in one
            ELSE IF @on IS NULL OR LEN(@on) > 270
                SET @why = N'the target must be <schema>.<object> or SCHEMA::<schema>';
            ELSE IF LEFT(@on, 8) = N'SCHEMA::'
            BEGIN
                SELECT @schema = SUBSTRING(@on, 9, 4000), @isSchema = 1;
                IF NOT EXISTS (SELECT 1 FROM @sch WHERE SchemaName = @schema) SET @why = N'not a product schema';
                ELSE IF @p = N'EXECUTE' SET @why = N'EXECUTE on a whole schema is refused (it would reach the grant procedure)';
                ELSE IF SCHEMA_ID(@schema) IS NULL SET @skip = N'the schema is not in this database';
                ELSE SET @t = N'SCHEMA::' + QUOTENAME(@schema);
            END
            ELSE
            BEGIN
                SELECT @schema = PARSENAME(@on, 2), @obj = PARSENAME(@on, 1);
                IF @schema IS NULL OR @obj IS NULL OR PARSENAME(@on, 3) IS NOT NULL SET @why = N'the target must be <schema>.<object> or SCHEMA::<schema>';
                ELSE IF NOT EXISTS (SELECT 1 FROM @sch WHERE SchemaName = @schema) SET @why = N'not a product schema';
                ELSE IF @schema = N'cfg' AND @obj = N'ApplyComponentGrants' SET @why = N'the grant procedure is never granted through itself';
                ELSE
                BEGIN
                    SET @oid = OBJECT_ID(QUOTENAME(@schema) + N'.' + QUOTENAME(@obj));
                    IF @oid IS NULL SET @skip = N'the object is not in this database (yet)';
                    ELSE
                    BEGIN
                        SELECT @type = [type] FROM sys.objects WHERE object_id = @oid;
                        IF @type NOT IN ('U', 'V', 'P', 'FN', 'IF', 'TF') SET @why = N'only a table, view, procedure or function (never a synonym or another kind)';
                        ELSE SET @t = N'OBJECT::' + QUOTENAME(@schema) + N'.' + QUOTENAME(@obj);
                    END
                END
            END
            -- the grantee: a component role; public only for a DENY or EXECUTE on a procedure; a REVOKE also from a member user
            IF @why IS NULL AND @t IS NOT NULL
            BEGIN
                IF EXISTS (SELECT 1 FROM @comp WHERE RoleName = @to)
                BEGIN
                    SELECT @pid = principal_id FROM sys.database_principals WHERE name = @to AND [type] = 'R' AND is_fixed_role = 0;
                    IF @pid IS NULL SET @why = N'the component role is not in this database -- the admin run creates every component role once';
                END
                ELSE IF @to = N'public'
                BEGIN
                    SET @pid = 0;
                    IF @a = N'REVOKE' SET @why = N'nothing is revoked from public (it could lift a DENY)';
                    ELSE IF @a = N'GRANT' AND NOT (@p = N'EXECUTE' AND @type = 'P') SET @why = N'public may only be DENIED, or GRANTED EXECUTE on a procedure';
                END
                ELSE IF @a = N'REVOKE'
                BEGIN
                    SELECT @pid = u.principal_id FROM sys.database_principals AS u
                    WHERE u.name = @to AND u.[type] IN ('E', 'X', 'S') AND u.principal_id > 4
                      AND EXISTS (SELECT 1 FROM sys.database_role_members AS m JOIN sys.database_principals AS rp ON rp.principal_id = m.role_principal_id
                                  JOIN @comp AS k ON k.RoleName = rp.name WHERE m.member_principal_id = u.principal_id);
                    IF @pid IS NULL SET @why = N'a REVOKE names a component role, or a user who is a member of one';
                END
                ELSE SET @why = N'the grantee must be one of the product''s component roles (never a fixed role, never a user)';
            END
            -- a product schema that came after the admin run: the signer holds no CONTROL there yet -- said, never a failure
            IF @why IS NULL AND @t IS NOT NULL AND ISNULL(HAS_PERMS_BY_NAME(QUOTENAME(@schema), N'SCHEMA', N'CONTROL'), 0) <> 1
                SET @why = N'the signer has no rights on this schema yet (it came after the admin run) -- an admin re-runs the rights step';
            -- a DENY is lifted only by an admin: no GRANT / REVOKE over an existing DENY of the same right
            IF @why IS NULL AND @t IS NOT NULL AND @a IN (N'GRANT', N'REVOKE')
               AND EXISTS (SELECT 1 FROM sys.database_permissions AS dp WHERE dp.grantee_principal_id = @pid AND dp.[state] = 'D' AND dp.permission_name = @p
                           AND ((@isSchema = 1 AND dp.class = 3 AND dp.major_id = SCHEMA_ID(@schema)) OR (@isSchema = 0 AND dp.class = 1 AND dp.major_id = @oid AND dp.minor_id = 0)))
                SET @why = N'it would lift an existing DENY -- only an admin lifts a DENY';
            IF @why IS NULL AND @t IS NOT NULL
                SET @s = @a + N' ' + @p + N' ON ' + @t + CASE WHEN @a = N'REVOKE' THEN N' FROM ' ELSE N' TO ' END + QUOTENAME(@to) + N';';
        END
        ELSE IF @a = N'MEMBER'
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM @comp WHERE Component = @c AND RoleName = @to) SET @why = N'the role is not one of this component''s roles';
            ELSE IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @to AND [type] = 'R' AND is_fixed_role = 0)
                SET @why = N'the component role is not in this database -- the admin run creates every component role once';
            ELSE
            BEGIN
                SELECT @pid = principal_id, @name = name FROM sys.database_principals WHERE name = @user AND [type] IN ('E', 'X', 'S') AND principal_id > 4;
                IF @pid IS NULL SET @why = N'the user is not an Entra (or local) user of this database';
                ELSE IF @pid = DATABASE_PRINCIPAL_ID() SET @why = N'the caller never adds itself to a role';
                ELSE IF IS_ROLEMEMBER(N'db_owner', @name) = 1 SET @why = N'a member of db_owner is never handled here';
                ELSE IF IS_ROLEMEMBER(@to, @name) = 1 SET @skip = N'already a member';
                ELSE SET @s = N'ALTER ROLE ' + QUOTENAME(@to) + N' ADD MEMBER ' + QUOTENAME(@name) + N';';
            END
            SET @t = @user;
        END
        ELSE IF @a = N'USER'
        BEGIN
            SELECT @to = RoleName FROM @comp WHERE Component = @c AND IsMain = 1;
            SET @g = TRY_CONVERT(uniqueidentifier, @app);
            IF @to IS NULL OR NOT EXISTS (SELECT 1 FROM @comp WHERE Component = @c) SET @why = N'not one of the product''s components';
            ELSE IF @user IS NULL OR LEN(@user) < 1 OR LEN(@user) > 128 OR @user LIKE N'%[^A-Za-z0-9 ._@-]%' OR LEFT(@user, 1) LIKE N'[^A-Za-z0-9]'
                SET @why = N'a user needs a safe name (letters, digits, space . _ @ -)';
            ELSE IF @g IS NULL SET @why = N'a user needs its application (client) id';
            ELSE IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @to AND [type] = 'R' AND is_fixed_role = 0)
                SET @why = N'the component role is not in this database -- the admin run creates every component role once';
            ELSE
            BEGIN
                SET @sid = CAST(@g AS varbinary(16));
                SELECT @pid = principal_id, @name = name FROM sys.database_principals WHERE sid = @sid;
                IF @pid IS NOT NULL AND (SELECT [type] FROM sys.database_principals WHERE principal_id = @pid) NOT IN ('E', 'X')
                    SET @why = N'that client id belongs to another kind of principal -- an admin resolves it';
                ELSE IF @pid IS NULL AND EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @user)
                    SET @why = N'another principal already has that name -- an admin resolves it';
                ELSE IF @pid = DATABASE_PRINCIPAL_ID() SET @why = N'the caller never adds itself to a role';
                ELSE IF @pid IS NULL
                BEGIN
                    -- Azure SQL (5) / Managed Instance (8): the contained Entra user by its client id. Any other engine is only the
                    -- test VM's local SQL Server, which has no Entra users: a user without login stands in for it there.
                    IF CONVERT(int, SERVERPROPERTY('EngineEdition')) IN (5, 8)
                        SET @s = N'CREATE USER ' + QUOTENAME(@user) + N' WITH SID = ' + CONVERT(nvarchar(40), @sid, 1) + N', TYPE = E; ';
                    ELSE SET @s = N'CREATE USER ' + QUOTENAME(@user) + N' WITHOUT LOGIN; ';
                    SET @s = @s + N'ALTER ROLE ' + QUOTENAME(@to) + N' ADD MEMBER ' + QUOTENAME(@user) + N';';
                END
                ELSE IF IS_ROLEMEMBER(N'db_owner', @name) = 1 SET @why = N'a member of db_owner is never handled here';
                ELSE IF IS_ROLEMEMBER(@to, @name) = 1 SET @skip = N'the user is there and in its role';
                ELSE SET @s = N'ALTER ROLE ' + QUOTENAME(@to) + N' ADD MEMBER ' + QUOTENAME(@name) + N';';
            END
            SET @t = @user;
        END
        ELSE SET @why = N'unknown action (GRANT, DENY, REVOKE, MEMBER, USER)';

        IF @why IS NOT NULL INSERT @out VALUES (@i, LEFT(@a, 20), LEFT(@p, 40), LEFT(@on, 300), LEFT(@to, 300), N'refused', @why);
        ELSE IF @s IS NULL INSERT @out VALUES (@i, @a, LEFT(@p, 40), LEFT(ISNULL(@on, @t), 300), LEFT(@to, 300), N'skipped', ISNULL(@skip, N'nothing to do'));
        ELSE
        BEGIN
            BEGIN TRY
                EXEC sys.sp_executesql @s;
                INSERT @out VALUES (@i, @a, LEFT(@p, 40), LEFT(ISNULL(@on, @t), 300), LEFT(@to, 300), N'applied', NULL);
            END TRY
            BEGIN CATCH
                INSERT @out VALUES (@i, @a, LEFT(@p, 40), LEFT(ISNULL(@on, @t), 300), LEFT(@to, 300), N'failed', LEFT(ERROR_MESSAGE(), 400));
            END CATCH
        END
        FETCH NEXT FROM r INTO @i, @a, @p, @on, @to, @user, @app, @c;
    END
    CLOSE r; DEALLOCATE r;
    SELECT Seq, [Action], Permission, [Target], Grantee, Outcome, Reason FROM @out ORDER BY Seq;
END
"@
    $text.Replace("`r", '')
}

function Get-SIGrantCallerText {
    <# PURE. The earlier name cfg.ApplyComponentGrants: the same parameter, result set and return value as the procedure, whose
       caller it is. Never signed: it has no right of its own, and neither has whatever somebody puts in its place. #>
    "CREATE PROCEDURE $($script:SIGrantProcEarlierName)`n    @Rows nvarchar(max)`nAS`nBEGIN`n    SET NOCOUNT ON;`n    DECLARE @r int;`n    EXEC @r = $($script:SIGrantProcName) @Rows = @Rows;`n    RETURN @r;`nEND"
}

function Get-SIGrantEarlierNameLookSql {
    <#
        PURE. READ-ONLY, one row: what stands under the earlier name, before the database setup changes anything. Found:
          none     nothing there;
          caller   this release's caller, without a signature;
          earlier  the text every release before 3.1.140 had there, with one signature of that release's signer (its private key
                   gone, not owned by the updater): expected at the first run after an update, and after an install went back;
          other    anything else: another text, another or a second signature, a signature on the caller, none on the earlier text.
        The first word of a stored text is CREATE PROCEDURE in any spacing (SQL Server keeps CREATE OR ALTER as spaces).
    #>
    $old = $script:SIGrantProcEarlierName; $ox = $script:SIGrantEarlierSignerPrefix
    @"
SELECT CASE WHEN x.Id IS NULL THEN N'none'
            WHEN x.Sigs = 0 AND HASHBYTES('SHA2_256', x.Txt) = $(Get-SIGrantProcedureSha256 -Text (Get-SIGrantCallerText)) THEN N'caller'
            WHEN x.Sigs = 1 AND x.At > 0 AND REPLACE(REPLACE(LEFT(x.Txt, x.At - 1), N' ', N''), NCHAR(10), N'') IN (N'CREATEPROCEDURE', N'CREATEORALTERPROCEDURE')
                 AND HASHBYTES('SHA2_256', SUBSTRING(x.Txt, x.At, LEN(x.Txt) + 1)) = $($script:SIGrantEarlierTextSha256)
                 AND EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS ct ON ct.thumbprint = cp.thumbprint
                             WHERE cp.class = 1 AND cp.major_id = x.Id AND cp.crypt_type = 'SPVC' AND LEFT(ct.name, $($ox.Length)) = N'$ox' AND ct.pvt_key_encryption_type = 'NA'
                               AND NOT EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.member_principal_id = ct.principal_id AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'si_updater'))) THEN N'earlier'
            ELSE N'other' END AS Found
  FROM (SELECT o.Id, o.Txt, CHARINDEX(N'$old', o.Txt) AS At, (SELECT COUNT(*) FROM sys.crypt_properties AS cp WHERE cp.class = 1 AND cp.major_id = o.Id) AS Sigs
          FROM (SELECT OBJECT_ID(N'$old') AS Id, REPLACE(OBJECT_DEFINITION(OBJECT_ID(N'$old')), NCHAR(13), N'') AS Txt) AS o) AS x;
"@
}

function Get-SIGrantEarlierNameLine {
    <# PURE. The one line the database setup writes about it ('' = nothing to say). Never the text itself, and no name from it. #>
    param([AllowEmptyString()][AllowNull()][string]$Found)
    switch ($Found) {
        'earlier' { '{0} holds the text and the signature of a release before 3.1.140: expected at the first database setup after an update, and after an install went back to such a release. This release''s own comes in its place' -f $script:SIGrantProcEarlierName }
        'other'   { 'WARNING: {0} holds a text or a signature that is not SecurityInsight''s. SecurityInsight''s own comes in its place' -f $script:SIGrantProcEarlierName }
        default   { '' }
    }
}

function Get-SIGrantProcedureSha256 {
    <# PURE. SHA-256 of a shipped text as T-SQL hex: HASHBYTES('SHA2_256', <stored text without CR>) must equal it. #>
    param([string]$Text = (Get-SIGrantProcedureText))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { '0x' + (($sha.ComputeHash([System.Text.Encoding]::Unicode.GetBytes($Text)) | ForEach-Object { $_.ToString('X2') }) -join '') } finally { $sha.Dispose() }
}

function Get-SIAdminTriggerCheckSql {
    <#
        PURE. The first statement of work done as the database's administrator: a trigger on the whole database runs inside
        every change, as the one who makes it. The product has none. One that is on and is not the product's stops the work
        BEFORE anything is changed, by name, and the text says what the customer can do. Nothing is switched off for them.
    #>
    @'
DECLARE @siTrigger nvarchar(2000) = (SELECT STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(name)), N', ') FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0 AND is_ms_shipped = 0);
IF @siTrigger IS NOT NULL
BEGIN
    SET @siTrigger = N'database trigger ' + LEFT(@siTrigger, 120) + N' is on and is not part of SecurityInsight; nothing was changed. '
        + N'Turn it off while SecurityInsight updates (DISABLE TRIGGER ... ON DATABASE), or remove it if nobody knows it.';
    THROW 51673, @siTrigger, 1;
END

'@
}

# What the database's administrator writes (the database setup job, every setup script, the customer's own support script) goes through ONE function,
# Get-SIAdminWriteSql. No list of tables is kept: they are found in the statement, and what the product's own triggers and procedures reach from there is
# read from the schema file (Get-SIAdminTableTriggers). tests\core\RoadScan.Tests.ps1 fails when a sender of setup doesn't use it.
function Get-SIAdminTableTriggers {
    <# What the schema text says is the product's own, each @{ Kind; Name; Table; Sql; Sha; Refs }: its triggers (Kind TR), its procedures (P; not those
       with a signature, which have their own steps) and its tables (U, only the name). Sha: of the text from the word TRIGGER / PROCEDURE on, as HASHBYTES
       reads it. Refs: the names of our schemas in it. No schema file = -SchemaText (a script that is one file carries the support grant's:
       Get-SISupportGrantSchemaSql), else nothing known (each trigger is then paused, Get-SIAdminWriteSql). #>
    param([string]$SIRoot = '', [string]$SchemaText = '')
    $f = if ($SIRoot) { [IO.Path]::Combine($SIRoot, 'sql', 'si-pro-settings.sql') } else { '' }
    if ($f -and [IO.File]::Exists($f)) { $SchemaText = [IO.File]::ReadAllText($f) }
    if (-not $SchemaText) { return }
    $SchemaText = $SchemaText.Replace("`r", '')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($m in [regex]::Matches($SchemaText, "(?s)EXEC \(N'CREATE (?:OR ALTER )?((TRIGGER|PROCEDURE) cfg\.(\w+)(?: ON (cfg\.\w+))?\b.*?\nEND)'\);")) {
            if ($m.Groups[3].Value -match '^(SupportGrant|ApplyComponentGrants)') { continue }
            $text = $m.Groups[1].Value.Replace("''", "'"); $tr = $m.Groups[2].Value -eq 'TRIGGER'
            $h = $sha.ComputeHash([System.Text.Encoding]::Unicode.GetBytes($text))
            [pscustomobject]@{ Kind = $(if ($tr) { 'TR' } else { 'P' }); Name = $m.Groups[3].Value; Table = $(if ($tr) { $m.Groups[4].Value } else { '' }); Sql = 'CREATE OR ALTER ' + $text
                Sha = '0x' + (($h | ForEach-Object { $_.ToString('X2') }) -join ''); Refs = @([regex]::Matches($text, '\b(?:cfg|sidata|vuln|cmdbsync|snowstage)\.\w+') | ForEach-Object { $_.Value } | Select-Object -Unique) }
        }
        # the move of a large table onto partitions makes one for as long as it takes (SI-ProPartitionMove.ps1, Get-SIPartitionMoveCreateSql: the same text)
        foreach ($n in 'IssueContext', 'Recommendation', 'Finding') {
            $text = "TRIGGER sidata.[TR_$($n)_PartitionMove] ON sidata.[$n] AFTER INSERT, UPDATE, DELETE AS`nBEGIN`n    SET NOCOUNT ON;`n    INSERT sidata.PartitionMoveTouched (TableName, CollectionId)`n" +
                    "    SELECT N'$n', x.CollectionId FROM (SELECT CollectionId FROM inserted UNION SELECT CollectionId FROM deleted) AS x`n" +
                    "    WHERE NOT EXISTS (SELECT 1 FROM sidata.PartitionMoveTouched AS t WHERE t.TableName = N'$n' AND t.CollectionId = x.CollectionId);`nEND"
            [pscustomobject]@{ Kind = 'TR'; Name = "TR_$($n)_PartitionMove"; Table = "sidata.$n"; Sql = 'CREATE OR ALTER ' + $text; Refs = @('sidata.PartitionMoveTouched')
                Sha = '0x' + (($sha.ComputeHash([System.Text.Encoding]::Unicode.GetBytes($text)) | ForEach-Object { $_.ToString('X2') }) -join '') }
        }
    } finally { $sha.Dispose() }
    foreach ($n in @([regex]::Matches($SchemaText, '(?m)^CREATE TABLE (cfg\.\w+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)) { [pscustomobject]@{ Kind = 'U'; Name = $n; Table = ''; Sql = ''; Sha = ''; Refs = @() } }
}

function Get-SIAdminTableBadSql {
    <# PURE. A scalar: what makes a write of these tables more than that write (NULL = nothing) -- something else than a table under the name,
       or a foreign key that carries a delete or an update on to another table. #>
    param([Parameter(Mandatory)][string[]]$Tables)
    $ids = ($Tables | ForEach-Object { "OBJECT_ID(N'$_')" }) -join ', '
    "(SELECT STRING_AGG(x.N, N', ') FROM (SELECT CONVERT(nvarchar(max), OBJECT_SCHEMA_NAME(object_id) + N'.' + QUOTENAME(name) + N' (not a table)') AS N FROM sys.objects WHERE object_id IN ($ids) AND [type] <> 'U'`n" +
    "     UNION ALL SELECT N'foreign key ' + QUOTENAME(name) + N' on ' + OBJECT_SCHEMA_NAME(parent_object_id) + N'.' + OBJECT_NAME(parent_object_id) FROM sys.foreign_keys WHERE referenced_object_id IN ($ids) AND (delete_referential_action <> 0 OR update_referential_action <> 0)) AS x)"
}

function Get-SIAdminTableCheckSql {
    <# PURE. Before the first change of an administrator's work: every table of the product (-Known) that is there is a table, and no foreign key carries a
       write of it on to another one. Else the work stops, by name. A trigger doesn't stop it: none that isn't this release's runs with an
       administrator's write (Get-SIAdminWriteSql), and which those are is said (Get-SIAdminPausedTriggersSql). #>
    param([object[]]$Known = @())
    $t = @($Known | Where-Object { $_.Kind -eq 'U' } | ForEach-Object { $_.Name })
    if (-not $t.Count) { return '' }
    "DECLARE @siOther nvarchar(max) = $(Get-SIAdminTableBadSql -Tables $t);`n" +
    "IF @siOther IS NOT NULL BEGIN SET @siOther = N'not part of SecurityInsight: ' + LEFT(@siOther, 200) + N'; nothing was changed. Remove it and run the database setup again.'; THROW 51674, @siOther, 1; END`n"
}

function Get-SIAdminSchemaNames {
    <# The product's schemas: what an administrator's write pauses (Get-SIAdminWriteSql) and what is said about it (Get-SIAdminPausedTriggersSql) look at the same ones. #>
    'cfg', 'sidata', 'vuln', 'cmdbsync', 'snowstage', 'si', 'signin'
}

function Get-SIAdminPausedTriggersSql {
    <# PURE. READ ONLY, for the log: the triggers that are on and not as this release ships them (-Known) -- on the whole database, and on what is in our
       schemas; they don't run with what an administrator writes. One of ours is its name AND its table AND its text, as in Get-SIAdminWriteSql. Rows
       @{ Name; Table; Own }: Own 1 = the name and the table are ours, the text is another one (it is made again; when it can't be, it is paused). #>
    param([object[]]$Known = @(), [string[]]$Schemas = (Get-SIAdminSchemaNames))
    $own = (@($Known | Where-Object { $_.Kind -eq 'TR' } | ForEach-Object { "(N'$($_.Name)', N'$($_.Table)', $($_.Sha))" }) + "(N'', N'', 0x00)") -join ', '
    "SELECT t.name AS Name, CASE t.parent_class WHEN 0 THEN N'the whole database' ELSE OBJECT_SCHEMA_NAME(t.parent_id) + N'.' + OBJECT_NAME(t.parent_id) END AS [Table], CASE WHEN k.N IS NULL THEN 0 ELSE 1 END AS Own`n" +
    "  FROM sys.triggers AS t CROSS APPLY (SELECT REPLACE(ISNULL(OBJECT_DEFINITION(t.object_id), N''), NCHAR(13), N'') AS D) AS d`n" +
    "  LEFT JOIN (VALUES $own) AS k (N, Tab, Sha) ON t.parent_class = 1 AND k.N COLLATE DATABASE_DEFAULT = t.name COLLATE DATABASE_DEFAULT AND OBJECT_ID(k.Tab) = t.parent_id`n" +
    " WHERE t.is_disabled = 0 AND t.is_ms_shipped = 0 AND (t.parent_class = 0 OR (OBJECT_SCHEMA_NAME(t.parent_id) IN ($(($Schemas | ForEach-Object { "N'$_'" }) -join ', '))`n" +
    "   AND (k.N IS NULL OR HASHBYTES('SHA2_256', SUBSTRING(d.D, CHARINDEX(N'TRIGGER', d.D), LEN(d.D) + 1)) <> k.Sha))) ORDER BY t.name;"
}
function Write-SIAdminPausedNote {
    <#
        Which triggers don't run with what this administrator writes: said, and written in the change log the customer reads in the web app
        (cfg.AuditEvent, action database.trigger.pause). One row for each run and trigger, however many statements the run has, and BEFORE the work, so
        that it stands there when the work fails. The row goes the one way itself (Get-SIAdminWriteSql); nothing in that way writes a row, so none follows.
        -Read { param($sql) } -> the first value, from the database looked at; -Write { param($sql) } in the install's own database. Returns the lines.
        -Write is the install's own database: another one has no change log, and then the line that is returned says so.
        Never throws: what can't be read or written is a line too, and the triggers are paused all the same. A run = this process (at most 12 hours of it).
        Without the product's own list (-Known has no trigger: no schema file at hand) every trigger is paused, so every one is said.
        The last ones: the functions and names it uses, for a closure that can't see them.
    #>
    param([Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Write, [object[]]$Known = @(), [string]$Database = '', [string]$By = '',
          [scriptblock]$List = ${function:Get-SIAdminPausedTriggersSql}, [scriptblock]$Wrap = ${function:Get-SIAdminWriteSql}, [scriptblock]$Paused = ${function:Get-SIAdminPausedDatabaseSql}, [scriptblock]$Bad = ${function:Get-SIAdminTableBadSql}, [string[]]$Schemas = (Get-SIAdminSchemaNames))
    $told = [bool]@($Known | Where-Object { $_.Kind -eq 'TR' }).Count
    try { $json = [string]@(& $Read ('SELECT (' + (& $List -Known $Known -Schemas $Schemas).TrimEnd(';') + ' FOR JSON PATH) AS T;'))[0] } catch { return "WARNING: which triggers do not run with this job's own writes could not be read: $(($_.Exception.Message -split "`n")[0])" }
    if (-not $json.Trim().StartsWith('[')) { return }
    $run = [System.AppDomain]::CurrentDomain.GetData('SIAdminRun')
    if (-not $run -or $run.At -lt [datetime]::UtcNow.AddHours(-12)) { $run = @{ Id = [guid]::NewGuid().ToString(); At = [datetime]::UtcNow }; [System.AppDomain]::CurrentDomain.SetData('SIAdminRun', $run) }
    if (-not $By) { $By = if (Get-Command -Name Get-SIAuditActor -ErrorAction SilentlyContinue) { Get-SIAuditActor } else { [System.Environment]::UserName } }
    $q = { param([string]$s, [int]$max) "N'" + $(if ($s.Length -gt $max) { $s.Substring(0, $max) } else { $s }).Replace("'", "''") + "'" }
    foreach ($r in @(ConvertFrom-Json -InputObject $json | ForEach-Object { $_ })) {
        $what = "The trigger $($r.Name) on $($r.Table)"; $with = 'with the product''s own triggers only'
        if (-not $told) {
            "the trigger $($r.Name) on $($r.Table): the list of the product's own triggers is not at hand here, so none runs with this job's own writes; it stays on for everybody else"
            $what += ' does not run with this run: the list of the product''s own triggers was not at hand, so every trigger is treated the same.'; $with = 'without any trigger'
        } elseif ([int]$r.Own) {
            "the trigger $($r.Name) on $($r.Table) has another text than in this release: it is made again, and where that can't be done it does not run with this job's own writes"
            $what += ' has another text than in this release of SecurityInsight. A write of this run that would start it makes it again from the text of this release first; where that can''t be done, it does not run with that write.'
        } else {
            "the trigger $($r.Name) on $($r.Table) is not of this release: it does not run with this job's own writes, and stays on for everybody else"
            $what += ' is not part of SecurityInsight.'
        }
        $where = & $q ('/database/{0}/{1}/{2}' -f $Database, $r.Table, $r.Name) 400
        $text = & $q "$what Each write of this run that would start it switches it off and on again in the same transaction: what the setup writes as the administrator runs $with. For everybody else the trigger stays on." 1000
        $insert = "IF OBJECT_ID(N'cfg.AuditEvent') IS NULL THROW 51677, N'this database has no change log; this line is the record of it', 1;`n" +
                  "IF NOT EXISTS (SELECT 1 FROM cfg.AuditEvent WHERE Action = N'database.trigger.pause' AND Target = $where AND CorrelationId = N'$($run.Id)')`n" +
                  "    INSERT cfg.AuditEvent (RecordType, Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText, CorrelationId)`n" +
                  "    VALUES (N'event', N'database.trigger.pause', $(& $q $By 256), N'setup', $where, N'SecurityInsight''s setup writes as the administrator', N'ok', $text, N'$($run.Id)');"
        try { $null = & $Write (& $Wrap -Query $insert -Known $Known -Paused $Paused -Bad $Bad -Schemas $Schemas) }
        catch { "WARNING: that the trigger $($r.Name) is paused could not be written in the change log: $(($_.Exception.Message -split "`n")[0])" }
    }
}

function Get-SIAdminPausedDatabaseSql {
    <#
        PURE. A statement of the database's administrator, sent so that no trigger on the whole database runs with it: when one is on, all is ONE
        transaction -- each is switched off, the statement runs, each is on again before the commit. Only those that are on are touched, and a connection
        that breaks leaves all as it was. None is on = the statement as it is. One that can't be paused, or a statement SQL Server takes in no transaction
        (ALTER DATABASE, a resumable index build): the statement is NOT run, and the error says why. (The product has none; switching one off or on is no
        event such a trigger hears: tests\core\AdminWritesAlone.Tests.ps1.)
    #>
    param([Parameter(Mandatory)][string]$Query, [string]$With = '')   # -With: its parameters, as sp_executesql takes them
    $inner = $Query.StartsWith('IF ISNULL(IS_ROLEMEMBER(')   # Get-SIAdminWriteSql's own text
    $code = if ($inner) { '' } else { [regex]::Replace($Query, "(?s)'(?:[^']|'')*'|--[^\r\n]*|/\*.*?\*/", ' ') }
    if ($code -match '(?i)\b(ALTER\s+DATABASE|RESUMABLE\s*=\s*ON|ALTER\s+INDEX\s+(\[[^\]]*\]|[^\s\[]+)\s+ON\s+(\[[^\]]*\]|[^\s\[])+\s+(RESUME|ABORT))\b') {
        return @"
DECLARE @siDbOff nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), name), N', ') FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0 AND is_ms_shipped = 0 AND IS_ROLEMEMBER(N'db_owner') = 1);
IF @siDbOff IS NOT NULL BEGIN SET @siDbOff = N'not done: the trigger ' + LEFT(@siDbOff, 200) + N' on the whole database is not part of SecurityInsight, and it can''t be paused for this step, which runs in no transaction. Turn the trigger off, run this again, and turn it on'; THROW 51676, @siDbOff, 1; END;
$Query
"@
    }
    # a statement that handles its own errors goes on doing so
    $own = if ($code -match '(?i)\bBEGIN\s+TRY\b') { ' IF @siDbXa = 0 SET XACT_ABORT OFF;' } else { '' }
    # what has to be the first statement of its batch goes in one of its own; so does one that ends its batch itself: what stands after it has to run
    if ($code -match '(?i)\bRETURN\b' -or $code -match '(?i)\A\s*(CREATE\s+(OR\s+ALTER\s+)?|ALTER\s+)(PROC|VIEW|FUNCTION|TRIGGER|SCHEMA)') { $Query = "EXEC sys.sp_executesql N'" + $Query.Replace("'", "''") + "'" + $With }
    @"
DECLARE @siDbOff nvarchar(max), @siDbOn nvarchar(max), @siDbXa bit = CASE WHEN @@OPTIONS & 16384 = 16384 THEN 1 ELSE 0 END;
SELECT @siDbOff = STRING_AGG(CONVERT(nvarchar(max), N'DISABLE TRIGGER ' + QUOTENAME(name) + N' ON DATABASE;'), N' '),
       @siDbOn = STRING_AGG(CONVERT(nvarchar(max), N'ENABLE TRIGGER ' + QUOTENAME(name) + N' ON DATABASE;'), N' ')
  FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0 AND is_ms_shipped = 0 AND IS_ROLEMEMBER(N'db_owner') = 1;
IF @siDbOff IS NOT NULL
BEGIN
    SET XACT_ABORT ON; BEGIN TRANSACTION;
    BEGIN TRY EXEC sys.sp_executesql @siDbOff; END TRY
    BEGIN CATCH SET @siDbOff = N'a trigger on the whole database is not part of SecurityInsight and could not be paused; nothing was written: ' + LEFT(ERROR_MESSAGE(), 1500); THROW 51675, @siDbOff, 1; END CATCH;$own
END;
$Query
;
IF @siDbOn IS NOT NULL BEGIN SET XACT_ABORT ON; EXEC sys.sp_executesql @siDbOn; COMMIT TRANSACTION; END
"@
}

function Get-SIAdminWriteSql {
    <#
        PURE. THE ONE WAY a statement of the database's administrator goes out. A plain read comes back as it is; what changes objects or rights runs without
        the triggers on the whole database (Get-SIAdminPausedDatabaseSql); what writes rows of our schemas, also through a procedure of ours, runs so that
        only the product's own triggers and procedures run with it. ONE transaction:
          1. every table the statement names, or that our own triggers and procedures reach from there (-Known), is held so that nobody changes it or its
             triggers meanwhile. The web app and a run go on reading and writing;
          2. a trigger or procedure of this release that is on and not the shipped text is made again from it;
          3. any other trigger that is on, whatever its name, is PAUSED and is on again before the commit: a trigger of a later release (an install that
             went back a version), one of the customer, or one made in the middle of a run neither stops the work nor runs as the administrator. One
             that is off stays off; the order of the triggers and everything else about them stays as it was;
          4. the statement itself, as its own batch with its own parameters.
        What is no plain read, and not clearly one of these (the target is an alias or a name of its own, a procedure the schema file doesn't have, a text
        with a write in it that the statement builds or is given), counts as a write of EVERYTHING: no trigger that isn't this release's runs, in any of our
        schemas. Any failure, a connection that breaks too, leaves everything as it was. Pausing waits at most 10 seconds at a time for a table in use,
        three times; then nothing is written and the error says why. With nothing to pause nobody waits for more than the one row that is held.
        Whoever is no db_owner sends the statement as it is.
        A write of the support consent takes the support grant's own lock first, as the signed open does: the two never wait for
        each other. And no consent is there after such a write while the customer's withdrawal of support access stands: looked at
        here, so that it holds whatever became of a trigger or whichever statement it was.
        -Paused / -Bad / -Schemas: the functions and names it uses, for a closure that can't see them (ConvertTo-SIAdminStore).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Query, $Params = @{}, [object[]]$Known = @(), [scriptblock]$Paused = ${function:Get-SIAdminPausedDatabaseSql}, [scriptblock]$Bad = ${function:Get-SIAdminTableBadSql}, [string[]]$Schemas = (Get-SIAdminSchemaNames))
    $asItIs = $Query; $guard = ''
    if ($Query -match '\A\s*KILL\s+[0-9]{1,9}\s*;?\s*\z') { return $asItIs }   # a KILL alone: it can't be in a transaction, and no trigger hears it
    # a batch that ends at once in a database that isn't ours (Get-SIDbInitOwnDatabaseGuardSql) does so before anything else: nothing is looked at there
    if ($Query -match "\AIF OBJECT_ID\(N'cfg\.SupportConsent'\) IS NULL[^\n]* RETURN;\r?\n") { $guard = $Matches[0]; $Query = $Query.Substring($guard.Length) }
    if (-not $Query.Trim() -or $Query.StartsWith('DECLARE @siDbOff ')) { return $asItIs }   # nothing, or sent through here already
    $decl = @(); $args1 = @()
    if ($Params) {
        foreach ($k in @($Params.Keys)) {
            $v = $Params[$k]; $k = ([string]$k).TrimStart('@')
            $type = if ($v -is [bool]) { 'bit' } elseif ($v -is [int] -or $v -is [long]) { 'bigint' } elseif ($v -is [datetime]) { 'datetime2(7)' } elseif ($v -is [byte[]]) { 'varbinary(max)' } elseif (([string]$v).Length -gt 4000) { 'nvarchar(max)' } else { 'nvarchar(4000)' }
            $decl += "@$k $type"; $args1 += "@$k = @$k"
        }
    }
    $with = if ($decl.Count) { ", N'$($decl -join ', ')', $($args1 -join ', ')" } else { '' }
    # the text without its strings and remarks (an apostrophe in a remark is no string); a fixed text it sends (sp_executesql N'..', EXEC (N'..')) is part
    # of it, but not the body of something that is only made there. A permission's name is no write, nor is a row in a variable or a temporary table
    $strip = "(?s)'(?:[^']|'')*'|--[^\r\n]*|/\*.*?\*/"; $verb = '(?i)\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b'; $top = '(?:TOP\s*\([^)]*\)\s*(?:INTO\s+|FROM\s+)?)?'
    $noWrite = "(?i)\b(?:GRANT(?!\s+OPTION\b)|DENY|REVOKE)\b[^;]*?\b(?:ON|TO|FROM)\b|\bREFERENCES\s+[\w.\[\]]+\s*\([^)]*\)(?:\s*ON\s+(?:DELETE|UPDATE)\s+(?:NO\s+ACTION|CASCADE|SET\s+NULL|SET\s+DEFAULT)\b)+|\bUPDATE\s+STATISTICS\b|\b(?:INSERT(?:\s+INTO)?|UPDATE|DELETE(?:\s+FROM)?|MERGE(?:\s+INTO)?)\s+$top[@#]\w+"
    $name = "\[?($($Schemas -join '|'))\]?\.\[?(\w+)"
    $bare = [regex]::Replace($Query, "(?i)\b(?:(?:EXEC(?:UTE)?\s+)?(?:sys\.)?sp_executesql\s+|EXEC(?:UTE)?\s*\(\s*)N?'((?>(?:[^']|'')*))'(?!\s*\+)", { param($m) $x = $m.Groups[1].Value.Replace("''", "'"); if ($x -match '(?i)\A\s*(CREATE|ALTER)\s+(OR\s+ALTER\s+)?(PROC|VIEW|FUNCTION|TRIGGER|SCHEMA)') { '; CREATE ;' } else { '; ' + $x + ' ;' } })
    $bare = [regex]::Replace([regex]::Replace($bare, $strip, { param($m) if ($m.Value[0] -eq [char]39) { "''" } else { ' ' } }), $noWrite, ' GRANT ON ')
    $target = "(?i)\b(?:INSERT(?:\s+INTO)?|UPDATE|DELETE(?:\s+FROM)?|MERGE(?:\s+INTO)?|TRUNCATE\s+TABLE)\s+$top$name"
    $into = @([regex]::Matches($bare, $target) | ForEach-Object { '{0}.{1}' -f $_.Groups[1].Value, $_.Groups[2].Value } | Select-Object -Unique)
    $calls = @([regex]::Matches($bare, "(?i)\bEXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?$name") | ForEach-Object { '{0}.{1}' -f $_.Groups[1].Value, $_.Groups[2].Value } | Select-Object -Unique)
    $built = @([regex]::Matches($bare, '(?i)\b(?:sp_executesql\s+|EXEC(?:UTE)?\s*\(\s*)@?(\w*)') | ForEach-Object { $_.Groups[1].Value })   # a text that isn't fixed
    $given = @(if ($Params) { @($Params.Keys) | ForEach-Object { ([string]$_).TrimStart('@') } })
    $ours = @($Known | Where-Object { $_.Kind -eq 'P' } | ForEach-Object { 'cfg.' + $_.Name })
    $all = ([regex]::Replace($bare, $target, ' ') -match $verb) -or @($calls | Where-Object { $_ -notin $ours }).Count -or
           ($bare -match '(?i)\bEXEC(?:UTE)?\s+(?>(?:@\w+\s*=\s*)?)(?!AS\b|(?:\[?sys\]?\.)?\[?[sx]p_)[@\[\w]' -and [regex]::Replace($bare, "(?i)\bEXEC(?:UTE)?\s+(?:@\w+\s*=\s*)?$name", ' ') -match '(?i)\bEXEC(?:UTE)?\s+(?>(?:@\w+\s*=\s*)?)(?!AS\b|(?:\[?sys\]?\.)?\[?[sx]p_)[@\[\w]') -or
           ($built.Count -and (@($built | Where-Object { $_ -in $given }).Count -or [regex]::Replace([regex]::Replace($Query, $strip, { param($m) if ($m.Value[0] -eq [char]39) { $m.Value } else { ' ' } }), $noWrite, ' ') -match $verb))
    if (-not $all -and -not $into.Count -and -not $calls.Count) {
        if ($bare -match '(?i)\A[\s;]*(SELECT|WITH|IF|DECLARE|SET|BEGIN|WHILE|PRINT|THROW)\b' -and $bare -notmatch '(?i)\b(GRANT|DENY|REVOKE|CREATE|ALTER|DROP|ENABLE|DISABLE|EXEC|EXECUTE|ADD\s+SIGNATURE|DBCC|INTO\s+(?![@#])\S)') { return $asItIs }
        return $guard + (& $Paused -Query $Query -With $with)
    }
    $reach = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase); $mine = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches($bare, "(?i)(?<![\w.])$name")) { $null = $reach.Add(('{0}.{1}' -f $m.Groups[1].Value, $m.Groups[2].Value)) }
    $consent = $reach.Contains('cfg.SupportConsent') -or ($all -and $Query -match 'SupportConsent'); $withdrawal = $reach.Contains('cfg.SupportWithdrawal')
    $tablesKnown = @($Known | Where-Object { $_.Kind -eq 'U' } | ForEach-Object { $_.Name }); $named = @($reach)
    if ($all) { foreach ($k in $Known) { if ($k.Kind -eq 'U') { $null = $reach.Add($k.Name) } elseif ($k.Kind -eq 'TR') { $null = $reach.Add($k.Table) } } }
    $left = @($Known | Where-Object { $_.Kind -ne 'U' })
    do {
        $now, $left = $left.Where({ $reach.Contains($(if ($_.Kind -eq 'P') { 'cfg.' + $_.Name } else { $_.Table })) }, 'Split')
        foreach ($k in $now) { $mine.Add($k); foreach ($r in $k.Refs) { $null = $reach.Add($r) } }
    } while ($now.Count)
    $tables = @($reach | Where-Object { $_ -in $tablesKnown -or $_ -notlike 'cfg.*' -or $_ -in $named } | Sort-Object)   # (a text has other words of that form: an alias, a column)
    $must = @(@($tables | Where-Object { $_ -in $tablesKnown }) + $into | Select-Object -Unique)
    # held for this transaction, so that neither the table nor its triggers can change: one row read and kept, and in an empty table the place where the first
    # one would come (a row lock that found no row holds nothing). Nobody else waits for more than that
    $hold = "DECLARE @x int; SELECT TOP (1) @x = 1 FROM {0} WITH (ROWLOCK, REPEATABLEREAD); IF @@ROWCOUNT = 0 SELECT TOP (1) @x = 1 FROM {0} WITH (ROWLOCK, HOLDLOCK);"
    $inSchemas = ($Schemas | ForEach-Object { "N'$_'" }) -join ', '
    $lock = if ($all) {
        "DECLARE @siHold nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), N'EXEC sys.sp_executesql N''' + REPLACE(N'$hold', N'{0}', REPLACE(QUOTENAME(SCHEMA_NAME(schema_id)) + N'.' + QUOTENAME(name), N'''', N'''''')) + N''';'), N' ') WITHIN GROUP (ORDER BY SCHEMA_NAME(schema_id), name)`n" +
        "    FROM sys.tables WHERE SCHEMA_NAME(schema_id) IN ($inSchemas));`nEXEC sys.sp_executesql @siHold;"
    } else { ($tables | ForEach-Object { "IF OBJECT_ID(N'$_', N'U') IS NOT NULL EXEC sys.sp_executesql N'" + ($hold -f ('[' + $_.Replace('.', '].[') + ']')) + "';" }) -join "`n" }
    if ($consent -or $withdrawal) {
        $lock = "DECLARE @siLk int; EXEC @siLk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;`n" +
                "IF @siLk < 0 THROW 51805, N'support access is being opened or closed right now, and it was not finished within 60 seconds; nothing was written', 1;`n" + $lock
    }
    $after = if (-not $consent) { '' } else {
        "IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL AND OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL`n" +
        "    EXEC sys.sp_executesql N'IF EXISTS (SELECT 1 FROM cfg.SupportConsent) AND (SELECT TOP (1) Kind FROM cfg.SupportWithdrawal ORDER BY Id DESC) = N''withdrawn'' THROW 51806, N''the customer took support access away; it stays so until the customer gives it again -- nothing was written'', 1;';"
    }
    $rows = ($mine | ForEach-Object { "INSERT @siKnown (Name, Tab, Sha, Txt) VALUES (N'$($_.Name)', N'$($_.Table)', $($_.Sha), N'$($_.Sql.Replace("'", "''"))');" }) -join "`n"
    $run = "EXEC sys.sp_executesql N'$($Query.Replace("'", "''"))'" + $with + ';'
    # the product's own among them: there under its name and on its table; Same = its text is the shipped one
    $own = "(SELECT o.object_id AS Id, o.[type] AS T, k.Name, k.Txt, CASE WHEN HASHBYTES('SHA2_256', SUBSTRING(d.D, CHARINDEX(d.W, d.D), LEN(d.D) + 1)) = k.Sha THEN 1 ELSE 0 END AS Same`n" +
           "    FROM @siKnown AS k JOIN sys.objects AS o ON o.object_id = OBJECT_ID(ISNULL(PARSENAME(k.Tab, 2), N'cfg') + N'.' + QUOTENAME(k.Name)) AND o.parent_object_id = ISNULL(OBJECT_ID(NULLIF(k.Tab, N'')), 0)`n" +
           "    CROSS APPLY (SELECT REPLACE(ISNULL(OBJECT_DEFINITION(o.object_id), N''), NCHAR(13), N'') AS D, CASE o.[type] WHEN 'P' THEN N'PROCEDURE' ELSE N'TRIGGER' END AS W) AS d)"
    $where = if ($all) { "SCHEMA_NAME(b.schema_id) IN ($inSchemas)" } else { 'g.parent_id IN (' + (($tables | ForEach-Object { "OBJECT_ID(N'$_')" }) -join ', ') + ')' }
    $guard + (& $Paused -Query @"
IF ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) = 0 BEGIN $run RETURN; END
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @siKnown TABLE (Name sysname NOT NULL PRIMARY KEY, Tab nvarchar(128) NOT NULL, Sha varbinary(32) NOT NULL, Txt nvarchar(max) NOT NULL);
$rows
DECLARE @siTxt nvarchar(max), @siOff nvarchar(max), @siOn nvarchar(max), @siBad nvarchar(max), @siTry int = 0;
BEGIN TRANSACTION;
$lock
$(if ($must.Count) { "SET @siBad = $(& $Bad -Tables $must);" })
IF @siBad IS NOT NULL BEGIN SET @siBad = N'not part of SecurityInsight: ' + LEFT(@siBad, 200) + N'; nothing was written'; THROW 51674, @siBad, 1; END;
DECLARE siMk CURSOR LOCAL STATIC FOR SELECT w.Txt FROM $own AS w WHERE w.Same = 0 AND ISNULL(OBJECTPROPERTY(w.Id, N'ExecIsTriggerDisabled'), 0) = 0;
SET XACT_ABORT OFF;   -- a trigger that can't be made here yet (a table of an earlier release) is paused below
OPEN siMk; FETCH NEXT FROM siMk INTO @siTxt;
WHILE @@FETCH_STATUS = 0
BEGIN
    BEGIN TRY EXEC sys.sp_executesql N'SET LOCK_TIMEOUT 10000; EXEC sys.sp_executesql @t;', N'@t nvarchar(max)', @t = @siTxt; END TRY
    BEGIN CATCH IF XACT_STATE() = -1 OR ERROR_NUMBER() = 1222 BEGIN SET @siBad = N'a trigger or procedure of SecurityInsight that was changed could not be made again; nothing was written: ' + LEFT(ERROR_MESSAGE(), 1500); SET XACT_ABORT ON; THROW 51675, @siBad, 1; END; END CATCH;
    FETCH NEXT FROM siMk INTO @siTxt;
END
CLOSE siMk; DEALLOCATE siMk;
SET XACT_ABORT ON;
SET @siBad = (SELECT STRING_AGG(CONVERT(nvarchar(max), w.Name), N', ') FROM $own AS w WHERE w.Same = 0 AND w.T = 'P');
IF @siBad IS NOT NULL BEGIN SET @siBad = N'the database procedure ' + LEFT(@siBad, 200) + N' is not the one of this version and could not be made again; nothing was written. Update SecurityInsight and try again'; THROW 51674, @siBad, 1; END;
SELECT @siOff = N'SET LOCK_TIMEOUT 10000; ' + STRING_AGG(CONVERT(nvarchar(max), N'DISABLE TRIGGER ' + t.Nam + N';'), N' '), @siOn = STRING_AGG(CONVERT(nvarchar(max), N'ENABLE TRIGGER ' + t.Nam + N';'), N' ')
  FROM (SELECT QUOTENAME(SCHEMA_NAME(b.schema_id)) + N'.' + QUOTENAME(g.name) + N' ON ' + QUOTENAME(SCHEMA_NAME(b.schema_id)) + N'.' + QUOTENAME(b.name) AS Nam FROM sys.triggers AS g JOIN sys.objects AS b ON b.object_id = g.parent_id
         WHERE $where AND g.is_disabled = 0 AND NOT EXISTS (SELECT 1 FROM $own AS w WHERE w.Id = g.object_id AND w.Same = 1)) AS t;
WHILE @siOff IS NOT NULL
BEGIN
    SET XACT_ABORT OFF;
    BEGIN TRY EXEC sys.sp_executesql @siOff; SET @siOff = NULL; END TRY
    BEGIN CATCH
        SET @siTry += 1;
        IF XACT_STATE() = -1 OR ERROR_NUMBER() <> 1222 OR @siTry = 3
        BEGIN
            SET @siBad = N'a trigger that is not part of SecurityInsight could not be paused; nothing was written' + CASE ERROR_NUMBER() WHEN 1222 THEN N' (its table is in use; try again)' ELSE N': ' + LEFT(ERROR_MESSAGE(), 1500) END;
            SET XACT_ABORT ON; THROW 51675, @siBad, 1;
        END;
    END CATCH;
    SET XACT_ABORT ON;
    IF @siOff IS NOT NULL WAITFOR DELAY '00:00:02';   -- who waits behind this goes first
END
SET NOCOUNT OFF;   -- what the statement counts is what its sender reads
$run
SET NOCOUNT ON;
$after
IF @siOn IS NOT NULL EXEC sys.sp_executesql @siOn;
COMMIT TRANSACTION;
"@)
}

function New-SIAdminWay {
    <# What a sender of the administrator's statements needs, as two closures that keep working wherever they are called (they carry the functions of this
       file): .Write { param($Query, $Params) } -> the text to send (Get-SIAdminWriteSql); .Note { param($Database, $Read, $Write) }: once for each database,
       before the first write, the triggers that are paused are said and written in the change log (Write-SIAdminPausedNote). #>
    param([Parameter(Mandatory)][string]$SIRoot, [string]$SchemaText = '')
    $known = @(Get-SIAdminTableTriggers -SIRoot $SIRoot -SchemaText $SchemaText); $looked = @{}
    $wrap = ${function:Get-SIAdminWriteSql}; $pause = ${function:Get-SIAdminPausedDatabaseSql}; $bad = ${function:Get-SIAdminTableBadSql}; $note = ${function:Write-SIAdminPausedNote}; $list = ${function:Get-SIAdminPausedTriggersSql}; $names = @(Get-SIAdminSchemaNames)
    [pscustomobject]@{
        Known = $known
        Write = {
            param([string]$Query, $Params)
            $q = @{}; if ($Params -is [System.Collections.IDictionary]) { foreach ($k in @($Params.Keys)) { if ($k -ne 'SICommandTimeoutSec') { $q[$k] = $Params[$k] } } }   # (that one is the command's time limit, no parameter)
            & $wrap -Query $Query -Params $q -Known $known -Paused $pause -Bad $bad -Schemas $names
        }.GetNewClosure()
        Note  = {
            param([string]$Database, [scriptblock]$Read, [scriptblock]$Write)
            if ($looked[$Database]) { return }
            $looked[$Database] = $true
            foreach ($l in @(& $note -Read $Read -Write $Write -Known $known -Database $Database -List $list -Wrap $wrap -Paused $pause -Bad $bad -Schemas $names)) { Write-Host ('  {0}: {1}' -f $Database, $l) -ForegroundColor Yellow }
        }.GetNewClosure()
    }
}

function ConvertTo-SIAdminStore {
    <# A store of the one who installs (New-SISetupSqlStore, New-SIProSettingsStore, or any @{ Name; Invoke { param($sql, $params, $mode) } }): everything it
       sends goes the one way (New-SIAdminWay), also each statement of a transaction. Returns the same store. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$SIRoot)
    $inner = $Store.Invoke; $way = New-SIAdminWay -SIRoot $SIRoot; $db = ([string]$Store.Name) -replace '^.*/|\s*\(.*$', ''
    $say = {
        $send = $inner
        & $way.Note $db { param($s) & $send $s @{} 'scalar' }.GetNewClosure() { param($s) & $send $s @{} 'nonquery' }.GetNewClosure()
    }.GetNewClosure()
    $own = {
        param([string]$sql, $p, [string]$mode)
        if ($mode -eq 'transaction') {
            & $say
            $body = $p; $through = $way   # (local copies: a closure keeps only the variables of the scope it is made in)
            $p = { param($tx) $send = $tx; $via = $through; & $body { param([string]$s, $q, [string]$m) & $send (& $via.Write $s $q) $q $m }.GetNewClosure() }.GetNewClosure()
        } elseif ($sql) { $new = & $way.Write $sql $p; if ($new -cne $sql) { & $say; $sql = $new } }
        & $inner $sql $p $mode
    }.GetNewClosure()
    $Store.Invoke = $own
    if ($Store.PSObject.Properties['Transaction']) { $Store.Transaction = { param([scriptblock]$Body) & $own '' $Body 'transaction' }.GetNewClosure() }
    $Store
}

function New-SIAdminConnectionWay {
    <# The same for a script with one open connection (-Connection) in one database: what was paused is said and written; returns .Write. #>
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)][string]$SIRoot, [string]$Database = '')
    $way = New-SIAdminWay -SIRoot $SIRoot; $cn = $Connection
    $one = { param($s) $c = $cn.CreateCommand(); $c.CommandText = $s; $c.CommandTimeout = 600; try { [string]$c.ExecuteScalar() } finally { $c.Dispose() } }.GetNewClosure()
    & $way.Note $Database $one $one
    $way.Write
}

function Get-SIGrantSignerRightsSql {    <#
        PURE. The certificate user's rights -- exactly what the procedure exercises (idempotent; run by the admin after
        every signing and by every re-run of the admin step):
          CONTROL on each PRODUCT SCHEMA that is in the database (GRANT / DENY / REVOKE on its objects; proven on real SQL
            2026-10-15: a database-level grant option is NOT enough -- the signed module then cannot even see the object);
            the grants it makes are recorded with the schema owner (dbo) as grantor, so they outlive the certificate;
          ALTER ANY USER (CREATE USER for a component);
          ALTER on each component role (ADD MEMBER) -- never ALTER ANY ROLE, so never a fixed role.
        CONTROL on a schema could also pass on CONTROL / ALTER -- the PROCEDURE's frozen rules refuse those; the certificate
        user cannot log in and acts only inside the signed procedure.
        -SignerExpression: a T-SQL expression that yields the QUOTENAME'd certificate user.
    #>
    param([Parameter(Mandatory)][string]$SignerExpression)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($s in $script:SIGrantSchemas) { $lines.Add("IF SCHEMA_ID(N'$s') IS NOT NULL BEGIN SET @s = N'GRANT CONTROL ON SCHEMA::[$s] TO ' + $SignerExpression + N';'; EXEC sys.sp_executesql @s; END") }
    $lines.Add("SET @s = N'GRANT ALTER ANY USER TO ' + $SignerExpression + N';'; EXEC sys.sp_executesql @s;")
    foreach ($r in (Get-SIGrantComponentRoles)) { $lines.Add("IF DATABASE_PRINCIPAL_ID(N'$r') IS NOT NULL BEGIN SET @s = N'GRANT ALTER ON ROLE::[$r] TO ' + $SignerExpression + N';'; EXEC sys.sp_executesql @s; END") }
    $lines -join "`n"
}

function Get-SIGrantProcedureAdminSql {
    <#
        PURE. Run by an ADMIN (the server's Entra admin group: setup, the database setup job, or the Support-app cut-over).
        The product's own database procedure is made from the shipped text at every admin run. Batches, in order
        (@{ Step; Purpose; Sql }):
          roles    no other database trigger is on (Get-SIAdminTriggerCheckSql); every compiled component role (AUTHORIZATION
                   dbo), so the procedure never creates a role;
          updater  VIEW DEFINITION for si_updater (catalog reads: the drift check, the state -- read-only metadata), a DENY of
                   database triggers (the product has none), and with -UpdaterUser that user into si_updater;
          sign     ONE transaction: the schema sigrant, owned by dbo. No component role may change or drop what stands there;
                   The run stops at an object there that is not ours, by name; then
                     KEPT  when the procedure is the shipped text, whole, and signed by one certificate of the product
                           (owned by dbo, private key gone, expiry 2099): a new certificate at every run would be a new
                           entry in the database's security assessment each time;
                     MADE  otherwise: dropped, created from the shipped text, compared, signed with a NEW in-database
                           certificate (a random password generated inside SQL, never returned), the PRIVATE KEY REMOVED;
                   the earlier name cfg.ApplyComponentGrants becomes its caller, without any signature (Get-SIGrantCallerText);
                   then text and signature are compared once more, the signer's rights (Get-SIGrantSignerRightsSql) go to the
                   user of exactly that certificate (found by thumbprint, never by name), every other signer of the product
                   is taken away, and si_updater gets EXECUTE (its only security-related right) with a DENY of ALTER. Any
                   failure leaves everything as it was.
        The grants an earlier signer made name dbo as grantor and stay (proven on real SQL).
    #>
    param([string]$UpdaterUser = '')
    $px = $script:SIGrantSignerPrefix; $pl = $px.Length; $ox = $script:SIGrantEarlierSignerPrefix; $ol = $ox.Length
    $sc = $script:SIGrantProcSchema; $new = $script:SIGrantProcName; $old = $script:SIGrantProcEarlierName
    $b = New-Object System.Collections.Generic.List[object]
    $roles = (Get-SIGrantComponentRoles | ForEach-Object { "IF DATABASE_PRINCIPAL_ID(N'$_') IS NULL EXEC (N'CREATE ROLE [$_] AUTHORIZATION [dbo]');" }) -join "`n"
    $b.Add([pscustomobject]@{ Step = 'roles'; Purpose = 'the product''s component roles (created once, empty until a release uses them)'; Sql = (Get-SIAdminTriggerCheckSql) + $roles })
    $upd = "GRANT VIEW DEFINITION TO [si_updater];`nDENY ALTER ANY DATABASE DDL TRIGGER TO [si_updater];"
    if ($UpdaterUser) {
        $q = $UpdaterUser.Replace("'", "''")
        $upd += "`nDECLARE @s nvarchar(400);`nIF DATABASE_PRINCIPAL_ID(N'$q') IS NOT NULL AND ISNULL(IS_ROLEMEMBER(N'si_updater', N'$q'), 0) = 0 BEGIN SET @s = N'ALTER ROLE [si_updater] ADD MEMBER ' + QUOTENAME(N'$q'); EXEC (@s); END"
    }
    $b.Add([pscustomobject]@{ Step = 'updater'; Purpose = 'the updater in its role si_updater: it reads the catalog and makes no database trigger'; Sql = $upd })
    $rows = (@(@{ N = $new; T = (Get-SIGrantProcedureText); S = 1 }, @{ N = $old; T = (Get-SIGrantCallerText); S = 0 }) | ForEach-Object { "(N'$($_.N)', $(Get-SIGrantProcedureSha256 -Text $_.T), N'$($_.T.Replace("'", "''"))', $($_.S))" }) -join ",`n"
    $deny = (Get-SIGrantComponentRoles | ForEach-Object { "[$_]" }) -join ', '
    $b.Add([pscustomobject]@{ Step = 'sign'; Purpose = ('the grant procedure {0} from the shipped text, signed with an in-database certificate (expiry 2099, private key removed); the updater may EXECUTE it' -f $new); Sql = @"
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @p TABLE (Name sysname NOT NULL PRIMARY KEY, Sha varbinary(32) NOT NULL, Txt nvarchar(max) NOT NULL, Signed bit NOT NULL);
INSERT @p (Name, Sha, Txt, Signed) VALUES
$rows;
DECLARE @s nvarchar(max), @n sysname, @cert sysname, @user sysname, @tp varbinary(64), @keep bit = 0, @lk int, @other nvarchar(2000);
BEGIN TRANSACTION;
EXEC @lk = sys.sp_getapplock @Resource = N'si-grant-procedure', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
IF @lk < 0 THROW 51672, N'another run makes the grant procedure now -- nothing was changed', 1;
$(Get-SIAdminTriggerCheckSql)
-- 1. the schema of its own: owned by dbo, changed by no component role
IF SCHEMA_ID(N'$sc') IS NULL EXEC (N'CREATE SCHEMA [$sc] AUTHORIZATION [dbo]');
ELSE IF EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'$sc' AND principal_id <> 1) EXEC (N'ALTER AUTHORIZATION ON SCHEMA::[$sc] TO [dbo]');
EXEC (N'DENY ALTER ON SCHEMA::[$sc] TO $deny');
SET @other = (SELECT STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(OBJECT_SCHEMA_NAME(o.object_id)) + N'.' + QUOTENAME(o.name)), N', ') FROM sys.objects AS o
              WHERE o.parent_object_id = 0 AND o.[type] <> 'P' AND (o.schema_id = SCHEMA_ID(N'$sc') OR o.object_id IN (SELECT OBJECT_ID(Name) FROM @p))
                 OR o.[type] = 'P' AND o.schema_id = SCHEMA_ID(N'$sc') AND o.object_id NOT IN (SELECT ISNULL(OBJECT_ID(Name), 0) FROM @p));
IF @other IS NOT NULL
BEGIN
    SET @other = N'objects that are not SecurityInsight''s stand in the place of its grant procedure: ' + LEFT(@other, 200) + N'. Nothing was changed. Remove them and run the database setup again.';
    THROW 51672, @other, 1;
END
-- 2. kept only when it is whole and signed by ONE certificate of the product, and by nothing else
SELECT TOP (1) @tp = ct.thumbprint FROM sys.crypt_properties AS cp JOIN sys.certificates AS ct ON ct.thumbprint = cp.thumbprint
 WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(N'$new') AND cp.crypt_type = 'SPVC' AND LEFT(ct.name, $pl) = N'$px' AND ct.principal_id = 1 AND ct.pvt_key_encryption_type = 'NA' AND ct.expiry_date >= '20991231' ORDER BY ct.name;
IF @tp IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM @p AS w WHERE w.Signed = 1 AND ISNULL(HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')), 0x) <> w.Sha)
   AND (SELECT COUNT(*) FROM sys.crypt_properties AS cp WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(N'$new')) = 1
    SET @keep = 1;
-- what is not as shipped is dropped (its signatures go with it) and made again; the caller carries no signature at all
DECLARE mk CURSOR LOCAL STATIC FOR SELECT Name, Txt FROM @p AS w WHERE (w.Signed = 1 AND @keep = 0)
    OR (w.Signed = 0 AND (ISNULL(HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')), 0x) <> w.Sha
                          OR EXISTS (SELECT 1 FROM sys.crypt_properties AS cp WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(w.Name)))) ORDER BY w.Signed DESC;
OPEN mk; FETCH NEXT FROM mk INTO @n, @s;
WHILE @@FETCH_STATUS = 0
BEGIN
    IF OBJECT_ID(@n) IS NOT NULL EXEC (N'DROP PROCEDURE ' + @n);
    EXEC sys.sp_executesql @s;
    FETCH NEXT FROM mk INTO @n, @s;
END
CLOSE mk; DEALLOCATE mk;
IF EXISTS (SELECT 1 FROM @p AS w WHERE ISNULL(HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')), 0x) <> w.Sha)
    THROW 51672, N'the grant procedure is not the shipped text after it was made -- nothing was changed', 1;
IF @keep = 0
BEGIN
    DECLARE @pw nvarchar(200) = CONVERT(nvarchar(36), NEWID()) + N'Si1!' + CONVERT(nvarchar(36), NEWID());
    SET @cert = N'${px}_' + FORMAT(SYSUTCDATETIME(), 'yyyyMMddHHmmssfff');
    SET @s = N'CREATE CERTIFICATE ' + QUOTENAME(@cert) + N' AUTHORIZATION [dbo] ENCRYPTION BY PASSWORD = ' + QUOTENAME(@pw, '''')
           + N' WITH SUBJECT = ''SecurityInsight grant procedure signer'', EXPIRY_DATE = ''20991231'';';
    EXEC sys.sp_executesql @s;
    SELECT @tp = thumbprint FROM sys.certificates WHERE name = @cert AND principal_id = 1;
    SET @s = N'ADD SIGNATURE TO $new BY CERTIFICATE ' + QUOTENAME(@cert) + N' WITH PASSWORD = ' + QUOTENAME(@pw, '''') + N';'; EXEC sys.sp_executesql @s;
    SET @s = N'ALTER CERTIFICATE ' + QUOTENAME(@cert) + N' REMOVE PRIVATE KEY;'; EXEC sys.sp_executesql @s;
    -- what is signed now is still the shipped text, signed by exactly this certificate
    IF @tp IS NULL OR EXISTS (SELECT 1 FROM @p AS w WHERE ISNULL(HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(w.Name)), NCHAR(13), N'')), 0x) <> w.Sha
                OR w.Signed <> (SELECT COUNT(*) FROM sys.crypt_properties AS cp WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(w.Name)))
        THROW 51672, N'the grant procedure is not the shipped text with its own signature -- nothing was changed', 1;
END
-- 3. the rights go to the user of exactly this certificate
SELECT @cert = name FROM sys.certificates WHERE thumbprint = @tp;
SELECT @user = u.name FROM sys.database_principals AS u JOIN sys.certificates AS ct ON ct.sid = u.sid WHERE ct.thumbprint = @tp AND u.[type] = 'C';
IF @user IS NULL BEGIN SET @user = @cert; SET @s = N'CREATE USER ' + QUOTENAME(@user) + N' FROM CERTIFICATE ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s; END
$(Get-SIGrantSignerRightsSql -SignerExpression 'QUOTENAME(@user)')
-- 4. every other signer with the product's name, this one or the earlier: its user goes, and the certificate when it signs nothing
--    (the support procedures have a signer with another name, which is not touched)
DECLARE ou CURSOR LOCAL STATIC FOR SELECT u.name FROM sys.database_principals AS u LEFT JOIN sys.certificates AS ct ON ct.sid = u.sid
    WHERE u.[type] = 'C' AND (LEFT(u.name, $pl) = N'$px' OR LEFT(ct.name, $pl) = N'$px' OR LEFT(u.name, $ol) = N'$ox' OR LEFT(ct.name, $ol) = N'$ox') AND (ct.thumbprint IS NULL OR ct.thumbprint <> @tp);
OPEN ou; FETCH NEXT FROM ou INTO @n;
WHILE @@FETCH_STATUS = 0 BEGIN SET @s = N'DROP USER ' + QUOTENAME(@n) + N';'; EXEC sys.sp_executesql @s; FETCH NEXT FROM ou INTO @n; END
CLOSE ou; DEALLOCATE ou;
DECLARE oc CURSOR LOCAL STATIC FOR SELECT ct.name FROM sys.certificates AS ct WHERE (LEFT(ct.name, $pl) = N'$px' OR LEFT(ct.name, $ol) = N'$ox') AND ct.thumbprint <> @tp
    AND NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS cp WHERE cp.thumbprint = ct.thumbprint);
OPEN oc; FETCH NEXT FROM oc INTO @n;
WHILE @@FETCH_STATUS = 0 BEGIN SET @s = N'DROP CERTIFICATE ' + QUOTENAME(@n) + N';'; EXEC sys.sp_executesql @s; FETCH NEXT FROM oc INTO @n; END
CLOSE oc; DEALLOCATE oc;
-- 5. who runs it
DECLARE gr CURSOR LOCAL STATIC FOR SELECT Name FROM @p;
OPEN gr; FETCH NEXT FROM gr INTO @n;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @s = N'GRANT EXECUTE ON OBJECT::' + @n + N' TO [si_updater]; DENY ALTER ON OBJECT::' + @n + N' TO [si_updater];'; EXEC sys.sp_executesql @s;
    FETCH NEXT FROM gr INTO @n;
END
CLOSE gr; DEALLOCATE gr;
COMMIT TRANSACTION;
"@ })
    $b.ToArray()
}

function Get-SIGrantProcedureStateSql {
    <#
        PURE. READ-ONLY, one row: the procedure (ProcName: the one in its own schema when it is there and signed, else the one
        under the earlier name, which the version before made and signed itself; exists, this version, the whole shipped text, signed by a current signer), the signer certificate
        (name, expiry, private key removed), si_updater's EXECUTE on it, and -- with -UpdaterUser -- that user's roles.
        Needs only catalog reads (the admin, or the updater: its signature-free view of sys.crypt_properties is enough).
    #>
    param([string]$UpdaterUser = '')
    $m = $script:SIGrantProcMarker; $new = $script:SIGrantProcName; $old = $script:SIGrantProcEarlierName
    $like = "CASE x.P WHEN N'$new' THEN N'$($script:SIGrantSignerPrefix)%' ELSE N'$($script:SIGrantEarlierSignerPrefix)%' END"
    $u = if ($UpdaterUser) { "N'" + $UpdaterUser.Replace("'", "''") + "'" } else { 'NULL' }
    $sig = { param($cols, $id, $name = $like) "(SELECT TOP (1) $cols FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint`n         WHERE cp.major_id = $id AND cp.crypt_type = 'SPVC' AND c.name LIKE $name ORDER BY c.name DESC)" }
    @"
SELECT x.P AS ProcName, CASE WHEN OBJECT_ID(x.P) IS NULL THEN 0 ELSE 1 END AS ProcExists,
       CASE WHEN ISNULL(OBJECT_DEFINITION(OBJECT_ID(x.P)), N'') LIKE N'%$m%' THEN 1 ELSE 0 END AS ProcCurrent,
       CASE WHEN x.P = N'$new' AND HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(x.P)), NCHAR(13), N'')) = $(Get-SIGrantProcedureSha256) THEN 1 ELSE 0 END AS ProcWhole,
       $(& $sig 'c.name' 'OBJECT_ID(x.P)') AS Signer,
       $(& $sig 'CONVERT(nvarchar(10), c.expiry_date, 23)' 'OBJECT_ID(x.P)') AS SignerExpiry,
       $(& $sig "CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 1 ELSE 0 END" 'OBJECT_ID(x.P)') AS PrivateKeyRemoved,
       CASE WHEN EXISTS (SELECT 1 FROM sys.database_permissions AS dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(x.P)
                         AND dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_updater') AND dp.permission_name = N'EXECUTE' AND dp.[state] IN ('G', 'W')) THEN 1 ELSE 0 END AS UpdaterExecute,
       ISNULL(HAS_PERMS_BY_NAME(x.P, N'OBJECT', N'EXECUTE'), 0) AS CallerExecute,
       $u AS UpdaterUser,
       CASE WHEN $u IS NULL OR DATABASE_PRINCIPAL_ID($u) IS NULL THEN 0 ELSE 1 END AS UpdaterPresent,
       (SELECT STRING_AGG(CONVERT(nvarchar(max), r.name), N',') WITHIN GROUP (ORDER BY r.name) FROM sys.database_role_members AS mm
          JOIN sys.database_principals AS r ON r.principal_id = mm.role_principal_id WHERE mm.member_principal_id = DATABASE_PRINCIPAL_ID($u)) AS UpdaterRoles,
       (SELECT Value FROM cfg.InstallState WHERE Name = N'GrantProcedureBefore') AS Record,
       (SELECT Value FROM cfg.InstallState WHERE Name = N'GrantProcedureLastApply') AS LastApply
  FROM (SELECT CASE WHEN $(& $sig 'c.name' "OBJECT_ID(N'$new')" "N'$($script:SIGrantSignerPrefix)%'") IS NOT NULL OR OBJECT_ID(N'$old') IS NULL THEN N'$new' ELSE N'$old' END AS P) AS x;
"@
}

function ConvertFrom-SIGrantProcedureState {
    <# PURE. The row of Get-SIGrantProcedureStateSql (hashtable / PSObject / DataRow) -> @{ Name; Installed; Current; Whole; Signed; Signer; Expiry; KeyRemoved; UpdaterExecute; UpdaterPresent; UpdaterRoles; Record; LastApply }. #>
    param($Row)
    $get = { param($k) if ($null -eq $Row) { $null } elseif ($Row -is [System.Collections.IDictionary]) { $Row[$k] } elseif ($Row -is [System.Data.DataRow]) { $Row[$k] } else { $Row.$k } }
    $s = { param($k) $v = & $get $k; if ($null -eq $v -or $v -is [System.DBNull]) { '' } else { [string]$v } }
    $b = { param($k) (& $s $k) -eq '1' -or (& $s $k) -eq 'True' }
    [pscustomobject]@{
        Name = (& $s 'ProcName'); Installed = (& $b 'ProcExists'); Current = (& $b 'ProcCurrent'); Whole = (& $b 'ProcWhole'); Signer = (& $s 'Signer'); Signed = [bool](& $s 'Signer')
        Expiry = (& $s 'SignerExpiry'); KeyRemoved = (& $b 'PrivateKeyRemoved'); UpdaterExecute = (& $b 'UpdaterExecute'); CallerExecute = (& $b 'CallerExecute')
        UpdaterPresent = (& $b 'UpdaterPresent'); UpdaterRoles = @((& $s 'UpdaterRoles') -split ',' | Where-Object { $_ })
        Record = (& $s 'Record'); LastApply = (& $s 'LastApply')
    }
}

function Test-SIGrantProcedureReady {
    <#
        PURE. Is the model in place on this database (the cut-over's read-back and the updater's choice of path)? Every one
        must hold: the procedure is there, in its own schema, the whole shipped text, signed by a current signer whose private key is gone and whose
        certificate runs to 2099; si_updater may EXECUTE it; with -RequireUpdaterMember the updater's user is in si_updater.
        Returns @{ Ok; Lines }.
    #>
    param([Parameter(Mandatory)]$State, [switch]$RequireUpdaterMember)
    $l = New-Object System.Collections.Generic.List[string]
    if (-not $State.Installed) { $l.Add(('the grant procedure {0} is not in this database' -f $script:SIGrantProcName)) }
    elseif (-not $State.Current) { $l.Add(('the grant procedure is another version than this release''s ({0}) -- it keeps working; an admin installs this one' -f $script:SIGrantProcMarker)) }
    elseif (-not $State.Whole) { $l.Add(('the grant procedure is not the shipped text in its own place ({0}) -- the next run of the database setup makes it again' -f $script:SIGrantProcName)) }
    if ($State.Installed -and -not $State.Signed) { $l.Add('the grant procedure is NOT signed (altered after signing?) -- it has no rights; an admin signs it again (the cut-over)') }
    if ($State.Signed -and -not $State.KeyRemoved) { $l.Add(('the signer certificate {0} still has its private key' -f $State.Signer)) }
    if ($State.Signed -and $State.Expiry -and $State.Expiry -notlike '2099-*') { $l.Add(('the signer certificate expires {0}, not 2099' -f $State.Expiry)) }
    if (-not $State.UpdaterExecute) { $l.Add('the role si_updater may not EXECUTE the grant procedure') }
    if ($RequireUpdaterMember) {
        if (-not $State.UpdaterPresent) { $l.Add('the updater''s user is not in this database') }
        elseif ($State.UpdaterRoles -notcontains 'si_updater') { $l.Add('the updater''s user is not in the role si_updater') }
    }
    [pscustomobject]@{ Ok = ($l.Count -eq 0); Lines = $l.ToArray() }
}

function Get-SISchemaSecurityRows {
    <#
        PURE (reads the release's own sql\ files). The schema files' own GRANT / DENY statements (on public and on the audit
        writer role) as rows for the procedure. The schema files run them only as an admin or an updater that still holds
        db_securityadmin (each is guarded by IF IS_ROLEMEMBER(...)); without that right the updater applies the same rights
        THROUGH the procedure right after the schema step. The static test proves every security statement of every
        schema file is guarded and is in this list.
    #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($f in @('sql/si-vulnerability-target.sql', 'sql/si-data-schema.sql', 'sql/si-cmdbsync-schema.sql', 'sql/si-pro-settings.sql')) {
        $p = [IO.Path]::Combine($SIRoot, $f)
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $t = [IO.File]::ReadAllText($p)
        foreach ($m in [regex]::Matches($t, '(?im)^[^\S\r\n]*(?:IF\b[^\r\n]*?\)\s*=\s*1\s+)?(GRANT|DENY)\s+([A-Z]+(?:\s*,\s*[A-Z]+)*)\s+ON\s+OBJECT::([A-Za-z_]\w*\.[A-Za-z_]\w*)\s+TO\s+\[?([A-Za-z_]\w*)\]?\s*;')) {
            foreach ($v in ($m.Groups[2].Value -split '\s*,\s*')) {
                $rows.Add([pscustomobject]@{ action = $m.Groups[1].Value.ToUpperInvariant(); permission = $v.ToUpperInvariant(); on = $m.Groups[3].Value; to = $m.Groups[4].Value })
            }
        }
    }
    $rows.ToArray()
}

function Get-SIReleaseGrantRows {
    <#
        PURE (reads the release's own lists). THE RELEASE'S SHIPPED GRANT LIST for the procedure, in order:
          0. the members: -WebUser into si_web + si_audit_writer, -McpUser into si_mcp (existing users only; never a CREATE)
          1. the schema files' own GRANT / DENY (public, si_audit_writer)          Get-SISchemaSecurityRows
          2. the engine role si_engine (schema / object grants, its DENYs)        engine\pro-settings\SI-EngineGrants.ps1
          3. the web app's role si_web (EXECUTE on cfg.SettingSet, cfg.ChangeLog + WebWriteGrants)   pro-management\deploy\SI-ManagementGrants.ps1
          4. the MCP server's role si_mcp (DENY SELECT on the sign-in key ring)

        The engine's user is NOT made a member here: the engine's cut-over (setup\Move-SIEngineToLeastPrivilege.ps1) or the
        install does that, with its rollback record.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [string]$WebUser = '', [string]$McpUser = '')
    $rows = New-Object System.Collections.Generic.List[object]
    $add = { param($a, $p, $on, $to) $rows.Add([pscustomobject]@{ action = $a; permission = $p; on = $on; to = $to }) }
    # the members FIRST: a REVOKE from the web app's user needs it to be a member of a component role
    if ($WebUser) {
        $rows.Add([pscustomobject]@{ action = 'MEMBER'; component = 'web'; to = 'si_web'; user = $WebUser })
        $rows.Add([pscustomobject]@{ action = 'MEMBER'; component = 'web'; to = 'si_audit_writer'; user = $WebUser })
    }
    if ($McpUser) { $rows.Add([pscustomobject]@{ action = 'MEMBER'; component = 'mcp'; to = 'si_mcp'; user = $McpUser }) }
    foreach ($r in @(Get-SISchemaSecurityRows -SIRoot $SIRoot)) { $rows.Add($r) }
    $eng = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-EngineGrants.ps1')
    if (Test-Path -LiteralPath $eng) {
        . $eng
        foreach ($g in $script:SIEngineSchemaGrants) { foreach ($v in ($g.Verbs -split ',\s*')) { & $add 'GRANT' $v ('SCHEMA::' + $g.Schema) $script:SIEngineRole } }
        foreach ($g in $script:SIEngineObjectGrants) { foreach ($v in ($g.Verbs -split ',\s*')) { & $add 'GRANT' $v $g.Object $script:SIEngineRole } }
        foreach ($g in $script:SIEngineDenies) { foreach ($v in ($g.Verbs -split ',\s*')) { & $add 'DENY' $v $g.Object $script:SIEngineRole } }
    }
    $web = [IO.Path]::Combine($SIRoot, 'pro-management', 'deploy', 'SI-ManagementGrants.ps1')
    if (Test-Path -LiteralPath $web) {
        . $web
        # DATA-SI3-B004: the web app writes a setting ONLY through cfg.SettingSet -- no direct write on the table is granted any more
        # (an install that has the old grant keeps it until the post-roll run denies it, container\updater\_shared\SI-UpdaterSettingDeny.ps1)
        & $add 'GRANT' 'EXECUTE' 'cfg.SettingSet' 'si_web'
        & $add 'GRANT' 'INSERT' 'cfg.ChangeLog' 'si_web'
        foreach ($g in $script:WebWriteGrants) { foreach ($v in ($g.Verbs -split ',\s*')) { & $add 'GRANT' $v $g.Object 'si_web' } }
        & $add 'DENY' 'SELECT' 'cfg.WebKeyRing' 'si_mcp'
    }
    $rows.ToArray()
}

function ConvertTo-SIGrantRowsJson {
    <# PURE. Rows -> the procedure's JSON array (only the keys a row carries). Always an array, also for one row (PS 5.1). #>
    param([object[]]$Rows = @())
    $items = foreach ($r in @($Rows | Where-Object { $_ })) {
        $o = [ordered]@{}
        foreach ($k in 'action', 'permission', 'on', 'to', 'user', 'appId', 'component') {
            $v = if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($k)) { $r[$k] } else { $null } } elseif ($r.PSObject.Properties[$k]) { $r.$k } else { $null }
            if ($null -ne $v -and "$v" -ne '') { $o[$k] = [string]$v }
        }
        ConvertTo-Json -InputObject $o -Compress
    }
    '[' + (@($items) -join ',') + ']'
}

function Invoke-SIGrantProcedureApply {
    <#
        THE UPDATER'S PATH (framework §12.23 P4 / P9). -Invoke: the store's seam (sql, params, mode). Reads the state; when
        the procedure is not there, not signed, or si_updater may not EXECUTE it, returns Used = $false with the reason (the
        caller keeps today's path) and sends NOTHING. Otherwise sends the rows in ONE call and returns every row's outcome:
          @{ Used; Reason; State; Applied; Skipped; Refused (rows); Failed (rows); Results }.
        Never throws for a missing model; a failing call throws (the caller stops the update, as today's grant step does).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [object[]]$Rows = @())
    $st = ConvertFrom-SIGrantProcedureState -Row (@(& $Invoke (Get-SIGrantProcedureStateSql) @{} 'reader' | ForEach-Object { $_ }) | Select-Object -First 1)
    $r = { param($used, $why, $res = @()) $res = @($res)
        $o = { param($x, $k) if ($x -is [System.Collections.IDictionary]) { [string]$x[$k] } else { [string]$x.$k } }
        [pscustomobject]@{ Used = $used; Reason = $why; State = $st; Results = $res
            Applied = @($res | Where-Object { (& $o $_ 'Outcome') -eq 'applied' }).Count; Skipped = @($res | Where-Object { (& $o $_ 'Outcome') -eq 'skipped' }).Count
            Refused = @($res | Where-Object { (& $o $_ 'Outcome') -eq 'refused' }); Failed = @($res | Where-Object { (& $o $_ 'Outcome') -eq 'failed' }) } }
    if (-not $st.Installed) { return (& $r $false 'the grant procedure is not installed on this database -- today''s grant path is used') }
    if (-not $st.Signed) { return (& $r $false 'the grant procedure is not signed (it would have no rights) -- today''s grant path is used; an admin signs it again') }
    if (-not $st.CallerExecute) { return (& $r $false 'this identity may not EXECUTE the grant procedure (not in si_updater) -- today''s grant path is used') }
    $json = ConvertTo-SIGrantRowsJson -Rows $Rows
    # the one in its own schema, or the one under the earlier name on an install whose database setup did not run yet
    $proc = if ($st.Name -eq $script:SIGrantProcName) { $script:SIGrantProcName } else { $script:SIGrantProcEarlierName }
    $res = @(& $Invoke ("EXEC $proc @Rows = @Rows;") @{ Rows = $json } 'reader' | ForEach-Object { $_ })
    & $r $true ('through the signed procedure ({0})' -f $st.Signer) $res
}

function Format-SIGrantOutcome {
    <# PURE. A refused / failed row in plain words. #>
    param($Row)
    $o = { param($k) if ($Row -is [System.Collections.IDictionary]) { [string]$Row[$k] } else { [string]$Row.$k } }
    '{0} {1} {2} {3} {4}: {5} -- {6}' -f (& $o 'Outcome').ToUpperInvariant(), (& $o 'Action'), (& $o 'Permission'), (& $o 'Target'), $(if (& $o 'Grantee') { 'to/from ' + (& $o 'Grantee') } else { '' }), (& $o 'Seq'), (& $o 'Reason')
}

function Test-SIGrantProcedureSetup {
    <#
        REMOVE-ME once a fresh test install has proven the model (the same rule as SI_Setup_EngineLeastPrivilege: customer
        sites install with today's setup this week). PURE. Is SI_Setup_SignedGrantProcedure ON for this install? Read from
        the install's values, else the environment. OFF BY DEFAULT: only 'true' / '1' / 'yes' / 'on' turns it on.
          OFF  today's model: the updater gets db_securityadmin for the grants (setup\Grant-SIUpdaterDatabase.ps1);
          ON   the full model: the component roles, the signed procedure, si_updater with EXECUTE on it, and the updater
               WITHOUT db_securityadmin.
    #>
    param([System.Collections.IDictionary]$Values, [System.Collections.IDictionary]$Env)
    $name = 'SI_Setup_SignedGrantProcedure'
    $v = $null
    if ($Values -and $Values.Contains($name)) { $v = $Values[$name] }
    if ($null -eq $v -or "$v".Trim() -eq '') { $v = if ($Env) { if ($Env.Contains($name)) { $Env[$name] } else { $null } } else { [Environment]::GetEnvironmentVariable($name) } }
    "$v".Trim() -match '^(?i)(true|1|yes|on)$'
}
