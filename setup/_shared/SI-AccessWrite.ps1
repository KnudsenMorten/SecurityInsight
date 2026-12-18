#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE ACCESS PAGE'S OWN WRITE, FOR THE UPDATER (owner 2026-12-16: "build the support add-person action").

    Get-SIAccessWriteSql is SqlAccessStore.WriteSql (pro-management\src\SI.Management.Web\Auth\AccessStore.cs) CHARACTER FOR
    CHARACTER, sent with the same parameters (PrincipalId, PrincipalType, DisplayName, Role, ScopeJson, AccountMail, ForwardTo,
    Expected, By, Reason) -- a test holds the two texts and the parameter names equal -- so a person the update adds is the
    row an Admin's save on the Access page writes: the row, the carried-over marks and the cfg.ChangeLog row in ONE
    transaction, with the statement's own "never the last SuperAdmin" guard. There is NO remove statement in this file: the
    support path adds or raises, never removes or lowers (a static test reads this file).
    Lives under setup\_shared: the updater image carries it, and the engine's statement inventory never sees it (the engine
    is DENIED every write on cfg.AccessAssignment). PS 5.1 and 7; no module.
#>

function Get-SIAccessWriteSql {
    <# PURE. SqlAccessStore.WriteSql, character for character (a test compares). #>
    @'
SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.AccessAssignment') IS NULL
BEGIN
    SELECT N'Missing' AS Outcome;
    RETURN;
END;
DECLARE @hasMail bit = CASE WHEN COL_LENGTH(N'cfg.AccessAssignment', N'ForwardTo') IS NULL THEN 0 ELSE 1 END;
BEGIN TRAN;
DECLARE @cur bigint = (SELECT CONVERT(bigint, RowVersion) FROM cfg.AccessAssignment WITH (UPDLOCK, HOLDLOCK) WHERE PrincipalId = @PrincipalId);
DECLARE @old nvarchar(max) = (SELECT Role + COALESCE(N' ' + ScopeJson, N'') FROM cfg.AccessAssignment WHERE PrincipalId = @PrincipalId);
DECLARE @oldFwd nvarchar(320) = NULL;
IF @hasMail = 1 AND @cur IS NOT NULL
    EXEC sp_executesql N'SELECT @o = ForwardTo FROM cfg.AccessAssignment WHERE PrincipalId = @p;', N'@o nvarchar(320) OUTPUT, @p nvarchar(64)', @o = @oldFwd OUTPUT, @p = @PrincipalId;
IF @oldFwd IS NOT NULL SET @old = @old + N' -- mail to ' + @oldFwd;
IF (@Expected IS NULL AND @cur IS NOT NULL) OR (@Expected IS NOT NULL AND (@cur IS NULL OR @cur <> @Expected))
BEGIN
    COMMIT;
    SELECT N'Stale' AS Outcome;
    RETURN;
END;
DECLARE @supersBefore int = (SELECT COUNT(*) FROM cfg.AccessAssignment WHERE Role = N'SuperAdmin');
IF @cur IS NULL
BEGIN
    IF @hasMail = 1
        EXEC sp_executesql N'INSERT cfg.AccessAssignment (PrincipalId, PrincipalType, DisplayName, Role, ScopeJson, UpdatedBy, AccountMail, ForwardTo)
VALUES (@PrincipalId, @PrincipalType, @DisplayName, @Role, @ScopeJson, @By, @AccountMail, @ForwardTo);',
            N'@PrincipalId nvarchar(64), @PrincipalType nvarchar(8), @DisplayName nvarchar(256), @Role nvarchar(16), @ScopeJson nvarchar(max), @By nvarchar(256), @AccountMail nvarchar(320), @ForwardTo nvarchar(320)',
            @PrincipalId = @PrincipalId, @PrincipalType = @PrincipalType, @DisplayName = @DisplayName, @Role = @Role, @ScopeJson = @ScopeJson, @By = @By, @AccountMail = @AccountMail, @ForwardTo = @ForwardTo;
    ELSE
        INSERT cfg.AccessAssignment (PrincipalId, PrincipalType, DisplayName, Role, ScopeJson, UpdatedBy)
        VALUES (@PrincipalId, @PrincipalType, @DisplayName, @Role, @ScopeJson, @By);
END
ELSE
BEGIN
    IF @hasMail = 1
        EXEC sp_executesql N'UPDATE cfg.AccessAssignment SET PrincipalType = @PrincipalType, DisplayName = @DisplayName, Role = @Role, ScopeJson = @ScopeJson,
       AccountMail = COALESCE(@AccountMail, AccountMail), ForwardTo = @ForwardTo, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By
WHERE PrincipalId = @PrincipalId;',
            N'@PrincipalId nvarchar(64), @PrincipalType nvarchar(8), @DisplayName nvarchar(256), @Role nvarchar(16), @ScopeJson nvarchar(max), @By nvarchar(256), @AccountMail nvarchar(320), @ForwardTo nvarchar(320)',
            @PrincipalId = @PrincipalId, @PrincipalType = @PrincipalType, @DisplayName = @DisplayName, @Role = @Role, @ScopeJson = @ScopeJson, @By = @By, @AccountMail = @AccountMail, @ForwardTo = @ForwardTo;
    ELSE
        UPDATE cfg.AccessAssignment SET PrincipalType = @PrincipalType, DisplayName = @DisplayName, Role = @Role, ScopeJson = @ScopeJson,
               UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By
        WHERE PrincipalId = @PrincipalId;
END;
IF @supersBefore > 0 AND NOT EXISTS (SELECT 1 FROM cfg.AccessAssignment WHERE Role = N'SuperAdmin')
BEGIN
    ROLLBACK;
    SELECT N'LastSuperAdmin' AS Outcome;
    RETURN;
END;
-- #765: SecurityInsight decided for this identity -- no Entra app role of theirs is carried over on top of it later
IF OBJECT_ID(N'cfg.AccessCarriedOver') IS NOT NULL
    INSERT cfg.AccessCarriedOver (PrincipalId, Role)
    SELECT @PrincipalId, r.Role FROM (VALUES (N'Reader'), (N'Admin'), (N'SuperAdmin')) AS r(Role)
    WHERE NOT EXISTS (SELECT 1 FROM cfg.AccessCarriedOver AS c WHERE c.PrincipalId = @PrincipalId AND c.Role = r.Role);
INSERT cfg.ChangeLog (Name, Scope, Kind, Action, OldValue, NewValue, ChangedBy, Reason)
VALUES (LEFT(N'access/' + @PrincipalId, 128), N'access', N'access', N'Set', @old,
        @Role + COALESCE(N' ' + @ScopeJson, N'') + N' -- ' + @DisplayName + CASE WHEN @hasMail = 1 AND @ForwardTo IS NOT NULL THEN N' -- mail to ' + @ForwardTo ELSE N'' END,
        @By, LEFT(@Reason, 400));
COMMIT;
SELECT N'Saved' AS Outcome;
'@
}

function Get-SIAccessReadOneSql {
    <# PURE. READ ONLY: one identity's row as the write needs it (its version, role, scope, mail and forward). No table = no
       row; a database one schema version behind (no AccountMail / ForwardTo) reads them as NULL. #>
    @'
IF OBJECT_ID(N'cfg.AccessAssignment') IS NULL
    SELECT CAST(NULL AS nvarchar(64)) AS PrincipalId WHERE 1 = 0;
ELSE IF COL_LENGTH(N'cfg.AccessAssignment', N'ForwardTo') IS NOT NULL
    EXEC sp_executesql N'SELECT PrincipalId, PrincipalType, DisplayName, Role, ScopeJson, UpdatedAt, UpdatedBy, CONVERT(bigint, RowVersion) AS Version, AccountMail, ForwardTo
FROM cfg.AccessAssignment WHERE PrincipalId = @p;', N'@p nvarchar(64)', @p = @PrincipalId;
ELSE
    SELECT PrincipalId, PrincipalType, DisplayName, Role, ScopeJson, UpdatedAt, UpdatedBy, CONVERT(bigint, RowVersion) AS Version,
           CAST(NULL AS nvarchar(320)) AS AccountMail, CAST(NULL AS nvarchar(320)) AS ForwardTo
    FROM cfg.AccessAssignment WHERE PrincipalId = @PrincipalId;
'@
}

function Get-SIAccessChangeIdSql {
    <# PURE. READ ONLY: the change-history row the write just made for this identity (Name access/<id>, ChangedBy = @By). #>
    "SELECT TOP (1) ChangeId, CONVERT(nvarchar(19), ChangedAt, 126) + N'Z' AS ChangedAt FROM cfg.ChangeLog WHERE Name = LEFT(N'access/' + @PrincipalId, 128) AND ChangedBy = @By ORDER BY ChangeId DESC;"
}
