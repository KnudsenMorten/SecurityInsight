#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE SETTINGS WRITE DENY ON cfg.Setting (DATA-SI3-B004, framework DATA-IN-SQL-1 point 2b "one writer").

    OWNER 2026-12-23 ("no more blocking that makes things harder to use; keep audit and alerts"): the DENY below is NEVER
    applied any more. The post-roll step records only that it is not applied (state notApplied); every control-switch change,
    a direct write included, is audited by cfg.TR_Setting_ControlAudit and alerted. What stays here: the statements, the
    record, and THE WAY BACK (the lift), so a DENY that exists from an earlier build can still be lifted. The text below is
    the design as it was built (kept for the lift).

    Every product writer of a setting goes through cfg.SettingSet (sql\si-pro-settings.sql) from this release on. The
    direct write right on the table is then taken away: DENY INSERT, UPDATE, DELETE ON cfg.Setting to the web app's role
    si_web, the updater's role si_updater, and every database user that holds a direct grant of one of those verbs on the
    table (the web app's user on installs where it is not in si_web). The engine (si_engine) has had that DENY since #672.

    WHEN (coordinator 2026-12-22, decision 2 (a)): NEVER before the roll. The updater's database step runs BEFORE the jobs,
    the web app and the updater itself move to the release -- the old web app and the old updater image still write the
    table directly in that window. So the DENY is applied by the POST-ROLL run (container\updater\_shared\
    SI-UpdaterSettingDeny.ps1), only once the updater runs this code AND the web app reports this release or a later one
    (its invardia-code-version). Idempotent: a DENY already in place is the same DENY again; the record
    (cfg.InstallState 'SettingWriteDeny') says when and for which release it was applied.

    THE WAY BACK, explicit and reviewed: Install-SIGrantProcedure.ps1 -LiftSettingWriteDeny (an admin through the Invardia
    Support app -- a DENY is never lifted by the signed grant procedure, SI-GrantProcedure.ps1). It lifts only a DENY this
    SAME release recorded (the record's version = the script's VERSION): a re-run of this release's own repair path. A
    ROLLBACK BELOW THIS RELEASE CANNOT LIFT IT -- that release's code does not know this DENY; its web app's settings save
    then needs the lift first, run with THIS release's script. Every statement is built here; nothing runs here. PS 5.1.
#>

$script:SISettingWriteDeny = [ordered]@{
    Object  = 'cfg.Setting'
    Verbs   = @('INSERT', 'UPDATE', 'DELETE')
    Roles   = @('si_web', 'si_updater')
    # security review 3.1.112 finding 1: the marker role of every earlier direct writer (sql\si-pro-settings.sql; no right of its own)
    # -- denied by a plain statement, never through the signed grant procedure (it is no component role)
    MarkerRoles = @('si_setting_writer')
    Record  = 'SettingWriteDeny'
}

function ConvertFrom-SIVersionText {
    <# PURE. The release version in a text ('v3.1.111-1a2b3c4d5e6f', '3.1.111', '3.1.111.202612221200') -> [version] of its
       first three parts; $null when there is none. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $m = [regex]::Match("$Text", '(\d+)\.(\d+)\.(\d+)')
    if (-not $m.Success) { return $null }
    [version]('{0}.{1}.{2}' -f $m.Groups[1].Value, $m.Groups[2].Value, $m.Groups[3].Value)
}

function Test-SISettingWriteDenyReady {
    <#
        PURE. May the post-roll run apply the DENY now? -Release: this code's VERSION; -UpdaterVersion: the version the updater
        runs (this code in the post-roll run); -WebVersion: the web app's invardia-code-version ('' = not known); -Record: the
        record's JSON ('' = none). Ready only when BOTH run -Release or later; a record 'lifted' for this same release keeps
        it lifted (the repair path lifted it on purpose -- the next release's post-roll applies it again); a record
        'liftedForRollback' does NOT (security review 3.1.112 N2: the rollback lift whose swap failed, or a release rolled
        forward again -- this release's post-roll applies the DENY again).
        Returns @{ Ready; Why }.
    #>
    param([AllowEmptyString()][string]$Release, [AllowEmptyString()][string]$UpdaterVersion, [AllowEmptyString()][string]$WebVersion, [AllowEmptyString()][string]$Record = '')
    $rel = ConvertFrom-SIVersionText $Release
    if (-not $rel) { return [pscustomobject]@{ Ready = $false; Why = 'this code names no release version' } }
    $upd = ConvertFrom-SIVersionText $UpdaterVersion
    $web = ConvertFrom-SIVersionText $WebVersion
    if ($Record) {
        try { $r = $Record | ConvertFrom-Json -ErrorAction Stop } catch { $r = $null }
        if ($r -and [string]$r.state -eq 'lifted' -and (ConvertFrom-SIVersionText ([string]$r.version)) -eq $rel) {
            return [pscustomobject]@{ Ready = $false; Why = ('lifted on purpose for {0} ({1}) -- the next release applies it again' -f $rel, [string]$r.reason) }
        }
    }
    if (-not $upd -or $upd -lt $rel) { return [pscustomobject]@{ Ready = $false; Why = ('the updater does not run {0} yet' -f $rel) } }
    if (-not $web) { return [pscustomobject]@{ Ready = $false; Why = 'the web app''s version is not known -- it is not taken away while the web app could still write the table directly' } }
    if ($web -lt $rel) { return [pscustomobject]@{ Ready = $false; Why = ('the web app runs {0}, not {1} yet' -f $web, $rel) } }
    [pscustomobject]@{ Ready = $true; Why = ('the updater and the web app run {0} or later' -f $rel) }
}

function Get-SISettingWriteDenyRows {
    <# PURE. The DENY rows for the signed grant procedure (cfg.ApplyComponentGrants: a DENY to a component role). #>
    $c = $script:SISettingWriteDeny
    @(foreach ($r in $c.Roles) { foreach ($v in $c.Verbs) { [pscustomobject]@{ action = 'DENY'; permission = $v; on = $c.Object; to = $r } } })
}

function Get-SISettingWriteDenyDirectUsersSql {
    <# PURE. The database users (not roles) that hold a DIRECT grant of INSERT / UPDATE / DELETE on cfg.Setting -- the web
       app's user where it was granted by name (pro-management\deploy\SI-ManagementGrants.ps1 before this release). #>
@'
SELECT DISTINCT p.name AS UserName
  FROM sys.database_permissions AS dp
  JOIN sys.database_principals AS p ON p.principal_id = dp.grantee_principal_id
 WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'cfg.Setting') AND dp.permission_name IN (N'INSERT', N'UPDATE', N'DELETE')
   AND dp.state IN ('G', 'W') AND p.type NOT IN ('R', 'A') AND p.principal_id > 4;
'@
}

function Get-SISettingWriteDenyDirectSql {
    <# PURE. The DENY as plain statements (the updater's path while it still holds db_securityadmin): to each role that
       exists, and to each -Users name (those of Get-SISettingWriteDenyDirectUsersSql); -UsersOnly: the users only. Idempotent. #>
    param([string[]]$Users = @(), [switch]$UsersOnly)
    $c = $script:SISettingWriteDeny; $verbs = $c.Verbs -join ', '
    $l = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($(if (-not $UsersOnly) { $c.Roles })) + @($c.MarkerRoles) + @($Users | Where-Object { "$_".Trim() } | Where-Object { @($c.MarkerRoles) -notcontains $_ })) {
        $q = ([string]$r).Replace("'", "''").Replace(']', ']]')
        $l.Add(("IF DATABASE_PRINCIPAL_ID(N'{0}') IS NOT NULL EXEC (N'DENY {1} ON OBJECT::{2} TO [{3}]');" -f $q, $verbs, $c.Object, $q.Replace("'", "''")))
    }
    ($l -join "`n")
}

function Get-SISettingWriteDenyStateSql {
    <# PURE. The DENYs in place on cfg.Setting: one row per (principal, verb) with state D. Read-only. #>
@'
SELECT p.name AS Principal, p.type AS PrincipalType, dp.permission_name AS Permission
  FROM sys.database_permissions AS dp
  JOIN sys.database_principals AS p ON p.principal_id = dp.grantee_principal_id
 WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'cfg.Setting') AND dp.state = 'D' AND dp.permission_name IN (N'INSERT', N'UPDATE', N'DELETE');
'@
}

function Test-SISettingWriteDenyInPlace {
    <# PURE. Do the state rows hold all three verbs DENIED to every one of -Principals that exists (-Present)? @{ Ok; Missing }. #>
    param([object[]]$Rows = @(), [string[]]$Principals = @())
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { [string]$o[$k] } else { [string]$o.$k } }
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Principals) {
        foreach ($v in $script:SISettingWriteDeny.Verbs) {
            if (-not @($Rows | Where-Object { (& $get $_ 'Principal') -ieq $p -and (& $get $_ 'Permission') -ieq $v }).Count) { $missing.Add(('{0} {1}' -f $v, $p)) }
        }
    }
    [pscustomobject]@{ Ok = ($missing.Count -eq 0); Missing = $missing.ToArray() }
}

function Get-SISettingWriteDenyRecordSql {
    <# PURE. The record cfg.InstallState 'SettingWriteDeny' written (@Value JSON, @By); -Read: read it. #>
    param([switch]$Read)
    $n = $script:SISettingWriteDeny.Record
    if ($Read) { return ("IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'{0}';" -f $n) }
@"
SET XACT_ABORT ON;
BEGIN TRAN;
IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$n')
    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$n';
ELSE
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', @Value, NULL, LEFT(@By, 256));
COMMIT;
"@
}

function New-SISettingWriteDenyRecord {
    <# PURE. The record's JSON: state applied | lifted, the release, the principals denied BY NAME (roles and users), when, who,
       why -- and (security review 3.1.112 finding 1: the record says EXACTLY what is denied) the users bound through a denied
       role (-BoundByRole), the writers NOT bound (-NotBound), and what no DENY binds. #>
    param([ValidateSet('applied', 'lifted', 'liftedForRollback', 'notApplied')][string]$State, [Parameter(Mandatory)][string]$Version, [string[]]$Principals = @(), [string]$By = '', [string]$Reason = '', [datetime]$At = [datetime]::UtcNow,
          [string[]]$BoundByRole = @(), [string[]]$NotBound = @(), [string[]]$DirectGrant = @())
    # -DirectGrant: the users that held a DIRECT write grant on cfg.Setting before the DENY (a DENY replaces it) -- the way back
    # (Get-SISettingWriteDenyLiftSql -RestoreGrants) gives it back, so an older web app that writes the table works again
    [ordered]@{ state = $State; version = $Version; principals = @($Principals); boundByRole = @($BoundByRole); notBound = @($NotBound); directGrant = @($DirectGrant)
                limits = 'not bound by any DENY: dbo and the server''s Entra admin; a member of db_owner or db_securityadmin (the updater on an install without the signed grant procedure) can lift it'
                at = $At.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); by = $By; reason = $Reason } | ConvertTo-Json -Compress
}

function Get-SISettingWriteDenyWriterUsersSql {
    <# PURE (security review 3.1.112 finding 1). Every database USER that can write cfg.Setting through a fixed role -- a member of
       db_datawriter that is not db_owner (the updater on an install without the signed grant procedure, an older data identity)
       -- and the caller itself (Me: SQL Server never lets a principal DENY itself; the updater is bound through
       si_setting_writer). Read-only. #>
@'
SELECT DISTINCT p.name AS UserName
  FROM sys.database_role_members AS rm
  JOIN sys.database_principals AS r ON r.principal_id = rm.role_principal_id
  JOIN sys.database_principals AS p ON p.principal_id = rm.member_principal_id
 WHERE r.name = N'db_datawriter' AND p.type NOT IN ('R', 'A') AND p.principal_id > 4 AND ISNULL(IS_ROLEMEMBER(N'db_owner', p.name), 0) = 0;
SELECT USER_NAME() AS Me;
'@
}

function Get-SISettingWriteDenyRoleMembersSql {
    <# PURE. The user members of the denied roles (si_web, si_updater, si_setting_writer): bound by the role's DENY. Read-only. #>
    $c = $script:SISettingWriteDeny
    $in = (@($c.Roles) + @($c.MarkerRoles) | ForEach-Object { "N'$_'" }) -join ', '
    "SELECT r.name AS RoleName, p.name AS UserName FROM sys.database_role_members AS rm JOIN sys.database_principals AS r ON r.principal_id = rm.role_principal_id JOIN sys.database_principals AS p ON p.principal_id = rm.member_principal_id WHERE r.name IN ($in) AND p.type NOT IN ('R', 'A');"
}

function Get-SISettingWriteDenyUnbound {
    <# PURE. The writers (-Writers: user names) that no DENY binds: neither denied all three verbs by name (-Rows: the DENY state
       rows) nor a member (-Members: RoleName / UserName) of a role denied all three verbs. #>
    param([string[]]$Writers = @(), [object[]]$Rows = @(), [object[]]$Members = @())
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { [string]$o[$k] } else { [string]$o.$k } }
    $deniedAll = { param($p) (Test-SISettingWriteDenyInPlace -Rows $Rows -Principals @($p)).Ok }
    @(@($Writers) | Where-Object { $_ } | Sort-Object -Unique | Where-Object {
        $u = $_
        if (& $deniedAll $u) { return $false }
        $viaRole = @(@($Members) | Where-Object { (& $get $_ 'UserName') -ieq $u } | Where-Object { & $deniedAll (& $get $_ 'RoleName') })
        -not $viaRole.Count
    })
}

function Get-SISettingWriteDenyLiftSql {
    <#
        PURE. THE WAY BACK (admin only -- Install-SIGrantProcedure.ps1 -LiftSettingWriteDeny): the DENY on cfg.Setting taken
        off the principals the record names (REVOKE of a DENY), and the record set to 'lifted' with the reason -- in one
        transaction that REFUSES unless the record names -Release (a re-run of this release's own repair path; a DENY another
        release recorded is not lifted by this one). -By / -Reason go into the batch as text literals (the Support app's SQL call
        takes a statement, no parameters).
    #>
    param([Parameter(Mandatory)][string]$Release, [string[]]$Principals = @(), [Parameter(Mandatory)][string]$By, [AllowEmptyString()][string]$Reason = '',
          # the record's directGrant: their direct write grant, which the DENY replaced, is given back (review 3.1.112 rollback)
          [string[]]$RestoreGrants = @(),
          # security review 3.1.112 N2: the rollback's lift records 'liftedForRollback' (not 'lifted', which only the admin repair
          # path records): a post-roll run of this release that still finds it -- the swap failed, or the release came back --
          # applies the DENY again
          [ValidateSet('lifted', 'liftedForRollback')][string]$State = 'lifted')
    $c = $script:SISettingWriteDeny; $n = $c.Record; $verbs = $c.Verbs -join ', '
    $rel = $Release.Replace("'", "''")
    $restore = (@(foreach ($g in @($RestoreGrants | Where-Object { "$_".Trim() } | Select-Object -Unique)) {
        $q = ([string]$g).Replace("'", "''").Replace(']', ']]')
        "IF DATABASE_PRINCIPAL_ID(N'$q') IS NOT NULL EXEC (N'GRANT $verbs ON OBJECT::$($c.Object) TO [$($q.Replace("'", "''"))]');"
    })) -join "`n"
    $byLit = "N'" + $By.Replace("'", "''") + "'"; $whyLit = "N'" + $Reason.Replace("'", "''") + "'"
    $revokes = foreach ($p in (@($c.Roles) + @($c.MarkerRoles) + @($Principals | Where-Object { "$_".Trim() }) | Select-Object -Unique)) {
        $q = ([string]$p).Replace("'", "''").Replace(']', ']]')
        "IF DATABASE_PRINCIPAL_ID(N'$q') IS NOT NULL EXEC (N'REVOKE $verbs ON OBJECT::$($c.Object) FROM [$($q.Replace("'", "''"))]');"
    }
@"
SET XACT_ABORT ON;
DECLARE @By nvarchar(256) = $byLit, @Reason nvarchar(400) = $whyLit;
DECLARE @rec nvarchar(max) = (SELECT Value FROM cfg.InstallState WHERE Name = N'$n');
IF @rec IS NULL OR ISJSON(@rec) <> 1 THROW 51990, N'there is no record of the settings write DENY -- nothing was lifted', 1;
IF JSON_VALUE(@rec, '$.version') IS NULL OR JSON_VALUE(@rec, '$.version') <> N'$rel'
    THROW 51991, N'the settings write DENY was recorded by another release -- only that release''s own repair path lifts it; nothing was lifted', 1;
IF @Reason IS NULL OR LEN(LTRIM(RTRIM(@Reason))) < 10 THROW 51992, N'lifting the settings write DENY needs a reason (10 characters or more) -- nothing was lifted', 1;
BEGIN TRANSACTION;
$($revokes -join "`n")
UPDATE cfg.InstallState SET Value = JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(@rec, '$.state', N'$State'), '$.reason', LEFT(@Reason, 400)), '$.by', LEFT(@By, 256)), '$.at', CONVERT(nvarchar(20), SYSUTCDATETIME(), 126) + N'Z'),
       UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$n';
$restore
COMMIT TRANSACTION;
SELECT Value AS Record FROM cfg.InstallState WHERE Name = N'$n';
"@
}
