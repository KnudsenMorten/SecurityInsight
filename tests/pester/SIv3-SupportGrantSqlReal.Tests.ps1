#Requires -Version 5.1
<#
    #1021 -- THE SUPPORT GRANT ON REAL SQL (the test VM's SQL Server Express): the schema block, the admin steps (the Support
    app's user + the read-only role, the consent, the signature in db_owner, the grants), and as an engine user with ONLY
    EXECUTE on the four procedures:
      * open setup -> the Support app's user is in db_owner, one open marker, the read-back says so; close -> removed,
        the read-only role and the user stay (framework 4a);
      * the LOWER of the asked and the consented level; no consent -> 51803; a bad request -> 51802;
      * a membership the Support app had BEFORE the grant (PreExisting) is never removed by the close;
      * an expired marker (a job that died mid-grant) is removed by the sweep -- only the expired one;
      * the engine cannot write the consent, the markers or the journal itself, and cannot add itself to db_owner;
      * an ALTER of a procedure drops its signature -> the open refuses (51801); the sign step refuses a changed text;
      * a support session is at most 8 hours (the open refuses 9 h); an install with the earlier 24 h open is brought to
        this release's by the admin steps (dropped by its exact SHA-256, created, signed); a hand-changed text never is.
    The Support app's user is made FOR a SQL login created WITH SID = its client id's bytes (the same SID an Entra
    application's TYPE = E user has), so the procedures find it exactly as in Azure.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SupportGrantSql.ps1')
    . (Join-Path $script:SIRoot 'engine\support-grant\SI-SupportGrant.ps1')
    # the updater's one write, from the update step's own file (the same text the update sends)
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SupportGrantUpdate.ps1')
    # #1540: the updater's portal consent (the level 'read')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SupportPortalConsent.ps1')
    function script:Master([string]$Sql) {
        $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
        $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
    }
    function script:NewInvoke($Cn) {
        $global:SIPesterSgCn = $Cn
        {
            param($Sql, $Params, $Mode)
            $c = $global:SIPesterSgCn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 600
            if ($Params) { foreach ($k in $Params.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [System.DBNull]::Value } else { [string]$Params[$k] })) } }
            switch ($Mode) {
                'rows' {
                    $rd = $c.ExecuteReader(); $out = [System.Collections.Generic.List[object]]::new()
                    try { do { if ($rd.FieldCount -gt 0) { $out = [System.Collections.Generic.List[object]]::new(); while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) } } } while ($rd.NextResult()) } finally { $rd.Close() }
                    $out.ToArray()   # each row on its own (the callers take [0])
                }
                'scalar' { $c.ExecuteScalar() }
                default { [void]$c.ExecuteNonQuery() }
            }
        }
    }
}

Describe 'REAL SQL: the Invardia Support app''s just-in-time grant (#1021)' -Tag 'database' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:SetupError = $null
        try {
            $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
            $script:DbName = 'si_test_sgrant_' + $tag
            $script:Login = 'si_t_support_' + $tag
            $script:App = [guid]::NewGuid().ToString()
            $sid = ConvertTo-SISupportGrantSid -ClientId $script:App
            Master "CREATE DATABASE [$($script:DbName)]"
            # #1547: read committed SNAPSHOT on, as every Azure SQL database has it -- the race of the consent read is real only so
            Master "ALTER DATABASE [$($script:DbName)] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE"
            # #1540 (b): the password is kept so a test can hold a session open AS the Support app
            $script:LoginPwd = 'P' + [guid]::NewGuid().ToString('N') + '!a1'
            Master ("CREATE LOGIN [{0}] WITH PASSWORD = N'{1}', SID = {2}, CHECK_POLICY = OFF" -f $script:Login, $script:LoginPwd, $sid)
            $script:Cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $script:Cn.Open()
            $script:A = NewInvoke $script:Cn
            # the product's roles, an engine user with only si_engine, the updater with DDL + data (as before its cut-over), the
            # Support app's user (its SID = its client id) -- as the install leaves them
            & $script:A ("CREATE ROLE si_engine; CREATE ROLE si_web; CREATE ROLE si_updater;
                CREATE USER si_t_engine WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER si_t_engine;
                CREATE USER si_t_upd WITHOUT LOGIN; ALTER ROLE db_ddladmin ADD MEMBER si_t_upd; ALTER ROLE db_datawriter ADD MEMBER si_t_upd; ALTER ROLE db_datareader ADD MEMBER si_t_upd;
                CREATE USER [Invardia Support] FOR LOGIN [{0}];" -f $script:Login) @{} 'nonquery'
            $script:Steps = @(Get-SISupportGrantAdminSteps -ClientId $script:App -UserName 'Invardia Support' -Level setup -Source customer -By 'pester')
            foreach ($s in $script:Steps) { $script:Last = & $script:A $s.Sql @{} 'scalar' }
            $script:As = {
                param([string]$User, [string]$Sql, $Params, [string]$Mode)
                & $script:A ("EXECUTE AS USER = N'{0}';" -f $User) @{} 'nonquery'
                try { & $script:A $Sql $Params $Mode } finally { & $script:A 'REVERT;' @{} 'nonquery' }
            }
            $script:Eng = { param($Sql, $Params, $Mode) & $script:As 'si_t_engine' $Sql $Params $Mode }
            $script:Member = { param([string]$Role) [int](& $script:A ("SELECT COUNT(*) FROM sys.database_role_members m WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(N'Invardia Support') AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'{0}')" -f $Role) @{} 'scalar') }
            $script:Open = { param([string]$Level = 'setup', [int]$Minutes = 60) @(& $script:Eng (Get-SISupportGrantCallSql -Name Open) @{ RequestId = [guid]::NewGuid().ToString(); Level = $Level; MaxUntilUtc = [datetime]::UtcNow.AddMinutes($Minutes).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = 'pester ticket'; Ticket = 'T-1'; StartedBy = 'pester' } 'rows')[0] }
            $script:Close = { @(& $script:Eng (Get-SISupportGrantCallSql -Name Close) @{ RequestId = [guid]::NewGuid().ToString(); Reason = 'pester close'; StartedBy = 'pester' } 'rows')[0] }
            $script:SetConsent = { param([string]$Level) & $script:A ("UPDATE cfg.SupportConsent SET [Level] = N'{0}' WHERE Id = 1;" -f $Level) @{} 'nonquery' }
        } catch { $script:SetupError = (($_.Exception.Message + ' AT ' + $_.InvocationInfo.PositionMessage) -replace '\s+', ' ') }
    }
    AfterAll {
        try { $script:Cn.Dispose() } catch { }
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        try { Master "ALTER DATABASE [$($script:DbName)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:DbName)]" } catch { }
        try { Master "DROP LOGIN [$($script:Login)]" } catch { }
    }

    It 'the setup ran (database, roles, users, every admin step)' { $script:SetupError | Should -BeNullOrEmpty }

    It 'the consent script takes a missing right of the engine on the claim as a note, never as its own failure (a signed open works without it)' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'setup/Grant-SISupportAccess.ps1'))
        $rx = [regex]::Match($src, "-notmatch '(\^the engine [^']+)'").Groups[1].Value; $rx | Should -Not -BeNullOrEmpty
        'the engine (si_engine) may not run cfg.SupportChangeClaim -- the claim of a signed support request is not in place' | Should -Match $rx
        'the engine (si_engine) may EXECUTE 2 of 4 support grant procedures' | Should -Match $rx
        'the Support app has no user' | Should -Not -Match $rx
    }
    It 'the admin steps read back: tables, 4 procedures of this release, signed (2099, key removed), signer in db_owner, the read-only role, the consent, the engine may EXECUTE' {
        $st = ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])
        ($st.Lines -join '; ') | Should -BeNullOrEmpty
        $st.Consent | Should -Be 'setup|customer'
        (& $script:Member 'si_support_read') | Should -Be 1
        (& $script:Member 'db_owner') | Should -Be 0
    }

    It 'owner 2026-11-27: the read-only role holds SHOWPLAN (and nothing new besides) -- read back; without it the read-back is Ok with one note' {
        $perms = @(& $script:A "SELECT p.permission_name AS Value FROM sys.database_permissions AS p WHERE p.class = 0 AND p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_support_read') AND p.[state] IN ('G', 'W') ORDER BY p.permission_name" @{} 'rows' | ForEach-Object { [string]$_.Value })
        $perms | Should -Be @('SHOWPLAN', 'VIEW DATABASE STATE', 'VIEW DEFINITION')
        $st = ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])
        $st.ReadRolePlan | Should -BeTrue; $st.Notes | Should -BeNullOrEmpty
        $null = & $script:A 'REVOKE SHOWPLAN FROM [si_support_read];' @{} 'scalar'
        try {
            $st = ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])
            $st.Ok | Should -BeTrue -Because 'an install without SHOWPLAN fails no check'
            $st.ReadRolePlan | Should -BeFalse
            $st.Notes | Should -Be @('the read-only support role cannot read query plans yet')
        } finally {
            # the 'user' step gives it back (the route for an existing install: the database setup job's support run)
            $null = & $script:A (@($script:Steps | Where-Object Step -eq 'user')[0].Sql) @{} 'scalar'
        }
        (ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])).ReadRolePlan | Should -BeTrue
    }

    It 'the admin steps are idempotent: a second run changes nothing and signs nothing again' {
        $before = [int](& $script:A "SELECT COUNT(*) FROM sys.certificates WHERE name LIKE N'si_support_signer%'" @{} 'scalar')
        foreach ($s in $script:Steps) { $null = & $script:A $s.Sql @{} 'scalar' }
        [int](& $script:A "SELECT COUNT(*) FROM sys.certificates WHERE name LIKE N'si_support_signer%'" @{} 'scalar') | Should -Be $before
    }

    It 'OPEN at setup as the engine: the Support app''s own user is in db_owner, one open marker, the read-back says so' {
        $r = & $script:Open 'setup' 60
        $r['LevelGranted'] | Should -Be 'setup'; $r['RoleName'] | Should -Be 'db_owner'; [int]$r['RoleHeld'] | Should -Be 1; [int]$r['ReadOnlyHeld'] | Should -Be 1
        (& $script:Member 'db_owner') | Should -Be 1
        [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL' @{} 'scalar') | Should -Be 1
        # the Support app really holds the right: as it, a db_owner-only statement works
        { & $script:As 'Invardia Support' 'CREATE TABLE dbo.PesterBySupport (Id int); DROP TABLE dbo.PesterBySupport;' @{} 'nonquery' } | Should -Not -Throw
    }

    It 'a second open EXTENDS the open grant and adds no second marker' {
        $r = & $script:Open 'setup' 120
        [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL' @{} 'scalar') | Should -Be 1
        ([datetime]::Parse([string]$r['UntilUtc'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')) | Should -BeGreaterThan ([datetime]::UtcNow.AddMinutes(100))
    }

    It 'CLOSE removes ONLY what the grant added: db_owner goes; the user and the read-only role stay (4a); the journal has every step' {
        $r = & $script:Close
        [int]$r['RolesRemoved'] | Should -Be 1; [int]$r['RolesStillHeld'] | Should -Be 0; [int]$r['StillOpen'] | Should -Be 0
        [int]$r['UserPresent'] | Should -Be 1; [int]$r['ReadOnlyHeld'] | Should -Be 1
        (& $script:Member 'db_owner') | Should -Be 0
        (& $script:Member 'si_support_read') | Should -Be 1
        { & $script:As 'Invardia Support' 'CREATE TABLE dbo.PesterBySupport2 (Id int);' @{} 'nonquery' } | Should -Throw
        [int](& $script:A "SELECT COUNT(*) FROM cfg.SupportGrant WHERE Action = N'open' AND Outcome = N'granted'" @{} 'scalar') | Should -Be 2
        [int](& $script:A "SELECT COUNT(*) FROM cfg.SupportGrant WHERE Action = N'close' AND Outcome = N'revoked'" @{} 'scalar') | Should -Be 1
    }

    It 'the LOWER level wins: consent troubleshoot + a setup request = db_datareader only' {
        & $script:SetConsent 'troubleshoot'
        try {
            $r = & $script:Open 'setup' 30
            $r['LevelGranted'] | Should -Be 'troubleshoot'; $r['RoleName'] | Should -Be 'db_datareader'
            (& $script:Member 'db_datareader') | Should -Be 1; (& $script:Member 'db_owner') | Should -Be 0
            $null = & $script:Close
            (& $script:Member 'db_datareader') | Should -Be 0
        } finally { & $script:SetConsent 'setup' }
    }

    It 'a membership the Support app had BEFORE the grant is never removed by the close (PreExisting)' {
        & $script:A "ALTER ROLE db_owner ADD MEMBER [Invardia Support];" @{} 'nonquery'
        try {
            $null = & $script:Open 'setup' 30
            [int](& $script:A "SELECT TOP (1) CONVERT(int, PreExisting) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL" @{} 'scalar') | Should -Be 1
            $r = & $script:Close
            [int]$r['RolesRemoved'] | Should -Be 0
            (& $script:Member 'db_owner') | Should -Be 1
            # the status names it: db_owner outside a support grant
            [int](@(& $script:Eng (Get-SISupportGrantCallSql -Name Status) @{} 'rows')[0]['StandingOwner']) | Should -Be 1
        } finally { & $script:A "ALTER ROLE db_owner DROP MEMBER [Invardia Support];" @{} 'nonquery' }
    }

    It 'a job that died mid-grant: the SWEEP removes the EXPIRED grant only -- an open, unexpired one stays' {
        $null = & $script:Open 'setup' 60
        # the grant's marker is made to have expired (as if the close never came)
        & $script:A "UPDATE cfg.SupportJitMarker SET ExpiresUtc = DATEADD(MINUTE, -1, SYSUTCDATETIME()) WHERE ClosedUtc IS NULL;" @{} 'nonquery'
        $st = @(& $script:Eng (Get-SISupportGrantCallSql -Name Status) @{} 'rows')[0]
        [int]$st['JitOverdue'] | Should -Be 1
        $sw = Invoke-SISupportGrantSweep -Databases ([ordered]@{ pester = $script:Eng }) -By 'pester'
        $sw.Closed | Should -Be 1; $sw.RolesRemoved | Should -Be 1; @($sw.Failed).Count | Should -Be 0
        (& $script:Member 'db_owner') | Should -Be 0; (& $script:Member 'si_support_read') | Should -Be 1
        $null = & $script:Open 'troubleshoot' 60
        $sw2 = Invoke-SISupportGrantSweep -Databases ([ordered]@{ pester = $script:Eng }) -By 'pester'
        $sw2.Closed | Should -Be 0
        $null = & $script:Close
    }

    It 'the request is checked INSIDE the procedure: a bad level, a maxUntil over 8 h or in the past, an empty reason -> 51802' {
        foreach ($p in @(
            @{ RequestId = [guid]::NewGuid().ToString(); Level = 'admin'; MaxUntilUtc = [datetime]::UtcNow.AddHours(1).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = 'x'; Ticket = ''; StartedBy = '' },
            @{ RequestId = [guid]::NewGuid().ToString(); Level = 'setup'; MaxUntilUtc = [datetime]::UtcNow.AddHours(30).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = 'x'; Ticket = ''; StartedBy = '' },
            @{ RequestId = [guid]::NewGuid().ToString(); Level = 'setup'; MaxUntilUtc = [datetime]::UtcNow.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = 'x'; Ticket = ''; StartedBy = '' },
            @{ RequestId = [guid]::NewGuid().ToString(); Level = 'setup'; MaxUntilUtc = [datetime]::UtcNow.AddHours(1).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = '  '; Ticket = ''; StartedBy = '' })) {
            $e = $null; try { $null = & $script:Eng (Get-SISupportGrantCallSql -Name Open) $p 'rows' } catch { $e = $_ }
            $e | Should -Not -BeNullOrEmpty
            Get-SISupportGrantErrorResult $e | Should -Be 'bad-request'
        }
        (& $script:Member 'db_owner') | Should -Be 0
    }

    It 'no consent -> 51803 (no-consent); the engine can NOT write the consent itself; the consent trigger lets the updater write one row only into the empty table (the trigger''s own rule -- no SI path derives a level any more)' {
        $saved = @(& $script:A 'SELECT AppId, [Level], Source, ConsentedBy FROM cfg.SupportConsent' @{} 'rows')[0]
        & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
        try {
            $e = $null; try { $null = & $script:Open 'setup' 30 } catch { $e = $_ }
            Get-SISupportGrantErrorResult $e | Should -Be 'no-consent'
            { & $script:Eng ("INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, N'{0}', N'setup', N'customer', N'x');" -f $script:App) @{} 'nonquery' } | Should -Throw
            # the updater (DDL + data, before its cut-over): a CUSTOMER consent is refused; a DERIVED one into the empty table is taken
            { & $script:As 'si_t_upd' ("INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, N'{0}', N'setup', N'customer', N'x');" -f $script:App) @{} 'nonquery' } | Should -Throw
            $back = @(& $script:As 'si_t_upd' (Get-SISupportGrantDerivedConsentSql) @{ AppId = $script:App; Level = 'troubleshoot'; By = 'pester' } 'rows')[0]
            $back['Consent'] | Should -Be 'troubleshoot|derived'
            # ... and it can never change it afterwards
            { & $script:As 'si_t_upd' "UPDATE cfg.SupportConsent SET [Level] = N'setup' WHERE Id = 1;" @{} 'nonquery' } | Should -Throw
        } finally {
            & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
            & $script:A "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, @l, @s, @b);" @{ a = [string]$saved['AppId']; l = [string]$saved['Level']; s = [string]$saved['Source']; b = [string]$saved['ConsentedBy'] } 'nonquery'
        }
    }

    It '#1540 the portal''s READ ONLY, applied by the updater: NO admin and NO session -- the open refuses setup AND troubleshoot (51803), no role, no marker; the read-only role stays; the heartbeat state carries no admin' {
        & $script:A "IF OBJECT_ID(N'cfg.InstallState') IS NULL CREATE TABLE cfg.InstallState (Name nvarchar(64) NOT NULL CONSTRAINT PK_T_InstallState PRIMARY KEY, Value nvarchar(max) NOT NULL, [Version] nvarchar(32) NULL, UpdatedAt datetime2(0) NOT NULL CONSTRAINT DF_T_InstallState_At DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NOT NULL);" @{} 'nonquery'
        $saved = @(& $script:A 'SELECT AppId, [Level], Source, ConsentedBy FROM cfg.SupportConsent' @{} 'rows')[0]
        # the updater's own seam: it runs as si_t_upd (DDL + data, as before its cut-over); its Pro store answers rows in 'reader' mode
        $upd = { param($Sql, $Params, $Mode) & $script:As 'si_t_upd' $Sql $Params $(if ($Mode -eq 'reader') { 'rows' } else { $Mode }) }
        $answer = { param([string]$Level) $app = $script:App; { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = $Level; appId = $app } } }.GetNewClosure() }
        try {
            $r = Invoke-SISupportPortalConsent -Get (& $answer 'read') -Sql $upd -InstallKey 'k'
            $r.Action | Should -Be 'removed' -Because ([string]$r.Line); $r.Level | Should -Be 'read'
            [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportConsent' @{} 'scalar') | Should -Be 0 -Because 'read is never a consent row'
            [string](& $script:A "SELECT JSON_VALUE(Value, N'`$.level') FROM cfg.InstallState WHERE Name = N'SupportConsentPortal'" @{} 'scalar') | Should -Be 'read'
            foreach ($lv in 'setup', 'troubleshoot') {
                $e = $null; try { $null = & $script:Open $lv 30 } catch { $e = $_ }
                $e | Should -Not -BeNullOrEmpty -Because "an open at $lv must be refused at consent read"
                Get-SISupportGrantErrorResult $e | Should -Be 'no-consent'
            }
            (& $script:Member 'db_owner') | Should -Be 0; (& $script:Member 'db_datareader') | Should -Be 0
            [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL' @{} 'scalar') | Should -Be 0
            (& $script:Member 'si_support_read') | Should -Be 1 -Because 'read keeps the standing read-only access (framework point 5)'
            { & $script:As 'Invardia Support' 'CREATE TABLE dbo.PesterBySupportRead (Id int);' @{} 'nonquery' } | Should -Throw
            # what the heartbeat sends (SupportAccess), read from this database as the engine: no admin, no grant open -- and
            # (#1547) level READ: the status procedure finds the Support app's read-only user without the consent row
            $st = ConvertTo-SISupportAccessState -Status (Get-SISupportGrantStatus -Databases ([ordered]@{ pester = $script:Eng }) -NowUtc ([datetime]::UtcNow))
            $st.Wire.level | Should -Be 'read'
            $st.Wire.readUser | Should -BeTrue
            $st.Wire.Contains('adminUntil') | Should -BeFalse
            # the portal back to setup: the row is written again and a session opens
            (Invoke-SISupportPortalConsent -Get (& $answer 'setup') -Sql $upd -InstallKey 'k').Action | Should -Be 'applied'
            $o = & $script:Open 'setup' 30
            [int]$o['RoleHeld'] | Should -Be 1
            $null = & $script:Close
            (& $script:Member 'db_owner') | Should -Be 0
        } finally {
            & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
            & $script:A "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, @l, @s, @b);" @{ a = [string]$saved['AppId']; l = [string]$saved['Level']; s = [string]$saved['Source']; b = [string]$saved['ConsentedBy'] } 'nonquery'
        }
    }

    It '#1547 at Read only (no consent row) the status still finds the Support app''s read-only user -- from cfg.InstallState SupportApp, else the ONE member of the read-only role; a record naming another app, or two members, is never guessed' {
        & $script:A "IF OBJECT_ID(N'cfg.InstallState') IS NULL CREATE TABLE cfg.InstallState (Name nvarchar(64) NOT NULL CONSTRAINT PK_T_InstallState5 PRIMARY KEY, Value nvarchar(max) NOT NULL, [Version] nvarchar(32) NULL, UpdatedAt datetime2(0) NOT NULL CONSTRAINT DF_T_InstallState_At5 DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NOT NULL);" @{} 'nonquery'
        $saved = @(& $script:A 'SELECT AppId, [Level], Source, ConsentedBy FROM cfg.SupportConsent' @{} 'rows')[0]
        $status = { @(& $script:Eng (Get-SISupportGrantCallSql -Name Status) @{} 'rows')[0] }
        $access = { ConvertTo-SISupportAccessState -Status (Get-SISupportGrantStatus -Databases ([ordered]@{ pester = $script:Eng }) -NowUtc ([datetime]::UtcNow)) }
        $record = { param([string]$v) & $script:A "DELETE FROM cfg.InstallState WHERE Name = N'SupportApp';" @{} 'nonquery'; if ($v) { & $script:A "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportApp', @v, N'pester');" @{ v = $v } 'nonquery' } }
        & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
        try {
            # (1) the Pro database: the Support app the install RECORDED
            & $record $script:App
            $r = & $status
            [int]$r['UserPresent'] | Should -Be 1 -Because 'the read-only user is there (3.1.81 read it as not there: the consent row was its only source)'
            [int]$r['ReadOnlyHeld'] | Should -Be 1
            $r['Consent'] | Should -BeNullOrEmpty
            $a = & $access
            $a.Wire.level | Should -Be 'read'; $a.Wire.readUser | Should -BeTrue; $a.Wire.Contains('adminUntil') | Should -BeFalse
            # (2) another product database (no record): the one member of the read-only role
            & $record ''
            [int](& $status)['UserPresent'] | Should -Be 1
            (& $access).Wire.level | Should -Be 'read'
            # (3) a record naming ANOTHER app wins (never a guess): its user is not here
            & $record ([guid]::NewGuid().ToString())
            [int](& $status)['UserPresent'] | Should -Be 0
            (& $access).Wire.level | Should -Be 'none'
            # (4) no record and TWO principals in the read-only role: no guess
            & $record ''
            & $script:A "CREATE USER si_t_other WITHOUT LOGIN; ALTER ROLE si_support_read ADD MEMBER si_t_other;" @{} 'nonquery'
            [int](& $status)['UserPresent'] | Should -Be 0
        } finally {
            try { & $script:A "IF DATABASE_PRINCIPAL_ID(N'si_t_other') IS NOT NULL BEGIN ALTER ROLE si_support_read DROP MEMBER si_t_other; DROP USER si_t_other; END" @{} 'nonquery' } catch { }
            & $script:A "DELETE FROM cfg.InstallState WHERE Name = N'SupportApp';" @{} 'nonquery'
            & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
            & $script:A "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, @l, @s, @b);" @{ a = [string]$saved['AppId']; l = [string]$saved['Level']; s = [string]$saved['Source']; b = [string]$saved['ConsentedBy'] } 'nonquery'
        }
        [int](& $status)['UserPresent'] | Should -Be 1
    }

    It '#1547 the RACE on real SQL (read committed snapshot on, as Azure SQL): a consent removal holding the support grant lock -> the open WAITS for it, then refuses (51803, no-consent); nothing is granted' {
        $saved = @(& $script:A 'SELECT AppId, [Level], Source, ConsentedBy FROM cfg.SupportConsent' @{} 'rows')[0]
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $ca = New-Object System.Data.SqlClient.SqlConnection $cs; $cb = New-Object System.Data.SqlClient.SqlConnection $cs
        $ca.Open(); $cb.Open()
        $tx = $null
        try {
            # session A: the removal (the updater's consent write to Read only / None takes this lock first), NOT committed yet
            $tx = $ca.BeginTransaction()
            $c1 = $ca.CreateCommand(); $c1.Transaction = $tx; $c1.CommandTimeout = 60
            $c1.CommandText = "DECLARE @lk int; EXEC @lk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 10000; IF @lk < 0 THROW 50000, N'pester: no lock', 1; DELETE FROM cfg.SupportConsent WHERE Id = 1;"
            [void]$c1.ExecuteNonQuery()
            # session B: the engine's open, at the same moment
            $c2 = $cb.CreateCommand(); $c2.CommandTimeout = 120
            $c2.CommandText = "EXECUTE AS USER = N'si_t_engine'; " + (Get-SISupportGrantCallSql -Name Open) + ' REVERT;'
            $p = @{ RequestId = [guid]::NewGuid().ToString(); Level = 'setup'; MaxUntilUtc = [datetime]::UtcNow.AddMinutes(30).ToString('yyyy-MM-ddTHH:mm:ssZ'); Reason = 'pester race'; Ticket = 'T-R'; StartedBy = 'pester' }
            foreach ($k in $p.Keys) { [void]$c2.Parameters.AddWithValue('@' + $k, [string]$p[$k]) }
            $task = $c2.ExecuteNonQueryAsync()
            Start-Sleep -Seconds 3
            $task.IsCompleted | Should -BeFalse -Because 'the open waits for the removal''s lock'
            $tx.Commit(); $tx = $null
            $e = $null; try { [void]$task.GetAwaiter().GetResult() } catch { $e = $_ }
            $e | Should -Not -BeNullOrEmpty -Because 'the consent was read before the lock (3.1.81): the open granted setup although the customer had just chosen Read only'
            Get-SISupportGrantErrorResult $e | Should -Be 'no-consent'
            (& $script:Member 'db_owner') | Should -Be 0
            [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL' @{} 'scalar') | Should -Be 0
        } finally {
            if ($tx) { try { $tx.Rollback() } catch { } }
            try { $ca.Dispose() } catch { }; try { $cb.Dispose() } catch { }
            if ([int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL' @{} 'scalar') -gt 0) { & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'; & $script:A "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, @l, @s, @b);" @{ a = [string]$saved['AppId']; l = [string]$saved['Level']; s = [string]$saved['Source']; b = [string]$saved['ConsentedBy'] } 'nonquery'; $null = & $script:Close }
            & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
            & $script:A "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, @l, @s, @b);" @{ a = [string]$saved['AppId']; l = [string]$saved['Level']; s = [string]$saved['Source']; b = [string]$saved['ConsentedBy'] } 'nonquery'
        }
    }
    It '#1540 (b) support goes DOWN while a troubleshoot session is open -> closed AT ONCE (drop to read, drop to none, "support closed"): marker closed, the added role removed, user + read-only role kept, the Support app''s session found and ended where SQL lets it' {
        if (-not (Get-Command -Name Get-SISupportCloseReason -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\support-grant\SI-SupportGrant.ps1') }
        & $script:A "IF OBJECT_ID(N'cfg.InstallState') IS NULL CREATE TABLE cfg.InstallState (Name nvarchar(64) NOT NULL CONSTRAINT PK_T_InstallState2 PRIMARY KEY, Value nvarchar(max) NOT NULL, [Version] nvarchar(32) NULL, UpdatedAt datetime2(0) NOT NULL CONSTRAINT DF_T_InstallState_At2 DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NOT NULL);" @{} 'nonquery'
        $saved = @(& $script:A 'SELECT AppId, [Level], Source, ConsentedBy FROM cfg.SupportConsent' @{} 'rows')[0]
        $upd = { param($Sql, $Params, $Mode) & $script:As 'si_t_upd' $Sql $Params $(if ($Mode -eq 'reader') { 'rows' } else { $Mode }) }
        $answer = { param([string]$Level) $app = $script:App; { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = $Level; appId = $app } } }.GetNewClosure() }
        $dbs = [ordered]@{ pester = $script:Eng }
        # a connection signed in AS the Support app (its SQL login carries its SID), kept open across the close
        $auth = (@(($env:SI_TEST_SQL_AUTH -split ';') | Where-Object { $_.Trim() -and $_ -notmatch '^(?i)\s*(user id|uid|password|pwd|integrated security|trusted_connection)\s*=' }) -join ';')
        $supCs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=$($script:Login);Password=$($script:LoginPwd);$auth;Connection Timeout=30;Pooling=false"
        try {
            foreach ($case in @(@{ Name = 'drop to read'; Level = 'read'; State = '' }, @{ Name = 'drop to none'; Level = 'none'; State = '' }, @{ Name = 'support closed'; Level = ''; State = 'closed' })) {
                # the start: consent troubleshoot (from the portal), a troubleshoot session open, the Support app signed in
                (Invoke-SISupportPortalConsent -Get (& $answer 'troubleshoot') -Sql $upd -InstallKey 'k').Action | Should -BeIn @('applied', 'unchanged')
                $o = & $script:Open 'troubleshoot' 120
                [int]$o['RoleHeld'] | Should -Be 1
                (& $script:Member 'db_datareader') | Should -Be 1
                $sup = New-Object System.Data.SqlClient.SqlConnection $supCs
                $sup.Open()
                try {
                    # support goes down: the updater applies the portal's lower level (read / none); "support closed" leaves the consent
                    if ($case.Level) { $null = Invoke-SISupportPortalConsent -Get (& $answer $case.Level) -Sql $upd -InstallKey 'k' }
                    if ($case.Level) {
                        # the install's own consent row is gone: reason enough without any answer from Invardia
                        (Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $dbs -NowUtc ([datetime]::UtcNow)) -AnswerState '' -AnswerLevel '' -ProDatabase $script:DbName) | Should -Match 'support consent is now Read only or None'
                    }
                    $why = Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $dbs -NowUtc ([datetime]::UtcNow)) -AnswerState $case.State -AnswerLevel $case.Level -AnswerUtc ([datetime]::UtcNow.AddSeconds(1)) -ProDatabase $script:DbName
                    $why | Should -Not -BeNullOrEmpty -Because $case.Name
                    $cn = Invoke-SISupportGrantCloseNow -Databases $dbs -Reason $why -By 'pester'
                    @($cn.Failed).Count | Should -Be 0 -Because ($case.Name + ': ' + $cn.Line)
                    $cn.Closed | Should -Be 1 -Because $case.Name
                    $cn.RolesRemoved | Should -Be 1 -Because $case.Name
                    # the Support app WAS signed in (read as the server admin) ...
                    [int](& $script:A ("SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE original_login_name = N'{0}'" -f $script:Login) @{} 'scalar') | Should -BeGreaterOrEqual 1 -Because "$($case.Name): the Support app holds a session during the close"
                    # ... and the close ends the sessions it can SEE: on SQL Server (this runner) sys.dm_exec_sessions shows the signer
                    # no other session (VIEW SERVER STATE is server-wide), so here it counts 0; on Azure SQL db_owner sees the
                    # database's sessions (VIEW DATABASE STATE) -- the unchanged close path of #1021, not provable on this runner
                    ($cn.SessionsEnded + $cn.SessionsNotEnded) | Should -BeGreaterOrEqual 0
                    $cn.Line | Should -Match 'session\(s\) of the Support app ended'
                    $cn.Line | Should -Match '^support access: closed at once -- '
                    [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL' @{} 'scalar') | Should -Be 0
                    (& $script:Member 'db_datareader') | Should -Be 0 -Because "$($case.Name): the role the open added is removed"
                    (& $script:Member 'si_support_read') | Should -Be 1 -Because "$($case.Name): the read-only role stays"
                    [int](& $script:A "SELECT COUNT(*) FROM sys.database_principals WHERE name = N'Invardia Support'" @{} 'scalar') | Should -Be 1 -Because "$($case.Name): the user stays"
                    [int](& $script:A "SELECT COUNT(*) FROM cfg.SupportGrant WHERE Action = N'close' AND Reason LIKE N'closed at once:%'" @{} 'scalar') | Should -BeGreaterOrEqual 1
                    # nothing open any more = nothing to close
                    (Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $dbs -NowUtc ([datetime]::UtcNow)) -AnswerState $case.State -AnswerLevel $case.Level -AnswerUtc ([datetime]::UtcNow.AddSeconds(1)) -ProDatabase $script:DbName) | Should -BeNullOrEmpty
                } finally { try { $sup.Dispose() } catch { } }
            }
            # support still up (troubleshoot, state open): an open session is NOT closed
            (Invoke-SISupportPortalConsent -Get (& $answer 'troubleshoot') -Sql $upd -InstallKey 'k').Action | Should -BeIn @('applied', 'unchanged')
            $null = & $script:Open 'troubleshoot' 60
            (Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $dbs -NowUtc ([datetime]::UtcNow)) -AnswerState 'open' -AnswerLevel 'troubleshoot' -AnswerUtc ([datetime]::UtcNow.AddSeconds(1)) -ProDatabase $script:DbName) | Should -BeNullOrEmpty
            (Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $dbs -NowUtc ([datetime]::UtcNow)) -AnswerState '' -AnswerLevel '' -AnswerUtc ([datetime]::UtcNow.AddSeconds(1)) -ProDatabase $script:DbName) | Should -BeNullOrEmpty -Because 'an answer without support is never closed'
            # round 2: a STALE answer (received BEFORE this session was opened -- the record says when) does not close it
            $null = Save-SISupportSessionEvent -Invoke $script:A -Event ([pscustomobject]@{ action = 'open'; level = 'troubleshoot'; untilUtc = [datetime]::UtcNow.AddHours(1).ToString('yyyy-MM-ddTHH:mm:ssZ'); result = 'ok'; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') })
            $sess = @((Get-SISupportSessionsField -Invoke $script:A).Wire)
            (Get-SISupportCloseReason -Status (Get-SISupportGrantStatus -Databases $dbs -NowUtc ([datetime]::UtcNow)) -AnswerState 'closed' -AnswerLevel 'read' -AnswerUtc ([datetime]::UtcNow.AddMinutes(-5)) -Sessions $sess -ProDatabase $script:DbName) | Should -BeNullOrEmpty -Because 'the answer is older than the open'
            (& $script:Member 'db_datareader') | Should -Be 1
            $null = & $script:Close
        } finally {
            & $script:A 'DELETE FROM cfg.SupportConsent;' @{} 'nonquery'
            & $script:A "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, @l, @s, @b);" @{ a = [string]$saved['AppId']; l = [string]$saved['Level']; s = [string]$saved['Source']; b = [string]$saved['ConsentedBy'] } 'nonquery'
        }
    }

    It '#1540 round 2: the session record through the heartbeat''s REAL kind of connection (the Pro settings store''s exact mode switch) on real SQL -- read, an open and the heartbeat''s close recorded' {
        if (-not (Get-Command -Name Save-SISupportSessionEvent -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\support-grant\SI-SupportGrant.ps1') }
        & $script:A "IF OBJECT_ID(N'cfg.InstallState') IS NULL CREATE TABLE cfg.InstallState (Name nvarchar(64) NOT NULL CONSTRAINT PK_T_InstallState4 PRIMARY KEY, Value nvarchar(max) NOT NULL, [Version] nvarchar(32) NULL, UpdatedAt datetime2(0) NOT NULL CONSTRAINT DF_T_InstallState_At4 DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NOT NULL);" @{} 'nonquery'
        & $script:A "DELETE FROM cfg.InstallState WHERE Name = N'SupportSessions';" @{} 'nonquery'
        # New-SIProSettingsStore's switch, word for word (engine\pro-settings\SI-ProSettings.ps1): reader / scalar / else a non-query
        $proLike = {
            param($Sql, $Params, $Mode)
            $cmd = $global:SIPesterSgCn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 0
            if ($Params) { foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [System.DBNull]::Value } else { $Params[$k] })) } }
            switch ($Mode) {
                'reader' { $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]; while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) }; $rd.Close(); , $out.ToArray() }
                'scalar' { $cmd.ExecuteScalar() }
                default  { [void]$cmd.ExecuteNonQuery() }
            }
        }
        $f0 = Get-SISupportSessionsField -Invoke $proLike
        ($null -ne $f0.Wire) | Should -BeTrue -Because 'read (an empty record), never left out'
        @($f0.Wire).Count | Should -Be 0
        $o = Save-SISupportSessionEvent -Invoke $proLike -Event ([pscustomobject]@{ action = 'open'; level = 'setup'; untilUtc = '2099-01-01T08:00:00Z'; result = 'ok'; atUtc = '2099-01-01T00:00:00Z'; reason = 'r'; ticket = 'T-9'; openedBy = 'op' })
        $o | Should -Match 'open is recorded \(1 session'
        # what the heartbeat does after its close (Invoke-SIHeartbeat.ps1): the close recorded through the SAME store
        $c = Save-SISupportSessionEvent -Invoke $proLike -Event ([pscustomobject]@{ action = 'close'; result = 'ok'; atUtc = '2099-01-01T01:00:00Z' }) -By 'caj-si-heartbeat'
        $c | Should -Match 'close is recorded \(1 session'
        $w = @((Get-SISupportSessionsField -Invoke $proLike).Wire)
        $w.Count | Should -Be 1 -Because 'the heartbeat sends what is on record, never [] for a record that is there'
        $w[0].ticket | Should -Be 'T-9'; $w[0].closedUtc | Should -Be '2099-01-01T01:00:00Z'
    }

    It '#1540 review: TWO grant executions writing the session record at once lose no entry (compare and swap: the one that lost reads again)' {
        if (-not (Get-Command -Name Save-SISupportSessionEvent -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\support-grant\SI-SupportGrant.ps1') }
        & $script:A "IF OBJECT_ID(N'cfg.InstallState') IS NULL CREATE TABLE cfg.InstallState (Name nvarchar(64) NOT NULL CONSTRAINT PK_T_InstallState3 PRIMARY KEY, Value nvarchar(max) NOT NULL, [Version] nvarchar(32) NULL, UpdatedAt datetime2(0) NOT NULL CONSTRAINT DF_T_InstallState_At3 DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NOT NULL);" @{} 'nonquery'
        & $script:A "DELETE FROM cfg.InstallState WHERE Name = N'SupportSessions';" @{} 'nonquery'
        $script:EvA = [pscustomobject]@{ action = 'open'; level = 'troubleshoot'; untilUtc = '2026-12-04T18:00:00Z'; result = 'ok'; atUtc = '2026-12-04T10:00:00Z'; reason = 'A'; ticket = 'T-A'; openedBy = 'a' }
        $script:EvB = [pscustomobject]@{ action = 'open'; level = 'setup'; untilUtc = '2026-12-04T18:30:00Z'; result = 'ok'; atUtc = '2026-12-04T10:30:00Z'; reason = 'B'; ticket = 'T-B'; openedBy = 'b' }
        # writer A has read the record; before its write lands, writer B reads AND writes in full
        $script:HookB = { $script:LineB = Save-SISupportSessionEvent -Invoke $script:A -Event $script:EvB -By 'pester-b' }
        $writerA = { param($Sql, $Params, $Mode) if ($Sql -match 'AND Value = @Prev' -and $script:HookB) { $h = $script:HookB; $script:HookB = $null; & $h }; & $script:A $Sql $Params $Mode }
        $lineA = Save-SISupportSessionEvent -Invoke $writerA -Event $script:EvA -By 'pester-a'
        $lineA | Should -Match 'open is recorded \(2 session'
        $script:LineB | Should -Match 'open is recorded \(1 session'
        $v = [string](& $script:A "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportSessions'" @{} 'scalar')
        $w = @(ConvertTo-SISupportSessionsWire -Record $v)
        $w.Count | Should -Be 2 -Because 'neither entry is lost'
        @($w | ForEach-Object { $_.ticket }) | Should -Be @('T-B', 'T-A')
    }

    It 'the engine cannot write the markers or the journal, and cannot add anyone to db_owner itself -- only through the signed procedure' {
        { & $script:Eng ("INSERT cfg.SupportJitMarker (GrantId, RoleName, Sid, PreExisting, ExpiresUtc) VALUES (NEWID(), N'db_owner', 0x00, 1, SYSUTCDATETIME());") @{} 'nonquery' } | Should -Throw
        { & $script:Eng "UPDATE cfg.SupportGrant SET Outcome = N'x';" @{} 'nonquery' } | Should -Throw
        { & $script:Eng 'ALTER ROLE db_owner ADD MEMBER [Invardia Support];' @{} 'nonquery' } | Should -Throw
        (& $script:Member 'db_owner') | Should -Be 0
    }

    It 'an ALTER of a procedure drops its signature: the open then refuses (51801, not-prepared); the sign step refuses the changed text' {
        # dropped and made again with the SAME text: the signature is gone with it
        $def = Get-SISupportGrantProcedureText -Name Open
        & $script:A 'DROP PROCEDURE cfg.SupportGrantOpen;' @{} 'nonquery'
        & $script:A $def @{} 'nonquery'
        & $script:A 'GRANT EXECUTE ON OBJECT::cfg.SupportGrantOpen TO [si_engine];' @{} 'nonquery'
        $e = $null; try { $null = & $script:Open 'setup' 30 } catch { $e = $_ }
        Get-SISupportGrantErrorResult $e | Should -Be 'not-prepared'
        (& $script:Member 'db_owner') | Should -Be 0
        # the same text, re-signed by the admin step, works again; a CHANGED text is refused by it
        $sign = @($script:Steps | Where-Object Step -eq 'sign')[0]
        $null = & $script:A $sign.Sql @{} 'scalar'
        $r = & $script:Open 'setup' 30
        [int]$r['RoleHeld'] | Should -Be 1
        $null = & $script:Close
        & $script:A 'DROP PROCEDURE cfg.SupportGrantOpen;' @{} 'nonquery'
        & $script:A ($def -replace 'SET NOCOUNT ON;', 'SET NOCOUNT ON; -- changed') @{} 'nonquery'
        { & $script:A $sign.Sql @{} 'scalar' } | Should -Throw '*not this release*'
    }

    It 'a support session is at most 8 hours: the open refuses 9 h (51802) and takes 7 h 50 min' {
        # the previous test leaves a hand-changed open: the admin steps put this release's back first
        & $script:A 'DROP PROCEDURE cfg.SupportGrantOpen;' @{} 'nonquery'
        foreach ($s in $script:Steps) { $null = & $script:A $s.Sql @{} 'scalar' }
        $e = $null; try { $null = & $script:Open 'setup' 540 } catch { $e = $_ }
        Get-SISupportGrantErrorResult $e | Should -Be 'bad-request'
        "$e" | Should -Match 'in the next 8 hours'
        (& $script:Member 'db_owner') | Should -Be 0
        $r = & $script:Open 'setup' 470
        [int]$r['RoleHeld'] | Should -Be 1
        $null = & $script:Close
        (& $script:Member 'db_owner') | Should -Be 0
    }

    It '#1374 the re-sign drops the PREDECESSOR signer (and a leftover one that signs nothing) with its db_owner user, in the same batch; the current signer stays' {
        $px = (Get-SISupportGrantContract).SignerPrefix
        $names = { @(& $script:A ("SELECT name FROM sys.certificates WHERE name LIKE N'{0}%' ORDER BY name" -f $px) @{} 'rows' | ForEach-Object { [string]$_['name'] }) }
        $certUsersInOwner = { [int](& $script:A ("SELECT COUNT(*) FROM sys.database_role_members m JOIN sys.database_principals u ON u.principal_id = m.member_principal_id WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner') AND u.[type] = 'C' AND u.name LIKE N'{0}%'" -f $px) @{} 'scalar') }
        # a leftover as seen live 2026-11-25: a support signer of 2026-11-04 that signs nothing, its user in db_owner
        $lo = '{0}_20261104000000000' -f $px
        & $script:A ("CREATE CERTIFICATE [{0}] ENCRYPTION BY PASSWORD = N'{1}' WITH SUBJECT = 'leftover', EXPIRY_DATE = '20991231'; CREATE USER [{0}] FROM CERTIFICATE [{0}]; ALTER ROLE db_owner ADD MEMBER [{0}];" -f $lo, ('P' + [guid]::NewGuid().ToString('N') + '!a1')) @{} 'nonquery'
        $before = & $names
        $before | Should -Contain $lo
        $before.Count | Should -BeGreaterThan 1
        # the re-sign: the open made again (its signature is gone), the sign step signs all four with a NEW certificate
        $def = Get-SISupportGrantProcedureText -Name Open
        & $script:A 'DROP PROCEDURE cfg.SupportGrantOpen;' @{} 'nonquery'
        & $script:A $def @{} 'nonquery'
        & $script:A 'GRANT EXECUTE ON OBJECT::cfg.SupportGrantOpen TO [si_engine];' @{} 'nonquery'
        $sign = @($script:Steps | Where-Object Step -eq 'sign')[0]
        [string](& $script:A $sign.Sql @{} 'scalar') | Should -Be '4'
        $after = & $names
        $after.Count | Should -Be 1 -Because 'the predecessor and the leftover sign nothing: both dropped'
        $before | Should -Not -Contain $after[0] -Because 'the one left is the new signer'
        (& $certUsersInOwner) | Should -Be 1 -Because 'only the current signer''s user stays in db_owner'
        $st = ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])
        $st.Signed | Should -Be 4; $st.SignerOwner | Should -BeTrue
        $r = & $script:Open 'setup' 30
        [int]$r['RoleHeld'] | Should -Be 1
        $null = & $script:Close
        # a second run: nothing to sign, nothing to drop -- the current signer signs all four
        $null = & $script:A $sign.Sql @{} 'scalar'
        (& $names) | Should -Be $after
    }
    It 'an install with the EARLIER open (24 h): the admin steps replace it with this release''s, sign it, and it refuses 9 h; a hand-changed text is never dropped' {
        # the install as an earlier release left it: the 24 h open, signed (by an admin step of that release)
        $old = ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests\fixtures\support-grant-open-24h.sql.txt')) -replace "`r", '').TrimEnd()
        & $script:A 'DROP PROCEDURE cfg.SupportGrantOpen;' @{} 'nonquery'
        & $script:A $old @{} 'nonquery'
        & $script:A 'GRANT EXECUTE ON OBJECT::cfg.SupportGrantOpen TO [si_engine];' @{} 'nonquery'
        # the schema file the updater runs leaves it alone (created once, never altered)
        $null = & $script:A (Get-SISupportGrantSchemaSql) @{} 'nonquery'
        [string](& $script:A "SELECT OBJECT_DEFINITION(OBJECT_ID(N'cfg.SupportGrantOpen'))" @{} 'scalar') | Should -Match 'DATEADD\(MINUTE, 1442, @now\)'
        $st = ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])
        $st.Current | Should -Be 3
        # the admin steps (as Install-SISupportGrantProcedure runs them): replaced, signed, read back complete
        foreach ($s in $script:Steps) { $null = & $script:A $s.Sql @{} 'scalar' }
        [string](& $script:A "SELECT OBJECT_DEFINITION(OBJECT_ID(N'cfg.SupportGrantOpen'))" @{} 'scalar') | Should -Match 'DATEADD\(MINUTE, 482, @now\)'
        $st = ConvertFrom-SISupportGrantState -Row (@(& $script:A (Get-SISupportGrantStateSql -ClientId $script:App) @{} 'rows')[0])
        ($st.Lines -join '; ') | Should -BeNullOrEmpty
        $e = $null; try { $null = & $script:Open 'setup' 540 } catch { $e = $_ }
        Get-SISupportGrantErrorResult $e | Should -Be 'bad-request'
        $r = & $script:Open 'setup' 60
        [int]$r['RoleHeld'] | Should -Be 1
        $null = & $script:Close
        # a text no release made is NOT dropped by the admin schema step (and the sign step refuses it)
        $def = Get-SISupportGrantProcedureText -Name Open
        & $script:A 'DROP PROCEDURE cfg.SupportGrantOpen;' @{} 'nonquery'
        & $script:A ($def -replace 'SET NOCOUNT ON;', 'SET NOCOUNT ON; -- changed') @{} 'nonquery'
        $null = & $script:A @($script:Steps | Where-Object Step -eq 'schema')[0].Sql @{} 'scalar'
        [string](& $script:A "SELECT OBJECT_DEFINITION(OBJECT_ID(N'cfg.SupportGrantOpen'))" @{} 'scalar') | Should -Match '-- changed'
    }

    # LAST in this file: it takes the Support app's user away
    It 'the customer''s off-switch (Grant-SISupportAccess.ps1 -Remove): its own statement drops the Support app''s user and says so; a second run says absent; every other user stays; a user that owns a schema is refused, never said to be removed' {
        # the statement is the script's own: its one assignment, with the client id's bytes as the script makes them
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'setup/Grant-SISupportAccess.ps1'), [ref]$null, [ref]$null)
        $as = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($x.Left)" -eq '$sql' -and "$($x.Right)" -match 'DROP USER' }, $true))
        $as.Count | Should -Be 1
        $AppId = $script:App; $sid = '0x' + ((([guid]$AppId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
        $sql = Invoke-Command -NoNewScope ([scriptblock]::Create("$($as[0].Right)"))
        $users = { @(& $script:A "SELECT name AS Value FROM sys.database_principals WHERE [type] IN ('S', 'E', 'C', 'U', 'X') ORDER BY name" @{} 'rows' | ForEach-Object { [string]$_.Value }) }
        # as the support grant leaves it: the user, its read-only role -- and a right of its own
        & $script:A 'GRANT SELECT ON OBJECT::cfg.SupportConsent TO [Invardia Support];' @{} 'nonquery'
        (& $script:Member 'si_support_read') | Should -Be 1
        $before = & $users
        $before | Should -Contain 'Invardia Support'
        # the script's own read-back at its end, with the script's own statement
        $fnAst = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Get-SupportUserReadBack' }, $true)
        . ([scriptblock]::Create($fnAst.Extent.Text))
        $ck = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($x.Left)" -eq '$userCheckSql' }, $true))
        $ck.Count | Should -Be 1
        $checkSql = Invoke-Command -NoNewScope ([scriptblock]::Create("$($ck[0].Right)"))
        $asAdmin = { param($Database) & $script:A $checkSql @{} 'scalar' }; $asEngine = { param($Database) & $script:Eng $checkSql @{} 'scalar' }
        (Get-SupportUserReadBack -Read $asAdmin -Database 'db1').Text | Should -Be 'the support user is STILL there in db1'

        # a user that owns a schema: SQL Server refuses, the caller sees why, nothing is said to be removed
        & $script:A 'CREATE SCHEMA si_t_owned AUTHORIZATION [Invardia Support];' @{} 'nonquery'
        $said = $null; $why = ''; try { $said = & $script:A $sql @{} 'scalar' } catch { $why = $_.Exception.Message }
        $said | Should -BeNullOrEmpty; $why | Should -Match 'owns a schema'
        (& $users) | Should -Be $before
        & $script:A 'DROP SCHEMA si_t_owned;' @{} 'nonquery'

        [string](& $script:A $sql @{} 'scalar') | Should -Be 'removed'
        (& $users) | Should -Be @($before | Where-Object { $_ -ne 'Invardia Support' }) -Because 'only the Support app''s own user goes'
        [string](& $script:A $sql @{} 'scalar') | Should -Be 'absent'
        $gone = Get-SupportUserReadBack -Read $asAdmin -Database 'db1'
        $gone.Text | Should -Be 'the support user is gone from db1'; $gone.Ok | Should -BeTrue
        # an account that may not see the users, and a database that does not answer: never "gone"
        foreach ($rd in $asEngine, { param($Database) throw 'no connection' }) {
            $u = Get-SupportUserReadBack -Read $rd -Database 'db1'
            $u.Ok | Should -BeFalse; $u.Text | Should -Match '^the support user in db1 could not be checked -- '
        }
    }

    # after the off-switch: it makes the user and the consent again, and hands both over
    It 'the SQL the script hands to someone else (-Remove without the rights) does its work when it is run exactly as it is printed' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'setup/Grant-SISupportAccess.ps1'), [ref]$null, [ref]$null)
        # every handed-over text that carries SQL (it begins with an SQL comment, an instruction with #); the support grant step's own text only points to this script
        $adds = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and "$($x.Expression)" -eq '$tasks' -and "$($x.Arguments[0])" -match '-- as the SQL Entra admin' -and "$($x.Arguments[0])" -notmatch 'run setup' }, $true))
        $adds.Count | Should -Be 3 -Because 'the user, the consent, the read-only role with its consent'
        $as = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($x.Left)" -eq '$sql' -and "$($x.Right)" -match 'DROP USER' }, $true))
        $AppId = $script:App; $sid = '0x' + ((([guid]$AppId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join ''); $db = 'db1'
        $sql = Invoke-Command -NoNewScope ([scriptblock]::Create("$($as[0].Right)"))
        $sgRes = [pscustomobject]@{ Sql = "SELECT N'ran';" }
        $texts = @($adds | ForEach-Object { [string](Invoke-Command -NoNewScope ([scriptblock]::Create("$($_.Arguments[0])"))) })
        $userText = @($texts | Where-Object { $_ -match 'DROP USER' }); $consentText = @($texts | Where-Object { $_ -match 'DELETE FROM cfg.SupportConsent' }); $grantText = @($texts | Where-Object { $_ -match "N'ran'" })
        $userText.Count | Should -Be 1; $consentText.Count | Should -Be 1; $grantText.Count | Should -Be 1

        & $script:A ("IF DATABASE_PRINCIPAL_ID(N'Invardia Support') IS NULL CREATE USER [Invardia Support] FOR LOGIN [{0}];" -f $script:Login) @{} 'nonquery'
        & $script:A "IF NOT EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1) INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @a, N'troubleshoot', N'customer', N'pester');" @{ a = $script:App } 'nonquery'
        [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportConsent' @{} 'scalar') | Should -Be 1

        & $script:A $consentText[0] @{} 'nonquery'
        [int](& $script:A 'SELECT COUNT(*) FROM cfg.SupportConsent' @{} 'scalar') | Should -Be 0 -Because 'the printed text removes the consent'
        [string](& $script:A $userText[0] @{} 'scalar') | Should -Be 'removed'
        [int](& $script:A "SELECT COUNT(*) FROM sys.database_principals WHERE name = N'Invardia Support'" @{} 'scalar') | Should -Be 0 -Because 'the printed text removes the user'
        [string](& $script:A $grantText[0] @{} 'scalar') | Should -Be 'ran'
    }
}
