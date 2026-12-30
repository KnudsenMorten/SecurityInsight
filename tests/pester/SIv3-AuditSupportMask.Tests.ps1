#Requires -Version 7.0
<#
    DATA-SI3-040 (3.1.112, Invardia ruling 2026-12-23) -- THE SUPPORT READ OF THE AUDIT TRAIL MASKS THE ROWS WRITTEN BEFORE THE
    ALLOW-LIST. The trail stays append-only: no old row is rewritten. Instead:
      * the install records ONCE when its schema was first applied by 3.1.112 or later: cfg.InstallState 'AuditAllowListSince';
      * the view cfg.vAuditEventSupport gives who, what and when of every row and the before / after values only of a row at or
        after that cutover -- an older row's values read "(masked: written before the allow-list)"; no cutover = all masked;
      * the Support app's role si_support_read holds a column DENY on cfg.AuditEvent (BeforeJson, AfterJson) -- it also binds a
        just-in-time db_owner session -- stated by the schema and by the support grant's admin step;
      * the install's own readers (the web app, its SuperAdmin view) read cfg.AuditEvent unchanged.
    The support read paths over the trail, listed (the static part): the signed support query (caj-si-support-query, its
    twelve sisupportread views and its pack) and the one-time support read job's named queries read no cfg.AuditEvent; the
    standing role si_support_read reads no table data; the just-in-time grant (db_owner) is where the DENY and the view apply.
    Real SQL: SI_TEST_LOCALSQL (a throwaway database with the shipped settings schema).
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Schema = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
    $script:Mask = '"(masked: written before the allow-list)"'
}

Describe 'DATA-SI3-040: every support read path over the audit trail, and what each may see (static)' -Tag 'database' {
    It 'the schema records the cutover once, masks through one view and denies the two value columns to the support role' {
        $script:Schema | Should -Match "SELECT N'AuditAllowListSince', CONVERT\(NVARCHAR\(33\), SYSUTCDATETIME\(\), 126\)"
        $script:Schema | Should -Match "WHERE NOT EXISTS \(SELECT 1 FROM cfg\.InstallState WHERE Name = N'AuditAllowListSince'\)"
        $script:Schema | Should -Match 'CREATE OR ALTER VIEW cfg\.vAuditEventSupport AS'
        $script:Schema | Should -Match ([regex]::Escape("DENY SELECT ON OBJECT::cfg.AuditEvent (BeforeJson, AfterJson) TO si_support_read;"))
        $script:Schema | Should -Not -Match '(?i)\bUPDATE\s+cfg\.AuditEvent\b' -Because 'the trail is never rewritten (append-only)'
    }
    It 'the support grant''s admin step states the same DENY on the read-only role' {
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SupportGrantSql.ps1')
        $u = @(Get-SISupportGrantAdminSteps -ClientId ([guid]::NewGuid().ToString()) | Where-Object Step -eq 'user')[0].Sql
        $u | Should -Match ([regex]::Escape('DENY SELECT ON OBJECT::cfg.AuditEvent (BeforeJson, AfterJson) TO [si_support_read];'))
    }
    It 'the signed support query, its views and pack, and the one-time support read job read no cfg.AuditEvent' {
        foreach ($rel in 'engine\support-query\si-support-query-pack.json', 'engine\support-query\SI-SupportQueryJob.ps1', 'setup\_shared\SI-SupportReadSql.ps1',
                         'setup\_shared\SI-SupportReadJob.ps1', 'engine\_shared\vendor\support-query\SupportQuery.ps1') {
            [IO.File]::ReadAllText((Join-Path $script:SIRoot $rel)) | Should -Not -Match '(?i)AuditEvent|BeforeJson|AfterJson' -Because "$rel is a support read path"
        }
    }
}

Describe 'DATA-SI3-040 real SQL: an old row is masked in the support read, a new row is not, the install''s own view is unchanged' -Skip:(-not $script:HasSql) {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettings.ps1')
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSchema.ps1')
        $script:Db = 'si_t_auditmask_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "CREATE DATABASE [$($script:Db)]"; [void]$cmd.ExecuteNonQuery() } finally { $c.Dispose() }
        $script:DbCs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($script:Db);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $cs = $script:DbCs
        $script:Store = New-SIProSettingsStore -Server 'local' -Database $script:Db -Connect { New-Object System.Data.SqlClient.SqlConnection $cs }.GetNewClosure()
        # one batch on its own connection: rows as objects, or the error thrown
        function script:Invoke-Raw([string]$Sql) {
            $cn = New-Object System.Data.SqlClient.SqlConnection $script:DbCs; $cn.Open()
            try {
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $Sql
                $rd = $cmd.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                try { while ($rd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$o) } } finally { $rd.Dispose() }
                $rows.ToArray()   # unrolled: callers collect with @()
            } finally { $cn.Dispose() }
        }
        $applied = Invoke-SIProSchemaApply -SIRoot $script:SIRoot -Invoke $script:Store.Invoke -Names settings -Log { }
        if ($applied.Action -ne 'applied') { throw ("the settings schema was not applied: {0}" -f $applied.Reason) }
        $script:Since = [datetime](@(Invoke-Raw "SELECT TRY_CONVERT(DATETIME2(3), Value, 126) AS S FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].S)
        # the Support app's role (the support grant makes it; here as its admin step would) -- then the schema again: its DENY now binds
        $null = Invoke-Raw "IF DATABASE_PRINCIPAL_ID(N'si_support_read') IS NULL CREATE ROLE si_support_read; GRANT VIEW DEFINITION TO si_support_read; SELECT 1 AS X;"
        $again = Invoke-SIProSchemaApply -SIRoot $script:SIRoot -Invoke $script:Store.Invoke -Names settings -Log { }
        if ($again.Action -ne 'applied') { throw ("the settings schema was not applied again: {0}" -f $again.Reason) }
        # a support session in a just-in-time grant: the read-only role AND db_owner; the install's own reader: the web app's roles
        $null = Invoke-Raw @"
CREATE USER sup_jit WITHOUT LOGIN; ALTER ROLE si_support_read ADD MEMBER sup_jit; ALTER ROLE db_owner ADD MEMBER sup_jit;
CREATE USER web_admin WITHOUT LOGIN; ALTER ROLE db_datareader ADD MEMBER web_admin; ALTER ROLE si_audit_writer ADD MEMBER web_admin;
SELECT 1 AS X;
"@
        # one row written a day before the cutover (an old row), one after it
        $old = $script:Since.AddDays(-1).ToString('yyyy-MM-ddTHH:mm:ss.fff')
        $null = Invoke-Raw @"
INSERT cfg.AuditEvent (TsUtc, RecordType, Action, Actor, ActorSource, Target, Outcome, BeforeJson, AfterJson)
VALUES ('$old', N'event', N'settings.save', N'anna@contoso.example', N'web', N'SMTPPassword (solution)', N'ok', N'"OLD-SECRET-1"', N'"OLD-SECRET-2"');
INSERT cfg.AuditEvent (RecordType, Action, Actor, ActorSource, Target, Outcome, BeforeJson, AfterJson)
VALUES (N'event', N'settings.save', N'ben@contoso.example', N'web', N'SI_StorageAccount (solution)', N'ok', N'"st-old"', N'"st-new"');
SELECT 1 AS X;
"@
    }
    AfterAll {
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)];"; [void]$cmd.ExecuteNonQuery() } catch { } finally { $c.Dispose() }
    }
    It 'the cutover is recorded once and a second apply never moves it' {
        $script:Since | Should -Not -BeNullOrEmpty
        @(Invoke-Raw "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].N | Should -Be 1
        [datetime](@(Invoke-Raw "SELECT TRY_CONVERT(DATETIME2(3), Value, 126) AS S FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].S) | Should -Be $script:Since
    }
    It 'the support session reads who, what and when -- never the value columns of the trail itself' {
        $r = @(Invoke-Raw "EXECUTE AS USER = N'sup_jit'; SELECT Id, TsUtc, Action, Actor, Target FROM cfg.AuditEvent ORDER BY Id; REVERT;")
        $r.Count | Should -Be 2
        $r[0].Actor | Should -Be 'anna@contoso.example'
        { Invoke-Raw "EXECUTE AS USER = N'sup_jit'; SELECT BeforeJson FROM cfg.AuditEvent; REVERT;" } | Should -Throw '*denied*'
        { Invoke-Raw "EXECUTE AS USER = N'sup_jit'; SELECT AfterJson FROM cfg.AuditEvent; REVERT;" } | Should -Throw '*denied*'
    }
    It 'the masked view: the OLD row''s values are masked, the NEW row''s are not -- who, what and when unchanged' {
        $r = @(Invoke-Raw "EXECUTE AS USER = N'sup_jit'; SELECT Id, TsUtc, Action, Actor, Target, BeforeJson, AfterJson FROM cfg.vAuditEventSupport ORDER BY Id; REVERT;")
        $r.Count | Should -Be 2
        $r[0].Actor | Should -Be 'anna@contoso.example'; $r[0].Action | Should -Be 'settings.save'; $r[0].Target | Should -Be 'SMTPPassword (solution)'
        $r[0].BeforeJson | Should -Be $script:Mask
        $r[0].AfterJson | Should -Be $script:Mask
        ($r | Out-String) | Should -Not -Match 'OLD-SECRET'
        $r[1].BeforeJson | Should -Be '"st-old"'
        $r[1].AfterJson | Should -Be '"st-new"'
    }
    It 'no cutover recorded = every row masked' {
        $keep = @(Invoke-Raw "SELECT Value FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].Value
        try {
            $null = Invoke-Raw "DELETE FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'; SELECT 1 AS X;"
            $r = @(Invoke-Raw "EXECUTE AS USER = N'sup_jit'; SELECT BeforeJson, AfterJson FROM cfg.vAuditEventSupport; REVERT;")
            @($r | Where-Object { $_.BeforeJson -ne $script:Mask -or $_.AfterJson -ne $script:Mask }).Count | Should -Be 0
        } finally {
            $null = Invoke-Raw "INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'AuditAllowListSince', N'$keep', N'3.1.112', N'test'); SELECT 1 AS X;"
        }
    }
    It 'security review 3.1.112 finding 3: no engine and no updater moves the cutover; a cutover put back must be NOW; a DELETE (the safe direction) stays allowed' {
        $keep = @(Invoke-Raw "SELECT Value FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].Value
        $null = Invoke-Raw @"
IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL CREATE ROLE si_engine;
CREATE USER eng_m WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER eng_m; ALTER ROLE db_datawriter ADD MEMBER eng_m; ALTER ROLE db_datareader ADD MEMBER eng_m;
CREATE USER upd_m WITHOUT LOGIN; ALTER ROLE db_datawriter ADD MEMBER upd_m; ALTER ROLE db_datareader ADD MEMBER upd_m; ALTER ROLE db_ddladmin ADD MEMBER upd_m;
SELECT 1 AS X;
"@
        try {
            foreach ($u in 'eng_m', 'upd_m') {
                { Invoke-Raw "EXECUTE AS USER = N'$u'; UPDATE cfg.InstallState SET Value = N'2000-01-01T00:00:00' WHERE Name = N'AuditAllowListSince'; REVERT;" } | Should -Throw '*never moved*' -Because "$u must not unmask the older rows"
            }
            @(Invoke-Raw "SELECT Value FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].Value | Should -Be $keep
            # the safe direction: removed -> every row masked; put back in the past -> refused; put back as now -> allowed
            $null = Invoke-Raw "EXECUTE AS USER = N'upd_m'; DELETE FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'; REVERT; SELECT 1 AS X;"
            { Invoke-Raw "EXECUTE AS USER = N'upd_m'; INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'AuditAllowListSince', N'2000-01-01T00:00:00', N'3.1.112', N'x'); REVERT;" } | Should -Throw '*only ever recorded as now*'
            $null = Invoke-Raw "EXECUTE AS USER = N'upd_m'; INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) SELECT N'AuditAllowListSince', CONVERT(NVARCHAR(33), SYSUTCDATETIME(), 126), N'3.1.112', N'x'; REVERT; SELECT 1 AS X;"
            @(Invoke-Raw "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'")[0].N | Should -Be 1
        } finally {
            $null = Invoke-Raw "DELETE FROM cfg.InstallState WHERE Name = N'AuditAllowListSince'; INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'AuditAllowListSince', N'$keep', N'3.1.112', N'test'); SELECT 1 AS X;"
        }
        $sql = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        $sql | Should -Match 'CREATE OR ALTER TRIGGER cfg\.TR_InstallState_AuditAllowList ON cfg\.InstallState AFTER INSERT, UPDATE'
    }
    It 'security review 3.1.112 N1 (DATA-SI3-030): the engine cannot write the licence summary that decides Pro; the updater still can' {
        $null = Invoke-Raw @"
IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL CREATE ROLE si_engine;
IF DATABASE_PRINCIPAL_ID(N'eng_n1') IS NULL BEGIN CREATE USER eng_n1 WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER eng_n1; ALTER ROLE db_datawriter ADD MEMBER eng_n1; ALTER ROLE db_datareader ADD MEMBER eng_n1; END;
IF DATABASE_PRINCIPAL_ID(N'upd_n1') IS NULL BEGIN CREATE USER upd_n1 WITHOUT LOGIN; ALTER ROLE db_datawriter ADD MEMBER upd_n1; ALTER ROLE db_datareader ADD MEMBER upd_n1; END;
DELETE FROM cfg.InstallState WHERE Name IN (N'Licence', N'LicenceRequest');
SELECT 1 AS X;
"@
        $forged = '{"status":"Valid","sku":"pro","tenantOk":true}'
        try {
            foreach ($n in 'Licence', 'LicenceRequest') {
                { Invoke-Raw "EXECUTE AS USER = N'eng_n1'; INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', N'$forged', NULL, N'engine'); REVERT;" } | Should -Throw '*updater only*' -Because "the engine must not write $n"
                @(Invoke-Raw "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'$n'")[0].N | Should -Be 0
                # the updater (not in si_engine) keeps writing it, as SI-UpdaterLicence.ps1 does
                $null = Invoke-Raw "EXECUTE AS USER = N'upd_n1'; INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', N'{""status"":""Missing""}', NULL, N'updater'); REVERT; SELECT 1 AS X;"
                { Invoke-Raw "EXECUTE AS USER = N'eng_n1'; UPDATE cfg.InstallState SET Value = N'$forged' WHERE Name = N'$n'; REVERT;" } | Should -Throw '*updater only*'
                { Invoke-Raw "EXECUTE AS USER = N'eng_n1'; DELETE FROM cfg.InstallState WHERE Name = N'$n'; REVERT;" } | Should -Throw '*updater only*'
                @(Invoke-Raw "SELECT Value FROM cfg.InstallState WHERE Name = N'$n'")[0].Value | Should -Be '{"status":"Missing"}'
            }
        } finally { $null = Invoke-Raw "DELETE FROM cfg.InstallState WHERE Name IN (N'Licence', N'LicenceRequest'); SELECT 1 AS X;" }
    }
    It 'the install''s own reader (the web app''s roles, its SuperAdmin view) reads every value of the trail, unchanged' {
        $r = @(Invoke-Raw "EXECUTE AS USER = N'web_admin'; SELECT BeforeJson, AfterJson FROM cfg.AuditEvent ORDER BY Id; REVERT;")
        $r[0].BeforeJson | Should -Be '"OLD-SECRET-1"'
        $r[0].AfterJson | Should -Be '"OLD-SECRET-2"'
        $r[1].AfterJson | Should -Be '"st-new"'
    }
    It 'the trail stays append-only: nothing was rewritten' {
        { Invoke-Raw "EXECUTE AS USER = N'web_admin'; UPDATE cfg.AuditEvent SET BeforeJson = N'x'; REVERT;" } | Should -Throw '*denied*'
        @(Invoke-Raw "SELECT BeforeJson FROM cfg.AuditEvent WHERE Actor = N'anna@contoso.example'")[0].BeforeJson | Should -Be '"OLD-SECRET-1"'
    }
}
