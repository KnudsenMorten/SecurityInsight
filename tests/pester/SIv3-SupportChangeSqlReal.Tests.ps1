#Requires -Version 7.2
<#
    SUPPORT-CHANGE-SIGNED-1 ON REAL SQL (the runner's SQL Server). Owner decision a916bd92 (2026-12-16): the signed
    support-session open claims its request id + nonce ONCE in the add-person journal cfg.SupportChangeJournal -- the one replay
    store -- through ONE procedure, cfg.SupportChangeClaim, in the open's own transaction. Run, never only read as text:
      1. THE WHOLE PRO SCHEMA deployed into a fresh database:
         * the heartbeat's ONE state batch (Get-SIHeartbeatFieldsCfgSql) runs; SupportQueryIdsMissing (si-upd-0820) only when a
           Support app has been recorded for more than a day and the install's ids are not;
         * the claim procedure is made by the schema step, after its table; as a user in si_engine with exactly the shipped
           rights (EXECUTE on the procedure, the DENY on every journal write) it inserts ONE row (support-session, opened,
           the target from its hours) -- and every guard has its counter-proof: the same INSERT straight into the journal is
           refused for the engine (and works for dbo); a user NOT in si_engine with EXECUTE is refused 51960 (the engine
           passes); a nonce / request id seen before breaks the journal's keys (a fresh one passes); a malformed nonce
           51962, an upper-case request id 51961, 9 hours 51963 (the well-formed claim passes);
         * the claim and the open are ONE transaction: the open refused (the procedures are not signed in this database)
           leaves no claim.
      2. A SIGNED GRANT ENVIRONMENT (the admin steps of SIv3-SupportGrantSqlReal: the signed procedures, the Support app's user,
         the consent 'setup'), the journal + claim + install record from the shipped schema file, the engine user with the
         shipped rights -- THE JOB (Invoke-SISupportGrantJob) with Invardia-signed queue messages (test keys pinned in place
         of the helper's): a good signed open is GRANTED and claimed once; the same request again = refused-replay, nothing
         more granted or written; an unsigned open, a wrong key, an expired request, another install = refused, no claim,
         no grant; an unsigned CLOSE still runs (it only removes access).
    NO EMOJI IN THIS FILE.
#>

BeforeDiscovery {
    . (Join-Path $PSScriptRoot '_SITestSql.ps1')
    if (-not $env:SI_TEST_LOCALSQL) { $null = Initialize-SITestSqlEnv }
    $script:HasSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type])
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $PSScriptRoot '_SITestSql.ps1')
    if (-not $env:SI_TEST_LOCALSQL) { $null = Initialize-SITestSqlEnv }
    . (Join-Path $script:Root 'engine/_shared/SI-HeartbeatJob.ps1')
    . (Join-Path $script:Root 'engine/_shared/vendor/support-query/SupportQuery.ps1')
    . (Join-Path $script:Root 'engine/support-grant/SI-SupportGrant.ps1')
    . (Join-Path $script:Root 'engine/pro-settings/SI-SupportGrantSql.ps1')
    . (Join-Path $script:Root 'engine/pro-settings/SI-EngineGrants.ps1')
    # the shipped rights of the engine on the objects this file tests, as statements (from the engine's ONE grant list)
    $script:EngineRightsSql = {
        param([string[]]$Objects)
        $s = foreach ($r in @(Get-SIEngineGrantList | ForEach-Object { $_ } | Where-Object { $_.Target -in $Objects })) {
            $verb = if ($r.Kind -eq 'deny') { 'DENY' } else { 'GRANT' }
            "IF OBJECT_ID(N'$($r.Target)') IS NOT NULL $verb $($r.Permission) ON OBJECT::$($r.Target) TO si_engine;"
        }
        ($s -join "`n")
    }
    # the shipped schema file's own statements for the journal, the claim and the install record (never a copy)
    $script:SchemaPart = {
        param([string]$Name)
        $t = [IO.File]::ReadAllText((Join-Path $script:Root 'sql/si-pro-settings.sql'))
        switch ($Name) {
            'Journal' { [regex]::Match($t, "(?s)IF OBJECT_ID\(N'cfg\.SupportChangeJournal'\) IS NULL\r?\nCREATE TABLE cfg\.SupportChangeJournal \(.*?\r?\n\);").Value }
            'Install' { [regex]::Match($t, "(?s)IF OBJECT_ID\(N'cfg\.SupportQueryInstall'\) IS NULL\r?\nCREATE TABLE cfg\.SupportQueryInstall \(.*?\r?\n\);").Value }
            'Claim'   { [regex]::Match($t, "(?s)EXEC \(N'CREATE OR ALTER PROCEDURE cfg\.SupportChangeClaim .*?\r?\nEND'\);").Value }
        }
    }
    # test keys pinned in place of the helper's (the helper's own signature check runs)
    $script:Kid = @{ Change = 'https://kv-test01.vault.azure.net/keys/invardia-support-change/0123456789abcdef0123456789abcdef'
                     Query = 'https://kv-test01.vault.azure.net/keys/invardia-support-query/00112233445566778899aabbccddeeff'
                     Update = 'https://kv-test01.vault.azure.net/keys/invardia-updates/ffeeddccbbaa99887766554433221100' }
    $script:Key = @{}; foreach ($n in 'Change', 'Query', 'Update', 'Other') { $script:Key[$n] = [System.Security.Cryptography.RSA]::Create(3072) }
    function Get-SupportQueryPinnedKey {
        [ordered]@{ SupportRequestKeyId = $script:Kid.Query; SupportRequestKeyPem = $script:Key.Query.ExportSubjectPublicKeyInfoPem()
                    SupportChangeKeyIds = @($script:Kid.Change); SupportChangeKeyPems = @($script:Key.Change.ExportSubjectPublicKeyInfoPem())
                    UpdateKeyIds = @($script:Kid.Update); UpdateKeyPems = @($script:Key.Update.ExportSubjectPublicKeyInfoPem()); KeyFileProblem = $null }
    }
    if (-not $env:SI_TEST_LOCALSQL) { return }
    . (Join-Path $script:Root 'engine/pro-settings/SI-ProSchema.ps1')
    $script:Base = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
    function script:Invoke-On([string]$Db, [string]$Sql, [hashtable]$Params, [switch]$Rows) {
        $c = [System.Data.SqlClient.SqlConnection]::new("$($script:Base);Database=$Db"); $c.Open()
        try {
            $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 600
            if ($Params) { foreach ($k in @($Params.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [DBNull]::Value } else { $Params[$k] })) } }
            if (-not $Rows) { [void]$cmd.ExecuteNonQuery(); return }
            $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
            try { do { while ($rd.Read()) { $h = @{}; for ($k = 0; $k -lt $rd.FieldCount; $k++) { $h[$rd.GetName($k)] = $(if ($rd.IsDBNull($k)) { $null } else { $rd.GetValue($k) }) }; $out.Add($h) } } while ($rd.NextResult()) } finally { $rd.Close() }
            $out.ToArray()
        } finally { $c.Dispose() }
    }
    # as a database user (EXECUTE AS), on one connection; a failure still reverts
    function script:Invoke-As([string]$Db, [string]$User, [string]$Sql, [hashtable]$Params, [switch]$Rows) {
        $sql2 = "EXECUTE AS USER = N'$User';`nBEGIN TRY`n$Sql`nEND TRY`nBEGIN CATCH`nIF @@TRANCOUNT > 0 ROLLBACK;`nREVERT;`nTHROW;`nEND CATCH`nREVERT;"
        Invoke-On $Db $sql2 $Params -Rows:$Rows
    }
    function script:Get-Count([string]$Db, [string]$Sql) { [int]@(Invoke-On $Db $Sql -Rows)[0]['N'] }

    $script:DbName = 'siscs_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    Invoke-On 'master' ("CREATE DATABASE [{0}];" -f $script:DbName)
    foreach ($f in Get-SIProSchemaFileList) {
        $text = [IO.File]::ReadAllText((Join-Path $script:Root $f.File))
        foreach ($b in @(Split-SIProSchemaBatches -Sql $text -Split $f.Split)) { Invoke-On $script:DbName $b }
    }
    # the engine's role with exactly the shipped rights on the journal and the claim; another user with EXECUTE only
    Invoke-On $script:DbName ("IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL CREATE ROLE si_engine;
        CREATE USER si_t_engine WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER si_t_engine;
        CREATE USER si_t_other WITHOUT LOGIN; GRANT EXECUTE ON OBJECT::cfg.SupportChangeClaim TO si_t_other;`n" + (& $script:EngineRightsSql @('cfg.SupportChangeClaim', 'cfg.SupportChangeJournal')))
    $script:State = { @(Invoke-On $script:DbName (Get-SIHeartbeatFieldsCfgSql) -Rows | ForEach-Object { $_ } | Where-Object { $_ -and $_['K'] -eq 'state' } | ForEach-Object { [string]$_['Name'] }) }
    $script:ClaimSql = 'EXEC cfg.SupportChangeClaim @RequestId = @RequestId, @Nonce = @Nonce, @KeyId = @KeyId, @Hours = @Hours, @Ticket = @Ticket, @RequestedBy = @RequestedBy, @Reason = @Reason, @IssuedUtc = @IssuedUtc, @ExpiresUtc = @ExpiresUtc, @ReceivedUtc = @ReceivedUtc;'
    $script:ClaimParams = {
        param([hashtable]$Over = @{})
        $p = @{ RequestId = [guid]::NewGuid().ToString(); Nonce = [guid]::NewGuid().ToString('N'); KeyId = 'https://kv-test01.vault.azure.net/keys/invardia-support-change/0123456789abcdef0123456789abcdef'
                Hours = 4; Ticket = 'SUP-2026-00812'; RequestedBy = 'staff@invardia.com'; Reason = 'SUP-2026-00812: check'
                IssuedUtc = [datetime]'2026-12-14T07:59:00'; ExpiresUtc = [datetime]'2026-12-14T08:14:00'; ReceivedUtc = [datetime]'2026-12-14T08:00:00' }
        foreach ($k in $Over.Keys) { $p[$k] = $Over[$k] }
        $p
    }
    $script:OpenParams = {
        param([string]$Nonce, [string]$RequestId = [guid]::NewGuid().ToString())
        @{ Nonce = $Nonce; RequestId = $RequestId; Ticket = 'SUP-2026-00812'; RequestedBy = 'staff@invardia.com'; KeyId = 'https://kv-test01.vault.azure.net/keys/invardia-support-change/0123456789abcdef0123456789abcdef'
           IssuedUtc = '2026-12-14T07:59:00Z'; ExpiresUtc = '2026-12-14T08:14:00Z'; ReceivedUtc = '2026-12-14T08:00:00Z'; Hours = 4; ClaimReason = 'SUP-2026-00812: check'
           Level = 'troubleshoot'; MaxUntilUtc = '2030-01-01T00:00:00Z'; Reason = 'SUP-2026-00812: check'; StartedBy = 'Invardia Support: staff@invardia.com' }
    }
}

AfterAll {
    if ($env:SI_TEST_LOCALSQL -and $script:DbName) { try { Invoke-On 'master' ("ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}];" -f $script:DbName) } catch { } }
}

Describe 'the shipped statements are found in the schema file (the real-SQL tests run THEM)' -Tag 'database' {
    It 'the journal, the install record and the claim procedure are cut out of sql/si-pro-settings.sql whole' {
        (& $script:SchemaPart 'Journal') | Should -Match 'CONSTRAINT UQ_SupportChangeJournal_Nonce UNIQUE'
        (& $script:SchemaPart 'Install') | Should -Match 'CONSTRAINT PK_SupportQueryInstall PRIMARY KEY'
        (& $script:SchemaPart 'Claim') | Should -Match "(?s)INSERT cfg\.SupportChangeJournal .*N''opened''\);\r?\nEND'\);$"
    }
}

Describe 'on real SQL: the heartbeat state batch, the claim and its guards' {
    It 'the heartbeat''s state batch RUNS on the real Pro schema; SupportQueryIdsMissing only for a Support app recorded over a day ago without the install''s ids' -Skip:(-not $script:HasSql) {
        { & $script:State } | Should -Not -Throw
        & $script:State | Should -Not -Contain 'SupportQueryIdsMissing' -Because 'no Support app recorded'
        Invoke-On $script:DbName "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportApp', N'99999999-8888-4777-8666-555555555555', N'test'); UPDATE cfg.InstallState SET UpdatedAt = DATEADD(DAY, -2, SYSUTCDATETIME()) WHERE Name = N'SupportApp';"
        & $script:State | Should -Contain 'SupportQueryIdsMissing'
        Invoke-On $script:DbName "INSERT cfg.SupportQueryInstall (Id, InstallId, EnvironmentId, UpdatedBy) VALUES (1, N'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', N'11111111-2222-4333-8444-555555555555', N'caj-si-updater');"
        & $script:State | Should -Not -Contain 'SupportQueryIdsMissing'
        Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET InstallId = N'not-a-guid' WHERE Id = 1;"
        & $script:State | Should -Contain 'SupportQueryIdsMissing'
    }
    It 'the schema step made the claim procedure (dbo-owned, not signed) and no separate nonce table' -Skip:(-not $script:HasSql) {
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM sys.objects AS o JOIN sys.schemas AS s ON s.schema_id = o.schema_id WHERE o.object_id = OBJECT_ID(N'cfg.SupportChangeClaim') AND o.type = 'P' AND COALESCE(o.principal_id, s.principal_id) = USER_ID(N'dbo');" | Should -Be 1
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM sys.crypt_properties WHERE major_id = OBJECT_ID(N'cfg.SupportChangeClaim');" | Should -Be 0
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM sys.objects WHERE name = N'SupportChangeNonce';" | Should -Be 0
    }
    It 'as the engine: the claim inserts ONE row (support-session, opened, the target from its hours); counter-proof: the engine''s own INSERT into the journal is refused, dbo''s is not' -Skip:(-not $script:HasSql) {
        $p = & $script:ClaimParams
        Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql $p
        $row = @(Invoke-On $script:DbName 'SELECT Action, Outcome, TargetJson, Ticket, RequestedBy, Nonce, KeyId, DoneUtc FROM cfg.SupportChangeJournal WHERE RequestId = @r;' @{ r = $p.RequestId } -Rows)
        $row.Count | Should -Be 1
        $row[0]['Action'] | Should -BeExactly 'support-session'; $row[0]['Outcome'] | Should -BeExactly 'opened'
        $row[0]['TargetJson'] | Should -BeExactly '{"op":"open","hours":4}'
        $row[0]['Nonce'] | Should -BeExactly $p.Nonce; $row[0]['RequestedBy'] | Should -BeExactly 'staff@invardia.com'
        # the guard: the DENY on every journal write holds for the engine outside the procedure ...
        $ins = "INSERT cfg.SupportChangeJournal (RequestId, Nonce, KeyId, Action, TargetJson, Ticket, RequestedBy, Reason, IssuedUtc, ExpiresUtc, ReceivedUtc) VALUES (@r, @n, N'k', N'access-add', N'{}', N'SUP-1', N'x@y.z', N'r', SYSUTCDATETIME(), SYSUTCDATETIME(), SYSUTCDATETIME());"
        $e = $null; try { Invoke-As $script:DbName 'si_t_engine' $ins @{ r = [guid]::NewGuid().ToString(); n = [guid]::NewGuid().ToString('N') } } catch { $e = $_ }
        "$($e.Exception.Message)" | Should -Match '(?i)permission was denied'
        { Invoke-As $script:DbName 'si_t_engine' "UPDATE cfg.SupportChangeJournal SET Outcome = N'x' WHERE RequestId = @r;" @{ r = $p.RequestId } } | Should -Throw '*permission was denied*'
        { Invoke-As $script:DbName 'si_t_engine' "DELETE FROM cfg.SupportChangeJournal WHERE RequestId = @r;" @{ r = $p.RequestId } } | Should -Throw '*permission was denied*'
        # ... and the counter-proof: the same INSERT as dbo works (the refusal is the right, not the statement)
        { Invoke-On $script:DbName $ins @{ r = [guid]::NewGuid().ToString(); n = [guid]::NewGuid().ToString('N') } } | Should -Not -Throw
    }
    It 'the role guard: a user NOT in si_engine with EXECUTE is refused 51960, nothing written; counter-proof: the engine passes' -Skip:(-not $script:HasSql) {
        $before = Get-Count $script:DbName 'SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal;'
        { Invoke-As $script:DbName 'si_t_other' $script:ClaimSql (& $script:ClaimParams) } | Should -Throw '*only the support grant job may claim*'
        Get-Count $script:DbName 'SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal;' | Should -Be $before
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams) } | Should -Not -Throw
        Get-Count $script:DbName 'SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal;' | Should -Be ($before + 1)
    }
    It 'replay: a nonce seen before, or a request id seen before (also one the add-person path claimed), breaks the journal''s keys -- the job reads it as replay; counter-proof: fresh ones pass' -Skip:(-not $script:HasSql) {
        $p = & $script:ClaimParams
        Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql $p
        $e1 = $null; try { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Nonce = $p.Nonce }) } catch { $e1 = $_ }
        Test-SISupportChangeReplayError $e1 | Should -BeTrue
        $e2 = $null; try { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ RequestId = $p.RequestId }) } catch { $e2 = $_ }
        Test-SISupportChangeReplayError $e2 | Should -BeTrue
        # an add-person request's claim (the updater's own INSERT) shares the keys: its nonce cannot open a session
        $ap = [guid]::NewGuid().ToString('N')
        Invoke-On $script:DbName "INSERT cfg.SupportChangeJournal (RequestId, Nonce, KeyId, Action, TargetJson, Ticket, RequestedBy, Reason, IssuedUtc, ExpiresUtc, ReceivedUtc) VALUES (@r, @n, N'k', N'access-add', N'{}', N'SUP-1', N'x@y.z', N'r', SYSUTCDATETIME(), SYSUTCDATETIME(), SYSUTCDATETIME());" @{ r = [guid]::NewGuid().ToString(); n = $ap }
        $e3 = $null; try { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Nonce = $ap }) } catch { $e3 = $_ }
        Test-SISupportChangeReplayError $e3 | Should -BeTrue
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams) } | Should -Not -Throw
    }
    It 'the shape guards: a malformed nonce 51962, an upper-case request id 51961, 9 hours 51963 -- nothing written; counter-proof: the well-formed claim passes' -Skip:(-not $script:HasSql) {
        $before = Get-Count $script:DbName 'SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal;'
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Nonce = 'ABCDEF0123456789ABCDEF0123456789' }) } | Should -Throw '*names no nonce*'
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Nonce = 'abc' }) } | Should -Throw '*names no nonce*'
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ RequestId = [guid]::NewGuid().ToString().ToUpperInvariant() }) } | Should -Throw '*names no request id*'
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Hours = 9 }) } | Should -Throw '*not complete*'
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Ticket = '' }) } | Should -Throw '*not complete*'
        Get-Count $script:DbName 'SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal;' | Should -Be $before
        { Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Hours = 8 }) } | Should -Not -Throw
    }
    It 'the claim and the open are ONE transaction: the open refused (not signed in this database) leaves no claim; a claimed nonce is the replay the job reads' -Skip:(-not $script:HasSql) {
        $sql = Get-SISupportChangeOpenSql
        $n1 = [guid]::NewGuid().ToString('N')
        $e = $null; try { Invoke-On $script:DbName $sql (& $script:OpenParams $n1) } catch { $e = $_ }
        "$($e.Exception.Message)" | Should -Match 'not signed'
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal WHERE Nonce = '$n1';" | Should -Be 0
        $n2 = [guid]::NewGuid().ToString('N')
        Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql (& $script:ClaimParams @{ Nonce = $n2 })
        $r = $null; try { Invoke-On $script:DbName $sql (& $script:OpenParams $n2) } catch { $r = $_ }
        Test-SISupportChangeReplayError $r | Should -BeTrue
    }
}

Describe 'on real SQL: the updater''s rows of cfg.InstallState -- ImageBases written by the updater only, SupportClaimSeen only ever added by the engine' -Skip:(-not $script:HasSql) {
    BeforeAll {
        # the engine with its SHIPPED rights on the table; the updater's user in si_updater with the rights its own writes use
        Invoke-On $script:DbName ("IF DATABASE_PRINCIPAL_ID(N'si_updater') IS NULL CREATE ROLE si_updater;
            CREATE USER si_t_updater WITHOUT LOGIN; ALTER ROLE si_updater ADD MEMBER si_t_updater;
            GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::cfg.InstallState TO si_updater;`n" + (& $script:EngineRightsSql @('cfg.InstallState')))
        $script:Ib = '{"readUtc":"2026-12-17T20:00:00Z","measured":1,"bases":{"sha256:' + ('1' * 64) + '":{"r":"mcr.microsoft.com/dotnet/sdk","d":"sha256:' + ('2' * 64) + '"}},"none":{}}'
        $script:Fake = '{"readUtc":"2026-12-17T20:00:00Z","measured":1,"bases":{"sha256:' + ('1' * 64) + '":{"r":"mcr.microsoft.com/dotnet/sdk","d":"sha256:' + ('9' * 64) + '"}},"none":{}}'
        $script:Put = "IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = @Name) UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = @Name; ELSE INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (@Name, @Value, NULL, @By);"
    }
    It 'M1: the engine cannot write ImageBases -- not even naming the updater as the writer; the updater can; the heartbeat reads the updater''s row' {
        { Invoke-As $script:DbName 'si_t_engine' $script:Put @{ Name = 'ImageBases'; Value = $script:Fake; By = 'caj-si-updater' } } | Should -Throw '*written by the updater only*'
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'ImageBases';" | Should -Be 0
        Invoke-As $script:DbName 'si_t_updater' $script:Put @{ Name = 'ImageBases'; Value = $script:Ib; By = 'caj-si-updater' }
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'ImageBases' AND UpdatedBy = N'caj-si-updater';" | Should -Be 1
        { Invoke-As $script:DbName 'si_t_engine' $script:Put @{ Name = 'ImageBases'; Value = $script:Fake; By = 'caj-si-updater' } } | Should -Throw '*written by the updater only*'
        { Invoke-As $script:DbName 'si_t_engine' "DELETE FROM cfg.InstallState WHERE Name = N'ImageBases';" @{} } | Should -Throw '*DELETE permission was denied*' -Because 'the engine holds no DELETE on the table at all (the trigger would refuse it too)'
        { Invoke-As $script:DbName 'si_t_engine' "UPDATE cfg.InstallState SET Name = N'ImageBasesX' WHERE Name = N'ImageBases';" @{} } | Should -Throw '*written by the updater only*'
        [string]@(Invoke-On $script:DbName "SELECT Value FROM cfg.InstallState WHERE Name = N'ImageBases';" -Rows)[0]['Value'] | Should -BeExactly $script:Ib
        # the heartbeat's read takes it (its own state batch on the real schema)
        (& $script:State) | Should -Contain 'ImageBases'
        # counter-proof: another row of the table stays the engine's to write
        Invoke-As $script:DbName 'si_t_engine' $script:Put @{ Name = 'WebAppWake'; Value = '{}'; By = 'caj-si-heartbeat' }
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'WebAppWake';" | Should -Be 1
    }
    It 'L1: SupportClaimSeen -- the engine adds it, and can neither change nor remove it' {
        Invoke-As $script:DbName 'si_t_engine' "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportClaimSeen', N'2026-12-17T20:00:00', N'caj-si-support-grant');" @{}
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'SupportClaimSeen';" | Should -Be 1
        { Invoke-As $script:DbName 'si_t_engine' "DELETE FROM cfg.InstallState WHERE Name = N'SupportClaimSeen';" @{} } | Should -Throw '*DELETE permission was denied*' -Because 'the engine holds no DELETE on the table at all'
        { Invoke-As $script:DbName 'si_t_engine' "UPDATE cfg.InstallState SET Value = N'x' WHERE Name = N'SupportClaimSeen';" @{} } | Should -Throw '*only ever added*'
        { Invoke-As $script:DbName 'si_t_engine' "UPDATE cfg.InstallState SET Name = N'Other' WHERE Name = N'SupportClaimSeen';" @{} } | Should -Throw '*only ever added*'
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'SupportClaimSeen';" | Should -Be 1
        # dbo (setup, Invardia support in its consented session) can still remove it
        Invoke-On $script:DbName "DELETE FROM cfg.InstallState WHERE Name = N'SupportClaimSeen';"
    }
    It '#1755: the engine cannot write InstallNames (the updater''s finders and the web app''s commands trust it); the updater''s own write (Save-SIInstallNamesRecord) works' {
        . (Join-Path $script:Root 'engine/_shared/SI-InstallNames.ps1')
        $evil = '{"taggingIdentity":"id-attacker","recordedUtc":"2026-12-21T00:00:00Z"}'
        { Invoke-As $script:DbName 'si_t_engine' $script:Put @{ Name = 'InstallNames'; Value = $evil; By = 'caj-si-updater' } } | Should -Throw '*written by the updater only*'
        Get-Count $script:DbName "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames';" | Should -Be 0
        # the updater's own write, through the product's function, as the updater's user
        $store = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) $h = @{}; foreach ($k in @($p.Keys)) { $h[$k] = $p[$k] }; if ($mode -eq 'reader') { , @(Invoke-As $script:DbName 'si_t_updater' $sql $h -Rows) } else { Invoke-As $script:DbName 'si_t_updater' $sql $h } } }
        $good = (New-SIInstallNamesRecord -Names @{ taggingIdentity = 'uami-securityinsight-tagging' }).Value
        Save-SIInstallNamesRecord -Store $store -Value $good | Should -BeTrue
        (Read-SIInstallNamesRecord -Store $store).taggingIdentity | Should -BeExactly 'uami-securityinsight-tagging'
        # the engine can neither change nor rename nor remove it
        { Invoke-As $script:DbName 'si_t_engine' $script:Put @{ Name = 'InstallNames'; Value = $evil; By = 'caj-si-updater' } } | Should -Throw '*written by the updater only*'
        { Invoke-As $script:DbName 'si_t_engine' "UPDATE cfg.InstallState SET Name = N'InstallNamesX' WHERE Name = N'InstallNames';" @{} } | Should -Throw '*written by the updater only*'
        [string]@(Invoke-On $script:DbName "SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';" -Rows)[0]['Value'] | Should -BeExactly $good
    }
}
Describe 'on real SQL, signed procedures: the support grant job opens only on Invardia''s signature, claimed once' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:SetupError = $null
        try {
            $script:EnvId = '11111111-2222-4333-8444-555555555555'; $script:InstId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
            $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
            $script:Db2 = 'si_test_scs_' + $tag; $script:Login = 'si_t_scs_' + $tag; $script:App = [guid]::NewGuid().ToString()
            Invoke-On 'master' "CREATE DATABASE [$($script:Db2)]"
            Invoke-On 'master' "ALTER DATABASE [$($script:Db2)] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE"
            Invoke-On 'master' ("CREATE LOGIN [{0}] WITH PASSWORD = N'{1}', SID = {2}, CHECK_POLICY = OFF" -f $script:Login, ('P' + [guid]::NewGuid().ToString('N') + '!a1'), (ConvertTo-SISupportGrantSid -ClientId $script:App))
            Invoke-On $script:Db2 ("CREATE ROLE si_engine; CREATE ROLE si_web; CREATE ROLE si_updater;
                CREATE USER si_t_engine WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER si_t_engine;
                CREATE USER [Invardia Support] FOR LOGIN [{0}];" -f $script:Login)
            foreach ($s in @(Get-SISupportGrantAdminSteps -ClientId $script:App -UserName 'Invardia Support' -Level setup -Source customer -By 'pester')) { Invoke-On $script:Db2 $s.Sql }
            foreach ($part in 'Journal', 'Install', 'Claim') { Invoke-On $script:Db2 (& $script:SchemaPart $part) }
            Invoke-On $script:Db2 (& $script:EngineRightsSql @('cfg.SupportChangeClaim', 'cfg.SupportChangeJournal', 'cfg.SupportQueryInstall'))
            Invoke-On $script:Db2 "INSERT cfg.SupportQueryInstall (Id, InstallId, EnvironmentId, SupportLevel, UpdatedBy) VALUES (1, @i, @e, N'setup', N'caj-si-updater');" @{ i = $script:InstId; e = $script:EnvId }
            # the job's database seam, signed in as the engine user (EXECUTE AS), modes as the record seam has them
            $script:Eng = {
                param($Sql, $Params, $Mode)
                $p = @{}; if ($Params) { foreach ($k in $Params.Keys) { $p[$k] = [string]$Params[$k] } }
                switch ($Mode) {
                    'scalar' { $r = @(Invoke-As $script:Db2 'si_t_engine' $Sql $p -Rows); if ($r.Count) { @($r[-1].Values)[0] } else { $null } }
                    'nonquery' { Invoke-As $script:Db2 'si_t_engine' $Sql $p }
                    default { , @(Invoke-As $script:Db2 'si_t_engine' $Sql $p -Rows) }
                }
            }
            $script:Member = { param([string]$Role) Get-Count $script:Db2 ("SELECT COUNT(*) AS N FROM sys.database_role_members m WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(N'Invardia Support') AND m.role_principal_id = DATABASE_PRINCIPAL_ID(N'{0}');" -f $Role) }
            $script:Claims = { Get-Count $script:Db2 "SELECT COUNT(*) AS N FROM cfg.SupportChangeJournal WHERE Action = N'support-session';" }
            $script:Opens = { Get-Count $script:Db2 "SELECT COUNT(*) AS N FROM cfg.SupportGrant WHERE Action = N'open';" }
            # one queue message: today's open request bytes, signed as Invardia's back office signs it (Connect-InvardiaSupport.ps1)
            $script:Msg = {
                param([hashtable]$Env = @{}, [string]$SignWith = 'Change', [switch]$Unsigned, [string]$Action = 'open')
                $now = [datetime]::UtcNow
                $req = [ordered]@{ SI_SUPPORT_ACTION = $Action; SI_SUPPORT_LEVEL = 'troubleshoot'; SI_SUPPORT_MAXUNTIL = $now.AddHours(2).ToString('yyyy-MM-ddTHH:mm:ssZ')
                                   SI_SUPPORT_REASON = 'sign-in check'; SI_SUPPORT_TICKET = 'SUP-2026-00812'; SI_AUDIT_STARTED_BY = 'Invardia Support: staff@invardia.com (session 6f1c2a7e)' }
                $body = [Text.Encoding]::UTF8.GetBytes(($req | ConvertTo-Json -Compress))
                if ($Unsigned) { return [Text.Encoding]::UTF8.GetString($body) }
                $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = [guid]::NewGuid().ToString(); product = 'si'; environmentId = $script:EnvId; installId = $script:InstId
                                 action = 'support-session'; target = [ordered]@{ op = 'open'; hours = 2 }; bodySha256 = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($body)).ToLowerInvariant()
                                 reason = 'sign-in check'; ticket = 'SUP-2026-00812'; requestedBy = 'staff@invardia.com'
                                 issuedAt = $now.AddMinutes(-1).ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); expiresAt = $now.AddMinutes(14).ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); nonce = [guid]::NewGuid().ToString('N') }
                foreach ($k in $Env.Keys) { $e[$k] = $Env[$k] }
                $eb = [Text.Encoding]::UTF8.GetBytes(($e | ConvertTo-Json -Compress -Depth 4))
                $sig = $script:Key[$SignWith].SignData($eb, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ requestB64 = [Convert]::ToBase64String($body); signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($eb); signature = [Convert]::ToBase64String($sig); keyId = $script:Kid.Change } })
            }
            $script:Job = {
                param([string]$Text, [datetime]$At = [datetime]::UtcNow)
                $m = [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); PopReceipt = 'p'; Inserted = $At; Text = $Text }
                Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $script:Eng }) -Receive { @($m) }.GetNewClosure() -Remove { param($x) } -NowUtc ([datetime]::UtcNow)
            }
        } catch { $script:SetupError = (($_.Exception.Message + ' AT ' + $_.InvocationInfo.PositionMessage) -replace '\s+', ' ') }
    }
    AfterAll {
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        try { Invoke-On 'master' "ALTER DATABASE [$($script:Db2)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db2)]" } catch { }
        try { Invoke-On 'master' "DROP LOGIN [$($script:Login)]" } catch { }
    }

    It 'the setup ran (signed procedures, the Support app''s user, the consent, the journal + claim + install record, the engine''s rights)' { $script:SetupError | Should -BeNullOrEmpty }

    It 'refused before anything is written: an unsigned open, a wrong key, an expired request, another install -- no claim, no grant' {
        $c0 = & $script:Claims; $o0 = & $script:Opens
        $cases = @(
            @{ T = (& $script:Msg -Unsigned); W = 'refused-unsigned' }
            @{ T = (& $script:Msg -SignWith 'Other'); W = 'refused-signature' }
            @{ T = (& $script:Msg -SignWith 'Update'); W = 'refused-signature' }
            @{ T = (& $script:Msg -Env @{ installId = 'bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee' }); W = 'refused-install' }
            @{ T = (& $script:Msg -Env @{ environmentId = '22222222-2222-4333-8444-555555555555' }); W = 'refused-install' }
        )
        foreach ($c in $cases) {
            $r = & $script:Job $c.T
            $r.Result | Should -Be $c.W -Because $c.W; $r.ExitCode | Should -Be 4
        }
        # expired: the message reached the queue after expiresAt
        $old = [datetime]::UtcNow
        $r = & $script:Job (& $script:Msg -Env @{ issuedAt = $old.AddMinutes(-30).ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); expiresAt = $old.AddMinutes(-16).ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }) -At $old.AddMinutes(-10)
        $r.Result | Should -Be 'refused-expired'
        (& $script:Claims) | Should -Be $c0; (& $script:Opens) | Should -Be $o0
        Get-Count $script:Db2 'SELECT COUNT(*) AS N FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL;' | Should -Be 0 -Because 'nothing was granted'
    }
    It 'GOOD: a signed open is granted and claimed ONCE (support-session, opened, the signed request id); counter-proof to every refusal above' {
        $c0 = & $script:Claims
        $t = & $script:Msg
        $rid = (([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((($t | ConvertFrom-Json).signed.envelopeB64)))) | ConvertFrom-Json).requestId
        $r = & $script:Job $t
        $r.Result | Should -Be 'ok'; $r.ExitCode | Should -Be 0
        $r.Line | Should -Match '^SUPPORT-GRANT action=open level=troubleshoot until=\S+ result=ok$'
        $r.RequestLines | Should -Contain ("SUPPORT-GRANT-REQUEST request=$rid result=ok verified=yes")
        (& $script:Claims) | Should -Be ($c0 + 1)
        $j = @(Invoke-On $script:Db2 'SELECT Action, Outcome, TargetJson, Ticket FROM cfg.SupportChangeJournal WHERE RequestId = @r;' @{ r = $rid } -Rows)
        $j.Count | Should -Be 1; $j[0]['Action'] | Should -BeExactly 'support-session'; $j[0]['Outcome'] | Should -BeExactly 'opened'; $j[0]['TargetJson'] | Should -BeExactly '{"op":"open","hours":2}'
        Get-Count $script:Db2 "SELECT COUNT(*) AS N FROM cfg.SupportGrant WHERE Action = N'open' AND Outcome = N'granted' AND CONVERT(nvarchar(36), GrantId) = '$rid';" | Should -Be 1
        $script:Replay = $t
    }
    It 'REPLAY: the very same signed message again = refused-replay (exit 4) -- no second claim, no second open, the open''s rollback leaves nothing' {
        $c0 = & $script:Claims; $o0 = & $script:Opens
        $r = & $script:Job $script:Replay
        $r.Result | Should -Be 'refused-replay'; $r.ExitCode | Should -Be 4
        (& $script:Claims) | Should -Be $c0; (& $script:Opens) | Should -Be $o0
    }
    It 'an unsigned CLOSE still runs (it only removes access) and ends the grant' {
        $r = & $script:Job (& $script:Msg -Unsigned -Action 'close')
        $r.Result | Should -Be 'ok'; $r.Line | Should -Match '^SUPPORT-GRANT action=close '
        (& $script:Member 'db_datareader') | Should -Be 0 -Because 'the troubleshoot grant (db_datareader) is removed'
        Get-Count $script:Db2 'SELECT COUNT(*) AS N FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL;' | Should -Be 0
    }
    It 'a request CLAIMED in the journal is in the install''s own record too: a replay also when the claim''s right is gone later' {
        $schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql/si-pro-settings.sql'))
        Invoke-On $script:Db2 ([regex]::Match($schema, '(?s)CREATE TABLE cfg\.InstallState \(.*?\r?\n\);').Value)
        Invoke-On $script:Db2 (& $script:EngineRightsSql @('cfg.InstallState'))
        $c0 = & $script:Claims; $m = & $script:Msg
        (& $script:Job $m).Result | Should -Be 'ok'; (& $script:Claims) | Should -Be ($c0 + 1)
        $rid = (([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((($m | ConvertFrom-Json).signed.envelopeB64)))) | ConvertFrom-Json).requestId
        Get-Count $script:Db2 "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'SupportOpenOnce' AND Value LIKE N'%$rid%';" | Should -Be 1
        Invoke-On $script:Db2 'REVOKE EXECUTE ON OBJECT::cfg.SupportChangeClaim FROM si_engine;'
        $o0 = & $script:Opens
        (& $script:Job $m).Result | Should -Be 'refused-replay'; (& $script:Opens) | Should -Be $o0
        # (the next test is the update day: the claim never in place yet -- its record of having been in place is cleared too)
        Invoke-On $script:Db2 "GRANT EXECUTE ON OBJECT::cfg.SupportChangeClaim TO si_engine; DELETE FROM cfg.InstallState WHERE Name IN (N'SupportOpenOnce', N'SupportClaimSeen');"
    }
    # ---- 3.1.99: the claim's right not in place (the day of the update; an install whose database setup job could not run yet)
    It 'WITHOUT the claim''s right, as the engine: a signed open is granted and used ONCE (SupportOpenOnce); the same message is a replay; an unsigned one is refused; the read-back says what is missing' {
        Invoke-On $script:Db2 'REVOKE EXECUTE ON OBJECT::cfg.SupportChangeClaim FROM si_engine;'
        # the fact itself: the engine may not run the claim, and the support grant's read-back no longer says all is in place
        { Invoke-As $script:Db2 'si_t_engine' $script:ClaimSql (& $script:ClaimParams) } | Should -Throw '*permission was denied*'
        $st = ConvertFrom-SISupportGrantState -Row (@(Invoke-On $script:Db2 (Get-SISupportGrantStateSql -ClientId $script:App) -Rows)[0])
        $st.ClaimExecute | Should -BeFalse; $st.Ok | Should -BeFalse; ($st.Lines -join ' ') | Should -Match 'may not run cfg\.SupportChangeClaim'
        $c0 = & $script:Claims; $o0 = & $script:Opens
        $script:OnceMsg = & $script:Msg
        $r = & $script:Job $script:OnceMsg
        $r.Result | Should -Be 'ok'; (& $script:Opens) | Should -Be ($o0 + 1); (& $script:Claims) | Should -Be $c0
        $rid = (([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((($script:OnceMsg | ConvertFrom-Json).signed.envelopeB64)))) | ConvertFrom-Json).requestId
        $kept = [string]@(Invoke-On $script:Db2 "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportOpenOnce';" -Rows)[0]['Value'] | ConvertFrom-Json
        @($kept).Count | Should -Be 1; @($kept)[0].r | Should -Be $rid
        (& $script:Job $script:OnceMsg).Result | Should -Be 'refused-replay'
        (& $script:Job (& $script:Msg -Unsigned)).Result | Should -Be 'refused-unsigned'
        (& $script:Opens) | Should -Be ($o0 + 1) -Because 'neither the replay nor the unsigned request opened anything'
        # a second signed request: its own entry beside the first; an entry long expired is dropped
        Invoke-On $script:Db2 "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, 'append `$', JSON_QUERY(@j)) WHERE Name = N'SupportOpenOnce';" @{ j = '{"r":"old","n":"old","x":"2026-01-01T00:00:00"}' }
        (& $script:Job (& $script:Msg)).Result | Should -Be 'ok'
        $kept = [string]@(Invoke-On $script:Db2 "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportOpenOnce';" -Rows)[0]['Value'] | ConvertFrom-Json
        @($kept).Count | Should -Be 2; @($kept | ForEach-Object { $_.r }) | Should -Not -Contain 'old'
    }
    It 'the support grant''s own admin steps put the claim''s right in place and read it back; a request used before is a replay after it too; a new one is claimed in the journal' {
        foreach ($s in @(Get-SISupportGrantAdminSteps -ClientId $script:App -UserName 'Invardia Support' -Level setup -Source customer -By 'pester')) { Invoke-On $script:Db2 $s.Sql }
        $st = ConvertFrom-SISupportGrantState -Row (@(Invoke-On $script:Db2 (Get-SISupportGrantStateSql -ClientId $script:App) -Rows)[0])
        $st.ClaimExecute | Should -BeTrue; ($st.Lines -join ' ') | Should -Not -Match 'SupportChangeClaim'
        $c0 = & $script:Claims
        (& $script:Job $script:OnceMsg).Result | Should -Be 'refused-replay'
        (& $script:Claims) | Should -Be $c0
        (& $script:Job (& $script:Msg)).Result | Should -Be 'ok'; (& $script:Claims) | Should -Be ($c0 + 1)
    }
    It 'L1: once the claim WAS in place, an open without its right is refused (refused-store) -- never back to the install''s own record alone; nothing opened' {
        Get-Count $script:Db2 "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'SupportClaimSeen';" | Should -Be 1 -Because 'the claim above went through and is remembered'
        Invoke-On $script:Db2 'REVOKE EXECUTE ON OBJECT::cfg.SupportChangeClaim FROM si_engine;'
        $o0 = & $script:Opens; $c0 = & $script:Claims
        $r = & $script:Job (& $script:Msg)
        $r.Result | Should -Be 'refused-store'; $r.ExitCode | Should -Not -Be 0
        (& $script:Opens) | Should -Be $o0; (& $script:Claims) | Should -Be $c0
        # counter-proof: the right back = a new signed open is claimed and granted
        Invoke-On $script:Db2 'GRANT EXECUTE ON OBJECT::cfg.SupportChangeClaim TO si_engine;'
        (& $script:Job (& $script:Msg)).Result | Should -Be 'ok'; (& $script:Claims) | Should -Be ($c0 + 1)
    }
    It 'the procedure not made at all, or the record not readable: the first still opens once, the second refuses (refused-store) -- never an open that is not recorded' {
        # (the claim never in place at this install: the fallback's own case)
        Invoke-On $script:Db2 "DELETE FROM cfg.InstallState WHERE Name = N'SupportClaimSeen';"
        Invoke-On $script:Db2 'DROP PROCEDURE cfg.SupportChangeClaim;'
        $m = & $script:Msg
        (& $script:Job $m).Result | Should -Be 'ok'; (& $script:Job $m).Result | Should -Be 'refused-replay'
        Invoke-On $script:Db2 "UPDATE cfg.InstallState SET Value = N'not json' WHERE Name = N'SupportOpenOnce';"
        $o0 = & $script:Opens
        (& $script:Job (& $script:Msg)).Result | Should -Be 'refused-store'
        (& $script:Opens) | Should -Be $o0
        (& $script:Job (& $script:Msg -Unsigned -Action 'close')).Result | Should -Be 'ok'
    }
}
