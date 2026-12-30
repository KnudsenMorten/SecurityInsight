# TEST-NEEDS: database
#Requires -Version 7.2
<#
    3.1.107 framework SUPPORT-CHANGE-SIGNED-1 point 7 (SI conformance): EVERY journal row of a signed support request names the
    Invardia Support app (its appId) it came through -- the support-session open's claim (cfg.SupportChangeClaim, run by the
    engine) and the add-person claim (setup\_shared\SI-SupportAccessAddApply.ps1 'Claim', run by the updater) alike:
      * the app Invardia names for this install (cfg.SupportQueryInstall.SupportAppId, the updater's own row) is written;
      * without it, the app the customer consented to (cfg.SupportConsent.AppId); with neither, NULL (said "not recorded");
      * the value is never the caller's: the claim procedure takes no @AppId parameter;
      * a journal made by an earlier version gets the column from the schema file (additive, guarded, replay-safe);
      * the web app reads it (SqlAccessStore.SupportOpensSql) on the real schema, also on a journal without the column.
    Run on the runner's SQL Server; the statements are the shipped files' own.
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
    . (Join-Path $script:Root 'engine/pro-settings/SI-EngineGrants.ps1')
    . (Join-Path $script:Root 'setup/_shared/SI-SupportAccessAddApply.ps1')
    $script:SchemaText = [IO.File]::ReadAllText((Join-Path $script:Root 'sql/si-pro-settings.sql'))
    $script:Cs = [IO.File]::ReadAllText((Join-Path $script:Root 'pro-management/src/SI.Management.Web/Auth/AccessStore.cs'))
    # the web app's statement, cut out of its source (never a copy)
    $script:OpensSql = [regex]::Match($script:Cs, '(?s)public const string SupportOpensSql = """\r?\n(?<s>.*?)\r?\n""";').Groups['s'].Value
    $script:ClaimSql = 'EXEC cfg.SupportChangeClaim @RequestId = @RequestId, @Nonce = @Nonce, @KeyId = @KeyId, @Hours = @Hours, @Ticket = @Ticket, @RequestedBy = @RequestedBy, @Reason = @Reason, @IssuedUtc = @IssuedUtc, @ExpiresUtc = @ExpiresUtc, @ReceivedUtc = @ReceivedUtc;'
    $script:ClaimParams = {
        @{ RequestId = [guid]::NewGuid().ToString(); Nonce = [guid]::NewGuid().ToString('N'); KeyId = 'https://kv-test01.vault.azure.net/keys/invardia-support-change/0123456789abcdef0123456789abcdef'
           Hours = 4; Ticket = 'SUP-2026-00912'; RequestedBy = 'staff@invardia.example'; Reason = 'SUP-2026-00912: check'
           IssuedUtc = [datetime]'2026-12-18T07:59:00'; ExpiresUtc = [datetime]'2026-12-18T08:14:00'; ReceivedUtc = [datetime]'2026-12-18T08:00:00' }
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
    function script:Invoke-As([string]$Db, [string]$User, [string]$Sql, [hashtable]$Params) {
        Invoke-On $Db ("EXECUTE AS USER = N'$User';`nBEGIN TRY`n$Sql`nEND TRY`nBEGIN CATCH`nIF @@TRANCOUNT > 0 ROLLBACK;`nREVERT;`nTHROW;`nEND CATCH`nREVERT;") $Params
    }
    function script:Get-AppIdOf([string]$Db, [string]$Rid) { @(Invoke-On $Db 'SELECT AppId FROM cfg.SupportChangeJournal WHERE RequestId = @r;' @{ r = $Rid } -Rows)[0]['AppId'] }
    $script:DbName = 'sisja_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    Invoke-On 'master' ("CREATE DATABASE [{0}];" -f $script:DbName)
    foreach ($f in Get-SIProSchemaFileList) {
        $text = [IO.File]::ReadAllText((Join-Path $script:Root $f.File))
        foreach ($b in @(Split-SIProSchemaBatches -Sql $text -Split $f.Split)) { Invoke-On $script:DbName $b }
    }
    $rights = @(Get-SIEngineGrantList | ForEach-Object { $_ } | Where-Object { $_.Target -in 'cfg.SupportChangeClaim', 'cfg.SupportChangeJournal' } | ForEach-Object { "IF OBJECT_ID(N'$($_.Target)') IS NOT NULL $(if ($_.Kind -eq 'deny') { 'DENY' } else { 'GRANT' }) $($_.Permission) ON OBJECT::$($_.Target) TO si_engine;" }) -join "`n"
    Invoke-On $script:DbName ("IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL CREATE ROLE si_engine; CREATE USER si_t_engine WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER si_t_engine;`n" + $rights)
}

AfterAll {
    if ($env:SI_TEST_LOCALSQL -and $script:DbName) { try { Invoke-On 'master' ("ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}];" -f $script:DbName) } catch { } }
}

Describe 'SUPPORT-CHANGE-SIGNED-1 point 7: the shipped statements' {
    It 'the journal carries AppId (new table and the guarded ALTER for an older one); the claim takes no @AppId from its caller' {
        $script:SchemaText | Should -Match '(?s)CREATE TABLE cfg\.SupportChangeJournal \(.*?AppId\s+NVARCHAR\(64\)\s+NULL\r?\n\);'
        $script:SchemaText | Should -Match "IF COL_LENGTH\(N'cfg\.SupportChangeJournal', N'AppId'\) IS NULL AND OBJECT_ID\(N'cfg\.SupportChangeJournal'\) IS NOT NULL\r?\nALTER TABLE cfg\.SupportChangeJournal ADD AppId NVARCHAR\(64\) NULL;"
        $proc = [regex]::Match($script:SchemaText, "(?s)EXEC \(N'CREATE OR ALTER PROCEDURE cfg\.SupportChangeClaim (?<p>.*?)\r?\nAS\r?\n").Groups['p'].Value
        $proc | Should -Not -BeNullOrEmpty
        $proc | Should -Not -Match '@AppId' -Because 'the app is read by the claim, never handed in'
        (Get-SISupportAccessAddApplySql -Name 'Claim') | Should -Match 'INSERT cfg\.SupportChangeJournal \([^)]*\bAppId\)'
        (Get-SISupportAccessAddApplySql -Name 'Claim') | Should -Match 'FROM cfg\.SupportQueryInstall WHERE Id = 1'
        $script:OpensSql | Should -Not -BeNullOrEmpty
    }
}

Describe 'SUPPORT-CHANGE-SIGNED-1 point 7 on real SQL: every journal row names the Support app' {
    It 'the open''s claim (as the engine): the app Invardia names; else the consented app; else NULL' -Skip:(-not $script:HasSql) {
        $app = '99999999-8888-4777-8666-555555555555'; $consented = 'aaaaaaaa-8888-4777-8666-555555555555'
        # neither recorded: NULL (counter-proof for the two below)
        $p0 = & $script:ClaimParams; Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql $p0
        Get-AppIdOf $script:DbName $p0.RequestId | Should -BeNullOrEmpty
        # the consented app only
        Invoke-On $script:DbName "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, '$consented', N'troubleshoot', N'customer', N'admin@customer.example');"
        $p1 = & $script:ClaimParams; Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql $p1
        Get-AppIdOf $script:DbName $p1.RequestId | Should -Be $consented
        # the app Invardia names for the install wins
        Invoke-On $script:DbName "INSERT cfg.SupportQueryInstall (Id, SupportAppId, UpdatedBy) VALUES (1, N'$app', N'caj-si-updater');"
        $p2 = & $script:ClaimParams; Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql $p2
        Get-AppIdOf $script:DbName $p2.RequestId | Should -Be $app
        # the engine still cannot write the journal itself
        { Invoke-As $script:DbName 'si_t_engine' "UPDATE cfg.SupportChangeJournal SET AppId = N'x' WHERE RequestId = @r;" @{ r = $p2.RequestId } } | Should -Throw '*permission was denied*'
    }
    It 'the add-person claim (the updater''s statement): the app is written the same way' -Skip:(-not $script:HasSql) {
        $p = & $script:ClaimParams
        $q = @{ RequestId = $p.RequestId; Nonce = $p.Nonce; KeyId = $p.KeyId; Action = 'access-add'; TargetJson = '{"principalId":"x"}'; Ticket = $p.Ticket; RequestedBy = $p.RequestedBy; Reason = $p.Reason; IssuedUtc = $p.IssuedUtc; ExpiresUtc = $p.ExpiresUtc; ReceivedUtc = $p.ReceivedUtc }
        Invoke-On $script:DbName (Get-SISupportAccessAddApplySql -Name 'Claim') $q
        Get-AppIdOf $script:DbName $p.RequestId | Should -Be '99999999-8888-4777-8666-555555555555'
    }
    It 'an older journal (no AppId column) gets it from the schema file''s own guarded statement; a second run changes nothing' -Skip:(-not $script:HasSql) {
        $db = 'sisjo_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        Invoke-On 'master' ("CREATE DATABASE [{0}];" -f $db)
        try {
            Invoke-On $db "EXEC (N'CREATE SCHEMA cfg'); "
            Invoke-On $db "CREATE TABLE cfg.SupportChangeJournal (RequestId NVARCHAR(36) NOT NULL PRIMARY KEY, Nonce CHAR(32) NOT NULL);"
            $alter = [regex]::Match($script:SchemaText, "IF COL_LENGTH\(N'cfg\.SupportChangeJournal', N'AppId'\) IS NULL AND OBJECT_ID\(N'cfg\.SupportChangeJournal'\) IS NOT NULL\r?\nALTER TABLE cfg\.SupportChangeJournal ADD AppId NVARCHAR\(64\) NULL;").Value
            $alter | Should -Not -BeNullOrEmpty
            Invoke-On $db $alter
            Invoke-On $db $alter
            @(Invoke-On $db "SELECT COL_LENGTH(N'cfg.SupportChangeJournal', N'AppId') AS L;" -Rows)[0]['L'] | Should -Be 128
            # the web app's read on a schema WITHOUT the grant journal: no rows, no error
            @(Invoke-On $db $script:OpensSql -Rows).Count | Should -Be 0
        } finally { try { Invoke-On 'master' ("ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}];" -f $db) } catch { } }
    }
    It 'the web app''s read of the opens runs on the real schema and carries the app of the open''s claim' -Skip:(-not $script:HasSql) {
        $p = & $script:ClaimParams
        Invoke-As $script:DbName 'si_t_engine' $script:ClaimSql $p
        Invoke-On $script:DbName "INSERT cfg.SupportGrant (GrantId, Action, LevelAsked, LevelGranted, MaxUntilUtc, Reason, Ticket, StartedBy, Outcome) VALUES (CONVERT(uniqueidentifier, @r), N'open', N'troubleshoot', N'troubleshoot', '2026-12-18T12:00:00', N'r', N'SUP-2026-00912', N'Invardia Support: staff@invardia.example', N'granted');" @{ r = $p.RequestId }
        $rows = @(Invoke-On $script:DbName $script:OpensSql -Rows)
        $hit = @($rows | Where-Object { $_['RequestId'] -eq $p.RequestId })
        $hit.Count | Should -Be 1
        $hit[0]['AppId'] | Should -Be '99999999-8888-4777-8666-555555555555'
        $hit[0]['RequestedBy'] | Should -Be 'staff@invardia.example'
        $hit[0]['LevelGranted'] | Should -Be 'troubleshoot'
    }
}
