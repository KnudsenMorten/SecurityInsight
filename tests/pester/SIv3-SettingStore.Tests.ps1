#Requires -Version 7.0
<#
    DATA-SI3-B004 -- THE SETTINGS STORE (framework DATA-IN-SQL-1 point 2b), on the test SQL Server (TEST_SQL_*):
      * the four configuration tables are system-versioned (temporal) with their history tables, cfg.InstallState is not
        (3.1.115: many jobs write it at the same time, SIv3-HistoryWriteRace) -- and the conversion runs
        under the UPDATER's own rights (db_ddladmin + db_datareader + db_datawriter, no owner): the updater's database step
        applies the schema; the schema applied twice is a no-op; ROWVERSION still moves; the journal triggers still write;
      * cfg.SettingSet is the one writer: Saved / Same / Stale / Kept / compare-and-swap, one change-log row per real change,
        none for Same; a change leaves its history row; the engine is refused; a member of si_web / si_updater under the
        DENY cannot write the table directly but can through the procedure;
      * a control switch is changed by ONE person -- away from its safe value, a Reset, toward it -- no second approval (owner
        2026-12-22: "there should be no second approval"): saved at once, each with its audit row settings.control.changed;
      * cfg.InstallEditionSet: Recorded / Same / Upgraded; never pro -> community (procedure AND direct write); never removed;
      * cfg.DataMoveSnapshot / cfg.DataMoveResult are append-only for a non-owner.
    Plus offline: the procedure's control list is the catalog's control entries -- and NOT the web app's SIWeb_ConfigSecondPerson
    (the restore opt-in: a read failure must never switch a second approval on).
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:SqlText = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
    $script:Marker = '-- DATA-SI3-B004 (framework DATA-IN-SQL-1 point 2b): SETTINGS KEEP THEIR HISTORY'
    function script:Split-Batches([string]$Text) { @(($Text -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) }
    function script:New-TestDb([string]$Prefix) {
        $db = $Prefix + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "CREATE DATABASE [$db]"; [void]$cmd.ExecuteNonQuery() } finally { $c.Dispose() }
        $db
    }
    function script:Remove-TestDb([string]$Db) {
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "ALTER DATABASE [$Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$Db];"; [void]$cmd.ExecuteNonQuery() } catch { } finally { $c.Dispose() }
    }
    function script:Invoke-Db([string]$Db, [string]$Sql, [hashtable]$P = @{}) {
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $cs; $c.Open()
        try {
            $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 120
            foreach ($k in $P.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) }
            $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
            do { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add([pscustomobject]$h) } } while ($rd.NextResult())
            $rd.Close(); $out.ToArray()
        } finally { $c.Dispose() }
    }
}

Describe 'the procedure''s control list is the catalog''s (offline)' -Tag 'database' {
    It 'every catalog control entry is in cfg.SettingSet with its failSafe, and nothing else' {
        $cat = (Get-Content -Raw (Join-Path $script:SIRoot 'config\settings.catalog.locked.json') | ConvertFrom-Json).settings
        $want = @{}
        foreach ($s in @($cat | Where-Object { $_.control })) { $want[[string]$s.name] = ConvertTo-Json -InputObject $s.failSafe -Compress }
        $block = [regex]::Match($script:SqlText, '(?s)-- >>> CONTROL SWITCHES.*?-- <<< CONTROL SWITCHES').Value
        $block | Should -Not -BeNullOrEmpty
        $have = @{}
        foreach ($m in [regex]::Matches($block, "\(N''([A-Za-z0-9_]+)'', N''(.*?)''\)")) { $have[$m.Groups[1].Value] = $m.Groups[2].Value.Replace("''''", "'") }
        foreach ($k in $want.Keys) { $have.ContainsKey($k) | Should -BeTrue -Because "$k is a control switch in the catalog"; ($have[$k] -replace '\s', '') | Should -Be (($want[$k] -replace '\s', '') -replace '^\[\]$', '[]') -Because $k }
        foreach ($k in $have.Keys) { $want.ContainsKey($k) | Should -BeTrue -Because "$k is in the procedure's list but no control switch" }
    }
    It 'security review 3.1.112 (later list): the procedure''s secret list is the catalog''s secret settings, name for name' {
        $cat = (Get-Content -Raw (Join-Path $script:SIRoot 'config\settings.catalog.locked.json') | ConvertFrom-Json).settings
        $want = @($cat | Where-Object { $_.secret } | ForEach-Object { [string]$_.name } | Sort-Object)
        $block = [regex]::Match($script:SqlText, '(?s)-- >>> SECRET SETTINGS.*?-- <<< SECRET SETTINGS').Value
        $block | Should -Not -BeNullOrEmpty
        $have = @([regex]::Matches($block.Substring($block.IndexOf('@Name IN')), "N''([A-Za-z0-9_]+)''") | ForEach-Object { $_.Groups[1].Value } | Sort-Object)
        $have | Should -Be $want
    }
    It 'SIWeb_ConfigSecondPerson (the restore opt-in, default off) is NO control switch: not in the procedure''s list, no failSafe in the web app' {
        $block = [regex]::Match($script:SqlText, '(?s)-- >>> CONTROL SWITCHES.*?-- <<< CONTROL SWITCHES').Value
        $block | Should -Not -Match 'SIWeb_ConfigSecondPerson'
        $cs = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Web\ChangeJournal\ConfigSettings.cs'))
        $cs | Should -Not -Match '(?i)failSafe'
    }
}

Describe 'DATA-SI3-B004 the settings history: the updater skips it cleanly, the database setup job switches it on (either order)' -Skip:(-not $script:HasSql) {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SettingsHistory.ps1')
        $script:Head = $script:SqlText.Substring(0, $script:SqlText.IndexOf($script:Marker))
        $script:Tail = $script:SqlText.Substring($script:SqlText.IndexOf($script:Marker))
        # the database as the release before (as owner), with a row in each of two tables, and the updater's user
        function script:New-OldDb([string]$Prefix) {
            $db = New-TestDb $Prefix
            foreach ($b in (Split-Batches $script:Head)) { $null = Invoke-Db $db $b }
            $null = Invoke-Db $db "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SI_Max', N'solution', N'5', N'old'); INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'Ring', N'2', N'old');"
            $null = Invoke-Db $db "CREATE USER [updater_t] WITHOUT LOGIN; ALTER ROLE db_ddladmin ADD MEMBER [updater_t]; ALTER ROLE db_datareader ADD MEMBER [updater_t]; ALTER ROLE db_datawriter ADD MEMBER [updater_t];"
            $db
        }
        # this release's block as the UPDATER (db_ddladmin + db_datareader + db_datawriter, no owner): the errors
        function script:Invoke-AsUpdater([string]$Db) {
            $errs = New-Object System.Collections.Generic.List[string]
            foreach ($b in (Split-Batches $script:Tail)) {
                try { $null = Invoke-Db $Db ("EXECUTE AS USER = N'updater_t';`n" + $b + "`nREVERT;") }
                catch { $errs.Add(($b.Trim() -split "`n" | Where-Object { $_ -notmatch '^\s*--' } | Select-Object -First 1) + ' => ' + $_.Exception.Message) }
            }
            $errs.ToArray()
        }
        function script:Get-History([string]$Db) { Test-SISettingsHistoryState -Rows @(Invoke-Db $Db (Get-SISettingsHistoryStateSql)) }
        $script:DbA = New-OldDb 'si_t_histA_'
        $script:DbB = New-OldDb 'si_t_histB_'
    }
    AfterAll { Remove-TestDb $script:DbA; Remove-TestDb $script:DbB }
    It 'updater first: every statement of the block runs under the updater''s rights, versioning is skipped (not on), the info line says so' {
        @(Invoke-AsUpdater $script:DbA) -join "`n" | Should -BeNullOrEmpty
        $st = Get-History $script:DbA
        $st.Done | Should -BeFalse
        @($st.Missing).Count | Should -Be 4
        $store = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) , @(Invoke-Db $script:DbA $sql) } }
        Get-SISettingsHistoryInfoLine -Store $store | Should -Match '^INFO: settings history: .*caj-si-dbinit.*nothing is held'
    }
    It '... then the database setup job (admin rights): all four versioned with their history tables, rows kept; a re-run changes nothing' {
        $null = Invoke-Db $script:DbA (Get-SISettingsHistorySql)
        (Get-History $script:DbA).Done | Should -BeTrue
        (Invoke-Db $script:DbA "SELECT ValueJson FROM cfg.Setting WHERE Name = N'SI_Max'")[0].ValueJson | Should -Be '5'
        { $null = Invoke-Db $script:DbA (Get-SISettingsHistorySql) } | Should -Not -Throw
        (Get-History $script:DbA).Done | Should -BeTrue
        $store = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) , @(Invoke-Db $script:DbA $sql) } }
        Get-SISettingsHistoryInfoLine -Store $store | Should -Be ''
        @(Invoke-AsUpdater $script:DbA) -join "`n" | Should -BeNullOrEmpty
    }
    It 'the database setup job FIRST (before this release''s schema): it adds the period columns itself and switches versioning on; the updater then runs clean' {
        $null = Invoke-Db $script:DbB (Get-SISettingsHistorySql)
        (Get-History $script:DbB).Done | Should -BeTrue
        @(Invoke-AsUpdater $script:DbB) -join "`n" | Should -BeNullOrEmpty
        (Get-History $script:DbB).Done | Should -BeTrue
        (Invoke-Db $script:DbB "SELECT COUNT(*) AS N FROM sys.columns WHERE object_id = OBJECT_ID(N'cfg.Setting') AND name IN (N'ChangedReason', N'ApprovedBy')")[0].N | Should -Be 2
    }
}
Describe 'DATA-SI3-B004 the settings store on a real database' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = New-TestDb 'si_t_setstore_'
        foreach ($b in (Split-Batches $script:SqlText)) { $null = Invoke-Db $script:Db $b }
        $script:Twice = $null
        try { foreach ($b in (Split-Batches $script:SqlText)) { $null = Invoke-Db $script:Db $b } } catch { $script:Twice = $_.Exception.Message }
        $null = Invoke-Db $script:Db @"
IF DATABASE_PRINCIPAL_ID(N'si_web') IS NULL CREATE ROLE si_web;
IF DATABASE_PRINCIPAL_ID(N'si_updater') IS NULL CREATE ROLE si_updater;
IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL CREATE ROLE si_engine;
CREATE USER [web_t] WITHOUT LOGIN; ALTER ROLE si_web ADD MEMBER [web_t]; ALTER ROLE db_datareader ADD MEMBER [web_t];
GRANT INSERT, UPDATE, DELETE ON OBJECT::cfg.Setting TO si_web; GRANT INSERT ON OBJECT::cfg.ChangeLog TO si_web;
CREATE USER [upd_t] WITHOUT LOGIN; ALTER ROLE si_updater ADD MEMBER [upd_t]; ALTER ROLE db_datawriter ADD MEMBER [upd_t]; ALTER ROLE db_datareader ADD MEMBER [upd_t];
CREATE USER [eng_t] WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER [eng_t]; ALTER ROLE db_datawriter ADD MEMBER [eng_t]; ALTER ROLE db_datareader ADD MEMBER [eng_t];
CREATE USER [plain_t] WITHOUT LOGIN; ALTER ROLE db_datawriter ADD MEMBER [plain_t]; ALTER ROLE db_datareader ADD MEMBER [plain_t];
"@
        # (owner 2026-12-23: no settings write DENY is applied -- direct writes stay possible; a control switch's change is audited)
        function script:Set-One([hashtable]$P, [string]$As = '') {
            $sql = 'EXEC cfg.SettingSet @Name = @Name, @Scope = @Scope, @Action = @Action, @ValueJson = @ValueJson, @KvName = @KvName, @ChangedBy = @ChangedBy, @Reason = @Reason, @ApprovedBy = @ApprovedBy, @ExpectedVersion = @ExpectedVersion, @CheckVersion = @CheckVersion, @ExpectedValueJson = @ExpectedValueJson, @IfAbsent = @IfAbsent;'
            if ($As) { $sql = "EXECUTE AS USER = N'$As';`n$sql`nREVERT;" }
            $q = @{ Name = $null; Scope = 'solution'; Action = 'Set'; ValueJson = $null; KvName = $null; ChangedBy = 'anna'; Reason = $null; ApprovedBy = $null; ExpectedVersion = $null; CheckVersion = 0; ExpectedValueJson = $null; IfAbsent = 0 }
            foreach ($k in @($P.Keys)) { $q[$k] = $P[$k] }   # (not $p: PowerShell names ignore case -- $p IS $P)
            @(Invoke-Db $script:Db $sql $q)[0]
        }
        function script:Count([string]$Sql) { [int](@(Invoke-Db $script:Db $Sql)[0].N) }
    }
    AfterAll { Remove-TestDb $script:Db }

    It 'the schema applied twice is a no-op; the four tables are temporal, cfg.InstallState is not; ROWVERSION still moves' {
        $script:Twice | Should -BeNullOrEmpty
        (Count "SELECT COUNT(*) AS N FROM sys.tables WHERE SCHEMA_NAME(schema_id) = N'cfg' AND temporal_type = 2 AND name IN (N'Setting', N'Document', N'ItemOverride', N'Connector', N'InstallState')") | Should -Be 4
        (Count "SELECT COUNT(*) AS N FROM sys.tables WHERE object_id = OBJECT_ID(N'cfg.InstallState') AND temporal_type = 0") | Should -Be 1
        $a = Set-One @{ Name = 'SI_RowVer'; ValueJson = '1' }
        $b = Set-One @{ Name = 'SI_RowVer'; ValueJson = '2' }
        [long]$b.Version | Should -BeGreaterThan ([long]$a.Version)
    }
    It 'Saved, then Same (no change-log row, no history row), and a change leaves one history row' {
        $log0 = Count "SELECT COUNT(*) AS N FROM cfg.ChangeLog WHERE Name = N'SI_Hist'"
        (Set-One @{ Name = 'SI_Hist'; ValueJson = '10'; Reason = 'first' }).Outcome | Should -Be 'Saved'
        (Set-One @{ Name = 'SI_Hist'; ValueJson = '10' }).Outcome | Should -Be 'Same'
        (Count "SELECT COUNT(*) AS N FROM cfg.ChangeLog WHERE Name = N'SI_Hist'") | Should -Be ($log0 + 1)
        (Set-One @{ Name = 'SI_Hist'; ValueJson = '11'; Reason = 'second' }).Outcome | Should -Be 'Saved'
        (Count "SELECT COUNT(*) AS N FROM cfg.Setting FOR SYSTEM_TIME ALL WHERE Name = N'SI_Hist'") | Should -Be 2
        (Count "SELECT COUNT(*) AS N FROM cfg.SettingHistory WHERE Name = N'SI_Hist'") | Should -Be 1
        $r = @(Invoke-Db $script:Db "SELECT ChangedReason, UpdatedBy FROM cfg.Setting WHERE Name = N'SI_Hist'")[0]
        $r.ChangedReason | Should -Be 'second'; $r.UpdatedBy | Should -Be 'anna'
        (Count "SELECT COUNT(*) AS N FROM cfg.ConfigJournal WHERE Entity = N'setting' AND EntityKey = N'SI_Hist|solution'") | Should -BeGreaterOrEqual 2
    }
    It 'Stale on a moved RowVersion or value, Kept when -IfAbsent finds a row, Reset removes the row' {
        $v = (Set-One @{ Name = 'SI_Cas'; ValueJson = '"a"' }).Version
        (Set-One @{ Name = 'SI_Cas'; ValueJson = '"b"'; CheckVersion = 1; ExpectedVersion = ([long]$v + 99) }).Outcome | Should -Be 'Stale'
        (Set-One @{ Name = 'SI_Cas'; ValueJson = '"b"'; ExpectedValueJson = '"zzz"' }).Outcome | Should -Be 'Stale'
        (Set-One @{ Name = 'SI_Cas'; ValueJson = '"b"'; ExpectedValueJson = '"A"' }).Outcome | Should -Be 'Saved'
        (Set-One @{ Name = 'SI_Cas'; ValueJson = '"c"'; IfAbsent = 1 }).Outcome | Should -Be 'Kept'
        (Set-One @{ Name = 'SI_Cas'; Action = 'Reset' }).Outcome | Should -Be 'Saved'
        (Count "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_Cas'") | Should -Be 0
    }
    It 'the engine is refused; the web app and the updater write through the procedure; a direct write is NOT blocked (owner 2026-12-23: no blocking, audit only)' {
        { Set-One @{ Name = 'SI_Eng'; ValueJson = '1' } -As 'eng_t' } | Should -Throw '*engine never writes a setting*'
        (Set-One @{ Name = 'SI_Web'; ValueJson = '1'; ChangedBy = 'web user' } -As 'web_t').Outcome | Should -Be 'Saved'
        (Set-One @{ Name = 'SI_Upd'; ValueJson = '1'; ChangedBy = 'caj-si-updater' } -As 'upd_t').Outcome | Should -Be 'Saved'
        # no DENY: a direct write still works (a control switch's direct change is audited -- finding 4 below)
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'web_t'; INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SI_WebDirect', N'solution', N'1', N'w'); REVERT;"
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'upd_t'; UPDATE cfg.Setting SET ValueJson = N'9' WHERE Name = N'SI_Upd'; REVERT;"
        (Count "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_WebDirect'") | Should -Be 1
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SettingWriteDeny.ps1')
        (Test-SISettingWriteDenyInPlace -Rows @(Invoke-Db $script:Db (Get-SISettingWriteDenyStateSql)) -Principals @('si_web', 'si_updater')).Ok | Should -BeFalse -Because 'no DENY is in place'
    }
    It 'a control switch changed by ONE person (no approver, or the same name as approver): saved at once, with its audit row (who, before / after)' {
        $r = Set-One @{ Name = 'SI_GuardMail_Enabled'; ValueJson = 'false'; Reason = 'mail relay down' }
        $r.Outcome | Should -Be 'Saved'; [int]$r.Control | Should -Be 1
        $row = @(Invoke-Db $script:Db "SELECT ValueJson, ApprovedBy, UpdatedBy FROM cfg.Setting WHERE Name = N'SI_GuardMail_Enabled'")[0]
        $row.ValueJson | Should -Be 'false'; $row.ApprovedBy | Should -BeNullOrEmpty; $row.UpdatedBy | Should -Be 'anna'
        $a = @(Invoke-Db $script:Db "SELECT Actor, BeforeJson, AfterJson FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'")
        $a.Count | Should -Be 1
        $a[0].Actor | Should -Be 'anna'
        $after = $a[0].AfterJson | ConvertFrom-Json
        $after.value | Should -Be 'false'; $after.changedBy | Should -Be 'anna'; $after.approvedBy | Should -BeNullOrEmpty
        ($a[0].BeforeJson | ConvertFrom-Json).PSObject.Properties.Name | Should -Contain 'value'
        (Set-One @{ Name = 'SI_Guards_Enabled'; ValueJson = 'false'; ApprovedBy = 'ANNA' }).Outcome | Should -Be 'Saved'
    }
    It 'toward the safe value and a Reset of the safe value: saved by one person too, each an audit row' {
        (Set-One @{ Name = 'SI_GuardMail_Enabled'; ValueJson = 'true' }).Outcome | Should -Be 'Saved'
        (Set-One @{ Name = 'SI_GuardMail_Enabled'; Action = 'Reset' }).Outcome | Should -Be 'Saved'
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'") | Should -Be 4
        (Count "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_GuardMail_Enabled'") | Should -Be 0
    }
    It 'security review 3.1.112 finding 4: a control switch changed STRAIGHT in the table (an admin / db_owner session) writes exactly one audit row naming the SQL user; through the procedure exactly one; a non-control change none' {
        $n0 = Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'"
        (Set-One @{ Name = 'SI_DataHealth_Enabled'; ValueJson = 'true'; Reason = 'set' }).Outcome | Should -Be 'Saved'
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'") | Should -Be ($n0 + 1) -Because 'one change through the procedure = one row'
        $null = Invoke-Db $script:Db "UPDATE cfg.Setting SET ValueJson = N'false' WHERE Name = N'SI_DataHealth_Enabled' AND Scope = N'solution';"
        $a = @(Invoke-Db $script:Db "SELECT TOP (1) Actor, Reason, AfterJson FROM cfg.AuditEvent WHERE Action = N'settings.control.changed' ORDER BY Id DESC")[0]
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'") | Should -Be ($n0 + 2)
        $a.Actor | Should -Match '^sql:'
        $a.Reason | Should -Match 'directly, not through cfg\.SettingSet'
        $af = $a.AfterJson | ConvertFrom-Json
        $af.value | Should -Be 'false'; $af.direct | Should -BeTrue; $af.failSafe | Should -Be 'true'
        # the same value again, and a setting that is no control switch: nothing
        $null = Invoke-Db $script:Db "UPDATE cfg.Setting SET ValueJson = N'false' WHERE Name = N'SI_DataHealth_Enabled' AND Scope = N'solution';"
        $null = Invoke-Db $script:Db "UPDATE cfg.Setting SET ValueJson = N'12' WHERE Name = N'SI_Hist';"
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'") | Should -Be ($n0 + 2)
        # a direct DELETE (a reset straight in the table) is audited too
        $null = Invoke-Db $script:Db "DELETE FROM cfg.Setting WHERE Name = N'SI_DataHealth_Enabled' AND Scope = N'solution';"
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.control.changed'") | Should -Be ($n0 + 3)
    }
    It 'security review 3.1.112 (later list): a plain value for a SECRET setting is refused for every caller -- no row, no change-log row, no history row; its Key Vault name is accepted' {
        $h0 = Count "SELECT COUNT(*) AS N FROM cfg.Setting FOR SYSTEM_TIME ALL WHERE Name = N'SMTPPassword'"
        { Set-One @{ Name = 'SMTPPassword'; ValueJson = '"PlainSecretValue1"' } } | Should -Throw '*never a value*'
        { Set-One @{ Name = 'OpenAI_apiKey'; ValueJson = '"sk-PlainSecretValue2"' } -As 'upd_t' } | Should -Throw '*never a value*'
        (Count "SELECT COUNT(*) AS N FROM cfg.Setting FOR SYSTEM_TIME ALL WHERE Name = N'SMTPPassword'") | Should -Be $h0
        (Count "SELECT COUNT(*) AS N FROM cfg.ChangeLog WHERE NewValue LIKE N'%PlainSecretValue%'") | Should -Be 0
        (Set-One @{ Name = 'SMTPPassword'; KvName = 'SI-Smtp-Password' }).Outcome | Should -Be 'Saved'
        (Set-One @{ Name = 'SMTPPassword'; Action = 'Reset' }).Outcome | Should -Be 'Saved'
    }
    It 'cfg.InstallEditionSet: Recorded, Same, Upgraded; never back to community; never removed; the engine cannot write it' {
        $ed = { param($e, $as = '') $q = "EXEC cfg.InstallEditionSet @Edition = @E, @SetBy = N'setup', @Reason = N'the install chose it', @Evidence = N'{""source"":""test""}';"; if ($as) { $q = "EXECUTE AS USER = N'$as';`n$q`nREVERT;" }; @(Invoke-Db $script:Db $q @{ E = $e })[0] }
        (& $ed 'community').Outcome | Should -Be 'Recorded'
        (& $ed 'community').Outcome | Should -Be 'Same'
        (& $ed 'pro').Outcome | Should -Be 'Upgraded'
        { & $ed 'community' } | Should -Throw '*never goes from pro back to community*'
        { $null = Invoke-Db $script:Db "UPDATE cfg.InstallState SET Value = N'community' WHERE Name = N'Edition';" } | Should -Throw '*never goes from pro back*'
        { $null = Invoke-Db $script:Db "DELETE FROM cfg.InstallState WHERE Name = N'Edition';" } | Should -Throw '*never removed*'
        { & $ed 'pro' 'eng_t' } | Should -Throw '*engine never records the edition*'
        { $null = Invoke-Db $script:Db "EXEC cfg.InstallEditionSet @Edition = N'pro', @SetBy = N'x', @Reason = N'y', @Evidence = N'not json';" } | Should -Throw '*evidence*'
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'install.edition.set'") | Should -Be 2
    }
    It 'security review 3.1.112 findings 1 + 2 on a DEFAULT install: si_setting_writer holds exactly the earlier writers; cfg.SettingSet admits only the allow list; the post-roll step applies NO DENY (owner 2026-12-23) and records that once' {
        # a default install: the updater = db_datareader + db_datawriter + db_ddladmin + db_securityadmin (NOT in si_updater); an older
        # web user with its direct grant (and si_audit_writer); a close-loop-mail-like job identity (si_audit_writer only)
        $null = Invoke-Db $script:Db @"
CREATE USER [upd_def] WITHOUT LOGIN; ALTER ROLE db_datareader ADD MEMBER [upd_def]; ALTER ROLE db_datawriter ADD MEMBER [upd_def]; ALTER ROLE db_ddladmin ADD MEMBER [upd_def]; ALTER ROLE db_securityadmin ADD MEMBER [upd_def];
CREATE USER [web_old] WITHOUT LOGIN; ALTER ROLE db_datareader ADD MEMBER [web_old]; ALTER ROLE si_audit_writer ADD MEMBER [web_old]; GRANT INSERT, UPDATE, DELETE ON OBJECT::cfg.Setting TO [web_old];
CREATE USER [mail_t] WITHOUT LOGIN; ALTER ROLE db_datareader ADD MEMBER [mail_t]; ALTER ROLE si_audit_writer ADD MEMBER [mail_t];
"@
        # the schema's (2b) block, applied by the updater (as on a default install's database step)
        $blocks = @(Split-Batches $script:SqlText | Where-Object { $_ -match 'si_setting_writer' -and $_ -match '(CREATE ROLE si_setting_writer|ALTER ROLE si_setting_writer ADD MEMBER)' })
        $blocks.Count | Should -Be 2
        foreach ($b in $blocks) { $null = Invoke-Db $script:Db ("EXECUTE AS USER = N'upd_def';`n" + $b + "`nREVERT;") }
        foreach ($u in 'upd_def', 'web_old') { (Count "SELECT ISNULL(IS_ROLEMEMBER(N'si_setting_writer', N'$u'), 0) AS N") | Should -Be 1 -Because "$u could write cfg.Setting before" }
        foreach ($u in 'mail_t', 'plain_t', 'eng_t') { (Count "SELECT ISNULL(IS_ROLEMEMBER(N'si_setting_writer', N'$u'), 0) AS N") | Should -Be 0 -Because "$u never wrote cfg.Setting directly" }
        (Count "SELECT COUNT(*) AS N FROM sys.database_permissions AS dp WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_setting_writer') AND dp.state IN ('G', 'W')") | Should -Be 0 -Because 'the marker role has no right of its own'
        # finding 2: the allow list
        { Set-One @{ Name = 'SI_Mail'; ValueJson = '1' } -As 'mail_t' } | Should -Throw '*only setup, the updater or the web app writes a setting*'
        { Set-One @{ Name = 'SI_Plain'; ValueJson = '1' } -As 'plain_t' } | Should -Throw '*only setup, the updater or the web app writes a setting*'
        (Set-One @{ Name = 'SI_UpdDef'; ValueJson = '1'; ChangedBy = 'caj-si-updater' } -As 'upd_def').Outcome | Should -Be 'Saved'
        (Set-One @{ Name = 'SI_WebOld'; ValueJson = '1'; ChangedBy = 'web user' } -As 'web_old').Outcome | Should -Be 'Saved'
        $ed = { param($as) @(Invoke-Db $script:Db ("EXECUTE AS USER = N'$as';`nEXEC cfg.InstallEditionSet @Edition = N'pro', @SetBy = N'x', @Reason = N'y', @Evidence = N'{}';`nREVERT;"))[0] }
        { & $ed 'web_old' } | Should -Throw '*only setup or the updater records the edition*'
        { & $ed 'plain_t' } | Should -Throw '*only setup or the updater records the edition*'
        # finding 1: the post-roll step, run AS the default-install updater, through the real step
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SettingWriteDeny.ps1')
        function script:Write-UpdLog([string]$m) { }
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterSettingDeny.ps1')
        $db = $script:Db; $fn = ${function:Invoke-Db}
        $asUpd = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) $h = @{}; if ($p) { foreach ($k in @($p.Keys)) { $h[[string]$k] = $p[$k] } }; $r = & $fn $db ("EXECUTE AS USER = N'upd_def';`n" + $sql + "`nREVERT;") $h; if ($mode -ne 'nonquery') { , $r } }.GetNewClosure() }
        $null = Invoke-Db $script:Db "DELETE FROM cfg.InstallState WHERE Name = N'SettingWriteDeny';"
        # owner 2026-12-23 (no blocking, audit only): the post-roll step, run AS the default-install updater, applies NO DENY and
        # records "not applied" once
        $r = Invoke-SIUpdaterSettingDenyStep -SIRoot $script:SIRoot -Store $asUpd -Release '3.1.112' -WebVersion { 'v3.1.112-abc' } -GrantApply { throw 'never asked' }
        $r.State | Should -Be 'notApplied'
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'upd_def'; UPDATE cfg.Setting SET ValueJson = N'9' WHERE Name = N'SI_UpdDef'; REVERT;"
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'web_old'; UPDATE cfg.Setting SET ValueJson = N'9' WHERE Name = N'SI_WebOld'; REVERT;"
        (Count "SELECT COUNT(*) AS N FROM sys.database_permissions WHERE major_id = OBJECT_ID(N'cfg.Setting') AND state = 'D'") | Should -Be 0 -Because 'no DENY on cfg.Setting'
        (Set-One @{ Name = 'SI_UpdDef'; ValueJson = '2'; ChangedBy = 'caj-si-updater' } -As 'upd_def').Outcome | Should -Be 'Saved' -Because 'the procedure writes as before'
        $rec = @(Invoke-Db $script:Db "SELECT Value FROM cfg.InstallState WHERE Name = N'SettingWriteDeny'")[0].Value | ConvertFrom-Json
        $rec.state | Should -Be 'notApplied'; $rec.reason | Should -Match 'no blocking, audit only'
        @($rec.principals).Count | Should -Be 0
        $at = $rec.at
        (Invoke-SIUpdaterSettingDenyStep -SIRoot $script:SIRoot -Store $asUpd -Release '3.1.112').State | Should -Be 'notApplied'
        (@(Invoke-Db $script:Db "SELECT Value FROM cfg.InstallState WHERE Name = N'SettingWriteDeny'")[0].Value | ConvertFrom-Json).at | Should -Be $at -Because 'idempotent: recorded once'
    }
    It 'ROLLBACK (Invardia 2026-12-23): the updater''s rollback path lifts ONLY the block this release recorded -- audited, read back -- before the swap; a block another release recorded is never touched; a failed lift stops the swap' {
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SettingWriteDeny.ps1')
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-Audit.ps1')
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterSettingDeny.ps1')
        $db = $script:Db; $fn = ${function:Invoke-Db}
        $asUpd = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) $h = @{}; if ($p) { foreach ($k in @($p.Keys)) { $h[[string]$k] = $p[$k] } }; $r = & $fn $db ("EXECUTE AS USER = N'upd_def';`n" + $sql + "`nREVERT;") $h; if ($mode -ne 'nonquery') { , $r } }.GetNewClosure() }
        $recOf = { @(Invoke-Db $script:Db "SELECT Value FROM cfg.InstallState WHERE Name = N'SettingWriteDeny'")[0].Value | ConvertFrom-Json }
        (& $recOf).state | Should -Be 'notApplied' -Because 'the step above recorded "not applied" (owner 2026-12-23)'
        # no DENY recorded: a rollback lifts nothing and goes on
        $n = Invoke-SIUpdaterSettingDenyLiftForRollback -Store $asUpd -SIRoot $script:SIRoot -TargetVersion '3.1.111' -Release '3.1.112'
        $n.Ok | Should -BeTrue; $n.Lifted | Should -BeFalse
        (& $recOf).state | Should -Be 'notApplied'
        # a DENY that EXISTS (an earlier build applied it): the kept way back still lifts it -- set up as that build left it
        $null = Invoke-Db $script:Db (Get-SISettingWriteDenyDirectSql -Users @('plain_t', 'web_old'))
        $null = Invoke-Db $script:Db (Get-SISettingWriteDenyRecordSql) @{ Value = (New-SISettingWriteDenyRecord -State applied -Version '3.1.112' -Principals @('si_web', 'si_updater', 'si_setting_writer', 'plain_t', 'web_old') -DirectGrant @('web_old') -By 'an earlier build'); By = 'an earlier build' }
        (& $recOf).state | Should -Be 'applied'
        # a forward update (or the same release) finds nothing to do
        (Invoke-SIUpdaterSettingDenyLiftForRollback -Store $asUpd -SIRoot $script:SIRoot -TargetVersion '3.1.113' -Release '3.1.112').Lifted | Should -BeFalse
        (& $recOf).state | Should -Be 'applied'
        # a block ANOTHER release recorded: never touched (the rollback goes on)
        $null = Invoke-Db $script:Db "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '`$.version', N'3.1.113') WHERE Name = N'SettingWriteDeny';"
        $o = Invoke-SIUpdaterSettingDenyLiftForRollback -Store $asUpd -SIRoot $script:SIRoot -TargetVersion '3.1.111' -Release '3.1.112'
        $o.Ok | Should -BeTrue; $o.Lifted | Should -BeFalse; $o.Line | Should -Match 'not touched'
        (& $recOf).state | Should -Be 'applied'
        { $null = Invoke-Db $script:Db "EXECUTE AS USER = N'plain_t'; UPDATE cfg.Setting SET ValueJson = N'9' WHERE Name = N'SI_UpdDef'; REVERT;" } | Should -Throw '*permission was denied*'
        $null = Invoke-Db $script:Db "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '`$.version', N'3.1.112') WHERE Name = N'SettingWriteDeny';"
        # a lift that FAILS stops the swap, with one clear line
        $broken = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) if ($sql -match 'REVOKE') { throw 'the server refused it' }; & $asUpd.Invoke $sql $p $mode }.GetNewClosure() }
        $f = Invoke-SIUpdaterSettingDenyLiftForRollback -Store $broken -SIRoot $script:SIRoot -TargetVersion '3.1.111' -Release '3.1.112'
        $f.Ok | Should -BeFalse; $f.Line | Should -Match 'STOPPED -- nothing was swapped'; $f.Line | Should -Match 'LiftSettingWriteDeny'
        (& $recOf).state | Should -Be 'applied'
        # the rollback to 3.1.111: lifted, read back, audited -- the older web app's direct write works again
        $l = Invoke-SIUpdaterSettingDenyLiftForRollback -Store $asUpd -SIRoot $script:SIRoot -TargetVersion '3.1.111' -Release '3.1.112'
        $l.Ok | Should -BeTrue; $l.Lifted | Should -BeTrue
        (& $recOf).state | Should -Be 'liftedForRollback' -Because 'security review 3.1.112 N2: the rollback lift has its own state, never the repair path''s "lifted"'
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'web_old'; UPDATE cfg.Setting SET ValueJson = N'7' WHERE Name = N'SI_WebOld'; REVERT;"
        (Count "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.write-deny.lifted'") | Should -Be 1
        # the swap then FAILED (or 3.1.112 came back): the post-roll step never applies the DENY again (owner 2026-12-23) -- the
        # record is kept as the lift left it, the direct writes stay possible
        $again = Invoke-SIUpdaterSettingDenyStep -SIRoot $script:SIRoot -Store $asUpd -Release '3.1.112' -WebVersion { 'v3.1.112-abc' } -GrantApply { throw 'never asked' }
        $again.State | Should -Be 'kept'
        (& $recOf).state | Should -Be 'liftedForRollback'
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'web_old'; UPDATE cfg.Setting SET ValueJson = N'8' WHERE Name = N'SI_WebOld'; REVERT;"
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'plain_t'; UPDATE cfg.Setting SET ValueJson = N'9' WHERE Name = N'SI_UpdDef'; REVERT;"
        (Count "SELECT COUNT(*) AS N FROM sys.database_permissions WHERE major_id = OBJECT_ID(N'cfg.Setting') AND state = 'D'") | Should -Be 0
        # ... while the admin repair path's 'lifted' for this release still stays lifted (on purpose, until the next release)
        $adm = (& $recOf); $adm.state = 'lifted'
        $g = Test-SISettingWriteDenyReady -Release '3.1.112' -UpdaterVersion '3.1.112' -WebVersion '3.1.112' -Record ($adm | ConvertTo-Json -Depth 5 -Compress)
        $g.Ready | Should -BeFalse; $g.Why | Should -Match 'lifted on purpose'
        # the wiring: both rollback paths lift BEFORE they swap, and stop on a failed lift
        $inv = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'))
        $iLift = $inv.IndexOf('Invoke-SIUpdaterSettingDenyLiftForRollback -Store $Store')
        $iLift | Should -BeGreaterThan 0
        $iLift | Should -BeLessThan $inv.IndexOf('$roll = Invoke-SIUpdaterRoll')
        $inv.Substring($iLift, 900) | Should -Match 'return 0'
        $upd = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $i5 = $upd.IndexOf('$lift = Invoke-SIUpdaterSettingDenyLiftForRollback')
        $i5 | Should -BeGreaterThan $upd.IndexOf("Step '5. ROLLBACK'")
        $i5 | Should -BeLessThan $upd.IndexOf('-Targets $back.ToArray()')
        $upd.Substring($i5, 500) | Should -Match 'exit 1'
    }
    It 'the move''s records are append-only for a non-owner' {
        $null = Invoke-Db $script:Db "EXECUTE AS USER = N'plain_t'; INSERT cfg.DataMoveSnapshot (MoveId, JobName, EnvJson, ReleaseVersion, TakenBy) VALUES (N'm1', N'caj-si-x', N'{}', N'3.1.111', N'u'); INSERT cfg.DataMoveResult (MoveId, Name, Scope, Same) VALUES (N'm1', N'SI_X', N'solution', 1); REVERT;"
        { $null = Invoke-Db $script:Db "EXECUTE AS USER = N'plain_t'; UPDATE cfg.DataMoveSnapshot SET JobName = N'z'; REVERT;" } | Should -Throw '*permission was denied*'
        { $null = Invoke-Db $script:Db "EXECUTE AS USER = N'plain_t'; DELETE FROM cfg.DataMoveResult; REVERT;" } | Should -Throw '*permission was denied*'
    }
}
