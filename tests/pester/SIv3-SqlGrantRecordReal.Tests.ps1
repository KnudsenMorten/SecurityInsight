#Requires -Version 5.1
<#
    #1764 -- framework SQL-VA-BASELINE-1 v3 ON REAL SQL (the runner's SQL Server): the grant record and the live sets
    (setup\_shared\SI-SqlVaBaseline.ps1).
      R1  the schema block runs twice (idempotent; additive);
      R5  the live read finds the updater's VA2108 roles, the support signer in db_owner and its 4 signed procedures (this
          release's text, private key removed) -- the same rows Defender's VA1258 / VA2108 / VA2129 report;
      R4  the record step as dbo: what the run granted is added once; a membership taken away is marked removed by the next run;
          the live set is replaced, with its 'read' row;
      R2  the engine (si_engine + db_datawriter) and the updater (db_datawriter) cannot write either table (trigger / DENY);
      R3  the database owner can.
    The updater's user is made FOR a SQL login WITH SID = its client id's bytes, so the record step finds it by SID exactly as
    in Azure (an Entra application's TYPE = E user has that SID).
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-SqlVaBaseline.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1'))
    function script:Master([string]$Sql) {
        $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
        $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
    }
    function script:NewInvoke($Cn) {
        $global:SIPesterVaCn = $Cn
        {
            param($Sql, $Params, $Mode)
            $c = $global:SIPesterVaCn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 600
            if ($Params) { foreach ($k in $Params.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [System.DBNull]::Value } else { [string]$Params[$k] })) } }
            switch ($Mode) {
                'rows' {
                    $rd = $c.ExecuteReader(); $out = [System.Collections.Generic.List[object]]::new()
                    try { do { if ($rd.FieldCount -gt 0) { $out = [System.Collections.Generic.List[object]]::new(); while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) } } } while ($rd.NextResult()) } finally { $rd.Close() }
                    $out.ToArray()
                }
                'scalar' { $c.ExecuteScalar() }
                default { [void]$c.ExecuteNonQuery() }
            }
        }
    }
}

Describe 'REAL SQL: the grant record and the live sets (#1764, SQL-VA-BASELINE-1)' -Tag 'database' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:SetupError = $null
        try {
            $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
            $script:DbName = 'si_test_vabase_' + $tag
            $script:UpdLogin = 'si_t_vaupd_' + $tag
            $script:SupLogin = 'si_t_vasup_' + $tag
            $script:UpdCid = [guid]::NewGuid().ToString()
            $script:SupCid = [guid]::NewGuid().ToString()
            Master "CREATE DATABASE [$($script:DbName)]"
            Master ("CREATE LOGIN [{0}] WITH PASSWORD = N'P{1}!a1', SID = {2}, CHECK_POLICY = OFF" -f $script:UpdLogin, [guid]::NewGuid().ToString('N'), (Get-SIDbInitSid -ClientId $script:UpdCid))
            Master ("CREATE LOGIN [{0}] WITH PASSWORD = N'P{1}!a1', SID = {2}, CHECK_POLICY = OFF" -f $script:SupLogin, [guid]::NewGuid().ToString('N'), (Get-SIDbInitSid -ClientId $script:SupCid))
            $script:Cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $script:Cn.Open()
            $script:A = NewInvoke $script:Cn
            & $script:A "IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg');" @{} 'nonquery'
            # R1: twice
            & $script:A (Get-SISqlVaSchemaSql) @{} 'nonquery'
            & $script:A (Get-SISqlVaSchemaSql) @{} 'nonquery'
            & $script:A ("CREATE ROLE si_engine; CREATE ROLE si_updater;
                CREATE USER si_t_engine WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER si_t_engine; ALTER ROLE db_datawriter ADD MEMBER si_t_engine;
                CREATE USER [id-si-updater] FOR LOGIN [{0}];
                ALTER ROLE db_datareader ADD MEMBER [id-si-updater]; ALTER ROLE db_datawriter ADD MEMBER [id-si-updater];
                ALTER ROLE db_ddladmin ADD MEMBER [id-si-updater]; ALTER ROLE db_securityadmin ADD MEMBER [id-si-updater];
                CREATE USER [Invardia Support] FOR LOGIN [{1}];" -f $script:UpdLogin, $script:SupLogin) @{} 'nonquery'
            # the support grant as the database job makes it: the signer in db_owner, the 4 procedures signed
            foreach ($s in @(Get-SISupportGrantAdminSteps -ClientId $script:SupCid -UserName 'Invardia Support' -Level troubleshoot -Source customer -By 'pester')) { $null = & $script:A $s.Sql @{} 'scalar' }
            $script:Sql = { param($Database, $Query, $Params, $Mode) & $script:A $Query $Params $(if ($Mode -eq 'rows') { 'rows' } else { $Mode }) }
            $script:Users = { param([string[]]$Roles) @{ ($script:UpdCid.ToLowerInvariant()) = [pscustomobject]@{ Name = 'id-si-updater'; Roles = $Roles } } }
            $script:Expect = { param([string[]]$Roles) @([pscustomobject]@{ Database = $script:DbName; Component = 'updater'; Name = 'id-si-updater'; ClientId = $script:UpdCid; Roles = $Roles }) }
            $script:Record = { param([string[]]$Roles, [bool]$Signed)
                # no closure: a closure runs in a module scope of its own and does not see this file's functions
                $script:CurEx = & $script:Expect $Roles; $script:CurUs = & $script:Users $Roles; $script:CurSigned = $Signed
                $g = { param($d, $l) Get-SISqlVaGrantedItems -Database $d -Expect $script:CurEx -Users $script:CurUs -Live $l -SupportSigned $script:CurSigned }
                Invoke-SISqlVaRecordStep -Sql $script:Sql -ProDatabase $script:DbName -GrantedOf $g -Release '3.1.114' -Run ('r' + [guid]::NewGuid().ToString('N').Substring(0, 6)) -UpdaterUser 'id-si-updater' }
            $script:Active = { @(& $script:A (Get-SISqlVaActiveSql) @{ Db = $script:DbName } 'rows') }
            $script:As = {
                param([string]$User, [string]$Sql)
                & $script:A ("EXECUTE AS USER = N'{0}';" -f $User) @{} 'nonquery'
                try { & $script:A $Sql @{} 'nonquery' } finally { & $script:A 'REVERT;' @{} 'nonquery' }
            }
        } catch { $script:SetupError = (($_.Exception.Message + ' AT ' + $_.InvocationInfo.PositionMessage) -replace '\s+', ' ') }
    }
    AfterAll {
        try { $script:Cn.Dispose() } catch { }
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        try { Master "ALTER DATABASE [$($script:DbName)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:DbName)]" } catch { }
        foreach ($l in $script:UpdLogin, $script:SupLogin) { try { Master "DROP LOGIN [$l]" } catch { } }
    }

    It 'R1: the setup ran (the schema block twice, the users, the signed support grant)' { $script:SetupError | Should -BeNullOrEmpty }

    It 'R5: the live read = what Defender reports: the updater in db_ddladmin + db_securityadmin, the signer in db_owner, 4 procedures signed (this release''s text, key removed); never db_datareader' {
        $live = ConvertFrom-SISqlVaLiveRows -Rows @(& $script:A (Get-SISqlVaLiveSql) @{} 'rows')
        @($live.Members | Where-Object Name -eq 'id-si-updater' | ForEach-Object Role | Sort-Object) | Should -Be @('db_ddladmin', 'db_securityadmin')
        $sg = @($live.Members | Where-Object { $_.Role -eq 'db_owner' })
        $sg.Count | Should -Be 1; $sg[0].Type | Should -Be 'C'; $sg[0].Name | Should -BeLike 'si_support_signer_*'
        @($live.Signatures).Count | Should -Be 4
        @($live.Signatures | Where-Object { -not $_.KeyRemoved }).Count | Should -Be 0
        foreach ($n in 'Open', 'Close', 'Sweep', 'Status') {
            $x = @($live.Signatures | Where-Object Module -eq ('cfg.supportgrant' + $n.ToLowerInvariant()))[0]
            $x.Sha | Should -Be (ConvertTo-SISqlVaHex (Get-SISupportGrantProcedureSha256 -Name $n)) -Because "$n is this release's text"
            $x.Sid | Should -Be $sg[0].Sid
        }
        @($live.Members | Where-Object { $_.Name -eq 'si_t_engine' }).Count | Should -Be 0 -Because 'db_datawriter is not a VA2108 role'
    }

    It 'R4: the first run records what it granted (2 updater roles + the signer + 4 signatures) and the live set; a second run adds nothing' {
        $r = & $script:Record @('db_datareader', 'db_datawriter', 'db_ddladmin', 'db_securityadmin') $true
        ($r.Lines -join "`n") | Should -Match '7 added, 0 marked removed'
        @(& $script:Active).Count | Should -Be 7
        [int](& $script:A ("SELECT COUNT(*) FROM cfg.SqlVaLiveSet WHERE DatabaseName = N'{0}' AND Kind = N'read'" -f $script:DbName) @{} 'scalar') | Should -Be 1
        [int](& $script:A ("SELECT COUNT(*) FROM cfg.SqlVaLiveSet WHERE DatabaseName = N'{0}' AND Kind <> N'read'" -f $script:DbName) @{} 'scalar') | Should -Be 7
        $r2 = & $script:Record @('db_datareader', 'db_datawriter', 'db_ddladmin', 'db_securityadmin') $true
        ($r2.Lines -join "`n") | Should -Match '0 added, 0 marked removed'
        @(& $script:Active).Count | Should -Be 7
    }

    It 'R4: db_securityadmin taken away (signed grants on): the next run marks its row removed -- whatever path removed it; the history stays' {
        & $script:A 'ALTER ROLE db_securityadmin DROP MEMBER [id-si-updater];' @{} 'nonquery'
        $r = & $script:Record @('db_datareader', 'db_datawriter', 'db_ddladmin') $false
        ($r.Lines -join "`n") | Should -Match '0 added, 1 marked removed'
        @(& $script:Active | Where-Object { $_.RoleName -eq 'db_securityadmin' }).Count | Should -Be 0
        [int](& $script:A "SELECT COUNT(*) FROM cfg.SqlGrantRecord WHERE RoleName = N'db_securityadmin' AND RevokedUtc IS NOT NULL" @{} 'scalar') | Should -Be 1
        # the signer was not signed by THIS run but is still there: its rows stay active (never a copy of the catalog either way)
        @(& $script:Active | Where-Object { $_.Component -eq 'support-signer' }).Count | Should -Be 5
    }

    It 'R4 (NEGATIVE): a db_owner added by hand is never recorded by a run (no copy of the catalog)' {
        & $script:A 'CREATE USER si_t_rogue WITHOUT LOGIN; ALTER ROLE db_owner ADD MEMBER si_t_rogue;' @{} 'nonquery'
        $null = & $script:Record @('db_datareader', 'db_datawriter', 'db_ddladmin') $true
        [int](& $script:A "SELECT COUNT(*) FROM cfg.SqlGrantRecord WHERE PrincipalName = N'si_t_rogue'" @{} 'scalar') | Should -Be 0
        [int](& $script:A "SELECT COUNT(*) FROM cfg.SqlVaLiveSet WHERE PrincipalName = N'si_t_rogue' AND RoleName = N'db_owner'" @{} 'scalar') | Should -Be 1 -Because 'the live set shows it, so the updater sees live <> expected'
    }

    It 'R2: the engine (si_engine + db_datawriter) and the updater (db_datawriter) cannot write the grant record or the live sets' {
        foreach ($u in 'si_t_engine', 'id-si-updater') {
            { & $script:As $u "INSERT cfg.SqlGrantRecord (DatabaseName, Kind, Component, PrincipalName, PrincipalSid, PrincipalType, RoleName, Release, RunId) VALUES (N'x', N'role', N'engine', N'x', 0x01, 'E', N'db_owner', N'1', N'r');" } | Should -Throw -Because $u
            { & $script:As $u "DELETE cfg.SqlVaLiveSet;" } | Should -Throw -Because $u
            { & $script:As $u "UPDATE cfg.SqlGrantRecord SET RevokedUtc = SYSUTCDATETIME();" } | Should -Throw -Because $u
        }
        [int](& $script:A 'SELECT COUNT(*) FROM cfg.SqlGrantRecord WHERE RevokedUtc IS NULL' @{} 'scalar') | Should -BeGreaterThan 0
    }

    It 'R6 (3.1.121): an existing install -- the signer is there, the record has none, the run signs nothing: recorded only when proven' {
        # as before the record existed: no signer row in it
        & $script:A "DELETE cfg.SqlGrantRecord WHERE Component = N'support-signer';" @{} 'nonquery'
        $step = { $g = { param($d, $l) @() }
            Invoke-SISqlVaRecordStep -Sql $script:Sql -ProDatabase $script:DbName -GrantedOf $g -Release '3.1.121' -Run ('r' + [guid]::NewGuid().ToString('N').Substring(0, 6)) -UpdaterUser 'id-si-updater' -SupportTexts (Get-SISupportGrantReleasedSha256) }
        $count = { @(& $script:Active | Where-Object { $_.Component -eq 'support-signer' }).Count }
        # a foreign db_owner member (added by the test above) = nothing recorded, said
        ((& $step).Lines -join "`n") | Should -Match 'not recorded \(db_owner has another member\)'
        & $count | Should -Be 0
        & $script:A 'ALTER ROLE db_owner DROP MEMBER si_t_rogue;' @{} 'nonquery'
        # an open support session = nothing recorded
        $open = { param($d, $q, $p, $m) if ($q -match 'AS JitOpen') { return , @(@{ JitOpen = 1 }) }; & $script:A $q $p $m }
        $r = Invoke-SISqlVaRecordStep -Sql $open -ProDatabase $script:DbName -GrantedOf { param($d, $l) @() } -Run 'rjit' -SupportTexts (Get-SISupportGrantReleasedSha256)
        ($r.Lines -join "`n") | Should -Match 'not recorded \(a support session is open\)'
        & $count | Should -Be 0
        # without the released texts (an older caller) nothing is ever recorded
        $null = Invoke-SISqlVaRecordStep -Sql $script:Sql -ProDatabase $script:DbName -GrantedOf { param($d, $l) @() } -Run 'rnone'
        & $count | Should -Be 0
        # the install's own state: the signer in db_owner + its 4 signatures, once
        ((& $step).Lines -join "`n") | Should -Match 'proven to be SecurityInsight''s own -- recorded now'
        & $count | Should -Be 5
        ((& $step).Lines -join "`n") | Should -Match '0 added, 0 marked removed'
        & $count | Should -Be 5
    }
    It 'R7 (3.1.121): one procedure changed by hand: SQL Server drops its signature, so the signer is not proven' {
        $t = (Get-SISupportGrantProcedureText -Name Sweep) -replace '^CREATE PROCEDURE', 'ALTER PROCEDURE'
        & $script:A ($t + "`n-- changed by hand") @{} 'nonquery'
        & $script:A "DELETE cfg.SqlGrantRecord WHERE Component = N'support-signer';" @{} 'nonquery'
        $r = Invoke-SISqlVaRecordStep -Sql $script:Sql -ProDatabase $script:DbName -GrantedOf { param($d, $l) @() } -Run 'rchg' -SupportTexts (Get-SISupportGrantReleasedSha256)
        ($r.Lines -join "`n") | Should -Match 'not recorded \(the four support procedures are not all signed'
        @(& $script:Active | Where-Object { $_.Component -eq 'support-signer' }).Count | Should -Be 0
    }

    It 'R2: the trigger alone refuses a writer that holds no DENY (a db_datawriter user the job never named)' {
        & $script:A 'CREATE USER si_t_writer WITHOUT LOGIN; ALTER ROLE db_datawriter ADD MEMBER si_t_writer;' @{} 'nonquery'
        { & $script:As 'si_t_writer' "DELETE cfg.SqlGrantRecord;" } | Should -Throw '*written by the database setup job only*'
    }
}
