#Requires -Version 7.2
<#
    #1637 (framework PRIVATE-SUPPORT-READ-1 v2; owner decisions 15f4b90b + 48ae1150) -- THE DATABASE SIDE OF THE SUPPORT READ
    (setup\_shared\SI-SupportReadSql.ps1, run by caj-si-dbinit):
      * the ten views (the nine support views + the job's own install values, framework point 10): one base schema's tables each, explicit columns, no JSON / free-text / person column, non-identity CIs
        only, the last-N limit inside the view; the signed pack names exactly these views with their SHA-256;
      * the rights: exactly SELECT on the ten views, EXECUTE on the journal procedure, VIEW DEFINITION; DENY on SI's schemas;
        nothing else -- and the read-back refuses anything more;
      * the job's step (Invoke-SIDbInitSupportRead) in order, a view whose base table is missing left out (partial), never a
        throw; the database setup job's input and its step outside the verdict;
      * ON REAL SQL (the runner's SQL Server, 2022: ledger tables): the whole deploy on SI's own schema, then AS THE READ
        IDENTITY: the helper's job-start re-check passes, every pack view hashes to its viewSha256, every view reads, a base
        table read and a journal write are refused by SQL; the ledger refuses an UPDATE; a second run changes nothing; an extra
        grant fails the read-back.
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
    . (Join-Path $script:Root 'engine\_shared\vendor\support-query\SupportQuery.ps1')
    . (Join-Path $script:Root 'setup\_shared\SI-SupportReadSql.ps1')
    . (Join-Path $script:Root 'setup\_shared\SI-DbInitJob.ps1')
    . (Join-Path $script:Root 'engine\support-query\SI-SupportQueryJob.ps1')
    $script:Views = @(Get-SISupportReadViews)
    $script:PackPath = Join-Path $script:Root 'engine\support-query\si-support-query-pack.json'
    $script:Pack = Read-SupportQueryPack -Path $script:PackPath -Sha256 ((Get-FileHash -LiteralPath $script:PackPath -Algorithm SHA256).Hash.ToLowerInvariant())
    $script:Cid = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0'
    # the ENGINE identity's client id (its user's SID): the read-back checks that user is a member of si_engine
    $script:EngCid = '1a2b3c4d-5e6f-7081-92a3-b4c5d6e7f809'
    # the output columns of a view: the outer SELECT's list (x.col / alias)
    function script:Get-ViewColumns([string]$Text) {
        $body = ($Text -split "`n", 3)[2]
        $sel = [regex]::Match($body, '(?s)\ASELECT\s+(.*?)\s+FROM\s').Groups[1].Value
        @($sel -split ',' | ForEach-Object { $c = $_.Trim(); if ($c -match '\sAS\s+(\w+)\s*$') { $Matches[1] } elseif ($c -match '\.(\w+)\s*$') { $Matches[1] } else { $c } })
    }
}

Describe 'the ten views of sisupportread' {
    It 'are the nine the owner approved and the install view, in the read schema, each one CREATE OR ALTER VIEW batch' {
        @($script:Views | ForEach-Object Name) | Should -Be @('asset_byname', 'asset_sourcecounts', 'vuln_byasset', 'vuln_bycve', 'collection_lastruns', 'datahealth_current', 'run_last', 'finding_byasset', 'vuln_bycve_export', 'v_support_query_install')
        foreach ($v in $script:Views) { $v.Text | Should -Match ('\ACREATE OR ALTER VIEW \[sisupportread\]\.\[{0}\]\nAS\n' -f $v.Name) -Because $v.Name }
    }
    It 'read ONE base schema''s TABLES only (each named in Sources), never a view, function or another schema' {
        foreach ($v in $script:Views) {
            $refs = @([regex]::Matches($v.Text, '(?i)\b(FROM|JOIN|APPLY)\s+(\w+)\.(\w+)') | ForEach-Object { '{0}.{1}' -f $_.Groups[2].Value, $_.Groups[3].Value } | Select-Object -Unique)
            $refs.Count | Should -BeGreaterThan 0 -Because $v.Name
            # the install view's ONE catalog read: its own DENY gate (sys.database_permissions)
            $refs = @($refs | Where-Object { -not ($v.Name -eq 'v_support_query_install' -and $_ -eq 'sys.database_permissions') })
            foreach ($r in $refs) { @($v.Sources) | Should -Contain $r -Because "$($v.Name) reads $r" }
            @($v.Sources | ForEach-Object { ($_ -split '\.')[0] } | Select-Object -Unique).Count | Should -Be 1 -Because "$($v.Name) reads one base schema"
            $v.Text | Should -Not -Match '(?i)\bsidata\.v[A-Z]|\bcfg\.v[A-Z]|\bdbo\.|OPENJSON|\bfn_' -Because "$($v.Name) calls no view or function"
        }
    }
    It 'hold no JSON, free-text or person column (point 3 c-e; the left-out list of the design)' {
        $never = 'DocJson', 'SummaryJson', 'DetailJson', 'Owner', 'OwnerSource', 'PrimaryUser', 'Manager', 'Upn', 'DisplayName', 'IpAddress', 'Hostname',
                 'ExemptionReason', 'RequestedBy', 'CancelledBy', 'StopReason', 'Note', 'Error', 'RetryReason', 'Reason', 'Detail', 'Title', 'DetectedBy',
                 'RiskFactors', 'TierReason', 'AssetId', 'CmdbName', 'TicketCloseReason'
        foreach ($v in $script:Views) { foreach ($n in $never) { $v.Text | Should -Not -Match ('\.\b{0}\b' -f $n) -Because "$($v.Name) never reads $n" } }
    }
    It 'show non-identity CIs only (device, cloud_resource, public_ip -- point (a): device and asset names stay)' {
        foreach ($v in @($script:Views | Where-Object { $_.Sources -contains 'sidata.CiPub' })) {
            $v.Text | Should -Match "c\.Class IN \(N'device', N'cloud_resource', N'public_ip'\)" -Because $v.Name
            $v.Text | Should -Not -Match "N'identity'" -Because $v.Name
        }
        ($script:Views | Where-Object Name -eq 'asset_byname').Text | Should -Match "l\.RecordType IN \(N'device', N'azure_resource', N'child_resource', N'cmdb_ci', N'public_ip'\)" -Because 'a link to an identity record is never shown'
    }
    It 'carry their last-N limit inside the view (point 3 f); only the export view has none' {
        $want = @{ asset_byname = 50; asset_sourcecounts = 200; vuln_byasset = 500; vuln_bycve = 200; collection_lastruns = 200; datahealth_current = 200; run_last = 500; finding_byasset = 500 }
        foreach ($k in $want.Keys) { ($script:Views | Where-Object Name -eq $k).Text | Should -Match ('rn <= {0}\b' -f $want[$k]) -Because $k }
        ($script:Views | Where-Object Name -eq 'vuln_bycve_export').Text | Should -Not -Match 'rn <='
        ($script:Views | Where-Object Name -eq 'run_last').Text | Should -Match 'TOP \(10\)' -Because 'the newest 10 runs'
    }
    It 'the signed pack names exactly these views, each with the SHA-256 of the text shipped here, and only columns the view has' {
        $byName = @{}; foreach ($v in $script:Views) { $byName[$v.Name] = $v }
        @($script:Pack.queries | ForEach-Object { $_.view } | Sort-Object -Unique) | Should -Be @($script:Views.Name | Sort-Object)
        foreach ($q in $script:Pack.queries) {
            $q.viewSha256 | Should -BeExactly (Get-SupportQueryViewHash -Definition $byName[$q.view].Text) -Because $q.name
            $cols = Get-ViewColumns $byName[$q.view].Text
            foreach ($c in @($q.columns | Where-Object { $_ })) { $cols | Should -Contain $c -Because "$($q.name): $c" }
            foreach ($w in @($q.where | Where-Object { $_ })) { $cols | Should -Contain $w.column -Because "$($q.name) filters on $($w.column)" }
        }
        @($script:Pack.queries | ForEach-Object name) | Should -Be @('asset.byName', 'asset.sourceCounts', 'vuln.byAsset', 'vuln.byCve', 'collection.lastRuns', 'datahealth.current', 'run.last', 'finding.byAsset', 'vuln.byCveExport', 'install.current')
        @($script:Pack.queries | Where-Object { $_.export -eq $true } | ForEach-Object view) | Should -Be @('vuln_bycve_export')
    }
}

Describe 'the rights: exactly the approved list' {
    It 'grants SELECT per view, EXECUTE on the journal procedure, VIEW DEFINITION, and DENYs SI''s schemas -- no other statement' {
        $g = Get-SISupportReadGrantSql -Views @('asset_byname', 'run_last')
        $lines = @($g -split "`n")
        $lines | Should -Be @(
            'GRANT SELECT ON OBJECT::[sisupportread].[asset_byname] TO [id-si-support-read];'
            'GRANT SELECT ON OBJECT::[sisupportread].[run_last] TO [id-si-support-read];'
            'GRANT EXECUTE ON OBJECT::[sisupportread].[usp_SupportQueryJournal] TO [id-si-support-read];'
            'GRANT VIEW DEFINITION TO [id-si-support-read];'
            "IF SCHEMA_ID(N'sidata') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES, TAKE OWNERSHIP ON SCHEMA::[sidata] TO [id-si-support-read];"
            "IF SCHEMA_ID(N'cfg') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES, TAKE OWNERSHIP ON SCHEMA::[cfg] TO [id-si-support-read];"
            "IF SCHEMA_ID(N'vuln') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES, TAKE OWNERSHIP ON SCHEMA::[vuln] TO [id-si-support-read];"
            "IF SCHEMA_ID(N'cmdbsync') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES, TAKE OWNERSHIP ON SCHEMA::[cmdbsync] TO [id-si-support-read];"
            "IF SCHEMA_ID(N'snowstage') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES, TAKE OWNERSHIP ON SCHEMA::[snowstage] TO [id-si-support-read];"
            "IF SCHEMA_ID(N'si') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES, TAKE OWNERSHIP ON SCHEMA::[si] TO [id-si-support-read];")
        $g | Should -Not -Match '(?i)db_|ALTER ROLE|CONTROL|SCHEMA::\[sisupportread\]' -Because 'no role, no schema-wide grant on the read schema (it holds the audit view too)'
        { Get-SISupportReadGrantSql -Views @('x]; DROP TABLE y;--') } | Should -Throw
    }
    It 'the user by its client id: no role, made only when no user has that SID; another name or SID stops it' {
        $u = Get-SISupportReadUserSql -ClientId $script:Cid
        $u | Should -Match ([regex]::Escape("EXEC (N'CREATE USER [id-si-support-read] WITH SID = {0}, TYPE = E')" -f (Get-SIDbInitSid -ClientId $script:Cid)))
        $u | Should -Match 'THROW 51901'; $u | Should -Match 'THROW 51902'
        $u | Should -Not -Match '(?i)ALTER ROLE|sp_addrolemember|GRANT'
        { Get-SISupportReadUserSql -ClientId 'not-a-guid' } | Should -Throw
    }
    It 'the read-back accepts exactly the expected set; a missing or an extra right is named' {
        $want = Get-SISupportReadExpectedPermissions -Views @('run_last') -Schemas @('cfg')
        $want | Should -Contain 'DATABASE|GRANT|CONNECT|'; $want | Should -Contain 'DATABASE|GRANT|VIEW DEFINITION|'
        $want | Should -Contain 'OBJECT_OR_COLUMN|GRANT|SELECT|sisupportread.run_last'; $want | Should -Contain 'OBJECT_OR_COLUMN|GRANT|EXECUTE|sisupportread.usp_SupportQueryJournal'
        @($want | Where-Object { $_ -like 'SCHEMA|DENY|*|cfg' }).Count | Should -Be 8
        (Test-SISupportReadPermissions -Have $want -Want $want).Ok | Should -BeTrue
        $r = Test-SISupportReadPermissions -Have (@($want) + 'OBJECT_OR_COLUMN|GRANT|SELECT|sidata.Ci' + 'role|db_datareader') -Want $want
        $r.Ok | Should -BeFalse; @($r.Extra) | Should -Contain 'OBJECT_OR_COLUMN|GRANT|SELECT|SIDATA.CI'; @($r.Extra) | Should -Contain 'ROLE|DB_DATAREADER'
        $r2 = Test-SISupportReadPermissions -Have @($want | Where-Object { $_ -notlike '*VIEW DEFINITION*' }) -Want $want
        $r2.Ok | Should -BeFalse; @($r2.Missing) | Should -Contain 'DATABASE|GRANT|VIEW DEFINITION|'
    }
}

# THE OFFLINE READ-BACK TESTS BELOW ARE SELF-CONSISTENT BY CONSTRUCTION: the fake database answers what a correct install
# answers (built from the same functions the step uses), so they prove the step's ORDER, its partial / failed states and that
# it never throws -- not that SQL Server agrees. THE PROOF is the real-SQL Describe at the end (the runner's SQL Server).
Describe 'the database setup job''s step' {
    BeforeAll {
        # a fake database: records every statement; answers the read-backs as a correct install would
        function script:New-FakeDb([string[]]$MissingTables = @(), [switch]$ExtraRight, [switch]$Throw, [string]$EngineDenied = 'DELETE,INSERT,UPDATE', [int]$EngineMember = 1) {
            $st = @{ Sent = (New-Object System.Collections.Generic.List[string]); Missing = $MissingTables; Extra = [bool]$ExtraRight; Throw = [bool]$Throw; EngineDenied = $EngineDenied; EngineMember = $EngineMember }
            $st.Seam = {
                param([string]$Database, [string]$Query, $Params, [string]$Mode)
                $st = $script:FakeDb
                if ($st.Throw) { throw 'Login failed for user (test)' }
                $st.Sent.Add($Query)
                if ($Mode -ne 'rows') { return }
                $views = @(Get-SISupportReadViews)
                $made = @($views | Where-Object { $st.Sent -contains $_.Text })
                if ($Query -match '\bAS Denied\b') { $script:DenyQuery = $Query; return , @(@{ Obj = 'SupportQueryInstall'; Role = 1; Denied = $st.EngineDenied; Member = $st.EngineMember }) }
                if ($Query -match 'FROM sys\.schemas WHERE name IN') { return , @(@('sidata', 'cfg', 'vuln', 'cmdbsync', 'snowstage', 'si') | ForEach-Object { @{ Name = $_ } }) }
                if ($Query -match 'AS There UNION ALL|^SET NOCOUNT ON; SELECT N''') { return , @(@($views | ForEach-Object { $_.Sources } | Select-Object -Unique) | ForEach-Object { @{ Name = $_; There = $(if ($st.Missing -contains $_) { 0 } else { 1 }) } }) }
                if ($Query -match "o\.type = 'V' AND o\.name <>") { return , @($made | ForEach-Object { @{ Name = $_.Name } }) }
                if ($Query -match 'AS ReadSchemaOwner') {
                    $rows = @(@{ ReadSchema = 'sisupportread'; BaseSchema = 'cfg'; ReadSchemaOwner = 'dbo'; BaseOwnerName = 'dbo'; ObjectName = 'usp_SupportQueryJournal'; ObjectType = 'P '; OwnerName = 'dbo'; ExecuteAsPrincipalId = -2; Definition = (Get-SupportQueryJournalProcedureText -Product 'si' -BaseSchema 'cfg') }
                              @{ ReadSchema = 'sisupportread'; BaseSchema = 'cfg'; ReadSchemaOwner = 'dbo'; BaseOwnerName = 'dbo'; ObjectName = 'SupportQueryAuditVisible'; ObjectType = 'V '; OwnerName = 'dbo'; ExecuteAsPrincipalId = $null; Definition = (Get-SupportQueryAuditViewText -Product 'si' -BaseSchema 'cfg' -ReaderPrincipal 'id-si-support-read') })
                    foreach ($v in $made) { $rows += @{ ReadSchema = 'sisupportread'; BaseSchema = 'cfg'; ReadSchemaOwner = 'dbo'; BaseOwnerName = 'dbo'; ObjectName = $v.Name; ObjectType = 'V '; OwnerName = 'dbo'; ExecuteAsPrincipalId = $null; Definition = $v.Text.Replace('CREATE OR ALTER VIEW', 'CREATE   VIEW') } }
                    return , $rows
                }
                if ($Query -match 'ReferencedType') { return , @() }
                if ($Query -match 'AS OwnerName' -and $Query -match 'AS SchemaName') { return , @(@('sisupportread', 'cfg', 'sidata') | ForEach-Object { @{ SchemaName = $_; OwnerName = 'dbo' } }) }
                if ($Query -match '\bAS Line\b') { return , @(foreach ($l in (Get-SupportQueryJournalTableShape)) { @{ Line = $l } }) }
                if ($Query -match '\bAS Item\b') {
                    $have = @(Get-SISupportReadExpectedPermissions -Views @($made | ForEach-Object Name) -Schemas @('sidata', 'cfg', 'vuln', 'cmdbsync', 'snowstage', 'si'))
                    if ($st.Extra) { $have += 'role|db_datareader' }
                    return , @($have | ForEach-Object { @{ Item = $_ } })
                }
                # the journal tables' shape: exactly the helper's
                return , @(foreach ($l in (Get-SupportQueryJournalTableShape)) { @{ Line = $l } })
            }
            $script:FakeDb = $st
            $st
        }
    }
    It 'makes the user, the journal VERBATIM, the views, then the rights -- in that order -- and reads back ok' {
        $db = New-FakeDb
        $r = Invoke-SIDbInitSupportRead -Sql $db.Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $r.State | Should -Be 'ok' -Because ($r.Lines -join ' | ')
        $r.Views | Should -Be 10
        $sent = @($db.Sent)
        $iUser = [array]::IndexOf($sent, ("SET LOCK_TIMEOUT 30000;`n" + (Get-SISupportReadUserSql -ClientId $script:Cid)))
        $batches = @(Split-SISupportReadBatches -Script (Get-SupportQueryJournalSql -Product 'si' -BaseSchema 'cfg' -ReaderPrincipal 'id-si-support-read'))
        $iJournal = [array]::IndexOf($sent, $batches[0])
        foreach ($b in $batches) { $sent | Should -Contain $b -Because 'the helper''s journal is deployed verbatim' }
        $iView = [array]::IndexOf($sent, $script:Views[0].Text)
        $iGrant = [array]::IndexOf($sent, ("SET LOCK_TIMEOUT 30000;`n" + (Get-SISupportReadGrantSql -Views @($script:Views.Name))))
        $iUser | Should -BeGreaterOrEqual 0; $iUser | Should -BeLessThan $iJournal; $iJournal | Should -BeLessThan $iView; $iView | Should -BeLessThan $iGrant
        @($sent | Where-Object { $_ -match '(?i)\bDROP\b|\bREVOKE\b|ALTER ROLE' }).Count | Should -Be 0 -Because 'nothing is ever removed'
    }
    It 'a view whose base table is not there yet is left out and said (partial); only the views that exist are granted' {
        $db = New-FakeDb -MissingTables @('sidata.CollectionLeftOut')
        $r = Invoke-SIDbInitSupportRead -Sql $db.Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $r.State | Should -Be 'partial'
        $r.Views | Should -Be 9
        @($r.Lines) -join "`n" | Should -Match 'collection_lastruns is left out for now'
        @($db.Sent) | Should -Not -Contain ($script:Views | Where-Object Name -eq 'collection_lastruns').Text
        @($db.Sent | Where-Object { $_ -match 'collection_lastruns\] TO' }).Count | Should -Be 0
    }
    It 'more rights than the approved list fail the read-back (said, never removed); a failure never throws' {
        $r = Invoke-SIDbInitSupportRead -Sql (New-FakeDb -ExtraRight).Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $r.State | Should -Be 'failed'; $r.Why | Should -Match 'more than the approved list: ROLE\|DB_DATAREADER'
        $r2 = Invoke-SIDbInitSupportRead -Sql (New-FakeDb -Throw).Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $r2.State | Should -Be 'failed'; $r2.Why | Should -Match 'Login failed'
    }
    It 'the read-back checks the ENGINE is denied every write to the install view''s one source (cfg.SupportQueryInstall)' {
        $r = Invoke-SIDbInitSupportRead -Sql (New-FakeDb -EngineDenied 'DELETE,INSERT').Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $r.State | Should -Be 'failed'
        $r.Why | Should -Match 'the engine role may write cfg\.SupportQueryInstall \(DENY INSERT, UPDATE, DELETE is not all there: DELETE,INSERT\)'
        @(Test-SISupportReadEngineDenies -Rows @(@{ Obj = 'SupportQueryInstall'; Role = 0; Denied = ''; Member = 1 })) | Should -Match 'si_engine is not there'
        @(Test-SISupportReadEngineDenies -Rows @(@{ Obj = 'SupportQueryInstall'; Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = 1 })).Count | Should -Be 0
        # the view reads ONLY the updater's row (never cfg.InstallState, which the engine may write; cfg.SupportConsent keeps its own use)
        $iv = ($script:Views | Where-Object Name -eq 'v_support_query_install')
        @($iv.Sources) | Should -Be @('cfg.SupportQueryInstall')
        $iv.Text | Should -Not -Match 'InstallState|SupportConsent'
        $iv.Text | Should -Match 'q\.SupportLevel\) AS supportLevel'
        (Get-SISupportReadEngineDenySql) | Should -Match "o\.name = N'SupportQueryInstall'"
        # the engine's own grant script denies them
        . (Join-Path $script:Root 'engine\pro-settings\SI-EngineGrants.ps1')
        $g = Get-SIEngineGrantSql
        foreach ($o in 'cfg.SupportConsent', 'cfg.SupportQueryInstall') { $g | Should -Match ([regex]::Escape("DENY INSERT, UPDATE, DELETE ON OBJECT::$o")) -Because $o }
    }
    It 'the read-back checks the ENGINE IDENTITY (by its client id) is a member of si_engine -- a DENY holds only the role''s members' {
        $null = Invoke-SIDbInitSupportRead -Sql (New-FakeDb).Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $sid = '0x' + ((([guid]$script:EngCid).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
        $script:DenyQuery | Should -Match ([regex]::Escape("IS_ROLEMEMBER(N'si_engine', dp.name), 0) FROM sys.database_principals AS dp WHERE dp.sid = $sid"))
        $r = Invoke-SIDbInitSupportRead -Sql (New-FakeDb -EngineMember 0).Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid
        $r.State | Should -Be 'failed'; $r.Why | Should -Match 'NOT a member of si_engine'
        (Invoke-SIDbInitSupportRead -Sql (New-FakeDb -EngineMember -1).Seam -Database 'sqldb-si-pro' -ClientId $script:Cid -EngineClientId $script:EngCid).Why | Should -Match 'has no user here'
        @(Test-SISupportReadEngineDenies -Rows @(@{ Obj = 'SupportQueryInstall'; Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = -2 })) | Should -Match 'was not named'
        (Get-SISupportReadEngineDenySql) | Should -Match '-2 AS Member' -Because 'no client id given: nothing to look up'
        # the database setup job names its engine principal to it (one line, step 3f)
        [IO.File]::ReadAllText((Join-Path $script:Root 'setup\_shared\SI-DbInitJob.ps1')) | Should -Match ([regex]::Escape("-EngineClientId ([string](@(@(Get-SIDbInitProp `$in @('Principals')) | Where-Object { `$_ -and [string]`$_.Component -eq 'engine' })[0]).ClientId)"))
        # the view itself returns NO ROW unless the three DENYs are there (the job then refuses on its own)
        $iv = ($script:Views | Where-Object Name -eq 'v_support_query_install').Text
        $iv | Should -Match ([regex]::Escape("WHERE 3 = (SELECT COUNT(DISTINCT p.permission_name) FROM sys.database_permissions AS p"))
        $iv | Should -Match ([regex]::Escape("p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE')"))
    }
    It 'the job''s input: SI_DBINIT_SUPPORT_READ is a client id or said; the run passes it through; its row is short JSON' {
        $p = '[{"component":"engine","name":"id-si-engine","clientId":"11111111-1111-1111-1111-111111111111"}]'
        $i = Read-SIDbInitInput -Env @{ SI_DBINIT_SERVER = 'server.database.windows.net'; SI_DBINIT_PRINCIPALS = $p; SI_DBINIT_SUPPORT_READ = $script:Cid }
        $i.Ok | Should -BeTrue; $i.SupportRead | Should -Be $script:Cid; $i.SupportReadNote | Should -BeNullOrEmpty
        $j = Read-SIDbInitInput -Env @{ SI_DBINIT_SERVER = 'server.database.windows.net'; SI_DBINIT_PRINCIPALS = $p; SI_DBINIT_SUPPORT_READ = 'nope' }
        $j.Ok | Should -BeTrue -Because 'a bad value is said, never a refused run'; $j.SupportRead | Should -Be ''; $j.SupportReadNote | Should -Match 'not a client id'
        (Read-SIDbInitInput -Env @{ SI_DBINIT_SERVER = 'server.database.windows.net'; SI_DBINIT_PRINCIPALS = $p }).SupportRead | Should -Be ''
        $src = [IO.File]::ReadAllText((Join-Path $script:Root 'setup\_shared\SI-DbInitJob.ps1'))
        $src | Should -Match 'SQLLP_REASON\|SUPPORT_READ\)\$'
        $src | Should -Match '(?s)# 3f\. #1637.*NEVER part of.*Invoke-SIDbInitSupportRead.*# 4\. THE READ-BACK'
        $v = New-SISupportReadRecordValue -State 'partial' -Run 'abc' -Views 8 -Why ('x' * 600)
        $v.Length | Should -BeLessOrEqual 400; ($v | ConvertFrom-Json).state | Should -Be 'partial'
    }
    It 'the template job of the database setup job is never caj-si-support-query (its pull identity is the read identity)' {
        $mk = { param($n, $pull) [pscustomobject]@{ name = $n; location = 'westeurope'; tags = @{}; properties = [pscustomobject]@{ environmentId = '/e'; configuration = [pscustomobject]@{ registries = @([pscustomobject]@{ server = 'acr.azurecr.io'; identity = $pull }) }; template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'acr.azurecr.io/si-orchestrator:3.1.90'; env = @() }) } } } }
        $t = Get-SIDbInitTemplateJob -Jobs @((& $mk 'caj-si-support-query' '/subscriptions/s/resourceGroups/r/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-support-read'))
        $t.Ok | Should -BeFalse
        $t2 = Get-SIDbInitTemplateJob -Jobs @((& $mk 'caj-si-support-query' '/subscriptions/s/resourceGroups/r/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-support-read'), (& $mk 'caj-si-identity' '/subscriptions/s/resourceGroups/r/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-engine'))
        $t2.Name | Should -Be 'caj-si-identity'
    }
}

Describe 'on real SQL: the deploy, then the read identity' {
    BeforeAll {
        if (-not $env:SI_TEST_LOCALSQL) { return }
        . (Join-Path $script:Root 'engine\pro-settings\SI-ProSchema.ps1')
        $script:Base = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        function script:Invoke-On([string]$Db, [string]$Sql, [string]$Login = '', [string]$Password = '', [switch]$Rows) {
            $cs = if ($Login) { "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;User ID=$Login;Password=$Password;TrustServerCertificate=True;Connection Timeout=30;Pooling=false" } else { "$($script:Base);Database=$Db" }
            $c = [System.Data.SqlClient.SqlConnection]::new($cs); $c.Open()
            try {
                $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 600
                if (-not $Rows) { [void]$cmd.ExecuteNonQuery(); return }
                $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                try { do { $out.Clear(); while ($rd.Read()) { $h = @{}; for ($k = 0; $k -lt $rd.FieldCount; $k++) { $h[$rd.GetName($k)] = $(if ($rd.IsDBNull($k)) { $null } else { $rd.GetValue($k) }) }; $out.Add($h) } } while ($rd.NextResult()) } finally { $rd.Close() }
                , $out.ToArray()
            } finally { $c.Dispose() }
        }
        $script:Ver = [int](@(Invoke-On 'master' "SELECT CONVERT(int, SERVERPROPERTY('ProductMajorVersion')) AS V" -Rows)[0].V)
        $script:DbName = 'sisq_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:Pw = 'Sq!' + [guid]::NewGuid().ToString('N') + 'aA1'
        # the read identity's login + user share the name and the SID of its client id (an Entra identity's user does)
        $sid = Get-SIDbInitSid -ClientId $script:Cid
        Invoke-On 'master' ("IF SUSER_ID(N'id-si-support-read') IS NOT NULL DROP LOGIN [id-si-support-read]; CREATE LOGIN [id-si-support-read] WITH PASSWORD = N'{0}', SID = {1}, CHECK_POLICY = OFF; CREATE DATABASE [{2}];" -f $script:Pw, $sid, $script:DbName)
        foreach ($f in Get-SIProSchemaFileList) {
            $text = [IO.File]::ReadAllText((Join-Path $script:Root $f.File))
            foreach ($b in @(Split-SIProSchemaBatches -Sql $text -Split $f.Split)) { Invoke-On $script:DbName $b }
        }
        Invoke-On $script:DbName "IF OBJECT_ID(N'sidata.PublishedCopyEnsureAll') IS NOT NULL EXEC sidata.PublishedCopyEnsureAll; CREATE USER [id-si-support-read] FOR LOGIN [id-si-support-read];"
        # an ENGINE identity, with exactly the engine role the database setup job gives (engine\pro-settings\SI-EngineGrants.ps1)
        . (Join-Path $script:Root 'engine\pro-settings\SI-EngineGrants.ps1')
        Invoke-On 'master' ("IF SUSER_ID(N'probe_engine') IS NOT NULL DROP LOGIN [probe_engine]; CREATE LOGIN [probe_engine] WITH PASSWORD = N'{0}', SID = {1}, CHECK_POLICY = OFF;" -f $script:Pw, (Get-SIDbInitSid -ClientId $script:EngCid))
        Invoke-On $script:DbName 'CREATE USER [probe_engine] FOR LOGIN [probe_engine];'
        Invoke-On $script:DbName (Get-SIEngineGrantSql -UserName 'probe_engine')
        $script:Seam = { param([string]$Database, [string]$Query, $Params, [string]$Mode)
            $c = [System.Data.SqlClient.SqlConnection]::new("$($script:Base);Database=$Database"); $c.Open()
            try {
                $cmd = $c.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 600
                if ($Params) { foreach ($k in @($Params.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [DBNull]::Value } else { $Params[$k] })) } }
                if ($Mode -ne 'rows') { [void]$cmd.ExecuteNonQuery(); return }
                $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                try { do { $out.Clear(); while ($rd.Read()) { $h = @{}; for ($k = 0; $k -lt $rd.FieldCount; $k++) { $h[$rd.GetName($k)] = $(if ($rd.IsDBNull($k)) { $null } else { $rd.GetValue($k) }) }; $out.Add($h) } } while ($rd.NextResult()) } finally { $rd.Close() }
                , $out.ToArray()
            } finally { $c.Dispose() }
        }
        $script:First = Invoke-SIDbInitSupportRead -Sql $script:Seam -Database $script:DbName -ClientId $script:Cid -EngineClientId $script:EngCid
    }
    AfterAll {
        if (-not $env:SI_TEST_LOCALSQL -or -not $script:DbName) { return }
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        try { Invoke-On 'master' ("IF DB_ID(N'{0}') IS NOT NULL BEGIN ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}]; END; IF SUSER_ID(N'id-si-support-read') IS NOT NULL DROP LOGIN [id-si-support-read]; IF SUSER_ID(N'probe_engine') IS NOT NULL DROP LOGIN [probe_engine];" -f $script:DbName) } catch { }
    }
    It 'ON REAL SQL (A-M2): the wake state''s DENY check -- held with the engine grants; a role, schema or right that could lift it is named' -Skip:(-not $script:HasSql) {
        . (Join-Path $script:Root 'setup\_shared\SI-UpdaterWakeSetup.ps1')
        $q = Get-SIUpdaterWakeDenySql -EngineClientId $script:EngCid
        @(Test-SIUpdaterWakeDenies -Rows @(& { $rr = Invoke-On $script:DbName $q -Rows; $rr })) | Should -BeNullOrEmpty
        try {
            Invoke-On $script:DbName 'ALTER ROLE db_ddladmin ADD MEMBER [probe_engine];'
            @(Test-SIUpdaterWakeDenies -Rows @(& { $rr = Invoke-On $script:DbName $q -Rows; $rr })) -join ';' | Should -Match 'could lift the DENY: member of db_ddladmin'
        } finally { Invoke-On $script:DbName 'ALTER ROLE db_ddladmin DROP MEMBER [probe_engine];' }
        try {
            Invoke-On $script:DbName 'GRANT ALTER ON SCHEMA::cfg TO si_engine;'
            @(Test-SIUpdaterWakeDenies -Rows @(& { $rr = Invoke-On $script:DbName $q -Rows; $rr })) -join ';' | Should -Match 'holds ALTER on schema cfg'
        } finally { Invoke-On $script:DbName 'REVOKE ALTER ON SCHEMA::cfg FROM si_engine;' }
        try {
            Invoke-On $script:DbName "EXEC (N'CREATE PROCEDURE cfg.ProbeWakeWrite AS UPDATE cfg.UpdaterWakeState SET Value = N''x'''); GRANT EXECUTE ON OBJECT::cfg.ProbeWakeWrite TO si_engine;"
            @(Test-SIUpdaterWakeDenies -Rows @(& { $rr = Invoke-On $script:DbName $q -Rows; $rr })) -join ';' | Should -Match 'may run cfg\.ProbeWakeWrite'
        } finally { Invoke-On $script:DbName "IF OBJECT_ID(N'cfg.ProbeWakeWrite') IS NOT NULL DROP PROCEDURE cfg.ProbeWakeWrite;" }
        # L-c: the trigger that keeps the engine off the updater's own cfg.InstallState rows must be there and on
        try {
            Invoke-On $script:DbName 'DISABLE TRIGGER cfg.TR_InstallState_UpdaterRows ON cfg.InstallState;'
            @(Test-SIUpdaterWakeDenies -Rows @(& { $rr = Invoke-On $script:DbName $q -Rows; $rr })) -join ';' | Should -Match 'TR_InstallState_UpdaterRows is missing or disabled'
        } finally { Invoke-On $script:DbName 'ENABLE TRIGGER cfg.TR_InstallState_UpdaterRows ON cfg.InstallState;' }
        @(Test-SIUpdaterWakeDenies -Rows @(& { $rr = Invoke-On $script:DbName $q -Rows; $rr })) | Should -BeNullOrEmpty -Because 'back as the engine grants leave it'
    }
    It 'ON REAL SQL (L-a): a table an earlier 3.1.91 build made (the short name list) takes the new names after the schema runs again -- additive, repeatable' -Skip:(-not $script:HasSql) {
        Invoke-On $script:DbName "DELETE FROM cfg.UpdaterWakeState WHERE Name IN (N'UpdaterRelease', N'EngineJobGrants'); IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name = 'CK_UpdaterWakeState_Names') ALTER TABLE cfg.UpdaterWakeState DROP CONSTRAINT CK_UpdaterWakeState_Names; ALTER TABLE cfg.UpdaterWakeState DROP CONSTRAINT CK_UpdaterWakeState_Name; ALTER TABLE cfg.UpdaterWakeState ADD CONSTRAINT CK_UpdaterWakeState_Name CHECK (Name IN (N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions'));"
        { Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'UpdaterRelease', N'x', N'probe')" } | Should -Throw
        $all = Split-SIProSchemaBatches -Sql ([IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql'))) -Split 'blank'
        $mig = @($all | Where-Object { $_ -match 'NOCHECK CONSTRAINT CK_UpdaterWakeState_Name;|ADD CONSTRAINT CK_UpdaterWakeState_Names ' -and $_ -match "NOT LIKE '%UpdaterRelease%'" })
        $mig.Count | Should -Be 2
        foreach ($round in 1, 2) { foreach ($b in $mig) { Invoke-On $script:DbName $b } }
        Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'UpdaterRelease', N'x', N'probe'); DELETE FROM cfg.UpdaterWakeState WHERE Name = N'UpdaterRelease';"
        { Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'SomethingElse', N'x', N'probe')" } | Should -Throw -Because 'the full list still holds'
    }
    It 'ON REAL SQL: a run''s own record of its direct starts -- empty from its first save, each start added, none to a run that ended; the report reads it' -Skip:(-not $script:HasSql) {
        . (Join-Path $script:Root 'engine\_shared\SI-WakeSend.ps1'); . (Join-Path $script:Root 'setup\_shared\SI-WakeReport.ps1')
        Invoke-On $script:DbName "INSERT cfg.FlowRun (FlowRunId, FlowId, Day, Trg, State, StartedUtc, DirectStarts) VALUES (N'probe-ds', N'daily', N'2099-01-01', N'schedule', N'Running', DATEADD(YEAR, 5, SYSUTCDATETIME()), N'');"
        try {
            foreach ($t in 'updater@2026-12-15T10:00:00Z;', 'index-build@2026-12-15T11:00:00Z;') { Invoke-On $script:DbName ("DECLARE @Mark nvarchar(120) = N'$t'; " + (Get-SIDirectStartMarkSql)) }
            $get = { [string](@(Invoke-On $script:DbName "SELECT DirectStarts AS Value FROM cfg.FlowRun WHERE FlowRunId = N'probe-ds'" -Rows)[0].Value) }
            & $get | Should -Be 'updater@2026-12-15T10:00:00Z;index-build@2026-12-15T11:00:00Z;'
            Invoke-On $script:DbName "UPDATE cfg.FlowRun SET State = N'Succeeded', EndedUtc = DATEADD(YEAR, 6, SYSUTCDATETIME()) WHERE FlowRunId = N'probe-ds'"
            Invoke-On $script:DbName ("DECLARE @Mark nvarchar(120) = N'dbinit@x;'; " + (Get-SIDirectStartMarkSql)); & $get | Should -Not -Match 'dbinit'
            $row = @(Invoke-On $script:DbName (Get-SIWakeReportRunSql) -Rows)[0]; [string]$row.FlowRunId | Should -Be 'probe-ds'; [string]$row.DirectStarts | Should -Match '^updater@'
        } finally { Invoke-On $script:DbName "DELETE FROM cfg.FlowRun WHERE FlowRunId = N'probe-ds'" }
    }
    It 'ON REAL SQL (3.1.92): the post-roll dbinit mark DbJobPostRoll is the updater''s own row -- every table shape takes it after the schema runs again, and the ENGINE identity cannot write it' -Skip:(-not $script:HasSql) {
        $all = Split-SIProSchemaBatches -Sql ([IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql'))) -Split 'blank'
        $mig = @($all | Where-Object { $_ -match "CK_UpdaterWakeState_(Name|Names|List|All)\b" -and $_ -match '(NOCHECK|ADD) CONSTRAINT' })
        $mig.Count | Should -Be 9 -Because 'L-a (2), the DbJobPostRoll growth (3) and the UpdaterWakeLimit / UpdaterWakeOff growth (4)'
        # every earlier shape: the short 3.1.91 list, the 3.1.91 full list -- then the schema twice (repeatable)
        foreach ($shape in @("N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions'", "N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions', N'EngineJobGrants', N'UpdaterRelease'", "N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions', N'EngineJobGrants', N'UpdaterRelease', N'DbJobPostRoll'")) {
            Invoke-On $script:DbName ("DELETE FROM cfg.UpdaterWakeState WHERE Name IN (N'UpdaterRelease', N'EngineJobGrants', N'DbJobPostRoll'); DECLARE @s nvarchar(400); WHILE EXISTS (SELECT 1 FROM sys.check_constraints WHERE parent_object_id = OBJECT_ID('cfg.UpdaterWakeState')) BEGIN SELECT TOP (1) @s = N'ALTER TABLE cfg.UpdaterWakeState DROP CONSTRAINT ' + QUOTENAME(name) FROM sys.check_constraints WHERE parent_object_id = OBJECT_ID('cfg.UpdaterWakeState'); EXEC (@s); END; ALTER TABLE cfg.UpdaterWakeState ADD CONSTRAINT CK_UpdaterWakeState_Name CHECK (Name IN ({0}));" -f $shape)
            { Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'UpdaterWakeLimit', N'x', N'probe')" } | Should -Throw
            foreach ($round in 1, 2) { foreach ($b in $mig) { Invoke-On $script:DbName $b } }
            Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'DbJobPostRoll', N'x', N'probe'), (N'UpdaterWakeLimit', N'x', N'probe'), (N'UpdaterWakeOff', N'x', N'probe'); DELETE FROM cfg.UpdaterWakeState WHERE Name IN (N'DbJobPostRoll', N'UpdaterWakeLimit', N'UpdaterWakeOff');"
            { Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'SomethingElse', N'x', N'probe')" } | Should -Throw -Because 'the full list still holds'
        }
        # the updater writes the mark (its own write SQL); the ENGINE identity may read it, never write, change or remove it
        . (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
        $w = (Get-SIUpdaterPostRollDbInitMarkSql) -replace '@Value', "N'{""version"":""3.1.92"",""state"":""pending""}'"
        Invoke-On $script:DbName $w
        $read = Get-SIUpdaterPostRollDbInitMarkSql -Read
        ([string](@(Invoke-On $script:DbName $read -Rows)[0].Value)) | Should -Match '"pending"'
        ([string](@(Invoke-On $script:DbName $read -Login 'probe_engine' -Password $script:Pw -Rows)[0].Value)) | Should -Match '"pending"' -Because 'the engine reads it (the heartbeat)'
        { Invoke-On $script:DbName "UPDATE cfg.UpdaterWakeState SET Value = N'{""state"":""done""}' WHERE Name = N'DbJobPostRoll'" -Login 'probe_engine' -Password $script:Pw } | Should -Throw -Because 'DENY UPDATE'
        { Invoke-On $script:DbName "DELETE FROM cfg.UpdaterWakeState WHERE Name = N'DbJobPostRoll'" -Login 'probe_engine' -Password $script:Pw } | Should -Throw -Because 'DENY DELETE'
        Invoke-On $script:DbName "DELETE FROM cfg.UpdaterWakeState WHERE Name = N'DbJobPostRoll'"
        { Invoke-On $script:DbName ($w) -Login 'probe_engine' -Password $script:Pw } | Should -Throw -Because 'DENY INSERT -- the engine cannot make the mark either'
        ([string](@(Invoke-On $script:DbName $read -Rows)[0].Value)) | Should -Be '' -Because 'nothing the engine sent reached the table'
    }
    It 'the runner''s SQL Server takes ledger tables (2022 or later)' -Skip:(-not $script:HasSql) {
        $script:Ver | Should -BeGreaterOrEqual 16 -Because 'append-only ledger tables need SQL Server 2022 -- else the proof runs on the test VM'
    }
    It 'the whole deploy on SI''s own schema reads back ok: ten views, exactly the approved rights' -Skip:(-not $script:HasSql) {
        $script:First.State | Should -Be 'ok' -Because ($script:First.Lines -join ' | ')
        $script:First.Views | Should -Be 10
    }
    It 'AS THE READ IDENTITY: the helper''s job-start re-check passes and every pack view hashes to its viewSha256' -Skip:(-not $script:HasSql) {
        $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=id-si-support-read;Password=$($script:Pw);TrustServerCertificate=True;Pooling=false")
        $c.Open()
        try {
            $seam = New-SupportQuerySqlSession -Connection $c
            Test-SupportQueryJobSession -Sql $seam -Product 'si' -BaseSchema 'cfg' -ReaderPrincipal 'id-si-support-read' | Should -BeNullOrEmpty
            foreach ($q in $script:Pack.queries) { Test-SupportQueryJobView -Sql $seam -Query $q -Product 'si' | Should -BeNullOrEmpty -Because $q.name }
        } finally { $c.Dispose() }
    }
    It 'AS THE READ IDENTITY: every view reads; a base table read, a journal write and DDL are refused by SQL' -Skip:(-not $script:HasSql) {
        foreach ($v in $script:Views) { { Invoke-On $script:DbName ("SELECT TOP (1) * FROM [sisupportread].[{0}]" -f $v.Name) 'id-si-support-read' $script:Pw -Rows } | Should -Not -Throw -Because $v.Name }
        { Invoke-On $script:DbName 'SELECT TOP (1) * FROM sidata.CiPub' 'id-si-support-read' $script:Pw -Rows } | Should -Throw '*denied*'
        { Invoke-On $script:DbName 'SELECT TOP (1) * FROM cfg.Setting' 'id-si-support-read' $script:Pw -Rows } | Should -Throw '*denied*'
        { Invoke-On $script:DbName "INSERT cfg.SupportQueryNonce (Nonce, RequestId) VALUES ('00000000000000000000000000000000', NEWID())" 'id-si-support-read' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName 'SELECT TOP (1) * FROM [sisupportread].[SupportQueryAuditVisible]' 'id-si-support-read' $script:Pw -Rows } | Should -Throw '*denied*'
        { Invoke-On $script:DbName 'CREATE VIEW sisupportread.x AS SELECT 1 AS a' 'id-si-support-read' $script:Pw } | Should -Throw
    }
    It 'AS THE READ IDENTITY: the job reads its install values and consent from the install view (none before they are recorded)' -Skip:(-not $script:HasSql) {
        $open = { $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=id-si-support-read;Password=$($script:Pw);TrustServerCertificate=True;Pooling=false"); $c.Open(); $c }
        $pk = Read-SupportQueryPack -Path $script:PackPath -Sha256 ((Get-FileHash -LiteralPath $script:PackPath -Algorithm SHA256).Hash.ToLowerInvariant())
        $c = & $open
        try { $before = Read-SISupportQueryInstall -Sql (New-SupportQuerySqlSession -Connection $c) -Pack $pk } finally { $c.Dispose() }
        $before.Ok | Should -BeFalse -Because 'nothing recorded yet: the job refuses'
        # what the engine could write (cfg.InstallState) is NOT read: values there change nothing
        Invoke-On $script:DbName @"
DELETE FROM cfg.InstallState WHERE Name IN (N'InvardiaEnvironment', N'SupportQueryInstall', N'SupportConsentPortal', N'SupportApp');
INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES
 (N'InvardiaEnvironment', N'{"name":"x","id":"99999999-0000-0000-0000-000000000009"}', N't'),
 (N'SupportQueryInstall', N'{"installId":"99999999-0000-0000-0000-000000000009"}', N't'),
 (N'SupportConsentPortal', N'{"level":"setup","checkedUtc":"2026-12-10T10:00:00Z"}', N't'),
 (N'SupportApp', N'99999999-0000-0000-0000-000000000009', N't');
"@
        $c = & $open
        try { $mid = Read-SISupportQueryInstall -Sql (New-SupportQuerySqlSession -Connection $c) -Pack $pk } finally { $c.Dispose() }
        $mid.Ok | Should -BeFalse -Because 'cfg.InstallState is never a source of the install view'
        # the updater's own statement (setup\_shared\SI-SupportQuerySetup.ps1), run here as the admin: level READ (consent
        # metadata), the install values, the pinned app -- all in the one updater-written row
        . (Join-Path $script:Root 'setup\_shared\SI-SupportQuerySetup.ps1')
        $put = { param($lv, $inst, $envi, $app) $null = & $script:Seam $script:DbName (Get-SISupportQueryInstallSql) @{ InstallId = $inst; EnvironmentId = $envi; SupportLevel = $lv; SupportAppId = $app; DriftJson = $null } 'nonquery' }
        $view = { @(Invoke-On $script:DbName 'SELECT supportLevel, supportLevelAt FROM sisupportread.v_support_query_install' 'id-si-support-read' $script:Pw -Rows)[0] }
        Invoke-On $script:DbName 'DELETE FROM cfg.SupportQueryInstall;'
        & $put 'read' 'eeeeeeee-0000-0000-0000-00000000000e' 'dddddddd-0000-0000-0000-00000000000d' 'cccccccc-0000-0000-0000-00000000000c'
        # cfg.SupportConsent keeps its own use and is NOT read by the view: a consent row there changes nothing here
        Invoke-On $script:DbName "DELETE FROM cfg.SupportConsent; INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, '99999999-0000-0000-0000-000000000009', N'setup', N'customer', N'Invardia portal');"
        $c = & $open
        try { $i = Read-SISupportQueryInstall -Sql (New-SupportQuerySqlSession -Connection $c) -Pack $pk } finally { $c.Dispose() }
        $i.Ok | Should -BeTrue -Because $i.Why
        $i.Install.environmentId | Should -Be 'dddddddd-0000-0000-0000-00000000000d'; $i.Install.installId | Should -Be 'eeeeeeee-0000-0000-0000-00000000000e'
        $i.Consent | Should -Be 'metadata' -Because 'level read = the helper''s metadata consent: Invardia gets its metadata queries'
        $i.SupportAppId | Should -Be 'cccccccc-0000-0000-0000-00000000000c'
        $v = & $view
        [string]$v.supportLevel | Should -Be 'read'; [string]$v.supportLevelAt | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$'
        { Invoke-On $script:DbName 'SELECT TOP (1) * FROM cfg.InstallState' 'id-si-support-read' $script:Pw -Rows } | Should -Throw '*denied*' -Because 'only through the view'
    }
    It 'ON REAL SQL, the updater''s statement: the level''s time moves only when the level changes; a NULL keeps the level; only the four levels are taken' -Skip:(-not $script:HasSql) {
        . (Join-Path $script:Root 'setup\_shared\SI-SupportQuerySetup.ps1')
        $put = { param($lv, $inst, $envi, $app) $null = & $script:Seam $script:DbName (Get-SISupportQueryInstallSql) @{ InstallId = $inst; EnvironmentId = $envi; SupportLevel = $lv; SupportAppId = $app; DriftJson = $null } 'nonquery' }
        $view = { @(Invoke-On $script:DbName 'SELECT supportLevel, supportLevelAt FROM sisupportread.v_support_query_install' 'id-si-support-read' $script:Pw -Rows)[0] }
        [string](& $view).supportLevel | Should -Be 'read' -Because 'the row the test before wrote'
        $at = [string](& $view).supportLevelAt
        Start-Sleep -Seconds 1
        & $put 'read' $null $null $null
        [string](& $view).supportLevelAt | Should -Be $at
        & $put 'troubleshoot' $null $null $null
        $t = & $view; [string]$t.supportLevel | Should -Be 'troubleshoot'; [string]$t.supportLevelAt | Should -Not -Be $at
        & $put $null $null $null $null
        [string](& $view).supportLevel | Should -Be 'troubleshoot'
        { Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET SupportLevel = N'admin' WHERE Id = 1" } | Should -Throw '*CHECK*' -Because 'only none / read / troubleshoot / setup'
        & $put 'read' $null $null $null
    }
    It 'AS AN ENGINE IDENTITY (the engine role): every write to cfg.SupportQueryInstall (level, app, install values) and cfg.SupportConsent is refused by SQL' -Skip:(-not $script:HasSql) {
        { Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET InstallId = N'99999999-0000-0000-0000-000000000009' WHERE Id = 1" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET SupportLevel = N'setup' WHERE Id = 1" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET SupportAppId = N'99999999-0000-0000-0000-000000000009' WHERE Id = 1" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        $sl = @(Invoke-On $script:DbName 'SELECT SupportLevel, SupportAppId FROM cfg.SupportQueryInstall WHERE Id = 1' -Rows)[0]
        [string]$sl.SupportLevel | Should -Be 'read'; [string]$sl.SupportAppId | Should -Be 'cccccccc-0000-0000-0000-00000000000c'
        { Invoke-On $script:DbName 'DELETE FROM cfg.SupportQueryInstall' 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName "INSERT cfg.SupportQueryInstall (Id, InstallId) VALUES (1, N'x')" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName "UPDATE cfg.SupportConsent SET AppId = '99999999-0000-0000-0000-000000000009' WHERE Id = 1" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName 'DELETE FROM cfg.SupportConsent' 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        { Invoke-On $script:DbName "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, NEWID(), N'setup', N'customer', N'x')" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
        # the values are still the updater's, and the engine may still READ the drift record (its heartbeat)
        $row = @(Invoke-On $script:DbName 'SELECT InstallId FROM cfg.SupportQueryInstall WHERE Id = 1' 'probe_engine' $script:Pw -Rows)[0]
        [string]$row.InstallId | Should -Be 'eeeeeeee-0000-0000-0000-00000000000e'
    }
    It 'AS AN ENGINE IDENTITY that ALSO holds the broad write role (db_datawriter, today''s default): the DENY still refuses every write' -Skip:(-not $script:HasSql) {
        Invoke-On $script:DbName 'ALTER ROLE db_datawriter ADD MEMBER [probe_engine];'
        try {
            [int](@(Invoke-On $script:DbName "SELECT IS_ROLEMEMBER(N'db_datawriter', N'probe_engine') AS M" -Rows)[0].M) | Should -Be 1
            { Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET SupportLevel = N'setup' WHERE Id = 1" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
            { Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET SupportAppId = N'99999999-0000-0000-0000-000000000009' WHERE Id = 1" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
            { Invoke-On $script:DbName 'DELETE FROM cfg.SupportQueryInstall' 'probe_engine' $script:Pw } | Should -Throw '*denied*'
            { Invoke-On $script:DbName "INSERT cfg.SupportQueryInstall (Id, InstallId) VALUES (2, N'x')" 'probe_engine' $script:Pw } | Should -Throw '*denied*'
            [string](@(Invoke-On $script:DbName 'SELECT SupportLevel FROM cfg.SupportQueryInstall WHERE Id = 1' -Rows)[0].SupportLevel) | Should -Be 'read'
        } finally { Invoke-On $script:DbName 'ALTER ROLE db_datawriter DROP MEMBER [probe_engine];' }
    }
    It 'ON REAL SQL: the engine identity out of si_engine fails the read-back; a missing DENY also leaves the install view EMPTY (the job refuses on its own)' -Skip:(-not $script:HasSql) {
        $pk = Read-SupportQueryPack -Path $script:PackPath -Sha256 ((Get-FileHash -LiteralPath $script:PackPath -Algorithm SHA256).Hash.ToLowerInvariant())
        $asReader = { $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=id-si-support-read;Password=$($script:Pw);TrustServerCertificate=True;Pooling=false"); $c.Open(); try { Read-SISupportQueryInstall -Sql (New-SupportQuerySqlSession -Connection $c) -Pack $pk } finally { $c.Dispose() } }
        (& $asReader).Ok | Should -BeTrue -Because 'the DENYs are there: the row reads'
        Invoke-On $script:DbName 'ALTER ROLE [si_engine] DROP MEMBER [probe_engine];'
        try {
            $r = Invoke-SIDbInitSupportRead -Sql $script:Seam -Database $script:DbName -ClientId $script:Cid -EngineClientId $script:EngCid
            $r.State | Should -Be 'failed'; $r.Why | Should -Match 'NOT a member of si_engine'
        } finally { Invoke-On $script:DbName 'ALTER ROLE [si_engine] ADD MEMBER [probe_engine];' }
        Invoke-On $script:DbName 'REVOKE UPDATE ON OBJECT::cfg.SupportQueryInstall FROM [si_engine];'
        try {
            # -Rows hands its rows back as ONE array: count them after assigning it
            $none = Invoke-On $script:DbName 'SELECT * FROM sisupportread.v_support_query_install' 'id-si-support-read' $script:Pw -Rows
            @($none).Count | Should -Be 0
            $i = & $asReader
            $i.Ok | Should -BeFalse; $i.Consent | Should -Be '' -Because 'no row: nothing to answer with'
            (Invoke-SIDbInitSupportRead -Sql $script:Seam -Database $script:DbName -ClientId $script:Cid -EngineClientId $script:EngCid).Why | Should -Match 'DENY INSERT, UPDATE, DELETE is not all there: DELETE,INSERT'
        } finally { Invoke-On $script:DbName 'DENY UPDATE ON OBJECT::cfg.SupportQueryInstall TO [si_engine];' }
        (& $asReader).Ok | Should -BeTrue
    }
    It 'ON REAL SQL: the table is its own one-statement schema batch; the engine''s grant script puts the DENY back; a row the updater did not write gives no values until it is rewritten in full' -Skip:(-not $script:HasSql) {
        . (Join-Path $script:Root 'setup\_shared\SI-SupportQuerySetup.ps1')
        $pk = Read-SupportQueryPack -Path $script:PackPath -Sha256 ((Get-FileHash -LiteralPath $script:PackPath -Algorithm SHA256).Hash.ToLowerInvariant())
        $asReader = { $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=id-si-support-read;Password=$($script:Pw);TrustServerCertificate=True;Pooling=false"); $c.Open(); try { Read-SISupportQueryInstall -Sql (New-SupportQuerySqlSession -Connection $c) -Pack $pk } finally { $c.Dispose() } }
        # the function hands its batches back as ONE array: take it, then filter its items
        $all = Split-SIProSchemaBatches -Sql ([IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql'))) -Split 'blank'
        $batch = @($all | Where-Object { $_ -match 'CREATE TABLE cfg\.SupportQueryInstall' })
        $batch.Count | Should -Be 1
        # one guarded statement per batch (the file's rule); the DENY is NOT in the schema file -- the engine's grant script
        # (the database setup job, and the signed grant procedure on every update) applies it
        @([regex]::Matches(($batch[0] -replace '(?m)^\s*--.*$', ''), '(?im)^IF\b')).Count | Should -Be 1
        $batch[0] | Should -Not -Match '(?im)^\s*(GRANT|DENY|REVOKE)\b'
        Invoke-On $script:DbName 'REVOKE INSERT, UPDATE, DELETE ON OBJECT::cfg.SupportQueryInstall FROM [si_engine];'
        (& $asReader).Ok | Should -BeFalse -Because 'without the DENY the view gives no row'
        Invoke-On $script:DbName $batch[0]
        Invoke-On $script:DbName (Get-SIEngineGrantSql)
        [string](@(Invoke-On $script:DbName (Get-SISupportReadEngineDenySql -EngineClientId $script:EngCid) -Rows)[0].Denied) | Should -Be 'DELETE,INSERT,UPDATE'
        (& $asReader).Ok | Should -BeTrue
        # a row written by anyone but the updater: the view gives no values (the job refuses)
        Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET UpdatedBy = N'someone' WHERE Id = 1"
        $u = & $asReader; $u.Ok | Should -BeFalse; $u.Consent | Should -Be ''
        # the updater's untrusted mark: still nothing; its FULL rewrite: trusted again
        $null = & $script:Seam $script:DbName (Get-SISupportQueryInstallSql -Untrusted) @{} 'nonquery'
        (& $asReader).Ok | Should -BeFalse
        $null = & $script:Seam $script:DbName (Get-SISupportQueryInstallSql -Full) @{ InstallId = 'eeeeeeee-0000-0000-0000-00000000000e'; EnvironmentId = 'dddddddd-0000-0000-0000-00000000000d'; SupportLevel = 'read'; SupportAppId = 'cccccccc-0000-0000-0000-00000000000c'; DriftJson = $null } 'nonquery'
        $i = & $asReader; $i.Ok | Should -BeTrue -Because $i.Why; $i.Consent | Should -Be 'metadata'
        # a partial write never makes a row trusted: UpdatedBy is kept
        Invoke-On $script:DbName "UPDATE cfg.SupportQueryInstall SET UpdatedBy = N'someone' WHERE Id = 1"
        $null = & $script:Seam $script:DbName (Get-SISupportQueryInstallSql) @{ InstallId = $null; EnvironmentId = $null; SupportLevel = 'read'; SupportAppId = $null; DriftJson = '{}' } 'nonquery'
        [string](@(Invoke-On $script:DbName 'SELECT UpdatedBy FROM cfg.SupportQueryInstall WHERE Id = 1' -Rows)[0].UpdatedBy) | Should -Be 'someone'
        $null = & $script:Seam $script:DbName (Get-SISupportQueryInstallSql -Full) @{ InstallId = 'eeeeeeee-0000-0000-0000-00000000000e'; EnvironmentId = 'dddddddd-0000-0000-0000-00000000000d'; SupportLevel = 'read'; SupportAppId = 'cccccccc-0000-0000-0000-00000000000c'; DriftJson = $null } 'nonquery'
    }
    It 'the journal tables are append-only ledger tables: an UPDATE fails even for the admin' -Skip:(-not $script:HasSql) {
        { Invoke-On $script:DbName 'UPDATE cfg.SupportQueryAudit SET Outcome = Outcome' } | Should -Throw '*append*'
    }
    It 'a second run changes nothing and reads back ok; a right beyond the list fails the read-back' -Skip:(-not $script:HasSql) {
        (Invoke-SIDbInitSupportRead -Sql $script:Seam -Database $script:DbName -ClientId $script:Cid -EngineClientId $script:EngCid).State | Should -Be 'ok'
        Invoke-On $script:DbName 'GRANT SELECT ON OBJECT::sidata.SourceState TO [id-si-support-read];'
        $r = Invoke-SIDbInitSupportRead -Sql $script:Seam -Database $script:DbName -ClientId $script:Cid -EngineClientId $script:EngCid
        $r.State | Should -Be 'failed'; $r.Why | Should -Match 'more than the approved list'
    }
}
