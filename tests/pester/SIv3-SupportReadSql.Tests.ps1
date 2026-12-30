#Requires -Version 7.2
<#
    #1637 (framework PRIVATE-SUPPORT-READ-1 v2; owner decisions 15f4b90b + 48ae1150) -- THE DATABASE SIDE OF THE SUPPORT READ
    (setup\_shared\SI-SupportReadSql.ps1, run by caj-si-dbinit):
      * the thirteen views (the nine support views, the two of #1749 (3.1.109), table_copystate (#1848) + the job's own install values, framework point 10): one base schema's tables each, explicit columns, no JSON / free-text / person column, non-identity CIs
        only, the last-N limit inside the view; the signed pack names exactly these views with their SHA-256;
      * the rights: exactly SELECT on the thirteen views, EXECUTE on the journal procedure, VIEW DEFINITION; DENY on SI's schemas;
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

Describe 'the thirteen views of sisupportread' -Tag 'database' {
    It 'are the nine the owner approved, the two of #1749 (3.1.109), table_copystate (#1848) and the install view, in the read schema, each one CREATE OR ALTER VIEW batch' {
        @($script:Views | ForEach-Object Name) | Should -Be @('asset_byname', 'asset_sourcecounts', 'vuln_byasset', 'vuln_bycve', 'collection_lastruns', 'datahealth_current', 'run_last', 'finding_byasset', 'vuln_bycve_export', 'finding_endpoint_pair', 'collection_detailed', 'table_copystate', 'v_support_query_install')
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
        # table_copystate's reason is a fixed text the view itself makes (x.reason), never a stored one
        foreach ($v in $script:Views) { $vt = $(if ($v.Name -eq 'table_copystate') { $v.Text.Replace('x.reason', '') } else { $v.Text }); foreach ($n in $never) { $vt | Should -Not -Match ('\.\b{0}\b' -f $n) -Because "$($v.Name) never reads $n" } }
    }
    It '#1848 table_copystate: one row per table, a known word and a fixed reason, never the record''s note' {
        $t = ($script:Views | Where-Object Name -eq 'table_copystate').Text
        $t | Should -Not -Match '(?i)\bnote\b'
        $t | Should -Match "\(VALUES \(N'Finding'\), \(N'Recommendation'\), \(N'IssueContext'\)\)"
        $t | Should -Match "ELSE N'other' END AS moveState"
        $q = @($script:Pack.queries | Where-Object { $_.name -eq 'table.copyState' })[0]
        $q.consent | Should -Be 'metadata'
        @($q.columns) | Should -Contain 'reason'
    }
    It 'show non-identity CIs only (device, cloud_resource, public_ip -- point (a): device and asset names stay)' {
        foreach ($v in @($script:Views | Where-Object { $_.Sources -contains 'sidata.CiPub' })) {
            $v.Text | Should -Match "c\.Class IN \(N'device', N'cloud_resource', N'public_ip'\)" -Because $v.Name
            $v.Text | Should -Not -Match "N'identity'" -Because $v.Name
        }
        ($script:Views | Where-Object Name -eq 'asset_byname').Text | Should -Match "l\.RecordType IN \(N'device', N'azure_resource', N'child_resource', N'cmdb_ci', N'public_ip'\)" -Because 'a link to an identity record is never shown'
    }
    It 'carry their last-N limit inside the view (point 3 f); only the export view has none' {
        $want = @{ asset_byname = 50; asset_sourcecounts = 200; vuln_byasset = 500; vuln_bycve = 200; collection_lastruns = 200; datahealth_current = 200; run_last = 500; finding_byasset = 500; finding_endpoint_pair = 501; collection_detailed = 60 }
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
        @($script:Pack.queries | ForEach-Object name) | Should -Be @('asset.byName', 'asset.sourceCounts', 'vuln.byAsset', 'vuln.byCve', 'collection.lastRuns', 'datahealth.current', 'run.last', 'finding.byAsset', 'vuln.byCveExport', 'finding.endpointPair', 'collection.list', 'table.copyState', 'install.current')
        @($script:Pack.queries | Where-Object { $_.export -eq $true } | ForEach-Object view) | Should -Be @('vuln_bycve_export')
    }
}

Describe '#1749 a review (coordinator 2026-12-20, AUTO-DECIDE-1): finding_endpoint_pair keeps its report-name filter; a GUARD proves no Device_ / Endpoint_ report is about an identity or carries a person column' {
    BeforeAll {
        . (Join-Path $script:Root 'engine\_shared\SI-Yaml.ps1')
        # the two machine-readable places that say what a report is about: the report-scope catalogue (each report's subjects,
        # each subject's class -- what the engine's scope preamble reads) and the Risk Analysis report catalogue (each report's
        # output columns -- what the data sync loads)
        $script:ScopeCat = Get-Content -LiteralPath (Join-Path $script:Root 'data-model\report-scope.locked.json') -Raw | ConvertFrom-Json
        $script:RaCat = ConvertFrom-SIYaml -Path (Join-Path $script:Root 'risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml')
        $script:PersonColumn = '(?i)user|upn|principal|e-?mail|displayname|person|owner|manager|account|logon|phone|givenname|surname|employee'
        function script:Get-EndpointPairReportProblems($Scope, $Ra) {
            $out = New-Object System.Collections.Generic.List[string]
            $subjects = @{}; foreach ($p in $Scope.subjects.PSObject.Properties) { $subjects[$p.Name] = $p.Value }
            $byId = @{}; foreach ($r in @($Scope.reports)) { $byId[[string]$r.id] = $r }
            $names = @(@($Ra['Reports']) | ForEach-Object { [string]$_['ReportName'] } | Where-Object { $_ -match '^(Device|Endpoint)_' })
            if (-not $names.Count) { $out.Add('no Device_ / Endpoint_ report in the Risk Analysis catalogue (the guard would prove nothing)') }
            foreach ($n in $names) {
                $sr = $byId[$n]
                if (-not $sr) { $out.Add("$n is not in the report-scope catalogue: what it is about is not known"); continue }
                foreach ($s in @($sr.subjects)) {
                    $d = $subjects[[string]$s]
                    if (-not $d) { $out.Add("$n names the unknown subject $s"); continue }
                    if ($d.PSObject.Properties['class'] -and [string]$d.class -eq 'identity') { $out.Add("$n is about an identity ($s)") }
                }
                $rep = @(@($Ra['Reports']) | Where-Object { [string]$_['ReportName'] -eq $n })[0]
                foreach ($c in @($rep['OutputPropertyOrder'])) { if ([string]$c -match $script:PersonColumn) { $out.Add("$n carries the person column $c") } }
            }
            $out.ToArray()
        }
    }
    It 'the view filters findings by the report names Device_ / Endpoint_ only -- the prefixes this guard covers' {
        $v = ($script:Views | Where-Object Name -eq 'finding_endpoint_pair').Text
        @([regex]::Matches($v, "ReportName LIKE N'([A-Za-z]+)\[_\]%'") | ForEach-Object { $_.Groups[1].Value }) | Should -Be @('Device', 'Endpoint')
    }
    It 'the shipped catalogues: every Device_ / Endpoint_ report is about devices only and carries no user or person column' {
        @(Get-EndpointPairReportProblems $script:ScopeCat $script:RaCat) | Should -BeNullOrEmpty
        @(@($script:RaCat['Reports']) | Where-Object { [string]$_['ReportName'] -match '^(Device|Endpoint)_' }).Count | Should -BeGreaterThan 0
    }
    It 'COUNTER-PROOF: a planted identity report named Device_X turns it red -- by its subject, by a person column, or by not being in the scope catalogue' {
        $scope = $script:ScopeCat | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $scope.reports = @(@($scope.reports) + [pscustomobject]@{ id = 'Device_X'; subjects = @('identity-user') })
        $ra = @{ Reports = @(@($script:RaCat['Reports']) + @{ ReportName = 'Device_X'; OutputPropertyOrder = @('AssetName', 'SecuritySeverity') }) }
        @(Get-EndpointPairReportProblems $scope $ra) | Should -Contain 'Device_X is about an identity (identity-user)'
        $scope2 = $script:ScopeCat | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $scope2.reports = @(@($scope2.reports) + [pscustomobject]@{ id = 'Device_X'; subjects = @('device') })
        $ra2 = @{ Reports = @(@($script:RaCat['Reports']) + @{ ReportName = 'Device_X'; OutputPropertyOrder = @('AssetName', 'UserPrincipalName') }) }
        @(Get-EndpointPairReportProblems $scope2 $ra2) | Should -Contain 'Device_X carries the person column UserPrincipalName'
        @(Get-EndpointPairReportProblems $script:ScopeCat $ra2) | Should -Contain 'Device_X is not in the report-scope catalogue: what it is about is not known'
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
        $r.Views | Should -Be 13 -Because 'finding_endpoint_pair, collection_detailed (#1749) and table_copystate (#1848) joined the ten'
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
        $r.Views | Should -Be 12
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
        # the run's passthrough list names SUPPORT_READ (a member; #1775 added SUPPORT_LEVEL after it)
        $src | Should -Match '\^SI_DBINIT_\((?:[A-Z_]+\|)*SUPPORT_READ(?:\|[A-Z_]+)*\)\$'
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
        $mig = @($all | Where-Object { $_ -match "CK_UpdaterWakeState_(Name|Names|List|All|Every)\b" -and $_ -match '(NOCHECK|ADD) CONSTRAINT' })
        $mig.Count | Should -Be 14 -Because 'L-a (2), the DbJobPostRoll growth (3), the UpdaterWakeLimit / UpdaterWakeOff growth (4) and the InstalledRelease growth (5)'
        # every earlier shape: the short 3.1.91 list, the 3.1.91 full list -- then the schema twice (repeatable)
        foreach ($shape in @("N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions'", "N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions', N'EngineJobGrants', N'UpdaterRelease'", "N'UpdaterWakeQueue', N'UpdaterWakeRights', N'UpdaterWakeDrift', N'UpdaterWakeImage', N'UpdaterWakeExecutions', N'EngineJobGrants', N'UpdaterRelease', N'DbJobPostRoll'")) {
            Invoke-On $script:DbName ("DELETE FROM cfg.UpdaterWakeState WHERE Name IN (N'UpdaterRelease', N'EngineJobGrants', N'DbJobPostRoll'); DECLARE @s nvarchar(400); WHILE EXISTS (SELECT 1 FROM sys.check_constraints WHERE parent_object_id = OBJECT_ID('cfg.UpdaterWakeState')) BEGIN SELECT TOP (1) @s = N'ALTER TABLE cfg.UpdaterWakeState DROP CONSTRAINT ' + QUOTENAME(name) FROM sys.check_constraints WHERE parent_object_id = OBJECT_ID('cfg.UpdaterWakeState'); EXEC (@s); END; ALTER TABLE cfg.UpdaterWakeState ADD CONSTRAINT CK_UpdaterWakeState_Name CHECK (Name IN ({0}));" -f $shape)
            { Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'UpdaterWakeLimit', N'x', N'probe')" } | Should -Throw
            foreach ($round in 1, 2) { foreach ($b in $mig) { Invoke-On $script:DbName $b } }
            Invoke-On $script:DbName "INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'DbJobPostRoll', N'x', N'probe'), (N'UpdaterWakeLimit', N'x', N'probe'), (N'UpdaterWakeOff', N'x', N'probe'); DELETE FROM cfg.UpdaterWakeState WHERE Name IN (N'DbJobPostRoll', N'UpdaterWakeLimit', N'UpdaterWakeOff');"
            # 3.1.122: the installer's own row, by its own statements: written, written again, read back; a row of anybody else's name is not read
            . (Join-Path $script:Root 'setup\_shared\SI-UpdaterWakeSetup.ps1')
            foreach ($v in '{"version":"3.1.122","by":"it''s"}', '{"version":"3.1.123"}') { Invoke-On $script:DbName (Get-SIInstalledReleaseRowSql -Value $v); [string](@(Invoke-On $script:DbName (Get-SIInstalledReleaseRowSql -Read) -Rows)[0].Value) | Should -Be $v }
            Invoke-On $script:DbName "UPDATE cfg.UpdaterWakeState SET UpdatedBy = N'probe' WHERE Name = N'InstalledRelease'"; [string](@(Invoke-On $script:DbName (Get-SIInstalledReleaseRowSql -Read) -Rows)[0].Value) | Should -Be ''
            Invoke-On $script:DbName "DELETE FROM cfg.UpdaterWakeState WHERE Name = N'InstalledRelease'"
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
    It 'the whole deploy on SI''s own schema reads back ok: thirteen views, exactly the approved rights' -Skip:(-not $script:HasSql) {
        $script:First.State | Should -Be 'ok' -Because ($script:First.Lines -join ' | ')
        $script:First.Views | Should -Be 13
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
    It 'ON REAL SQL (#1749 a): finding.endpointPair answers what the 3.1.108 KPI statement answered -- the same assets and numbers, a total row, complete collections only, capped, and the pair filtered before the findings are read' -Skip:(-not $script:HasSql) {
        # the fixture: two complete Detailed collections with drops, a rise, a Critical-only change, an unchanged asset, a row
        # without an asset key, a non-endpoint report, an asset only in B; one collection still loading; a pair with 600 changed
        # assets; and a large complete collection that must never be read for the small pair
        Invoke-On $script:DbName @"
SET NOCOUNT ON;
INSERT sidata.Collection (CollectionTime, Kind, RunId, [Rows], Status) VALUES
 ('2026-12-18T06:00:00.123', N'Detailed', N'run-a', 0, N'Complete'), ('2026-12-19T06:00:00.000', N'Detailed', N'run-b', 0, N'Complete'),
 ('2026-12-19T12:00:00.000', N'Detailed', N'run-c', 0, N'Loading'),  ('2026-12-17T06:00:00.000', N'Detailed', N'run-d', 0, N'Complete'),
 ('2026-12-17T12:00:00.000', N'Detailed', N'run-e', 0, N'Complete'), ('2026-12-16T06:00:00.000', N'Detailed', N'run-big', 0, N'Complete'),
 ('2026-12-19T06:00:00.000', N'Summary', N'run-b', 0, N'Complete');
DECLARE @a int = (SELECT CollectionId FROM sidata.Collection WHERE Kind = N'Detailed' AND RunId = N'run-a');
DECLARE @b int = (SELECT CollectionId FROM sidata.Collection WHERE Kind = N'Detailed' AND RunId = N'run-b');
DECLARE @c int = (SELECT CollectionId FROM sidata.Collection WHERE RunId = N'run-c');
DECLARE @d int = (SELECT CollectionId FROM sidata.Collection WHERE RunId = N'run-d');
DECLARE @e int = (SELECT CollectionId FROM sidata.Collection WHERE RunId = N'run-e');
DECLARE @g int = (SELECT CollectionId FROM sidata.Collection WHERE RunId = N'run-big');
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity)
SELECT v.c, v.k, v.n, v.r, v.s FROM (VALUES
 (@a, N'k-drop', N'pc-drop', N'Device_Vuln', N'Critical'), (@a, N'k-drop', N'pc-drop', N'Device_Vuln', N'Critical'), (@a, N'k-drop', N'pc-drop', N'Endpoint_Cfg', N'High'),
 (@a, N'k-drop', N'pc-drop', N'Endpoint_Cfg', N'High'), (@a, N'k-drop', N'pc-drop', N'Device_Vuln', N'Low'),
 (@b, N'k-drop', N'pc-drop-new', N'Device_Vuln', N'High'),
 (@a, N'k-rise', N'pc-rise', N'Device_Vuln', N'Low'),
 (@b, N'k-rise', N'pc-rise', N'Device_Vuln', N'Critical'), (@b, N'k-rise', N'pc-rise', N'Device_Vuln', N'Low'), (@b, N'k-rise', N'pc-rise', N'Endpoint_Cfg', N'Low'), (@b, N'k-rise', N'pc-rise', N'Endpoint_Cfg', N'Low'),
 (@a, N'k-crit', N'pc-crit', N'Device_Vuln', N'Critical'), (@a, N'k-crit', N'pc-crit', N'Device_Vuln', N'High'), (@a, N'k-crit', N'pc-crit', N'Device_Vuln', N'High'),
 (@b, N'k-crit', N'pc-crit', N'Device_Vuln', N'Critical'), (@b, N'k-crit', N'pc-crit', N'Device_Vuln', N'Critical'), (@b, N'k-crit', N'pc-crit', N'Device_Vuln', N'High'),
 (@a, N'k-same', N'pc-same', N'Device_Vuln', N'High'), (@a, N'k-same', N'pc-same', N'Device_Vuln', N'High'),
 (@b, N'k-same', N'pc-same', N'Device_Vuln', N'High'), (@b, N'k-same', N'pc-same', N'Device_Vuln', N'High'),
 (@a, NULL, NULL, N'Device_Vuln', N'Medium'),
 (@a, N'k-drop', N'pc-drop', N'Identity_Risk', N'Critical'), (@a, N'k-drop', N'pc-drop', N'DeviceX', N'Critical'),
 (@b, N'k-onlyb', N'pc-onlyb', N'Endpoint_Cfg', N'Critical'), (@b, N'k-onlyb', N'pc-onlyb', N'Endpoint_Cfg', N'Low'),
 (@c, N'k-drop', N'pc-drop', N'Device_Vuln', N'Critical')
) AS v(c, k, n, r, s);
WITH n AS (SELECT TOP (600) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity)
SELECT @d, N'm-' + CONVERT(nvarchar(10), i), N'pc-m', N'Device_Vuln', N'High' FROM n
UNION ALL SELECT @e, N'm-' + CONVERT(nvarchar(10), i), N'pc-m', N'Device_Vuln', N'High' FROM n
UNION ALL SELECT @e, N'm-' + CONVERT(nvarchar(10), i), N'pc-m', N'Device_Vuln', N'Low' FROM n;
WITH n AS (SELECT TOP (30000) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects AS x CROSS JOIN sys.all_objects AS y)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity)
SELECT @g, N'big-' + CONVERT(nvarchar(10), i % 3000), N'pc-big', N'Device_Vuln', N'High' FROM n;
"@
        # SQL-STATS point 3: the statistics come through the PRODUCT's refresh only (the way every measurement takes them), never
        # by hand -- after the load, before the KPI read and the plan proof; a refresh that did not run fails the test
        . (Join-Path $script:Root 'tests\scale\_SIScaleStatistics.ps1')
        $stats = Invoke-SIScaleStatisticsRefresh -SIRoot $script:Root -ConnectionString "$($script:Base);Database=$($script:DbName)"
        $stats.Ready | Should -BeTrue -Because 'the product''s statistics refresh must have run before anything is measured'
        [int]$stats.Failed | Should -Be 0
        $idRows = Invoke-On $script:DbName "SELECT RunId, CollectionId FROM sidata.Collection WHERE Kind = N'Detailed'" -Rows; $ids = @{}; foreach ($r in @($idRows)) { $ids[[string]$r.RunId] = [int]$r.CollectionId }
        # THE KPI STATEMENT (.ops\kpi3108-sql-read.sql) as it ran at internal, only its two collection ids bound here
        $kpi = [IO.File]::ReadAllText((Join-Path $script:Root 'tests\fixtures\support-query\kpi3108-sql-read.sql'))
        $kpi = $kpi.Replace('IN (186, 187)', ('IN ({0}, {1})' -f $ids['run-a'], $ids['run-b'])).Replace('CollectionId = 186', ('CollectionId = {0}' -f $ids['run-a'])).Replace('CollectionId = 187', ('CollectionId = {0}' -f $ids['run-b']))
        $wantRows = Invoke-On $script:DbName $kpi -Rows; $want = @($wantRows)
        $want.Count | Should -Be 5 -Because 'k-drop, k-rise, k-crit, (none) and k-onlyb changed; k-same did not'
        # THE PACK QUERY, built by the helper from the signed pack, run AS THE READ IDENTITY
        $pk = $script:Pack
        $q = Get-SupportQueryPackQuery -Pack $pk -Name 'finding.endpointPair'
        $run = {
            param([hashtable]$P)
            $t = Test-SupportQueryParams -Query $q -Params $P
            $t.Ok | Should -BeTrue -Because $t.Reason
            $s = Get-SupportQuerySql -Pack $pk -Query $q -Bound $t.Bound -Top 501
            $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=id-si-support-read;Password=$($script:Pw);TrustServerCertificate=True;Pooling=false"); $c.Open()
            try { $qr = Invoke-SupportQueryRows -Sql (New-SupportQuerySqlSession -Connection $c) -Kind 'Query' -Text $s.Text -Parameters $s.Parameters; , @($qr) } finally { $c.Dispose() }
        }
        $got = & $run @{ collectionTimeA = '2026-12-18T06:00:00.123Z'; collectionTimeB = '2026-12-19T06:00:00Z'; changedOnly = $true }
        $got[0].rowKind | Should -Be 'total' -Because 'the total row comes first'
        $assets = @($got | Where-Object rowKind -eq 'asset')
        $assets.Count | Should -Be $want.Count
        foreach ($w in $want) {
            $g = @($assets | Where-Object assetKey -eq $w.AssetKey)
            $g.Count | Should -Be 1 -Because $w.AssetKey
            [string]$g[0].assetName | Should -Be ([string]$w.AssetName) -Because $w.AssetKey
            foreach ($m in @(@('findingsA', 'N_A'), @('findingsB', 'N_B'), @('findingsDiff', 'N_Diff'), @('criticalA', 'Crit_A'), @('criticalB', 'Crit_B'))) { [long]$g[0].($m[0]) | Should -Be ([long]$w[$m[1]]) -Because "$($w.AssetKey) $($m[0])" }
            [string]$g[0].runIdA | Should -Be 'run-a'; [string]$g[0].runIdB | Should -Be 'run-b'
        }
        # the total row: the sums over every endpoint asset of the pair (k-same included), not only the changed ones
        [long]$got[0].findingsA | Should -Be 12; [long]$got[0].findingsB | Should -Be 12; [long]$got[0].criticalA | Should -Be 3; [long]$got[0].criticalB | Should -Be 4
        [long]$got[0].findingsA | Should -Be ([long](@($want | ForEach-Object { $_['N_A'] } | Measure-Object -Sum).Sum) + 2) -Because 'the KPI''s changed assets + k-same (2)'
        # without changedOnly every asset of the pair is there, the unchanged one too
        $all = & $run @{ collectionTimeA = '2026-12-18T06:00:00.123Z'; collectionTimeB = '2026-12-19T06:00:00Z' }
        @($all | Where-Object rowKind -eq 'asset').Count | Should -Be 6
        @($all | Where-Object assetKey -eq 'k-same').Count | Should -Be 1
        # a collection still loading is never read: no row at all (not even a total)
        $loading = & $run @{ collectionTimeA = '2026-12-18T06:00:00.123Z'; collectionTimeB = '2026-12-19T12:00:00Z' }
        @($loading).Count | Should -Be 0
        # 600 changed assets: the view caps at the total + 500 (the helper's TOP 501 then says truncated)
        $big = & $run @{ collectionTimeA = '2026-12-17T06:00:00Z'; collectionTimeB = '2026-12-17T12:00:00Z'; changedOnly = $true }
        $big.Count | Should -Be 501; $big[0].rowKind | Should -Be 'total'; [long]$big[0].findingsB | Should -Be 1200
        # THE PLAN OF THE SHIPPED QUERY: the helper's own text with its parameters BOUND exactly as the helper's seam binds them
        # (DbType, Size; SqlClient sends it through sp_executesql) -- the pair is filtered BEFORE the findings are read: the
        # findings read are at most the two collections' own rows (the other complete collections' 31,800 are never touched,
        # as they would be if the bound times did not reach Finding before the window function: up to 100 x 100 pairs)
        $s = Get-SupportQuerySql -Pack $pk -Query $q -Bound (Test-SupportQueryParams -Query $q -Params @{ collectionTimeA = '2026-12-18T06:00:00.123Z'; collectionTimeB = '2026-12-19T06:00:00Z'; changedOnly = $true }).Bound -Top 501
        $pc = [System.Data.SqlClient.SqlConnection]::new("$($script:Base);Database=$($script:DbName)"); $pc.Open()
        try {
            $on = $pc.CreateCommand(); $on.CommandText = 'SET STATISTICS XML ON;'; [void]$on.ExecuteNonQuery()
            $cmd = $pc.CreateCommand(); $cmd.CommandText = $s.Text; $cmd.CommandTimeout = 120
            foreach ($p in @($s.Parameters)) {
                $sp = $cmd.CreateParameter(); $sp.ParameterName = $p.Name; $sp.DbType = [System.Data.DbType]$p.DbType
                if ($p.Size -gt 0) { $sp.Size = [int]$p.Size }
                $sp.Value = $(if ($null -eq $p.Value) { [System.DBNull]::Value } else { $p.Value }); [void]$cmd.Parameters.Add($sp)
            }
            @($cmd.Parameters).Count | Should -BeGreaterOrEqual 4 -Because 'the times, the switch and the row cap are bound parameters, never text'
            $rd = $cmd.ExecuteReader(); $planText = ''; $dataRows = 0
            try {
                do {
                    $isPlan = $rd.FieldCount -eq 1 -and $rd.GetName(0) -like '*Showplan*'
                    while ($rd.Read()) { if ($isPlan) { $planText = [string]$rd.GetValue(0) } else { $dataRows++ } }
                } while ($rd.NextResult())
            } finally { $rd.Close() }
        } finally { $pc.Dispose() }
        $dataRows | Should -Be 6 -Because 'the same answer as the read identity got: the total + 5 changed assets'
        $planText | Should -Not -BeNullOrEmpty
        $xml = [xml]$planText
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable); $ns.AddNamespace('p', 'http://schemas.microsoft.com/sqlserver/2004/07/showplan')
        $read = 0L
        foreach ($op in @($xml.SelectNodes("//p:RelOp[./*/p:Object[@Table='[Finding]']]", $ns))) {
            foreach ($th in @($op.SelectNodes('./p:RunTimeInformation/p:RunTimeCountersPerThread', $ns))) {
                $read += [long]$(if ($th.GetAttribute('ActualRowsRead')) { $th.GetAttribute('ActualRowsRead') } else { $th.GetAttribute('ActualRows') })
            }
        }
        $pairCount = Invoke-On $script:DbName ("SELECT COUNT_BIG(*) AS N FROM sidata.Finding WHERE CollectionId IN ({0}, {1})" -f $ids['run-a'], $ids['run-b']) -Rows; $pairRows = [long]@($pairCount)[0].N
        $read | Should -BeGreaterThan 0
        $read | Should -BeLessOrEqual $pairRows -Because "the findings read ($read) must be the pair's own rows ($pairRows), never the other collections' 31,800"
    }
    It 'ON REAL SQL (#1749 a): collection.list names the collections (the newest first, every kind and state) for the pair''s two times' -Skip:(-not $script:HasSql) {
        $q = Get-SupportQueryPackQuery -Pack $script:Pack -Name 'collection.list'
        $s = Get-SupportQuerySql -Pack $script:Pack -Query $q -Bound @() -Top 501
        $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$($script:DbName);User ID=id-si-support-read;Password=$($script:Pw);TrustServerCertificate=True;Pooling=false"); $c.Open()
        try { $qr = Invoke-SupportQueryRows -Sql (New-SupportQuerySqlSession -Connection $c) -Kind 'Query' -Text $s.Text -Parameters $s.Parameters; $rows = @($qr) } finally { $c.Dispose() }
        $rows.Count | Should -BeGreaterOrEqual 7
        @($rows | Where-Object { $_.runId -eq 'run-c' })[0].status | Should -Be 'Loading'
        ([datetime]$rows[0].collectionTime) | Should -BeGreaterOrEqual ([datetime]$rows[-1].collectionTime)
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
