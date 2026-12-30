# TEST-NEEDS: database
#Requires -Version 7.0
<#
    THE STATE'S DOCUMENT IS STORED OUT OF THE ROW (REQUIREMENTS #1114, SCALE-3 #1475; sql\si-data-schema.sql, the block right after
    sidata.FindingState is made). sidata.Finding and the CI tables keep their documents out of the row since 2026-11-05;
    sidata.FindingState (#1332, made later) kept DetailJson in the row. A storage option only: no statement changes.

    What these tests keep true, on a REAL SQL Server (the Azure test runner, _SITestSql.ps1):
      * the base schema is this schema without the #1114 block (exactly that block taken out, every other line the same);
      * A NEW DATABASE: after ONE apply sidata.FindingState keeps its documents out of the row (red on the base schema: the
        list of 2026-11-05 runs before the table exists, and does not name it);
      * BASE vs NEW, SAME SEEDS, every reader byte-identical: sidata.FindingAt, sidata.vFinding (served from the history and
        stored), the current-findings view, the field mapper's and the correlation fallbacks' document reads, every state and
        every member (multiset SHA-256 of each row's every column), the history's own checksum per collection; the new
        database's states are narrow in the row, the base's are not;
      * AN OLD STATE'S DOCUMENT MOVES OUT WHEN ITS ROW IS MOVED FORWARD: states written in the row by the base schema, the new
        schema applied, the idle window's retention moves the held ones forward (#1332) -- in the newer partition they are
        narrow, with the move's own checksum the same and every kept collection given back exactly as before;
      * Scale (tag Scale, on demand): the logical reads of the main pages and the history's statements before / after, the
        storage, and page compression's estimate (measured only) -- tests\results\statedoc-measure.json.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    # 3.1.69: the finding history is OFF by default -- this suite proves it switched ON (the support opt-in)
    $script:HistModelBefore = $global:SI_Data_HistoryModel; $global:SI_Data_HistoryModel = 'on'
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataKql.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataViewContext.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChanges.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChangedSet.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistory.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-IndexBuild.ps1')
    . (Join-Path $script:Root 'engine\pro-settings\SI-ProPartitionMove.ps1')
    # SQL-STATS point 3 (3.1.108): a measurement refreshes the statistics only through the product's own refresh
    . (Join-Path $PSScriptRoot '..\scale\_SIScaleStatistics.ps1')
    $script:Quiet = { param($l, $m) }
    # the schema as it is, and the BASE schema: the same text without the #1114 block (LF; checked against the base commit's file)
    $script:Schema = (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-data-schema.sql')) -replace "`r`n", "`n"
    $script:BlockRx = "(?s)-- #1114 \(2026-11-28\) THE STATE'S DOCUMENT IS STORED OUT OF THE ROW.*?@OptionValue = N'1';\n"
    $script:BaseSchema = [regex]::Replace($script:Schema, $script:BlockRx, '')
    # (#1497, a later row on this branch: its guard before the members change, taken out the same way)
    $script:BaseSchema = [regex]::Replace($script:BaseSchema, "(?s)-- #1497 \(review 2026-11-28\) NO RESUMABLE REBUILD LEFT ON THE MEMBERS.*?\nEND\n", '')
    function script:Get-Sha([string]$Text) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant() }

    # ---- SQL plumbing (one connection per call; -Stats = SET STATISTICS IO, the reads added up per table) ----
    $global:SIStateDocMsgs = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    # the STATISTICS IO lines kept since the last clear, per table: @{ <table> = @{ Logical; Lob } }, + the lines seen
    function script:Get-IoTotals {
        $io = @{}
        $msgs = @($global:SIStateDocMsgs.ToArray())
        foreach ($msg in $msgs) {
            foreach ($m in [regex]::Matches([string]$msg, "Table '([^']+)'\. Scan count \d+, logical reads (\d+).*?lob logical reads (\d+)")) {
                $t = $m.Groups[1].Value; if (-not $io.ContainsKey($t)) { $io[$t] = @{ Logical = 0L; Lob = 0L } }
                $io[$t].Logical += [long]$m.Groups[2].Value; $io[$t].Lob += [long]$m.Groups[3].Value
            }
        }
        [pscustomobject]@{ Tables = $io; Lines = $msgs.Count }
    }
    # the logical reads of THIS request as the server counts them (sys.dm_exec_requests, own session: no extra right), before and
    # after the statement in the same batch -- the second, independent count beside STATISTICS IO
    function script:Get-CountedSql([string]$Sql) {
        "DECLARE @siR0 bigint = (SELECT logical_reads FROM sys.dm_exec_requests WHERE session_id = @@SPID);`n$Sql`n;SELECT (SELECT logical_reads FROM sys.dm_exec_requests WHERE session_id = @@SPID) - @siR0 AS SiRequestReads;"
    }
    function script:New-LocalInvoke([string]$Db, [string]$AsUser = '', [switch]$Stats) {
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True" + $(if ($AsUser) { ';Pooling=False' } else { '' })
        $pre = if ($AsUser) { "EXECUTE AS USER = N'$AsUser';`n" } else { '' }
        $st = [bool]$Stats
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($cs)
            if ($st) {
                # the handler only keeps the text (parsed later, on this thread: Get-IoTotals)
                $cn.add_InfoMessage({ param($s, $e) [void]$global:SIStateDocMsgs.Add([string]$e.Message) })
                $cn.FireInfoMessageEventOnUserErrors = $false
            }
            $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 1800
                $c.CommandText = $pre + $(if ($st) { "SET STATISTICS IO ON;`n" } else { '' }) + $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                do { while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) } } while ($r.NextResult())
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Close() }
        }.GetNewClosure()
    }
    $script:Dbs = New-Object System.Collections.Generic.List[string]
    function script:New-TestDb([string]$Prefix, [string]$SchemaText) {
        $db = $Prefix + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$db]" @{} 'nonquery')
        $script:Dbs.Add($db)
        $inv = New-LocalInvoke $db
        [void](& $inv $SchemaText @{} 'nonquery')
        [void](& $inv $SchemaText @{} 'nonquery')      # applied twice, as an install's updates do (#1443)
        [void](& $inv "CREATE USER si_test_updater WITHOUT LOGIN; ALTER ROLE db_ddladmin ADD MEMBER si_test_updater; ALTER ROLE db_datareader ADD MEMBER si_test_updater; ALTER ROLE db_datawriter ADD MEMBER si_test_updater;" @{} 'nonquery')
        [pscustomobject]@{ Name = $db; Invoke = $inv; Updater = (New-LocalInvoke $db 'si_test_updater'); Stats = (New-LocalInvoke $db -Stats) }
    }
    function script:Remove-TestDbs { foreach ($d in $script:Dbs) { try { [System.Data.SqlClient.SqlConnection]::ClearAllPools(); [void](& (New-LocalInvoke 'master') "ALTER DATABASE [$d] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$d]" @{} 'nonquery') } catch { } }; $script:Dbs.Clear() }
    function script:Count($Inv, [string]$Sql) { [long](& $Inv $Sql @{} 'scalar') }
    function script:Step([string]$m) { Write-Host ('  [{0:HH:mm:ss}] {1}' -f [datetime]::UtcNow, $m) }

    # one Detailed collection: -Rows findings over -Assets CIs; rows i < $Shared the same content in every collection (one
    # state), rows i < $Shared + $Pair the same in the collections of one -PairKey, the rest only this one's. Every document
    # carries the run's own time and about -DocChars characters (< 4,000, so it fits IN the row where the option is off)
    function script:Add-Collection($Inv, [datetime]$When, [int]$Rows, [int]$K, [int]$Shared = 10, [int]$Pair = 0, [string]$PairKey = '', [int]$DocChars = 2400, [int]$Assets = 0) {
        $t = $When.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $a = if ($Assets -gt 0) { "n.i % $Assets" } else { 'n.i' }
        $cid = [long](@(& $Inv (Get-SIDataNewCollectionSql) @{ CollectionTime = $t; Kind = 'Detailed'; RunId = ''; SolutionVersion = '3.0.test' } 'scalar') | Select-Object -Last 1)
        [void](& $Inv @"
SET NOCOUNT ON;
DECLARE @c int = $cid;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity, Tier, RiskScore, Title, Cve, DepartmentId, ExemptionId, DetailJson, ImportanceRank)
SELECT TOP ($Rows) @c, CONCAT(N'a', $a), CONCAT(N'srv-', $a), CONCAT(N'R', n.i % 3), CHOOSE((n.i % 4) + 1, N'Very High', N'High', N'Medium', N'Low'), n.i % 4, n.i * 1.5,
       v.T, CASE WHEN n.i % 2 = 0 THEN CONCAT(N'CVE-2026-', 1000 + n.i % 500) END, n.i % 7, CASE WHEN n.i % 9 = 4 THEN 100 + n.i % 3 END,
       CONCAT(N'{"CollectionTime":"$t","TimeGenerated":"$t","_BilledSize":', 300 + n.i, N',"i":', n.i, N',"si_component":"Comp', n.i % 5,
              N'","si_affected_vendor":"V', n.i % 11, N'","si_category":"Cat', n.i % 6, N'","si_servicenow_subci":"S', n.i % 9,
              N'","RiskScoreTotal_Weighted":', n.i % 50, N',"title":"', v.T, N'","pad":"', LEFT(REPLICATE(CONCAT(N'word', n.i % 97, N' '), 400), $DocChars), N'"}'),
       1000 - n.i
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN (SELECT TOP (10) 1 AS x FROM sys.all_objects) AS c) AS n
CROSS APPLY (SELECT CASE WHEN n.i < $Shared THEN CONCAT(N'same ', n.i) WHEN n.i < $Shared + $Pair THEN CONCAT(N'pair $PairKey ', n.i) ELSE CONCAT(N'only $K ', n.i) END AS T) AS v;
UPDATE sidata.Collection SET Status = N'Complete', [Rows] = $Rows WHERE CollectionId = @c;
"@ @{} 'nonquery')
        $cid
    }
    # the largest IN-ROW record of sidata.FindingState's clustered index (one partition, or every one): the document in the row or not
    function script:Get-StateMaxRecord($Inv, [long]$InCollection = 0) {
        $part = if ($InCollection -gt 0) { "`$PARTITION.PF_SICollection($InCollection)" } else { 'NULL' }
        [long](& $Inv "DECLARE @p int = $part, @d int = DB_ID(), @o int = OBJECT_ID(N'sidata.FindingState'); SELECT ISNULL(MAX(ps.max_record_size_in_bytes), 0) FROM sys.dm_db_index_physical_stats(@d, @o, 1, @p, 'DETAILED') AS ps WHERE ps.alloc_unit_type_desc = N'IN_ROW_DATA' AND ps.index_level = 0" @{} 'scalar')
    }
    # MULTISET SHA-256 of a statement's rows: each row's every column as JSON, hashed in SQL, the hashes sorted, hashed again
    function script:Get-Multiset($Inv, [string]$From, [string]$Pre = '') {
        $rows = @(& $Inv ("$Pre SELECT CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT x.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)), 2) AS H FROM ({0}) AS x" -f $From) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['H'] })
        [Array]::Sort($rows, [StringComparer]::Ordinal)
        [pscustomobject]@{ Rows = $rows.Count; Sha = (Get-Sha ($rows -join "`n")) }
    }
    function script:Get-ServedPre([long[]]$Ids) { "EXEC sys.sp_set_session_context @key = N'si.finding.served', @value = N'[$($Ids -join ',')]'; EXEC sys.sp_set_session_context @key = N'si.finding.stored', @value = N'[]';" }
    # every reader of the findings' documents and of the history, as a list of (name, from, pre)
    function script:Get-Readers([long[]]$Ids) {
        $served = Get-ServedPre $Ids
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($c in $Ids) { $list.Add(@(('FindingAt ' + $c), "SELECT * FROM sidata.FindingAt($c)", '')) }
        $list.Add(@('vFinding served from the history', 'SELECT * FROM sidata.vFinding', $served))
        $list.Add(@('vFinding stored rows', 'SELECT * FROM sidata.vFinding', ''))
        $list.Add(@('vCurrentFindingServed (history)', 'SELECT * FROM sidata.vCurrentFindingServed', $served))
        $list.Add(@('vExemptedFindingServed (history)', 'SELECT * FROM sidata.vExemptedFindingServed', $served))
        # the field mapper's preview (pro-management DimensionMappingPreview.cs) and the correlation fallbacks' document reads
        # (SI-DataCi.ps1), over each finding's document read ONCE from vFinding into #d: named six times straight off vFinding's
        # history branch, the document's rebuild (seven JSON_MODIFY steps) is expanded per mention and the runner's SQL ran out
        # of memory compiling it (base and new alike -- a property of the view, not of where the document is stored)
        $doc = $served + ' SELECT f.CollectionId, f.FindingId, f.RiskScoreWeighted, f.DetailJson INTO #d FROM sidata.vFinding AS f;'
        $list.Add(@('field mapper document reads', @"
SELECT f.CollectionId, f.FindingId, CONVERT(nvarchar(64), JSON_VALUE(f.DetailJson, N'`$.si_component')) AS Component,
       CONVERT(nvarchar(400), COALESCE(JSON_VALUE(f.DetailJson, N'`$.si_affected_vendor'), JSON_VALUE(f.DetailJson, N'`$.SI_AffectedVendor'))) AS Vendor,
       CONVERT(nvarchar(256), COALESCE(JSON_VALUE(f.DetailJson, N'`$.si_category'), JSON_VALUE(f.DetailJson, N'`$.Category'))) AS Category,
       CONVERT(nvarchar(64), JSON_VALUE(f.DetailJson, N'`$.si_servicenow_subci')) AS Stored
FROM #d AS f WHERE ISJSON(f.DetailJson) = 1
"@, $doc))
        $list.Add(@('correlation fallbacks document reads', @"
SELECT f.CollectionId, f.FindingId, COALESCE(TRY_CONVERT(float, JSON_VALUE(f.DetailJson, '`$.RiskScoreTotal_Weighted')), f.RiskScoreWeighted) AS Weighted,
       NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '`$.si_component'))), N'') AS Component,
       NULLIF(LEFT(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '`$.si_servicenow_subci'))), 64), N'') AS SubCi,
       NULLIF(LEFT(LTRIM(RTRIM(COALESCE(NULLIF(JSON_VALUE(f.DetailJson, '`$.si_category'), N''), JSON_VALUE(f.DetailJson, '`$.Category')))), 256), N'') AS Cat
FROM #d AS f WHERE ISJSON(f.DetailJson) = 1
"@, $doc))
        # every state and every member, all their columns but the identity and the time written (the same seeds, two databases)
        $sc = @(& $script:ColsInvoke "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'sidata.FindingState') AND c.name NOT IN (N'StateId', N'CreatedAt') ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { '[' + [string]$_['N'] + ']' }) -join ', '
        $mc = @(& $script:ColsInvoke "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'sidata.FindingStateMember') AND c.name NOT IN (N'StateId') ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { 'm.[' + [string]$_['N'] + ']' }) -join ', '
        $list.Add(@('every state', "SELECT $sc FROM sidata.FindingState", ''))
        $list.Add(@('every member (with its state''s hash)', "SELECT $mc, s.StateHash AS StateOfMember FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId", ''))
        , $list.ToArray()
    }
    function script:Get-HistorySum($Inv, [long]$C) {
        $cols = Read-SIDataHistoryColumns -Invoke $Inv
        [string](& $Inv (Get-SIDataHistoryCollectionSumSql -Columns $cols.All -From 'history') @{ CollectionId = [string]$C } 'scalar')
    }
    function script:Get-Rows($Inv, [string]$From) {
        $rows = @(& $Inv ("SELECT (SELECT x.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) AS J FROM ({0}) AS x" -f $From) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['J'] })
        [Array]::Sort($rows, [StringComparer]::Ordinal); , $rows
    }
    function script:Assert-Same($Inv, [long]$Cid, [string]$Why) {
        $a = Get-Rows $Inv "SELECT * FROM sidata.Finding WHERE CollectionId = $Cid"
        $b = Get-Rows $Inv "SELECT * FROM sidata.FindingAt($Cid)"
        $b.Count | Should -Be $a.Count -Because "$Why (rows)"
        for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $b[$i]) { "row $i differs: $($a[$i]) / $($b[$i])" | Should -BeNullOrEmpty -Because $Why } }
    }
    function script:Initialize-Estate($D) { $h = Invoke-SIPartitionHousekeeping -Invoke $D.Updater -Keep 2 -Migrate $false -Sleep { param($ms) }; $h.Status | Should -BeIn @('done', 'nothing') -Because ($h.Lines -join ' / ') }
}

AfterAll { if ($script:Dbs) { Remove-TestDbs }; $global:SI_Data_HistoryModel = $script:HistModelBefore }

Describe 'the schema' {
    It 'the option is set right after sidata.FindingState is made (idempotent), and the base schema is this one without the block, byte for byte' {
        $i = $script:Schema.IndexOf("IF OBJECT_ID('sidata.FindingState') IS NULL")
        $j = $script:Schema.IndexOf("@TableNamePattern = N'sidata.FindingState', @OptionName = N'large value types out of row', @OptionValue = N'1'")
        $i | Should -BeGreaterThan 0
        $j | Should -BeGreaterThan $i -Because 'the 2026-11-05 list runs before the table exists on a new database'
        $script:Schema.Substring([Math]::Max(0, $j - 400), 400) | Should -Match "large_value_types_out_of_row = 0\)" -Because 'set only where it is not yet (no data moves)'
        # the base = this schema with exactly the #1114 block (and #1497's guard, a later row) taken out -- nothing else differs
        # (a fixed hash of one commit's file held only until other rows changed the schema too)
        @([regex]::Matches($script:Schema, $script:BlockRx)).Count | Should -Be 1
        $guard = @([regex]::Matches($script:Schema, "(?s)-- #1497 \(review 2026-11-28\) NO RESUMABLE REBUILD LEFT ON THE MEMBERS.*?\nEND\n"))
        $guard.Count | Should -BeLessOrEqual 1
        $cut = [regex]::Match($script:Schema, $script:BlockRx).Length + $(if ($guard.Count) { $guard[0].Length } else { 0 })
        $script:BaseSchema.Length | Should -Be ($script:Schema.Length - $cut) -Because 'the base run is this schema without the block, every other line the same'
        $script:BaseSchema | Should -Not -Match "@TableNamePattern = N'sidata\.FindingState'"
        # the block sits right after FindingState is made: nothing but the home-column add lies between the create and it
        $between = $script:Schema.Substring($i, $j - $i)
        @([regex]::Matches($between, '(?im)^\s*(CREATE|ALTER)\s+(TABLE|INDEX|VIEW|FUNCTION|PROCEDURE)\b')).Count | Should -BeLessOrEqual 1 -Because 'the option follows the table''s create directly'
        # taking it out leaves a schema that makes every object the full one makes (only the option is gone)
        $objects = { param([string]$sql) @([regex]::Matches($sql, "(?i)CREATE\s+(?:OR\s+ALTER\s+)?(?:UNIQUE\s+)?(?:CLUSTERED\s+|NONCLUSTERED\s+)?(TABLE|INDEX|VIEW|FUNCTION|PROCEDURE|SCHEMA|TYPE|PARTITION\s+FUNCTION|PARTITION\s+SCHEME)\s+([\[\]\w\.]+)") | ForEach-Object { ($_.Groups[1].Value -replace '\s+', ' ').ToUpperInvariant() + ' ' + $_.Groups[2].Value.ToLowerInvariant() } | Sort-Object -Unique) }
        $full = & $objects $script:Schema; $base = & $objects $script:BaseSchema
        $full.Count | Should -BeGreaterThan 100
        (Compare-Object $full $base | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join '; ' | Should -BeNullOrEmpty -Because 'the base run makes every object the full schema makes'
    }
}

Describe 'REAL SQL: the state''s document out of the row' -Skip:(-not $script:LocalSql) {
    AfterEach { Remove-TestDbs }

    It 'A NEW DATABASE: after ONE apply sidata.FindingState keeps its documents out of the row (the base schema does not)' {
        $db = 'sisd_new_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$db]" @{} 'nonquery'); $script:Dbs.Add($db)
        $inv = New-LocalInvoke $db
        [void](& $inv $script:Schema @{} 'nonquery')
        Count $inv "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.FindingState') AND large_value_types_out_of_row = 1" | Should -Be 1
        Count $inv "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.Finding') AND large_value_types_out_of_row = 1" | Should -Be 1 -Because 'the findings keep theirs (2026-11-05)'
        [void](& $inv $script:Schema @{} 'nonquery')
        Count $inv "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.FindingState') AND large_value_types_out_of_row = 1" | Should -Be 1 -Because 'a second apply changes nothing'
        $db2 = 'sisd_base_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$db2]" @{} 'nonquery'); $script:Dbs.Add($db2)
        $b = New-LocalInvoke $db2
        [void](& $b $script:BaseSchema @{} 'nonquery'); [void](& $b $script:BaseSchema @{} 'nonquery')
        Count $b "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.FindingState') AND large_value_types_out_of_row = 1" | Should -Be 0 -Because 'the base kept the state''s document in the row (the defect)'
    }

    It 'BASE vs NEW on the same seeds: every reader byte-identical (multiset SHA-256), the history the same, only the new states narrow' {
        $now = [datetime]::UtcNow
        $sides = @{}
        foreach ($side in 'base', 'new') {
            Step "seeds + history: $side"
            $d = New-TestDb ('sisd_' + $side + '_') $(if ($side -eq 'base') { $script:BaseSchema } else { $script:Schema })
            $ids = @()
            $ids += Add-Collection $d.Invoke $now.AddDays(-3) 1500 1 -Shared 1100 -Pair 200 -PairKey 'p' -Assets 120
            $ids += Add-Collection $d.Invoke $now.AddDays(-2) 1500 2 -Shared 1100 -Pair 200 -PairKey 'p' -Assets 120
            $ids += Add-Collection $d.Invoke $now.AddDays(-1) 1500 3 -Shared 1100 -Assets 120
            # non-JSON, NULL and very large (beyond the row in either case) documents too
            [void](& $d.Invoke ("UPDATE sidata.Finding SET DetailJson = CASE WHEN FindingId % 97 = 0 THEN NULL WHEN FindingId % 89 = 0 THEN N'not json' ELSE CONCAT(LEFT(DetailJson, LEN(DetailJson) - 1), N',""big"":""', REPLICATE(CONVERT(nvarchar(max), N'z'), 6000), N'""}}') END WHERE CollectionId = {0} AND (FindingId % 97 = 0 OR FindingId % 89 = 0 OR FindingId % 83 = 0)" -f $ids[2]) @{} 'nonquery')
            $r = Invoke-SIDataHistory -Invoke $d.Invoke -Mode 'on' -Log $script:Quiet -FirstSize 400 -Days 0
            $r.Verified | Should -Be 3 -Because "$side history"
            $r.Differences | Should -Be 0
            $sides[$side] = [pscustomobject]@{ D = $d; Ids = $ids }
        }
        @($sides.base.Ids) | Should -Be @($sides.new.Ids)
        $script:ColsInvoke = $sides.new.D.Invoke
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($rd in (Get-Readers $sides.new.Ids)) {
            $a = Get-Multiset $sides.base.D.Invoke $rd[1] $rd[2]
            $b = Get-Multiset $sides.new.D.Invoke $rd[1] $rd[2]
            Write-Host ("    {0}: {1} rows, base {2} / new {3}" -f $rd[0], $b.Rows, $a.Sha.Substring(0, 16), $b.Sha.Substring(0, 16))
            if ($a.Rows -ne $b.Rows -or $a.Sha -ne $b.Sha) { $bad.Add("$($rd[0]): base $($a.Rows) rows $($a.Sha) / new $($b.Rows) rows $($b.Sha)") }
        }
        ($bad -join "`n") | Should -BeNullOrEmpty
        foreach ($c in $sides.new.Ids) {
            (Get-HistorySum $sides.new.D.Invoke $c) | Should -Be (Get-HistorySum $sides.base.D.Invoke $c) -Because "the history's own checksum of collection $c"
            Assert-Same $sides.new.D.Invoke $c "collection $c (new)"
        }
        $mb = Get-StateMaxRecord $sides.base.D.Invoke; $mn = Get-StateMaxRecord $sides.new.D.Invoke
        Write-Host "    largest in-row state record: base $mb bytes, new $mn bytes"
        $mb | Should -BeGreaterThan 4500 -Because 'the base keeps the document (about 5 KB) in the row'
        $mn | Should -BeLessThan ($mb - 4000) -Because 'the new states keep a pointer in the row, the document on its own pages'
    }

    It 'AN OLD STATE''S DOCUMENT MOVES OUT WHEN ITS ROW IS MOVED FORWARD: written in the row by the base, the new schema applied, moved by the idle window''s retention -- narrow, the same checksum' {
        $d = New-TestDb 'sisd_mv_' $script:BaseSchema
        $inv = $d.Invoke; $upd = $d.Updater
        Initialize-Estate $d
        $now = [datetime]::UtcNow
        # c1, c2 older than 30 days (c1 and c2 share 8 states only they hold); c3 older too but PUBLISHED; c4, c5 kept and
        # written AFTER the new schema (their own states are new writes; the 10 shared ones were made, in the row, with c1)
        $ids = @()
        $ids += Add-Collection $inv $now.AddDays(-40) 50 1 -Shared 10 -Pair 8 -PairKey 'old'
        $ids += Add-Collection $inv $now.AddDays(-36) 50 2 -Shared 10 -Pair 8 -PairKey 'old'
        $ids += Add-Collection $inv $now.AddDays(-33) 50 3
        $r = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -FirstSize 23 -Days 30
        $r.Verified | Should -Be 3
        $before = Get-StateMaxRecord $inv $ids[0]
        Write-Host "    the oldest collection's partition before (base schema): largest in-row state record $before bytes"
        $before | Should -BeGreaterThan 4500 -Because 'written by the base schema: the document in the row'
        Step 'the new schema on the same database'
        [void](& $inv $script:Schema @{} 'nonquery'); [void](& $inv $script:Schema @{} 'nonquery')
        Count $inv "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.FindingState') AND large_value_types_out_of_row = 1" | Should -Be 1
        (Get-StateMaxRecord $inv $ids[0]) | Should -Be $before -Because 'the option moves no data by itself (no mass rewrite inside the update)'
        $ids += Add-Collection $inv $now.AddDays(-2) 50 4
        $ids += Add-Collection $inv $now.AddDays(-1) 50 5
        $r2 = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -FirstSize 23 -Days 30
        $r2.Status | Should -Be 'ok'
        [void](& $inv ("INSERT sidata.PublishedRun (Name, DetailedCollectionId, Source, PublishedAt) VALUES (N'current', {0}, N'run', SYSUTCDATETIME())" -f $ids[2]) @{} 'nonquery')
        $keep = @{}; foreach ($c in $ids[2..4]) { $keep[$c] = Get-HistorySum $inv $c }
        $shared = @(& $inv ("SELECT s.StateId AS S FROM sidata.FindingState AS s WHERE s.HomeCollectionId = {0} AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = s.StateId AND m.CollectionId = {1})" -f $ids[0], $ids[4]) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [long]$_['S'] })
        $shared.Count | Should -Be 10 -Because 'the shared states were made with the oldest collection, in the row'
        $docs0 = Get-Multiset $inv ("SELECT StateId, DetailJson FROM sidata.FindingState WHERE StateId IN ({0})" -f ($shared -join ','))
        $newOwn = Get-StateMaxRecord $inv $ids[4]
        Write-Host "    the newest collection's partition before the move (its own states, new schema): largest in-row record $newOwn bytes"
        $newOwn | Should -BeLessThan ($before - 4000) -Because 'states written after the option are narrow'
        foreach ($c in $ids[0..2]) { [void](& $inv ("UPDATE sidata.Collection SET RetiredAt = DATEADD(minute, -5, SYSUTCDATETIME()), RetiredWhy = N'superseded' WHERE CollectionId = {0}" -f $c) @{} 'nonquery') }
        Step 'the idle window: retention moves the held states forward'
        $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Migrate $false -BatchSize 3 -Sleep { param($ms) }
        $txt = ($h.Lines -join ' / ')
        $h.Status | Should -Not -Be 'failed' -Because $txt
        $h.History.Moved | Should -Be 10 -Because $txt
        $txt | Should -Match 'moved forward first \(checksum the same'
        Count $inv ("SELECT COUNT_BIG(*) FROM sidata.FindingState WHERE StateId IN ({0}) AND HomeCollectionId = {1}" -f ($shared -join ','), $ids[4]) | Should -Be 10
        $after = Get-StateMaxRecord $inv $ids[4]
        Write-Host "    the newest collection's partition after the move (its own + the 10 moved states): largest in-row record $after bytes"
        $after | Should -BeLessThan ($before - 4000) -Because 'a state moved forward is written again: its document leaves the row'
        (Get-Multiset $inv ("SELECT StateId, DetailJson FROM sidata.FindingState WHERE StateId IN ({0})" -f ($shared -join ','))).Sha | Should -Be $docs0.Sha -Because 'the moved documents are the same, byte for byte'
        foreach ($c in $ids[2..4]) { (Get-HistorySum $inv $c) | Should -Be $keep[$c] -Because "collection $c is given back exactly as before" }
        foreach ($c in $ids[3..4]) { Assert-Same $inv $c "kept collection $c" }
    }
}

if ($env:SI_TEST_SCALE -eq '1') { Describe 'SCALE: the logical reads before / after, the storage, page compression (measured only)' -Tag 'Scale' -Skip:(-not $script:LocalSql) {
    AfterAll { Remove-TestDbs }
    It 'the main pages and the history''s statements read far fewer state pages, every reader the same' {
        $rows = if ($env:SI_TEST_STATEDOC_ROWS) { [int]$env:SI_TEST_STATEDOC_ROWS } else { 20000 }
        $shared = [int]($rows * 0.85); $now = [datetime]::UtcNow
        $out = [ordered]@{ Rows = $rows; Collections = 3; DocChars = 2400; Sides = [ordered]@{} }
        $sides = @{}
        foreach ($side in 'base', 'new') {
            Step "scale seeds + history: $side ($rows findings x 3)"
            $d = New-TestDb ('sisd_sc_' + $side + '_') $(if ($side -eq 'base') { $script:BaseSchema } else { $script:Schema })
            $ids = @()
            foreach ($k in 1..3) { $ids += Add-Collection $d.Invoke $now.AddDays($k - 4) $rows $k -Shared $shared -Assets ([int]($rows / 10)) }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $global:SIStateDocMsgs.Clear()
            $r = Invoke-SIDataHistory -Invoke $d.Stats -Mode 'on' -Log $script:Quiet -Days 0
            $sw.Stop()
            $r.Verified | Should -Be 3 -Because "$side history"
            $io = Get-IoTotals
            $histIo = [ordered]@{ Ms = $sw.ElapsedMilliseconds; StateLogical = $(if ($io.Tables['FindingState']) { $io.Tables['FindingState'].Logical } else { 0 }); StateLob = $(if ($io.Tables['FindingState']) { $io.Tables['FindingState'].Lob } else { 0 })
                                  TotalLogical = [long](($io.Tables.Values | ForEach-Object { $_.Logical } | Measure-Object -Sum).Sum); TotalLob = [long](($io.Tables.Values | ForEach-Object { $_.Lob } | Measure-Object -Sum).Sum); IoLines = $io.Lines }
            # the history's page indexes as the index build job builds them at an install (Get-SIHistoryIndexDefinitions of this
            # code: a definition whose columns this schema has not is said, never silently left out)
            $built = New-Object System.Collections.Generic.List[string]
            foreach ($x in @(Get-SIHistoryIndexDefinitions)) {
                try { [void](& $d.Invoke ([string]$x.Statement) @{} 'nonquery'); $built.Add([string]$x.Name) } catch { $built.Add(('{0} (not built: {1})' -f $x.Name, $_.Exception.Message)) }
            }
            $null = Invoke-SIScaleStatisticsRefresh -SIRoot $script:Root -Invoke $d.Invoke
            $sides[$side] = [pscustomobject]@{ D = $d; Ids = $ids; Hist = $histIo; Indexes = $built.ToArray() }
        }
        $out['HistoryIndexes'] = $sides.new.Indexes
        $c = $sides.new.Ids[2]
        $cols = (@(& $sides.new.D.Invoke "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'sidata.Finding') AND c.name <> N'DetailJson' ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { 'f.[' + [string]$_['N'] + ']' })) -join ', '
        $served = Get-ServedPre $sides.new.Ids
        $hcols = (Read-SIDataHistoryColumns -Invoke $sides.new.D.Invoke).All
        $stmts = [ordered]@{
            'findings list page (top 50, every column but the document)' = "$served SELECT TOP (50) $cols FROM sidata.vFinding AS f WHERE f.CollectionId = $c ORDER BY f.RiskScore DESC, f.FindingId;"
            'CI page (one CI, every column but the document)'            = "$served SELECT $cols FROM sidata.vFinding AS f WHERE f.CollectionId = $c AND f.AssetKey = N'a17' ORDER BY f.FindingId;"
            'count by a state column (whole collection)'                 = "$served SELECT f.DepartmentId, COUNT_BIG(*) AS N FROM sidata.vFinding AS f WHERE f.CollectionId = $c GROUP BY f.DepartmentId;"
            'finding detail with its document (top 50)'                  = "$served SELECT TOP (50) f.FindingId, f.DetailJson FROM sidata.vFinding AS f WHERE f.CollectionId = $c ORDER BY f.RiskScore DESC, f.FindingId;"
            'every state, no document (scan)'                            = 'SELECT COUNT_BIG(*) AS N, SUM(s.RiskScore) AS S FROM sidata.FindingState AS s;'
            'history compare of one collection (FindingAt, every column)' = ((Get-SIDataHistoryVerifyRangeSql -Columns $hcols) -replace '@CollectionId', [string]$c -replace '@After', '0' -replace '@Upto', '9223372036854775807')
        }
        # where this code has the findings list's own history view (#1485 sidata.vFindingHistory), the page through it too
        if ([long](& $sides.new.D.Invoke "SELECT CASE WHEN OBJECT_ID(N'sidata.vFindingHistory') IS NULL THEN 0 ELSE 1 END" @{} 'scalar') -eq 1) {
            $stmts['findings list page via vFindingHistory (top 50)'] = "SELECT TOP (50) $cols FROM sidata.vFindingHistory AS f WHERE f.CollectionId = $c ORDER BY f.RiskScore DESC, f.FindingId;"
            $stmts['count by a state column via vFindingHistory'] = "SELECT f.DepartmentId, COUNT_BIG(*) AS N FROM sidata.vFindingHistory AS f WHERE f.CollectionId = $c GROUP BY f.DepartmentId;"
        }
        # the plan of each page statement (the operators that touch the history's two tables), base and new
        $planOf = {
            param($Inv, [string]$Sql)
            try {
                $res = @(& $Inv ("SET STATISTICS XML ON;`n" + $Sql) @{} 'reader' | ForEach-Object { $_ })
                $xmlText = @($res | ForEach-Object { foreach ($k in @($_.Keys)) { if ([string]$k -like '*Showplan*') { [string]$_[$k] } } }) | Select-Object -Last 1
                if (-not $xmlText) { return 'no plan came back' }
                [xml]$px = $xmlText; $ns = New-Object System.Xml.XmlNamespaceManager($px.NameTable); $ns.AddNamespace('p', 'http://schemas.microsoft.com/sqlserver/2004/07/showplan')
                (@($px.SelectNodes('//p:RelOp', $ns) | ForEach-Object {
                    $o = $_.SelectSingleNode('./*/p:Object', $ns)
                    if ($o -and ([string]$o.Table) -match 'FindingState') { '{0} {1}.{2} rows~{3} execs~{4}' -f $_.PhysicalOp, ([string]$o.Table).Trim('[', ']'), ([string]$o.Index).Trim('[', ']'), $_.EstimateRows, $_.EstimateRewinds }
                })) -join ' | '
            } catch { 'plan not read: ' + $_.Exception.Message }
        }
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($side in 'base', 'new') {
            $s = $sides[$side]; $m = [ordered]@{}
            foreach ($k in $stmts.Keys) {
                $global:SIStateDocMsgs.Clear(); $sw = [Diagnostics.Stopwatch]::StartNew(); $rr = $null
                try {
                    $res = @(& $s.D.Stats (Get-CountedSql $stmts[$k]) @{} 'reader' | ForEach-Object { $_ })
                    $last = @($res | Where-Object { $_.ContainsKey('SiRequestReads') }) | Select-Object -Last 1
                    if ($last) { $rr = [long]$last['SiRequestReads'] }
                } catch { $bad.Add("$side ${k}: " + $_.Exception.Message) }
                $sw.Stop()
                $io = Get-IoTotals; $st = $io.Tables['FindingState']
                $m[$k] = [ordered]@{ StateLogical = $(if ($st) { $st.Logical } else { 0 }); StateLob = $(if ($st) { $st.Lob } else { 0 })
                                     TotalLogical = [long](($io.Tables.Values | ForEach-Object { $_.Logical } | Measure-Object -Sum).Sum)
                                     TotalLob = [long](($io.Tables.Values | ForEach-Object { $_.Lob } | Measure-Object -Sum).Sum); RequestReads = $rr; IoLines = $io.Lines; Ms = $sw.ElapsedMilliseconds
                                     MemberLogical = $(if ($io.Tables['FindingStateMember']) { $io.Tables['FindingStateMember'].Logical } else { 0 })
                                     Plan = $(if ($k -like '*page*' -or $k -like 'count*') { & $planOf $s.D.Invoke $stmts[$k] } else { '' }) }
            }
            $m['history write (3 collections)'] = $s.Hist
            $stor = @(& $s.D.Invoke "SELECT SUM(in_row_used_page_count) AS InRow, SUM(lob_used_page_count) AS Lob, SUM(row_overflow_used_page_count) AS Ovf, SUM(CASE WHEN index_id IN (0, 1) THEN row_count ELSE 0 END) AS N FROM sys.dm_db_partition_stats WHERE object_id = OBJECT_ID(N'sidata.FindingState')" @{} 'reader' | ForEach-Object { $_ })[0]
            $m['FindingState storage (pages)'] = [ordered]@{ InRow = [long]$stor['InRow']; Lob = [long]$stor['Lob']; Overflow = [long]$stor['Ovf']; States = [long]$stor['N'] }
            # page compression: the estimate only (no rebuild here; the decision is a separate item)
            foreach ($t in 'FindingState', 'FindingStateMember') {
                try {
                    $e = @(& $s.D.Invoke "SET NOCOUNT ON; CREATE TABLE #e (o sysname, s sysname, i int, p int, cur bigint, req bigint, scur bigint, sreq bigint); INSERT #e EXEC sys.sp_estimate_data_compression_savings N'sidata', N'$t', NULL, NULL, N'PAGE'; SELECT SUM(cur) AS Cur, SUM(req) AS Req FROM #e;" @{} 'reader' | ForEach-Object { $_ })[0]
                    $m["page compression estimate $t (KB)"] = [ordered]@{ Now = [long]$e['Cur']; Page = [long]$e['Req'] }
                } catch { $m["page compression estimate $t (KB)"] = 'not measured: ' + $_.Exception.Message }
            }
            $out.Sides[$side] = $m
        }
        # every reader the same at scale too
        $script:ColsInvoke = $sides.new.D.Invoke
        # (one collection at a time: smaller statements on the runner's SQL; the states and members once)
        $compared = 0
        foreach ($one in $sides.new.Ids) {
            foreach ($rd in (Get-Readers ([long[]]@($one)))) {
                if (($rd[0] -like 'every *' -or $rd[0] -eq 'vFinding stored rows') -and $one -ne $sides.new.Ids[-1]) { continue }
                try {
                    $a = Get-Multiset $sides.base.D.Invoke $rd[1] $rd[2]; $b = Get-Multiset $sides.new.D.Invoke $rd[1] $rd[2]; $compared++
                    if ($a.Rows -ne $b.Rows -or $a.Sha -ne $b.Sha) { $bad.Add("$($rd[0]) (collection $one): base $($a.Rows) $($a.Sha) / new $($b.Rows) $($b.Sha)") }
                } catch { $bad.Add("$($rd[0]) (collection $one) could not be compared: " + $_.Exception.Message) }
            }
        }
        $out['ReadersCompared'] = $compared
        $out['ReadersIdentical'] = ($bad.Count -eq 0)
        $json = $out | ConvertTo-Json -Depth 6
        Write-Host "STATEDOC-MEASURE $json"
        $dir = Join-Path $script:Root 'tests\results'; [void](New-Item -ItemType Directory -Force -Path $dir)
        Set-Content -LiteralPath (Join-Path $dir 'statedoc-measure.json') -Value $json -Encoding utf8
        ($bad -join "`n") | Should -BeNullOrEmpty
        # the state's pages by STATISTICS IO; where no line came back, the server's own count of the request
        $pick = { param($side, $k) $x = $out.Sides[$side][$k]; if ($x.IoLines -gt 0) { [long]$x.StateLogical } else { [long]$x.RequestReads } }
        $bs = & $pick 'base' 'every state, no document (scan)'; $ns = & $pick 'new' 'every state, no document (scan)'
        $bs | Should -BeGreaterThan 0 -Because 'the reads were counted'
        $ns | Should -BeLessThan ([long]($bs / 3)) -Because "a scan of the states reads the rows only (base $bs pages, new $ns)"
        $bc = & $pick 'base' 'count by a state column (whole collection)'; $nc = & $pick 'new' 'count by a state column (whole collection)'
        $nc | Should -BeLessThan $bc -Because "a page that reads the states' columns reads fewer pages (base $bc, new $nc)"
    }
} }
