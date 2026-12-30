#Requires -Version 5.1
<#
    RETENTION BY PARTITION PER COLLECTION (REQUIREMENTS #1317, SCALE-2 #1314 (6f); first built offline 2026-11-01 as #1038 part 2
    on the branch si-v3-design/finding-partitions, brought forward 2026-11-23). The clean-up removes ~7,000 rows per 5-minute
    wake-up in paced key ranges; at the large installs millions wait. With SI_Data_RetireByPartition on (the DEFAULT -- owner 2026-11-23), a
    retired collection leaves by its own partition in seconds.

    What these tests keep true:
      * the schema: the partition function / scheme (empty, guarded) BEFORE the large tables; a new install's sidata.Finding,
        sidata.Recommendation and sidata.IssueContext ON the scheme; additive; NO procedure that runs as the owner and NO grant
        (the engine identity's rights are unchanged);
      * THE SWITCH: ON by default (not set = on), read only by the pipeline runner; set off = nothing partition-related runs and
        the paced removal (#1063 / #1315) removes rows exactly as before -- also on a partitioned new install;
      * THE GUARD (the index build job, the UPDATER's identity -- db_ddladmin + reader + writer, no VIEW DATABASE STATE): a
        collection leaves by its partition only when marked, never the published one, the newest, the one before it or a kept
        one (also when someone marked them); counts read before and after; a collection sharing its partition is left to the
        paced removal (the fallback), which still removes it;
      * THE CONVERSION of an existing install: copies the kept collections only, resumes after a lost connection and after
        a stop (an update wants to go), copies again what a run changed, swaps only on equal counts, checks later, drops later;
      * the job and the runner: an update goes first, one outcome line, the same idle-window rule as a resumable index.
    Offline (pure functions + fakes) plus runs against the test SQL Server (tests\pester\_SITestSql.ps1). Pro path.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-IndexBuild.ps1')
    . (Join-Path $script:Root 'engine\index-build\SI-IndexBuildJob.ps1')
    . (Join-Path $script:Root 'engine\pro-settings\SI-ProPartitionMove.ps1')
    $script:Schema = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-data-schema.sql')
    $script:Runner = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\flow\Invoke-SIJobFlowRun.ps1')
    $script:Quiet = { param($l, $m) }
    function script:New-LocalInvoke([string]$Db, [string]$AsUser = '') {
        # an impersonating connection is never pooled: a pooled session that still carries EXECUTE AS cannot be reset
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True" + $(if ($AsUser) { ';Pooling=False' } else { '' })
        $pre = if ($AsUser) { "EXECUTE AS USER = N'$AsUser';`n" } else { '' }
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = $pre + $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Close() }
        }.GetNewClosure()
    }
    # a database with the release's schema (-Unpartitioned: the large tables as an install made before the partitions has
    # them), and a user with exactly the UPDATER's database roles -- what the index build job runs as
    function script:New-TestDb([string]$Prefix, [switch]$Unpartitioned) {
        $db = $Prefix + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$db]" @{} 'nonquery')
        $inv = New-LocalInvoke $db
        $sql = $script:Schema
        if ($Unpartitioned) { $sql = $sql.Replace(') ON PS_SICollection (CollectionId);', ');') }
        [void](& $inv $sql @{} 'nonquery')
        [void](& $inv "CREATE USER si_test_updater WITHOUT LOGIN; ALTER ROLE db_ddladmin ADD MEMBER si_test_updater; ALTER ROLE db_datareader ADD MEMBER si_test_updater; ALTER ROLE db_datawriter ADD MEMBER si_test_updater;" @{} 'nonquery')
        [pscustomobject]@{ Name = $db; Invoke = $inv; Updater = (New-LocalInvoke $db 'si_test_updater') }
    }
    function script:Remove-TestDb([string]$Db) { try { [void](& (New-LocalInvoke 'master') "ALTER DATABASE [$Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$Db]" @{} 'nonquery') } catch { } }
    # one Detailed collection the way the data sync makes it, with -Rows findings, recommendations and issue rows
    function script:Add-Collection($Inv, [string]$Time, [int]$Rows, [string]$Status = 'Complete') {
        $cid = [int](@(& $Inv (Get-SIDataNewCollectionSql) @{ CollectionTime = $Time; Kind = 'Detailed'; RunId = ''; SolutionVersion = '3.0.test' } 'scalar') | Select-Object -Last 1)
        & $Inv @"
SET NOCOUNT ON;
DECLARE @c int = $cid;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity, Tier, RiskScore, DetailJson)
SELECT TOP ($Rows) @c, CONCAT(N'a', n.i), CONCAT(N'srv-', n.i), N'R', N'High', 1, n.i, CONCAT(N'{"i":', n.i, N'}')
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b) AS n;
INSERT sidata.Recommendation (CollectionId, AssetKey, RecommendationId, Name, Severity, Tier)
SELECT TOP ($Rows) @c, CONCAT(N'a', n.i), CONCAT(N'rec', n.i), N'n', N'High', 1
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b) AS n;
INSERT sidata.IssueContext (CollectionId, IssueKey, Findings, Assets, AssetNamesShown)
SELECT TOP ($Rows) @c, CONCAT(N'CVE-', n.i), 1, 1, 1
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b) AS n;
UPDATE sidata.Collection SET Status = N'$Status', [Rows] = $Rows WHERE CollectionId = @c;
"@ @{} 'nonquery' | Out-Null
        $cid
    }
    function script:Count($Inv, [string]$Sql) { [long](& $Inv $Sql @{} 'scalar') }
    # the rows of a move's own copy table (0 when it is not there) -- what the stop seams read; they run INSIDE the move's
    # functions (whose $inv is a culture), so they read the test database from $script:SiTestDb, never from $inv
    function script:CopyRows([string]$Table) { [long](& $script:SiTestDb ("SELECT CASE WHEN OBJECT_ID(N'sidata.{0}') IS NULL THEN 0 ELSE (SELECT COUNT(*) FROM sidata.{0}) END" -f $Table) @{} 'scalar') }
    function script:Rows3($Inv, [int]$C) { '{0}/{1}/{2}' -f (Count $Inv "SELECT COUNT(*) FROM sidata.Finding WHERE CollectionId = $C"), (Count $Inv "SELECT COUNT(*) FROM sidata.Recommendation WHERE CollectionId = $C"), (Count $Inv "SELECT COUNT(*) FROM sidata.IssueContext WHERE CollectionId = $C") }
    function script:Boundaries($Inv) { @(& $Inv "SELECT CONVERT(int, v.value) AS V FROM sys.partition_range_values AS v JOIN sys.partition_functions AS f ON f.function_id = v.function_id WHERE f.name = N'PF_SICollection' ORDER BY v.boundary_id" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [int]$_['V'] }) }
    function script:Partitioned($Inv, [string]$Table) { (Count $Inv ("SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.data_space_id = i.data_space_id WHERE s.name = N'PS_SICollection' AND i.object_id = OBJECT_ID(N'sidata.{0}') AND i.index_id IN (0, 1)" -f $Table)) -eq 1 }
    function script:Mark($Inv, [int]$C, [string]$Why = 'superseded') { [void](& $Inv ("UPDATE sidata.Collection SET RetiredAt = DATEADD(minute, -5, SYSUTCDATETIME()), RetiredWhy = N'{1}' WHERE CollectionId = {0}" -f $C, $Why) @{} 'nonquery') }
    # #1777 SI's own run record (cfg.FlowRun, what the run gate reads) as the move in place needs it: -EndedMinutesAgo the last run's end; -Running a run going now
    function script:Set-TestRunRecord($Inv, [int]$EndedMinutesAgo = 300, [switch]$Running) {
        [void](& $Inv "IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg'); IF OBJECT_ID(N'cfg.FlowRun', N'U') IS NULL CREATE TABLE cfg.FlowRun (FlowRunId NVARCHAR(64) NOT NULL PRIMARY KEY, State NVARCHAR(16) NOT NULL, StartedUtc DATETIME2(0) NOT NULL, EndedUtc DATETIME2(0) NULL, HeartbeatUtc DATETIME2(0) NULL); DELETE FROM cfg.FlowRun;" @{} 'nonquery')
        $ins = if ($Running) { "INSERT cfg.FlowRun VALUES (N'r1', N'Running', DATEADD(minute, -30, SYSUTCDATETIME()), NULL, DATEADD(minute, -1, SYSUTCDATETIME()));" } else { "INSERT cfg.FlowRun VALUES (N'r1', N'Succeeded', DATEADD(minute, -$($EndedMinutesAgo + 60), SYSUTCDATETIME()), DATEADD(minute, -$EndedMinutesAgo, SYSUTCDATETIME()), DATEADD(minute, -$EndedMinutesAgo, SYSUTCDATETIME()));" }
        [void](& $Inv $ins @{} 'nonquery')
    }
}

Describe 'the schema: the partition scheme, additive, no procedure and no grant' -Tag 'database' {
    It 'creates the empty partition function and scheme BEFORE the large tables, guarded, and the tables of a new install on it' {
        $pf = $script:Schema.IndexOf("CREATE PARTITION FUNCTION PF_SICollection (INT) AS RANGE RIGHT FOR VALUES ()")
        $pf | Should -BeGreaterThan 0
        $script:Schema | Should -Match "IF \(SELECT COUNT\(\*\) FROM sys\.partition_functions WHERE name = N'PF_SICollection'\) = 0"
        $script:Schema | Should -Match "IF \(SELECT COUNT\(\*\) FROM sys\.partition_schemes WHERE name = N'PS_SICollection'\) = 0"
        $pf | Should -BeLessThan $script:Schema.IndexOf('CREATE TABLE sidata.Finding (')
        foreach ($t in 'Finding', 'Recommendation', 'IssueContext') {
            $body = [regex]::Match($script:Schema, "(?s)CREATE TABLE sidata\.$t \((.*?)\r?\n\)( ON PS_SICollection \(CollectionId\))?;")
            $body.Groups[2].Success | Should -BeTrue -Because "a new install's $t is created on the scheme"
        }
        $script:Schema | Should -Match "CREATE TABLE sidata\.PartitionMove \("
        $script:Schema | Should -Match "CREATE TABLE sidata\.PartitionMoveTouched \("
    }
    It 'stays additive, makes no procedure that runs as the owner and grants nothing -- the engine identity''s rights are unchanged' {
        (Test-SISchemaIsAdditive -Sql $script:Schema).IsAdditive | Should -BeTrue
        $script:Schema | Should -Not -Match 'CollectionPartition(Ensure|Remove)'
        $script:Schema | Should -Not -Match 'TRUNCATE TABLE sidata\.(Finding|Recommendation|IssueContext)'
        . (Join-Path $script:Root 'engine\pro-settings\SI-EngineGrants.ps1')
        $gl = Get-SIEngineGrantList   # one array (the function writes it whole): piped from a variable, row by row
        @($gl | Where-Object { [string]$_.Target -match 'Partition' -and $_.Kind -ne 'deny' }).Count | Should -Be 0 -Because 'no new right for the engine'
        # defense in depth: the engine may never write the move's record or its touched collections (it only reads them)
        @($gl | Where-Object { [string]$_.Target -match 'Partition' } | ForEach-Object { '{0} {1}' -f $_.Target, $_.Permission } | Sort-Object) |
            Should -Be @('sidata.PartitionMove DELETE', 'sidata.PartitionMove INSERT', 'sidata.PartitionMove UPDATE', 'sidata.PartitionMoveTouched DELETE', 'sidata.PartitionMoveTouched INSERT', 'sidata.PartitionMoveTouched UPDATE')
        Get-SIEngineGrantSql | Should -Match ([regex]::Escape("IF OBJECT_ID(N'sidata.PartitionMove') IS NOT NULL EXEC (N'DENY INSERT, UPDATE, DELETE ON OBJECT::sidata.PartitionMove TO [si_engine]');"))
        Get-SIEngineGrantSql | Should -Match ([regex]::Escape("IF OBJECT_ID(N'sidata.PartitionMoveTouched') IS NOT NULL EXEC (N'DENY INSERT, UPDATE, DELETE ON OBJECT::sidata.PartitionMoveTouched TO [si_engine]');"))
        Test-SIEngineNotEngineCode -File 'engine/pro-settings/SI-ProPartitionMove.ps1' -Function 'Invoke-SIPartitionHousekeeping' | Should -BeTrue
    }
}

Describe 'the switch SI_Data_RetireByPartition: ON by default, and off is today''s behaviour' {
    It 'is in the catalog: a bool, ON by default, community, in "How long data is kept" -- no off-by-default / REMOVE-ME note' {
        $c = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'config\settings.catalog.locked.json') | ConvertFrom-Json
        $s = @($c.settings | Where-Object { $_.name -eq 'SI_Data_RetireByPartition' })
        $s.Count | Should -Be 1
        $s[0].type | Should -Be 'bool'
        $s[0].defaultText | Should -Match '^On:'
        $s[0].info.default | Should -Match '^On:'
        $s[0].edition | Should -Be 'community'
        ($s[0].description + $s[0].purpose + $s[0].info.what) | Should -Not -Match 'REMOVE-ME'
        $s[0].description | Should -Match 'On \(the default\)'
        $s[0].card | Should -Be 'How long data is kept'
        [IO.File]::ReadAllText((Join-Path $script:Root 'config\SecurityInsight.custom.sample.reference.ps1')) | Should -Match '(?m)^# \$global:SI_Data_RetireByPartition = \$true'
    }
    It 'DEFAULT ON: not set = on; off only for a real no (both copies of the rule)' {
        foreach ($f in @({ param($v) Test-SIPartitionSwitchOn -Value $v }, { param($v) Test-SIIndexBuildPartitionSwitch -Value $v })) {
            foreach ($v in @($null, '', $true, 1, '1', 'true', 'On', 'yes')) { & $f $v | Should -BeTrue -Because "'$v'" }
            foreach ($v in @($false, 0, '0', 'false', 'OFF', 'no', '$false')) { & $f $v | Should -BeFalse -Because "'$v'" }
        }
    }
    It 'DEFAULT ON in the runner: with the setting not set the runner asks for partition work; set off it does not' {
        $sb = [scriptblock]::Create('param($g) $ptWork = $false; $asked = $false; if (Test-SIIndexBuildPartitionSwitch -Value $g) { $asked = $true }; $asked')
        & $sb $null | Should -BeTrue
        & $sb $false | Should -BeFalse
        & $sb 'off' | Should -BeFalse
    }
    It 'set off = today''s behaviour: the runner reads partition work ONLY behind the switch, the paced removal and the new-collection statements carry no partition code' {
        $script:Runner | Should -Match '(?s)if \(Test-SIIndexBuildPartitionSwitch -Value \$global:SI_Data_RetireByPartition\) \{\s+try \{ \$ptWork = \[int\]\(& \$proStore\.Invoke \(Get-SIPartitionWorkSql\)'
        $script:Runner | Should -Match '\$ptWork = \$false'
        $script:Runner | Should -Match 'if \(-not \$ixDec\.Start -and \$ptWork\)'
        $script:Runner | Should -Match "SI_INDEXBUILD_PARTITIONS = '1'"
        (Get-Command Invoke-SIDataCollectionRetention).Definition | Should -Not -Match 'TRUNCATE TABLE|WITH \(PARTITIONS|PF_SICollection|SIPartition|PartitionMove|CollectionPartition(Ensure|Remove)'
        (Get-Command Invoke-SIDataRetireRangeDelete).Definition | Should -Not -Match '(?i)TRUNCATE'
        Get-SIDataNewCollectionSql | Should -Not -Match 'PF_SICollection|CollectionPartition|SPLIT RANGE'
        $ra = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\risk-analysis\_shared\RA-SqlStream.ps1'))
        $ra | Should -Not -Match 'CollectionPartition'

    }
}

Describe 'the statements and the pure parts' {
    It 'every name the move puts into a statement is bracket-quoted with '']'' doubled -- the foreign keys'' names from the catalog too' {
        $def = (Get-Command Invoke-SIProPartitionMoveTable).Definition
        $def | Should -Not -Match '\[\{\d\}\]\.\[\{\d\}\]' -Because 'never a raw [{n}].[{n}] around a catalog name'
        $def | Should -Not -Match 'REFERENCES \[\{' -Because 'the referenced schema / table are quoted by the helper'
        $def | Should -Match "\`$qn = \{ param\(\`$s\) '\[' \+ \(\[string\]\`$s\)\.Replace\('\]', '\]\]'\) \+ '\]' \}"
        $def | Should -Match 'REFERENCES \{4\}\.\{5\} \(\{6\}\)'
        foreach ($fn in 'Get-SIPartitionMoveResetSql', 'Get-SIPartitionMoveColumnstoreDropSql') { (Get-Command $fn).Definition | Should -Match "Replace\(''\]'', ''\]\]''\)|Replace\('\]', '\]\]'\)" -Because "$fn quotes its names" }
        $names = [pscustomobject]@{ Table = 'Finding'; Copy = 'Fin]ding_Partitioned'; Live = 'sidata.Finding' }
        Get-SIPartitionMoveResetSql -Names $names | Should -Match ([regex]::Escape('FROM sidata.[Fin]]ding_Partitioned] WHERE'))
    }
    It 'the removal: the guard inside one transaction under the publisher''s lock, counts before and after, roll back on any difference' {
        $s = Get-SIPartitionRemoveSql
        $s | Should -Match "sp_getapplock @Resource = N'sidata\.PublishedRun', @LockMode = N'Shared'"
        $s | Should -Match 'm\.RetiredAt IS NOT NULL'
        $s | Should -Match 'x\.DetailedCollectionId = @c'
        $s | Should -Match 'sidata\.vPublishedCollection'
        $s | Should -Match "y\.Status = N'Complete' AND y\.RetiredAt IS NULL AND y\.CollectionTime > @ct\) < 2"
        $s | Should -Match "Name = N'keep-collections'"
        $s | Should -Match 'CollectionReportCarry'
        $s.IndexOf('BEGIN TRANSACTION') | Should -BeLessThan $s.IndexOf('TRUNCATE TABLE')
        $s.IndexOf('IF @fp <> @fc') | Should -BeLessThan $s.IndexOf('TRUNCATE TABLE')
        $s | Should -Match "IF @fa <> 0 OR @ra <> 0 OR @ia <> 0 OR @fo2 <> @fo OR @ro2 <> @ro OR @io2 <> @io"
        $s | Should -Match "IF @outcome = N'truncated' COMMIT TRANSACTION; ELSE IF XACT_STATE\(\) <> 0 ROLLBACK TRANSACTION;"
        $s | Should -Not -Match 'dm_db_partition_stats' -Because 'the job''s identity has no VIEW DATABASE STATE'
        (Get-SIPartitionAheadSql) | Should -Match '@v > @top' -Because 'a boundary is cut only above every row (no row moves)'
        (Get-SIPartitionMoveSplitSql) | Should -Not -Match 'dm_db_partition_stats'
    }
    It 'Invoke-SIPartitionRemove never throws, and counts rows only when the partition WAS emptied' {
        (Invoke-SIPartitionRemove -Invoke { throw 'down' } -CollectionId '5').Outcome | Should -Be 'failed'
        $r = Invoke-SIPartitionRemove -Invoke { , @(@{ Outcome = 'not-alone'; Findings = 99; Recommendations = 9; IssueRows = 9; Merged = 0 }) } -CollectionId '5'
        $r.Findings | Should -Be 0
        $r = Invoke-SIPartitionRemove -Invoke { , @(@{ Outcome = 'truncated'; Findings = 99; Recommendations = 9; IssueRows = 3; Merged = 1 }) } -CollectionId '5'
        $r.Findings | Should -Be 99; $r.Merged | Should -Be 1
    }
    It 'the move''s plan: retired collections are never copied; a changed one or one with too many rows starts over; ready only when every kept one is exact' {
        $rows = @(
            @{ CollectionId = 1; Old = 100; Copied = 0;  Kept = 0; Touched = 0 },
            @{ CollectionId = 2; Old = 50;  Copied = 50; Kept = 1; Touched = 0 },
            @{ CollectionId = 3; Old = 50;  Copied = 50; Kept = 1; Touched = 1 },
            @{ CollectionId = 4; Old = 50;  Copied = 20; Kept = 1; Touched = 0 },
            @{ CollectionId = 5; Old = 10;  Copied = 12; Kept = 1; Touched = 0 })
        $p = Get-SIPartitionMovePlan -Rows $rows
        @($p.Done) | Should -Be @(2)
        @($p.Copy) | Should -Be @(3, 4, 5)
        @($p.Reset) | Should -Be @(3, 5)
        $p.ScopeRows | Should -Be 160
        $p.Ready | Should -BeFalse
    }
    It 'the move''s key, aligned indexes, copy (with the documents out of the row) and swap' {
        $cols = @(@{ Name = 'CollectionId'; TypeName = 'int'; MaxLength = 4; Prec = 10; Scale = 0 }, @{ Name = 'FindingId'; TypeName = 'bigint'; MaxLength = 8; Prec = 19; Scale = 0 }, @{ Name = 'IssueKey'; TypeName = 'nvarchar'; MaxLength = 512; Prec = 0; Scale = 0 })
        $ix = ConvertTo-SIPartitionMoveIndexes -Rows @(@{ Name = 'PK_Finding'; Type = 1; Uq = 1; Pk = 1; HasFilter = 0; Filter = $null; Col = 'CollectionId'; KeyOrd = 1; Incl = 0; Descending = 0 }, @{ Name = 'PK_Finding'; Type = 1; Uq = 1; Pk = 1; HasFilter = 0; Filter = $null; Col = 'FindingId'; KeyOrd = 2; Incl = 0; Descending = 0 })
        $k = Get-SIPartitionMoveKey -Indexes $ix -Columns $cols
        $k.Ok | Should -BeTrue; $k.Column | Should -Be 'FindingId'
        (Format-SIPartitionMoveColumnType -Column @{ TypeName = 'xml'; MaxLength = -1 }) | Should -BeNullOrEmpty
        $f = ConvertTo-SIPartitionMoveIndexes -Rows @(
            @{ Name = 'IX_Finding_RaOrder'; Type = 2; Uq = 0; Pk = 0; HasFilter = 1; Filter = '([RaSeq] IS NOT NULL)'; Col = 'CollectionId'; KeyOrd = 1; Incl = 0; Descending = 0 },
            @{ Name = 'IX_Finding_RaOrder'; Type = 2; Uq = 0; Pk = 0; HasFilter = 1; Filter = '([RaSeq] IS NOT NULL)'; Col = 'RaSort'; KeyOrd = 2; Incl = 0; Descending = 1 },
            @{ Name = 'IX_Finding_RaOrder'; Type = 2; Uq = 0; Pk = 0; HasFilter = 1; Filter = '([RaSeq] IS NOT NULL)'; Col = 'RaReport'; KeyOrd = 0; Incl = 1; Descending = 0 })
        Get-SIPartitionMoveIndexSql -Index $f[0] -Copy 'Finding_Partitioned' | Should -Be 'CREATE NONCLUSTERED INDEX [IX_Finding_RaOrder] ON sidata.[Finding_Partitioned] ([CollectionId], [RaSort] DESC) INCLUDE ([RaReport]) WHERE ([RaSeq] IS NOT NULL) ON PS_SICollection ([CollectionId]);'
        $n = Get-SIPartitionMoveNames -Table Finding
        (Get-SIPartitionMoveLobSql -Names $n) | Should -Match "sp_tableoption @TableNamePattern = N'sidata\.Finding_Partitioned', @OptionName = N'large value types out of row'"
        $s = Get-SIPartitionMoveSwapSql -Names $n -Key $k -Identity $true
        $s.IndexOf('WITH (TABLOCKX, HOLDLOCK)') | Should -BeLessThan $s.IndexOf('sp_rename')
        $s.IndexOf('IF @chg > 0') | Should -BeLessThan $s.IndexOf('sp_rename')
        $s | Should -Not -Match 'COUNT_BIG' -Because 'under the exclusive lock only the trigger''s notes are read (the rows were compared before it)'
        (Get-SIPartitionMovePreflightSql) | Should -Match 'is_schema_bound_reference = 1'
    }
}

Describe 'the index build job''s partition run and the runner''s window' {
    BeforeAll {
        function script:New-Seams([string]$Update = '', [string]$Status = 'done', [ref]$Called) {
            $calls = $Called
            @{
                UpdateFirst  = { $Update }.GetNewClosure()
                OtherRunning = { '' }
                Gate         = { param($h) [pscustomobject]@{ Go = $true; Reason = ''; LockTaken = $true } }
                Beat         = { param($h, $w) $true }
                ExitGate     = { param($h) $true }
                Partitions   = { param($d, $s, $k) if ($calls) { $calls.Value++ }; [pscustomobject]@{ Status = $Status; Removed = @(1, 2); Left = @(3); Lines = @() } }.GetNewClosure()
            }
        }
        $script:Req = [pscustomobject]@{ Table = ''; Index = ''; Minutes = 30; Force = $false; Partitions = $true; Keep = 3 }
        $script:Store = [pscustomobject]@{ Invoke = { param($s, $p, $m) }; Open = { } }
    }
    It 'a start for the partitions runs them, holds the lock, and ends with ONE outcome line (done -> built, progress -> paused)' {
        $n = 0; $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIIndexBuildJob -Store $script:Store -Holder 'h' -Request $script:Req -Seams (New-Seams -Called ([ref]$n)) -Log { param($m) $lines.Add($m) }
        $n | Should -Be 1
        $r.Outcome | Should -Be 'built'
        $r.ExitCode | Should -Be 0
        @($lines | Where-Object { $_ -match '^INDEX-BUILD outcome=built index=collection-partitions$' }).Count | Should -Be 1
        ($lines -join "`n") | Should -Match '2 retired collection\(s\) left by their partition, 1 left to the paced removal'
        (Invoke-SIIndexBuildJob -Store $script:Store -Holder 'h' -Request $script:Req -Seams (New-Seams -Status 'progress') -Log { param($m) }).Outcome | Should -Be 'paused'
        (Invoke-SIIndexBuildJob -Store $script:Store -Holder 'h' -Request $script:Req -Seams (New-Seams -Status 'failed') -Log { param($m) }).ExitCode | Should -Be 1
    }
    It 'THE UPDATE GOES FIRST: an update waiting = nothing done, not now' {
        $n = 0
        $r = Invoke-SIIndexBuildJob -Store $script:Store -Holder 'h' -Request $script:Req -Seams (New-Seams -Update 'an update waits' -Called ([ref]$n)) -Log { param($m) }
        $r.Outcome | Should -Be 'not-now'
        $n | Should -Be 0
    }
    It 'the stop seam the work gets says why once an update wants to go' {
        $u = [pscustomobject]@{ Why = '' }
        $seams = New-Seams; $seams.UpdateFirst = { $u.Why }.GetNewClosure(); $seams.AskSeconds = 1
        $seen = [pscustomobject]@{ Before = 'x'; After = '' }
        $seams.Partitions = { param($d, $s, $k) $seen.Before = [string](& $s); $u.Why = 'an update waits'; Start-Sleep -Seconds 2; $seen.After = [string](& $s); [pscustomobject]@{ Status = 'progress'; Removed = @(); Left = @(); Lines = @() } }.GetNewClosure()
        $null = Invoke-SIIndexBuildJob -Store $script:Store -Holder 'h' -Request $script:Req -Seams $seams -Log { param($m) }
        $seen.Before | Should -Be ''
        $seen.After | Should -Match 'an update waits'
    }
    It 'the job''s input: SI_INDEXBUILD_PARTITIONS and the keep count (at least 2)' {
        $base = @{ SI_INDEXBUILD_SERVER = 'server.database.windows.net'; SI_INDEXBUILD_DATABASE = 'sqldb-si-pro' }
        $i = Read-SIIndexBuildJobInput -Env ($base + @{ SI_INDEXBUILD_PARTITIONS = '1'; SI_INDEXBUILD_KEEP = '5' })
        $i.Request.Partitions | Should -BeTrue; $i.Request.Keep | Should -Be 5
        $i = Read-SIIndexBuildJobInput -Env ($base + @{ SI_INDEXBUILD_KEEP = '1' })
        $i.Request.Partitions | Should -BeFalse; $i.Request.Keep | Should -Be 2
    }
    It 'the runner''s window for the partitions: the same rule as a resumable index -- never while a run is due or an update waits' {
        $now = [datetime]'2026-11-23T10:00:00Z'
        $row = Get-SIPartitionWorkRow -NowUtc $now
        $d = Get-SIIndexBuildWindowDecision -Rows @($row) -NowUtc $now -NextRunUtc $now.AddHours(3) -Busy ([pscustomobject]@{ Busy = $false; Why = '' })
        $d.Start | Should -BeTrue; $d.Resumable | Should -BeTrue; $d.Minutes | Should -BeGreaterThan 0
        (Get-SIIndexBuildWindowDecision -Rows @($row) -NowUtc $now -NextRunUtc $now.AddHours(3) -RunDue $true).Start | Should -BeFalse
        (Get-SIIndexBuildWindowDecision -Rows @($row) -NowUtc $now -NextRunUtc $now.AddHours(3) -UpdateWaits 'waits').Start | Should -BeFalse
        (Get-SIIndexBuildWindowDecision -Rows @($row) -NowUtc $now -NextRunUtc $now.AddHours(3) -Busy ([pscustomobject]@{ Busy = $true; Why = 'a data sync runs' })).Start | Should -BeFalse
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine\index-build\Invoke-SIIndexBuildJob.ps1')) | Should -Match "'pro-settings', 'SI-ProPartitionMove\.ps1'"
    }
}

Describe 'the update''s bounded step: a busy install (a run always going) still converts' {
    BeforeAll {
        . (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
        $script:Upd = [IO.File]::ReadAllText((Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1'))
    }
    It 'the update runs it after the schema and the grants, on an update with new schema AND on one without, bounded (5 / 15 min), and says the next run may start later' {
        $script:Upd | Should -Match "'noop' \{(?s).*?Invoke-SIUpdaterPartitionStep -SIRoot \`$SIRoot -Store \`$Store -SchemaCurrent \`$true(?s).*?return \(& \`$res \`$true 'noop'"
        $script:Upd.IndexOf('Invoke-SIUpdaterPartitionStep -SIRoot $SIRoot -Store $Store -SchemaCurrent $false') | Should -BeGreaterThan $script:Upd.LastIndexOf('$null = Invoke-SIUpdaterEngineAccessCheck -SIRoot $SIRoot -Store $Store -Exclude $principals.ToArray()')
        $script:SIUpdaterPartitionMinutes.Applied | Should -Be 4
        $script:SIUpdaterPartitionMinutes.Current | Should -Be 8
        $script:Upd | Should -Match 'the next pipeline run may start up to \{0\} min later'
    }
    It 'DEFAULT ON for the updater; set off = nothing done; never fails the update' {
        $old = Get-Variable -Name SI_Data_RetireByPartition -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        try {
            Remove-Variable -Name SI_Data_RetireByPartition -Scope Global -ErrorAction SilentlyContinue
            Get-SIUpdaterPartitionSwitch -Get { param($n) '' } | Should -BeTrue
            # DATA-SI3-B011: the setting decides (the settings layer's global, else the database setting) -- never the job's environment
            Get-SIUpdaterPartitionSwitch -Get { param($n) 'false' } | Should -BeTrue -Because 'the job environment (-Get) is never read'
            $global:SI_Data_RetireByPartition = 'false'
            Get-SIUpdaterPartitionSwitch | Should -BeFalse
            Remove-Variable -Name SI_Data_RetireByPartition -Scope Global -ErrorAction SilentlyContinue
            if (Get-Command -Name Get-SIUpdaterSetting -ErrorAction SilentlyContinue) {
                Mock Get-SIUpdaterSetting { 'off' } -ParameterFilter { $Name -eq 'SI_Data_RetireByPartition' }
                Get-SIUpdaterPartitionSwitch | Should -BeFalse -Because 'the database setting decides when the layer set nothing'
            }
            $global:SI_Data_RetireByPartition = $false
            $lines = New-Object System.Collections.Generic.List[string]
            Invoke-SIUpdaterPartitionStep -SIRoot $script:Root -Store ([pscustomobject]@{ Invoke = { throw 'never called' } }) -Log { param($m) $lines.Add($m) } | Should -BeNullOrEmpty
            ($lines -join ' ') | Should -Match 'is off -- nothing done'
            $global:SI_Data_RetireByPartition = $true
            { Invoke-SIUpdaterPartitionStep -SIRoot $script:Root -Store ([pscustomobject]@{ Invoke = { throw 'down' } }) -Log { param($m) } } | Should -Not -Throw
        } finally { if ($null -ne $old) { $global:SI_Data_RetireByPartition = $old } else { Remove-Variable -Name SI_Data_RetireByPartition -Scope Global -ErrorAction SilentlyContinue } }
    }
    It 'A BUSY INSTALL: no idle window ever comes, yet update after update the bounded step moves the old tables onto the partitions, resumably, counts equal' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipbusy_' -Unpartitioned
        try {
            $inv = $d.Invoke
            $ids = @(); foreach ($day in 1..4) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 2000 }
            $oldCounts = @(& $inv 'SELECT CollectionId, COUNT_BIG(*) AS N FROM sidata.Finding GROUP BY CollectionId ORDER BY CollectionId' @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { '{0}:{1}' -f $_['CollectionId'], $_['N'] }) -join ','
            $store = [pscustomobject]@{ Invoke = $d.Updater }
            $lines = New-Object System.Collections.Generic.List[string]
            # update 1: a 2-second bound -- a part only
            $r1 = Invoke-SIUpdaterPartitionStep -SIRoot $script:Root -Store $store -DeadlineUtc ([datetime]::UtcNow.AddSeconds(2)) -BatchSize 50 -Log { param($m) $lines.Add($m) }
            $r1.Status | Should -Be 'progress' -Because ($lines -join ' / ')
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName IN (N'IssueContext', N'Recommendation', N'Finding')" | Should -BeGreaterThan 0 -Because 'the first update already started the move (its copy and state are in the database)'
            Partitioned $inv 'Finding' | Should -BeFalse
            ($lines -join ' / ') | Should -Match 'may start up to'
            # the next updates go on from where it stopped, until every table is on the partitions
            $n = 0
            while (-not (Partitioned $inv 'Finding') -and $n -lt 8) { $n++; $null = Invoke-SIUpdaterPartitionStep -SIRoot $script:Root -Store $store -DeadlineUtc ([datetime]::UtcNow.AddSeconds(20)) -BatchSize 500 -Log { param($m) $lines.Add($m) } }
            foreach ($t in 'Finding', 'Recommendation', 'IssueContext') { Partitioned $inv $t | Should -BeTrue -Because ($lines -join ' / ') }
            $newCounts = @(& $inv 'SELECT CollectionId, COUNT_BIG(*) AS N FROM sidata.Finding GROUP BY CollectionId ORDER BY CollectionId' @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { '{0}:{1}' -f $_['CollectionId'], $_['N'] }) -join ','
            $newCounts | Should -Be $oldCounts
        } finally { Remove-TestDb $d.Name }
    }
}

Describe 'on a real SQL Server: a resumable index build PAUSED on sidata.Finding (#1321 review, reviewer B)' {
    BeforeAll {
        function script:Get-FindingOp($Inv) { [string](& $Inv "SELECT ISNULL((SELECT TOP (1) CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')), N'')" @{} 'scalar') }
        function script:Test-OrderKey($Inv) { (Count $Inv "SELECT COUNT(*) FROM sys.indexes WHERE name = N'IX_Finding_RaOrderKey' AND object_id = OBJECT_ID(N'sidata.Finding')") -eq 1 }
        function script:Add-FindingRows($Inv, [int]$C, [int]$N) {
            [void](& $Inv @"
SET NOCOUNT ON;
INSERT sidata.Finding (CollectionId, AssetKey, RaSort, RaSeq)
SELECT TOP ($N) $C, CONCAT(N'big', n.i), n.i % 997, n.i
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN (SELECT TOP (4) 1 AS x FROM sys.all_objects) AS c) AS n;
"@ @{} 'nonquery')
        }
        # the job's own statement for the order index (online, resumable), started on its own connection and PAUSED while it
        # runs -- as the job's window ends; finished too early = more rows and again
        function script:Start-PausedOrderKey($Db, $Inv, [int]$C, [string]$Name = 'IX_Finding_RaOrderKey', [string]$Statement = '') {
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($Db.Name);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=False"
            $stmt = if ($Statement) { $Statement } else { (Get-SIIndexBuildRunSql -Row (Get-SIRaOrderIndexDefinition) -Minutes 60).Sql }
            for ($try = 0; $try -lt 3; $try++) {
                if ((Count $Inv ("SELECT COUNT(*) FROM sys.indexes WHERE name = N'{0}' AND object_id = OBJECT_ID(N'sidata.Finding')" -f $Name)) -eq 1) { [void](& $Inv ("DROP INDEX [{0}] ON sidata.Finding" -f $Name) @{} 'nonquery') }
                $cn = New-Object System.Data.SqlClient.SqlConnection $cs; $cn.Open()
                try {
                    $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 0; $cmd.CommandText = $stmt
                    $task = $cmd.ExecuteNonQueryAsync()
                    $sw = [Diagnostics.Stopwatch]::StartNew()
                    while (-not $task.IsCompleted -and $sw.Elapsed.TotalSeconds -lt 120) {
                        $opNow = [string](& $Inv ("SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'{0}'), N'')" -f $Name) @{} 'scalar')
                        if ($opNow -eq 'RUNNING') { try { [void](& $Inv ("ALTER INDEX [{0}] ON sidata.Finding PAUSE" -f $Name) @{} 'nonquery') } catch { }; break }
                        Start-Sleep -Milliseconds 20
                    }
                    try { $task.Wait() } catch { }   # a paused statement ends with an error
                } finally { $cn.Dispose() }
                if ([string](& $Inv ("SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'{0}'), N'')" -f $Name) @{} 'scalar') -eq 'PAUSED') { return $true }
                Add-FindingRows $Inv $C (400000 * [Math]::Pow(2, $try))
            }
            $false
        }
    }
    It 'skipped while it is paused (INFO, the lease given up, never a failure; WARNING from the 7th in a row); resumed and built, the next step cuts the partitions; its own count row; the job''s stall count and abort on the real database' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sippause_'
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            $null = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            $ids = @(); foreach ($day in 1..5) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 40 }
            Add-FindingRows $inv $ids[4] 400000
            Mark $inv $ids[0]
            (Start-PausedOrderKey $d $inv $ids[4]) | Should -BeTrue -Because 'the test needs a build that is really paused on sidata.Finding'
            $total = Count $inv 'SELECT COUNT_BIG(*) FROM sidata.Finding'
            # window 1: skipped -- nothing changed, one INFO line, the lease free again
            $h1 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            $h1.Status | Should -Be 'progress' -Because ($h1.Lines -join ' / ')
            ($h1.Lines -join "`n") | Should -Match 'partitions: INFO the index build job builds IX_Finding_RaOrderKey on sidata\.Finding a window at a time, paused between its windows \([0-9.]+ % done, resumable\) -- this partition step is skipped until it is built'
            ($h1.Lines -join "`n") | Should -Not -Match 'WARNING'
            @($h1.Removed).Count | Should -Be 0
            Rows3 $inv $ids[0] | Should -Be '40/40/40'
            (Get-FindingOp $inv) | Should -Be 'PAUSED' -Because 'the step never touches a paused build that moves'
            (Enter-SIPartitionLease -Invoke $upd -Holder 'mover:probe') | Should -BeTrue -Because 'the skipped step gave the lease up'
            Exit-SIPartitionLease -Invoke $upd -Holder 'mover:probe'
            # the update's steps (they never count a window without progress): from the 7th in a row, ONE WARNING a run
            foreach ($n in 2..7) { $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) } }
            @($h.Lines | Where-Object { $_ -match 'partitions: WARNING the collection partitions have waited 7 runs in a row for the index build of IX_Finding_RaOrderKey on sidata\.Finding' }).Count | Should -Be 1 -Because ($h.Lines -join ' / ')
            (Get-FindingOp $inv) | Should -Be 'PAUSED' -Because 'the update''s steps never abort it'
            # the next window resumes and finishes it: the step goes on and cuts the retired collection's partition
            [void](& $inv 'ALTER INDEX IX_Finding_RaOrderKey ON sidata.Finding RESUME' @{} 'nonquery')
            (Test-OrderKey $inv) | Should -BeTrue; (Get-FindingOp $inv) | Should -Be ''
            $h2 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            ($h2.Lines -join "`n") | Should -Not -Match 'is skipped until it is built'
            @($h2.Removed | ForEach-Object { [int]$_.CollectionId }) | Should -Contain $ids[0] -Because ($h2.Lines -join ' / ')
            Rows3 $inv $ids[0] | Should -Be '0/0/0'
            Count $inv 'SELECT COUNT_BIG(*) FROM sidata.Finding' | Should -Be ($total - 40) -Because 'exactly the retired collection''s rows went'
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'(paused-build)'" | Should -Be 0 -Because 'the count ends with the build'
            # paused again: its own row, said by name; the job's stall statements on the real database
            Mark $inv $ids[1]
            (Start-PausedOrderKey $d $inv $ids[4]) | Should -BeTrue
            $total2 = Count $inv 'SELECT COUNT_BIG(*) FROM sidata.Finding'
            # PROBE (printed, one try, no rows added): does SQL start a SECOND resumable build on the table beside the paused one?
            try { [void](& $inv 'CREATE INDEX IX_Finding_ProbeSecond ON sidata.Finding (CollectionId, AssetKey) WITH (ONLINE = ON, RESUMABLE = ON, MAX_DURATION = 1 MINUTES)' @{} 'nonquery'); Write-Host '    PROBE a second resumable build beside a paused one: allowed (built)' }
            catch { Write-Host ('    PROBE a second resumable build beside a paused one: refused -- {0}' -f $_.Exception.Message) }
            if ((Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE name = N'IX_Finding_ProbeSecond' AND object_id = OBJECT_ID(N'sidata.Finding')") -eq 1) { Write-Host '    PROBE: it paused at its 1 minute -- aborted'; [void](& $inv 'ALTER INDEX IX_Finding_ProbeSecond ON sidata.Finding ABORT' @{} 'nonquery') }
            if ((Count $inv "SELECT COUNT(*) FROM sys.indexes WHERE name = N'IX_Finding_ProbeSecond' AND object_id = OBJECT_ID(N'sidata.Finding')") -eq 1) { [void](& $inv 'DROP INDEX IX_Finding_ProbeSecond ON sidata.Finding' @{} 'nonquery') }
            $h3 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            ($h3.Lines -join "`n") | Should -Match 'partitions: INFO the index build job builds IX_Finding_RaOrderKey on sidata\.Finding a window at a time'
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'(paused-build):IX_Finding_RaOrderKey'" | Should -Be 1
            # a window the job resumed it in without progress counts, a moved one resets (the job's own statement, as the updater's identity)
            $cnt = { param($m) [int](& $upd (Get-SIIndexStallSql -Mode Count) @{ I = 'IX_Finding_RaOrderKey'; Moved = $m } 'scalar') }
            (& $cnt '0') | Should -Be 1; (& $cnt '0') | Should -Be 2; (& $cnt '1') | Should -Be 0; (& $cnt '0') | Should -Be 1
            # the job's abort of a stalled build: the paused operation gone, its row gone, the index not there (built again later)
            [void](& $upd (Get-SIIndexStallSql -Mode Abort -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey') @{} 'nonquery')
            (Get-FindingOp $inv) | Should -Be ''; (Test-OrderKey $inv) | Should -BeFalse
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName LIKE N'(paused-build)%'" | Should -Be 0
            # nothing paused any more: the step goes on and cuts the retired collection; every other row as it was
            $h5 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            @($h5.Removed | ForEach-Object { [int]$_.CollectionId }) | Should -Contain $ids[1] -Because ($h5.Lines -join ' / ')
            Count $inv 'SELECT COUNT_BIG(*) FROM sidata.Finding' | Should -Be ($total2 - 40) -Because 'every row as it was, apart from the retired collection'        } finally { Remove-TestDb $d.Name }
    }
}
Describe 'on a real SQL Server: a new install (the tables made on the partitions)' {
    It 'THE GUARD: retired collections leave by their partition in all three tables; the published, the newest, the one before it and the kept ones never -- also when marked; counts read back' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipart_'
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            foreach ($t in 'Finding', 'Recommendation', 'IssueContext') { Partitioned $inv $t | Should -BeTrue -Because "a new install's $t is on the scheme" }
            (Boundaries $inv).Count | Should -Be 0 -Because 'created empty: nothing is cut while the switch is off'
            # the job's first idle window: the boundaries ahead (as the UPDATER's identity)
            $h0 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 3 -Sleep { param($ms) }
            $h0.Status | Should -BeIn @('done', 'nothing') -Because ($h0.Lines -join ' / ')
            (Boundaries $inv).Count | Should -BeGreaterOrEqual 16
            $ids = @(); foreach ($day in 1..7) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 40 }
            # the published run is the SECOND oldest: kept whatever its age
            [void](& $inv ("INSERT sidata.PublishedRun (Name, DetailedCollectionId, Source, PublishedAt) VALUES (N'current', {0}, N'run', '2026-10-02T12:00:00')" -f $ids[1]) @{} 'nonquery')
            # the product's own marking (keep 3): 1, 3 and 4 are marked; 2 (published), 5, 6, 7 are kept
            $m = Invoke-SIDataCollectionRetention -Invoke $inv -Log $script:Quiet -NowUtc ([datetime]'2026-10-08T00:00:00Z') -StaleDays 0 -MarkOnly -KeepCollections 3
            $m.Status | Should -Be 'ok'
            Count $inv 'SELECT COUNT(*) FROM sidata.Collection WHERE RetiredAt IS NOT NULL' | Should -Be 3
            $reader = 'SELECT FindingId, CollectionId, AssetKey, RiskScore FROM sidata.Finding WHERE CollectionId IN (SELECT CollectionId FROM sidata.Collection WHERE RetiredAt IS NULL) ORDER BY FindingId'
            $line = { param($r) @($r | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_['FindingId'], $_['CollectionId'], $_['AssetKey'], $_['RiskScore'] }) -join ';' }
            $before = & $line (& $inv $reader @{} 'reader')
            $total = Count $inv 'SELECT COUNT(*) FROM sidata.Finding'
            $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 3 -Sleep { param($ms) }
            @($h.Removed | ForEach-Object { [int]$_.CollectionId } | Sort-Object) | Should -Be @($ids[0], $ids[2], $ids[3]) -Because ($h.Lines -join ' / ')
            foreach ($r in $h.Removed) { $r.Findings | Should -Be 40; $r.Recommendations | Should -Be 40; $r.IssueRows | Should -Be 40 }
            foreach ($c in $ids[0], $ids[2], $ids[3]) { Rows3 $inv $c | Should -Be '0/0/0' }
            foreach ($c in $ids[1], $ids[4], $ids[5], $ids[6]) { Rows3 $inv $c | Should -Be '40/40/40' }
            Count $inv 'SELECT COUNT(*) FROM sidata.Finding' | Should -Be ($total - 120) -Because 'exactly the three collections'' rows went'
            (& $line (& $inv $reader @{} 'reader')) | Should -Be $before -Because 'a reader''s query returns the same rows'
            Count $inv 'SELECT COUNT(*) FROM sidata.Collection WHERE RetiredAt IS NOT NULL' | Should -Be 3 -Because 'the collection rows stay marked; the paced removal finishes them'
            # SOMEONE MARKS the published, the newest, the one before it and a kept one: the guard still refuses every one
            foreach ($c in $ids[1], $ids[4], $ids[5], $ids[6]) { Mark $inv $c }
            $h2 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 3 -Sleep { param($ms) }
            @($h2.Removed).Count | Should -Be 0 -Because ($h2.Lines -join ' / ')
            @($h2.Left | Where-Object { $_.Outcome -ne 'refused' }).Count | Should -Be 0
            ($h2.Lines -join ' / ') | Should -Match 'published'
            foreach ($c in $ids[1], $ids[4], $ids[5], $ids[6]) { Rows3 $inv $c | Should -Be '40/40/40' }
            # the statement itself, asked directly for the newest one
            (Invoke-SIPartitionRemove -Invoke $upd -CollectionId ([string]$ids[6]) -Keep 3).Outcome | Should -Be 'refused'
        } finally { Remove-TestDb $d.Name }
    }
    It 'THE FALLBACK and SWITCH OFF: collections made before their partition share one -- left to the paced removal, which still removes them; with no boundary cut (switch off) the paced removal works exactly as before' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipfb_'
        try {
            $inv = $d.Invoke
            # switch off: no boundary is ever cut -- one partition, exactly as an unpartitioned table
            $ids = @(); foreach ($day in 1..5) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 25 }
            Mark $inv $ids[0]; Mark $inv $ids[1]
            $h = Invoke-SIPartitionHousekeeping -Invoke $d.Updater -Keep 2 -Sleep { param($ms) }
            @($h.Removed).Count | Should -Be 0 -Because 'the collections share the one partition made before the boundaries'
            @($h.Left | ForEach-Object { $_.Outcome } | Sort-Object -Unique) | Should -Be @('not-alone')
            Rows3 $inv $ids[0] | Should -Be '25/25/25'
            # the paced removal (the runner's wake-up, off or on) removes them, and only them
            $r = Invoke-SIDataCollectionRetention -Invoke $inv -Log $script:Quiet -NowUtc ([datetime]'2026-10-06T00:00:00Z') -StaleDays 0 -KeepCollections 2
            @($r.Removed | ForEach-Object { [int]$_.CollectionId } | Sort-Object) | Should -Be @($ids[0], $ids[1], $ids[2])
            foreach ($c in $ids[0], $ids[1], $ids[2]) { Rows3 $inv $c | Should -Be '0/0/0' }
            foreach ($c in $ids[3], $ids[4]) { Rows3 $inv $c | Should -Be '25/25/25' }
        } finally { Remove-TestDb $d.Name }
    }
}

Describe 'on a real SQL Server: converting an existing install (the old tables)' {
    It 'THE CONVERSION: kept collections only, resumes after a lost connection and after a stop, copies again what changed, swaps on equal counts, then retired collections leave by partition; checked and dropped in later windows' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipmove_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            Partitioned $inv 'Finding' | Should -BeFalse
            $ids = @(); foreach ($day in 1..4) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 250 }
            Mark $inv $ids[0]
            $reader = 'SELECT FindingId, CollectionId, AssetKey, AssetName, RiskScore, DetailJson FROM sidata.vCurrentFinding ORDER BY FindingId'
            $line = { param($rows) @($rows | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { '{0}|{1}|{2}|{3}|{4}|{5}' -f $_['FindingId'], $_['CollectionId'], $_['AssetKey'], $_['AssetName'], $_['RiskScore'], $_['DetailJson'] }) -join ';' }
            $maxId = Count $inv 'SELECT MAX(FindingId) FROM sidata.Finding'

            # 1. a LOST CONNECTION part way through Finding (as the updater's identity)
            $script:CopyCalls = 0
            $flaky = { param([string]$sql, $p, [string]$mode) if ($sql -match 'INSERT sidata\.\[Finding_Partitioned\]') { $script:CopyCalls++; if ($script:CopyCalls -gt 3) { throw 'the connection was lost' } }; & $upd $sql $p $mode }.GetNewClosure()
            $r1 = Invoke-SIProPartitionMove -Invoke $flaky -BudgetMinutes 30 -BatchSize 100 -Sleep { param($ms) }
            @($r1.Tables | Where-Object { $_.Table -eq 'IssueContext' })[0].State | Should -BeIn @('swapped', 'checked') -Because ($r1.Lines -join ' / ')
            @($r1.Tables | Where-Object { $_.Table -eq 'Recommendation' })[0].State | Should -BeIn @('swapped', 'checked')
            @($r1.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -Be 'failed'
            Partitioned $inv 'Finding' | Should -BeFalse -Because 'the install keeps working on the old table'
            $part1 = Count $inv 'SELECT COUNT(*) FROM sidata.Finding_Partitioned'; $siP1 = $part1
            $part1 | Should -BeGreaterThan 0

            # 2. a STOP (an update wants to go) after two more ranges: resumable, said, nothing swapped
            # the stop comes once the copy has grown by a few ranges (the counts ask the seam too)
            $stop = { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.Finding_Partitioned');" @{} 'scalar') -gt ($siP1 + 150)) { 'an update waits' } else { '' } }.GetNewClosure()
            $r2 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 100 -Sleep { param($ms) } -ShouldStop $stop
            $f2 = @($r2.Tables | Where-Object { $_.Table -eq 'Finding' })[0]
            $f2.State | Should -Be 'copying' -Because ($r2.Lines -join ' / ')
            $f2.StopWhy | Should -Be 'an update waits' -Because $f2.Text
            $f2.Text | Should -Match 'stopped: an update waits'
            Count $inv 'SELECT COUNT(*) FROM sidata.Finding_Partitioned' | Should -BeGreaterThan $part1 -Because 'it went on from where the copy stood'
            Partitioned $inv 'Finding' | Should -BeFalse

            # 3. a run changes a collection that was copied already (the trigger notes it) and adds a new one
            [void](& $inv ("UPDATE sidata.Finding SET RiskScore = 999 WHERE CollectionId = {0} AND AssetKey = N'a0'" -f $ids[1]) @{} 'nonquery')
            Count $inv ("SELECT COUNT(*) FROM sidata.PartitionMoveTouched WHERE TableName = N'Finding' AND CollectionId = {0}" -f $ids[1]) | Should -Be 1
            $ids += Add-Collection $inv '2026-10-05T08:00:00' 40
            $before = & $line (& $inv $reader @{} 'reader')
            $oldCounts = @(& $inv ("SELECT CollectionId, COUNT_BIG(*) AS N FROM sidata.Finding WHERE CollectionId <> {0} GROUP BY CollectionId ORDER BY CollectionId" -f $ids[0]) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { '{0}:{1}' -f $_['CollectionId'], $_['N'] }) -join ','

            # 4. the next idle window (the job's step) finishes the move and swaps
            $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -BatchSize 100 -Sleep { param($ms) }
            @($h.Move.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -BeIn @('swapped', 'checked') -Because ($h.Lines -join ' / ')
            foreach ($t in 'Finding', 'Recommendation', 'IssueContext') { Partitioned $inv $t | Should -BeTrue -Because "$t is on the scheme now" }
            $newCounts = @(& $inv ("SELECT CollectionId, COUNT_BIG(*) AS N FROM sidata.Finding WHERE CollectionId <> {0} GROUP BY CollectionId ORDER BY CollectionId" -f $ids[0]) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { '{0}:{1}' -f $_['CollectionId'], $_['N'] }) -join ','
            $newCounts | Should -Be $oldCounts -Because 'every kept collection has exactly its rows'
            Count $inv ("SELECT COUNT(*) FROM sidata.Finding WHERE CollectionId = {0}" -f $ids[0]) | Should -Be 0 -Because 'the retired collection was not copied'
            Count $inv ("SELECT COUNT(*) FROM sidata.Finding WHERE CollectionId = {0} AND AssetKey = N'a0' AND RiskScore = 999" -f $ids[1]) | Should -Be 1 -Because 'the collection changed after it was copied was copied again'
            (& $line (& $inv $reader @{} 'reader')) | Should -Be $before -Because 'a reader''s query returns the same rows'
            Count $inv "SELECT COUNT(*) FROM sys.triggers WHERE name LIKE N'TR[_]%[_]PartitionMove'" | Should -Be 0
            Count $inv "SELECT COUNT(*) FROM sys.foreign_keys WHERE name = N'FK_Finding_Collection' AND parent_object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 1
            Count $inv "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.Finding') AND large_value_types_out_of_row = 1" | Should -Be 1 -Because 'the documents stay out of the row'
            $newId = Count $inv ("INSERT sidata.Finding (CollectionId, AssetKey) OUTPUT inserted.FindingId VALUES ({0}, N'new')" -f $ids[4])
            $newId | Should -BeGreaterThan $maxId -Because 'the identity goes on above every id the old table gave'
            [void](& $inv ("DELETE FROM sidata.Finding WHERE FindingId = {0}" -f $newId) @{} 'nonquery')

            # 5. retired collections now leave by their partition (the newest two and the kept ones stay)
            Mark $inv $ids[1]
            $h2 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            @($h2.Removed | ForEach-Object { [int]$_.CollectionId }) | Should -Contain $ids[1] -Because ($h2.Lines -join ' / ')
            Rows3 $inv $ids[1] | Should -Be '0/0/0'
            foreach ($c in $ids[2], $ids[3]) { Rows3 $inv $c | Should -Be '250/250/250' }
            Rows3 $inv $ids[4] | Should -Be '40/40/40'

            # 6. a LATER window checks, the one after drops the old table
            $r3 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 5 -StartedUtc ([datetime]::UtcNow.AddMinutes(2)) -Sleep { param($ms) }
            @($r3.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -BeIn @('checked', 'done') -Because ('the window of step 5 may have checked it already: ' + ($r3.Lines -join ' / '))
            $r4 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 5 -StartedUtc ([datetime]::UtcNow.AddMinutes(4)) -Sleep { param($ms) }
            @($r4.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -Be 'done'
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Unpartitioned') IS NULL THEN 0 ELSE 1 END" | Should -Be 0
            $r4.Status | Should -Be 'done'
            # the runner's own read (the engine's identity, data only): nothing waits once every table is done and nothing is retired with rows
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName IN (N'Finding', N'Recommendation', N'IssueContext') AND State = N'done'" | Should -Be 3
        } finally { Remove-TestDb $d.Name }
    }
    It 'the ENGINE (role si_engine, its shipped grants): its write to Finding is still noted by the move''s trigger, but a direct write to the move''s record or its touched rows is refused' -Skip:(-not $script:LocalSql) {
        . (Join-Path $script:Root 'engine\pro-settings\SI-EngineGrants.ps1')
        $d = New-TestDb 'sipdeny_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            $ids = @(); foreach ($day in 1..2) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 50 }
            # the engine's user exactly as an install has it: the role si_engine with the shipped grants and DENYs, nothing else
            [void](& $inv ("CREATE USER si_test_engine WITHOUT LOGIN;`n" + (Get-SIEngineGrantSql -UserName 'si_test_engine')) @{} 'nonquery')
            Count $inv "SELECT IS_ROLEMEMBER(N'si_engine', N'si_test_engine')" | Should -Be 1
            Count $inv "SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND state = 'D' AND major_id IN (OBJECT_ID(N'sidata.PartitionMove'), OBJECT_ID(N'sidata.PartitionMoveTouched'))" | Should -Be 6
            $eng = New-LocalInvoke $d.Name 'si_test_engine'
            # the move starts (as the index build job, the updater's identity) and stops in Finding's copy: its trigger is on the old table
            $script:DenyCopyCalls = 0
            $flaky = { param([string]$sql, $p, [string]$mode) if ($sql -match 'INSERT sidata\.\[Finding_Partitioned\]') { $script:DenyCopyCalls++; if ($script:DenyCopyCalls -gt 1) { throw 'the connection was lost' } }; & $upd $sql $p $mode }.GetNewClosure()
            $r = Invoke-SIProPartitionMove -Invoke $flaky -BudgetMinutes 30 -BatchSize 20 -Sleep { param($ms) }
            @($r.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -Be 'failed' -Because ($r.Lines -join ' / ')
            Count $inv "SELECT COUNT(*) FROM sys.triggers WHERE parent_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 1
            [void](& $inv "DELETE FROM sidata.PartitionMoveTouched" @{} 'nonquery')
            # 1. the engine's own write to Finding: allowed, and the trigger records the touched collection (ownership chain)
            [void](& $eng ("UPDATE sidata.Finding SET RiskScore = 777 WHERE CollectionId = {0} AND AssetKey = N'a0'" -f $ids[0]) @{} 'nonquery')
            Count $inv ("SELECT COUNT(*) FROM sidata.Finding WHERE CollectionId = {0} AND RiskScore = 777" -f $ids[0]) | Should -Be 1
            Count $inv ("SELECT COUNT(*) FROM sidata.PartitionMoveTouched WHERE TableName = N'Finding' AND CollectionId = {0}" -f $ids[0]) | Should -Be 1 -Because 'the trigger reaches the touched table through the ownership chain'
            [void](& $eng ("INSERT sidata.Finding (CollectionId, AssetKey) VALUES ({0}, N'engine-new')" -f $ids[1]) @{} 'nonquery')
            Count $inv ("SELECT COUNT(*) FROM sidata.PartitionMoveTouched WHERE TableName = N'Finding' AND CollectionId = {0}" -f $ids[1]) | Should -Be 1
            # 2. the engine may READ the record (the runner's wake-up does)
            Count $eng "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'Finding'" | Should -Be 1
            # 3. a direct write as the engine: refused, nothing changed
            $state = [string](& $inv "SELECT State FROM sidata.PartitionMove WHERE TableName = N'Finding'" @{} 'scalar')
            { & $eng "UPDATE sidata.PartitionMove SET State = N'checked' WHERE TableName = N'Finding'" @{} 'nonquery' } | Should -Throw '*denied*'
            { & $eng "INSERT sidata.PartitionMove (TableName, State) VALUES (N'Other', N'checked')" @{} 'nonquery' } | Should -Throw '*denied*'
            { & $eng "DELETE FROM sidata.PartitionMove" @{} 'nonquery' } | Should -Throw '*denied*'
            { & $eng "DELETE FROM sidata.PartitionMoveTouched" @{} 'nonquery' } | Should -Throw '*denied*'
            { & $eng "UPDATE sidata.PartitionMoveTouched SET CollectionId = 0" @{} 'nonquery' } | Should -Throw '*denied*'
            { & $eng "INSERT sidata.PartitionMoveTouched (TableName, CollectionId) VALUES (N'Finding', 0)" @{} 'nonquery' } | Should -Throw '*denied*'
            [string](& $inv "SELECT State FROM sidata.PartitionMove WHERE TableName = N'Finding'" @{} 'scalar') | Should -Be $state
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'Other'" | Should -Be 0
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMoveTouched WHERE TableName = N'Finding'" | Should -Be 2
            # 4. the job (the updater's identity) still writes them: the move goes on and swaps
            $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -BatchSize 100 -Sleep { param($ms) }
            @($h.Move.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -BeIn @('swapped', 'checked') -Because ($h.Lines -join ' / ')
        } finally { Remove-TestDb $d.Name }
    }
    It 'a table that cannot be moved without changing what readers see (a grant on the table itself) is left alone and says why' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipblk_' -Unpartitioned
        try {
            $inv = $d.Invoke
            [void](& $inv 'GRANT SELECT ON OBJECT::sidata.IssueContext TO public;' @{} 'nonquery')
            $r = Invoke-SIProPartitionMoveTable -Invoke $d.Updater -Table IssueContext
            $r.State | Should -Be 'blocked' -Because $r.Text
            $r.Text | Should -Match 'a right is granted on the table itself'
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.IssueContext_Partitioned') IS NULL THEN 0 ELSE 1 END" | Should -Be 0
        } finally { Remove-TestDb $d.Name }
    }
}

Describe 'stability and data quality of the move (review 2026-11-23)' {
    BeforeAll {
        . (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
        $script:Upd2 = [IO.File]::ReadAllText((Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1'))
    }
    It 'ITEM 1: the update''s step beats the install''s lock before every range and its budget stays near 10 min with the longest overrun' {
        $script:Upd2 | Should -Match 'Invoke-SIUpdaterLockBeat -What ''the collection partitions'' -Force'
        $script:Upd2 | Should -Match 'Invoke-SIPartitionHousekeeping -Invoke \$Store\.Invoke -DeadlineUtc \$dl -Keep \$kp -Log \$Log -BatchSize \$BatchSize -ShouldStop \$beat -Holder'
        ($script:SIUpdaterPartitionMinutes.Current + [Math]::Ceiling($script:SIPartitionStatementSeconds / 60.0)) | Should -BeLessOrEqual 10
        $script:SIUpdaterPartitionMinutes.Applied | Should -BeLessThan $script:SIUpdaterPartitionMinutes.Current
        [IO.File]::ReadAllText((Join-Path $script:Root 'container\updater\_shared\SI-UpdaterRunGate.ps1')) | Should -Match 'LockStaleMinutes = 15'
    }
    It 'ITEM 1: the stop seam the step hands over beats the lock (a fake beat counts every call)' {
        $script:Beats = 0
        function global:Invoke-SIUpdaterLockBeat { param([string]$What, [switch]$Force) $script:Beats++; $true }
        try {
            # the seam exactly as the step builds it (read from the source), called twice

            ($script:Upd2 -match '\$beat = \{ if \(Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue\) \{ \$null = Invoke-SIUpdaterLockBeat -What ''the collection partitions'' -Force \}; '''' \}') | Should -BeTrue
            $beat = { if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What 'the collection partitions' -Force }; '' }
            & $beat | Should -Be ''
            & $beat | Out-Null
            $script:Beats | Should -Be 2
        } finally { Remove-Item function:global:Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue }
    }
    It 'ITEM 3: every statement of the step carries a time limit (the store''s 4th argument); both stores honour it' {
        $got = [pscustomobject]@{ T = $null }
        $b = New-SIPartitionBoundedInvoke -Invoke { param($s, $p, $m, $t) $got.T = $t; 1 }.GetNewClosure() -Seconds 77
        $null = & $b 'SELECT 1' @{} 'scalar'
        $got.T | Should -Be 77
        $null = & (New-SIPartitionBoundedInvoke -Invoke { param($s, $p, $m) 1 }) 'SELECT 1' @{} 'scalar'   # a 3-argument seam still works
        [IO.File]::ReadAllText((Join-Path $script:Root 'container\updater\Start-SIUpdater.ps1')) | Should -Match '\$cmd\.CommandTimeout = \[Math\]::Max\(0, \$TimeoutSeconds\)'
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine\index-build\Invoke-SIIndexBuildJob.ps1')) | Should -Match '\$cmd\.CommandTimeout = \[Math\]::Max\(0, \$TimeoutSeconds\)'
        (Get-Command Invoke-SIPartitionHousekeeping).Definition | Should -Match 'New-SIPartitionBoundedInvoke -Invoke \$Invoke -Seconds \$StatementSeconds'
    }
    It 'ITEM 3: counts per kept collection only (seeks), never one grouped scan of the whole table; every loop asks the stop seam' {
        $n = Get-SIPartitionMoveNames -Table Finding
        $ids = Get-SIPartitionMoveIdsSql -Names $n
        $ids | Should -Match 'WHILE @nx IS NOT NULL'
        $ids | Should -Not -Match 'GROUP BY'
        Get-SIPartitionMoveCountOneSql -Names $n | Should -Match 'WHERE CollectionId = @c'
        $d = (Get-Command Invoke-SIProPartitionMoveTable).Definition
        $d | Should -Match "Get-SIPartitionMoveResetSql -Names \`$n\) @\{ CollectionId = \[string\]\`$c \} 'scalar'\) -gt 0\) \{ \`$swr = & \`$stopNow"
        $d | Should -Match 'SELECT @@ROWCOUNT;" -f \$cpq, \$rs, \$rt, \$rc, \$col\) @\{\} ''scalar''\) -gt 0\) \{\s+\$swf = & \$stopNow'
        (Get-Command -Name Get-SIPartitionMoveCountsSql -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty -Because 'the whole-table count is gone'
    }
    It 'ITEM 4: the swap compares BEFORE the lock -- under it only the trigger''s notes; the plan is ready only when every kept collection is verified' {
        $n = Get-SIPartitionMoveNames -Table Finding
        $key = [pscustomobject]@{ Ok = $true; Column = 'FindingId'; Type = 'bigint'; PkName = 'PK_Finding'; Why = '' }
        $s = Get-SIPartitionMoveSwapSql -Names $n -Key $key -Identity $true -ScopeRows 10
        $s | Should -Not -Match 'COUNT_BIG|GROUP BY'
        $s.IndexOf('PartitionMoveTouched WHERE TableName') | Should -BeLessThan $s.IndexOf('sp_rename')
        $p = Get-SIPartitionMovePlan -Rows @(@{ CollectionId = 2; Old = 5; Copied = 5; Kept = 1; Touched = 0; Verified = 0 })
        $p.Ready | Should -BeFalse; @($p.Verify) | Should -Be @(2)
        (Get-SIPartitionMovePlan -Rows @(@{ CollectionId = 2; Old = 5; Copied = 5; Kept = 1; Touched = 0; Verified = 1 })).Ready | Should -BeTrue
        (Get-SIPartitionMovePlan -Rows @(@{ CollectionId = 2; Old = 5; Copied = 5; Kept = 1; Touched = 0; Verified = 1 }) -Incomplete).Ready | Should -BeFalse
    }
    It 'ITEM 5: room for the copy is checked first (refused with one line); the columnstore index goes INSIDE the swap; switched off = cleaned up' {
        $space = @{ TableBytes = 100GB; TableRows = 10000000; MaxBytes = 250GB; UsedBytes = 200GB }
        $r = Test-SIPartitionMoveRoom -Space $space -KeptRows 5000000
        $r.Fits | Should -BeFalse -Because '62.5 GB needed, 25 GB free after the margin'
        $r.Text | Should -Match 'the copy needs about'
        (Test-SIPartitionMoveRoom -Space @{ TableBytes = 10GB; TableRows = 1000; MaxBytes = 250GB; UsedBytes = 50GB } -KeptRows 500).Fits | Should -BeTrue
        (Test-SIPartitionMoveRoom -Space @{ TableBytes = 10GB; TableRows = 1000; MaxBytes = $null; UsedBytes = 50GB } -KeptRows 500).Fits | Should -BeTrue
        $n = Get-SIPartitionMoveNames -Table Finding
        $key = [pscustomobject]@{ Ok = $true; Column = 'FindingId'; Type = 'bigint'; PkName = 'PK_Finding'; Why = '' }
        $s = Get-SIPartitionMoveSwapSql -Names $n -Key $key
        $s | Should -Match 'DROP INDEX \[NCCI_Finding_Load\] ON sidata\.\[Finding\]'
        $s.IndexOf('BEGIN TRANSACTION') | Should -BeLessThan $s.IndexOf('DROP INDEX [NCCI_Finding_Load]')
        (Get-Command Invoke-SIProPartitionMoveTable).Definition | Should -Not -Match 'Get-SIPartitionMoveColumnstoreDropSql' -Because 'never dropped before the copy'
        $script:Upd2 | Should -Match 'Invoke-SIPartitionMoveStop -Invoke'
        $script:SIPartitionGiveUpWindows | Should -BeGreaterThan 0
    }
    It 'ITEM 7: a failed check is TERMINAL -- the runner''s work query skips it (no restart every wake-up)' {
        Get-SIPartitionWorkSql | Should -Match "State IN \(N'blocked', N'gave-up', N'check-differs', N'waiting-space'\)"
        $script:SIPartitionTerminalStates | Should -Contain 'check-differs'
        (Get-Command Invoke-SIProPartitionMoveTable).Definition | Should -Match "-State 'check-differs'"
    }
    It 'NIT: one lock order -- the partition truncate empties IssueContext, Recommendation, Finding, the order the paced removal uses' {
        $s = Get-SIPartitionRemoveSql
        $s.IndexOf('TRUNCATE TABLE sidata.IssueContext') | Should -BeLessThan $s.IndexOf('TRUNCATE TABLE sidata.Recommendation')
        $s.IndexOf('TRUNCATE TABLE sidata.Recommendation') | Should -BeLessThan $s.IndexOf('TRUNCATE TABLE sidata.Finding')
        $o = @($script:SIDataRetireTables['Detailed'] | Where-Object { $_ -in 'IssueContext', 'Recommendation', 'Finding' })
        ($o -join ',') | Should -Be 'IssueContext,Recommendation,Finding'
        (Get-SIPartitionMoveNextSize -Current 4000 -ElapsedMs 10 -MaxRows 5000) | Should -Be 5000 -Because 'a range never carries more than the bytes cap'
    }

    It 'ITEM 2: ONE mover at a time (the lease); a stale lease is taken over; a second mover does nothing' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'siplease_'
        try {
            $upd = $d.Updater
            Enter-SIPartitionLease -Invoke $upd -Holder 'job' | Should -BeTrue
            Enter-SIPartitionLease -Invoke $upd -Holder 'job' | Should -BeTrue -Because 'its own holder beats it'
            Enter-SIPartitionLease -Invoke $upd -Holder 'updater' | Should -BeFalse
            $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Holder 'updater' -Sleep { param($ms) }
            ($h.Lines -join ' ') | Should -Match 'another mover works on the collection partitions'
            (Boundaries $d.Invoke).Count | Should -Be 0 -Because 'the second mover did nothing'
            [void](& $d.Invoke "UPDATE sidata.PartitionMove SET UpdatedAt = DATEADD(minute, -10, SYSUTCDATETIME()) WHERE TableName = N'(mover)'" @{} 'nonquery')
            Enter-SIPartitionLease -Invoke $upd -Holder 'updater' | Should -BeTrue -Because 'a lease not beaten for longer than the limit is free'
            Exit-SIPartitionLease -Invoke $upd -Holder 'updater'
            Enter-SIPartitionLease -Invoke $upd -Holder 'job' | Should -BeTrue
        } finally { Remove-TestDb $d.Name }
    }
    It 'ITEM 2 SELF-HEAL + DATA QUALITY: a copy that lost its low keys is copied again; a value written behind the trigger''s back stops the swap; a column added WITH VALUES restarts the copy; equal data swaps' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipdq_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            $ids = @(); foreach ($day in 1..3) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 300 }
            # the two smaller tables first, then Finding copied but not swapped (a stop right before the swap)
            $r0 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 100 -Sleep { param($ms) } -ShouldStop { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.Finding_Partitioned');" @{} 'scalar') -ge 900) { 'an update waits' } else { '' } }.GetNewClosure()
            Partitioned $inv 'Finding' | Should -BeFalse -Because ($r0.Lines -join ' / ')
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL THEN 0 ELSE 1 END" | Should -Be 1 -Because ($r0.Lines -join ' / ')
            # (a) SELF-HEAL: the copy's low keys of one collection are lost (the race the review found) -- the copy cannot go on
            [void](& $inv ("DELETE TOP (50) FROM sidata.Finding_Partitioned WHERE CollectionId = {0} AND FindingId IN (SELECT TOP (50) FindingId FROM sidata.Finding_Partitioned WHERE CollectionId = {0} ORDER BY FindingId)" -f $ids[0]) @{} 'nonquery')
            # (b) a value changed with the trigger switched off (what a schema change's backfill looks like to the move)
            [void](& $inv ("DISABLE TRIGGER sidata.TR_Finding_PartitionMove ON sidata.Finding; UPDATE sidata.Finding SET DetailJson = N'{{""changed"":1}}' WHERE CollectionId = {0} AND AssetKey = N'a7'; ENABLE TRIGGER sidata.TR_Finding_PartitionMove ON sidata.Finding;" -f $ids[1]) @{} 'nonquery')
            $r1 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 100 -Sleep { param($ms) }
            Partitioned $inv 'Finding' | Should -BeFalse -Because ('no swap while a copy is short or holds other values: ' + ($r1.Lines -join ' / '))
            Count $inv ("SELECT COUNT(*) FROM sidata.PartitionMoveTouched WHERE TableName = N'Finding' AND CollectionId IN ({0}, {1})" -f $ids[0], $ids[1]) | Should -Be 2 -Because 'both are copied again next time'
            # (c) a column added WITH VALUES mid-move
            [void](& $inv "ALTER TABLE sidata.Finding ADD SiTestFlag INT NOT NULL CONSTRAINT DF_Finding_SiTestFlag DEFAULT 7 WITH VALUES;" @{} 'nonquery')
            $r2 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 100 -Sleep { param($ms) }
            $n = 0; while (-not (Partitioned $inv 'Finding') -and $n -lt 5) { $n++; $r2 = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 500 -Sleep { param($ms) } }
            Partitioned $inv 'Finding' | Should -BeTrue -Because ('equal data swaps once the copy is redone: ' + ($r2.Lines -join ' / '))
            Count $inv 'SELECT COUNT(*) FROM sidata.Finding WHERE SiTestFlag = 7' | Should -Be 900 -Because 'the copy was made again with the column''s values'
            Count $inv ("SELECT COUNT(*) FROM sidata.Finding WHERE CollectionId = {0} AND AssetKey = N'a7' AND DetailJson = N'{{""changed"":1}}'" -f $ids[1]) | Should -Be 1
            foreach ($c in $ids) { Rows3 $inv $c | Should -Be '300/300/300' }
        } finally { Remove-TestDb $d.Name }
    }
    It 'ITEM 5: a move that cannot converge gives up and cleans up (no copy, no trigger); switched off mid-move = cleaned up too' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipgive_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            $ids = @(); foreach ($day in 1..3) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 200 }
            $null = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 100 -Sleep { param($ms) } -ShouldStop { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.Finding_Partitioned');" @{} 'scalar') -ge 300) { 'an update waits' } else { '' } }.GetNewClosure()
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL THEN 0 ELSE 1 END" | Should -Be 1
            # the windows before: runs kept changing what was copied
            [void](& $inv "UPDATE sidata.PartitionMove SET Attempts = $($script:SIPartitionGiveUpWindows - 1) WHERE TableName = N'Finding'" @{} 'nonquery')
            [void](& $inv ("UPDATE sidata.Finding SET RiskScore = 1 WHERE CollectionId = {0} AND AssetKey = N'a1'" -f $ids[0]) @{} 'nonquery')
            $siLim = (Count $inv 'SELECT COUNT(*) FROM sidata.Finding_Partitioned') + 50
            $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -BatchSize 50 -Sleep { param($ms) } -ShouldStop { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.Finding_Partitioned');" @{} 'scalar') -ge $siLim) { 'a run is due' } else { '' } }.GetNewClosure()
            $r.State | Should -Be 'gave-up' -Because $r.Text
            $r.Text | Should -Match 'gave up after'
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL AND OBJECT_ID(N'sidata.TR_Finding_PartitionMove', N'TR') IS NULL THEN 1 ELSE 0 END" | Should -Be 1 -Because 'no copy and no trigger are left behind'
            Count $inv "SELECT COUNT(*) FROM sidata.Finding" | Should -Be 600 -Because 'nothing current changed'
            # #1777: for Finding the give-up is NOT terminal any more -- the runner asks for the job again, and the next window
            # moves the table IN PLACE (its indexes rebuilt online onto the partitions)
            [void](& $inv "IF NOT EXISTS (SELECT 1 FROM sidata.PartitionMove WHERE TableName = N'(boundaries)') INSERT sidata.PartitionMove (TableName, State, ScopeRows) VALUES (N'(boundaries)', N'ready', 1000);" @{} 'nonquery')
            Count $inv (Get-SIPartitionWorkSql).Replace('@Low', '4') | Should -Be 1 -Because 'the runner starts the job for the move in place'
            Set-TestRunRecord $inv 300
            $ip = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $ip.State | Should -Be 'done' -Because $ip.Text
            $ip.Text | Should -Match 'moved onto the collection partitions in place'
            Count $inv "SELECT COUNT(*) FROM sidata.Finding" | Should -Be 600 -Because 'the rows never left the table'
            Count $inv "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id" | Should -Be 0 -Because 'every index is on the scheme'
        } finally { Remove-TestDb $d.Name }
    }
    It 'ITEM 5: switched off while a table is being copied -- the update''s step removes its copy and trigger and says so' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipoff_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            $null = Add-Collection $inv '2026-10-01T08:00:00' 300
            $rOff = Invoke-SIProPartitionMoveTable -Invoke $upd -Table IssueContext -BatchSize 100 -Sleep { param($ms) } -ShouldStop { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.IssueContext_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.IssueContext_Partitioned');" @{} 'scalar') -ge 100) { 'stop' } else { '' } }.GetNewClosure()
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.IssueContext_Partitioned') IS NULL THEN 0 ELSE 1 END" | Should -Be 1
            $old = Get-Variable -Name SI_Data_RetireByPartition -Scope Global -ValueOnly -ErrorAction SilentlyContinue
            try {
                $global:SI_Data_RetireByPartition = $false
                $lines = New-Object System.Collections.Generic.List[string]
                $null = Invoke-SIUpdaterPartitionStep -SIRoot $script:Root -Store ([pscustomobject]@{ Invoke = $upd }) -Log { param($m) $lines.Add($m) }
                ($lines -join ' / ') | Should -Match 'IssueContext: the move stopped -- SI_Data_RetireByPartition is off'
            } finally { if ($null -ne $old) { $global:SI_Data_RetireByPartition = $old } else { Remove-Variable -Name SI_Data_RetireByPartition -Scope Global -ErrorAction SilentlyContinue } }
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.IssueContext_Partitioned') IS NULL AND OBJECT_ID(N'sidata.TR_IssueContext_PartitionMove', N'TR') IS NULL THEN 1 ELSE 0 END" | Should -Be 1
            Count $inv 'SELECT COUNT(*) FROM sidata.IssueContext' | Should -Be 300
        } finally { Remove-TestDb $d.Name }
    }
    It 'ITEM 5: no room for the copy -- refused before it is made, one line, nothing created' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipspace_' -Unpartitioned
        try {
            $inv = $d.Invoke
            $null = Add-Collection $inv '2026-10-01T08:00:00' 200
            # the database's answer about its room, as a full one would give it (every other statement as it is)
            $full = { param($s, $p, $m) if ($s -match 'MaxSizeInBytes') { return , @(@{ TableBytes = 900MB; TableRows = 200; MaxBytes = 1GB; UsedBytes = 950MB }) }; & $d.Updater $s $p $m }.GetNewClosure()
            $r = Invoke-SIProPartitionMoveTable -Invoke $full -Table IssueContext -Sleep { param($ms) }
            $r.State | Should -Be 'waiting-space' -Because $r.Text
            $r.Text | Should -Match 'the copy is not made'
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.IssueContext_Partitioned') IS NULL AND OBJECT_ID(N'sidata.TR_IssueContext_PartitionMove', N'TR') IS NULL THEN 1 ELSE 0 END" | Should -Be 1
            (Get-SIPartitionMoveValue ((ConvertTo-SIPartitionMoveRows (& $inv (Get-SIPartitionMoveSpaceSql) @{ Live = 'sidata.IssueContext' } 'reader')) | Select-Object -First 1) 'TableRows') | Should -Be 200 -Because 'the real room read works on the test server'
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '#1777 CAPACITY-WATCH-1: sidata.Finding moved IN PLACE (its indexes rebuilt online onto the collection partitions)' {
    BeforeAll {
        # every column of every row of sidata.Finding, in key order, as ONE digest (data quality: the move keeps each value)
        $script:FindingDigestSql = "SELECT CONCAT(COUNT_BIG(*), N'|', CONVERT(nvarchar(64), HASHBYTES('SHA2_256', STRING_AGG(CONVERT(nvarchar(max), h.H), N',') WITHIN GROUP (ORDER BY h.FindingId)), 2)) FROM (SELECT f.FindingId, CONVERT(nvarchar(64), HASHBYTES('SHA2_256', (SELECT f.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)), 2) AS H FROM sidata.Finding AS f) AS h"
        $script:NotOnSchemeSql = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id"
        $script:IndexPlacesSql = "SELECT STRING_AGG(CONCAT(i.name, N'@', i.data_space_id), N',') WITHIN GROUP (ORDER BY i.index_id) FROM sys.indexes AS i WHERE i.object_id = OBJECT_ID(N'sidata.Finding')"
        function script:Get-Digest($Inv) { [string](& $Inv $script:FindingDigestSql @{} 'scalar') }
    }
    It 'the statements: every index by its own name, DROP_EXISTING + ONLINE on the scheme; RESUMABLE + MAX_DURATION only where SQL Server allows it' {
        $k = [pscustomobject]@{ Name = 'PK_Finding'; Type = 1; Unique = $true; Pk = $true; Filter = ''; KeyCols = [System.Collections.Generic.List[object]]@([pscustomobject]@{ Col = 'CollectionId'; Desc = $false }, [pscustomobject]@{ Col = 'FindingId'; Desc = $false }); Includes = [System.Collections.Generic.List[string]]@() }
        $s = Get-SIPartitionInPlaceIndexSql -Index $k -Table 'Finding' -Minutes 5 -Resumable
        $s | Should -Be 'CREATE UNIQUE CLUSTERED INDEX [PK_Finding] ON sidata.[Finding] ([CollectionId], [FindingId]) WITH (DROP_EXISTING = ON, ONLINE = ON, RESUMABLE = ON, MAX_DURATION = 5 MINUTES) ON PS_SICollection ([CollectionId]);'
        $f = [pscustomobject]@{ Name = 'IX_Finding_RaSeq'; Type = 2; Unique = $false; Pk = $false; Filter = '([RaSeq] IS NOT NULL)'; KeyCols = [System.Collections.Generic.List[object]]@([pscustomobject]@{ Col = 'CollectionId'; Desc = $false }, [pscustomobject]@{ Col = 'RiskScore'; Desc = $true }); Includes = [System.Collections.Generic.List[string]]@('AssetKey') }
        (Test-SIPartitionInPlaceResumable -Index $f) | Should -BeFalse -Because 'SQL Server refuses RESUMABLE for a filtered index'
        $f.Filter = ''
        (Test-SIPartitionInPlaceResumable -Index $f) | Should -BeTrue
        (Test-SIPartitionInPlaceResumable -Index $f -LobColumns @('AssetKey')) | Should -BeFalse -Because 'nor for one that includes a MAX column'
        (Test-SIPartitionInPlaceResumable -Index $k) | Should -BeTrue
        (Test-SIPartitionInPlaceResumable -Index $k -HasFiltered) | Should -BeFalse -Because 'nor for the clustered key of a table with a filtered index (measured on the runner): it is rebuilt online in one go'
        $script:SIPartitionInPlace.MinOneGoMinutes | Should -BeGreaterThan 0
        (Get-SIPartitionInPlaceIndexSql -Index $f -Table 'Finding') | Should -Be 'CREATE NONCLUSTERED INDEX [IX_Finding_RaSeq] ON sidata.[Finding] ([CollectionId], [RiskScore] DESC) INCLUDE ([AssetKey]) WITH (DROP_EXISTING = ON, ONLINE = ON) ON PS_SICollection ([CollectionId]);'
        Test-SIPartitionInPlaceTable -Table 'Finding' | Should -BeTrue
        Test-SIPartitionInPlaceTable -Table 'IssueContext' | Should -BeFalse -Because 'the two small tables keep the copy (they converge)'
        $script:SIPartitionInPlace.AfterWindows | Should -BeLessThan $script:SIPartitionGiveUpWindows
        # the runner's work query: Finding's give-up is not terminal; the job's / guard's view of the move's own build is RUNNING
        Get-SIPartitionWorkSql | Should -Match "AND NOT \(TableName = N'Finding' AND State IN \(N'gave-up', N'waiting-space'\)\)"
        Get-SIResumableOpsSql | Should -Match "UPDATE b SET S = N'RUNNING', O = 1 FROM @b AS b WHERE b\.T = N'sidata\.Finding' AND EXISTS \(SELECT 1 FROM sidata\.PartitionMove AS m WHERE m\.TableName = N'\(inplace\)' AND m\.Note = b\.I\)"
        (Get-Command Invoke-SIPartitionMoveStop).Definition | Should -Match 'Get-SIPartitionInPlaceAbortSql'
    }
    It 'THE INTERNAL CASE: Finding''s copy had given up (terminal before) -- the next window moves it in place, every row and value kept; a retired collection then leaves by TRUNCATE; a rerun changes nothing' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipinpl_' -Unpartitioned
        Set-TestRunRecord $d.Invoke 300
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            $ids = @(); foreach ($day in 1..4) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 300 }
            [void](& $inv "UPDATE sidata.Finding SET DetailJson = REPLICATE(CONVERT(nvarchar(max), N'x'), 9000) WHERE AssetKey = N'a3'" @{} 'nonquery')   # documents out of the row
            Mark $inv $ids[0]
            # the state the internal install's Finding is in: its copy gave up
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'gave-up', N'gave up after 12 windows')" @{} 'nonquery')
            $before = Get-Digest $inv
            $ident = Count $inv "SELECT IDENT_CURRENT(N'sidata.Finding')"
            $r = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 500 -Sleep { param($ms) }
            $f = @($r.Tables | Where-Object { $_.Table -eq 'Finding' })[0]
            $f.State | Should -Be 'done' -Because ($r.Lines -join ' / ')
            $f.Text | Should -Match 'in place'
            Count $inv $script:NotOnSchemeSql | Should -Be 0 -Because 'every index of Finding is on the scheme'
            @($r.Lines | Where-Object { $_ -match '^partitions: Finding: in place: index [0-9]+ of [0-9]+ \(PK_Finding\) on the partitions -- [0-9,.]+ MB, [0-9.]+ min; [0-9]+ of [0-9]+ indexes on the partitions' }).Count | Should -Be 1 -Because 'PROGRESS: one line per slice / index'
            (Get-Digest $inv) | Should -Be $before -Because 'the rows never left the table: every value of every row the same'
            Count $inv "SELECT IDENT_CURRENT(N'sidata.Finding')" | Should -Be $ident
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL AND OBJECT_ID(N'sidata.Finding_Unpartitioned') IS NULL AND OBJECT_ID(N'sidata.TR_Finding_PartitionMove', N'TR') IS NULL THEN 1 ELSE 0 END" | Should -Be 1 -Because 'no copy, no old table, no trigger'
            Count $inv "SELECT COUNT(*) FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.Finding') AND large_value_types_out_of_row = 1" | Should -Be 1
            Count $inv "SELECT COUNT(*) FROM sys.foreign_keys WHERE name = N'FK_Finding_Collection' AND parent_object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 1
            Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 0
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'Finding' AND State = N'done'" | Should -Be 1
            # a run goes on writing the table as before
            $newId = Count $inv ("INSERT sidata.Finding (CollectionId, AssetKey) OUTPUT inserted.FindingId VALUES ({0}, N'new')" -f $ids[3])
            $newId | Should -BeGreaterThan $ident
            [void](& $inv ("DELETE FROM sidata.Finding WHERE FindingId = {0}" -f $newId) @{} 'nonquery')
            # the IO this item is about: a retired collection leaves by its partition (TRUNCATE), not row by row
            $null = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 5 -StartedUtc ([datetime]::UtcNow.AddMinutes(2)) -Sleep { param($ms) }
            $null = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 5 -StartedUtc ([datetime]::UtcNow.AddMinutes(4)) -Sleep { param($ms) }
            Mark $inv $ids[1]
            $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            @($h.Removed | ForEach-Object { [int]$_.CollectionId }) | Should -Contain $ids[1] -Because ($h.Lines -join ' / ')
            ($h.Lines -join "`n") | Should -Match ('partitions: collection {0} left by its partition -- findings 300' -f $ids[1])
            Rows3 $inv $ids[1] | Should -Be '0/0/0'
            foreach ($c in $ids[2], $ids[3]) { Rows3 $inv $c | Should -Be '300/300/300' }
            # RERUN: nothing changes -- same state, same index places, same rows
            $places = [string](& $inv $script:IndexPlacesSql @{} 'scalar'); $d2 = Get-Digest $inv
            $again = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $again.State | Should -Be 'done' -Because $again.Text
            [string](& $inv $script:IndexPlacesSql @{} 'scalar') | Should -Be $places
            (Get-Digest $inv) | Should -Be $d2
            $h2 = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            ($h2.Lines -join "`n") | Should -Not -Match 'in place'
            (Get-Digest $inv) | Should -Be $d2
        } finally { Remove-TestDb $d.Name }
    }
    It 'ONLY A RENAME in the copy''s way (a grant on the table itself): Finding is moved in place instead of being blocked; the grant stays' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipinpg_' -Unpartitioned
        Set-TestRunRecord $d.Invoke 300
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 200 }
            [void](& $inv 'GRANT SELECT ON OBJECT::sidata.Finding TO public;' @{} 'nonquery')
            $before = Get-Digest $inv
            $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r.State | Should -Be 'done' -Because $r.Text
            $r.Text | Should -Match 'its copy would need a rename'
            Count $inv $script:NotOnSchemeSql | Should -Be 0
            (Get-Digest $inv) | Should -Be $before
            Count $inv "SELECT COUNT(*) FROM sys.database_permissions WHERE class = 1 AND major_id = OBJECT_ID(N'sidata.Finding') AND permission_name = N'SELECT'" | Should -Be 1 -Because 'nothing was renamed: the grant is where it was'
            # a foreign key pointing at the table stays a reason not to move it, in place too
            $d3 = New-TestDb 'sipinpf_' -Unpartitioned
            try {
                [void](& $d3.Invoke 'CREATE TABLE dbo.SiTestRef (CollectionId INT NOT NULL, FindingId BIGINT NOT NULL, CONSTRAINT FK_SiTestRef_Finding FOREIGN KEY (CollectionId, FindingId) REFERENCES sidata.Finding (CollectionId, FindingId));' @{} 'nonquery')
                [void](& $d3.Invoke 'GRANT SELECT ON OBJECT::sidata.Finding TO public;' @{} 'nonquery')
                $b = Invoke-SIProPartitionMoveTable -Invoke $d3.Updater -Table Finding
                $b.State | Should -Be 'blocked' -Because $b.Text
                $b.Text | Should -Match 'cannot be moved without changing what readers see: .*a foreign key points at it'
                Count $d3.Invoke $script:NotOnSchemeSql | Should -BeGreaterThan 0
            } finally { Remove-TestDb $d3.Name }
        } finally { Remove-TestDb $d.Name }
    }
    It 'RESUMABLE: the move''s own build paused between windows is its own (never a skip, RUNNING to the job and the guard); the next window resumes it and finishes; switched off = aborted, every row as it was' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipinpr_' -Unpartitioned
        Set-TestRunRecord $d.Invoke 300
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            $ids = @(); foreach ($day in 1..3) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 40 }
            # many rows, so a build can be paused while it runs
            $big = { param($n) [void](& $inv ("SET NOCOUNT ON; INSERT sidata.Finding (CollectionId, AssetKey, RiskScore) SELECT TOP ({0}) {1}, CONCAT(N'big', n.i), n.i FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN (SELECT TOP (4) 1 AS x FROM sys.all_objects) AS c) AS n;" -f $n, $ids[2]) @{} 'nonquery') }.GetNewClosure()
            & $big 400000
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'gave-up', N'gave up')" @{} 'nonquery')
            $ix = @(ConvertTo-SIPartitionMoveIndexes -Rows (ConvertTo-SIPartitionMoveRows (& $inv (Get-SIPartitionMoveIndexesSql) @{ Obj = 'sidata.Finding' } 'reader')) | Where-Object { $_.Name -eq 'IX_Finding_Asset' })[0]
            $stmt = Get-SIPartitionInPlaceIndexSql -Index $ix -Table 'Finding' -Minutes 60 -Resumable
            $paused = $false
            for ($try = 0; $try -lt 3 -and -not $paused; $try++) {
                [void](& $inv (Get-SIPartitionInPlaceMarkSql) @{ Mark = '(inplace)'; I = 'IX_Finding_Asset' } 'nonquery')
                $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($d.Name);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=False"
                $cn = New-Object System.Data.SqlClient.SqlConnection $cs; $cn.Open()
                try {
                    $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 0; $cmd.CommandText = $stmt
                    $task = $cmd.ExecuteNonQueryAsync(); $sw = [Diagnostics.Stopwatch]::StartNew()
                    while (-not $task.IsCompleted -and $sw.Elapsed.TotalSeconds -lt 120) {
                        $opNow = [string](& $inv "SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'IX_Finding_Asset'), N'')" @{} 'scalar')
                        if ($opNow -eq 'RUNNING') { try { [void](& $inv 'ALTER INDEX IX_Finding_Asset ON sidata.Finding PAUSE' @{} 'nonquery') } catch { }; break }
                        Start-Sleep -Milliseconds 20
                    }
                    try { $task.Wait() } catch { }
                } finally { $cn.Dispose() }
                $paused = [string](& $inv "SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'IX_Finding_Asset'), N'')" @{} 'scalar') -eq 'PAUSED'
                if (-not $paused) {
                    # finished too early: back where it was, more rows, again
                    [void](& $inv 'CREATE INDEX IX_Finding_Asset ON sidata.Finding (AssetKey, CollectionId) INCLUDE (ConfigurationId, Cve, Severity, Tier, RiskScore) WITH (DROP_EXISTING = ON) ON [PRIMARY];' @{} 'nonquery')
                    & $big (400000 * [int][Math]::Pow(2, $try + 1))
                }
            }
            $paused | Should -BeTrue -Because 'the test needs the move''s own build really paused'
            $before = Get-Digest $inv
            # the job's and the data sync guard's view: the move's own build reads RUNNING (never resumed / aborted by them)
            $op = @(ConvertTo-SIPartitionMoveRows (& $upd (Get-SIResumableOpsSql) @{} 'reader') | Where-Object { [string]$_['I'] -eq 'IX_Finding_Asset' })[0]
            [string]$op['S'] | Should -Be 'RUNNING'
            # switched off: the paused build is aborted, nothing else changes; switched on again the move starts over in place
            $stop = @(Invoke-SIPartitionMoveStop -Invoke $upd)
            ($stop -join ' / ') | Should -Match 'Finding: the move in place stopped'
            Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 0
            (Get-Digest $inv) | Should -Be $before
            # paused again, then the next idle window: not skipped, the boundaries wait, it is resumed and every index moved
            [void](& $inv (Get-SIPartitionInPlaceMarkSql) @{ Mark = '(inplace)'; I = 'IX_Finding_Asset' } 'nonquery')
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$($d.Name);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=False"); $cn.Open()
            try {
                $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 0; $cmd.CommandText = $stmt
                $task = $cmd.ExecuteNonQueryAsync(); $sw = [Diagnostics.Stopwatch]::StartNew()
                while (-not $task.IsCompleted -and $sw.Elapsed.TotalSeconds -lt 120) {
                    if ([string](& $inv "SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'IX_Finding_Asset'), N'')" @{} 'scalar') -eq 'RUNNING') { try { [void](& $inv 'ALTER INDEX IX_Finding_Asset ON sidata.Finding PAUSE' @{} 'nonquery') } catch { }; break }
                    Start-Sleep -Milliseconds 20
                }
                try { $task.Wait() } catch { }
            } finally { $cn.Dispose() }
            $pausedAgain = [string](& $inv "SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'IX_Finding_Asset'), N'')" @{} 'scalar') -eq 'PAUSED'
            Mark $inv $ids[0]
            $h = Invoke-SIPartitionHousekeeping -Invoke $upd -Keep 2 -Sleep { param($ms) }
            ($h.Lines -join "`n") | Should -Not -Match 'is skipped until it is built' -Because 'the move''s own build is not someone else''s'
            if ($pausedAgain) { ($h.Lines -join "`n") | Should -Match 'boundaries ahead wait while the move in place rebuilds IX_Finding_Asset' }
            ($h.Lines -join "`n") | Should -Match 'partitions: Finding: .*moved onto the collection partitions in place'
            Count $inv $script:NotOnSchemeSql | Should -Be 0
            Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 0
            Count $inv ("SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId <> {0}" -f $ids[0]) | Should -Be ((Count $inv 'SELECT 0') + [long](($before -split '\|')[0]) - 40) -Because 'every row kept, apart from the retired collection the same window removed'
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '3.1.115 review A-B1: the move''s own paused build never stalls the partition step' {
    It 'the runner sets the Finding rows aside while the move in place is underway (a paused one of another build stays); off / not underway = nothing set aside; not readable = set aside' {
        $f = [pscustomobject]@{ Table = 'sidata.Finding'; Name = 'IX_Finding_New'; State = 'waiting'; Statement = 'CREATE INDEX IX_Finding_New ON sidata.Finding (CollectionId)' }
        $p = [pscustomobject]@{ Table = 'sidata.Finding'; Name = 'IX_Finding_Other'; State = 'paused'; Statement = 'CREATE INDEX IX_Finding_Other ON sidata.Finding (CollectionId)' }
        $c = [pscustomobject]@{ Table = 'sidata.CiRecord'; Name = 'IX_CiRecord_X'; State = 'waiting'; Statement = 'CREATE INDEX IX_CiRecord_X ON sidata.CiRecord (CollectionId)' }
        $s = Select-SIIndexRowsBesideMove -Rows @($f, $p, $c) -Underway $true
        @($s.Rows | ForEach-Object { $_.Name }) | Should -Be @('IX_Finding_Other', 'IX_CiRecord_X')
        $s.Held[0].Why | Should -Match 'the partition step goes first'
        @((Select-SIIndexRowsBesideMove -Rows @($f, $c) -Underway $false).Rows).Count | Should -Be 2
        @((Select-SIIndexRowsBesideMove -Rows @($f, $c) -Underway $true -SwitchOn $false).Rows).Count | Should -Be 2 -Because 'switched off no partition step runs -- nothing waits for it'
        @((Select-SIIndexRowsBesideMove -Rows @($f, $c) -Invoke { throw 'denied' }).Rows | ForEach-Object { $_.Name }) | Should -Be @('IX_CiRecord_X') -Because 'not readable = set aside, nothing on a guess'
        # the job's own guard: the build on the table is the move's own -> 'partitions', never 'wait'
        $own = [pscustomobject]@{ Table = 'sidata.Finding'; Index = 'IX_Finding_Asset'; State = 'RUNNING'; Percent = 40.0; AgeMinutes = $null; Own = $true }
        $pf = Get-SIIndexBuildPausedFirst -Row $f -Ops @($own) -Rows @($f) -Shipped ([pscustomobject]@{ Known = $true; Keys = @{} })
        $pf.Action | Should -Be 'partitions'; $pf.Why | Should -Match 'the partition step finishes it first'
        $own.Own = $false
        (Get-SIIndexBuildPausedFirst -Row $f -Ops @($own) -Rows @($f) -Shipped ([pscustomobject]@{ Known = $true; Keys = @{} })).Action | Should -Be 'wait'
        # wiring: the runner sets them aside BEFORE the window decision; the job ends 'waiting' on 'partitions'
        $i = $script:Runner.IndexOf('Select-SIIndexRowsBesideMove -Rows $ixRows -Invoke $proStore.Invoke -SwitchOn $ptSwitch')
        $i | Should -BeGreaterThan 0
        $i | Should -BeLessThan $script:Runner.IndexOf('$ixDec = Get-SIIndexBuildWindowDecision -Rows $ixRows')
        (Get-Command Invoke-SIIndexBuildJob).Definition | Should -Match ([regex]::Escape("if (`$pf.Action -eq 'partitions') { & `$end 'waiting' `$pf.Why; return }"))
    }
    It 'on a real SQL Server: a window ended with the clustered key on the scheme and the move''s own build paused -- the next idle wake-up runs the partition step, not the index job (the columnstore row and a new Finding index wait)' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipinb1_' -Unpartitioned
        try {
            $inv = $d.Invoke
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 50 }
            # the state after the first window of the move in place: the clustered key ON the scheme, Finding 'rebuilding', the
            # move's own build (an index of the table) marked -- the review's scenario, steps 1-3
            $k = @(ConvertTo-SIPartitionMoveIndexes -Rows (ConvertTo-SIPartitionMoveRows (& $inv (Get-SIPartitionMoveIndexesSql) @{ Obj = 'sidata.Finding' } 'reader')) | Where-Object { [int]$_.Type -eq 1 })[0]
            [void](& $inv (Get-SIPartitionInPlaceIndexSql -Index $k -Table 'Finding') @{} 'nonquery')
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'rebuilding', N'moving in place')" @{} 'nonquery')
            [void](& $inv (Get-SIPartitionInPlaceMarkSql) @{ Mark = '(inplace)'; I = 'IX_Finding_Asset' } 'nonquery')
            [void](& $inv (Get-SIPartitionInPlaceRecordSaveSql) @{ Row = '(inplace-state)'; S = 'started'; F = '0'; P = '1'; M = '0'; N = '' } 'nonquery')
            (Read-SIColumnstorePartitionState -Invoke $inv -Table 'sidata.Finding').OnScheme | Should -BeTrue
            $now = [datetime]::UtcNow
            $rows = @([pscustomobject]@{ Table = 'sidata.Finding'; Name = 'NCCI_Finding_Load'; State = 'waiting'; Statement = (Get-SIColumnstoreStatement -Index @((Get-SIColumnstoreContract).Indexes | Where-Object { $_.Name -eq 'NCCI_Finding_Load' })[0]); SinceUtc = $now.AddDays(-8); EstMinutes = 30; ForcedUtc = $null; LastStartUtc = $null },
                      [pscustomobject]@{ Table = 'sidata.Finding'; Name = 'IX_Finding_New'; State = 'waiting'; Statement = 'CREATE INDEX IX_Finding_New ON sidata.Finding (CollectionId)'; SinceUtc = $now.AddDays(-8); EstMinutes = 5; ForcedUtc = $null; LastStartUtc = $null })
            # the runner's two filters, in its order, on the real database
            $r1 = @((Select-SIColumnstoreRowsNotHeld -Rows $rows -Invoke $inv -SwitchOn $true).Rows)
            @($r1 | ForEach-Object { $_.Name }) | Should -Not -Contain 'NCCI_Finding_Load' -Because 'the clustered key on the scheme is not "moved" while the move in place is rebuilding'
            $r2 = @((Select-SIIndexRowsBesideMove -Rows $r1 -Invoke $inv -SwitchOn $true).Rows)
            $r2.Count | Should -Be 0 -Because 'a new Finding index waits for the move too'
            $ix = Get-SIIndexBuildWindowDecision -Rows $r2 -NowUtc $now -NextRunUtc $now.AddHours(6) -Busy ([pscustomobject]@{ Busy = $false; Why = '' })
            $ix.Start | Should -BeFalse -Because 'no index starts -- not even the 7-day force'
            [int](& $inv (Get-SIPartitionWorkSql) @{ Low = '4' } 'scalar') | Should -Be 1
            $pt = Get-SIIndexBuildWindowDecision -Rows @(Get-SIPartitionWorkRow -NowUtc $now) -NowUtc $now -NextRunUtc $now.AddHours(6) -Busy ([pscustomobject]@{ Busy = $false; Why = '' })
            $pt.Start | Should -BeTrue -Because 'the partition step gets the window and resumes the move''s own build'
            # review 2 B1: the move did not go on for more than a week -- nothing waits for it any more
            [void](& $inv "UPDATE sidata.PartitionMove SET CheckedAt = DATEADD(day, -8, SYSUTCDATETIME()), UpdatedAt = DATEADD(day, -8, SYSUTCDATETIME()) WHERE TableName IN (N'(inplace)', N'(inplace-state)')" @{} 'nonquery')
            $r3 = @((Select-SIColumnstoreRowsNotHeld -Rows $rows -Invoke $inv -SwitchOn $true).Rows)
            @((Select-SIIndexRowsBesideMove -Rows $r3 -Invoke $inv -SwitchOn $true).Rows).Count | Should -Be 2 -Because 'a move that stopped going on holds nothing'
            # the move done: nothing is set aside any more
            [void](& $inv "UPDATE sidata.PartitionMove SET State = N'done' WHERE TableName = N'Finding'; UPDATE sidata.PartitionMove SET State = N'idle', Note = NULL WHERE TableName = N'(inplace)';" @{} 'nonquery')
            @((Select-SIIndexRowsBesideMove -Rows $rows -Invoke $inv -SwitchOn $true).Rows).Count | Should -Be 2
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '3.1.123: a table larger than proven is never rebuilt by itself' {
    It 'the size: up to the limit yes; above it, or not read, no -- with the size and that older collections go on being removed' {
        $max = [long]([double]$script:SIPartitionInPlace.MaxTableGb * 1GB)
        $max | Should -BeGreaterThan 0
        Get-SIPartitionInPlaceSizeStop -Space @{ TableBytes = $max } | Should -BeExactly ''
        Get-SIPartitionInPlaceSizeStop -Space @{ TableBytes = [long]238GB } | Should -BeExactly ('too large: the table has about 238 GB, more than the {0} GB up to which it is rebuilt by itself; older collections are removed as before' -f $script:SIPartitionInPlace.MaxTableGb)
        Get-SIPartitionInPlaceSizeStop -Space @{ TableBytes = $max + 1 } | Should -Match '^too large: '
        foreach ($s in $null, @{ TableBytes = $null }, @{ TableBytes = [DBNull]::Value }) { Get-SIPartitionInPlaceSizeStop -Space $s | Should -Match 'could not be read' }
    }
    It 'on a real SQL Server: too large, or the size not read = no index is touched and it is recorded for the page, also after a later wait; within the limit it is moved; one that has begun is finished' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'siszlim_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            Set-TestRunRecord $inv 300
            $moved = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.data_space_id = i.data_space_id WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2)"
            $left = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id"
            $why = "SELECT Note FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'"
            $copy = "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL AND OBJECT_ID(N'sidata.Finding_Unpartitioned') IS NULL THEN 0 ELSE 1 END"
            $script:SzUpd = $upd; $script:SzBytes = [long]238GB; $script:SzThrow = $false
            $big = { param($sql, $p, $mode) if ($sql -match 'MaxSizeInBytes') { if ($script:SzThrow) { throw 'Execution Timeout Expired' }; return , @(@{ TableBytes = $script:SzBytes; TableRows = [long]200; MaxBytes = $null; UsedBytes = [long]5MB }) }; & $script:SzUpd $sql $p $mode }
            Count $inv $moved | Should -Be 0
            # a table never moved before: no copy either
            $r = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            $r.Text | Should -Match 'does not start: too large: ' -Because $r.Text
            Count $inv $copy | Should -Be 0 -Because 'the limit holds for the copy beside the table too'
            [void](& $inv "DELETE FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'" @{} 'nonquery')
            foreach ($t in $false, $true) {
                $script:SzThrow = $t; $script:SzBytes = $null
                $r = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
                $r.Text | Should -Match 'the size of the table could not be read' -Because $r.Text
                Count $inv $moved | Should -Be 0; Count $inv $copy | Should -Be 0
                Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)' AND SwappedAt > DATEADD(minute, 50, SYSUTCDATETIME())" | Should -Be 1 -Because 'it is not tried again at once'
            }
            $script:SzThrow = $false; $script:SzBytes = [long]238GB
            $r = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            $r.Text | Should -Match 'does not start: too large: the table has about 238 GB' -Because $r.Text
            Count $inv $moved | Should -Be 0 -Because 'nothing was rebuilt'
            [string](& $inv $why @{} 'scalar') | Should -Match '^too large: the table has about 238 GB, more than the [0-9]+ GB'
            [string](& $inv "SELECT State FROM sidata.PartitionMove WHERE TableName = N'Finding'" @{} 'scalar') | Should -Be 'gave-up' -Because 'nothing has started, so nothing is held for it'
            Set-TestRunRecord $inv 10
            $null = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            [string](& $inv $why @{} 'scalar') | Should -Match '^too large: ' -Because 'a wait for a run does not hide the reason that stays'
            Set-TestRunRecord $inv 300
            $script:SzThrow = $true; $null = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding; $script:SzThrow = $false
            [string](& $inv $why @{} 'scalar') | Should -Match '^too large: ' -Because 'one failed read does not hide it either'
            $ok = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $ok.State | Should -Be 'done' -Because $ok.Text
            Count $inv $moved | Should -BeGreaterThan 0
            # a move that has begun: the key is on the partitions, one index is not -- finished whatever the size is now
            [void](& $inv "CREATE NONCLUSTERED INDEX IX_Finding_Asset ON sidata.Finding (AssetKey, CollectionId) INCLUDE (ConfigurationId, Cve, Severity, Tier, RiskScore) WITH (DROP_EXISTING = ON) ON [PRIMARY]; UPDATE sidata.PartitionMove SET State = N'rebuilding' WHERE TableName = N'Finding';" @{} 'nonquery')
            Count $inv $left | Should -Be 1
            $r = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            $r.State | Should -Be 'done' -Because $r.Text
            Count $inv $left | Should -Be 0
        } finally { Remove-TestDb $d.Name }
    }
    It 'on a real SQL Server: A COPY HALF FILLED of a table above the limit -- kept while its size is not read, then removed with its trigger, and the table has every row and value' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'siszhalf_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            foreach ($day in 1..3) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 200 }
            Set-TestRunRecord $inv 300
            $before = Get-Digest $inv
            $null = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -BatchSize 100 -Sleep { param($ms) } -ShouldStop { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.Finding_Partitioned');" @{} 'scalar') -ge 300) { 'an update waits' } else { '' } }.GetNewClosure()
            $half = Count $inv 'SELECT COUNT(*) FROM sidata.Finding_Partitioned'
            $half | Should -BeGreaterThan 0; $half | Should -BeLessThan 600
            $script:SzUpd = $upd; $script:SzBytes = $null
            $big = { param($sql, $p, $mode) if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = $script:SzBytes; TableRows = [long]200; MaxBytes = $null; UsedBytes = [long]5MB }) }; & $script:SzUpd $sql $p $mode }
            $r = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            $r.Text | Should -Match 'the size of the table could not be read' -Because $r.Text
            Count $inv 'SELECT COUNT(*) FROM sidata.Finding_Partitioned' | Should -Be $half -Because 'one failed read throws no work away'
            $script:SzBytes = [long]238GB
            $r = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            $r.Text | Should -Match 'does not start: too large: .*the copy beside the table that was not in use yet was removed' -Because $r.Text
            Count $inv "SELECT CASE WHEN OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL AND OBJECT_ID(N'sidata.TR_Finding_PartitionMove', N'TR') IS NULL THEN 1 ELSE 0 END" | Should -Be 1 -Because 'no copy and no trigger are left behind'
            Count $inv 'SELECT COUNT(*) FROM sidata.Finding' | Should -Be 600
            Get-Digest $inv | Should -Be $before -Because 'every value of every row the same'
        } finally { Remove-TestDb $d.Name }
    }
    It 'on a real SQL Server: THE REMOVAL FAILS HALF WAY -- nothing of it is done (the trigger stays); a copy found without its trigger starts over, never the old values' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'siszfail_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater; $siStopDb = $d.Invoke
            $ids = @(); foreach ($day in 1..3) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 200 }
            $null = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -BatchSize 100 -Sleep { param($ms) } -ShouldStop { if ([long](& $siStopDb "IF OBJECT_ID(N'sidata.Finding_Partitioned') IS NULL SELECT 0; ELSE EXEC (N'SELECT COUNT(*) FROM sidata.Finding_Partitioned');" @{} 'scalar') -ge 300) { 'an update waits' } else { '' } }.GetNewClosure()
            $trg = "SELECT CASE WHEN OBJECT_ID(N'sidata.TR_Finding_PartitionMove', N'TR') IS NULL THEN 0 ELSE 1 END"
            Count $inv $trg | Should -Be 1
            # the copy cannot be dropped: an object is bound to it
            [void](& $inv "CREATE VIEW sidata.vSzHold WITH SCHEMABINDING AS SELECT FindingId FROM sidata.Finding_Partitioned;" @{} 'nonquery')
            Invoke-SIPartitionMoveCleanup -Invoke $upd -Table Finding -State 'stopped' -Why 'test' | Should -BeFalse
            Count $inv $trg | Should -Be 1 -Because 'the copy is still there, so what runs change must still be noted'
            [void](& $inv "DROP VIEW sidata.vSzHold;" @{} 'nonquery')
            # what an older version could leave: the copy without its trigger, and a run that changed values since (same number of rows)
            [void](& $inv "DROP TRIGGER sidata.TR_Finding_PartitionMove;" @{} 'nonquery')
            foreach ($c in $ids) { [void](& $inv ("UPDATE sidata.Finding SET RiskScore = 777 WHERE CollectionId = {0} AND AssetKey = N'a7'" -f $c) @{} 'nonquery') }
            $before = Get-Digest $inv
            $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -Sleep { param($ms) }
            $r.State | Should -BeIn @('swapped', 'checked') -Because $r.Text
            Partitioned $inv 'Finding' | Should -BeTrue
            Get-Digest $inv | Should -Be $before -Because 'the copy was made again from the table as it is'
        } finally { Remove-TestDb $d.Name }
    }
    It 'on a real SQL Server: A COPY ALREADY IN USE (the names were changed over) is never removed, whatever the size and also when the removal is asked for directly' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'siszuse_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..3) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 200 }
            Set-TestRunRecord $inv 300
            $before = Get-Digest $inv
            $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -Sleep { param($ms) }
            $r.State | Should -BeIn @('swapped', 'checked') -Because $r.Text
            $live = Count $inv "SELECT OBJECT_ID(N'sidata.Finding')"
            $script:SzUpd = $upd; $script:SzBytes = [long]238GB
            $big = { param($sql, $p, $mode) if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = $script:SzBytes; TableRows = [long]200; MaxBytes = $null; UsedBytes = [long]5MB }) }; & $script:SzUpd $sql $p $mode }
            $null = Invoke-SIProPartitionMoveTable -Invoke $big -Table Finding
            Invoke-SIPartitionMoveCleanup -Invoke $upd -Table Finding -State 'stopped' -Why 'asked for directly' | Should -BeFalse
            Count $inv "SELECT OBJECT_ID(N'sidata.Finding')" | Should -Be $live -Because 'the table in use is still the same one'
            Partitioned $inv 'Finding' | Should -BeTrue
            Count $inv 'SELECT COUNT(*) FROM sidata.Finding' | Should -Be 600
            Get-Digest $inv | Should -Be $before
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '3.1.115 review A-B2: the room is checked before EVERY start of the move in place' {
    BeforeAll { $script:NotOnScheme2b = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id" }
    It 'the rule (pure): need x 1.25 within the maximum less the margin; no limit = fits; not read = no start' {
        $sp = @{ TableBytes = 0; TableRows = 0; MaxBytes = [long]1000MB; UsedBytes = [long]850MB }
        (Test-SIPartitionInPlaceRoom -Space $sp -NeedMb 40).Fits | Should -BeTrue -Because '40 x 1.25 = 50 MB of 1000 - 850 - 100 = 50 MB'
        $no = Test-SIPartitionInPlaceRoom -Space $sp -NeedMb 41
        $no.Fits | Should -BeFalse; $no.Text | Should -Match 'the rebuild needs about 51 MB; 50 MB are free'
        (Test-SIPartitionInPlaceRoom -Space @{ MaxBytes = $null; UsedBytes = 1 } -NeedMb 1e9).Fits | Should -BeTrue
        (Test-SIPartitionInPlaceRoom -Space $null -NeedMb 1).Fits | Should -BeFalse
        # wiring: asked before the resume AND before a new index, inside the loop -- never only on the first entry
        $def = (Get-Command Invoke-SIPartitionMoveInPlace).Definition
        ([regex]::Matches($def, '\$noRoom = & \$roomFor')).Count | Should -Be 2
        $def.IndexOf('$noRoom = & $roomFor $next') | Should -BeLessThan $def.IndexOf('$null = & $Invoke (Get-SIPartitionInPlaceMarkSql) @{ Mark = $C.Mark; I = $next }')
    }
    It 'on a real SQL Server: Finding ''rebuilding'' after a run-window wait and the database full -- nothing is started, the note says no room; with room it moves' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipinb2_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            Set-TestRunRecord $inv 300
            # the state a run-window wait leaves (it wrote 'rebuilding' before any room check ran)
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'rebuilding', N'the move in place waits: the last run ended 30 min ago')" @{} 'nonquery')
            $places0 = Count $inv $script:NotOnScheme2b
            # the database's room as an S2 near its maximum reports it: 99 of 100 MB used
            $full = { param($sql, $p, $mode) if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = [long]5MB; TableRows = [long]200; MaxBytes = [long]100MB; UsedBytes = [long]99MB }) }; & $script:B2Upd $sql $p $mode }
            $script:B2Upd = $upd
            $r = Invoke-SIProPartitionMoveTable -Invoke $full -Table Finding
            $r.Text | Should -Match 'no room: PK_Finding is not started' -Because $r.Text
            Count $inv $script:NotOnScheme2b | Should -Be $places0 -Because 'nothing was rebuilt'
            Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 0
            [string](& $inv "SELECT State FROM sidata.PartitionMove WHERE TableName = N'Finding'" @{} 'scalar') | Should -Be 'waiting-space' -Because 'nothing has started: nothing is held for it (review 2 B1), and the next window tries the move in place again, never the copy'
            $ok = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $ok.State | Should -Be 'done' -Because $ok.Text
            Count $inv $script:NotOnScheme2b | Should -Be 0
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '3.1.115 review A-S2: a failed resume of the move''s own build is tried once a window, never again at once' {
    BeforeAll {
        # the move's state as a fake store: Finding's clustered key on the scheme, IX_A paused at 40 % and marked as the move's own
        function script:New-InPlaceFake([string]$Mode) {
            $st = @{ Resumes = 0; Mode = $Mode }
            $inv = {
                param([string]$sql, $p, [string]$mode)
                if ($sql -match 'ALTER INDEX \[IX_A\] ON sidata\.\[Finding\] RESUME') {
                    $st.Resumes++
                    if ($st.Mode -eq 'fail') { throw 'error 1105: Could not allocate space for object ''sidata.Finding''.''IX_A'' in database' }
                    if ($st.Mode -eq 'slice' -and $st.Resumes -eq 1) { throw 'error 3643: The operation elapsed time exceeded the maximum time specified for this operation. The execution has been stopped.' }
                    return
                }
                if ($sql -match 'FROM cfg\.FlowRun') { return , @(@{ Readable = 1; Running = 0; LastEndUtc = $null; NowUtc = [datetime]::UtcNow; Schedules = 0 }) }
                if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = 0; TableRows = 0; MaxBytes = $null; UsedBytes = 0 }) }
                if ($sql -match "UNION ALL SELECT N'mark'") {
                    $done = ($st.Mode -eq 'slice' -and $st.Resumes -ge 2)
                    $rows = @(@{ K = 'index'; I = 'PK_Finding'; Id = 1; OnScheme = 1; Mb = 10.0 }, @{ K = 'index'; I = 'IX_A'; Id = 2; OnScheme = $(if ($done) { 1 } else { 0 }); Mb = 4.0 },
                              @{ K = 'mark'; Mk = 'IX_A' }, @{ K = 'edition'; Id = 5 })
                    if (-not $done) { $rows += @{ K = 'op'; I = 'IX_A'; S = 'PAUSED'; P = 40.0 } }
                    return , $rows
                }
                return
            }.GetNewClosure()
            [pscustomobject]@{ Invoke = $inv; State = $st }
        }
        $script:IpNames = [pscustomobject]@{ Table = 'Finding'; Live = 'sidata.Finding' }
    }
    It 'a RESUME that fails (out of space) ends the window at once -- failed, the note says why; it was tried ONCE' {
        $f = New-InPlaceFake 'fail'
        $r = Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $script:IpNames -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60))
        $r.Outcome | Should -Be 'failed' -Because $r.Detail
        $r.Detail | Should -Match 'IX_A stays paused at 40 % -- resuming it failed \(the database is full\)' -Because '3.1.121: in plain words'
        $r.Detail | Should -Not -Match '1105|allocate|IX_A'' in database'
        ($r.Progress -join "`n") | Should -Match 'the server''s own error for IX_A: error 1105: Could not allocate space' -Because 'the job''s log keeps it'
        $r.Detail | Should -Match 'tried once a window'
        $f.State.Resumes | Should -Be 1 -Because 'never retried at once (it was up to 500 times)'
    }
    It 'a slice that reached its MAX_DURATION (3643) is the normal pause: the next slice resumes it and the move ends' {
        $f = New-InPlaceFake 'slice'
        $r = Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $script:IpNames -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60))
        $r.Outcome | Should -Be 'moved' -Because $r.Detail
        $f.State.Resumes | Should -Be 2
    }
}

Describe '3.1.115 review A-S3: a one-go build starts only when it can finish -- at the measured pace -- and never blocks the others' {
    BeforeAll {
        $script:MkIx = { param($n, $type, $filter) [pscustomobject]@{ Name = $n; Type = $type; Unique = ($type -eq 1); Pk = ($type -eq 1); Filter = $filter
                         KeyCols = [System.Collections.Generic.List[object]]@([pscustomobject]@{ Col = 'CollectionId'; Desc = $false }); Includes = [System.Collections.Generic.List[string]]::new() } }
        # the move's state as a fake store (edition 5): -Ix = @{ Name; Id; Mb; On }; every CREATE it is sent is kept and puts its index on the scheme
        # (-FailWith: the errors the next CREATEs end with, one each; -Log: the log's room, 'unread' = the read fails)
        function script:New-InPlaceFake2([object[]]$Ix, $RateKb = $null, [string[]]$FailWith = @(), $Log = $null) {
            $st = @{ On = @{}; Sql = (New-Object System.Collections.Generic.List[string]); Fail = [System.Collections.Generic.Queue[string]]::new($FailWith) }
            foreach ($i in $Ix) { if ($i.On) { $st.On[$i.Name] = 1 } }
            $inv = {
                param([string]$sql, $p, [string]$mode)
                if ($sql -match 'AS LogUsedBytes') { if ($Log -eq 'unread') { throw 'the log''s room could not be read' }; return , @($Log | Where-Object { $_ }) }
                if ($sql -match '^SET LOCK_TIMEOUT \d+; CREATE ') { $st.Sql.Add($sql); if ($st.Fail.Count) { throw $st.Fail.Dequeue() }; if ($sql -match 'INDEX \[(\w+)\]') { $st.On[$Matches[1]] = 1 }; return }
                if ($sql -match 'FROM cfg\.FlowRun') { return , @(@{ Readable = 1; Running = 0; LastEndUtc = $null; NowUtc = [datetime]::UtcNow; Schedules = 0 }) }
                if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = 0; TableRows = 0; MaxBytes = $null; UsedBytes = 0 }) }
                if ($sql -match 'TableName = @Row' -and $mode -eq 'scalar') { return $RateKb }
                if ($sql -match "UNION ALL SELECT N'mark'") {
                    $rows = @(foreach ($i in $Ix) { @{ K = 'index'; I = $i.Name; Id = $i.Id; OnScheme = $(if ($st.On.ContainsKey($i.Name)) { 1 } else { 0 }); Mb = [double]$i.Mb } })
                    return , @($rows + @(@{ K = 'mark'; Mk = '' }, @{ K = 'edition'; Id = 5 }))
                }
                return
            }.GetNewClosure()
            [pscustomobject]@{ Invoke = $inv; State = $st }
        }
        $script:IpNames3 = [pscustomobject]@{ Table = 'Finding'; Live = 'sidata.Finding' }
    }
    It 'the minutes (pure): the measured pace with a quarter more, else the first guess with twice the time; at least the minimum; the one-go statement waits at low priority' {
        Get-SIPartitionInPlaceOneGoMinutes -Mb 3000 | Should -Be 188
        Get-SIPartitionInPlaceOneGoMinutes -Mb 3000 -MbPerMinute 300 | Should -Be 13
        Get-SIPartitionInPlaceOneGoMinutes -Mb 1 | Should -Be $script:SIPartitionInPlace.MinOneGoMinutes
        $k = & $script:MkIx 'PK_Finding' 1 ''
        Get-SIPartitionInPlaceIndexSql -Index $k -Table 'Finding' -LowPriority | Should -Be 'CREATE UNIQUE CLUSTERED INDEX [PK_Finding] ON sidata.[Finding] ([CollectionId]) WITH (DROP_EXISTING = ON, ONLINE = ON (WAIT_AT_LOW_PRIORITY (MAX_DURATION = 60 MINUTES, ABORT_AFTER_WAIT = SELF))) ON PS_SICollection ([CollectionId]);'
        $script:SIPartitionInPlace.OneGoLockMs | Should -BeGreaterThan $script:SIPartitionInPlace.LockMs
    }
    It '3.1.122 A FULL <Kind>: the person reads one plain sentence, the server''s own words stay in the job''s log -- and the next try is started as before and ends' -ForEach @(
        @{ Kind = 'log'; Said = 'the database''s log is full'; Err = 'error 9002: The transaction log for database ''sqldb-x'' is full due to ''ACTIVE_TRANSACTION''.' }
        @{ Kind = 'database'; Said = 'the database is full'; Err = 'error 1105: Could not allocate space for object ''sidata.Finding''.''PK_Finding'' in database ''sqldb-x''.' }) {
        $ix = @(, (& $script:MkIx 'PK_Finding' 1 ''))
        $f = New-InPlaceFake2 -Ix @(, @{ Name = 'PK_Finding'; Id = 1; Mb = 30 }) -FailWith $Err -Log @{ LogMaxBytes = $null; LogUsedBytes = 5MB }
        $run = { Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60)) }
        $r = & $run
        $r.Outcome | Should -Be 'failed' -Because $r.Detail
        $r.Detail | Should -Match ([regex]::Escape($Said)); $r.Detail | Should -Not -Match 'sqldb-x|9002|1105|allocate|ACTIVE_TRANSACTION|Error formatting|format item'
        ($r.Progress -join "`n") | Should -Match ('the server''s own error for PK_Finding: ' + [regex]::Escape($Err))
        @($f.State.Sql).Count | Should -Be 1 -Because 'never tried again at once'
        # the next window: nothing of the failure is left, the same statement is started again
        $n = & $run
        $n.Outcome | Should -Be 'moved' -Because $n.Detail; @($f.State.Sql).Count | Should -Be 2; $f.State.Sql[1] | Should -BeExactly $f.State.Sql[0]
    }
    It '3.1.122 THE LOG''S ROOM CANNOT BE READ: the rebuild is started as before and that is said -- also after an attempt that failed' {
        # (beside a filtered index the clustered key cannot pause: only such a rebuild needs its room in the log)
        $ix = @((& $script:MkIx 'PK_Finding' 1 ''), (& $script:MkIx 'IX_F' 2 '([RaSeq] IS NOT NULL)'))
        $f = New-InPlaceFake2 -Ix @(@{ Name = 'PK_Finding'; Id = 1; Mb = 30 }, @{ Name = 'IX_F'; Id = 2; Mb = 1; On = $true }) -FailWith 'A severe error occurred on the current command.' -Log 'unread'
        foreach ($want in 'failed', 'moved') {
            $r = Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60))
            $r.Outcome | Should -Be $want -Because $r.Detail
            ($r.Progress -join "`n") | Should -Match 'partitions: Finding: in place: the free room in the database''s log could not be read -- PK_Finding is started as before'
        }
        @($f.State.Sql).Count | Should -Be 2
        # counter-proof: a log that is known to be too small stops it before the start
        $s = New-InPlaceFake2 -Ix @(@{ Name = 'PK_Finding'; Id = 1; Mb = 30 }, @{ Name = 'IX_F'; Id = 2; Mb = 1; On = $true }) -Log @{ LogMaxBytes = 20MB; LogUsedBytes = 5MB }
        $w = Invoke-SIPartitionMoveInPlace -Invoke $s.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60))
        $w.Outcome | Should -Be 'waiting'; $w.Detail | Should -Match 'the database''s log has too little free room'; @($s.State.Sql).Count | Should -Be 0
    }
    It 'a filtered index that cannot finish in the window is PASSED: the next index is built, and the note names the one that waits and why' {
        $ix = @((& $script:MkIx 'PK_Finding' 1 ''), (& $script:MkIx 'IX_F' 2 '([RaSeq] IS NOT NULL)'), (& $script:MkIx 'IX_B' 2 ''))
        $f = New-InPlaceFake2 -Ix @(@{ Name = 'PK_Finding'; Id = 1; Mb = 100; On = $true }, @{ Name = 'IX_F'; Id = 2; Mb = 30000 }, @{ Name = 'IX_B'; Id = 3; Mb = 10 })
        $r = Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30))
        $r.Outcome | Should -Be 'waiting' -Because $r.Detail
        @($f.State.Sql).Count | Should -Be 1
        $f.State.Sql[0] | Should -Match '^SET LOCK_TIMEOUT 30000; CREATE NONCLUSTERED INDEX \[IX_B\] .*RESUMABLE = ON'
        $r.Detail | Should -Match 'IX_F \(30,000 MB\) is rebuilt online in one go -- it cannot pause -- and needs a window of about 1875 min \(32 MB a minute, a first guess\); this one has 2[89] min left -- a later, longer window builds it'
    }
    It 'the clustered key that cannot finish waits (nothing passes it); at the MEASURED pace it fits -- started with the long lock wait and at low priority' {
        $ix = @((& $script:MkIx 'PK_Finding' 1 ''), (& $script:MkIx 'IX_F' 2 '([RaSeq] IS NOT NULL)'))
        $shape = @(@{ Name = 'PK_Finding'; Id = 1; Mb = 3000 }, @{ Name = 'IX_F'; Id = 2; Mb = 5; On = $true })
        $f = New-InPlaceFake2 -Ix $shape
        $r = Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30))
        $r.Outcome | Should -Be 'waiting'; @($f.State.Sql).Count | Should -Be 0
        $r.Detail | Should -Match 'PK_Finding \(3,000 MB, the clustered key\) is rebuilt online in one go -- it cannot pause -- and needs a window of about 188 min'
        $m = New-InPlaceFake2 -Ix $shape -RateKb ([long](300 * 1024))
        $r2 = Invoke-SIPartitionMoveInPlace -Invoke $m.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30))
        $r2.Outcome | Should -Be 'moved' -Because $r2.Detail
        $m.State.Sql[0] | Should -Match '^SET LOCK_TIMEOUT 3900000; CREATE UNIQUE CLUSTERED INDEX \[PK_Finding\] .*ONLINE = ON \(WAIT_AT_LOW_PRIORITY \(MAX_DURATION = 60 MINUTES, ABORT_AFTER_WAIT = SELF\)\)\) ON PS_SICollection'
        # the pace is kept after a one-go build (its MB over its minutes; a build its time limit stopped = at best half that)
        $def = (Get-Command Invoke-SIPartitionMoveInPlace).Definition
        $def | Should -Match ([regex]::Escape('Get-SIPartitionInPlaceRateSaveSql'))
        # 3.1.121: stopped for an update and the database still undoes it after the limit: said, counted, the table not asked again now
        $s = New-InPlaceFake2 -Ix $shape -RateKb ([long](300 * 1024)); $script:OgSent = 0
        Mock Invoke-SIPartitionOneGoStatement { $script:OgSent++; [pscustomobject]@{ Error = ''; Stopped = 'an update waits'; Ended = $false; UndoSeconds = 600.0; Elsewhere = $false } }
        $r3 = Invoke-SIPartitionMoveInPlace -Invoke $s.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -OneGo @{ Open = { } }
        $r3.Event | Should -Be 'cancelled' -Because $r3.Detail; $script:OgSent | Should -Be 1
        $r3.Detail | Should -Match 'the rebuild of PK_Finding was stopped after [0-9.]+ min \(an update waits\); the database was still undoing it after 600 s -- an update or a run that waits says so and starts when it has ended'
        @($s.State.Sql).Count | Should -Be 0
        # the window's own end is the build's time limit, as before: a failure of the window, never "stopped for somebody"
        Mock Invoke-SIPartitionOneGoStatement { [pscustomobject]@{ Error = ''; Stopped = 'the window''s time is used'; Ended = $true; UndoSeconds = 3.0; Elsewhere = $false } }
        $r4 = Invoke-SIPartitionMoveInPlace -Invoke $s.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -OneGo @{ Open = { } }
        $r4.Event | Should -Be 'error'; $r4.Detail | Should -Match 'PK_Finding was not moved this window \(timeout: the window''s time is used; the database undid it in 3 s\)'
        # another session still rebuilds or undoes: not started
        Mock Invoke-SIPartitionOneGoStatement { [pscustomobject]@{ Error = ''; Stopped = ''; Ended = $true; UndoSeconds = 0.0; Elsewhere = $true } }
        (Invoke-SIPartitionMoveInPlace -Invoke $s.Invoke -Names $script:IpNames3 -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -OneGo @{ Open = { } }).Event | Should -Be 'elsewhere'
        $def | Should -Match ([regex]::Escape('Get-SIPartitionInPlaceBuildPace -Mb $nextMb -Minutes $el'))
    }
}

Describe '3.1.115 review A-S1: the run window also holds for an install whose jobs run on their own schedules' {
    BeforeAll { $script:NotOnScheme2c = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id" }
    It 'the statement reads the mode the collection run gate reads (cfg.JobFlow) and, in schedules mode, the collections'' loads' {
        $s = Get-SIPartitionInPlaceRunWindowSql
        $s | Should -Match "FROM cfg\.JobFlow WHERE FlowId = N''daily''"
        $s | Should -Match "FROM sidata\.Collection WHERE Status = N''Loading''"
        $s | Should -Match "IF OBJECT_ID\(N'sidata\.Collection', N'U'\) IS NULL SET @ok = 0"
        (Get-SIPartitionInPlaceStartDecision -Row @{ Readable = 1; Running = 1; LastEndUtc = $null; NowUtc = [datetime]'2026-12-23'; Schedules = 1 }).Why | Should -Match 'own schedules: a collection is loading'
    }
    It 'on a real SQL Server: schedules mode -- a load ended 10 min ago or one loading now = no start; the newest load 4 h ago = it moves; flow mode ignores the loads as before' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipins1_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            $ids = @(); foreach ($day in 1..2) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            Set-TestRunRecord $inv 600
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'gave-up', N'gave up')" @{} 'nonquery')
            [void](& $inv "CREATE TABLE cfg.JobFlow (FlowId NVARCHAR(32) NOT NULL PRIMARY KEY, Mode NVARCHAR(16) NOT NULL, DefinitionJson NVARCHAR(MAX) NULL); INSERT cfg.JobFlow VALUES (N'daily', N'schedules', NULL);" @{} 'nonquery')
            $places0 = Count $inv $script:NotOnScheme2c
            # a timer collection's load ended 10 minutes ago (no run record says so)
            [void](& $inv "UPDATE sidata.Collection SET StartedLoadAt = DATEADD(minute, -40, SYSUTCDATETIME()), LoadedAt = DATEADD(minute, -10, SYSUTCDATETIME())" @{} 'nonquery')
            $r1 = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r1.Text | Should -Match 'the last run ended 1[0-9] min ago' -Because $r1.Text
            Count $inv $script:NotOnScheme2c | Should -Be $places0
            # one loading now
            [void](& $inv ("UPDATE sidata.Collection SET StartedLoadAt = DATEADD(hour, -5, SYSUTCDATETIME()), LoadedAt = DATEADD(hour, -4, SYSUTCDATETIME()); UPDATE sidata.Collection SET Status = N'Loading', LoadedAt = NULL, StartedLoadAt = DATEADD(minute, -20, SYSUTCDATETIME()) WHERE CollectionId = {0}" -f $ids[1]) @{} 'nonquery')
            $r2 = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r2.Text | Should -Match 'own schedules: a collection is loading' -Because $r2.Text
            Count $inv $script:NotOnScheme2c | Should -Be $places0
            # flow mode: the loads are the runs' own (the run record decides, as before) -- here the run ended 10 h ago, so it would start;
            # proven on the statement's answer only (nothing moved yet)
            [void](& $inv "UPDATE cfg.JobFlow SET Mode = N'flow'" @{} 'nonquery')
            $row = ConvertTo-SIPartitionMoveRows (& $upd (Get-SIPartitionInPlaceRunWindowSql) @{ Stale = '15'; LoadHours = '12' } 'reader') | Select-Object -First 1
            (Get-SIPartitionInPlaceStartDecision -Row $row).Start | Should -BeTrue
            [void](& $inv "UPDATE cfg.JobFlow SET Mode = N'schedules'" @{} 'nonquery')
            # the newest load ended 4 h ago, nothing loading -> it moves
            [void](& $inv ("UPDATE sidata.Collection SET Status = N'Complete', StartedLoadAt = DATEADD(hour, -5, SYSUTCDATETIME()), LoadedAt = DATEADD(hour, -4, SYSUTCDATETIME())") @{} 'nonquery')
            $ok = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 500 -Sleep { param($ms) }
            @($ok.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -Be 'done' -Because ($ok.Lines -join ' / ')
            Count $inv $script:NotOnScheme2c | Should -Be 0
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '3.1.115 review 2: a move in place that cannot start or go on never holds the other indexes of sidata.Finding' {
    BeforeAll {
        $script:NewIx = 'CREATE INDEX IX_Finding_New ON sidata.Finding (CollectionId, Severity)'
        $script:WaitRow = { param($now) [pscustomobject]@{ Table = 'sidata.Finding'; Name = 'IX_Finding_New'; State = 'waiting'; Statement = $script:NewIx; SinceUtc = $now.AddDays(-2); EstMinutes = 5; ForcedUtc = $null; LastStartUtc = $null } }
        # the move's own build of IX_Finding_Asset really PAUSED and marked (the way a slice's end leaves it)
        function script:New-PausedOwnBuild($D) {
            $inv = $D.Invoke; $cid = [int](& $inv 'SELECT MAX(CollectionId) FROM sidata.Collection' @{} 'scalar')
            $big = { param($n) [void](& $inv ("SET NOCOUNT ON; INSERT sidata.Finding (CollectionId, AssetKey, RiskScore) SELECT TOP ({0}) {1}, CONCAT(N'big', n.i), n.i FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN (SELECT TOP (4) 1 AS x FROM sys.all_objects) AS c) AS n;" -f $n, $cid) @{} 'nonquery') }
            & $big 400000
            $ix = @(ConvertTo-SIPartitionMoveIndexes -Rows (ConvertTo-SIPartitionMoveRows (& $inv (Get-SIPartitionMoveIndexesSql) @{ Obj = 'sidata.Finding' } 'reader')) | Where-Object { $_.Name -eq 'IX_Finding_Asset' })[0]
            $stmt = Get-SIPartitionInPlaceIndexSql -Index $ix -Table 'Finding' -Minutes 60 -Resumable
            $opSql = "SELECT ISNULL((SELECT CONVERT(nvarchar(60), state_desc) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'IX_Finding_Asset'), N'')"
            for ($try = 0; $try -lt 3; $try++) {
                [void](& $inv (Get-SIPartitionInPlaceMarkSql) @{ Mark = '(inplace)'; I = 'IX_Finding_Asset' } 'nonquery')
                $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$($D.Name);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=False"); $cn.Open()
                try {
                    $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 0; $cmd.CommandText = $stmt
                    $task = $cmd.ExecuteNonQueryAsync(); $sw = [Diagnostics.Stopwatch]::StartNew()
                    while (-not $task.IsCompleted -and $sw.Elapsed.TotalSeconds -lt 120) {
                        if ([string](& $inv $opSql @{} 'scalar') -eq 'RUNNING') { try { [void](& $inv 'ALTER INDEX IX_Finding_Asset ON sidata.Finding PAUSE' @{} 'nonquery') } catch { }; break }
                        Start-Sleep -Milliseconds 20
                    }
                    try { $task.Wait() } catch { }
                } finally { $cn.Dispose() }
                if ([string](& $inv $opSql @{} 'scalar') -eq 'PAUSED') { return $true }
                [void](& $inv 'CREATE INDEX IX_Finding_Asset ON sidata.Finding (AssetKey, CollectionId) INCLUDE (ConfigurationId, Cve, Severity, Tier, RiskScore) WITH (DROP_EXISTING = ON) ON [PRIMARY];' @{} 'nonquery')
                & $big (400000 * [int][Math]::Pow(2, $try + 1))
            }
            $false
        }
        $script:OwnOps = "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')"
        $script:FindingState = "SELECT State FROM sidata.PartitionMove WHERE TableName = N'Finding'"
    }
    It 'the state table (pure): <Ev> with OnScheme <On>, own build <Own>, <F> failures before, progressed <P> -> <State>, aborted <Ab>, next in <Next> min' -TestCases @(
        @{ Ev = 'gate';   On = $false; Own = $false; F = 0; P = $false; M = 90;  State = 'gave-up';       Ab = $false; Next = 90 }
        @{ Ev = 'gate';   On = $true;  Own = $false; F = 0; P = $false; M = 90;  State = 'rebuilding';    Ab = $false; Next = 90 }
        @{ Ev = 'gate';   On = $false; Own = $true;  F = 2; P = $false; M = 90;  State = 'rebuilding';    Ab = $false; Next = 90 }
        @{ Ev = 'window'; On = $false; Own = $false; F = 0; P = $false; M = 150; State = 'gave-up';       Ab = $false; Next = 150 }
        @{ Ev = 'window'; On = $true;  Own = $false; F = 0; P = $true;  M = -1;  State = 'rebuilding';    Ab = $false; Next = -1 }
        @{ Ev = 'room';   On = $false; Own = $false; F = 0; P = $false; M = -1;  State = 'waiting-space'; Ab = $false; Next = 360 }
        @{ Ev = 'room';   On = $true;  Own = $true;  F = 0; P = $false; M = -1;  State = 'rebuilding';    Ab = $true;  Next = 1440 }
        @{ Ev = 'room';   On = $false; Own = $true;  F = 0; P = $false; M = -1;  State = 'waiting-space'; Ab = $true;  Next = 1440 }
        @{ Ev = 'error';  On = $false; Own = $true;  F = 1; P = $false; M = -1;  State = 'rebuilding';    Ab = $false; Next = 60 }
        @{ Ev = 'error';  On = $false; Own = $true;  F = 2; P = $false; M = -1;  State = 'gave-up';       Ab = $true;  Next = 1440 }
        @{ Ev = 'lock';   On = $true;  Own = $true;  F = 2; P = $false; M = -1;  State = 'rebuilding';    Ab = $true;  Next = 1440 }
        @{ Ev = 'lock';   On = $true;  Own = $true;  F = 2; P = $true;  M = -1;  State = 'rebuilding';    Ab = $false; Next = 60 }
        @{ Ev = 'error';  On = $false; Own = $false; F = 2; P = $false; M = -1;  State = 'gave-up';       Ab = $false; Next = 1440 }
        @{ Ev = 'stale';  On = $false; Own = $true;  F = 0; P = $false; M = -1;  State = 'gave-up';       Ab = $true;  Next = 1440 }
        @{ Ev = 'time';   On = $true;  Own = $true;  F = 1; P = $true;  M = -1;  State = 'rebuilding';    Ab = $false; Next = 0 }
        @{ Ev = 'foreign'; On = $false; Own = $false; F = 0; P = $false; M = -1; State = 'gave-up';       Ab = $false; Next = 60 }
        @{ Ev = 'blocked'; On = $true; Own = $true;  F = 0; P = $false; M = -1;  State = 'blocked';       Ab = $true;  Next = 0 }
        @{ Ev = 'moved';  On = $true;  Own = $false; F = 2; P = $true;  M = -1;  State = 'done';          Ab = $false; Next = 0 }
        @{ Ev = 'cancelled'; On = $false; Own = $false; F = 0; P = $false; M = -1; State = 'gave-up';     Ab = $false; Next = 0 }
        @{ Ev = 'cancelled'; On = $false; Own = $false; F = 2; P = $false; M = -1; State = 'gave-up';     Ab = $false; Next = 1440 }
        @{ Ev = 'cancelled'; On = $true;  Own = $false; F = 3; P = $false; M = -1; State = 'rebuilding';  Ab = $false; Next = 1440 }
        @{ Ev = 'cancelled'; On = $true;  Own = $false; F = 2; P = $true;  M = -1; State = 'rebuilding';  Ab = $false; Next = 0 }
    ) {
        param($Ev, $On, $Own, $F, $P, $M, $State, $Ab, $Next)
        $n = Get-SIPartitionInPlaceNextState -Event $Ev -OnScheme $On -Own $Own -Fails $F -Progressed $P -Minutes $M
        $n.State | Should -Be $State; $n.Abort | Should -Be $Ab; $n.NextMinutes | Should -Be $Next
        if ($n.State -eq 'rebuilding') { ($On -or ($Own -and -not $n.Abort)) | Should -BeTrue -Because 'never "rebuilding" before something is on the partitions or being built' }
    }
    It '3.1.121: after three failed windows in a row every further one keeps it away for a day again -- the count goes back only when something moved' {
        foreach ($ev in 'error', 'lock', 'cancelled') {
            foreach ($f in 2, 3) { $n = Get-SIPartitionInPlaceNextState -Event $ev -Fails $f; $n.Fails | Should -Be 3 -Because "$ev after $f"; $n.NextMinutes | Should -Be 1440 -Because "$ev after $f" }
            (Get-SIPartitionInPlaceNextState -Event $ev -Fails 3 -Progressed $true).Fails | Should -Be 1
        }
        (Get-SIPartitionInPlaceNextState -Event 'moved' -Fails 3).Fails | Should -Be 0
    }
    It 'B1: a window too short for the clustered key never drops the columnstore index; a window that fits drops it right before the first rebuild' {
        $mk = { param($n, $type, $filter) [pscustomobject]@{ Name = $n; Type = $type; Unique = ($type -eq 1); Pk = ($type -eq 1); Filter = $filter
                KeyCols = [System.Collections.Generic.List[object]]@([pscustomobject]@{ Col = 'CollectionId'; Desc = $false }); Includes = [System.Collections.Generic.List[string]]::new() } }
        $ix = @((& $mk 'PK_Finding' 1 ''), (& $mk 'IX_F' 2 '([RaSeq] IS NOT NULL)'))
        $names = [pscustomobject]@{ Table = 'Finding'; Live = 'sidata.Finding' }
        $new = {
            $st = @{ On = @{}; Sql = (New-Object System.Collections.Generic.List[string]) }
            $inv = {
                param([string]$sql, $p, [string]$mode)
                if ($sql -eq 'THE COLUMNSTORE DROP') { $st.Sql.Add('drop'); return 1 }
                if ($sql -match '^SET LOCK_TIMEOUT \d+; CREATE .*?INDEX \[(\w+)\]') { $st.Sql.Add($Matches[1]); $st.On[$Matches[1]] = 1; return }
                if ($sql -match 'FROM cfg\.FlowRun') { return , @(@{ Readable = 1; Running = 0; LastEndUtc = $null; NowUtc = [datetime]::UtcNow; Schedules = 0 }) }
                if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = 0; TableRows = 0; MaxBytes = $null; UsedBytes = 0 }) }
                if ($sql -match "UNION ALL SELECT N'mark'") { return , @(@{ K = 'index'; I = 'PK_Finding'; Id = 1; OnScheme = [int]$st.On.ContainsKey('PK_Finding'); Mb = 3000.0 }, @{ K = 'index'; I = 'IX_F'; Id = 2; OnScheme = [int]$st.On.ContainsKey('IX_F'); Mb = 5.0 }, @{ K = 'mark'; Mk = '' }, @{ K = 'edition'; Id = 5 }) }
                return
            }.GetNewClosure()
            [pscustomobject]@{ Invoke = $inv; State = $st }
        }
        $f = & $new
        $r = Invoke-SIPartitionMoveInPlace -Invoke $f.Invoke -Names $names -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -ColumnstoreSql 'THE COLUMNSTORE DROP'
        $r.Outcome | Should -Be 'waiting' -Because $r.Detail
        $f.State.Sql.Count | Should -Be 0 -Because 'nothing started, so nothing was dropped'
        $r.ColumnstoreDropped | Should -BeFalse; $r.Event | Should -Be 'window'; $r.NextMinutes | Should -BeGreaterThan 140 -Because 'this window and the gap after a run'
        $g = & $new
        $r2 = Invoke-SIPartitionMoveInPlace -Invoke $g.Invoke -Names $names -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(200)) -ColumnstoreSql 'THE COLUMNSTORE DROP'
        $r2.Outcome | Should -Be 'moved' -Because $r2.Detail
        ($g.State.Sql -join ',') | Should -Be 'drop,PK_Finding,IX_F' -Because 'once, right before the first rebuild'
        $r2.ColumnstoreDropped | Should -BeTrue
        # the update's own short step says nothing about the idle windows: what is recorded stays
        (Invoke-SIPartitionMoveInPlace -Invoke (& $new).Invoke -Names $names -Indexes $ix -DeadlineUtc ([datetime]::UtcNow.AddMinutes(6))).NextMinutes | Should -Be -1
    }
    It 'B1 on a real SQL Server: the runs go back to back and the copy gave up -- the run gate leaves ''gave-up'' as it is, the columnstore index stays, and the waiting Finding index is still picked in the gap before the run' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipr2b1_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'gave-up', N'gave up')" @{} 'nonquery')
            [void](& $inv 'CREATE NONCLUSTERED COLUMNSTORE INDEX NCCI_Finding_Load ON sidata.Finding (CollectionId, Severity)' @{} 'nonquery')
            $now = [datetime]::UtcNow; $row = & $script:WaitRow $now
            foreach ($round in 1..3) {
                Set-TestRunRecord $inv 5
                $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -DeadlineUtc ([datetime]::UtcNow.AddMinutes(8))
                $r.Text | Should -Match 'the last run ended [5-9] min ago' -Because $r.Text
                [string](& $inv $script:FindingState @{} 'scalar') | Should -Be 'gave-up' -Because 'a refused window changes nothing'
                $left = @((Select-SIIndexRowsBesideMove -Rows @((Select-SIColumnstoreRowsNotHeld -Rows @($row) -Invoke $inv -SwitchOn $true).Rows) -Invoke $inv -SwitchOn $true).Rows)
                $left.Count | Should -Be 1 -Because "round ${round}: nothing waits for a move that has not started"
                $dec = Get-SIIndexBuildWindowDecision -Rows $left -NowUtc $now -NextRunUtc $now -Busy ([pscustomobject]@{ Busy = $false; Why = '' }) -StartDue $true
                $dec.Start | Should -BeTrue -Because $dec.Why
                $dec.HoldsRun | Should -BeTrue -Because 'the gap before the run still works for it'
            }
            # a window outside the run gate but too short for the clustered key: the columnstore index is still there
            Set-TestRunRecord $inv 300
            $s = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -DeadlineUtc ([datetime]::UtcNow.AddMinutes(6))
            $s.Text | Should -Match 'PK_Finding .*needs a window of about' -Because $s.Text
            Count $inv "SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(N'sidata.Finding') AND name = N'NCCI_Finding_Load'" | Should -Be 1 -Because 'dropped only when a rebuild really starts'
            [string](& $inv $script:FindingState @{} 'scalar') | Should -Be 'gave-up'
            # and a window that fits moves the table
            $ok = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding -DeadlineUtc ([datetime]::UtcNow.AddMinutes(60))
            $ok.State | Should -Be 'done' -Because $ok.Text
            $ok.Columnstore | Should -Match 'was dropped for the move'
        } finally { Remove-TestDb $d.Name }
    }
    It 'S2 on a real SQL Server: its own build paused and no room to resume it -- aborted, the marker cleared, another index of the table can be built, and the move stays away for a day' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipr2s2_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            Set-TestRunRecord $inv 300
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'rebuilding', N'moving in place')" @{} 'nonquery')
            New-PausedOwnBuild $d | Should -BeTrue -Because 'the test needs the move''s own build really paused'
            { & $inv $script:NewIx @{} 'nonquery' } | Should -Throw -Because 'SQL Server refuses another index beside a paused build (10637)'
            [int](& $inv (Get-SIPartitionInPlaceUnderwaySql) @{} 'scalar') | Should -Be 1 -Because 'its own build exists and goes on'
            $rowsBefore = Count $inv 'SELECT COUNT_BIG(*) FROM sidata.Finding'
            $script:S2Upd = $upd
            $full = { param($sql, $p, $mode) if ($sql -match 'MaxSizeInBytes') { return , @(@{ TableBytes = [long]5MB; TableRows = [long]200; MaxBytes = [long]100MB; UsedBytes = [long]99MB }) }; & $script:S2Upd $sql $p $mode }
            $r = Invoke-SIProPartitionMoveTable -Invoke $full -Table Finding
            $r.Text | Should -Match 'no room: IX_Finding_Asset is not started' -Because $r.Text
            $r.Text | Should -Match 'its paused rebuild of IX_Finding_Asset was aborted'
            Count $inv $script:OwnOps | Should -Be 0
            Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'(inplace)' AND Note IS NOT NULL" | Should -Be 0
            [int](& $inv (Get-SIPartitionInPlaceUnderwaySql) @{} 'scalar') | Should -Be 0
            Count $inv 'SELECT COUNT_BIG(*) FROM sidata.Finding' | Should -Be $rowsBefore
            { & $inv $script:NewIx @{} 'nonquery' } | Should -Not -Throw
            $again = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $again.Text | Should -Match 'waits 1[0-9]{3} more min after its rebuild was aborted' -Because $again.Text
            Count $inv $script:OwnOps | Should -Be 0
        } finally { Remove-TestDb $d.Name }
    }
    It 'the bound on a real SQL Server: its own build that no window got further for a week -- the runner frees the indexes, the index build job aborts it, and so does the next partition step even inside the run gate' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipr2st_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            Set-TestRunRecord $inv 5
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'rebuilding', N'moving in place')" @{} 'nonquery')
            New-PausedOwnBuild $d | Should -BeTrue
            $row = & $script:WaitRow ([datetime]::UtcNow)
            (Get-SIIndexBuildPausedFirst -Row $row -Ops @((Read-SIResumableOps -Invoke $upd).Ops) -Rows @($row) -Shipped (Get-SIIndexShippedList)).Action | Should -Be 'partitions' -Because 'while it goes on the job leaves it alone'
            [void](& $inv "UPDATE sidata.PartitionMove SET UpdatedAt = DATEADD(day, -8, SYSUTCDATETIME()) WHERE TableName = N'(inplace)'" @{} 'nonquery')
            @((Select-SIIndexRowsBesideMove -Rows @($row) -Invoke $inv -SwitchOn $true).Rows).Count | Should -Be 1
            $pf = Get-SIIndexBuildPausedFirst -Row $row -Ops @((Read-SIResumableOps -Invoke $upd).Ops) -Rows @($row) -Shipped (Get-SIIndexShippedList)
            $pf.Action | Should -Be 'build' -Because $pf.Why
            @($pf.Aborts | ForEach-Object { $_.Index }) | Should -Be @('IX_Finding_Asset') -Because 'aborted, never resumed by the index job'
            $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r.Text | Should -Match 'IX_Finding_Asset was paused and no window got it further for 7 days -- its rebuild was aborted' -Because $r.Text
            Count $inv $script:OwnOps | Should -Be 0
            [string](& $inv $script:FindingState @{} 'scalar') | Should -Be 'gave-up'
        } finally { Remove-TestDb $d.Name }
    }
    It 'S1 on a real SQL Server: a move that can do nothing before the recorded time is no work for the runner; a retired collection and low boundaries still are' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipr2s1_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            $ids = @(); foreach ($day in 1..3) { $ids += Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 50 }
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State) VALUES (N'IssueContext', N'done'), (N'Recommendation', N'done'), (N'Finding', N'gave-up'); INSERT sidata.PartitionMove (TableName, State, ScopeRows) VALUES (N'(boundaries)', N'ready', 1000);" @{} 'nonquery')
            $work = { [int](& $inv (Get-SIPartitionWorkSql) @{ Low = '4' } 'scalar') }
            & $work | Should -Be 1 -Because 'nothing recorded yet: the move can start'
            Set-TestRunRecord $inv 30
            $r = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r.Text | Should -Match 'the last run ended 3[0-9] min ago'
            & $work | Should -Be 0 -Because 'it can do nothing for the next 90 minutes -- no job starts at every idle wake-up'
            Count $inv "SELECT DATEDIFF(minute, SYSUTCDATETIME(), SwappedAt) FROM sidata.PartitionMove WHERE TableName = N'(inplace-state)'" | Should -BeIn @(88, 89, 90, 91)
            # the boundaries and a retired collection stay reasons of their own
            [void](& $inv "UPDATE sidata.PartitionMove SET ScopeRows = 0 WHERE TableName = N'(boundaries)'" @{} 'nonquery'); & $work | Should -Be 1
            [void](& $inv "UPDATE sidata.PartitionMove SET ScopeRows = 1000 WHERE TableName = N'(boundaries)'" @{} 'nonquery'); & $work | Should -Be 0
            Mark $inv $ids[0]; & $work | Should -Be 1
            [void](& $inv "UPDATE sidata.Collection SET RetiredAt = NULL" @{} 'nonquery'); & $work | Should -Be 0
            # the time has come; no room is not the end either
            [void](& $inv "UPDATE sidata.PartitionMove SET SwappedAt = DATEADD(minute, -1, SYSUTCDATETIME()) WHERE TableName = N'(inplace-state)'" @{} 'nonquery'); & $work | Should -Be 1
            [void](& $inv "UPDATE sidata.PartitionMove SET State = N'waiting-space' WHERE TableName = N'Finding'" @{} 'nonquery'); & $work | Should -Be 1
        } finally { Remove-TestDb $d.Name }
    }
}

Describe '#1777 Invardia''s condition: the move in place STARTS only outside the run window, and says its progress' {
    BeforeAll {
        $script:NotOnScheme2 = "SELECT COUNT(*) FROM sys.indexes AS i JOIN sys.partition_schemes AS s ON s.name = N'PS_SICollection' WHERE i.object_id = OBJECT_ID(N'sidata.Finding') AND i.type IN (1, 2) AND i.data_space_id <> s.data_space_id"
    }
    It 'the rule (pure): not readable = no start; a run going = no start; ended less than 2 h ago = no start; ended 2 h ago or more, or never a run = start' {
        $now = [datetime]'2026-12-23T12:00:00'
        (Get-SIPartitionInPlaceStartDecision -Row $null).Start | Should -BeFalse
        (Get-SIPartitionInPlaceStartDecision -Row @{ Readable = 0; Running = 0; LastEndUtc = $null; NowUtc = $now }).Why | Should -Match 'cannot be read'
        (Get-SIPartitionInPlaceStartDecision -Row @{ Readable = 1; Running = 1; LastEndUtc = $now.AddHours(-5); NowUtc = $now }).Why | Should -Match 'a run goes now'
        $r = Get-SIPartitionInPlaceStartDecision -Row @{ Readable = 1; Running = 0; LastEndUtc = $now.AddMinutes(-119); NowUtc = $now }
        $r.Start | Should -BeFalse; $r.Why | Should -Match 'ended 119 min ago'
        (Get-SIPartitionInPlaceStartDecision -Row @{ Readable = 1; Running = 0; LastEndUtc = $now.AddMinutes(-120); NowUtc = $now }).Start | Should -BeTrue
        (Get-SIPartitionInPlaceStartDecision -Row @{ Readable = 1; Running = 0; LastEndUtc = $null; NowUtc = $now }).Start | Should -BeTrue -Because 'an install that never ran has no run to wait for'
        $script:SIPartitionInPlace.GapMinutes | Should -Be 120
        Get-SIPartitionInPlaceRunWindowSql | Should -Match 'FROM cfg\.FlowRun'
        (Get-Command Invoke-SIPartitionMoveInPlace).Definition | Should -Match 'Get-SIPartitionInPlaceStartDecision -Row \$rw' -Because 'every slice asks before it starts'
    }
    It 'on a real SQL Server: no run record / a run going / ended 30 min ago = nothing changed; ended 3 h ago = moved, with one progress line per index' -Skip:(-not $script:LocalSql) {
        $d = New-TestDb 'sipinpw_' -Unpartitioned
        try {
            $inv = $d.Invoke; $upd = $d.Updater
            foreach ($day in 1..2) { $null = Add-Collection $inv ('2026-10-0{0}T08:00:00' -f $day) 100 }
            [void](& $inv "INSERT sidata.PartitionMove (TableName, State, Note) VALUES (N'Finding', N'gave-up', N'gave up')" @{} 'nonquery')
            $places0 = Count $inv $script:NotOnScheme2
            $places0 | Should -BeGreaterThan 0
            # 1. the run record cannot be read (no cfg.FlowRun) -> no start
            $r1 = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r1.State | Should -Be 'copying' -Because $r1.Text
            $r1.Text | Should -Match 'the move in place waits: the run record cannot be read'
            Count $inv $script:NotOnScheme2 | Should -Be $places0
            # 2. a run goes now -> no start
            Set-TestRunRecord $inv -Running
            $r2 = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r2.Text | Should -Match 'a run goes now'
            Count $inv $script:NotOnScheme2 | Should -Be $places0
            # 3. the run ended 30 min ago -> no start
            Set-TestRunRecord $inv 30
            $r3 = Invoke-SIProPartitionMoveTable -Invoke $upd -Table Finding
            $r3.Text | Should -Match 'the last run ended 3[0-9] min ago -- no rebuild starts within 120 min after a run'
            Count $inv $script:NotOnScheme2 | Should -Be $places0
            Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.Finding')" | Should -Be 0
            # 4. the run ended 3 h ago -> it starts and moves every index, one progress line per index
            Set-TestRunRecord $inv 180
            $mv = Invoke-SIProPartitionMove -Invoke $upd -BudgetMinutes 30 -BatchSize 500 -Sleep { param($ms) }
            @($mv.Tables | Where-Object { $_.Table -eq 'Finding' })[0].State | Should -Be 'done' -Because ($mv.Lines -join ' / ')
            Count $inv $script:NotOnScheme2 | Should -Be 0
            $prog = @($mv.Lines | Where-Object { $_ -match '^partitions: Finding: in place: index [0-9]+ of [0-9]+ \(' })
            $prog.Count | Should -Be $places0 -Because 'one line per index moved'
            $prog[-1] | Should -Match '-- [0-9,.]+ MB, [0-9.]+ min; ([0-9]+) of \1 indexes on the partitions'
        } finally { Remove-TestDb $d.Name }
    }
}
