#Requires -Version 7.0
<#
    THE HISTORY'S MEMBERS ON COMPRESSED PAGES (REQUIREMENTS #1497, SCALE-3) -- engine\pro-settings\SI-ProPartitionMove.ps1
    (Invoke-SIHistoryMemberCompression, step (f) of the index build job's partition step Invoke-SIPartitionHousekeeping).

    What these tests keep true, on a REAL SQL Server (the Azure test runner, _SITestSql.ps1):
      * OFFLINE: the step runs only in the idle window's partition step (after the history's own steps), never in the update;
        each statement rebuilds ONE index partition with PAGE compression, online at low priority, and counts its rows
        before and after; no statement writes a row;
      * REAL SQL, as the UPDATER's identity through the partition step: every index partition of sidata.FindingStateMember
        ends on PAGE compression; every collection's history checksum, every member count and every FindingAt row is the
        same as before; a later collection's members land in a partition that is already compressed (a cut partition
        inherits it); a second window has nothing to do;
      * Scale (tag Scale, on demand): the history write's seconds and the members' reads of the page statements before and
        after compression, and the members' pages -- tests\results\member-compression-measure.json.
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
    . (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
    $script:Schema = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-data-schema.sql')
    $script:Quiet = { param($l, $m) }
    $global:SIMemberCompMsgs = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    function script:New-LocalInvoke([string]$Db, [string]$AsUser = '', [switch]$Stats) {
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True" + $(if ($AsUser) { ';Pooling=False' } else { '' })
        $pre = if ($AsUser) { "EXECUTE AS USER = N'$AsUser';`n" } else { '' }
        $st = [bool]$Stats
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($cs)
            if ($st) { $cn.add_InfoMessage({ param($s, $e) [void]$global:SIMemberCompMsgs.Add([string]$e.Message) }); $cn.FireInfoMessageEventOnUserErrors = $false }
            $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 1800; $c.CommandText = $pre + $(if ($st) { "SET STATISTICS IO ON;`n" } else { '' }) + $sql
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
    function script:New-TestDb([string]$Prefix) {
        $db = $Prefix + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$db]" @{} 'nonquery'); $script:Dbs.Add($db)
        $inv = New-LocalInvoke $db
        [void](& $inv $script:Schema @{} 'nonquery'); [void](& $inv $script:Schema @{} 'nonquery')
        [void](& $inv "CREATE USER si_test_updater WITHOUT LOGIN; ALTER ROLE db_ddladmin ADD MEMBER si_test_updater; ALTER ROLE db_datareader ADD MEMBER si_test_updater; ALTER ROLE db_datawriter ADD MEMBER si_test_updater;" @{} 'nonquery')
        [pscustomobject]@{ Name = $db; Invoke = $inv; Updater = (New-LocalInvoke $db 'si_test_updater'); Stats = (New-LocalInvoke $db -Stats) }
    }
    function script:Remove-TestDbs { foreach ($d in $script:Dbs) { try { [System.Data.SqlClient.SqlConnection]::ClearAllPools(); [void](& (New-LocalInvoke 'master') "ALTER DATABASE [$d] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$d]" @{} 'nonquery') } catch { } }; $script:Dbs.Clear() }
    function script:Count($Inv, [string]$Sql) { [long](& $Inv $Sql @{} 'scalar') }
    function script:Step([string]$m) { Write-Host ('  [{0:HH:mm:ss}] {1}' -f [datetime]::UtcNow, $m) }
    function script:Add-Collection($Inv, [datetime]$When, [int]$Rows, [int]$K, [int]$Shared = 10, [int]$Assets = 0) {
        $t = $When.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $a = if ($Assets -gt 0) { "n.i % $Assets" } else { 'n.i' }
        $cid = [long](@(& $Inv (Get-SIDataNewCollectionSql) @{ CollectionTime = $t; Kind = 'Detailed'; RunId = ''; SolutionVersion = '3.0.test' } 'scalar') | Select-Object -Last 1)
        [void](& $Inv @"
SET NOCOUNT ON;
DECLARE @c int = $cid;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity, Tier, RiskScore, Title, Cve, DepartmentId, DetailJson, ImportanceRank)
SELECT TOP ($Rows) @c, CONCAT(N'a', $a), CONCAT(N'srv-', $a), CONCAT(N'R', n.i % 3), CHOOSE((n.i % 4) + 1, N'Very High', N'High', N'Medium', N'Low'), n.i % 4, n.i * 1.5,
       CASE WHEN n.i < $Shared THEN CONCAT(N'same ', n.i) ELSE CONCAT(N'only $K ', n.i) END, CASE WHEN n.i % 2 = 0 THEN CONCAT(N'CVE-2026-', 1000 + n.i % 500) END, n.i % 7,
       CONCAT(N'{"CollectionTime":"$t","_BilledSize":', 300 + n.i, N',"i":', n.i, N',"si_component":"Comp', n.i % 5, N'","pad":"', REPLICATE(N'w', 600), N'"}'), 1000 - n.i
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN (SELECT TOP (10) 1 AS x FROM sys.all_objects) AS c) AS n;
UPDATE sidata.Collection SET Status = N'Complete', [Rows] = $Rows WHERE CollectionId = @c;
"@ @{} 'nonquery')
        $cid
    }
    function script:Sum($Inv, [long]$C) {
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
    # the members' index partitions NOT on page compression, and the members' pages
    function script:Get-Uncompressed($Inv) { Count $Inv "SELECT COUNT(*) FROM sys.partitions AS p JOIN sys.indexes AS x ON x.object_id = p.object_id AND x.index_id = p.index_id WHERE p.object_id = OBJECT_ID(N'sidata.FindingStateMember') AND x.type IN (1, 2) AND p.data_compression_desc <> N'PAGE'" }
    function script:Get-MemberPages($Inv) { Count $Inv "SELECT ISNULL(SUM(used_page_count), 0) FROM sys.dm_db_partition_stats WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')" }
    function script:Initialize-Estate($D) { $h = Invoke-SIPartitionHousekeeping -Invoke $D.Updater -Keep 2 -Migrate $false -Compress $false -Sleep { param($ms) }; $h.Status | Should -BeIn @('done', 'nothing') -Because ($h.Lines -join ' / ') }
}

AfterAll { if ($script:Dbs) { Remove-TestDbs }; $global:SI_Data_HistoryModel = $script:HistModelBefore }

Describe 'the step (offline)' -Tag 'database' {
    It 'runs only in the index build job''s idle window: OFF by default, the job passes -Compress $true, the UPDATER -Compress $false; every partition step first aborts a rebuild left behind' {
        $hk = (Get-Command Invoke-SIPartitionHousekeeping).Definition
        # (3.1.67 HIST-NEWEST-1: -Retire follows it -- the updater passes $false)
        $hk | Should -Match '\[bool\]\$Compress = \$false[,)]'
        $hk.IndexOf('Invoke-SIHistoryMemberCompression -Invoke $siRawInvoke -DeadlineUtc $DeadlineUtc -ShouldStop $ShouldStop -Log') | Should -BeGreaterThan $hk.IndexOf('Invoke-SIHistoryMigrationStep -Invoke')
        $hk | Should -Not -Match '-ResumeOnly' -Because 'a rebuild is never resumed across windows'
        $first = $hk.IndexOf('Stop-SIHistoryMemberPausedRebuild -Invoke $Invoke')
        $first | Should -BeGreaterThan 0
        $first | Should -BeLessThan $hk.IndexOf('Get-SIPartitionAheadSql') -Because 'before the split of the boundaries ahead (and every later partition change)'
        $hk.LastIndexOf('Stop-SIHistoryMemberPausedRebuild -Invoke $Invoke') | Should -BeLessThan $hk.IndexOf('Invoke-SIHistoryPartitionRetention -Invoke') -Because 'and again before the history''s partitions change'
        $hk.IndexOf('Stop-SIHistoryMemberPausedRebuild -Invoke $Invoke') | Should -BeLessThan $hk.IndexOf('if ($Compress)') -Because 'in the update''s call too (not only when compressing)'
        $job = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\index-build\SI-IndexBuildJob.ps1')
        $job | Should -Match 'Invoke-SIPartitionHousekeeping -Invoke \$Store\.Invoke [^\r\n]*-Compress \$true'
        $upd = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
        @([regex]::Matches($upd, 'Invoke-SIPartitionHousekeeping [^\r\n]*')).Count | Should -Be 1
        [regex]::Match($upd, 'Invoke-SIPartitionHousekeeping [^\r\n]*').Value | Should -Match '-Compress \$false' -Because 'never in an update'
        $other = @(Get-ChildItem -Recurse -File -Path (Join-Path $script:Root 'engine'), (Join-Path $script:Root 'container') -Include '*.ps1' | Where-Object { $_.Name -ne 'SI-ProPartitionMove.ps1' } |
                   Where-Object { (Get-Content -Raw -LiteralPath $_.FullName) -match 'Invoke-SIHistoryMemberCompression' })
        @($other | ForEach-Object { $_.Name }) | Should -BeNullOrEmpty -Because 'nothing else calls the compression'
        # the schema apply (the update) aborts one before its first change of the members (ALTER TABLE ... ADD refuses it)
        $schema = (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-data-schema.sql'))
        $g = $schema.IndexOf('NO RESUMABLE REBUILD LEFT ON THE MEMBERS')
        $g | Should -BeGreaterThan 0
        $g | Should -BeLessThan $schema.IndexOf('ALTER TABLE sidata.FindingStateMember ADD ')
        $g | Should -BeLessThan $schema.IndexOf("IF OBJECT_ID('sidata.FindingStateMember') IS NULL")
        $schema.Substring($g, 2500) | Should -Match "PRINT N'history: the members'' index '" -Because 'the schema''s own abort says so (one line)'
        # the update's database step aborts one -- and says it -- before its schema apply
        $upd.IndexOf('$null = Invoke-SIUpdaterMemberRebuildAbort -Store $Store') | Should -BeGreaterThan 0
        $upd.IndexOf('$null = Invoke-SIUpdaterMemberRebuildAbort -Store $Store') | Should -BeLessThan $upd.IndexOf('$apply = Invoke-SIProSchemaApply @applyArgs')
    }
    It 'the statements: a RESUMABLE online rebuild of ONE index partition in one-minute slices at low priority, a slice well inside the mover lease; exact counts; names checked and fitting 128' {
        $s = Get-SIHistoryMemberCompressSql -Index 'PK_FindingStateMember' -IndexId 1 -Partition 7 -What Start
        $s | Should -Match 'ALTER INDEX \[PK_FindingStateMember\] ON \[sidata\]\.\[FindingStateMember\] REBUILD PARTITION = 7 WITH \(DATA_COMPRESSION = PAGE, ONLINE = ON \(WAIT_AT_LOW_PRIORITY \(MAX_DURATION = 1 MINUTES, ABORT_AFTER_WAIT = SELF\)\), RESUMABLE = ON, MAX_DURATION = 1 MINUTES\)'
        $c = Get-SIHistoryMemberCompressSql -Index 'PK_FindingStateMember' -IndexId 1 -Partition 7 -What Count
        $c | Should -Match 'COUNT_BIG\(\*\) AS N FROM \[sidata\]\.\[FindingStateMember\] WITH \(INDEX\(\[PK_FindingStateMember\]\)\) WHERE \$PARTITION\.PF_SICollection\(CollectionId\) = 7'
        $c | Should -Not -Match 'sys\.partitions' -Because 'the rows are counted, never the catalog''s approximate figure'
        foreach ($w in 'Start', 'Resume', 'Count') { (Get-SIHistoryMemberCompressSql -Index 'IX_A' -IndexId 2 -What $w) | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE|TRUNCATE|DROP)\b' }
        # the abort waits for its cleanup with a probe column added and dropped again -- the only DROP there, of that column only
        $ab = Get-SIHistoryMemberCompressSql -Index 'IX_A' -IndexId 2 -What Abort
        $ab | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE|TRUNCATE)\b'
        @([regex]::Matches($ab, '(?i)\bDROP\b')).Count | Should -Be 1
        $ab | Should -Match 'DROP COLUMN \[SiCleanupProbe\]'
        (Get-SIHistoryMemberCompressSql -Index 'x]; DROP TABLE y; --' -IndexId 1 -What Start) | Should -BeNullOrEmpty
        (Get-SIHistoryMemberCompressSql -Index 'IX_A' -IndexId 2 -Partitioned $false -What Start) | Should -Not -Match 'PARTITION ='
        # the partition step's mover lease (180 s) is renewed between slices; one slice + its low-priority wait ends inside it
        $src = (Get-Command Get-SIHistoryMemberCompressSql).ScriptBlock.File
        $txt = Get-Content -Raw -LiteralPath $src
        $txt | Should -Match 'StatementSeconds = 150;'
        $txt | Should -Match '\$script:SIPartitionLeaseSeconds = 180'
        # the record's name fits sidata.PartitionMove.TableName (128)
        (Get-SIHistoryMemberCompressTag -Index 'IX_A' -Partition 3) | Should -Be '(compress) IX_A#3'
        $long = 'IX_' + ('x' * 125)
        $t1 = Get-SIHistoryMemberCompressTag -Index $long -Partition 1234
        $t1.Length | Should -BeLessOrEqual 128
        $t1 | Should -Match '~[0-9a-f]{16}#1234$'
        (Get-SIHistoryMemberCompressTag -Index ($long.Substring(0, 120) + 'yyyyy') -Partition 1234) | Should -Not -Be $t1 -Because 'two long names never share a record'
    }
    It 'an engine without online resumable rebuilds: one INFO line, no rebuild sent; a window past its deadline starts none; one that does not fit the window waits' {
        $sent = New-Object System.Collections.Generic.List[string]
        $fake = { param($sql, $p, $mode, $t) $sent.Add([string]$sql); if ($sql -match 'data_compression_desc <> N''PAGE''') { return , @(@{ P = 3; I = 1; N = 'PK_FindingStateMember'; R = 10; Pages = 900000; Part = 1 }) }; , @() }.GetNewClosure()
        $r = Invoke-SIHistoryMemberCompression -Invoke $fake -Supported $false
        $r.Status | Should -Be 'unsupported'
        ($r.Lines -join ' ') | Should -Match '^history: INFO .*cannot rebuild them online and resumably'
        @($sent | Where-Object { $_ -match 'REBUILD' }).Count | Should -Be 0
        $sent.Clear()
        $r2 = Invoke-SIHistoryMemberCompression -Invoke $fake -Supported $true -DeadlineUtc ([datetime]::UtcNow.AddSeconds(-1))
        @($sent | Where-Object { $_ -match 'REBUILD' }).Count | Should -Be 0 -Because 'no statement starts past the window''s deadline'
        ($r2.Lines -join ' ') | Should -Match 'stopped -- the window''s time is used'
        $sent.Clear()
        # 900,000 pages at 300 pages a second = 50 minutes; a 20-minute window does not start it
        $r3 = Invoke-SIHistoryMemberCompression -Invoke $fake -Supported $true -DeadlineUtc ([datetime]::UtcNow.AddMinutes(20)) -PagesPerSecond 300
        @($sent | Where-Object { $_ -match 'REBUILD' }).Count | Should -Be 0 -Because 'a rebuild is started only when it fits what is left of the window'
        $r3.Waiting | Should -Be 1
        ($r3.Lines -join ' ') | Should -Match '1 wait for a window long enough for them'
    }
    It 'THE ABORT STEP''S LINES: none when nothing was aborted, one line per abort (each its own line, never one joined)' {
        $none = { param($sql, $p, $mode, $t) , @() }
        $l0 = @(Stop-SIHistoryMemberPausedRebuild -Invoke $none)
        $l0.Count | Should -Be 0 -Because 'nothing aborted = nothing said (no empty line)'
        $two = { param($sql, $p, $mode, $t) if ([string]$sql -match 'index_resumable_operations') { return , @(@{ N = 'IX_A'; Pct = 10.0; CleanupOk = 1; CleanupMsg = '' }, @{ N = 'IX_B'; Pct = 55.0; CleanupOk = 1; CleanupMsg = '' }) }; , @() }
        $l2 = @(Stop-SIHistoryMemberPausedRebuild -Invoke $two)
        $l2.Count | Should -Be 2
        foreach ($x in $l2) { $x | Should -BeOfType [string] }
        $l2[0] | Should -Match '^history: the members'' index IX_A had a rebuild left \(10 % done\)'
        $l2[1] | Should -Match '^history: the members'' index IX_B had a rebuild left \(55 % done\)'
        # the partition step's three calls collect them as they come
        $hk = (Get-Command Invoke-SIPartitionHousekeeping).Definition + (Get-Command Invoke-SIHistoryMemberCompression).Definition
        @([regex]::Matches($hk, 'foreach \(\$l in @\(Stop-SIHistoryMemberPausedRebuild -Invoke \$\w+\)\) \{ & \$say \$l \}')).Count | Should -Be 3
    }

    It 'STOPPED FROM OUTSIDE (an update wants to go) a rebuild under way is ABORTED and NOT counted as a failed try' {
        $sent = New-Object System.Collections.Generic.List[object]
        $state = @{ S = $null; Pct = 0.0; Aborted = $false }
        $fake = {
            param($sql, $p, $mode, $t)
            $sent.Add(@{ Sql = [string]$sql; P = $p })
            if ($sql -match 'data_compression_desc <> N''PAGE''') { return , @(@{ P = 3; I = 1; N = 'PK_FindingStateMember'; R = 10; Pages = 100; Part = 1 }) }
            if ($sql -match 'REBUILD PARTITION' -or $sql -match ' RESUME WITH') { $state.S = 'PAUSED'; $state.Pct += 10; throw 'The operation elapsed time exceeded the maximum time specified for this operation (paused)' }
            if ($sql -match '] ABORT;') { $state.S = $null; $state.Aborted = $true; return $null }
            if ($sql -match 'SELECT @s AS S, @pct AS Pct') { return , @(@{ S = $state.S; Pct = $state.Pct; OpPart = $(if ($state.S) { 3 } else { $null }); Page = 0 }) }
            if ($sql -match 'COUNT_BIG\(\*\) AS N') { return , @(@{ N = 10 }) }
            if ($sql -match 'SELECT ISNULL\(Attempts, 0\) AS Attempts') { return , @(@{ Attempts = 0 }) }
            , @()
        }.GetNewClosure()
        $script:siAsk = 0
        $updateWants = { $script:siAsk++; if ($script:siAsk -gt 2) { 'an update wants to go' } else { '' } }
        $r = Invoke-SIHistoryMemberCompression -Invoke $fake -Supported $true -ShouldStop $updateWants -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -PagesPerSecond 1000
        $state.Aborted | Should -BeTrue
        $state.S | Should -BeNullOrEmpty
        @($sent | Where-Object { $_.P -and $_.P['A'] -eq '1' }).Count | Should -Be 0 -Because 'an outside stop is not this rebuild''s failure'
        @($sent | Where-Object { $_.P -and $_.P['S'] -eq 'stopped' }).Count | Should -Be 1
        ($r.Lines -join ' ') | Should -Match 'the window was stopped \(an update wants to go\); its rebuild was aborted, every row is as it was, and this is not counted as a failed try'
    }

    It 'AT THE DEADLINE a rebuild under way is ABORTED, never left paused: one attempt counted' {
        $sent = New-Object System.Collections.Generic.List[string]
        $state = @{ S = $null; Pct = 0.0; Aborted = $false }
        $fake = {
            param($sql, $p, $mode, $t)
            $sent.Add([string]$sql)
            if ($sql -match 'data_compression_desc <> N''PAGE''') { return , @(@{ P = 3; I = 1; N = 'PK_FindingStateMember'; R = 10; Pages = 100; Part = 1 }) }
            if ($sql -match 'REBUILD PARTITION') { $state.S = 'PAUSED'; $state.Pct += 10; throw 'The operation elapsed time exceeded the maximum time specified for this operation (paused)' }
            if ($sql -match ' RESUME WITH') { Start-Sleep -Seconds 7; $state.S = 'PAUSED'; $state.Pct += 10; throw 'The operation elapsed time exceeded the maximum time specified for this operation (paused)' }
            if ($sql -match '] ABORT;') { $state.S = $null; $state.Aborted = $true; return $null }
            if ($sql -match 'SELECT @s AS S, @pct AS Pct') { return , @(@{ S = $state.S; Pct = $state.Pct; OpPart = $(if ($state.S) { 3 } else { $null }); Page = 0 }) }
            if ($sql -match 'COUNT_BIG\(\*\) AS N') { return , @(@{ N = 10 }) }
            if ($sql -match 'SELECT ISNULL\(Attempts, 0\) AS Attempts') { return , @(@{ Attempts = 1 }) }
            , @()
        }.GetNewClosure()
        $r = Invoke-SIHistoryMemberCompression -Invoke $fake -Supported $true -DeadlineUtc ([datetime]::UtcNow.AddSeconds(65)) -PagesPerSecond 1000
        $state.Aborted | Should -BeTrue -Because 'the unfinished rebuild is aborted at the deadline'
        $state.S | Should -BeNullOrEmpty -Because 'nothing is left paused'
        @($sent | Where-Object { $_ -match 'RESUME WITH' }).Count | Should -BeGreaterThan 0 -Because 'within the window the next slice resumes it'
        ($r.Lines -join ' ') | Should -Match 'its rebuild was not left behind, every row is as it was; try 1 of 3'
        $r.Aborted | Should -Be 1
    }
}

Describe 'REAL SQL: the members compressed in the idle window, every row the same' -Skip:(-not $script:LocalSql) {
    AfterEach { Remove-TestDbs }
    It 'as the UPDATER through the job''s partition step: every index partition PAGE, every checksum and row the same, a later collection lands compressed, a second window does nothing; the update''s call compresses nothing' {
        $d = New-TestDb 'sihmc_'
        $inv = $d.Invoke
        Initialize-Estate $d
        $now = [datetime]::UtcNow
        $ids = @(); foreach ($k in 1..3) { $ids += Add-Collection $inv $now.AddDays($k - 4) 400 $k -Shared 150 -Assets 40 }
        $r = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -FirstSize 97 -Days 30
        $r.Verified | Should -Be 3
        foreach ($x in @(Get-SIHistoryIndexDefinitions)) { try { [void](& $inv ([string]$x.Statement) @{} 'nonquery') } catch { } }
        $sum0 = @{}; foreach ($c in $ids) { $sum0[$c] = Sum $inv $c }
        $members0 = Count $inv 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember'
        $states0 = Count $inv 'SELECT COUNT_BIG(*) FROM sidata.FindingState'
        $u0 = Get-Uncompressed $inv; $p0 = Get-MemberPages $inv
        $u0 | Should -BeGreaterThan 0 -Because 'a new install''s members are not compressed'
        Step 'the update''s partition step (its call: -Compress $false)'
        $hu = Invoke-SIPartitionHousekeeping -Invoke $d.Updater -Keep 2 -Migrate $false -Compress $false -Sleep { param($ms) }
        ($hu.Lines -join ' / ') | Should -Not -Match 'members'' pages'
        @($hu.Lines | Where-Object { -not ([string]$_).Trim() }).Count | Should -Be 0 -Because 'nothing aborted = no line (no empty one)'
        @($hu.Lines | Where-Object { $_ -match 'had a rebuild left' }).Count | Should -Be 0
        Count $inv "SELECT COUNT(*) FROM sys.partitions WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND data_compression_desc = N'PAGE'" | Should -Be 0 -Because 'the update never compresses (its own step may cut more partitions ahead)'
        Step 'the idle window (updater identity, -Compress $true as the index build job calls it)'
        $h = Invoke-SIPartitionHousekeeping -Invoke $d.Updater -Keep 2 -Migrate $false -Compress $true -Sleep { param($ms) }
        $txt = ($h.Lines -join ' / ')
        $h.Status | Should -Not -Be 'failed' -Because $txt
        $txt | Should -Match 'every index partition of the members is compressed' -Because $txt
        $txt | Should -Match 'each counted exactly the same before and after'
        Get-Uncompressed $inv | Should -Be 0
        $p1 = Get-MemberPages $inv
        Write-Host "    the members' pages: $p0 -> $p1"
        Count $inv 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember' | Should -Be $members0
        Count $inv 'SELECT COUNT_BIG(*) FROM sidata.FindingState' | Should -Be $states0
        Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName LIKE N'(compress) %' AND TableName <> N'(compress) (rate)'" | Should -Be 0 -Because 'a finished one''s record is removed (the measured rate is kept)'
        Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName = N'(compress) (rate)' AND CopiedRows > 0" | Should -Be 1 -Because 'the rate the window measured is kept for the next window''s estimates'
        foreach ($c in $ids) { (Sum $inv $c) | Should -Be $sum0[$c] -Because "collection $c is given back exactly as before"; Assert-Same $inv $c "collection $c" }
        Step 'a later collection'
        $c4 = Add-Collection $inv $now.AddHours(-1) 400 4 -Shared 150 -Assets 40
        $r4 = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -FirstSize 97 -Days 30
        $r4.Status | Should -Be 'ok'
        Count $inv "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c4" | Should -BeGreaterThan 0
        Count $inv "SELECT COUNT(*) FROM sys.partitions AS p WHERE p.object_id = OBJECT_ID(N'sidata.FindingStateMember') AND p.index_id = 1 AND p.partition_number = `$PARTITION.PF_SICollection($c4) AND p.data_compression_desc = N'PAGE'" | Should -Be 1 -Because 'later members are written compressed'
        Assert-Same $inv $c4 'the later collection'
        Get-Uncompressed $inv | Should -Be 0
        $h2 = Invoke-SIPartitionHousekeeping -Invoke $d.Updater -Keep 2 -Migrate $false -Compress $true -Sleep { param($ms) }
        ($h2.Lines -join ' / ') | Should -Not -Match 'members'' pages' -Because 'nothing to do = no line'
    }

    It 'A REBUILD LEFT PAUSED (a stopped job) NEVER BLOCKS AN UPDATE: the schema apply and the update''s partition step abort it first; ALTER TABLE ADD, a partition truncate and a split then succeed; every row the same' {
        $d = New-TestDb 'sihmc_left_'
        $inv = $d.Invoke
        Initialize-Estate $d
        $cid = 2000000
        [void](& $inv "SET NOCOUNT ON; INSERT sidata.FindingStateMember (CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey) SELECT $cid, n.i, n.i % 5000, HASHBYTES('SHA2_256', CONVERT(nvarchar(20), n.i % 9000)), CONCAT(N'title ', n.i % 700), N'High', CONCAT(N'a', n.i % 3000) FROM (SELECT TOP (1500000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN sys.all_objects AS c) AS n;" @{} 'nonquery')
        $part = Count $inv "SELECT `$PARTITION.PF_SICollection($cid)"
        $n0 = Count $inv "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $cid"
        $sum0 = Count $inv "SELECT CHECKSUM_AGG(CHECKSUM(CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey)) FROM sidata.FindingStateMember"
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($d.Name);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
        # a rebuild of the job's own start statement, paused part way from a second connection (as a job stopped mid-slice leaves it)
        $pauseOne = {
            foreach ($try in 1..3) {
                $c1 = New-Object System.Data.SqlClient.SqlConnection $cs; $c1.Open(); $c2 = New-Object System.Data.SqlClient.SqlConnection $cs; $c2.Open()
                try {
                    $cmd = $c1.CreateCommand(); $cmd.CommandTimeout = 600; $cmd.CommandText = (Get-SIHistoryMemberCompressSql -Index 'PK_FindingStateMember' -IndexId 1 -Partition $part -What Start)
                    $task = $cmd.ExecuteNonQueryAsync(); $deadline = [datetime]::UtcNow.AddSeconds(30)
                    while (-not $task.IsCompleted -and [datetime]::UtcNow -lt $deadline) {
                        $st = $c2.CreateCommand(); $st.CommandText = "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND state_desc = N'RUNNING'"
                        if ([int]$st.ExecuteScalar() -gt 0) { Start-Sleep -Milliseconds 300; $pz = $c2.CreateCommand(); $pz.CommandText = 'ALTER INDEX [PK_FindingStateMember] ON [sidata].[FindingStateMember] PAUSE'; try { [void]$pz.ExecuteNonQuery() } catch { }; break }
                        Start-Sleep -Milliseconds 50
                    }
                    try { $task.Wait(120000) | Out-Null } catch { }
                } finally { $c1.Dispose(); $c2.Dispose() }
                if ((Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND state_desc = N'PAUSED'") -gt 0) { return $true }
                [void](& $inv "ALTER INDEX [PK_FindingStateMember] ON [sidata].[FindingStateMember] REBUILD PARTITION = $part WITH (DATA_COMPRESSION = NONE)" @{} 'nonquery')
            }
            $false
        }
        $tryIt = { param([string]$sql) try { [void](& $inv $sql @{} 'nonquery'); 'ran' } catch { 'refused: ' + ($_.Exception.InnerException.Message ?? $_.Exception.Message) } }
        $emptyPart = Count $inv "SELECT TOP (1) p.partition_number FROM sys.partitions AS p WHERE p.object_id = OBJECT_ID(N'sidata.FindingStateMember') AND p.index_id = 1 AND p.rows = 0 ORDER BY p.partition_number"
        Step 'the hazard: what SQL does with a paused rebuild on the members'
        (& $pauseOne) | Should -BeTrue -Because 'the setup paused a rebuild part way'
        Write-Host ("    with a paused rebuild: ALTER TABLE ADD -> {0}" -f (& $tryIt 'ALTER TABLE sidata.FindingStateMember ADD SiTestProbe INT NULL'))
        Write-Host ("    with a paused rebuild: TRUNCATE PARTITIONS -> {0}" -f (& $tryIt "TRUNCATE TABLE sidata.FindingStateMember WITH (PARTITIONS ($emptyPart))"))
        Write-Host ("    with a paused rebuild: SPLIT -> {0}" -f (& $tryIt 'ALTER PARTITION SCHEME PS_SICollection NEXT USED [PRIMARY]; ALTER PARTITION FUNCTION PF_SICollection() SPLIT RANGE (3000001)'))
        if ((Count $inv "SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND name = N'SiTestProbe'") -gt 0) { [void](& $inv 'ALTER TABLE sidata.FindingStateMember DROP COLUMN SiTestProbe' @{} 'nonquery') }
        if ((Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')") -eq 0) { (& $pauseOne) | Should -BeTrue }
        Step 'the update: its database step''s own abort before the schema apply, said'
        $said = New-Object System.Collections.Generic.List[string]
        $ab = Invoke-SIUpdaterMemberRebuildAbort -Store ([pscustomobject]@{ Invoke = $inv }) -Log { param($m) $said.Add($m) }.GetNewClosure()
        @($ab) | Should -Be @('PK_FindingStateMember')
        $said.Count | Should -Be 1
        $said[0] | Should -Match '^database: the finding history''s members had a compression rebuild left \(PK_FindingStateMember, [0-9.]+ % done\) -- aborted before the schema changes them'
        Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')" | Should -Be 0
        $said.Clear(); $null = Invoke-SIUpdaterMemberRebuildAbort -Store ([pscustomobject]@{ Invoke = $inv }) -Log { param($m) $said.Add($m) }.GetNewClosure()
        $said.Count | Should -Be 0 -Because 'nothing there = nothing said'
        (& $pauseOne) | Should -BeTrue
        Step 'the update: the schema apply (its guard) with the rebuild left paused'
        { [void](& $inv $script:Schema @{} 'nonquery') } | Should -Not -Throw
        Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')" | Should -Be 0 -Because 'the schema apply aborted it first'
        (& $tryIt 'ALTER TABLE sidata.FindingStateMember ADD SiTestProbe INT NULL') | Should -Be 'ran'
        [void](& $inv 'ALTER TABLE sidata.FindingStateMember DROP COLUMN SiTestProbe' @{} 'nonquery')
        Step 'the update: its partition step (-Compress $false) with a rebuild left paused'
        (& $pauseOne) | Should -BeTrue
        $pageBefore = Count $inv "SELECT COUNT(*) FROM sys.partitions WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND data_compression_desc = N'PAGE'"
        $hu = Invoke-SIPartitionHousekeeping -Invoke $d.Updater -Keep 2 -Migrate $false -Compress $false -Sleep { param($ms) }
        $txt = ($hu.Lines -join ' / ')
        $hu.Status | Should -Not -Be 'failed' -Because $txt
        $txt | Should -Match 'had a rebuild left .* aborted before this step changes any partition'
        @($hu.Lines | Where-Object { -not ([string]$_).Trim() }).Count | Should -Be 0 -Because 'no empty line'
        @($hu.Lines | Where-Object { $_ -match 'had a rebuild left' }).Count | Should -Be 1 -Because 'one line per abort'
        @($hu.Lines | Where-Object { $_ -match 'had a rebuild left' -and $_ -match 'partitions: ' }).Count | Should -Be 0 -Because 'the abort''s line is its own, not joined with others'
        $txt.IndexOf('aborted before this step changes any partition') | Should -BeLessThan $txt.IndexOf('partitions: boundaries ahead')
        Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')" | Should -Be 0
        (& $tryIt "TRUNCATE TABLE sidata.FindingStateMember WITH (PARTITIONS ($emptyPart))") | Should -Be 'ran'
        (& $tryIt 'ALTER PARTITION SCHEME PS_SICollection NEXT USED [PRIMARY]; ALTER PARTITION FUNCTION PF_SICollection() SPLIT RANGE (3000002)') | Should -Be 'ran'
        Count $inv "SELECT COUNT(*) FROM sys.partitions WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND data_compression_desc = N'PAGE'" | Should -BeLessOrEqual $pageBefore -Because 'the update compressed nothing (the setup''s own rebuilds aside)'
        Count $inv "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $cid" | Should -Be $n0
        Count $inv "SELECT CHECKSUM_AGG(CHECKSUM(CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey)) FROM sidata.FindingStateMember" | Should -Be $sum0
        Step 'the idle window''s compression afterwards compresses it from the start, in one window'
        # (straight through the step: these rows belong to no collection, so the window's own history retention would take them)
        $h = Invoke-SIHistoryMemberCompression -Invoke $d.Updater -Supported $true -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30))
        ($h.Lines -join ' / ') | Should -Match 'every index partition of the members is compressed' -Because ($h.Lines -join ' / ')
        Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')" | Should -Be 0 -Because 'nothing is left behind after a window'
        Count $inv "SELECT CHECKSUM_AGG(CHECKSUM(CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey)) FROM sidata.FindingStateMember" | Should -Be $sum0
    }

    It 'AFTER ANY ABORT, DDL ON THE MEMBERS RUNS AT ONCE (the cleanup is waited for): ALTER TABLE ADD, DROP COLUMN and a SPLIT right after each abort path, three rounds, a member table with 12 more columns' {
        $d = New-TestDb 'sihmc_clean_'
        $inv = $d.Invoke
        Initialize-Estate $d
        # as a later build's page keys make it (#1485: 12 more columns on the member table), filled
        foreach ($x in 1..12) { [void](& $inv "ALTER TABLE sidata.FindingStateMember ADD SiTestWide$x NVARCHAR(200) NULL" @{} 'nonquery') }
        $wideCols = (@(1..12 | ForEach-Object { "SiTestWide$_" })) -join ', '
        $wideVals = (@(1..12 | ForEach-Object { "CONCAT(N'w$_ ', n.i % 97)" })) -join ', '
        $cid = 2000000
        [void](& $inv "SET NOCOUNT ON; INSERT sidata.FindingStateMember (CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey, $wideCols) SELECT $cid, n.i, n.i % 5000, HASHBYTES('SHA2_256', CONVERT(nvarchar(20), n.i % 9000)), CONCAT(N'title ', n.i % 700), N'High', CONCAT(N'a', n.i % 3000), $wideVals FROM (SELECT TOP (1500000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN sys.all_objects AS c) AS n;" @{} 'nonquery')
        $part = Count $inv "SELECT `$PARTITION.PF_SICollection($cid)"
        $sum0 = Count $inv "SELECT CHECKSUM_AGG(CHECKSUM(CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey, $wideCols)) FROM sidata.FindingStateMember"
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($d.Name);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
        $pause = {
            foreach ($try in 1..4) {
                $c1 = New-Object System.Data.SqlClient.SqlConnection $cs; $c1.Open(); $c2 = New-Object System.Data.SqlClient.SqlConnection $cs; $c2.Open()
                try {
                    $cmd = $c1.CreateCommand(); $cmd.CommandTimeout = 600; $cmd.CommandText = (Get-SIHistoryMemberCompressSql -Index 'PK_FindingStateMember' -IndexId 1 -Partition $part -What Start)
                    $task = $cmd.ExecuteNonQueryAsync(); $deadline = [datetime]::UtcNow.AddSeconds(30)
                    while (-not $task.IsCompleted -and [datetime]::UtcNow -lt $deadline) {
                        $st = $c2.CreateCommand(); $st.CommandText = "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND state_desc = N'RUNNING'"
                        if ([int]$st.ExecuteScalar() -gt 0) { Start-Sleep -Milliseconds 300; $pz = $c2.CreateCommand(); $pz.CommandText = 'ALTER INDEX [PK_FindingStateMember] ON [sidata].[FindingStateMember] PAUSE'; try { [void]$pz.ExecuteNonQuery() } catch { }; break }
                        Start-Sleep -Milliseconds 50
                    }
                    try { $task.Wait(120000) | Out-Null } catch { }
                } finally { $c1.Dispose(); $c2.Dispose() }
                if ((Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND state_desc = N'PAUSED'") -gt 0) { return $true }
                [void](& $inv "ALTER INDEX [PK_FindingStateMember] ON [sidata].[FindingStateMember] REBUILD PARTITION = $part WITH (DATA_COMPRESSION = NONE)" @{} 'nonquery')
            }
            $false
        }
        $ddl = { param([string]$sql) try { [void](& $inv $sql @{} 'nonquery'); 'ran' } catch { 'refused: ' + ($_.Exception.InnerException.Message ?? $_.Exception.Message) } }
        $paths = [ordered]@{
            'the schema apply'                 = { [void](& $inv $script:Schema @{} 'nonquery') }
            'the partition step''s abort'      = { $null = Stop-SIHistoryMemberPausedRebuild -Invoke $inv }
            'the update''s database step'      = { $null = Invoke-SIUpdaterMemberRebuildAbort -Store ([pscustomobject]@{ Invoke = $inv }) -Log { param($m) } }
            'the compression''s own abort'     = { [void](& $inv (Get-SIHistoryMemberCompressSql -Index 'PK_FindingStateMember' -IndexId 1 -Partition $part -What Abort) @{} 'nonquery') }
        }
        $bad = New-Object System.Collections.Generic.List[string]
        $boundary = 3100000
        foreach ($round in 1..3) {
            foreach ($k in $paths.Keys) {
                (& $pause) | Should -BeTrue -Because "round $round, $k (the setup paused a rebuild part way)"
                & $paths[$k]
                $left = Count $inv "SELECT COUNT(*) FROM sys.index_resumable_operations WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember')"
                if ($left -ne 0) { $bad.Add("round $round, ${k}: a rebuild is still there") }
                if ((Count $inv "SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND name = N'SiCleanupProbe'") -ne 0) { $bad.Add("round $round, ${k}: the probe column was left") }
                # at once, no retry here: the abort path waited for the cleanup
                $boundary++
                foreach ($s in @('ALTER TABLE sidata.FindingStateMember ADD SiTestProbe INT NULL', 'ALTER TABLE sidata.FindingStateMember DROP COLUMN SiTestProbe',
                                 "ALTER PARTITION SCHEME PS_SICollection NEXT USED [PRIMARY]; ALTER PARTITION FUNCTION PF_SICollection() SPLIT RANGE ($boundary)")) {
                    $o = & $ddl $s
                    if ($o -ne 'ran') { $bad.Add("round $round, $k, then '$($s.Substring(0, 40))': $o") }
                }
            }
        }
        ($bad -join "`n") | Should -BeNullOrEmpty
        Count $inv "SELECT CHECKSUM_AGG(CHECKSUM(CollectionId, FindingId, StateId, KeyHash, Title, Severity, AssetKey, $wideCols)) FROM sidata.FindingStateMember" | Should -Be $sum0 -Because 'every row is as it was'
    }
    It 'A REBUILD THAT FAILS THREE WINDOWS IS LEFT: one WARNING per index partition, a state record, not tried again; every other one compressed' {
        $d = New-TestDb 'sihmc_fail_'
        $inv = $d.Invoke
        Initialize-Estate $d
        $now = [datetime]::UtcNow
        $null = Add-Collection $inv $now.AddDays(-2) 300 1 -Assets 30
        $r = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -FirstSize 97 -Days 30
        $r.Status | Should -Be 'ok'
        # every statement on ONE index fails (as a lock that never comes free, or a statement over its limit)
        $tried = New-Object System.Collections.Generic.List[string]
        $real = $d.Updater
        $breaking = { param($sql, $p, $mode, $t) if ([string]$sql -match 'ALTER INDEX \[IX_FindingStateMember_State\]') { $tried.Add([string]$sql); throw 'simulated: the rebuild gave way to a reader' }; & $real $sql $p $mode }.GetNewClosure()
        $parts = Count $inv "SELECT COUNT(*) FROM sys.partitions WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember') AND index_id = (SELECT index_id FROM sys.indexes WHERE name = N'IX_FindingStateMember_State' AND object_id = OBJECT_ID(N'sidata.FindingStateMember'))"
        $warn = New-Object System.Collections.Generic.List[string]
        foreach ($win in 1..4) {
            $tried.Clear()
            $x = Invoke-SIHistoryMemberCompression -Invoke $breaking -Supported $true
            foreach ($l in @($x.Lines)) { if ($l -match '^history: WARNING .*is left uncompressed') { $warn.Add($l) } }
            if ($win -lt 3) { $x.Left | Should -Be 0; ($x.Lines -join ' ') | Should -Match "try $win of 3" }
            if ($win -eq 3) { $x.Left | Should -Be $parts }
            if ($win -eq 4) { $tried.Count | Should -Be 0 -Because 'a left index partition is not tried again' }
        }
        $warn.Count | Should -Be $parts -Because 'one WARNING per index partition, once'
        Count $inv "SELECT COUNT(*) FROM sidata.PartitionMove WHERE TableName LIKE N'(compress) IX_FindingStateMember_State#%' AND State = N'left' AND Attempts = 3" | Should -Be $parts
        Count $inv "SELECT COUNT(*) FROM sys.partitions AS p JOIN sys.indexes AS x ON x.object_id = p.object_id AND x.index_id = p.index_id WHERE p.object_id = OBJECT_ID(N'sidata.FindingStateMember') AND x.name <> N'IX_FindingStateMember_State' AND p.data_compression_desc <> N'PAGE'" | Should -Be 0 -Because 'every other index partition is compressed'
    }
}

if ($env:SI_TEST_SCALE -eq '1') { Describe 'SCALE: the history write''s cost and the members'' reads, before / after compression' -Tag 'Scale' -Skip:(-not $script:LocalSql) {
    AfterAll { Remove-TestDbs }
    It 'measures the write seconds and the member reads; the write cost rise is said' {
        $rows = if ($env:SI_TEST_MEMBERCOMP_ROWS) { [int]$env:SI_TEST_MEMBERCOMP_ROWS } else { 20000 }
        $d = New-TestDb 'sihmc_sc_'; $inv = $d.Invoke
        Initialize-Estate $d
        $now = [datetime]::UtcNow; $shared = [int]($rows * 0.85)
        $ids = @(); foreach ($k in 1..3) { $ids += Add-Collection $inv $now.AddDays($k - 10) $rows $k -Shared $shared -Assets ([int]($rows / 10)) }
        $r = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -Days 30
        $r.Verified | Should -Be 3
        foreach ($x in @(Get-SIHistoryIndexDefinitions)) { try { [void](& $inv ([string]$x.Statement) @{} 'nonquery') } catch { } }
        $writeOne = {
            param([int]$K)
            $c = Add-Collection $inv $now.AddDays($K - 10) $rows $K -Shared $shared -Assets ([int]($rows / 10))
            $sw = [Diagnostics.Stopwatch]::StartNew(); $x = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -Days 30; $sw.Stop()
            if ($x.Status -ne 'ok') { throw "history write of collection $c : $($x.Status)" }
            [pscustomobject]@{ C = $c; Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1) }
        }
        $c = $ids[2]
        $served = "EXEC sys.sp_set_session_context @key = N'si.finding.served', @value = N'[$($ids -join ',')]'; EXEC sys.sp_set_session_context @key = N'si.finding.stored', @value = N'[]';"
        $stmts = [ordered]@{
            'findings list page (top 50)'            = "$served SELECT TOP (50) f.FindingId, f.AssetName, f.Title, f.Severity, f.RiskScore, f.Tier FROM sidata.vFinding AS f WHERE f.CollectionId = $c ORDER BY f.RiskScore DESC, f.FindingId;"
            'count by severity and tier'             = "$served SELECT f.Severity, f.Tier, COUNT_BIG(*) AS N FROM sidata.vFinding AS f WHERE f.CollectionId = $c GROUP BY f.Severity, f.Tier;"
            'CI page (one CI)'                       = "$served SELECT f.FindingId, f.Title, f.Severity, f.RiskScore FROM sidata.vFinding AS f WHERE f.CollectionId = $c AND f.AssetKey = N'a17';"
            'change set of a collection (members)'   = "SELECT m.StateId, COUNT_BIG(*) AS N FROM sidata.FindingStateMember AS m WHERE m.CollectionId = $c GROUP BY m.StateId;"
        }
        $measure = {
            $m = [ordered]@{}
            foreach ($k in $stmts.Keys) {
                $global:SIMemberCompMsgs.Clear(); $sw = [Diagnostics.Stopwatch]::StartNew()
                $null = & $d.Stats $stmts[$k] @{} 'reader'
                $sw.Stop()
                $mr = 0L; foreach ($msg in @($global:SIMemberCompMsgs.ToArray())) { foreach ($x in [regex]::Matches([string]$msg, "Table 'FindingStateMember'\. Scan count \d+, logical reads (\d+)")) { $mr += [long]$x.Groups[1].Value } }
                $m[$k] = [ordered]@{ MemberLogical = $mr; Ms = $sw.ElapsedMilliseconds }
            }
            $m
        }
        Step 'before compression: two history writes, the reads'
        $w = @(& $writeOne 4; & $writeOne 5)
        $before = & $measure; $pagesBefore = Get-MemberPages $inv
        Step 'the idle window compresses the members'
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $h = Invoke-SIPartitionHousekeeping -Invoke $d.Updater -Keep 50 -Migrate $false -Compress $true -Sleep { param($ms) } -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30))
        $sw.Stop()
        Get-Uncompressed $inv | Should -Be 0 -Because ($h.Lines -join ' / ')
        $pagesAfter = Get-MemberPages $inv
        Step 'after compression: two history writes, the reads'
        $w2 = @(& $writeOne 6; & $writeOne 7)
        $after = & $measure
        $wb = ($w | Measure-Object -Property Seconds -Average).Average; $wa = ($w2 | Measure-Object -Property Seconds -Average).Average
        $out = [ordered]@{ Rows = $rows; MemberPages = [ordered]@{ Before = $pagesBefore; After = $pagesAfter }; CompressionWindowSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
                           HistoryWriteSeconds = [ordered]@{ Before = @($w | ForEach-Object { $_.Seconds }); After = @($w2 | ForEach-Object { $_.Seconds }); RisePercent = [Math]::Round((($wa - $wb) / [Math]::Max(0.1, $wb)) * 100, 1) }
                           Reads = [ordered]@{ Before = $before; After = $after } }
        $json = $out | ConvertTo-Json -Depth 6
        Write-Host "MEMBERCOMP-MEASURE $json"
        $dir = Join-Path $script:Root 'tests\results'; [void](New-Item -ItemType Directory -Force -Path $dir)
        Set-Content -LiteralPath (Join-Path $dir 'member-compression-measure.json') -Value $json -Encoding utf8
        $pagesAfter | Should -BeLessThan $pagesBefore
        foreach ($cc in @($w + $w2 | ForEach-Object { $_.C })) { Assert-Same $inv $cc "collection $cc" }
    }
} }
