# TEST-NEEDS: database
#Requires -Version 7.0
<#
    THE CARRY CHECK OF THE REMEDIATION TASKS AT THE SIZE OF THE LARGEST INSTALLS (#1671, #1821) -- tag Scale, on demand only. Everything is made up.
    SI_TLP_LINKS (default 10,000,000: one in ten has two rows, so 11 million, more than the largest install has) links of 13,000 CIs, very uneven (the largest CI holds about 1 in 114), one link in ten with two rows; one CI in
    four has other inputs, one in fifty a lost input row, one a lost working row, one other content. Three things are measured on the same tables:
      1. this tree's check (time, processor time, reads, tempdb, its plan: no table read more than once);
      2. 3.1.122's statement, word for word, with its joins named (so its answer comes in minutes): the answer must be equal, CI by CI, both ways;
      3. 3.1.122's statement as it ran, for SI_TLP_OLD_MIN minutes (default 10): how far it came, or its time when it ended.
    The database: TR_SCALE_SQL_* (the temporary large test database) or SI_TEST_LOCALSQL. NO EMOJI IN THIS FILE.
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:HasDb = [bool]$env:TR_SCALE_SQL_SERVER -or [bool]$env:SI_TEST_LOCALSQL }
BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine/pro-data/_shared/SI-DataRemediationTask.ps1')
    . (Join-Path $PSScriptRoot '_SITaskLinksKit.ps1')
    $script:N = $(if ($env:SI_TLP_LINKS) { [long]$env:SI_TLP_LINKS } else { 10000000L }); $script:OldMin = $(if ($env:SI_TLP_OLD_MIN) { [int]$env:SI_TLP_OLD_MIN } else { 10 })
    $script:Say = { param($t) Write-Host ('[task-links {0:HH:mm:ss}Z] {1}' -f [datetime]::UtcNow, $t) }
    $script:Open = {
        if ($env:TR_SCALE_SQL_SERVER) {
            $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:TR_SCALE_SQL_SERVER);Database=$($env:TR_SCALE_SQL_DATABASE);Encrypt=True;Connection Timeout=60;Pooling=false"); $c.AccessToken = $env:TR_SCALE_SQL_ACCESS_TOKEN
        } else { $c = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Database=$($script:Db);Connection Timeout=60;Pooling=false") }
        $c.Open(); $c
    }
}
if ($env:SI_TEST_SCALE -eq '1') { Describe 'the carry check at scale' -Tag Scale -Skip:(-not $script:HasDb) {
    BeforeAll {
        $script:Db = 'si_tlp_scale'
        if (-not $env:TR_SCALE_SQL_SERVER) {
            $m = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Database=master"); $m.Open()
            try { Invoke-Tl $m "CREATE DATABASE [$($script:Db)]"; Invoke-Tl $m "ALTER DATABASE [$($script:Db)] SET RECOVERY SIMPLE" } finally { $m.Dispose() }
        }
        $script:Cn = & $script:Open
        # the four tables of this test only, made new (the large test database is a temporary one of its own)
        foreach ($t in 'RemediationTaskFinding', 'RemediationTaskLinkInput', 'RemediationTaskRowStage', 'RemediationTaskCiInput') { Invoke-Tl $script:Cn "IF OBJECT_ID('sidata.$t') IS NOT NULL DROP TABLE sidata.$t" }
        Invoke-Tl $script:Cn "IF OBJECT_ID('dbo.TlOwner') IS NOT NULL DROP TABLE dbo.TlOwner"
        foreach ($s in (Get-TlSchema)) { if ($s -eq 'CREATE SCHEMA sidata') { $s = "IF SCHEMA_ID('sidata') IS NULL EXEC (N'CREATE SCHEMA sidata')" }; Invoke-Tl $script:Cn $s }
        # pages compressed: the same rows, plans and answers on the runner's small disk; an index the load doesn't need is made after it
        $ix = @((Get-TlSchema) | Where-Object { $_ -match '^CREATE INDEX' })
        foreach ($i in $ix) { $m = [regex]::Match($i, '^CREATE INDEX (\w+) ON (sidata\.\w+)'); Invoke-Tl $script:Cn ('DROP INDEX {0} ON {1}' -f $m.Groups[1].Value, $m.Groups[2].Value) }
        foreach ($t in 'RemediationTaskFinding', 'RemediationTaskLinkInput', 'RemediationTaskRowStage') { Invoke-Tl $script:Cn "ALTER TABLE sidata.$t REBUILD WITH (DATA_COMPRESSION = PAGE)" }
        Invoke-Tl $script:Cn 'CREATE TABLE dbo.TlOwner (OwnerKey NVARCHAR(450) NOT NULL PRIMARY KEY, H BINARY(32) NULL, I INT NOT NULL)'
        Invoke-Tl $script:Cn "INSERT dbo.TlOwner (OwnerKey, H, I) SELECT N'ci-' + RIGHT(N'0000000' + CONVERT(nvarchar(10), x.i * 7919), 9), CASE WHEN x.i % 4 = 0 THEN 0x02 ELSE 0x01 END, x.i FROM (SELECT TOP (13000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b) AS x"
        Invoke-Tl $script:Cn 'INSERT sidata.RemediationTaskCiInput (CollectionId, OwnerKey, InputHash, Dirty, Sample, Stable) SELECT 1, OwnerKey, 0x01, 1, 0, CASE WHEN I % 3 = 0 THEN NULL ELSE 1 END FROM dbo.TlOwner'
        # as every installation's database is set: new statistics are made in the background, so a statement plans without this run's rows
        Invoke-Tl $script:Cn 'ALTER DATABASE CURRENT SET AUTO_UPDATE_STATISTICS_ASYNC ON'
        $link = @"
SELECT x.i AS Id, o.OwnerKey AS O, o.I AS Oi, N'cve-2026-' + CONVERT(nvarchar(12), x.i) AS K, HASHBYTES('SHA2_256', CONCAT(o.I, '|', x.i % 40)) AS T, HASHBYTES('SHA2_256', CONCAT(o.I, '|', x.i)) AS RH
FROM (SELECT @lo + v.n AS i FROM (SELECT TOP (@take) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS n FROM sys.all_objects a CROSS JOIN sys.all_objects b CROSS JOIN sys.all_objects c) AS v) AS x
JOIN dbo.TlOwner AS o ON o.I = CONVERT(int, FLOOR(13000 * POWER(CONVERT(float, x.i) / $($script:N), 2.0)))
"@
        $step = 500000L
        $load = {
            param([string]$What, [string]$Ins)
            $w = [Diagnostics.Stopwatch]::StartNew()
            for ($lo = 0L; $lo -lt $script:N; $lo += $step) {
                $take = [Math]::Min($step, $script:N - $lo)
                Invoke-Tl $script:Cn "SET NOCOUNT ON; DECLARE @lo BIGINT = $lo, @take BIGINT = $take; $($Ins.Replace('{L}', $link))"
                if (($lo / $step) % 8 -eq 0) { & $script:Say ('{0}: {1:N0} of {2:N0}, {3:N0} s' -f $What, ($lo + $take), $script:N, $w.Elapsed.TotalSeconds) }
            }
        }
        & $load 'links' "INSERT sidata.RemediationTaskFinding (CollectionId, TaskId, FindingKey, OwnerKey, FindingId, Cve, Title, Severity, RiskScore, Version, InThisCollection) SELECT 1, l.T, l.K, l.O, l.Id, NULL, NULL, N'High', 7.5, NULL, CASE WHEN l.Id % 29 = 0 THEN 0 ELSE 1 END FROM ({L}) AS l"
        & $load 'inputs' "INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey) SELECT 1, l.T, l.K, l.Id * 2 + v.x, l.O FROM ({L}) AS l JOIN (VALUES (0), (1)) AS v (x) ON v.x = 0 OR l.Id % 10 = 0 WHERE NOT (l.Oi % 50 = 7 AND l.Id % 997 = 5)"
        & $load 'rows of the run before' "INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, AssetKey, SigHash, RowHash) SELECT '$($script:TlBase)', l.Id * 2 + v.x, l.O, l.K, NULL, 0x01, l.RH FROM ({L}) AS l JOIN (VALUES (0), (1)) AS v (x) ON v.x = 0 OR l.Id % 10 = 0"
        foreach ($i in $ix) { Invoke-Tl $script:Cn ($i + ' WITH (DATA_COMPRESSION = PAGE)'); & $script:Say ('index made: ' + $i.Substring(13, 40)) }
        foreach ($t in 'RemediationTaskFinding', 'RemediationTaskLinkInput', 'RemediationTaskRowStage') { Invoke-Tl $script:Cn "UPDATE STATISTICS sidata.$t" }
        # the run's own rows come last, as in a run: the statistics do not know them
        & $load 'rows of this run' "INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, AssetKey, SigHash, RowHash) SELECT '$($script:TlNew)', l.Id * 2 + v.x, l.O, l.K, NULL, 0x01, CASE WHEN l.Oi % 50 = 19 AND l.Id % 997 = 5 THEN 0x09 ELSE l.RH END FROM ({L}) AS l JOIN (VALUES (0), (1)) AS v (x) ON v.x = 0 OR l.Id % 10 = 0 WHERE NOT (l.Oi % 50 = 13 AND l.Id % 997 = 5)"
    }
    AfterAll {
        if ($script:Cn) { $script:Cn.Dispose() }
        if (-not $env:TR_SCALE_SQL_SERVER) { try { $m = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Database=master"); $m.Open(); Invoke-Tl $m "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]"; $m.Dispose() } catch { } }
    }
    It 'answers as 3.1.122, CI by CI, reads each table once, and is measured' {
        $sizes = (Invoke-Tl $script:Cn "SELECT OBJECT_NAME(p.object_id), SUM(CASE WHEN p.index_id IN (0, 1) THEN p.row_count ELSE 0 END), SUM(p.reserved_page_count) / 128 FROM sys.dm_db_partition_stats AS p WHERE OBJECT_SCHEMA_NAME(p.object_id) = 'sidata' GROUP BY p.object_id" 'sets')[0].Rows
        foreach ($s in $sizes) { & $script:Say ('{0}: {1:N0} rows, {2:N0} MB' -f $s[0], [long]$s[1], [long]$s[2]) }
        $n = Invoke-TlBlock $script:Cn (Get-TlNewBlock) -Plan -Into 'TlAnsNew'
        $tmp = (Invoke-Tl $script:Cn 'SELECT CONVERT(bigint, user_objects_alloc_page_count) / 128, CONVERT(bigint, internal_objects_alloc_page_count) / 128 FROM sys.dm_db_session_space_usage WHERE session_id = @@SPID' 'sets')[0].Rows[0]
        & $script:Say ('NOW: {0:N0} s, processor {1:N0} s, {2:N0} reads, tempdb {3:N0} MB own + {4:N0} MB work' -f $n.Seconds, ($n.CpuMs / 1000), $n.Reads, [long]$tmp[0], [long]$tmp[1])
        $o = Invoke-TlBlock $script:Cn (Get-TlOldBlockHinted) -Into 'TlAnsOld'
        & $script:Say ('3.1.122 with its joins named: {0:N0} s, processor {1:N0} s, {2:N0} reads' -f $o.Seconds, ($o.CpuMs / 1000), $o.Reads)
        $c = (Invoke-Tl $script:Cn 'SELECT (SELECT COUNT(*) FROM dbo.TlAnsNew), (SELECT COUNT(*) FROM dbo.TlAnsNew WHERE Ok = 1), (SELECT COUNT(*) FROM (SELECT * FROM dbo.TlAnsNew EXCEPT SELECT * FROM dbo.TlAnsOld) AS x), (SELECT COUNT(*) FROM (SELECT * FROM dbo.TlAnsOld EXCEPT SELECT * FROM dbo.TlAnsNew) AS x)' 'sets')[0].Rows[0]
        & $script:Say ('{0:N0} CIs, {1:N0} keep their tasks; only now {2}, only before {3}' -f $c[0], $c[1], $c[2], $c[3])
        [int]$c[0] | Should -Be 13000; [int]$c[1] | Should -BeGreaterThan 8000; [int]$c[1] | Should -BeLessThan 9750 -Because 'control: the CIs with a lost link are not kept'
        [int]$c[2] | Should -Be 0; [int]$c[3] | Should -Be 0
        @(Get-TlRepeatedReads $n.Plans) | Should -BeNullOrEmpty
        if ($script:OldMin -gt 0) {
            $w = [Diagnostics.Stopwatch]::StartNew(); $r0 = [long](Invoke-Tl $script:Cn 'SELECT logical_reads FROM sys.dm_exec_sessions WHERE session_id = @@SPID' 'scalar')
            try { $x = Invoke-TlBlock $script:Cn (Get-TlOldBlock) -Timeout ($script:OldMin * 60) -Into 'TlAnsOld2'; & $script:Say ('3.1.122 AS IT RAN: ended after {0:N0} s, processor {1:N0} s, {2:N0} reads' -f $x.Seconds, ($x.CpuMs / 1000), $x.Reads) }
            catch {
                if ([string]$_ -notmatch '(?i)timeout') { throw }
                if ($script:Cn.State -ne 'Open') { $r1 = -1 } else { $r1 = [long](Invoke-Tl $script:Cn 'SELECT logical_reads FROM sys.dm_exec_sessions WHERE session_id = @@SPID' 'scalar') - $r0 }
                & $script:Say ('3.1.122 AS IT RAN: not ended after {0:N0} s, {1:N0} reads so far' -f $w.Elapsed.TotalSeconds, $r1)
            }
        }
    }
} }
