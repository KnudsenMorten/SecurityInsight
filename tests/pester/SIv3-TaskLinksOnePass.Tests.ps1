#Requires -Version 7.0
<#
    WHICH CIs KEEP THEIR TASKS, WORKED OUT IN SETS (#1671, #1821) -- engine\pro-data\_shared\SI-DataRemediationTask.ps1, Get-SIRemediationTaskInputSql.
    As one statement it read the whole working set again for every link: over a day on two large installs. What these tests keep true:
      * the answer is 3.1.122's, CI by CI, both ways: every edge by name, and made-up estates with random defects (three seeds), in a database with
        the server's sort order and in a Danish one;
      * the plan reads each table once -- never once per link or per CI;
      * nothing is left behind: it runs twice on one connection.
    3.1.122's text is tests\fixtures\task-links\carry-check.3.1.122.sql.txt. The large one is SIv3-TaskLinksOnePassScale (tag Scale). NO EMOJI IN THIS FILE.
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:HasSql = [bool]$env:SI_TEST_LOCALSQL; $script:Sorts = @(@{ Sort = '' }, @{ Sort = 'Danish_Norwegian_CI_AS' }) }
BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine/pro-data/_shared/SI-DataRemediationTask.ps1')
    . (Join-Path $PSScriptRoot '_SITaskLinksKit.ps1')
    function script:New-TlDb([string]$Sort) {
        $db = 'si_tlp_' + [guid]::NewGuid().ToString('N').Substring(0, 8); $auth = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $m = [System.Data.SqlClient.SqlConnection]::new($auth + ';Database=master'); $m.Open()
        try { Invoke-Tl $m ("CREATE DATABASE [$db]" + $(if ($Sort) { " COLLATE $Sort" })); Invoke-Tl $m "ALTER DATABASE [$db] SET RECOVERY SIMPLE" } finally { $m.Dispose() }
        $cn = [System.Data.SqlClient.SqlConnection]::new($auth + ";Database=$db"); $cn.Open()
        foreach ($s in (Get-TlSchema)) { Invoke-Tl $cn $s }
        Invoke-Tl $cn 'CREATE TABLE dbo.TlOwner (OwnerKey NVARCHAR(450) NOT NULL PRIMARY KEY, H BINARY(32) NULL)'
        [pscustomobject]@{ Name = $db; Cn = $cn; Auth = $auth }
    }
    function script:Remove-TlDb($D) {
        if (-not $D) { return }; try { $D.Cn.Dispose() } catch { }
        try { $m = [System.Data.SqlClient.SqlConnection]::new($D.Auth + ';Database=master'); $m.Open(); try { Invoke-Tl $m "ALTER DATABASE [$($D.Name)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($D.Name)]" } finally { $m.Dispose() } } catch { }
    }
    function script:Clear-Tl($Cn) { Invoke-Tl $Cn 'TRUNCATE TABLE sidata.RemediationTaskFinding; TRUNCATE TABLE sidata.RemediationTaskLinkInput; TRUNCATE TABLE sidata.RemediationTaskRowStage; TRUNCATE TABLE sidata.RemediationTaskCiInput; TRUNCATE TABLE dbo.TlOwner;' }
    # EVERY EDGE BY NAME: a CI per case, its rows, and the answer that is right
    $script:Edge = @'
SET NOCOUNT ON;
DECLARE @o UNIQUEIDENTIFIER = '33333333-3333-3333-3333-333333333333', @n UNIQUEIDENTIFIER = '22222222-2222-2222-2222-222222222222', @p UNIQUEIDENTIFIER = '11111111-1111-1111-1111-111111111111';
INSERT dbo.TlOwner (OwnerKey, H) VALUES (N'all-fine', 0x01), (N'no-links', 0x01), (N'no-input-row', 0x01), (N'base-row-gone', 0x01), (N'content-moved', 0x01), (N'one-of-two-inputs', 0x01),
 (N'on-another-ci', 0x01), (N'link-not-of-this-run', 0x01), (N'inputs-moved', 0x02), (N'inputs-unknown', NULL), (N'not-stable', 0x01), (N'stable-unknown', 0x01), (N'not-in-base', 0x01),
 (N'same-row-twice', 0x01), (N'Letter-Case', 0x01), (N'key-moved', 0x01), (N'one-bad-link-of-three', 0x01), (N'asset:mde-1', 0x01), (N'base-row-of-another-build', 0x01), (N'input-of-another-collection', 0x01), (N'aarhus-' + NCHAR(229), 0x01);
INSERT sidata.RemediationTaskCiInput (CollectionId, OwnerKey, InputHash, Dirty, Sample, Stable)
SELECT 1, OwnerKey, 0x01, 1, 0, CASE OwnerKey WHEN N'not-stable' THEN 0 WHEN N'stable-unknown' THEN NULL ELSE 1 END FROM dbo.TlOwner WHERE OwnerKey <> N'not-in-base';
INSERT sidata.RemediationTaskCiInput (CollectionId, OwnerKey, InputHash, Dirty, Sample, Stable) VALUES (7, N'not-in-base', 0x01, 1, 0, 1);
CREATE TABLE #l (Id INT NOT NULL, O NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, T BINARY(32) NOT NULL);
INSERT #l SELECT ROW_NUMBER() OVER (ORDER BY o.OwnerKey, v.k), o.OwnerKey, N'cve-2026-' + CONVERT(nvarchar(10), v.k), HASHBYTES('SHA2_256', CONCAT(o.OwnerKey, v.k % 2))
FROM dbo.TlOwner AS o CROSS JOIN (VALUES (1), (2), (3)) AS v (k) WHERE o.OwnerKey <> N'no-links';
INSERT sidata.RemediationTaskFinding (CollectionId, TaskId, FindingKey, OwnerKey, InThisCollection) SELECT 1, T, K, O, CASE WHEN O = N'link-not-of-this-run' THEN 0 ELSE 1 END FROM #l;
INSERT sidata.RemediationTaskFinding (CollectionId, TaskId, FindingKey, OwnerKey, InThisCollection) SELECT 9, T, K, O, 1 FROM #l;
INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey) SELECT CASE WHEN O = N'input-of-another-collection' THEN 9 ELSE 1 END, T, K, Id, O FROM #l
WHERE O NOT IN (N'no-input-row', N'link-not-of-this-run') AND NOT (O = N'one-bad-link-of-three' AND K = N'cve-2026-2');
INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey) SELECT 1, T, K, Id + 1000, O FROM #l WHERE O IN (N'one-of-two-inputs', N'same-row-twice');
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, SigHash, RowHash) SELECT CASE WHEN O = N'base-row-of-another-build' THEN @o ELSE @p END, Id, O, K, 0x01, HASHBYTES('SHA2_256', CONCAT(O, N'|', K)) FROM #l WHERE O <> N'base-row-gone';
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, SigHash, RowHash) SELECT @p, Id + 1000, O, K, 0x01, HASHBYTES('SHA2_256', CONCAT(O, N'|', K, CASE WHEN O = N'one-of-two-inputs' THEN N'|gone' END)) FROM #l WHERE O IN (N'one-of-two-inputs', N'same-row-twice');
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, SigHash, RowHash)
SELECT @n, Id + 5000, CASE O WHEN N'on-another-ci' THEN N'all-fine' WHEN N'Letter-Case' THEN N'LETTER-case' ELSE O END,
       CASE O WHEN N'Letter-Case' THEN UPPER(K) WHEN N'key-moved' THEN K + N'-x' ELSE K END, 0x01, HASHBYTES('SHA2_256', CONCAT(O, N'|', K, CASE WHEN O = N'content-moved' AND K = N'cve-2026-3' THEN N'|new' END)) FROM #l;
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, SigHash, RowHash) SELECT @n, Id + 6000, O, K, 0x01, HASHBYTES('SHA2_256', CONCAT(O, N'|', K)) FROM #l WHERE O = N'same-row-twice';
DROP TABLE #l;
'@
    $script:EdgeKept = 'all-fine', 'no-links', 'one-of-two-inputs', 'link-not-of-this-run', 'stable-unknown', 'same-row-twice', 'Letter-Case', 'asset:mde-1', ('aarhus-' + [char]229)
    # a made-up estate: 240 CIs with 1 to about 600 links each (a few with many), about one CI in five with one defect somewhere
    $script:Random = @'
SET NOCOUNT ON;
DECLARE @seed INT = {SEED}, @n UNIQUEIDENTIFIER = '22222222-2222-2222-2222-222222222222', @p UNIQUEIDENTIFIER = '11111111-1111-1111-1111-111111111111';
CREATE TABLE #o (I INT NOT NULL PRIMARY KEY, O NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, N INT NOT NULL, D INT NOT NULL);
INSERT #o SELECT x.i, CASE WHEN x.i % 11 = 0 THEN N'asset:mde-' ELSE N'CI-' END + CONVERT(nvarchar(10), x.i), 1 + 600 / (1 + ABS(CHECKSUM(HASHBYTES('SHA2_256', CONCAT(@seed, N'n', x.i)))) % 60), ABS(CHECKSUM(HASHBYTES('SHA2_256', CONCAT(@seed, N'd', x.i)))) % 40
FROM (SELECT TOP (240) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects) AS x;
INSERT dbo.TlOwner (OwnerKey, H) SELECT O, CASE D WHEN 0 THEN 0x02 WHEN 1 THEN NULL ELSE 0x01 END FROM #o;
INSERT sidata.RemediationTaskCiInput (CollectionId, OwnerKey, InputHash, Dirty, Sample, Stable) SELECT 1, O, 0x01, 1, 0, CASE D WHEN 2 THEN 0 WHEN 3 THEN NULL ELSE 1 END FROM #o WHERE D <> 4;
CREATE TABLE #l (Id BIGINT NOT NULL PRIMARY KEY, O NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, K NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, T BINARY(32) NOT NULL, D INT NOT NULL, Last BIT NOT NULL);
INSERT #l SELECT o.I * CONVERT(bigint, 10000) + v.k, o.O, N'cve-2026-' + CONVERT(nvarchar(10), v.k), HASHBYTES('SHA2_256', CONCAT(o.O, v.k % 9)), o.D, CASE WHEN v.k = o.N THEN 1 ELSE 0 END
FROM #o AS o JOIN (SELECT TOP (601) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS k FROM sys.all_objects) AS v ON v.k <= o.N;
INSERT sidata.RemediationTaskFinding (CollectionId, TaskId, FindingKey, OwnerKey, InThisCollection) SELECT 1, T, K, O, CASE WHEN D = 5 THEN 0 ELSE 1 END FROM #l;
INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey) SELECT 1, T, K, Id, O FROM #l WHERE D <> 5 AND NOT (D = 6 AND Last = 1);
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, SigHash, RowHash) SELECT @p, Id, O, K, 0x01, HASHBYTES('SHA2_256', CONCAT(O, N'|', K)) FROM #l WHERE NOT (D = 7 AND Last = 1);
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, SigHash, RowHash)
SELECT @n, Id + 7, CASE WHEN D = 8 AND Last = 1 THEN N'CI-1' ELSE O END, CASE WHEN D = 9 AND Last = 1 THEN K + N'x' ELSE K END, 0x01, HASHBYTES('SHA2_256', CONCAT(O, N'|', K, CASE WHEN D = 10 AND Last = 1 THEN N'|new' END)) FROM #l WHERE NOT (D = 11 AND Last = 1);
SELECT COUNT_BIG(*) FROM #l;
DROP TABLE #l; DROP TABLE #o;
'@
}

Describe 'the text of the carry check' -Tag 'database' {
    It 'works in sets: the CIs, the working rows found again, the CIs with a lost link, then the mark; no nested loop may be chosen' {
        $n = Get-TlNewBlock
        $n | Should -Match 'INSERT #ca \(OwnerKey\)'; $n | Should -Match 'INSERT #rn '; $n | Should -Match 'INSERT #rk '; $n | Should -Match 'INSERT #lo \(OwnerKey\)'
        ([regex]::Matches($n, 'OPTION \(HASH JOIN, MERGE JOIN, RECOMPILE\)')).Count | Should -Be 4
        foreach ($m in [regex]::Matches($n, '(?m)^\s*CREATE TABLE #\w+ \(.*$')) { ([regex]::Matches($m.Value, 'NVARCHAR\(\d+\)(?! COLLATE DATABASE_DEFAULT)')).Count | Should -Be 0 -Because $m.Value }
        foreach ($t in '#ca', '#lo', '#rn', '#rk') { $n | Should -Match ([regex]::Escape("IF OBJECT_ID('tempdb..$t') IS NOT NULL DROP TABLE $t;")) }
    }
    It 'control: the text of 3.1.122 is the one statement' { (Get-TlOldBlock) | Should -Match '^IF @why IS NULL\n    UPDATE ow SET Ok = 1'; (Get-TlOldBlock) | Should -Not -Match '#rk' }
}

Describe 'REAL SQL: the same answer as 3.1.122 (database sort order: <Sort>)' -Skip:(-not $script:HasSql) -ForEach $script:Sorts {
    BeforeAll { $script:T = New-TlDb $Sort; $script:Old = Get-TlOldBlock; $script:New = Get-TlNewBlock }
    AfterAll { Remove-TlDb $script:T }
    It 'every edge, by name' {
        Clear-Tl $script:T.Cn; Invoke-Tl $script:T.Cn $script:Edge
        $o = Invoke-TlBlock $script:T.Cn $script:Old; $n = Invoke-TlBlock $script:T.Cn $script:New; $again = Invoke-TlBlock $script:T.Cn $script:New
        $kept = [string[]]@($n.Answer | Where-Object { $_ -match '\|1$' } | ForEach-Object { $_ -replace '\|1$', '' }); [Array]::Sort($kept, [StringComparer]::Ordinal)
        $want = [string[]]$script:EdgeKept; [Array]::Sort($want, [StringComparer]::Ordinal)
        ($kept -join "`n") | Should -BeExactly ($want -join "`n")
        $n.Answer.Count | Should -Be 21; ($n.Answer -join "`n") | Should -BeExactly ($o.Answer -join "`n"); ($again.Answer -join "`n") | Should -BeExactly ($o.Answer -join "`n")
    }
    It 'made-up estates with random defects: CI by CI the same, and each table read once (seed <_>)' -ForEach 1, 2, 3 {
        Clear-Tl $script:T.Cn; $links = [long](Invoke-Tl $script:T.Cn $script:Random.Replace('{SEED}', [string]$_) 'scalar')
        $o = Invoke-TlBlock $script:T.Cn $script:Old; $n = Invoke-TlBlock $script:T.Cn $script:New -Plan
        $yes = @($o.Answer | Where-Object { $_ -match '\|1$' }).Count
        $yes | Should -BeGreaterThan 100 -Because 'control: most CIs are kept'; (240 - $yes) | Should -BeGreaterThan 20 -Because 'control: the defects are there'
        ($n.Answer -join "`n") | Should -BeExactly ($o.Answer -join "`n")
        $n.Plans.Count | Should -BeGreaterThan 3 -Because 'control: the plans were read'
        @(Get-TlRepeatedReads $n.Plans) | Should -BeNullOrEmpty -Because 'no table is read once per link or per CI'
        Write-Host ('[task-links] {0} links, {1} of 240 CIs kept; before {2:N1} s / {3:N0} reads, now {4:N1} s / {5:N0} reads' -f $links, $yes, $o.Seconds, $o.Reads, $n.Seconds, $n.Reads)
    }
    It 'stopped by an error halfway (as when the working space is full): the error is said, nothing kept changed, and the same answer when it runs again' {
        Clear-Tl $script:T.Cn; $null = Invoke-Tl $script:T.Cn $script:Random.Replace('{SEED}', '4') 'scalar'
        $o = Invoke-TlBlock $script:T.Cn $script:Old
        $sum = "SELECT CONCAT((SELECT COUNT_BIG(*) FROM sidata.RemediationTaskFinding), N'|', (SELECT COUNT_BIG(*) FROM sidata.RemediationTaskLinkInput), N'|', (SELECT CHECKSUM_AGG(BINARY_CHECKSUM(*)) FROM sidata.RemediationTaskRowStage), N'|', (SELECT CHECKSUM_AGG(BINARY_CHECKSUM(*)) FROM sidata.RemediationTaskCiInput))"
        $before = [string](Invoke-Tl $script:T.Cn $sum 'scalar')
        # the error is made at the last step before the index: a really full tempdb would hit every other suite on the same server
        $cut = '    CREATE CLUSTERED INDEX CX_rk ON #rk (FindingId);'
        $script:New.Contains($cut) | Should -BeTrue
        $bad = $script:New.Replace($cut, "    THROW 51000, N'made up: no space', 1;"); $err = ''
        try { $null = Invoke-TlBlock $script:T.Cn $bad } catch { $err = [string]$_ }
        $err | Should -Match 'made up: no space'
        [string](Invoke-Tl $script:T.Cn $sum 'scalar') | Should -BeExactly $before
        [int](Invoke-Tl $script:T.Cn 'SELECT @@TRANCOUNT' 'scalar') | Should -Be 0
        ((Invoke-TlBlock $script:T.Cn $script:New).Answer -join "`n") | Should -BeExactly ($o.Answer -join "`n")
    }
    It 'no base, or nothing to keep: no CI is marked, no error' {
        Clear-Tl $script:T.Cn; Invoke-Tl $script:T.Cn "INSERT dbo.TlOwner (OwnerKey, H) VALUES (N'a', 0x01), (N'b', NULL)"
        (Invoke-TlBlock $script:T.Cn $script:New).Answer -join ',' | Should -Be 'a|0,b|0'
    }
}
