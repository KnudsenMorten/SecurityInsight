# TEST-NEEDS: database
#Requires -Version 7.0
<#
    THE REMEDIATION TASKS' INPUTS AND CLEAN-UP, FASTER AND THE SAME (speed lane D2) -- engine\pro-data\_shared\SI-DataRemediationTask.ps1.

    What these tests keep true (prio 1: only the time changes, never a row):
      * the inputs (Get-SIRemediationTaskInputSql) read each finding key's folded evidence ONCE (#feh) instead of once per finding
        row -- and on REAL SQL every working row (FindingId, owner, key, asset, signature, ROW HASH) and every CI's input hash is
        BYTE FOR BYTE the one the statement of before (the base commit's code, read from git) writes: evidence on keys of another
        letter case, several evidence rows on one key, NULL fields, keys without evidence, 'asset:' owners, lifecycle rows,
        lists cut short, a complete and an incomplete report; run twice on the same connection (its working table never collides);
      * the clean-up (Get-SIRemediationTaskChangeRetentionSql) finds the stale builds' and collections' rows by key: run in small
        batches until nothing is left, it leaves EXACTLY the rows the statement of before leaves (this build's, the kept builds',
        the kept collections'), and every stale row is gone.
    The base: SI_SPEED_D2_BASE (default 1426dac7b = si-v3-rel/3.1.60). Runs on the Azure test runner (TEST_SQL_*: _SITestSql.ps1).
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataRemediationTask.ps1')
    $script:DM = Join-Path $script:Root 'data-model'
    $script:Map = (Get-SIDataModelTemplate -Name 'finding-fields' -Root $script:DM).Document
    $script:Plan = Get-SIFindingFieldPlan -Map $script:Map
    $script:Fields = [string[]]@((Get-SIRemediationTaskRuleFields -Plan $script:Plan).Known)
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
    $script:BaseRef = $(if ($env:SI_SPEED_D2_BASE) { $env:SI_SPEED_D2_BASE } else { '1426dac7b' })
    # THE ORACLE: the base commit's file, read from git; its statements are written out by a process of its own (this tree's file
    # loaded first for what it needs, then the base's on top -- the two never share this session). Returns @{ Input; Retention }.
    function script:Get-BaseStatements([string[]]$Fields) {
        $repo = ((& git -C $script:Root rev-parse --show-toplevel 2>$null) | Select-Object -First 1)
        if (-not $repo) { throw 'not a git checkout -- the base code cannot be read' }
        $dir = Join-Path $TestDrive 'base'; $null = New-Item -ItemType Directory -Force -Path $dir
        $p = Join-Path $dir 'SI-DataRemediationTask.ps1'
        $txt = (& git -C $repo show ($script:BaseRef + ':SOLUTIONS/SecurityInsight/engine/pro-data/_shared/SI-DataRemediationTask.ps1')) -join "`n"
        if (-not $txt -or $txt.Length -lt 10000) { throw "the base file of $($script:BaseRef) could not be read from git" }
        [IO.File]::WriteAllText($p, $txt)
        $inF = Join-Path $dir 'input.sql'; $retF = Join-Path $dir 'retention.sql'; $fF = Join-Path $dir 'fields.txt'
        [IO.File]::WriteAllText($fF, ($Fields -join "`n"))
        $now = Join-Path $script:Root 'engine\pro-data\_shared\SI-DataRemediationTask.ps1'
        $code = ". '$now'; . '$p'; `$f = [string[]]@([IO.File]::ReadAllLines('$fF')); [IO.File]::WriteAllText('$inF', (Get-SIRemediationTaskInputSql -Fields `$f)); [IO.File]::WriteAllText('$retF', (Get-SIRemediationTaskChangeRetentionSql))"
        $out = & (Get-Process -Id $PID).Path -NoProfile -Command $code 2>&1
        if (-not (Test-Path -LiteralPath $inF) -or -not (Test-Path -LiteralPath $retF)) { throw ('the base statements were not written: ' + (@($out) -join ' | ')) }
        @{ Input = [IO.File]::ReadAllText($inF); Retention = [IO.File]::ReadAllText($retF) }
    }
    function script:New-TestDb {
        $db = 'si_rtin_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $m = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30")
        $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$db]"; $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
        $cn = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
        $cn.Open()
        $t = [pscustomobject]@{ Db = $db; Cn = $cn }
        Invoke-TSql $cn "ALTER DATABASE [$db] SET RECOVERY SIMPLE"
        foreach ($f in 'si-pro-settings.sql', 'si-vulnerability-target.sql', 'si-data-schema.sql') { Invoke-TSql $cn ([IO.File]::ReadAllText((Join-Path $script:Root ('sql\' + $f)))) }
        $t
    }
    function script:Remove-TestDb($T) {
        if ($null -eq $T) { return }
        try { $T.Cn.Dispose() } catch { }
        try {
            $m = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30")
            $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "ALTER DATABASE [$($T.Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($T.Db)]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
        } catch { }
    }
    function script:Invoke-TSql($Cn, [string]$Text, [hashtable]$P = @{}, [string]$Mode = 'nonquery') {
        $c = $Cn.CreateCommand(); $c.CommandText = $Text; $c.CommandTimeout = 0
        foreach ($k in $P.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) }
        if ($Mode -eq 'scalar') { return $c.ExecuteScalar() }
        if ($Mode -eq 'reader') {
            $rd = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            try { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $rows.Add($h) } } finally { $rd.Dispose() }
            return , $rows.ToArray()
        }
        [void]$c.ExecuteNonQuery()
    }
    function script:Get-Lines($Cn, [string]$Text, [hashtable]$P = @{}) {
        # (the reader answers its rows as ONE array: unrolled first, then one line per row)
        $a = [string[]]@(Invoke-TSql $Cn $Text $P 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['J'] }); [Array]::Sort($a, [StringComparer]::Ordinal); , $a
    }
    # ONE collection: 24 CIs x 16 findings (CVE and configuration findings, two reports -- R_cfg incomplete), two 'asset:' owners,
    # lists cut short (a product list of 800+ bytes), the folded evidence: one to three rows on a key, on keys written in ANOTHER
    # LETTER CASE than the finding's key, NULL titles / reports / configuration ids, and evidence on keys no finding has
    $script:Seed = @'
DECLARE @t DATETIME2(3) = '2026-11-01T03:00:00';
INSERT sidata.Collection (CollectionTime, Kind, Status, ContextAt, RaPartialReason, RaPartialScope) VALUES (@t, 'Detailed', 'Complete', SYSUTCDATETIME(), N'one report was not complete', N'reports');
DECLARE @c INT = CONVERT(int, SCOPE_IDENTITY());
INSERT sidata.RaReportStatus (CollectionTime, Grain, ReportName, State) VALUES (@t, 'Detailed', N'R_cve', 'Complete'), (@t, 'Detailed', N'R_cfg', 'NotComplete');
WITH n AS (SELECT TOP (384) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, DepartmentId,
                       Component, FixRecommendedUpdate, FixRecommendedUpdateId, AffectedProduct, AffectedVendor, AffectedVersion, Category, RaFindingKey, FixRemediation, ExemptionId)
SELECT @c, x.Ci, x.Ci + N'.contoso.test', CASE WHEN x.K IN (6, 7) THEN N'R_cfg' ELSE N'R_cve' END, N'Endpoint', x.Fk, CASE WHEN x.K IN (6, 7) THEN NULL ELSE x.Fk END,
       CASE WHEN n.i % 13 = 0 THEN NULL ELSE N'title ' + x.Fk END, CASE x.K % 4 WHEN 0 THEN N'Very High' WHEN 1 THEN N'High' WHEN 2 THEN N'Medium' ELSE N'Low' END,
       x.C % 4, 10 + x.K + 0.125, 10 + x.K + 0.25, 1 + x.C % 5,
       CASE WHEN x.K IN (0, 1, 6, 7) THEN N'OS' ELSE N'Application' END,
       CASE WHEN x.K IN (0, 1) THEN N'2026-11 Cumulative Update (KB50' + CONVERT(nvarchar(10), 10000 + x.C % 4) + N')' END,
       CASE WHEN x.K IN (0, 1) THEN N'KB50' + CONVERT(nvarchar(10), 10000 + x.C % 4) END,
       CASE x.K WHEN 2 THEN CASE WHEN x.C % 5 = 0 THEN LEFT(REPLICATE(N'openssl;', 60), 400) ELSE N'openssl' END WHEN 3 THEN N'microsoft .net' WHEN 4 THEN N'log4j' END,
       CASE x.K WHEN 2 THEN N'openssl' WHEN 3 THEN N'microsoft' WHEN 4 THEN N'apache' END,
       CASE x.K WHEN 2 THEN N'3.0.' + CONVERT(nvarchar(4), x.C % 7) + N'.0' WHEN 4 THEN N'2.14.1' END,
       N'Category ' + CONVERT(nvarchar(4), x.K), x.Ci + N'|' + LOWER(x.Fk), CASE WHEN x.K IN (6, 7) THEN N'Set the policy ' + x.Fk END,
       CASE WHEN x.C = 5 AND x.K = 1 THEN 1 END
FROM n CROSS APPLY (SELECT n.i / 16 AS C, n.i % 8 AS K) AS b
CROSS APPLY (SELECT b.C, b.K, N'ci-' + CONVERT(nvarchar(10), b.C) AS Ci,
                    CASE WHEN b.K IN (6, 7) THEN N'scid-' + CONVERT(nvarchar(10), (n.i % 16) % 5) ELSE N'CVE-2026-' + CONVERT(nvarchar(10), 10000 + (n.i % 16) * 7 + b.K) END AS Fk) AS x
ORDER BY n.i;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, Component, AffectedProduct, AffectedVendor, AffectedVersion, RaFindingKey)
VALUES (@c, N'mde-x1', N'mde-x1', N'R_cve', N'Endpoint', N'CVE-2026-5555', N'CVE-2026-5555', N'title x1', N'High', 2, 30, N'Application', N'openssl', N'openssl', N'3.0.1.0', N'asset:mde-x1|cve-2026-5555'),
       (@c, N'mde-x2', N'mde-x2', N'R_cve', N'Endpoint', N'CVE-2026-5556', N'CVE-2026-5556', N'title x2', N'High', 2, 30, N'Application', N'openssl', N'openssl', N'3.0.1.0', N'asset:mde-x2|cve-2026-5556');
-- the folded evidence: rows on every 9th finding's key (1-3 each), every other one on the key in UPPER case
INSERT sidata.FindingEvidence (CollectionId, FindingId, OwnKey, CanonicalKey, RuleId, ReportName, ConfigurationId, Title, Severity, MovedAt, RowJson)
SELECT @c, f.FindingId + 100000 * r.k, f.RaFindingKey + N'|ev' + CONVERT(nvarchar(4), r.k), CASE WHEN f.FindingId % 2 = 0 THEN UPPER(f.RaFindingKey) ELSE f.RaFindingKey END,
       N'rule-1', CASE WHEN r.k = 2 THEN NULL ELSE f.ReportName END, CASE WHEN r.k = 3 THEN NULL ELSE f.ConfigurationId END, CASE WHEN r.k = 1 THEN N'folded ' + ISNULL(f.Title, N'') END,
       N'high', SYSUTCDATETIME(), N'{}'
FROM sidata.Finding AS f CROSS JOIN (VALUES (1), (2), (3)) AS r (k)
WHERE f.CollectionId = @c AND f.FindingId % 9 = 0 AND r.k <= 1 + f.FindingId % 3;
INSERT sidata.FindingEvidence (CollectionId, FindingId, OwnKey, CanonicalKey, RuleId, ReportName, ConfigurationId, Title, Severity, MovedAt, RowJson)
VALUES (@c, 999999, N'ci-1|nokey', N'ci-1|no-such-finding', N'rule-1', N'R_cve', NULL, NULL, N'low', SYSUTCDATETIME(), N'{}');
-- the lifecycle
MERGE sidata.CiFindingState AS s
USING (SELECT DISTINCT LEFT(f.RaFindingKey, CHARINDEX(N'|', f.RaFindingKey) - 1) AS OwnerKey, LEFT(SUBSTRING(f.RaFindingKey, CHARINDEX(N'|', f.RaFindingKey) + 1, 900), 256) AS FindingKey
       FROM sidata.Finding AS f WHERE f.CollectionId = @c) AS x
ON s.OwnerKey = x.OwnerKey AND s.FindingKey = x.FindingKey
WHEN NOT MATCHED BY TARGET THEN INSERT (OwnerKey, FindingKey, CiId, State, FirstDetected, LastSeen, LastSnapshot, DueAt)
     VALUES (x.OwnerKey, x.FindingKey, CASE WHEN x.OwnerKey LIKE N'asset:%' THEN NULL ELSE LEFT(x.OwnerKey, 64) END, N'open', @t, @t, @t, DATEADD(day, 30, @t));
INSERT sidata.KeyFigure (CollectionId, Block, Figure, Value) VALUES (@c, N'meta', N'lifecycle_rows', 1);
INSERT sidata.FindingLifecycleRisk (CollectionId, FindingId) SELECT @c, FindingId FROM sidata.Finding WHERE CollectionId = @c AND AssetKey = N'ci-10';
WITH n AS (SELECT TOP (24) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects)
INSERT sidata.Ci (CiId, Class, Name, Tier, Lifecycle, CollectionTime, Owner, Department, AssetType, OsName, OsVersion, IpAddress, Environment)
SELECT N'ci-' + CONVERT(nvarchar(10), i), 'device', N'ci-' + CONVERT(nvarchar(10), i), i % 4, 'active', '2026-11-01', N'owner', N'IT', N'Server', N'Windows Server 2022', N'10.0.20348', N'10.0.0.' + CONVERT(nvarchar(4), i), N'Production' FROM n;
INSERT sidata.Asset (AssetKey, AssetName, KeySource, FirstSeen, LastSeen, DepartmentId) SELECT CiId, CiId, 'asset', '2026-11-01', '2026-11-01', 1 + LEN(CiId) % 3 FROM sidata.Ci;
SELECT @c;
'@
}

Describe 'the inputs read each key''s folded evidence once (the statement)' {
    It 'the row hash reads the key''s evidence hash (#feh); the inputs build #feh ONCE, before the rows, from the collection''s evidence' {
        $h = Get-SIRemediationTaskRowHashSql -Fields $script:Fields
        $h | Should -Match ([regex]::Escape("ISNULL(CONVERT(varchar(64), feh.H, 2), '-')"))
        $h | Should -Not -Match 'sidata\.FindingEvidence' -Because 'never a read of the evidence per finding row'
        $i = Get-SIRemediationTaskInputSql -Fields $script:Fields
        ([regex]::Matches($i, 'INTO #feh')).Count | Should -Be 1
        $i.IndexOf('INTO #feh') | Should -BeLessThan $i.IndexOf('INSERT sidata.RemediationTaskRowStage')
        $i | Should -Match ([regex]::Escape('LEFT JOIN #feh AS feh ON feh.CanonicalKey = f.RaFindingKey'))
        $i | Should -Match ([regex]::Escape('FROM sidata.FindingEvidence AS e WHERE e.CollectionId = @c) AS z'))
    }
    It '#1821 from the narrow findings: no document in the first part, every column it names is one they hold, and the build asks for them only when they are whole' {
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataFindingNarrow.ps1')
        $n = Get-SIRemediationTaskInputSql -Fields $script:Fields -Narrow; $w = Get-SIRemediationTaskInputSql -Fields $script:Fields
        ($n + $w) | Should -Not -Match '\{[A-Z_]{3,}\}' -Because 'every part of the text is filled in'
        $w | Should -Not -Match 'FindingNarrow'
        $i = $n.IndexOf('FROM sidata.FindingNarrow AS f'); $i | Should -BeGreaterThan 0
        $from = $n.LastIndexOf('INSERT sidata.RemediationTaskRowStage', $i); $part = $n.Substring($from, $n.IndexOf('SET @nRows', $i) - $from)
        $part | Should -Not -Match 'DetailJson|f\.\[?FixRemediationFull\b'
        $held = @('CollectionId', 'FindingId', 'DjIsJson') + @($script:SIDataNarrowColumns) + @($script:SIDataNarrowJsonFields | ForEach-Object { 'Dj_' + $_ }) + @($script:SIDataNarrowHashFields.Keys)
        @([regex]::Matches($part, '\bf\.\[?([A-Za-z_]\w*)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | Where-Object { $held -notcontains $_ }) | Should -BeNullOrEmpty
        $script:SIDataNarrowReady = @{}; $asked = [System.Collections.Generic.List[string]]::new()
        $yes = { param($q, $par, $mode) $asked.Add([string]$q); '1' }.GetNewClosure()
        Test-SIRemediationTaskNarrow -Invoke $yes -CollectionId 7 | Should -BeFalse; $asked.Count | Should -Be 0 -Because 'never a fill of its own'
        $script:SIDataNarrowReady = @{ 7L = $true }
        Test-SIRemediationTaskNarrow -Invoke $yes -CollectionId 7 | Should -BeTrue
        Test-SIRemediationTaskNarrow -Invoke { '0' } -CollectionId 7 | Should -BeFalse
        Test-SIRemediationTaskNarrow -Invoke { throw 'no answer' } -CollectionId 7 | Should -BeFalse -Because 'not known = the findings themselves'
        $script:SIDataNarrowReady = @{}
    }
    It 'the clean-up removes by key: one build / one collection per batch, found by seeks (never a NOT EXISTS over the whole table)' {
        $r = Get-SIRemediationTaskChangeRetentionSql
        $r | Should -Match ([regex]::Escape('DELETE TOP (CONVERT(int, @Take)) FROM sidata.RemediationTaskRowStage WHERE BuildId = @gone;'))
        $r | Should -Match ([regex]::Escape('DELETE TOP (CONVERT(int, @Take)) FROM sidata.RemediationTaskLinkInput WHERE CollectionId = @gc;'))
        $r | Should -Match ([regex]::Escape('DELETE TOP (CONVERT(int, @Take)) FROM sidata.RemediationTaskCiInput WHERE CollectionId = @gc;'))
        $r | Should -Not -Match 'DELETE TOP \(CONVERT\(int, @Take\)\) rs FROM'
    }
}

Describe 'REAL SQL: the working rows and the CIs'' inputs are byte for byte the base''s; the clean-up leaves the same rows' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Base = Get-BaseStatements $script:Fields
        $script:T = New-TestDb
        $script:Cid = [int](Invoke-TSql $script:T.Cn $script:Seed @{} 'scalar')
        $script:Fp = ('ab' * 32)
    }
    AfterAll { Remove-TestDb $script:T }
    It 'the base and this tree write the same working rows and the same CI inputs (every row, every byte), twice on one connection' {
        $cn = $script:T.Cn
        $oldSql = $script:Base.Input
        $newSql = Get-SIRemediationTaskInputSql -Fields $script:Fields
        $oldSql | Should -Not -Match '#feh' -Because 'control: the oracle is the statement of before'
        $newSql | Should -Match '#feh'
        $rows = { param($b) Get-Lines $cn "SELECT CONCAT(rs.FindingId, N'|', rs.OwnerKey, N'|', rs.FindingKey, N'|', ISNULL(rs.AssetKey, N'<null>'), N'|', CONVERT(varchar(64), rs.SigHash, 2), N'|', CONVERT(varchar(64), rs.RowHash, 2)) AS J FROM sidata.RemediationTaskRowStage AS rs WHERE rs.BuildId = CONVERT(uniqueidentifier, @b)" @{ b = $b } }
        $cis = { Get-Lines $cn "SELECT CONCAT(ci.OwnerKey, N'|', CONVERT(varchar(64), ci.InputHash, 2), N'|', ci.Dirty, N'|', ci.Sample) AS J FROM sidata.RemediationTaskCiInput AS ci WHERE ci.CollectionId = @c" @{ c = $script:Cid } }
        $answer = { param($r) '{0}|{1}|{2}|{3}|{4}' -f $r['Owners'], $r['Carry'], $r['Sampled'], $r['Why'], $r['Life'] }
        $res = @{}
        foreach ($k in 'old', 'new', 'new-again') {
            $b = [guid]::NewGuid().ToString()
            $sql = $(if ($k -eq 'old') { $oldSql } else { $newSql })
            $a = @(Invoke-TSql $cn $sql @{ CollectionId = [string]$script:Cid; BaseId = ''; BuildId = $b; Fingerprint = $script:Fp; Force = '0'; CheckAll = '0'; RowCarry = '0' } 'reader' | ForEach-Object { $_ })[0]
            $res[$k] = @{ Rows = (& $rows $b); Cis = (& $cis); Answer = (& $answer $a); FindingRows = $(if ($a.ContainsKey('FindingRows')) { [long]$a['FindingRows'] } else { -1 }) }
        }
        $res['old'].Rows.Count | Should -BeGreaterThan 380 -Because 'control: every finding with a key has its working row'
        $res['old'].Answer | Should -Match '^2[0-9]\|0\|0\|there is no previous build\|(1|True)$' -Because 'control: the answer is read (CIs, carried, checked, why, lifecycle)'
        @($res['old'].Rows | Where-Object { $_ -like 'asset:*' -or $_ -match '\|asset:' }).Count | Should -BeGreaterOrEqual 2 -Because "control: the 'asset:' owners"
        $withEv = [long](Invoke-TSql $cn "SELECT COUNT(*) FROM sidata.Finding AS f WHERE f.CollectionId = $($script:Cid) AND EXISTS (SELECT 1 FROM sidata.FindingEvidence AS e WHERE e.CollectionId = f.CollectionId AND e.CanonicalKey = f.RaFindingKey)" @{} 'scalar')
        $withEv | Should -BeGreaterThan 20 -Because 'control: findings with folded evidence (also in another letter case)'
        foreach ($k in 'new', 'new-again') {
            $d = @(Compare-Object -ReferenceObject $res['old'].Rows -DifferenceObject $res[$k].Rows -CaseSensitive | Select-Object -First 5 | ForEach-Object { '{0} {1}' -f $_.SideIndicator, $_.InputObject })
            $d.Count | Should -Be 0 -Because ("$k -- the working rows differ:`n" + ($d -join "`n"))
            $d2 = @(Compare-Object -ReferenceObject $res['old'].Cis -DifferenceObject $res[$k].Cis -CaseSensitive | Select-Object -First 5 | ForEach-Object { '{0} {1}' -f $_.SideIndicator, $_.InputObject })
            $d2.Count | Should -Be 0 -Because ("$k -- the CI inputs differ:`n" + ($d2 -join "`n"))
            $res[$k].Answer | Should -BeExactly $res['old'].Answer
            $res[$k].FindingRows | Should -Be $res['old'].Rows.Count -Because 'the progress count is the working rows written'
        }
        Write-Host ('[speed-d2] remediation inputs: {0} working row(s) and {1} CI input(s) byte for byte the base''s ({2} findings with folded evidence)' -f $res['old'].Rows.Count, $res['old'].Cis.Count, $withEv)
    }
    It '#1821 from the narrow findings: the same working rows, hashes, contexts and CI inputs as from the findings themselves -- and only the lists that do not fit read the document' {
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataFindingNarrow.ps1')
        $cn = $script:T.Cn
        # the documents and what the seed does not have: recommendations with Defender's remediation type (and without a document, with
        # one that is not JSON), long texts, several products with their software list whole / missing / filling its column, long lists
        # with and without a document to read them from, a report that says its list is not complete, every prepared column
        Invoke-TSql $cn @'
UPDATE f SET FixRemediationFull = CASE f.FindingId % 4 WHEN 0 THEN NULL WHEN 1 THEN N'' WHEN 2 THEN N'do this ' + f.RaFindingKey ELSE REPLICATE(CONVERT(nvarchar(max), N'long text '), 1200) + f.RaFindingKey END,
    ContextCmdbName = CASE WHEN f.FindingId % 3 = 0 THEN N'cmdb ' + f.AssetKey END, CmdbName = CASE WHEN f.FindingId % 5 = 0 THEN N'name ' + f.AssetKey END,
    EosStatus = CASE WHEN f.FindingId % 7 = 0 THEN N'End of support' END, EosDate = CASE WHEN f.FindingId % 7 = 0 THEN '2026-10-14' END, FixDueDate = CASE WHEN f.FindingId % 6 = 0 THEN '2026-12-01' END,
    SourceFirstDetected = CASE WHEN f.FindingId % 4 = 0 THEN '2026-09-01' END, CarriedFrom = CASE WHEN f.FindingId % 17 = 0 THEN '2026-10-30T03:00:00' END, HasExploit = f.FindingId % 2,
    AffectedSoftwareComplete = CASE f.FindingId % 11 WHEN 0 THEN N'false' WHEN 1 THEN N' False ' WHEN 2 THEN N'true' END,
    AffectedProduct = CASE f.FindingId % 8 WHEN 1 THEN N'openssl; curl' WHEN 2 THEN N'openssl; curl' WHEN 3 THEN N'openssl; curl' ELSE f.AffectedProduct END,
    AffectedSoftware = CASE f.FindingId % 8 WHEN 1 THEN N'openssl 3.0 (openssl); curl 8.1 (haxx)' WHEN 2 THEN NULL WHEN 3 THEN LEFT(REPLICATE(N'openssl 3.0 (openssl); ', 100), 2000) END,
    AffectedVendor = CASE WHEN f.FindingId % 19 = 0 THEN LEFT(REPLICATE(N'vendor;', 80), 400) ELSE f.AffectedVendor END,
    AffectedVersion = CASE WHEN f.FindingId % 23 = 0 THEN LEFT(REPLICATE(N'1.2.3;', 80), 400) ELSE f.AffectedVersion END,
    DetailJson = CASE f.FindingId % 5 WHEN 0 THEN NULL WHEN 1 THEN N'not json' ELSE
        N'{"si_affected_product":"whole product ' + CONVERT(nvarchar(10), f.FindingId) + N'","si_affected_vendor":"whole vendor","si_affected_version":"whole version","si_affected_software":"a 1 (x); b 2 (y)",'
        + N'"si_recommendation_remediation_type":"' + CASE WHEN f.FindingId % 2 = 0 THEN N'Update' ELSE N'ConfigurationChange' END + N'","si_recommendation_product":"p' + CONVERT(nvarchar(10), f.FindingId % 3) + N'","si_recommendation_vendor":"v"}' END
FROM sidata.Finding AS f WHERE f.CollectionId = @c;
'@ @{ c = $script:Cid }
        # (a closure does not see this file's functions: it carries the function itself)
        $run = ${function:script:Invoke-TSql}; $said = New-Object System.Collections.Generic.List[string]
        $seam = { param($q, $par, $mode) if ($null -eq $par) { $par = @{} }; if (-not $mode) { $mode = 'nonquery' }; & $run $cn $q $par $mode }.GetNewClosure()
        Clear-SIDataFindingNarrow -Invoke $seam
        Test-SIRemediationTaskNarrow -Invoke $seam -CollectionId $script:Cid | Should -BeFalse -Because 'not filled by this run: the findings themselves'
        Use-SIDataFindingNarrow -Invoke $seam -CollectionId $script:Cid -FirstSize 61 -TargetMs 1 -Log { param($l, $m) $said.Add("$l $m") }.GetNewClosure() | Should -BeTrue -Because ($said -join '; ')
        Test-SIRemediationTaskNarrow -Invoke $seam -CollectionId $script:Cid | Should -BeTrue
        $wide = Get-SIRemediationTaskInputSql -Fields $script:Fields; $slim = Get-SIRemediationTaskInputSql -Fields $script:Fields -Narrow
        # THE CONTROL: the same statement that never goes to a document -- it must differ, or the data above proves nothing
        $never = $slim.Replace((Get-SIRemediationTaskNeedsDocSql), '(1 = 0)').Replace((Get-SIRemediationTaskNeedsDocSql -Alias 'nd'), '(1 = 0)')
        $never | Should -Not -BeExactly $slim
        $res = @{}
        foreach ($k in 'wide', 'slim', 'never') {
            $b = [guid]::NewGuid().ToString(); $sql = @{ wide = $wide; slim = $slim; never = $never }[$k]
            $a = @(Invoke-TSql $cn $sql @{ CollectionId = [string]$script:Cid; BaseId = ''; BuildId = $b; Fingerprint = $script:Fp; Force = '0'; CheckAll = '0'; RowCarry = '0' } 'reader' | ForEach-Object { $_ })[0]
            $res[$k] = @{ N = [long]$a['FindingRows']; Doc = [long]$a['DocRows']; Phases = [string]$a['Phases']
                          Rows = (Get-Lines $cn "SELECT CONCAT(rs.FindingId, N'|', rs.OwnerKey, N'|', rs.FindingKey, N'|', ISNULL(rs.AssetKey, N'<null>'), N'|', CONVERT(varchar(64), rs.SigHash, 2), N'|', CONVERT(varchar(64), rs.RowHash, 2), N'|', CONVERT(varchar(64), rs.CtxHash, 2)) AS J FROM sidata.RemediationTaskRowStage AS rs WHERE rs.BuildId = CONVERT(uniqueidentifier, @b)" @{ b = $b })
                          Cis = (Get-Lines $cn "SELECT CONCAT(ci.OwnerKey, N'|', CONVERT(varchar(64), ci.InputHash, 2), N'|', ci.Dirty, N'|', ci.Sample) AS J FROM sidata.RemediationTaskCiInput AS ci WHERE ci.CollectionId = @c" @{ c = $script:Cid }) }
        }
        $res['wide'].Rows.Count | Should -BeGreaterThan 380
        $d = @(Compare-Object -ReferenceObject $res['wide'].Rows -DifferenceObject $res['slim'].Rows -CaseSensitive)
        $d.Count | Should -Be 0 -Because ("the working rows differ:`n" + ((@($d | Select-Object -First 5 | ForEach-Object { '{0} {1}' -f $_.SideIndicator, $_.InputObject })) -join "`n"))
        @(Compare-Object -ReferenceObject $res['wide'].Cis -DifferenceObject $res['slim'].Cis -CaseSensitive).Count | Should -Be 0 -Because 'the CI inputs are the same'
        $res['slim'].N | Should -Be $res['wide'].N
        $res['wide'].Doc | Should -Be -1 -Because 'the findings themselves were read'
        $needs = [long](Invoke-TSql $cn ('SELECT COUNT(*) FROM sidata.FindingNarrow AS f WHERE f.CollectionId = @c AND f.RaFindingKey IS NOT NULL AND ' + (Get-SIRemediationTaskNeedsDocSql)) @{ c = $script:Cid } 'scalar')
        $res['slim'].Doc | Should -Be $needs -Because 'exactly the findings whose lists do not fit read their document'
        $needs | Should -BeGreaterThan 40; ($res['slim'].N - $needs) | Should -BeGreaterThan 40 -Because 'control: both ways are used'
        @(Compare-Object -ReferenceObject $res['wide'].Rows -DifferenceObject $res['never'].Rows -CaseSensitive).Count | Should -BeGreaterThan 20 -Because 'control: without the document the hashes are wrong'
        # a finding moved out after the fill: the findings themselves are read
        Invoke-TSql $cn "DELETE TOP (1) FROM sidata.FindingNarrow WHERE CollectionId = @c" @{ c = $script:Cid }
        Test-SIRemediationTaskNarrow -Invoke $seam -CollectionId $script:Cid | Should -BeFalse
        Clear-SIDataFindingNarrow -Invoke $seam
        Write-Host ('[1821] {0} working row(s) the same from the narrow findings; {1} read their document' -f $res['slim'].N, $needs)
    }
    It 'the clean-up in small batches leaves exactly the rows the statement of before leaves, and nothing stale' {
        $cn = $script:T.Cn
        $oldRet = $script:Base.Retention
        $newRet = Get-SIRemediationTaskChangeRetentionSql
        $oldRet | Should -Match 'DELETE TOP \(CONVERT\(int, @Take\)\) rs FROM' -Because 'control: the oracle is the statement of before'
        # four collections (the two oldest are older than the base kept from), and five builds: this one, two the kept inputs name,
        # two a broken build left
        $seed = @'
SET NOCOUNT ON;
DELETE FROM sidata.RemediationTaskRowStage; DELETE FROM sidata.RemediationTaskLinkInput; DELETE FROM sidata.RemediationTaskCiInput; DELETE FROM sidata.RemediationTaskBuildInput;
DECLARE @k TABLE (Ord INT, CollectionId INT);
IF NOT EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionTime = '2026-10-01T03:00:00')
    INSERT sidata.Collection (CollectionTime, Kind, Status) VALUES ('2026-10-01T03:00:00', 'Detailed', 'Complete'), ('2026-10-02T03:00:00', 'Detailed', 'Complete'), ('2026-10-03T03:00:00', 'Detailed', 'Complete');
INSERT @k SELECT ROW_NUMBER() OVER (ORDER BY CollectionTime), CollectionId FROM sidata.Collection WHERE CollectionTime IN ('2026-10-01T03:00:00', '2026-10-02T03:00:00', '2026-10-03T03:00:00', '2026-11-01T03:00:00');
DECLARE @b UNIQUEIDENTIFIER = CONVERT(uniqueidentifier, @Me);
INSERT sidata.RemediationTaskBuildInput (CollectionId, Fingerprint, BaseId, BuildId, Life, Carried, Built, Sampled, Differences, Why)
SELECT k.CollectionId, 0x00, NULL, CONVERT(uniqueidentifier, CASE k.Ord WHEN 3 THEN @K1 ELSE @K2 END), 0, 0, 0, 0, 0, NULL FROM @k AS k WHERE k.Ord IN (3, 4);
WITH n AS (SELECT TOP (60) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects)
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, AssetKey, SigHash, RowHash)
SELECT CONVERT(uniqueidentifier, v.B), n.i, N'ci-' + CONVERT(nvarchar(10), n.i % 7), N'k' + CONVERT(nvarchar(10), n.i), NULL, 0x01, 0x02
FROM n CROSS JOIN (VALUES (@Me), (@K1), (@K2), (@O1), (@O2)) AS v (B);
WITH n AS (SELECT TOP (45) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects)
INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey)
SELECT k.CollectionId, HASHBYTES('SHA2_256', CONVERT(nvarchar(20), n.i)), N'k' + CONVERT(nvarchar(10), n.i), n.i, N'ci-' + CONVERT(nvarchar(10), n.i % 7) FROM n CROSS JOIN @k AS k;
INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey) VALUES (987654, 0x03, N'gone', 1, N'ci-0');
WITH n AS (SELECT TOP (33) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i FROM sys.all_objects)
INSERT sidata.RemediationTaskCiInput (CollectionId, OwnerKey, InputHash, Dirty, Sample)
SELECT k.CollectionId, N'ci-' + CONVERT(nvarchar(10), n.i), 0x04, 1, 0 FROM n CROSS JOIN @k AS k;
SELECT CollectionId FROM @k WHERE Ord = 3;
'@
        $ids = @{ Me = [guid]::NewGuid().ToString(); K1 = [guid]::NewGuid().ToString(); K2 = [guid]::NewGuid().ToString(); O1 = [guid]::NewGuid().ToString(); O2 = [guid]::NewGuid().ToString() }
        $left = {
            @(Get-Lines $cn "SELECT CONCAT(N'rs|', BuildId, N'|', FindingId) AS J FROM sidata.RemediationTaskRowStage UNION ALL SELECT CONCAT(N'li|', CollectionId, N'|', CONVERT(varchar(64), TaskId, 2), N'|', FindingKey) FROM sidata.RemediationTaskLinkInput UNION ALL SELECT CONCAT(N'ci|', CollectionId, N'|', OwnerKey) FROM sidata.RemediationTaskCiInput UNION ALL SELECT CONCAT(N'bi|', CollectionId) FROM sidata.RemediationTaskBuildInput")
        }
        $out = @{}
        foreach ($k in 'old', 'new') {
            $keep = [string](Invoke-TSql $cn $seed $ids 'scalar')
            $sql = $(if ($k -eq 'old') { $oldRet } else { $newRet })
            $batches = 0
            while ($true) { $n = [long](Invoke-TSql $cn $sql @{ KeepFrom = $keep; Take = '7'; BuildId = $ids.Me } 'scalar'); $batches++; if ($n -le 0) { break }; if ($batches -gt 5000) { throw 'the clean-up does not end' } }
            $out[$k] = @{ Left = (& $left); Batches = $batches }
        }
        $out['old'].Left.Count | Should -BeGreaterThan 100 -Because 'control: the kept rows are left'
        $d = @(Compare-Object -ReferenceObject $out['old'].Left -DifferenceObject $out['new'].Left -CaseSensitive | Select-Object -First 5 | ForEach-Object { '{0} {1}' -f $_.SideIndicator, $_.InputObject })
        $d.Count | Should -Be 0 -Because ("the rows left differ:`n" + ($d -join "`n"))
        foreach ($g in $ids.O1, $ids.O2) { @($out['new'].Left | Where-Object { $_ -like "rs|$g|*" }).Count | Should -Be 0 -Because 'a broken build''s rows are gone' }
        @($out['new'].Left | Where-Object { $_ -like 'li|987654|*' }).Count | Should -Be 0 -Because 'a collection no longer stored leaves'
        @($out['new'].Left | Where-Object { $_ -like "rs|$($ids.Me)|*" }).Count | Should -Be 60 -Because 'this build''s rows stay'
        Write-Host ('[speed-d2] remediation clean-up: {0} row(s) left, the same as before (batches: before {1}, now {2})' -f $out['new'].Left.Count, $out['old'].Batches, $out['new'].Batches)
    }
}
