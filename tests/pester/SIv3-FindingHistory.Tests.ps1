#Requires -Version 7.0
<#
    THE FINDING HISTORY MODEL (REQUIREMENTS #1332, with #1334; design note SCALE-3 #1330) -- engine\pro-data\_shared\SI-DataHistory.ps1,
    the schema's history objects (sql\si-data-schema.sql) and the data sync's step (SI-DataSync.ps1).

    What these tests keep true (prio 1: HOW findings are stored changes, never WHAT is shown or sent):
      * SI_Data_HistoryModel is ON by default (owner 2026-11-23); only off / shadow switch it; off writes nothing;
      * REAL SQL, three collections with changed fields, closes, a REOPEN, new findings, duplicate rows, the run's own fields
        moving in every document (strings and a number), a document that names a key twice, a non-JSON document, a NULL one,
        exemptions and a per-run importance rank: sidata.FindingAt gives EVERY collection back exactly as sidata.Finding holds
        it (the product's own byte compare AND this test's own compare of every column), the states are shared across runs
        (fewer states than rows; a reopened finding gets its old state back), the change set is exact, and What changed built
        from the change set equals the stored full build -- both variants, every listed row, the counts;
      * a FULL build (the collection's marks moved) writes the history again and verifies every key;
      * a forced difference is found, said as a WARNING (the fix request) with ids and column names only, never a value;
      * a migration interrupted mid-way is resumed from its mark next run and ends verified, every finding a member once;
      * retention: a collection whose rows are gone leaves the history; states only it held go, shared ones stay.
    Runs on the Azure test runner (TEST_SQL_*: _SITestSql.ps1); without SQL only the offline part runs.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    # moved on purpose 2026-12-01 (3.1.66): owner 'i propose these chk go out' -- no run makes the checks from the change set any more;
    # this suite proves them ON DEMAND (Invoke-SIDataHistory -ChangeSetChecks), as every run made them before
    $script:SIChkDefaults = $global:PSDefaultParameterValues.Clone(); $global:PSDefaultParameterValues['Invoke-SIDataHistory:ChangeSetChecks'] = $true
    # #1481 the cases of this suite prove the OLD full path (SI_Data_OneModel off = the base, exactly); the one-model cases say on themselves
    $script:OneModelBefore = $global:SI_Data_OneModel; $global:SI_Data_OneModel = 'off'
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataKql.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataViewContext.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChanges.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChangedSet.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSummaryGroups.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistory.ps1')
    $script:Schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-data-schema.sql'))
    $script:Quiet = { param($l, $m) }
}

Describe 'the setting: OFF by default (3.1.69), on and shadow only when said' -Tag 'database' {
    It 'reads <V> as <Want>' -ForEach @(
        @{ V = $null; Want = 'off' }, @{ V = ''; Want = 'off' }, @{ V = 'typo'; Want = 'off' }, @{ V = '"off"'; Want = 'off' }, @{ V = 'false'; Want = 'off' }
        @{ V = 'on'; Want = 'on' }, @{ V = '"on"'; Want = 'on' }, @{ V = 'true'; Want = 'on' }, @{ V = '1'; Want = 'on' }, @{ V = 'shadow'; Want = 'shadow' }
    ) {
        ConvertTo-SIDataHistoryMode $V | Should -Be $Want
    }
    It 'no job value and no setting = off, the default -- not one statement more than the setting read' {
        $calls = New-Object System.Collections.Generic.List[string]
        $inv = { param($s, $p, $m) $calls.Add([string]$s); , @() }.GetNewClosure()
        $r = Read-SIDataHistoryMode -Invoke $inv -Value $null
        $r.Mode | Should -Be 'off'; $r.Source | Should -Be 'the default'
        @($calls | Where-Object { $_ -notmatch 'cfg\.Setting' }).Count | Should -Be 0
    }
    It 'a database without the objects of this build = off, said; off writes and reads nothing of it' {
        $calls = New-Object System.Collections.Generic.List[string]
        $inv = { param($s, $p, $m) $calls.Add([string]$s); if ($s -match 'cfg\.Setting') { return , @() }; if ($m -eq 'scalar') { return '0' }; , @() }.GetNewClosure()
        $r = Read-SIDataHistoryMode -Invoke $inv -Value 'on'
        $r.Mode | Should -Be 'off'; $r.Source | Should -Match 'does not have its tables yet'
        $calls.Clear()
        $o = Invoke-SIDataHistory -Invoke $inv -Mode 'off' -Log $script:Quiet
        $o.Status | Should -Be 'off'; $calls.Count | Should -Be 0
    }
    It 'the catalog carries both settings, the model OFF by default with its three values' {
        $cat = Get-Content -Raw (Join-Path $script:Root 'config\settings.catalog.locked.json') | ConvertFrom-Json
        $e = @($cat.settings | Where-Object { $_.name -eq 'SI_Data_HistoryModel' })
        $e.Count | Should -Be 1
        @($e[0].values) | Should -Be @('off', 'on', 'shadow')
        [string]$e[0].defaultText | Should -Match '^Off'
        [string]$e[0].info.default | Should -Match '^Off'
        $null -eq $e[0].default | Should -BeTrue -Because 'no value is seeded: an install that never set it reads the default, off'
        @($cat.settings | Where-Object { $_.name -eq 'SI_Data_HistoryDays' }).Count | Should -Be 1
    }
    It 'the data sync runs the step after the last writer of the rows, and says its differences as a warning' {
        $sync = Get-Content -Raw (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1')
        $sync.IndexOf("& `$phase 'finding history'") | Should -BeGreaterThan $sync.IndexOf("& `$phase 'remediation tasks'")
        $sync | Should -Match 'Get-SIDataHistoryWarningText'
        (Get-Content -Raw (Join-Path $script:Root 'engine\pro-data\Invoke-SIDataSync.ps1')) | Should -Match ([regex]::Escape("_shared\SI-DataHistory.ps1"))
        $w = Get-SIDataHistoryWarningText -Result ([pscustomobject]@{ Status = 'ok'; Differing = @([pscustomobject]@{ When = 'x'; Reader = 'the collection'; Differences = 2; Detail = 'finding 5: Title;' }) })
        @($w).Count | Should -Be 1
        (@($w) -join ' ') | Should -Match 'nothing different was published'
    }
}

Describe 'the statements' {
    It 'the state hash leaves out the identity and the per-run columns; the key hash is What changed''s K' {
        $c = Get-SIDataHistoryContract
        foreach ($m in 'ImportanceRank', 'RaSeq', 'RaSort') { $c.Member | Should -Contain $m }
        $sql = Get-SIDataHistoryWriteRangeSql -StateColumns @('AssetKey', 'DetailJson', 'Title')
        $sql | Should -Match 'f\.FindingId > @A AND f\.FindingId <= @U'
        $sql | Should -Match 'JSON_MODIFY\(d0\.D'
        $sql | Should -Not -Match 'TRUNCATE'
        (Get-SIDataHistoryKeyHashExpr -Alias 'f') | Should -Match ([regex]::Escape("COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N'')))"))
    }
    It 'What changed''s check is built from the stored statement (its anchors are found) and never writes the stored tables' {
        $sql = Get-SIDataHistoryChangesCheckSql
        $sql | Should -Match 'JOIN #dk AS dk ON dk\.K = hm\.KeyHash'
        $sql | Should -Not -Match 'BEGIN TRAN'
        $sql | Should -Not -Match 'INSERT sidata\.FindingChange'
        $sql | Should -Not -Match 'DELETE FROM sidata\.'
    }
}

Describe 'REAL SQL: the history equals the stored rows, every reader, row for row' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Dbs = New-Object System.Collections.Generic.List[string]
        function script:New-TestDb([string]$Collation) {
            $name = 'si_test_hist_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
            $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$name]" + $(if ($Collation) { " COLLATE $Collation" } else { '' }); $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            $script:Dbs.Add($name)
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$name;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $cn.Open()
            $seam = {
                param($Sql, $Params, $Mode)
                $c = $cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 600
                if ($Params) { foreach ($k in $Params.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [System.DBNull]::Value } else { $Params[$k] })) } }
                switch ($Mode) {
                    { $_ -in 'reader', 'rows' } { $rd = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]; while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $out.Add($h) }; $rd.Close(); , $out.ToArray() }
                    'scalar' { $c.ExecuteScalar() }
                    default { [void]$c.ExecuteNonQuery() }
                }
            }.GetNewClosure()
            [pscustomobject]@{ Name = $name; Cn = $cn; Seam = $seam }
        }
        # three collections of the same estate: c1 -> c2 (changed fields, gone, new, exemption moved) -> c3 (a finding gone in
        # c2 comes BACK, unchanged = a reopen); every document carries the run's own time (strings) and _BilledSize (a number);
        # some rows are exact duplicates, one document names a key twice, one is not JSON, one is NULL; the importance rank
        # differs per run
        $script:Seed = @'
DECLARE @t DATETIME2(3) = CONVERT(datetime2(3), @When);
INSERT sidata.Collection (CollectionTime, Kind, Status, DerivedAt, ViewsReadyAt, ExemptedDerivedAt, ContextAt) VALUES (@t, 'Detailed', 'Complete', DATEADD(minute, -30, SYSUTCDATETIME()), DATEADD(minute, -30, SYSUTCDATETIME()), DATEADD(minute, -30, SYSUTCDATETIME()), DATEADD(minute, -30, SYSUTCDATETIME()));
DECLARE @cid INT = SCOPE_IDENTITY(), @s INT = CONVERT(int, @Side);
;WITH n AS (SELECT TOP (420) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, ExemptionId, DetailJson, RaSeq, ImportanceRank)
SELECT @cid,
       CASE WHEN i % 53 = 0 THEN NULL ELSE CONCAT(N'ci-', i % 41) END, CONCAT(N'host', i % 41), CONCAT(N'Report_', i % 3), N'Endpoint',
       CONCAT(N'cfg.', i % 150), CASE WHEN i % 2 = 0 THEN CONCAT(N'CVE-2026-', 1000 + (i % 150)) END, CONCAT(N'Title ', i % 150),
       CHOOSE(((i + CASE WHEN @s >= 1 AND i % 11 = 0 THEN 1 ELSE 0 END) % 4) + 1, N'Very High', N'High', N'Medium', N'Low'),
       CASE WHEN i % 17 = 0 THEN NULL ELSE i % 4 END,
       (i % 60) * 1.25 + CASE WHEN @s >= 1 AND i % 7 = 1 THEN 0.5 ELSE 0 END, (i % 60) * 1.5,
       CHOOSE((i % 4) + 1, N'Critical', N'High', N'Moderate', N'Low'),
       CASE WHEN i % 9 = 4 OR (@s >= 1 AND i % 13 = 6) THEN 100 + i % 3 END,
       CASE WHEN i % 61 = 0 THEN NULL
            WHEN i % 67 = 0 THEN N'not a json document'
            WHEN i % 71 = 0 THEN CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","dup":1,"dup":2}')
            ELSE CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","TimeGenerated":"', CONVERT(nvarchar(30), DATEADD(second, i, @t), 126), N'Z",',
                        N'"_BilledSize":', 300 + i + @s, N',"si_component":"Comp', i % 5, N'","si_note":"', CASE WHEN @s >= 1 AND i % 10 = 0 THEN N'moved' ELSE N'same' END, N' \/ text"}') END,
       i, 1000 - i + @s * 7
FROM n
WHERE NOT (@s = 1 AND i % 19 = 0)          -- gone in c2 ...
  AND NOT (@s = 2 AND i % 19 = 0 AND i % 38 = 0)   -- ... half of them back in c3 (a reopen), half stay gone
  AND NOT (@s >= 1 AND i % 23 = 0);         -- gone for good
-- exact duplicates (same content, two rows) and new findings in c2 / c3
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, ExemptionId, DetailJson, RaSeq, ImportanceRank)
SELECT @cid, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, ExemptionId, DetailJson, RaSeq, ImportanceRank
FROM sidata.Finding WHERE CollectionId = @cid AND RaSeq % 29 = 3;
-- CIs whose findings never change (their What changed rows come from the members): the same rows in every collection
;WITH n AS (SELECT TOP (30) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, DetailJson, RaSeq, ImportanceRank)
SELECT @cid, CONCAT(N'stable-', i % 6), CONCAT(N'steady', i % 6), N'Report_1', N'Endpoint', CONCAT(N'cfg.s', i), NULL, CONCAT(N'Steady ', i), N'Low', 2, i * 0.3, i * 0.4, N'Low',
       CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","si_component":"Steady"}'), 9000 + i, 9000 + i
FROM n;
IF @s >= 1
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, DetailJson, RaSeq)
SELECT TOP (15 * @s) @cid, CONCAT(N'ci-', o.object_id % 41), CONCAT(N'host', o.object_id % 41), N'Report_0', N'Endpoint', CONCAT(N'new.', ROW_NUMBER() OVER (ORDER BY o.object_id)), NULL, N'A new one', N'High', 1, 40, 41, N'High',
       CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","si_component":"New"}'), 5000 + ROW_NUMBER() OVER (ORDER BY o.object_id)
FROM sys.all_objects AS o;
SELECT @cid;
'@
        function script:New-Estate([switch]$Changes, [string]$Collation) {
            $db = New-TestDb $Collation
            & $db.Seam $script:Schema @{} 'nonquery'
            & $db.Seam $script:Schema @{} 'nonquery'      # applied twice: the second apply is a no-op (FindingAt made again)
            $c = @()
            foreach ($k in 0, 1, 2) { $c += [long](& $db.Seam $script:Seed @{ When = ('2026-11-{0:00}T03:00:00' -f (20 + $k)); Side = [string]$k } 'scalar') }
            if ($Changes) { $null = Invoke-SIDataChanges -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000; $null = Invoke-SIDataSummaryGroups -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5 }
            [pscustomobject]@{ Db = $db; C = $c }
        }
        # this test's OWN compare (independent of the product's hash): every column of every row as JSON, sorted
        function script:Get-Rows($Db, [string]$From) {
            $rows = @(& $Db.Seam ("SELECT (SELECT x.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) AS J FROM ({0}) AS x" -f $From) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['J'] })
            [Array]::Sort($rows, [StringComparer]::Ordinal); , $rows
        }
        function script:Assert-Same($Db, [long]$Cid, [string]$Why) {
            $a = Get-Rows $Db "SELECT * FROM sidata.Finding WHERE CollectionId = $Cid"
            $b = Get-Rows $Db "SELECT * FROM sidata.FindingAt($Cid)"
            $b.Count | Should -Be $a.Count -Because "$Why (rows)"
            $first = $null; for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $b[$i]) { $first = "row $i`n stored : $($a[$i])`n history: $($b[$i])"; break } }
            $first | Should -BeNullOrEmpty -Because $Why
        }
        $script:Lines = New-Object System.Collections.Generic.List[string]
        $script:Log = { param($l, $m) $script:Lines.Add("$l $m") }
        $script:E = New-Estate -Changes
        $script:R1 = Invoke-SIDataHistory -Invoke $script:E.Db.Seam -Mode 'on' -Log $script:Log -FirstSize 37 -Days 0
    }
    AfterAll {
        foreach ($s in @($script:E, $script:M, $script:K, $script:O, $script:G, $script:W, $script:F, $script:T, $script:X)) { if ($s) { try { $s.Db.Cn.Dispose() } catch { } } }
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        foreach ($name in $script:Dbs) {
            try {
                $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
                $m.Open(); try { $c = $m.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = "ALTER DATABASE [$name] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$name]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            } catch { }
        }
    }
    It 'writes and verifies every kept collection (oldest first), no difference' {
        $raw = if ($script:SIDataHistoryLastError) { ([string]$script:SIDataHistoryLastError.Exception.ToString()) + ' AT ' + [string]$script:SIDataHistoryLastError.ScriptStackTrace } else { '' }
        $script:R1.Status | Should -Be 'ok' -Because (($script:Lines -join "`n") + "`n" + $raw)
        $script:R1.Written | Should -Be 3
        $script:R1.Verified | Should -Be 3
        $script:R1.Differences | Should -Be 0 -Because ($script:Lines -join "`n")
        @(& $script:E.Db.Seam "SELECT State FROM sidata.HistoryRun ORDER BY CollectionId" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['State'] }) | Should -Be @('verified', 'verified', 'verified')
    }
    It 'FindingAt gives every collection back exactly as sidata.Finding holds it (this test''s own compare)' {
        foreach ($c in $script:E.C) { Assert-Same $script:E.Db $c "collection $c" }
    }
    It 'the states are shared across runs; the run fields live on the member; a reopen gets its old state back' {
        $db = $script:E.Db
        $rows = [long](& $db.Seam 'SELECT COUNT_BIG(*) FROM sidata.Finding' @{} 'scalar')
        $states = [long](& $db.Seam 'SELECT COUNT_BIG(*) FROM sidata.FindingState' @{} 'scalar')
        $why = ''
        if ($states -ge [long]($rows / 2)) {
            $pair = @(& $db.Seam "SELECT (SELECT s.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) AS J, (SELECT m.RunValues) AS RV FROM sidata.FindingStateMember AS m JOIN sidata.Finding AS f ON f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId JOIN sidata.FindingState AS s ON s.StateId = m.StateId WHERE f.RaSeq = 2 AND m.CollectionId IN ($($script:E.C[0]), $($script:E.C[1])) ORDER BY m.CollectionId" @{} 'reader' | ForEach-Object { $_ })
            $why = ($pair | ForEach-Object { [string]$_['J'] + ' RV=' + [string]$_['RV'] }) -join "`n"
        }
        $states | Should -BeLessThan ([long]($rows / 2)) -Because ("unchanged findings share one state over the runs`n" + $why)
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE RunValues LIKE N'%_BilledSize%'" @{} 'scalar') | Should -BeGreaterThan 0
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingState WHERE DetailJson LIKE N'%""CollectionTime"":""2026%'" @{} 'scalar') | Should -BeGreaterThan 0 -Because 'a document naming a key twice keeps its fields as they are'
        # the reopened findings (gone in c2, back in c3): their state in c3 is the one they had in c1
        $reopen = [long](& $db.Seam @"
SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m3
JOIN sidata.Finding AS f ON f.CollectionId = m3.CollectionId AND f.FindingId = m3.FindingId
WHERE m3.CollectionId = $($script:E.C[2]) AND f.RaSeq % 38 = 19
  AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m1 WHERE m1.CollectionId = $($script:E.C[0]) AND m1.StateId = m3.StateId)
  AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m2 WHERE m2.CollectionId = $($script:E.C[1]) AND m2.StateId = m3.StateId)
"@ @{} 'scalar')
        $reopen | Should -BeGreaterThan 0
    }
    It 'the change set is exact: per state, the counts of the two memberships' {
        $db = $script:E.Db; $c2 = $script:E.C[1]; $c1 = $script:E.C[0]
        $bad = [long](& $db.Seam @"
SELECT COUNT_BIG(*) FROM (
  SELECT COALESCE(a.StateId, b.StateId) AS StateId, ISNULL(a.N, 0) AS NPrev, ISNULL(b.N, 0) AS NNow
  FROM (SELECT StateId, COUNT(*) AS N FROM sidata.FindingStateMember WHERE CollectionId = $c1 GROUP BY StateId) AS a
  FULL JOIN (SELECT StateId, COUNT(*) AS N FROM sidata.FindingStateMember WHERE CollectionId = $c2 GROUP BY StateId) AS b ON b.StateId = a.StateId
  WHERE ISNULL(a.N, 0) <> ISNULL(b.N, 0)) AS w
FULL JOIN (SELECT * FROM sidata.FindingStateDelta WHERE CollectionId = $c2) AS d ON d.StateId = w.StateId AND d.NPrev = w.NPrev AND d.NNow = w.NNow
WHERE w.StateId IS NULL OR d.StateId IS NULL
"@ @{} 'scalar')
        $bad | Should -Be 0
        $hr = @(& $db.Seam "SELECT PrevCollectionId, Opened, Closed FROM sidata.HistoryRun WHERE CollectionId = $c2" @{} 'reader' | ForEach-Object { $_ })[0]
        [long]$hr['PrevCollectionId'] | Should -Be $c1
        [long]$hr['Opened'] | Should -BeGreaterThan 0; [long]$hr['Closed'] | Should -BeGreaterThan 0
    }
    It 'What changed from the change set equals the stored full build, both variants and the counts (c2 and c3)' {
        foreach ($c in $script:E.C[1], $script:E.C[2]) {
            $x = @(& $script:E.Db.Seam "SELECT Outcome, Differences FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'changes'" @{} 'reader' | ForEach-Object { $_ })
            $x.Count | Should -Be 1
            [string]$x[0]['Outcome'] | Should -Be 'same' -Because ($script:Lines -join "`n")
        }
        [string](@(& $script:E.Db.Seam "SELECT Outcome FROM sidata.HistoryCompare WHERE CollectionId = $($script:E.C[0]) AND Reader = N'changes'" @{} 'reader' | ForEach-Object { $_ })[0]['Outcome']) | Should -Be 'no-pair' -Because 'the oldest collection has no pair (#1478: said as such, never not-ready)'
        [long](& $script:E.Db.Seam "SELECT COUNT_BIG(*) FROM sidata.AssetChange WHERE CollectionId = $($script:E.C[1]) AND Change = N'unchanged'" @{} 'scalar') | Should -BeGreaterThan 0 -Because 'unchanged CIs were compared from the members, changed ones from the rows'
    }
    It 'the summary groups from the change set (changed groups computed again, the rest carried) equal the stored full build (c2 and c3)' {
        foreach ($c in $script:E.C[1], $script:E.C[2]) {
            $x = @(& $script:E.Db.Seam "SELECT Outcome, [Rows] FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'summary-groups'" @{} 'reader' | ForEach-Object { $_ })
            $x.Count | Should -Be 1
            [string]$x[0]['Outcome'] | Should -Be 'same' -Because ($script:Lines -join "`n")
            [long]$x[0]['Rows'] | Should -BeGreaterThan 0
        }
        ($script:Lines -join "`n") | Should -Match 'group row\(s\) computed again, the rest carried'
    }
    It '#1468 the build from the changes of the statement of before (the oracle from git) gives the same answer as now, against the rows the two-level statement stored (c2 and c3)' {
        . (Join-Path $script:Root 'tests\pester\_SISummaryGroupsOracle.ps1')
        $oracle = Get-SISummaryGroupsOracle -SolutionRoot $script:Root
        $plan = Get-SISummaryGroupingPlan
        $oracle.Plan.Hash | Should -Be $plan.Hash
        $now = Get-SISummaryGroupingSqlText -Plan $plan -Groupings @($plan.Groupings) -Changes
        foreach ($c in $script:E.C[1], $script:E.C[2]) {
            $prev = [string](& $script:E.Db.Seam "SELECT PrevCollectionId FROM sidata.HistoryRun WHERE CollectionId = $c" @{} 'scalar')
            $p = @{ CollectionId = [int]$c; Prev = $prev; Hash = [string]$plan.Hash }
            $o = @(& $script:E.Db.Seam $oracle.Changes $p 'reader' | ForEach-Object { $_ })[0]
            $n = @(& $script:E.Db.Seam $now $p 'reader' | ForEach-Object { $_ })[0]
            [long]$o['Differences'] | Should -Be 0 -Because "collection ${c}: the statement of before, built from the changes, equals every stored row (every column, byte for byte) -- $($o['Detail'])"
            [long]$n['Differences'] | Should -Be 0 -Because "collection $c (now) -- $($n['Detail'])"
            foreach ($k in 'Rows', 'Recomputed') { [long]$n[$k] | Should -Be ([long]$o[$k]) -Because "collection $c $k" }
            [long]$n['Rows'] | Should -BeGreaterThan 0
        }
    }
    It '#1474 the build from the changes of the statement just before the variants were folded (git 46ce8e2bf) answers exactly as now (c2 and c3)' {
        . (Join-Path $script:Root 'tests\pester\_SISummaryGroupsOracle.ps1')
        $fold = Get-SISummaryGroupsOracle -SolutionRoot $script:Root -Base $script:SISummaryGroupsFoldBase
        $plan = Get-SISummaryGroupingPlan
        $fold.Plan.Hash | Should -Be $plan.Hash
        $now = Get-SISummaryGroupingSqlText -Plan $plan -Groupings @($plan.Groupings) -Changes
        foreach ($c in $script:E.C[1], $script:E.C[2]) {
            $prev = [string](& $script:E.Db.Seam "SELECT PrevCollectionId FROM sidata.HistoryRun WHERE CollectionId = $c" @{} 'scalar')
            $p = @{ CollectionId = [int]$c; Prev = $prev; Hash = [string]$plan.Hash }
            $o = @(& $script:E.Db.Seam $fold.Changes $p 'reader' | ForEach-Object { $_ })[0]
            $n = @(& $script:E.Db.Seam $now $p 'reader' | ForEach-Object { $_ })[0]
            [long]$n['Differences'] | Should -Be 0 -Because "collection $c (now) -- $($n['Detail'])"
            foreach ($k in 'Rows', 'Differences', 'Recomputed') { [long]$n[$k] | Should -Be ([long]$o[$k]) -Because "collection $c $k (folded vs before)" }
            [string]$n['Detail'] | Should -BeExactly ([string]$o['Detail'])
        }
    }
    It '#1478 (D) a stored summary group that is wrong is found by the build from the changes (a WARNING) and BUILT AGAIN IN FULL at once; the history stays verified' {
        $db = $script:E.Db; $c3 = $script:E.C[2]
        $right = [long](& $db.Seam "SELECT SUM(CONVERT(bigint, Findings)) FROM sidata.SummaryGroup WHERE CollectionId = $c3" @{} 'scalar')
        $null = & $db.Seam "UPDATE TOP (1) sidata.SummaryGroup SET Findings = Findings + 1 WHERE CollectionId = $c3; UPDATE sidata.HistoryRun SET State = N'written' WHERE CollectionId = $c3;" @{} 'nonquery'
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $r.Differences | Should -BeGreaterThan 0
        (@(Get-SIDataHistoryWarningText -Result $r) -join ' ') | Should -Match 'summary groups'
        # never a wrong aggregate kept: built again in full from the rows, then checked again the same
        [long](& $db.Seam "SELECT SUM(CONVERT(bigint, Findings)) FROM sidata.SummaryGroup WHERE CollectionId = $c3" @{} 'scalar') | Should -Be $right -Because ($lines -join "`n")
        [string](& $db.Seam "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c3 AND Reader = N'summary-groups' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same'
        ($lines -join "`n") | Should -Match 'built again in full'
        # the history's own state is the row compare's: never 'differs' by an aggregate
        [string](& $db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar') | Should -Be 'verified'
        $r2 = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r2.Differences | Should -Be 0
    }
    It 'a second run with nothing moved writes nothing again' {
        $before = [long](& $script:E.Db.Seam 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar')
        $r = Invoke-SIDataHistory -Invoke $script:E.Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 37 -Days 0
        $r.Written | Should -Be 0; $r.Differences | Should -Be 0
        [long](& $script:E.Db.Seam 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar') | Should -Be $before
    }
    It 'a FULL build: the collection rewritten after its history (its marks moved) is written again and verified' {
        $db = $script:E.Db; $c3 = $script:E.C[2]
        # (the marks are DATETIME2(0): a second apart from the builds before and after, so the build is pending and the rebuild newer)
        Start-Sleep -Milliseconds 1100
        $null = & $db.Seam "UPDATE sidata.Finding SET Title = Title + N' (fixed text)' WHERE CollectionId = $c3 AND RaSeq % 5 = 0; UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId = $c3;" @{} 'nonquery'
        Start-Sleep -Milliseconds 1100
        # the data sync's What changed and summary groups build the collection again first (its derive moved), as in a run
        $fl = New-Object System.Collections.Generic.List[string]
        $null = Invoke-SIDataChanges -Invoke $db.Seam -Log { param($l, $m) $fl.Add("$l $m") }.GetNewClosure() -BudgetSeconds 100000
        $null = Invoke-SIDataSummaryGroups -Invoke $db.Seam -Log { param($l, $m) $fl.Add("$l $m") }.GetNewClosure() -BudgetSeconds 100000 -Keep 5
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $fl.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $why = ($fl -join "`n") + "`n" + (@($r.Differing) | ConvertTo-Json -Depth 3 -Compress)
        $r.Written | Should -Be 1 -Because $why; $r.Verified | Should -Be 1 -Because $why; $r.Differences | Should -Be 0 -Because $why
        Assert-Same $db $c3 'after the full build'
    }
    It '#1445 the step says where it is: collection i of n, writing then comparing, ranges and findings done, the last at its total' {
        $db = $script:E.Db; $c3 = $script:E.C[2]
        $n3 = [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c3" @{} 'scalar')
        $null = & $db.Seam "UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId = $c3;" @{} 'nonquery'
        $null = Invoke-SIDataChanges -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000
        $null = Invoke-SIDataSummaryGroups -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5
        $seen = New-Object System.Collections.Generic.List[object]
        $rec = { param($ph, $d, $t) $seen.Add([pscustomobject]@{ P = [string]$ph; D = [long]$d; T = [long]$t }) }.GetNewClosure()
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0 -OnProgress $rec
        $r.Written | Should -Be 1; $r.Differences | Should -Be 0
        $seen.Count | Should -BeGreaterOrEqual 3
        $seen[0].P | Should -Match '^finding history: collection 3 of 3 -- writing, 0 range\(s\), 0 of '
        @($seen | Where-Object { $_.P -match ' -- comparing, 0 range\(s\), 0 of ' }).Count | Should -Be 1
        $seen[-1].P | Should -Match '^finding history: collection 3 of 3 -- compared, '
        $seen[-1].D | Should -Be $n3; $seen[-1].T | Should -Be $n3
        [long]([regex]::Match($seen[-1].P, ', ([0-9,.]+) range').Groups[1].Value -replace '[^0-9]', '') | Should -BeGreaterThan 1 -Because 'ranges of 50 findings'
        # the done figure never goes back within a part
        foreach ($part in 'writing', 'comparing') { $d = @($seen | Where-Object { $_.P -match " -- $part," } | ForEach-Object { $_.D }); for ($k = 1; $k -lt $d.Count; $k++) { $d[$k] | Should -BeGreaterOrEqual $d[$k - 1] } }
        # the history the step wrote with -OnProgress is the same as without it
        Assert-Same $db $c3 'after the run with its progress'
    }
    It '#1445 WIRING: the data sync passes its own progress block (-OnProgress), and the block finds Write-SIStepProgress and the step''s seam by scope -- a progress record is written' {
        $sync = Get-Content -Raw (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1')
        $sync | Should -Match ([regex]::Escape("Invoke-SIDataHistory -Invoke `$Invoke -Mode ([string]`$hmRead.Mode) -Log `$Log -OnProgress `$histProgress"))
        # the data sync's block, word for word (its assignment in SI-DataSync.ps1)
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($sync, [ref]$null, [ref]$null)
        $as = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$histProgress' }, $true))
        $as.Count | Should -Be 1
        $blockText = $as[0].Right.Extent.Text.Trim()
        $blockText | Should -Match '^\{'
        $db = $script:E.Db; $c3 = $script:E.C[2]
        $null = & $db.Seam "UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId = $c3;" @{} 'nonquery'
        $null = Invoke-SIDataChanges -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000
        $null = Invoke-SIDataSummaryGroups -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5
        $wrote = New-Object System.Collections.Generic.List[object]
        $before = $env:CONTAINER_APP_JOB_EXECUTION_NAME
        $env:CONTAINER_APP_JOB_EXECUTION_NAME = 'caj-si-asset-datasync-wire1'
        try {
            # as the data sync runs it: SI-StepPhase.ps1 loaded INSIDE the sync's function, its seam in $phaseInvoke there, the
            # block called from inside the history step (whose own range loops call it again from deeper scopes)
            function Invoke-AsTheSync {
                param($Db, $Rec)
                . (Join-Path $script:Root 'engine\_shared\SI-StepPhase.ps1')
                $phaseInvoke = { param($Sql, $Params, $Mode) if ([string]$Sql -match 'cfg\.StepProgress') { $Rec.Add([pscustomobject]@{ Phase = [string]$Params['Phase']; Done = $Params['Done']; Total = $Params['Total']; Job = [string]$Params['Job'] }) } }.GetNewClosure()
                $histProgress = [scriptblock]::Create($blockText.Substring(1, $blockText.Length - 2))
                Invoke-SIDataHistory -Invoke $Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0 -OnProgress $histProgress
            }
            $r = Invoke-AsTheSync -Db $db -Rec $wrote
        } finally { $env:CONTAINER_APP_JOB_EXECUTION_NAME = $before }
        $r.Written | Should -Be 1
        $wrote.Count | Should -BeGreaterOrEqual 3 -Because 'the record is written at each part''s start and end'
        @($wrote | Where-Object { $_.Job -ne 'asset-datasync' }).Count | Should -Be 0
        $wrote[0].Phase | Should -Match '^finding history: collection 3 of 3 -- writing, '
        $wrote[-1].Phase | Should -Match ' -- compared, '
    }
    It '#1477 a resumed write''s progress starts from the findings already written, not from 0' {
        $e = New-Estate
        $db = $e.Db; $inner = $db.Seam
        $state = @{ N = 0 }
        $breaking = { param($Sql, $Params, $Mode) if ([string]$Sql -match 'INSERT sidata\.FindingStateMember') { $state.N++; if ($state.N -eq 4) { throw 'the connection was lost (test)' } }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $null = Invoke-SIDataHistory -Invoke $breaking -Mode 'on' -Log $script:Quiet -FirstSize 29 -Days 0
        $cw = [long](& $inner "SELECT CollectionId FROM sidata.HistoryRun WHERE State = N'writing'" @{} 'scalar')
        $had = [long](& $inner "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $cw" @{} 'scalar')
        $had | Should -BeGreaterThan 0
        $seen = New-Object System.Collections.Generic.List[object]
        $rec = { param($ph, $d, $t) $seen.Add([pscustomobject]@{ P = [string]$ph; D = [long]$d; T = [long]$t }) }.GetNewClosure()
        $r = Invoke-SIDataHistory -Invoke $inner -Mode 'on' -Log $script:Quiet -FirstSize 29 -Days 0 -OnProgress $rec
        $r.Status | Should -Be 'ok'
        $w0 = @($seen | Where-Object { $_.P -match ' -- writing, ' })
        $w0[0].D | Should -Be $had -Because 'the resumed write starts at what was already written'
        # the resumed collection's own records (a collection written after it starts at 0, as it must)
        $nth = ([regex]::Match($w0[0].P, 'collection (\d+) of')).Groups[1].Value
        $w = @($w0 | Where-Object { $_.P -match "collection $nth of" })
        foreach ($x in $w) { $x.D | Should -BeGreaterOrEqual $had }
        @($seen | Where-Object { $_.P -match ' -- compared, ' })[0].D | Should -Be ([long](& $inner "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $cw" @{} 'scalar'))
    }
    It 'a forced difference is found and said (ids and column names, never a value); the stored rows stay what is served' {
        $db = $script:E.Db; $c2 = $script:E.C[1]
        $sid = [long](& $db.Seam "SELECT TOP (1) m.StateId FROM sidata.FindingStateMember AS m WHERE m.CollectionId = $c2 AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = m.StateId AND o.CollectionId <> m.CollectionId) ORDER BY m.FindingId" @{} 'scalar')
        $null = & $db.Seam "UPDATE sidata.FindingState SET Title = N'secret value' WHERE StateId = $sid; UPDATE sidata.HistoryRun SET State = N'written' WHERE CollectionId = $c2;" @{} 'nonquery'
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r.Differences | Should -BeGreaterThan 0
        [string](& $db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c2" @{} 'scalar') | Should -Be 'differs'
        $w = @(Get-SIDataHistoryWarningText -Result $r)
        $w.Count | Should -BeGreaterThan 0
        # moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand (the sample is part of the on-demand full compare: -FullCompare 'on')
        # (the reconciliation says WHAT differs -- counts / checksum -- and that the full compare names the columns on demand)
        ($w -join ' ') | Should -Match 'reconciliation \(counts and content checksums\) differs'
        ($w -join ' ') | Should -Not -Match 'secret value'
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c2 AND Title = N'secret value'" @{} 'scalar') | Should -Be 0 -Because 'the stored rows are untouched'
        # the next run writes it again (a differing collection is never a base) and it is the same again
        $r2 = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r2.Differences | Should -Be 0
        [string](& $db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c2" @{} 'scalar') | Should -Be 'verified'
    }
    It 'retention: a collection whose rows are gone leaves the history; the states only it held go, shared ones stay' {
        $db = $script:E.Db; $c1 = $script:E.C[0]
        $only = [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingState AS s WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = s.StateId AND m.CollectionId <> $c1)" @{} 'scalar')
        $only | Should -BeGreaterThan 0
        $total = [long](& $db.Seam 'SELECT COUNT_BIG(*) FROM sidata.FindingState' @{} 'scalar')
        $null = & $db.Seam "DELETE FROM sidata.Finding WHERE CollectionId = $c1; UPDATE sidata.Collection SET RetiredAt = SYSUTCDATETIME() WHERE CollectionId = $c1;" @{} 'nonquery'
        # 3.1.67 HIST-NEWEST-1 (review A H1): a run removes no history of another collection -- it counts it; idle time removes it
        $rr = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $rr.RetireLeft | Should -Be 1
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c1" @{} 'scalar') | Should -BeGreaterThan 0 -Because 'the run leaves it to idle time'
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0 -OutsideRun
        $r.Status | Should -Be 'ok'
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c1" @{} 'scalar') | Should -Be 0
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE CollectionId = $c1" @{} 'scalar') | Should -Be 0
        [long](& $db.Seam 'SELECT COUNT_BIG(*) FROM sidata.FindingState' @{} 'scalar') | Should -Be ($total - $only)
        foreach ($c in $script:E.C[1], $script:E.C[2]) { Assert-Same $db $c "collection $c after the retention" }
    }
    It '3.1.67 HIST-NEWEST-1: THE RUN writes the newest only and deletes no history of another collection (every statement captured); an incomplete history is RETIRED (marked, never filled or written again); IDLE TIME removes everything beyond the newest + 2; the complete ones stay byte-identical; the readers read only complete collections' {
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistoryServe.ps1')
        $e = New-Estate
        $db = $e.Db; $s = $db.Seam
        $r0 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r0.Verified | Should -Be 3
        $c0 = $e.C[0]; $c1 = $e.C[1]; $c2 = $e.C[2]
        # a fourth collection (the newest); the oldest leaves the collection store (rows removed, marked) with its history VERIFIED --
        # before 3.1.67 kept "frozen" for SI_Data_HistoryDays (30); c1's history: a write by an EARLIER release that stopped part way
        $c3 = [long](& $s $script:Seed @{ When = '2026-11-23T03:00:00'; Side = '3' } 'scalar')
        $null = & $s "DELETE FROM sidata.Finding WHERE CollectionId = $c0; UPDATE sidata.Collection SET RetiredAt = SYSUTCDATETIME() WHERE CollectionId = $c0; UPDATE sidata.HistoryRun SET State = N'writing', ColumnSet = 'an-old-release' WHERE CollectionId = $c1;" @{} 'nonquery'
        $mem = { param($c) [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c" @{} 'scalar') }
        $m0 = & $mem $c0; $m1 = & $mem $c1
        $m0 | Should -BeGreaterThan 0; $m1 | Should -BeGreaterThan 0
        $m2 = "SELECT m.*, CONVERT(varchar(64), st.StateHash, 2) AS H FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE m.CollectionId = $c2"
        $before2 = Get-Rows $db $m2
        $runSql = "SELECT State, Members, ColumnSet, SumStored, SumHistory, VerifyRows FROM sidata.HistoryRun WHERE CollectionId = $c2"
        $run2 = Get-Rows $db $runSql
        $stored1 = [long](& $s "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c1" @{} 'scalar')
        # THE RUN (the data sync: -Part newest; the history window not given = the product's, always 0), every statement captured
        $cap = New-Object System.Collections.Generic.List[object]
        $inner = $s
        $spy = { param($Sql, $Params, $Mode) $cap.Add([pscustomobject]@{ Sql = [string]$Sql; P = $Params }); & $inner $Sql $Params $Mode }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $spy -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddHours(1))
        $why = $lines -join "`n"
        $r.Status | Should -Be 'ok' -Because $why
        $r.Written | Should -Be 1 -Because "the run writes the newest collection only`n$why"
        $r.Retired | Should -Be 1 -Because $why
        $r.RetireLeft | Should -Be 2 -Because "c0 (no longer kept) and c1 (retired) are left to idle time`n$why"
        @($lines | Where-Object { $_ -match '^INFO history     : the collection of 2026-11-21 03:00 UTC: its history is incomplete -- its write by an earlier release stopped part way and never finished -- so it is retired, never filled or written again' }).Count | Should -Be 1 -Because $why
        $why | Should -Not -Match 'written again in full'
        # NO statement of the run deletes history rows of any collection but the newest (the newest one's own rewrite: its members,
        # change set and run row, and the walk of the states no member refers to any more)
        $hist = 'sidata\.(FindingStateMember|FindingStateDelta|HistoryRun|HistoryCompare)\b'
        # 3.1.68 (review A M-A): and no walk of every finding state in the run -- the newest one's first write removed no member
        @($cap | Where-Object { $_.Sql -match 'FROM sidata\.FindingState AS s WHERE s\.StateId >' }).Count | Should -Be 0 -Because 'the run never walks sidata.FindingState'
        $bad = @($cap | Where-Object { $_.Sql -match ('(DELETE|TRUNCATE)[^;]*' + $hist) } | Where-Object {
            $ids = @(); foreach ($k in 'C', 'CollectionId') { if ($_.P -and $_.P.ContainsKey($k)) { $ids += [string]$_.P[$k] } }
            -not ($ids -contains [string]$c3) })
        $bad.Count | Should -Be 0 -Because ("the run deleted history of another collection:`n" + (@($bad | Select-Object -First 2 | ForEach-Object { $_.Sql.Substring(0, [Math]::Min(300, $_.Sql.Length)) }) -join "`n"))
        @($cap | Where-Object { $_.Sql -match 'TRUNCATE TABLE' }).Count | Should -Be 0
        (& $mem $c0) | Should -Be $m0 -Because 'the run removes nothing of the collection no longer kept'
        (& $mem $c1) | Should -Be $m1 -Because 'the run only marks the incomplete one'
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c1" @{} 'scalar') | Should -Be 'retired'
        # the complete older one: BYTE-IDENTICAL; the newest verified; both read back exactly as stored
        $after2 = Get-Rows $db $m2
        (Compare-Object -ReferenceObject @($before2) -DifferenceObject @($after2) -CaseSensitive | Measure-Object).Count | Should -Be 0 -Because 'collection c2''s history is byte-identical'
        $run2b = Get-Rows $db $runSql
        (Compare-Object -ReferenceObject @($run2) -DifferenceObject @($run2b) -CaseSensitive | Measure-Object).Count | Should -Be 0
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar') | Should -Be 'verified'
        foreach ($c in $c2, $c3) { Assert-Same $db $c "kept complete collection $c" }
        # THE READERS: only complete, verified collections are served; the retired one reads its stored rows, every row
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $sv = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log $script:Quiet -Indexes $idx
        @($sv.Served) | Should -Not -Contain $c1
        @($sv.Served) | Should -Not -Contain $c0
        @($sv.Served) | Should -Contain $c3
        [int](& $s "SELECT COUNT(*) FROM sidata.FindingHistoryServes($c1)" @{} 'scalar') | Should -Be 0
        [int](& $s "SELECT CONVERT(int, FromHistory) FROM sidata.FindingSourceOf($c1)" @{} 'scalar') | Should -Be 0
        (Get-Rows $db "SELECT * FROM sidata.vFinding WHERE CollectionId = $c1").Count | Should -Be $stored1 -Because 'the retired history''s collection is read from its stored rows, every row'
        # IDLE TIME (the bounded window, -OutsideRun): everything beyond the newest + 2 leaves -- writes nothing
        $li = New-Object System.Collections.Generic.List[string]
        $ri = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $li.Add("$l $m") }.GetNewClosure() -FirstSize 50 -OutsideRun
        $wi = $li -join "`n"
        $ri.Status | Should -Be 'ok' -Because $wi
        $ri.Written | Should -Be 0 -Because $wi
        $wi | Should -Match 'history     : retire -- 2 collection\(s\) left the history'
        (& $mem $c0) | Should -Be 0; (& $mem $c1) | Should -Be 0
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE CollectionId = $c0" @{} 'scalar') | Should -Be 0
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c1" @{} 'scalar') | Should -Be 'retired' -Because 'its marker stays while it is kept: never written again'
        @(& $s 'SELECT DISTINCT CollectionId FROM sidata.FindingStateMember ORDER BY CollectionId' @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [long]$_['CollectionId'] }) | Should -Be @($c2, $c3)
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingState AS x WHERE x.StateId = m.StateId)' @{} 'scalar') | Should -Be 0 -Because 'no state a kept collection holds was removed'
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingState AS x WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = x.StateId)' @{} 'scalar') | Should -Be 0 -Because 'no state is left that no collection holds'
        $after2i = Get-Rows $db $m2
        (Compare-Object -ReferenceObject @($before2) -DifferenceObject @($after2i) -CaseSensitive | Measure-Object).Count | Should -Be 0
        foreach ($c in $c2, $c3) { Assert-Same $db $c "kept complete collection $c after the idle retire" }
        # NEVER rewritten: neither the next run nor idle time writes it
        $r2 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddHours(1))
        $r2.Written | Should -Be 0; $r2.Retired | Should -Be 0; $r2.RetireLeft | Should -Be 0
        (Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -OutsideRun).Written | Should -Be 0
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c1" @{} 'scalar') | Should -Be 'retired'
        # once c1 leaves the collection store, idle time takes its marker too
        $null = & $s "DELETE FROM sidata.Finding WHERE CollectionId = $c1; UPDATE sidata.Collection SET RetiredAt = SYSUTCDATETIME() WHERE CollectionId = $c1;" @{} 'nonquery'
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -OutsideRun
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE CollectionId = $c1" @{} 'scalar') | Should -Be 0
    }
    It '3.1.67 HIST-NEWEST-1, MANY OVER THE LIMIT (internal: 18 in the history, 7 incomplete): the run removes NOTHING and only counts; idle time removes them collection after collection and YIELDS AT ONCE when a run takes the install''s lock (resumed after); the updater''s path never retires; the kept three stay byte-identical' {
        $e = New-Estate
        $db = $e.Db; $s = $db.Seam
        $all = @($e.C)
        foreach ($k in 3..8) { $all += [long](& $s $script:Seed @{ When = ('2026-11-{0:00}T03:00:00' -f (20 + $k)); Side = [string](($k % 3) + 1) } 'scalar') }
        $r0 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 200 -Days 0
        $r0.Verified | Should -Be 9
        $old = @($all[0..5]); $kept = @($all[6..8])
        $null = & $s ("DELETE FROM sidata.Finding WHERE CollectionId IN ({0}); UPDATE sidata.Collection SET RetiredAt = SYSUTCDATETIME() WHERE CollectionId IN ({0}); UPDATE sidata.HistoryRun SET ColumnSet = 'fill-failed' WHERE CollectionId IN ({1});" -f ($old -join ','), (@($old[0], $old[2], $old[4]) -join ',')) @{} 'nonquery'
        $oldMembers = { [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId IN ({0})" -f ($old -join ',')) @{} 'scalar') }
        $oldLeft = { [long](& $s ("SELECT COUNT(DISTINCT CollectionId) FROM sidata.FindingStateMember WHERE CollectionId IN ({0})" -f ($old -join ',')) @{} 'scalar') }
        $mAll = & $oldMembers
        $keptSql = "SELECT m.*, CONVERT(varchar(64), st.StateHash, 2) AS H FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE m.CollectionId IN ($($kept -join ','))"
        $before = Get-Rows $db $keptSql
        # THE RUN: counts, removes nothing
        $r1 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 200 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddHours(1))
        $r1.Status | Should -Be 'ok'
        $r1.Written | Should -Be 0
        $r1.RetireLeft | Should -Be 6
        (& $oldMembers) | Should -Be $mAll -Because 'a run removes no history of another collection'
        # THE UPDATER'S PATH (-NoRetire; the update's partition step passes it): removes nothing either
        $ru = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 200 -OutsideRun -NoRetire
        $ru.Written | Should -Be 0
        (& $oldMembers) | Should -Be $mAll -Because 'the updater never retires'
        $pm = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\pro-settings\SI-ProPartitionMove.ps1')
        $pm | Should -Match ([regex]::Escape('-NoRetire:(-not $Retire)'))
        $pm | Should -Match ([regex]::Escape('-FirstSize $FirstSize -NoRetire:$NoRetire'))
        $ud = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'container\updater\_shared\SI-UpdaterDatabase.ps1')
        $ud | Should -Match ([regex]::Escape("`$siHkRetire['Retire'] = `$false"))
        $ud | Should -Match ([regex]::Escape('-Compress $false @siHkRetire'))
        # IDLE TIME, and a pipeline run takes the install's lock after two collections: the retire YIELDS (at the next question)
        $null = & $s "IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg'); IF OBJECT_ID(N'cfg.PipelineLock') IS NULL CREATE TABLE cfg.PipelineLock (LockId NVARCHAR(32) NOT NULL PRIMARY KEY, Holder NVARCHAR(128) NULL, What NVARCHAR(200) NULL, FlowRunId NVARCHAR(64) NULL, AcquiredUtc DATETIME2(0) NULL, HeartbeatUtc DATETIME2(0) NULL); IF NOT EXISTS (SELECT 1 FROM cfg.PipelineLock WHERE LockId = N'install') INSERT cfg.PipelineLock (LockId) VALUES (N'install');" @{} 'nonquery'
        $runLock = "UPDATE cfg.PipelineLock SET Holder = N'flow:daily:run-1', What = N'the daily run', FlowRunId = N'run-1', HeartbeatUtc = SYSUTCDATETIME() WHERE LockId = N'install';"
        $contract = Get-SIDataHistoryContract; $everyWas = $contract.StopEverySeconds
        $n = @{ D = 0 }
        $inner = $s
        try {
            $contract.StopEverySeconds = 0
            $l1 = New-Object System.Collections.Generic.List[string]
            # the run takes the lock the moment the second collection has left (its line said)
            $logTake = { param($l, $m) $l1.Add("$l $m"); if ([string]$m -match '^history     : retire -- the collection of .* member\(s\) removed in .* rows/s') { $n.D++; if ($n.D -eq 2) { $null = & $inner $runLock @{} 'nonquery' } } }.GetNewClosure()
            $w1 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $logTake -FirstSize 200 -OutsideRun
            $t1 = $l1 -join "`n"
            $w1.Status | Should -Be 'progress' -Because $t1
            $t1 | Should -Match 'stopped \(a pipeline run holds the install''s lock\)'
            (& $oldLeft) | Should -Be 4 -Because "two left before the run took the lock, the rest waits`n$t1"
            $w1.RetireLeft | Should -Be 4
            # the run ends (its lock released): the next idle pass goes on and finishes
            $null = & $s "UPDATE cfg.PipelineLock SET Holder = NULL, FlowRunId = NULL, HeartbeatUtc = NULL WHERE LockId = N'install';" @{} 'nonquery'
            $l2 = New-Object System.Collections.Generic.List[string]
            $w2 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $l2.Add("$l $m") }.GetNewClosure() -FirstSize 200 -OutsideRun
            $w2.Status | Should -Be 'ok' -Because ($l2 -join "`n")
            @($l2 | Where-Object { $_ -match 'history     : retire -- the collection of .* member\(s\) removed in .* rows/s' }).Count | Should -Be 4 -Because ($l2 -join "`n")
        } finally { $contract.StopEverySeconds = $everyWas }
        (& $oldMembers) | Should -Be 0
        [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE CollectionId IN ({0})" -f ($old -join ',')) @{} 'scalar') | Should -Be 0
        (Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 200 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddHours(1))).RetireLeft | Should -Be 0
        $after = Get-Rows $db $keptSql
        $after.Count | Should -Be $before.Count
        (Compare-Object -ReferenceObject @($before) -DifferenceObject @($after) -CaseSensitive | Measure-Object).Count | Should -Be 0 -Because 'the kept collections'' history is byte-identical'
        foreach ($c in $kept) { Assert-Same $db $c "kept collection $c" }
        @(& $s 'SELECT DISTINCT CollectionId FROM sidata.FindingStateMember ORDER BY CollectionId' @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [long]$_['CollectionId'] }) | Should -Be $kept
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingState AS x WHERE x.StateId = m.StateId)' @{} 'scalar') | Should -Be 0
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingState AS x WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = x.StateId)' @{} 'scalar') | Should -Be 0
    }
    It '3.1.67 HIST-NEWEST-1, THE IDLE RETIRE AT SIZE: 2 collections x 500,000 members + 200,000 states beyond the limit leave continuously in batches, a stop between batches leaves the rest for the next pass, the kept three untouched -- rows/s measured' {
        $e = New-Estate
        $db = $e.Db; $s = $db.Seam
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 200 -Days 0
        $keptSql = "SELECT m.*, CONVERT(varchar(64), st.StateHash, 2) AS H FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE m.CollectionId IN ($($e.C -join ','))"
        $before = Get-Rows $db $keptSql
        $states0 = [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingState' @{} 'scalar')
        # two old collections, retired from the store, whose (verified) histories are big: synthetic members and states
        $gen = [Diagnostics.Stopwatch]::StartNew()
        $ids = @()
        foreach ($d in '2026-10-01T03:00:00', '2026-10-02T03:00:00') { $ids += [long](& $s "INSERT sidata.Collection (CollectionTime, Kind, Status, RetiredAt) VALUES (CONVERT(datetime2(3), @T), 'Detailed', 'Complete', SYSUTCDATETIME()); SELECT CONVERT(bigint, SCOPE_IDENTITY());" @{ T = $d } 'scalar') }
        $null = & $s @"
SET NOCOUNT ON;
;WITH n AS (SELECT TOP (200000) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT sidata.FindingState (HomeCollectionId, StateHash, KeyHash, FirstCollectionId, LastCollectionId)
SELECT $($ids[0]), HASHBYTES('SHA2_256', CONCAT(N'state-', i)), HASHBYTES('SHA2_256', CONCAT(N'key-', i)), $($ids[0]), $($ids[1]) FROM n;
"@ @{} 'nonquery'
        $s0 = [long](& $s "SELECT MIN(StateId) FROM sidata.FindingState WHERE HomeCollectionId = $($ids[0])" @{} 'scalar')
        foreach ($c in $ids) {
            $null = & $s @"
SET NOCOUNT ON;
;WITH n AS (SELECT TOP (500000) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT sidata.FindingStateMember (CollectionId, FindingId, StateId, KeyHash)
SELECT $c, 10000000 + i, $s0 + (i % 200000), HASHBYTES('SHA2_256', CONCAT(N'key-', i % 200000)) FROM n;
INSERT sidata.HistoryRun (CollectionId, State, Members, ColumnSet) VALUES ($c, N'verified', 500000, N'x');
"@ @{} 'nonquery'
        }
        Write-Host ('  [{0:HH:mm:ss}] retire at size: 1,000,000 members + 200,000 states made in {1:N1} s' -f [datetime]::UtcNow, $gen.Elapsed.TotalSeconds)
        [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId IN ({0})" -f ($ids -join ',')) @{} 'scalar') | Should -Be 1000000
        # (1) a pass stopped after a few batches: committed batches stay removed, the rest waits, said
        $k = @{ N = 0 }
        $stop = { $k.N++; if ($k.N -ge 4) { 'the window''s time is used (test)' } else { '' } }.GetNewClosure()
        $l1 = New-Object System.Collections.Generic.List[string]
        $p1 = Invoke-SIDataHistoryIdleRetire -Invoke $s -StopNow $stop -Log { param($l, $m) $l1.Add("$l $m") }.GetNewClosure()
        $p1.Stopped | Should -Not -BeNullOrEmpty -Because ($l1 -join "`n")
        $left1 = [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId IN ({0})" -f ($ids -join ',')) @{} 'scalar')
        $left1 | Should -BeGreaterThan 0
        $left1 | Should -BeLessThan 1000000
        ($l1 -join "`n") | Should -Match 'stopped \(the window''s time is used \(test\)\)'
        # (2) the next pass, never stopped: everything beyond the kept collections leaves, batch after batch -- measured
        $l2 = New-Object System.Collections.Generic.List[string]
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $p2 = Invoke-SIDataHistoryIdleRetire -Invoke $s -Log { param($l, $m) $l2.Add("$l $m") }.GetNewClosure()
        $sw.Stop()
        $p2.Stopped | Should -BeNullOrEmpty -Because ($l2 -join "`n")
        $p2.Collections | Should -Be 2
        [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId IN ({0})" -f ($ids -join ',')) @{} 'scalar') | Should -Be 0
        [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE CollectionId IN ({0})" -f ($ids -join ',')) @{} 'scalar') | Should -Be 0
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingState' @{} 'scalar') | Should -Be $states0 -Because 'every synthetic state left, every kept state stayed'
        foreach ($x in $l2) { Write-Host ('  ' + $x) }
        Write-Host ('[hist-retire] {0:N0} members + {1:N0} states removed in {2:N1} s = {3:N0} rows/s (members alone {4:N0}/s)' -f ($left1), $p2.States, $sw.Elapsed.TotalSeconds, (($left1 + $p2.States) / [Math]::Max(0.001, $sw.Elapsed.TotalSeconds)), ($left1 / [Math]::Max(0.001, $sw.Elapsed.TotalSeconds)))
        # the kept three: byte-identical, read back exactly as stored
        $after = Get-Rows $db $keptSql
        (Compare-Object -ReferenceObject @($before) -DifferenceObject @($after) -CaseSensitive | Measure-Object).Count | Should -Be 0
        foreach ($c in $e.C) { Assert-Same $db $c "kept collection $c" }
    }
    It 'a migration interrupted mid-way resumes from its mark and ends verified, every finding a member once' {
        $script:M = New-Estate
        $db = $script:M.Db; $inner = $db.Seam
        $state = @{ N = 0 }
        $breaking = { param($Sql, $Params, $Mode) if ([string]$Sql -match 'INSERT sidata\.FindingStateMember') { $state.N++; if ($state.N -eq 6) { throw 'the connection was lost (test)' } }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $r1 = Invoke-SIDataHistory -Invoke $breaking -Mode 'on' -Log $script:Quiet -FirstSize 29 -Days 0
        $r1.Status | Should -Be 'failed'
        $hr = @(& $inner "SELECT CollectionId, State, UptoFindingId FROM sidata.HistoryRun WHERE State = N'writing'" @{} 'reader' | ForEach-Object { $_ })
        $hr.Count | Should -Be 1
        [long]$hr[0]['UptoFindingId'] | Should -BeGreaterThan 0
        $lines = New-Object System.Collections.Generic.List[string]
        $r2 = Invoke-SIDataHistory -Invoke $inner -Mode 'on' -Log { param($l, $m) $lines.Add($m) }.GetNewClosure() -FirstSize 29 -Days 0
        $r2.Status | Should -Be 'ok'; $r2.Differences | Should -Be 0
        ($lines -join "`n") | Should -Match '\(resumed\)'
        @(& $inner "SELECT State FROM sidata.HistoryRun ORDER BY CollectionId" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['State'] }) | Should -Be @('verified', 'verified', 'verified')
        [long](& $inner 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember' @{} 'scalar') | Should -Be ([long](& $inner 'SELECT COUNT_BIG(*) FROM sidata.Finding' @{} 'scalar'))
        foreach ($c in $script:M.C) { Assert-Same $db $c "migrated collection $c" }
    }
    It '#1477 a range past the statement''s time limit (SQL -2) is cut and run again from its mark: the step ends verified, the same end state as an uninterrupted run, never failed' {
        $e = New-Estate
        $db = $e.Db; $inner = $db.Seam
        $cuts = @{ N = 0 }
        # every write or compare range of more than 40 findings runs past the limit (the bounded window's 120 s on a small database)
        $limited = {
            param($Sql, $Params, $Mode)
            if ($Params -and $Params.ContainsKey('After') -and $Params.ContainsKey('Upto') -and ([string]$Sql -match 'INSERT #h \(FindingId' -or [string]$Sql -match 'INTO #o FROM|CREATE TABLE #o') -and ([long]$Params['Upto'] - [long]$Params['After']) -gt 40) {
                $cuts.N++; $x = New-Object System.Exception 'Timeout expired.  The timeout period elapsed prior to completion of the operation (test)'; $x.Data['SISqlNumbers'] = @(-2); throw $x
            }
            & $inner $Sql $Params $Mode
        }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $limited -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 500 -Days 0
        $r.Status | Should -Be 'ok' -Because ($lines -join "`n")
        $r.Written | Should -Be 3; $r.Verified | Should -Be 3; $r.Differences | Should -Be 0
        $cuts.N | Should -BeGreaterThan 0
        ($lines -join "`n") | Should -Match 'ran past the statement''s time limit -- cut to'
        @(& $inner "SELECT State FROM sidata.HistoryRun ORDER BY CollectionId" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['State'] }) | Should -Be @('verified', 'verified', 'verified')
        [long](& $inner 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember' @{} 'scalar') | Should -Be ([long](& $inner 'SELECT COUNT_BIG(*) FROM sidata.Finding' @{} 'scalar'))
        foreach ($c in $e.C) { Assert-Same $db $c "collection $c, written in cut ranges" }
        # the same end state as an uninterrupted run on the same estate (states by content, members, the run rows' counts)
        $u = New-Estate
        $null = Invoke-SIDataHistory -Invoke $u.Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 500 -Days 0
        $fp = { param($s) [string](& $s "SELECT CONCAT((SELECT COUNT_BIG(*) FROM sidata.FindingState), N'|', (SELECT CHECKSUM_AGG(CHECKSUM(StateHash)) FROM sidata.FindingState), N'|', (SELECT CHECKSUM_AGG(CHECKSUM(m.FindingId, s.StateHash, m.KeyHash)) FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId), N'|', (SELECT STRING_AGG(CONCAT(State, N':', Members, N':', SumStored, N':', SumHistory), N',') WITHIN GROUP (ORDER BY CollectionId) FROM sidata.HistoryRun))" @{} 'scalar') }
        (& $fp $inner) | Should -BeExactly (& $fp $u.Db.Seam)
    }
    It '#1477 a single finding that cannot finish stops the step with its line; the collection stays at its mark (never failed) and the next step goes on from there' {
        $e = New-Estate
        $db = $e.Db; $inner = $db.Seam
        $st = @{ On = $true }
        $limited = {
            param($Sql, $Params, $Mode)
            if ($st.On -and $Params -and $Params.ContainsKey('After') -and [string]$Sql -match 'INSERT #h \(FindingId') {
                $x = New-Object System.Exception 'Timeout expired (test)'; $x.Data['SISqlNumbers'] = @(258); throw $x
            }
            & $inner $Sql $Params $Mode
        }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r1 = Invoke-SIDataHistory -Invoke $limited -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 64 -Days 0
        $r1.Status | Should -Be 'progress' -Because ($lines -join "`n")
        ($lines -join "`n") | Should -Match 'one finding \(after [0-9]+\) ran past the statement''s time limit'
        @(& $inner "SELECT State FROM sidata.HistoryRun" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['State'] }) | Should -Not -Contain 'failed'
        [string](& $inner "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $($e.C[0])" @{} 'scalar') | Should -Be 'writing'
        $st.On = $false
        $lines2 = New-Object System.Collections.Generic.List[string]
        $r2 = Invoke-SIDataHistory -Invoke $inner -Mode 'on' -Log { param($l, $m) $lines2.Add("$l $m") }.GetNewClosure() -FirstSize 64 -Days 0
        $r2.Status | Should -Be 'ok' -Because ($lines2 -join "`n"); $r2.Differences | Should -Be 0
        ($lines2 -join "`n") | Should -Match 'goes on from where an earlier step stopped'
        foreach ($c in $e.C) { Assert-Same $db $c "collection $c after the stop" }
    }
    It '#1477 the unfinished history of a collection no longer kept (left writing, or failed) is closed and said; a stuck row never holds the clean-up of unreferenced states back' {
        $e = New-Estate
        $db = $e.Db; $s = $db.Seam
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 500 -Days 0
        $c1 = $e.C[0]; $c2 = $e.C[1]
        # the oldest collection retired while its history was being written (as 126 at an install); the middle one retired 'failed'
        $null = & $s "UPDATE sidata.HistoryRun SET State = N'writing' WHERE CollectionId = $c1; UPDATE sidata.HistoryRun SET State = N'failed' WHERE CollectionId = $c2; UPDATE sidata.Collection SET RetiredAt = SYSUTCDATETIME() WHERE CollectionId IN ($c1, $c2);" @{} 'nonquery'
        # the guard: a 'writing' row of a RETIRED collection holds nothing back (states nobody refers to are there to go)
        $null = & $s "DELETE TOP (5) FROM sidata.FindingStateMember WHERE CollectionId = $($e.C[2]) AND StateId IN (SELECT s.StateId FROM sidata.FindingState AS s WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = s.StateId AND o.CollectionId <> $($e.C[2])));" @{} 'nonquery'
        $orph = [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingState AS s WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = s.StateId)' @{} 'scalar')
        $orph | Should -BeGreaterThan 0
        (Remove-SIDataHistoryOrphanStates -Invoke $s -UnlessWriting) | Should -Be $orph -Because 'the only writing row is of a retired collection'
        # a bounded window closes both, and says so -- 3.1.67 HIST-NEWEST-1 (review A H3): through the idle retire, one line each
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -OutsideRun -Days 0
        @($lines | Where-Object { $_ -match 'retire -- the collection of .* \(no longer kept\): [0-9,]+ member\(s\) removed' }).Count | Should -Be 2 -Because ($lines -join "`n")
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE CollectionId IN ($c1, $c2)" @{} 'scalar') | Should -Be 0
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId IN ($c1, $c2)" @{} 'scalar') | Should -Be 0
        # every member left still has its state, and the kept collection is as it was
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingState AS x WHERE x.StateId = m.StateId)' @{} 'scalar') | Should -Be 0
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $($e.C[2])" @{} 'scalar') | Should -Be 'verified'
        # a pending collection being written still holds the clean-up back, as before
        $null = & $s "UPDATE sidata.HistoryRun SET State = N'writing' WHERE CollectionId = $($e.C[2]); DELETE TOP (3) FROM sidata.FindingStateMember WHERE CollectionId = $($e.C[2]);" @{} 'nonquery'
        (Remove-SIDataHistoryOrphanStates -Invoke $s -UnlessWriting) | Should -Be 0
    }
    It '#1481 ONE MODEL ON: the compare covers the sampled CIs only; a member gone (counted against every finding) or a sampled state changed = the collection written again and compared in full in the same step, said and warned; served without the readers'' compare' {
        $e = New-Estate -Changes
        $db = $e.Db; $s = $db.Seam
        $on = [pscustomobject]@{ Mode = 'on'; On = $true; Source = 'test' }
        $lines = New-Object System.Collections.Generic.List[string]
        # moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand (the sample is part of the on-demand full compare: -FullCompare 'on')
        $r1 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0 -OneModel $on -FullCompare 'on'
        $r1.Status | Should -Be 'ok' -Because ($lines -join "`n"); $r1.Verified | Should -Be 3
        # the parts rotate oldest first (0, 1, 2) and the compare is recorded as the sample's, with fewer rows than the collection
        @(& $s 'SELECT RollSlot FROM sidata.HistoryRun ORDER BY CollectionId' @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [int]$_['RollSlot'] }) | Should -Be @(0, 1, 2)
        $cmp = @(& $s "SELECT CollectionId, [Rows] FROM sidata.HistoryCompare WHERE Reader = N'collection (sample)' ORDER BY CollectionId" @{} 'reader' | ForEach-Object { $_ })
        $cmp.Count | Should -Be 3
        foreach ($x in $cmp) { [long]$x['Rows'] | Should -BeLessThan ([long](& $s "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $($x['CollectionId'])" @{} 'scalar')) }
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE Reader = N'collection'" @{} 'scalar') | Should -Be 0 -Because 'no full compare ran'
        # (a) a member of a CI OUTSIDE the sample gone: the member count against every finding finds it
        $c3 = $e.C[2]; $slot3 = [int](& $s "SELECT RollSlot FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar')
        $outside = & $s "SELECT TOP (1) m.FindingId FROM sidata.FindingStateMember AS m JOIN sidata.Finding AS f ON f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId WHERE m.CollectionId = $c3 AND ($(Get-SIDataChangedSetSampleSql -Asset 'f.AssetKey')) = 0 ORDER BY m.FindingId" @{ Seed = [string]$c3; SamplePct = '10'; RollSlot = [string]$slot3 } 'scalar'
        $null -ne $outside | Should -BeTrue
        $null = & $s "DELETE FROM sidata.FindingStateMember WHERE CollectionId = $c3 AND FindingId = $outside; UPDATE sidata.HistoryRun SET State = N'written' WHERE CollectionId = $c3;" @{} 'nonquery'
        $lines.Clear()
        $r2 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0 -OneModel $on -FullCompare 'on'
        ($lines -join "`n") | Should -Match 'found [0-9,]+ difference\(s\) -- its history is written again in full and compared in full now'
        @($r2.Differing | Where-Object { $_.Reader -eq 'the collection (sample)' }).Count | Should -Be 1 -Because 'the sample''s difference stays a warning (the fix request)'
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar') | Should -Be 'verified'
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $c3 AND Reader = N'collection' AND Outcome = N'same'" @{} 'scalar') | Should -Be 1 -Because 'the full compare ran in the same step'
        Assert-Same $db $c3 'after the full rewrite'
        # (b) a state of a SAMPLED CI changed (only that collection holds it): found by the sample, written again in full
        $sid = & $s "SELECT TOP (1) m.StateId FROM sidata.FindingStateMember AS m JOIN sidata.Finding AS f ON f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId WHERE m.CollectionId = $c3 AND ($(Get-SIDataChangedSetSampleSql -Asset 'f.AssetKey')) = 1 AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS o WHERE o.StateId = m.StateId AND o.CollectionId <> m.CollectionId) ORDER BY m.FindingId" @{ Seed = [string]$c3; SamplePct = '10'; RollSlot = [string]$slot3 } 'scalar'
        $null -ne $sid | Should -BeTrue
        $null = & $s "UPDATE sidata.FindingState SET Title = CONCAT(Title, N' (changed)') WHERE StateId = $sid; UPDATE sidata.HistoryRun SET State = N'written' WHERE CollectionId = $c3;" @{} 'nonquery'
        $lines.Clear()
        $r3 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0 -OneModel $on -FullCompare 'on'
        ($lines -join "`n") | Should -Match 'its history is written again in full'
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar') | Should -Be 'verified'
        Assert-Same $db $c3 'after the second full rewrite'
        # moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' / 'if they block time' (RUN-WEIGHT-1) -- served because verified;
        # the readers are no longer compared in the run (no 'reader:' row)
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistoryServe.ps1')
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $sv = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log $script:Quiet -Indexes $idx -OneModel $on
        @($sv.Served).Count | Should -Be 3
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE Reader LIKE N'reader: %'" @{} 'scalar') | Should -Be 0
    }
    It '#1481 review: one model on -- a stray + a missing member outside the sample (they net to zero) are found; an older collection written again re-makes the NEXT collection''s change set; a wrong page copy is found by the readers'' sampled compare in the test (3.1.66: the run serves the verified)' {
        $e = New-Estate -Changes
        $db = $e.Db; $s = $db.Seam
        $on = [pscustomobject]@{ Mode = 'on'; On = $true; Source = 'test' }
        # moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand (the sample is part of the on-demand full compare: -FullCompare 'on')
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0 -OneModel $on -FullCompare 'on'
        $c2 = $e.C[1]; $c3 = $e.C[2]
        $slot2 = [int](& $s "SELECT RollSlot FROM sidata.HistoryRun WHERE CollectionId = $c2" @{} 'scalar')
        $outSql = "SELECT TOP (2) m.FindingId FROM sidata.FindingStateMember AS m JOIN sidata.Finding AS f ON f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId WHERE m.CollectionId = $c2 AND ($(Get-SIDataChangedSetSampleSql -Asset 'f.AssetKey')) = 0 ORDER BY m.FindingId"
        $out = @(@(& $s $outSql @{ Seed = [string]$c2; SamplePct = '10'; RollSlot = [string]$slot2 } 'reader') | ForEach-Object { $_ } | ForEach-Object { [long]$_['FindingId'] })
        $out.Count | Should -Be 2
        # (A1) on the MIDDLE collection: one member gone, one stray member (a FindingId that is not a finding) -- the count is unchanged
        $mcols = @(& $s "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'sidata.FindingStateMember')" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { '[{0}]' -f $_['N'] } | Where-Object { $_ -ne '[FindingId]' })
        $mc = $mcols -join ', '
        $null = & $s "INSERT sidata.FindingStateMember ($mc, [FindingId]) SELECT $mc, m.FindingId + 900000000 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = $c2 AND m.FindingId = $($out[0]); DELETE FROM sidata.FindingStateMember WHERE CollectionId = $c2 AND FindingId = $($out[1]); UPDATE sidata.HistoryRun SET State = N'written' WHERE CollectionId = $c2;" @{} 'nonquery'
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c2" @{} 'scalar') | Should -Be ([long](& $s "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c2" @{} 'scalar')) -Because 'the two errors net to zero'
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0 -OneModel $on -FullCompare 'on'
        ($lines -join "`n") | Should -Match 'collection of .* found [0-9,]+ difference\(s\) -- its history is written again in full'
        @($r.Differing | Where-Object { $_.Reader -eq 'the collection (sample)' -and $_.Detail -match 'without a finding' }).Count | Should -Be 1
        [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c2" @{} 'scalar') | Should -Be 'verified'
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m WHERE m.CollectionId = $c2 AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId)" @{} 'scalar') | Should -Be 0
        Assert-Same $db $c2 'the middle collection after its full rewrite'
        # (B1) the next collection's change set was made again against the middle one's NEW states: it names no state that is
        # gone, and making it once more changes nothing
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateDelta AS d WHERE d.CollectionId = $c3 AND NOT EXISTS (SELECT 1 FROM sidata.FindingState AS x WHERE x.StateId = d.StateId)" @{} 'scalar') | Should -Be 0
        $dsum = "SELECT CONCAT(COUNT_BIG(*), N'|', CHECKSUM_AGG(CHECKSUM(StateId, NPrev, NNow, PrevCollectionId))) FROM sidata.FindingStateDelta WHERE CollectionId = $c3"
        $d0 = [string](& $s $dsum @{} 'scalar')
        $null = & $s (Get-SIDataHistoryDeltaSql) @{ CollectionId = [string]$c3; Prev = [string]$c2 } 'reader'
        [string](& $s $dsum @{} 'scalar') | Should -BeExactly $d0 -Because 'the step already made it against the rewritten collection'
        # (B2) a page copy on the member (AssetName, a page key the states' compare does not read) wrong for a SAMPLED CI of the newest
        # collection: the readers' sampled compare finds it -- not served, a warning; the collection is written again next run
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistoryServe.ps1')
        $slot3 = [int](& $s "SELECT RollSlot FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar')
        $inSql = "SELECT TOP (1) m.FindingId FROM sidata.FindingStateMember AS m JOIN sidata.Finding AS f ON f.CollectionId = m.CollectionId AND f.FindingId = m.FindingId WHERE m.CollectionId = $c3 AND ($(Get-SIDataChangedSetSampleSql -Asset 'f.AssetKey')) = 1 ORDER BY m.FindingId"
        $in = [long](& $s $inSql @{ Seed = [string]$c3; SamplePct = '10'; RollSlot = [string]$slot3 } 'scalar')
        $null = & $s "UPDATE sidata.FindingStateMember SET AssetName = CONCAT(AssetName, N' (wrong copy)') WHERE CollectionId = $c3 AND FindingId = $in;" @{} 'nonquery'
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $sl = New-Object System.Collections.Generic.List[string]
        # moved on purpose 2026-12-01 (3.1.66): owner 'then let them go' / 'if they block time' (RUN-WEIGHT-1) -- the serving step no longer
        # compares the readers: a verified collection is served; the wrong page copy is found by the readers' compare, which runs
        # here in the test (Invoke-SIDataHistoryReaderCompare on the sampled CIs), never in a customer's run
        $sv = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log { param($l, $m) $sl.Add("$l $m") }.GetNewClosure() -Indexes $idx -OneModel $on
        @($sv.Served) | Should -Contain ([long]$c3)
        @($sv.Fallback).Count | Should -Be 0
        $cmp = Invoke-SIDataHistoryReaderCompare -Invoke $s -CollectionId $c3 -Sample @{ Seed = [int]($c3 % 2147483647); Pct = 10; Slot = $slot3 }
        $cmp.Differences | Should -BeGreaterThan 0 -Because 'the test''s readers'' compare finds the wrong page copy'
    }
    It 'review B3: members written before this release''s page keys get them FILLED IN PLACE from their states -- no collection written again, the copies equal the states, the column set moves on' {
        $e = New-Estate
        $s = $e.Db.Seam
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $cols = Read-SIDataHistoryColumns -Invoke $s
        @($cols.KeysAdded).Count | Should -BeGreaterThan 0
        $cols.SetBefore | Should -Not -Be $cols.Set
        # the install as the update finds it: the new columns there but empty, every collection's column set the one before
        $null = & $s ("UPDATE sidata.FindingStateMember SET " + ((@($cols.KeysAdded) | ForEach-Object { "[$_] = NULL" }) -join ', ') + "; UPDATE sidata.HistoryRun SET ColumnSet = @S;") @{ S = $cols.SetBefore } 'nonquery'
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $r.Written | Should -Be 0 -Because ($lines -join "`n")
        ($lines -join "`n") | Should -Match '3 of 3 collection\(s\) filled in place .* -- no collection is written again'
        [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE ColumnSet <> @S' @{ S = $cols.Set } 'scalar') | Should -Be 0
        $diffs = [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE " + ((@($cols.KeysAdded) | ForEach-Object { "NOT ((m.[$_] = st.[$_]) OR (m.[$_] IS NULL AND st.[$_] IS NULL))" }) -join ' OR ')) @{} 'scalar')
        $diffs | Should -Be 0 -Because 'every filled copy is its state''s value'
        foreach ($c in $e.C) { Assert-Same $e.Db $c "collection $c after the fill" }
    }
    It 'review A (5f27fe6f8): the fill is BOUNDED (a run''s budget used = the rest wait, unserved and not written again, until the next run fills them) and a fill that FAILS for one collection never stops the step' {
        $e = New-Estate
        $s = $e.Db.Seam
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistoryServe.ps1')
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $cols = Read-SIDataHistoryColumns -Invoke $s
        $before = { $null = & $s ("UPDATE sidata.FindingStateMember SET " + ((@($cols.KeysAdded) | ForEach-Object { "[$_] = NULL" }) -join ', ') + "; UPDATE sidata.HistoryRun SET ColumnSet = @S, Serves = 0;") @{ S = $cols.SetBefore } 'nonquery' }
        & $before
        $budget = $script:SIDataHistory.FillBudgetSeconds
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        try {
            # (a) no time left this run: nothing filled, nothing written again or compared, nothing served from the history
            $script:SIDataHistory.FillBudgetSeconds = 0
            $cmp0 = [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar')
            $lines = New-Object System.Collections.Generic.List[string]
            $r = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
            $r.Written | Should -Be 0 -Because ($lines -join "`n")
            ($lines -join "`n") | Should -Match '0 of 3 collection\(s\) filled in place .*3 wait for the next run, not read from their history until then'
            [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar') | Should -Be $cmp0 -Because 'a waiting collection is not compared'
            $sv = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log $script:Quiet -Indexes $idx
            @($sv.Served).Count | Should -Be 0 -Because 'a collection waiting for its page columns is never served from its history'
            [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE ColumnSet = @S' @{ S = $cols.SetBefore } 'scalar') | Should -Be 3
            # the next run has its time: all three filled, none written again
            $script:SIDataHistory.FillBudgetSeconds = $budget
            $r2 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
            $r2.Written | Should -Be 0
            [long](& $s 'SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE ColumnSet <> @S' @{ S = $cols.Set } 'scalar') | Should -Be 0
            # (b) one OLDER collection's fill fails: the step goes on, the others are filled, and (3.1.67 HIST-NEWEST-1, owner
            # 2026-12-01 "all incomplete must go") that one is RETIRED -- never written again in full, its stored rows serve
            & $before
            $bad = [long]$e.C[1]
            $inner = $s
            $failing = { param($Sql, $Params, $Mode) if ([string]$Sql -match 'UPDATE m SET .* FROM sidata\.FindingStateMember AS m JOIN sidata\.FindingState AS s' -and $Params -and [string]$Params['CollectionId'] -eq [string]$bad) { throw 'the fill failed (test)' }; & $inner $Sql $Params $Mode }.GetNewClosure()
            $lines.Clear()
            $r3 = Invoke-SIDataHistory -Invoke $failing -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
            $r3.Status | Should -Be 'ok' -Because ($lines -join "`n")
            ($lines -join "`n") | Should -Match 'its new page column\(s\) could not be filled .* so it is retired, never filled or written again'
            $r3.Written | Should -Be 0 -Because 'an older collection whose fill failed is retired, never written again in full'
            $r3.Retired | Should -Be 1
            [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $bad" @{} 'scalar') | Should -Be 'retired'
            [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $bad" @{} 'scalar') | Should -BeGreaterThan 0 -Because 'a run removes no history of another collection (review A H1): idle time does'
            @(& $s "SELECT ColumnSet FROM sidata.HistoryRun WHERE CollectionId <> $bad ORDER BY CollectionId" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['ColumnSet'] } | Sort-Object -Unique) | Should -Be @($cols.Set)
            foreach ($c in @($e.C | Where-Object { [long]$_ -ne $bad })) { Assert-Same $e.Db $c "collection $c" }
            # the next run never writes it again either (in a run or outside one)
            $r4 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
            $r4.Written | Should -Be 0
            $r5 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0 -OutsideRun
            $r5.Written | Should -Be 0
            [string](& $s "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $bad" @{} 'scalar') | Should -Be 'retired'
            [long](& $s "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $bad" @{} 'scalar') | Should -Be 0 -Because 'idle time removed its members'
        } finally { $script:SIDataHistory.FillBudgetSeconds = $budget }
    }
    It 'UPDATE PATH (3.1.75, Invardia): a collection written under an OLDER column set is not served -- the serve step itself sets Serves = 0 and the readers'' own check (sidata.FindingHistoryServes) answers nothing, so they read its STORED rows -- and the next history step writes it again under the current set, after which it is served again' {
        # the serve step's gate (SI-DataHistoryServe.ps1: a candidate whose ColumnSet is not this code's set gets Serves = 0) and
        # the history step's (SI-DataHistory.ps1: not 'current' when its ColumnSet differs -> reset and written again under the set)
        $e = New-Estate
        $s = $e.Db.Seam
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistoryServe.ps1')
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $cols = Read-SIDataHistoryColumns -Invoke $s
        $null = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log $script:Quiet -Indexes $idx
        $c = [long]$e.C[-1]
        $state = { @(& $s "SELECT ColumnSet, ISNULL(Serves, 0) AS Serves, State FROM sidata.HistoryRun WHERE CollectionId = $c" @{} 'reader' | ForEach-Object { $_ })[0] }
        $readerSees = { [int](& $s "SELECT COUNT(*) FROM sidata.FindingHistoryServes($c)" @{} 'scalar') }
        # before: written under the current set, served, and the readers read it from its history
        $r0 = & $state
        [string]$r0['ColumnSet'] | Should -Be $cols.Set
        [int]$r0['Serves'] | Should -Be 1 -Because 'precondition: a verified collection under the current set is served'
        (& $readerSees) | Should -BeGreaterThan 0 -Because 'precondition: the readers read it from its history'
        # it was written under an OLDER set (another release's rule): only its ColumnSet differs -- it is still marked as served
        $null = & $s "UPDATE sidata.HistoryRun SET ColumnSet = N'an-older-set' WHERE CollectionId = $c" @{} 'nonquery'
        $sv = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log $script:Quiet -Indexes $idx
        @($sv.Served) | Should -Not -Contain $c -Because 'a collection under another column set is never served'
        [int](& $state)['Serves'] | Should -Be 0 -Because 'the serve step itself takes the flag away (not the test)'
        (& $readerSees) | Should -Be 0 -Because 'the readers'' own check answers nothing: they read the collection''s stored rows'
        # the next history step writes it again under the current set; then it is served again
        $r = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r.Written | Should -BeGreaterOrEqual 1 -Because 'the collection is written again'
        $r1 = & $state
        [string]$r1['ColumnSet'] | Should -Be $cols.Set -Because 'written again under the current set'
        [string]$r1['State'] | Should -Be 'verified'
        Assert-Same $e.Db $c "collection $c, written again under the current set"
        $sv2 = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log $script:Quiet -Indexes $idx
        @($sv2.Served) | Should -Contain $c
        [int](& $state)['Serves'] | Should -Be 1
        (& $readerSees) | Should -BeGreaterThan 0 -Because 'the readers read it from its history again'
    }
    It 'review A (b6736c997) S1: a FROZEN collection whose fill fails WAITS and is tried again -- the next run fills it and it is read from its history again; S2: a column set that cannot be read serves nothing new' {
        $e = New-Estate
        $s = $e.Db.Seam
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistoryServe.ps1')
        $null = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $cols = Read-SIDataHistoryColumns -Invoke $s
        # the oldest collection FROZEN: its stored rows gone, its history (verified) what was published
        $fz = [long]$e.C[0]
        $null = & $s "DELETE FROM sidata.Finding WHERE CollectionId = $fz;" @{} 'nonquery'
        $null = & $s ("UPDATE sidata.FindingStateMember SET " + ((@($cols.KeysAdded) | ForEach-Object { "[$_] = NULL" }) -join ', ') + "; UPDATE sidata.HistoryRun SET ColumnSet = @S, Serves = 0;") @{ S = $cols.SetBefore } 'nonquery'
        $inner = $s
        $failing = { param($Sql, $Params, $Mode) if ([string]$Sql -match 'UPDATE m SET .* FROM sidata\.FindingStateMember AS m JOIN sidata\.FindingState AS s' -and $Params -and [string]$Params['CollectionId'] -eq [string]$fz) { throw 'a deadlock on its last range (test)' }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r1 = Invoke-SIDataHistory -Invoke $failing -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        ($lines -join "`n") | Should -Match 'it keeps only its history, so it waits, not read from its history, and its fill is tried again next run'
        $r1.Waiting | Should -Be 1
        $r1.Written | Should -Be 0 -Because 'a frozen collection is never written again'
        [string](& $s "SELECT ColumnSet FROM sidata.HistoryRun WHERE CollectionId = $fz" @{} 'scalar') | Should -Be $cols.SetBefore -Because 'it waits, never fill-failed'
        # the next run: filled, and read from its history again
        $r2 = Invoke-SIDataHistory -Invoke $s -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r2.Waiting | Should -Be 0
        $row = @(& $s "SELECT ColumnSet, Serves, State FROM sidata.HistoryRun WHERE CollectionId = $fz" @{} 'reader' | ForEach-Object { $_ })[0]
        [string]$row['ColumnSet'] | Should -Be $cols.Set
        [int]$row['Serves'] | Should -Be 1 -Because 'a frozen collection, verified and filled exactly from its states, is read from its history again'
        [long](& $s ("SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS st ON st.StateId = m.StateId WHERE m.CollectionId = $fz AND (" + ((@($cols.KeysAdded) | ForEach-Object { "NOT ((m.[$_] = st.[$_]) OR (m.[$_] IS NULL AND st.[$_] IS NULL))" }) -join ' OR ') + ")") @{} 'scalar') | Should -Be 0
        # S2: the serving step cannot read the column set -- nothing new served, one warning; what is served stays served
        $null = & $s "UPDATE sidata.HistoryRun SET Serves = 0, ServedAt = NULL WHERE CollectionId <> $fz;" @{} 'nonquery'
        function Read-SIDataHistoryColumns { param($Invoke) throw 'the catalog could not be read (test)' }
        $sl = New-Object System.Collections.Generic.List[string]
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $sv = Invoke-SIDataHistoryServe -Invoke $s -Mode 'on' -Log { param($l, $m) $sl.Add("$l $m") }.GetNewClosure() -Indexes $idx
        @($sl | Where-Object { $_ -match 'WARN .*columns of the history could not be read this run' }).Count | Should -Be 1
        @($sv.Served) | Should -Be @($fz) -Because 'only the collection already served stays; nothing new is served'
        [long](& $s "SELECT COUNT_BIG(*) FROM sidata.HistoryRun WHERE Serves = 1 AND CollectionId <> $fz" @{} 'scalar') | Should -Be 0
    }
    It '#1481 every CI is compared in full within 7 collections: the 7 rolling parts cover every CI exactly once' {
        $e = New-Estate
        $s = $e.Db.Seam
        foreach ($c in $e.C) {
            $q = "SELECT COUNT_BIG(*) AS N, COUNT_BIG(DISTINCT p.P) AS Parts, MIN(p.P) AS Lo, MAX(p.P) AS Hi FROM (SELECT DISTINCT f.AssetKey, $(Get-SIDataChangedSetRollExpr -Asset 'f.AssetKey') AS P FROM sidata.Finding AS f WHERE f.CollectionId = $c) AS p"
            $row = @(& $s $q @{} 'reader' | ForEach-Object { $_ })[0]
            # each CI in exactly one part of 0..6 (its part is a function of the CI only), so 7 consecutive parts hold every CI
            [long]$row['Lo'] | Should -BeGreaterOrEqual 0; [long]$row['Hi'] | Should -BeLessOrEqual 6
            $covered = 0L
            foreach ($slot in 0..6) {
                $covered += [long](& $s "SELECT COUNT_BIG(DISTINCT ISNULL(f.AssetKey, N'')) FROM sidata.Finding AS f WHERE f.CollectionId = $c AND ($(Get-SIDataChangedSetSampleSql -Asset 'f.AssetKey')) = 1" @{ Seed = [string]$c; SamplePct = '0'; RollSlot = [string]$slot } 'scalar')
            }
            $covered | Should -Be ([long](& $s "SELECT COUNT_BIG(DISTINCT ISNULL(AssetKey, N'')) FROM sidata.Finding WHERE CollectionId = $c" @{} 'scalar')) -Because "collection ${c}: the 7 parts together are every CI, each once"
        }
        # the parts rotate: 7 collections compared one after the other take 7 different parts
        $slots = New-Object System.Collections.Generic.List[int]; $last = $null
        foreach ($k in 1..7) { $nx = Get-SIDataChangedSetNextRollSlot -Last $last; $slots.Add($nx); $last = $nx }
        @($slots | Sort-Object -Unique).Count | Should -Be 7
    }
    It '#1359 a check from the change set that cannot finish (a statement timeout) is recorded failed, the collection STAYS VERIFIED (the next change set''s base), and the next run makes only the checks' {
        $script:K = New-Estate -Changes
        $db = $script:K.Db; $inner = $db.Seam
        $timingOut = { param($Sql, $Params, $Mode) if ([string]$Sql -match 'CREATE TABLE #ak') { throw 'Timeout expired.  The timeout period elapsed prior to completion of the operation (test)' }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r1 = Invoke-SIDataHistory -Invoke $timingOut -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $r1.Status | Should -Be 'ok' -Because ($lines -join "`n")
        $r1.Verified | Should -Be 3
        @(& $inner "SELECT State FROM sidata.HistoryRun ORDER BY CollectionId" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['State'] }) | Should -Be @('verified', 'verified', 'verified') -Because 'a check that did not finish is not a difference and not a failed history'
        foreach ($c in $script:K.C[1], $script:K.C[2]) {
            [string](& $inner "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'summary-groups' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'failed'
            [string](& $inner "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'key-figures' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Not -Be 'failed' -Because 'each check on its own'
        }
        ($lines -join "`n") | Should -Match 'the summary groups \(0 group row\(s\) computed again, the rest carried\): not finished'
        # the base holds: the newest collection's change set is against the one before it
        [long](& $inner "SELECT PrevCollectionId FROM sidata.HistoryRun WHERE CollectionId = $($script:K.C[2])" @{} 'scalar') | Should -Be $script:K.C[1]
        # the next run: nothing written again, only the checks that are missing -- and they are the same
        $r2 = Invoke-SIDataHistory -Invoke $inner -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r2.Status | Should -Be 'ok'; $r2.Written | Should -Be 0; $r2.Verified | Should -Be 0; $r2.Differences | Should -Be 0
        foreach ($c in $script:K.C[1], $script:K.C[2]) {
            [string](& $inner "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'summary-groups' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same'
        }
        $before = [long](& $inner 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar')
        $null = Invoke-SIDataHistory -Invoke $inner -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        [long](& $inner 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar') | Should -Be $before -Because 'every check is recorded: nothing runs again'
    }
    It '#1359 outside a run (the update''s / the index build job''s bounded window) the history is written and compared row for row only; the checks follow in the data sync' {
        $script:O = New-Estate -Changes
        $db = $script:O.Db; $inner = $db.Seam
        $seen = @{ N = 0 }
        $watch = { param($Sql, $Params, $Mode, $Timeout) if ([string]$Sql -match 'CREATE TABLE #ak|INSERT sidata\.HistoryCompare \(CollectionId, Reader, \[Rows\], Differences, Outcome, Detail\) VALUES \(CONVERT\(int, @C\), N''(changes|key-figures)''') { $seen.N++ }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $watch -Mode 'on' -Log { param($l, $m) $lines.Add($m) }.GetNewClosure() -OutsideRun -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -FirstSize 50
        $r.Verified | Should -Be 3 -Because ($lines -join "`n")
        $seen.N | Should -Be 0 -Because 'no whole-collection check is started under a window''s statement limit'
        ($lines -join "`n") | Should -Match 'the checks from the change set follow in the next data sync'
        $r2 = Invoke-SIDataHistory -Invoke $inner -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r2.Written | Should -Be 0; $r2.Differences | Should -Be 0
        foreach ($c in $script:O.C[1], $script:O.C[2]) {
            [string](& $inner "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'summary-groups' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same'
            [string](& $inner "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c AND Reader = N'changes' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same'
        }
    }
    It '#1478 (D) a wrong stored What changed of the MIDDLE collection: rebuilt in full, the collection stays the base -- the next one''s checks run, never not-ready' {
        $script:W = New-Estate -Changes
        $db = $script:W.Db; $c2 = $script:W.C[1]; $c3 = $script:W.C[2]
        $r0 = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r0.Differences | Should -Be 0
        $rows = [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingChange WHERE CollectionId = $c2" @{} 'scalar')
        # the stored full build of c2 loses a listed row (as the fold did at internal: a stale full build); its history is compared again
        $null = & $db.Seam "DELETE TOP (1) FROM sidata.FindingChange WHERE CollectionId = $c2; UPDATE sidata.HistoryRun SET State = N'written' WHERE CollectionId = $c2;" @{} 'nonquery'
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $r.Differences | Should -BeGreaterThan 0 -Because 'said as a WARNING'
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingChange WHERE CollectionId = $c2" @{} 'scalar') | Should -Be $rows -Because ("built again in full`n" + ($lines -join "`n"))
        [string](& $db.Seam "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c2 AND Reader = N'changes' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same'
        [string](& $db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c2" @{} 'scalar') | Should -Be 'verified' -Because 'an aggregate never makes the history differ'
        foreach ($rd in 'changes', 'summary-groups') {
            [string](& $db.Seam "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c2 AND Reader = N'$rd' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Not -Be 'not-ready' -Because "$rd of the collection itself"
        }
        [long](& $db.Seam "SELECT PrevCollectionId FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar') | Should -Be $c2
    }
    It '#1478 (G) a collection written while its pair was no base: once the pair is one, its change set is worked out and its checks are made -- never not-ready for good' {
        $script:G = New-Estate -Changes
        $db = $script:G.Db; $c2 = $script:G.C[1]; $c3 = $script:G.C[2]
        $null = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $exact = "SELECT COUNT_BIG(*) FROM (SELECT COALESCE(a.StateId, b.StateId) AS StateId, ISNULL(a.N, 0) AS NPrev, ISNULL(b.N, 0) AS NNow FROM (SELECT StateId, COUNT(*) AS N FROM sidata.FindingStateMember WHERE CollectionId = $c2 GROUP BY StateId) AS a FULL JOIN (SELECT StateId, COUNT(*) AS N FROM sidata.FindingStateMember WHERE CollectionId = $c3 GROUP BY StateId) AS b ON b.StateId = a.StateId WHERE ISNULL(a.N, 0) <> ISNULL(b.N, 0)) AS w FULL JOIN (SELECT * FROM sidata.FindingStateDelta WHERE CollectionId = $c3) AS d ON d.StateId = w.StateId AND d.NPrev = w.NPrev AND d.NNow = w.NNow WHERE w.StateId IS NULL OR d.StateId IS NULL"
        # as on internal (126 stuck writing, 127 written after it): c3 has no change set and its checks were not-ready
        $null = & $db.Seam "DELETE FROM sidata.FindingStateDelta WHERE CollectionId = $c3; UPDATE sidata.HistoryRun SET PrevCollectionId = NULL WHERE CollectionId = $c3; INSERT sidata.HistoryCompare (CollectionId, Reader, [Rows], Differences, Outcome, Detail) SELECT $c3, r.R, 0, 0, N'not-ready', NULL FROM (VALUES (N'changes'), (N'summary-groups'), (N'key-figures')) AS r (R);" @{} 'nonquery'
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r.Differences | Should -Be 0
        [long](& $db.Seam "SELECT PrevCollectionId FROM sidata.HistoryRun WHERE CollectionId = $c3" @{} 'scalar') | Should -Be $c2
        [long](& $db.Seam $exact @{} 'scalar') | Should -Be 0 -Because 'the change set is worked out again, exact'
        foreach ($rd in 'changes', 'summary-groups') {
            [string](& $db.Seam "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c3 AND Reader = N'$rd' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same' -Because $rd
        }
        # the pair written AGAIN after c3's checks (its marks moved): c3's change set is worked out again, the checks made again
        $null = & $db.Seam "DELETE TOP (3) FROM sidata.FindingStateDelta WHERE CollectionId = $c3; UPDATE sidata.HistoryRun SET WrittenAt = DATEADD(second, 5, SYSUTCDATETIME()) WHERE CollectionId = $c2;" @{} 'nonquery'
        Start-Sleep -Seconds 6
        $before = [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $c3" @{} 'scalar')
        $r2 = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        $r2.Differences | Should -Be 0
        [long](& $db.Seam $exact @{} 'scalar') | Should -Be 0 -Because 'a change set against a pair written again is worked out again'
        [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $c3" @{} 'scalar') | Should -Be ($before + 3)
        # and then: nothing again
        $before2 = [long](& $db.Seam 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar')
        $null = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        [long](& $db.Seam 'SELECT COUNT_BIG(*) FROM sidata.HistoryCompare' @{} 'scalar') | Should -Be $before2
    }
    It '#1478 (fold) rows moved out of a collection after its What changed and summary groups were built: the data sync''s derive mark makes them pending again and they are built equal to a fresh build' {
        $script:F = New-Estate -Changes
        $db = $script:F.Db; $c3 = $script:F.C[2]
        $c2 = $script:F.C[1]
        $fresh = {
            param([long]$Of = $c3)
            # a fresh full build of What changed (the stored statement without its write) vs the stored rows: listed rows + counts
            $full = (Get-SIDataChangesSql) -replace "`r`n", "`n"
            $body = $full.Substring(0, $full.IndexOf('BEGIN TRAN;'))
            $tail = "SELECT (SELECT COUNT_BIG(*) FROM (SELECT Counted, ChangeKey COLLATE Latin1_General_100_BIN2 AS K, Change FROM #fc WHERE Change <> N'unchanged' EXCEPT SELECT CONVERT(bit, 0), ChangeKey COLLATE Latin1_General_100_BIN2, Change FROM sidata.FindingChange WHERE CollectionId = @CollectionId EXCEPT SELECT CONVERT(bit, 1), ChangeKey COLLATE Latin1_General_100_BIN2, Change FROM sidata.FindingChangeCounted WHERE CollectionId = @CollectionId) AS x) + (SELECT COUNT_BIG(*) FROM (SELECT CONVERT(bit, 0) AS Counted, ChangeKey COLLATE Latin1_General_100_BIN2 AS K, Change FROM sidata.FindingChange WHERE CollectionId = @CollectionId UNION ALL SELECT CONVERT(bit, 1), ChangeKey COLLATE Latin1_General_100_BIN2, Change FROM sidata.FindingChangeCounted WHERE CollectionId = @CollectionId EXCEPT SELECT Counted, ChangeKey COLLATE Latin1_General_100_BIN2, Change FROM #fc WHERE Change <> N'unchanged') AS y);"
            [long](& $db.Seam ($body + $tail) @{ CollectionId = [int]$Of } 'scalar')
        }
        (& $fresh) | Should -Be 0 -Because 'built on the rows as they are'
        $sg0 = [long](& $db.Seam "SELECT SUM(CONVERT(bigint, Findings)) FROM sidata.SummaryGroup WHERE CollectionId = $c3" @{} 'scalar')
        # the history first (as a run before): then the fold moves rows out of the newest AND of an OLDER kept collection (#1492:
        # every unfolded collection is folded, an older one in a later run) AFTER their aggregates were built
        $null = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 50 -Days 0
        # (rows the pair does not hold: listed as new -- c3's first, then c2's)
        foreach ($cx in @(@($c3, $c2), @($c2, $script:F.C[0]))) { [long](& $db.Seam "DELETE TOP (9) f FROM sidata.Finding AS f WHERE f.CollectionId = $($cx[0]) AND f.Title = N'A new one' AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS o WHERE o.CollectionId = $($cx[1]) AND o.ConfigurationId = f.ConfigurationId AND o.AssetKey = f.AssetKey); SELECT @@ROWCOUNT;" @{} 'scalar') | Should -Be 9 }
        (& $fresh $c3) | Should -BeGreaterThan 0 -Because 'the stored What changed still lists the moved rows (the defect at internal)'
        (& $fresh $c2) | Should -BeGreaterThan 0 -Because 'the older collection''s too'
        # the data sync's rebuild after the fold: the collection's derive mark cleared, the views' chain derives it again (the
        # derive stamps DerivedAt at its end) -- here the stamp alone, then the steps whose pending reads it
        $sync = Get-Content -Raw (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1')
        $sync | Should -Match ([regex]::Escape("UPDATE sidata.Collection SET DerivedAt = NULL WHERE CollectionId = CONVERT(int, @C);"))
        $again = $sync.IndexOf('try { . $siViewsChain; . $siContextChain }')
        $again | Should -BeGreaterThan $sync.IndexOf('Invoke-SIDataFindingFoldPending -Invoke $Invoke') -Because 'built again AFTER the fold moved rows'
        $again | Should -BeLessThan $sync.IndexOf('Invoke-SIDataSummaryGroups -Invoke $Invoke') -Because 'and before the summary groups, the key figures and the history'
        $sync.IndexOf('$siViewsChain = {') | Should -BeLessThan $sync.IndexOf("# ---- 4b. the collection views' data") -Because 'the chain holds the derive ...'
        $sync.IndexOf('. $siViewsChain') | Should -BeGreaterThan $sync.IndexOf("& `$phase 'pivots'") -Because '... up to the pivots'
        # every collection the fold moved rows of (the fold's answer, one per collection), never only the newest
        # (#1492: the answer of Invoke-SIDataFindingFoldPending -- one result per collection in .Results -- read by Get-SIDataFoldRebuildIds)
        $sync | Should -Match ([regex]::Escape('Get-SIDataFoldRebuildIds -FoldResult $result[''FindingFold'']'))
        $sync.IndexOf('Get-SIDataFoldRebuildIds -FoldResult') | Should -BeLessThan $again
        $sync | Should -Match ([regex]::Escape('Clear-SIDataFoldDeriveMarks -Invoke $Invoke -CollectionIds $siRefold'))
        # (the stamps a second apart from the builds before and after: datetime2 vs datetime rounding never makes a build look as old as its mark)
        Start-Sleep -Milliseconds 1100
        $null = & $db.Seam "UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId IN ($c2, $c3)" @{} 'nonquery'
        Start-Sleep -Milliseconds 1100
        $null = Invoke-SIDataChanges -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000
        $null = Invoke-SIDataSummaryGroups -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5
        (& $fresh $c3) | Should -Be 0 -Because 'What changed built again on the rows that are published'
        (& $fresh $c2) | Should -Be 0 -Because 'the older collection''s too (and the newest one''s pair is its rows now)'
        [long](& $db.Seam "SELECT SUM(CONVERT(bigint, Findings)) FROM sidata.SummaryGroup WHERE CollectionId = $c3 AND GroupingId = N'recommendation'" @{} 'scalar') | Should -Be ([long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c3 AND (CiLifecycle IS NULL OR CiLifecycle = N'active')" @{} 'scalar'))
        # and the history after it: written again (the derive moved its marks), every check the same
        $hl = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $hl.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $r.Differences | Should -Be 0 -Because (($hl -join "`n") + "`n" + (@($r.Differing) | ConvertTo-Json -Depth 3 -Compress))
    }
    It '#1478 on a database whose collation is NOT tempdb''s: What changed (with duplicated keys), the summary groups and the checks from the change set run and are the same' {
        $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
        $m.Open(); try { $q = $m.CreateCommand(); $q.CommandText = "SELECT CONVERT(nvarchar(128), DATABASEPROPERTYEX(N'tempdb', 'Collation'))"; $tc = [string]$q.ExecuteScalar() } finally { $m.Dispose() }
        $col = if ($tc -ne 'Danish_Norwegian_CI_AS') { 'Danish_Norwegian_CI_AS' } else { 'Latin1_General_100_CI_AS' }
        $script:X = New-Estate -Changes -Collation $col
        $db = $script:X.Db; $c3 = $script:X.C[2]
        [string](& $db.Seam "SELECT CONVERT(nvarchar(128), DATABASEPROPERTYEX(DB_NAME(), 'Collation'))" @{} 'scalar') | Should -Be $col
        [string](& $db.Seam "SELECT CONVERT(nvarchar(128), DATABASEPROPERTYEX(N'tempdb', 'Collation'))" @{} 'scalar') | Should -Not -Be $col
        # duplicated keys with case spellings (the one-spelling reads) and a CI no asset row names
        $null = & $db.Seam "INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, DetailJson, RaSeq) SELECT $c3, N'ci-col', v.A, N'Report_1', N'Endpoint', N'cfg.col', NULL, v.T, N'High', 1, 5, 5, N'High', N'{}', v.S FROM (VALUES (N'col host', N'col title', 1), (N'Col Host', N'Col Title', 2)) AS v (A, T, S);" @{} 'nonquery'
        [long](& $db.Seam (Get-SIDataChangesSql) @{ CollectionId = [int]$c3 } 'scalar') | Should -BeGreaterThan 0
        $plan = Get-SISummaryGroupingPlan
        $null = & $db.Seam (Invoke-SISummaryGrouping -AsSql -Plan $plan) @{ CollectionId = [int]$c3; Hash = [string]$plan.Hash } 'scalar'
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -FirstSize 50 -Days 0
        $why = ($lines -join "`n")
        $r.Status | Should -Be 'ok' -Because $why
        $r.Differences | Should -Be 0 -Because $why
        foreach ($rd in 'changes', 'summary-groups') {
            [string](& $db.Seam "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $c3 AND Reader = N'$rd' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same' -Because "$rd`n$why"
        }
    }
    It '#1478 What changed of the same findings in another physical order (titles that differ only by case on one key) is the same, row for row' {
        $script:T = New-Estate
        $db = $script:T.Db; $c2 = $script:T.C[1]; $c3 = $script:T.C[2]
        # one key with three spellings of its title in c3 (duplicates of one finding key)
        $null = & $db.Seam "INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, DetailJson, RaSeq) SELECT $c3, N'ci-tie', N'Tie Host', N'Report_1', N'Endpoint', N'cfg.tie', NULL, v.T, N'High', 1, 5, 5, N'High', N'{}', v.S FROM (VALUES (N'tie title', 1), (N'Tie Title', 2), (N'TIE TITLE', 3)) AS v (T, S);" @{} 'nonquery'
        $snap = { & $db.Seam "SELECT (SELECT x.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) AS J FROM (SELECT ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter FROM sidata.FindingChange WHERE CollectionId = $c3) AS x ORDER BY J" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['J'] } }
        $null = & $db.Seam (Get-SIDataChangesSql) @{ CollectionId = [int]$c3 } 'scalar'
        $a = @(& $snap)
        # the same rows of c3, written again in the reverse order (another order the plan meets them in)
        $fc = @(& $db.Seam "SELECT c.name AS N FROM sys.columns AS c JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id WHERE c.object_id = OBJECT_ID(N'sidata.Finding') AND c.is_identity = 0 AND c.is_computed = 0 AND ty.name NOT IN (N'timestamp', N'rowversion') ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { '[' + $_['N'] + ']' }) -join ', '
        $null = & $db.Seam "SELECT $fc INTO #keep FROM sidata.Finding WHERE CollectionId = $c3; DELETE FROM sidata.Finding WHERE CollectionId = $c3; INSERT sidata.Finding ($fc) SELECT $fc FROM #keep ORDER BY RaSeq DESC;" @{} 'nonquery'
        $null = & $db.Seam (Get-SIDataChangesSql) @{ CollectionId = [int]$c3 } 'scalar'
        $b = @(& $snap)
        $a.Count | Should -BeGreaterThan 0
        $first = $null; for ($i = 0; $i -lt [Math]::Max($a.Count, $b.Count); $i++) { if ($a[$i] -cne $b[$i]) { $first = "row $i`n A: $($a[$i])`n B: $($b[$i])"; break } }
        $first | Should -BeNullOrEmpty -Because 'What changed spells a case-variant title the same way whatever order the rows are stored in'
    }
}

AfterAll { $global:SI_Data_OneModel = $script:OneModelBefore; $global:PSDefaultParameterValues = $script:SIChkDefaults }
