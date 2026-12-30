#Requires -Version 7.0
<#
    THE MAPPING PAGE'S PREVIEW READS A COLLECTION SERVED FROM THE FINDING HISTORY (REQUIREMENTS #1496, stability; SCALE-3).
    pro-management\src\SI.Management.Web\Changes\DimensionMappingPreview.cs FindingsSql -- the statement the web app sends
    through its finding-source seam: sidata.Finding is read as sidata.vFinding, whose history branch rebuilds each finding's
    document with an expression (the run's own fields put back). The statement named the document nine times; each mention
    was that whole expression and the database ran out of memory compiling it. Now the document is named once (OPENJSON with
    the same paths).

    What these tests keep true, on a REAL SQL Server (the Azure test runner, _SITestSql.ps1):
      * the statement names the document ONCE in its values (one OPENJSON, no JSON_VALUE);
      * ON THE STORED ROWS the new statement gives exactly the old statement's groups (multiset SHA-256 of every column) over
        documents of every shape: missing keys, both spellings of a key, objects / arrays / null / true / numbers at a path,
        values longer than 64 / 400 / 1,000 / 4,000 characters, escaped text, a key named twice, an array document, a
        document that is not JSON, a NULL one, leading white space;
      * ON THE HISTORY BRANCH (the collection served from its history, the statement through the product's own seam rewrite)
        the statement runs and gives exactly the stored rows' groups. Red on the old statement: it fails compiling.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataKql.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-FindingSource.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataViewContext.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChanges.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChangedSet.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistory.ps1')
    $script:Quiet = { param($l, $m) }
    $cs = [IO.File]::ReadAllText((Join-Path $script:Root 'pro-management\src\SI.Management.Web\Changes\DimensionMappingPreview.cs'))
    $m = [regex]::Match($cs, '(?s)FindingsSql = """\r?\n(.*?)\r?\n""";')
    if (-not $m.Success) { throw 'FindingsSql not found in DimensionMappingPreview.cs' }
    $script:NewSql = $m.Groups[1].Value
    # the statement before #1496 (base ad4523a45), word for word
    $script:OldSql = @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.Finding') IS NULL RETURN;
SELECT TOP (@Top) j.Component, j.Vendor, j.Product, j.Category, f.ConfigurationId, f.ReportName, j.Stored, COUNT_BIG(*) AS N,
       COUNT_BIG(*) OVER () AS AllGroups, SUM(COUNT_BIG(*)) OVER () AS AllN
FROM sidata.Finding AS f
CROSS APPLY (SELECT
    CONVERT(nvarchar(64), JSON_VALUE(f.DetailJson, N'$.si_component')) AS Component,
    CONVERT(nvarchar(400), COALESCE(JSON_VALUE(f.DetailJson, N'$.si_affected_vendor'), JSON_VALUE(f.DetailJson, N'$.SI_AffectedVendor'))) AS Vendor,
    CONVERT(nvarchar(1000), COALESCE(JSON_VALUE(f.DetailJson, N'$.si_affected_product'), JSON_VALUE(f.DetailJson, N'$.SI_AffectedProduct'))) AS Product,
    CONVERT(nvarchar(256), COALESCE(JSON_VALUE(f.DetailJson, N'$.si_category'), JSON_VALUE(f.DetailJson, N'$.Category'))) AS Category,
    CONVERT(nvarchar(64), JSON_VALUE(f.DetailJson, N'$.si_servicenow_subci')) AS Stored) AS j
WHERE f.CollectionId = @CollectionId AND ISJSON(f.DetailJson) = 1
GROUP BY j.Component, j.Vendor, j.Product, j.Category, f.ConfigurationId, f.ReportName, j.Stored
ORDER BY N DESC;
'@
    $script:Schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-data-schema.sql'))
    function script:New-LocalInvoke([string]$Db) {
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 900; $c.CommandText = $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                do { while ($r.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) } } while ($r.NextResult())
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Close() }
        }.GetNewClosure()
    }
    # the groups as a multiset: each row's columns as text (NULL apart), sorted, SHA-256
    function script:Get-Groups($Inv, [string]$Sql, [long]$Cid, [string]$Pre = '') {
        $rows = @(& $Inv ($Pre + "`n" + $Sql) @{ CollectionId = $Cid; Top = 5000 } 'reader' | ForEach-Object { $_ })
        $lines = @($rows | ForEach-Object { $h = $_; (@($h.Keys | ForEach-Object { if ($null -eq $h[$_]) { "$_=<null>" } else { "$_=" + [string]$h[$_] } })) -join [char]31 })
        [Array]::Sort($lines, [StringComparer]::Ordinal)
        [pscustomobject]@{ Rows = $lines.Count; Sha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($lines -join "`n")))); Lines = $lines }
    }
}

Describe 'the statement' -Tag 'database' {
    It 'names the finding''s document once in its values: one OPENJSON with the paths, no JSON_VALUE' {
        ([regex]::Matches($script:NewSql, 'JSON_VALUE\s*\(')).Count | Should -Be 0
        ([regex]::Matches($script:NewSql, 'OPENJSON\s*\(')).Count | Should -Be 1
        foreach ($p in 'si_component', 'si_affected_vendor', 'SI_AffectedVendor', 'si_affected_product', 'SI_AffectedProduct', 'si_category', 'Category', 'si_servicenow_subci') {
            $script:NewSql | Should -Match ([regex]::Escape("'`$.$p'"))
        }
        $script:NewSql | Should -Match 'SELECT TOP \(@Top\)'
        $script:NewSql | Should -Match 'ORDER BY N DESC'
    }
}

Describe 'REAL SQL: the preview on the stored rows and on the history branch' -Skip:(-not $script:LocalSql) {
    BeforeAll {
        $script:Db = 'si_test_mph_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$($script:Db)]" @{} 'nonquery')
        $script:Inv = New-LocalInvoke $script:Db
        [void](& $script:Inv $script:Schema @{} 'nonquery'); [void](& $script:Inv $script:Schema @{} 'nonquery')
        # one collection, documents of every shape (i picks the shape; most are ordinary Risk Analysis rows)
        $t = '2026-11-27T03:00:00'
        $script:Cid = [long](@(& $script:Inv (Get-SIDataNewCollectionSql) @{ CollectionTime = $t; Kind = 'Detailed'; RunId = ''; SolutionVersion = '3.0.test' } 'scalar') | Select-Object -Last 1)
        [void](& $script:Inv @"
SET NOCOUNT ON;
DECLARE @c int = $($script:Cid), @long nvarchar(max) = REPLICATE(CONVERT(nvarchar(max), N'L'), 4100), @mid nvarchar(max) = REPLICATE(CONVERT(nvarchar(max), N'm'), 1200);
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity, Tier, RiskScore, Title, ConfigurationId, DetailJson)
SELECT @c, CONCAT(N'a', n.i % 40), CONCAT(N'srv-', n.i % 40), CONCAT(N'R', n.i % 3), N'High', 1, n.i * 1.0, CONCAT(N't', n.i), CONCAT(N'cfg.', n.i % 25),
  CASE n.i % 24
    WHEN 0 THEN NULL
    WHEN 1 THEN N'not a json document'
    WHEN 2 THEN N'[{"si_component":"InArray"}]'
    WHEN 3 THEN N'  {"CollectionTime":"$t","si_component":"Lead"}'
    WHEN 4 THEN N'{"CollectionTime":"$t","si_component":"Dup1","si_component":"Dup2"}'
    WHEN 5 THEN N'{"CollectionTime":"$t","si_component":{"x":1},"si_affected_vendor":["a","b"],"si_category":null}'
    WHEN 6 THEN N'{"CollectionTime":"$t","si_component":true,"si_affected_vendor":12.50,"si_category":-0,"si_servicenow_subci":1e5}'
    WHEN 7 THEN CONCAT(N'{"CollectionTime":"$t","si_component":"', @long, N'","si_affected_vendor":"', @long, N'","SI_AffectedVendor":"Fallback"}')
    WHEN 8 THEN CONCAT(N'{"CollectionTime":"$t","si_component":"', @mid, N'","si_affected_product":"', @mid, N'","si_category":"', @mid, N'"}')
    WHEN 9 THEN N'{"CollectionTime":"$t","SI_AffectedVendor":"OnlyUpper","SI_AffectedProduct":"UpperProduct","Category":"PlainCategory"}'
    WHEN 10 THEN N'{"CollectionTime":"$t","si_component":"Esc \"q\" \\ \/ æøå \t tab","si_category":"Line\nBreak"}'
    WHEN 11 THEN N'{"CollectionTime":"$t","si_affected_vendor":"","SI_AffectedVendor":"AfterEmpty","si_category":"","Category":"C2"}'
    WHEN 12 THEN N'{}'
    WHEN 13 THEN N'{"CollectionTime":"$t","Si_Component":"WrongCase","SI_COMPONENT":"Upper"}'
    WHEN 14 THEN CONCAT(N'{"CollectionTime":"$t","si_component":"   spaced   ","si_servicenow_subci":"', REPLICATE(N'S', 80), N'"}')
    WHEN 15 THEN N'{"CollectionTime":"$t","nested":{"si_component":"Deep"},"si_component":null}'
    ELSE CONCAT(N'{"CollectionTime":"$t","TimeGenerated":"$t","_BilledSize":', 300 + n.i, N',"si_component":"Comp', n.i % 5, N'","si_affected_vendor":"V', n.i % 4,
                N'","si_affected_product":"P', n.i % 3, N'","si_category":"Cat', n.i % 2, N'","si_servicenow_subci":"S', n.i % 3, N'","pad":"', REPLICATE(N'w', 300), N'"}') END
FROM (SELECT TOP (2400) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b) AS n;
UPDATE sidata.Collection SET Status = N'Complete', [Rows] = 2400 WHERE CollectionId = @c;
"@ @{} 'nonquery')
        $r = Invoke-SIDataHistory -Invoke $script:Inv -Mode 'on' -Log $script:Quiet -FirstSize 500 -Days 0
        $r.Verified | Should -Be 1 -Because 'the collection''s history is written and verified (it serves)'
        $script:Served = Get-SIFindingSourceContextSql -Served "[$($script:Cid)]" -Stored '[]' -MaxId $script:Cid
    }
    AfterAll {
        try { [System.Data.SqlClient.SqlConnection]::ClearAllPools(); [void](& (New-LocalInvoke 'master') "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]" @{} 'nonquery') } catch { }
    }

    It 'ON THE STORED ROWS the new statement gives exactly the old statement''s groups, documents of every shape' {
        $old = Get-Groups $script:Inv $script:OldSql $script:Cid
        $new = Get-Groups $script:Inv $script:NewSql $script:Cid
        $old.Rows | Should -BeGreaterThan 20
        if ($old.Sha -ne $new.Sha) {
            $only = @(Compare-Object $old.Lines $new.Lines -CaseSensitive | Select-Object -First 6 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
            ($only -join "`n") | Should -BeNullOrEmpty -Because 'old (<=) and new (=>) differ'
        }
        $new.Sha | Should -Be $old.Sha
    }

    It 'ON THE HISTORY BRANCH (served from the history, through the seam''s own rewrite) the statement runs and gives the stored rows'' groups' {
        $routed = ConvertTo-SIFindingSourceSql -Sql $script:NewSql
        $routed | Should -Match 'FROM sidata\.vFinding AS f' -Because 'the web app reads the findings through the served view'
        $stored = Get-Groups $script:Inv $script:NewSql $script:Cid
        $hist = Get-Groups $script:Inv $routed $script:Cid $script:Served
        $hist.Rows | Should -Be $stored.Rows
        $hist.Sha | Should -Be $stored.Sha
        # the old statement on the same branch, said (not asserted: how much memory a compile may take is the server's)
        $oldRouted = ConvertTo-SIFindingSourceSql -Sql $script:OldSql
        try { $o = Get-Groups $script:Inv $oldRouted $script:Cid $script:Served; Write-Host "    the old statement on the history branch: ran ($($o.Rows) groups; same = $($o.Sha -eq $stored.Sha))" }
        catch { Write-Host "    the old statement on the history branch: FAILED -- $($_.Exception.InnerException.Message ?? $_.Exception.Message)" }
    }
}

if ($env:SI_TEST_SCALE -eq '1') { Describe 'SCALE: the preview on the history branch at an install''s size (old vs new, measured)' -Tag 'Scale' -Skip:(-not $script:LocalSql) {
    It 'three collections served from the history (the seam names every one), the newest previewed: old and new timed, the same groups' {
        $rows = if ($env:SI_TEST_PREVIEW_ROWS) { [int]$env:SI_TEST_PREVIEW_ROWS } else { 20000 }
        $db = 'si_test_mphs_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& (New-LocalInvoke 'master') "CREATE DATABASE [$db]" @{} 'nonquery')
        try {
            $inv = New-LocalInvoke $db
            [void](& $inv $script:Schema @{} 'nonquery'); [void](& $inv $script:Schema @{} 'nonquery')
            $ids = @()
            foreach ($k in 1..3) {
                $t = ('2026-11-{0:00}T03:00:00' -f (20 + $k))
                $cid = [long](@(& $inv (Get-SIDataNewCollectionSql) @{ CollectionTime = $t; Kind = 'Detailed'; RunId = ''; SolutionVersion = '3.0.test' } 'scalar') | Select-Object -Last 1)
                [void](& $inv @"
SET NOCOUNT ON;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, Severity, Tier, RiskScore, Title, ConfigurationId, DetailJson)
SELECT TOP ($rows) $cid, CONCAT(N'a', n.i % 2000), CONCAT(N'srv-', n.i % 2000), CONCAT(N'R', n.i % 3), N'High', 1, n.i * 1.0, CONCAT(N't', n.i), CONCAT(N'cfg.', n.i % 60),
       CONCAT(N'{"CollectionTime":"$t","TimeGenerated":"$t","_BilledSize":', 300 + n.i, N',"si_component":"Comp', n.i % 60, N'","si_affected_vendor":"V', n.i % 60,
              N'","si_affected_product":"P', n.i % 60, N'","si_category":"Cat', n.i % 60, N'","si_servicenow_subci":"S', n.i % 60, N'","pad":"', REPLICATE(N'w', 2000), N'"}')
FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b CROSS JOIN (SELECT TOP (10) 1 AS x FROM sys.all_objects) AS c) AS n;
UPDATE sidata.Collection SET Status = N'Complete', [Rows] = $rows WHERE CollectionId = $cid;
"@ @{} 'nonquery')
                $ids += $cid
            }
            $r = Invoke-SIDataHistory -Invoke $inv -Mode 'on' -Log $script:Quiet -Days 0
            $r.Verified | Should -Be 3
            $served = Get-SIFindingSourceContextSql -Served "[$($ids -join ',')]" -Stored '[]' -MaxId $ids[-1]
            $c = $ids[-1]
            $stored = Get-Groups $inv $script:NewSql $c
            $res = [ordered]@{ Rows = $rows; Collections = 3 }
            # the new statement first: the old one can take the database server down (seen on the runner 2026-11-28)
            foreach ($which in 'new', 'old') {
                $sql = ConvertTo-SIFindingSourceSql -Sql $(if ($which -eq 'old') { $script:OldSql } else { $script:NewSql })
                $sw = [Diagnostics.Stopwatch]::StartNew()
                try { $g = Get-Groups $inv $sql $c $served; $sw.Stop(); $res[$which] = [ordered]@{ Ms = $sw.ElapsedMilliseconds; Groups = $g.Rows; SameAsStored = ($g.Sha -eq $stored.Sha); Error = $null } }
                catch { $sw.Stop(); $res[$which] = [ordered]@{ Ms = $sw.ElapsedMilliseconds; Groups = 0; SameAsStored = $false; Error = [string]($_.Exception.InnerException.Message ?? $_.Exception.Message) } }
            }
            Write-Host ('PREVIEW-MEASURE ' + ($res | ConvertTo-Json -Depth 4 -Compress))
            $res.new.Error | Should -BeNullOrEmpty
            $res.new.SameAsStored | Should -BeTrue
        } finally {
            try { [System.Data.SqlClient.SqlConnection]::ClearAllPools(); [void](& (New-LocalInvoke 'master') "ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db]" @{} 'nonquery') } catch { }
        }
    }
} }
