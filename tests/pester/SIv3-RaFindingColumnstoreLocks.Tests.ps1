# TEST-NEEDS: database
#Requires -Version 7.0
<#
    3.1.107 P1 (Customer Support c3402852): Device_Recommendations_Detailed failed with SQL 651 "Cannot use the ROW
    granularity hint ... because locking at the specified granularity is inhibited" on ExecuteScalar (si-ra-0900), 12 hits
    at 10 installs on 3.1.99. sidata.Finding carries SecurityInsight's own nonclustered columnstore index NCCI_Finding_Load
    (and sidata.CiFindingState NCCI_CiFindingState_Load); 3.1.58 took the ROWLOCK hints off the finding reads.

    ON A REAL SQL SERVER (the runner's), WITH BOTH COLUMNSTORE INDEXES IN PLACE: every statement Risk Analysis' store and the
    data sync's derive send to sidata.Finding / sidata.CiFindingState is run, and none may be refused with 651. Each
    statement generator over these tables is run (a generic sweep: a statement that needs a parameter this test does not
    give fails for that reason, which is not what is measured here -- only 651 is), plus Risk Analysis' typed insert, trace
    update and the derive over a collection, as they are sent live. PS 7. Never a customer database. Not a scale test.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-IndexBuild.ps1')
    . (Join-Path $script:Root 'engine\risk-analysis\_shared\RA-SqlStream.ps1')
    $script:Schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-data-schema.sql'))
}

Describe 'on a real SQL Server with the columnstore indexes in place: no Risk Analysis statement is refused with 651' -Skip:(-not $script:LocalSql) {
    BeforeAll {
        $script:Db = 'sicslock_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        function script:New-LocalInvoke([string]$Db) {
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
            {
                param([string]$sql, $p, [string]$mode)
                $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
                try {
                    $c = $cn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = $sql
                    if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                    if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                    if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                    $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                    do { while ($r.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) } } while ($r.NextResult())
                    $r.Close(); return , $rows.ToArray()
                } finally { $cn.Close() }
            }.GetNewClosure()
        }
        $script:Master = New-LocalInvoke 'master'
        [void](& $script:Master "CREATE DATABASE [$script:Db]" @{} 'nonquery')
        $script:Inv = New-LocalInvoke $script:Db
        $cfg = [System.IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql'))
        foreach ($pass in 1, 2) {
            foreach ($b in ([regex]::Split($cfg, '(?m)^\s*$'))) { if (([regex]::Replace($b, '(?m)^\s*--.*$', '')).Trim()) { try { [void](& $script:Inv $b @{} 'nonquery') } catch { } } }
            try { [void](& $script:Inv $script:Schema @{} 'nonquery') } catch { }
        }
        # SecurityInsight's own columnstore indexes, exactly as the index build job makes them
        foreach ($ix in @((Get-SIColumnstoreContract).Indexes)) { [void](& $script:Inv ((Get-SIColumnstoreStatement -Index $ix) + ' WITH (ONLINE = ON)') @{} 'nonquery') }
        $script:Plan = Get-SIDataParseAtInsertPlan -Invoke $script:Inv -Mode on

        # rows shaped as Device_Recommendations_Detailed stores them (a recommendation per device, the fix fields)
        $script:N = 6000
        $items = New-Object System.Collections.Generic.List[object]
        for ($i = 1; $i -le $script:N; $i++) {
            $detail = ConvertTo-Json -Compress -InputObject ([ordered]@{ RiskRating = 'High'; RiskScoreTotal_Weighted = ($i % 97); si_fix_remediation = 'Update the software'
                si_fix_recommended_update = 'KB' + $i; si_fix_recommended_update_id = 'u' + $i; si_affected_software = 'app ' + ($i % 31); cmdbId = 'c' + ($i % 50); Category = 'Software'
                MITRE_Tactics = @('TA0001', 'TA0002'); HasExploit = ($i % 2 -eq 0); TraceName = 'rec-' + ($i % 400) })
            $items.Add((ConvertTo-Json -Compress -Depth 3 -InputObject ([ordered]@{
                AssetKey = 'asset-' + ($i % 900); AssetName = 'host-' + ($i % 900); ReportName = 'Device_Recommendations_Detailed'; SecurityDomain = 'Endpoint'
                ConfigurationId = 'scid-' + ($i % 400); Cve = $null; Title = 'recommendation ' + ($i % 400); Severity = 'High'; Tier = ($i % 4); RiskScore = ($i % 97) / 7.0
                DetailJson = $detail; RaReport = 1; RaBucket = ('{0}/4' -f (1 + $i % 4)); RaSeq = $i; RaDedup = ('{0:x32}' -f ($i % 5000)); RaSort = ($i % 97) / 7.0; RaInView = $true
                RaTraceHash = ('{0:x32}' -f ($i % 400)); RaTraceKey = 'k' + $i; RaTraceSuffixed = $false; RaFindingKey = 'fk' + $i; RaAssetId = 'aid-' + ($i % 900); RaAssetTier = ($i % 4)
            })))
        }
        $script:Items = $items.ToArray()
        $script:Refused = New-Object System.Collections.Generic.List[string]
        function script:Test-Is651($Err) {
            for ($e = $Err.Exception; $null -ne $e; $e = $e.InnerException) {
                if ($e -is [System.Data.SqlClient.SqlException] -and @($e.Errors | Where-Object { $_.Number -eq 651 }).Count) { return $true }
            }
            [bool]("$($Err.Exception.Message)" -match 'granularity is inhibited')
        }
        function script:Invoke-Probe([string]$Name, [string]$Sql, $P) {
            try { [void](& $script:Inv $Sql $P 'scalar') }
            catch { if (Test-Is651 $_) { $script:Refused.Add(('{0}: {1}' -f $Name, ($_.Exception.Message -split "`n")[0])) } }
        }
        $script:Cid = [int](& $script:Inv (Get-RAStreamBeginSql -Grain Detailed) @{ CollectionTime = '2026-12-19T15:00:00.000'; RunKey = 'rk'; RunId = 'run'; SolutionVersion = '3.1.107' } 'scalar')
    }
    AfterAll {
        if ($script:Db) { try { [void](& $script:Master "ALTER DATABASE [$script:Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$script:Db];" @{} 'nonquery') } catch { } }
    }

    It 'both columnstore indexes are there (the shape the installs have)' {
        $n = & $script:Inv "SELECT COUNT(*) FROM sys.indexes WHERE name IN (N'NCCI_Finding_Load', N'NCCI_CiFindingState_Load') AND type IN (5, 6)" @{} 'scalar'
        [int]$n | Should -Be 2
    }

    It 'Risk Analysis'' typed insert in large chunks, the trace update, the bucket / report / dedup removals and the derive: no 651' {
        $ch = [ref][long]4000000
        $n = Write-SIDataJsonRows -Invoke $script:Inv -Sql (Get-RAStreamInsertFindingSql -Typed $script:Plan) -Items $script:Items -Params @{ CollectionId = [string]$script:Cid } -ChunkChars $ch -What 'test'
        $n | Should -Be $script:N
        $rows = & $script:Inv 'SELECT TOP (3000) FindingId FROM sidata.Finding WHERE CollectionId = @c ORDER BY FindingId' @{ c = $script:Cid } 'reader'
        $ids = @(foreach ($r in $rows) { [long]$r['FindingId'] })
        $ids.Count | Should -Be 3000
        $j = ConvertTo-Json -Compress -InputObject @($ids | ForEach-Object { [ordered]@{ Id = $_; N = 'rec-x (aid)'; I = 'abc' } })
        Invoke-Probe 'trace update (typed)' (Get-RAStreamTraceUpdateSql -Grain Detailed -Typed $script:Plan) @{ CollectionId = [string]$script:Cid; j = $j }
        Invoke-Probe 'trace update' (Get-RAStreamTraceUpdateSql -Grain Detailed) @{ CollectionId = [string]$script:Cid; j = $j }
        $p = @{ CollectionId = [string]$script:Cid; CollectionTime = '2026-12-19T15:00:00.000'; Report = '1'; Bucket = '2/4'; Batch = '5000'; From = '1'; To = '100'; After = ''; Page = '100000'; Rows = '5000'; Hash = ('{0:x32}' -f 7); AfterId = ''; RunKey = 'rk' }
        Invoke-Probe 'dedup page' (Get-RAStreamDedupPageSql -Grain Detailed) $p
        Invoke-Probe 'dedup' (Get-RAStreamDedupSql -Grain Detailed) $p
        Invoke-Probe 'delete report batch' (Get-RAStreamDeleteReportBatchSql -Grain Detailed) $p
        Invoke-Probe 'delete seq batch' (Get-RAStreamDeleteReportBatchSql -Grain Seq) $p
        Invoke-Probe 'delete bucket' (Get-RAStreamDeleteBucketSql -Grain Detailed) $p
        $bs = [long]5000
        try { Invoke-SIDataDeriveCollection -Invoke $script:Inv -CollectionId $script:Cid -Fix -Services -BatchSize ([ref]$bs) -TargetMs 1 -ParseAtInsert off -Log { param($l, $m) } }
        catch { if (Test-Is651 $_) { $script:Refused.Add('derive: ' + $_.Exception.Message) } }
        $script:Refused | Should -BeNullOrEmpty -Because ($script:Refused -join ' | ')
    }

    It 'EVERY statement generator over sidata.Finding / sidata.CiFindingState (Risk Analysis and the data sync): no 651' {
        $p = @{ CollectionId = [string]$script:Cid; CollectionTime = '2026-12-19T15:00:00.000'; Report = '1'; Bucket = '*'; Batch = '5000'; From = '1'; To = '100000'
                After = ''; Upto = '100000'; Page = '1000'; Rows = '1000'; Hash = ('{0:x32}' -f 7); AfterId = ''; RunKey = 'rk'; RunId = 'run'; SolutionVersion = '3.1.107'
                j = '[]'; Mark = 'm'; Name = 'n'; Value = 'v'; Grain = 'Detailed'; Kind = 'Detailed'; Status = 'Complete' }
        $tried = 0
        $noMandatory = { param($c) @($c.Parameters.Values | Where-Object { $_.Name -ne 'Grain' -and @($_.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count }).Count -eq 0 }
        foreach ($fn in @(Get-Command -CommandType Function | Where-Object { $_.Name -match '^Get-(RAStream|SIData|RA)\w*Sql$' -and (& $noMandatory $_) })) {
            $variants = New-Object System.Collections.Generic.List[hashtable]
            if ($fn.Parameters.ContainsKey('Grain')) { $variants.Add(@{ Grain = 'Detailed' }) } else { $variants.Add(@{}) }
            if ($fn.Parameters.ContainsKey('Typed')) { $variants.Add(($variants[0].Clone() + @{ Typed = $script:Plan })) }
            foreach ($a in $variants) {
                $sql = $null
                try { $sql = [string](& $fn.Name @a 3>$null) } catch { continue }
                if ([string]::IsNullOrWhiteSpace($sql) -or $sql -notmatch '(?i)sidata\.(Finding|CiFindingState)\b' -or $sql -match '(?i)\bDROP\s+(TABLE|DATABASE|INDEX)\b') { continue }
                $tried++
                Invoke-Probe $fn.Name $sql $p
            }
        }
        $tried | Should -BeGreaterThan 10
        $script:Refused | Should -BeNullOrEmpty -Because ($script:Refused -join ' | ')
    }
}
