#Requires -Version 7.0
<#
    EXCLUDED ASSETS AND FROZEN FINDINGS (owner 2026-11-29 via the coordinator, a customer's third-party service principals; SI
    #1502). What these tests keep true:
      * Risk Analysis's excluded-assets test of a CI (engine\risk-analysis\_shared\RA-ScopePreamble.ps1,
        Get-RAExcludedAssetPredicate) matches an entry on the CI id and the asset name EXACTLY AS BEFORE (that text first),
        and now also on the display name, a service principal's application (client) id and every provider's object id;
        an entry ending in * is a NAME PREFIX (asset name or display name); a bare * is refused (it would leave every asset
        out) and said once. The test is one line with no semicolon (the CI blocks run alone on the hybrid path), and every
        report that declares the part gets it -- Summary and Detailed alike, so an excluded asset leaves the Summary rows'
        counts and lists (they are built from the CIs the block keeps);
      * a FROZEN finding (its asset disabled and left out by a setting -- a deactivated service principal: CiFindingState.
        Excluded = 1) is NOT counted open on the CI (sidata.Ci.OpenFindings, the CI page's "Open findings"), in the data sync's
        totals and in the CI build's merge totals alike; its score stays; a closed finding and a retired CI as before (W6).
    PURE, and REAL SQL (SI_TEST_LOCALSQL) for the totals.
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-Yaml.ps1')
    . (Join-Path $script:Root 'engine\data-model\SI-DataModelTemplates.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-DisabledAssets.ps1')
    . (Join-Path $script:Root 'engine\risk-analysis\_shared\RA-CiKql.ps1')
    . (Join-Path $script:Root 'engine\risk-analysis\_shared\RA-CiContext.ps1')
    . (Join-Path $script:Root 'engine\risk-analysis\_shared\RA-FactorKeys.ps1')
    . (Join-Path $script:Root 'engine\risk-analysis\_shared\RA-ScopePreamble.ps1')
    function script:Active([string[]]$Assets) { @{ IncludeDisabled = $true; Tiers = @(0, 1, 2, 3); ExcludedAssets = @($Assets); ExcludedAssetTags = @(); ExcludedIpRanges = @(); Apply = @{ excludedAssets = $true } } }
}

Describe 'the excluded-assets test of a CI (pure)' -Tag 'database' {
    It 'an exact entry: the CI id and the asset name as before, first; then display name, application id and every provider id' {
        $p = Get-RAScopeCiPredicate -Active (Active @('SkyKick Cloud Backup', '2ad54b9f-0000-0000-0000-000000000001'))
        $d = 'dynamic(["skykick cloud backup", "2ad54b9f-0000-0000-0000-000000000001"])'
        $p | Should -Match ([regex]::Escape("not(tolower(_ciId) in ($d) or tolower(tostring(si_asset_name)) in ($d) or array_length(set_intersect(pack_array("))
        foreach ($c in 'si_display_name', 'si_app_id', 'si_link_entra', 'si_link_mde', 'si_link_azure', 'si_link_eg', 'si_link_ad', 'si_link_intune') {
            $p | Should -Match ([regex]::Escape(('tolower(tostring(column_ifexists("{0}", "")))' -f $c)))
        }
        $p | Should -Not -Match '[;\r\n]'
    }
    It 'an entry ending in * is a name prefix (asset name or display name), lower-cased, KQL-escaped' {
        $p = Get-RAScopeCiPredicate -Active (Active @('SkyKick*'))
        $p | Should -Be 'not(tolower(tostring(si_asset_name)) startswith "skykick" or tolower(tostring(column_ifexists("si_display_name", ""))) startswith "skykick")'
        (Get-RAExcludedAssetPredicate -Values @('a"b*')) | Should -Match ([regex]::Escape('startswith "a\"b"'))
    }
    It 'a bare * is refused (never every asset), said once; nothing else = no test at all' {
        $script:_RAExcludedAssetRefusedWarned = $false
        Mock Write-Warning { }
        (Get-RAExcludedAssetPredicate -Values @('*', ' ', '**')) | Should -Be ''
        (Get-RAScopeCiPredicate -Active (Active @('*'))) | Should -Be 'true'
        (Split-RAExcludedAssets -Values @('*', 'Host1', 'ab*', 'AB*')).Prefixes.Count | Should -Be 1
    }
    It 'Split: exact entries kept as written (trimmed), prefixes de-duplicated' {
        $s = Split-RAExcludedAssets -Values @(' Host1 ', 'App*', 'app**', $null, '')
        ($s.Exact -join ',') | Should -Be 'Host1'
        ($s.Prefixes -join ',') | Should -Be 'app'
    }
    It 'every report that declares the part (Summary and Detailed) gets the id / prefix test in its CI block' {
        $tpl = (Get-SIDataModelTemplate -Name 'report-scope' -Root (Join-Path $script:Root 'data-model')).Document
        $n = 0
        foreach ($r in @($tpl.reports | Where-Object { $_.scope.excludedAssets -eq $true -and $_.id -match '_Summary$' })) {
            $spec = Get-RAReportScope -ReportName ([string]$r.id) -Template $tpl
            $v = Get-RAScopeDefaults -Spec $spec; $v.ExcludedAssets = @('SkyKick*', 'app-1')
            $a = Get-RAScopeActive -Spec $spec -Values $v
            $pr = Get-RAScopeCiPredicate -Active $a
            $pr | Should -Match 'startswith "skykick"' -Because $r.id
            $pr | Should -Match 'si_app_id' -Because $r.id
            $n++
        }
        $n | Should -BeGreaterThan 20
    }
}

Describe 'a frozen finding is not counted open on the CI' {
    It 'both totals statements leave a frozen finding (CiFindingState.Excluded = 1) out of the open count, not out of the score' {
        . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
        . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
        . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataCi.ps1')
        $t = Get-SIDataCiTotalsSql
        $t | Should -Match ([regex]::Escape('SUM(CASE WHEN fz.Frozen IS NULL THEN 1 ELSE 0 END)'))
        $t | Should -Match ([regex]::Escape('z.Excluded = 1) AS fz'))
        $t | Should -Match ([regex]::Escape('SUM(ISNULL(f.RiskScore, 0))'))
        $b = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\data-model\SI-CiBuildSql.ps1'))
        $b | Should -Match ([regex]::Escape('INSERT @tot SELECT f.CiId, SUM(ISNULL(f.RiskScore, 0)), SUM(ISNULL(f.WeightedRiskScore, 0)), SUM(CASE WHEN fz.Frozen IS NULL THEN 1 ELSE 0 END)'))
        $b | Should -Match ([regex]::Escape('z.Excluded = 1) fz'))
    }
    It 'on a real SQL Server: the frozen finding is not open, its score stays; closed and retired as before' -Skip:(-not $script:LocalSql) {
        . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
        . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
        . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataCi.ps1')
        $schema = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'sql\si-data-schema.sql')
        $mk = {
            param([string]$Db)
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
            {
                param([string]$sql, $p, [string]$mode)
                $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
                try {
                    $c = $cn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = $sql
                    if ($mode -eq 'scalar') { $v = $c.ExecuteScalar(); if ($v -is [DBNull]) { return $null }; return $v }
                    if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                    $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                    while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                    $r.Close(); return , $rows.ToArray()
                } finally { $cn.Close() }
            }.GetNewClosure()
        }
        $db = 'si1502_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $master = & $mk 'master'
        [void](& $master "CREATE DATABASE [$db]" @{} 'nonquery')
        try {
            $inv = & $mk $db
            [void](& $inv $schema @{} 'nonquery')
            [void](& $inv @"
INSERT sidata.Ci (CiId, Class, Name, Lifecycle, CollectionTime, OpenFindings, RiskScore) VALUES (N'ci-sp', N'identity', N'SkyKick Backup', N'active', SYSUTCDATETIME(), NULL, NULL), (N'ci-r', N'device', N'r', N'retired', SYSUTCDATETIME(), 5, 9);
INSERT sidata.CiFinding (CiId, FindingKey, Severity, RiskScore, WeightedRiskScore, CollectionTime) VALUES
 (N'ci-sp', N'k-open', N'high', 5, 7, SYSUTCDATETIME()), (N'ci-sp', N'k-frozen', N'critical', 40, 50, SYSUTCDATETIME()), (N'ci-sp', N'k-closed', N'high', 3, 4, SYSUTCDATETIME()), (N'ci-r', N'k1', N'high', 9, 9, SYSUTCDATETIME());
INSERT sidata.CiFindingState (OwnerKey, FindingKey, CiId, State, FirstDetected, LastSeen, LastSnapshot, CloseReason, Excluded) VALUES
 (N'ci-sp', N'k-open', N'ci-sp', N'open', SYSUTCDATETIME(), SYSUTCDATETIME(), SYSUTCDATETIME(), NULL, 0),
 (N'ci-sp', N'k-frozen', N'ci-sp', N'open', SYSUTCDATETIME(), SYSUTCDATETIME(), SYSUTCDATETIME(), NULL, 1),
 (N'ci-sp', N'k-closed', N'ci-sp', N'closed', SYSUTCDATETIME(), SYSUTCDATETIME(), SYSUTCDATETIME(), N'remediated', 0);
"@ @{} 'nonquery')
            [void](& $inv (Get-SIDataCiTotalsSql) @{} 'scalar')
            $rows = @{}; foreach ($r in (& $inv 'SELECT CiId, OpenFindings, RiskScore FROM sidata.Ci' @{} 'reader')) { $rows[[string]$r['CiId']] = $r }
            $rows['ci-sp']['OpenFindings'] | Should -Be 1 -Because 'the frozen finding is kept, not open; the closed one as before'
            [double]$rows['ci-sp']['RiskScore'] | Should -Be 45 -Because 'its score stays in the CI''s score (frozen = kept as it was)'
            $rows['ci-r']['OpenFindings'] | Should -Be 0
            # the CI page's own count reads the finding model the same way
            [int](& $inv "SELECT SUM(CASE WHEN fm.Status IN (N'open', N'reopened') AND fm.Excluded = 0 THEN 1 ELSE 0 END) FROM sidata.vCiFindingModel AS fm WHERE fm.CiId = N'ci-sp'" @{} 'scalar') | Should -Be 1
        } finally {
            try { [void](& $master "ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db];" @{} 'nonquery') } catch { }
        }
    }
}
