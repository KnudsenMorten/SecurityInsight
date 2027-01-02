#Requires -Version 5.1
<#
    #1212 -- THE TOP 50 LISTS AND THE KEY FIGURES ARE WORKED OUT IN THE DATABASE, NOT ROW BY ROW (owner 2026-11-12).

    Live (a large ring-2 install, 3.1.8): after the last report the coordinator read every stored row back into PowerShell
    ("the AI summary and key figures read the rows"): ~5,400 rows a minute, ~4 h for 1.35 M rows. engine\risk-analysis\
    _shared\RA-TopListsSql.ps1 works the same lists and figures out set-based (a narrow work table, GROUP BY / ORDER BY / TOP).

    THE PROOF (real SQL Server): the SAME stored rows -- written through the engine's own stream path (New-RAStream,
    Write-RAStreamRows, Complete-RAStreamReport), a held report, rows outside the view -- through
      OLD  the row-by-row rollup exactly as it is in Invoke-RiskAnalysis.ps1 (its region between the '>>> / <<< THE ROW-BY-ROW
           ROLLUP' marks and its helper functions, run as they are) + the key figures' block (Invoke-RAKpiPass);
      NEW  Invoke-RATopListsInSql;
    compared field by field: the Top 50 assets and findings in the same order INCLUDING exact ties, every sum / count /
    first-seen value, the items, domains, hottest assets, links (AI on), the executive view's shape, and every key figure
    incl. the patch cycle. The fixture reaches every branch the lists read (asserted first).
    NEGATIVE: with the AI summary on the AI prompt's own inputs (links, cmdb id / data sensitivity, the asset count per
    finding) are there and equal; with it off they are not worked out at all -- and the executive view still gets every
    list. A row of a shape the database form does not mirror (an asset LIST) declines: nothing is used, the row loop runs.
    The timing of both on a larger fixture is printed ('[#1212 timing]'). NO EMOJI IN THIS FILE.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:OnTestVm = ($PSScriptRoot -like 'C:\work\si\*') -or ($PSScriptRoot -like 'C:\work\si-*')
    $script:SqlUp = $false
    if ($env:SI_TEST_LOCALSQL -or $script:OnTestVm) {
        for ($try = 0; $try -lt 6 -and -not $script:SqlUp; $try++) {
            try { $p = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=60"; $p.Open(); $p.Dispose(); $script:SqlUp = $true } catch { Start-Sleep -Seconds 5 }
        }
    }
    $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:HasSql = ($script:SqlUp -or $script:OnTestVm) -and (Test-Path -LiteralPath ([IO.Path]::Combine($root, 'sql', 'si-data-schema.sql')))
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    # the stream path's functions, exactly as the scale-out equivalence suite loads them (its harness text, taken as it is)
    $eq = Join-Path $PSScriptRoot 'SIv3-RaScaleOutEquivalence.Tests.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($eq, [ref]$null, [ref]$null)
    $script:LibText = ($ast.Find({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] -and $x.Left.Extent.Text -eq '$script:LibText' }, $true)).Right.Expression.Value
    . ([scriptblock]::Create($script:LibText)) -SIRoot $script:SIRoot
    $ra = Join-Path $script:SIRoot 'engine\risk-analysis\_shared'
    foreach ($f in 'RA-RunProgress.ps1', 'RA-AISummaryMode.ps1', 'RA-KpiTally.ps1', 'RA-TopListsSql.ps1', 'RA-ExecView.ps1') { . (Join-Path $ra $f) }
    # #1321 (S2) the findings' order index (its definition and the updater's step)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-IndexBuild.ps1')
    function script:Write-Info { param($m) }
    function script:Write-Warn2 { param($m) }

    $script:Engine = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
    $script:TopText = [IO.File]::ReadAllText((Join-Path $ra 'RA-TopListsSql.ps1'))
    # THE ROW-BY-ROW ROLLUP as the engine has it: its helpers (by the AST) and its region (between the marks)
    $eAst = [System.Management.Automation.Language.Parser]::ParseInput($script:Engine, [ref]$null, [ref]$null)
    $script:OldHelpers = (@('Test-LooksLikeHost', 'Split-ImpactedAssets', 'Get-RARowAssetKeys') | ForEach-Object {
        $n = $_; ($eAst.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)).Extent.Text }) -join "`n"
    $a = $script:Engine.IndexOf('# >>> THE ROW-BY-ROW ROLLUP'); $b = $script:Engine.IndexOf('# <<< THE ROW-BY-ROW ROLLUP')
    $script:OldRegion = $(if ($a -gt 0 -and $b -gt $a) { $script:Engine.Substring($a, $b - $a) } else { '' })

    $script:SavedGlobals = @{}
    foreach ($g in 'ReportTemplate', 'SI_ProSettingsVersion', 'FinalRiskScoreColumnName', 'SI_RiskReport_TierMultiplier_T0') { $script:SavedGlobals[$g] = (Get-Variable -Name $g -Scope Global -ValueOnly -ErrorAction SilentlyContinue) }
    $global:ReportTemplate = 'RiskAnalysis_Detailed'; $global:SI_ProSettingsVersion = 'test'; $global:FinalRiskScoreColumnName = $null

    # one text for a result (keys sorted, numbers invariant round-trip) -- two results are identical when their texts are
    function script:ConvertTo-Canon {
        param($o)
        if ($null -eq $o) { return 'null' }
        if ($o -is [System.Collections.IDictionary]) { return '{' + ((@($o.Keys) | Sort-Object | ForEach-Object { "$_=" + (ConvertTo-Canon $o[$_]) }) -join ',') + '}' }
        if ($o -is [string]) { return '"' + $o + '"' }
        if ($o -is [System.Management.Automation.PSCustomObject]) { return '{' + ((@($o.PSObject.Properties) | Sort-Object Name | ForEach-Object { $_.Name + '=' + (ConvertTo-Canon $_.Value) }) -join ',') + '}' }
        if ($o -is [System.Collections.IEnumerable]) { return '[' + ((@($o) | ForEach-Object { ConvertTo-Canon $_ }) -join ',') + ']' }
        if ($o -is [double]) { return $o.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture) }
        [string]$o
    }
    # where two canonical texts first differ (new vs old), with a little around it -- what a failure shows
    function script:Get-CanonDiff([string]$New, [string]$Old) {
        $n = [Math]::Min($New.Length, $Old.Length); $p = 0
        while ($p -lt $n -and $New[$p] -eq $Old[$p]) { $p++ }
        $s = [Math]::Max(0, $p - 120)
        'new ...{0}... | old ...{1}...' -f $New.Substring($s, [Math]::Min(260, $New.Length - $s)), $Old.Substring($s, [Math]::Min(260, $Old.Length - $s))
    }
    # what each consumer reads of an asset / a finding (-Ai: also what only the AI prompt reads)
    function script:Get-AssetFace($a, [bool]$Ai) {
        $h = [ordered]@{ Asset = [string]$a.Asset; AssetKey = [string]$a.AssetKey; TierLevel = [string]$a.TierLevel; Findings = [int]$a.Findings
                         TotalRiskScore = [double]$a.TotalRiskScore; TotalRiskScore_Weighted = [double]$a.TotalRiskScore_Weighted
                         CmdbName = [string]$a.CmdbName; CmdbCriticality = [string]$a.CmdbCriticality; Domains = @($a.Domains); TopItems = @($a.TopItems) }
        if ($Ai) { $h.CmdbId = [string]$a.CmdbId; $h.CmdbDataSensitivity = [string]$a.CmdbDataSensitivity; $h.Links = @($a.Links) }
        [pscustomobject]$h
    }
    function script:Get-FindingFace($f, [bool]$Ai) {
        $ev = ConvertTo-RAExecViewFinding -Finding $f -Rank 1
        $h = [ordered]@{ ConfId = [string]$f.ConfId; ConfName = [string]$f.ConfName; Category = [string]$f.Category; Subcategory = [string]$f.Subcategory
                         Severity = [string]$f.Severity; Domain = [string]$f.Domain; AffectedAssetCount = [int]$f.AffectedAssetCount
                         TotalRiskScore = [double]$f.TotalRiskScore; TotalRiskScore_Weighted = [double]$f.TotalRiskScore_Weighted; Hottest = @($ev.TopAffectedAssets) }
        if ($Ai) {
            $h.Links = @($f.Links)
            $h.AssetsInAll = $(if ($f.PSObject.Properties['AssetRiskScoreCount']) { [int]$f.AssetRiskScoreCount } else { [int]$f.AssetRiskScores.Count })
        }
        [pscustomobject]$h
    }
}

AfterAll {
    foreach ($g in $script:SavedGlobals.Keys) { Set-Variable -Name $g -Scope Global -Value $script:SavedGlobals[$g] }
}

Describe '#1212: what the database form reads, and when it declines (pure)' -Tag 'database' {
    It 'the AI-only values are read ONLY with the AI summary on: links, cmdb id, data sensitivity' {
        $off = Get-RATopReadNames -WithAi $false; $on = Get-RATopReadNames -WithAi $true
        foreach ($n in 'MoreDetails', 'cmdbId', 'CmdbId', 'cmdbDataSensitivity', 'CmdbDataSensitivity') {
            $off -ccontains $n | Should -BeFalse -Because "$n is read only by the AI prompt"
            $on -ccontains $n | Should -BeTrue
        }
        foreach ($n in 'RiskScoreTotal_Weighted', 'RiskScoreTotal', 'CriticalityTierLevel', 'ConfigurationId', 'AssetName', 'cmdbName', 'cmdbCriticality', 'SecuritySeverity', 'si_patch_cycle', 'ImpactedAssetCount') {
            $off -ccontains $n | Should -BeTrue -Because "$n is read by the executive view or the key figures"
        }
        $sqlOff = Get-RATopRangeSql -CollectionId 7 -Lo 0 -Hi 10 -WithAi $false
        $sqlOn = Get-RATopRangeSql -CollectionId 7 -Lo 0 -Hi 10 -WithAi $true
        # the view rows of the run, held reports left out (the pager's own filter) -- never a changed view condition
        $sqlOff | Should -Match 'AND f\.RaSeq IS NOT NULL AND f\.RaInView = 1\s*\) x;'
        (Get-RATopRangeSql -CollectionId 7 -Lo 0 -Hi 10 -Held @(4, 2) -WithAi $false) | Should -Match 'AND f\.RaInView = 1 AND f\.RaReport NOT IN \(2, 4\)\s*\) x;'
        $sqlOff | Should -Not -Match 'MoreDetails'
        # a chain of two names that differ only in case reads BOTH keys (OPENJSON paths are case-sensitive)
        $names = Get-RATopReadNames -WithAi $false
        $iLow = @(for ($q = 0; $q -lt $names.Count; $q++) { if ($names[$q] -ceq 'Subcategory') { $q } })[0]; $iUp = @(for ($q = 0; $q -lt $names.Count; $q++) { if ($names[$q] -ceq 'SubCategory') { $q } })[0]
        $iLow | Should -Not -Be $iUp
        $sqlOff | Should -Match ([regex]::Escape(('COALESCE(b.n{0}, b.n{1}) AS Sub' -f $iLow, $iUp)))
        $sqlOn | Should -Match ([regex]::Escape("'$.""MoreDetails""'"))
        (Get-RATopAssetItemsSql -WithAi $false) | Should -Not -Match '''L'''
        (Get-RATopFindingItemsSql -WithAi $false) | Should -Not -Match '''L'''
        (Get-RATopAssetsSql -WithAi $false) | Should -Not -Match 'r\.CmId'
    }
    It 'a report whose column is a read column in another case is declined (OPENJSON reads exact names, PowerShell any case)' {
        $ok = [ordered]@{ R1 = @{ Columns = [System.Collections.Generic.List[string]]@('AssetName', 'SecuritySeverity', 'SubCategory', 'Other') } }
        Test-RATopListsColumns -Reports $ok -WithAi $false | Should -Be ''
        $bad = [ordered]@{ R1 = @{ Columns = [System.Collections.Generic.List[string]]@('AssetName', 'securityseverity') } }
        Test-RATopListsColumns -Reports $bad -WithAi $false | Should -Match "names its column 'securityseverity' in another case"
        # an AI-only column in another case matters only when the AI reads it
        $md = [ordered]@{ R1 = @{ Columns = [System.Collections.Generic.List[string]]@('moredetails') } }
        Test-RATopListsColumns -Reports $md -WithAi $false | Should -Be ''
        Test-RATopListsColumns -Reports $md -WithAi $true | Should -Not -Be ''
    }
    It '#1275 (4) a column in another case is READ under that spelling, not declined -- the statement is unchanged without one' {
        # live 2026-11-17 (1.56 M rows): one report's 'CVE' (the patch cycle reads 'Cve') declined the whole pass (~4.8 h row by row)
        $rep = [ordered]@{
            R1 = @{ Columns = [System.Collections.Generic.List[string]]@('AssetName', 'SecuritySeverity', 'SubCategory', 'Other') }
            R2 = @{ Columns = [System.Collections.Generic.List[string]]@('AssetName', 'CVE', 'securityseverity', 'cmdbname') }
        }
        $v = Get-RATopCaseVariants -Reports $rep -WithAi $false
        @($v['Cve']) | Should -Be @('CVE')
        @($v['SecuritySeverity']) | Should -Be @('securityseverity')
        # a spelling the run's reports use for BOTH read names of a twin (cmdbName / CmdbName) is read for both
        @($v['cmdbName']) | Should -Be @('cmdbname'); @($v['CmdbName']) | Should -Be @('cmdbname')
        # a spelling that is itself a read name is read on its own already -- never added as a variant
        $v.ContainsKey('Subcategory') | Should -BeFalse
        $v.ContainsKey('AssetName') | Should -BeFalse
        # an AI-only column in another case is read only when the AI reads it
        (Get-RATopCaseVariants -Reports ([ordered]@{ R = @{ Columns = [System.Collections.Generic.List[string]]@('moredetails') } }) -WithAi $false).Count | Should -Be 0
        @((Get-RATopCaseVariants -Reports ([ordered]@{ R = @{ Columns = [System.Collections.Generic.List[string]]@('moredetails') } }) -WithAi $true)['MoreDetails']) | Should -Be @('moredetails')
        # the statement reads the other spelling and takes the row's one
        $names = Get-RATopReadNames -WithAi $false
        $iCve = @(for ($q = 0; $q -lt $names.Count; $q++) { if ($names[$q] -ceq 'Cve') { $q } })[0]
        $sql = Get-RATopRangeSql -CollectionId 7 -Lo 0 -Hi 10 -WithAi $false -Variants $v
        $sql | Should -Match ([regex]::Escape(("s{0}v0 nvarchar(max) '$.""CVE""'" -f $iCve)))
        $sql | Should -Match ([regex]::Escape(("ELSE COALESCE(j.s{0}, j.s{0}v0) END AS n{0}" -f $iCve)))
        # NO variant: the statement is byte for byte what it was (no change for a run whose columns all match)
        (Get-RATopRangeSql -CollectionId 7 -Lo 0 -Hi 10 -WithAi $false -Variants (Get-RATopCaseVariants -Reports ([ordered]@{ R1 = $rep.R1 }) -WithAi $false)) | Should -Be (Get-RATopRangeSql -CollectionId 7 -Lo 0 -Hi 10 -WithAi $false)
        # the pass no longer declines on it (Test-RATopListsColumns stays as the pure check; the pass reads the variants)
        $script:TopText | Should -Match ([regex]::Escape('$variants = Get-RATopCaseVariants -Reports $Stream.Reports -WithAi $WithAi'))
        $script:TopText | Should -Not -Match ([regex]::Escape('$why = Test-RATopListsColumns -Reports $Stream.Reports'))
    }
    It 'NEVER THROWS and declines: no session seam, a Summary run, a Protection Score counted in the run' {
        $st = @{ Prot = $null; Patch = (New-SIPatchCycleTally) }
        $noSession = @{ Grain = 'Detailed'; CollectionId = 5; Reports = [ordered]@{}; Invoke = { param($Sql, $Params, $Mode, $OnRow) throw "SQL mode 'session' needs a step callback (OnRow)." } }
        $r = Invoke-RATopListsInSql -Stream $noSession -KpiState $st
        $r.Status | Should -Be 'declined'; $r.Why | Should -Match 'the database pass failed'
        (Invoke-RATopListsInSql -Stream @{ Grain = 'Summary'; CollectionId = 0; Invoke = { } } -KpiState $st).Status | Should -Be 'declined'
        (Invoke-RATopListsInSql -Stream $noSession -KpiState @{ Prot = 'counted'; Patch = $null }).Why | Should -Match 'Protection Score is counted'
        Format-RATopListsLine -Result $r | Should -Match '^Top 50 lists and key figures: read row by row as before \(the database pass failed'
    }
    It 'a tier text''s sort key is the row loop''s own (tier <n> -> n, else 99)' {
        foreach ($t in @('Critical - tier 0', 'High - Tier 1', 'tier12', 'Tier  3', '0', '', 'tiered', 'x tier 2 tier 1')) {
            $old = $(if ($t -match 'tier\s*(\d+)') { [int]$Matches[1] } else { 99 })
            Get-RATopTierSortKey -Text $t | Should -Be $old -Because "'$t'"
        }
    }
    It 'a group of rows with the same six values adds what the rows add one by one (Add-RAKpiRowFigures -Count)' {
        $rows = @(foreach ($i in 0..299) {
            [pscustomobject]@{ SecuritySeverity = @('Critical', 'High', 'medium', 'Low', '')[$i % 5]; SecurityDomain = @('Endpoint', 'PublicIp', '', 'Identity')[$i % 4]
                               Report = @('Device_X_Detailed', 'Identity_Y', 'Azure_Z')[$i % 3]; RiskScoreKPI = @(80, '55', $null)[$i % 3]; CriticalityTier = @(0, 1, '2', 3, 'x')[$i % 5]
                               ImpactedAssetCount = @(1, '5', $null, 12)[$i % 4] } })
        $one = New-RAKpiState; foreach ($r in $rows) { Add-RAKpiRowFigures -State $one -Row $r -Count 1 }
        $grp = New-RAKpiState
        foreach ($g in @($rows | Group-Object { '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.SecuritySeverity, $_.SecurityDomain, $_.Report, $_.RiskScoreKPI, $_.CriticalityTier, $_.ImpactedAssetCount })) {
            Add-RAKpiRowFigures -State $grp -Row $g.Group[0] -Count $g.Count
        }
        $one.Rows = 300; $grp.Rows = 300
        (ConvertTo-Canon (Complete-RAKpiState -State $grp)) | Should -Be (ConvertTo-Canon (Complete-RAKpiState -State $one))
    }
    It 'a stored value comes back as the row decoder hands it over (a JSON number a number, a text a text)' {
        ConvertFrom-RATopStoredValue -Text '5' -AsJsonNumber $true | Should -BeOfType [long]
        ConvertFrom-RATopStoredValue -Text '5.0' -AsJsonNumber $true | Should -BeOfType [double]
        ConvertFrom-RATopStoredValue -Text '5.0' -AsJsonNumber $false | Should -Be '5.0'
        ConvertFrom-RATopStoredValue -Text 'n/a' -AsJsonNumber $true | Should -Be 'n/a'
        ConvertFrom-RATopStoredValue -Text $null -AsJsonNumber $true | Should -BeNullOrEmpty
    }
    It 'a mapping goes to the database as one JSON text; a score as its 64 bits (exact)' {
        foreach ($d in @(0.1, 12.5, 0.25, 7.0, -3.75, 1e-300, 123456789.123, 0.0, 9007199254740991.0)) {
            $me = ConvertTo-RATopExactDouble -Value $d
            ([double]$me.M * [Math]::Pow(2, $me.E)) | Should -Be $d -Because "$d is m x 2^e exactly"
            [Math]::Abs($me.M) | Should -BeLessThan 9007199254740992
        }
        { ConvertTo-RATopExactDouble -Value ([double]::NaN) } | Should -Throw
        $s = Get-RATopMapInsertSql -Table 'num' -SqlType 'float' -Pairs @(@{ H = 'AB'; V = 12.5 }) -Bits
        $s | Should -Match '"m":25,"e":-1'
        $s | Should -Match 'CONVERT\(float, m\.m\) \* POWER\(CONVERT\(float, 2\), m\.e\)'
        { Get-RATopMapInsertSql -Table 'x;drop' -SqlType 'int' -Pairs @() } | Should -Throw
        (Get-RATopMapInsertSql -Table 'cyc' -SqlType 'nvarchar(16)' -Pairs @(@{ H = 'AB'; V = "it's" })) | Should -Match "it''s"
    }
}

Describe '#1212: the engine wiring' {
    It 'a Detailed run with its result in SQL and the stored Protection Score works the lists out in the database first' {
        $script:Engine | Should -Match ([regex]::Escape(". (Join-Path `$PSScriptRoot '_shared/RA-TopListsSql.ps1')"))
        $script:Engine | Should -Match ([regex]::Escape("if (`$script:RAStreamOn -and `$null -ne `$script:RAStream -and [string]`$script:RAStream.Grain -eq 'Detailed' -and (Test-RAKpiProtectionFromStore)) {"))
        $script:Engine | Should -Match ([regex]::Escape('-Collapse $isDetailedTemplate -WithAi (-not $script:_RATopListsOnly)'))
        $script:Engine | Should -Match ([regex]::Escape('Write-Info (Format-RATopListsLine -Result $__sb)'))
        # the progress tick (#1180) while the rows are read in the database
        $script:Engine | Should -Match ([regex]::Escape("New-RAProgressTicker -Stream `$script:RAStream -What 'the Top 50 lists and key figures read the rows in the database'"))
        $script:TopText | Should -Match ([regex]::Escape('Step-SIStepProgressTicker -Ticker $Progress -Done $rows'))
        # paced by the database's own load
        $script:TopText | Should -Match ([regex]::Escape('Invoke-SISqlPacing -Invoke $inv -LastBatchMs $lastMs -Log $Log'))
    }
    It 'a declined pass leaves nothing behind: the row-by-row rollup runs as before (the else of the database pass)' {
        $script:OldRegion | Should -Not -BeNullOrEmpty
        $script:OldRegion | Should -Match ([regex]::Escape('$__aiPager = if ($script:RAStreamOn) { New-RARowPager -Stream $script:RAStream -Source View }'))
        $script:Engine | Should -Match '(?s)if \(\$null -ne \$__sb\) \{.{0,1800}\} else \{\s+# >>> THE ROW-BY-ROW ROLLUP'
        $script:Engine | Should -Match '(?s)# <<< THE ROW-BY-ROW ROLLUP\s+\}   # close #1212'
    }
    It 'equal assets / findings keep one order in the row loop too: where each first appears is the last sort key' {
        $script:OldRegion | Should -Match ([regex]::Escape('@{Expression="FirstSeen";Ascending=$true} |'))
        $script:OldRegion | Should -Match ([regex]::Escape('@{Expression="AffectedAssetCount";Descending=$true}, @{Expression="FirstSeen";Ascending=$true}'))
        $script:OldRegion | Should -Match 'FirstSeen\s+= \$assetAgg\.Count'
        $script:OldRegion | Should -Match 'FirstSeen\s+= \$findingAgg\.Count'
    }
    It 'the AI prompt reads the asset count of a finding from the database pass when it has one' {
        $script:Engine | Should -Match ([regex]::Escape("`$__arsN = if (`$f.PSObject.Properties['AssetRiskScoreCount']) { [int]`$f.AssetRiskScoreCount } else { [int]`$f.AssetRiskScores.Count }"))
        $script:Engine | Should -Match ([regex]::Escape('Asset rollup:   $($__assetsTotal) unique assets'))
    }
}

# #1321 (S2) in BOTH states of the findings' order index: 'before' = IX_Finding_RaOrder (rows of equal score in the order they
# were written, as before), 'key' = IX_Finding_RaOrderKey (in the order of their finding's key) -- the proof is exact in each
Describe '#1212: identical results -- the row-by-row rollup and the database form on the same stored rows (SQL Server), order index <State>' -Skip:(-not $script:HasSql) -ForEach @(@{ State = 'before' }, @{ State = 'key' }) {
    BeforeAll {
        $up = $false
        for ($try = 0; $try -lt 3 -and -not $up; $try++) {
            try { $p = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=60"; $p.Open(); $p.Dispose(); $up = $true } catch { Start-Sleep -Seconds 5 }
        }
        if (-not $up) { throw 'SQL Server did not answer -- the proof did not run' }
        $script:Dbs = New-Object System.Collections.Generic.List[string]
        function script:New-Db([string]$Tag) {
            $name = 'si_test_top50_{0}_{1}' -f $Tag, [guid]::NewGuid().ToString('N').Substring(0, 6)
            $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
            $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$name]"; $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$name;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $cn.Open(); try { foreach ($f in 'sql\si-data-schema.sql', 'sql\si-identity-schema.sql') { if (Test-Path -LiteralPath (Join-Path $script:SIRoot $f)) { $c = $cn.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)); [void]$c.ExecuteNonQuery() } } } finally { $cn.Dispose() }
            $script:Dbs.Add($name)
            $name
        }
        # #1321 (S2): the findings' order index of a state -- 'key': IX_Finding_RaOrderKey only; 'before': IX_Finding_RaOrder only
        function script:Set-OrderIndexState([string]$Db, [string]$State) {
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 300
                $c.CommandText = if ($State -eq 'key') {
                    "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Finding_RaOrderKey' AND object_id = OBJECT_ID(N'sidata.Finding')) EXEC (N'$((Get-SIRaOrderIndexDefinition).Statement)'); " +
                    "IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Finding_RaOrder' AND object_id = OBJECT_ID(N'sidata.Finding')) DROP INDEX IX_Finding_RaOrder ON sidata.Finding;"
                } else {
                    "IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Finding_RaOrderKey' AND object_id = OBJECT_ID(N'sidata.Finding')) DROP INDEX IX_Finding_RaOrderKey ON sidata.Finding; " +
                    "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Finding_RaOrder' AND object_id = OBJECT_ID(N'sidata.Finding')) CREATE INDEX IX_Finding_RaOrder ON sidata.Finding (CollectionId, RaSort DESC, RaSeq) INCLUDE (RaReport, RaInView) WHERE RaSeq IS NOT NULL;"
                }
                [void]$c.ExecuteNonQuery()
            } finally { $cn.Dispose() }
        }        # the seam as the engine's (New-SIDataSqlInvoke): a connection per call; mode 'session' = ONE connection for the
        # caller's batches (#temp tables live from one to the next), its reader hands DBNull as $null
        function script:New-SessionSeam([string]$Db) {
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
            { param($Sql, $Params, $Mode, $OnRow)
              $cn = New-Object System.Data.SqlClient.SqlConnection $cs; $cn.Open()
              try {
                  if ($Mode -eq 'session') {
                      $sc0 = $cn
                      $run = { param([string]$StepSql, [string]$StepMode)
                          $sc = $sc0.CreateCommand(); $sc.CommandText = $StepSql; $sc.CommandTimeout = 900
                          switch ($StepMode) {
                              'scalar' { $v = $sc.ExecuteScalar(); if ($v -is [System.DBNull]) { $null } else { $v } }
                              'reader' { $rd = $sc.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                                  try { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) } } finally { $rd.Close() }
                                  , $out.ToArray() }
                              default { [void]$sc.ExecuteNonQuery() }
                          } }.GetNewClosure()
                      return (& $OnRow $run)
                  }
                  $cmd = $cn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 900
                  if ($Params) { foreach ($k in $Params.Keys) { $v = $Params[$k]; [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $v) { [System.DBNull]::Value } else { $v })) } }
                  switch ($Mode) {
                      { $_ -in 'reader', 'rows' } { $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                          try { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $out.Add($h) } } finally { $rd.Close() }
                          , $out.ToArray() }
                      'scalar' { $cmd.ExecuteScalar() }
                      default { [void]$cmd.ExecuteNonQuery() }
                  }
              } finally { $cn.Dispose() } }.GetNewClosure()
        }

        # THE ROWS: every branch the lists and the figures read. Per asset: a name (a case twin with no id = the SAME asset;
        # a name with a comma; a trailing space; DeviceName only; none at all), an id or not (a blank one = by name), a tier
        # text (0..3, 'Tier2', blank, absent -> CriticalityTier as a number); per finding: CVE ids shared across assets (a
        # lower-case twin = the SAME finding, its CVE bucket collapsed per asset), non-CVE ids, 'CVE-2026-12a' (not a CVE),
        # scores with ties, a decimal comma and spaces in text, blank names (the first non-blank wins), cmdb values only on
        # later rows (first seen), reference texts with more than 6 links, an upper-case 'HTTP://' (no link), duplicates; the
        # key figures' severities / domains ('PublicIp', blank + report name) / tiers / ImpactedAssetCount (a number, a text,
        # 'n/a', absent) / RiskScoreKPI; the patch cycle's CVE rows with updates, a given cycle, an unknown month, no update.
        function script:New-Top50Rows([int]$Report, [int]$Assets, [int]$PerAsset, [int]$Seed) {
            $rng = [System.Random]::new($Seed)
            $tiers = @('Critical - tier 0', 'High - tier 1', 'Medium - tier 2', 'Low - tier 3', 'Tier2', '', $null)
            $sevs = @('Critical', 'Very High', 'High', 'Medium-High', 'Medium', 'Low', 'Informational', '')
            $doms = @('Endpoint', 'Identity', 'Azure', 'PublicIP', 'PublicIp', '', $null)
            $repNames = @('Device_Vulnerabilities_Detailed', 'Identity_Stale_Accounts', 'Attack_Paths_Public_IP_to_VM', 'Some_Other_Report')
            $updates = @(@('5127648', 'October 2026 Security Updates'), @('5124008', 'September 2026 Security Updates'), @('5040948', 'March 2025 Security Updates'), @('', ''), @('5099999', 'Cumulative update'))
            $ws = @(10, 20, 20, 30, 45, 45, 60, 90)
            $out = New-Object System.Collections.Generic.List[object]
            for ($a = 0; $a -lt $Assets; $a++) {
                $tier = $tiers[$a % $tiers.Count]
                for ($c = 0; $c -lt $PerAsset; $c++) {
                    $h = [ordered]@{}
                    # the asset
                    if ($a % 29 -eq 7) { }                                          # no asset at all
                    elseif ($a % 13 -eq 5) { $h['DeviceName'] = ('dev{0}.contoso.test' -f $a) }
                    elseif ($a % 17 -eq 3) { $h['AssetName'] = 'HOST-TWIN' }
                    elseif ($a % 17 -eq 4) { $h['AssetName'] = 'host-twin' }
                    elseif ($a % 19 -eq 6) { $h['AssetName'] = 'Doe, Jane (Admin)' }
                    elseif ($a % 23 -eq 8) { $h['AssetName'] = (' host{0} ' -f $a) }
                    else { $h['AssetName'] = ('host{0}' -f $a) }
                    if ($a % 3 -eq 0 -and $a % 17 -ne 3 -and $a % 17 -ne 4) { $h['AssetId'] = ('AID-{0:d4}' -f $a) } elseif ($a % 11 -eq 2) { $h['AssetId'] = '   ' }
                    $h['SI_AssetId'] = ('aid-{0}' -f $a); $h['si_ci_id'] = ('ci-{0}' -f ($a % 37))
                    if ($null -ne $tier) { $h['CriticalityTierLevel'] = $tier }
                    $h['CriticalityTier'] = @(0, 1, 2, 3, '2', 'x')[($a + $c) % 6]
                    # the finding
                    $k = $rng.Next(0, 90)
                    if ($k -lt 50) { $cid = ('CVE-2026-{0:d4}' -f ($k % 25)); if ($k % 7 -eq 0) { $cid = $cid.ToLowerInvariant() } }
                    elseif ($k -lt 80) { $cid = ('scid-{0}' -f ($k % 30)) }
                    elseif ($k -lt 85) { $cid = 'CVE-2026-12a' }
                    else { $cid = ('Rec-{0}' -f ($k % 4)) }
                    $h['ConfigurationId'] = $cid
                    $h['ConfigurationName'] = $(if ($rng.Next(0, 9) -eq 0) { '   ' } else { 'Fix ' + $cid.ToUpperInvariant() })
                    $h['Category'] = @('Vulnerabilities', 'Configuration', 'Identity')[$k % 3]
                    if ($k % 5 -ne 0) { $h['Subcategory'] = @('CVEs', 'Hardening')[$k % 2] } else { $h['SubCategory'] = 'Mixed' }
                    $h['SecuritySeverity'] = $sevs[$rng.Next(0, $sevs.Count)]
                    if ($h['SecuritySeverity'] -eq '') { $h['Severity'] = 'High' }
                    $d = $doms[$rng.Next(0, $doms.Count)]; if ($null -ne $d) { $h['SecurityDomain'] = $d }
                    $h['Report'] = $repNames[($Report + $c) % $repNames.Count]
                    $h['RiskScoreTotal_Weighted'] = $ws[$rng.Next(0, $ws.Count)]
                    $h['RiskScoreTotal'] = @(12, 12.5, '12,5', ' 7 ', 30, 0.25)[$rng.Next(0, 6)]
                    $h['RiskScoreKPI'] = @(80, 55, '40', 100)[$rng.Next(0, 4)]
                    $iac = $rng.Next(0, 5); if ($iac -eq 0) { $h['ImpactedAssetCount'] = 1 } elseif ($iac -eq 1) { $h['ImpactedAssetCount'] = '5' } elseif ($iac -eq 2) { $h['ImpactedAssetCount'] = 'n/a' } elseif ($iac -eq 3) { $h['ImpactedAssetCount'] = 12 }
                    if ($c -gt 0 -and $a % 4 -eq 1) { $h['cmdbName'] = ('Svc-{0}' -f ($a % 9)); $h['cmdbCriticality'] = @('High', 'Low')[$a % 2]; $h['cmdbId'] = ('CI{0}' -f $a); $h['cmdbDataSensitivity'] = 'Confidential' }
                    elseif ($a % 4 -eq 1) { $h['cmdbName'] = '  ' }
                    $links = @(for ($l = 0; $l -lt (1 + ($k % 9)); $l++) { 'https://kb.example.test/{0}/{1}' -f ($k % 13), $l })
                    if ($rng.Next(0, 4) -ne 0) { $h['MoreDetails'] = ('See {0}; HTTP://upper.example.test/x and https://nvd.nist.gov/vuln/detail/{1}.' -f ($links -join ', '), $cid) }
                    if ($cid -like 'CVE-*') {
                        $u = $updates[($a + $k) % $updates.Count]
                        if ($u[0]) { $h['si_fix_recommended_update_id'] = $u[0]; $h['si_fix_recommended_update'] = $u[1] }
                        if ($k % 11 -eq 0) { $h['si_patch_cycle'] = 'Catch-up (older than 1 month)' }
                    }
                    $h['RiskFactor_Probability_Detailed'] = ''; $h['RiskFactor_Consequence_Detailed'] = ''
                    $out.Add([pscustomobject]$h)
                }
            }
            # two assets that are equal on every sort key: their order is where each first appears
            foreach ($tw in 'tie-b', 'tie-a') {
                $out.Add([pscustomobject][ordered]@{ AssetName = $tw; CriticalityTierLevel = 'Critical - tier 0'; CriticalityTier = 0; ConfigurationId = ('TIE-{0}' -f $Report); ConfigurationName = 'Tie'
                    Category = 'Configuration'; Subcategory = 'Hardening'; SecuritySeverity = 'High'; SecurityDomain = 'Endpoint'; Report = 'Device_Vulnerabilities_Detailed'
                    RiskScoreTotal_Weighted = 500; RiskScoreTotal = 40; RiskScoreKPI = 50; ImpactedAssetCount = 1; si_ci_id = $tw; RiskFactor_Probability_Detailed = ''; RiskFactor_Consequence_Detailed = '' })
            }
            $out.ToArray()
        }
        # ONE run's stored result through the engine's own stream path: per report its rows written (every 23rd outside the
        # view), finished in SQL (the duplicates kept once, the shared trace names); -Held: that report is held back
        # -Reverse (#1321 S2): each report's second slice written before its first (another slice / worker order, the same rows)
        function script:New-StoredRun([string]$Db, [int]$Reports, [int]$Assets, [int]$PerAsset, [int]$Held = 0, [scriptblock]$Mutate, [switch]$Reverse) {
            $s = New-RAStream -Invoke (New-SessionSeam -Db $Db) -Grain Detailed -CollectionTime $script:CT -RunId 'top50' -Log { param($l, $t) }
            for ($r = 1; $r -le $Reports; $r++) {
                $name = 'Top50Gen{0}_Detailed' -f $r
                $null = Start-RAStreamReport -Stream $s -ReportName $name -Staged $false
                $rows = @(New-Top50Rows -Report $r -Assets $Assets -PerAsset $PerAsset -Seed (1212 + $r))
                # (#1275 (4): the report's number is handed too -- a mutation may change ONE report's columns)
                if ($Mutate) { & $Mutate $rows $r }
                foreach ($x in $rows) { Add-Member -InputObject $x -NotePropertyName CollectionTime -NotePropertyValue $script:CT -Force }
                Set-RATraceIdentity -Rows $rows -IsDetailed $true
                $cols = New-Object 'System.Collections.Generic.List[string]'; $seen = @{}
                foreach ($x in $rows) { foreach ($pn in $x.PSObject.Properties.Name) { if (-not $seen.ContainsKey($pn)) { $seen[$pn] = 1; $cols.Add($pn) } } }
                Add-RAStreamColumns -Stream $s -Columns $cols.ToArray()
                $view = New-Object 'System.Collections.Generic.HashSet[object]'
                for ($i = 0; $i -lt $rows.Count; $i++) { if ($i % 23 -ne 22) { [void]$view.Add($rows[$i]) } }
                $half = [int][Math]::Floor($rows.Count / 2)
                if ($Reverse) { $null = Write-RAStreamRows -Stream $s -Rows @($rows[$half..($rows.Count - 1)]) -Bucket '2/2' -InView $view -IsDetailedShape $true }
                $null = Write-RAStreamRows -Stream $s -Rows @($rows[0..($half - 1)]) -Bucket '1/2' -InView $view -IsDetailedShape $true
                if (-not $Reverse) { $null = Write-RAStreamRows -Stream $s -Rows @($rows[$half..($rows.Count - 1)]) -Bucket '2/2' -InView $view -IsDetailedShape $true }
                $null = Complete-RAStreamReport -Stream $s
                if ($r -eq $Held) { $null = Add-RAStreamHeldReport -Stream $s -ReportName $name -Ordinal ([int]$s.Reports[$name].Ordinal) -Cause 'test: held back' }
            }
            $s
        }
        # OLD: the engine's row-by-row rollup region, run as it is, then the key figures' block (Invoke-RAKpiPass)
        function script:Invoke-OldRollup($Stream) {
            $script:RAStreamOn = $true; $script:RAStream = $Stream
            $script:RAViewCount = [long](Get-RAStreamCount -Stream $Stream -Source View)
            $script:RAKpiFromAiPass = $null
            $TopN = $script:RAViewCount; $TopAssetsN = 50; $TopFindingsN = 50; $colRiskScore = 'RiskScoreTotal_Weighted'; $isDetailedTemplate = $true; $topRows = @()
            $sw = [Diagnostics.Stopwatch]::StartNew()
            . ([scriptblock]::Create($script:OldHelpers))
            . ([scriptblock]::Create($script:OldRegion))
            $kp = Invoke-RAKpiPass -FromAiPass $script:RAKpiFromAiPass -NewPager { New-RARowPager -Stream $Stream -Source View }
            $kpi = Complete-RAKpiState -State $kp.State
            $sec = $sw.Elapsed.TotalSeconds
            [pscustomobject]@{ Assets = @($assetRanked); Findings = @($findingRanked); Total = [long]$__assetsTotal; Kpi = $kpi; Rows = [long]$__aiRows; FromAi = [bool]$kp.FromAiPass; Seconds = $sec }
        }
        # NEW: the database form; its key figures through the same Invoke-RAKpiPass / Complete-RAKpiState
        function script:Invoke-NewRollup($Stream, [bool]$Ai) {
            $script:RAStreamOn = $true; $script:RAStream = $Stream
            $view = [long](Get-RAStreamCount -Stream $Stream -Source View)
            $r = Invoke-RATopListsInSql -Stream $Stream -ViewRows $view -Collapse $true -WithAi $Ai -KpiState (New-RAKpiState)
            $kpi = $null
            if ($r.Status -eq 'ok') { $kp = Invoke-RAKpiPass -FromAiPass $r.KpiState -NewPager { throw 'the key figures must not read the rows again' }; $kpi = Complete-RAKpiState -State $kp.State }
            [pscustomobject]@{ R = $r; Assets = @($r.TopAssets); Findings = @($r.TopFindings); Total = [long]$r.Assets; Kpi = $kpi; Rows = [long]$r.Rows; Seconds = [double]$r.Seconds }
        }

        $script:Db = New-Db -Tag 'same'
        # the order index of the state (a fresh database gets the key index; 'before' = the index as installs have it today)
        Set-OrderIndexState -Db $script:Db -State $State
        $script:Run = New-StoredRun -Db $script:Db -Reports 4 -Assets 120 -PerAsset 4 -Held 4
        $script:Run.OrderKey | Should -Be ($State -eq 'key') -Because 'the run reads the index state once, when it begins'
        $script:Old = Invoke-OldRollup -Stream $script:Run
        $script:NewAi = Invoke-NewRollup -Stream $script:Run -Ai $true
        $script:NewOff = Invoke-NewRollup -Stream $script:Run -Ai $false
    }
    AfterAll {
        foreach ($d in @($script:Dbs)) {
            try {
                $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
                $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "ALTER DATABASE [$d] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$d];"; $c.CommandTimeout = 120; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            } catch { }
        }
    }

    It 'the fixture reaches every branch: more than 50 assets and findings, ties, the collapse, twins, first-seen cmdb, links over 6, the patch cycle' {
        $script:NewAi.R.Status | Should -Be 'ok' -Because $script:NewAi.R.Why
        $script:NewOff.R.Status | Should -Be 'ok' -Because $script:NewOff.R.Why
        $script:Old.Total | Should -BeGreaterThan 50
        $script:Old.Assets.Count | Should -Be 50
        $script:Old.Findings.Count | Should -Be 50
        $script:Old.Rows | Should -BeGreaterThan 1000
        $script:NewAi.R.Kept | Should -BeLessThan ($script:NewAi.Rows - $script:NewAi.R.NoAsset) -Because 'the *_Detailed collapse removed rows'
        $script:NewAi.R.NoAsset | Should -BeGreaterThan 0
        # an exact tie on every sort key of the asset list (the two 'tie-' assets)
        $ix = @(for ($i = 0; $i -lt $script:Old.Assets.Count; $i++) { if ([string]$script:Old.Assets[$i].Asset -like 'tie-*') { $i } })
        $ix.Count | Should -Be 2
        $t0 = $script:Old.Assets[$ix[0]]; $t1 = $script:Old.Assets[$ix[1]]
        ($t0.TotalRiskScore_Weighted -eq $t1.TotalRiskScore_Weighted -and $t0.TotalRiskScore -eq $t1.TotalRiskScore -and $t0.Findings -eq $t1.Findings -and $t0.TierLevel -eq $t1.TierLevel) | Should -BeTrue
        @($script:Old.Assets | Where-Object { $_.AssetKey -eq 'name:host-twin' }).Count | Should -BeLessOrEqual 1
        @($script:Old.Assets | Where-Object { [string]$_.CmdbName -like 'Svc-*' }).Count | Should -BeGreaterThan 0
        @($script:Old.Assets | Where-Object { @($_.Links).Count -eq 6 }).Count | Should -BeGreaterThan 0
        $script:Old.Kpi.PatchCycle.Findings | Should -BeGreaterThan 0
        @($script:Old.Kpi.PatchCycle.CatchUpFixes).Count | Should -BeGreaterThan 0
    }
    It 'THE SAME TOP 50 ASSETS in the same order (ties included), with every value the executive view reads' {
        $old = @($script:Old.Assets | ForEach-Object { Get-AssetFace $_ $false })
        $new = @($script:NewOff.Assets | ForEach-Object { Get-AssetFace $_ $false })
        $new.Count | Should -Be $old.Count
        for ($i = 0; $i -lt $old.Count; $i++) { $a1 = ConvertTo-Canon $new[$i]; $b1 = ConvertTo-Canon $old[$i]; $a1 | Should -Be $b1 -Because ("asset rank {0}: {1}" -f ($i + 1), (Get-CanonDiff $a1 $b1)) }
        $script:NewOff.Total | Should -Be $script:Old.Total
        # the executive view's own shape, as the web app reads it
        $ev = { param($l) @(for ($i = 0; $i -lt $l.Count; $i++) { ConvertTo-RAExecViewAsset -Asset $l[$i] -Rank ($i + 1) }) | ConvertTo-Json -Depth 6 -Compress }
        (& $ev $script:NewOff.Assets) | Should -Be (& $ev $script:Old.Assets)
    }
    It 'THE SAME TOP 50 FINDINGS in the same order, with their five hottest assets' {
        $old = @($script:Old.Findings | ForEach-Object { Get-FindingFace $_ $false })
        $new = @($script:NewOff.Findings | ForEach-Object { Get-FindingFace $_ $false })
        $new.Count | Should -Be $old.Count
        for ($i = 0; $i -lt $old.Count; $i++) { $a1 = ConvertTo-Canon $new[$i]; $b1 = ConvertTo-Canon $old[$i]; $a1 | Should -Be $b1 -Because ("finding rank {0}: {1}" -f ($i + 1), (Get-CanonDiff $a1 $b1)) }
        $ev = { param($l) @(for ($i = 0; $i -lt $l.Count; $i++) { ConvertTo-RAExecViewFinding -Finding $l[$i] -Rank ($i + 1) }) | ConvertTo-Json -Depth 6 -Compress }
        (& $ev $script:NewOff.Findings) | Should -Be (& $ev $script:Old.Findings)
    }
    It 'THE SAME KEY FIGURES: every domain score, severity count, total and the patch cycle -- and no row is read again' {
        $script:NewOff.Kpi | Should -Not -BeNullOrEmpty
        (ConvertTo-Canon $script:NewOff.Kpi) | Should -Be (ConvertTo-Canon $script:Old.Kpi)
        (ConvertTo-Canon $script:NewAi.Kpi) | Should -Be (ConvertTo-Canon $script:Old.Kpi)
        $script:Old.FromAi | Should -BeTrue -Because 'the row loop handed its tally to the key figures (one read of the rows)'
        $script:NewOff.Rows | Should -Be $script:Old.Rows
    }
    It 'NEGATIVE -- AI on: the AI prompt still gets its own inputs (links, cmdb id + data sensitivity, assets in all), equal to the row loop''s' {
        $old = @($script:Old.Assets | ForEach-Object { Get-AssetFace $_ $true })
        $new = @($script:NewAi.Assets | ForEach-Object { Get-AssetFace $_ $true })
        for ($i = 0; $i -lt $old.Count; $i++) { $a1 = ConvertTo-Canon $new[$i]; $b1 = ConvertTo-Canon $old[$i]; $a1 | Should -Be $b1 -Because ("asset rank {0}: {1}" -f ($i + 1), (Get-CanonDiff $a1 $b1)) }
        $oldF = @($script:Old.Findings | ForEach-Object { Get-FindingFace $_ $true })
        $newF = @($script:NewAi.Findings | ForEach-Object { Get-FindingFace $_ $true })
        for ($i = 0; $i -lt $oldF.Count; $i++) { $a1 = ConvertTo-Canon $newF[$i]; $b1 = ConvertTo-Canon $oldF[$i]; $a1 | Should -Be $b1 -Because ("finding rank {0}: {1}" -f ($i + 1), (Get-CanonDiff $a1 $b1)) }
        @($script:NewAi.Assets | Where-Object { @($_.Links).Count -gt 0 }).Count | Should -BeGreaterThan 0
        @($script:NewAi.Assets | Where-Object { $_.CmdbId }).Count | Should -BeGreaterThan 0
        @($script:NewAi.Findings | Where-Object { $_.AssetRiskScoreCount -gt 5 }).Count | Should -BeGreaterThan 0
    }
    It 'AI off: what only the AI prompt reads is not worked out at all -- and the executive view still gets every list' {
        @($script:NewOff.Assets | Where-Object { @($_.Links).Count -gt 0 -or $_.CmdbId -or $_.CmdbDataSensitivity }).Count | Should -Be 0
        @($script:NewOff.Findings | Where-Object { @($_.Links).Count -gt 0 }).Count | Should -Be 0
        $v = New-RAExecViewSnapshot -Grain Detailed -ReportTemplate 'RiskAnalysis_Detailed' -GeneratedAtUtc ([datetime]::UtcNow) -Mode PerReport -Leader Detailed -Kpi $script:NewOff.Kpi `
                -AISummaryEnabled $false -TopAssets $script:NewOff.Assets -TopFindings $script:NewOff.Findings
        @($v.TopAssets).Count | Should -Be 50
        @($v.TopFindings).Count | Should -Be 50
        $v.Kpi.TotalRows | Should -Be $script:Old.Kpi.TotalRows
    }
    It 'a stored row with an asset LIST (not mirrored) declines: nothing is used and the row loop reads the rows as before' {
        $db = New-Db -Tag 'list'
        $s = New-StoredRun -Db $db -Reports 1 -Assets 20 -PerAsset 2 -Mutate { param($rows) $rows[5] | Add-Member -NotePropertyName ImpactedAssetsList -NotePropertyValue @('a', 'b') -Force }
        $r = Invoke-NewRollup -Stream $s -Ai $false
        $r.R.Status | Should -Be 'declined'
        $r.R.Why | Should -Match 'asset list'
        # the line names the field and its report, never a value of it
        $r.R.Why | Should -Match "'ImpactedAssetsList' in the report '[^']+'"
        $r.R.Seconds | Should -BeGreaterThan 0
        @($r.R.TopAssets).Count | Should -Be 0
        $r.R.KpiState | Should -BeNullOrEmpty
        Format-RATopListsLine -Result $r.R | Should -Match 'read row by row as before'
        # a different row count than the run's own is declined too
        (Invoke-RATopListsInSql -Stream $s -ViewRows 1 -Collapse $true -WithAi $false -KpiState (New-RAKpiState)).Status | Should -Be 'declined'
    }
    It '#1501 x B''s note: a report whose ONLY CVE column is spelled CVE -- the key figures (the patch cycle) as 3.1.56 read them (the stream''s report columns empty) and as now, against the row loop (printed)' {
        # the live shape: report 2's CVE is in 'CVE' only (its ConfigurationId is not a CVE id), its severity 'securityseverity'
        $mut = {
            param($rows, $r)
            if ($r -ne 2) { return }
            foreach ($x in $rows) {
                $p = $x.PSObject.Properties['SecuritySeverity']
                if ($p) { $val = $p.Value; [void]$x.PSObject.Properties.Remove('SecuritySeverity'); $x | Add-Member -NotePropertyName securityseverity -NotePropertyValue $val -Force }
                if ([string]$x.ConfigurationId -like 'CVE-*') { $x | Add-Member -NotePropertyName CVE -NotePropertyValue ([string]$x.ConfigurationId).ToUpperInvariant() -Force; $x.ConfigurationId = 'PublicIPWithCVE' }
            }
        }
        $db = New-Db -Tag 'spell'
        $s = New-StoredRun -Db $db -Reports 3 -Assets 120 -PerAsset 4 -Mutate $mut
        (@($s.Reports['Top50Gen2_Detailed'].Columns) -ccontains 'CVE') | Should -BeTrue -Because 'the fixture really carries the other spelling'
        $o = Invoke-OldRollup -Stream $s
        $now = Invoke-NewRollup -Stream $s -Ai $false
        # 3.1.56: every report's stream columns were empty (#1501) -- so no other spelling was known to the database pass
        $keep = @{}; foreach ($k in @($s.Reports.Keys)) { $keep[$k] = @($s.Reports[$k].Columns); $s.Reports[$k].Columns.Clear(); $s.Reports[$k].ColSet.Clear() }
        try { $old = Invoke-NewRollup -Stream $s -Ai $false }
        finally { foreach ($k in @($keep.Keys)) { foreach ($c in $keep[$k]) { if ($s.Reports[$k].ColSet.Add($c)) { $s.Reports[$k].Columns.Add($c) } } } }
        $now.R.Status | Should -Be 'ok'; $old.R.Status | Should -Be 'ok'
        $ko = ConvertTo-Canon $o.Kpi; $kn = ConvertTo-Canon $now.Kpi; $k5 = ConvertTo-Canon $old.Kpi
        Write-Host ('    NOW vs the row loop: {0}' -f $(if ($kn -eq $ko) { 'the same key figures' } else { Get-CanonDiff $kn $ko }))
        Write-Host ('    3.1.56 SHAPE vs the row loop: {0}' -f $(if ($k5 -eq $ko) { 'the same key figures' } else { Get-CanonDiff $k5 $ko }))
        $fo = @($o.Findings | ForEach-Object { ConvertTo-Canon (Get-FindingFace $_ $false) }) -join "`n"; $f5 = @($old.Findings | ForEach-Object { ConvertTo-Canon (Get-FindingFace $_ $false) }) -join "`n"
        Write-Host ('    3.1.56 SHAPE Top findings vs the row loop: {0}' -f $(if ($f5 -eq $fo) { 'the same' } else { 'different' }))
        $kn | Should -Be $ko -Because 'now: every key figure equals the row loop''s'
    }
    It '#1275 (4) a report naming read columns in ANOTHER CASE (CVE, securityseverity, cmdbname): the database form runs and gives the row loop''s lists and figures field by field' {
        # the live case: ONE report of the run spells columns differently (Attack_Paths_..._CVE_Exploitation: 'CVE')
        $script:CaseMutate = {
            param($rows, $r)
            if ($r -ne 2) { return }
            foreach ($x in $rows) {
                foreach ($pair in @(@('SecuritySeverity', 'securityseverity'), @('cmdbName', 'cmdbname'))) {
                    $p = $x.PSObject.Properties[$pair[0]]
                    if ($p) { $val = $p.Value; [void]$x.PSObject.Properties.Remove($pair[0]); $x | Add-Member -NotePropertyName $pair[1] -NotePropertyValue $val -Force }
                }
                if ([string]$x.ConfigurationId -like 'CVE-*') { $x | Add-Member -NotePropertyName CVE -NotePropertyValue ([string]$x.ConfigurationId).ToUpperInvariant() -Force }
            }
        }
        $db = New-Db -Tag 'case'
        $s = New-StoredRun -Db $db -Reports 3 -Assets 120 -PerAsset 4 -Mutate $script:CaseMutate
        (@($s.Reports['Top50Gen2_Detailed'].Columns) -ccontains 'CVE') | Should -BeTrue -Because 'the fixture really carries the other spelling'
        (@($s.Reports['Top50Gen2_Detailed'].Columns) -ccontains 'SecuritySeverity') | Should -BeFalse
        $o = Invoke-OldRollup -Stream $s
        foreach ($ai in $false, $true) {
            $n = Invoke-NewRollup -Stream $s -Ai $ai
            $n.R.Status | Should -Be 'ok' -Because ([string]$n.R.Why)
            @($n.R.Variants) -join '; ' | Should -Match 'Cve = CVE'
            Format-RATopListsLine -Result $n.R | Should -Match 'read under another spelling as well: .*Cve = CVE'
            $n.Rows | Should -Be $o.Rows -Because 'every View row read, none lost'
            $n.Total | Should -Be $o.Total
            $oa = @($o.Assets | ForEach-Object { Get-AssetFace $_ $ai }); $na = @($n.Assets | ForEach-Object { Get-AssetFace $_ $ai })
            $na.Count | Should -Be $oa.Count
            for ($i = 0; $i -lt $oa.Count; $i++) { $a1 = ConvertTo-Canon $na[$i]; $b1 = ConvertTo-Canon $oa[$i]; $a1 | Should -Be $b1 -Because ("asset rank {0}: {1}" -f ($i + 1), (Get-CanonDiff $a1 $b1)) }
            $of = @($o.Findings | ForEach-Object { Get-FindingFace $_ $ai }); $nf = @($n.Findings | ForEach-Object { Get-FindingFace $_ $ai })
            $nf.Count | Should -Be $of.Count
            for ($i = 0; $i -lt $of.Count; $i++) { $a1 = ConvertTo-Canon $nf[$i]; $b1 = ConvertTo-Canon $of[$i]; $a1 | Should -Be $b1 -Because ("finding rank {0}: {1}" -f ($i + 1), (Get-CanonDiff $a1 $b1)) }
            (ConvertTo-Canon $n.Kpi) | Should -Be (ConvertTo-Canon $o.Kpi) -Because 'every key figure incl. the patch cycle (it reads Cve, here CVE)'
        }
        $o.Kpi.PatchCycle.Findings | Should -BeGreaterThan 0
    }
    It 'THE TIMING: the row loop and the database form on the same larger fixture (printed; the database form is not slower)' {
        $db = New-Db -Tag 'time'
        $s = New-StoredRun -Db $db -Reports 4 -Assets 1500 -PerAsset 4
        $o = Invoke-OldRollup -Stream $s
        $n = Invoke-NewRollup -Stream $s -Ai $false
        $n.R.Status | Should -Be 'ok' -Because $n.R.Why
        (ConvertTo-Canon $n.Kpi) | Should -Be (ConvertTo-Canon $o.Kpi)
        (ConvertTo-Canon @($n.Assets | ForEach-Object { Get-AssetFace $_ $false })) | Should -Be (ConvertTo-Canon @($o.Assets | ForEach-Object { Get-AssetFace $_ $false }))
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $oRate = $o.Rows / [Math]::Max(0.001, $o.Seconds); $nRate = $n.Rows / [Math]::Max(0.001, $n.Seconds)
        $line = ([string]::Format($inv, '[#1212 timing] {0:N0} rows: row by row {1:N1} s ({2:N0} rows/s), in the database {3:N1} s ({4:N0} rows/s, {5} range(s)) -- {6:N1}x; at that rate 1.35 M rows in the database ~{7:N0} s',
            $o.Rows, $o.Seconds, $oRate, $n.Seconds, $nRate, $n.R.Ranges, ($o.Seconds / [Math]::Max(0.001, $n.Seconds)), (1350000 / [Math]::Max(1, $nRate))))
        Write-Host $line
        $n.Seconds | Should -BeLessThan $o.Seconds
    }
    if ($env:SI_TEST_SCALE -eq '1') { It '#1275 (4) SCALE (on demand): 1.5 M rows with a column in another case -- the database form runs, reads every row, figures exact; time and memory printed' -Tag 'Scale' {
        # the base: 4 reports, one spelling 'CVE' / 'securityseverity' / 'cmdbname' (the live decline), compared with the row loop
        $db = New-Db -Tag 'scale'
        $s = New-StoredRun -Db $db -Reports 4 -Assets 2000 -PerAsset 4 -Mutate $script:CaseMutate
        $o = Invoke-OldRollup -Stream $s
        $b = Invoke-NewRollup -Stream $s -Ai $false
        $b.R.Status | Should -Be 'ok' -Because ([string]$b.R.Why)
        (ConvertTo-Canon $b.Kpi) | Should -Be (ConvertTo-Canon $o.Kpi)
        (ConvertTo-Canon @($b.Assets | ForEach-Object { Get-AssetFace $_ $false })) | Should -Be (ConvertTo-Canon @($o.Assets | ForEach-Object { Get-AssetFace $_ $false }))
        (ConvertTo-Canon @($b.Findings | ForEach-Object { Get-FindingFace $_ $false })) | Should -Be (ConvertTo-Canon @($o.Findings | ForEach-Object { Get-FindingFace $_ $false }))
        $baseRows = [long]$b.Rows
        Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '[#1275 scale] base {0:N0} rows: row by row {1:N1} s, database {2:N1} s -- identical lists and figures', $baseRows, $o.Seconds, $b.Seconds, ($heapNoGc / 1MB)))
        # x K: the same stored rows copied in SQL (each copy its own assets), to at least 1.5 M rows -- every column as written
        $k = [int][Math]::Ceiling(1500000.0 / [double]$baseRows) - 1
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $cn = New-Object System.Data.SqlClient.SqlConnection $cs; $cn.Open()
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            for ($c = 1; $c -le $k; $c++) {
                $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 1800
                $cmd.CommandText = @"
DECLARE @cid int = $([int]$s.CollectionId), @c int = $c;
DECLARE @cols nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(name)), N',') WITHIN GROUP (ORDER BY column_id) FROM sys.columns WHERE object_id = OBJECT_ID('sidata.Finding') AND is_identity = 0 AND is_computed = 0);
DECLARE @sel nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), CASE name
    WHEN 'RaSeq' THEN N'RaSeq + CONVERT(bigint, @c) * 1000000000'
    WHEN 'DetailJson' THEN N'REPLACE(REPLACE(REPLACE(DetailJson, N''"AssetName":"'', N''"AssetName":"c'' + CONVERT(nvarchar(10), @c) + N''-''), N''"DeviceName":"'', N''"DeviceName":"c'' + CONVERT(nvarchar(10), @c) + N''-''), N''"AssetId":"'', N''"AssetId":"c'' + CONVERT(nvarchar(10), @c) + N''-'')'
    ELSE QUOTENAME(name) END), N',') WITHIN GROUP (ORDER BY column_id) FROM sys.columns WHERE object_id = OBJECT_ID('sidata.Finding') AND is_identity = 0 AND is_computed = 0);
DECLARE @sql nvarchar(max) = N'INSERT sidata.Finding (' + @cols + N') SELECT ' + @sel + N' FROM sidata.Finding WHERE CollectionId = @cid AND (RaSeq IS NULL OR RaSeq < 1000000000);';
EXEC sp_executesql @sql, N'@cid int, @c int', @cid = @cid, @c = @c;
"@
                [void]$cmd.ExecuteNonQuery()
                if ($c % 5 -eq 0 -or $c -eq $k) { Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '[#1275 scale] copy {0} of {1} in ({2:N0} s)', $c, $k, $sw.Elapsed.TotalSeconds)) }
            }
            Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '[#1275 scale] {0:N0} base rows copied {1} times in {2:N0} s', $baseRows, $k, $sw.Elapsed.TotalSeconds))
        } finally { $cn.Dispose() }
        $view = [long](Get-RAStreamCount -Stream $s -Source View)
        $view | Should -Be ($baseRows * ($k + 1))
        $view | Should -BeGreaterOrEqual 1500000
        [GC]::Collect(); $heap0 = [GC]::GetTotalMemory($true)
        $proc = [Diagnostics.Process]::GetCurrentProcess(); $proc.Refresh(); $ws0 = $proc.WorkingSet64
        # a line a minute while the database pass works (it prints nothing of its own here)
        # ... and tempdb's use measured every 5 s on its own connection (owner: the large installs run Azure SQL S3, 32 GB tempdb):
        # the peak of the data allocated in tempdb (every session: the pass's #ra and its sorts / spills) and of its log
        $tcs = "Server=$($env:SI_TEST_LOCALSQL);Database=tempdb;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $beat = Start-ThreadJob -ArgumentList $tcs -ScriptBlock {
            param($cs)
            $t0 = [DateTime]::UtcNow; $last = $t0; $peakData = 0L; $peakLog = 0L
            while ($true) {
                try {
                    $cn = New-Object System.Data.SqlClient.SqlConnection $cs; $cn.Open()
                    try {
                        $c = $cn.CreateCommand(); $c.CommandText = 'SELECT CONVERT(bigint, SUM(allocated_extent_page_count)) * 8192 FROM sys.dm_db_file_space_usage;'
                        $d = [long]$c.ExecuteScalar(); if ($d -gt $peakData) { $peakData = $d }
                        $c.CommandText = 'SELECT CONVERT(bigint, used_log_space_in_bytes) FROM sys.dm_db_log_space_usage;'
                        $l = [long]$c.ExecuteScalar(); if ($l -gt $peakLog) { $peakLog = $l }
                    } finally { $cn.Dispose() }
                } catch { }
                [Console]::Out.Flush()
                if (([DateTime]::UtcNow - $last).TotalSeconds -ge 60) {
                    $last = [DateTime]::UtcNow
                    [Console]::WriteLine(('[#1275 scale] the database pass is working ({0:N0} s); tempdb peak so far: data {1:N0} MB, log {2:N0} MB' -f ([DateTime]::UtcNow - $t0).TotalSeconds, ($peakData / 1MB), ($peakLog / 1MB)))
                }
                [pscustomobject]@{ Data = $peakData; Log = $peakLog }
                Start-Sleep -Seconds 5
            }
        }
        try { $n = Invoke-NewRollup -Stream $s -Ai $false }
        finally {
            $tp = @(Receive-Job -Job $beat -ErrorAction SilentlyContinue) | Select-Object -Last 1
            Stop-Job -Job $beat -ErrorAction SilentlyContinue; Remove-Job -Job $beat -Force -ErrorAction SilentlyContinue
            if ($tp) {
                $perRow = [double]$tp.Data / [double][Math]::Max(1L, $view)
                Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '[#1275 scale] tempdb peak during the pass over {0:N0} rows: data {1:N0} MB, log {2:N0} MB -- {3:N0} bytes a row, at 1.5 M rows ~{4:N1} GB (status {5}{6})',
                    $view, ($tp.Data / 1MB), ($tp.Log / 1MB), $perRow, ($perRow * 1500000 / 1GB), [string]$n.R.Status, $(if ($n.R.Why) { ': ' + [string]$n.R.Why } else { '' })))
            }
        }
        $proc.Refresh(); $peak = $proc.PeakWorkingSet64; $heapNoGc = [GC]::GetTotalMemory($false); $heap1 = [GC]::GetTotalMemory($true)   # retained after the pass (a forced collection), and before it
        $n.R.Status | Should -Be 'ok' -Because ([string]$n.R.Why)
        $n.Rows | Should -Be $view -Because 'every View row read -- none lost'
        $n.R.KpiState.Rows | Should -Be $view
        # zero rows lost or changed: each copy is the base again, so every count of the key figures is (K + 1) x the base's
        foreach ($sev in @($b.R.KpiState.SevCount.Keys)) { [long]$n.R.KpiState.SevCount[$sev] | Should -Be ([long]$b.R.KpiState.SevCount[$sev] * ($k + 1)) -Because "severity $sev" }
        foreach ($dom in @($b.R.KpiState.DomainAcc.Keys)) { [long]$n.R.KpiState.DomainAcc[$dom].Rows | Should -Be ([long]$b.R.KpiState.DomainAcc[$dom].Rows * ($k + 1)) -Because "domain $dom" }
        $n.R.KpiState.Patch.Findings | Should -Be ($b.R.KpiState.Patch.Findings * ($k + 1))
        @($n.Assets).Count | Should -Be 50
        @($n.Findings).Count | Should -Be 50
        $inv = [Globalization.CultureInfo]::InvariantCulture
        Write-Host ([string]::Format($inv, '[#1275 scale] {0:N0} rows: the database form {1:N1} s ({2:N0} rows/s, {3} range(s)); worker memory: working set {4:N0} MB before, peak {5:N0} MB, managed heap {6:N0} -> {7:N0} MB retained ({11:N0} MB before a collection); base {8:N0} rows: row by row {9:N1} s, database {10:N1} s',
            $n.Rows, $n.Seconds, ($n.Rows / [Math]::Max(0.001, $n.Seconds)), $n.R.Ranges, ($ws0 / 1MB), ($peak / 1MB), ($heap0 / 1MB), ($heap1 / 1MB), $baseRows, $o.Seconds, $b.Seconds, ($heapNoGc / 1MB)))
        # flat memory: the pass keeps the lists, never the rows -- what it RETAINS (the heap after a collection) is within 256 MB of before
        ($heap1 - $heap0) | Should -BeLessThan 256MB
        # the full row loop over 1.5 M rows only on request (it is the 4.8 h path): SI_TOP50_SCALE_OLD=1
        if ($env:SI_TOP50_SCALE_OLD -eq '1') {
            $o2 = Invoke-OldRollup -Stream $s
            (ConvertTo-Canon $n.Kpi) | Should -Be (ConvertTo-Canon $o2.Kpi)
            (ConvertTo-Canon @($n.Assets | ForEach-Object { Get-AssetFace $_ $false })) | Should -Be (ConvertTo-Canon @($o2.Assets | ForEach-Object { Get-AssetFace $_ $false }))
            (ConvertTo-Canon @($n.Findings | ForEach-Object { Get-FindingFace $_ $false })) | Should -Be (ConvertTo-Canon @($o2.Findings | ForEach-Object { Get-FindingFace $_ $false }))
            Write-Host ([string]::Format($inv, '[#1275 scale] the row loop over {0:N0} rows: {1:N1} s', $o2.Rows, $o2.Seconds))
        }
    } }
    It '#1470 every statement of the database pass is timed (Parts) and the engine writes each as a phase row -- the lists unchanged' {
        $p = $script:NewAi.R.Parts
        $p | Should -Not -BeNullOrEmpty
        foreach ($pn in 'work table', 'read the rows (every range)', 'scores: distinct texts', 'scores: applied to every row', 'collapse and indexes', 'assets: every asset summed', 'assets: the Top list',
                        'assets: items and domains', 'findings: summed and the Top list', 'findings: hottest assets', 'key figures: groups', 'patch cycle: distinct triples', 'patch cycle: counted', 'shaped in PowerShell') {
            $p.Contains($pn) | Should -BeTrue -Because "the part '$pn' is timed"
            [double]$p[$pn] | Should -BeGreaterOrEqual 0
        }
        $sum = 0.0; foreach ($v in $p.Values) { $sum += [double]$v }
        $sum | Should -BeLessOrEqual ([double]$script:NewAi.R.Seconds + 0.5) -Because 'the parts are parts of the pass'
        $script:Engine | Should -Match ([regex]::Escape("-Phase ('after the reports: the Top 50 lists -- ' + [string]`$__sbPn)"))
    }

    if ($env:SI_TEST_SCALE -eq '1') { It '#1470 SCALE (on demand): the base database form and this one on the same rows at SI_SCALE_RA_ROWS -- the same lists (ties included) and figures; each statement''s seconds printed' -Tag 'Scale', 'Top50Scale' {
        . (Join-Path $PSScriptRoot '_SIScaleSqlMemory.ps1')
        $mem = Set-SIScaleSqlMemory
        try {
            # the base's database form (tests\fixtures\ra-top50-base), its functions renamed -RATopBase* so both are loaded at once
            $baseText = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests\fixtures\ra-top50-base\RA-TopListsSql.base-ef9a7bc43.ps1.txt')).Replace('-RATop', '-RATopBase') -replace '(?m)^#Requires.*$', ''
            . ([scriptblock]::Create($baseText))
            $target = [long]$(if ($env:SI_SCALE_RA_ROWS) { $env:SI_SCALE_RA_ROWS } else { 150000 })
            $db = New-Db -Tag 'm1470'
            $s = New-StoredRun -Db $db -Reports 4 -Assets 2000 -PerAsset 4 -Mutate $script:CaseMutate
            $baseRows = [long](Get-RAStreamCount -Stream $s -Source View)
            $k = [int][Math]::Ceiling([double]$target / [double]$baseRows) - 1
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
            $cn = New-Object System.Data.SqlClient.SqlConnection $cs; $cn.Open()
            try {
                for ($c = 1; $c -le $k; $c++) {
                    $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 1800
                    $cmd.CommandText = @"
DECLARE @cid int = $([int]$s.CollectionId), @c int = $c;
DECLARE @cols nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(name)), N',') WITHIN GROUP (ORDER BY column_id) FROM sys.columns WHERE object_id = OBJECT_ID('sidata.Finding') AND is_identity = 0 AND is_computed = 0);
DECLARE @sel nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), CASE name
    WHEN 'RaSeq' THEN N'RaSeq + CONVERT(bigint, @c) * 1000000000'
    WHEN 'DetailJson' THEN N'REPLACE(REPLACE(REPLACE(DetailJson, N''"AssetName":"'', N''"AssetName":"c'' + CONVERT(nvarchar(10), @c) + N''-''), N''"DeviceName":"'', N''"DeviceName":"c'' + CONVERT(nvarchar(10), @c) + N''-''), N''"AssetId":"'', N''"AssetId":"c'' + CONVERT(nvarchar(10), @c) + N''-'')'
    ELSE QUOTENAME(name) END), N',') WITHIN GROUP (ORDER BY column_id) FROM sys.columns WHERE object_id = OBJECT_ID('sidata.Finding') AND is_identity = 0 AND is_computed = 0);
DECLARE @sql nvarchar(max) = N'INSERT sidata.Finding (' + @cols + N') SELECT ' + @sel + N' FROM sidata.Finding WHERE CollectionId = @cid AND (RaSeq IS NULL OR RaSeq < 1000000000);';
EXEC sp_executesql @sql, N'@cid int, @c int', @cid = @cid, @c = @c;
"@
                    [void]$cmd.ExecuteNonQuery()
                }
            } finally { $cn.Dispose() }
            $view = [long](Get-RAStreamCount -Stream $s -Source View)
            $view | Should -Be ($baseRows * ($k + 1))
            # SI_SCALE_RA_PAD_KEYS=N: every document gets N more keys (40 characters each) the lists never read, put first -- the
            # live documents carry every column of their report (~4-6 KB, 100+ keys), the fixture's ~40 (live 2026-11-28, #1487:
            # ~170 rows/s at the large installs against ~1,090 on this fixture)
            $inv0 = [Globalization.CultureInfo]::InvariantCulture
            if ([int]$env:SI_SCALE_RA_PAD_KEYS -gt 0) {
                $pad = (@(for ($pk = 1; $pk -le [int]$env:SI_SCALE_RA_PAD_KEYS; $pk++) { '"ReportColumn{0:d3}":"{1}"' -f $pk, ('v' * 40) }) -join ',') + ','
                $pcn = New-Object System.Data.SqlClient.SqlConnection $cs; $pcn.Open()
                try {
                    $pc = $pcn.CreateCommand(); $pc.CommandTimeout = 0
                    $pc.CommandText = "DECLARE @lo bigint = 0, @hi bigint = (SELECT MAX(FindingId) FROM sidata.Finding); WHILE @lo < @hi BEGIN UPDATE sidata.Finding SET DetailJson = STUFF(DetailJson, 2, 0, N'$pad') WHERE CollectionId = $([int]$s.CollectionId) AND FindingId > @lo AND FindingId <= @lo + 100000 AND LEFT(DetailJson, 1) = N'{'; SET @lo = @lo + 100000; CHECKPOINT; END; SELECT AVG(CONVERT(bigint, DATALENGTH(DetailJson))) FROM sidata.Finding WHERE CollectionId = $([int]$s.CollectionId);"
                    Write-Host ([string]::Format($inv0, '[#1470 scale] {0} key(s) put into every document: {1:N0} bytes a document on average', [int]$env:SI_SCALE_RA_PAD_KEYS, [long]$pc.ExecuteScalar()))
                } finally { $pcn.Dispose() }
            }
            $inv0 = [Globalization.CultureInfo]::InvariantCulture
            Write-SIScaleDbSpace $db ('{0:N0} view rows' -f $view)
            $inv = [Globalization.CultureInfo]::InvariantCulture
            $script:RAStreamOn = $true; $script:RAStream = $s
            $sides = [ordered]@{}
            # SI_SCALE_RA_AI: on | off | both (the default) -- the largest size runs one of them within the runner's hour
            $aiSides = @(switch ([string]$env:SI_SCALE_RA_AI) { 'on' { $true } 'off' { $false } default { $true; $false } })
            foreach ($side in 'old', 'new') {
                foreach ($ai in $aiSides) {
                    Clear-SIScaleSqlCache $db
                    $fn = $(if ($side -eq 'old') { 'Invoke-RATopBaseListsInSql' } else { 'Invoke-RATopListsInSql' })
                    $r = & $fn -Stream $s -ViewRows $view -Collapse $true -WithAi $ai -KpiState (New-RAKpiState)
                    $r.Status | Should -Be 'ok' -Because ('{0} (AI {1}): {2}' -f $side, $ai, [string]$r.Why)
                    [long]$r.Rows | Should -Be $view -Because 'Rows = ViewRows: every View row read, none lost'
                    $kp = Invoke-RAKpiPass -FromAiPass $r.KpiState -NewPager { throw 'the key figures must not read the rows again' }
                    $sides[('{0}-{1}' -f $side, $ai)] = [pscustomobject]@{ R = $r; Kpi = (Complete-RAKpiState -State $kp.State) }
                    Write-Host ([string]::Format($inv, '[#1470 scale] {0} AI {1}: {2:N0} rows in {3:N1} s ({4} range(s))', $side, $ai, $view, [double]$r.Seconds, [int]$r.Ranges))
                    if ($r.PSObject.Properties['Parts']) { foreach ($pn in @($r.Parts.Keys)) { Write-Host ([string]::Format($inv, '[#1470 scale]     {0,-36} {1,9:N1} s', $pn, [double]$r.Parts[$pn])) } }
                }
            }
            foreach ($ai in $aiSides) {
                $o = $sides[('old-{0}' -f $ai)]; $n = $sides[('new-{0}' -f $ai)]
                $oa = ConvertTo-Canon @($o.R.TopAssets | ForEach-Object { Get-AssetFace $_ $ai }); $na = ConvertTo-Canon @($n.R.TopAssets | ForEach-Object { Get-AssetFace $_ $ai })
                $na | Should -BeExactly $oa -Because ('the Top 50 assets in the same order, ties included (AI {0}): {1}' -f $ai, (Get-CanonDiff $na $oa))
                $of = ConvertTo-Canon @($o.R.TopFindings | ForEach-Object { Get-FindingFace $_ $ai }); $nf = ConvertTo-Canon @($n.R.TopFindings | ForEach-Object { Get-FindingFace $_ $ai })
                $nf | Should -BeExactly $of -Because ('the Top 50 findings in the same order, ties included (AI {0}): {1}' -f $ai, (Get-CanonDiff $nf $of))
                (ConvertTo-Canon $n.Kpi) | Should -BeExactly (ConvertTo-Canon $o.Kpi) -Because "every key figure (AI $ai)"
                ([long]$n.R.Assets, [long]$n.R.Kept, [long]$n.R.NoAsset) | Should -Be @([long]$o.R.Assets, [long]$o.R.Kept, [long]$o.R.NoAsset)
            }
            # SI_SCALE_RA_BENCH=1: WHERE THE RANGE READ'S TIME GOES (measurement only; nothing of it is used): the same range
            # statement, then variants of it with one part taken out -- each run twice on one connection, the second timed
            if ($env:SI_SCALE_RA_BENCH -eq '1') {
                $held = @(Get-RAStreamHeldOrdinals -Stream $s)
                $variants = Get-RATopCaseVariants -Reports $s.Reports -WithAi $true
                $bcn = New-Object System.Data.SqlClient.SqlConnection $cs; $bcn.Open()
                try {
                    $q1 = { param([string]$t) $c = $bcn.CreateCommand(); $c.CommandTimeout = 0; $c.CommandText = $t; $v = $c.ExecuteScalar(); $v }
                    $lohi = @(& $q1 ("SELECT CONVERT(varchar(20), MIN(FindingId) - 1) + ',' + CONVERT(varchar(20), MAX(FindingId)) FROM sidata.Finding WHERE CollectionId = {0}" -f [int]$s.CollectionId)) -split ','
                    $full = Get-RATopRangeSql -CollectionId ([int]$s.CollectionId) -Lo ([long]$lohi[0]) -Hi ([long]$lohi[1]) -Held $held -WithAi $true -Variants $variants
                    $noQ = [regex]::Replace($full, ",\r?\n    q\d+(v\d+)? nvarchar\(max\) '[^']*' AS JSON", '')
                    $noQ = [regex]::Replace($noQ, '\bj\.q\d+(v\d+)?\b', 'CONVERT(nvarchar(max), NULL)')
                    $s4000 = [regex]::Replace($noQ, "(\bs\d+(v\d+)?) nvarchar\(max\) '", '$1 nvarchar(4000) ''')
                    $withOnly = [regex]::Match($full, "(?s)OUTER APPLY OPENJSON\(f\.DetailJson\) WITH \((.*?)\r?\n\) j").Groups[1].Value
                    $where = ('f.CollectionId = {0} AND f.FindingId > {1} AND f.FindingId <= {2} AND f.RaSeq IS NOT NULL AND f.RaInView = 1' -f [int]$s.CollectionId, $lohi[0], $lohi[1])
                    $sNames = @([regex]::Matches($withOnly, "\b(s\d+(?:v\d+)?) nvarchar\(max\) '") | ForEach-Object { $_.Groups[1].Value })
                    $parseAll = "SELECT COUNT_BIG(*) FROM sidata.Finding f OUTER APPLY OPENJSON(f.DetailJson) WITH ($withOnly) j WHERE $where AND (" + ((@($sNames | ForEach-Object { "j.$_ IS NOT NULL" })) -join ' OR ') + ' OR 1 = 1);'
                    $withS = [regex]::Replace($withOnly, ",\r?\n    q\d+(v\d+)? nvarchar\(max\) '[^']*' AS JSON", '')
                    $parseS = "SELECT COUNT_BIG(*) FROM sidata.Finding f OUTER APPLY OPENJSON(f.DetailJson) WITH ($withS) j WHERE $where AND (" + ((@($sNames | ForEach-Object { "j.$_ IS NOT NULL" })) -join ' OR ') + ' OR 1 = 1);'
                    $sumLen = "SELECT SUM(CONVERT(bigint, DATALENGTH(f.DetailJson))) FROM sidata.Finding f WHERE $where;"
                    # the blank test of every value taken out (the value as it is), the hashes taken out, the write into #ra taken out
                    $noBlank = [regex]::Replace($full, "CASE WHEN TRIM\(@ws FROM ([^)]*?)\) = N'' THEN NULL ELSE \1 END AS (n\d+)", '$1 AS $2')
                    $noHash = [regex]::Replace($full, "HASHBYTES\('SHA2_256', ", 'CONVERT(binary(32), ')
                    $sel = [regex]::Match($full, '(?s)\nFROM \(\r?\n(SELECT f\.FindingId.*?)\r?\n\) x;').Groups[1].Value
                    $noWrite = (Get-RATopWsDeclare) + "`nSELECT COUNT_BIG(*) FROM (`n$sel`n) x;"
                    $noTrimAny = [regex]::Replace($noBlank, 'TRIM\(@ws FROM ', '(')
                    $marks = @{ 'the range statement as it is' = $full; 'without the AS JSON columns' = $noQ; 'without the AS JSON columns, values nvarchar(4000)' = $s4000; 'without the blank test of each value' = $noBlank; 'without the blank test and any trim' = $noTrimAny; 'without the hashes' = $noHash }
                    foreach ($nm in @($marks.Keys | Sort-Object)) {
                        $tt = 0.0
                        for ($rep = 1; $rep -le 2; $rep++) {
                            $null = & $q1 ((Get-RATopSetupSql) + ' SELECT 1;')
                            $sw = [Diagnostics.Stopwatch]::StartNew(); $null = & $q1 $marks[$nm]; $tt = $sw.Elapsed.TotalSeconds
                        }
                        Write-Host ([string]::Format($inv, '[#1470 bench] {0,-52} {1,8:N1} s', $nm, $tt))
                    }
                    foreach ($pair in @(@('the select alone, nothing written to #ra', $noWrite), @('OPENJSON with every column, nothing else', $parseAll), @('OPENJSON with the value columns only', $parseS), @('the documents read (their bytes summed)', $sumLen))) {
                        $tt = 0.0; $v = $null
                        for ($rep = 1; $rep -le 2; $rep++) { $sw = [Diagnostics.Stopwatch]::StartNew(); $v = & $q1 $pair[1]; $tt = $sw.Elapsed.TotalSeconds }
                        Write-Host ([string]::Format($inv, '[#1470 bench] {0,-52} {1,8:N1} s ({2})', $pair[0], $tt, $v))
                    }
                    Write-Host ([string]::Format($inv, '[#1470 bench] {0} read name(s) -> {1} value column(s) and as many AS JSON columns', @(Get-RATopReadNames -WithAi $true).Count, $sNames.Count))
                } finally { $bcn.Dispose() }
            }
            Write-Host ([string]::Format($inv, '[#1470 scale] {0:N0} rows: old and new give the same lists and figures (AI on and off); memory {1} MB', $view, $mem.Mb))
        } finally { Restore-SIScaleSqlMemory $mem }
    } }
}

Describe '#1321 (S2): rows of equal score across slices -- the order index before and with the finding''s key, and the switch-over (SQL Server)' -Skip:(-not $script:HasSql) {
    BeforeAll {
        # the same rows, each report's two slices written in the two orders (as two runs whose slices or workers finished in
        # another order): two databases per state
        $script:Pair = @{}
        foreach ($st in 'before', 'key') {
            $a = New-Db -Tag ("s2a{0}" -f $st.Substring(0, 1)); Set-OrderIndexState -Db $a -State $st
            $b = New-Db -Tag ("s2b{0}" -f $st.Substring(0, 1)); Set-OrderIndexState -Db $b -State $st
            $ra = New-StoredRun -Db $a -Reports 2 -Assets 90 -PerAsset 4
            $rb = New-StoredRun -Db $b -Reports 2 -Assets 90 -PerAsset 4 -Reverse
            $script:Pair[$st] = @{ A = $ra; B = $rb; DbA = $a; DbB = $b }
        }
        # a run's rows in the pager's order: who they are (the asset, the finding, the score), page by page
        function script:Get-PagedFaces($Stream, [long]$TargetChars = 8MB) {
            $pg = New-RARowPager -Stream $Stream -Source View -TargetChars $TargetChars -OneCore
            $out = New-Object System.Collections.Generic.List[string]
            while ($null -ne ($page = $pg.Next())) { foreach ($r in $page) { $out.Add(('{0}|{1}|{2}' -f $r.SI_AssetId, $r.ConfigurationId, $r.RiskScoreTotal_Weighted)) } }
            , $out.ToArray()
        }
    }
    It 'N1 GUARD: without the key index NO ordering of any statement reads the key -- every ORDER BY, ranking and index of the Top lists and of the pager; with it they do' {
        # every ordering in the SQL text: an ORDER BY (to its end or the closing parenthesis of its OVER), and a CREATE INDEX
        $orderings = { param([string]$Sql) @([regex]::Matches($Sql, '(?is)ORDER\s+BY\s[^;()]*(\([^()]*\)[^;()]*)*|CREATE\s+(UNIQUE\s+)?(NONCLUSTERED\s+|CLUSTERED\s+)?INDEX\s[^;]*') | ForEach-Object { $_.Value }) }
        foreach ($st in 'before', 'key') {
            $run = $script:Pair[$st].A
            $seen = New-Object System.Collections.Generic.List[string]
            $inner = $run.Invoke
            # (the Top lists run on ONE held session -- mode 'session' with a body: what that session runs is recorded too)
            $run.Invoke = { param($Sql, $Params, $Mode, $Body)
                if ($Mode -eq 'session' -and $Body) { $sn = $seen; $bd = $Body; return (& $inner $Sql $Params $Mode ({ param($Run) $r0 = $Run; $sn2 = $sn; & $bd ({ param($q, $m) $sn2.Add([string]$q); & $r0 $q $m }.GetNewClosure()) }.GetNewClosure())) }
                $seen.Add([string]$Sql); & $inner $Sql $Params $Mode }.GetNewClosure()
            try { $n = Invoke-NewRollup -Stream $run -Ai $true } finally { $run.Invoke = $inner }
            $n.R.Status | Should -Be 'ok' -Because $n.R.Why
            foreach ($src in 'All', 'View') { foreach ($af in $false, $true) { $seen.Add((Get-RAStreamPageSql -Grain Detailed -Source $src -After:$af -OrderKey:($st -eq 'key'))) } }
            $ords = @(foreach ($q in $seen) { & $orderings $q })
            $ords.Count | Should -BeGreaterThan 20 -Because 'the Top lists and the pager order and rank in many statements'
            $withKey = @($ords | Where-Object { $_ -match '\b(RaDedup|FDed)\b' })
            if ($st -eq 'before') {
                ($withKey -join "`n---`n") | Should -BeNullOrEmpty -Because 'before the key index every ordering is the one before it (score, then the write order) -- the lists and the pager agree'
            } else {
                $withKey.Count | Should -BeGreaterThan 10 -Because 'with the key index the orderings read the key (the guard sees what it looks for)'
            }
        }
    }
    It 'the runs read the state of the index' {
        $script:Pair['before'].A.OrderKey | Should -BeFalse
        $script:Pair['key'].A.OrderKey | Should -BeTrue
    }
    It 'before the key index: rows of equal score follow the write order (it differs when the slices come in another order) -- as today' {
        $fa = Get-PagedFaces $script:Pair['before'].A; $fb = Get-PagedFaces $script:Pair['before'].B
        $fa.Count | Should -Be $fb.Count
        # an ORDINAL sort: the fixture has values that differ only in case (CVE / cve), which Sort-Object would leave in either order
        $sa = [string[]]@($fa); [Array]::Sort($sa, [StringComparer]::Ordinal); $sb = [string[]]@($fb); [Array]::Sort($sb, [StringComparer]::Ordinal)
        ($sa -join "`n") | Should -BeExactly ($sb -join "`n") -Because 'the same rows'
        ($fa -join "`n") | Should -Not -BeExactly ($fb -join "`n") -Because 'the order of equal scores is the write order -- the reason for the key'
    }
    It 'with the key index: the same rows in the SAME order whichever slice was written first -- and paged one row at a time the same again' {
        $fa = Get-PagedFaces $script:Pair['key'].A; $fb = Get-PagedFaces $script:Pair['key'].B
        ($fb -join "`n") | Should -BeExactly ($fa -join "`n")
        # keyset paging through ties (a missing key included) gives every row once in the same order
        $one = Get-PagedFaces $script:Pair['key'].A -TargetChars 1
        ($one -join "`n") | Should -BeExactly ($fa -join "`n")
    }
    It 'with the key index: the Top 50 assets and findings are the same for both write orders, and equal the row-by-row pass in each' {
        $na = Invoke-NewRollup -Stream $script:Pair['key'].A -Ai $false; $nb = Invoke-NewRollup -Stream $script:Pair['key'].B -Ai $false
        $na.R.Status | Should -Be 'ok'; $nb.R.Status | Should -Be 'ok'
        (@($nb.Assets | ForEach-Object { ConvertTo-Canon (Get-AssetFace $_ $false) }) -join "`n") | Should -BeExactly (@($na.Assets | ForEach-Object { ConvertTo-Canon (Get-AssetFace $_ $false) }) -join "`n")
        (@($nb.Findings | ForEach-Object { ConvertTo-Canon (Get-FindingFace $_ $false) }) -join "`n") | Should -BeExactly (@($na.Findings | ForEach-Object { ConvertTo-Canon (Get-FindingFace $_ $false) }) -join "`n")
        foreach ($run in $script:Pair['key'].A, $script:Pair['key'].B) {
            $o = Invoke-OldRollup -Stream $run; $n = Invoke-NewRollup -Stream $run -Ai $false
            (@($n.Assets | ForEach-Object { ConvertTo-Canon (Get-AssetFace $_ $false) }) -join "`n") | Should -BeExactly (@($o.Assets | ForEach-Object { ConvertTo-Canon (Get-AssetFace $_ $false) }) -join "`n")
            (@($n.Findings | ForEach-Object { ConvertTo-Canon (Get-FindingFace $_ $false) }) -join "`n") | Should -BeExactly (@($o.Findings | ForEach-Object { ConvertTo-Canon (Get-FindingFace $_ $false) }) -join "`n")
        }
    }
    It 'the switch-over: recorded for the index build job (never built by the update); the old index is removed only once the new one is there; the next run reads the key order' {
        $db = $script:Pair['before'].DbA
        $inv = New-SessionSeam -Db $db
        $calls = New-Object System.Collections.Generic.List[string]
        $spy = { param($Sql, $Params, $Mode) $calls.Add([string]$Sql); & $inv $Sql $Params $Mode }.GetNewClosure()
        # 1. the new index is not there: it is recorded 'waiting' (cfg.IndexBuild is the seam's rows here), nothing is built or dropped
        $r1 = Invoke-SIRaOrderIndexStep -Invoke $spy -Rows @() -Estimate { param($i) $null }
        @($calls | Where-Object { $_ -match 'CREATE INDEX|DROP INDEX' }).Count | Should -Be 0 -Because 'the update never builds or drops an index here'
        ($r1.Lines -join ' ') | Should -Match 'IX_Finding_RaOrderKey'
        $st = Read-SIRaOrderIndexState -Invoke $inv
        $st.New | Should -BeFalse; $st.Old | Should -BeTrue
        # 2. while it waits, the old index stays
        $calls.Clear()
        $r2 = Invoke-SIRaOrderIndexStep -Invoke $spy -Rows @([pscustomobject]@{ Table = 'sidata.Finding'; Name = 'IX_Finding_RaOrderKey'; State = 'waiting' })
        $r2.Dropped | Should -BeFalse
        @($calls | Where-Object { $_ -match 'DROP INDEX' }).Count | Should -Be 0
        # 3. the index build job built it (its statement, as the job runs it); the next update removes the old one
        $null = & $inv (Get-SIRaOrderIndexDefinition).Statement @{} 'nonquery'
        $r3 = Invoke-SIRaOrderIndexStep -Invoke $inv
        $r3.Dropped | Should -BeTrue
        $st = Read-SIRaOrderIndexState -Invoke $inv
        $st.New | Should -BeTrue; $st.Old | Should -BeFalse
        # 4. a new run reads the key order; the rows already stored come in the key order of the other database
        $s = New-RAStream -Invoke $inv -Grain Detailed -CollectionTime ([datetime]::new(2026, 11, 29, 9, 0, 0, [DateTimeKind]::Utc)) -RunId 'switch' -Log { param($l, $t) }
        $s.OrderKey | Should -BeTrue
        $run = $script:Pair['before'].A; $run.OrderKey = $true
        ((Get-PagedFaces $run) -join "`n") | Should -BeExactly ((Get-PagedFaces $script:Pair['key'].A) -join "`n") -Because 'the same rows, read with the key, in the key order'
    }
}
Describe '#1321 S1: while the order index with the finding''s key is not built, the run says so ONCE as a WARNING with how far its build is' {
    BeforeAll {
        function script:New-WarnSeam([AllowNull()]$Percent, [int]$Key = 0) {
            { param($Sql, $Params, $Mode)
              if ($Sql -match 'index_resumable_operations') { return $Percent }
              if ($Sql -match "name = N'IX_Finding_RaOrderKey' AND object_id") { return $Key }
              if ($Sql -match 'COL_LENGTH') { return 1 }
              if ($Sql -match 'OUTPUT inserted.CollectionId') { return 7 }
              if ($Sql -match 'SELECT Status FROM sidata.Collection') { return 'Loading' }
              0 }.GetNewClosure()
        }
        function script:Get-StreamLog($Seam, [int]$Attach = 0) {
            $log = New-Object System.Collections.Generic.List[string]
            $null = New-RAStream -Invoke $Seam -Grain Detailed -CollectionTime ([datetime]::new(2026, 11, 29, 0, 0, 0, [DateTimeKind]::Utc)) -Log { param($l, $m) $log.Add("$l $m") }.GetNewClosure() -AttachCollectionId $Attach
            , $log.ToArray()
        }
    }
    It 'a paused build: one WARNING with its percent' {
        $w = @((Get-StreamLog (New-WarnSeam 42.5)) | Where-Object { $_ -like 'WARN *' })
        $w.Count | Should -Be 1
        $w[0] | Should -Match 'not built yet \(its build is 42\.5% done'
    }
    It 'no build of it yet: one WARNING that says so' {
        $w = @((Get-StreamLog (New-WarnSeam $null)) | Where-Object { $_ -like 'WARN *' })
        $w.Count | Should -Be 1
        $w[0] | Should -Match 'its build has not started yet'
    }
    It 'a worker joining the run says nothing (the run said it once); with the index there no WARNING at all' {
        @((Get-StreamLog (New-WarnSeam 10) -Attach 7) | Where-Object { $_ -like 'WARN *' }).Count | Should -Be 0
        $l = @((Get-StreamLog (New-WarnSeam 10 -Key 1)))
        @($l | Where-Object { $_ -like 'WARN *' }).Count | Should -Be 0
        @($l | Where-Object { $_ -like "INFO *finding's key*" }).Count | Should -Be 1
    }
}