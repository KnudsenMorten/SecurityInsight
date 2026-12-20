#Requires -Version 7.0
<#
    Framework SQL-STATS point 3 (SI conformance 3.1.107): the scale measurements never refresh the statistics BY HAND
    (UPDATE STATISTICS / sp_updatestats) -- they call the product's own refresh (tests\scale\_SIScaleStatistics.ps1
    Invoke-SIScaleStatisticsRefresh -> engine\_shared\data-sql\SI-DataStatistics.ps1 Invoke-SIDataStatisticsRefresh):
      * no tracked tests\scale\*.ps1 runs a hand refresh in its code (comments may name it);
      * each of the six measurements that did calls the product's refresh, after its rows are loaded and before it measures;
      * the helper uses the product's function and STOPS a measurement when the refresh did not run, stopped part-way or failed
        a table (counter-proof: a refresh that went through returns its result).
    The measurements themselves are Scale (on demand); this suite only reads and unit-tests -- it measures nothing.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $script:ScaleDir = Join-Path $script:SIRoot 'tests\scale'
    . (Join-Path $script:ScaleDir '_SIScaleStatistics.ps1')
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'data-sql', 'SI-DataStatistics.ps1'))
    $script:CodeStrings = {
        param([string]$Path)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $x -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) | ForEach-Object { $_.Extent.Text })
    }
    # a fake data database that answers the product's refresh procedure: one table, then none
    $script:Fake = {
        param([hashtable]$Row)
        $n = @{ Calls = 0 }
        { param($Sql, $Params, $Mode) $n.Calls++; if ($n.Calls -eq 1) { , @($Row) } else { , @(@{ Ready = 1; Async = 1; TableName = $null; Refreshed = 0; Failed = 0; Error = $null }) } }.GetNewClosure()
    }
}

Describe 'SQL-STATS point 3: no scale measurement refreshes the statistics by hand' {
    It 'no tracked tests/scale script runs UPDATE STATISTICS or sp_updatestats in its code' {
        $files = @(& git -C $script:SIRoot ls-files -- 'tests/scale/*.ps1' 2>$null); $global:LASTEXITCODE = 0
        if (-not $files.Count) { $files = @(Get-ChildItem -LiteralPath $script:ScaleDir -Filter '*.ps1' -File | ForEach-Object { "tests/scale/$($_.Name)" }) }
        $files.Count | Should -BeGreaterThan 5
        $bad = foreach ($f in $files) {
            foreach ($s in (& $script:CodeStrings (Join-Path $script:SIRoot $f))) { if ($s -match '(?i)\bUPDATE\s+STATISTICS\b|\bsp_updatestats\b') { '{0}: {1}' -f $f, $s } }
        }
        @($bad) | Should -BeNullOrEmpty
    }
    It '<Name> calls the product''s refresh after its rows are loaded and before it measures' -ForEach @(
        @{ Name = 'Measure-SIAssetSummary' }, @{ Name = 'Measure-SICveSummary' }, @{ Name = 'Measure-SIStoredPivots' },
        @{ Name = 'Measure-SIViewsAtScale' }, @{ Name = 'Measure-SIRowColumns' }, @{ Name = 'Measure-SIViewContextFill' }
    ) {
        $t = [IO.File]::ReadAllText((Join-Path $script:ScaleDir "$Name.ps1"))
        $t | Should -Match ([regex]::Escape(". (Join-Path `$PSScriptRoot '_SIScaleStatistics.ps1')"))
        $t | Should -Match '\$null = Invoke-SIScaleStatisticsRefresh -SIRoot \$Root -ConnectionString \("Server=\$Server;Database=\$db;'
    }
}

Describe 'SQL-STATS point 3: the helper is the product''s refresh, and it stops a measurement it cannot trust' {
    It 'a refresh that went through returns the product''s result' {
        $r = Invoke-SIScaleStatisticsRefresh -SIRoot $script:SIRoot -Invoke (& $script:Fake @{ Ready = 1; Async = 1; TableName = 'sidata.Finding'; Refreshed = 3; Failed = 0; Error = $null }) -Log { param($l, $m) }
        $r.Ready | Should -BeTrue
        $r.Tables | Should -Be 1; $r.Refreshed | Should -Be 3
    }
    It 'the procedure is not in the database (Ready 0) -> stopped' {
        { Invoke-SIScaleStatisticsRefresh -SIRoot $script:SIRoot -Invoke { param($Sql, $Params, $Mode) , @(@{ Ready = 0 }) } -Log { param($l, $m) } } | Should -Throw '*did not run*'
    }
    It 'a table failed -> stopped' {
        { Invoke-SIScaleStatisticsRefresh -SIRoot $script:SIRoot -Invoke (& $script:Fake @{ Ready = 1; Async = 1; TableName = 'sidata.Finding'; Refreshed = 0; Failed = 1; Error = 'lock timeout' }) -Log { param($l, $m) } } | Should -Throw '*failed on 1 table*'
    }
    It 'the database stops answering part-way -> stopped' {
        $n = @{ C = 0 }
        $inv = { param($Sql, $Params, $Mode) $n.C++; if ($n.C -eq 1) { , @(@{ Ready = 1; Async = 1; TableName = 'sidata.Finding'; Refreshed = 1; Failed = 0; Error = $null }) } else { throw 'the connection was closed' } }.GetNewClosure()
        { Invoke-SIScaleStatisticsRefresh -SIRoot $script:SIRoot -Invoke $inv -Log { param($l, $m) } } | Should -Throw '*stopped part-way*'
    }
    It 'it calls the product''s own function, never a statement of its own' {
        $h = [IO.File]::ReadAllText((Join-Path $script:ScaleDir '_SIScaleStatistics.ps1'))
        $h | Should -Match 'Invoke-SIDataStatisticsRefresh -Invoke \$Invoke'
        @(& $script:CodeStrings (Join-Path $script:ScaleDir '_SIScaleStatistics.ps1') | Where-Object { $_ -match '(?i)\bUPDATE\s+STATISTICS\b|\bsp_updatestats\b|\bsidata\.StatisticsRefresh\b' }) | Should -BeNullOrEmpty
    }
}
