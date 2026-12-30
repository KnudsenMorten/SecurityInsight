#Requires -Version 7.0
<#
    THE WORKBOOK'S 'Details' SHEET CARRIES EVERY REPORT COLUMN (reviewers A and B on #1321, 2026-11-29).

    The run's column list ($global:FinalDesiredColumns, the 'Details' sheet's header) was built from
    @(Get-RAOutputColumns ...), and Get-RAOutputColumns hands its list back as ONE element: the list then held one item, the
    report's columns as one joined text. The end of the run keeps only legal column names from it -- so the joined text went,
    and the header was the four trace columns alone (two slices or reports and more), or nothing at all (one slice: the stream's
    own report columns were the same joined text, so the workbook stopped with "at least one column is required").

    The REAL code end to end, with the database stream on (a fake database): the slice path a Detailed slice takes in the
    version under test (Invoke-RAChunkedSlice where it exists, else Invoke-RAReportRows), the end-of-run filter (the line of
    Invoke-RiskAnalysis.ps1 itself), Get-RAWorkbookColumns and Write-RAXlsxStreamed -- then the header row read from the xlsx.
      a. one report, one slice; b. one report, two slices; c. two reports, a column only report 1 has.
    Red on the base (ad4523a45), green after. Offline. NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    function script:Write-Info { param($m) }
    function script:Write-Warn2 { param($m) }
    function script:Write-Ok { param($m) }
    function script:Write-Diag { param($m) }
    function script:Write-Err2 { param($m) }
    function script:Write-Step { param($m) }
    function script:Write-Section { param($m) }
    function script:Tick { param($m) }
    function script:Tock { }
    $ProgressPreference = 'SilentlyContinue'
    . (Join-Path $script:SIRoot 'tests\fixtures\ra-perf\RaPerfFixture.ps1')
    foreach ($f in (Import-RaPerfEngine -SIRoot $script:SIRoot)) { . $f }
    $cs = Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ChunkedSlice.ps1'
    if (Test-Path -LiteralPath $cs) { . $cs }
    $raShared = Join-Path $script:SIRoot 'engine\risk-analysis\_shared'
    . (Join-Path $raShared 'RA-ExcelReport.ps1')
    . (Join-Path $raShared 'RA-WorkbookExport.ps1')
    function script:Add-RADefenderCveContext { param($Rows, $Log) @($Rows) }
    function script:Add-RADefenderRecommendationContext { param($Rows, $Log, $ReportName) @($Rows) }
    function script:Get-RARecommendationExclusionIndex { $null }
    $pa = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $raShared 'RA-ProfileAugment.ps1'), [ref]$null, [ref]$null)
    . ([scriptblock]::Create(($pa.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Test-RAOutOfMemoryError' }, $true)).Extent.Text))
    $global:SI_RA_CiContext = 'off'
    $global:RA_FactorAliasMap = $null; $global:RA_FactorImpactMap = $null; $global:RA_FactorCatalogFactors = $null; $global:RA_FactorCatalog = $null
    $global:SI_SPN_TenantId = '00000000-0000-0000-0000-000000000001'
    $global:RiskIndex = New-RiskIndex -CsvRows @(Import-Csv -LiteralPath (Join-Path $script:SIRoot 'risk-analysis-detection\riskscore.index.locked.csv'))

    $mainPath = Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'
    $main = [System.Management.Automation.Language.Parser]::ParseFile($mainPath, [ref]$null, [ref]$null)
    foreach ($n in 'Invoke-RAReportRows', 'Write-RAStreamBucketRows', 'Invoke-RAChunkedSlice') {
        $fd = $main.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
        if ($fd) { . ([scriptblock]::Create($fd.Extent.Text)) }
    }
    # the end of the run's own line: only legal column names stay in the run's column list
    $endLine = @([IO.File]::ReadAllLines($mainPath) | Where-Object { $_ -match '^\s*if \(\$global:FinalDesiredColumns\) \{ \$global:FinalDesiredColumns = @\(\$global:FinalDesiredColumns \| Where-Object' })
    $endLine.Count | Should -Be 1 -Because 'the end-of-run filter of the run''s column list is one line of Invoke-RiskAnalysis.ps1'
    $script:EndFilter = [scriptblock]::Create($endLine[0])

    function script:New-Stream {
        $seam = { param($Sql, $Params, $Mode)
            if ($Params -and $Params.ContainsKey('j') -and $Sql -match 'INSERT sidata\.Finding') { return @(ConvertFrom-Json -InputObject ([string]$Params['j'])).Count }   # every row sent is written
            if ($Sql -match 'COL_LENGTH') { return 1 }
            if ($Sql -match 'OUTPUT inserted.CollectionId') { return 7 }
            0 }
        New-RAStream -Invoke $seam -Grain Detailed -CollectionTime ([datetime]::new(2026, 11, 29, 0, 0, 0, [DateTimeKind]::Utc)) -Log { param($l, $m) }
    }
    # one Detailed slice as the version under test runs it
    function script:Invoke-Slice {
        param($Stream, [string]$ReportName, [object[]]$Rows, [string]$Bucket)
        $SecurityDomain = 'Endpoint'
        $CategoryInputName = 'Category'; $SubcategoryInputName = 'Subcategory'; $ConfigurationIdInputName = 'ConfigurationId'
        $CriticalityTierLevelInputName = 'CriticalityTierLevel'; $SecuritySeverityInputName = 'SecuritySeverity'
        $CriticalityTierLevelScope = $null; $SecuritySeverityScope = $null; $raScope = $null
        $RiskConsequenceScoreOutputName = 'RiskConsequenceScore'; $RiskProbabilityScoreOutputName = 'RiskProbabilityScore'; $RiskScoreOutputName = 'RiskScoreTotal'
        $OutputPropertyOrder = Get-RaPerfOutputOrder
        $SortBy = @('RiskScoreTotal_Weighted', 'SecurityDomain')
        $global:RA_CollectionTime = '2026-11-29T00:00:00.000Z'; $global:RA_SolutionVersion = '3.1.57'
        $script:RAStreamOn = $true; $script:RAStream = $Stream; $script:RAEqIdx = $null; $script:RAExcelScope = $null; $script:RAProof = $null
        if (Get-Command -Name Invoke-RAChunkedSlice -ErrorAction SilentlyContinue) { Invoke-RAChunkedSlice -Rows $Rows -Bucket $Bucket | Out-Null }
        else { Invoke-RAReportRows -ResultAll $Rows -RABucket $Bucket | Out-Null }
    }
    function script:New-Rows([int]$Count, [int]$Seed, [string]$Extra = '') {
        $raw = New-RaPerfRawRows -Count $Count -Assets 20 -Cves 15 -Seed $Seed
        , @(foreach ($r in $raw) { $d = [ordered]@{}; foreach ($k in $r.Keys) { $d[$k] = $r[$k] }; if ($Extra) { $d[$Extra] = 'only here' }; [pscustomobject]$d })
    }
    # the run: its slices (report name -> row sets), then the end filter and the workbook; the header row read from the xlsx
    function script:Invoke-Run {
        param([object[]]$Slices)
        $global:RA_RowCountsThisRun = @{}; $global:RA_ColumnFillThisRun = @{}; $global:FinalDesiredColumns = $null; $script:RAStreamExemptedNotCounted = 0L
        $s = New-Stream
        $k = 0
        foreach ($sl in $Slices) {
            $null = Start-RAStreamReport -Stream $s -ReportName $sl.Report -Staged $false
            $k++; Invoke-Slice -Stream $s -ReportName $sl.Report -Rows $sl.Rows -Bucket ('{0}/9' -f $k)
        }
        . $script:EndFilter
        $path = Join-Path ([IO.Path]::GetTempPath()) ('ra-details-{0}.xlsx' -f [guid]::NewGuid().ToString('N'))
        $out = [pscustomobject]@{ Header = @(); Error = ''; Stream = $s; Final = @($global:FinalDesiredColumns) }
        try {
            $cols = Get-RAWorkbookColumns -Stream $s -Desired @($global:FinalDesiredColumns)
            $page = @([pscustomobject]@{ AssetName = 'a' }); $state = @{ Done = $false }
            $next = { if ($state.Done) { return $null }; $state.Done = $true; , $page }.GetNewClosure()
            $null = Write-RAXlsxStreamed -Path $path -SheetName 'Details' -Columns $cols -NextPage $next
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $z = [System.IO.Compression.ZipFile]::OpenRead($path)
            try {
                $rd = { param($n) $e = $z.GetEntry($n); if (-not $e) { return '' }; $r = New-Object System.IO.StreamReader($e.Open()); try { $r.ReadToEnd() } finally { $r.Close() } }
                $sheet = [xml](& $rd 'xl/worksheets/sheet1.xml')
                $ssText = & $rd 'xl/sharedStrings.xml'; $ss = @(); if ($ssText) { $ss = @(([xml]$ssText).sst.si | ForEach-Object { $_.InnerText }) }
                $row1 = @($sheet.worksheet.sheetData.row)[0]
                $out.Header = @(foreach ($c in @($row1.c)) { if ($c.t -eq 's') { $ss[[int]$c.v] } else { $c.InnerText } })
            } finally { $z.Dispose() }
        } catch { $out.Error = $_.Exception.Message }
        finally { Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue }
        Write-Host ('    HEADER ({0} columns): {1}{2}' -f $out.Header.Count, ($out.Header -join ', '), $(if ($out.Error) { '   ERROR: ' + $out.Error } else { '' }))
        $out
    }
    $script:Trace = @('CollectionTime', 'SolutionVersion', 'TraceName', 'TraceID')
    function script:Assert-FullHeader($R, [string[]]$Must = @()) {
        $R.Error | Should -BeNullOrEmpty -Because 'the workbook is written'
        $R.Header.Count | Should -BeGreaterThan 20 -Because 'every report column is on the sheet, not only the four trace columns'
        @($R.Header | Select-Object -Last 4) | Should -Be $script:Trace -Because 'the trace columns come last'
        foreach ($m in @('AssetName', 'RiskScoreTotal') + $Must) { $R.Header | Should -Contain $m }
        foreach ($k in @($R.Stream.Reports.Keys)) { foreach ($c in @($R.Stream.Reports[$k].Columns)) { $R.Header | Should -Contain $c -Because "a column of report $k" } }
        foreach ($c in $R.Final) { [string]$c | Should -Match '^[A-Za-z][A-Za-z0-9_]*$' -Because 'the run''s column list holds column names, not a joined text' }
    }
}

AfterAll {
    foreach ($n in 'SI_RA_CiContext', 'RA_RowCountsThisRun', 'RA_ColumnFillThisRun', 'FinalDesiredColumns') { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue }
}

Describe 'the Details sheet''s header: every report column, the trace columns last (the real code, the database stream on)' -Tag 'none' {
    It 'a. one report, ONE slice: the workbook is written, with every column' {
        $r = Invoke-Run -Slices @(@{ Report = 'Device_Missing_CVEs_Detailed'; Rows = (New-Rows 120 11) })
        Assert-FullHeader $r
    }
    It 'b. one report, TWO slices: every column, not only the four trace columns' {
        $r = Invoke-Run -Slices @(@{ Report = 'Device_Missing_CVEs_Detailed'; Rows = (New-Rows 120 11) }, @{ Report = 'Device_Missing_CVEs_Detailed'; Rows = (New-Rows 120 12) })
        Assert-FullHeader $r
    }
    It 'c. two reports, a column ONLY report 1 has: it is on the sheet, with every other column' {
        $r = Invoke-Run -Slices @(@{ Report = 'Device_Missing_CVEs_Detailed'; Rows = (New-Rows 120 11 'OnlyInReportOne') }, @{ Report = 'Device_Missing_KBs_Detailed'; Rows = (New-Rows 120 13) })
        Assert-FullHeader $r -Must @('OnlyInReportOne')
        ($r.Header | Where-Object { $_ -eq 'OnlyInReportOne' }).Count | Should -Be 1
    }
    It 'd. two reports spelling one column differently (OsPlatform / OSPlatform): ONE header, the first spelling (the v2.2.438 collision)' {
        $r = Invoke-Run -Slices @(@{ Report = 'Device_Missing_CVEs_Detailed'; Rows = (New-Rows 120 11 'OsPlatform') }, @{ Report = 'Device_Missing_KBs_Detailed'; Rows = (New-Rows 120 13 'OSPlatform') })
        Assert-FullHeader $r
        @($r.Header | Where-Object { $_ -ieq 'OsPlatform' }) | Should -Be @('OsPlatform') -Because 'one column whatever its case, the first spelling kept'
    }
}
