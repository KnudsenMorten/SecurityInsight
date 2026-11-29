#Requires -Version 7.0
<#
    #1321 the Scale measurement's child process (tests\pester\SIv3-RaChunkedSliceScale.Tests.ps1): ONE Detailed query slice
    of -Rows wide rows (the report's columns plus -Extra filler columns) through the OLD path (the base engine code,
    tests\fixtures\ra-chunked\before) or the NEW one (parts; -Staged: every part staged in a folder of this process), the
    database stood in for by a seam that keeps only a SHA-256 over every item in the order written. Prints ONE line of JSON:
    rows written, the items' SHA-256, this process's peak working set (bytes) and the seconds.
#>
param([Parameter(Mandatory)][ValidateSet('old', 'new')][string]$Mode, [int]$Rows = 100000, [int]$Extra = 45, [switch]$Staged, [int]$Threads = 2, [int]$ChunkRows = 10000, [string]$Dump = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
function Write-Info { param($m) }
function Write-Warn2 { param($m) [Console]::Error.WriteLine("WARN $m") }
function Write-Ok { param($m) }
function Write-Diag { param($m) }
function Write-Err2 { param($m) }
function Tick { param($m) }
function Tock { }
. (Join-Path $SIRoot 'tests\fixtures\ra-perf\RaPerfFixture.ps1')
foreach ($f in (Import-RaPerfEngine -SIRoot $SIRoot)) { . $f }
. (Join-Path $SIRoot 'engine\risk-analysis\_shared\RA-ChunkedSlice.ps1')
function Add-RADefenderCveContext { param($Rows, $Log) @($Rows) }
function Add-RADefenderRecommendationContext { param($Rows, $Log, $ReportName) @($Rows) }
function Get-RARecommendationExclusionIndex { $null }
$global:SI_RA_CiContext = 'off'
$global:SI_RA_ScoringThreads = $Threads
$global:SI_RA_ChunkRows = $ChunkRows
$global:SI_RA_ChunkMemoryBudgetMB = $(if ($Staged) { 0 } else { $null })
$global:RA_FactorAliasMap = $null; $global:RA_FactorImpactMap = $null; $global:RA_FactorCatalogFactors = $null; $global:RA_FactorCatalog = $null
$global:SI_SPN_TenantId = '00000000-0000-0000-0000-000000000001'
$global:RiskIndex = New-RiskIndex -CsvRows @(Import-Csv -LiteralPath (Join-Path $SIRoot 'risk-analysis-detection\riskscore.index.locked.csv'))
$main = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'), [ref]$null, [ref]$null)
foreach ($n in 'Invoke-RAReportRows', 'Write-RAStreamBucketRows', 'Invoke-RAChunkedSlice') {
    . ([scriptblock]::Create(($main.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)).Extent.Text))
}
if ($Mode -eq 'old') {
    . ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'before\Invoke-RAReportRows.before.txt'))))
    . (Join-Path $PSScriptRoot 'TieOrderEdit.ps1')
    . ([scriptblock]::Create((Invoke-RATieOrderEdit -Text ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'before\RA-RiskScore.ps1.before.txt')))).Replace('$PSScriptRoot', ("'" + (Join-Path $SIRoot 'engine\risk-analysis\_shared').Replace("'", "''") + "'"))))
}
$stage = $null
if ($Staged) { $stage = Join-Path ([IO.Path]::GetTempPath()) ('si-ra-chunk-scale-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); $script:RAChunkStoreOverride = New-RAChunkDirStore -Root $stage }

# the slice: wide rows (the report's columns + filler text columns), as the conversion hands them over
$raw = New-RaPerfRawRows -Count $Rows -Assets ([Math]::Max(100, [int]($Rows / 8))) -Cves 3000 -Seed 1321 -Messy
$in = New-Object 'object[]' ($raw.Count)
for ($i = 0; $i -lt $raw.Count; $i++) {
    $d = [ordered]@{}
    foreach ($k in $raw[$i].Keys) { $d[$k] = $raw[$i][$k] }
    for ($x = 1; $x -le $Extra; $x++) { $d[('Xcol{0:d2}' -f $x)] = ('value {0} of row {1} -- filler text as long as a real context column is' -f $x, $i) }
    $in[$i] = [pscustomobject]$d
    $raw[$i] = $null
}
$raw = $null
[GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect()

$hash = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)
$count = [ref]0L
# -Dump: every item written, one per line, in order (the measurement shows the first item two paths differ in)
$dumpW = $null; if ($Dump) { $dumpW = [System.IO.StreamWriter]::new($Dump, $false, [System.Text.UTF8Encoding]::new($false)) }
$split = {
    param([string]$Text)
    $depth = 0; $inStr = $false; $esc = $false; $start = -1
    for ($i = 1; $i -lt $Text.Length - 1; $i++) {
        $ch = $Text[$i]
        if ($inStr) { if ($esc) { $esc = $false } elseif ($ch -eq '\') { $esc = $true } elseif ($ch -eq '"') { $inStr = $false }; continue }
        if ($ch -eq '"') { $inStr = $true; continue }
        if ($ch -eq '{' -or $ch -eq '[') { if ($depth -eq 0) { $start = $i }; $depth++ }
        elseif ($ch -eq '}' -or $ch -eq ']') { $depth--; if ($depth -eq 0) { $Text.Substring($start, $i - $start + 1) } }
    }
}
$seam = { param($Sql, $Params, $Mode)
    if ($Params -and $Params.ContainsKey('j') -and $Sql -match 'INSERT sidata\.Finding') {
        $n = 0
        foreach ($it in (& $split ([string]$Params['j']))) { $hash.AppendData([System.Text.Encoding]::UTF8.GetBytes($it + "`n")); if ($null -ne $dumpW) { $dumpW.WriteLine($it) }; $n++ }
        $count.Value += $n
        return $n
    }
    if ($Sql -match 'COL_LENGTH') { return 1 }
    if ($Sql -match 'OUTPUT inserted.CollectionId') { return 7 }
    0 }.GetNewClosure()
$s = New-RAStream -Invoke $seam -Grain Detailed -CollectionTime ([datetime]::new(2026, 11, 28, 0, 0, 0, [DateTimeKind]::Utc)) -Log { param($l, $m) }
$null = Start-RAStreamReport -Stream $s -ReportName 'Device_Missing_CVEs_Detailed' -Staged $false

$ReportName = 'Device_Missing_CVEs_Detailed'; $SecurityDomain = 'Endpoint'
$CategoryInputName = 'Category'; $SubcategoryInputName = 'Subcategory'; $ConfigurationIdInputName = 'ConfigurationId'
$CriticalityTierLevelInputName = 'CriticalityTierLevel'; $SecuritySeverityInputName = 'SecuritySeverity'
$CriticalityTierLevelScope = $null; $SecuritySeverityScope = $null; $raScope = $null
$RiskConsequenceScoreOutputName = 'RiskConsequenceScore'; $RiskProbabilityScoreOutputName = 'RiskProbabilityScore'; $RiskScoreOutputName = 'RiskScoreTotal'
$OutputPropertyOrder = Get-RaPerfOutputOrder
$SortBy = @('RiskScoreTotal_Weighted')
$global:RA_CollectionTime = '2026-11-28T00:00:00.000Z'; $global:RA_SolutionVersion = '3.1.57'
$global:RA_RowCountsThisRun = @{}; $global:RA_ColumnFillThisRun = @{}; $global:FinalDesiredColumns = $null
$script:RAStreamOn = $true; $script:RAStream = $s; $script:RAEqIdx = $null; $script:RAExcelScope = $null; $script:RAStreamExemptedNotCounted = 0L

$me = [System.Diagnostics.Process]::GetCurrentProcess(); $me.Refresh(); $before = $me.PeakWorkingSet64
$sw = [System.Diagnostics.Stopwatch]::StartNew()
if ($Mode -eq 'old') { Invoke-RAReportRows -ResultAll $in -RABucket '1/1' | Out-Null }
else { Invoke-RAChunkedSlice -Rows $in -Bucket '1/1' | Out-Null }
$sw.Stop()
if ($null -ne $dumpW) { $dumpW.Dispose() }
$me.Refresh()
$left = @(); if ($stage -and (Test-Path $stage)) { $left = @(Get-ChildItem -Path $stage -Recurse -File) }
[pscustomobject]@{ Mode = $Mode; Staged = [bool]$Staged; Rows = $Rows; Written = $count.Value; Sha = [Convert]::ToHexString($hash.GetHashAndReset())
    PeakBefore = $before; Peak = $me.PeakWorkingSet64; Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1); StageLeft = $left.Count } | ConvertTo-Json -Compress
