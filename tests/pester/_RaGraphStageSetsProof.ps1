#Requires -Version 7.0
<#
    #1275 (rest) -- ONE runner run for the whole proof (coordinator 2026-11-28: one run in flight per builder):
      1. GREEN: the attack-path suites on this commit (the Scale tag left out);
      2. SCALE: SIv3-RaGraphStageScale at 500,000 edges (owner 2026-11-28: never larger) -- base vs this code, timed;
      3. RED: SIv3-RaGraphStageSetsSql with the engine file replaced by the released port (the fixture, checked by its git blob
         id) in this checkout only -- it must FAIL; the file is put back after.
    Exit 0 only when 1 and 2 pass and 3 fails. Run from the repo root on the test runner:
      pwsh -NoProfile -File ./SOLUTIONS/SecurityInsight/tests/pester/_RaGraphStageSetsProof.ps1
#>
$ErrorActionPreference = 'Stop'
# every path first: a suite run in this process may set variables of its own
$ProofDir = [string]$PSScriptRoot
$ProofRoot = Split-Path -Parent (Split-Path -Parent $ProofDir)
$ProofEngine = Join-Path $ProofRoot 'engine/risk-analysis/_shared/RA-GraphPathStage.ps1'
$ProofBase = Join-Path $ProofRoot 'tests/fixtures/ra-graph-stage/before/RA-GraphPathStage.ps1'
$ProofScale = Join-Path $ProofDir 'SIv3-RaGraphStageScale.Tests.ps1'
$ProofSets = Join-Path $ProofDir 'SIv3-RaGraphStageSetsSql.Tests.ps1'
$ProofSuites = @('SIv3-RaGraphStageSetsSql', 'SIv3-RaGraphStage', 'SIv3-RaGraphStageEngineText', 'SIv3-RaGraphStageSql', 'SIv3-RaCountTiming', 'SIv3-RaReportRowRemoval') | ForEach-Object { Join-Path $ProofDir "$_.Tests.ps1" }
. (Join-Path $ProofDir '_SITestSql.ps1'); Initialize-SITestSqlEnv | Out-Null
Write-Host '==== PROOF 1/3 GREEN: the attack-path suites on this commit'
$g = Invoke-Pester -Path $ProofSuites -ExcludeTagFilter Scale -Output Detailed -PassThru
Write-Host ("==== PROOF 1/3 GREEN result: passed {0}, failed {1}, not run {2}" -f $g.PassedCount, $g.FailedCount, $g.NotRunCount)
Write-Host '==== PROOF 2/3 SCALE: 500,000 edges, base vs this code'
$env:SI_RAGS_EDGES = '500000'
$s = Invoke-Pester -Path $ProofScale -TagFilter Scale -Output Detailed -PassThru
Write-Host ("==== PROOF 2/3 SCALE result: passed {0}, failed {1}" -f $s.PassedCount, $s.FailedCount)
Write-Host '==== PROOF 3/3 RED: the sets suite on the released port (must fail)'
$keep = [IO.File]::ReadAllBytes($ProofEngine)
try {
    Copy-Item -LiteralPath $ProofBase -Destination $ProofEngine -Force
    $r = Invoke-Pester -Path $ProofSets -Output Detailed -PassThru
} finally { [IO.File]::WriteAllBytes($ProofEngine, $keep) }
Write-Host ("==== PROOF 3/3 RED result: passed {0}, failed {1} (red = at least one failed)" -f $r.PassedCount, $r.FailedCount)
$ok = ($g.FailedCount -eq 0 -and $g.PassedCount -gt 0 -and $s.FailedCount -eq 0 -and $s.PassedCount -gt 0 -and $r.FailedCount -gt 0)
Write-Host ("==== PROOF {0}" -f $(if ($ok) { 'PASS: green, scale green, red on the released port' } else { 'FAIL' }))
if ($ok) { exit 0 } else { exit 1 }
