#Requires -Version 7.0
<#
    The number of tests a suite would run (discovery only, nothing run), for a split runner that checks its parts together ran
    exactly the suite: prints "SUITE-TESTS: <n>". -ExcludeTag: the tags left out (as the gate leaves out Scale).
      pwsh -NoProfile -File ./SOLUTIONS/SecurityInsight/tests/pester/_SIPesterCount.ps1 -Path <suite> -ExcludeTag Scale
#>
param([Parameter(Mandatory)][string]$Path, [string[]]$ExcludeTag = @())
$c = New-PesterConfiguration
$c.Run.Path = $Path
$c.Run.SkipRun = $true
$c.Run.PassThru = $true
if ($ExcludeTag.Count) { $c.Filter.ExcludeTag = $ExcludeTag }
$c.Output.Verbosity = 'None'
$r = Invoke-Pester -Configuration $c
'SUITE-TESTS: ' + @($r.Tests | Where-Object { $_.ShouldRun }).Count
