#Requires -Version 5.1
<#
    THE SHIPPED SAMPLES CARRY NO VALUE THAT WOULD TAKE EFFECT BY SURPRISE (#183, operator decision 2026-09-30).

    An operator's copy of a sample is imported once into the settings database (setup\Import-SIProSettings.ps1), where a
    stored value wins over the shipped engine default -- so a sample must not carry an active placeholder export target,
    a forced full run or a small AutoBucketMax. (DATA-SI3-B007: the file-layer loader whose precedence this suite also
    proved is gone with the server route.)
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
}
Describe 'the shipped samples no longer carry values that would now take effect by surprise' -Tag 'none' {

    It '<_> sets no active placeholder ExportDestination, no forced full run, and the engine''s AutoBucketMax' -ForEach @(
        'config\SecurityInsight.custom.sample.ps1', 'config\SecurityInsight.community.custom.sample.ps1'
    ) {
        $lines = @(Get-Content -LiteralPath (Join-Path $script:SIRoot $_) | Where-Object { $_ -notmatch '^\s*#' })
        @($lines | Where-Object { $_ -match '^\s*\$global:ExportDestination\s*=' -and $_ -match '<' }).Count | Should -Be 0 -Because 'a placeholder URL would now be used as the export target'
        @($lines | Where-Object { $_ -match '^\s*\$global:SI_ForceFullRun_\w+\s*=\s*\$true' }).Count | Should -Be 0 -Because 'a forced full run on every schedule would now take effect'
        @($lines | Where-Object { $_ -match '^\s*\$global:AutoBucketMax\s*=\s*(\d+)' -and [int]$Matches[1] -lt 131072 }).Count | Should -Be 0 -Because 'a small AutoBucketMax would now cap large estates'
    }
}
