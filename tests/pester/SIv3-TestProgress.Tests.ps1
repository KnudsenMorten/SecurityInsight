#Requires -Version 5.1
<#
    framework TEST-PROGRESS-1 (Invardia 2026-11-29): a long test prints a progress line at least every 30 s; the 12 suites the
    quick gate let stay silent for 20 minutes (fast-gate.map.json quick.hangSecondsBySuite) print one instead, and their
    overrides are gone.
#>

BeforeAll {
    $script:Dir = Split-Path -Parent $PSCommandPath
    $script:Suites = @('SIv3-RecordDeadlock', 'SIv3-HeartbeatHousekeeping', 'SIv3-RaGcSetting', 'SIv3-DataSyncContentHash', 'SIv3-CiBuildScale', 'SIv3-CiBuildSpeed',
                       'SIv3-CiBuildSpeedSql', 'SIv3-CiBuildSpeedThreads', 'SIv3-LifecycleHonest', 'SIv3-CleanupHousekeeping', 'SIv3-SupportScripts', 'SIv3-TemplateDefaultPack',
                       # 3.1.66 release gate: three suites ended as HUNG (one long real-SQL case each, silent past 5 min)
                       'SIv3-CiFindingDelta', 'SIv3-DataSyncFoldOnce', 'SIv3-ChangesDelta', 'SIv3-SummaryGroupsDelta',
                       # 3.1.66 gate time: the finding history oracle in three parts the gate runs side by side
                       'SIv3-FindingHistoryPerf', 'SIv3-FindingHistoryPerfWalks', 'SIv3-FindingHistoryPerfRestate',
                       # 3.1.66 release gate: ended as HUNG on lane rel66g2 (a real-SQL case silent past 5 min)
                       'SIv3-AssetKeyMap')
}

Describe 'TEST-PROGRESS-1: progress lines instead of hang overrides' -Tag 'none' {
    It 'each listed suite starts the progress line in its first BeforeAll' {
        foreach ($s in $script:Suites) {
            $t = [IO.File]::ReadAllText((Join-Path $script:Dir "$s.Tests.ps1"))
            $t | Should -Match ("(?m)^BeforeAll \{\r?\n\s+#[^\r\n]*\r?\n\s+\. \(Join-Path \`$PSScriptRoot '_SITestProgress\.ps1'\); Start-SITestProgress -Suite '" + [regex]::Escape($s) + "'") -Because $s
        }
    }
    It 'the quick gate keeps no per-suite hang override (only its note)' {
        $m = [IO.File]::ReadAllText((Join-Path $script:Dir 'fast-gate.map.json')) | ConvertFrom-Json
        @($m.quick.hangSecondsBySuite.PSObject.Properties | Where-Object { $_.Name -notmatch '^_' }) | Should -BeNullOrEmpty
        [int]$m.quick.hangSeconds | Should -Be 300
    }
    It 'the helper writes a line to the console on its own thread, names the current suite, and stops' {
        . (Join-Path $script:Dir '_SITestProgress.ps1')
        Stop-SITestProgress   # an earlier suite of the same process may have one running
        $old = [Console]::Out; $sw = New-Object IO.StringWriter
        try {
            [Console]::SetOut($sw)
            Start-SITestProgress -Suite 'one' -EverySeconds 5
            Start-SITestProgress -Suite 'two'
            Start-Sleep -Seconds 7
        } finally { Stop-SITestProgress; [Console]::SetOut($old) }
        $sw.ToString() | Should -Match '\[progress\] two running, \d+ s'
        $global:SITestProgress | Should -BeNullOrEmpty
    }
}
