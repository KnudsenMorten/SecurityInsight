#Requires -Version 5.1
<#
    SAFE DEFAULTS ON EVERY ENTRY POINT (operator decision 2026-10-07, wizard: "Engine: report-only", "Internal launcher:
    report-only", "Server setup: managed identity"). SIv3-CommunityDefaults covers the Community launcher, the wizard and
    Bootstrap; this suite covers the rest:

      1. The asset-tagging ENGINE started directly (engine\asset-tagging\AssetTagging.ps1, no launcher) is report only
         unless told to write: -Apply, or $global:SI_AssetTagging_Apply = $true. -WhatIfMode wins; a WhatIfMode = $false
         never writes. A host that has decided (launcher, container job) passes -RunMode report|write.
      2. (The AutomateIT framework launcher's report-only default went with the server launchers, DATA-SI3-B007.)
      3. (The server sign-in decision, the Azure VM identity and the unattended setup went with the server route, DATA-SI3-B007.)

    The REAL engine runs in a child process of the current shell (run the suite on
    powershell.exe AND pwsh) against a fake install whose Azure / Graph helpers are stubs -- nothing leaves the machine.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Exe    = [Diagnostics.Process]::GetCurrentProcess().Path
    . (Join-Path $script:SIRoot 'engine\_shared\SI-FirstRun.ps1')
    . (Join-Path $script:SIRoot 'engine\asset-tagging\AssetTagging.Resolve.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SetupNaming.ps1')

    function script:Get-Code([string]$Rel) { [System.IO.File]::ReadAllText((Join-Path $script:SIRoot $Rel)) }
    function script:Count-Match([string[]]$Lines, [string]$Re) { @($Lines | Where-Object { $_ -match $Re }).Count }
    function script:New-TempDir([string]$Prefix) {
        $d = Join-Path ([IO.Path]::GetTempPath()) ($Prefix + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force $d | Out-Null
        $script:Roots.Add($d); $d
    }
    $script:Roots = New-Object System.Collections.Generic.List[string]

    # ---- 1. the REAL engine, its Azure / Graph / run-health helpers stubbed; the run stops right after the mode decision
    function script:New-EngineInstall {
        $root = New-TempDir 'siate-'
        foreach ($d in 'engine\_shared', 'engine\asset-tagging\_shared', 'rules') { New-Item -ItemType Directory -Force (Join-Path $root $d) | Out-Null }
        Copy-Item -LiteralPath (Join-Path $script:SIRoot 'engine\asset-tagging\AssetTagging.ps1') -Destination (Join-Path $root 'engine\asset-tagging')
        Copy-Item -LiteralPath (Join-Path $script:SIRoot 'engine\asset-tagging\AssetTagging.Resolve.ps1') -Destination (Join-Path $root 'engine\asset-tagging')
        $u = [Text.UTF8Encoding]::new($true)
        [IO.File]::WriteAllText((Join-Path $root 'engine\_shared\SI-AzRest.ps1'), "function Invoke-SIArm { throw 'no Azure in this test' }`r`n", $u)
        foreach ($f in 'engine\_shared\SI-Yaml.ps1', 'engine\_shared\SI-GraphRest.ps1', 'engine\asset-tagging\_shared\AT-GraphRest.ps1', 'engine\asset-tagging\_shared\AT-Activity.ps1') {
            [IO.File]::WriteAllText((Join-Path $root $f), "# stub`r`n", $u)
        }
        # the first thing the run body does: stop here -- the mode is decided by then
        [IO.File]::WriteAllText((Join-Path $root 'engine\_shared\SI-RunHealthScope.ps1'), "function Start-SIRunHealth { throw 'STOP-AFTER-MODE' }`r`n", $u)
        $root
    }
    function script:Invoke-Engine {
        param([string]$Root, [string]$Switches = '', [string]$Globals = '')
        $out = Join-Path $Root ('out-' + [guid]::NewGuid().ToString('N') + '.txt')
        $e = Join-Path $Root 'engine\asset-tagging\AssetTagging.ps1'
        $cmd = "`$global:SI_UseManagedIdentity = `$true; `$global:SettingsPath = '$(Join-Path $Root 'rules')'; $Globals; " +
               "`$o = & { try { & '$e' $Switches } catch { 'STOPPED: ' + `$_.Exception.Message } } *>&1 | ForEach-Object { [string]`$_ }; " +
               "@(`$o) + ('WHATIF=' + [bool]`$global:WhatIfMode) | Set-Content -LiteralPath '$out' -Encoding UTF8"
        & $script:Exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $cmd | Out-Null
        $lines = @(Get-Content -LiteralPath $out -Encoding UTF8 -ErrorAction SilentlyContinue)
        [pscustomobject]@{ Lines = $lines; Saw = [string]($lines | Where-Object { $_ -like 'WHATIF=*' } | Select-Object -Last 1) }
    }

    $script:NowReportOnlyRe = 'Asset tagging is now REPORT ONLY by default'
    $script:FreshNoticeRe   = 'Asset tagging is REPORT ONLY by default'

    function script:Write-Info($m) { $script:Said.Add("INFO $m") }
    function script:Write-Warn2($m) { $script:Said.Add("WARN $m") }
    function script:Write-Ok($m) { $script:Said.Add("OK $m") }
    function script:Write-Phase($n, $d) { }
    $script:Said = New-Object System.Collections.Generic.List[string]
}

AfterAll {
    foreach ($r in $script:Roots) { Remove-Item -Recurse -Force -LiteralPath $r -ErrorAction SilentlyContinue }
    Remove-Variable -Name SDCalls, SDn -Scope Global -ErrorAction SilentlyContinue
}

# ======================================================================================================================
Describe 'the asset-tagging ENGINE started directly is report only unless told to write (real engine, child process)' -Tag 'none' {
    BeforeAll { $script:Eng = New-EngineInstall }
    It 'nothing asked for = REPORT ONLY, and it says how to write' {
        $r = Invoke-Engine -Root $script:Eng
        $r.Saw | Should -Be 'WHATIF=True' -Because ($r.Lines -join [Environment]::NewLine)
        Count-Match $r.Lines 'REPORT ONLY -- nothing is changed.*-Apply.*SI_AssetTagging_Apply' | Should -Be 1
        Count-Match $r.Lines 'STOP-AFTER-MODE' | Should -Be 1 -Because 'the run reached the run body (the stub stops it there)'
    }
    It 'a $global:WhatIfMode = $false (the old default, left in a session or a wrapper) does NOT write' {
        (Invoke-Engine -Root $script:Eng -Globals '$global:WhatIfMode = $false').Saw | Should -Be 'WHATIF=True'
    }
    It '-Apply writes; SI_AssetTagging_Apply = $true writes; -WhatIfMode wins over both; WhatIfMode = $true in the config wins over the setting' {
        $a = Invoke-Engine -Root $script:Eng -Switches '-Apply' -Globals '$global:SI_AssetTagging_Enabled = $true'
        $a.Saw | Should -Be 'WHATIF=False'
        Count-Match $a.Lines 'WRITES ON' | Should -Be 1
        (Invoke-Engine -Root $script:Eng -Globals '$global:SI_AssetTagging_Enabled = $true; $global:SI_AssetTagging_Apply = $true').Saw | Should -Be 'WHATIF=False'
        # #643 asset tagging off (the shipped default): neither -Apply nor the setting writes
        (Invoke-Engine -Root $script:Eng -Switches '-Apply').Saw | Should -Be 'WHATIF=True'
        (Invoke-Engine -Root $script:Eng -Globals '$global:SI_AssetTagging_Apply = $true').Saw | Should -Be 'WHATIF=True'
        (Invoke-Engine -Root $script:Eng -Switches '-Apply -WhatIfMode').Saw | Should -Be 'WHATIF=True'
        (Invoke-Engine -Root $script:Eng -Switches '-WhatIfMode' -Globals '$global:SI_AssetTagging_Apply = $true').Saw | Should -Be 'WHATIF=True'
        (Invoke-Engine -Root $script:Eng -Globals '$global:SI_AssetTagging_Apply = $true; $global:WhatIfMode = $true').Saw | Should -Be 'WHATIF=True'
    }
    It 'a host''s decision (-RunMode) is final: report stays report even with the setting on; write writes' {
        (Invoke-Engine -Root $script:Eng -Switches '-RunMode report' -Globals '$global:SI_AssetTagging_Apply = $true').Saw | Should -Be 'WHATIF=True'
        (Invoke-Engine -Root $script:Eng -Switches '-RunMode write').Saw | Should -Be 'WHATIF=False'
        (Invoke-Engine -Root $script:Eng -Switches '-RunMode report' -Globals '$global:WhatIfMode = $false').Saw | Should -Be 'WHATIF=True'
    }
    It 'WIRING: the container job passes its decision as -RunMode, decided from -Apply only' {
        $j = Get-Code 'engine\asset-tagging\Invoke-SIAssetTaggingJob.ps1'
        $j | Should -Match "AssetTagging\.ps1'\)\) -RunMode \`$\(if \(\`$Apply\) \{ 'write' \} else \{ 'report' \}\)"
        $j | Should -Match '\$global:WhatIfMode = -not \[bool\]\$Apply'
        $c = Get-Code 'engine\asset-tagging\AssetTagging.ps1'
        $c | Should -Match 'Resolve-SIAssetTaggingRunMode -ApplySwitch \$script:ATApplySwitch -WhatIfSwitch \$script:ATWhatIfSwitch'
        # the old "writes unless told otherwise" default is gone from the engine
        $c | Should -Not -Match "if \(\`$null -eq \`$global:WhatIfMode\) \{ \`$global:WhatIfMode = \`$false \}"
    }
}

# ======================================================================================================================
# ======================================================================================================================
# (DATA-SI3-B007, 3.1.112: the server setup -- its sign-in decision, the Azure VM identity and the unattended setup -- is retired
#  with the server route; the guided install is the only way to install.)
