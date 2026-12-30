#Requires -Version 7.0
<#
    Framework SCRIPT-PARSE-1 (SI conformance 3.1.107): EVERY gate run parses EVERY *.ps1 tracked in git and logs
    "parsed N scripts, 0 errors" (tests\_SIGateScriptParse.ps1, run by tests\Invoke-FastGate.ps1 step 3b):
      * a tree whose tracked scripts all parse -> green, the line says "parsed N scripts, 0 errors" with N = the tracked count;
      * a script that does not parse -> red, named (counter-proof: the same tree without it is green);
      * a tracked script that is not on disk -> red, the count differs;
      * an exclusion WITH a reason leaves that file out (N = tracked - excluded, green); one WITHOUT a reason is red;
      * git cannot list the tracked files -> red (an unknown count is never taken for a right one);
      * THIS repository's own tracked scripts: every one parses, none left out (the real step, on the real tree);
      * the wiring: the gate runs the step on EVERY run (after -ListOnly, before the suites, outside any selection branch), and
        a red step makes the gate red.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    . (Join-Path $script:SIRoot 'tests\_SIGateScriptParse.ps1')
    $script:NewTree = {
        param([hashtable]$Files)
        $d = Join-Path $TestDrive ('t' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        foreach ($k in $Files.Keys) { $p = Join-Path $d $k; New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null; [IO.File]::WriteAllText($p, $Files[$k]) }
        $d
    }
}

Describe 'SCRIPT-PARSE-1: the parse step' -Tag 'none' {
    It 'every tracked script parses -> green; the line says "parsed N scripts, 0 errors" with N = the tracked count' {
        $d = & $script:NewTree @{ 'a.ps1' = 'Write-Output 1'; 'sub/b.ps1' = 'function F { 2 }' }
        $r = Invoke-SIGateScriptParse -SIRoot $d -Tracked @('a.ps1', 'sub/b.ps1')
        $r.Ok | Should -BeTrue
        $r.Parsed | Should -Be 2; $r.Tracked | Should -Be 2; $r.Errors | Should -Be 0
        $r.Line | Should -Match 'parsed 2 scripts, 0 errors'
    }
    It 'a script that does not parse -> red and named; counter-proof: without it, green' {
        $d = & $script:NewTree @{ 'a.ps1' = 'Write-Output 1'; 'broken.ps1' = 'function F { if ($x) { 1 }' }
        $r = Invoke-SIGateScriptParse -SIRoot $d -Tracked @('a.ps1', 'broken.ps1')
        $r.Ok | Should -BeFalse
        $r.Errors | Should -BeGreaterThan 0
        ($r.Problems -join "`n") | Should -Match 'broken\.ps1'
        $r.Line | Should -Not -Match ', 0 errors'
        (Invoke-SIGateScriptParse -SIRoot $d -Tracked @('a.ps1')).Ok | Should -BeTrue
    }
    It 'a tracked script that is not on disk -> red: the count differs' {
        $d = & $script:NewTree @{ 'a.ps1' = 'Write-Output 1' }
        $r = Invoke-SIGateScriptParse -SIRoot $d -Tracked @('a.ps1', 'gone.ps1')
        $r.Ok | Should -BeFalse
        $r.Parsed | Should -Be 1; $r.Tracked | Should -Be 2
        ($r.Problems -join "`n") | Should -Match 'gone\.ps1: tracked in git but not on disk'
    }
    It 'an exclusion WITH a reason is left out (green); one WITHOUT a reason is red' {
        $d = & $script:NewTree @{ 'a.ps1' = 'Write-Output 1'; 'fixture/bad.ps1' = 'function {' }
        $ok = Invoke-SIGateScriptParse -SIRoot $d -Tracked @('a.ps1', 'fixture/bad.ps1') -Exclude @([pscustomobject]@{ path = 'fixture/bad.ps1'; why = 'a parse-error fixture on purpose' })
        $ok.Ok | Should -BeTrue
        $ok.Parsed | Should -Be 1; $ok.Excluded | Should -Be 1
        $ok.Line | Should -Match 'parsed 1 scripts, 0 errors \(2 tracked in git, 1 excluded with a reason\)'
        $no = Invoke-SIGateScriptParse -SIRoot $d -Tracked @('a.ps1', 'fixture/bad.ps1') -Exclude @([pscustomobject]@{ path = 'fixture/bad.ps1'; why = ' ' })
        $no.Ok | Should -BeFalse
        ($no.Problems -join "`n") | Should -Match 'carries no reason'
    }
    It 'git cannot list the tracked files -> red, never an unknown count taken for a right one' {
        $d = & $script:NewTree @{ 'a.ps1' = 'Write-Output 1' }
        $r = Invoke-SIGateScriptParse -SIRoot $d
        $r.Ok | Should -BeFalse
        ($r.Problems -join "`n") | Should -Match 'could not be listed'
    }
    It 'from git: a real repository''s tracked scripts are what is counted (an untracked script is not)' {
        $d = & $script:NewTree @{ 'a.ps1' = 'Write-Output 1'; 'b.ps1' = 'Write-Output 2'; 'untracked.ps1' = 'function {' }
        & git -C $d init -q 2>$null; & git -C $d add -- a.ps1 b.ps1 2>$null; $global:LASTEXITCODE = 0
        $r = Invoke-SIGateScriptParse -SIRoot $d
        $r.Ok | Should -BeTrue
        $r.Tracked | Should -Be 2; $r.Parsed | Should -Be 2
    }
}

Describe 'SCRIPT-PARSE-1 on this repository' {
    It 'every *.ps1 git tracks under SOLUTIONS/SecurityInsight parses, and the exclusion list holds only reasoned entries' {
        $map = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests\pester\fast-gate.map.json')) | ConvertFrom-Json
        $map.PSObject.Properties.Name | Should -Contain 'scriptParse'
        $ex = @($map.scriptParse.exclude | Where-Object { $_ })
        foreach ($x in $ex) { "$($x.why)".Trim() | Should -Not -BeNullOrEmpty }
        $r = Invoke-SIGateScriptParse -SIRoot $script:SIRoot -Exclude $ex
        ($r.Problems -join "`n") | Should -BeNullOrEmpty
        $r.Ok | Should -BeTrue
        $r.Tracked | Should -BeGreaterThan 1000
        $r.Parsed | Should -Be ($r.Tracked - $r.Excluded)
        $r.Line | Should -Match ('^SCRIPT-PARSE: parsed {0} scripts, 0 errors' -f $r.Parsed)
    }
}

Describe 'SCRIPT-PARSE-1 wiring: every gate run' {
    BeforeAll { $script:Gate = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests\Invoke-FastGate.ps1')) }
    It 'the gate dot-sources the step and runs it after -ListOnly, before the suites, outside any selection branch' {
        $i0 = $script:Gate.IndexOf('if ($ListOnly) { exit 0 }')
        $i1 = $script:Gate.IndexOf('$scriptParse = Invoke-SIGateScriptParse -SIRoot $siRoot -Exclude @($map.ParseExclude)')
        $i2 = $script:Gate.IndexOf('$runRes = @(Invoke-SIQuickGateRun')
        $i0 | Should -BeGreaterThan 0; $i1 | Should -BeGreaterThan $i0; $i2 | Should -BeGreaterThan $i1
        # at the top level of the script (column 0), never inside an if / foreach of the selection
        $script:Gate | Should -Match '(?m)^\$scriptParse = Invoke-SIGateScriptParse '
        $script:Gate | Should -Match ([regex]::Escape(". (Join-Path `$PSScriptRoot '_SIGateScriptParse.ps1')"))
    }
    It 'a red step makes the gate red, and the result file carries it' {
        $script:Gate | Should -Match ([regex]::Escape("if (-not `$scriptParse.Ok) { `$verdict.Status = 'FAIL'"))
        $script:Gate.IndexOf("if (-not `$scriptParse.Ok) { `$verdict.Status = 'FAIL'") | Should -BeLessThan $script:Gate.IndexOf('$summary = [ordered]@{')
        $script:Gate | Should -Match 'ScriptParse = \[ordered\]@\{ Ok = \[bool\]\$scriptParse\.Ok'
    }
}
