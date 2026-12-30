#Requires -Version 5.1
<#
    3.1.84 release review: a one-time re-decide of the proven records that could not run is a WARNING in the run log (it is
    tried again next run, nothing is marked) -- never an INFO line a reader skips. Offline; nothing is sent anywhere.
    (Kept apart from SIv3-DeletionProof.Tests.ps1, which another change edits in the same release.)
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\data-model\SI-DeletionProof.ps1')
}

Describe 'the one-time re-decide: a failure is a warning, a success is information' -Tag 'none' {
    It 'a failed re-decide logs ONE WARN line, never throws, marks nothing' {
        $lines = New-Object System.Collections.Generic.List[object]
        Invoke-SIDeletionProofRedecide -Sql { param($Sql, $Params, $Mode) throw 'down' } -Log { param($l, $m) $lines.Add(@($l, $m)) }.GetNewClosure() | Should -Be 0
        $lines.Count | Should -Be 1
        $lines[0][0] | Should -Be 'WARN'
        $lines[0][1] | Should -Match 'could not run \(down\); it is tried again next run'
    }
    It 'a re-decide that marks records logs INFO' {
        $lines = New-Object System.Collections.Generic.List[object]
        Invoke-SIDeletionProofRedecide -Sql { param($Sql, $Params, $Mode) @([pscustomobject]@{ Marked = 2 }) } -Log { param($l, $m) $lines.Add(@($l, $m)) }.GetNewClosure() | Should -Be 2
        $lines.Count | Should -Be 1
        $lines[0][0] | Should -Be 'INFO'
    }
}
