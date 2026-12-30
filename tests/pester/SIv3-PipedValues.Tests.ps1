# TEST-NEEDS: none
#Requires -Version 5.1
<#
    A value that came through a pipe carries a wrapper that answers $true to "-is [pscustomobject]". Four functions asked that
    before they asked for text, so a text became an object with only its length, and two different lists of the same length looked
    the same. Every one of them is held here with wrapped values. No database, no network.
#>
BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    # one function out of a file, without running the file
    function script:Get-FileFunction([string]$File, [string]$Name) {
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root $File), [ref]$tokens, [ref]$errs)
        $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }.GetNewClosure(), $true)
        if (-not $f) { throw "$Name is not in $File" }
        $f.Extent.Text
    }
    . ([scriptblock]::Create((Get-FileFunction 'engine\pro-settings\SI-Settings.ps1' 'ConvertTo-SIOrderedJson')))
    . ([scriptblock]::Create((Get-FileFunction 'engine\pro-settings\SI-TierDryRun.ps1' 'ConvertTo-SICanonicalJson')))
    . ([scriptblock]::Create((Get-FileFunction 'engine\asset-tagging\AssetTagging.ps1' 'ConvertTo-PSObjectDeep')))
    . ([scriptblock]::Create((Get-FileFunction 'engine\risk-analysis\_shared\RA-AutoBucketing.ps1' 'ConvertTo-HashtableDeep')))
    # -Values as the pipe hands them on: each with the wrapper
    $script:Wrapped = { param([object[]]$Values) , @(foreach ($v in $Values) { [psobject]::AsPSObject($v) }) }
    $script:AsJson = { param([string]$Fn, $Value) ConvertTo-Json -InputObject (& $Fn $Value) -Compress -Depth 9 }
    $script:Day = [datetime]::SpecifyKind([datetime]'2026-12-28T10:20:30', 'Utc')
}

Describe 'a value out of a pipe stays what it is' {
    It 'the wrapped values of this test really answer to the object test (else it proves nothing)' {
        $w = & $script:Wrapped @('abc', 5)
        ($w[0] -is [pscustomobject]) | Should -BeTrue; ($w[1] -is [pscustomobject]) | Should -BeTrue
    }
    It '<Fn>: two different lists of the same length stay different; text, numbers, dates and yes/no keep their value' -ForEach @(
        @{ Fn = 'ConvertTo-SIOrderedJson' }, @{ Fn = 'ConvertTo-PSObjectDeep' }, @{ Fn = 'ConvertTo-HashtableDeep' }) {
        $a = & $script:AsJson $Fn ([pscustomobject]@{ list = (& $script:Wrapped @('abc', 'def')) })
        $b = & $script:AsJson $Fn ([pscustomobject]@{ list = (& $script:Wrapped @('uvw', 'xyz')) })
        $a | Should -BeExactly '{"list":["abc","def"]}'; $b | Should -BeExactly '{"list":["uvw","xyz"]}'
        & $script:AsJson $Fn ([pscustomobject]@{ list = (& $script:Wrapped @(5, $true, 2.5)) }) | Should -BeExactly '{"list":[5,true,2.5]}'
        $d = & $Fn ([pscustomobject]@{ day = [psobject]::AsPSObject($script:Day) })
        ($d.day -is [datetime]) | Should -BeTrue; $d.day | Should -Be $script:Day
    }
    It '<Fn>: a whole list that carries the wrapper stays a list, and an object stays an object' -ForEach @(
        @{ Fn = 'ConvertTo-SIOrderedJson' }, @{ Fn = 'ConvertTo-PSObjectDeep' }, @{ Fn = 'ConvertTo-HashtableDeep' }) {
        & $script:AsJson $Fn ([pscustomobject]@{ list = [psobject]::AsPSObject([object[]]@('abc', 'def')); one = [pscustomobject]@{ name = 'x' } }) | Should -Match '"list":\["abc","def"\]'
        & $script:AsJson $Fn ([pscustomobject]@{ one = [pscustomobject]@{ name = 'x' } }) | Should -BeExactly '{"one":{"name":"x"}}'
    }
    It 'ConvertTo-SICanonicalJson: a wrapped <Name> is written as its value, the same as without the wrapper' -ForEach @(
        @{ Name = 'date'; Value = [datetime]::SpecifyKind([datetime]'2026-12-28T10:20:30', 'Utc'); Want = '"2026-12-28T10:20:30.0000000Z"' }
        @{ Name = 'date with a zone'; Value = [datetimeoffset]'2026-12-28T10:20:30+01:00'; Want = '"2026-12-28T10:20:30.0000000+01:00"' }
        @{ Name = 'small number'; Value = [byte]7; Want = '7' }
        @{ Name = 'unsigned number'; Value = [uint32]70000; Want = '70000' }
        @{ Name = 'single'; Value = [single]1.5; Want = '1.5' }
        @{ Name = 'whole number'; Value = 5; Want = '5' }
        @{ Name = 'id'; Value = [guid]'7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; Want = '"7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6"' }
        @{ Name = 'text'; Value = 'abc'; Want = '"abc"' }) {
        ConvertTo-SICanonicalJson ([psobject]::AsPSObject($Value)) | Should -BeExactly $Want
        ConvertTo-SICanonicalJson $Value | Should -BeExactly $Want
    }
    It 'ConvertTo-SICanonicalJson: two different dates and two different lists of the same length are not the same rule' {
        $x = @{ since = [psobject]::AsPSObject($script:Day); names = (& $script:Wrapped @('abc', 'def')) }; $y = @{ since = [psobject]::AsPSObject($script:Day.AddSeconds(1)); names = (& $script:Wrapped @('abc', 'def')) }
        ConvertTo-SICanonicalJson $x | Should -Not -BeExactly (ConvertTo-SICanonicalJson $y)
        ConvertTo-SICanonicalJson (& $script:Wrapped @('abc', 'def')) | Should -BeExactly '["abc","def"]'
    }
}
