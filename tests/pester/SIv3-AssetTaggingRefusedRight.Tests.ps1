#Requires -Version 7.0
<#
    ONE MISSING PERMISSION SKIPS ITS OWN TAGGING RULE, NEVER THE JOB (#1862; the owner, 2026-12-27: no job may stop because a
    permission is missing). Until 3.1.123 the first refused rule ended asset tagging: every later rule and the activity log
    were lost. Offline: the rule loop is run from the engine file itself, with its reads and writes faked.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:File = [IO.Path]::Combine($script:SIRoot, 'engine', 'asset-tagging', 'AssetTagging.ps1')
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:File, [ref]$null, [ref]$null)
    foreach ($n in 'Test-ATRefusedRead', 'Get-ATRuleOutcome', 'Get-RuleMode', 'Get-QueryEngine') {
        $f = $script:Ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }, $true)
        . ([scriptblock]::Create($f.Extent.Text))
    }
    # the engine's own loop over the rules, exactly as it is in the file
    $loop = @($script:Ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.ForEachStatementAst] -and $a.Variable.VariablePath.UserPath -eq 'rule' -and $a.Condition.Extent.Text -match 'AssetTagging' }, $true))
    $script:LoopText = @($loop | Where-Object { $_.Extent.Text -match 'Invoke-DefenderGraphQuery' })[0].Extent.Text
    function script:Invoke-Loop([hashtable]$Answers) {
        function Write-Info { param($m) } ; function Write-Sep { } ; function Write-Warn2 { param($m) $said.Add([string]$m) }
        function Invoke-DefenderGraphQuery { param($Query) $asked.Add($Query); $a = $Answers[$Query]; if ($a) { throw $a }; @() }
        function Invoke-AzureResourceGraphQuery { param($Query) $asked.Add($Query); $a = $Answers[$Query]; if ($a) { throw $a }; [pscustomobject]@{ Data = @() } }
        $said = New-Object System.Collections.Generic.List[string]; $asked = New-Object System.Collections.Generic.List[string]
        $Scope = @('PROD'); $SuppressErrors = $false; $WhatIfMode = $true; $AccessHeaders = @{}
        $atRuleFailed = New-Object System.Collections.Generic.List[object]; $atRuleTried = 0
        $Yaml = [pscustomobject]@{ AssetTagging = @(
            [pscustomobject]@{ AssetTagName = 'first'; Mode = 'PROD'; QueryEngine = 'DefenderGraph'; Query = @('q1') }
            [pscustomobject]@{ AssetTagName = 'second'; Mode = 'PROD'; QueryEngine = 'AzureResourceGraph'; Query = @('q2') }
            [pscustomobject]@{ AssetTagName = 'third'; Mode = 'PROD'; QueryEngine = 'DefenderGraph'; Query = @('q3') }) }
        . ([scriptblock]::Create($script:LoopText))
        [pscustomobject]@{ Asked = @($asked); Said = @($said); Outcome = (Get-ATRuleOutcome -Failed $atRuleFailed.ToArray() -Ran ($atRuleTried - $atRuleFailed.Count)) }
    }
}

Describe 'the rule loop' -Tag 'none' {
    It 'a refused first rule is said once and the other rules run; the job did part of its work and does not fail' {
        $r = Invoke-Loop @{ q1 = 'Defender hunting query failed: {"error":{"code":"Forbidden","message":"Missing application roles"}}' }
        $r.Asked | Should -Be @('q1', 'q2', 'q3')
        @($r.Said | Where-Object { $_ -match "rule 'first' skipped, a permission is missing" }).Count | Should -Be 1
        $r.Outcome.Throw | Should -BeNullOrEmpty; @($r.Outcome.Why).Count | Should -Be 1; $r.Outcome.Why[0] | Should -Match 'first'
    }
    It 'a fault that is not a permission: the others run, and the job still ends in an error' {
        $r = Invoke-Loop @{ q1 = 'Defender hunting query failed: Fix syntax errors in your query' }
        $r.Asked | Should -Be @('q1', 'q2', 'q3'); $r.Outcome.Throw | Should -Match 'failed \(first\).*Fix syntax'
    }
    It 'every rule refused: nothing ran, so the job is an error, not a part' {
        (Invoke-Loop @{ q1 = '(403) Forbidden'; q2 = 'AuthorizationFailed'; q3 = '(403) Forbidden' }).Outcome.Throw | Should -Match '^no tagging rule could run'
    }
    It 'nothing refused: nothing to say' { $r = Invoke-Loop @{}; $r.Outcome.Throw | Should -BeNullOrEmpty; @($r.Outcome.Why).Count | Should -Be 0 }
}

Describe 'what counts as a missing permission' {
    It '<Text> = <Is>' -TestCases @(
        @{ Text = 'Response status code does not indicate success: 403 (Forbidden).'; Is = $true }
        @{ Text = 'The remote server returned an error: (401) Unauthorized.'; Is = $true }
        @{ Text = '{"error":{"code":"Authorization_RequestDenied"}}'; Is = $true }
        @{ Text = 'The client does not have authorization to perform action'; Is = $true }
        @{ Text = 'Fix semantic errors in your query'; Is = $false }
        @{ Text = 'HTTP 503 Service Unavailable'; Is = $false }
        @{ Text = 'row 403 of 900 was too long'; Is = $false }
        @{ Text = ''; Is = $false }
    ) { Test-ATRefusedRead $Text | Should -Be $Is }
}

Describe 'wiring' {
    It 'the activity log is sent and the health record written before a fault ends the job' {
        $t = [IO.File]::ReadAllText($script:File)
        $t.IndexOf('$atPub = Publish-ATActivity') | Should -BeLessThan $t.IndexOf('if ($atOutcome.Throw) { throw $atOutcome.Throw }')
        $t | Should -Match '\$rhTagWhy \+= @\(\$atOutcome\.Why\)'
    }
}
