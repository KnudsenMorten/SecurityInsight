#Requires -Version 5.1
<#
    THE SERVER SETUP SIGNS IN THROUGH SETUP'S OWN CLIENT (#140, #305, #524).

    The phased v2 server setup this file first covered (its root path and its module check) is
    retired in v3 (#755), the unattended server setup in 3.1.112; what stays checked is the guided install: it loads setup\_shared\SI-SetupAzure.ps1
    (no PowerShell module), every sign-in -- a person, an app by secret and by certificate -- goes through
    Connect-SISetupAzure, and the Internal flavour (the AutomateIT platform module's sign-in) is refused and reads no
    platform global.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
}

Describe 'the setup signs in through setup\_shared (#305): the guided install (the unattended server setup is retired in 3.1.112)' -Tag 'none' {
    BeforeAll {
        function script:Get-Code([string]$Rel) { ((Get-Content -LiteralPath (Join-Path $script:SIRoot $Rel)) | Where-Object { $_ -notmatch '^\s*#' }) -join "`n" }
    }
    It 'every sign-in goes through Connect-SISetupAzure: a person, an app by certificate' {
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'setup\_shared\SI-SetupAzure.ps1') | Should -BeTrue
        # 3.1.112 (DATA-IN-SQL-1): the unattended server setup is retired -- the guided install is the server setup
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'Setup-SecurityInsight-Unattended.ps1') | Should -BeFalse
        $g = Get-Code 'setup\_shared\SI-GuidedInstall.ps1'
        $g | Should -Match ([regex]::Escape(". ([IO.Path]::Combine(`$PSScriptRoot, 'SI-SetupAzure.ps1'))"))
        $g | Should -Match "Invoke-SIInstallAz -Ctx \`$ctx -Command 'Connect-SISetupAzure' -Arguments \`$ca"
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'setup\_shared\SI-SetupAzure.ps1'), [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Connect-SISetupAzure' }, $true)
        $fn | Should -Not -BeNullOrEmpty
        $names = @($fn.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($p in 'TenantId', 'SubscriptionId', 'ApplicationId', 'CertificateThumbprint', 'UserSignIn') { $names | Should -Contain $p }
        foreach ($f in 'setup\_shared\SI-GuidedInstall.ps1', 'setup\_shared\SI-GuidedInstallData.ps1', 'setup\_shared\SI-SetupAzure.ps1') {
            Get-Code $f | Should -Not -Match '(?m)^\s*Import-Module\s+(Az|AzLogDcrIngestPS|Microsoft\.Graph)' -Because $f
        }
    }
    It 'no Internal flavour, and no platform global is read (#524)' {
        foreach ($f in 'setup\_shared\SI-GuidedInstall.ps1', 'setup\_shared\SI-GuidedInstallData.ps1', 'setup\_shared\SI-SetupAzure.ps1') {
            # (the guided install names HighPriv_* only in the list of globals it ISOLATES -- never as a read)
            Get-Code $f | Should -Not -Match 'Auth_Internal|\$(global:)?(KV_)?HighPriv_|Connect-SIPlatform|AutomateITPS\.psd1' -Because $f
        }
    }
}