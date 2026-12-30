#Requires -Version 5.1
<#
    AUTH AND BOOTSTRAP HYGIENE -- A SETUP STEP MUST NOT CHANGE WHO, OR WHICH TENANT, THE NEXT STEP IS (#139).

      * Bootstrap-Auth's certificate probe signed in AS THE SPN and left that as the current sign-in (now it
        only asks Entra for a token as the SPN and signs nobody in),
        so the grants that follow ran as the SPN, not the operator;
      * (Connect-SIAzCli, which reused any az login, was deleted with the retired SI Analyzer: SI runs no az CLI);
      * Bootstrap-Storage replaced the account's whole lifecycle policy (deleting the customer's own
        rules) and printed the account key for pasting into config (storage is OAuth by default);
      * `'a {0}' + 'b' -f $x` formats only 'b', so several error messages printed literal {0}/{1};
      * the last-resort token path cached for a flat 50 minutes regardless of the token's expiry.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    function script:Lift([string]$Path, [string]$Name) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true) | Select-Object -First 1
        if ($fn) { $fn.Extent.Text } else { $null }
    }
    # (DATA-SI3-B007: Bootstrap-Auth.ps1 -- the certificate probe -- and Bootstrap-Storage.ps1 were retired with the unattended setup)
    . (Join-Path $script:SIRoot 'auth\Get-SIGraphToken.ps1')
    # the REST layer whose Get-SIAzAccessToken a test below mocks, loaded HERE: Get-SIGraphToken.ps1 loads it only when no
    # Invoke-SIArm is visible, and in a shared gate worker an earlier suite's Invoke-SIArm stub can be (the mock then has no
    # command to replace)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1')

    # the certificate probe's REST helpers (auth\Find-SICertificate.ps1) and the sign-in it must NOT touch
    function script:Get-SICertificateFromStore { param($Thumbprint, $StoreLocations) }
    function script:Get-SICertificateClientToken { param($TenantId, $ClientId, $Thumbprint, $Resource) }
    function script:Connect-SISetupAzure { param($TenantId, $ApplicationId, $CertificateThumbprint) }
    function script:Connect-SIAzAccountRest { param([switch]$ServicePrincipal, $Tenant, $ApplicationId, $CertificateThumbprint) }
    function script:Get-AzAccessToken { param($ResourceUrl) }

}

Describe 'the last-resort token is cached no longer than it lives' -Tag 'none' {
    It 'a token with 10 minutes left is cached for at most ~5 (it was 50)' {
        $saved = @{}
        # SI_AzureAccess_Engine too: a setup suite that ran earlier in this process switched it to 'Rest'
        foreach ($n in 'SI_SPN_AppId','SI_Graph_AppId','SI_SPN_TenantId','SI_Graph_TenantId','SI_PreferUami','SI_SPN_CertThumbprint','HighPriv_Modern_CertificateThumbprint_Azure','SI_AzureAccess_Engine') {
            $saved[$n] = (Get-Variable -Scope Global -Name $n -ValueOnly -ErrorAction SilentlyContinue)
            Set-Variable -Scope Global -Name $n -Value $null
        }
        try {
            # the last resort is the run's own sign-in over REST (#305), no Az module
            Mock Get-SIAzAccessToken { [pscustomobject]@{ Token = 'tok'; ExpiresOn = [DateTimeOffset]::UtcNow.AddMinutes(10) } }
            Get-SIGraphToken -Resource MDE -ForceRefresh | Should -Be 'tok'
            $exp = $script:SIGraphTokenCache['https://api.security.microsoft.com'].ExpiresAt
            ($exp - [datetime]::UtcNow).TotalMinutes | Should -BeLessThan 6
        } finally {
            foreach ($n in $saved.Keys) { Set-Variable -Scope Global -Name $n -Value $saved[$n] }
        }
    }
}

Describe 'no message formats only the last piece of a concatenation' {
    It 'no a + b -f x where a carries a placeholder, anywhere in the shipped code' {
        $bad = foreach ($f in Get-ChildItem $script:SIRoot -Recurse -Filter *.ps1 | Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' }) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $ast.FindAll({ param($n)
                $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator -eq 'Plus' -and
                $n.Right -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Right.Operator -eq 'Format' -and
                @($n.Left.FindAll({ param($m) ($m -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $m -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and $m.Value -match '\{\d+(,[-\d]+)?(:[^}]*)?\}' }, $true)).Count -gt 0
            }, $true) | ForEach-Object { '{0}:{1}' -f $f.Name, $_.Extent.StartLineNumber }
        }
        @($bad).Count | Should -Be 0 -Because ($bad -join ', ')
    }
}

Describe 'Bootstrap signs in itself when nobody is signed in (#521: never through the az CLI)' {
    # found 2026-10-06 on ring 1: a run with no REST sign-in stopped with "ManagedIdentity sign-in: the tenant id is empty".
    # #521 removed the az CLI fallback that fixed it then: Bootstrap now signs in through setup's own client.
    It 'signs in with Connect-SISetupAzure (support tokens, Cloud Shell or the browser) when no REST sign-in exists -- no az' {
        $src = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Bootstrap-ContainerAppJob.ps1'))
        $src | Should -Match 'if \(-not \$azCtx -or -not \$azCtx\.Account\) \{'
        $src | Should -Match '\$azCtx = Connect-SISetupAzure @signIn'
        $src | Should -Not -Match 'az account show'
        # the sign-in sits BEFORE the ManagedIdentity tenant is taken from the context
        $src.IndexOf('Connect-SISetupAzure @signIn') | Should -BeLessThan $src.IndexOf("if (`$authMode -eq 'ManagedIdentity' -and [string]::IsNullOrWhiteSpace([string]`$spnTenantId))")
    }
}
