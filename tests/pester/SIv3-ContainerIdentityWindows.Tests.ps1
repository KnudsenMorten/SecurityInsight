#Requires -Version 5.1
<#
    The one test of SIv3-ContainerIdentity that needs Windows: the certificate store (Cert: drive) exists there only.
    It has a file of its own, because the test runner reads the machine a file needs from the whole file: with this test
    inside, none of the other sign-in tests ran on the Linux test runner. The setup is the same as in that file.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'container\_shared\SI-ContainerConfig.ps1')
    . (Join-Path $script:SIRoot 'auth\SI-ManagedIdentity.ps1')
    . (Join-Path $script:SIRoot 'auth\Get-SIGraphToken.ps1')
    # SI-ManagedIdentity.ps1 loads the certificate helpers only when Get-SICertificateFromStore is not yet known -- in a
    # combined run another suite may have made it known while the rest of the file (Get-SICertStoreLocation,
    # Import-SIContainerCertificate) is not in this scope. This suite tests those helpers, so it loads them itself.
    . (Join-Path $script:SIRoot 'auth\Find-SICertificate.ps1')

    function script:Get-Code([string]$Rel) {
        ((Get-Content -LiteralPath (Join-Path $script:SIRoot $Rel)) | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    }
    function script:New-SITestCert {
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=si-209-test', $rsa,
                   [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1))
    }
    $script:AuthGlobals = 'SI_UseManagedIdentity', 'SI_UAMI_ClientId', 'SI_PreferUami', 'SI_SPN_AppId', 'SI_SPN_Secret',
        'SI_SPN_TenantId', 'SI_SPN_ObjectId', 'SI_SPN_CertThumbprint', 'SI_SPN_CertStoreLocation', 'SI_Graph_AppId',
        'SI_Graph_Secret', 'SI_Graph_TenantId', 'HighPriv_Modern_CertificateThumbprint_Azure', 'SpnCertificateThumbprint',
        'SpnClientId', 'SpnTenantId', 'SpnClientSecret'
    $script:AuthEnv = 'IDENTITY_ENDPOINT', 'IDENTITY_HEADER', 'SI_UAMI_CLIENTID', 'SI_SPN_APPID', 'SI_SPN_SECRET',
        'SI_SPN_TENANTID', 'SI_SPN_OBJECTID', 'SI_SPN_CERT_PFX_B64'
    function script:Reset-SIAuthState {
        foreach ($n in $script:AuthGlobals) { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue }
        foreach ($n in $script:AuthEnv) { [Environment]::SetEnvironmentVariable($n, $null) }
        $script:SIManagedIdentityTokenCache = @{}
        $script:SIGraphTokenCache = @{}
    }
    Reset-SIAuthState
}

AfterAll { Reset-SIAuthState }

Describe 'the certificate store on Windows: the resolver uses the drive' -Tag 'windows' {
    It 'EXECUTED: with the drive present the resolver never touches the fallback' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1')
        Mock Get-SICertStoreLocation { 'CurrentUser' }
        $global:SI_SPN_AppId = 'app'; $global:SI_SPN_TenantId = 'ten'; $global:SI_SPN_CertThumbprint = '0000NOTINSTALLED0000'
        if (Get-PSDrive -Name Cert -ErrorAction SilentlyContinue) {
            (Resolve-SICorrelationAuthParams).AzAppCertificateStoreLocation | Should -Be 'LocalMachine'
            Should -Invoke Get-SICertStoreLocation -Times 0
        } else { Set-ItResult -Skipped -Because 'this host has no Cert: drive' }
    }
}
