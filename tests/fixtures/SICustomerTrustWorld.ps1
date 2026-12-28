#Requires -Version 7.2
<#
    #1639 -- a FAKE install for the customer CA layer's tests (SIv3-CustomerTrust*.Tests.ps1): its apps and jobs, their
    secrets (values kept apart, as ARM does: GET never returns them, POST listSecrets does), the Container Apps environment
    (private or public), the install's Key Vault (its tags) and the secret customer-trust-ca (ARM metadata AND the Key Vault
    data plane), and every call made -- behind ONE seam with SecurityInsight's REST shape:
        $script:CtRest = { param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers) } -> @{ Status; Body }
    Dot-source it in BeforeAll. Certificates are made in memory (ECDsa P-256, CA, keyCertSign). Nothing leaves the process.
#>

function script:New-CtCert {
    param([string]$Cn = 'Customer Root CA', [int]$FromDays = -1, [int]$ToDays = 365)
    $key = [System.Security.Cryptography.ECDsa]::Create()
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Cn, O=Test, C=DK", $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'KeyCertSign, CrlSign', $true))
    $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays($FromDays), [DateTimeOffset]::UtcNow.AddDays($ToDays))
}

function script:Get-CtPem { param([object[]]$Certs) (@($Certs) | ForEach-Object { $_.ExportCertificatePem() + "`n" }) -join '' }

function script:ConvertFrom-CtJson {
    param([string]$Text)
    $a = @{ InputObject = $Text; AsHashtable = $true; Depth = 64; NoEnumerate = $true }
    if ((Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $a['DateKind'] = 'String' }
    ConvertFrom-Json @a
}

function script:New-CtWorld {
    <# The install: -Public = its environment is not internal. Jobs carry the engine identity unless named otherwise. #>
    param([switch]$Public, [string[]]$Jobs = @('caj-si-flow', 'caj-si-identity-producer', 'caj-si-dbinit', 'caj-si-updater', 'caj-si-image-check', 'caj-si-support-query'),
          [string[]]$Apps = @('ca-si-management', 'ca-si-mcp'))
    $sub = '00000000-0000-0000-0000-000000000001'; $rg = 'rg-si'
    $base = "/subscriptions/$sub/resourceGroups/$rg/providers"
    $mi = { param($n) "$base/Microsoft.ManagedIdentity/userAssignedIdentities/$n" }
    $envId = "$base/Microsoft.App/managedEnvironments/cae-si"
    $w = @{
        Sub = $sub; Rg = $rg; Base = $base; EnvId = $envId; VaultName = 'kv-si-abc123'
        Engine = (& $mi 'id-si-engine'); UpdaterId = (& $mi 'id-si-updater')
        Res = [ordered]@{}; Values = @{}; Calls = [System.Collections.Generic.List[object]]::new()
        Env = @{ id = $envId; name = 'cae-si'; properties = @{ vnetConfiguration = @{ infrastructureSubnetId = "$base/Microsoft.Network/virtualNetworks/vnet/subnets/snet-apps"; internal = (-not $Public) } } }
        Vault = @{ tags = [ordered]@{ product = 'securityinsight'; owner = 'it' } }
        Secret = $null          # @{ value; enabled; version } -- $null = absent
        DataStatus = 0; DataBody = ''          # the data plane forced to answer this (0 = from Secret)
        ArmSecretStatus = 0; ArmSecretBody = ''   # the secret's ARM metadata forced to answer this
        VaultStatus = 0
        VaultPatchStatus = 0                   # the vault's tags PATCH (the removal marker) forced to answer this
        EnvStatus = 0; ListStatus = 0          # the environment GET / the job list forced to answer this
        PutConflict = $false
        PatchMessage = ''                        # the error message a refused PATCH answers with
        ArmSecretPatchStatus = 0               # disabling the secret refused with this
        OnMark = $null                         # a scriptblock run when the vault's tags are written (the removal marker)
        OnPatch = @{}                          # name -> a scriptblock run after a write of that app / job was accepted
        OnDisable = $null                      # a scriptblock run when the secret is disabled (a writer racing -Remove)
        Executions = @{}; Revisions = @{}; AfterPatch = @{}; PatchStatus = @{}
        Bump = @{}                               # name -> n: another writer changes the resource (its etag) before the next n PATCHes
    }
    foreach ($n in $Jobs) {
        $id = switch -Regex ($n) { 'updater|image-check' { $w.UpdaterId } 'support-query' { & $mi 'id-si-support-read' } default { $w.Engine } }
        $w.Res[$n] = @{ id = "$base/Microsoft.App/jobs/$n"; name = $n; type = 'Microsoft.App/jobs'; location = 'westeurope'; tags = [ordered]@{ product = 'securityinsight' }
            identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $id = @{ principalId = 'p'; clientId = 'c' } } }
            properties = @{ provisioningState = 'Succeeded'; environmentId = $envId
                configuration = @{ triggerType = 'Manual'; replicaTimeout = 1800; replicaRetryLimit = 0; secrets = @(@{ name = 'si-spn-secret' }); registries = @(@{ server = 'acr.azurecr.io'; identity = $id }) }
                template = @{ containers = @(@{ name = $n; image = 'acr.azurecr.io/si-orchestrator:1'; env = @(@{ name = 'A'; value = '1' }); resources = @{ cpu = 0.5; memory = '1Gi'; ephemeralStorage = '2Gi' } }) } } }
        $w.Res[$n].etag = 'W/"0"'
        $w.Values[$n] = @{ 'si-spn-secret' = "S3CRET-$n" }
    }
    foreach ($n in $Apps) {
        $id = if ($n -match 'mcp') { & $mi 'id-si-mcp' } else { & $mi 'id-si-web' }
        $w.Res[$n] = @{ id = "$base/Microsoft.App/containerApps/$n"; name = $n; type = 'Microsoft.App/containerApps'; location = 'westeurope'; tags = [ordered]@{ product = 'securityinsight' }
            identity = @{ type = 'UserAssigned'; userAssignedIdentities = @{ $id = @{ principalId = 'p'; clientId = 'c' } } }
            properties = @{ provisioningState = 'Succeeded'; environmentId = $envId; latestRevisionName = "$n--r1"
                configuration = @{ activeRevisionsMode = 'Single'; ingress = @{ external = $true; targetPort = 8080; fqdn = "$n.example.test" }; secrets = @(@{ name = 'web-key' }) }
                template = @{ revisionSuffix = 'r1'; containers = @(@{ name = $n; image = 'acr.azurecr.io/si-web:1'; env = @(@{ name = 'B'; value = '2' }); resources = @{ cpu = 0.5; memory = '1Gi' } }) } } }
        $w.Res[$n].etag = 'W/"0"'
        $w.Values[$n] = @{ 'web-key' = "K-$n" }
    }
    $script:CtW = $w
    $w
}

function script:Get-CtView {
    # a resource as ARM's GET answers it: plain secrets WITHOUT their values
    param($R)
    $c = ConvertFrom-CtJson (ConvertTo-Json -InputObject $R -Depth 50 -Compress)
    foreach ($s in @($c.properties.configuration.secrets)) { if ($s -and $s.Contains('value')) { $s.Remove('value') } }
    $c
}

function script:Invoke-CtFake {
    param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers = @{})
    $w = $script:CtW
    $b = if ($null -ne $Body -and "$Body".Trim()) { ConvertFrom-CtJson ([string]$Body) } else { $null }
    $w.Calls.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Body = $b; Resource = $Resource; Headers = $Headers })
    $ok = { param($o, [int]$code = 200) [pscustomobject]@{ Status = $code; Body = $(if ($null -eq $o) { '' } else { ConvertTo-Json -InputObject $o -Depth 50 -Compress }) } }
    $err = { param([int]$code, [string]$ec, [string]$msg = '') [pscustomobject]@{ Status = $code; Body = (ConvertTo-Json -InputObject @{ error = @{ code = $ec; message = $msg } } -Compress) } }
    $u = [uri]$Uri
    $p = [uri]::UnescapeDataString($u.AbsolutePath).TrimEnd('/')
    # ---- the Key Vault data plane (the updater's own identity inside the network)
    if ($u.Host -like '*.vault.azure.net') {
        if ($w.DataStatus) { return [pscustomobject]@{ Status = $w.DataStatus; Body = $w.DataBody } }
        if ($null -eq $w.Secret) { return (& $err 404 'SecretNotFound' 'A secret with (name/id) customer-trust-ca was not found in this key vault.') }
        if (-not $w.Secret.enabled) { return [pscustomobject]@{ Status = 403; Body = '{"error":{"code":"Forbidden","message":"Operation get is not allowed on a disabled secret.","innererror":{"code":"SecretDisabled"}}}' } }
        return (& $ok @{ value = $w.Secret.value; id = ('https://{0}.vault.azure.net/secrets/customer-trust-ca/{1}' -f $w.VaultName, $w.Secret.version) })
    }
    $base = $w.Base
    # ---- lists
    if ($Method -eq 'GET' -and $p -eq "$base/Microsoft.App/jobs" -and $w.ListStatus) { return (& $err $w.ListStatus 'InternalServerError') }
    if ($Method -eq 'GET' -and $p -eq $w.EnvId -and $w.EnvStatus) { return (& $err $w.EnvStatus 'TooManyRequests') }
    if ($Method -eq 'GET' -and $p -eq "$base/Microsoft.App/jobs") { return (& $ok @{ value = @($w.Res.Values | Where-Object { $_.type -eq 'Microsoft.App/jobs' } | ForEach-Object { Get-CtView $_ }) }) }
    if ($Method -eq 'GET' -and $p -eq "$base/Microsoft.App/containerApps") { return (& $ok @{ value = @($w.Res.Values | Where-Object { $_.type -eq 'Microsoft.App/containerApps' } | ForEach-Object { Get-CtView $_ }) }) }
    if ($Method -eq 'GET' -and $p -eq $w.EnvId) { return (& $ok $w.Env) }
    $vaultPath = "$base/Microsoft.KeyVault/vaults/$($w.VaultName)"
    if ($Method -eq 'GET' -and $p -eq "$base/Microsoft.KeyVault/vaults") { return (& $ok @{ value = @(@{ id = $vaultPath; name = $w.VaultName; tags = $w.Vault.tags }) }) }
    # ---- the vault and the secret's metadata (ARM)
    if ($p -eq $vaultPath) {
        if ($w.VaultStatus) { return (& $err $w.VaultStatus 'AuthorizationFailed') }
        if ($Method -eq 'PATCH' -and $w.VaultPatchStatus) { return (& $err $w.VaultPatchStatus 'AuthorizationFailed') }
        if ($Method -eq 'PATCH') { $w.Vault.tags = $b['tags']; if ($w.OnMark) { & $w.OnMark }; return (& $ok @{ id = $vaultPath; name = $w.VaultName; tags = $w.Vault.tags }) }
        return (& $ok @{ id = $vaultPath; name = $w.VaultName; tags = $w.Vault.tags })
    }
    if ($p -eq "$vaultPath/secrets/customer-trust-ca") {
        if ($Method -eq 'GET') {
            if ($w.ArmSecretStatus) { return [pscustomobject]@{ Status = $w.ArmSecretStatus; Body = $w.ArmSecretBody } }
            if ($null -eq $w.Secret) { return (& $err 404 'ResourceNotFound' "The Resource 'Microsoft.KeyVault/vaults/$($w.VaultName)/secrets/customer-trust-ca' under resource group 'rg-si' was not found.") }
            return (& $ok @{ id = "$vaultPath/secrets/customer-trust-ca"; name = 'customer-trust-ca'; properties = @{ attributes = @{ enabled = [bool]$w.Secret.enabled }; contentType = 'application/x-pem-file'; secretUriWithVersion = ('https://{0}.vault.azure.net/secrets/customer-trust-ca/{1}' -f $w.VaultName, $w.Secret.version) } })
        }
        if ($Method -eq 'PUT') {
            if ($w.PutConflict) { return (& $err 409 'ObjectIsDeletedButRecoverable' 'Secret customer-trust-ca is currently in a deleted but recoverable state.') }
            $w.Secret = @{ value = [string]$b.properties.value; enabled = [bool]$b.properties.attributes.enabled; version = ([guid]::NewGuid().ToString('N')) }
            return (& $ok @{ id = "$vaultPath/secrets/customer-trust-ca" })
        }
        if ($Method -eq 'PATCH') {
            if ($null -eq $w.Secret) { return (& $err 404 'ResourceNotFound') }
            if ($w.ArmSecretPatchStatus) { return (& $err $w.ArmSecretPatchStatus 'Forbidden') }
            $w.Secret.enabled = [bool]$b.properties.attributes.enabled
            if ($w.OnDisable -and -not $w.Secret.enabled) { & $w.OnDisable }
            return (& $ok @{ id = "$vaultPath/secrets/customer-trust-ca" })
        }
    }
    # ---- one app / job
    foreach ($n in @($w.Res.Keys)) {
        $r = $w.Res[$n]
        if ($p -eq $r.id) {
            if ($Method -eq 'GET') { return (& $ok (Get-CtView $r)) }
            if ($Method -eq 'PATCH') {
                if ($w.PatchStatus.ContainsKey($n)) { return (& $err $w.PatchStatus[$n] 'Refused' $(if ($w.PatchMessage) { [string]$w.PatchMessage } else { 'refused (test)' })) }
                if ($w.Bump.ContainsKey($n) -and $w.Bump[$n] -gt 0) { $w.Bump[$n]--; $r.etag = 'W/"' + [guid]::NewGuid().ToString('N') + '"' }
                if ($Headers -and $Headers.ContainsKey('If-Match') -and [string]$Headers['If-Match'] -cne [string]$r.etag) { return (& $err 412 'PreconditionFailed' 'the resource changed') }
                $r.etag = 'W/"' + [guid]::NewGuid().ToString('N') + '"'
                $cfg = $b.properties.configuration
                $vals = @{}
                foreach ($s in @($cfg.secrets)) { if ($s -and $s.Contains('value')) { $vals[[string]$s.name] = [string]$s.value } }
                $w.Values[$n] = $vals
                $r.properties.configuration = $cfg
                $r.properties.template = $b.properties.template
                if ($b.Contains('tags')) { $r.tags = $b['tags'] }
                if ($w.AfterPatch.ContainsKey($n)) { $r.properties.provisioningState = $w.AfterPatch[$n] }
                if ($w.OnPatch.ContainsKey($n)) { & $w.OnPatch[$n] }
                return (& $ok @{ id = $r.id })
            }
        }
        if ($Method -eq 'POST' -and $p -eq "$($r.id)/listSecrets") {
            $list = @(foreach ($s in @($r.properties.configuration.secrets)) {
                if (-not $s) { continue }
                if ($s.Contains('keyVaultUrl') -and $s['keyVaultUrl']) { @{ name = $s.name; keyVaultUrl = $s.keyVaultUrl; identity = $s.identity } }
                elseif ($w.Values[$n].ContainsKey([string]$s.name)) { @{ name = $s.name; value = $w.Values[$n][[string]$s.name] } }
            })
            return (& $ok @{ value = $list })
        }
        if ($Method -eq 'GET' -and $p -eq "$($r.id)/executions") { return (& $ok @{ value = @($w.Executions[$n]) }) }
        if ($Method -eq 'GET' -and $p -like "$($r.id)/revisions/*") { if ($w.Revisions.ContainsKey($n)) { return (& $ok $w.Revisions[$n]) }; return (& $err 404 'NotFound') }
    }
    & $err 404 'NotFound' ("no fake for {0} {1}" -f $Method, $p)
}

$script:CtRest = { param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers) Invoke-CtFake -Method $Method -Uri $Uri -Body $Body -Resource $Resource -Headers $Headers }

function script:Get-CtWrites { @($script:CtW.Calls | Where-Object { $_.Method -in 'PUT', 'PATCH', 'DELETE' -or ($_.Method -eq 'POST' -and $_.Uri -notmatch '/listSecrets') }) }
