#Requires -Version 7.2
<#
    #1639 THE CUSTOMER CA LAYER IS KEPT BY EVERY OTHER WRITER (framework CUSTOMER-TRUST-LAYER-1 point 5: "Setup and updates carry
    it ... a setup re-run keeps it"; owner: "it is important that the setup supports future image updates"):
      * the layer's names / values in SI's PS 5.1 carry file (setup\_shared\SI-CustomerTrustCarry.ps1) ARE the helper's;
      * an image update (New-SITemplateImagePatchBody: the whole template, never the configuration) keeps the volume, the
        mount and the env -- the secret is in the configuration it never sends;
      * a setup re-run that PUTs a whole job (Set-SIContainerAppJob) carries the layer the live job has, exactly as it is;
      * the web app copy (New-SIUpdaterWebAppCopyBody) keeps the value secret and the volume;
      * the image check job is NOT given the updater's layer entries as its own (the layer's converge puts it on by its route)
        -- and the updater's value secret no longer stops that job's update ('is not a Key Vault reference');
      * the support query job's strict compare (#1637) counts the layer's OWN exact entries as SI's, and every other secret,
        volume or env still as a difference.
    OFFLINE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/vendor/customer-trust/CustomerTrust.ps1')
    . (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrustCarry.ps1')
    $script:K = Get-CustomerTrustConstant
    $script:Kv = 'https://kv-si-abc123.vault.azure.net/secrets/customer-trust-ca'
    $script:Eng = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-engine'
    function script:New-LiveJob { param([switch]$Value)
        $secret = if ($Value) { [pscustomobject]@{ name = 'customer-trust-ca' } } else { [pscustomobject]@{ name = 'customer-trust-ca'; keyVaultUrl = $script:Kv; identity = $script:Eng } }
        [pscustomobject]@{ id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/jobs/caj-si-flow'; name = 'caj-si-flow'
            properties = [pscustomobject]@{ provisioningState = 'Succeeded'; environmentId = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/managedEnvironments/cae-si'
                configuration = [pscustomobject]@{ triggerType = 'Manual'; secrets = @([pscustomobject]@{ name = 'si-spn-secret' }, $secret) }
                template = [pscustomobject]@{
                    volumes = @([pscustomobject]@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @([pscustomobject]@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) })
                    containers = @([pscustomobject]@{ name = 'caj-si-flow'; image = 'acr.azurecr.io/si:1'
                        volumeMounts = @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' })
                        env = @([pscustomobject]@{ name = 'A'; value = '1' }, [pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/etc/ssl/certs:/mnt/customer-trust' }, [pscustomobject]@{ name = 'NODE_EXTRA_CA_CERTS'; value = '/mnt/customer-trust/customer-trust-ca' }) }) } } }
    }
    function script:New-CreateBody {
        @{ location = 'westeurope'; properties = @{ configuration = @{ triggerType = 'Manual'; replicaTimeout = 1800; secrets = @(@{ name = 'si-spn-secret'; value = 'S' }) }
            template = @{ containers = @(@{ name = 'caj-si-flow'; image = 'acr.azurecr.io/si:2'; env = @(@{ name = 'A'; value = '1' }) }) } } }
    }
}

Describe 'the carry file''s names are the helper''s' -Tag 'none' {
    It 'secret, volume, mount and the two env values equal Get-CustomerTrustConstant' {
        $L = Get-SICustomerTrustLayerNames
        $L.SecretName | Should -BeExactly $script:K.SecretName
        $L.VolumeName | Should -BeExactly $script:K.VolumeName
        $L.MountPath | Should -BeExactly $script:K.MountPath
        $L.Env['SSL_CERT_DIR'] | Should -BeExactly $script:K.SslCertDir
        $L.Env['NODE_EXTRA_CA_CERTS'] | Should -BeExactly $script:K.FilePath
        $L.Env['SSL_CERT_DIR'] | Should -Match '^/etc/ssl/certs:' -Because 'the public CAs stay trusted'
    }
}

Describe 'a whole-job PUT (a setup re-run) carries the layer the live job has' {
    It 'the Key Vault reference, the volume, the mount and the env -- exactly as they are; what the body has is kept' {
        $b = New-CreateBody
        $r = Copy-SICustomerTrustLayer -From (New-LiveJob) -To $b
        $r.Carried | Should -BeTrue
        $s = @($b.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })
        $s.Count | Should -Be 1; $s[0].keyVaultUrl | Should -BeExactly $script:Kv; $s[0].identity | Should -Be $script:Eng
        @($b.properties.configuration.secrets | Where-Object { $_.name -eq 'si-spn-secret' })[0].value | Should -Be 'S'
        $props = $b.properties | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
        Test-CustomerTrustMounted -Properties $props -Route Env | Should -BeTrue
        @($b.properties.template.containers[0].env | Where-Object { $_.name -eq 'A' }).Count | Should -Be 1
    }
    It 'carried twice = the same (idempotent)' {
        $b = New-CreateBody
        $null = Copy-SICustomerTrustLayer -From (New-LiveJob) -To $b
        $null = Copy-SICustomerTrustLayer -From (New-LiveJob) -To $b
        @($b.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be 1
        @($b.properties.template.volumes).Count | Should -Be 1
    }
    It 'a value secret is carried with the value read back' {
        $b = New-CreateBody
        (Copy-SICustomerTrustLayer -From (New-LiveJob -Value) -To $b -SecretValues @{ 'customer-trust-ca' = [pscustomobject]@{ name = 'customer-trust-ca'; value = 'PEM' } }).Carried | Should -BeTrue
        @($b.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].value | Should -Be 'PEM'
    }
    It 'a value not read back = NOTHING carried (never half a layer)' {
        $b2 = New-CreateBody
        $r = Copy-SICustomerTrustLayer -From (New-LiveJob -Value) -To $b2 -SecretValues @{}
        $r.Carried | Should -BeFalse; $r.Problem | Should -Match 'not read back'
        @($b2.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be 0
        $b2.properties.template.Contains('volumes') | Should -BeFalse
    }
    It 'S6: the route tags (si-customer-trust-route / si-customer-trust-applied) go with the layer -- a PUT replaces the tags' {
        $live = New-LiveJob
        $live | Add-Member -NotePropertyName tags -NotePropertyValue ([pscustomobject]@{ 'si-customer-trust-route' = 'value'; 'si-customer-trust-applied' = '2026-12-11T10:00:00Z'; other = 'x' }) -Force
        $b = New-CreateBody; $b['tags'] = @{ product = 'securityinsight' }
        (Copy-SICustomerTrustLayer -From $live -To $b).Carried | Should -BeTrue
        $b.tags['si-customer-trust-route'] | Should -Be 'value'
        $b.tags['si-customer-trust-applied'] | Should -Be '2026-12-11T10:00:00Z'
        $b.tags['product'] | Should -Be 'securityinsight'
        $b.tags.ContainsKey('other') | Should -BeFalse -Because 'only the layer''s own tags are carried'
    }
    It 'B-S1: the checks hold where this file''s $script: state is not there (a function defined by another script''s dot-source)' {
        $m = New-Module -ScriptBlock { param($Path) . $Path; Export-ModuleMember -Function @() } -ArgumentList (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrustCarry.ps1')
        try {
            & $m { Test-SICustomerTrustLayerSecret ([pscustomobject]@{ name = 'customer-trust-ca'; value = 'x' }) -ValueOnly } | Should -BeTrue
            & $m { Test-SICustomerTrustLayerEnv ([pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/etc/ssl/certs:/mnt/customer-trust' }) } | Should -BeTrue
            (Get-Content -Raw (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrustCarry.ps1')) | Should -Not -Match '(?m)^\s*\$script:SICustomerTrust'
        } finally { Remove-Module $m -ErrorAction SilentlyContinue }
    }
    It 'a live job without the layer: nothing is added' {
        $live = New-LiveJob; $live.properties.configuration.secrets = @([pscustomobject]@{ name = 'si-spn-secret' })
        $b = New-CreateBody
        (Copy-SICustomerTrustLayer -From $live -To $b).Carried | Should -BeFalse
        @($b.properties.configuration.secrets).Count | Should -Be 1
    }
}

Describe 'WIRING: Set-SIContainerAppJob' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SetupAzure.ps1')
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SetupArm.ps1')
        $script:JobId = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/jobs/caj-si-flow'
        function script:New-Cae([bool]$Internal) { [pscustomobject]@{ properties = [pscustomobject]@{ vnetConfiguration = [pscustomobject]@{ infrastructureSubnetId = '/x/subnets/apps'; internal = $Internal } } } }
    }
    BeforeEach { $script:Put = $null; $script:Gets = [System.Collections.Generic.List[string]]::new(); $script:Cae = New-Cae $true; $script:Live = New-LiveJob }
    It 'a PRIVATE install: the layer is carried into the PUT body (the live job read first)' {
        Mock -CommandName Invoke-SIArm -MockWith { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'PUT') { $script:Put = $Body; return $null }; $script:Gets.Add([string]$Path); if ($Path -match 'managedEnvironments') { return $script:Cae }; return $script:Live }
        Mock -CommandName Get-SIContainerAppJobSecretValues -MockWith { @{} }
        $null = Set-SIContainerAppJob -JobId $script:JobId -Body (New-CreateBody) -NoWait -Sleep { }
        @($script:Put.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].keyVaultUrl | Should -BeExactly $script:Kv
        @($script:Put.properties.template.volumes | Where-Object { $_.name -eq 'customer-trust' }).Count | Should -Be 1
    }
    It 'A-S7: a PUBLIC install: nothing is carried, said in one line naming the job' {
        $script:Cae = New-Cae $false
        Mock -CommandName Invoke-SIArm -MockWith { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'PUT') { $script:Put = $Body; return $null }; if ($Path -match 'managedEnvironments') { return $script:Cae }; return $script:Live }
        Mock -CommandName Get-SIContainerAppJobSecretValues -MockWith { @{} }
        $said = @(Set-SIContainerAppJob -JobId $script:JobId -Body (New-CreateBody) -NoWait -Sleep { } 6>&1) -join "`n"
        @($script:Put.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be 0
        $said | Should -Match 'caj-si-flow carries a customer CA layer, but the install is not private'
    }
    It 'the job the caller already read (-LiveJob) is used -- not read again' {
        Mock -CommandName Invoke-SIArm -MockWith { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'PUT') { $script:Put = $Body; return $null }; $script:Gets.Add([string]$Path); if ($Path -match 'managedEnvironments') { return $script:Cae }; return $script:Live }
        Mock -CommandName Get-SIContainerAppJobSecretValues -MockWith { @{} }
        $null = Set-SIContainerAppJob -JobId $script:JobId -Body (New-CreateBody) -LiveJob (New-LiveJob) -NoWait -Sleep { }
        @($script:Gets | Where-Object { $_ -eq $script:JobId }).Count | Should -Be 1 -Because 'only the final read after the write (-NoWait), never a read for the carry'
        @($script:Put.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be 1
    }
    It 're-check nit: the install''s vault carries the removal marker (a -Remove in progress) -- nothing carried, said' {
        Mock -CommandName Invoke-SIArm -MockWith { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'PUT') { $script:Put = $Body; return $null }
            if ($Path -match 'managedEnvironments') { return $script:Cae }
            if ($Path -match 'Microsoft\.KeyVault/vaults') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'kv-si-abc123'; tags = [pscustomobject]@{ 'si-customer-trust-removed' = 'removed-2026-12-11T00:00:00Z' } }) } }
            return $script:Live }
        Mock -CommandName Get-SIContainerAppJobSecretValues -MockWith { @{} }
        $said = @(Set-SIContainerAppJob -JobId $script:JobId -Body (New-CreateBody) -NoWait -Sleep { } 6>&1) -join "`n"
        @($script:Put.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be 0
        $said | Should -Match 'removal marker'
    }
    It 're-check nit: -NoTrustCarry (Update-SIContainerAppJob -RemoveSecrets customer-trust-ca) takes the layer''s entries out of the body' {
        Mock -CommandName Invoke-SIArm -MockWith { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'PUT') { $script:Put = $Body; return $null }; if ($Path -match 'managedEnvironments') { return $script:Cae }; return $script:Live }
        $b = New-LiveJob | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
        $null = Set-SIContainerAppJob -JobId $script:JobId -Body $b -NoTrustCarry -NoWait -Sleep { }
        @($script:Put.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be 0
        @($script:Put.properties.template.volumes | Where-Object { $_.name -eq 'customer-trust' }).Count | Should -Be 0
        @($script:Put.properties.template.containers[0].volumeMounts).Count | Should -Be 0
        @($script:Put.properties.template.containers[0].env | ForEach-Object { $_.name }) | Should -Be @('A')
        @($script:Put.properties.configuration.secrets | ForEach-Object { $_.name }) | Should -Be @('si-spn-secret')
    }
    It 'WIRING: Update-SIContainerAppJob passes -RemoveSecrets customer-trust-ca on as -NoTrustCarry' {
        (Get-Command Update-SIContainerAppJob).Definition | Should -Match "-NoTrustCarry:\(@\(\`$RemoveSecrets\) -ccontains 'customer-trust-ca'\)"
    }
    It 'B-S3: a job WITHOUT the layer is PUT byte for byte as the caller built it' {
        $script:Live.properties.configuration.secrets = @([pscustomobject]@{ name = 'si-spn-secret' })
        Mock -CommandName Invoke-SIArm -MockWith { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'PUT') { $script:Put = $Body; return $null }; return $script:Live }
        $b = New-CreateBody
        $before = ConvertTo-Json -InputObject $b -Depth 30 -Compress
        $null = Set-SIContainerAppJob -JobId $script:JobId -Body $b -NoWait -Sleep { }
        (ConvertTo-Json -InputObject $script:Put -Depth 30 -Compress) | Should -BeExactly $before
    }
}

Describe 'the image check job''s own re-PUT and the web app copy keep the layer' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-ImageCheckJob.ps1')
        . (Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterWebApp.ps1')
    }
    It 'the image check job''s PUT (its image changed): <Case>' -ForEach @(
        @{ Case = 'a PRIVATE install carries the layer it has'; Internal = $true; Marked = $false; Want = 1 }
        @{ Case = 're-check S3: a PUBLIC install carries nothing'; Internal = $false; Marked = $false; Want = 0 }
        @{ Case = 're-check nit: the removal marker on the vault carries nothing'; Internal = $true; Marked = $true; Want = 0 }
    ) {
        $script:IcCae = [pscustomobject]@{ properties = [pscustomobject]@{ vnetConfiguration = [pscustomobject]@{ infrastructureSubnetId = '/x/subnets/apps'; internal = $Internal } } }
        $script:IcKv = [pscustomobject]@{ value = @([pscustomobject]@{ name = 'kv-si-abc123'; tags = $(if ($Marked) { [pscustomobject]@{ 'si-customer-trust-removed' = 'removed-2026-12-11T00:00:00Z' } } else { [pscustomobject]@{ product = 'securityinsight' } }) }) }
        $upd = [pscustomobject]@{ name = 'caj-si-updater'; location = 'westeurope'
            identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]@{ '/x/id-si-updater' = [pscustomobject]@{} } }
            properties = [pscustomobject]@{ environmentId = '/x/cae'; configuration = [pscustomobject]@{ registries = @() }
                template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'caj-si-updater'; image = 'acr.azurecr.io/si-updater:2'; env = @() }) } } }
        $script:IcUpd = $upd
        $script:IcCur = New-LiveJob
        $script:IcCur.properties.configuration.secrets = @([pscustomobject]@{ name = 'customer-trust-ca' })
        $script:IcPut = $null
        $arm = { param([string]$Method, [string]$Path, $Body)
            if ($Method -eq 'PUT') { $script:IcPut = $Body; return $null }
            if ($Method -eq 'POST') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'customer-trust-ca'; value = 'PEM-OF-THE-INSTALL' }) } }
            if ($Path -match '/caj-si-updater$') { return $script:IcUpd }
            if ($Path -match 'managedEnvironments') { return $script:IcCae }
            if ($Path -match 'Microsoft\.KeyVault/vaults') { return $script:IcKv }
            if ($null -eq $script:IcPut) { return $script:IcCur }
            $null }
        $null = Invoke-SIImageCheckJobEnsure -Arm $arm -SubscriptionId 's' -ResourceGroup 'rg' -Sleep { } -Polls 1
        $script:IcPut | Should -Not -BeNullOrEmpty
        @($script:IcPut.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' }).Count | Should -Be $Want
        @($script:IcPut.properties.template.volumes | Where-Object { $_.name -eq 'customer-trust' }).Count | Should -Be $Want
        if ($Want) { @($script:IcPut.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].value | Should -Be 'PEM-OF-THE-INSTALL' }
    }
    It 'B-S3: New-SIUpdaterWebAppCopyBody keeps the value secret and the volume' {
        $app = [pscustomobject]@{ name = 'ca-si-management'; location = 'westeurope'
            identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]@{ '/x/id-si-web' = [pscustomobject]@{} } }
            properties = [pscustomobject]@{ environmentId = '/x/cae'
                configuration = [pscustomobject]@{ activeRevisionsMode = 'Single'; secrets = @([pscustomobject]@{ name = 'customer-trust-ca' }) }
                template = [pscustomobject]@{ volumes = @([pscustomobject]@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @([pscustomobject]@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) })
                    containers = @([pscustomobject]@{ name = 'web'; image = 'acr.azurecr.io/web:1'; volumeMounts = @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' }) }) } } }
        $b = New-SIUpdaterWebAppCopyBody -App $app -Secrets @([pscustomobject]@{ name = 'customer-trust-ca'; value = 'PEM-OF-THE-INSTALL' })
        @($b.properties.configuration.secrets | Where-Object { $_.name -eq 'customer-trust-ca' })[0].value | Should -Be 'PEM-OF-THE-INSTALL'
        @($b.properties.template.volumes | Where-Object { $_.name -eq 'customer-trust' }).Count | Should -Be 1
    }
}
Describe 'an image update keeps the layer' {
    BeforeAll { . (Join-Path $script:SIRoot 'setup/_shared/SI-UpdateRest.ps1') }
    It 'New-SITemplateImagePatchBody: the whole template (volume, mount, env) with only the image changed; never the configuration' {
        $live = New-LiveJob
        $b = New-SITemplateImagePatchBody -Resource $live -Image 'acr.azurecr.io/si:3' | ConvertFrom-Json
        $b.properties.template.containers[0].image | Should -Be 'acr.azurecr.io/si:3'
        @($b.properties.template.volumes)[0].name | Should -Be 'customer-trust'
        @($b.properties.template.containers[0].volumeMounts)[0].mountPath | Should -Be '/mnt/customer-trust'
        @($b.properties.template.containers[0].env | Where-Object { $_.name -eq 'SSL_CERT_DIR' }).Count | Should -Be 1
        $b.properties.PSObject.Properties['configuration'] | Should -BeNullOrEmpty -Because 'the secret stays as it is in the configuration'
    }
}

Describe 'the image check job copies the updater -- but not its layer' {
    BeforeAll { . (Join-Path $script:SIRoot 'setup/_shared/SI-ImageCheckJob.ps1') }
    It 'the updater''s value secret and the layer env are not copied (the converge puts the layer on by its route); the job is still made' {
        $upd = [pscustomobject]@{ name = 'caj-si-updater'; location = 'westeurope'
            identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]@{ '/x/id-si-updater' = [pscustomobject]@{} } }
            properties = [pscustomobject]@{ environmentId = '/x/cae'
                configuration = [pscustomobject]@{ secrets = @([pscustomobject]@{ name = 'si-license'; keyVaultUrl = 'https://kv-si-abc123.vault.azure.net/secrets/SI-License'; identity = '/x/id-si-updater' }, [pscustomobject]@{ name = 'customer-trust-ca' }); registries = @() }
                template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'caj-si-updater'; image = 'acr.azurecr.io/si-updater:1'
                    env = @([pscustomobject]@{ name = 'SI_UPDATER_KEY_VAULT'; value = 'kv-si-abc123' }, [pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/etc/ssl/certs:/mnt/customer-trust' }, [pscustomobject]@{ name = 'NODE_EXTRA_CA_CERTS'; value = '/mnt/customer-trust/customer-trust-ca' }) }) } } }
        $plan = Get-SIImageCheckJobBody -UpdaterJob $upd
        $plan.Ok | Should -BeTrue -Because $plan.Problem
        @($plan.Body.properties.configuration.secrets | ForEach-Object { $_.name }) | Should -Be @('si-license')
        @($plan.Body.properties.template.containers[0].env | ForEach-Object { $_.name }) | Should -Not -Contain 'SSL_CERT_DIR'
        @($plan.Body.properties.template.containers[0].env | ForEach-Object { $_.name }) | Should -Contain 'SI_UPDATER_KEY_VAULT'
        # NEGATIVE: an env of the same name with ANOTHER value is not the layer's -- it is copied as before
        $upd.properties.template.containers[0].env[1].value = '/opt/certs'
        @((Get-SIImageCheckJobBody -UpdaterJob $upd).Body.properties.template.containers[0].env | Where-Object { $_.name -eq 'SSL_CERT_DIR' })[0].value | Should -Be '/opt/certs'
    }
}

Describe 'the support query job''s strict compare (#1637) and the layer' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SupportQuerySetup.ps1')
        $script:SqBody = Get-SISupportQueryJobBody -Location 'westeurope' -EnvironmentId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/managedEnvironments/cae-si' -Image 'acr.azurecr.io/si-orchestrator@sha256:aaaa' -RegistryServer 'acr.azurecr.io' `
            -IdentityId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-support-read' -StorageAccount 'stsi' -Env (Get-SISupportQueryJobEnv -ClientId '11111111-2222-3333-4444-555555555555' -Server ('sql-si' + '.database.' + 'windows.net') -Database 'sqldb-si' -StorageAccount 'stsi')
        function script:New-SqJobWithLayer {
            $j = $script:SqBody | ConvertTo-Json -Depth 30 | ConvertFrom-Json
            $j.properties.configuration | Add-Member -NotePropertyName secrets -NotePropertyValue @([pscustomobject]@{ name = 'customer-trust-ca' }) -Force
            $j.properties.template | Add-Member -NotePropertyName volumes -NotePropertyValue @([pscustomobject]@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @([pscustomobject]@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) }) -Force
            $c = $j.properties.template.containers[0]
            $c.env = @($c.env) + @([pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/etc/ssl/certs:/mnt/customer-trust' }, [pscustomobject]@{ name = 'NODE_EXTRA_CA_CERTS'; value = '/mnt/customer-trust/customer-trust-ca' })
            $c | Add-Member -NotePropertyName volumeMounts -NotePropertyValue @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' }) -Force
            $j
        }
        $script:Pem = "-----BEGIN CERTIFICATE-----`nTHE-INSTALLS-OWN`n-----END CERTIFICATE-----`n"
        $script:Tl = @{ Accept = $true; Unknown = $false; Sha256 = (Get-SICustomerTrustValueSha256 -Value $script:Pem) }
        $script:Vals = @{ 'customer-trust-ca' = [pscustomobject]@{ name = 'customer-trust-ca'; value = $script:Pem } }
    }
    It 'B1 ACCEPTED (private + carry, the vault bundle''s SHA-256): the layer''s own exact entries are no difference' {
        @(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer $script:Tl -SecretValues $script:Vals).Count | Should -Be 0
    }
    It 'B1 NEGATIVE <Name>: known NOT to carry -- its secret, volume and env are each a difference' -ForEach @(
        @{ Name = 'a PUBLIC install'; Rec = [pscustomobject]@{ private = $false; decision = 'public'; bundleSha256 = ('a' * 64) } }
        @{ Name = 'a deliberate / outside strip'; Rec = [pscustomobject]@{ private = $true; decision = 'strip'; bundleSha256 = '' } }
        @{ Name = 'never set (off)'; Rec = [pscustomobject]@{ private = $true; decision = 'off'; bundleSha256 = '' } }
    ) {
        $tl = Get-SISupportQueryTrustLayerState -Record $Rec
        $tl.Accept | Should -BeFalse
        $tl.Unknown | Should -BeFalse
        $d = @(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer $tl -SecretValues $script:Vals) -join "`n"
        $d | Should -Match 'carries a secret'
        $d | Should -Match 'volume'
        $d | Should -Match 'SSL_CERT_DIR'
    }
    It 'B1 NEGATIVE: a ROGUE value (another CA planted on the job) is a difference while the layer is accepted' {
        $rogue = @{ 'customer-trust-ca' = [pscustomobject]@{ name = 'customer-trust-ca'; value = "-----BEGIN CERTIFICATE-----`nROGUE`n-----END CERTIFICATE-----`n" } }
        (@(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer $script:Tl -SecretValues $rogue) -join "`n") | Should -Match 'not the install''s own'
    }
    It 'B1 NEGATIVE: a value that was not read back is a difference' {
        (@(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer $script:Tl -SecretValues @{}) -join "`n") | Should -Match 'could not be read back'
    }
    It 'NEGATIVE <Name> -- still a difference while accepted' -ForEach @(
        @{ Name = 'another secret'; Change = { param($j) $j.properties.configuration.secrets = @($j.properties.configuration.secrets) + [pscustomobject]@{ name = 'evil' } }; Want = 'carries a secret' }
        @{ Name = 'the layer secret as a Key Vault reference'; Change = { param($j) $j.properties.configuration.secrets = @([pscustomobject]@{ name = 'customer-trust-ca'; keyVaultUrl = 'https://kv-x.vault.azure.net/secrets/customer-trust-ca'; identity = '/x' }) }; Want = 'carries a secret' }
        @{ Name = 'a wider volume'; Change = { param($j) $j.properties.template.volumes[0].secrets = @() }; Want = 'volume' }
        @{ Name = 'a layer env with another value'; Change = { param($j) @($j.properties.template.containers[0].env | Where-Object { $_.name -eq 'SSL_CERT_DIR' })[0].value = '/tmp/evil' }; Want = 'SSL_CERT_DIR' }
    ) {
        $j = New-SqJobWithLayer; & $Change $j
        (@(Compare-SISupportQueryJob -Job $j -Body $script:SqBody -ImageRepoOnly -TrustLayer $script:Tl -SecretValues $script:Vals) -join "`n") | Should -Match $Want
    }
    It 're-check S1 UNKNOWN <Name>: the layer on the job is KEPT as it is (no difference, whatever its value) -- never si-upd-0808' -ForEach @(
        @{ Name = 'not asked (no state)'; Rec = $null }
        @{ Name = 'the vault keeps (a 429 / 5xx)'; Rec = [pscustomobject]@{ private = $true; decision = 'keep'; bundleSha256 = '' } }
        @{ Name = 'a -Remove in progress (carry-held)'; Rec = [pscustomobject]@{ private = $true; decision = 'carry-held'; bundleSha256 = '' } }
        @{ Name = 'privacy not known'; Rec = [pscustomobject]@{ private = $false; decision = 'unknown'; bundleSha256 = '' } }
        @{ Name = 'carry without a readable bundle'; Rec = [pscustomobject]@{ private = $true; decision = 'carry'; bundleSha256 = ('B' * 64) } }
    ) {
        $tl = Get-SISupportQueryTrustLayerState -Record $Rec
        $tl.Unknown | Should -BeTrue; $tl.Accept | Should -BeFalse
        $rogue = @{ 'customer-trust-ca' = [pscustomobject]@{ name = 'customer-trust-ca'; value = 'ANY' } }
        @(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer $tl -SecretValues $rogue).Count | Should -Be 0
        @(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer $tl -SecretValues @{}).Count | Should -Be 0
    }
    It 're-check S1 UNKNOWN: anything that is not the layer''s own is still a difference' {
        $j = New-SqJobWithLayer; $j.properties.configuration.secrets = @($j.properties.configuration.secrets) + [pscustomobject]@{ name = 'evil' }
        (@(Compare-SISupportQueryJob -Job $j -Body $script:SqBody -ImageRepoOnly -TrustLayer (Get-SISupportQueryTrustLayerState -Record $null)) -join "`n") | Should -Match 'carries a secret'
    }
    It 'the state: accepted only for private + carry + a 64-hex bundle hash' {
        (Get-SISupportQueryTrustLayerState -Record ([pscustomobject]@{ private = $true; decision = 'carry'; bundleSha256 = ('b' * 64) })).Accept | Should -BeTrue
        (Get-SISupportQueryTrustLayerState -Record ([pscustomobject]@{ private = $true; decision = 'carry'; bundleSha256 = ('B' * 64) })).Accept | Should -BeFalse
    }
    It 're-check nit: a mount is the layer''s only EXACTLY (Test-SICustomerTrustLayerMount) and only with its volume: <Name>' -ForEach @(
        @{ Name = 'another mount path'; Change = { param($j) $j.properties.template.containers[0].volumeMounts = @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/etc/ssl/certs' }) } }
        @{ Name = 'a second mount'; Change = { param($j) $j.properties.template.containers[0].volumeMounts = @($j.properties.template.containers[0].volumeMounts) + [pscustomobject]@{ volumeName = 'other'; mountPath = '/x' } } }
        @{ Name = 'the mount without the layer''s volume'; Change = { param($j) $j.properties.template.volumes = @() } }
    ) {
        $j = New-SqJobWithLayer; & $Change $j
        (@(Compare-SISupportQueryJob -Job $j -Body $script:SqBody -ImageRepoOnly -TrustLayer $script:Tl -SecretValues $script:Vals) -join "`n") | Should -Match 'mounts'
    }
    It 're-check nit: a known-not-carried state makes the layer''s mount a difference too' {
        (@(Compare-SISupportQueryJob -Job (New-SqJobWithLayer) -Body $script:SqBody -ImageRepoOnly -TrustLayer (Get-SISupportQueryTrustLayerState -Record ([pscustomobject]@{ private = $false; decision = 'public' })) -SecretValues $script:Vals) -join "`n") | Should -Match 'mounts 1 volume'
    }
}

Describe 're-check nits: the removal marker and taking the layer off a body (the carry file)' {
    It 'Test-SICustomerTrustRemovalMarked: <Name>' -ForEach @(
        @{ Name = 'a vault with the marker'; Vaults = @([pscustomobject]@{ tags = [pscustomobject]@{ 'si-customer-trust-removed' = 'removed-2026-12-11T00:00:00Z' } }); Want = $true }
        @{ Name = 'a vault without it'; Vaults = @([pscustomobject]@{ tags = [pscustomobject]@{ product = 'securityinsight' } }); Want = $false }
        @{ Name = 'a tag of that name with another value'; Vaults = @(@{ tags = @{ 'si-customer-trust-removed' = 'no' } }); Want = $false }
        @{ Name = 'no vault'; Vaults = @(); Want = $false }
    ) { Test-SICustomerTrustRemovalMarked -Vaults $Vaults | Should -Be $Want }
    It 'Remove-SICustomerTrustLayer: only the layer''s own entries leave; an env of the same name with another value stays' {
        $b = New-LiveJob | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
        $b.properties.template.containers[0].env += @{ name = 'NODE_EXTRA_CA_CERTS'; value = '/opt/other.pem' }
        Remove-SICustomerTrustLayer -Body $b | Should -Be 5 -Because 'the secret, the volume, the mount and the two layer env'
        @($b.properties.configuration.secrets | ForEach-Object { $_.name }) | Should -Be @('si-spn-secret')
        @($b.properties.template.volumes).Count | Should -Be 0
        @($b.properties.template.containers[0].env | ForEach-Object { "$($_.name)=$($_.value)" }) | Should -Be @('A=1', 'NODE_EXTRA_CA_CERTS=/opt/other.pem')
    }
}