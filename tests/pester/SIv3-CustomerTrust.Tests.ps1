#Requires -Version 7.2
<#
    #1639 THE CUSTOMER CA LAYER (framework CUSTOMER-TRUST-LAYER-1 v5; owner 2026-12-09: "this is an optional security option
    that must be opt-in with support to onboard thrugh the support app + cmdlets during setup" / "it is important that the setup
    supports future image updates") -- setup\_shared\SI-CustomerTrust.ps1 against a fake install (tests\fixtures\
    SICustomerTrustWorld.ps1), with Invardia's vendored helper itself:
      * THE ROUTE per app / job, decided in ONE place behind ONE switch -- both modes;
      * THE SETUP (Set-SICustomerTrustCa.ps1's core) is ARM ONLY: never a Key Vault data-plane call; the file checked first;
        a public install refused; -WhatIf writes nothing; -Remove = the layer off, the marker set, the secret DISABLED;
      * THE UPDATER'S CONVERGE: carry / strip only on an absent or a deliberately removed (marker + disabled) secret / keep on
        everything else -- 403, 429, SubscriptionNotFound, no answer change NOTHING; an expired bundle never blocks; a Key
        Vault reference that did not start falls back to the value route with si-trust-1804; a public install is never touched;
      * no plain secret of an app / job is ever lost by a write; the public CAs stay trusted.
    OFFLINE: no Azure, no network.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrust.ps1')
    . (Join-Path $script:SIRoot 'tests/fixtures/SICustomerTrustWorld.ps1')
    . (Join-Path $script:SIRoot 'setup/_shared/SI-SupportQuerySetup.ps1')
    $script:Root = New-CtCert -Cn 'Customer Root CA' -ToDays 3650
    $script:Issuing = New-CtCert -Cn 'Customer Issuing CA' -ToDays 400
    $script:Pem = Get-CtPem @($script:Root, $script:Issuing)
    $script:Normal = (Test-CustomerTrustPem -Pem $script:Pem).NormalizedPem
    $script:Sleep = { param($s) }
    function script:Invoke-Setup { param([switch]$Remove, [switch]$WhatIf, [string]$Pem = $script:Pem)
        $script:Said = [System.Collections.Generic.List[string]]::new()
        Invoke-SICustomerTrustSetup -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -Pem $Pem -Remove:$Remove -WhatIf:$WhatIf -Sleep $script:Sleep -Out { param($l) $script:Said.Add($l) } }
    function script:Assert-CtHowToGoOn {
        # the exact command, with this install's own values, and the way back
        $cmd = '.\Set-SICustomerTrustCa.ps1 {0} -ResourceGroupName ''' + $script:CtW.Rg + ''' -SubscriptionId ''' + $script:CtW.Sub + ''' -VaultName ''' + $script:CtW.VaultName + ''''
        $script:Said | Should -Contain ('To finish the removal, run this command again: ' + ($cmd -f '-Remove'))
        $script:Said | Should -Contain ('To put the certificate back instead: ' + ($cmd -f '-Path ''<your CA file.pem>'''))
    }
    function script:Invoke-Converge { param($Previous = $null, [string]$Mode = 'KeyVaultRef')
        Invoke-SICustomerTrustConverge -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -VaultName $script:CtW.VaultName -Previous $Previous -Mode $Mode -Sleep $script:Sleep }
    function script:Get-CtProps { param([string]$Name)
        $r = $script:CtW.Res[$Name]
        $p = ConvertFrom-CtJson (ConvertTo-Json -InputObject $r.properties -Depth 50 -Compress)
        foreach ($s in @($p.configuration.secrets)) { if ($s -and -not $s.Contains('keyVaultUrl') -and $script:CtW.Values[$Name].ContainsKey([string]$s.name)) { $s['value'] = $script:CtW.Values[$Name][[string]$s.name] } }
        $p }
    function script:Get-CtLayerSecret { param([string]$Name) @(@($script:CtW.Res[$Name].properties.configuration.secrets) | Where-Object { $_ -and $_.name -eq 'customer-trust-ca' })[0] }
    $script:EnvJobs = @('caj-si-flow', 'caj-si-identity-producer', 'caj-si-dbinit')
    $script:ValueOnes = @('caj-si-updater', 'caj-si-image-check', 'caj-si-support-query', 'ca-si-management', 'ca-si-mcp')
}

Describe 'the route per app and job: ONE place, ONE switch' -Tag 'none' {
    It 'the switch is the rule (KeyVaultRef) by default' {
        (Get-SICustomerTrustConfig).RouteMode | Should -BeExactly 'KeyVaultRef'
    }
    It 'KeyVaultRef: the engine jobs by the Key Vault reference with the ENGINE identity; the web app, MCP app, updater, image check and support query job by value' {
        $w = New-CtWorld
        foreach ($n in $script:EnvJobs) { $r = Get-SICustomerTrustRoute -Name $n -Resource $w.Res[$n]; $r.Route | Should -Be 'Env' -Because $n; $r.Identity | Should -Be $w.Engine }
        foreach ($n in $script:ValueOnes) { (Get-SICustomerTrustRoute -Name $n -Resource $w.Res[$n]).Route | Should -Be 'Value' -Because $n }
        # an install's own names (web / MCP / updater) are value too, and a job without any vault-reading identity is value
        (Get-SICustomerTrustRoute -Name 'caj-si-flow' -Resource $w.Res['caj-si-flow'] -Names @{ updater = 'caj-si-flow' }).Route | Should -Be 'Value'
        $noId = ConvertFrom-CtJson (ConvertTo-Json -InputObject $w.Res['caj-si-flow'] -Depth 30 -Compress); $noId.identity = @{ type = 'None' }
        (Get-SICustomerTrustRoute -Name 'caj-si-flow' -Resource $noId).Route | Should -Be 'Value'
        # the updater's fallback tag keeps a resource on the value route
        $fb = ConvertFrom-CtJson (ConvertTo-Json -InputObject $w.Res['caj-si-flow'] -Depth 30 -Compress); $fb.tags['si-customer-trust-route'] = 'value'
        (Get-SICustomerTrustRoute -Name 'caj-si-flow' -Resource $fb).Route | Should -Be 'Value'
    }
    It 'Value: every app and job by value (the one-line switch); an unknown mode is refused' {
        $w = New-CtWorld
        foreach ($n in @($w.Res.Keys)) { (Get-SICustomerTrustRoute -Name $n -Resource $w.Res[$n] -Mode 'Value').Route | Should -Be 'Value' -Because $n }
        { Get-SICustomerTrustRoute -Name 'caj-si-flow' -Resource $w.Res['caj-si-flow'] -Mode 'Both' } | Should -Throw '*KeyVaultRef*Value*'
    }
    It 'STATIC: the route is decided only in Get-SICustomerTrustRoute (the setup and the converge both ask it)' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrust.ps1'))
        ([regex]::Matches($t, 'Get-SICustomerTrustRoute -Name')).Count | Should -Be 3 -Because 'the setup, the converge''s carry and the converge''s held carry ask it -- nothing else decides a route'
        ([regex]::Matches($t, "RouteMode\s*=\s*'")).Count | Should -Be 1
    }
}

Describe 'the setup (Set-SICustomerTrustCa.ps1): ARM only, checked first, private only' {
    It 'a file that is not only CA certificates is REFUSED with the helper''s reason -- nothing is read or written in Azure' {
        $null = New-CtWorld
        $key = [System.Security.Cryptography.ECDsa]::Create()
        $r = Invoke-Setup -Pem ($script:Pem + $key.ExportPkcs8PrivateKeyPem())
        $r.ExitCode | Should -Be 1
        ($script:Said -join "`n") | Should -Match 'REFUSED: '
        $script:Said | Should -Contain 'The file was refused. Nothing was written.'
        $script:CtW.Calls.Count | Should -Be 0
        $r2 = Invoke-Setup -Pem (Get-CtPem @(New-CtCert -FromDays -30 -ToDays -1))
        $r2.ExitCode | Should -Be 1
        ($script:Said -join "`n") | Should -Match 'expired'
    }
    It 'a PUBLIC install is refused -- the layer is for private installs only; nothing is written' {
        $null = New-CtWorld -Public
        $r = Invoke-Setup
        $r.ExitCode | Should -Be 1
        $script:Said | Should -Contain 'REFUSED: the customer CA layer is for private installs only; this install is public'
        @(Get-CtWrites).Count | Should -Be 0
        $script:CtW.Secret | Should -BeNullOrEmpty
    }
    It '-WhatIf: the plan in the shared words, nothing written' {
        $null = New-CtWorld
        $r = Invoke-Setup -WhatIf
        $r.ExitCode | Should -Be 0
        $script:Said[0] | Should -Be 'SECURITYINSIGHT -- CUSTOMER CA CERTIFICATE -- PREVIEW'
        $script:Said | Should -Contain 'What if: write the checked certificate(s) (2) to the secret customer-trust-ca and read it back'
        $script:Said | Should -Contain 'What if: add the certificate to job caj-si-flow, then read it back'
        $script:Said | Should -Contain 'What if: add the certificate to app ca-si-management, then read it back'
        $script:Said | Should -Contain 'RESULT: preview only -- nothing was changed.'
        @(Get-CtWrites).Count | Should -Be 0
    }
    It 'ADD: the checked bundle written by ARM PUT and read back by metadata; every app and job on its route, read back; no plain secret lost; NEVER a Key Vault data-plane call' {
        $w = New-CtWorld
        $w.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-01T10:00:00Z'
        $r = Invoke-Setup
        $r.ExitCode | Should -Be 0 -Because ($script:Said -join "`n")
        @($w.Calls | Where-Object { $_.Uri -match '\.vault\.azure\.net' }).Count | Should -Be 0 -Because 'the Support app has no data-plane right'
        $put = @($w.Calls | Where-Object { $_.Method -eq 'PUT' -and $_.Uri -match '/secrets/customer-trust-ca\?' })
        $put.Count | Should -Be 1
        $put[0].Body.properties.value | Should -BeExactly $script:Normal -Because 'only the normalised bundle is written'
        $w.Secret.enabled | Should -BeTrue
        $w.Vault.tags.Contains('si-customer-trust-removed') | Should -BeFalse -Because 'a new setup clears the removal marker'
        $w.Vault.tags['owner'] | Should -Be 'it' -Because 'every other tag of the vault is kept'
        foreach ($n in $script:EnvJobs) {
            $s = Get-CtLayerSecret $n
            $s.keyVaultUrl | Should -BeExactly "https://$($w.VaultName).vault.azure.net/secrets/customer-trust-ca"
            $s.identity | Should -Be $w.Engine
            Test-CustomerTrustMounted -Properties (Get-CtProps $n) -Route Env | Should -BeTrue -Because $n
            [string]$w.Res[$n].tags['si-customer-trust-applied'] | Should -Not -BeNullOrEmpty
        }
        foreach ($n in $script:ValueOnes) {
            (Get-CtLayerSecret $n).Contains('keyVaultUrl') | Should -BeFalse -Because "$n takes the value route (no Key Vault read on its identity)"
            Test-CustomerTrustMounted -Properties (Get-CtProps $n) -Route Value -Pem $script:Normal | Should -BeTrue -Because $n
        }
        foreach ($n in @($w.Res.Keys)) {
            $plain = if ($n -like 'ca-*') { 'web-key' } else { 'si-spn-secret' }
            $w.Values[$n][$plain] | Should -Not -BeNullOrEmpty -Because "$n keeps its own secret's value through the write"
            $env = @($w.Res[$n].properties.template.containers[0].env)
            @($env | Where-Object { $_.name -eq 'SSL_CERT_DIR' })[0].value | Should -BeExactly '/etc/ssl/certs:/mnt/customer-trust' -Because 'the public CAs stay trusted'
            $w.Res[$n].properties.template.Contains('revisionSuffix') | Should -BeFalse
        }
        $script:Said | Should -Contain 'RESULT: done -- the customer CA certificate is on 8 app(s) and job(s). Each step was read back.'
        $script:Said | Should -Contain 'SecurityInsight shows the certificate and its expiry under Settings > Licence & updates, and warns 30, 14 and 7 days before it expires.'
    }
    It 'CTL-1 point 8: after set-up the cmdlet prints the CT-NET-INTRO words and the no-decrypt list (never on a preview or a refusal)' {
        $intro = 'Your company''s CA certificate is set up in SecurityInsight, so your firewall may inspect SecurityInsight''s own traffic. These hosts must still be allowed outbound and must NOT be decrypted (inspected): Azure platform traffic (image pulls and builds) and Microsoft sign-in.'
        Get-SICustomerTrustText -Id 'CT-NET-INTRO' | Should -BeExactly $intro -Because 'the framework''s text set, word for word ({product} = SecurityInsight)'
        $null = New-CtWorld
        $r = Invoke-Setup
        $r.ExitCode | Should -Be 0 -Because ($script:Said -join "`n")
        $said = @($script:Said)
        $i = [array]::IndexOf($said, $intro)
        $i | Should -BeGreaterThan ([array]::IndexOf($said, 'RESULT: done -- the customer CA certificate is on 8 app(s) and job(s). Each step was read back.')) -Because 'said after the result'
        $list = @($said[($i + 1)..($said.Count - 1)] | Where-Object { $_ -like '  - *' })
        ($list -join "`n") | Should -Match 'mcr\.microsoft\.com \(image pulls\)'
        ($list -join "`n") | Should -Match '\*\.data\.mcr\.microsoft\.com'
        ($list -join "`n") | Should -Match '<registry>\.azurecr\.io and <registry>\.<region>\.data\.azurecr\.io' -Because 'the fixture''s registry name is not a valid registry name: named generically'
        ($list -join "`n") | Should -Match 'api\.nuget\.org'
        ($list -join "`n") | Should -Match 'AzureKeyVault, Storage, EventHub, AzureActiveDirectory and AzureMonitor, TCP 443 and 12000'
        ($list -join "`n") | Should -Match 'login\.microsoftonline\.com and login\.\*'
        # the install's own registry is named when its images name one
        @(Get-SICustomerTrustNoDecryptList -Registry 'acrsiprod01.azurecr.io')[2] | Should -Be 'acrsiprod01.azurecr.io and acrsiprod01.<region>.data.azurecr.io (the install''s own registry and its data endpoint)'
        # review L-f: a PARTIAL set-up (one app refused the write: exit 1) never says the certificate "is set up"
        $wp = New-CtWorld; $wp.PatchStatus['caj-si-flow'] = 400
        $rp = Invoke-Setup
        $rp.ExitCode | Should -Be 1 -Because ($script:Said -join "`n")
        $script:Said | Should -Contain 'RESULT: done -- the customer CA certificate is on 7 app(s) and job(s). Each step was read back.'
        $script:Said | Should -Not -Contain $intro
        @($script:Said | Where-Object { $_ -like '  - *' }).Count | Should -Be 0
        # a preview or a refusal never prints it
        $null = New-CtWorld
        $null = Invoke-Setup -WhatIf
        $script:Said | Should -Not -Contain $intro
        $null = New-CtWorld
        $null = Invoke-Setup -Pem 'not a certificate'
        $script:Said | Should -Not -Contain $intro
    }
    It 'ADD on a soft-deleted secret: NOT DONE in the shared words (CT-SCRIPT-RECOVER) -- nothing written, no app or job touched' {
        $w = New-CtWorld; $w.PutConflict = $true
        $r = Invoke-Setup
        $r.ExitCode | Should -Be 1
        $script:Said | Should -Contain ('NOT DONE: the secret customer-trust-ca was deleted earlier and is still in the vault''s deleted secrets, which this script cannot recover. Ask an admin of your Azure subscription to recover it (Key Vault {0} > Secrets > Manage deleted secrets > customer-trust-ca > Recover), then run this command again. Nothing was written.' -f $w.VaultName)
        @($w.Calls | Where-Object { $_.Method -eq 'PATCH' -and $_.Uri -match 'Microsoft\.App' }).Count | Should -Be 0
    }
    It 'REMOVE: the layer off every app and job, read back; then the secret DISABLED by ARM (never deleted, never purged) and the marker on the vault; no data-plane call' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.Calls.Clear()
        $r = Invoke-Setup -Remove
        $r.ExitCode | Should -Be 0 -Because ($script:Said -join "`n")
        foreach ($n in @($w.Res.Keys)) {
            Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because $n
            @($w.Res[$n].properties.template.volumes | Where-Object { $_ -and $_.name -eq 'customer-trust' }).Count | Should -Be 0
            $w.Res[$n].tags.Contains('si-customer-trust-applied') | Should -BeFalse
        }
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -BeTrue
        $w.Vault.tags['owner'] | Should -Be 'it'
        $w.Secret.enabled | Should -BeFalse
        $w.Secret.value | Should -Not -BeNullOrEmpty -Because 'disabled, never deleted or purged'
        @($w.Calls | Where-Object { $_.Uri -match '\.vault\.azure\.net' -or $_.Method -eq 'DELETE' }).Count | Should -Be 0
        $script:Said[0] | Should -Be 'SECURITYINSIGHT -- CUSTOMER CA CERTIFICATE -- REMOVE'
        $script:Said | Should -Contain 'RESULT: done -- the customer CA certificate is off every app and job, the one-secret read rights are off, and the vault secret is disabled. Each step was read back.'
    }
    It 'REMOVE with an app that still carries the layer: NOT DONE -- no marker, the secret kept enabled' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.PatchStatus['ca-si-mcp'] = 403
        $r = Invoke-Setup -Remove
        $r.ExitCode | Should -Be 1
        $script:Said | Should -Contain 'NOT DONE: the secret customer-trust-ca is kept, because an app or job still carries the layer (disabling it would stop that app''s next start). Run -Remove again.'
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -BeFalse -Because 'nothing else is changed while an app still carries it: no disable, no marker'
        $w.Secret.enabled | Should -BeTrue
        $script:Said | Should -Contain 'Not confirmed off: ca-si-mcp.'
        $now = @($script:Said | Where-Object { $_ -like 'Now without your company''s CA certificate: *' })
        $now.Count | Should -Be 1
        foreach ($n in @($w.Res.Keys | Where-Object { $_ -ne 'ca-si-mcp' })) { $now[0] | Should -Match ([regex]::Escape($n)) -Because 'it was taken off before the stop' }
        $now[0] | Should -Not -Match 'ca-si-mcp'
        Assert-CtHowToGoOn
    }
    It 'REMOVE, a half-way stop (<What>): it says what stands now, claims nothing it did not read back, and gives the exact command' -ForEach @(
        @{ What = 'the disable is refused'; Do = { $w.ArmSecretPatchStatus = 403 }; Line = 'NOT DONE: the secret customer-trust-ca could not be confirmed as disabled (*). This run wrote no removal marker.'; Enabled = $true; Marked = $false }
        @{ What = 'the disable went through, its read-back fails'; Do = { $w.OnDisable = { $script:CtW.ArmSecretStatus = 500 } }; Line = 'NOT DONE: the secret customer-trust-ca could not be confirmed as disabled (*). This run wrote no removal marker.'; Enabled = $false; Marked = $false }
        @{ What = 'the marker went through, its read-back fails'; Do = { $w.OnMark = { $script:CtW.VaultStatus = 500 } }; Line = 'WARNING: the removal marker on the Key Vault kv-si-abc123 could not be confirmed (*); it may be set or not. The secret customer-trust-ca is disabled, so SecurityInsight does not put the certificate back.'; Enabled = $false; Marked = $true }
        @{ What = 'the second listing fails'; Do = { $w.OnDisable = { $script:CtW.ListStatus = 500 } }; Line = 'NOT DONE: the secret is disabled, but the install''s apps and jobs could not be listed again (*), so it is not known whether one got the certificate back meanwhile.'; Enabled = $false; Marked = $true }
        @{ What = 'the second take-off fails'; Do = { $w.OnDisable = {
                $j = $script:CtW.Res['caj-si-flow']; $script:CtW.PatchStatus['caj-si-flow'] = 403
                $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) + @(@{ name = 'customer-trust-ca'; keyVaultUrl = ('https://{0}.vault.azure.net/secrets/customer-trust-ca' -f $script:CtW.VaultName); identity = $script:CtW.Engine })) } }
            Line = 'NOT DONE: not confirmed off after the secret was disabled: caj-si-flow. Such an app or job can fail at its next start.'; Enabled = $false; Marked = $true; Left = 'caj-si-flow' }
    ) {
        $w = New-CtWorld
        $null = Invoke-Setup
        . $Do
        $r = Invoke-Setup -Remove
        $r.ExitCode | Should -Be 1
        $w.Secret.enabled | Should -Be $Enabled
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -Be $Marked
        @($script:Said | Where-Object { $_ -like $Line }).Count | Should -Be 1 -Because ($script:Said -join "`n")
        @($script:Said | Where-Object { $_ -match '(?i)nothing else was changed|marker was not set|was not disabled' }).Count | Should -Be 0
        $now = @($script:Said | Where-Object { $_ -like 'Now without your company''s CA certificate: *' })
        $now.Count | Should -Be 1
        foreach ($n in @($w.Res.Keys)) { if ($n -eq $Left) { $now[0] | Should -Not -Match $n } else { $now[0] | Should -Match $n } }
        Assert-CtHowToGoOn
        # the named command finishes it
        $w.ArmSecretPatchStatus = 0; $w.ArmSecretStatus = 0; $w.VaultStatus = 0; $w.ListStatus = 0; $w.OnDisable = $null; $w.OnMark = $null; $w.PatchStatus.Clear()
        (Invoke-Setup -Remove).ExitCode | Should -Be 0 -Because ($script:Said -join "`n")
        foreach ($n in @($w.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because $n }
        $w.Secret.enabled | Should -BeFalse
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -BeTrue
    }
    It 'REMOVE that cannot read the install gives the command too; a preview gives the preview''s' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.ListStatus = 500
        (Invoke-Setup -Remove).ExitCode | Should -Be 1
        $script:Said | Should -Contain ('To finish the removal, run this command again: .\Set-SICustomerTrustCa.ps1 -Remove -ResourceGroupName ''{0}'' -SubscriptionId ''{1}''' -f $w.Rg, $w.Sub)
        (Invoke-Setup -Remove -WhatIf).ExitCode | Should -Be 1
        $script:Said | Should -Contain ('Then run this command again: .\Set-SICustomerTrustCa.ps1 -Remove -ResourceGroupName ''{0}'' -SubscriptionId ''{1}'' -WhatIf' -f $w.Rg, $w.Sub)
    }
    It 'one app''s write that Azure answers with an error of its own is "could not be confirmed", never "not changed"' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.PatchStatus['ca-si-mcp'] = 503
        (Invoke-Setup -Remove).ExitCode | Should -Be 1
        @($script:Said | Where-Object { $_ -like 'app ca-si-mcp: the change was sent but could not be confirmed -- *' }).Count | Should -Be 1
        $w.PatchStatus['ca-si-mcp'] = 403
        (Invoke-Setup -Remove).ExitCode | Should -Be 1
        @($script:Said | Where-Object { $_ -like 'app ca-si-mcp: not changed -- *' }).Count | Should -Be 1
    }
    It 'CUSTOMER-TRUST-LAYER-1 point 16: an updater run that read the secret before -Remove disabled it puts nothing on after that' {
        $w = New-CtWorld
        $null = Invoke-Setup
        # the layer is missing on two jobs, so the updater run writes both; -Remove's disable lands during the first write
        foreach ($n in 'caj-si-dbinit', 'caj-si-flow') {
            $x = Set-SICustomerTrustOnResource -Rest $script:CtRest -Target ([pscustomobject]@{ Name = $n; Kind = 'job'; Id = $w.Res[$n].id; Resource = $w.Res[$n] }) -Action Remove -Sleep $script:Sleep
            $x.Ok | Should -BeTrue
        }
        $script:Wrote = [System.Collections.Generic.List[string]]::new()
        $w.OnPatch['caj-si-dbinit'] = { $script:Wrote.Add('caj-si-dbinit'); $script:CtW.Secret.enabled = $false }
        $w.OnPatch['caj-si-flow'] = { $script:Wrote.Add('caj-si-flow'); $script:CtW.Secret.enabled = $false }
        $u = Invoke-Converge
        $script:Wrote.Count | Should -Be 1 -Because 'the second job must not get a reference to a disabled secret: it could not start'
        $u.Record | Should -BeNullOrEmpty -Because 'the previous record stays; the next run decides'
        @($u.Failures).Count | Should -Be 0
        @($u.Lines | Where-Object { $_ -like '*was switched off while this run went on -- nothing more is put on*' }).Count | Should -Be 1
    }
    It '3.1.121: the secret cannot be read again before a write: nothing more is put on, and it is reported as not readable (<Status>)' -ForEach @(@{ Status = 500 }, @{ Status = 403 }, @{ Status = 429 }) {
        $w = New-CtWorld
        $null = Invoke-Setup
        foreach ($n in 'caj-si-dbinit', 'caj-si-flow') {
            (Set-SICustomerTrustOnResource -Rest $script:CtRest -Target ([pscustomobject]@{ Name = $n; Kind = 'job'; Id = $w.Res[$n].id; Resource = $w.Res[$n] }) -Action Remove -Sleep $script:Sleep).Ok | Should -BeTrue
        }
        $script:Wrote = [System.Collections.Generic.List[string]]::new(); $script:CtStatus = $Status
        foreach ($n in 'caj-si-dbinit', 'caj-si-flow') { $w.OnPatch[$n] = { $script:Wrote.Add('x'); $script:CtW.ArmSecretStatus = $script:CtStatus } }
        $u = Invoke-Converge
        $script:Wrote.Count | Should -Be 1
        $u.Changed | Should -BeTrue
        $u.Record.decision | Should -Be 'keep'
        $u.Block.state | Should -Be 'unreadable'; $u.Block.enabled | Should -BeTrue
        @($u.Failures | Where-Object { $_ -like '*could not be read again -- nothing more is put on*' }).Count | Should -Be 1
        # read again by the next run: the rest is put on and the record is whole
        $w.ArmSecretStatus = 0; $w.OnPatch.Clear()
        (Invoke-Converge -Previous ($u.Record | ConvertTo-Json -Depth 12 | ConvertFrom-Json)).Record.decision | Should -Be 'carry'
        foreach ($n in 'caj-si-dbinit', 'caj-si-flow') { Get-CtLayerSecret $n | Should -Not -BeNullOrEmpty }
    }
    It 'CUSTOMER-TRUST-LAYER-1 REMOVE order: disable, read back, THEN the marker, read back; a layer written again while -Remove runs is listed again and taken off' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.Calls.Clear()
        $script:Marks = [System.Collections.Generic.List[string]]::new()
        $w.OnDisable = {
            # a writer races -Remove: the layer back on one job right when the secret is disabled
            $script:Marks.Add([string]$script:CtW.Vault.tags['si-customer-trust-removed'])
            $script:CtW.Vault.tags['set-meanwhile'] = 'yes'
            $j = $script:CtW.Res['caj-si-flow']
            $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) + @(@{ name = 'customer-trust-ca'; keyVaultUrl = ('https://{0}.vault.azure.net/secrets/customer-trust-ca' -f $script:CtW.VaultName); identity = $script:CtW.Engine }))
        }
        $r = Invoke-Setup -Remove
        $r.ExitCode | Should -Be 0 -Because ($script:Said -join "`n")
        $script:Marks[0] | Should -BeNullOrEmpty -Because 'the marker is written only after the secret is disabled'
        Get-CtLayerSecret 'caj-si-flow' | Should -BeNullOrEmpty -Because 'the second pass took it off'
        $w.Vault.tags['set-meanwhile'] | Should -Be 'yes' -Because 'a tag another writer set while -Remove ran is kept'
        $seq = @($w.Calls | ForEach-Object {
            $k = if ($_.Uri -match '/vaults/[^/?]+/secrets/customer-trust-ca') { 'secret' } elseif ($_.Uri -match '/vaults/[^/?]+\?') { 'vault' } elseif ($_.Uri -match 'Microsoft\.App/(jobs|containerApps)/') { 'app' } else { '' }
            if ($k) { '{0} {1}' -f $_.Method, $k } })
        $disable = [array]::IndexOf($seq, 'PATCH secret')
        $marker = [array]::IndexOf($seq, 'PATCH vault')
        $firstStrip = [array]::IndexOf($seq, 'PATCH app')
        $firstStrip | Should -BeGreaterOrEqual 0
        $firstStrip | Should -BeLessThan $disable -Because 'the layer comes off every app and job before the secret is disabled'
        $disable | Should -BeLessThan $marker -Because 'disable first, THEN the marker'
        @($seq[($disable + 1)..($marker - 1)]) | Should -Contain 'GET secret' -Because 'the disable is read back before the marker is written'
        @($seq[($marker + 1)..($seq.Count - 1)]) | Should -Contain 'GET vault' -Because 'the marker is read back'
    }
    It 'CUSTOMER-TRUST-LAYER-1: a marker that cannot be written after the disable = a WARNING, NOT DONE; the secret stays disabled and nothing is carried; -Remove again finishes it' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.VaultPatchStatus = 403
        $r = Invoke-Setup -Remove
        $r.ExitCode | Should -Be 1
        $w.Secret.enabled | Should -BeFalse -Because 'the disable came first and was read back'
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -BeFalse
        @($script:Said | Where-Object { $_ -like 'WARNING: the removal marker on the Key Vault kv-si-abc123 could not be confirmed (*); it may be set or not. The secret customer-trust-ca is disabled, so SecurityInsight does not put the certificate back.' }).Count | Should -Be 1
        Assert-CtHowToGoOn
        foreach ($n in @($w.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because $n }
        # the updater meets a disabled secret WITHOUT the marker: never carried, never a deliberate off
        $w.VaultPatchStatus = 0
        $u = Invoke-Converge
        $u.Record.decision | Should -Not -BeLike 'carry*' -Because 'a disabled secret without the marker is never carried'
        $u.Record.decision | Should -Not -Be 'strip-deliberate' -Because 'without the marker it is not a deliberate removal'
        foreach ($n in @($w.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because "$n must not get the layer back onto a disabled secret" }
        (Invoke-Setup -Remove).ExitCode | Should -Be 0 -Because ($script:Said -join "`n")
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -BeTrue
    }
    It 'CUSTOMER-TRUST-LAYER-1: a secret that cannot be disabled = NOT DONE and no marker (never a marker beside an enabled secret)' {
        $w = New-CtWorld
        $null = Invoke-Setup
        $w.ArmSecretStatus = 403
        $r = Invoke-Setup -Remove
        $r.ExitCode | Should -Be 1
        $w.Secret.enabled | Should -BeTrue
        (Test-CustomerTrustRemovalTag -Tags $w.Vault.tags -Product 'si').Marked | Should -BeFalse
        @($script:Said | Where-Object { $_ -like 'NOT DONE: the secret customer-trust-ca could not be confirmed as disabled (*). This run wrote no removal marker.' }).Count | Should -Be 1
        Assert-CtHowToGoOn
    }
}

Describe 'the updater''s converge: carry, strip only on a proven removal, keep on everything else' {
    BeforeEach { $script:W = New-CtWorld; $null = Invoke-Setup; $script:W.Calls.Clear() }
    It 'CARRY: a job a setup re-run wrote without the layer gets it back, read back; the block is on, mounted everywhere, never the PEM' {
        $j = $script:W.Res['caj-si-flow']
        $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' })
        $j.properties.template = @{ containers = @(@{ name = 'caj-si-flow'; image = 'acr.azurecr.io/si-orchestrator:2'; env = @(@{ name = 'A'; value = '1' }) }) }
        $r = Invoke-Converge
        $r.Changed | Should -BeTrue
        Test-CustomerTrustMounted -Properties (Get-CtProps 'caj-si-flow') -Route Env | Should -BeTrue
        $r.Record.decision | Should -Be 'carry'
        $r.Record.bundleSha256 | Should -BeExactly (Get-CustomerTrustValueHash -Value $script:Normal) -Because 'the support query job''s compare accepts only the vault bundle (review A-B1)'
        $r.Block.enabled | Should -BeTrue
        @($r.Block.certs).Count | Should -Be 2
        @($r.Block.notMounted).Count | Should -Be 0
        (ConvertTo-Json -InputObject $r.Record -Depth 12) | Should -Not -Match 'BEGIN CERTIFICATE'
        @($script:W.Calls | Where-Object { $_.Method -eq 'PATCH' }).Count | Should -Be 1 -Because 'only the job that lacked it is written'
    }
    It 'KEEP: <Name> changes NOTHING anywhere; the block says unreadable (the layer still on)' -ForEach @(
        @{ Name = 'a 403 on the secret'; Set = { $script:W.DataStatus = 403; $script:W.DataBody = '{"error":{"code":"Forbidden"}}' } }
        @{ Name = 'throttling (429)'; Set = { $script:W.DataStatus = 429; $script:W.DataBody = '' } }
        @{ Name = 'no answer'; Set = { $script:W.DataStatus = 0; $script:W.ArmSecretStatus = 0; $script:W.DataStatus = 503 } }
        @{ Name = 'SubscriptionNotFound on the secret''s path'; Set = { $script:W.ArmSecretStatus = 404; $script:W.ArmSecretBody = '{"error":{"code":"SubscriptionNotFound","message":"The subscription was not found."}}' } }
        @{ Name = 'the vault cannot be read'; Set = { $script:W.VaultStatus = 403 } }
    ) {
        & $Set
        $r = Invoke-Converge
        @(Get-CtWrites).Count | Should -Be 0 -Because "$Name must not strip or change the layer"
        $r.Block.state | Should -Be 'unreadable'
        $r.Block.enabled | Should -BeTrue -Because 'the Key Vault reference is still on the jobs'
        $r.Record.decision | Should -Be 'keep'
    }
    It 'STRIP, deleted outside setup (SecretNotFound, no marker): the layer off what carries it; unreadable; rightsRemoved false (no right is removed)' {
        $script:W.Secret = $null
        $r = Invoke-Converge
        foreach ($n in @($script:W.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because $n }
        $r.Record.decision | Should -Be 'strip-outside'
        $r.Record.rightsRemoved | Should -BeFalse
        $r.Block.state | Should -Be 'unreadable'
        @($script:W.Calls | Where-Object { $_.Uri -match 'roleAssignments' }).Count | Should -Be 0
    }
    It 'STRIP, deliberate: the removal marker + a DISABLED secret (what -Remove leaves) = a READABLE off' {
        $script:W.Secret.enabled = $false
        $script:W.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T09:00:00Z'
        $r = Invoke-Converge
        foreach ($n in @($script:W.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because $n }
        $r.Record.decision | Should -Be 'strip-deliberate'
        $r.Block.enabled | Should -BeFalse
        $r.Block.Contains('state') | Should -BeFalse -Because 'a deliberate removal is a readable off'
    }
    It 'DISABLED without the removal marker (helper 1.0.5): stripped, unreadable, "disabled outside setup" -- no right removed' {
        $script:W.Secret.enabled = $false
        $r = Invoke-Converge
        foreach ($n in @($script:W.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because "$n would not start with a reference to a disabled secret" }
        $r.Record.decision | Should -Be 'strip-outside'
        $r.Block.state | Should -Be 'unreadable'
        $r.Block.reason | Should -Match 'disabled outside setup'
        $r.Record.rightsRemoved | Should -BeFalse
    }
    It 'DISABLED + the removal marker: stripped, a readable off -- and NEVER carried again on the next runs' {
        $script:W.Secret.enabled = $false
        $script:W.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T09:00:00Z'
        $r = Invoke-Converge
        $r.Record.decision | Should -Be 'strip-deliberate'
        $script:W.Calls.Clear()
        $r2 = Invoke-Converge -Previous ($r.Record | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        @($script:W.Calls | Where-Object { $_.Method -eq 'PATCH' }).Count | Should -Be 0 -Because 'nothing carries it, nothing is added back'
        foreach ($n in @($script:W.Res.Keys)) { Get-CtLayerSecret $n | Should -BeNullOrEmpty -Because $n }
        $r2.Block.enabled | Should -BeFalse
        $r2.Block.Contains('state') | Should -BeFalse
    }
    It 'A-S3: the metadata proves the secret is there, the data plane answers 404 -- kept (unreadable), NEVER stripped as absent' {
        $script:W.DataStatus = 404; $script:W.DataBody = '{"error":{"code":"SecretNotFound","message":"not found"}}'
        $r = Invoke-Converge
        @(Get-CtWrites).Count | Should -Be 0
        $r.Block.state | Should -Be 'unreadable'
        $r.Record.decision | Should -Be 'keep'
    }
    It 'CARRY AS-IS: an expired bundle byte-identical to the stored value never blocks the update; the expiry stays in the block' {
        $old = New-CtCert -Cn 'Old Root CA' -FromDays -400 -ToDays -2
        $pem = ConvertTo-CustomerTrustPem -Certificate @($old)
        foreach ($n in $script:ValueOnes) { $script:W.Values[$n]['customer-trust-ca'] = $pem }
        $script:W.Secret.value = $pem
        $r = Invoke-Converge
        @($r.Failures).Count | Should -Be 0 -Because (@($r.Lines) -join "`n")
        (@($r.Lines) -join "`n") | Should -Match 'expired certificate is carried as it is'
        @($script:W.Calls | Where-Object { $_.Method -eq 'PATCH' }).Count | Should -Be 0
        [datetime]::Parse(@($r.Block.certs)[0].notAfter).ToUniversalTime() | Should -BeLessThan ([datetime]::UtcNow)
    }
    It 'A NEW renewed bundle reaches every value-route app and job the same run' {
        $new = Get-CtPem @(New-CtCert -Cn 'Renewed Root CA' -ToDays 3000)
        $script:W.Secret.value = (Test-CustomerTrustPem -Pem $new).NormalizedPem
        $r = Invoke-Converge
        foreach ($n in $script:ValueOnes) { Test-CustomerTrustMounted -Properties (Get-CtProps $n) -Route Value -Pem $script:W.Secret.value | Should -BeTrue -Because $n }
        @($r.Block.notMounted).Count | Should -Be 0
    }
    It 'FALLBACK: a Key Vault reference whose job FAILED at its start is moved to the value route, said, si-trust-1804 -- and stays there' {
        $applied = [string]$script:W.Res['caj-si-flow'].tags['si-customer-trust-applied']
        $start = ([datetime]::Parse($applied)).ToUniversalTime().AddMinutes(5)
        $script:W.Executions['caj-si-flow'] = @(@{ name = 'e1'; properties = @{ status = 'Failed'; startTime = $start.ToString('yyyy-MM-ddTHH:mm:ssZ'); endTime = $start.AddSeconds(20).ToString('yyyy-MM-ddTHH:mm:ssZ') } })
        $r = Invoke-Converge
        (Get-CtLayerSecret 'caj-si-flow').Contains('keyVaultUrl') | Should -BeFalse
        Test-CustomerTrustMounted -Properties (Get-CtProps 'caj-si-flow') -Route Value -Pem $script:W.Secret.value | Should -BeTrue
        $script:W.Res['caj-si-flow'].tags['si-customer-trust-route'] | Should -Be 'value'
        (@($r.Failures) -join "`n") | Should -Match 'si-trust-1804'
        @($r.Record.fallback).name | Should -Contain 'caj-si-flow'
        # the next run keeps it on the value route and keeps the fallback in the record (7 days)
        $r2 = Invoke-Converge -Previous ($r.Record | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        (Get-CtLayerSecret 'caj-si-flow').Contains('keyVaultUrl') | Should -BeFalse
        @($r2.Record.fallback).name | Should -Contain 'caj-si-flow'
    }
    It 'NO FALLBACK when the job RAN (a failure later in its run is not the reference); none before the reference was applied' {
        $applied = ([datetime]::Parse([string]$script:W.Res['caj-si-flow'].tags['si-customer-trust-applied'])).ToUniversalTime()
        $script:W.Executions['caj-si-flow'] = @(
            @{ name = 'old'; properties = @{ status = 'Failed'; startTime = $applied.AddHours(-2).ToString('yyyy-MM-ddTHH:mm:ssZ'); endTime = $applied.AddHours(-2).AddSeconds(5).ToString('yyyy-MM-ddTHH:mm:ssZ') } }
            @{ name = 'ran'; properties = @{ status = 'Failed'; startTime = $applied.AddMinutes(10).ToString('yyyy-MM-ddTHH:mm:ssZ'); endTime = $applied.AddMinutes(40).ToString('yyyy-MM-ddTHH:mm:ssZ') } })
        $r = Invoke-Converge
        (Get-CtLayerSecret 'caj-si-flow').keyVaultUrl | Should -Not -BeNullOrEmpty
        @($r.Record.fallback).Count | Should -Be 0
    }
    It 'the ONE switch to Value: every app and job moves to the value route on the next converge' {
        $r = Invoke-Converge -Mode 'Value'
        foreach ($n in @($script:W.Res.Keys)) { (Get-CtLayerSecret $n).Contains('keyVaultUrl') | Should -BeFalse -Because $n }
        @($r.Block.notMounted).Count | Should -Be 0
    }
    It 'a PUBLIC install is never touched: a readable off' {
        $script:W.Env.properties.vnetConfiguration.internal = $false
        $r = Invoke-Converge
        @(Get-CtWrites).Count | Should -Be 0
        $r.Block.enabled | Should -BeFalse
        $r.Record.decision | Should -Be 'public'
    }
    It 'A-S5: every write sends If-Match with the etag it read; a 412 (changed meanwhile) is read again and written once more' {
        $j = $script:W.Res['caj-si-flow']
        $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' })
        $script:W.Bump['caj-si-flow'] = 1
        $null = Invoke-Converge
        $p = @($script:W.Calls | Where-Object { $_.Method -eq 'PATCH' -and $_.Uri -match '/jobs/caj-si-flow\?' })
        $p.Count | Should -Be 2 -Because 'the first PATCH met a change (412), the second one landed'
        foreach ($x in $p) { [string]$x.Headers['If-Match'] | Should -Not -BeNullOrEmpty }
        Test-CustomerTrustMounted -Properties (Get-CtProps 'caj-si-flow') -Route Env | Should -BeTrue
    }
    It 'NEVER throws: a seam that throws = nothing written, the previous record kept (Record $null)' {
        $r = Invoke-SICustomerTrustConverge -Rest { throw 'boom' } -SubscriptionId 's' -ResourceGroup 'rg' -VaultName 'kv-x'
        $r | Should -Not -BeNullOrEmpty
        $r.Record | Should -BeNullOrEmpty
        @(Get-CtWrites).Count | Should -Be 0
    }
    It 'A-S8: an exception mid-way -- the run''s log names it (never its text: Invardia 2026-12-11); the heartbeat says short fixed words' {
        $r = Invoke-Converge -Mode 'Both'
        $r.Block.state | Should -Be 'unreadable'
        $r.Block.reason | Should -BeExactly 'the check could not run - the layer is kept unchanged'
        (@($r.Lines) -join "`n") | Should -Match 'the check could not run \(an unexpected error \(RuntimeException\)\)'
    }
    It 'A-S4: while the vault carries the removal marker nothing is carried (a -Remove in progress) -- decision carry-held' {
        $j = $script:W.Res['caj-si-flow']
        $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' })
        $script:W.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T09:00:00Z'
        $r = Invoke-Converge
        @($script:W.Calls | Where-Object { $_.Method -eq 'PATCH' }).Count | Should -Be 0
        $r.Record.decision | Should -Be 'carry-held'
        @($r.Block.notMounted) | Should -Contain 'caj-si-flow'
    }
    It 'A-S7: a PUBLIC install -- a layer found is reported; one pointing at ANOTHER vault is taken off, its own / a value is not changed' {
        $script:W.Env.properties.vnetConfiguration.internal = $false
        $s = Get-CtLayerSecret 'caj-si-identity-producer'; $s['keyVaultUrl'] = 'https://kv-other.vault.azure.net/secrets/customer-trust-ca'
        $r = Invoke-Converge
        Get-CtLayerSecret 'caj-si-identity-producer' | Should -BeNullOrEmpty -Because 'it pointed at another vault'
        Get-CtLayerSecret 'caj-si-flow' | Should -Not -BeNullOrEmpty -Because 'the install''s own vault: reported, not changed'
        Get-CtLayerSecret 'ca-si-management' | Should -Not -BeNullOrEmpty -Because 'a value: reported, not changed'
        (@($r.Failures) -join "`n") | Should -Match 'PUBLIC install'
        @($r.Record.publicLayer) | Should -Contain 'caj-si-flow'
        $r.Record.decision | Should -Be 'public'
        $r.Block.enabled | Should -BeFalse
    }
    It 'B-S4: each condition keeps the time it was FIRST seen; one that ended is dropped' {
        $soon = Get-CtPem @(New-CtCert -Cn 'Soon CA' -ToDays 10)
        $script:W.Secret.value = (Test-CustomerTrustPem -Pem $soon).NormalizedPem
        $t0 = [DateTimeOffset]::UtcNow
        $r1 = Invoke-SICustomerTrustConverge -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -VaultName $script:CtW.VaultName -Sleep $script:Sleep -Now $t0
        $first = $r1.Record.seen.expiring
        $first | Should -Not -BeNullOrEmpty
        $r2 = Invoke-SICustomerTrustConverge -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -VaultName $script:CtW.VaultName -Sleep $script:Sleep -Now $t0.AddHours(5) -Previous ($r1.Record | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        $r2.Record.seen.expiring | Should -Be $first
        $script:W.Secret.value = $script:Normal
        $r3 = Invoke-SICustomerTrustConverge -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -VaultName $script:CtW.VaultName -Sleep $script:Sleep -Now $t0.AddHours(6) -Previous ($r2.Record | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        $r3.Record.seen.Contains('expiring') | Should -BeFalse
    }
}

Describe 'an install that NEVER opted in, and one whose privacy is not known (reviews A-B2 / B-B1 / B-B2)' {
    BeforeEach { $script:W = New-CtWorld }
    It 'NEVER SET (<Name>): a READABLE off, decision off -- never unreadable, nothing written' -ForEach @(
        @{ Name = 'no secret'; Set = { } }
        @{ Name = 'the vault answers 403'; Set = { $script:W.VaultStatus = 403 } }
        @{ Name = 'the secret answers 429'; Set = { $script:W.ArmSecretStatus = 429; $script:W.ArmSecretBody = '' } }
    ) {
        & $Set
        $r = Invoke-Converge
        @(Get-CtWrites).Count | Should -Be 0
        $r.Record.decision | Should -Be 'off'
        $r.Block.enabled | Should -BeFalse
        $r.Block.Contains('state') | Should -BeFalse
        $r.Record.everSet | Should -BeFalse
        @((Get-SICustomerTrustNotices -Record $r.Record).Notices).Count | Should -Be 0 -Because 'never set: no CT-MAIL-5'
    }
    It 'privacy NOT KNOWN (<Name>) and nothing carries the layer: Record $null -- the previous record stays' -ForEach @(
        @{ Name = 'the environment GET answers 429'; Set = { $script:W.EnvStatus = 429 } }
        @{ Name = 'the job list fails'; Set = { $script:W.ListStatus = 500 } }
    ) {
        & $Set
        $r = Invoke-Converge
        $r.Record | Should -BeNullOrEmpty
        @(Get-CtWrites).Count | Should -Be 0
    }
    It 'privacy NOT KNOWN and a job carries the layer: unreadable, nothing written' {
        $null = Invoke-Setup
        $script:W.Calls.Clear(); $script:W.EnvStatus = 503
        $r = Invoke-Converge
        @(Get-CtWrites).Count | Should -Be 0
        $r.Block.state | Should -Be 'unreadable'
        $r.Block.enabled | Should -BeTrue
    }
    It 'once SET, "unreadable" is kept even after the layer is gone from every job (the record''s evidence)' {
        $null = Invoke-Setup
        $r1 = Invoke-Converge
        $r1.Record.everSet | Should -BeTrue
        foreach ($n in @($script:W.Res.Keys)) { $x = $script:W.Res[$n]; $x.properties.configuration.secrets = @(@($x.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' }) }
        $script:W.VaultStatus = 403
        $r2 = Invoke-Converge -Previous ($r1.Record | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        $r2.Block.state | Should -Be 'unreadable'
        @((Get-SICustomerTrustNotices -Record $r2.Record).Notices | ForEach-Object Subject) | Should -Contain 'The customer CA certificate in SecurityInsight cannot be read'
    }
}

Describe 'the customer''s mails: the shared texts CT-MAIL-1..5, ONE per condition' {
    BeforeAll {
        $script:MailNow = [DateTimeOffset]::Parse('2026-12-11T12:00:00Z')
        $script:MailRec = @{ block = @{ enabled = $true; certs = @(
                    @{ subject = 'CN=Old'; thumbprint = ('a' * 64); notAfter = '2026-12-01T00:00:00Z' }
                    @{ subject = 'CN=Soon'; thumbprint = ('b' * 64); notAfter = '2026-12-15T00:00:00Z' }
                    @{ subject = 'CN=Later'; thumbprint = ('c' * 64); notAfter = '2027-12-15T00:00:00Z' })
                  notMounted = @('caj-si-flow'); invalidBlocks = 1; readUtc = '2026-12-11T11:00:00Z' } }
    }
    It '<Subject> -- word for word' -ForEach @(
        @{ Subject = 'A customer CA certificate in SecurityInsight has expired'; Lines = @("The CA certificate 'CN=Old' that SecurityInsight trusts for your firewall expired on 2026-12-01. Connections through the firewall can fail.", 'Get the renewed CA certificate from your firewall team and ask Invardia support to update it in SecurityInsight.') }
        @{ Subject = 'A customer CA certificate in SecurityInsight expires in 7 days or less'; Lines = @("The CA certificate 'CN=Soon' that SecurityInsight trusts for your firewall expires on 2026-12-15.", 'Get the renewed CA certificate from your firewall team and ask Invardia support to update it in SecurityInsight.') }
        @{ Subject = 'The customer CA certificate is not on every part of SecurityInsight'; Lines = @('Your company''s CA certificate for the firewall is set up in SecurityInsight, but not on: caj-si-flow. Their connections through the firewall can fail.', 'Ask Invardia support to check the certificate setup for these parts of SecurityInsight.') }
        @{ Subject = 'Part of the customer CA certificate in SecurityInsight cannot be used'; Lines = @('1 part(s) of the CA certificate file stored for your firewall cannot be used by SecurityInsight.', 'Ask Invardia support to set up the certificate file again.') }
    ) {
        $d = Get-SICustomerTrustNotices -Record $script:MailRec -Now $script:MailNow
        @($d.Notices).Count | Should -Be 4 -Because 'the certificate far from its expiry mails nothing'
        $n = @($d.Notices | Where-Object Subject -ceq $Subject)
        $n.Count | Should -Be 1
        $n[0].Lines | Should -Be $Lines
    }
    It 'a mailed condition is not mailed again' {
        $d = Get-SICustomerTrustNotices -Record $script:MailRec -Now $script:MailNow
        $sent = @{}; foreach ($n in $d.Notices) { $sent[$n.Key] = '2026-12-11T12:00:00Z' }
        $again = Get-SICustomerTrustNotices -Record $script:MailRec -Sent $sent -Now $script:MailNow
        @($again.Notices).Count | Should -Be 0
        $again.Keep.Count | Should -Be 4
    }
    It 'CT-MAIL-5 (cannot be read) once the layer was set; the cleared conditions are dropped (they mail again if they come back)' {
        $sent = @{ 'expired:x' = '2026-12-11T12:00:00Z' }
        $u = Get-SICustomerTrustNotices -Record @{ everSet = $true; block = @{ enabled = $true; certs = @(); notMounted = @(); invalidBlocks = 0; state = 'unreadable'; readUtc = '2026-12-11T11:00:00Z' } } -Sent $sent -Now $script:MailNow
        @($u.Notices).Subject | Should -Be @('The customer CA certificate in SecurityInsight cannot be read')
        @($u.Notices)[0].Lines | Should -Be @('SecurityInsight could not read your company''s CA certificate on its last check, so it kept the current setup unchanged. Ask Invardia support to check it.')
        $u.Keep.Count | Should -Be 0
    }
    It 'review B-B2: no CT-MAIL-5 without evidence that the layer was ever set' {
        @((Get-SICustomerTrustNotices -Record @{ block = @{ enabled = $false; certs = @(); notMounted = @(); invalidBlocks = 0; state = 'unreadable'; readUtc = '2026-12-11T11:00:00Z' } } -Now $script:MailNow).Notices).Count | Should -Be 0
    }
}

Describe 'the support query job''s accept state: from Azure, never from cfg.InstallState (review A-B1)' {
    It 'a private install with the layer set: carry and the vault bundle''s SHA-256 (never the PEM)' {
        $w = New-CtWorld; $null = Invoke-Setup
        $s = Get-SICustomerTrustSupportQueryState -Rest $script:CtRest -SubscriptionId $w.Sub -ResourceGroup $w.Rg -VaultName $w.VaultName
        $s.private | Should -BeTrue; $s.decision | Should -Be 'carry'
        $s.bundleSha256 | Should -Be (Get-CustomerTrustValueHash -Value $script:Pem)
        ($s | ConvertTo-Json -Compress) | Should -Not -Match 'BEGIN CERTIFICATE'
    }
    It 'the removal marker set: nothing accepted' {
        $w = New-CtWorld; $null = Invoke-Setup
        $w.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T00:00:00Z'
        (Get-SICustomerTrustSupportQueryState -Rest $script:CtRest -SubscriptionId $w.Sub -ResourceGroup $w.Rg -VaultName $w.VaultName).bundleSha256 | Should -BeNullOrEmpty
    }
    It 'a public install: nothing accepted' {
        $w = New-CtWorld; $null = Invoke-Setup
        $w.Env.properties.vnetConfiguration.internal = $false
        (Get-SICustomerTrustSupportQueryState -Rest $script:CtRest -SubscriptionId $w.Sub -ResourceGroup $w.Rg -VaultName $w.VaultName).private | Should -BeFalse
    }
}
Describe 're-check (#1639 PASS round): S1 the support query state, S2, S4, S5' {
    BeforeEach { $script:W = New-CtWorld; $null = Invoke-Setup; $script:W.Calls.Clear() }
    It 'S1: <Name> -- the state is not known, so the layer on the support query job is KEPT (no si-upd-0808)' -ForEach @(
        @{ Name = 'a 429 on the vault'; Arrange = { $script:W.VaultStatus = 429 }; Decision = 'keep' }
        @{ Name = '-Remove in progress (the marker set, the secret still enabled)'; Arrange = { $script:W.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T00:00:00Z' }; Decision = 'carry-held' }
        @{ Name = 'the environment answers 429 (privacy not known)'; Arrange = { $script:W.EnvStatus = 429 }; Decision = 'unknown' }
    ) {
        & $Arrange
        $s = Get-SICustomerTrustSupportQueryState -Rest $script:CtRest -SubscriptionId $script:W.Sub -ResourceGroup $script:W.Rg -VaultName $script:W.VaultName
        $s.decision | Should -Be $Decision
        $tl = Get-SISupportQueryTrustLayerState -Record $s
        $tl.Unknown | Should -BeTrue
        $tl.Accept | Should -BeFalse
    }
    It 'S1: a RENEWED bundle -- the converge (which now runs before the support query step) puts it on the job, and the state accepts exactly that value' {
        $new = Get-CtPem @(New-CtCert -Cn 'Renewed Root CA' -ToDays 3000)
        $script:W.Secret.value = (Test-CustomerTrustPem -Pem $new).NormalizedPem
        $null = Invoke-Converge
        $s = Get-SICustomerTrustSupportQueryState -Rest $script:CtRest -SubscriptionId $script:W.Sub -ResourceGroup $script:W.Rg -VaultName $script:W.VaultName
        $tl = Get-SISupportQueryTrustLayerState -Record $s
        $tl.Accept | Should -BeTrue
        $tl.Sha256 | Should -Be (Get-SICustomerTrustValueSha256 -Value $script:W.Values['caj-si-support-query']['customer-trust-ca']) -Because 'the job holds the renewed bundle before it is compared'
    }
    It 'S2: the metadata says ENABLED, the data plane says DISABLED, no marker -- unreadable, kept, NEVER stripped' {
        $script:W.DataStatus = 403; $script:W.DataBody = '{"error":{"code":"Forbidden","message":"x","innererror":{"code":"SecretDisabled"}}}'
        $r = Invoke-Converge
        @(Get-CtWrites).Count | Should -Be 0
        foreach ($n in @($script:W.Res.Keys)) { Get-CtLayerSecret $n | Should -Not -BeNullOrEmpty -Because $n }
        $r.Record.decision | Should -Be 'keep'
        $r.Block.state | Should -Be 'unreadable'
    }
    It 'S2: the same with the removal marker -- -Remove''s own disable: a deliberate off' {
        $script:W.DataStatus = 403; $script:W.DataBody = '{"error":{"code":"Forbidden","message":"x","innererror":{"code":"SecretDisabled"}}}'
        $script:W.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T00:00:00Z'
        (Invoke-Converge).Record.decision | Should -Be 'strip-deliberate'
    }
    It 'S4: everSet is false on <Name> (it was true before)' -ForEach @(
        @{ Name = 'a deliberate strip'; Arrange = { $script:W.Secret.enabled = $false; $script:W.Vault.tags['si-customer-trust-removed'] = 'removed-2026-12-11T00:00:00Z' }; Decision = 'strip-deliberate' }
        @{ Name = 'the public off'; Arrange = { $script:W.Env.properties.vnetConfiguration.internal = $false }; Decision = 'public' }
    ) {
        $prev = (Invoke-Converge).Record
        $prev.everSet | Should -BeTrue
        & $Arrange
        $r = Invoke-Converge -Previous ($prev | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
        $r.Record.decision | Should -Be $Decision
        $r.Record.everSet | Should -BeFalse
    }
    It 'S5: a read without an etag -- the write goes unguarded and the run says so in ONE line' {
        foreach ($n in 'caj-si-flow', 'caj-si-dbinit') {
            $j = $script:W.Res[$n]; $j.Remove('etag')
            $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' })
        }
        $r = Invoke-Converge
        $u = @($r.Lines | Where-Object { $_ -match 'unguarded' })
        $u.Count | Should -Be 1
        $u[0] | Should -Match 'caj-si-flow' ; $u[0] | Should -Match 'caj-si-dbinit'
        Test-CustomerTrustMounted -Properties (Get-CtProps 'caj-si-flow') -Route Env | Should -BeTrue
    }
    It 'S5: every read with an etag -- no such line' {
        $j = $script:W.Res['caj-si-flow']; $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' })
        @((Invoke-Converge).Lines | Where-Object { $_ -match 'unguarded' }).Count | Should -Be 0
    }
}
Describe 'the fallback reads Azure''s own failure words when it gives them (review nit)' {
    BeforeAll { $script:FbRes = @{ properties = @{ provisioningState = 'Succeeded' }; tags = @{ 'si-customer-trust-applied' = '2026-12-11T10:00:00Z' } } }
    It '<Name>' -ForEach @(
        @{ Name = 'a failure naming the secret, even after a long run = the reference'; Exec = @{ status = 'Failed'; startTime = '2026-12-11T10:05:00Z'; endTime = '2026-12-11T10:35:00Z'; detailedStatus = 'unable to fetch secret customer-trust-ca from Key Vault' }; Failed = $true }
        @{ Name = 'a quick failure with other words = not the reference'; Exec = @{ status = 'Failed'; startTime = '2026-12-11T10:05:00Z'; endTime = '2026-12-11T10:05:10Z'; detailedStatus = 'the engine exited with code 1' }; Failed = $false }
        @{ Name = 'a quick failure without words = the reference (the start failed)'; Exec = @{ status = 'Failed'; startTime = '2026-12-11T10:05:00Z'; endTime = '2026-12-11T10:05:10Z' }; Failed = $true }
        @{ Name = 'a long failure without words = it started'; Exec = @{ status = 'Failed'; startTime = '2026-12-11T10:05:00Z'; endTime = '2026-12-11T10:45:00Z' }; Failed = $false }
    ) {
        (Test-SICustomerTrustRefFailed -Resource $script:FbRes -Kind job -Executions @(@{ name = 'e'; properties = $Exec })).Failed | Should -Be $Failed
    }
}

Describe 'never weaker TLS, no module, no az, no secret value in logs' {
    It '<_>: never switches a TLS check off, loads a module or calls az' -ForEach @('setup/_shared/SI-CustomerTrust.ps1', 'setup/_shared/SI-CustomerTrustCarry.ps1', 'setup/Set-SICustomerTrustCa.ps1', 'container/updater/_shared/SI-UpdaterCustomerTrust.ps1') {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot $_))
        $t | Should -Not -Match '(?i)SkipCertificateCheck|ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback|NODE_TLS_REJECT_UNAUTHORIZED|CheckCertificateRevocationList\s*=\s*\$false|TrustAllCerts|SSL_CERT_FILE|\bcurl\s+(-[A-Za-z]*k\b|--insecure)|--insecure|-SslProtocol\s+None'
        $t | Should -Not -Match '(?im)^\s*(Import-Module|#Requires\s+-Modules)|\baz\s+(login|account|rest|keyvault|containerapp)\b|Connect-(Az|MgGraph)\b'
    }
}

Describe 'the notice mails read their secret: the ReadSecret block finds the reader after the closure is made' {
    # A .GetNewClosure() block cannot see a dot-sourced function by its name (SIv3-RaSnapshotReaderScope): the old block
    # { Get-SIKeyVaultSecretValue ... }.GetNewClosure() could never read the mail secret. The file is loaded the way the
    # updater loads it -- dot-sourced into a SCRIPT scope (a harness run with &), the reader stubbed in that same scope.
    BeforeAll {
        $script:SavedGlobalKv = $null
        if (Test-Path -LiteralPath 'function:global:Get-SIKeyVaultSecretValue') {
            $script:SavedGlobalKv = (Get-Item -LiteralPath 'function:global:Get-SIKeyVaultSecretValue').ScriptBlock
            Remove-Item -LiteralPath 'function:global:Get-SIKeyVaultSecretValue'
        }
        $script:KvHarness = Join-Path $TestDrive 'CtSecretHarness.ps1'
        $h = @'
param([string]$SIRoot, [string]$Vault)
. (Join-Path $SIRoot 'container/updater/_shared/SI-UpdaterCustomerTrust.ps1')
function Get-SIKeyVaultSecretValue { param([string]$VaultName, [string]$Name) "value-of-$Name-in-$VaultName" }
$rs = New-SIUpdaterTrustSecretReader -VaultName $Vault
[pscustomobject]@{ Reader = $rs; Value = $(if ($rs) { & $rs 'smtp-password' } else { $null }) }
'@
        [IO.File]::WriteAllText($script:KvHarness, $h)
    }
    AfterAll {
        if ($script:SavedGlobalKv) { Set-Item -LiteralPath 'function:global:Get-SIKeyVaultSecretValue' -Value $script:SavedGlobalKv }
    }
    It 'the block made in a script scope returns the secret''s value when it is called later' {
        $r = & $script:KvHarness -SIRoot $script:SIRoot -Vault 'kv-si-test'
        $r.Reader | Should -BeOfType [scriptblock]
        $r.Value | Should -Be 'value-of-smtp-password-in-kv-si-test'
    }
    It 'no vault named = no reader (the mail says it cannot read the secret)' {
        (& $script:KvHarness -SIRoot $script:SIRoot -Vault '').Reader | Should -BeNullOrEmpty
    }
}