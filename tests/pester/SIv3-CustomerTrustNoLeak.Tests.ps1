#Requires -Version 7.2
<#
    #1639 NO SECRET VALUE LEAVES THE CUSTOMER CA LAYER'S CODE (Invardia 2026-12-11: its Support wrapper keeps no bodies -- the
    remaining exposure is SecurityInsight's own output). Set-SICustomerTrustCa.ps1, the updater's step and the carry in
    Set-SIContainerAppJob (and SI's existing Set-SIContainerAppJob itself, which reads listSecrets too) never print, return,
    write or put into an error the listSecrets answer or a PATCH / PUT body: every app / job here holds a plain secret whose
    value is a MARKER, and the marker is looked for in EVERY stream (output, error, warning, verbose, debug, information) and
    in the return value -- in a normal run, with -Verbose, and when Azure refuses the write (a 500 whose body even repeats the
    marker). OFFLINE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Marker = 'LEAK-MARKER-7F3A-91C2'
    $env:SI_SCRIPT_RUN_QUIET = '1'
    . (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrust.ps1')
    . (Join-Path $script:SIRoot 'tests/fixtures/SICustomerTrustWorld.ps1')
    $script:Pem = Get-CtPem @(New-CtCert -Cn 'Customer Root CA' -ToDays 3650)
    $script:PemFile = Join-Path ([IO.Path]::GetTempPath()) ('si-ct-' + [guid]::NewGuid().ToString('N') + '.pem')
    [IO.File]::WriteAllText($script:PemFile, $script:Pem)
    function script:New-LeakWorld {
        $w = New-CtWorld
        foreach ($n in @($w.Values.Keys)) { foreach ($k in @($w.Values[$n].Keys)) { $w.Values[$n][$k] = $script:Marker } }
        $w
    }
    function script:Set-LeakFailing {
        # every write refused with a 500 whose body repeats the marker (what SI must never print)
        foreach ($n in @($script:CtW.Res.Keys)) { $script:CtW.PatchStatus[$n] = 500 }
        $script:CtW.PatchMessage = 'the request had ' + $script:Marker
    }
    function script:Get-AllText { param($Captured) (@($Captured) | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { "$($_.Exception.Message) $($_.ScriptStackTrace)" } else { $_ | Out-String } }) -join "`n" }
}

AfterAll {
    $env:SI_SCRIPT_RUN_QUIET = $null
    Remove-Item -LiteralPath $script:PemFile -ErrorAction SilentlyContinue
}

Describe 'Set-SICustomerTrustCa.ps1: no value in any stream or in what it returns' -Tag 'none' {
    It '<Mode>' -ForEach @(
        @{ Mode = 'set up, normal'; Remove = $false; Verbose = $false; Fail = $false }
        @{ Mode = 'set up, -Verbose'; Remove = $false; Verbose = $true; Fail = $false }
        @{ Mode = 'set up, every write refused (500)'; Remove = $false; Verbose = $true; Fail = $true }
        @{ Mode = '-Remove, -Verbose'; Remove = $true; Verbose = $true; Fail = $false }
        @{ Mode = '-Remove, every write refused (500)'; Remove = $true; Verbose = $true; Fail = $true }
    ) {
        $null = New-LeakWorld
        if ($Remove) { $null = Invoke-SICustomerTrustSetup -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -Pem $script:Pem -Sleep { } -Out { } }
        if ($Fail) { Set-LeakFailing }
        $a = @{ ResourceGroupName = $script:CtW.Rg; SubscriptionId = $script:CtW.Sub; Rest = $script:CtRest; Sleep = { } }
        if ($Remove) { $a.Remove = $true } else { $a.Path = $script:PemFile }
        if ($Verbose) { $a.Verbose = $true }
        $captured = & (Join-Path $script:SIRoot 'setup/Set-SICustomerTrustCa.ps1') @a *>&1
        $text = Get-AllText $captured
        $text | Should -Not -BeNullOrEmpty
        $text | Should -Not -Match $script:Marker
    }
}

Describe 'the updater''s step: no value in any stream, the log, the run''s report, the record or what it returns' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1') -DefineOnly
        . (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrust.ps1')
        function Write-UpdLog([string]$m) { $script:Logged.Add($m) }
        function Add-SIUpdaterFailure { param([string]$Step, [string]$Text, [string]$Code, [string]$Transient) $script:Fails.Add("$Step $Text $Code") }
        $script:Rows = @{}
        $script:Store = @{ Invoke = { param([string]$Sql, $P, [string]$Mode)
            if ($Sql -match 'SELECT Value FROM cfg\.InstallState') { if ($script:Rows.ContainsKey($P['Name'])) { return @(@{ Value = $script:Rows[$P['Name']] }) }; return @() }
            if ($Sql -match 'UPDATE cfg\.InstallState') { $script:Rows[$P['Name']] = $P['Value'] }
            $null } }
    }
    It '<Mode>' -ForEach @(
        @{ Mode = 'normal (the layer carried)'; Verbose = $false; Fail = $false }
        @{ Mode = '-Verbose'; Verbose = $true; Fail = $false }
        @{ Mode = 'every write refused (500)'; Verbose = $true; Fail = $true }
    ) {
        $null = New-LeakWorld
        $null = Invoke-SICustomerTrustSetup -Rest $script:CtRest -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg -Pem $script:Pem -Sleep { } -Out { }
        # the converge has work: one job lost its layer
        $j = $script:CtW.Res['caj-si-flow']; $j.properties.configuration.secrets = @(@($j.properties.configuration.secrets) | Where-Object { $_.name -ne 'customer-trust-ca' })
        if ($Fail) { Set-LeakFailing }
        $script:Logged = [System.Collections.Generic.List[string]]::new(); $script:Fails = [System.Collections.Generic.List[string]]::new(); $script:Rows = @{}
        $old = $VerbosePreference; if ($Verbose) { $VerbosePreference = 'Continue' }
        try {
            $captured = Invoke-SIUpdaterCustomerTrustStep -Env @{ SI_UPDATER_KEY_VAULT = $script:CtW.VaultName } -Store $script:Store -SubscriptionId $script:CtW.Sub -ResourceGroup $script:CtW.Rg `
                -Rest $script:CtRest -Lib (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrust.ps1') -Mail { param($n) $script:Mailed = $n; $true } -Sleep { } *>&1
        } finally { $VerbosePreference = $old }
        $text = (Get-AllText $captured) + "`n" + ($script:Logged -join "`n") + "`n" + ($script:Fails -join "`n") + "`n" + (($script:Rows.Values) -join "`n")
        $script:Logged.Count | Should -BeGreaterThan 0
        $text | Should -Not -Match $script:Marker
    }
}

Describe 'Set-SIContainerAppJob (SI''s own, with the carry): no value in any stream or error, also when the PUT fails' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SetupAzure.ps1')
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SetupArm.ps1')
        $script:GlobalNames = 'SI_AzureAccess_Engine', 'SI_AzRestState', 'SI_SPN_AppId', 'SI_SPN_TenantId', 'SI_SPN_Secret'
        $script:keep = @{}; foreach ($n in $script:GlobalNames) { $script:keep[$n] = Get-Variable -Scope Global -Name $n -ValueOnly -ErrorAction SilentlyContinue }
        $script:JobId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-si/providers/Microsoft.App/jobs/caj-si-flow'
        function script:Resp([int]$Code, $Obj) { $c = if ($null -eq $Obj) { '' } elseif ($Obj -is [string]) { $Obj } else { $Obj | ConvertTo-Json -Depth 30 -Compress }; [pscustomobject]@{ StatusCode = $Code; Content = $c; Bytes = $null; Headers = @{}; RetryAfter = '' } }
        $script:Live = @{ id = $script:JobId; name = 'caj-si-flow'; type = 'Microsoft.App/jobs'; location = 'westeurope'
            properties = @{ provisioningState = 'Succeeded'; environmentId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-si/providers/Microsoft.App/managedEnvironments/cae-si'
                configuration = @{ triggerType = 'Manual'; replicaTimeout = 1800; secrets = @(@{ name = 'si-spn-secret' }, @{ name = 'customer-trust-ca' }) }
                template = @{ volumes = @(@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @(@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) })
                    containers = @(@{ name = 'caj-si-flow'; image = 'acr.azurecr.io/si:1'; volumeMounts = @(@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' }); env = @(@{ name = 'SI_SPN_SECRET'; secretRef = 'si-spn-secret' }) }) } } }
    }
    AfterAll { foreach ($n in $script:GlobalNames) { Set-Variable -Scope Global -Name $n -Value $script:keep[$n] } }
    BeforeEach {
        $global:SI_AzureAccess_Engine = 'Rest'; $global:SI_SPN_AppId = 'app-1'; $global:SI_SPN_TenantId = 'tid-1'; $global:SI_SPN_Secret = 's'
        (Get-SIAzRestState).SubscriptionId = '00000000-0000-0000-0000-000000000001'; (Get-SIAzRestState).TenantId = 'tid-1'
        Mock Get-SILogIngestToken { 'tok|' + $Resource }
        Mock Start-Sleep { }
    }
    It '<Mode>' -ForEach @(
        @{ Mode = 'the PUT accepted'; PutCode = 200; Verbose = $false }
        @{ Mode = 'the PUT accepted, -Verbose'; PutCode = 200; Verbose = $true }
        @{ Mode = 'the PUT refused (500)'; PutCode = 500; Verbose = $true }
    ) {
        $script:PutCode = $PutCode
        Mock Invoke-SIAzRestHttp {
            if ($Uri -match '/listSecrets') { return (Resp 200 @{ value = @(@{ name = 'si-spn-secret'; value = $script:Marker }, @{ name = 'customer-trust-ca'; value = $script:Marker }) }) }
            if ($Method -eq 'PUT') { return (Resp $script:PutCode '{"error":{"code":"InternalServerError","message":"the server failed"}}') }
            if ($Uri -match 'managedEnvironments') { return (Resp 200 @{ properties = @{ vnetConfiguration = @{ infrastructureSubnetId = '/x/subnets/apps'; internal = $true } } }) }
            if ($Method -eq 'GET') { return (Resp 200 $script:Live) }
            return (Resp 404 '{"error":{"code":"NotFound"}}')
        }
        $body = @{ location = 'westeurope'; properties = @{ configuration = @{ triggerType = 'Manual'; replicaTimeout = 1800; secrets = @(@{ name = 'si-spn-secret'; value = $script:Marker }) }
            template = @{ containers = @(@{ name = 'caj-si-flow'; image = 'acr.azurecr.io/si:2'; env = @(@{ name = 'SI_SPN_SECRET'; secretRef = 'si-spn-secret' }) }) } } }
        $old = $VerbosePreference; if ($Verbose) { $VerbosePreference = 'Continue' }
        try { $captured = & { try { Set-SIContainerAppJob -JobId $script:JobId -Body $body -NoWait -Sleep { } } catch { $_ } } *>&1 }
        finally { $VerbosePreference = $old }
        $text = Get-AllText $captured
        $text | Should -Not -Match $script:Marker
        if ($PutCode -ge 400) { $text | Should -Match 'writing the Container Apps job caj-si-flow failed: HTTP 500' }
    }
}

Describe 'the support query converge (#1637 with the layer): no value in any line, also when Azure refuses' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SupportQuerySetup.ps1')
        $script:SqSub = '00000000-0000-0000-0000-000000000001'; $script:SqRg = 'rg-si'
        $script:SqRgId = "/subscriptions/$($script:SqSub)/resourceGroups/$($script:SqRg)"
        $script:SqJob = "$($script:SqRgId)/providers/Microsoft.App/jobs/caj-si-support-query"
    }
    It '<Mode>' -ForEach @(
        @{ Mode = 'the layer accepted, every write accepted'; Fail = $false; Verbose = $false; Accept = $true }
        @{ Mode = 'the state not known, -Verbose'; Fail = $false; Verbose = $true; Accept = $false }
        @{ Mode = 'every write refused (500, the marker in the answer)'; Fail = $true; Verbose = $true; Accept = $true }
    ) {
        $script:SqStore = @{}; $script:SqFail = $Fail
        $arm = { param([string]$Method, [string]$Path, $Body)
            $p = ($Path -split '\?')[0]
            if ($Method -eq 'POST' -and $p -like '*/listSecrets') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'customer-trust-ca'; value = $script:Marker }) } }
            if ($Method -in 'PUT', 'DELETE' -and $script:SqFail) { throw ('HTTP 500: InternalServerError -- the request had ' + $script:Marker) }
            if ($Method -eq 'GET' -and $p -like '*/registries') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'GET' -and $p -like '*/roleAssignments') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'GET' -and $p -like '*/executions') { return [pscustomobject]@{ value = @() } }
            if ($Method -eq 'GET') { if ($script:SqStore.ContainsKey($p)) { return $script:SqStore[$p] }; return $null }
            if ($Method -eq 'PUT') {
                $o = $Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json
                if ($p -like '*/userAssignedIdentities/*') { $o | Add-Member -NotePropertyName properties -NotePropertyValue ([pscustomobject]@{ clientId = '11111111-2222-3333-4444-555555555555'; principalId = 'bbbbbbbb-0000-0000-0000-00000000000b' }) -Force }
                if ($p -like '*/Microsoft.App/jobs/*') { $o.properties | Add-Member -NotePropertyName provisioningState -NotePropertyValue 'Succeeded' -Force }
                $o | Add-Member -NotePropertyName id -NotePropertyValue $p -Force
                $script:SqStore[$p] = $o; return $o
            }
            $null }
        # the job there carries the layer with the marker as its value
        $script:SqStore[$script:SqJob] = [pscustomobject]@{ id = $script:SqJob; name = 'caj-si-support-query'; properties = [pscustomobject]@{ provisioningState = 'Succeeded'
            configuration = [pscustomobject]@{ secrets = @([pscustomobject]@{ name = 'customer-trust-ca' }) }
            template = [pscustomobject]@{ volumes = @([pscustomobject]@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @([pscustomobject]@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) })
                containers = @([pscustomobject]@{ name = 'caj-si-support-query'; image = 'acr.azurecr.io/si-orchestrator:1'; volumeMounts = @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' }) }) } } }
        $tl = if ($Accept) { @{ Accept = $true; Unknown = $false; Sha256 = ('f' * 64) } } else { @{ Accept = $false; Unknown = $true; Sha256 = '' } }
        $old = $VerbosePreference; if ($Verbose) { $VerbosePreference = 'Continue' }
        try {
            $captured = & {
                $r = Invoke-SISupportQueryConverge -Arm $arm -SubscriptionId $script:SqSub -ResourceGroup $script:SqRg -Location 'westeurope' -EnvironmentId "$($script:SqRgId)/providers/Microsoft.App/managedEnvironments/cae-si" `
                    -Image ('acr.azurecr.io/si-orchestrator@sha256:' + ('a' * 64)) -RegistryServer 'acr.azurecr.io' -StorageAccount 'stsi' -Server ('server' + '.database.' + 'windows.net') -Database 'sqldb-si' `
                    -Level 'read' -ExpectJob -Tries 1 -WaitSeconds 0 -Sleep { param($x) } -TrustLayer $tl
                $r
                $r.Lines
                $r.Drift
            } *>&1
        } finally { $VerbosePreference = $old }
        $text = (Get-AllText $captured) + "`n" + (($captured | ConvertTo-Json -Depth 8 -WarningAction SilentlyContinue) -join "`n")
        $text | Should -Not -BeNullOrEmpty
        $text | Should -Not -Match $script:Marker
    }
}
