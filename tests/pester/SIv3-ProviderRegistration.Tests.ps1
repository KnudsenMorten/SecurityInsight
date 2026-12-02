#Requires -Version 7.0
<#
    RESOURCE PROVIDERS (EPS lab finding via Invardia, 2026-11-29): a create that fails with MissingSubscriptionRegistration
    (HTTP 409) -- the subscription is not registered for the resource's provider yet -- used to end in a warning after 240 s
    and then a failed create. What these tests keep true (engine\_shared\SI-AzRest.ps1, setup\Invoke-SIContainerUpdate.ps1):
      * Invoke-SIAzRestRequest answers that refusal of a WRITE by registering the provider the refusal names (else the path's),
        waiting until it reads Registered, and trying the write ONCE more -- also where the caller takes 4xx back itself (the
        updater's REST client); a second refusal stands; a GET, another 409 and an identity that may not register change
        nothing (no wait);
      * the ONE provider list (Get-SIResourceProviderList) is the guided install's (Get-SISetupResourceProviderList) and the
        update's; the update checks / registers / waits for it before its creates and never fails on it.
    Offline: the HTTP layer is a fake.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1')
    $script:Sub = '11111111-2222-3333-4444-555555555555'
    $script:Put = "https://management.azure.com/subscriptions/$($script:Sub)/resourceGroups/rg-si/providers/Microsoft.App/managedEnvironments/cae-si?api-version=2025-01-01"
    $script:Refusal = '{"error":{"code":"MissingSubscriptionRegistration","message":"The subscription is not registered to use namespace ''Microsoft.App''. See https://aka.ms/rps-not-found for how to register subscriptions."}}'
    function script:Resp([int]$Code, [string]$Content = '', [string]$ErrCode = '') {
        $h = New-Object 'System.Collections.Hashtable' ([System.StringComparer]::OrdinalIgnoreCase)
        if ($ErrCode) { $h['x-ms-error-code'] = $ErrCode }
        [pscustomobject]@{ StatusCode = $Code; Content = $Content; Bytes = $null; Headers = $h; RetryAfter = '' }
    }
}

Describe 'the refusal is told and its provider named (pure)' {
    It 'MissingSubscriptionRegistration / SubscriptionNotRegistered / the message text are the refusal; a busy 409 or a conflict is not' {
        Test-SIArmMissingRegistration -Message $script:Refusal | Should -BeTrue
        Test-SIArmMissingRegistration -Message 'SubscriptionNotRegistered: x' | Should -BeTrue
        Test-SIArmMissingRegistration -Message '{"error":{"code":"ContainerAppOperationInProgress"}}' | Should -BeFalse
        Test-SIArmMissingRegistration -Message '{"error":{"code":"Conflict","message":"already exists"}}' | Should -BeFalse
    }
    It 'the provider: the one the refusal names, else the first provider of the path' {
        Get-SIArmMissingRegistrationNamespace -Message $script:Refusal -Uri $script:Put | Should -Be 'Microsoft.App'
        Get-SIArmMissingRegistrationNamespace -Message 'MissingSubscriptionRegistration' -Uri "https://management.azure.com/subscriptions/$($script:Sub)/resourceGroups/r/providers/Microsoft.Sql/servers/s?api-version=1" | Should -Be 'Microsoft.Sql'
        Get-SIArmMissingRegistrationNamespace -Message 'x' -Uri 'https://management.azure.com/subscriptions/x' | Should -Be ''
    }
    It 'the ONE list: the guided install''s list is the engine''s; Pro adds Azure SQL; no network provider' {
        (@(Get-SIResourceProviderList) -join ',') | Should -Be 'Microsoft.App,Microsoft.OperationalInsights,Microsoft.Insights,Microsoft.ContainerRegistry,Microsoft.ManagedIdentity,Microsoft.KeyVault,Microsoft.Storage'
        @(Get-SIResourceProviderList -Pro) | Should -Contain 'Microsoft.Sql'
        @(Get-SIResourceProviderList -Pro) | Should -Not -Contain 'Microsoft.Network'
        $sa = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-SetupAzure.ps1'))
        $sa | Should -Match 'Get-SIResourceProviderList -Pro:\$Pro'
        $sa | Should -Not -Match "'Microsoft\.ManagedIdentity', 'Microsoft\.KeyVault'" -Because 'the list is written once, in SI-AzRest.ps1'
    }
}

Describe 'a create refused for a provider that is not registered: register, wait for Registered, try once more' {
    BeforeEach {
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:PutAnswers = New-Object System.Collections.Generic.Queue[object]
        $script:States = New-Object System.Collections.Generic.Queue[string]
        $script:RegisterRefused = $false
        $global:SI_ArmBusySleep = { param($s) $script:Calls.Add("sleep $s") }
        $global:SI_ArmProviderWaitSeconds = 60
        Mock Get-SIAzureToken { 'tok' }
        Mock Start-Sleep { }
        Mock Invoke-SIAzRestHttp {
            $script:Calls.Add(('{0} {1}' -f $Method, ($Uri -replace '\?.*$', '')))
            if ($Uri -like '*/providers/Microsoft.App/register*') { if ($script:RegisterRefused) { return (Resp 403 '{"error":{"code":"AuthorizationFailed"}}') }; return (Resp 200 '{"registrationState":"Registering"}') }
            if ($Method -eq 'GET' -and $Uri -like "*/subscriptions/$($script:Sub)/providers/Microsoft.App?*") { $s = if ($script:States.Count) { $script:States.Dequeue() } else { 'Registered' }; return (Resp 200 (@{ registrationState = $s } | ConvertTo-Json -Compress)) }
            if ($script:PutAnswers.Count) { return $script:PutAnswers.Dequeue() }
            Resp 200 '{"name":"cae-si"}'
        }
    }
    AfterEach { Remove-Variable -Scope Global -Name SI_ArmBusySleep, SI_ArmProviderWaitSeconds -ErrorAction SilentlyContinue }

    It 'the write is refused, the provider registered and waited for until Registered, the write tried once more and it answers' {
        $script:PutAnswers.Enqueue((Resp 409 $script:Refusal 'MissingSubscriptionRegistration'))
        'Registering', 'Registering', 'Registered' | ForEach-Object { $script:States.Enqueue($_) }
        $r = Invoke-SIAzRestRequest -Method PUT -Uri $script:Put -Body '{}' -What 'create'
        [int]$r.StatusCode | Should -Be 200
        $put = "PUT https://management.azure.com/subscriptions/$($script:Sub)/resourceGroups/rg-si/providers/Microsoft.App/managedEnvironments/cae-si"
        @($script:Calls | Where-Object { $_ -eq $put }).Count | Should -Be 2 -Because 'tried once more, not more'
        $iReg = $script:Calls.IndexOf("POST https://management.azure.com/subscriptions/$($script:Sub)/providers/Microsoft.App/register")
        $iReg | Should -BeGreaterThan 0
        @($script:Calls | Where-Object { $_ -eq 'sleep 10' }).Count | Should -Be 2 -Because 'waited until it read Registered (two reads said Registering)'
        $script:Calls.LastIndexOf($put) | Should -BeGreaterThan $iReg
    }
    It 'also where the caller takes 4xx back itself (the updater''s REST client: -AllowStatus 400..499)' {
        $script:PutAnswers.Enqueue((Resp 409 $script:Refusal))
        $r = Invoke-SIAzRestRequest -Method PUT -Uri $script:Put -Body '{}' -AllowStatus (@(400) + @(402..499)) -MaxAttempts 4
        [int]$r.StatusCode | Should -Be 200
    }
    It 'a second refusal stands: the error is the create''s own, and the provider is registered only once' {
        $script:PutAnswers.Enqueue((Resp 409 $script:Refusal)); $script:PutAnswers.Enqueue((Resp 409 $script:Refusal))
        { Invoke-SIAzRestRequest -Method PUT -Uri $script:Put -Body '{}' -What 'create' } | Should -Throw '*MissingSubscriptionRegistration*'
        @($script:Calls | Where-Object { $_ -like 'POST */register' }).Count | Should -Be 1
    }
    It 'an identity that may not register is not waited for: the create''s error stands at once' {
        $script:RegisterRefused = $true
        $script:PutAnswers.Enqueue((Resp 409 $script:Refusal))
        { Invoke-SIAzRestRequest -Method PUT -Uri $script:Put -Body '{}' -What 'create' } | Should -Throw '*MissingSubscriptionRegistration*'
        @($script:Calls | Where-Object { $_ -like 'sleep *' }).Count | Should -Be 0
    }
    It 'a provider that never reads Registered: waited for at most the wait time, then the create''s error' {
        1..20 | ForEach-Object { $script:States.Enqueue('Registering') }
        $script:PutAnswers.Enqueue((Resp 409 $script:Refusal))
        { Invoke-SIAzRestRequest -Method PUT -Uri $script:Put -Body '{}' -What 'create' } | Should -Throw '*MissingSubscriptionRegistration*'
        @($script:Calls | Where-Object { $_ -eq 'sleep 10' }).Count | Should -Be 6 -Because 'SI_ArmProviderWaitSeconds = 60, every 10 s'
    }
    It 'a GET and any other 409 are not touched (no register, no retry)' {
        $script:PutAnswers.Enqueue((Resp 409 '{"error":{"code":"Conflict","message":"exists"}}'))
        { Invoke-SIAzRestRequest -Method PUT -Uri $script:Put -Body '{}' -What 'create' } | Should -Throw '*Conflict*'
        $script:PutAnswers.Enqueue((Resp 409 $script:Refusal))
        { Invoke-SIAzRestRequest -Method GET -Uri $script:Put -What 'read' } | Should -Throw '*MissingSubscriptionRegistration*'
        @($script:Calls | Where-Object { $_ -like 'POST */register' }).Count | Should -Be 0
    }
}

Describe 'the provider step of the update (Invoke-SIResourceProviderEnsure) and its wiring' {
    It 'registers what is not Registered, waits for it, and never throws; one it may not register is said' {
        $st = @{ 'Microsoft.App' = 'Registered'; 'Microsoft.Sql' = 'NotRegistered'; 'Microsoft.KeyVault' = 'NotRegistered' }
        $reg = New-Object System.Collections.Generic.List[string]
        $get = { param($Ns) $st[$Ns] }.GetNewClosure()
        $register = { param($Ns) if ($Ns -eq 'Microsoft.KeyVault') { throw 'HTTP 403: AuthorizationFailed' }; $reg.Add($Ns); $st[$Ns] = 'Registered' }.GetNewClosure()
        $r = Invoke-SIResourceProviderEnsure -Namespace @('Microsoft.App', 'Microsoft.Sql', 'Microsoft.KeyVault') -Get $get -Register $register -Sleep { param($s) } -WaitSeconds 30 -PollSeconds 10
        (@($reg) -join ',') | Should -Be 'Microsoft.Sql'
        (@($r.Registered) -join ',') | Should -Be 'Microsoft.Sql'
        (@($r.Failed) -join ',') | Should -Be 'Microsoft.KeyVault'
        @($r.Pending).Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'resource providers registered: Microsoft\.Sql'
    }
    It 'one still registering after the wait is said (never a stop)' {
        $r = Invoke-SIResourceProviderEnsure -Namespace @('Microsoft.App') -Get { param($Ns) 'Registering' } -Register { param($Ns) } -Sleep { param($s) } -WaitSeconds 20 -PollSeconds 10
        (@($r.Pending) -join ',') | Should -Be 'Microsoft.App'
        ($r.Lines -join "`n") | Should -Match 'still registering after 20 s'
    }
    It 'the update runs it with the one list after its sign-in, before its creates, only on -Apply' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $i = $u.IndexOf('Invoke-SIResourceProviderEnsure -Namespace @(Get-SIResourceProviderList -Pro:$rpPro)')
        $i | Should -BeGreaterThan 0
        $i | Should -BeGreaterThan $u.IndexOf('$rest = New-SIUpdateRestSeam')
        $i | Should -BeLessThan $u.IndexOf("Step '2. BUILD'")
        $u | Should -Match ([regex]::Escape('if ($rest -and $Apply -and -not $DetectOnly -and -not $SizingOnly -and (Get-Command -Name Invoke-SIResourceProviderEnsure'))
    }
}
