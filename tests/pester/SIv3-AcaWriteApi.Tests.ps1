#Requires -Version 7.0
<#
    Framework ACA-WRITE-API-1 (owner 2026-12-06: "fix that for the future"): every PUT / PATCH of a Microsoft.App job or
    container app uses api-version 2025-01-01 or newer -- an older version neither returns nor keeps a scale rule's identity,
    so a read -> change -> write drops it and the queue trigger never starts an execution, with no error anywhere.
      * the source: no .ps1 / .cs file of SecurityInsight writes a job or app with a literal api-version below 2025-01-01
      * point 2: every SI ARM chokepoint refuses such a write BEFORE the call (engine\_shared\SI-AzRest.ps1
        Test-SIAcaWriteApiVersion: Invoke-SIAzRestRequest -> Invoke-SIArm, Invoke-SIAzRestMethod, Invoke-SIRestMethod;
        setup\_shared\SI-UpdateRest.ps1 Invoke-SIUpdateRestCall; engine\_shared\SI-LogIngest.ps1 Invoke-SILogIngestRequest;
        the web app's job client: pro-management ValidatorTests)
      * a GET, a POST action (start / stop / listSecrets), a child resource (authConfigs) and 2025-01-01+ writes pass
    Offline: every HTTP call is mocked and recorded -- nothing leaves the test.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/SI-AzRest.ps1')
    . (Join-Path $script:SIRoot 'engine/_shared/SI-LogIngest.ps1')
    . (Join-Path $script:SIRoot 'setup/_shared/SI-UpdateRest.ps1')
    $script:Job = 'https://management.azure.com/subscriptions/s/resourceGroups/r/providers/Microsoft.App/jobs/caj-si-x'
    $script:App = 'https://management.azure.com/subscriptions/s/resourceGroups/r/providers/Microsoft.App/containerApps/ca-si-management'
}

Describe 'ACA-WRITE-API-1: the source' -Tag 'none' {
    It 'ACA-WRITE-API-1: no .ps1 or .cs of SecurityInsight writes a Container Apps job or app with a literal api-version below 2025-01-01' {
        $bad = New-Object System.Collections.Generic.List[string]
        $seen = New-Object System.Collections.Generic.List[string]
        # tests are left out: they hold the old versions on purpose (the refusals below, the live failures reproduced)
        $files = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Include '*.ps1', '*.cs' |
            Where-Object { $_.FullName -notmatch '[\\/](tests|bin|obj|node_modules|logs|output|staging)[\\/]' })
        $files.Count | Should -BeGreaterThan 100
        $verRx = '(?<![\d-])(20\d\d-\d\d-\d\d)(-preview)?(?!\d)'
        $writeRx = '(?i)(-Method\s+[''"]?(PUT|PATCH)\b|[''"](PUT|PATCH)[''"]|HttpMethod\.(Put|Patch)\b)'
        $acaRx = '(?i)Microsoft\.App/(jobs|containerApps)\b|[''"/](jobs|containerApps)/'
        foreach ($f in $files) {
            $lines = [IO.File]::ReadAllLines($f.FullName)
            $rel = $f.FullName.Substring($script:SIRoot.Length + 1)
            for ($i = 0; $i -lt $lines.Count; $i++) {
                $line = $lines[$i]
                if ($line -match '^\s*\|?\s*(#|//)') { continue }   # a comment (also one embedded in the launcher with its '|' prefix)
                foreach ($m in [regex]::Matches($line, $verRx)) {
                    $v = $m.Groups[1].Value
                    if ([string]::CompareOrdinal($v, '2025-01-01') -ge 0) { continue }
                    # a version is an API version when it is an api-version= value, an -ApiVersion / *Api = value, or a C# ApiVersion
                    $isApi = $line -match ('(?i)(api-?version[=''"\s:]+|Api\w*\s*=\s*|-ApiVersion\s+)[''"]?' + [regex]::Escape($m.Value))
                    if (-not $isApi) { continue }
                    $lo = [Math]::Max(0, $i - 6); $hi = [Math]::Min($lines.Count - 1, $i + 6)
                    $win = ($lines[$lo..$hi] | Where-Object { $_ -notmatch '^\s*\|?\s*(#|//)' }) -join "`n"
                    $aca = ($line -match $acaRx) -or ($win -match $acaRx)
                    if (-not $aca -and $line -notmatch '(?i)(App|Job|Aca)\w*Api\b|ApiVersion\s*\{') { continue }
                    $seen.Add(('{0}:{1} {2}' -f $rel, ($i + 1), $m.Value))
                    # a write of the job / app itself near it (a child resource such as authConfigs is not the job or app)
                    $write = ($win -match $writeRx) -and ($win -notmatch '(?i)/authConfigs')
                    # a Microsoft.App version CONSTANT (a *App* / *Job* api setting) is used for writes somewhere: never old
                    $constant = $line -match ('(?i)((App|Job|Aca)\w*Api\b\s*=|ApiVersion\s*\{[^}]*\}\s*=)\s*[''"]' + [regex]::Escape($m.Value))
                    if ($write -or $constant) { $bad.Add(('{0}:{1}: {2}' -f $rel, ($i + 1), $line.Trim())) }
                }
            }
        }
        Write-Host ('ACA-WRITE-API-1 scan: {0} file(s); Microsoft.App api-versions below 2025-01-01 seen (reads / child resources): {1}' -f $files.Count, $(if ($seen.Count) { $seen -join '; ' } else { 'none' }))
        $bad.ToArray() | Should -BeNullOrEmpty -Because 'a write of a Container Apps job or app below 2025-01-01 drops a scale rule''s identity (ACA-WRITE-API-1)'
    }
}

Describe 'ACA-WRITE-API-1: the chokepoints refuse an older write BEFORE the call' {
    BeforeEach {
        $script:Http = New-Object System.Collections.Generic.List[string]
        Mock Invoke-SIAzRestHttp { $script:Http.Add(('{0} {1}' -f $Method, $Uri)); [pscustomobject]@{ StatusCode = 200; Content = '{}'; Bytes = $null; Headers = @{}; RetryAfter = '' } }
        Mock Invoke-RestMethod { $script:Http.Add(('{0} {1}' -f $Method, $Uri)); @{} }
        Mock Get-SIAzureToken { 'test-token' }
        Mock Get-SILogIngestToken { 'test-token' }
    }

    It 'ACA-WRITE-API-1: every SI ARM wrapper refuses a PUT or PATCH of a Microsoft.App job or app below 2025-01-01 before the call' {
        { Invoke-SIArm -Method PATCH -Path ($script:Job -replace '^https://management\.azure\.com', '') -ApiVersion '2024-03-01' -Body @{ a = 1 } } | Should -Throw '*PATCH of Microsoft.App/jobs with api-version 2024-03-01 is refused*2025-01-01 or newer*ACA-WRITE-API-1*'
        { Invoke-SIArm -Method PUT -Path ($script:App -replace '^https://management\.azure\.com', '') -ApiVersion '2024-10-02-preview' -Body @{ a = 1 } } | Should -Throw '*PUT of Microsoft.App/containerApps with api-version 2024-10-02-preview is refused*'
        { Invoke-SIAzRestRequest -Method PATCH -Uri ($script:Job + '?api-version=2023-05-01') -Body '{}' } | Should -Throw '*refused*'
        $r = Invoke-SIAzRestMethod -Method PATCH -Path ($script:Job + '?api-version=2024-03-01') -Payload '{}'
        $r.StatusCode | Should -Be 400
        $r.Content | Should -Match '"code":"ApiVersionTooOld"'
        $r.Content | Should -Match 'is refused before the call.*ACA-WRITE-API-1'
        { Invoke-SIRestMethod -Method PATCH -Uri ($script:App + '?api-version=2024-03-01') -Body '{}' -ContentType 'application/json' } | Should -Throw '*refused*'
        $u = Invoke-SIUpdateRestCall -Method PATCH -Uri ($script:Job + '?api-version=2024-03-01') -Body @{ a = 1 } -Resource 'https://management.azure.com/'
        $u.Status | Should -Be 400
        Format-SIRestFailure -Response $u | Should -Match 'ApiVersionTooOld: .*2025-01-01 or newer'
        { Invoke-SILogIngestRequest -Method PUT -Uri ($script:Job + '?api-version=2024-03-01') -Body '{}' } | Should -Throw '*refused*'
        $script:Http.Count | Should -Be 0 -Because 'a refused write is never sent'
    }

    It 'ACA-WRITE-API-1: GET, POST actions, child resources and 2025-01-01+ writes pass' {
        $ok = @(
            ,@('GET', ($script:Job + '?api-version=2024-03-01'))
            ,@('POST', ($script:Job + '/start?api-version=2024-03-01'))
            ,@('POST', ($script:Job + '/listSecrets?api-version=2024-03-01'))
            ,@('POST', ($script:Job + '/executions/e1/stop?api-version=2024-03-01'))
            ,@('PUT', ($script:App + '/authConfigs/current?api-version=2024-10-02-preview'))
            ,@('PATCH', ($script:Job + '?api-version=2025-01-01'))
            ,@('PUT', ($script:App + '?api-version=2025-07-01'))
            ,@('PATCH', ($script:App + '?api-version=2025-10-02-preview'))
            ,@('PATCH', 'https://management.azure.com/subscriptions/s/resourceGroups/r/providers/Microsoft.Storage/storageAccounts/st?api-version=2023-01-01')
        )
        $ok.Count | Should -Be 9 -Because 'one pair per call (a flattened list would test nothing)'
        foreach ($c in $ok) { Test-SIAcaWriteApiVersion -Method $c[0] -Uri $c[1] | Should -BeNullOrEmpty -Because ('{0} {1}' -f $c[0], $c[1]) }
        foreach ($c in @(@('PATCH', ($script:Job + '?api-version=2024-03-01')), @('put', ($script:App + '/?api-version=2024-08-02-preview&x=1')), @('PATCH', ($script:Job + '?x=1&api-version=2022-03-01')), @('PATCH', $script:Job))) {
            Test-SIAcaWriteApiVersion -Method $c[0] -Uri $c[1] | Should -Match 'is refused before the call' -Because ('{0} {1}' -f $c[0], $c[1])
        }
        # end to end: an allowed write goes out
        $u = Invoke-SIUpdateRestCall -Method PATCH -Uri ($script:Job + '?api-version=2025-07-01') -Body @{ a = 1 } -Resource 'https://management.azure.com/'
        $u.Status | Should -Be 200
        @($script:Http) | Should -Contain ('PATCH ' + $script:Job + '?api-version=2025-07-01')
    }

    It 'ACA-WRITE-API-1 review L-d: the check never fails open -- every chokepoint loads it unconditionally; a call without a token is checked too' {
        $one = { param([string]$Rel) [IO.File]::ReadAllText((Join-Path $script:SIRoot $Rel)) }
        (& $one 'engine/_shared/SI-AzRest.ps1') | Should -Match ([regex]::Escape(". (Join-Path `$PSScriptRoot 'SI-AcaWriteApi.ps1')"))
        (& $one 'engine/_shared/SI-LogIngest.ps1') | Should -Match '(?m)^\. \(Join-Path \$PSScriptRoot ''\./SI-AcaWriteApi\.ps1''\)'
        (& $one 'setup/_shared/SI-UpdateRest.ps1') | Should -Match '(?m)^\. \(\[IO\.Path\]::Combine\(\$script:SIUpdateRestRoot, ''engine'', ''_shared'', ''SI-AcaWriteApi\.ps1''\)\)'
        foreach ($f in 'engine/_shared/SI-AzRest.ps1', 'engine/_shared/SI-LogIngest.ps1', 'setup/_shared/SI-UpdateRest.ps1') {
            (& $one $f) | Should -Not -Match 'Function:\\Test-SIAcaWriteApiVersion' -Because "$f always runs the check"
        }
        # in Invoke-SIUpdateRestCall the check comes BEFORE the no-token branch
        $ur = & $one 'setup/_shared/SI-UpdateRest.ps1'
        $ur.IndexOf('$acaWhy = Test-SIAcaWriteApiVersion', [StringComparison]::Ordinal) | Should -BeLessThan $ur.IndexOf('if (-not $aud) {', [StringComparison]::Ordinal)
        $u = Invoke-SIUpdateRestCall -Method PATCH -Uri ($script:Job + '?api-version=2024-03-01') -Body '{}' -Resource ''
        $u.Status | Should -Be 400
        $script:Http.Count | Should -Be 0
    }

    It 'ACA-WRITE-API-1: the read-modify-write helpers GET (and write) Container Apps jobs and apps at 2025-01-01 or newer' {
        # the api-version each helper reads a job / app with before it changes and writes it back (the GET whose body it changes)
        $want = @(
            ,@('setup/_shared/SI-SetupArm.ps1', '\$script:SIAppArmApi\s*=\s*''([0-9-]+)''')
            ,@('container/updater/Start-SIUpdater.ps1', '\$script:SIUpdaterArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-FastRoll.ps1', '\$script:SIFastRollArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-JobSizing.ps1', '\$script:SIJobSizeArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-JobSizing.ps1', '\$script:SIWebAppArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-KedaConvert.ps1', '\$script:SIKedaConvertArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-OldCollectJobs.ps1', '\$script:SIOldCollectArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-MissingJobs.ps1', '\$script:SIMissingJobsArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-RaWorkerJobs.ps1', '\$script:SIRaWorkerJobsArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-RaGcSetting.ps1', '\$script:SIRaGcArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-BuiltInAuth.ps1', '\$script:SIBuiltInAuthAppApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-PrivateNetwork.ps1', '\$script:SIPnAppApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-SecurityBaseline.ps1', '\$script:SIBaselineAppApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-AiSettings.ps1', '\$script:SIAiSettingsArmApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-CustomerTrust.ps1', 'AppApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-IdentityMove.ps1', 'AppApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-JobRequestsUpdate.ps1', 'JobsApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-JobRequestsUpdate.ps1', 'AppsApi\s*=\s*''([0-9-]+)''')
            ,@('setup/_shared/SI-SingleRevision.ps1', 'else \{ ''([0-9-]+)'' \}')
            ,@('engine/_shared/SI-JobFlow.ps1', 'ArmApi\s*=\s*''([0-9-]+)''')
            ,@('container/updater/_shared/SI-UpdaterForce.ps1', 'ArmApi = ''([0-9-]+)''')
            ,@('pro-management/deploy/SI-ManagementArm.ps1', '(?s)function Get-SIManagementAppApi \{.*?''([0-9-]+)''')
            ,@('pro-management/src/SI.Management.Web/Jobs/JobsClient.cs', 'public string ApiVersion \{ get; set; \} = "([0-9-]+)"')
        )
        $want.Count | Should -Be 23 -Because 'one pair per helper (a flattened list would test nothing)'
        foreach ($w in $want) {
            $m = [regex]::Match([IO.File]::ReadAllText((Join-Path $script:SIRoot $w[0])), $w[1])
            $m.Success | Should -BeTrue -Because "$($w[0]) names its Microsoft.App version ($($w[1]))"
            [string]::CompareOrdinal($m.Groups[1].Value.Substring(0, 10), '2025-01-01') | Should -BeGreaterOrEqual 0 -Because "$($w[0]): $($m.Groups[1].Value)"
        }
    }

    It 'ACA-WRITE-API-1: the web app''s job client and the ARM helpers write at 2025-01-01 or newer' {
        $cs = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management/src/SI.Management.Web/Jobs/JobsClient.cs'))
        $cs | Should -Match 'public string ApiVersion \{ get; set; \} = "2025-07-01";'
        $cs | Should -Match 'JobRules\.WriteApiVersionOk\(_o\.ApiVersion\)'
        foreach ($p in 'setup/_shared/SI-SetupArm.ps1', 'container/updater/Start-SIUpdater.ps1') {
            $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot $p))
            $t | Should -Match "(SIAppArmApi|SIUpdaterArmApi|AppApi)\s*=\s*'2025-" -Because $p
        }
    }
}
