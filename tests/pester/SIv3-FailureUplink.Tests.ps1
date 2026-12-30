#Requires -Version 5.1
<#
    SecurityInsight -- #427 EVERY FAILURE REACHES INVARDIA'S UPLINK (framework UPLINK-FIX, owner 2026-10-07; PIM's check that
    night: its guided install, MSP build and in-cloud updater failures never reached the uplink, only scheduled job runs did --
    SI had the same gap).

    What must hold:
      - Send-SITelemetryFailure: ONE `run` report, Job si-install / si-updater, Outcome failed, FailedStep = the step,
        ErrorClass from the text, the version; NO heartbeat; identified = the error text (redacted), anonymous = no text, no
        tenant; the telemetry switch off = nothing built or sent;
      - the guided install: a failed step is reported (step id + message), a step that succeeds is not; a reporter that
        throws never fails the step's result; the session's SI_Telemetry_Enabled survives the install's isolation;
      - the updater: each failure recorded with its step; the engine roll's stage (build / roll / restore) and first warning
        (the 400 "imageType" of 2026-10-06) come from the release's Invoke-SIContainerUpdate.ps1; the database step's
        failure (the byte[] SID) is recorded as 'database' and nothing is rolled; claim / licence refusals are failures;
        the Settings page's switch wins over the job's; at most 5 reports; an exit code with nothing recorded is one report.
    Offline; PS 5.1 and 7.
#>

BeforeAll {
    # CR5 (#655): new installs get the new names by default (SI_Setup_NewInstallNames ON since 2026-10-18). This suite's fake
    # installs pin TODAY's names; the default itself is proven in SIv3-GuidedInstall (CR5 step 2) and SIv3-InstallNames.
    $env:SI_Setup_NewInstallNames = 'false'
    $global:SI_UpdaterApplied = ''; $global:SI_UpdaterNotProven = $false; $global:SI_UpdaterCompleted = $false; $global:SI_UpdaterStepsSeen = $null; $global:SI_UpdaterStanding = $null
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    $script:Id = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://uplink.test'; AccessCode = ('inv-TESTKEY-' + '0123456789'); Edition = 'pro'; LicenceState = 'valid'
                                    Version = '3.0.0+abc1234'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; InstallId = ''; TenantId = '11111111-2222-3333-4444-555555555555'; StateDirectory = $TestDrive }
    $script:Anon = [pscustomobject]@{ Mode = 'anonymous'; Endpoint = 'https://uplink.test'; AccessCode = 'community'; Edition = 'community'; LicenceState = 'none'
                                      Version = '3.0.0'; Hosting = 'vm'; RuntimeIdentity = 'spn-certificate'; InstallId = '0f0e0d0c-0b0a-4908-8706-050403020100'; TenantId = ''; StateDirectory = $TestDrive }
    function script:New-Capture { $l = New-Object System.Collections.Generic.List[object]; [pscustomobject]@{ List = $l; Transport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $l.Add($Record); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure() } }
}

Describe 'Send-SITelemetryFailure: one failed run report, no heartbeat' -Tag 'none' {
    BeforeEach { $global:SI_TelemetryHalted = $false; $global:SI_Telemetry_Enabled = $null }
    It 'identified: Job si-install, FailedStep the step id, failed, an error class, the text, the version -- and no heartbeat even when one is due' {
        $c = New-Capture
        $r = Send-SITelemetryFailure -Job install -Step 'container-jobs' -ErrorMessage 'az containerapp job create failed: (AuthorizationFailed) the client does not have authorization' -Context $script:Id -Transport $c.Transport
        $r.Status | Should -Be 'ok'
        $c.List.Count | Should -Be 1
        $w = $c.List[0]
        $w.Kind | Should -Be 'run'
        $w.Job | Should -Be 'si-install'
        $w.FailedStep | Should -Be 'container-jobs'
        $w.Outcome | Should -Be 'failed'
        "$($w.ErrorClass)" | Should -Not -BeNullOrEmpty
        $w.Version | Should -Be '3.0.0+abc1234'
        ($w | ConvertTo-Json -Depth 5) | Should -Match 'AuthorizationFailed'
    }
    It 'anonymous: no error text and no tenant leave the machine' {
        $c = New-Capture
        $null = Send-SITelemetryFailure -Job updater -Step 'roll' -ErrorMessage 'caj-si-ptc: 400 Unknown properties imageType in tenant 11111111-2222-3333-4444-555555555555' -Context $script:Anon -Transport $c.Transport
        $c.List.Count | Should -Be 1
        $j = $c.List[0] | ConvertTo-Json -Depth 5
        $c.List[0].Job | Should -Be 'si-updater'
        $c.List[0].FailedStep | Should -Be 'roll'
        $j | Should -Not -Match 'imageType'
        $j | Should -Not -Match '11111111-2222'
    }
    It 'the telemetry switch off: nothing is sent' {
        $c = New-Capture
        $global:SI_Telemetry_Enabled = $false
        (Send-SITelemetryFailure -Job install -Step 'key-vault' -ErrorMessage 'x' -Context $script:Id -Transport $c.Transport).Status | Should -Be 'disabled'
        $c.List.Count | Should -Be 0
    }
    It 'a step id is made a valid step name; an empty one is "unknown"' {
        $c = New-Capture
        $null = Send-SITelemetryFailure -Job updater -Step 'Post Roll!' -ErrorMessage 'x' -Context $script:Id -Transport $c.Transport
        $global:SI_TelemetryHalted = $false
        $null = Send-SITelemetryFailure -Job updater -Step '' -ErrorMessage 'x' -Context $script:Id -Transport $c.Transport
        $c.List[0].FailedStep | Should -Be 'post-roll-'
        $c.List[1].FailedStep | Should -Be 'unknown'
    }
    It 'si-install is on the agreed job list, and the install maps to it' {
        @((Get-SITelemetryContract).Jobs) | Should -Contain 'si-install'
        Resolve-SITelemetryJob -Engine 'install' | Should -Be 'si-install'
        Resolve-SITelemetryJob -Engine 'updater' | Should -Be 'si-updater'
    }
    It 'NEGATIVE: an engine run still sends its heartbeat (only -NoHeartbeat leaves it out)' {
        $c = New-Capture
        $rc = [pscustomobject]@{ Engine = 'identity'; ShardIndex = 0; StartedAt = [datetime]::UtcNow }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success' -Context $script:Anon -Transport $c.Transport -Now ([datetime]'2026-10-07T03:00:00Z')
        @($c.List | ForEach-Object { $_.Kind }) | Should -Contain 'heartbeat'
    }
}

Describe 'the guided install: a failed step reaches the uplink' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstall.ps1')
        function script:New-InstallCtx([scriptblock]$Telemetry) {
            $seams = @{ Now = { [datetime]::UtcNow }; Print = { param($t, $c) } }
            if ($Telemetry) { $seams['Telemetry'] = $Telemetry }
            @{ InstallId = 'test-install'; Seams = $seams; State = [ordered]@{ seq = 0; pending = [ordered]@{} }; Events = New-Object System.Collections.Generic.List[object]
               ResumeCommand = './setup/Install-SecurityInsight.ps1 -Resume'; Reporter = $null; StateDirectory = $TestDrive; Values = [ordered]@{ tenantId = 't' }; InstallKey = ''; Pro = $false }
        }
    }
    It 'a failed step is reported once: Job install, the step id, the message' {
        $sent = New-Object System.Collections.Generic.List[object]
        $ctx = New-InstallCtx -Telemetry { param($Job, $Step, $Text, $Context) $sent.Add([pscustomobject]@{ Job = $Job; Step = $Step; Text = $Text }) }.GetNewClosure()
        $state = Invoke-SIInstallStep -Ctx $ctx -StepId 'container-jobs' -Body { throw 'the job could not be created: (AuthorizationFailed)' }
        $state | Should -Be 'failed'
        $sent.Count | Should -Be 1
        $sent[0].Job | Should -Be 'install'; $sent[0].Step | Should -Be 'container-jobs'; $sent[0].Text | Should -Match 'AuthorizationFailed'
    }
    It 'NEGATIVE: a step that succeeds (or warns) is not reported' {
        $sent = New-Object System.Collections.Generic.List[object]
        $ctx = New-InstallCtx -Telemetry { param($Job, $Step, $Text, $Context) $sent.Add($Step) }.GetNewClosure()
        Invoke-SIInstallStep -Ctx $ctx -StepId 'key-vault' -Body { New-SIInstallResult -State 'ok' } | Should -Be 'ok'
        Invoke-SIInstallStep -Ctx $ctx -StepId 'key-vault' -Body { New-SIInstallResult -State 'warning' -Message 'grant pending' } | Should -Be 'warning'
        $sent.Count | Should -Be 0
    }
    It 'a refused configuration (exit 3) is reported as step config' {
        $sent = New-Object System.Collections.Generic.List[object]
        $seams = @{ Print = { param($t, $c) }; Telemetry = { param($Job, $Step, $Text, $Context) $sent.Add([pscustomobject]@{ Step = $Step }) }.GetNewClosure() }
        $code = Invoke-SIGuidedInstall -SIRoot $script:SIRoot -ConfigPath (Join-Path $TestDrive 'no-such-config.json') -Seams $seams
        $code | Should -Be 3
        $sent.Count | Should -Be 1
        $sent[0].Step | Should -Be 'config'
    }
    It 'a reporter that throws never changes the step''s result' {
        $ctx = New-InstallCtx -Telemetry { param($Job, $Step, $Text, $Context) throw 'uplink down' }
        Invoke-SIInstallStep -Ctx $ctx -StepId 'web-app' -Body { throw 'boom' } | Should -Be 'failed'
    }
    It 'a test session without the seam never builds a context or sends (no install id written)' {
        $ctx = New-InstallCtx
        Send-SIInstallFailureTelemetry -Ctx $ctx -StepId 'web-app' -Message 'x' | Should -BeNullOrEmpty
    }
    It 'the session''s telemetry switch is kept through the install''s isolation' {
        $global:SI_Telemetry_Enabled = $false
        try { @(Get-SIInstallIsolatedGlobalNames) | Should -Not -Contain 'SI_Telemetry_Enabled' } finally { $global:SI_Telemetry_Enabled = $null }
    }
}

Describe 'the updater: every failure recorded with its step, reported at the end' {
    BeforeEach { $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]; $global:SI_UpdaterStep = '' }
    It 'the engine roll''s stage gives the step: build / roll / restore (nothing announced = roll)' {
        ConvertTo-SIUpdaterRollStep -Stage '2. BUILD' | Should -Be 'build'
        ConvertTo-SIUpdaterRollStep -Stage '3. ROLL (all jobs at once)' | Should -Be 'roll'
        ConvertTo-SIUpdaterRollStep -Stage '4. VERIFY' | Should -Be 'roll'
        ConvertTo-SIUpdaterRollStep -Stage '5. ROLLBACK' | Should -Be 'restore'
        ConvertTo-SIUpdaterRollStep -Stage '' | Should -Be 'roll'
    }
    It 'claim and licence REFUSALS are failures; waiting / network / held / claimed / installed are not' {
        foreach ($a in 'forbidden', 'conflict', 'invalid', 'error') { Get-SIUpdaterClaimFailure -Claim ([pscustomobject]@{ Action = $a; Reason = 'r' }) | Should -Match "install key claim $a" }
        foreach ($a in 'bundle', 'present', 'claimed', 'held', 'off', 'waiting', 'network') { Get-SIUpdaterClaimFailure -Claim ([pscustomobject]@{ Action = $a; Reason = 'r' }) | Should -Be '' }
        foreach ($a in 'refused', 'rejected', 'invalid', 'error') { Get-SIUpdaterLicenceFailure -Result ([pscustomobject]@{ Action = $a; Message = 'm' }) | Should -Match "licence request $a" }
        foreach ($a in 'none', 'waiting', 'knocked', 'pending', 'installed', 'network') { Get-SIUpdaterLicenceFailure -Result ([pscustomobject]@{ Action = $a; Message = 'm' }) | Should -Be '' }
        Get-SIUpdaterLicenceFailure -Result $null | Should -Be ''
    }
    It 'the switch: the Settings page only (DATA-SI3-B011: the job''s SI_TELEMETRY_ENABLED is never read); nothing set = on' {
        Test-SIUpdaterTelemetryOn -Settings $null -EnvValue '' | Should -BeTrue
        Test-SIUpdaterTelemetryOn -Settings $null -EnvValue 'false' | Should -BeTrue -Because 'the job''s variable is never read'
        Test-SIUpdaterTelemetryOn -Settings ([pscustomobject]@{ Values = @{ SI_Telemetry_Enabled = $true } }) -EnvValue 'false' | Should -BeTrue
        Test-SIUpdaterTelemetryOn -Settings ([pscustomobject]@{ Values = @{ SI_Telemetry_Enabled = $false } }) -EnvValue 'true' | Should -BeFalse
    }
    It 'the database step''s failure (live: the byte[] SID) is recorded as database, and nothing is rolled' {
        # the database step is Pro (absent from the Community copy): a stand-in where it is missing, then the fake answer
        $made = $false
        if (-not (Get-Command -Name Invoke-SIUpdaterDatabase -ErrorAction SilentlyContinue)) { function global:Invoke-SIUpdaterDatabase { param($SIRoot, $Store, $ResourceGroup, $SubscriptionId) }; $made = $true }
        Mock Invoke-SIUpdaterDatabase { [pscustomobject]@{ Ok = $false; Reason = 'grants: Cannot convert value "System.Byte[]" to type "System.String"' } }
        try {
            $r = Invoke-SIUpdaterRoll -SIRoot $TestDrive -ResourceGroup 'rg' -AcrName 'acr' -SubscriptionId 'sub' -Store ([pscustomobject]@{ Name = 's' }) 6>$null
            $r.Code | Should -Be 1
            @(Get-SIUpdaterFailures).Count | Should -Be 1
            (Get-SIUpdaterFailures)[0].Step | Should -Be 'database'
            (Get-SIUpdaterFailures)[0].Text | Should -Match 'Byte\[\]'
        } finally { if ($made) { Remove-Item -Path Function:\global:Invoke-SIUpdaterDatabase -ErrorAction SilentlyContinue } }
    }
    It 'a failed engine roll (live: 16 PATCH 400 imageType) is recorded with the release''s stage and first warning' {
        $root = Join-Path $TestDrive 'rel'; New-Item -ItemType Directory -Force -Path (Join-Path $root 'setup') | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'setup\Invoke-SIContainerUpdate.ps1') -Encoding ascii -Value @'
param([switch]$Apply, $ResourceGroupName, $AcrName, $SubscriptionId)
$global:SI_UpdateStage = '2. BUILD'
$global:SI_UpdateStage = '3. ROLL (all jobs at once)'
if (-not "$global:SI_UpdateFirstWarn".Trim()) { $global:SI_UpdateFirstWarn = 'caj-si-ptc: 400 Unknown properties imageType in ContainerAppContainer are not supported' }
$global:LASTEXITCODE = 1
'@
        Mock Start-SIUpdaterPrebuilds { }
        $r = Invoke-SIUpdaterRoll -SIRoot $root -ResourceGroup 'rg' -AcrName 'acr' -SubscriptionId 'sub' -TemplatesFollowChannel 6>$null
        $r.Code | Should -Be 1
        $f = @(Get-SIUpdaterFailures)
        $f.Count | Should -Be 1
        $f[0].Step | Should -Be 'roll'
        $f[0].Text | Should -Match 'imageType'
    }
    It 'the engine roll: a first warning that only says the update goes on is not named as why it failed; only the build pool recorded = the roll is still reported' {
        $root = Join-Path $TestDrive 'rel2'; New-Item -ItemType Directory -Force -Path (Join-Path $root 'setup') | Out-Null
        Mock Start-SIUpdaterPrebuilds { }
        $go = { param($Body) $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]
            Set-Content -LiteralPath (Join-Path $root 'setup\Invoke-SIContainerUpdate.ps1') -Encoding ascii -Value ("param([switch]`$Apply, `$ResourceGroupName, `$AcrName, `$SubscriptionId)`n`$global:SI_UpdateStage = '3. ROLL (all jobs at once)'`n" + $Body + "`n`$global:LASTEXITCODE = 1")
            $null = Invoke-SIUpdaterRoll -SIRoot $root -ResourceGroup 'rg' -AcrName 'acr' -SubscriptionId 'sub' -TemplatesFollowChannel 6>$null; , @(Get-SIUpdaterFailures) }
        $f = & $go "`$global:SI_UpdateFirstWarn = 'private registry: not checked (HTTP 503) -- the update goes on; the next update tries again.'"
        $f.Count | Should -Be 1; $f[0].Step | Should -Be 'roll'; $f[0].Text | Should -Match 'ended with exit code 1'; $f[0].Text | Should -Not -Match 'private registry'
        $f = & $go "`$global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object]; `$global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'build-pool'; Code = ''; Text = 'not back at 0' })"
        @($f | ForEach-Object Step) | Should -Be @('build-pool', 'roll')
        # a job the release recorded as failed (its list made exactly as setup/Invoke-SIContainerUpdate.ps1 makes it) is reported as it is
        $f = & $go "`$global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object]; `$global:SI_UpdateFailures.Add([pscustomobject]@{ Step = 'roll'; Code = 'si-upd-0803'; Text = 'caj-si-flow: HTTP 400' })"
        $f.Count | Should -Be 1; $f[0].Code | Should -Be 'si-upd-0803'; $f[0].Text | Should -Be 'caj-si-flow: HTTP 400'
        $global:SI_UpdateFailures = $null
    }
    It 'reports: what failed goes first -- warnings never push it out of the five sent; a failed run with only warnings says so itself' {
        $sent = New-Object System.Collections.Generic.List[object]
        $send = { param($Step, $Text) $sent.Add("$Step|$Text"); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure()
        foreach ($i in 1..6) { Add-SIUpdaterFailure -Step 'updater-wake' -Text "w$i" }
        Add-SIUpdaterFailure -Step 'roll' -Text 'the roll'
        $null = Send-SIUpdaterFailureReports -ExitCode 1 -On $true -Send $send
        $sent.Count | Should -Be 1 -Because '#1735: one update run is one report'; $sent[0] | Should -Be 'roll|the roll'
        $sent.Clear(); $global:SI_UpdaterFailures.Clear(); Add-SIUpdaterFailure -Step 'post-roll' -Text 'pending' -Code 'si-upd-0814'
        $null = Send-SIUpdaterFailureReports -ExitCode 1 -On $true -Send $send
        $sent.Count | Should -Be 1; $sent[0] | Should -Match 'ended with exit code 1'
    }
    It 'reports: ONE for the run, whatever it recorded (the same twice = once); switched off = none' {
        $sent = New-Object System.Collections.Generic.List[object]
        $send = { param($Step, $Text) $sent.Add("$Step|$Text"); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure()
        Add-SIUpdaterFailure -Step 'database' -Text 'a'; Add-SIUpdaterFailure -Step 'database' -Text 'a'; Add-SIUpdaterFailure -Step 'claim' -Text 'b'
        $r = @(Send-SIUpdaterFailureReports -ExitCode 1 -On $true -Send $send)
        $r.Count | Should -Be 1; $sent.Count | Should -Be 1
        $sent[0] | Should -Be 'database|a'
        foreach ($i in 1..8) { Add-SIUpdaterFailure -Step 'roll' -Text "r$i" }
        $sent.Clear(); $null = Send-SIUpdaterFailureReports -ExitCode 1 -On $true -Send $send
        $sent.Count | Should -Be 1
        $sent.Clear(); $null = Send-SIUpdaterFailureReports -ExitCode 1 -On $false -Send $send
        $sent.Count | Should -Be 0
    }
    It 'a non-zero exit with nothing recorded is ONE report, in the step the run was in; a clean run sends nothing' {
        $sent = New-Object System.Collections.Generic.List[object]
        $send = { param($Step, $Text) $sent.Add($Step); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure()
        @(Send-SIUpdaterFailureReports -ExitCode 0 -On $true -Send $send).Count | Should -Be 0
        $global:SI_UpdaterStep = 'signin'
        $r = @(Send-SIUpdaterFailureReports -ExitCode 1 -On $true -Send $send)
        $r.Count | Should -Be 1
        $r[0].Step | Should -Be 'signin'
    }
    It 'Invoke-SIUpdaterFailureReport: the setting SI_Telemetry_Enabled off sends nothing (the job''s variable is never read); on, the install key is read only then' {
        $sent = New-Object System.Collections.Generic.List[object]; $reads = @{ N = 0 }
        $send = { param($Step, $Text) $sent.Add($Step); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure()
        $read = { $reads.N++; 'inv-TESTKEY-0123456789' }.GetNewClosure()
        Add-SIUpdaterFailure -Step 'download' -Text 'code REFUSED: sha256 mismatch'
        $keep = $global:SI_UpdaterSettings
        try {
            $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = @{ SI_Telemetry_Enabled = $false }; Secrets = @{}; Error = '' }
            $null = Invoke-SIUpdaterFailureReport -ExitCode 1 -Env @{} -ReadKey $read -Send $send
            $sent.Count | Should -Be 0; $reads.N | Should -Be 0
            $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = @{}; Secrets = @{}; Error = '' }
            $null = Invoke-SIUpdaterFailureReport -ExitCode 1 -Env @{ SI_TELEMETRY_ENABLED = 'false' } -ReadKey $read -Send $send
            $sent.Count | Should -Be 1 -Because 'the job''s SI_TELEMETRY_ENABLED is never read'; $reads.N | Should -Be 1
        } finally { $global:SI_UpdaterSettings = $keep }
    }
    It 'WIRING: the release''s update script leaves its stage and first warning; the updater reports at the end of every run' {
        $cu = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1')
        $cu | Should -Match 'function Step\(\[string\]\$m\) \{ \$global:SI_UpdateStage = \$m'
        $cu | Should -Match 'function Warn\(\[string\]\$m\) \{ if \(-not "\$global:SI_UpdateFirstWarn"\.Trim\(\)\) \{ \$global:SI_UpdateFirstWarn = \$m \}'
        $su = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1')
        # the report is sent BEFORE the run exits (a few lines may sit between, e.g. the end of the update's sign of life and
        # the end-of-output flush)
        $su | Should -Match '\$null = Invoke-SIUpdaterFailureReport -ExitCode \$rc -StartedAt \$updStarted(?:\r?\n[^\r\n]*){0,10}?\r?\n\s*exit \$rc'
        $su | Should -Match "Add-SIUpdaterFailureIf 'licence' \`$lf"
        $df = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'container\updater\Dockerfile')
        $df | Should -Match 'COPY container/updater/_shared/ \./_shared/'
        $df | Should -Match 'COPY engine/_shared/ /si/engine/_shared/'
        # #521: the install key for an identified report is read over REST (the Key Vault data plane), never with az
        $su | Should -Match "Get-SIKeyVaultSecretValue -VaultName \(& \`$get 'SI_UPDATER_KEY_VAULT'\) -Name 'SI-Invardia-InstallKey'"
    }
}
Describe 'Invardia fix requests 922d624b / 2f73f655: the updater''s WARNINGS reach Invardia as warnings, with their code' {
    BeforeEach {
        $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]; $global:SI_UpdaterStep = ''
        $global:SI_TelemetryHalted = $false; $global:SI_Telemetry_Enabled = $null
    }
    It 'si-upd-0814 (post-roll) and si-upd-0816 (updater-wake) in a run that ended 0: ONE record, Outcome warning, the code in front of the text, on the record, and both codes in Reports[]' {
        Add-SIUpdaterFailure -Step 'post-roll' -Text 'the post-roll database setup is still pending (a pipeline run)' -Code 'si-upd-0814'
        Add-SIUpdaterFailure -Step 'updater-wake' -Text 'the check of the update queues could not be completed (HTTP 503)' -Code 'si-upd-0816'
        $c = New-Capture
        $r = @(Send-SIUpdaterFailureReports -ExitCode 0 -On $true -InstallKey 'inv-TESTKEY-0123456789' -Context $script:Id -Transport $c.Transport)
        $r.Count | Should -Be 1
        $c.List.Count | Should -Be 1
        $pr = @($c.List | Where-Object { $_.FailedStep -eq 'post-roll' })[0]
        $pr.Outcome | Should -Be 'warning' -Because 'a warning record is never a failed update (ExitReason success-partial)'
        $pr.ErrorText | Should -Match '^si-upd-0814: the post-roll database setup'
        $pr.Code | Should -Be 'si-upd-0814'
        @($pr.Reports | ForEach-Object Code) | Should -Contain 'si-upd-0814'
        @($pr.Reports | ForEach-Object Code) | Should -Contain 'si-upd-0816'
        @($pr.Reports | Where-Object Code -eq 'si-upd-0816')[0].Report | Should -Be 'updater-updater-wake'
    }
    It 'a text that already names its code is not prefixed twice' {
        Add-SIUpdaterFailure -Step 'post-roll' -Text 'si-upd-0814: still pending' -Code 'si-upd-0814'
        $c = New-Capture
        $null = Send-SIUpdaterFailureReports -ExitCode 0 -On $true -InstallKey 'inv-TESTKEY-0123456789' -Context $script:Id -Transport $c.Transport
        $c.List[0].ErrorText | Should -Be 'si-upd-0814: still pending'
    }
    It 'a si-upd-0803 roll failure stays a FAILURE (Outcome failed, ExitReason error), with its code on the record' {
        Add-SIUpdaterFailure -Step 'roll' -Text 'si-upd-0803: 2 of 22 job(s) not rolled' -Code 'si-upd-0803'
        Add-SIUpdaterFailure -Step 'post-roll' -Text 'pending' -Code 'si-upd-0814'
        $c = New-Capture
        $null = Send-SIUpdaterFailureReports -ExitCode 1 -On $true -InstallKey 'inv-TESTKEY-0123456789' -Context $script:Id -Transport $c.Transport
        $roll = @($c.List | Where-Object { $_.FailedStep -eq 'roll' })[0]
        $roll.Outcome | Should -Be 'failed'
        $roll.Code | Should -Be 'si-upd-0803'
        $c.List.Count | Should -Be 1
        @($roll.Reports | ForEach-Object Code) | Should -Be @('si-upd-0803', 'si-upd-0814') -Because 'the pending item rides along, it is never a failure of its own'
    }
    It 'Send-SITelemetryFailure puts -Code on the record itself (Code), as a report''s head code is' {
        $c = New-Capture
        $null = Send-SITelemetryFailure -Job updater -Step 'post-roll' -ErrorMessage 'x' -Code 'si-upd-0814' -Partial -Context $script:Id -Transport $c.Transport
        $c.List[0].Code | Should -Be 'si-upd-0814'
        $c.List[0].Outcome | Should -Be 'warning'
        $c2 = New-Capture
        $null = Send-SITelemetryFailure -Job updater -Step 'roll' -ErrorMessage 'x' -Context $script:Id -Transport $c2.Transport
        $c2.List[0].PSObject.Properties['Code'] | Should -BeNullOrEmpty -Because 'no code known = none made up'
    }
    It 'si-upd-0811 is ONLY a proven finding of the queue check; "not checked" stays the info line + si-upd-0816' {
        $wl = Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterWakeSetup.ps1'
        . $wl
        $script:WkAns = $null
        Mock Invoke-SIUpdaterWakeConverge { $script:WkAns }
        $script:Rec = [System.Collections.Generic.List[string]]::new()
        Mock Add-SIUpdaterFailureIf { $script:Rec.Add(('{0}|{1}' -f $Step, $Code)) }
        $q = @((Get-SIUpdaterWakeSetupContract).Queues)
        # not checked: nothing proven
        $script:WkAns = [pscustomobject]@{ State = 'on'; Ready = $q; Findings = @(); Unchecked = @('the roles of the account could not be read (HTTP 503)'); Drift = @(); Declined = ''
                                           Lines = @([pscustomobject]@{ Level = 'info'; Text = 'updater wake: the roles could not be read -- not checked' }) }
        $null = Invoke-SIUpdaterWakeStep -SubscriptionId 's' -ResourceGroup 'rg' -Arm { param($m, $p, $b) $null } -Lib $wl -Sleep { param($s) }
        @($script:Rec | Where-Object { $_ -like '*|si-upd-0811' }).Count | Should -Be 0 -Because 'a check not completed is never a security finding'
        @($script:Rec | Where-Object { $_ -eq 'updater-wake|si-upd-0816' }).Count | Should -Be 1
        # a proven finding: si-upd-0811
        $script:Rec.Clear()
        $script:WkAns = [pscustomobject]@{ State = 'on'; Ready = $q; Findings = @('the engine holds Storage Queue Data Contributor on si-wake-updater'); Unchecked = @(); Drift = @(); Declined = ''; Lines = @() }
        $null = Invoke-SIUpdaterWakeStep -SubscriptionId 's' -ResourceGroup 'rg' -Arm { param($m, $p, $b) $null } -Lib $wl -Sleep { param($s) }
        @($script:Rec | Where-Object { $_ -eq 'updater-wake|si-upd-0811' }).Count | Should -Be 1
        @($script:Rec | Where-Object { $_ -like '*|si-upd-0816' }).Count | Should -Be 0
        # and in the code: the only place that raises the finding code is the Findings line
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        @([regex]::Matches($u, '\$wc\.FindingCode')).Count | Should -Be 1
        $u | Should -Match ([regex]::Escape('if (@($r.Findings).Count) { Add-SIUpdaterFailureIf ''updater-wake'''))
    }
}
Describe '#1735 one update run: one report, the right outcome, and an ok when it ended well' {
    BeforeAll { . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRunTrack.ps1'); . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1'); . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1') }
    BeforeEach {
        $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]; $global:SI_UpdaterStep = ''; $global:SI_UpdaterEngineVersion = '3.1.106'
        $global:SI_TelemetryHalted = $false; $global:SI_Telemetry_Enabled = $null
        if (Get-Command -Name Initialize-SIUpdaterRunFacts -ErrorAction SilentlyContinue) { Initialize-SIUpdaterRunFacts } else { $global:SI_UpdaterStepsSeen = New-Object System.Collections.Generic.List[string] }
        $script:Row = @{ V = '' }
        $script:Mem = @{ Read = { $script:Row.V }; Write = { param($Value) $script:Row.V = $Value } }
        $script:At = [datetime]::SpecifyKind([datetime]'2026-12-19T18:40:00', 'Utc')
        function script:Report([int]$Exit = 0, [string]$Mode = '', [datetime]$At = $script:At, [switch]$Off, [scriptblock]$Transport) {
            $c = New-Capture
            # (only the parameters the code under test has, so the same test says what older code sends)
            $a = @{ ExitCode = $Exit; On = (-not $Off); Mode = $Mode; Memory = $script:Mem; NowUtc = $At; InstallKey = 'inv-TESTKEY-0123456789'; Context = $script:Id; StartedAt = $At.AddMinutes(-20); Transport = $(if ($Transport) { $Transport } else { $c.Transport }) }
            $has = (Get-Command -Name Send-SIUpdaterFailureReports).Parameters; foreach ($k in @($a.Keys)) { if (-not $has.ContainsKey($k)) { $a.Remove($k) } }
            $null = Send-SIUpdaterFailureReports @a
            $c.List.ToArray()
        }
        function script:Ended([string]$Applied = '', [string[]]$Steps = @()) { $global:SI_UpdaterApplied = $Applied; $global:SI_UpdaterCompleted = $true; foreach ($s in $Steps) { $global:SI_UpdaterStepsSeen.Add($s) } }
    }
    AfterAll { if (Get-Command -Name Initialize-SIUpdaterRunFacts -ErrorAction SilentlyContinue) { Initialize-SIUpdaterRunFacts }; $global:SI_UpdaterFailures = $null; $global:SI_UpdaterEngineVersion = ''; $global:SI_UpdaterStep = '' }

    It 'an update that ended well: ONE ok record of job si-updater, its steps, no failed step, no error' {
        Ended -Applied '3.1.106' -Steps 'signin', 'manifest', 'post-roll'
        $l = @(Report)
        $l.Count | Should -Be 1
        $l[0].Kind | Should -Be 'run'; $l[0].Job | Should -Be 'si-updater'; $l[0].Outcome | Should -Be 'ok'
        foreach ($s in 'signin', 'manifest', 'download', 'database', 'build', 'roll', 'restore', 'post-roll', 'run') { $l[0].StepsOk | Should -Contain $s }
        $l[0].EndedUtc | Should -Match '^2026-12-19T18:40:00'
        "$($l[0].FailedStep)$($l[0].ErrorClass)$($l[0].ErrorText)" | Should -Be ''
    }
    It 'none for: nothing to do, the 15-minute check, an apply-settings run, a run that did not reach its end, telemetry switched off' {
        Ended -Steps 'manifest'; @(Report).Count | Should -Be 0 -Because 'nothing was installed and nothing is open'
        Ended -Applied '3.1.106'; @(Report -Mode 'image-check').Count | Should -Be 0
        @(Report -Mode 'apply-settings').Count | Should -Be 0
        @(Report -Off).Count | Should -Be 0
        $global:SI_UpdaterCompleted = $false; @(Report).Count | Should -Be 0
    }
    It 'exit 0 is never a failed update, whatever was recorded: one warning (<Step>)' -ForEach @(
        @{ Step = 'web-rights'; Text = 'the identity is shared' }, @{ Step = 'identity-names'; Text = 'a name could not be recorded' }, @{ Step = 'secret-handover'; Text = 'x' }, @{ Step = 'web-keyring'; Text = 'x' },
        @{ Step = 'licence'; Text = 'licence request refused: no' }, @{ Step = 'settings'; Text = 'the image update tags of caj-si-ptc' }, @{ Step = 'roll'; Text = 'an odd one' }) {
        Add-SIUpdaterFailure -Step $Step -Text $Text
        $l = @(Report)
        $l.Count | Should -Be 1; $l[0].Outcome | Should -Be 'warning'; $l[0].FailedStep | Should -Be $Step
    }
    It 'an older version not installed (si-upd-0809 / 0810) is a hold: Outcome held' {
        foreach ($c in 'si-upd-0809', 'si-upd-0810') {
            $global:SI_UpdaterFailures.Clear(); Add-SIUpdaterFailure -Step 'manifest' -Text 'an older version was not installed' -Code $c
            $l = @(Report); $l[0].Outcome | Should -Be 'held'; $l[0].Code | Should -Be $c
        }
        # beside another finding the run is a warning, and the hold is an item of it
        Add-SIUpdaterFailure -Step 'updater-wake' -Text 'the check could not be completed' -Code 'si-upd-0816'
        $l = @(Report); $l[0].Outcome | Should -Be 'warning'; $l[0].Code | Should -Be 'si-upd-0816'; @($l[0].Reports | ForEach-Object Code) | Should -Contain 'si-upd-0810'
    }
    It 'a run that failed stays failed, also when it recorded only customer actions or warnings' {
        Add-SIUpdaterCustomerAction -Step 'secret-handover' -Text 'the key is not ready' -Class 'kv-403'
        $global:SI_UpdaterStep = 'verify'
        $l = @(Report -Exit 1)
        $l.Count | Should -Be 1; $l[0].Outcome | Should -Be 'failed'; $l[0].FailedStep | Should -Be 'verify'; $l[0].ErrorText | Should -Match 'ended with exit code 1'
    }
    It 'several findings: one record; a finding without a code goes into the text; the main failure is the one that explains the run' {
        Add-SIUpdaterFailure -Step 'licence' -Text 'licence request refused: no'
        Add-SIUpdaterFailure -Step 'roll' -Text 'si-upd-0803: 2 of 22 job(s) not rolled' -Code 'si-upd-0803'
        Add-SIUpdaterFailure -Step 'restore' -Text 'si-upd-0804: caj-si-a could not be put back' -Code 'si-upd-0804'
        $l = @(Report -Exit 1)
        $l.Count | Should -Be 1; $l[0].FailedStep | Should -Be 'roll'; $l[0].Code | Should -Be 'si-upd-0803'
        @($l[0].Reports | ForEach-Object Code) | Should -Be @('si-upd-0803', 'si-upd-0804')
        $l[0].ErrorText | Should -Match 'Also in this run: licence: licence request refused'
    }
    It 'a main failure WITHOUT an item never borrows the code of another finding' {
        Mock Test-SIRunGenericCodesOn { $false }
        Add-SIUpdaterFailure -Step 'download' -Text 'the archive does not match'
        Add-SIUpdaterFailure -Step 'post-roll' -Text 'si-upd-0814: still pending' -Code 'si-upd-0814'
        $l = @(Report -Exit 1)
        $l[0].Outcome | Should -Be 'failed'; $l[0].FailedStep | Should -Be 'download'
        ($l[0] | ConvertTo-Json -Depth 6) | Should -Not -Match 'si-upd-0814'
        $l[0].ErrorText | Should -Match 'Also in this run: post-roll: still pending'
    }
    It 'warnings in an update that ended well: the warning first, then the ok WITHOUT the steps that warned, the same end time' {
        Ended -Applied '3.1.106' -Steps 'signin', 'post-roll', 'updater-wake'
        Add-SIUpdaterFailure -Step 'post-roll' -Text 'still pending' -Code 'si-upd-0814'
        $l = @(Report)
        @($l | ForEach-Object Outcome) | Should -Be @('warning', 'ok')
        $l[1].StepsOk | Should -Not -Contain 'post-roll'; $l[1].StepsOk | Should -Contain 'roll'
        $l[0].EndedUtc | Should -Be $l[1].EndedUtc
        # a fault that stands but was not said again in this run keeps its step out too
        $global:SI_UpdaterFailures.Clear(); Add-SIUpdaterStanding -Step 'updater-wake'
        @(Report)[0].StepsOk | Should -Not -Contain 'updater-wake'
    }
    It 'a failed run is closed by the next run that ended well, also one with nothing to install; then nothing more is sent' {
        Add-SIUpdaterFailure -Step 'licence' -Text 'refused'
        Add-SIUpdaterFailure -Step 'roll' -Text 'x'
        @(Report -Exit 1)[0].Outcome | Should -Be 'failed'
        $global:SI_UpdaterFailures.Clear(); Initialize-SIUpdaterRunFacts; Ended -Steps 'manifest', 'licence'
        $l = @(Report -At $script:At.AddDays(1))
        $l.Count | Should -Be 1; $l[0].Outcome | Should -Be 'ok'; $l[0].StepsOk | Should -Contain 'licence'
        $l[0].StepsOk | Should -Not -Contain 'roll' -Because 'this run installed nothing'
        @(Report -At $script:At.AddDays(2)).Count | Should -Be 0
    }
    It 'an ok that was not taken is sent by the next run that ended well' {
        Ended -Applied '3.1.106'
        $null = Report -Transport { param($Record, $Endpoint, $AccessCode, $TimeoutSec) [pscustomobject]@{ Status = 'failed'; Reason = 'HTTP 503' } }
        $global:SI_TelemetryHalted = $false; Initialize-SIUpdaterRunFacts; Ended
        $l = @(Report -At $script:At.AddDays(1)); $l.Count | Should -Be 1; $l[0].Outcome | Should -Be 'ok'
    }
    It 'the release is installed and a later step did not finish: a warning that says so; an older revision that still answers stays failed' {
        $global:SI_UpdaterApplied = '3.1.106'; Add-SIUpdaterFailure -Step 'post-roll' -Text 'the web app did not become healthy'
        $l = @(Report -Exit 1)
        $l.Count | Should -Be 1; $l[0].Outcome | Should -Be 'warning'; $l[0].ErrorText | Should -Match 'the release is installed; the step post-roll did not finish'
        $global:SI_UpdaterNotProven = $true
        @(Report -Exit 1)[0].Outcome | Should -Be 'failed'
    }
    It 'installed, and nobody checked that only the new version answers: the report, the tracked run and the heartbeat all SAY so; checked = not a word of it' {
        $said = 'it was not checked that only the new version answers -- the next update run checks it'
        $track = { $script:Ev = New-Object System.Collections.Generic.List[string]; Reset-SIUpdateTrack
            $null = Start-SIUpdateTrack -On $true -InstallKey 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz0123' -BaseUrl 'https://invardia.com' -Ring 2 -FromVersion '3.1.105' -ToVersion '3.1.106' -Transport { param($Uri, $Headers, $Body)
                if ($Uri -like '*/runs') { return [pscustomobject]@{ Status = 201; Body = ('{"runId":"r","token":"it-' + ('a' * 43) + '","eventsUrl":"https://invardia.com/api/install/events"}') } }; $script:Ev.Add([string]($Body | ConvertFrom-Json).message); [pscustomobject]@{ Status = 202; Body = '' } }
            $null = Stop-SIUpdateTrack -ExitCode 1 -Failures @(Get-SIUpdaterFailures); Reset-SIUpdateTrack; $script:Ev[$script:Ev.Count - 1] }
        $beat = { param($u) Get-SIHeartbeatUpdateReason -NowUtc $script:At -Rows @([pscustomobject]@{ K = 'state'; Name = 'UpdateState'; Txt = ('{"code":{"version":"3.1.106","action":"update","unfinished":"' + $u + '"}}') }) }
        $global:SI_UpdaterApplied = '3.1.106'; Add-SIUpdaterFailure -Step 'post-roll' -Text 'the web app did not become healthy'
        @(Report -Exit 1)[0].ErrorText | Should -Match ([regex]::Escape($said)); & $track | Should -Match ([regex]::Escape($said))
        $h = & $beat 'post-roll+unchecked'; $h | Should -Match ([regex]::Escape($said)); $h.Length | Should -BeLessOrEqual 200
        $global:SI_UpdaterRevisionsChecked = $true
        @(Report -Exit 1)[0].ErrorText | Should -Not -Match 'not checked'; & $track | Should -Not -Match 'not checked'; & $beat 'post-roll' | Should -Not -Match 'not checked'
    }
    It 'the 15-minute check: a lasting fault once per 22 hours, the first time at once, another cause at once, gone for an hour and back = new' {
        $check = { param($min, $text = 'the job caj-si-ptc answered HTTP 503 at 0', $exit = 0) $global:SI_TelemetryHalted = $false; $global:SI_UpdaterFailures.Clear(); Add-SIUpdaterFailure -Step 'settings' -Text $text; @(Report -Exit $exit -Mode 'image-check' -At $script:At.AddMinutes($min)).Count }
        & $check 0 | Should -Be 1
        $sent = 0; foreach ($i in 1..87) { $sent += (& $check (15 * $i) ('the job caj-si-ptc answered HTTP 503 at {0}' -f $i)) }
        $sent | Should -Be 0 -Because 'the same cause, only its time differs (21 h 45 min)'
        & $check (22 * 60) | Should -Be 1
        & $check (22 * 60 + 15) 'another fault' | Should -Be 1
        & $check (22 * 60 + 30) 'another fault' 1 | Should -Be 1 -Because 'the same fault now fails the check'
        & $check (22 * 60 + 45) 'another fault' 1 | Should -Be 0
        & $check (22 * 60 + 45 + 75) 'another fault' 1 | Should -Be 1 -Because 'it was gone for more than an hour'
        $script:Row.V.Length | Should -BeLessOrEqual 400
    }
    It 'a nightly run always says what it found, also when a check said it an hour ago' {
        Add-SIUpdaterFailure -Step 'settings' -Text 'x'
        @(Report -Mode 'image-check').Count | Should -Be 1
        @(Report -At $script:At.AddMinutes(30)).Count | Should -Be 1
    }
    It 'what is kept: the updater''s own row; without the database the check keeps its causes in a tag of the updater job (at most 256 characters)' {
        $m = Get-SIUpdaterReportMemory -Store ([pscustomobject]@{ Invoke = { param($q, $p, $mode) if ($mode -eq 'reader') { [pscustomobject]@{ Value = '1;roll;' } } else { $script:Wrote = $p } } })
        & $m.Read | Should -Be '1;roll;'; $null = & $m.Write '0;;'; $script:Wrote.Name | Should -Be 'UpdaterReport'; $script:Wrote.Value | Should -Be '0;;'
        $e = @{ SI_UPDATER_SUBSCRIPTION_ID = 's'; SI_UPDATER_RESOURCE_GROUP = 'rg' }; $script:TagSet = $null
        $t = Get-SIUpdaterReportMemory -Store $null -Mode 'image-check' -Env $e -Arm { param($Path) [pscustomobject]@{ tags = [pscustomobject]@{ 'si-updater-report' = '0;;0123abcd:5:6' } } } -SetTags { param($Id, $Tags) $script:TagSet = @($Id, $Tags) }
        & $t.Read | Should -Be '0;;0123abcd:5:6'; $null = & $t.Write 'v'; $script:TagSet[0] | Should -Match '/jobs/caj-si-updater$'; $script:TagSet[1]['si-updater-report'] | Should -Be 'v'
        Get-SIUpdaterReportMemory -Store $null -Mode '' -Env $e -Arm { } | Should -BeNullOrEmpty
        $big = ConvertFrom-SIUpdaterReportMemory ''; foreach ($i in 1..30) { $big.Causes[('{0:x8}' -f $i)] = [pscustomobject]@{ Said = 5000000 + $i; Seen = 5000000 + $i }; $big.Steps.Add("step-with-a-name-$i") }; $big.Failed = $true
        (ConvertTo-SIUpdaterReportMemory -Memory $big).Length | Should -BeLessOrEqual 400; (ConvertTo-SIUpdaterReportMemory -Memory $big -CausesOnly).Length | Should -BeLessOrEqual 256
        (ConvertFrom-SIUpdaterReportMemory 'garbage;x').Failed | Should -BeFalse
    }
}

Describe '#1735 a pipeline run that was stopped from outside, and a wake-up that cannot run' {
    BeforeAll { . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1') }
    BeforeEach { $global:SI_TelemetryHalted = $false; $global:SI_Telemetry_Enabled = $null }
    It 'the stopped step is named; a run that was only cancelled, or that failed by itself, has none' {
        $step = { param($j, $s, $c) [pscustomobject]@{ Job = $j; State = $s; ErrorClass = $c } }
        $run = { param($steps) [pscustomobject]@{ State = 'Failed'; Steps = @($steps) } }
        Get-SIJobFlowStoppedStep -State (& $run @(& $step 'asset-datasync' 'Interrupted' 'stopped')) | Should -Be 'asset-datasync'
        Get-SIJobFlowStoppedStep -State (& $run @(& $step 'asset-datasync' 'Interrupted' 'cancelled')) | Should -Be ''
        Get-SIJobFlowStoppedStep -State (& $run @((& $step 'asset-datasync' 'Interrupted' 'stopped'), (& $step 'identity' 'Failed' 'job-failed'))) | Should -Be ''
    }
    It 'the report: #1743 (1) ended-unknown -- failed with si-flow-1224 as its code and item, the run''s own end, no heartbeat' {
        $c = New-Capture
        $r = Send-SITelemetryStoppedRun -RunContext ([pscustomobject]@{ StartedAt = [datetime]::SpecifyKind([datetime]'2026-12-19T01:00:00', 'Utc'); StepsOk = @('identity') }) -Step 'asset-datasync' -RunId 'run-9' -EndedUtc ([datetime]::SpecifyKind([datetime]'2026-12-19T03:00:00', 'Utc')) -Context $script:Id -Transport $c.Transport
        $r.Status | Should -Be 'ok'; $c.List.Count | Should -Be 1
        $w = $c.List[0]; $w.Job | Should -Be 'si-flow'; $w.Outcome | Should -Be 'failed'; $w.ErrorClass | Should -Be 'ended-unknown'; $w.Code | Should -Be 'si-flow-1224'; $w.FailedStep | Should -Be 'asset-datasync'
        $w.ErrorText | Should -Match '^si-flow-1224: the pipeline run run-9 ended because'; $w.EndedUtc | Should -Match '^2026-12-19T03:00:00'
        @($w.Reports | ForEach-Object Code) | Should -Contain 'si-flow-1224'
        $e = @(Get-Content -Raw (Join-Path $script:SIRoot 'data-model\errors.locked.json') | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object code -eq 'si-flow-1224')
        $e.Count | Should -Be 1; $e[0].opensTicket | Should -BeTrue; $e[0].causeClass | Should -Be 'ended-unknown'; $e[0].customerText | Should -Match 'does not continue by itself'
    }
    It 'a wake-up that cannot run: once per cause per 22 hours from the database' {
        $script:Wk = ''
        $inv = { param($q, $p, $mode) if ($mode -eq 'reader') { [pscustomobject]@{ Value = $script:Wk } } else { $script:Wk = [string]$p.Value } }
        $t0 = [datetime]::SpecifyKind([datetime]'2026-12-19T06:00:00', 'Utc')
        $due = { param($min, $text = 'cannot open the definition (try 4)') (Test-SIFlowWakeFailureDue -Invoke $inv -Text $text -NowUtc $t0.AddMinutes($min)) }
        (& $due 0).Due | Should -BeTrue; (& $due 0 'other').Due | Should -BeTrue
        $n = 0; foreach ($i in 1..263) { if ((& $due (5 * $i) "cannot open the definition (try $i)").Due) { $n++ } }; $n | Should -Be 0
        (& $due (22 * 60)).Due | Should -BeTrue
        (& $due (22 * 60 + 65)).Due | Should -BeTrue -Because 'gone for more than an hour, and back'
    }
    It 'without the database the previous execution decides; neither readable = sent' {
        $t0 = [datetime]::SpecifyKind([datetime]'2026-12-19T06:00:00', 'Utc')
        $ex = { param($status, $min) $s = $t0.AddMinutes(-$min).ToString('o'); $me = $t0.ToString('o'); { @([pscustomobject]@{ name = 'me'; properties = [pscustomobject]@{ startTime = $me; status = 'Running' } }, [pscustomobject]@{ name = 'before'; properties = [pscustomobject]@{ startTime = $s; status = $status } }) }.GetNewClosure() }
        $bad = { param($q, $p, $mode) throw 'the database does not answer' }
        $a = Test-SIFlowWakeFailureDue -Invoke $bad -Executions (& $ex 'Succeeded' 5) -Self 'me' -Text 'x' -NowUtc $t0; $a.Due | Should -BeTrue; $a.Via | Should -Be 'executions'
        (Test-SIFlowWakeFailureDue -Invoke $bad -Executions (& $ex 'Failed' 5) -Self 'me' -Text 'x' -NowUtc $t0).Due | Should -BeFalse
        $b = Test-SIFlowWakeFailureDue -Invoke $null -Executions { throw 'HTTP 403' } -Text 'x' -NowUtc $t0; $b.Due | Should -BeTrue; $b.Via | Should -Be 'unknown'
    }
    It 'WIRING: the runner sends both -- the stopped run after its own record, a repeated wake-up failure without telemetry' {
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $f | Should -Match 'Send-SITelemetryStoppedRun -RunContext \$pipeCtx -Step \$pipeStopped'
        $f | Should -Match '(?s)if \(-not \$wake\.RunStarted\) \{.{0,1500}Test-SIFlowWakeFailureDue.{0,1200}\$wakeSaid\.NoTelemetry = \$true'
        $f | Should -Match 'Send-SIRunHealthRow -RunContext \$failCtx -Phase End -ExitReason ''error'' -ErrorMessage \$_\.Exception\.Message @wakeSaid'
    }
}
