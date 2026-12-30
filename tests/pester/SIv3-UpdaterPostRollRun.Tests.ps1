#Requires -Version 5.1
<#
    #1262 -- AN UPDATER-SIDE CHANGE ACTS WITHIN ITS OWN UPDATE (the post-roll run).
    The update to a release is carried out by the OLD updater image; the updater moves its own job onto the release's image
    during that run, and the running execution finishes on its old image -- so the post-roll steps (the web app steps, the
    built-in sign-in incl. the MCP standard and the key-ring move; the AI settings) ran in the release's code only on the
    NEXT update. Now an update that moved the updater starts the updater job ONCE more with SI_UPDATER_MODE = post-roll,
    and that run (on the new image) runs the post-roll steps in the release's own code.

    What these tests keep true:
      * the full update and the image-only update both start the post-roll run when the updater moved itself ('rolled'),
        and only then (current / failed / off = no run);
      * the start body carries SI_UPDATER_MODE = post-roll (the image and every other setting of the job kept);
      * the post-roll run (the REAL Start-SIUpdater.ps1 path, Invoke-SIUpdater): runs the AI settings step and the post-roll
        steps (the web app steps, then the built-in sign-in, with -Rc 0) -- and reads no manifest, asks for no licence,
        rolls no image and never starts another run (bounded); it waits for the update that started it, as the second
        update does, and never stops anything;
      * the chain: a post-roll change of release N acts within release N's own update.
    Offline, fakes only; PS 5.1 and 7.
#>

BeforeAll {
    $global:SI_InstallNames = [pscustomobject]@{ acr = 'acrsi' }   # DATA-SI3-043: the registry is the install record's (the job's SI_UPDATER_ACR is never read)
    $env:SI_Setup_NewInstallNames = 'false'
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:PrevBase = $env:SI_UPDATER_INVARDIA_BASE_URL
    $script:TestBase = 'https://invardia.test'
    $env:SI_UPDATER_INVARDIA_BASE_URL = $script:TestBase
    # DATA-SI3-B011: the address is the setting SI_InvardiaUpdate_BaseUrl (the updater reads settings only) -- the tests' one seam
    $global:SI_InvardiaUpdate_BaseUrl = $script:TestBase; $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = @{ SI_InvardiaUpdate_BaseUrl = $script:TestBase }; Secrets = @{}; Error = '' }
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    Mock Get-SIUpdaterRegistryProblem { '' }   # 3.1.115 review B-S1: the run's check of the record's registry in its own resource group (its own test: SIv3-InstallTopology)
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRunGate.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaUpdate.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdaterStart.ps1')
    Mock Invoke-WebRequest { throw 'no network in tests' }
    Mock Invoke-RestMethod { throw 'no network in tests' }

    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-11-15T10:00:00', 'Utc')
    # ---- Invardia's side, offline: a TEST signing key (made per run), a signed code manifest, a release archive ----
    $script:Key = 'inv-test-' + [guid]::NewGuid().ToString('N')
    $script:Tenant = '11111111-2222-3333-4444-555555555555'
    function script:ConvertTo-B64Url([byte[]]$Bytes) { [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $script:Rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $pub = $script:Rsa.ExportParameters($false)
    $script:Trusted = @(ConvertFrom-SIInvardiaKeyEntry -Entry ([pscustomobject]@{ keyId = 'test-update-key-1'; jwk = [pscustomobject]@{ kty = 'RSA'; n = (ConvertTo-B64Url $pub.Modulus); e = (ConvertTo-B64Url $pub.Exponent) } }))
    $script:Marker = Join-Path ([IO.Path]::GetTempPath()) ('si-postroll-marker-' + [guid]::NewGuid().ToString('N') + '.txt')
    function script:New-CodeZip([string]$Version) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $src = Join-Path ([IO.Path]::GetTempPath()) ('si-postroll-src-' + [guid]::NewGuid().ToString('N'))
        $si = Join-Path $src "securityinsight-src-$Version\SOLUTIONS\SecurityInsight"
        New-Item -ItemType Directory -Force (Join-Path $si 'setup') | Out-Null
        Set-Content -LiteralPath (Join-Path $si 'VERSION') -Value $Version -NoNewline
        Set-Content -LiteralPath (Join-Path $si 'setup\Invoke-SIContainerUpdate.ps1') -Value ('param([switch]$Apply, $ResourceGroupName, $AcrName, $SubscriptionId) Set-Content -LiteralPath ''{0}'' -Value ("apply=$Apply"); $global:LASTEXITCODE = 0' -f $script:Marker)
        $zip = Join-Path ([IO.Path]::GetTempPath()) ('si-postroll-' + [guid]::NewGuid().ToString('N') + '.zip')
        [System.IO.Compression.ZipFile]::CreateFromDirectory($src, $zip)
        Remove-Item -LiteralPath $src -Recurse -Force
        $zip
    }
    function script:New-Answer([string]$File, [string]$Version = '3.0.1', [long]$Sequence = 7) {
        $m = [ordered]@{ product = 'securityinsight'; kind = 'code'; ring = 1; sequence = $Sequence; version = $Version; archive = "securityinsight-src-$Version.zip"
                         sha256 = (Get-SIInvardiaFileSha256 -Path $File); size = (Get-Item -LiteralPath $File).Length; image = $null; minFromVersion = $null
                         notes = 'test release'; manualStep = $null; releasedAt = '2026-11-15T08:00:00Z' }
        $raw = [Text.Encoding]::UTF8.GetBytes(($m | ConvertTo-Json -Compress))
        $sig = $script:Rsa.SignData($raw, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $body = ([ordered]@{ manifest = $m; manifestB64 = [Convert]::ToBase64String($raw); signature = [Convert]::ToBase64String($sig); keyId = 'test-update-key-1'
                             downloadUrl = "$($script:TestBase)/api/updates/securityinsight/code/$Version/archive?t=DLTOKEN" }) | ConvertTo-Json -Compress -Depth 5
        [pscustomobject]@{ Status = 200; Body = $body; RetryAfter = 0; Error = '' }
    }
    $script:Z301 = New-CodeZip '3.0.1'

    # ONE world at a time ($script:W): the seams are plain script blocks of this file
    function script:New-World([string]$SelfAction = 'rolled', [switch]$ImageOnly) {
        $script:W = @{ Vault = @{ 'SI-Invardia-InstallKey' = $script:Key; 'SI-License' = '{"licence":"TEST-LICENCE-TEXT"}' }; Code = (New-Answer -File $script:Z301)
                       SelfAction = $SelfAction; Started = (New-Object System.Collections.Generic.List[string]) }
        $script:W.Seams = @{
            Http = { param($u, $b, $k, $h) if (($b | ConvertFrom-Json).kind -eq 'code' -and $script:W.Code) { $script:W.Code } else { [pscustomobject]@{ Status = 204; Body = ''; RetryAfter = 0; Error = '' } } }
            Download = { param($u, $f) Copy-Item -LiteralPath $script:Z301 -Destination $f -Force; [pscustomobject]@{ Status = 200; Error = '' } }
            ReadSecret = { param($n) $script:W.Vault[$n] }
            WriteSecret = { param($n, $v) $script:W.Vault[$n] = $v }
            TrustedKeys = { $script:Trusted }
            TenantId = { $script:Tenant }
            ClaimHttp = { [pscustomobject]@{ Status = 0; Body = ''; RetryAfter = 0; Error = 'no claim' } }
            PreRoll = { [pscustomobject]@{ Go = $true; Reason = ''; Environment = $null } }
            PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = [int]$script:W['PostCode']; Text = "post-roll $v"; SelfAction = $script:W.SelfAction } }
            SelfRetry = { $null }
            SizingPass = { param($why) $true }
            RunGate = { param($h) [pscustomobject]@{ Go = $true; Verdict = 'Go'; Kind = ''; Reason = 'no pipeline run is going (test)'; RunId = ''; LockTaken = $false; Holder = '' } }
            Beat = { param($h, $what) $true }
            ExitGate = { param($h) $true }
            ReadWaits = { $null }
            WriteWaits = { param($v) }
            # the post-roll run's start: recorded (the real start body is tested on its own below)
            SecondPass = { $script:W.Started.Add('post-roll'); 'post-roll run: started (test)' }
            Now = { $script:T0 }
        }
        if ($ImageOnly) {
            $script:W.Seams.ImageOnlyDecision = { param($si, $v, $d) [pscustomobject]@{ ImageOnly = $true; Why = 'an image patch (test)' } }
            $script:W.Seams.ImageOnlyRun = { param($si, $v, $c, $e) [pscustomobject]@{ Code = 0; Result = 'done'; Component = ''; Why = 'every part swapped (test)'; Parts = @('engine jobs', 'updater'); SelfAction = $script:W.SelfAction } }
            $script:W.Seams.ImageOnlyPrune = { param($h) $true }
        }
        $script:W
    }
    function script:Invoke-Update($World, [hashtable]$Env = @{}) {
        Remove-Item -LiteralPath $script:Marker -ErrorAction SilentlyContinue
        $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]
        $e = @{ SI_UPDATER_KEY_VAULT = 'kv-test'; SI_UPDATER_RING = '1'; CONTAINER_APP_JOB_EXECUTION_NAME = 'upd-x1' }
        foreach ($k in $Env.Keys) { $e[$k] = $Env[$k] }
        $ringRec = "$($e['SI_UPDATER_RING'])"; $World.Seams['InstallRing'] = { $ringRec }.GetNewClosure()   # DATA-SI3-B011: the harness's ring is the RECORDED ring (cfg.InstallState 'Ring'); the job's SI_UPDATER_RING is never read
        $log = @(Invoke-SIUpdaterFromInvardia -Env $e -SubscriptionId 'sub' -ResourceGroup 'rg' -AcrName 'acr' -Store $null -Deployed '3.0.0' `
                    -SIRoot $script:SIRoot -Seams $World.Seams -Work (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 6>&1 | ForEach-Object { $_ })
        [pscustomobject]@{ Code = (@($log | Where-Object { $_ -is [int] }) | Select-Object -Last 1); Log = (@($log | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" }) -join "`n") }
    }

    # ---- the post-roll run on the REAL script path (Invoke-SIUpdater): Azure, the manifest and the roll are fakes ----
    $script:UpdEnv = {
        @{ SI_UPDATER_TENANT_ID = $script:Tenant; SI_UPDATER_CLIENT_ID = 'cid'; SI_UPDATER_SUBSCRIPTION_ID = 'sub'; SI_UPDATER_RESOURCE_GROUP = 'rg'
           SI_UPDATER_ACR = 'acr'; SI_UPDATER_CERT_PFX_B64 = 'pfx'; SI_UPDATER_KEY_VAULT = 'kv'; SI_UPDATER_SOURCE = 'invardia'
           CONTAINER_APP_JOB_EXECUTION_NAME = 'upd-post-1'; CONTAINER_APP_JOB_NAME = 'caj-si-updater' }
    }
    function script:Set-RunMocks {
        $script:Seen = New-Object System.Collections.Generic.List[string]
        $script:Rc = New-Object System.Collections.Generic.List[string]
        Mock Connect-SIUpdaterRest { 'the test identity' }
        Mock Get-SIUpdaterDeployed { '3.0.1' }
        Mock Invoke-SIUpdaterArm { $script:Seen.Add(('arm {0} {1}' -f $(if ($Method) { $Method } else { 'GET' }), $Path)); $null }
        Mock Wait-SIUpdaterPreviousEnded { $script:Seen.Add('wait-previous'); 'second update: no other update runs' }
        Mock Invoke-SIUpdaterFromInvardia { $script:Seen.Add('manifest'); 0 }
        Mock Invoke-SIUpdaterLicenceRequest { $script:Seen.Add('licence'); $null }
        Mock Start-SIUpdaterSecondPass { $script:Seen.Add('start-another'); '' }
        Mock Invoke-SIUpdaterSelfRoll { $script:Seen.Add('self-roll'); $null }
        Mock Set-SIUpdaterImage { $script:Seen.Add('image-roll') }
        Mock Invoke-SIUpdaterSecretHandover { [pscustomobject]@{ Report = @() } }
        Mock Invoke-SIUpdaterWebJobRightsStep { $null }
        Mock Invoke-SIUpdaterAiSettingsStep { $script:Seen.Add('ai-settings'); $null }
        Mock Invoke-SIUpdaterOpenAIRightsStep { $null }
        Mock Invoke-SIUpdaterKeyVaultPurgeStep { $null }
        Mock Invoke-SIUpdaterRecordEndpoints { $null }
        Mock Get-SIUpdaterInstallEdition { 'pro' }
        # the post-roll steps themselves (Invoke-SIUpdaterWebAppStepsAfter is the REAL one): recorded, in order
        Mock Invoke-SIUpdaterWebAppSteps { $script:Seen.Add('web-app-steps'); $null }
        Mock Invoke-SIUpdaterBuiltInAuthStep { $script:Seen.Add('built-in-sign-in'); $script:Rc.Add("$Rc"); $null }
        Mock Invoke-SIUpdaterWebGraphRolesAfter { $script:Seen.Add('web-graph-roles'); $null }
        foreach ($n in 'Invoke-SIUpdaterPruneSwitchClear', 'Register-SIUpdaterExecutionBeat', 'Invoke-SIUpdaterIdentityNamesStep') {
            if (Get-Command -Name $n -ErrorAction SilentlyContinue) { Mock $n { $null } }
        }
    }
}

AfterAll {
    $env:SI_UPDATER_INVARDIA_BASE_URL = $script:PrevBase
    Remove-Variable -Name SI_InvardiaUpdate_BaseUrl, SI_UpdaterSettings -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:Marker -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:Z301 -ErrorAction SilentlyContinue
    if ($script:Rsa) { $script:Rsa.Dispose() }
}

Describe '#1406 a RESUMED update (the jobs on 3.0.1, the record on 3.0.0) -- the real update path, offline' -Tag 'none' {
    BeforeAll {
        # the resume: the jobs already run 3.0.1, the install records 3.0.0 (an update to 3.0.1 stopped part-way)
        function script:Invoke-Resume($World, [string]$Recorded = '3.0.0') {
            Remove-Item -LiteralPath $script:Marker -ErrorAction SilentlyContinue
            $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]
            $global:SI_UpdaterRecordedVersion = $Recorded
            try {
                $e = @{ SI_UPDATER_KEY_VAULT = 'kv-test'; SI_UPDATER_RING = '1'; CONTAINER_APP_JOB_EXECUTION_NAME = 'upd-x1' }
                $ringRec = "$($e['SI_UPDATER_RING'])"; $World.Seams['InstallRing'] = { $ringRec }.GetNewClosure()   # DATA-SI3-B011: the harness's ring is the RECORDED ring (cfg.InstallState 'Ring'); the job's SI_UPDATER_RING is never read
                $log = @(Invoke-SIUpdaterFromInvardia -Env $e -SubscriptionId 'sub' -ResourceGroup 'rg' -AcrName 'acr' -Store $null -Deployed '3.0.1' `
                            -SIRoot $script:SIRoot -Seams $World.Seams -Work (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 6>&1 | ForEach-Object { $_ })
            } finally { $global:SI_UpdaterRecordedVersion = $null }
            $st = ConvertFrom-SIInvardiaUpdateState -Json ([string]$World.Vault['SI-Update-State'])
            [pscustomobject]@{ Code = (@($log | Where-Object { $_ -is [int] }) | Select-Object -Last 1); Log = (@($log | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" }) -join "`n")
                               Tries = [string]$st.code.resumeTries; ResumeVersion = [string]$st.code.resumeVersion; Failures = @($global:SI_UpdaterFailures | ForEach-Object { [string]$_.Step }) }
        }
        function script:Set-Tries($World, [int]$Tries) {
            $s = ConvertFrom-SIInvardiaUpdateState -Json ([string]$World.Vault['SI-Update-State'])
            $s.code.resumeVersion = '3.0.1'; $s.code.resumeTries = [string]$Tries
            $World.Vault['SI-Update-State'] = ($s | ConvertTo-Json -Depth 6 -Compress)
        }
    }
    It '3.1.122: A WEB APP THAT FAILED AFTER THE ENGINE ROLLED is finished by the next run -- though the release''s number is applied already; a record alone that lags still rolls nothing' {
        $w = New-World -SelfAction 'current'; $w['PostCode'] = 1
        $u = Invoke-Update $w
        $u.Code | Should -Be 1 -Because $u.Log
        $s = ConvertFrom-SIInvardiaUpdateState -Json ([string]$w.Vault['SI-Update-State'])
        [long]$s.code.appliedSequence | Should -Be 7; [string]$s.code.resumeVersion | Should -BeExactly '3.0.1'
        # the next night: still failing = tried, counted, said; then it works = finished, the mark is gone
        $r = Invoke-Resume $w
        $r.Log | Should -Match 'the update to it did not finish'; (Test-Path -LiteralPath $script:Marker) | Should -BeFalse -Because 'the engine is on the release: its script does not run again'
        $r.Code | Should -Be 1; $r.ResumeVersion | Should -BeExactly '3.0.1'; $r.Tries | Should -Be '1'
        $applied = (ConvertFrom-SIInvardiaUpdateState -Json ([string]$w.Vault['SI-Update-State'])).code.appliedUtc
        $w['PostCode'] = 0; $r = Invoke-Resume $w
        $r.Log | Should -Match 'only the web app, the MCP server and the updater are updated now'; (Test-Path -LiteralPath $script:Marker) | Should -BeFalse; $r.Code | Should -Be 0 -Because $r.Log
        $r.ResumeVersion | Should -Be ''; $r.Tries | Should -Be ''
        # finished, and only the record lags: nothing is rolled again
        $r = Invoke-Resume $w
        (Test-Path -LiteralPath $script:Marker) | Should -BeFalse; $r.Failures | Should -Contain 'record'
    }
    It 'a resume that succeeds and moved the updater (rolled): the release runs, the post-roll run STARTS, and the count is cleared' {
        $w = New-World -SelfAction 'rolled'
        $r = Invoke-Resume $w
        $r.Log | Should -Match 'the jobs run 3\.0\.1 but the update to it did not finish \(the install records 3\.0\.0 as installed\)'
        (Test-Path -LiteralPath $script:Marker) | Should -BeTrue -Because 'the release script ran again'
        @($w.Started).Count | Should -Be 1 -Because 'the second pass starts after a successful resume that moved the updater'
        $r.Tries | Should -Be ''; $r.ResumeVersion | Should -Be ''
        $r.Failures | Should -Not -Contain 'resume'
    }
    It '#1735 what the run says about itself: installed + a failed post-roll is unfinished; an older revision that answers is not proven; a good update reached its end' {
        $go = { param($w) Initialize-SIUpdaterRunFacts; $r = Invoke-Update $w; [pscustomobject]@{ Code = $r.Code; State = (ConvertFrom-SIInvardiaUpdateState -Json ([string]$w.Vault['SI-Update-State'])).code } }
        try {
            $w = New-World -SelfAction 'current'; $r = & $go $w
            $r.Code | Should -Be 0; $global:SI_UpdaterApplied | Should -Be '3.0.1'; $global:SI_UpdaterCompleted | Should -BeTrue; $r.State.unfinished | Should -Be ''
            $w = New-World -SelfAction 'current'; $w.Seams.PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = 1; Text = 'the web app did not answer (test)'; SelfAction = 'current' } }; $r = & $go $w
            $r.Code | Should -Be 1; Test-SIUpdaterInstalledOnly -ExitCode 1 | Should -BeTrue; $global:SI_UpdaterCompleted | Should -BeFalse; $r.State.unfinished | Should -Be 'post-roll+unchecked' -Because 'the run never got to the check of what answers'
            $w = New-World -SelfAction 'current'; $w.Seams.PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = 0; Text = 'ok'; SelfAction = 'current'; RevisionsOk = $false; RevisionsText = 'an older revision still answers (test)' } }; $r = & $go $w
            $r.Code | Should -Be 1; Test-SIUpdaterInstalledOnly -ExitCode 1 | Should -BeFalse; $r.State.unfinished | Should -Be ''
            # an update that only waits did not reach its end
            $w = New-World -SelfAction 'current'; $w.Seams.RunGate = { param($h) [pscustomobject]@{ Go = $false; Verdict = 'Wait'; Kind = 'run'; Reason = 'a run is going (test)'; RunId = 'r'; LockTaken = $false; Holder = '' } }; $r = & $go $w
            $r.Code | Should -Be 0; $global:SI_UpdaterCompleted | Should -BeFalse; $global:SI_UpdaterApplied | Should -Be ''
        } finally { Initialize-SIUpdaterRunFacts }
    }
    It 'a resume whose post-roll FAILED with the updater moved: NO second pass (as before), post-roll failed; the 2nd+ try raises resume' {
        $w = New-World -SelfAction 'rolled'
        $w.Seams.PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = 1; Text = "post-roll $v failed (test)"; SelfAction = 'rolled' } }
        Set-Tries $w 1
        $r = Invoke-Resume $w
        @($w.Started).Count | Should -Be 0 -Because 'a failed post-roll never starts the second pass'
        $r.Failures | Should -Contain 'post-roll'
        $r.Failures | Should -Contain 'resume'
        $r.Tries | Should -Be '2'
        $r.Log | Should -Match 'WARNING: the update to 3\.0\.1 did not finish 1 time\(s\) before'
    }
    It 'the first resume try that fails: counted (1), no resume failure yet' {
        $w = New-World -SelfAction 'current'
        $w.Seams.PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = 1; Text = "post-roll $v failed (test)"; SelfAction = 'current' } }
        $r = Invoke-Resume $w
        $r.Tries | Should -Be '1'
        $r.Failures | Should -Not -Contain 'resume'
    }
    It 'a resume that WAITS (deferred before the roll) is not counted' {
        $w = New-World -SelfAction 'rolled'
        $w.Seams.PreRoll = { [pscustomobject]@{ Go = $false; Reason = 'a pipeline run is going (test)'; Environment = $null } }
        Set-Tries $w 1
        $r = Invoke-Resume $w
        (Test-Path -LiteralPath $script:Marker) | Should -BeFalse
        $r.Tries | Should -Be '1' -Because 'only an attempt that really starts counts'
        $r.Failures | Should -Not -Contain 'resume'
    }
    It 'a roll that answers HELD did not try: its count is taken back' {
        $w = New-World -SelfAction 'rolled'
        Set-Tries $w 1
        Mock Invoke-SIUpdaterRoll { [pscustomobject]@{ Code = 0; Held = $true; Reason = 'held (test)' } }
        $r = Invoke-Resume $w
        $r.Tries | Should -Be '1'
        @($w.Started).Count | Should -Be 0
    }
    It 'NOT a resume (the record reaches the version): unchanged -- the jobs run it already, nothing is rolled or started' {
        $w = New-World -SelfAction 'rolled'
        $r = Invoke-Resume $w -Recorded '3.0.1'
        (Test-Path -LiteralPath $script:Marker) | Should -BeFalse
        @($w.Started).Count | Should -Be 0
        $r.Tries | Should -Be ''
        $r.Log | Should -Match 'the jobs run 3\.0\.1 already'
    }
    It '(final review) an applied release whose record lags, without the mark of a failed web app (3.1.122: with it, the next run finishes it): the run does NOT write the record -- it says the failure record, rolls nothing' {
        $w = New-World -SelfAction 'current'
        # run 1: the update to 3.0.1 -- the engine rolls (the sequence is applied), the post-roll (the web app) FAILS
        $w.Seams.PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = 1; Text = "web app ca-si-management: the roll to $v failed (test)"; SelfAction = 'current' } }
        $r1 = Invoke-Update $w
        $r1.Code | Should -Be 1
        (ConvertFrom-SIInvardiaUpdateState -Json ([string]$w.Vault['SI-Update-State'])).code.appliedSequence | Should -Be 7
        # run 2: the jobs run 3.0.1, the record is still 3.0.0, the sequence applied, no mark (the state of an older updater) -> the record lags
        $s0 = ConvertFrom-SIInvardiaUpdateState -Json ([string]$w.Vault['SI-Update-State']); $s0.code.resumeVersion = ''; $w.Vault['SI-Update-State'] = ($s0 | ConvertTo-Json -Depth 6 -Compress)
        $script:RecordWrites = New-Object System.Collections.Generic.List[string]
        $w.Seams.SaveRecord = { param($v) $script:RecordWrites.Add($v); $true }
        Mock Save-SIUpdaterInstalledRecord { $script:RecordWrites.Add([string]$Version); $true }
        $w.Seams.PostRoll = { param($si, $v, $c) [pscustomobject]@{ Code = 0; Text = "post-roll $v"; SelfAction = 'current' } }
        $r2 = Invoke-Resume $w
        $script:RecordWrites.Count | Should -Be 0 -Because 'the web app may still be old: the release is never marked installed here'
        $r2.Failures | Should -Contain 'record'
        $r2.Log | Should -Match 'WARNING: code: the jobs run 3\.0\.1 \(sequence 7 applied\) but the install still records 3\.0\.0'
        (Test-Path -LiteralPath $script:Marker) | Should -BeFalse -Because 'nothing is rolled again'
    }
    It '3.1.122: ONLY WHAT IS MISSING: the engine roll with its database step is never called again, and a run that is going is never disturbed' {
        $w = New-World -SelfAction 'current'; $w['PostCode'] = 1; $null = Invoke-Update $w; $w['PostCode'] = 0
        Mock Invoke-SIUpdaterRoll { throw 'the engine and the database are done' }
        $go = $w.Seams.RunGate
        $w.Seams.RunGate = { param($h) [pscustomobject]@{ Go = $false; Verdict = 'Wait'; Kind = 'run'; Reason = 'a run is going (test)'; RunId = 'r'; LockTaken = $false; Holder = '' } }
        $r = Invoke-Resume $w
        $r.ResumeVersion | Should -BeExactly '3.0.1'; $r.Tries | Should -Be '' -Because 'an update that waits did not try'
        $w.Seams.RunGate = $go; $r = Invoke-Resume $w
        $r.Code | Should -Be 0 -Because $r.Log; $r.ResumeVersion | Should -Be ''
        Should -Invoke Invoke-SIUpdaterRoll -Times 0 -Exactly
    }
    It '3.1.122: AN ENGINE ROLL STOPPED PART-WAY is no failed web app: the next run still does the whole update' {
        $w = New-World -SelfAction 'current'; Set-Tries $w 1
        $r = Invoke-Resume $w
        (Test-Path -LiteralPath $script:Marker) | Should -BeTrue; $r.ResumeVersion | Should -Be ''
    }
    It '3.1.122: FROM THE THIRD ATTEMPT ON the report and the page name the part, its version and since when; the second does not yet' {
        $w = New-World -SelfAction 'current'; $w['PostCode'] = 1; $null = Invoke-Update $w
        $w.Seams.PartVersions = { $o = { param($v) [pscustomobject]@{ tags = [pscustomobject]@{ 'invardia-code-version' = $v } } }
            [pscustomobject]@{ Part = 'web'; Resource = (& $o '3.0.0') }; [pscustomobject]@{ Part = 'mcp'; Resource = $null }; [pscustomobject]@{ Part = 'updater'; Resource = (& $o '3.0.1') } }
        $r = Invoke-Resume $w; $r.Failures | Should -Not -Contain 'resume'
        $r = Invoke-Resume $w; $r.Failures | Should -Contain 'resume'; $r.Tries | Should -Be '2'
        $f = @($global:SI_UpdaterFailures | Where-Object { $_.Step -eq 'resume' })[0].Text
        $f | Should -Match '^the web app is still on 3\.0\.0 since \d{4}-\d\d-\d\d \d\d:\d\dZ: the engine runs 3\.0\.1, and the update was tried 3 times; every update run tries the missing part again'
        $f | Should -Not -Match 'MCP|the updater is'
        $e = [string](ConvertFrom-SIInvardiaUpdateState -Json ([string]$w.Vault['SI-Update-State'])).lastError
        $e | Should -Match '^old since \d{4}-\d\d-\d\d: web 3\.0\.0$'; $e.Length | Should -BeLessOrEqual 90
        $all = Get-SIUpdaterOldParts -Version '3.10.122' -SinceUtc ([datetime]'2026-12-22') -Parts @('web', 'mcp', 'updater' | ForEach-Object { [pscustomobject]@{ Part = $_; Resource = [pscustomobject]@{ tags = [pscustomobject]@{ 'invardia-code-version' = '3.10.121.12' } } } })
        $all.Short.Length | Should -BeLessOrEqual 90
    }
    It '3.1.122: the mark of a failed web app outlives a night in which no release was named' {
        $w = New-World -SelfAction 'current'; $w['PostCode'] = 1; $null = Invoke-Update $w
        $kept = $w.Code; $w.Code = $null; $r = Invoke-Resume $w
        $r.ResumeVersion | Should -BeExactly '3.0.1' -Because 'nothing was asked for, nothing was finished'; (Test-Path -LiteralPath $script:Marker) | Should -BeFalse
        $w.Code = $kept; $r = Invoke-Resume $w
        $r.ResumeVersion | Should -BeExactly '3.0.1'; $r.Tries | Should -Be '1'
    }
    It 'the outcome rule itself (one function, used by the update): the second pass only after a successful post-roll' {
        (Get-SIUpdaterPostRollOutcome -PostCode 0 -SelfAction 'rolled' -ResumeTries 0).SecondPass | Should -BeTrue
        (Get-SIUpdaterPostRollOutcome -PostCode 1 -SelfAction 'rolled' -ResumeTries 0).SecondPass | Should -BeFalse
        (Get-SIUpdaterPostRollOutcome -PostCode 0 -SelfAction 'rolled' -ResumeTries 2).SecondPass | Should -BeTrue
        (Get-SIUpdaterPostRollOutcome -PostCode 0 -SelfAction 'current' -ResumeTries 1).ClearResume | Should -BeTrue
        (Get-SIUpdaterPostRollOutcome -PostCode 1 -SelfAction '' -ResumeTries 1).FailResume | Should -BeFalse
        (Get-SIUpdaterPostRollOutcome -PostCode 1 -SelfAction '' -ResumeTries 2).FailResume | Should -BeTrue
    }
}

Describe 'the update that moved the updater starts the post-roll run (#1262)' {
    It 'the full update: the updater moved itself (rolled) -> the post-roll run is started ONCE' {
        $w = New-World -SelfAction 'rolled'
        $r = Invoke-Update $w
        $r.Code | Should -Be 0
        (Test-Path -LiteralPath $script:Marker) | Should -BeTrue
        @($w.Started).Count | Should -Be 1
        $r.Log | Should -Match 'post-roll run: started'
    }
    It 'the full update: the updater did not move (current / failed / off) -> no post-roll run' {
        foreach ($a in 'current', 'failed', 'off', '') {
            $w = New-World -SelfAction $a
            $null = Invoke-Update $w
            @($w.Started).Count | Should -Be 0 -Because "self action '$a'"
        }
    }
    It 'the IMAGE-ONLY update: the updater swapped LAST (rolled) -> the post-roll run is started too (before #1262 it never was)' {
        $w = New-World -SelfAction 'rolled' -ImageOnly
        $r = Invoke-Update $w
        $r.Code | Should -Be 0
        $r.Log | Should -Match 'image-only update 3\.0\.1: done'
        @($w.Started).Count | Should -Be 1
    }
    It 'the image-only update without the updater moved -> no post-roll run' {
        $w = New-World -SelfAction 'current' -ImageOnly
        $null = Invoke-Update $w
        @($w.Started).Count | Should -Be 0
    }
    It 'BOUNDED: a run in post-roll mode never starts another, even if it were to roll' {
        $w = New-World -SelfAction 'rolled'
        $null = Invoke-Update $w -Env @{ SI_UPDATER_MODE = 'post-roll' }
        @($w.Started).Count | Should -Be 0
    }
}

Describe 'the start body of the post-roll run' {
    It 'POSTs the job''s own template with SI_UPDATER_MODE = post-roll (the image and every setting kept) -- and nothing else' {
        $calls = New-Object System.Collections.Generic.List[object]
        $job = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'main'; image = 'acr.azurecr.io/si-updater:3.0.1-abc'
                    env = @([pscustomobject]@{ name = 'SI_KEEP'; value = 'kept' }, [pscustomobject]@{ name = 'SI_SECRET'; secretRef = 'a-secret' }); resources = [pscustomobject]@{ cpu = 4; memory = '8Gi' } }) } } }
        $arm = { param($m, $p, $b) $calls.Add([pscustomobject]@{ M = $m; P = $p; B = $b }); if ($m -eq 'GET') { $job } else { [pscustomobject]@{ name = 'caj-si-updater-post1' } } }.GetNewClosure()
        $line = Start-SIUpdaterSecondPass -ResourceGroup 'rg' -SubscriptionId 'sub' -JobName 'caj-si-updater' -Arm $arm
        $line | Should -Match '^post-roll run: started \(caj-si-updater-post1\)'
        @($calls | ForEach-Object { $_.M }) | Should -Be @('GET', 'POST')
        $calls[1].P | Should -BeLike '*/Microsoft.App/jobs/caj-si-updater/start*'
        $json = $calls[1].B | ConvertTo-Json -Depth 10 -Compress
        $json | Should -Match '"name":"SI_UPDATER_MODE","value":"post-roll"'
        $json | Should -Match 'si-updater:3\.0\.1-abc'
        $json | Should -Match '"name":"SI_KEEP","value":"kept"'
        $json | Should -Match '"secretRef":"a-secret"'
        @($calls | Where-Object { $_.P -match '/stop' }).Count | Should -Be 0
    }
    It 'the older mode is still there for an updater that starts it (second-pass), and nothing else is accepted' {
        $arm = { param($m, $p, $b) if ($m -eq 'GET') { [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'main'; image = 'i'; env = @() }) } } } } else { $script:Body2 = $b; $null } }
        $null = Start-SIUpdaterSecondPass -ResourceGroup 'rg' -SubscriptionId 'sub' -JobName 'caj-si-updater' -Arm $arm -Mode 'second-pass'
        ($script:Body2 | ConvertTo-Json -Depth 10 -Compress) | Should -Match '"value":"second-pass"'
        { Start-SIUpdaterSecondPass -ResourceGroup 'rg' -SubscriptionId 'sub' -JobName 'caj-si-updater' -Arm $arm -Mode 'update-now' } | Should -Throw
    }
    It 'a start that fails is one line, never a throw (the next update runs the post-roll steps)' {
        $arm = { param($m, $p, $b) throw 'HTTP 403' }
        $line = Start-SIUpdaterSecondPass -ResourceGroup 'rg' -SubscriptionId 'sub' -JobName 'caj-si-updater' -Arm $arm
        $line | Should -Match '^post-roll run: could not be started \(HTTP 403\) -- the next update runs'
    }
}

Describe 'the post-roll run on the real script path (Start-SIUpdater.ps1, Invoke-SIUpdater)' {
    BeforeEach { Set-RunMocks }

    It 'ASSERT-WIRING: SI_UPDATER_MODE = post-roll runs the AI settings and the post-roll steps (web app, then the built-in sign-in, -Rc 0) -- no manifest, no licence, no image roll, no further run' {
        $e = & $script:UpdEnv; $e.SI_UPDATER_MODE = 'post-roll'
        $out = @(Invoke-SIUpdater -Env $e 6>&1 | ForEach-Object { $_ })
        @($out | Where-Object { $_ -is [int] })[-1] | Should -Be 0
        $seen = @($script:Seen | Where-Object { $_ -notlike 'arm *' })
        $seen | Should -Contain 'wait-previous'
        $seen | Should -Contain 'ai-settings'
        $seen | Should -Contain 'web-app-steps'
        $seen | Should -Contain 'built-in-sign-in'
        [array]::IndexOf($seen, 'wait-previous') | Should -BeLessThan ([array]::IndexOf($seen, 'ai-settings'))
        [array]::IndexOf($seen, 'web-app-steps') | Should -BeLessThan ([array]::IndexOf($seen, 'built-in-sign-in'))
        @($script:Rc) | Should -Be @('0')
        foreach ($never in 'manifest', 'licence', 'start-another', 'self-roll', 'image-roll') { $seen | Should -Not -Contain $never -Because "a post-roll run never does '$never'" }
        # nothing is stopped or cancelled, and no job is written over ARM by the run itself
        @($script:Seen | Where-Object { $_ -match '^arm (POST|PATCH|PUT|DELETE) ' }).Count | Should -Be 0
        (@($out | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" }) -join "`n") | Should -Match 'post-roll run: the post-roll steps of .+ in its own code \(no image roll'
    }
    It 'the same script without the mode is an ordinary update (the harness tells the two apart)' {
        $e = & $script:UpdEnv
        $null = @(Invoke-SIUpdater -Env $e 6>&1)
        $script:Seen | Should -Contain 'manifest'
        $script:Seen | Should -Not -Contain 'wait-previous'
    }
    It 'safe on a Community install (no settings database): the post-roll run still ends well and still rolls nothing' {
        Mock Get-SIUpdaterInstallEdition { 'community' }
        $e = & $script:UpdEnv; $e.SI_UPDATER_MODE = 'post-roll'; $e.SI_UPDATER_SOURCE = 'community'
        $out = @(Invoke-SIUpdater -Env $e 6>&1 | ForEach-Object { $_ })
        @($out | Where-Object { $_ -is [int] })[-1] | Should -Be 0
        $script:Seen | Should -Contain 'built-in-sign-in'
        foreach ($never in 'manifest', 'licence', 'start-another', 'self-roll', 'image-roll') { $script:Seen | Should -Not -Contain $never }
    }
    It 'idempotent: two post-roll runs one after the other do the same steps and start nothing' {
        $e = & $script:UpdEnv; $e.SI_UPDATER_MODE = 'post-roll'
        $null = @(Invoke-SIUpdater -Env $e 6>&1); $first = @($script:Seen | Where-Object { $_ -notlike 'arm *' })
        Set-RunMocks
        $null = @(Invoke-SIUpdater -Env $e 6>&1); $second = @($script:Seen | Where-Object { $_ -notlike 'arm *' })
        $second | Should -Be $first
        $second | Should -Not -Contain 'start-another'
    }
}

Describe '3.1.92 the post-roll run starts the database setup job again -- the release''s own image and settings (Invoke-SIUpdaterPostRollDbInit)' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-DbInitJob.ps1')
        $script:OldImg = 'acr.azurecr.io/si-orchestrator@sha256:' + ('a' * 64)
        $script:NewDigest = 'sha256:' + ('b' * 64)
        $script:NewImg = 'acr.azurecr.io/si-orchestrator@' + $script:NewDigest
        # what the engine jobs run after the roll: this release under the tag the BUILD gave it -- no hash over the files here gives it
        $script:RunTag = 'v{0}-7a5e4cf960f1' -f ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'VERSION'))).Trim()
        $script:RunDigest = { param($l, $r, $t) if ($l -eq 'acr.azurecr.io' -and $r -eq 'si-orchestrator' -and $t -eq $script:RunTag) { $script:NewDigest } else { '' } }
        $script:EngCid = '22222222-0000-0000-0000-000000000001'; $script:TagCid = '22222222-0000-0000-0000-000000000005'; $script:SrCid = '22222222-0000-0000-0000-0000000000aa'
        # ONE fake install ($script:PD): ARM (the job, its executions, the identities) and the Pro database's result rows. The job's
        # run is MODELLED: every image applies the grants it was built with; only release N's image (-NewImg) knows the support
        # read, and applies it only when the run's settings name its identity (SI_DBINIT_SUPPORT_READ) -- a grant only dbinit gives.
        function script:New-PdWorld([hashtable]$Opt = @{}) {
            $script:PD = @{ Opt = $Opt; Arm = (New-Object System.Collections.Generic.List[string]); Starts = (New-Object System.Collections.Generic.List[object]); Job = $null
                            Rows = @{ DbJob = (New-SIDbInitRecordValue -State ok -Run 'installer1' -By installer) }; Grants = (New-Object System.Collections.Generic.HashSet[string]); Exits = 0; EngineImage = $script:OldImg }
            $script:PD.ArmSeam = {
                param($Method, $Path, $Body)
                $W = $script:PD
                $W.Arm.Add("$Method $Path")
                if ($Path -match 'userAssignedIdentities/id-si-dbinit\?') { return [pscustomobject]@{ id = '/x/id-si-dbinit'; properties = [pscustomobject]@{ clientId = '22222222-0000-0000-0000-0000000000db'; principalId = 'p-db' } } }
                if ($Path -match 'userAssignedIdentities/id-si-support-read\?') { return [pscustomobject]@{ id = '/x/id-si-support-read'; properties = [pscustomobject]@{ clientId = $script:SrCid; principalId = 'p-sr' } } }
                if ($Path -match '/jobs/caj-si-dbinit/executions\?') {
                    if ($W.Opt.RunsUnreadable) { throw 'HTTP 503 (test)' }
                    if ($W.Opt.Running) { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'caj-si-dbinit-busy'; properties = [pscustomobject]@{ status = 'Running'; startTime = ([datetime]::UtcNow.AddMinutes(-2)).ToString('o') } }) } }
                    return [pscustomobject]@{ value = @() }
                }
                if ($Path -match '/executions/caj-si-dbinit-busy\?') { return [pscustomobject]@{ properties = [pscustomobject]@{ status = $(if ($W.Opt.BusyEnds) { 'Succeeded' } else { 'Running' }) } } }
                if ($Path -match '/jobs/caj-si-dbinit/start\?') {
                    $c0 = $Body.containers[0]
                    $envH = @{}; foreach ($e in @($c0.env)) { $envH[[string]$e.name] = [string]$e.value }
                    $W.Starts.Add([pscustomobject]@{ Image = [string]$c0.image; Env = $envH })
                    $run = $envH['SI_DBINIT_RUN']
                    if ($W.Opt.JobFails) { $W.LastFailed = $true; $W.Rows['DbJobUpdater'] = New-SIDbInitRecordValue -State failed -Run $run -By updater -Why 'a batch failed (test)'; return [pscustomobject]@{ name = 'caj-si-dbinit-e' + $W.Starts.Count } }
                    $W.LastFailed = $false
                    foreach ($g in 'engine', 'engine-load', 'tagging') { [void]$W.Grants.Add($g) }
                    if ([string]$c0.image -eq $script:NewImg -and $envH['SI_DBINIT_SUPPORT_READ']) { [void]$W.Grants.Add('support-read') }
                    $W.Rows['DbJobUpdater'] = New-SIDbInitRecordValue -State ok -Run $run -By updater -Count 3
                    return [pscustomobject]@{ name = 'caj-si-dbinit-e' + $W.Starts.Count }
                }
                if ($Path -match '/jobs/caj-si-dbinit/executions/') { return [pscustomobject]@{ properties = [pscustomobject]@{ status = $(if ($W.LastFailed) { 'Failed' } else { 'Succeeded' }) } } }
                if ($Path -match '/jobs/caj-si-dbinit\?') { if ($Method -eq 'PUT') { $W.Job = $Body }; return [pscustomobject]@{ properties = [pscustomobject]@{ provisioningState = 'Succeeded'; template = [pscustomobject]$W.Job.properties.template } } }
                $null
            }
            $script:PD.Lists = { param($Kind) switch ($Kind) {
                'jobs' { @([pscustomobject]@{ name = 'caj-si-flow'; location = 'westeurope'; properties = [pscustomobject]@{ environmentId = 'env'
                            configuration = [pscustomobject]@{ registries = @([pscustomobject]@{ server = 'acr.azurecr.io'; identity = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-engine' }) }
                            template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'flow'; image = $script:PD.EngineImage; env = @([pscustomobject]@{ name = 'SI_UAMI_ClientId'; value = $script:EngCid }) }) } } }) }
                'apps' { @() }
                default { @([pscustomobject]@{ name = 'id-si-engine'; id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-engine'; properties = [pscustomobject]@{ clientId = $script:EngCid } }
                            [pscustomobject]@{ name = 'uami-securityinsight-tagging'; id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-securityinsight-tagging'; properties = [pscustomobject]@{ clientId = $script:TagCid } }) } } }
            $script:PD.Store = [pscustomobject]@{ Server = 'sqlserver.example'; Database = 'sqldb-si-pro'
                Invoke = { param($Sql, $Params, $Mode) $W = $script:PD
                    $nm = if ($Sql -match "Name = N'([A-Za-z]+)'") { $Matches[1] } else { '' }
                    if ($Mode -eq 'nonquery') { if ($nm -and $Params -and $Params.Contains('Value')) { $W.Rows[$nm] = [string]$Params.Value }; return }
                    if ($nm -and $W.Rows.ContainsKey($nm)) { return , @(@{ Value = $W.Rows[$nm] }) }
                    , @() } }
            $script:PD
        }
        function script:Invoke-PostRollDbInit($W, [hashtable]$Env = @{}, [hashtable]$More = @{}) {
            $a = @{ SIRoot = $script:SIRoot; Store = $W.Store; ResourceGroup = 'rg'; SubscriptionId = 's'; Env = $Env; Arm = $W.ArmSeam; Lists = $W.Lists
                    Graph = { param($m, $u, $b) throw 'no Graph in this test' }; GraphRoles = { $null }; Sleep = { param($s) }; TimeoutSeconds = 60; LateResultSeconds = 0; SettleWaits = @()
                    RegistryServer = 'acr.azurecr.io'; Digest = $script:RunDigest
                    Gate = { param($h) [pscustomobject]@{ Go = $true; LockTaken = $true; Reason = 'no pipeline run is going (test)' } }; ExitGate = { param($h) $script:PD.Exits++ } }
            # the roll has ended: the engine jobs run the release (-More EngineImage: another one)
            $W.EngineImage = 'acr.azurecr.io/si-orchestrator:' + $script:RunTag
            foreach ($k in $More.Keys) { if ($k -eq 'EngineImage') { $W.EngineImage = $More[$k] } else { $a[$k] = $More[$k] } }
            Invoke-SIUpdaterPostRollDbInit @a
        }
    }
    BeforeEach {
        $script:PL = New-Object System.Collections.Generic.List[string]
        $script:PF = New-Object System.Collections.Generic.List[string]
        Mock Write-UpdLog { $script:PL.Add([string]$m) }
        Mock Add-SIUpdaterFailureIf { $script:PF.Add(('{0}|{1}|{2}' -f $Step, $Code, $Text)) }
    }

    It 'the post-roll run starts caj-si-dbinit with the new image digest and the new code''s settings' {
        $w = New-PdWorld
        $r = Invoke-PostRollDbInit $w
        $r.Ok | Should -BeTrue; $r.Action | Should -Be 'ok'
        $r.Image | Should -Be $script:NewImg
        $w.Starts.Count | Should -Be 1
        $w.Starts[0].Image | Should -Be $script:NewImg -Because 'the release''s own si-orchestrator, pinned by the registry''s digest -- never the engine jobs'' old image'
        [string]$w.Job.properties.template.containers[0].image | Should -Be $script:NewImg
        # the settings: exactly what THIS code's Invoke-SIUpdaterDbJob hands the job (a reference run of it, same world)
        $post = $w.Starts[0].Env
        $ref = New-PdWorld
        $null = Invoke-SIUpdaterDbJob -SIRoot $script:SIRoot -Store $ref.Store -ResourceGroup 'rg' -SubscriptionId 's' -Arm $ref.ArmSeam -Lists $ref.Lists -Graph { param($m, $u, $b) throw 'x' } -GraphRoles { $null } -Sleep { param($s) } -LateResultSeconds 0 -Image $script:NewImg
        $want = $ref.Starts[0].Env
        foreach ($k in @($want.Keys | Where-Object { $_ -ne 'SI_DBINIT_RUN' })) { $post[$k] | Should -Be $want[$k] -Because "the new code's value of $k" }
        @($post.Keys | Where-Object { $_ -ne 'SI_DBINIT_RUN' }).Count | Should -Be @($want.Keys | Where-Object { $_ -ne 'SI_DBINIT_RUN' }).Count
        $post['SI_DBINIT_BY'] | Should -Be 'updater'
        $post['SI_DBINIT_SUPPORT_READ'] | Should -Be $script:SrCid
        $w.Exits | Should -Be 1 -Because 'the install''s lock is let go after the run'
        $script:PF.Count | Should -Be 0
    }
    It 'engine jobs on the release before, or not readable: nothing is started, si-upd-0814 says both values, and it stays pending' {
        $w = New-PdWorld
        $r = Invoke-PostRollDbInit $w -More @{ EngineImage = 'acr.azurecr.io/si-orchestrator:v3.1.1-0123456789ab' }
        $r.Action | Should -Be 'no-image'; $w.Starts.Count | Should -Be 0; $w.Job | Should -BeNullOrEmpty -Because 'the job is not even written'
        @($script:PF | Where-Object { $_ -match 'si-upd-0814\|.*caj-si-flow runs SecurityInsight 3\.1\.1, .*this release is ' }).Count | Should -Be 1
        ($w.Rows['DbJobPostRoll'] | ConvertFrom-Json).state | Should -Be 'pending'
        $w2 = New-PdWorld
        $r2 = Invoke-PostRollDbInit $w2 -More @{ Lists = { param($k) throw 'HTTP 503' } }
        $r2.Action | Should -Be 'no-image'; $w2.Starts.Count | Should -Be 0; $r2.Reason | Should -Match 'the engine jobs could not be read \(HTTP 503\)'
    }
    It 'it runs again when the version did not change (every post-roll run; no version compare)' {
        $w = New-PdWorld
        $r1 = Invoke-PostRollDbInit $w
        $r2 = Invoke-PostRollDbInit $w
        $r1.Action | Should -Be 'ok'; $r2.Action | Should -Be 'ok'
        $w.Starts.Count | Should -Be 2 -Because 'the same release twice: the job is started each time (it changes only what differs)'
        $w.Starts[1].Image | Should -Be $script:NewImg
        # the wiring: the post-roll run calls it on every run, before the web app steps, with the release's own code
        Mock Invoke-SIUpdaterPostRollDbInit { $script:PL.Add('dbinit:' + $SIRoot); [pscustomobject]@{ Ok = $true; Action = 'ok' } }
        Mock Invoke-SIUpdaterWebAppStepsAfter { $script:PL.Add('web-app-steps') }
        Mock Invoke-SIUpdaterVulnViewStep { $null }
        Mock Invoke-SIUpdaterSingleRevisionStep { [pscustomobject]@{ Ok = $true } }
        $script:PL.Clear()
        $null = Invoke-SIUpdaterPostRollRun -Store $w.Store -SubscriptionId 's' -ResourceGroup 'rg'
        $null = Invoke-SIUpdaterPostRollRun -Store $w.Store -SubscriptionId 's' -ResourceGroup 'rg'
        $seen = @($script:PL | Where-Object { $_ -like 'dbinit:*' -or $_ -eq 'web-app-steps' })
        $seen.Count | Should -Be 4
        $seen[0] | Should -Be ('dbinit:' + $siAutoRoot); $seen[1] | Should -Be 'web-app-steps'; $seen[2] | Should -BeLike 'dbinit:*'
    }
    It 'a failed dbinit is a loud warning (si-upd-0814), not a pass -- and never a rollback' {
        $w = New-PdWorld @{ JobFails = $true }
        $r = Invoke-PostRollDbInit $w
        $r.Ok | Should -BeFalse; $r.Action | Should -Be 'failed'
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*did not complete in the post-roll run*' }).Count | Should -Be 1
        ($script:PL -join "`n") | Should -Match 'WARNING: si-upd-0814: the database setup job caj-si-dbinit did not complete'
        $r.Reason | Should -Match 'the release stays installed'
        @($w.Arm | Where-Object { $_ -match '/jobs/caj-si-(flow|updater)' -and $_ -notmatch '^GET ' }).Count | Should -Be 0 -Because 'nothing is rolled back'
        # an image whose digest cannot be read: not started on any other image -- loud too
        $w2 = New-PdWorld
        $r2 = Invoke-PostRollDbInit $w2 -More @{ Digest = { param($l, $r, $t) '' } }
        $r2.Action | Should -Be 'no-image'; $w2.Starts.Count | Should -Be 0
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*' }).Count | Should -Be 2
        # a WAIT of the run gate (a pipeline run): never beside it -- loud, nothing started
        $w3 = New-PdWorld
        $r3 = Invoke-PostRollDbInit $w3 -More @{ Gate = { param($h) [pscustomobject]@{ Go = $false; LockTaken = $false; Reason = 'a pipeline run is going (test)' } } }
        $r3.Action | Should -Be 'waits'; $w3.Starts.Count | Should -Be 0; $w3.Exits | Should -Be 0
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*' }).Count | Should -Be 3
    }
    It 'no second dbinit starts while one runs' {
        $w = New-PdWorld @{ Running = $true }
        $r = Invoke-PostRollDbInit $w
        $r.Action | Should -Be 'busy'; $r.Ok | Should -BeFalse
        $w.Starts.Count | Should -Be 0 -Because 'an execution of caj-si-dbinit still runs after the wait'
        @($w.Arm | Where-Object { $_ -match '/executions/caj-si-dbinit-busy\?' }).Count | Should -BeGreaterThan 0 -Because 'the running one was waited for'
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*still runs*' }).Count | Should -Be 1
        # the running one ENDS within the wait: then ONE run is started, after it
        $w2 = New-PdWorld @{ Running = $true; BusyEnds = $true }
        $r2 = Invoke-PostRollDbInit $w2
        $r2.Action | Should -Be 'ok'; $w2.Starts.Count | Should -Be 1
    }
    It 'executions that cannot be read count as busy: nothing is started, the mark stays pending, si-upd-0814 says why' {
        $w = New-PdWorld @{ RunsUnreadable = $true }
        $ver = Get-SIUpdaterReleaseVersion -SIRoot $script:SIRoot
        $r = Invoke-PostRollDbInit $w
        $r.Action | Should -Be 'busy'; $r.Ok | Should -BeFalse
        $w.Starts.Count | Should -Be 0 -Because 'a run may be going that this run cannot see'
        @($w.Arm | Where-Object { $_ -match '/jobs/caj-si-dbinit/start\?' }).Count | Should -Be 0
        $r.Reason | Should -Match ([regex]::Escape("the database setup job's runs could not be read"))
        $r.Reason | Should -Match ([regex]::Escape("at the updater's next run"))
        @($script:PF | Where-Object { $_ -like "post-roll|si-upd-0814|*the database setup job's runs could not be read*" }).Count | Should -Be 1
        $m1 = $w.Rows['DbJobPostRoll'] | ConvertFrom-Json
        $m1.state | Should -Be 'pending'; $m1.version | Should -Be $ver; $m1.why | Should -Be 'skipped: busy'
        # the next try (still unreadable): still nothing started, still pending, its first 'since' kept
        $r2 = Invoke-PostRollDbInit $w -More @{ Tries = 1 }
        $r2.Action | Should -Be 'busy'; $w.Starts.Count | Should -Be 0
        $m2 = $w.Rows['DbJobPostRoll'] | ConvertFrom-Json
        $m2.state | Should -Be 'pending'; [int]$m2.tries | Should -Be 2; [string]$m2.since | Should -Be ([string]$m1.since)
    }
    It 'a pending mark that cannot be written is raised in the run report (si-upd-0814), not only a log line' {
        $w = New-PdWorld @{ RunsUnreadable = $true }
        $inner = $w.Store.Invoke
        $w.Store = [pscustomobject]@{ Server = 'sqlserver.example'; Database = 'sqldb-si-pro'
            Invoke = { param($Sql, $Params, $Mode) if ($Mode -eq 'nonquery' -and $Sql -match "N'DbJobPostRoll'") { throw 'write refused (test)' }; & $inner $Sql $Params $Mode }.GetNewClosure() }
        $r = Invoke-PostRollDbInit $w
        $r.Action | Should -Be 'busy'
        $w.Rows.ContainsKey('DbJobPostRoll') | Should -BeFalse
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*pending mark could not be written*' }).Count | Should -Be 1
    }
    It 'a grant new in release N lands on the FIRST update to N (N-1 -> N), not the one after' {
        $w = New-PdWorld
        # the update N-1 -> N: before the roll the running (old) updater starts the job on the engine jobs' image of that
        # moment (N-1's) -- that image does not know N's new grant
        $pre = Invoke-SIUpdaterDbJob -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Arm $w.ArmSeam -Lists $w.Lists -Graph { param($m, $u, $b) throw 'x' } -GraphRoles { $null } -Sleep { param($s) } -LateResultSeconds 0
        $pre.Action | Should -Be 'ok'
        $w.Starts[0].Image | Should -Be $script:OldImg
        $w.Grants.Contains('support-read') | Should -BeFalse -Because 'N-1''s image does not give it'
        # ... the roll; then the post-roll run of the SAME update, on N's updater image
        $r = Invoke-PostRollDbInit $w
        $r.Action | Should -Be 'ok'
        $w.Starts.Count | Should -Be 2
        $w.Starts[1].Image | Should -Be $script:NewImg
        $w.Starts[1].Env['SI_DBINIT_SUPPORT_READ'] | Should -Be $script:SrCid
        $w.Grants.Contains('support-read') | Should -BeTrue -Because 'N''s grant is applied within the update that installed N'
    }
    It 'fix request 922d624b (d): a pending mark of an IMAGE-ONLY version of the running release is closed (skipped: image-only, code-identical) -- the job is not started, never tried for ever' {
        $w = New-PdWorld
        $ver = Get-SIUpdaterReleaseVersion -SIRoot $script:SIRoot
        $ver | Should -Match '^\d+\.\d+\.\d+$' -Because 'the release this code is'
        $w.Rows['DbJobPostRoll'] = ('{{"version":"{0}.7","state":"pending","at":"2026-12-13T00:00:00Z","lastTry":"2026-12-13T00:00:00Z","tries":4,"why":"skipped: waits"}}' -f $ver)
        $seams = @{ Arm = $w.ArmSeam; Lists = $w.Lists; Graph = { param($m, $u, $b) throw 'x' }; GraphRoles = { $null }; Sleep = { param($s) }; TimeoutSeconds = 60; LateResultSeconds = 0; SettleWaits = @()
                    RegistryServer = 'acr.azurecr.io'; Digest = $script:RunDigest; ExitGate = { param($h) }; Gate = { param($h) [pscustomobject]@{ Go = $true; LockTaken = $true; Reason = 'test' } } }
        $r = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Seams $seams
        $w.Starts.Count | Should -Be 0 -Because 'the same code already ran its database setup'
        $m = $w.Rows['DbJobPostRoll'] | ConvertFrom-Json
        $m.state | Should -Be 'done'
        $m.why | Should -Be 'skipped: image-only (code-identical)'
        $m.version | Should -Be "$ver.7"
        $r.Action | Should -Be 'skipped'
        # a pending mark of ANOTHER code version (not an image-only one of this release) is still left alone
        $w.Rows['DbJobPostRoll'] = '{"version":"0.0.1.3","state":"pending","at":"2026-12-13T00:00:00Z","lastTry":"2026-12-13T00:00:00Z","tries":1,"why":"skipped: waits"}'
        $null = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Seams $seams
        ($w.Rows['DbJobPostRoll'] | ConvertFrom-Json).state | Should -Be 'pending'; $w.Starts.Count | Should -Be 0
    }
    It 'a skipped post-roll dbinit stays pending and runs at the next updater run, not the next update' {
        $w = New-PdWorld
        $ver = Get-SIUpdaterReleaseVersion -SIRoot $script:SIRoot
        # the post-roll run: the gate says WAIT (a pipeline run) -- nothing started, loud, and the mark says pending for this version
        $r1 = Invoke-PostRollDbInit $w -More @{ Gate = { param($h) [pscustomobject]@{ Go = $false; LockTaken = $false; Reason = 'a pipeline run is going (test)' } } }
        $r1.Action | Should -Be 'waits'; $w.Starts.Count | Should -Be 0
        $m1 = $w.Rows['DbJobPostRoll'] | ConvertFrom-Json
        $m1.state | Should -Be 'pending'; $m1.version | Should -Be $ver
        # the mark is the updater's OWN row: cfg.UpdaterWakeState (the engine is DENIED every write there -- proven on real SQL in
        # SIv3-SupportReadSql), read only when the updater wrote it
        Get-SIUpdaterPostRollDbInitMarkSql | Should -Match "INSERT cfg\.UpdaterWakeState \(Name, Value, UpdatedBy\) VALUES \(N'DbJobPostRoll', @Value, N'caj-si-updater'\)"
        Get-SIUpdaterPostRollDbInitMarkSql -Read | Should -Match "FROM cfg\.UpdaterWakeState WHERE Name = N'DbJobPostRoll' AND UpdatedBy = N'caj-si-updater'"
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-EngineGrants.ps1')) | Should -Match ([regex]::Escape("@{ Object = 'cfg.UpdaterWakeState';   Verbs = 'INSERT, UPDATE, DELETE' }"))
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*' }).Count | Should -Be 1
        $seams = @{ Arm = $w.ArmSeam; Lists = $w.Lists; Graph = { param($m, $u, $b) throw 'x' }; GraphRoles = { $null }; Sleep = { param($s) }; TimeoutSeconds = 60; LateResultSeconds = 0; SettleWaits = @()
                    RegistryServer = 'acr.azurecr.io'; Digest = $script:RunDigest; ExitGate = { param($h) $script:PD.Exits++ } }
        # the NEXT UPDATER RUN (an image check, minutes later; no new release): the run gate is still WAIT -- still pending, warned again
        $s1 = $seams.Clone(); $s1.Gate = { param($h) [pscustomobject]@{ Go = $false; LockTaken = $false; Reason = 'still a pipeline run (test)' } }
        $r2 = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Seams $s1
        $r2.Action | Should -Be 'waits'; $w.Starts.Count | Should -Be 0
        ($w.Rows['DbJobPostRoll'] | ConvertFrom-Json).state | Should -Be 'pending'
        @($script:PF | Where-Object { $_ -like 'post-roll|si-upd-0814|*' }).Count | Should -Be 2 -Because 'the warning stays until it succeeds'
        # the run after: the gate says GO -- the job runs on the release's image, its own result row reads back, the mark is cleared
        $s2 = $seams.Clone(); $s2.Gate = { param($h) [pscustomobject]@{ Go = $true; LockTaken = $true; Reason = 'no pipeline run (test)' } }
        $r3 = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Seams $s2
        $r3.Action | Should -Be 'ok'
        $w.Starts.Count | Should -Be 1; $w.Starts[0].Image | Should -Be $script:NewImg
        $w.Grants.Contains('support-read') | Should -BeTrue
        $m3 = $w.Rows['DbJobPostRoll'] | ConvertFrom-Json
        $m3.state | Should -Be 'done'; $m3.version | Should -Be $ver
        # nothing pending any more: the next run starts nothing
        $null = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Seams $s2
        $w.Starts.Count | Should -Be 1
        # a mark of ANOTHER version is not this code's to run
        $w.Rows['DbJobPostRoll'] = '{"version":"0.0.1","state":"pending","at":"2026-12-13T00:00:00Z","lastTry":"2026-12-13T00:00:00Z","tries":1,"why":"skipped: waits"}'
        $null = Invoke-SIUpdaterPostRollDbInitPending -SIRoot $script:SIRoot -Store $w.Store -ResourceGroup 'rg' -SubscriptionId 's' -Seams $s2
        $w.Starts.Count | Should -Be 1
        # the wiring: an updater run that is NOT an update (the 15-minute image check) asks for the pending run first
        Set-RunMocks
        Mock New-SIUpdaterProStore { $script:PD.Store }
        Mock Invoke-SIUpdaterPostRollDbInitPending { $script:Seen.Add('dbinit-pending'); $null }
        Mock Invoke-SIUpdaterImageCheckRun { $script:Seen.Add('image-check'); 0 }
        Mock Invoke-SIUpdaterCustomerTrustStep { $null }
        $e = & $script:UpdEnv; $e.SI_UPDATER_MODE = 'image-check'; $e.SI_UPDATER_PRO_SQL_SERVER = 'sqlserver.example'; $e.SI_UPDATER_PRO_SQL_DATABASE = 'sqldb-si-pro'
        # (an image check holds its log lines in $global:SI_UpdaterQuiet -- let go here, or every later suite's lines vanish)
        try { $null = @(Invoke-SIUpdater -Env $e 6>&1) } finally { $global:SI_UpdaterQuiet = $null; $global:SI_ImageCheckIdle = $null }
        $script:Seen | Should -Contain 'dbinit-pending'
        [array]::IndexOf(@($script:Seen), 'dbinit-pending') | Should -BeLessThan ([array]::IndexOf(@($script:Seen), 'image-check'))
        $script:Seen | Should -Not -Contain 'manifest' -Because 'no update runs for it'
    }
    It 'with the signed grant procedure OFF, the engine grants come through the post-roll job from the new code (nothing applied only by outgoing code)' {
        $w = New-PdWorld
        $r = Invoke-PostRollDbInit $w -Env @{ SI_Setup_SignedGrantProcedure = 'false' }
        $r.Action | Should -Be 'ok'
        $envH = $w.Starts[0].Env
        $envH['SI_DBINIT_SIGNED_GRANTS'] | Should -Be '0'
        $w.Starts[0].Image | Should -Be $script:NewImg
        # what THIS code's job does with exactly that input: the engine's user, role and grants, its read right on the
        # database's own load, asset tagging's access -- the grants the updater's own path gives when the procedure is off
        . Import-SIDbInitSqlSources -SIRoot $script:SIRoot
        $in = Read-SIDbInitInput -Env $envH
        $in.Ok | Should -BeTrue -Because ([string]$in.Reason)
        $in.SignedGrants | Should -BeFalse
        $steps = @((Get-SIDbInitPlan -DbInput $in).Batches | ForEach-Object { $_.Step })
        $steps | Should -Contain 'engine'
        $steps | Should -Contain 'engine-load'
        $steps | Should -Contain 'tagging'
        @($steps | Where-Object { $_ -like 'procedure-*' }).Count | Should -Be 0 -Because 'the procedure is off: the grants are the job''s own batches'
        $sql = ((Get-SIDbInitPlan -DbInput $in).Batches | Where-Object { $_.Step -eq 'engine-load' }).Sql
        $sql | Should -Be (Get-SIEngineDatabaseGrantSql) -Because 'the same SQL the updater''s own grant path sends (Invoke-SIUpdaterEngineDatabaseGrant)'
    }
}

Describe 'the chain: a post-roll change of release N acts within release N''s own update' {
    It 'the update rolls (the updater moved), starts the post-roll run with the mode it carries, and that run reaches the post-roll steps' {
        # 1. the update of release N (run by the old updater code): it moves the updater, and starts the post-roll run --
        #    through the REAL start (its ARM is the fake: the job read, the start POST recorded)
        $w = New-World -SelfAction 'rolled'
        $script:ChainBodies = New-Object System.Collections.Generic.List[object]
        $script:ChainJob = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'main'; image = 'acr.azurecr.io/si-updater:N'; env = @() }) } } }
        $script:ChainArm = { param($m, $p, $b) if ($m -eq 'GET') { $script:ChainJob } else { $script:ChainBodies.Add($b); [pscustomobject]@{ name = 'exec-post' } } }
        $w.Seams.SecondPass = { Start-SIUpdaterSecondPass -ResourceGroup 'rg' -SubscriptionId 'sub' -JobName 'caj-si-updater' -Arm $script:ChainArm }
        $r = Invoke-Update $w
        $r.Log | Should -Match 'post-roll run: started \(exec-post\)'
        $script:ChainBodies.Count | Should -Be 1
        $mode = @($script:ChainBodies[0].containers[0].env | Where-Object { $_.name -eq 'SI_UPDATER_MODE' })[0].value
        $mode | Should -Be 'post-roll'
        # 2. the started execution (release N's image, release N's code): exactly that environment -> the post-roll steps
        Set-RunMocks
        $e = & $script:UpdEnv; $e.SI_UPDATER_MODE = $mode
        $null = @(Invoke-SIUpdater -Env $e 6>&1)
        $script:Seen | Should -Contain 'built-in-sign-in'
        $script:Seen | Should -Contain 'ai-settings'
        $script:Seen | Should -Not -Contain 'manifest'
        $script:Seen | Should -Not -Contain 'start-another'
    }
}
