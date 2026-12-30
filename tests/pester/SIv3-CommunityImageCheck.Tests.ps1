#Requires -Version 5.1
<#
    3.1.86 (owner 2026-12-07: "all solutions and all customers running the latest secure image"; framework SEC-LANE-1 G5,
    IMAGE-30MIN-1) -- THE COMMUNITY EDITION GETS THE SAME 15-MINUTE IMAGE CHECK AS PRO.

    There is ONE update client (framework PRO-COMMUNITY-SAME): caj-si-image-check runs the updater's image with
    SI_UPDATER_MODE = image-check on every install, and on a Community install (no licence, edition community) the client asks
    Invardia's ANONYMOUS Community route for its ring. What must hold, proven here end to end through the real client
    (container\updater\_shared\SI-UpdaterInvardia.ps1 Invoke-SIUpdaterFromInvardia) with only the network, the vault and the
    swap itself faked:
      * the Community ring serves an IMAGE-ONLY release of what runs (<running>.N, What's new type security, the same engine
        code) -> installed AT ONCE by the image-only path, the install route never asked, the run gate never asked (a running
        pipeline is never waited for), nothing stopped, every job's digest read back, this job aligned;
      * a CODE release on the Community ring -> NOT installed by the check (not even downloaded): one INFO line, nothing saved;
      * an image-only release of ANOTHER code version than the one that runs -> not installed (never a patch built on code the
        install does not run);
      * a running pipeline: the check still installs the image-only release and never stops the run;
      * the image check job is made and kept on EVERY install -- the install step, the release's converge and every updater run
        carry no edition condition.
    Offline: signed test manifests (a key made here), a fake vault and database, seams for the swap. PS 5.1 and pwsh 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaUpdate.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-GuardStrict.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-ImageCheckJob.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterImageCheck.ps1')
    if (-not (Get-Command -Name Test-SICommunityChannelEntry -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-CommunityUpdate.ps1') }
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

    $script:RealHttp = New-Object System.Collections.Generic.List[string]
    Mock Invoke-WebRequest { $script:RealHttp.Add([string]$Uri); throw 'no network in tests' }
    Mock Invoke-RestMethod { $script:RealHttp.Add([string]$Uri); throw 'no network in tests' }
    Mock Invoke-SIUpdaterTrackHook { }

    function script:B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $script:Rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $pub = $script:Rsa.ExportParameters($false)
    $script:Keys = @(@{ keyId = 'test-update-key'; n = (B64Url $pub.Modulus); e = (B64Url $pub.Exponent) })
    $script:Host1 = 'https://github.com/KnudsenMorten/SecurityInsight/releases/download/'
    $script:Need = @(@($script:SICommunityUpdateClientFiles) + @($script:SIUpdaterCommunityRequiredFiles) | Where-Object { $_ } | Sort-Object -Unique)
    if ($script:Need.Count -lt 5) { $script:Need = @('engine/_shared/SI-CommunityUpdate.ps1', 'engine/_shared/InvardiaUpdate.verify.ps1', 'engine/_shared/SI-InvardiaUpdate.ps1', 'setup/Invoke-SIContainerUpdate.ps1', 'container/updater/Start-SIUpdater.ps1', 'container/updater/_shared/SI-UpdaterInvardia.ps1', 'container/updater/_shared/SI-UpdaterCommunity.ps1') }

    function script:Hash([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
    # A Community release zip (the public release's layout: the SecurityInsight tree at the root). -EngineOf: the version whose
    # engine code it carries (an image patch carries the code of the release it patches); -WhatsNewType: its What's new type.
    function script:New-ComRelease([string]$Version, [string]$EngineOf = '', [string]$WhatsNewType = 'security') {
        if (-not $EngineOf) { $EngineOf = $Version }
        $dir = Join-Path $TestDrive ("crel-$Version-" + [guid]::NewGuid().ToString('N').Substring(0, 6))
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'VERSION'), $Version)
        [IO.File]::WriteAllText((Join-Path $dir 'BUILD.json'), '{"display":"' + $Version + '","commit":"A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"}')
        # the engine code of -EngineOf (the same bytes for a patch and the release it patches)
        foreach ($f in $script:Need) {
            $p = Join-Path $dir $f; New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
            [IO.File]::WriteAllText($p, "# $f $EngineOf")
        }
        New-Item -ItemType Directory -Force -Path (Join-Path $dir 'engine') | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'engine\Invoke-X.ps1'), "Write-Host engine $EngineOf")
        # the release's update script with its image-only mode (Test-SIUpdaterImageOnlyScript)
        New-Item -ItemType Directory -Force -Path (Join-Path $dir 'setup') | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'setup\Invoke-SIContainerUpdate.ps1'), 'param([switch]$Apply, [switch]$ImageOnly, $ResourceGroupName, $AcrName, $SubscriptionId)' + "`nexit 0")
        New-Item -ItemType Directory -Force -Path (Join-Path $dir 'whats-new') | Out-Null
        if ($WhatsNewType) { [IO.File]::WriteAllText((Join-Path $dir "whats-new\$Version.json"), ('{{"version":"{0}","type":"{1}"}}' -f $Version, $WhatsNewType)) }
        $hash = Get-SIEngineFingerprint -SIRoot $dir
        $zip = "$dir.zip"
        [System.IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip)
        [pscustomobject]@{ Zip = $zip; EngineHash = $hash }
    }
    function script:Url([string]$v) { "$($script:Host1)v$v/SecurityInsight-v$v.zip" }
    function script:New-ComEntry([string]$Zip, [string]$Version, [int]$Ring, [long]$Sequence) {
        $m = [ordered]@{ product = 'securityinsight'; kind = 'community'; ring = $Ring; sequence = $Sequence; version = $Version
                         sha256 = (Hash $Zip); size = (Get-Item -LiteralPath $Zip).Length; minFromVersion = $null; manualStep = $null }
        $raw = [Text.Encoding]::UTF8.GetBytes(($m | ConvertTo-Json -Compress))
        $sig = $script:Rsa.SignData($raw, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        [ordered]@{ manifestB64 = [Convert]::ToBase64String($raw); signature = [Convert]::ToBase64String($sig); keyId = 'test-update-key'; downloadUrl = (Url $Version) }
    }
    # the install's database: the engine fingerprint it recorded for the code it runs
    function script:New-ComStore([string]$EngineHash) {
        $fp = ('{{"hash":"{0}","version":"3.0.1"}}' -f $EngineHash)
        [pscustomobject]@{ Name = 'fake'; Server = ''; Database = ''
            Invoke = { param($q, $p, $m) if ($m -eq 'reader' -and "$q" -like "*N'EngineFingerprint'*") { return , @(@{ Value = $fp }) }; , @() }.GetNewClosure() }
    }
    function script:New-ComWorld($Rel, [string]$Version, [int]$Ring = 3) {
        $w = @{ Vault = @{}; ChannelReads = (New-Object System.Collections.Generic.List[string]); ProPulls = (New-Object System.Collections.Generic.List[string])
                Downloads = (New-Object System.Collections.Generic.List[string]); Gate = (New-Object System.Collections.Generic.List[string])
                Swaps = (New-Object System.Collections.Generic.List[string]); Proofs = (New-Object System.Collections.Generic.List[string])
                JobChecks = (New-Object System.Collections.Generic.List[string]); Busy = @(); Sizings = (New-Object System.Collections.Generic.List[string]) }
        $entry = New-ComEntry -Zip $Rel.Zip -Version $Version -Ring $Ring -Sequence 9
        $zip = $Rel.Zip
        $w.Seams = @{
            GetManifest = { param($u) $w.ChannelReads.Add($u); [pscustomobject]@{ Status = 200; Body = ($entry | ConvertTo-Json -Depth 6) } }.GetNewClosure()
            Http        = { param($u, $b, $k, $hn, $id) $w.ProPulls.Add($u); [pscustomobject]@{ Status = 204; Body = ''; RetryAfter = 0; Error = '' } }.GetNewClosure()
            Download    = { param($u, $f) $w.Downloads.Add($u); Copy-Item -LiteralPath $zip -Destination $f -Force; [pscustomobject]@{ Status = 200; Error = '' } }.GetNewClosure()
            ReadSecret  = { param($n) if ($w.Vault.ContainsKey($n)) { $w.Vault[$n] } else { $null } }.GetNewClosure()
            WriteSecret = { param($n, $v) $w.Vault[$n] = $v }.GetNewClosure()
            TenantId    = { '11111111-2222-3333-4444-555555555555' }
            ClaimHttp   = { param($u, $b) [pscustomobject]@{ Status = 0; Body = ''; RetryAfter = 0; Error = 'offline in tests' } }
            ReadEdition = { 'community' }
            ReadCommunityState = { '' }
            RetrySleep  = { param($s) }
            Now         = { [datetime]'2026-12-07T10:00:00Z' }
            CommunityTrustedKeys = { $script:Keys }
            PreRoll     = { [pscustomobject]@{ Go = $true; Reason = ''; Environment = [pscustomobject]@{ LoginServer = 'regexample.azurecr.io'; UpdaterId = '/subscriptions/sub/resourceGroups/rg/providers/Microsoft.App/jobs/caj-si-updater'; UpdaterImage = 'regexample.azurecr.io/si-updater:v3.0.1-build'; Record = $null; JobNames = @('caj-si-flow') } } }
            PostRoll    = { param($r, $v, $c) [pscustomobject]@{ Code = 0; Text = "post-roll $v" } }
            SelfRetry   = { $null }
            SizingPass  = { param($why) $w.Sizings.Add([string]$why); $true }.GetNewClosure()
            # a pipeline run IS going: the image check must never ask (or wait on) the run gate
            RunGate     = { param($h) $w.Gate.Add('asked'); [pscustomobject]@{ Go = $false; Verdict = 'Defer'; Kind = 'run'; Reason = 'a pipeline run is going'; RunId = 'run-1'; LockTaken = $false; Holder = '' } }.GetNewClosure()
            ImageOnlyRun = { param($si, $v, $c, $envr) $w.Swaps.Add($v); [pscustomobject]@{ Code = 0; Result = 'done'; Component = ''; Why = 'every part runs the patched image'; SelfAction = 'kept' } }.GetNewClosure()
            ImageOnlyPrune = { param($healthy) }
            ImageOnlyPendingPrune = { }
            ReadWaits   = { throw 'the image check must never read the nightly update''s wait mark' }
            WriteWaits  = { param($v) throw 'the image check must never write the nightly update''s wait mark' }
            ImageCheckJob = { $w.JobChecks.Add('aligned') }.GetNewClosure()
            DeadIdentities = { }
            DigestProof = { param($v) $w.Proofs.Add($v); [pscustomobject]@{ Ok = $true; Checked = 3; Lines = @('caj-si-flow -- OK'); Why = ('every job on an image of {0} (3) runs the digest its build produced -- read back' -f $v) } }.GetNewClosure()
            ImageCheckBusy = { $w.Busy }.GetNewClosure()
        }
        $w
    }
    function script:Invoke-ComCheck($World, $Store, [string]$Deployed = '3.0.1', [int]$Ring = 3) {
        $global:SI_UpdaterQuiet = $null; $global:SI_ImageCheckIdle = $null
        $e = @{ SI_UPDATER_RING = "$Ring"; SI_UPDATER_MODE = 'image-check' }
        $ringRec = "$($e['SI_UPDATER_RING'])"; $World.Seams['InstallRing'] = { $ringRec }.GetNewClosure()   # DATA-SI3-B011: the harness's ring is the RECORDED ring (cfg.InstallState 'Ring'); the job's SI_UPDATER_RING is never read
        $out = @(Invoke-SIUpdaterFromInvardia -Env $e -SubscriptionId 'sub' -ResourceGroup 'rg' -AcrName 'acr' -Store $Store -Deployed $Deployed `
                    -SIRoot $script:SIRoot -Seams $World.Seams -Work (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 6>&1 | ForEach-Object { $_ })
        $lines = @($out | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" } | Where-Object { $_.Trim() })
        [pscustomobject]@{ Code = (@($out | Where-Object { $_ -is [int] }) | Select-Object -Last 1); Lines = $lines; Log = ($lines -join "`n")
                           State = $(if ($World.Vault['SI-Update-State']) { ConvertFrom-SIInvardiaUpdateState -Json $World.Vault['SI-Update-State'] } else { $null }) }
    }
}
AfterAll {
    if ($script:Rsa) { $script:Rsa.Dispose() }
    Remove-Variable -Name SI_UpdaterQuiet, SI_ImageCheckIdle -Scope Global -ErrorAction SilentlyContinue
    $script:RealHttp.Count | Should -Be 0 -Because 'no test may reach the network'
}

Describe 'the Community edition''s 15-minute image check (one client, the anonymous Community route)' -Tag 'none' {
    BeforeEach {
        Mock Invoke-SIUpdaterRoll { throw 'the full roll never runs in an image check' }
        Mock Invoke-SIUpdaterArm { $null }
        Mock Save-SIUpdaterInstalledRecord { $true }
    }
    It 'the Community ring serves an IMAGE-ONLY release of what runs: installed AT ONCE by the image-only path -- no run gate (a running pipeline is never waited for or stopped), no install route, every job''s digest read back' {
        $rel = New-ComRelease -Version '3.0.1.1' -EngineOf '3.0.1'
        $w = New-ComWorld -Rel $rel -Version '3.0.1.1'
        $r = Invoke-ComCheck -World $w -Store (New-ComStore $rel.EngineHash)
        $r.Code | Should -Be 0 -Because $r.Log
        $w.ChannelReads | Should -Be @('https://invardia.com/api/updates/securityinsight/community/3') -Because 'the anonymous Community route of this ring'
        $w.ProPulls.Count | Should -Be 0 -Because 'a Community install without a licence never asks the install route'
        $r.Log | Should -Match 'image check: ring 3 has 3\.0\.1\.1, an image-only \(security\) release of the 3\.0\.1 this install runs -- it is installed now'
        @($w.Swaps) | Should -Be @('3.0.1.1') -Because 'the short image-only path swaps the images'
        $w.Gate.Count | Should -Be 0 -Because 'the image check never asks the run gate: a running pipeline is never waited for'
        @($w.Proofs) | Should -Be @('3.0.1.1')
        $w.JobChecks.Count | Should -Be 1 -Because 'the image check job follows the updater''s image'
        $w.Sizings.Count | Should -Be 0 -Because 'none of the nightly steps run in an image check'
        $r.State.code.appliedVersion | Should -Be '3.0.1.1'
        $r.State.source | Should -Be 'community'
    }
    It 'NEGATIVE: a CODE release on the Community ring is NOT installed by the check -- not downloaded, nothing swapped, one INFO line' {
        $rel = New-ComRelease -Version '3.0.2' -WhatsNewType 'feature'
        $w = New-ComWorld -Rel $rel -Version '3.0.2'
        $r = Invoke-ComCheck -World $w -Store (New-ComStore $rel.EngineHash)
        $r.Code | Should -Be 0
        $r.Lines.Count | Should -Be 1 -Because $r.Log
        $r.Lines[0] | Should -Match 'image check: ring 3 has 3\.0\.2, not an image-only release .* the nightly update installs it, this check does not'
        $w.Downloads.Count | Should -Be 0
        $w.Swaps.Count | Should -Be 0
        $w.Vault.ContainsKey('SI-Update-State') | Should -BeFalse -Because 'the nightly update''s state stays as it is'
    }
    It 'NEGATIVE: an image patch of ANOTHER code version than the one that runs is never installed (never a patch built on code the install does not run)' {
        $rel = New-ComRelease -Version '3.0.2.1' -EngineOf '3.0.2'
        $w = New-ComWorld -Rel $rel -Version '3.0.2.1'
        $r = Invoke-ComCheck -World $w -Store (New-ComStore 'another-engine') -Deployed '3.0.1'
        $r.Code | Should -Be 0
        $r.Log | Should -Match 'image check: ring 3 has 3\.0\.2\.1, not an image-only release of the 3\.0\.1 this install runs'
        $w.Downloads.Count | Should -Be 0
        $w.Swaps.Count | Should -Be 0
    }
    It 'NEGATIVE: a four-part release whose engine code differs from what runs is refused by the package proof -- not swapped' {
        $rel = New-ComRelease -Version '3.0.1.1' -EngineOf '3.0.1'
        $w = New-ComWorld -Rel $rel -Version '3.0.1.1'
        $r = Invoke-ComCheck -World $w -Store (New-ComStore 'the-engine-the-install-recorded-is-another')
        $r.Code | Should -Be 0
        $r.Log | Should -Match 'image check: 3\.0\.1\.1 is not an image-only release of what runs'
        $w.Swaps.Count | Should -Be 0
        $w.Gate.Count | Should -Be 0
    }
    It 'the image check job is made and kept on EVERY install: the install step, the converge and every updater run carry no edition condition' {
        $inst = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SIUpdaterJob.ps1'))
        $at = $inst.IndexOf('Invoke-SIImageCheckJobEnsure -Arm')
        $at | Should -BeGreaterThan 0
        # the 3b block: from its Step line to the ensure call -- no Community / edition branch around it
        $blk = $inst.Substring($inst.IndexOf("Step '3b. The image check"), $at - $inst.IndexOf("Step '3b. The image check"))
        $blk | Should -Not -Match '(?i)community|edition'
        $start = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $line = @($start -split "`n" | Where-Object { $_ -match 'Invoke-SIUpdaterImageCheckJob -SubscriptionId' })
        $line.Count | Should -BeGreaterThan 0
        foreach ($l in $line) { $l | Should -Not -Match '(?i)community|edition' }
        # the client's image-check key gate lets the anonymous Community route through (it needs no install key)
        $cli = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'))
        $cli | Should -Match ([regex]::Escape("if (-not `$claim.HasKey -and `$route -ne 'community') { if (`$imgCheck)"))
    }
}
