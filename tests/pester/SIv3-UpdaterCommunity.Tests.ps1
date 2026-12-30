#Requires -Version 5.1
<#
    SI #1207 (framework PRO-COMMUNITY-SAME, owner 2026-11-11: "it must be same pro community") -- ONE UPDATE CLIENT FOR BOTH
    EDITIONS. A Community install runs the SAME flow as Pro (container/updater/_shared/SI-UpdaterInvardia.ps1,
    Invoke-SIUpdaterFromInvardia): the same install key slot and claim, ring, run gate, roll, state, failure reports. ONLY the
    manifest address and its credential differ: without a licence, a Community install reads Invardia's ANONYMOUS Community
    route for its ring (container/updater/_shared/SI-UpdaterCommunity.ps1) and takes the public release zip. Rings 0-3 for
    both. An existing Community install's earlier state row (cfg.InstallState 'CommunityUpdateState') is carried over.

    EVERYTHING IS OFFLINE. The route, the download, the vault, the run gate, the roll and the database are seams or mocks;
    manifests are signed with a TEST key made here (never Invardia's), passed as the trust list; a real HTTP call fails the
    test. Needs no Pro file: the one client ships in the Community copy too.
#>

BeforeAll {
    $global:SI_InstallNames = [pscustomobject]@{ acr = 'acrsi' }   # DATA-SI3-043: the registry is the install record's (the job's SI_UPDATER_ACR is never read)
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    Mock Get-SIUpdaterRegistryProblem { '' }   # 3.1.115 review B-S1: the run's check of the record's registry in its own resource group (its own test: SIv3-InstallTopology)
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaUpdate.ps1')
    if (-not (Get-Command -Name Test-SICommunityChannelEntry -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-CommunityUpdate.ps1') }
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

    $script:RealHttp = New-Object System.Collections.Generic.List[string]
    Mock Invoke-WebRequest { $script:RealHttp.Add([string]$Uri); throw 'no network in tests' }
    Mock Invoke-RestMethod { $script:RealHttp.Add([string]$Uri); throw 'no network in tests' }
    # the run's stages to Invardia are their own suite (SIv3-UpdateTrack); here they are recorded only
    $script:Tracked = New-Object System.Collections.Generic.List[string]
    $script:TrackedKey = New-Object System.Collections.Generic.List[string]   # ... with leave to use the stored install key
    Mock Invoke-SIUpdaterTrackHook { $script:Tracked.Add([string]$What); if (-not $NoKey) { $script:TrackedKey.Add([string]$What) } }

    function script:B64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $script:Rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $script:Other = [System.Security.Cryptography.RSA]::Create(2048)
    $pub = $script:Rsa.ExportParameters($false)
    $script:Keys = @(@{ keyId = 'test-update-key'; n = (B64Url $pub.Modulus); e = (B64Url $pub.Exponent) })
    $script:Host1 = 'https://github.com/KnudsenMorten/SecurityInsight/releases/download/'
    # what a release must carry for the one client to keep updating the install (read from the client itself)
    $script:Need = @(@($script:SICommunityUpdateClientFiles) + @($script:SIUpdaterCommunityRequiredFiles) | Where-Object { $_ } | Sort-Object -Unique)
    if ($script:Need.Count -lt 5) { $script:Need = @('engine/_shared/SI-CommunityUpdate.ps1', 'engine/_shared/InvardiaUpdate.verify.ps1', 'engine/_shared/SI-InvardiaUpdate.ps1', 'setup/Invoke-SIContainerUpdate.ps1', 'container/updater/Start-SIUpdater.ps1', 'container/updater/_shared/SI-UpdaterInvardia.ps1', 'container/updater/_shared/SI-UpdaterCommunity.ps1') }

    function script:Hash([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() }
    # A Community release zip: VERSION (-ArchiveVersion when it should lie), the files an update needs (-Omit one), BUILD.json.
    function script:New-Release([string]$Version, [string]$ArchiveVersion = '', [string]$Omit = '') {
        $dir = Join-Path $TestDrive ("rel-$Version-" + [guid]::NewGuid().ToString('N').Substring(0, 6))
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'VERSION'), $(if ($ArchiveVersion) { $ArchiveVersion } else { $Version }))
        [IO.File]::WriteAllText((Join-Path $dir 'BUILD.json'), '{"display":"' + $Version + '","commit":"A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"}')
        foreach ($f in $script:Need) {
            if ($f -eq $Omit) { continue }
            $p = Join-Path $dir $f; New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
            [IO.File]::WriteAllText($p, "# $f $Version")
        }
        $zip = "$dir.zip"
        [System.IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip)
        $zip
    }
    function script:Url([string]$v) { "$($script:Host1)v$v/SecurityInsight-v$v.zip" }
    function script:New-Entry([string]$Zip, [string]$Version, [int]$Ring, [long]$Sequence, [hashtable]$Extra = @{}, $Signer = $script:Rsa, [string]$DownloadUrl) {
        $m = [ordered]@{ product = 'securityinsight'; kind = 'community'; ring = $Ring; sequence = $Sequence; version = $Version
                         sha256 = (Hash $Zip); size = (Get-Item -LiteralPath $Zip).Length; minFromVersion = $null; manualStep = $null }
        foreach ($k in $Extra.Keys) { $m[$k] = $Extra[$k] }
        $raw = [Text.Encoding]::UTF8.GetBytes(($m | ConvertTo-Json -Compress))
        $sig = $Signer.SignData($raw, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if (-not $DownloadUrl) { $DownloadUrl = Url $Version }
        [ordered]@{ manifestB64 = [Convert]::ToBase64String($raw); signature = [Convert]::ToBase64String($sig); keyId = 'test-update-key'; downloadUrl = $DownloadUrl }
    }
    function script:New-Channel([hashtable]$Rings) {
        $r = [ordered]@{}; foreach ($k in ($Rings.Keys | Sort-Object)) { $r["$k"] = $Rings[$k] }
        ([ordered]@{ schema = 1; product = 'securityinsight'; rings = $r } | ConvertTo-Json -Depth 6)
    }
    # The world: Invardia's Community route, URL -> zip, the install's Key Vault, the earlier Community state row, what the
    # gate answers, and a record of every step.
    function script:New-World([string]$Channel, [hashtable]$Files = @{}, [string]$OldRow = '', $Gate = $null, [string]$Edition = 'community') {
        $w = @{ Channel = $Channel; Files = $Files; Vault = @{}; OldRow = $OldRow; Gate = $Gate; Edition = $Edition
                ChannelReads = (New-Object System.Collections.Generic.List[string]); ProPulls = (New-Object System.Collections.Generic.List[string])
                Downloads = (New-Object System.Collections.Generic.List[string]); PostRolls = (New-Object System.Collections.Generic.List[string])
                Sizings = (New-Object System.Collections.Generic.List[string]); Waits = (New-Object System.Collections.Generic.List[string])
                RetryWaits = (New-Object System.Collections.Generic.List[int]) }
        if (-not $w.Gate) { $w.Gate = [pscustomobject]@{ Go = $true; Verdict = 'Go'; Kind = ''; Reason = 'no pipeline run is going'; RunId = ''; LockTaken = $false; Holder = '' } }
        $w.Seams = @{
            # Invardia's anonymous Community route, faked: GET .../community/<ring> -> 200 + the ring's signed entry, 204 when
            # nothing is released to it; $w.Status forces an answer (404, 500); a Channel that is no JSON is the body as is
            GetManifest = { param($u) $w.ChannelReads.Add($u)
                            if ($w.Status) { return [pscustomobject]@{ Status = [int]$w.Status; Body = '' } }
                            $c = $null; try { $c = $w.Channel | ConvertFrom-Json -ErrorAction Stop } catch { $c = $null }
                            if (-not $c -or -not $c.PSObject.Properties['rings']) { return [pscustomobject]@{ Status = 200; Body = [string]$w.Channel } }
                            # (#1722: the query of a call with updates off -- ?featureUpdatesOff=true&runningVersion=... -- is not the ring)
                            $ringNo = (([string]$u -split '\?')[0] -split '/')[-1]
                            $e = $c.rings.PSObject.Properties[$ringNo]
                            if (-not $e) { return [pscustomobject]@{ Status = 204; Body = '' } }
                            [pscustomobject]@{ Status = 200; Body = ($e.Value | ConvertTo-Json -Depth 6) } }.GetNewClosure()
            # the install route (a licensed install) -- never asked by a Community install without a licence
            Http        = { param($u, $b, $k, $hn, $id) $w.ProPulls.Add($u); [pscustomobject]@{ Status = 204; Body = ''; RetryAfter = 0; Error = '' } }.GetNewClosure()
            Download    = { param($u, $f) $w.Downloads.Add($u); if (-not $w.Files.ContainsKey($u)) { throw "404 $u" }; Copy-Item -LiteralPath $w.Files[$u] -Destination $f -Force; [pscustomobject]@{ Status = 200; Error = '' } }.GetNewClosure()
            ReadSecret  = { param($n) if ($w.Vault.ContainsKey($n)) { $w.Vault[$n] } else { $null } }.GetNewClosure()
            WriteSecret = { param($n, $v) $w.Vault[$n] = $v }.GetNewClosure()
            TenantId    = { '11111111-2222-3333-4444-555555555555' }
            # the install key claim (an install with a licence and no key): Invardia is not reached in a test
            ClaimHttp   = { param($u, $b) [pscustomobject]@{ Status = 0; Body = ''; RetryAfter = 0; Error = 'offline in tests' } }
            ReadEdition = { $w.Edition }.GetNewClosure()
            # a 503 / 429 is asked again after Retry-After (Invoke-SIInvardiaRetry): recorded, never slept in a test
            RetrySleep  = { param($s) $w.RetryWaits.Add([int]$s) }.GetNewClosure()
            ReadCommunityState = { $w.OldRow }.GetNewClosure()
            Now         = { [datetime]'2026-10-27T18:30:00Z' }
            CommunityTrustedKeys = { $script:Keys }
            PreRoll     = { [pscustomobject]@{ Go = $true; Reason = ''; Environment = $null } }
            PostRoll    = { param($r, $v, $c) $w.PostRolls.Add("$v|$c"); [pscustomobject]@{ Code = 0; Text = "this environment now runs SecurityInsight $v" } }.GetNewClosure()
            SizingPass  = { param($why) $w.Sizings.Add($why) }.GetNewClosure()
            SelfRetry   = { $null }
            RunGate     = { param($h) $w.Gate }.GetNewClosure()
            ReadWaits   = { $null }
            WriteWaits  = { param($v) $w.Waits.Add("$v") }.GetNewClosure()
        }
        $w
    }
    function script:Invoke-Run($World, [string]$Deployed = '3.0.0', [hashtable]$Env = @{}, [string[]]$Blocked = @(), [switch]$SecurityOnly) {
        $ringRec = "$($Env['SI_UPDATER_RING'])"; $World.Seams['InstallRing'] = { $ringRec }.GetNewClosure()   # DATA-SI3-B011: the harness's ring is the RECORDED ring (cfg.InstallState 'Ring'); the job's SI_UPDATER_RING is never read
        $log = @(Invoke-SIUpdaterFromInvardia -SecurityOnly:$SecurityOnly -Env $Env -SubscriptionId 'sub' -ResourceGroup 'rg' -AcrName 'acr' -Blocked $Blocked -Store $null -Deployed $Deployed `
                    -SIRoot $script:SIRoot -Seams $World.Seams -Work (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 6>&1 | ForEach-Object { $_ })
        $rc = @($log | Where-Object { $_ -is [int] }) | Select-Object -Last 1
        [pscustomobject]@{ Code = $rc; Log = (@($log | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" }) -join "`n")
                           State = (ConvertFrom-SIInvardiaUpdateState -Json ([string]$World.Vault['SI-Update-State'])) }
    }
    $script:Z301 = New-Release '3.0.1'
}

AfterAll {
    $script:RealHttp.Count | Should -Be 0 -Because 'no test may reach the network'
}

Describe 'ONE update client: a Community install runs the Pro flow, only the manifest address differs' -Tag 'none' {
    BeforeEach {
        $script:Rolls = New-Object System.Collections.Generic.List[object]
        $script:RollCode = 0
        # the extracted release's VERSION is read AT the roll
        Mock Invoke-SIUpdaterRoll { $script:Rolls.Add([pscustomobject]@{ Root = $SIRoot; RootVersion = [IO.File]::ReadAllText((Join-Path $SIRoot 'VERSION')); Version = $Version; Commit = $Commit; Store = $Store }); [pscustomobject]@{ Code = $script:RollCode; Held = $false; Reason = '' } }
    }
    It 'there is no edition fork any more: no Get-SIUpdaterEditionPath, no Invoke-SIUpdaterFromCommunity; Start-SIUpdater loads only the one client' {
        Get-Command -Name Get-SIUpdaterEditionPath -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-Command -Name Invoke-SIUpdaterFromCommunity -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        $start = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $start | Should -Not -Match 'SI_UpdaterEdition' -Because 'nothing in the updater switches on the edition'
        $start | Should -Not -Match "_shared/SI-UpdaterCommunity\.ps1'\)" -Because 'Start-SIUpdater never loads a second client'
        $start | Should -Match "_shared/SI-UpdaterInvardia\.ps1"
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1')) | Should -Match "'SI-UpdaterCommunity\.ps1'" -Because 'the Community route is a part of the one client'
    }
    It '#1845: the edition could not be READ -- nothing is asked with an install key; read and empty -- as before; an install on the install route goes on' {
        $x = Get-SIUpdaterEditionKnown -Seams @{ Edition = { '' }; EditionRow = { throw 'HTTP 503' } }
        $x.NotKnown | Should -BeTrue; $x.Why | Should -Match 'could not be read: HTTP 503'
        (Get-SIUpdaterEditionKnown -Seams @{ Edition = { '' }; EditionRow = { '' } }).NotKnown | Should -BeFalse
        (Get-SIUpdaterEditionKnown -Seams @{ Edition = { '' }; EditionRow = { 'Pro' } }).Edition | Should -Be 'pro'
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'))
        $t | Should -Match 'if \(\$edKnown\.NotKnown -and \[string\]\$state\.channel -ne ''invardia''\) \{ \[pscustomobject\]@\{ Installed = \$false; Refused = \$false; UseKey = \$false; NotKnown = \$true'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1')) | Should -Match '\$connRoute = if \(\$connEd\.NotKnown\) \{ ''community'' \}'
    }
    It 'the manifest address follows the licence, then the recorded edition -- never the files the image carries' {
        (Resolve-SIUpdaterUpdateRoute -HasLicence $true -Edition 'community').Route | Should -Be 'invardia' -Because 'a licence decides'
        (Resolve-SIUpdaterUpdateRoute -HasLicence $false -Edition 'community').Route | Should -Be 'community'
        # DATA-SI3-B011: -Source is the setting SI_Updater_Source (the install's database), never the job's SI_UPDATER_SOURCE
        (Resolve-SIUpdaterUpdateRoute -HasLicence $false -Edition '' -Source 'community').Route | Should -Be 'community' -Because 'no record yet: the update source set for this install'
        (Resolve-SIUpdaterUpdateRoute -HasLicence $false -Edition 'pro' -Source 'community').Route | Should -Be 'invardia' -Because 'a Pro install waiting for its licence never takes the Community package'
        (Resolve-SIUpdaterUpdateRoute -HasLicence $false -Edition '' -Source 'invardia').Route | Should -Be 'invardia'
    }
    It '3.1.122: recorded Community, the install route taken before, the licence not readable: not known -- nothing is updated, the state stays; once it is read again the licence decides as before' {
        (Resolve-SIUpdaterUpdateRoute -LicenceNotKnown -Edition 'community' -Channel 'invardia').Route | Should -BeExactly ''
        (Resolve-SIUpdaterUpdateRoute -LicenceNotKnown -Edition 'community' -Channel 'community').Route | Should -Be 'community'
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $st = ConvertFrom-SIInvardiaUpdateState -Json $null; $st.channel = 'invardia'; $before = ConvertTo-SIInvardiaUpdateStateJson -State $st
        $w.Vault['SI-Update-State'] = $before; $w.Vault['SI-License'] = 'a licence file'; $w.Down = $true
        $w.Seams.ReadSecret = { param($n) if ($w.Down -and $n -eq 'SI-License') { throw 'the vault did not answer' }; if ($w.Vault.ContainsKey($n)) { $w.Vault[$n] } else { $null } }.GetNewClosure()
        $script:Rolls.Clear(); $r = Invoke-Run $w
        $r.Code | Should -Be 1 -Because $r.Log
        $r.Log | Should -Match 'the recorded edition \(Community\) does not fit the route this install took before -- nothing is updated in this run'
        $w.ChannelReads.Count | Should -Be 0; $w.ProPulls.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
        $w.Vault['SI-Update-State'] | Should -BeExactly $before
        # read again, it is a licence that verifies and names this tenant
        $w.Seams.TenantId = { '11111111-2222-3333-4444-555555555555' }; $w.Seams.CurrentLicence = { [pscustomobject]@{ Status = 'Valid'; TenantIds = @('11111111-2222-3333-4444-555555555555') } }
        $w.Down = $false; $r = Invoke-Run $w
        $r.Log | Should -Match 'a licence is installed: Invardia''s install route'
        $w.ChannelReads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0 -Because 'never the Community package'
    }
    It '3.1.122: a licence that could not be READ is not known, never "no licence": the recorded edition decides; without one nothing is updated and the run says so' {
        (Resolve-SIUpdaterUpdateRoute -LicenceNotKnown -Edition 'pro' -Source 'community').Route | Should -Be 'invardia'
        (Resolve-SIUpdaterUpdateRoute -LicenceNotKnown -Edition 'community').Route | Should -Be 'community'
        (Resolve-SIUpdaterUpdateRoute -LicenceNotKnown -Edition '' -Source 'community').Route | Should -BeExactly '' -Because 'a setting beside a failed read is not the edition'
        # the whole run, with a newer release waiting on the Community route
        foreach ($c in @(@{ Edition = ''; Code = 1; Reads = 0 }, @{ Edition = 'pro'; Code = $null; Reads = 0 }, @{ Edition = 'community'; Code = 0; Reads = 1 })) {
            $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 } -Edition $c.Edition
            $w.Seams.ReadSecret = { param($n) if ($n -eq 'SI-License') { throw 'the vault did not answer' }; if ($w.Vault.ContainsKey($n)) { $w.Vault[$n] } else { $null } }.GetNewClosure()
            Mock Get-SIUpdaterSettingText { if ($Name -eq 'SI_Updater_Source') { 'community' } else { '' } }
            $script:Rolls.Clear(); $r = Invoke-Run $w
            if ($null -ne $c.Code) { $r.Code | Should -Be $c.Code -Because $r.Log }
            $w.ChannelReads.Count | Should -Be $c.Reads -Because "recorded edition '$($c.Edition)': $($r.Log)"
            $r.Log | Should -Match 'WARNING: whether a licence is installed could not be read \(the Key Vault did not give it: the vault did not answer\)'
            if ($c.Reads) { $script:Rolls.Count | Should -Be 1 } else { $script:Rolls.Count | Should -Be 0; $w.Downloads.Count | Should -Be 0 }
            if (-not $c.Edition) { $r.Log | Should -Match 'nothing is updated in this run; the next run asks again'; $w.Vault.Count | Should -Be 0 -Because 'the update state is not written over'; $w.ProPulls.Count | Should -Be 0 }
        }
    }
    It 'ring 3 has a newer release: the anonymous route read, verified, downloaded, size + SHA-256 checked, extracted, ROLLED; post-roll; the sequence recorded in the one state' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.Code | Should -Be 0
        $w.ChannelReads | Should -Be @('https://invardia.com/api/updates/securityinsight/community/3') -Because 'Invardia''s anonymous Community route for this ring'
        $w.ProPulls.Count | Should -Be 0 -Because 'the install route is never asked without a licence'
        $w.Downloads | Should -Be @((Url '3.0.1'))
        $script:Rolls.Count | Should -Be 1
        $script:Rolls[0].Version | Should -Be '3.0.1'
        $script:Rolls[0].RootVersion | Should -Be '3.0.1' -Because 'the roll runs the EXTRACTED release'
        $script:Rolls[0].Commit | Should -Be 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
        $w.PostRolls | Should -Be @('3.0.1|a1b2c3d4e5f60718293a4b5c6d7e8f9012345678')
        $r.State.code.appliedSequence | Should -Be 7; $r.State.code.appliedVersion | Should -Be '3.0.1'; $r.State.code.appliedRing | Should -Be 3
        $r.State.source | Should -Be 'community'; $r.State.channel | Should -Be 'community'
        $r.Log | Should -Match 'install key: off' -Because 'the same key slot and claim run for every install (no licence = no key, said)'
        $w.Sizings.Count | Should -Be 0 -Because 'a roll sizes the install itself'
        $script:Tracked | Should -Contain 'open' -Because 'the run is tracked the same way as Pro'
    }
    It 'rings 0-3 for both editions: a Community install on ring 0 or 1 reads that ring' {
        foreach ($ring in 0, 1, 2) {
            $w = New-World (New-Channel @{ $ring = (New-Entry $script:Z301 '3.0.1' $ring 4) }) @{ (Url '3.0.1') = $script:Z301 }
            $r = Invoke-Run $w -Env @{ SI_UPDATER_RING = "$ring" }
            $r.Code | Should -Be 0
            $w.ChannelReads | Should -Be @("https://invardia.com/api/updates/securityinsight/community/$ring")
            $r.State.code.appliedSequence | Should -Be 4; $r.State.code.appliedRing | Should -Be $ring
        }
        { Get-SIUpdaterCommunityManifestUri -BaseUrl 'https://x' -Ring 0 } | Should -Not -Throw
        { Get-SIUpdaterCommunityManifestUri -BaseUrl 'https://x' -Ring 4 } | Should -Throw
    }
    It 'no ring recorded: the Community route takes ring 3 (broad); the install route keeps "no ring, no pull"' {
        (Resolve-SIUpdaterInvardiaRing -DefaultRing 3 -Channel community).Ring | Should -Be 3
        (Resolve-SIUpdaterInvardiaRing).Ring | Should -BeNullOrEmpty
        (Resolve-SIUpdaterInvardiaRing -RecordedRing '1' -DefaultRing 3 -Channel community).Ring | Should -Be 1 -Because 'ring 1 is a ring for a Community install too (the recorded ring)'
    }
    It 'the community base is Invardia''s; a test seam may name another (https only); http is refused and Invardia read; the job''s SI_UPDATER_COMMUNITY_BASE_URL is never read (DATA-SI3-B011)' {
        $w0 = New-World (New-Channel @{}) @{}
        $null = Invoke-Run $w0 -Env @{ SI_UPDATER_COMMUNITY_BASE_URL = 'https://test.example' }
        $w0.ChannelReads | Should -Be @('https://invardia.com/api/updates/securityinsight/community/3')
        $w = New-World (New-Channel @{}) @{}; $w.Seams['CommunityBaseUrl'] = 'https://test.example'
        $null = Invoke-Run $w
        $w.ChannelReads | Should -Be @('https://test.example/api/updates/securityinsight/community/3')
        $w2 = New-World (New-Channel @{}) @{}; $w2.Seams['CommunityBaseUrl'] = 'http://test.example'
        $r2 = Invoke-Run $w2
        $w2.ChannelReads | Should -Be @('https://invardia.com/api/updates/securityinsight/community/3')
        $r2.Log | Should -Match 'not https'
    }
    It 'nothing released to the ring (204): none, nothing downloaded, the sizes checked, exit 0' {
        $w = New-World (New-Channel @{ 2 = (New-Entry $script:Z301 '3.0.1' 2 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.Code | Should -Be 0; $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
        $r.State.code.lastAction | Should -Be 'none'
        $w.Sizings.Count | Should -Be 1
    }
    It 'Invardia answers 404 or 5xx: nothing changes, exit 0, the state says why' {
        $w = New-World (New-Channel @{}) @{}; $w.Status = 404
        $r = Invoke-Run $w
        $r.Code | Should -Be 0; $r.State.code.lastAction | Should -Be 'notfound'; $r.State.lastError | Should -Match '404'
        $w2 = New-World (New-Channel @{}) @{}; $w2.Status = 503
        $r2 = Invoke-Run $w2
        $r2.Code | Should -Be 0; $r2.State.code.lastAction | Should -Be 'network'
    }
    It '#1493 (Invardia''s rule): only a passing fault is a retry -- <Status> gives <Want> in the heartbeat' -ForEach @(
        @{ Status = 403; Action = 'error';   Want = 'failed' }
        @{ Status = 410; Action = 'error';   Want = 'failed' }
        @{ Status = 503; Action = 'network'; Want = 'nothing-to-do' }
        @{ Status = 500; Action = 'network'; Want = 'nothing-to-do' }
        @{ Status = 429; Action = 'network'; Want = 'nothing-to-do' }
    ) {
        # the heartbeat's own reading of the state row (its row helpers live in SI-HeartbeatJob.ps1)
        if (-not (Get-Command -Name Get-SIHeartbeatRowValue -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1') }
        if (-not (Get-Command -Name Get-SIHeartbeatUpdate -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1') }
        $w = New-World (New-Channel @{}) @{}; $w.Status = $Status
        $w.Seams.Revisions = { [pscustomobject]@{ Ok = $true; Text = 'only the newest revision answers' } }   # (the one other step that may set an error)
        $r = Invoke-Run $w
        $r.Code | Should -Be 0 -Because 'nothing was changed'
        $script:Rolls.Count | Should -Be 0
        $r.State.code.lastAction | Should -Be $Action
        if ($Action -eq 'error') { "$($r.State.lastError)" | Should -Match ('answered {0}' -f $Status) } else { "$($r.State.lastError)" | Should -Be '' }
        $now = [datetime]::UtcNow
        $row = @([pscustomobject]@{ K = 'state'; Name = 'UpdateState'; S = $null; T1 = $now; T2 = $null; T3 = $null; T4 = $null; N1 = $null; Txt = (ConvertTo-SIInvardiaUpdateStateJson -State $r.State -Compact); Txt2 = $null })
        (Get-SIHeartbeatUpdate -Rows $row -Installed '3.0.0' -UpdaterCron '' -NowUtc $now).lastUpdaterResult | Should -Be $Want
    }
    It 'the jobs run the version the ring names: current -- nothing downloaded or rolled, the sequence counts as applied, the sizes are checked' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w -Deployed '3.0.1'
        $r.Code | Should -Be 0
        $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
        $r.State.code.appliedSequence | Should -Be 7
        $w.Sizings.Count | Should -Be 1
    }
    It 'a manualStep HOLDS the release (nothing downloaded); an Admin''s acceptance (kind community or code, <n>) releases exactly it (DATA-SI3-B011: a Settings page row, never the job''s variable)' {
        $e = New-Entry $script:Z301 '3.0.1' 3 8 -Extra @{ manualStep = 'make a database backup first' }
        $w = New-World (New-Channel @{ 3 = $e }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.Code | Should -Be 0; $r.State.code.lastAction | Should -Be 'hold'; $r.State.code.hold | Should -Not -BeNullOrEmpty
        $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
        foreach ($acc in '{"kind":"community","sequence":8}', '{"kind":"code","sequence":8}') {
            $script:Rolls.Clear()
            $w2 = New-World (New-Channel @{ 3 = $e }) @{ (Url '3.0.1') = $script:Z301 }
            $accRow = $acc; $w2.Seams['ManualStepAccept'] = { @($accRow) }.GetNewClosure()
            $null = Invoke-Run $w2
            $script:Rolls.Count | Should -Be 1 -Because $acc
        }
    }
    It 'forward-only (the Pro rule): a FIRST entry that names a version older than the jobs run is held, never rolled back to' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 5) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w -Deployed '3.0.2'
        $r.Log | Should -Match 'never moves the jobs backward'
        $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
    }
    It '#1677 (ROLLBACK-MARK-1): after a release was applied, a higher sequence naming an older version rolls ONLY with the signed "rollback": true' {
        $old = '{"seq":9,"ver":"3.0.2","ring":3,"at":"2026-10-20T18:30:00Z"}'
        # no mark, or the mark only beside the signed bytes: refused, nothing downloaded, nothing applied
        $plain = New-Entry $script:Z301 '3.0.1' 3 10
        $unsigned = New-Entry $script:Z301 '3.0.1' 3 10; $unsigned['rollback'] = $true; $unsigned['manifest'] = @{ rollback = $true }
        foreach ($e in $plain, $unsigned) {
            $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]
            $script:Rolls.Clear()
            $w = New-World (New-Channel @{ 3 = $e }) @{ (Url '3.0.1') = $script:Z301 } -OldRow $old
            $r = Invoke-Run $w -Deployed '3.0.2'
            $r.Log | Should -Match 'code REFUSED: .*does not mark it as a rollback'
            $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
            $r.State.code.appliedSequence | Should -Be 9; $r.State.code.lastAction | Should -Be 'refused'
            @(Get-SIUpdaterFailures | Where-Object { $_.Code -eq 'si-upd-0809' }).Count | Should -Be 1
        }
        # the signed mark: rolled
        $script:Rolls.Clear()
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 10 -Extra @{ rollback = $true }) }) @{ (Url '3.0.1') = $script:Z301 } -OldRow $old
        $r = Invoke-Run $w -Deployed '3.0.2'
        $script:Rolls.Count | Should -Be 1
        $r.State.code.appliedSequence | Should -Be 10; $r.State.code.appliedVersion | Should -Be '3.0.1'
    }
    It '#1722: the signed mark of a security release reaches a Community install: installed with updates switched off; a feature release, another case, or a mark outside the signed manifest is not' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 10 -Extra @{ lane = 'security' }) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w -SecurityOnly; $r.Code | Should -Be 0; $r.Log | Should -Match '3\.0\.1 is a security release: it is installed although updates are switched off'
        $unsigned = New-Entry $script:Z301 '3.0.1' 3 10; $unsigned['lane'] = 'security'
        foreach ($e in (New-Entry $script:Z301 '3.0.1' 3 10), (New-Entry $script:Z301 '3.0.1' 3 10 -Extra @{ lane = 'Security' }), (New-Entry $script:Z301 '3.0.1' 3 10 -Extra @{ lane = $true }), $unsigned) {
            $w = New-World (New-Channel @{ 3 = $e }) @{ (Url '3.0.1') = $script:Z301 }
            $r = Invoke-Run $w -SecurityOnly; $r.Log | Should -Match '3\.0\.1 is a feature release -- it is not installed \(only a security release from Invardia is\)'
        }
    }
    It '#1722 (framework UPDATE-1.6 (g)) the Community call, switch off: GET .../community/<ring>?featureUpdatesOff=true&runningVersion=<v>; switch on: no query; no readable running version: no call, said, nothing installed' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 10 -Extra @{ lane = 'security' }) }) @{ (Url '3.0.1') = $script:Z301 }
        $null = Invoke-Run $w -SecurityOnly -Deployed '3.0.0'
        $w.ChannelReads.Count | Should -Be 1
        $w.ChannelReads[0] | Should -BeExactly 'https://invardia.com/api/updates/securityinsight/community/3?featureUpdatesOff=true&runningVersion=3.0.0'
        # an image patch x.y.z.N is sent as it runs (Invardia counts it as x.y.z)
        $w = New-World (New-Channel @{}) @{}
        $null = Invoke-Run $w -SecurityOnly -Deployed '3.0.0.4'
        $w.ChannelReads[0] | Should -Match '\?featureUpdatesOff=true&runningVersion=3\.0\.0\.4$'
        # switch on: the fields are LEFT OUT (never false)
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 10) }) @{ (Url '3.0.1') = $script:Z301 }
        $null = Invoke-Run $w
        $w.ChannelReads[0] | Should -BeExactly 'https://invardia.com/api/updates/securityinsight/community/3'
        # no readable running version: no call at all, one line, nothing installed
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 10 -Extra @{ lane = 'security' }) }) @{ (Url '3.0.1') = $script:Z301 }
        $rollsBefore = $script:Rolls.Count; $r = Invoke-Run $w -SecurityOnly -Deployed ''
        $w.ChannelReads.Count | Should -Be 0; $script:Rolls.Count | Should -Be $rollsBefore -Because 'nothing is installed (the runs above rolled)'; $r.Code | Should -Be 0
        $r.Log | Should -Match 'the version it runs could not be read'
        (Request-SIUpdaterCommunityCode -Ring 3 -RunningVersion 'unknown' -FeatureUpdatesOff -Seams $w.Seams).Action | Should -Be 'off'
        $w.ChannelReads.Count | Should -Be 0
    }
    It '#1722: switch off and a 204 (no security release for this install) = nothing to install; the run ends well and says so' {
        $w = New-World (New-Channel @{}) @{}
        $r = Invoke-Run $w -SecurityOnly
        $r.Code | Should -Be 0; $script:Rolls.Count | Should -Be 0
        $r.Log | Should -Match 'no security release from Invardia'
        $r.State.lastError | Should -BeNullOrEmpty
    }
    It '#1722: switch off, a signed rollback goes on only while the install runs the version it took as a security release' {
        $old = '{"seq":10,"ver":"3.0.2","ring":3,"at":"2026-10-26T18:30:00Z"}'
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 11 -Extra @{ rollback = $true }) }) @{ (Url '3.0.1') = $script:Z301 } -OldRow $old
        $r = Invoke-Run $w -Deployed '3.0.2' -SecurityOnly
        $script:Rolls.Count | Should -Be 0 -Because '3.0.2 was not taken as a security release here'
        $r.Log | Should -Match 'does not run a version it took as a security release'
        $st = ConvertFrom-SIInvardiaUpdateState -Json $null; $st.channel = 'community'; $st.source = 'community'
        $st.code.appliedSequence = [long]10; $st.code.appliedVersion = '3.0.2'; $st.code.appliedRing = 3; $st.code.securityVersion = '3.0.2'
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 11 -Extra @{ rollback = $true }) }) @{ (Url '3.0.1') = $script:Z301 }
        $w.Vault['SI-Update-State'] = ConvertTo-SIInvardiaUpdateStateJson -State $st
        $r = Invoke-Run $w -Deployed '3.0.2' -SecurityOnly
        $script:Rolls.Count | Should -Be 1; $r.State.code.appliedVersion | Should -Be '3.0.1'
        $r.Log | Should -Match 'signed rollback from the security release 3\.0\.2'
    }
    It 'the customer blocks engine-image: the route is not read at all' {

        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $null = Invoke-Run $w -Blocked @('engine-image')
        $w.ChannelReads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
    }
    It 'a pipeline run is going (the run gate says WAIT): nothing rolled, the wait handed to the pipeline runner, exit 0' {
        $wait = [pscustomobject]@{ Go = $false; Verdict = 'Wait'; Kind = 'run'; Reason = 'update waits: run r-1 is running'; RunId = 'r-1'; LockTaken = $false; Holder = '' }
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 } -Gate $wait
        $r = Invoke-Run $w
        $r.Code | Should -Be 0
        $script:Rolls.Count | Should -Be 0
        $w.Waits.Count | Should -Be 1; $w.Waits[0] | Should -Not -BeNullOrEmpty
        $r.State.waitsSinceUtc | Should -Not -BeNullOrEmpty
        $r.State.code.appliedSequence | Should -Be -1 -Because 'nothing was applied'
    }
    It 'a failed roll fails the run (exit 1) and records nothing as applied' {
        $script:RollCode = 1
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.Code | Should -Be 1
        $r.State.code.appliedSequence | Should -Be -1
        $w.PostRolls.Count | Should -Be 0
        # #1722: the same for a security release installed with updates switched off
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7 -Extra @{ lane = 'security' }) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w -SecurityOnly; $r.Code | Should -Be 1; $r.State.code.appliedSequence | Should -Be -1; $w.PostRolls.Count | Should -Be 0
    }
}

Describe 'COMPAT: an existing Community install keeps what its earlier updater applied' {
    BeforeEach { Mock Invoke-SIUpdaterRoll { [pscustomobject]@{ Code = 0; Held = $false; Reason = '' } } }
    It '#1726: a Community install moved from ring 3 to ring 2 takes that ring''s newer release under a lower number; an old signed rollback of it never' {
        $old = '{"seq":9,"ver":"3.0.0","ring":3,"at":"2026-10-20T18:30:00Z"}'
        $w = New-World (New-Channel @{ 2 = (New-Entry $script:Z301 '3.0.1' 2 7) }) @{ (Url '3.0.1') = $script:Z301 } -OldRow $old
        $r = Invoke-Run $w -Deployed '3.0.0' -Env @{ SI_UPDATER_RING = '2' }
        $r.State.code.appliedVersion | Should -Be '3.0.1'; $r.State.code.ringSequences | Should -Be '2:7;3:9'
        $old2 = '{"seq":9,"ver":"3.0.2","ring":3,"at":"2026-10-20T18:30:00Z"}'
        $w2 = New-World (New-Channel @{ 2 = (New-Entry $script:Z301 '3.0.1' 2 7 -Extra @{ rollback = $true }) }) @{ (Url '3.0.1') = $script:Z301 } -OldRow $old2
        $r2 = Invoke-Run $w2 -Deployed '3.0.2' -Env @{ SI_UPDATER_RING = '2' }
        $r2.State.code.lastAction | Should -Be 'refused'; $r2.State.code.lastReason | Should -Match 'old rollback is never applied'; $r2.State.code.appliedVersion | Should -Be '3.0.2'
    }
    It 'the CommunityUpdateState row is carried into the one state when it has no applied code: a REPLAYED (lower) sequence is refused, nothing downloaded' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 } -OldRow '{"seq":9,"ver":"3.0.2","ring":3,"at":"2026-10-20T18:30:00Z"}'
        $r = Invoke-Run $w -Deployed '3.0.2'
        $r.Log | Should -Match 'earlier Community record is carried over'
        $r.State.code.appliedSequence | Should -Be 9; $r.State.code.appliedVersion | Should -Be '3.0.2'
        $r.State.code.lastAction | Should -Be 'refused'
        $w.Downloads.Count | Should -Be 0
    }
    It 'a newer sequence after the carried-over one rolls (no "first manifest" hold for a Community install that applied before)' {
        $z = New-Release '3.0.3'
        $w = New-World (New-Channel @{ 3 = (New-Entry $z '3.0.3' 3 10) }) @{ (Url '3.0.3') = $z } -OldRow '{"seq":9,"ver":"3.0.2","ring":3,"at":"2026-10-20T18:30:00Z"}'
        $r = Invoke-Run $w -Deployed '3.0.2'
        $r.Code | Should -Be 0; $r.State.code.appliedSequence | Should -Be 10
    }
    It 'Merge-SIUpdaterCommunityState is used once: a state that has applied code is never overwritten by the old row' {
        $s = ConvertFrom-SIInvardiaUpdateState -Json ''
        Merge-SIUpdaterCommunityState -State $s -Json '{"seq":4,"ver":"3.0.1","ring":2}' | Should -BeTrue
        $s.code.appliedSequence | Should -Be 4; $s.code.appliedRing | Should -Be 2; $s.channel | Should -Be 'community'
        Merge-SIUpdaterCommunityState -State $s -Json '{"seq":9,"ver":"3.0.9","ring":3}' | Should -BeFalse
        $s.code.appliedSequence | Should -Be 4
        Merge-SIUpdaterCommunityState -State (ConvertFrom-SIInvardiaUpdateState -Json '') -Json '' | Should -BeFalse
    }
    It 'the manifest address moved (a Community install got a licence): the applied sequence starts again from the version rule' {
        # (3.1.122: a valid Pro licence for this tenant makes the install Pro before the update step reads the edition)
        $w = New-World (New-Channel @{}) @{} -Edition 'pro'
        $w.Vault['SI-Update-State'] = '{"source":"community","channel":"community","code":{"appliedSequence":40,"appliedVersion":"3.0.2"}}'
        $w.Vault['SI-License'] = 'a licence file'
        $r = Invoke-Run $w -Deployed '3.0.2' -Env @{ SI_UPDATER_RING = '3' }
        $r.Log | Should -Match 'manifest address moved from community to invardia'
        $r.State.channel | Should -Be 'invardia'
        $w.ChannelReads.Count | Should -Be 0 -Because 'a licensed install asks the install route'
    }
}

Describe 'NEGATIVE: what the Community route refuses -- nothing is rolled' {
    BeforeEach {
        $script:Rolls = New-Object System.Collections.Generic.List[object]
        Mock Invoke-SIUpdaterRoll { $script:Rolls.Add($Version); [pscustomobject]@{ Code = 0; Held = $false; Reason = '' } }
    }
    It 'a manifest of another product or another kind is refused before any download' {
        foreach ($x in @(@{ product = 'pim4entraps' }, @{ kind = 'code' })) {
            $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7 -Extra $x) }) @{ (Url '3.0.1') = $script:Z301 }
            $r = Invoke-Run $w
            $r.State.code.lastAction | Should -Be 'refused'; $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
        }
    }
    It 'owner 2026-10-28: a release of ANOTHER MAJOR VERSION is refused before any download' {
        $z4 = New-Release '4.0.0'
        $w = New-World (New-Channel @{ 3 = (New-Entry $z4 '4.0.0' 3 9) }) @{ (Url '4.0.0') = $z4 }
        $r = Invoke-Run $w -Deployed '3.0.1'
        $r.State.code.lastAction | Should -Be 'refused'; $r.State.lastError | Should -Match 'another major version'
        $w.Downloads.Count | Should -Be 0 -Because 'refused before anything is downloaded'
        $script:Rolls.Count | Should -Be 0
        Test-SIUpdaterCommunityMajor -Installed '2.2.460' -Release '3.0.0' | Should -Match 'another major version'
        Test-SIUpdaterCommunityMajor -Installed '3.0.0.202610261957' -Release '3.1.0' | Should -BeNullOrEmpty
        Test-SIUpdaterCommunityMajor -Installed '' -Release '3.0.1' | Should -Match 'cannot be read' -Because 'fail closed'
    }
    It 'signed by a key this release does not trust -> refused before any download' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7 -Signer $script:Other) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.State.code.lastAction | Should -Be 'refused'; $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
    }
    It 'the ring-2 entry pasted into ring 3''s slot -> refused (the SIGNED ring is checked)' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 2 7) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.Log | Should -Match 'signed for ring'; $w.Downloads.Count | Should -Be 0
    }
    It 'a download link that is not https -> refused' {
        $bad = 'http://evil.example/SecurityInsight-v3.0.1.zip'
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7 -DownloadUrl $bad) }) @{ $bad = $script:Z301 }
        $null = Invoke-Run $w
        $w.Downloads.Count | Should -Be 0; $script:Rolls.Count | Should -Be 0
    }
    It 'an archive of another size than the signed one -> refused after the download, exit 1' {
        $w = New-World (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7 -Extra @{ size = ((Get-Item $script:Z301).Length + 1) }) }) @{ (Url '3.0.1') = $script:Z301 }
        $r = Invoke-Run $w
        $r.Code | Should -Be 1; $r.Log | Should -Match 'code REFUSED'; $script:Rolls.Count | Should -Be 0
    }
    It 'an archive whose VERSION is not the signed version -> refused, exit 1' {
        $z = New-Release '3.0.1' -ArchiveVersion '3.0.9'
        $w = New-World (New-Channel @{ 3 = (New-Entry $z '3.0.1' 3 7) }) @{ (Url '3.0.1') = $z }
        $r = Invoke-Run $w
        $r.Code | Should -Be 1; $r.Log | Should -Match '3\.0\.9'; $script:Rolls.Count | Should -Be 0
    }
    It 'a release without the update client (it would end updates for the install) -> refused, exit 1' {
        $z = New-Release '3.0.1' -Omit 'container/updater/_shared/SI-UpdaterInvardia.ps1'
        $w = New-World (New-Channel @{ 3 = (New-Entry $z '3.0.1' 3 7) }) @{ (Url '3.0.1') = $z }
        $r = Invoke-Run $w
        $r.Code | Should -Be 1; $r.Log | Should -Match 'SI-UpdaterInvardia'; $script:Rolls.Count | Should -Be 0
    }
    It 'an answer that is not JSON -> refused; a route that cannot be read -> nothing changes, exit 0 (the next run asks again)' {
        $r = Invoke-Run (New-World 'this is not json')
        $r.State.code.lastAction | Should -Be 'refused'
        $w = New-World ''; $w.Seams.GetManifest = { param($u) throw 'timeout' }
        $r2 = Invoke-Run $w
        $r2.Code | Should -Be 0; $r2.State.code.lastAction | Should -Be 'network'
    }
}

Describe 'an installed licence counts for the update''s route only where it counts (3.1.122)' {
    # recorded edition x yes to "Connect this install to Invardia" x licence -> route, key claim, what leaves the install.
    # A changed cell (it was: the install route, and a claim with that licence) is marked Changed; no other cell may move.
    BeforeDiscovery {
        $table = @(foreach ($rec in 'pro', 'community', 'none') { foreach ($yes in 'yes', 'no', 'not set') { foreach ($lic in 'valid', 'expired', 'grace', 'other tenant', 'unreadable', 'none') {
            $changed = ($rec -eq 'community' -and $yes -ne 'yes' -and $lic -in 'expired', 'other tenant', 'unreadable')
            $commRoute = $changed -or ($rec -eq 'community' -and $lic -eq 'none')
            @{ Rec = $rec; Yes = $yes; Lic = $lic; Changed = $changed; Route = $(if ($commRoute) { 'community' } else { 'invardia' })
               Claim = $(if ($changed) { 'none' } elseif ($lic -ne 'none') { 'licence' } elseif ($rec -eq 'community' -and $yes -eq 'yes') { 'community' } else { 'none' }) }
        } } })
    }
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\SI-FeatureCatalog.ps1')
        $script:Tid = '11111111-2222-3333-4444-555555555555'   # the tenant of the identity's own token (New-World)
        $script:Clock = [datetime]::new(2026, 10, 27, 18, 30, 0, [DateTimeKind]::Utc)
        $rq = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest('CN=SI-Test-Licensing', $script:Rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $script:LicCert = [Convert]::ToBase64String($rq.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddYears(1)).Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
        function script:New-LicText([int]$FromDays, [int]$ToDays, [string]$Tenant = $script:Tid) {
            $day = { param($n) $script:Clock.Date.AddDays($n).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
            $raw = [Text.Encoding]::UTF8.GetBytes(([ordered]@{ licenseId = 'lic-1'; customer = 'Test Customer'; sku = 'Pro'; features = @('correlation'); tenantIds = @($Tenant); validFrom = (& $day $FromDays); validTo = (& $day $ToDays); graceDays = 30 } | ConvertTo-Json -Compress))
            $sig = $script:Rsa.SignData($raw, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            [ordered]@{ product = 'SecurityInsight'; payloadB64 = [Convert]::ToBase64String($raw); signature = [Convert]::ToBase64String($sig) } | ConvertTo-Json -Compress
        }
        $script:LicTexts = @{ 'valid' = (New-LicText -30 300); 'expired' = (New-LicText -400 -100); 'grace' = (New-LicText -400 -10); 'unreadable' = 'this is no licence file'; 'none' = ''
                              'other tenant' = (New-LicText -30 300 '99999999-8888-7777-6666-555555555555') }
        $script:Verify = { Get-SILicense -SecretText $script:CellText -TrustedCertsB64 @($script:LicCert) -Now $script:Clock }
        function script:Set-Cell([string]$Yes, [string]$Lic) {
            $v = @{}; if ($Yes -ne 'not set') { $v['SI_Invardia_Connect'] = $(if ($Yes -eq 'yes') { 'on' } else { 'off' }) }
            $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = $v; Secrets = @{}; Error = '' }
            $script:CellText = $script:LicTexts[$Lic]; $script:Claims = New-Object System.Collections.Generic.List[string]
        }
        function script:New-CellWorld([string]$Channel, [hashtable]$Files, [string]$Rec) {
            $w = New-World $Channel $Files -Edition $(if ($Rec -eq 'none') { '' } else { $Rec })
            if ($script:CellText) { $w.Vault['SI-License'] = $script:CellText }
            $w.Seams.CurrentLicence = $script:Verify
            $w.Seams.ClaimHttp = { param($u, $b) $script:Claims.Add([string]$b); [pscustomobject]@{ Status = 0; Body = ''; RetryAfter = 0; Error = 'offline in tests' } }
            $w
        }
        $script:NoCount = 'licence: the installed licence does not count here'
        $script:SavedSet = $global:SI_UpdaterSettings
    }
    BeforeEach {
        $script:Rolls = New-Object System.Collections.Generic.List[object]
        Mock Invoke-SIUpdaterRoll { $script:Rolls.Add($Version); [pscustomobject]@{ Code = 0; Held = $false; Reason = '' } }
        $script:Tracked.Clear(); $script:TrackedKey.Clear()
    }
    AfterEach { $global:SI_UpdaterSettings = $script:SavedSet; $global:SI_UpdaterConnected = $null }
    It 'the licences of the table are what their names say' {
        foreach ($p in @(@('valid', 'Valid'), @('expired', 'Expired'), @('grace', 'Grace'), @('other tenant', 'Valid'), @('unreadable', 'Invalid'))) { $script:CellText = $script:LicTexts[$p[0]]; (& $script:Verify).Status | Should -Be $p[1] -Because $p[0] }
    }
    It 'recorded <Rec>, said yes: <Yes>, licence: <Lic> -> route <Route>, claim: <Claim> (changed: <Changed>)' -ForEach $table {
        Set-Cell $Yes $Lic
        $w = New-CellWorld (New-Channel @{}) @{} $Rec
        $r = Invoke-Run $w -Env @{ SI_UPDATER_RING = '3' }
        $r.State.channel | Should -Be $Route
        # the key claim: with the licence, as a Community install, or none
        $script:Claims.Count | Should -Be $(if ($Claim -eq 'none') { 0 } else { 1 })
        if ($Claim -eq 'licence') { ($script:Claims[0] | ConvertFrom-Json).licence | Should -Be $script:CellText }
        if ($Claim -eq 'community') { $b = $script:Claims[0] | ConvertFrom-Json; $b.edition | Should -Be 'community'; $b.PSObject.Properties['licence'] | Should -BeNullOrEmpty }
        # what else is sent: the anonymous read of the ring's manifest on the Community route, nothing without a key on the install route
        $w.ChannelReads.Count | Should -Be $(if ($Route -eq 'community') { 1 } else { 0 })
        $w.ProPulls.Count | Should -Be 0
        $global:SI_UpdaterConnected | Should -Be ($Route -eq 'invardia' -or $Yes -eq 'yes')
        # one plain line why, only where a licence was left out
        ([regex]::Matches($r.Log, [regex]::Escape($script:NoCount))).Count | Should -Be $(if ($Changed) { 1 } else { 0 })
        # a changed cell went the install route before (a licence text was there), every other cell goes where it went
        $was = (Resolve-SIUpdaterUpdateRoute -HasLicence ([bool]$script:CellText) -Edition $(if ($Rec -eq 'none') { '' } else { $Rec })).Route
        ($was -ne $Route) | Should -Be $Changed
    }
    It 'the line says why: <Lic>' -ForEach @(@{ Lic = 'expired'; Why = 'it has expired' }, @{ Lic = 'other tenant'; Why = 'it does not name this tenant' }, @{ Lic = 'unreadable'; Why = 'it could not be read or verified' }) {
        Set-Cell 'not set' $Lic
        (Invoke-Run (New-CellWorld (New-Channel @{}) @{} 'community') -Env @{ SI_UPDATER_RING = '3' }).Log | Should -Match ([regex]::Escape("$($script:NoCount) -- $Why"))
    }
    It 'a stored install key is not used and not changed: a release is installed from the Community route, the run''s tracking has no leave to use the key (<Lic>, said yes: <Yes>)' -ForEach @(@{ Lic = 'expired'; Yes = 'no' }, @{ Lic = 'other tenant'; Yes = 'no' }, @{ Lic = 'unreadable'; Yes = 'no' }, @{ Lic = 'none'; Yes = 'no' }, @{ Lic = 'none'; Yes = 'not set' }) {
        Set-Cell $Yes $Lic
        $w = New-CellWorld (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 } 'community'
        $w.Vault['SI-Invardia-InstallKey'] = 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'
        $r = Invoke-Run $w -Env @{ SI_UPDATER_RING = '3' }
        $r.Code | Should -Be 0; $script:Rolls.Count | Should -Be 1
        $w.ProPulls.Count | Should -Be 0; $script:Claims.Count | Should -Be 0
        $script:Tracked | Should -Contain 'open'; $script:TrackedKey.Count | Should -Be 0
        $w.Vault['SI-Invardia-InstallKey'] | Should -Be 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'
        "$($w.Vault['SI-License'])" | Should -Be $script:CellText
    }
    It 'a Community install that said yes, without a licence: its run is tracked with its own key, as before' {
        Set-Cell 'yes' 'none'
        $w = New-CellWorld (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 } 'community'
        $w.Vault['SI-Invardia-InstallKey'] = 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'
        (Invoke-Run $w -Env @{ SI_UPDATER_RING = '3' }).Code | Should -Be 0
        $script:TrackedKey | Should -Contain 'open'
    }
    It 'a vault that does not give the licence, or a tenant that cannot be proven: not counted at a Community install without its yes; a Pro install is not asked' {
        Set-Cell 'not set' 'valid'
        $bad = @{ ReadSecret = { param($n) throw 'the vault does not answer' } }
        foreach ($yes in $false, $true) { $r = Get-SIUpdaterInstalledLicence -Edition 'community' -SaidYes $yes -Seams $bad; $r.Installed | Should -BeFalse; $r.NotKnown | Should -BeTrue; $r.Refused | Should -BeFalse; $r.UseKey | Should -BeFalse; $r.Why | Should -Not -BeNullOrEmpty }
        $r = Get-SIUpdaterInstalledLicence -Edition 'pro' -Seams $bad; $r.Installed | Should -BeFalse; $r.NotKnown | Should -BeTrue; $r.Refused | Should -BeFalse; $r.UseKey | Should -BeTrue
        $s = @{ ReadSecret = { param($n) $script:CellText }; TenantId = { throw 'no token' }; CurrentLicence = $script:Verify }
        $r = Get-SIUpdaterInstalledLicence -Edition 'community' -Seams $s; $r.Installed | Should -BeFalse; $r.NotKnown | Should -BeTrue; $r.UseKey | Should -BeFalse; $r.Why | Should -Match 'could not be proven'
        $s.CurrentLicence = { throw 'never looked at' }
        foreach ($a in @(@{ Edition = 'pro' }, @{ Edition = '' }, @{ Edition = 'community'; SaidYes = $true })) { (Get-SIUpdaterInstalledLicence @a -Seams $s).Installed | Should -BeTrue }
        # 3.1.122: a licence secret that does not exist (the vault answers "not there": nothing) is NO LICENCE, never "not known": an
        # ordinary connected Community install goes on using its install key
        $none = @{ ReadSecret = { param($n) $null }; TenantId = { throw 'never asked' }; CurrentLicence = { throw 'never looked at' } }
        $r = Get-SIUpdaterInstalledLicence -Edition 'community' -SaidYes $true -Seams $none; $r.Installed | Should -BeFalse; $r.NotKnown | Should -BeFalse; $r.Refused | Should -BeFalse; $r.UseKey | Should -BeTrue
        $r = Get-SIUpdaterInstalledLicence -Edition 'community' -Seams $none; $r.NotKnown | Should -BeFalse; $r.UseKey | Should -BeFalse -Because 'it did not say yes'
        # a cleared secret is no licence, and nothing is said
        $script:CellText = '-'; $r = Get-SIUpdaterInstalledLicence -Edition 'community' -Seams $s; $r.Installed | Should -BeFalse; $r.Refused | Should -BeFalse
    }
    It '3.1.122 NOT KNOWN is not "no licence": recorded <Rec>, said yes: <Yes>, the vault does not give the licence -> route <Route>, no key, no other edition, and the line says so' -ForEach @(
        @{ Rec = 'community'; Yes = 'not set'; Route = 'community' }, @{ Rec = 'community'; Yes = 'yes'; Route = 'community' }, @{ Rec = 'pro'; Yes = 'not set'; Route = 'invardia' }) {
        Set-Cell $Yes 'valid'
        $w = New-CellWorld (New-Channel @{ 3 = (New-Entry $script:Z301 '3.0.1' 3 7) }) @{ (Url '3.0.1') = $script:Z301 } $Rec
        $w.Vault['SI-Invardia-InstallKey'] = 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'
        $w.Seams.ReadSecret = { param($n) if ($n -eq 'SI-License') { throw 'the vault does not answer' }; if ($w.Vault.ContainsKey($n)) { $w.Vault[$n] } else { $null } }.GetNewClosure()
        $r = Invoke-Run $w -Env @{ SI_UPDATER_RING = '3' }
        $r.State.channel | Should -Be $Route
        if ($Rec -eq 'community') {
            $r.Code | Should -Be 0; $script:Rolls.Count | Should -Be 1 -Because 'an install whose vault cannot be read never loses its updates'
            $w.ProPulls.Count | Should -Be 0; $script:Claims.Count | Should -Be 0; $script:TrackedKey.Count | Should -Be 0 -Because 'no key is sent'
            $r.Log | Should -Match 'the licence could not be read, this run stays Community, the next run asks again'
        }
        $r.Log | Should -Not -Match 'no licence:|no licence \(|has no licence|does not count here'
        $w.Vault['SI-Invardia-InstallKey'] | Should -Be 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'
        # nothing in this answer can write an edition: the change to Pro needs a licence that counts (Invoke-SIUpdaterEditionFromLicence)
        $r.Log | Should -Not -Match 'edition is now|recorded edition changed'
    }
    It 'the route says "not known" in its reason, never "no licence"; a recorded edition decides it' {
        foreach ($a in @(@{ Edition = 'community'; Route = 'community' }, @{ Edition = ''; Source = 'community'; Route = '' })) {
            $want = $a.Route; $a.Remove('Route')
            $k = Resolve-SIUpdaterUpdateRoute -HasLicence $false @a -LicenceNotKnown; $k.Route | Should -BeExactly $want -Because 'without a recorded edition a failed read chooses no route'
            $k.Reason | Should -Match 'the licence could not be read'; $k.Reason | Should -Not -Match 'no licence'
            (Resolve-SIUpdaterUpdateRoute -HasLicence $false @a).Reason | Should -Match 'no licence'
        }
        $p = Resolve-SIUpdaterUpdateRoute -HasLicence $false -Edition 'pro' -LicenceNotKnown; $p.Route | Should -Be 'invardia'; $p.Reason | Should -Match 'the licence could not be read'; $p.Reason | Should -Not -Match 'no licence'
    }
    It 'the forced update''s check: not known at a recorded Community install (said yes: <Yes>) sends no key and says why' -ForEach @(@{ Yes = 'not set' }, @{ Yes = 'yes' }) {
        Set-Cell $Yes 'valid'
        $script:Keys2 = New-Object System.Collections.Generic.List[string]
        Mock Read-SIUpdaterForceSignal { $script:Keys2.Add([string]$InstallKey); [pscustomobject]@{ Signal = $null; Why = $(if ($InstallKey) { '' } else { 'no install key' }) } }
        $r = Invoke-SIUpdaterForceCheck -Env @{} -Store $null -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Clock -Seams @{
            InstallKey = { 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345' }; InstallRing = { '3' }; Edition = { 'community' }
            Licence = @{ ReadSecret = { param($n) throw 'the vault does not answer' }; TenantId = { $script:Tid }; CurrentLicence = $script:Verify } }
        $r.Action | Should -Be 'none'; $r.Line | Should -Match 'the licence could not be read'; @($script:Keys2) | Should -Be @('')
    }
    It 'the forced update''s check asks the same: recorded <Rec>, said yes: <Yes>, licence: <Lic> -> the stored key is used: <Used>' -ForEach @(
        @{ Rec = 'community'; Yes = 'not set'; Lic = 'expired'; Used = $false }, @{ Rec = 'community'; Yes = 'no'; Lic = 'other tenant'; Used = $false }, @{ Rec = 'community'; Yes = 'no'; Lic = 'unreadable'; Used = $false }
        @{ Rec = 'community'; Yes = 'no'; Lic = 'none'; Used = $false }, @{ Rec = 'community'; Yes = 'not set'; Lic = 'none'; Used = $false }, @{ Rec = 'community'; Yes = 'yes'; Lic = 'none'; Used = $true }
        @{ Rec = 'community'; Yes = 'no'; Lic = 'valid'; Used = $true }, @{ Rec = 'community'; Yes = 'not set'; Lic = 'grace'; Used = $true }, @{ Rec = 'community'; Yes = 'yes'; Lic = 'expired'; Used = $true }
        @{ Rec = 'pro'; Yes = 'not set'; Lic = 'expired'; Used = $true }, @{ Rec = 'pro'; Yes = 'no'; Lic = 'unreadable'; Used = $true }, @{ Rec = 'pro'; Yes = 'not set'; Lic = 'none'; Used = $true }) {
        Set-Cell $Yes $Lic
        $script:CellRec = $Rec; $script:Keys2 = New-Object System.Collections.Generic.List[string]; $script:Said2 = New-Object System.Collections.Generic.List[string]
        Mock Write-UpdLog { $script:Said2.Add([string]$m) }
        Mock Read-SIUpdaterForceSignal { $script:Keys2.Add([string]$InstallKey); [pscustomobject]@{ Signal = $null; Why = $(if ($InstallKey) { '' } else { 'no install key' }) } }
        $r = Invoke-SIUpdaterForceCheck -Env @{} -Store $null -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Clock -Seams @{
            InstallKey = { 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345' }; InstallRing = { '3' }; Edition = { $script:CellRec }
            Licence = @{ ReadSecret = { param($n) $script:CellText }; TenantId = { $script:Tid }; CurrentLicence = $script:Verify } }
        $r.Action | Should -Be 'none'
        @($script:Keys2) | Should -Be @($(if ($Used) { 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345' } else { '' }))
        @($script:Said2 | Where-Object { $_ -like 'WARNING: forced update*' }).Count | Should -Be 0 -Because 'a Community install without a key by design is no fault'
    }
    It 'ONE rule: the route, the change to Pro and the reports ask Get-SILicenceHere' {
        foreach ($f in 'container\updater\_shared\SI-UpdaterInvardia.ps1', 'container\updater\_shared\SI-UpdaterLicence.ps1', 'engine\_shared\SI-TelemetrySend.ps1') { [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) | Should -Match '\(?Get-SILicenceHere -License' -Because $f }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1')) | Should -Match 'Get-SIUpdaterInstalledLicence -Edition'
    }
}

Describe 'the updater runs the same steps for every install' {
    It 'a Community install runs the endpoints and the one client exactly as Pro; the licence ask (it carries the tenant) only after its yes to "Connect this install to Invardia"' {
        Mock Connect-SIUpdaterRest { 'the test identity' }
        Mock Test-SIUpdaterRunNow { $true }
        Mock Invoke-SIUpdaterSecretHandover { [pscustomobject]@{ Report = @() } }
        Mock Invoke-SIUpdaterLicenceRequest { }
        $script:Order = New-Object System.Collections.Generic.List[string]
        Mock Invoke-SIUpdaterInstalledLicence { $script:Order.Add('installed licence') }
        Mock Invoke-SIUpdaterRecordEndpoints { @() }
        Mock Get-SIUpdaterDeployed { '3.0.0' }
        Mock Get-SIUpdaterAutoSwitches { $null }
        Mock Get-SIUpdaterInstallEdition { 'community' }
        Mock Get-SIUpdaterEditionKnown { [pscustomobject]@{ Edition = 'community'; NotKnown = $false; Why = '' } }
        Mock Invoke-SIUpdaterFromInvardia { $script:Order.Add('update'); 0 }
        $savedConn = $global:SI_Invardia_Connect; $global:SI_Invardia_Connect = $null
        $savedSet = $global:SI_UpdaterSettings
        try {
            # DATA-SI3-030: the consent is the setting SI_Invardia_Connect (the tests' settings seam), never the job's SI_INVARDIA_CONNECT
            $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = @{ SI_Invardia_Connect = 'off' }; Secrets = @{}; Error = '' }
            $e = @{ SI_UPDATER_TENANT_ID = '11111111-2222-3333-4444-555555555555'; SI_UPDATER_CLIENT_ID = 'cid'; SI_UPDATER_SUBSCRIPTION_ID = 'sub'; SI_UPDATER_RESOURCE_GROUP = 'rg'
                    SI_UPDATER_ACR = 'acr'; SI_UPDATER_KEY_VAULT = 'kv'; SI_UPDATER_AUTH = 'ManagedIdentity'; SI_UPDATER_SOURCE = 'community'; SI_INVARDIA_CONNECT = 'off' }
            (Invoke-SIUpdater -Env $e 6>$null) | Should -Be 0
            Should -Invoke Invoke-SIUpdaterFromInvardia -Times 1 -Exactly -ParameterFilter { $Deployed -eq '3.0.0' -and $ResourceGroup -eq 'rg' }
            Should -Invoke Invoke-SIUpdaterLicenceRequest -Times 0 -Exactly -Because 'a Community install that did not say yes sends nothing that identifies it'
            $global:SI_UpdaterConnected | Should -BeFalse
            # 3.1.122: the installed licence is verified all the same (offline), quietly when there is none, and before the update reads the edition
            Should -Invoke Invoke-SIUpdaterInstalledLicence -Times 1 -Exactly -ParameterFilter { $QuietWithoutLicence -and $Env.SI_UPDATER_KEY_VAULT -eq 'kv' }
            ($script:Order -join ' > ') | Should -Be 'installed licence > update'
            $e.SI_INVARDIA_CONNECT = 'off'; $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = @{ SI_Invardia_Connect = 'on' }; Secrets = @{}; Error = '' }
            (Invoke-SIUpdater -Env $e 6>$null) | Should -Be 0
            Should -Invoke Invoke-SIUpdaterLicenceRequest -Times 1 -Exactly -Because 'connected: it asks Invardia like Pro; the answer decides the features'
            Should -Invoke Invoke-SIUpdaterInstalledLicence -Times 1 -Exactly -Because 'connected: the licence request verifies the installed licence itself'
        } finally { $global:SI_Invardia_Connect = $savedConn; $global:SI_UpdaterConnected = $null; $global:SI_UpdaterSettings = $savedSet }
    }
    It 'a Pro install (the install route) is connected and asks for its licence, as before; the Community route only after the yes' {
        Test-SIUpdaterInvardiaConnected -Route 'invardia' -Value '' | Should -BeTrue
        Test-SIUpdaterInvardiaConnected -Route 'community' -Value '' | Should -BeFalse
        Test-SIUpdaterInvardiaConnected -Route 'community' -Value 'on' | Should -BeTrue
        Test-SIUpdaterInvardiaConnected -Route 'community' -Value '' -Get { param($k) if ($k -eq 'SI_INVARDIA_CONNECT') { 'on' } else { '' } } | Should -BeFalse -Because 'DATA-SI3-030: the job''s variable is never read'
    }
    It 'the updater job''s setup: one client for both editions, rings 0-3 for a Community install, the edition never read from the files the copy carries' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SIUpdaterJob.ps1'))
        $code = [regex]::Replace($src, '(?s)<#.*?#>', '')
        $code | Should -Not -Match '\$UpdateRing -lt 2' -Because 'rings 0-3 for both editions'
        $code | Should -Not -Match 'not a Community ring'
        $code | Should -Not -Match 'SI-UpdaterCommunity\.ps1' -Because 'the edition is a parameter, never a file test'
        $code | Should -Match "ValidateSet\('invardia', 'community', 'feed'\)"
        # the client's own release checks accept every ring
        $script:SICommunityUpdateRings | Should -Be @(0, 1, 2, 3)
    }
    It 'SI_UPDATER_SOURCE accepts community (what setup writes on a Community install''s updater)' {
        Get-SIUpdaterSourceKind -Source 'community' -SourceUrl '' | Should -Be 'community'
    }
    It 'a Community run''s failures take the same path as Pro''s; the telemetry client sends them only from a connected install' {
        $sent = New-Object System.Collections.Generic.List[object]
        try {
            if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'download' -Text 'a test failure' }
            $null = @(Invoke-SIUpdaterFailureReport -ExitCode 1 -StartedAt ([datetime]::UtcNow) -Env @{ SI_TELEMETRY_ENABLED = 'true'; SI_UPDATER_SOURCE = 'community' } -ReadKey { '' } -Send { param($a) $sent.Add($a) })
            $sent.Count | Should -BeGreaterThan 0 -Because 'no edition test skips the report (PRO-COMMUNITY-SAME)'
        } finally { if ($global:SI_UpdaterFailures) { $global:SI_UpdaterFailures.Clear() } }
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        [regex]::Match($src, '(?s)function Invoke-SIUpdaterFailureReport \{.*?\r?\n\}').Value | Should -Not -Match '(?i)community'
        # DATA-SI3-034: the report's edition is the install's RECORDED edition (no record: pro only with an install key) --
        # a Community install is never reported as Pro for being connected; the telemetry client's Connected gate still
        # decides whether anything is sent (SIv3-ProCommunitySame proves the gate)
        $ut = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1'))
        $ut | Should -Match ([regex]::Escape('$edition = Resolve-SIUpdaterTelemetryEdition -InstallKey "$InstallKey"'))
        $ut | Should -Not -Match ([regex]::Escape('elseif ($global:SI_UpdaterConnected -eq $true) { ''pro'' }'))
    }
    It 'the roll steps ship in their own file and the one client loads them' {
        $steps = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRollSteps.ps1'))
        foreach ($f in 'Resolve-SIUpdaterRunningRelease', 'Get-SIUpdaterNeedsQuiet', 'Invoke-SIUpdaterInvardiaPreRoll', 'Invoke-SIUpdaterInvardiaPostRoll', 'Invoke-SIUpdaterInvardiaSelfRetry', 'Save-SIUpdaterInvardiaStateRow') {
            $steps | Should -Match ("(?m)^function {0} " -f [regex]::Escape($f))
        }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1')) | Should -Match "'SI-UpdaterRollSteps\.ps1'"
    }
}
