#Requires -Version 7.2
<#
    3.1.99 SECURITY LANE -- WHAT THE HEARTBEAT TELLS INVARDIA OF THE SHARED IMAGE UPDATE, AND THE TWO VALUES INVARDIA REFUSED
    (framework SEC-LANE-1 / HEARTBEAT-FIELDS; Invardia's contract: Update.runningImages[].baseDigest, Update.imageUpdatePhase,
    Update.imageUpdateResult, Update.imageUpdateSequence; Jobs.lastResult never null; setupSteps.since a version, never a time).

    What must hold (offline: no database, no network, no Azure -- every seam is a stub):
      * the updater keeps the base of each running image as the shared job's own answer gives it (Get-IuHeartbeat, recorded
        through the vendored tool's own Merge-IuRunningImages), keyed by image digest, merged with what it kept before
        (container\updater\_shared\SI-UpdaterImageUpdate.ps1);
      * the heartbeat puts baseDigest on each runningImages entry of THAT image digest, after readUtc, and SI's own contract
        check takes it (engine\_shared\SI-ImageOnlyRelease.ps1, SI-HeartbeatFields.ps1) -- an unknown digest has no baseDigest;
      * the heartbeat body carries the four values together: runningImages[].baseDigest from the updater's record, and
        imageUpdatePhase / imageUpdateResult / imageUpdateSequence from the job's own recorded state;
      * a job never run has no lastResult key (never null); a setup step has no time as its since.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/SI-HeartbeatJob.ps1')
    if (-not (Get-Command -Name Test-SIRunningImagesValue -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine/_shared/SI-ImageOnlyRelease.ps1') }
    if (-not (Get-Command -Name New-SISetupStep -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine/_shared/SI-SetupSteps.ps1') }
    . (Join-Path $script:SIRoot 'setup/_shared/SI-ImageUpdateJob.ps1')
    . (Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterImageUpdate.ps1')
    function Write-UpdLog { param($m) }
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-17T20:00:00', [DateTimeKind]::Utc)
    $script:DImg = 'sha256:' + ('1' * 64); $script:DImg2 = 'sha256:' + ('2' * 64); $script:DOther = 'sha256:' + ('3' * 64)
    # the Microsoft base the security lane pins (sdk 10.0.405-noble) and an older one
    $script:DBase = 'sha256:1c547a334138af68cb39bc40ac7cb312d805818994691ac7bd4548340947a0fa'
    $script:DOld = 'sha256:8e275ae10c1e25bad09a33afd15ae38a96fb8c7b7183b3a158a35d58e4dd46da'
    # THE RECORDED JOB RESULT: what the shared job measured, per resource, through the vendored tool's own merge (Get-IuHeartbeat
    # hands its runningImages exactly this way: Merge-IuRunningImages -Existing @() -Ours <its measure>)
    $tool = Join-Path $script:SIRoot 'engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1'
    $script:Measured = & {
        . $tool -Library
        $ours = @(
            [ordered]@{ component = 'caj-si-heartbeat'; repo = 'si-orchestrator'; digest = $script:DImg; baseRepo = 'mcr.microsoft.com/dotnet/sdk'; baseDigest = $script:DBase },
            [ordered]@{ component = 'caj-si-updater'; repo = 'si-updater'; digest = $script:DImg2; baseRepo = 'mcr.microsoft.com/dotnet/sdk'; baseDigest = $script:DBase },
            # an image the job could not measure: no base (left out by the tool, never a guess)
            [ordered]@{ component = 'ca-si-mcp'; repo = 'si-management-mcp'; digest = $script:DOther })
        @(Merge-IuRunningImages -Existing @() -Ours $ours)
    }
    $script:RecordedHeartbeat = [ordered]@{ runningImages = $script:Measured; imageUpdatePhase = 'done'; imageUpdateResult = 'applied'; imageUpdateSequence = 51; imageUpdateTool = '1.0.0' }
    # the recorded state of the job caj-si-image-update (its own tags, as ARM answers)
    $script:Job = [pscustomobject]@{ name = 'caj-si-image-update'; tags = [pscustomobject]@{ 'invardia-iu-phase' = 'done'; 'invardia-iu-result' = 'applied'; 'invardia-iu-seq' = '51'; 'invardia-iu-tool' = '1.0.0' }
        properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'imageupdate'; env = @(
            [pscustomobject]@{ name = 'IU_IMAGE_MAP'; value = 'e30=' }, [pscustomobject]@{ name = 'IU_STAGE'; value = 'ring0' }, [pscustomobject]@{ name = 'IU_CLIENT_ID'; value = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' },
            [pscustomobject]@{ name = 'IU_INSTALL_KEY_SECRET'; value = 'https://kv-x.vault.azure.net/secrets/SI-Invardia-InstallKey' },
            [pscustomobject]@{ name = 'IU_INSTALL_KEY'; secretRef = 'k' }, [pscustomobject]@{ name = 'OTHER'; value = 'x' }) }) } } }
    function script:New-Img([string]$Component, $Digest) { [ordered]@{ component = $Component; repo = 'si-orchestrator'; digest = $Digest; dotnet = '10.0.1'; readUtc = '2026-12-17T20:00:00Z' } }
    function script:New-Store {
        $w = @{ Saved = @{}; Value = '' }
        $w.Invoke = { param($q, $p, $m) if ($m -eq 'reader') { return , @(@{ Value = $w.Value }) } }.GetNewClosure()
        $w
    }
}

Describe 'the updater keeps the base of each running image as the shared job measured it' -Tag 'none' {
    It 'the recorded job result -> the record: image digest -> base digest; an image without a base is left out' {
        $j = ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -NowUtc $script:Now
        $o = $j | ConvertFrom-Json
        $j | Should -Match '"readUtc":"2026-12-17T20:00:00Z"'
        $o.measured | Should -Be 2
        @($o.bases.PSObject.Properties.Name) | Should -Be @($script:DImg, $script:DImg2)
        $o.bases.($script:DImg).d | Should -Be $script:DBase
        $o.bases.($script:DImg).r | Should -Be 'mcr.microsoft.com/dotnet/sdk' -Because 'M1: the repository is kept with the digest'
        $o.bases.PSObject.Properties[$script:DOther] | Should -BeNullOrEmpty
        $j | Should -Match ('"none":\{"' + $script:DOther + '":"2026-12-17T20:00:00Z"\}') -Because 'measured without a base: remembered, not measured again every check'
    }
    It 'merged with what was kept: the new measure first, an earlier image kept, a malformed entry dropped; nothing at all = no record' {
        $prev = ConvertTo-Json -Compress ([ordered]@{ readUtc = '2026-12-16T00:00:00Z'; bases = [ordered]@{ ($script:DOther) = [ordered]@{ r = 'mcr.microsoft.com/dotnet/sdk'; d = $script:DOld }; ($script:DImg) = [ordered]@{ r = 'mcr.microsoft.com/dotnet/sdk'; d = $script:DOld }; 'bad' = [ordered]@{ r = 'x'; d = $script:DOld }; ($script:DImg2 -replace '2', '4') = $script:DOld } })
        $o = (ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -PreviousText $prev -NowUtc $script:Now) | ConvertFrom-Json
        @($o.bases.PSObject.Properties.Name) | Should -Be @($script:DImg, $script:DImg2, $script:DOther)
        $o.bases.($script:DImg).d | Should -Be $script:DBase -Because 'what was measured now wins'
        ConvertTo-SIUpdaterImageBases -Heartbeat ([ordered]@{ runningImages = @() }) -PreviousText '' | Should -Be ''
        ConvertTo-SIUpdaterImageBases -Heartbeat $null | Should -Be ''
    }
    It 'the record stays within 4000 characters: the oldest entries go first' {
        $many = [ordered]@{}; for ($i = 0; $i -lt 60; $i++) { $many[('sha256:' + ('{0:x64}' -f $i).Substring(0, 64).PadLeft(64, '0'))] = [ordered]@{ r = 'mcr.microsoft.com/dotnet/sdk'; d = $script:DOld } }
        $prev = ConvertTo-Json -Compress -Depth 5 ([ordered]@{ readUtc = 'x'; bases = $many })
        $j = ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -PreviousText $prev -NowUtc $script:Now
        $j.Length | Should -BeLessOrEqual 4000
        @(($j | ConvertFrom-Json).bases.PSObject.Properties).Count | Should -BeGreaterThan 2 -Because 'earlier entries are kept while they fit'
        @(($j | ConvertFrom-Json).bases.PSObject.Properties.Name)[0..1] | Should -Be @($script:DImg, $script:DImg2)
    }
    It 'the job''s own settings: plain IU_* values only -- a secret reference and other names are never taken' {
        $e = Get-SIUpdaterImageBasesEnv -Job $script:Job
        @($e.Keys | Sort-Object) | Should -Be @('IU_CLIENT_ID', 'IU_IMAGE_MAP', 'IU_INSTALL_KEY_SECRET', 'IU_STAGE')
    }
    It 'the measure is the tool''s own answer from the child process (its marked line); no answer = $null' {
        $seen = @{}
        $hb = Read-SIUpdaterImageBases -Job $script:Job -Run { param($T, $E) $seen.Env = $E; [pscustomobject]@{ Exit = 0; Lines = @('a log line', ('SI-IMAGE-BASES:' + (ConvertTo-Json -Compress -Depth 6 $script:RecordedHeartbeat))) } }
        $hb.imageUpdateSequence | Should -Be 51
        @($hb.runningImages)[0].baseDigest | Should -Be $script:DBase
        $seen.Env.ContainsKey('IU_INSTALL_KEY') | Should -BeFalse
        Read-SIUpdaterImageBases -Job $script:Job -Run { [pscustomobject]@{ Exit = 0; Lines = @('nothing marked') } } | Should -BeNullOrEmpty
        # L2: ONLY the last line, ONLY from a child that exited 0 -- a child that died after printing an answer gives nothing
        $ans = 'SI-IMAGE-BASES:' + (ConvertTo-Json -Compress -Depth 6 $script:RecordedHeartbeat)
        Read-SIUpdaterImageBases -Job $script:Job -Run { [pscustomobject]@{ Exit = 124; Lines = @($ans) } }.GetNewClosure() | Should -BeNullOrEmpty -Because 'the child was ended (hard stop)'
        Read-SIUpdaterImageBases -Job $script:Job -Run { [pscustomobject]@{ Exit = 1; Lines = @($ans, 'FAILED: x') } }.GetNewClosure() | Should -BeNullOrEmpty
        Read-SIUpdaterImageBases -Job $script:Job -Run { [pscustomobject]@{ Exit = 0; Lines = @($ans, 'a line after the answer') } }.GetNewClosure() | Should -BeNullOrEmpty -Because 'an earlier line is never taken'
        Read-SIUpdaterImageBases -Job $script:Job -Run { @($ans) }.GetNewClosure() | Should -BeNullOrEmpty -Because 'no exit code = not known to have ended well'
        (Read-SIUpdaterImageBases -Job $script:Job -Run { [pscustomobject]@{ Exit = 0; Lines = @('x', $ans, '') } }.GetNewClosure()).imageUpdateSequence | Should -Be 51 -Because 'the last non-empty line'
        Read-SIUpdaterImageBases -Job $script:Job -Run { throw 'x' } | Should -BeNullOrEmpty
        Read-SIUpdaterImageBases -Job ([pscustomobject]@{ properties = $null }) -Run { 'never' } | Should -BeNullOrEmpty
    }
    It 'saved in the updater''s record cfg.InstallState ImageBases; the same bases again = not written' {
        $st = New-Store
        function Save-SIUpdaterInstallStateValue { param($Store, $Name, $Value) $st.Saved[$Name] = $Value; $st.Value = $Value; $true }
        $imgs = @("crsi.azurecr.io/si-orchestrator:v3.1.99-abc@$($script:DImg)", "crsi.azurecr.io/si-updater:v3.1.99-abc@$($script:DImg2)")
        Save-SIUpdaterImageBases -Job $script:Job -Images $imgs -Read { param($J) $script:RecordedHeartbeat } -Store $st -NowUtc $script:Now | Should -Be 'saved'
        ($st.Saved['ImageBases'] | ConvertFrom-Json).bases.($script:DImg2).d | Should -Be $script:DBase
        $st.Saved.Clear()
        $other = @("crsi.azurecr.io/si-orchestrator:v3.1.99-abc@$('sha256:' + ('5' * 64))")
        Save-SIUpdaterImageBases -Job $script:Job -Images $other -Read { param($J) $null } -Store $st -NowUtc $script:Now | Should -Be 'none'
    }
    It 'M3: a FAILED measure (no answer, a hard stop, a throw) is remembered with its time -- the next try a day later, never every 15 minutes' {
        $st = New-Store
        function Save-SIUpdaterInstallStateValue { param($Store, $Name, $Value) $st.Saved[$Name] = $Value; $st.Value = $Value; $true }
        $script:Reads = 0
        $d7 = 'sha256:' + ('7' * 64); $img = @("crsi.azurecr.io/si-orchestrator:v3.1.99-abc@$d7")
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -Read { param($J) $script:Reads++; throw 'the child ended at its hard stop (124)' } -Store $st -NowUtc $script:Now | Should -Be 'none'
        $script:Reads | Should -Be 1
        $st.Value | Should -Match ('"none":\{"' + $d7 + '":"2026-12-17T20:00:00Z"\}') -Because 'the asked digest is remembered with the time of the failed try'
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now.AddMinutes(15) | Should -Be 'known'
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now.AddHours(23) | Should -Be 'known'
        $script:Reads | Should -Be 1 -Because 'no child within the day'
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now.AddHours(25) | Should -Be 'none'
        $script:Reads | Should -Be 2 -Because 'a day later it is tried once more (and remembered again)'
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now.AddHours(25.25) | Should -Be 'known'
    }
    It 'L1: a base repository over 200 characters is never kept (the same rule as the due check and the heartbeat)' {
        $long = 'mcr.microsoft.com/' + ('a' * 151) + ':' + ('t' * 40)   # passes the pattern, 210 characters
        $hb = [ordered]@{ runningImages = @([ordered]@{ component = 'c'; repo = 'r'; digest = $script:DImg; baseRepo = $long; baseDigest = $script:DBase }) }
        $j = ConvertTo-SIUpdaterImageBases -Heartbeat $hb -NowUtc $script:Now
        $j | Should -Not -Match ([regex]::Escape($long))
        $j | Should -Match ('"none":\{"' + $script:DImg + '"') -Because 'measured, but without a base it can keep'
    }
    It 'L2: a failed measure with nothing to ask about (a tag-only image) still writes its time -- the 24 h back-off holds' {
        $st = New-Store
        function Save-SIUpdaterInstallStateValue { param($Store, $Name, $Value) $st.Saved[$Name] = $Value; $st.Value = $Value; $true }
        $script:Reads = 0
        $img = @('crsi.azurecr.io/si-management:src-abc')
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -LoginServer 'crsi.azurecr.io' -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now | Should -Be 'none'
        $st.Value | Should -Match '"readUtc":"2026-12-17T20:00:00Z"'
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -LoginServer 'crsi.azurecr.io' -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now.AddHours(2) | Should -Be 'known'
        $script:Reads | Should -Be 1
        Save-SIUpdaterImageBases -Job $script:Job -Images $img -LoginServer 'crsi.azurecr.io' -Read { param($J) $script:Reads++; $null } -Store $st -NowUtc $script:Now.AddHours(25) | Should -Be 'none'
        $script:Reads | Should -Be 2
    }
    It 'LOW 3 + 4: a wrong-shaped entry counts as not measured; only the install''s own registry counts' {
        $d8 = 'sha256:' + ('8' * 64)
        $bad = ConvertTo-Json -Compress -Depth 5 ([ordered]@{ readUtc = '2026-12-17T20:00:00Z'; bases = [ordered]@{ ($d8) = [ordered]@{ r = 'Not A Repo'; d = $script:DBase } } })
        (Test-SIUpdaterImageBasesDue -Images @("crsi.azurecr.io/x:v1@$d8") -RecordText $bad -LoginServer 'crsi.azurecr.io' -NowUtc $script:Now).Due | Should -BeTrue
        $good = ConvertTo-Json -Compress -Depth 5 ([ordered]@{ readUtc = '2026-12-17T20:00:00Z'; bases = [ordered]@{ ($d8) = [ordered]@{ r = 'mcr.microsoft.com/dotnet/sdk'; d = $script:DBase } } })
        (Test-SIUpdaterImageBasesDue -Images @("crsi.azurecr.io/x:v1@$d8") -RecordText $good -LoginServer 'crsi.azurecr.io' -NowUtc $script:Now).Due | Should -BeFalse
        (Test-SIUpdaterImageBasesDue -Images @('mcr.microsoft.com/dotnet/runtime:10.0', "other.azurecr.io/x:v1@$d8") -RecordText '' -LoginServer 'crsi.azurecr.io' -NowUtc $script:Now).Due | Should -BeFalse -Because 'not the install''s own registry'
    }
    It 'M2 (cost): a second check with the same image digests starts NO child; a new digest does; a tag-only image at most once a day' {
        $st = New-Store
        function Save-SIUpdaterInstallStateValue { param($Store, $Name, $Value) $st.Saved[$Name] = $Value; $st.Value = $Value; $true }
        $script:Reads = 0
        $rd = { param($J) $script:Reads++; $script:RecordedHeartbeat }
        $imgs = @("crsi.azurecr.io/si-orchestrator:v3.1.99-abc@$($script:DImg)", "crsi.azurecr.io/si-updater:v3.1.99-abc@$($script:DImg2)")
        Save-SIUpdaterImageBases -Job $script:Job -Images $imgs -Read $rd -Store $st -NowUtc $script:Now | Should -Be 'saved'
        $script:Reads | Should -Be 1
        Save-SIUpdaterImageBases -Job $script:Job -Images $imgs -Read $rd -Store $st -NowUtc $script:Now.AddMinutes(15) | Should -Be 'known'
        Save-SIUpdaterImageBases -Job $script:Job -Images $imgs -Read $rd -Store $st -NowUtc $script:Now.AddDays(3) | Should -Be 'known'
        $script:Reads | Should -Be 1 -Because 'the same digests again: no child started'
        Save-SIUpdaterImageBases -Job $script:Job -Images @($imgs + "crsi.azurecr.io/si-orchestrator:v3.1.100-def@$('sha256:' + ('6' * 64))") -Read $rd -Store $st -NowUtc $script:Now.AddMinutes(30) | Out-Null
        $script:Reads | Should -Be 2 -Because 'a digest not measured yet'
        # the job measured it but could name no base: remembered, so the next checks start no child for it (a day later once more)
        Save-SIUpdaterImageBases -Job $script:Job -Images @($imgs + "crsi.azurecr.io/si-orchestrator:v3.1.100-def@$('sha256:' + ('6' * 64))") -Read $rd -Store $st -NowUtc $script:Now.AddMinutes(45) | Should -Be 'known'
        $script:Reads | Should -Be 2
        Save-SIUpdaterImageBases -Job $script:Job -Images @($imgs + "crsi.azurecr.io/si-orchestrator:v3.1.100-def@$('sha256:' + ('6' * 64))") -Read $rd -Store $st -NowUtc $script:Now.AddHours(25) | Out-Null
        $script:Reads | Should -Be 3
        (Test-SIUpdaterImageBasesDue -Images @('crsi.azurecr.io/si-management:src-abc') -RecordText (ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -NowUtc $script:Now) -NowUtc $script:Now.AddHours(1)).Due | Should -BeFalse
        (Test-SIUpdaterImageBasesDue -Images @('crsi.azurecr.io/si-management:src-abc') -RecordText (ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -NowUtc $script:Now) -NowUtc $script:Now.AddHours(25)).Due | Should -BeTrue
        (Test-SIUpdaterImageBasesDue -Images @() -RecordText '').Due | Should -BeFalse
        @(Get-SIUpdaterRunningImageRefs -Jobs @([pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'a@b' }, [pscustomobject]@{ image = 'c' }) } } })) | Should -Be @('a@b', 'c')
    }
    It 'M2 WIRING: the image check measures only AFTER it decided not to step aside (no update and no other check runs)' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterImageCheck.ps1'))
        $m = $t.IndexOf('$null = Save-SIUpdaterImageBases -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store')
        $m | Should -BeGreaterThan 0
        $t.IndexOf('image check: the earlier check {0} still runs') | Should -BeLessThan $m
        $t.IndexOf('image check: the update {0} runs now') | Should -BeLessThan $m
        $t.IndexOf('-OnlyExisting -JobOnly -Quiet') | Should -BeLessThan $m
        # L3: the registry's REAL login server (as the digest proof reads it), the plain name only when it cannot be read
        $t | Should -Match "\`$ibLogin = \[string\]\(Get-SIUpdaterRegistry -AcrName \`$AcrName -SubscriptionId \`$SubscriptionId -ResourceGroup \`$ResourceGroup\)\.loginServer"
        $t | Should -Match "Save-SIUpdaterImageBases -SubscriptionId \`$SubscriptionId -ResourceGroup \`$ResourceGroup -Store \`$Store -NowUtc \`$NowUtc -LoginServer \`$ibLogin"
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1'))
        $u | Should -Match "(?s)function Save-SIUpdaterInstallStateValue \{.{0,600}?ValidateSet\([^)]*'ImageBases'"
    }
}

Describe 'the heartbeat: runningImages[].baseDigest from the updater''s record, SI''s own check takes it' {
    It 'the contract check: baseRepo then baseDigest after readUtc are taken; one alone, a bad value, another key or another order is refused' {
        $ok = New-Img 'caj-si-heartbeat' $script:DImg; $ok.baseRepo = 'mcr.microsoft.com/dotnet/sdk'; $ok.baseDigest = $script:DBase
        Test-SIRunningImagesValue -Value @($ok) | Should -Be ''
        $alone = New-Img 'caj-si-heartbeat' $script:DImg; $alone.baseDigest = $script:DBase
        Test-SIRunningImagesValue -Value @($alone) | Should -Match 'keys' -Because 'Invardia uses the two together (M1)'
        $bad = New-Img 'caj-si-heartbeat' $script:DImg; $bad.baseRepo = 'mcr.microsoft.com/dotnet/sdk'; $bad.baseDigest = 'sha256:XYZ'
        Test-SIRunningImagesValue -Value @($bad) | Should -Match 'baseDigest'
        $badr = New-Img 'caj-si-heartbeat' $script:DImg; $badr.baseRepo = 'Not A Repo'; $badr.baseDigest = $script:DBase
        Test-SIRunningImagesValue -Value @($badr) | Should -Match 'baseRepo'
        $extra = New-Img 'caj-si-heartbeat' $script:DImg; $extra.baseDigest = $script:DBase; $extra.baseRepo = 'mcr.microsoft.com/dotnet/sdk'
        Test-SIRunningImagesValue -Value @($extra) | Should -Match 'keys'
        $first = [ordered]@{ baseDigest = $script:DBase }; foreach ($k in @((New-Img 'a' $null).Keys)) { $first[$k] = (New-Img 'a' $null)[$k] }
        Test-SIRunningImagesValue -Value @($first) | Should -Match 'keys'
    }
    It 'each entry of a measured image digest gets its base; an unknown digest and no digest get none' {
        $bases = ConvertFrom-SIImageBasesRecord -Text (ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -NowUtc $script:Now)
        $ri = @(Add-SIRunningImageBases -Images @((New-Img 'caj-si-heartbeat' $script:DImg), (New-Img 'caj-si-flow' $script:DImg), (New-Img 'ca-si-mcp' $script:DOther), (New-Img 'ca-si-management' $null)) -Bases $bases)
        $ri[0].baseDigest | Should -Be $script:DBase
        $ri[1].baseDigest | Should -Be $script:DBase -Because 'every job on the same image digest has the same base'
        $ri[2].Contains('baseDigest') | Should -BeFalse
        $ri[3].Contains('baseDigest') | Should -BeFalse
        @($ri[0].Keys) | Should -Be @('component', 'repo', 'digest', 'dotnet', 'readUtc', 'baseRepo', 'baseDigest')
        $ri[0].baseRepo | Should -Be 'mcr.microsoft.com/dotnet/sdk'
        ConvertFrom-SIImageBasesRecord -Text 'not json' | Should -BeOfType [hashtable]
        (ConvertFrom-SIImageBasesRecord -Text '{"bases":{"x":"y"}}').Count | Should -Be 0
    }
    It 'the heartbeat reads the record from the install''s own state rows' {
        # L2: only the row the updater wrote -- never one of the same name another writer left
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match "FROM cfg\.InstallState WHERE Name = N'ImageBases' AND UpdatedBy = N'caj-si-updater';"
        (Get-SIHeartbeatFieldsCfgSql) | Should -Not -Match "WHERE Name IN \([^)]*N'ImageBases'"
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1'))
        $u | Should -Match "(?s)function Save-SIUpdaterInstallStateValue \{.{0,1600}?UpdatedBy = @By.{0,400}?By = 'caj-si-updater'"
    }
}

Describe 'THE HEARTBEAT BODY: the four image values together, Jobs.lastResult and setupSteps.since as Invardia takes them' {
    BeforeAll {
        $rec = ConvertTo-SIUpdaterImageBases -Heartbeat $script:RecordedHeartbeat -NowUtc $script:Now
        $script:Rows = @(
            [pscustomobject]@{ K = 'state'; Name = 'UpdateState'; S = $null; T1 = $null; T2 = $null; T3 = $null; T4 = $null; N1 = $null; Txt = '{"lastCheckUtc":"2026-12-17T19:00:00Z","code":{"version":"3.1.99","action":"current"},"error":""}'; Txt2 = $null },
            [pscustomobject]@{ K = 'state'; Name = 'ImageBases'; S = $null; T1 = $script:Now; T2 = $null; T3 = $null; T4 = $null; N1 = $null; Txt = $rec; Txt2 = $null })
        $script:Imgs = @((New-Img 'caj-si-heartbeat' $script:DImg), (New-Img 'caj-si-updater' $script:DImg2))
    }
    It 'Update: runningImages[].baseDigest + imageUpdatePhase / imageUpdateResult / imageUpdateSequence, and SI''s own check passes' {
        # (the hold keys -- #1722, the LAST keys, from the settings rows -- are added AFTER the image keys inside New-SIHeartbeatFields;
        #  this test adds the image keys afterwards itself, so the hold keys are left out here: SIv3-HeartbeatFields covers them)
        $wasHold = $script:SIHeartbeatFields.UpdateSendHold
        try { $script:SIHeartbeatFields.UpdateSendHold = $false; $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:Now -Switch @{ Update = $true } -CfgRows $script:Rows -Installed '3.1.99' -RunningImages $script:Imgs }
        finally { $script:SIHeartbeatFields.UpdateSendHold = $wasHold }
        $u = Add-SIHeartbeatUpdateImageUpdate -Update $f['Update'] -Values (ConvertTo-SIHeartbeatImageUpdate -Job $script:Job)
        Test-SIHeartbeatField -Name 'Update' -Value $u | Should -Be ''
        $body = [ordered]@{ Update = $u } | ConvertTo-Json -Depth 8 -Compress
        $body | Should -Match ('"runningImages":\[\{"component":"caj-si-heartbeat","repo":"si-orchestrator","digest":"' + $script:DImg + '","dotnet":"10\.0\.1","readUtc":"2026-12-17T20:00:00Z","baseRepo":"mcr\.microsoft\.com/dotnet/sdk","baseDigest":"' + $script:DBase + '"\}')
        $body | Should -Match ('"component":"caj-si-updater"[^}]*"baseRepo":"mcr\.microsoft\.com/dotnet/sdk","baseDigest":"' + $script:DBase + '"')
        $body | Should -Match '"imageUpdatePhase":"done","imageUpdateResult":"applied","imageUpdateSequence":51'
    }
    It 'no record = runningImages without baseDigest (never a guess); the switch off = the five keys only' {
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:Now -Switch @{ Update = $true } -CfgRows @($script:Rows[0]) -Installed '3.1.99' -RunningImages $script:Imgs
        ($f['Update'] | ConvertTo-Json -Depth 8 -Compress) | Should -Not -Match 'baseDigest'
        $was = $script:SIHeartbeatFields.UpdateSendRunningImageBases
        try {
            $script:SIHeartbeatFields.UpdateSendRunningImageBases = $false
            $g = New-SIHeartbeatFields -Ring 0 -NowUtc $script:Now -Switch @{ Update = $true } -CfgRows $script:Rows -Installed '3.1.99' -RunningImages $script:Imgs
            ($g['Update'] | ConvertTo-Json -Depth 8 -Compress) | Should -Not -Match 'baseDigest'
        } finally { $script:SIHeartbeatFields.UpdateSendRunningImageBases = $was }
    }
    It 'Jobs: a job never run has no lastResult (Invardia refuses null; it takes succeeded, failed, stopped, running, required)' {
        $never = [pscustomobject][ordered]@{ name = 'config-backup'; lastStartUtc = $null; lastEndUtc = $null; durationMin = $null; prevDurationMin = $null; cpu = 0.5; memoryGi = 1; timeoutHours = 1 }
        $ran = [pscustomobject][ordered]@{ name = 'updater'; lastStartUtc = '2026-12-17T18:30:00Z'; lastEndUtc = '2026-12-17T18:42:00Z'; lastResult = 'succeeded'; durationMin = 12; prevDurationMin = 11; cpu = 1; memoryGi = 2; timeoutHours = 2 }
        Test-SIHeartbeatField -Name 'Jobs' -Value ([object[]]@($never, $ran)) | Should -BeNullOrEmpty
        $body = @($never, $ran) | ConvertTo-Json -Compress
        $body | Should -Not -Match '"lastResult":null'
        $nul = [pscustomobject][ordered]@{ name = 'a'; lastStartUtc = $null; lastEndUtc = $null; lastResult = $null; durationMin = $null; prevDurationMin = $null; cpu = $null; memoryGi = $null; timeoutHours = $null }
        Test-SIHeartbeatField -Name 'Jobs' -Value ([object[]]@($nul)) | Should -Match 'lastResult is null'
        foreach ($r in @($ran.lastResult)) { $r | Should -BeIn @('succeeded', 'failed', 'stopped', 'running', 'required') }
    }
    It 'setupSteps: since is a version of at most 20 characters, never a time -- the database job''s step from a recorded state has none' {
        $at = [datetime]::SpecifyKind([datetime]'2026-12-17T02:00:00', [DateTimeKind]::Utc)
        $rows = @([pscustomobject]@{ Name = 'DbJob'; Value = '{"state":"ok","at":"2026-12-17T02:00:00Z"}'; UpdatedAt = $at })
        $d = @(Get-SISetupSteps -StateRows $rows -NowUtc $script:Now | Where-Object { $_.key -eq 'db-job' })
        $d.Count | Should -Be 1
        $d[0].PSObject.Properties['since'] | Should -BeNullOrEmpty
        (New-SISetupStep -Key 'db-job' -State 'ok' -Since '2026-12-17T02:00:00Z').PSObject.Properties['since'] | Should -BeNullOrEmpty
        $v = (New-SISetupStep -Key 'db-job' -State 'ok' -Since '3.1.99').since
        $v | Should -Be '3.1.99'; $v.Length | Should -BeLessOrEqual 20
    }
}

Describe 'L6: the 3.1.99 public texts say what holds -- a database administrator only inside a support session you consented to' {
    It 'whats-new, its web copy and the release notes say "outside a support session you consented to"; never "never administers your database"' {
        foreach ($rel in 'whats-new/3.1.99.json', 'pro-management/src/SI.Management.Web/WhatsNew/3.1.99.json') {
            $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot $rel))
            $t | Should -Match 'never a database administrator outside a support session you consented to' -Because $rel
            $t | Should -Not -Match '(?i)never administers your database' -Because $rel
        }
        $n = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'RELEASENOTES.md'))
        $v = [regex]::Match($n, '(?s)## v3\.1\.99 .*?(?=\r?\n## v)').Value
        $v | Should -Match 'never a database administrator outside a support session you consented to'
        $v | Should -Not -Match '(?i)never administers your database'
    }
    It 'the security inventory: signed opens from 3.1.99, never 3.1.98' {
        # the release kit is a Pro part (PUB-6): reached through the ONE seam; the Community copy has no kit, so nothing to check
        . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1')
        $kit = Get-SIProPartPath -Root $script:SIRoot -Name 'release.kit'
        if (-not $kit) { Set-ItResult -Skipped -Because 'the release kit is not in this copy (Community edition)'; return }
        $inv = [IO.File]::ReadAllText((Join-Path $kit 'security-inventory.json')) | ConvertFrom-Json
        $line = @($inv.lines | Where-Object { "$($_.what)" -match 'Signed support-session opens' })
        if (-not $line.Count) { $line = @(($inv.PSObject.Properties | ForEach-Object { $_.Value }) | ForEach-Object { @($_) } | Where-Object { $_ -and $_.PSObject -and $_.PSObject.Properties['what'] -and "$($_.what)" -match 'Signed support-session opens' }) }
        $line.Count | Should -BeGreaterThan 0
        "$($line[0].what)" | Should -Not -Match '3\.1\.98 or later'
        "$($line[0].what)" | Should -Match '3\.1\.99 or later'
    }
}
