#Requires -Version 5.1
<#
    SecurityInsight -- RE-RUNNING THE UPDATER SETUP NEVER DOWNGRADES THE UPDATER (found live on internal ring 1, 2026-10-10):
    setup\Install-SIUpdaterJob.ps1 -GrantSpnRoles on an existing install planned to point caj-si-updater at si-updater:v3.0.0
    while the job ran the image it had rolled itself to. What must hold (setup\_shared\SI-UpdaterJobPlan.ps1):
      - an existing job on a rolled tag KEEPS it (no build); without an image on the job, its si-updater-image tag's;
      - only an explicit -Image changes it; a new job gets the image the setup builds;
      - the job's size: kept when at least 4 CPU / 8 GiB, raised to that floor otherwise, never lowered;
      - the setup uses both (and says which image it keeps).
    Offline. PS 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterJobPlan.ps1')
    $script:Ls = 'acrsi.azurecr.io'
    $script:Default = 'acrsi.azurecr.io/si-updater:v3.0.0'
    $script:Rolled = 'acrsi.azurecr.io/si-updater:v3.0.0.202610102024-2e0582308f82'
    function script:Job([string]$Image, [string]$Cpu = '4.0', [string]$Memory = '8Gi', [string]$TagImage = '') {
        $tags = [ordered]@{}; if ($TagImage) { $tags['si-updater-image'] = $TagImage; $tags['si-updater-previous'] = $script:Default }
        $cont = [ordered]@{ name = 'updater'; resources = [pscustomobject]@{ cpu = $Cpu; memory = $Memory } }
        if ($Image) { $cont.image = $Image }
        [pscustomobject]@{ name = 'caj-si-updater'; tags = [pscustomobject]$tags; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]$cont) } } }
    }
}

Describe 'the updater job''s image' -Tag 'none' {
    It 'an existing job on a rolled tag keeps it -- no build, said' {
        $p = Resolve-SIUpdaterJobImage -Existing (Job $script:Rolled -TagImage $script:Rolled) -Default $script:Default -LoginServer $script:Ls
        $p.Image | Should -Be $script:Rolled
        $p.Build | Should -BeFalse
        $p.Source | Should -Be 'job'
        $p.Why | Should -Match ([regex]::Escape($script:Rolled))
    }
    It 'a job without an image on its container keeps its si-updater-image tag''s' {
        $p = Resolve-SIUpdaterJobImage -Existing (Job '' -TagImage $script:Rolled) -Default $script:Default -LoginServer $script:Ls
        $p.Image | Should -Be $script:Rolled; $p.Source | Should -Be 'tag'; $p.Build | Should -BeFalse
    }
    It 'only an explicit -Image changes it; a new job gets the image the setup builds' {
        (Resolve-SIUpdaterJobImage -Existing (Job $script:Rolled) -Default $script:Default -Explicit 'v3.0.1' -LoginServer $script:Ls).Image | Should -Be 'acrsi.azurecr.io/si-updater:v3.0.1'
        (Resolve-SIUpdaterJobImage -Existing (Job $script:Rolled) -Default $script:Default -Explicit 'other.azurecr.io/x:1' -LoginServer $script:Ls).Image | Should -Be 'other.azurecr.io/x:1'
        $n = Resolve-SIUpdaterJobImage -Existing $null -Default $script:Default -LoginServer $script:Ls
        $n.Image | Should -Be $script:Default; $n.Build | Should -BeTrue; $n.Source | Should -Be 'new'
    }
}

Describe '3.1.122: the newer of the two updaters runs' {
    BeforeAll {
        $script:New = 'acrsi.azurecr.io/si-updater:v3.1.122-0123456789ab'
        $script:Plan = { param($Img, $Runs, [string]$Explicit = '') Resolve-SIUpdaterJobImage -Existing (Job $Img) -Default $script:New -Explicit $Explicit -LoginServer $script:Ls -Version '3.1.122' -Runs $Runs }
        $script:Dg = 'sha256:' + ('c' * 64)
    }
    It 'an older updater is raised to this release and its image is built; the same or a newer one keeps its image' {
        $p = & $script:Plan 'acrsi.azurecr.io/si-updater:v3.1.115-aaaaaaaaaaaa' '3.1.115'
        $p.Image | Should -Be $script:New; $p.Build | Should -BeTrue; $p.Source | Should -Be 'raised'; $p.Why | Should -Match '3\.1\.115'
        foreach ($v in '3.1.122', '3.1.122.202612250101', '3.1.123', '3.2.0') {
            $img = "acrsi.azurecr.io/si-updater:v$v-bbbbbbbbbbbb"; $k = & $script:Plan $img $v
            $k.Image | Should -Be $img -Because $v; $k.Build | Should -BeFalse; $k.Source | Should -Be 'job'; $k.Unread | Should -BeFalse
        }
        # (as numbers, never as text: 3.1.99 is older than 3.1.122)
        (& $script:Plan 'acrsi.azurecr.io/si-updater:v3.1.99-aaaaaaaaaaaa' '3.1.99').Source | Should -Be 'raised'
    }
    It 'a version that cannot be read: the image is kept and said; an explicit -Image still decides' {
        $p = & $script:Plan 'acrsi.azurecr.io/si-updater@sha256:x' ''
        $p.Image | Should -Be 'acrsi.azurecr.io/si-updater@sha256:x'; $p.Build | Should -BeFalse; $p.Unread | Should -BeTrue; $p.Why | Should -Match 'could not be read'
        (& $script:Plan 'acrsi.azurecr.io/si-updater:v3.1.115-aaaaaaaaaaaa' '3.1.115' 'v3.1.90').Image | Should -Be 'acrsi.azurecr.io/si-updater:v3.1.90'
    }
    It 'the version is read from the release tag, the plain version tag, the registry''s tags of a digest, or the label; else nothing' {
        Get-SIUpdaterImageVersion -Job (Job 'acrsi.azurecr.io/si-updater:v3.1.115-aaaaaaaaaaaa') | Should -Be '3.1.115'
        Get-SIUpdaterImageVersion -Job (Job 'acrsi.azurecr.io/si-updater:v3.1.115') | Should -Be '3.1.115'
        # 3.1.123: an older tag with the time of its build: the release, so it can be compared (and an old updater is raised)
        Get-SIUpdaterImageVersion -Job (Job $script:Rolled) | Should -BeExactly '3.0.0'
        (& $script:Plan $script:Rolled '3.0.0.202610102024').Source | Should -Be 'raised'
        Get-SIUpdaterImageVersion -Job (Job ('acrsi.azurecr.io/si-updater:v3.1.115-aaaaaaaaaaaa@' + $script:Dg)) | Should -Be '3.1.115'
        Get-SIUpdaterImageVersion -Job (Job '' -TagImage 'v3.1.115-aaaaaaaaaaaa') | Should -Be '3.1.115'
        $d = Job "acrsi.azurecr.io/si-updater@$($script:Dg)"
        Get-SIUpdaterImageVersion -Job $d | Should -Be ''
        Get-SIUpdaterImageVersion -Job $d -DigestTags { param($x) if ($x -eq $script:Dg) { 'v3.1.116-bbbbbbbbbbbb', 'iuprev-x' } } | Should -Be '3.1.116'
        Get-SIUpdaterImageVersion -Job $d -DigestTags { param($x) throw 'the registry did not answer' } | Should -Be ''
        $d.tags | Add-Member -NotePropertyName 'invardia-code-version' -NotePropertyValue '3.1.114'
        Get-SIUpdaterImageVersion -Job $d -DigestTags { param($x) throw 'the registry did not answer' } | Should -Be '3.1.114'
        Get-SIUpdaterImageVersion -Job (Job 'acrsi.azurecr.io/si-updater:latest') | Should -Be ''
        Get-SIUpdaterImageVersion -Job $null | Should -Be ''
    }
    It 'the tag the installer builds is the tag an update builds (New-SIUpdaterBuildTag)' {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterSelf.ps1')
        $r = Join-Path $TestDrive 'rel'; $null = [IO.Directory]::CreateDirectory($r); [IO.File]::WriteAllText((Join-Path $r 'VERSION'), "3.1.122`r`n")
        (Get-SISetupRelease -SolutionRoot $r).Tag | Should -Be (New-SIUpdaterBuildTag -Version '3.1.122' -Commit '')
        [IO.File]::WriteAllText((Join-Path $r 'BUILD.json'), '{"commit":"FEDCBA9876543210fedcba9876543210fedcba98"}')
        (Get-SISetupRelease -SolutionRoot $r).Commit | Should -Be 'fedcba9876543210fedcba9876543210fedcba98'
        [IO.File]::WriteAllText((Join-Path $r 'SOURCE-COMMIT.txt'), "0123456789abcdef0123456789abcdef01234567 main`n")
        $s = Get-SISetupRelease -SolutionRoot $r
        $s.Tag | Should -Be (New-SIUpdaterBuildTag -Version '3.1.122' -Commit '0123456789abcdef0123456789abcdef01234567')
    }
    It 'a job that still names si-updater:v<version> keeps pulling: the image clean-up reads that very tag as in use' {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterImagePrune.ps1')
        $img = 'acrsi.azurecr.io/si-updater:v3.1.115'
        function Get-SIUpdaterJobs { param($ResourceGroup, $SubscriptionId) Job $img }
        function Invoke-SIUpdaterArm { param($Path, [switch]$List) }
        function Get-SIUpdaterRgPath { param($SubscriptionId, $ResourceGroup, $Provider) '/x' }
        $s = Get-SIUpdaterImageSnapshot -ResourceGroup 'rg-si' -SubscriptionId 's' -LoginServer $script:Ls
        $s.Ok | Should -BeTrue; @($s.Refs | Where-Object { $_.Repo -eq 'si-updater' -and $_.Tag -eq 'v3.1.115' }).Count | Should -Be 1
    }
}

Describe 'the updater job''s size' {
    It 'kept at 4 CPU / 8 GiB or larger; raised to it when smaller; never lowered' {
        (Resolve-SIUpdaterJobSize -Existing (Job $script:Rolled '4.0' '8Gi')).Change | Should -BeFalse
        (Resolve-SIUpdaterJobSize -Existing (Job $script:Rolled '8.0' '16Gi')).Change | Should -BeFalse
        $s = Resolve-SIUpdaterJobSize -Existing (Job $script:Rolled '0.5' '1Gi')
        $s.Change | Should -BeTrue; $s.Cpu | Should -Be '4.0'; $s.Memory | Should -Be '8Gi'
        $m = Resolve-SIUpdaterJobSize -Existing (Job $script:Rolled '6.0' '4Gi')
        $m.Cpu | Should -Be '6.0'; $m.Memory | Should -Be '8Gi'
    }
}

Describe 'the setup uses both' {
    It 'Install-SIUpdaterJob resolves the image before it builds, builds only for a new image, and sizes an existing job without lowering it' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SIUpdaterJob.ps1'))
        $src | Should -Match ([regex]::Escape('$imgPlan = Resolve-SIUpdaterJobImage -Existing $existing -Default $image -Explicit $explicitImage'))
        $src | Should -Match ([regex]::Escape("if (-not `$imgPlan.Build) { `$image = [string]`$imgPlan.Image; Info 'no build: the job keeps its image' } else {"))
        $src | Should -Match ([regex]::Escape('$size = Resolve-SIUpdaterJobSize -Existing $existing'))
        $src | Should -Match ([regex]::Escape('$explicitImage = [string]$Image'))
        $src.IndexOf('$explicitImage = [string]$Image') | Should -BeLessThan $src.IndexOf("`$image = '{0}/si-updater:{1}'")
        # 3.1.122: ONE tag, the release's own (the queue start's receiver is found by it), and the version the job runs is read first
        $src | Should -Match ([regex]::Escape('-ImageNames @("si-updater:$($release.Tag)")')); $src | Should -Not -Match 'si-updater:v\$version'
        $src | Should -Match ([regex]::Escape('-Version $version -Runs $runsVersion'))
    }
}
