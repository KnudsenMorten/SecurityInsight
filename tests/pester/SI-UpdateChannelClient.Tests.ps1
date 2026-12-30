#Requires -Version 5.1
<#
    THE COMMUNITY UPDATE'S SIGNED-RELEASE CHECKS (framework UPDATE-1, SI #270): engine/_shared/SI-CommunityUpdate.ps1 +
    engine/_shared/InvardiaUpdate.verify.ps1 -- what the updater job (container/updater/_shared/SI-UpdaterCommunity.ps1,
    tested by SIv3-UpdaterCommunity) uses to read Invardia's Community route.

    DATA-SI3-B007: the SERVER (VM) update client this suite drove (apply a release to a folder, pause the scheduled tasks,
    the state in .si-update\, the ring from config\update.custom.json) is gone with the server route; the signature,
    replay, hold and rollback rules it shared are proven on the updater's path (SIv3-UpdaterCommunity). Offline.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-CommunityUpdate.ps1'))
    # framework PRO-COMMUNITY-SAME (SI #1207): Update-SecurityInsight.ps1 is retired (a stub that points at the updater job)
    $script:ClientFiles = @('engine/_shared/SI-CommunityUpdate.ps1', 'engine/_shared/InvardiaUpdate.verify.ps1')
    function script:Snapshot([string]$root) {
        # the client's own work folder is left out -- by the OS's separator (a hard-coded '\' let it in on Linux)
        $sep = [IO.Path]::DirectorySeparatorChar
        $h = @{}; $base = (Get-Item -LiteralPath $root).FullName.TrimEnd($sep)
        $work = [IO.Path]::Combine($base, '.si-update') + $sep
        Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { -not $_.FullName.StartsWith($work, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $h[$_.FullName.Substring($base.Length + 1).Replace('/', '\')] = (Hash $_.FullName) }
        $h
    }
    function script:Hash([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
    function script:Same($a, $b) { if ($a.Count -ne $b.Count) { return $false }; foreach ($k in $a.Keys) { if ($b[$k] -ne $a[$k]) { return $false } }; $true }

    # An install folder: VERSION, the client, an engine file, customer files, run output.
    function script:New-Install([string]$Version = '3.0.1') {
        $root = Join-Path $TestDrive ("inst-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path (Join-Path $root 'engine\_shared'), (Join-Path $root 'config'), (Join-Path $root 'launcher\endpoint'), (Join-Path $root 'logs') | Out-Null
        [IO.File]::WriteAllText((Join-Path $root 'VERSION'), $Version)
        foreach ($c in $script:ClientFiles) { Copy-Item -LiteralPath (Join-Path $script:SIRoot $c) -Destination (Join-Path $root $c) }
        [IO.File]::WriteAllText((Join-Path $root 'engine\a.ps1'), "# engine a $Version")
        [IO.File]::WriteAllText((Join-Path $root 'engine\old-only.ps1'), '# only in the old version')
        [IO.File]::WriteAllText((Join-Path $root 'config\SecurityInsight.custom.ps1'), '$global:Mine = 1  # the customer''s')
        [IO.File]::WriteAllText((Join-Path $root 'launcher\endpoint\LauncherConfig.custom.ps1'), '# customer launcher')
        [IO.File]::WriteAllText((Join-Path $root 'config\my-rules.custom.yaml'), 'mine: true')
        [IO.File]::WriteAllText((Join-Path $root 'logs\run.log'), 'log')
        $root
    }
}

Describe 'Invardia''s Community route (owner + Invardia + PIM, 2026-10-28)' -Tag 'none' {
    It 'the route is GET <base>/api/updates/securityinsight/community/<ring>' {
        Get-SICommunityManifestUri -BaseUrl 'https://invardia.com/' -Ring 2 | Should -BeExactly 'https://invardia.com/api/updates/securityinsight/community/2'
    }
    It 'the channel.json reader on an update-channel branch is gone (retired 2026-10-28)' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-CommunityUpdate.ps1'))
        $src | Should -Not -Match 'function Read-SICommunityChannel|function Get-SICommunityRingEntry|raw\.githubusercontent\.com'
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'setup\Publish-SIUpdateChannel.ps1') | Should -BeFalse
    }
}

Describe 'owner 2026-10-28: no update crosses a major version' {
    It 'a release of another major version is refused; an unreadable installed version fails closed' {
        Test-SICommunityMajorVersion -Installed '2.2.460' -Release '3.0.0' | Should -Match 'another major version'
        Test-SICommunityMajorVersion -Installed '3.0.0.202610261957' -Release '3.2.0' | Should -BeNullOrEmpty
        Test-SICommunityMajorVersion -Installed '' -Release '3.0.0' | Should -Match 'cannot be read'
    }
}

Describe 'the server update client is gone; the checks stay; no git (DATA-SI3-B007)' {
    It 'no function applies a release to a folder or reads a ring from a settings file any more' {
        foreach ($f in 'Invoke-SICommunityUpdate', 'Invoke-SICommunityFileApply', 'New-SICommunityUpdateSeams', 'Get-SICommunityUpdateSettings', 'Get-SICommunityInstallKind', 'Read-SICommunityUpdateState') {
            Get-Command -Name $f -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because $f
        }
        foreach ($f in 'Test-SICommunityChannelEntry', 'Expand-SICommunityArchive', 'Test-SICommunityReleasePayload', 'Get-SICommunityRunningVersion') {
            Get-Command -Name $f -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because $f
        }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-CommunityUpdate.ps1')) | Should -Not -Match 'update\.custom\.json'
    }
    It 'the client never runs git (no git command in its code)' {
        foreach ($c in $script:ClientFiles) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot $c), [ref]$null, [ref]$null)
            $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '(?i)^git(\.exe)?$' })
            $cmds.Count | Should -Be 0 -Because "$c must not need git"
        }
    }
    It 'the retired Update-SecurityInsight.ps1 (framework PRO-COMMUNITY-SAME) only points at the updater job: exit 0, nothing changed, in a fresh process with NO git on PATH' {
        $root = New-Install
        Copy-Item -LiteralPath (Join-Path $script:SIRoot 'Update-SecurityInsight.ps1') -Destination (Join-Path $root 'Update-SecurityInsight.ps1') -Force
        $before = Snapshot $root
        $exe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $prev = $env:PATH
        try {
            $env:PATH = (@($(if ($env:SystemRoot) { (Join-Path $env:SystemRoot 'System32'), $env:SystemRoot }) + (Split-Path -Parent $exe)) -join [IO.Path]::PathSeparator)
            (Get-Command git -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
            # an older schedule's arguments are accepted and ignored
            $out = & $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Update-SecurityInsight.ps1') -Apply -BaseUrl 'https://example.invalid' 2>&1
            $code = $LASTEXITCODE
        } finally { $env:PATH = $prev }
        $code | Should -Be 0
        ($out -join "`n") | Should -Match 'updated by its updater job in Azure'
        ($out -join "`n") | Should -Match 'Install-SIUpdaterJob\.ps1'
        Same $before (Snapshot $root) | Should -BeTrue -Because 'the retired script changes nothing'
        $script:ClientFiles | Should -Not -Contain 'Update-SecurityInsight.ps1' -Because 'the update client no longer requires it'
    }
}
Describe 'NEGATIVE (2026-10-31): a manifest must name its ring' {
    It 'the updater does not pass -RingOptional to the channel check' {
        foreach ($f in 'container\updater\_shared\SI-UpdaterCommunity.ps1') {
            $a = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot $f), [ref]$null, [ref]$null)
            $calls = @($a.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Test-SICommunityChannelEntry' }, $true))
            $calls.Count | Should -BeGreaterThan 0 -Because $f
            foreach ($c in $calls) { $c.Extent.Text | Should -Not -Match '-RingOptional' -Because $f }
        }
    }
}