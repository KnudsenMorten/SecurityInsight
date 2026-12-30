#Requires -Version 7.2
<#
    3.1.99 SECURITY LANE -- THE SHARED IMAGE UPDATE REACHES EVERY RESOURCE THAT RUNS AN IMAGE SECURITYINSIGHT BUILDS
    (framework SEC-LANE-1 / SHARED-METHOD-1: the image map names every resource per image; Invardia's tool moves only the
    resources the map names, by name -- engine\_shared\vendor\image-update\Invoke-SharedImageUpdate.ps1 Get-IuComponents).

    How SecurityInsight names them: the map in setup\_shared\si-image-map.json is the GENERIC map; its "resources" are only an
    example. The job gets the map RENDERED for the install (setup\_shared\SI-ImageUpdateJob.ps1 New-SIImageUpdateMap,
    IU_IMAGE_MAP): every job and every container app of the install whose first container runs a repository SecurityInsight
    builds, in the install's own registry (Get-SIImageUpdateResources, the table Get-SIImageUpdateJobNames .Repos), the job
    itself excepted -- read live at every image check and every update, so a job that is new in a release is in the next map.

    What must hold (offline, read from the code -- no list typed by hand except the two named exceptions):
      * every Dockerfile SecurityInsight ships is an image of the map, except the deployment probe (built and deleted again by
        pro-management\deploy\Test-SIManagementDeployment.ps1, never left running at an install);
      * every repository the setup, the updater or the web deploy builds or rolls is one the rendering knows (Repos), except
        that probe and the retired sign-in front (its name is kept only to remove it);
      * every job and app name the code knows, running an image of its kind, is in the rendered map -- the receiver
        caj-si-updater-wake too -- and the job itself never is.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'setup/_shared/SI-ImageUpdateJob.ps1')
    $script:N = Get-SIImageUpdateJobNames
    $script:Map = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/_shared/si-image-map.json')) | ConvertFrom-Json
    $script:Login = 'crsi.azurecr.io'
    # the code SecurityInsight runs at an install (setup, the updater, the web deploy, the engine) -- never the tests, never the vendored tool
    $script:Code = @(foreach ($d in 'setup', 'container', 'pro-management/deploy', 'engine') {
            Get-ChildItem -Path (Join-Path $script:SIRoot $d) -Recurse -Filter *.ps1 | Where-Object { $_.FullName -notmatch '[\\/]vendor[\\/]' } })
    $script:NotAtInstall = @{ 'pro-management/deploy/probe/Dockerfile' = 'the deployment probe: built, run once and deleted by Test-SIManagementDeployment.ps1' }
    $script:NotARepoToMove = @{ 'si-management-probe' = 'the deployment probe (deleted after its run)'; 'signin-front' = 'the retired sign-in front, named only to remove it' }
}

Describe 'the images: every Dockerfile SecurityInsight ships, and every repository it builds, is one the map moves' -Tag 'none' {
    It 'every shipped Dockerfile is a map component (the probe excepted, with its reason)' {
        $files = @(Get-ChildItem -Path $script:SIRoot -Recurse -File | Where-Object { $_.Name -like 'Dockerfile*' -and $_.FullName -notmatch '[\\/](node_modules|bin|obj|tests)[\\/]' } |
                ForEach-Object { $_.FullName.Substring($script:SIRoot.Length).TrimStart('\', '/') -replace '\\', '/' } | Sort-Object)
        $files.Count | Should -BeGreaterThan 3
        $inMap = @($script:Map.components | ForEach-Object { [string]$_.dockerfile })
        foreach ($f in $files) {
            if ($script:NotAtInstall.ContainsKey($f)) { continue }
            $inMap | Should -Contain $f -Because "$f builds an image that runs at an install"
        }
        foreach ($d in $inMap) { $files | Should -Contain $d -Because "the map's $d exists" }
    }
    It 'every repository the code builds or rolls is one the rendering knows' {
        $rx = '(?:\bRepo\s*=\s*|\bImageName\s*=\s*|-Image\s+\(?|-ImageNames\s+@\()\s*[''"]([a-z0-9][a-z0-9-]*)[:''"]'
        $repos = [System.Collections.Generic.SortedSet[string]]::new()
        foreach ($f in $script:Code) { foreach ($m in [regex]::Matches([IO.File]::ReadAllText($f.FullName), $rx)) { [void]$repos.Add($m.Groups[1].Value) } }
        @($repos) | Should -Contain 'si-orchestrator'
        @($repos) | Should -Contain 'si-updater'
        foreach ($r in $repos) {
            if ($script:NotARepoToMove.ContainsKey($r)) { continue }
            $script:N.Repos.Contains($r) | Should -BeTrue -Because "$r is built by SecurityInsight and runs at an install"
        }
        # and every repository the rendering knows is a component of the map
        foreach ($c in @($script:N.Repos.Values)) { @($script:Map.components | ForEach-Object { [string]$_.component }) | Should -Contain $c }
    }
}

Describe 'the rendered map names every job and app SecurityInsight makes, the receiver included' {
    BeforeAll {
        # every job / app name the code knows (read from the code)
        $names = [System.Collections.Generic.SortedSet[string]]::new()
        foreach ($f in $script:Code) { foreach ($m in [regex]::Matches([IO.File]::ReadAllText($f.FullName), '[''"]((?:caj|ca)-si-[a-z0-9-]*[a-z0-9])[''"]')) { [void]$names.Add($m.Groups[1].Value) } }
        $script:Names = @($names)
        # each runs an image of its kind in the install's registry (the updater's family the updater image, the web app and the MCP
        # server theirs, every other job the engine's)
        $updFamily = @('caj-si-updater', 'caj-si-image-check', 'caj-si-updater-wake', 'caj-si-image-update')
        $repoOf = { param($n) if ($updFamily -contains $n) { 'si-updater' } elseif ($n -eq 'ca-si-mcp') { 'si-management-mcp' } elseif ($n -like 'ca-si-*') { 'si-management' } else { 'si-orchestrator' } }
        $mk = { param($n) [pscustomobject]@{ id = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/x/$n"; name = $n; tags = $null
                    properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'c'; image = ('{0}/{1}:v3.1.99-abc1234' -f $script:Login, (& $repoOf $n)) }) } } } }
        $script:Jobs = @($script:Names | Where-Object { $_ -like 'caj-*' } | ForEach-Object { & $mk $_ })
        $script:Apps = @($script:Names | Where-Object { $_ -like 'ca-si-*' } | ForEach-Object { & $mk $_ })
        # plus one job that runs something else (a Microsoft image): never in the map
        $script:Jobs += [pscustomobject]@{ id = 'x'; name = 'caj-other'; tags = $null; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'c'; image = 'mcr.microsoft.com/dotnet/runtime:10.0' }) } } }
        $res = @(Get-SIImageUpdateResources -Jobs $script:Jobs -Apps $script:Apps -LoginServer $script:Login)
        $script:Rendered = New-SIImageUpdateMap -MapJson ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/_shared/si-image-map.json'))) -Resources $res
        $script:InMap = @($script:Rendered.Map.components | ForEach-Object { @($_.resources) } | ForEach-Object { [string]$_.name })
    }
    It 'the code names the jobs this lane is about (the scan reads something)' {
        foreach ($n in 'caj-si-heartbeat', 'caj-si-updater', 'caj-si-updater-wake', 'caj-si-flow', 'caj-si-image-check', 'ca-si-management', 'ca-si-mcp') { $script:Names | Should -Contain $n }
    }
    It 'every one of them is in the map the job gets -- the job itself too (tool 1.1.0, by name, under the updater), a resource on another image never' {
        $script:Rendered.Ok | Should -BeTrue
        foreach ($n in $script:Names) { $script:InMap | Should -Contain $n -Because "$n runs an image SecurityInsight builds" }
        @($script:InMap | Where-Object { $_ -eq $script:N.Job }).Count | Should -Be 1 -Because 'IMAGE-JOB-SELF-SWAP-1: the job names itself once'
        $u = @($script:Rendered.Map.components | Where-Object { $_.component -eq 'updater' })[0]
        @($u.resources | Where-Object { $_.name -eq $script:N.Job -and $_.kind -eq 'job' }).Count | Should -Be 1
        $script:InMap | Should -Not -Contain 'caj-other'
    }
    It 'each under the component of its image: the receiver with the updater, the web app and the MCP server under their own' {
        $by = @{}; foreach ($c in @($script:Rendered.Map.components)) { foreach ($r in @($c.resources)) { $by[[string]$r.name] = [string]$c.component } }
        $by['caj-si-updater-wake'] | Should -Be 'updater'
        $by['caj-si-updater'] | Should -Be 'updater'
        $by['caj-si-heartbeat'] | Should -Be 'engine'
        $by['caj-si-flow'] | Should -Be 'engine'
        $by['ca-si-management'] | Should -Be 'web'
        $by['ca-si-mcp'] | Should -Be 'mcp'
    }
    It 'the job is given the RENDERED map (IU_IMAGE_MAP), never the generic file''s example resources (wiring)' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/_shared/SI-ImageUpdateJob.ps1'))
        $t | Should -Match '\$resources = @\(Resolve-SIImageUpdateCodeVersions -Resources @\(Get-SIImageUpdateResources -Jobs \$jobs -Apps \$apps -LoginServer \$login\)'
        $t | Should -Match '\$map = New-SIImageUpdateMap -MapJson \$MapJson -Resources \$known'
        $t | Should -Match '-MapEnvValue \(ConvertTo-SIImageMapEnvValue -Json \$map\.Json\)'
        $t | Should -Match "name = 'IU_IMAGE_MAP'; value = \`$MapEnvValue"
    }
}
