#Requires -Version 7.2
<#
    3.1.121 -- THE LABELS OF THE IMAGES ON A NEW INSTALL (setup/_shared/SI-GuidedInstall.ps1 Set-SIInstallImageMarks): at the end of
    every install run each app and job that runs a SecurityInsight image carries invardia-image and invardia-code-version, read
    back -- the shared image update takes only what carries them. OFFLINE: the install's Az seam answers from memory.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'setup/_shared/SI-GuidedInstall.ps1')
    $script:Base = '/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg-test/providers/Microsoft.App'
    function script:Add-LbRes([string]$Name, [string]$Image, [string]$Kind = 'jobs', [hashtable]$Tags = @{}) {
        $t = @{ product = 'securityinsight' }; foreach ($k in $Tags.Keys) { $t[$k] = $Tags[$k] }
        $script:Lb.Res[$Name] = @{ Kind = $Kind; Image = $Image; Tags = $t; Refuse = $false; Lose = $false }
    }
    function script:New-LbInstall {
        # a completely new install: the engine jobs and the updater named by their release, the web app and the MCP server with
        # their creator's labels, the index build made by the updater's first run -- no install record (si-installed) yet
        $script:Lb = @{ Res = [ordered]@{}; Writes = [System.Collections.Generic.List[object]]::new(); Sleeps = 0; ListFails = $false }
        Add-LbRes 'caj-si-flow' 'crtest01.azurecr.io/si-orchestrator:v3.1.121-abcdef123456'
        Add-LbRes 'caj-si-index-build' 'crtest01.azurecr.io/si-orchestrator:v3.1.121-abcdef123456'
        Add-LbRes 'caj-si-updater' 'crtest01.azurecr.io/si-updater:v3.1.121'
        Add-LbRes 'caj-si-image-check' 'crtest01.azurecr.io/si-updater:v3.1.121'
        Add-LbRes 'ca-si-management' 'crtest01.azurecr.io/si-management:20261224-101112' 'containerApps' @{ 'invardia-image' = 'web'; 'invardia-code-version' = '3.1.121' }
        Add-LbRes 'ca-si-mcp' 'crtest01.azurecr.io/si-management-mcp:20261224-101112' 'containerApps' @{ 'invardia-image' = 'mcp'; 'invardia-code-version' = '3.1.121' }
        Add-LbRes 'caj-other' 'mcr.microsoft.com/azure-cli:latest'
    }
    $script:LbAz = {
        param([string]$Command, $Arguments)
        $list = { param($kind) @(foreach ($n in @($script:Lb.Res.Keys)) { $r = $script:Lb.Res[$n]; if ($r.Kind -eq $kind) { [pscustomobject]@{ id = "$($script:Base)/$kind/$n"; name = $n; tags = [pscustomobject]$r.Tags; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = $r.Image }) } } } } }) }
        if ($Command -eq 'Get-SIContainerRegistry') { return [pscustomobject]@{ loginServer = 'crtest01.azurecr.io' } }
        if ($Command -eq 'Get-SIContainerAppJobList') { if ($script:Lb.ListFails) { throw 'HTTP Status: 503' }; return (& $list 'jobs') }
        if ($Command -eq 'Invoke-SIArm' -and $Arguments['List']) { return (& $list 'containerApps') }
        if ($Command -eq 'Invoke-SIArm' -and $Arguments['Method'] -eq 'PATCH') {
            $id = [string]$Arguments['Path'] -replace '/providers/Microsoft\.Resources/tags/default$', ''; $n = ($id -split '/')[-1]
            $script:Lb.Writes.Add([pscustomobject]@{ Name = $n; Operation = $Arguments['Body'].operation; Tags = $Arguments['Body'].properties.tags })
            if ($script:Lb.Res[$n].Refuse) { throw 'HTTP Status: 403 (AuthorizationFailed)' }
            if (-not $script:Lb.Res[$n].Lose) { foreach ($k in $Arguments['Body'].properties.tags.Keys) { $script:Lb.Res[$n].Tags[$k] = $Arguments['Body'].properties.tags[$k] } }
            return $null
        }
        throw "unexpected: $Command $($Arguments['Method']) $($Arguments['Path'])"
    }
    function script:Invoke-Labels([switch]$WhatIf) {
        $script:Printed = [System.Collections.Generic.List[string]]::new()
        $ctx = @{ SIRoot = $script:SIRoot; Names = @{ ResourceGroup = 'rg-test'; Acr = 'crtest01' }; Values = @{ subscriptionId = '22222222-2222-2222-2222-222222222222' }
                  Seams = @{ Az = $script:LbAz; Sleep = { param($s) $script:Lb.Sleeps++ }; Print = { param($t, $c) $script:Printed.Add([string]$t) } } }
        Set-SIInstallImageMarks -Ctx $ctx -WhatIf:$WhatIf
    }
    function script:Get-LbVersion([string]$Name) { [string]$script:Lb.Res[$Name].Tags['invardia-code-version'] }
}

Describe 'the labels of the images at the end of an install' -Tag 'none' {
    BeforeEach { New-LbInstall }
    It 'a new install: every app and job that runs a SecurityInsight image is labelled and read back; every other tag stays' {
        $r = Invoke-Labels
        @($r.Missing).Count | Should -Be 0 -Because ($r.Missing -join ', ')
        foreach ($p in @(@('caj-si-flow', 'engine'), @('caj-si-index-build', 'engine'), @('caj-si-updater', 'updater'), @('caj-si-image-check', 'updater'), @('ca-si-management', 'web'), @('ca-si-mcp', 'mcp'))) {
            Get-LbVersion $p[0] | Should -Be '3.1.121' -Because $p[0]
            $script:Lb.Res[$p[0]].Tags['invardia-image'] | Should -Be $p[1]
            $script:Lb.Res[$p[0]].Tags['product'] | Should -Be 'securityinsight'
        }
        $script:Lb.Res['caj-other'].Tags.Contains('invardia-image') | Should -BeFalse -Because 'a job of another product is never touched'
        @($script:Lb.Writes | Where-Object { $_.Operation -ne 'Merge' }).Count | Should -Be 0
        # once more: nothing to write, no wait
        $script:Lb.Writes.Clear(); $script:Lb.Sleeps = 0
        @((Invoke-Labels).Missing).Count | Should -Be 0
        $script:Lb.Writes.Count | Should -Be 0; $script:Lb.Sleeps | Should -Be 0
    }
    It 'a label Azure refuses: named with the reason, asked once, the others are written' {
        $script:Lb.Res['caj-si-updater'].Refuse = $true
        $r = Invoke-Labels
        @($r.Missing) | Should -Be @('caj-si-updater'); $r.Why | Should -Match '403'
        @($script:Lb.Writes | Where-Object Name -eq 'caj-si-updater').Count | Should -Be 1
        Get-LbVersion 'caj-si-image-check' | Should -Be '3.1.121'
    }
    It 'a label Azure takes and does not show: named after a bounded number of tries' {
        $script:Lb.Res['caj-si-index-build'].Lose = $true
        $r = Invoke-Labels
        @($r.Missing) | Should -Be @('caj-si-index-build')
        @($script:Lb.Writes | Where-Object Name -eq 'caj-si-index-build').Count | Should -Be 3
    }
    It 'a re-run over images of another version: each keeps its own version; an app whose version nobody knows is named, never guessed' {
        $script:Lb.Res['caj-si-updater'].Image = 'crtest01.azurecr.io/si-updater:v3.1.110'
        $script:Lb.Res['caj-si-updater'].Tags['si-installed'] = '3.1.112'
        $script:Lb.Res['caj-si-flow'].Image = 'crtest01.azurecr.io/si-orchestrator@sha256:' + ('a' * 64)
        $script:Lb.Res['caj-si-flow'].Tags['invardia-code-version'] = '3.1.109'; $script:Lb.Res['caj-si-flow'].Tags['invardia-image'] = 'engine'
        $script:Lb.Res['ca-si-management'].Tags['invardia-code-version'] = '3.1.111'
        $script:Lb.Res['ca-si-mcp'].Tags = @{ product = 'securityinsight' }
        $r = Invoke-Labels
        Get-LbVersion 'caj-si-updater' | Should -Be '3.1.110'
        Get-LbVersion 'caj-si-flow' | Should -Be '3.1.109'
        Get-LbVersion 'ca-si-management' | Should -Be '3.1.111'
        Get-LbVersion 'ca-si-mcp' | Should -Be '' -Because 'neither this package''s version nor the install''s record says what its image was built from'
        @($r.Missing) | Should -Be @('ca-si-mcp')
    }
    It '-WhatIf says what it would write and writes nothing' {
        @((Invoke-Labels -WhatIf).Missing).Count | Should -Be 0
        $script:Lb.Writes.Count | Should -Be 0
        @($script:Printed | Where-Object { $_ -match 'What if: write the image labels of .*caj-si-updater' }).Count | Should -Be 1
    }
    It 'the apps and jobs cannot be read: said, never thrown' {
        $script:Lb.ListFails = $true
        $r = Invoke-Labels
        @($r.Missing).Count | Should -Be 1; $r.Why | Should -Match '503'; $script:Lb.Writes.Count | Should -Be 0
    }
}
