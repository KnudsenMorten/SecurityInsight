#Requires -Version 7.0
<#
    3.1.69 -- THE UPDATE'S SIZE STEPS READ THE SIZING CONTRACT IN THEIR OWN SCRIPT (live at two installs on 3.1.68: step 8
    "job size: caj-si-<job> was not checked (Cannot bind argument to parameter 'Name' because it is an empty string.)" for
    every job, step 9n "the image check job could not be kept present (... 'Name' ... empty string)").
    The cause: the updater's own Start-SIUpdater.ps1 loads setup\_shared\SI-ImageCheckJob.ps1 (and through it SI-SizingRule.ps1)
    in ITS script; the release's setup\Invoke-SIContainerUpdate.ps1 -- ANOTHER script, called with & -- found the functions
    already defined and did not load SI-SizingRule.ps1 again, so $script:SISizing (the tag names) did not exist in its scope.
    The proof runs the same two-script shape: an outer script loads SI-ImageCheckJob.ps1, an inner one loads
    SI-ImageCheckJob.ps1 at its top and SI-JobSizing.ps1 inside a function (as Invoke-SIContainerUpdate.ps1 does), then reads
    the real shape of the job list (ARM: name, tags, properties.template.containers[].resources).
    OFFLINE. No module.
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}

Describe '3.1.69 the update reads the sizing tags in its own script scope (the updater loaded the rule first)' -Tag 'none' {
    It 'every job of the real job list is read: the rule''s mark and the kept size, no empty tag name -- at the script''s top and inside a step function' {
        $outer = Join-Path $TestDrive 'Outer.ps1'
        $inner = Join-Path $TestDrive 'Inner.ps1'
        Set-Content -LiteralPath $outer -Encoding utf8 -Value @'
param([string]$Root, [string]$Inner)
# the updater's own load (Start-SIUpdater.ps1 -> SI-UpdaterImageCheck.ps1 -> SI-ImageCheckJob.ps1 -> SI-SizingRule.ps1)
. ([IO.Path]::Combine($Root, 'setup', '_shared', 'SI-ImageCheckJob.ps1'))
& $Inner -Root $Root
'@
        Set-Content -LiteralPath $inner -Encoding utf8 -Value @'
param([string]$Root)
# Invoke-SIContainerUpdate.ps1: the image check library at the script's top, the job sizing library inside a step function
. ([IO.Path]::Combine($Root, 'setup', '_shared', 'SI-ImageCheckJob.ps1'))
$jobs = @(
    [pscustomobject]@{ name = 'caj-si-identity'; type = 'Microsoft.App/jobs'; location = 'westeurope'
        tags = [pscustomobject]@{ 'si-sizing' = '1/2@2026-11-30T10:00Z'; 'si-tenant-users' = '120' }
        properties = [pscustomobject]@{ configuration = [pscustomobject]@{ triggerType = 'Schedule'; replicaTimeout = 86400 }
            template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'si'; image = 'acr.azurecr.io/si:v3'; resources = [pscustomobject]@{ cpu = 1.0; memory = '2Gi' } }) } } }
    [pscustomobject]@{ name = 'caj-si-endpoint'; type = 'Microsoft.App/jobs'; location = 'westeurope'; tags = $null
        properties = [pscustomobject]@{ configuration = [pscustomobject]@{ triggerType = 'Schedule'; replicaTimeout = 86400 }
            template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'si'; image = 'acr.azurecr.io/si:v3'; resources = [pscustomobject]@{ cpu = 2.0; memory = '4Gi' } }) } } }
)
$top = foreach ($j in $jobs) { [pscustomobject]@{ Where = 'top'; Name = $j.name; Managed = [bool](Test-SISizingRuleManaged -Job $j); Kept = (Get-SISizingKeptSize -Job $j) } }
function Invoke-TestSizeStep {
    . ([IO.Path]::Combine($Root, 'setup', '_shared', 'SI-JobSizing.ps1'))
    foreach ($j in $jobs) { [pscustomobject]@{ Where = 'step'; Name = $j.name; Managed = [bool](Test-SISizingRuleManaged -Job $j); Kept = (Get-SISizingKeptSize -Job $j) } }
}
@($top) + @(Invoke-TestSizeStep)
'@
        $out = @(& $outer -Root $script:Root -Inner $inner)
        $out.Count | Should -Be 4
        foreach ($w in 'top', 'step') {
            $id = @($out | Where-Object { $_.Where -eq $w -and $_.Name -eq 'caj-si-identity' })[0]
            $ep = @($out | Where-Object { $_.Where -eq $w -and $_.Name -eq 'caj-si-endpoint' })[0]
            $id.Managed | Should -BeTrue -Because "$w : the job carries the rule's mark si-sizing"
            [double]$id.Kept.Cpu | Should -Be 1.0 -Because "$w : the mark's size is kept"
            $ep.Managed | Should -BeFalse -Because "$w : no mark, no override"
            $ep.Kept | Should -BeNullOrEmpty
        }
    }
    It 'every loader of the sizing rule loads it again when its script lacks the contract' {
        foreach ($f in 'SI-JobSizing.ps1', 'SI-SqlTier.ps1', 'SI-ImageCheckJob.ps1') {
            [IO.File]::ReadAllText((Join-Path $script:Root "setup\_shared\$f")) | Should -Match '-or \$null -eq \$script:SISizing\) \{' -Because "$f reloads SI-SizingRule.ps1 when its scope lacks `$script:SISizing"
        }
    }
}
