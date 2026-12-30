<#
.SYNOPSIS
    Upgrade a container installation to PRO updates: set its updater job up for Pro, so the containers receive what
    SecurityInsight releases to your update ring -- from Invardia's update platform -- by themselves from now on.

.DESCRIPTION
    The same step as PIM4EntraPS's Upgrade-PimToPro.ps1. Both editions run the same containers, the same database and web
    app, and the same updater job with the same update client (framework PRO-COMMUNITY-SAME); they differ only in the
    licence (which features run) and in the manifest address the client asks (with a licence: Invardia's install route;
    a Community install without one: Invardia's anonymous Community route):

      * An install made before 3.1 (framework PRO-COMMUNITY-SAME) may have no updater job: it was updated by a local
        script, which is retired. It gets the job from the install command (the two install lines), not from this script.
      * Pro: the nightly updater job in your own subscription takes what SecurityInsight released to your update ring
        from Invardia's update platform (signed manifests, checked against the keys this release carries) and rolls the
        containers to it. SecurityInsight's own update feed is retired (2026-10-06) -- there is no link to receive.

    This is the switch from the first to the second: it refreshes the updater job (its settings, its rights and its ring;
    the job keeps the image it runs) and records it as the Pro edition's; with the licence installed, the job asks Invardia's install route. It reads the container
    hosting your setup recorded in the install's DATABASE (DATA-SI3-B004: never a settings file) and your engine identity,
    and runs setup\Install-SIUpdaterJob.ps1 with them. On success it records the updater job and the Pro edition there
    (cfg.InstallEditionSet, one way, audited); from then on setup\Invoke-SIContainerUpdate.ps1 leaves the containers to the job.

    Without -Apply nothing changes: the plan is printed, including anything missing.

.PARAMETER UpdateRing
    The update ring this environment takes (0-3; your licence or Invardia support tells you which -- design partners 2,
    everyone else 3). Without it the ring recorded for the install is used; with none, the job asks for nothing.
.PARAMETER UseManagedIdentity
    The job signs in as its own managed identity (recommended) -- no certificate.
.PARAMETER CertSecretName
    Without -UseManagedIdentity: the Key Vault secret holding the SPN certificate (PFX) the updater signs in with.
.PARAMETER KeyVaultName
    Your Key Vault. Default: SI_KeyVaultName from the install's settings.
.PARAMETER EnvName
    The Container Apps environment, when your saved hosting predates SI_Bootstrap_EnvName.
.PARAMETER SqlServer
    The install's database server (with -SqlDatabase). Not given: the updater job of -ResourceGroupName names it.
.PARAMETER GrantSpnRoles
    Passed to Install-SIUpdaterJob.ps1: grant the identity what the updater needs on the registry, resource group and vault.
.PARAMETER Apply
    Set the updater job up. Without it, only the plan is printed.

.EXAMPLE
    .\setup\Upgrade-SIToPro.ps1 -UseManagedIdentity -UpdateRing 3            # the plan
    .\setup\Upgrade-SIToPro.ps1 -UseManagedIdentity -UpdateRing 3 -Apply     # upgrade

.LINK
    https://invardia.com/docs/si/scripts/Upgrade-SIToPro/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateRange(-1, 3)][int]$UpdateRing = -1,
    [switch]$UseManagedIdentity,
    [string]$CertSecretName,
    [string]$KeyVaultName,
    [string]$EnvName,
    [string]$JobName = 'caj-si-updater',
    [switch]$GrantSpnRoles,
    # DATA-SI3-B004: the install's database (its settings and the hosting are read there)
    [string]$SqlServer,
    [string]$SqlDatabase,
    [string]$SubscriptionId,
    [string]$ResourceGroupName,
    [switch]$Apply
)

#Requires -Version 5.1   # after the help and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Upgrade-SIToPro' -Quiet:($false)
$siMark = $false
if ($WhatIfPreference) { $Apply = [switch]$false }   # -WhatIf = the plan: the updater job is not touched
try {
$ErrorActionPreference = 'Stop'
$solRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot '_shared/SI-ContainerUpdate.ps1')

# DATA-SI3-B004 (framework DATA-IN-SQL-1): the install's hosting and settings from its DATABASE -- never a settings file
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupInstallTarget.ps1'))
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SettingStoreCurrent.ps1'))
if (-not (Get-Command -Name Get-SISetupAzureContext -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupAzure.ps1')) }
if (-not (Get-SISetupAzureContext)) { $null = Connect-SISetupAzure -SubscriptionId $SubscriptionId }
$inst = Get-SISetupInstallSettings -SqlServer $SqlServer -SqlDatabase $SqlDatabase -SubscriptionId $(if ($SubscriptionId) { $SubscriptionId } else { [string](Get-SISetupAzureContext).Subscription.Id }) -ResourceGroupName $ResourceGroupName -Script 'Upgrade-SIToPro'
if (-not $inst.Ok) { throw $inst.Line }
$globals = Read-SIContainerHostingSql -Settings $inst.Settings -Store $inst.Store
if ($ResourceGroupName -and -not $globals.ContainsKey('SI_Bootstrap_ResourceGroupName')) { $globals['SI_Bootstrap_ResourceGroupName'] = $ResourceGroupName }
if ($SubscriptionId -and -not $globals.ContainsKey('SI_Bootstrap_SubscriptionId')) { $globals['SI_Bootstrap_SubscriptionId'] = $SubscriptionId }
if (-not (Resolve-SIContainerUpdateTarget -Globals $globals)) {
    throw 'This install has no container hosting saved -- the updater job updates CONTAINERS. Start the updater job (Azure portal > the resource group of SecurityInsight > caj-si-updater > Run now), then run this script again. If this install has no updater job, ask Invardia support.'
}
$plan = Get-SIProUpgradePlan -Globals $globals -CertSecretName $CertSecretName -KeyVaultName $KeyVaultName -EnvName $EnvName -UseManagedIdentity:$UseManagedIdentity

Write-Host '==> Upgrade to SecurityInsight Pro updates' -ForegroundColor Cyan
foreach ($k in $plan.Args.Keys) { Write-Host ("    {0,-20} {1}" -f $k, $(if ($plan.Args[$k]) { $plan.Args[$k] } else { '(missing)' })) }
$already = Get-SIUpdaterManagedJob -Globals $globals
if ($already) { Write-Host ("    already upgraded: '{0}' owns the rollout -- re-running refreshes it in place." -f $already) }
if (@($plan.Missing).Count) {
    throw ('Missing: {0}. Pass them as parameters (-KeyVaultName, -EnvName), or set SI_SPN_AppId / SI_SPN_TenantId on the Settings page.' -f (@($plan.Missing) -join ', '))
}
if (-not $Apply) {
    Write-Host '    nothing changed -- re-run with -Apply to set the updater job up for Pro.'
    Write-Host '    From then on the job updates the containers.'
    return
}

Assert-SISettingStoreCurrent -Store $inst.Store   # 3.1.121: an install not updated yet -- one plain line, before the updater job is touched
# never beside the automatic update (3.1.132): the same guard as every setup script a person starts; the finally takes the mark away
. ([IO.Path]::Combine($solRoot, 'container', 'updater', '_shared', 'SI-UpdateChannel.ps1'))
$siMark = Enter-SISetupGuard -SubscriptionId ([string]$plan.Args.SubscriptionId) -ResourceGroup ([string]$plan.Args.ResourceGroupName) -UpdaterJob $JobName
$install = @{} + $plan.Args
$install['JobName'] = $JobName
# the updater job reads the install's database (its ring, its switches, the recorded edition)
$install['ProSqlServer'] = $inst.Server; $install['ProSqlDatabase'] = $inst.Database
if ($UseManagedIdentity) { $install['UseManagedIdentity'] = $true }
if ($UpdateRing -ge 0) { $install['UpdateRing'] = $UpdateRing }
if ($GrantSpnRoles) { $install['GrantSpnRoles'] = $true }
& (Join-Path $PSScriptRoot 'Install-SIUpdaterJob.ps1') @install -Apply
# Only after the job exists: record it -- and the Pro edition (DATA-SI3-030: one way, audited) -- in the install's database.
$saved = Save-SIContainerHostingSql -Store $inst.Store -By 'setup: Upgrade-SIToPro' -SubscriptionId $plan.Args.SubscriptionId -ResourceGroupName $plan.Args.ResourceGroupName `
    -AcrName $plan.Args.AcrName -EnvName $plan.Args.EnvName -Location ([string]$globals['SI_Bootstrap_Location']) -UpdaterJob $JobName
# Security review 3.1.112 finding 5 (DATA-SI3-030): Pro is recorded ONLY with a valid SecurityInsight Pro licence that names this
# tenant (Test-SIProLicenceSummary: the updater's signature-checked summary) -- a Pro record connects the install to Invardia for
# good and never goes back, so the script alone never makes it. Without one, nothing is recorded: the updater records Pro on its
# next run once a valid licence is installed (Invoke-SIUpdaterEditionFromLicence).
if (-not (Get-Command -Name Test-SIProLicenceSummary -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallEdition.ps1')) }
if (Test-SIProLicenceSummary -Summary (Read-SIInstallLicenceSummary -Store $inst.Store)) {
    $ed = Set-SIRecordedEdition -Store $inst.Store -Edition pro -SetBy 'setup: Upgrade-SIToPro' -Reason 'upgraded to SecurityInsight Pro updates, with a valid Pro licence for this tenant' -Evidence @{ script = 'Upgrade-SIToPro'; updaterJob = $JobName; licence = 'valid, this tenant' }
} else {
    $ed = [pscustomobject]@{ Outcome = 'not recorded' }
    if (-not (Get-Command -Name Get-SIProPartRelative -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-ProParts.ps1')) }   # PUB-6: the ONE seam
    Write-Host ('[--]   the edition is NOT recorded as Pro: no valid SecurityInsight Pro licence for this tenant is installed ({0}). The updater records Pro on its next run once one is.' -f (Get-SIProPartRelative -Name 'licence.set' -Windows)) -ForegroundColor Yellow
}
# The updates come only when a ring is known. Read back as the updater reads it (the recorded ring, the Update ring setting, the
# resource group's name): one that can't be read is not known, and nothing is made up.
$ring = $null
try {
    if (-not (Get-Command -Name Read-SIInstallRing -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($solRoot, 'engine', '_shared', 'SI-InstallRing.ps1')) }
    $row = Read-SIInstallRing -Store $inst.Store
    $ring = if ($row -and $null -ne $row.Ring) { $row.Ring } else { (Resolve-SIInstallRing -Setting (Read-SIUpdateRingSetting -Store $inst.Store) -ResourceGroupName ([string]$plan.Args.ResourceGroupName)).Ring }
} catch { Write-Warning ('the update ring of this install could not be read ({0})' -f $_.Exception.Message) }
$how = '{0}; edition {1}' -f $(if ($saved.Changed) { 'recorded in the install''s database' } else { 'already recorded' }), $ed.Outcome
if ($null -ne $ring) {
    Write-Host ("[OK]   upgraded: '{0}' now updates these containers on your ring {1} ({2})." -f $JobName, $ring, $how) -ForegroundColor Green
} else {
    Write-Host ("[--]   the update job '{0}' is there ({1}), but the update ring of this install is not known: no SecurityInsight Pro update comes yet. Set it with setup\Set-SIInstallRing.ps1 -Ring <0-3>, or as Update ring on the Settings page; the job then updates by itself." -f $JobName, $how) -ForegroundColor Yellow
}
} finally { if ($siMark) { Exit-SIDeployMark }; Stop-SIScriptRun -Run $siRun }
