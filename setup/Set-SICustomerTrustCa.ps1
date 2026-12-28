<#
.SYNOPSIS
    Sets up, or removes, your company's CA certificate for SecurityInsight, for a firewall that inspects TLS. Only with Invardia support. -WhatIf shows the plan first.

.DESCRIPTION
    Off by default. Invardia support runs this together with you, during setup, when your firewall inspects TLS and SecurityInsight must trust your firewall's CA certificate. There is no switch for it in SecurityInsight. Every step is read back. Image updates keep the certificate: it lives outside the image.

    For a PRIVATE install only. The file holds PUBLIC CA certificates (root /
    intermediate) only -- never a key; every block is checked before anything is written (Invardia's shared helper:
    CA certificates, no key, not expired, no weak key or signature, 1-10 certificates). The checked bundle is written to the
    install's Key Vault secret customer-trust-ca and put on every SecurityInsight app and job; the updater keeps it there on
    every update. Only trust anchors are ADDED: the public CAs stay trusted and no TLS check is switched off.
    Azure Resource Manager only (the Invardia Support app's session, no Key Vault data-plane right): the secret is written
    and read back through ARM (its metadata -- the value is never read back); -Remove takes the certificate off every app and
    job, then disables the secret and then marks the removal on the vault. A removal that stops half-way says what stands now
    and prints the command to run again. No PowerShell module, no az CLI.

.PARAMETER Path
    The PEM file with the CA certificate(s) (BEGIN CERTIFICATE blocks).
.PARAMETER Remove
    Takes the certificate off every app and job, then disables the vault secret.
.PARAMETER ResourceGroupName
    The install's resource group (its caj-si-* jobs).
.PARAMETER SubscriptionId
    The install's subscription (default: the Support session's).
.PARAMETER VaultName
    The install's Key Vault (default: the updater job's SI_UPDATER_KEY_VAULT, else the one vault of the resource group).

.EXAMPLE
    .\Set-SICustomerTrustCa.ps1 -Path .\firewall-ca.pem -ResourceGroupName <rg> -SubscriptionId <sub> -WhatIf
    Preview: reads everything and prints what it would do. Then the same command without -WhatIf.
.EXAMPLE
    .\Set-SICustomerTrustCa.ps1 -Path .\firewall-ca.pem -ResourceGroupName <rg> -SubscriptionId <sub>
.EXAMPLE
    .\Set-SICustomerTrustCa.ps1 -Remove -ResourceGroupName <rg> -SubscriptionId <sub>
    Takes the certificate off every app and job, then disables the vault secret.

.LINK
    https://invardia.com/docs/si/scripts/Set-SICustomerTrustCa/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Path = '',
    [switch]$Remove,
    [string]$ResourceGroupName = $(if ($global:SI_Bootstrap_ResourceGroupName) { [string]$global:SI_Bootstrap_ResourceGroupName } else { '' }),
    [string]$SubscriptionId = $(if ($global:SI_Bootstrap_SubscriptionId) { [string]$global:SI_Bootstrap_SubscriptionId } else { [string]$global:SI_AzSubscriptionId }),
    [string]$VaultName = '',
    # TEST SEAMS (the script passes the real ones): the REST seam, the wait
    [Parameter(DontShow)][scriptblock]$Rest,
    [Parameter(DontShow)][scriptblock]$Sleep
)

#Requires -Version 7.0   # after the help (Invardia's helper itself needs 7.2 and says so when it loads) and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10: the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Set-SICustomerTrustCa' -Quiet:([bool]$Rest)
try {
$ErrorActionPreference = 'Stop'
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-CustomerTrust.ps1'))
if (-not $ResourceGroupName) { throw 'Give -ResourceGroupName: the resource group of the install''s caj-si-* jobs. Nothing was written.' }
$pem = ''
if (-not $Remove) {
    if (-not $Path) { throw 'Give -Path: the PEM file with your company''s CA certificate(s), or -Remove. Nothing was written.' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw ('The file {0} was not found. Nothing was written.' -f $Path) }
    $pem = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath)
}
if (-not $Rest) {
    # setup's own REST sign-in: in an Invardia Support session the session's identity, every request through its recorder;
    # else the person signs in (browser / Cloud Shell). ARM only, no az CLI, no module.
    . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupAzure.ps1'))
    . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SetupArm.ps1'))
    . ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-UpdateRest.ps1'))
    if (-not $SubscriptionId) { $sess = $null; try { $sess = Get-SISupportSession } catch { $sess = $null }; if ($sess -and $sess.SubscriptionId) { $SubscriptionId = [string]$sess.SubscriptionId } }
    if (-not $SubscriptionId) { throw 'Give -SubscriptionId: the subscription of the install. Nothing was written.' }
    if (-not (Get-SISetupAzureContext -SubscriptionId $SubscriptionId)) { $null = Connect-SISetupAzure -SubscriptionId $SubscriptionId }
    $Rest = New-SIUpdateRestSeam
}
if (-not $SubscriptionId) { throw 'Give -SubscriptionId: the subscription of the install. Nothing was written.' }
$a = @{ Rest = $Rest; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroupName; Pem = $pem; Remove = $Remove; WhatIf = [bool]$WhatIfPreference; VaultName = $VaultName
        Out = { param($l) Write-Host $l } }
if ($Sleep) { $a.Sleep = $Sleep }
$r = Invoke-SICustomerTrustSetup @a
$global:LASTEXITCODE = $r.ExitCode
$r
} finally { Stop-SIScriptRun -Run $siRun }
