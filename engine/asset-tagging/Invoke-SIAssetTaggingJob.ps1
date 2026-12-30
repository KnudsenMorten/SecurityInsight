#Requires -Version 5.1
<#
.SYNOPSIS
    The asset-tagging CONTAINER JOB (caj-si-asset-tagging, #236): runs engine\asset-tagging\AssetTagging.ps1 in a
    SecurityInsight Pro container.

.DESCRIPTION
    Pro is container-only, so asset tagging -- until now a VM scheduled task signed in as an SPN -- runs as its own
    Container Apps job, after the profilers. The container entry point (container\Start-SIInContainer.ps1) has already
    signed in, loaded the customer's settings and, on a Pro install, the Pro settings database: the rules then come
    from the SQL templates and the customer's overrides, materialised to $global:SI_ProAssetTaggingPath, and the
    engine reads them from there instead of the shipped rule files.

    REPORT ONLY BY DEFAULT. Without -Apply nothing is written: every tag the rules WOULD set is logged (console and
    the asset-tag activity table) and nothing in Defender, Azure or Entra changes. The container passes -Apply only
    when the Pro setting SI_Pro_AssetTagging_Apply is on (Get-SIContainerEngineDispatch). Writing also needs the
    job's own identity to hold the write grants (Bootstrap-ContainerAppJob.ps1 -GrantTaggingRoles, or
    setup\Grant-SIIdentity.ps1 -Tagging) -- the collection identity never does.

.PARAMETER Apply
    Write the tags. Without it the run only reports what it would write.
#>
[CmdletBinding()]
param([switch]$Apply)

$ErrorActionPreference = 'Stop'
$siRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# CR2 (#656): while SecurityInsight's data is Unhealthy tagging reports only, unless a SuperAdmin let it through
$dhHeld = ''; $dhNote = ''
if ($Apply) {
    try {
        . ([System.IO.Path]::Combine($siRoot, 'engine', '_shared', 'SI-DataHealthHold.ps1'))
        $dh = Resolve-SIDataHealthHold -Channel 'asset-tagging' -Log { param($l, $m) Write-Host ('[asset-tagging] {0}' -f $m) }
        if ($dh.Held) { $Apply = [switch]$false; $dhHeld = ('held, no tag was written -- ' + [string]$dh.Reason) }
    } catch {
        # tagging only ADDS tags and never takes one away: it goes on with what was really read, and says so
        $dhNote = ('it could not be checked whether the data is good ({0}). Tags were added as usual; tagging never takes one away' -f $_.Exception.Message)
        Write-Host ('[asset-tagging] ' + $dhNote)
    }
}
# #1560 V1-PARITY-1, THE RUN-TIME CHECK: after a v2.2 import nothing is written to the tenant while the v2.2 import check is
# open and not confirmed -- whatever SI_Pro_AssetTagging_Apply (at any scope) says. The run goes on REPORT ONLY, said in one
# line. No Pro database = no v2.2 import there: no check. A check that cannot be made holds (fail closed).
$pvHeld = $false
if ($Apply) {
    $pv = [System.IO.Path]::Combine($siRoot, 'engine', 'pro-settings', 'SI-V1Parity.ps1')
    if (-not (Get-Command -Name Join-SIProPartPath -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($siRoot, 'engine', '_shared', 'SI-ProParts.ps1')) }   # PUB-6: the ONE seam
    $pc = Join-SIProPartPath -Root $siRoot -Name 'cmdb.connector'
    if ((Test-Path -LiteralPath $pv) -and (Test-Path -LiteralPath $pc)) {
        try {
            . $pv; . $pc
            $pvStore = New-SIConnectorRegistryStore
            $pvHold = Resolve-SIV1ParityHold -Invoke $(if ($pvStore) { $pvStore.Invoke } else { $null }) -What 'asset tagging' -Log { param($l, $m) Write-Host ('[asset-tagging] {0}' -f $m) }
            if ($pvHold.Held) { $Apply = [switch]$false; $pvHeld = $true }
        } catch { Write-Host ('[asset-tagging] asset tagging: READ-ONLY this run -- the v2.2 import check could not be made ({0}); nothing is written until it can be' -f $_.Exception.Message); $Apply = [switch]$false; $pvHeld = $true }
    }
}

# The run mode is decided HERE, from -Apply only -- a WhatIfMode value copied from a VM config can never turn a
# container run into a writing one, and never turn a writing one back into a report.
$global:WhatIfMode = -not [bool]$Apply
$global:AutomationFramework = $false   # the internal platform framework never exists in a container
if ($null -eq $global:SuppressErrors)   { $global:SuppressErrors = $false }
if ($null -eq $global:SuppressWarnings) { $global:SuppressWarnings = $false }
if (-not $global:Scope -or @($global:Scope).Count -eq 0) { $global:Scope = @('PROD') }
if ([string]::IsNullOrWhiteSpace([string]$global:SettingsPath)) {
    $global:SettingsPath = [System.IO.Path]::Combine($siRoot, 'asset-profiling-enrichment', 'endpoint')
}
if (-not $global:LockedYamlFile) { $global:LockedYamlFile = 'AssetTagging.locked.yaml' }
if (-not $global:CustomYamlFile) { $global:CustomYamlFile = 'AssetTagging.custom.yaml' }

Write-Host ('[asset-tagging] {0}' -f $(if ($Apply) { 'WRITES ON -- tags are set in Defender, Azure and Entra (SI_Pro_AssetTagging_Apply is on)' }
                                       elseif ($pvHeld) { 'REPORT ONLY -- held: the v2.2 import check is open; nothing is changed, every tag the rules would set is logged' }
                                       else { 'REPORT ONLY -- nothing is changed; every tag the rules would set is logged (turn SI_Pro_AssetTagging_Apply on to write)' }))
if (-not [string]::IsNullOrWhiteSpace([string]$global:SI_ProAssetTaggingPath)) {
    Write-Host ('[asset-tagging] rules from the SecurityInsight Pro settings database: {0}' -f $global:SI_ProAssetTaggingPath)
} else {
    Write-Host ('[asset-tagging] rules from the shipped rule files: {0}' -f $global:SettingsPath)
}

# #429 (operator 2026-10-07: "we cannot have hidden connectors doing changes without telling customers") -- asset tagging
# writes to Defender, Azure and Entra, so it is a REGISTERED connector: every run on Configuration > Connectors > Runs
# (cfg.ConnectorRun, name 'asset-tagging'). The tags it set or would set, per asset, are in SI_AssetTagActivity_CL.
$global:SI_AssetTagHeldWhy = $dhHeld + $dhNote   # the run itself says it too (AssetTagging.ps1), never a plain success
$tagRunId = [guid]::NewGuid().ToString(); $tagStarted = [datetime]::UtcNow; $tagError = ''; $global:SI_AssetTaggingResult = $null
try { & ([System.IO.Path]::Combine($siRoot, 'engine', 'asset-tagging', 'AssetTagging.ps1')) -RunMode $(if ($Apply) { 'write' } else { 'report' }) }   # the decision above is passed on; the engine never re-decides it
catch { $tagError = $_.Exception.Message; throw }
finally {
    try {
        # Pro only: the Community edition has no connector registry (its helper is a Pro part) -- nothing to record there
        if (-not (Get-Command -Name Join-SIProPartPath -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($siRoot, 'engine', '_shared', 'SI-ProParts.ps1')) }   # PUB-6: the ONE seam
        $cxHelper = Join-SIProPartPath -Root $siRoot -Name 'cmdb.connector'
        $tagStore = $null
        if (Test-Path -LiteralPath $cxHelper) { . $cxHelper; $tagStore = New-SIConnectorRegistryStore }
        if ($tagStore) {
            $why = if ($dhHeld) { $dhHeld } elseif ($dhNote -and $Apply) { $dhNote } elseif ($Apply) { 'tags set in Defender, Azure and Entra -- each tag, per asset, is in SI_AssetTagActivity_CL' } elseif ($pvHeld) { 'held: the v2.2 import check is open -- nothing was written; the tags the rules would set are in SI_AssetTagActivity_CL' } else { 'report only -- nothing was written; the tags the rules would set are in SI_AssetTagActivity_CL' }
            $tagBad = if ($global:SI_AssetTaggingResult) { [int]$global:SI_AssetTaggingResult.Errors } else { 0 }   # a run where a tag failed is never 'success'
            $row = New-SIConnectorJobRunRecord -Name 'asset-tagging' -Kind 'defender-azure-entra' -RunId $tagRunId -StartedAt $tagStarted -WhatIf (-not [bool]$Apply) `
                       -Outcome $(if ($tagError) { 'failed' } elseif ($tagBad) { 'partial' } else { 'success' }) -Errors $(if ($tagBad) { $tagBad } elseif ($tagError) { 1 } else { 0 }) `
                       -Why $why -ErrorText $(if ($tagError) { $tagError } elseif ($tagBad) { [string]$global:SI_AssetTaggingResult.Why } else { '' })
            $w = Write-SIConnectorRun -Store $tagStore -Record $row
            if ($w) { Write-Host ('[asset-tagging] the run could not be recorded in cfg.ConnectorRun: {0}' -f $w) }
        }
    } catch { Write-Host ('[asset-tagging] the run could not be recorded -- {0}' -f $_.Exception.Message) }
}
