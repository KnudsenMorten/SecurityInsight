#Requires -Version 5.1
<#
    SecurityInsight -- what a CONTAINER job keeps in the install's own storage account, because its disk does not outlive it.

    THE RISK ANALYSIS RUN STATE a run needs again: the bucket counts that let a run skip the probe (OUTPUT/AutoBucketCache.json,
    per report template) and the guards' history, kept in the 'sistate' container of the install's storage account: loaded
    before the run, saved after it. Run state only -- never a setting and never a customisation file: since DATA-SI3-B004
    (framework DATA-IN-SQL-1) a job's settings and the customer's own items come only from the settings database, and the
    'sioverlay' copy of the install's customisation files is gone (with the VM routes, DATA-SI3-B007).

    Contract (the same as the privilege-tier catalog blob, engine/_shared/SI-CatalogBlob.ps1):
      * Never fails a run: a storage error is a warning, and the run continues without the copy.
      * No storage account configured = silent no-op.
      * OAuth through the job's identity only. No account key.
#>

# Azure access: plain REST, no PowerShell modules (engine/_shared/SI-AzRest.ps1).
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../engine/_shared/SI-AzRest.ps1') }

$script:SIStateContainer   = 'sistate'

function Get-SIRunStateContext {
    param([string]$AccountName)
    if ([string]::IsNullOrWhiteSpace($AccountName)) { return $null }
    return (New-SIAzStorageContext -StorageAccountName $AccountName -UseConnectedAccount -ErrorAction Stop)
}

function Get-SIRaAutoBucketCacheBlobName {
    <# PURE. The bucket cache's blob, one per report template (the Summary and Detailed jobs never overwrite each other). #>
    param([Parameter(Mandatory)][string]$Template)
    $t = ($Template.Trim() -replace '[^A-Za-z0-9_.-]', '_')
    return ('risk-analysis/AutoBucketCache.{0}.json' -f $t)
}

function Get-SIRaAutoBucketCacheLocalPath {
    <# PURE. Where the Risk Analysis engine keeps the bucket cache -- the same path as Get-AutoBucketCachePath. #>
    param([Parameter(Mandatory)][string]$SettingsPath)
    Join-Path $SettingsPath "OUTPUT\AutoBucketCache.json"
}

function Restore-SIRaAutoBucketCache {
    <# Container side, before the run. Loads the template's bucket cache from 'sistate' when there is one. Never throws.
       Returns 'storage' (loaded) or 'none'. #>
    param([string]$AccountName, [Parameter(Mandatory)][string]$LocalPath, [Parameter(Mandatory)][string]$Template)
    if ([string]::IsNullOrWhiteSpace($AccountName)) { return 'none' }
    try {
        $ctx = Get-SIRunStateContext -AccountName $AccountName
        $blobName = Get-SIRaAutoBucketCacheBlobName -Template $Template
        $blob = $null
        try { $blob = Get-SIAzStorageBlob -Container $script:SIStateContainer -Blob $blobName -Context $ctx -ErrorAction Stop } catch { $blob = $null }
        if (-not $blob) { return 'none' }
        $dir = Split-Path -Parent $LocalPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        $tmp = Join-Path $dir ('.bucketcache-{0}.tmp' -f [guid]::NewGuid().ToString('N'))
        try {
            Get-SIAzStorageBlobContent -Container $script:SIStateContainer -Blob $blobName -Destination $tmp -Context $ctx -Force -ErrorAction Stop | Out-Null
            $null = Get-Content -LiteralPath $tmp -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
            Move-Item -LiteralPath $tmp -Destination $LocalPath -Force
        } finally {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        }
        return 'storage'
    } catch {
        Write-Warning ("Could not load the Risk Analysis bucket cache from storage account '{0}' ({1}); this run probes the bucket counts again." -f $AccountName, $_.Exception.Message)
        return 'none'
    }
}

function ConvertFrom-SIRaAutoBucketCacheJson {
    <# PURE. The text of an earlier bucket cache -> the counts as a hashtable ('<report>|<fingerprint>' -> count, '__confirmed'); @{} when unreadable. #>
    param([AllowEmptyString()][string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json)) { return @{} }
    try { $h = ConvertFrom-Json -InputObject $Json -AsHashtable -ErrorAction Stop } catch { return @{} }
    if ($h -isnot [System.Collections.IDictionary]) { return @{} }
    foreach ($w in 'Entries', 'Cache', 'Data', 'AutoBucket') { if ($h.Contains($w) -and $h[$w] -is [System.Collections.IDictionary]) { $h = $h[$w]; break } }
    $out = @{}
    foreach ($k in @($h.Keys)) {
        if ([string]$k -eq '__confirmed' -and $h[$k] -is [System.Collections.IDictionary]) {
            # ConvertFrom-Json turns an ISO time into a DateTime: kept as ISO 8601 (UTC), never in a regional format
            $c = @{}
            foreach ($ck in @($h[$k].Keys)) { $v = $h[$k][$ck]; $c[[string]$ck] = $(if ($v -is [datetime]) { $v.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$v }) }
            $out['__confirmed'] = $c; continue
        }
        $out[[string]$k] = $h[$k]
    }
    return $out
}

function Get-SIRaAutoBucketCacheForImport {
    <#
        #640: the ONE-TIME import. The counts this template learned while they were kept in the storage account, read once so
        the database can take them over (no install loses its learned counts). $null when there are none. Never throws.
    #>
    param([string]$AccountName, [Parameter(Mandatory)][string]$Template)
    if ([string]::IsNullOrWhiteSpace($AccountName)) { return $null }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('si-bucketimport-{0}.json' -f [guid]::NewGuid().ToString('N'))
    try {
        $ctx = Get-SIRunStateContext -AccountName $AccountName
        $blobName = Get-SIRaAutoBucketCacheBlobName -Template $Template
        $blob = $null
        try { $blob = Get-SIAzStorageBlob -Container $script:SIStateContainer -Blob $blobName -Context $ctx -ErrorAction Stop } catch { $blob = $null }
        if (-not $blob) { return $null }
        Get-SIAzStorageBlobContent -Container $script:SIStateContainer -Blob $blobName -Destination $tmp -Context $ctx -Force -ErrorAction Stop | Out-Null
        return (ConvertFrom-SIRaAutoBucketCacheJson -Json ([IO.File]::ReadAllText($tmp)))
    } catch {
        Write-Warning ("The earlier bucket counts could not be read from storage account '{0}' ({1}); the reports are sized again where the database has no count." -f $AccountName, $_.Exception.Message)
        return $null
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Save-SIRaAutoBucketCache {
    <# Container side, after the run. Saves the template's bucket cache to 'sistate'. Never throws; $true when saved. #>
    param([string]$AccountName, [Parameter(Mandatory)][string]$LocalPath, [Parameter(Mandatory)][string]$Template)
    if ([string]::IsNullOrWhiteSpace($AccountName) -or -not (Test-Path -LiteralPath $LocalPath)) { return $false }
    try {
        $ctx = Get-SIRunStateContext -AccountName $AccountName
        if (-not (Get-SIAzStorageContainer -Name $script:SIStateContainer -Context $ctx -ErrorAction SilentlyContinue)) {
            New-SIAzStorageContainer -Name $script:SIStateContainer -Context $ctx -Permission Off -ErrorAction Stop | Out-Null
        }
        Set-SIAzStorageBlobContent -File $LocalPath -Container $script:SIStateContainer -Blob (Get-SIRaAutoBucketCacheBlobName -Template $Template) `
            -Context $ctx -Force -ErrorAction Stop | Out-Null
        return $true
    } catch {
        Write-Warning ("The Risk Analysis bucket cache was not saved to storage account '{0}' ({1}); the next run probes the bucket counts again." -f $AccountName, $_.Exception.Message)
        return $false
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# THE RISK ANALYSIS COMPLETENESS HISTORY (OUTPUT/RowCountHistory.json, OUTPUT/ColumnFillHistory.json): the per-report
# finding counts and column fill of the previous run. The completeness check compares every report with its previous
# run; in a container the folder dies with the replica, so every run read "no prior run recorded" and could never see
# a report that lost most of its findings (measured on ring 1, 2026-10-05: every run of both templates). Kept per
# report template in 'sistate' like the bucket cache -- the Summary and Detailed jobs never overwrite each other.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIRaGuardHistoryFiles {
    <# PURE. The completeness history files: the engine's own local paths and their blob names for one template. #>
    param([Parameter(Mandatory)][string]$SettingsPath, [Parameter(Mandatory)][string]$Template)
    $t = ($Template.Trim() -replace '[^A-Za-z0-9_.-]', '_')
    foreach ($base in 'RowCountHistory', 'ColumnFillHistory') {
        [pscustomobject]@{
            LocalPath = (Join-Path $SettingsPath ("OUTPUT\{0}.json" -f $base))
            BlobName  = ('risk-analysis/{0}.{1}.json' -f $base, $t)
        }
    }
}

function Restore-SIRaGuardHistory {
    <# Container side, before the run. Loads the template's completeness history from 'sistate'. Never throws.
       Returns the number of files restored (0 = none stored yet, or storage unavailable). #>
    param([string]$AccountName, [Parameter(Mandatory)][string]$SettingsPath, [Parameter(Mandatory)][string]$Template)
    if ([string]::IsNullOrWhiteSpace($AccountName)) { return 0 }
    $n = 0
    try {
        $ctx = Get-SIRunStateContext -AccountName $AccountName
        foreach ($f in @(Get-SIRaGuardHistoryFiles -SettingsPath $SettingsPath -Template $Template)) {
            $blob = $null
            try { $blob = Get-SIAzStorageBlob -Container $script:SIStateContainer -Blob $f.BlobName -Context $ctx -ErrorAction Stop } catch { $blob = $null }
            if (-not $blob) { continue }
            $dir = Split-Path -Parent $f.LocalPath
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
            $tmp = Join-Path $dir ('.guardhistory-{0}.tmp' -f [guid]::NewGuid().ToString('N'))
            try {
                Get-SIAzStorageBlobContent -Container $script:SIStateContainer -Blob $f.BlobName -Destination $tmp -Context $ctx -Force -ErrorAction Stop | Out-Null
                $null = Get-Content -LiteralPath $tmp -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
                Move-Item -LiteralPath $tmp -Destination $f.LocalPath -Force
                $n++
            } finally {
                if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
            }
        }
    } catch {
        Write-Warning ("Could not load the Risk Analysis completeness history from storage account '{0}' ({1}); this run cannot compare its reports with the previous run." -f $AccountName, $_.Exception.Message)
    }
    return $n
}

function Save-SIRaGuardHistory {
    <# Container side, after the run. Saves the template's completeness history to 'sistate'. Never throws.
       Returns the number of files saved. #>
    param([string]$AccountName, [Parameter(Mandatory)][string]$SettingsPath, [Parameter(Mandatory)][string]$Template)
    if ([string]::IsNullOrWhiteSpace($AccountName)) { return 0 }
    $files = @(Get-SIRaGuardHistoryFiles -SettingsPath $SettingsPath -Template $Template | Where-Object { Test-Path -LiteralPath $_.LocalPath })
    if ($files.Count -eq 0) { return 0 }
    $n = 0
    try {
        $ctx = Get-SIRunStateContext -AccountName $AccountName
        if (-not (Get-SIAzStorageContainer -Name $script:SIStateContainer -Context $ctx -ErrorAction SilentlyContinue)) {
            New-SIAzStorageContainer -Name $script:SIStateContainer -Context $ctx -Permission Off -ErrorAction Stop | Out-Null
        }
        foreach ($f in $files) {
            Set-SIAzStorageBlobContent -File $f.LocalPath -Container $script:SIStateContainer -Blob $f.BlobName -Context $ctx -Force -ErrorAction Stop | Out-Null
            $n++
        }
    } catch {
        Write-Warning ("The Risk Analysis completeness history was not saved to storage account '{0}' ({1}); the next run cannot compare its reports with this one." -f $AccountName, $_.Exception.Message)
    }
    return $n
}
