#Requires -Version 5.1
<#
    Invoke-SIArgPaged -- page an Azure Resource Graph query to the end, and survive throttling.

    The Resource Graph sibling of shared\Invoke-SIPagedRest.ps1, with the SAME contract (operator decision
    2026-08-05, recorded there): a source that dies after retries DEGRADES the run -- it never blocks it
    and it never throws away the pages it already has. A partial result is returned WITH Complete=$false
    and a loud warning, because absence reads as "removed" or "remediated" downstream.

    Why this exists (#125). The discovery connectors paged Resource Graph three different ways:
      * Get-DiscoveryFromShodan asked for `-First 1000` and never followed the SkipToken -- a tenant with
        more than 1000 public IPs silently lost the rest;
      * Get-DiscoveryFromAzureResources returned @() when ANY page failed, discarding every page already
        collected -- a throttle on page 9 made the whole Azure estate look empty;
      * none of them retried a throttle, and Resource Graph throttles large tenants routinely.

    Returns [pscustomobject]@{ Rows; Complete; Pages; Retries; Error }. Never throws.
#>

# Azure access: plain REST, no PowerShell modules (engine/_shared/SI-AzRest.ps1).
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-AzRest.ps1') }

function Test-SIArgTransientError {
    param([string]$Message)
    $m = ([string]$Message).ToLowerInvariant()
    return ($m -match 'throttl|too many requests|\b429\b|rate limit|\b50[0234]\b|service unavailable|bad gateway|gateway timeout|timed out|timeout|temporar|connection.*(closed|reset)')
}

function Write-SIReadProgress {
    <# AZHANG-1: one progress / retry line of a long read -- the run's INFO log when it is loaded, else the host. Never throws. #>
    param([string]$Text)
    try {
        if (Get-Command -Name Write-SIInfo -ErrorAction SilentlyContinue) { Write-SIInfo ('   ' + $Text) } else { Write-Host ('   ' + $Text) }
    } catch { }
}

function Get-SIAzureReadTimeoutSec {
    <# AZHANG-1: how long ONE Azure read call (one page) may wait before it counts as no answer and is retried:
       $global:SI_AzureReadTimeoutSec, else 120 s (the platform answers a page in seconds; ARM itself gives up at 60 s). #>
    $v = 0
    try { $v = [int](Get-Variable -Scope Global -Name SI_AzureReadTimeoutSec -ValueOnly -ErrorAction Ignore) } catch { $v = 0 }
    if ($v -gt 0) { return $v }
    120
}

function Get-SIArgReadableSubscriptions {
    <# How many subscriptions this identity can read in Resource Graph right now; $null = it could not be read. Azure answers a
       question about what we may not read with "none, 0 in total" -- its own count proves nothing when no subscription is left. #>
    param([string[]]$SubscriptionIds = @(), [scriptblock]$PageFetcher)
    if (-not $PageFetcher) { $PageFetcher = { param($p) Search-SIAzGraph @p -ErrorAction Stop } }
    try {
        $p = @{ Query = "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | count"; First = 1 }
        if (@($SubscriptionIds).Count -gt 0) { $p['Subscription'] = $SubscriptionIds }
        $page = & $PageFetcher $p
        $n = 0L
        foreach ($row in $page) { if ([long]::TryParse([string]$row.Count, [ref]$n)) { return $n }; break }
    } catch { }
    return $null
}

function Get-SIArgSubscriptionStates {
    <# WHICH subscriptions this identity can read in Resource Graph right now: id -> @{ State; Name } ($null = the list could not
       be read whole). With it a subscription that is missing later has a name, and what Azure last said of it. Never throws. #>
    param([string[]]$SubscriptionIds = @(), [AllowNull()]$Expected, [scriptblock]$PageFetcher)
    if ($null -eq $Expected -or [long]$Expected -lt 1) { return $null }
    if (-not $PageFetcher) { $PageFetcher = { param($p) Search-SIAzGraph @p -ErrorAction Stop } }
    $h = @{}
    try {
        $p = @{ Query = "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name, state = tostring(properties.state) | order by subscriptionId asc"; First = 1000 }
        if (@($SubscriptionIds).Count -gt 0) { $p['Subscription'] = $SubscriptionIds }
        for ($n = 0; $n -lt 100; $n++) {
            $page = & $PageFetcher $p
            foreach ($row in $page) { if ($row -and $row.subscriptionId) { $h[([string]$row.subscriptionId).ToLowerInvariant()] = @{ State = [string]$row.state; Name = [string]$row.name } } }
            $next = if ($null -ne $page -and $page.PSObject.Properties['SkipToken']) { [string]$page.SkipToken } else { '' }
            if (-not $next) { break }
            $p['SkipToken'] = $next
        }
    } catch { return $null }
    if ([long]$h.Count -ne [long]$Expected) { return $null }   # not the same as Azure counts: which one is missing is not known
    $h
}

function Get-SIArgSubscriptionGap {
    <# Which of the subscriptions ASKED FOR this identity cannot read in Resource Graph: '' = all of them can be read (or none was
       asked for by name), else a sentence that names them. Azure leaves them out of an answer without a word. A list that cannot be
       read is said too: then nobody knows whether something is missing. Never throws. #>
    param([string[]]$SubscriptionIds = @(), [scriptblock]$PageFetcher)
    $asked = @($SubscriptionIds | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Select-Object -Unique)
    if (-not $asked.Count) { return '' }
    if (-not $PageFetcher) { $PageFetcher = { param($p) Search-SIAzGraph @p -ErrorAction Stop } }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    try {
        for ($i = 0; $i -lt $asked.Count; $i += 500) {
            $page = & $PageFetcher @{ Query = "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project id, subscriptionId | order by id asc"; First = 1000
                                      Subscription = [string[]]$asked[$i..([Math]::Min($i + 499, $asked.Count - 1))] }
            foreach ($row in $(if ($null -ne $page -and $page.PSObject.Properties['Data']) { $page.Data } else { $page })) {
                foreach ($n in 'subscriptionId', 'Subscription') { $v = $row.$n; if ($v) { $null = $seen.Add([string]$v) } }
            }
        }
    } catch { return ('which subscriptions can be read is not known ({0})' -f $_.Exception.Message) }
    $gone = @($asked | Where-Object { -not $seen.Contains($_) })
    if (-not $gone.Count) { return '' }
    'these subscriptions were asked for and cannot be read: {0}. Give SecurityInsight the Reader role there, or take a subscription that no longer exists out of the list' -f ($gone -join ', ')
}

function Invoke-SIArgPaged {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Query,
        # Used only in log lines, so a degraded source is identifiable.
        [Parameter(Mandatory)][string]$SourceLabel,
        [string[]]$SubscriptionIds = @(),
        [int]$PageSize = 1000,
        [int]$MaxAttempts = 4,
        # Backoff base in seconds (attempt n waits Base * 3^(n-1): 5, 15, 45 by default). Resource Graph
        # throttling windows are measured in seconds-to-a-minute, so the REST pager's 1/2/4s is too short.
        [int]$BackoffBaseSeconds = 5,
        # Test seam: the call that fetches one page. Defaults to Search-AzGraph.
        [scriptblock]$PageFetcher,
        # #727 PAGE BY PAGE: each page's rows go to { param($Rows) } and are let go -- Rows comes back empty, RowCount says
        # how many there were. An Azure estate of millions of resources is never held whole.
        [scriptblock]$OnPage,
        # AZHANG-1: the whole read stops (INCOMPLETE, the rows read kept) once it has taken this long; 0 = no time-out
        [double]$TimeoutMinutes = 0,
        # AZHANG-1: a progress line at least this often while the read runs (0 = none)
        [double]$ProgressSeconds = 60
    )

    if (-not $PageFetcher) {
        $PageFetcher = { param($p) Search-SIAzGraph @p -ErrorAction Stop }
    }
    # AZHANG-1: each page call waits at most Get-SIAzureReadTimeoutSec and is tried twice by the REST client (this pager retries
    # it again, 5 / 15 / 45 s) -- not 6 x 300 s silently. Read by Invoke-SIResourceGraphPage from this scope.
    $SIArgPageOptions = @{
        TimeoutSec = (Get-SIAzureReadTimeoutSec); MaxAttempts = 2
        OnRetry = { param($Code, $Wait, $Attempt, $Max, $What) Write-SIReadProgress ('{0}: Resource Graph gave no answer (HTTP {1}) -- retry in {2}s' -f $SourceLabel, $Code, $Wait) }
    }

    $rows = New-Object System.Collections.ArrayList
    $pages = 0; $retries = 0; $complete = $true; $errMsg = $null; $rowCount = 0L; $total = $null
    $skipToken = $null
    $started = [datetime]::UtcNow; $lastSaid = $started
    $seenTokens = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)

    do {
        if ($TimeoutMinutes -gt 0 -and ([datetime]::UtcNow - $started).TotalMinutes -ge $TimeoutMinutes) {
            $complete = $false
            $errMsg = ('{0}: the read did not finish within {1} minute(s) ({2} page(s) read) -- stopped' -f $SourceLabel, $TimeoutMinutes, $pages)
            break
        }
        $params = @{ Query = $Query; First = $PageSize }
        if (@($SubscriptionIds).Count -gt 0) { $params['Subscription'] = $SubscriptionIds }
        if ($skipToken)                      { $params['SkipToken']    = $skipToken }

        $page = $null; $attempt = 0; $failed = $false
        while ($true) {
            $attempt++
            try {
                $page = & $PageFetcher $params
                break
            } catch {
                $msg = [string]$_.Exception.Message
                if (-not (Test-SIArgTransientError -Message $msg) -or $attempt -ge $MaxAttempts) {
                    $failed = $true
                    $errMsg = ('{0}: Resource Graph page {1} failed after {2} attempt(s) -- {3}' -f $SourceLabel, ($pages + 1), $attempt, $msg)
                    break
                }
                $delay = [int]($BackoffBaseSeconds * [Math]::Pow(3, $attempt - 1))
                $retries++
                Write-SIReadProgress ('{0}: Resource Graph throttled / no answer on page {1} -- retry {2}/{3} in {4}s' -f $SourceLabel, ($pages + 1), $attempt, $MaxAttempts, $delay)
                $lastSaid = [datetime]::UtcNow
                if ($delay -gt 0) { Start-Sleep -Seconds $delay }
            }
        }

        if ($failed) { $complete = $false; break }

        # Search-AzGraph returns a response exposing .Data and .SkipToken; older module versions returned
        # the rows directly. Read .Data when it is there, otherwise enumerate the page as before.
        $pageRows = if ($null -ne $page -and $page.PSObject.Properties['Data']) { $page.Data } else { $page }
        if ($OnPage) {
            $list = New-Object System.Collections.Generic.List[object]
            foreach ($r in $pageRows) { $list.Add($r) }
            $rowCount += $list.Count
            $null = & $OnPage $list.ToArray()
            $list = $null
        } else { foreach ($r in $pageRows) { [void]$rows.Add($r) }; $rowCount = $rows.Count }
        $pages++
        $skipToken = $null
        if ($null -ne $page -and $page.PSObject.Properties['TotalRecords'] -and $null -ne $page.TotalRecords) { $total = [long]$page.TotalRecords }
        if ($null -ne $page -and $page.PSObject.Properties['SkipToken']) { $skipToken = [string]$page.SkipToken }
        # AZHANG-1: a next-page token handed back a second time would page forever -- stop, INCOMPLETE, said
        if ($skipToken -and -not $seenTokens.Add($skipToken)) {
            $complete = $false
            $errMsg = ('{0}: Resource Graph handed back the same next-page token twice after page {1} -- the read cannot be finished' -f $SourceLabel, $pages)
            break
        }
        # Azure says itself that it cut the answer, and there is no next page to ask for
        if (-not $skipToken -and $null -ne $page -and $page.PSObject.Properties['Truncated'] -and $page.Truncated) {
            $complete = $false
            $errMsg = ('{0}: Resource Graph cut the answer off after page {1} and gave no next page' -f $SourceLabel, $pages)
            break
        }
        if ($ProgressSeconds -gt 0 -and $skipToken -and ([datetime]::UtcNow - $lastSaid).TotalSeconds -ge $ProgressSeconds) {
            Write-SIReadProgress ('{0}: page {1}, {2} row(s) so far ({3:n0}s)' -f $SourceLabel, $pages, $rowCount, ([datetime]::UtcNow - $started).TotalSeconds)
            $lastSaid = [datetime]::UtcNow
        }
    } while ($skipToken)

    if ($complete -and @($SubscriptionIds).Count -gt 0) {
        $gap = Get-SIArgSubscriptionGap -SubscriptionIds $SubscriptionIds -PageFetcher $PageFetcher
        if ($gap) { $complete = $false; $errMsg = ('{0}: {1}' -f $SourceLabel, $gap) }
    }

    if (-not $complete) {
        Write-Warning ('{0}: INCOMPLETE -- kept {1} row(s) from {2} page(s), the rest could not be retrieved. Assets missing from this run are UNKNOWN, not removed. {3}' -f $SourceLabel, $rowCount, $pages, $errMsg)
    }

    return [pscustomobject]@{
        Rows     = $rows.ToArray()
        RowCount = $rowCount
        Total    = $total       # Azure's own count of the whole answer; $null = it gave none
        Complete = $complete
        Pages    = $pages
        Retries  = $retries
        Error    = $errMsg
    }
}
