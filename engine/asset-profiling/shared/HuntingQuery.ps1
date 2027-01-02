#Requires -Version 5.1
<#
    Shared KQL submitter.

    Extracted from Stage Enrich because the schema-discovery pipeline
    needs the same function but never dot-sources Stage Enrich (different
    stage list). Both pipelines now dot-source THIS file directly.

    Run a KQL query against one of three backends:
      DefenderGraph   -- Microsoft Graph runHuntingQuery (XDR Adv. Hunting).
                         Schema: DeviceLogonEvents, IdentityInfo,
                         ExposureGraphNodes, etc.
      LogAnalytics    -- Invoke-AzOperationalInsightsQuery against the
                         v2.2 home workspace ($global:SI_WorkspaceResourceId).
                         Schema: SI_*_Profile_CL, customer tables.
      MultiWorkspace  -- LogAnalytics route + Query is expected to use
                         workspace("name") cross-workspace KQL syntax for
                         tables that live in a different LA workspace than
                         the one resolved from $global:SI_WorkspaceResourceId.
                         Same submitter as LogAnalytics; only docs differ.

    Returns an array of rows (PSCustomObjects). A FAILED read is never handed
    out as an empty answer: the caller learns it from -Outcome, from $false
    with -OnRows, or from the warning it collects with -WarningVariable -- a
    caller that uses none of the three gets the failure THROWN.
#>

# Azure access: plain REST, no PowerShell modules (engine/_shared/SI-AzRest.ps1).
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-AzRest.ps1') }
if (-not (Get-Command -Name Read-SILaParts -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-LaParts.ps1') }
# how long Microsoft asks to wait: without it a busy Defender was asked again after 5 s whatever its answer said
if (-not (Get-Command -Name Get-SIRetryAfterSeconds -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'Invoke-SIPagedRest.ps1') }

function Invoke-SIHuntingQuery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Query,
        [Parameter()]
        [ValidateSet('DefenderGraph','LogAnalytics','MultiWorkspace')]
        [string]$QueryEngine = 'DefenderGraph',
        # Optional workspace override. When set, the LA route queries this
        # workspace instead of the default $global:SI_WorkspaceResourceId.
        # Lets identity-related queries target the Defender workspace where
        # AADServicePrincipalSignInLogs / AADManagedIdentitySignInLogs /
        # IdentityInfo live, while SI_*_Profile_CL queries continue to use
        # the SI home workspace.
        [string]$WorkspaceResourceId,
        # #1398 (owner 2026-10-21: "memory issues must not be a problem in any step"): each part of the answer (a hash
        # bucket of a cut Defender answer, a part of a Log Analytics read) is handed to -OnRows { param($Rows) } as soon as
        # it is read whole, and let go -- the answer is never collected into one list. With -OnRows the call returns
        # $true (every part was read and handed on) or $false (it failed: the parts handed on so far are NOT the whole
        # answer -- the caller drops what it staged). -OnRestart { } is called before a Log Analytics read is asked again
        # (its parts so far are then asked again too, so the caller drops what it staged).
        [scriptblock]$OnRows,
        [scriptblock]$OnRestart,
        # a hashtable of the caller: .Error = why the read failed ('' = it was read). An empty answer alone does not say it.
        [hashtable]$Outcome
    )
    if ($Outcome) { $Outcome['Error'] = '' }
    $mustThrow = -not ($Outcome -or $OnRows -or $PSBoundParameters.ContainsKey('WarningVariable'))

    if ($QueryEngine -in 'LogAnalytics','MultiWorkspace') {
        $targetWs = if (-not [string]::IsNullOrWhiteSpace($WorkspaceResourceId)) { $WorkspaceResourceId } else { $global:SI_WorkspaceResourceId }
        if ([string]::IsNullOrWhiteSpace($targetWs)) {
            if ($Outcome) { $Outcome['Error'] = 'no Log Analytics workspace is configured for this read' }
            Write-Warning 'Invoke-SIHuntingQuery: LogAnalytics route needs $global:SI_WorkspaceResourceId or -WorkspaceResourceId.'
            if ($OnRows) { return $false }
            if ($mustThrow) { throw 'no Log Analytics workspace is configured for this read' }
            return @()
        }
        if ($targetWs -notmatch '^/subscriptions/(?<sub>[^/]+)/resourceGroups/(?<rg>[^/]+)/providers/Microsoft\.OperationalInsights/workspaces/(?<name>[^/]+)$') {
            if ($Outcome) { $Outcome['Error'] = 'the configured Log Analytics workspace id is not valid' }
            Write-Warning ("Invoke-SIHuntingQuery (LA): Workspace ResourceId malformed: {0}" -f $targetWs)
            if ($OnRows) { return $false }
            if ($mustThrow) { throw 'the configured Log Analytics workspace id is not valid' }
            return @()
        }
        $sub = $matches.sub; $rg = $matches.rg; $name = $matches.name
        Write-Verbose ("Invoke-SIHuntingQuery (LA): targeting {0}" -f $targetWs)

        # v2.2.289 -- retry loop. Transient LA backend errors (BadRequest from
        # query-time race conditions, throttling, schema-state hiccups) used to
        # drop the row from the profile-build pipeline. Retry up to 3 times
        # with exponential backoff (1s, 3s, 7s) before giving up. Hard schema
        # errors will still fail consistently across all attempts -- they get
        # logged with the response body and query preview, same as before.
        $maxRetries = if ($null -ne $global:SI_LAQueryMaxRetries) {
            [int]$global:SI_LAQueryMaxRetries
        } else { 3 }
        if ($maxRetries -lt 1) { $maxRetries = 1 }

        $attempt = 0
        $lastMsg = $null
        while ($attempt -lt $maxRetries) {
            $attempt++
            if ($attempt -gt 1 -and $OnRows -and $OnRestart) { & $OnRestart }
            try {
                $prevCtx = Get-SIAzContext
                $ctxChanged = $false
                if (-not $prevCtx -or $prevCtx.Subscription.Id -ne $sub) {
                    Set-SIAzContext -SubscriptionId $sub -WarningAction SilentlyContinue | Out-Null
                    $ctxChanged = $true
                }
                try {
                    $ws = Get-SIAzOperationalInsightsWorkspace -ResourceGroupName $rg -Name $name -ErrorAction Stop
                    # #639 lane 4: a rule's query can return more rows than one answer carries -- read in parts (Read-SILaParts);
                    # a cut answer is refused, never handed out as the rule's whole result
                    $resp = Read-SILaParts -WorkspaceId $ws.CustomerId.Guid -Query $Query -What 'the hunting query (Log Analytics)' -Log { param($l, $m) Write-Verbose ('Invoke-SIHuntingQuery (LA): ' + $m) } -OnRows $OnRows
                    if ($attempt -gt 1) {
                        Write-Verbose ("Invoke-SIHuntingQuery (LA): succeeded on attempt {0}/{1}" -f $attempt, $maxRetries)
                    }
                    if ($OnRows) { return $true }
                    return @($resp.Rows)
                } finally {
                    if ($ctxChanged -and $prevCtx) {
                        Set-SIAzContext -Context $prevCtx -WarningAction SilentlyContinue | Out-Null
                    }
                }
            } catch {
                $msg = $_.Exception.Message
                if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                    $msg = $_.ErrorDetails.Message
                } elseif ($_.Exception.Response) {
                    $stream = $null; $reader = $null
                    try {
                        $stream = $_.Exception.Response.GetResponseStream()
                        $reader = New-Object System.IO.StreamReader($stream)
                        $body = $reader.ReadToEnd()
                        if ($body) { $msg = ('{0} | body: {1}' -f $msg, $body) }
                    } catch {
                    } finally {
                        if ($reader) { try { $reader.Dispose() } catch {} }
                        if ($stream) { try { $stream.Dispose() } catch {} }
                    }
                }
                $lastMsg = $msg
                # #639 lane 4: an answer still cut after the read in parts is not fixed by asking again
                if ((Get-Command -Name Get-SILaPartFailure -ErrorAction SilentlyContinue) -and (Get-SILaPartFailure -Err $_).Cut) { break }
                # a query the service REFUSED (a semantic or syntax error, a table or column that is not there) gives the
                # same answer when asked again: it fails on attempt 1 and must be fixed, never retried (live 2026-10-23: a
                # missing table was asked 3 times on every identity run)
                if (Test-SIHuntingQueryDefect -Message $msg) { break }
                if ($attempt -lt $maxRetries) {
                    $delay = @(1, 3, 7)[[Math]::Min($attempt - 1, 2)]
                    Write-Warning ("Invoke-SIHuntingQuery (LA) attempt {0}/{1} failed: {2} -- retrying in {3}s" -f $attempt, $maxRetries, $msg, $delay)
                    Start-Sleep -Seconds $delay
                }
            }
        }

        # All retries exhausted -- log final message + query preview
        Write-Warning ("Invoke-SIHuntingQuery (LA): {0} consecutive attempts failed. Last error: {1}" -f $maxRetries, $lastMsg)
        $qPreview = if ($Query.Length -gt 500) { $Query.Substring(0, 500) + '... [truncated]' } else { $Query }
        Write-Warning ('Invoke-SIHuntingQuery (LA): failing query (first 500 chars): {0}' -f $qPreview)
        if ($Outcome) { $Outcome['Error'] = [string]$lastMsg }
        if ($OnRows) { return $false }
        if ($mustThrow) { throw ('the query did not answer -- {0}' -f $lastMsg) }
        return @()
    }

    # DefenderGraph (default)
    # Resolve auth helper relative to v2.2 root (../../../auth/) regardless of
    # which stage dot-sourced us.
    $siRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    # 📌 Forward slash for consistency with the newer dot-sources in this tree. It was 'auth\...'.
    # 🪤 AND THE BACKSLASH WAS NOT A BUG -- I ASSUMED IT WAS AND MEASURED OTHERWISE. The reasoning
    # looked airtight: `\` is a legal filename character on Linux, so `Join-Path '/app' 'auth\x.ps1'`
    # should yield a literal path that cannot resolve, breaking all four profiler engines in a
    # container. Tested inside the real image instead of shipping the conclusion:
    #     Join-Path "/app" "engine\asset-profiling\storage\StorageContext.ps1"
    #       -> /app/engine/asset-profiling/storage/StorageContext.ps1     Test-Path: True
    # PowerShell NORMALISES the separator. `Invoke-SIEngineRun.ps1` and ~20 other sites use backslash
    # dot-sources and are fine. **Do not "fix" them** -- it is churn against a defect that does not
    # exist, and this comment is here so the next person does not re-derive the same wrong conclusion.
    . (Join-Path $siRoot 'auth/Get-SIGraphToken.ps1')
    # The shared REST client -- for New-SIGraphJsonBody. See the body comment below.
    . (Join-Path $siRoot 'engine/_shared/SI-GraphRest.ps1')
    # #882 (A3): retried (throttling, 5xx, no answer; an expired token renewed once) and a CUT answer (Microsoft's 100,000-row
    # limit) is asked again in hash buckets that add up to the whole answer -- never a cut answer read as complete
    $one = Invoke-SIHuntingGraphRequest -Query $Query
    if (-not $one.Ok) {
        Write-Warning ('Invoke-SIHuntingQuery: query failed -- {0}' -f $one.Error)
        $qPreview = if ($Query.Length -gt 500) { $Query.Substring(0, 500) + '... [truncated]' } else { $Query }
        Write-Warning ('Invoke-SIHuntingQuery: failing query (first 500 chars): {0}' -f $qPreview)
        if ($Outcome) { $Outcome['Error'] = [string]$one.Error }
        if ($OnRows) { return $false }
        if ($mustThrow) { throw ('the query did not answer -- {0}' -f $one.Error) }
        return @()
    }
    $oneCount = [long]@($one.Rows).Count
    if ($oneCount -lt $script:SIHuntingRowCut) {
        if ($OnRows) { $null = & $OnRows @($one.Rows); return $true }
        return $one.Rows
    }
    # #1398: the cut answer is let go BEFORE it is asked again in parts -- it is not part of the answer
    $one = $null
    $whole = Invoke-SIHuntingCutSplit -Query $Query -Rows $oneCount -OnRows $OnRows
    if (-not $whole.Ok) {
        Write-Warning ('Invoke-SIHuntingQuery: the answer was cut at {0:N0} rows (Microsoft''s limit) and could not be read whole in parts -- {1}' -f $script:SIHuntingRowCut, $whole.Error)
        if ($Outcome) { $Outcome['Error'] = [string]$whole.Error }
        if ($OnRows) { return $false }
        if ($mustThrow) { throw ('the answer was cut and could not be read whole -- {0}' -f $whole.Error) }
        return @()
    }
    if ($OnRows) { return $true }
    return $whole.Rows
}

function ConvertTo-SIKqlKeyLists {
    <#
        PURE. Distinct, lower-cased, non-empty keys -> KQL dynamic-array literals (dynamic(["a","b"])), each at most
        -MaxChars long: the key list of a query is cut by its MEASURED text, never by a count. Empty input -> no list.
        (#1398: moved here from Invoke-Enrich.ps1, unchanged.)
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Keys = @(), [int]$MaxChars = 0)
    if ($MaxChars -le 0) { $MaxChars = 200000; if ($global:SI_EnrichKeyListChars -gt 0) { $MaxChars = [int]$global:SI_EnrichKeyListChars } }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $out = New-Object System.Collections.Generic.List[string]
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in @($Keys)) {
        $s = ([string]$k).Trim().ToLowerInvariant()
        if (-not $s -or -not $seen.Add($s)) { continue }
        $lit = '"' + $s.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t') + '"'
        if ($sb.Length -gt 0 -and ($sb.Length + $lit.Length + 11) -gt $MaxChars) { $out.Add('dynamic([' + $sb.ToString() + '])'); [void]$sb.Clear() }
        if ($sb.Length -gt 0) { [void]$sb.Append(',') }
        [void]$sb.Append($lit)
    }
    if ($sb.Length -gt 0) { $out.Add('dynamic([' + $sb.ToString() + '])') }
    foreach ($x in $out) { $x }
}


function Test-SIHuntingQueryDefect {
    <# PURE. Is this error the service refusing the QUERY itself -- a semantic or syntax error, a table or column that does
       not resolve? Such an answer is the same on every attempt: the query is fixed, never asked again. (The same reading
       as engine\_shared\SI-ErrorClass.ps1 'kql-query-defect' / 'table-missing'; duplicated so this file loads alone.) #>
    # A refused request (400 / BadRequest) is a defect too -- EXCEPT a busy service: "exceeded the allowed limits" /
    # "preempted" / high CPU or memory is the service under load (the same reading as RA-AutoBucketing.ps1), asked again.
    param([AllowNull()][AllowEmptyString()][string]$Message)
    $m = [string]$Message
    if ($m -match '(?i)exceeded the allowed (limits|result size)|preempted|high cpu|memory resource consumption') { return $false }
    [bool]($m -match '(?i)Fix syntax errors in your query|Fix semantic errors in your query|SyntaxError|SemanticError|\bSEM\d{4}\b|\bSYN\d{4}\b|Failed to resolve|semantic error|syntax error|BadRequest|HTTP 400\b|\(400\)')
}

function Test-SIHuntingUnread {
    <# PURE. Does this error leave data UNKNOWN that the tenant has -- a refused permission, a busy service, a cut answer?
       $false for: no error; a query that must be fixed or a table that is not there (Test-SIHuntingQueryDefect: running it
       again gives the same answer); a product the tenant has no licence for (nothing to read, every run). #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    if ([string]::IsNullOrWhiteSpace($Message)) { return $false }
    if ($Message -match '(?i)not provisioned|not onboarded|InvalidLicense|MissingLicense|no valid licen[cs]e') { return $false }
    -not (Test-SIHuntingQueryDefect -Message $Message)
}

$script:SIHuntingRowCut = 100000

function Invoke-SIHuntingQueryResult {
    <#
        A Defender hunting query as a RESULT: @{ Ok; Rows; Error; Defect }. The same request as Invoke-SIHuntingQuery
        (retried by Invoke-SIHuntingGraphRequest: throttled / busy / 5xx / no answer asked again with a growing wait, an
        expired token renewed; a cut answer read whole in parts), but a failure is NEVER handed out as an empty answer --
        the caller says it and keeps that part's data unknown. Defect: the query was refused (400). Never throws.
        -Ask { param($Query) } -> @{ Ok; Rows; Error } (test seam; default Invoke-SIHuntingGraphRequest).
        -OnRows { param($Rows) } (#1398): each whole part of the answer is handed on and let go (Rows of the result is then
        empty); Ok = $false means the parts handed on so far are not the whole answer -- the caller drops what it staged.
    #>
    param([Parameter(Mandatory)][string]$Query, [scriptblock]$Ask, [scriptblock]$OnRows)
    if (-not $Ask) {
        $siRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
        if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth/Get-SIGraphToken.ps1') }
        if (-not (Get-Command -Name New-SIGraphJsonBody -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/_shared/SI-GraphRest.ps1') }
        $Ask = { param($q) Invoke-SIHuntingGraphRequest -Query $q }
    }
    $cut = if ($script:SIHuntingRowCut) { [int]$script:SIHuntingRowCut } else { 100000 }
    $one = $null
    try { $one = & $Ask $Query } catch { $one = [pscustomobject]@{ Ok = $false; Rows = @(); Error = $_.Exception.Message } }
    if (-not $one.Ok) { return [pscustomobject]@{ Ok = $false; Rows = @(); Error = [string]$one.Error; Defect = (Test-SIHuntingQueryDefect -Message ([string]$one.Error)) } }
    $oneCount = [long]@($one.Rows).Count
    if ($oneCount -lt $cut) {
        if ($OnRows) { $null = & $OnRows @($one.Rows); return [pscustomobject]@{ Ok = $true; Rows = @(); Error = ''; Defect = $false } }
        return [pscustomobject]@{ Ok = $true; Rows = @($one.Rows); Error = ''; Defect = $false }
    }
    # #1398: the cut answer is let go BEFORE it is asked again in parts -- it is not part of the answer
    $one = $null
    $whole = Invoke-SIHuntingCutSplit -Query $Query -Rows $oneCount -Ask $Ask -Cut $cut -OnRows $OnRows
    if (-not $whole.Ok) { return [pscustomobject]@{ Ok = $false; Rows = @(); Error = ('the answer was cut at {0:N0} rows (Microsoft''s limit) and could not be read whole in parts -- {1}' -f $cut, $whole.Error); Defect = $false } }
    [pscustomobject]@{ Ok = $true; Rows = @($whole.Rows); Error = ''; Defect = $false }
}

function Invoke-SIHuntingGraphRequest {
    <#
        #882 (A3): ONE Defender hunting request (Microsoft Graph runHuntingQuery), retried: 429 / 5xx / no answer up to
        -MaxAttempts times with the wait Microsoft asks for (Retry-After, else 2, 4, 8 ... s); an expired token (401) renewed
        once and asked again. BUSY (429): the limit is for the whole tenant (45 questions a minute) and other parts and products
        use it too, so it is waited out by TIME, not by a number of tries: up to -BusySeconds for one question, and up to
        -BusySecondsAll for all questions of this process; past either, the number of tries decides, as for the others. Returns @{ Ok; Rows; Error }. Never throws. Seams: -Send { param($Token, $Query) } (throws like
        Invoke-RestMethod), -Token { param([bool]$Force) }, -Sleep.
    #>
    param([Parameter(Mandatory)][string]$Query, [int]$MaxAttempts = 6, [scriptblock]$Send, [scriptblock]$Token, [scriptblock]$Sleep, [int]$BusySeconds = 600, [int]$BusySecondsAll = 1800)
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    if (-not $Token) { $Token = { param([bool]$Force) if ($Force) { Get-SIGraphToken -Resource Graph -ForceRefresh } else { Get-SIGraphToken -Resource Graph } } }
    if (-not $Send) {
        $Send = { param($Tk, $Q)
            Invoke-RestMethod -TimeoutSec 900 -Method Post -Uri 'https://graph.microsoft.com/beta/security/runHuntingQuery' -Headers @{ Authorization = ('Bearer ' + $Tk) } `
                -ContentType 'application/json; charset=utf-8' -Body (New-SIGraphJsonBody -Object @{ Query = $Q } -Depth 5) -ErrorAction Stop }
    }
    $renewed = $false; $attempt = 0; $last = ''; $busy = 0; $busyTries = 0
    while ($attempt -lt $MaxAttempts) {
        $attempt++
        $tk = $null
        try { $tk = [string](& $Token $false) } catch { return [pscustomobject]@{ Ok = $false; Rows = @(); Error = ('token failed -- {0}' -f $_.Exception.Message) } }
        try {
            $resp = & $Send $tk $Query
            # an answer without its rows part is not the answer that there are none
            if ($null -eq $resp -or -not ($(if ($resp -is [System.Collections.IDictionary]) { $resp.Contains('results') } else { $null -ne $resp.PSObject.Properties['results'] }))) { return [pscustomobject]@{ Ok = $false; Rows = @(); Error = 'Defender answered without the part that holds the rows: it is not known what the query found' } }
            $rows = if ($null -ne $resp.results) { @($resp.results) } else { @() }
            return [pscustomobject]@{ Ok = $true; Rows = $rows; Error = '' }
        } catch {
            $err = $_
            $msg = $err.Exception.Message
            if ($err.ErrorDetails -and $err.ErrorDetails.Message) { $msg = $err.ErrorDetails.Message }
            $status = 0
            try { $r = $err.Exception.Response; if ($r -and $r.StatusCode) { $status = [int]$r.StatusCode } } catch { }
            if ($status -eq 0 -and $err.Exception.Message -match '\((\d{3})\)') { $status = [int]$Matches[1] }
            $last = ('HTTP {0} {1}' -f $status, $msg).Trim()
            if ($status -eq 401 -and -not $renewed) { $renewed = $true; $attempt--; try { $null = & $Token $true } catch { }; continue }
            if (-not (($status -in 429, 500, 502, 503, 504) -or $status -eq 0)) { break }
            $d = $null
            if (Get-Command -Name Get-SIRetryAfterSeconds -ErrorAction SilentlyContinue) { try { $d = Get-SIRetryAfterSeconds -ErrorRecord $err } catch { $d = $null } }
            if ($status -eq 429) {
                # the longer of the header and the seconds the answer names in its text; at least 5, so that a wait of 0 never asks without a pause
                $w = [Math]::Max(5, [int]$(if ($null -ne $d) { $d } else { [Math]::Min(60, [Math]::Pow(2, $busyTries + 1)) }))
                if ($msg -match 'again in (\d{1,4}) second') { $w = [Math]::Max($w, [int]$Matches[1] + 1) }
                if (($busy + $w) -le $BusySeconds -and ([int]$global:SI_HuntingBusyWaited + $w) -le $BusySecondsAll) {
                    $attempt--; $busyTries++; $busy += $w; $global:SI_HuntingBusyWaited = [int]$global:SI_HuntingBusyWaited + $w
                    Write-Information -InformationAction Continue -MessageData ('  [INFO] Defender is busy for this tenant (HTTP 429): asked again in {0} s (this question has waited {1} s)' -f $w, $busy)
                    & $Sleep $w; continue
                }
            }
            if ($attempt -ge $MaxAttempts) { break }
            if ($null -eq $d) { $d = [int][Math]::Min(60, [Math]::Pow(2, $attempt)) }
            & $Sleep $d
        }
    }
    [pscustomobject]@{ Ok = $false; Rows = @(); Error = $last }
}

function Get-SIHuntingBucketQuery {
    <# PURE. #882 (A3): the part -Bucket of -Buckets of a query's answer: every row in exactly one part (a hash of the whole
       row), the hash column taken off again -- the parts add up to the answer, duplicates included. #>
    param([Parameter(Mandatory)][string]$Query, [int]$Buckets, [int]$Bucket)
    ("{0}`n| extend __siCutPart = hash(tostring(pack_all()), {1})`n| where __siCutPart == {2}`n| project-away __siCutPart" -f $Query.TrimEnd().TrimEnd(';'), $Buckets, $Bucket)
}

function Invoke-SIHuntingCutSplit {
    <#
        #882 (A3): an answer that came back with Microsoft's maximum of rows was CUT. It is asked again in hash parts --
        twice as many parts as the cut answer's size needs -- and a part that is cut again is split in two (its rows are in
        part b or b + n of the doubled count), until no part is cut. Returns @{ Ok; Rows; Parts; Error }: Ok only when
        every part came back whole. -Ask { param($Query) } -> @{ Ok; Rows; Error } (default Invoke-SIHuntingGraphRequest).
        Review M1: the two halves of a split part are asked together. A split that does NOT reduce the part -- one half cut
        again, the other half EMPTY (every row has the same hash: 100,000+ identical rows) -- can never end, so the split stops
        there and the answer is a NAMED FAILURE (Ok = $false, which part, why), never a partial answer.
        -OnRows { param($Rows) } (#1398): each part that came back whole is handed on as it arrives and let go -- never
        collected (Rows is then empty). A later failure makes Ok $false: the caller drops what it staged.
    #>
    param([Parameter(Mandatory)][string]$Query, [long]$Rows = 0, [scriptblock]$Ask, [int]$Cut = $script:SIHuntingRowCut, [scriptblock]$OnRows)
    if (-not $Ask) { $Ask = { param($q) Invoke-SIHuntingGraphRequest -Query $q } }
    $n = [int][Math]::Max(2, 2 * [Math]::Ceiling([Math]::Max(1, $Rows) / [double]$Cut))
    # each item: @(parts, @(bucket[, its sibling])) -- a split part's two halves travel together
    $todo = New-Object System.Collections.Generic.Queue[object]
    for ($b = 0; $b -lt $n; $b++) { $todo.Enqueue(@($n, @($b))) }
    $out = New-Object System.Collections.Generic.List[object]; $parts = 0
    while ($todo.Count -gt 0) {
        $x = $todo.Dequeue(); $pn = [int]$x[0]; $bs = @($x[1])
        $got = New-Object System.Collections.Generic.List[object]
        foreach ($pb in $bs) {
            $r = & $Ask (Get-SIHuntingBucketQuery -Query $Query -Buckets $pn -Bucket ([int]$pb))
            $parts++
            if (-not $r.Ok) { return [pscustomobject]@{ Ok = $false; Rows = @(); Parts = $parts; Error = ('part {0} of {1}: {2}' -f ([int]$pb + 1), $pn, $r.Error) } }
            $got.Add(@([int]$pb, @($r.Rows)))
        }
        if ($bs.Count -eq 2) {
            $cutHalf = @($got | Where-Object { @($_[1]).Count -ge $Cut })
            $emptyHalf = @($got | Where-Object { @($_[1]).Count -eq 0 })
            if ($cutHalf.Count -eq 1 -and $emptyHalf.Count -eq 1) {
                return [pscustomobject]@{ Ok = $false; Rows = @(); Parts = $parts
                    Error = ('part {0} of {1} is still cut at {2:N0} rows after it was split in two and the other half is empty -- its rows are identical (one hash), so splitting cannot read it whole' -f ([int]$cutHalf[0][0] + 1), $pn, $Cut) }
            }
        }
        foreach ($g in $got) {
            $pb = [int]$g[0]; $gr = @($g[1])
            if ($gr.Count -ge $Cut) { $todo.Enqueue(@((2 * $pn), @($pb, ($pb + $pn)))); continue }
            if ($OnRows) { $null = & $OnRows $gr; continue }
            foreach ($row in $gr) { $out.Add($row) }
        }
        $got = $null
    }
    [pscustomobject]@{ Ok = $true; Rows = $out.ToArray(); Parts = $parts; Error = '' }
}
