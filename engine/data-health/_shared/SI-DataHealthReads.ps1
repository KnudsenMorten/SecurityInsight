#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- the data health check's BY-ID reads of its sample, a few requests instead of one per record
    (3.1.67: 3.1.66 read the 50 sampled records of each source one request at a time -- the step went from ~215 s to ~660 s
    on a small install).
      * Entra users and service principals: Graph JSON batching ($batch), 20 GETs per request (Invoke-SIDataHealthGraphBatch).
      * Defender devices, and the Defender for Cloud assessments API per sampled resource: the GETs a few at a time
        (Invoke-SIDataHealthParallelGet, default 4 at once). Safe for the APIs' rate limits because the sample is FIXED
        (-SampleSize, 50) -- the number of calls never grows with the install -- and a 429 waits for its Retry-After.
    Every answer is per record and means what the one-at-a-time read meant: 'ok' (the record), 'gone' (404 -- the source
    does not hold it), 'failed' (any other failure after the retries: 429 / 5xx are tried 3 times, 5 s then 10 s or the
    source's Retry-After). Invoke-SIDataHealthReadById turns them into the source's @{ Rows; Failed } exactly as the
    one-at-a-time read did (same order, same keys left out). READ-ONLY: every request in a batch is a GET.
#>

function Get-SIDataHealthRetryAfter {
    <# PURE. The wait before try $Attempt+1: the source's Retry-After (seconds; capped at 60) when it sent one, else 5 s x the try. #>
    param([int]$Attempt, $RetryAfter)
    $s = 0
    if ($null -ne $RetryAfter -and [int]::TryParse(([string]@($RetryAfter)[0]).Trim(), [ref]$s) -and $s -gt 0) { return [Math]::Min(60, $s) }
    5 * $Attempt
}

function Invoke-SIDataHealthReadById {
    <#
        The sampled keys -> @{ Rows; Failed }, the one-at-a-time read's answer. -Prefix is stripped (a key without it is
        skipped); -Read { param([string[]]$Ids) } -> one answer per id, same order (@{ Status = ok|gone|failed; Body }); a
        -Read that throws = every key failed. -Shape { param($Body) } -> the row, or $null (not in the check's scope); a
        shape that throws = that key failed. Never a missing record for a read that failed.
    #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$Keys, [Parameter(Mandatory)][string]$Prefix,
          [Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Shape)
    $rows = New-Object System.Collections.Generic.List[object]; $failed = New-Object System.Collections.Generic.List[string]
    $want = New-Object System.Collections.Generic.List[string]
    foreach ($k in @($Keys)) {
        if (-not $k -or -not $k.StartsWith($Prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $want.Add($k)
    }
    if ($want.Count -eq 0) { return @{ Rows = $rows.ToArray(); Failed = $failed.ToArray() } }
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($k in $want) { $ids.Add($k.Substring($Prefix.Length)) }
    $answers = $null
    # (the answers as they come -- an array of answers; one answer that came unrolled is made a list of one)
    try { $answers = & $Read $ids.ToArray(); if ($null -ne $answers -and $answers -isnot [array]) { $answers = , $answers } } catch { $answers = $null }
    for ($i = 0; $i -lt $want.Count; $i++) {
        $a = $null; if ($null -ne $answers -and $i -lt @($answers).Count) { $a = $answers[$i] }
        $st = ''; if ($null -ne $a) { $st = [string]$a.Status }
        if ($st -eq 'gone') { continue }
        if ($st -ne 'ok') { $failed.Add($want[$i]); continue }
        try { $row = & $Shape $a.Body; if ($null -ne $row) { $rows.Add($row) } } catch { $failed.Add($want[$i]) }
    }
    @{ Rows = $rows.ToArray(); Failed = $failed.ToArray() }
}

function Invoke-SIDataHealthGraphBatch {
    <#
        Graph GETs through JSON batching: -Urls (relative to v1.0, e.g. '/users/<id>?$select=...') -> one answer per url, same
        order: @{ Status = ok|gone|failed; Body; Error }. -BatchSize GETs per request (Graph's limit is 20). -Send
        { param($Requests) } -> the parsed batch answer (.responses); a throw = every request of that batch failed (the sender
        retries a refused batch itself). A request answered 429 / 5xx (or not answered) is asked again in the next round, up
        to -MaxAttempts rounds, after its Retry-After (else 5 s x the round). -Sleep: the pause (tests).
    #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$Urls, [Parameter(Mandatory)][scriptblock]$Send, [int]$BatchSize = 20,
          [int]$MaxAttempts = 3, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $n = @($Urls).Count
    $out = New-Object object[] $n
    if ($n -eq 0) { return , $out }
    if ($BatchSize -lt 1) { $BatchSize = 1 }; if ($BatchSize -gt 20) { $BatchSize = 20 }
    $todo = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt $n; $i++) { $todo.Add($i) }
    for ($attempt = 1; $attempt -le $MaxAttempts -and $todo.Count -gt 0; $attempt++) {
        $again = New-Object System.Collections.Generic.List[int]
        $wait = 0
        for ($o = 0; $o -lt $todo.Count; $o += $BatchSize) {
            $part = @($todo.GetRange($o, [Math]::Min($BatchSize, $todo.Count - $o)))
            $reqs = @(foreach ($i in $part) { [ordered]@{ id = [string]$i; method = 'GET'; url = [string]@($Urls)[$i] } })
            $resp = $null; $err = ''
            try { $resp = & $Send $reqs } catch { $err = (([string]$_.Exception.Message) -split "`n")[0].Trim() }
            if ($err) { foreach ($i in $part) { $out[$i] = @{ Status = 'failed'; Body = $null; Error = $err } }; continue }
            $byId = @{}
            foreach ($r in @($resp.responses)) { if ($null -ne $r -and $null -ne $r.id) { $byId[[string]$r.id] = $r } }
            foreach ($i in $part) {
                $r = $byId[[string]$i]
                $code = 0; if ($null -ne $r) { try { $code = [int]$r.status } catch { $code = 0 } }
                if ($code -ge 200 -and $code -lt 300) { $out[$i] = @{ Status = 'ok'; Body = $r.body; Error = '' }; continue }
                if ($code -eq 404) { $out[$i] = @{ Status = 'gone'; Body = $null; Error = '' }; continue }
                $why = $(if ($null -eq $r) { 'no answer in the batch' } else { 'HTTP {0}' -f $code })
                $out[$i] = @{ Status = 'failed'; Body = $null; Error = $why }
                if ($null -eq $r -or $code -eq 429 -or $code -ge 500) {
                    $again.Add($i)
                    $ra = $null
                    if ($null -ne $r -and $null -ne $r.headers) { foreach ($p in $r.headers.PSObject.Properties) { if ($p.Name -eq 'Retry-After') { $ra = $p.Value } } }
                    $wait = [Math]::Max($wait, (Get-SIDataHealthRetryAfter -Attempt $attempt -RetryAfter $ra))
                }
            }
        }
        $todo = $again
        if ($todo.Count -gt 0 -and $attempt -lt $MaxAttempts) { & $Sleep $wait }
    }
    , $out
}

function Send-SIDataHealthGraphBatch {
    <# The real batch transport: ONE POST to Graph's $batch endpoint carrying only GETs (read-only); a refused batch (429 /
       5xx) is tried 3 times, after its Retry-After (else 5 s then 10 s); any other failure throws. -ApiVersion beta: only
       for a property v1.0 does not have (a batch's urls are relative to its endpoint's version). #>
    param([Parameter(Mandatory)][object[]]$Requests, [Parameter(Mandatory)][string]$Token, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [ValidateSet('v1.0', 'beta')][string]$ApiVersion = 'v1.0')
    foreach ($q in $Requests) { if ([string]$q.method -ne 'GET') { throw 'the data health check sends only reads' } }
    $body = ConvertTo-Json -InputObject @{ requests = @($Requests) } -Depth 5 -Compress
    $h = @{ Authorization = ('Bearer ' + $Token) }
    for ($a = 1; $a -le 3; $a++) {
        try { return (Invoke-RestMethod -TimeoutSec 300 -Uri ('https://graph.microsoft.com/{0}/$batch' -f $ApiVersion) -Method Post -Headers $h -Body $body -ContentType 'application/json' -ErrorAction Stop) }
        catch {
            $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
            if ($a -lt 3 -and ($code -eq 429 -or $code -ge 500)) {
                $ra = $null; try { $ra = [int]$_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds } catch { $ra = $null }
                & $Sleep (Get-SIDataHealthRetryAfter -Attempt $a -RetryAfter $ra); continue
            }
            throw
        }
    }
}

function Get-SIDataHealthGetWorker {
    <# The real per-url GET of Invoke-SIDataHealthParallelGet (runs in its own runspace -- self-contained): 404 = gone; 429 /
       5xx tried -MaxAttempts times after the Retry-After (else 5 s x the try, capped at 60 s); anything else = failed. #>
    {
        param([string]$Url, [hashtable]$Headers, $State, [int]$MaxAttempts)
        for ($a = 1; $a -le $MaxAttempts; $a++) {
            try { return @{ Status = 'ok'; Body = (Invoke-RestMethod -TimeoutSec 300 -Uri $Url -Headers $Headers -ErrorAction Stop); Error = '' } }
            catch {
                $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
                if ($code -eq 404) { return @{ Status = 'gone'; Body = $null; Error = '' } }
                if ($a -lt $MaxAttempts -and ($code -eq 429 -or $code -ge 500)) {
                    $w = 5 * $a
                    try { $d = [int]$_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds; if ($d -gt 0) { $w = [Math]::Min(60, $d) } } catch { }
                    Start-Sleep -Seconds $w; continue
                }
                return @{ Status = 'failed'; Body = $null; Error = (([string]$_.Exception.Message) -split "`n")[0].Trim() }
            }
        }
    }
}

function Get-SIDataHealthArmPagesWorker {
    <# The Defender for Cloud assessments API read of ONE sampled resource for Invoke-SIDataHealthParallelGet (its own
       runspace -- self-contained), as Read-SIMdcArmPages + Get-SIMdcArmGetDefault read it: every page to its end
       (nextLink), each page waits at most 120 s and is tried -MaxAttempts times on no answer / 408 / 429 / 5xx (Retry-After,
       else 5 s x the try, capped at 60 s), the whole read stops after 2 minutes, a next page handed back twice stops it.
       ok = @{ Status = 'ok'; Body = the assessments }; anything else (a 404 too) = failed, with the reason. #>
    {
        param([string]$Url, [hashtable]$Headers, $State, [int]$MaxAttempts)
        $items = New-Object System.Collections.Generic.List[object]
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $start = [datetime]::UtcNow
        $next = $Url
        while ($next) {
            if (-not $seen.Add([string]$next)) { return @{ Status = 'failed'; Body = $null; Error = 'the same next page was handed back twice' } }
            if (([datetime]::UtcNow - $start).TotalMinutes -ge 2) { return @{ Status = 'failed'; Body = $null; Error = 'the read did not finish within 2 minute(s)' } }
            $page = $null
            for ($a = 1; $a -le $MaxAttempts; $a++) {
                try { $page = Invoke-RestMethod -Uri $next -Headers $Headers -TimeoutSec 120 -ErrorAction Stop; break }
                catch {
                    $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
                    if ($a -lt $MaxAttempts -and ($code -eq 0 -or $code -eq 408 -or $code -eq 429 -or $code -ge 500)) {
                        $w = 5 * $a
                        try { $d = [int]$_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds; if ($d -gt 0) { $w = [Math]::Min(60, $d) } } catch { }
                        Start-Sleep -Seconds $w; continue
                    }
                    $em = (([string]$_.Exception.Message) -split "`n")[0].Trim()
                    # 3.1.85: a 400 / 409 carries Azure's own answer (its error code) -- the caller tells "Defender for Cloud is
                    # not used on that subscription" (Test-SIMdcNotUsed) from a real fault by it
                    if ($code -eq 400 -or $code -eq 409) {
                        $ed = ''; try { if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $ed = ([string]$_.ErrorDetails.Message -replace '\s+', ' ').Trim() } } catch { $ed = '' }
                        $em = '{0} HTTP Status: {1} Response: {2}' -f $em, $code, $ed
                    }
                    return @{ Status = 'failed'; Body = $null; Error = $em }
                }
            }
            if ($null -eq $page) { return @{ Status = 'failed'; Body = $null; Error = 'no answer' } }
            foreach ($v in @($page.value)) { if ($null -ne $v) { $items.Add($v) } }
            $next = [string]$page.nextLink
            if ($next) {
                # only https at the host that was asked gets the sign-in (written out: this runs in its own runspace, without Test-SINextPage)
                $nu = $null; $azure = '(?i)\A([a-z0-9-]+\.)*management\.azure\.com\z'   # a region of Azure is Azure
                if (-not [Uri]::TryCreate($next, [UriKind]::Absolute, [ref]$nu) -or $nu.Scheme -ne 'https' -or $nu.UserInfo -or ($nu.Host -ne ([Uri]$Url).Host -and -not ($nu.Host -match $azure -and ([Uri]$Url).Host -match $azure))) {
                    return @{ Status = 'failed'; Body = $null; Error = 'the list could not be read whole: its next part is at another address, and the sign-in goes only to the one that was asked' }
                }
            }
        }
        @{ Status = 'ok'; Body = $items.ToArray(); Error = '' }
    }
}

function Invoke-SIDataHealthParallelGet {
    <#
        GETs a few at a time: -Urls -> one answer per url, same order (@{ Status = ok|gone|failed; Body; Error }). At most
        -Throttle at once (default 4; safe because the sample is fixed at -SampleSize and a 429 waits for its Retry-After). -Worker { param($Url, $Headers,
        $State, $MaxAttempts) } runs each url in its own runspace (default Get-SIDataHealthGetWorker; tests give their own,
        with a thread-safe -State). A worker that throws = that url failed.
    #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$Urls, [hashtable]$Headers = @{}, [int]$Throttle = 4, [scriptblock]$Worker,
          $State = $null, [int]$MaxAttempts = 3)
    $n = @($Urls).Count
    $out = New-Object object[] $n
    if ($n -eq 0) { return , $out }
    if (-not $Worker) { $Worker = Get-SIDataHealthGetWorker }
    if ($Throttle -lt 1) { $Throttle = 1 }
    $text = $Worker.ToString()
    $pool = $null
    $jobs = New-Object System.Collections.Generic.List[object]
    try {
        $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min($Throttle, $n))
        $pool.Open()
        for ($i = 0; $i -lt $n; $i++) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            $null = $ps.AddScript($text).AddArgument([string]@($Urls)[$i]).AddArgument($Headers).AddArgument($State).AddArgument($MaxAttempts)
            $jobs.Add([pscustomobject]@{ I = $i; Ps = $ps; Handle = $ps.BeginInvoke() })
        }
        foreach ($j in $jobs) {
            $ans = $null
            try {
                $res = $j.Ps.EndInvoke($j.Handle)
                if ($res -and $res.Count -gt 0) { $ans = $res[$res.Count - 1] }
                # (.PSObject.BaseObject -- a plain hashtable's .BaseObject would be a KEY lookup: $null)
                if ($null -ne $ans) { $ans = $ans.PSObject.BaseObject }
                if ($null -eq $ans -or $ans -isnot [System.Collections.IDictionary]) { $ans = @{ Status = 'failed'; Body = $null; Error = 'no answer' } }
            } catch { $ans = @{ Status = 'failed'; Body = $null; Error = (([string]$_.Exception.Message) -split "`n")[0].Trim() } }
            $out[$j.I] = $ans
        }
    } finally {
        foreach ($j in $jobs) { try { $j.Ps.Dispose() } catch { } }
        if ($null -ne $pool) { try { $pool.Close(); $pool.Dispose() } catch { } }
    }
    , $out
}
