#Requires -Version 5.1
<#
    SecurityInsight -- RETRY-AFTER ON INVARDIA'S UPDATE CALLS (framework rule agreed with Invardia 2026-12-04, for every product:
    while invardia.com deploys, /api/updates/* can answer 503 with Retry-After: 30).

    THE ONE RULE, used by every invardia.com update call SecurityInsight makes:
      * 503 and 429 are asked again: wait the Retry-After header's seconds (up to 120 s) -- delay-seconds, or an HTTP-date
        read as the seconds from now (both RFC 9110 forms, precise 2026-12-04); 30 s when the header is missing, 0, or a date
        now or past; at most 3 attempts in all (a caller may ask for fewer: -MaxAttempts 1 = never asked again);
      * a Retry-After ABOVE 120 s, or one that cannot be read (not digits, not an HTTP-date), is not waited for: the answer
        comes back at once and the check is given up -- never a guessed default; the next SCHEDULED check asks again (no
        wait is stored that could skip or delay it: round 2 of 3.1.83);
      * every other answer -- 2xx (204 and 304 too), any other 4xx, 5xx other than 503, and no answer at all (status 0, or a
        call that throws) -- comes back from the FIRST attempt, exactly as before;
      * after the last attempt the LAST answer comes back unchanged, so each caller gives up exactly as it did before
        (the same reason text, the same status).
    WHICH CALLS: framework UPDATE-RETRY-AFTER-1 (scope clarified 2026-12-04) covers every Invardia update / keys / signal /
    community / licence / install-package call. A 503 / 429 is an answer to a request that was NOT served, so asking again
    cannot double anything: the manifest pull is a POST but a read; the licence knock (POST /api/licence-requests) returns
    the same request on a repeat knock (with a new pull token, which replaces the old); the licence pull
    (POST /api/licence-requests/pull) is a read of that request. Each caller listed below goes through it.

    The callers: Request-SIInvardiaManifest (engine/_shared/SI-InvardiaUpdate.ps1, POST .../manifest; the pipeline runner's
    wake-up asks it with -MaxAttempts 1); the Community manifest GET (container/updater/_shared/SI-UpdaterCommunity.ps1); the
    update-now head call and signal GET of the heartbeat (engine/_shared/SI-UpdateNowSignal.ps1) and of the forced-update
    check (container/updater/_shared/SI-UpdaterForce.ps1); the launcher's release-of-the-ring GET
    (setup/Install-SecurityInsight.Launcher.ps1); the Community publisher's read-back (setup/Publish-SICommunityRelease.ps1);
    the licence knock and pull (engine/_shared/SI-LicenceRequest.ps1 Invoke-SILicenceRequest, and the updater's edition
    request container/updater/_shared/SI-UpdaterLicencePull.ps1).

    PURE apart from the wait, and the wait is injected (-Sleep), so a test never sleeps. The values are LITERALS inside each
    function (no $script: state): these functions are loaded by one script and called from another's scope. PS 5.1 and 7.
#>

function ConvertFrom-SIInvardiaHttpDate {
    <# PURE. An RFC 9110 HTTP-date (section 5.6.7) -> its UTC [datetime], or $null when it is not one. All three forms a
       recipient must accept: the IMF-fixdate (Sun, 06 Nov 1994 08:49:37 GMT -- what senders send), the obsolete RFC 850 form
       (Sunday, 06-Nov-94 08:49:37 GMT) and asctime (Sun Nov  6 08:49:37 1994). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = ("$Text".Trim()) -replace '\s+', ' '
    if (-not $t) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $st = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $d = [datetime]::MinValue
    foreach ($f in @("ddd, dd MMM yyyy HH:mm:ss 'GMT'", "dddd, dd-MMM-yy HH:mm:ss 'GMT'", 'ddd MMM d HH:mm:ss yyyy')) {
        if ([datetime]::TryParseExact($t, $f, $inv, $st, [ref]$d)) { return [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }
    }
    $null
}

function Get-SIInvardiaRetryAfterSeconds {
    <# PURE. A Retry-After value (the header text, a number, a TimeSpan, a date, .NET's RetryConditionHeaderValue, or nothing)
       -> its whole seconds (a number of any length; never more than [int]::MaxValue). Both RFC 9110 forms are read
       (UPDATE-RETRY-AFTER-1, precise 2026-12-04): delay-seconds, or an HTTP-date (IMF-fixdate, also RFC 850 / asctime)
       converted to the seconds from -NowUtc. -1 = no usable wait: missing / empty, 0, or a date now or in the past (the
       30 s floor applies). -2 = UNPARSABLE (not digits and not an HTTP-date, a negative number included): the check is
       given up at once -- never a guessed default. #>
    param([AllowNull()]$RetryAfter, [datetime]$NowUtc = [datetime]::UtcNow)
    $v = $RetryAfter
    if ($null -eq $v) { return -1 }
    if ($v -is [System.Array]) { if ($v.Count -lt 1) { return -1 }; $v = $v[0]; if ($null -eq $v) { return -1 } }
    $now = $NowUtc.ToUniversalTime()
    $sec = -1.0
    if ($v -is [TimeSpan]) { $sec = $v.TotalSeconds }
    elseif ($v -is [DateTime] -or $v -is [DateTimeOffset]) { $sec = ($(if ($v -is [DateTimeOffset]) { $v.UtcDateTime } else { $v.ToUniversalTime() }) - $now).TotalSeconds }
    elseif ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal] -or $v -is [single] -or $v -is [int16] -or $v -is [byte]) { $sec = [double]$v }
    elseif ($v -is [datetime]) { $sec = ($v.ToUniversalTime() - $now).TotalSeconds }
    elseif ($v -is [DateTimeOffset]) { $sec = ($v.UtcDateTime - $now).TotalSeconds }
    elseif ($v.GetType().FullName -eq 'System.Net.Http.Headers.RetryConditionHeaderValue') {
        if ($null -ne $v.Delta) { $sec = $v.Delta.TotalSeconds }
        # (PowerShell unwraps the Nullable: .Date IS the DateTimeOffset -- never .Date.Value)
        elseif ($null -ne $v.Date) { $sec = (([DateTimeOffset]$v.Date).UtcDateTime - $now).TotalSeconds }
        else { return -2 }
    } else {
        $t = "$v".Trim()
        if (-not $t) { return -1 }
        if ($t -match '^\d+$') { $sec = [double]$t }
        else {
            $d = ConvertFrom-SIInvardiaHttpDate -Text $t
            if ($null -eq $d) { return -2 }
            $sec = ($d - $now).TotalSeconds
        }
    }
    if ($sec -le 0) { return -1 }
    [int][Math]::Min([double][int]::MaxValue, [Math]::Ceiling($sec))
}

function ConvertTo-SIInvardiaRetryWait {
    <# PURE. A Retry-After value -> the seconds one wait of the rule lasts: its whole seconds clamped to 120; 30 when it is
       missing, 0 (0 waits 30 s, never a tight loop) or a date now / past. Whether a value above 120, or an unreadable one,
       is waited for at all is Get-SIInvardiaRetryStep's: it is not (the check is given up). #>
    param([AllowNull()]$RetryAfter)
    $s = Get-SIInvardiaRetryAfterSeconds -RetryAfter $RetryAfter
    if ($s -lt 1) { return 30 }
    [int][Math]::Min(120, $s)
}

function Get-SIInvardiaRetryAfterValue {
    <# PURE. The Retry-After an answer carries (hashtable or object): RetryAfterHeader (the header as sent), else RetryAfter /
       retryAfter, else Headers['Retry-After']; $null when it carries none. #>
    param([AllowNull()]$Answer)
    if ($null -eq $Answer) { return $null }
    $get = { param($o, $n)
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { foreach ($k in @($o.Keys)) { if ("$k" -ieq $n) { return $o[$k] } }; return $null }
        $p = $o.PSObject.Properties[$n]; if ($p) { $p.Value } else { $null } }
    foreach ($n in 'RetryAfterHeader', 'RetryAfter') {
        $x = & $get $Answer $n
        if ($null -ne $x -and "$x".Trim()) { return $x }
    }
    $h = & $get $Answer 'Headers'
    if ($null -ne $h) { $x = & $get $h 'Retry-After'; if ($null -ne $x -and "$x".Trim()) { return $x } }
    $null
}

function Get-SIInvardiaRetryStep {
    <# PURE. THE RULE. -Status of attempt -Attempt (1 = the first) and its -RetryAfter -> the seconds to wait before asking
       again, or -1 = no further attempt (return this answer as it is): not a 503 / 429, the last of -MaxAttempts (default 3),
       or a Retry-After above 120 s (the caller's own next check applies). #>
    param([int]$Status, [AllowNull()]$RetryAfter, [int]$Attempt = 1, [ValidateRange(1, 3)][int]$MaxAttempts = 3)
    if ($Status -ne 503 -and $Status -ne 429) { return -1 }
    if ($Attempt -ge $MaxAttempts) { return -1 }
    $raSec = Get-SIInvardiaRetryAfterSeconds -RetryAfter $RetryAfter
    # above 120 s, or a Retry-After that cannot be read: this check is given up at once (never a guessed default)
    if ($raSec -gt 120 -or $raSec -eq -2) { return -1 }
    ConvertTo-SIInvardiaRetryWait -RetryAfter $RetryAfter
}

function Get-SIInvardiaAnswerStatus {
    <# PURE. The HTTP status of an answer: Status / status / StatusCode; 0 when it carries none. #>
    param([AllowNull()]$Answer)
    if ($null -eq $Answer) { return 0 }
    foreach ($n in 'Status', 'StatusCode') {
        $x = $null
        if ($Answer -is [System.Collections.IDictionary]) { foreach ($k in @($Answer.Keys)) { if ("$k" -ieq $n) { $x = $Answer[$k]; break } } }
        else { $p = $Answer.PSObject.Properties[$n]; if ($p) { $x = $p.Value } }
        if ($null -ne $x) { try { return [int]$x } catch { return 0 } }
    }
    0
}

function Get-SIInvardiaRetryAfterHeader {
    <# The Retry-After header of an HTTP response as sent ('' when none): Windows PowerShell's WebResponse, or PowerShell 7's /
       HttpClient's HttpResponseMessage. Never throws. #>
    param([AllowNull()]$Response)
    try {
        if ($null -eq $Response) { return '' }
        if ($Response -is [System.Net.WebResponse]) { return [string]$Response.Headers['Retry-After'] }
        if ($Response.PSObject.Properties['Headers'] -and $Response.Headers -and $Response.Headers.PSObject.Properties['RetryAfter'] -and $null -ne $Response.Headers.RetryAfter) {
            $ra = $Response.Headers.RetryAfter
            if ($null -ne $ra.Delta) { return [string][int][Math]::Ceiling($ra.Delta.TotalSeconds) }
            return [string]$ra
        }
    } catch { }
    ''
}

function Invoke-SIInvardiaRetry {
    <#
        Runs -Call (an Invardia update / licence call of the list above; it returns an answer with Status, and RetryAfter / RetryAfterHeader /
        Headers['Retry-After'] when it has one) under THE RULE above, and returns the answer to give up on or use -- the first
        one the rule does not ask again for, or the last attempt's. A -Call that throws (no answer) is not asked again: the
        throw goes to the caller as before. -Sleep { param($Seconds) } waits (default Start-Sleep; tests pass their own).
        -OnWait { param($Status, $Seconds, $Attempt) } is told before each wait (a log line; never required).
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [AllowNull()][scriptblock]$Sleep, [AllowNull()][scriptblock]$OnWait,
          # the attempts in all (1-3; 1 = asked once, never again -- a caller that must not wait)
          [ValidateRange(1, 3)][int]$MaxAttempts = 3)
    $__siRtSleep = if ($Sleep) { $Sleep } else { { param($s) Start-Sleep -Seconds $s } }
    $__siRtAttempt = 0
    while ($true) {
        $__siRtAttempt++
        $__siRtAnswer = & $Call
        $__siRtStatus = Get-SIInvardiaAnswerStatus -Answer $__siRtAnswer
        $__siRtWait = Get-SIInvardiaRetryStep -Status $__siRtStatus -RetryAfter (Get-SIInvardiaRetryAfterValue -Answer $__siRtAnswer) -Attempt $__siRtAttempt -MaxAttempts $MaxAttempts
        if ($__siRtWait -lt 0) { return $__siRtAnswer }
        if ($OnWait) { try { & $OnWait $__siRtStatus $__siRtWait $__siRtAttempt } catch { } }
        & $__siRtSleep $__siRtWait
    }
}
