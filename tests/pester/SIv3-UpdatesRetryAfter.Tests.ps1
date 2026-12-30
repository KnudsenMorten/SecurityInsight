#Requires -Version 5.1
<#
    RETRY-AFTER ON INVARDIA'S UPDATE CALLS (framework rule agreed with Invardia 2026-12-04, every product: while invardia.com
    deploys, /api/updates/* can answer 503 with Retry-After: 30). engine/_shared/SI-InvardiaRetry.ps1 holds the ONE rule:
      * 503 and 429 are asked again after the Retry-After seconds (up to 120 s) -- delay-seconds or an HTTP-date read as the
        seconds from now (both RFC 9110 forms); 30 s when the header is missing, 0 or a date now / past; at most 3 attempts
        in all (-MaxAttempts: fewer); an UNREADABLE Retry-After gives the check up at once (never a guessed default);
        then the LAST answer goes back unchanged, so every caller gives up exactly as before (the same reason text and status);
      * a Retry-After ABOVE 120 s is not waited for: the answer goes back at once (the caller's nextTryUtc / next check);
      * 2xx (204 too), any other 4xx, 500 and no answer (status 0, or a throw) are never asked again.
      * the pipeline runner's wake-up asks with -MaxAttempts 1; a head call still busy after its attempts means no signal ask
        in that tick; a Community release must carry SI-InvardiaRetry.ps1 only when its own update client loads it.
    What these tests keep true:
      * the rule itself, with a fake -Http and an injected sleep (no test ever waits);
      * each caller goes through it, by behaviour (a fake answer sequence) AND by wiring (the AST: the call to Invardia sits
        inside an Invoke-SIInvardiaRetry -Call block, with the sleep seam passed): the manifest pull (Request-SIInvardiaManifest),
        the updater's Community GET (Request-SIUpdaterCommunityCode), the heartbeat's head call + signal GET
        (Invoke-SIUpdateNowCheck), the forced-update check's signal GET (Read-SIUpdaterForceSignal), the launcher's release
        GET (its own suite, SIv3-InstallLauncher, runs it end to end), the Community publisher's ring read-back
        (Read-SICommunityRingEntry); and (UPDATE-RETRY-AFTER-1 scope 2026-12-04, SI 3.1.81) the licence knock and pull
        (the licence request cycle in SI-LicenceRequest.ps1) and the updater's edition request (Invoke-SIUpdaterLicencePull);
      * the two dead helpers: the retired VM client's manifest GET is gone; Invardia's byte-identical verifier keeps its pull
        (pinned by SIv3-InstallIdS16) and SecurityInsight never calls it;
      * the files that load the rule carry it wherever they go (the launcher's embedded files, the vendor job image, the
        files a Community release must carry);
      * no OTHER shipped file names an /api/updates/ address -- a new caller must be added here (and wrapped) first.
    FULLY OFFLINE. Script-scope stubs only.
#>

BeforeDiscovery { . (Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))) 'engine\_shared\SI-ProParts.ps1') }   # PUB-6: the vendor tools' names (a -ForEach below) through the ONE seam

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:TestKey = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'   # never a real install key
    . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1')   # PUB-6: the vendor tools' names through the ONE seam
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaUpdate.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterCommunity.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-LicenceRequest.ps1')

    # A fake Invardia: answers in order (the last one repeats), every call and every wait recorded.
    function script:New-RtFake([object[]]$Answers) {
        $f = [pscustomobject]@{ Calls = (New-Object System.Collections.Generic.List[object]); Waits = (New-Object System.Collections.Generic.List[int]); Answers = $Answers }
        $f | Add-Member -NotePropertyName Http -NotePropertyValue ({
            $f.Calls.Add(@($args))
            $i = [Math]::Min($f.Calls.Count, $f.Answers.Count) - 1
            $a = $f.Answers[$i]
            if ($a -is [string] -and $a -eq 'throw') { throw 'no route to host' }
            $a }.GetNewClosure())
        $f | Add-Member -NotePropertyName Sleep -NotePropertyValue ({ param($s) $f.Waits.Add([int]$s) }.GetNewClosure())
        $f
    }
    function script:A([int]$Status, $RetryAfter = $null, [string]$Body = '') {
        $o = [ordered]@{ Status = $Status; Body = $Body; Error = $(if ($Status -eq 0) { 'no route to host' } else { '' }) }
        if ($null -ne $RetryAfter) { $o.RetryAfterHeader = $RetryAfter }
        [pscustomobject]$o
    }
}

Describe 'the rule: 503 / 429 asked again after Retry-After, at most 3 attempts (Invoke-SIInvardiaRetry)' -Tag 'none' {
    It '503 with Retry-After: 5, then 200 -> one wait of 5 s, the 200 is used' {
        $f = New-RtFake @((A 503 '5'), (A 200 $null '{"ok":1}'))
        $r = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $r.Status | Should -Be 200; $r.Body | Should -Be '{"ok":1}'
        $f.Calls.Count | Should -Be 2
        @($f.Waits) | Should -Be @(5)
    }
    It '503 three times -> three attempts, two waits, and the third answer comes back unchanged (the caller gives up as before)' {
        $last = A 503 '5' 'the third'
        $f = New-RtFake @((A 503 '5'), (A 503 '5'), $last)
        $r = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Calls.Count | Should -Be 3
        @($f.Waits) | Should -Be @(5, 5)
        [object]::ReferenceEquals($r, $last) | Should -BeTrue -Because 'the last answer, as it came'
    }
    It '503 without a Retry-After header -> 30 s' {
        $f = New-RtFake @((A 503), (A 204))
        (Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep).Status | Should -Be 204
        @($f.Waits) | Should -Be @(30)
    }
    It 'Retry-After: <RA> on a <Status> -> ABOVE the 120 s cap: the answer back at once, never asked again (the caller''s next check applies)' -ForEach @(
        @{ Status = 503; RA = '999' }; @{ Status = 429; RA = '121' }; @{ Status = 429; RA = '7200' }; @{ Status = 503; RA = '99999999999999999999' }
    ) {
        $first = A $Status $RA
        $f = New-RtFake @($first, (A 200))
        $r = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
        [object]::ReferenceEquals($r, $first) | Should -BeTrue
    }
    It 'Retry-After: 120 (the cap itself) -> one wait of 120 s; a number of any length is read and clamped' {
        $f = New-RtFake @((A 503 '120'), (A 200))
        $null = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        @($f.Waits) | Should -Be @(120)
        ConvertTo-SIInvardiaRetryWait -RetryAfter '99999999999999999999' | Should -Be 120
        Get-SIInvardiaRetryAfterSeconds -RetryAfter '99999999999999999999' | Should -Be ([int]::MaxValue)
        Get-SIInvardiaRetryAfterSeconds -RetryAfter '0' | Should -Be -1 -Because '0 is no usable value: 30 s'
        ConvertTo-SIInvardiaRetryWait -RetryAfter '0' | Should -Be 30
    }
    It '-MaxAttempts 1: a 503 / 429 is asked once, never waited for; -MaxAttempts 2: one wait' {
        $f = New-RtFake @((A 503 '5'), (A 200))
        (Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep -MaxAttempts 1).Status | Should -Be 503
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
        $g = New-RtFake @((A 429 '5'))
        (Invoke-SIInvardiaRetry -Call { & $g.Http } -Sleep $g.Sleep -MaxAttempts 2).Status | Should -Be 429
        $g.Calls.Count | Should -Be 2; @($g.Waits) | Should -Be @(5)
    }
    It 'UPDATE-RETRY-AFTER-1 (3.1.82): BOTH RFC 9110 forms -- seconds, an IMF-fixdate 60 s ahead waits ~60 s; 10 min ahead and garbage GIVE UP (never a guessed 30 s)' {
        # red on 3.1.81: every HTTP-date was a guessed 30 s
        $now = [datetime]::SpecifyKind([datetime]'2026-12-05T10:00:00', [DateTimeKind]::Utc)
        Get-SIInvardiaRetryAfterSeconds -RetryAfter '45' -NowUtc $now | Should -Be 45
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Sat, 05 Dec 2026 10:01:00 GMT' -NowUtc $now | Should -Be 60
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Saturday, 05-Dec-26 10:01:00 GMT' -NowUtc $now | Should -Be 60 -Because 'the obsolete RFC 850 form'
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Sat Dec  5 10:01:00 2026' -NowUtc $now | Should -Be 60 -Because 'asctime'
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Sat, 05 Dec 2026 09:00:00 GMT' -NowUtc $now | Should -Be -1 -Because 'a date already past (3.1.82 review, as PIM): the 30-second default, never a tight loop'
        ConvertTo-SIInvardiaRetryWait -RetryAfter 'Sat, 05 Dec 2020 09:00:00 GMT' | Should -Be 30
        Get-SIInvardiaRetryStep -Status 503 -RetryAfter 'Sat, 05 Dec 2020 09:00:00 GMT' -Attempt 1 | Should -Be 30
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'soon-ish' -NowUtc $now | Should -Be -2
        # through the rule, against the real clock: 60 s ahead = one wait of about 60 s
        $f = New-RtFake @((A 503 ([datetime]::UtcNow.AddSeconds(60).ToString('r'))), (A 200))
        $null = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Waits.Count | Should -Be 1
        [int]$f.Waits[0] | Should -BeGreaterOrEqual 55
        [int]$f.Waits[0] | Should -BeLessOrEqual 61
        # 10 minutes ahead: above 120 s -- given up at once, never waited for
        $first = A 503 ([datetime]::UtcNow.AddMinutes(10).ToString('r'))
        $g = New-RtFake @($first, (A 200))
        $r = Invoke-SIInvardiaRetry -Call { & $g.Http } -Sleep $g.Sleep
        $g.Calls.Count | Should -Be 1; $g.Waits.Count | Should -Be 0
        [object]::ReferenceEquals($r, $first) | Should -BeTrue
        # garbage: unparsable -- given up at once (the answer back as it came), never a guessed default
        $bad = A 429 'Wed, 99 Foo 2026 25:61:00 GMT'
        $h = New-RtFake @($bad, (A 200))
        $r = Invoke-SIInvardiaRetry -Call { & $h.Http } -Sleep $h.Sleep
        $h.Calls.Count | Should -Be 1; $h.Waits.Count | Should -Be 0
        [object]::ReferenceEquals($r, $bad) | Should -BeTrue
        Get-SIInvardiaRetryStep -Status 503 -RetryAfter 'garbage' | Should -Be -1
    }
    It 'Retry-After as an HTTP-date (UPDATE-RETRY-AFTER-1 precise: both RFC 9110 forms) -> the seconds from now; past = 30 s; over 120 s = given up at once' {
        $n = [datetime]::SpecifyKind([datetime]'2026-12-06T10:00:00', 'Utc')
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Sun, 06 Dec 2026 10:01:00 GMT' -NowUtc $n | Should -Be 60
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Sunday, 06-Dec-26 10:00:45 GMT' -NowUtc $n | Should -Be 45 -Because 'RFC 850 is read too'
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Sun Dec  6 10:00:20 2026' -NowUtc $n | Should -Be 20 -Because 'asctime is read too'
        Get-SIInvardiaRetryAfterSeconds -RetryAfter 'Wed, 21 Oct 2026 07:28:00 GMT' -NowUtc $n | Should -Be -1 -Because 'a past date: no usable wait (30 s)'
        # through the loop with the real clock: a date ~60 s ahead waits ~60 s; one past waits 30 s; one 2 hours ahead is not waited for
        $f = New-RtFake @((A 503 ([datetime]::UtcNow.AddSeconds(61).ToString('r'))), (A 200))
        $null = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Waits.Count | Should -Be 1; $f.Waits[0] | Should -BeIn (55..61)
        $g = New-RtFake @((A 503 'Wed, 21 Oct 2026 07:28:00 GMT'), (A 200))
        $null = Invoke-SIInvardiaRetry -Call { & $g.Http } -Sleep $g.Sleep
        @($g.Waits) | Should -Be @(30)
        $h = New-RtFake @((A 429 ([datetime]::UtcNow.AddHours(2).ToString('r'))), (A 200))
        (Invoke-SIInvardiaRetry -Call { & $h.Http } -Sleep $h.Sleep).Status | Should -Be 429
        $h.Calls.Count | Should -Be 1; $h.Waits.Count | Should -Be 0
    }
    It 'an UNREADABLE Retry-After (<Hdr>) on a <Status> -> given up AT ONCE: one call, no wait, never a guessed 30 s' -ForEach @(
        @{ Status = 503; Hdr = 'soon' }; @{ Status = 429; Hdr = '-5' }; @{ Status = 503; Hdr = '1.5' }; @{ Status = 429; Hdr = 'Sun, 32 Dec 2026 10:00:00 GMT' }
    ) {
        $first = A $Status $Hdr
        $f = New-RtFake @($first, (A 200))
        $r = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
        [object]::ReferenceEquals($r, $first) | Should -BeTrue
        Get-SIInvardiaRetryAfterSeconds -RetryAfter $Hdr | Should -Be -2
        Get-SIInvardiaRetryStep -Status $Status -RetryAfter $Hdr -Attempt 1 | Should -Be -1
    }
    It 'NO Retry-After header on a <Status> -> 30 s and 3 attempts in all (the header is missing, not unreadable)' -ForEach @(@{ Status = 503 }, @{ Status = 429 }) {
        $f = New-RtFake @((A $Status), (A $Status), (A $Status), (A 200))
        $r = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(30, 30)
        $r.Status | Should -Be $Status
        foreach ($none in @($null, '', '   ', 0)) { Get-SIInvardiaRetryAfterSeconds -RetryAfter $none | Should -Be -1 }
    }
    It '429 -> the same as 503 (<Why>)' -ForEach @(
        @{ Why = 'Retry-After 7, then 200'; Seq = @(@(429, '7'), @(200, $null)); Calls = 2; Waits = @(7) }
        @{ Why = 'three times, no header'; Seq = @(@(429, $null), @(429, $null), @(429, $null)); Calls = 3; Waits = @(30, 30) }
        @{ Why = 'a 429 then a 503 then a 200'; Seq = @(@(429, '2'), @(503, '3'), @(200, $null)); Calls = 3; Waits = @(2, 3) }
    ) {
        $f = New-RtFake @($Seq | ForEach-Object { A $_[0] $_[1] })
        $null = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Calls.Count | Should -Be $Calls
        @($f.Waits) | Should -Be $Waits
    }
    It '<Status> -> no retry, the answer as it came (one call, no wait)' -ForEach @(
        @{ Status = 500 }; @{ Status = 404 }; @{ Status = 0 }; @{ Status = 200 }; @{ Status = 204 }; @{ Status = 304 }; @{ Status = 401 }; @{ Status = 403 }; @{ Status = 422 }; @{ Status = 502 }
    ) {
        $first = A $Status '5'
        $f = New-RtFake @($first, (A 200))
        $r = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        $f.Calls.Count | Should -Be 1
        $f.Waits.Count | Should -Be 0
        [object]::ReferenceEquals($r, $first) | Should -BeTrue
    }
    It 'no answer at all (the call throws) -> not asked again: the throw goes to the caller as before' {
        $f = New-RtFake @('throw', (A 200))
        { Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep } | Should -Throw '*no route to host*'
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
    }
    It 'the header in every shape the callers hand it: <Why> -> <Want> s' -ForEach @(
        @{ Why = 'RetryAfterHeader text'; Ans = [pscustomobject]@{ Status = 503; RetryAfterHeader = '12' }; Want = 12 }
        @{ Why = 'Headers[Retry-After] (any case)'; Ans = @{ status = 503; headers = @{ 'retry-after' = '9' } }; Want = 9 }
        @{ Why = 'RetryAfter as a number'; Ans = [pscustomobject]@{ Status = 429; RetryAfter = 45 }; Want = 45 }
        @{ Why = 'RetryAfter 0 = none (the HTTP layer''s "absent")'; Ans = [pscustomobject]@{ Status = 503; RetryAfter = 0 }; Want = 30 }
        @{ Why = 'a TimeSpan'; Ans = [pscustomobject]@{ Status = 503; RetryAfter = [TimeSpan]::FromSeconds(61.2) }; Want = 62 }
        @{ Why = 'not a number nor an HTTP-date: given up (UPDATE-RETRY-AFTER-1)'; Ans = [pscustomobject]@{ Status = 503; RetryAfterHeader = 'soon' }; Want = -1 }
        @{ Why = 'a negative number: unparsable, given up'; Ans = [pscustomobject]@{ Status = 503; RetryAfterHeader = '-5' }; Want = -1 }
        @{ Why = 'StatusCode instead of Status'; Ans = [pscustomobject]@{ StatusCode = 503; RetryAfterHeader = '4' }; Want = 4 }
    ) {
        $f = New-RtFake @($Ans, (A 200))
        $null = Invoke-SIInvardiaRetry -Call { & $f.Http } -Sleep $f.Sleep
        if ($Want -eq -1) { $f.Waits.Count | Should -Be 0; $f.Calls.Count | Should -Be 1 } else { @($f.Waits) | Should -Be @($Want) }
    }
    It '.NET''s RetryConditionHeaderValue (HttpClient): seconds are used, a date is read as the seconds from now' {
        Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
        ConvertTo-SIInvardiaRetryWait -RetryAfter ([System.Net.Http.Headers.RetryConditionHeaderValue]::new([TimeSpan]::FromSeconds(17))) | Should -Be 17
        ConvertTo-SIInvardiaRetryWait -RetryAfter ([System.Net.Http.Headers.RetryConditionHeaderValue]::new([DateTimeOffset]::UtcNow.AddMinutes(1))) | Should -BeIn (55..61)
        $m = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::ServiceUnavailable)
        $m.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([TimeSpan]::FromSeconds(30))
        Get-SIInvardiaRetryAfterHeader $m | Should -Be '30'
        Get-SIInvardiaRetryAfterHeader ([System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::ServiceUnavailable)) | Should -Be ''
        Get-SIInvardiaRetryAfterHeader $null | Should -Be ''
    }
    It 'the step is PURE: status + Retry-After + attempt -> seconds, or -1 = stop' {
        Get-SIInvardiaRetryStep -Status 503 -RetryAfter '5' -Attempt 1 | Should -Be 5
        Get-SIInvardiaRetryStep -Status 503 -RetryAfter '5' -Attempt 2 | Should -Be 5
        Get-SIInvardiaRetryStep -Status 503 -RetryAfter '5' -Attempt 3 | Should -Be -1 -Because 'at most 3 attempts in all'
        Get-SIInvardiaRetryStep -Status 429 -RetryAfter $null -Attempt 1 | Should -Be 30
        Get-SIInvardiaRetryStep -Status 429 -RetryAfter '121' -Attempt 1 | Should -Be -1 -Because 'above 120 s: not waited for'
        Get-SIInvardiaRetryStep -Status 503 -RetryAfter '5' -Attempt 1 -MaxAttempts 1 | Should -Be -1
        foreach ($s in 0, 200, 204, 304, 400, 401, 403, 404, 410, 422, 500, 502, 504) { Get-SIInvardiaRetryStep -Status $s -RetryAfter '5' -Attempt 1 | Should -Be -1 -Because "$s is never asked again" }
    }
    It 'the default wait is a real Start-Sleep (only when no -Sleep is given)' {
        Mock Start-Sleep { }
        $f = New-RtFake @((A 503 '3'), (A 200))
        $null = Invoke-SIInvardiaRetry -Call { & $f.Http }
        Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 3 }
    }
}

Describe 'every caller goes through the rule (behaviour, with a fake Invardia)' {
    It 'the manifest pull (Request-SIInvardiaManifest, POST .../manifest -- a READ): 503 / Retry-After 5 then 200 -> one wait, the 200 decides' {
        $f = New-RtFake @((A 503 '5'), (A 200 $null 'not json'))
        $seams = @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('a trusted key') } }
        $r = Request-SIInvardiaManifest -Kind code -Seams $seams -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId ''
        $f.Calls.Count | Should -Be 2; @($f.Waits) | Should -Be @(5)
        $r.StatusCode | Should -Be 200; $r.Reason | Should -Be 'the answer is not JSON'
        $f.Calls[0][0] | Should -Be 'https://invardia.test/api/updates/securityinsight/manifest'
        $f.Calls[1][1] | Should -BeExactly $f.Calls[0][1] -Because 'the same request, asked again'
    }
    It 'the manifest pull: 503 three times -> three asks, then exactly today''s result (network, 503, the same reason)' {
        $f = New-RtFake @((A 503), (A 503), (A 503))
        $r = Request-SIInvardiaManifest -Kind code -Seams @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('k') } } -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId ''
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(30, 30)
        $r.Action | Should -Be 'network'; $r.StatusCode | Should -Be 503
        $r.Reason | Should -BeExactly 'Invardia answered 503 -- tried again on a later run'
    }
    It 'the manifest pull: 429 with Retry-After 7200 (above 120 s) -> asked ONCE, waiting with 7200, as before (nextTryUtc)' {
        $f = New-RtFake @([pscustomobject]@{ Status = 429; Body = ''; RetryAfter = 7200; Error = '' })
        $r = Request-SIInvardiaManifest -Kind code -Seams @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('k') } } -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId ''
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
        $r.Action | Should -Be 'waiting'; $r.RetryAfter | Should -Be 7200
    }
    It 'the manifest pull: 429 three times with Retry-After 60 -> three asks, waits 60 / 60, then waiting with 60' {
        $f = New-RtFake @([pscustomobject]@{ Status = 429; Body = ''; RetryAfter = 60; Error = '' })
        $r = Request-SIInvardiaManifest -Kind code -Seams @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('k') } } -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId ''
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(60, 60)
        $r.Action | Should -Be 'waiting'; $r.RetryAfter | Should -Be 60
    }
    It 'the manifest pull: -MaxAttempts 1 (the pipeline runner''s wake-up) -> a 503 is asked once, today''s result' {
        $f = New-RtFake @((A 503 '5'), (A 200))
        $r = Request-SIInvardiaManifest -Kind code -Seams @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('k') } } -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId '' -MaxAttempts 1
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
        $r.Action | Should -Be 'network'; $r.StatusCode | Should -Be 503
    }
    It 'the manifest pull says each wait in the updater''s log (Write-UpdLog when it is there)' {
        $script:RtLog = New-Object System.Collections.Generic.List[string]
        function script:Write-UpdLog([string]$m) { $script:RtLog.Add($m) }
        try {
            $f = New-RtFake @((A 503 '5'), (A 204))
            $null = Request-SIInvardiaManifest -Kind code -Seams @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('k') } } -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId ''
            @($script:RtLog) | Should -Be @('code manifest: Invardia answered 503 -- asked again in 5 s (attempt 2 of 3)')
        } finally { Remove-Item -Path 'function:Write-UpdLog' -ErrorAction SilentlyContinue }
    }
    It 'the pipeline runner''s wake-up asks the manifest with -MaxAttempts 1 (engine/flow/Invoke-SIJobFlowRun.ps1)' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'), [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Request-SIInvardiaManifest' }, $true))
        $calls.Count | Should -BeGreaterThan 0
        foreach ($c in $calls) {
            $i = [Array]::IndexOf(@($c.CommandElements), @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'MaxAttempts' })[0])
            $i | Should -BeGreaterThan 0 -Because ("line {0}: the wake-up never waits before its run" -f $c.Extent.StartLineNumber)
            $c.CommandElements[$i + 1].Extent.Text | Should -Be '1'
        }
    }
    It 'the manifest pull: <Status> -> asked once, today''s result' -ForEach @(
        @{ Status = 500; Action = 'network' }; @{ Status = 404; Action = 'notfound' }; @{ Status = 0; Action = 'network' }; @{ Status = 204; Action = 'none' }
    ) {
        $f = New-RtFake @((A $Status '5'), (A 200))
        $r = Request-SIInvardiaManifest -Kind code -Seams @{ Http = $f.Http; RetrySleep = $f.Sleep; TrustedKeys = { @('k') } } -BaseUrl 'https://invardia.test' -InstallKey $script:TestKey -Licence 'L' -Ring 1 -InstallId ''
        $f.Calls.Count | Should -Be 1; $f.Waits.Count | Should -Be 0
        $r.Action | Should -Be $Action
    }
    It 'the updater''s Community GET (Request-SIUpdaterCommunityCode): 503 / Retry-After 5 then 204 -> one wait, none' {
        $f = New-RtFake @((A 503 '5'), (A 204))
        $r = Request-SIUpdaterCommunityCode -Ring 2 -BaseUrl 'https://invardia.test' -Seams @{ GetManifest = $f.Http; RetrySleep = $f.Sleep }
        $f.Calls.Count | Should -Be 2; @($f.Waits) | Should -Be @(5)
        $f.Calls[0][0] | Should -Be 'https://invardia.test/api/updates/securityinsight/community/2'
        $r.Action | Should -Be 'none'
    }
    It 'the updater''s Community GET: 503 three times -> today''s result; 404 / a throw -> asked once' {
        $f = New-RtFake @((A 503))
        $r = Request-SIUpdaterCommunityCode -Ring 2 -BaseUrl 'https://invardia.test' -Seams @{ GetManifest = $f.Http; RetrySleep = $f.Sleep }
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(30, 30)
        $r.Action | Should -Be 'network'; $r.StatusCode | Should -Be 503
        $r.Reason | Should -BeExactly 'the Community manifest answered 503 -- asked again on a later run'
        $g = New-RtFake @((A 404))
        (Request-SIUpdaterCommunityCode -Ring 2 -BaseUrl 'https://invardia.test' -Seams @{ GetManifest = $g.Http; RetrySleep = $g.Sleep }).Action | Should -Be 'notfound'
        $g.Calls.Count | Should -Be 1
        $t = New-RtFake @('throw')
        (Request-SIUpdaterCommunityCode -Ring 2 -BaseUrl 'https://invardia.test' -Seams @{ GetManifest = $t.Http; RetrySleep = $t.Sleep }).Reason | Should -Match 'could not be read: no route to host'
        $t.Calls.Count | Should -Be 1
    }
    It 'the heartbeat''s signal GET (Invoke-SIUpdateNowCheck): 503 / Retry-After 5 then 404 -> one wait; 503 three times -> unavailable, HTTP 503 as before' {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://invardia.test/api/uplink/v1/report'; AccessCode = $script:TestKey; Ring = 1; Edition = 'pro' }
        $f = New-RtFake @((A 503 '5'), (A 404))
        $r = Invoke-SIUpdateNowCheck -Context $ctx -Enabled $true -Http $f.Http -Sleep $f.Sleep -FullTick
        $f.Calls.Count | Should -Be 2; @($f.Waits) | Should -Be @(5)
        $f.Calls[0][0] | Should -Be 'https://invardia.test/api/updates/securityinsight/signal?ring=1'
        $r.Status | Should -Be 'unavailable'; $r.Line | Should -Match 'HTTP 404'
        $g = New-RtFake @((A 503))
        $r2 = Invoke-SIUpdateNowCheck -Context $ctx -Enabled $true -Http $g.Http -Sleep $g.Sleep -FullTick
        $g.Calls.Count | Should -Be 3; @($g.Waits) | Should -Be @(30, 30)
        $r2.Status | Should -Be 'unavailable'; $r2.Line | Should -Match 'HTTP 503'
    }
    It 'the heartbeat''s head call (POST .../head -- writes nothing at Invardia): 503 then 404 -> one wait, then the signal is asked' {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://invardia.test/api/uplink/v1/report'; AccessCode = $script:TestKey; Ring = 1; Edition = 'pro' }
        $h = New-RtFake @((A 503 '4'), (A 404))
        $s = New-RtFake @((A 404))
        $null = Invoke-SIUpdateNowCheck -Context $ctx -Enabled $true -HeadHttp $h.Http -Licence 'L' -Http $s.Http -Sleep $h.Sleep
        $h.Calls.Count | Should -Be 2; @($h.Waits) | Should -Be @(4)
        $s.Calls.Count | Should -Be 1 -Because 'a 404 head call (an older Invardia) hands over to the signal, as before'
    }
    It 'the heartbeat: a head call still <Status> after its attempts -> the signal is NOT asked in that tick (the same host, the same outage)' -ForEach @(
        @{ Status = 503; RA = $null; HeadCalls = 3 }; @{ Status = 429; RA = '5'; HeadCalls = 3 }; @{ Status = 503; RA = '600'; HeadCalls = 1 }
    ) {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://invardia.test/api/uplink/v1/report'; AccessCode = $script:TestKey; Ring = 1; Edition = 'pro' }
        $h = New-RtFake @((A $Status $RA))
        $s = New-RtFake @((A 200 $null '{"updateNow":false}'))
        $r = Invoke-SIUpdateNowCheck -Context $ctx -Enabled $true -HeadHttp $h.Http -Licence 'L' -Http $s.Http -Sleep $h.Sleep -FullTick
        $h.Calls.Count | Should -Be $HeadCalls
        $s.Calls.Count | Should -Be 0 -Because 'no second round of waits on the signal'
        $r.Status | Should -Be 'unavailable'; $r.Line | Should -Match ('HTTP {0}' -f $Status)
    }
    It 'the forced-update check''s signal GET (Read-SIUpdaterForceSignal): 503 / Retry-After 5 then 404 -> one wait; 0 -> asked once' {
        $f = New-RtFake @((A 503 '5'), (A 404))
        $r = Read-SIUpdaterForceSignal -InstallKey $script:TestKey -Ring 1 -BaseUrl 'https://invardia.test' -Http $f.Http -Sleep $f.Sleep
        $f.Calls.Count | Should -Be 2; @($f.Waits) | Should -Be @(5)
        $r.Why | Should -Be 'HTTP 404'
        $g = New-RtFake @((A 503))
        (Read-SIUpdaterForceSignal -InstallKey $script:TestKey -Ring 1 -BaseUrl 'https://invardia.test' -Http $g.Http -Sleep $g.Sleep).Why | Should -Be 'HTTP 503'
        $g.Calls.Count | Should -Be 3
        $z = New-RtFake @((A 0))
        (Read-SIUpdaterForceSignal -InstallKey $script:TestKey -Ring 1 -BaseUrl 'https://invardia.test' -Http $z.Http -Sleep $z.Sleep).Why | Should -Be 'no answer'
        $z.Calls.Count | Should -Be 1
    }
    It 'the Community publisher''s ring read-back (Read-SICommunityRingEntry): 503 then 204 -> one wait, 204' {
        $pub = Join-SIProPartPath -Root $script:SIRoot -Name 'release.communitypublish'
        if (-not (Test-Path -LiteralPath $pub)) { Set-ItResult -Skipped -Because 'the Community publisher is a vendor tool (not in a Community copy)'; return }
        $r = & {
            . $pub -Version '0.0' -Ring 0 -DefineOnly
            $f = New-RtFake @((A 503 '6'), (A 204))
            $e = Read-SICommunityRingEntry -Ring 1 -BaseUrl 'https://invardia.test' -Get $f.Http -Sleep $f.Sleep -TrustedKeys @()
            [pscustomobject]@{ E = $e; F = $f }
        }
        $r.F.Calls.Count | Should -Be 2; @($r.F.Waits) | Should -Be @(6)
        $r.E.Status | Should -Be 204
    }
}

Describe 'a Community release needs SI-InvardiaRetry.ps1 only when its own update client loads it (a rollback stays possible)' {
    BeforeAll {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        # a release payload: VERSION + every file the update client requires; -NewClient: its SI-InvardiaUpdate.ps1 loads the rule
        function script:New-RtPayload([string]$Dir, [switch]$NewClient, [switch]$WithHelper) {
            New-Item -ItemType Directory -Force -Path $Dir | Out-Null
            [IO.File]::WriteAllText((Join-Path $Dir 'VERSION'), '3.1.0')
            foreach ($c in @($script:SICommunityUpdateClientFiles) + @($script:SIUpdaterCommunityRequiredFiles)) {
                $p = $Dir; foreach ($seg in @("$c" -split '/')) { $p = [IO.Path]::Combine($p, $seg) }
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
                [IO.File]::WriteAllText($p, "# $c")
            }
            $client = [IO.Path]::Combine($Dir, 'engine', '_shared', 'SI-InvardiaUpdate.ps1')
            [IO.File]::WriteAllText($client, $(if ($NewClient) { ". ([IO.Path]::Combine(`$PSScriptRoot, 'SI-InvardiaRetry.ps1'))" } else { '# an older update client: no retry rule' }))
            if ($WithHelper) { [IO.File]::WriteAllText([IO.Path]::Combine($Dir, 'engine', '_shared', 'SI-InvardiaRetry.ps1'), '# the rule') }
            $Dir
        }
    }
    It 'Test-SIUpdaterCommunityRetryHelper: older client = accepted; new client with the rule = accepted; new client without it = refused' {
        Test-SIUpdaterCommunityRetryHelper -PayloadRoot (New-RtPayload (Join-Path $TestDrive 'old')) | Should -Be ''
        Test-SIUpdaterCommunityRetryHelper -PayloadRoot (New-RtPayload (Join-Path $TestDrive 'new') -NewClient -WithHelper) | Should -Be ''
        Test-SIUpdaterCommunityRetryHelper -PayloadRoot (New-RtPayload (Join-Path $TestDrive 'broken') -NewClient) | Should -Match 'does not carry engine/_shared/SI-InvardiaRetry\.ps1'
    }
    It 'Save-SIUpdaterCommunityRelease: an OLDER release without the helper (a rollback) is accepted; a new one missing it is refused' {
        function script:Write-UpdLog([string]$m) { }
        foreach ($case in @(@{ Name = 'rollback'; New = $false; Ok = $true }, @{ Name = 'broken'; New = $true; Ok = $false })) {
            $src = New-RtPayload (Join-Path $TestDrive ('src-' + $case.Name)) -NewClient:$case.New
            $zip = Join-Path $TestDrive ('rel-' + $case.Name + '.zip')
            [System.IO.Compression.ZipFile]::CreateFromDirectory($src, $zip)
            $sha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
            $m = [pscustomobject]@{ version = '3.1.0'; sha256 = $sha; size = (Get-Item -LiteralPath $zip).Length }
            $res = [pscustomobject]@{ Manifest = $m; DownloadUrl = 'https://github.example.test/v3.1.0/SecurityInsight-v3.1.0.zip' }
            $dl = { param($u, $f) Copy-Item -LiteralPath $zip -Destination $f -Force; [pscustomobject]@{ Status = 200 } }.GetNewClosure()
            $r = Save-SIUpdaterCommunityRelease -Result $res -Work (Join-Path $TestDrive ('work-' + $case.Name)) -Seams @{ Download = $dl }
            $r.Ok | Should -Be $case.Ok -Because ("{0}: {1}" -f $case.Name, $r.Reason)
            if (-not $case.Ok) { $r.Reason | Should -Match 'SI-InvardiaRetry\.ps1' }
        }
    }
}

Describe 'the wiring: each call to Invardia''s update API sits inside Invoke-SIInvardiaRetry, with its sleep seam' {
    BeforeAll {
        # the calls of -Fn ('' = the whole file) to the variable -Seam that holds the HTTP call: & $<Seam> ...
        function script:Get-RtCalls([string]$File, [string]$Fn, [string]$Seam) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot $File), [ref]$null, [ref]$null)
            $root = $ast
            if ($Fn) { $root = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Fn }, $true))[0] }
            if (-not $root) { throw "$File has no function $Fn" }
            @($root.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Ampersand' -and
                                         $n.CommandElements[0] -is [System.Management.Automation.Language.VariableExpressionAst] -and
                                         $n.CommandElements[0].VariablePath.UserPath -ceq $Seam }, $true))
        }
        function script:Get-RtRetryOf($CallAst) {
            # the Invoke-SIInvardiaRetry command whose -Call scriptblock holds this call ($null when none)
            $p = $CallAst.Parent
            while ($p) {
                if ($p -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $p.Parent -is [System.Management.Automation.Language.CommandAst] -and
                    $p.Parent.GetCommandName() -eq 'Invoke-SIInvardiaRetry') {
                    $cmd = $p.Parent; $i = [Array]::IndexOf(@($cmd.CommandElements), $p)
                    if ($i -gt 0 -and $cmd.CommandElements[$i - 1] -is [System.Management.Automation.Language.CommandParameterAst] -and $cmd.CommandElements[$i - 1].ParameterName -eq 'Call') { return $cmd }
                }
                $p = $p.Parent
            }
            $null
        }
    }
    It '<File> <Fn>: every & $<Seam> is the -Call of Invoke-SIInvardiaRetry, which is given -Sleep' -ForEach @(
        @{ File = 'engine/_shared/SI-InvardiaUpdate.ps1'; Fn = 'Request-SIInvardiaManifest'; Seam = 'http' }
        @{ File = 'container/updater/_shared/SI-UpdaterCommunity.ps1'; Fn = 'Request-SIUpdaterCommunityCode'; Seam = 'get' }
        @{ File = 'engine/_shared/SI-UpdateNowSignal.ps1'; Fn = 'Invoke-SIUpdateNowCheck'; Seam = 'Http' }
        @{ File = 'engine/_shared/SI-UpdateNowSignal.ps1'; Fn = 'Invoke-SIUpdateNowCheck'; Seam = 'HeadHttp' }
        @{ File = 'container/updater/_shared/SI-UpdaterForce.ps1'; Fn = 'Read-SIUpdaterForceSignal'; Seam = 'Http' }
        @{ File = 'setup/Install-SecurityInsight.Launcher.ps1'; Fn = ''; Seam = 'getPackage' }
        @{ File = (Get-SIProPartRelative -Name 'release.communitypublish'); Fn = 'Read-SICommunityRingEntry'; Seam = 'Get' }
        # UPDATE-RETRY-AFTER-1 (scope 2026-12-04): the licence knock + pull, and the updater's edition request (knock + pull)
        @{ File = 'engine/_shared/SI-LicenceRequest.ps1'; Fn = ('Invoke-SILicence' + 'Request'); Seam = 'http' }
        @{ File = 'container/updater/_shared/SI-UpdaterLicencePull.ps1'; Fn = 'Invoke-SIUpdaterLicencePull'; Seam = 'http' }
        # ... and the install-key claim (POST /api/install-keys/claim)
        @{ File = 'engine/_shared/SI-InvardiaUpdate.ps1'; Fn = 'Request-SIInvardiaInstallKey'; Seam = 'http' }
        # VENDOR-ONLY-PART-1 (4): the vendor part's pull (POST /api/updates/securityinsight/vendor)
        @{ File = 'engine/_shared/SI-VendorPart.ps1'; Fn = 'Get-SIVendorPart'; Seam = 'http' }
        # RUN-NOW-1: what became of an ordered run (POST /api/updates/securityinsight/run-now/<id>), asked once a look
        @{ File = 'engine/_shared/SI-RunOrder.ps1'; Fn = 'Send-SIRunOrderAnswer'; Seam = 'Http' }
        # SEC-RELEASE-TIMELINE-1: the updater's read of the security image release overview (GET /api/updates/securityinsight/security-image-releases)
        @{ File = 'setup/_shared/SI-SecurityImageReleases.ps1'; Fn = 'Invoke-SISecurityImageReleaseRead'; Seam = 'Get' }
    ) {
        if (-not (Test-Path -LiteralPath (Join-Path $script:SIRoot $File))) { Set-ItResult -Skipped -Because "$File is not in this copy (a vendor tool)"; return }
        $calls = @(Get-RtCalls -File $File -Fn $Fn -Seam $Seam)
        $calls.Count | Should -BeGreaterThan 0 -Because "$File calls Invardia through `$$Seam"
        foreach ($c in $calls) {
            $rt = Get-RtRetryOf $c
            $rt | Should -Not -BeNullOrEmpty -Because ("line {0} of {1} ({2}) must go through Invoke-SIInvardiaRetry" -f $c.Extent.StartLineNumber, $File, $c.Extent.Text)
            @($rt.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'Sleep' }).Count | Should -Be 1 -Because 'the wait is injectable (tests never sleep)'
        }
    }
    It 'NEGATIVE: the wiring check catches a direct call' {
        $t = Join-Path $TestDrive 'direct.ps1'
        [IO.File]::WriteAllText($t, "function Get-X { param([scriptblock]`$Http) `$a = & `$Http 'u'; `$b = Invoke-SIInvardiaRetry -Call { & `$Http 'u' } -Sleep `$null }")
        $root = $script:SIRoot; $script:SIRoot = $TestDrive
        try {
            $calls = @(Get-RtCalls -File 'direct.ps1' -Fn 'Get-X' -Seam 'Http')
            $calls.Count | Should -Be 2
            @($calls | Where-Object { -not (Get-RtRetryOf $_) }).Count | Should -Be 1 -Because 'the bare call is found'
        } finally { $script:SIRoot = $root }
    }
    It 'the rule is loaded by the files that use it, and travels with them' {
        foreach ($f in 'engine/_shared/SI-InvardiaUpdate.ps1', 'engine/_shared/SI-UpdateNowSignal.ps1') {
            [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) | Should -Match ([regex]::Escape("Combine(`$PSScriptRoot, 'SI-InvardiaRetry.ps1')")) -Because "$f loads the rule beside itself"
        }
        # NOT on the always-required list: an older release (a rollback) has no such file, and must still be accepted
        $script:SIUpdaterCommunityRequiredFiles | Should -Not -Contain 'engine/_shared/SI-InvardiaRetry.ps1'
        # the vendor tools (not in a Community copy): the launcher build's embedded files, the vendor job image list
        $build = Join-SIProPartPath -Root $script:SIRoot -Name 'release.supportscripts'
        if (Test-Path -LiteralPath $build) {
            . $build -DefineOnly
            (Get-SIInstallLauncherEntry).EmbedFiles | Should -Contain 'engine/_shared/SI-InvardiaRetry.ps1' -Because 'the published launcher writes out SI-InvardiaUpdate.ps1, which loads it'
        }
        $vj = Join-SIProPartPath -Root $script:SIRoot -Name 'vendor.jobdeploy'
        if (Test-Path -LiteralPath $vj) { . $vj; $script:SIVendorJobFiles | Should -Contain 'engine/_shared/SI-InvardiaRetry.ps1' }
    }
    It 'no other shipped file names an /api/updates/ address (a new caller is wrapped and listed here first)' {
        # the files allowed to build an /api/updates/ address, and why each is covered
        $known = @{
            'engine/_shared/SI-InvardiaUpdate.ps1'               = 'the manifest pull -- wrapped'
            'engine/_shared/SI-VendorPart.ps1'                   = 'the vendor part pull (VENDOR-ONLY-PART-1) -- wrapped'
            'setup/_shared/SI-SecurityImageReleases.ps1'         = 'the security image release overview read (SEC-RELEASE-TIMELINE-1) -- wrapped'
            'container/updater/_shared/SI-UpdaterCommunity.ps1'  = 'the Community GET -- wrapped'
            'engine/_shared/SI-UpdateNowSignal.ps1'              = 'the signal + head call -- wrapped (the forced-update check uses its address)'
            'engine/_shared/SI-RunOrder.ps1'                     = 'what became of an ordered run (RUN-NOW-1) -- wrapped'
            'setup/Install-SecurityInsight.Launcher.ps1'         = 'the launcher''s Community release GET -- wrapped'
            (Get-SIProPartRelative -Name 'release.communitypublish') = 'the publisher''s ring read-back -- wrapped'
            # Invardia's verifier, BYTE-IDENTICAL with PIM and EPS (pinned by SIv3-InstallIdS16): its Invoke-InvardiaManifestPull
            # is not called by SecurityInsight (asserted below), so it is left as it is
            'engine/_shared/InvardiaUpdate.verify.ps1'           = 'not called by SecurityInsight'
            # Invardia's shared image-update job, vendored BYTE FOR BYTE and wired to nothing until 3.1.94 (pinned by
            # SIv3-SharedImageVendor 'wired to nothing'); its own 429 / Retry-After handling is Invardia's
            'engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1' = 'vendored, not called by SecurityInsight'
            # the signed-release checks (DATA-SI3-B007: the VM client that called Invardia from here is gone); the manifest
            # address it builds is fetched by the updater (container/updater/_shared/SI-UpdaterCommunity.ps1, wrapped)
            'engine/_shared/SI-CommunityUpdate.ps1'              = 'the release checks only, no call'
        }
        $found = New-Object System.Collections.Generic.List[string]
        foreach ($dir in 'engine', 'container', 'setup', 'release', 'auth', 'ops', 'diagnostics', 'vendor') {
            $d = Join-Path $script:SIRoot $dir; if (-not (Test-Path -LiteralPath $d)) { continue }
            foreach ($file in @(Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.ps1' | Where-Object { (Select-String -LiteralPath $_.FullName -Pattern '/api/updates/' -SimpleMatch -Quiet) })) {
                $tokens = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$null)
                $hit = @($tokens | Where-Object { $_.Kind -in 'StringLiteral', 'StringExpandable', 'HereStringLiteral', 'HereStringExpandable' -and $_.Text -match '/api/updates/' })
                if ($hit.Count) { $found.Add($file.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/')) }
            }
        }
        @($found | Where-Object { -not $known.ContainsKey($_) }) | Should -BeNullOrEmpty -Because 'a new caller of Invardia''s update API must go through Invoke-SIInvardiaRetry and be listed here'
        # the verifier's pull and the retired VM client are not called by SecurityInsight code
        foreach ($fn in 'Invoke-InvardiaManifestPull', 'Invoke-SICommunityUpdate') {
            $users = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Filter '*.ps1' | Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' -and $_.Name -ne 'Install-SecurityInsight.ps1' } |
                       Where-Object { (Select-String -LiteralPath $_.FullName -Pattern ('(?<!function )\b{0}\b' -f [regex]::Escape($fn)) -Quiet) } |
                       Where-Object { $_.Name -notin 'InvardiaUpdate.verify.ps1', 'SI-CommunityUpdate.ps1' })
            @($users.Name) | Should -BeNullOrEmpty -Because "$fn would need the 503 / 429 rule around its -Http first"
        }
    }
}

Describe 'UPDATE-RETRY-AFTER-1 on the licence routes: the knock and the pull honour 503 / 429 + Retry-After' {
    BeforeAll {
        $script:LrTenant = '11111111-2222-3333-4444-555555555555'
        function script:New-LrSeams($Fake) {
            $script:LrSecrets = @{ 'SI-InstallId' = '0f1e2d3c-4b5a-4968-8778-a1b2c3d4e5f6' }
            $script:LrLog = New-Object System.Collections.Generic.List[string]
            @{
                Http = $Fake.Http; RetrySleep = $Fake.Sleep
                ReadSecret = { param($n) $script:LrSecrets[$n] }; WriteSecret = { param($n, $v) $script:LrSecrets[$n] = $v }
                TenantId = { $script:LrTenant }; Install = { param($t, $tid) [pscustomobject]@{ Ok = $false; Message = 'not in this test' } }
                CurrentLicence = { $null }; Now = { [datetime]::new(2026, 12, 4, 10, 0, 0, [DateTimeKind]::Utc) }
                Log = { param($l, $t) $script:LrLog.Add("$l $t") }
            }
        }
        function script:Invoke-Lr($Fake) { Invoke-SILicenceRequest -Seams (New-LrSeams $Fake) -Version '3.1.81' -BaseUrl 'https://licence-requests.test.invalid' -TrustedCertsB64 @('x') }
        $script:Knocked = '{"requestId":"r-1","pullToken":"PULLTOKEN-RT","status":"Pending","pollAfterSeconds":1800}'
        $script:KnockedApproved = '{"requestId":"r-1","pullToken":"PULLTOKEN-RT","status":"Approved","pollAfterSeconds":1800}'
    }
    It 'the knock: 503 / Retry-After 5 then 202 -> one wait of 5 s, the request is filed' {
        $f = New-RtFake @((A 503 '5'), (A 202 $null $script:Knocked))
        $r = Invoke-Lr $f
        $r.Action | Should -Be 'knocked'
        $f.Calls.Count | Should -Be 2; @($f.Waits) | Should -Be @(5)
        foreach ($c in $f.Calls) { [string]$c[0] | Should -BeLike '*/api/licence-requests' }
        ($script:LrLog -join "`n") | Should -Match 'Invardia is busy -- asking again in 5 s \(attempt 2 of 3\)'
        ($script:LrLog -join "`n") | Should -Not -Match '503' -Because 'the person reads no status code'
    }
    It 'the knock: 503 three times (no header) -> three asks, waits 30 / 30, then exactly today''s result' {
        $f = New-RtFake @((A 503))
        $r = Invoke-Lr $f
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(30, 30)
        $r.Action | Should -Be 'network'
        (ConvertFrom-SILicenceRequestState -Json $script:LrSecrets['SI-LicenceRequest-State']).lastError | Should -Match 'Invardia answered 503 to the knock -- tried again on a later run'
    }
    It 'the knock: 429 with Retry-After 3600 (above 120 s) -> asked ONCE, the later-run rule applies' {
        $f = New-RtFake @([pscustomobject]@{ Status = 429; Body = ''; RetryAfter = 3600; Error = '' })
        $r = Invoke-Lr $f
        $f.Calls.Count | Should -Be 1; @($f.Waits) | Should -BeNullOrEmpty
        $r.Action | Should -Be 'waiting'
    }
    It 'the knock: any other answer (422, 500, no answer) is asked once' {
        foreach ($a in @((A 422 $null '{"error":"invalid","fields":["version"]}'), (A 500), (A 0))) {
            $f = New-RtFake @($a)
            $null = Invoke-Lr $f
            $f.Calls.Count | Should -Be 1 -Because "status $($a.Status)"
        }
    }
    It 'the pull: 503 / Retry-After 7 then 200 Pending -> one wait, the 200 decides' {
        $f = New-RtFake @((A 202 $null $script:KnockedApproved), (A 503 '7'), (A 200 $null '{"status":"Pending"}'))
        $null = Invoke-Lr $f
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(7)
        [string]$f.Calls[1][0] | Should -BeLike '*/api/licence-requests/pull'
        [string]$f.Calls[2][0] | Should -BeLike '*/api/licence-requests/pull'
    }
    It 'the pull: 429 with Retry-After 3600 -> asked once (never re-asked sooner)' {
        $f = New-RtFake @((A 202 $null $script:KnockedApproved), [pscustomobject]@{ Status = 429; Body = ''; RetryAfter = 3600; Error = '' })
        $null = Invoke-Lr $f
        @($f.Calls | Where-Object { [string]$_[0] -like '*/pull' }).Count | Should -Be 1
        @($f.Waits) | Should -BeNullOrEmpty
    }
    It 'the pull token never reaches the retry''s log line' {
        $f = New-RtFake @((A 202 $null $script:KnockedApproved), (A 503 '2'), (A 200 $null '{"status":"Pending"}'))
        $null = Invoke-Lr $f
        ($script:LrLog -join "`n") | Should -Not -Match 'PULLTOKEN'
    }
    It 'the helper''s own text names the licence calls as covered (the old "never the knock" line is gone)' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaRetry.ps1'))
        $t | Should -Not -Match 'the licence knock\) never goes through it'
        $t | Should -Match 'UPDATE-RETRY-AFTER-1'
        $t | Should -Match 'SI-LicenceRequest\.ps1 Invoke-SILicence[R]equest'
    }
}

Describe 'UPDATE-RETRY-AFTER-1 on the install-key claim (POST /api/install-keys/claim) and the install package GET' {
    BeforeAll {
        $script:ClaimKey = 'inv-CLAIMEDKEYabcdefghijklmnopqrstuvwxyz'
        function script:Invoke-Claim($Fake) {
            $script:ClaimVault = @{}
            $seams = @{ ReadSecret = { param($n) $script:ClaimVault[$n] }; WriteSecret = { param($n, $v) $script:ClaimVault[$n] = $v }
                        TenantId = { '11111111-2222-3333-4444-555555555555' }; ClaimHttp = $Fake.Http; RetrySleep = $Fake.Sleep }
            Request-SIInvardiaInstallKey -State (ConvertFrom-SIInvardiaUpdateState -Json $null) -Seams $seams -BaseUrl 'https://invardia.test' -Licence 'L'
        }
        $script:ClaimOk = (@{ key = $script:ClaimKey; environment = 'env-1'; updates = @{ endpoint = 'https://invardia.test/api/updates'; header = 'X-Invardia-Install-Key' } } | ConvertTo-Json -Depth 4)
    }
    It 'the claim: 503 / Retry-After 5 then 201 -> one wait of 5 s, the key is claimed and stored' {
        $f = New-RtFake @((A 503 '5'), (A 201 $null $script:ClaimOk))
        $r = Invoke-Claim $f
        $r.Action | Should -Be 'claimed'
        $f.Calls.Count | Should -Be 2; @($f.Waits) | Should -Be @(5)
        foreach ($c in $f.Calls) { [string]$c[0] | Should -BeExactly 'https://invardia.test/api/install-keys/claim' }
        [string]$f.Calls[0][1] | Should -BeExactly ([string]$f.Calls[1][1]) -Because 'the same body is asked again'
        $script:ClaimVault['SI-Invardia-InstallKey'] | Should -BeExactly $script:ClaimKey
    }
    It 'the claim: 503 three times -> three asks, waits 30 / 30, then today''s "tried again on a later run"' {
        $f = New-RtFake @((A 503))
        $r = Invoke-Claim $f
        $f.Calls.Count | Should -Be 3; @($f.Waits) | Should -Be @(30, 30)
        $r.Action | Should -Be 'network'
        $r.Reason | Should -BeExactly 'Invardia answered 503 to the install key claim -- tried again on a later run'
    }
    It 'the claim: 429 with Retry-After 3600 -> asked ONCE, waiting (the next run); a 409 / 403 / 0 is asked once' {
        $f = New-RtFake @([pscustomobject]@{ Status = 429; Body = ''; RetryAfter = 3600; Error = '' })
        (Invoke-Claim $f).Action | Should -Be 'waiting'
        $f.Calls.Count | Should -Be 1; @($f.Waits) | Should -BeNullOrEmpty
        foreach ($a in @((A 409 $null '{"error":"keyExists"}'), (A 403 $null '{"error":"licence"}'), (A 0))) {
            $g = New-RtFake @($a)
            $null = Invoke-Claim $g
            $g.Calls.Count | Should -Be 1 -Because "status $($a.Status)"
        }
    }
    It 'review round 2 (8): a 503 and then 409 keyExists = the first ask was probably served -- said so, the key asked to be sent again; a 409 at once keeps today''s words' {
        $f = New-RtFake @((A 503 '2'), (A 409 $null '{"error":"keyExists"}'))
        $r = Invoke-Claim $f
        $r.Action | Should -Be 'conflict'
        $r.Reason | Should -Match 'busy at the first ask'
        $r.Reason | Should -Match 'probably served'
        $r.Reason | Should -Match 'send this install''s key again'
        $g = New-RtFake @((A 409 $null '{"error":"keyExists"}'))
        (Invoke-Claim $g).Reason | Should -Match '^Another installation of SecurityInsight'
        # scoped review (LOW): a 429 ("slow down") was NOT served -- 429 then 409 keeps today's words
        $h = New-RtFake @((A 429 '2'), (A 409 $null '{"error":"keyExists"}'))
        $rh = Invoke-Claim $h
        $h.Calls.Count | Should -Be 2
        $rh.Reason | Should -Match '^Another installation of SecurityInsight'
        $rh.Reason | Should -Not -Match 'probably served'
    }
    It 'the install package GET (the launcher) is already inside Invoke-SIInvardiaRetry with its sleep seam (wired above; run end to end in SIv3-InstallLauncher)' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SecurityInsight.Launcher.ps1'))
        $src | Should -Match ([regex]::Escape("Invoke-SIInvardiaRetry -Call { & `$getPackage `$url `$bearer } -Sleep `$seam['RetrySleep']"))
        $src | Should -Match '/api/install/securityinsight/package'
    }
}

Describe 'review round 1 (9): Retry-After read through the REAL licence and claim HTTP functions (PowerShell 7''s HttpResponseException)' {
    BeforeAll {
        # PowerShell 7: Invoke-WebRequest throws HttpResponseException carrying the HttpResponseMessage and its Retry-After
        function script:New-Ps7HttpError([int]$Status, [int]$RetryAfterSeconds) {
            $resp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$Status)
            if ($RetryAfterSeconds -gt 0) { $resp.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([TimeSpan]::FromSeconds($RetryAfterSeconds)) }
            [Microsoft.PowerShell.Commands.HttpResponseException]::new(("Response status code does not indicate success: {0}." -f $Status), $resp)
        }
    }
    It 'the licence pull (Invoke-SILicenceRequestHttp): a 503 with Retry-After: 7 -> RetryAfter 7, one wait of 7 s, then the 200 is used' {
        $script:WebN = 0
        Mock Invoke-WebRequest { $script:WebN++; if ($script:WebN -eq 1) { throw (New-Ps7HttpError 503 7) }; [pscustomobject]@{ StatusCode = 200; Content = '{"status":"Pending"}' } }
        $one = Invoke-SILicenceRequestHttp -Uri 'https://licence-requests.test.invalid/api/licence-requests/pull' -Body '{}' -Token 'PT'
        $one.Status | Should -Be 503; $one.RetryAfter | Should -Be 7
        $script:WebN = 0
        $f = New-RtFake @()
        $r = Invoke-SIInvardiaRetry -Call { Invoke-SILicenceRequestHttp -Uri 'https://licence-requests.test.invalid/api/licence-requests/pull' -Body '{}' -Token 'PT' } -Sleep $f.Sleep
        $r.Status | Should -Be 200
        @($f.Waits) | Should -Be @(7)
        $script:WebN | Should -Be 2
    }
    It 'the licence knock: a 429 with Retry-After: 600 (above 120 s) -> asked once' {
        $script:WebN = 0
        Mock Invoke-WebRequest { $script:WebN++; throw (New-Ps7HttpError 429 600) }
        $f = New-RtFake @()
        $r = Invoke-SIInvardiaRetry -Call { Invoke-SILicenceRequestHttp -Uri 'https://licence-requests.test.invalid/api/licence-requests' -Body '{}' -Token $null } -Sleep $f.Sleep
        $r.Status | Should -Be 429; $r.RetryAfter | Should -Be 600
        $script:WebN | Should -Be 1; @($f.Waits) | Should -BeNullOrEmpty
    }
    It 'the install-key claim (Invoke-SIInvardiaUpdateHttp, the claim''s default): a 503 with Retry-After: 9 -> RetryAfterHeader 9, one wait of 9 s; no header -> 30 s' {
        $script:WebN = 0
        Mock Invoke-WebRequest { $script:WebN++; if ($script:WebN -eq 1) { throw (New-Ps7HttpError 503 9) }; [pscustomobject]@{ StatusCode = 201; Content = '{}' } }
        $f = New-RtFake @()
        $r = Invoke-SIInvardiaRetry -Call { Invoke-SIInvardiaUpdateHttp -Uri 'https://invardia.test/api/install-keys/claim' -Body '{}' -InstallKey '' } -Sleep $f.Sleep
        $r.Status | Should -Be 201
        @($f.Waits) | Should -Be @(9)
        $script:WebN = 0
        Mock Invoke-WebRequest { $script:WebN++; if ($script:WebN -eq 1) { throw (New-Ps7HttpError 503 0) }; [pscustomobject]@{ StatusCode = 201; Content = '{}' } }
        $g = New-RtFake @()
        $null = Invoke-SIInvardiaRetry -Call { Invoke-SIInvardiaUpdateHttp -Uri 'https://invardia.test/api/install-keys/claim' -Body '{}' -InstallKey '' } -Sleep $g.Sleep
        @($g.Waits) | Should -Be @(30)
    }
}

Describe 'the two dead helpers (UPDATE-RETRY-AFTER-1 builder, 3.1.81)' {
    It 'Invoke-SICommunityManifestHttp (the retired VM client''s unwrapped manifest GET) is gone, and nothing names it' {
        # any line naming it that is not a comment line (the removal note in SI-CommunityUpdate.ps1 is one)
        $hits = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Filter '*.ps1' |
                  Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' -and $_.Name -ne 'Install-SecurityInsight.ps1' } |
                  Where-Object { (Select-String -LiteralPath $_.FullName -Pattern '^(?!\s*#).*\bInvoke-SICommunityManifestHttp\b' -Quiet) })
        @($hits.Name) | Should -BeNullOrEmpty
        . (Join-Path $script:SIRoot 'engine\_shared\SI-CommunityUpdate.ps1')
        Get-Command -Name Invoke-SICommunityManifestHttp -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        # the retired client's seams are gone with it (DATA-SI3-B007)
        Get-Command -Name New-SICommunityUpdateSeams -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }
    It 'Invardia''s verifier keeps Invoke-InvardiaManifestPull (byte-identical shared file, pinned by SIv3-InstallIdS16) -- and SecurityInsight never calls it' {
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\InvardiaUpdate.verify.ps1')) | Should -Match 'function Invoke-InvardiaManifestPull'
        $users = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Filter '*.ps1' | Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' -and $_.Name -notin 'Install-SecurityInsight.ps1', 'InvardiaUpdate.verify.ps1' } |
                   Where-Object { (Select-String -LiteralPath $_.FullName -Pattern '(?<!function )\bInvoke-InvardiaManifestPull\b' -Quiet) })
        @($users.Name) | Should -BeNullOrEmpty
    }
}
