#Requires -Version 5.1
<#
    Framework RING-AUTHORITY-1 (owner 2026-11-30 "Invardia's record (Recommended)") -- SI's Pro updater pulls for the ring
    Invardia RECORDS for the install, the same rule as PIM (Resolve-PimInvardiaRingAuthority) and EPS (Resolve-EpsUpdateRing).

    What must hold:
      * /head is asked WITHOUT a ring; a 200 naming a JSON whole number 0-3 is the ring of the run (source 'record'), over
        SI_UPDATER_RING;
      * a 429 or 503 that UPDATE-RETRY-AFTER-1 gave up on is BUSY -- NO ring, never the own ring, no repeat, no manifest pull,
        no further Invardia call in that check (the same effect as PIM; unlike PIM, which labels a busy 503 'own', SI reports
        no ring, keeps the last ringSource and records 'waiting'); no header = 30 s and 3 attempts; an unreadable one or one
        over 120 s = given up at once; NO wait is stored -- the next scheduled check always asks (round 2 of 3.1.83);
        "Invardia asked to wait" only when Invardia sent the header; never "HTTP 0";
      * a 200 without a usable ring (missing, text, fraction, 2.0, out of range, not JSON) is MALFORMED: one call, no ring, no
        fallback, no pull;
      * 401 / 403 / 404 / another 4xx = refused: one call, never the own ring, no pull; Invardia's reason at most 300 chars;
      * not reached (no answer / 408 / a 5xx other than 503) = the own ring; 409 noRingOnRecord / 422 [ring] = asked again WITH
        the own ring, and the repeat counts refusals exactly as the first call (404 / 409 / 422 refused; 429 / 503 busy);
      * wired: the manifest pull carries the effective ring; a refusal / malformed / busy pulls nothing; a stopped check keeps
        the last run's ring source and ring; a forced update during a stopped check installs nothing and says why; the image
        check stays quiet; the Community route reports no ring source; the heartbeat sends Update.ringSource (record / own)
        after the agreed five.
    Each case fails on the code before 3.1.83 (no head call: the own ring was always pulled); the round-1 cases fail on
    42dad3a56, the round-2 cases on 42ac8ff6f. Offline. PS 5.1 and pwsh 7. Texts: plain words (no "head check", "own ring",
    "malformed").
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:TestBase = 'https://invardia.test'
    $script:PrevBase = $env:SI_UPDATER_INVARDIA_BASE_URL
    $env:SI_UPDATER_INVARDIA_BASE_URL = $script:TestBase
    # DATA-SI3-B011: the address is the setting SI_InvardiaUpdate_BaseUrl (the updater reads settings only) -- the tests' one seam
    $global:SI_InvardiaUpdate_BaseUrl = $script:TestBase; $global:SI_UpdaterSettings = [pscustomobject]@{ Ok = $true; Values = @{ SI_InvardiaUpdate_BaseUrl = $script:TestBase }; Secrets = @{}; Error = '' }
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaUpdate.ps1')
    Mock Invoke-WebRequest { throw 'no network in tests' }
    Mock Invoke-RestMethod { throw 'no network in tests' }

    $script:Key = 'inv-' + ('r' * 24)   # a fake install key (built, so no scanner reads it as a secret)
    $script:HeadUri = 'https://invardia.test/api/updates/securityinsight/head'
    # an answer as Invoke-SIInvardiaUpdateHttp gives it: no Retry-After header = RetryAfter 0 and RetryAfterHeader ''
    $script:Ans = { param([int]$Status, $Body = '', [int]$RetryAfter = 0) [pscustomobject]@{ Status = $Status; Body = $(if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Compress }); RetryAfter = $RetryAfter; RetryAfterHeader = $(if ($RetryAfter -gt 0) { "$RetryAfter" } else { '' }); Error = $(if ($Status) { '' } else { 'no answer' }) } }
    # an answer with the Retry-After header exactly as sent (an unreadable one included)
    $script:AnsH = { param([int]$Status, [string]$Header) [pscustomobject]@{ Status = $Status; Body = ''; RetryAfter = 0; RetryAfterHeader = $Header; Error = '' } }
    $script:Sleeps = New-Object System.Collections.Generic.List[int]
    # the texts reach the Updates panel and the run record: none of these words
    $script:Jargon = '(?i)head check|own ring|malformed|older contract|record wins'
    # a fake /head: answers the queued answers in order (the last one repeats); records every body
    function script:New-RAHead([object[]]$Answers) {
        $h = @{ Bodies = (New-Object System.Collections.Generic.List[string]); Answers = @($Answers); I = 0 }
        $h.Http = { param($u, $b, $k, $hn, $id) $h.Bodies.Add([string]$b); $a = $h.Answers[[Math]::Min($h.I, $h.Answers.Count - 1)]; $h.I++; $a }.GetNewClosure()
        $h
    }
    function script:Invoke-RA($Head, $Own = 2, [string]$Licence = '{"licence":"TEST"}', [string]$InstallKey = $script:Key) {
        $script:Sleeps.Clear(); $sl = $script:Sleeps
        Resolve-SIInvardiaRingAuthority -Seams @{ HeadHttp = $Head.Http; RetrySleep = { param($s) $sl.Add([int]$s) }.GetNewClosure() } -HeadUri $script:HeadUri -InstallKey $InstallKey -Licence $Licence -OwnRing $Own
    }
}

AfterAll {
    $env:SI_UPDATER_INVARDIA_BASE_URL = $script:PrevBase
    Remove-Variable -Name SI_InvardiaUpdate_BaseUrl, SI_UpdaterSettings -Scope Global -ErrorAction SilentlyContinue
    # no global this suite set leaks into the next suite of the same process
    foreach ($g in 'SI_UpdaterRingSource', 'SI_UpdaterResolvedRing', 'SI_UpdaterForce', 'SI_ImageCheckIdle', 'SI_UpdaterFailures') { Set-Variable -Scope Global -Name $g -Value $null }
}

Describe 'Resolve-SIInvardiaRingAuthority -- the ring is Invardia''s record (RING-AUTHORITY-1)' -Tag 'none' {
    It 'asks /head WITHOUT a ring (kind code + the licence) and takes the record''s ring over the own ring' {
        $h = New-RAHead @((& $script:Ans 200 @{ version = '3.1.83'; sequence = 9; ring = 1; ringSource = 'record' }))
        $r = Invoke-RA $h -Own 2
        $r.Ring | Should -Be 1; $r.RingSource | Should -Be 'record'; $r.Refused | Should -BeFalse; $r.Malformed | Should -BeFalse; $r.Busy | Should -BeFalse
        $h.Bodies.Count | Should -Be 1
        $b = $h.Bodies[0] | ConvertFrom-Json
        $b.PSObject.Properties.Name | Should -Not -Contain 'ring'
        $b.kind | Should -Be 'code'; $b.licence | Should -Be '{"licence":"TEST"}'
        $r.Line | Should -Match "Invardia's record is used"
        $r.Line | Should -Not -Match $script:Jargon
    }
    It 'ring 0 from the record is a ring (a 0 is not "none")' {
        $r = Invoke-RA (New-RAHead @((& $script:Ans 200 '{"version":"3.1.83","ring":0}'))) -Own 3
        $r.Ring | Should -Be 0; $r.RingSource | Should -Be 'record'
    }
    It 'NEGATIVE 429 (still 429 after the retry layer): gives up -- no ring, never the own ring, Busy' {
        $h = New-RAHead @((& $script:Ans 429 '{"error":"slow down"}'))
        $r = Invoke-RA $h -Own 2
        $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''; $r.Busy | Should -BeTrue
        $h.Bodies.Count | Should -Be 3   # UPDATE-RETRY-AFTER-1: 3 attempts in all, then given up
        @($h.Bodies | Where-Object { ($_ | ConvertFrom-Json).PSObject.Properties.Name -contains 'ring' }).Count | Should -Be 0
        $r.Line | Should -BeExactly "update ring: Invardia's update service asked to slow down (HTTP 429): no update this run; it is checked again on a later run"
        $r.Line | Should -Not -Match $script:Jargon
        $r.RetryAfter | Should -Be 0 -Because 'no Retry-After was sent: never a guessed default (UPDATE-RETRY-AFTER-1)'
        $r.Line | Should -Not -Match 'Invardia asked to wait'
    }
    It 'NEGATIVE <St> WITHOUT a Retry-After header: waits 30 s, 3 attempts in all, then busy -- nothing guessed, nothing said about a wait' -ForEach @(@{ St = 503 }, @{ St = 429 }) {
        $h = New-RAHead @((& $script:Ans $St ''))
        $r = Invoke-RA $h -Own 2
        $h.Bodies.Count | Should -Be 3
        @($script:Sleeps) | Should -Be @(30, 30)
        $r.Busy | Should -BeTrue; $r.RetryAfter | Should -Be 0
        $r.Line | Should -Not -Match 'Invardia asked to wait'
    }
    It 'NEGATIVE <St> with Retry-After <Hdr> (<Why>): given up AT ONCE -- one call, no wait, busy' -ForEach @(
        @{ St = 503; Hdr = 'soon'; Why = 'unreadable' }
        @{ St = 429; Hdr = '-5'; Why = 'unreadable: not delay-seconds' }
        @{ St = 429; Hdr = '3600'; Why = 'over 120 s' }
        @{ St = 503; Hdr = '121'; Why = 'over 120 s' }
    ) {
        $h = New-RAHead @((& $script:AnsH $St $Hdr), (& $script:Ans 200 '{"ring":1}'))
        $r = Invoke-RA $h -Own 2
        $h.Bodies.Count | Should -Be 1
        $script:Sleeps.Count | Should -Be 0
        $r.Busy | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''
    }
    It 'a Retry-After Invardia SENT is said in its words ("Invardia asked to wait <n> seconds"); an unreadable one is not' {
        (Invoke-RA (New-RAHead @((& $script:AnsH 429 '3600')))).Line | Should -Match 'Invardia asked to wait 3600 seconds$'
        (Invoke-RA (New-RAHead @((& $script:AnsH 503 'soon')))).Line | Should -Not -Match 'asked to wait'
    }
    It 'NEGATIVE 503 still standing after the retry layer: BUSY -- no ring, never the own ring, no further call; its Retry-After is said' {
        $h = New-RAHead @((& $script:Ans 503 '' 45))
        $r = Invoke-RA $h -Own 2
        $r.Busy | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''; $r.Refused | Should -BeFalse
        $h.Bodies.Count | Should -Be 3
        @($script:Sleeps) | Should -Be @(45, 45)
        $r.RetryAfter | Should -Be 45
        $r.Line | Should -BeExactly "update ring: Invardia's update service is busy (HTTP 503): no update this run; it is checked again on a later run; Invardia asked to wait 45 seconds"
        $r.Line | Should -Not -Match $script:Jargon
    }
    It 'NEGATIVE a 503 then NO answer in the same check: busy, and the text never says "HTTP 0"' {
        $r = Invoke-RA (New-RAHead @((& $script:Ans 503 ''), (& $script:Ans 0 '')))
        $r.Busy | Should -BeTrue; $r.RingSource | Should -Be ''
        $r.Line | Should -BeExactly "update ring: Invardia's update service was busy and then did not answer: no update this run; it is checked again on a later run"
        $r.Line | Should -Not -Match 'HTTP 0'
    }
    It 'NEGATIVE a 503 then a 500 in the same check: busy, said plainly' {
        $r = Invoke-RA (New-RAHead @((& $script:Ans 503 ''), (& $script:Ans 500 '')))
        $r.Busy | Should -BeTrue; $r.RingSource | Should -Be ''
        $r.Line | Should -BeExactly "update ring: Invardia's update service was busy and then answered HTTP 500: no update this run; it is checked again on a later run"
    }
    It 'a 503 that clears on the retry (then 200 with a ring) is not busy -- the record''s ring' {
        $r = Invoke-RA (New-RAHead @((& $script:Ans 503 ''), (& $script:Ans 200 '{"ring":1}'))) -Own 2
        $r.Busy | Should -BeFalse; $r.Ring | Should -Be 1; $r.RingSource | Should -Be 'record'
    }
    It 'NEGATIVE a 503 then a 409 noRingOnRecord in the same check: busy -- no repeat with the own ring' {
        $h = New-RAHead @((& $script:Ans 503 ''), (& $script:Ans 409 '{"error":"noRingOnRecord"}'))
        $r = Invoke-RA $h -Own 2
        $r.Busy | Should -BeTrue; $r.RingSource | Should -Be ''
        @($h.Bodies | Where-Object { ($_ | ConvertFrom-Json).PSObject.Properties.Name -contains 'ring' }).Count | Should -Be 0
    }
    It 'Invardia''s refusal reason is at most 300 characters in the line' {
        $r = Invoke-RA (New-RAHead @((& $script:Ans 403 (@{ error = ('x' * 1000) })))) -Own 2
        $r.Refused | Should -BeTrue
        $r.Line | Should -Not -Match ('x' * 301)
        $r.Line | Should -Match ('x' * 297 + '\.\.\.')
    }
    It 'NEGATIVE a 200 without a usable ring is MALFORMED -- one call, no ring, no fallback: <Why>' -ForEach @(
        @{ Why = 'ring missing'; Body = '{"version":"3.1.83","sequence":9}' }
        @{ Why = 'ring as text'; Body = '{"version":"3.1.83","ring":"1"}' }
        @{ Why = 'ring 1.5'; Body = '{"version":"3.1.83","ring":1.5}' }
        @{ Why = 'ring 2.0'; Body = '{"version":"3.1.83","ring":2.0}' }
        @{ Why = 'ring 4'; Body = '{"version":"3.1.83","ring":4}' }
        @{ Why = 'ring -1'; Body = '{"version":"3.1.83","ring":-1}' }
        @{ Why = 'ring null'; Body = '{"version":"3.1.83","ring":null}' }
        @{ Why = 'not JSON'; Body = 'ok' }
    ) {
        $h = New-RAHead @((& $script:Ans 200 $Body))
        $r = Invoke-RA $h -Own 2
        $r.Malformed | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''
        $h.Bodies.Count | Should -Be 1
        $r.Line | Should -Match 'did not name a valid update ring' ; $r.Line | Should -Not -Match '"1"'
        $r.Line | Should -Not -Match $script:Jargon
    }
    It 'NEGATIVE <St> is a REFUSAL -- one call, never the own ring' -ForEach @(@{ St = 401 }, @{ St = 403 }, @{ St = 404 }, @{ St = 400 }) {
        $h = New-RAHead @((& $script:Ans $St '{"error":"refused"}'))
        $r = Invoke-RA $h -Own 2
        $r.Refused | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''
        $h.Bodies.Count | Should -Be 1
        $r.Line | Should -Match "did not confirm this installation's update ring \(HTTP $St"
        $r.Line | Should -Not -Match $script:Jargon
    }
    It 'not reached (<St>: no answer / a timeout, 408, a 5xx other than 503) = the own ring, no repeat' -ForEach @(@{ St = 0 }, @{ St = 408 }, @{ St = 500 }, @{ St = 502 }, @{ St = 504 }) {
        $h = New-RAHead @((& $script:Ans $St ''))
        $r = Invoke-RA $h -Own 2
        $r.Ring | Should -Be 2; $r.RingSource | Should -Be 'own'; $r.Refused | Should -BeFalse
        @($h.Bodies | Where-Object { ($_ | ConvertFrom-Json).PSObject.Properties.Name -contains 'ring' }).Count | Should -Be 0
    }
    It '409 noRingOnRecord -> asked again WITH the own ring; a 200 then = the own ring' {
        $h = New-RAHead @((& $script:Ans 409 '{"error":"noRingOnRecord"}'), (& $script:Ans 200 '{"version":"3.1.83","ring":2}'))
        $r = Invoke-RA $h -Own 2
        $r.Ring | Should -Be 2; $r.RingSource | Should -Be 'own'
        $h.Bodies.Count | Should -Be 2
        ($h.Bodies[1] | ConvertFrom-Json).ring | Should -Be 2
        $r.Calls | Should -Be 2
    }
    It '422 fields [ring] (an older Invardia) -> asked again WITH the own ring' {
        $h = New-RAHead @((& $script:Ans 422 '{"fields":["ring"]}'), (& $script:Ans 200 '{"version":"3.1.83","ring":3}'))
        $r = Invoke-RA $h -Own 3
        $r.Ring | Should -Be 3; $r.RingSource | Should -Be 'own'; ($h.Bodies[1] | ConvertFrom-Json).ring | Should -Be 3
    }
    It 'NEGATIVE the repeat counts refusals: 409 then <St> -> refused, nothing pulled' -ForEach @(@{ St = 404 }, @{ St = 409 }, @{ St = 422 }, @{ St = 403 }) {
        $h = New-RAHead @((& $script:Ans 409 '{"error":"noRingOnRecord"}'), (& $script:Ans $St '{"error":"x"}'))
        $r = Invoke-RA $h -Own 2
        $r.Refused | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''
    }
    It 'NEGATIVE the repeat: 409 then 429 -> gives up (Busy), never the own ring' {
        $h = New-RAHead @((& $script:Ans 409 '{"error":"noRingOnRecord"}'), (& $script:Ans 429 ''))
        $r = Invoke-RA $h -Own 2
        $r.Busy | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''
    }
    It 'NEGATIVE the repeat: 409 then 503 (given up) -> busy, never the own ring' {
        $h = New-RAHead @((& $script:Ans 409 '{"error":"noRingOnRecord"}'), (& $script:Ans 503 ''))
        $r = Invoke-RA $h -Own 2
        $r.Busy | Should -BeTrue; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be ''
    }
    It 'the repeat: 409 then 502 -> the own ring (Invardia not reached)' {
        $h = New-RAHead @((& $script:Ans 409 '{"error":"noRingOnRecord"}'), (& $script:Ans 502 ''))
        $r = Invoke-RA $h -Own 2
        $r.Ring | Should -Be 2; $r.RingSource | Should -Be 'own'
    }
    It '409 with no own ring set -> no repeat, no ring (source own: the no-ring reason applies)' {
        $h = New-RAHead @((& $script:Ans 409 '{"error":"noRingOnRecord"}'))
        $r = Invoke-RA $h -Own $null
        $h.Bodies.Count | Should -Be 1; $r.Ring | Should -BeNullOrEmpty; $r.RingSource | Should -Be 'own'
    }
    It 'no install key / no licence -> not asked, the own ring' {
        $h = New-RAHead @((& $script:Ans 200 '{"ring":1}'))
        (Invoke-RA $h -Own 2 -InstallKey '').RingSource | Should -Be 'own'
        (Invoke-RA $h -Own 2 -Licence '').Ring | Should -Be 2
        $h.Bodies.Count | Should -Be 0
    }
    It 'the head address sits beside the manifest address' {
        Get-SIInvardiaHeadUri -ManifestUri 'https://invardia.test/api/updates/securityinsight/manifest' | Should -Be $script:HeadUri
    }
}

Describe 'the updater pulls for the effective ring (Invoke-SIUpdaterFromInvardia, install route)' {
    BeforeEach {
        $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]
        $global:SI_UpdaterResolvedRing = $null; $global:SI_UpdaterRingSource = $null; $global:SI_UpdaterForce = $null; $global:SI_ImageCheckIdle = $null
        $script:W = @{ Vault = @{ 'SI-Invardia-InstallKey' = $script:Key; 'SI-License' = '{"licence":"TEST"}' }; Pulls = (New-Object System.Collections.Generic.List[string]) }
        $w = $script:W
        # the manifest pull: records the body, answers 204 (nothing released) -- nothing to download or roll
        $script:W.Seams = @{
            Http = { param($u, $b, $k, $h) $w.Pulls.Add([string]$b); [pscustomobject]@{ Status = 204; Body = ''; RetryAfter = 0; Error = '' } }.GetNewClosure()
            ReadSecret = { param($n) $w.Vault[$n] }.GetNewClosure()
            WriteSecret = { param($n, $v) $w.Vault[$n] = $v }.GetNewClosure()
            TenantId = { '11111111-2222-3333-4444-555555555555' }
            RetrySleep = { param($s) }
            Now = { [datetime]'2026-12-05T10:00:00Z' }
            RunGate = { param($holder) [pscustomobject]@{ Go = $true; Verdict = 'Go'; Kind = ''; Reason = 'no run is going'; RunId = ''; LockTaken = $false; Holder = '' } }
        }
    }
    BeforeAll {
        function script:Invoke-RARun([object[]]$HeadAnswers, [string]$OwnRing = '2', [string]$Mode = '') {
            $hd = New-RAHead $HeadAnswers
            $script:W.Seams.HeadHttp = $hd.Http
            $e = @{ SI_UPDATER_KEY_VAULT = 'kv-test'; SI_UPDATER_RING = $OwnRing }
            if ($Mode) { $e['SI_UPDATER_MODE'] = $Mode }
            $ringRec = "$($e['SI_UPDATER_RING'])"; $script:W.Seams['InstallRing'] = { $ringRec }.GetNewClosure()   # DATA-SI3-B011: the harness's ring is the RECORDED ring (cfg.InstallState 'Ring'); the job's SI_UPDATER_RING is never read
            $out = @(Invoke-SIUpdaterFromInvardia -Env $e -SubscriptionId 'sub' -ResourceGroup 'rg' -AcrName 'acr' -Store $null -Deployed '3.1.82' `
                        -SIRoot $script:SIRoot -Seams $script:W.Seams -Work (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 6>&1 | ForEach-Object { $_ })
            $lines = @($out | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" } | Where-Object { $_.Trim() })
            [pscustomobject]@{ Code = (@($out | Where-Object { $_ -is [int] }) | Select-Object -Last 1); Log = ($lines -join "`n"); Head = $hd
                               Pulls = @($script:W.Pulls | ForEach-Object { $_ | ConvertFrom-Json })
                               State = $(if ($script:W.Vault['SI-Update-State']) { ConvertFrom-SIInvardiaUpdateState -Json $script:W.Vault['SI-Update-State'] } else { $null }) }
        }
    }
    It 'the record (ring 1) is pulled for, not SI_UPDATER_RING 2; the heartbeat ring and the state say record' {
        $r = Invoke-RARun @((& $script:Ans 200 '{"version":"3.1.83","sequence":9,"ring":1,"ringSource":"record"}')) -OwnRing '2'
        $r.Head.Bodies.Count | Should -Be 1
        ($r.Head.Bodies[0] | ConvertFrom-Json).PSObject.Properties.Name | Should -Not -Contain 'ring'
        @($r.Pulls).Count | Should -BeGreaterThan 0
        @($r.Pulls | Where-Object { $_.ring -ne 1 }).Count | Should -Be 0
        $global:SI_UpdaterResolvedRing | Should -Be 1
        $r.State.ringSource | Should -Be 'record'
    }
    It 'NEGATIVE 429: no manifest pull at all, never the own ring, not the update''s error' {
        $r = Invoke-RARun @((& $script:Ans 429 '')) -OwnRing '2'
        @($r.Pulls).Count | Should -Be 0
        $global:SI_UpdaterResolvedRing | Should -BeNullOrEmpty
        $r.Log | Should -Match 'asked to slow down \(HTTP 429\)'
        $r.Log | Should -Not -Match 'Invardia asked to wait'
        ($global:SI_UpdaterFailures | Measure-Object).Count | Should -Be 0
        $r.Code | Should -Be 0
        $r.State.code.lastAction | Should -Be 'waiting'
        "$($r.State.lastError)" | Should -Be ''
        # no stored wait (UPDATE-RETRY-AFTER-1): the next scheduled check asks again
        $r.State.code.nextTryUtc | Should -BeNullOrEmpty
    }
    It 'NEGATIVE malformed (ring as text): no manifest pull, reported once in the run record in plain words' {
        $r = Invoke-RARun @((& $script:Ans 200 '{"version":"3.1.83","ring":"1"}')) -OwnRing '2'
        @($r.Pulls).Count | Should -Be 0
        $r.Head.Bodies.Count | Should -Be 1
        @($global:SI_UpdaterFailures | Where-Object { $_.Step -eq 'manifest' -and $_.Text -match 'did not name a valid update ring' }).Count | Should -Be 1
        $r.State.code.lastAction | Should -Be 'refused'
        $r.State.code.lastReason | Should -Not -Match $script:Jargon
        $r.State.code.lastReason | Should -Match "^Invardia's update service did not name a valid update ring for this installation"
    }
    It 'NEGATIVE 403: no manifest pull, never the own ring; the Updates panel''s reason is plain' {
        $r = Invoke-RARun @((& $script:Ans 403 '{"error":"installKeyBound"}')) -OwnRing '2'
        @($r.Pulls).Count | Should -Be 0
        $r.State.code.lastReason | Should -BeExactly "Invardia's update service did not confirm this installation's update ring (HTTP 403: installKeyBound): no update this run; it is checked again on the next run"
    }
    It 'NEGATIVE the repeat: 409 then 404 -> no manifest pull' {
        $r = Invoke-RARun @((& $script:Ans 409 '{"error":"noRingOnRecord"}'), (& $script:Ans 404 '')) -OwnRing '2'
        $r.Head.Bodies.Count | Should -Be 2
        @($r.Pulls).Count | Should -Be 0
    }
    It 'NEGATIVE Invardia busy (503 given up): NO manifest pull, never the own ring -- waiting, not an error, Retry-After kept' {
        $r = Invoke-RARun @((& $script:Ans 503 '' 120)) -OwnRing '2'
        $r.Head.Bodies.Count | Should -Be 3
        @($r.Pulls).Count | Should -Be 0
        ($global:SI_UpdaterFailures | Measure-Object).Count | Should -Be 0
        $r.State.code.lastAction | Should -Be 'waiting'
        "$($r.State.lastError)" | Should -Be ''
        $r.State.code.nextTryUtc | Should -BeNullOrEmpty -Because 'no wait is stored, whatever Retry-After said'
        $r.Log | Should -Match 'is busy \(HTTP 503\)'
        $r.Log | Should -Match 'Invardia asked to wait 120 seconds'
    }
    It 'Invardia not reached (no answer): the own ring 2 is pulled for, source own' {
        $r = Invoke-RARun @((& $script:Ans 0 '')) -OwnRing '2'
        @($r.Pulls).Count | Should -BeGreaterThan 0
        @($r.Pulls | Where-Object { $_.ring -ne 2 }).Count | Should -Be 0
        $r.State.ringSource | Should -Be 'own'
    }
    It 'NEGATIVE a wait an older updater stored (nextTryUtc <When>) is ignored: the scheduled check asks /head and the manifest, the wait is cleared' -ForEach @(
        @{ When = '30 minutes ahead'; At = '2026-12-05T10:30:00' }
        @{ When = 'a day ahead'; At = '2026-12-06T10:00:00' }
    ) {
        $st = ConvertFrom-SIInvardiaUpdateState -Json $null
        $st.code.nextTryUtc = [datetime]::SpecifyKind([datetime]$At, 'Utc'); $st.code.lastAction = 'waiting'
        $st.templates.nextTryUtc = [datetime]::SpecifyKind([datetime]$At, 'Utc')
        $script:W.Vault['SI-Update-State'] = ConvertTo-SIInvardiaUpdateStateJson -State $st
        $r = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $r.Head.Bodies.Count | Should -Be 1
        @($r.Pulls).Count | Should -BeGreaterThan 0
        @($r.Pulls | Where-Object { $_.ring -ne 1 }).Count | Should -Be 0
        $r.State.code.nextTryUtc | Should -BeNullOrEmpty
        $r.Log | Should -Not -Match 'not asked this run'
    }
    It 'NEGATIVE a busy check stores no wait: the very next scheduled check (a wake-up minutes later) asks /head again' {
        $r1 = Invoke-RARun @((& $script:AnsH 429 '7200')) -OwnRing '2'
        $r1.Head.Bodies.Count | Should -Be 1 -Because 'over 120 s: given up at once'
        $r1.State.code.nextTryUtc | Should -BeNullOrEmpty
        $r2 = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $r2.Head.Bodies.Count | Should -Be 1
        @($r2.Pulls).Count | Should -BeGreaterThan 0
    }
    It 'NEGATIVE the manifest pull''s 429 stores no wait and guesses none: the next scheduled check asks the manifest again' {
        $w = $script:W
        $script:W.Seams.Http = { param($u, $b, $k, $h) $w.Pulls.Add([string]$b); [pscustomobject]@{ Status = 429; Body = ''; RetryAfter = 0; RetryAfterHeader = ''; Error = '' } }.GetNewClosure()
        $r1 = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $r1.State.code.lastAction | Should -Be 'waiting'
        $r1.State.code.lastReason | Should -Not -Match 'asked to wait|3600'
        $r1.State.code.nextTryUtc | Should -BeNullOrEmpty
        $n1 = $script:W.Pulls.Count
        $null = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $script:W.Pulls.Count | Should -BeGreaterThan $n1
    }
    It 'NEGATIVE a stopped check (<What>) keeps the last run''s ring source and ring -- never '''' written over them' -ForEach @(
        @{ What = '403'; Answers = @(@{ S = 403; B = '{"error":"x"}' }) }
        @{ What = '429'; Answers = @(@{ S = 429; B = '' }) }
        @{ What = 'malformed'; Answers = @(@{ S = 200; B = '{"ring":"1"}' }) }
    ) {
        $st = ConvertFrom-SIInvardiaUpdateState -Json $null
        $st.ringSource = 'record'; $st.code.lastRing = 1
        $script:W.Vault['SI-Update-State'] = ConvertTo-SIInvardiaUpdateStateJson -State $st
        $r = Invoke-RARun @($Answers | ForEach-Object { & $script:Ans $_.S $_.B }) -OwnRing '2'
        @($r.Pulls).Count | Should -Be 0
        $r.State.ringSource | Should -Be 'record'
        $global:SI_UpdaterRingSource | Should -Be 'record'
        $global:SI_UpdaterResolvedRing | Should -Be 1
    }
    It 'NEGATIVE a forced "Update now" during a stopped check installs nothing and says why (the manifest was not read)' {
        $global:SI_UpdaterForce = @{ Version = '3.1.83'; Refused = '' }
        $r = Invoke-RARun @((& $script:Ans 403 '{"error":"x"}')) -OwnRing '2'
        @($r.Pulls).Count | Should -Be 0
        $global:SI_UpdaterForce.Refused | Should -Match 'manifest was not read this run'
        $global:SI_UpdaterForce.Refused | Should -Not -Match 'serves  ?,'
        # says WHY: the stopped ring check's own words
        $global:SI_UpdaterForce.Refused | Should -Match "\(Invardia's update service did not confirm this installation's update ring \(HTTP 403: x\)"
        $r.Code | Should -Be 0
    }
    It 'NEGATIVE a forced "Update now" while Invardia is busy installs nothing and says why' {
        $global:SI_UpdaterForce = @{ Version = '3.1.83'; Refused = '' }
        $r = Invoke-RARun @((& $script:Ans 503 '')) -OwnRing '2'
        @($r.Pulls).Count | Should -Be 0
        $global:SI_UpdaterForce.Refused | Should -Match "manifest was not read this run \(Invardia's update service is busy \(HTTP 503\)"
    }
    It 'the Community route asks no record and reports no ring source ('''' -- as PIM), whatever an earlier run stored' {
        $st = ConvertFrom-SIInvardiaUpdateState -Json $null; $st.ringSource = 'record'
        $script:W.Vault['SI-Update-State'] = ConvertTo-SIInvardiaUpdateStateJson -State $st
        $script:W.Vault.Remove('SI-License')
        $script:W.Seams.ReadEdition = { 'community' }
        $script:W.Seams.GetManifest = { param($u) [pscustomobject]@{ Status = 204; Body = ''; RetryAfter = 0; RetryAfterHeader = ''; Error = '' } }
        $r = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $r.Head.Bodies.Count | Should -Be 0
        $global:SI_UpdaterRingSource | Should -Be ''
        if ($r.State) { "$($r.State.ringSource)" | Should -Be '' }
    }
    It 'NEGATIVE the image check with a stopped ring check: no pull, no failure recorded, ends quietly' {
        $r = Invoke-RARun @((& $script:Ans 403 '{"error":"x"}')) -OwnRing '2' -Mode 'image-check'
        @($r.Pulls).Count | Should -Be 0
        ($global:SI_UpdaterFailures | Measure-Object).Count | Should -Be 0
        $r.Code | Should -Be 0
        $global:SI_ImageCheckIdle | Should -BeTrue
    }
    It 'a 204 (nothing released) records the ring pulled for as the last ring' {
        $r = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $r.State.code.lastAction | Should -Be 'none'
        $r.State.code.lastRing | Should -Be 1
    }
    It 'the compact row the heartbeat reads carries ringSource' {
        $r = Invoke-RARun @((& $script:Ans 200 '{"ring":1}')) -OwnRing '2'
        $st = ConvertFrom-SIInvardiaUpdateState -Json $script:W.Vault['SI-Update-State']
        (ConvertTo-SIInvardiaUpdateStateJson -State $st -Compact | ConvertFrom-Json).ringSource | Should -Be 'record'
    }
}

Describe 'the heartbeat sends Update.ringSource (RING-AUTHORITY-1 4(d), Invardia''s shared Update contract)' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        $script:HbNow = [datetime]::SpecifyKind([datetime]'2026-12-05T10:00:00', 'Utc')
        function script:UpdRow([string]$Txt) { [pscustomobject]@{ K = 'state'; Name = 'UpdateState'; S = $null; T1 = $script:HbNow; T2 = $null; T3 = $null; T4 = $null; N1 = $null; N2 = $null; Txt = $Txt; Txt2 = $null } }
    }
    It 'ringSource <Rs> from the compact state goes after the agreed five and passes the field check' -ForEach @(@{ Rs = 'record' }, @{ Rs = 'own' }) {
        $u = Get-SIHeartbeatUpdate -Rows @((UpdRow ('{"source":"invardia","ringSource":"' + $Rs + '","lastCheckUtc":"2026-12-05T03:00:00Z","code":{"version":"3.1.83","sequence":9,"ring":1,"action":"current","applied":9,"hold":""},"error":""}'))) -Installed '3.1.83' -UpdaterCron '' -NowUtc $script:HbNow
        @($u.PSObject.Properties.Name) | Should -Be @('installed', 'available', 'lastUpdaterRunUtc', 'lastUpdaterResult', 'nextUpdateUtc', 'ringSource')
        $u.ringSource | Should -BeExactly $Rs
        Test-SIHeartbeatField -Name 'Update' -Value $u | Should -Be ''
        # carried when signal / runningImages are added
        $us = Add-SIHeartbeatUpdateSignal -Update $u -Signal ([pscustomobject][ordered]@{ raisedAt = '2026-12-05T09:00:00Z'; startedUtc = '2026-12-05T09:01:00Z' })
        @($us.PSObject.Properties.Name)[5, 6] | Should -Be @('ringSource', 'signal')
        Test-SIHeartbeatField -Name 'Update' -Value $us | Should -Be ''
    }
    It 'NEGATIVE no ringSource (an updater before 3.1.83) or an unknown value: the key is left out, never null' -ForEach @(@{ Txt = '{"source":"invardia","code":{"version":"3.1.82","action":"current"}}' }, @{ Txt = '{"source":"invardia","ringSource":"guess","code":{"version":"3.1.82","action":"current"}}' }) {
        $u = Get-SIHeartbeatUpdate -Rows @((UpdRow $Txt)) -Installed '3.1.82' -UpdaterCron '' -NowUtc $script:HbNow
        @($u.PSObject.Properties.Name) | Should -Not -Contain 'ringSource'
    }
    It 'NEGATIVE the field check refuses a ringSource that is not record / own' {
        $u = Get-SIHeartbeatUpdate -Rows @((UpdRow '{"source":"invardia","ringSource":"own","code":{"version":"3.1.83","action":"current"}}')) -Installed '3.1.83' -UpdaterCron '' -NowUtc $script:HbNow
        $u.ringSource = 'Record'
        Test-SIHeartbeatField -Name 'Update' -Value $u | Should -Match 'ringSource'
    }
}
