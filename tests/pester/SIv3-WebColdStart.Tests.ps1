#Requires -Version 7.0
<#
    A COLD START IS NOT A FAILURE (Invardia WEBAPP-ONDEMAND-1, seen live at EPS; SI #1519): a web app scaled to zero answers its
    first request only once a replica has started -- often more than the 30 / 60 s an update's ask waited. What these tests
    keep true (container\updater\_shared\SI-UpdaterWebApp.ps1):
      * the post-update smoke (Wait-SIUpdaterWebHealthy) waits at least 90 s on its first /healthz ask AND on its one retry,
        later asks 30 s; the retry is always made, also when the cold start used up the grace period;
      * the updater's request without a sign-in (Invoke-SIUpdaterAnonymousProbe: the sign-in checks, the web app move's
        /healthz) waits at least 90 s on the FIRST request of an update to a host and sends an unanswered one ONCE more;
        once a host has answered, a request waits 60 s and is sent once, as before.
    Offline: the HTTP send is a seam / a mock.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
}

Describe 'the post-update smoke allows a cold start' -Tag 'none' {
    BeforeEach { Mock Start-Sleep { } }
    It 'the first ask and its retry wait 90 s, later asks 30 s; a 200 on the third ask is healthy' {
        $script:Asks = New-Object System.Collections.Generic.List[int]
        Mock Invoke-SIUpdaterHealthProbe { $script:Asks.Add($TimeoutSec); if ($script:Asks.Count -lt 3) { 0 } else { 200 } }
        $w = Wait-SIUpdaterWebHealthy -App 'ca-si-management' -Fqdn 'web.example.io' -GraceSeconds 300 -PollSeconds 0
        $w.Ok | Should -BeTrue
        ($script:Asks -join ',') | Should -Be '90,90,30'
    }
    It 'a first ask that went unanswered is always asked once more -- also with no grace period left' {
        $script:Asks = New-Object System.Collections.Generic.List[int]
        Mock Invoke-SIUpdaterHealthProbe { $script:Asks.Add($TimeoutSec); if ($script:Asks.Count -lt 2) { 0 } else { 200 } }
        $w = Wait-SIUpdaterWebHealthy -App 'ca-si-management' -Fqdn 'web.example.io' -GraceSeconds 0 -PollSeconds 0
        $w.Ok | Should -BeTrue -Because 'the one retry answered'
        $script:Asks.Count | Should -Be 2
    }
    It 'an app that never answers is still not healthy (the cold start is allowed, not assumed)' {
        Mock Invoke-SIUpdaterHealthProbe { 0 }
        $w = Wait-SIUpdaterWebHealthy -App 'ca-si-management' -Fqdn 'web.example.io' -GraceSeconds 10 -PollSeconds 0
        $w.Ok | Should -BeFalse
        $w.Why | Should -Match '/healthz did not answer 200'
    }
    It 'the cold-start time is 90 s' { $script:SIUpdaterColdStartSeconds | Should -BeGreaterOrEqual 90 }
}

Describe 'the request without a sign-in allows a cold start on the first request to a host' {
    BeforeEach { $script:SIUpdaterWarmHosts.Clear() }
    It 'first request to a host: >= 90 s, an unanswered one sent ONCE more; then the host is warm: 60 s, sent once' {
        $sent = New-Object System.Collections.Generic.List[string]
        $n = @{ v = 0 }
        $send = { param([string]$U, [int]$Seconds) $sent.Add("$Seconds $U"); $n.v++; if ($n.v -eq 1) { [pscustomobject]@{ Status = 0; Location = '' } } else { [pscustomobject]@{ Status = 302; Location = 'https://login.microsoftonline.com/x' } } }.GetNewClosure()
        $p = Invoke-SIUpdaterAnonymousProbe -Url 'https://web.example.io/' -Send $send
        [int]$p.Status | Should -Be 302
        ($sent -join '|') | Should -Be '90 https://web.example.io/|90 https://web.example.io/'
        $sent.Clear()
        $null = Invoke-SIUpdaterAnonymousProbe -Url 'https://web.example.io/healthz' -Send $send
        ($sent -join '|') | Should -Be '60 https://web.example.io/healthz'
    }
    It 'a host that never answers: two tries, no answer (Status 0), and it stays cold' {
        $sent = New-Object System.Collections.Generic.List[string]
        $send = { param([string]$U, [int]$Seconds) $sent.Add("$Seconds"); [pscustomobject]@{ Status = 0; Location = '' } }.GetNewClosure()
        [int](Invoke-SIUpdaterAnonymousProbe -Url 'https://cold.example.io/' -Send $send).Status | Should -Be 0
        $sent.Count | Should -Be 2
        $script:SIUpdaterWarmHosts.Contains('cold.example.io') | Should -BeFalse
    }
}
