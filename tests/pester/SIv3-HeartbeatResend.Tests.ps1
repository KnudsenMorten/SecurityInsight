#Requires -Version 7.0
<#
    #1719: A SLOW ANSWER IS NOT A REFUSAL. Until 3.1.103 every send Invardia did not answer with "ok" -- a 5-second timeout too -- went again
    without the optional fields (Update, with the running images, among them). Now: a timeout, no answer, a 5xx or a 429 sends the same WHOLE
    heartbeat once more; only a refusal (a 4xx) drops fields, and only the ones it names when it names them. OFFLINE.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/SI-TelemetrySend.ps1')
    $script:Ctx = [pscustomobject]@{ Endpoint = 'https://example.invalid/u'; AccessCode = 'x'; Mode = 'identified'; Connected = $true }
    function script:New-Hb([string]$Kind = 'heartbeat') { [pscustomobject]@{ Kind = $Kind; Update = @{ runningImages = @(1, 2) }; Jobs = @{ a = 1 }; Security = @{ b = 2 } } }
    # a transport that answers in turn and keeps the field names of every record it was given
    function script:New-Wire([object[]]$Answers) {
        $script:Seen = [System.Collections.Generic.List[string]]::new(); $script:Pauses = [System.Collections.Generic.List[int]]::new(); $script:Answers = $Answers; $script:Waits = [System.Collections.Generic.List[int]]::new()
        { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Waits.Add([int]$TimeoutSec)
          $script:Seen.Add((@($Record.PSObject.Properties.Name | Sort-Object) -join ',')); $script:Answers[[Math]::Min($script:Seen.Count, $script:Answers.Count) - 1] }
    }
    $script:Ok = [pscustomobject]@{ Status = 'ok'; Reason = 'uplink accepted' }
    function script:New-Fail([int]$Http, [string[]]$Fields = @()) { [pscustomobject]@{ Status = 'failed'; Reason = "uplink POST failed ($Http)"; HttpStatus = $Http; RefusedFields = $Fields } }
    $script:Whole = 'Jobs,Kind,Security,Update'
}

Describe 'the heartbeat after an answer that is not ok (#1719)' -Tag 'none' {
    It '<name>: the same WHOLE record once more, no field dropped' -TestCases @(@{ name = 'a timeout / no answer'; http = 0 }, @{ name = 'a 503'; http = 503 }, @{ name = 'too many requests (429)'; http = 429 }, @{ name = 'a 408'; http = 408 }) {
        $w = New-Wire @((New-Fail $http), $script:Ok)
        $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) $script:Pauses.Add([int]$s) }
        $r.Result.Status | Should -Be 'ok'; @($script:Seen) | Should -Be @($script:Whole, $script:Whole); $script:Pauses.Count | Should -Be 1; $script:Pauses[0] | Should -BeGreaterOrEqual 30; $script:Pauses[0] | Should -BeLessOrEqual 60
    }
    It 'slow twice: said as failed, two whole tries, never a shortened one' {
        $w = New-Wire @((New-Fail 0))
        $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) $script:Pauses.Add([int]$s) }
        $r.Result.Status | Should -Be 'failed'; @($script:Seen) | Should -Be @($script:Whole, $script:Whole); $script:Pauses.Count | Should -Be 1; $script:Pauses[0] | Should -BeGreaterOrEqual 30; $script:Pauses[0] | Should -BeLessOrEqual 60
    }
    It 'a run record is sent once (its own retry sends it later), whole' {
        $w = New-Wire @((New-Fail 0)); $null = Send-SITelemetryRecordWithFallback -Record (New-Hb 'run') -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) $script:Pauses.Add([int]$s) }
        @($script:Seen) | Should -Be @($script:Whole)
    }
    It 'a refusal that names a field costs only that field; a name inside it counts for it' {
        $w = New-Wire @((New-Fail 422 @('Security.domains[0].x')), $script:Ok)
        $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) $script:Pauses.Add([int]$s) }
        $r.Result.Status | Should -Be 'ok'; @($script:Seen) | Should -Be @($script:Whole, 'Jobs,Kind,Update')
    }
    It 'a refusal that names nothing, or a field that is none of the optional ones: the optional fields go, as before' {
        foreach ($f in @(, @()), @(, @('somethingElse'))) {
            $w = New-Wire @((New-Fail 422 $f[0]), $script:Ok); $null = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) $script:Pauses.Add([int]$s) }
            $script:Seen[0] | Should -Be $script:Whole; $script:Seen[-1] | Should -Be 'Kind'
        }
    }
    It 'refused, and the shortened one is slow: failed, nothing more is dropped' {
        $w = New-Wire @((New-Fail 422 @('Jobs')), (New-Fail 0)); $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) $script:Pauses.Add([int]$s) }
        $r.Result.Status | Should -Be 'failed'; @($script:Seen) | Should -Be @($script:Whole, 'Kind,Security,Update')
    }
    It 'what a failed post was: the HTTP status and the names a refusal carries; a body that is no JSON, or none = no names' {
        $e = { param($Code, $Body) $x = [System.Management.Automation.ErrorRecord]::new([Microsoft.PowerShell.Commands.HttpResponseException]::new('no', [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$Code)), 'x', 'NotSpecified', $null)
               if ($Body) { $x.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($Body) }; $x }
        $r = Get-SIUplinkRefusal -ErrorRecord (& $e 422 '{"error":"invalid","fields":["Update.phase","bad name!"]}'); $r.HttpStatus | Should -Be 422; @($r.Fields) | Should -Be @('Update.phase')
        $r = Get-SIUplinkRefusal -ErrorRecord (& $e 503 '<html>'); $r.HttpStatus | Should -Be 503; @($r.Fields).Count | Should -Be 0; $r.RetryAfterSeconds | Should -Be 0
        $x = & $e 429 ''; $x.Exception.Response.Headers.TryAddWithoutValidation('Retry-After', '90') | Should -BeTrue; (Get-SIUplinkRefusal -ErrorRecord $x).RetryAfterSeconds | Should -Be 90
        $t = [System.Management.Automation.ErrorRecord]::new([System.Threading.Tasks.TaskCanceledException]::new('The request was canceled due to the configured HttpClient.Timeout of 5 seconds elapsing.'), 'x', 'NotSpecified', $null)
        (Get-SIUplinkRefusal -ErrorRecord $t).HttpStatus | Should -Be 0
    }
    It 'the 15-minute jobs start at a random second of the first minute: in a container job only, never for an execution somebody waits for' {
        $script:Slept = [System.Collections.Generic.List[int]]::new(); $sl = { param($s) $script:Slept.Add([int]$s) }
        $got = @(1..200 | ForEach-Object { Wait-SIStartOffset -Execution 'job-1' -Sleep $sl })
        ($got | Measure-Object -Maximum).Maximum | Should -BeLessOrEqual 60; ($got | Measure-Object -Minimum).Minimum | Should -BeGreaterOrEqual 0
        @($got | Select-Object -Unique).Count | Should -BeGreaterThan 10; @($script:Slept) | Should -Be @($got | Where-Object { $_ -gt 0 })
        $no = { param($s) throw 'no wait here' }
        Wait-SIStartOffset -Execution '' -Sleep $no | Should -Be 0; Wait-SIStartOffset -Execution 'job-1' -Skip -Sleep $no | Should -Be 0
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/heartbeat/Invoke-SIHeartbeat.ps1')) | Should -Match 'Wait-SIStartOffset -Skip:\(\[bool\][^\r\n]*SI_HEARTBEAT_EXTRA'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1')) | Should -Match '(?s)-ieq ''image-check''[^\r\n]{0,120}\$null = Wait-SIStartOffset \}.*\$null = Invoke-SIUpdaterSupportQueryRegisterStep.*Invoke-SIUpdaterImageCheckRun -Env' -Because 'the wait comes before the first call to Invardia'
    }
    It 'the pause: 30 s + 0-30, a longer Retry-After of a 429 / 503 (at most 5 minutes); none that would pass the run''s end' {
        $now = [datetime]'2026-12-19T03:00:00Z'; $end = $now.AddMinutes(11)
        $f = { param($Http, $Ra) [pscustomobject]@{ Status = 'failed'; HttpStatus = $Http; RetryAfterSeconds = $Ra } }
        $p = { param($r, $u) Get-SIHeartbeatRetryPause -Result $r -Extra 10 -UntilUtc $u -NowUtc $now }
        & $p (& $f 0 0) $end | Should -Be 40
        & $p (& $f 503 120) $end | Should -Be 120; & $p (& $f 429 5) $end | Should -Be 40; & $p (& $f 500 120) $end | Should -Be 40
        & $p (& $f 429 3600) $end | Should -Be 300
        & $p (& $f 0 0) $now.AddSeconds(69) | Should -Be -1; & $p (& $f 0 0) $now.AddSeconds(70) | Should -Be 40
        & $p (& $f 0 0) $null | Should -Be 40; & $p (& $f 503 120) $null | Should -Be -1
    }
    It 'no time left for a second try: failed after ONE whole try, no pause' {
        $w = New-Wire @((New-Fail 0)); $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddSeconds(5)) -RetrySleep { param($s) throw 'no pause' }
        $r.Result.Status | Should -Be 'failed'; @($script:Seen) | Should -Be @($script:Whole)
    }
    It 'a heartbeat no run end is given for (an engine''s, the pipeline runner''s) is tried once, with no pause: it never slows a run' {
        $w = New-Wire @((New-Fail 0)); $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetrySleep { param($s) throw 'no pause' }
        $r.Result.Status | Should -Be 'failed'; @($script:Seen) | Should -Be @($script:Whole)
    }
    It 'every heartbeat the job sends carries the end of its run' {

        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/heartbeat/Invoke-SIHeartbeat.ps1'))
        [regex]::Matches($t, '= Send-SIHeartbeatTick ').Count | Should -Be ([regex]::Matches($t, '= Send-SIHeartbeatTick -RunStore \$runStore -RetryUntilUtc \(\$script:SITickStartedUtc').Count)
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/_shared/SI-HeartbeatJob.ps1')) | Should -Match 'HeartbeatTimeoutSec -RetryUntilUtc \$RetryUntilUtc'
    }
    It 'the heartbeat waits 30 seconds for the answer' {
        (Get-SITelemetrySendState).HeartbeatTimeoutSec | Should -Be 30
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/_shared/SI-HeartbeatJob.ps1')) | Should -Match 'Send-SITelemetryRecordWithFallback -Record \$w [^\r\n]*\.HeartbeatTimeoutSec'
    }
}