#Requires -Version 5.1
<#
    3.1.121 -- Invardia took the heartbeat and left one unknown field out: HTTP 2xx with Detail.Dropped = the field's name
    (LastRun.reportsNotComplete, LastRun.reportsNotApplicable), everything else kept. For SI that is a TAKEN report:
      * the heartbeat: sent once, status sent, every field still in it, no warning, no resend without fields, nothing held
        back for the next one -- the next heartbeat sends the same fields again;
      * a kept run report (the outbox): taken, deleted, the next one goes.
    The answer goes through SI's REAL sender (Send-SITelemetryUplink); only the web call is a fake. OFFLINE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UplinkOutbox.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-25T10:07:00', [DateTimeKind]::Utc)
    $script:Answer = '{"ok":true,"Detail":{"Dropped":["LastRun.reportsNotComplete","LastRun.reportsNotApplicable"]}}'
    $script:Ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'x'; Edition = 'pro'; LicenceState = 'valid'
                   Version = '3.1.121'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 0; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''
                   EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
    # the finished run whose LastRun carries both new fields
    $t0 = $script:Now.AddHours(-9)
    $script:Rows = @(
        [pscustomobject]@{ K = 'run'; Id = 'flow-20261225-0100'; S = 'Succeeded'; Trg = 'schedule'; FromStep = $null; Scope = 'pipeline'; T1 = $t0; T2 = $t0.AddHours(7); N1 = $null; Job = $null; Txt = $null },
        [pscustomobject]@{ K = 'step'; Id = 'flow-20261225-0100'; S = 'Success'; Trg = $null; FromStep = $null; Scope = $null; T1 = $t0; T2 = $t0.AddHours(6); N1 = 1; N2 = 1; Job = 'risk-analysis-detailed'; Txt = $null })
    $script:ReportRows = @(
        [pscustomobject]@{ K = 'run'; G = 'Detailed'; R = $null; S = '1'; Why = $null; Ever = $null },
        [pscustomobject]@{ K = 'now'; G = 'Detailed'; R = 'A_Detailed'; S = 'Complete'; Why = $null; Ever = '1' },
        [pscustomobject]@{ K = 'now'; G = 'Detailed'; R = 'B_Detailed'; S = 'NotComplete'; Why = 'x'; Ever = '1' })
    function script:Send-Heartbeat {
        # the production transport (a test session must name one)
        $tr = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) Send-SITelemetryUplink -Record $Record -Endpoint $Endpoint -AccessCode $AccessCode -TimeoutSec $TimeoutSec }
        Send-SIHeartbeatTick -Context $script:Ctx -Transport $tr -Now $script:Now -HeartbeatCounts { @{} } -FieldSwitch @{ LastRun = $true } -LastRunRows $script:Rows -LastRunReportRows $script:ReportRows -LastRunOffRows @() -WarningVariable warned -WarningAction SilentlyContinue 6>$null
        $script:Warned = @($warned)
    }
}

Describe 'an answer that names a left-out field is a taken report' -Tag 'none' {
    BeforeEach {
        $script:Posts = New-Object System.Collections.Generic.List[string]
        $script:Reply = $script:Answer
        $global:SI_HeartbeatJobWarned = $null; $global:SI_UplinkCausesWarned = $null; $global:SI_ReleaseControlWarned = $null; $global:SI_TelemetryHalted = $null; $global:SI_Telemetry_Enabled = $null
        Mock Test-SITelemetryCommunitySendAllowed { [pscustomobject]@{ Allowed = $true; Reason = '' } }
        Mock Invoke-RestMethod { $script:Posts.Add([string]$Body); $script:Reply | ConvertFrom-Json }
    }
    AfterAll { $global:SI_HeartbeatJobWarned = $null; $global:SI_UplinkCausesWarned = $null; $global:SI_ReleaseControlWarned = $null }

    It 'SI''s sender reads it as taken, and reads nothing else out of it' {
        $r = Send-SITelemetryUplink -Record ([pscustomobject]@{ Kind = 'heartbeat' }) -Endpoint 'https://stub.example.test/report' -AccessCode 'x'
        $r.Status | Should -Be 'ok'; $r.Sent | Should -BeTrue
        $r.SupersededBy | Should -Be ''; $r.EnvironmentId | Should -Be ''; $r.SupportState | Should -Be ''; $r.SupportLevel | Should -Be ''
    }
    It 'the heartbeat: sent once, LastRun still in it, no warning, no word that a field was not taken' {
        $r = Send-Heartbeat
        $r.Status | Should -Be 'sent'
        $script:Posts.Count | Should -Be 1 -Because 'nothing is sent again'
        $script:Posts[0] | Should -Match '"LastRun":\{'
        $script:Posts[0] | Should -Match '"reportsNotComplete":\{' -Because 'the field the answer names was in the report'
        $script:Warned.Count | Should -Be 0
        $global:SI_HeartbeatJobWarned | Should -BeNullOrEmpty
        $global:SI_UplinkCausesWarned | Should -BeNullOrEmpty
        # the heartbeat of this test has no Support app, and the tick says so in its own words: that part is not about a field
        $said = "$($r.Reason)".Replace("the Support app's access could not be read", '')
        $said | Should -Match 'fields: .*LastRun' -Because 'the tick names what it sent'
        $said | Should -Not -Match 'did not take|could not|sent again without'
        $r.SupportState | Should -Be '' -Because 'an answer that says nothing about support closes nothing'
    }
    It 'the next heartbeat sends the same fields again: nothing is held back' {
        $null = Send-Heartbeat; $null = Send-Heartbeat
        $script:Posts.Count | Should -Be 2
        $names = { param($j) @(($j | ConvertFrom-Json).PSObject.Properties.Name | Where-Object { $_ -ne 'Seq' }) -join ',' }
        (& $names $script:Posts[1]) | Should -BeExactly (& $names $script:Posts[0])
    }
    It 'CONTROL: a post that was not taken is still a failed one' {
        Mock Invoke-RestMethod { $script:Posts.Add([string]$Body); throw 'Response status code does not indicate success: 400 (Bad Request).' }
        $r = Send-Heartbeat
        $r.Status | Should -Be 'failed'
    }
    It 'the outbox: both kept reports are taken and deleted, the drain does not stop' {
        $script:Kept = New-Object System.Collections.Generic.List[object]
        foreach ($i in 1, 2) { $script:Kept.Add([pscustomobject]@{ OutboxId = $i; Job = 'si-endpoint'; Kind = 'run'; RecordJson = ('{"Schema":2,"Kind":"run","Product":"securityinsight","Job":"si-endpoint","Seq":' + $i + '}'); CreatedUtc = $script:Now }) }
        $script:NotTaken = 0
        $db = {
            param($Sql, $P, $Mode)
            if ($Sql -eq (Get-SIUplinkOutboxReadSql)) { return , @($script:Kept.ToArray()) }
            if ($Sql -eq (Get-SIUplinkOutboxTakenSql)) { $x = @($script:Kept | Where-Object { $_.OutboxId -eq [long]$P.Id })[0]; if ($x) { [void]$script:Kept.Remove($x) }; return }
            if ($Sql -eq (Get-SIUplinkOutboxNotTakenSql)) { $script:NotTaken++; return }
            throw "unexpected statement: $Sql"
        }
        $tr = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) Send-SITelemetryUplink -Record $Record -Endpoint $Endpoint -AccessCode $AccessCode -TimeoutSec $TimeoutSec }
        $send = { param($Record) (Send-SITelemetryRecordWithFallback -Record $Record -Transport $tr -Context $script:Ctx -NowUtc $script:Now).Result }
        $d = Invoke-SIUplinkOutboxDrain -Invoke $db -Send $send -NowUtc $script:Now -Sleep { param($s) }
        $d.Sent | Should -Be 2; $d.Stopped | Should -BeFalse
        $script:Kept.Count | Should -Be 0; $script:NotTaken | Should -Be 0
        $script:Posts.Count | Should -Be 2 -Because 'one post each'
    }
}
