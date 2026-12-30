#Requires -Version 5.1
<#
    MAIL THAT IS NOT SET UP NEVER FAILS A RUN (REQUIREMENTS #1603).

    Live 2026-12-05/06 at a customer's dev install: report mail was on, SI_Mail_Mode was sharedMailbox and no shared mailbox
    was chosen. The Detailed Risk Analysis step threw "MAIL PRE-FLIGHT FAILED", exited 1 three times, and four later steps
    were skipped. What this file keeps true:
      * Resolve-SIReportMailPreflight: mail wanted but not set up (no shared mailbox, an SMTP relay without its password,
        no mode at all) = the mail is SKIPPED with ONE plain warning that says what is missing and where to set it
        (Settings > E-mail, setup\Set-SIMail.ps1) and names si-mail-1105; switched off on purpose = information; set up = sent;
      * the run's note si-mail-1105 is added once (the run report carries it as a Reports[] item);
      * Risk Analysis no longer throws for a mail setup (the shared-mailbox pre-flight, the SMTP pre-flight, no recipients);
      * the data sync says the same one warning + code while a report mail is switched on, information while none is;
      * the catalogue knows si-mail-1105 (both copies identical, customer, no ticket).
    Offline: no tenant, no database.
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-MailTransport.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-RaMailOutbox.ps1')
    $raw = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
    $raw = [regex]::Replace($raw, '(?s)<#.*?#>', '')
    $script:RaNC = (($raw -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    $script:Catalogue = @([IO.File]::ReadAllText((Join-Path $script:Root 'data-model\errors.locked.json')) | ConvertFrom-Json)
}

AfterAll { $global:SI_RunNoteCodes = $null }

Describe 'Resolve-SIReportMailPreflight: a mail setup that is missing skips the mail, never the report' -Tag 'none' {
    BeforeEach { $global:SI_RunNoteCodes = $null }
    It 'the live case: shared mailbox mode, no shared mailbox -- skipped, one plain warning naming what is missing and where to set it' {
        $s = Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'sharedMailbox' }
        @($s.Problems).Count | Should -BeGreaterThan 0
        $r = Resolve-SIReportMailPreflight -SendMail $true -Settings $s
        $r.Send | Should -BeFalse
        $r.Skipped | Should -BeTrue
        $r.Off | Should -BeFalse
        $r.Warning | Should -Match 'no shared mailbox is configured'
        $r.Warning | Should -Match 'Settings > E-mail'
        $r.Warning | Should -Match 'Set-SIMail\.ps1'
        $r.Warning | Should -Match 'built as normal'
        $r.Warning | Should -Match '\(si-mail-1105\)'
        # the hint of the problem text is said ONCE (it is cut from the problem, the sentence carries it)
        ([regex]::Matches($r.Warning, 'Set-SIMail\.ps1')).Count | Should -Be 1
        $r.Warning | Should -Not -Match 'PRE-FLIGHT|\$global:'
    }
    It 'an authenticated SMTP relay without its password -- skipped the same way, the password named' {
        $s = Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'smtp'; SmtpServer = 'relay.contoso.example'; SI_Mail_From = 'si@contoso.example'; SMTPUser = 'si@contoso.example'; Mail_SendAnonymous = $false }
        $r = Resolve-SIReportMailPreflight -SendMail $true -Settings $s
        $r.Skipped | Should -BeTrue
        $r.Send | Should -BeFalse
        $r.Warning | Should -Match 'SMTPPassword'
    }
    It 'no mail mode and no relay at all -- skipped' {
        # (a non-empty dictionary: an empty one reads the session's own settings)
        $r = Resolve-SIReportMailPreflight -SendMail $true -Settings (Get-SIMailSettings -Globals @{ Unrelated = 'x' })
        $r.Skipped | Should -BeTrue
        $r.Warning | Should -Match 'mail is not set up'
    }
    It 'mail switched off on purpose (SI_Mail_Mode = none) is information: not sent, no warning' {
        $r = Resolve-SIReportMailPreflight -SendMail $true -Settings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'none' })
        $r.Off | Should -BeTrue
        $r.Send | Should -BeFalse
        $r.Skipped | Should -BeFalse
        $r.Warning | Should -BeNullOrEmpty
    }
    It 'mail that IS set up is sent' {
        $r = Resolve-SIReportMailPreflight -SendMail $true -Settings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'sharedMailbox'; SI_Mail_From = 'securityinsight@contoso.example' })
        $r.Send | Should -BeTrue
        $r.Skipped | Should -BeFalse
        $r.Warning | Should -BeNullOrEmpty
    }
    It 'report mail switched off: nothing to decide, no warning even when mail is not set up' {
        $r = Resolve-SIReportMailPreflight -SendMail $false -Settings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'sharedMailbox' })
        $r.Send | Should -BeFalse
        $r.Skipped | Should -BeFalse
        $r.Warning | Should -BeNullOrEmpty
    }
    It 'the run note si-mail-1105 is added once per run' {
        Add-SIMailNotSetUpNote -Step 'risk-analysis-mail'
        Add-SIMailNotSetUpNote -Step 'risk-analysis-mail'
        @($global:SI_RunNoteCodes | Where-Object { $_.Code -eq 'si-mail-1105' }).Count | Should -Be 1
        ($global:SI_RunNoteCodes | Select-Object -First 1).Step | Should -Be 'risk-analysis-mail'
    }
}

Describe 'Risk Analysis: no mail setup throws any more (the wiring)' {
    BeforeEach { $global:SI_RunNoteCodes = $null }
    It 'the shared-mailbox pre-flight, the SMTP pre-flight and the no-recipient case do not throw' {
        $script:RaNC | Should -Not -Match 'MAIL PRE-FLIGHT FAILED'
        $script:RaNC | Should -Not -Match 'SMTP PRE-FLIGHT FAILED'
        $script:RaNC | Should -Not -Match 'throw "SendMail was enabled, but no recipients'
        $script:RaNC | Should -Not -Match 'Global:SendMail is true, but no recipients are set' -Because 'the start-time check stopped the run before any report (review round 1)'
    }
    It 'the pre-flight is Resolve-SIReportMailPreflight: a skip is ONE warning, the note, and the mail switched off' {
        $i = $script:RaNC.IndexOf('$__raMailPre = Resolve-SIReportMailPreflight -SendMail ([bool]$global:Report_SendMail) -Settings $script:RAMailSettings')
        $i | Should -BeGreaterThan 0
        $block = $script:RaNC.Substring($i, 700)
        $block | Should -Match '\$__raMailPre\.Skipped'
        $block | Should -Match 'Write-Warn2 \(\[string\]\$__raMailPre\.Warning\)'
        $block | Should -Match 'Add-SIMailNotSetUpNote'
        $block | Should -Match '\$global:Report_SendMail = \$false'
        $block | Should -Not -Match '\bthrow\b'
    }
    It 'SendMail on with no recipient at all, found at the run''s start: the mail is turned off there, and the ONE warning + note follow the pre-flight' {
        $i = $script:RaNC.IndexOf('$script:RAMailNoRecipientsAtStart = $true')
        $i | Should -BeGreaterThan 0
        $script:RaNC.Substring($i, 120) | Should -Match '\$global:SendMail = \$false'
        $j = $script:RaNC.IndexOf('if ($script:RAMailNoRecipientsAtStart -and -not $script:RAMailNotSetUpSaid')
        $j | Should -BeGreaterThan $script:RaNC.IndexOf('$__raMailPre = Resolve-SIReportMailPreflight') -Because 'said once the mail helpers are loaded'
        $b = $script:RaNC.Substring($j, 600)
        $b | Should -Match 'Write-Warn2 \(Get-SIMailNotSetUpText -Missing @\(''no one is set to receive it \(Reports and alerts\)''\)\)'
        $b | Should -Match 'Add-SIMailNotSetUpNote'
        $b | Should -Not -Match '\bthrow\b'
    }
    It 'no recipient is the same skip with the note' {
        $i = $script:RaNC.IndexOf('no one is set to receive it (Reports and alerts)')
        $i | Should -BeGreaterThan 0
        $script:RaNC.Substring($i - 200, 600) | Should -Match 'Add-SIMailNotSetUpNote'
    }
}

Describe 'the data sync: the same one warning and code while a report mail is on' {
    BeforeEach { $global:SI_RunNoteCodes = $null }
    It 'not set up + a report mail on: ONE plain warning (no technical line) and the note' {
        $lines = New-Object System.Collections.Generic.List[string]
        $st = Set-SIRaMailSender -Invoke { param($s, $p, $m) 1 } -MailSettings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'sharedMailbox' }) -Log { param($l, $m) $lines.Add("$l|$m") } -ReportMailOn $true
        $st.Ready | Should -BeFalse
        @($lines | Where-Object { $_ -like 'WARN|*' }).Count | Should -Be 1
        @($lines | Where-Object { $_ -like 'WARN|*' })[0] | Should -Match 'Mail is not set up, so the Risk Analysis mail is not mailed this run: no shared mailbox is configured'
        @($lines | Where-Object { $_ -like 'WARN|*' })[0] | Should -Not -Match 'cannot send mail \('
        @($global:SI_RunNoteCodes | Where-Object { $_.Code -eq 'si-mail-1105' }).Count | Should -Be 1
    }
    It 'not set up + no report mail on: information only, no warning, no code' {
        $lines = New-Object System.Collections.Generic.List[string]
        $null = Set-SIRaMailSender -Invoke { param($s, $p, $m) 1 } -MailSettings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'sharedMailbox' }) -Log { param($l, $m) $lines.Add("$l|$m") } -ReportMailOn $false
        @($lines | Where-Object { $_ -like 'WARN|*' }).Count | Should -Be 0
        $global:SI_RunNoteCodes | Should -BeNullOrEmpty
    }
    It 'mail switched off on purpose: information only' {
        $lines = New-Object System.Collections.Generic.List[string]
        $null = Set-SIRaMailSender -Invoke { param($s, $p, $m) 1 } -MailSettings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'none' }) -Log { param($l, $m) $lines.Add("$l|$m") } -ReportMailOn $true
        @($lines | Where-Object { $_ -like 'WARN|*' }).Count | Should -Be 0
        $global:SI_RunNoteCodes | Should -BeNullOrEmpty
    }
    It 'set up: ready, nothing said' {
        $lines = New-Object System.Collections.Generic.List[string]
        $st = Set-SIRaMailSender -Invoke { param($s, $p, $m) 1 } -MailSettings (Get-SIMailSettings -Globals @{ SI_Mail_Mode = 'sharedMailbox'; SI_Mail_From = 'si@contoso.example' }) -Log { param($l, $m) $lines.Add("$l|$m") } -ReportMailOn $true
        $st.Ready | Should -BeTrue
        $lines.Count | Should -Be 0
    }
    It 'Test-SIReportMailWanted reads SendMail and the two report switches; unset or false is off' {
        Test-SIReportMailWanted -Globals @{} | Should -BeFalse
        Test-SIReportMailWanted -Globals @{ SendMail = $false; RiskAnalysis_Detailed_SendMail = 'false' } | Should -BeFalse
        Test-SIReportMailWanted -Globals @{ RiskAnalysis_Detailed_SendMail = $true } | Should -BeTrue
        Test-SIReportMailWanted -Globals @{ RiskAnalysis_Summary_SendMail = 'true' } | Should -BeTrue
        Test-SIReportMailWanted -Globals @{ SendMail = $true } | Should -BeTrue
    }
}

Describe 'the warning reaches the run report: an OK run carries si-mail-1105 as a Reports[] item' {
    BeforeEach { $global:SI_RunNoteCodes = $null }
    BeforeAll {
        $script:SavedEndpointEnv = $env:SI_TELEMETRY_ENDPOINT
        $env:SI_TELEMETRY_ENDPOINT = 'https://127.0.0.1:9/api/uplink/v1/report'
        . (Join-Path $script:Root 'engine\_shared\SI-TelemetrySend.ps1')
        $script:Posts = New-Object System.Collections.Generic.List[object]
        $script:StubOk = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Posts.Add(($Record | ConvertTo-Json -Depth 8 -Compress | ConvertFrom-Json)); [pscustomobject]@{ Status = 'ok'; Reason = 'accepted' } }
    }
    AfterAll { $env:SI_TELEMETRY_ENDPOINT = $script:SavedEndpointEnv; $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_Telemetry_Enabled = $null }
    It 'Risk Analysis ended ok (the mail skipped): the run record names si-mail-1105, class customer-config, action customer' {
        $script:Posts.Clear(); $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_Telemetry_Enabled = $null; $global:ReportTemplate = 'RiskAnalysis_Detailed'
        Add-SIMailNotSetUpNote -Step 'risk-analysis-mail' -Text 'mail is not set up, so the report was not mailed this run'
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'; Edition = 'pro'; LicenceState = 'valid'
                                  Version = '3.1.83'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = $TestDrive; Endpoints = @() }
        $rc = [pscustomobject]@{ RunId = 'run-mail-1'; Engine = 'risk-analysis'; ShardIndex = 0; StartedAt = [datetime]'2026-12-06T06:00:00Z' }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success' -ErrorMessage '' -AssetCount 10 -Context $ctx -Transport $script:StubOk -Now ([datetime]'2026-12-06T07:00:00Z') -NoHeartbeat
        $run = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'run' })[0]
        $run | Should -Not -BeNullOrEmpty
        $item = @($run.Reports | Where-Object { $_.Code -eq 'si-mail-1105' })
        $item.Count | Should -Be 1
        $item[0].CauseClass | Should -Be 'customer-config'
        $item[0].Action | Should -Be 'customer'
    }
}

Describe 'the catalogue: si-mail-1105' {
    BeforeEach { $global:SI_RunNoteCodes = $null }
    It 'is in both copies (identical), the customer acts, no ticket, the text is plain' {
        $a = [IO.File]::ReadAllText((Join-Path $script:Root 'data-model\errors.locked.json'))
        $b = [IO.File]::ReadAllText((Join-Path $script:Root 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json'))
        $b | Should -BeExactly $a
        $e = @($script:Catalogue | Where-Object code -eq 'si-mail-1105')
        $e.Count | Should -Be 1
        $e[0].whoActs | Should -Be 'customer'
        $e[0].action | Should -Be 'customer'
        $e[0].opensTicket | Should -BeFalse
        $e[0].customerText | Should -Match 'The reports were built as usual'
        $e[0].customerText | Should -Match 'no one is set to receive it \(Reports and alerts\)'
        $e[0].customerText | Should -Not -Match '#\d|SI_Mail|PRE-FLIGHT'
        $e[0].steps[0].text | Should -Match 'Settings > E-mail'
    }
}
