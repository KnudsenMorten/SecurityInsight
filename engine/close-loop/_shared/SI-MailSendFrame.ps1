#Requires -Version 5.1
<#
    SecurityInsight -- THE MAIL SEND FRAME (both editions; 3.1.73, split out of SI-CloseLoopMail.ps1 unchanged): how a
    SecurityInsight mail goes out (Get-SICloseLoopMailSmtp: the one mail settings, MAIL-1), the send through the one
    transport (Send-SICloseLoopMail -> Send-SIMail), and the mail held because its send right could not be checked
    (Test-SIMailHeldUnreadable, Add-SIMailHeldNote). The mail outbox and SecurityInsight Pro's close-loop mails use it. PS 5.1 safe.
#>

# MAIL-1: the one mail transport (Send-SIMail, Get-SIMailSettings)
if (-not (Get-Command -Name Send-SIMail -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-MailTransport.ps1')) }

function Get-SICloseLoopMailSmtp {
    <#
        PURE. How the mail goes out -- the SAME settings every SecurityInsight mail uses (Get-SIMailSettings, MAIL-1):
        SI_Mail_Mode (sharedMailbox | smtp | none) and SI_Mail_From; for smtp SmtpServer, SMTPPort, SMTP_UseSSL, SMTPFrom
        (else MailFrom, else SMTPUser), Mail_SendAnonymous, SMTPUser + SMTPPassword (the password from Key Vault; in a
        container it arrives as the SMTP_PASSWORD secret). No user and no password, and anonymous not switched off
        explicitly = an anonymous relay, as the Risk Analysis mail infers it.
        Returns @{ Mode; Off; Server; Port; UseSsl; From; Anonymous; User; Password; SharedMailbox; Problems; ... }.
    #>
    param([hashtable]$Globals = @{})
    Get-SIMailSettings -Globals $Globals
}

function Send-SICloseLoopMail {
    <#
        Sends through the ONE mail transport, Send-SIMail (engine\_shared\SI-MailTransport.ps1: the shared mailbox over
        Microsoft Graph, or the SMTP relay through RA-Mail.ps1's transports). THROWS with the reason when the mail does
        not go out -- an undelivered daily mail is a failed run, never a green one. Mail switched off on purpose
        (SI_Mail_Mode = none) is not a failure: one line says so and $false is returned.
    #>
    param(
        [Parameter(Mandatory)][object]$Smtp,
        [Parameter(Mandatory)][string[]]$To,
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$BodyHtml,
        # #574: no PDF copy of a mail that carries a one-time secret (the department sign-in link or code)
        [switch]$NoPdf,
        # MAIL-3 (#653): the subject's severity word (Failed | Warning | ActionNeeded); a sender may also write it first in
        # -Subject ('Action needed: ...') -- the transport builds the whole subject either way
        [AllowNull()][AllowEmptyString()][string]$Severity,
        # files the mail carries (the management summary's PowerPoint); the transport leaves one out over the attachment budget
        [AllowEmptyCollection()][string[]]$Attachments = @()
    )
    if ($Smtp.Off) { Write-Host '[INFO] mail is off (SI_Mail_Mode = none) -- the mail was not sent'; return $false }
    if (@($Smtp.Problems).Count) { throw ('the close-loop mail cannot be sent: ' + (@($Smtp.Problems) -join '; ')) }
    $r = Send-SIMail -Settings $Smtp -To $To -Subject $Subject -BodyHtml $BodyHtml -Priority 'Normal' -NoPdf:$NoPdf -Severity $Severity -Attachments @($Attachments | Where-Object { "$_".Trim() })
    # taken by the mail server or not? It did not answer. A report is not sent once more (it could come twice): the caller
    # treats it as sent, and the queues write "not known if it arrived" ($global:SI_MailLastOutcome)
    if (-not $r.Sent -and $r.PSObject.Properties['Doubt'] -and $r.Doubt) {
        Write-Host ("[WARN] the mail server did not answer, so it is not known if the mail '{0}' arrived -- it is not sent again ({1})" -f $Subject, [string]$r.Error)
        return $true
    }
    if (-not $r.Sent) {
        # still THROWS (every caller records a mail only after it went out -- a hold must never read as sent); a mail held
        # only because the send right could not be checked carries the mark, so the job can say it as a warning
        $ex = [System.InvalidOperationException]::new('the close-loop mail was not sent: ' + $(if ($r.Error) { [string]$r.Error } else { 'the mail was not accepted' }))
        if ($r.PSObject.Properties['Held'] -and "$($r.Held)".Trim()) { $ex.Data['SIMailHeld'] = [string]$r.Held }
        throw $ex
    }
    return $true
}

function Test-SIMailHeldUnreadable {
    <# PURE. Is -Failure (an ErrorRecord, an exception, or an error text) a mail held ONLY because the send right could not
       be checked (Send-SIMail's Held = 'check-unreadable')? Such a hold is said as a warning and never fails the step: it is
       not a proven refusal (framework TRUST-1 point 3, live 2026-11-13). Anything else = $false. #>
    param([AllowNull()]$Failure)
    if ($null -eq $Failure) { return $false }
    $ex = if ($Failure -is [System.Management.Automation.ErrorRecord]) { $Failure.Exception } elseif ($Failure -is [System.Exception]) { $Failure } else { $null }
    $phrase = 'the send right on the shared mailbox could not be checked, so SecurityInsight does not send this time'
    # a text that joins several failures (' | ') is a hold only when EVERY part is one -- a real failure is never hidden
    $allHeld = { param([string]$t) $parts = @($t -split '\s\|\s' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); $parts.Count -gt 0 -and @($parts | Where-Object { $_ -notmatch [regex]::Escape($phrase) }).Count -eq 0 }
    while ($ex) {
        if ($ex.Data -and $ex.Data.Contains('SIMailHeld') -and [string]$ex.Data['SIMailHeld'] -eq 'check-unreadable') { return $true }
        # a sender that caught the hold and threw its own error with the text (the governance / digest mails do)
        if (& $allHeld ([string]$ex.Message)) { return $true }
        $ex = $ex.InnerException
    }
    if ($Failure -is [string]) { return (& $allHeld $Failure) }
    $false
}

function Add-SIMailHeldNote {
    <# The run's catalogue note si-mail-1104 (the send right could not be checked; mail held, the run whole) -- once per run,
       in the run's notes (SI_RunNoteCodes) for an engine that sends a run report. The close-loop mail job sends none, and
       the heartbeat's Warnings carry customer actions only -- so for the mail job the hold is seen in its log (WARN, with the
       reason and Microsoft's answer) and in the stored check (cfg.InstallState MailRestriction state 'error'). Never throws. #>
    param([string]$Step = 'close-loop-mail', [string]$Text = 'the mail send right could not be checked, so mail was held this run; the next run checks again')
    try {
        if (-not ($global:SI_RunNoteCodes -is [System.Collections.Generic.List[object]])) { $global:SI_RunNoteCodes = New-Object System.Collections.Generic.List[object] }
        if (-not @($global:SI_RunNoteCodes | Where-Object { $_ -and [string]$_.Code -eq 'si-mail-1104' }).Count) {
            $global:SI_RunNoteCodes.Add([pscustomobject]@{ Code = 'si-mail-1104'; Text = $Text; Step = $Step })
        }
    } catch { }
}

