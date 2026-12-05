#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight -- THE MAIL JOB (both editions; the container job close-loop-mail starts this file).
.DESCRIPTION
    Every install sends the mails the web app queues -- the sign-in mails, the test mail, the management summaries, the
    exemption requests and decisions (the mail outbox, engine\close-loop\_shared\SI-MailOutbox.ps1) -- the safety-check mails
    (the guard outbox) and the mail check (SI_MAIL_VERIFY).

    SecurityInsight Pro (engine\asset-cmdb\Invoke-SICloseLoopMail.ps1, Invardia's rule of 2026-10-03: "SecurityInsight Pro
    sends the vulnerability close-loop's daily mail"): where the package carries it, THAT file is the whole job -- it sends the
    same outbox, the guard outbox and the mail check, and then the close-loop's daily mail, the exemption expiry warnings and
    monthly reviews, the department reports, the governance mails and the task digest, each by its licence. One run, every
    mail once: this file then sends nothing itself.

    Without it (the Community edition): the outbox, the guard outbox and the mail check, then one line -- "close-loop mail is
    a Pro feature - skipped" -- and a clean exit.
.PARAMETER Top
    Passed to the Pro mail job (how many items the close-loop's daily mail lists). Default 15.
.PARAMETER DryRun
    Build, do not send.
#>
[CmdletBinding()]
param(
    [int]$Top = 15,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
try { Set-StrictMode -Off } catch { }

$here = $PSScriptRoot
$siRoot = Split-Path -Parent (Split-Path -Parent $here)
. (Join-Path $here '_shared\SI-MailSendFrame.ps1')
. (Join-Path $here '_shared\SI-MailOutbox.ps1')

# SecurityInsight Pro's mail job, where this package carries it, is the whole job (it sends the outbox too -- never twice)
$proJob = Get-SIMailJobProPart -Root $siRoot
if ($proJob) { & $proJob @PSBoundParameters; return }

function Write-MailStep ($m) { Write-Host "[STEP] $m" -ForegroundColor Cyan }
function Write-MailInfo ($m) { Write-Host "[INFO] $m" -ForegroundColor Gray }
function Write-MailOk   ($m) { Write-Host "[OK]   $m" -ForegroundColor Green }
function Write-MailWarn ($m) { Write-Host "[WARN] $m" -ForegroundColor Yellow }

Write-MailStep 'SecurityInsight -- the mail job'
# MAIL-1: the one mail transport (Send-SIMail: the shared mailbox over Microsoft Graph, or SMTP through the Risk Analysis
# transports Send-MailAnonymous / Send-MailSecure -- reused, not copied).
. (Join-Path $siRoot 'engine\_shared\SI-MailTransport.ps1')
. (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-Mail.ps1')
# The SQL seam of the data backend: managed identity in a container, else the engine SPN's certificate.
. (Join-Path $siRoot 'engine\_shared\data-sql\SI-DataSql.ps1')
try {
    if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth\Get-SIGraphToken.ps1') }
    if (-not (Get-Command -Name Invoke-SIGraphRest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-GraphRest.ps1') }
} catch { Write-Verbose ("Microsoft Graph helpers not loaded: {0}" -f $_.Exception.Message) }

# Same auth bridge as the other engines: platform names -> SI_SPN_*.
if (-not $global:SI_SPN_TenantId       -and $global:HighPriv_Modern_TenantID)                    { $global:SI_SPN_TenantId       = [string]$global:HighPriv_Modern_TenantID }
if (-not $global:SI_SPN_AppId          -and $global:HighPriv_Modern_ApplicationID_Azure)         { $global:SI_SPN_AppId          = [string]$global:HighPriv_Modern_ApplicationID_Azure }
if (-not $global:SI_SPN_CertThumbprint -and $global:HighPriv_Modern_CertificateThumbprint_Azure) { $global:SI_SPN_CertThumbprint = [string]$global:HighPriv_Modern_CertificateThumbprint_Azure }

$globalsNow = @{}
foreach ($v in (Get-Variable -Scope Global)) { $globalsNow[$v.Name] = $v.Value }
$newInvoke = {
    param([string]$server, [string]$database)
    New-SIDataSqlInvoke -Server $server -Database $database -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint
}
$log = {
    param([string]$level, [string]$msg)
    switch ($level) { 'OK' { Write-MailOk $msg } 'WARN' { Write-MailWarn $msg } default { Write-MailInfo $msg } }
}

# the web app's ServiceNow "Verify" is part of SecurityInsight Pro's ServiceNow connector
if ("$env:SI_SNOW_VERIFY".Trim()) { Write-MailInfo 'the ServiceNow checks are a Pro feature - skipped'; return }

$smtp = Get-SICloseLoopMailSmtp -Globals $globalsNow
# MAIL-1: with the shared mailbox, the restriction is checked here as THIS job's identity and kept in cfg.InstallState
# 'MailRestriction' for the web app's Mail card and home banner (the same check as the Pro mail job). SI_MAIL_VERIFY=1 (the
# web app's "Verify" button) runs only this check.
$mailVerifyOnly = ("$env:SI_MAIL_VERIFY".Trim() -eq '1')
if ($smtp.Mode -eq 'sharedMailbox' -and -not @($smtp.Problems).Count -and -not $DryRun) {
    $mdb = $null; $minv = $null
    try { $mdb = Get-SIExemptionMailDatabase -Globals $globalsNow; if ($mdb) { $minv = & $newInvoke $mdb.Server $mdb.Database } } catch { $minv = $null }
    if ($minv -and -not $smtp.Attestation) {
        try { $att = @(& $minv "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'MailRestrictionAttestation'" @{} 'reader' | ForEach-Object { $_ }) | Select-Object -First 1
              if ($att -and $att.Value) { $smtp.Attestation = [string]$att.Value } } catch { }
    }
    $mr = Get-SIMailRestriction -Settings $smtp -Force:$mailVerifyOnly
    $lvl = if ($mr.AllowsSend) { 'OK' } else { 'WARN' }
    & { param($l, $m) switch ($l) { 'OK' { Write-MailOk $m } default { Write-MailWarn $m } } } $lvl ("mail      : shared mailbox {0} -- {1}: {2}" -f $smtp.SharedMailbox, $mr.State, $mr.Detail)
    if ($minv) { if (-not (Write-SIMailRestrictionState -Invoke $minv -Restriction $mr -By 'close-loop mail job')) { Write-MailWarn 'mail      : the restriction status could not be saved for the web app' } }
}
if ($mailVerifyOnly) { Write-MailInfo 'mail check only (started by the web app''s Verify) -- nothing else runs.'; return }

# THE OUTBOX: every mail the web app queued (the exemption outbox, the sign-in and test mails, the management summaries) --
# the expiry warnings and monthly reviews are planned only by SecurityInsight Pro (-NoPlan here)
Write-MailStep 'SecurityInsight -- the mail outbox'
$outboxOnly = ("$env:SI_EXEMPTION_MAIL_ONLY".Trim() -eq '1')
$exSend = {
    # the management summary outbox passes its file (the management presentation) as the 5th argument
    param([string[]]$to, [string]$subject, [string]$html, [bool]$noPdf = $false, [string[]]$attachments = @())
    [void](Send-SICloseLoopMail -Smtp $smtp -To $to -Subject $subject -BodyHtml $html -NoPdf:$noPdf -Attachments $attachments)
}
$exRes = Invoke-SIExemptionMailCore -Globals $globalsNow -NewInvoke $newInvoke -Send $exSend -SmtpReady ((@($smtp.Problems).Count -eq 0) -and -not $smtp.Off) `
    -OutboxOnly:$outboxOnly -NoPlan -DryRun:$DryRun -Log $log
$global:SI_ExemptionMailResult = $exRes
# #277: the guard events the web app wrote (cfg.GuardEvent, mail / telemetry 'pending') -- the same relay, never fails the job
try {
    . (Join-Path $siRoot 'engine\_shared\SI-Guard.ps1')
    if ([string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase) {
        $global:SI_GuardOutboxResult = Invoke-SIGuardOutbox -Invoke (& $newInvoke ([string]$global:SI_ProSqlServer) ([string]$global:SI_ProSqlDatabase)) -DryRun:$DryRun -Log $log
    }
} catch { Write-MailWarn ("guards    : the guard outbox could not be sent -- {0}" -f $_.Exception.Message) }

# the close-loop's daily mail, the exemption expiry warnings and reviews, the department reports, the governance mails and the
# task digest are SecurityInsight Pro: this package does not carry them -- one line, never a failed run
Write-MailInfo 'close-loop mail is a Pro feature - skipped'

# a mail HELD only because its send right could not be checked is a warning (framework TRUST-1 point 3), any other failure
# fails the run -- as in the Pro mail job
if ($exRes.Failed -gt 0) {
    $exErr = @($exRes.Errors | Where-Object { "$_".Trim() })
    if ($exErr.Count -and @($exErr | Where-Object { -not (Test-SIMailHeldUnreadable -Failure ([string]$_)) }).Count -eq 0) {
        Write-MailWarn ('{0} exemption mail(s): held this run -- the mail send right could not be checked ({1}); nothing was sent and nothing is lost, the next run checks again' -f $exRes.Failed, [string]$exErr[0]); Add-SIMailHeldNote
    } else { throw ('{0} exemption mail(s) were not sent: {1}' -f $exRes.Failed, ($exRes.Errors -join ' | ')) }
}
