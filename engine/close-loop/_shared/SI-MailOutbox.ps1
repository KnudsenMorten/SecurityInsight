#Requires -Version 5.1
<#
    SecurityInsight -- THE MAIL OUTBOX (both editions; 3.1.73, split out of SI-ExemptionMail.ps1 unchanged).

    Every mail the web app queues goes out from here: the exemption outbox (cfg.ExemptionMail: requests, decisions, and
    -- with SecurityInsight Pro -- the expiry warnings and monthly reviews it plans), the sign-in mails and the test mail
    (cfg.SignInMail) and the management summaries (cfg.ReportMail). Each queued row is claimed before it is sent and
    marked once it went (SI-MailSendRecord.ps1), so a mail goes once. Invoke-SIExemptionMailCore is the step; its planning
    part (-NoPlan off) needs SecurityInsight Pro's engine\asset-cmdb\_shared\SI-ExemptionMail.ps1, which loads this file.
    TWO SEAMS: -Invoke (sql, params, 'reader'|'scalar'|'nonquery') and -Send (to, subject, html). PS 5.1 safe.
#>

# MAIL-2 / #573: the one mail layout (free text keeps its line breaks)
if (-not (Get-Command -Name ConvertTo-SIMailInlineHtml -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-MailLayout.ps1')) }
# owner 2026-10-16: the management summary carries "See details and history: <portal link>" at its top (SI-InvardiaPortalLink.ps1)
if (-not (Get-Command -Name Add-SIInvardiaPortalLinkAnchor -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-InvardiaPortalLink.ps1')) }
# A MAIL GOES ONCE: every queued row is CLAIMED before it is sent and released when it was not (SI-MailSendRecord.ps1)
if (-not (Get-Command -Name Request-SIMailQueueClaim -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'data-sql', 'SI-MailSendRecord.ps1')) }
# PUB-6: SecurityInsight Pro's mail job is found through the ONE seam (engine/_shared/SI-ProParts.ps1)
if (-not (Get-Command -Name Join-SIProPartPath -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-ProParts.ps1')) }
$script:SIExemptionInvariant = [System.Globalization.CultureInfo]::InvariantCulture
$script:SIExemptionMaxAttempts = 5

function Get-SIExemptionMailProbeSql {
    "SELECT CASE WHEN OBJECT_ID('cfg.ExemptionMail') IS NOT NULL AND OBJECT_ID('cfg.DomainRole') IS NOT NULL AND COL_LENGTH('cfg.Exemption', 'ReviewedAt') IS NOT NULL THEN 1 ELSE 0 END AS Ready"
}

function Get-SIExemptionMailSettingsSql {
    "SELECT Name, ValueJson FROM cfg.Setting WHERE Scope = N'engine:management-web' AND (Name LIKE N'SIWeb[_]Exemption%' OR Name = N'SIWeb_PublicBaseUrl');"
}

function Get-SIExemptionMailPendingSql {
    "SELECT TOP (500) MailId, Kind, ToList, Subject, BodyHtml, Attempts FROM cfg.ExemptionMail WHERE SentAt IS NULL AND Attempts < $($script:SIExemptionMaxAttempts) ORDER BY MailId;"
}

function Get-SIExemptionMailSentSql {
    "UPDATE cfg.ExemptionMail SET SentAt = SYSUTCDATETIME(), Attempts = Attempts + 1, LastError = NULL WHERE MailId = @MailId AND SentAt IS NULL;"
}

# #258: the department SIGN-IN mails (a personal link, a one-time code) wait in their own outbox, cfg.SignInMail. One
# older than a day is never sent (its link or code is dead by then), and a sent one's body is BLANKED: it carried a
# one-time secret, and the database keeps only the hashes the web app stored.
function Get-SIExemptionMailSignInPendingSql {
    "IF OBJECT_ID(N'cfg.SignInMail') IS NOT NULL SELECT TOP (200) MailId, Kind, ToList, Subject, BodyHtml, Attempts FROM cfg.SignInMail WHERE SentAt IS NULL AND Attempts < $($script:SIExemptionMaxAttempts) AND QueuedAt > DATEADD(hour, -24, SYSUTCDATETIME()) ORDER BY MailId;"
}

function Get-SIExemptionMailSignInSentSql {
    "UPDATE cfg.SignInMail SET SentAt = SYSUTCDATETIME(), Attempts = Attempts + 1, LastError = NULL, BodyHtml = N'(removed once sent: it carried a one-time sign-in secret)' WHERE MailId = @MailId AND SentAt IS NULL;"
}

function Get-SIExemptionMailSignInFailedSql {
    # -Held: the mail was held only because the send right could not be checked -- the reason is kept, the attempt is NOT
    # counted (a Microsoft incident must never use up a mail's tries and drop it -- review 2026-11-13)
    param([switch]$Held)
    if ($Held) { return "UPDATE cfg.SignInMail SET LastError = LEFT(@Error, 1000) WHERE MailId = @MailId AND SentAt IS NULL;" }
    "UPDATE cfg.SignInMail SET Attempts = Attempts + 1, LastError = LEFT(@Error, 1000) WHERE MailId = @MailId AND SentAt IS NULL;"
}

# #291: the scheduled management summaries (and "send now") wait in their own outbox, cfg.ReportMail; the body is kept.
function Get-SIReportMailPendingSql {
    # owner 2026-10-29: a management summary mail carries the management presentation (PowerPoint) -- AttachmentName /
    # AttachmentBytes, written by the web app with the mail. A database without the columns yet (the settings schema adds
    # them) is read as before: the mail goes without the file, and it says where to download it.
    $cols = 'MailId, ToList, Subject, BodyHtml, Attempts'
    $where = "FROM cfg.ReportMail WHERE SentAt IS NULL AND Attempts < $($script:SIExemptionMaxAttempts) ORDER BY MailId;"
    "IF OBJECT_ID(N'cfg.ReportMail') IS NOT NULL BEGIN IF COL_LENGTH(N'cfg.ReportMail', N'AttachmentBytes') IS NOT NULL EXEC sp_executesql N'SELECT TOP (200) $cols, AttachmentName, AttachmentBytes $where'; ELSE SELECT TOP (200) $cols $where END"
}

function ConvertTo-SIReportMailFileName {
    <# PURE. The attachment's file name as the mail shows it: no character a file system refuses, at most 120 characters,
       always .pptx (the only file this outbox carries); empty = 'SecurityInsight - Monthly management pack.pptx'. #>
    param([AllowNull()][AllowEmptyString()][string]$Name)
    $n = "$Name".Trim()
    # a FIXED set (Windows' refused characters: control characters and " < > | : * ? \ /), never the OS's list -- the
    # engine runs in Linux containers, where [IO.Path]::GetInvalidFileNameChars() is only NUL and '/', and the recipient
    # saves the attachment on Windows
    $n = $n -replace '[\x00-\x1F"<>|:*?\\/]', ' '
    $n = ($n -replace '\s+', ' ').Trim()
    if ($n -match '(?i)\.pptx$') { $n = $n.Substring(0, $n.Length - 5).Trim() }
    if (-not $n) { $n = 'SecurityInsight - Monthly management pack' }
    if ($n.Length -gt 120) { $n = $n.Substring(0, 120).Trim() }
    $n + '.pptx'
}

function Get-SIReportMailAttachmentBytes {
    <# The attachment of a pending row, as byte[] (null = none). Read in plain statements: a byte[] returned through the
       pipeline would be unrolled into single bytes, so the caller gets it wrapped in a one-element array. #>
    param($Row)
    $b = $null
    if ($null -eq $Row) { return , $null }
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains('AttachmentBytes')) { $b = $Row['AttachmentBytes'] } }
    elseif ($Row.PSObject.Properties['AttachmentBytes']) { $b = $Row.AttachmentBytes }
    if ($b -is [System.DBNull]) { $b = $null }
    if ($b -isnot [byte[]] -or $b.Length -eq 0) { return , $null }
    return , $b
}

function Get-SIReportMailSentSql {
    "UPDATE cfg.ReportMail SET SentAt = SYSUTCDATETIME(), Attempts = Attempts + 1, LastError = NULL WHERE MailId = @MailId AND SentAt IS NULL;"
}

function Get-SIReportMailFailedSql {
    # -Held: the mail was held only because the send right could not be checked -- the reason is kept, the attempt is NOT
    # counted (a Microsoft incident must never use up a mail's tries and drop it -- review 2026-11-13)
    param([switch]$Held)
    if ($Held) { return "UPDATE cfg.ReportMail SET LastError = LEFT(@Error, 1000) WHERE MailId = @MailId AND SentAt IS NULL;" }
    "UPDATE cfg.ReportMail SET Attempts = Attempts + 1, LastError = LEFT(@Error, 1000) WHERE MailId = @MailId AND SentAt IS NULL;"
}

function Get-SIExemptionMailFailedSql {
    # -Held: the mail was held only because the send right could not be checked -- the reason is kept, the attempt is NOT
    # counted (a Microsoft incident must never use up a mail's tries and drop it -- review 2026-11-13)
    param([switch]$Held)
    if ($Held) { return "UPDATE cfg.ExemptionMail SET LastError = LEFT(@Error, 1000) WHERE MailId = @MailId AND SentAt IS NULL;" }
    "UPDATE cfg.ExemptionMail SET Attempts = Attempts + 1, LastError = LEFT(@Error, 1000) WHERE MailId = @MailId AND SentAt IS NULL;"
}

function Get-SIExemptionValue {
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { $v = $Row[$Name] } }
    elseif ($Row.PSObject.Properties[$Name]) { $v = $Row.$Name }
    if ($v -is [System.DBNull]) { return $null }
    return $v
}

function ConvertTo-SIExemptionMailSettings {
    <# PURE. cfg.Setting rows (Name, ValueJson) -> @{ MailEnabled; ReviewDay; WarningDays; WebBaseUrl }, defaults on anything unreadable. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $vals = @{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $n = [string](Get-SIExemptionValue $r 'Name'); $j = Get-SIExemptionValue $r 'ValueJson'
        if (-not $n -or $null -eq $j) { continue }
        try { $vals[$n] = ConvertFrom-Json -InputObject ([string]$j) } catch { }
    }
    $int = {
        param($n, $def, $min, $max)
        $x = 0
        if ($vals.ContainsKey($n) -and [int]::TryParse([string]$vals[$n], [ref]$x) -and $x -ge $min -and $x -le $max) { return $x }
        return $def
    }
    $enabled = $true
    if ($vals.ContainsKey('SIWeb_ExemptionMailEnabled')) { $enabled = -not ("$($vals['SIWeb_ExemptionMailEnabled'])" -in 'False', 'false', '0') }
    [pscustomobject]@{
        MailEnabled = [bool]$enabled
        ReviewDay   = (& $int 'SIWeb_ExemptionReviewDayOfMonth' 1 1 28)
        WarningDays = (& $int 'SIWeb_ExemptionExpiryWarningDays' 30 0 180)
        WebBaseUrl  = $(if ($vals.ContainsKey('SIWeb_PublicBaseUrl')) { "$($vals['SIWeb_PublicBaseUrl'])".Trim().TrimEnd('/') } else { '' })
    }
}

function Read-SIExemptionRows {
    <# The rows of one read through the -Invoke seam ('reader' hands back ONE array object: unwrap it, drop nulls). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql)
    $raw = (& $Invoke $Sql @{} 'reader')
    , @($raw | Where-Object { $null -ne $_ })
}

function Get-SIExemptionMailDatabase {
    <# PURE. The Pro database: SI_ProSqlServer / _SqlDatabase, else the data backend's, else the close-loop's. #>
    param([hashtable]$Globals = @{})
    $g = { param($n) if ($Globals.ContainsKey($n)) { $Globals[$n] } else { $null } }
    foreach ($pair in @(@('SI_ProSqlServer', 'SI_ProSqlDatabase'), @('SI_Pro_DataSqlServer', 'SI_Pro_DataSqlDatabase'), @('SI_VulnSync_SqlServer', 'SI_VulnSync_SqlDatabase'))) {
        $s = "$(& $g $pair[0])".Trim(); $d = "$(& $g $pair[1])".Trim()
        if ($s -and $d) { return [pscustomobject]@{ Server = $s; Database = $d } }
    }
    $null
}

function Invoke-SIExemptionMailCore {
    <#
        The whole step behind the two seams. -OutboxOnly (the web app's nudge, SI_EXEMPTION_MAIL_ONLY=1): only send what
        is queued. -SmtpReady $false: nothing is sent and nothing is planned -- the queue waits (one line says why).
        Returns @{ Skipped; Queued; Sent; Failed; Errors; NoOwner }. Never throws for a single mail: the caller fails the
        run when Failed > 0, after every mail was tried.
    #>
    param(
        [hashtable]$Globals = @{},
        [Parameter(Mandatory)][scriptblock]$NewInvoke,
        [Parameter(Mandatory)][scriptblock]$Send,
        [datetime]$Now = [datetime]::UtcNow,
        [bool]$SmtpReady = $true,
        [switch]$OutboxOnly,
        # PRO-COMMUNITY-SAME: the expiry warnings and monthly reviews are governance mails (licensed) -- -NoPlan leaves them
        # out; the outbox (every mail the web app queued: the Get Started reminder, sign-ins, report and test mails) still goes
        [switch]$NoPlan,
        [switch]$DryRun,
        [scriptblock]$Log = { param($level, $msg) Write-Host ("[{0}] {1}" -f $level, $msg) }
    )
    $res = [pscustomobject]@{ Skipped = ''; Queued = 0; Sent = 0; Failed = 0; Errors = @(); NoOwner = @(); Planned = @(); Waiting = 0 }
    $db = Get-SIExemptionMailDatabase -Globals $Globals
    if (-not $db) { $res.Skipped = 'no Pro database is configured (SI_ProSqlServer / SI_ProSqlDatabase) -- no exemption mail.'; & $Log 'INFO' $res.Skipped; return $res }
    $invoke = & $NewInvoke $db.Server $db.Database
    $probeRows = Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailProbeSql)
    $probe = $probeRows | Select-Object -First 1
    if (-not $probe -or [int](Get-SIExemptionValue $probe 'Ready') -ne 1) {
        $res.Skipped = 'the exemption tables are not in the Pro database yet (setup\Import-SIProSettings.ps1 adds them) -- no exemption mail.'; & $Log 'INFO' $res.Skipped; return $res
    }
    $s = ConvertTo-SIExemptionMailSettings -Rows (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailSettingsSql))
    if (-not $s.MailEnabled) { $res.Skipped = 'exemption mails are switched off (SIWeb_ExemptionMailEnabled) -- nothing was sent.'; & $Log 'INFO' $res.Skipped; return $res }
    # mail off (or not set up) is the customer's choice: an INFORMATION line, never a warning -- the step succeeds and the
    # mails stay queued (live 2026-11-23, SUP-2026-00682: a mail job with everything off was reported as a failed run)
    if (-not $SmtpReady) { $res.Skipped = 'mail is switched off or not set up (SI_Mail_Mode) -- the exemption mails stay queued in the outbox until it is on.'; & $Log 'INFO' $res.Skipped; return $res }

    if (-not $OutboxOnly -and -not $NoPlan) {
        $plan = Get-SIExemptionMailPlan -Exemptions (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailExemptionsSql)) `
            -Owners (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailOwnersSql)) `
            -History (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailHistorySql)) `
            -Now $Now -ReviewDay $s.ReviewDay -WarningDays $s.WarningDays -WebBaseUrl $s.WebBaseUrl
        $res.NoOwner = @($plan.NoOwner)
        $res.Planned = @($plan.Mails)
        foreach ($n in @($plan.NoOwner)) { & $Log 'WARN' ("exemptions in {0} have no owner to review them -- set one on Configuration > Security owners" -f $n) }
        foreach ($m in @($plan.Mails)) {
            if ($DryRun) { & $Log 'INFO' ("would queue {0} for {1}: {2}" -f $m.Kind, $m.Domain, $m.Subject); continue }
            & $invoke (Get-SIExemptionMailQueueSql) @{ Kind = $m.Kind; Domain = $m.Domain; PeriodKey = $m.PeriodKey; ToList = (@($m.To) -join ';'); Subject = $m.Subject; BodyHtml = $m.BodyHtml; ItemsJson = $m.ItemsJson } 'nonquery' | Out-Null
            $res.Queued++
        }
    }
    if ($DryRun) { & $Log 'INFO' 'DRY RUN -- nothing was queued or sent.'; return $res }

    # A MAIL GOES ONCE: each queued row is claimed first (Request-SIMailQueueClaim) -- a row another sender holds is left to
    # it; a claim that cannot be made means the row is not sent this time (never twice); a row not sent is released
    $by = 'mail-job:' + [guid]::NewGuid().ToString('N')
    # A row the server ACCEPTED but that could not be marked sent is noted 'sent, not marked' (Set-SIMailQueueSentNotMarked):
    # no claim takes it again -- not after the lease either (a sign-in mail would carry its one-time secret twice); a later
    # run marks it sent ($sentSql) and says so in one line.
    $claim = {
        param([string]$table, $mailId, [string]$label, [string]$sentSql)
        $c = Request-SIMailQueueClaim -Invoke $invoke -Table $table -MailId $mailId -By $by
        if ($c.Outcome -eq 'taken') { & $Log 'INFO' ("{0} {1} is being sent by another run -- left to it" -f $label, $mailId); return $false }
        if ($c.Outcome -eq 'sent-unmarked') {
            $fixed = $false
            if ($sentSql) { try { & $invoke $sentSql @{ MailId = $mailId } 'nonquery' | Out-Null; $fixed = $true } catch { } }
            & $Log 'WARN' ("{0} {1} was already sent (the server accepted it) but could not be marked sent then -- it is not sent again{2}" -f $label, $mailId, $(if ($fixed) { '; it is marked sent now' } else { '' }))
            return $false
        }
        if ($c.Outcome -eq 'unreadable') { $res.Waiting++; & $Log 'WARN' ("{0} {1} could not be claimed ({2}) -- it is not sent this time, so it can never go twice; the next run sends it" -f $label, $mailId, $c.Error); return $false }
        $true
    }
    $markedLate = { param([string]$table, [string]$label, $mailId, [string]$why) $null = Set-SIMailQueueSentNotMarked -Invoke $invoke -Table $table -MailId $mailId -Why $why -Label $label -Log $Log }
    foreach ($p in (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailPendingSql))) {
        $id = Get-SIExemptionValue $p 'MailId'
        $to = @(([string](Get-SIExemptionValue $p 'ToList')) -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not (& $claim 'cfg.ExemptionMail' $id 'exemption mail' (Get-SIExemptionMailSentSql))) { continue }
        $accepted = $false
        try {
            if ($to.Count -eq 0) { throw 'the mail has no recipient' }
            & $Send $to ([string](Get-SIExemptionValue $p 'Subject')) ([string](Get-SIExemptionValue $p 'BodyHtml'))
            $accepted = $true
            & $invoke (Get-SIExemptionMailSentSql) @{ MailId = $id } 'nonquery' | Out-Null
            $res.Sent++
        } catch {
            if ($accepted) { $res.Sent++; & $markedLate 'cfg.ExemptionMail' 'exemption mail' $id $_.Exception.Message; continue }
            $err = $_.Exception.Message
            & $invoke (Get-SIExemptionMailFailedSql -Held:([bool](Get-Command -Name Test-SIMailHeldUnreadable -ErrorAction SilentlyContinue) -and (Test-SIMailHeldUnreadable -Failure $_))) @{ MailId = $id; Error = $err } 'nonquery' | Out-Null
            $null = Undo-SIMailQueueClaim -Invoke $invoke -Table 'cfg.ExemptionMail' -MailId $id -By $by
            $res.Failed++; $res.Errors += ('mail {0}: {1}' -f $id, $err)
            & $Log 'WARN' ("exemption mail {0} was not sent: {1}" -f $id, $err)
        }
    }
    # #258: the department sign-in mails, from their own outbox -- the same SMTP path; a sent one's body is blanked
    foreach ($p in (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIExemptionMailSignInPendingSql))) {
        $id = Get-SIExemptionValue $p 'MailId'
        $to = @(([string](Get-SIExemptionValue $p 'ToList')) -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not (& $claim 'cfg.SignInMail' $id 'sign-in mail' (Get-SIExemptionMailSignInSentSql))) { continue }
        $accepted = $false
        try {
            if ($to.Count -eq 0) { throw 'the mail has no recipient' }
            # #574: a sign-in link / one-time code never gets a PDF copy (4th argument: no PDF); the test mail does
            $noPdf = ([string](Get-SIExemptionValue $p 'Kind')) -ne 'mail-test'
            & $Send $to ([string](Get-SIExemptionValue $p 'Subject')) ([string](Get-SIExemptionValue $p 'BodyHtml')) $noPdf
            $accepted = $true
            & $invoke (Get-SIExemptionMailSignInSentSql) @{ MailId = $id } 'nonquery' | Out-Null
            $res.Sent++
        } catch {
            if ($accepted) { $res.Sent++; & $markedLate 'cfg.SignInMail' 'sign-in mail' $id $_.Exception.Message; continue }
            $err = $_.Exception.Message
            & $invoke (Get-SIExemptionMailSignInFailedSql -Held:([bool](Get-Command -Name Test-SIMailHeldUnreadable -ErrorAction SilentlyContinue) -and (Test-SIMailHeldUnreadable -Failure $_))) @{ MailId = $id; Error = $err } 'nonquery' | Out-Null
            $null = Undo-SIMailQueueClaim -Invoke $invoke -Table 'cfg.SignInMail' -MailId $id -By $by
            $res.Failed++; $res.Errors += ('sign-in mail {0}: {1}' -f $id, $err)
            & $Log 'WARN' ("sign-in mail {0} was not sent: {1}" -f $id, $err)
        }
    }
    # #291: the management summaries, from their own outbox -- the same SMTP path
    foreach ($p in (Read-SIExemptionRows -Invoke $invoke -Sql (Get-SIReportMailPendingSql))) {
        $id = Get-SIExemptionValue $p 'MailId'
        $to = @(([string](Get-SIExemptionValue $p 'ToList')) -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not (& $claim 'cfg.ReportMail' $id 'management summary mail' (Get-SIReportMailSentSql))) { continue }
        $accepted = $false
        try {
            if ($to.Count -eq 0) { throw 'the mail has no recipient' }
            # owner 2026-10-16: the line to the install's page in the Invardia portal goes at the TOP of a management
            # summary (it has no summary block); the transport fills the place-holder only when the id is known. A mail
            # of this outbox that HAS a summary (the get-started reminder) keeps the line under it.
            $body = Add-SIInvardiaPortalLinkAnchor -BodyHtml ([string](Get-SIExemptionValue $p 'BodyHtml'))
            # the management presentation, when the mail carries one: a file of its own for the transport (which leaves it out
            # over the attachment budget -- the mail's body says where to download it), removed right after the send
            $attBytes = Get-SIReportMailAttachmentBytes $p
            $attDir = $null
            $attPaths = @()
            if ($attBytes -is [byte[]]) {
                $attDir = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('si-reportmail-' + [guid]::NewGuid().ToString('N')))
                [void][IO.Directory]::CreateDirectory($attDir)
                $attPath = [IO.Path]::Combine($attDir, (ConvertTo-SIReportMailFileName ([string](Get-SIExemptionValue $p 'AttachmentName'))))
                [IO.File]::WriteAllBytes($attPath, $attBytes)
                $attPaths = @($attPath)
            }
            try { & $Send $to ([string](Get-SIExemptionValue $p 'Subject')) $body $false $attPaths }
            finally { if ($attDir) { Remove-Item -LiteralPath $attDir -Recurse -Force -ErrorAction SilentlyContinue } }
            $accepted = $true
            & $invoke (Get-SIReportMailSentSql) @{ MailId = $id } 'nonquery' | Out-Null
            $res.Sent++
        } catch {
            if ($accepted) { $res.Sent++; & $markedLate 'cfg.ReportMail' 'management summary mail' $id $_.Exception.Message; continue }
            $err = $_.Exception.Message
            & $invoke (Get-SIReportMailFailedSql -Held:([bool](Get-Command -Name Test-SIMailHeldUnreadable -ErrorAction SilentlyContinue) -and (Test-SIMailHeldUnreadable -Failure $_))) @{ MailId = $id; Error = $err } 'nonquery' | Out-Null
            $null = Undo-SIMailQueueClaim -Invoke $invoke -Table 'cfg.ReportMail' -MailId $id -By $by
            $res.Failed++; $res.Errors += ('management summary {0}: {1}' -f $id, $err)
            & $Log 'WARN' ("management summary mail {0} was not sent: {1}" -f $id, $err)
        }
    }
    & $Log 'OK' ("exemption mails: {0} queued, {1} sent, {2} failed" -f $res.Queued, $res.Sent, $res.Failed)
    return $res
}

function Get-SIMailJobProPart {
    <# PURE (a file test). SecurityInsight Pro's mail job -- engine\asset-cmdb\Invoke-SICloseLoopMail.ps1 under -Root -- when the
       package carries it, else ''. Where it is, it is the whole mail job (it sends this outbox too, so every mail goes once). #>
    param([Parameter(Mandatory)][string]$Root)
    $p = Join-SIProPartPath -Root $Root -Name 'cmdb.closeloopmail'
    if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
    ''
}
