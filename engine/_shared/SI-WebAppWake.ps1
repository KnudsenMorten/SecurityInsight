#Requires -Version 5.1
<#
    THE WEB APP'S WAKE FOR DUE MAIL (framework WEBAPP-ONDEMAND-1 points 3 + 8, Invardia ruling ae8192fab: "a wake that runs due
    work is allowed once per due time; never on a polling cycle, never when nothing is due").

    An on-demand web app (min replicas 0) runs no code while nobody visits. Two of its schedulers queue mail that must go out
    without a visitor: the management summary reports (cfg.MgmtReport, weekly / monthly at TimeUtc) and the daily Get Started /
    "Waiting for you" reminder (SIWeb_GetStartedReminder, at SIWeb_GetStartedReminderHourUtc, default 07). The heartbeat job
    (caj-si-heartbeat, every 15 minutes) reads their schedules from the Pro database and, when a send time fell due and has
    not been sent yet, sends ONE anonymous GET to the web app's /healthz. That request starts a replica (with Microsoft's
    built-in sign-in on, /healthz is not an excluded path: the platform's sign-in answers 401 / 302 from INSIDE the starting
    replica, which is enough; the redirect is not followed); the app's schedulers make their first pass seconds after start and queue what is due.

      * ONE wake per due time: each due item (report:<id>:<period>, getstarted:<yyyy-MM-dd>) is recorded in cfg.InstallState
        'WebAppWake' with the time of the wake, whether the app answered and how many wakes it had.
      * "Answered" is not "sent": an item still due an hour after its wake (no answer, or answered but its mail not in the
        outbox) is woken again -- at most 4 wakes in all, an hour apart; then it is said once (si-flow-1222) and the next visit
        sends it. A report is sent when its period is claimed AND its mail is in cfg.ReportMail.
      * The reminder only while one WAITS: the web app's marker (the newest audit row getstarted.reminder.state, written by
        GetStartedReminderService when it changes and when the app stops) says "waiting", or a hold the engine made waits for
        its release. Nothing due = no request at all. A web app that runs 24 x 7 (min replicas >= 1, WebAppAlwaysOn) is never
        called: its own schedulers run.
      * The first request allows a cold start (90 s) and is sent ONCE more when it gets no answer (point 6).
      * An address the job cannot reach (an internal ingress the job's network does not resolve, a private DNS zone) is a
        failed wake: the line carries si-flow-1222, the heartbeat goes on, the next hour tries again.
    Never throws: Invoke-SIWebAppWake returns @{ Status; Line; Keys }.
#>

$script:SIWebAppWake = @{
    StateName        = 'WebAppWake'
    RetryMinutes     = 60
    # a due item is woken for at most this often in all (the first wake + 3 hourly retries), then said once (si-flow-1222)
    MaxWakes         = 4
    FirstCallSeconds = 90
    KeepDays         = 45
    Code             = 'si-flow-1222'
    ReminderSetting  = 'SIWeb_GetStartedReminder'
    ReminderHourName = 'SIWeb_GetStartedReminderHourUtc'
    ReminderHour     = 7
    MarkerAction     = 'getstarted.reminder.state'
    ArmAppApi        = '2025-07-01'
}

function ConvertTo-SIWebAppWakeIso { param([datetime]$Utc) $Utc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }

function ConvertFrom-SIWebAppWakeUtc {
    <# PURE. An ISO time / DateTime / DBNull -> a UTC DateTime or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { return $d }
    $null
}

function Get-SIWebAppWakeIsoWeekKey {
    <# PURE. "2026-W41" for a date (ISO 8601: the week holding the Thursday) -- the web app's MgmtSchedule.PeriodKey, weekly. #>
    param([Parameter(Mandatory)][datetime]$Date)
    $d = $Date.Date
    $dow = (([int]$d.DayOfWeek + 6) % 7) + 1          # Monday 1 .. Sunday 7
    $thu = $d.AddDays(4 - $dow)
    $week = [int][Math]::Floor(($thu.DayOfYear - 1) / 7) + 1
    '{0}-W{1:00}' -f $thu.Year, $week
}

function Get-SIWebAppWakeReportSlot {
    <#
        PURE. The newest scheduled slot of a management report at or before -NowUtc, and its period key -- the web app's
        MgmtSchedule.LastSlot + PeriodKey (pro-management MgmtReports.cs), so the heartbeat and the app agree on what is due.
        -Cadence weekly (Day 1 = Monday .. 7 = Sunday) | monthly (Day of month); -TimeUtc 'HH:mm' (anything else = 07:00).
    #>
    param([string]$Cadence, [int]$Day, [string]$TimeUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    $now = $NowUtc.ToUniversalTime()
    $t = [TimeSpan]::FromHours(7)
    if ("$TimeUtc".Trim() -match '^(?<h>[01]\d|2[0-3]):(?<m>[0-5]\d)$') { $t = New-Object TimeSpan ([int]$Matches.h), ([int]$Matches.m), 0 }
    if ("$Cadence".Trim().ToLowerInvariant() -eq 'weekly') {
        $back = (([int]$now.DayOfWeek + 6) % 7) - ($Day - 1)
        $slot = $now.Date.AddDays(-$back).Add($t)
        if ($back -lt 0) { $slot = $slot.AddDays(-7) }
        if ($slot -gt $now) { $slot = $slot.AddDays(-7) }
        return [pscustomobject]@{ Slot = [datetime]::SpecifyKind($slot, [DateTimeKind]::Utc); Key = (Get-SIWebAppWakeIsoWeekKey -Date $slot) }
    }
    $dd = [Math]::Max(1, [Math]::Min($Day, [datetime]::DaysInMonth($now.Year, $now.Month)))
    $m = (New-Object DateTime $now.Year, $now.Month, $dd, 0, 0, 0, ([DateTimeKind]::Utc)).Add($t)
    if ($m -gt $now) { $m = $m.AddMonths(-1) }
    [pscustomobject]@{ Slot = [datetime]::SpecifyKind($m, [DateTimeKind]::Utc); Key = $m.ToString('yyyy-MM', [Globalization.CultureInfo]::InvariantCulture) }
}

function Get-SIWebAppWakeDue {
    <#
        PURE. What is due and not sent at -NowUtc: @( @{ Key; DueUtc; What } ).
          -Reports: rows of cfg.MgmtReport (ReportId, Recipients, Cadence, Day, TimeUtc, Enabled, LastPeriodKey, CreatedAt) --
                    due = enabled, has a recipient, the newest slot is after it was created and its period is not LastPeriodKey
                    (the web app's MgmtSchedule.DuePeriod).
          -ReminderOn / -ReminderHour / -ReminderQueuedToday: the Get Started reminder -- due from its hour each day until the
                    day's row is in the outbox (the app queues it only when something waits; the wake is once per day anyway).
    #>
    # -SentKeys: "<report id>|<period>" of the report mails in the outbox (cfg.ReportMail); $null = not read (then LastPeriodKey
    # alone decides). -ReminderMarker: the web app's marker (waiting | none | off, '' = none written); -HeldDecisions: holds that
    # wait for a release now (cfg.GuardRelease) -- the engine makes them, so they count even when the marker is older
    param([object[]]$Reports = @(), [bool]$ReminderOn = $true, [int]$ReminderHour = 7, [bool]$ReminderQueuedToday = $false, [Parameter(Mandatory)][datetime]$NowUtc,
          $SentKeys = $null, [AllowEmptyString()][string]$ReminderMarker = '', [int]$HeldDecisions = 0)
    $now = $NowUtc.ToUniversalTime()
    $val = { param($r, $n) if ($null -eq $r) { $null } elseif ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n]; if ($v -is [DBNull]) { $null } else { $v } } } elseif ($r.PSObject.Properties[$n]) { $v = $r.$n; if ($v -is [DBNull]) { $null } else { $v } } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Reports)) {
        if ($null -eq $r) { continue }
        $en = & $val $r 'Enabled'
        if (-not ($en -eq $true -or "$en" -in @('1', 'True', 'true'))) { continue }
        if (-not @(("$(& $val $r 'Recipients')" -split ';') | Where-Object { "$_".Trim() }).Count) { continue }
        $day = 1; try { $day = [int](& $val $r 'Day') } catch { $day = 1 }
        $s = Get-SIWebAppWakeReportSlot -Cadence ([string](& $val $r 'Cadence')) -Day $day -TimeUtc ([string](& $val $r 'TimeUtc')) -NowUtc $now
        $created = ConvertFrom-SIWebAppWakeUtc (& $val $r 'CreatedAt')
        if ($created -and $s.Slot -lt $created) { continue }
        $id = "$(& $val $r 'ReportId')"
        # sent = the period claimed AND its mail in the outbox (a claim whose mail was never queued is still due)
        $claimed = ("$(& $val $r 'LastPeriodKey')" -ceq $s.Key)
        if ($claimed -and ($null -eq $SentKeys -or @($SentKeys) -ccontains ('{0}|{1}' -f $id, $s.Key))) { continue }
        $out.Add([pscustomobject]@{ Key = ('report:{0}:{1}' -f $id, $s.Key); DueUtc = $s.Slot; What = 'a management summary report' })
    }
    $h = [Math]::Max(0, [Math]::Min(23, $ReminderHour))
    # the reminder only while one WAITS (Invardia: nothing due = no wake): the app's marker says so, or a hold the engine made
    # waits for its release and the reminder can go out at all (marker not 'off')
    $reminderWaits = ($ReminderMarker -eq 'waiting') -or ($HeldDecisions -gt 0 -and $ReminderMarker -ne 'off')
    if ($ReminderOn -and $reminderWaits -and -not $ReminderQueuedToday -and $now.Hour -ge $h) {
        $out.Add([pscustomobject]@{ Key = ('getstarted:{0}' -f $now.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)); DueUtc = $now.Date.AddHours($h); What = 'the daily Waiting for you reminder' })
    }
    , $out.ToArray()
}

function ConvertFrom-SIWebAppWakeState {
    <# PURE. The stored row (JSON { items: { "<key>": { atUtc, ok, tries, said, skip } } }) -> an ordered hashtable key ->
       @{ AtUtc; Ok; Tries; Said; Skip }. #>
    param([AllowEmptyString()][string]$Json)
    $m = [ordered]@{}
    if (-not "$Json".Trim()) { return $m }
    try { $o = $Json | ConvertFrom-Json -ErrorAction Stop } catch { return $m }
    if ($o -and $o.PSObject.Properties['items'] -and $o.items) {
        foreach ($p in @($o.items.PSObject.Properties)) {
            $at = ConvertFrom-SIWebAppWakeUtc $p.Value.atUtc
            $tr = 1; try { if ($null -ne $p.Value.tries) { $tr = [int]$p.Value.tries } } catch { $tr = 1 }
            if ($at) { $m[[string]$p.Name] = [pscustomobject]@{ AtUtc = $at; Ok = [bool]$p.Value.ok; Tries = $tr; Said = [bool]$p.Value.said; Skip = [bool]$p.Value.skip } }
        }
    }
    $m
}

function ConvertTo-SIWebAppWakeStateJson {
    <# PURE. The record back to JSON; entries older than KeepDays are dropped (a due time that old never comes back). #>
    param([System.Collections.IDictionary]$State, [Parameter(Mandatory)][datetime]$NowUtc)
    $items = [ordered]@{}
    $limit = $NowUtc.ToUniversalTime().AddDays(-[int]$script:SIWebAppWake.KeepDays)
    foreach ($k in @($State.Keys)) {
        $e = $State[$k]
        if ($e.AtUtc -lt $limit) { continue }
        $o = [ordered]@{ atUtc = (ConvertTo-SIWebAppWakeIso $e.AtUtc); ok = [bool]$e.Ok; tries = $(if ($e.PSObject.Properties['Tries'] -and $null -ne $e.Tries) { [int]$e.Tries } else { 1 }) }
        if ($e.PSObject.Properties['Said'] -and $e.Said) { $o.said = $true }
        if ($e.PSObject.Properties['Skip'] -and $e.Skip) { $o.skip = $true }
        $items[[string]$k] = $o
    }
    ConvertTo-Json -InputObject ([ordered]@{ items = $items }) -Depth 5 -Compress
}

function Get-SIWebAppWakeDecision {
    <#
        PURE (point 8: once per due time, hourly after a failed answer). -Due: Get-SIWebAppWakeDue; -State: the record.
        Returns @{ Wake (bool); Keys (the items this wake is for); Why; GiveUp (items to say once) }. An item never woken for =
        wake. "Answered" is not "sent": an item STILL DUE -RetryMinutes after its last wake (answered or not) counts as failed
        and is woken again -- at most MaxWakes times in all; then it is said ONCE (si-flow-1222) and the next visit sends it.
        An item recorded Skip (a 24 x 7 app sends by itself) is never woken.
    #>
    param([object[]]$Due = @(), [System.Collections.IDictionary]$State, [Parameter(Mandatory)][datetime]$NowUtc)
    $now = $NowUtc.ToUniversalTime()
    if (-not $State) { $State = [ordered]@{} }
    $keys = New-Object System.Collections.Generic.List[string]
    $held = 0; $done = 0; $giveUp = New-Object System.Collections.Generic.List[string]
    foreach ($d in @($Due)) {
        if ($null -eq $d) { continue }
        $k = [string]$d.Key
        if (-not $State.Contains($k)) { $keys.Add($k); continue }
        $e = $State[$k]
        if ($e.PSObject.Properties['Skip'] -and $e.Skip) { $done++; continue }
        if (($now - $e.AtUtc).TotalMinutes -lt [int]$script:SIWebAppWake.RetryMinutes) { $held++; continue }
        $tries = $(if ($e.PSObject.Properties['Tries'] -and $null -ne $e.Tries) { [int]$e.Tries } else { 1 })
        if ($tries -ge [int]$script:SIWebAppWake.MaxWakes) { if (-not ($e.PSObject.Properties['Said'] -and $e.Said)) { $giveUp.Add($k) }; $done++; continue }
        $keys.Add($k)
    }
    $why = if ($keys.Count) { '{0} due item(s): {1}' -f $keys.Count, ($keys -join ', ') }
           elseif (-not @($Due).Count) { 'nothing is due' }
           elseif ($held) { 'a due item is not sent yet; the next try is within the hour' }
           else { 'the web app was woken for every due item already' }
    [pscustomobject]@{ Wake = [bool]$keys.Count; Keys = $keys.ToArray(); Why = $why; Done = $done; Held = $held; GiveUp = $giveUp.ToArray() }
}

function Test-SIWebAppWakeAnswered {
    <# PURE. Did the web app answer? A page (2xx), a redirect (3xx: the sign-in, not followed) or the platform sign-in's refusal
       (401) come from a running replica. NOT a 403: the ingress's IP restrictions answer 403 BEFORE any replica starts --
       Invoke-SIWebAppWake then asks ARM whether a replica runs (Test-SIWebAppWakeReplicaRuns). No answer (0), 404 (no route
       yet) and server errors (5xx: the replica did not start) are no answer. #>
    param([int]$Status)
    ($Status -ge 200 -and $Status -lt 400) -or $Status -eq 401
}

function Test-SIWebAppWakeReplicaRuns {
    <# PURE. An ARM replicas answer of the app's latest revision -> does at least one replica run? #>
    param($Replicas)
    foreach ($x in @($(if ($Replicas -and $Replicas.PSObject.Properties['value']) { $Replicas.value } else { @() }))) {
        $rs = ''; try { $rs = [string]$x.properties.runningState } catch { $rs = '' }
        if ($rs -match '^(?i)Running') { return $true }
    }
    $false
}

function Invoke-SIWebAppWakeProbe {
    <#
        ONE anonymous GET of -Url without following a redirect: the first try allows a cold start (-Seconds, 90) and, without an
        answer, is sent ONCE more (WEBAPP-ONDEMAND-1 point 6). Returns @{ Status (0 = no answer); Tries; Error }. -Send (tests):
        { param($Url, $Seconds) } -> the HTTP status (0 = none).
    #>
    param([Parameter(Mandatory)][string]$Url, [int]$Seconds = $script:SIWebAppWake.FirstCallSeconds, [scriptblock]$Send)
    if (-not $Send) {
        # the shared HTTP seam (engine\_shared\SI-AzRest.ps1 Invoke-SIAzRestHttp: never throws on a status, 0 = no answer),
        # redirects NOT followed: the platform's 3xx to the Microsoft sign-in is the answer (the replica started)
        if (-not (Get-Command -Name Invoke-SIAzRestHttp -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-AzRest.ps1') }
        $Send = { param([string]$U, [int]$S) try { [int](Invoke-SIAzRestHttp -Method GET -Uri $U -Headers @{ Accept = 'text/html' } -TimeoutSec $S -NoRedirect).StatusCode } catch { 0 } }
    }
    $err = ''; $st = 0; $n = 0
    for ($i = 1; $i -le 2; $i++) {
        $n = $i
        try { $st = [int](& $Send $Url $Seconds) } catch { $st = 0; $err = $_.Exception.Message }
        if (Test-SIWebAppWakeAnswered -Status $st) { break }
    }
    [pscustomobject]@{ Status = $st; Tries = $n; Error = $err }
}

function Get-SIWebAppWakeReadSql {
    <# ONE row: the stored record, the Get Started reminder's two settings, whether today's reminder is queued, the web app's
       reminder marker (the newest audit row getstarted.reminder.state, an index seek on IX_AuditEvent_Action) and the holds that
       wait for a release now (not a held sending to ServiceNow: the reminder leaves it out, so no web app is woken for it). The management reports and their outbox rows are read on their own. Every object read here is
       one the engine already reads (cfg.InstallState, cfg.Setting, cfg.ReportMail, cfg.AuditEvent, cfg.GuardRelease). #>
    @'
SET NOCOUNT ON;
DECLARE @state NVARCHAR(MAX) = NULL, @on NVARCHAR(MAX) = NULL, @hour NVARCHAR(MAX) = NULL, @queued int = 0, @marker NVARCHAR(400) = NULL, @held int = 0;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT @state = Value FROM cfg.InstallState WHERE Name = @StateName;
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL
BEGIN
    SELECT @on = ValueJson FROM cfg.Setting WHERE Name = @ReminderSetting;
    SELECT @hour = ValueJson FROM cfg.Setting WHERE Name = @ReminderHourName;
END
IF OBJECT_ID(N'cfg.ReportMail') IS NOT NULL AND EXISTS (SELECT 1 FROM cfg.ReportMail WHERE ReportId = 0 AND PeriodKey = @TodayKey) SET @queued = 1;
IF OBJECT_ID(N'cfg.AuditEvent') IS NOT NULL SELECT TOP (1) @marker = Target FROM cfg.AuditEvent WHERE Action = @MarkerAction ORDER BY TsUtc DESC;
IF OBJECT_ID(N'cfg.GuardRelease') IS NOT NULL SELECT @held = COUNT(*) FROM cfg.GuardRelease WHERE State = N'held' AND ExpiresUtc > SYSUTCDATETIME() AND GuardId <> N'dataout.servicenow.large-change';
SELECT @state AS State, @on AS ReminderOn, @hour AS ReminderHour, @queued AS QueuedToday, @marker AS Marker, @held AS Held,
       CASE WHEN OBJECT_ID(N'cfg.ReportMail') IS NOT NULL THEN 1 ELSE 0 END AS HasOutbox;
'@
}

function Get-SIWebAppWakeReportsSql {
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.MgmtReport') IS NOT NULL SELECT ReportId, Recipients, Cadence, [Day], TimeUtc, Enabled, LastPeriodKey, CreatedAt FROM cfg.MgmtReport WHERE RemovedAt IS NULL;"
}

function Get-SIWebAppWakeSentSql {
    <# The report mails in the outbox of the last 40 days (a monthly period is at most 31 days old): ReportId, PeriodKey. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.ReportMail') IS NOT NULL SELECT DISTINCT ReportId, PeriodKey FROM cfg.ReportMail WHERE ReportId > 0 AND PeriodKey IS NOT NULL AND QueuedAt >= DATEADD(DAY, -40, SYSUTCDATETIME());"
}

function Get-SIWebAppWakeWriteSql {
    <# Writes the record only while it is still @Previous (two ticks never wake twice for one item). ONE row: Updated. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL
    SELECT CAST(0 AS int) AS Updated;
ELSE
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    DECLARE @cur NVARCHAR(MAX) = NULL, @has int = 0, @n int = 0;
    SELECT @cur = Value, @has = 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @StateName;
    IF @has = 0 AND @Previous IS NULL
    BEGIN
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (@StateName, @Value, NULL, N'heartbeat');
        SET @n = 1;
    END
    ELSE IF @has = 1 AND (@cur = @Previous OR (@cur IS NULL AND @Previous IS NULL))
    BEGIN
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat' WHERE Name = @StateName;
        SET @n = 1;
    END
    COMMIT;
    SELECT @n AS Updated;
END
'@
}

function Get-SIWebAppWakeRowValue {
    <# PURE. Column -Name of the first row of a database answer (the Pro store's shapes), or $null. #>
    param($Answer, [string]$Name)
    foreach ($x in @($Answer)) {
        foreach ($y in @($x)) {
            if ($null -eq $y -or $y -is [DBNull]) { continue }
            $v = $null
            if ($y -is [System.Data.DataRow]) { $v = $y[$Name] }
            elseif ($y -is [System.Collections.IDictionary]) { $v = $y[$Name] }
            elseif ($y.PSObject.Properties[$Name]) { $v = $y.$Name }
            return $(if ($v -is [DBNull]) { $null } else { $v })
        }
    }
    $null
}

function Invoke-SIWebAppWake {
    <#
        The heartbeat tick's part. NEVER throws. Returns @{ Status = no-database | nothing-due | waiting | always-on |
        no-address | woken | failed | not-sent | lost | error; Line; Keys }. Seams:
          -Invoke  { param($Sql, $Params, $Mode) } -- the Pro database (the heartbeat's own connection)
          -Arm     { param($Path) } -> the web app (ARM GET as the job's identity)
          -Targets @{ Sub; Rg; WebApp } (Get-SIPerfSampleTargets)
          -Send    { param($Url, $Seconds) } -> HTTP status (Invoke-SIWebAppWakeProbe)
        Every outcome that tried something is RECORDED per item (cfg.InstallState 'WebAppWake'), so a held item costs one small
        read per tick -- no ARM read and no line: no-address = a failed try (held an hour), always-on = never woken (the app
        sends by itself), answered = a try (held an hour; still due after it = failed, at most MaxWakes, then said once).
    #>
    param([scriptblock]$Invoke, [scriptblock]$Arm, $Targets, [scriptblock]$Send, $Now)
    $c = $script:SIWebAppWake
    $res = { param($s, $l, $k) [pscustomobject]@{ Status = $s; Line = ('web app wake: ' + $l); Keys = @($k) } }
    try {
        if (-not $Invoke) { return (& $res 'no-database' 'no Pro database -- nothing to check' @()) }
        $now = if ($Now) { ([datetime]$Now).ToUniversalTime() } else { [datetime]::UtcNow }
        $todayKey = 'gs-' + $now.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $ans = & $Invoke (Get-SIWebAppWakeReadSql) ([ordered]@{ StateName = $c.StateName; ReminderSetting = $c.ReminderSetting; ReminderHourName = $c.ReminderHourName; TodayKey = $todayKey; MarkerAction = $c.MarkerAction }) 'reader'
        if ("$(Get-SIWebAppWakeRowValue $ans 'HasOutbox')" -ne '1') { return (& $res 'nothing-due' 'the database has no mail outbox yet -- nothing to send' @()) }
        $raw = Get-SIWebAppWakeRowValue $ans 'State'
        $onTxt = "$(Get-SIWebAppWakeRowValue $ans 'ReminderOn')".Trim().Trim('"')
        $hTxt = "$(Get-SIWebAppWakeRowValue $ans 'ReminderHour')".Trim().Trim('"')
        $hour = [int]$c.ReminderHour; $hp = 0
        if ([int]::TryParse($hTxt, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$hp) -and $hp -ge 0 -and $hp -le 23) { $hour = $hp }
        $marker = "$(Get-SIWebAppWakeRowValue $ans 'Marker')".Trim().ToLowerInvariant()
        $held = 0; try { $held = [int](Get-SIWebAppWakeRowValue $ans 'Held') } catch { $held = 0 }
        # the management reports' schedules (SELECT on cfg.MgmtReport); a database that refuses the read (an install whose
        # engine grants are older) still wakes for the reminder -- said in the line
        $reports = @(); $repNote = ''
        try { $reports = @(& $Invoke (Get-SIWebAppWakeReportsSql) ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
        catch { $reports = @(); $repNote = (' (the report schedules could not be read: {0})' -f $_.Exception.Message) }
        # their mails in the outbox: a claimed period without its mail is still due; unreadable = LastPeriodKey alone decides
        $sent = $null
        if (@($reports).Count) {
            try { $sent = @(& $Invoke (Get-SIWebAppWakeSentSql) ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { '{0}|{1}' -f "$(Get-SIWebAppWakeRowValue @(, $_) 'ReportId')", "$(Get-SIWebAppWakeRowValue @(, $_) 'PeriodKey')" }) }
            catch { $sent = $null }
        }
        $due = Get-SIWebAppWakeDue -Reports $reports -ReminderOn (-not ($onTxt -ieq 'false')) -ReminderHour $hour -ReminderQueuedToday ("$(Get-SIWebAppWakeRowValue $ans 'QueuedToday')" -eq '1') -NowUtc $now `
            -SentKeys $sent -ReminderMarker $marker -HeldDecisions $held
        $state = ConvertFrom-SIWebAppWakeState -Json ([string]$raw)
        $d = Get-SIWebAppWakeDecision -Due $due -State $state -NowUtc $now
        # the record is written ONLY while it is still what was read (two ticks never act twice on one item)
        $write = {
            param($newState)
            $json = ConvertTo-SIWebAppWakeStateJson -State $newState -NowUtc $now
            $wr = & $Invoke (Get-SIWebAppWakeWriteSql) ([ordered]@{ StateName = $c.StateName; Value = $json; Previous = $(if ($null -ne $raw) { [string]$raw } else { $null }) }) 'reader'
            $uu = Get-SIWebAppWakeRowValue $wr 'Updated'
            [pscustomobject]@{ Ok = ($null -ne $uu -and "$uu" -match '^\d+$' -and [int]$uu -eq 1); Json = $json }
        }
        if (@($d.GiveUp).Count) {
            # tried MaxWakes times and still not sent: said ONCE (the next visit sends it)
            foreach ($k in $d.GiveUp) { $e = $state[$k]; $state[$k] = [pscustomobject]@{ AtUtc = $e.AtUtc; Ok = $e.Ok; Tries = $e.Tries; Said = $true; Skip = $false } }
            $g = & $write $state
            if (-not $g.Ok) { return (& $res 'lost' 'another tick changed the record at the same time -- nothing done' @()) }
            return (& $res 'not-sent' ('{0}: WARNING: {1} still not sent after {2} wakes, an hour apart -- it goes out the next time someone opens SecurityInsight' -f $c.Code, ($d.GiveUp -join ', '), [int]$c.MaxWakes) $d.GiveUp)
        }
        if (-not $d.Wake) { return (& $res $(if (@($due).Count) { 'waiting' } elseif ($repNote) { 'waiting' } else { 'nothing-due' }) ($d.Why + $repNote) @()) }
        $triesOf = { param($k) if ($state.Contains($k) -and $state[$k].PSObject.Properties['Tries'] -and $null -ne $state[$k].Tries) { [int]$state[$k].Tries + 1 } else { 1 } }

        # the web app: its address and whether it runs 24 x 7 (ARM, never the app itself)
        if (-not $Targets -and (Get-Command -Name Get-SIPerfSampleTargets -ErrorAction SilentlyContinue)) { $Targets = Get-SIPerfSampleTargets }
        if (-not $Arm -and -not (Get-Module -Name Pester) -and (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { $Arm = { param($Path) Invoke-SIArm -Method GET -Path $Path } }
        $app = $null; $fqdn = ''
        if ($Arm -and $Targets -and $Targets.Sub -and $Targets.Rg -and $Targets.WebApp) {
            try { $app = & $Arm ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}?api-version={3}' -f $Targets.Sub, $Targets.Rg, $Targets.WebApp, $c.ArmAppApi) } catch { $app = $null }
            try { $fqdn = "$($app.properties.configuration.ingress.fqdn)".Trim() } catch { $fqdn = '' }
        }
        $mr = 0; try { if ($null -ne $app.properties.template.scale.minReplicas) { $mr = [int]$app.properties.template.scale.minReplicas } } catch { $mr = 0 }
        if ($app -and $mr -ge 1) {
            # 24 x 7: its own schedulers send -- recorded, so this item is never looked at again
            foreach ($k in $d.Keys) { $state[$k] = [pscustomobject]@{ AtUtc = $now; Ok = $true; Tries = (& $triesOf $k); Said = $false; Skip = $true } }
            $null = & $write $state
            return (& $res 'always-on' ('{0} runs 24 x 7 -- its own schedulers send ({1})' -f $Targets.WebApp, $d.Why) @())
        }
        if (-not $fqdn) {
            # no address: a failed try, recorded (held an hour like any failure; no ARM read and no line in between)
            foreach ($k in $d.Keys) { $state[$k] = [pscustomobject]@{ AtUtc = $now; Ok = $false; Tries = (& $triesOf $k); Said = $false; Skip = $false } }
            $null = & $write $state
            return (& $res 'no-address' ('{0}: WARNING: {1} -- the web app''s address could not be read through Azure (no subscription / resource group / name known, or the app unreadable); tried again every hour, and the mail also goes out the next time someone opens SecurityInsight' -f $c.Code, $d.Why) $d.Keys)
        }

        # claim: record the wake BEFORE the request (a tick that dies mid-request counts as a failed try -> again in an hour);
        # a claim that cannot be read back as written sends NO wake
        foreach ($k in $d.Keys) { $state[$k] = [pscustomobject]@{ AtUtc = $now; Ok = $false; Tries = (& $triesOf $k); Said = $false; Skip = $false } }
        $cl = & $write $state
        if (-not $cl.Ok) { return (& $res 'lost' 'the wake could not be recorded (another tick, or no answer from the database) -- not sent' @()) }

        $url = 'https://{0}/healthz' -f $fqdn
        $p = Invoke-SIWebAppWakeProbe -Url $url -Send $Send
        $ok = Test-SIWebAppWakeAnswered -Status ([int]$p.Status)
        # a 403 can be the ingress's IP restriction (no replica started): ARM says whether one runs on the latest revision
        if (-not $ok -and [int]$p.Status -eq 403) {
            $rev = ''; try { $rev = "$($app.properties.latestRevisionName)".Trim() } catch { $rev = '' }
            if ($rev) {
                try { $ok = Test-SIWebAppWakeReplicaRuns (& $Arm ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}/revisions/{3}/replicas?api-version={4}' -f $Targets.Sub, $Targets.Rg, $Targets.WebApp, $rev, $c.ArmAppApi)) } catch { $ok = $false }
            }
        }
        if ($ok) {
            foreach ($k in $d.Keys) { $e = $state[$k]; $state[$k] = [pscustomobject]@{ AtUtc = $now; Ok = $true; Tries = $e.Tries; Said = $false; Skip = $false } }
            $raw = $cl.Json
            try { $null = & $write $state } catch { }
            return (& $res 'woken' ('{0} started for {1} (HTTP {2})' -f $Targets.WebApp, $d.Why, [int]$p.Status) $d.Keys)
        }
        $why = if ([int]$p.Status -gt 0) { 'HTTP {0}' -f [int]$p.Status } elseif ($p.Error) { $p.Error } else { 'no answer within {0} s, twice' -f [int]$c.FirstCallSeconds }
        & $res 'failed' ('{0}: WARNING: {1} did not answer ({2}) for {3} -- tried again every hour; a private address this job cannot reach keeps the due mail until the next visit' -f $c.Code, $url, $why, $d.Why) $d.Keys
    } catch {
        & $res 'error' ('{0}: WARNING: not checked this time ({1})' -f $c.Code, $_.Exception.Message) @()
    }
}
