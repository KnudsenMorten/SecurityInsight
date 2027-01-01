#Requires -Version 5.1
<#
    WEBAPP-ONDEMAND-1 v2 (3.1.93; owner: the always-on web apps "add huge cost"): the web app runs on demand by default.
      point 1  the default is on demand (min 0 + the HTTP rule, max kept); a setting or tag that says true keeps 24 x 7
      point 3  nothing in the web app must run without a visitor -- the closed list of its background services; the two mail
               schedulers are started by the heartbeat job's wake (engine\_shared\SI-WebAppWake.ps1)
      point 6  every install / update / smoke check allows 90 s for a host's first request, plus a retry
      point 7  after the built-in sign-in is set (and after the switch, and on a resumed install) the latest revision's
               replicas are waited for; a revision at zero replicas is fine
      point 8  no SI job or check calls the web app on a polling cycle: the wake runs ONCE per due time, hourly after a
               failed answer, never when nothing is due (Invardia ruling ae8192fab)
    Nothing contacts Azure, SQL or the web app: fakes answer in the shapes the code reads.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-WebAppWake.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-JobSizing.ps1')
    $script:Utc = { param([string]$s) [datetime]::SpecifyKind([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc) }
    $script:Read = { param([string]$Rel) [IO.File]::ReadAllText((Join-Path $script:SIRoot $Rel)) }

    # a fake Pro database for Invoke-SIWebAppWake: the reminder settings, the outbox, the reports and the ONE state row
    function script:New-WakeDb {
        param([object[]]$Reports = @(), [string]$ReminderOn = $null, [string]$ReminderHour = $null, [bool]$QueuedToday = $false, [bool]$HasOutbox = $true,
              [string]$Marker = $null, [int]$Held = 0, [string[]]$Sent = @())
        $s = New-Object System.Collections.Generic.List[string]; foreach ($x in $Sent) { $s.Add($x) }
        [pscustomobject]@{ Reports = $Reports; On = $ReminderOn; Hour = $ReminderHour; Queued = $QueuedToday; HasOutbox = $HasOutbox; State = $null; Writes = 0; Marker = $Marker; Held = $Held; Sent = $s; WriteAnswer = $null }
    }
    function script:Get-WakeInvoke($db) {
        $read = Get-SIWebAppWakeReadSql; $reports = Get-SIWebAppWakeReportsSql; $write = Get-SIWebAppWakeWriteSql; $sentSql = Get-SIWebAppWakeSentSql
        {
            param($Sql, $P, $Mode)
            if ($Sql -eq $read) { return , @(@{ State = $db.State; ReminderOn = $db.On; ReminderHour = $db.Hour; QueuedToday = $(if ($db.Queued) { 1 } else { 0 }); HasOutbox = $(if ($db.HasOutbox) { 1 } else { 0 }); Marker = $db.Marker; Held = $db.Held }) }
            if ($Sql -eq $reports) { return , @($db.Reports) }
            if ($Sql -eq $sentSql) { return , @($db.Sent | ForEach-Object { $x = $_ -split '\|'; @{ ReportId = [long]$x[0]; PeriodKey = $x[1] } }) }
            if ($Sql -eq $write) {
                if ($null -ne $db.WriteAnswer) { return , @($db.WriteAnswer) }
                $prev = $P['Previous']
                if ("$prev" -ne "$($db.State)") { return , @(@{ Updated = 0 }) }
                $db.State = [string]$P['Value']; $db.Writes++
                return , @(@{ Updated = 1 })
            }
            throw "unexpected SQL"
        }.GetNewClosure()
    }
    function script:New-WakeApp([int]$Min = 0, [string]$Fqdn = 'ca-si-management.happy.westeurope.azurecontainerapps.io') {
        [pscustomobject]@{ properties = [pscustomobject]@{ configuration = [pscustomobject]@{ ingress = [pscustomobject]@{ fqdn = $Fqdn } }; template = [pscustomobject]@{ scale = [pscustomobject]@{ minReplicas = $Min; maxReplicas = 2 } } } }
    }
    $script:Targets = [pscustomobject]@{ Sub = 's1'; Rg = 'rg-si'; WebApp = 'ca-si-management' }
    function script:New-Report([long]$Id = 1, [string]$Cadence = 'monthly', [int]$Day = 1, [string]$Time = '07:00', [string]$Last = $null, [string]$To = 'cio@example.test', $Enabled = $true) {
        @{ ReportId = $Id; Recipients = $To; Cadence = $Cadence; Day = $Day; TimeUtc = $Time; Enabled = $Enabled; LastPeriodKey = $Last; CreatedAt = (& $script:Utc '2026-09-01T00:00:00') }
    }
}

Describe 'WEBAPP-ONDEMAND-1 point 1: the default is on demand; 24 x 7 only where the setting or tag says so' -Tag 'none' {
    It 'point 1: no setting and no tag = on demand (min 0); the tag true keeps 24 x 7; the engine reports the same default' {
        $script:SIWebAppAlwaysOnDefault | Should -BeFalse
        (Resolve-SIWebAppAlwaysOn -Setting '' -Tag '').MinReplicas | Should -Be 0
        $t = Resolve-SIWebAppAlwaysOn -Setting '' -Tag 'true'; ($t.On, $t.MinReplicas, $t.Source) | Should -Be @($true, 1, 'tag') -Because 'an install tagged invardia-webapp-alwayson=true keeps 24 x 7'
        (Resolve-SIWebAppAlwaysOn -Setting 'true' -Tag '').MinReplicas | Should -Be 1
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        $script:SIHeartbeatFields.WebAppAlwaysOnDefault | Should -Be $script:SIWebAppAlwaysOnDefault
    }
    It 'point 1: an existing 24 x 7 app moves in ONE body: min 0 + the HTTP rule, its max replicas kept' {
        $app = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ revisionSuffix = 'r1'
            containers = @([pscustomobject]@{ name = 'web'; image = 'i'; resources = [pscustomobject]@{ cpu = 1.0; memory = '2Gi' } })
            scale = [pscustomobject]@{ minReplicas = 1; maxReplicas = 3 } } } }
        $b = New-SIWebAppSizePatchBody -App $app -MinReplicas ([int](Resolve-SIWebAppAlwaysOn -Setting '' -Tag '').MinReplicas) | ConvertFrom-Json
        $b.properties.template.scale.minReplicas | Should -Be 0
        $b.properties.template.scale.maxReplicas | Should -Be 3 -Because 'max replicas as today'
        @($b.properties.template.scale.rules | Where-Object { $_.http }).Count | Should -Be 1
        # the updater's apply stays the one read-modify-write PATCH (WEBAPP-ALWAYSON-APPLY-1): the default writes no tag
        (& $script:Read 'setup\_shared\SI-JobSizing.ps1') | Should -Match ([regex]::Escape("`$writeTag = (`$ao.Source -eq 'setting' -and `$aoTag -ne `$aoVal)"))
    }
    It '3.1.122: the install form''s default IS the product''s; the answer of the form is passed on as it was given' {
        $p = @(((& $script:Read 'setup\install-parameters.json') | ConvertFrom-Json).parameters | Where-Object { $_.key -eq 'webAppAlwaysOn' })
        $p.Count | Should -Be 1
        $p[0].default | Should -BeOfType [bool]
        $p[0].default | Should -Be ([bool]$script:SIWebAppAlwaysOnDefault) -Because 'a form that was not touched installs what the product does by itself'
        . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstallData.ps1')
        $t = ConvertTo-SIInstallAlwaysOnText -Values @{ webAppAlwaysOn = $p[0].default }
        (Resolve-SIWebAppAlwaysOn -Setting $t).MinReplicas | Should -Be 0
        (Resolve-SIWebAppAlwaysOn -Setting (ConvertTo-SIInstallAlwaysOnText -Values @{ webAppAlwaysOn = $true })).MinReplicas | Should -Be 1
    }
    It '3.1.122: an update never changes the choice of an install (its tag <Tag>)' -ForEach @(@{ Tag = 'true'; Min = 1 }, @{ Tag = 'false'; Min = 0 }) {
        $script:AoPatches = 0; $min = $Min; $tag = $Tag
        $app = [pscustomobject]@{ id = '/x'; tags = [pscustomobject]@{ 'invardia-webapp-alwayson' = $tag }; properties = [pscustomobject]@{ provisioningState = 'Succeeded'; template = [pscustomobject]@{
            containers = @([pscustomobject]@{ name = 'web'; image = 'i'; resources = [pscustomobject]@{ cpu = 1.0; memory = '2Gi' } })
            scale = [pscustomobject]@{ minReplicas = $min; maxReplicas = 3; rules = @([pscustomobject]@{ name = 'http-on-demand'; http = [pscustomobject]@{ metadata = [pscustomobject]@{ concurrentRequests = '50' } } }) } } } }
        $b = New-SIWebAppSizePatchBody -App $app -MinReplicas ([int](Resolve-SIWebAppAlwaysOn -Setting '' -Tag $tag).MinReplicas)
        if ($b) { ($b | ConvertFrom-Json).properties.template.scale.minReplicas | Should -Be $min }
        (Resolve-SIWebAppAlwaysOn -Setting '' -Tag $tag).MinReplicas | Should -Be $min
        # the update asks for the Settings page's value only (never the form's default), and the install writes the answer as the tag
        (& $script:Read 'setup\Invoke-SIContainerUpdate.ps1') | Should -Not -Match 'install-parameters\.json.*webAppAlwaysOn'
        (& $script:Read 'pro-management\deploy\Deploy-SIManagement.ps1') | Should -Match ([regex]::Escape("@{ 'invardia-webapp-alwayson' = `$WebAppAlwaysOn }"))
    }
    It 'point 1: a new install follows the same rule (Deploy-SIManagement resolves WebAppAlwaysOn through Resolve-SIWebAppAlwaysOn)' {
        $d = & $script:Read 'pro-management\deploy\Deploy-SIManagement.ps1'
        $d | Should -Match ([regex]::Escape('$webMin = [int](Resolve-SIWebAppAlwaysOn -Setting $WebAppAlwaysOn).MinReplicas'))
        $d | Should -Not -Match ([regex]::Escape("`$webMin = if (`$WebAppAlwaysOn -eq 'false') { 0 } else { 1 }"))
    }
}

Describe 'WEBAPP-ONDEMAND-1 point 3: nothing in the web app must run without a visitor' {
    It 'point 3: every hosted service the web app registers is on the closed on-demand list (a new one fails here)' {
        $allowed = @('AccessCarryOverAtStart', 'MgmtReportScheduler', 'GuestObjectIdsInBackground', 'GetStartedReminderScheduler', 'SupportGrantSweep', 'BlobKeyRingStart', 'KeyRingRotation')
        $src = Join-Path $script:SIRoot 'pro-management\src\SI.Management.Web'
        $found = New-Object System.Collections.Generic.List[string]
        foreach ($f in Get-ChildItem -LiteralPath $src -Recurse -Filter *.cs -File) {
            $t = [IO.File]::ReadAllText($f.FullName)
            foreach ($m in [regex]::Matches($t, 'AddHostedService<(?:[\w.]+\.)?(?<n>\w+)>|AddHostedService\(sp\s*=>\s*new\s+(?<n>\w+)\(')) { $found.Add($m.Groups['n'].Value) }
            foreach ($m in [regex]::Matches($t, 'class\s+(?<n>\w+)\b[^{;]*:\s*(?:[^{]*\b)(?:BackgroundService|IHostedService)\b')) { $found.Add($m.Groups['n'].Value) }
        }
        $found.Count | Should -BeGreaterThan 0
        @($found | Sort-Object -Unique | Where-Object { $_ -notin $allowed }) | Should -BeNullOrEmpty -Because 'background work in the web app must move into a job (or be on this list with its reason in DESIGN)'
    }
    It 'point 3: the two mail schedulers make their first pass seconds after start (well inside the idle time)' {
        (& $script:Read 'pro-management\src\SI.Management.Web\MgmtReports\MgmtReports.cs') | Should -Match 'MgmtReportScheduler[\s\S]{0,400}First = TimeSpan\.FromSeconds\(20\)'
        (& $script:Read 'pro-management\src\SI.Management.Web\Notify\GetStartedReminder.cs') | Should -Match 'GetStartedReminderScheduler[\s\S]{0,400}First = TimeSpan\.FromSeconds\(20\)'
    }
    It 'point 3: the heartbeat tick runs the wake (on every regular tick, never failing the job)' {
        $h = & $script:Read 'engine\heartbeat\Invoke-SIHeartbeat.ps1'
        $h | Should -Match ([regex]::Escape('$wk = Invoke-SIWebAppWake -Invoke $proInvoke'))
        $h.IndexOf('if ($extra) { exit 0 }') | Should -BeLessThan $h.IndexOf('Invoke-SIWebAppWake -Invoke') -Because 'an extra (edge) heartbeat does not wake the app'
        # data quality 9: the wake is the tick's LAST part -- after the uplink outbox and the sign-in methods (which leave it its reserve)
        $h.IndexOf('Invoke-SIUplinkOutboxTick -Invoke') | Should -BeLessThan $h.IndexOf('$wk = Invoke-SIWebAppWake')
        $h.IndexOf('& $sm') | Should -BeLessThan $h.IndexOf('$wk = Invoke-SIWebAppWake')
        $h | Should -Match ([regex]::Escape('$script:WakeReserveMinutes = 4'))
    }
}

Describe 'WEBAPP-ONDEMAND-1 point 8: a wake only for a due item, at most once per due time' {
    It 'point 8: the slot and period agree with the web app''s MgmtSchedule (monthly, weekly, ISO weeks)' {
        $s = Get-SIWebAppWakeReportSlot -Cadence 'monthly' -Day 1 -TimeUtc '07:00' -NowUtc (& $script:Utc '2026-12-13T09:00:00')
        ($s.Slot, $s.Key) | Should -Be @((& $script:Utc '2026-12-01T07:00:00'), '2026-12')
        $s = Get-SIWebAppWakeReportSlot -Cadence 'monthly' -Day 1 -TimeUtc '07:00' -NowUtc (& $script:Utc '2026-12-01T06:59:00')
        $s.Key | Should -Be '2026-11'
        # 2026-12-14 is a Monday
        $w = Get-SIWebAppWakeReportSlot -Cadence 'weekly' -Day 1 -TimeUtc '07:00' -NowUtc (& $script:Utc '2026-12-14T08:00:00')
        ($w.Slot, $w.Key) | Should -Be @((& $script:Utc '2026-12-14T07:00:00'), '2026-W51')
        (Get-SIWebAppWakeReportSlot -Cadence 'weekly' -Day 1 -TimeUtc '07:00' -NowUtc (& $script:Utc '2026-12-14T06:00:00')).Key | Should -Be '2026-W50'
        Get-SIWebAppWakeIsoWeekKey -Date (& $script:Utc '2027-01-01T00:00:00') | Should -Be '2026-W53'
        Get-SIWebAppWakeIsoWeekKey -Date (& $script:Utc '2025-12-29T00:00:00') | Should -Be '2026-W01'
    }
    It 'point 8: due = enabled, a recipient, the period not sent (claimed AND its mail in the outbox); the reminder only while one waits' {
        $now = & $script:Utc '2026-12-13T09:00:00'
        (Get-SIWebAppWakeDue -Reports @((New-Report -Last '2026-12')) -ReminderOn $false -NowUtc $now -SentKeys @('1|2026-12')).Count | Should -Be 0 -Because 'this month is claimed and its mail is in the outbox'
        (Get-SIWebAppWakeDue -Reports @((New-Report -Last '2026-11')) -ReminderOn $false -NowUtc $now)[0].Key | Should -Be 'report:1:2026-12'
        (Get-SIWebAppWakeDue -Reports @((New-Report -Last '2026-11' -Enabled $false), (New-Report -Last '2026-11' -To '')) -ReminderOn $false -NowUtc $now).Count | Should -Be 0
        (Get-SIWebAppWakeDue -ReminderOn $true -ReminderHour 7 -ReminderMarker 'waiting' -NowUtc $now)[0].Key | Should -Be 'getstarted:2026-12-13'
        (Get-SIWebAppWakeDue -ReminderOn $true -ReminderHour 10 -ReminderMarker 'waiting' -NowUtc $now).Count | Should -Be 0 -Because 'before its hour'
        (Get-SIWebAppWakeDue -ReminderOn $true -ReminderHour 7 -ReminderMarker 'waiting' -ReminderQueuedToday $true -NowUtc $now).Count | Should -Be 0
    }
    It 'point 8 (data quality 2): a claimed period whose mail never reached the outbox is still due' {
        $now = & $script:Utc '2026-12-13T09:00:00'
        (Get-SIWebAppWakeDue -Reports @((New-Report -Last '2026-12')) -ReminderOn $false -NowUtc $now -SentKeys @())[0].Key | Should -Be 'report:1:2026-12'
        (Get-SIWebAppWakeDue -Reports @((New-Report -Last '2026-12')) -ReminderOn $false -NowUtc $now -SentKeys @('1|2026-11')).Count | Should -Be 1
        (Get-SIWebAppWakeDue -Reports @((New-Report -Last '2026-12')) -ReminderOn $false -NowUtc $now -SentKeys $null).Count | Should -Be 0 -Because 'the outbox could not be read: the claim alone decides (never a flood)'
    }
    It 'point 8 (data quality 7): the reminder wakes only while one waits -- the app''s marker says waiting, or a hold the engine made waits' {
        $now = & $script:Utc '2026-12-13T09:00:00'
        foreach ($m in '', 'none', 'off') { (Get-SIWebAppWakeDue -ReminderOn $true -ReminderHour 7 -ReminderMarker $m -NowUtc $now).Count | Should -Be 0 -Because "marker '$m': nothing waits" }
        Get-SIWebAppWakeReadSql | Should -Match "cfg\.GuardRelease WHERE State = N'held' .*AND GuardId <> N'dataout\.servicenow\.large-change';" -Because 'the reminder leaves a held sending to ServiceNow out: no web app is woken for it'
        (Get-SIWebAppWakeDue -ReminderOn $true -ReminderHour 7 -ReminderMarker 'none' -HeldDecisions 2 -NowUtc $now).Count | Should -Be 1 -Because 'a hold the engine made waits for its release'
        (Get-SIWebAppWakeDue -ReminderOn $true -ReminderHour 7 -ReminderMarker 'off' -HeldDecisions 2 -NowUtc $now).Count | Should -Be 0 -Because 'the reminder cannot go out at all'
        # a whole day with marker none: no request
        $db = New-WakeDb -Marker 'none'; $n = [ref]0
        $send = { param($u, $s) $n.Value++; 302 }.GetNewClosure()
        $t = & $script:Utc '2026-12-13T00:07:00'
        for ($i = 0; $i -lt 96; $i++) { $null = Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $t.AddMinutes(15 * $i) }
        $n.Value | Should -Be 0
        # the app writes the marker when it changes and when it stops
        $g = & $script:Read 'pro-management\src\SI.Management.Web\Notify\GetStartedReminder.cs'
        $g | Should -Match 'public const string MarkerAction = "getstarted.reminder.state";'
        $g | Should -Match 'public override async Task StopAsync'
        (& $script:Read 'config\audit-actions.locked.json') | Should -Match '"action": "getstarted.reminder.state"'
    }
    It 'point 8 (data quality 1): nothing due = no wake; a due item = a wake; still due an hour later (answered or not) = again, at most 4 wakes, then said once' {
        $now = & $script:Utc '2026-12-13T09:00:00'
        (Get-SIWebAppWakeDecision -Due @() -State ([ordered]@{}) -NowUtc $now).Wake | Should -BeFalse
        $due = @([pscustomobject]@{ Key = 'getstarted:2026-12-13'; DueUtc = $now.Date.AddHours(7); What = 'x' })
        (Get-SIWebAppWakeDecision -Due $due -State ([ordered]@{}) -NowUtc $now).Wake | Should -BeTrue
        $ok = [ordered]@{ 'getstarted:2026-12-13' = [pscustomobject]@{ AtUtc = $now; Ok = $true; Tries = 1 } }
        (Get-SIWebAppWakeDecision -Due $due -State $ok -NowUtc $now.AddMinutes(59)).Wake | Should -BeFalse -Because 'held an hour after a wake'
        (Get-SIWebAppWakeDecision -Due $due -State $ok -NowUtc $now.AddMinutes(60)).Wake | Should -BeTrue -Because 'answered is not sent: still due after an hour = failed'
        $four = [ordered]@{ 'getstarted:2026-12-13' = [pscustomobject]@{ AtUtc = $now; Ok = $true; Tries = 4 } }
        $d4 = Get-SIWebAppWakeDecision -Due $due -State $four -NowUtc $now.AddHours(2)
        ($d4.Wake, @($d4.GiveUp)) | Should -Be @($false, @('getstarted:2026-12-13'))
        $said = [ordered]@{ 'getstarted:2026-12-13' = [pscustomobject]@{ AtUtc = $now; Ok = $true; Tries = 4; Said = $true } }
        @((Get-SIWebAppWakeDecision -Due $due -State $said -NowUtc $now.AddHours(3)).GiveUp).Count | Should -Be 0 -Because 'said once'
        # end to end: answered every time but never queued -> 4 wakes an hour apart, then ONE si-flow-1222 line, then quiet
        $db = New-WakeDb -Marker 'waiting'; $n = [ref]0; $lines = New-Object System.Collections.Generic.List[string]
        $send = { param($u, $s) $n.Value++; 302 }.GetNewClosure()
        $t = & $script:Utc '2026-12-13T07:07:00'
        for ($i = 0; $i -lt 32; $i++) { $r = Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $t.AddMinutes(15 * $i); if ($r.Status -eq 'not-sent') { $lines.Add($r.Line) } }
        $n.Value | Should -Be 4 -Because 'the first wake + 3 hourly retries'
        $lines.Count | Should -Be 1; $lines[0] | Should -Match 'si-flow-1222'
    }
    It 'point 8: EACH due send time gets its own wake -- two reports at 07:00 and 13:00 the same day are two wakes, no more' {
        $db = New-WakeDb -Reports @((New-Report -Id 1 -Day 13 -Time '07:00' -Last '2026-11'), (New-Report -Id 2 -Day 13 -Time '13:00' -Last '2026-11')) -ReminderOn 'false' -Sent @('1|2026-11', '2|2026-11')
        $inv = Get-WakeInvoke $db; $sent = New-Object System.Collections.Generic.List[string]
        $send = { param($u, $s) $sent.Add($u); 302 }.GetNewClosure()
        $arm = { param($p) New-WakeApp 0 }
        # every 15-minute tick of the day
        $t = & $script:Utc '2026-12-13T00:07:00'
        for ($i = 0; $i -lt 96; $i++) {
            $r = Invoke-SIWebAppWake -Invoke $inv -Arm $arm -Targets $script:Targets -Send $send -Now $t.AddMinutes(15 * $i)
            # the app sends what was due when it woke (claims the period, queues the mail) -- as MgmtReportSender does
            if ($r.Status -eq 'woken') { foreach ($k in $r.Keys) { $id = [long]($k -split ':')[1]; @($db.Reports | Where-Object { $_.ReportId -eq $id })[0].LastPeriodKey = '2026-12'; $db.Sent.Add(('{0}|2026-12' -f $id)) } }
        }
        $sent.Count | Should -Be 2 -Because 'one wake per due send time, none in between'
        @($sent | Select-Object -Unique) | Should -Be @('https://ca-si-management.happy.westeurope.azurecontainerapps.io/healthz')
    }
    It 'point 8: a whole day with nothing due sends NO request at all (no polling)' {
        $db = New-WakeDb -Reports @((New-Report -Last '2026-12')) -ReminderOn 'false' -Sent @('1|2026-12')
        $inv = Get-WakeInvoke $db; $n = [ref]0
        $send = { param($u, $s) $n.Value++; 200 }.GetNewClosure()
        $t = & $script:Utc '2026-12-13T00:07:00'
        for ($i = 0; $i -lt 96; $i++) { $null = Invoke-SIWebAppWake -Invoke $inv -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $t.AddMinutes(15 * $i) }
        $n.Value | Should -Be 0
    }
    It 'point 8: the reminder that waits is ONE wake when the app queues it (a 401 from the platform''s sign-in is an answer)' {
        $db = New-WakeDb -ReminderOn $null -ReminderHour '"7"' -Marker 'waiting'
        $inv = Get-WakeInvoke $db; $n = [ref]0
        $send = { param($u, $s) $n.Value++; 401 }.GetNewClosure()
        $t = & $script:Utc '2026-12-13T00:07:00'
        for ($i = 0; $i -lt 96; $i++) { $r = Invoke-SIWebAppWake -Invoke $inv -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $t.AddMinutes(15 * $i); if ($r.Status -eq 'woken') { $db.Queued = $true } }
        $n.Value | Should -Be 1
    }
    It 'point 8: an app that does not answer is asked again hourly, never more often, and the line carries si-flow-1222' {
        $db = New-WakeDb -ReminderOn $null -Marker 'waiting'
        $inv = Get-WakeInvoke $db; $n = [ref]0
        $send = { param($u, $s) $n.Value++; 0 }.GetNewClosure()
        $t = & $script:Utc '2026-12-13T07:07:00'
        $first = Invoke-SIWebAppWake -Invoke $inv -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $t
        $first.Status | Should -Be 'failed'; $first.Line | Should -Match 'si-flow-1222'
        $n.Value | Should -Be 2 -Because 'the first call plus ONE retry (point 6)'
        for ($i = 1; $i -lt 24; $i++) { $null = Invoke-SIWebAppWake -Invoke $inv -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $t.AddMinutes(15 * $i) }
        $n.Value | Should -Be 8 -Because 'a wake at 07:07, 08:07, 09:07, 10:07 -- two tries each -- and no more'
    }
    It 'point 8 (data quality 3): a 24 x 7 app and a missing address are RECORDED -- no ARM read and no line on the ticks after' {
        $now = & $script:Utc '2026-12-13T09:00:00'; $n = [ref]0; $armCalls = [ref]0
        $send = { param($u, $s) $n.Value++; 200 }.GetNewClosure()
        $db = New-WakeDb -ReminderOn $null -Marker 'waiting'
        $arm1 = { param($p) $armCalls.Value++; New-WakeApp 1 }
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm $arm1 -Targets $script:Targets -Send $send -Now $now).Status | Should -Be 'always-on'
        foreach ($m in 15, 30, 75, 300) { (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm $arm1 -Targets $script:Targets -Send $send -Now $now.AddMinutes($m)).Status | Should -BeIn @('nothing-due', 'waiting') }
        $armCalls.Value | Should -Be 1 -Because 'a 24 x 7 app is looked at once per item'
        $db2 = New-WakeDb -ReminderOn $null -Marker 'waiting'; $armCalls.Value = 0
        $arm0 = { param($p) $armCalls.Value++; New-WakeApp 0 '' }
        $r = Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db2) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now
        ($r.Status, ($r.Line -match 'si-flow-1222'), ($r.Line -match 'tried again every hour')) | Should -Be @('no-address', $true, $true)
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db2) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now.AddMinutes(15)).Status | Should -Be 'waiting'
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db2) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now.AddMinutes(45)).Status | Should -Be 'waiting'
        $armCalls.Value | Should -Be 1 -Because 'held an hour: no ARM read in between'
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db2) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now.AddMinutes(60)).Status | Should -Be 'no-address'
        $n.Value | Should -Be 0
        (Invoke-SIWebAppWake -Invoke $null).Status | Should -Be 'no-database'
        (Invoke-SIWebAppWake -Invoke { throw 'boom' }).Status | Should -Be 'error' -Because 'never throws: the heartbeat goes on'
    }
    It 'point 8 (data quality 4): a claim that cannot be read back as written sends NO wake' {
        $now = & $script:Utc '2026-12-13T09:00:00'; $n = [ref]0
        $send = { param($u, $s) $n.Value++; 302 }.GetNewClosure()
        foreach ($answer in @(@{ Something = 1 }, @{ Updated = 0 }, @{ Updated = 'x' })) {
            $db = New-WakeDb -ReminderOn $null -Marker 'waiting'; $db.WriteAnswer = $answer
            (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm { param($p) New-WakeApp 0 } -Targets $script:Targets -Send $send -Now $now).Status | Should -Be 'lost' -Because ($answer | ConvertTo-Json -Compress)
        }
        $n.Value | Should -Be 0
    }
    It 'point 8 (security review): a 403 is answered only when ARM shows a running replica of the latest revision; otherwise retried hourly' {
        $now = & $script:Utc '2026-12-13T09:00:00'
        $app = New-WakeApp 0; $app.properties | Add-Member -NotePropertyName latestRevisionName -NotePropertyValue 'ca-si-management--r9'
        $paths = New-Object System.Collections.Generic.List[string]
        $send = { param($u, $s) 403 }
        # no replica runs (the IP restriction refused before any start): a failed wake, said, retried within the hour
        $db = New-WakeDb -ReminderOn $null -Marker 'waiting'
        $arm0 = { param($p) $paths.Add($p); if ($p -like '*/replicas*') { [pscustomobject]@{ value = @() } } else { $app } }.GetNewClosure()
        $r0 = Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now
        ($r0.Status, ($r0.Line -match 'si-flow-1222')) | Should -Be @('failed', $true)
        @($paths | Where-Object { $_ -like '*/containerApps/ca-si-management/revisions/ca-si-management--r9/replicas?api-version=*' }).Count | Should -Be 1
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now.AddMinutes(30)).Status | Should -Be 'waiting'
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db) -Arm $arm0 -Targets $script:Targets -Send $send -Now $now.AddMinutes(60)).Status | Should -Be 'failed'
        # a replica runs: the 403 is the app's own answer -- woken; once the reminder is queued, nothing more
        $db2 = New-WakeDb -ReminderOn $null -Marker 'waiting'
        $arm1 = { param($p) if ($p -like '*/replicas*') { [pscustomobject]@{ value = @([pscustomobject]@{ name = 'r'; properties = [pscustomobject]@{ runningState = 'Running' } }) } } else { $app } }.GetNewClosure()
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db2) -Arm $arm1 -Targets $script:Targets -Send $send -Now $now).Status | Should -Be 'woken'
        $db2.Queued = $true
        (Invoke-SIWebAppWake -Invoke (Get-WakeInvoke $db2) -Arm $arm1 -Targets $script:Targets -Send $send -Now $now.AddHours(2)).Status | Should -Be 'nothing-due'
    }
    It 'point 8: si-flow-1222 is in both copies of the error catalogue (the same file), customer text plain' {
        $a = Join-Path $script:SIRoot 'data-model\errors.locked.json'
        $b = Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json'
        $e = @(Get-Content -LiteralPath $a -Raw | ConvertFrom-Json | Where-Object code -eq 'si-flow-1222')
        $e.Count | Should -Be 1
        ($e[0].whoActs, $e[0].opensTicket) | Should -Be @('support', $false)
        $e[0].customerText | Should -Not -Match '#\d|si-|SI_'
        (Get-FileHash $a).Hash | Should -Be (Get-FileHash $b).Hash
    }
    It 'point 8: no SI caller hits the web app more than once a day -- every caller of its address is on the list with its cadence' {
        # file -> when it calls the web app's address (never on a timer of its own, except the wake: once per due time)
        $known = @{
            'engine/_shared/SI-WebAppWake.ps1'                                = 'the heartbeat''s wake: once per due send time, hourly after a failed answer'
            'engine/heartbeat/Invoke-SIHeartbeat.ps1'                         = 'a comment naming the wake''s /healthz'
            'engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1' = 'after an image roll only (vendored)'
            'container/updater/_shared/SI-UpdaterWebApp.ps1'                  = 'after a roll / a name move only (the updater: nightly at most)'
            'container/updater/_shared/SI-UpdaterImagePrune.ps1'              = 'the registry, not the web app (a next-page link)'
            'setup/_shared/SI-AcrBuild.ps1'                                   = 'the registry, not the web app (a next-page link)'
            'setup/_shared/SI-BuiltInAuth.ps1'                                = 'the sign-in converge: once per update run / install'
            'setup/_shared/SI-BuiltInAuthStandard.ps1'                        = 'the MCP sign-in step: once per update run / install'
            'setup/Test-SIBuiltInAuthStandard.ps1'                            = 'a support script a person runs'
            'setup/Set-SISigninFront.ps1'                                     = 'a support script a person runs'
            'pro-management/deploy/Deploy-SIManagement.ps1'                   = 'install / deploy'
            'pro-management/deploy/SI-ManagementSigninFront.ps1'              = 'install / deploy / a support script'
            'pro-management/deploy/SI-SigninFrontPlan.ps1'                    = 'install / deploy / a support script'
            'pro-management/deploy/Test-SIManagementDeployment.ps1'           = 'a deploy check a person runs'
        }
        $pattern = '(?i)/healthz|https://\$\w*fqdn|https://\$\(\$\w+(\.\w+)*\.fqdn\)|https://\{0\}\{1\}'
        $callers = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -Include *.ps1, *.psm1 -File |
            Where-Object { $_.FullName -notmatch '[\\/](tests|docs)[\\/]' } |
            Where-Object { [IO.File]::ReadAllText($_.FullName) -match $pattern } |
            ForEach-Object { $_.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/') })
        $callers.Count | Should -BeGreaterThan 0
        # the vendor's release tooling (its hosted check runs once per release, on the vendor's machine) by its path pattern
        $vendorRelease = '^setup/Release-SI[A-Za-z]*\.ps1$'
        @($callers | Where-Object { -not $known.ContainsKey($_) -and $_ -notmatch $vendorRelease }) | Should -BeNullOrEmpty -Because 'a new caller of the web app''s address must keep to once a day (or once per due time) and be listed here'
        # the scheduled jobs (engine\, every 15 minutes or per pipeline run): only the wake addresses the web app
        @($callers | Where-Object { $_ -like 'engine/*' -and $_ -notin 'engine/_shared/SI-WebAppWake.ps1', 'engine/heartbeat/Invoke-SIHeartbeat.ps1', 'engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1' }) | Should -BeNullOrEmpty
        $hb = & $script:Read 'engine\heartbeat\Invoke-SIHeartbeat.ps1'
        ([regex]::Matches($hb, 'https://')).Count | Should -Be 0 -Because 'the heartbeat itself sends nothing to the web app; only Invoke-SIWebAppWake may'
    }
}

Describe 'WEBAPP-ONDEMAND-1 point 6: 90 s for a host''s first request, plus a retry' {
    It 'point 6: the wake allows 90 s and sends once more without an answer; an answer stops at one' {
        $script:SIWebAppWake.FirstCallSeconds | Should -Be 90
        $calls = New-Object System.Collections.Generic.List[int]
        $p = Invoke-SIWebAppWakeProbe -Url 'https://x/healthz' -Send ({ param($u, $s) $calls.Add($s); 0 }.GetNewClosure())
        ($p.Tries, @($calls)) | Should -Be @(2, @(90, 90))
        $calls.Clear()
        (Invoke-SIWebAppWakeProbe -Url 'https://x/healthz' -Send ({ param($u, $s) $calls.Add($s); 302 }.GetNewClosure())).Tries | Should -Be 1
        foreach ($s in 200, 302, 401) { Test-SIWebAppWakeAnswered -Status $s | Should -BeTrue -Because "HTTP $s comes from a running replica" }
        foreach ($s in 0, 403, 404, 500, 503) { Test-SIWebAppWakeAnswered -Status $s | Should -BeFalse -Because "HTTP $s (a 403 can come from the ingress's IP restriction, before any replica)" }
    }
    It 'point 6 (security review): the probe never follows a redirect -- the platform''s 3xx to the sign-in is the answer' {
        $w = & $script:Read 'engine\_shared\SI-WebAppWake.ps1'
        $w | Should -Match ([regex]::Escape("Invoke-SIAzRestHttp -Method GET -Uri `$U -Headers @{ Accept = 'text/html' } -TimeoutSec `$S -NoRedirect"))
        (& $script:Read 'engine\_shared\SI-AzRest.ps1') | Should -Match ([regex]::Escape('if ($NoRedirect) { $req.AllowAutoRedirect = $false }'))
    }
    It 'point 6: the deploy''s anonymous check gives a host''s first request 90 s, then 20 s; the updater''s probe keeps its 90 s' {
        . (Join-Path $script:SIRoot 'pro-management\deploy\SI-ManagementArm.ps1')
        $script:SIManagementProbeAnswered = @{}
        Get-SIManagementProbeTimeoutSec -HostName 'a.example' | Should -Be 90
        $script:SIManagementProbeAnswered['a.example'] = $true
        Get-SIManagementProbeTimeoutSec -HostName 'A.example' | Should -Be 20
        (& $script:Read 'pro-management\deploy\SI-ManagementArm.ps1') | Should -Match ([regex]::Escape('$req.Timeout = 1000 * (Get-SIManagementProbeTimeoutSec -HostName $hostKey)'))
        (& $script:Read 'container\updater\_shared\SI-UpdaterWebApp.ps1') | Should -Match '\$script:SIUpdaterColdStartSeconds = 90'
    }
    It 'point 6: the guided install''s built-in sign-in probe gives a host''s first request 90 s (the converge asks again)' {
        $g = & $script:Read 'setup\_shared\SI-GuidedInstallData.ps1'
        $g | Should -Match ([regex]::Escape('$c.Timeout = [TimeSpan]::FromSeconds($(if ($hk -and $__biaAnswered.ContainsKey($hk)) { 30 } else { 90 }))'))
        $g | Should -Not -Match ([regex]::Escape('$c.Timeout = [TimeSpan]::FromSeconds(30)'))
    }
}

Describe 'WEBAPP-ONDEMAND-1 point 7: the new replicas are waited for after the built-in sign-in is set' {
    BeforeAll { . (Join-Path $script:SIRoot 'setup\_shared\SI-BuiltInAuth.ps1') }
    It 'point 7: a revision scaled to zero is ready (nothing is starting)' {
        $app = [pscustomobject]@{ properties = [pscustomobject]@{ latestRevisionName = 'app--r2'; latestReadyRevisionName = 'app--r2' } }
        $rev = [pscustomobject]@{ properties = [pscustomobject]@{ provisioningState = 'Provisioned'; healthState = 'None'; runningState = 'ScaledToZero' } }
        (Get-SIBuiltInAuthReplicaState -App $app -Revision $rev -Replicas ([pscustomobject]@{ value = @() })).Ready | Should -BeTrue
    }
    It 'point 7: the converge waits for the replicas after the authConfig PUT, after the switch, and on a resumed install -- before it probes' {
        $t = & $script:Read 'setup\_shared\SI-BuiltInAuth.ps1'
        $put = $t.IndexOf("`$null = & `$Arm 'PUT' `$authPath `$want"); $rwA = $t.IndexOf('$rwA = Wait-SIBuiltInAuthRevisionReady'); $probe = $t.IndexOf('$why0 = & $probeRoot')
        $put | Should -BeGreaterThan 0; $rwA | Should -BeGreaterThan $put; $probe | Should -BeGreaterThan $rwA
        $sw = $t.IndexOf("`$null = & `$Arm 'PATCH' `$appPath `$sp2.Body"); $rwS = $t.IndexOf('$rwS = Wait-SIBuiltInAuthRevisionReady'); $after = $t.IndexOf('$why1 = & $probeRoot')
        $sw | Should -BeGreaterThan 0; $rwS | Should -BeGreaterThan $sw; $after | Should -BeGreaterThan $rwS
        $rwR = $t.IndexOf('$rwR = Wait-SIBuiltInAuthRevisionReady'); $inPlace = $t.IndexOf("return (& `$res `$true 'in-place')", [Math]::Max(0, $rwR))
        $rwR | Should -BeGreaterThan 0; $inPlace | Should -BeGreaterThan $rwR -Because 'the resumed install waits before it reports the sign-in in place'; $rwR | Should -BeGreaterThan $t.IndexOf('function Invoke-SIBuiltInAuthConverge')
    }
}

Describe 'WEBAPP-ONDEMAND-1 v3 point 9 (HEARTBEAT-FIELDS v9): where the choice came from, and the idle proof' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        $script:H0 = & $script:Utc '2026-12-20T21:30:00'
        $script:IsoOf = { param([datetime]$d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        function script:New-HbApp([string]$Tag = '', [int]$Min = 0) {
            $t = [pscustomobject]@{}; if ($Tag) { $t | Add-Member -NotePropertyName 'invardia-webapp-alwayson' -NotePropertyValue $Tag }
            [pscustomobject]@{ name = 'ca-si-management'; tags = $t; properties = [pscustomobject]@{ template = [pscustomobject]@{ scale = [pscustomobject]@{ minReplicas = $Min; maxReplicas = 2 }
                containers = @([pscustomobject]@{ name = 'web'; resources = [pscustomobject]@{ cpu = 1; memory = '2Gi' } }) } } }
        }
        function script:New-Row([string]$K, [string]$Name, [string]$Txt) { [pscustomobject]@{ K = $K; Name = $Name; S = $null; T1 = $null; T2 = $null; T3 = $null; T4 = $null; N1 = $null; N2 = $null; Txt = $Txt; Txt2 = $null } }
        # the updater's record with an idle reading (ConvertTo-SISizingStateJson, as it stores it)
        function script:New-IdleState([AllowNull()]$Hours, [datetime]$ReadUtc, [datetime]$SinceUtc, [bool]$On = $false) {
            $idle = [pscustomobject]@{ Hours = $Hours; ReadUtc = $(if ($null -ne $Hours) { & $script:IsoOf $ReadUtc } else { '' }); SinceUtc = (& $script:IsoOf $SinceUtc) }
            ConvertTo-SISizingStateJson -Items @([pscustomobject]@{ name = 'caj-si-x'; kind = 'job' }) -NowUtc $ReadUtc -WebAppAlwaysOn $On -WebAppIdle $idle
        }
        function script:Get-Hb([object[]]$Rows, $App, [datetime]$Now, $Config = $null) { Get-SIHeartbeatSizing -Rows $Rows -WebApp $App -WebAppName 'ca-si-management' -ConfigSetting $Config -NowUtc $Now }
    }
    It 'point 9: webAppAlwaysOnSource -- the setting row = settings, the install''s config or tag = install, the Support app''s sizing script = support, nothing = default' {
        (Get-Hb @((New-Row 'setting' 'WebAppAlwaysOn' '"true"')) (New-HbApp) $script:H0).webAppAlwaysOnSource | Should -BeExactly 'settings'
        (Get-Hb @() (New-HbApp) $script:H0 'true').webAppAlwaysOnSource | Should -BeExactly 'install'
        (Get-Hb @() (New-HbApp -Tag 'true' -Min 1) $script:H0).webAppAlwaysOnSource | Should -BeExactly 'install' -Because 'the tag written at install'
        $sup = New-Row 'state' 'SizingSupport' '{"at":"2026-12-19T10:00:00Z","applied":"set ca-si-management to its current size; 24 x 7 = true (invardia-webapp-alwayson)","webAppAlwaysOn":{"value":"true","atUtc":"2026-12-19T10:00:00Z"}}'
        (Get-Hb @($sup) (New-HbApp -Tag 'true' -Min 1) $script:H0).webAppAlwaysOnSource | Should -BeExactly 'support'
        $d = Get-Hb @() (New-HbApp) $script:H0
        ($d.webAppAlwaysOn, $d.webAppAlwaysOnSource) | Should -Be @($false, 'default')
        Test-SIHeartbeatField -Name 'Sizing' -Value $d | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ webAppAlwaysOnSource = 'customer'; items = @() }) | Should -Match 'not in the list'
        Test-SIHeartbeatField -Name 'Sizing' -Value ([pscustomobject]@{ webAppIdleHours24h = 25; items = @() }) | Should -Match '0\.\.24'
        (Get-Hb @() $null $script:H0) | Should -BeNullOrEmpty -Because 'no live read and no record: nothing (never a source without the choice)'
    }
    It 'point 9 (security review): support only while the live tag still holds the value the Support script wrote; a setting or the install wins' {
        $sup = New-Row 'state' 'SizingSupport' '{"at":"2026-12-19T10:00:00Z","applied":"x","webAppAlwaysOn":{"value":"true","atUtc":"2026-12-19T10:00:00Z"}}'
        (Get-Hb @($sup) (New-HbApp -Tag 'false') $script:H0).webAppAlwaysOnSource | Should -BeExactly 'install' -Because 'the tag was rewritten since (another value)'
        (Get-Hb @($sup, (New-Row 'setting' 'WebAppAlwaysOn' '"false"')) (New-HbApp -Tag 'true' -Min 1) $script:H0).webAppAlwaysOnSource | Should -BeExactly 'settings' -Because 'a setting made later wins'
        (Get-Hb @($sup) (New-HbApp -Tag 'true' -Min 1) $script:H0 'false').webAppAlwaysOnSource | Should -BeExactly 'install' -Because 'the install''s config wins over the tag'
        $old = New-Row 'state' 'SizingSupport' '{"at":"2026-12-19T10:00:00Z","applied":"set ca-si-management to its current size; 24 x 7 = true (invardia-webapp-alwayson)"}'
        (Get-Hb @($old) (New-HbApp -Tag 'true' -Min 1) $script:H0).webAppAlwaysOnSource | Should -BeExactly 'install' -Because 'a record without the value it wrote names no support choice'
        # the script records the value and the time; the install keeps them in its short record
        (& $script:Read 'setup\Set-SISizing.ps1') | Should -Match ([regex]::Escape("`$rec['webAppAlwaysOn'] = [ordered]@{ value = `$WebAppAlwaysOn; atUtc = "))
        (& $script:Read 'setup\_shared\SI-SupportCutover.ps1') | Should -Match ([regex]::Escape("if (`$Record.Contains('webAppAlwaysOn')) { `$sh['webAppAlwaysOn'] = `$Record['webAppAlwaysOn'] }"))
    }
    It 'point 9: the idle hours are counted from Replicas PT1H minimum = 0; no data point = no proof (never 0)' {
        $pts = @(0..23 | ForEach-Object { [pscustomobject]@{ timeStamp = 'x'; minimum = $(if ($_ -lt 10) { 0.0 } else { 1.0 }) } })
        $ans = [pscustomobject]@{ value = @([pscustomobject]@{ timeseries = @([pscustomobject]@{ data = $pts }) }) }
        $r = ConvertFrom-SIWebAppIdleMetrics $ans; ($r.Ok, $r.Hours) | Should -Be @($true, 10)
        $none = [pscustomobject]@{ value = @([pscustomobject]@{ timeseries = @([pscustomobject]@{ data = @([pscustomobject]@{ timeStamp = 'x' }) }) }) }
        $n = ConvertFrom-SIWebAppIdleMetrics $none; ($n.Ok, $n.Hours) | Should -Be @($false, $null)
    }
    It 'point 9: the read goes to Replicas, PT1H, Minimum, api-version 2023-10-01 on the web app; a refused read is a failure, never 0' {
        $uris = New-Object System.Collections.Generic.List[string]
        $rest = { param($Method, $Uri, $Body, $Resource, $Headers) $uris.Add($Uri); [pscustomobject]@{ Status = 403; Body = '{"error":{"code":"AuthorizationFailed","message":"no"}}' } }.GetNewClosure()
        $r = Read-SIWebAppIdleHours -Rest $rest -ResourceId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -NowUtc $script:H0
        ($r.Ok, $r.Hours) | Should -Be @($false, $null)
        $uris[0] | Should -Match '/containerApps/ca-si-management/providers/Microsoft\.Insights/metrics\?api-version=2023-10-01&metricnames=Replicas&interval=PT1H&aggregation=Minimum&timespan=2026-12-19T21:00:00Z/2026-12-20T21:00:00Z'
    }
    It 'point 9 omission: a failed read keeps NO reading -- the old one is not repeated, the field is left out (never 0)' {
        $prev = ConvertFrom-SISizingStateJson -Json (New-IdleState 7 $script:H0.AddDays(-1) $script:H0.AddDays(-10))
        $rec = Get-SIWebAppIdleRecord -Previous $prev -AlwaysOn $false -Reading ([pscustomobject]@{ Ok = $false; Hours = $null; Why = 'HTTP 403' }) -NowUtc $script:H0
        $rec.Hours | Should -BeNullOrEmpty
        $json = ConvertTo-SISizingStateJson -Items @() -NowUtc $script:H0 -WebAppAlwaysOn $false -WebAppIdle $rec
        $json | Should -Not -Match 'webAppIdleHours24h'
        $s = Get-Hb @((New-Row 'state' 'Sizing' $json)) (New-HbApp) $script:H0.AddHours(1)
        $s.PSObject.Properties['webAppIdleHours24h'] | Should -BeNullOrEmpty
    }
    It 'point 9 omission: for 24 h after an install or a change of the choice there is no reading (and none taken before is repeated)' {
        $ok = [pscustomobject]@{ Ok = $true; Hours = 18; Why = '' }
        # a change (true -> false, as this release moves the fleet): since = now, no reading
        $prev = ConvertFrom-SISizingStateJson -Json (New-IdleState 0 $script:H0.AddDays(-1) $script:H0.AddDays(-30) $true)
        $c = Get-SIWebAppIdleRecord -Previous $prev -AlwaysOn $false -Reading $ok -NowUtc $script:H0
        ($c.Hours, $c.SinceUtc) | Should -Be @($null, (& $script:IsoOf $script:H0))
        # the next daily read, 23 h later: still inside the window; 24 h later: the first reading
        (Get-SIWebAppIdleRecord -Previous ([pscustomobject]@{ webAppAlwaysOn = $false; webAppChoiceSinceUtc = $c.SinceUtc; items = @() }) -AlwaysOn $false -Reading $ok -NowUtc $script:H0.AddHours(23)).Hours | Should -BeNullOrEmpty
        (Get-SIWebAppIdleRecord -Previous ([pscustomobject]@{ webAppAlwaysOn = $false; webAppChoiceSinceUtc = $c.SinceUtc; items = @() }) -AlwaysOn $false -Reading $ok -NowUtc $script:H0.AddHours(24)).Hours | Should -Be 18
        # a fresh install: the app made 5 h ago
        (Get-SIWebAppIdleRecord -Previous $null -AlwaysOn $false -CreatedUtc (& $script:IsoOf $script:H0.AddHours(-5)) -Reading $ok -NowUtc $script:H0).Hours | Should -BeNullOrEmpty
        # the heartbeat: a reading the app's choice no longer matches (changed since the read) is never repeated
        $st = New-IdleState 12 $script:H0.AddHours(-2) $script:H0.AddDays(-5) $false
        (Get-Hb @((New-Row 'state' 'Sizing' $st)) (New-HbApp -Tag 'true' -Min 1) $script:H0).PSObject.Properties['webAppIdleHours24h'] | Should -BeNullOrEmpty
        # ... nor one taken inside the 24 h after the choice took effect
        $early = New-IdleState 12 $script:H0.AddHours(-2) $script:H0.AddHours(-20) $false
        (Get-Hb @((New-Row 'state' 'Sizing' $early)) (New-HbApp) $script:H0).PSObject.Properties['webAppIdleHours24h'] | Should -BeNullOrEmpty
    }
    It 'point 9 omission: a reading 26 h old or older is left out' {
        $st = New-IdleState 9 $script:H0 $script:H0.AddDays(-5)
        (Get-Hb @((New-Row 'state' 'Sizing' $st)) (New-HbApp) $script:H0.AddHours(26)).PSObject.Properties['webAppIdleHours24h'] | Should -BeNullOrEmpty
        (Get-Hb @((New-Row 'state' 'Sizing' $st)) (New-HbApp) $script:H0.AddHours(30)).PSObject.Properties['webAppIdleHours24h'] | Should -BeNullOrEmpty
    }
    It 'point 9: never 0 for a failure -- 0 is sent only for a reading of 0' {
        foreach ($bad in @($null, 'x', -1, 25)) {
            $o = [pscustomobject]@{ webAppAlwaysOn = $false; webAppIdleHours24h = $bad; webAppIdleReadUtc = (& $script:IsoOf $script:H0); webAppChoiceSinceUtc = (& $script:IsoOf $script:H0.AddDays(-5)); items = @() }
            Get-SIHeartbeatWebAppIdleHours -State $o -AlwaysOn $false -NowUtc $script:H0 | Should -BeNullOrEmpty -Because "a stored value of '$bad'"
        }
        $zero = New-IdleState 0 $script:H0 $script:H0.AddDays(-5)
        (Get-Hb @((New-Row 'state' 'Sizing' $zero)) (New-HbApp) $script:H0.AddHours(1)).webAppIdleHours24h | Should -Be 0 -Because 'a real reading of 0 hours is sent as 0'
    }
    It 'point 9 repeat: every Sizing heartbeat repeats the last reading while it is under 26 h old; the 15-minute guard keeps it' {
        $st = New-IdleState 14 $script:H0 $script:H0.AddDays(-5)
        foreach ($h in 0.25, 1, 12, 25.9) {
            $s = Get-Hb @((New-Row 'state' 'Sizing' $st)) (New-HbApp) $script:H0.AddHours($h)
            $s.webAppIdleHours24h | Should -Be 14 -Because "$h h after the read"
            Test-SIHeartbeatField -Name 'Sizing' -Value $s | Should -BeNullOrEmpty
        }
        # the guard's rewrite (SI-UpdaterImageCheck.ps1) keeps the reading as it was
        $kept = Get-SIWebAppIdleKept -State (ConvertFrom-SISizingStateJson -Json $st)
        $again = ConvertTo-SISizingStateJson -Items @() -NowUtc $script:H0.AddHours(3) -WebAppAlwaysOn $false -WebAppIdle $kept
        $o = $again | ConvertFrom-Json
        [int]$o.webAppIdleHours24h | Should -Be 14
        (& $script:Read 'container\updater\_shared\SI-UpdaterImageCheck.ps1') | Should -Match ([regex]::Escape('-WebAppIdle $(if (Get-Command -Name Get-SIWebAppIdleKept'))
        (& $script:Read 'setup\Invoke-SIContainerUpdate.ps1') | Should -Match ([regex]::Escape('-WebAppIdle $idle'))
    }
}