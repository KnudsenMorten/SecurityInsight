#Requires -Version 5.1
<#
    #1618 (3.1.86) THE TEN CRITICAL SETUP CONTROLS ARE KNOWN -- framework UPLINK-SETUP (UNKNOWN-NOT-GREEN, owner 2026-12-07:
    "remember the controls should rely on telemetry"). Before: the setup report went at a job run's end, where only ring,
    uplink key, licence, last run, updater, job layout and secret hand-over were known -- mail-sender, alert-recipients,
    identity-permissions, sql-reachable, last-pipeline-run, last-ci-build, la-ingestion, sources-returned-rows, run-limits and
    backup-configured were 'unknown' on every install, and mail-sender's 'off' was dropped (a value was kept only on an enum
    control).
    What must hold (PURE: no database, no network, no Azure -- every seam is a stub):
      - Get-SISetupControlStatesFromHeartbeat maps each of the ten both ways from the heartbeat's OWN blocks (Mail, Warnings,
        LastRun, Collections, Sources, Jobs) and the tick's reads (the Pro database read, the ONE ARM job list); what it cannot
        read stays 'unknown' WITH a 'cannot tell: <why>' note (never a guess); run-limits = framework JOB-RUN-LIMIT (604 800 s);
      - New-SISetupReport keeps mail-sender's 'off' (setup.ts MAIL_SENDER_OFF) and still drops any other non-enum value;
      - the heartbeat sends ONE setup report per UTC day, after the heartbeat was taken; the run-end path defers to it.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SetupUplink.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-08T10:07:00', [DateTimeKind]::Utc)
    $script:Iso = { param([datetime]$d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $script:Catalog = Get-SISetupCatalog -SIRoot $script:SIRoot
    $script:Ten = @('mail-sender', 'alert-recipients', 'identity-permissions', 'sql-reachable', 'last-pipeline-run', 'last-ci-build', 'la-ingestion',
                    'sources-returned-rows', 'run-limits', 'backup-configured')
    function script:Job([string]$Name, $Timeout = 604800) {
        [pscustomobject]@{ Name = $Name; Key = ($Name -replace '^caj-si-', ''); ReplicaTimeoutSec = $Timeout; TimeoutHours = $(if ($null -ne $Timeout) { [Math]::Round($Timeout / 3600, 2) } else { $null }) }
    }
    # a healthy install as the heartbeat reads it
    function script:New-Wire([hashtable]$Over = @{}) {
        $n = $script:Now
        $o = [ordered]@{
            Kind     = 'heartbeat'
            Mail     = [pscustomobject][ordered]@{ mailJob = 'present'; lastSentUtc = (& $script:Iso $n.AddHours(-3)); lastFailedUtc = (& $script:Iso $n.AddDays(-2)); restriction = 'verified'; queued = 0; sender = 'si@contoso.example'; mode = 'graph' }
            Warnings = [object[]]@([pscustomobject]@{ code = 'si-flow-1202'; sinceUtc = (& $script:Iso $n) })
            LastRun  = [pscustomobject][ordered]@{ runId = 'flow-1'; kind = 'scheduled'; startedUtc = (& $script:Iso $n.AddHours(-8)); endedUtc = (& $script:Iso $n.AddHours(-4)); result = 'complete' }
            Collections = [object[]]@([pscustomobject]@{ kind = 'ciBuild'; state = 'complete' })
            Sources  = [object[]]@(
                [pscustomobject]@{ source = 'defender'; lastGoodUtc = (& $script:Iso $n.AddHours(-6)); lastErrorCode = $null; lagMin = $null },
                [pscustomobject]@{ source = 'graph'; lastGoodUtc = (& $script:Iso $n.AddHours(-6)); lastErrorCode = $null; lagMin = $null },
                [pscustomobject]@{ source = 'azure'; lastGoodUtc = (& $script:Iso $n.AddHours(-6)); lastErrorCode = $null; lagMin = $null },
                [pscustomobject]@{ source = 'exposureGraph'; lastGoodUtc = (& $script:Iso $n.AddHours(-6)); lastErrorCode = $null; lagMin = $null },
                [pscustomobject]@{ source = 'logAnalytics'; lastGoodUtc = (& $script:Iso $n); lastErrorCode = $null; lagMin = 3 })
            Jobs     = [object[]]@([pscustomobject]@{ name = 'config-backup'; lastStartUtc = (& $script:Iso $n.AddHours(-16)); lastEndUtc = (& $script:Iso $n.AddHours(-15)); lastResult = 'succeeded' })
        }
        foreach ($k in $Over.Keys) { if ($null -eq $Over[$k] -and $o.Contains($k)) { $o.Remove($k) } else { $o[$k] = $Over[$k] } }
        [pscustomobject]$o
    }
    function script:New-Facts([hashtable]$Over = @{}) {
        $f = @{ CfgRead = 'ok'; MailMode = 'sharedMailbox'; MailSender = 'si@contoso.example'; AlertRecipients = 2
                ArmJobs = @((Job 'caj-si-identity'), (Job 'caj-si-flow'), (Job 'caj-si-config-backup'), (Job 'caj-si-heartbeat' 840), (Job 'caj-si-image-check' 7200), (Job 'caj-si-updater'), (Job 'caj-si-dbinit'), (Job 'caj-si-image-patch' 1200)) }
        foreach ($k in $Over.Keys) { $f[$k] = $Over[$k] }
        $f
    }
    $script:Map = { param($Wire, $Facts) Get-SISetupControlStatesFromHeartbeat -Wire $Wire -Facts $Facts -NowUtc $script:Now }
}

Describe '#1618 the ten controls from the heartbeat: a healthy install reports every one known' -Tag 'none' {
    It 'all ten ok, none unknown; every state is one of the closed list' {
        $s = & $script:Map (New-Wire) (New-Facts)
        foreach ($id in $script:Ten) { $s[$id].State | Should -Be 'ok' -Because "$id on a healthy install ($($s[$id].Note))" }
        foreach ($id in $s.Keys) { $s[$id].State | Should -BeIn @('ok', 'missing', 'wrong', 'unknown') }
    }
    It 'every unknown carries a plain reason "cannot tell: ..." -- an empty heartbeat says why for each of the ten' {
        $s = & $script:Map ([pscustomobject]@{ Kind = 'heartbeat' }) @{}
        foreach ($id in $script:Ten | Where-Object { $_ -ne 'mail-sender' }) {
            $s[$id].State | Should -Be 'unknown' -Because "$id has nothing to read"
            $s[$id].Note | Should -Match '^cannot tell: .{8,}' -Because "$id must say why"
        }
        # nothing at all about mail = mail not set up: the framework's neutral 'off'
        $s['mail-sender'].State | Should -Be 'unknown'; $s['mail-sender'].Value | Should -BeExactly 'off'
    }
}

Describe '#1618 each control both ways' {
    It 'mail-sender: sent after the newest failure = ok; a newer failure = wrong; no mode / no sender / never sent = off; SI_Mail_Mode none = off; set up but never sent = cannot tell' {
        (& $script:Map (New-Wire) (New-Facts))['mail-sender'].State | Should -Be 'ok'
        $m = [pscustomobject]@{ mailJob = 'present'; lastSentUtc = (& $script:Iso $script:Now.AddDays(-1)); lastFailedUtc = (& $script:Iso $script:Now.AddHours(-1)); restriction = 'verified' }
        (& $script:Map (New-Wire @{ Mail = $m }) (New-Facts))['mail-sender'].State | Should -Be 'wrong'
        $m2 = [pscustomobject]@{ mailJob = 'present'; lastFailedUtc = (& $script:Iso $script:Now.AddHours(-1)); restriction = 'not-verified' }
        (& $script:Map (New-Wire @{ Mail = $m2 }) (New-Facts))['mail-sender'].State | Should -Be 'wrong' -Because 'failed and never sent'
        $off = & $script:Map (New-Wire @{ Mail = [pscustomobject]@{ mailJob = 'present'; restriction = 'not-verified' } }) (New-Facts @{ MailMode = ''; MailSender = '' })
        $off['mail-sender'].State | Should -Be 'unknown'; $off['mail-sender'].Value | Should -BeExactly 'off'
        $none = & $script:Map (New-Wire) (New-Facts @{ MailMode = 'none' })
        $none['mail-sender'].Value | Should -BeExactly 'off' -Because 'mail switched off on purpose, even with an old send recorded'
        $set = & $script:Map (New-Wire @{ Mail = [pscustomobject]@{ mailJob = 'present'; restriction = 'verified'; sender = 'si@contoso.example' } }) (New-Facts)
        $set['mail-sender'].State | Should -Be 'unknown'; $set['mail-sender'].PSObject.Properties['Value'] | Should -BeNullOrEmpty
        $set['mail-sender'].ContainsKey('Value') | Should -BeFalse; $set['mail-sender'].Note | Should -Match '^cannot tell'
    }
    It 'alert-recipients: one or more = ok; none = missing; not read = cannot tell -- and the count from settings / SuperAdmins (never an address out)' {
        (& $script:Map (New-Wire) (New-Facts))['alert-recipients'].State | Should -Be 'ok'
        (& $script:Map (New-Wire) (New-Facts @{ AlertRecipients = 0 }))['alert-recipients'].State | Should -Be 'missing'
        (& $script:Map (New-Wire) (New-Facts @{ AlertRecipients = $null }))['alert-recipients'].State | Should -Be 'unknown'
        Get-SISetupAlertRecipientCount -Rows @([pscustomobject]@{ K = 'setting'; Name = 'SI_GuardMail_To'; Txt = '"sec@contoso.example; it@contoso.example"' }) | Should -Be 2
        Get-SISetupAlertRecipientCount -Rows @([pscustomobject]@{ K = 'admins'; N = 3 }) | Should -Be 3
        Get-SISetupAlertRecipientCount -Rows @([pscustomobject]@{ K = 'setting'; Name = 'MailTo'; Txt = '""' }, [pscustomobject]@{ K = 'admins'; N = 0 }) | Should -Be 0
        Get-SISetupAlertRecipientCount -Rows $null -Globals @{} | Should -BeNullOrEmpty -Because 'nothing read is not "none"'
        Get-SISetupAlertRecipientCount -Rows $null -Globals @{ MailTo = 'ops@contoso.example' } | Should -Be 1
    }
    It 'identity-permissions: si-perm-1001..1004 in Warnings = wrong; Warnings read without them (also empty) = ok; no Warnings = cannot tell' {
        foreach ($c in 'si-perm-1001', 'si-perm-1002', 'si-perm-1003', 'si-perm-1004') {
            $w = New-Wire @{ Warnings = [object[]]@([pscustomobject]@{ code = $c; sinceUtc = (& $script:Iso $script:Now) }) }
            (& $script:Map $w (New-Facts))['identity-permissions'].State | Should -Be 'wrong' -Because "$c (framework: a run refused on permissions = wrong)"
        }
        (& $script:Map (New-Wire @{ Warnings = [object[]]@() }) (New-Facts))['identity-permissions'].State | Should -Be 'ok' -Because 'an empty Warnings is a read'
        (& $script:Map (New-Wire @{ Warnings = $null }) (New-Facts))['identity-permissions'].State | Should -Be 'unknown'
        # framework UPLINK-SETUP (Invardia 1.0.1672): each job's last good run within 2x its interval (48 h), never more than 8 days
        $s = & $script:Map (New-Wire @{ Sources = $null }) (New-Facts); $s['identity-permissions'].State | Should -Be 'unknown'; $s['identity-permissions'].ReasonClass | Should -Be 'read-failed'
        $stale = New-Wire; $stale.Sources[1].lastGoodUtc = (& $script:Iso $script:Now.AddHours(-50))
        $s = & $script:Map $stale (New-Facts); $s['identity-permissions'].State | Should -Be 'unknown'; $s['identity-permissions'].ReasonClass | Should -Be 'not-measured'; $s['identity-permissions'].Note | Should -Match 'graph'
        $fresh = New-Wire; $fresh.Sources[1].lastGoodUtc = (& $script:Iso $script:Now.AddHours(-47))
        (& $script:Map $fresh (New-Facts))['identity-permissions'].State | Should -Be 'ok' -Because '47 h is within 2x the daily interval'
        $never = New-Wire; $never.Sources = [object[]]@($never.Sources | Where-Object { $_.source -ne 'defender' })
        $s = & $script:Map $never (New-Facts); $s['identity-permissions'].ReasonClass | Should -Be 'not-run-yet'
    }
    It 'sql-reachable: the heartbeat read its Pro database = ok; failed = wrong; no database tried = cannot tell' {
        (& $script:Map (New-Wire) (New-Facts))['sql-reachable'].State | Should -Be 'ok'
        (& $script:Map (New-Wire) (New-Facts @{ CfgRead = 'failed' }))['sql-reachable'].State | Should -Be 'wrong'
        (& $script:Map (New-Wire) (New-Facts @{ CfgRead = '' }))['sql-reachable'].State | Should -Be 'unknown'
    }
    It 'last-pipeline-run: complete = ok; failed / partial / cancelled = wrong; no LastRun = cannot tell' {
        foreach ($r in @(@('complete', 'ok'), @('failed', 'wrong'), @('partial', 'wrong'), @('cancelled', 'wrong'))) {
            $w = New-Wire @{ LastRun = [pscustomobject]@{ runId = 'r'; result = $r[0] } }
            (& $script:Map $w (New-Facts))['last-pipeline-run'].State | Should -Be $r[1] -Because $r[0]
        }
        (& $script:Map (New-Wire @{ LastRun = $null }) (New-Facts))['last-pipeline-run'].State | Should -Be 'unknown'
    }
    It 'last-ci-build: Collections ciBuild complete = ok, failed / partial = wrong; without Collections the CiBuildState read decides; running / not read = cannot tell' {
        foreach ($r in @(@('complete', 'ok'), @('failed', 'wrong'), @('partial', 'wrong'), @('running', 'unknown'), @('never', 'unknown'))) {
            $w = New-Wire @{ Collections = [object[]]@([pscustomobject]@{ kind = 'identity'; state = 'complete' }, [pscustomobject]@{ kind = 'ciBuild'; state = $r[0] }) }
            (& $script:Map $w (New-Facts))['last-ci-build'].State | Should -Be $r[1] -Because $r[0]
        }
        foreach ($r in @(@('ok', 'ok'), @('failed', 'wrong'), @('partial', 'wrong'), @('running', 'unknown'), @('none', 'unknown'))) {
            (& $script:Map (New-Wire @{ Collections = $null }) (New-Facts @{ CiStatus = $r[0] }))['last-ci-build'].State | Should -Be $r[1] -Because "CiBuildState $($r[0])"
        }
        (& $script:Map (New-Wire @{ Collections = $null }) (New-Facts))['last-ci-build'].State | Should -Be 'unknown' -Because 'not read'
    }
    It 'la-ingestion: the run-health query answered with its lag = ok; it failed (an error class) = wrong; no lag row / no Sources = cannot tell' {
        (& $script:Map (New-Wire) (New-Facts))['la-ingestion'].State | Should -Be 'ok'
        $w = New-Wire @{ Sources = [object[]]@([pscustomobject]@{ source = 'logAnalytics'; lastGoodUtc = $null; lastErrorCode = 'la-403'; lagMin = $null }) }
        $s = & $script:Map $w (New-Facts)
        $s['la-ingestion'].State | Should -Be 'wrong'
        $s['sources-returned-rows'].State | Should -Be 'unknown' -Because 'the query failed: no source can be judged'
        $w2 = New-Wire; $w2.Sources[4].lagMin = $null
        (& $script:Map $w2 (New-Facts))['la-ingestion'].State | Should -Be 'unknown'
        (& $script:Map (New-Wire @{ Sources = $null }) (New-Facts))['la-ingestion'].State | Should -Be 'unknown'
    }
    It 'sources-returned-rows: every expected source within 36 h, no error = ok; one stale / with an error / absent = wrong (named); Defender for Cloud is never expected' {
        (& $script:Map (New-Wire) (New-Facts))['sources-returned-rows'].State | Should -Be 'ok'
        $stale = New-Wire; $stale.Sources[2].lastGoodUtc = (& $script:Iso $script:Now.AddHours(-40))
        $s = & $script:Map $stale (New-Facts); $s['sources-returned-rows'].State | Should -Be 'wrong'; $s['sources-returned-rows'].Note | Should -Match 'azure'
        $err = New-Wire; $err.Sources[1].lastErrorCode = 'graph-403'
        $s = & $script:Map $err (New-Facts); $s['sources-returned-rows'].State | Should -Be 'wrong'; $s['sources-returned-rows'].Note | Should -Match 'graph \(graph-403\)'
        $gone = New-Wire; $gone.Sources = [object[]]@($gone.Sources | Where-Object { $_.source -ne 'exposureGraph' })
        $s = & $script:Map $gone (New-Facts); $s['sources-returned-rows'].State | Should -Be 'wrong'; $s['sources-returned-rows'].Note | Should -Match 'exposureGraph'
        (Get-SISetupUplinkState).ExpectedSources | Should -Not -Contain 'defenderForCloud'
    }
    It 'run-limits (JOB-RUN-LIMIT): every SecurityInsight job at 604 800 s = ok; one below = wrong and named; the jobs with their own limit are not judged; no list = cannot tell' {
        (& $script:Map (New-Wire) (New-Facts))['run-limits'].State | Should -Be 'ok' -Because 'the timer jobs (heartbeat 840, image check 7200) count as ok; the image patch job is not the install''s'
        $f = New-Facts; $f.ArmJobs = @($f.ArmJobs) + @((Job 'caj-si-endpoint' 7200))
        $s = & $script:Map (New-Wire) $f
        $s['run-limits'].State | Should -Be 'wrong'; $s['run-limits'].Note | Should -Match 'caj-si-endpoint \(7200 s\)'
        $f2 = New-Facts; $f2.ArmJobs = @($f2.ArmJobs) + @((Job 'caj-si-identity-worker' 604799))
        (& $script:Map (New-Wire) $f2)['run-limits'].State | Should -Be 'wrong' -Because 'one second short is short'
        $f3 = New-Facts; $f3.ArmJobs = @($f3.ArmJobs) + @((Job 'caj-other-app' 60))
        (& $script:Map (New-Wire) $f3)['run-limits'].State | Should -Be 'ok' -Because 'a job that is not SecurityInsight''s is not judged'
        $f4 = New-Facts; $f4.ArmJobs = @($f4.ArmJobs) + @((Job 'caj-si-azure' $null))
        (& $script:Map (New-Wire) $f4)['run-limits'].State | Should -Be 'unknown' -Because 'a limit that was not read is not guessed'
        (& $script:Map (New-Wire) (New-Facts @{ ArmJobs = $null }))['run-limits'].State | Should -Be 'unknown'
    }
    It 'run-limits reads replicaTimeout EXACTLY from the same ARM job read (no rounding)' {
        $arm = [pscustomobject]@{ name = 'caj-si-identity'; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ replicaTimeout = 604799; triggerType = 'Manual' }; template = [pscustomobject]@{ containers = @() } } }
        $j = ConvertFrom-SIHeartbeatArmJob $arm
        $j.ReplicaTimeoutSec | Should -Be 604799
        $j.TimeoutHours | Should -Be 168 -Because 'the rounded hours would hide one short second'
    }
    It 'backup-configured: no caj-si-config-backup = missing; succeeded within 2 days = ok; failed / older / never ran = wrong; no job list or no Jobs = cannot tell' {
        (& $script:Map (New-Wire) (New-Facts))['backup-configured'].State | Should -Be 'ok'
        $f = New-Facts; $f.ArmJobs = @($f.ArmJobs | Where-Object { $_.Name -ne 'caj-si-config-backup' })
        (& $script:Map (New-Wire) $f)['backup-configured'].State | Should -Be 'missing'
        $failed = New-Wire; $failed.Jobs[0].lastResult = 'failed'
        (& $script:Map $failed (New-Facts))['backup-configured'].State | Should -Be 'wrong'
        $old = New-Wire; $old.Jobs[0].lastEndUtc = (& $script:Iso $script:Now.AddDays(-3))
        (& $script:Map $old (New-Facts))['backup-configured'].State | Should -Be 'wrong'
        $never = New-Wire @{ Jobs = [object[]]@([pscustomobject]@{ name = 'config-backup'; lastStartUtc = $null; lastEndUtc = $null; lastResult = $null }) }
        $s = & $script:Map $never (New-Facts); $s['backup-configured'].State | Should -Be 'wrong'; $s['backup-configured'].Note | Should -Match 'never ran'
        (& $script:Map (New-Wire) (New-Facts @{ ArmJobs = $null }))['backup-configured'].State | Should -Be 'unknown'
        (& $script:Map (New-Wire @{ Jobs = $null }) (New-Facts))['backup-configured'].State | Should -Be 'unknown'
    }
}

Describe '#1618 the setup report keeps the mail sender''s off (framework UPLINK-SETUP; setup.ts MAIL_SENDER_OFF)' {
    It 'mail-sender value off is sent; any other value on a non-enum control is still dropped' {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Version = '3.1.86'; Ring = 1; Edition = 'pro' }
        $states = @{ 'mail-sender' = @{ State = 'unknown'; Value = 'off' }; 'backup-configured' = @{ State = 'ok'; Value = 'off' }; 'alert-recipients' = @{ State = 'ok'; Value = 'yes' } }
        $r = New-SISetupReport -Context $ctx -Catalog $script:Catalog -States $states -Scope all -Now $script:Now
        $by = @{}; foreach ($c in $r.Controls) { $by[$c.id] = $c }
        $by['mail-sender'].value | Should -BeExactly 'off'
        $by['mail-sender'].state | Should -Be 'unknown'
        $by['backup-configured'].PSObject.Properties['value'] | Should -BeNullOrEmpty
        $by['alert-recipients'].PSObject.Properties['value'] | Should -BeNullOrEmpty
        $r2 = New-SISetupReport -Context $ctx -Catalog $script:Catalog -States @{ 'mail-sender' = @{ State = 'unknown'; Value = 'OFF' } } -Scope all -Now $script:Now
        (@($r2.Controls | Where-Object { $_.id -eq 'mail-sender' })[0]).PSObject.Properties['value'] | Should -BeNullOrEmpty -Because 'Invardia takes exactly off'
    }
    It 'the Note never reaches the wire: a control item is exactly { id, state[, value] }' {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Version = '3.1.86'; Ring = 1; Edition = 'pro' }
        $r = New-SISetupReport -Context $ctx -Catalog $script:Catalog -States (& $script:Map (New-Wire) (New-Facts)) -Scope all -Now $script:Now
        foreach ($c in $r.Controls) { foreach ($n in $c.PSObject.Properties.Name) { $n | Should -BeIn @('id', 'state', 'value') } }
        ($r | ConvertTo-Json -Depth 6 -Compress) | Should -Not -Match 'cannot tell|si@contoso'
    }
}

Describe '#1618 one setup report per UTC day -- the heartbeat sends it, the run-end path defers' {
    It 'Test-SISetupReportDue: none yet / an older day = due; today = not; run-end never once the heartbeat has sent one' {
        Test-SISetupReportDue -DayJson '' -NowUtc $script:Now -By heartbeat | Should -BeTrue
        Test-SISetupReportDue -DayJson (New-SISetupReportDayValue -NowUtc $script:Now.AddDays(-1) -By heartbeat) -NowUtc $script:Now -By heartbeat | Should -BeTrue
        Test-SISetupReportDue -DayJson (New-SISetupReportDayValue -NowUtc $script:Now.AddHours(-9) -By run-end) -NowUtc $script:Now -By heartbeat | Should -BeFalse
        Test-SISetupReportDue -DayJson (New-SISetupReportDayValue -NowUtc $script:Now.AddDays(-1) -By heartbeat) -NowUtc $script:Now -By run-end | Should -BeFalse
        Test-SISetupReportDue -DayJson (New-SISetupReportDayValue -NowUtc $script:Now.AddDays(-1) -By run-end) -NowUtc $script:Now -By run-end | Should -BeTrue
        Test-SISetupReportDue -DayJson 'not json' -NowUtc $script:Now -By heartbeat | Should -BeTrue
    }
    It 'the tick: the heartbeat first, then ONE setup report; the next half hour sends none; the next UTC day one again; a refused one is tried again' {
        $state = @{ Day = ''; Writes = 0 }
        $claim = { param($sql, $p, $mode)
            if ($sql -match "N'SetupReport'" -and $sql -match 'UPDATE cfg\.InstallState') { $state.Day = [string]$p.Value; $state.Writes++; return @{ Done = 1 } }
            if ($sql -match 'cfg\.AccessAssignment' -and $sql -match "N'SetupReport'") { $o = @([pscustomobject]@{ K = 'admins'; Name = $null; N = 1; Txt = $null }); if ($state.Day) { $o += [pscustomobject]@{ K = 'day'; Name = 'SetupReport'; N = $null; Txt = $state.Day } }; return , $o }
            if ($sql -match 'HeartbeatJob') { return @{ Claimed = 1 } } }.GetNewClosure()
        $sent = New-Object System.Collections.Generic.List[object]
        $refuse = @{ On = $false }
        $t = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $sent.Add($Record)
               if ($refuse.On -and [string]$Record.Kind -eq 'setup') { return [pscustomobject]@{ Status = 'failed'; Reason = 'uplink POST failed: 503' } }
               [pscustomobject]@{ Status = 'ok'; Reason = 'ok' } }.GetNewClosure()
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'; Edition = 'pro'; LicenceState = 'valid'
                                  Version = '3.1.86'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 1; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @() }
        $tick = { param($at) Send-SIHeartbeatTick -Context $ctx -Transport $t -Now $at -HeartbeatCounts { @{} } -CollectionRows @() -ClaimInvoke $claim -Collections $false -RunProgress $false `
                    -SetupReport $true -SetupCatalog $script:Catalog -SetupGlobals @{} -SetupCiStatus $null 3>$null 6>$null }
        $r1 = & $tick $script:Now
        $r1.Status | Should -Be 'sent' -Because "$($r1.Reason)"
        @($sent | ForEach-Object { [string]$_.Kind }) | Should -Be @('heartbeat', 'setup') -Because 'the heartbeat goes first, the setup report after it was taken'
        $r1.Reason | Should -Match 'setup report sent'
        $state.Writes | Should -Be 1
        $setup = $sent[1]
        @($setup.Controls | ForEach-Object { $_.id }) | Should -Contain 'run-limits'
        (@($setup.Controls | Where-Object { $_.id -eq 'alert-recipients' })[0]).state | Should -Be 'ok' -Because 'one SuperAdmin with a mail address'
        $sent.Clear()
        $null = & $tick $script:Now.AddMinutes(30)
        @($sent | ForEach-Object { [string]$_.Kind }) | Should -Be @('heartbeat') -Because 'one setup report per UTC day'
        $sent.Clear(); $refuse.On = $true
        $null = & $tick $script:Now.AddDays(1)
        @($sent | Where-Object { [string]$_.Kind -eq 'setup' }).Count | Should -Be 2 -Because 'refused with every control, sent again once with the minimum list'
        $state.Writes | Should -Be 1 -Because 'a refused report records no day'
        $sent.Clear(); $refuse.On = $false
        $null = & $tick $script:Now.AddDays(1).AddMinutes(30)
        @($sent | Where-Object { [string]$_.Kind -eq 'setup' }).Count | Should -Be 1 -Because 'not taken yesterday... today: tried again and taken'
        $state.Writes | Should -Be 2
    }
    It 'an extra heartbeat (a support change, a run start / end) never sends the setup report; a test session without -SetupReport sends none' {
        $sent = New-Object System.Collections.Generic.List[object]
        $t = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $sent.Add($Record); [pscustomobject]@{ Status = 'ok'; Reason = 'ok' } }.GetNewClosure()
        $claim = { param($sql, $p, $mode) if ($sql -match 'HeartbeatJob') { @{ Claimed = 1 } } }
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'; Edition = 'pro'; LicenceState = 'valid'
                                  Version = '3.1.86'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 1; InstallId = ''; TenantId = ''; StateDirectory = ''; EnvironmentName = ''; LicenceId = ''; Endpoints = @() }
        $null = Send-SIHeartbeatTick -Context $ctx -Transport $t -Now $script:Now -HeartbeatCounts { @{} } -CollectionRows @() -ClaimInvoke $claim -Collections $false -RunProgress $false -Extra -ExtraReason 'run-end' -SetupReport $true -SetupCatalog $script:Catalog -SetupGlobals @{} 3>$null 6>$null
        $null = Send-SIHeartbeatTick -Context $ctx -Transport $t -Now $script:Now -HeartbeatCounts { @{} } -CollectionRows @() -ClaimInvoke $claim -Collections $false -RunProgress $false 3>$null 6>$null
        @($sent | Where-Object { [string]$_.Kind -eq 'setup' }).Count | Should -Be 0
    }
    It 'WIRING: the run-end path reads the day and skips the report the heartbeat owns; New-SIHeartbeatFields hands its reads over as Facts' {
        $ts = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1'))
        $ts | Should -Match "Test-SISetupReportDue -DayJson \`$sdJson -NowUtc \`$nowUtc -By 'run-end'"
        $ts | Should -Match '-and \$setupRunEnd\) \{'
        $hf = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $hf | Should -Match "\`$Facts\['ArmJobs'\] = \`$armJobs"
        $hf | Should -Match "\`$Facts\['CfgRead'\] = \`$cfgRead"
    }
    It 'New-SIHeartbeatFields fills Facts from its own reads: the settings read ok / failed, the ONE ARM job list' {
        $saved = @($global:SI_InstallNames)   # DATA-SI3-043: the install record names the jobs' place
        try {
            $global:SI_InstallNames = [pscustomobject]@{ jobsSubscriptionId = '00000000-0000-0000-0000-000000000001'; jobsResourceGroup = 'rg-si' }
            $calls = New-Object System.Collections.Generic.List[string]
            $arm = { param($Path) $calls.Add($Path); if ($Path -match '/Microsoft\.App/jobs\?') { [pscustomobject]@{ value = @([pscustomobject]@{ name = 'caj-si-identity'; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ replicaTimeout = 604800; triggerType = 'Manual' } } }) } } }.GetNewClosure()
            $f = @{}
            $null = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ Jobs = $true } -CfgRows @() -Arm $arm -Facts $f -Installed '3.1.86'
            $f['CfgRead'] | Should -Be 'ok'
            @($f['ArmJobs']).Count | Should -Be 1; $f['ArmJobs'][0].ReplicaTimeoutSec | Should -Be 604800
            @($calls | Where-Object { $_ -match '/Microsoft\.App/jobs\?' }).Count | Should -Be 1 -Because 'the job list is read ONCE, as before'
            $f2 = @{}
            $null = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ Mail = $true } -CfgInvoke { param($s, $p, $m) throw 'database down' } -Facts $f2 -Log { param($l) }
            $f2['CfgRead'] | Should -Be 'failed'
        } finally { $global:SI_InstallNames = $saved[0] }
    }
}

Describe '#1618 Invardia 2026-12-08: run-limits by JOB-RUN-LIMIT with the timer exception; reasonClass behind its switch' {
    It 'the updater, the database init, the index build, the support SQL job below 604 800 s = wrong, each named; the timer jobs = ok and named in the detail' {
        foreach ($j in @(@('caj-si-updater', 86400), @('caj-si-dbinit', 1800), @('caj-si-index-build', 86400), @('caj-si-supportsql', 600))) {
            $f = New-Facts; $f.ArmJobs = @($f.ArmJobs | Where-Object { $_.Name -ne $j[0] }) + @((Job $j[0] $j[1]))
            $s = & $script:Map (New-Wire) $f
            $s['run-limits'].State | Should -Be 'wrong' -Because "$($j[0]) at $($j[1]) s"
            $s['run-limits'].Note | Should -Match ([regex]::Escape("$($j[0]) ($($j[1]) s)"))
        }
        $ok = & $script:Map (New-Wire) (New-Facts)
        $ok['run-limits'].Note | Should -Match 'caj-si-heartbeat, caj-si-signin-methods, caj-si-image-check'
        $f2 = New-Facts; $f2.ArmJobs = @($f2.ArmJobs) + @((Job 'caj-si-signin-methods' 840))
        (& $script:Map (New-Wire) $f2)['run-limits'].State | Should -Be 'ok'
    }
    It 'the setup catalogue names the timer jobs in run-limits (the same three)' {
        $rl = @($script:Catalog.controls | Where-Object { $_.id -eq 'run-limits' })[0]
        foreach ($n in (Get-SISetupUplinkState).TimerJobs) { $rl.why | Should -Match ([regex]::Escape($n)) }
        $rl.why | Should -Match 'caj-si-image-check builds and applies image-only security patches.*7,200 seconds.*steps aside' -Because 'the framework''s build-length clause (Invardia 1.0.1672)'
    }
    It 'every "cannot tell" carries ONE reasonClass of the closed list; ok / missing / wrong carry none' {
        $cl = @((Get-SISetupUplinkState).ReasonClasses)
        $cl | Should -Be @('no-access', 'not-applicable', 'not-run-yet', 'read-failed', 'not-measured')
        $cases = @(
            (& $script:Map ([pscustomobject]@{ Kind = 'heartbeat' }) @{}),
            (& $script:Map (New-Wire @{ Collections = $null; LastRun = $null }) (New-Facts @{ CiStatus = 'running'; CfgRead = '' })),
            (& $script:Map (New-Wire) (New-Facts @{ ArmJobs = @((Job 'other-app')) })))
        foreach ($s in $cases) {
            foreach ($id in $s.Keys) {
                if ($s[$id].State -eq 'unknown') { $s[$id].ReasonClass | Should -BeIn $cl -Because "$id ($($s[$id].Note))" }
                else { $s[$id].ContainsKey('ReasonClass') | Should -BeFalse -Because "$id is $($s[$id].State)" }
            }
        }
        $cases[0]['sql-reachable'].ReasonClass | Should -Be 'not-measured'
        $cases[0]['run-limits'].ReasonClass | Should -Be 'read-failed'
        $cases[1]['last-ci-build'].ReasonClass | Should -Be 'not-run-yet'
        $cases[1]['last-pipeline-run'].ReasonClass | Should -Be 'not-run-yet'
        $cases[2]['run-limits'].ReasonClass | Should -Be 'not-applicable'
        $cases[0]['mail-sender'].ReasonClass | Should -Be 'not-applicable' -Because 'mail off'
    }
    It 'reasonClass is SENT by default (3.1.87: Invardia''s schema takes it); it rides on unknown items only, and only a closed-list class; off = never sent' {
        (Get-SISetupUplinkState).SendReasonClass | Should -BeTrue -Because '3.1.87: Invardia confirmed its schema takes reasonClass (#1618)'
        $ctx = [pscustomobject]@{ Mode = 'identified'; Version = '3.1.86'; Ring = 1; Edition = 'pro' }
        $states = @{ 'sql-reachable' = @{ State = 'unknown'; ReasonClass = 'not-measured' }; 'backup-configured' = @{ State = 'ok'; ReasonClass = 'read-failed' }; 'la-ingestion' = @{ State = 'unknown'; ReasonClass = 'because' } }
        $on = New-SISetupReport -Context $ctx -Catalog $script:Catalog -States $states -Scope all -Now $script:Now
        $by = @{}; foreach ($c in $on.Controls) { $by[$c.id] = $c }
        $by['sql-reachable'].reasonClass | Should -Be 'not-measured' -Because 'the default report carries it'
        $by['backup-configured'].PSObject.Properties['reasonClass'] | Should -BeNullOrEmpty -Because 'ok carries no class'
        $by['la-ingestion'].PSObject.Properties['reasonClass'] | Should -BeNullOrEmpty -Because 'not a class of the closed list'
        $st = Get-SISetupUplinkState
        try {
            $st.SendReasonClass = $false
            $off = New-SISetupReport -Context $ctx -Catalog $script:Catalog -States $states -Scope all -Now $script:Now
            ($off | ConvertTo-Json -Depth 6 -Compress) | Should -Not -Match 'reasonClass'
        } finally { $st.SendReasonClass = $true }
    }
    It 'the timer jobs still report a stopped run: the heartbeat reads each one''s executions (image check too, no job of the map) and Jobs says stopped' {
        $saved = @($global:SI_InstallNames)   # DATA-SI3-043: the install record names the jobs' place
        try {
            $global:SI_InstallNames = [pscustomobject]@{ jobsSubscriptionId = '00000000-0000-0000-0000-000000000001'; jobsResourceGroup = 'rg-si' }
            $t0 = $script:Now.AddMinutes(-20)
            $ex = [pscustomobject]@{ value = @([pscustomobject]@{ name = 'x-1'; properties = [pscustomobject]@{ status = 'Stopped'; startTime = $t0.ToString('o'); endTime = $t0.AddMinutes(14).ToString('o') } }) }
            $arm = { param($Path)
                if ($Path -match '/Microsoft\.App/jobs\?') { return [pscustomobject]@{ value = @(
                    [pscustomobject]@{ name = 'caj-si-heartbeat'; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ replicaTimeout = 840; triggerType = 'Schedule' } } },
                    [pscustomobject]@{ name = 'caj-si-signin-methods'; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ replicaTimeout = 840; triggerType = 'Schedule' } } },
                    [pscustomobject]@{ name = 'caj-si-image-check'; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ replicaTimeout = 7200; triggerType = 'Schedule' } } }) } }
                if ($Path -match '/jobs/caj-si-(heartbeat|signin-methods|image-check)/executions') { return $ex }
            }.GetNewClosure()
            $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ Jobs = $true } -CfgRows @() -Arm $arm -Installed '3.1.86'
            $jobs = @($f['Jobs'])
            foreach ($k in 'heartbeat', 'signin-methods', 'image-check') {
                (@($jobs | Where-Object { $_.name -eq $k })[0]).lastResult | Should -Be 'stopped' -Because "$k is a timer job: its stopped run must show"
            }
        } finally { $global:SI_InstallNames = $saved[0] }
    }
}

Describe '3.1.86 review: the setup report the heartbeat owns -- its licence, its Get Started steps, the licence words of an unknown ring' {
    BeforeAll {
        $script:PlanCtx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'; Edition = 'pro'; LicenceState = 'none'
                                             Version = '3.1.86'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 1; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = ''; LicenceId = ''; Endpoints = @() }
        $script:PlanRows = @([pscustomobject]@{ K = 'admins'; Name = $null; N = 1; Txt = $null })
        $script:Plan = { param([hashtable]$Extra = @{})
            $a = @{ Wire = (New-Wire); Context = $script:PlanCtx; Facts = (New-Facts); NowUtc = $script:Now; Rows = $script:PlanRows; Catalog = $script:Catalog; CiStatus = $null; Globals = @{} }
            foreach ($k in $Extra.Keys) { $a[$k] = $Extra[$k] }
            Get-SIHeartbeatSetupPlan @a }
    }
    It 'licence-valid says what the heartbeat says: the held licence (valid) wins over the context''s none; grace / expired = wrong; none / waiting = missing; unreadable = left out' {
        (& $script:Plan @{}).States['licence-valid'].State | Should -Be 'missing' -Because 'no licence handed in: the context''s none, as before'
        $want = @{ valid = 'ok'; grace = 'wrong'; expired = 'wrong'; none = 'missing'; waiting = 'missing' }
        foreach ($ls in $want.Keys) {
            (& $script:Plan @{ Licence = @{ LicenceState = $ls; LicenceId = 'L-1' } }).States['licence-valid'].State | Should -Be $want[$ls] -Because "LicenceState $ls"
        }
        (& $script:Plan @{ Licence = @{ LicenceState = 'unreadable' } }).States.ContainsKey('licence-valid') | Should -BeFalse -Because 'cannot tell: never a guess'
        $rep = (& $script:Plan @{ Licence = @{ LicenceState = 'valid'; LicenceId = 'L-1' } }).Report
        (@($rep.Controls | Where-Object { $_.id -eq 'licence-valid' })[0]).state | Should -Be 'ok'
    }
    It 'the tick hands its resolved licence to the plan (WIRING)' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1'))
        $src | Should -Match "if \(\`$licF\) \{ \`$spa\['Licence'\] = \`$licF \}"
    }
    It 'Get Started: SendGetStarted is ON by default (3.1.87) -- the plan reads the step rows through the Pro database and builds the steps; off = no read' {
        (Get-SISetupUplinkState).SendGetStarted | Should -BeTrue -Because '3.1.87: Invardia imported the hand-over''s steps (#1624)'
        $asked = New-Object System.Collections.Generic.List[string]
        $claim = { param($sql, $p, $mode) $asked.Add([string]$sql); @() }.GetNewClosure()
        $p = & $script:Plan @{ ClaimInvoke = $claim }
        @($asked | Where-Object { $_ -eq (Get-SISetupStepRowsSql) }).Count | Should -Be 1 -Because 'the heartbeat owns the daily report, so it must build the steps'
        $p.Report | Should -Not -BeNullOrEmpty -Because 'the steps never cost the report'
        $bad = { param($sql, $p, $mode) throw 'database gone' }
        (& $script:Plan @{ ClaimInvoke = $bad }).Report | Should -Not -BeNullOrEmpty -Because 'a failed step read leaves the steps out, never the report'
        $st = Get-SISetupUplinkState; $was = $st.SendGetStarted
        try {
            $st.SendGetStarted = $false
            $asked.Clear()
            $null = & $script:Plan @{ ClaimInvoke = $claim }
            @($asked | Where-Object { $_ -eq (Get-SISetupStepRowsSql) }).Count | Should -Be 0 -Because 'off = no read'
        } finally { $st.SendGetStarted = $was }
    }
    It 'licence words: an identified install whose ring is not known says them too (-RingUnknownOn); without it, an unknown ring stays off' {
        (Resolve-SIUplinkLicenceWordsSwitch -Value 'auto' -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkLicenceWordsSwitch -Value 'auto' -EnvValue '' -Ring $null).On | Should -BeFalse
        (Resolve-SIUplinkLicenceWordsSwitch -Value 'off' -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeFalse -Because 'off still turns it off'
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1'))
        $src | Should -Match 'Resolve-SIUplinkLicenceWordsSwitch -Ring \$ring -RingUnknownOn'
    }
}

Describe '#1774 la-ingestion during a step longer than 6 hours' {
    BeforeAll {
        $script:WireOf = { param([object[]]$Rows)
            $src = @(ConvertTo-SIHeartbeatSourcesWire -Sources @(Get-SIHeartbeatSources -Rows $Rows -NowUtc $script:Now))
            New-Wire @{ Sources = [object[]]$src } }
        $script:Good = @('identity', 'endpoint', 'azure', 'exposure-graph') | ForEach-Object { [pscustomobject]@{ K = 'good'; T = $script:Now.AddHours(-7); E = $_; X = ''; M = ''; N = $null } }
    }
    It 'no run-health row in 6 h but the job log has rows: ok, with the measured lag' {
        $w = & $script:WireOf (@($script:Good) + @([pscustomobject]@{ K = 'lag'; T = $script:Now; E = ''; X = ''; M = ''; N = $null }, [pscustomobject]@{ K = 'lagJob'; T = $script:Now; E = ''; X = ''; M = ''; N = 300.0 }))
        $s = & $script:Map $w (New-Facts)
        $s['la-ingestion'].State | Should -Be 'ok'
        $s['la-ingestion'].Note | Should -Match 'ingestion lag 5 min'
    }
    It 'no row in any SI table in 6 h: unknown, said' {
        $w = & $script:WireOf (@($script:Good) + @([pscustomobject]@{ K = 'lag'; T = $script:Now; E = ''; X = ''; M = ''; N = $null }, [pscustomobject]@{ K = 'lagJob'; T = $script:Now; E = ''; X = ''; M = ''; N = $null }))
        $s = & $script:Map $w (New-Facts)
        $s['la-ingestion'].State | Should -Be 'unknown'
        $s['la-ingestion'].Note | Should -Match 'no SI table \(run health or the job log\) has a row of the last 6 hours'
    }
}
