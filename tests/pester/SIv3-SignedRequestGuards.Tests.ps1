#Requires -Version 5.1
<#
    A PIPELINE THAT WAITS FOR A CHANGE IS TOLD (3.1.122; framework GUARD-1 points 1, 2 and 5). The hold itself is proven in
    SIv3-SignedRequests; here only what is TOLD about it, through the existing guard events, with a database, a mail and a
    report to Invardia that are all stand-ins:
      * the wait: a warning at the start, held from 24 hours, held at once and critical when the tenant ID is missing;
      * a change that is not accepted: held at once and critical;
      * 300 wake-ups of five minutes, each a new process: one event per state and day, one mail;
      * cleared from what the database keeps, also after a restart, and sent again until Invardia takes it, with a limit;
      * a mail, a report or a database that fails changes nothing but the telling; the switches stop only the telling;
      * no name, key or value travels; a Community installation shows and mails it and sends nothing without its yes;
      * the optional severity moved no other guard's.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-Guard.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SignedRequests.ps1')
    $script:T0 = [datetime]::new(2026, 12, 20, 8, 0, 0, [DateTimeKind]::Utc)
    $script:Wait = 'signedrequest.keys.wait'; $script:Refused = 'signedrequest.change.refused'
    # a stand-in database that OUTLIVES the process: cfg.GuardState and cfg.GuardEvent, plus what the hold reads
    function script:New-World([string]$Mode = 'identified') {
        $w = @{ State = @{}; Rows = (New-Object System.Collections.Generic.List[object]); Mails = (New-Object System.Collections.Generic.List[object]); Sent = (New-Object System.Collections.Generic.List[object])
                Logs = (New-Object System.Collections.Generic.List[string]); KeepNothing = $false; MailFails = $false; ReportStatus = 'ok'; ClearStatus = 'ok'; Changes = @(); ChangesFail = $false; Adopted = $true; Waiting = @() }
        $w.Invoke = {
            param($sql, $p, $mode)
            if ($sql -match 'AS HasGuards') { return 1 }
            if ($sql -match 'FROM cfg\.GuardState WHERE GuardKey') { if ($w.State.ContainsKey($p.GuardKey)) { return [pscustomobject]$w.State[$p.GuardKey] }; return }
            if ($sql -match 'MERGE cfg\.GuardState') { if ($w.KeepNothing) { return 1 }; if (-not $w.State.ContainsKey($p.GuardKey)) { $w.State[$p.GuardKey] = @{} }; foreach ($k in @($p.Keys)) { $w.State[$p.GuardKey][$k] = $p[$k] }; return 1 }
            if ($sql -match "COL_LENGTH\(N'cfg\.GuardState'") { if ($w.KeepNothing) { return 1 }; foreach ($k in @($p.Keys)) { $w.State[$p.GuardKey][$k] = $p[$k] }; return 1 }
            if ($sql -match 'INSERT cfg\.GuardEvent') { $r = @{}; foreach ($k in @($p.Keys)) { $r[$k] = $p[$k] }; $r.Id = $w.Rows.Count + 1; $w.Rows.Add([pscustomobject]$r); return [long]$r.Id }
            if ($sql -match 'UPDATE cfg\.GuardEvent SET MailState') { $w.Rows[[int]$p.Id - 1].TelemetryState = $p.TelemetryState; return 1 }
            if ($sql -match 'FROM cfg\.SignedRequestEnforcement') { return [pscustomobject]@{ Id = 1; FromJournalId = 1; FromRequestId = 1; FromCollectionSendId = 1; StartedUtc = [datetime]'2026-12-19'; Version = '3.1.122'; RecordedHash = 'ab'; AdoptedUtc = $(if ($w.Adopted) { [datetime]'2026-12-19' } else { $null }); AdoptedBy = 'x' } }
            if ($sql -match 'FROM cfg\.SignedRequest WHERE VerifiedUtc IS NULL') { return $w.Waiting }
            if ($sql -match 'FROM cfg\.ConfigJournal AS j') { if ($w.ChangesFail) { throw 'the connection was closed' }; return $w.Changes }
            if ($mode -eq 'reader') { return }
            1
        }.GetNewClosure()
        $w.Log = { param($l, $m) $w.Logs.Add("$l $m") }.GetNewClosure()
        $w.Seams = @{
            MailTransport = { param($To, $Subject, $Html, $Priority) if ($w.MailFails) { throw 'the mail server does not answer' }; $w.Mails.Add([pscustomobject]@{ To = $To; Subject = $Subject; Html = $Html; Priority = $Priority }); $true }.GetNewClosure()
            TelemetryTransport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $w.Sent.Add($Record); [pscustomobject]@{ Status = $(if ($Record.GuardOutcome -eq 'cleared') { $w.ClearStatus } else { $w.ReportStatus }); Reason = 'test' } }.GetNewClosure()
            TelemetryContext = [pscustomobject]@{ Mode = $Mode; Endpoint = 'https://stub.example.test/report'; AccessCode = 'x'; Edition = $(if ($Mode -eq 'anonymous') { 'community' } else { 'pro' }); LicenceState = 'valid'; Version = '3.1.122'; Ring = 1; Hosting = 'container'
                                                  RuntimeIdentity = 'mi-container'; InstallId = '0f3c9a2e-5b7d-4c1a-9e8f-1a2b3c4d5e6f'; TenantId = $(if ($Mode -eq 'anonymous') { '' } else { '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6' }) }
            RunHealth = { param($c, $e, $m, $h) }
            Globals = @{ MailTo = 'ops@example.test' }
        }
        $w
    }
    function script:KeyWait([int]$Count = 2, $Since = $script:T0, [bool]$NoTenant = $false) { [pscustomobject]@{ Count = $Count; FirstId = 1; SinceUtc = $Since; NoTenant = $NoTenant } }
    function script:Chg([string]$Signed = 'refused: the signature does not verify') { [pscustomobject]@{ JournalId = 9; CommitId = 'c1'; Entity = 'connector'; EntityKey = 'finance-servicenow'; Op = 'Modify'; InitiatedBy = 'anna@example.test'; CommittedUtc = $script:T0; Signed = $Signed } }
    # one wake-up: a NEW process (nothing of the last one is left in memory)
    function script:Wake($w, [datetime]$At, $KeyWait = $null, [object[]]$Changes = @(), [bool]$Adopted = $true, [bool]$ChangesRead = $true) {
        $global:SI_GuardSeenThisRun = @{}; $global:SI_GuardRunId = $null; $global:SI_TelemetryHalted = $false; $global:SI_GuardOffSaid = @{}
        Send-SISignedRequestGuards -States (Get-SISignedRequestGuardStates -Adopted $Adopted -KeyWait $KeyWait -Changes $Changes -ChangesRead $ChangesRead -NowUtc $At) -Invoke $w.Invoke -NowUtc $At -Log $w.Log -Version '3.1.122' -Seams $w.Seams
    }
    function script:Told($w) { @($w.Rows | ForEach-Object { '{0} {1} {2}' -f $_.GuardId, $_.Outcome, $_.Severity }) }
    function script:State1($KeyWait, [double]$Hours) { @(Get-SISignedRequestGuardStates -Adopted $true -KeyWait $KeyWait -NowUtc $script:T0.AddHours($Hours))[0] }
}
AfterAll { $global:SI_GuardSeenThisRun = $null; $global:SI_GuardRunId = $null; $global:SI_TelemetryHalted = $false; $global:SI_GuardOffSaid = $null }

Describe 'what is said (pure)' -Tag 'none' {
    It 'a wait of <Hours> h is <Outcome>, <Severity>' -ForEach @(
        @{ Hours = 0; Outcome = 'warning'; Severity = 'warning' }, @{ Hours = 23.9; Outcome = 'warning'; Severity = 'warning' }, @{ Hours = 24; Outcome = 'held'; Severity = 'warning' }, @{ Hours = 60; Outcome = 'held'; Severity = 'warning' }) {
        $s = State1 (KeyWait) $Hours
        ($s.State, $s.Outcome, $s.Severity, $s.Count) -join ' ' | Should -Be "open $Outcome $Severity 2"
        $s.Detail | Should -Match '2 change\(s\).*the oldest since 2026-12-20 08:00Z'
    }
    It 'a missing tenant ID is held at once, critical, and promises nothing: a person has to act' {
        $s = State1 (KeyWait -NoTenant $true) 0
        ($s.Outcome, $s.Severity) -join ' ' | Should -Be 'held critical'
        ($s.Detail + ' ' + $s.Action) | Should -Match 'does not go away by itself'; ($s.Detail + ' ' + $s.Action) | Should -Not -Match 'tried again|every wake-up'
        $s.Action | Should -Match 'Run the SecurityInsight setup for this installation again'
    }
    It 'a wait whose start is not known is held: whether it ends by itself cannot be said' { (State1 (KeyWait -Since $null) 0).Outcome | Should -Be 'held' }
    It 'a change that is not accepted is held at once, critical; one that only waits for its check is not refused' {
        $r = @(Get-SISignedRequestGuardStates -Adopted $true -Changes @((Chg), (Chg ''), (Chg 'not verified yet: ')) -NowUtc $script:T0)[1]
        ($r.State, $r.Outcome, $r.Severity, $r.Count) -join ' ' | Should -Be 'open held critical 2'
        @(Get-SISignedRequestGuardStates -Adopted $true -Changes @((Chg 'not verified yet: ')) -NowUtc $script:T0)[1].State | Should -Be 'clear'
    }
    It 'what could not be read is unknown, never "over"; an installation that only observes holds nothing' {
        $u = Get-SISignedRequestGuardStates -Adopted $true -KeyWait (KeyWait -Count 0) -ChangesRead $false -NowUtc $script:T0
        @($u.State) -join ' ' | Should -Be 'unknown unknown'
        @((Get-SISignedRequestGuardStates -Adopted $false -KeyWait (KeyWait) -Changes @((Chg)) -NowUtc $script:T0).State) -join ' ' | Should -Be 'clear clear'
    }
}

Describe 'one event per state and day, one mail -- 300 wake-ups, each a new process' {
    It 'the wait: the warning once a day, held once from 24 hours, one mail' {
        $w = New-World
        for ($i = 0; $i -lt 300; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) (KeyWait) }   # 08:00 to 08:55 the next day
        Told $w | Should -Be @("$script:Wait warning warning", "$script:Wait warning warning", "$script:Wait held warning")
        $w.Mails.Count | Should -Be 1; @($w.Sent | ForEach-Object GuardOutcome) | Should -Be @('warning', 'warning', 'held')
        $w.Mails[0].Subject | Should -Match 'Action needed'
        $w.Sent[2].HeldCount | Should -Be 2; $w.Sent[2].Severity | Should -Be 'warning'
    }
    It 'a change that is not accepted: once a day, one mail in 25 hours, critical' {
        $w = New-World
        for ($i = 0; $i -lt 300; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) $null @((Chg)) }
        Told $w | Should -Be @("$script:Refused held critical", "$script:Refused held critical")
        $w.Mails.Count | Should -Be 1; $w.Mails[0].Priority | Should -Be 'High'
        $w.Mails[0].Html | Should -Match 'Undo it, or make it again signed in'; $w.Mails[0].Html | Should -Not -Match 'processed again on the next good run'
        ($w.Sent[0].GuardOutcome, $w.Sent[0].Severity, $w.Sent[0].HeldCount) -join ' ' | Should -Be 'held critical 1'
    }
    It 'a missing tenant ID: one critical event with its own words, and the mail says what a person must do' {
        $w = New-World
        for ($i = 0; $i -lt 50; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) (KeyWait -NoTenant $true) }
        Told $w | Should -Be @("$script:Wait held critical"); $w.Mails.Count | Should -Be 1
        $w.Mails[0].Html | Should -Match 'Run the SecurityInsight setup'; $w.Mails[0].Html | Should -Not -Match 'every wake-up|next good run'
        $w.Sent[0].ActionText | Should -Match 'Run the SecurityInsight setup'
    }
    It 'a wait that comes and goes the same day warns once; a new refusal the same day is told again' {
        $w = New-World
        for ($i = 0; $i -lt 40; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) $(if ($i % 2) { $null } else { KeyWait }) }
        Told $w | Should -Be @("$script:Wait warning warning", "$script:Wait cleared info")
        $w = New-World
        Wake $w $script:T0 $null @((Chg)); Wake $w $script:T0.AddMinutes(5); Wake $w $script:T0.AddMinutes(10) $null @((Chg))
        Told $w | Should -Be @("$script:Refused held critical", "$script:Refused cleared info", "$script:Refused held critical")
    }
}

Describe 'cleared, also after a restart in between' {
    It 'decided from what the database keeps: one cleared row and one report, no mail; then nothing more' {
        $w = New-World
        Wake $w $script:T0 (KeyWait -NoTenant $true) @((Chg)); $mails = $w.Mails.Count
        for ($i = 1; $i -lt 20; $i++) { Wake $w $script:T0.AddHours(3).AddMinutes(5 * $i) }
        @(Told $w | Select-Object -Last 2) | Should -Be @("$script:Wait cleared info", "$script:Refused cleared info")
        $w.Rows.Count | Should -Be 4; $w.Mails.Count | Should -Be $mails
        $c = @($w.Sent | Where-Object GuardOutcome -eq 'cleared'); $c.Count | Should -Be 2; $c[0].ClearedBy | Should -Be 'passed'
    }
    It 'an unknown state clears nothing' {
        $w = New-World; Wake $w $script:T0 $null @((Chg)); Wake $w $script:T0.AddMinutes(5) (KeyWait -Count 0) @() $true $false
        $w.Rows.Count | Should -Be 1
    }
    It 'Invardia does not take it: sent again at later wake-ups until it does, the row then says sent, two log lines in all' {
        $w = New-World; Wake $w $script:T0 $null @((Chg)); $w.ClearStatus = 'error'; $w.Logs.Clear()
        for ($i = 1; $i -lt 30; $i++) { if ($i -eq 20) { $w.ClearStatus = 'ok' }; Wake $w $script:T0.AddMinutes(5 * $i) }
        $c = @($w.Sent | Where-Object GuardOutcome -eq 'cleared'); $c.Count | Should -BeGreaterThan 3; $c.Count | Should -BeLessThan 12
        @($c | ForEach-Object ClearedUtc | Select-Object -Unique).Count | Should -Be 1 -Because 'it says when it was cleared, not when it was sent'
        $w.Rows.Count | Should -Be 2; $w.Rows[1].TelemetryState | Should -Be 'sent'
        @($w.Logs | Where-Object { $_ -match 'Invardia was not told yet|the report to Invardia that this is over' }).Count | Should -Be 2
    }
    It 'never taken: a limit, one last line, and then quiet' {
        $w = New-World; Wake $w $script:T0 $null @((Chg)); $w.ClearStatus = 'error'; $w.Logs.Clear()
        for ($i = 1; $i -lt 2200; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) }
        @($w.Sent | Where-Object GuardOutcome -eq 'cleared').Count | Should -Be 60
        @($w.Logs | Where-Object { $_ -match 'closed by hand' }).Count | Should -Be 1; $w.Rows.Count | Should -Be 2
    }
    It 'refused again before the clear was taken: the ticket is still right, the old clear is not sent any more' {
        $w = New-World; Wake $w $script:T0 $null @((Chg)); $w.ClearStatus = 'error'; Wake $w $script:T0.AddMinutes(5); $w.ClearStatus = 'ok'
        for ($i = 2; $i -lt 30; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) $null @((Chg)) }
        @($w.Sent | ForEach-Object GuardOutcome) | Should -Be @('held', 'cleared', 'held')
    }
    It 'a runner that stopped in the middle of the clear: the next wake-up clears it' {
        $w = New-World; Wake $w $script:T0 $null @((Chg))
        $w.State["cause|$script:Refused|clear"] = @{ GuardKey = "cause|$script:Refused|clear"; FirstSeenUtc = $script:T0; LastSeenUtc = $script:T0; TripCount = 1; FirstRunId = 'episode-20261220080000' }
        Wake $w $script:T0.AddMinutes(5); Wake $w $script:T0.AddMinutes(10)
        @($w.Sent | ForEach-Object GuardOutcome) | Should -Be @('held', 'cleared'); $w.Rows.Count | Should -Be 2
    }
}

Describe 'what fails, and what is switched off, changes only the telling' {
    BeforeAll {
        function script:Enforce($w, [datetime]$At = $script:T0.AddHours(1), [string]$Tenant = 'x') {
            $global:SI_GuardSeenThisRun = @{}; $global:SI_GuardOffSaid = @{}
            Invoke-SISignedRequestEnforcement -Invoke $w.Invoke -TenantId $Tenant -Version '3.1.122' -NowUtc $At -Catalog @() -GetKeys { @() } -Log $w.Log -Audit { param($r) } -GuardSeams $w.Seams
        }
    }
    It 'the hold is word for word the same: told, mail failing, report failing, database keeping nothing, both guards off, every guard off' {
        $w = New-World; $w.Changes = @((Chg)); $hold = (Enforce $w).Hold
        $hold | Should -Match 'no new pipeline run starts'; Told $w | Should -Be @("$script:Refused held critical")
        foreach ($case in 'mail', 'report', 'keep', 'off', 'all') {
            $w = New-World; $w.Changes = @((Chg)); $global:SI_TelemetryHalted = $false
            switch ($case) {
                'mail' { $w.MailFails = $true } 'report' { $w.ReportStatus = 'error' } 'keep' { $w.KeepNothing = $true }
                'off' { $w.Seams.Globals['SI_Guard_SignedrequestChangeRefused_Enabled'] = $false } 'all' { $w.Seams.Globals['SI_Guards_Enabled'] = $false }
            }
            for ($i = 0; $i -lt 5; $i++) { (Enforce $w $script:T0.AddMinutes(60 + 5 * $i)).Hold | Should -Be $hold -Because $case }
            $global:SI_TelemetryHalted | Should -BeFalse -Because 'the run after it still reports'
            $w.Rows.Count | Should -Be $(if ($case -in 'mail', 'report') { 1 } else { 0 }) -Because $case
            $w.Mails.Count | Should -Be $(if ($case -eq 'report') { 1 } else { 0 }) -Because $case
        }
    }
    It 'only its mail off: the event is on the page, nothing is mailed' {
        $w = New-World; $w.Seams.Globals['SI_Guard_SignedrequestChangeRefused_Mail'] = $false; Wake $w $script:T0 $null @((Chg))
        $w.Rows.Count | Should -Be 1; $w.Mails.Count | Should -Be 0
    }
    It 'switched off while it holds, then over: it is still cleared, so its ticket closes' {
        $w = New-World; Wake $w $script:T0 $null @((Chg)); $w.Seams.Globals['SI_Guard_SignedrequestChangeRefused_Enabled'] = $false; Wake $w $script:T0.AddMinutes(5)
        @($w.Sent | ForEach-Object GuardOutcome) | Should -Be @('held', 'cleared')
    }
    It 'the changes could not be read in this wake-up: nothing holds, as before, and nothing is called over' {
        $w = New-World; $w.Changes = @((Chg)); $null = Enforce $w; $w.ChangesFail = $true
        (Enforce $w $script:T0.AddHours(2)).Hold | Should -Be ''; $w.Rows.Count | Should -Be 1
        $w.ChangesFail = $false; $w.Changes = @(); $null = Enforce $w $script:T0.AddHours(3); $w.Rows[1].Outcome | Should -Be 'cleared'
    }
    It 'through the real check: a waiting change and no tenant ID is the critical wait' {
        $w = New-World; $w.Waiting = @([pscustomobject]@{ Id = 7; Action = 'changes.batch.commit'; Actor = 'anna@example.test'; TokenSource = 'platform-id'; Token = 'a.b.c'; Audience = 'x'; CapturedUtc = $script:T0; Detail = '' })
        $null = Enforce $w $script:T0.AddHours(1) ''
        Told $w | Should -Be @("$script:Wait held critical")
    }
}

Describe 'what travels' {
    It 'no name, no key, no value: only the count and the time; and no field Invardia does not know' {
        $w = New-World; Wake $w $script:T0 (KeyWait -NoTenant $true) @((Chg)); Wake $w $script:T0.AddMinutes(5)
        $all = ($w.Mails.ToArray() + $w.Sent.ToArray() + $w.Rows.ToArray() | ConvertTo-Json -Depth 6) -join "`n"   # ToArray: @() on this list throws
        foreach ($part in 'Subject', 'GuardOutcome', 'Outcome') { $all | Should -Match "`"$part`"" -Because 'the mails, the reports and the rows are all in the text that is searched' }
        $all | Should -Not -Match 'finance-servicenow|anna@example|connector|does not verify|SI_[A-Z]+_TenantId'
        $w.Sent.Count | Should -Be 4
        foreach ($r in $w.Sent) { foreach ($n in $r.PSObject.Properties.Name) { (Get-SIGuardWire).Fields | Should -Contain $n } }
        foreach ($r in $w.Sent) { ([string]$r.ActionText).Length | Should -BeLessOrEqual 500; [string]$r.ActionText | Should -Not -Match '\.\.\.$' -Because 'what to do is not cut off' }
    }
    It 'a Community installation: page and mail; anonymous when it said yes, and nothing sent -- nor tried again -- when it did not' {
        $w = New-World 'anonymous'; Wake $w $script:T0 $null @((Chg))
        $w.Rows.Count | Should -Be 1; $w.Mails.Count | Should -Be 1; $w.Sent[0].PSObject.Properties.Name | Should -Not -Contain 'ActionText'
        $w = New-World 'anonymous'; $w.ReportStatus = 'skipped'; $w.ClearStatus = 'skipped'; Wake $w $script:T0 $null @((Chg)); for ($i = 1; $i -lt 20; $i++) { Wake $w $script:T0.AddMinutes(5 * $i) }
        $w.Rows.Count | Should -Be 2; $w.Mails.Count | Should -Be 1; @($w.Sent | Where-Object GuardOutcome -eq 'cleared').Count | Should -Be 1 -Because 'it is asked once and not tried again'
    }
    It 'an installation without Invardia (telemetry off): page and mail, nothing sent' {
        $w = New-World; $w.Seams.Globals['SI_Telemetry_Enabled'] = $false; Wake $w $script:T0 $null @((Chg)); Wake $w $script:T0.AddMinutes(5)
        $w.Sent.Count | Should -Be 0; $w.Rows.Count | Should -Be 2; $w.Mails.Count | Should -Be 1
    }
}

Describe 'the optional severity' {
    It 'no other guard''s severity moved: every guard and outcome without it is as it was' {
        $was = @{ halted = 'critical'; refused = 'critical'; held = 'warning'; skipped = 'warning'; warning = 'warning' }
        foreach ($g in (Get-SIGuardCatalog -Refresh).guards) { foreach ($o in $was.Keys) { (New-SIGuardEvent -GuardId $g.id -Outcome $o).Severity | Should -Be $was[$o] -Because "$($g.id) $o" } }
        (New-SIGuardEvent -GuardId $script:Refused -Outcome held -Severity critical).Severity | Should -Be 'critical'
        { New-SIGuardEvent -GuardId $script:Refused -Outcome held -Severity high } | Should -Throw
    }
    It 'only the signed requests hand one in' {
        $by = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'engine'), (Join-Path $script:SIRoot 'container'), (Join-Path $script:SIRoot 'setup') -Recurse -File -Filter *.ps1 |
                Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'SIGuardEvent\b[^\r\n]*-Severity' } | ForEach-Object Name | Sort-Object)
        $by | Should -Be @('SI-Guard.ps1', 'SI-SignedRequests.ps1')
    }
    It 'the runner loads the guard code before the check, and a failure to load it does not stop the check' {
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $a = $s.IndexOf('a hold is not told as a guard event'); $a | Should -BeGreaterThan 0; $a | Should -BeLessThan $s.IndexOf('Invoke-SISignedRequestEnforcement -Invoke')
    }
}
