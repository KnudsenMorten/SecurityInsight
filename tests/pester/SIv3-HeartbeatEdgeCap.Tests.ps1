#Requires -Version 5.1
<#
    HB-EDGE-1 CAP (framework HEARTBEAT-FIELDS, 2026-12-08, ScheduleIT asked; Invardia 2026-12-11: run-end first): at most ONE
    edge heartbeat per 15 min per install; a run that starts and ends within 15 min sends only its end.
    engine\_shared\SI-HeartbeatEdgeCap.ps1, wired into engine\heartbeat\Invoke-SIHeartbeat.ps1 (the one sender),
    engine\flow\Invoke-SIJobFlowRun.ps1 (which edges the runner starts) and engine\_shared\SI-UpdaterStart.ps1 (the run id).
    The first Describe uses a fake of the ONE row cfg.InstallState 'HeartbeatEdge' that answers in the Pro store's shape (an
    array of hashtables) and does what the SQL text does; the last Describe runs the SQL text itself on the test runner's SQL
    Server (TEST_SQL_*, tests\pester\_SITestSql.ps1). Nothing contacts Azure or Invardia.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatEdgeCap.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdaterStart.ps1')
    $script:Utc = { param([string]$s) [datetime]::SpecifyKind([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc) }
    $script:T0 = & $script:Utc '2026-12-11T10:00:00'
    $script:ClaimSql = Get-SIHeartbeatEdgeClaimSql
    $script:ConfirmSql = Get-SIHeartbeatEdgeConfirmSql
    $script:ReleaseSql = Get-SIHeartbeatEdgeReleaseSql
    $script:WriteSql = Get-SIHeartbeatEdgeWriteSql
    $script:ReadSql = Get-SIHeartbeatEdgeReadSql
    $script:TickSql = Get-SIHeartbeatTickSentSql
    # the fake row: what the SQL text does, answered in the Pro store's 'reader' shape (an array of hashtables)
    $script:Db = @{ Row = $null; WriteFail = 0; TickSent = $null }
    $script:Rows = { param([hashtable]$h) , @($h) }
    $script:Invoke = {
        param($Sql, $P, $Mode)
        $old = $script:Db.Row
        if ($Sql -eq $script:ClaimSql) {
            $now = ([datetime]$P.NowUtc).ToUniversalTime()
            # a lost pending claim recovered (its edge owed again) -- the SQL does the same; the real-SQL It proves it
            $rec = Get-SIHeartbeatEdgeRecovered -Record (ConvertFrom-SIHeartbeatEdgeRecord $old) -NowUtc $now
            $pre = ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec
            $last = $rec.lastSentUtc; $future = [bool]($last -and $last -gt $now.AddMinutes([int]$P.FutureMinutes))
            if ($P.RunId -and $rec.lastEdge -eq $P.Edge -and $rec.lastRunId -eq $P.RunId) {
                $v = ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec; $script:Db.Row = $v
                return (& $script:Rows @{ Claimed = 0; Duplicate = 1; Previous = $v })
            }
            if (-not $last -or $last -le $now.AddMinutes(-[int]$P.CapMinutes) -or $future) {
                $rec.prevSentUtc = $(if ($future) { $null } else { $last }); $rec.prevEdge = $rec.lastEdge; $rec.prevRunId = $rec.lastRunId
                $rec.lastSentUtc = $now; $rec.lastEdge = [string]$P.Edge; $rec.lastRunId = [string]$P.RunId; $rec.claimId = [string]$P.ClaimId
                $rec.pending = $true; $rec.claimedUtc = $now; $rec.claimOwed = $rec.owed; $rec.owed = $null
                $script:Db.Row = ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec
                return (& $script:Rows @{ Claimed = 1; Duplicate = 0; Previous = $pre })
            }
            $v = ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec; $script:Db.Row = $v
            return (& $script:Rows @{ Claimed = 0; Duplicate = 0; Previous = $v })
        }
        if ($Sql -eq $script:ConfirmSql) {
            $rec = ConvertFrom-SIHeartbeatEdgeRecord $old
            if ($rec.claimId -and $rec.claimId -eq [string]$P.ClaimId) { $rec.pending = $false; $rec.claimedUtc = $null; $rec.claimOwed = $null; $script:Db.Row = ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec; return (& $script:Rows @{ Updated = 1 }) }
            return (& $script:Rows @{ Updated = 0 })
        }
        if ($Sql -eq $script:ReleaseSql) {
            $rec = ConvertFrom-SIHeartbeatEdgeRecord $old
            if ($rec.claimId -and $rec.claimId -eq [string]$P.ClaimId) {
                $rec.lastSentUtc = $rec.prevSentUtc; $rec.lastEdge = $rec.prevEdge; $rec.lastRunId = $rec.prevRunId; $rec.claimId = ''; $rec.pending = $false; $rec.claimedUtc = $null; $rec.claimOwed = $null
                $rec.owed = $(if ($P.Owed) { (ConvertFrom-SIHeartbeatEdgeRecord ('{"owed":' + $P.Owed + '}')).owed } else { $null })
                $script:Db.Row = ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec
                return (& $script:Rows @{ Updated = 1 })
            }
            return (& $script:Rows @{ Updated = 0 })
        }
        if ($Sql -eq $script:WriteSql) {
            if ($script:Db.WriteFail -gt 0) {
                # another execution changed the row between the read and this write
                $script:Db.WriteFail--; $script:Db.Row = ([string]$old) -replace '"lastEdge":"[^"]*"', '"lastEdge":"run-start"'
                return (& $script:Rows @{ Updated = 0 })
            }
            if (($null -eq $old -and $null -eq $P.Previous) -or ($null -ne $old -and "$old" -eq "$($P.Previous)")) { $script:Db.Row = [string]$P.Value; return (& $script:Rows @{ Updated = 1 }) }
            return (& $script:Rows @{ Updated = 0 })
        }
        if ($Sql -eq $script:ReadSql) { if ($null -ne $old) { return (& $script:Rows @{ Value = $old }) }; return , @() }
        if ($Sql -eq $script:TickSql) { if ($script:Db.TickSent) { return (& $script:Rows @{ SentUtc = $script:Db.TickSent }) }; return , @() }
        throw "unexpected SQL"
    }
    $script:Rec = { ConvertFrom-SIHeartbeatEdgeRecord $script:Db.Row }
    # one edge as the heartbeat job sends it: ask, send (2xx = -Ok), complete
    $script:Edge = {
        param([string]$Edge, [datetime]$At, [string]$RunId, [bool]$Ok = $true)
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge $Edge -NowUtc $At -RunId $RunId
        if ($g.Send) { Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId $g.ClaimId -Sent $Ok -Owed $(if ($Ok) { $null } else { Get-SIHeartbeatEdgeOwedBack -Edge $Edge -RunId $RunId -Status 'failed' -PreviousOwed $g.PreviousOwed -NowUtc $At }) }
        $g
    }
    $script:HbText = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
    $script:RunnerText = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
}

Describe 'HB-EDGE-1: one edge heartbeat per 15 min per install' -Tag 'database' {
    BeforeEach { $script:Db.Row = $null; $script:Db.WriteFail = 0; $script:Db.TickSent = $null }

    It 'HB-EDGE-1 cap: a second edge within 15 min of the last sent edge is not sent; one 15 min later is' {
        $a = & $script:Edge 'run-start' $script:T0 'flow-1'
        $a.Send | Should -BeTrue; $a.ClaimId | Should -Not -BeNullOrEmpty
        (& $script:Rec).lastSentUtc | Should -Be $script:T0
        (& $script:Rec).lastRunId | Should -Be 'flow-1'
        (& $script:Rec).pending | Should -BeFalse -Because 'the 2xx confirmed the claim'
        $b = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(14) -RunId 'flow-1'
        $b.Send | Should -BeFalse
        $b.Line | Should -Match 'findings-stored heartbeat is not sent now'
        $c = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(15) -RunId 'flow-1'
        $c.Send | Should -BeTrue
        # confirmed (2xx): an unconfirmed claim would stop counting after 5 minutes
        Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId $c.ClaimId -Sent $true
        (& $script:Rec).lastSentUtc | Should -Be $script:T0.AddMinutes(15)
        (& $script:Rec).owed | Should -BeNullOrEmpty -Because 'the heartbeat that went carries the run''s state: the owed findings edge is cleared'
        (Get-SIHeartbeatEdgeDecision -Record (& $script:Rec) -Edge 'run-end' -NowUtc $script:T0.AddMinutes(29) -RunId 'flow-2').Action | Should -Be 'owe'
        (Get-SIHeartbeatEdgeDecision -Record (& $script:Rec) -Edge 'run-start' -NowUtc $script:T0.AddMinutes(29) -RunId 'flow-2').Action | Should -Be 'drop'
        (Get-SIHeartbeatEdgeDecision -Record (& $script:Rec) -Edge 'run-start' -NowUtc $script:T0.AddMinutes(30) -RunId 'flow-2').Action | Should -Be 'send'
        (Get-SIHeartbeatEdgeDecision -Record $null -Edge 'run-end' -NowUtc $script:T0).Action | Should -Be 'send'
    }

    It 'HB-EDGE-1: a run that ends within 15 min of its start sends only its end' {
        $run = [pscustomobject]@{ StartedUtc = $script:T0; State = 'Running' }
        foreach ($m in 0, 1, 5, 10, 14) {
            Test-SIHeartbeatEdgeDue -Edge 'run-start' -State $run -NowUtc $script:T0.AddMinutes($m) | Should -BeFalse -Because "minute $m"
        }
        Test-SIHeartbeatRunStartDue -StartedUtc $script:T0 -NowUtc $script:T0.AddMinutes(14).AddSeconds(59) | Should -BeFalse
        Test-SIHeartbeatRunStartDue -StartedUtc $script:T0 -NowUtc $script:T0.AddMinutes(15) | Should -BeTrue
        Test-SIHeartbeatRunStartDue -StartedUtc '2026-12-11T10:00:00Z' -NowUtc $script:T0.AddMinutes(16) | Should -BeTrue -Because 'the run record''s ISO text works too'
        Test-SIHeartbeatRunStartDue -StartedUtc $null -NowUtc $script:T0 | Should -BeFalse
        Test-SIHeartbeatEdgeDue -Edge 'run-end' -State $run -NowUtc $script:T0.AddMinutes(10) | Should -BeTrue
        (& $script:Edge 'run-end' $script:T0.AddMinutes(10) 'flow-short').Send | Should -BeTrue
        (& $script:Rec).lastEdge | Should -Be 'run-end'
    }

    It 'HB-EDGE-1: a 12-minute run that stores findings at minute 9 sends only its run-end, at once' {
        $run = [pscustomobject]@{ StartedUtc = $script:T0; State = 'Running' }
        $sent = New-Object System.Collections.Generic.List[string]
        # the runner's own decisions, minute by minute (its beat: run-start; the findings step's end at minute 9: findings-stored)
        foreach ($m in 0..11) { if (Test-SIHeartbeatEdgeDue -Edge 'run-start' -State $run -NowUtc $script:T0.AddMinutes($m)) { $sent.Add('run-start') } }
        if (Test-SIHeartbeatEdgeDue -Edge 'findings-stored' -State $run -NowUtc $script:T0.AddMinutes(9)) { $sent.Add('findings-stored') }
        $run.State = 'Succeeded'
        if (Test-SIHeartbeatEdgeDue -Edge 'run-end' -State $run -NowUtc $script:T0.AddMinutes(12)) { $sent.Add('run-end') }
        @($sent) | Should -Be @('run-end')
        $g = & $script:Edge 'run-end' $script:T0.AddMinutes(12) 'flow-12'
        $g.Send | Should -BeTrue -Because 'no edge took the slot: the end goes at once'
        (& $script:Rec).lastSentUtc | Should -Be $script:T0.AddMinutes(12)
        # a findings step that ends AFTER the run has run 15 minutes still sends its edge
        Test-SIHeartbeatEdgeDue -Edge 'findings-stored' -State ([pscustomobject]@{ StartedUtc = $script:T0; State = 'Running' }) -NowUtc $script:T0.AddMinutes(16) | Should -BeTrue
        # the runner asks exactly this before it starts findings-stored
        $script:RunnerText | Should -Match "\(Test-SIHeartbeatFindingsEdge -Step \`$StepRec\) -and \(Test-SIHeartbeatEdgeDue -Edge 'findings-stored' -State \`$State -NowUtc \(\[datetime\]::UtcNow\)\)"
    }

    It 'HB-EDGE-1: a run-start is never sent for a run that has already ended' {
        foreach ($st in 'Succeeded', 'Failed', 'Cancelled', 'Partial', '') {
            Test-SIHeartbeatEdgeDue -Edge 'run-start' -State ([pscustomobject]@{ StartedUtc = $script:T0; State = $st }) -NowUtc $script:T0.AddMinutes(40) | Should -BeFalse -Because "state '$st' has ended"
        }
        Test-SIHeartbeatEdgeDue -Edge 'run-start' -State ([pscustomobject]@{ StartedUtc = $script:T0; State = 'Running' }) -NowUtc $script:T0.AddMinutes(40) | Should -BeTrue
        Test-SIHeartbeatEdgeDue -Edge 'run-start' -State $null -NowUtc $script:T0 | Should -BeFalse
        # the runner passes the run's own state (the beat's $s, also the last save of an ended run)
        $script:RunnerText | Should -Match "Test-SIHeartbeatEdgeDue -Edge 'run-start' -State \`$SiEdgeState "
    }

    It 'HB-EDGE-1: a 22-minute run whose running state a tick already reported sends its end at once' {
        $run = [pscustomobject]@{ StartedUtc = $script:T0; State = 'Running' }
        # the regular heartbeat went at minute 7 (its Pipeline said Running)
        $script:Db.TickSent = '2026-12-11T10:07:00Z'
        $tick = Get-SIHeartbeatTickSentUtc -Invoke $script:Invoke
        $tick | Should -Be $script:T0.AddMinutes(7)
        foreach ($m in 15..21) { Test-SIHeartbeatEdgeDue -Edge 'run-start' -State $run -NowUtc $script:T0.AddMinutes($m) -TickSentUtc $tick | Should -BeFalse -Because "minute ${m}: the tick already reported the run" }
        # a tick from BEFORE the run started says nothing of this run: the late start goes
        Test-SIHeartbeatEdgeDue -Edge 'run-start' -State $run -NowUtc $script:T0.AddMinutes(15) -TickSentUtc $script:T0.AddMinutes(-3) | Should -BeTrue
        $g = & $script:Edge 'run-end' $script:T0.AddMinutes(22) 'flow-22'
        $g.Send | Should -BeTrue -Because 'the slot was kept for the end'
        Get-SIHeartbeatTickSentUtc -Invoke $null | Should -BeNullOrEmpty
        Get-SIHeartbeatTickSentUtc -Invoke { throw 'down' } | Should -BeNullOrEmpty
        # the runner reads the tick once, from its own database, and decides ONCE per run
        $script:RunnerText | Should -Match "\`$siEdgeTick = \`$\(if \(\`$proStore\) \{ Get-SIHeartbeatTickSentUtc -Invoke \`$proStore\.Invoke \} else \{ \`$null \}\)"
        $script:RunnerText | Should -Match "\`$siEdgeSent\[\`$siEdgeKey\] = \`$true"
    }

    It 'HB-EDGE-1: a run-end the cap holds back is owed and sent once by the first tick past 15 min' {
        $null = & $script:Edge 'run-start' $script:T0 'flow-1'
        $b = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(5) -RunId 'flow-1'
        $b.Send | Should -BeFalse; $b.Action | Should -Be 'owe'
        $o = (& $script:Rec).owed
        $o.edge | Should -Be 'run-end'; $o.runId | Should -Be 'flow-1'; $o.notBeforeUtc | Should -Be $script:T0.AddMinutes(15)
        $null = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(6) -RunId 'flow-1'
        (& $script:Rec).owed.edge | Should -Be 'run-end' -Because 'a findings-stored never replaces an owed run-end'
        (Get-SIHeartbeatOwedDecision -Record (& $script:Rec) -NowUtc $script:T0.AddMinutes(7)).Action | Should -Be 'wait'
        (Get-SIHeartbeatOwedDecision -Record (& $script:Rec) -NowUtc $script:T0.AddMinutes(22)).Action | Should -Be 'send'
        $c = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(22) -RunId 'flow-1'
        $c.Send | Should -BeTrue
        $c.PreviousOwed.edge | Should -Be 'run-end'
        Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId $c.ClaimId -Sent $true -Owed $c.PreviousOwed
        (& $script:Rec).owed | Should -BeNullOrEmpty -Because 'sent ONCE'
        (Get-SIHeartbeatOwedDecision -Record (& $script:Rec) -NowUtc $script:T0.AddMinutes(37)).Action | Should -Be 'none'
    }

    It 'HB-EDGE-1: a tick built before the run ended never clears the owed run-end' {
        $r = [pscustomobject]@{ owed = [pscustomobject]@{ edge = 'run-end'; runId = 'f'; notBeforeUtc = $script:T0.AddMinutes(15); raisedUtc = $script:T0.AddMinutes(5) } }
        # built at minute 4 (before the run ended at 5), sent at 6: it does not carry the end
        (Get-SIHeartbeatOwedDecision -Record $r -NowUtc $script:T0.AddMinutes(6) -TickSent $true -TickBuiltUtc $script:T0.AddMinutes(4)).Action | Should -Be 'wait'
        (Get-SIHeartbeatOwedDecision -Record $r -NowUtc $script:T0.AddMinutes(16) -TickSent $true -TickBuiltUtc $script:T0.AddMinutes(4)).Action | Should -Be 'send'
        (Get-SIHeartbeatOwedDecision -Record $r -NowUtc $script:T0.AddMinutes(6) -TickSent $true).Action | Should -Be 'wait' -Because 'no build time = never carried'
        # built after the end, and sent with 2xx: carried
        (Get-SIHeartbeatOwedDecision -Record $r -NowUtc $script:T0.AddMinutes(7) -TickSent $true -TickBuiltUtc $script:T0.AddMinutes(6)).Action | Should -Be 'carried'
        (Get-SIHeartbeatOwedDecision -Record $r -NowUtc $script:T0.AddMinutes(7) -TickSent $false -TickBuiltUtc $script:T0.AddMinutes(6)).Action | Should -Be 'wait'
        # the job notes the time BEFORE it builds the tick, and passes it
        $script:HbText.IndexOf('$tickBuiltUtc = [datetime]::UtcNow') | Should -BeGreaterThan 0
        $script:HbText.IndexOf('$tickBuiltUtc = [datetime]::UtcNow') | Should -BeLessThan $script:HbText.IndexOf('$r = Send-SIHeartbeatTick')
        $script:HbText | Should -Match "-TickSent \(\`$r\.Status -eq 'sent'\) -TickBuiltUtc \`$tickBuiltUtc"
    }

    It 'HB-EDGE-1: an owed edge older than 2 h is dropped with ONE line and lastRunId is kept' {
        $null = & $script:Edge 'run-start' $script:T0 'flow-9'
        $null = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(5) -RunId 'flow-9'
        $read = Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke
        $d = Get-SIHeartbeatOwedDecision -Record $read.Record -NowUtc $script:T0.AddMinutes(5 + 121)
        $d.Action | Should -Be 'expire'
        $d.Why | Should -Match 'owed run-end heartbeat of run flow-9 is more than 2 h old and is dropped'
        $d.Why | Should -Match 'regular heartbeat carries the run''s state'
        Clear-SIHeartbeatEdgeOwed -Invoke $script:Invoke -Read $read | Should -BeTrue
        (& $script:Rec).owed | Should -BeNullOrEmpty
        (& $script:Rec).lastRunId | Should -Be 'flow-9'
        (Get-SIHeartbeatOwedDecision -Record (& $script:Rec) -NowUtc $script:T0.AddMinutes(5 + 121)).Action | Should -Be 'none'
        $script:HbText | Should -Match "if \(\`$od\.Action -in @\('expire', 'carried'\)\) \{ \`$null = Clear-SIHeartbeatEdgeOwed -Invoke \`$proInvoke -Read \`$edgeRead; & \`$say 'INFO' \("
    }

    It 'HB-EDGE-1: a send without 2xx releases the claim' {
        $null = & $script:Edge 'run-start' $script:T0 'flow-1'
        $b = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(20) -RunId 'flow-1'
        $b.Send | Should -BeTrue
        $back = Get-SIHeartbeatEdgeOwedBack -Edge 'run-end' -RunId 'flow-1' -Status 'failed' -PreviousOwed $b.PreviousOwed -NowUtc $script:T0.AddMinutes(20)
        Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId $b.ClaimId -Sent $false -Owed $back
        $r = & $script:Rec
        $r.lastSentUtc | Should -Be $script:T0
        # L6: the edge and the run go back too
        $r.lastEdge | Should -Be 'run-start'; $r.lastRunId | Should -Be 'flow-1'
        $r.pending | Should -BeFalse; $r.claimId | Should -BeNullOrEmpty
        $r.owed.edge | Should -Be 'run-end'
        (Get-SIHeartbeatOwedDecision -Record $r -NowUtc $script:T0.AddMinutes(22)).Action | Should -Be 'send'
        (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(22) -RunId 'flow-1').Send | Should -BeTrue
        Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId 'not-mine' -Sent $false -Owed $null
        (& $script:Rec).lastSentUtc | Should -Be $script:T0.AddMinutes(22) -Because 'a stale claim is never given back'
        (Get-SIHeartbeatEdgeOwedBack -Edge 'run-start' -Status 'failed' -PreviousOwed $null -NowUtc $script:T0) | Should -BeNullOrEmpty
        (Get-SIHeartbeatEdgeOwedBack -Edge 'run-end' -Status 'skipped' -PreviousOwed $null -NowUtc $script:T0) | Should -BeNullOrEmpty -Because 'a skipped send (telemetry off / no key) would never land later either'
        $prev = [pscustomobject]@{ edge = 'run-end'; runId = 'r'; notBeforeUtc = $script:T0; raisedUtc = $script:T0 }
        (Get-SIHeartbeatEdgeOwedBack -Edge 'findings-stored' -Status 'error' -PreviousOwed $prev -NowUtc $script:T0).edge | Should -Be 'run-end'
    }

    It 'HB-EDGE-1: a claim is pending until its 2xx; an unconfirmed claim older than 5 minutes does not block' {
        $script:SIHeartbeatEdgeCap.PendingMinutes | Should -Be 5 -Because 'ONE named window (B-L1): a slow send retrying a 503 fits'
        $a = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-start' -NowUtc $script:T0 -RunId 'flow-p'
        $a.Send | Should -BeTrue
        (& $script:Rec).pending | Should -BeTrue -Because 'no answer yet (the execution may die before it)'
        (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(1) -RunId 'flow-p').Send | Should -BeFalse -Because 'a fresh pending claim blocks'
        (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(4) -RunId 'flow-p').Send | Should -BeFalse -Because 'a slow send (4 minutes) still holds its claim'
        # the claim never got its answer: after 5 minutes the edge before it counts (none) -- the next edge goes
        $c = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(6) -RunId 'flow-p'
        $c.Send | Should -BeTrue
        $r = & $script:Rec
        $r.lastSentUtc | Should -Be $script:T0.AddMinutes(6); $r.prevSentUtc | Should -BeNullOrEmpty -Because 'the claim that never landed is not "the edge before"'
        Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId $c.ClaimId -Sent $true
        (& $script:Rec).pending | Should -BeFalse
        (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(10) -RunId 'flow-p').Send | Should -BeFalse -Because 'a confirmed edge blocks its 15 minutes'
    }

    It 'HB-EDGE-1: a run-end is never lost when the execution is killed after its claim' {
        # (a) the run-end's own claim, killed before its answer
        (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0 -RunId 'flow-k').Send | Should -BeTrue
        (Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke -NowUtc $script:T0.AddMinutes(4)).Record.owed | Should -BeNullOrEmpty -Because 'within 5 minutes the claim may still land'
        $rd = Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke -NowUtc $script:T0.AddMinutes(6)
        $rd.Record.owed.edge | Should -Be 'run-end'; $rd.Record.owed.runId | Should -Be 'flow-k'
        $rd.Record.pending | Should -BeFalse
        # the next regular tick sends it (due at once), its claim carries it until confirmed
        (Get-SIHeartbeatOwedDecision -Record $rd.Record -NowUtc $script:T0.AddMinutes(6)).Action | Should -Be 'send'
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(6) -RunId 'flow-k'
        $g.Send | Should -BeTrue -Because 'the lost claim is not "the same edge already sent"'
        $g.PreviousOwed.edge | Should -Be 'run-end'
        (& $script:Rec).claimOwed.edge | Should -Be 'run-end'
        Complete-SIHeartbeatEdge -Invoke $script:Invoke -ClaimId $g.ClaimId -Sent $true
        (& $script:Rec).claimOwed | Should -BeNullOrEmpty -Because 'confirmed: delivered'
        (& $script:Rec).owed | Should -BeNullOrEmpty
        # (b) another edge's claim had cleared an owed run-end and was killed: the run-end is owed again (claimOwed)
        $script:Db.Row = $null
        $null = & $script:Edge 'run-start' $script:T0 'flow-a'
        $null = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(5) -RunId 'flow-a'
        (& $script:Rec).owed.edge | Should -Be 'run-end'
        $k = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(16) -RunId 'flow-b'
        $k.Send | Should -BeTrue
        (& $script:Rec).owed | Should -BeNullOrEmpty; (& $script:Rec).claimOwed.edge | Should -Be 'run-end'
        $rd = Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke -NowUtc $script:T0.AddMinutes(22)
        $rd.Record.owed.edge | Should -Be 'run-end' -Because 'run-end first: the lost findings-stored does not replace it'
        $rd.Record.owed.runId | Should -Be 'flow-a'
        # (c) the wait never runs past the job's run limit: what the execution used counts
        $gate = [pscustomobject]@{ Send = $false; Owed = [pscustomobject]@{ edge = 'run-end'; runId = 'r'; notBeforeUtc = $script:T0.AddSeconds(120) } }
        Get-SIHeartbeatEdgeWaitSeconds -Gate $gate -Edge 'run-end' -RunId 'r' -NowUtc $script:T0 -ElapsedSeconds 30 | Should -Be 122
        Get-SIHeartbeatEdgeWaitSeconds -Gate $gate -Edge 'run-end' -RunId 'r' -NowUtc $script:T0 -ElapsedSeconds 600 | Should -Be 0 -Because '840 - 600 - 180 leaves 60 s'
        $script:HbText | Should -Match "-ElapsedSeconds \(\[datetime\]::UtcNow - \`$script:SITickStartedUtc\)\.TotalSeconds"
    }

    It 'HB-EDGE-1: a waiting edge execution whose owed edge was carried meanwhile stops without sending' {
        $null = & $script:Edge 'findings-stored' $script:T0 'flow-x'
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(8) -RunId 'flow-y'
        $g.Send | Should -BeFalse
        # recorded BEFORE the wait
        Test-SIHeartbeatEdgeOwedStill -Read (Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke -NowUtc $script:T0.AddMinutes(8)) -Edge 'run-end' -RunId 'flow-y' | Should -BeTrue
        # a regular tick built after the end carries it while the execution waits
        $rd = Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke -NowUtc $script:T0.AddMinutes(9)
        (Get-SIHeartbeatOwedDecision -Record $rd.Record -NowUtc $script:T0.AddMinutes(9) -TickSent $true -TickBuiltUtc $script:T0.AddMinutes(8).AddSeconds(30)).Action | Should -Be 'carried'
        Clear-SIHeartbeatEdgeOwed -Invoke $script:Invoke -Read $rd | Should -BeTrue
        # on waking: not owed any more = stop (no second heartbeat for the same end)
        Test-SIHeartbeatEdgeOwedStill -Read (Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke -NowUtc $script:T0.AddMinutes(10)) -Edge 'run-end' -RunId 'flow-y' | Should -BeFalse
        # another run's owed edge is not this one
        Test-SIHeartbeatEdgeOwedStill -Read ([pscustomobject]@{ Record = [pscustomobject]@{ owed = [pscustomobject]@{ edge = 'run-end'; runId = 'other' } } }) -Edge 'run-end' -RunId 'flow-y' | Should -BeFalse
        $script:HbText | Should -Match "if \(-not \(Test-SIHeartbeatEdgeOwedStill -Read \(Read-SIHeartbeatEdgeRecord -Invoke \`$proInvoke\) -Edge \`$extraWhy -RunId \`$edgeRunId\)\) \{"
        $script:HbText.IndexOf('Test-SIHeartbeatEdgeOwedStill') | Should -BeGreaterThan $script:HbText.IndexOf('Start-Sleep -Seconds $edgeWait')
    }

    It 'HB-EDGE-1: a cancel''s run-end and the runner''s run-end for the same run count as one edge' {
        (& $script:Edge 'run-end' $script:T0 'flow-c').Send | Should -BeTrue
        $d = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(20) -RunId 'flow-c'
        $d.Send | Should -BeFalse; $d.Action | Should -Be 'dup'
        $d.Line | Should -Match 'run-end heartbeat of run flow-c is not sent: it went already'
        (& $script:Rec).owed | Should -BeNullOrEmpty -Because 'one edge: nothing is owed'
        (& $script:Edge 'run-end' $script:T0.AddMinutes(20) 'flow-d').Send | Should -BeTrue -Because 'another run''s end is its own edge'
        # without a run id there is no duplicate rule (the cap still holds)
        (Get-SIHeartbeatEdgeDecision -Record (& $script:Rec) -Edge 'run-end' -NowUtc $script:T0.AddMinutes(40) -RunId '').Action | Should -Be 'send'
    }

    It 'HB-EDGE-1: a lastSentUtc more than 5 min in the future is garbage: the claim is taken and the row rewritten' {
        $script:Db.Row = '{"lastSentUtc":"2026-12-11T11:00:00Z","lastEdge":"run-end","lastRunId":"x","claimId":"","owed":null}'
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-start' -NowUtc $script:T0 -RunId 'flow-f'
        $g.Send | Should -BeTrue
        $r = & $script:Rec
        $r.lastSentUtc | Should -Be $script:T0; $r.prevSentUtc | Should -BeNullOrEmpty
        # within 5 minutes ahead (clock skew) it still blocks
        $script:Db.Row = '{"lastSentUtc":"2026-12-11T10:04:00Z","lastEdge":"run-end","lastRunId":"x","claimId":"","owed":null}'
        (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-start' -NowUtc $script:T0 -RunId 'flow-f').Send | Should -BeFalse
    }

    It 'HB-EDGE-1: an owed write that loses its check is tried once more, then said in one line' {
        $null = & $script:Edge 'run-start' $script:T0 'flow-w'
        $script:Db.WriteFail = 1
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(5) -RunId 'flow-w'
        $g.Action | Should -Be 'owe'
        (& $script:Rec).owed.edge | Should -Be 'run-end' -Because 'the second try wrote it'
        $script:Db.Row = $null; $null = & $script:Edge 'run-start' $script:T0 'flow-w'
        $script:Db.WriteFail = 2
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(5) -RunId 'flow-w'
        $g.Send | Should -BeFalse; $g.Action | Should -Be 'owe-lost'
        $g.Line | Should -Match 'the owed edge could not be recorded \(the row changed twice\); the regular heartbeat carries the run''s state'
        # the job says the gate's Line whenever it does not send
        $script:HbText | Should -Match "if \(-not \`$edgeGate\.Send\) \{\s*\r?\n\s*& \`$say 'INFO' \('Invardia support link: \{0\}' -f \`$edgeGate\.Line\)"
    }

    It 'HB-EDGE-1: the edge execution carries the runner''s own run id (SI_HEARTBEAT_RUNID)' {
        # script scope: Start-SIHeartbeatEdge has its own -Job parameter, which a plain $job in the seam would read first
        $script:EdgeJob = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'hb'; image = 'acr/si:1'; env = @([pscustomobject]@{ name = 'SI_X'; value = '1' }) }) } } }
        $script:Posts = New-Object System.Collections.Generic.List[object]
        $arm = { param($Method, $Path, $Body) if ($Method -eq 'GET') { return $script:EdgeJob }; $script:Posts.Add($Body); [pscustomobject]@{ name = 'e1' } }
        (Start-SIHeartbeatEdge -Arm $arm -Base '/x/jobs' -Edge 'run-end' -FlowRunId 'flow-20261211-1000').Started | Should -BeTrue
        $env1 = @($script:Posts[0].containers[0].env)
        @($env1 | Where-Object { $_.name -eq 'SI_HEARTBEAT_RUNID' })[0].value | Should -BeExactly 'flow-20261211-1000'
        @($env1 | Where-Object { $_.name -eq 'SI_X' })[0].value | Should -Be '1'
        $null = Start-SIHeartbeatEdge -Arm $arm -Base '/x/jobs' -Edge 'run-end' -FlowRunId ''
        @(@($script:Posts[1].containers[0].env) | Where-Object { $_.name -eq 'SI_HEARTBEAT_RUNID' }).Count | Should -Be 0
        # the job reads it first (the newest run record only when an older runner named none); unsafe text is no run id
        $script:HbText | Should -Match "\`$edgeRunId = ConvertTo-SIHeartbeatEdgeRunId \(\[Environment\]::GetEnvironmentVariable\('SI_HEARTBEAT_RUNID'\)\)"
        $script:HbText | Should -Match "if \(-not \`$edgeRunId -and \`$runStore\)"
        ConvertTo-SIHeartbeatEdgeRunId 'flow-20261211-1000' | Should -Be 'flow-20261211-1000'
        ConvertTo-SIHeartbeatEdgeRunId 'a"b' | Should -Be ''
        ConvertTo-SIHeartbeatEdgeRunId ('x' * 200) | Should -Be ''
    }

    It 'HB-EDGE-1: short run: run-end arrives within one cap window even after a findings-stored edge' {
        # an earlier long run's tail: its findings-stored went at minute -5
        (& $script:Edge 'findings-stored' $script:T0.AddMinutes(-5) 'flow-long').Send | Should -BeTrue
        # the short run: minute 0 to 8; it starts no edge of its own before its end
        $run = [pscustomobject]@{ StartedUtc = $script:T0; State = 'Running' }
        Test-SIHeartbeatEdgeDue -Edge 'findings-stored' -State $run -NowUtc $script:T0.AddMinutes(6) | Should -BeFalse
        $end = $script:T0.AddMinutes(8)
        $g = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $end -RunId 'flow-short'
        $g.Send | Should -BeFalse; $g.Owed.notBeforeUtc | Should -Be $script:T0.AddMinutes(10)
        # (a) the edge execution itself waits for the slot (2 min here, at most 10) and sends
        $w = Get-SIHeartbeatEdgeWaitSeconds -Gate $g -Edge 'run-end' -RunId 'flow-short' -NowUtc $end
        $w | Should -BeGreaterThan 0; $w | Should -BeLessOrEqual 600
        $at = $end.AddSeconds($w)
        $g2 = Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $at -RunId 'flow-short'
        $g2.Send | Should -BeTrue
        ($at - $end).TotalMinutes | Should -BeLessOrEqual 15 -Because 'the end reaches Invardia within one cap window'
        # (b) had a regular tick been built after the end and sent with 2xx first, it carries it -- also within the window
        $o = [pscustomobject]@{ owed = $g.Owed }
        (Get-SIHeartbeatOwedDecision -Record $o -NowUtc $end.AddMinutes(1) -TickSent $true -TickBuiltUtc $end.AddSeconds(30)).Action | Should -Be 'carried'
        # a wait past 10 minutes is left to the regular tick (the job's own run limit is 14)
        $far = [pscustomobject]@{ Send = $false; Owed = [pscustomobject]@{ edge = 'run-end'; runId = 'r'; notBeforeUtc = $end.AddMinutes(12) } }
        Get-SIHeartbeatEdgeWaitSeconds -Gate $far -Edge 'run-end' -RunId 'r' -NowUtc $end | Should -Be 0
        # only its OWN owed edge is waited for
        Get-SIHeartbeatEdgeWaitSeconds -Gate $g -Edge 'run-end' -RunId 'another' -NowUtc $end | Should -Be 0
        $script:HbText | Should -Match "Start-Sleep -Seconds \`$edgeWait\s*\r?\n"
        $script:HbText.IndexOf('Start-Sleep -Seconds $edgeWait') | Should -BeLessThan $script:HbText.LastIndexOf('$edgeGate = Request-SIHeartbeatEdge')
    }

    It 'HB-EDGE-1: without a database (or a failing one) every edge is sent as before' {
        $n = Request-SIHeartbeatEdge -Invoke $null -Edge 'run-start' -NowUtc $script:T0
        $n.Send | Should -BeTrue; $n.ClaimId | Should -BeNullOrEmpty
        (Request-SIHeartbeatEdge -Invoke { param($s, $p, $m) throw 'SQL down' } -Edge 'run-end' -NowUtc $script:T0).Send | Should -BeTrue
        Read-SIHeartbeatEdgeRecord -Invoke $null | Should -BeNullOrEmpty
        { Complete-SIHeartbeatEdge -Invoke { throw 'x' } -ClaimId 'c' -Sent $false -Owed $null } | Should -Not -Throw
        # the job asks the cap ONLY with its database: without it nothing changes
        $script:HbText | Should -Match "if \(\`$proInvoke -and \`$extraWhy -in @\('run-start', 'run-end', 'findings-stored'\) -and \(Get-Command -Name Request-SIHeartbeatEdge"
    }

    It 'the row reader reads the Pro store''s shape (an array of hashtables), a missing row and a broken JSON row' {
        Get-SIHeartbeatEdgeRowValue (, @(@{ Claimed = 1; Previous = $null })) 'Claimed' | Should -Be 1
        Get-SIHeartbeatEdgeRowValue (, @(@{ Claimed = 0; Previous = 'p' })) 'Previous' | Should -Be 'p'
        Get-SIHeartbeatEdgeRowValue (, @()) 'Value' | Should -BeNullOrEmpty
        Get-SIHeartbeatEdgeRowValue $null 'Value' | Should -BeNullOrEmpty
        Get-SIHeartbeatEdgeRowValue ([pscustomobject]@{ Value = [DBNull]::Value }) 'Value' | Should -BeNullOrEmpty
        $t = New-Object System.Data.DataTable; [void]$t.Columns.Add('Value'); [void]$t.Rows.Add('v1')
        Get-SIHeartbeatEdgeRowValue @($t.Rows[0]) 'Value' | Should -Be 'v1'
        # a missing row
        Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke | Should -BeNullOrEmpty
        # a broken row: read as empty, and the next claim takes it and writes a whole record
        foreach ($bad in 'not json', '[1,2]', '{"lastSentUtc":"soon","owed":{"edge":"bogus"}}') {
            $script:Db.Row = $bad
            $rd = Read-SIHeartbeatEdgeRecord -Invoke $script:Invoke
            $rd.Raw | Should -Be $bad
            $rd.Record.lastSentUtc | Should -BeNullOrEmpty; $rd.Record.owed | Should -BeNullOrEmpty
            (Request-SIHeartbeatEdge -Invoke $script:Invoke -Edge 'run-end' -NowUtc $script:T0 -RunId 'flow-b').Send | Should -BeTrue -Because "row '$bad'"
            (& $script:Rec).lastSentUtc | Should -Be $script:T0
        }
    }

    It 'the SQL: one row cfg.InstallState HeartbeatEdge, the claim and the owed write under UPDLOCK, a release only of its own claim' {
        $script:ClaimSql | Should -Match "WITH \(UPDLOCK, HOLDLOCK\) WHERE Name = N'HeartbeatEdge'"
        $script:ClaimSql | Should -Match 'ELSE IF @last IS NULL OR @last <= DATEADD\(MINUTE, -@CapMinutes, @NowUtc\) OR @future = 1'
        $script:ClaimSql | Should -Match 'DATEADD\(MINUTE, -@PendingMinutes, @NowUtc\)'
        $script:ClaimSql | Should -Match "JSON_MODIFY\(@v, '\`$\.owed', NULL\)"
        $script:ClaimSql | Should -Match "JSON_MODIFY\(@v, '\`$\.pending', CAST\(1 AS bit\)\)"
        $script:ClaimSql | Should -Match 'SELECT @ok AS Claimed, @dup AS Duplicate'
        # B-L4: the owed write takes the same lock; an insert only when there is no row and none was read
        $script:WriteSql | Should -Match "WITH \(UPDLOCK, HOLDLOCK\) WHERE Name = N'HeartbeatEdge'"
        $script:WriteSql | Should -Match 'IF @has = 0 AND @Previous IS NULL'
        $script:WriteSql | Should -Match 'ELSE IF @has = 1 AND @cur = @Previous'
        $script:ReleaseSql | Should -Match "JSON_VALUE\(Value, '\`$\.claimId'\) = @ClaimId"
        $script:ReleaseSql | Should -Match "'\`$\.lastEdge', JSON_VALUE\(Value, '\`$\.prevEdge'\)"
        $script:ReleaseSql | Should -Match "'\`$\.lastRunId', JSON_VALUE\(Value, '\`$\.prevRunId'\)"
        $script:ConfirmSql | Should -Match "JSON_VALUE\(Value, '\`$\.claimId'\) = @ClaimId"
        $script:SIHeartbeatEdgeCap.CapMinutes | Should -Be 15
        $script:SIHeartbeatEdgeCap.OwedMaxMinutes | Should -Be 120
        $script:SIHeartbeatEdgeCap.PendingMinutes | Should -Be 5
        $script:ClaimSql | Should -Match "JSON_MODIFY\(@v, '\`$\.claimOwed', JSON_QUERY\(@v, '\`$\.owed'\)\)"
        $script:ClaimSql | Should -Match 'CASE WHEN @ok = 1 THEN @pre ELSE @v END AS Previous'
        $script:ConfirmSql | Should -Match "'\`$\.claimOwed', NULL"
        $script:SIHeartbeatEdgeCap.FutureMinutes | Should -Be 5
    }

    It 'WIRING: the heartbeat job asks the cap before an edge send; the runner sends run-start from the beat after 15 min, not at the first step' {
        $hb = $script:HbText
        $hb | Should -Match "if \(\`$proInvoke -and \`$extraWhy -in @\('run-start', 'run-end', 'findings-stored'\) -and \(Get-Command -Name Request-SIHeartbeatEdge"
        $hb.IndexOf('$edgeGate = Request-SIHeartbeatEdge') | Should -BeLessThan $hb.IndexOf('$r = Send-SIHeartbeatTick') -Because 'the cap is asked BEFORE the send'
        $hb | Should -Match "if \(\`$edgeGate\) \{ Complete-SIHeartbeatEdge -Invoke \`$proInvoke -ClaimId \`$edgeGate\.ClaimId -Sent \(\`$r\.Status -eq 'sent'\)"
        $hb.IndexOf('$edgeRead = Read-SIHeartbeatEdgeRecord -Invoke $proInvoke') | Should -BeGreaterThan $hb.IndexOf('if ($extra) { exit 0 }')
        $hb | Should -Match "-Extra -ExtraReason \(\[string\]\`$edgeOwed\.edge\)"
        $runner = $script:RunnerText
        $runner | Should -Not -Match "if \(\`$Phase -eq 'Start'[^\r\n]*& \`$siRunEdge 'run-start'"
        $runner | Should -Match "& \`$releaseTick; try \{ & \`$siEdgeStartLate \`$s \} catch \{ \}"
        $runner | Should -Match "engine/_shared/SI-HeartbeatEdgeCap\.ps1"
    }
}

Describe 'HB-EDGE-1 on a real SQL Server (the test runner''s SQL: TEST_SQL_*, tests\pester\_SITestSql.ps1)' -Tag 'RealSql' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '_SITestSql.ps1')
        $script:SqlSet = Get-SITestSqlSettings
        $script:SqlDb = 'si_test_hbedge_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $script:SqlCs = { param([string]$Database) 'Server={0};Database={1};{2};Pooling=False' -f $script:SqlSet.Server, $Database, $script:SqlSet.Auth }
        $script:SqlExec = {
            param([string]$Database, [string]$Sql)
            $cn = New-Object System.Data.SqlClient.SqlConnection (& $script:SqlCs $Database)
            try { $cn.Open(); $c = $cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 120; [void]$c.ExecuteNonQuery() } finally { $cn.Dispose() }
        }
        # the product's own reader seam, as engine\pro-settings\SI-ProSettings.ps1 builds it (AddWithValue, DBNull for $null,
        # 'reader' = an array of hashtables) -- so the SQL text meets the parameters exactly as an install sends them
        $script:SqlInvoke = {
            param([string]$Sql, $P, [string]$Mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection (& $script:SqlCs $script:SqlDb)
            try {
                $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 60
                if ($P) { foreach ($k in $P.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [System.DBNull]::Value } else { $P[$k] })) } }
                if ($Mode -eq 'reader') {
                    $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                    while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) }
                    $rd.Close(); return , $out.ToArray()
                }
                [void]$cmd.ExecuteNonQuery()
            } finally { $cn.Dispose() }
        }
        # read through the product's own row reader (the store answers ONE array of hashtables -- @() would wrap it again)
        $script:SqlRaw = { $v = Get-SIHeartbeatEdgeRowValue (& $script:SqlInvoke "SELECT Value FROM cfg.InstallState WHERE Name = N'HeartbeatEdge'" @{} 'reader') 'Value'; if ($null -ne $v) { [string]$v } else { $null } }
        $script:SqlRow = { $v = & $script:SqlRaw; if ($null -ne $v) { ConvertFrom-SIHeartbeatEdgeRecord $v } else { $null } }
        $script:SqlSet1 = { param([string]$Value) & $script:SqlInvoke "UPDATE cfg.InstallState SET Value = @V WHERE Name = N'HeartbeatEdge'; IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'HeartbeatEdge', @V, N'test');" @{ V = $Value } 'nonquery' }
    }
    AfterAll {
        if ($script:SqlSet -and $script:SqlSet.Source -eq 'TEST_SQL') {
            try { & $script:SqlExec 'master' ("IF DB_ID(N'{0}') IS NOT NULL BEGIN ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}] END" -f $script:SqlDb) } catch { }
        }
    }

    It 'HB-EDGE-1 (SQL): the claim, release and owed row work on a real SQL Server' {
        # TEST_SQL_* is set on the Azure test runner (its SQL sidecar); elsewhere this one It is skipped and says why
        if ($script:SqlSet.Source -ne 'TEST_SQL') { Set-ItResult -Skipped -Because 'TEST_SQL_* is not set -- this runs on the Azure test runner''s SQL Server'; return }
        & $script:SqlExec 'master' ("CREATE DATABASE [{0}]" -f $script:SqlDb)
        # 1. cfg.InstallState exactly as the shipped schema makes it (the block of sql\si-pro-settings.sql, read from the file)
        $schema = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        $m = [regex]::Match($schema, "(?s)IF OBJECT_ID\('cfg\.InstallState'\) IS NULL\s*CREATE TABLE cfg\.InstallState \(.*?\r?\n\);")
        $m.Success | Should -BeTrue -Because 'the shipped schema still creates cfg.InstallState'
        & $script:SqlExec $script:SqlDb "IF SCHEMA_ID('cfg') IS NULL EXEC ('CREATE SCHEMA cfg');"
        & $script:SqlExec $script:SqlDb $m.Value
        Get-SIHeartbeatEdgeRowValue (& $script:SqlInvoke "SELECT OBJECT_ID(N'cfg.InstallState') AS Id" @{} 'reader') 'Id' | Should -Not -BeNullOrEmpty

        # 2. the owed write's INSERT (no row, nothing read), then its refusal of a stale read; the row reset again
        $ins = Get-SIHeartbeatEdgeRowValue (& $script:SqlInvoke (Get-SIHeartbeatEdgeWriteSql) ([ordered]@{ Value = '{"owed":null}'; Previous = $null }) 'reader') 'Updated'
        $ins | Should -Be 1
        & $script:SqlRaw | Should -Be '{"owed":null}'
        (Get-SIHeartbeatEdgeRowValue (& $script:SqlInvoke (Get-SIHeartbeatEdgeWriteSql) ([ordered]@{ Value = '{}'; Previous = $null }) 'reader') 'Updated') | Should -Be 0 -Because 'a row exists now: no second insert'
        & $script:SqlInvoke "DELETE cfg.InstallState WHERE Name = N'HeartbeatEdge'" @{} 'nonquery'

        # 3. two claims within 15 minutes: the first is taken (the row inserted, pending until confirmed), the second refused
        $a = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-start' -NowUtc $script:T0 -RunId 'flow-sql'
        $a.Send | Should -BeTrue; $a.ClaimId | Should -Match '^[0-9a-f]{32}$'
        (& $script:SqlRow).pending | Should -BeTrue
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId $a.ClaimId -Sent $true
        $r = & $script:SqlRow
        $r.pending | Should -BeFalse -Because 'the 2xx confirmed it'
        $r.lastSentUtc | Should -Be $script:T0; $r.lastEdge | Should -Be 'run-start'; $r.lastRunId | Should -Be 'flow-sql'; $r.claimId | Should -Be $a.ClaimId
        $b = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(5) -RunId 'flow-sql'
        $b.Send | Should -BeFalse -Because 'the second claim within 15 minutes is refused by the SQL itself'
        $b.ClaimId | Should -BeNullOrEmpty
        $r = & $script:SqlRow
        $r.lastSentUtc | Should -Be $script:T0 -Because 'a refused claim changes nothing of the sent edge'
        $r.owed.edge | Should -Be 'run-end'; $r.owed.runId | Should -Be 'flow-sql'; $r.owed.notBeforeUtc | Should -Be $script:T0.AddMinutes(15)

        # 4. a claim past 15 minutes clears the owed edge; its send fails -> released (lastSentUtc, lastEdge and lastRunId back,
        #    the run-end owed again); only the claim's own id releases; a claim right after the release is allowed
        $c = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(20) -RunId 'flow-sql'
        $c.Send | Should -BeTrue; $c.PreviousOwed.edge | Should -Be 'run-end'
        (& $script:SqlRow).owed | Should -BeNullOrEmpty -Because 'the claim clears the owed edge in the same statement'
        $back = Get-SIHeartbeatEdgeOwedBack -Edge 'run-end' -RunId 'flow-sql' -Status 'failed' -PreviousOwed $c.PreviousOwed -NowUtc $script:T0.AddMinutes(20)
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId 'someone-else' -Sent $false -Owed $back
        (& $script:SqlRow).lastSentUtc | Should -Be $script:T0.AddMinutes(20) -Because 'only the claim''s own id releases it'
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId $c.ClaimId -Sent $false -Owed $back
        $r = & $script:SqlRow
        $r.lastSentUtc | Should -Be $script:T0 -Because 'the release gives the claim back'
        $r.lastEdge | Should -Be 'run-start'; $r.lastRunId | Should -Be 'flow-sql'
        $r.claimId | Should -BeNullOrEmpty; $r.pending | Should -BeFalse
        $r.owed.edge | Should -Be 'run-end'
        $d = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(21) -RunId 'flow-sql'
        $d.Send | Should -BeTrue -Because 'after the release the next claim is allowed'
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId $d.ClaimId -Sent $true
        (& $script:SqlRow).lastSentUtc | Should -Be $script:T0.AddMinutes(21)

        # 5. the same edge of the same run again (a cancel's + the runner's run-end) = one edge, even after 15 minutes
        $dup = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(40) -RunId 'flow-sql'
        $dup.Send | Should -BeFalse; $dup.Action | Should -Be 'dup'
        (& $script:SqlRow).lastSentUtc | Should -Be $script:T0.AddMinutes(21)

        # 6. the owed write, then the 2 h drop: owed kept with its raise time, dropped by the tick's rule, lastRunId kept
        $e = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'findings-stored' -NowUtc $script:T0.AddMinutes(25) -RunId 'flow-sql-2'
        $e.Send | Should -BeFalse
        $read = Read-SIHeartbeatEdgeRecord -Invoke $script:SqlInvoke
        $read.Record.owed.edge | Should -Be 'findings-stored'; $read.Record.owed.raisedUtc | Should -Be $script:T0.AddMinutes(25)
        $read.Record.lastRunId | Should -Be 'flow-sql'
        (Get-SIHeartbeatOwedDecision -Record $read.Record -NowUtc $script:T0.AddMinutes(25 + 121)).Action | Should -Be 'expire'
        Clear-SIHeartbeatEdgeOwed -Invoke $script:SqlInvoke -Read $read | Should -BeTrue
        $r = & $script:SqlRow
        $r.owed | Should -BeNullOrEmpty
        $r.lastRunId | Should -Be 'flow-sql' -Because 'the 2 h drop keeps lastRunId'
        $stale = [pscustomobject]@{ Raw = $read.Raw; Record = (ConvertFrom-SIHeartbeatEdgeRecord $read.Raw) }
        $stale.Record.lastRunId = 'overwritten'
        Clear-SIHeartbeatEdgeOwed -Invoke $script:SqlInvoke -Read $stale | Should -BeFalse -Because 'a write on a row that changed since its read is refused'
        (& $script:SqlRow).lastRunId | Should -Be 'flow-sql'

        # 7. a pending claim that never got its answer blocks for 5 minutes only; the edge before it counts again
        $p1 = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-start' -NowUtc $script:T0.AddMinutes(60) -RunId 'flow-p'
        $p1.Send | Should -BeTrue
        (Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(61) -RunId 'flow-p').Send | Should -BeFalse
        (Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(64) -RunId 'flow-p').Send | Should -BeFalse -Because 'a slow send still holds its claim'
        $p2 = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(66) -RunId 'flow-p'
        $p2.Send | Should -BeTrue -Because 'the unconfirmed claim is older than 5 minutes'
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId $p2.ClaimId -Sent $true
        $r = & $script:SqlRow
        $r.prevSentUtc | Should -Be $script:T0.AddMinutes(21) -Because 'the edge before the lost claim is the one before this'
        $r.prevEdge | Should -Be 'run-end'

        # 8. garbage: a lastSentUtc more than 5 minutes in the future, a broken JSON row -- the claim takes it and rewrites
        & $script:SqlSet1 '{"lastSentUtc":"2026-12-12T09:00:00Z","lastEdge":"run-end","lastRunId":"x"}'
        $f = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-start' -NowUtc $script:T0.AddMinutes(90) -RunId 'flow-f'
        $f.Send | Should -BeTrue
        $r = & $script:SqlRow
        $r.lastSentUtc | Should -Be $script:T0.AddMinutes(90); $r.prevSentUtc | Should -BeNullOrEmpty
        foreach ($bad in 'not json', '[1,2]') {
            & $script:SqlSet1 $bad
            (Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(120) -RunId 'flow-b').Send | Should -BeTrue -Because "row '$bad'"
            $raw = & $script:SqlRaw
            { $raw | ConvertFrom-Json -ErrorAction Stop } | Should -Not -Throw
            (ConvertFrom-SIHeartbeatEdgeRecord $raw).lastSentUtc | Should -Be $script:T0.AddMinutes(120)
        }
        # 9. N1: an execution killed after its run-end claim never loses the run-end -- the next claim (after 5 minutes) owes it
        #    again, keeps it in claimOwed until its own answer, and a failed send of that claim gives it back as owed
        & $script:SqlSet1 '{"lastSentUtc":"2026-12-11T13:00:00Z","lastEdge":"run-end","lastRunId":"flow-z","claimId":"","owed":{"edge":"findings-stored","runId":"flow-z2","notBeforeUtc":"2026-12-11T13:15:00Z","raisedUtc":"2026-12-11T13:05:00Z"}}'
        $k1 = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(200) -RunId 'flow-k'
        $k1.Send | Should -BeTrue
        $r = & $script:SqlRow
        $r.pending | Should -BeTrue; $r.owed | Should -BeNullOrEmpty
        $r.claimOwed.edge | Should -Be 'findings-stored' -Because 'the owed edge the claim cleared is kept until its answer'
        # killed: no answer. 6 minutes later another edge claims
        $k2 = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-start' -NowUtc $script:T0.AddMinutes(206) -RunId 'flow-k2'
        $k2.Send | Should -BeTrue
        $k2.PreviousOwed.edge | Should -Be 'run-end'; $k2.PreviousOwed.runId | Should -Be 'flow-k'
        $r = & $script:SqlRow
        $r.claimOwed.edge | Should -Be 'run-end' -Because 'the lost run-end rides on this claim until its 2xx'
        $r.claimOwed.runId | Should -Be 'flow-k'
        $r.prevSentUtc | Should -Be (& $script:Utc '2026-12-11T13:00:00') -Because 'the lost claim is not "the edge before"'
        $back = Get-SIHeartbeatEdgeOwedBack -Edge 'run-start' -RunId 'flow-k2' -Status 'failed' -PreviousOwed $k2.PreviousOwed -NowUtc $script:T0.AddMinutes(206)
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId $k2.ClaimId -Sent $false -Owed $back
        $r = & $script:SqlRow
        $r.owed.edge | Should -Be 'run-end'; $r.owed.runId | Should -Be 'flow-k'
        $r.claimOwed | Should -BeNullOrEmpty; $r.pending | Should -BeFalse
        # and a confirmed claim drops claimOwed
        $k3 = Request-SIHeartbeatEdge -Invoke $script:SqlInvoke -Edge 'run-end' -NowUtc $script:T0.AddMinutes(207) -RunId 'flow-k'
        $k3.Send | Should -BeTrue
        (& $script:SqlRow).claimOwed.runId | Should -Be 'flow-k'
        Complete-SIHeartbeatEdge -Invoke $script:SqlInvoke -ClaimId $k3.ClaimId -Sent $true
        $r = & $script:SqlRow
        $r.claimOwed | Should -BeNullOrEmpty; $r.owed | Should -BeNullOrEmpty; $r.pending | Should -BeFalse
        Get-SIHeartbeatEdgeRowValue (& $script:SqlInvoke "SELECT COUNT(*) AS N FROM cfg.InstallState" @{} 'reader') 'N' | Should -Be 1 -Because 'ONE row'
    }
}
