#Requires -Version 5.1
<#
    #1540 (framework SUPPORT-ACCESS-1 points 2 + 3; Invardia DESIGN ch 7, packages/core heartbeatstate.ts, live 1.0.1545):
      - SupportLevels   every identified heartbeat lists the levels the updater applies: exactly ["none","read","troubleshoot",
                        "setup"] -- the same list the updater's consent step applies (setup\_shared\SI-SupportPortalConsent.ps1)
      - SupportSessions the sessions THIS install's support grant job opened (its own record, cfg.InstallState
                        'SupportSessions'), newest first, AT MOST 20, in Invardia's shape { openedUtc, untilUtc, closedUtc,
                        level troubleshoot | setup, reason?, ticket?, openedBy? }; left out when the record cannot be read
      - the grant job records an OK open (the granted level, the read-back until, the request's reason / ticket / who) and an
        OK close (closedUtc on every session still running) BEFORE it starts the extra heartbeat
    The wire names are Invardia's exactly (a key it does not know is dropped silently). Offline; every seam is a stub.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    if (-not (Get-Command -Name Get-SISupportSessionsField -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\support-grant\SI-SupportGrant.ps1') }
    # SUPPORT-CHANGE-SIGNED-1 (#1667): these suites test what the job does AFTER the gate (the gate itself, with real
    # signatures, is SIv3-SupportChangeSigned.Tests.ps1) -- a script-scope stand-in that treats a valid raw request as verified
    function Test-SISupportGrantGate {
        param([AllowNull()][AllowEmptyString()][string]$Text, [datetime]$InsertedUtc = [datetime]::MinValue, [datetime]$NowUtc, [scriptblock]$Install, [scriptblock]$Signature)
        $r = ConvertFrom-SISupportGrantMessage -Text $Text -NowUtc $NowUtc
        if (-not $r.Ok) { return [pscustomobject]@{ Ok = $false; Code = ''; Why = $r.Why; Request = $null; Signed = $null } }
        $s = if ($r.Action -eq 'open') { [pscustomobject]@{ RequestId = ''; Nonce = ([guid]::NewGuid().ToString('N')); Ticket = $r.Ticket; RequestedBy = ''; KeyId = 'test-key'; IssuedUtc = $NowUtc; ExpiresUtc = $NowUtc.AddMinutes(15); ReceivedUtc = $InsertedUtc; Hours = 8 } } else { $null }
        [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Request = $r; Signed = $s }
    }
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SupportPortalConsent.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-04T10:07:00', [DateTimeKind]::Utc)
    function script:New-Ctx {
        [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
            Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.81'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 2
            InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
    }
    function script:Tick {
        param([AllowNull()][object[]]$Rows, [switch]$NoRows, [scriptblock]$Claim)
        $sent = New-Object System.Collections.Generic.List[string]
        $t = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $sent.Add(($Record | ConvertTo-Json -Depth 8 -Compress)); [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }.GetNewClosure()
        if (-not $Claim) { $Claim = { param($sql, $p, $mode) if ($sql -match 'HeartbeatJob') { @{ Claimed = 1 } } } }
        $a = @{ Context = (New-Ctx); Transport = $t; Now = $script:Now; ClaimInvoke = $Claim; HeartbeatCounts = { @{} }; SetupStepRows = @()
                SupportGrantStatus = { param($n) $null }; SupportSqlAccess = { param($n) $null }; FieldSwitch = @{} }
        if (-not $NoRows) { $a.SupportSessionRows = $Rows }
        $r = Send-SIHeartbeatTick @a
        [pscustomobject]@{ R = $r; Json = $(if ($sent.Count) { $sent[0] } else { '' }) }
    }
    function script:Session([int]$Minute, [string]$Level = 'troubleshoot', $Closed = $null) {
        $o = $script:Now.AddMinutes(-$Minute)
        [ordered]@{ openedUtc = $o.ToString('yyyy-MM-ddTHH:mm:ssZ'); untilUtc = $o.AddHours(8).ToString('yyyy-MM-ddTHH:mm:ssZ'); closedUtc = $Closed; level = $Level
                    reason = ('ticket work {0}' -f $Minute); ticket = ('INV-{0}' -f $Minute); openedBy = 'Invardia Support: op (session abc)' }
    }
    function script:Record([object[]]$Items) { @{ Value = (ConvertTo-Json -InputObject ([object[]]$Items) -Depth 4 -Compress) } }
    # round 2: a seam with EXACTLY the mode switch of the Pro settings store the heartbeat hands over (New-SIProSettingsStore,
    # engine\pro-settings\SI-ProSettings.ps1): 'reader' = the rows, 'scalar' = the first column of the first row, ANY other mode
    # runs the statement as a non-query and answers NOTHING (a test below holds that switch to the store's text)
    function script:New-ProStoreLike([scriptblock]$Backend) {
        { param($Sql, $Params, $Mode)
          $rows = @(& $Backend $Sql $Params | Where-Object { $null -ne $_ })
          switch ($Mode) {
              'reader' { return , $rows }
              'scalar' { if (-not $rows.Count) { return $null }; $r0 = $rows[0]; if ($r0 -is [System.Collections.IDictionary]) { return $r0[@($r0.Keys)[0]] }; return $r0 }
              default  { return }
          } }.GetNewClosure()
    }
}

Describe 'SupportLevels on the heartbeat' -Tag 'none' {
    It 'every identified heartbeat sends SupportLevels = ["none","read","troubleshoot","setup"], top level, exactly that name' {
        $x = Tick -Rows @()
        $x.R.Status | Should -Be 'sent'
        $x.Json | Should -Match ([regex]::Escape('"SupportLevels":["none","read","troubleshoot","setup"]'))
    }
    It 'the list the heartbeat sends IS the list the updater applies (the engine never loads the updater''s file)' {
        @(Get-SISupportLevelsWire) | Should -Be @(Get-SISupportPortalAppliedLevels)
        @(Get-SISupportLevelsWire) | Should -Contain 'read' -Because 'Invardia sends read only to an install that lists it'
    }
}

Describe 'SupportSessions on the heartbeat' {
    It 'the record goes as SupportSessions in Invardia''s shape: openedUtc, untilUtc, closedUtc, level, reason, ticket, openedBy' {
        $x = Tick -Rows @((Record @((Session 30 'setup'), (Session 600 'troubleshoot' '2026-12-03T23:00:00Z'))))
        $j = $x.Json
        $j | Should -Match '"SupportSessions":\[\{"openedUtc":"2026-12-04T09:37:00Z","untilUtc":"2026-12-04T17:37:00Z","closedUtc":null,"level":"setup","reason":"ticket work 30","ticket":"INV-30","openedBy":"Invardia Support: op \(session abc\)"\}'
        $j | Should -Match '"closedUtc":"2026-12-03T23:00:00Z"'
    }
    It 'AT MOST 20, newest first -- 25 on record = the 20 newest' {
        $many = @(1..25 | ForEach-Object { Session ($_ * 10) })
        $w = @(ConvertTo-SISupportSessionsWire -Record (Record $many).Value)
        $w.Count | Should -Be 20
        $w[0].openedUtc | Should -Be '2026-12-04T09:57:00Z'
        @($w | ForEach-Object { $_.openedUtc }) | Should -Be @($w | ForEach-Object { $_.openedUtc } | Sort-Object -Descending)
        $x = Tick -Rows @((Record $many))
        ([regex]::Matches($x.Json, '"openedUtc"')).Count | Should -Be 20
    }
    It 'nothing recorded = an empty list ([]); a record that cannot be read = the field LEFT OUT and the tick says why' {
        (Tick -Rows @(@{ Value = '' })).Json | Should -Match '"SupportSessions":\[\]'
        $bad = Tick -NoRows -Claim { param($sql, $p, $mode) if ($sql -match 'HeartbeatJob') { @{ Claimed = 1 } } elseif ($sql -match "Name = N'SupportSessions'") { throw 'refused' } }
        $bad.Json | Should -Not -Match '"SupportSessions"'
        $bad.Json | Should -Match '"SupportLevels"'
        $bad.R.Reason | Should -Match 'support sessions: not sent this time -- refused'
        (Tick -Rows @(@{ Value = 'not json' })).Json | Should -Not -Match '"SupportSessions"'
    }
    It 'read from the Pro database through the heartbeat''s own seam (cfg.InstallState SupportSessions)' {
        $seen = New-Object System.Collections.Generic.List[string]
        # made OUTSIDE the closure: a .GetNewClosure() block cannot see this file's helper functions
        $rec = Record @((Session 5))
        # the heartbeat's REAL kind of seam (round 2: it runs 'rows' as a non-query and answers nothing -- SupportSessions went as [])
        $store = New-ProStoreLike { param($sql, $p) if ($sql -match "Name = N'SupportSessions'") { $rec } }.GetNewClosure()
        $claim = { param($sql, $p, $mode) if ($sql -match 'HeartbeatJob') { return @{ Claimed = 1 } }; if ($sql -match "Name = N'SupportSessions'") { $seen.Add($mode) }; & $store $sql $p $mode }.GetNewClosure()
        $x = Tick -NoRows -Claim $claim
        @($seen) | Should -Be @('scalar') -Because 'the one mode both seam kinds run as a read'
        $x.Json | Should -Match '"SupportSessions":\[\{"openedUtc":"2026-12-04T10:02:00Z"'
    }
    It 'an entry off the shape is left out; a field off the shape leaves that key alone out' {
        $odd = @((Session 1 'admin'), ([ordered]@{ openedUtc = 'x'; untilUtc = '2026-12-04T11:00:00Z'; level = 'setup' }),
                 ([ordered]@{ openedUtc = '2026-12-04T09:00:00Z'; untilUtc = '2026-12-04T11:00:00Z'; level = 'setup'; ticket = 'bad ticket!'; reason = "two`nlines"; openedBy = ('x' * 300) }))
        $w = @(ConvertTo-SISupportSessionsWire -Record (Record $odd).Value)
        $w.Count | Should -Be 1
        @($w[0].PSObject.Properties.Name) | Should -Be @('openedUtc', 'untilUtc', 'closedUtc', 'level')
    }
}

Describe 'the grant job records the sessions it opened' {
    It 'an OK open adds the session first (granted level, read-back until, reason / ticket / who); an OK close closes every running one' {
        $open = [pscustomobject]@{ event = 'support.granted'; action = 'open'; level = 'troubleshoot'; untilUtc = '2026-12-04T18:00:00Z'; result = 'ok'; atUtc = '2026-12-04T10:00:00Z'; reason = 'INV-7 slow run'; ticket = 'INV-7'; openedBy = 'Invardia Support: op (session s1)' }
        $l1 = @(Add-SISupportSessionEvent -Sessions @() -Event $open)
        $l1.Count | Should -Be 1
        $l1[0].level | Should -Be 'troubleshoot'; $l1[0].untilUtc | Should -Be '2026-12-04T18:00:00Z'; $l1[0].closedUtc | Should -BeNullOrEmpty
        $l1[0].reason | Should -Be 'INV-7 slow run'; $l1[0].ticket | Should -Be 'INV-7'; $l1[0].openedBy | Should -Match 'session s1'
        $old = [pscustomobject][ordered]@{ openedUtc = '2026-12-03T01:00:00Z'; untilUtc = '2026-12-03T09:00:00Z'; closedUtc = $null; level = 'setup' }
        $close = [pscustomobject]@{ event = 'support.revoked'; action = 'close'; level = 'troubleshoot'; untilUtc = '2026-12-04T11:00:00Z'; result = 'ok'; atUtc = '2026-12-04T11:00:00Z' }
        $l2 = @(Add-SISupportSessionEvent -Sessions @($l1 + $old) -Event $close)
        $l2[0].closedUtc | Should -Be '2026-12-04T11:00:00Z'
        @($l2 | Where-Object { $_.openedUtc -eq '2026-12-03T01:00:00Z' })[0].closedUtc | Should -BeNullOrEmpty -Because 'one that ended by itself at its until stays closedUtc null'
        $fail = [pscustomobject]@{ action = 'open'; level = 'setup'; untilUtc = '2026-12-04T18:00:00Z'; result = 'no-consent'; atUtc = '2026-12-04T12:00:00Z' }
        @(Add-SISupportSessionEvent -Sessions $l2 -Event $fail).Count | Should -Be $l2.Count -Because 'a refused open is no session'
    }
    It 'the 21st open keeps the newest 20' {
        $list = @()
        foreach ($i in 1..21) {
            $at = $script:Now.AddMinutes($i).ToString('yyyy-MM-ddTHH:mm:ssZ')
            $list = @(Add-SISupportSessionEvent -Sessions $list -Event ([pscustomobject]@{ action = 'open'; level = 'setup'; untilUtc = $script:Now.AddHours(8).ToString('yyyy-MM-ddTHH:mm:ssZ'); result = 'ok'; atUtc = $at }))
        }
        $list.Count | Should -Be 20
        $list[0].openedUtc | Should -Be $script:Now.AddMinutes(21).ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    It 'Save-SISupportSessionEvent: reads the record, writes it back in cfg.InstallState SupportSessions (the engine''s own grants), never throws' {
        $box = @{ Value = ''; Writes = 0 }
        # through the Pro settings store's exact mode switch (the heartbeat records its close with it -- round 2)
        $db = New-ProStoreLike { param($Sql, $Params)
                if ($Sql -match '^SELECT ISNULL') { return @{ Value = $box.Value } }
                # compare and swap, as the statement does: written only when the record still reads what was read
                if ($Sql -match 'AND Value = @Prev' -and $Sql -match "INSERT cfg\.InstallState") {
                    if ($box.Value -eq $Params.Prev) { $box.Value = $Params.Value; $box.Writes++; return @{ Saved = 1 } }
                    return @{ Saved = 0 }
                } }.GetNewClosure()
        $ev = [pscustomobject]@{ action = 'open'; level = 'setup'; untilUtc = '2026-12-04T18:00:00Z'; result = 'ok'; atUtc = '2026-12-04T10:00:00Z'; reason = 'r'; ticket = 'T-1'; openedBy = 'op' }
        (Save-SISupportSessionEvent -Invoke $db -Event $ev) | Should -Match 'open is recorded \(1 session'
        $box.Writes | Should -Be 1
        (Get-SISupportSessionsField -Rows @(@{ Value = $box.Value })).Wire[0].ticket | Should -Be 'T-1'
        { Save-SISupportSessionEvent -Invoke { throw 'down' } -Event $ev } | Should -Not -Throw
        (Save-SISupportSessionEvent -Invoke { throw 'down' } -Event $ev) | Should -Match 'could not be written'
        (Get-SISupportSessionRecordSaveSql) | Should -Not -Match '(?i)\b(DELETE|DROP|MERGE|ALTER)\b'
        (Get-SISupportSessionRecordReadSql) | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE)\b'
        # the record seam (New-SIRecordSqlInvoke: scalar = ExecuteScalar) gives the same record
        $box2 = @{ Value = '' }
        $rec2 = { param($Sql, $Params, $Mode) if ($Mode -ne 'scalar') { throw "the record is read and written in mode scalar, not $Mode" }
                  if ($Sql -match '^SELECT ISNULL') { return $box2.Value }
                  if ($box2.Value -eq $Params.Prev) { $box2.Value = $Params.Value; return 1 }; 0 }.GetNewClosure()
        (Save-SISupportSessionEvent -Invoke $rec2 -Event $ev) | Should -Match 'open is recorded'
        (Get-SISupportSessionsField -Invoke $rec2).Wire[0].ticket | Should -Be 'T-1'
    }
    It 'round 2: the stub above IS the Pro settings store''s mode switch (reader / scalar / anything else a non-query with no answer)' {
        $ps = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettings.ps1'))
        $ps | Should -Match "(?s)switch \(\`$mode\) \{\s*'reader' \{.{0,600}\}\s*'scalar' \{ \`$cmd\.ExecuteScalar\(\) \}\s*default  \{ \[void\]\`$cmd\.ExecuteNonQuery\(\) \}"
        # and the heartbeat really hands that store to the session read and the close's record
        $hb = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $hb | Should -Match 'Get-SISupportSessionsField -Invoke \$proInvoke'
        $hb | Should -Match 'Save-SISupportSessionEvent -Invoke \$proInvoke'
    }
    It 'the job''s report carries the request''s reason / ticket / who; the job script records BEFORE it starts the extra heartbeat' {
        $got = New-Object System.Collections.Generic.List[object]
        # not named $req: the job has a variable of that name, and a plain block would read the job's
        $msgText = '{"SI_SUPPORT_ACTION":"open","SI_SUPPORT_LEVEL":"setup","SI_SUPPORT_MAXUNTIL":"' + $script:Now.AddHours(2).ToString('yyyy-MM-ddTHH:mm:ssZ') + '","SI_SUPPORT_REASON":"INV-9 look","SI_SUPPORT_TICKET":"INV-9","SI_AUDIT_STARTED_BY":"Invardia Support: op (session z)"}'
        $dbs = [ordered]@{ pro = { param($Sql, $Params, $Mode) if ($Sql -match 'SupportGrantOpen') { , @(@{ LevelGranted = 'troubleshoot'; RoleName = 'db_datareader'; RoleHeld = 1; UntilUtc = '2026-12-04T12:07:00Z'; ReadOnlyHeld = 1 }) } elseif ($Sql -match 'SupportGrantSweep') { , @(@{ Closed = 0; RolesRemoved = 0 }) } } }
        $msgAt = $script:Now
        $r = Invoke-SISupportGrantJob -Databases $dbs -Receive { @([pscustomobject]@{ Id = [guid]::NewGuid().ToString(); PopReceipt = 'p'; Inserted = $msgAt; Text = $msgText }) }.GetNewClosure() -NowUtc $script:Now -Report { param($e) $got.Add($e) }.GetNewClosure()
        $r.Result | Should -Be 'ok'
        $got.Count | Should -Be 1
        $got[0].reason | Should -Be 'INV-9 look'; $got[0].ticket | Should -Be 'INV-9'; $got[0].openedBy | Should -Match 'session z'
        $got[0].level | Should -Be 'troubleshoot' -Because 'the GRANTED level, not the asked one'
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\support-grant\Invoke-SISupportGrant.ps1'))
        $s.IndexOf('Save-SISupportSessionEvent -Invoke (@($dbs.Values)[0]) -Event $Event') | Should -BeGreaterThan 0
        $s.IndexOf('Save-SISupportSessionEvent') | Should -BeLessThan $s.IndexOf('$hb = Start-SISupportAccessHeartbeat')
    }
}

Describe '#1540 (b) support goes down -> an open grant is closed at once (the heartbeat)' {
    BeforeAll {
        if (-not (Get-Command -Name Get-SISupportFromAnswer -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1') }
        function script:St([int]$Open, [string]$Consent = 'troubleshoot') {
            $row = [pscustomobject]@{ Database = 'pro'; Signed = 1; Consent = $(if ($Consent) { $Consent } else { $null }); UserPresent = 1; ReadOnlyHeld = 1; JitOpen = $Open; JitUntilUtc = '2026-12-04T12:00:00Z'; JitLevel = $(if ($Open) { 'troubleshoot' } else { $null }); JitOverdue = 0; StandingOwner = 0 }
            [pscustomobject]@{ Wire = [ordered]@{ readOnly = $true; jitOpen = [bool]$Open; jitUntil = $null; jitLevel = $null; checkedUtc = '2026-12-04T10:00:00Z' }; Text = ''; Rows = @($row); Unread = 0 }
        }
    }
    It 'Invardia''s answer: support.state and supportConsent.level read exactly; absent or off the list = '''' (never closed)' {
        $a = Get-SISupportFromAnswer ([pscustomobject]@{ support = [pscustomobject]@{ state = 'closed' }; supportConsent = [pscustomobject]@{ level = 'read' } })
        $a.State | Should -Be 'closed'; $a.Level | Should -Be 'read'
        $b = Get-SISupportFromAnswer ([pscustomobject]@{ supersededBy = 'x' })
        $b.State | Should -Be ''; $b.Level | Should -Be ''
        (Get-SISupportFromAnswer ([pscustomobject]@{ support = [pscustomobject]@{ state = 'weird' }; supportConsent = [pscustomobject]@{ level = 'admin' } })).State | Should -Be ''
        (Get-SISupportFromAnswer $null).Level | Should -Be ''
    }
    It 'the decision: close only while a grant is open, when the level went to read / none, the session is closed, or the consent row is gone' {
        $A = '2026-12-04T10:00:00Z'
        Get-SISupportCloseReason -Status (St 1) -AnswerState 'open' -AnswerLevel 'read' -AnswerUtc $A -ProDatabase 'pro' | Should -Match 'Read only'
        Get-SISupportCloseReason -Status (St 1) -AnswerState 'open' -AnswerLevel 'none' -AnswerUtc $A -ProDatabase 'pro' | Should -Match 'None'
        Get-SISupportCloseReason -Status (St 1) -AnswerState 'closed' -AnswerLevel 'troubleshoot' -AnswerUtc $A -ProDatabase 'pro' | Should -Match 'support session is closed'
        Get-SISupportCloseReason -Status (St 1 '') -AnswerState '' -AnswerLevel '' -ProDatabase 'pro' | Should -Match 'support consent is now Read only or None'
        Get-SISupportCloseReason -Status (St 1) -AnswerState 'open' -AnswerLevel 'troubleshoot' -AnswerUtc $A -ProDatabase 'pro' | Should -BeNullOrEmpty
        Get-SISupportCloseReason -Status (St 1) -AnswerState '' -AnswerLevel '' -AnswerUtc $A -ProDatabase 'pro' | Should -BeNullOrEmpty -Because 'no answer is never closed'
        Get-SISupportCloseReason -Status (St 0) -AnswerState 'closed' -AnswerLevel 'none' -AnswerUtc $A -ProDatabase 'pro' | Should -BeNullOrEmpty -Because 'nothing open, nothing to close'
        Get-SISupportCloseReason -Status $null -AnswerState 'closed' -AnswerLevel 'none' -AnswerUtc $A -ProDatabase 'pro' | Should -BeNullOrEmpty
        Get-SISupportCloseReason -Status (St 1) -AnswerState 'closed' -AnswerLevel 'read' -ProDatabase 'pro' | Should -BeNullOrEmpty -Because 'an answer without its time is not used'
    }
    It 'round 2: a STALE answer never closes a FRESH session -- only grants opened before the answer was received are judged by it' {
        $A = '2026-12-04T10:00:00Z'
        $before = [pscustomobject][ordered]@{ openedUtc = '2026-12-04T09:00:00Z'; untilUtc = '2026-12-04T17:00:00Z'; closedUtc = $null; level = 'troubleshoot' }
        $after = [pscustomobject][ordered]@{ openedUtc = '2026-12-04T10:05:00Z'; untilUtc = '2026-12-04T18:05:00Z'; closedUtc = $null; level = 'troubleshoot' }
        $atSame = [pscustomobject][ordered]@{ openedUtc = $A; untilUtc = '2026-12-04T18:00:00Z'; closedUtc = $null; level = 'troubleshoot' }
        $closedAfter = [pscustomobject][ordered]@{ openedUtc = '2026-12-04T10:05:00Z'; untilUtc = '2026-12-04T18:05:00Z'; closedUtc = '2026-12-04T10:20:00Z'; level = 'setup' }
        foreach ($ans in @(@('closed', 'troubleshoot'), @('open', 'read'), @('open', 'none'))) {
            Get-SISupportCloseReason -Status (St 1) -AnswerState $ans[0] -AnswerLevel $ans[1] -AnswerUtc $A -Sessions @($before) -ProDatabase 'pro' | Should -Not -BeNullOrEmpty -Because 'opened before the answer'
            Get-SISupportCloseReason -Status (St 1) -AnswerState $ans[0] -AnswerLevel $ans[1] -AnswerUtc $A -Sessions @($after, $before) -ProDatabase 'pro' | Should -BeNullOrEmpty -Because 'a session opened AFTER the answer is the next answer''s to judge'
            Get-SISupportCloseReason -Status (St 1) -AnswerState $ans[0] -AnswerLevel $ans[1] -AnswerUtc $A -Sessions @($atSame) -ProDatabase 'pro' | Should -BeNullOrEmpty -Because 'opened at the answer''s second'
            Get-SISupportCloseReason -Status (St 1) -AnswerState $ans[0] -AnswerLevel $ans[1] -AnswerUtc $A -Sessions @($closedAfter, $before) -ProDatabase 'pro' | Should -Not -BeNullOrEmpty -Because 'a later session that is already closed does not hold it'
        }
        # the consent row gone is reason enough, whatever the answer's age
        Get-SISupportCloseReason -Status (St 1 '') -AnswerState 'closed' -AnswerLevel 'read' -AnswerUtc $A -Sessions @($after) -ProDatabase 'pro' | Should -Match 'support consent is now Read only or None'
    }
    It 'round 2: the consent is read from the Pro database''s OWN row (by name); no Pro row (a failed read) = the consent reason is not used' {
        $pro = [pscustomobject]@{ Database = 'si-pro'; Signed = 1; Consent = 'troubleshoot'; UserPresent = 1; ReadOnlyHeld = 1; JitOpen = 1 }
        $led = [pscustomobject]@{ Database = 'si-ledger'; Signed = 1; Consent = $null; UserPresent = 1; ReadOnlyHeld = 1; JitOpen = 1 }
        $w = [ordered]@{ readOnly = $true; jitOpen = $true; jitUntil = $null; jitLevel = 'troubleshoot'; checkedUtc = '2026-12-04T10:00:00Z' }
        Get-SISupportCloseReason -Status ([pscustomobject]@{ Wire = $w; Rows = @($led, $pro); Unread = 0 }) -ProDatabase 'si-pro' | Should -BeNullOrEmpty -Because 'the ledger answers first without a consent row; the Pro row decides'
        Get-SISupportCloseReason -Status ([pscustomobject]@{ Wire = $w; Rows = @($led); Unread = 1 }) -ProDatabase 'si-pro' | Should -BeNullOrEmpty -Because 'the Pro database could not be read: never another row in its place'
        $pro2 = [pscustomobject]@{ Database = 'si-pro'; Signed = 1; Consent = $null; UserPresent = 1; ReadOnlyHeld = 1; JitOpen = 1 }
        Get-SISupportCloseReason -Status ([pscustomobject]@{ Wire = $w; Rows = @($led, $pro2); Unread = 0 }) -ProDatabase 'si-pro' | Should -Match 'support consent is now'
    }
    It 'the close: the signed close on EVERY database (the same call as an explicit close), counted, one plain line; a database that fails is named' {
        $calls = New-Object System.Collections.Generic.List[string]
        $ok = { param($Sql, $Params, $Mode) $calls.Add($Sql + '|' + $Params.StartedBy + '|' + $Params.Reason); , @(@{ Closed = 1; RolesRemoved = 1; SessionsEnded = 1; SessionsNotEnded = 0; RolesStillHeld = 0 }) }.GetNewClosure()
        $r = Invoke-SISupportGrantCloseNow -Databases ([ordered]@{ pro = $ok; ledger = $ok }) -Reason 'Invardia says the support session is closed'
        $calls.Count | Should -Be 2
        $calls[0] | Should -Match ([regex]::Escape((Get-SISupportGrantCallSql -Name Close)))
        $calls[0] | Should -Match '\|caj-si-heartbeat\|closed at once: Invardia says'
        $r.Closed | Should -Be 2; $r.RolesRemoved | Should -Be 2; $r.SessionsEnded | Should -Be 2; @($r.Failed).Count | Should -Be 0
        $r.Line | Should -Be 'support access: closed at once -- Invardia says the support session is closed: 2 open grant marker(s) closed, 2 role membership(s) removed, 2 session(s) of the Support app ended; the read-only access stays (at support level None the database setup job removes it)'
        $bad = Invoke-SISupportGrantCloseNow -Databases ([ordered]@{ pro = $ok; ledger = { throw 'login failed' } }) -Reason 'x'
        @($bad.Failed).Count | Should -Be 1; $bad.Line | Should -Match 'NOT everywhere: ledger: login failed'
    }
    It 'WIRING: the heartbeat closes after its sweep from the tick''s answer, records the close and sends the extra heartbeat; the uplink keeps the answer' {
        $hb = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $hb | Should -Match '(?s)Invoke-SISupportGrantSweep.{0,2500}Get-SISupportCloseReason -Status \(Get-SISupportGrantStatus -Databases \$sgDbs.{0,300}SupportState.{0,200}SupportLevel'
        $hb | Should -Match 'Invoke-SISupportGrantCloseNow -Databases \$sgDbs -Reason \$why'
        # round 2: the answer's time and the Pro database by name go in; the close has its own try, before the sweep's extra heartbeat
        $hb | Should -Match '-AnswerUtc \$\(if \(\$r -and \$r\.PSObject\.Properties\[''SupportAnswerUtc''\]\)'
        $hb | Should -Match '-Sessions \$sess -ProDatabase \(\[string\]@\(\$sgDbs\.Keys\)\[0\]\)'
        $hb | Should -Match '(?s)\} catch \{ & \$say ''WARN'' \(''support access: the close when support went down could not run.{0,200}if \(\[int\]\$sg\.Closed -gt 0'
        $hb | Should -Match "Save-SISupportSessionEvent -Invoke \`$proInvoke -Event \(\[pscustomobject\]@\{ action = 'close'"
        $hb | Should -Match '\[int\]\$sg\.Closed -gt 0 -or \(\$cn -and \[int\]\$cn\.Closed -gt 0\)'
        $ts = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1'))
        $ts | Should -Match 'SupportState = \$sup\.State; SupportLevel = \$sup\.Level'
        $hj = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1'))
        $hj | Should -Match "Add-Member -NotePropertyName 'SupportState'"
    }
}
Describe '#1540 review round 1: a level that drops WHILE a session opens is caught by the grant job' {
    It 'the open reads the consent before its lock: after the open the job reads the consent again -- gone = closed at once (no-consent, no session recorded)' {
        $closes = New-Object System.Collections.Generic.List[string]
        $got = New-Object System.Collections.Generic.List[object]
        $at = $script:Now
        $msg = '{"SI_SUPPORT_ACTION":"open","SI_SUPPORT_LEVEL":"troubleshoot","SI_SUPPORT_MAXUNTIL":"' + $at.AddHours(2).ToString('yyyy-MM-ddTHH:mm:ssZ') + '","SI_SUPPORT_REASON":"INV-1 look"}'
        foreach ($consent in @($null, 'troubleshoot')) {
            $closes.Clear(); $got.Clear()
            $c = $consent
            $db = { param($Sql, $Params, $Mode)
                    if ($Sql -match 'SupportGrantOpen') { return , @(@{ LevelGranted = 'troubleshoot'; RoleName = 'db_datareader'; RoleHeld = 1; UntilUtc = '2026-12-04T12:07:00Z'; ReadOnlyHeld = 1 }) }
                    if ($Sql -match 'SupportGrantClose') { $closes.Add([string]$Params.Reason); return , @(@{ Closed = 1; RolesRemoved = 1; SessionsEnded = 0; SessionsNotEnded = 0; RolesStillHeld = 0 }) }
                    if ($Sql -match 'SupportGrantStatus') { return , @(@{ Database = 'pro'; Signed = 1; Consent = $c; UserPresent = 1; ReadOnlyHeld = 1; JitOpen = 1 }) }
                    if ($Sql -match 'SupportGrantSweep') { return , @(@{ Closed = 0; RolesRemoved = 0 }) } }.GetNewClosure()
            $r = Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $db }) -Receive { @([pscustomobject]@{ Id = [guid]::NewGuid().ToString(); PopReceipt = 'p'; Inserted = $at; Text = $msg }) }.GetNewClosure() -NowUtc $at -Report { param($e) $got.Add($e) }.GetNewClosure()
            if ($null -eq $consent) {
                $r.Result | Should -Be 'no-consent'
                $closes.Count | Should -Be 1; $closes[0] | Should -Match 'closed at once: the support consent was withdrawn while the session opened'
                $got[0].result | Should -Be 'no-consent' -Because 'a refused open is no session in the record'
            } else {
                $r.Result | Should -Be 'ok'; $closes.Count | Should -Be 0
            }
        }
    }
}