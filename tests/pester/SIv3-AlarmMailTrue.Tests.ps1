#Requires -Version 5.1
<#
    SecurityInsight -- AN ALARM MAIL IS TRUE AT THE MOMENT IT IS SENT (framework MAIL-TRUE-BEFORE-SENT-1, owner 2026-12-19:
    "get the emails right, as it spreads bad vipes that you send emails which after analyzing are wrong").

    What must hold (every transport is a stub; nothing is mailed):
      - ONE list of SI's own alarm kinds (config\alarm-mails.locked.json): each kind says what it means, its source, what
        "read again" means, who gets it, what happens while it stays true, what real case would NOT send it, its counter of
        wrong ones and its true / false tests;
      - EVERY call of the mail transport in SI's PowerShell is on the list (file and number of calls), named as an alarm kind
        or a normal report -- a new sender, or a kind on no list, fails here;
      - right before an alarm leaves, its claim is read again: no longer true = not sent and counted (MailState 'not-true');
        the read failing = NOT mailed to a person (rule point 5): MailState 'not-checked' and ONE warning line in the report to
        Invardia naming the kind ("could not be checked again") -- never silent;
      - every guard is listed with: its mail goes to the customer, its measure can change within minutes; those that are both
        (the flow's jobs that did not start / were interrupted) wait ONE re-measure of 60-120 s (Invardia ruling 2026-12-19);
      - nothing real is silent: a claim that still holds is mailed (guard, web guard, data quality).
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:SavedEndpointEnv = $env:SI_TELEMETRY_ENDPOINT
    $env:SI_TELEMETRY_ENDPOINT = 'https://127.0.0.1:9/api/uplink/v1/report'
    . (Join-Path $script:SIRoot 'engine/_shared/SI-MailLayout.ps1')
    . (Join-Path $script:SIRoot 'engine/_shared/SI-MailTransport.ps1')
    . (Join-Path $script:SIRoot 'engine/_shared/SI-Guard.ps1')
    . (Join-Path $script:SIRoot 'engine/_shared/SI-AlarmMail.ps1')
    . (Join-Path $script:SIRoot 'engine/pro-data/_shared/SI-DataQuality.ps1')
    function Test-SIGuardDefaultOn { param([string]$GuardId) $true }
    $script:List = Get-Content -LiteralPath (Join-Path $script:SIRoot 'config/alarm-mails.locked.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:Read = { param([string]$rel) [IO.File]::ReadAllText((Join-Path $script:SIRoot $rel)) }
    $script:Quiet = { param($l, $m) }
}

AfterAll { $env:SI_TELEMETRY_ENDPOINT = $script:SavedEndpointEnv }

Describe 'the one list of SecurityInsight''s alarm kinds' -Tag 'none' {
    It 'every kind says what it means, its source, what "read again" means, who gets it, what happens while it stays true and what would not send it' {
        $kinds = @($script:List.kinds)
        $kinds.Count | Should -BeGreaterThan 0
        @($kinds.kind | Sort-Object -Unique).Count | Should -Be $kinds.Count -Because 'a kind is listed once'
        foreach ($k in $kinds) {
            foreach ($f in 'kind', 'meaning', 'sender', 'source', 'recheck', 'recipients', 'whenStillTrue', 'notSentWhen', 'wrongCounter', 'owner') {
                "$($k.$f)".Trim() | Should -Not -BeNullOrEmpty -Because ("kind '{0}' needs '{1}' (MAIL-TRUE-BEFORE-SENT-1 point 7)" -f $k.kind, $f)
            }
            "$($k.tests.trueCase)".Trim() | Should -Not -BeNullOrEmpty -Because ("kind '{0}' needs a test with a real true case" -f $k.kind)
            "$($k.tests.falseCase)".Trim() | Should -Not -BeNullOrEmpty -Because ("kind '{0}' needs a test with a real false case" -f $k.kind)
            foreach ($t in @($k.tests.trueCase, $k.tests.falseCase)) {
                $suite = ("$t" -split '[\s:]')[0]
                (Test-Path -LiteralPath (Join-Path $script:SIRoot ("tests/pester/{0}.Tests.ps1" -f $suite))) | Should -BeTrue -Because ("kind '{0}' names the suite {1}" -f $k.kind, $suite)
            }
        }
    }

    It 'EVERY call of the mail transport in SecurityInsight''s PowerShell is on the list -- a sender on no list fails here' {
        $rx = [regex]'(?<![\w-])(Send-SIMail|Send-SIGuardMailDefault|Send-SICloseLoopMail)\s+-(Settings|Smtp)\b'
        $found = @{}
        foreach ($f in Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Filter '*.ps1') {
            $rel = $f.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/')
            if ($rel -like 'tests/*') { continue }
            $n = 0
            foreach ($line in [IO.File]::ReadAllLines($f.FullName)) { if ($line -notmatch '^\s*#' -and $rx.IsMatch($line)) { $n++ } }
            if ($n) { $found[$rel] = $n }
        }
        $listed = @{}; foreach ($s in @($script:List.senders)) { $listed[[string]$s.file] = [int]$s.calls }
        foreach ($k in $found.Keys) {
            $listed.ContainsKey($k) | Should -BeTrue -Because ("{0} sends mail and is on no list -- add it to config/alarm-mails.locked.json as an alarm kind or a report" -f $k)
            $listed[$k] | Should -Be $found[$k] -Because ("{0} has {1} mail call(s); each must be named on the list" -f $k, $found[$k])
        }
        foreach ($k in $listed.Keys) { $found.ContainsKey($k) | Should -BeTrue -Because ("{0} is listed as a mail sender but sends nothing (out of date list)" -f $k) }
    }

    It 'every kind a sender names is a listed kind, every listed kind has a sender, and every recheck names a listed kind' {
        $names = @($script:List.kinds.kind)
        $used = @($script:List.senders | ForEach-Object { @($_.kinds) } | Where-Object { $_ })
        foreach ($u in $used) { $names | Should -Contain $u }
        foreach ($n in $names) { $used | Should -Contain $n }
        $rx = [regex]"Invoke-SIAlarmRecheck\s+-Kind\s+'([^']+)'"
        $calls = 0
        foreach ($f in Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Filter '*.ps1') {
            $rel = $f.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/')
            if ($rel -like 'tests/*') { continue }
            foreach ($m in $rx.Matches([IO.File]::ReadAllText($f.FullName))) { $calls++; $names | Should -Contain $m.Groups[1].Value -Because ("{0}: an alarm mail of a kind on no list" -f $rel) }
        }
        $calls | Should -BeGreaterOrEqual 3 -Because 'the guard, the web guard and the data-quality mail each read again before they send'
    }

    It 'a kind that is not on the list is known as such' {
        Test-SIAlarmKindKnown -Kind 'guard' | Should -BeTrue
        Test-SIAlarmKindKnown -Kind 'made-up-alarm' | Should -BeFalse
        (Invoke-SIAlarmRecheck -Kind 'made-up-alarm' -Log $script:Quiet).Known | Should -BeFalse
    }

    It 'the counters of wrong alarms are readable SQL and write nothing' {
        foreach ($k in 'guard', 'guard-web', 'data-quality') {
            (Get-SIAlarmWrongCountSql -Kind $k -NotChecked) | Should -Match "MailState = N'not-checked'"
            $q = Get-SIAlarmWrongCountSql -Kind $k
            $q | Should -Match "MailState = N'not-true'"
            $q | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE|DROP|TRUNCATE|MERGE|ALTER)\b'
        }
    }

    It 'every guard is listed: its mail goes to the customer, its measure can change within minutes, and the re-measure where both' {
        $cat = Get-Content -LiteralPath (Join-Path $script:SIRoot 'config/guard-catalog.locked.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $listed = @($script:List.guards)
        foreach ($g in @($cat.guards)) { @($listed | Where-Object { $_.guard -eq $g.id }).Count | Should -Be 1 -Because ("guard {0} must be classified once" -f $g.id) }
        $listed.Count | Should -Be @($cat.guards).Count
        foreach ($r in $listed) {
            $both = ([string]$r.customerMail -like 'yes*') -and ([string]$r.changesWithinMinutes -like 'yes*')
            ([string]$r.remeasure -like 'built*') | Should -Be $both -Because ("{0}: a re-measure exactly where the mail goes to the customer and the measure can change within minutes" -f $r.guard)
        }
        @($listed | Where-Object { $_.remeasure -like 'built*' }).guard | Sort-Object | Should -Be @('flow.step.interrupted', 'flow.step.start-failed')
    }
}

Describe 'read again right before sending' {
    It 'still true = send; no longer true = not sent and counted; the read failing = NOT mailed, ''not-checked'', one report line naming the kind' {
        $global:SI_AlarmNotTrue = $null; $global:SI_AlarmNotChecked = $null
        $t = Invoke-SIAlarmRecheck -Kind 'guard' -Check { $true } -Log $script:Quiet
        ($t.State, $t.Send, $t.MailState) | Should -Be @('true', $true, '')
        $f = Invoke-SIAlarmRecheck -Kind 'guard' -Check { @{ True = $false; Why = 'cleared' } } -Log $script:Quiet
        ($f.State, $f.Send, $f.MailState, $f.Why) | Should -Be @('not-true', $false, 'not-true', 'cleared')
        $global:SI_AlarmNotTrue['guard'] | Should -Be 1
        $u = Invoke-SIAlarmRecheck -Kind 'data-quality' -Check { throw 'Login failed.' } -Log $script:Quiet
        ($u.State, $u.Send, $u.MailState) | Should -Be @('unchecked', $false, 'not-checked')
        $u.Report | Should -Be 'alarm mail data-quality: could not be checked again (Login failed.) -- not mailed to a person; for the team to look at'
        @($global:SI_AlarmNotChecked).Count | Should -Be 1
        $global:SI_AlarmNotChecked[0] | Should -Be $u.Report
        (Invoke-SIAlarmRecheck -Kind 'guard' -Check { $null } -Log $script:Quiet).MailState | Should -Be 'not-checked' -Because 'no answer is not "no longer true"'
    }
}

Describe 'a guard mail from a job (kind guard)' {
    BeforeEach {
        $script:Mails = New-Object System.Collections.Generic.List[object]
        $script:Reports = New-Object System.Collections.Generic.List[object]
        $script:Health = New-Object System.Collections.Generic.List[object]
        $global:SI_AlarmNotChecked = $null; $global:SI_TelemetryHalted = $false
        $script:Ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
            Edition = 'pro'; LicenceState = 'valid'; Version = '3.0.0'; Hosting = 'vm'; RuntimeIdentity = 'mi-vm'; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = '' }
        $script:Fire = {
            param([scriptblock]$Recheck)
            $a = @{ GuardId = 'exemption.bulk.refused'; Outcome = 'refused'; Subject = 'Comment'; Detail = 'no narrowing filter'; RunId = ('r-' + [guid]::NewGuid())
                    StateStore = (New-SIGuardMemoryStateStore); MailTransport = { param($to, $s, $h, $p) $script:Mails.Add([pscustomobject]@{ To = $to; Subject = $s; Html = $h }); $true }
                    TelemetryContext = $script:Ctx; TelemetryTransport = { param($Record, $e, $c, $t) $script:Reports.Add($Record); [pscustomobject]@{ Status = 'ok' } }
                    RunHealth = { param($c, $e, $m, $h) $script:Health.Add($m) }
                    Globals = @{ MailTo = 'ops@x.test'; SI_Telemetry_Enabled = $true }; Log = $script:Quiet }
            if ($Recheck) { $a['Recheck'] = $Recheck }
            Send-SIGuardEvent @a
        }
    }
    It 'stays true: mailed (nothing real is silent)' {
        (& $script:Fire { $true }).Mail.State | Should -Be 'sent'
        $script:Mails.Count | Should -Be 1
    }
    It 'measured in the same call (no -Recheck): mailed' {
        (& $script:Fire $null).Mail.State | Should -Be 'sent'
        $script:Mails.Count | Should -Be 1
    }
    It 'no longer true when read again: not mailed, recorded ''not-true''' {
        (& $script:Fire { $false }).Mail.State | Should -Be 'not-true'
        $script:Mails.Count | Should -Be 0
    }
    It 'the fresh read fails: NO mail, recorded ''not-checked'', and the report to Invardia and the run record carry the line' {
        $r = & $script:Fire { throw 'the source did not answer' }
        $r.Mail.State | Should -Be 'not-checked'
        $script:Mails.Count | Should -Be 0
        $script:Reports.Count | Should -Be 1 -Because 'the team hears it: the guard''s report to Invardia'
        [string]$script:Reports[0].ActionText | Should -Match '^alarm mail guard: could not be checked again \(the source did not answer\)'
        ($script:Health -join ' ') | Should -Match 'alarm mail guard: could not be checked again'
        @($global:SI_AlarmNotChecked).Count | Should -Be 1
    }
}

Describe 'a guard mail the web app wrote (kind guard-web)' {
    BeforeEach {
        $script:Mails = New-Object System.Collections.Generic.List[object]
        $script:Marks = New-Object System.Collections.Generic.List[object]
        $script:Reports = New-Object System.Collections.Generic.List[object]
        $global:SI_AlarmNotChecked = $null; $global:SI_TelemetryHalted = $false
        $script:Row = @{ Id = 41; TsUtc = [datetime]::UtcNow.AddHours(-2); GuardId = 'exemption.bulk.refused'; GuardKey = 'exemption.bulk.refused|comment'; Area = 'exemptions'; Job = 'si-web'; Engine = 'web'; Source = 'web'
                         Outcome = 'refused'; Severity = 'critical'; Subject = 'Comment'; Detail = 'no narrowing filter'; ValuesJson = [DBNull]::Value; HeldCount = 0; ActionText = ''; Link = ''; RunId = 'w41'
                         MailState = 'pending'; TelemetryState = 'pending' }
        $script:Ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
            Edition = 'pro'; LicenceState = 'valid'; Version = '3.0.0'; Hosting = 'vm'; RuntimeIdentity = 'mi-vm'; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = '' }
        $script:Outbox = {
            param($Cleared, $Store)
            $rows = @($script:Row); $marks = $script:Marks; $cl = $Cleared
            $inv = { param($sql, $p, $mode)
                if ($sql -match 'HasGuards') { return 1 }
                if ($sql -match 'MailState = N''pending''') { return $rows }
                if ($sql -match 'AccessAssignment') { return @() }
                if ($sql -match "Outcome = N'cleared' AND Id > @Id") { if ($cl -is [scriptblock]) { return (& $cl) }; return $cl }
                if ($sql -match '^UPDATE cfg.GuardEvent') { $marks.Add($p) } }.GetNewClosure()
            if (-not $Store) { $Store = New-SIGuardMemoryStateStore }
            Invoke-SIGuardOutbox -Invoke $inv -StateStore $Store -Globals @{ MailTo = 'ops@x.test'; SI_Telemetry_Enabled = $true } -TelemetryContext $script:Ctx `
                -TelemetryTransport { param($Record, $e, $c, $t) $script:Reports.Add($Record); [pscustomobject]@{ Status = 'ok' } } `
                -MailTransport { param($to, $s, $h, $p) $script:Mails.Add([pscustomobject]@{ Subject = $s; Html = $h }); $true } -Log $script:Quiet
        }
    }
    It 'stays true (no clear after it): mailed' {
        $o = & $script:Outbox 0
        $o.Mailed | Should -Be 1
        $script:Marks[0].MailState | Should -Be 'sent'
    }
    It 'cleared after it was written: not mailed, marked ''not-true''' {
        $o = & $script:Outbox 1
        $o.Mailed | Should -Be 0
        $script:Mails.Count | Should -Be 0
        $script:Marks[0].MailState | Should -Be 'not-true'
    }
    It 'the episode was cleared (cfg.GuardState) after the event: not mailed, marked ''not-true''' {
        $st = New-SIGuardMemoryStateStore
        & $st.Set 'exemption.bulk.refused|comment' 'exemption.bulk.refused' ([pscustomobject]@{ FirstSeenUtc = [datetime]::UtcNow.AddDays(-3); LastSeenUtc = [datetime]::UtcNow.AddDays(-3); TripCount = 1; LastMailUtc = $null; ClearedUtc = [datetime]::UtcNow.AddMinutes(-5) })
        $null = & $script:Outbox 0 $st
        $script:Mails.Count | Should -Be 0
        $script:Marks[0].MailState | Should -Be 'not-true'
    }
    It 'the clear could not be read: NO mail, marked ''not-checked'', and the report to Invardia carries the line' {
        $o = & $script:Outbox { throw 'Login failed.' }
        $o.Mailed | Should -Be 0
        $script:Mails.Count | Should -Be 0
        $script:Marks[0].MailState | Should -Be 'not-checked'
        $script:Reports.Count | Should -Be 1
        [string]$script:Reports[0].ActionText | Should -Match '^alarm mail guard-web: could not be checked again \(Login failed\.\)'
    }
}

Describe 'the flow guards whose customer mail can change within minutes (Invardia ruling 2026-12-19)' {
    BeforeAll {
        $script:Flow = [pscustomobject]@{ FlowRunId = 'f1'; Trigger = 'schedule'; Note = ''; State = 'Failed'
            Steps = @([pscustomobject]@{ Job = 'caj-si-a'; State = 'Failed'; ErrorClass = 'never-started'; Error = 'did not start'; Attempts = 2 },
                      [pscustomobject]@{ Job = 'caj-si-b'; State = 'Interrupted'; ErrorClass = 'unknown'; Error = 'ended' }) }
    }
    It 'the re-measure is attached only to "did not start" and "interrupted", and only when the runner hands one in' {
        $calls = @(Get-SIGuardCallsForFlow -Result $script:Flow)
        @($calls | Where-Object { $_.ContainsKey('Recheck') }).Count | Should -Be 0 -Because 'no -Remeasure: measured in the same call, as before'
        $seen = New-Object System.Collections.Generic.List[string]
        $rm = { param($GuardId, $Jobs) $seen.Add(('{0}:{1}' -f $GuardId, (@($Jobs) -join ','))); $false }.GetNewClosure()
        $calls = @(Get-SIGuardCallsForFlow -Result $script:Flow -Remeasure $rm)
        foreach ($c in $calls) {
            if ($c.GuardId -in 'flow.step.start-failed', 'flow.step.interrupted') { $c.ContainsKey('Recheck') | Should -BeTrue } else { $c.ContainsKey('Recheck') | Should -BeFalse }
        }
        foreach ($c in @($calls | Where-Object { $_.ContainsKey('Recheck') })) { $null = & $c.Recheck }
        @($seen) | Should -Be @('flow.step.start-failed:caj-si-a', 'flow.step.interrupted:caj-si-b')
    }
    It 're-measured: the jobs run now or ran successfully since = no longer true; still not running = still true' {
        $since = [datetime]'2026-12-19T10:00:00Z'
        $run = @{ 'caj-si-a' = @([pscustomobject]@{ name = 'e1'; properties = [pscustomobject]@{ status = 'Running'; startTime = '2026-12-19T10:01:00Z' } }) }
        Test-SIGuardFlowJobsRecovered -Executions $run -Jobs @('caj-si-a') -SinceUtc $since | Should -BeTrue
        $ok = @{ 'caj-si-a' = @([pscustomobject]@{ name = 'e2'; properties = [pscustomobject]@{ status = 'Succeeded'; startTime = '2026-12-19T10:00:30Z' } }) }
        Test-SIGuardFlowJobsRecovered -Executions $ok -Jobs @('caj-si-a') -SinceUtc $since | Should -BeTrue
        $old = @{ 'caj-si-a' = @([pscustomobject]@{ name = 'e0'; properties = [pscustomobject]@{ status = 'Succeeded'; startTime = '2026-12-19T09:00:00Z' } }) }
        Test-SIGuardFlowJobsRecovered -Executions $old -Jobs @('caj-si-a') -SinceUtc $since | Should -BeFalse -Because 'a success before the flow ended is not a recovery'
        $fail = @{ 'caj-si-a' = @([pscustomobject]@{ name = 'e3'; properties = [pscustomobject]@{ status = 'Failed'; startTime = '2026-12-19T10:00:30Z' } }) }
        Test-SIGuardFlowJobsRecovered -Executions $fail -Jobs @('caj-si-a') -SinceUtc $since | Should -BeFalse
        Test-SIGuardFlowJobsRecovered -Executions ($run + @{ 'caj-si-b' = @() }) -Jobs @('caj-si-a', 'caj-si-b') -SinceUtc $since | Should -BeFalse -Because 'every job must have recovered'
    }
    It 'the runner waits ONE re-measure of 60-120 s over Azure''s execution list, beats the lock first, and hands it to the flow guards' {
        $src = & $script:Read 'engine/flow/Invoke-SIJobFlowRun.ps1'
        $src | Should -Match ([regex]::Escape('New-SIGuardFlowRemeasure -Read $rmFind -Base ([string]$armSeams.Base) -SinceUtc ([datetime]::UtcNow) -Beat $pipeBeat'))
        $src | Should -Match ([regex]::Escape('Get-SIGuardCallsForFlow -Result $pipeResult -Remeasure $flowRemeasure'))
        $g = & $script:Read 'engine/_shared/SI-Guard.ps1'
        $fn = [regex]::Match($g, '(?s)function New-SIGuardFlowRemeasure \{.*?\n\}').Value
        $fn | Should -Match ([regex]::Escape('& $rmSleep (Get-Random -Minimum 60 -Maximum 121)'))
        $fn.IndexOf('try { $null = & $rmBeat }') | Should -BeLessThan $fn.IndexOf('& $rmSleep (Get-Random')
    }
}

Describe 'the flow re-measure RUNS against Azure''s job names (3.1.107 review: the bare step key answered 404, every mail went team-only)' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine/_shared/SI-JobFlow.ps1')
        $script:Base = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/jobs'
        $script:Since = [datetime]'2026-12-19T10:00:00Z'
        # a fake ARM: records every path; a job that is not in -Jobs answers 404 ($null, as Invoke-SIArm -AllowNotFound);
        # -Throw: the read fails as a 5xx would
        $script:NewArm = {
            param([hashtable]$Jobs, [string]$Throw)
            $seen = New-Object System.Collections.Generic.List[string]
            $read = {
                param([string]$Path)
                $seen.Add($Path)
                if ($Throw) { throw $Throw }
                $n = ($Path -replace '^.*/jobs/', '') -replace '/executions$', ''
                if ($Jobs.ContainsKey($n)) { return [pscustomobject]@{ value = @($Jobs[$n]) } }
                $null
            }.GetNewClosure()
            [pscustomobject]@{ Seen = $seen; Read = $read }
        }
        $script:Ex = { param([string]$Status, [string]$Start) [pscustomobject]@{ name = 'e'; properties = [pscustomobject]@{ status = $Status; startTime = $Start } } }
        $script:NoSleep = { param($s) }
    }
    It 'the closure reads the executions of the job NAME (Get-SIJobFlowJobName), never the bare step key, and beats before its one wait' {
        $arm = & $script:NewArm @{ 'caj-si-identity' = @(& $script:Ex 'Running' '2026-12-19T10:01:00Z') }
        $order = New-Object System.Collections.Generic.List[string]
        $rm = New-SIGuardFlowRemeasure -Read $arm.Read -Base $script:Base -SinceUtc $script:Since -Beat { $order.Add('beat') }.GetNewClosure() -Sleep { param($s) $order.Add("sleep $s") }.GetNewClosure()
        $ans = & $rm 'flow.step.start-failed' @('identity')
        @($arm.Seen) | Should -Contain ('{0}/{1}/executions' -f $script:Base, (Get-SIJobFlowJobName 'identity'))
        @($arm.Seen) | Should -Not -Contain ('{0}/identity/executions' -f $script:Base) -Because 'the bare step key is no job in Azure'
        $order[0] | Should -Be 'beat'
        $order[1] | Should -Match '^sleep (6\d|[7-9]\d|1[01]\d|120)$'
        $ans.True | Should -BeFalse -Because 'the job runs now: the mail would no longer be true'
    }
    It 'a step that already carries the job name is read once by that name (no prefix twice)' {
        $arm = & $script:NewArm @{ 'caj-si-endpoint' = @(& $script:Ex 'Failed' '2026-12-19T10:01:00Z') }
        $ans = & (New-SIGuardFlowRemeasure -Read $arm.Read -Base $script:Base -SinceUtc $script:Since -Sleep $script:NoSleep) 'flow.step.interrupted' @('caj-si-endpoint')
        @($arm.Seen) | Should -Contain "$($script:Base)/caj-si-endpoint/executions"
        @($arm.Seen | Where-Object { $_ -like '*caj-si-caj-si-*' }).Count | Should -Be 0
        $ans.True | Should -BeTrue -Because 'its last run failed: still true'
    }
    It 'a collection in parts: the PRODUCER''s executions are read too, and its run counts as the step''s' {
        $arm = & $script:NewArm @{ 'caj-si-identity-producer' = @(& $script:Ex 'Succeeded' '2026-12-19T10:02:00Z') }
        $ans = & (New-SIGuardFlowRemeasure -Read $arm.Read -Base $script:Base -SinceUtc $script:Since -Sleep $script:NoSleep) 'flow.step.start-failed' @('identity')
        @($arm.Seen) | Should -Contain "$($script:Base)/caj-si-identity-producer/executions"
        $ans.True | Should -BeFalse -Because 'the producer ran successfully since the flow ended'
    }
    It 'a 404 for every name of the step = the step''s job is not there: a DEFINITE answer (still true), not "could not check"' {
        $arm = & $script:NewArm @{}
        $ans = & (New-SIGuardFlowRemeasure -Read $arm.Read -Base $script:Base -SinceUtc $script:Since -Sleep $script:NoSleep) 'flow.step.start-failed' @('identity')
        $ans.True | Should -BeTrue
        [string]$ans.Why | Should -Match 'not there'
        $rc = Invoke-SIAlarmRecheck -Kind 'guard' -Check { $ans }.GetNewClosure()
        $rc.State | Should -Be 'true'
        $rc.Send | Should -BeTrue
    }
    It 'a thrown 5xx stays "unchecked" (no mail to a person, the team looks)' {
        $arm = & $script:NewArm @{} 'Response status code 503 (Service Unavailable)'
        $rm = New-SIGuardFlowRemeasure -Read $arm.Read -Base $script:Base -SinceUtc $script:Since -Sleep $script:NoSleep
        $rc = Invoke-SIAlarmRecheck -Kind 'guard' -Check { & $rm 'flow.step.interrupted' @('identity') }.GetNewClosure()
        $rc.State | Should -Be 'unchecked'
        $rc.Send | Should -BeFalse
    }
    It 'the runner builds its re-measure with New-SIGuardFlowRemeasure over a read that answers $null for a 404 (-AllowNotFound)' {
        $src = & $script:Read 'engine/flow/Invoke-SIJobFlowRun.ps1'
        $src | Should -Match ([regex]::Escape('New-SIGuardFlowRemeasure'))
        $src | Should -Not -Match ([regex]::Escape("('{0}/{1}/executions' -f `$rmArm.Base, `$rj)"))
        $flow = & $script:Read 'engine/_shared/SI-JobFlow.ps1'
        $flow | Should -Match 'ArmFind\s*=.*Invoke-SIArm -Method GET -Path \$Path .*-AllowNotFound'
    }
}

Describe 'the data-quality mail (kind data-quality)' {
    It 'read again: this run still the newest = true; a newer run = no longer true; this run''s row missing = cannot tell; a failed read throws' {
        $q = Get-SIDataQualitySql 'Newer'
        $q | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE|DROP|TRUNCATE|MERGE|ALTER)\b'
        (Test-SIDataQualityStillNewest -Invoke { param($s, $p, $m) 0 } -RunId 'r1') | Should -BeTrue
        (Test-SIDataQualityStillNewest -Invoke { param($s, $p, $m) 2 } -RunId 'r1') | Should -BeFalse
        (Test-SIDataQualityStillNewest -Invoke { param($s, $p, $m) -1 } -RunId 'r1') | Should -BeNullOrEmpty
        { Test-SIDataQualityStillNewest -Invoke { param($s, $p, $m) throw 'Login failed.' } -RunId 'r1' } | Should -Throw
    }
    It 'Invoke-SIDataQuality reads again right before the transport: ''not-true'' and ''not-checked'' send nothing; the data sync reports ''not-checked'' as a WARNING' {
        $src = & $script:Read 'engine/pro-data/_shared/SI-DataQuality.ps1'
        $fn = [regex]::Match($src, '(?s)function Invoke-SIDataQuality \{.*').Value
        $iRe = $fn.IndexOf("Invoke-SIAlarmRecheck -Kind 'data-quality'")
        $iSend = $fn.IndexOf('& $Send @($rcp.To)')
        $iRe | Should -BeGreaterThan 0
        $iSend | Should -BeGreaterThan $iRe
        $fn | Should -Match ([regex]::Escape("& `$skip 'not-true'"))
        $fn | Should -Match ([regex]::Escape("& `$skip 'not-checked'"))
        $sync = & $script:Read 'engine/pro-data/Invoke-SIDataSync.ps1'
        $iAdd = $sync.IndexOf('foreach ($anc in @($global:SI_AlarmNotChecked')
        $iAdd | Should -BeGreaterThan $sync.IndexOf('Invoke-SIDataQuality -Query')
        $iAdd | Should -BeLessThan $sync.IndexOf('$issueOut = Get-SIRunIssueOutcome')
        $sync | Should -Match ([regex]::Escape('Add-SIRunIssue -Issues $runIssues -Level WARNING -Text ([string]$anc)'))
    }
}