#Requires -Version 5.1
<#
    #1757 -- THE HEARTBEAT'S Alerts WITH complete (framework HEARTBEAT-FIELDS v11 + ALERT-MAIL-1 point 4; Invardia's
    heartbeatstate.ts ALERTS_STATE_CONTRACT). OFFLINE: every seam is a stub, nothing is sent.

    What must hold:
      1  Alerts is a heartbeat field, on the rings Invardia accepted (closed wire contract; accepted 2026-12-21, every ring from
         3.1.110); per install SI_Uplink_SendAlerts 'on' / 'off' / a ring list.
      2  The shape, exactly: { complete, open [<= 20] { type, object, severity, firstUtc, lastUtc, count, mailed }, level } --
         one item per open Warnings code (data-model/errors.locked.json), its catalogue title as object, its priority as severity
         (P1 critical, P2 / P3 warning, P4 info), count 1, mailed false, level standard; resolved24h is never sent.
      3  Every catalogue code makes a valid item (type and object pass Invardia's own patterns); a title with a character outside
         the allow-list is filtered, never sent raw.
      4  complete is true ONLY when every source of the list was read and nothing was cut -- one source missing, an unknown code,
         more than 20 codes, an empty catalogue: false, the block still sent with what is known.
      5  Empty vs absent: all read and nothing open = { complete: true, open: [] }; nothing read = no Alerts; switch off = none.
      6  The size bound: at most 7900 bytes as sent (Invardia drops a block over 8000); 20 items at their caps fit; an oversize
         block drops its last items and says complete false.
      7  Test-SIHeartbeatField refuses anything off the shape.
      8  New-SIHeartbeatFields builds it from the tick's own reads (no new read; Warnings unchanged).
      9  The refusal / resend path: a heartbeat Invardia refuses WITH Alerts goes again ONCE without it.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-21T09:07:00', [DateTimeKind]::Utc)
    $script:NowText = '2026-12-21T09:07:00Z'
    $script:C = Get-SIHeartbeatFieldsContract
    $script:Cat = @(Get-SIErrorCatalogue)
    # Invardia's own patterns (heartbeatstate.ts HB_ALERT_OBJECT and the type rule), written here independently of the product
    $script:InvType = '^[a-z0-9._-]{1,48}$'
    $script:InvObject = '^[\p{L}\p{N}\p{Zs}.,:;\-_/()\[\]''#@+=%]{1,120}$'
    function script:AllRead { $h = @{}; foreach ($s in (Get-SIHeartbeatFieldsContract).AlertsSources) { $h[$s] = $true }; $h }
    function script:Warn([string]$Code, $Since = '2026-12-20T07:12:00Z') { [pscustomobject][ordered]@{ code = $Code; sinceUtc = $Since } }
    function script:CodeOf([string]$Priority) { [string](@($script:Cat | Where-Object { [string]$_.priority -eq $Priority })[0].code) }
    $script:Off = @{}; foreach ($n in $script:C.Names) { $script:Off[$n] = $false }
    function script:Only([string[]]$Names) { $s = @{}; foreach ($k in $script:Off.Keys) { $s[$k] = $false }; foreach ($n in $Names) { $s[$n] = $true }; $s }
}

Describe '1 the switch: Alerts is a heartbeat field, on the rings Invardia accepted (every ring since 3.1.110)' {
    BeforeAll {
        # >>> the rings Alerts goes on in 'auto' (ConfirmedRings.Alerts) -- the ONE line to change with the switch
        $script:AlertRings = @(0, 1, 2, 3)
    }
    It 'Names holds Alerts; its confirmed rings are exactly the switch''s; it is dropped early when a heartbeat is too large' {
        @($script:C.Names) | Should -Contain 'Alerts'
        (@($script:C.ConfirmedRings['Alerts']) -join ',') | Should -BeExactly (@($script:AlertRings) -join ',')
        $d = @(Get-SIHeartbeatFieldDropOrder)
        $d | Should -Contain 'Alerts'
        [array]::IndexOf($d, 'Alerts') | Should -BeLessThan ([array]::IndexOf($d, 'Warnings'))
    }
    It 'auto: ring <r> follows the confirmed rings' -TestCases @(@{ r = 0 }, @{ r = 1 }, @{ r = 2 }, @{ r = 3 }) {
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring $r -Value $null -EnvValue $null -RingUnknownOn).On | Should -Be (@($script:AlertRings) -contains $r)
    }
    It 'auto, an unknown ring (identified caller): on only when every ring is confirmed' {
        $every = (@(0, 1, 2, 3 | Where-Object { @($script:AlertRings) -contains $_ }).Count -eq 4)
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring $null -Value $null -EnvValue $null -RingUnknownOn).On | Should -Be $every
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring $null -Value $null -EnvValue $null).On | Should -BeFalse -Because 'an anonymous caller never passes -RingUnknownOn'
    }
    It 'per install: on = on, off = off, a ring list = those rings' {
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring 2 -Value 'on' -EnvValue $null).On | Should -BeTrue
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring 2 -Value 'off' -EnvValue $null).On | Should -BeFalse
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring 1 -Value '0,1' -EnvValue $null).On | Should -BeTrue
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring 2 -Value '0,1' -EnvValue $null).On | Should -BeFalse
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Alerts' -Ring 3 -Value $null -EnvValue 'on').On | Should -BeTrue -Because 'the job variable SI_UPLINK_SENDALERTS'
    }
}

Describe '2 the shape, exactly as Invardia takes it' {
    It 'the block is EXACTLY complete, open, level -- no resolved24h; each item EXACTLY its seven keys in order' {
        $b = ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2'))) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)
        (@($b.PSObject.Properties.Name) -join ',') | Should -BeExactly 'complete,open,level'
        $i = @($b.open)[0]
        (@($i.PSObject.Properties.Name) -join ',') | Should -BeExactly 'type,object,severity,firstUtc,lastUtc,count,mailed'
        $b.level | Should -BeExactly 'standard'
        $b.complete | Should -BeOfType [bool]; $b.complete | Should -BeTrue
        $i.count | Should -BeOfType [int]; $i.count | Should -Be 1
        $i.mailed | Should -BeOfType [bool]; $i.mailed | Should -BeFalse
        $i.firstUtc | Should -BeExactly '2026-12-20T07:12:00Z'
        $i.lastUtc | Should -BeExactly $script:NowText
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -BeNullOrEmpty
    }
    It 'type = the code, object = its catalogue title, severity from its priority (<p> -> <sev>)' -TestCases @(@{ p = 'P1'; sev = 'critical' }, @{ p = 'P2'; sev = 'warning' }, @{ p = 'P3'; sev = 'warning' }, @{ p = 'P4'; sev = 'info' }) {
        $code = CodeOf $p
        $code | Should -Not -BeNullOrEmpty -Because "the catalogue has a $p code"
        $i = @((ConvertTo-SIHeartbeatAlerts -Warnings @((Warn $code)) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)).open)[0]
        $i.type | Should -BeExactly $code
        $i.object | Should -BeExactly ([string](@($script:Cat | Where-Object { $_.code -eq $code })[0].title))
        $i.severity | Should -BeExactly $sev
    }
    It 'a since in the future: lastUtc is never before firstUtc; no since: firstUtc = now' {
        $i = @((ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2') '2026-12-21T10:00:00Z')) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)).open)[0]
        $i.lastUtc | Should -BeExactly '2026-12-21T10:00:00Z'
        $j = @((ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2') $null)) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)).open)[0]
        $j.firstUtc | Should -BeExactly $script:NowText; $j.lastUtc | Should -BeExactly $script:NowText
    }
    It 'the order: most severe first, then the newest first' {
        $w = @((Warn (CodeOf 'P4') '2026-12-21T01:00:00Z'), (Warn (CodeOf 'P2') '2026-12-19T01:00:00Z'), (Warn (CodeOf 'P1') '2026-12-18T01:00:00Z'), (Warn (CodeOf 'P3') '2026-12-20T01:00:00Z'))
        $o = @((ConvertTo-SIHeartbeatAlerts -Warnings $w -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)).open)
        (@($o | ForEach-Object { $_.severity }) -join ',') | Should -BeExactly 'critical,warning,warning,info'
        $o[1].type | Should -BeExactly (CodeOf 'P3') -Because 'of the two warnings the newer one comes first'
    }
}

Describe '3 every catalogue code makes an item Invardia takes' {
    It 'type and object of every code in errors.locked.json pass Invardia''s own patterns' {
        $script:Cat.Count | Should -BeGreaterThan 0
        foreach ($e in $script:Cat) {
            $i = @((ConvertTo-SIHeartbeatAlerts -Warnings @((Warn ([string]$e.code))) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)).open)[0]
            $i.type | Should -Match $script:InvType -Because $e.code
            $i.object | Should -Match $script:InvObject -Because $e.code
            $i.object.Length | Should -BeLessOrEqual 120
        }
    }
    It 'a title outside the allow-list is filtered (quote, angle brackets, backtick, backslash, a direction mark), cut at 120' {
        ConvertTo-SIHeartbeatAlertObject ('a"b<c>`d\e' + [char]0x200E + 'f') | Should -BeExactly 'abcdef'
        ConvertTo-SIHeartbeatAlertObject ("one`r`ntwo`tthree") | Should -BeExactly 'one two three'
        (ConvertTo-SIHeartbeatAlertObject ('x' * 200)).Length | Should -Be 120
        $cat = @([pscustomobject]@{ code = 'si-test-0001'; title = '<>"'; priority = 'P2' })
        @((ConvertTo-SIHeartbeatAlerts -Warnings @((Warn 'si-test-0001')) -Catalogue $cat -NowUtc $script:Now -Read (AllRead)).open)[0].object | Should -BeExactly 'si-test-0001' -Because 'nothing left of the title: the code itself'
    }
}

Describe '4 complete: true ONLY when every source was read and nothing was cut' {
    It 'every source read, two codes: complete true' {
        (ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2')), (Warn (CodeOf 'P4'))) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)).complete | Should -BeTrue
    }
    It 'the source <s> not read: complete false, the block still sent with what is known' -TestCases @(@{ s = 'settings' }, @{ s = 'jobs' }, @{ s = 'sources' }, @{ s = 'scores' }, @{ s = 'copies' }, @{ s = 'security' }, @{ s = 'holds' }, @{ s = 'space' }, @{ s = 'catalogue' }) {
        $r = AllRead; $r[$s] = $false
        $b = ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2'))) -Catalogue $script:Cat -NowUtc $script:Now -Read $r
        $b.complete | Should -BeFalse
        @($b.open).Count | Should -Be 1
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -BeNullOrEmpty
    }
    It 'every source in the list is a read of the tick (none missing from the rule)' {
        (@($script:C.AlertsSources) -join ',') | Should -BeExactly 'settings,jobs,sources,scores,copies,security,holds,space,catalogue'
    }
    It 'a code the catalogue does not hold, or an empty catalogue: false, never a guess' {
        $b = ConvertTo-SIHeartbeatAlerts -Warnings @((Warn 'si-zzz-9999'), (Warn (CodeOf 'P2'))) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)
        $b.complete | Should -BeFalse; @($b.open).Count | Should -Be 1
        (ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2'))) -Catalogue @() -NowUtc $script:Now -Read (AllRead)).complete | Should -BeFalse
    }
    It 'more than 20 codes: the 20 most severe are kept and complete is false' {
        $p1 = @($script:Cat | Where-Object { $_.priority -eq 'P1' } | ForEach-Object { [string]$_.code })
        $rest = @($script:Cat | Where-Object { $_.priority -ne 'P1' } | Select-Object -First (21 - $p1.Count) | ForEach-Object { [string]$_.code })
        $w = @(@($rest) + @($p1) | ForEach-Object { Warn $_ })
        $w.Count | Should -Be 21
        $b = ConvertTo-SIHeartbeatAlerts -Warnings $w -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)
        @($b.open).Count | Should -Be 20
        $b.complete | Should -BeFalse
        foreach ($c in $p1) { @($b.open | ForEach-Object { $_.type }) | Should -Contain $c -Because 'a critical one is never the one cut' }
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -BeNullOrEmpty
    }
    It 'exactly 20 codes: nothing cut, complete stays true' {
        $w = @($script:Cat | Select-Object -First 20 | ForEach-Object { Warn ([string]$_.code) })
        $b = ConvertTo-SIHeartbeatAlerts -Warnings $w -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)
        @($b.open).Count | Should -Be 20; $b.complete | Should -BeTrue
    }
}

Describe '5 empty vs absent' {
    It 'all read and nothing open: { complete: true, open: [], level } -- open is an empty LIST on the wire' {
        $b = ConvertTo-SIHeartbeatAlerts -Warnings @() -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)
        $b.complete | Should -BeTrue
        ($b | ConvertTo-Json -Depth 6 -Compress) | Should -BeExactly '{"complete":true,"open":[],"level":"standard"}'
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -BeNullOrEmpty
    }
    It 'one open item is still a LIST on the wire' {
        $b = ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2'))) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)
        ($b | ConvertTo-Json -Depth 6 -Compress) | Should -Match '"open":\[\{"type":'
    }
    It 'nothing read in the tick: no Alerts; the switch off: no Alerts' {
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (Only 'Alerts') -Log { param($l) }
        $f.Contains('Alerts') | Should -BeFalse
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (Only 'Warnings') -CfgRows @() -SourceRows @() -ScoreState $null -CopyRows @() -SecurityRows @() -HoldRows @() -DatabaseSpace @{ sqlUsedMb = 10; sqlMaxMb = 100 } -Log { param($l) }
        $f.Contains('Alerts') | Should -BeFalse
    }
}

Describe '6 the size bound (Invardia drops a block over 8000 bytes; SI keeps it at most 7900)' {
    It '20 items at their caps (type 48, object 120, critical) fit, complete true' {
        $cat = @(1..20 | ForEach-Object { [pscustomobject]@{ code = ('a' * 44) + ('{0:d4}' -f $_); title = ('W' * 120); priority = 'P1' } })
        $w = @($cat | ForEach-Object { Warn $_.code })
        $b = ConvertTo-SIHeartbeatAlerts -Warnings $w -Catalogue $cat -NowUtc $script:Now -Read (AllRead)
        @($b.open).Count | Should -Be 20; $b.complete | Should -BeTrue
        $bytes = [System.Text.Encoding]::UTF8.GetByteCount(($b | ConvertTo-Json -Depth 6 -Compress))
        $bytes | Should -BeLessOrEqual 7900
        Get-SIHeartbeatAlertsBytes -Alerts $b | Should -Be $bytes
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -BeNullOrEmpty
    }
    It 'a block over the bound (wide letters, 3 bytes each) drops its last items until it fits and says complete false' {
        $cat = @(1..20 | ForEach-Object { [pscustomobject]@{ code = ('b' * 44) + ('{0:d4}' -f $_); title = ([string][char]0x65E5 * 120); priority = 'P2' } })
        $w = @($cat | ForEach-Object { Warn $_.code })
        $b = ConvertTo-SIHeartbeatAlerts -Warnings $w -Catalogue $cat -NowUtc $script:Now -Read (AllRead)
        @($b.open).Count | Should -BeLessThan 20
        @($b.open).Count | Should -BeGreaterThan 0
        $b.complete | Should -BeFalse
        [System.Text.Encoding]::UTF8.GetByteCount(($b | ConvertTo-Json -Depth 6 -Compress)) | Should -BeLessOrEqual 7900
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -BeNullOrEmpty
    }
}

Describe '7 Test-SIHeartbeatField refuses anything off the shape' {
    BeforeAll {
        function script:Good { ConvertTo-SIHeartbeatAlerts -Warnings @((Warn (CodeOf 'P2')), (Warn (CodeOf 'P4'))) -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead) }
        function script:Item([hashtable]$Set = @{}) {
            $v = [ordered]@{ type = 'si-upd-0801'; object = 'x'; severity = 'warning'; firstUtc = '2026-12-20T07:12:00Z'; lastUtc = $script:NowText; count = 1; mailed = $false }
            foreach ($k in $Set.Keys) { $v[$k] = $Set[$k] }; [pscustomobject]$v
        }
        function script:Block([object[]]$Open, $Complete = $true, $Level = 'standard') { [pscustomobject][ordered]@{ complete = $Complete; open = [object[]]$Open; level = $Level } }
    }
    It 'an unknown key on the block (resolved24h included) or on an item' {
        $b = Good; $b | Add-Member -NotePropertyName 'resolved24h' -NotePropertyValue 0
        Test-SIHeartbeatField -Name 'Alerts' -Value $b | Should -Not -BeNullOrEmpty
        $i = Item; $i | Add-Member -NotePropertyName 'note' -NotePropertyValue 'x'
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @($i)) | Should -Not -BeNullOrEmpty
    }
    It '<what>' -TestCases @(
        @{ what = 'a bad severity'; set = @{ severity = 'high' } }
        @{ what = 'a type outside a-z 0-9 . _ -'; set = @{ type = 'SI-UPD-0801' } }
        @{ what = 'an object with a quote'; set = @{ object = 'a"b' } }
        @{ what = 'an object over 120'; set = @{ object = ('x' * 121) } }
        @{ what = 'firstUtc after lastUtc'; set = @{ firstUtc = '2026-12-22T00:00:00Z' } }
        @{ what = 'a time that is not ISO UTC'; set = @{ lastUtc = '2026-12-21 09:07' } }
        @{ what = 'count 0'; set = @{ count = 0 } }
        @{ what = 'mailed not a bool'; set = @{ mailed = 'no' } }) {
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @((Item $set))) | Should -Not -BeNullOrEmpty
    }
    It 'a repeated type + object, 21 items, a bad level, complete not a bool' {
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @((Item), (Item))) | Should -Match 'repeats'
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @(1..21 | ForEach-Object { Item @{ type = ('si-x-{0:d4}' -f $_) } })) | Should -Not -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @((Item)) $true 'loud') | Should -Not -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @((Item)) 'yes') | Should -Not -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Alerts' -Value (Block @((Item))) | Should -BeNullOrEmpty -Because 'the good item passes'
    }
}

Describe '8 New-SIHeartbeatFields builds Alerts from the tick''s own reads' {
    BeforeAll {
        $script:SavedFlow = @($env:SI_FLOW_SUBSCRIPTIONID, $env:SI_FLOW_RESOURCEGROUP)
        $env:SI_FLOW_SUBSCRIPTIONID = '00000000-0000-0000-0000-000000000001'; $env:SI_FLOW_RESOURCEGROUP = 'rg-si-test'
        $script:Arm = { param($Path) [pscustomobject]@{ value = @() } }
        $script:Seams = @{ CfgRows = @(); SourceRows = @(); ScoreState = $null; CopyRows = @(); SecurityRows = @(); HoldRows = @(); DatabaseSpace = @{ sqlUsedMb = 10; sqlMaxMb = 100 }; Arm = $script:Arm; Log = { param($l) } }
    }
    AfterAll { $env:SI_FLOW_SUBSCRIPTIONID = $script:SavedFlow[0]; $env:SI_FLOW_RESOURCEGROUP = $script:SavedFlow[1] }
    It 'every source read: Alerts is there, complete true, its types are exactly the Warnings codes, and it passes the shape' {
        $sw = Only @('Warnings', 'Alerts'); $sw['HoldFields'] = $true
        $s = $script:Seams
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $sw @s
        $f.Contains('Alerts') | Should -BeTrue
        $f['Alerts'].complete | Should -BeTrue
        (@($f['Alerts'].open | ForEach-Object { $_.type } | Sort-Object) -join ',') | Should -BeExactly (@($f['Warnings'] | ForEach-Object { $_.code } | Sort-Object) -join ',')
        Test-SIHeartbeatField -Name 'Alerts' -Value $f['Alerts'] | Should -BeNullOrEmpty
    }
    It 'the job list not read (no ARM): Alerts says complete false' {
        $sw = Only @('Alerts'); $sw['HoldFields'] = $true
        $s = @{} + $script:Seams; $s.Remove('Arm')
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $sw @s
        $f['Alerts'].complete | Should -BeFalse
    }
    It 'the hold check switched off: the list is not judged whole -- complete false' {
        $sw = Only @('Alerts'); $sw['HoldFields'] = $false
        $s = $script:Seams
        (New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $sw @s)['Alerts'].complete | Should -BeFalse
    }
    It 'Warnings is byte for byte the same with Alerts on or off' {
        $s = $script:Seams
        $a = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (Only @('Warnings')) @s
        $b = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (Only @('Warnings', 'Alerts')) @s
        ($b['Warnings'] | ConvertTo-Json -Depth 6 -Compress) | Should -BeExactly ($a['Warnings'] | ConvertTo-Json -Depth 6 -Compress)
    }
    It 'no new read: with Warnings AND Alerts on, the data database is asked each question once' {
        $asked = New-Object System.Collections.Generic.List[string]
        $data = { param($sql, $p, $mode) $asked.Add([string]$sql); @() }.GetNewClosure()
        $sw = Only @('Warnings', 'Alerts'); $sw['HoldFields'] = $true
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $sw -CfgRows @() -SourceRows @() -ScoreState $null -DatabaseSpace @{ sqlUsedMb = 10; sqlMaxMb = 100 } -Arm $script:Arm -DataInvoke $data -Log { param($l) }
        $asked.Count | Should -BeGreaterThan 0
        @($asked | Group-Object | Where-Object { $_.Count -gt 1 }).Count | Should -Be 0 -Because 'Alerts reuses the tick''s reads'
        $f['Alerts'].complete | Should -BeTrue
    }
}

Describe '9 the refusal / resend path (framework HEARTBEAT-FIELDS rule (2))' {
    BeforeAll {
        $script:Ctx = [pscustomobject]@{ Endpoint = 'https://example.invalid/u'; AccessCode = 'x'; Mode = 'identified'; Connected = $true }
        function script:New-Hb { [pscustomobject]@{ Kind = 'heartbeat'; Jobs = @{ a = 1 }; Alerts = (ConvertTo-SIHeartbeatAlerts -Warnings @() -Catalogue $script:Cat -NowUtc $script:Now -Read (AllRead)) } }
        function script:New-Wire([object[]]$Answers) {
            $script:Seen = [System.Collections.Generic.List[string]]::new(); $script:Answers = $Answers
            { param($Record, $Endpoint, $AccessCode, $TimeoutSec)
              $script:Seen.Add((@($Record.PSObject.Properties.Name | Sort-Object) -join ',')); $script:Answers[[Math]::Min($script:Seen.Count, $script:Answers.Count) - 1] }
        }
        $script:Ok = [pscustomobject]@{ Status = 'ok'; Reason = 'uplink accepted' }
        function script:New-Fail([int]$Http, [string[]]$Fields = @()) { [pscustomobject]@{ Status = 'failed'; Reason = "uplink POST failed ($Http)"; HttpStatus = $Http; RefusedFields = $Fields } }
    }
    It 'Alerts is on the resend-without list' {
        Get-SITelemetryOptionalFields | Should -Contain 'Alerts'
    }
    It 'a heartbeat refused WITH Alerts (a 422 naming nothing) goes again ONCE without it, and is taken' {
        $w = New-Wire @((New-Fail 422), $script:Ok)
        $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx 3>$null
        $script:Seen.Count | Should -Be 2
        $script:Seen[0] | Should -Match 'Alerts'
        $script:Seen[1] | Should -Not -Match 'Alerts'
        "$($r.Result.Status)" | Should -Be 'ok'
    }
    It 'a 422 that names Alerts.open[0]: only Alerts is dropped, the rest of the record goes again as it was' {
        $w = New-Wire @((New-Fail 422 @('Alerts.open[0]')), $script:Ok)
        $r = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx 3>$null
        $script:Seen[1] | Should -BeExactly 'Jobs,Kind'
        "$($r.Result.Status)" | Should -Be 'ok'
    }
    It 'a timeout is not a refusal: the WHOLE record, Alerts included, goes once more' {
        $w = New-Wire @((New-Fail 0), $script:Ok)
        $null = Send-SITelemetryRecordWithFallback -Record (New-Hb) -Transport $w -Context $script:Ctx -RetryUntilUtc ([datetime]::UtcNow.AddMinutes(10)) -RetrySleep { param($s) } 3>$null
        $script:Seen[1] | Should -Match 'Alerts'
    }
}
