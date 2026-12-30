#Requires -Version 5.1
<#
    THE HEARTBEAT'S BACKUP, SETTINGS-CHANGED AND REPORTS-SWITCH FIELDS (framework HEARTBEAT-FIELDS v17 / UPDATE-1.4, Invardia live
    2026-12-19) AND A BEATEN RUN IS NEVER "FAILED" (#1741).

    What must hold (no database, no network -- every seam is a stub; the real rights are proven in SIv3-EngineSqlLeastPriv):
      1  Backup { lastGoodUtc, lastTriedUtc, result, what } comes from the backup job's OWN record (cfg.InstallState
         'ConfigBackupState', written by the job itself, which runs as the engine) -- the heartbeat never reads the backup table;
         no record = left out ("not told"); 'what' is plain words; si-data-1408 (older than 48 h) is raised from the same record.
      2  SettingsChanged { count24h, lastUtc } from the change journal (the setting rows only): a count, no names, no values.
      3  #1739 the reports switch: switched off = ONE last heartbeat with Telemetry { enabled: false, changedUtc }, then nothing;
         an install already off when it gets this version sends nothing at all; switched on again = Telemetry { true, changedUtc }.
      4  #1741 a run whose record is still beaten is never reported failed (Pipeline 'running', LastRun leaves it out); a run whose
         runner died (no beat for KilledRunMinutes) still is.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ConfigJournal.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-Audit.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-19T20:07:00', [DateTimeKind]::Utc)
    $script:Quiet = { param($l, $m) }
    function script:CfgRow([string]$K, [string]$Name, [string]$S = $null, $T1 = $null, $T2 = $null, $T3 = $null, $T4 = $null, $N1 = $null, $Txt = $null, $Txt2 = $null) {
        [pscustomobject]@{ K = $K; Name = $Name; S = $S; T1 = $T1; T2 = $T2; T3 = $T3; T4 = $T4; N1 = $N1; Txt = $Txt; Txt2 = $Txt2 }
    }
    function script:New-Ctx { [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
        Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.107'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 1
        InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' } }
    function script:New-Transport([switch]$Fail) {
        $sent = New-Object System.Collections.Generic.List[object]
        $t = { param($Record, $Endpoint, $AccessCode, $TimeoutSec)
               $sent.Add(($Record | ConvertTo-Json -Depth 10 -Compress))
               if ($Fail) { return [pscustomobject]@{ Status = 'failed'; Reason = 'uplink POST failed: 503' } }
               [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }.GetNewClosure()
        [pscustomobject]@{ Transport = $t; Sent = $sent }
    }
    # the Pro database as the tick sees it: the half hour's claim, the reports switch's record (cfg.InstallState 'TelemetrySwitch')
    # and the switch's setting row; every write of the record is kept
    function script:New-Db([string]$Record = $null, $SettingUtc = $null) {
        $st = @{ Record = $Record; Writes = (New-Object System.Collections.Generic.List[string]); Reads = 0 }; $recAt = $script:Now.AddDays(-1)
        $inv = { param($sql, $p, $mode)
            if ($sql -match "N'TelemetrySwitch'" -and $sql -match '@Value') { $st.Writes.Add([string]$p['Value']); $st.Record = [string]$p['Value']; return }
            if ($sql -match "N'TelemetrySwitch'") {
                $st.Reads++
                $o = New-Object System.Collections.Generic.List[object]
                if ($st.Record) { $o.Add(@{ K = 'record'; Value = $st.Record; At = $recAt }) }
                if ($SettingUtc) { $o.Add(@{ K = 'setting'; Value = 'false'; At = $SettingUtc }) }
                return , $o.ToArray()
            }
            if ($sql -match 'HeartbeatJob') { return @{ Claimed = 1 } }
        }.GetNewClosure()
        [pscustomobject]@{ Invoke = $inv; State = $st }
    }
    $script:Off = @{}; foreach ($n in (Get-SIHeartbeatFieldsContract).Names) { $script:Off[$n] = $false }
    function script:Only([string]$Name) { $s = @{}; foreach ($k in $script:Off.Keys) { $s[$k] = $false }; $s[$Name] = $true; $s }
    function script:Tick($Db, $T, [switch]$WithFields, [object[]]$CfgRows) {
        $a = @{ Context = (New-Ctx); Transport = $T.Transport; Now = $script:Now; HeartbeatCounts = { @{} }; ClaimInvoke = $Db.Invoke; Collections = $false; RunProgress = $false; SetupReport = $false }
        if ($WithFields) { $sw = @{}; foreach ($k in $script:Off.Keys) { $sw[$k] = $false }; $sw['Backup'] = $true; $sw['SettingsChanged'] = $true; $a['FieldSwitch'] = $sw; $a['CfgRows'] = $CfgRows }
        else { $a['FieldSwitch'] = $script:Off }
        Send-SIHeartbeatTick @a 6>$null 3>$null
    }
}

AfterAll { $global:SI_Telemetry_Enabled = $null }

Describe '1 Backup: the backup job records its own tries where the heartbeat may read them (no new database right)' -Tag 'none' {
    It 'the record: a good try sets both times, a failed one keeps the last good copy; never a name' {
        $t1 = $script:Now.AddDays(-2); $t2 = $script:Now.AddDays(-1)
        $a = Get-SIConfigBackupStateNext -Old '' -Ok $true -NowUtc $t1 | ConvertFrom-Json
        $a.result | Should -Be 'ok'; (ConvertTo-SIHeartbeatUtc $a.lastGoodUtc) | Should -Be '2026-12-17T20:07:00Z'; (ConvertTo-SIHeartbeatUtc $a.lastTriedUtc) | Should -Be '2026-12-17T20:07:00Z'
        $b = Get-SIConfigBackupStateNext -Old (Get-SIConfigBackupStateNext -Old '' -Ok $true -NowUtc $t1) -Ok $false -NowUtc $t2 | ConvertFrom-Json
        $b.result | Should -Be 'failed'; (ConvertTo-SIHeartbeatUtc $b.lastGoodUtc) | Should -Be '2026-12-17T20:07:00Z'; (ConvertTo-SIHeartbeatUtc $b.lastTriedUtc) | Should -Be '2026-12-18T20:07:00Z'
        $c = Get-SIConfigBackupStateNext -Old 'not json' -Ok $false -NowUtc $t2 | ConvertFrom-Json
        $c.lastGoodUtc | Should -BeNullOrEmpty; $c.result | Should -Be 'failed'
        @((Get-SIConfigBackupStateNext -Old '' -Ok $true -NowUtc $t1 | ConvertFrom-Json).PSObject.Properties.Name) | Should -Be @('lastGoodUtc', 'lastTriedUtc', 'result')
    }
    It 'Invoke-SIConfigBackup writes the record after a good backup AND after a failed one (the backup still throws), through cfg.InstallState only' {
        $mk = { param([switch]$Throw)
            $calls = New-Object System.Collections.ArrayList
            $inv = { param([string]$sql, $p, [string]$mode)
                [void]$calls.Add([pscustomobject]@{ Sql = $sql; Params = $p; Mode = $mode })
                if ($sql -match 'ConfigBackupTake') { if ($Throw) { throw 'the database is down' }; return , @(@{ BackupId = 7; NoChange = 0; EntityCountsJson = '[]' }) }
                if ($sql -match 'ConfigBackupPrune') { return , @() }
                if ($sql -match 'INSERT cfg\.AuditEvent') { return 'Saved' }
                $null }.GetNewClosure()
            [pscustomobject]@{ Invoke = $inv; Calls = $calls } }
        $s = & $mk
        $null = Invoke-SIConfigBackup -Invoke $s.Invoke -Actor 't' -RetentionDays 90 -Log $script:Quiet
        $w = @($s.Calls | Where-Object { $_.Sql -match "N'ConfigBackupState'" -and $_.Params -and $_.Params['Value'] })
        $w.Count | Should -Be 1
        ($w[0].Params['Value'] | ConvertFrom-Json).result | Should -Be 'ok'
        $w[0].Sql | Should -Match 'cfg\.InstallState'
        $w[0].Params['By'] | Should -Be 'caj-si-config-backup'
        $f = & $mk -Throw
        { Invoke-SIConfigBackup -Invoke $f.Invoke -Actor 't' -Log $script:Quiet } | Should -Throw '*database is down*'
        $fw = @($f.Calls | Where-Object { $_.Sql -match "N'ConfigBackupState'" -and $_.Params -and $_.Params['Value'] })
        $fw.Count | Should -Be 1
        ($fw[0].Params['Value'] | ConvertFrom-Json).result | Should -Be 'failed'
        # a record that cannot be written never fails the backup
        $bad = { param([string]$sql, $p, [string]$mode) if ($sql -match "ConfigBackupState") { throw 'no right' }; if ($sql -match 'INSERT cfg\.AuditEvent') { return 'Saved' }; if ($sql -match 'ConfigBackupTake') { return , @(@{ BackupId = 8; NoChange = 1; EntityCountsJson = '[]' }) }; $null }
        (Invoke-SIConfigBackup -Invoke $bad -Actor 't' -NoPrune -Log $script:Quiet).BackupId | Should -Be 8
    }
    It 'the heartbeat''s field: EXACTLY { lastGoodUtc, lastTriedUtc, result, what } from the record; no record = left out; what is plain words' {
        $row = CfgRow 'state' 'ConfigBackupState' -T1 $script:Now.AddHours(-2) -Txt '{"lastGoodUtc":"2026-12-18T18:00:41Z","lastTriedUtc":"2026-12-19T18:00:12Z","result":"failed"}'
        $b = ConvertTo-SIHeartbeatBackup $row
        @($b.PSObject.Properties.Name) | Should -Be @('lastGoodUtc', 'lastTriedUtc', 'result', 'what')
        $b.lastGoodUtc | Should -Be '2026-12-18T18:00:41Z'; $b.lastTriedUtc | Should -Be '2026-12-19T18:00:12Z'; $b.result | Should -Be 'failed'
        $b.what | Should -Be 'configuration'
        $b.what | Should -MatchExactly '^[A-Za-z][A-Za-z ,()-]{0,59}$' -Because 'Invardia''s rule: no dot, slash, @, colon or digit -- never a server, account or file name'
        Test-SIHeartbeatField -Name 'Backup' -Value $b | Should -BeNullOrEmpty
        ConvertTo-SIHeartbeatBackup $null | Should -BeNullOrEmpty
        ConvertTo-SIHeartbeatBackup (CfgRow 'state' 'ConfigBackupState' -Txt 'not json') | Should -BeNullOrEmpty
        ConvertTo-SIHeartbeatBackup (CfgRow 'state' 'ConfigBackupState' -Txt '{"lastTriedUtc":"2026-12-19T18:00:12Z","result":"maybe"}') | Should -BeNullOrEmpty
        # the validator refuses what Invardia refuses
        Test-SIHeartbeatField -Name 'Backup' -Value ([pscustomobject][ordered]@{ lastGoodUtc = $null; lastTriedUtc = '2026-12-19T18:00:12Z'; result = 'ok'; what = 'configuration' }) | Should -Match 'ok without a good copy'
        Test-SIHeartbeatField -Name 'Backup' -Value ([pscustomobject][ordered]@{ lastGoodUtc = $null; lastTriedUtc = $null; result = 'none'; what = 'x.y' }) | Should -Not -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'Backup' -Value ([pscustomobject][ordered]@{ lastGoodUtc = $null; lastTriedUtc = $null; result = 'none'; what = 'configuration'; server = 'x' }) | Should -Match 'has the fields'
    }
    It 'on the heartbeat: the field goes from this tick''s ONE settings read; the read names the record and never the backup table' {
        $rows = @((CfgRow 'state' 'ConfigBackupState' -T1 $script:Now.AddHours(-2) -Txt '{"lastGoodUtc":"2026-12-19T18:00:41Z","lastTriedUtc":"2026-12-19T18:00:41Z","result":"ok"}'))
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (Only 'Backup') -CfgRows $rows -Log { param($l) }
        $f.Contains('Backup') | Should -BeTrue
        ($f['Backup'] | ConvertTo-Json -Compress) | Should -Be '{"lastGoodUtc":"2026-12-19T18:00:41Z","lastTriedUtc":"2026-12-19T18:00:41Z","result":"ok","what":"configuration"}'
        (New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch (Only 'Backup') -CfgRows @() -Log { param($l) }).Contains('Backup') | Should -BeFalse -Because 'no record yet: "not told", never a made-up "no backup"'
        $sql = Get-SIHeartbeatFieldsCfgSql
        $sql | Should -Match "FROM cfg\.InstallState WHERE Name = N'ConfigBackupState'"
        $sql | Should -Not -Match 'cfg\.ConfigBackup\b' -Because 'the engine role may not read the backup table, and no right is added'
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Backup' -Ring 2 -Value $null -EnvValue '').On | Should -BeTrue -Because 'live at Invardia: every ring'
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'Backup' -Ring 2 -Value 'off' -EnvValue '').On | Should -BeFalse
    }
    It 'si-data-1408 from the same record: the last good copy older than 48 hours, only where the job is on its timer' {
        $n = $script:Now
        $job = { param($trigger = 'Schedule') ConvertFrom-SIHeartbeatArmJob ([pscustomobject]@{ name = 'caj-si-config-backup'; systemData = [pscustomobject]@{ lastModifiedAt = $n.AddDays(-9) }; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ triggerType = $trigger }; template = [pscustomobject]@{ containers = @() } } }) }
        $rec = { param($good, $tried, $res) CfgRow 'state' 'ConfigBackupState' -T1 $tried -Txt (([ordered]@{ lastGoodUtc = $(if ($good) { ConvertTo-SIHeartbeatUtc $good } else { $null }); lastTriedUtc = (ConvertTo-SIHeartbeatUtc $tried); result = $res }) | ConvertTo-Json -Compress) }
        $w = { param($row, $jobs) @(Get-SIHeartbeatWarnings -Rows @($row) -ArmJobs $jobs -NowUtc $n -Catalogue @('si-data-1408')) }
        $x = @(& $w (& $rec $n.AddHours(-50) $n.AddHours(-2) 'failed') @((& $job)))
        @($x.code) | Should -Be @('si-data-1408'); $x[0].sinceUtc | Should -Be (ConvertTo-SIHeartbeatUtc $n.AddHours(-50))
        @(& $w (& $rec $n.AddHours(-47) $n.AddHours(-47) 'ok') @((& $job))).Count | Should -Be 0
        @(& $w (& $rec $null $n.AddHours(-2) 'failed') @((& $job)))[0].sinceUtc | Should -Be (ConvertTo-SIHeartbeatUtc $n.AddDays(-9)) -Because 'it never took a good one'
        @(& $w (& $rec $n.AddHours(-90) $n.AddHours(-2) 'failed') @()).Count | Should -Be 0 -Because 'this install has no such job'
        @(& $w (& $rec $n.AddHours(-90) $n.AddHours(-2) 'failed') @((& $job 'Manual'))).Count | Should -Be 0 -Because 'its timer is switched off'
        @(Get-SIHeartbeatWarnings -Rows @() -ArmJobs @((& $job)) -NowUtc $n -Catalogue @('si-data-1408')).Count | Should -Be 0 -Because 'no record yet'
    }
}

Describe '2 SettingsChanged: a count from the change journal, no names, no values' {
    It 'EXACTLY { count24h, lastUtc } from the read''s setchg row; no row = left out' {
        $s = ConvertTo-SIHeartbeatSettingsChanged (CfgRow 'setchg' 'SettingsChanged' -T1 $script:Now.AddHours(-3) -N1 ([long]4))
        @($s.PSObject.Properties.Name) | Should -Be @('count24h', 'lastUtc')
        $s.count24h | Should -Be 4; $s.lastUtc | Should -Be '2026-12-19T17:07:00Z'
        Test-SIHeartbeatField -Name 'SettingsChanged' -Value $s | Should -BeNullOrEmpty
        $z = ConvertTo-SIHeartbeatSettingsChanged (CfgRow 'setchg' 'SettingsChanged' -N1 ([long]0))
        $z.count24h | Should -Be 0; $z.lastUtc | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'SettingsChanged' -Value $z | Should -BeNullOrEmpty
        $old = ConvertTo-SIHeartbeatSettingsChanged (CfgRow 'setchg' 'SettingsChanged' -T1 $script:Now.AddDays(-40) -N1 ([long]0))
        $old.count24h | Should -Be 0; $old.lastUtc | Should -Be '2026-11-09T20:07:00Z'
        ConvertTo-SIHeartbeatSettingsChanged $null | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'SettingsChanged' -Value ([pscustomobject][ordered]@{ count24h = 1; lastUtc = '2026-12-19T17:07:00Z'; name = 'SI_X' }) | Should -Match 'has the fields'
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:Now -Switch (Only 'SettingsChanged') -CfgRows @((CfgRow 'setchg' 'SettingsChanged' -T1 $script:Now.AddHours(-3) -N1 ([long]2))) -Log { param($l) }
        ($f['SettingsChanged'] | ConvertTo-Json -Compress) | Should -Be '{"count24h":2,"lastUtc":"2026-12-19T17:07:00Z"}'
    }
    It 'the read counts the journal''s setting rows of the last 24 hours and reads no name, actor or value column' {
        $sql = Get-SIHeartbeatFieldsCfgSql
        $m = [regex]::Match($sql, "(?s)INSERT @r \(K, Name, T1, N1\)\s+SELECT N'setchg'.*?;\s*\r?\n")
        $m.Success | Should -BeTrue
        $m.Value | Should -Match "FROM cfg\.ConfigJournal AS j WHERE j\.Entity = N'setting'"
        $m.Value | Should -Match 'DATEADD\(HOUR, -24, SYSUTCDATETIME\(\)\)'
        $m.Value | Should -Not -Match 'EntityKey|InitiatedBy|ApprovedBy|BeforeJson|AfterJson|Reason'
    }
}

Describe '3 #1739 the reports switch: one last report when switched off, then nothing' {
    AfterEach { $global:SI_Telemetry_Enabled = $null; $global:SI_HeartbeatJobWarned = $null; $global:SI_HeartbeatFieldProblemsSaid = $null }
    It 'switched off after this version saw it on: ONE heartbeat with Telemetry { enabled: false, changedUtc }, then nothing' {
        $set = $script:Now.AddMinutes(-20)
        $db = New-Db -Record '{"enabled":true,"changedUtc":null,"offSentUtc":null}' -SettingUtc $set
        $global:SI_Telemetry_Enabled = $false
        $t = New-Transport
        $r = Tick $db $t
        $r.Status | Should -Be 'sent'
        $t.Sent.Count | Should -Be 1
        $j = $t.Sent[0] | ConvertFrom-Json
        @($j.Telemetry.PSObject.Properties.Name) | Should -Be @('enabled', 'changedUtc')
        $j.Telemetry.enabled | Should -BeFalse
        (ConvertTo-SIHeartbeatUtc $j.Telemetry.changedUtc) | Should -Be '2026-12-19T19:47:00Z' -Because 'when the setting was switched'
        ($db.State.Record | ConvertFrom-Json).enabled | Should -BeFalse -Because 'recorded once Invardia took it'
        # every tick after it sends nothing -- also an extra heartbeat
        $t2 = New-Transport
        (Tick $db $t2).Status | Should -Be 'disabled'
        (Send-SIHeartbeatTick -Context (New-Ctx) -Transport $t2.Transport -Now $script:Now.AddHours(1) -ClaimInvoke $db.Invoke -Extra -HeartbeatCounts { @{} } -FieldSwitch $script:Off -SetupReport $false 6>$null 3>$null).Status | Should -Be 'disabled'
        $t2.Sent.Count | Should -Be 0
    }
    It 'already off when it got this version (no record): nothing at all, not that one report either' {
        $db = New-Db -SettingUtc $script:Now.AddDays(-30)
        $global:SI_Telemetry_Enabled = $false
        $t = New-Transport
        (Tick $db $t).Status | Should -Be 'disabled'
        (Tick $db $t).Status | Should -Be 'disabled'
        $t.Sent.Count | Should -Be 0
        ($db.State.Record | ConvertFrom-Json).enabled | Should -BeFalse
    }
    It 'a last report Invardia did not take is tried again next tick -- and only until it is taken' {
        $db = New-Db -Record '{"enabled":true,"changedUtc":null,"offSentUtc":null}'
        $global:SI_Telemetry_Enabled = $false
        $f = New-Transport -Fail
        (Tick $db $f).Status | Should -Be 'failed'
        ($db.State.Record | ConvertFrom-Json).enabled | Should -BeTrue -Because 'not taken: not recorded as told'
        $ok = New-Transport
        (Tick $db $ok).Status | Should -Be 'sent'
        (Tick $db $ok).Status | Should -Be 'disabled'
        $ok.Sent.Count | Should -Be 1
    }
    It 'a switch that could not be read sends nothing while off (never a guess)' {
        $global:SI_Telemetry_Enabled = $false
        $t = New-Transport
        $boom = { param($sql, $p, $mode) throw 'database down' }
        (Send-SIHeartbeatTick -Context (New-Ctx) -Transport $t.Transport -Now $script:Now -ClaimInvoke $boom -HeartbeatCounts { @{} } -FieldSwitch $script:Off -SetupReport $false 6>$null 3>$null).Status | Should -Be 'disabled'
        (Send-SIHeartbeatTick -Context (New-Ctx) -Transport $t.Transport -Now $script:Now 6>$null 3>$null).Status | Should -Be 'disabled'
        $t.Sent.Count | Should -Be 0
    }
    It 'switched on again: reports go again with Telemetry { enabled: true, changedUtc }, recorded once' {
        $db = New-Db -Record '{"enabled":false,"changedUtc":"2026-12-01T10:00:00Z","offSentUtc":"2026-12-01T10:30:00Z"}' -SettingUtc $script:Now.AddMinutes(-5)
        $t = New-Transport
        (Tick $db $t).Status | Should -Be 'sent'
        $j = $t.Sent[0] | ConvertFrom-Json
        $j.Telemetry.enabled | Should -BeTrue
        (ConvertTo-SIHeartbeatUtc $j.Telemetry.changedUtc) | Should -Be '2026-12-19T20:02:00Z'
        ($db.State.Record | ConvertFrom-Json).enabled | Should -BeTrue
        $db.State.Writes.Count | Should -Be 1
        $null = Tick $db $t
        $db.State.Writes.Count | Should -Be 1 -Because 'nothing changed'
        ($t.Sent[1] | ConvertFrom-Json).Telemetry.enabled | Should -BeTrue -Because 'every heartbeat may repeat it'
    }
    It 'on and never switched (no setting row): no Telemetry block -- the change time is not known' {
        $db = New-Db
        $t = New-Transport
        (Tick $db $t).Status | Should -Be 'sent'
        $t.Sent[0] | Should -Not -Match '"Telemetry"'
        ($db.State.Record | ConvertFrom-Json).enabled | Should -BeTrue
    }
    It 'the decision itself (pure)' {
        $st = { param($rec, $set) [pscustomobject]@{ Read = $true; Record = $(if ($rec) { $rec | ConvertFrom-Json } else { $null }); SettingUtc = $set } }
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State (& $st '{"enabled":true,"changedUtc":"2026-12-01T00:00:00Z"}' '2026-12-19T19:00:00Z') -NowUtc $script:Now).Action | Should -Be 'last-off'
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State (& $st '{"enabled":true,"changedUtc":"2026-12-01T00:00:00Z"}' '2026-12-19T19:00:00Z') -NowUtc $script:Now).Wire.changedUtc | Should -Be '2026-12-19T19:00:00Z'
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State (& $st '{"enabled":true,"changedUtc":"2026-12-01T00:00:00Z"}' $null) -NowUtc $script:Now).Wire.changedUtc | Should -Be '2026-12-19T20:07:00Z' -Because 'no setting time: when this job saw it'
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State (& $st '{"enabled":false}' $null) -NowUtc $script:Now).Action | Should -Be 'silent'
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State (& $st $null $null) -NowUtc $script:Now).Action | Should -Be 'silent'
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State ([pscustomobject]@{ Read = $false; Record = $null; SettingUtc = $null }) -NowUtc $script:Now).Action | Should -Be 'silent'
        (Resolve-SIHeartbeatTelemetrySwitch -Enabled $true -State (& $st $null $null) -NowUtc $script:Now).Action | Should -Be 'send'
    }
    It 'Invardia''s Telemetry shape: { enabled (bool), changedUtc (ISO UTC) } -- exactly these two keys' {
        $w = (Resolve-SIHeartbeatTelemetrySwitch -Enabled $false -State ([pscustomobject]@{ Read = $true; Record = ('{"enabled":true}' | ConvertFrom-Json); SettingUtc = '2026-12-19T19:00:00Z' }) -NowUtc $script:Now).Wire
        ($w | ConvertTo-Json -Compress) | Should -Be '{"enabled":false,"changedUtc":"2026-12-19T19:00:00Z"}'
    }
}

Describe '4 #1741 a run that is still beaten is never "failed"; a run whose runner died still is' {
    BeforeAll {
        $script:Km = [int]$script:SIHeartbeatFields.KilledRunMinutes
        # LastRun's read: the run row (T3 = HeartbeatUtc) and its steps
        function script:LrRows([string]$State, $Beat) {
            @([pscustomobject]@{ K = 'run'; Id = 'flow-20261219-0100'; S = $State; Trg = 'schedule'; FromStep = $null; Scope = 'pipeline'; T1 = $script:Now.AddHours(-5); T2 = $null; T3 = $Beat; N1 = $null; N2 = $null; Job = $null; Txt = $null; Err = $null; Ver = '3.1.107' },
              [pscustomobject]@{ K = 'step'; Id = 'flow-20261219-0100'; S = 'Success'; Trg = $null; FromStep = $null; Scope = $null; T1 = $script:Now.AddHours(-5); T2 = $script:Now.AddHours(-3); T3 = $null; N1 = 1; N2 = 1; Job = 'asset-datasync'; Txt = $null; Err = $null; Ver = $null })
        }
        # Pipeline's read: the run row and the step that has ended (the copies are written after it)
        function script:PlRows([string]$State, $Beat) {
            @((CfgRow 'run' 'flow-20261219-0100' $State $script:Now.AddHours(-5) $null $Beat),
              (CfgRow 'step' 'asset-datasync' 'Success' $script:Now.AddHours(-5) $script:Now.AddHours(-3) $null $null 1 'flow-20261219-0100'))
        }
    }
    It 'the copies written for hours after the last step, the run beaten a minute ago: Pipeline running, LastRun leaves it out' {
        $beat = $script:Now.AddMinutes(-1)
        (Get-SIHeartbeatPipeline -Rows (PlRows 'Running' $beat) -NowUtc $script:Now).state | Should -Be 'running'
        Get-SIHeartbeatLastRun -Rows (LrRows 'Running' $beat) -PublishedRows @() -NowUtc $script:Now | Should -BeNullOrEmpty -Because 'a run that still beats has not finished'
        # just inside the limit: still alive
        $edge = $script:Now.AddMinutes(-($script:Km - 1))
        (Get-SIHeartbeatPipeline -Rows (PlRows 'Running' $edge) -NowUtc $script:Now).state | Should -Be 'running'
        Get-SIHeartbeatLastRun -Rows (LrRows 'Running' $edge) -PublishedRows @() -NowUtc $script:Now | Should -BeNullOrEmpty
    }
    It 'NEGATIVE: the runner died (no beat for KilledRunMinutes) -- Pipeline failed, LastRun failed, ended when it was found dead' {
        $dead = $script:Now.AddMinutes(-($script:Km + 1))
        $p = Get-SIHeartbeatPipeline -Rows (PlRows 'Running' $dead) -NowUtc $script:Now
        $p.state | Should -Be 'failed'
        $p.lastEndedUtc | Should -Be (ConvertTo-SIHeartbeatUtc $dead.AddMinutes($script:Km))
        $lr = Get-SIHeartbeatLastRun -Rows (LrRows 'Running' $dead) -PublishedRows @() -NowUtc $script:Now
        $lr.result | Should -Be 'failed'
        $lr.endedUtc | Should -Be (ConvertTo-SIHeartbeatUtc $dead.AddMinutes($script:Km))
    }
    It 'the runner''s beat (#1741, New-SIPipelineLockBeat with the run store) keeps the heartbeat''s judgement at running, and stops on an ended run' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
        if (-not (Get-Command -Name New-SIPipelineDocControl -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-Pipeline.ps1') }
        # DATA-SI3-B004/B007: the file-backed stores are test doubles now (the runner ships SQL only)
        . (Join-Path $PSScriptRoot '_SIFlowFileStores.ps1')
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('sihbbeat-{0}' -f ([guid]::NewGuid().ToString('N').Substring(0, 10))); New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $ctl = New-SIPipelineDocControl -Docs (New-SIPipelineFileDocs -Folder $dir); $null = $ctl.AcquireLock('runner-1', 'the pipeline', 15)
        $saved = New-Object System.Collections.Generic.List[object]
        $store = [pscustomobject]@{ Saved = $saved }; $store | Add-Member -MemberType ScriptMethod -Name Save -Value { param($s) $this.Saved.Add([datetime]$s.HeartbeatUtc) }
        $old = [datetime]::UtcNow.AddMinutes(-($script:Km + 20))
        $run = [pscustomobject]@{ FlowRunId = 'flow-x'; State = 'Running'; EndedUtc = $null; HeartbeatUtc = $old }
        $beat = New-SIPipelineLockBeat -Control $ctl -Holder 'runner-1' -FlowRunId 'flow-x' -What 'writing the copies' -Log { param($l, $m) } -RunStore $store -RunState $run
        $null = & $beat
        $saved.Count | Should -Be 1
        $now = [datetime]::UtcNow
        Test-SIHeartbeatRunKilled -State 'Running' -BeatUtc $run.HeartbeatUtc -NowUtc $now | Should -BeNullOrEmpty -Because 'the beat moved the run''s HeartbeatUtc to now'
        (Get-SIHeartbeatPipeline -Rows @((CfgRow 'run' 'flow-x' 'Running' $now.AddHours(-4) $null $run.HeartbeatUtc)) -NowUtc $now).state | Should -Be 'running'
        # CONTROL: without that beat the same run was called killed
        Test-SIHeartbeatRunKilled -State 'Running' -BeatUtc $old -NowUtc $now | Should -Not -BeNullOrEmpty
        # an ended run is never beaten again
        $run.State = 'Succeeded'; $run.EndedUtc = $now
        $null = & $beat
        $saved.Count | Should -Be 1
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
