#Requires -Version 7.0
<#
    DATA-SI3-B004 -- CONTROL SWITCHES AND THE ONE SETTINGS WRITER, offline (framework DATA-IN-SQL-1 point 2b):
      * the catalog marks the control switches ("control": true) with their safe value ("failSafe"): every guard switch, the
        guard / mail / update / telemetry switches of the design's list; the new keys (SI_Invardia_Connect, the updater's
        settings, the engine settings that were only a job's environment) are there;
      * Set-SIProSetting applies a control switch's change made by ONE person at once -- no second approval (owner
        2026-12-22: "there should be no second approval") -- through cfg.SettingSet (whose audit row settings.control.changed
        is the record), and raises one LOCAL alert line (never the wire); no path refuses it for a missing second person;
      * Resolve-SIControlFailSafe: a control switch that cannot be read resolves to its failSafe; any other setting stops;
      * no product code writes cfg.Setting directly any more -- only cfg.SettingSet (sql\si-pro-settings.sql) does;
      * the settings write DENY waits until the updater and the web app run this release, and the way back refuses a DENY
        another release recorded.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettingWrite.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SettingWriteDeny.ps1')
    $script:Catalog = @((Get-Content -Raw (Join-Path $script:SIRoot 'config\settings.catalog.locked.json') | ConvertFrom-Json).settings)
    function script:New-FakeStore([string]$Current = $null) {
        $calls = New-Object System.Collections.Generic.List[object]
        $cur = $Current
        $invoke = { param($sql, $p, $mode) $calls.Add([pscustomobject]@{ Sql = $sql; P = $p; Mode = $mode })
            if ($sql -match 'SELECT ValueJson FROM cfg\.Setting') { if ($null -ne $cur) { return , @(@{ ValueJson = $cur }) } else { return , @() } }
            if ($sql -match 'EXEC cfg\.SettingSet') { return , @(@{ Outcome = 'Saved'; OldValue = $cur; Control = 1 }) }
            , @() }.GetNewClosure()
        [pscustomobject]@{ Name = 'fake'; Invoke = $invoke; Calls = $calls }
    }
}

Describe 'the catalog: control switches and the keys that were only a job''s environment' -Tag 'none' {
    It 'every guard switch and the design''s list are control switches with a failSafe' {
        foreach ($n in 'SI_Guards_Enabled', 'SI_GuardMail_Enabled', 'SI_DataHealth_Enabled', 'SI_InvardiaUpdate_Enabled', 'SI_Telemetry_Enabled', 'SI_Uplink_SizingLiveRead',
                       'SI_Updater_Block', 'SI_Updater_SqlLeastPrivilege', 'SI_SecurityBaseline_NewInstall', 'SI_Inside_Exempt') {
            $s = @($script:Catalog | Where-Object name -eq $n)[0]
            $s | Should -Not -BeNullOrEmpty -Because $n
            $s.control | Should -BeTrue -Because $n
            $s.PSObject.Properties['failSafe'] | Should -Not -BeNullOrEmpty -Because $n
        }
        foreach ($g in @($script:Catalog | Where-Object { $_.name -match '^SI_Guard_[A-Za-z0-9]+_(Enabled|Mail)$' })) { $g.control | Should -BeTrue -Because $g.name; $g.failSafe | Should -BeTrue }
    }
    It 'the report mails'' own switches are plain settings, not control switches (turning a report mail off silences no guard)' {
        foreach ($n in 'SendMail', 'RiskAnalysis_Summary_SendMail', 'RiskAnalysis_Detailed_SendMail', 'Mail_SecurityInsight_Summary_SendMail',
                       'Mail_SecurityInsight_Detailed_SendMail', 'Mail_CloseLoop_Daily_SendMail', 'SI_Pro_DepartmentReport_SendMail',
                       'SI_Pro_GovernanceNotify_SendMail', 'SI_Pro_TaskDigest_SendMail', 'SI_Pro_TechnicalReview_SendMail') {
            $s = @($script:Catalog | Where-Object name -eq $n)[0]
            $s | Should -Not -BeNullOrEmpty -Because $n
            [bool]$s.PSObject.Properties['control'] | Should -BeFalse -Because $n
        }
        @($script:Catalog | Where-Object { $_.control }).Count | Should -Be 99   # + signedrequest.keys.wait and signedrequest.change.refused, on/off and mail (3.1.122)
    }
    It 'SI_Updater_Block names the COMPONENTS the updater skips (engine-image), never a version' {
        $b = @($script:Catalog | Where-Object name -eq 'SI_Updater_Block')[0]
        "$($b.label) $($b.description) $($b.purpose) $($b.effect)" | Should -Not -Match '(?i)\bversions?\b|3\.1\.'
        "$($b.description) $($b.purpose)" | Should -Match 'engine-image'
        # a list is checked as its items joined by a space (Test-SISettingValue and its C# port SettingValidator)
        (@('engine-image') -join ' ') | Should -Match $b.pattern
        (@('engine-image', 'engine-image') -join ' ') | Should -Match $b.pattern
        (@('3.1.105') -join ' ') | Should -Not -Match $b.pattern
        (@('engine-image', '3.1.105') -join ' ') | Should -Not -Match $b.pattern
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'))
        $src | Should -Match "\$Blocked -contains 'engine-image'"
    }
    It 'consent is not a control switch; the new keys are in the catalog' {
        $c = @($script:Catalog | Where-Object name -eq 'SI_Invardia_Connect')[0]
        $c | Should -Not -BeNullOrEmpty
        [bool]$c.PSObject.Properties['control'] | Should -BeFalse
        foreach ($n in 'SI_Updater_SelfUpdate', 'SI_Updater_ImagePrune', 'SI_Updater_IdentityCleanup', 'SI_Updater_WaitMinutes', 'SI_Updater_WebAppMove',
                       'SI_LogIngest_ParallelPosts', 'SI_ExportUpload_Parallel', 'SI_RA_ScoringThreads', 'SI_SecurityBaseline_KvPurgeProtection') {
            @($script:Catalog | Where-Object name -eq $n).Count | Should -Be 1 -Because $n
        }
    }
    It 'a control switch''s failSafe is a value of its own type' {
        foreach ($s in @($script:Catalog | Where-Object { $_.control })) {
            switch ($s.type) {
                'bool' { $s.failSafe | Should -BeOfType [bool] -Because $s.name }
                'list' { , $s.failSafe | Should -BeOfType [object[]] -Because $s.name }
                'enum' { @($s.values) | Should -Contain ([string]$s.failSafe) -Because $s.name }
            }
        }
    }
}

Describe 'Set-SIProSetting: the control rule, the one writer, the local alert' {
    It 'a control switch changed by ONE person (no -ApprovedBy): applied at once -- one EXEC cfg.SettingSet, no approver -- and one alert line (local only)' {
        $st = New-FakeStore -Current 'true'
        $w = $null
        $r = Set-SIProSetting -Store $st -Catalog $script:Catalog -Name 'SI_GuardMail_Enabled' -Scope 'solution' -Value $false -ChangedBy 'anna' -PassThru -WarningVariable w -WarningAction SilentlyContinue
        $exec = @($st.Calls | Where-Object { $_.Sql -match 'EXEC cfg\.SettingSet' })
        $exec.Count | Should -Be 1
        $exec[0].P['ApprovedBy'] | Should -BeNullOrEmpty
        $exec[0].P['By'] | Should -Be 'anna'
        $exec[0].Sql | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE)\s+(FROM\s+)?cfg\.Setting\b'
        $r.Outcome | Should -Be 'Saved'
        @($w | Where-Object { "$_" -match '^ALERT: control switch SI_GuardMail_Enabled \(solution\) changed: true -> false; changed by anna \(audit trail: settings\.control\.changed\)$' }).Count | Should -Be 1
        # the same person named as the approver is no refusal either; a Reset of the safe value, a list switch, a Key Vault
        # name: all applied by one person
        { Set-SIProSetting -Store (New-FakeStore -Current 'true') -Catalog $script:Catalog -Name 'SI_Guards_Enabled' -Scope 'solution' -Value $false -ChangedBy 'anna' -ApprovedBy 'Anna' -WarningAction SilentlyContinue } | Should -Not -Throw
        { Set-SIProSetting -Store (New-FakeStore -Current 'true') -Catalog $script:Catalog -Name 'SI_Guards_Enabled' -Scope 'solution' -Action Reset -ChangedBy 'anna' -WarningAction SilentlyContinue } | Should -Not -Throw
        { Set-SIProSetting -Store (New-FakeStore -Current '[]') -Catalog $script:Catalog -Name 'SI_Updater_Block' -Scope 'solution' -Value @('engine-image') -ChangedBy 'anna' -WarningAction SilentlyContinue } | Should -Not -Throw
    }
    It 'no path refuses a control switch for a missing second person: no such rule in the PowerShell writer, the import or cfg.SettingSet' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettingWrite.ps1'))
        $src | Should -Not -Match 'Test-SIControlChangeNeedsApproval|second person must approve'
        $imp = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettings.ps1')) + [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Import-SIProSettings.ps1'))
        $imp | Should -Not -Match 'Add-SIProImportRefusedInfo|second person'
        $sql = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        $proc = $sql.Substring($sql.IndexOf('CREATE OR ALTER PROCEDURE cfg.SettingSet')); $proc = $proc.Substring(0, $proc.IndexOf("END');"))
        $proc | Should -Not -Match '51977|second person approves|@weakens'
        # security review 3.1.112 finding 4: the audit row is written by the trigger on cfg.Setting for EVERY writer; the procedure says who and why
        $proc | Should -Match ([regex]::Escape("EXEC sys.sp_set_session_context @key = N''si.cfg.via'', @value = N''SettingSet''"))
        $trg = $sql.Substring($sql.IndexOf('CREATE OR ALTER TRIGGER cfg.TR_Setting_ControlAudit ON cfg.Setting AFTER INSERT, UPDATE, DELETE'))
        $trg.Substring(0, $trg.IndexOf("END');")) | Should -Match "N''settings\.control\.changed''"
        $proc | Should -Not -Match 'SIWeb_ConfigSecondPerson' -Because 'the restore opt-in is no control switch: a read failure must never switch a second approval ON'
    }
    It 'a change toward the safe value is applied too; a non-control setting raises no alert line' {
        $st = New-FakeStore -Current 'false'
        { Set-SIProSetting -Store $st -Catalog $script:Catalog -Name 'SI_GuardMail_Enabled' -Scope 'solution' -Value $true -ChangedBy 'anna' -WarningAction SilentlyContinue } | Should -Not -Throw
        $st2 = New-FakeStore; $w = $null
        Set-SIProSetting -Store $st2 -Catalog $script:Catalog -Name 'AI_MaxAttempts' -Scope 'solution' -Value 2 -ChangedBy 'anna' -WarningVariable w -WarningAction SilentlyContinue
        @($w | Where-Object { "$_" -match '^ALERT' }).Count | Should -Be 0
    }
    It 'without -PassThru nothing is returned (callers never capture the writer''s output)' {
        $st = New-FakeStore
        $out = @(Set-SIProSetting -Store $st -Catalog $script:Catalog -Name 'AI_MaxAttempts' -Scope 'solution' -Value 2 -ChangedBy 'anna')
        $out.Count | Should -Be 0
    }
}

Describe 'the guard event settings.control-changed (Invardia''s shape; NOT on the wire)' {
    It 'a boolean setting carries its catalog values in from / to / safeValue; no person''s name' {
        $g = @($script:Catalog | Where-Object name -eq 'SI_GuardMail_Enabled')[0]
        $e = New-SIControlChangedEvent -Setting $g -Scope 'solution' -Action Set -OldJson 'true' -NewJson 'false' -At ([datetime]'2026-12-22T18:00:00Z') -AuditId 7
        $e.guardId | Should -Be 'settings.control-changed'; $e.outcome | Should -Be 'warning'; $e.area | Should -Be 'settings'
        $e.from | Should -Be 'true'; $e.to | Should -Be 'false'; $e.safeValue | Should -Be 'true'
        $e.secondPerson | Should -BeFalse -Because 'no second approval: always false, kept in Invardia''s agreed shape'; $e.secondPerson | Should -BeOfType [bool]; $e.atUtc | Should -Be '2026-12-22T18:00:00Z'; $e.auditId | Should -Be 7
        @($e.Keys) | Should -Be @('guardId', 'outcome', 'area', 'setting', 'scope', 'action', 'from', 'to', 'safeValue', 'secondPerson', 'atUtc', 'auditId')
    }
    It 'an enum setting carries only a value of its list; a value off the list is null' {
        $s = @($script:Catalog | Where-Object name -eq 'SI_Updater_SqlLeastPrivilege')[0]
        $e = New-SIControlChangedEvent -Setting $s -Scope 'solution' -OldJson '"apply"' -NewJson '"something else"'
        $e.from | Should -Be 'apply'; $e.to | Should -BeNullOrEmpty; $e.safeValue | Should -Be 'apply'
    }
    It 'a free-text or list setting gives nulls, never free text' {
        $b = @($script:Catalog | Where-Object name -eq 'SI_Updater_Block')[0]
        $e = New-SIControlChangedEvent -Setting $b -Scope 'solution' -OldJson '[]' -NewJson '["engine-image"]'
        $e.from | Should -BeNullOrEmpty; $e.to | Should -BeNullOrEmpty; $e.safeValue | Should -BeNullOrEmpty
        $txt = [pscustomobject]@{ name = 'SI_Some_Text'; type = 'text'; control = $true; failSafe = 'secret words' }
        $e2 = New-SIControlChangedEvent -Setting $txt -Scope 'solution' -OldJson '"old words"' -NewJson '"new words"'
        $e2.from | Should -BeNullOrEmpty; $e2.to | Should -BeNullOrEmpty; $e2.safeValue | Should -BeNullOrEmpty
    }
    It 'Invardia''s strict shape: exactly the agreed keys; from / to / safeValue strings of at most 32 characters or null; a boolean as the string' {
        $agreed = @('guardId', 'outcome', 'area', 'setting', 'scope', 'action', 'from', 'to', 'safeValue', 'secondPerson', 'atUtc', 'auditId')
        $long = [pscustomobject]@{ name = 'SI_Long_Enum'; type = 'enum'; control = $true; failSafe = ('x' * 33); values = @(('x' * 33), 'short') }
        foreach ($case in @(
            @{ S = @($script:Catalog | Where-Object name -eq 'SI_GuardMail_Enabled')[0]; O = 'true'; N = 'false' }
            @{ S = @($script:Catalog | Where-Object name -eq 'SI_Updater_SqlLeastPrivilege')[0]; O = '"apply"'; N = '"plan"' }
            @{ S = @($script:Catalog | Where-Object name -eq 'SI_Updater_Block')[0]; O = '[]'; N = '["engine-image"]' }
            @{ S = $long; O = ('"' + ('x' * 33) + '"'); N = '"short"' })) {
            $e = New-SIControlChangedEvent -Setting $case.S -Scope 'solution' -OldJson $case.O -NewJson $case.N -AuditId 1
            @($e.Keys) | Should -Be $agreed
            foreach ($k in 'from', 'to', 'safeValue') {
                $v = $e[$k]
                if ($null -ne $v) { $v | Should -BeOfType [string] -Because "$($case.S.name).$k"; $v.Length | Should -BeLessOrEqual 32 }
            }
            ($e | ConvertTo-Json -Compress) | Should -Not -Match '"(from|to|safeValue)":(true|false)'
        }
        $b = New-SIControlChangedEvent -Setting @($script:Catalog | Where-Object name -eq 'SI_GuardMail_Enabled')[0] -Scope 'solution' -OldJson 'true' -NewJson 'false'
        ($b | ConvertTo-Json -Compress) | Should -Match '"from":"true","to":"false","safeValue":"true"'
        $l = New-SIControlChangedEvent -Setting $long -Scope 'solution' -OldJson ('"' + ('x' * 33) + '"') -NewJson '"short"'
        $l.from | Should -BeNullOrEmpty; $l.to | Should -Be 'short'; $l.safeValue | Should -BeNullOrEmpty
    }
    It 'the send switch is OFF, and nothing in the writer sends the event' {
        Test-SIControlChangedEventSendOn | Should -BeFalse
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettingWrite.ps1'))
        $src | Should -Match '\$script:SIControlChangedEventSend = \$false'
        $src | Should -Not -Match '(?i)Send-AitUplink|Invoke-RestMethod|Invoke-WebRequest'
    }
}
Describe 'Resolve-SIControlFailSafe' {
    It 'a control switch that cannot be read resolves to its failSafe, with one warning' {
        $g = @($script:Catalog | Where-Object name -eq 'SI_Guards_Enabled')[0]
        $r = Resolve-SIControlFailSafe -Setting $g -Read { throw 'database down' } -WarningAction SilentlyContinue
        $r.FailSafe | Should -BeTrue; $r.Value | Should -BeTrue; $r.Why | Should -Match 'database down'
        (Resolve-SIControlFailSafe -Setting $g -Read { $false }).Value | Should -BeFalse
    }
    It 'any other setting stops: the error is thrown on' {
        $n = @($script:Catalog | Where-Object name -eq 'AI_MaxAttempts')[0]
        { Resolve-SIControlFailSafe -Setting $n -Read { throw 'database down' } } | Should -Throw '*database down*'
    }
}

Describe 'one writer: no product code writes cfg.Setting directly' {
    It 'only sql\si-pro-settings.sql (cfg.SettingSet) holds INSERT / UPDATE / DELETE / MERGE on cfg.Setting' {
        $dirs = 'engine', 'setup', 'container', 'launcher', 'pro-management\src', 'auth', 'diagnostics', 'tools' | ForEach-Object { Join-Path $script:SIRoot $_ } | Where-Object { Test-Path -LiteralPath $_ }
        $hits = foreach ($f in Get-ChildItem -Path $dirs -Recurse -File -Include *.ps1, *.psm1, *.cs | Where-Object { $_.FullName -notmatch '\\(bin|obj)\\' }) {
            $t = [IO.File]::ReadAllText($f.FullName)
            $t = [regex]::Replace($t, '(?s)<#.*?#>', ''); $t = [regex]::Replace($t, '(?m)^\s*(#|//).*$', '')
            foreach ($m in [regex]::Matches($t, '(?i)\b(INSERT\s+(INTO\s+)?|UPDATE\s+|DELETE\s+(FROM\s+)?|MERGE\s+(INTO\s+)?)cfg\.Setting\b(?!\w)')) { '{0}: {1}' -f $f.FullName.Substring($script:SIRoot.Length + 1), $m.Value }
        }
        @($hits) -join "`n" | Should -BeNullOrEmpty
    }
}

Describe 'the settings write DENY: never applied (owner 2026-12-23), its readiness rule and its way back kept for a DENY that exists' {
    It 'waits while the updater or the web app is older or unknown; ready when both run the release' {
        (Test-SISettingWriteDenyReady -Release '3.1.111' -UpdaterVersion '3.1.110' -WebVersion 'v3.1.111-a').Ready | Should -BeFalse
        (Test-SISettingWriteDenyReady -Release '3.1.111' -UpdaterVersion '3.1.111' -WebVersion '').Ready | Should -BeFalse
        (Test-SISettingWriteDenyReady -Release '3.1.111' -UpdaterVersion '3.1.111' -WebVersion 'v3.1.110-a').Ready | Should -BeFalse
        (Test-SISettingWriteDenyReady -Release '3.1.111' -UpdaterVersion '3.1.111' -WebVersion 'v3.1.111-a').Ready | Should -BeTrue
        (Test-SISettingWriteDenyReady -Release '3.1.111' -UpdaterVersion '3.1.111' -WebVersion '3.1.112').Ready | Should -BeTrue
    }
    It 'the kept readiness rule: a DENY lifted on purpose for this release stays lifted' {
        $rec = New-SISettingWriteDenyRecord -State lifted -Version '3.1.111' -Reason 'a planned rollback'
        (Test-SISettingWriteDenyReady -Release '3.1.111' -UpdaterVersion '3.1.111' -WebVersion '3.1.111' -Record $rec).Ready | Should -BeFalse
        (Test-SISettingWriteDenyReady -Release '3.1.112' -UpdaterVersion '3.1.112' -WebVersion '3.1.112' -Record $rec).Ready | Should -BeTrue
    }
    It 'OWNER 2026-12-23 (no blocking, audit only): the post-roll step sends NO DENY and asks no grant; it records "not applied" once; a second run writes nothing; a record another build left is kept as it is' {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterSettingDeny.ps1')
        $state = @{ Record = $null; Writes = 0; Grants = 0; Sql = (New-Object System.Collections.Generic.List[string]) }
        $inv = { param($sql, $p, $mode)
            $state.Sql.Add([string]$sql)
            if ($sql -match 'SELECT Value FROM cfg\.InstallState') { if ($state.Record) { return , @(@{ Value = $state.Record }) } else { return , @() } }
            if ($sql -match 'INSERT cfg\.InstallState|UPDATE cfg\.InstallState') { $state.Writes++; $state.Record = $p['Value']; return }
            , @() }.GetNewClosure()
        $store = [pscustomobject]@{ Invoke = $inv }
        $grant = { param($rows) $state.Grants++; [pscustomobject]@{ Used = $true; Applied = @($rows).Count; Refused = @(); Failed = @() } }.GetNewClosure()
        $r1 = Invoke-SIUpdaterSettingDenyStep -SIRoot $script:SIRoot -Store $store -Release '3.1.112' -WebVersion { 'v3.1.112-abc' } -GrantApply $grant
        $r1.State | Should -Be 'notApplied'
        ($r1.Lines -join "`n") | Should -Match 'not applied \(owner 2026-12-23: no blocking, audit only\)'
        $rec = $state.Record | ConvertFrom-Json
        $rec.state | Should -Be 'notApplied'; $rec.version | Should -Be '3.1.112'; $rec.reason | Should -Match 'cfg\.TR_Setting_ControlAudit'
        @($rec.principals).Count | Should -Be 0
        $r2 = Invoke-SIUpdaterSettingDenyStep -SIRoot $script:SIRoot -Store $store -Release '3.1.112' -WebVersion { 'v3.1.112-abc' } -GrantApply $grant
        $r2.State | Should -Be 'notApplied'
        $state.Writes | Should -Be 1 -Because 'idempotent: recorded once'
        # a record an earlier build left (a DENY that exists): kept as it is -- only the lift paths remove it
        $state.Record = New-SISettingWriteDenyRecord -State applied -Version '3.1.112' -Principals @('si_web')
        $r3 = Invoke-SIUpdaterSettingDenyStep -SIRoot $script:SIRoot -Store $store -Release '3.1.112' -WebVersion { 'v3.1.112-abc' } -GrantApply $grant
        $r3.State | Should -Be 'kept'
        $state.Writes | Should -Be 1
        $state.Grants | Should -Be 0 -Because 'the grant procedure is never asked for a DENY'
        @($state.Sql | Where-Object { $_ -match '(?i)\bDENY\b|\bREVOKE\b|\bGRANT\b' }) | Should -BeNullOrEmpty -Because 'no right is changed'
        # the step's own code applies nothing
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterSettingDeny.ps1'))
        $fn = $src.Substring($src.IndexOf('function Invoke-SIUpdaterSettingDenyStep'), $src.IndexOf('function Invoke-SIUpdaterSettingDenyLiftForRollback') - $src.IndexOf('function Invoke-SIUpdaterSettingDenyStep'))
        $fn | Should -Not -Match 'Get-SISettingWriteDenyDirectSql|Invoke-SIGrantProcedureApply|Get-SISettingWriteDenyRows'
    }
    It 'WIRING: the step runs in the post-roll run only, after the web app steps; the release grant list grants no direct write' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $pr = $u.IndexOf('function Invoke-SIUpdaterPostRollRun')
        $body = $u.Substring($pr, $u.IndexOf('function Invoke-SIUpdaterWebAppStepsAfter') - $pr)
        $body.IndexOf('Invoke-SIUpdaterSettingDenyStep') | Should -BeGreaterThan $body.IndexOf('Invoke-SIUpdaterWebAppStepsAfter -Rc 0')
        @([regex]::Matches($u, 'Invoke-SIUpdaterSettingDenyStep -SIRoot')).Count | Should -Be 1
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-GrantProcedure.ps1')
        $rows = @(Get-SIReleaseGrantRows -SIRoot $script:SIRoot)
        @($rows | Where-Object { $_.on -eq 'cfg.Setting' -and $_.action -eq 'GRANT' -and $_.permission -in 'INSERT', 'UPDATE', 'DELETE' }).Count | Should -Be 0
        @($rows | Where-Object { $_.on -eq 'cfg.SettingSet' -and $_.to -eq 'si_web' -and $_.permission -eq 'EXECUTE' }).Count | Should -Be 1
    }
    It 'the way back refuses a DENY another release recorded, and needs a reason' {
        $sql = Get-SISettingWriteDenyLiftSql -Release '3.1.111' -By 'support' -Reason 'a planned rollback below 3.1.111'
        $sql | Should -Match "JSON_VALUE\(@rec, '\$\.version'\) <> N'3\.1\.111'"
        $sql | Should -Match 'THROW 51991'
        $sql | Should -Match 'REVOKE INSERT, UPDATE, DELETE ON OBJECT::cfg\.Setting FROM \[si_web\]'
        $sql | Should -Match 'LEN\(LTRIM\(RTRIM\(@Reason\)\)\) < 10'
        $p = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SIGrantProcedure.ps1'))
        $p | Should -Match 'LiftSettingWriteDeny'
    }
}
