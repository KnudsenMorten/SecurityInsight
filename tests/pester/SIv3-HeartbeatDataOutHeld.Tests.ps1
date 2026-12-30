#Requires -Version 7.0
<#
    3.1.77 THE HEARTBEAT'S DataOut ENTRY OF A HELD OUTPUT, two additions agreed with Invardia 2026-12-03 -- each behind a switch,
    built OFF; 3.1.78: both ON (Invardia's receiver 1.0.1529 accepts them; its wire contract is closed, so off stays the fallback):
      (a) DataOutSendHeldSince: heldSinceUtc on EVERY held entry (not only 'untrusted') = the StartedAt of the first held run
          after the output's newest complete / partial run (the K 'run' row's HeldSince, computed in the one read), ISO-8601
          UTC, a soft key after the others, only when known (never null);
      (b) DataOutSendMissingColumnReason: heldReason 'missing-column' for "the column X is missing in T: its values would be
          lost" (before the mapping words), with lastErrorCode si-snow-1301 like the other named reasons.
    What must hold: shipped ON; each switch set OFF = byte-for-byte the entry before 3.1.77 (the same JSON); ON = the new key / value; heldSinceUtc is
    right across complete -> held -> held -> complete (on the runner's SQL Server, from the shipped cfg.ConnectorRun); a
    missing-column text maps to 'missing-column' only with its switch on. Offline (seams) + one REAL SQL block (SI_TEST_LOCALSQL).
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    if (-not (Get-Command -Name Get-SIHeartbeatDataOut -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1') }
    $script:C = Get-SIHeartbeatFieldsContract
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-12-03T06:00:00', 'Utc')
    $script:Missing = 'held, nothing was sent -- u_si_task: the column u_si_due is missing in u_si_task: its values would be lost The rows go on the next run once this is fixed.'
    function script:RunRow([string]$State, $HeldSince, [string]$Why = $script:Missing, [string]$Out = 'servicenow-remediation-task') {
        [pscustomobject]@{ K = 'run'; OutputId = $Out; BatchId = $null; RunId = 'run-9'; State = $State; HeldSince = $HeldSince; StartedAt = $script:T0.AddHours(-1); EndedAt = $script:T0.AddMinutes(-50)
                           Phase = $null; RowsPlanned = $null; RowsSent = $null; RowsHeld = $null; KeptOpenRows = $null; LastProgressUtc = $null; Reason = $Why }
    }
    function script:Json($d) { ConvertTo-Json -InputObject $d -Depth 5 -Compress }
    function script:With([string]$Name, [bool]$On, [scriptblock]$Do) { $was = $script:C[$Name]; try { $script:C[$Name] = $On; & $Do } finally { $script:C[$Name] = $was } }
    function script:New-LocalInvoke([string]$Db) {
        $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Connection Timeout=90"
        {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Close() }
        }.GetNewClosure()
    }
}

Describe 'the two switches are ON (3.1.78: Invardia''s receiver 1.0.1529 takes both)' -Tag 'database' {
    It 'shipped on; the field name and the reason are the agreed ones' {
        $script:C.DataOutSendHeldSince | Should -BeTrue
        $script:C.DataOutSendMissingColumnReason | Should -BeTrue
        $script:C.DataOutHeldSinceField | Should -BeExactly 'heldSinceUtc'
        $script:C.DataOutMissingColumnReason | Should -BeExactly 'missing-column'
        @($script:C.DataOutHeldReasons) | Should -Not -Contain 'missing-column' -Because 'the base list is the one before 3.1.77; the validator adds missing-column while the switch is on'
    }
}

Describe '(a) heldSinceUtc on every held entry (DataOutSendHeldSince)' {
    It 'set OFF: byte-for-byte the entry before 3.1.77 -- the HeldSince column is ignored' {
        With 'DataOutSendHeldSince' $false {
            $with = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' $script:T0.AddDays(-7)) -NowUtc $script:T0
            $without = Get-SIHeartbeatDataOut -Rows @((RunRow 'held' $null) | Select-Object -Property * -ExcludeProperty HeldSince) -NowUtc $script:T0
            (Json $with) | Should -BeExactly (Json $without)
            $with[0].PSObject.Properties['heldSinceUtc'] | Should -BeNullOrEmpty
        }
    }
    It 'shipped ON: a held entry carries heldSinceUtc without any switch being set' {
        $d = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' ([datetime]'2026-11-26T22:00:00')) -NowUtc $script:T0
        $d[0].heldSinceUtc | Should -BeExactly '2026-11-26T22:00:00Z'
        Test-SIHeartbeatField -Name DataOut -Value ([object[]]$d) | Should -Be ''
    }
    It 'ON: a held entry carries heldSinceUtc LAST as ISO-8601 UTC, and passes the validator' {
        With 'DataOutSendHeldSince' $true {
            $d = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' ([datetime]'2026-11-26T22:00:00')) -NowUtc $script:T0
            $d[0].heldSinceUtc | Should -BeExactly '2026-11-26T22:00:00Z'
            @($d[0].PSObject.Properties.Name)[-1] | Should -Be 'heldSinceUtc'
            $base = Get-SIHeartbeatDataOutFieldNames
            @($d[0].PSObject.Properties.Name)[0..($base.Count - 1)] | Should -Be @($base) -Because 'the agreed keys first, in order'
            Test-SIHeartbeatField -Name DataOut -Value ([object[]]$d) | Should -Be ''
        }
    }
    It 'ON: not known (NULL) = LEFT OUT, never null; a complete / failed entry never carries it' {
        With 'DataOutSendHeldSince' $true {
            $n = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' $null) -NowUtc $script:T0
            $n[0].PSObject.Properties['heldSinceUtc'] | Should -BeNullOrEmpty
            Test-SIHeartbeatField -Name DataOut -Value ([object[]]$n) | Should -Be ''
            foreach ($st in 'success', 'partial', 'failed') {
                $x = Get-SIHeartbeatDataOut -Rows @(RunRow $st $script:T0.AddDays(-1) '') -NowUtc $script:T0
                $x[0].PSObject.Properties['heldSinceUtc'] | Should -BeNullOrEmpty -Because $st
            }
        }
    }
    It 'ON together with the trust hold: one heldSinceUtc only -- the trust hold''s own, with newestTrustedUtc after it' {
        With 'DataOutSendHeldSince' $true {
            $trust = [pscustomobject]@{ K = 'trust'; OutputId = $null; BatchId = $null; RunId = $null; State = $null; StartedAt = $null; EndedAt = $script:T0; Phase = $null
                                        RowsPlanned = $null; RowsSent = $null; RowsHeld = $null; KeptOpenRows = $null; LastProgressUtc = $null
                                        Reason = 'held=1;since=2026-12-02T02:00:00Z;trusted=2026-12-01T01:00:00Z;at=2026-12-03T05:30:00Z' }
            $d = Get-SIHeartbeatDataOut -Rows @((RunRow 'held' ([datetime]'2026-11-26T22:00:00')), $trust) -NowUtc $script:T0
            $d[0].heldReason | Should -Be 'untrusted'
            @($d[0].PSObject.Properties.Name)[-2..-1] | Should -Be @('heldSinceUtc', 'newestTrustedUtc')
            @($d[0].PSObject.Properties.Name | Where-Object { $_ -eq 'heldSinceUtc' }).Count | Should -Be 1
            $d[0].heldSinceUtc | Should -Be '2026-12-02T02:00:00Z'
            Test-SIHeartbeatField -Name DataOut -Value ([object[]]$d) | Should -Be ''
        }
    }
    It 'the one read computes HeldSince on the run row from cfg.ConnectorRun by its index -- ONLY while the switch is on' {
        $off = With 'DataOutSendHeldSince' $false { Get-SIHeartbeatDataOutSql }
        Get-SIHeartbeatDataOutSql | Should -Match 'cfg\.ConnectorRun h' -Because 'shipped ON: the subquery runs'
        $off | Should -Not -Match 'cfg\.ConnectorRun h|__HS' -Because 'switch off: no subquery, no placeholder left'
        $off | Should -Match (([regex]::Escape('INSERT @r (K, OutputId, RunId, State, StartedAt, EndedAt, Reason)')) + '\r?\n') -Because 'the run insert as before'
        $off | Should -Match (([regex]::Escape('x.EndedAt, x.HaltReason')) + '\r?\n')
        $off | Should -Match 'RowsHeld, KeptOpenRows, LastProgressUtc, Reason FROM @r;' -Because 'the earlier columns as before'
        With 'DataOutSendHeldSince' $true {
            $q = Get-SIHeartbeatDataOutSql
            $q | Should -Match 'HeldSince DATETIME2\(3\) NULL'
            $q | Should -Match ([regex]::Escape("INSERT @r (K, OutputId, RunId, State, StartedAt, EndedAt, Reason, HeldSince)"))
            $q | Should -Match "h\.Outcome IN \(N'held', N'source-empty'\)"
            $q | Should -Match "g\.Outcome IN \(N'success', N'partial'\)"
            $q | Should -Not -Match '__HS'
        }
    }
}

Describe '(b) heldReason missing-column (DataOutSendMissingColumnReason)' {
    It 'set OFF: the reason stays other and no code -- byte-for-byte the entry before 3.1.77' {
        With 'DataOutSendMissingColumnReason' $false {
            Get-SIHeartbeatDataOutHeldReason -Text $script:Missing | Should -Be 'other'
            $d = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' $null) -NowUtc $script:T0
            $d[0].heldReason | Should -Be 'other'
            $d[0].lastErrorCode | Should -BeNullOrEmpty
            $plain = Get-SIHeartbeatDataOut -Rows @((RunRow 'held' $null 'held -- something else entirely') ) -NowUtc $script:T0
            (Json $d) | Should -BeExactly (Json $plain) -Because 'with the switch off a missing column reads exactly as any other text'
        }
    }
    It 'shipped ON: a missing column is missing-column with si-snow-1301, without any switch being set' {
        $d = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' $null) -NowUtc $script:T0
        ($d[0].heldReason, $d[0].lastErrorCode) | Should -Be @('missing-column', 'si-snow-1301')
        Test-SIHeartbeatField -Name DataOut -Value ([object[]]$d) | Should -Be ''
    }
    It 'ON: missing-column (before the mapping words), si-snow-1301, and the validator accepts it' {
        With 'DataOutSendMissingColumnReason' $true {
            Get-SIHeartbeatDataOutHeldReason -Text $script:Missing | Should -Be 'missing-column'
            Get-SIHeartbeatDataOutHeldReason -Text ($script:Missing + ' Set REST Insert Multiple to Column mappings = Column name.') | Should -Be 'missing-column' -Because 'checked before the mapping words'
            Get-SIHeartbeatDataOutHeldReason -Text 'the table u_t matches the columns by label' | Should -Be 'mapping'
            Get-SIHeartbeatDataOutHeldReason -Text '2 value(s) of u_n are longer than the column' | Should -Be 'column-too-long'
            Get-SIHeartbeatDataOutHeldReason -Text 'The staging status table u_s is missing 2 column(s): u_a, u_b' | Should -Be 'other' -Because 'not a sent column'
            $d = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' $null) -NowUtc $script:T0
            $d[0].heldReason | Should -Be 'missing-column'
            $d[0].lastErrorCode | Should -Be 'si-snow-1301'
            Test-SIHeartbeatField -Name DataOut -Value ([object[]]$d) | Should -Be ''
        }
        With 'DataOutSendMissingColumnReason' $false {
            $bad = Get-SIHeartbeatDataOut -Rows @(RunRow 'held' $null) -NowUtc $script:T0
            $bad[0].heldReason = 'missing-column'
            Test-SIHeartbeatField -Name DataOut -Value ([object[]]$bad) | Should -Match "heldReason 'missing-column' is not in the list" -Because 'switch off: the closed list is the one before 3.1.77'
        }
    }
}

Describe '(a) REAL SQL: heldSinceUtc across complete -> held -> held -> complete' -Tag 'LocalSql' {
    It 'the shipped cfg.ConnectorRun and the heartbeat''s one read' -Skip:(-not $script:LocalSql) {
        $db = 'sihbheld_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $master = New-LocalInvoke 'master'
        [void](& $master "CREATE DATABASE [$db]" @{} 'nonquery')
        try {
            $inv = New-LocalInvoke $db
            [void](& $inv "IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg');" @{} 'nonquery')
            $settings = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'sql\si-pro-settings.sql')
            $ddl = [regex]::Match($settings, "(?s)IF OBJECT_ID\('cfg\.ConnectorRun'\) IS NULL\s*CREATE TABLE cfg\.ConnectorRun \(.*?\n\);").Value
            $ddl | Should -Not -BeNullOrEmpty -Because 'the shipped DDL, not a copy'
            [void](& $inv $ddl @{} 'nonquery')
            [void](& $inv 'CREATE INDEX IX_ConnectorRun_Name ON cfg.ConnectorRun (ConnectorName, StartedAt);' @{} 'nonquery')
            $add = { param([string]$run, [string]$outcome, [datetime]$at)
                [void](& $inv "INSERT cfg.ConnectorRun (ConnectorName, Kind, RunId, StartedAt, EndedAt, Mode, AllowCreate, AllowClose, Outcome, HaltReason) VALUES (N'data-out-servicenow-remediation-task', N'data-out', @r, @s, @s, N'apply', 0, 0, @o, @h)" `
                    @{ r = $run; s = $at; o = $outcome; h = $(if ($outcome -eq 'held') { $script:Missing } else { $null }) } 'nonquery') }
            $hb = {
                With 'DataOutSendHeldSince' $true {
                    $rows = @(& $inv (Get-SIHeartbeatDataOutSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                    Get-SIHeartbeatDataOut -Rows $rows -NowUtc $script:T0.AddDays(2)
                }
            }
            # the read with the switch OFF runs on the same table and gives no HeldSince
            $offRows = @(& $inv (With 'DataOutSendHeldSince' $false { Get-SIHeartbeatDataOutSql }) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            $offRows.Count | Should -Be 0 -Because 'no run yet'
            & $add 'r1' 'success' ([datetime]'2026-11-26T10:00:00')
            $e = (& $hb)[0]; $e.lastResult | Should -Be 'complete'; $e.PSObject.Properties['heldSinceUtc'] | Should -BeNullOrEmpty
            & $add 'r2' 'held' ([datetime]'2026-11-27T10:00:00')
            $e = (& $hb)[0]; $e.lastResult | Should -Be 'held'; $e.heldSinceUtc | Should -Be '2026-11-27T10:00:00Z'
            $off = @(& $inv (With 'DataOutSendHeldSince' $false { Get-SIHeartbeatDataOutSql }) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and [string]$_['K'] -eq 'run' })
            $off[0]['HeldSince'] | Should -BeNullOrEmpty -Because 'switch off: the subquery is not run, the column is NULL'
            & $add 'r3' 'held' ([datetime]'2026-11-28T10:00:00')
            $e = (& $hb)[0]; $e.lastResult | Should -Be 'held'; $e.heldSinceUtc | Should -Be '2026-11-27T10:00:00Z' -Because 'the FIRST held run of the row'
            & $add 'r4' 'success' ([datetime]'2026-11-29T10:00:00')
            $e = (& $hb)[0]; $e.lastResult | Should -Be 'complete'; $e.PSObject.Properties['heldSinceUtc'] | Should -BeNullOrEmpty
            & $add 'r5' 'held' ([datetime]'2026-11-30T10:00:00')
            $e = (& $hb)[0]; $e.heldSinceUtc | Should -Be '2026-11-30T10:00:00Z' -Because 'a new row of held runs starts after the newest complete one'
            Test-SIHeartbeatField -Name DataOut -Value ([object[]](& $hb)) | Should -Be ''
        } finally {
            [System.Data.SqlClient.SqlConnection]::ClearAllPools()
            try { [void](& $master "IF DB_ID(N'$db') IS NOT NULL BEGIN ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db]; END" @{} 'nonquery') } catch { }
        }
    }
}
